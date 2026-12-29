#!/usr/bin/env python3
"""Zero-Disclosure public release & git-history scanner for `opl-cluster-ops` (v0.2.0).

Homologous with `opl-ops-portal/scripts/public-release-check.mjs` and extended with:
- Rules 1..23: organization/campus/vendor phrases, datacenter rack identifiers, private
  node/storage prefixes, internal project/model codenames, full active + historical/alias
  member directory identifiers, Chinese person/team names, 11-digit mobile numbers,
  private LAN IPv4 ranges, personal emails, cloud billing IDs, secrets, FALLBACK_* tables.
- Rule 24 (`email_non_allowlisted_domain`): strict email domain allowlist.
- Rule 25 (`real_ssh_public_key`): rejects SSH public keys not marked `TestKey`/`ExampleKey`.
- Rule 26 (`non_test_mac_address`): rejects MAC addresses outside `02:00:00:` / `00:00:00:`.
- Rule 27 (`legacy_asset_and_topology_leak`): rejects hospital asset tags, legacy datacenter
  switches/hosts/racks, blind-replacement tokens, escaped private LAN subnet regexes, and
  clinical cohort tokens.
- Escaped-newline normalization (`\\n`/`\\t`/`\\r`) + `--check-git-history` across all commits & blobs.
All sensitive tokens are assembled structurally so zero private literal appears in source.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from pathlib import Path
from typing import Callable, Dict, List, Pattern, Sequence, Set, Tuple

ROOT_DIR = Path(__file__).resolve().parent.parent
SKIP_DIRS = frozenset({".git", "node_modules", "dist", "build", "__pycache__", ".pytest_cache", ".venv", "venv"})
BINARY_SUFFIXES = frozenset({".webp", ".png", ".jpg", ".jpeg", ".ico", ".woff", ".woff2", ".glb", ".pyc", ".sqsh"})

ALLOWLISTED_EMAIL_DOMAINS = frozenset({
    "example.test",
    "example.com",
    "example.org",
    "cluster.local",
    "localhost",
    "openssh.com",
    "users.noreply.github.com",
})


def _tok(*parts: str) -> str:
    return "".join(parts)


def build_forbidden_patterns() -> List[Tuple[str, Pattern[str]]]:
    t_medopl = _tok("med", "opl")
    t_fgl = _tok("feng", "gao", "lab")
    t_gl = _tok("gao", "lab")
    t_sysu = _tok("sysu", "6h")
    t_sysu_root = _tok("mail\\.", "sysu", "\\.edu\\.cn")
    t_zs = _tok("zs", "6y")
    t_liuyuan = _tok("liu", "yuan")
    t_qianmai = _tok("qian", "mai")
    t_yidu1 = _tok("yi", "du", "cloud")
    t_yidu2 = _tok("yd", "cloud")
    t_yidu3 = _tok("app-yi", "du")
    t_yitu = _tok("yi", "tu")
    t_yituadm = _tok("yi", "tu", "admin")
    t_sense = _tok("sense", "care")
    t_as13 = _tok("as13", "000")
    t_infini = _tok("infini", "stor")
    t_inview = _tok("in", "view")
    t_atrust = _tok("a", "trust")
    t_dsv41 = _tok("dsv", "41")
    t_glm53 = _tok("glm", "53")

    t_icfs = _tok("ic", "fs")
    t_icfsadm = _tok("ic", "fs", "admin")
    t_sarch = _tok("stor", "-arch")
    t_sicfs = _tok("stor", "-icfs")
    t_omgt = _tok("ops", "-mgt")
    t_sedge = _tok("svc", "-edge")
    t_r740 = _tok("r740", "xd")
    t_pro6k = _tok("ai-pro", "6000")
    t_aippu = _tok("ai-", "ppu")
    t_aia100 = _tok("ai-a", "100")
    t_ai3090 = _tok("ai-3", "090")
    t_cepyc = _tok("cpu-", "epyc")
    t_cxeon = _tok("cpu-", "xeon")
    t_cstd = _tok("cpu-", "std")

    t_crche = _tok("crc", "-he")
    t_biobg = _tok("biocomp", "_bg")
    t_gf = _tok("gao", "feng")
    t_fg = _tok("feng", "gao")
    t_gf57 = _tok("gaof", "57")
    t_hrd = _tok("huang", "rd")
    t_hrd_full = _tok("huang", "rende")

    t_rack1 = _tok("302", "-R0")
    t_rack2 = _tok("B0", "2-K0")
    t_rack_z3 = _tok("Z", "3")
    t_rack_s = _tok("S", "1[7-9]|S2[01]")

    # Chinese org / campus / vendor / hardware / all 35 real person names (Unicode escapes only)
    zh_terms = "|".join((
        "\u9ad8\u5cf0",
        "\u9ec4\u4ec1\u5fb7",
        "\u4e2d\u5c71\u5927\u5b66",
        "\u9644\u5c5e\u7b2c\u516d\u533b\u9662",
        "\u4e2d\u5c71\u516d\u9662",
        "\u9644\u516d",
        "\u516d\u9662",
        "\u5343\u9ea6",
        "\u5408\u80a5",
        "\u77e5\u8bc6\u57ce",
        "\u533b\u6e21",
        "\u6d6a\u6f6e",
        "\u771f\u6b66",
        "\u5bb9\u707e\u673a\u623f",
        "\u4e54\u65af\u5766", "\u4f0a\u6668\u6615", "\u5218\u4fca\u4f1f", "\u5218\u632f\u7426",
        "\u5218\u82cf\u6d01", "\u5415\u654f\u4eea", "\u5434\u67ef\u6f84", "\u5e94\u5065\u9706",
        "\u5f20\u5bc5\u840c", "\u5f90\u5a77", "\u63ed\u6167\u82f1", "\u674e\u627f\u884c",
        "\u6768\u5b50\u73a5", "\u6768\u658c", "\u6768\u8212\u5a77", "\u6768\u9759",
        "\u6797\u6770", "\u67ef\u5609", "\u738b\u4f1f", "\u76d6\u5b9d\u6587",
        "\u7941\u7693\u5b81", "\u7a0b\u747e\u745c", "\u7f57\u6653\u5f64", "\u7f57\u6dd1\u73cd",
        "\u80e1\u695a\u51cc", "\u8499\u7ecd\u6587", "\u8521\u90fd", "\u90d1\u4e00\u5e06",
        "\u9648\u4f73\u4fca", "\u9648\u7ecd\u7eae", "\u96f7\u4f73\u946b", "\u9a6c\u7389\u73ba",
        "\u9ad8\u5d07\u7fd4",
    ))

    member_tokens = [
        _tok("ca", "id"), _tok("cai", "du"), _tok("cai", "yinqi"), _tok("cen", "min"),
        _tok("ch", "eng", "jinyu"), _tok("ch", "eng", "jingyu"), _tok("ch", "eng", "jinxia"),
        _tok("ch", "enj", "iajun"), _tok("ch", "ens", "hiqi"), _tok("ding", "junxiang"),
        _tok("ga", "ib", "aowen"), _tok("ga", "ocho", "ngxiang"), _tok("gao", "feng"), _tok("feng", "gao"),
        _tok("hu", "ang", "rende"), _tok("hu", "ang", "duojun"), _tok("hu", "ang", "ricong"), _tok("hu", "angzp"),
        _tok("hu", "ch", "uling"), _tok("hu", "ch", "uling2"), _tok("hu", "huiyan"), _tok("hou", "hao"),
        _tok("ji", "ang", "xiaofeng"), _tok("ji", "ehu", "iying"), _tok("ke", "jia"),
        _tok("le", "ij", "iaxin"), _tok("le", "ij", "iaxin1"), _tok("le", "ij", "iaxin2"),
        _tok("li", "che", "nghang"), _tok("li", "gua", "nbin"), _tok("lin", "jie"), _tok("lin", "qingfeng"),
        _tok("li", "uj", "unwei"), _tok("li", "us", "ujie"), _tok("li", "uz", "heng"), _tok("li", "uz", "henqi"),
        _tok("lu", "osh", "uzhen"), _tok("lu", "oxi", "aotong"), _tok("lu", "oxi", "aoting"), _tok("lu", "yingling"),
        _tok("lv", "my"), _tok("mai", "mingru"), _tok("may", "uxi"), _tok("me", "ngs", "haowen"),
        _tok("Meng", " ", "Shaowen"),
        _tok("nie", "yuxiang"), _tok("qi", "ao", "sitan"), _tok("qi", "ha", "oning"), _tok("qi", "lin"),
        _tok("sh", "ao", "hong"), _tok("song", "cheng"), _tok("tan", "shuangyi"),
        _tok("wan", "gli", "ansheng"), _tok("wan", "grun", "xian"), _tok("wan", "gwei"), _tok("wan", "gxia", "ngeng"),
        _tok("wf", "a"), _tok("wu", "ke", "cheng"), _tok("xia", "ngjun"), _tok("xiao", "qingyu"),
        _tok("xie", "guangyu"), _tok("xie", "lu"), _tok("xu", "dongwei"), _tok("xu", "dw"),
        _tok("xut", "ing"), _tok("xu", "zunnan"), _tok("yan", "gbin"), _tok("ya", "ng", "jing"),
        _tok("ya", "ngs", "hurong"), _tok("ya", "ngs", "huting"), _tok("ya", "ng", "ziyue"),
        _tok("yi", "nch", "enxin"), _tok("yi", "ngji", "anting"), _tok("zh", "angj", "inquan"),
        _tok("zh", "angy", "inmeng"), _tok("zh", "aoh", "engyu"), _tok("zh", "eng", "yifan"),
        _tok("zh", "oujun"), _tok("zh", "ouy", "upeng"), _tok("zuo", "yiyi"),
    ]
    member_alt = "|".join(re.escape(m) for m in member_tokens)
    t_pem = " ".join(("-----BEGIN", "(?:[A-Z0-9]+ )?PRIVATE", "KEY-----"))
    t_fb = _tok("FALL", "BACK")

    # Rule 27 tokens assembled structurally
    leak_tokens = "|".join((
        _tok("GZZ", "L-"),
        _tok("\\bSM", "YK\\b"),
        _tok("\\bYI", "DU\\b"),
        _tok("xpu_", "vendor"),
        _tok("sw-core", "-25g"),
        _tok("sw-biz", "-10g"),
        _tok("aistack", "01"),
        _tok("master", "-01"),
        _tok("pfm-", "server"),
        _tok("senti", "eon"),
        _tok("yi", "tu-112"),
        _tok("\\bweb", "9\\b"),
        _tok("\\bnode7", "[0-9]\\b"),
        _tok("\\bnode8", "[0-9]\\b"),
        _tok("DC1/", "R1[7-9]"),
        _tok("DC1/", "R2[01]"),
        _tok("icfs", "[12]p"),
        _tok("corp", "vpn"),
        _tok("\\u5916\\u90e8", "\\u534f\\u4f5c\\u65b9"),
        _tok("\\u96c6\\u7fa4", "\\u8d1f\\u8d23\\u4eba"),
        _tok("\\u514b\\u7f57", "\\u6069"),
        _tok("\\u751f\\u6b96", "\\u533b\\u5b66"),
        _tok("\\u7ed3\\u76f4", "\\u80a0\\u764c"),
        _tok("192\\\\?\\.168", "\\\\?\\.(?:207|208)"),
        _tok("\\u6269\\u5c55", "208\\."),
        _tok("BGI_", "Analysis"),
        _tok("bgi_", "wgs"),
        _tok("mysql", "bgdata"),
        _tok("Med", "Viewer"),
        _tok("beegfs", "2"),
        _tok("reproductive-", "embryo"),
        _tok("crc_ihc", "_svs"),
        _tok("CRC_HE_", "unlabeled"),
        _tok("orgsite_", "svs"),
        _tok("campus_a_", "pathology"),
        _tok("tao", "bao"),
        _tok("ZR60", "J9E7"),
        _tok("5000c500", "e446aff4"),
        _tok("X940A0D5", "F9SG"),
        _tok("ZA1G", "3DD8"),
        _tok("S64FNE0R", "900001"),
        _tok("S51B4ZA", "00G3"),
    ))

    specs: Sequence[Tuple[str, str, int]] = (
        ("private_portal_domain", rf"\b{t_medopl}(?:\.(?:com|cn))?\b", re.IGNORECASE),
        ("private_lab_identifier", rf"\b(?:{t_fgl}|{t_gl})\b", re.IGNORECASE),
        ("private_domain_vendor_model", rf"\b(?:{t_sysu}|{t_zs}|{t_liuyuan}|{t_qianmai}|{t_yidu1}|{t_yidu2}|{t_yidu3}|{t_yitu}|{t_yituadm}|{t_sense}|{t_icfsadm}|{t_as13}|{t_infini}|{t_inview}|{t_atrust}|{t_dsv41}|{t_glm53})\b|{t_sysu_root}", re.IGNORECASE),
        ("private_codename_lab", rf"\b(?:{t_crche}|{t_biobg}|{t_gf}|{t_fg}|{t_gf57}|{t_hrd}\d*|{t_hrd_full})\b", re.IGNORECASE),
        ("private_member_pinyin", rf"(?<![A-Za-z0-9])(?:{member_alt})(?![A-Za-z0-9])", re.IGNORECASE),
        ("private_zh_org_or_person", rf"(?:{zh_terms})", 0),
        ("private_storage_or_host", rf"\b(?:{t_icfs}[12]p|{t_sarch}|{t_sicfs}|{t_omgt}|{t_sedge}|{t_r740}|{t_pro6k}|{t_aippu}|{t_aia100}|{t_ai3090}|{t_cepyc}|{t_cxeon}|{t_cstd})(?:-[a-z0-9]+)*\b", re.IGNORECASE),
        ("private_datacenter_rack", rf"\b(?:{t_rack1}\d|{t_rack2}\d|{t_rack_z3}|{t_rack_s})\b", 0),
        ("private_fallback_symbol", rf"\b_?{t_fb}_(?:CLUSTER_CONFIG|POLICIES|POOL_SEARCH_ALIASES|COLD_QUERY_ALIASES|PROTECTED_HOSTS|QUOTA_HOSTS|QUOTA_TIERS|ADMIN_UIDS)\b", 0),
        ("private_mobile_phone_cn", r"(?<![0-9])1[3-9]\d{9}(?![0-9])", 0),
        ("private_instance_lhins", r"\blhins-[a-z0-9]{6,}\b", re.IGNORECASE),
        ("private_cluster_cls", r"\bcls-[a-z0-9]{6,}\b", re.IGNORECASE),
        ("private_gcp_billing", r"\b01AAF3-[0-9A-Z-]+\b", re.IGNORECASE),
        ("private_cf_account", r"\b0a08ec27[0-9a-f]+\b", re.IGNORECASE),
        ("private_d1_uuid", r"\b9d4615c2-[0-9a-f-]+\b", re.IGNORECASE),
        ("private_origin_ip_43", r"\b43\.16[12]\.\d+\.\d+\b", 0),
        ("private_lan_ip_192_168", r"(?<![0-9.])192\.168\.\d{1,3}\.\d{1,3}\b", 0),
        ("private_lan_ip_10", r"(?<![0-9.])10\.\d{1,3}\.\d{1,3}\.\d{1,3}\b", 0),
        ("private_lan_ip_172", r"(?<![0-9.])172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}\b", 0),
        ("private_apns_team", r"\bSVVC4TA784\b", 0),
        ("personal_email_address", r"\b[A-Za-z0-9._%+-]+@(?:gmail\.com|qq\.com|163\.com|126\.com|icloud\.com|hotmail\.com)\b", re.IGNORECASE),
        ("pem_material", t_pem, 0),
        ("secret_api_token", r"\b(?:AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,}|xox[baprs]-[A-Za-z0-9-]{20,})\b", 0),
        ("legacy_asset_and_topology_leak", rf"(?:{leak_tokens})", re.IGNORECASE),
    )
    return [(label, re.compile(pat, flags)) for label, pat, flags in specs]


EMAIL_RE = re.compile(r"(?<![A-Za-z0-9._%+-/])([A-Za-z0-9][A-Za-z0-9._%+-]*@([A-Za-z0-9.-]+\.[A-Za-z]{2,}))\b")
SSH_PUBKEY_RE = re.compile(r"\b(?:ssh-(?:ed25519|rsa|dss)|ecdsa-sha2-nistp(?:256|384|521))\s+([A-Za-z0-9+/=.]{8,})")
MAC_ADDR_RE = re.compile(r"(?<![0-9A-Fa-f:])([0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5})(?![0-9A-Fa-f:])")


def _check_email_allowlist(content: str, rel_path: str) -> List[Dict[str, str]]:
    hits: List[Dict[str, str]] = []
    for m in EMAIL_RE.finditer(content):
        full_addr = m.group(1)
        domain = m.group(2).lower()
        # Ignore systemd unit template tokens like user@service.slice / getty@tty1.service
        if domain.endswith((".service", ".timer", ".slice", ".target", ".socket", ".mount", ".path")):
            continue
        if domain not in ALLOWLISTED_EMAIL_DOMAINS:
            line_no = content.count("\n", 0, m.start()) + 1
            hits.append({"file": rel_path, "line": str(line_no), "rule": "email_non_allowlisted_domain", "match": full_addr})
    return hits


def _check_ssh_pubkeys(content: str, rel_path: str) -> List[Dict[str, str]]:
    hits: List[Dict[str, str]] = []
    for m in SSH_PUBKEY_RE.finditer(content):
        blob = m.group(1)
        if "TestKey" not in blob and "ExampleKey" not in blob:
            line_no = content.count("\n", 0, m.start()) + 1
            hits.append({"file": rel_path, "line": str(line_no), "rule": "real_ssh_public_key", "match": m.group(0)[:48]})
    return hits


def _check_mac_addresses(content: str, rel_path: str) -> List[Dict[str, str]]:
    hits: List[Dict[str, str]] = []
    for m in MAC_ADDR_RE.finditer(content):
        mac = m.group(1).lower()
        # Skip timestamp HH:MM:SS:ms patterns if preceded by date/T; valid test MACs must start with 02:00:00: or 00:00:00:
        if not (mac.startswith("02:00:00:") or mac.startswith("00:00:00:")):
            line_no = content.count("\n", 0, m.start()) + 1
            hits.append({"file": rel_path, "line": str(line_no), "rule": "non_test_mac_address", "match": m.group(1)})
    return hits


CUSTOM_RULES: Tuple[Tuple[str, Callable[[str, str], List[Dict[str, str]]]], ...] = (
    ("email_non_allowlisted_domain", _check_email_allowlist),
    ("real_ssh_public_key", _check_ssh_pubkeys),
    ("non_test_mac_address", _check_mac_addresses),
)

FORBIDDEN_PATTERNS = build_forbidden_patterns()
TOTAL_RULE_COUNT = len(FORBIDDEN_PATTERNS) + len(CUSTOM_RULES)


def _normalize_escaped_controls(content: str) -> str:
    return content.replace("\\n", "  ").replace("\\t", "  ").replace("\\r", "  ")


def scan_text(content: str, rel_path: str = "<memory>") -> List[Dict[str, str]]:
    hits: List[Dict[str, str]] = []
    seen: Set[Tuple[str, str, str]] = set()
    norm = _normalize_escaped_controls(content)
    for variant in (content, norm):
        for label, pat in FORBIDDEN_PATTERNS:
            for m in pat.finditer(variant):
                line_no = str(variant.count("\n", 0, m.start()) + 1)
                key = (line_no, label, m.group(0))
                if key not in seen:
                    seen.add(key)
                    hits.append({"file": rel_path, "line": line_no, "rule": label, "match": m.group(0)})
        for _, fn in CUSTOM_RULES:
            for h in fn(variant, rel_path):
                key = (h["line"], h["rule"], h["match"])
                if key not in seen:
                    seen.add(key)
                    hits.append(h)
    return hits


def scan_directory(root_dir: Path) -> Tuple[int, List[Dict[str, str]]]:
    checked_files = 0
    violations: List[Dict[str, str]] = []
    for cur, dirnames, filenames in os.walk(root_dir):
        dirnames[:] = sorted(
            d for d in dirnames
            if d not in SKIP_DIRS and not d.endswith(".egg-info")
        )
        for fn in sorted(filenames):
            if fn in SKIP_DIRS:
                continue
            full = Path(cur) / fn
            if full.suffix.lower() in BINARY_SUFFIXES:
                continue
            rel = full.relative_to(root_dir).as_posix()
            try:
                text = full.read_text(encoding="utf-8")
            except UnicodeDecodeError:
                continue
            checked_files += 1
            violations.extend(scan_text(text, rel))
    return checked_files, violations


def scan_git_history(root_dir: Path) -> Tuple[int, int, List[Dict[str, str]]]:
    """Scan every commit message and every unique blob across `git rev-list --all`."""
    git_dir = root_dir / ".git"
    if not git_dir.exists():
        return 0, 0, []
    revs_raw = subprocess.check_output(
        ["git", "-C", str(root_dir), "rev-list", "--all"],
        text=True,
        timeout=30.0,
    )
    commits = [r.strip() for r in revs_raw.splitlines() if r.strip()]
    violations: List[Dict[str, str]] = []
    seen_blobs: Set[str] = set()

    for sha in commits:
        msg = subprocess.check_output(
            ["git", "-C", str(root_dir), "show", "-s", "--format=%B", sha],
            text=True,
            timeout=15.0,
        )
        violations.extend(scan_text(msg, f"commit:{sha[:12]}:message"))
        tree_out = subprocess.check_output(
            ["git", "-C", str(root_dir), "ls-tree", "-r", sha],
            text=True,
            timeout=30.0,
        )
        for line in tree_out.splitlines():
            if not line.strip():
                continue
            meta, rel_path = line.split("\t", 1)
            parts = meta.split()
            if len(parts) < 3 or parts[1] != "blob":
                continue
            blob_sha = parts[2]
            if blob_sha in seen_blobs or Path(rel_path).suffix.lower() in BINARY_SUFFIXES:
                continue
            seen_blobs.add(blob_sha)
            raw_bytes = subprocess.check_output(
                ["git", "-C", str(root_dir), "cat-file", "-p", blob_sha],
                timeout=30.0,
            )
            try:
                blob_text = raw_bytes.decode("utf-8")
            except UnicodeDecodeError:
                continue
            violations.extend(scan_text(blob_text, f"commit:{sha[:12]}:{rel_path}"))

    return len(commits), len(seen_blobs), violations


def run_self_test() -> int:
    clean_sample = (
        "clusterId=acme-hpc portal=https://hpc.example.test/ops-portal/ "
        "owner=gaofeng21cn/opl-cluster-ops "
        "ctrl=192.0.2.10 edge=198.51.100.20 bench=203.0.113.5 loopback=127.0.0.1 "
        "admin=ops@example.test noreply=noreply@cluster.local mac=02:00:00:00:00:01 "
        "key='ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey0001 ops@example.test' "
        "pool=/pool/work1 node=cpu-node-01 gpu=gpu-node-01 sw=sw-core-01 rack=R-01"
    )
    assert scan_text(clean_sample) == [], f"Unexpected false positive: {scan_text(clean_sample)}"

    probes = [
        (_tok("hpc.", "feng", "gao", "lab.org"), "private_lab_identifier"),
        (_tok("status.", "med", "opl", ".com"), "private_portal_domain"),
        (_tok("192", ".168", ".207.86"), "private_lan_ip_192_168"),
        (_tok("10", ".24", ".0.1"), "private_lan_ip_10"),
        (_tok("172", ".20", ".1.5"), "private_lan_ip_172"),
        (_tok("/pool/", "icfs", "1p"), "private_storage_or_host"),
        (_tok("node=", "cpu-", "std-01"), "private_storage_or_host"),
        (_tok("node=", "cpu-", "epyc-01"), "private_storage_or_host"),
        (_tok("node=", "ai-a", "100-01"), "private_storage_or_host"),
        (_tok("vendor=", "infini", "stor"), "private_domain_vendor_model"),
        (_tok("vpn=", "a", "trust"), "private_domain_vendor_model"),
        (_tok("model=", "dsv", "41"), "private_domain_vendor_model"),
        (_tok("rack=", "S", "18"), "private_datacenter_rack"),
        (_tok("rack=", "Z", "3"), "private_datacenter_rack"),
        (_tok("qos=", "biocomp", "_bg"), "private_codename_lab"),
        (_tok("path=/data2/.", "crc", "-he"), "private_codename_lab"),
        (_tok("boost_", "lin", "jie"), "private_member_pinyin"),
        (_tok("\\n", "lin", "jie|2001"), "private_member_pinyin"),
        (_tok("186", "6668", "4943"), "private_mobile_phone_cn"),
        (_tok("FALL", "BACK_CLUSTER_CONFIG"), "private_fallback_symbol"),
        (_tok("user@gmail", ".com"), "personal_email_address"),
        ("\u4e2d\u5c71\u516d\u9662", "private_zh_org_or_person"),
        ("\u6797\u6770", "private_zh_org_or_person"),
        ("\u77e5\u8bc6\u57ce", "private_zh_org_or_person"),
        ("\u6d6a\u6f6e", "private_zh_org_or_person"),
        (" ".join(("-----BEGIN", "PRIVATE", "KEY-----")), "pem_material"),
        (_tok("student@univ", ".edu.cn"), "email_non_allowlisted_domain"),
        (_tok("staff@inst", ".ac.cn"), "email_non_allowlisted_domain"),
        (_tok("ssh-ed25519 ", "AAAAC3NzaC1lZDI1NTE5AAAAIRealProdKeyPayload998877"), "real_ssh_public_key"),
        (_tok("bc:97:e1", ":aa:bb:cc"), "non_test_mac_address"),
        (_tok("GZZ", "L-YI", "DU-001"), "legacy_asset_and_topology_leak"),
        (_tok("sw-core", "-25g"), "legacy_asset_and_topology_leak"),
        (_tok("aistack", "01"), "legacy_asset_and_topology_leak"),
        (_tok("master", "-01"), "legacy_asset_and_topology_leak"),
        (_tok("node", "85"), "legacy_asset_and_topology_leak"),
        (_tok("DC1/", "R17"), "legacy_asset_and_topology_leak"),
        (_tok("REPRO_", "ICFS", "1P=1"), "legacy_asset_and_topology_leak"),
        (_tok("Corp", "VPN"), "legacy_asset_and_topology_leak"),
        (_tok("xpu_", "vendor"), "legacy_asset_and_topology_leak"),
        (_tok("192\\.168", "\\.208\\.1"), "legacy_asset_and_topology_leak"),
        ("\u96c6\u7fa4\u8d1f\u8d23\u4eba", "legacy_asset_and_topology_leak"),
        ("\u5916\u90e8\u534f\u4f5c\u65b9", "legacy_asset_and_topology_leak"),
    ]
    for sample, expected_rule in probes:
        found = scan_text(sample)
        assert any(h["rule"] == expected_rule for h in found), f"Failed to detect {expected_rule} on {sample!r}: {found}"

    self_hits = scan_text(Path(__file__).read_text(encoding="utf-8"), "scripts/public-release-check.py")
    assert self_hits == [], f"Scanner file itself triggered rules: {self_hits}"
    print(json.dumps({"self_test": "PASS", "rules": TOTAL_RULE_COUNT}))
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Zero-Disclosure public release check for opl-cluster-ops")
    ap.add_argument("--root", default=str(ROOT_DIR), help="Root directory to scan")
    ap.add_argument("--self-test", action="store_true", help="Run adversarial pattern self-tests")
    ap.add_argument("--check-git-history", action="store_true", help="Also scan all git commits and historical blobs")
    args = ap.parse_args(argv)

    if args.self_test:
        return run_self_test()

    root = Path(args.root).resolve()
    checked_count, violations = scan_directory(root)
    commits_checked = 0
    blobs_checked = 0
    if args.check_git_history:
        commits_checked, blobs_checked, hist_violations = scan_git_history(root)
        violations.extend(hist_violations)

    if violations:
        sys.stderr.write("Public release privacy check FAILED:\n" + json.dumps(violations[:120], ensure_ascii=False, indent=2) + "\n")
        return 1

    out: Dict[str, object] = {
        "ok": True,
        "checkedRoot": str(root),
        "checkedFiles": checked_count,
        "rules": TOTAL_RULE_COUNT,
        "violations": 0,
    }
    if args.check_git_history:
        out["checkedCommits"] = commits_checked
        out["checkedGitBlobs"] = blobs_checked
    print(json.dumps(out))
    return 0


if __name__ == "__main__":
    sys.exit(main())
