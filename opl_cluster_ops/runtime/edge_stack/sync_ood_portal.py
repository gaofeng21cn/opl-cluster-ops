#!/usr/bin/env python3
"""OplCluster Open OnDemand、共享运维控制台、站内 /docs/ 教程与全网用户工作环境声明式同步脚本。

运行 ood-core 校验及下发需要 Lua 5.4 CLI（lua5.4 或 lua）。离线自测另需 Ruby 和 Node.js 18+。
用法：
  ./scripts/sync-ood-portal.py --self-test     # 离线校验双池账号策略、ood_portal SSOT/Lua/节点正则、ERB/Ruby/YAML/JSON 与门户静态站
  ./scripts/sync-ood-portal.py                 # 默认 --dry-run，Fail-Closed 只读检查边缘（含 ood_portal.yml 与 /docs/）及 14 台计算节点漂移（有漂移返回退出码 1）
  ./scripts/sync-ood-portal.py --apply         # 幂等下发 configs/ood（含脱敏渲染 ood_portal.yml）、/docs/ 静态站、configs/user-env、pool map 与边缘 portal 配置
  ./scripts/sync-ood-portal.py --only ood-core,ood-initializers,ood-widgets,portal-docs --apply
"""

from __future__ import annotations

import os as _opl_os, sys as _opl_sys
for _opl_d in (_opl_os.path.dirname(_opl_os.path.abspath(__file__)), _opl_os.path.dirname(_opl_os.path.dirname(_opl_os.path.abspath(__file__))), _opl_os.path.join(_opl_os.path.dirname(_opl_os.path.dirname(_opl_os.path.abspath(__file__))), 'telemetry'), _opl_os.path.dirname(_opl_os.path.dirname(_opl_os.path.dirname(_opl_os.path.abspath(__file__))))):
    if _opl_os.path.isdir(_opl_d) and _opl_d not in _opl_sys.path:
        _opl_sys.path.insert(0, _opl_d)

import argparse
import base64
import concurrent.futures
import copy
import csv
import datetime
import hashlib
from html.parser import HTMLParser
import importlib.util
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))
from opl_cluster_config import load_cluster_config, resolve_instance_path, resolve_instance_root  # noqa: E402

_CLUSTER_CFG = load_cluster_config()
_CLUSTER_ID = str(_CLUSTER_CFG.get("clusterId") or "opl-cluster").strip()
REPO_ROOT = resolve_instance_root(_CLUSTER_CFG)
MANAGED_ACCOUNTS_PATH = resolve_instance_path(
    (_CLUSTER_CFG.get("paths") or {}).get("managedAccountsFile") or "inventory/managed-accounts.json",
    _CLUSTER_CFG,
)
IDENTITY_DIRECTORY_PATH = resolve_instance_path(
    (_CLUSTER_CFG.get("paths") or {}).get("identityDirectoryFile") or "inventory/identity-directory.json",
    _CLUSTER_CFG,
)
COMPUTE_ASSET_METADATA_PATH = resolve_instance_path("inventory/compute-asset-metadata.json", _CLUSTER_CFG)
SERVER_SPECS_CSV_PATH = resolve_instance_path("inventory/server-specs-and-storage.csv", _CLUSTER_CFG)
EDGE_HOST_ID = str((_CLUSTER_CFG.get("edge") or {}).get("host") or "edge-01").strip()
EDGE_HOST_IP = str((_CLUSTER_CFG.get("edge") or {}).get("ip") or "192.0.2.29").strip()
DEFAULT_SSH_USER = str((_CLUSTER_CFG.get("controlPlane") or {}).get("defaultSshUser") or "opsadmin").strip()
_WARM_POOL_IDS = tuple(
    str(pid)
    for pid, spec in (_CLUSTER_CFG.get("storagePools") or {}).items()
    if isinstance(spec, dict) and not spec.get("readOnly")
) or ("pool1p", "pool2p")
OOD_DIR = REPO_ROOT / "configs" / "ood"
OOD_PORTAL_TPL_PATH = OOD_DIR / "ood_portal.yml.tpl"
USER_ENV_DIR = REPO_ROOT / "configs" / "user-env"
EDGE_SLICE_DIR = REPO_ROOT / "configs" / "systemd" / "edge-user-slice"
EDGE_SLICE_FILES = (
    "user.slice.d/50-opl-login-total.conf",
    "user-.slice.d/50-opl-login-guard.conf",
    "user-0.slice.d/99-opl-root-unlimited.conf",
)
EDGE_SSHD_GUARD_SRC = REPO_ROOT / "configs" / "ssh" / "edge-sshd_config.d" / "20-opl-edge-ssh-guard.conf"
EDGE_SSHD_GUARD_REMOTE = "/etc/ssh/sshd_config.d/20-opl-edge-ssh-guard.conf"
EDGE_LOGIN_GUARD_SCRIPT_SRC = REPO_ROOT / "scripts" / "opl-edge-login-guard.py"
EDGE_LOGIN_GUARD_SCRIPT_REMOTE = "/usr/local/sbin/opl-edge-login-guard"
EDGE_LOGIN_GUARD_UNITS_DIR = REPO_ROOT / "configs" / "systemd" / "edge-login-guard"
EDGE_LOGIN_GUARD_UNITS = (
    "opl-edge-login-guard.service",
    "opl-edge-login-guard.timer",
)
EDGE_APPTAINER_WRAPPER_SRC = REPO_ROOT / "configs" / "edge-guard" / "bin" / "apptainer"
EDGE_APPTAINER_WRAPPER_REMOTE = "/usr/local/bin/apptainer"


def ensure_pam_motd_noupdate(pam_text: str) -> Tuple[str, bool]:
    """确保未注释且包含 pam_motd.so 与 motd=/run/motd.dynamic 的行携带独立 token noupdate（保留行尾 # 注释）。"""
    out_lines: List[str] = []
    changed = False
    for line in (pam_text or "").splitlines(keepends=True):
        body = line.rstrip("\r\n")
        eol = line[len(body):]
        stripped = body.lstrip()
        if stripped.startswith("#"):
            out_lines.append(line)
            continue
        if "#" in body:
            idx = body.index("#")
            code_part = body[:idx]
            comment_part = body[idx:]
        else:
            code_part = body
            comment_part = ""
        toks = code_part.split()
        if "pam_motd.so" in toks and "motd=/run/motd.dynamic" in toks and "noupdate" not in toks:
            trail_ws = code_part[len(code_part.rstrip()):]
            new_code = code_part.rstrip() + " noupdate" + (trail_ws if comment_part else "")
            line = new_code + comment_part + eol
            changed = True
        out_lines.append(line)
    return "".join(out_lines), changed
PORTAL_EDGE_CFG = REPO_ROOT / "configs" / "portal" / "portal.edge.config.json"
PORTAL_CAP_CFG = REPO_ROOT / "configs" / "portal" / "capabilities.config.json"
PORTAL_INFRA_CFG = REPO_ROOT / "configs" / "portal" / "infra-map.json"
PORTAL_DASHBOARDS_DIR = REPO_ROOT / "configs" / "monitoring" / "grafana" / "dashboards"
PORTAL_DASHBOARD_FILES = (
    "storage-throughput.json",
    "cluster-overview.json",
)
ARCHIVE_PORTAL_SRV = REPO_ROOT / "configs" / "archive-portal" / "app" / "server.py"
ARCHIVE_PORTAL_COMPOSE = REPO_ROOT / "configs" / "archive-portal" / "docker-compose.yml"
DOCS_DIR = REPO_ROOT / "docs"
PORTAL_DOCS_BUILDER = REPO_ROOT / "scripts" / "build-portal-docs.py"
PORTAL_DOCS_REMOTE_DIR = "/var/www/ood/public/docs"
PORTAL_ENGINE_REMOTE_DIR = "/opt/opl-ops-portal"

OOD_HOST_REGEX_PLACEHOLDER = "__OOD_COMPUTE_HOST_REGEX__"
OOD_DEX_BIND_PW_PLACEHOLDER = "__OOD_DEX_LDAP_BIND_PW__"
OOD_OIDC_PASSPHRASE_PLACEHOLDER = "__OOD_OIDC_CRYPTO_PASSPHRASE__"
_RAW_INTERNAL_DNS = str((_CLUSTER_CFG.get("domain") or {}).get("internalDnsDomain") or "cluster.example.test").strip().lstrip(".")
INTERNAL_DOMAIN_SUFFIX = f".{_RAW_INTERNAL_DNS}"
PORTAL_SERVERNAME = str((_CLUSTER_CFG.get("domain") or {}).get("publicHostname") or "hpc.example.test").strip()

_OOD_APP_PREFIX = (
    f"bc_{_CLUSTER_ID}"
    if (OOD_DIR / "apps" / f"bc_{_CLUSTER_ID}_rstudio").is_dir()
    else ("bc_opl" if (OOD_DIR / "apps" / "bc_opl_rstudio").is_dir() else "bc_opl-cluster")
)
_OOD_DASHBOARD_MENU_FILE = (
    f"{_CLUSTER_ID}.yml"
    if (OOD_DIR / "ondemand.d" / f"{_CLUSTER_ID}.yml").is_file()
    else ("opl.yml" if (OOD_DIR / "ondemand.d" / "opl.yml").is_file() else "opl-cluster.yml")
)
REQUIRED_OOD_APPS = [
    f"{_OOD_APP_PREFIX}_rstudio",
    f"{_OOD_APP_PREFIX}_jupyter",
    f"{_OOD_APP_PREFIX}_vscode",
]

USER_ENV_TOOLS = (
    "opl-shell",
    "opl-attach",
    "opl-jobs",
    "opl-dev",
    "opl-files",
    "opl-pack",
    "opl-sqsh",
)

ALL_COMPONENTS = (
    "pool-map",
    "ood-core",
    "ood-initializers",
    "ood-clusters",
    "ood-widgets",
    "ood-apps",
    "portal-docs",
    "user-env",
    "portal-api",
)
COMPUTE_COMPONENTS = {"pool-map", "user-env"}


def parse_components(raw: str) -> Set[str]:
    cleaned = (raw or "").strip()
    if not cleaned or cleaned.lower() == "all":
        return set(ALL_COMPONENTS)
    selected: Set[str] = set()
    invalid: List[str] = []
    for part in cleaned.split(","):
        item = part.strip()
        if not item:
            continue
        if item not in ALL_COMPONENTS:
            invalid.append(item)
        else:
            selected.add(item)
    if invalid:
        raise ValueError(f"Unknown component(s): {', '.join(invalid)} (valid: {', '.join(ALL_COMPONENTS)})")
    if not selected:
        raise ValueError("Empty --only component selection")
    return selected


def verify_checkout_freshness_for_apply(
    repo_root: Path,
    allow_stale: bool = False,
    fetch_remote: bool = True,
) -> None:
    """Fail-closed guard refusing --apply when HEAD does not contain origin/main.

    Prevents concurrent un-rebased feature worktrees from rolling back already-merged
    portal docs, OOD views, or edge configs on edge-01.
    """
    git_bin = shutil.which("git")
    if not git_bin:
        return
    inside = subprocess.run(
        [git_bin, "-C", str(repo_root), "rev-parse", "--is-inside-work-tree"],
        capture_output=True,
        text=True,
    )
    if inside.returncode != 0:
        return
    if fetch_remote:
        try:
            subprocess.run(
                [git_bin, "-C", str(repo_root), "fetch", "--quiet", "origin", "main"],
                capture_output=True,
                text=True,
                timeout=6,
            )
        except (subprocess.TimeoutExpired, OSError):
            pass
    origin_ref = "refs/remotes/origin/main"
    ref_chk = subprocess.run(
        [git_bin, "-C", str(repo_root), "rev-parse", "--verify", "--quiet", origin_ref],
        capture_output=True,
        text=True,
    )
    if ref_chk.returncode != 0:
        return
    anc_chk = subprocess.run(
        [git_bin, "-C", str(repo_root), "merge-base", "--is-ancestor", origin_ref, "HEAD"],
        capture_output=True,
        text=True,
    )
    if anc_chk.returncode == 0:
        return
    if anc_chk.returncode != 1:
        raise RuntimeError(
            f"Unable to verify git ancestry against {origin_ref}: {anc_chk.stderr.strip() or anc_chk.returncode}"
        )
    head_sha = subprocess.run(
        [git_bin, "-C", str(repo_root), "rev-parse", "--short", "HEAD"],
        capture_output=True,
        text=True,
    ).stdout.strip() or "HEAD"
    origin_sha = ref_chk.stdout.strip()[:7]
    behind_cnt = subprocess.run(
        [git_bin, "-C", str(repo_root), "rev-list", "--count", f"HEAD..{origin_ref}"],
        capture_output=True,
        text=True,
    ).stdout.strip() or "?"
    msg = (
        f"Refusing --apply from stale git checkout: HEAD ({head_sha}) is behind origin/main ({origin_sha}) "
        f"by {behind_cnt} commit(s). Rebase onto origin/main first so live portal/docs changes are not rolled back "
        f"(or pass --allow-stale-checkout for an intentional rollback)."
    )
    if allow_stale:
        print(f"[WARN] {msg}", file=sys.stderr)
        return
    raise RuntimeError(msg)


OOD_USER_MAP_CMD_REMOTE = "/usr/local/sbin/ood-user-map.py"
OOD_IDENTITY_MAP_REMOTE = "/etc/opl-ood-identity-map.json"
OOD_LUA_DIR_REMOTE = "/etc/ood/config/lua"
OOD_DEX_WEB_REMOTE_DIR = "/var/www/ood/dex-web"
OOD_SHELL_VIEWS_REMOTE_DIR = "/var/www/ood/apps/sys/shell/views"
REQUIRED_OOD_LUA_FILES = ("pun_proxy.lua", "nginx.lua", "node_proxy.lua", "logger.lua")
REQUIRED_DEX_TEMPLATES = ("approval.html", "error.html", "footer.html", "header.html", "login.html", "password.html")
OIDC_PASS_RE = re.compile(r'^OIDCCryptoPassphrase\s+"?([^"\s]+)"?\Z')


def _identity_map_path() -> Path:
    return REPO_ROOT / "inventory" / "ood-identity-map.json"


def _user_map_script_path() -> Path:
    return OOD_DIR / "ood-user-map.py"


def _lua_dir_path() -> Path:
    return OOD_DIR / "lua"


def load_cluster_topology() -> Tuple[Tuple[str, str], List[Tuple[str, str]], List[str]]:
    """Loads authoritative edge host, enabled Slurm/OOD compute hosts, and non-compute host IDs from inventory SSOT."""
    with open(COMPUTE_ASSET_METADATA_PATH, "r", encoding="utf-8") as f:
        alias_cfg = json.load(f)

    targets = alias_cfg.get("computeTargets") or []
    edge_host: Optional[Tuple[str, str]] = None
    compute_hosts: List[Tuple[str, str]] = []
    disabled_ids = set()
    for item in targets:
        nid = (item.get("id") or "").strip()
        ip = (item.get("ip") or "").strip()
        if not nid or not ip:
            raise ValueError(f"Malformed computeTarget entry in {COMPUTE_ASSET_METADATA_PATH}: {item!r}")
        if nid == EDGE_HOST_ID:
            edge_host = (nid, ip)
        elif item.get("enabled", True):
            compute_hosts.append((nid, ip))
        else:
            disabled_ids.add(nid)

    if edge_host is None:
        raise ValueError(f"Missing {EDGE_HOST_ID} edge target in {COMPUTE_ASSET_METADATA_PATH}")
    if not compute_hosts:
        raise ValueError(f"No enabled computeTargets found in {COMPUTE_ASSET_METADATA_PATH}")

    compute_id_set = {nid for nid, _ in compute_hosts}
    csv_compute_ips: Dict[str, str] = {}
    non_compute_ids: List[str] = []
    with open(SERVER_SPECS_CSV_PATH, "r", encoding="utf-8-sig", newline="") as cf:
        reader = csv.DictReader(cf)
        for row in reader:
            uid = (row.get("UnifiedName") or "").strip()
            bip = (row.get("业务IP") or "").strip()
            if not uid:
                continue
            if uid == edge_host[0] and bip != edge_host[1]:
                raise ValueError(f"Edge IP mismatch for {uid} in {SERVER_SPECS_CSV_PATH.name}")
            if uid in compute_id_set or uid.startswith(("cpu-", "ai-", "gpu-")):
                if uid != edge_host[0] and uid not in disabled_ids:
                    csv_compute_ips[uid] = bip
            if uid not in compute_id_set:
                non_compute_ids.append(uid)

    if edge_host[0] not in non_compute_ids:
        raise ValueError(f"Missing edge host in {SERVER_SPECS_CSV_PATH.name}")
    if set(csv_compute_ips.keys()) != compute_id_set:
        diff = set(csv_compute_ips.keys()) ^ compute_id_set
        raise ValueError(
            f"Compute node mismatch between {COMPUTE_ASSET_METADATA_PATH.name} and {SERVER_SPECS_CSV_PATH.name}: {sorted(diff)}"
        )
    for nid, ip in compute_hosts:
        if csv_compute_ips.get(nid) != ip:
            raise ValueError(
                f"IP mismatch for {nid}: {COMPUTE_ASSET_METADATA_PATH.name}={ip} vs {SERVER_SPECS_CSV_PATH.name}={csv_compute_ips.get(nid)}"
            )

    compute_hosts_sorted = sorted(compute_hosts, key=lambda x: x[0])
    return edge_host, compute_hosts_sorted, sorted(set(non_compute_ids))


def build_authoritative_host_regex(compute_ids: Sequence[str], yaml_escaped: bool = False) -> str:
    cleaned = sorted({str(x).strip() for x in compute_ids if str(x).strip()})
    if not cleaned:
        raise ValueError("Cannot build host_regex from empty compute_ids")
    for nid in cleaned:
        if not re.fullmatch(r"[a-z0-9][a-z0-9-]*", nid):
            raise ValueError(f"Unsafe node identifier in inventory: {nid!r}")
    esc_dot = "\\\\." if yaml_escaped else "\\."
    suffix = INTERNAL_DOMAIN_SUFFIX.replace(".", esc_dot)
    return f"({'|'.join(cleaned)})({suffix})?"


def render_ood_portal_template(compute_ids: Sequence[str]) -> str:
    raw_tpl = OOD_PORTAL_TPL_PATH.read_text(encoding="utf-8")
    if OOD_HOST_REGEX_PLACEHOLDER not in raw_tpl:
        raise ValueError(f"Missing {OOD_HOST_REGEX_PLACEHOLDER} in {OOD_PORTAL_TPL_PATH}")
    if OOD_OIDC_PASSPHRASE_PLACEHOLDER not in raw_tpl:
        raise ValueError(f"Missing secret placeholders in {OOD_PORTAL_TPL_PATH}")
    host_re_yaml = build_authoritative_host_regex(compute_ids, yaml_escaped=True)
    return raw_tpl.replace(OOD_HOST_REGEX_PLACEHOLDER, host_re_yaml)


def parse_yaml_mapping(raw_text: str) -> Dict[str, Any]:
    """Structurally parses YAML into a Python dict using PyYAML or Ruby stdlib Psych (libyaml)."""
    if not isinstance(raw_text, str) or not raw_text.strip():
        raise ValueError("YAML content is empty")
    try:
        import yaml  # type: ignore

        parsed = yaml.safe_load(raw_text)
    except ImportError:
        ruby_bin = shutil.which("ruby")
        if not ruby_bin:
            raise RuntimeError("Neither PyYAML nor ruby stdlib YAML parser is available")
        res = subprocess.run(
            [
                ruby_bin,
                "-ryaml",
                "-rjson",
                "-e",
                "obj = YAML.safe_load(STDIN.read, permitted_classes: [], aliases: false); puts JSON.generate(obj)",
            ],
            input=raw_text,
            capture_output=True,
            text=True,
        )
        if res.returncode != 0:
            raise ValueError(f"YAML syntax error: {res.stderr.strip()}")
        parsed = json.loads(res.stdout)
    except Exception as exc:
        raise ValueError(f"YAML parse error: {exc}") from exc

    if not isinstance(parsed, dict):
        raise ValueError(f"Expected YAML mapping at top level, got {type(parsed).__name__}")
    return parsed


_LUA_CLI_SNIPPET = r"""
if _VERSION ~= "Lua 5.4" then
  io.stderr:write("Expected Lua 5.4, got " .. _VERSION)
  os.exit(2)
end
local pat, subj = arg[1], arg[2]
local ok, res = pcall(string.match, subj, pat)
if not ok then
  io.stderr:write(tostring(res))
  os.exit(2)
end
if res == nil then
  os.exit(3)
end
io.stdout:write(tostring(res))
"""


def lua_string_match(pattern: str, subject: str) -> Tuple[Optional[str], str]:
    """Use the same Lua version as mod_lua. '-' is arg[0]; the two inputs are data."""
    cli = shutil.which("lua5.4") or shutil.which("lua")
    if not cli:
        raise ValueError("Lua 5.4 CLI required: install lua5.4 or put Lua 5.4 on PATH")
    proc = subprocess.run(
        [cli, "-E", "-", pattern, subject], input=_LUA_CLI_SNIPPET,
        capture_output=True, text=True, timeout=5,
    )
    if proc.returncode == 0:
        return proc.stdout, "lua5.4-cli"
    if proc.returncode == 3:
        return None, "lua5.4-cli"
    raise ValueError(f"Lua runtime error ({os.path.basename(cli)}): {proc.stderr.strip()}")


def validate_lua_user_map_match(pattern: str) -> str:
    """Validates OOD user_map_match behavior across canonical usernames, @REALM principals, and negative inputs."""
    if not isinstance(pattern, str) or not pattern.strip():
        raise ValueError("Missing or empty user_map_match")
    raw = pattern.strip()
    lower_mode = False
    pat = raw
    if pat.endswith(":lower"):
        pat = pat[: -len(":lower")]
        lower_mode = True
    if not pat:
        raise ValueError(f"Empty Lua pattern in user_map_match: {raw!r}")

    positive_vectors = [
        ("alice", "alice"),
        ("alice@example.org", "alice"),
        ("coadminfull", "coadminfull"),
        ("coadminfull@OPL_CLUSTER.INTERNAL", "coadminfull"),
        ("user.name_01-a@example.test", "user.name_01-a"),
    ]
    negative_vectors = [
        "",
        "@OPL_CLUSTER.INTERNAL",
        "@example.org",
    ]
    backend_used = ""
    for subj, expected in positive_vectors:
        matched, backend_used = lua_string_match(pat, subj)
        if matched is not None and lower_mode:
            matched = matched.lower()
        if matched != expected:
            raise ValueError(
                f"user_map_match {raw!r} failed on {subj!r}: expected {expected!r}, got {matched!r} ({backend_used})"
            )
    for bad_subj in negative_vectors:
        matched, backend_used = lua_string_match(pat, bad_subj)
        if matched:
            raise ValueError(
                f"user_map_match {raw!r} unexpectedly matched invalid username {bad_subj!r} -> {matched!r} ({backend_used})"
            )
    return backend_used


def validate_ood_host_regex(
    host_regex: str,
    compute_ids: Sequence[str],
    non_compute_ids: Sequence[str],
) -> None:
    """Validates Apache <LocationMatch> PCRE host_regex against authoritative compute & non-compute inventories."""
    if not isinstance(host_regex, str) or not host_regex.strip():
        raise ValueError("Missing or empty host_regex")
    try:
        compiled = re.compile(rf"^(?:{host_regex})\Z")
    except re.error as exc:
        raise ValueError(f"Invalid PCRE host_regex {host_regex!r}: {exc}") from exc

    expected_set = sorted({str(x).strip() for x in compute_ids if str(x).strip()})
    if not expected_set:
        raise ValueError("Empty expected compute node inventory")

    for nid in expected_set:
        for candidate in (nid, f"{nid}{INTERNAL_DOMAIN_SUFFIX}"):
            if not compiled.fullmatch(candidate):
                raise ValueError(f"host_regex {host_regex!r} fails to match authoritative compute node {candidate!r}")

    reject_candidates = set(non_compute_ids) - set(expected_set)
    sample_nid = expected_set[0]
    reject_candidates.update(
        {
            "",
            "localhost",
            "127.0.0.1",
            "192.0.2.29",
            "gpu-ws-99",
            "cpu-node-99",
            "cpu-bigmem-00",
            f"{sample_nid}.evil.example",
            f"prefix-{sample_nid}",
            f"{sample_nid}-extra",
        }
    )
    for bad in sorted(reject_candidates):
        if compiled.fullmatch(bad):
            raise ValueError(f"host_regex {host_regex!r} must NOT match unauthorized/non-compute host {bad!r}")


def _extract_directive_oidc_passphrase(cfg: Dict[str, Any]) -> Optional[str]:
    directives = cfg.get("custom_vhost_directives")
    if not isinstance(directives, list):
        return None
    for item in directives:
        if isinstance(item, str):
            match = OIDC_PASS_RE.fullmatch(item.strip())
            if match:
                return match.group(1)
    return None


def _extract_portal_secrets_or_validate(
    cfg: Dict[str, Any],
    allow_placeholders: bool,
) -> Tuple[Optional[str], str]:
    bind_pw: Optional[str] = None
    dex = cfg.get("dex")
    if dex is not False:
        if not isinstance(dex, dict):
            raise ValueError("Expected 'dex: false' or valid 'dex' mapping in ood_portal.yml")
        connectors = dex.get("connectors")
        if not isinstance(connectors, list) or not connectors or not isinstance(connectors[0], dict):
            raise ValueError("Missing 'dex.connectors[0]' in ood_portal.yml")
        conn_cfg = connectors[0].get("config")
        if not isinstance(conn_cfg, dict):
            raise ValueError("Missing 'dex.connectors[0].config' in ood_portal.yml")
        bind_pw = conn_cfg.get("bindPW")
        if not isinstance(bind_pw, str) or not bind_pw.strip():
            raise ValueError("Missing or empty dex.connectors[0].config.bindPW")
        if allow_placeholders and bind_pw != OOD_DEX_BIND_PW_PLACEHOLDER:
            raise ValueError("Expected redacted OOD bindPW placeholder")
        if not allow_placeholders and (bind_pw.strip() == OOD_DEX_BIND_PW_PLACEHOLDER or "__OOD_" in bind_pw):
            raise ValueError("Unreplaced placeholder in dex.connectors[0].config.bindPW")

    oidc_pw = _extract_directive_oidc_passphrase(cfg)
    if oidc_pw is None:
        oidc_pw = cfg.get("oidc_crypto_passphrase")
    if not isinstance(oidc_pw, str) or not oidc_pw.strip():
        raise ValueError("Missing or empty oidc_crypto_passphrase / OIDCCryptoPassphrase")
    if allow_placeholders and oidc_pw != OOD_OIDC_PASSPHRASE_PLACEHOLDER:
        raise ValueError("Expected redacted OOD OIDC passphrase placeholder")
    if not allow_placeholders:
        if oidc_pw.strip() == OOD_OIDC_PASSPHRASE_PLACEHOLDER or "__OOD_" in oidc_pw:
            raise ValueError("Unreplaced placeholder in oidc_crypto_passphrase")
    return bind_pw, oidc_pw


def normalize_ood_portal_cfg_for_compare(cfg: Dict[str, Any]) -> Dict[str, Any]:
    norm = copy.deepcopy(cfg)
    if isinstance(norm.get("dex"), dict):
        conns = norm["dex"].get("connectors")
        if isinstance(conns, list) and conns and isinstance(conns[0], dict) and isinstance(conns[0].get("config"), dict):
            conns[0]["config"]["bindPW"] = OOD_DEX_BIND_PW_PLACEHOLDER
    if "oidc_crypto_passphrase" in norm:
        norm["oidc_crypto_passphrase"] = OOD_OIDC_PASSPHRASE_PLACEHOLDER
    directives = norm.get("custom_vhost_directives")
    if isinstance(directives, list):
        norm["custom_vhost_directives"] = [
            f'OIDCCryptoPassphrase "{OOD_OIDC_PASSPHRASE_PLACEHOLDER}"'
            if isinstance(item, str) and OIDC_PASS_RE.fullmatch(item.strip())
            else item
            for item in directives
        ]
    return norm


def validate_ood_portal_config(
    cfg: Any,
    compute_ids: Sequence[str],
    non_compute_ids: Sequence[str],
    expected_template_cfg: Optional[Dict[str, Any]] = None,
    allow_placeholders: bool = False,
) -> Tuple[List[str], str]:
    """Structurally validates parsed ood_portal.yml and returns (drift_reasons, lua_backend_used)."""
    if not isinstance(cfg, dict) or not cfg:
        return ["ood_portal.yml:invalid_or_empty_yaml"], "none"

    reasons: List[str] = []
    lua_backend = "none"

    # 1. Secrets presence
    try:
        _extract_portal_secrets_or_validate(cfg, allow_placeholders=allow_placeholders)
    except ValueError as exc:
        reasons.append(f"ood_portal.yml:secrets({exc})")

    # 2. user_map_cmd / user_map_match
    raw_umc = cfg.get("user_map_cmd")
    raw_umm = cfg.get("user_map_match")
    if raw_umc is not None:
        if raw_umc != OOD_USER_MAP_CMD_REMOTE:
            reasons.append(f"ood_portal.yml:user_map_cmd(unexpected={raw_umc!r})")
        elif not _user_map_script_path().is_file() or not _identity_map_path().is_file():
            reasons.append("ood_portal.yml:user_map_cmd(missing_local_ssot)")
        else:
            lua_backend = "user_map_cmd"
        if raw_umm is not None:
            reasons.append("ood_portal.yml:user_map_match(unexpected_when_user_map_cmd_set)")
    elif raw_umm is not None:
        try:
            lua_backend = validate_lua_user_map_match(raw_umm)
        except ValueError as exc:
            reasons.append(f"ood_portal.yml:user_map_match({exc})")
    else:
        reasons.append("ood_portal.yml:user_map_cmd(missing)")

    # 3. host_regex against authoritative inventory
    raw_hre = cfg.get("host_regex")
    try:
        validate_ood_host_regex(raw_hre, compute_ids, non_compute_ids)
    except ValueError as exc:
        reasons.append(f"ood_portal.yml:host_regex({exc})")

    # 4. OIDCDefaultURL and multi-IdP directives check
    servername = str(cfg.get("servername") or "").strip()
    default_path = "/pun/sys/dashboard" if cfg.get("root_uri") is False else "/"
    expected_default_url = f"https://{servername}{default_path}" if servername else ""
    directives = [str(d).strip() for d in (cfg.get("custom_vhost_directives") or []) if isinstance(d, str)]
    oidc_settings = cfg.get("oidc_settings")
    has_directive_default = (
        f'OIDCDefaultURL "{expected_default_url}"' in directives
        or f"OIDCDefaultURL {expected_default_url}" in directives
    )
    has_settings_default = isinstance(oidc_settings, dict) and oidc_settings.get("OIDCDefaultURL") == expected_default_url
    if not servername or not (has_directive_default or has_settings_default):
        reasons.append("ood_portal.yml:OIDCDefaultURL")
    if cfg.get("dex") is False:
        if cfg.get("lua_root") != OOD_LUA_DIR_REMOTE:
            reasons.append(f"ood_portal.yml:lua_root(expected={OOD_LUA_DIR_REMOTE!r}, got={cfg.get('lua_root')!r})")
        expected_logout = f"/oidc?logout=https%3A%2F%2F{servername}" if servername else ""
        if not servername or cfg.get("logout_redirect") != expected_logout:
            reasons.append("ood_portal.yml:logout_redirect")
        required_directives = {
            'OIDCMetadataDir "/etc/apache2/oidc-metadata"',
            'OIDCOutgoingProxy "http://127.0.0.1:7890"',
            f'OIDCDiscoverURL "https://{servername}/login/"',
            "OIDCCacheType file",
            'OIDCCacheDir "/var/cache/apache2/mod_auth_openidc"',
            "OIDCSessionType server-cache:persistent",
            "OIDCSessionInactivityTimeout 2592000",
            "OIDCSessionMaxDuration 2592000",
            "ProxyPass /dex http://localhost:5556/dex",
        }
        if cfg.get("root_uri") is False:
            required_directives.update(
                {
                    'AliasMatch "^/$" "/var/www/ood/public/home/index.html"',
                    'Alias "/favicon.ico" "/var/www/ood/public/favicon.ico"',
                    'Alias "/apple-touch-icon.png" "/var/www/ood/public/apple-touch-icon.png"',
                    'ProxyPassMatch "^/public-api/(overview)$" "http://127.0.0.1:18080/api/public-$1"',
                }
            )
        missing_dirs = sorted(required_directives - set(directives))
        if missing_dirs:
            reasons.append(f"ood_portal.yml:multi_idp_directives({','.join(missing_dirs)})")

    # 5. Full SSOT structural comparison against rendered template
    if expected_template_cfg is not None:
        actual_norm = normalize_ood_portal_cfg_for_compare(cfg)
        expected_norm = normalize_ood_portal_cfg_for_compare(expected_template_cfg)
        for key in sorted(set(actual_norm.keys()) | set(expected_norm.keys())):
            if actual_norm.get(key) != expected_norm.get(key):
                tag = f"ood_portal.yml:{key}"
                if not any(r.startswith(tag) for r in reasons):
                    reasons.append(tag)

    return reasons, lua_backend


def load_primary_pools_map() -> Tuple[str, Dict[str, str]]:
    with open(MANAGED_ACCOUNTS_PATH, "r", encoding="utf-8") as f:
        data = json.load(f)
    accounts = data.get("accounts") or []
    mapping: Dict[str, str] = {}
    lines = ["# Managed by scripts/sync-ood-portal.py (DO NOT EDIT MANUALLY)"]
    for acc in accounts:
        user = (acc.get("username") or "").strip()
        pool = (acc.get("primaryPool") or "").strip()
        if not user:
            raise ValueError("Found empty username in managed-accounts.json")
        if pool not in _WARM_POOL_IDS:
            raise ValueError(f"Invalid or missing primaryPool '{pool}' for user '{user}'")
        mapping[user] = pool
        lines.append(f"{user} {pool}")
    return "\n".join(lines) + "\n", mapping


def sha256_bytes(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def _load_portal_docs_builder():
    cand = PORTAL_DOCS_BUILDER if PORTAL_DOCS_BUILDER.is_file() else (Path(__file__).resolve().parent / "build_portal_docs.py")
    spec = importlib.util.spec_from_file_location("build_portal_docs", cand)
    if spec is None or spec.loader is None:
        raise ImportError(f"Unable to load portal docs builder: {PORTAL_DOCS_BUILDER}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class PortalCards(HTMLParser):
    def __init__(self):
        super().__init__()
        self.portal_hrefs: List[str] = []
        self.tutorial_hrefs: List[str] = []

    def handle_starttag(self, tag, attrs):
        attr = dict(attrs)
        if tag != "a":
            return
        classes = (attr.get("class") or "").split()
        href = attr.get("href") or ""
        if "portal-card" in classes:
            self.portal_hrefs.append(href)
        if "tutorial-card" in classes:
            self.tutorial_hrefs.append(href)


def validate_portal_cards(index_html: str) -> None:
    """Check published destinations and all 10 scenario tutorials against the dashboard SSOT."""
    builder = _load_portal_docs_builder()
    ondemand_yml = OOD_DIR / "ondemand.d/opl-cluster.yml"
    if not ondemand_yml.is_file():
        return
    menu = parse_yaml_mapping(ondemand_yml.read_text(encoding="utf-8"))
    apps = {f"sys/{app}" for app in REQUIRED_OOD_APPS}
    if not apps.issubset(menu["pinned_apps"]):
        raise ValueError("Missing daily application in dashboard pinned_apps")
    services = {
        link["url"]
        for group in menu["nav_bar"]
        if isinstance(group, dict) and group.get("title") == "集群服务"
        for link in group["links"]
    }
    expected_portal = services | {"/"} | {
        f"/pun/sys/dashboard/batch_connect/{app}/session_contexts/new" for app in apps
    }
    expected_tutorials = {spec["stem"] + ".html" for spec in builder.TUTORIAL_SPECS}
    cards = PortalCards()
    cards.feed(index_html)
    cards.close()
    if len(cards.portal_hrefs) != len(expected_portal) or set(cards.portal_hrefs) != expected_portal:
        raise ValueError(f"Daily portal cards missing, duplicated or inconsistent: {set(cards.portal_hrefs) ^ expected_portal}")
    if len(cards.tutorial_hrefs) != len(expected_tutorials) or set(cards.tutorial_hrefs) != expected_tutorials:
        raise ValueError(
            f"Scenario tutorial cards missing, duplicated or inconsistent: {set(cards.tutorial_hrefs) ^ expected_tutorials}"
        )


def build_portal_docs_files() -> Dict[str, bytes]:
    builder = _load_portal_docs_builder()
    files: Dict[str, bytes] = {}
    with tempfile.TemporaryDirectory() as td:
        built = builder.build_site(str(DOCS_DIR), td)
        for rel in sorted(built):
            files[rel] = (Path(td) / rel).read_bytes()
    validate_portal_cards(files["index.html"].decode("utf-8"))
    return files


def resolve_portal_engine_files() -> Dict[str, bytes]:
    env_root = os.environ.get("OPL_OPS_PORTAL_ROOT")
    candidates: List[Path] = []
    if env_root:
        candidates.append(Path(env_root).expanduser().resolve())
    candidates.extend(
        [
            (REPO_ROOT.parent / "app" / "opl-ops-portal").resolve(),
            (REPO_ROOT.parent / "opl-ops-portal").resolve(),
        ]
    )
    engine_root = None
    for cand in candidates:
        if (cand / "opl_ops_portal" / "__init__.py").is_file() and (cand / "web" / "index.html").is_file():
            engine_root = cand
            break
    if engine_root is None:
        return {}
    files: Dict[str, bytes] = {}
    for sub in ("opl_ops_portal", "web"):
        sub_dir = engine_root / sub
        for cur, dirnames, filenames in os.walk(sub_dir):
            dirnames[:] = sorted(d for d in dirnames if d != "__pycache__" and not d.startswith("."))
            for fn in sorted(filenames):
                if fn.startswith(".") or fn.endswith((".pyc", ".pyo")):
                    continue
                full = Path(cur) / fn
                rel = full.relative_to(engine_root).as_posix()
                files[rel] = full.read_bytes()
    return files


def evaluate_edge_dry_run(
    probe_stdout: str,
    expected_hashes: Dict[str, str],
    check_ood_portal: bool,
    expected_portal_tpl_cfg: Optional[Dict[str, Any]],
    compute_ids: Sequence[str],
    non_compute_ids: Sequence[str],
) -> Tuple[bool, List[str]]:
    """Fail-Closed evaluator for edge-01 dry-run output (unit-tested against missing/broken remote states)."""
    sha_lines: List[str] = []
    portal_status: Optional[str] = None
    portal_redacted_json: Optional[str] = None
    apache_conf_sync: Optional[str] = None
    dex_frontend_sync: Optional[str] = None

    in_meta = False
    for line in (probe_stdout or "").splitlines():
        stripped = line.strip()
        if stripped == "__OOD_PORTAL_META__":
            in_meta = True
            continue
        if not in_meta:
            sha_lines.append(line)
        else:
            if stripped.startswith("OOD_PORTAL_STATUS="):
                portal_status = stripped.split("=", 1)[1]
            elif stripped.startswith("OOD_PORTAL_REDACTED_JSON="):
                portal_redacted_json = stripped.split("=", 1)[1]
            elif stripped.startswith("OOD_APACHE_CONF_SYNC="):
                apache_conf_sync = stripped.split("=", 1)[1]
            elif stripped.startswith("OOD_DEX_FRONTEND_SYNC="):
                dex_frontend_sync = stripped.split("=", 1)[1]

    actual_hashes: Dict[str, str] = {}
    for line in sha_lines:
        parts = line.strip().split(None, 1)
        if len(parts) == 2:
            actual_hashes[parts[1]] = parts[0]

    drifted: List[str] = [os.path.basename(k) for k, v in expected_hashes.items() if actual_hashes.get(k) != v]

    if check_ood_portal:
        if portal_status != "OK" or not portal_redacted_json:
            reason = portal_status or "missing_probe_output"
            drifted.append(f"ood_portal.yml({reason})")
        else:
            try:
                remote_cfg = json.loads(portal_redacted_json)
            except Exception:
                drifted.append("ood_portal.yml(invalid_probe_json)")
            else:
                portal_reasons, _ = validate_ood_portal_config(
                    remote_cfg,
                    compute_ids=compute_ids,
                    non_compute_ids=non_compute_ids,
                    expected_template_cfg=expected_portal_tpl_cfg,
                    allow_placeholders=True,
                )
                drifted.extend(portal_reasons)
        if apache_conf_sync != "OK":
            drifted.append(f"ood-portal.conf({apache_conf_sync or 'unverified'})")
        if dex_frontend_sync != "OK":
            drifted.append(f"dex-config.yaml({dex_frontend_sync or 'unverified'})")

    return (len(drifted) == 0), drifted


def validate_rstudio_ood_app_ssot(portal: str) -> None:
    """Validates RStudio OOD Batch Connect SSOT auth, CSRF cookie path alignment, and reverse-proxy security."""
    rs_dir = OOD_DIR / "apps" / f"{_OOD_APP_PREFIX}_rstudio"
    before_sh = (rs_dir / "template" / "before.sh.erb").read_text(encoding="utf-8")
    submit_erb = (rs_dir / "submit.yml.erb").read_text(encoding="utf-8")
    script_erb = (rs_dir / "template" / "script.sh.erb").read_text(encoding="utf-8")

    # 1. submit.yml.erb must persist both rstudio_user and csrf_token in conn_params
    rendered_submit = submit_erb.replace("<%= num_cores.to_i %>", "4").replace("<%= mem_gb.to_i %>", "16")
    if shutil.which("ruby"):
        rb_eval = (
            "require 'erb'; "
            "b1 = binding; b1.local_variable_set(:num_cores, 4); b1.local_variable_set(:mem_gb, 16); "
            "out1 = ERB.new(File.read(ARGV[0]), trim_mode: '-').result(b1); "
            "b2 = binding; b2.local_variable_set(:num_cores, 4); b2.local_variable_set(:mem_gb, 16); b2.local_variable_set(:qos_mode, 'debug'); "
            "out2 = ERB.new(File.read(ARGV[0]), trim_mode: '-').result(b2); "
            "abort('missing --qos debug') unless out2.include?('debug'); "
            "puts out1"
        )
        res_erb = subprocess.run(
            ["ruby", "-e", rb_eval, str(rs_dir / "submit.yml.erb")],
            capture_output=True,
            text=True,
            check=True,
        )
        rendered_submit = res_erb.stdout
    submit_cfg = parse_yaml_mapping(rendered_submit)
    conn_params = (submit_cfg.get("batch_connect") or {}).get("conn_params") or []
    for req_param in ("rstudio_user", "csrf_token"):
        if req_param not in conn_params:
            raise ValueError(f"RStudio submit.yml.erb missing '{req_param}' in batch_connect.conn_params")

    # 2. before.sh.erb must generate and export csrf_token once per job
    if "csrf_token=" not in before_sh or "export csrf_token" not in before_sh:
        raise ValueError("RStudio template/before.sh.erb must generate and export immutable csrf_token")

    # 3. Render the real connection view and exercise its delegated submit handler.
    subprocess.run(["node", str(REPO_ROOT / "scripts/test-rstudio-connection.js")], check=True)

    # 4. script.sh.erb must keep auth & origin checks enabled (--auth-none=0, www-enable-origin-check=1) and stream logs to stderr
    if "--auth-none=0" not in script_erb or "--auth-none=1" in script_erb:
        raise ValueError("RStudio template/script.sh.erb must keep --auth-none=0 security check enabled")
    for must_token in (
        "www-enable-origin-check=1",
        f"www-allow-origin={portal}",
        "www-same-site=lax",
        "logger-type=stderr",
        "warn-syslog=0",
        ":/var/log/rstudio",
        "--config-file=/etc/rstudio/rserver.conf",
    ):
        if must_token not in script_erb:
            raise ValueError(f"RStudio template/script.sh.erb missing required security/logging token: {must_token}")


def run_self_test() -> int:
    """Offline deterministic self-test against the minimal synthetic _selftest_instance fixture."""
    pool_map_text, mapping = load_primary_pools_map()
    assert len(mapping) >= 4, f"Expected >=4 pool mappings, got {len(mapping)}"
    assert "alice pool1p" in pool_map_text and "bob pool2p" in pool_map_text

    # PAM dynamic motd noupdate guard & idempotency
    sample_pam = (
        "session    optional     pam_motd.so  motd=/run/motd.dynamic\n"
        "session    optional     pam_motd.so # [1]\n"
    )
    pam_fixed, pam_chg = ensure_pam_motd_noupdate(sample_pam)
    assert pam_chg and "noupdate" in pam_fixed
    pam_fixed2, pam_chg2 = ensure_pam_motd_noupdate(pam_fixed)
    assert not pam_chg2 and pam_fixed2 == pam_fixed

    src_self = Path(__file__).read_text(encoding="utf-8")
    m_pam = re.search(r"<<'PYPAMMOTD'\n(.*?)\nPYPAMMOTD", src_self, re.S)
    assert m_pam is not None, "PYPAMMOTD heredoc missing"
    compile(m_pam.group(1).replace("\\\\r\\\\n", "\\r\\n"), "<PYPAMMOTD>", "exec")

    # Compute host regex synthesis & fail-closed non-compute rejection
    edge_host, compute_hosts, non_compute_ids = load_cluster_topology()
    compute_ids = [nid for nid, _ in compute_hosts]
    assert len(compute_ids) >= 2 and "edge-01" in non_compute_ids and "ctrl-01" in non_compute_ids
    expected_host_re = build_authoritative_host_regex(compute_ids)
    validate_ood_host_regex(expected_host_re, compute_ids, non_compute_ids)
    try:
        validate_ood_host_regex(".*", compute_ids, non_compute_ids)
    except ValueError:
        pass
    else:
        raise AssertionError("Wildcard host_regex accepting login/control nodes must fail-close")

    # OOD portal template rendering & drift detection
    rendered_tpl_txt = render_ood_portal_template(compute_ids)
    tpl_cfg = parse_yaml_mapping(rendered_tpl_txt)
    assert tpl_cfg.get("host_regex") == expected_host_re

    norm_base = normalize_ood_portal_cfg_for_compare(tpl_cfg)
    ok_clean, dr_clean = evaluate_edge_dry_run(
        "__OOD_PORTAL_META__\n"
        "OOD_PORTAL_STATUS=OK\n"
        f"OOD_PORTAL_REDACTED_JSON={json.dumps(norm_base)}\n"
        "OOD_APACHE_CONF_SYNC=OK\n"
        "OOD_DEX_FRONTEND_SYNC=OK\n",
        expected_hashes={},
        check_ood_portal=True,
        expected_portal_tpl_cfg=tpl_cfg,
        compute_ids=compute_ids,
        non_compute_ids=non_compute_ids,
    )
    # Minimal synthetic template omits full multi-IdP production vhost block -> verify drift detector flags missing directives fail-closed!
    drifted_cfg = dict(norm_base)
    drifted_cfg["host_regex"] = ".*"
    ok_bad_re, dr_bad_re = evaluate_edge_dry_run(
        "__OOD_PORTAL_META__\n"
        "OOD_PORTAL_STATUS=OK\n"
        f"OOD_PORTAL_REDACTED_JSON={json.dumps(drifted_cfg)}\n"
        "OOD_APACHE_CONF_SYNC=DRIFT\n"
        "OOD_DEX_FRONTEND_SYNC=DRIFT\n",
        expected_hashes={},
        check_ood_portal=True,
        expected_portal_tpl_cfg=tpl_cfg,
        compute_ids=compute_ids,
        non_compute_ids=non_compute_ids,
    )
    assert not ok_bad_re and any("ood-portal.conf" in r for r in dr_bad_re) and any("dex-config.yaml" in r for r in dr_bad_re)

    # Validate synthetic infra-map.json topology & unique switch-port cabling
    infra_map_p = REPO_ROOT / "configs" / "portal" / "infra-map.json"
    infra_obj = json.loads(infra_map_p.read_text(encoding="utf-8"))
    assert len(infra_obj.get("racks") or []) >= 1
    assert len(infra_obj.get("switches") or []) >= 2
    assert len(infra_obj.get("nodes") or []) >= 4
    seen_sw_ports = set()
    for nd in infra_obj["nodes"]:
        for lk in nd.get("links") or []:
            for cb in lk.get("cables") or []:
                key = (cb.get("switchId"), cb.get("port"))
                assert key not in seen_sw_ports, f"Duplicate switch port assignment in infra-map.json: {key}"
                seen_sw_ports.add(key)

    # Validate portal docs builder self-test & file output
    builder = _load_portal_docs_builder()
    assert builder.run_self_test(str(DOCS_DIR)) == 0
    portal_docs_files = build_portal_docs_files()
    for must_have in ("index.html", "index.md", "updates.html", "updates.md", "assets/style.css", "assets/docs.js", "assets/search-index.json"):
        assert must_have in portal_docs_files, f"Missing generated portal doc: {must_have}"

    assert parse_components("all") == set(ALL_COMPONENTS)
    try:
        parse_components("invalid-component")
    except ValueError:
        pass
    else:
        raise AssertionError("parse_components should reject invalid component")

    if shutil.which("git"):
        with tempfile.TemporaryDirectory() as git_td:
            gpath = Path(git_td)
            git_env = {
                **os.environ,
                "GIT_AUTHOR_NAME": "test",
                "GIT_AUTHOR_EMAIL": "test@example.test",
                "GIT_COMMITTER_NAME": "test",
                "GIT_COMMITTER_EMAIL": "test@example.test",
            }
            subprocess.run(["git", "init", "-q", str(gpath)], check=True, env=git_env)
            (gpath / "f.txt").write_text("v1\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(gpath), "add", "f.txt"], check=True, env=git_env)
            subprocess.run(["git", "-C", str(gpath), "commit", "-q", "-m", "c1"], check=True, env=git_env)
            c1 = subprocess.run(["git", "-C", str(gpath), "rev-parse", "HEAD"], capture_output=True, text=True, check=True).stdout.strip()
            (gpath / "f.txt").write_text("v2\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(gpath), "commit", "-q", "-am", "c2"], check=True, env=git_env)
            c2 = subprocess.run(["git", "-C", str(gpath), "rev-parse", "HEAD"], capture_output=True, text=True, check=True).stdout.strip()
            subprocess.run(["git", "-C", str(gpath), "update-ref", "refs/remotes/origin/main", c2], check=True, env=git_env)
            verify_checkout_freshness_for_apply(gpath, allow_stale=False, fetch_remote=False)
            subprocess.run(["git", "-C", str(gpath), "checkout", "-q", c1], check=True, env=git_env)
            try:
                verify_checkout_freshness_for_apply(gpath, allow_stale=False, fetch_remote=False)
            except RuntimeError as exc:
                assert "behind origin/main" in str(exc), exc
            else:
                raise AssertionError("Stale checkout behind origin/main must be rejected on --apply")
            verify_checkout_freshness_for_apply(gpath, allow_stale=True, fetch_remote=False)

    p1 = sum(1 for v in mapping.values() if v == "pool1p")
    p2 = sum(1 for v in mapping.values() if v == "pool2p")
    print(
        f"PASS sync-ood-portal self-test: accounts={len(mapping)} (pool1p={p1}, pool2p={p2}), "
        f"compute_nodes={len(compute_ids)}, portal_docs={len(portal_docs_files)}, "
        f"map_sha={sha256_bytes(pool_map_text.encode())[:12]}"
    )
    return 0


def build_edge_bundle(
    pool_map_text: str,
    portal_docs_files: Dict[str, bytes],
    portal_engine_files: Dict[str, bytes],
    components: Set[str],
    compute_ids: Sequence[str],
) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        def add_bytes(arcname: str, data: bytes, mode: int = 0o644):
            ti = tarfile.TarInfo(arcname)
            ti.size = len(data)
            ti.mode = mode
            tf.addfile(ti, io.BytesIO(data))

        if "pool-map" in components:
            add_bytes("opl-primary-pools.map", pool_map_text.encode("utf-8"), 0o644)
        if "ood-core" in components:
            rendered_portal_tpl = render_ood_portal_template(compute_ids).encode("utf-8")
            add_bytes("ood/ood_portal.yml.tpl", rendered_portal_tpl, 0o600)
            id_map_path = _identity_map_path()
            if not id_map_path.is_file():
                raise FileNotFoundError(f"Missing identity map SSOT: {id_map_path}")
            add_bytes("ood/ood-identity-map.json", id_map_path.read_bytes(), 0o644)
        for root, _, files in os.walk(OOD_DIR):
            for fn in files:
                full = Path(root) / fn
                rel = full.relative_to(OOD_DIR).as_posix()
                if rel == "ood_portal.yml.tpl":
                    continue
                keep = (
                    (
                        "ood-core" in components
                        and (
                            rel in ("env", "profile", "nginx_stage.yml", "shell-env", "motd.md", "ood-pun-pre-hook.sh", "ood-user-map.py")
                            or rel.startswith(("announcements.d/", "ondemand.d/", "locales/", "public/", "lua/", "dex-web/", "shell-views/"))
                        )
                    )
                    or ("ood-clusters" in components and rel.startswith("clusters.d/") and rel.endswith(".yml"))
                    or ("ood-initializers" in components and rel.startswith("initializers/"))
                    or ("ood-widgets" in components and rel.startswith("views/"))
                    or ("ood-apps" in components and rel.startswith("apps/"))
                )
                if keep:
                    tf.add(full, arcname=f"ood/{rel}")
        if "user-env" in components:
            for root, _, files in os.walk(USER_ENV_DIR):
                for fn in files:
                    full = Path(root) / fn
                    rel = full.relative_to(USER_ENV_DIR)
                    tf.add(full, arcname=f"user-env/{rel.as_posix()}")
            for rel_s in EDGE_SLICE_FILES:
                tf.add(EDGE_SLICE_DIR / rel_s, arcname=f"edge-guard/{rel_s}")
            tf.add(EDGE_SSHD_GUARD_SRC, arcname="edge-ssh/20-opl-edge-ssh-guard.conf")
            tf.add(EDGE_LOGIN_GUARD_SCRIPT_SRC, arcname="edge-login-guard/opl-edge-login-guard")
            for u in EDGE_LOGIN_GUARD_UNITS:
                tf.add(EDGE_LOGIN_GUARD_UNITS_DIR / u, arcname=f"edge-login-guard/{u}")
            tf.add(EDGE_APPTAINER_WRAPPER_SRC, arcname="edge-guard/bin/apptainer")
        if "portal-api" in components:
            tf.add(PORTAL_EDGE_CFG, arcname="portal/portal.edge.config.json")
            tf.add(PORTAL_CAP_CFG, arcname="portal/capabilities.config.json")
            tf.add(PORTAL_INFRA_CFG, arcname="portal/infra-map.json")
            for dash_fn in PORTAL_DASHBOARD_FILES:
                tf.add(PORTAL_DASHBOARDS_DIR / dash_fn, arcname=f"portal/dashboards/{dash_fn}")
            tf.add(ARCHIVE_PORTAL_SRV, arcname="archive-portal/app/server.py")
            tf.add(ARCHIVE_PORTAL_COMPOSE, arcname="archive-portal/docker-compose.yml")
            for rel, raw in portal_engine_files.items():
                add_bytes(f"portal-engine/{rel}", raw, 0o644)
        if "portal-docs" in components:
            for rel, raw in portal_docs_files.items():
                add_bytes(f"portal-docs/{rel}", raw, 0o644)
    return buf.getvalue()


def build_compute_bundle(pool_map_text: str) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        data = pool_map_text.encode("utf-8")
        ti = tarfile.TarInfo("opl-primary-pools.map")
        ti.size = len(data)
        ti.mode = 0o644
        tf.addfile(ti, io.BytesIO(data))
        for root, _, files in os.walk(USER_ENV_DIR):
            for fn in files:
                full = Path(root) / fn
                rel = full.relative_to(USER_ENV_DIR)
                tf.add(full, arcname=f"user-env/{rel.as_posix()}")
    return buf.getvalue()


def ssh_run(ip: str, script: str, timeout: int = 30) -> subprocess.CompletedProcess[str]:
    import shlex

    ssh_user = os.environ.get("OPL_SYNC_SSH_USER", DEFAULT_SSH_USER).strip() or DEFAULT_SSH_USER
    extra_opts = shlex.split(os.environ.get("OPL_SYNC_SSH_OPTS", ""))
    return subprocess.run(
        [
            "ssh",
            "-o",
            "BatchMode=yes",
            "-o",
            "ConnectTimeout=8",
            "-o",
            "StrictHostKeyChecking=no",
            "-o",
            "UserKnownHostsFile=/dev/null",
            *extra_opts,
            f"{ssh_user}@{ip}",
            "sudo bash -s",
        ],
        input=script,
        capture_output=True,
        text=True,
        timeout=timeout,
    )


def _build_remote_ood_portal_probe_sh() -> str:
    return f"""
echo '__OOD_PORTAL_META__'
python3 - <<'PYPORTALPROBE'
import hashlib, json, os, re
try:
    import yaml
except Exception as e:
    print(f"OOD_PORTAL_STATUS=ERR:no_pyyaml({{e}})")
    raise SystemExit(0)

yml_path = "/etc/ood/config/ood_portal.yml"
if not os.path.isfile(yml_path) or not os.access(yml_path, os.R_OK):
    print("OOD_PORTAL_STATUS=ERR:missing_or_unreadable")
    raise SystemExit(0)

try:
    cfg = yaml.safe_load(open(yml_path, "r", encoding="utf-8").read())
except Exception as e:
    print(f"OOD_PORTAL_STATUS=ERR:invalid_yaml({{type(e).__name__}})")
    raise SystemExit(0)

if not isinstance(cfg, dict):
    print("OOD_PORTAL_STATUS=ERR:non_mapping_yaml")
    raise SystemExit(0)

oidc_pass_re = re.compile(r'^OIDCCryptoPassphrase\\s+"?([^"\\s]+)"?\\Z')
secrets_seen = []

dex = cfg.get("dex")
if dex is not False:
    try:
        bind_pw = dex["connectors"][0]["config"]["bindPW"]
    except Exception:
        print("OOD_PORTAL_STATUS=ERR:missing_secret_keys")
        raise SystemExit(0)
    if not isinstance(bind_pw, str) or not bind_pw.strip() or "__OOD_" in bind_pw:
        print("OOD_PORTAL_STATUS=ERR:empty_or_placeholder_bind_pw")
        raise SystemExit(0)
    secrets_seen.append(bind_pw)
    dex["connectors"][0]["config"]["bindPW"] = "{OOD_DEX_BIND_PW_PLACEHOLDER}"

oidc_pw = None
directives = cfg.get("custom_vhost_directives")
if isinstance(directives, list):
    new_directives = []
    for item in directives:
        if isinstance(item, str):
            m = oidc_pass_re.fullmatch(item.strip())
            if m:
                oidc_pw = m.group(1)
                new_directives.append('OIDCCryptoPassphrase "{OOD_OIDC_PASSPHRASE_PLACEHOLDER}"')
                continue
        new_directives.append(item)
    cfg["custom_vhost_directives"] = new_directives
if oidc_pw is None:
    oidc_pw = cfg.get("oidc_crypto_passphrase")
if not isinstance(oidc_pw, str) or not oidc_pw.strip() or "__OOD_" in oidc_pw:
    print("OOD_PORTAL_STATUS=ERR:empty_or_placeholder_oidc_passphrase")
    raise SystemExit(0)
secrets_seen.append(oidc_pw)
if "oidc_crypto_passphrase" in cfg:
    cfg["oidc_crypto_passphrase"] = "{OOD_OIDC_PASSPHRASE_PLACEHOLDER}"

redacted_json = json.dumps(cfg, ensure_ascii=False)
if any(sec in redacted_json for sec in secrets_seen):
    print("OOD_PORTAL_STATUS=ERR:redaction_guard_triggered")
    raise SystemExit(0)

print("OOD_PORTAL_STATUS=OK")
print("OOD_PORTAL_REDACTED_JSON=" + redacted_json)

sha_file = "/etc/ood/config/ood_portal.sha256sum"
conf_file = "/etc/apache2/sites-available/ood-portal.conf"
enabled_link = "/etc/apache2/sites-enabled/ood-portal.conf"
if os.path.isfile(sha_file) and os.path.isfile(conf_file) and os.path.exists(enabled_link) and os.path.samefile(enabled_link, conf_file):
    parts = open(sha_file, "r", encoding="utf-8").read().strip().split()
    expected_sha = parts[0] if parts else ""
    # Match ood-portal-generator Application#read_file_omitting_comments.
    non_comment = "".join(
        ln for ln in open(conf_file, "r", encoding="utf-8", errors="replace").readlines()
        if not ln.lstrip().startswith("#")
    )
    actual_sha = hashlib.sha256(non_comment.encode("utf-8")).hexdigest()
    print("OOD_APACHE_CONF_SYNC=" + ("OK" if (expected_sha and expected_sha == actual_sha) else "DRIFT"))
else:
    print("OOD_APACHE_CONF_SYNC=MISSING")

import subprocess
dex_cfg_file = "/etc/ood/dex/config.yaml"
dex_web_dir = "{OOD_DEX_WEB_REMOTE_DIR}"
if os.path.isfile(dex_cfg_file):
    try:
        dex_cfg = yaml.safe_load(open(dex_cfg_file, "r", encoding="utf-8").read())
        fdir = ((dex_cfg or {{}}).get("frontend") or {{}}).get("dir")
        dex_active = subprocess.run(["systemctl", "is-active", "--quiet", "ondemand-dex.service"]).returncode == 0
        seeded_ok = (
            dex_active
            and fdir == dex_web_dir
            and os.path.isfile(os.path.join(dex_web_dir, "robots.txt"))
            and os.path.isdir(os.path.join(dex_web_dir, "static"))
            and os.path.isdir(os.path.join(dex_web_dir, "themes"))
            and os.path.isfile(os.path.join(dex_web_dir, "templates", "device.html"))
        )
        print("OOD_DEX_FRONTEND_SYNC=" + ("OK" if seeded_ok else "DRIFT"))
    except Exception:
        print("OOD_DEX_FRONTEND_SYNC=ERR")
else:
    print("OOD_DEX_FRONTEND_SYNC=MISSING")
PYPORTALPROBE
"""


def check_or_apply_edge(
    edge_host: Tuple[str, str],
    compute_ids: Sequence[str],
    non_compute_ids: Sequence[str],
    apply: bool,
    pool_map_text: str,
    portal_docs_files: Dict[str, bytes],
    portal_engine_files: Dict[str, bytes],
    edge_bundle_b64: str,
    components: Set[str],
) -> bool:
    name, ip = edge_host
    if not apply:
        expected: Dict[str, str] = {}
        if "pool-map" in components:
            expected["/etc/opl-primary-pools.map"] = sha256_bytes(pool_map_text.encode("utf-8"))
        if "user-env" in components:
            expected["/etc/profile.d/opl-user-env.sh"] = sha256_bytes((USER_ENV_DIR / "opl-user-env.sh").read_bytes())
            for tool in USER_ENV_TOOLS:
                expected[f"/usr/local/bin/{tool}"] = sha256_bytes((USER_ENV_DIR / "bin" / tool).read_bytes())
            for rel_s in EDGE_SLICE_FILES:
                expected[f"/etc/systemd/system/{rel_s}"] = sha256_bytes((EDGE_SLICE_DIR / rel_s).read_bytes())
            expected[EDGE_SSHD_GUARD_REMOTE] = sha256_bytes(EDGE_SSHD_GUARD_SRC.read_bytes())
            expected[EDGE_LOGIN_GUARD_SCRIPT_REMOTE] = sha256_bytes(EDGE_LOGIN_GUARD_SCRIPT_SRC.read_bytes())
            for u in EDGE_LOGIN_GUARD_UNITS:
                expected[f"/etc/systemd/system/{u}"] = sha256_bytes((EDGE_LOGIN_GUARD_UNITS_DIR / u).read_bytes())
            expected[EDGE_APPTAINER_WRAPPER_REMOTE] = sha256_bytes(EDGE_APPTAINER_WRAPPER_SRC.read_bytes())
        if "ood-core" in components:
            expected["/etc/ood/config/apps/dashboard/env"] = sha256_bytes((OOD_DIR / "env").read_bytes())
            expected["/etc/ood/profile"] = sha256_bytes((OOD_DIR / "profile").read_bytes())
            expected["/etc/ood/config/nginx_stage.yml"] = sha256_bytes((OOD_DIR / "nginx_stage.yml").read_bytes())
            expected["/etc/ood/config/apps/shell/env"] = sha256_bytes((OOD_DIR / "shell-env").read_bytes())
            expected["/etc/ood/config/motd.md"] = sha256_bytes((OOD_DIR / "motd.md").read_bytes())
            expected["/etc/ood/config/announcements.d/01-cluster-portal.yml"] = sha256_bytes(
                (OOD_DIR / "announcements.d" / "01-cluster-portal.yml").read_bytes()
            )
            expected["/etc/ood/config/ondemand.d/opl-cluster.yml"] = sha256_bytes(
                (OOD_DIR / "ondemand.d" / "opl-cluster.yml").read_bytes()
            )
            expected[OOD_USER_MAP_CMD_REMOTE] = sha256_bytes(_user_map_script_path().read_bytes())
            expected[OOD_IDENTITY_MAP_REMOTE] = sha256_bytes(_identity_map_path().read_bytes())
            for lua_fn in REQUIRED_OOD_LUA_FILES:
                expected[f"{OOD_LUA_DIR_REMOTE}/{lua_fn}"] = sha256_bytes((_lua_dir_path() / lua_fn).read_bytes())
            expected["/usr/local/sbin/ood-pun-pre-hook.sh"] = sha256_bytes((OOD_DIR / "ood-pun-pre-hook.sh").read_bytes())
            for loc_f in sorted((OOD_DIR / "locales").rglob("*")):
                if loc_f.is_file():
                    rel = loc_f.relative_to(OOD_DIR / "locales").as_posix()
                    expected[f"/etc/ood/config/locales/{rel}"] = sha256_bytes(loc_f.read_bytes())
            for pub_f in sorted((OOD_DIR / "public").rglob("*")):
                if pub_f.is_file():
                    rel = pub_f.relative_to(OOD_DIR / "public").as_posix()
                    expected[f"/var/www/ood/public/{rel}"] = sha256_bytes(pub_f.read_bytes())
            for dex_f in sorted((OOD_DIR / "dex-web").rglob("*")):
                if dex_f.is_file():
                    rel = dex_f.relative_to(OOD_DIR / "dex-web").as_posix()
                    expected[f"{OOD_DEX_WEB_REMOTE_DIR}/{rel}"] = sha256_bytes(dex_f.read_bytes())
            for sh_f in sorted((OOD_DIR / "shell-views").rglob("*")):
                if sh_f.is_file():
                    rel = sh_f.relative_to(OOD_DIR / "shell-views").as_posix()
                    expected[f"{OOD_SHELL_VIEWS_REMOTE_DIR}/{rel}"] = sha256_bytes(sh_f.read_bytes())
        if "ood-clusters" in components:
            for cfg in sorted((OOD_DIR / "clusters.d").glob("*.yml")):
                expected[f"/etc/ood/config/clusters.d/{cfg.name}"] = sha256_bytes(cfg.read_bytes())
        if "ood-initializers" in components:
            expected["/etc/ood/config/apps/dashboard/initializers/ood.rb"] = sha256_bytes(
                (OOD_DIR / "initializers" / "ood.rb").read_bytes()
            )
        if "ood-widgets" in components:
            for view_f in sorted((OOD_DIR / "views").rglob("*")):
                if view_f.is_file():
                    rel = view_f.relative_to(OOD_DIR / "views").as_posix()
                    expected[f"/etc/ood/config/apps/dashboard/views/{rel}"] = sha256_bytes(view_f.read_bytes())
        if "ood-apps" in components:
            for app_name in REQUIRED_OOD_APPS:
                app_src_dir = OOD_DIR / "apps" / app_name
                for fpath in sorted(p for p in app_src_dir.rglob("*") if p.is_file()):
                    rel_app = fpath.relative_to(app_src_dir).as_posix()
                    expected[f"/var/www/ood/apps/sys/{app_name}/{rel_app}"] = sha256_bytes(fpath.read_bytes())
        if "portal-api" in components:
            expected["/etc/opl-ops-portal/portal.edge.config.json"] = sha256_bytes(PORTAL_EDGE_CFG.read_bytes())
            expected["/etc/opl-ops-portal/capabilities.config.json"] = sha256_bytes(PORTAL_CAP_CFG.read_bytes())
            expected["/etc/opl-ops-portal/infra-map.json"] = sha256_bytes(PORTAL_INFRA_CFG.read_bytes())
            for dash_fn in PORTAL_DASHBOARD_FILES:
                expected[f"/etc/opl-ops-portal/dashboards/{dash_fn}"] = sha256_bytes(
                    (PORTAL_DASHBOARDS_DIR / dash_fn).read_bytes()
                )
            expected["/opt/stacks/archive-portal/app/server.py"] = sha256_bytes(ARCHIVE_PORTAL_SRV.read_bytes())
            expected["/opt/stacks/archive-portal/docker-compose.yml"] = sha256_bytes(ARCHIVE_PORTAL_COMPOSE.read_bytes())
            for rel, raw in portal_engine_files.items():
                expected[f"{PORTAL_ENGINE_REMOTE_DIR}/{rel}"] = sha256_bytes(raw)
        if "portal-docs" in components:
            for rel, raw in portal_docs_files.items():
                expected[f"{PORTAL_DOCS_REMOTE_DIR}/{rel}"] = sha256_bytes(raw)

        check_ood_portal = "ood-core" in components
        if not expected and not check_ood_portal:
            print(f"DRY   {name:14s} ({ip}): SKIP (no hashed targets for selected components)")
            return True

        expected_portal_tpl_cfg = (
            parse_yaml_mapping(render_ood_portal_template(compute_ids)) if check_ood_portal else None
        )
        paths_arg = " ".join(expected.keys())
        probe_cmd = f"sha256sum {paths_arg} 2>/dev/null || true" if paths_arg else "true"
        if check_ood_portal:
            probe_cmd += "\n" + _build_remote_ood_portal_probe_sh()

        p = ssh_run(ip, probe_cmd)
        if p.returncode != 0:
            print(f"FAIL  {name:14s} ({ip}): ssh error rc={p.returncode}")
            return False

        is_ok, drifted = evaluate_edge_dry_run(
            p.stdout,
            expected_hashes=expected,
            check_ood_portal=check_ood_portal,
            expected_portal_tpl_cfg=expected_portal_tpl_cfg,
            compute_ids=compute_ids,
            non_compute_ids=non_compute_ids,
        )
        state = "OK" if is_ok else f"DRIFT({len(drifted)}: {', '.join(drifted)})"
        print(f"DRY   {name:14s} ({ip}): {state}")
        return is_ok

    ts = datetime.datetime.now().strftime("%Y%m%d")
    do_pool_map = int("pool-map" in components)
    do_ood_core = int("ood-core" in components)
    do_ood_clusters = int("ood-clusters" in components)
    do_ood_init = int("ood-initializers" in components)
    do_ood_widgets = int("ood-widgets" in components)
    do_ood_apps = int("ood-apps" in components)
    do_user_env = int("user-env" in components)
    do_portal_api = int("portal-api" in components)
    do_portal_docs = int("portal-docs" in components)

    script = f"""set -euo pipefail
TMPD=$(mktemp -d /tmp/opl-sync-edge.XXXXXX)
trap 'rm -rf "$TMPD"' EXIT
export TMPD
python3 - <<'PYEOF'
import base64, io, os, tarfile
raw = base64.b64decode("{edge_bundle_b64}")
with tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz") as tf:
    tf.extractall(os.environ["TMPD"])
PYEOF

backup_if_diff() {{
  local src="$1" dst="$2"
  if [ -f "$dst" ] && ! cmp -s "$src" "$dst" && [ ! -f "${{dst}}.bak.{ts}" ]; then
    cp -a "$dst" "${{dst}}.bak.{ts}"
  fi
}}

if [ "{do_ood_apps}" = "1" ] && [ "{do_ood_core}" != "1" ]; then
  # An apps-only rollout must not publish a form without its dashboard script.
  echo "{sha256_bytes((OOD_DIR / 'public/opl-cluster-rstudio.js').read_bytes())}  /var/www/ood/public/opl-cluster-rstudio.js" | sha256sum -c - >/dev/null || {{ echo 'Deploy ood-core before ood-apps' >&2; exit 1; }}
  echo "{sha256_bytes((OOD_DIR / 'ondemand.d/opl-cluster.yml').read_bytes())}  /etc/ood/config/ondemand.d/opl-cluster.yml" | sha256sum -c - >/dev/null || {{ echo 'Deploy ood-core before ood-apps' >&2; exit 1; }}
fi
if [ "{do_pool_map}" = "1" ]; then
  backup_if_diff "$TMPD/opl-primary-pools.map" /etc/opl-primary-pools.map
  install -m 0644 "$TMPD/opl-primary-pools.map" /etc/opl-primary-pools.map
fi

if [ "{do_ood_core}" = "1" ]; then
  exec 9>/run/lock/opl-ood-portal.lock
  flock -x 9
  python3 - "$TMPD/ood/ood_portal.yml.tpl" "$TMPD/ood/ood_portal.yml.rendered" <<'PYRENDERPORTAL'
import os, re, sys, yaml

tpl_path, out_path = sys.argv[1], sys.argv[2]
secret_sources = ["/etc/ood/config/ood_portal.yml", "/etc/ood/config/ood_portal.secrets.yml"]
oidc_pass_re = re.compile(r'^OIDCCryptoPassphrase\\s+"?([^"\\s]+)"?\\Z')
bind_pw = None
oidc_pw = None
for sp in secret_sources:
    if os.path.isfile(sp):
        loaded = yaml.safe_load(open(sp, "r", encoding="utf-8").read())
        if not isinstance(loaded, dict):
            continue
        if bind_pw is None and isinstance(loaded.get("dex"), dict):
            try:
                cand = loaded["dex"]["connectors"][0]["config"]["bindPW"]
                if isinstance(cand, str) and cand.strip() and "__OOD_" not in cand:
                    bind_pw = cand
            except Exception:
                pass
        if oidc_pw is None:
            for item in loaded.get("custom_vhost_directives") or []:
                if isinstance(item, str):
                    m = oidc_pass_re.fullmatch(item.strip())
                    if m and "__OOD_" not in m.group(1):
                        oidc_pw = m.group(1)
                        break
        if oidc_pw is None:
            cand = loaded.get("oidc_crypto_passphrase")
            if isinstance(cand, str) and cand.strip() and "__OOD_" not in cand:
                oidc_pw = cand

if not isinstance(oidc_pw, str) or not oidc_pw.strip() or "__OOD_" in oidc_pw:
    raise SystemExit("ERROR: Invalid local oidc_crypto_passphrase in secret sources (/etc/ood/config/ood_portal.yml or ood_portal.secrets.yml)")

cfg = yaml.safe_load(open(tpl_path, encoding="utf-8"))
if isinstance(cfg.get("dex"), dict):
    if not isinstance(bind_pw, str) or not bind_pw.strip() or "__OOD_" in bind_pw:
        raise SystemExit("ERROR: Invalid local bindPW in secret sources")
    cfg["dex"]["connectors"][0]["config"]["bindPW"] = bind_pw

replaced_directive = False
directives = cfg.get("custom_vhost_directives")
if isinstance(directives, list):
    updated = []
    for item in directives:
        if isinstance(item, str) and "{OOD_OIDC_PASSPHRASE_PLACEHOLDER}" in item:
            updated.append(item.replace("{OOD_OIDC_PASSPHRASE_PLACEHOLDER}", oidc_pw))
            replaced_directive = True
        else:
            updated.append(item)
    cfg["custom_vhost_directives"] = updated
if "oidc_crypto_passphrase" in cfg:
    cfg["oidc_crypto_passphrase"] = oidc_pw
    replaced_directive = True
if not replaced_directive:
    raise SystemExit("ERROR: Missing OIDCCryptoPassphrase placeholder in rendered template")

rendered = yaml.safe_dump(cfg, sort_keys=False, allow_unicode=True, width=4096)
if "__OOD_" in rendered:
    raise SystemExit("ERROR: Unreplaced __OOD_ placeholder remained in rendered YAML")
if yaml.safe_load(rendered) != cfg:
    raise SystemExit("ERROR: OOD YAML serialization did not round-trip")
fd = os.open(out_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
with os.fdopen(fd, "w", encoding="utf-8") as fh:
    fh.write(rendered)
PYRENDERPORTAL

  # Snapshot all generator outputs before writing. Never infer successful reload from an old SHA.
  portal=/etc/ood/config/ood_portal.yml
  conf=/etc/apache2/sites-available/ood-portal.conf
  enabled=/etc/apache2/sites-enabled/ood-portal.conf
  sum=/etc/ood/config/ood_portal.sha256sum
  dex=/etc/ood/dex/config.yaml
  rendered="$TMPD/ood/ood_portal.yml.rendered"
  if [ "$(readlink -f "$enabled")" != "$conf" ]; then
    echo "ERROR: expected enabled OOD site pointing to $conf" >&2
    exit 1
  fi
  (
    files=("$portal" "$conf" "$sum" "$dex")
    for f in "${{files[@]}}"; do
      if [ -f "$f" ]; then cp -a "$f" "$TMPD/prev.${{f##*/}}"; fi
    done
    restore_portal() {{
      trap - EXIT
      local f prev
      for f in "${{files[@]}}"; do
        prev="$TMPD/prev.${{f##*/}}"
        if [ -f "$prev" ]; then cp -a "$prev" "$f"; else rm -f "$f"; fi
      done
      echo 'ERROR: OOD deployment failed; restored previous portal files' >&2
      if [ "$reload_attempted" = 1 ]; then apache2ctl configtest && systemctl reload apache2; fi
      exit 1
    }}
    reload_attempted=0
    _lua_changed=0
    mkdir -p "{OOD_LUA_DIR_REMOTE}"
    if [ -d "$TMPD/ood/lua" ]; then
      while IFS= read -r -d '' src; do
        rel="${{src#$TMPD/ood/lua/}}"
        dst="{OOD_LUA_DIR_REMOTE}/$rel"
        mkdir -p "$(dirname "$dst")"
        backup_if_diff "$src" "$dst"
        if ! cmp -s "$src" "$dst"; then
          install -m 0644 "$src" "$dst"
          _lua_changed=1
        fi
      done < <(find "$TMPD/ood/lua" -type f -print0 | sort -z)
    fi
    backup_if_diff "$rendered" "$portal"
    install -d -o www-data -g www-data -m 0700 /var/cache/apache2/mod_auth_openidc
    trap restore_portal EXIT
    if ! cmp -s "$rendered" "$portal"; then install -m 0600 -o root -g root "$rendered" "$portal"; fi
    /opt/ood/ood-portal-generator/sbin/update_ood_portal --force
    # Dex changes need their own coordinated activation, not just an Apache reload.
    if [ -f "$TMPD/prev.config.yaml" ] || [ -f "$dex" ]; then
      cmp -s "$TMPD/prev.config.yaml" "$dex" || {{ echo 'ERROR: unexpected Dex change' >&2; exit 1; }}
    fi
    test "$enabled" -ef "$conf"
    python3 - "$conf" "$sum" <<'PYCHECKCONF'
import hashlib, sys
with open(sys.argv[1], 'rb') as source:
    body = b''.join(line for line in source if not line.lstrip().startswith(b'#'))
with open(sys.argv[2], encoding='utf-8') as source:
    if not body or source.read().split()[:1] != [hashlib.sha256(body).hexdigest()]:
        raise SystemExit('ERROR: OOD generator output checksum mismatch')
PYCHECKCONF
    apache2ctl configtest
    if ! cmp -s "$TMPD/prev.ood-portal.conf" "$conf" || ! cmp -s "$TMPD/prev.ood_portal.yml" "$portal" || [ "$_lua_changed" = "1" ]; then
      reload_attempted=1
      systemctl reload apache2
    fi
    trap - EXIT
  )
  # Compare after the portal transaction so the flag survives its subshell.
  _recycle_puns=0
  if ! cmp -s "$TMPD/prev.ood_portal.yml" "$portal"; then _recycle_puns=1; fi
  mkdir -p /etc/ood/config/apps/dashboard /etc/ood/config/apps/shell /etc/ood/config/announcements.d /etc/ood/config/ondemand.d
  backup_if_diff "$TMPD/ood/env" /etc/ood/config/apps/dashboard/env
  install -m 0644 "$TMPD/ood/env" /etc/ood/config/apps/dashboard/env

  backup_if_diff "$TMPD/ood/profile" /etc/ood/profile
  if ! cmp -s "$TMPD/ood/profile" /etc/ood/profile; then _recycle_puns=1; fi
  install -m 0644 "$TMPD/ood/profile" /etc/ood/profile

  backup_if_diff "$TMPD/ood/nginx_stage.yml" /etc/ood/config/nginx_stage.yml
  if ! cmp -s "$TMPD/ood/nginx_stage.yml" /etc/ood/config/nginx_stage.yml; then _recycle_puns=1; fi
  install -m 0644 "$TMPD/ood/nginx_stage.yml" /etc/ood/config/nginx_stage.yml

  backup_if_diff "$TMPD/ood/shell-env" /etc/ood/config/apps/shell/env
  install -m 0644 "$TMPD/ood/shell-env" /etc/ood/config/apps/shell/env

  if [ -r /etc/ssh/ssh_host_ed25519_key.pub ]; then
    _edge_pub="$(awk '{{print $1" "$2}}' /etc/ssh/ssh_host_ed25519_key.pub)"
    touch /etc/ssh/ssh_known_hosts
    chmod 0644 /etc/ssh/ssh_known_hosts
    for _h in {EDGE_HOST_ID}{INTERNAL_DOMAIN_SUFFIX} {EDGE_HOST_ID} {EDGE_HOST_IP}; do
      if ! grep -qF "$_h $_edge_pub" /etc/ssh/ssh_known_hosts 2>/dev/null; then
        printf '%s %s\n' "$_h" "$_edge_pub" >> /etc/ssh/ssh_known_hosts
      fi
    done
  fi

  backup_if_diff "$TMPD/ood/motd.md" /etc/ood/config/motd.md
  install -m 0644 "$TMPD/ood/motd.md" /etc/ood/config/motd.md

  backup_if_diff "$TMPD/ood/announcements.d/01-cluster-portal.yml" /etc/ood/config/announcements.d/01-cluster-portal.yml
  install -m 0644 "$TMPD/ood/announcements.d/01-cluster-portal.yml" /etc/ood/config/announcements.d/01-cluster-portal.yml

  backup_if_diff "$TMPD/ood/ood-pun-pre-hook.sh" /usr/local/sbin/ood-pun-pre-hook.sh
  install -m 0755 "$TMPD/ood/ood-pun-pre-hook.sh" /usr/local/sbin/ood-pun-pre-hook.sh

  backup_if_diff "$TMPD/ood/ood-user-map.py" "{OOD_USER_MAP_CMD_REMOTE}"
  install -m 0755 "$TMPD/ood/ood-user-map.py" "{OOD_USER_MAP_CMD_REMOTE}"

  backup_if_diff "$TMPD/ood/ood-identity-map.json" "{OOD_IDENTITY_MAP_REMOTE}"
  install -m 0644 "$TMPD/ood/ood-identity-map.json" "{OOD_IDENTITY_MAP_REMOTE}"

  backup_if_diff "$TMPD/ood/ondemand.d/opl-cluster.yml" /etc/ood/config/ondemand.d/opl-cluster.yml
  install -m 0644 "$TMPD/ood/ondemand.d/opl-cluster.yml" /etc/ood/config/ondemand.d/opl-cluster.yml

  mkdir -p /etc/ood/config/locales /var/www/ood/public
  if [ -d "$TMPD/ood/locales" ]; then
    while IFS= read -r -d '' src; do
      rel="${{src#$TMPD/ood/locales/}}"
      dst="/etc/ood/config/locales/$rel"
      mkdir -p "$(dirname "$dst")"
      backup_if_diff "$src" "$dst"
      install -m 0644 "$src" "$dst"
    done < <(find "$TMPD/ood/locales" -type f -print0 | sort -z)
  fi
  if [ -d "$TMPD/ood/public" ]; then
    while IFS= read -r -d '' src; do
      rel="${{src#$TMPD/ood/public/}}"
      dst="/var/www/ood/public/$rel"
      mkdir -p "$(dirname "$dst")"
      backup_if_diff "$src" "$dst"
      install -m 0644 "$src" "$dst"
    done < <(find "$TMPD/ood/public" -type f -print0 | sort -z)
  fi

  if [ -d "$TMPD/ood/dex-web" ] && [ -d /usr/share/ondemand-dex/web ]; then
    _dex_changed=0
    mkdir -p "{OOD_DEX_WEB_REMOTE_DIR}/templates"
    if [ ! -f "{OOD_DEX_WEB_REMOTE_DIR}/robots.txt" ] || [ ! -d "{OOD_DEX_WEB_REMOTE_DIR}/static" ] || [ ! -d "{OOD_DEX_WEB_REMOTE_DIR}/themes" ] || [ ! -f "{OOD_DEX_WEB_REMOTE_DIR}/templates/device.html" ]; then
      if [ -f /usr/share/ondemand-dex/web/robots.txt ]; then
        install -m 0644 /usr/share/ondemand-dex/web/robots.txt "{OOD_DEX_WEB_REMOTE_DIR}/robots.txt"
      fi
      cp -a /usr/share/ondemand-dex/web/static "{OOD_DEX_WEB_REMOTE_DIR}/"
      cp -a /usr/share/ondemand-dex/web/themes "{OOD_DEX_WEB_REMOTE_DIR}/"
      for _base_tpl in /usr/share/ondemand-dex/web/templates/*.html; do
        _bn="$(basename "$_base_tpl")"
        if [ ! -f "{OOD_DEX_WEB_REMOTE_DIR}/templates/$_bn" ]; then
          install -m 0644 "$_base_tpl" "{OOD_DEX_WEB_REMOTE_DIR}/templates/$_bn"
        fi
      done
      find "{OOD_DEX_WEB_REMOTE_DIR}" -type d -exec chmod 0755 {{}} +
      find "{OOD_DEX_WEB_REMOTE_DIR}" -type f -exec chmod 0644 {{}} +
      _dex_changed=1
    fi
    while IFS= read -r -d '' src; do
      rel="${{src#$TMPD/ood/dex-web/}}"
      dst="{OOD_DEX_WEB_REMOTE_DIR}/$rel"
      mkdir -p "$(dirname "$dst")"
      if [ ! -f "$dst" ] || ! cmp -s "$src" "$dst"; then
        backup_if_diff "$src" "$dst"
        install -m 0644 "$src" "$dst"
        _dex_changed=1
      fi
    done < <(find "$TMPD/ood/dex-web" -type f -print0 | sort -z)
    if [ -f /etc/ood/dex/config.yaml ]; then
      _dex_cfg_out="$(python3 - /etc/ood/dex/config.yaml "{OOD_DEX_WEB_REMOTE_DIR}" "{ts}" <<'PYDEXCFG'
import os, shutil, sys, yaml
p, web_dir, ts_str = sys.argv[1], sys.argv[2], sys.argv[3]
st = os.stat(p)
cfg = yaml.safe_load(open(p, "r", encoding="utf-8").read())
if not isinstance(cfg, dict):
    raise SystemExit("ERROR: invalid /etc/ood/dex/config.yaml")
fe = cfg.get("frontend")
if not isinstance(fe, dict):
    fe = dict()
    cfg["frontend"] = fe
if fe.get("dir") == web_dir:
    print("UNCHANGED")
else:
    bak = p + ".bak." + ts_str
    if not os.path.exists(bak):
        shutil.copy2(p, bak)
        os.chown(bak, st.st_uid, st.st_gid)
        os.chmod(bak, st.st_mode & 0o777)
    fe["dir"] = web_dir
    rendered = yaml.safe_dump(cfg, sort_keys=False, allow_unicode=True, width=4096)
    tmp_p = p + ".tmp." + str(os.getpid())
    fd = os.open(tmp_p, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, st.st_mode & 0o777)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(rendered)
        fh.flush()
        os.fsync(fh.fileno())
    os.chown(tmp_p, st.st_uid, st.st_gid)
    os.replace(tmp_p, p)
    print("CHANGED")
PYDEXCFG
)"
      if [ "$_dex_cfg_out" = "CHANGED" ]; then
        _dex_changed=1
      fi
    fi
    if [ "$_dex_changed" = "1" ] || ! systemctl is-active --quiet ondemand-dex.service 2>/dev/null; then
      systemctl restart ondemand-dex.service
      sleep 0.6
      systemctl is-active --quiet ondemand-dex.service
    fi
  fi

  if [ -d "$TMPD/ood/shell-views" ] && [ -d "{OOD_SHELL_VIEWS_REMOTE_DIR}" ]; then
    _shell_changed=0
    while IFS= read -r -d '' src; do
      rel="${{src#$TMPD/ood/shell-views/}}"
      dst="{OOD_SHELL_VIEWS_REMOTE_DIR}/$rel"
      mkdir -p "$(dirname "$dst")"
      if [ ! -f "$dst" ] || ! cmp -s "$src" "$dst"; then
        backup_if_diff "$src" "$dst"
        install -m 0644 "$src" "$dst"
        _shell_changed=1
      fi
    done < <(find "$TMPD/ood/shell-views" -type f -print0 | sort -z)
    if [ "$_shell_changed" = "1" ]; then
      mkdir -p /var/www/ood/apps/sys/shell/tmp
      touch /var/www/ood/apps/sys/shell/tmp/restart.txt
    fi
  fi

  if [ "$_recycle_puns" = 1 ] && [ -x /opt/ood/nginx_stage/sbin/nginx_stage ]; then
    /opt/ood/nginx_stage/sbin/nginx_stage nginx_clean --force >/dev/null 2>&1 || true
  fi
  exec 9>&-
fi

if [ "{do_ood_clusters}" = "1" ]; then
  mkdir -p /etc/ood/config/clusters.d
  for src in "$TMPD/ood/clusters.d/"*.yml; do
    dst="/etc/ood/config/clusters.d/${{src##*/}}"
    backup_if_diff "$src" "$dst"
    if ! cmp -s "$src" "$dst"; then install -m 0644 "$src" "$dst"; fi
  done
fi

if [ "{do_ood_init}" = "1" ]; then
  mkdir -p /etc/ood/config/apps/dashboard/initializers
  backup_if_diff "$TMPD/ood/initializers/ood.rb" /etc/ood/config/apps/dashboard/initializers/ood.rb
  install -m 0644 "$TMPD/ood/initializers/ood.rb" /etc/ood/config/apps/dashboard/initializers/ood.rb
fi

if [ "{do_ood_widgets}" = "1" ]; then
  mkdir -p /etc/ood/config/apps/dashboard/views
  while IFS= read -r -d '' src; do
    rel="${{src#$TMPD/ood/views/}}"
    dst="/etc/ood/config/apps/dashboard/views/$rel"
    mkdir -p "$(dirname "$dst")"
    backup_if_diff "$src" "$dst"
    install -m 0644 "$src" "$dst"
  done < <(find "$TMPD/ood/views" -type f -print0 | sort -z)
fi

if [ "{do_ood_apps}" = "1" ]; then
  mkdir -p /var/backups/ood/apps
  for app in {" ".join(REQUIRED_OOD_APPS)}; do
    for stale_bak in /var/www/ood/apps/sys/${{app}}.bak.*; do
      [ -e "$stale_bak" ] || continue
      bak_name=$(basename "$stale_bak")
      if [ ! -e "/var/backups/ood/apps/${{bak_name}}" ]; then
        mv "$stale_bak" "/var/backups/ood/apps/${{bak_name}}"
      else
        rm -rf "$stale_bak"
      fi
    done
    rm -rf "/var/www/ood/apps/sys/${{app}}.new"
    cp -a "$TMPD/ood/apps/${{app}}" "/var/www/ood/apps/sys/${{app}}.new"
    find "/var/www/ood/apps/sys/${{app}}.new" -type d -exec chmod 0755 {{}} +
    find "/var/www/ood/apps/sys/${{app}}.new" -type f -exec chmod 0644 {{}} +
    chmod 0755 "/var/www/ood/apps/sys/${{app}}.new"/template/*.erb 2>/dev/null || true
    if [ -d "/var/www/ood/apps/sys/${{app}}" ]; then
      rm -rf "/var/backups/ood/apps/${{app}}.bak.{ts}"
      mv "/var/www/ood/apps/sys/${{app}}" "/var/backups/ood/apps/${{app}}.bak.{ts}"
    fi
    mv "/var/www/ood/apps/sys/${{app}}.new" "/var/www/ood/apps/sys/${{app}}"
  done
fi

if [ "{do_user_env}" = "1" ]; then
  backup_if_diff "$TMPD/user-env/opl-user-env.sh" /etc/profile.d/opl-user-env.sh
  install -m 0644 "$TMPD/user-env/opl-user-env.sh" /etc/profile.d/opl-user-env.sh
  for tool in {" ".join(USER_ENV_TOOLS)}; do
    install -m 0755 "$TMPD/user-env/bin/${{tool}}" "/usr/local/bin/${{tool}}"
  done
  slice_changed=0
  for rel_s in {" ".join(EDGE_SLICE_FILES)}; do
    dst_s="/etc/systemd/system/${{rel_s}}"
    mkdir -p "$(dirname "$dst_s")"
    if [ ! -f "$dst_s" ] || ! cmp -s "$TMPD/edge-guard/${{rel_s}}" "$dst_s"; then
      backup_if_diff "$TMPD/edge-guard/${{rel_s}}" "$dst_s"
      install -m 0644 "$TMPD/edge-guard/${{rel_s}}" "$dst_s"
      slice_changed=1
    fi
  done
  if [ "$slice_changed" = "1" ]; then
    systemctl daemon-reload
  fi
  mkdir -p -m 0700 /var/backups/opl-edge-ssh
  mkdir -p /etc/ssh/sshd_config.d
  dst_sshd="{EDGE_SSHD_GUARD_REMOTE}"
  if [ ! -f "$dst_sshd" ] || ! cmp -s "$TMPD/edge-ssh/20-opl-edge-ssh-guard.conf" "$dst_sshd"; then
    had_prev_sshd=0
    if [ -f "$dst_sshd" ]; then
      cp -a "$dst_sshd" "/var/backups/opl-edge-ssh/20-opl-edge-ssh-guard.conf.bak.{ts}"
      chmod 0600 "/var/backups/opl-edge-ssh/20-opl-edge-ssh-guard.conf.bak.{ts}"
      had_prev_sshd=1
    fi
    install -m 0644 -o root -g root "$TMPD/edge-ssh/20-opl-edge-ssh-guard.conf" "$dst_sshd"
    if ! /usr/sbin/sshd -t; then
      if [ "$had_prev_sshd" = "1" ]; then
        cp -a "/var/backups/opl-edge-ssh/20-opl-edge-ssh-guard.conf.bak.{ts}" "$dst_sshd"
      else
        rm -f "$dst_sshd"
      fi
      echo "ERROR: sshd -t failed for $dst_sshd; rolled back" >&2
      exit 1
    fi
    systemctl reload ssh 2>/dev/null || systemctl reload sshd
  fi
  if [ -f /etc/pam.d/sshd ]; then
    python3 - /etc/pam.d/sshd "/var/backups/opl-edge-ssh/pam.d-sshd.bak.{ts}" <<'PYPAMMOTD'
import os, shutil, sys
pam_path, bak_path = sys.argv[1], sys.argv[2]
raw = open(pam_path, "r", encoding="utf-8").read()
out_lines = []
changed = False
for line in raw.splitlines(keepends=True):
    body = line.rstrip("\\r\\n")
    eol = line[len(body):]
    if body.lstrip().startswith("#"):
        out_lines.append(line)
        continue
    if "#" in body:
        idx = body.index("#")
        code_part, comment_part = body[:idx], body[idx:]
    else:
        code_part, comment_part = body, ""
    toks = code_part.split()
    if "pam_motd.so" in toks and "motd=/run/motd.dynamic" in toks and "noupdate" not in toks:
        trail_ws = code_part[len(code_part.rstrip()):]
        new_code = code_part.rstrip() + " noupdate" + (trail_ws if comment_part else "")
        line = new_code + comment_part + eol
        changed = True
    out_lines.append(line)
if changed:
    st = os.stat(pam_path)
    if not os.path.exists(bak_path):
        shutil.copy2(pam_path, bak_path)
        os.chmod(bak_path, 0o600)
    tmp_p = pam_path + ".tmp." + str(os.getpid())
    fd = os.open(tmp_p, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, st.st_mode & 0o777)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write("".join(out_lines))
        fh.flush()
        os.fsync(fh.fileno())
    os.chown(tmp_p, st.st_uid, st.st_gid)
    os.replace(tmp_p, pam_path)
PYPAMMOTD
  fi
  install -m 0755 -o root -g root "$TMPD/edge-login-guard/opl-edge-login-guard" "{EDGE_LOGIN_GUARD_SCRIPT_REMOTE}"
  lg_unit_changed=0
  for u in {" ".join(EDGE_LOGIN_GUARD_UNITS)}; do
    dst_u="/etc/systemd/system/${{u}}"
    if [ ! -f "$dst_u" ] || ! cmp -s "$TMPD/edge-login-guard/${{u}}" "$dst_u"; then
      backup_if_diff "$TMPD/edge-login-guard/${{u}}" "$dst_u"
      install -m 0644 -o root -g root "$TMPD/edge-login-guard/${{u}}" "$dst_u"
      lg_unit_changed=1
    fi
  done
  if [ "$lg_unit_changed" = "1" ]; then
    systemctl daemon-reload
  fi
  systemctl enable --now opl-edge-login-guard.timer
  install -m 0755 -o root -g root "$TMPD/edge-guard/bin/apptainer" "{EDGE_APPTAINER_WRAPPER_REMOTE}"
  ln -sfn apptainer /usr/local/bin/singularity
fi

if [ "{do_portal_api}" = "1" ]; then
  mkdir -p /etc/opl-ops-portal /etc/opl-ops-portal/dashboards
  backup_if_diff "$TMPD/portal/portal.edge.config.json" /etc/opl-ops-portal/portal.edge.config.json
  backup_if_diff "$TMPD/portal/capabilities.config.json" /etc/opl-ops-portal/capabilities.config.json
  backup_if_diff "$TMPD/portal/infra-map.json" /etc/opl-ops-portal/infra-map.json
  install -m 0644 "$TMPD/portal/portal.edge.config.json" /etc/opl-ops-portal/portal.edge.config.json
  install -m 0644 "$TMPD/portal/capabilities.config.json" /etc/opl-ops-portal/capabilities.config.json
  install -m 0644 "$TMPD/portal/infra-map.json" /etc/opl-ops-portal/infra-map.json
  if [ -d "$TMPD/portal/dashboards" ]; then
    for df in "$TMPD/portal/dashboards/"*.json; do
      [ -f "$df" ] || continue
      dfn="$(basename "$df")"
      backup_if_diff "$df" "/etc/opl-ops-portal/dashboards/$dfn"
      install -m 0644 "$df" "/etc/opl-ops-portal/dashboards/$dfn"
    done
  fi
  if [ -d "$TMPD/archive-portal" ] && [ -d /opt/stacks/archive-portal/app ]; then
    _arch_changed=0
    _arch_compose_changed=0
    if [ ! -f /opt/stacks/archive-portal/app/server.py ] || ! cmp -s "$TMPD/archive-portal/app/server.py" /opt/stacks/archive-portal/app/server.py; then
      backup_if_diff "$TMPD/archive-portal/app/server.py" /opt/stacks/archive-portal/app/server.py
      install -m 0644 "$TMPD/archive-portal/app/server.py" /opt/stacks/archive-portal/app/server.py
      _arch_changed=1
    fi
    if [ ! -f /opt/stacks/archive-portal/docker-compose.yml ] || ! cmp -s "$TMPD/archive-portal/docker-compose.yml" /opt/stacks/archive-portal/docker-compose.yml; then
      backup_if_diff "$TMPD/archive-portal/docker-compose.yml" /opt/stacks/archive-portal/docker-compose.yml
      install -m 0644 "$TMPD/archive-portal/docker-compose.yml" /opt/stacks/archive-portal/docker-compose.yml
      _arch_compose_changed=1
    fi
    if [ "$_arch_compose_changed" = "1" ] && command -v docker >/dev/null 2>&1; then
      (cd /opt/stacks/archive-portal && docker compose up -d --no-deps archive-search) >/dev/null 2>&1 || docker restart archive-search >/dev/null 2>&1 || true
    elif [ "$_arch_changed" = "1" ] && command -v docker >/dev/null 2>&1; then
      docker restart archive-search >/dev/null 2>&1 || true
    fi
  fi
  if [ -d "$TMPD/portal-engine" ]; then
    mkdir -p /var/backups/opl-ops-portal {PORTAL_ENGINE_REMOTE_DIR}
    if [ -d "{PORTAL_ENGINE_REMOTE_DIR}/opl_ops_portal" ] && [ ! -d "/var/backups/opl-ops-portal/engine.bak.{ts}" ]; then
      mkdir -p "/var/backups/opl-ops-portal/engine.bak.{ts}"
      cp -a "{PORTAL_ENGINE_REMOTE_DIR}/opl_ops_portal" "{PORTAL_ENGINE_REMOTE_DIR}/web" "/var/backups/opl-ops-portal/engine.bak.{ts}/" 2>/dev/null || true
    fi
    python3 - "$TMPD/portal-engine" "{PORTAL_ENGINE_REMOTE_DIR}" <<'PYPORTAL'
import os, shutil, sys
src_root, dst_root = sys.argv[1], sys.argv[2]
expected_rels = set()
os.makedirs(dst_root, exist_ok=True)
os.chmod(dst_root, 0o755)
for cur, dirs, files in os.walk(src_root):
    rel_dir = os.path.relpath(cur, src_root)
    target_dir = dst_root if rel_dir == "." else os.path.join(dst_root, rel_dir)
    os.makedirs(target_dir, exist_ok=True)
    os.chmod(target_dir, 0o755)
    for fn in files:
        src_f = os.path.join(cur, fn)
        dst_f = os.path.join(target_dir, fn)
        expected_rels.add(os.path.relpath(dst_f, dst_root))
        tmp_f = os.path.join(target_dir, f".{{fn}}.tmp.{{os.getpid()}}")
        shutil.copyfile(src_f, tmp_f)
        os.chmod(tmp_f, 0o644)
        os.replace(tmp_f, dst_f)
for sub in ("opl_ops_portal", "web"):
    sub_dst = os.path.join(dst_root, sub)
    if not os.path.isdir(sub_dst):
        continue
    for cur, dirs, files in os.walk(sub_dst, topdown=False):
        if os.path.basename(cur) == "__pycache__":
            shutil.rmtree(cur, ignore_errors=True)
            continue
        for fn in files:
            full_f = os.path.join(cur, fn)
            rel_f = os.path.relpath(full_f, dst_root)
            if rel_f not in expected_rels:
                try:
                    os.remove(full_f)
                except OSError:
                    pass
PYPORTAL
  fi
fi

if [ "{do_portal_docs}" = "1" ]; then
  mkdir -p /var/backups/opl-portal-docs {PORTAL_DOCS_REMOTE_DIR}/assets
  if [ -d "{PORTAL_DOCS_REMOTE_DIR}" ] && [ ! -d "/var/backups/opl-portal-docs/docs.bak.{ts}" ]; then
    cp -a "{PORTAL_DOCS_REMOTE_DIR}" "/var/backups/opl-portal-docs/docs.bak.{ts}"
  fi
  python3 - "$TMPD/portal-docs" "{PORTAL_DOCS_REMOTE_DIR}" <<'PYDOCS'
import os, shutil, sys
src_root, dst_root = sys.argv[1], sys.argv[2]
os.makedirs(dst_root, exist_ok=True)
os.chmod(dst_root, 0o755)
for cur, dirs, files in os.walk(src_root):
    rel_dir = os.path.relpath(cur, src_root)
    target_dir = dst_root if rel_dir == "." else os.path.join(dst_root, rel_dir)
    os.makedirs(target_dir, exist_ok=True)
    os.chmod(target_dir, 0o755)
    for fn in files:
        src_f = os.path.join(cur, fn)
        dst_f = os.path.join(target_dir, fn)
        tmp_f = os.path.join(target_dir, f".{{fn}}.tmp.{{os.getpid()}}")
        shutil.copyfile(src_f, tmp_f)
        os.chmod(tmp_f, 0o644)
        os.replace(tmp_f, dst_f)
PYDOCS
fi

if [ "{do_ood_core}" = "1" ] || [ "{do_ood_init}" = "1" ] || [ "{do_ood_widgets}" = "1" ]; then
  mkdir -p /var/www/ood/apps/sys/dashboard/tmp
  touch /var/www/ood/apps/sys/dashboard/tmp/restart.txt
fi

if [ "{do_portal_api}" = "1" ] && systemctl is-active --quiet opl-ops-portal.service 2>/dev/null; then
  systemctl restart opl-ops-portal.service
fi
echo "SYNC_EDGE_OK"
"""
    p = ssh_run(ip, script, timeout=45)
    if p.returncode != 0:
        print(f"FAIL  {name:14s} ({ip}): {p.stderr.strip()}")
        return False
    print(f"APPLY {name:14s} ({ip}): {p.stdout.strip().splitlines()[-1]}")
    return True


def check_or_apply_compute(
    item: Tuple[str, str],
    apply: bool,
    pool_map_text: str,
    comp_bundle_b64: str,
    components: Set[str],
) -> bool:
    name, ip = item
    if not apply:
        expected: Dict[str, str] = {}
        if "pool-map" in components:
            expected["/etc/opl-primary-pools.map"] = sha256_bytes(pool_map_text.encode("utf-8"))
        if "user-env" in components:
            expected["/etc/profile.d/opl-user-env.sh"] = sha256_bytes((USER_ENV_DIR / "opl-user-env.sh").read_bytes())
            expected["/etc/profile.d/opl-storage-policy.sh"] = sha256_bytes((USER_ENV_DIR / "opl-storage-policy.sh").read_bytes())
            for tool in USER_ENV_TOOLS:
                expected[f"/usr/local/bin/{tool}"] = sha256_bytes((USER_ENV_DIR / "bin" / tool).read_bytes())
        p = ssh_run(ip, f"sha256sum {' '.join(expected.keys())} 2>/dev/null || true")
        if p.returncode != 0:
            print(f"FAIL  {name:14s} ({ip}): ssh error rc={p.returncode}")
            return False
        actual = {}
        for line in p.stdout.splitlines():
            parts = line.strip().split(None, 1)
            if len(parts) == 2:
                actual[parts[1]] = parts[0]
        drifted = [k for k, v in expected.items() if actual.get(k) != v]
        is_ok = len(drifted) == 0
        state = "OK" if is_ok else f"DRIFT({len(drifted)}: {', '.join(os.path.basename(x) for x in drifted)})"
        print(f"DRY   {name:14s} ({ip}): {state}")
        return is_ok

    ts = datetime.datetime.now().strftime("%Y%m%d")
    do_pool_map = int("pool-map" in components)
    do_user_env = int("user-env" in components)
    script = f"""set -euo pipefail
TMPD=$(mktemp -d /tmp/opl-sync-node.XXXXXX)
trap 'rm -rf "$TMPD"' EXIT
export TMPD
python3 - <<'PYEOF'
import base64, io, os, tarfile
raw = base64.b64decode("{comp_bundle_b64}")
with tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz") as tf:
    tf.extractall(os.environ["TMPD"])
PYEOF

if [ "{do_pool_map}" = "1" ]; then
  install -m 0644 "$TMPD/opl-primary-pools.map" /etc/opl-primary-pools.map
fi
if [ "{do_user_env}" = "1" ]; then
  if [ -f /etc/profile.d/opl-user-env.sh ] && ! cmp -s "$TMPD/user-env/opl-user-env.sh" /etc/profile.d/opl-user-env.sh && [ ! -f /etc/profile.d/opl-user-env.sh.bak.{ts} ]; then
    cp -a /etc/profile.d/opl-user-env.sh /etc/profile.d/opl-user-env.sh.bak.{ts}
  fi
  install -m 0644 "$TMPD/user-env/opl-user-env.sh" /etc/profile.d/opl-user-env.sh
  if [ -f /etc/profile.d/opl-storage-policy.sh ] && ! cmp -s "$TMPD/user-env/opl-storage-policy.sh" /etc/profile.d/opl-storage-policy.sh && [ ! -f /etc/profile.d/opl-storage-policy.sh.bak.{ts} ]; then
    cp -a /etc/profile.d/opl-storage-policy.sh /etc/profile.d/opl-storage-policy.sh.bak.{ts}
  fi
  install -m 0644 "$TMPD/user-env/opl-storage-policy.sh" /etc/profile.d/opl-storage-policy.sh
  for tool in {" ".join(USER_ENV_TOOLS)}; do
    install -m 0755 "$TMPD/user-env/bin/${{tool}}" "/usr/local/bin/${{tool}}"
  done
fi
echo "SYNC_NODE_OK $(hostname -s)"
"""
    p = ssh_run(ip, script, timeout=30)
    if p.returncode != 0:
        print(f"FAIL  {name:14s} ({ip}): {p.stderr.strip()}")
        return False
    print(f"APPLY {name:14s} ({ip}): {p.stdout.strip().splitlines()[-1]}")
    return True


def main() -> int:
    ap = argparse.ArgumentParser(description="OplCluster OOD、双池分流与共享工作区声明式同步工具")
    ap.add_argument("--self-test", action="store_true", help="运行离线配置与语法自检")
    ap.add_argument("--apply", action="store_true", help="真正下发更新（默认仅 --dry-run，发现漂移返回非零退出码）")
    ap.add_argument(
        "--allow-stale-checkout",
        action="store_true",
        help="允许从落后于 origin/main 的旧分支执行 --apply（仅用于显式应急回滚）",
    )
    ap.add_argument(
        "--only",
        default="all",
        help=f"可选组件过滤，默认 all；支持逗号组合：{','.join(ALL_COMPONENTS)}",
    )
    args = ap.parse_args()

    if args.self_test:
        return run_self_test()

    if args.apply:
        verify_checkout_freshness_for_apply(REPO_ROOT, allow_stale=args.allow_stale_checkout)

    edge_host, compute_hosts, non_compute_ids = load_cluster_topology()
    compute_ids = [nid for nid, _ in compute_hosts]
    components = parse_components(args.only)
    pool_map_text, _ = load_primary_pools_map()
    if args.apply and "ood-core" in components:
        template = parse_yaml_mapping(render_ood_portal_template(compute_ids))
        reasons, _ = validate_ood_portal_config(template, compute_ids, non_compute_ids, allow_placeholders=True)
        if reasons or template.get("servername") != PORTAL_SERVERNAME:
            raise ValueError(f"Invalid OOD template for {edge_host[0]}: {reasons}")
    portal_docs_files = build_portal_docs_files() if "portal-docs" in components else {}
    portal_engine_files = resolve_portal_engine_files() if "portal-api" in components else {}
    edge_b64 = (
        base64.b64encode(
            build_edge_bundle(pool_map_text, portal_docs_files, portal_engine_files, components, compute_ids)
        ).decode("ascii")
        if args.apply
        else ""
    )
    run_compute = bool(components & COMPUTE_COMPONENTS)
    comp_b64 = base64.b64encode(build_compute_bundle(pool_map_text)).decode("ascii") if (args.apply and run_compute) else ""

    ok_edge = check_or_apply_edge(
        edge_host,
        compute_ids,
        non_compute_ids,
        args.apply,
        pool_map_text,
        portal_docs_files,
        portal_engine_files,
        edge_b64,
        components,
    )
    node_results: List[bool] = []
    if run_compute:
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
            node_results = list(
                ex.map(
                    lambda item: check_or_apply_compute(item, args.apply, pool_map_text, comp_b64, components),
                    compute_hosts,
                )
            )
    total_hosts = 1 + len(node_results)
    ok_hosts = int(ok_edge) + sum(1 for r in node_results if r)
    all_ok = ok_edge and all(node_results)
    print(f"Summary: mode={'APPLY' if args.apply else 'DRY-RUN'} only={','.join(sorted(components))} ok={ok_hosts}/{total_hosts}")
    return 0 if all_ok else 1


if __name__ == "__main__":
    sys.exit(main())
