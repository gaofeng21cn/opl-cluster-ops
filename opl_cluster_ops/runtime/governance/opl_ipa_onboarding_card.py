#!/usr/bin/env python3
"""管理员 FreeIPA 首登发号卡片生成、状态汇总与忘密重置工具（严禁入 Git 任何明文口令）。"""

import os as _opl_os, sys as _opl_sys
for _opl_d in (_opl_os.path.dirname(_opl_os.path.abspath(__file__)), _opl_os.path.dirname(_opl_os.path.dirname(_opl_os.path.abspath(__file__))), _opl_os.path.join(_opl_os.path.dirname(_opl_os.path.dirname(_opl_os.path.abspath(__file__))), 'telemetry'), _opl_os.path.dirname(_opl_os.path.dirname(_opl_os.path.dirname(_opl_os.path.abspath(__file__))))):
    if _opl_os.path.isdir(_opl_d) and _opl_d not in _opl_sys.path:
        _opl_sys.path.insert(0, _opl_d)

import argparse
import datetime
import json
import os
import re
import subprocess
import sys
import tempfile

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
if SCRIPT_DIR not in sys.path:
    sys.path.insert(0, SCRIPT_DIR)
try:
    import opl_cluster_config as _cfg_bus
except Exception:  # pragma: no cover
    _cfg_bus = None

_CLUSTER_CFG = _cfg_bus.load_cluster_config() if _cfg_bus else {}
_CARD_POL = (_cfg_bus.load_policy("governance", _CLUSTER_CFG) if _cfg_bus else {}).get("onboardingCard") or {}
_BRAND_CFG = _CLUSTER_CFG.get("brand") or {}
_CTRL_CFG = _CLUSTER_CFG.get("controlPlane") or {}
_EDGE_CFG = _CLUSTER_CFG.get("edge") or {}
_PATHS_CFG = _CLUSTER_CFG.get("paths") or {}

BRAND_SHORT = str(_BRAND_CFG.get("shortName") or "OplCluster").strip()
PORTAL_BASE_URL = str(_BRAND_CFG.get("portalBaseUrl") or "https://hpc.example.test").strip().rstrip("/")
DOCS_URL = str(_BRAND_CFG.get("docsUrl") or f"{PORTAL_BASE_URL}/docs/").strip()
ARCHIVE_SEARCH_PATH = str(_BRAND_CFG.get("archiveSearchPath") or "/archive-search/").strip()
IPA_UI_PATH = str(_BRAND_CFG.get("ipaUiUrl") or "/ipa/ui/").strip()
IPA_UI_FULL_URL = IPA_UI_PATH if IPA_UI_PATH.startswith("http") else f"{PORTAL_BASE_URL}{IPA_UI_PATH}"
ARCHIVE_SEARCH_FULL_URL = (
    ARCHIVE_SEARCH_PATH if ARCHIVE_SEARCH_PATH.startswith("http") else f"{PORTAL_BASE_URL}{ARCHIVE_SEARCH_PATH}"
)
EDGE_HOST = str(_EDGE_CFG.get("host") or "edge-01").strip()
EDGE_IP = str(_EDGE_CFG.get("ip") or "192.0.2.29").strip()
OUTBOUND_PROXY_URL = str(_EDGE_CFG.get("outboundProxyUrl") or f"http://{EDGE_IP}:7890").strip()
_CTRL_HOSTS = [str(h).strip() for h in (_CTRL_CFG.get("hosts") or []) if str(h).strip()]
STANDBY_CTRL_HOST = _CTRL_HOSTS[1] if len(_CTRL_HOSTS) >= 2 else ""

DEFAULT_ACCOUNTS_JSON = (
    str(_cfg_bus.resolve_instance_path(str(_PATHS_CFG.get("managedAccountsFile") or "inventory/managed-accounts.json"), _CLUSTER_CFG))
    if _cfg_bus
    else os.path.join(REPO_ROOT, "inventory", "managed-accounts.json")
)
_SECRETS_ROOT = (
    os.path.join(REPO_ROOT, "secrets")
    if os.path.isdir(os.path.join(REPO_ROOT, "secrets"))
    else str(_CTRL_CFG.get("secretsDir") or os.path.join(REPO_ROOT, "secrets"))
)
DEFAULT_PASSWORDS_DIR = os.path.join(_SECRETS_ROOT, "initial-passwords")
DEFAULT_ADMIN_ENV = os.path.join(_SECRETS_ROOT, "freeipa-admin.env")
DEFAULT_IPA_CONTAINER = str(_CARD_POL.get("ipaContainer") or "freeipa-01").strip()
ADMIN_CONTACTS_LABEL = str(_CARD_POL.get("adminContactsLabel") or "集群管理员").strip()

JOINED_IPA_HOSTS = set(
    _CARD_POL["joinedIpaHosts"]
    if "joinedIpaHosts" in _CARD_POL
    else [
        "edge-01",
        "cpu-compute-01", "cpu-compute-02", "cpu-compute-03", "cpu-compute-04",
        "cpu-node-01", "cpu-node-02", "cpu-node-03",
        "cpu-bigmem-01", "cpu-bigmem-02", "cpu-bigmem-03",
        "gpu-tier2-01",
    ]
)

QOS_SUMMARY = {
    "internal": "internal（组内高优可礼让重排 collab_ext；单人上限 8 GPU / 768 CPU / 2T RAM / 64 并发，最长 30 天）",
    "collab_trusted": "collab_trusted（联合课题高优可礼让重排 collab_ext；单人上限 4 GPU / 384 CPU / 1T RAM / 32 并发，最长 14 天）",
    "collab_ext": "collab_ext（非本组课题可被组内与联合课题重排；默认提交统一 cpu 池，单人上限 1 GPU / 32 CPU / 64G RAM / 3 并发，最长 12 小时）",
    "admin": "admin（集群管理员，不限配额）",
}

TIER_LABELS = {
    "internal": "课题组成员 (internal)",
    "collab_trusted": "联合课题合作者 (collab_trusted)",
    "collab_ext": "非本组课题成员 (collab_ext)",
    "admin": "集群管理员 (admin)",
}

LEGACY_NOTES_ORDER = list(
    _CARD_POL["legacyNotesOrder"]
    if "legacyNotesOrder" in _CARD_POL
    else [
        "cpu-bigmem-03",
        "gpu-tier1-01",
        "gpu-tier2-01",
        "gpu-xpu-01",
        "gpu-ws-01",
    ]
)


def _file_priority_rank(filename: str) -> int:
    """Tie-breaker when two files share equal mtime so newer batch formats win cleanly."""
    if filename == "admin-resets.json":
        return 99
    if filename.startswith("batch-"):
        return 30
    if filename.startswith("ai3090-"):
        return 20
    if filename.startswith("wave38-"):
        return 5
    return 10


def parse_password_file(path: str):
    """Parse one initial-password file (JSON or TSV) -> list of (username, password)."""
    bn = os.path.basename(path)
    entries = []
    if bn.endswith(".json"):
        with open(path, encoding="utf-8") as f:
            obj = json.load(f)
        if not isinstance(obj, dict):
            return entries
        if isinstance(obj.get("passwords"), dict):
            for user, pwd in obj["passwords"].items():
                if isinstance(pwd, str) and pwd:
                    entries.append((str(user).strip(), pwd))
        else:
            for user, val in obj.items():
                if isinstance(val, dict):
                    pwd = val.get("initial_password") or val.get("password")
                    if isinstance(pwd, str) and pwd:
                        entries.append((str(user).strip(), pwd))
        return entries

    with open(path, encoding="utf-8") as f:
        for raw in f:
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            if "\t" in line:
                cols = line.split("\t")
            else:
                cols = line.split()
            if not cols:
                continue
            user = cols[0].strip()
            pwd = None
            for col in cols[1:]:
                if col.startswith("initial_password="):
                    pwd = col.split("=", 1)[1].strip()
                    break
                if col.startswith("password="):
                    pwd = col.split("=", 1)[1].strip()
                    break
            if pwd is None:
                if len(cols) >= 5:
                    pwd = cols[4].strip()
                elif len(cols) == 2:
                    pwd = cols[1].strip()
                elif ":" in cols[0] and len(cols) == 1:
                    user, pwd = cols[0].split(":", 1)
                    user, pwd = user.strip(), pwd.strip()
            if user and pwd:
                entries.append((user, pwd))
    return entries


def load_initial_passwords(passwords_dir: str) -> dict:
    """Load and merge initial passwords by ascending (mtime, priority, name) so newer overrides older."""
    merged = {}
    if not os.path.isdir(passwords_dir):
        return merged

    files = []
    for name in os.listdir(passwords_dir):
        if name.startswith(".") or name.endswith(".tmp"):
            continue
        fp = os.path.join(passwords_dir, name)
        if not os.path.isfile(fp):
            continue
        st = os.stat(fp)
        files.append((st.st_mtime, _file_priority_rank(name), name, fp))

    files.sort(key=lambda item: (item[0], item[1], item[2]))
    for mtime, _, name, fp in files:
        for user, pwd in parse_password_file(fp):
            merged[user] = {
                "password": pwd,
                "source": name,
                "mtime": mtime,
            }
    return merged


def load_managed_accounts(accounts_json: str):
    """Load managed-accounts.json -> (accounts_list, host_groups_dict, tier_defaults)."""
    with open(accounts_json, encoding="utf-8") as f:
        data = json.load(f)
    return (
        data.get("accounts", []),
        data.get("hostGroups", {}),
        data.get("tierDefaults", {}),
    )


def resolve_authorized_hosts(account: dict, host_groups: dict):
    """Resolve user's authorized nodes split into (joined_ipa_nodes, dual_track_legacy_nodes)."""
    tier = account.get("tier", "collab_ext")
    candidates = []

    if tier == "internal":
        candidates.extend([
            "edge-01",
            "cpu-compute-01", "cpu-compute-02", "cpu-compute-03", "cpu-compute-04",
            "cpu-node-01", "cpu-node-02", "cpu-node-03",
            "cpu-bigmem-01", "cpu-bigmem-02", "cpu-bigmem-03",
        ])
    elif tier in ("collab_trusted", "collab_ext"):
        candidates.extend(["edge-01", "cpu-node-01", "cpu-node-02", "cpu-node-03"])

    for grp in account.get("groups", []):
        for host_obj in host_groups.get(grp, []):
            hid = host_obj.get("id")
            if hid:
                candidates.append(hid)

    for hid in account.get("hosts", []):
        if hid:
            candidates.append(hid)

    seen = set()
    joined = []
    legacy = []
    for h in candidates:
        if h in seen:
            continue
        seen.add(h)
        if h in JOINED_IPA_HOSTS:
            joined.append(h)
        elif h in LEGACY_NOTES_ORDER:
            legacy.append(h)

    return joined, legacy


def _compress_host_list(hosts: list) -> str:
    """Compact consecutive numbered nodes like cpu-compute-01..04 for concise card display."""
    s = set(hosts)
    out = []
    if EDGE_HOST in s:
        out.append(f"{EDGE_HOST} ({EDGE_IP} 统一入口)")
    for prefix, count in (("cpu-compute", 4), ("cpu-node", 3), ("cpu-bigmem", 3)):
        names = [f"{prefix}-0{i}" for i in range(1, count + 1)]
        if all(n in s for n in names):
            out.append(f"{prefix}-01..0{count}")
        else:
            out.extend([n for n in names if n in s])
    for extra in hosts:
        if not (
            extra == EDGE_HOST
            or extra.startswith("cpu-compute-0")
            or extra.startswith("cpu-node-0")
            or extra.startswith("cpu-bigmem-0")
        ):
            out.append(extra)
    return ", ".join(out) if out else EDGE_HOST


def format_summary_table(accounts: list, vault: dict, include_admin: bool = False) -> str:
    """Render redacted summary table of accounts, pubkey count, and initial-password status."""
    rows = []
    with_key = 0
    need_key = 0
    vault_ok = 0
    vault_missing = 0

    for acc in accounts:
        if acc.get("tier") == "admin" and not include_admin:
            continue
        user = acc["username"]
        uid = acc["uid"]
        tier = acc.get("tier", "-")
        n_keys = len(acc.get("sshPubKeys") or [])
        if n_keys > 0:
            with_key += 1
            key_str = f"{n_keys} 把 (已有公钥)"
        else:
            need_key += 1
            key_str = "0 把 (需首登传钥)"

        v = vault.get(user)
        if v:
            vault_ok += 1
            v_str = f"OK ({v['source']})"
        elif acc.get("tier") == "admin":
            v_str = "N/A (admin 本地保留)"
        else:
            vault_missing += 1
            v_str = "MISSING"

        rows.append((user, str(uid), tier, key_str, v_str))

    lines = [
        f"总计非管理 FreeIPA 成员: {len(rows)} 人 | 台账已有公钥: {with_key} 人 | 需首登传公钥: {need_key} 人 | 初始密码命中: {vault_ok} / {len(rows)} (缺失 {vault_missing})",
        "",
        f"{'用户名':<16} {'UID':<6} {'级别':<15} {'台账 SSH 公钥':<20} {'初始密码文件来源'}",
        "-" * 92,
    ]
    for user, uid, tier, key_str, v_str in rows:
        lines.append(f"{user:<16} {uid:<6} {tier:<15} {key_str:<20} {v_str}")
    return "\n".join(lines)


def format_user_card(acc: dict, host_groups: dict, vault_entry, show_password: bool) -> str:
    """Render a copy-pasteable 1-on-1 Chinese onboarding card for one member."""
    user = acc["username"]
    uid = acc["uid"]
    tier = acc.get("tier", "collab_ext")
    tier_label = TIER_LABELS.get(tier, tier)
    qos_text = QOS_SUMMARY.get(tier, tier)
    joined, legacy = resolve_authorized_hosts(acc, host_groups)
    keys = acc.get("sshPubKeys") or []

    if vault_entry:
        pwd = vault_entry["password"]
        src = vault_entry["source"]
        if show_password:
            pwd_line = f"{pwd}    （来源: {src}；首次登录门户必须立即改密，请勿转发或发群）"
        else:
            pwd_line = f"<已脱敏隐藏，长度 {len(pwd)} 位；来源: {src} — 管理员终端加 --show-password 查看明文>"
    else:
        pwd_line = "<未在 secrets/initial-passwords 命中；请联系管理员执行 --reset-password 重置>"

    joined_str = _compress_host_list(joined)
    legacy_str = (
        ", ".join(legacy) + "（双轨过渡期暂沿用原本地账号，切换完成前勿强行删旧进程）"
        if legacy
        else "无额外老机占位（仅使用上方已入域集群）"
    )

    proxy_tail = f" | 出口代理：{OUTBOUND_PROXY_URL}" if OUTBOUND_PROXY_URL else ""
    lines = [
        f"【{BRAND_SHORT} 集群统一账号首登通知卡片 — {user}】",
        f"- 用户名：{user}",
        f"- 统一 UID：{uid}",
        f"- 账号分级：{tier_label}",
        f"- Slurm 配额：{qos_text}",
        f"- 已入域可用节点（FreeIPA 立即生效）：{joined_str}",
        f"- 双轨过渡老节点：{legacy_str}",
        f"- FreeIPA 自助改密与公钥门户：{IPA_UI_FULL_URL} （经 VPN/内网 `:443` 直通，原生权威 HTTPS 证书免导证书）",
        f"- 一次性初始密码：{pwd_line}",
        "",
    ]

    if len(keys) > 0:
        lines.extend([
            f"【您的上机路径：情况 A — 已有 {len(keys)} 把旧公钥预导入 FreeIPA】",
            f"1. 原常用电脑可直接免密登录入口机与新 CPU 池：`ssh {user}@{EDGE_IP}`（直接打开浏览器或用 `ssh` 验证即可）。",
            f"2. 强烈建议尽快用上方「一次性初始密码」登录一次 FreeIPA 门户（{IPA_UI_FULL_URL}），按提示修改为个人新密码，方便后续自己在新电脑增加/替换 SSH 公钥与登录网页工作台。",
        ])
    else:
        lines.extend([
            "【您的上机路径：情况 B — 尚未配置 SSH 公钥（3 步极简上手）】",
            "1. 如本机尚无密钥，先在本机终端运行：`ssh-keygen -t ed25519`（一路回车即可），然后查看公钥内容：`cat ~/.ssh/id_ed25519.pub`。",
            f"2. 浏览器打开 `{IPA_UI_FULL_URL}`，用用户名与上方「一次性初始密码」登录，按页面提示立即修改为个人新密码。",
            f"3. 登录后进入个人详情页 `SSH public keys` -> `Add`，粘贴 `id_ed25519.pub` 全文并保存；约 10 秒全网同步后即可直接：`ssh {user}@{EDGE_IP}`（换新电脑或无公钥阶段也可临时输入密码登录此入口机）。",
        ])

    lines.extend([
        "",
        f"【常用配套入口（全部经 {PORTAL_BASE_URL} `:443` 统一入口直达）】",
        f"- 科研统一门户（RStudio / JupyterLab / VS Code / 文件）：{PORTAL_BASE_URL}",
        f"- 新手上机与排障教程站（Slurm 模板 / 存储规范 / FAQ）：{DOCS_URL}",
        f"- 冷归档只读全文检索：{ARCHIVE_SEARCH_FULL_URL}{proxy_tail}",
        f"- 若初始密码已过期、忘记密码或需申请调整权限，请联系管理员{ADMIN_CONTACTS_LABEL}协助（10 秒生效）。",
    ])
    return "\n".join(lines)


def _read_ipa_admin_password(admin_env_path: str) -> str:
    """Read exact IPA_ADMIN_PASSWORD line from freeipa-admin.env without touching IPA_DM_PASSWORD."""
    with open(admin_env_path, encoding="utf-8") as f:
        for raw in f:
            line = raw.strip()
            if line.startswith("IPA_ADMIN_PASSWORD="):
                return line.split("=", 1)[1].strip()
    raise RuntimeError(f"IPA_ADMIN_PASSWORD not found in {admin_env_path}")


def _atomic_update_reset_vault(passwords_dir: str, username: str, uid: int, new_password: str) -> str:
    """Atomically record reset password in <passwords_dir>/admin-resets.json (mode 0600)."""
    os.makedirs(passwords_dir, exist_ok=True)
    reset_path = os.path.join(passwords_dir, "admin-resets.json")
    data = {}
    if os.path.exists(reset_path):
        with open(reset_path, encoding="utf-8") as f:
            existing = json.load(f)
        if isinstance(existing, dict):
            data = existing

    data[username] = {
        "uid": uid,
        "initial_password": new_password,
        "updated_at": datetime.datetime.now().astimezone().isoformat(timespec="seconds"),
        "title": "Admin FreeIPA random password reset (force change on login)",
    }

    fd, tmp_path = tempfile.mkstemp(prefix=".admin-resets.", suffix=".tmp", dir=passwords_dir)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False, indent=2)
            f.write("\n")
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_path, reset_path)
        os.chmod(reset_path, 0o600)
    except Exception:
        if os.path.exists(tmp_path):
            os.unlink(tmp_path)
        raise
    return reset_path


def reset_user_password(
    username: str,
    uid: int,
    admin_env_path: str,
    ipa_container: str,
    passwords_dir: str,
) -> dict:
    """Run `ipa user-mod <user> --random` inside freeipa container and store in admin-resets.json."""
    if not re.fullmatch(r"[a-z0-9_-]+", username):
        raise ValueError(f"Invalid FreeIPA username: {username}")
    admin_pw = _read_ipa_admin_password(admin_env_path)
    proc = subprocess.run(
        [
            "podman",
            "exec",
            "-i",
            ipa_container,
            "bash",
            "-c",
            'set -euo pipefail; kinit admin >/dev/null; ipa user-mod "$1" --random',
            "_",
            username,
        ],
        input=admin_pw + "\n",
        capture_output=True,
        text=True,
        timeout=30,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"FreeIPA reset failed (rc={proc.returncode}): {proc.stderr.strip()}")

    m = re.search(r"Random password:\s*(\S+)", proc.stdout)
    if not m:
        raise RuntimeError("Could not parse Random password from FreeIPA output.")
    new_pwd = m.group(1).strip()
    _atomic_update_reset_vault(passwords_dir, username, uid, new_pwd)
    return {
        "password": new_pwd,
        "source": "admin-resets.json",
        "mtime": datetime.datetime.now().timestamp(),
    }


def run_self_test() -> int:
    """Offline self-test verifying all 4 vault formats, precedence, masking, card branching, and SSOT."""
    accounts, host_groups, _ = load_managed_accounts(DEFAULT_ACCOUNTS_JSON)
    non_admin = [a for a in accounts if a.get("tier") != "admin"]
    assert len(non_admin) >= 3, f"Expected >=3 non-admin accounts, got {len(non_admin)}"

    with tempfile.TemporaryDirectory(prefix="ipa_card_test_") as td:
        p_wave = os.path.join(td, "wave-restored-members.json")
        with open(p_wave, "w", encoding="utf-8") as f:
            json.dump({"created": "2026-12-13", "passwords": {"alice": "MockOld_Token01", "bob": "MockBob_Token02"}}, f)
        os.utime(p_wave, (1000, 1000))

        p_wl = os.path.join(td, "gpu-whitelist-freeipa-20261213.json")
        with open(p_wl, "w", encoding="utf-8") as f:
            json.dump({"alice": {"uid": 2001, "initial_password": "MockNewAlice_Token99"}}, f)
        os.utime(p_wl, (2000, 2000))

        p_tiers = os.path.join(td, "batch-20261213-tiers.txt")
        with open(p_tiers, "w", encoding="utf-8") as f:
            f.write("bob\tuid=2002\tgroups=grp-internal\tinitial_password=MockBob_Token03\n")
        os.utime(p_tiers, (3000, 3000))

        p_tiers2 = os.path.join(td, "batch-20261213-tiers2.txt")
        with open(p_tiers2, "w", encoding="utf-8") as f:
            f.write("# username\tuid\ttier\tssh_keys_imported\tinitial_password\n")
            f.write("carol\t2003\tcollab_ext\t0\tMockCarol_Token04\n")
        os.utime(p_tiers2, (4000, 4000))

        vault = load_initial_passwords(td)
        assert vault["alice"]["password"] == "MockNewAlice_Token99"
        assert vault["alice"]["source"] == "gpu-whitelist-freeipa-20261213.json"
        assert vault["bob"]["password"] == "MockBob_Token03"
        assert vault["carol"]["password"] == "MockCarol_Token04"

        summary = format_summary_table(accounts, vault)
        assert "MockNewAlice_Token99" not in summary
        assert "MockBob_Token03" not in summary
        assert f"{len(non_admin)} 人" in summary

        by_user = {a["username"]: a for a in accounts}
        alice_masked = format_user_card(by_user["alice"], host_groups, vault.get("alice"), show_password=False)
        assert "MockNewAlice_Token99" not in alice_masked
        assert "已脱敏隐藏" in alice_masked
        assert "情况 A" in alice_masked

        carol_shown = format_user_card(by_user["carol"], host_groups, vault.get("carol"), show_password=True)
        assert "MockCarol_Token04" in carol_shown
        assert "情况 B" in carol_shown
        assert "edge-01" in carol_shown

        # Verify atomic write update preserves sibling entries
        _atomic_update_reset_vault(td, "carol", 2003, "MockResetCarol_Token05")
        vault2 = load_initial_passwords(td)
        assert vault2["carol"]["password"] == "MockResetCarol_Token05"
        assert vault2["carol"]["source"] == "admin-resets.json"
        _atomic_update_reset_vault(td, "alice", 2001, "MockResetAlice_Token06")
        with open(os.path.join(td, "admin-resets.json"), encoding="utf-8") as f:
            rst = json.load(f)
        assert "carol" in rst and "alice" in rst

    print(f"[opl-ipa-onboarding-card] SELF-TEST PASSED ({len(non_admin)} non-admin FreeIPA users, 4 formats, precedence, masking & atomic reset).")
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(description="OplCluster FreeIPA 首登发号卡片与忘密重置工具")
    parser.add_argument("--accounts-json", default=DEFAULT_ACCOUNTS_JSON, help="managed-accounts.json 路径")
    parser.add_argument("--passwords-dir", default=DEFAULT_PASSWORDS_DIR, help="初始密码密库目录路径")
    parser.add_argument("--admin-env", default=DEFAULT_ADMIN_ENV, help="freeipa-admin.env 路径")
    parser.add_argument("--ipa-container", default=DEFAULT_IPA_CONTAINER, help="FreeIPA 容器名 (默认 freeipa-01)")
    parser.add_argument("--summary", action="store_true", help="输出脱敏状态汇总表（默认行为，绝不打印密码）")
    parser.add_argument("--include-admin", action="store_true", help="在 --summary 中包含 admin/opsadmin 行")
    parser.add_argument("--user", action="append", default=[], help="指定用户名生成单人首登通知卡片（可重复传参）")
    parser.add_argument("--show-password", action="store_true", help="在单人卡片中显示一次性初始密码明文（仅管理员终端私下发放使用）")
    parser.add_argument("--reset-password", action="store_true", help="调用 FreeIPA 重置指定用户随机口令并原子落盘 admin-resets.json")
    parser.add_argument("--self-test", action="store_true", help="运行离线确定性自测")

    args = parser.parse_args(argv)
    if args.self_test:
        return run_self_test()

    accounts, host_groups, _ = load_managed_accounts(args.accounts_json)
    by_user = {a["username"]: a for a in accounts}

    if args.reset_password:
        if not args.user:
            print("ERROR: --reset-password requires at least one --user <username>.", file=sys.stderr)
            return 2
        vault = load_initial_passwords(args.passwords_dir)
        for idx, uname in enumerate(args.user):
            if uname not in by_user:
                print(f"ERROR: unknown managed account '{uname}'.", file=sys.stderr)
                return 2
            acc = by_user[uname]
            entry = reset_user_password(uname, int(acc["uid"]), args.admin_env, args.ipa_container, args.passwords_dir)
            vault[uname] = entry
            print(f"[OK] Reset FreeIPA random password for '{uname}' -> {args.passwords_dir}/admin-resets.json")
            if STANDBY_CTRL_HOST:
                print(f"[REMINDER] Sync secrets/initial-passwords/admin-resets.json to {STANDBY_CTRL_HOST} standby host.")
            if idx > 0:
                print("\n" + "=" * 72 + "\n")
            print(format_user_card(acc, host_groups, entry, show_password=args.show_password))
        return 0

    vault = load_initial_passwords(args.passwords_dir)
    if args.user and not args.summary:
        for idx, uname in enumerate(args.user):
            if uname not in by_user:
                print(f"ERROR: unknown managed account '{uname}'.", file=sys.stderr)
                return 2
            if idx > 0:
                print("\n" + "=" * 72 + "\n")
            print(format_user_card(by_user[uname], host_groups, vault.get(uname), show_password=args.show_password))
        return 0

    print(format_summary_table(accounts, vault, include_admin=args.include_admin))
    return 0


if __name__ == "__main__":
    sys.exit(main())
