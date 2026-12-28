#!/usr/bin/env python3
"""从 inventory/managed-accounts.json + inventory/identity-directory.json 导出无敏感字段的成员通讯录并同步到边缘节点 alert-bridge。

仅导出 username / email / display_name (优先采用规范中文姓名) / role / tier / state / primary_pool，绝不导出 sshPubKeys 或凭据。

用法：
  ./scripts/sync-alert-member-directory.py --dry-run
  ./scripts/sync-alert-member-directory.py --output /tmp/member-directory.json
  ./scripts/sync-alert-member-directory.py --apply
  ./scripts/sync-alert-member-directory.py --self-test
"""

from __future__ import annotations

import os as _opl_os, sys as _opl_sys
for _opl_d in (_opl_os.path.dirname(_opl_os.path.abspath(__file__)), _opl_os.path.dirname(_opl_os.path.dirname(_opl_os.path.abspath(__file__))), _opl_os.path.join(_opl_os.path.dirname(_opl_os.path.dirname(_opl_os.path.abspath(__file__))), 'telemetry'), _opl_os.path.dirname(_opl_os.path.dirname(_opl_os.path.dirname(_opl_os.path.abspath(__file__))))):
    if _opl_os.path.isdir(_opl_d) and _opl_d not in _opl_sys.path:
        _opl_sys.path.insert(0, _opl_d)

import argparse
import datetime as dt
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, Iterable, Optional, Set

from opl_cluster_config import (
    clear_config_cache,
    load_cluster_config,
    load_policy,
    resolve_instance_path,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")

DEFAULT_ACCOUNTS = REPO_ROOT / "inventory" / "managed-accounts.json"
DEFAULT_IDENTITY = REPO_ROOT / "inventory" / "identity-directory.json"
DEFAULT_REMOTE_HOST = "edge-01"
DEFAULT_REMOTE_PATH = "/srv/monitoring/alert-bridge/member-directory.json"
DEFAULT_EXCLUDED_ROLES: Set[str] = {"ops_vendor"}
DEFAULT_SOURCE_LABEL = "inventory/managed-accounts.json + inventory/identity-directory.json"


def reload_runtime_config(config_path: Optional[str | Path] = None) -> Dict[str, Any]:
    """从 cluster.json 与 notify-policy.json 刷新运行时默认参数。"""
    global DEFAULT_ACCOUNTS, DEFAULT_IDENTITY, DEFAULT_REMOTE_HOST
    global DEFAULT_REMOTE_PATH, DEFAULT_EXCLUDED_ROLES, DEFAULT_SOURCE_LABEL

    cfg = load_cluster_config(config_path)
    notify_pol = load_policy("notify", cfg)
    paths_cfg = cfg.get("paths") or {}
    edge_cfg = cfg.get("edge") or {}

    acc_rel = str(paths_cfg.get("managedAccountsFile") or "inventory/managed-accounts.json")
    id_rel = str(paths_cfg.get("identityDirectoryFile") or "inventory/identity-directory.json")
    DEFAULT_ACCOUNTS = resolve_instance_path(acc_rel, cfg)
    DEFAULT_IDENTITY = resolve_instance_path(id_rel, cfg)
    DEFAULT_REMOTE_HOST = str(edge_cfg.get("host") or "edge-01")
    DEFAULT_REMOTE_PATH = str(
        edge_cfg.get("alertBridgeMemberDirPath") or "/srv/monitoring/alert-bridge/member-directory.json"
    )
    raw_roles = ((notify_pol.get("memberDirectorySync") or {}).get("excludedRoles")) or ["ops_vendor"]
    DEFAULT_EXCLUDED_ROLES = {str(r).strip().lower() for r in raw_roles if str(r).strip()}
    DEFAULT_SOURCE_LABEL = f"{acc_rel} + {id_rel}"
    return cfg


reload_runtime_config()


def _extract_display_name(comment: str, username: str, zh_map: Dict[str, str]) -> str:
    zh = str(zh_map.get(username) or "").strip()
    if zh:
        return zh
    raw = str(comment or "").strip()
    if not raw:
        return username
    # 兜底保留括号/逗号/竖线前的完整姓名（保留英文名中间空格，如 "Feng Gao"）
    head = re.split(r"[(\[（,，|/]+", raw, maxsplit=1)[0].strip()
    return head or username


def build_member_directory(
    accounts_data: Dict[str, Any],
    identity_data: Optional[Dict[str, Any]] = None,
    *,
    excluded_roles: Optional[Iterable[str]] = None,
    source_label: Optional[str] = None,
) -> Dict[str, Any]:
    rows = accounts_data.get("accounts") if isinstance(accounts_data, dict) else []
    if not isinstance(rows, list):
        rows = []
    eff_excluded_roles = (
        {str(r).strip().lower() for r in excluded_roles if str(r).strip()}
        if excluded_roles is not None
        else set(DEFAULT_EXCLUDED_ROLES)
    )
    zh_map: Dict[str, str] = {}
    excluded_ops: set[str] = set()
    if isinstance(identity_data, dict):
        raw_map = identity_data.get("userDisplayNames")
        if isinstance(raw_map, dict):
            zh_map = {str(k).strip().lower(): str(v).strip() for k, v in raw_map.items() if k and v}
        raw_ops = identity_data.get("opsViewerOnlyUsers")
        if isinstance(raw_ops, list):
            excluded_ops = {str(u).strip().lower() for u in raw_ops if str(u).strip()}
    members: Dict[str, Dict[str, Any]] = {}
    excluded_ops_cnt = 0
    for row in rows:
        if not isinstance(row, dict):
            continue
        username = str(row.get("username") or "").strip().lower()
        if not username:
            continue
        role_val = str(row.get("role") or "member").strip()
        if username in excluded_ops or role_val.lower() in eff_excluded_roles:
            excluded_ops_cnt += 1
            continue
        email = str(row.get("email") or "").strip()
        if email and not _EMAIL_RE.match(email):
            email = ""
        members[username] = {
            "username": username,
            "email": email,
            "display_name": _extract_display_name(str(row.get("comment") or ""), username, zh_map),
            "role": role_val,
            "tier": str(row.get("tier") or "").strip(),
            "state": str(row.get("state") or "active").strip().lower(),
            "primary_pool": str(row.get("primaryPool") or "").strip(),
        }
    return {
        "schema_version": 2,
        "generated_at": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "source": source_label or DEFAULT_SOURCE_LABEL,
        "excluded_ops_vendor": excluded_ops_cnt,
        "members": dict(sorted(members.items())),
    }


def write_atomic(path: Path, payload: Dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.tmp.{os.getpid()}")
    with tmp.open("w", encoding="utf-8") as fh:
        fh.write(json.dumps(payload, ensure_ascii=False, indent=2) + "\n")
        fh.flush()
        os.fsync(fh.fileno())
    os.chmod(tmp, 0o644)
    os.replace(tmp, path)


def apply_remote(host: str, remote_path: str, payload: Dict[str, Any]) -> None:
    data = (json.dumps(payload, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
    remote_dir = os.path.dirname(remote_path)
    remote_cmd = (
        f"sudo -n install -d -m 0755 '{remote_dir}' && "
        f"tmp='{remote_path}.tmp.$$' && "
        f"sudo -n tee \"$tmp\" >/dev/null && "
        f"sudo -n chmod 0644 \"$tmp\" && "
        f"sudo -n mv -f \"$tmp\" '{remote_path}'"
    )
    ssh_cmd = [
        "ssh",
        "-o", "BatchMode=yes",
        "-o", "ConnectTimeout=8",
        "-o", "ControlMaster=no",
        "-o", "ControlPath=none",
        host,
        remote_cmd,
    ]
    proc = subprocess.run(ssh_cmd, input=data, capture_output=True, timeout=20)
    if proc.returncode != 0:
        err = proc.stderr.decode("utf-8", errors="replace").strip()
        raise RuntimeError(f"ssh apply to {host}:{remote_path} failed (rc={proc.returncode}): {err}")


def self_test() -> int:
    reload_runtime_config()
    sample = {
        "accounts": [
            {
                "username": "member20",
                "email": "user1@example.test",
                "comment": "Member Twenty (Internal Researcher)",
                "role": "member",
                "tier": "internal",
                "state": "active",
                "primaryPool": "pool1p",
                "sshPubKeys": ["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey0001"],
            },
            {
                "username": "newguest",
                "email": "guest@example.org",
                "comment": "Zhang San (External)",
                "role": "member",
                "tier": "collab_ext",
                "state": "active",
            },
            {
                "username": "member17",
                "email": "ops@example.org",
                "comment": "Vendor Ops",
                "role": "ops_vendor",
                "tier": "collab_ext",
                "state": "active",
            },
            {
                "username": "retired_x",
                "email": "bad-email",
                "comment": "",
                "state": "retired",
            },
        ]
    }
    ident = {"userDisplayNames": {"member20": "研究员-MEMBER20"}, "opsViewerOnlyUsers": ["member17"]}
    out = build_member_directory(sample, identity_data=ident)
    assert out["schema_version"] == 2
    assert set(out["members"].keys()) == {"member20", "newguest", "retired_x"}
    assert out["excluded_ops_vendor"] == 1
    sh = out["members"]["member20"]
    assert sh["email"] == "user1@example.test" and sh["display_name"] == "研究员-MEMBER20" and sh["tier"] == "internal"
    assert "sshPubKeys" not in sh
    assert out["members"]["newguest"]["display_name"] == "Zhang San"
    assert out["members"]["retired_x"]["email"] == ""
    assert out["members"]["retired_x"]["display_name"] == "retired_x"

    with tempfile.TemporaryDirectory() as td:
        fp = Path(td) / "member-directory.json"
        write_atomic(fp, out)
        loaded = json.loads(fp.read_text(encoding="utf-8"))
        assert len(loaded["members"]) == 3

        # 验证 OPL_CLUSTER_CONFIG 外部实例配置注入
        custom_cfg = Path(td) / "cluster.json"
        write_atomic(
            custom_cfg,
            {
                "schemaVersion": 1,
                "clusterId": "acme-hpc",
                "edge": {
                    "host": "edge-01",
                    "ip": "192.0.2.20",
                    "alertBridgeMemberDirPath": "/var/lib/acme-alert-bridge/member-directory.json",
                },
            },
        )
        clear_config_cache()
        reload_runtime_config(custom_cfg)
        assert DEFAULT_REMOTE_HOST == "edge-01"
        assert DEFAULT_REMOTE_PATH == "/var/lib/acme-alert-bridge/member-directory.json"
    clear_config_cache()
    reload_runtime_config()
    print("PASS sync-alert-member-directory self-test: zh names, full-name fallback, tier, config bus override & atomic write verified.")
    return 0


def main() -> int:
    reload_runtime_config()
    parser = argparse.ArgumentParser(description="Export non-sensitive member directory for alert-bridge")
    parser.add_argument("--accounts", default=str(DEFAULT_ACCOUNTS))
    parser.add_argument("--identity", default=str(DEFAULT_IDENTITY))
    parser.add_argument("--output", default="")
    parser.add_argument("--host", default=DEFAULT_REMOTE_HOST)
    parser.add_argument("--remote-path", default=DEFAULT_REMOTE_PATH)
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--apply", action="store_true")
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()

    if args.self_test:
        return self_test()

    src = Path(args.accounts)
    if not src.is_file():
        print(f"ERROR: accounts file not found: {src}", file=sys.stderr)
        return 1

    ident_data: Optional[Dict[str, Any]] = None
    id_path = Path(args.identity)
    if id_path.is_file():
        ident_data = json.loads(id_path.read_text(encoding="utf-8"))

    payload = build_member_directory(json.loads(src.read_text(encoding="utf-8")), identity_data=ident_data)
    members = payload["members"]
    with_email = sum(1 for v in members.values() if v.get("email"))
    active_with_email = sum(1 for v in members.values() if v.get("email") and v.get("state") == "active")
    zh_cnt = sum(1 for v in members.values() if re.search(r"[\u4e00-\u9fff]", str(v.get("display_name") or "")))
    print(f"[member-dir] total={len(members)} with_email={with_email} active_with_email={active_with_email} zh_names={zh_cnt} excluded_ops_vendor={payload.get('excluded_ops_vendor', 0)}")

    if args.output:
        write_atomic(Path(args.output), payload)
        print(f"[member-dir] wrote {args.output}")
    if args.apply:
        apply_remote(args.host, args.remote_path, payload)
        print(f"[member-dir] synced -> {args.host}:{args.remote_path}")
    elif not args.output:
        print(f"[member-dir] dry-run mode (pass --apply to push to {args.host})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
