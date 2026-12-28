#!/usr/bin/env python3
"""OplCluster 声明式全网 BMC / Redfish + MegaRAC/IPMI 统一账号与密码同步工具。

设计原则：
1. 零明文入库：新旧凭据全部在内存中从 ctrl-01 保险箱与本地/远端加密表加载，绝不打印或写入仓库；
2. 零锁死两阶段写入（Two-Phase Verification）：
   - Phase A：先创建/更新统一管理员 `opsadmin` 并立即用新密码实测读回成功；
   - Phase B：仅在 `opsadmin` 验通后，再轮换厂商内置槽位密码并再次双账号读回验证；
   - 顺手封堵 `anonymous` 管理员漏洞（如 `ctrl-02`）；
3. 协议全兼容：支持标准 Redfish（动态解析 AccountService、兼容 ETag/If-Match、必要时回退本地 ipmitool）
   及 `stor-zfs-01` / `stor-zfs-02` 两台 Inspur YZMB-01900-104 OEM（MegaRAC /api/session + IPMI 2.0）。

用法：
  ./scripts/sync-bmc-accounts.py --init-vault      # 在 ctrl-01 原子初始化或复用唯一强密码保险箱
  ./scripts/sync-bmc-accounts.py                   # 默认 --dry-run，只读盘点当前状态
  ./scripts/sync-bmc-accounts.py --apply --hosts stor-raid-01,ctrl-01
  ./scripts/sync-bmc-accounts.py --apply           # 同步全部 managed 节点，默认以 inventory/managed-bmc-accounts.json 为准
  ./scripts/sync-bmc-accounts.py --verify-only     # 仅使用保险箱统一密码做全量双账号独立验证
"""

import os as _opl_os, sys as _opl_sys
for _opl_d in (_opl_os.path.dirname(_opl_os.path.abspath(__file__)), _opl_os.path.dirname(_opl_os.path.dirname(_opl_os.path.abspath(__file__))), _opl_os.path.join(_opl_os.path.dirname(_opl_os.path.dirname(_opl_os.path.abspath(__file__))), 'telemetry'), _opl_os.path.dirname(_opl_os.path.dirname(_opl_os.path.dirname(_opl_os.path.abspath(__file__))))):
    if _opl_os.path.isdir(_opl_d) and _opl_d not in _opl_sys.path:
        _opl_sys.path.insert(0, _opl_d)

import argparse
import base64
import concurrent.futures
import json
import os
import re
import secrets
import shutil
import string
import subprocess
import sys
import time
import xml.etree.ElementTree as ET
import zipfile

import socket
import urllib.parse

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
if SCRIPT_DIR not in sys.path:
    sys.path.insert(0, SCRIPT_DIR)
try:
    import opl_cluster_config as _cfg_bus
except Exception:  # pragma: no cover
    _cfg_bus = None

_CLUSTER_CFG = _cfg_bus.load_cluster_config() if _cfg_bus else {}
_GOV_ALL = (_cfg_bus.load_policy("governance", _CLUSTER_CFG) if _cfg_bus else {}) or {}
_BMC_POL = _GOV_ALL.get("bmcSync") or {}
_ACC_POL = _GOV_ALL.get("accountSync") or {}
_BRAND_CFG = _CLUSTER_CFG.get("brand") or {}
_CTRL_CFG = _CLUSTER_CFG.get("controlPlane") or {}
_PATHS_CFG = _CLUSTER_CFG.get("paths") or {}
_TELEM_CFG = _CLUSTER_CFG.get("telemetry") or {}

BRAND_SHORT = str(_BRAND_CFG.get("shortName") or "OplCluster").strip()
_INV_DIR = str(_PATHS_CFG.get("inventoryDir") or "inventory").rstrip("/")
DEFAULT_CONFIG = (
    str(_cfg_bus.resolve_instance_path(f"{_INV_DIR}/managed-bmc-accounts.json", _CLUSTER_CFG))
    if _cfg_bus
    else os.path.join(REPO_ROOT, "inventory", "managed-bmc-accounts.json")
)
SECRETS_DIR = str(_CTRL_CFG.get("secretsDir") or "/srv/opl-cluster/secrets").rstrip("/")
_CTRL_HOSTS = [str(h).strip() for h in (_CTRL_CFG.get("hosts") or []) if str(h).strip()]
REMOTE_XLSX_HOST = _CTRL_HOSTS[0] if _CTRL_HOSTS else "ctrl-01"
VIP_HOST_ALIAS = str(_CTRL_CFG.get("vipAlias") or REMOTE_XLSX_HOST).strip()
REMOTE_MGT_IP = str((_CTRL_CFG.get("hostIps") or {}).get(REMOTE_XLSX_HOST) or "").strip()
PI_ADMIN_USER = str(_TELEM_CFG.get("piUsername") or "opsadmin").strip()
OOB_SUBNET_PREFIX = str(_TELEM_CFG.get("oobSubnetPrefix") or "198.51.100.").strip()
BMC_VAULT_PREFIXES = tuple(str(v).strip() for v in ((_TELEM_CFG.get("bmcVaultPrefixes") or {}).values()) if str(v).strip())

LOCAL_XLSX = str(_BMC_POL["localXlsxPath"] if "localXlsxPath" in _BMC_POL else "/Users/opsadmin/Downloads/bmc-device-inventory.xlsx").strip()
_REMOTE_XLSX_FILE = str(_BMC_POL["remoteXlsxFile"] if "remoteXlsxFile" in _BMC_POL else "bmc-credentials-latest.xlsx").strip()
REMOTE_XLSX_PATH = f"{SECRETS_DIR}/{_REMOTE_XLSX_FILE}" if _REMOTE_XLSX_FILE else ""
_REC_ENV_FILE = str(_BMC_POL.get("recoveredEnvFile") or "bmc-recovered-20261212.env").strip()
REMOTE_RECOVERED_ENV = f"{SECRETS_DIR}/{_REC_ENV_FILE}" if _REC_ENV_FILE else ""
_UNIFIED_VAULT_FILE = str(_BMC_POL.get("unifiedVaultFile") or "bmc-unified-vault.env").strip()
REMOTE_UNIFIED_VAULT = f"{SECRETS_DIR}/{_UNIFIED_VAULT_FILE}"
OOB_TUNNEL_CONTAINER = str(_BMC_POL.get("oobTunnelContainer") or "").strip()
SSH_OPT = ["-o", "BatchMode=yes", "-o", "ConnectTimeout=8"]

LEGACY_SSH_HOSTS = set(
    _ACC_POL["legacySshHosts"]
    if "legacySshHosts" in _ACC_POL
    else [
        "stor-pool2p-01", "stor-pool2p-02", "stor-pool2p-03",
        "stor-zfs-01", "stor-zfs-02",
        "stor-raid-01", "stor-raid-02", "stor-raid-03", "stor-raid-04", "stor-raid-05", "stor-raid-06",
        "ctrl-01", "ctrl-02",
        "cpu-bigmem-01", "cpu-bigmem-02",
        "cpu-compute-01", "cpu-compute-02", "cpu-compute-03", "cpu-compute-04",
        "legacy-node-01", "legacy-node-02", "legacy-node-03",
    ]
)
_DIRECT_LAN_AVAILABLE = None


def can_direct_mgt():
    global _DIRECT_LAN_AVAILABLE
    if not REMOTE_MGT_IP:
        return False
    if _DIRECT_LAN_AVAILABLE is None:
        try:
            with socket.create_connection((REMOTE_MGT_IP, 22), timeout=1.0):
                _DIRECT_LAN_AVAILABLE = True
        except Exception:
            _DIRECT_LAN_AVAILABLE = False
    return _DIRECT_LAN_AVAILABLE


def ssh_run(host, cmd, timeout=30, user=None, input_text=None):
    try:
        if host == REMOTE_XLSX_HOST and not user and can_direct_mgt():
            r_dir = subprocess.run(
                ["ssh"] + SSH_OPT + ["-o", "ProxyJump=none", "-o", "ProxyCommand=none", REMOTE_MGT_IP,
                                      f"sudo -n bash -lc {json.dumps(cmd)}"],
                input=input_text, capture_output=True, text=True, timeout=timeout, check=False
            )
            if r_dir.returncode == 0:
                return r_dir
        target = f"{user}@{host}" if user else host
        extra = ["-o", "ProxyJump=none", "-o", "ProxyCommand=none"] if can_direct_mgt() else []
        if host in LEGACY_SSH_HOSTS:
            extra.extend(["-o", "HostKeyAlgorithms=+ssh-rsa", "-o", "KexAlgorithms=+diffie-hellman-group14-sha1"])
        remote_cmd = cmd
        if host == REMOTE_XLSX_HOST and not user and not cmd.lstrip().startswith("sudo "):
            remote_cmd = f"sudo -n bash -lc {json.dumps(cmd)}"
        return subprocess.run(
            ["ssh"] + SSH_OPT + extra + [target, remote_cmd],
            input=input_text, capture_output=True, text=True, timeout=timeout, check=False
        )
    except subprocess.TimeoutExpired:
        return subprocess.CompletedProcess(args=[], returncode=124, stdout="", stderr="ssh_timeout")


def detect_transport(requested):
    if requested != "auto":
        return requested
    if OOB_TUNNEL_CONTAINER:
        r = subprocess.run(["docker", "inspect", "-f", "{{.State.Running}}", OOB_TUNNEL_CONTAINER],
                           capture_output=True, text=True, timeout=5, check=False)
        if r.returncode == 0 and r.stdout.strip() == "true":
            return "docker-tunnel"
    return "direct"


def escape_curl_cfg(val):
    return str(val).replace("\\", "\\\\").replace('"', '\\"').replace("\r", "").replace("\n", "")


def build_curl_stdin_cfg(user=None, password=None, json_body=None, form_body=None, headers=None):
    lines = []
    if user is not None and password is not None:
        tok = base64.b64encode(f"{user}:{password}".encode("utf-8")).decode("ascii")
        lines.append(f'header = "Authorization: Basic {escape_curl_cfg(tok)}"')
    if headers:
        for hk, hv in headers.items():
            lines.append(f'header = "{escape_curl_cfg(hk)}: {escape_curl_cfg(hv)}"')
    if json_body is not None:
        lines.append('header = "Content-Type: application/json"')
        lines.append(f'data-raw = "{escape_curl_cfg(json.dumps(json_body))}"')
    elif form_body is not None:
        lines.append(f'data-raw = "{escape_curl_cfg(form_body)}"')
    return ("\n".join(lines) + "\n") if lines else ""


def build_curl_cmd(method, url, timeout=15, cookie_jar=None, save_cookie=False):
    cmd = ["curl", "-sk", "--max-time", str(timeout), "-D", "-", "-X", method, "-K", "-"]
    if cookie_jar:
        cmd.extend(["-c" if save_cookie else "-b", cookie_jar])
    cmd.append(url)
    return cmd


def http_req(transport, method, url, user=None, password=None, json_body=None, form_body=None,
             headers=None, timeout=15, cookie_jar=None, save_cookie=False):
    cmd = build_curl_cmd(method, url, timeout=timeout, cookie_jar=cookie_jar, save_cookie=save_cookie)
    cfg = build_curl_stdin_cfg(
        user=user, password=password, json_body=json_body, form_body=form_body, headers=headers
    )
    if transport == "docker-tunnel" and OOB_TUNNEL_CONTAINER:
        full_cmd = ["docker", "exec", "-i", OOB_TUNNEL_CONTAINER] + cmd
    else:
        full_cmd = cmd

    try:
        p = subprocess.run(
            full_cmd, input=cfg.encode("utf-8"), capture_output=True, timeout=timeout + 10, check=False
        )
    except subprocess.TimeoutExpired:
        return 0, {}, "curl_timeout"
    raw = p.stdout.decode("utf-8", "replace")
    if p.returncode != 0 and not raw:
        return 0, {}, f"curl_rc={p.returncode}"

    # Split headers and body across possible multiple HTTP header blocks (e.g. 100 Continue / redirects)
    blocks = raw.split("\r\n\r\n")
    if len(blocks) == 1:
        blocks = raw.split("\n\n")
    hdr_block = ""
    body = raw
    for i, blk in enumerate(blocks):
        if blk.lstrip().startswith("HTTP/"):
            hdr_block = blk
            body = ("\r\n\r\n" if "\r\n\r\n" in raw else "\n\n").join(blocks[i + 1:])
        else:
            break
    status = 0
    resp_hdrs = {}
    for ln in hdr_block.splitlines():
        if ln.startswith("HTTP/"):
            parts = ln.split()
            if len(parts) >= 2 and parts[1].isdigit():
                status = int(parts[1])
        elif ":" in ln:
            hk, hv = ln.split(":", 1)
            resp_hdrs[hk.strip().lower()] = hv.strip()
    return status, resp_hdrs, body


_RF_SESSIONS = {}


def close_rf_sessions(transport="direct", ip_filter=None):
    for key in list(_RF_SESSIONS.keys()):
        ip, _ = key
        if ip_filter and ip != ip_filter:
            continue
        xtok, dpath = _RF_SESSIONS.pop(key, ("", ""))
        if xtok and dpath:
            http_req(transport, "DELETE", f"https://{ip}{dpath}", headers={"X-Auth-Token": xtok}, timeout=4)


def rf_json(transport, method, ip, path, user, password, json_body=None, headers=None, timeout=10):
    sess_key = (ip, user) if (user is not None and password is not None) else None
    if sess_key and sess_key in _RF_SESSIONS:
        xtok, _ = _RF_SESSIONS[sess_key]
        xh = dict(headers or {})
        xh["X-Auth-Token"] = xtok
        st, hdrs, body = http_req(
            transport, method, f"https://{ip}{path}",
            user=None, password=None, json_body=json_body, headers=xh, timeout=timeout
        )
        if st != 401:
            parsed = None
            if body.strip():
                try:
                    parsed = json.loads(body)
                except Exception:
                    parsed = None
            return st, hdrs, parsed, body
        _RF_SESSIONS.pop(sess_key, None)

    st, hdrs, body = http_req(
        transport, method, f"https://{ip}{path}",
        user=user, password=password, json_body=json_body, headers=headers, timeout=timeout
    )
    if st in (401, 500) and user is not None and password is not None and path != "/redfish/v1/SessionService/Sessions":
        st_s, hdr_s, _ = http_req(
            transport, "POST", f"https://{ip}/redfish/v1/SessionService/Sessions",
            json_body={"UserName": user, "Password": password}, timeout=min(timeout, 8)
        )
        xtok = hdr_s.get("x-auth-token", "")
        sloc = hdr_s.get("location", "")
        if st_s in (200, 201) and xtok:
            dpath = ""
            if sloc:
                dpath = "/" + sloc.split("/redfish/", 1)[-1] if "/redfish/" in sloc else sloc
                if not dpath.startswith("/redfish/"):
                    dpath = "/redfish/" + dpath.lstrip("/")
            _RF_SESSIONS[sess_key] = (xtok, dpath)
            xh = dict(headers or {})
            xh["X-Auth-Token"] = xtok
            st, hdrs, body = http_req(
                transport, method, f"https://{ip}{path}",
                user=None, password=None, json_body=json_body, headers=xh, timeout=timeout
            )
    parsed = None
    if body.strip():
        try:
            parsed = json.loads(body)
        except Exception:
            parsed = None
    return st, hdrs, parsed, body


def generate_compliant_password(length=14):
    # Ensure Upper + Lower + Digit + Safe Symbols (@#), avoiding username substrings or shell meta-chars
    uppers = "ABCDEFGHJKLMNPQRSTUVWXYZ"
    lowers = "abcdefghijkmnpqrstuvwxyz"
    digits = "23456789"
    syms = "@#"
    chars = [
        secrets.choice(uppers),
        secrets.choice(uppers),
        secrets.choice(lowers),
        secrets.choice(lowers),
        secrets.choice(digits),
        secrets.choice(digits),
        secrets.choice(syms),
        secrets.choice(syms),
    ]
    pool = uppers + lowers + digits + syms
    while len(chars) < length:
        chars.append(secrets.choice(pool))
    # Shuffle securely
    for i in range(len(chars) - 1, 0, -1):
        j = secrets.randbelow(i + 1)
        chars[i], chars[j] = chars[j], chars[i]
    pw = "".join(chars)
    for bad in ("admin", "root", "opsadmin"):
        if bad in pw.lower():
            return generate_compliant_password(length)
    return pw


def load_unified_vault(create_if_missing=False):
    r = ssh_run(REMOTE_XLSX_HOST, f"cat {REMOTE_UNIFIED_VAULT} 2>/dev/null || true")
    for ln in r.stdout.splitlines():
        if ln.startswith("UNIFIED_BMC_PASS="):
            pw = ln.split("=", 1)[1].strip()
            if pw:
                return pw, False
    if not create_if_missing:
        return None, False

    pw = generate_compliant_password(14)
    # Atomic write: same-dir temp + fsync + chmod 600 + mv (password passed via stdin, never argv)
    py_write = (
        "import os, sys; "
        f"path = {REMOTE_UNIFIED_VAULT!r}; "
        "pw = sys.stdin.readline().rstrip('\\r\\n'); "
        "assert pw, 'empty password'; "
        "tmp = path + '.tmp.' + str(os.getpid()); "
        f"content = '# {BRAND_SHORT} Unified BMC/Redfish Admin Vault (chmod 600; ZERO Git commit)\\n"
        f"UNIFIED_ADMIN_USER={PI_ADMIN_USER}\\nUNIFIED_BMC_PASS=' + pw + '\\n'; "
        "fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600); "
        "f = os.fdopen(fd, 'w'); f.write(content); f.flush(); os.fsync(f.fileno()); f.close(); "
        "os.chmod(tmp, 0o600); os.replace(tmp, path); os.chmod(path, 0o600); "
        "print('VAULT_WRITTEN_OK len=%d' % len(pw))"
    )
    w = ssh_run(REMOTE_XLSX_HOST, f"python3 -c {json.dumps(py_write)}", input_text=pw + "\n")
    if w.returncode != 0 or "VAULT_WRITTEN_OK" not in w.stdout:
        raise RuntimeError(f"Failed writing unified vault on {REMOTE_XLSX_HOST}: {w.stderr or w.stdout}")
    return pw, True


def load_legacy_creds():
    creds = {}
    # 1. Recovered env on ctrl-01 (208.8 / 208.10 / 208.11)
    r = ssh_run(REMOTE_XLSX_HOST, f"cat {REMOTE_RECOVERED_ENV} 2>/dev/null || true")
    kv = {}
    for ln in r.stdout.splitlines():
        if "=" in ln and not ln.startswith("#"):
            k, v = ln.split("=", 1)
            kv[k.strip()] = v.strip()
    for pfx in (BMC_VAULT_PREFIXES or ("CTRL_01", "STOR_ZFS_01", "STOR_ZFS_02")):
        ip = kv.get(f"{pfx}_BMC_IP")
        u = kv.get(f"{pfx}_BMC_USER")
        p = kv.get(f"{pfx}_BMC_PASS")
        if ip and u and p:
            creds[ip] = (u, p)

    # 2. XLSX spreadsheet (local first, else stream bytes from ctrl-01)
    xlsx_bytes = None
    if LOCAL_XLSX and os.path.isfile(LOCAL_XLSX):
        with open(LOCAL_XLSX, "rb") as f:
            xlsx_bytes = f.read()
    elif REMOTE_XLSX_PATH:
        if can_direct_mgt():
            rx = subprocess.run(
                ["ssh"] + SSH_OPT + ["-o", "ProxyJump=none", "-o", "ProxyCommand=none", REMOTE_MGT_IP,
                                      f"sudo -n cat {REMOTE_XLSX_PATH}"],
                capture_output=True, timeout=12, check=False
            )
        else:
            rx = subprocess.run(["ssh"] + SSH_OPT + [REMOTE_XLSX_HOST, f"cat {REMOTE_XLSX_PATH}"],
                                capture_output=True, timeout=12, check=False)
        if rx.returncode == 0 and rx.stdout:
            xlsx_bytes = rx.stdout

    if xlsx_bytes:
        import io
        with zipfile.ZipFile(io.BytesIO(xlsx_bytes)) as z:
            ss = []
            if "xl/sharedStrings.xml" in z.namelist():
                root = ET.fromstring(z.read("xl/sharedStrings.xml"))
                for si in root.findall("{http://schemas.openxmlformats.org/spreadsheetml/2006/main}si"):
                    ss.append("".join(t.text or "" for t in si.iter("{http://schemas.openxmlformats.org/spreadsheetml/2006/main}t")))
            ns = "{http://schemas.openxmlformats.org/spreadsheetml/2006/main}"
            for name in sorted(z.namelist()):
                if name.startswith("xl/worksheets/sheet") and name.endswith(".xml"):
                    root = ET.fromstring(z.read(name))
                    for row in root.iter(f"{ns}row"):
                        vals = []
                        for c in row.findall(f"{ns}c"):
                            t = c.attrib.get("t", "")
                            v = c.find(f"{ns}v")
                            val = (ss[int(v.text)] if t == "s" else v.text) if (v is not None and v.text is not None) else ""
                            if not val and t == "inlineStr":
                                val = "".join(x.text or "" for x in c.iter(f"{ns}t"))
                            vals.append(val.strip())
                        for idx, x in enumerate(vals):
                            m = re.search(re.escape(OOB_SUBNET_PREFIX.rstrip(".")) + r"\.(\d+)", x)
                            if m:
                                ip = m.group(0)
                                if ip in creds:
                                    continue
                                rest = [y for y in vals[idx + 1:idx + 6] if y]
                                u = pw = ""
                                for j, tok in enumerate(rest):
                                    if "/" in tok and not tok.startswith("http"):
                                        p1, p2 = tok.split("/", 1)
                                        if p1.strip().lower() in ("root", "admin"):
                                            u, pw = p1.strip(), p2.strip()
                                            break
                                    if tok.lower() in ("root", "admin") and j + 1 < len(rest):
                                        u, pw = tok, rest[j + 1]
                                        break
                                if u and pw:
                                    creds[ip] = (u, pw)
    return creds


def normalize_etag(val):
    if not val:
        return ""
    # Strip Apache mod_deflate "-gzip" suffix if present while preserving quotes cleanly
    if val.endswith('-gzip"'):
        val = val[:-6] + '"'
    elif val.endswith("-gzip"):
        val = val[:-5]
    return val


def discover_redfish_accounts(transport, ip, user, pw):
    st, _, root, _ = rf_json(transport, "GET", ip, "/redfish/v1/", user, pw)
    if st != 200 or not isinstance(root, dict):
        return None, None, f"root_http={st}"
    acc_svc_url = (root.get("AccountService") or {}).get("@odata.id", "/redfish/v1/AccountService")
    st2, _, svc, _ = rf_json(transport, "GET", ip, acc_svc_url, user, pw)
    if st2 == 200 and isinstance(svc, dict):
        ac_url = (svc.get("Accounts") or {}).get("@odata.id", acc_svc_url.rstrip("/") + "/Accounts")
    else:
        ac_url = acc_svc_url.rstrip("/") + "/Accounts"
    st3, _, col, _ = rf_json(transport, "GET", ip, ac_url, user, pw)
    if st3 != 200 or not isinstance(col, dict):
        return ac_url, None, f"accounts_http={st3}"
    accounts = []
    for m in col.get("Members", []):
        mid = m.get("@odata.id")
        if not mid:
            continue
        stc, hdrs, mj, _ = rf_json(transport, "GET", ip, mid, user, pw)
        if stc == 200 and isinstance(mj, dict):
            raw_etag = mj.get("@odata.etag") or hdrs.get("etag") or ""
            accounts.append({
                "slot": mid.rstrip("/").split("/")[-1],
                "url": mid,
                "username": mj.get("UserName") or "",
                "role": mj.get("RoleId") or "",
                "enabled": mj.get("Enabled"),
                "etag": normalize_etag(raw_etag),
                "raw": mj,
            })
    return ac_url, accounts, None


def rf_patch_with_etag(transport, ip, path, user, pw, payload, etag=""):
    # Prefer clean PATCH without If-Match first; only send ETag if server requires Precondition (412/428).
    st, _, pj, body = rf_json(transport, "PATCH", ip, path, user, pw, json_body=payload, headers=None)
    if st in (200, 204):
        return st, pj, body
    if st in (412, 428):
        _, ghdrs, gj, _ = rf_json(transport, "GET", ip, path, user, pw)
        candidates = []
        raw_et = normalize_etag((gj.get("@odata.etag") if isinstance(gj, dict) else "") or ghdrs.get("etag") or etag)
        if raw_et:
            candidates.append(raw_et)
        candidates.append("*")
        for val in candidates:
            st2, _, pj2, body2 = rf_json(transport, "PATCH", ip, path, user, pw, json_body=payload, headers={"If-Match": val})
            if st2 in (200, 204):
                return st2, pj2, body2
            st, pj, body = st2, pj2, body2
    return st, pj, body


def remote_ipmitool_user_sync(os_host, channel, target_user, target_pw, slot=None, lan_ip=None):
    # Safely set/create IPMI user via local OS sudo/root ipmitool (password passed via stdin)
    b64_pw = base64.b64encode(target_pw.encode("utf-8")).decode("ascii")
    slot_arg = str(slot) if slot else ""
    sh = f"""
set +e
if ! command -v ipmitool >/dev/null 2>&1; then
  echo "NO_IPMITOOL"
  exit 2
fi
PW=$(printf '%s' '{b64_pw}' | base64 -d)
CH="{channel}"
# Auto-detect active LAN channel matching lan_ip if present
if [ -n "{lan_ip or ''}" ]; then
  for c in 1 3 8; do
    if ipmitool lan print $c 2>/dev/null | grep -q "IP Address[[:space:]]*:[[:space:]]*{lan_ip or ''}$"; then
      CH=$c; break
    fi
  done
fi
SLOT="{slot_arg}"
if [ -z "$SLOT" ]; then
  # Find existing slot for target_user, else pick first empty slot >= 3 (in ipmitool user list, empty Name shifts Callin true/false to $2 & LinkAuth true/false to $3!)
  SLOT=$(ipmitool user list $CH 2>/dev/null | awk -v u="{target_user}" 'NR>1 && $2==u {{print $1; exit}}')
  if [ -z "$SLOT" ]; then
    SLOT=$(ipmitool user list $CH 2>/dev/null | awk 'NR>1 && $1+0>=3 && ($2=="" || $2=="NULL" || (($2=="true"||$2=="false") && ($3=="true"||$3=="false"))) {{print $1; exit}}')
  fi
fi
[ -z "$SLOT" ] && echo "NO_FREE_SLOT" && exit 3
ipmitool user set name "$SLOT" "{target_user}" >/dev/null 2>&1 || true
ipmitool user set password "$SLOT" "$PW" >/dev/null 2>&1 || exit 4
ipmitool user enable "$SLOT" >/dev/null 2>&1
ipmitool channel setaccess "$CH" "$SLOT" link=on ipmi=on callin=on privilege=4 >/dev/null 2>&1
ipmitool user priv "$SLOT" 4 "$CH" >/dev/null 2>&1
ipmitool user test "$SLOT" 16 "$PW" >/dev/null 2>&1 || ipmitool user test "$SLOT" 20 "$PW" >/dev/null 2>&1
echo "IPMI_SYNC_OK|ch=$CH|slot=$SLOT|user={target_user}|test=$?"
"""
    cmd = "sudo -n bash -s" if os_host not in ("stor-zfs-01", "stor-zfs-02", "ctrl-01", "ctrl-02") else "bash -s"
    extra = ["-o", "HostKeyAlgorithms=+ssh-rsa", "-o", "KexAlgorithms=+diffie-hellman-group14-sha1"] if os_host in LEGACY_SSH_HOSTS else []
    try:
        p = subprocess.run(["ssh"] + SSH_OPT + extra + [os_host, cmd], input=sh, capture_output=True, text=True, timeout=30, check=False)
        return p.returncode, (p.stdout or p.stderr).strip()
    except subprocess.TimeoutExpired:
        return 124, "ssh_timeout"


def clear_pw_change_required(transport, ip, target_user, cur_pw, desired_pw, account_url=None):
    """Handle AMI Redfish PasswordChangeRequired=true: switch cur_pw -> tmp_pw -> desired_pw as target_user."""
    if not account_url:
        _, accs, _ = discover_redfish_accounts(transport, ip, target_user, cur_pw)
        g = next((a for a in (accs or []) if a["username"].lower() == target_user.lower()), None)
        if not g:
            return False, "account_url_not_found"
        account_url = g["url"]
    tmp_pw = generate_compliant_password(14)
    while tmp_pw == desired_pw or tmp_pw == cur_pw:
        tmp_pw = generate_compliant_password(14)
    # If current password already equals desired_pw, jump cur_pw -> tmp_pw first
    active_pw = cur_pw
    if active_pw == desired_pw:
        _, gh, gj, _ = rf_json(transport, "GET", ip, account_url, target_user, active_pw)
        etag = gh.get("etag") or (gj.get("@odata.etag") if isinstance(gj, dict) else "") or "*"
        st1, _, b1 = rf_patch_with_etag(transport, ip, account_url, target_user, active_pw, {"Password": tmp_pw}, etag)
        if st1 not in (200, 204):
            return False, f"step1_tmp_patch_http={st1} {b1[:100]}"
        active_pw = tmp_pw
        time.sleep(0.3)
    _, gh2, gj2, _ = rf_json(transport, "GET", ip, account_url, target_user, active_pw)
    etag2 = gh2.get("etag") or (gj2.get("@odata.etag") if isinstance(gj2, dict) else "") or "*"
    st2, _, b2 = rf_patch_with_etag(transport, ip, account_url, target_user, active_pw, {"Password": desired_pw}, etag2)
    if st2 not in (200, 204):
        return False, f"step2_desired_patch_http={st2} {b2[:100]}"
    return True, "cleared_pw_change_required"


def pick_auth(transport, ip, builtin_user, unified_pw, legacy_creds):
    # Try unifiedAdmin=opsadmin with unified_pw first, then builtin_user with unified_pw, then legacy creds!
    candidates = []
    if unified_pw:
        candidates.append(("opsadmin", unified_pw, "unified"))
        candidates.append((builtin_user, unified_pw, "unified"))
    if ip in legacy_creds:
        lu, lp = legacy_creds[ip]
        candidates.append((lu, lp, "legacy"))
    for u, pw, kind in candidates:
        st, _, _, _ = rf_json(transport, "GET", ip, "/redfish/v1/Systems", u, pw, timeout=8)
        if st == 200:
            return u, pw, kind
    return None, None, "auth_failed"


def unlock_inspur_default_passwd(transport, ip, cur_user, cur_pw, desired_pw, dry_run=False):
    """Inspect or unlock Inspur M5 MegaRAC factory default_passwd=1 lock blocking Redfish Basic Auth."""
    cj = f"/tmp/mr_defpw_{ip}_{os.getpid()}.cj"
    form_login = urllib.parse.urlencode({"username": cur_user, "password": cur_pw})
    st, _, body = http_req(
        transport, "POST", f"https://{ip}/api/session",
        form_body=form_login,
        headers={"Content-Type": "application/x-www-form-urlencoded"},
        timeout=8, cookie_jar=cj, save_cookie=True
    )
    csrf = ""
    ok = False
    msg = f"megarac_login_http={st}"
    try:
        if st == 200 and body.strip().startswith("{"):
            j = json.loads(body)
            csrf = j.get("CSRFToken", "")
            if j.get("ok") == 0 and j.get("privilege") == 4:
                def_pw = j.get("default_passwd")
                if dry_run:
                    ok = True
                    msg = f"megarac_session_ok(default_passwd={def_pw})"
                elif def_pw == 1:
                    form_upd = urllib.parse.urlencode({"username": cur_user, "password": desired_pw})
                    st_u, _, body_u = http_req(
                        transport, "POST", f"https://{ip}/api/updatenew_password",
                        form_body=form_upd,
                        headers={
                            "Content-Type": "application/x-www-form-urlencoded",
                            "X-CSRFTOKEN": csrf,
                        },
                        timeout=10, cookie_jar=cj, save_cookie=False
                    )
                    ju = json.loads(body_u) if (st_u == 200 and body_u.strip().startswith("{")) else {}
                    if st_u == 200 and ju.get("code") == 0:
                        ok = True
                        msg = "cleared_inspur_default_passwd"
                    else:
                        msg = f"updatenew_pw_http={st_u}:{body_u[:80]}"
                else:
                    msg = f"megarac_ok_but_default_passwd={def_pw}"
    finally:
        if csrf:
            http_req(transport, "DELETE", f"https://{ip}/api/session",
                     headers={"X-CSRFTOKEN": csrf}, timeout=4, cookie_jar=cj, save_cookie=False)
        if transport == "docker-tunnel":
            subprocess.run(["docker", "exec", "oob-tunnel", "rm", "-f", cj], capture_output=True, check=False)
        elif os.path.exists(cj):
            os.remove(cj)
    return ok, msg


def process_redfish_host(entry, policy, transport, unified_pw, legacy_creds, mode):
    hid = entry["id"]
    ip = entry["bmcIp"]
    builtin_user = entry["builtinUser"]
    builtin_slot = str(entry["builtinSlot"])
    target_user = policy["unifiedAdmin"]
    os_host = entry.get("osHost", "")

    if mode == "verify-only":
        st_g, _, _, _ = rf_json(transport, "GET", ip, "/redfish/v1/Systems", target_user, unified_pw, timeout=8)
        st_b, _, _, _ = rf_json(transport, "GET", ip, "/redfish/v1/Systems", builtin_user, unified_pw, timeout=8)
        anon_ok = True
        if entry["id"] == "ctrl-02" and st_g == 200:
            _, accs, _ = discover_redfish_accounts(transport, ip, target_user, unified_pw)
            if accs:
                for a in accs:
                    if a["slot"] == "1" and a["enabled"] is True:
                        anon_ok = False
        ok = (st_g == 200 and st_b == 200 and anon_ok)
        return {
            "id": hid, "ip": ip, "ok": ok,
            "msg": f"{target_user}={st_g} {builtin_user}={st_b}" + ("" if anon_ok else " ANON_STILL_ENABLED")
        }

    pre_actions = []
    auth_u, auth_p, kind = pick_auth(transport, ip, builtin_user, unified_pw, legacy_creds)
    if not auth_u and entry.get("vendorFamily") == "inspur_m5" and ip in legacy_creds:
        lu, lp = legacy_creds[ip]
        if mode == "dry-run":
            ok_m, msg_m = unlock_inspur_default_passwd(transport, ip, lu, lp, unified_pw or "", dry_run=True)
            if ok_m:
                return {"id": hid, "ip": ip, "ok": True, "msg": f"DRY {msg_m} (Redfish locked until default_passwd cleared)"}
        elif mode == "apply":
            ok_m, msg_m = unlock_inspur_default_passwd(transport, ip, lu, lp, unified_pw, dry_run=False)
            if ok_m:
                pre_actions.append(msg_m)
                time.sleep(1.0)
                auth_u, auth_p, kind = pick_auth(transport, ip, builtin_user, unified_pw, legacy_creds)
            else:
                return {"id": hid, "ip": ip, "ok": False, "msg": f"INSPUR_DEFPW_UNLOCK_FAIL:{msg_m}"}

    if not auth_u:
        return {"id": hid, "ip": ip, "ok": False, "msg": "AUTH_FAILED (no working Redfish cred)"}

    ac_url, accs, err = discover_redfish_accounts(transport, ip, auth_u, auth_p)
    if err or accs is None:
        return {"id": hid, "ip": ip, "ok": False, "msg": f"DISCOVER_ERR:{err}"}

    opsadmin_acc = next((a for a in accs if a["username"].lower() == target_user.lower()), None)
    builtin_acc = next((a for a in accs if a["slot"] == builtin_slot or a["username"] == builtin_user), None)
    anon_acc = next((a for a in accs if a["slot"] == "1" and a["username"].lower() in ("", "anonymous") and a["enabled"] is True), None)

    if mode == "dry-run":
        return {
            "id": hid, "ip": ip, "ok": True,
            "msg": f"DRY auth={auth_u}({kind}) opsadmin={'slot:'+opsadmin_acc['slot'] if opsadmin_acc else 'MISSING'} builtin={builtin_acc['username'] if builtin_acc else '?'} anon_en={bool(anon_acc)}"
        }

    # === APPLY MODE: Two-Phase Verification ===
    actions = list(pre_actions)
    # Phase A: Create or Update opsadmin (Administrator)
    opsadmin_ready = False
    st_check_g, _, _, _ = rf_json(transport, "GET", ip, "/redfish/v1/Systems", target_user, unified_pw, timeout=8)
    if st_check_g == 200 and opsadmin_acc and opsadmin_acc.get("enabled") is True and opsadmin_acc.get("role") == "Administrator":
        opsadmin_ready = True
        actions.append(f"opsadmin@slot{opsadmin_acc['slot']}:in-sync")
    else:
        if opsadmin_acc:
            # Check if PasswordChangeRequired is already blocking opsadmin with 403
            if st_check_g == 403 and opsadmin_acc.get("raw", {}).get("PasswordChangeRequired") is True:
                ok_c, msg_c = clear_pw_change_required(transport, ip, target_user, unified_pw, unified_pw, opsadmin_acc["url"])
                if ok_c:
                    actions.append(msg_c)
                else:
                    return {"id": hid, "ip": ip, "ok": False, "msg": f"PHASE_A_CLR_PW_REQ_FAIL:{msg_c}"}
            else:
                payload = {"Password": unified_pw, "RoleId": "Administrator", "Enabled": True}
                st, pj, body = rf_patch_with_etag(transport, ip, opsadmin_acc["url"], auth_u, auth_p, payload, opsadmin_acc["etag"])
                if st in (200, 204):
                    actions.append(f"patch_opsadmin@slot{opsadmin_acc['slot']}")
                else:
                    st2, _, body2 = rf_patch_with_etag(transport, ip, opsadmin_acc["url"], auth_u, auth_p, {"Password": unified_pw}, opsadmin_acc["etag"])
                    if st2 in (200, 204):
                        actions.append(f"patch_opsadmin_pw@slot{opsadmin_acc['slot']}")
                    elif os_host:
                        rc_i, out_i = remote_ipmitool_user_sync(os_host, entry.get("ipmiChannel", 1), target_user, unified_pw, slot=opsadmin_acc["slot"], lan_ip=ip)
                        if "IPMI_SYNC_OK" in out_i:
                            actions.append(f"ipmi_opsadmin@slot{opsadmin_acc['slot']}")
                        else:
                            return {"id": hid, "ip": ip, "ok": False, "msg": f"PHASE_A_UPDATE_FAIL rf={st}/{st2} ipmi={out_i}"}
                    else:
                        return {"id": hid, "ip": ip, "ok": False, "msg": f"PHASE_A_UPDATE_FAIL rf={st} {body[:100]}"}
        else:
            empty_slot = next((a for a in accs if a["slot"].isdigit() and int(a["slot"]) >= 2 and not a["username"]), None)
            created = False
            if empty_slot:
                payload = {"UserName": target_user, "Password": unified_pw, "RoleId": "Administrator", "Enabled": True}
                st, _, body = rf_patch_with_etag(transport, ip, empty_slot["url"], auth_u, auth_p, payload, empty_slot["etag"])
                if st in (200, 204):
                    actions.append(f"create_opsadmin@slot{empty_slot['slot']}")
                    created = True
            if not created:
                payload = {"UserName": target_user, "Password": unified_pw, "RoleId": "Administrator", "Enabled": True}
                st, _, _, body = rf_json(transport, "POST", ip, ac_url, auth_u, auth_p, json_body=payload)
                if st in (200, 201, 204):
                    actions.append("post_create_opsadmin")
                    created = True
            if not created and os_host:
                rc_i, out_i = remote_ipmitool_user_sync(os_host, entry.get("ipmiChannel", 1), target_user, unified_pw, lan_ip=ip)
                if "IPMI_SYNC_OK" in out_i:
                    actions.append(f"ipmi_{out_i.split('|')[1]}_{out_i.split('|')[2]}")
                    created = True
                else:
                    return {"id": hid, "ip": ip, "ok": False, "msg": f"PHASE_A_CREATE_FAIL rf_post_or_patch_failed ipmi={out_i}"}
            elif not created:
                return {"id": hid, "ip": ip, "ok": False, "msg": f"PHASE_A_CREATE_FAIL no_empty_slot_no_osHost rf_last={st}"}

        # On Dell iDRAC, ensure newly created slot also has IPMI LAN + SOL enabled
        if entry.get("vendorFamily") == "dell_idrac9":
            _, accs_now, _ = discover_redfish_accounts(transport, ip, auth_u, auth_p)
            g_now = next((a for a in (accs_now or []) if a["username"] == target_user), None)
            if g_now:
                sl = g_now["slot"]
                rf_json(transport, "PATCH", ip, "/redfish/v1/Managers/iDRAC.Embedded.1/Attributes", auth_u, auth_p,
                        json_body={"Attributes": {f"Users.{sl}.IpmiLanPrivilege": "Administrator", f"Users.{sl}.SolEnable": "Enabled"}})

        # MANDATORY Phase A Readback Verify BEFORE touching builtin slot!
        time.sleep(0.5)
        st_vg, _, _, _ = rf_json(transport, "GET", ip, "/redfish/v1/Systems", target_user, unified_pw, timeout=10)
        if st_vg == 403:
            # Handle AMI PasswordChangeRequired=true automatically
            ok_c, msg_c = clear_pw_change_required(transport, ip, target_user, unified_pw, unified_pw)
            if ok_c:
                actions.append(msg_c)
                time.sleep(0.3)
                st_vg, _, _, _ = rf_json(transport, "GET", ip, "/redfish/v1/Systems", target_user, unified_pw, timeout=10)
        if st_vg != 200:
            return {"id": hid, "ip": ip, "ok": False, "msg": f"PHASE_A_READBACK_ABORT (builtin untouched!) actions={actions} verify_http={st_vg}"}
        actions.append("phaseA_verified=200")
        opsadmin_ready = True

    if not opsadmin_ready:
        return {"id": hid, "ip": ip, "ok": False, "msg": "PHASE_A_NOT_READY"}

    # Phase B: Use verified opsadmin (or auth_u if same) to rotate builtin slot to unified_pw
    st_check_b, _, _, _ = rf_json(transport, "GET", ip, "/redfish/v1/Systems", builtin_user, unified_pw, timeout=8)
    if st_check_b == 200:
        actions.append(f"{builtin_user}:in-sync")
    elif builtin_acc:
        # Refresh builtin_acc etag via opsadmin
        _, hdr_b, bj, _ = rf_json(transport, "GET", ip, builtin_acc["url"], target_user, unified_pw)
        b_etag = hdr_b.get("etag") or (bj.get("@odata.etag") if isinstance(bj, dict) else "") or builtin_acc["etag"]
        st_b, _, body_b = rf_patch_with_etag(transport, ip, builtin_acc["url"], target_user, unified_pw, {"Password": unified_pw}, b_etag)
        if st_b in (200, 204):
            actions.append(f"rotate_{builtin_user}@slot{builtin_slot}")
        elif os_host:
            rc_ib, out_ib = remote_ipmitool_user_sync(os_host, entry.get("ipmiChannel", 1), builtin_user, unified_pw, slot=builtin_slot, lan_ip=ip)
            if "IPMI_SYNC_OK" in out_ib:
                actions.append(f"ipmi_rotate_{builtin_user}@slot{builtin_slot}")
            else:
                return {"id": hid, "ip": ip, "ok": False, "msg": f"PHASE_B_ROTATE_FAIL rf={st_b} ipmi={out_ib} actions={actions}"}
        else:
            return {"id": hid, "ip": ip, "ok": False, "msg": f"PHASE_B_ROTATE_FAIL rf={st_b} {body_b[:100]} actions={actions}"}

    # Close anonymous admin vulnerability (e.g. ctrl-02 slot 1 Enabled=true)
    if policy.get("disableAnonymousAdmin") and anon_acc:
        st_an, _, _ = rf_patch_with_etag(transport, ip, anon_acc["url"], target_user, unified_pw, {"Enabled": False}, anon_acc["etag"])
        if st_an in (200, 204):
            actions.append("disabled_anon_slot1")
        elif os_host:
            ssh_run(os_host, f"sudo -n ipmitool user disable 1 2>/dev/null || ipmitool user disable 1 2>/dev/null || true")
            actions.append("ipmi_disabled_anon_slot1")

    # Final Double Readback Verify
    time.sleep(0.5)
    fv_g, _, _, _ = rf_json(transport, "GET", ip, "/redfish/v1/Systems", target_user, unified_pw, timeout=10)
    fv_b, _, _, _ = rf_json(transport, "GET", ip, "/redfish/v1/Systems", builtin_user, unified_pw, timeout=10)
    ok = (fv_g == 200 and fv_b == 200)
    return {
        "id": hid, "ip": ip, "ok": ok,
        "msg": f"{','.join(actions)} | final({target_user}={fv_g},{builtin_user}={fv_b})"
    }


def megarac_web_verify(transport, ip, user, pw):
    # Returns (ok, detail) and cleanly logs out session via DELETE /api/session
    cj = f"/tmp/mr_{ip}_{user}_{os.getpid()}.cj"
    st, hdrs, body = http_req(
        transport, "POST", f"https://{ip}/api/session",
        form_body=f"username={user}&password={pw}", timeout=8, cookie_jar=cj, save_cookie=True
    )
    ok = False
    detail = f"http={st}"
    csrf = ""
    if st == 200 and body.strip().startswith("{"):
        try:
            j = json.loads(body)
            if j.get("ok") == 0 and j.get("privilege") == 4:
                ok = True
                detail = f"priv=4"
                csrf = j.get("CSRFToken", "")
            else:
                detail = f"ok={j.get('ok')},priv={j.get('privilege')}"
        except Exception:
            detail = "bad_json"
    elif st == 0:
        detail = f"timeout_or_conn({body[:40]})"

    # Cleanup cookie session inside container/local
    if ok and csrf:
        http_req(transport, "DELETE", f"https://{ip}/api/session", headers={"X-CSRFTOKEN": csrf}, timeout=4, cookie_jar=cj, save_cookie=False)
    if transport == "docker-tunnel":
        subprocess.run(["docker", "exec", "oob-tunnel", "rm", "-f", cj], capture_output=True, check=False)
    elif os.path.exists(cj):
        os.remove(cj)
    return ok, detail


def build_lanplus_verify_cmd(ip, user, cipher=None):
    cflag = f"-C {cipher} " if cipher else ""
    return (
        f"IFS= read -r IPMI_PASSWORD; export IPMI_PASSWORD; "
        f"ipmitool -I lanplus {cflag}-H {ip} -U {user} -E mc info 2>&1 "
        f"| grep -E 'Firmware Revision|Device ID' | tr '\\n' ';'"
    )


def remote_lanplus_verify(ip, user, pw, cipher=None):
    cmd = build_lanplus_verify_cmd(ip, user, cipher=cipher)
    r = ssh_run(REMOTE_XLSX_HOST, cmd, timeout=15, input_text=pw + "\n")
    out = (r.stdout or r.stderr).strip()
    if r.returncode != 0 and "Firmware Revision" not in out and VIP_HOST_ALIAS:
        r2 = ssh_run(VIP_HOST_ALIAS, cmd, timeout=15, input_text=pw + "\n")
        out2 = (r2.stdout or r2.stderr).strip()
        if "Firmware Revision" in out2 or not out:
            out = out2
    return ("Firmware Revision" in out), out


def run_self_test():
    assert escape_curl_cfg('a"b\\c\r\n') == 'a\\"b\\\\c'
    test_pw = "Secr3t@\"\\#9"
    test_tok = base64.b64encode(f"opsadmin:{test_pw}".encode("utf-8")).decode("ascii")
    cfg = build_curl_stdin_cfg(
        user="opsadmin",
        password=test_pw,
        json_body={"Password": test_pw},
        headers={"X-Auth-Token": "tok-1"},
    )
    assert f'header = "Authorization: Basic {test_tok}"' in cfg
    assert 'header = "X-Auth-Token: tok-1"' in cfg
    assert 'header = "Content-Type: application/json"' in cfg
    assert 'data-raw = "' in cfg
    cmd = build_curl_cmd("POST", "https://198.51.100.12/redfish/v1/Systems", timeout=8)
    assert "-K" in cmd and "-" in cmd
    cmd_str = " ".join(cmd)
    assert test_pw not in cmd_str and test_tok not in cmd_str
    assert "Authorization" not in cmd_str
    ipmi_cmd = build_lanplus_verify_cmd("198.51.100.10", "opsadmin")
    assert test_pw not in ipmi_cmd and test_tok not in ipmi_cmd
    assert "IPMI_PASSWORD" in ipmi_cmd and " -E " in ipmi_cmd and " -P " not in ipmi_cmd
    print("PASS sync-bmc-accounts self-test")
    return 0


def process_megarac_host(entry, policy, transport, unified_pw, mode):
    hid = entry["id"]
    ip = entry["bmcIp"]
    os_host = entry["osHost"]
    builtin_user = entry["builtinUser"]
    builtin_slot = int(entry["builtinSlot"])
    target_user = policy["unifiedAdmin"]
    opsadmin_slot = int(entry.get("adminSlot", 4))
    ch = int(entry.get("ipmiChannel", 1))

    if mode == "dry-run":
        r = ssh_run(os_host, f"ipmitool user list {ch} 2>&1 | awk 'NR>1 {{print $1\":\"$2}}' | tr '\\n' ','")
        return {"id": hid, "ip": ip, "ok": r.returncode == 0, "msg": f"DRY megarac_ipmi slots=[{r.stdout.strip()}]"}

    if mode == "verify-only":
        ok_lg, det_lg = remote_lanplus_verify(ip, target_user, unified_pw)
        ok_lb, det_lb = remote_lanplus_verify(ip, builtin_user, unified_pw)
        ok_wg, det_wg = megarac_web_verify(transport, ip, target_user, unified_pw)
        ok_wb, det_wb = megarac_web_verify(transport, ip, builtin_user, unified_pw)
        ok = ok_lg and ok_lb and ok_wg and ok_wb
        return {
            "id": hid, "ip": ip, "ok": ok,
            "msg": f"lanplus({target_user}={ok_lg},{builtin_user}={ok_lb}) web_api({target_user}={det_wg},{builtin_user}={det_wb})"
        }

    # APPLY Mode: Two-Phase IPMI + MegaRAC Web API verify
    actions = []
    # Phase A: Create/enable opsadmin @ opsadmin_slot via OS root ipmitool
    rc_a, out_a = remote_ipmitool_user_sync(os_host, ch, target_user, unified_pw, slot=opsadmin_slot, lan_ip=ip)
    if "IPMI_SYNC_OK" not in out_a:
        return {"id": hid, "ip": ip, "ok": False, "msg": f"PHASE_A_IPMI_FAIL: {out_a}"}
    actions.append(f"opsadmin@slot{opsadmin_slot}")

    ok_lg, det_lg = remote_lanplus_verify(ip, target_user, unified_pw)
    if not ok_lg:
        return {"id": hid, "ip": ip, "ok": False, "msg": f"PHASE_A_LANPLUS_FAIL(builtin untouched): {det_lg}"}
    actions.append("phaseA_lanplus=OK")

    # Phase B: Rotate builtin admin @ builtin_slot & disable redundant legacy slots (e.g. legacy vendor slot)
    rc_b, out_b = remote_ipmitool_user_sync(os_host, ch, builtin_user, unified_pw, slot=builtin_slot, lan_ip=ip)
    if "IPMI_SYNC_OK" not in out_b:
        return {"id": hid, "ip": ip, "ok": False, "msg": f"PHASE_B_ROTATE_FAIL: {out_b}"}
    actions.append(f"rotate_{builtin_user}@slot{builtin_slot}")

    for ds in entry.get("disableSlots", []):
        ssh_run(os_host, f"ipmitool user disable {int(ds)} 2>/dev/null || true")
        actions.append(f"disabled_slot{ds}")

    # Test MegaRAC Web API; if z01 times out due to stale web sessions, reset BMC chip once (does NOT affect OS/ZFS!)
    ok_wg, det_wg = megarac_web_verify(transport, ip, target_user, unified_pw)
    if not ok_wg and "timeout" in det_wg:
        ssh_run(os_host, "ipmitool mc reset cold >/dev/null 2>&1 || true")
        actions.append("bmc_mc_reset_cold")
        time.sleep(42)
        ok_wg, det_wg = megarac_web_verify(transport, ip, target_user, unified_pw)

    ok_wb, det_wb = megarac_web_verify(transport, ip, builtin_user, unified_pw)
    ok_lb, det_lb = remote_lanplus_verify(ip, builtin_user, unified_pw)

    ok = ok_lg and ok_lb and ok_wg and ok_wb
    return {
        "id": hid, "ip": ip, "ok": ok,
        "msg": f"{','.join(actions)} | lanplus=({ok_lg},{ok_lb}) web=({target_user}:{det_wg},{builtin_user}:{det_wb})"
    }


def main():
    parser = argparse.ArgumentParser(description="OplCluster 全网 BMC / Redfish + MegaRAC/IPMI 统一账号同步工具")
    parser.add_argument("--config", default=DEFAULT_CONFIG)
    parser.add_argument("--init-vault", action="store_true", help="在 ctrl-01 创建或复用统一 BMC 密码保险箱（不打印密码）")
    parser.add_argument("--apply", action="store_true", help="按两阶段安全策略下发全网统一账号与密码")
    parser.add_argument("--verify-only", action="store_true", help="仅使用保险箱统一密码独立验通全部账号")
    parser.add_argument("--hosts", default="", help="仅处理逗号分隔的指定主机 ID")
    parser.add_argument("--transport", default="auto", choices=["auto", "docker-tunnel", "direct"])
    parser.add_argument("--self-test", action="store_true", help="运行零凭据泄漏与 curl -K - 配置自检")
    args = parser.parse_args()

    if args.self_test:
        return run_self_test()

    if args.apply and args.verify_only:
        sys.stderr.write("Cannot combine --apply and --verify-only.\n")
        return 2

    if args.init_vault:
        pw, created = load_unified_vault(create_if_missing=True)
        print(f"[vault] {'CREATED' if created else 'REUSED_EXISTING'} at {REMOTE_XLSX_HOST}:{REMOTE_UNIFIED_VAULT} (len={len(pw)})")
        if not args.apply and not args.verify_only:
            return 0

    with open(args.config, "r", encoding="utf-8") as f:
        cfg = json.load(f)

    policy = cfg["policy"]
    mode = "verify-only" if args.verify_only else ("apply" if args.apply else "dry-run")
    transport = detect_transport(args.transport)

    unified_pw, _ = load_unified_vault(create_if_missing=False)
    if mode in ("apply", "verify-only") and not unified_pw:
        sys.stderr.write("Unified vault missing on ctrl-01; run with --init-vault first.\n")
        return 2

    legacy_creds = {} if mode == "verify-only" else load_legacy_creds()
    only = set(x.strip() for x in args.hosts.split(",") if x.strip())

    targets = [
        b for b in cfg.get("bmcs", [])
        if b.get("status") == "managed" and (not only or b["id"] in only)
    ]
    if not targets:
        sys.stderr.write("No managed BMC targets matched.\n")
        return 2

    print(f"[sync-bmc-accounts] Mode={mode.upper()} | Transport={transport} | Targets={len(targets)}")

    def run_one(entry):
        if entry["protocol"] == "megarac_ipmi":
            return process_megarac_host(entry, policy, transport, unified_pw, mode)
        return process_redfish_host(entry, policy, transport, unified_pw, legacy_creds, mode)

    # Keep workers modest to avoid triggering BMC rate-limits or container overload
    all_ok = True
    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as ex:
        results = list(ex.map(run_one, targets))

    for r in sorted(results, key=lambda x: tuple(int(p) for p in x["ip"].split("."))):
        tag = "[OK]  " if r["ok"] else "[FAIL]"
        if not r["ok"]:
            all_ok = False
        print(f"  {tag} {r['id']:<16} {r['ip']:<15} | {r['msg']}")

    close_rf_sessions(transport)
    return 0 if all_ok else 1


if __name__ == "__main__":
    sys.exit(main())
