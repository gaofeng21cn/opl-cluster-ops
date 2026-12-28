#!/usr/bin/env python3
"""OplCluster 声明式跨机账号与特权幂等同步工具（控制端 Python 3.6+，受管端零依赖纯 Bash）。

用法示例：
  ./scripts/sync-accounts.py                         # 默认 --dry-run，只读检查全部应纳管节点差异
  ./scripts/sync-accounts.py --apply                 # 将 inventory/managed-accounts.json 声明幂等下发到目标节点
  ./scripts/sync-accounts.py --apply --hosts ctrl-01,cpu-bigmem-01
  ./scripts/sync-accounts.py --apply --direct-ip --identity-file /srv/opl-cluster/secrets/id_ed25519_collector
"""

import os as _opl_os, sys as _opl_sys
for _opl_d in (_opl_os.path.dirname(_opl_os.path.abspath(__file__)), _opl_os.path.dirname(_opl_os.path.dirname(_opl_os.path.abspath(__file__))), _opl_os.path.join(_opl_os.path.dirname(_opl_os.path.dirname(_opl_os.path.abspath(__file__))), 'telemetry'), _opl_os.path.dirname(_opl_os.path.dirname(_opl_os.path.dirname(_opl_os.path.abspath(__file__))))):
    if _opl_os.path.isdir(_opl_d) and _opl_d not in _opl_sys.path:
        _opl_sys.path.insert(0, _opl_d)

import argparse
import base64
import concurrent.futures
import csv
import datetime
import json
import os
import shlex
import socket
import subprocess
import sys

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
if SCRIPT_DIR not in sys.path:
    sys.path.insert(0, SCRIPT_DIR)
try:
    import opl_cluster_config as _cfg_bus
except Exception:  # pragma: no cover
    _cfg_bus = None

_CLUSTER_CFG = _cfg_bus.load_cluster_config() if _cfg_bus else {}
_ACC_POL = (_cfg_bus.load_policy("governance", _CLUSTER_CFG) if _cfg_bus else {}).get("accountSync") or {}
_PATHS_CFG = _CLUSTER_CFG.get("paths") or {}
_DOMAIN_CFG = _CLUSTER_CFG.get("domain") or {}
_CTRL_CFG = _CLUSTER_CFG.get("controlPlane") or {}
_TELEM_CFG = _CLUSTER_CFG.get("telemetry") or {}

DEFAULT_CONFIG = (
    str(_cfg_bus.resolve_instance_path(str(_PATHS_CFG.get("managedAccountsFile") or "inventory/managed-accounts.json"), _CLUSTER_CFG))
    if _cfg_bus
    else os.path.join(REPO_ROOT, "inventory", "managed-accounts.json")
)
DEFAULT_ALIAS_MAP = (
    str(_cfg_bus.resolve_instance_path(str(_PATHS_CFG.get("identityDirectoryFile") or "inventory/identity-directory.json"), _CLUSTER_CFG))
    if _cfg_bus
    else os.path.join(REPO_ROOT, "inventory", "identity-directory.json")
)
RETIRED_UIDS_CSV = (
    str(_cfg_bus.resolve_instance_path(str(_ACC_POL.get("retiredUidsCsv") or "inventory/retired-uids.csv"), _CLUSTER_CFG))
    if _cfg_bus
    else os.path.join(REPO_ROOT, "inventory", "retired-uids.csv")
)

SLICE_LIMITS_FILENAME = str(_ACC_POL.get("sliceLimitsFilename") or "50-opl-cluster-limits.conf").strip()
GIVEN_FIRST_USERS = set(_ACC_POL["givenFirstUsers"] if "givenFirstUsers" in _ACC_POL else ["opsadmin"])
INTERNAL_DNS_DOMAIN = str(_DOMAIN_CFG.get("internalDnsDomain") or "cluster.example.test").strip().lower()
LAN_GATEWAY_IP = str(_TELEM_CFG.get("lanGatewayIp") or "").strip()
LAN_SUBNET_PREFIX = str(_TELEM_CFG.get("lanSubnetPrefix") or "").strip()
SECRETS_DIR = str(_CTRL_CFG.get("secretsDir") or "/srv/opl-cluster/secrets").rstrip("/")
_CTRL_HOSTS = [str(h).strip() for h in (_CTRL_CFG.get("hosts") or []) if str(h).strip()]
DEFAULT_IPA_HOST = _CTRL_HOSTS[0] if _CTRL_HOSTS else "ctrl-01"
CTRL_HOST_IPS = dict(_CTRL_CFG.get("hostIps") or {"ctrl-01": "192.0.2.82", "ctrl-02": "192.0.2.83"})
DEFAULT_SSH_USER = str(_CTRL_CFG.get("defaultSshUser") or "opsadmin").strip()

LEGACY_SSH_HOSTS = set(
    _ACC_POL["legacySshHosts"]
    if "legacySshHosts" in _ACC_POL
    else [
        "stor-pool2p-01",
        "stor-pool2p-02",
        "stor-pool2p-03",
        "stor-zfs-01",
        "stor-zfs-02",
        "stor-raid-01",
        "stor-raid-02",
        "stor-raid-03",
        "stor-raid-04",
        "stor-raid-05",
        "stor-raid-06",
    ]
)

REMOTE_SYNC_SH_TMPL = r"""
set +e
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
MODE="__MODE__"
UNAME="__UNAME__"
WANT_UID="__UID__"
WANT_SUDO="__SUDO__"
WANT_SHELL="__SHELL__"
WANT_STATE="__STATE__"
WANT_EXPIRES="__EXPIRES__"
SLICE_LIMIT_B64="__SLICE_LIMIT_B64__"
COMMENT_B64="__COMMENT_B64__"
KEYS_B64="__KEYS_B64__"

if [ "$MODE" = "apply" ] && [ "$(id -u)" != "0" ]; then
  echo "SYNC_LINE|user=$UNAME|ok=0|actions=|warn=remote_not_root"
  exit 10
fi

ACTIONS=""
WARNS=""
OK=1

COMMENT=$(printf '%s' "$COMMENT_B64" | base64 -d 2>/dev/null | tr ':' ' ' || echo "$UNAME")
CUR_UID=$(id -u "$UNAME" 2>/dev/null || true)
UID_OWNER=$(getent passwd "$WANT_UID" 2>/dev/null | cut -d: -f1 || true)

if [ -z "$CUR_UID" ] && [ -n "$UID_OWNER" ]; then
  echo "SYNC_LINE|user=$UNAME|ok=0|actions=|warn=uid_${WANT_UID}_taken_by_${UID_OWNER}"
  exit 0
fi

if [ -n "$CUR_UID" ] && [ "$CUR_UID" != "$WANT_UID" ]; then
  echo "SYNC_LINE|user=$UNAME|ok=0|actions=|warn=existing_uid_${CUR_UID}_ne_${WANT_UID}"
  exit 0
fi

if [ -z "$CUR_UID" ]; then
  ACTIONS="${ACTIONS:+$ACTIONS,}create_user"
  if [ "$MODE" = "apply" ]; then
    if getent group "$UNAME" >/dev/null 2>&1; then
      useradd -m -u "$WANT_UID" -g "$UNAME" -s "$WANT_SHELL" -c "$COMMENT" "$UNAME" >/dev/null 2>&1
    else
      useradd -m -u "$WANT_UID" -s "$WANT_SHELL" -c "$COMMENT" "$UNAME" >/dev/null 2>&1
    fi
    if [ $? -ne 0 ] || ! id "$UNAME" >/dev/null 2>&1; then
      echo "SYNC_LINE|user=$UNAME|ok=0|actions=$ACTIONS|warn=useradd_failed"
      exit 0
    fi
  fi
fi

if [ "$WANT_SUDO" = "1" ]; then
  SGRP=""
  if getent group sudo >/dev/null 2>&1; then
    SGRP="sudo"
  elif getent group wheel >/dev/null 2>&1; then
    SGRP="wheel"
  fi
  if [ -n "$SGRP" ]; then
    if ! id -nG "$UNAME" 2>/dev/null | tr ' ' '\n' | grep -qx "$SGRP"; then
      ACTIONS="${ACTIONS:+$ACTIONS,}add_$SGRP"
      if [ "$MODE" = "apply" ]; then
        usermod -aG "$SGRP" "$UNAME" >/dev/null 2>&1 || WARNS="${WARNS:+$WARNS,}usermod_$SGRP"
      fi
    fi
  fi

  SUDOERS_F="/etc/sudoers.d/90-${UNAME}-admin"
  DESIRED_RULE="${UNAME} ALL=(ALL) NOPASSWD: ALL"
  CUR_RULE=""
  [ -f "$SUDOERS_F" ] && CUR_RULE=$(cat "$SUDOERS_F" 2>/dev/null | tr -d '\r')
  if [ "$CUR_RULE" != "$DESIRED_RULE" ]; then
    ACTIONS="${ACTIONS:+$ACTIONS,}write_sudoers"
    if [ "$MODE" = "apply" ]; then
      TMP_F="${SUDOERS_F}.tmp.$$"
      printf '%s\n' "$DESIRED_RULE" > "$TMP_F"
      chmod 0440 "$TMP_F"
      if visudo -cf "$TMP_F" >/dev/null 2>&1; then
        mv -f "$TMP_F" "$SUDOERS_F"
        chmod 0440 "$SUDOERS_F"
      else
        rm -f "$TMP_F"
        OK=0
        WARNS="${WARNS:+$WARNS,}visudo_failed"
      fi
    fi
  fi
fi

HOME_DIR=$(getent passwd "$UNAME" 2>/dev/null | cut -d: -f6 || true)
GID_NOW=$(id -g "$UNAME" 2>/dev/null || true)
if [ -n "$KEYS_B64" ]; then
  KEYS_DATA=$(printf '%s' "$KEYS_B64" | base64 -d 2>/dev/null || true)
  NEED_KEY=0
  if [ -z "$HOME_DIR" ] || [ ! -f "$HOME_DIR/.ssh/authorized_keys" ]; then
    NEED_KEY=1
  else
    while IFS= read -r pk; do
      [ -z "$pk" ] && continue
      BLOB=$(printf '%s' "$pk" | awk '{print $2}')
      [ -z "$BLOB" ] && continue
      if ! grep -Fq "$BLOB" "$HOME_DIR/.ssh/authorized_keys" 2>/dev/null; then
        NEED_KEY=1
      fi
    done <<EOF_KEYS
$KEYS_DATA
EOF_KEYS
  fi
  if [ "$NEED_KEY" = "1" ]; then
    ACTIONS="${ACTIONS:+$ACTIONS,}sync_ssh_keys"
    if [ "$MODE" = "apply" ] && [ -n "$HOME_DIR" ]; then
      mkdir -p "$HOME_DIR/.ssh"
      chmod 0700 "$HOME_DIR/.ssh"
      chown "${WANT_UID}:${GID_NOW}" "$HOME_DIR/.ssh"
      touch "$HOME_DIR/.ssh/authorized_keys"
      while IFS= read -r pk; do
        [ -z "$pk" ] && continue
        BLOB=$(printf '%s' "$pk" | awk '{print $2}')
        [ -z "$BLOB" ] && continue
        if ! grep -Fq "$BLOB" "$HOME_DIR/.ssh/authorized_keys" 2>/dev/null; then
          printf '%s\n' "$pk" >> "$HOME_DIR/.ssh/authorized_keys"
        fi
      done <<EOF_KEYS2
$KEYS_DATA
EOF_KEYS2
      chown "${WANT_UID}:${GID_NOW}" "$HOME_DIR/.ssh/authorized_keys"
      chmod 0600 "$HOME_DIR/.ssh/authorized_keys"
    fi
  fi
fi

# Account lifecycle state (active vs locked) & expiration date (chage -E)
if [ "$WANT_STATE" = "locked" ]; then
  CUR_SHELL=$(getent passwd "$UNAME" 2>/dev/null | cut -d: -f7 || true)
  if [ "$CUR_SHELL" != "/usr/sbin/nologin" ]; then
    ACTIONS="${ACTIONS:+$ACTIONS,}lock_account"
    [ "$MODE" = "apply" ] && usermod -L -e 1 -s /usr/sbin/nologin "$UNAME" >/dev/null 2>&1 || true
  fi
  if [ -n "$HOME_DIR" ] && [ -s "$HOME_DIR/.ssh/authorized_keys" ]; then
    ACTIONS="${ACTIONS:+$ACTIONS,}clear_ssh_keys"
    [ "$MODE" = "apply" ] && : > "$HOME_DIR/.ssh/authorized_keys"
  fi
elif [ -n "$WANT_EXPIRES" ]; then
  CUR_EXP=$(chage -l "$UNAME" 2>/dev/null | awk -F: '/Account expires/{gsub(/^ +| +$/, "", $2); print $2}' || true)
  if [ "$CUR_EXP" != "$WANT_EXPIRES" ]; then
    ACTIONS="${ACTIONS:+$ACTIONS,}set_expires_${WANT_EXPIRES}"
    [ "$MODE" = "apply" ] && chage -E "$WANT_EXPIRES" "$UNAME" >/dev/null 2>&1 || WARNS="${WARNS:+$WARNS,}chage_failed"
  fi
fi

# Systemd user slice resource caps (e.g., collab_ext isolation)
SLICE_DIR="/etc/systemd/system/user-${WANT_UID}.slice.d"
SLICE_FILE="${SLICE_DIR}/__SLICE_LIMITS_FILE__"
if [ -n "$SLICE_LIMIT_B64" ] && command -v systemctl >/dev/null 2>&1; then
  DESIRED_SLICE=$(printf '%s' "$SLICE_LIMIT_B64" | base64 -d 2>/dev/null || true)
  CUR_SLICE=""
  [ -f "$SLICE_FILE" ] && CUR_SLICE=$(cat "$SLICE_FILE" 2>/dev/null || true)
  if [ "$CUR_SLICE" != "$DESIRED_SLICE" ]; then
    ACTIONS="${ACTIONS:+$ACTIONS,}sync_slice_limits"
    if [ "$MODE" = "apply" ]; then
      mkdir -p "$SLICE_DIR"
      printf '%s' "$DESIRED_SLICE" > "$SLICE_FILE"
      chmod 0644 "$SLICE_FILE"
      systemctl daemon-reload >/dev/null 2>&1 || true
    fi
  fi
elif [ -z "$SLICE_LIMIT_B64" ] && [ -f "$SLICE_FILE" ]; then
  ACTIONS="${ACTIONS:+$ACTIONS,}remove_slice_limits"
  if [ "$MODE" = "apply" ]; then
    rm -f "$SLICE_FILE"
    systemctl daemon-reload >/dev/null 2>&1 || true
  fi
fi

UID_FINAL=$(id -u "$UNAME" 2>/dev/null || echo "-")
SUDO_FINAL="-"
if [ "$MODE" = "apply" ] && [ "$WANT_SUDO" = "1" ] && [ "$UID_FINAL" = "$WANT_UID" ]; then
  SUDO_FINAL=$(sudo -n -u "$UNAME" sudo -n id -u 2>/dev/null || echo "FAIL")
  if [ "$SUDO_FINAL" != "0" ]; then
    OK=0
    WARNS="${WARNS:+$WARNS,}sudo_verify_${SUDO_FINAL}"
  fi
fi

echo "SYNC_LINE|user=$UNAME|uid=$UID_FINAL|ok=$OK|sudo=$SUDO_FINAL|actions=${ACTIONS:-in-sync}|warn=$WARNS"
"""


def detect_is_in_cluster_lan():
    if not LAN_GATEWAY_IP or not LAN_SUBNET_PREFIX:
        return False
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(0.5)
        s.connect((LAN_GATEWAY_IP, 80))
        ip = s.getsockname()[0]
        s.close()
        return ip.startswith(LAN_SUBNET_PREFIX)
    except Exception:
        return False


def build_ssh_base(host_entry, use_direct_ip, identity_file, timeout):
    cmd = ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=%d" % timeout]
    if identity_file:
        cmd.extend(["-i", identity_file])
    if use_direct_ip:
        cmd.extend(["-o", "StrictHostKeyChecking=no"])
        if host_entry["id"] in LEGACY_SSH_HOSTS:
            cmd.extend(["-o", "HostKeyAlgorithms=+ssh-rsa", "-o", "KexAlgorithms=+diffie-hellman-group14-sha1"])
        dest = "%s@%s" % (host_entry.get("user") or "root", host_entry["ip"])
    else:
        dest = host_entry["id"]
        if host_entry.get("user"):
            cmd.extend(["-l", host_entry["user"]])
    cmd.append(dest)
    return cmd


def load_retired_uids(csv_path=RETIRED_UIDS_CSV):
    retired = {}
    if not os.path.isfile(csv_path):
        return retired
    with open(csv_path, "r", encoding="utf-8-sig") as fh:  # 台账带 BOM，需剥离否则表头变 '\ufeffuid' 导致黑名单为空
        for row in csv.DictReader(fh):
            u = (row.get("uid") or "").strip()
            if u.isdigit():
                retired[int(u)] = (row.get("username") or "").strip()
    return retired


def load_alias_map(alias_path=DEFAULT_ALIAS_MAP):
    cand = alias_path
    if cand and not os.path.isfile(cand) and os.path.basename(cand) == "account-alias-map.json":
        alt = os.path.join(os.path.dirname(cand), "identity-directory.json")
        if os.path.isfile(alt):
            cand = alt
    if not cand or not os.path.isfile(cand):
        return None
    with open(cand, "r", encoding="utf-8") as fh:
        return json.load(fh)


def validate_config(cfg, retired_uids=None, alias_map=None):
    """校验 UID 范围、退役黑名单、账号字段与姓名/邮箱/Alias 交叉一致性。"""
    policy = cfg.get("uidPolicy", {})
    min_uid = int(policy.get("minUid", 2001))
    max_uid = int(policy.get("maxUid", 2999))
    retired = retired_uids if retired_uids is not None else load_retired_uids()
    seen_uids = {}

    disp_names = dict((alias_map or {}).get("userDisplayNames") or {})
    retired_excluded = set((alias_map or {}).get("retiredExcludedUsers") or [])
    canonical_aliases = dict((alias_map or {}).get("canonicalAliases") or {})

    if alias_map is not None:
        for src_a, dst_a in canonical_aliases.items():
            if dst_a in retired_excluded:
                raise ValueError("canonicalAliases %s -> %s points to retiredExcludedUsers" % (src_a, dst_a))

    for acc in cfg.get("accounts", []):
        uname = acc["username"]
        uid = int(acc["uid"])
        state = (acc.get("state") or "active").strip().lower()
        if uid in retired:
            raise ValueError("UID %d is in retired-uids.csv (%s) and must never be reused" % (uid, retired[uid]))
        if not (min_uid <= uid <= max_uid):
            raise ValueError("Account %s UID %d outside policy [%d, %d]" % (uname, uid, min_uid, max_uid))
        if uid in seen_uids and seen_uids[uid] != uname:
            raise ValueError("Duplicate UID %d for %s and %s" % (uid, seen_uids[uid], uname))
        seen_uids[uid] = uname
        exp = (acc.get("expiresAt") or "").strip()
        if exp:
            datetime.datetime.strptime(exp, "%Y-%m-%d")

        if alias_map is not None and state == "active":
            email = (acc.get("email") or "").strip()
            if not email or "@" not in email or (INTERNAL_DNS_DOMAIN and email.lower().endswith("@" + INTERNAL_DNS_DOMAIN)):
                raise ValueError("Active account %s missing valid non-internal email (%r)" % (uname, email))
            zh_name = (disp_names.get(uname) or "").strip()
            if not zh_name:
                raise ValueError("Active account %s missing Chinese display name in identity-directory.json" % uname)
            if uname in retired_excluded:
                raise ValueError("Active account %s must not overlap retiredExcludedUsers" % uname)


def derive_ascii_name_parts(username, comment=""):
    """Extract ASCII (first, last, gecos) from managed-accounts comment prefix."""
    raw = str(comment or "").split("(", 1)[0].strip()
    tokens = [t for t in raw.replace(":", " ").split() if t]
    if len(tokens) >= 2:
        # "Feng Gao" uses given-first order; all other entries follow "Surname Givenname"
        if username in GIVEN_FIRST_USERS and tokens[0].lower() == "feng":
            first_n = tokens[0]
            last_n = " ".join(tokens[1:])
        else:
            last_n = tokens[0]
            first_n = " ".join(tokens[1:])
    elif len(tokens) == 1:
        first_n = tokens[0]
        last_n = tokens[0]
    else:
        first_n = str(username)
        last_n = str(username)
    gecos = "%s %s" % (first_n, last_n)
    return first_n, last_n, gecos


def build_freeipa_profile_plan(cfg, alias_map):
    """Build desired FreeIPA profile attributes for all active accounts."""
    disp_names = dict((alias_map or {}).get("userDisplayNames") or {})
    plan = []
    for acc in cfg.get("accounts", []):
        if (acc.get("state") or "active").strip().lower() != "active":
            continue
        uname = acc["username"]
        zh = (disp_names.get(uname) or "").strip()
        mail = (acc.get("email") or "").strip()
        fn, sn, gecos = derive_ascii_name_parts(uname, acc.get("comment") or "")
        plan.append(
            {
                "username": uname,
                "cn": zh,
                "displayname": zh,
                "givenname": fn,
                "sn": sn,
                "gecos": gecos,
                "mail": mail,
            }
        )
    return plan


def parse_ipa_raw_users(raw_text):
    """Parse `ipa user-find --all --raw --sizelimit=0` output including :: base64 UTF-8 values."""
    users = {}
    rec = {}

    def _flush():
        uid = (rec.get("uid") or "").strip()
        if uid and uid != "admin":
            users[uid] = dict(rec)
        rec.clear()

    unfolded = []
    for raw_line in (raw_text or "").splitlines():
        if raw_line.startswith(" ") and not raw_line.startswith("  ") and unfolded:
            unfolded[-1] += raw_line[1:]
        else:
            unfolded.append(raw_line)

    for line in unfolded:
        s = line.strip()
        if not s:
            _flush()
            continue
        if ":: " in s:
            k, v_b64 = s.split(":: ", 1)
            try:
                v_dec = base64.b64decode(v_b64.strip()).decode("utf-8", "replace")
            except Exception:
                v_dec = v_b64.strip()
            rec.setdefault(k.strip().lower(), v_dec)
        elif ": " in s:
            k, v = s.split(": ", 1)
            rec.setdefault(k.strip().lower(), v.strip())
    _flush()
    return users


def sync_freeipa_profiles(cfg, alias_map, args):
    """Idempotently check or apply FreeIPA cn/displayname/givenname/sn/gecos/mail via ctrl-mgt IPA container."""
    plan = build_freeipa_profile_plan(cfg, alias_map)
    host_entry = {"id": args.ipa_host, "ip": CTRL_HOST_IPS.get(args.ipa_host, "127.0.0.1"), "user": DEFAULT_SSH_USER}
    # Prefer direct hostname SSH when running outside LAN, otherwise resolve via hostGroups
    for grp in (cfg.get("hostGroups") or {}).get("lab_all_admin", []):
        if grp.get("id") == args.ipa_host:
            host_entry = grp
            break

    ssh_cmd = build_ssh_base(host_entry, args.direct_ip, args.identity_file, args.ssh_timeout) + ["sudo -n bash -s"]
    read_sh = (
        'set -euo pipefail\n'
        f'PW=$(grep -m1 "^IPA_ADMIN_PASSWORD=" {shlex.quote(SECRETS_DIR + "/freeipa-admin.env")} | cut -d= -f2-)\n'
        'CNAME=$(podman ps --format "{{.Names}}" | grep -i freeipa | head -n 1)\n'
        '[ -n "$CNAME" ] || { echo "NO_FREEIPA_CONTAINER" >&2; exit 3; }\n'
        'podman exec -i -e IPA_ADMIN_PW="$PW" "$CNAME" bash -c '
        '\'echo "$IPA_ADMIN_PW" | kinit admin >/dev/null && ipa user-find --all --raw --sizelimit=0\'\n'
    )
    proc = subprocess.run(
        ssh_cmd,
        input=read_sh,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        universal_newlines=True,
        timeout=max(20, args.ssh_timeout + 15),
        check=False,
    )
    if proc.returncode != 0:
        sys.stderr.write("[sync-freeipa-profile] ERROR querying %s: %s\n" % (args.ipa_host, (proc.stderr or proc.stdout).strip()[:200]))
        return 1

    live_users = parse_ipa_raw_users(proc.stdout)
    diffs = []
    missing_ipa = []
    for want in plan:
        uname = want["username"]
        cur = live_users.get(uname)
        if not cur:
            missing_ipa.append(uname)
            continue
        changed_fields = {}
        for attr in ("cn", "displayname", "givenname", "sn", "gecos", "mail"):
            if (cur.get(attr) or "").strip() != want[attr]:
                changed_fields[attr] = (cur.get(attr) or "", want[attr])
        if changed_fields:
            diffs.append((want, changed_fields))

    mode_lbl = "APPLY" if args.apply else "DRY-RUN"
    print(
        "[sync-freeipa-profile] Mode=%s | Host=%s | Active=%d | InSync=%d | Diff=%d | MissingInIPA=%d"
        % (mode_lbl, args.ipa_host, len(plan), len(plan) - len(diffs) - len(missing_ipa), len(diffs), len(missing_ipa))
    )
    for mu in missing_ipa:
        print("  [MISSING] %s (not found in FreeIPA)" % mu)
    for want, cf in diffs:
        desc = ", ".join("%s:%r->%r" % (k, v[0], v[1]) for k, v in sorted(cf.items()))
        print("  [DIFF]    %-14s %s" % (want["username"], desc))

    if not args.apply or not diffs:
        return 1 if missing_ipa else 0

    mod_lines = [
        "set -euo pipefail",
        f'PW=$(grep -m1 "^IPA_ADMIN_PASSWORD=" {shlex.quote(SECRETS_DIR + "/freeipa-admin.env")} | cut -d= -f2-)',
        'CNAME=$(podman ps --format "{{.Names}}" | grep -i freeipa | head -n 1)',
        'PLAN_B64=%s' % shlex.quote(base64.b64encode(json.dumps([d[0] for d in diffs], ensure_ascii=False).encode("utf-8")).decode("ascii")),
        'podman exec -i -e IPA_ADMIN_PW="$PW" -e PLAN_B64="$PLAN_B64" "$CNAME" python3 - <<\'PY\'',
        'import base64, json, os, subprocess, sys',
        'subprocess.run(["kinit", "admin"], input=os.environ["IPA_ADMIN_PW"] + "\\n", text=True, check=True, stdout=subprocess.DEVNULL)',
        'items = json.loads(base64.b64decode(os.environ["PLAN_B64"]).decode("utf-8"))',
        'changed = 0',
        'skipped = 0',
        'failed = 0',
        'for w in items:',
        '    cmd = ["ipa", "user-mod", w["username"], "--first", w["givenname"], "--last", w["sn"], "--cn", w["cn"], "--displayname", w["displayname"], "--gecos", w["gecos"], "--email", w["mail"]]',
        '    p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)',
        '    if p.returncode == 0:',
        '        changed += 1',
        '    elif "no modifications to be performed" in (p.stderr or "") + (p.stdout or ""):',
        '        skipped += 1',
        '    else:',
        '        failed += 1',
        '        sys.stderr.write("FAIL %s: %s\\n" % (w["username"], (p.stderr or p.stdout).strip()[:160]))',
        'print("IPA_APPLY_SUMMARY|changed=%d|skipped=%d|failed=%d" % (changed, skipped, failed))',
        'sys.exit(1 if failed else 0)',
        'PY',
    ]
    apply_proc = subprocess.run(
        ssh_cmd,
        input="\n".join(mod_lines) + "\n",
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        universal_newlines=True,
        timeout=max(45, len(diffs) * 4 + 20),
        check=False,
    )
    if apply_proc.stdout:
        print(apply_proc.stdout.strip())
    if apply_proc.returncode != 0:
        if apply_proc.stderr:
            sys.stderr.write(apply_proc.stderr.strip() + "\n")
        return 1
    return 1 if missing_ipa else 0


def resolve_host_assignments(cfg):
    """按 hostGroups 与账号级 explicit hosts 解析每台主机应下发的账号清单。"""
    groups = cfg.get("hostGroups", {})
    all_hosts = {}
    for gname, hlist in groups.items():
        if isinstance(hlist, list):
            for h in hlist:
                if isinstance(h, dict) and "id" in h:
                    all_hosts.setdefault(h["id"], h)

    host_accounts = {}
    host_meta = {}
    for acc in cfg.get("accounts", []):
        target_ids = []
        for gname in acc.get("groups", []):
            for h in groups.get(gname, []):
                host_meta[h["id"]] = h
                if h["id"] not in target_ids:
                    target_ids.append(h["id"])
        for hid in acc.get("hosts", []):
            if hid not in all_hosts:
                raise ValueError("Account %s references unknown host %s" % (acc["username"], hid))
            host_meta[hid] = all_hosts[hid]
            if hid not in target_ids:
                target_ids.append(hid)
        for hid in target_ids:
            host_accounts.setdefault(hid, []).append(acc)
    return host_meta, host_accounts


def render_slice_dropin(acc, tier_defaults=None):
    """根据 tierDefaults 与个人 resourceLimits 生成 systemd slice 限流片段。"""
    tier = acc.get("tier") or ""
    td = (tier_defaults or {}).get(tier, {})
    limits = dict(td.get("resourceLimits") or {})
    limits.update(acc.get("resourceLimits") or {})
    if not limits:
        return ""
    lines = ["[Slice]"]
    if limits.get("cpuQuota"):
        lines.append("CPUQuota=%s" % limits["cpuQuota"])
    if limits.get("memoryMax"):
        lines.append("MemoryMax=%s" % limits["memoryMax"])
    if limits.get("tasksMax"):
        lines.append("TasksMax=%s" % limits["tasksMax"])
    return "\n".join(lines) + "\n" if len(lines) > 1 else ""


def render_script_for_account(acc, apply_changes, tier_defaults=None):
    comment_clean = (acc.get("comment") or acc["username"]).replace(":", " ")
    comment_b64 = base64.b64encode(comment_clean.encode("utf-8")).decode("ascii")
    keys_txt = "\n".join(k.strip() for k in acc.get("sshPubKeys", []) if k.strip())
    if keys_txt:
        keys_txt += "\n"
    keys_b64 = base64.b64encode(keys_txt.encode("utf-8")).decode("ascii") if keys_txt else ""
    state = (acc.get("state") or "active").strip().lower()
    want_sudo = "1" if (acc.get("sudo") and state != "locked") else "0"
    if state == "locked":
        keys_b64 = ""
    expires = (acc.get("expiresAt") or "").strip()
    slice_txt = render_slice_dropin(acc, tier_defaults=tier_defaults)
    slice_b64 = base64.b64encode(slice_txt.encode("utf-8")).decode("ascii") if slice_txt else ""

    script = REMOTE_SYNC_SH_TMPL
    script = script.replace("__MODE__", "apply" if apply_changes else "dry-run")
    script = script.replace("__UNAME__", acc["username"])
    script = script.replace("__UID__", str(int(acc["uid"])))
    script = script.replace("__SUDO__", want_sudo)
    script = script.replace("__SHELL__", acc.get("shell") or "/bin/bash")
    script = script.replace("__STATE__", state)
    script = script.replace("__EXPIRES__", expires)
    script = script.replace("__SLICE_LIMIT_B64__", slice_b64)
    script = script.replace("__SLICE_LIMITS_FILE__", SLICE_LIMITS_FILENAME)
    script = script.replace("__COMMENT_B64__", comment_b64)
    script = script.replace("__KEYS_B64__", keys_b64)
    return script


def sync_host(host_entry, accounts_for_host, args, tier_defaults=None):
    scripts = "\n".join(render_script_for_account(acc, args.apply, tier_defaults=tier_defaults) for acc in accounts_for_host)
    priv = host_entry.get("privilegedVia", "root")
    remote_cmd = "sudo -n bash -s" if priv == "sudo_nopasswd" else "bash -s"
    ssh_cmd = build_ssh_base(host_entry, args.direct_ip, args.identity_file, args.ssh_timeout) + [remote_cmd]
    try:
        proc = subprocess.run(
            ssh_cmd,
            input=scripts,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            universal_newlines=True,
            timeout=args.ssh_timeout + 15,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return {"host": host_entry["id"], "ok": False, "error": "ssh_timeout"}

    parsed = []
    for ln in (proc.stdout or "").splitlines():
        if ln.startswith("SYNC_LINE|"):
            kv = {}
            for part in ln.split("|")[1:]:
                if "=" in part:
                    k, v = part.split("=", 1)
                    kv[k] = v
            parsed.append(kv)

    if not parsed:
        err = (proc.stderr or proc.stdout or "no_output").strip().splitlines()
        return {"host": host_entry["id"], "ok": False, "error": err[-1] if err else "no_output"}

    ok = proc.returncode == 0 and all(item.get("ok") == "1" for item in parsed)
    return {"host": host_entry["id"], "ok": ok, "results": parsed}


def self_test():
    """离线单元测试：验证 schema、退役 UID 防复用、pool/单机过滤、到期冻结与 slice 限流渲染。"""
    with open(DEFAULT_CONFIG, "r", encoding="utf-8") as f:
        live_cfg = json.load(f)
    live_alias = load_alias_map()
    assert live_alias is not None, "identity-directory.json missing"
    validate_config(live_cfg, alias_map=live_alias)
    plan_live = build_freeipa_profile_plan(live_cfg, live_alias)
    assert len(plan_live) >= 4
    by_u_plan = {p["username"]: p for p in plan_live}
    assert by_u_plan["admin01"]["cn"] == "Alex Admin"
    assert by_u_plan["alice"]["cn"] == "Alice Example"
    zh_b64 = base64.b64encode("测试研究员".encode("utf-8")).decode("ascii")
    parsed_ipa = parse_ipa_raw_users(
        "  uid: alice\n"
        "  cn:: %s\n"
        "  displayname:: %s\n"
        "  givenname: Alice\n"
        "  sn: Example\n"
        "  gecos: Alice Example\n"
        "  mail: acct0001@example.test\n\n" % (zh_b64, zh_b64)
    )
    assert parsed_ipa["alice"]["cn"] == "测试研究员" and parsed_ipa["alice"]["mail"] == "acct0001@example.test"
    hm, ha = resolve_host_assignments(live_cfg)
    assert len(hm) >= 4 and "edge-01" in hm and "cpu-node-01" in hm

    # Retired UID guard check
    first_grp = next(iter(live_cfg["hostGroups"].keys()))
    bad_cfg = {
        "uidPolicy": {"minUid": 2000, "maxUid": 2999},
        "hostGroups": {first_grp: live_cfg["hostGroups"][first_grp]},
        "accounts": [{"username": "bad", "uid": 2099, "groups": [first_grp]}],
    }
    try:
        validate_config(bad_cfg, retired_uids={2099: "former_demo_user"})
        raise AssertionError("Retired UID should fail")
    except ValueError:
        pass

    # Explicit host + tierDefaults resourceLimits + expiresAt + locked
    ext_cfg = {
        "uidPolicy": {"minUid": 2000, "maxUid": 2999},
        "hostGroups": live_cfg["hostGroups"],
        "tierDefaults": live_cfg["tierDefaults"],
        "accounts": [
            {
                "username": "visiting_a",
                "uid": 2150,
                "tier": "collab_ext",
                "state": "active",
                "expiresAt": "2027-03-01",
                "groups": ["pool_edge"],
                "hosts": ["cpu-node-01"],
                "sshPubKeys": ["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey0010 visiting_a@example.test"],
            },
            {
                "username": "left_b",
                "uid": 2151,
                "state": "locked",
                "sudo": True,
                "hosts": ["gpu-node-01"],
                "sshPubKeys": ["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey0011 left_b@example.test"],
            },
        ],
    }
    validate_config(ext_cfg, retired_uids={})
    hm2, ha2 = resolve_host_assignments(ext_cfg)
    assert set(hm2.keys()) == {"edge-01", "cpu-node-01", "gpu-node-01"}
    assert [a["username"] for a in ha2["cpu-node-01"]] == ["visiting_a"]
    sc_ext = render_script_for_account(ext_cfg["accounts"][0], True, ext_cfg["tierDefaults"])
    assert 'WANT_EXPIRES="2027-03-01"' in sc_ext and 'WANT_SUDO="0"' in sc_ext and 'SLICE_LIMIT_B64="' in sc_ext
    slice_cfg = render_slice_dropin(ext_cfg["accounts"][0], ext_cfg["tierDefaults"])
    assert "CPUQuota=1600%" in slice_cfg and "MemoryMax=64G" in slice_cfg and "TasksMax=512" in slice_cfg
    sc_locked = render_script_for_account(ext_cfg["accounts"][1], True, ext_cfg["tierDefaults"])
    assert 'WANT_STATE="locked"' in sc_locked and 'WANT_SUDO="0"' in sc_locked and 'KEYS_B64=""' in sc_locked
    print("PASS sync-accounts self-test: schema, retired-UID guard, alias cross-check, FreeIPA profile plan, slice caps & expires verified.")


def main():
    parser = argparse.ArgumentParser(description="OplCluster 声明式跨机账号与权限同步脚本")
    parser.add_argument("--config", default=DEFAULT_CONFIG, help="managed-accounts.json 路径")
    parser.add_argument("--alias-config", default=DEFAULT_ALIAS_MAP, help="identity-directory.json 路径")
    parser.add_argument("--apply", action="store_true", help="显式下发变更（默认只读 --dry-run）")
    parser.add_argument("--sync-freeipa-profile", action="store_true", help="幂等校对或同步 FreeIPA cn/displayname/givenname/sn/gecos/mail")
    parser.add_argument("--ipa-host", default=DEFAULT_IPA_HOST, help=f"FreeIPA 主节点 SSH 别名（默认 {DEFAULT_IPA_HOST}）")
    parser.add_argument("--hosts", default="", help="可选：仅同步逗号分隔的指定主机 ID")
    parser.add_argument("--direct-ip", action="store_true", help="强制使用 user@192.0.2.x 直连")
    parser.add_argument("--identity-file", default="", help="指定 SSH 私钥路径")
    parser.add_argument("--ssh-timeout", type=int, default=10, help="SSH 连接超时秒数")
    parser.add_argument("--self-test", action="store_true", help="离线单元测试")
    args = parser.parse_args()

    if args.self_test:
        self_test()
        return 0

    if not args.direct_ip and detect_is_in_cluster_lan():
        args.direct_ip = True

    with open(args.config, "r", encoding="utf-8") as f:
        cfg = json.load(f)
    alias_map = load_alias_map(args.alias_config)

    validate_config(cfg, alias_map=alias_map)
    if args.sync_freeipa_profile:
        if not alias_map:
            sys.stderr.write("Missing identity-directory.json for FreeIPA profile sync.\n")
            return 2
        return sync_freeipa_profiles(cfg, alias_map, args)
    tier_defaults = cfg.get("tierDefaults", {})
    host_meta, host_accounts = resolve_host_assignments(cfg)

    only_hosts = set(x.strip() for x in args.hosts.split(",") if x.strip())
    targets = [hid for hid in sorted(host_meta.keys()) if not only_hosts or hid in only_hosts]
    if not targets:
        sys.stderr.write("No target hosts matched.\n")
        return 2

    mode_lbl = "APPLY" if args.apply else "DRY-RUN"
    print("[sync-accounts] Mode=%s | Hosts=%d" % (mode_lbl, len(targets)))

    all_ok = True
    with concurrent.futures.ThreadPoolExecutor(max_workers=10) as ex:
        futs = [ex.submit(sync_host, host_meta[hid], host_accounts[hid], args, tier_defaults) for hid in targets]
        for fut in futs:
            r = fut.result()
            if not r.get("ok"):
                all_ok = False
                print("  [FAIL] %-16s %s" % (r["host"], r.get("error") or r.get("results")))
            else:
                parts = []
                for item in r.get("results", []):
                    sv = " sudo=root" if item.get("sudo") == "0" else ""
                    wn = (" WARN=" + item["warn"]) if item.get("warn") else ""
                    parts.append("%s(uid=%s:%s%s%s)" % (item.get("user"), item.get("uid"), item.get("actions"), sv, wn))
                print("  [OK]   %-16s %s" % (r["host"], " | ".join(parts)))

    return 0 if all_ok else 1


if __name__ == "__main__":
    sys.exit(main())
