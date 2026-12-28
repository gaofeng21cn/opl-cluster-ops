#!/usr/bin/env python3
"""OplCluster 8+1 冷归档只读挂载与统一逻辑视图（/pool/archive/）幂等部署工具。

功能：
  1. 在全部 15 台计算 / AI / 边界节点幂等确保 16 个物理只读冷归档挂载点：
     - stor-raid-01..d06 (207.71-73, .75-77:/data) -> /pool/archive-d01..d06
     - stor-zfs-01 (207.84:/dg1..5)               -> /pool/archive-z01/dg1..5 (严禁包含降级 dg6)
     - stor-zfs-02 (207.85:/dg1..5)               -> /pool/archive-z02/dg1..5
  2. 严格保留既有旧挂载点（/mnt/legacy-archive/* 等）不做破坏性变更。
  3. 构建并校验 /pool/archive/{genomics-raw,pathology-imaging,finished-projects,former-users,infra-vault}
     按数据类型分区的统一只读逻辑视图（仅对实存目标创建软链，保证 0 条悬空软链）。

用法示例：
  ./scripts/sync-archive-view.py --self-test
  ./scripts/sync-archive-view.py --dry-run
  ./scripts/sync-archive-view.py --apply
  ./scripts/sync-archive-view.py --verify
  ./scripts/sync-archive-view.py --apply --hosts gpu-xpu-01,edge-01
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
import subprocess
import sys
import tempfile

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
if SCRIPT_DIR not in sys.path:
    sys.path.insert(0, SCRIPT_DIR)
from opl_cluster_config import load_cluster_config, load_policy  # noqa: E402

_CLUSTER_CFG = load_cluster_config()
_ARCH_POLICY = load_policy("archive", _CLUSTER_CFG)
_VIEW_POLICY = _ARCH_POLICY.get("archiveView") if isinstance(_ARCH_POLICY.get("archiveView"), dict) else {}
_CLUSTER_ID = str(_CLUSTER_CFG.get("clusterId") or "opl-cluster").strip()
BRAND_SHORT = str((_CLUSTER_CFG.get("brand") or {}).get("shortName") or "OplCluster").strip()
ARCHIVE_ROOT = str((_CLUSTER_CFG.get("paths") or {}).get("archiveRoot") or "/pool/archive").strip().rstrip("/") or "/pool/archive"
_BLOCK_TAG = re.sub(r"[^A-Z0-9]+", " ", BRAND_SHORT.upper()).strip() or "OPL"

MANAGED_BLOCK_BEGIN = f"# BEGIN {_BLOCK_TAG} ARCHIVE VIEW"
MANAGED_BLOCK_END = f"# END {_BLOCK_TAG} ARCHIVE VIEW"

NFS_OPTS_ZFS = "ro,soft,_netdev,nofail,timeo=50,retrans=2,nconnect=8,noatime,nocto,actimeo=600"
NFS_OPTS_DELL = "ro,soft,_netdev,nofail,timeo=50,retrans=2,nconnect=4,noatime,nocto,actimeo=600"

# 11 台带本地 SSD/NVMe（ext4/xfs）且启用了 cachefilesd 的计算/AI 节点，自动启用只读 FS-Cache (,fsc)
FSCACHE_NODES = set(str(x).strip() for x in (_VIEW_POLICY.get("fscacheNodes") or []) if str(x).strip())
ZFS_SERVER_PREFIXES = tuple(f"{str(ip).strip().rstrip(':')}:" for ip in (_VIEW_POLICY.get("zfsServerIps") or []) if str(ip).strip())


def mount_opts_for(src: str, use_fsc: bool = False) -> str:
    """Return tiered NFS mount options: nconnect=8 for ZFS pools, nconnect=4 for standard NFS."""
    base = NFS_OPTS_ZFS if (ZFS_SERVER_PREFIXES and src.startswith(ZFS_SERVER_PREFIXES)) else NFS_OPTS_DELL
    return f"{base},fsc" if use_fsc else base


def nconnect_for(src: str) -> int:
    """Return expected nconnect value for a physical archive export."""
    return 8 if mount_opts_for(src) == NFS_OPTS_ZFS else 4

ARCHIVE_CATEGORIES = list(_VIEW_POLICY.get("categories") or [
    "genomics-raw", "pathology-imaging", "finished-projects", "former-users",
    "infra-vault", "rawdata/argo", "rawdata/pathology", "rawdata/imaging",
])
TARGET_NODES = [dict(x) for x in (_VIEW_POLICY.get("targetNodes") or []) if isinstance(x, dict)]
ARCHIVE_MOUNTS = [tuple(x) for x in (_VIEW_POLICY.get("mounts") or []) if isinstance(x, (list, tuple)) and len(x) == 3]
LOGICAL_LINKS = [tuple(x) for x in (_VIEW_POLICY.get("logicalLinks") or []) if isinstance(x, (list, tuple)) and len(x) == 3]
ROOT_README = str(_VIEW_POLICY.get("rootReadme") or (
    f"{BRAND_SHORT} Unified Read-Only Cold Archive View ({ARCHIVE_ROOT}/)\n"
    "============================================================\n"
    "All cold archive mounts under this tree are exported read-only.\n"
))
FINISHED_PROJECTS_README = str(_VIEW_POLICY.get("finishedProjectsReadme") or (
    "finished-projects/ — Sealed read-only archive directory for completed research projects.\n"
))

# Helper executed on target node to probe NFS targets under grp-data-lab (60020)
# rather than uid=0 (which NFS ro,root_squash maps to nobody=65534, hitting EACCES on 0750 root:60020 roots).
LINK_HELPER_PY = """import base64
import json
import os
import sys

mode = sys.argv[1]
links_raw = base64.b64decode(sys.argv[2]).decode("utf-8")
specs = []
for line in links_raw.splitlines():
    if not line.strip():
        continue
    cat, name, tgt = line.split("|", 2)
    specs.append((cat, name, tgt))


def run_as_lab_reader(fn):
    if os.geteuid() != 0:
        return fn()
    rfd, wfd = os.pipe()
    pid = os.fork()
    if pid == 0:
        os.close(rfd)
        try:
            os.setgroups([60020, 60021, 888])
            os.setgid(60020)
            os.setuid(60020)
            payload = json.dumps({"ok": True, "val": fn()})
        except Exception as exc:
            payload = json.dumps({"ok": False, "err": repr(exc)})
        with os.fdopen(wfd, "w", encoding="utf-8") as wf:
            wf.write(payload)
        os._exit(0)
    os.close(wfd)
    with os.fdopen(rfd, "r", encoding="utf-8") as rf:
        data = rf.read()
    _, status = os.waitpid(pid, 0)
    if status != 0:
        raise RuntimeError(f"probe child exited with status={status}")
    res = json.loads(data)
    if not res.get("ok"):
        raise RuntimeError(res.get("err", "unknown probe error"))
    return res["val"]


def count_dangling(root_dir="/pool/archive", max_depth=4):
    if not os.path.isdir(root_dir):
        return 0
    bad = 0
    root_dir = os.path.normpath(root_dir)
    for cur, dirnames, filenames in os.walk(root_dir, followlinks=False):
        rel = os.path.relpath(cur, root_dir)
        depth = 0 if rel == "." else (rel.count(os.sep) + 1)
        if depth >= max_depth:
            dirnames[:] = []
        if depth + 1 <= max_depth:
            for entry in list(dirnames) + list(filenames):
                p = os.path.join(cur, entry)
                if os.path.islink(p) and not os.path.exists(p):
                    bad += 1
    return bad


links_ok = 0
links_skipped = 0

if mode == "apply":
    exists_flags = run_as_lab_reader(lambda: [os.path.exists(tgt) for _, _, tgt in specs])
    for (cat, name, tgt), ex in zip(specs, exists_flags):
        lp = os.path.join("/pool/archive", cat, name)
        if ex:
            if os.path.lexists(lp):
                os.unlink(lp)
            os.symlink(tgt, lp)
            links_ok += 1
        else:
            links_skipped += 1
    dangling = run_as_lab_reader(count_dangling)
else:
    def inspect_all():
        ok_c = 0
        skip_c = 0
        for cat, name, _ in specs:
            lp = os.path.join("/pool/archive", cat, name)
            if os.path.islink(lp) and os.path.exists(lp):
                ok_c += 1
            elif not os.path.islink(lp):
                skip_c += 1
        return [ok_c, skip_c, count_dangling()]

    links_ok, links_skipped, dangling = run_as_lab_reader(inspect_all)

print(f"{links_ok}|{links_skipped}|{dangling}")
"""


def build_remote_script(mode: str, want_fsc: bool = False) -> str:
    mounts_lines = "\n".join(
        f"{src}|{mp}|{fstype}|{mount_opts_for(src, use_fsc=False)}|{nconnect_for(src)}|{src.split(':', 1)[0]}"
        for src, mp, fstype in ARCHIVE_MOUNTS
    )
    managed_mps_line = " ".join(mp for _, mp, _ in ARCHIVE_MOUNTS)
    srv_ips_line = " ".join(dict.fromkeys(src.split(":", 1)[0] for src, _, _ in ARCHIVE_MOUNTS))
    cats_line = " ".join(ARCHIVE_CATEGORIES)
    links_lines = "\n".join(f"{cat}|{name}|{target}" for cat, name, target in LOGICAL_LINKS)

    root_readme_b64 = base64.b64encode(ROOT_README.encode("utf-8")).decode("ascii")
    fin_readme_b64 = base64.b64encode(FINISHED_PROJECTS_README.encode("utf-8")).decode("ascii")
    mounts_b64 = base64.b64encode(mounts_lines.encode("utf-8")).decode("ascii")
    links_b64 = base64.b64encode(links_lines.encode("utf-8")).decode("ascii")
    link_helper_b64 = base64.b64encode(LINK_HELPER_PY.encode("utf-8")).decode("ascii")
    want_fsc_flag = "1" if want_fsc else "0"

    return f"""set -euo pipefail
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
MODE="{mode}"
WANT_FSC="{want_fsc_flag}"
REQ_FSC=0
if [ "$WANT_FSC" = "1" ] && systemctl is-active --quiet cachefilesd 2>/dev/null; then
  REQ_FSC=1
fi
BEGIN_MARK="{MANAGED_BLOCK_BEGIN}"
END_MARK="{MANAGED_BLOCK_END}"
CATS="{cats_line}"
MANAGED_MPS="{managed_mps_line}"
SRV_IPS="{srv_ips_line}"

if [ "$MODE" = "apply" ] && [ "$(id -u)" != "0" ]; then
  echo "ARCHIVE_VIEW|ok=0|err=remote_not_root"
  exit 10
fi

MOUNTS_SPEC=$(printf '%s' "{mounts_b64}" | base64 -d)
LINKS_SPEC=$(printf '%s' "{links_b64}" | base64 -d)

is_mounted_ro() {{
  local mp="$1"
  local real_mp
  real_mp=$(readlink -f "$mp" 2>/dev/null || echo "$mp")
  awk -v mp="$mp" -v rmp="$real_mp" '($5==mp || $5==rmp) {{
    split($6, a, ",");
    for (i in a) if (a[i]=="ro") {{ found=1; break }}
  }} END {{ exit(found ? 0 : 1) }}' /proc/self/mountinfo
}}

is_mounted_any() {{
  local mp="$1"
  local real_mp
  real_mp=$(readlink -f "$mp" 2>/dev/null || echo "$mp")
  awk -v mp="$mp" -v rmp="$real_mp" '($5==mp || $5==rmp) {{ found=1 }} END {{ exit(found ? 0 : 1) }}' /proc/self/mountinfo
}}

has_mount_opts() {{
  local mp="$1" req_nc="$2" req_fsc="${{3:-0}}"
  local real_mp
  real_mp=$(readlink -f "$mp" 2>/dev/null || echo "$mp")
  awk -v mp="$mp" -v rmp="$real_mp" -v nc="nconnect=${{req_nc}}" -v rfsc="$req_fsc" '
    ($5==mp || $5==rmp) {{
      sup="";
      for (i=7; i<=NF; i++) if ($i=="-") {{ sup=$(i+3); break }}
      split($6, v, ","); has_ro=0;
      for (k in v) if (v[k]=="ro") has_ro=1;
      split(sup, s, ","); has_nc=0; has_ac=0; has_fsc=0;
      for (k in s) {{
        if (s[k]==nc) has_nc=1;
        if (s[k]=="acregmin=600" || s[k]=="actimeo=600") has_ac=1;
        if (s[k]=="fsc") has_fsc=1;
      }}
      if (has_ro && has_nc && has_ac && ((rfsc=="1" && has_fsc==1) || (rfsc=="0" && has_fsc==0))) found=1;
    }}
    END {{ exit(found ? 0 : 1) }}
  ' /proc/self/mountinfo
}}

has_fsc_opt() {{
  local mp="$1"
  local real_mp
  real_mp=$(readlink -f "$mp" 2>/dev/null || echo "$mp")
  awk -v mp="$mp" -v rmp="$real_mp" '
    ($5==mp || $5==rmp) {{
      sup="";
      for (i=7; i<=NF; i++) if ($i=="-") {{ sup=$(i+3); break }}
      split(sup, s, ",");
      for (k in s) if (s[k]=="fsc") {{ found=1; break }}
    }}
    END {{ exit(found ? 0 : 1) }}
  ' /proc/self/mountinfo
}}

has_unmanaged_srv_mount() {{
  local srv="$1"
  awk -v srv="$srv" -v managed=" $MANAGED_MPS " '
    {{
      src="";
      for (i=7; i<=NF; i++) if ($i=="-") {{ src=$(i+2); break }}
      if (index(src, srv ":")==1) {{
        mp=$5;
        is_managed=(index(managed, " " mp " ")>0);
        if (!is_managed) {{
          split(managed, mlist, " ");
          for (j in mlist) {{
            if (mlist[j]!="" && index(mp, mlist[j] "/")==1) {{ is_managed=1; break }}
          }}
        }}
        if (!is_managed) {{ found=1; exit }}
      }}
    }}
    END {{ exit(found ? 0 : 1) }}
  ' /proc/self/mountinfo
}}

has_other_ns_srv_mount() {{
  local srv="$1" self_ns
  self_ns=$(readlink /proc/self/ns/mnt 2>/dev/null || true)
  [ -n "$self_ns" ] || return 1
  python3 - "$srv" "$self_ns" <<'PY_NS'
import glob, os, sys
srv, self_ns = sys.argv[1], sys.argv[2]
prefix = srv + ":"
self_shared = {{}}
try:
    with open("/proc/self/mountinfo") as sf:
        for line in sf:
            parts = line.split()
            if "-" in parts:
                idx = parts.index("-")
                if idx + 2 < len(parts) and parts[idx + 2].startswith(prefix):
                    sh = [t.split(":", 1)[1] for t in parts[6:idx] if t.startswith("shared:")]
                    if sh:
                        self_shared.setdefault(parts[4], set()).update(sh)
except OSError:
    pass
seen_ns = {{self_ns}}
for p in glob.glob("/proc/[0-9]*/ns/mnt"):
    try:
        ns = os.readlink(p)
    except OSError:
        continue
    if ns in seen_ns:
        continue
    seen_ns.add(ns)
    mi = p[:-6] + "mountinfo"
    try:
        with open(mi) as f:
            for line in f:
                parts = line.split()
                if "-" in parts:
                    idx = parts.index("-")
                    if idx + 2 < len(parts) and parts[idx + 2].startswith(prefix):
                        mp = parts[4]
                        masters = {{t.split(":", 1)[1] for t in parts[6:idx] if t.startswith("master:")}}
                        if not (masters & self_shared.get(mp, set())):
                            sys.exit(0)
    except OSError:
        pass
sys.exit(1)
PY_NS
}}

MOUNTED_OK=0
MOUNTED_RO=0
MOUNTED_ADD=0
MOUNTED_FAIL=0
OPTS_OK=0
OPTS_FAIL=0
FSC_OK=0
FSTAB_CHANGED=0
LINKS_OK=0
LINKS_SKIPPED=0
LINKS_DANGLING=0
FAIL_LIST=""
DEFERRED_SRVS=""

if [ "$MODE" = "apply" ]; then
  # 1. Update /etc/fstab managed block atomically without duplicating unmanaged mountpoints
  TMP_FSTAB=$(mktemp /etc/.fstab.archive-view.XXXXXX)
  awk -v b="$BEGIN_MARK" -v e="$END_MARK" '
    $0==b {{ skip=1; next }}
    $0==e {{ skip=0; next }}
    !skip {{ print }}
  ' /etc/fstab > "$TMP_FSTAB"

  UNMANAGED_MPS=$(awk '!/^[[:space:]]*#/ && NF>=2 {{ print $2 }}' "$TMP_FSTAB")
  BLOCK_LINES=""
  while IFS='|' read -r src mp fstype opts req_nc srv_ip; do
    [ -z "$src" ] && continue
    if printf '%s\\n' "$UNMANAGED_MPS" | grep -Fxq "$mp"; then
      continue
    fi
    if [ "$REQ_FSC" -eq 1 ]; then
      eff_opts="${{opts}},fsc"
    else
      eff_opts="$opts"
    fi
    BLOCK_LINES="${{BLOCK_LINES}}${{src}} ${{mp}} ${{fstype}} ${{eff_opts}} 0 0\\n"
  done <<EOF_M
$MOUNTS_SPEC
EOF_M

  if [ -n "$BLOCK_LINES" ]; then
    {{
      cat "$TMP_FSTAB"
      printf '%s\\n' "$BEGIN_MARK"
      printf '%b' "$BLOCK_LINES"
      printf '%s\\n' "$END_MARK"
    }} > "${{TMP_FSTAB}}.new"
    mv "${{TMP_FSTAB}}.new" "$TMP_FSTAB"
  fi

  if ! cmp -s /etc/fstab "$TMP_FSTAB"; then
    chmod 0644 "$TMP_FSTAB"
    cp -a /etc/fstab /etc/fstab.bak.archive-view 2>/dev/null || true
    mv -f "$TMP_FSTAB" /etc/fstab
    FSTAB_CHANGED=1
  else
    rm -f "$TMP_FSTAB"
  fi

  # 1b. Server-grouped safe remount so shared kernel nfs_client adopts nconnect=8/4 and fsc
  for srv in $SRV_IPS; do
    need_remount=0
    mounted_mps=""
    while IFS='|' read -r src mp fstype opts req_nc srv_ip; do
      [ "$srv_ip" = "$srv" ] || continue
      if is_mounted_any "$mp"; then
        mounted_mps="${{mounted_mps:+$mounted_mps }}$mp"
        if ! has_mount_opts "$mp" "$req_nc" "$REQ_FSC"; then
          need_remount=1
        fi
      fi
    done <<EOF_SRV
$MOUNTS_SPEC
EOF_SRV

    if [ "$need_remount" -eq 1 ] && [ -n "$mounted_mps" ]; then
      if has_unmanaged_srv_mount "$srv"; then
        DEFERRED_SRVS="${{DEFERRED_SRVS:+$DEFERRED_SRVS,}}unmanaged:$srv"
        continue
      fi
      if has_other_ns_srv_mount "$srv"; then
        DEFERRED_SRVS="${{DEFERRED_SRVS:+$DEFERRED_SRVS,}}ns_pinned:$srv"
        continue
      fi
      srv_busy=0
      for cmp in $mounted_mps; do
        if ! command -v fuser >/dev/null 2>&1; then
          srv_busy=1
          break
        fi
        rc=0
        timeout 5 fuser -m "$cmp" >/dev/null 2>&1 || rc=$?
        if [ "$rc" -ne 1 ]; then
          srv_busy=1
          break
        fi
      done
      if [ "$srv_busy" -eq 1 ]; then
        DEFERRED_SRVS="${{DEFERRED_SRVS:+$DEFERRED_SRVS,}}busy:$srv"
        continue
      fi
      umount_ok=1
      for cmp in $mounted_mps; do
        if ! timeout 10 umount -R "$cmp" 2>/dev/null; then
          umount_ok=0
          break
        fi
      done
      if [ "$umount_ok" -eq 0 ]; then
        DEFERRED_SRVS="${{DEFERRED_SRVS:+$DEFERRED_SRVS,}}umount_busy:$srv"
      fi
    fi
  done
else
  # Inspect deferral status in verify/dry-run only when a server actually has un-applied mount opts
  for srv in $SRV_IPS; do
    need_remount=0
    while IFS='|' read -r src mp fstype opts req_nc srv_ip; do
      [ "$srv_ip" = "$srv" ] || continue
      if is_mounted_any "$mp" && ! has_mount_opts "$mp" "$req_nc" "$REQ_FSC"; then
        need_remount=1
        break
      fi
    done <<EOF_VER1
$MOUNTS_SPEC
EOF_VER1
    [ "$need_remount" -eq 1 ] || continue
    if has_unmanaged_srv_mount "$srv"; then
      DEFERRED_SRVS="${{DEFERRED_SRVS:+$DEFERRED_SRVS,}}unmanaged:$srv"
    elif has_other_ns_srv_mount "$srv"; then
      DEFERRED_SRVS="${{DEFERRED_SRVS:+$DEFERRED_SRVS,}}ns_pinned:$srv"
    else
      while IFS='|' read -r src mp fstype opts req_nc srv_ip; do
        [ "$srv_ip" = "$srv" ] || continue
        if is_mounted_any "$mp" && ! has_mount_opts "$mp" "$req_nc" "$REQ_FSC"; then
          if command -v fuser >/dev/null 2>&1; then
            rc=0
            timeout 5 fuser -m "$mp" >/dev/null 2>&1 || rc=$?
            if [ "$rc" -ne 1 ]; then
              DEFERRED_SRVS="${{DEFERRED_SRVS:+$DEFERRED_SRVS,}}busy:$srv"
              break
            fi
          fi
        fi
      done <<EOF_VER
$MOUNTS_SPEC
EOF_VER
    fi
  done
fi

# 2. Ensure / inspect 16 physical RO mounts and tiered NFS options
while IFS='|' read -r src mp fstype opts req_nc srv_ip; do
  [ -z "$src" ] && continue
  if [ "$REQ_FSC" -eq 1 ]; then
    eff_opts="${{opts}},fsc"
  else
    eff_opts="$opts"
  fi
  if [ "$MODE" = "apply" ]; then
    mkdir -p "$mp"
    if ! is_mounted_any "$mp"; then
      if timeout 12 mount -t "$fstype" -o "$eff_opts" "$src" "$mp" 2>/dev/null; then
        MOUNTED_ADD=$((MOUNTED_ADD + 1))
      elif [ "$REQ_FSC" -eq 1 ] && timeout 12 mount -t "$fstype" -o "$opts" "$src" "$mp" 2>/dev/null; then
        MOUNTED_ADD=$((MOUNTED_ADD + 1))
      elif timeout 12 mount -t "$fstype" -o "nosharecache,${{eff_opts}}" "$src" "$mp" 2>/dev/null; then
        MOUNTED_ADD=$((MOUNTED_ADD + 1))
      elif timeout 12 mount -t nfs -o "$eff_opts" "$src" "$mp" 2>/dev/null; then
        MOUNTED_ADD=$((MOUNTED_ADD + 1))
      else
        MOUNTED_FAIL=$((MOUNTED_FAIL + 1))
        FAIL_LIST="${{FAIL_LIST:+$FAIL_LIST,}}mount:$mp"
        continue
      fi
    fi
  fi

  if is_mounted_any "$mp"; then
    MOUNTED_OK=$((MOUNTED_OK + 1))
    if is_mounted_ro "$mp"; then
      MOUNTED_RO=$((MOUNTED_RO + 1))
    else
      FAIL_LIST="${{FAIL_LIST:+$FAIL_LIST,}}not_ro:$mp"
    fi
    if has_fsc_opt "$mp"; then
      FSC_OK=$((FSC_OK + 1))
    fi
    if has_mount_opts "$mp" "$req_nc" "$REQ_FSC"; then
      OPTS_OK=$((OPTS_OK + 1))
    elif printf ',%s,' "$DEFERRED_SRVS" | grep -qF ":${{srv_ip}},"; then
      :
    else
      OPTS_FAIL=$((OPTS_FAIL + 1))
      FAIL_LIST="${{FAIL_LIST:+$FAIL_LIST,}}opts:$mp(want_nc=$req_nc,fsc=$REQ_FSC)"
    fi
  else
    MOUNTED_FAIL=$((MOUNTED_FAIL + 1))
    FAIL_LIST="${{FAIL_LIST:+$FAIL_LIST,}}unmounted:$mp"
  fi
done <<EOF_M2
$MOUNTS_SPEC
EOF_M2

# 3. Build or inspect /pool/archive logical view
if [ "$MODE" = "apply" ]; then
  mkdir -p /pool/archive
  chmod 0755 /pool/archive
  printf '%s' "{root_readme_b64}" | base64 -d > /pool/archive/README.txt
  chmod 0644 /pool/archive/README.txt
  for c in $CATS; do
    mkdir -p "/pool/archive/$c"
    chmod 0755 "/pool/archive/$c"
  done
  [ -d /pool/archive/rawdata ] && chmod 0755 /pool/archive/rawdata
  printf '%s' "{fin_readme_b64}" | base64 -d > /pool/archive/finished-projects/README.txt
  chmod 0644 /pool/archive/finished-projects/README.txt

  # Remove stale/unmanaged symlinks inside managed categories before relinking
  for c in $CATS; do
    find "/pool/archive/$c" -maxdepth 1 -type l -delete 2>/dev/null || true
  done
fi

LINK_STATS=$(printf '%s' "{link_helper_b64}" | base64 -d | python3 - "$MODE" "{links_b64}")
IFS='|' read -r LINKS_OK LINKS_SKIPPED LINKS_DANGLING <<< "$LINK_STATS"

EXPECTED_MOUNTS={len(ARCHIVE_MOUNTS)}
OK=1
if [ "$MODE" != "dry-run" ]; then
  if [ "$MOUNTED_OK" -ne "$EXPECTED_MOUNTS" ] || [ "$MOUNTED_RO" -ne "$EXPECTED_MOUNTS" ] || [ "$MOUNTED_FAIL" -ne 0 ] || [ "$OPTS_FAIL" -ne 0 ] || [ "$LINKS_DANGLING" -ne 0 ]; then
    OK=0
  fi
fi

echo "ARCHIVE_VIEW|mode=$MODE|ok=$OK|mounts=$MOUNTED_OK/$EXPECTED_MOUNTS|ro=$MOUNTED_RO/$EXPECTED_MOUNTS|opts=$OPTS_OK/$EXPECTED_MOUNTS|fsc=$FSC_OK/$EXPECTED_MOUNTS|req_fsc=$REQ_FSC|added=$MOUNTED_ADD|fstab_changed=$FSTAB_CHANGED|links=$LINKS_OK|skipped=$LINKS_SKIPPED|dangling=$LINKS_DANGLING|deferred=$DEFERRED_SRVS|fails=$FAIL_LIST"
"""


def run_node(node: dict, mode: str, direct_ip: bool, identity_file: str) -> dict:
    script = build_remote_script(mode, want_fsc=(node["id"] in FSCACHE_NODES))
    target = f"{node['user']}@{node['ip']}" if direct_ip else node["id"]
    cmd = [
        "ssh",
        "-o",
        "BatchMode=yes",
        "-o",
        "ConnectTimeout=10",
        "-o",
        "StrictHostKeyChecking=accept-new",
    ]
    if identity_file:
        cmd += ["-i", identity_file]
    if node.get("legacy_ssh"):
        cmd += [
            "-o",
            "HostKeyAlgorithms=+ssh-rsa",
            "-o",
            "KexAlgorithms=+diffie-hellman-group14-sha1",
        ]
    remote_cmd = "bash -s" if node["user"] == "root" else "sudo -n bash -s"
    cmd += [target, remote_cmd]
    try:
        proc = subprocess.run(
            cmd,
            input=script,
            capture_output=True,
            text=True,
            timeout=90,
        )
    except subprocess.TimeoutExpired:
        return {"host": node["id"], "ok": False, "summary": "ssh_timeout"}

    line = ""
    for out_line in reversed(proc.stdout.splitlines()):
        if out_line.startswith("ARCHIVE_VIEW|"):
            line = out_line
            break
    if not line:
        err = (proc.stderr or proc.stdout).strip().splitlines()
        msg = err[-1] if err else f"rc={proc.returncode}"
        return {"host": node["id"], "ok": False, "summary": f"no_marker rc={proc.returncode} {msg}"}
    ok = ("|ok=1|" in line) and (proc.returncode == 0)
    return {"host": node["id"], "ok": ok, "summary": line}


def self_test() -> int:
    node_ids = [n["id"] for n in TARGET_NODES]
    node_ips = [n["ip"] for n in TARGET_NODES]
    assert len(node_ids) >= 3, f"expected >=3 nodes, got {len(node_ids)}"
    assert len(set(node_ids)) == len(node_ids), "duplicate node id"
    assert len(set(node_ips)) == len(node_ips), "duplicate node ip"

    assert len(ARCHIVE_MOUNTS) >= 1, f"expected >=1 RO mounts, got {len(ARCHIVE_MOUNTS)}"
    mps = [m[1] for m in ARCHIVE_MOUNTS]
    assert len(set(mps)) == len(mps), "duplicate mountpoints"
    for src, mp, _ in ARCHIVE_MOUNTS:
        assert "dg6" not in src and "dg6" not in mp, f"degraded dg6 must never be mounted: {src} {mp}"
        opts = mount_opts_for(src)
        opts_fsc = mount_opts_for(src, use_fsc=True)
        nc = nconnect_for(src)
        assert "noatime" in opts and "nocto" in opts and "actimeo=600" in opts and ",fsc" not in opts
        assert opts_fsc == f"{opts},fsc"
        if ZFS_SERVER_PREFIXES and src.startswith(ZFS_SERVER_PREFIXES):
            assert nc == 8 and "nconnect=8" in opts, f"expected ZFS nconnect=8 for {src}"
        else:
            assert nc == 4 and "nconnect=4" in opts, f"expected Dell nconnect=4 for {src}"

    cats = set(ARCHIVE_CATEGORIES)
    seen_links = set()
    for cat, name, target in LOGICAL_LINKS:
        assert cat in cats, f"unknown category {cat}"
        assert (cat, name) not in seen_links, f"duplicate link {cat}/{name}"
        assert "dg6" not in target, f"degraded dg6 must never be linked: {target}"
        assert target.startswith("/pool/archive-"), f"unexpected target root: {target}"
        seen_links.add((cat, name))

    compile(LINK_HELPER_PY, "<link_helper>", "exec")
    assert len(FSCACHE_NODES) >= 2
    for m in ("dry-run", "apply", "verify"):
        for wf in (False, True):
            script = build_remote_script(m, want_fsc=wf)
            with tempfile.NamedTemporaryFile("w", suffix=".sh", delete=False) as tf:
                tf.write(script)
                tf_path = tf.name
            try:
                r = subprocess.run(["bash", "-n", tf_path], capture_output=True, text=True)
                assert r.returncode == 0, f"bash -n failed for mode={m} want_fsc={wf}: {r.stderr}"
            finally:
                os.unlink(tf_path)

    print(
        json.dumps(
            {
                "self_test": "PASS",
                "nodes": len(TARGET_NODES),
                "fscache_nodes": len(FSCACHE_NODES),
                "physical_ro_mounts": len(ARCHIVE_MOUNTS),
                "categories": len(ARCHIVE_CATEGORIES),
                "logical_links": len(LOGICAL_LINKS),
                "dg6_excluded": True,
            },
            ensure_ascii=False,
        )
    )
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="OplCluster /pool/archive/ 统一只读冷归档视图幂等同步工具")
    mode_grp = parser.add_mutually_exclusive_group()
    mode_grp.add_argument("--self-test", action="store_true", help="运行本地逻辑与脚本语法自测")
    mode_grp.add_argument("--dry-run", action="store_true", help="只读检查当前挂载与视图状态（默认）")
    mode_grp.add_argument("--apply", action="store_true", help="幂等写入 fstab 受管块、挂载只读冷池并构建 /pool/archive/")
    mode_grp.add_argument("--verify", action="store_true", help="严格核验 16 个只读挂载在线且 /pool/archive/ 零悬空软链")
    parser.add_argument("--hosts", default="", help="逗号分隔目标节点名过滤")
    parser.add_argument("--direct-ip", action="store_true", help="直接通过 IP + 指定用户 SSH（不依赖本地 ~/.ssh/config 别名）")
    parser.add_argument("--identity-file", default="", help="可选 SSH 私钥路径")
    parser.add_argument("--max-workers", type=int, default=8, help="并发 SSH 工作数（默认 8）")
    args = parser.parse_args()

    if args.self_test:
        return self_test()

    mode = "apply" if args.apply else ("verify" if args.verify else "dry-run")
    nodes = TARGET_NODES
    if args.hosts:
        want = {h.strip() for h in args.hosts.split(",") if h.strip()}
        nodes = [n for n in TARGET_NODES if n["id"] in want]
        if not nodes:
            print(f"ERROR: no matching hosts in {args.hosts}", file=sys.stderr)
            return 2

    results = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, args.max_workers)) as ex:
        futs = [ex.submit(run_node, n, mode, args.direct_ip, args.identity_file) for n in nodes]
        for f in futs:
            results.append(f.result())

    results.sort(key=lambda r: r["host"])
    ok_cnt = sum(1 for r in results if r["ok"])
    for r in results:
        tag = "OK" if r["ok"] else "FAIL"
        print(f"[{tag}] {r['host']:14s} {r['summary']}")
    print(f"SUMMARY mode={mode} ok={ok_cnt}/{len(results)}")
    return 0 if ok_cnt == len(results) else 1


if __name__ == "__main__":
    sys.exit(main())
