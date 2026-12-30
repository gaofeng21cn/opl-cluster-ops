#!/usr/bin/env python3
"""OplCluster 课题组算力与存储状态大屏只读汇聚清洗脚本（运行于 ctrl-01/02 HA 或本地管理台）。

设计对齐 docs/compute-status-dashboard-plan.md 与 AGENTS.md 红线：
  1. 默认 --dry-run 只读输出 JSON（绝不主动发外网请求；仅显式传 --push 且配置令牌时才推送至 space:lab-compute）。
  2. 兼容 Python 3.6+ 与 CentOS 7 OpenSSH 7.4+（适配 CentOS 7 Python 3.6.8 及 macOS/Ubuntu Python 3.8–3.13），零第三方依赖。
  3. 严格五区清洗：纳入 14 台在役科研计算节点（3 台 32 卡可投递 AI 训练节点 + 1 台 8 卡常驻公共推理网关专机 + 10 台通用/大内存 CPU 节点，
     含已清退遗留栈正式并入通用池的 legacy-node-01..03）与 3 组共享/归档存储池容量，物理剔除底层存储控制面 OS 与 208.0/24 带外网。
  4. 三层归属反查与跨机账号归一：
     - Docker 容器属主反查：对容器内 root/共享号进程，通过 cgroup -> docker inspect 提取 label (owner/maintainer)、
       挂载宿主机目录 (/home/<user>、/data/<user> 等) 或容器名前缀还原真实成员；
     - 共享登录号进程反查：对 bare-metal root/gpu-node-01/install/test 进程，通过 /proc/<pid>/cwd 与命令行路径提取成员目录；
     - 跨机同人异 UID 归一：按用户名字符串 + inventory/identity-directory.json（配合 compute-asset-metadata.json）合并一人多号并标注休眠账号占盘；
     - 常驻推理专机识别：对 nodeMode="inference_service"（如 gpu-ws-01 DeepSeek-V4.1-Flash 2×TP4），单独标记公共推理服务常驻，
       不混入个人抢卡空闲池，也不在低请求时段误标为“低算力挂机占显存”。
  5. 百 TB / PB 级存储零 du 红线与全量分卷归因：
     - `pool1p` / `pool2p`：仅走 getfattr -n dfs.dir.rbytes / ceph.dir.rbytes O(1) 毫秒级直读（覆盖一级目录与二级历史成员目录）；
     - ZFS 归档池与计算节点本地 ZFS（如 gpu-tier1-01 cache/data、legacy-node-01..03 data）：走 zfs userspace -Hpo name,used O(1) 内核记账直读；
     - 计算节点非 ZFS 本地小盘（严格限制 <20 TiB 本地 ext4/xfs 且排除软链与网络挂载）：与 2 分钟实时采集彻底解耦，
       由 --refresh-local-cache 低频后台任务（ionice -c 3 nice -n 19）每 2 小时异步刷新本地缓存文件，实时热路径 0 du 调用。
"""

import os as _opl_os, sys as _opl_sys
for _opl_d in (_opl_os.path.dirname(_opl_os.path.abspath(__file__)), _opl_os.path.dirname(_opl_os.path.dirname(_opl_os.path.abspath(__file__))), _opl_os.path.join(_opl_os.path.dirname(_opl_os.path.dirname(_opl_os.path.abspath(__file__))), 'telemetry'), _opl_os.path.dirname(_opl_os.path.dirname(_opl_os.path.dirname(_opl_os.path.abspath(__file__))))):
    if _opl_os.path.isdir(_opl_d) and _opl_d not in _opl_sys.path:
        _opl_sys.path.insert(0, _opl_d)

import argparse
import concurrent.futures
import datetime as dt
import json
import os
import posixpath
import re
import socket
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.request

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
if SCRIPT_DIR not in sys.path:
    sys.path.insert(0, SCRIPT_DIR)

import opl_cloud_cost
import opl_cluster_config
import opl_compute_contract_v2 as contract_v2
import opl_prom_projection

REPO_ROOT = os.path.dirname(SCRIPT_DIR)
_CLUSTER_CFG = opl_cluster_config.load_cluster_config()
_CLUSTER_ID = str(_CLUSTER_CFG.get("clusterId") or "opl-cluster").strip()
_BRAND_CFG = _CLUSTER_CFG.get("brand") or {}
_CTRL_CFG = _CLUSTER_CFG.get("controlPlane") or {}
_EDGE_CFG = _CLUSTER_CFG.get("edge") or {}
_PATHS_CFG = _CLUSTER_CFG.get("paths") or {}
_TELEM_CFG = _CLUSTER_CFG.get("telemetry") or {}
_TELEM_PATHS = _TELEM_CFG.get("paths") or {}

DEFAULT_CONFIG_PATH = str(
    opl_cluster_config.resolve_instance_path(
        _PATHS_CFG.get("identityDirectoryFile") or os.path.join("inventory", "identity-directory.json"),
        _CLUSTER_CFG,
    )
)
DEFAULT_ACCOUNTS_PATH = str(
    opl_cluster_config.resolve_instance_path(
        _PATHS_CFG.get("managedAccountsFile") or os.path.join("inventory", "managed-accounts.json"),
        _CLUSTER_CFG,
    )
)
DEFAULT_RATES_PATH = str(
    opl_cluster_config.resolve_instance_path(
        _TELEM_PATHS.get("ratesFile") or os.path.join("inventory", "cloud-cost-rates.json"),
        _CLUSTER_CFG,
    )
)
DEFAULT_IDENTITY_MAP_PATH = str(
    opl_cluster_config.resolve_instance_path(
        _TELEM_PATHS.get("oodIdentityMapFile") or os.path.join("inventory", "ood-identity-map.json"),
        _CLUSTER_CFG,
    )
)
DEFAULT_SECRETS_ENV = str(
    _TELEM_PATHS.get("statusSecretsEnv")
    or posixpath.join(str(_CTRL_CFG.get("secretsDir") or "/srv/opl-cluster/secrets"), "opl-status.env")
)
DEFAULT_LOCAL_STORAGE_CACHE = str(
    _TELEM_PATHS.get("localStorageCache") or ("/var/cache/%s-local-user-storage.json" % _CLUSTER_ID)
)
DEFAULT_STORAGE_FACTS_PATH = str(
    _TELEM_PATHS.get("storageFacts") or ("/var/cache/%s-storage-facts.json" % _CLUSTER_ID)
)

_STORAGE_PROBE_CFG = _TELEM_CFG.get("storageProbe") if isinstance(_TELEM_CFG.get("storageProbe"), dict) else {}
_SP_XATTR_PREFIXES = tuple(
    str(x).strip()
    for x in (_STORAGE_PROBE_CFG.get("xattrPrefixes") or ("dfs", "ceph"))
    if str(x).strip()
) or ("dfs", "ceph")
_SP_EXTRA_DF_EXCLUDE = tuple(
    str(x).strip()
    for x in (_STORAGE_PROBE_CFG.get("extraDfExcludeFsTypes") or ())
    if str(x).strip()
)
_SP_EXTRA_SKIP_DIRS = tuple(
    str(x).strip()
    for x in (_STORAGE_PROBE_CFG.get("extraSkipDirs") or ())
    if str(x).strip()
)
_SP_EXTRA_MOUNT_REGEXES = tuple(
    str(x).strip()
    for x in (_STORAGE_PROBE_CFG.get("extraMountRegexes") or ())
    if str(x).strip()
)
_SP_EXTRA_PROCESS_NAMES = tuple(
    str(x).strip()
    for x in (_STORAGE_PROBE_CFG.get("extraProcessNames") or ())
    if str(x).strip()
)
_SP_PUBLIC_ITEMS_KEY = str(_STORAGE_PROBE_CFG.get("publicItemsKey") or "publicIcfsItems").strip() or "publicIcfsItems"

def _build_local_df_exclude_clause():
    base_x = ["nfs", "nfs4", "cifs", "smb3", "ceph", "dfs", "fuse", "fuse.dfs", "fuse.sshfs", "autofs"]
    base_re = ["nfs", "nfs4", "cifs", "smb", "smb3", "ceph", "dfs", "fuse", "tmpfs", "devtmpfs", "overlay", "squashfs", "iso9660", "autofs"]
    for tok in _SP_EXTRA_DF_EXCLUDE:
        if tok not in base_x:
            base_x.append(tok)
        root_t = tok.split(".", 1)[0]
        if root_t not in base_re:
            base_re.append(root_t)
    x_flags = " ".join(f"-x {t}" for t in base_x)
    re_alt = "|".join(base_re)
    return f"timeout 4 df -lPTk {x_flags} 2>/dev/null | awk 'NR>1 && $2 !~ /^({re_alt})/ {{print $1\"|\"$2\"|\"$3\"|\"$4\"|\"$5\"|\"$7}}'"

def _build_rbytes_probe_expr(var_name, suffix):
    parts = [f'getfattr --only-values -n "{p}.{suffix}" "{var_name}" 2>/dev/null' for p in _SP_XATTR_PREFIXES]
    if "ceph" not in _SP_XATTR_PREFIXES:
        parts.append(f'getfattr --only-values -n "ceph.{suffix}" "{var_name}" 2>/dev/null')
    return " || ".join(parts) + " || true"
FALLBACK_STORAGE_FACTS_PATH = str(
    _TELEM_PATHS.get("fallbackStorageFacts") or DEFAULT_STORAGE_FACTS_PATH
)
DEFAULT_METERING_DB = str(
    _TELEM_PATHS.get("meteringDb") or ("/var/lib/%s-metering/usage-ledger.db" % _CLUSTER_ID)
)

LAN_SUBNET_PREFIX = str(_TELEM_CFG.get("lanSubnetPrefix") or "").strip()
LAN_GATEWAY_IP = str(_TELEM_CFG.get("lanGatewayIp") or "").strip()
LAN_CIDR_LABEL = str(_TELEM_CFG.get("lanCidrLabel") or "").strip()
CORE_SW_25G_IP = str(_TELEM_CFG.get("coreSwitch25gIp") or LAN_GATEWAY_IP or "").strip()
PI_USERNAME = str(_TELEM_CFG.get("piUsername") or "").strip()
LLM_INTERNAL_HOSTNAME = str(_TELEM_CFG.get("llmInternalHostname") or "llm.cluster.local").strip()
DEFAULT_STATUS_INGEST_URL = str(_TELEM_CFG.get("statusIngestUrl") or "").strip()
EDGE_HOST = str(_EDGE_CFG.get("host") or "edge-01").strip()
CTRL_VIP = str(_CTRL_CFG.get("vip") or "").strip()
CTRL_NIC = str(_CTRL_CFG.get("nic") or "bond0").strip()
CTRL_HOSTS = tuple(str(h).strip() for h in (_CTRL_CFG.get("hosts") or []) if str(h).strip())
CTRL_HOST_IPS = tuple(str(ip).strip() for ip in ((_CTRL_CFG.get("hostIps") or {}).values()) if str(ip).strip())
HA_SYNC_KEY_PATH = str(_CTRL_CFG.get("haSyncKeyPath") or "").strip()
COLLECTOR_KEY_PATH = str(_CTRL_CFG.get("collectorKeyPath") or "").strip()
PREEMPTIBLE_QOS = tuple(str(q).strip().lower() for q in (_TELEM_CFG.get("preemptibleQos") or []) if str(q).strip())
_CONFIGURED_WARM_POOLS = tuple(
    str(pid).strip()
    for pid, spec in ((_CLUSTER_CFG.get("storagePools") or {}).items())
    if str(pid).strip() and not (isinstance(spec, dict) and spec.get("readOnly"))
)

LEGACY_SSH_HOSTS = set(str(h).strip() for h in (_TELEM_CFG.get("legacySshHosts") or []) if str(h).strip())

# 单次 SSH 只读实时采集脚本（在目标计算节点 bash -s 执行，零写盘、零递归 du）
REMOTE_COMPUTE_PROBE_SH = r"""
set +e
export LC_ALL=C
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/opt/alibaba/ppu/bin:/usr/local/ppu/bin

CPU_STAT_1=$(awk '/^cpu / {print $2","$3","$4","$5","$6","$7","$8","$9}' /proc/stat 2>/dev/null || true)
sleep 0.2
CPU_STAT_2=$(awk '/^cpu / {print $2","$3","$4","$5","$6","$7","$8","$9}' /proc/stat 2>/dev/null || true)

echo "===SECTION:META==="
echo "HOSTNAME=$(hostname -s 2>/dev/null || hostname)"
echo "CORES=$(nproc 2>/dev/null || grep -c '^processor' /proc/cpuinfo 2>/dev/null || echo 1)"
echo "LOADAVG=$(cat /proc/loadavg 2>/dev/null | awk '{print $1","$2","$3}')"
echo "CPU_STAT_1=${CPU_STAT_1}"
echo "CPU_STAT_2=${CPU_STAT_2}"
echo "UPTIME=$(cat /proc/uptime 2>/dev/null | awk '{printf "%.0f", $1}')"
awk '/^MemTotal:/ {mt=$2} /^MemAvailable:/ {ma=$2} /^MemFree:/ {mf=$2} /^Buffers:/ {bf=$2} /^Cached:/ {ca=$2} /^SwapTotal:/ {st=$2} /^SwapFree:/ {sf=$2} END {if (!ma) ma=mf+bf+ca; printf "MEM_KIB=%d,%d\nSWAP_KIB=%d,%d\n", mt, ma, st+0, sf+0}' /proc/meminfo 2>/dev/null
MAX_T=""
for tf in /sys/class/thermal/thermal_zone*/temp; do
  if [ -r "$tf" ]; then
    tv=$(cat "$tf" 2>/dev/null)
    case "$tv" in ''|*[!0-9]*) ;; *)
      if [ "$tv" -ge 15000 ] && [ "$tv" -le 115000 ]; then
        if [ -z "$MAX_T" ] || [ "$tv" -gt "$MAX_T" ]; then MAX_T="$tv"; fi
      fi
    ;; esac
  fi
done
echo "TEMP_MC=${MAX_T}"
if [ -f /etc/systemd/system/opl-net-hub.service ] || [ -f /lib/systemd/system/opl-net-hub.service ]; then
  echo "EDGE_NET_HUB=$(systemctl is-active opl-net-hub 2>/dev/null || true)"
fi

echo "===SECTION:LOCAL_DF==="
""" + _build_local_df_exclude_clause() + r"""

echo "===SECTION:ZFS==="
if command -v zfs >/dev/null 2>&1; then
  timeout 3 zfs list -Hp -o name,used,avail,mountpoint 2>/dev/null || true
fi

echo "===SECTION:PASSWD==="
awk -F: '($3 >= 1000 && $3 < 65000) {print $1"|"$3"|"$6}' /etc/passwd 2>/dev/null

echo "===SECTION:DOCKER==="
if command -v docker >/dev/null 2>&1; then
  timeout 4 docker ps -q 2>/dev/null | xargs -r timeout 4 docker inspect --format '{{.Id}}|{{.Name}}|{{index .Config.Labels "owner"}}|{{index .Config.Labels "maintainer"}}|{{index .Config.Labels "com.docker.compose.project"}}|{{.Config.WorkingDir}}|{{range .Mounts}}{{.Source}};{{end}}|{{.Config.Image}}|{{if .Config.Entrypoint}}{{range .Config.Entrypoint}}{{.}} {{end}}{{end}}|{{if .Config.Cmd}}{{range .Config.Cmd}}{{.}} {{end}}{{end}}|{{index .Config.Labels "opl.service.role"}}|{{index .Config.Labels "opl.service.engine"}}|{{index .Config.Labels "opl.service.model"}}|{{index .Config.Labels "opl.service.public_port"}}|{{range $p, $bs := .NetworkSettings.Ports}}{{if $bs}}{{range $bs}}{{.HostIp}}:{{.HostPort}}->{{$p}};{{end}}{{end}}{{end}}' 2>/dev/null || true
fi

echo "===SECTION:GPU==="
if command -v nvidia-smi >/dev/null 2>&1; then
  echo "VENDOR=nvidia"
  timeout 5 nvidia-smi --query-gpu=index,uuid,name,utilization.gpu,memory.used,memory.total,temperature.gpu,power.draw,power.limit --format=csv,noheader,nounits 2>/dev/null || true
  echo "---GPU_PROCS---"
  timeout 5 nvidia-smi --query-compute-apps=gpu_uuid,pid,used_gpu_memory --format=csv,noheader,nounits 2>/dev/null || true
elif command -v ppu-smi >/dev/null 2>&1; then
  echo "VENDOR=ppu"
  echo "---PPU_TABLE---"
  timeout 5 ppu-smi 2>/dev/null || true
fi

echo "===SECTION:PS==="
ps -axo user:32,pid,pcpu,rss,comm,args --no-headers 2>/dev/null || ps -axo user,pid,pcpu,rss,comm,args 2>/dev/null | tail -n +2

echo "===SECTION:PID_HINTS==="
if command -v python3 >/dev/null 2>&1; then
  python3 -c '
import os, pwd, re
seen_uids = {}
for d in os.listdir("/proc"):
    if not d.isdigit():
        continue
    try:
        with open("/proc/%s/statm" % d, "r") as sf:
            sm = sf.read().split()
            if len(sm) < 2 or sm[1] == "0":
                continue
    except Exception:
        continue
    cg = ""
    cg_slurm = ""
    cwd = ""
    try:
        with open("/proc/%s/cgroup" % d, "r", errors="replace") as f:
            for ln in f:
                if "docker" in ln or "containerd" in ln:
                    cg = ln.strip()
                    break
                if not cg_slurm and ("slurmstepd" in ln or "/job_" in ln or "/uid_" in ln):
                    cg_slurm = ln.strip()
    except Exception:
        pass
    if not cg:
        cg = cg_slurm
    if cg_slurm:
        m_u = re.search(r"/uid_(\d+)(?:/|$)", cg_slurm)
        if m_u:
            ustr = m_u.group(1)
            if ustr not in seen_uids:
                try:
                    seen_uids[ustr] = pwd.getpwuid(int(ustr)).pw_name
                except Exception:
                    seen_uids[ustr] = ""
    try:
        cwd = os.readlink("/proc/%s/cwd" % d)
    except Exception:
        pass
    if cg or cwd:
        print("%s|%s|%s" % (d, cwd, cg))
if seen_uids:
    print("===SECTION:UID_HINTS===")
    for uk, uv in seen_uids.items():
        if uv:
            print("%s|%s" % (uk, uv))
' 2>/dev/null || true
fi
"""

# 低频异步（每 2 小时独立 timer 执行，绝不进入 2 分钟实时采集热路径）的本地 <20 TiB 小盘用户目录统计脚本
# 严格门禁：仅限非软链、stat -f 文件系统为 ext2/ext3/ext4 或 xfs、且分卷总容量 <20 TiB 的本地目录；绝不触碰任何 NFS/dfs/ZFS 或 >=20 TiB 存储池
REMOTE_LOCAL_USER_STORAGE_SH = r"""
set +e
export LC_ALL=C
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
echo "===SECTION:PASSWD==="
awk -F: '($3 >= 1000 && $3 < 65000) {print $1"|"$3"|"$6}' /etc/passwd 2>/dev/null
echo "===SECTION:LOCAL_DIRS==="
if command -v python3 >/dev/null 2>&1; then
  python3 -c '
import os, subprocess

SKIP_NAMES = {
    "lost+found", "docker", "models", "model", "cache", "oci-cache",
    "home", "install", "lab-users", "sgeadmin", "clamav", "test", "work",
    "user_reports", "hash_verify", "duplicate_check", "opl-cloud", "jobs",
    "_legacy_archive",
""" + (", ".join(repr(x) for x in _SP_EXTRA_SKIP_DIRS) + "," if _SP_EXTRA_SKIP_DIRS else "") + r"""
}
BASES = [
    ("/home", "/home"),
    ("/data", "/data"),
    ("/data2", "/data2"),
    ("/scratch", "/scratch"),
    ("/scratch/jobs", "/scratch"),
    ("/scratch-bulk", "/scratch-bulk"),



]

def local_fstype(p):
    r = subprocess.run(["stat", "-f", "-c", "%T", p], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, universal_newlines=True)
    return (r.stdout or "").strip().lower()

for base, vol_tag in BASES:
    if not os.path.isdir(base) or os.path.islink(base):
        continue
    if local_fstype(base) not in ("ext2/ext3", "ext4", "xfs"):
        continue
    try:
        st = os.statvfs(base)
        tib = float(st.f_blocks * st.f_frsize) / float(1024 ** 4)
    except Exception:
        continue
    if tib <= 0.0 or tib >= 20.0:
        continue
    try:
        names = sorted(os.listdir(base))
    except Exception:
        continue
    for name in names:
        if not name or name.startswith(".") or name in SKIP_NAMES or name.startswith("slurm-"):
            continue
        full = os.path.join(base, name)
        if os.path.islink(full) or not os.path.isdir(full):
            continue
        if local_fstype(full) not in ("ext2/ext3", "ext4", "xfs"):
            continue
        cmd = ["ionice", "-c", "3", "nice", "-n", "19", "timeout", "120", "du", "-skx", full]
        r = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, universal_newlines=True)
        out = (r.stdout or "").strip()
        if r.returncode == 0 and out:
            kb_s = out.split()[0]
            if kb_s.isdigit() and int(kb_s) >= 51200:
                print("%s|%s|%s|%s" % (vol_tag, base, name, kb_s))
' 2>/dev/null || true
fi
"""

REMOTE_dfs_PROBE_SH_TMPL = r"""
set +e
export LC_ALL=C
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/opt/alibaba/ppu/bin:/usr/local/ppu/bin
MP="%s"
echo "===SECTION:DF==="
timeout 4 df -Pk "$MP" 2>/dev/null | tail -n 1
echo "===SECTION:RBYTES==="
if [ -d "$MP" ] && command -v getfattr >/dev/null 2>&1; then
  for d in "$MP"/*; do
    [ -L "$d" ] && continue
    [ -d "$d" ] || continue
    bn=$(basename "$d")
    rb=$(""" + _build_rbytes_probe_expr("$d", "dir.rbytes") + r""")
    if [ -n "$rb" ]; then
      echo "TOP|${bn}|${rb}"
    fi
  done
  for subroot in "projects" "ext_projects" "legacy_import"; do
    if [ -d "$MP/$subroot" ]; then
      for sd in "$MP/$subroot"/*; do
        [ -L "$sd" ] && continue
        [ -d "$sd" ] || continue
        sbn=$(basename "$sd")
        srb=$(""" + _build_rbytes_probe_expr("$sd", "dir.rbytes") + r""")
        if [ -n "$srb" ]; then
          echo "SUB|${subroot}|${sbn}|${srb}"
        fi
        if [ "$subroot" = "projects" ] || [ "$subroot" = "ext_projects" ]; then
          sq=$(""" + _build_rbytes_probe_expr("$sd", "quota.max_bytes") + r""")
          if [ -n "$sq" ] && [ "$sq" != "0" ]; then
            echo "QUOTA|${subroot}|${sbn}|${sq}"
          fi
        fi
      done
    fi
  done
fi
"""

REMOTE_SIMPLE_DF_SH_TMPL = r"""
set +e
export LC_ALL=C
timeout 4 df -Pk "%s" 2>/dev/null | tail -n 1
"""

REMOTE_ZFS_POOL_SH = r"""
set +e
export LC_ALL=C
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/opt/alibaba/ppu/bin:/usr/local/ppu/bin
if command -v zpool >/dev/null 2>&1; then
  echo "===SECTION:ZPOOL==="
  timeout 4 zpool list -Hp -o name,size,alloc,free,health 2>/dev/null || true
fi
if command -v zfs >/dev/null 2>&1; then
  echo "===SECTION:ZFS_TOP==="
  ZTOP=$(timeout 4 zfs list -Hp -d 1 -o name,used,avail,mountpoint 2>/dev/null || true)
  if [ -n "$ZTOP" ]; then
    printf '%s\n' "$ZTOP"
    echo "===SECTION:ZFS_USERSPACE==="
    printf '%s\n' "$ZTOP" | while IFS=$'\t' read -r zds _zu _za zmp; do
      [ -n "$zds" ] || continue
      timeout 3 zfs userspace -Hpo name,used "$zds" 2>/dev/null | awk -F'\t' -v ds="$zds" -v mp="$zmp" 'NF>=2 && $2+0 >= 52428800 {print ds"|"mp"|"$1"|"$2}'
    done
  fi
fi
"""


def run_text_cmd(cmd, timeout=15.0, stdin_text=None):
    proc = subprocess.run(
        cmd,
        input=stdin_text,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        universal_newlines=True,
        timeout=timeout,
        check=False,
    )
    return proc.returncode, proc.stdout or "", proc.stderr or ""


def load_env_file(path_str):
    if not path_str or not os.path.isfile(path_str):
        return
    with open(path_str, "r", encoding="utf-8", errors="replace") as f:
        for raw in f:
            line = raw.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            if line.startswith("export "):
                line = line[7:].strip()
            k, v = line.split("=", 1)
            k = k.strip()
            v = v.strip()
            if len(v) >= 2 and v[0] == v[-1] and v[0] in ("'", '"'):
                v = v[1:-1]
            if k and k not in os.environ:
                os.environ[k] = v


def detect_is_in_cluster_lan():
    """Detect if script is running directly inside the configured cluster LAN."""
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


def _expand_slurm_nodelist(expr):
    """Expands compact Slurm nodelist expressions like 'cpu-bigmem-[01-03],cpu-node-02'."""
    if not expr or expr in ("(null)", "n/a"):
        return []
    tokens = []
    buf = []
    depth = 0
    for ch in str(expr).strip():
        if ch == "[":
            depth += 1
            buf.append(ch)
        elif ch == "]":
            depth = max(0, depth - 1)
            buf.append(ch)
        elif ch == "," and depth == 0:
            tok = "".join(buf).strip()
            if tok:
                tokens.append(tok)
            buf = []
        else:
            buf.append(ch)
    last = "".join(buf).strip()
    if last:
        tokens.append(last)

    out = []
    for tok in tokens:
        m = re.match(r"^([^\[]+)\[([^\]]+)\](.*)$", tok)
        if not m:
            out.append(tok)
            continue
        prefix, body, suffix = m.group(1), m.group(2), m.group(3)
        for rng in body.split(","):
            rng = rng.strip()
            if "-" in rng:
                lo_s, hi_s = rng.split("-", 1)
                if lo_s.isdigit() and hi_s.isdigit():
                    width = len(lo_s)
                    for val in range(int(lo_s), int(hi_s) + 1):
                        out.append("%s%s%s" % (prefix, str(val).zfill(width), suffix))
                    continue
            out.append("%s%s%s" % (prefix, rng, suffix))
    return out


def parse_slurm_status(sinfo_text, squeue_text, scontrol_jobs_text=""):
    """Parses `sinfo -N -h -o '%N|%P|%T|%C|%G|%m'` (compatible with 4-col) and `squeue`."""
    nodes = {}
    partitions = {}
    default_partitions = []
    ext_share_cores = 0
    for ln in (sinfo_text or "").splitlines():
        parts = [p.strip() for p in ln.strip().split("|")]
        if len(parts) < 4 or not parts[0]:
            continue
        nid, part_raw, st_raw, cpu_quad = parts[:4]
        gres_raw = parts[4] if len(parts) > 4 else ""
        mem_raw = parts[5] if len(parts) > 5 else ""
        is_def = part_raw.endswith("*")
        part = part_raw.rstrip("*")
        if is_def and part and part not in default_partitions:
            default_partitions.append(part)
        cparts = cpu_quad.split("/")
        alloc_c, idle_c, other_c, tot_c = 0, 0, 0, 0
        if len(cparts) == 4 and all(x.isdigit() for x in cparts):
            alloc_c, idle_c, other_c, tot_c = [int(x) for x in cparts]
        tot_g = contract_v2.parse_gres_gpu_count(gres_raw)
        tot_mem_gib = round(float(int(mem_raw)) / 1024.0, 1) if mem_raw.isdigit() else 0.0
        rec = nodes.setdefault(
            nid,
            {
                "partitions": [],
                "state": st_raw.lower(),
                "allocCores": alloc_c,
                "idleCores": idle_c,
                "otherCores": other_c,
                "totalCores": tot_c,
                "totalGpus": tot_g,
                "allocGpus": 0,
                "totalMemGib": tot_mem_gib,
                "allocMemGib": 0.0,
                "runningJobs": 0,
            },
        )
        if part and part not in rec["partitions"]:
            rec["partitions"].append(part)
        if tot_c >= rec["totalCores"]:
            rec["allocCores"] = alloc_c
            rec["idleCores"] = idle_c
            rec["otherCores"] = other_c
            rec["totalCores"] = tot_c
        if tot_g > rec["totalGpus"]:
            rec["totalGpus"] = tot_g
        if tot_mem_gib > rec["totalMemGib"]:
            rec["totalMemGib"] = tot_mem_gib
        if part:
            prec = partitions.setdefault(
                part,
                {
                    "id": part,
                    "isDefault": is_def,
                    "nodeIds": [],
                    "runningJobs": 0,
                    "pendingJobs": 0,
                },
            )
            if is_def:
                prec["isDefault"] = True
            if nid not in prec["nodeIds"]:
                prec["nodeIds"].append(nid)
        if part == "ext-share":
            ext_share_cores += tot_c

    running_jobs = 0
    pending_jobs = 0
    preemptible_jobs = 0
    user_throttled_jobs = 0
    job_owners = {}
    for ln in (squeue_text or "").splitlines():
        parts = [p.strip() for p in ln.strip().split("|")]
        if len(parts) < 7 or not parts[0]:
            continue
        jid, part_s, _jname, user, state, _cpus_s, qos = parts[:7]
        nodelist_s = parts[7] if len(parts) > 7 else ""
        tres_s = parts[9] if len(parts) > 9 else ""
        reason_s = parts[10] if len(parts) > 10 else ""
        part = part_s.rstrip("*").split(",")[0].strip()
        st_up = state.upper()
        qos_l = qos.lower()
        is_preempt = (
            (part == "ext-share")
            or ("ext" in qos_l)
            or ("preempt" in qos_l)
            or any(pq in qos_l for pq in PREEMPTIBLE_QOS)
        )
        if st_up in ("RUNNING", "R", "COMPLETING", "CG"):
            running_jobs += 1
            if is_preempt:
                preemptible_jobs += 1
            if part in partitions:
                partitions[part]["runningJobs"] += 1
            job_nodes = [n for n in _expand_slurm_nodelist(nodelist_s) if n in nodes]
            job_gpus = contract_v2.parse_gres_gpu_count(tres_s)
            for idx_n, jn in enumerate(job_nodes):
                nodes[jn]["runningJobs"] += 1
                if job_gpus > 0:
                    # per-node GRES in Slurm tres_per_node applies per allocated node
                    per_n_g = job_gpus if "tres_per_node" not in tres_s else job_gpus
                    nodes[jn]["allocGpus"] = min(nodes[jn]["totalGpus"], nodes[jn]["allocGpus"] + per_n_g)
            if user:
                if jid.isdigit():
                    job_owners[jid] = user
                elif "_" in jid:
                    base_jid = jid.split("_", 1)[0]
                    if base_jid.isdigit():
                        job_owners.setdefault(base_jid, user)
        elif st_up in ("PENDING", "PD"):
            norm_reason = re.sub(r"[^a-z0-9]+", "", reason_s.lower())
            if norm_reason in contract_v2.NON_RESOURCE_PENDING_REASONS:
                continue
            if norm_reason.startswith(contract_v2.USER_THROTTLED_REASON_PREFIXES):
                user_throttled_jobs += 1
            pending_jobs += 1
            if part in partitions:
                partitions[part]["pendingJobs"] += 1

    pure_cpu_nodes = [v for v in nodes.values() if v.get("totalGpus", 0) == 0]
    kpi_nodes = pure_cpu_nodes if pure_cpu_nodes else list(nodes.values())
    total_cores = sum(v["totalCores"] for v in kpi_nodes)
    alloc_cores = sum(v["allocCores"] for v in kpi_nodes)
    idle_cores = sum(v["idleCores"] for v in kpi_nodes)
    return {
        "nodes": nodes,
        "partitions": partitions,
        "defaultPartitions": default_partitions,
        "jobOwners": job_owners,
        "gpuSlotOwners": contract_v2.parse_scontrol_job_gpu_slots(scontrol_jobs_text),
        "summary": {
            "nodeCount": len(nodes),
            "totalCores": total_cores,
            "allocCores": alloc_cores,
            "idleCores": idle_cores,
            "extShareCores": ext_share_cores,
            "runningJobs": running_jobs,
            "pendingJobs": pending_jobs,
            "preemptibleJobs": preemptible_jobs,
            "userThrottledJobs": user_throttled_jobs,
        },
    }


def collect_cluster_slurm_and_control(in_cluster_lan):
    """Reads local Slurm & FreeIPA HA state when running on ctrl-mgt control plane."""
    empty_slurm = {
        "nodes": {},
        "partitions": {},
        "defaultPartitions": [],
        "jobOwners": {},
        "gpuSlotOwners": {},
        "summary": {
            "nodeCount": 0,
            "totalCores": 0,
            "allocCores": 0,
            "idleCores": 0,
            "extShareCores": 0,
            "runningJobs": 0,
            "pendingJobs": 0,
            "preemptibleJobs": 0,
            "userThrottledJobs": 0,
        },
    }
    if not in_cluster_lan:
        return empty_slurm, False, False

    slurm_data = empty_slurm
    try:
        rc1, out1, _ = run_text_cmd(["sinfo", "-a", "-N", "-h", "-o", "%N|%P|%T|%C|%G|%m"], timeout=3.0)
        rc2, out2, _ = run_text_cmd(["squeue", "-h", "-o", "%A|%P|%j|%u|%T|%C|%q|%N|%i|%b|%r"], timeout=3.0)
        rc3, out3, _ = run_text_cmd(["scontrol", "show", "job", "-d"], timeout=3.0)
        if rc1 == 0 and out1.strip():
            slurm_data = parse_slurm_status(out1, out2 if rc2 == 0 else "", out3 if rc3 == 0 else "")
    except Exception:
        pass

    def _tcp_probe(ip_str, port_num):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(1.0)
        try:
            return s.connect_ex((ip_str, port_num)) == 0
        except Exception:
            return False
        finally:
            s.close()

    mgt_ips = CTRL_HOST_IPS or ("127.0.0.1",)
    dbd_ok = any(_tcp_probe(ip_s, 6819) for ip_s in mgt_ips)
    ipa_ok = all(_tcp_probe(ip_s, 389) for ip_s in mgt_ips) if str((_CLUSTER_CFG.get("adapters") or {}).get("identity") or "") == "freeipa" else False
    return slurm_data, dbd_ok, ipa_ok


def build_foundation_service_nodes(cfg, slurm_data, dbd_ok, ipa_ok, edge_ok, node_results):
    ss = slurm_data["summary"]
    slurm_ok = ss["nodeCount"] > 0
    if not slurm_ok and not ipa_ok and not edge_ok:
        return []

    llm_hosts = []
    llm_serving_hosts = []
    llm_serving_summaries = []
    llm_maint_summaries = []
    llm_serving_cards = 0
    llm_total_svc_cards = 0
    llm_probes_up = 0
    llm_probes_total = 0
    discovered_ports = []
    for item in node_results or []:
        if item.get("ok"):
            pve_h = item["parsed"]["pveHost"]
            if pve_h.get("nodeMode") == "inference_service":
                t_obj = item.get("target") or {}
                llm_hosts.append(t_obj)
                rt = pve_h.get("inferenceRuntime") if isinstance(pve_h.get("inferenceRuntime"), dict) else None
                if rt is not None:
                    s_sum = str(rt.get("servingSummary") or "").strip()
                    m_sum = str(rt.get("maintenanceSummary") or "").strip()
                    s_cards = int(rt.get("servingCards") or 0)
                    p_up = int(rt.get("probesUp") or 0)
                    p_tot = int(rt.get("probesTotal") or 0)
                    llm_probes_up += p_up
                    llm_probes_total += p_tot
                    if s_cards > 0:
                        hid = str(t_obj.get("id") or "")
                        llm_serving_hosts.append("%s (%d卡在线)" % (hid, s_cards) if hid else "%d卡在线" % s_cards)
                        llm_serving_cards += s_cards
                    if s_sum and s_sum not in llm_serving_summaries:
                        llm_serving_summaries.append(s_sum)
                    if m_sum and m_sum not in llm_maint_summaries:
                        llm_maint_summaries.append(m_sum)
                    for mp in rt.get("ports") or []:
                        mp_s = str(mp).strip()
                        if mp_s.isdigit() and mp_s not in discovered_ports:
                            discovered_ports.append(mp_s)
                else:
                    svc_sum = str(pve_h.get("serviceSummary") or "").strip()
                    if svc_sum and svc_sum not in llm_serving_summaries:
                        llm_serving_summaries.append(svc_sum)
                    for m_p in re.findall(r":(\d{2,5})\b", svc_sum):
                        if m_p not in discovered_ports:
                            discovered_ports.append(m_p)
                    h_cards = sum(1 for g in (pve_h.get("gpus") or []) if g.get("state") == "service")
                    if h_cards > 0:
                        hid = str(t_obj.get("id") or "")
                        llm_serving_hosts.append(hid or "推理节点")
                        llm_serving_cards += h_cards
                for g in pve_h.get("gpus") or []:
                    if g.get("state") == "service":
                        llm_total_svc_cards += 1
    edge_target = next((t for t in cfg.get("computeTargets", []) if t["id"] == EDGE_HOST), {})
    has_serving = llm_serving_cards > 0
    if llm_probes_total > 0:
        pro_ok = has_serving and llm_probes_up > 0
        pro_state = "operational" if (has_serving and llm_probes_up == llm_probes_total) else ("degraded" if pro_ok else "outage")
    else:
        pro_ok = has_serving
        pro_state = "operational" if pro_ok else "degraded"
    carrier_str = ", ".join(s for s in llm_serving_hosts if s) or (
        ", ".join(str(t.get("id") or "") for t in llm_hosts if t.get("id")) if llm_hosts else "无活跃推理节点"
    )
    llm_ip = (llm_hosts[0].get("ip") or LLM_INTERNAL_HOSTNAME) if len(llm_hosts) == 1 else LLM_INTERNAL_HOSTNAME
    entry_ports_str = (" (" + "/".join(":" + p for p in discovered_ports) + ")") if discovered_ports else ""
    if llm_serving_summaries:
        tail_txt = " 就绪" if pro_ok else " (探针异常)"
        llm_summary = " + ".join(llm_serving_summaries) + tail_txt
    elif llm_maint_summaries:
        llm_summary = "当前无在线推理实例（离线维护中）"
    else:
        llm_summary = "公共推理服务就绪" if pro_ok else "当前无常驻推理实例"
    llm_metrics = {
        "角色": "公共推理服务",
        "逻辑入口": "%s%s" % (LLM_INTERNAL_HOSTNAME, entry_ports_str),
        "当前承载": carrier_str,
    }
    if llm_maint_summaries:
        llm_metrics["离线维护"] = " + ".join(llm_maint_summaries)

    slurm_state = "operational" if (slurm_ok and dbd_ok) else ("degraded" if slurm_ok else "outage")
    if slurm_ok:
        preempt_tail = (" · 可抢占 %d" % ss["preemptibleJobs"]) if ss["preemptibleJobs"] > 0 else ""
        slurm_sum = "空闲 %d/%d 核 (%d 台) · 运行 %d / 排队 %d%s" % (
            ss["idleCores"],
            ss["totalCores"],
            ss["nodeCount"],
            ss["runningJobs"],
            ss["pendingJobs"],
            preempt_tail,
        )
    else:
        slurm_sum = "slurmctld 状态待核验"

    vip_disp = CTRL_VIP or (CTRL_HOSTS[0] if CTRL_HOSTS else "control-plane")
    ipa_ip_disp = "/".join(CTRL_HOST_IPS) or "control-plane"
    out_services = [
        {
            "id": "svc-slurm-ha",
            "name": "Slurm 统一调度与记账 (%d节点 · %d核)" % (
                ss["nodeCount"] or 6,
                ss["totalCores"] or 960,
            ),
            "category": "service",
            "ip": vip_disp,
            "ok": slurm_ok,
            "state": slurm_state,
            "summary": slurm_sum,
            "metrics": {
                "角色": "统一作业调度",
                "纳管算力池": "%d 台 · %d 核 (统一 cpu 池权重路由 + 全局 QoS 抢占)" % (
                    ss["nodeCount"] or 11,
                    ss["totalCores"] or 1952,
                ),
                "三级研究 QoS": "internal > collab_trusted > collab_ext (REQUEUE)",
            },
        },
    ]
    if str((_CLUSTER_CFG.get("adapters") or {}).get("identity") or "freeipa") == "freeipa":
        out_services.append(
            {
                "id": "svc-freeipa-ha",
                "name": "FreeIPA 统一身份双主 HA (ipa-01/02)",
                "category": "service",
                "ip": ipa_ip_disp,
                "ok": ipa_ok,
                "state": "operational" if ipa_ok else "degraded",
                "summary": "双主容器在线 · Kerberos / LDAP / HBAC 准入" if ipa_ok else "身份容器状态待核验",
                "metrics": {
                    "角色": "统一身份认证",
                    "双主副本": "ipa-01 + ipa-02",
                },
            }
        )
    out_services.extend(
        [
            {
                "id": "edge-gw-hub",
                "name": "边界出网代理与内网云台 (%s)" % EDGE_HOST,
                "category": "service",
                "ip": edge_target.get("ip") or str(_EDGE_CFG.get("ip") or EDGE_HOST),
                "ok": edge_ok,
                "state": "operational" if edge_ok else "degraded",
                "summary": "代理 :7890 (4-IP SNAT) · 监控与 Dockge 在线" if edge_ok else "边界节点状态待核验",
                "metrics": {
                    "角色": "边界公共服务",
                    "海外代理": "opl-net-hub:7890 (25 节点统一收口)",
                    "公共应用": "Prometheus/Grafana (:3000/:9090) + Dockge (:5001)",
                },
            },
            {
                "id": "svc-llm-api",
                "name": "内网大模型推理 API (%s)" % LLM_INTERNAL_HOSTNAME,
                "category": "service",
                "ip": llm_ip,
                "ok": pro_ok,
                "state": pro_state,
                "summary": llm_summary,
                "metrics": llm_metrics,
            },
        ]
    )
    return out_services


def _extract_cli_flag_simple(cmd_text, flags):
    for fl in flags:
        if fl == "-m":
            m = re.search(r"(?:^|\s)-m(?:=|\s+)([^\s\"']+)", cmd_text)
            if m:
                prefix = cmd_text[: m.start()].rstrip().lower()
                if prefix.endswith("python") or re.search(r"python\d*(?:\.\d+)*$", prefix):
                    continue
                val = m.group(1).strip()
                if val and not val.startswith("-"):
                    return val
            continue
        m = re.search(r"(?:^|\s)%s(?:=|\s+)([^\s\"']+)" % re.escape(fl), cmd_text)
        if m:
            val = m.group(1).strip()
            if val and not val.startswith("-"):
                return val
    return ""


def _normalize_model_simple(raw_val):
    s = str(raw_val or "").strip().strip("/")
    if not s:
        return ""
    if "/" in s:
        s = s.rsplit("/", 1)[-1].strip()
    low = s.lower()
    if re.match(r"^(?:gb\d+|sm\d+|hopper|blackwell|ampere|model|models|weights|checkpoint)-", low) or low in ("model", "models"):
        return ""
    if any(tok in low for tok in ("entrypoints", "api_server", "launch_server")):
        return ""
    if re.match(r"^[a-z0-9]+-tp\d+-\d{8,}$", low):
        return ""
    return s[:64]


def detect_docker_inference_meta(cinfo, comm="", args_str=""):
    """Generic auto-discovery of public inference metadata from Docker inspect info or cmdline."""
    ci = cinfo or {}
    cname = str(ci.get("name") or "").strip().lstrip("/")
    low_name = cname.lower()
    low_img = str(ci.get("image") or "").lower()
    cmd_full = "%s %s %s %s" % (ci.get("entrypoint") or "", ci.get("cmd") or "", comm or "", args_str or "")
    low_cmd = cmd_full.lower()
    explicit_role = str(ci.get("svcRole") or "").strip().lower()
    explicit_eng = str(ci.get("svcEngine") or "").strip().lower()
    explicit_mod = str(ci.get("svcModel") or "").strip()
    explicit_pub = str(ci.get("svcPublicPort") or "").strip()

    engine = explicit_eng
    if not engine:
        has_serving_cmd = any(
            tok in low_cmd
            for tok in (
                "flare run",
                "/pilot/bin/flare",
                "vllm",
                "sglang",
                "llama-server",
                "ollama",
                "tritonserver",
                "text-generation-launcher",
            )
        )
        if (
            "ignition export" in low_cmd
            or "ignition " in low_cmd
            or (("hyperflare" in low_name or "hyperflare" in low_img) and "flare run" not in low_cmd and "/pilot/bin/flare" not in low_cmd)
        ):
            engine = "hyperflare"
        elif re.search(r"(?:^|[-_.])(export|compile|build|prep|bench|quant)(?:$|[-_.])", low_name) and not has_serving_cmd:
            engine = "build"
        elif "/pilot/bin/flare" in low_cmd or "flare run" in low_cmd or "helios" in low_name or "helios" in low_img:
            engine = "helios"
        elif "vllm" in low_cmd or "vllm" in low_img or "vllm" in low_name:
            engine = "vllm"
        elif "sglang" in low_cmd or "sglang" in low_img or "sglang" in low_name:
            engine = "sglang"
        elif "llama-server" in low_cmd or "llama_cpp" in low_cmd or "llama.cpp" in low_img:
            engine = "llama.cpp"
        elif "ollama" in low_cmd or "ollama" in low_img or "ollama" in low_name:
            engine = "ollama"
        elif "tritonserver" in low_cmd or "tritonserver" in low_img:
            engine = "triton"
        elif "text-generation-launcher" in low_cmd or "text-generation-inference" in low_img:
            engine = "tgi"
        elif any(t in low_name for t in ("llmv1-prod", "llmv1-4gpu", "llmv1-helios", "deepseek-v4")):
            engine = "helios" if "helios" in low_name else ("vllm" if ("prod" in low_name and not low_cmd.strip() and not low_img.strip()) else "inference")
        elif explicit_role in ("inference", "service"):
            engine = "inference"
    if not engine:
        return None

    model = _normalize_model_simple(explicit_mod)
    if not model:
        model = _normalize_model_simple(_extract_cli_flag_simple(cmd_full, ("--served-model-name",)))
    if not model:
        model = _normalize_model_simple(_extract_cli_flag_simple(cmd_full, ("--model", "-m")))
    if not model:
        if "llmv1" in low_name or "deepseek-v4.1" in low_name:
            model = "deepseek-v4.1-flash"
        elif "deepseek" in low_name:
            model = "deepseek"
        elif "llmv2" in low_name or "glm-5.3" in low_name:
            model = "glm-5.3-flash"

    port = _extract_cli_flag_simple(cmd_full, ("--port", "-p"))
    if not port.isdigit() or port in ("6006", "8888", "22", "9100"):
        port = ""
    public_port = explicit_pub if explicit_pub.isdigit() else ""
    if not public_port and port in ("8101", "8102"):
        public_port = "8001"
    if not public_port:
        for item in str(ci.get("ports") or "").split(";"):
            if "->" not in item:
                continue
            left, right = item.split("->", 1)
            cp = right.split("/", 1)[0].strip()
            if cp in ("6006", "8888", "22", "9100"):
                continue
            if not port and cp.isdigit():
                port = cp
            hip, hport = (left.rsplit(":", 1) if ":" in left else ("", left))
            hip = hip.strip().strip("[]")
            hport = hport.strip()
            if hport.isdigit() and hip not in ("127.0.0.1", "::1", "localhost") and not public_port:
                public_port = hport

    return {
        "instance": re.sub(r"[^A-Za-z0-9_.-]+", "-", cname).strip("-._")[:40] or engine,
        "engine": engine,
        "model": model,
        "port": port,
        "public_port": public_port,
    }


def infer_inference_slot_service(cgroup_line, docker_by_id, configured_slot_label="", comm="", args_str=""):
    """Detects live container or process serving a GPU slot and returns (label, meta_dict)."""
    cinfo = None
    if cgroup_line:
        m_cid = re.search(r"([0-9a-f]{64})", cgroup_line)
        if m_cid:
            cid64 = m_cid.group(1)
            cinfo = docker_by_id.get(cid64) or docker_by_id.get(cid64[:12])
    meta = detect_docker_inference_meta(cinfo, comm=comm, args_str=args_str)
    if meta:
        return contract_v2.format_inference_slot_label(meta), meta
    if cinfo:
        raw_name = str(cinfo.get("name") or "").strip()
        if raw_name:
            return "容器:%s" % raw_name[:22], {"instance": raw_name[:40], "engine": "", "model": "", "port": "", "public_port": ""}
    return configured_slot_label or "", None


DEFAULT_COLLECTOR_KEYS = tuple(
    k
    for k in (
        COLLECTOR_KEY_PATH or posixpath.join(str(_CTRL_CFG.get("secretsDir") or "/srv/opl-cluster/secrets"), "id_ed25519_collector"),
        posixpath.join(os.sep, "root", ".ssh", "id_rsa"),
    )
    if k
)


def _ensure_ssh_mux_dir():
    uid = os.getuid() if hasattr(os, "getuid") else 0
    for base_d in ("/run", "/tmp"):
        if not os.path.isdir(base_d):
            continue
        mux_d = posixpath.join(base_d, "%s-ssh-mux-%d" % (_CLUSTER_ID, uid))
        if len(mux_d) > 64:
            continue
        try:
            if not os.path.isdir(mux_d):
                os.makedirs(mux_d, mode=0o700)
            else:
                os.chmod(mux_d, 0o700)
            return mux_d
        except Exception:
            continue
    return ""


def build_ssh_cmd(target, use_direct_ip, identity_file=None, connect_timeout=7):
    cmd = [
        "ssh",
        "-o",
        "BatchMode=yes",
        "-o",
        "ConnectTimeout=%d" % connect_timeout,
    ]
    if use_direct_ip:
        mux_dir = _ensure_ssh_mux_dir()
        if mux_dir:
            cmd.extend(
                [
                    "-o",
                    "ControlMaster=auto",
                    "-o",
                    "ControlPersist=300",
                    "-o",
                    "ControlPath=%s/%%C" % mux_dir,
                ]
            )
    id_files = []
    if identity_file:
        id_files.append(identity_file)
    if use_direct_ip:
        for cand_key in DEFAULT_COLLECTOR_KEYS:
            if cand_key not in id_files and os.path.isfile(cand_key):
                id_files.append(cand_key)
    for kf in id_files:
        cmd.extend(["-i", kf])
    if use_direct_ip:
        cmd.extend(
            [
                "-o",
                "StrictHostKeyChecking=no",
                "-o",
                "UserKnownHostsFile=/dev/null",
                "-o",
                "LogLevel=ERROR",
            ]
        )
        if target["id"] in LEGACY_SSH_HOSTS:
            cmd.extend(
                [
                    "-o",
                    "HostKeyAlgorithms=+ssh-rsa",
                    "-o",
                    "KexAlgorithms=+diffie-hellman-group14-sha1",
                ]
            )
        dest = "%s@%s" % (target.get("user") or "root", target["ip"])
    else:
        dest = target.get("sshAlias") or target["id"]
        if target.get("user"):
            cmd.extend(["-l", target["user"]])
    remote_entry = "sudo -n bash -s" if target.get("useSudo") else "bash -s"
    cmd.extend([dest, remote_entry])
    return cmd


def parse_opt_float(val):
    s = str(val or "").strip()
    if not s or s.lower() in ("n/a", "[not supported]", "none", "null", "-"):
        return None
    try:
        return round(float(s), 1)
    except ValueError:
        return None


def split_sections(raw_text):
    sections = {}
    cur_name = None
    buf = []
    for ln in raw_text.splitlines():
        if ln.startswith("===SECTION:") and ln.endswith("==="):
            if cur_name is not None:
                sections[cur_name] = "\n".join(buf)
            cur_name = ln[len("===SECTION:") : -3]
            buf = []
        elif cur_name is not None:
            buf.append(ln)
    if cur_name is not None:
        sections[cur_name] = "\n".join(buf)
    return sections


def attach_pool_policy(vol, cfg_obj):
    if not vol or not cfg_obj:
        return vol
    role = cfg_obj.get("poolRole")
    if role:
        vol["poolRole"] = str(role)
    mission_tag = cfg_obj.get("missionTag")
    if mission_tag:
        vol["missionTag"] = str(mission_tag)
    mission_summary = cfg_obj.get("missionSummary")
    if mission_summary:
        vol["missionSummary"] = str(mission_summary)
    guidance = cfg_obj.get("guidance")
    if guidance:
        vol["guidance"] = str(guidance)
    if "readOnly" in cfg_obj:
        vol["readOnly"] = bool(cfg_obj.get("readOnly"))
    return vol


class AccountCleaner(object):
    """Normalizes cross-host usernames, resolves Docker/shared-account owners, and filters daemons."""

    SYSTEM_DAEMON_COMMS = {
        "dockerd",
        "docker-proxy",
        "containerd",
        "containerd-shim",
        "containerd-shim-runc-v1",
        "containerd-shim-runc-v2",
        "runc",
        "systemd",
        "systemd-journald",
        "systemd-udevd",
        "systemd-logind",
        "udevd",
        "journald",
        "sshd",
        "chronyd",
        "multipathd",
        "irqbalance",
        "rsyslogd",
        "syslogd",
        "auditd",
        "NetworkManager",
        "snapd",
        "zfs",
        "zpool",
        "dfs",
        "dfs-fuse",
        "ceph-fuse",
        *_SP_EXTRA_PROCESS_NAMES,
        "rpcbind",
        "rpc.statd",
        "rpc.mountd",
        "nfsd",
        "gssproxy",
        "polkitd",
        "dbus-daemon",
        "crond",
        "cron",
        "atd",
        "agetty",
        "lvmetad",
        "tuned",
        "fail2ban-server",
        "zabbix_agentd",
        "zabbix_agent2",
        "node_exporter",
        "process-exporter",
        "cadvisor",
        "prometheus",
        "slurmd",
        "slurmstepd",
        "munged",
        "sssd",
        "sssd_be",
        "sssd_nss",
        "sssd_pam",
    }

    INFRA_CONTAINER_PAT = re.compile(
        r"(?:^|[-_.])(cadvisor|exporter|prometheus|grafana|alertmanager|zabbix|portainer|watchtower|harbor|kubernetes-server|kube-apiserver|etcd|flannel|calico|coredns|pause|dfs_appliance|netfleet|loki|promtail|fluentd|fluent-bit|vector)(?:$|[-_.0-9])",
        re.IGNORECASE,
    )

    def __init__(self, cfg, user_tiers=None):
        self.aliases = dict(cfg.get("canonicalAliases") or {})
        self.display_labels = dict(cfg.get("displayLabels") or {})
        self.user_display_names = dict(cfg.get("userDisplayNames") or {})
        self.dormant_users = set(cfg.get("dormantUsers") or [])
        self.retired_excluded_users = set(cfg.get("retiredExcludedUsers") or [])
        self.ops_viewer_only_users = set(cfg.get("opsViewerOnlyUsers") or [])
        self.cost_excluded_users = self.retired_excluded_users | self.ops_viewer_only_users
        self.user_tiers = dict(user_tiers or {})
        self.ignored_users = set(cfg.get("ignoredSystemUsers") or []) | {
            "nobody",
            "nfsnobody",
            "daemon",
            "bin",
            "sys",
            "sync",
            "man",
            "lp",
            "mail",
            "www-data",
            "nginx",
            "apache",
            "gdm",
            "gnome-initial-setup",
            "redis",
            "postgres",
            "mysql",
            "mariadb",
            "mongodb",
            "harbor",
            "rtkit",
            "colord",
            "avahi",
            "geoclue",
            "pulse",
            "saned",
            "unbound",
            "tss",
            "rpc",
            "rpcuser",
            "sssd",
            "abrt",
            "sshd",
            "chrony",
            "dbus",
            "polkitd",
            "postfix",
            "ntp",
            "systemd-network",
            "systemd-resolve",
            "systemd-timesync",
            "systemd-coredump",
            "messagebus",
            "syslog",
        }
        self.shared_accounts = set(cfg.get("sharedLoginAccounts") or ["root", "gpu-node-01", "install", "test"])
        self.ignored_dfs_dirs = set(cfg.get("ignoredIcfsProjectDirs") or [])

    def normalize_username(self, raw_user):
        u = str(raw_user or "").strip()
        if not u:
            return ""
        return self.aliases.get(u, u)

    def get_display_name(self, canonical_user):
        u = self.normalize_username(canonical_user)
        return str(self.user_display_names.get(u) or "").strip()

    def get_tier(self, canonical_user):
        u = self.normalize_username(canonical_user)
        if u in self.user_tiers:
            return self.user_tiers[u]
        if u in self.dormant_users:
            return "dormant"
        return "other"

    def is_retired_excluded(self, uname):
        u = self.normalize_username(uname)
        return uname in self.retired_excluded_users or u in self.retired_excluded_users

    def is_ops_viewer_only(self, uname):
        u = self.normalize_username(uname)
        return uname in self.ops_viewer_only_users or u in self.ops_viewer_only_users

    def format_display_user(self, canonical_user):
        u = self.normalize_username(canonical_user)
        zh = self.get_display_name(u)
        if PI_USERNAME and u == PI_USERNAME:
            return ("%s (PI)" % zh) if zh else ("%s (PI)" % u)
        if u in self.dormant_users:
            return ("%s [休眠待归档]" % (zh or u))
        if zh:
            return zh
        if u in self.display_labels:
            return self.display_labels[u]
        return u

    def format_owner_token(self, canonical_user):
        u = self.normalize_username(canonical_user)
        zh = self.get_display_name(u)
        if zh and zh != u:
            return "%s·%s" % (zh, u)
        return u

    def is_ignored(self, uname):
        if not uname or uname.startswith("_") or str(uname).isdigit():
            return True
        norm = self.normalize_username(uname)
        return uname in self.ignored_users or norm in self.ignored_users or str(norm).isdigit()

    def is_infra_container(self, cname):
        s = str(cname or "").strip()
        if not s:
            return False
        return bool(self.INFRA_CONTAINER_PAT.search(s))

    def is_system_daemon_proc(self, comm, rss_kib):
        if rss_kib <= 0:
            return True
        c = str(comm or "").strip()
        if not c or c.startswith("["):
            return True
        return c in self.SYSTEM_DAEMON_COMMS

    def _valid_member_candidate(self, cand, known_members):
        if not cand:
            return None
        norm = self.normalize_username(cand)
        if (
            norm in known_members
            and norm not in self.shared_accounts
            and not self.is_ignored(norm)
            and norm not in self.ignored_dfs_dirs
        ):
            return norm
        return None

    def extract_member_from_path(self, path_or_args, known_members):
        if not path_or_args:
            return None
        pool_alt = "|".join(re.escape(p) for p in (_CONFIGURED_WARM_POOLS or ("pool2p", "pool1p")))
        patterns = [
            r"/bmcp_lvm_fs/(?:data/)?(?:home|users?)/([a-zA-Z0-9_.-]+)(?:/([a-zA-Z0-9_.-]+))?",
            r"/(?:home|data|data2|scratch|scratch-bulk|cache|gpu-node-01|Users)/(?:jobs/)?([a-zA-Z0-9_.-]+)(?:/([a-zA-Z0-9_.-]+))?",
            r"/pool/(?:%s)/([a-zA-Z0-9_.-]+)(?:/([a-zA-Z0-9_.-]+))?" % pool_alt,
            r"/mnt/(?:dfs_pool2|dfs_pool1|dfs/dfs_pool2_share)/([a-zA-Z0-9_.-]+)(?:/([a-zA-Z0-9_.-]+))?",
            *_SP_EXTRA_MOUNT_REGEXES,
        ]
        for pat in patterns:
            for match in re.findall(pat, path_or_args):
                if isinstance(match, tuple):
                    seg1, seg2 = match[0], (match[1] if len(match) > 1 else "")
                else:
                    seg1, seg2 = match, ""
                hit2 = self._valid_member_candidate(seg2, known_members)
                if hit2:
                    return hit2
                hit1 = self._valid_member_candidate(seg1, known_members)
                if hit1:
                    return hit1
        return None

    def resolve_effective_owner(
        self,
        raw_user,
        pid,
        cwd,
        cgroup_line,
        cmdline,
        docker_by_id,
        known_members,
        node_id,
        slurm_job_owners=None,
        uid_to_user=None,
    ):
        """Resolve real lab member behind Docker containers or shared accounts (root/gpu-node-01/install/test)."""
        container_info = None
        if cgroup_line:
            m_cid = re.search(r"([0-9a-f]{64})", cgroup_line)
            if m_cid:
                cid64 = m_cid.group(1)
                container_info = docker_by_id.get(cid64) or docker_by_id.get(cid64[:12])

        ctag = ("docker:%s" % container_info["name"]) if container_info else None
        if container_info:
            cname = container_info["name"]
            if self.is_infra_container(cname):
                return "__infra_container__", ctag
            for lbl_key in ("owner", "maintainer"):
                raw_lbl = container_info.get(lbl_key, "")
                if not raw_lbl or any(ch in raw_lbl for ch in (" ", "@", "<", ">")):
                    continue
                lbl_val = self.normalize_username(raw_lbl)
                if lbl_val and not self.is_ignored(lbl_val) and lbl_val not in self.shared_accounts:
                    return lbl_val, ctag
            inferred = self.extract_member_from_path(
                container_info.get("workdir", "") + " " + container_info.get("mounts", ""),
                known_members,
            )
            if inferred:
                return inferred, ctag
            for km in sorted(known_members, key=len, reverse=True):
                if len(km) >= 3 and km not in self.shared_accounts and cname.lower().startswith(km.lower()):
                    return self.normalize_username(km), ctag

        if slurm_job_owners or uid_to_user:
            m_sjob = re.search(r"(?:^|/)job_(\d+)(?:/|$)", cgroup_line or "")
            if not m_sjob:
                m_sjob = re.search(r"/scratch/jobs/slurm-(\d+)(?:/|$)", (cwd or "") + " " + (cmdline or ""))
            if m_sjob and slurm_job_owners:
                j_owner = slurm_job_owners.get(m_sjob.group(1))
                if j_owner:
                    norm_jo = self.normalize_username(j_owner)
                    if norm_jo and not self.is_ignored(norm_jo) and norm_jo not in self.shared_accounts:
                        return norm_jo, ctag
            m_suid = re.search(r"(?:^|/)uid_(\d+)(?:/|$)", cgroup_line or "")
            if m_suid and uid_to_user:
                u_owner = uid_to_user.get(m_suid.group(1))
                if u_owner:
                    norm_uo = self.normalize_username(u_owner)
                    if norm_uo and not self.is_ignored(norm_uo) and norm_uo not in self.shared_accounts:
                        return norm_uo, ctag

        norm_user = self.normalize_username(raw_user)
        if norm_user not in self.shared_accounts:
            return norm_user, ctag

        inferred_proc = self.extract_member_from_path((cwd or "") + " " + (cmdline or ""), known_members)
        if inferred_proc:
            return inferred_proc, ctag

        if container_info:
            if container_info.get("inferredOwner"):
                return container_info["inferredOwner"], ctag
            return "%s (容器:%s)" % (norm_user, container_info["name"][:24]), ctag
        return "%s (共享号@%s)" % (norm_user, node_id), None


def _clean_docker_field(val):
    s = str(val or "").strip()
    if s.lower() in ("<no value>", "<nil>", "nil", "null", "none"):
        return ""
    return s


def parse_docker_section(text):
    docker_by_id = {}
    for ln in (text or "").splitlines():
        parts = ln.strip().split("|")
        if len(parts) < 7:
            continue
        cid = parts[0].strip()
        cname = _clean_docker_field(parts[1]).lstrip("/") or cid[:12]
        info = {
            "id": cid,
            "name": cname,
            "owner": _clean_docker_field(parts[2]),
            "maintainer": _clean_docker_field(parts[3]),
            "project": _clean_docker_field(parts[4]),
            "workdir": _clean_docker_field(parts[5]),
            "mounts": _clean_docker_field(parts[6]),
            "image": _clean_docker_field(parts[7]) if len(parts) > 7 else "",
            "entrypoint": _clean_docker_field(parts[8]) if len(parts) > 8 else "",
            "cmd": _clean_docker_field(parts[9]) if len(parts) > 9 else "",
            "svcRole": _clean_docker_field(parts[10]) if len(parts) > 10 else "",
            "svcEngine": _clean_docker_field(parts[11]) if len(parts) > 11 else "",
            "svcModel": _clean_docker_field(parts[12]) if len(parts) > 12 else "",
            "svcPublicPort": _clean_docker_field(parts[13]) if len(parts) > 13 else "",
            "ports": _clean_docker_field(parts[14]) if len(parts) > 14 else "",
        }
        docker_by_id[cid] = info
        docker_by_id[cid[:12]] = info
    return docker_by_id


def has_live_inference_container(docker_by_id):
    """Detects whether any non-user-owned public LLM inference container is actively running on the host."""
    seen_ids = set()
    for info in (docker_by_id or {}).values():
        cid = str(info.get("id") or info.get("name") or "")
        if cid in seen_ids:
            continue
        seen_ids.add(cid)
        if str(info.get("svcRole") or "").strip().lower() in ("inference", "service"):
            return True
        if info.get("owner") or info.get("maintainer") or info.get("inferredOwner"):
            continue
        meta = detect_docker_inference_meta(info)
        if meta and meta.get("engine") != "hyperflare":
            return True
    return False


def parse_zfs_userspace_lines(lines_text, node_id, cleaner, uid_to_user=None):
    results = []
    uid_map = uid_to_user or {}
    for ln in (lines_text or "").splitlines():
        parts = ln.strip().split("|")
        if len(parts) < 4:
            continue
        ds_name, zmp, raw_u, used_b_s = parts[0].strip(), parts[1].strip(), parts[2].strip(), parts[3].strip()
        if not ds_name or not used_b_s.isdigit():
            continue
        resolved_u = uid_map.get(raw_u, raw_u) if raw_u.isdigit() else raw_u
        if not resolved_u or resolved_u.isdigit():
            continue
        norm_zu = cleaner.normalize_username(resolved_u)
        if (
            not norm_zu
            or norm_zu in cleaner.shared_accounts
            or cleaner.is_ignored(norm_zu)
            or cleaner.is_retired_excluded(norm_zu)
            or norm_zu in cleaner.ignored_dfs_dirs
        ):
            continue
        zgib = round(int(used_b_s) / (1024.0 ** 3), 2)
        if zgib < 0.05:
            continue
        mp_disp = zmp if (zmp and zmp != "-") else ("/" + ds_name)
        results.append(
            {
                "user": norm_zu,
                "label": "%s:%s" % (node_id, mp_disp),
                "usedGib": zgib,
                "sharedKey": "zfs_us:%s:%s:%s" % (node_id, ds_name, norm_zu),
            }
        )
    return results


def parse_compute_node_output(
    target,
    raw_text,
    cleaner,
    global_known_members,
    slurm_node_info=None,
    slurm_job_owners=None,
    slurm_gpu_slots=None,
):
    sec = split_sections(raw_text)
    meta = {}
    for ln in sec.get("META", "").splitlines():
        if "=" in ln:
            k, v = ln.split("=", 1)
            meta[k.strip()] = v.strip()

    node_id = target["id"]
    display_name = target.get("displayName") or node_id
    role_label = target.get("roleLabel") or "科研计算节点"
    node_mode = target.get("nodeMode") or "interactive"
    service_summary = ""
    docker_by_id = parse_docker_section(sec.get("DOCKER", ""))
    if node_mode == "auto":
        effective_node_mode = "inference_service" if has_live_inference_container(docker_by_id) else "interactive"
    else:
        effective_node_mode = node_mode
    is_inference_service = effective_node_mode == "inference_service"
    is_slurm_managed = bool(target.get("slurmManaged")) or bool(slurm_node_info)
    ip_addr = target["ip"]

    try:
        cores = max(1, int(meta.get("CORES") or "1"))
    except ValueError:
        cores = 1

    loads = [0.0, 0.0, 0.0]
    if meta.get("LOADAVG"):
        lparts = meta["LOADAVG"].split(",")
        for i in range(min(3, len(lparts))):
            try:
                loads[i] = round(float(lparts[i]), 2)
            except ValueError:
                pass
    cpu_pct = round(min(100.0, (loads[0] / float(cores)) * 100.0), 1)
    if meta.get("CPU_STAT_1") and meta.get("CPU_STAT_2"):
        try:
            s1 = [int(x) for x in meta["CPU_STAT_1"].split(",") if x.strip().isdigit()]
            s2 = [int(x) for x in meta["CPU_STAT_2"].split(",") if x.strip().isdigit()]
            if len(s1) >= 4 and len(s2) == len(s1):
                tot_d = sum(s2) - sum(s1)
                idle_d = (s2[3] + (s2[4] if len(s2) > 4 else 0)) - (s1[3] + (s1[4] if len(s1) > 4 else 0))
                if tot_d > 0:
                    cpu_pct = round(max(0.0, min(100.0, (float(tot_d - idle_d) / float(tot_d)) * 100.0)), 1)
        except Exception:
            pass

    mem_total_mib = 0.0
    mem_avail_mib = 0.0
    if meta.get("MEM_KIB") and "," in meta["MEM_KIB"]:
        mt_s, ma_s = meta["MEM_KIB"].split(",", 1)
        try:
            mem_total_mib = round(int(mt_s) / 1024.0, 1)
            mem_avail_mib = round(int(ma_s) / 1024.0, 1)
        except ValueError:
            pass

    swap_total_gib = 0.0
    swap_used_gib = 0.0
    if meta.get("SWAP_KIB") and "," in meta["SWAP_KIB"]:
        st_s, sf_s = meta["SWAP_KIB"].split(",", 1)
        try:
            st_kib = max(0, int(st_s))
            sf_kib = max(0, int(sf_s))
            swap_total_gib = round(st_kib / (1024.0 * 1024.0), 1)
            swap_used_gib = round(max(0, st_kib - sf_kib) / (1024.0 * 1024.0), 1)
        except ValueError:
            pass

    uptime_sec = int(meta["UPTIME"]) if meta.get("UPTIME", "").isdigit() else None
    temp_c = round(int(meta["TEMP_MC"]) / 1000.0, 1) if meta.get("TEMP_MC", "").isdigit() else None

    local_members = set(global_known_members)
    uid_to_user = {}
    for ln in sec.get("PASSWD", "").splitlines():
        parts = ln.split("|")
        if parts and parts[0].strip():
            raw_uname = parts[0].strip()
            norm = cleaner.normalize_username(raw_uname)
            if len(parts) >= 2 and parts[1].strip().isdigit():
                uid_to_user[parts[1].strip()] = norm
            if not cleaner.is_ignored(norm) and norm not in cleaner.shared_accounts:
                local_members.add(norm)
    for ln in sec.get("UID_HINTS", "").splitlines():
        parts = ln.split("|", 1)
        if len(parts) == 2 and parts[0].strip().isdigit() and parts[1].strip():
            norm_uh = cleaner.normalize_username(parts[1].strip())
            uid_to_user[parts[0].strip()] = norm_uh
            if not cleaner.is_ignored(norm_uh) and norm_uh not in cleaner.shared_accounts:
                local_members.add(norm_uh)

    # Local storage volumes (root + distinct >=50 GiB local data mounts)
    root_used_pct = 0.0
    local_volumes = []
    seen_devs = set()
    ignored_mount_prefixes = (
        posixpath.join(os.sep, "boot"),
        posixpath.join(os.sep, "var", "lib", "docker"),
        posixpath.join(os.sep, "snap"),
        posixpath.join(os.sep, "run"),
    )
    for ln in sec.get("LOCAL_DF", "").splitlines():
        parts = ln.strip().split("|")
        if len(parts) < 6:
            continue
        dev, fstype, total_k_s, used_k_s, _avail_k_s, mp = parts[:6]
        try:
            total_k = int(total_k_s)
            used_k = int(used_k_s)
        except ValueError:
            continue
        if total_k <= 0:
            continue
        pct = round((float(used_k) / float(total_k)) * 100.0, 1)
        if mp == os.sep:
            root_used_pct = pct
            seen_devs.add(dev)
            total_gib = round(total_k / (1024.0 * 1024.0), 1)
            if total_gib >= 1000.0:
                local_volumes.append(
                    {
                        "id": "vol-%s-root" % node_id,
                        "mount": mp,
                        "label": "%s 系统与本地盘" % node_id,
                        "usedGib": round(used_k / (1024.0 * 1024.0), 1),
                        "totalGib": total_gib,
                        "usedPct": pct,
                        "hostName": node_id,
                        "poolRole": "local_scratch",
                    }
                )
            continue
        if mp.startswith(ignored_mount_prefixes) or dev in seen_devs:
            continue
        total_gib = round(total_k / (1024.0 * 1024.0), 1)
        if total_gib < 50.0:
            continue
        seen_devs.add(dev)
        lbl = "%s:%s" % (node_id, posixpath.basename(mp) or mp)
        local_volumes.append(
            {
                "id": ("vol-%s-%s" % (node_id, re.sub(r"[^a-zA-Z0-9_-]+", "-", mp).strip("-")))[:48],
                "mount": mp,
                "label": lbl,
                "usedGib": round(used_k / (1024.0 * 1024.0), 1),
                "totalGib": total_gib,
                "usedPct": pct,
                "hostName": node_id,
                "poolRole": "local_scratch",
            }
        )

    pid_hints = {}
    for ln in sec.get("PID_HINTS", "").splitlines():
        parts = ln.split("|", 2)
        if len(parts) == 3 and parts[0].isdigit():
            pid_hints[int(parts[0])] = (parts[1], parts[2])

    ps_rows = []
    pid_raw_info = {}
    for ln in sec.get("PS", "").splitlines():
        parts = ln.strip().split(None, 5)
        if len(parts) < 5:
            continue
        raw_u = parts[0]
        try:
            pid = int(parts[1])
            pcpu = max(0.0, float(parts[2]))
            rss_kib = max(0, int(parts[3]))
        except ValueError:
            continue
        comm = posixpath.basename(parts[4].strip())[:32]
        args_str = parts[5].strip() if len(parts) > 5 else comm
        pid_raw_info[pid] = (raw_u, comm, args_str)
        ps_rows.append((raw_u, pid, pcpu, rss_kib, comm, args_str))
        cwd_hint, cg_hint = pid_hints.get(pid, ("", ""))
        if cg_hint:
            m_cid = re.search(r"([0-9a-f]{64})", cg_hint)
            if m_cid:
                cinfo = docker_by_id.get(m_cid.group(1)) or docker_by_id.get(m_cid.group(1)[:12])
                if cinfo and not cinfo.get("inferredOwner"):
                    cand_owner = cleaner.extract_member_from_path(cwd_hint + " " + args_str, local_members)
                    if cand_owner:
                        cinfo["inferredOwner"] = cand_owner

    user_proc = {}
    unattributed_shared_suffix = " (共享号@%s)" % node_id
    for raw_u, pid, pcpu, rss_kib, comm, args_str in ps_rows:
        if cleaner.is_ignored(raw_u) or cleaner.is_system_daemon_proc(comm, rss_kib):
            continue
        cwd_hint, cg_hint = pid_hints.get(pid, ("", ""))
        if raw_u in cleaner.shared_accounts and pcpu < 25.0 and not cg_hint:
            continue

        if is_inference_service and raw_u in cleaner.shared_accounts:
            eff_user, container_tag = "公共推理网关", ("docker:%s" % comm)
        else:
            eff_user, container_tag = cleaner.resolve_effective_owner(
                raw_u,
                pid,
                cwd_hint,
                cg_hint,
                args_str,
                docker_by_id,
                local_members,
                node_id,
                slurm_job_owners=slurm_job_owners,
                uid_to_user=uid_to_user,
            )
        if (
            cleaner.is_ignored(eff_user)
            or eff_user in ("公共推理网关", "__infra_container__")
            or eff_user.endswith(unattributed_shared_suffix)
        ):
            continue
        rec = user_proc.setdefault(
            eff_user,
            {"cpuPct": 0.0, "rssKib": 0, "procCount": 0, "topCpu": -1.0, "topCommand": ""},
        )
        rec["cpuPct"] += pcpu
        rec["rssKib"] += rss_kib
        if pcpu >= 0.5 or rss_kib >= 65536:
            rec["procCount"] += 1
        cmd_label = container_tag or comm
        if pcpu > rec["topCpu"] and comm not in ("ps", "sh", "bash", "sshd", "systemd", "sudo", "runuser"):
            rec["topCpu"] = pcpu
            rec["topCommand"] = cmd_label[:32]

    # Parse GPUs / PPUs + PID attribution
    gpus = []
    user_ai = {}
    gpu_sec = sec.get("GPU", "")
    if gpu_sec.strip():
        vendor = "nvidia"
        gpu_lines = []
        proc_lines = []
        ppu_table_lines = []
        in_procs = False
        in_ppu_table = False
        for ln in gpu_sec.splitlines():
            s = ln.strip()
            if not s:
                continue
            if s.startswith("VENDOR="):
                vendor = s.split("=", 1)[1].strip() or "nvidia"
                continue
            if s == "---PPU_TABLE---":
                in_ppu_table = True
                continue
            if in_ppu_table:
                ppu_table_lines.append(ln)
                continue
            if s == "---GPU_PROCS---":
                in_procs = True
                continue
            if in_procs:
                proc_lines.append(s)
            else:
                gpu_lines.append(s)

        per_gpu_owners = {}
        per_gpu_owner_pids = {}
        per_gpu_owner_meta = {}
        per_gpu_procs = {}
        per_gpu_service = {}
        per_gpu_service_meta = {}
        uuid_to_idx = {}

        if in_ppu_table and ppu_table_lines:
            in_ppu_procs = False
            pending_ppu = None
            for raw_ln in ppu_table_lines:
                st = raw_ln.strip()
                if not st:
                    continue
                if "Processes:" in st:
                    in_ppu_procs = True
                    continue
                if not in_ppu_procs:
                    m_hdr = re.match(r"^\|\s*(\d+)\s+([A-Za-z0-9_.-]+)\s+", st)
                    if m_hdr:
                        pending_ppu = (int(m_hdr.group(1)), m_hdr.group(2))
                        continue
                    if pending_ppu is not None and "MiB" in st and "%" in st:
                        p_idx, p_name = pending_ppu
                        pending_ppu = None
                        m_tmp = re.search(r"(\d+)C\b", st)
                        m_pwr = re.search(r"(\d+)W\s*/\s*(\d+)W", st)
                        m_mem = re.search(r"(\d+)\s*MiB\s*/\s*(\d+)\s*MiB", st)
                        m_utl = re.search(r"(\d+)%", st)
                        vu_m = float(m_mem.group(1)) if m_mem else 0.0
                        vt_m = float(m_mem.group(2)) if m_mem else 0.0
                        gpus.append(
                            {
                                "index": p_idx,
                                "name": p_name[:48],
                                "vendor": "ppu",
                                "utilPct": float(m_utl.group(1)) if m_utl else 0.0,
                                "memUsedMib": vu_m,
                                "memTotalMib": vt_m,
                                "vramUsedMib": vu_m,
                                "vramTotalMib": vt_m,
                                "tempC": float(m_tmp.group(1)) if m_tmp else None,
                                "powerW": float(m_pwr.group(1)) if m_pwr else None,
                                "powerLimitW": float(m_pwr.group(2)) if m_pwr else None,
                                "activeProcs": 0,
                            }
                        )
                else:
                    m_pr = re.match(r"^\|\s*(\d+)\s+\S+\s+\S+\s+(\d+)\s+\S+\s+(.+?)\s+(\d+)\s*MiB\s*\|$", st)
                    if m_pr:
                        g_idx = int(m_pr.group(1))
                        pid = int(m_pr.group(2))
                        ppu_cmd_hint = m_pr.group(3).strip()
                        used_val = float(m_pr.group(4))
                        raw_u, comm, args_str = pid_raw_info.get(pid, ("root", "ppu-proc", ppu_cmd_hint))
                        cwd_hint, cg_hint = pid_hints.get(pid, ("", ""))
                        eff_user, container_tag = cleaner.resolve_effective_owner(
                            raw_u,
                            pid,
                            cwd_hint,
                            cg_hint,
                            (args_str + " " + ppu_cmd_hint).strip(),
                            docker_by_id,
                            local_members,
                            node_id,
                            slurm_job_owners=slurm_job_owners,
                            uid_to_user=uid_to_user,
                        )
                        per_gpu_procs[g_idx] = per_gpu_procs.get(g_idx, 0) + 1
                        per_gpu_owners.setdefault(g_idx, {})[eff_user] = (
                            per_gpu_owners.get(g_idx, {}).get(eff_user, 0.0) + used_val
                        )
                        per_gpu_owner_pids.setdefault(g_idx, {})[eff_user] = (
                            per_gpu_owner_pids.get(g_idx, {}).get(eff_user, 0) + 1
                        )
                        if not is_inference_service:
                            ua = user_ai.setdefault(eff_user, {"cards": set(), "vramMib": 0.0, "procs": 0, "topCmd": ""})
                            ua["cards"].add(g_idx)
                            ua["vramMib"] += used_val
                            ua["procs"] += 1
                            if not ua["topCmd"]:
                                ua["topCmd"] = (container_tag or comm)[:32]
        else:
            for idx_fb, raw_ln in enumerate(gpu_lines):
                parts = [p.strip() for p in raw_ln.split(",")]
                if len(parts) < 6:
                    continue
                try:
                    g_idx = int(parts[0])
                except ValueError:
                    g_idx = idx_fb
                g_uuid = parts[1]
                uuid_to_idx[g_uuid] = g_idx
                g_name = re.sub(r"^NVIDIA\s+GeForce\s+", "", parts[2]).strip() or parts[2]
                g_name = re.sub(r"^NVIDIA\s+", "", g_name).strip() or g_name
                vu_nv = parse_opt_float(parts[4])
                vt_nv = parse_opt_float(parts[5])
                gpus.append(
                    {
                        "index": g_idx,
                        "name": g_name[:48],
                        "vendor": vendor,
                        "utilPct": parse_opt_float(parts[3]),
                        "memUsedMib": vu_nv,
                        "memTotalMib": vt_nv,
                        "vramUsedMib": vu_nv,
                        "vramTotalMib": vt_nv,
                        "tempC": parse_opt_float(parts[6]) if len(parts) > 6 else None,
                        "powerW": parse_opt_float(parts[7]) if len(parts) > 7 else None,
                        "powerLimitW": parse_opt_float(parts[8]) if len(parts) > 8 else None,
                        "activeProcs": 0,
                    }
                )

            for raw_ln in proc_lines:
                parts = [p.strip() for p in raw_ln.split(",")]
                if len(parts) < 2 or not parts[1].isdigit():
                    continue
                g_idx = uuid_to_idx.get(parts[0], 0)
                pid = int(parts[1])
                used_mib = parse_opt_float(parts[2]) if len(parts) > 2 else 0.0
                used_val = used_mib if used_mib is not None else 0.0

                raw_u, comm, args_str = pid_raw_info.get(pid, ("root", "gpu-proc", ""))
                cwd_hint, cg_hint = pid_hints.get(pid, ("", ""))
                if is_inference_service and raw_u in cleaner.shared_accounts:
                    slot_svc, slot_meta = infer_inference_slot_service(
                        cg_hint,
                        docker_by_id,
                        "",
                        comm=comm,
                        args_str=args_str,
                    )
                    if slot_meta is not None:
                        if slot_svc and g_idx not in per_gpu_service:
                            per_gpu_service[g_idx] = slot_svc
                            per_gpu_service_meta[g_idx] = slot_meta
                        eff_user, container_tag = (slot_svc or "公共推理服务"), (slot_meta.get("engine") or "inference")
                    else:
                        eff_user, container_tag = cleaner.resolve_effective_owner(
                            raw_u,
                            pid,
                            cwd_hint,
                            cg_hint,
                            args_str,
                            docker_by_id,
                            local_members,
                            node_id,
                            slurm_job_owners=slurm_job_owners,
                            uid_to_user=uid_to_user,
                        )
                else:
                    eff_user, container_tag = cleaner.resolve_effective_owner(
                        raw_u,
                        pid,
                        cwd_hint,
                        cg_hint,
                        args_str,
                        docker_by_id,
                        local_members,
                        node_id,
                        slurm_job_owners=slurm_job_owners,
                        uid_to_user=uid_to_user,
                    )
                per_gpu_procs[g_idx] = per_gpu_procs.get(g_idx, 0) + 1
                per_gpu_owners.setdefault(g_idx, {})[eff_user] = (
                    per_gpu_owners.get(g_idx, {}).get(eff_user, 0.0) + used_val
                )
                per_gpu_owner_pids.setdefault(g_idx, {})[eff_user] = (
                    per_gpu_owner_pids.get(g_idx, {}).get(eff_user, 0) + 1
                )
                m_jid = re.search(r"job_(\d+)", cg_hint or "")
                attr_src = "slurm" if m_jid else ("docker" if "docker" in (cg_hint or "") else ("cgroup" if cg_hint else "procfs"))
                prev_meta = per_gpu_owner_meta.setdefault(g_idx, {}).get(eff_user)
                if not prev_meta or (m_jid and not prev_meta.get("jobId")):
                    per_gpu_owner_meta[g_idx][eff_user] = {
                        "source": attr_src,
                        "jobId": m_jid.group(1) if m_jid else "",
                    }
                if not is_inference_service:
                    ua = user_ai.setdefault(eff_user, {"cards": set(), "vramMib": 0.0, "procs": 0, "topCmd": ""})
                    ua["cards"].add(g_idx)
                    ua["vramMib"] += used_val
                    ua["procs"] += 1
                    if not ua["topCmd"]:
                        ua["topCmd"] = (container_tag or comm)[:32]

        slurm_alloc_g_on_node = int((slurm_node_info or {}).get("allocGpus") or 0)
        node_slurm_gpu_slots = slurm_gpu_slots or {}
        occupied_non_svc_count = 0
        node_svc_slot_bindings = []
        for g in gpus:
            gi = g["index"]
            g["activeProcs"] = per_gpu_procs.get(gi, 0)
            omap = per_gpu_owners.get(gi, {})
            opids = per_gpu_owner_pids.get(gi, {})
            owner_details = []
            is_res_svc_slot = False
            if gi in per_gpu_service_meta:
                is_res_svc_slot = True
                smeta = per_gpu_service_meta[gi]
                slot_lbl = per_gpu_service.get(gi) or contract_v2.format_inference_slot_label(smeta)
                od_svc = {
                    "userId": "service",
                    "displayName": slot_lbl,
                    "vramMib": round(float(g.get("memUsedMib") or 0.0), 1),
                    "source": "service",
                    "serviceName": slot_lbl,
                }
                if smeta.get("engine"):
                    od_svc["engine"] = smeta["engine"]
                if smeta.get("model"):
                    od_svc["model"] = smeta["model"]
                if smeta.get("instance"):
                    od_svc["instance"] = smeta["instance"]
                owner_details.append(od_svc)
                node_svc_slot_bindings.append(
                    {
                        "instance": smeta.get("instance") or slot_lbl,
                        "gpuIndex": gi,
                        "engine": smeta.get("engine") or "",
                        "model": smeta.get("model") or "",
                        "port": smeta.get("port") or "",
                        "publicPort": smeta.get("public_port") or "",
                        "label": slot_lbl,
                    }
                )
            elif is_inference_service and not omap and (g["activeProcs"] > 0 or float(g.get("vramUsedMib") or 0.0) >= 1024.0):
                is_res_svc_slot = True
                slot_lbl = "公共推理服务"
                owner_details.append(
                    {
                        "userId": "service",
                        "displayName": slot_lbl,
                        "vramMib": round(float(g.get("memUsedMib") or 0.0), 1),
                        "source": "service",
                        "serviceName": slot_lbl,
                    }
                )
                node_svc_slot_bindings.append(
                    {
                        "instance": "%s-svc" % node_id,
                        "gpuIndex": gi,
                        "engine": "",
                        "model": "",
                        "port": "",
                        "publicPort": "",
                        "label": slot_lbl,
                    }
                )
            elif omap:
                ometa_map = per_gpu_owner_meta.get(gi, {})
                sorted_o = sorted(omap.items(), key=lambda kv: kv[1], reverse=True)
                for u, m in sorted_o:
                    norm_u = cleaner.normalize_username(u)
                    is_unattr = (" (" in str(u)) or (norm_u in cleaner.shared_accounts) or cleaner.is_ignored(norm_u)
                    om = ometa_map.get(u) or {}
                    od_item = {
                        "userId": str(u) if is_unattr else norm_u,
                        "displayName": str(u) if is_unattr else (cleaner.get_display_name(norm_u) or norm_u),
                        "vramMib": round(float(m), 1),
                        "source": str(om.get("source") or "procfs"),
                    }
                    if om.get("jobId"):
                        od_item["jobId"] = str(om["jobId"])
                    owner_details.append(od_item)
            has_active_pid_owner = any(
                not (
                    (" (" in str(od.get("userId", "")))
                    or (str(od.get("userId", "")) in cleaner.shared_accounts)
                    or cleaner.is_ignored(str(od.get("userId", "")))
                )
                for od in owner_details
            ) and (not is_res_svc_slot)
            slot_slurm_jobs = (node_slurm_gpu_slots.get(gi) or []) if not is_inference_service else []
            is_slurm_slot = bool(slot_slurm_jobs) and (not is_res_svc_slot)
            if is_slurm_slot:
                if not owner_details:
                    for sj in slot_slurm_jobs:
                        norm_su = cleaner.normalize_username(sj.get("userId") or "")
                        if not norm_su or cleaner.is_ignored(norm_su) or norm_su in cleaner.shared_accounts:
                            continue
                        od_slurm = {
                            "userId": norm_su,
                            "displayName": cleaner.get_display_name(norm_su) or norm_su,
                            "vramMib": round(float(g.get("memUsedMib") or 0.0), 1),
                            "source": "slurm",
                        }
                        if sj.get("jobId"):
                            od_slurm["jobId"] = str(sj["jobId"])
                        owner_details.append(od_slurm)
                        ua = user_ai.setdefault(norm_su, {"cards": set(), "vramMib": 0.0, "procs": 0, "topCmd": ""})
                        ua["cards"].add(gi)
                        if not ua["topCmd"] and sj.get("jobId"):
                            ua["topCmd"] = ("slurm:%s" % sj["jobId"])[:32]
                else:
                    sj_by_u = {
                        cleaner.normalize_username(sj.get("userId") or ""): sj.get("jobId")
                        for sj in slot_slurm_jobs
                        if sj.get("userId") and sj.get("jobId")
                    }
                    for od_existing in owner_details:
                        uid_ex = str(od_existing.get("userId") or "")
                        if not od_existing.get("jobId") and uid_ex in sj_by_u:
                            od_existing["jobId"] = str(sj_by_u[uid_ex])
                            od_existing["source"] = "slurm"

            g["ownerDetails"] = owner_details
            st_prelim = contract_v2.classify_gpu_slot_state(
                node_ok=True,
                is_resident_service_slot=is_res_svc_slot,
                util_pct=g.get("utilPct"),
                mem_used_mib=g.get("memUsedMib"),
                mem_total_mib=g.get("memTotalMib"),
                has_active_owner_pid=has_active_pid_owner,
                is_slurm_reserved_slot=is_slurm_slot,
            )
            g["state"] = st_prelim
            if st_prelim in ("active", "hold", "reserved"):
                occupied_non_svc_count += 1

        # Mark remaining free slots as 'reserved' only for unmapped Slurm allocations
        extra_reserved = max(0, slurm_alloc_g_on_node - occupied_non_svc_count) if not is_inference_service else 0
        if extra_reserved > 0:
            for g in gpus:
                if g["state"] == "free" and g["index"] not in node_slurm_gpu_slots and extra_reserved > 0:
                    g["state"] = "reserved"
                    extra_reserved -= 1

        inference_runtime = None
        if is_inference_service and node_svc_slot_bindings:
            service_summary = contract_v2.derive_node_inference_summary(node_svc_slot_bindings)
            inference_runtime = contract_v2.derive_live_api_summary(node_svc_slot_bindings)

    if temp_c is None and gpus:
        g_temps = [float(g["tempC"]) for g in gpus if isinstance(g.get("tempC"), (int, float))]
        if g_temps:
            temp_c = round(max(g_temps), 1)

    mem_used_mib = max(0.0, mem_total_mib - mem_avail_mib)
    mem_pct = round((mem_used_mib / mem_total_mib) * 100.0, 1) if mem_total_mib > 0 else 0.0
    vol_high = any(v["usedPct"] >= 94.0 for v in local_volumes)
    gpu_hot = any(isinstance(g.get("tempC"), (int, float)) and float(g["tempC"]) >= 87.0 for g in gpus)
    is_degraded = root_used_pct >= 92.0 or mem_pct >= 95.0 or vol_high or gpu_hot

    idle_cards = 0
    hold_cards = 0
    vram_used_sum = 0.0
    vram_tot_sum = 0.0
    util_sum = 0.0
    gpu_hold_obs = {}
    gpu_obs_obs = {}
    for g in gpus:
        u_val = float(g["utilPct"]) if isinstance(g.get("utilPct"), (int, float)) else 0.0
        vu_val = float(g["vramUsedMib"]) if isinstance(g.get("vramUsedMib"), (int, float)) else 0.0
        vt_val = float(g["vramTotalMib"]) if isinstance(g.get("vramTotalMib"), (int, float)) else 0.0
        vp = (vu_val / vt_val * 100.0) if vt_val > 0 else 0.0
        vram_used_sum += vu_val
        vram_tot_sum += vt_val
        util_sum += u_val
        if is_inference_service:
            continue
        omap = per_gpu_owners.get(g["index"], {}) if gpus else {}
        valid_owners = [
            cleaner.normalize_username(ou)
            for ou in omap.keys()
            if not cleaner.is_ignored(ou)
            and not cleaner.is_retired_excluded(ou)
            and cleaner.normalize_username(ou) not in cleaner.shared_accounts
            and " (" not in str(ou)
        ]
        if u_val < 15.0 and vp < 15.0:
            idle_cards += 1
        elif u_val <= 5.0 and (vp >= 15.0 or vu_val >= 2048.0):
            hold_cards += 1
            if valid_owners:
                gmodel = opl_cloud_cost.classify_gpu_model(g.get("name", ""), "", node_id)
                share = 1.0 / float(len(valid_owners))
                for hu in valid_owners:
                    key_h = (hu, gmodel)
                    gpu_hold_obs[key_h] = gpu_hold_obs.get(key_h, 0.0) + share
        if (u_val >= 15.0 or vp >= 15.0 or vu_val >= 2048.0) and valid_owners:
            gmodel = opl_cloud_cost.classify_gpu_model(g.get("name", ""), "", node_id)
            share = 1.0 / float(len(valid_owners))
            for ou in valid_owners:
                key_o = (ou, gmodel)
                gpu_obs_obs[key_o] = gpu_obs_obs.get(key_o, 0.0) + share

    if gpus:
        first_model = gpus[0]["name"]
        if is_inference_service:
            avg_util = util_sum / float(max(1, len(gpus)))
            svc_tail = (" · " + service_summary) if service_summary else ""
            summary = "%d× %s (公共推理常驻 · 平均算力 %.0f%% · 显存 %.0f/%.0fG)%s" % (
                len(gpus),
                first_model,
                avg_util,
                vram_used_sum / 1024.0,
                vram_tot_sum / 1024.0,
                svc_tail,
            )
        else:
            hold_note = (" · %d张占显存低算力" % hold_cards) if hold_cards > 0 else ""
            summary = "%d× %s (空闲 %d/%d%s · 显存 %.0f/%.0fG) · CPU %.0f%% · 内存 %.0f%%" % (
                len(gpus),
                first_model,
                idle_cards,
                len(gpus),
                hold_note,
                vram_used_sum / 1024.0,
                vram_tot_sum / 1024.0,
                cpu_pct,
                mem_pct,
            )
    else:
        slurm_tail = ""
        if slurm_node_info:
            sparts = ",".join(slurm_node_info.get("partitions") or [])
            s_alloc = int(slurm_node_info.get("allocCores") or 0)
            s_tot = int(slurm_node_info.get("totalCores") or cores)
            slurm_tail = " · Slurm(%s %d/%d核已分配)" % (sparts or "managed", s_alloc, s_tot)
        elif is_slurm_managed:
            slurm_tail = " · Slurm 统一调度"
        free_cores = max(0, int(round(cores - (cores * cpu_pct / 100.0))))
        summary = "空闲 ~%d/%d 核 · 内存余 %.0f/%.0f GiB · 根盘 %.0f%%%s" % (
            free_cores,
            cores,
            mem_avail_mib / 1024.0,
            mem_total_mib / 1024.0,
            root_used_pct,
            slurm_tail,
        )

    ssh_cmd_str = "ssh %s" % ip_addr
    node_metrics = {
        "SSH 直连": ssh_cmd_str,
        "角色": role_label,
        "CPU 负载": "%.2f / %.2f / %.2f (%d 核)" % (loads[0], loads[1], loads[2], cores),
        "内存": "%.0f / %.0f GiB (%.1f%%)" % (mem_used_mib / 1024.0, mem_total_mib / 1024.0, mem_pct),
        "根分区": "%.1f%%" % root_used_pct,
    }
    if slurm_node_info:
        sparts = ", ".join(slurm_node_info.get("partitions") or []) or "cpu"
        node_metrics["Slurm 调度"] = "%s · 已分配 %d/%d 核 (%s)" % (
            sparts,
            int(slurm_node_info.get("allocCores") or 0),
            int(slurm_node_info.get("totalCores") or cores),
            slurm_node_info.get("state") or "idle",
        )
    elif is_slurm_managed:
        node_metrics["Slurm 调度"] = "已纳管 · 支持 sbatch / srun"
    if is_inference_service and service_summary:
        node_metrics["常驻服务"] = service_summary
    for g in gpus:
        prefix = "PPU" if g.get("vendor") == "ppu" else "GPU"
        owner_tag_key = "常驻" if is_inference_service else "占用"
        od_tokens = contract_v2.format_owner_details_tokens(g.get("ownerDetails") or [])
        owners_str = (" · %s: %s" % (owner_tag_key, ", ".join(od_tokens))) if od_tokens else ""
        node_metrics["%s #%d" % (prefix, g["index"])] = "%s · 算力 %s%% · 显存 %.1f/%.1fG%s" % (
            g["name"],
            int(g["utilPct"]) if isinstance(g.get("utilPct"), (int, float)) else 0,
            (g.get("vramUsedMib") or 0.0) / 1024.0,
            (g.get("vramTotalMib") or 0.0) / 1024.0,
            owners_str,
        )

    local_node = {
        "id": node_id,
        "name": display_name,
        "category": "pve",
        "ip": ip_addr,
        "ok": True,
        "state": "degraded" if is_degraded else "operational",
        "summary": summary,
        "collectorHost": node_id,
        "metrics": node_metrics,
    }

    local_volumes = [contract_v2.enrich_storage_volume_v2(lv) for lv in local_volumes]
    mem_total_gib = round(mem_total_mib / 1024.0, 1)
    mem_used_gib = round(mem_used_mib / 1024.0, 1)
    hw_group = contract_v2.infer_hardware_group(target, len(gpus), mem_total_gib)
    pve_host = {
        "id": node_id,
        "nodeId": node_id,
        "hostName": node_id,
        "displayName": display_name,
        "hardwareGroup": hw_group,
        "roleLabel": role_label,
        "nodeMode": effective_node_mode,
        "sshCommand": ssh_cmd_str,
        "ip": ip_addr,
        "collectorHost": node_id,
        "isCollector": False,
        "ok": True,
        "state": "degraded" if is_degraded else "operational",
        "cpuCores": cores,
        "cpuCoresTotal": cores,
        "cpuUtilPct1m": cpu_pct,
        "cpuPct": cpu_pct,
        "load1": loads[0],
        "load5": loads[1],
        "load15": loads[2],
        "tempC": temp_c,
        "memoryUsedGib": mem_used_gib,
        "memoryTotalGib": mem_total_gib,
        "memoryPct": mem_pct,
        "memAvailMib": mem_avail_mib,
        "memTotalMib": mem_total_mib,
        "swapUsedGib": swap_used_gib,
        "swapTotalGib": swap_total_gib,
        "diskUsedPct": root_used_pct,
        "uptimeSec": uptime_sec,
        "gpus": gpus,
    }
    if is_inference_service and service_summary:
        pve_host["serviceSummary"] = service_summary
    if is_inference_service and inference_runtime:
        pve_host["inferenceRuntime"] = inference_runtime
    if local_volumes:
        pve_host["storageVolumes"] = local_volumes

    # O(1) ZFS per-user storage attribution:
    # 优先使用 zfs userspace -Hpo name,used 内核 dnode 记账（覆盖单顶层 ZFS 池下全部用户目录，如 gpu-tier1-01:/cache、/data，legacy-node-01..03:/data）；
    # 若环境无 ZFS_USERSPACE 段，则回退按 ZFS 子数据集名匹配（兼容旧版或单测）。
    zfs_us_text = sec.get("ZFS_USERSPACE", "").strip()
    if zfs_us_text:
        zfs_user_storage = parse_zfs_userspace_lines(zfs_us_text, node_id, cleaner, uid_to_user=uid_to_user)
        for zrec in zfs_user_storage:
            local_members.add(zrec["user"])
    else:
        zfs_user_storage = []
        for ln in sec.get("ZFS", "").splitlines():
            zparts = ln.strip().split("\t")
            if len(zparts) >= 4 and "/" in zparts[0] and zparts[1].isdigit():
                ds_name, used_b_s, _avail_b_s, zmp = zparts[:4]
                leaf = posixpath.basename(ds_name.strip())
                norm_zu = cleaner.normalize_username(leaf)
                if (
                    norm_zu in local_members
                    and norm_zu not in cleaner.shared_accounts
                    and not cleaner.is_ignored(norm_zu)
                ):
                    zgib = round(int(used_b_s) / (1024.0 ** 3), 2)
                    if zgib >= 0.05:
                        zfs_user_storage.append(
                            {
                                "user": norm_zu,
                                "label": "%s:%s" % (node_id, zmp if zmp and zmp != "-" else ds_name),
                                "usedGib": zgib,
                                "sharedKey": "zfs:%s:%s" % (node_id, ds_name),
                            }
                        )

    per_node_users = {}
    for u in set(user_proc.keys()) | set(user_ai.keys()):
        p = user_proc.get(u, {})
        a = user_ai.get(u, {})
        per_node_users[u] = {
            "cpuPct": float(p.get("cpuPct", 0.0)),
            "rssKib": int(p.get("rssKib", 0)),
            "procCount": max(int(p.get("procCount", 0)), int(a.get("procs", 0))),
            "aiCards": len(a.get("cards", set())),
            "aiVramMib": float(a.get("vramMib", 0.0)),
            "topCommand": str(a.get("topCmd") or p.get("topCommand") or ""),
        }

    return {
        "localNode": local_node,
        "pveHost": pve_host,
        "localVolumes": local_volumes,
        "users": per_node_users,
        "zfsUserStorage": zfs_user_storage,
        "discoveredMembers": local_members,
        "gpuHoldObs": gpu_hold_obs,
        "gpuObsObs": gpu_obs_obs,
        "edgeNetHubActive": (meta.get("EDGE_NET_HUB") == "active"),
    }


PUBLIC_dfs_PROJECT_DIRS = set(
    ((_CLUSTER_CFG.get("telemetry") or {}).get("publicProjectDirs"))
    or ("shared-benchmark", "public-cohort")
)
CONTAINER_dfs_TOP_DIRS = {"projects", "ext_projects", "legacy_import"}
PUBLIC_dfs_TOP_LABELS = {
    "rawdata": "原始科学数据集 (rawdata)",
    "to-archive": "待冷归档缓冲区 (to-archive)",
    "shared": "公共数据集与基座模型 (shared)",
    "legacy_backup": "历史迁移备份区 (legacy_backup)",
}
_extra_pub_lbls = _STORAGE_PROBE_CFG.get("extraPublicTopLabels")
if isinstance(_extra_pub_lbls, dict):
    for _pk, _pv in _extra_pub_lbls.items():
        if str(_pk).strip() and str(_pv).strip():
            PUBLIC_dfs_TOP_LABELS[str(_pk).strip()] = str(_pv).strip()


def parse_dfs_output(
    dfs_cfg,
    raw_text,
    cleaner,
    vol_id="vol-shared-pool2p",
    default_mount="/pool/pool2p",
    known_members=None,
):
    sec = split_sections(raw_text)
    vol = None
    user_storage = {}
    user_quotas = {}
    public_items = []
    _pools_map = _CLUSTER_CFG.get("storagePools") or {}
    _matched_pid = next((pid for pid in _pools_map if pid in str(vol_id)), "")
    if not _matched_pid:
        _matched_pid = str(vol_id).replace("vol-shared-", "").replace("vol-", "") or "pool2p"
    pool_tag = _matched_pid
    _pspec = _pools_map.get(pool_tag) if isinstance(_pools_map.get(pool_tag), dict) else {}
    pool_disp = str(_pspec.get("shortTitle") or dfs_cfg.get("shortTitle") or re.sub(r"\s*\([^)]*\)", "", str(dfs_cfg.get("label") or "")).strip() or pool_tag)
    client_mount = str(dfs_cfg.get("clientMount") or default_mount)

    df_line = (sec.get("DF", "") or "").strip().splitlines()
    if df_line:
        parts = df_line[-1].split()
        if len(parts) >= 5 and parts[1].isdigit() and parts[2].isdigit():
            tot_gib = round(int(parts[1]) / (1024.0 * 1024.0), 1)
            used_gib = round(int(parts[2]) / (1024.0 * 1024.0), 1)
            if tot_gib > 0:
                vol = attach_pool_policy(
                    {
                        "id": vol_id,
                        "mount": client_mount,
                        "label": dfs_cfg.get("label") or vol_id,
                        "usedGib": used_gib,
                        "totalGib": tot_gib,
                        "usedPct": round((used_gib / tot_gib) * 100.0, 1),
                        "hostName": "共享存储池",
                        "sharedKey": dfs_cfg.get("sharedKey") or vol_id,
                    },
                    dfs_cfg,
                )

    top_rows = []
    sub_rows = []
    quota_rows = []
    for ln in (sec.get("RBYTES", "") or "").splitlines():
        if "|" not in ln:
            continue
        parts = [p.strip() for p in ln.strip().split("|")]
        if len(parts) == 2:
            top_rows.append((parts[0], parts[1]))
        elif len(parts) == 3 and parts[0] == "TOP":
            top_rows.append((parts[1], parts[2]))
        elif len(parts) == 4 and parts[0] == "SUB":
            sub_rows.append((parts[1], parts[2], parts[3]))
        elif len(parts) == 4 and parts[0] == "QUOTA":
            quota_rows.append((parts[1], parts[2], parts[3]))

    for subroot, dname, qb_s in quota_rows:
        if not dname or not qb_s.isdigit():
            continue
        q_gib = round(int(qb_s) / (1024.0 ** 3), 2)
        if q_gib <= 0.0:
            continue
        norm_u = cleaner.normalize_username(dname)
        if (
            dname in PUBLIC_dfs_PROJECT_DIRS
            or dname in cleaner.ignored_dfs_dirs
            or cleaner.is_ignored(norm_u)
            or cleaner.is_retired_excluded(norm_u)
            or norm_u in cleaner.shared_accounts
        ):
            continue
        user_quotas[norm_u] = max(user_quotas.get(norm_u, 0.0), q_gib)

    sub_attributed_by_top = {}
    for subroot, dname, rb_s in sub_rows:
        if not dname or not rb_s.isdigit():
            continue
        gib = round(int(rb_s) / (1024.0 ** 3), 2)
        if gib < 0.05:
            continue
        norm_u = cleaner.normalize_username(dname)
        top_parent = subroot.split("/", 1)[0]

        if subroot in ("projects", "ext_projects"):
            if dname in PUBLIC_dfs_PROJECT_DIRS:
                public_items.append(
                    {
                        "id": "%s:%s/%s" % (pool_tag, subroot, dname),
                        "pool": pool_tag,
                        "label": "%s · %s/%s" % (pool_disp, subroot, dname),
                        "usedGib": gib,
                    }
                )
                continue
            if cleaner.is_retired_excluded(norm_u):
                public_items.append(
                    {
                        "id": "%s:%s/%s" % (pool_tag, subroot, dname),
                        "pool": pool_tag,
                        "label": "%s · %s/%s (退场隔离·待归档整理)" % (pool_disp, subroot, dname),
                        "usedGib": gib,
                    }
                )
                continue
            if (
                dname in cleaner.ignored_dfs_dirs
                or cleaner.is_ignored(norm_u)
                or norm_u in cleaner.shared_accounts
            ):
                continue
            user_storage[norm_u] = user_storage.get(norm_u, 0.0) + gib
            continue

        if dname in cleaner.ignored_dfs_dirs or cleaner.is_ignored(norm_u) or norm_u in cleaner.shared_accounts:
            continue
        if cleaner.is_retired_excluded(norm_u):
            public_items.append(
                {
                    "id": "%s:%s/%s" % (pool_tag, subroot, dname),
                    "pool": pool_tag,
                    "label": "%s · %s/%s (退场隔离·待归档整理)" % (pool_disp, subroot, dname),
                    "usedGib": gib,
                }
            )
            sub_attributed_by_top[top_parent] = sub_attributed_by_top.get(top_parent, 0.0) + gib
            continue
        if known_members is not None and norm_u not in known_members:
            continue
        user_storage[norm_u] = user_storage.get(norm_u, 0.0) + gib
        sub_attributed_by_top[top_parent] = sub_attributed_by_top.get(top_parent, 0.0) + gib

    for dname, rb_s in top_rows:
        if not dname or not rb_s.isdigit():
            continue
        gib = round(int(rb_s) / (1024.0 ** 3), 2)
        if gib < 0.05 or dname in CONTAINER_dfs_TOP_DIRS:
            continue
        if dname in PUBLIC_dfs_TOP_LABELS or dname in cleaner.ignored_dfs_dirs:
            net_gib = round(max(0.0, gib - sub_attributed_by_top.get(dname, 0.0)), 2)
            if net_gib >= 0.05:
                lbl = PUBLIC_dfs_TOP_LABELS.get(dname, dname)
                public_items.append(
                    {
                        "id": "%s:%s" % (pool_tag, dname),
                        "pool": pool_tag,
                        "label": "%s · %s" % (pool_disp, lbl),
                        "usedGib": net_gib,
                    }
                )
            continue
        norm_u = cleaner.normalize_username(dname)
        if cleaner.is_retired_excluded(norm_u):
            public_items.append(
                {
                    "id": "%s:%s" % (pool_tag, dname),
                    "pool": pool_tag,
                    "label": "%s · %s (退场隔离·待归档整理)" % (pool_disp, dname),
                    "usedGib": gib,
                }
            )
            continue
        if cleaner.is_ignored(norm_u) or norm_u in cleaner.shared_accounts:
            continue
        user_storage[norm_u] = user_storage.get(norm_u, 0.0) + gib

    return vol, user_storage, public_items, user_quotas


def parse_simple_df_volume(vol_id, mount_label, display_label, shared_key, raw_text, cfg_obj=None):
    lines = [l.strip() for l in (raw_text or "").splitlines() if l.strip()]
    if not lines:
        return None
    parts = lines[-1].split()
    if len(parts) >= 5 and parts[1].isdigit() and parts[2].isdigit():
        tot_gib = round(int(parts[1]) / (1024.0 * 1024.0), 1)
        used_gib = round(int(parts[2]) / (1024.0 * 1024.0), 1)
        if tot_gib > 0:
            return attach_pool_policy(
                {
                    "id": vol_id,
                    "mount": mount_label,
                    "label": display_label,
                    "usedGib": used_gib,
                    "totalGib": tot_gib,
                    "usedPct": round((used_gib / tot_gib) * 100.0, 1),
                    "hostName": "共享存储池",
                    "sharedKey": shared_key,
                },
                cfg_obj,
            )
    return None


def parse_zfs_pool_summary(zcfg, raw_text, cleaner=None):
    sec = split_sections(raw_text)
    tot_bytes = 0
    used_bytes = 0
    degraded_pools = []
    for ln in (sec.get("ZPOOL", "") or "").splitlines():
        parts = ln.strip().split("\t")
        if len(parts) >= 5 and parts[4].strip().upper() not in ("ONLINE", ""):
            degraded_pools.append("%s:%s" % (parts[0].strip(), parts[4].strip()))
    for ln in (sec.get("ZFS_TOP", "") or "").splitlines():
        parts = ln.strip().split("\t")
        if len(parts) >= 4 and "/" not in parts[0] and parts[1].isdigit() and parts[2].isdigit():
            u_b = int(parts[1])
            a_b = int(parts[2])
            used_bytes += u_b
            tot_bytes += u_b + a_b
    if tot_bytes <= 0:
        for ln in (sec.get("ZPOOL", "") or "").splitlines():
            parts = ln.strip().split("\t")
            if len(parts) >= 4 and parts[1].isdigit() and parts[2].isdigit():
                tot_bytes += int(parts[1])
                used_bytes += int(parts[2])
    zfs_users = (
        parse_zfs_userspace_lines(sec.get("ZFS_USERSPACE", ""), zcfg["id"], cleaner)
        if cleaner is not None
        else []
    )
    if tot_bytes <= 0:
        return None, zfs_users
    tot_gib = round(tot_bytes / (1024.0 ** 3), 1)
    used_gib = round(used_bytes / (1024.0 ** 3), 1)
    base_label = zcfg.get("label") or zcfg["id"]
    if degraded_pools:
        base_label = "%s [%s]" % (base_label, ",".join(degraded_pools))
    vol = attach_pool_policy(
        {
            "id": "vol-%s" % zcfg["id"],
            "mount": str(zcfg.get("clientMount") or zcfg["id"]),
            "label": base_label,
            "usedGib": used_gib,
            "totalGib": tot_gib,
            "usedPct": round((used_gib / tot_gib) * 100.0, 1),
            "hostName": zcfg["id"],
            "sharedKey": "zfs:%s" % zcfg["id"],
            "hasDegradedPool": bool(degraded_pools),
        },
        zcfg,
    )
    return vol, zfs_users


def load_local_storage_cache(cache_path, max_age_sec=86400):
    if not cache_path or not os.path.isfile(cache_path):
        return []
    try:
        with open(cache_path, "r", encoding="utf-8") as f:
            data = json.load(f)
        ts = float(data.get("updatedEpoch") or 0.0)
        if ts <= 0.0 or (time.time() - ts) > max_age_sec:
            return []
        entries = data.get("entries")
        return entries if isinstance(entries, list) else []
    except Exception:
        return []


def refresh_local_storage_cache(cfg, cleaner, args):
    """Refreshes per-user local <20 TiB ext4/xfs scratch cache asynchronously (outside 2-min real-time loop)."""
    use_direct_ip = args.direct_ip or detect_is_in_cluster_lan()
    enabled_targets = [t for t in cfg.get("computeTargets", []) if t.get("enabled", True)]
    if args.only:
        allow = set(x.strip() for x in args.only.split(",") if x.strip())
        enabled_targets = [t for t in enabled_targets if t["id"] in allow]

    known_members = (
        set(cleaner.aliases.keys())
        | set(cleaner.aliases.values())
        | set(cleaner.dormant_users)
    )

    def scan_one_node(t):
        cmd = build_ssh_cmd(t, use_direct_ip, identity_file=args.identity_file, connect_timeout=args.ssh_timeout)
        try:
            rc, out, err = run_text_cmd(cmd, timeout=360.0, stdin_text=REMOTE_LOCAL_USER_STORAGE_SH)
            if rc != 0:
                return {"target": t, "ok": False, "error": (err or ("rc=%d" % rc))[:80]}
            return {"target": t, "ok": True, "raw_out": out}
        except Exception as e:
            return {"target": t, "ok": False, "error": str(e)[:80]}

    with concurrent.futures.ThreadPoolExecutor(max_workers=min(8, max(1, len(enabled_targets)))) as ex:
        raw_results = list(ex.map(scan_one_node, enabled_targets))

    for rr in raw_results:
        if rr.get("ok"):
            sec_pw = split_sections(rr["raw_out"]).get("PASSWD", "")
            for ln in sec_pw.splitlines():
                parts = ln.split("|")
                if parts and parts[0].strip():
                    norm = cleaner.normalize_username(parts[0].strip())
                    if not cleaner.is_ignored(norm) and norm not in cleaner.shared_accounts:
                        known_members.add(norm)

    entries = []
    for rr in raw_results:
        if not rr.get("ok"):
            continue
        node_id = rr["target"]["id"]
        sec_dirs = split_sections(rr["raw_out"]).get("LOCAL_DIRS", "")
        for ln in sec_dirs.splitlines():
            parts = ln.strip().split("|")
            if len(parts) != 4 or not parts[3].isdigit():
                continue
            vol_tag, base_dir, raw_name, kb_s = parts
            norm_u = cleaner.normalize_username(raw_name)
            if (
                not norm_u
                or norm_u not in known_members
                or norm_u in cleaner.shared_accounts
                or cleaner.is_ignored(norm_u)
                or norm_u in cleaner.ignored_dfs_dirs
            ):
                continue
            gib = round(int(kb_s) / (1024.0 * 1024.0), 2)
            if gib < 0.05:
                continue
            entries.append(
                {
                    "nodeId": node_id,
                    "user": norm_u,
                    "label": "%s:%s" % (node_id, vol_tag),
                    "usedGib": gib,
                    "sharedKey": "local:%s:%s:%s" % (node_id, base_dir, raw_name),
                }
            )

    now_iso = dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")
    cache_obj = {
        "updatedAt": now_iso,
        "updatedEpoch": round(time.time(), 1),
        "entryCount": len(entries),
        "entries": entries,
    }
    cache_path = args.local_storage_cache
    if cache_path:
        atomic_write_text(cache_path, json.dumps(cache_obj, ensure_ascii=False, indent=2) + "\n")
        maybe_sync_file_to_ha_peer(cache_path)
    sys.stderr.write(
        "[collect-compute-status] Refreshed local <20TiB scratch user cache: %d entries -> %s\n"
        % (len(entries), cache_path or "(stdout)")
    )
    return cache_obj


def _collapse_user_storage_items(raw_items):
    """Deduplicates by sharedKey and merges multiple dirs on the same volume label into one crisp entry."""
    seen_keys = set()
    by_label = {}
    key_by_label = {}
    tier_by_label = {}
    for item in raw_items or []:
        skey = item.get("sharedKey")
        if skey:
            if skey in seen_keys:
                continue
            seen_keys.add(skey)
        lbl = str(item.get("label") or "存储卷")
        gib = float(item.get("usedGib") or 0.0)
        if gib < 0.05:
            continue
        by_label[lbl] = by_label.get(lbl, 0.0) + gib
        if skey and lbl not in key_by_label:
            key_by_label[lbl] = skey
        skey_s = str(skey or "")
        tier = item.get("tier") or (
            "local"
            if (
                skey_s.startswith("local:")
                or (skey_s.startswith("zfs_us:") and not skey_s.startswith("zfs_us:stor-cold"))
                or (skey_s.startswith("zfs:") and not skey_s.startswith("zfs:stor-cold"))
            )
            else "shared"
        )
        if lbl not in tier_by_label or tier == "local":
            tier_by_label[lbl] = tier

    collapsed = []
    for lbl, gib in sorted(by_label.items(), key=lambda kv: kv[1], reverse=True):
        rec = {
            "label": lbl,
            "usedGib": round(gib, 2),
            "tier": tier_by_label.get(lbl, "shared"),
        }
        if lbl in key_by_label:
            rec["sharedKey"] = key_by_label[lbl]
        collapsed.append(rec)
    return collapsed


def _parse_iso_utc_epoch(now_iso):
    s = str(now_iso or "").strip()
    if s:
        try:
            return dt.datetime.strptime(s[:19], "%Y-%m-%dT%H:%M:%S").replace(tzinfo=dt.timezone.utc).timestamp()
        except Exception:
            pass
    return time.time()


def _build_role_tag(uname, tier, cleaner):
    if PI_USERNAME and uname == PI_USERNAME:
        return "PI"
    if uname in cleaner.dormant_users:
        return "休眠待归档"
    if tier == "admin":
        return "联合管理员" if PI_USERNAME else "管理员"
    if tier == "internal":
        return "组内成员"
    if tier == "collab_trusted":
        return "联合课题"
    if tier == "collab_ext":
        return "非本组课题"
    return ""


def aggregate_cluster_payload(
    cfg,
    cleaner,
    node_results,
    shared_volumes,
    pool2p_user_storage,
    now_iso,
    pool1p_user_storage=None,
    extra_user_storage_items=None,
    foundation_services=None,
    storage_scanned=True,
    public_dfs_items=None,
    sacct_text=None,
    ledger_db_path=None,
    record_metering=False,
    rates_cfg=None,
    now_epoch=None,
    pool2p_user_quotas=None,
    pool1p_user_quotas=None,
    gateway_linked_users=None,
    slurm_data=None,
    include_legacy_cost=False,
    storage_domain=None,
    scheduler_domain=None,
    attribution_source="direct_ssh",
):
    local_nodes = (
        [
            {
                "id": str((_CLUSTER_CFG.get("telemetry") or {}).get("coreSwitchId") or "sw-core-01"),
                "name": "机房 25GbE 核心交换网关",
                "category": "gateway",
                "ip": CORE_SW_25G_IP,
                "ok": True,
                "state": "operational",
                "summary": "科研计算与存储高速平面",
                "metrics": {"网络平面": LAN_CIDR_LABEL or CORE_SW_25G_IP},
            }
        ]
        if CORE_SW_25G_IP
        else []
    )
    for svc_node in foundation_services or []:
        local_nodes.append(svc_node)
    pve_hosts = []
    all_volumes = []

    for v in shared_volumes:
        v_state = "degraded" if (v["usedPct"] >= 90.0 or v.get("hasDegradedPool")) else "operational"
        clean_vol = contract_v2.enrich_storage_volume_v2(dict((k, val) for k, val in v.items() if k != "hasDegradedPool"))
        all_volumes.append(clean_vol)
        metrics_map = {
            "总容量": "%.2f TiB" % (clean_vol["totalGib"] / 1024.0),
            "剩余可用": "%.2f TiB" % (max(0.0, clean_vol["totalGib"] - clean_vol["usedGib"]) / 1024.0),
            "使用率": "%.1f%%" % clean_vol["usedPct"],
        }
        if clean_vol.get("guidance"):
            metrics_map["准入指引"] = clean_vol["guidance"]
        local_nodes.append(
            {
                "id": clean_vol["id"],
                "name": clean_vol["label"],
                "category": "nas",
                "ip": next(
                    (str(pv.get("ip")) for pk, pv in (cfg.get("storageTargets") or {}).items() if isinstance(pv, dict) and pk in clean_vol["id"] and pv.get("ip")),
                    "存储专网",
                ),
                "ok": True,
                "state": v_state,
                "summary": "余 %.1f / %.1f TiB (已用 %.1f%%)" % (
                    max(0.0, clean_vol["totalGib"] - clean_vol["usedGib"]) / 1024.0,
                    clean_vol["totalGib"] / 1024.0,
                    clean_vol["usedPct"],
                ),
                "metrics": metrics_map,
            }
        )

    def ensure_user_rec(u_map, uname):
        return u_map.setdefault(
            uname,
            {
                "cpuPct": 0.0,
                "rssKib": 0,
                "aiCardCount": 0,
                "aiVramMib": 0.0,
                "procCount": 0,
                "activeHosts": [],
                "hostUsage": {},
                "bestScore": -1.0,
                "topCommand": "",
                "storageBreakdown": [],
            },
        )

    user_agg = {}

    for item in node_results:
        if not item["ok"]:
            t = item["target"]
            local_nodes.append(
                {
                    "id": t["id"],
                    "name": t.get("displayName") or t["id"],
                    "category": "pve",
                    "ip": t["ip"],
                    "ok": False,
                    "state": "outage",
                    "summary": "采集超时或不可达：%s" % item["error"],
                }
            )
            pve_hosts.append(
                {
                    "id": t["id"],
                    "nodeId": t["id"],
                    "hostName": t["id"],
                    "displayName": t.get("displayName") or t["id"],
                    "hardwareGroup": contract_v2.infer_hardware_group(t, 0, 0.0),
                    "roleLabel": t.get("roleLabel") or "科研计算节点",
                    "nodeMode": t.get("nodeMode") or "interactive",
                    "sshCommand": "ssh %s" % t["ip"],
                    "ip": t["ip"],
                    "collectorHost": t["id"],
                    "isCollector": False,
                    "ok": False,
                    "state": "outage",
                    "cpuCores": int(t.get("cpuCores") or 0),
                    "cpuCoresTotal": int(t.get("cpuCores") or 0),
                    "cpuUtilPct1m": 0.0,
                    "cpuPct": 0.0,
                    "load1": 0.0,
                    "load5": 0.0,
                    "load15": 0.0,
                    "memoryUsedGib": 0.0,
                    "memoryTotalGib": 0.0,
                    "memoryPct": 0.0,
                    "memAvailMib": 0.0,
                    "memTotalMib": 0.0,
                    "swapUsedGib": 0.0,
                    "swapTotalGib": 0.0,
                    "diskUsedPct": 0.0,
                    "gpus": [],
                }
            )
            continue

        parsed = item["parsed"]
        local_nodes.append(parsed["localNode"])
        pve_hosts.append(parsed["pveHost"])
        all_volumes.extend(parsed["localVolumes"])
        node_id = item["target"]["id"]

        for zitem in parsed.get("zfsUserStorage") or []:
            zu = cleaner.normalize_username(zitem.get("user") or "")
            if not zu or cleaner.is_ignored(zu) or cleaner.is_retired_excluded(zu) or zu in cleaner.shared_accounts:
                continue
            zrec = ensure_user_rec(user_agg, zu)
            zrec["storageBreakdown"].append(
                {
                    "label": zitem["label"],
                    "usedGib": zitem["usedGib"],
                    "sharedKey": zitem["sharedKey"],
                    "tier": "local",
                }
            )

        for uname, ustat in parsed["users"].items():
            norm_u = cleaner.normalize_username(uname)
            if not norm_u or cleaner.is_ignored(norm_u) or cleaner.is_retired_excluded(norm_u) or norm_u in cleaner.shared_accounts:
                continue
            rec = ensure_user_rec(user_agg, norm_u)
            rec["cpuPct"] += ustat["cpuPct"]
            rec["rssKib"] += ustat["rssKib"]
            rec["aiCardCount"] += ustat["aiCards"]
            rec["aiVramMib"] += ustat["aiVramMib"]
            rec["procCount"] += ustat["procCount"]
            if (
                ustat["aiCards"] > 0
                or ustat["aiVramMib"] > 0
                or ustat["cpuPct"] >= 5.0
                or ustat["rssKib"] >= 209715
            ):
                if node_id not in rec["activeHosts"]:
                    rec["activeHosts"].append(node_id)
            cpu_c = round(ustat["cpuPct"] / 100.0, 2)
            mem_g = round(ustat["rssKib"] / (1024.0 * 1024.0), 2)
            gpu_c = int(ustat.get("aiCards") or 0)
            gpu_v = round(float(ustat.get("aiVramMib") or 0.0), 1)
            p_cnt = int(ustat.get("procCount") or 0)
            t_cmd = str(ustat.get("topCommand") or "")
            if cpu_c >= 0.05 or mem_g >= 0.2 or gpu_c > 0 or gpu_v >= 64.0:
                prev_hu = rec["hostUsage"].get(node_id)
                if prev_hu:
                    prev_hu["cpuCores"] = round(prev_hu["cpuCores"] + cpu_c, 2)
                    prev_hu["memGib"] = round(prev_hu["memGib"] + mem_g, 2)
                    prev_hu["gpuCards"] = int(prev_hu.get("gpuCards", 0) + gpu_c)
                    prev_hu["gpuVramMib"] = round(prev_hu.get("gpuVramMib", 0.0) + gpu_v, 1)
                    prev_hu["procCount"] = int(prev_hu.get("procCount", 0) + p_cnt)
                    if t_cmd and not prev_hu.get("topCommand"):
                        prev_hu["topCommand"] = t_cmd
                else:
                    rec["hostUsage"][node_id] = {
                        "cpuCores": cpu_c,
                        "memGib": mem_g,
                        "gpuCards": gpu_c,
                        "gpuVramMib": gpu_v,
                        "procCount": p_cnt,
                        "topCommand": t_cmd,
                        "source": str(ustat.get("source") or attribution_source),
                    }
            score = ustat["aiVramMib"] * 10.0 + ustat["cpuPct"]
            if ustat["topCommand"] and score > rec["bestScore"]:
                rec["bestScore"] = score
                rec["topCommand"] = ustat["topCommand"]

    _st_targets = cfg.get("storageTargets") or {}
    _warm_keys = sorted(
        [pk for pk, pv in _st_targets.items() if pk not in ("zfsPools", "dellArchiveGroup") and isinstance(pv, dict)],
        key=lambda k: (0 if "2" in k else 1, k),
    )
    _k_sec = _warm_keys[0] if _warm_keys else "pool2p"
    _k_pri = _warm_keys[1] if len(_warm_keys) > 1 else "pool1p"
    _t_sec = _st_targets.get(_k_sec) if isinstance(_st_targets.get(_k_sec), dict) else {}
    _t_pri = _st_targets.get(_k_pri) if isinstance(_st_targets.get(_k_pri), dict) else {}
    pool2p_label = str(_t_sec.get("label") or _k_sec)
    pool1p_label = str(_t_pri.get("label") or _k_pri)
    _sec_skey = str(_t_sec.get("sharedKey") or f"shared:{_k_sec}")
    _pri_skey = str(_t_pri.get("sharedKey") or f"shared:{_k_pri}")
    pool2p_q_map = dict(pool2p_user_quotas or {})
    pool1p_q_map = dict(pool1p_user_quotas or {})
    for _pk, _plbl, _pskey, _ustor, _uquot in (
        (_k_sec, pool2p_label, _sec_skey, pool2p_user_storage or {}, pool2p_q_map),
        (_k_pri, pool1p_label, _pri_skey, pool1p_user_storage or {}, pool1p_q_map),
    ):
        for uname, gib in _ustor.items():
            norm_u = cleaner.normalize_username(uname)
            if not norm_u or cleaner.is_ignored(norm_u) or cleaner.is_retired_excluded(norm_u) or norm_u in cleaner.shared_accounts:
                continue
            rec = ensure_user_rec(user_agg, norm_u)
            b_item = {
                "label": _plbl,
                "usedGib": round(gib, 2),
                "sharedKey": "%s:%s" % (_pskey, norm_u),
                "tier": "shared",
            }
            if norm_u in _uquot and _uquot[norm_u] > 0.0:
                b_item["quotaGib"] = round(float(_uquot[norm_u]), 2)
            rec["storageBreakdown"].append(b_item)

    for s_extra in extra_user_storage_items or []:
        norm_eu = cleaner.normalize_username(s_extra.get("user") or "")
        if (
            not norm_eu
            or cleaner.is_ignored(norm_eu)
            or cleaner.is_retired_excluded(norm_eu)
            or norm_eu in cleaner.shared_accounts
        ):
            continue
        skey_e = str(s_extra.get("sharedKey") or ("extra:%s:%s" % (s_extra["label"], norm_eu)))
        tier_e = "local" if (s_extra.get("nodeId") or skey_e.startswith("local:")) else "shared"
        rec = ensure_user_rec(user_agg, norm_eu)
        rec["storageBreakdown"].append(
            {
                "label": s_extra["label"],
                "usedGib": round(float(s_extra["usedGib"]), 2),
                "sharedKey": skey_e,
                "tier": tier_e,
            }
        )

    user_collapsed_storage = {}
    user_storage_split = {}
    for uname, rec in user_agg.items():
        s_items = _collapse_user_storage_items(rec["storageBreakdown"])
        user_collapsed_storage[uname] = s_items
        sh_g = round(sum(float(x["usedGib"]) for x in s_items if x.get("tier") != "local"), 2)
        lo_g = round(sum(float(x["usedGib"]) for x in s_items if x.get("tier") == "local"), 2)
        if sh_g > 0.0 or lo_g > 0.0:
            user_storage_split[uname] = (sh_g, lo_g)

    gpu_hold_obs = {}
    gpu_observed_obs = {}
    for item in node_results:
        if not item.get("ok"):
            continue
        for hk, hv in (item["parsed"].get("gpuHoldObs") or {}).items():
            gpu_hold_obs[hk] = gpu_hold_obs.get(hk, 0.0) + float(hv)
        for ok_k, ov in (item["parsed"].get("gpuObsObs") or {}).items():
            gpu_observed_obs[ok_k] = gpu_observed_obs.get(ok_k, 0.0) + float(ov)

    eff_now_epoch = float(now_epoch) if now_epoch is not None else _parse_iso_utc_epoch(now_iso)
    win_keys = ("7d", "month", "30d", "all")
    cloud_cost = None
    windows_map = {}
    billed_users = set()
    if include_legacy_cost:
        cloud_cost = opl_cloud_cost.compute_cloud_cost_report(
            now_epoch=eff_now_epoch,
            user_storage_split=user_storage_split,
            sacct_text=sacct_text,
            ledger_db_path=ledger_db_path,
            rates=rates_cfg,
            aliases=cleaner.aliases,
            excluded_users=cleaner.cost_excluded_users,
            public_dfs_items=public_dfs_items,
            shared_volumes=all_volumes,
            pve_hosts=pve_hosts,
            gpu_hold_observations=gpu_hold_obs,
            gpu_observed_observations=gpu_observed_obs,
            record_db=bool(record_metering and ledger_db_path),
            gateway_linked_users=gateway_linked_users,
        )
        windows_map = cloud_cost.get("windows") or {}
        for wk in win_keys:
            by_u_map = (windows_map.get(wk) or {}).get("byUser") or {}
            billed_users.update(by_u_map.keys())

    all_candidate_users = sorted(set(user_agg.keys()) | billed_users)
    user_resources = []
    for uname in all_candidate_users:
        if (
            not uname
            or cleaner.is_ignored(uname)
            or cleaner.is_retired_excluded(uname)
            or cleaner.is_ops_viewer_only(uname)
            or uname in cleaner.shared_accounts
        ):
            continue
        rec = user_agg.get(uname) or {
            "cpuPct": 0.0,
            "rssKib": 0,
            "aiCardCount": 0,
            "aiVramMib": 0.0,
            "procCount": 0,
            "activeHosts": [],
            "bestScore": -1.0,
            "topCommand": "",
        }
        cpu_cores = round(rec["cpuPct"] / 100.0, 2)
        mem_gib = round(rec["rssKib"] / (1024.0 * 1024.0), 2)
        ai_vram_gib = round(rec["aiVramMib"] / 1024.0, 2)
        s_items = user_collapsed_storage.get(uname) or []
        has_storage = len(s_items) > 0
        if has_storage:
            storage_gib = round(sum(x["usedGib"] for x in s_items), 2)
        elif storage_scanned:
            storage_gib = 0.0
        else:
            storage_gib = None

        billing_by_win = {}
        has_nonzero_billing = False
        for wk in win_keys:
            ub = ((windows_map.get(wk) or {}).get("byUser") or {}).get(uname)
            if ub:
                billing_by_win[wk] = ub
                if (
                    (ub.get("totalYuan") or 0.0) > 0.0
                    or (ub.get("storageMonthlyYuan") or 0.0) > 0.0
                    or (ub.get("tokenRequests") or 0) > 0
                ):
                    has_nonzero_billing = True

        if (
            rec["aiCardCount"] == 0
            and ai_vram_gib == 0
            and cpu_cores < 0.05
            and mem_gib < 0.2
            and not has_storage
            and not has_nonzero_billing
        ):
            continue

        tier = cleaner.get_tier(uname)
        display_u = cleaner.format_display_user(uname)
        display_name = cleaner.get_display_name(uname) or uname
        entry = {
            "userKey": uname,
            "account": uname,
            "user": display_u,
            "userId": uname,
            "displayName": display_name,
            "tier": tier,
            "isDormant": uname in cleaner.dormant_users,
            "roleTag": _build_role_tag(uname, tier, cleaner),
            "cpuCoresUsed": cpu_cores,
            "cpuPct": round(rec["cpuPct"], 1),
            "memUsedGib": mem_gib,
            "gpuCards": rec["aiCardCount"],
            "aiCardCount": rec["aiCardCount"],
            "gpuVramGib": ai_vram_gib,
            "aiVramUsedGib": ai_vram_gib,
            "storageUsedGib": storage_gib,
            "procCount": rec["procCount"],
            "activeHosts": rec["activeHosts"],
            "hostUsage": rec.get("hostUsage") or {},
        }
        if include_legacy_cost:
            entry["billing"] = billing_by_win
        if s_items:
            entry["storageBreakdown"] = s_items
        # Attach highest-utilization dfs pool quota (or highest quota if 0 used)
        quota_candidates = []
        for pool_k, pool_lbl, pool_stor, pool_q in (
            (_k_sec, pool2p_label, pool2p_user_storage or {}, pool2p_q_map),
            (_k_pri, pool1p_label, pool1p_user_storage or {}, pool1p_q_map),
        ):
            q_val = float(pool_q.get(uname) or 0.0)
            if q_val > 0.0:
                u_val_s = float(pool_stor.get(uname) or 0.0)
                pct_val = round(min(999.0, (u_val_s / q_val) * 100.0), 1)
                quota_candidates.append((pct_val, q_val, pool_k, pool_lbl, u_val_s))
        if quota_candidates:
            quota_candidates.sort(key=lambda x: (x[0], x[1]), reverse=True)
            best_pct, best_q, best_pool, best_lbl, best_used = quota_candidates[0]
            entry["storageQuota"] = {
                "pool": best_pool,
                "label": best_lbl,
                "usedGib": round(best_used, 2),
                "quotaGib": round(best_q, 2),
                "usedPct": best_pct,
            }
            entry["storageQuotaGib"] = round(best_q, 2)
            entry["storageQuotaPct"] = best_pct
        if rec["topCommand"]:
            entry["topCommand"] = rec["topCommand"]
        user_resources.append(entry)

    user_resources.sort(
        key=lambda r: (
            ((r.get("billing") or {}).get("7d") or {}).get("totalYuan") or 0.0,
            ((r.get("billing") or {}).get("7d") or {}).get("storageMonthlyYuan") or 0.0,
            r["aiVramUsedGib"],
            r["aiCardCount"],
            r["cpuCoresUsed"],
            r["storageUsedGib"] or 0.0,
            r["memUsedGib"],
        ),
        reverse=True,
    )

    online_cnt = sum(1 for n in local_nodes if n["ok"])
    site_state = (
        "operational"
        if online_cnt == len(local_nodes)
        else ("outage" if online_cnt <= 1 else "degraded")
    )

    local_short_host = socket.gethostname().split(".")[0] or (CTRL_HOSTS[0] if CTRL_HOSTS else "ctrl-01")
    raw_cfg_collector = str(cfg.get("collectorHost") or _CTRL_CFG.get("collectorHostLabel") or "").strip()
    active_collector = (
        local_short_host
        if raw_cfg_collector in ("", "auto")
        else raw_cfg_collector
    )

    nodes_by_id = dict((h["nodeId"], h) for h in pve_hosts)
    scheduler_v2 = contract_v2.build_scheduler_v2(slurm_data, cfg.get("computeTargets") or [], nodes_by_id)
    sched_nodes_map = scheduler_v2.get("nodes") or {}
    for h in pve_hosts:
        nid = h["nodeId"]
        h["scheduler"] = sched_nodes_map.get(
            nid,
            {
                "managed": False,
                "state": "unmanaged",
                "partitions": [],
                "primaryPartition": None,
                "allocCores": 0,
                "idleCores": int(h.get("cpuCores") or 0) if h.get("ok") else 0,
                "downCores": 0 if h.get("ok") else int(h.get("cpuCores") or 0),
                "totalCores": int(h.get("cpuCores") or 0),
                "allocMemGib": 0.0,
                "totalMemGib": float(h.get("memoryTotalGib") or 0.0),
                "allocGpus": 0,
                "idleGpus": len(h.get("gpus") or []) if h.get("ok") else 0,
                "downGpus": 0 if h.get("ok") else len(h.get("gpus") or []),
                "totalGpus": len(h.get("gpus") or []),
                "runningJobs": 0,
            },
        )

    hardware_groups_v2 = contract_v2.build_hardware_groups_v2(pve_hosts)

    online_hosts = sum(1 for h in pve_hosts if h.get("ok"))
    if not pve_hosts:
        compute_dom = contract_v2.build_domain_status("unavailable", now_iso, eff_now_epoch, "no_compute_targets")
    elif online_hosts == 0:
        compute_dom = contract_v2.build_domain_status("unavailable", now_iso, eff_now_epoch, "all_compute_nodes_unreachable")
    elif online_hosts < len(pve_hosts):
        compute_dom = contract_v2.build_domain_status("degraded", now_iso, eff_now_epoch, "partial_node_outage")
    else:
        compute_dom = contract_v2.build_domain_status("ok", now_iso, eff_now_epoch)

    if scheduler_domain is not None:
        sched_dom = scheduler_domain
    elif scheduler_v2.get("ok"):
        sched_dom = contract_v2.build_domain_status(
            "ok" if scheduler_v2.get("state") == "operational" else "degraded",
            now_iso,
            eff_now_epoch,
        )
    else:
        sched_dom = contract_v2.build_domain_status("unavailable", None, eff_now_epoch, "slurm_unavailable")

    if storage_domain is not None:
        stor_dom = storage_domain
    elif storage_scanned:
        stor_dom = contract_v2.build_domain_status("ok", now_iso, eff_now_epoch, stale_after_sec=1200)
    else:
        stor_dom = contract_v2.build_domain_status("unavailable", None, eff_now_epoch, "storage_skipped", stale_after_sec=1200)

    out_payload = {
        "schemaVersion": 2,
        "collectorHost": active_collector,
        "collectedAt": now_iso,
        "clusterName": cfg.get("siteName") or _BRAND_CFG.get("orgName") or "OPL Research Cluster",
        "derivedState": site_state,
        "domains": {
            "compute": compute_dom,
            "scheduler": sched_dom,
            "storage": stor_dom,
        },
        "scheduler": scheduler_v2,
        "hardwareGroups": hardware_groups_v2,
        "nodes": pve_hosts,
        "foundationServices": list(foundation_services or []),
        "storageVolumes": all_volumes,
        "userResources": user_resources,
    }
    if include_legacy_cost and cloud_cost is not None:
        out_payload["cloudCost"] = cloud_cost
    return out_payload


def run_live_collection(cfg, cleaner, args):
    in_cluster_lan = detect_is_in_cluster_lan()
    use_direct_ip = args.direct_ip or in_cluster_lan
    enabled_targets = [t for t in cfg.get("computeTargets", []) if t.get("enabled", True)]
    if args.only:
        allow = set(x.strip() for x in args.only.split(",") if x.strip())
        enabled_targets = [t for t in enabled_targets if t["id"] in allow]

    known_members = (
        set(cleaner.aliases.keys())
        | set(cleaner.aliases.values())
        | set(cleaner.dormant_users)
    )

    now_dt = dt.datetime.now(dt.timezone.utc)
    now_epoch = now_dt.timestamp()
    now_iso = now_dt.replace(microsecond=0).isoformat().replace("+00:00", "Z")

    shared_volumes = []
    pool2p_user_storage = {}
    pool1p_user_storage = {}
    pool2p_user_quotas = {}
    pool1p_user_quotas = {}
    extra_user_storage = []
    public_dfs_items = []
    storage_domain = contract_v2.build_domain_status("unavailable", None, now_epoch, "storage_skipped", stale_after_sec=1200)

    if not args.skip_storage:
        sf_path = getattr(args, "storage_facts_file", "") or DEFAULT_STORAGE_FACTS_PATH
        sf_obj = None
        for cand_sf in (sf_path, FALLBACK_STORAGE_FACTS_PATH):
            if cand_sf and os.path.isfile(cand_sf):
                try:
                    with open(cand_sf, "r", encoding="utf-8") as sff:
                        loaded = json.load(sff)
                    if isinstance(loaded, dict):
                        sf_obj = loaded
                        break
                except Exception:
                    pass
        if sf_obj:
            shared_volumes = [contract_v2.enrich_storage_volume_v2(v) for v in (sf_obj.get("sharedVolumes") or [])]
            _st_keys = sorted(
                [pk for pk, pv in (cfg.get("storageTargets") or {}).items() if pk not in ("zfsPools", "dellArchiveGroup") and isinstance(pv, dict)],
                key=lambda k: (0 if "2" in k else 1, k),
            )
            _ks2 = _st_keys[0] if _st_keys else "pool2p"
            _ks1 = _st_keys[1] if len(_st_keys) > 1 else "pool1p"
            pool1p_user_storage.update(sf_obj.get(f"{_ks1}UserStorage") or {})
            pool2p_user_storage.update(sf_obj.get(f"{_ks2}UserStorage") or {})
            pool1p_user_quotas.update(sf_obj.get(f"{_ks1}UserQuotas") or {})
            pool2p_user_quotas.update(sf_obj.get(f"{_ks2}UserQuotas") or {})
            extra_user_storage.extend(sf_obj.get("extraUserStorage") or [])
            public_dfs_items.extend(sf_obj.get("publicIcfsItems") or [])
            sf_ts = sf_obj.get("collectedAt")
            sf_ep = contract_v2.parse_iso_utc_epoch(sf_ts)
            sf_age = max(0, int(round(now_epoch - sf_ep))) if sf_ep is not None else None
            sf_raw_st = str(sf_obj.get("status") or "ok")
            if sf_raw_st == "unavailable":
                storage_domain = contract_v2.build_domain_status("unavailable", sf_ts, now_epoch, "storage_probe_failed", stale_after_sec=1200)
            elif sf_age is not None and sf_age > 900:
                storage_domain = contract_v2.build_domain_status("stale", sf_ts, now_epoch, "storage_facts_stale", stale_after_sec=1200)
            else:
                storage_domain = contract_v2.build_domain_status(
                    "degraded" if sf_raw_st == "degraded" else "ok",
                    sf_ts,
                    now_epoch,
                    stale_after_sec=1200,
                )
        else:
            extra_user_storage.extend(load_local_storage_cache(args.local_storage_cache))
            storage_domain = contract_v2.build_domain_status("unavailable", None, now_epoch, "storage_facts_missing", stale_after_sec=1200)

    for stor_u in (
        set(pool1p_user_storage.keys())
        | set(pool2p_user_storage.keys())
        | set(x.get("user", "") for x in extra_user_storage)
    ):
        if stor_u and not cleaner.is_ignored(stor_u) and stor_u not in cleaner.shared_accounts:
            known_members.add(stor_u)

    force_direct_ssh = bool(getattr(args, "direct_ssh", False)) or (getattr(args, "source", "auto") == "direct-ssh")
    prom_url = str(getattr(args, "prom_url", "") or opl_prom_projection.DEFAULT_PROM_URL).strip()
    used_prometheus = False
    attr_source = "direct_ssh"

    if not force_direct_ssh and (in_cluster_lan or getattr(args, "source", "auto") == "prometheus" or getattr(args, "prom_url", "")):
        try:
            with concurrent.futures.ThreadPoolExecutor(max_workers=2) as ex:
                fut_prom = ex.submit(opl_prom_projection.fetch_all_prom_vectors, prom_url)
                fut_slurm = ex.submit(collect_cluster_slurm_and_control, in_cluster_lan)
                vectors = fut_prom.result()
                slurm_data, dbd_ok, ipa_ok = fut_slurm.result()

            if not (slurm_data.get("nodes") or {}):
                slurm_data = opl_prom_projection.reconstruct_slurm_from_prom(vectors)
                if not dbd_ok:
                    dbd_vec = vectors.get("slurm_dbd_up") or []
                    dbd_ok = bool(dbd_vec and float(dbd_vec[0]["value"][1]) >= 0.5)

            uid_map = opl_prom_projection.build_uid_directory(
                getattr(args, "accounts_config", None) or DEFAULT_ACCOUNTS_PATH,
                cleaner=cleaner,
            )
            node_results, edge_ok, attr_source = opl_prom_projection.build_nodes_from_prometheus(
                targets=enabled_targets,
                vectors=vectors,
                cleaner=cleaner,
                uid_map=uid_map,
                slurm_data=slurm_data,
            )
            used_prometheus = True
        except Exception as exc:
            if getattr(args, "source", "auto") == "prometheus":
                raise
            sys.stderr.write(
                "[collect-compute-status] WARN: Prometheus projection (%s) failed (%s); falling back to --direct-ssh\n"
                % (prom_url, str(exc)[:120])
            )

    if not used_prometheus:
        def probe_compute_raw(t):
            cmd = build_ssh_cmd(t, use_direct_ip, identity_file=args.identity_file, connect_timeout=args.ssh_timeout)
            try:
                rc, out, err = run_text_cmd(cmd, timeout=args.ssh_timeout + 12, stdin_text=REMOTE_COMPUTE_PROBE_SH)
                if rc != 0 or "===SECTION:META===" not in out:
                    msg = (err.strip().splitlines()[-1] if err.strip() else ("rc=%d" % rc))[:80]
                    return {"target": t, "ok": False, "error": msg}
                return {"target": t, "ok": True, "raw_out": out}
            except Exception as e:
                return {"target": t, "ok": False, "error": str(e)[:80]}

        total_tasks = len(enabled_targets) + 1
        max_pool = min(18, max(4, total_tasks))
        with concurrent.futures.ThreadPoolExecutor(max_workers=max_pool) as ex:
            fut_nodes = [ex.submit(probe_compute_raw, t) for t in enabled_targets]
            fut_slurm = ex.submit(collect_cluster_slurm_and_control, in_cluster_lan)
            raw_node_results = [f.result() for f in fut_nodes]
            slurm_data, dbd_ok, ipa_ok = fut_slurm.result()

        slurm_nodes_map = slurm_data.get("nodes") or {}
        edge_ok = False
        edge_probed = False
        for rnr in raw_node_results:
            if rnr.get("target", {}).get("id") == EDGE_HOST:
                edge_probed = True
                if rnr.get("ok"):
                    sec_meta = split_sections(rnr["raw_out"]).get("META", "")
                    edge_ok = ("EDGE_NET_HUB=active" in sec_meta) or ("EDGE_NET_HUB=" not in sec_meta)
                break
        if in_cluster_lan and not args.only and not edge_probed:
            edge_t = next((t for t in cfg.get("computeTargets", []) if t["id"] == EDGE_HOST), None)
            if edge_t:
                try:
                    ecmd = build_ssh_cmd(edge_t, use_direct_ip, identity_file=args.identity_file, connect_timeout=5)
                    erc, eout, _ = run_text_cmd(ecmd, timeout=6.0, stdin_text="systemctl is-active opl-net-hub 2>/dev/null || echo ok")
                    edge_ok = (erc == 0) and ("active" in eout or "ok" in eout)
                except Exception:
                    pass

        for rnr in raw_node_results:
            if rnr.get("ok"):
                sec_pw = split_sections(rnr["raw_out"]).get("PASSWD", "")
                for ln in sec_pw.splitlines():
                    parts = ln.split("|")
                    if parts and parts[0].strip():
                        norm = cleaner.normalize_username(parts[0].strip())
                        if not cleaner.is_ignored(norm) and norm not in cleaner.shared_accounts:
                            known_members.add(norm)

        node_results = []
        for rnr in raw_node_results:
            if not rnr.get("ok"):
                node_results.append(rnr)
            else:
                nid = rnr["target"]["id"]
                parsed = parse_compute_node_output(
                    rnr["target"],
                    rnr["raw_out"],
                    cleaner,
                    known_members,
                    slurm_node_info=slurm_nodes_map.get(nid),
                    slurm_job_owners=slurm_data.get("jobOwners"),
                    slurm_gpu_slots=(slurm_data.get("gpuSlotOwners") or {}).get(nid),
                )
                node_results.append({"target": rnr["target"], "ok": True, "parsed": parsed})

    foundation_services = (
        build_foundation_service_nodes(cfg, slurm_data, dbd_ok, ipa_ok, edge_ok, node_results)
        if not args.only
        else []
    )

    with_legacy_cost = bool(getattr(args, "with_legacy_cost", False))
    rates_cfg = opl_cloud_cost.load_rates(getattr(args, "rates_config", None) or DEFAULT_RATES_PATH) if with_legacy_cost else None
    ledger_db = (
        None
        if (not with_legacy_cost or getattr(args, "no_metering_db", False))
        else (getattr(args, "metering_db", "") or DEFAULT_METERING_DB)
    )
    identity_map = (
        opl_cloud_cost.load_identity_map(getattr(args, "identity_map", None) or DEFAULT_IDENTITY_MAP_PATH)
        if with_legacy_cost
        else None
    )
    return aggregate_cluster_payload(
        cfg,
        cleaner,
        node_results,
        shared_volumes,
        pool2p_user_storage,
        now_iso,
        pool1p_user_storage=pool1p_user_storage,
        extra_user_storage_items=extra_user_storage,
        foundation_services=foundation_services,
        storage_scanned=(storage_domain.get("status") in ("ok", "degraded", "stale")),
        public_dfs_items=public_dfs_items,
        sacct_text=None,
        ledger_db_path=ledger_db,
        record_metering=False,
        rates_cfg=rates_cfg,
        now_epoch=now_epoch,
        pool2p_user_quotas=pool2p_user_quotas,
        pool1p_user_quotas=pool1p_user_quotas,
        gateway_linked_users=set(identity_map.values()) if identity_map else None,
        slurm_data=slurm_data,
        include_legacy_cost=with_legacy_cost,
        storage_domain=storage_domain,
        attribution_source=attr_source,
    )


def run_self_test(cfg, cleaner):
    """Offline deterministic test verifying synthetic cluster baseline, inference auto-discovery, Slurm parser, Contract v2 & Prom projection."""
    assert isinstance(cfg, dict) and cleaner is not None
    cfg = {
        "siteName": "OPL Demo Cluster",
        "collectorHost": "ctrl-01",
        "computeTargets": [
            {"id": "edge-01", "sshAlias": "edge-01", "ip": "192.0.2.11", "user": "opsadmin", "nodeMode": "edge", "displayName": "Edge 01", "roleLabel": "OOD Gateway", "enabled": False, "hardwareGroup": "edge"},
            {"id": "gpu-node-01", "sshAlias": "gpu-node-01", "ip": "192.0.2.12", "user": "opsadmin", "nodeMode": "gpu", "displayName": "GPU 01", "roleLabel": "8x GPU Worker", "enabled": True, "hardwareGroup": "gpu"},
            {"id": "gpu-node-02", "sshAlias": "gpu-node-02", "ip": "192.0.2.13", "user": "opsadmin", "nodeMode": "inference_service", "displayName": "GPU 02", "roleLabel": "8x GPU Worker", "enabled": True, "hardwareGroup": "gpu"},
            {"id": "cpu-node-01", "sshAlias": "cpu-node-01", "ip": "192.0.2.14", "user": "opsadmin", "nodeMode": "cpu", "displayName": "CPU 01", "roleLabel": "CPU Worker", "enabled": True, "hardwareGroup": "cpu"},
        ],
        "storageTargets": {
            "pool2p": {"id": "pool2p", "sshAlias": "stor-01", "ip": "192.0.2.15", "user": "opsadmin", "useSudo": True, "mountRel": "pool2p", "clientMount": "/pool/pool2p", "label": "Pool-2P", "sharedKey": "pool2p", "poolRole": "hot_project", "guidance": "Shared project datasets", "readOnly": False},
            "zfsPools": [{"id": "archive-z01", "sshAlias": "stor-01", "ip": "192.0.2.15", "user": "opsadmin", "clientMount": "/pool/archive-z01", "label": "Archive-Z01", "poolRole": "cold_archive", "guidance": "Cold archive", "readOnly": True}],
        },
    }
    cleaner = AccountCleaner(
        {
            "canonicalAliases": {"alice_old": "alice", "bob_legacy": "bob"},
            "userDisplayNames": {"admin01": "Alex Admin", "alice": "Alice Example", "bob": "Bob Sample", "carol": "Carol Demo"},
            "ignoredSystemUsers": ["nobody", "slurm", "munge", "daemon"],
            "sharedLoginAccounts": ["root", "install", "test"],
        },
        user_tiers={"admin01": "admin", "alice": "internal", "bob": "collab_trusted", "carol": "collab_ext"},
    )
    enabled_ids = [t["id"] for t in cfg.get("computeTargets", []) if t.get("enabled", True)]
    assert len(enabled_ids) == 3 and "gpu-node-01" in enabled_ids and "cpu-node-01" in enabled_ids

    slurm_parsed = parse_slurm_status(
        "cpu-node-01|cpu*|mix|32/64/0/96\ngpu-node-01|gpu-a100|mix|16/112/0/128\n",
        "101|cpu|ext_job|carol|RUNNING|32|collab_ext|cpu-node-01\n"
        "6265|cpu|bc-bam-demo|admin01|RUNNING|16|ops_bg|cpu-node-01|6190_14\n",
    )
    assert slurm_parsed["summary"]["nodeCount"] == 2 and slurm_parsed["summary"]["totalCores"] == 224
    assert slurm_parsed["summary"]["preemptibleJobs"] >= 1, slurm_parsed["summary"]
    assert slurm_parsed["jobOwners"].get("101") == "carol"
    assert slurm_parsed["jobOwners"].get("6265") == "admin01"

    t_cpu = next(t for t in cfg["computeTargets"] if t["id"] == "cpu-node-01")
    sample_cpu_slurm = "\n".join([
        "===SECTION:META===",
        "HOSTNAME=cpu-node-01",
        "CORES=96",
        "LOADAVG=24.00,18.00,12.00",
        "UPTIME=86400",
        "MEM_KIB=268435456,240000000",
        "===SECTION:LOCAL_DF===",
        "/dev/sda2|ext4|200000000|12000000|188000000|/",
        "===SECTION:PASSWD===",
        "admin01|2000|/home/admin01",
        "alice|2001|/home/alice",
        "===SECTION:DOCKER===",
        "===SECTION:GPU===",
        "===SECTION:PS===",
        "root 25438 0.1 8192 sudo sudo -n /usr/local/sbin/opl-compress-worker",
        "root 25672 178.0 1048576 samtools view -C -@ 16 in.bam",
        "===SECTION:PID_HINTS===",
        "25438||0::/system.slice/cpu-node-01_slurmstepd.scope/job_6265/step_batch/user/task_0",
        "25672||0::/system.slice/cpu-node-01_slurmstepd.scope/job_6265/step_batch/user/task_0",
    ])
    p_cpu = parse_compute_node_output(t_cpu, sample_cpu_slurm, cleaner, {"admin01", "alice"}, slurm_job_owners=slurm_parsed["jobOwners"])
    assert "admin01" in p_cpu["users"] and abs(p_cpu["users"]["admin01"]["cpuPct"] - 178.1) < 0.2
    assert p_cpu["users"]["admin01"]["topCommand"] == "samtools"

    known = {"admin01", "alice", "bob", "carol"}
    assert cleaner.extract_member_from_path("/scratch/jobs/alice/tmp_run", known) == "alice"
    assert cleaner.extract_member_from_path("/scratch/bob/dataset", known) == "bob"

    t_gpu1 = next(t for t in cfg["computeTargets"] if t["id"] == "gpu-node-01")
    t_gpu2 = next(t for t in cfg["computeTargets"] if t["id"] == "gpu-node-02")

    # Verify inference service auto-discovery (vLLM)
    sample_infer = "\n".join([
        "===SECTION:META===",
        "HOSTNAME=gpu-node-02",
        "CORES=128",
        "LOADAVG=8.40,7.20,6.10",
        "UPTIME=864000",
        "MEM_KIB=536870912,400000000",
        "TEMP_MC=34000",
        "===SECTION:LOCAL_DF===",
        "/dev/nvme0n1p2|ext4|1900000000|380000000|1520000000|/",
        "===SECTION:PASSWD===",
        "alice|2001|/home/alice",
        "===SECTION:DOCKER===",
        "a1b2c3d4e5f60000000000000000000000000000000000000000000000000000|/llmv1-prod-n0|<no value>|<no value>|<no value>|/workspace|/scratch/models;",
        "===SECTION:GPU===",
        "VENDOR=nvidia",
        "0, GPU-uuid-0, NVIDIA RTX PRO 6000 Blackwell, 2, 88500, 98304, 34, 68",
        "---GPU_PROCS---",
        "GPU-uuid-0, 4100, 88000",
        "===SECTION:PS===",
        "root 4100 35.0 33554432 python3 /usr/bin/python3 -m vllm.entrypoints.openai.api_server",
        "===SECTION:PID_HINTS===",
        "4100|/workspace|0::/system.slice/docker-a1b2c3d4e5f60000000000000000000000000000000000000000000000000000.scope",
    ])
    p_infer = parse_compute_node_output(t_gpu2, sample_infer, cleaner, known)
    assert p_infer["pveHost"]["nodeMode"] == "inference_service"

    # Verify training + low-util hold detection + ZFS userspace + Docker owner resolution on gpu-node-01
    sample_gpu1 = "\n".join([
        "===SECTION:META===",
        "HOSTNAME=gpu-node-01",
        "CORES=128",
        "LOADAVG=32.00,28.00,25.00",
        "UPTIME=1728000",
        "MEM_KIB=1073741824,671088640",
        "===SECTION:LOCAL_DF===",
        "/dev/sda2|ext4|460324864|110477968|349846896|/",
        "===SECTION:ZFS_USERSPACE===",
        "cache|/cache|alice|536870912000",
        "===SECTION:PASSWD===",
        "alice|2001|/home/alice",
        "bob|2002|/home/bob",
        "bob_legacy|2050|/home/bob_legacy",
        "===SECTION:DOCKER===",
        "c3d4e5f600000000000000000000000000000000000000000000000000000002|/train-bob|<no value>|<no value>|<no value>|/workspace|/home/bob/exp;",
        "===SECTION:GPU===",
        "VENDOR=nvidia",
        "0, GPU-a100-0, NVIDIA A100-SXM4-80GB, 95, 72000, 81920, 68, 340",
        "1, GPU-a100-1, NVIDIA A100-SXM4-80GB, 1, 24000, 81920, 41, 45",
        "2, GPU-a100-2, NVIDIA A100-SXM4-80GB, 88, 64000, 81920, 65, 310",
        "---GPU_PROCS---",
        "GPU-a100-0, 8801, 71000",
        "GPU-a100-1, 8802, 23500",
        "GPU-a100-2, 8803, 63000",
        "===SECTION:PS===",
        "alice 8801 800.0 67108864 python3 train.py",
        "alice 8802 0.5 4194304 python3 -m ipykernel_launcher",
        "root 8803 420.0 33554432 python3 finetune.py",
        "bob_legacy 9102 600.0 16777216 python3 align.py",
        "===SECTION:PID_HINTS===",
        "8803|/workspace|0::/system.slice/docker-c3d4e5f600000000000000000000000000000000000000000000000000000002.scope",
    ])
    p_gpu1 = parse_compute_node_output(t_gpu1, sample_gpu1, cleaner, known)
    assert ("alice", "a100") in p_gpu1["gpuObsObs"] and p_gpu1["gpuObsObs"][("alice", "a100")] == 2.0
    assert "占显存低算力" in p_gpu1["localNode"]["summary"]

    # Verify DFS rbytes & quota parsing without private directory names
    sample_dfs = "\n".join([
        "===SECTION:DF===",
        "dfs-fuse 1953136214016 953136214016 1000000000000 49% /pool/pool2p",
        "===SECTION:RBYTES===",
        "TOP|shared|214748364800",
        "SUB|projects|alice|53687091200",
        "QUOTA|projects|alice|1099511627776",
        "SUB|projects|shared-benchmark|107374182400",
        "SUB|ext_projects|carol|107374182400",
        "QUOTA|ext_projects|carol|549755813888",
    ])
    dfs_vol, dfs_users, dfs_public, dfs_quotas = parse_dfs_output(
        cfg["storageTargets"]["pool2p"], sample_dfs, cleaner, known_members=known
    )
    assert abs(dfs_quotas["alice"] - 1024.0) < 0.05
    assert "shared-benchmark" not in dfs_users

    sample_zfs_arch = "\n".join([
        "===SECTION:ZPOOL===",
        "archive_z01\t122000000000000\t3000000000\t121997000000000\tONLINE",
        "===SECTION:ZFS_TOP===",
        "archive_z01\t3221225472\t119185342464000\t/pool/archive-z01",
        "===SECTION:ZFS_USERSPACE===",
        "archive_z01|/pool/archive-z01|alice_old|21474836480",
    ])
    z_vol, z_arch_users = parse_zfs_pool_summary(cfg["storageTargets"]["zfsPools"][0], sample_zfs_arch, cleaner=cleaner)

    # Verify Contract v2 Live Snapshot Conservation, >4000 PID Slurm sudo attribution & Fault Isolation
    sinfo_v2 = "\n".join([
        "cpu-node-01|cpu*|mix|48/48/0/96|(null)|768000",
        "gpu-node-01|gpu|mix|32/96/0/128|gpu:a100:8(S:0-1)|1024000",
        "gpu-node-02|gpu|idle|0/128/0/128|gpu:rtx3090:8(S:0-1)|512000",
        "gpu-node-01|gpu-a100|mix|32/96/0/128|gpu:a100:8(S:0-1)|1024000",
        "gpu-node-02|gpu-dev|idle|0/128/0/128|gpu:rtx3090:8(S:0-1)|512000",
    ])
    squeue_v2 = "\n".join([
        "9001|cpu|sudo_sim|bob|RUNNING|48|normal|cpu-node-01|9001|N/A|None",
        "9002|gpu-a100|train_llm|alice|RUNNING|32|normal|gpu-node-01|9002|gres/gpu:a100:2|None",
        "9003|cpu|pending_res|alice|PENDING|16|normal||9003|N/A|Resources",
        "9004|cpu|pending_dep|alice|PENDING|16|normal||9004|N/A|Dependency",
        "9005|cpu|pending_hold|alice|PENDING|16|normal||9005|N/A|JobHeldUser",
        "9006|cpu|pending_qos|carol|PENDING|32|normal||9006|N/A|QOSMaxCpuPerUserLimit",
    ])
    slurm_v2 = parse_slurm_status(sinfo_v2, squeue_v2)
    assert slurm_v2["summary"]["totalCores"] == 96, slurm_v2["summary"]
    assert slurm_v2["summary"]["pendingJobs"] == 2, slurm_v2["summary"]
    assert slurm_v2["summary"]["userThrottledJobs"] == 1, slurm_v2["summary"]

    sudo_ps_lines = ["root 55001 400.0 2097152 python3 python3 sudo_pipeline.py"]
    sudo_pid_hints = [f"{10000 + i}|/tmp|0::/system.slice/worker.service" for i in range(4200)]
    sudo_pid_hints.append("55001|/tmp|0::/system.slice/slurmstepd.scope/job_9001/step_0")
    raw_cpu_sudo = (
        "===SECTION:META===\nHOSTNAME=cpu-node-01\nCORES=96\nLOADAVG=48.0,32.0,16.0\n"
        "CPU_STAT_1=1000,0,200,2800,0,0,0,0\nCPU_STAT_2=1500,0,300,3200,0,0,0,0\n"
        "MEM_KIB=786432000,600000000\nSWAP_KIB=8388608,8388608\nUPTIME=100000\n"
        "===SECTION:PS===\n" + "\n".join(sudo_ps_lines) + "\n"
        "===SECTION:PID_HINTS===\n" + "\n".join(sudo_pid_hints) + "\n"
    )
    p_cpu_sudo = parse_compute_node_output(
        t_cpu, raw_cpu_sudo, cleaner, known,
        slurm_node_info=slurm_v2["nodes"]["cpu-node-01"],
        slurm_job_owners=slurm_v2["jobOwners"],
    )
    assert "bob" in p_cpu_sudo["users"] and abs(p_cpu_sudo["pveHost"]["cpuUtilPct1m"] - 60.0) < 0.2

    v2_node_results = []
    for t in [x for x in cfg["computeTargets"] if x.get("enabled", True)]:
        tid = t["id"]
        if tid == "gpu-node-01":
            v2_node_results.append({"target": t, "ok": True, "parsed": p_gpu1})
        elif tid == "gpu-node-02":
            v2_node_results.append({"target": t, "ok": True, "parsed": p_infer})
        elif tid == "cpu-node-01":
            v2_node_results.append({"target": t, "ok": True, "parsed": p_cpu_sudo})
        else:
            raw_stub = f"===SECTION:META===\nHOSTNAME={tid}\nCORES=64\nLOADAVG=2.0,2.0,2.0\nMEM_KIB=536870912,400000000\nUPTIME=86400\n"
            v2_node_results.append({"target": t, "ok": True, "parsed": parse_compute_node_output(t, raw_stub, cleaner, known)})

    v2_payload = aggregate_cluster_payload(
        cfg, cleaner, v2_node_results, [dfs_vol, z_vol], dfs_users,
        "2026-12-28T00:00:00Z", extra_user_storage_items=z_arch_users,
        storage_scanned=True, slurm_data=slurm_v2, include_legacy_cost=False,
    )
    contract_v2.validate_compute_snapshot_v2(v2_payload)
    assert "cloudCost" not in v2_payload
    assert v2_payload["scheduler"]["summary"]["totalCores"] == 96 and v2_payload["scheduler"]["summary"]["allClusterCores"] == 352

    v2_no_stor = aggregate_cluster_payload(
        cfg, cleaner, v2_node_results, [], {}, "2026-12-28T00:00:00Z",
        storage_scanned=False, slurm_data=slurm_v2, include_legacy_cost=False,
        storage_domain=contract_v2.build_domain_status("unavailable", None, 1797897600.0, "storage_facts_missing", stale_after_sec=1200),
    )
    contract_v2.validate_compute_snapshot_v2(v2_no_stor)
    assert v2_no_stor["domains"]["compute"]["status"] == "ok"
    assert v2_no_stor["domains"]["scheduler"]["status"] == "ok"
    assert v2_no_stor["domains"]["storage"]["status"] == "unavailable"

    # Verify Prometheus projection & 10m GPU hold debounce on synthetic gpu-node-01
    ts_m = 1797920000.0
    enabled_t_list = [x for x in cfg["computeTargets"] if x.get("enabled", True)]
    mock_vecs = {
        "up": [{"metric": {"node": t["id"]}, "value": [ts_m, "1"]} for t in enabled_t_list] + [{"metric": {"node": "edge-01"}, "value": [ts_m, "1"]}],
        "cores": [{"metric": {"node": t["id"]}, "value": [ts_m, "128" if "gpu" in t["id"] else "96"]} for t in enabled_t_list],
        "cpu_util_1m": [{"metric": {"node": t["id"]}, "value": [ts_m, "12.5" if t["id"] == "cpu-node-01" else "8.0"]} for t in enabled_t_list],
        "load1": [{"metric": {"node": t["id"]}, "value": [ts_m, "180.0" if t["id"] == "cpu-node-01" else "4.0"]} for t in enabled_t_list],
        "load5": [{"metric": {"node": t["id"]}, "value": [ts_m, "10.0"]} for t in enabled_t_list],
        "load15": [{"metric": {"node": t["id"]}, "value": [ts_m, "8.0"]} for t in enabled_t_list],
        "mem_total": [{"metric": {"node": t["id"]}, "value": [ts_m, str(512 * 1024 ** 3)]} for t in enabled_t_list],
        "mem_avail": [{"metric": {"node": t["id"]}, "value": [ts_m, str(384 * 1024 ** 3)]} for t in enabled_t_list],
        "fs_size": [{"metric": {"node": t["id"], "device": "/dev/sda2", "mountpoint": "/"}, "value": [ts_m, str(400 * 1024 ** 3)]} for t in enabled_t_list],
        "fs_avail": [{"metric": {"node": t["id"], "device": "/dev/sda2", "mountpoint": "/"}, "value": [ts_m, str(300 * 1024 ** 3)]} for t in enabled_t_list],
        "cgroup_ver": [{"metric": {"node": t["id"]}, "value": [ts_m, "2"]} for t in enabled_t_list],
        "infer_active": [{"metric": {"node": "gpu-node-02"}, "value": [ts_m, "1"]}],
        "cgroup_cpu_cores": [{"metric": {"node": "cpu-node-01", "kind": "slurm", "jobid": "9001", "uid": "0", "container": ""}, "value": [ts_m, "32.0"]}],
        "cgroup_mem": [{"metric": {"node": "cpu-node-01", "kind": "slurm", "jobid": "9001", "uid": "0", "container": ""}, "value": [ts_m, str(24 * 1024 ** 3)]}],
        "cgroup_procs": [{"metric": {"node": "cpu-node-01", "kind": "slurm", "jobid": "9001", "uid": "0", "container": ""}, "value": [ts_m, "16"]}],
        "gpu_info": [{"metric": {"node": "gpu-node-01", "gpu": str(gi), "vendor": "nvidia", "model": "A100-SXM4-80GB"}, "value": [ts_m, "1"]} for gi in range(3)],
        "gpu_util": [{"metric": {"node": "gpu-node-01", "gpu": str(gi)}, "value": [ts_m, "0.01"]} for gi in range(3)],
        "gpu_util_10m": [
            {"metric": {"node": "gpu-node-01", "gpu": "0"}, "value": [ts_m, "0.62"]},
            {"metric": {"node": "gpu-node-01", "gpu": "1"}, "value": [ts_m, "0.01"]},
            {"metric": {"node": "gpu-node-01", "gpu": "2"}, "value": [ts_m, "0.018"]},
        ],
        "gpu_mem_used": [{"metric": {"node": "gpu-node-01", "gpu": str(gi)}, "value": [ts_m, str(24000 * 1024 * 1024)]} for gi in range(3)],
        "gpu_mem_total": [{"metric": {"node": "gpu-node-01", "gpu": str(gi)}, "value": [ts_m, str(81920 * 1024 * 1024)]} for gi in range(3)],
        "gpu_mem_min_10m": [
            {"metric": {"node": "gpu-node-01", "gpu": "0"}, "value": [ts_m, str(24000 * 1024 * 1024)]},
            {"metric": {"node": "gpu-node-01", "gpu": "1"}, "value": [ts_m, str(16 * 1024 * 1024)]},
            {"metric": {"node": "gpu-node-01", "gpu": "2"}, "value": [ts_m, str(24000 * 1024 * 1024)]},
        ],
        "gpu_mem_samples_10m": [{"metric": {"node": "gpu-node-01", "gpu": str(gi)}, "value": [ts_m, "20"]} for gi in range(3)],
        "gpu_proc_mem": [
            {"metric": {"node": "gpu-node-01", "gpu": "0", "kind": "slurm", "jobid": "9002", "uid": "2001", "container": ""}, "value": [ts_m, str(24000 * 1024 * 1024)]},
            {"metric": {"node": "gpu-node-01", "gpu": "1", "kind": "user", "jobid": "", "uid": "2001", "container": ""}, "value": [ts_m, str(24000 * 1024 * 1024)]},
            {"metric": {"node": "gpu-node-01", "gpu": "2", "kind": "user", "jobid": "", "uid": "2002", "container": ""}, "value": [ts_m, str(24000 * 1024 * 1024)]},
        ],
    }
    uid_dir_mock = {"2000": "admin01", "2001": "alice", "2002": "bob", "2003": "carol"}
    prom_nodes, prom_edge_ok, prom_attr_src = opl_prom_projection.build_nodes_from_prometheus(
        targets=[x for x in cfg["computeTargets"] if x.get("enabled", True)],
        vectors=mock_vecs,
        cleaner=cleaner,
        uid_map=uid_dir_mock,
        slurm_data=slurm_v2,
        allow_nss_lookup=False,
    )
    assert prom_edge_ok is True and prom_attr_src == "cgroup_v2"
    prom_v2 = aggregate_cluster_payload(
        cfg, cleaner, prom_nodes, [], {}, "2026-12-28T00:00:00Z",
        storage_scanned=False, slurm_data=slurm_v2, include_legacy_cost=False,
    )
    contract_v2.validate_compute_snapshot_v2(prom_v2)
    gn1_v2 = next(n for n in prom_v2["nodes"] if n["nodeId"] == "gpu-node-01")
    gn1_states = [g.get("usageState") or g.get("state") for g in gn1_v2["gpus"]]
    assert gn1_states == ["active", "active", "hold"], gn1_v2["gpus"]

    # Four-tier storage capacityState decoupling & dynamic non-cross-pool guidance assertions
    demo_bio_cfg = {
        "poolRole": "bio_active",
        "missionTag": "Bio & Multi-Omics Primary",
        "missionSummary": "Dedicated multi-omics workspace.",
        "readOnly": False,
    }
    v_bio_ok = contract_v2.enrich_storage_volume_v2(
        attach_pool_policy({"id": "vol-bio-demo", "mount": "/pool/bio-demo", "usedGib": 651.0, "totalGib": 1000.0, "usedPct": 65.1}, demo_bio_cfg)
    )
    v_bio_elev = contract_v2.enrich_storage_volume_v2(
        attach_pool_policy({"id": "vol-bio-demo", "mount": "/pool/bio-demo", "usedGib": 780.0, "totalGib": 1000.0, "usedPct": 78.0}, demo_bio_cfg)
    )
    v_bio_hw = contract_v2.enrich_storage_volume_v2(
        attach_pool_policy({"id": "vol-bio-demo", "mount": "/pool/bio-demo", "usedGib": 860.0, "totalGib": 1000.0, "usedPct": 86.0}, demo_bio_cfg)
    )
    v_bio_nf = contract_v2.enrich_storage_volume_v2(
        attach_pool_policy({"id": "vol-bio-demo", "mount": "/pool/bio-demo", "usedGib": 550.0, "totalGib": 1000.0, "usedPct": 55.0, "nearFullOsds": 1}, demo_bio_cfg)
    )
    v_bio_crit = contract_v2.enrich_storage_volume_v2(
        attach_pool_policy({"id": "vol-bio-demo", "mount": "/pool/bio-demo", "usedGib": 930.0, "totalGib": 1000.0, "usedPct": 93.0}, demo_bio_cfg)
    )
    v_arch_ro = contract_v2.enrich_storage_volume_v2(
        attach_pool_policy({"id": "vol-arch-demo", "mount": "/pool/archive", "usedGib": 950.0, "totalGib": 1000.0, "usedPct": 95.0}, {"poolRole": "cold_archive", "readOnly": True, "guidance": "Read-only archive"})
    )
    assert v_bio_ok["capacityState"] == "healthy" and v_bio_ok["missionTag"] == "Bio & Multi-Omics Primary", v_bio_ok
    assert v_bio_elev["capacityState"] == "elevated" and "容量偏高" in v_bio_elev["guidance"], v_bio_elev
    assert v_bio_hw["capacityState"] == "high_watermark" and "高水位限写" in v_bio_hw["guidance"], v_bio_hw
    assert v_bio_nf["capacityState"] == "high_watermark", v_bio_nf
    assert v_bio_crit["capacityState"] == "critical" and "临界禁写" in v_bio_crit["guidance"], v_bio_crit
    assert v_arch_ro["capacityState"] == "readonly", v_arch_ro

    print("[collect-compute-status] SELF-TEST PASSED (synthetic fixture, Contract v2, >4000 PID sudo attribution, Prom cgroup_v2 & 10m GPU hold debounce OK).")
    return v2_payload


def print_coordination_digest(payload, stream=sys.stderr):
    hosts = [h for h in payload.get("nodes", []) if h.get("ok")]
    train_cards = 0
    free_cards = 0
    hold_cards = 0
    service_cards = 0
    for h in hosts:
        is_svc = h.get("nodeMode") == "inference_service"
        for g in h.get("gpus") or []:
            gst = str(g.get("state") or "")
            if is_svc or gst == "service":
                service_cards += 1
                continue
            train_cards += 1
            if gst == "free":
                free_cards += 1
            elif gst == "hold":
                hold_cards += 1
    svc_note = (" | 公共推理常驻 %d 卡" % service_cards) if service_cards > 0 else ""
    stor_cnt = sum(1 for u in (payload.get("userResources") or []) if (u.get("storageUsedGib") or 0.0) > 0)
    stream.write(
        "[collect-compute-status] 在线算力节点 %d 台 | 可投递训练卡: 空闲 %d / %d 卡 (另 %d 卡低算力占显存可协调)%s | 存储卷 %d 个 | 归因用户 %d 人 (有占盘 %d 人)\n"
        % (
            len(hosts),
            free_cards,
            train_cards,
            hold_cards,
            svc_note,
            len(payload.get("storageVolumes") or []),
            len(payload.get("userResources") or []),
            stor_cnt,
        )
    )


def atomic_write_text(target_path, content):
    abs_target = os.path.abspath(target_path)
    parent_dir = os.path.dirname(abs_target)
    if parent_dir and not os.path.isdir(parent_dir):
        os.makedirs(parent_dir, exist_ok=True)
    tmp_path = "%s.tmp.%d" % (abs_target, os.getpid())
    with open(tmp_path, "w", encoding="utf-8") as fh:
        fh.write(content)
        fh.flush()
        os.fsync(fh.fileno())
    os.chmod(tmp_path, 0o644)
    os.replace(tmp_path, abs_target)


def maybe_sync_file_to_ha_peer(local_file_path):
    """Best-effort sync of freshly generated local cache to standby HA peer when keepalived_ha is active."""
    if not HA_SYNC_KEY_PATH or not CTRL_VIP or len(CTRL_HOST_IPS) < 2:
        return
    if not os.path.isfile(HA_SYNC_KEY_PATH) or not os.path.isfile(local_file_path):
        return
    try:
        rc, out, _ = run_text_cmd(["ip", "-4", "-o", "addr", "show", "dev", CTRL_NIC], timeout=3.0)
        if rc != 0 or CTRL_VIP not in out:
            return
        peer_ip = CTRL_HOST_IPS[1] if CTRL_HOST_IPS[0] in out else CTRL_HOST_IPS[0]
        ssh_e = "ssh -i %s -o BatchMode=yes -o StrictHostKeyChecking=yes -o ConnectTimeout=5" % HA_SYNC_KEY_PATH
        run_text_cmd(["rsync", "-a", "--update", "-e", ssh_e, local_file_path, "root@%s:%s" % (peer_ip, local_file_path)], timeout=10.0)
    except Exception:
        pass


def push_payload(payload, ingest_url, token):
    url = (
        ingest_url.rstrip("/")
        if ingest_url.rstrip("/").endswith("/api/ingest/home-infra")
        else (ingest_url.rstrip("/") + "/api/ingest/home-infra")
    )
    body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    ctx = ssl.create_default_context()
    max_attempts = 3
    for attempt in range(1, max_attempts + 1):
        req = urllib.request.Request(
            url,
            data=body,
            method="POST",
            headers={
                "Authorization": "Bearer %s" % token,
                "Content-Type": "application/json; charset=utf-8",
                "User-Agent": "%s-ops-collector/1.3" % _CLUSTER_ID,
            },
        )
        try:
            with urllib.request.urlopen(req, timeout=15, context=ctx) as resp:
                resp_body = resp.read().decode("utf-8", errors="replace")
                sys.stderr.write("[collect-compute-status] PUSH HTTP %d: %s\n" % (resp.status, resp_body))
                return 0 if 200 <= resp.status < 300 else 1
        except urllib.error.HTTPError as e:
            err_body = ""
            try:
                err_body = e.read().decode("utf-8", errors="replace")[:160]
            except Exception:
                pass
            if e.code in (429, 502, 503, 504) and attempt < max_attempts:
                retry_hdr = e.headers.get("Retry-After") if e.headers else None
                delay = float(retry_hdr) if (retry_hdr and str(retry_hdr).isdigit()) else (1.5 * attempt)
                delay = min(8.0, max(0.8, delay))
                sys.stderr.write(
                    "[collect-compute-status] PUSH transient HTTP %d (%s), retry %d/%d in %.1fs\n"
                    % (e.code, err_body, attempt, max_attempts - 1, delay)
                )
                time.sleep(delay)
                continue
            sys.stderr.write("[collect-compute-status] PUSH HTTP ERROR %d: %s\n" % (e.code, err_body))
            return 1
        except Exception as e:
            if attempt < max_attempts:
                delay = 1.5 * attempt
                sys.stderr.write(
                    "[collect-compute-status] PUSH network error (%s), retry %d/%d in %.1fs\n"
                    % (str(e)[:100], attempt, max_attempts - 1, delay)
                )
                time.sleep(delay)
                continue
            sys.stderr.write("[collect-compute-status] PUSH FAILED: %s\n" % str(e)[:160])
            return 1
    return 1


def main():
    parser = argparse.ArgumentParser(
        description="OplCluster 课题组算力与存储大屏只读汇聚清洗脚本（默认 --dry-run 本地输出 JSON）"
    )
    parser.add_argument("--config", default=DEFAULT_CONFIG_PATH, help="账号归一与目标节点配置 JSON 路径")
    parser.add_argument("--accounts-config", default=DEFAULT_ACCOUNTS_PATH, help="FreeIPA 账号等级与清退配置 JSON 路径")
    parser.add_argument("--rates-config", default=DEFAULT_RATES_PATH, help="云计算成本费率配置 JSON 路径")
    parser.add_argument("--identity-map", default=DEFAULT_IDENTITY_MAP_PATH, help="OPL Cloud/Gateway 身份映射白名单 JSON 路径")
    parser.add_argument("--gateway-metering-env", default="", help="可选：存放 GATEWAY_METERING_URL/TOKEN/PROXY 的受保护环境文件")
    parser.add_argument("--metering-db", default=DEFAULT_METERING_DB, help="SQLite WAL 计量台账路径")
    parser.add_argument("--no-metering-db", action="store_true", help="禁用计量台账读写（仅离线无状态试算）")
    parser.add_argument("--env-file", default=DEFAULT_SECRETS_ENV, help="存放 STATUS_TENANT_TOKEN 的受保护环境文件")
    parser.add_argument("--local-storage-cache", default=DEFAULT_LOCAL_STORAGE_CACHE, help="本地 <20TiB 小盘用户目录异步缓存文件路径")
    parser.add_argument("--storage-facts-file", default=DEFAULT_STORAGE_FACTS_PATH, help="5m 存储慢平面缓存文件路径 (/var/cache/opl-cluster-storage-facts.json)")
    parser.add_argument("--with-legacy-cost", action="store_true", help="兼容开关：仅离线排障时在快照内附带旧版 cloudCost（实时热路径默认关闭）")
    parser.add_argument("--refresh-local-cache", action="store_true", help="异步刷新本地 <20TiB 小盘用户目录占用缓存并退出")
    parser.add_argument("--dry-run", action="store_true", default=True, help="默认模式：仅在本地输出清洗后的 JSON，不发起外网推送")
    parser.add_argument("--push", action="store_true", help="显式开启向 status.example.test (/spaces/lab-compute) 加密上报")
    parser.add_argument("--url", default="", help="覆盖 STATUS_INGEST_URL（默认 https://status.example.test）")
    parser.add_argument("--out", default="", help="可选：将生成的 JSON 写入本地文件路径")
    parser.add_argument("--only", default="", help="可选：仅采集指定节点 ID（逗号分隔，如 gpu-tier1-01,gpu-ws-01）")
    parser.add_argument("--skip-storage", action="store_true", help="仅采集计算节点，跳过共享存储池查询")
    parser.add_argument("--source", choices=["auto", "prometheus", "direct-ssh"], default="auto", help="实时算力采集源（默认 auto 优先查询 Prometheus，排障可切 direct-ssh）")
    parser.add_argument("--prom-url", default="", help="Prometheus 查询地址（默认读取 OPL_PROM_URL 或 http://192.0.2.29:9090）")
    parser.add_argument("--direct-ssh", action="store_true", help="手动排障回退模式：绕过 Prometheus 直接向 14 台计算节点并发发起只读 SSH 采集")
    parser.add_argument("--direct-ip", action="store_true", help="强制使用 user@192.0.2.x 内网直连（在 ctrl-01/02 上自动启用）")
    parser.add_argument("--identity-file", default="", help="可选：显式指定 SSH 私钥路径")
    parser.add_argument("--ssh-timeout", type=int, default=15, help="单节点 SSH 连接超时秒数（默认 15s）")
    parser.add_argument("--self-test", action="store_true", help="离线运行内置单元测试（验证 14 机基线、公共推理专机剥离、容器反查、跨机 UID 归一、全量零 du 存储与云计算成本计量）")
    args = parser.parse_args()

    load_env_file(args.env_file)
    cfg = contract_v2.load_inventory_config(args.config, repo_root=REPO_ROOT)

    user_tiers = {}
    if args.accounts_config and os.path.isfile(args.accounts_config):
        try:
            with open(args.accounts_config, "r", encoding="utf-8") as af:
                acct_data = json.load(af)
            for acc in acct_data.get("accounts") or []:
                uname = str(acc.get("username") or "").strip()
                tier = str(acc.get("tier") or "").strip()
                if uname and tier:
                    user_tiers[uname] = tier
        except Exception:
            pass

    cleaner = AccountCleaner(cfg, user_tiers=user_tiers)

    if args.refresh_local_cache:
        cache_obj = refresh_local_storage_cache(cfg, cleaner, args)
        if not args.local_storage_cache:
            print(json.dumps(cache_obj, ensure_ascii=False, indent=2))
        return 0

    if args.self_test:
        payload = run_self_test(cfg, cleaner)
        sys.stderr.write("[collect-compute-status] SELF-TEST PASSED (14 nodes + Inference Gateway + ZFS userspace + dfs subdirs + Local cache).\n")
    else:
        payload = run_live_collection(cfg, cleaner, args)

    print_coordination_digest(payload, stream=sys.stderr)
    formatted = json.dumps(payload, ensure_ascii=False, indent=2)

    if args.out:
        atomic_write_text(args.out, formatted + "\n")
    else:
        print(formatted)

    if args.push and not args.self_test:
        ingest_url = (
            args.url.strip()
            or os.environ.get("STATUS_INGEST_URL", "").strip()
            or DEFAULT_STATUS_INGEST_URL
        )
        token = os.environ.get("STATUS_TENANT_TOKEN", "").strip()
        if not token:
            sys.stderr.write(
                "[collect-compute-status] ERROR: --push requires STATUS_TENANT_TOKEN in env or %s\n"
                % args.env_file
            )
            return 2
        return push_payload(payload, ingest_url, token)

    return 0


if __name__ == "__main__":
    sys.exit(main())
