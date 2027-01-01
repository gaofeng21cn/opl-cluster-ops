#!/usr/bin/env bash
# OplCluster 零侵入硬件/存储/GPU Textfile Collector
# 用法：
#   sudo opl-hw-metrics-collector.sh --mode all
#   sudo opl-hw-metrics-collector.sh --mode {zfs|smart|dfs|gpu|bond|pro6000|optics|ipmi|all}
#   ./scripts/opl-hw-metrics-collector.sh --self-test

set -euo pipefail

TEXTFILE_DIR="${OPL_TEXTFILE_DIR:-/var/lib/node_exporter/textfile_collector}"
MODE="all"
SELF_TEST=0

usage() {
  echo "Usage: $0 [--mode zfs|smart|dfs|gpu|bond|pro6000|optics|ipmi|all] [--textfile-dir DIR] [--self-test]" >&2
  exit 2
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --mode)
      MODE="${2:-}"
      shift 2
      ;;
    --textfile-dir)
      TEXTFILE_DIR="${2:-}"
      shift 2
      ;;
    --self-test)
      SELF_TEST=1
      shift
      ;;
    -h|--help)
      usage
      ;;
    *)
      usage
      ;;
  esac
done

PY_BIN="$(command -v python3 || command -v python || true)"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CFG_LOADER=""
for _cand_cfg in "${OPL_CLUSTER_CONFIG_BIN:-}" "${SCRIPT_DIR}/opl_cluster_config.py" "${SCRIPT_DIR}/../opl_cluster_config.py" "/usr/local/sbin/opl_cluster_config.py"; do
  if [ -n "${_cand_cfg}" ] && [ -f "${_cand_cfg}" ]; then
    CFG_LOADER="${_cand_cfg}"
    break
  fi
done
if [ -z "${OPL_STORCLI_TARGET_OVERRIDES_JSON:-}" ] && [ -n "${CFG_LOADER}" ] && [ -n "${PY_BIN}" ]; then
  OPL_STORCLI_TARGET_OVERRIDES_JSON="$("${PY_BIN}" "${CFG_LOADER}" --get telemetry.hardwareSafety.storcliTargetOverrides --print-json 2>/dev/null || true)"
fi
if [ -z "${OPL_SMART_SKIP_DEVICES_JSON:-}" ] && [ -n "${CFG_LOADER}" ] && [ -n "${PY_BIN}" ]; then
  OPL_SMART_SKIP_DEVICES_JSON="$("${PY_BIN}" "${CFG_LOADER}" --get telemetry.hardwareSafety.smartSkipDevices --print-json 2>/dev/null || true)"
fi
_HW_FS_CMD="${OPL_HW_FS_CMD:-}"
_HW_FS_MODE="${OPL_HW_FS_MODE:-}"
_HW_FS_PREFIX="${OPL_HW_FS_PREFIX:-}"
if [ -n "${CFG_LOADER}" ] && [ -n "${PY_BIN}" ]; then
  [ -n "${_HW_FS_CMD}" ] || _HW_FS_CMD="$("${PY_BIN}" "${CFG_LOADER}" --get telemetry.hwMetricsFsAdapter.cmd --default dfs 2>/dev/null || echo dfs)"
  [ -n "${_HW_FS_MODE}" ] || _HW_FS_MODE="$("${PY_BIN}" "${CFG_LOADER}" --get telemetry.hwMetricsFsAdapter.mode --default dfs 2>/dev/null || echo dfs)"
  [ -n "${_HW_FS_PREFIX}" ] || _HW_FS_PREFIX="$("${PY_BIN}" "${CFG_LOADER}" --get telemetry.hwMetricsFsAdapter.metricPrefix --default opl_dfs 2>/dev/null || echo opl_dfs)"
fi
_HW_FS_CMD="${_HW_FS_CMD:-dfs}"
_HW_FS_MODE="${_HW_FS_MODE:-dfs}"
_HW_FS_PREFIX="${_HW_FS_PREFIX:-opl_dfs}"
export OPL_STORCLI_TARGET_OVERRIDES_JSON OPL_SMART_SKIP_DEVICES_JSON _HW_FS_CMD _HW_FS_MODE _HW_FS_PREFIX

atomic_write_prom() {
  local name="$1"
  local content="$2"
  OPL_AW_DIR="${TEXTFILE_DIR}" OPL_AW_NAME="${name}" OPL_AW_BODY="${content}" "${PY_BIN}" - <<'PYAW'
import os, tempfile
d = os.environ["OPL_AW_DIR"]
n = os.environ["OPL_AW_NAME"]
b = os.environ["OPL_AW_BODY"]
if not os.path.isdir(d):
    os.makedirs(d)
target = os.path.join(d, "%s.prom" % n)
fd, tmp = tempfile.mkstemp(dir=d, prefix=".%s.prom.tmp." % n)
try:
    try:
        payload = (b + "\n").encode("utf-8")
        os.write(fd, payload)
        os.fsync(fd)
    finally:
        os.close(fd)
    os.chmod(tmp, 0o644)
    try:
        os.replace(tmp, target)
    except AttributeError:
        os.rename(tmp, target)
except BaseException:
    try:
        os.unlink(tmp)
    except OSError:
        pass
    raise
PYAW
}
[ -n "${PY_BIN}" ] || { echo "python3/python not found" >&2; exit 1; }

collect_zfs() {
  local list_out status_out ro_out
  if [ -n "${ZPOOL_LIST_OUT:-}" ]; then
    list_out="${ZPOOL_LIST_OUT}"
    status_out="${ZPOOL_STATUS_OUT:-}"
    ro_out="${ZFS_RO_OUT:-}"
  else
    command -v zpool >/dev/null 2>&1 || return 0
    list_out="$(timeout 10 zpool list -Hp -o name,size,alloc,free,cap,frag,health 2>/dev/null || true)"
    [ -n "${list_out}" ] || return 0
    status_out="$(timeout 10 zpool status 2>/dev/null || true)"
    if command -v zfs >/dev/null 2>&1; then
      ro_out="$(timeout 10 zfs list -Hp -d 0 -o name,readonly 2>/dev/null || true)"
    else
      ro_out=""
    fi
  fi
  local body
  body="$(ZPOOL_LIST_OUT="${list_out}" ZPOOL_STATUS_OUT="${status_out}" ZFS_RO_OUT="${ro_out}" ZPOOL_HISTORY_OUT="${ZPOOL_HISTORY_OUT:-}" "${PY_BIN}" - <<'PY'
import os, re, subprocess, time

now = int(time.time())
list_out = os.environ.get("ZPOOL_LIST_OUT", "")
status_out = os.environ.get("ZPOOL_STATUS_OUT", "")
ro_out = os.environ.get("ZFS_RO_OUT", "")
hist_sample = os.environ.get("ZPOOL_HISTORY_OUT", "")

ro_map = {}
for raw in ro_out.splitlines():
    parts = raw.split()
    if len(parts) >= 2:
        ro_map[parts[0]] = 1 if parts[1].strip().lower() == "on" else 0

health_map = {"ONLINE": 0, "DEGRADED": 1}
lines = [
    "# HELP opl_zfs_pool_health ZFS pool health (0=ONLINE, 1=DEGRADED, 2=FAULTED/UNAVAIL)",
    "# TYPE opl_zfs_pool_health gauge",
    "# HELP opl_zfs_pool_size_bytes ZFS pool total size in bytes",
    "# TYPE opl_zfs_pool_size_bytes gauge",
    "# HELP opl_zfs_pool_alloc_bytes ZFS pool allocated size in bytes",
    "# TYPE opl_zfs_pool_alloc_bytes gauge",
    "# HELP opl_zfs_pool_free_bytes ZFS pool free size in bytes",
    "# TYPE opl_zfs_pool_free_bytes gauge",
    "# HELP opl_zfs_pool_capacity_ratio ZFS pool allocated capacity ratio (0..1)",
    "# TYPE opl_zfs_pool_capacity_ratio gauge",
    "# HELP opl_zfs_pool_readonly Whether ZFS root dataset is sealed readonly (1=on, 0=off)",
    "# TYPE opl_zfs_pool_readonly gauge",
    "# HELP opl_zfs_pool_errors_total ZFS pool device error counters summed per pool",
    "# TYPE opl_zfs_pool_errors_total gauge",
    "# HELP opl_zfs_pool_scrub_in_progress Whether a ZFS scrub or resilver is currently running on pool (1/0)",
    "# TYPE opl_zfs_pool_scrub_in_progress gauge",
    "# HELP opl_zfs_pool_last_scrub_timestamp_seconds Unix timestamp of last completed ZFS scrub (0 if never)",
    "# TYPE opl_zfs_pool_last_scrub_timestamp_seconds gauge",
    "# HELP opl_zfs_pool_created_timestamp_seconds Unix timestamp when ZFS pool was created (0 if unknown)",
    "# TYPE opl_zfs_pool_created_timestamp_seconds gauge",
    "# HELP opl_zfs_collector_timestamp_seconds Unix timestamp when ZFS metrics were collected",
    "# TYPE opl_zfs_collector_timestamp_seconds gauge",
]

pools = []
for raw in list_out.splitlines():
    parts = raw.split()
    if len(parts) < 7:
        continue
    name, sz, alloc, free, cap, _frag, health = parts[:7]
    pools.append(name)
    hval = health_map.get(health.upper(), 2)
    cap_clean = cap.rstrip("%")
    try:
        cap_ratio = float(cap_clean) / 100.0
    except ValueError:
        cap_ratio = 0.0
    lines.append('opl_zfs_pool_health{pool="%s",state="%s"} %d' % (name, health, hval))
    lines.append('opl_zfs_pool_size_bytes{pool="%s"} %s' % (name, sz))
    lines.append('opl_zfs_pool_alloc_bytes{pool="%s"} %s' % (name, alloc))
    lines.append('opl_zfs_pool_free_bytes{pool="%s"} %s' % (name, free))
    lines.append('opl_zfs_pool_capacity_ratio{pool="%s"} %.4f' % (name, cap_ratio))
    lines.append('opl_zfs_pool_readonly{pool="%s"} %d' % (name, ro_map.get(name, 0)))

cur_pool = None
errs = {}
scrub_ts = {}
scrub_active = {}
in_scan = False
scan_buf = ""

def is_scan_active(txt):
    return 1 if re.search(r"\b(?:scrub|resilver)\s+in\s+progress\b", txt, re.I) else 0

def parse_scan_ts(txt):
    m = re.search(r"\bon\s+([A-Za-z]{3}\s+[A-Za-z]{3}\s+\d+\s+\d{2}:\d{2}:\d{2}\s+\d{4})\b", txt)
    if not m:
        return 0
    try:
        return int(time.mktime(time.strptime(m.group(1), "%a %b %d %H:%M:%S %Y")))
    except Exception:
        return 0

for raw in status_out.splitlines():
    s = raw.strip()
    if s.startswith("pool:"):
        if cur_pool and in_scan:
            scrub_ts[cur_pool] = parse_scan_ts(scan_buf); scrub_active[cur_pool] = is_scan_active(scan_buf)
        cur_pool = s.split(":", 1)[1].strip()
        errs.setdefault(cur_pool, [0, 0, 0])
        scrub_ts.setdefault(cur_pool, 0); scrub_active.setdefault(cur_pool, 0)
        in_scan = False
        scan_buf = ""
    elif cur_pool and s.startswith("scan:"):
        in_scan = True
        scan_buf = s[5:].strip()
    elif cur_pool and in_scan and not s.startswith(("config:", "errors:", "action:", "see:", "status:", "state:")):
        scan_buf += " " + s
    elif cur_pool and s:
        if in_scan:
            scrub_ts[cur_pool] = parse_scan_ts(scan_buf); scrub_active[cur_pool] = is_scan_active(scan_buf)
            in_scan = False
        if not s.startswith(("pool:", "state:", "status:", "action:", "see:", "scan:", "config:", "NAME", "errors:")):
            m = re.match(r"^\S+\s+(?:ONLINE|DEGRADED|FAULTED|OFFLINE|UNAVAIL|REMOVED)\s+(\d+)\s+(\d+)\s+(\d+)", s)
            if m and raw.lstrip().startswith(cur_pool + " "):
                errs[cur_pool] = [int(m.group(1)), int(m.group(2)), int(m.group(3))]

if cur_pool and in_scan:
    scrub_ts[cur_pool] = parse_scan_ts(scan_buf); scrub_active[cur_pool] = is_scan_active(scan_buf)

for pool, (rd, wr, ck) in errs.items():
    lines.append('opl_zfs_pool_errors_total{pool="%s",type="read"} %d' % (pool, rd))
    lines.append('opl_zfs_pool_errors_total{pool="%s",type="write"} %d' % (pool, wr))
    lines.append('opl_zfs_pool_errors_total{pool="%s",type="cksum"} %d' % (pool, ck))

def detect_pool_created_ts(pool_name):
    txt = hist_sample
    if not txt and not os.environ.get("ZPOOL_LIST_OUT"):
        try:
            p = subprocess.Popen(["timeout", "4", "zpool", "history", pool_name], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            out, _ = p.communicate()
            txt = out.decode("utf-8", "replace") if not isinstance(out, str) else out
        except Exception:
            txt = ""
    for ln in (txt or "").splitlines():
        m = re.match(r"^\s*(\d{4}-\d{2}-\d{2}\.\d{2}:\d{2}:\d{2})\s+zpool\s+create\b", ln)
        if m:
            try:
                return int(time.mktime(time.strptime(m.group(1), "%Y-%m-%d.%H:%M:%S")))
            except Exception:
                return 0
    return 0

for pool in pools:
    act_s = scrub_active.get(pool, 0)
    lines.append('opl_zfs_pool_scrub_in_progress{pool="%s"} %d' % (pool, act_s))
    last_s = scrub_ts.get(pool, 0)
    lines.append('opl_zfs_pool_last_scrub_timestamp_seconds{pool="%s"} %d' % (pool, last_s))
    created_s = detect_pool_created_ts(pool) if (last_s == 0 or hist_sample) else 0
    lines.append('opl_zfs_pool_created_timestamp_seconds{pool="%s"} %d' % (pool, created_s))

lines.append("opl_zfs_collector_timestamp_seconds %d" % now)
print("\n".join(lines))
PY
)"
  atomic_write_prom "opl_zfs" "${body}"
}

collect_smart() {
  local has_smart=0 has_storcli=0
  command -v smartctl >/dev/null 2>&1 && has_smart=1
  if command -v storcli64 >/dev/null 2>&1 || [ -x /opt/MegaRAID/storcli/storcli64 ]; then
    has_storcli=1
  fi
  if [ "${has_smart}" = "0" ] && [ "${has_storcli}" = "0" ] && [ -z "${OPL_HW_SAMPLE_SMART:-}" ] && [ -z "${OPL_HW_SAMPLE_MEGARAID:-}" ] && [ -z "${OPL_HW_SAMPLE_CCISS:-}" ]; then
    return 0
  fi

  local body
  body="$("${PY_BIN}" - <<'PY'
import concurrent.futures, os, re, signal, subprocess, time, json

now = int(time.time())
lines = [
    "# HELP opl_smart_device_healthy Physical disk / RAID PD health (1=healthy, 0=unhealthy)",
    "# TYPE opl_smart_device_healthy gauge",
    "# HELP opl_smart_temperature_celsius Disk temperature in Celsius if available",
    "# TYPE opl_smart_temperature_celsius gauge",
    "# HELP opl_smart_reallocated_sectors Reallocated or grown defect sector count (ATA Attr 5 / SCSI grown defects)",
    "# TYPE opl_smart_reallocated_sectors gauge",
    "# HELP opl_smart_uncorrectable_sectors Resident pending or offline uncorrectable sector count (ATA Attr 197+198 / NVMe media errors)",
    "# TYPE opl_smart_uncorrectable_sectors gauge",
    "# HELP opl_smart_raw_read_error_value Normalized ATA Attr 1 Raw_Read_Error_Rate VALUE when reported",
    "# TYPE opl_smart_raw_read_error_value gauge",
    "# HELP opl_smart_media_unc_errors Cumulative media UNC error count in SMART error log (excluding pure bus ICRC)",
    "# TYPE opl_smart_media_unc_errors gauge",
    "# HELP opl_smart_recent_unc_within_168h Whether drive logged a media UNC error within the most recent 168 power-on hours (1/0)",
    "# TYPE opl_smart_recent_unc_within_168h gauge",
    "# HELP opl_megaraid_drives_present Count of responsive physical member drives behind MegaRAID controller",
    "# TYPE opl_megaraid_drives_present gauge",
    "# HELP opl_cciss_drives_present Count of responsive physical member drives behind Adaptec SmartPQI/CCISS controller",
    "# TYPE opl_cciss_drives_present gauge",
    "# HELP opl_smart_collector_timestamp_seconds Unix timestamp when SMART/RAID metrics were collected",
    "# TYPE opl_smart_collector_timestamp_seconds gauge",
]
seen = 0

def which(cmd):
    for d in os.environ.get("PATH", "").split(os.pathsep):
        p = os.path.join(d, cmd)
        if os.path.isfile(p) and os.access(p, os.X_OK):
            return p
    return None

def run_cmd(args, timeout_sec=6):
    p = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, preexec_fn=os.setsid)
    try:
        out, err = p.communicate(timeout=timeout_sec)
    except Exception:
        try:
            os.killpg(p.pid, signal.SIGTERM)
        except Exception:
            pass
        try:
            out, err = p.communicate(timeout=1)
        except Exception:
            try:
                os.killpg(p.pid, signal.SIGKILL)
            except Exception:
                pass
            out, err = b"", b"timeout"
    if not isinstance(out, str):
        out = out.decode("utf-8", "replace")
    if not isinstance(err, str):
        err = err.decode("utf-8", "replace")
    return out, err

def parse_smart_details(txt):
    failed = bool(re.search(r"(overall-health self-assessment test result:\s*FAILED|SMART Health Status:\s*(?!OK).*FAIL|scsi error aborted command)", txt, re.I))
    passed = bool(re.search(r"(overall-health self-assessment test result:\s*PASSED|SMART Health Status:\s*OK)", txt, re.I))
    if not (failed or passed):
        return None
    h = 0 if failed else 1
    temp = None
    m = re.search(r"(?:Temperature:\s+|Current Drive Temperature:\s+|Temperature_Celsius.*?-\s+)(\d{1,3})\b", txt)
    if m:
        t = int(m.group(1))
        if 5 <= t <= 115:
            temp = t

    ata_attrs = {}
    for am in re.finditer(
        r"(?m)^\s*(\d{1,3})\s+([A-Za-z0-9_-]+)\s+0x[0-9a-fA-F]+\s+(\d{1,3})\s+(\d{1,3})\s+(\d{1,3})\s+\S+\s+\S+\s+\S+\s+(\d+)",
        txt,
    ):
        aid = int(am.group(1))
        ata_attrs[aid] = {
            "val": int(am.group(3)),
            "worst": int(am.group(4)),
            "thresh": int(am.group(5)),
            "raw": int(am.group(6)),
        }

    realloc = 0
    uncorr = 0
    raw_read_val = None
    poh = None
    if ata_attrs:
        realloc = ata_attrs.get(5, {}).get("raw", 0)
        uncorr = ata_attrs.get(197, {}).get("raw", 0) + ata_attrs.get(198, {}).get("raw", 0)
        if 1 in ata_attrs:
            raw_read_val = ata_attrs[1]["val"]
        if 9 in ata_attrs:
            poh = ata_attrs[9]["raw"]
    else:
        mg = re.search(r"Elements in grown defect list:\s*(\d+)", txt, re.I)
        if mg:
            realloc = int(mg.group(1))
        mn = re.search(r"Media and Data Integrity Errors:\s*([0-9,]+)", txt, re.I)
        if mn:
            uncorr = int(mn.group(1).replace(",", ""))

    def select_ata_error_log_section(raw_txt):
        x_m = re.search(r"SMART Extended Comprehensive Error Log[^\n]*\n", raw_txt, re.I)
        l_m = re.search(r"SMART Error Log Version:[^\n]*\n", raw_txt, re.I)
        end_pat = r"(?:SMART Self-test log|SMART Selective self-test log|\Z)"
        if x_m:
            x_start = x_m.end()
            if l_m and l_m.start() >= x_start:
                x_sec = raw_txt[x_start:l_m.start()]
            else:
                em = re.search(end_pat, raw_txt[x_start:], re.I)
                x_sec = raw_txt[x_start:x_start + em.start()] if em else raw_txt[x_start:]
            if re.search(r"(?:Device Error Count:\s*\d+|No Errors Logged)", x_sec, re.I):
                return x_sec
        if l_m:
            l_start = l_m.end()
            em = re.search(end_pat, raw_txt[l_start:], re.I)
            return raw_txt[l_start:l_start + em.start()] if em else raw_txt[l_start:]
        return raw_txt

    err_sec = select_ata_error_log_section(txt)
    dev_err_cnt = 0
    for em in re.finditer(r"(?:Device Error Count|ATA Error Count):\s*(\d+)", err_sec, re.I):
        dev_err_cnt = max(dev_err_cnt, int(em.group(1)))

    unc_blocks = 0
    non_unc_blocks = 0
    latest_unc_poh = None
    err_headers = list(
        re.finditer(r"Error\s+\d+(?:\s+\[\d+\])?\s+occurred at disk power-on lifetime:\s*(\d+)\s*hours", err_sec, re.I)
    )
    for idx, hm in enumerate(err_headers):
        epoh = int(hm.group(1))
        start = hm.end()
        end = err_headers[idx + 1].start() if idx + 1 < len(err_headers) else len(err_sec)
        blk = err_sec[start:end]
        if re.search(r"Error:\s*[^\n]*\bUNC\b", blk):
            unc_blocks += 1
            if latest_unc_poh is None or epoh > latest_unc_poh:
                latest_unc_poh = epoh
        elif re.search(r"Error:\s*\S+", blk):
            non_unc_blocks += 1

    media_unc = 0
    if unc_blocks > 0:
        if dev_err_cnt > len(err_headers):
            media_unc = max(unc_blocks, dev_err_cnt - non_unc_blocks)
        else:
            media_unc = unc_blocks
    elif not err_headers:
        for sm in re.finditer(r"(?m)^\s*(?:read|write|verify):(?:\s+\S+){4,6}\s+(\d+)\s*$", txt, re.I):
            media_unc += int(sm.group(1))

    recent_unc = 0
    if latest_unc_poh is not None and poh is not None and poh >= latest_unc_poh and (poh - latest_unc_poh) <= 168:
        recent_unc = 1

    return {
        "h": h,
        "temp": temp,
        "realloc": realloc,
        "uncorr": uncorr,
        "raw_read_val": raw_read_val,
        "media_unc": media_unc,
        "recent_unc": recent_unc,
    }

def emit_drive_metrics(dev, info):
    lines.append('opl_smart_device_healthy{device="%s"} %d' % (dev, info["h"]))
    if info["temp"] is not None:
        lines.append('opl_smart_temperature_celsius{device="%s"} %d' % (dev, info["temp"]))
    lines.append('opl_smart_reallocated_sectors{device="%s"} %d' % (dev, info["realloc"]))
    lines.append('opl_smart_uncorrectable_sectors{device="%s"} %d' % (dev, info["uncorr"]))
    if info["raw_read_val"] is not None:
        lines.append('opl_smart_raw_read_error_value{device="%s"} %d' % (dev, info["raw_read_val"]))
    lines.append('opl_smart_media_unc_errors{device="%s"} %d' % (dev, info["media_unc"]))
    lines.append('opl_smart_recent_unc_within_168h{device="%s"} %d' % (dev, info["recent_unc"]))

sample = os.environ.get("OPL_HW_SAMPLE_SMART")
sample_mr = os.environ.get("OPL_HW_SAMPLE_MEGARAID")
sample_cciss = os.environ.get("OPL_HW_SAMPLE_CCISS")
if sample is not None:
    for dev, h, t in json.loads(sample):
        lines.append('opl_smart_device_healthy{device="%s"} %d' % (dev, h))
        if t is not None:
            lines.append('opl_smart_temperature_celsius{device="%s"} %d' % (dev, t))
        seen += 1
if sample_mr is not None:
    mr_present = 0
    for mr_id, txt in json.loads(sample_mr):
        info = parse_smart_details(txt)
        if info is not None:
            emit_drive_metrics("megaraid_%s" % mr_id, info)
            mr_present += 1
            seen += 1
    lines.append("opl_megaraid_drives_present %d" % mr_present)
if sample_cciss is not None:
    cciss_present = 0
    for cc_id, txt in json.loads(sample_cciss):
        info = parse_smart_details(txt)
        if info is not None:
            emit_drive_metrics("cciss_%s" % cc_id, info)
            cciss_present += 1
            seen += 1
    lines.append("opl_cciss_drives_present %d" % cciss_present)
if sample is None and sample_mr is None and sample_cciss is None:
    short_host = os.uname()[1].split(".")[0]
    try:
        raw_st_ov = os.environ.get("OPL_STORCLI_TARGET_OVERRIDES_JSON", "").strip()
        storcli_overrides = json.loads(raw_st_ov) if raw_st_ov else {"stor-zfs-01": "/c0/eall/sall"}
    except Exception:
        storcli_overrides = {"stor-zfs-01": "/c0/eall/sall"}
    try:
        raw_sk_ov = os.environ.get("OPL_SMART_SKIP_DEVICES_JSON", "").strip()
        skip_map = json.loads(raw_sk_ov) if raw_sk_ov else {}
    except Exception:
        skip_map = {}
    host_skip_devs = set(skip_map.get(short_host) or [])
    if which("zpool"):
        try:
            zout, _ = run_cmd(["zpool", "status", "-P"], timeout_sec=5)
            for zln in zout.splitlines():
                zm = re.match(r"^\s*(/dev/\S+)\s+(UNAVAIL|FAULTED|OFFLINE|REMOVED)\b", zln)
                if zm:
                    zreal = os.path.realpath(zm.group(1)) if os.path.exists(zm.group(1)) else zm.group(1)
                    zbase = os.path.basename(zreal)
                    zdisk = re.sub(r"p?\d+$", "", zbase) if zbase.startswith("nvme") else re.sub(r"\d+$", "", zbase)
                    if zdisk:
                        host_skip_devs.add(zdisk)
        except Exception:
            pass
    storcli_non_jbod_dids = set()
    storcli = which("storcli64") or ("/opt/MegaRAID/storcli/storcli64" if os.path.exists("/opt/MegaRAID/storcli/storcli64") else None)
    if storcli:
        try:
            storcli_target = str(storcli_overrides.get(short_host) or "/call/eall/sall")
            out, _ = run_cmd([storcli, storcli_target, "show", "J"], timeout_sec=10)
            data = json.loads((out[out.find("{"):] if out and "{" in out else "{}"))
            for ctrl in data.get("Controllers", []):
                cid = ctrl.get("Command Status", {}).get("Controller", 0)
                rd = ctrl.get("Response Data", {})
                drives = rd.get("Drive Information") or []
                for d in drives:
                    eid_slt = str(d.get("EID:Slt", "")).replace(" ", "")
                    state = str(d.get("State", "")).upper()
                    did_val = d.get("DID")
                    if did_val is not None and state and state != "JBOD":
                        storcli_non_jbod_dids.add(int(did_val))
                    if not eid_slt or not state:
                        continue
                    healthy = 1 if state in ("UGD", "UG", "UGOOD", "ONLN", "ONLINE", "JBOD", "GHS", "DHS", "RDY") else 0
                    label = "storcli_c%s_%s" % (cid, eid_slt)
                    lines.append('opl_smart_device_healthy{device="%s"} %d' % (label, healthy))
                    seen += 1
        except Exception:
            pass

    if which("smartctl") and which("lsblk"):
        try:
            lout, _ = run_cmd(["lsblk", "-dn", "-o", "NAME,TYPE,VENDOR,MODEL"], timeout_sec=5)
            raid_devs = []
            cciss_devs = []
            block_devs = []
            for ln in lout.splitlines():
                parts = ln.split(None, 2)
                if len(parts) < 2 or parts[1] != "disk":
                    continue
                dev = parts[0]
                if not re.match(r"^(sd[a-z]+|nvme\d+n\d+)$", dev):
                    continue
                if dev in host_skip_devs or ("/dev/" + dev) in host_skip_devs:
                    continue
                st_file = "/sys/block/%s/device/state" % dev
                if os.path.isfile(st_file):
                    try:
                        if open(st_file, "r").read().strip().lower() in ("offline", "transport-offline", "blocked"):
                            continue
                    except Exception:
                        pass
                meta = parts[2] if len(parts) > 2 else ""
                sys_real = os.path.realpath("/sys/block/%s/device" % dev) if os.path.exists("/sys/block/%s/device" % dev) else ""
                if dev.startswith("sd") and re.search(r"\b(DELL|PERC|LSI|AVAGO|MR\d+)\b", meta, re.I) and "DELLBOSS" not in meta.upper():
                    raid_devs.append("/dev/" + dev)
                    continue
                if dev.startswith("sd") and ("smartpqi" in sys_real or re.search(r"\b(ADAPTEC|ASR|LOGICAL VOLUME)\b", meta, re.I)):
                    cciss_devs.append("/dev/" + dev)
                    continue
                block_devs.append(dev)

            def probe_block(dev):
                sout, serr = run_cmd(["smartctl", "-H", "-A", "-l", "xerror,8", "-l", "error", "/dev/" + dev], timeout_sec=5)
                parsed = parse_smart_details(sout + "\n" + serr)
                if parsed is None and dev.startswith("sd"):
                    sout2, serr2 = run_cmd(["smartctl", "-d", "sat", "-H", "-A", "-l", "xerror,8", "-l", "error", "/dev/" + dev], timeout_sec=5)
                    parsed = parse_smart_details(sout2 + "\n" + serr2)
                return dev, parsed

            with concurrent.futures.ThreadPoolExecutor(max_workers=6) as ex:
                for dev, info in ex.map(probe_block, block_devs):
                    if info is not None:
                        emit_drive_metrics(dev, info)
                        seen += 1

            if raid_devs and (not storcli or storcli_non_jbod_dids):
                target_dev = raid_devs[0]
                mr_ids = set(storcli_non_jbod_dids) if storcli_non_jbod_dids else set(range(0, 32))
                if not storcli_non_jbod_dids:
                    scan_out, _ = run_cmd(["smartctl", "--scan-open"], timeout_sec=5)
                    for sln in scan_out.splitlines():
                        sm = re.search(r"megaraid,(\d+)", sln)
                        if sm:
                            mr_ids.add(int(sm.group(1)))

                def probe_mr(mr_id):
                    sout, serr = run_cmd(["smartctl", "-H", "-A", "-l", "xerror,8", "-l", "error", "-d", "megaraid,%d" % mr_id, target_dev], timeout_sec=4)
                    parsed = parse_smart_details(sout + "\n" + serr)
                    if parsed is None:
                        sout2, serr2 = run_cmd(["smartctl", "-H", "-A", "-l", "xerror,8", "-l", "error", "-d", "sat+megaraid,%d" % mr_id, target_dev], timeout_sec=4)
                        parsed = parse_smart_details(sout2 + "\n" + serr2)
                    return mr_id, parsed

                mr_present = 0
                with concurrent.futures.ThreadPoolExecutor(max_workers=6) as ex:
                    for mr_id, info in ex.map(probe_mr, sorted(mr_ids)):
                        if info is not None:
                            emit_drive_metrics("megaraid_%d" % mr_id, info)
                            mr_present += 1
                            seen += 1
                lines.append("opl_megaraid_drives_present %d" % mr_present)

            if cciss_devs:
                cc_target = cciss_devs[0]
                def probe_cciss(cc_id):
                    sout, serr = run_cmd(["smartctl", "-H", "-A", "-l", "xerror,8", "-l", "error", "-d", "cciss,%d" % cc_id, cc_target], timeout_sec=4)
                    parsed = parse_smart_details(sout + "\n" + serr)
                    if parsed is None:
                        sout2, serr2 = run_cmd(["smartctl", "-H", "-A", "-l", "xerror,8", "-l", "error", "-d", "sat+cciss,%d" % cc_id, cc_target], timeout_sec=4)
                        parsed = parse_smart_details(sout2 + "\n" + serr2)
                    return cc_id, parsed

                cc_present = 0
                with concurrent.futures.ThreadPoolExecutor(max_workers=4) as ex:
                    for cc_id, info in ex.map(probe_cciss, range(0, 16)):
                        if info is not None:
                            emit_drive_metrics("cciss_%d" % cc_id, info)
                            cc_present += 1
                            seen += 1
                lines.append("opl_cciss_drives_present %d" % cc_present)
        except Exception:
            pass

if seen == 0:
    raise SystemExit(9)

lines.append("opl_smart_collector_timestamp_seconds %d" % now)
print("\n".join(lines))
PY
)" || {
    rc=$?
    [ "${rc}" -eq 9 ] && return 0
    return "${rc}"
  }
  atomic_write_prom "opl_smart" "${body}"
  # Auto-refresh optical transceiver DOM & local IPMI power/thermal metrics along with smart timer on live hosts
  if [ -z "${OPL_HW_SAMPLE_SMART:-}" ] && [ -z "${OPL_HW_SAMPLE_MEGARAID:-}" ]; then
    collect_optics || true
    collect_ipmi || true
  fi
}

collect_optics() {
  if [ -z "${OPL_HW_SAMPLE_OPTICS:-}" ]; then
    command -v ethtool >/dev/null 2>&1 || return 0
    [ -d /sys/class/net ] || return 0
  fi
  local body rc
  body="$(OPL_HW_SAMPLE_OPTICS="${OPL_HW_SAMPLE_OPTICS:-}" "${PY_BIN}" - <<'PY'
import json, os, re, subprocess, time

now = int(time.time())
sample = os.environ.get("OPL_HW_SAMPLE_OPTICS", "")

def esc(s):
    return (s or "").strip().replace("\\", "\\\\").replace('"', '\\"').replace("\n", " ")

def parse_dbm(txt, patterns):
    for pat in patterns:
        m = re.search(pat + r"\s*:\s*.*?(?:/\s*)?(-inf|[-+]?\d+(?:\.\d+)?)\s*dBm", txt, re.I)
        if m:
            raw = m.group(1).lower()
            return -40.0 if raw == "-inf" else float(raw)
    return None

def parse_temp(txt):
    m = re.search(r"Module temperature\s*:\s*([-+]?\d+(?:\.\d+)?)\s*degrees\s*C", txt, re.I)
    return float(m.group(1)) if m else None

def parse_field(txt, field):
    m = re.search(r"(?m)^\s*" + re.escape(field) + r"\s*:\s*(.+)$", txt, re.I)
    return m.group(1).strip() if m else ""

def parse_ethtool_dom(iface, operstate, txt):
    rx = parse_dbm(txt, [r"Receiver signal average optical power", r"Laser rx power(?:\s*\(Channel 1\))?"])
    tx = parse_dbm(txt, [r"Laser output power", r"Laser tx power(?:\s*\(Channel 1\))?"])
    temp = parse_temp(txt)
    if rx is None and tx is None and temp is None:
        return None
    vendor = parse_field(txt, "Vendor name") or "unknown"
    pn = parse_field(txt, "Vendor PN") or "unknown"
    return {
        "iface": iface,
        "operstate": (operstate or "unknown").strip().lower(),
        "vendor": vendor,
        "pn": pn,
        "rx": rx,
        "tx": tx,
        "temp": temp,
    }

def should_probe_optical_eeprom(ethtool_info):
    if not ethtool_info:
        return True
    port_m = re.search(r"^\s*Port:\s*(.+?)\s*$", ethtool_info, re.M)
    sup_m = re.search(r"^\s*Supported ports:\s*\[([^\]]*)\]", ethtool_info, re.M)
    port_val = (port_m.group(1) if port_m else "").strip().lower()
    sup_tokens = [tok.strip().lower() for tok in (sup_m.group(1) if sup_m else "").split() if tok.strip()]
    optical_hints = ("fibre", "fiber", "da", "direct", "backplane", "sfp", "qsfp")
    if any(h in port_val for h in optical_hints):
        return True
    if any(any(h in tok for h in optical_hints) for tok in sup_tokens):
        return True
    if port_val in ("twisted pair", "tp", "mii", "other", "none"):
        return False
    if sup_m is not None and (not sup_tokens or all(tok in ("tp", "mii", "aui", "bnc") for tok in sup_tokens)):
        return False
    return True

items = []
if sample:
    for entry in json.loads(sample):
        if "ethtool_info" in entry and not should_probe_optical_eeprom(entry.get("ethtool_info", "")):
            continue
        parsed = parse_ethtool_dom(entry["iface"], entry.get("operstate", "unknown"), entry.get("ethtool", ""))
        if parsed:
            items.append(parsed)
else:
    skip_prefixes = ("lo", "bond", "docker", "br-", "veth", "virbr", "tailscale", "tun", "tap", "cni", "flannel", "cali", "ovs", "wg", "kube")
    for iface in sorted(os.listdir("/sys/class/net")):
        if iface == "lo" or iface.startswith(skip_prefixes):
            continue
        dev_path = f"/sys/class/net/{iface}/device"
        if not os.path.exists(dev_path):
            continue
        try:
            info_res = subprocess.run(
                ["timeout", "2", "ethtool", iface],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                universal_newlines=True,
                check=False,
            )
            if info_res.returncode == 0 and info_res.stdout and not should_probe_optical_eeprom(info_res.stdout):
                continue
        except OSError:
            pass
        try:
            oper = open(f"/sys/class/net/{iface}/operstate", "r").read().strip()
        except Exception:
            oper = "unknown"
        try:
            res = subprocess.run(
                ["timeout", "3", "ethtool", "-m", iface],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                universal_newlines=True,
                check=False,
            )
        except OSError:
            continue
        if res.returncode != 0 or not res.stdout:
            continue
        parsed = parse_ethtool_dom(iface, oper, res.stdout)
        if parsed:
            items.append(parsed)

if not items:
    raise SystemExit(9)

lines = [
    "# HELP opl_nic_optical_rx_dbm Transceiver optical RX power in dBm from ethtool -m",
    "# TYPE opl_nic_optical_rx_dbm gauge",
    "# HELP opl_nic_optical_tx_dbm Transceiver optical TX power in dBm from ethtool -m",
    "# TYPE opl_nic_optical_tx_dbm gauge",
    "# HELP opl_nic_optical_temp_celsius Transceiver module temperature in Celsius from ethtool -m",
    "# TYPE opl_nic_optical_temp_celsius gauge",
    "# HELP opl_optics_collector_timestamp_seconds Unix timestamp when optical transceiver metrics were collected",
    "# TYPE opl_optics_collector_timestamp_seconds gauge",
]
for it in items:
    lbl = 'iface="%s",operstate="%s",vendor="%s",pn="%s"' % (
        esc(it["iface"]), esc(it["operstate"]), esc(it["vendor"]), esc(it["pn"])
    )
    if it["rx"] is not None:
        lines.append("opl_nic_optical_rx_dbm{%s} %.2f" % (lbl, it["rx"]))
    if it["tx"] is not None:
        lines.append("opl_nic_optical_tx_dbm{%s} %.2f" % (lbl, it["tx"]))
    if it["temp"] is not None:
        lines.append("opl_nic_optical_temp_celsius{%s} %.2f" % (lbl, it["temp"]))
lines.append("opl_optics_collector_timestamp_seconds %d" % now)
print("\n".join(lines))
PY
)" || {
    rc=$?
    [ "${rc}" -eq 9 ] && return 0
    return "${rc}"
  }
  atomic_write_prom "opl_optics" "${body}"
}

collect_dfs() {
  local dfs_out=""
  local fs_cmd="${_HW_FS_CMD:-dfs}"
  local fs_pfx="${_HW_FS_PREFIX:-opl_dfs}"
  if [ -n "${OPL_HW_SAMPLE_dfs:-}" ]; then
    dfs_out="${OPL_HW_SAMPLE_dfs}"
  else
    command -v "${fs_cmd}" >/dev/null 2>&1 || return 0
    dfs_out="$(timeout 10 "${fs_cmd}" -s 2>/dev/null || true)"
  fi
  [ -n "${dfs_out}" ] || return 0

  local body
  body="$(dfs_OUT="${dfs_out}" FS_CMD="${fs_cmd}" FS_PFX="${fs_pfx}" "${PY_BIN}" - <<'PY'
import os, re, time

now = int(time.time())
txt = os.environ.get("dfs_OUT", "")
fs_cmd = os.environ.get("FS_CMD", "dfs")
fs_pfx = os.environ.get("FS_PFX", "opl_dfs")

health = 0
if "HEALTH_ERR" in txt:
    health = 2
elif "HEALTH_WARN" in txt:
    health = 1

near_full = 0
m_nf = re.search(r"(\d+)\s+near\s+full\s+osd", txt, re.I)
if m_nf:
    near_full = int(m_nf.group(1))

osd_total = osd_up = osd_in = 0
m_osd = re.search(r"(\d+)\s+osds:\s+(\d+)\s+up,\s+(\d+)\s+in", txt, re.I)
if m_osd:
    osd_total, osd_up, osd_in = int(m_osd.group(1)), int(m_osd.group(2)), int(m_osd.group(3))

unit_tb = {"KB": 1e-9, "MB": 1e-6, "GB": 1e-3, "TB": 1.0, "PB": 1000.0}
used_tb = total_tb = 0.0
used_ratio = 0.0
m_cap = re.search(r"([\d.]+)\s+([KMGTPE]B)\s+used,\s+[\d.]+\s+[KMGTPE]B\s*/\s+([\d.]+)\s+([KMGTPE]B)\s+avail", txt)
if m_cap:
    used_tb = float(m_cap.group(1)) * unit_tb.get(m_cap.group(2), 1.0)
    avail_total = float(m_cap.group(3)) * unit_tb.get(m_cap.group(4), 1.0)
    total_tb = avail_total
    if total_tb > 0:
        used_ratio = used_tb / total_tb

lines = [
    f"# HELP {fs_pfx}_health_status {fs_cmd} cluster health (0=OK, 1=WARN, 2=ERR)",
    f"# TYPE {fs_pfx}_health_status gauge",
    f"{fs_pfx}_health_status %d" % health,
    f"# HELP {fs_pfx}_osd_total Total configured OSD count",
    f"# TYPE {fs_pfx}_osd_total gauge",
    f"{fs_pfx}_osd_total %d" % osd_total,
    f"# HELP {fs_pfx}_osd_up Currently up OSD count",
    f"# TYPE {fs_pfx}_osd_up gauge",
    f"{fs_pfx}_osd_up %d" % osd_up,
    f"# HELP {fs_pfx}_osd_in Currently in OSD count",
    f"# TYPE {fs_pfx}_osd_in gauge",
    f"{fs_pfx}_osd_in %d" % osd_in,
    f"# HELP {fs_pfx}_near_full_osds Count of near-full OSDs reported by {fs_cmd}",
    f"# TYPE {fs_pfx}_near_full_osds gauge",
    f"{fs_pfx}_near_full_osds %d" % near_full,
    f"# HELP {fs_pfx}_used_ratio {fs_cmd} raw used ratio (0..1)",
    f"# TYPE {fs_pfx}_used_ratio gauge",
    f"{fs_pfx}_used_ratio %.4f" % used_ratio,
    f"# HELP {fs_pfx}_collector_timestamp_seconds Unix timestamp when {fs_cmd} metrics were collected",
    f"# TYPE {fs_pfx}_collector_timestamp_seconds gauge",
    f"{fs_pfx}_collector_timestamp_seconds %d" % now,
]
print("\n".join(lines))
PY
)"
  atomic_write_prom "${fs_pfx}" "${body}"
}

collect_gpu() {
  local has_nv=0 has_ppu=0
  if [ -z "${OPL_HW_SAMPLE_GPU_NVIDIA:-}" ] && [ -z "${OPL_HW_SAMPLE_GPU_PPU:-}" ]; then
    command -v nvidia-smi >/dev/null 2>&1 && has_nv=1
    command -v ppu-smi >/dev/null 2>&1 && has_ppu=1
    if [ "${has_nv}" = "0" ] && [ "${has_ppu}" = "0" ]; then
      return 0
    fi
  fi

  local body
  body="$("${PY_BIN}" - <<'PY'
import os, re, subprocess, time

now = int(time.time())
nv_sample = os.environ.get("OPL_HW_SAMPLE_GPU_NVIDIA")
ppu_sample = os.environ.get("OPL_HW_SAMPLE_GPU_PPU")

temp_lines = []
util_lines = []
mused_lines = []
mtot_lines = []
pwr_lines = []
ecc_lines = []

def which(cmd):
    for d in os.environ.get("PATH", "").split(os.pathsep):
        p = os.path.join(d, cmd)
        if os.path.isfile(p) and os.access(p, os.X_OK):
            return p
    return None

def parse_nv(txt):
    for raw in txt.splitlines():
        parts = [x.strip() for x in raw.split(",")]
        if len(parts) < 6:
            continue
        idx, temp, util, m_used, m_tot, pwr = parts[:6]
        ecc = parts[6] if len(parts) >= 7 else ""
        try:
            temp_lines.append('opl_gpu_temp_celsius{gpu="%s"} %.2f' % (idx, float(temp)))
            util_lines.append('opl_gpu_util_ratio{gpu="%s"} %.4f' % (idx, float(util) / 100.0))
            mused_lines.append('opl_gpu_mem_used_bytes{gpu="%s"} %d' % (idx, int(float(m_used) * 1024 * 1024)))
            mtot_lines.append('opl_gpu_mem_total_bytes{gpu="%s"} %d' % (idx, int(float(m_tot) * 1024 * 1024)))
            pwr_lines.append('opl_gpu_power_watts{gpu="%s"} %.2f' % (idx, float(pwr)))
        except ValueError:
            continue
        if ecc.isdigit():
            ecc_lines.append('opl_gpu_ecc_uncorrected_total{gpu="%s"} %d' % (idx, int(ecc)))

def parse_ppu(txt):
    raw_lines = txt.splitlines()
    for i, ln in enumerate(raw_lines):
        m1 = re.match(r"^\|\s*(\d+)\s+PPU-\S+.*?\|\s*([0-9a-fA-F:\.]+)\s*\|\s*(\d+|N/A)\s*\|", ln)
        if not m1 or i + 1 >= len(raw_lines):
            continue
        idx = m1.group(1)
        ecc = m1.group(3)
        nxt = raw_lines[i + 1]
        mt = re.search(r"(\d+(?:\.\d+)?)\s*C\b", nxt)
        mp = re.search(r"(\d+(?:\.\d+)?)\s*W\s*/", nxt)
        mm = re.search(r"(\d+)\s*MiB\s*/\s*(\d+)\s*MiB", nxt)
        mu = re.search(r"(\d+(?:\.\d+)?)\s*%", nxt)
        if not (mt and mp and mm and mu):
            continue
        temp_lines.append('opl_gpu_temp_celsius{gpu="%s"} %.2f' % (idx, float(mt.group(1))))
        util_lines.append('opl_gpu_util_ratio{gpu="%s"} %.4f' % (idx, float(mu.group(1)) / 100.0))
        mused_lines.append('opl_gpu_mem_used_bytes{gpu="%s"} %d' % (idx, int(mm.group(1)) * 1024 * 1024))
        mtot_lines.append('opl_gpu_mem_total_bytes{gpu="%s"} %d' % (idx, int(mm.group(2)) * 1024 * 1024))
        pwr_lines.append('opl_gpu_power_watts{gpu="%s"} %.2f' % (idx, float(mp.group(1))))
        if ecc.isdigit():
            ecc_lines.append('opl_gpu_ecc_uncorrected_total{gpu="%s"} %d' % (idx, int(ecc)))

if nv_sample is not None:
    parse_nv(nv_sample)
elif ppu_sample is not None:
    parse_ppu(ppu_sample)
elif which("nvidia-smi"):
    p = subprocess.Popen(
        ["timeout", "6", "nvidia-smi",
         "--query-gpu=index,temperature.gpu,utilization.gpu,memory.used,memory.total,power.draw,ecc.errors.uncorrected.volatile.total",
         "--format=csv,noheader,nounits"],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    )
    out, _ = p.communicate()
    if not isinstance(out, str):
        out = out.decode("utf-8", "replace")
    parse_nv(out)
elif which("ppu-smi"):
    p = subprocess.Popen(["timeout", "6", "ppu-smi"], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    out, _ = p.communicate()
    if not isinstance(out, str):
        out = out.decode("utf-8", "replace")
    parse_ppu(out)

if not temp_lines:
    raise SystemExit(9)

gpu_count = len(temp_lines)
xid_sample = os.environ.get("OPL_HW_SAMPLE_DMESG")
if xid_sample is not None:
    dmesg_txt = xid_sample
else:
    try:
        dp = subprocess.Popen(["timeout", "4", "dmesg"], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        dout, _ = dp.communicate()
        dmesg_txt = dout.decode("utf-8", "replace") if not isinstance(dout, str) else dout
    except Exception:
        dmesg_txt = ""

ack_file = os.environ.get("OPL_NHC_XID_ACK_FILE", "/var/lib/opl-nhc/xid-ack.uptime")
cur_up_sample = os.environ.get("OPL_NHC_SAMPLE_UPTIME")
ack_sec = None
try:
    if cur_up_sample:
        cur_up = float(cur_up_sample)
    elif os.path.exists("/proc/uptime"):
        cur_up = float(open("/proc/uptime", "r").read().split()[0])
    else:
        cur_up = None
    if os.path.isfile(ack_file):
        val = float(open(ack_file, "r").read().strip().splitlines()[0])
        if val >= 0 and (cur_up is None or val <= cur_up + 1.0):
            ack_sec = val
except Exception:
    ack_sec = None

xid_pat = re.compile(r"NVRM: Xid.*: *(?:48|63|64|74|79|94|95)(?:[^0-9]|$)")
ts_pat = re.compile(r"^\s*\[\s*([0-9]+(?:\.[0-9]+)?)\s*\]")
xid_fatal_cnt = 0
for dline in dmesg_txt.splitlines():
    if not xid_pat.search(dline):
        continue
    if ack_sec is not None:
        m_ts = ts_pat.match(dline)
        if m_ts and float(m_ts.group(1)) <= ack_sec:
            continue
    xid_fatal_cnt += 1

lines = []
lines.extend(["# HELP opl_gpu_count Total detected GPU/PPU device count on host", "# TYPE opl_gpu_count gauge"])
lines.append("opl_gpu_count %d" % gpu_count)
lines.extend(["# HELP opl_gpu_xid_critical_total Critical hardware Xid errors seen in kernel ring buffer (post-ack)", "# TYPE opl_gpu_xid_critical_total gauge"])
lines.append("opl_gpu_xid_critical_total %d" % xid_fatal_cnt)
lines.extend(["# HELP opl_gpu_temp_celsius GPU/PPU temperature in Celsius", "# TYPE opl_gpu_temp_celsius gauge"])
lines.extend(temp_lines)
lines.extend(["# HELP opl_gpu_util_ratio GPU/PPU core utilization ratio (0..1)", "# TYPE opl_gpu_util_ratio gauge"])
lines.extend(util_lines)
lines.extend(["# HELP opl_gpu_mem_used_bytes GPU/PPU memory used in bytes", "# TYPE opl_gpu_mem_used_bytes gauge"])
lines.extend(mused_lines)
lines.extend(["# HELP opl_gpu_mem_total_bytes GPU/PPU memory total in bytes", "# TYPE opl_gpu_mem_total_bytes gauge"])
lines.extend(mtot_lines)
lines.extend(["# HELP opl_gpu_power_watts GPU/PPU current power draw in Watts", "# TYPE opl_gpu_power_watts gauge"])
lines.extend(pwr_lines)
if ecc_lines:
    lines.extend(["# HELP opl_gpu_ecc_uncorrected_total GPU/PPU volatile uncorrected ECC error count", "# TYPE opl_gpu_ecc_uncorrected_total gauge"])
    lines.extend(ecc_lines)
lines.extend([
    "# HELP opl_gpu_collector_timestamp_seconds Unix timestamp when GPU/PPU metrics were collected",
    "# TYPE opl_gpu_collector_timestamp_seconds gauge",
    "opl_gpu_collector_timestamp_seconds %d" % now,
])
print("\n".join(lines))
PY
)" || {
    rc=$?
    [ "${rc}" -eq 9 ] && return 0
    return "${rc}"
  }
  atomic_write_prom "opl_gpu" "${body}"
}

collect_bond() {
  if [ -z "${OPL_HW_SAMPLE_BOND:-}" ]; then
    local has_bond=0
    for f in /proc/net/bonding/*; do
      [ -r "$f" ] && has_bond=1 && break
    done
    [ "${has_bond}" -eq 1 ] || return 0
  fi

  local body
  body="$("${PY_BIN}" - <<'PY'
import glob, json, os, re, time

now = int(time.time())
sample = os.environ.get("OPL_HW_SAMPLE_BOND")

def norm_mode(raw):
    low = raw.lower()
    if "802.3ad" in low:
        return "802.3ad"
    if "xor" in low:
        return "balance-xor"
    if "active-backup" in low:
        return "active-backup"
    if "adaptive load balancing" in low or "balance-alb" in low:
        return "balance-alb"
    if "transmit load balancing" in low or "balance-tlb" in low:
        return "balance-tlb"
    if "round-robin" in low or "balance-rr" in low:
        return "balance-rr"
    return "other"

def parse_bond_text(name, speed_mbps, txt):
    m_mode = re.search(r"(?m)^Bonding Mode:\s*(.+)$", txt)
    mode = norm_mode(m_mode.group(1)) if m_mode else "other"
    blocks = re.split(r"(?m)^Slave Interface:\s*", txt)[1:]
    slave_cnt = len(blocks)
    active_cnt = 0
    churned = 0
    aggs = set()
    for b in blocks:
        if re.search(r"(?m)^\s*MII Status:\s*up\b", b, re.I):
            active_cnt += 1
        if mode == "802.3ad":
            if re.search(r"(?m)^\s*Partner Churn State:\s*churned\b", b, re.I):
                churned += 1
            ma = re.search(r"(?m)^\s*Aggregator ID:\s*(\d+)\b", b)
            if ma:
                aggs.add(ma.group(1))
    if mode == "802.3ad" and churned == 0 and len(aggs) > 1:
        churned = len(aggs) - 1
    return {
        "bond": name,
        "mode": mode,
        "slave_cnt": slave_cnt,
        "active_cnt": active_cnt,
        "speed_mbps": speed_mbps,
        "churned": churned,
    }

items = []
if sample is not None:
    for entry in json.loads(sample):
        items.append(parse_bond_text(entry["name"], int(entry.get("speed", 0)), entry["content"]))
else:
    for path in sorted(glob.glob("/proc/net/bonding/*")):
        bname = os.path.basename(path)
        try:
            txt = open(path, "r").read()
        except Exception:
            continue
        sp_path = "/sys/class/net/%s/speed" % bname
        spd = 0
        try:
            v = int(open(sp_path, "r").read().strip())
            if v > 0:
                spd = v
        except Exception:
            spd = 0
        items.append(parse_bond_text(bname, spd, txt))

if not items:
    raise SystemExit(9)

lines = [
    "# HELP opl_bond_slave_count Configured slave count in bond interface",
    "# TYPE opl_bond_slave_count gauge",
    "# HELP opl_bond_active_slaves Slave interfaces with MII Status up",
    "# TYPE opl_bond_active_slaves gauge",
    "# HELP opl_bond_speed_mbps Current bond interface speed in Mbps",
    "# TYPE opl_bond_speed_mbps gauge",
    "# HELP opl_bond_lacp_churned_slaves Churned or split-aggregator slaves in 802.3ad LACP mode",
    "# TYPE opl_bond_lacp_churned_slaves gauge",
    "# HELP opl_bond_collector_timestamp_seconds Unix timestamp when bond metrics were collected",
    "# TYPE opl_bond_collector_timestamp_seconds gauge",
]
for it in items:
    lbl = 'bond="%s",mode="%s"' % (it["bond"], it["mode"])
    lines.append("opl_bond_slave_count{%s} %d" % (lbl, it["slave_cnt"]))
    lines.append("opl_bond_active_slaves{%s} %d" % (lbl, it["active_cnt"]))
    lines.append("opl_bond_speed_mbps{%s} %d" % (lbl, it["speed_mbps"]))
    lines.append("opl_bond_lacp_churned_slaves{%s} %d" % (lbl, it["churned"]))
lines.append("opl_bond_collector_timestamp_seconds %d" % now)
print("\n".join(lines))
PY
)" || {
    rc=$?
    [ "${rc}" -eq 9 ] && return 0
    return "${rc}"
  }
  atomic_write_prom "opl_bond" "${body}"
}

collect_pro6000() {
  local prom_file="${TEXTFILE_DIR}/opl_pro6000_ai.prom"
  if [ -z "${OPL_HW_SAMPLE_PRO6000:-}" ]; then
    local infer_active="${OPL_PRO6000_INFERENCE_ACTIVE:-}"
    if [ -z "${infer_active}" ]; then
      if [ -d /etc/llmv1 ] && {
        systemctl is-active --quiet llmv1-router.service 2>/dev/null \
        || (command -v docker >/dev/null 2>&1 && timeout 3 docker ps --filter status=running --format '{{.Names}}' 2>/dev/null | grep -qE '^llmv1-(prod|helios)-')
      }; then
        infer_active=1
      else
        infer_active=0
      fi
    fi
    if [ "${infer_active}" != "1" ]; then
      rm -f "${prom_file}"
      return 0
    fi
  fi
  local body
  body="$(OPL_HW_SAMPLE_PRO6000="${OPL_HW_SAMPLE_PRO6000:-}" "${PY_BIN}" - <<'PY'
import http.client, json, os, re, time

now = int(time.time())
sample_raw = os.environ.get("OPL_HW_SAMPLE_PRO6000", "")
sample_map = json.loads(sample_raw) if sample_raw else None

lines = [
    "# HELP opl_vllm_engine_up Whether local inference endpoint (vLLM or Helios) is responding (1/0)",
    "# TYPE opl_vllm_engine_up gauge",
    "# HELP opl_vllm_running_requests Current running requests",
    "# TYPE opl_vllm_running_requests gauge",
    "# HELP opl_vllm_waiting_requests Current waiting requests",
    "# TYPE opl_vllm_waiting_requests gauge",
    "# HELP opl_vllm_kv_usage_ratio Current KV cache usage ratio (0..1)",
    "# TYPE opl_vllm_kv_usage_ratio gauge",
    "# HELP opl_vllm_prefix_cache_hit_ratio Cumulative prefix cache hit ratio (0..1)",
    "# TYPE opl_vllm_prefix_cache_hit_ratio gauge",
    "# HELP opl_pro6000_collector_timestamp_seconds Unix timestamp when Pro6000 inference metrics were collected",
    "# TYPE opl_pro6000_collector_timestamp_seconds gauge",
]

def parse_prom_text(txt):
    if txt is None:
        return None
    vals = {}
    for ln in txt.splitlines():
        if not ln or ln.startswith("#"):
            continue
        m = re.match(r'^([a-zA-Z0-9_:]+)(?:\{[^}]*\})?\s+([-+]?[0-9.eE+-]+)', ln)
        if m:
            k, v = m.group(1), float(m.group(2))
            vals[k] = vals.get(k, 0.0) + v
    return vals

def fetch_prom(svc, port):
    if sample_map is not None:
        return parse_prom_text(sample_map.get(svc))
    conn = None
    try:
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=2.5)
        conn.request("GET", "/metrics")
        resp = conn.getresponse()
        if resp.status != 200:
            return None
        txt = resp.read().decode("utf-8", errors="replace")
        return parse_prom_text(txt)
    except Exception:
        return None
    finally:
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass

def discover_targets():
    if sample_map is not None:
        return [("llmv1-n0", 8101), ("llmv1-n1", 8102)]
    env_path = os.environ.get("OPL_PRO6000_ROUTER_ENV", "/etc/llmv1/router.env")
    if os.path.isfile(env_path):
        try:
            workers_raw = ""
            with open(env_path, "r", encoding="utf-8", errors="replace") as fh:
                for raw_ln in fh:
                    ln = raw_ln.strip()
                    if ln.startswith("ROUTER_WORKERS="):
                        workers_raw = ln.split("=", 1)[1].strip().strip('"').strip("'")
                        break
            discovered = []
            for idx, tok in enumerate(workers_raw.split()):
                mp = re.search(r":(\d{2,5})(?:/|$)", tok)
                if mp:
                    discovered.append(("llmv1-n%d" % idx, int(mp.group(1))))
            if discovered:
                return discovered
        except OSError:
            pass
    return [("llmv1-n0", 8101), ("llmv1-n1", 8102)]

for svc, port in discover_targets():
    m = fetch_prom(svc, port)
    if m is None:
        lines.append('opl_vllm_engine_up{instance="%s"} 0' % svc)
        continue
    lines.append('opl_vllm_engine_up{instance="%s"} 1' % svc)
    if any(k.startswith("flare_") for k in m):
        run = m.get("flare_active_requests", m.get("flare_http_inflight_requests", 0.0))
        wait = m.get("flare_pending_requests", 0.0)
        kv = m.get("flare_kv_cache_usage_ratio", 0.0)
        pq = m.get("flare_cache_lookup_tokens_total", 0.0)
        ph = m.get("flare_cache_reused_tokens_total", 0.0)
        if pq <= 0:
            pq = m.get("flare_cache_lookups_total", 0.0)
            ph = m.get("flare_cache_hits_total", 0.0)
    else:
        run = m.get("vllm:num_requests_running", 0.0)
        wait = m.get("vllm:num_requests_waiting", 0.0)
        kv = m.get("vllm:kv_cache_usage_perc", m.get("vllm:gpu_cache_usage_perc", 0.0))
        pq = m.get("vllm:prefix_cache_queries_total", 0.0)
        ph = m.get("vllm:prefix_cache_hits_total", 0.0)
    ph_ratio = min(1.0, max(0.0, ph / pq)) if pq > 0 else 0.0
    lines.append('opl_vllm_running_requests{instance="%s"} %d' % (svc, int(run)))
    lines.append('opl_vllm_waiting_requests{instance="%s"} %d' % (svc, int(wait)))
    lines.append('opl_vllm_kv_usage_ratio{instance="%s"} %.4f' % (svc, kv))
    lines.append('opl_vllm_prefix_cache_hit_ratio{instance="%s"} %.4f' % (svc, ph_ratio))

lines.append("opl_pro6000_collector_timestamp_seconds %d" % now)
print("\n".join(lines))
PY
)"
  atomic_write_prom "opl_pro6000_ai" "${body}"
}

collect_ipmi() {
  if [ -z "${OPL_HW_SAMPLE_IPMI:-}" ]; then
    command -v ipmitool >/dev/null 2>&1 || return 0
    if [ ! -c /dev/ipmi0 ] && [ ! -c /dev/ipmi/0 ] && [ ! -c /dev/ipmidev/0 ]; then
      return 0
    fi
  fi
  local body rc
  body="$(OPL_HW_SAMPLE_IPMI="${OPL_HW_SAMPLE_IPMI:-}" "${PY_BIN}" - <<'PY'
import os, re, subprocess, time

now = int(time.time())
sample = os.environ.get("OPL_HW_SAMPLE_IPMI", "")
if sample:
    sdr_txt = sample
else:
    res = subprocess.run(
        ["timeout", "15", "ipmitool", "sdr"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        universal_newlines=True,
        check=False,
    )
    if res.returncode != 0 or not res.stdout:
        raise SystemExit(9)
    sdr_txt = res.stdout

total_watts = None
psu_watts_sum = 0.0
psu_watts_cnt = 0
inlets = []
psu_inlets = []
exhausts = []

for raw_ln in sdr_txt.splitlines():
    parts = [p.strip() for p in raw_ln.split("|")]
    if len(parts) < 3:
        continue
    name, reading, status = parts[0], parts[1], parts[2].lower()
    if status in ("ns", "na", "disabled") or "no reading" in reading.lower():
        continue
    mw = re.search(r"([-+]?\d+(?:\.\d+)?)\s*Watts\b", reading, re.I)
    if mw:
        wval = float(mw.group(1))
        if 0.0 <= wval <= 50000.0:
            if wval > 0.0 and re.search(r"^(?:total[ _-]*power|pwr[ _-]*consumption|sys(?:tem)?[ _-]*power)$", name, re.I):
                total_watts = wval
            elif re.search(r"^(?:ps|psu)\d+[ _-]*(?:input[ _-]*)?(?:power|pwr|input|pin)$", name, re.I):
                psu_watts_sum += wval
                if wval > 0.0:
                    psu_watts_cnt += 1
        continue
    mt = re.search(r"([-+]?\d+(?:\.\d+)?)\s*degrees\s*C\b", reading, re.I)
    if mt:
        tval = float(mt.group(1))
        if "margin" in name.lower() or "dts" in name.lower() or not (2.0 <= tval <= 115.0):
            continue
        if re.search(r"(?:ps|psu)\d*[ _-]*inlet", name, re.I):
            psu_inlets.append(tval)
        elif re.search(r"^(?:inlet(?:[ _-]*temp(?:erature)?)?|ambient(?:[ _-]*temp(?:erature)?)?|intake(?:[ _-]*temp(?:erature)?)?|front(?:[ _-]*panel)?[ _-]*temp(?:erature)?|board[ _-]*inlet|sys(?:tem)?[ _-]*inlet)$", name, re.I):
            inlets.append(tval)
        elif re.search(r"^(?:outlet(?:[ _-]*temp(?:erature)?)?|exhaust(?:[ _-]*temp(?:erature)?)?|exit[ _-]*air[ _-]*temp(?:erature)?|rear[ _-]*temp(?:erature)?|(?:board|mb)[ _-]*(?:outlet|exhaust)(?:[ _-]*temp(?:erature)?)?)$", name, re.I):
            exhausts.append(tval)

if total_watts is None and psu_watts_cnt > 0 and psu_watts_sum > 0.0:
    total_watts = psu_watts_sum
inlet_c = min(inlets) if inlets else (min(psu_inlets) if psu_inlets else None)
exhaust_c = max(exhausts) if exhausts else None

if total_watts is None and inlet_c is None and exhaust_c is None:
    raise SystemExit(9)

lines = [
    "# HELP opl_ipmi_power_watts Chassis total power draw in Watts via local IPMI SDR",
    "# TYPE opl_ipmi_power_watts gauge",
    "# HELP opl_ipmi_inlet_temp_celsius Chassis inlet/ambient temperature in Celsius via local IPMI SDR",
    "# TYPE opl_ipmi_inlet_temp_celsius gauge",
    "# HELP opl_ipmi_exhaust_temp_celsius Chassis outlet/exhaust temperature in Celsius via local IPMI SDR",
    "# TYPE opl_ipmi_exhaust_temp_celsius gauge",
    "# HELP opl_ipmi_collector_timestamp_seconds Unix timestamp when local IPMI metrics were collected",
    "# TYPE opl_ipmi_collector_timestamp_seconds gauge",
]
if total_watts is not None:
    lines.append("opl_ipmi_power_watts %.1f" % total_watts)
if inlet_c is not None:
    lines.append("opl_ipmi_inlet_temp_celsius %.1f" % inlet_c)
if exhaust_c is not None:
    lines.append("opl_ipmi_exhaust_temp_celsius %.1f" % exhaust_c)
lines.append("opl_ipmi_collector_timestamp_seconds %d" % now)
print("\n".join(lines))
PY
)" || {
    rc=$?
    [ "${rc}" -eq 9 ] && return 0
    return "${rc}"
  }
  atomic_write_prom "opl_ipmi" "${body}"
}

self_test() {
  local tmpd
  tmpd="$(mktemp -d)"
  trap 'rm -rf "'"${tmpd}"'"' RETURN

  TEXTFILE_DIR="${tmpd}"
  local sample_dfs
  sample_dfs=$'cluster 0a\n health HEALTH_WARN\n 150 near full osd(s)\n osdmap e671: 174 osds: 174 up, 174 in\n pgmap v1: 5120 pgs, 3 pools, 1689 TB data\n 2545 TB used, 255 TB / 2800 TB avail'
  OPL_HW_SAMPLE_dfs="${sample_dfs}" collect_dfs
  OPL_HW_SAMPLE_SMART='[["sda", 1, 34], ["sdbk", 0, null]]' \
  OPL_HW_SAMPLE_MEGARAID='[[0, "SMART overall-health self-assessment test result: PASSED\n  1 Raw_Read_Error_Rate     0x000b   100   090   050    Pre-fail  Always       -       0\n  5 Reallocated_Sector_Ct   0x0033   100   100   010    Pre-fail  Always       -       232\n  9 Power_On_Hours          0x0032   001   001   000    Old_age   Always       -       58403\n194 Temperature_Celsius     0x0022   100   100   000    Old_age   Always       -       31 (Min/Max 19/42)\n198 Offline_Uncorrectable   0x0030   100   100   000    Old_age   Offline      -       28\nDevice Error Count: 1898 (device log contains only the most recent 20 errors)\nError 1898 [17] occurred at disk power-on lifetime: 58346 hours\n  40 -- 51 00 00 00 00 31 54 4a 4f 40 00  Error: UNC at LBA = 0x31544a4f\n"], [1, "SMART Health Status: FAILED\nCurrent Drive Temperature: 49 C\nElements in grown defect list: 12\n"], [2, "SMART overall-health self-assessment test result: PASSED\n  5 Reallocated_Sector_Ct   0x0033   100   100   010    Pre-fail  Always       -       3\n  9 Power_On_Hours          0x0032   059   059   000    Old_age   Always       -       36746\nSMART Extended Comprehensive Error Log Version: 1 (5 sectors)\nDevice Error Count: 5\nError 5 [4] occurred at disk power-on lifetime: 35564 hours\n  40 -- 51 00 00 00 00 4c 00 2a 70 00 00  Error: UNC at LBA = 0x4c002a70\nError 4 [3] occurred at disk power-on lifetime: 35564 hours\n  40 -- 51 00 00 00 00 4c 00 2a 90 00 00  Error: UNC at LBA = 0x4c002a90\nError 3 [2] occurred at disk power-on lifetime: 35564 hours\n  40 -- 51 00 00 00 00 4c 00 2a 78 00 00  Error: UNC at LBA = 0x4c002a78\nError 2 [1] occurred at disk power-on lifetime: 35563 hours\n  40 -- 51 00 00 00 00 4c 00 2a 90 00 00  Error: UNC at LBA = 0x4c002a90\nError 1 [0] occurred at disk power-on lifetime: 35563 hours\n  40 -- 51 00 00 00 00 4c 00 2a 78 00 00  Error: UNC at LBA = 0x4c002a78\nSMART Error Log Version: 1\nATA Error Count: 5\nError 5 occurred at disk power-on lifetime: 35564 hours\n  40 51 00 ff ff ff 0f  Error: UNC at LBA = 0x0fffffff\nError 4 occurred at disk power-on lifetime: 35564 hours\n  40 51 00 ff ff ff 0f  Error: UNC at LBA = 0x0fffffff\n"], [9, "SMART overall-health self-assessment test result: PASSED\n  5 Reallocated_Sector_Ct   0x0033   100   100   010    Pre-fail  Always       -       0\n  9 Power_On_Hours          0x0032   001   001   000    Old_age   Always       -       58395\nATA Error Count: 2\nError 2 occurred at disk power-on lifetime: 5 hours\n  84 41 00 ff ff ff 40  Error: ICRC, ABRT at LBA = 0x00ffffff\n"]]' collect_smart

  grep -q '^opl_dfs_health_status 1$' "${tmpd}/opl_dfs.prom"
  grep -q '^opl_dfs_near_full_osds 150$' "${tmpd}/opl_dfs.prom"
  grep -q '^opl_smart_device_healthy{device="sdbk"} 0$' "${tmpd}/opl_smart.prom"
  grep -q '^opl_smart_device_healthy{device="megaraid_0"} 1$' "${tmpd}/opl_smart.prom"
  grep -q '^opl_smart_temperature_celsius{device="megaraid_0"} 31$' "${tmpd}/opl_smart.prom"
  grep -q '^opl_smart_reallocated_sectors{device="megaraid_0"} 232$' "${tmpd}/opl_smart.prom"
  grep -q '^opl_smart_uncorrectable_sectors{device="megaraid_0"} 28$' "${tmpd}/opl_smart.prom"
  grep -q '^opl_smart_raw_read_error_value{device="megaraid_0"} 100$' "${tmpd}/opl_smart.prom"
  grep -q '^opl_smart_media_unc_errors{device="megaraid_0"} 1898$' "${tmpd}/opl_smart.prom"
  grep -q '^opl_smart_recent_unc_within_168h{device="megaraid_0"} 1$' "${tmpd}/opl_smart.prom"
  grep -q '^opl_smart_device_healthy{device="megaraid_1"} 0$' "${tmpd}/opl_smart.prom"
  grep -q '^opl_smart_temperature_celsius{device="megaraid_1"} 49$' "${tmpd}/opl_smart.prom"
  grep -q '^opl_smart_reallocated_sectors{device="megaraid_1"} 12$' "${tmpd}/opl_smart.prom"
  grep -q '^opl_smart_media_unc_errors{device="megaraid_2"} 5$' "${tmpd}/opl_smart.prom"
  grep -q '^opl_smart_recent_unc_within_168h{device="megaraid_2"} 0$' "${tmpd}/opl_smart.prom"
  grep -q '^opl_smart_media_unc_errors{device="megaraid_9"} 0$' "${tmpd}/opl_smart.prom"
  grep -q '^opl_smart_recent_unc_within_168h{device="megaraid_9"} 0$' "${tmpd}/opl_smart.prom"
  grep -q '^opl_megaraid_drives_present 4$' "${tmpd}/opl_smart.prom"

  ZPOOL_LIST_OUT=$'dg1 146T 44T 101T 30% 0% ONLINE\ndg6 122048814120960 1073741824 122047740379136 0% 0% DEGRADED' \
  ZPOOL_STATUS_OUT=$'  pool: dg1\n state: ONLINE\n  scan: scrub repaired 0B in 0 days 00:05:00 with 0 errors on Sun Dec 13 02:15:30 2026\n config:\n  NAME STATE READ WRITE CKSUM\n  dg1 ONLINE 0 0 0\n\n  pool: dg6\n state: DEGRADED\n  scan: none requested\n config:\n  NAME STATE READ WRITE CKSUM\n  dg6 DEGRADED 0 0 1' \
  ZFS_RO_OUT=$'dg1\toff\ndg6\ton' \
  collect_zfs
  grep -q '^opl_zfs_pool_health{pool="dg6",state="DEGRADED"} 1$' "${tmpd}/opl_zfs.prom"
  grep -q '^opl_zfs_pool_readonly{pool="dg1"} 0$' "${tmpd}/opl_zfs.prom"
  grep -q '^opl_zfs_pool_readonly{pool="dg6"} 1$' "${tmpd}/opl_zfs.prom"
  grep -q '^opl_zfs_pool_last_scrub_timestamp_seconds{pool="dg6"} 0$' "${tmpd}/opl_zfs.prom"
  grep -q '^opl_zfs_pool_scrub_in_progress{pool="dg1"} 0$' "${tmpd}/opl_zfs.prom"
  grep -q '^opl_zfs_pool_scrub_in_progress{pool="dg6"} 0$' "${tmpd}/opl_zfs.prom"
  grep -Eq '^opl_zfs_pool_last_scrub_timestamp_seconds\{pool="dg1"\} [1-9][0-9]+$' "${tmpd}/opl_zfs.prom"
  ZPOOL_LIST_OUT=$'cache 62.8T 40.7T 22.1T 64% 24% ONLINE' \
  ZPOOL_STATUS_OUT=$'  pool: cache\n state: ONLINE\n  scan: scrub in progress since Wed Dec 16 02:00:02 2026\n config:\n  NAME STATE READ WRITE CKSUM\n  cache ONLINE 0 0 0' \
  ZFS_RO_OUT=$'cache\toff' \
  collect_zfs
  grep -q '^opl_zfs_pool_scrub_in_progress{pool="cache"} 1$' "${tmpd}/opl_zfs.prom"

  OPL_HW_SAMPLE_DMESG='[  100.250000] NVRM: Xid (PCI:0000:01:00): 79, GPU has fallen off the bus.' \
  OPL_HW_SAMPLE_GPU_NVIDIA=$'0, 41, 100, 26010, 40960, 200.80, 0\n1, 36, 0, 26594, 40960, 72.27, [Not Supported]' collect_gpu
  grep -q '^opl_gpu_temp_celsius{gpu="0"} 41.00$' "${tmpd}/opl_gpu.prom"
  grep -q '^opl_gpu_ecc_uncorrected_total{gpu="0"} 0$' "${tmpd}/opl_gpu.prom"
  grep -q '^opl_gpu_count 2$' "${tmpd}/opl_gpu.prom"
  grep -q '^opl_gpu_xid_critical_total 1$' "${tmpd}/opl_gpu.prom"

  # Verify monotonic uptime ack suppresses pre-ack Xid while preserving post-ack Xid
  printf '150.0\n' > "${tmpd}/xid.ack"
  OPL_NHC_XID_ACK_FILE="${tmpd}/xid.ack" OPL_NHC_SAMPLE_UPTIME=200.0 \
  OPL_HW_SAMPLE_DMESG=$'[  100.250000] NVRM: Xid (PCI:0000:01:00): 79, old\n[  180.500000] NVRM: Xid (PCI:0000:01:00): 48, new' \
  OPL_HW_SAMPLE_GPU_NVIDIA=$'0, 41, 100, 26010, 40960, 200.80, 0' collect_gpu
  grep -q '^opl_gpu_xid_critical_total 1$' "${tmpd}/opl_gpu.prom"

  OPL_HW_SAMPLE_GPU_PPU=$'| 0  PPU-ZW810E        N/A        | 00000001:C9:00.0     |                    0 |\n| N/A  32C   N/A       88W / 400W | 95068MiB / 98304MiB  |   0%        Default  |\n| 1  PPU-ZW810E        N/A        | 00000001:C8:00.0     |                    2 |\n| N/A  34C   N/A       86W / 400W | 97198MiB / 98304MiB  |  85%        Default  |' collect_gpu
  grep -q '^opl_gpu_temp_celsius{gpu="1"} 34.00$' "${tmpd}/opl_gpu.prom"
  grep -q '^opl_gpu_util_ratio{gpu="1"} 0.8500$' "${tmpd}/opl_gpu.prom"
  grep -q '^opl_gpu_ecc_uncorrected_total{gpu="1"} 2$' "${tmpd}/opl_gpu.prom"

  OPL_HW_SAMPLE_BOND='[{"name":"bond0","speed":10000,"content":"Bonding Mode: IEEE 802.3ad Dynamic link aggregation\nMII Status: up\nSlave Interface: eno34np1\nMII Status: up\nAggregator ID: 1\nPartner Churn State: churned\nSlave Interface: eno33np0\nMII Status: up\nAggregator ID: 2\nPartner Churn State: churned\n"}]' collect_bond
  grep -q '^opl_bond_slave_count{bond="bond0",mode="802.3ad"} 2$' "${tmpd}/opl_bond.prom"
  grep -q '^opl_bond_lacp_churned_slaves{bond="bond0",mode="802.3ad"} 2$' "${tmpd}/opl_bond.prom"

  OPL_HW_SAMPLE_BOND='[{"name":"bond0","speed":20000,"content":"Bonding Mode: adaptive load balancing\nMII Status: up\nSlave Interface: ens5f0np0\nMII Status: up\nSlave Interface: ens5f1np1\nMII Status: up\n"}]' collect_bond
  grep -q '^opl_bond_slave_count{bond="bond0",mode="balance-alb"} 2$' "${tmpd}/opl_bond.prom"
  grep -q '^opl_bond_speed_mbps{bond="bond0",mode="balance-alb"} 20000$' "${tmpd}/opl_bond.prom"

  OPL_HW_SAMPLE_OPTICS='[{"iface":"enp139s0f1np1","operstate":"up","ethtool":"\tVendor name : CEACENT\n\tVendor PN : AN8571\n\tLaser output power : 0.5680 mW / -2.46 dBm\n\tReceiver signal average optical power : 0.0822 mW / -10.85 dBm\n\tModule temperature : 28.86 degrees C / 83.95 degrees F\n"},{"iface":"ens5f0np0","operstate":"down","ethtool_info":"\tSupported ports: [ FIBRE ]\n\tPort: FIBRE\n","ethtool":"\tVendor name : HG GENUINE\n\tVendor PN : MTRA-3A90A-H3C\n\tLaser output power : 0.8145 mW / -0.89 dBm\n\tReceiver signal average optical power : 0.0000 mW / -inf dBm\n\tModule temperature : 33.73 degrees C / 92.71 degrees F\n"},{"iface":"eth-x722-0","operstate":"down","ethtool_info":"\tSupported ports: [  ]\n\tPort: Other\n","ethtool":"\tVendor name : SKIP\n\tVendor PN : X722\n\tLaser output power : 0.5000 mW / -3.00 dBm\n\tReceiver signal average optical power : 0.5000 mW / -3.00 dBm\n"},{"iface":"eth-rj45-0","operstate":"down","ethtool_info":"\tSupported ports: [ TP ]\n\tPort: Twisted Pair\n","ethtool":"\tVendor name : SKIP\n\tVendor PN : TP0\n\tLaser output power : 0.5000 mW / -3.00 dBm\n\tReceiver signal average optical power : 0.5000 mW / -3.00 dBm\n"}]' collect_optics
  grep -q '^opl_nic_optical_rx_dbm{iface="enp139s0f1np1",operstate="up",vendor="CEACENT",pn="AN8571"} -10.85$' "${tmpd}/opl_optics.prom"
  grep -q '^opl_nic_optical_tx_dbm{iface="enp139s0f1np1",operstate="up",vendor="CEACENT",pn="AN8571"} -2.46$' "${tmpd}/opl_optics.prom"
  grep -q '^opl_nic_optical_temp_celsius{iface="enp139s0f1np1",operstate="up",vendor="CEACENT",pn="AN8571"} 28.86$' "${tmpd}/opl_optics.prom"
  grep -q '^opl_nic_optical_rx_dbm{iface="ens5f0np0",operstate="down",vendor="HG GENUINE",pn="MTRA-3A90A-H3C"} -40.00$' "${tmpd}/opl_optics.prom"
  if grep -qE 'iface="(eth-x722-0|eth-rj45-0)"' "${tmpd}/opl_optics.prom"; then
    echo "Expected non-optical copper/other NICs to be skipped by ethtool pre-check" >&2
    exit 1
  fi

  # Verify collect_pro6000 parses hybrid vLLM (llmv1-n0) + Helios flare_* (llmv1-n1) metrics
  OPL_HW_SAMPLE_PRO6000='{"llmv1-n0":"vllm:num_requests_running 3\nvllm:num_requests_waiting 1\nvllm:kv_cache_usage_perc 0.425\nvllm:prefix_cache_queries_total 1000\nvllm:prefix_cache_hits_total 850\n","llmv1-n1":"flare_active_requests 2\nflare_pending_requests 0\nflare_kv_cache_usage_ratio 0.125\nflare_cache_lookup_tokens_total 80000000\nflare_cache_reused_tokens_total 78400000\n"}' collect_pro6000
  grep -q '^opl_vllm_engine_up{instance="llmv1-n0"} 1$' "${tmpd}/opl_pro6000_ai.prom"
  grep -q '^opl_vllm_running_requests{instance="llmv1-n0"} 3$' "${tmpd}/opl_pro6000_ai.prom"
  grep -q '^opl_vllm_prefix_cache_hit_ratio{instance="llmv1-n0"} 0.8500$' "${tmpd}/opl_pro6000_ai.prom"
  grep -q '^opl_vllm_engine_up{instance="llmv1-n1"} 1$' "${tmpd}/opl_pro6000_ai.prom"
  grep -q '^opl_vllm_running_requests{instance="llmv1-n1"} 2$' "${tmpd}/opl_pro6000_ai.prom"
  grep -q '^opl_vllm_kv_usage_ratio{instance="llmv1-n1"} 0.1250$' "${tmpd}/opl_pro6000_ai.prom"
  grep -q '^opl_vllm_prefix_cache_hit_ratio{instance="llmv1-n1"} 0.9800$' "${tmpd}/opl_pro6000_ai.prom"

  # Verify collect_pro6000 removes stale vLLM metrics when inference mode is inactive (Slurm mode)
  printf 'opl_vllm_engine_up{instance="llmv1-n0"} 1\n' > "${tmpd}/opl_pro6000_ai.prom"
  OPL_PRO6000_INFERENCE_ACTIVE=0 collect_pro6000
  [ ! -e "${tmpd}/opl_pro6000_ai.prom" ] || { echo "Expected stale opl_pro6000_ai.prom to be removed in inactive mode" >&2; exit 1; }

  OPL_HW_SAMPLE_IPMI=$'Inlet_Temp       | 23 degrees C      | ok\nOutlet_Temp      | 38 degrees C      | ok\nPS1_Power        | 425 Watts         | ok\nPS2_Power        | 425 Watts         | ok\nTotal_Power      | 850 Watts         | ok' collect_ipmi
  grep -q '^opl_ipmi_power_watts 850.0$' "${tmpd}/opl_ipmi.prom"
  grep -q '^opl_ipmi_inlet_temp_celsius 23.0$' "${tmpd}/opl_ipmi.prom"
  grep -q '^opl_ipmi_exhaust_temp_celsius 38.0$' "${tmpd}/opl_ipmi.prom"

  OPL_HW_SAMPLE_IPMI=$'Front Panel Temp | 11 degrees C      | ok\nExit Air Temp    | 27 degrees C      | ok\nPS1 Input Power  | 549 Watts         | ok\nPS2 Input Power  | 540 Watts         | ok\nPS3 Input Power  | 0 Watts           | ok' collect_ipmi
  grep -q '^opl_ipmi_power_watts 1089.0$' "${tmpd}/opl_ipmi.prom"
  grep -q '^opl_ipmi_inlet_temp_celsius 11.0$' "${tmpd}/opl_ipmi.prom"
  grep -q '^opl_ipmi_exhaust_temp_celsius 27.0$' "${tmpd}/opl_ipmi.prom"

  echo "PASS opl-hw-metrics-collector self-test: dfs, parallel smart, zfs, gpu(nvidia/ppu + xid ack), bond, optics DOM, ipmi power/thermal, and pro6000 stale cleanup verified."
}

if [ "${SELF_TEST}" -eq 1 ]; then
  self_test
  exit 0
fi

case "${MODE}" in
  zfs) collect_zfs ;;
  smart) collect_smart ;;
  dfs|"${_HW_FS_MODE}") collect_dfs ;;
  gpu) collect_gpu ;;
  bond) collect_bond ;;
  pro6000) collect_pro6000 ;;
  optics) collect_optics ;;
  ipmi) collect_ipmi ;;
  all)
    collect_zfs
    collect_smart
    collect_dfs
    collect_gpu
    collect_bond
    collect_pro6000
    collect_optics
    collect_ipmi
    ;;
  *)
    usage
    ;;
esac
