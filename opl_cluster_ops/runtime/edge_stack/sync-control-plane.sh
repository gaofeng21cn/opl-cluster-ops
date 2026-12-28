#!/usr/bin/env bash
# Workstation -> Control-Plane (ctrl-vip -> ctrl-01/02) Fail-Closed git-bundle publisher.
# Safely fast-forwards /srv/opl-cluster on the active VIP holder to local main,
# runs /usr/local/sbin/opl-mgt-ha-sync (twice if ha-sync itself converged),
# and verifies HEAD, clean tracked trees, and managed script SHA256s across both HA hosts.
set -euo pipefail

DRY_RUN=0
SKIP_FETCH=0
SELF_TEST=0
ENGINE_DRY_RUN=0

usage() {
  cat <<'EOF'
Usage: scripts/sync-control-plane.sh [--dry-run] [--engine-dry-run] [--skip-fetch] [--self-test]
EOF
}

parse_args() {
  DRY_RUN=0
  SKIP_FETCH=0
  SELF_TEST=0
  ENGINE_DRY_RUN=0
  while [ "$#" -gt 0 ]; do
    case "$1" in
      --dry-run) DRY_RUN=1 ;;
      --engine-dry-run) DRY_RUN=1; ENGINE_DRY_RUN=1 ;;
      --skip-fetch) SKIP_FETCH=1 ;;
      --self-test) SELF_TEST=1 ;;
      -h|--help) usage; exit 0 ;;
      *) echo "ERROR: unknown argument: $1" >&2; usage >&2; return 2 ;;
    esac
    shift
  done
}

cfg_get() {
  local root_dir="$1" dot_key="$2" def_val="$3"
  if [ -f "$root_dir/opl_cluster_config.py" ]; then
    python3 "$root_dir/opl_cluster_config.py" --get "$dot_key" --default "$def_val" 2>/dev/null || printf '%s\n' "$def_val"
  else
    printf '%s\n' "$def_val"
  fi
}

run_self_test() {
  bash -n "${BASH_SOURCE[0]}"
  local root_dir
  root_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
  parse_args --dry-run --skip-fetch
  [ "$DRY_RUN" -eq 1 ] && [ "$SKIP_FETCH" -eq 1 ] && [ "$SELF_TEST" -eq 0 ] || {
    echo "self-test flag parse failed" >&2
    return 1
  }
  if (parse_args --bogus-flag >/dev/null 2>&1); then
    echo "self-test unknown flag should fail" >&2
    return 1
  fi
  local repo_dir
  repo_dir="$(cfg_get "$root_dir" controlPlane.remoteRepoDir /srv/opl-cluster)"
  [ -n "$repo_dir" ] || { echo "self-test cfg_get empty remoteRepoDir" >&2; return 1; }
  echo "PASS sync-control-plane --self-test: bash syntax, config bus resolution ($repo_dir) and flag validation passed."
}

parse_args "$@"
if [ "$SELF_TEST" -eq 1 ]; then
  run_self_test
  exit 0
fi

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
if [ "$ENGINE_DRY_RUN" -eq 1 ] || { [ "$DRY_RUN" -eq 1 ] && [ "${OPL_USE_CLUSTER_OPS_ENGINE:-0}" = "1" ]; }; then
  if [ -n "${OPL_CLUSTER_OPS_PATH:-}" ] && [ -f "${OPL_CLUSTER_OPS_PATH}/opl_cluster_ops/__main__.py" ]; then
    PYTHONPATH="${OPL_CLUSTER_OPS_PATH}${PYTHONPATH:+:$PYTHONPATH}" exec python3 -m opl_cluster_ops sync --instance "$REPO_ROOT" --dry-run
  elif python3 -c "import opl_cluster_ops" >/dev/null 2>&1; then
    exec python3 -m opl_cluster_ops sync --instance "$REPO_ROOT" --dry-run
  fi
fi
REMOTE_REPO="$(cfg_get "$REPO_ROOT" controlPlane.remoteRepoDir /srv/opl-cluster)"
CTRL_MODE="$(cfg_get "$REPO_ROOT" controlPlane.mode keepalived_ha)"
VIP_ALIAS="$(cfg_get "$REPO_ROOT" controlPlane.vipAlias ctrl-vip)"
CTRL_HOSTS_LINE="$(python3 - "$REPO_ROOT" <<'PY_HOSTS'
import json, subprocess, sys
root = sys.argv[1]
try:
    out = subprocess.check_output([sys.executable, f"{root}/scripts/opl_cluster_config.py", "--get", "controlPlane.hosts", "--print-json"], text=True, timeout=5)
    hosts = [str(x).strip() for x in json.loads(out) if str(x).strip()]
except Exception:
    hosts = []
print(" ".join(hosts) if hosts else "ctrl-01 ctrl-02")
PY_HOSTS
)"
read -r -a CTRL_HOSTS <<< "$CTRL_HOSTS_LINE"
if [ "$CTRL_MODE" = "single" ] || [ -z "$VIP_ALIAS" ]; then
  PUBLISH_TARGET="${CTRL_HOSTS[0]}"
else
  PUBLISH_TARGET="$VIP_ALIAS"
fi
SSH_OPTS=(-o BatchMode=yes -o ConnectTimeout=8)

sha256_local() {
  python3 -c 'import hashlib,sys; print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "$1"
}

cur_branch="$(git -C "$REPO_ROOT" symbolic-ref --short HEAD 2>/dev/null || true)"
if [ "$cur_branch" != "main" ]; then
  echo "FATAL: local repo must be on 'main' (currently '${cur_branch:-detached}')" >&2
  exit 1
fi

local_dirty="$(git -C "$REPO_ROOT" status --porcelain --untracked-files=no)"
if [ -n "$local_dirty" ]; then
  echo "FATAL: local repo has uncommitted tracked changes:" >&2
  echo "$local_dirty" >&2
  exit 1
fi

if [ "$SKIP_FETCH" -eq 0 ]; then
  git -C "$REPO_ROOT" fetch origin main
  origin_head="$(git -C "$REPO_ROOT" rev-parse origin/main)"
  local_head="$(git -C "$REPO_ROOT" rev-parse HEAD)"
  if [ "$local_head" != "$origin_head" ]; then
    echo "FATAL: local main ($local_head) != origin/main ($origin_head); run git pull --ff-only origin main first" >&2
    exit 1
  fi
else
  local_head="$(git -C "$REPO_ROOT" rev-parse HEAD)"
fi

vip_info="$(ssh "${SSH_OPTS[@]}" "$PUBLISH_TARGET" "
  echo \"HOST=\$(hostname -s)\"
  echo \"HEAD=\$(git -c safe.directory='$REMOTE_REPO' -C '$REMOTE_REPO' rev-parse HEAD)\"
  echo \"DIRTY=\$(git -c safe.directory='$REMOTE_REPO' -C '$REMOTE_REPO' status --porcelain --untracked-files=no | wc -l | tr -d ' ')\"
")"
VIP_HOST="$(printf '%s\n' "$vip_info" | awk -F= '$1=="HOST"{print $2}')"
REMOTE_HEAD="$(printf '%s\n' "$vip_info" | awk -F= '$1=="HEAD"{print $2}')"
REMOTE_DIRTY="$(printf '%s\n' "$vip_info" | awk -F= '$1=="DIRTY"{print $2}')"

valid_vip_host=0
for expected_h in "${CTRL_HOSTS[@]}"; do
  if [ "$VIP_HOST" = "$expected_h" ]; then
    valid_vip_host=1
    break
  fi
done
if [ "$valid_vip_host" -ne 1 ]; then
  echo "FATAL: unexpected $PUBLISH_TARGET host '$VIP_HOST' (expected one of: ${CTRL_HOSTS[*]})" >&2
  exit 1
fi

if [ -z "$REMOTE_HEAD" ]; then
  echo "FATAL: failed to query REMOTE_HEAD on $VIP_HOST" >&2
  exit 1
fi

if ! git -C "$REPO_ROOT" merge-base --is-ancestor "$REMOTE_HEAD" "$local_head"; then
  echo "FATAL: $VIP_HOST HEAD ($REMOTE_HEAD) is NOT an ancestor of local main ($local_head); refusing overwrite" >&2
  exit 1
fi

if [ "${REMOTE_DIRTY:-1}" != "0" ]; then
  echo "FATAL: $VIP_HOST:$REMOTE_REPO has $REMOTE_DIRTY dirty tracked file(s); clean before publishing" >&2
  exit 1
fi

echo "[sync-control-plane] vip_host=$VIP_HOST remote_head=${REMOTE_HEAD:0:8} local_head=${local_head:0:8}"

if [ "$DRY_RUN" -eq 1 ]; then
  echo "[dry-run] would fast-forward $VIP_HOST:$REMOTE_REPO if needed, run ha-sync (mode=$CTRL_MODE), and verify ${CTRL_HOSTS[*]}."
  exit 0
fi

if [ "$REMOTE_HEAD" != "$local_head" ]; then
  TMPB="$(mktemp "${TMPDIR:-/tmp}/opl-ctrl-sync.XXXXXX.bundle")"
  trap 'rm -f "$TMPB"' EXIT
  git -C "$REPO_ROOT" bundle create "$TMPB" "${REMOTE_HEAD}..main"

  REMOTE_B="/tmp/opl-ops-main.$$.bundle"
  ssh "${SSH_OPTS[@]}" "$VIP_HOST" "cat > '$REMOTE_B'" < "$TMPB"
  ssh "${SSH_OPTS[@]}" "$VIP_HOST" "sudo -n bash -s" <<EOF_FF
set -euo pipefail
trap "rm -f '$REMOTE_B'" EXIT
git -c safe.directory='$REMOTE_REPO' -C '$REMOTE_REPO' fetch '$REMOTE_B' main:refs/remotes/origin/main
git -c safe.directory='$REMOTE_REPO' -C '$REMOTE_REPO' merge --ff-only origin/main
EOF_FF
  echo "[sync-control-plane] fast-forwarded $VIP_HOST to ${local_head:0:8}"
fi

ssh "${SSH_OPTS[@]}" "$VIP_HOST" "sudo -n bash -s -- '$REMOTE_REPO'" <<'EOF_BOOT'
set -euo pipefail
src="$1/scripts/ha/opl-mgt-ha-sync.sh"
dst="/usr/local/sbin/opl-mgt-ha-sync"
if [ -f "$src" ] && { [ ! -f "$dst" ] || ! cmp -s "$src" "$dst" || [ "$(stat -c '%a:%u:%g' "$dst" 2>/dev/null || true)" != "755:0:0" ]; }; then
  tmp="$(mktemp /usr/local/sbin/.opl-mgt-ha-sync.boot.XXXXXX)"
  cp -f "$src" "$tmp"
  chown root:root "$tmp"
  chmod 0755 "$tmp"
  mv -f "$tmp" "$dst"
  echo "[sync-control-plane] bootstrapped $dst from $src"
fi
EOF_BOOT

ssh "${SSH_OPTS[@]}" "$VIP_HOST" "sudo -n /usr/local/sbin/opl-mgt-ha-sync"

MANAGED_PAIRS=(
  "scripts/opl_cluster_config.py:/usr/local/sbin/opl_cluster_config.py"
  "scripts/opl-bmc-redfish-metrics.py:/usr/local/sbin/opl-bmc-redfish-metrics.py"
  "scripts/opl-slurm-metrics.py:/usr/local/sbin/opl-slurm-metrics.py"
  "scripts/opl-weekly-digest.py:/usr/local/sbin/opl-weekly-digest.py"
  "scripts/opl-member-evidence.py:/usr/local/sbin/opl-member-evidence.py"
  "scripts/ha/opl-edge-watchdog.py:/usr/local/sbin/opl-edge-watchdog.py"
  "scripts/ha/opl-cluster-slurmdbd-backup.sh:/usr/local/sbin/opl-cluster-slurmdbd-backup.sh"
  "scripts/opl-cluster-control-backup.sh:/usr/local/sbin/opl-cluster-control-backup.sh"
  "scripts/ha/opl-cluster-compute-collector-run.sh:/usr/local/bin/opl-cluster-compute-collector-run"
  "scripts/ha/opl-cluster-storage-facts-run.sh:/usr/local/bin/opl-cluster-storage-facts-run"
  "scripts/ha/opl-cluster-cost-ledger-run.sh:/usr/local/bin/opl-cluster-cost-ledger-run"
  "scripts/ha/opl-cluster-disk-fleet-run.sh:/usr/local/bin/opl-cluster-disk-fleet-run"
  "scripts/ha/opl-cluster-optical-fleet-run.sh:/usr/local/bin/opl-cluster-optical-fleet-run"
  "scripts/ha/opl-data-catalog-sync.sh:/usr/local/sbin/opl-data-catalog-sync"
  "scripts/opl-archive.py:/usr/local/sbin/opl-archive.py"
  "scripts/opl-archive-ctl.py:/usr/local/sbin/opl-archive-ctl.py"
  "scripts/opl-evict-autopurge.py:/usr/local/sbin/opl-evict-autopurge.py"
  "scripts/opl-hw-metrics-collector.sh:/usr/local/sbin/opl-hw-metrics-collector.sh"
  "scripts/opl-net-hub-sync.py:/usr/local/sbin/opl-net-hub-sync.py"
  "scripts/opl-nic-ring-tune.sh:/usr/local/sbin/opl-nic-ring-tune.sh"
  "scripts/opl-deid-cohort.py:/usr/local/sbin/opl-deid-cohort"
  "scripts/opl-qos-boost.py:/usr/local/sbin/opl-qos-boost"
  "scripts/opl-gpu-idle-patrol.py:/usr/local/sbin/opl-gpu-idle-patrol"
  "scripts/ha/opl-mgt-ha-sync.sh:/usr/local/sbin/opl-mgt-ha-sync"
)

verify_fail=0
for h in "${CTRL_HOSTS[@]}"; do
  remote_info="$(ssh "${SSH_OPTS[@]}" "$h" "sudo -n bash -s -- '$REMOTE_REPO'" <<'EOF_V'
set -euo pipefail
repo="$1"
git -c safe.directory="$repo" -C "$repo" rev-parse HEAD
git -c safe.directory="$repo" -C "$repo" status --porcelain --untracked-files=no | wc -l | tr -d ' '
sha256sum \
  /usr/local/sbin/opl_cluster_config.py \
  /usr/local/sbin/opl-bmc-redfish-metrics.py \
  /usr/local/sbin/opl-slurm-metrics.py \
  /usr/local/sbin/opl-weekly-digest.py \
  /usr/local/sbin/opl-member-evidence.py \
  /usr/local/sbin/opl-edge-watchdog.py \
  /usr/local/sbin/opl-cluster-slurmdbd-backup.sh \
  /usr/local/sbin/opl-cluster-control-backup.sh \
  /usr/local/bin/opl-cluster-compute-collector-run \
  /usr/local/bin/opl-cluster-storage-facts-run \
  /usr/local/bin/opl-cluster-cost-ledger-run \
  /usr/local/bin/opl-cluster-disk-fleet-run \
  /usr/local/bin/opl-cluster-optical-fleet-run \
  /usr/local/sbin/opl-data-catalog-sync \
  /usr/local/sbin/opl-archive.py \
  /usr/local/sbin/opl-archive-ctl.py \
  /usr/local/sbin/opl-evict-autopurge.py \
  /usr/local/sbin/opl-hw-metrics-collector.sh \
  /usr/local/sbin/opl-net-hub-sync.py \
  /usr/local/sbin/opl-nic-ring-tune.sh \
  /usr/local/sbin/opl-deid-cohort \
  /usr/local/sbin/opl-qos-boost \
  /usr/local/sbin/opl-gpu-idle-patrol \
  /usr/local/sbin/opl-mgt-ha-sync | awk '{print $2 ":" $1}'
EOF_V
)"
  r_head="$(printf '%s\n' "$remote_info" | sed -n '1p')"
  r_dirty="$(printf '%s\n' "$remote_info" | sed -n '2p')"
  if [ "$r_head" != "$local_head" ] || [ "$r_dirty" != "0" ]; then
    echo "FAIL $h git mismatch: head=$r_head dirty=$r_dirty (expected $local_head / 0)" >&2
    verify_fail=1
  fi
  for pair in "${MANAGED_PAIRS[@]}"; do
    src_rel="${pair%%:*}"
    dst_abs="${pair#*:}"
    exp_sha="$(sha256_local "$REPO_ROOT/$src_rel")"
    got_sha="$(printf '%s\n' "$remote_info" | awk -F: -v p="$dst_abs" '$1==p{print $2}')"
    if [ "$got_sha" != "$exp_sha" ]; then
      echo "FAIL $h script mismatch: $dst_abs got=${got_sha:0:12} exp=${exp_sha:0:12}" >&2
      verify_fail=1
    fi
  done
  if [ "$verify_fail" -eq 0 ]; then
    echo "[verify] OK $h: head=${r_head:0:8} dirty=0 scripts=${#MANAGED_PAIRS[@]}/${#MANAGED_PAIRS[@]} matched"
  fi
done

if [ "$verify_fail" -ne 0 ]; then
  exit 1
fi
echo "[sync-control-plane] SUCCESS: ${CTRL_HOSTS[*]} converged to ${local_head:0:8}."
