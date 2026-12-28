#!/usr/bin/env bash
# Deployed to /usr/local/sbin/opl-mgt-ha-sync on ctrl-01 and ctrl-02.
# Keeps active Keepalived VIP (192.0.2.86) control-plane configs, secrets, local user
# storage cache, and Slurm accounting DB backups converged across both HA nodes without
# rolling back newer Git commits or overwriting newer backups with older snapshots.
set -euo pipefail

SCRIPT_SELF_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CFG_LOADER=""
for cand in "${OPL_CLUSTER_CONFIG_BIN:-}" "$SCRIPT_SELF_DIR/../opl_cluster_config.py" "/usr/local/sbin/opl_cluster_config.py" "/srv/opl-cluster/scripts/opl_cluster_config.py"; do
  if [ -n "$cand" ] && [ -f "$cand" ]; then
    CFG_LOADER="$cand"
    break
  fi
done

cfg_get() {
  local dot_key="$1" def_val="$2"
  if [ -n "$CFG_LOADER" ]; then
    python3 "$CFG_LOADER" --get "$dot_key" --default "$def_val" 2>/dev/null || printf '%s\n' "$def_val"
  else
    printf '%s\n' "$def_val"
  fi
}

CTRL_MODE="$(cfg_get controlPlane.mode keepalived_ha)"
VIP="$(cfg_get controlPlane.vip 192.0.2.86)"
CTRL_NIC="$(cfg_get controlPlane.nic bond0)"
SRC="$(cfg_get controlPlane.remoteRepoDir /srv/opl-cluster)"
STATE_PREFIX="$(cfg_get controlPlane.haSync.statePrefix "$(cfg_get clusterId opl-cluster)")"
DATA_CATALOG_DIR="$(cfg_get controlPlane.haSync.dataCatalogDir "/srv/${STATE_PREFIX}-data-catalog")"
MGD_PREFIX="$(cfg_get controlPlane.haSync.managedScriptPrefix "${STATE_PREFIX}")"
ENGINE_DIR="$(cfg_get controlPlane.haSync.engineDir /srv/opl-cluster-ops)"
HA_KEY="$(cfg_get controlPlane.haSyncKeyPath "$SRC/secrets/id_ed25519_ha_sync")"
LOCAL_CACHE="$(cfg_get telemetry.paths.localStorageCache "/var/cache/${STATE_PREFIX}-local-user-storage.json")"
METERING_DB="$(cfg_get telemetry.paths.meteringDb "/var/lib/${STATE_PREFIX}-metering/usage-ledger.db")"

if [ "${1:-}" = "--self-test" ]; then
  bash -n "${BASH_SOURCE[0]}"
  [ -n "$SRC" ] && [ -n "$CTRL_MODE" ] || { echo "ha-sync self-test missing config fields" >&2; exit 1; }
  echo "PASS opl-mgt-ha-sync --self-test: mode=$CTRL_MODE nic=$CTRL_NIC repo=$SRC state_prefix=$STATE_PREFIX"
  exit 0
fi

if [ "$CTRL_MODE" = "single" ] || [ -z "$VIP" ] || [ "$VIP" = "None" ] || [ "$VIP" = "null" ]; then
  echo "[single-mode] controlPlane.mode=$CTRL_MODE (no Keepalived VIP peer sync required)"
  exit 0
fi

if ! ip -4 -o addr show dev "$CTRL_NIC" | grep -qw "$VIP"; then
  echo "[standby] VIP $VIP not held on $(hostname -s) ($CTRL_NIC), skip ha-sync"
  exit 0
fi

exec 9>"/run/${STATE_PREFIX}-mgt-ha-sync.lock"
if ! flock -n 9; then
  echo "[ha-sync] lock held, skip overlapping run"
  exit 0
fi

read -r HOST_IP_A HOST_IP_B <<< "$(python3 - "${CFG_LOADER:-}" <<'PY_HA_IPS'
import json, subprocess, sys
loader = sys.argv[1]
ips = []
if loader:
    try:
        out = subprocess.check_output([sys.executable, loader, "--get", "controlPlane.hostIps", "--print-json"], text=True, timeout=5)
        obj = json.loads(out)
        if isinstance(obj, dict):
            ips = [str(v).strip() for v in obj.values() if str(v).strip()]
    except Exception:
        ips = []
if len(ips) < 2:
    ips = ["192.0.2.82", "192.0.2.83"]
print(f"{ips[0]} {ips[1]}")
PY_HA_IPS
)"

if ip -4 -o addr show dev "$CTRL_NIC" | grep -qw "$HOST_IP_A"; then
  PEER_IP="$HOST_IP_B"
else
  PEER_IP="$HOST_IP_A"
fi

DEST="root@${PEER_IP}:${SRC}"
SSH_CMD="ssh -i ${HA_KEY} -o BatchMode=yes -o StrictHostKeyChecking=yes -o ConnectTimeout=8"

ssh -i "$HA_KEY" -o BatchMode=yes -o StrictHostKeyChecking=yes -o ConnectTimeout=8 "root@${PEER_IP}" \
  "mkdir -p '$SRC/logs' '$SRC/backups' /var/cache '/var/lib/${STATE_PREFIX}-metering' '/var/lib/${STATE_PREFIX}-qos-boost' '/var/lib/${STATE_PREFIX}-gpu-idle-patrol' '/var/lib/${STATE_PREFIX}-disk-fleet' '/var/lib/${STATE_PREFIX}-optical-fleet' /data/iso-repo/autoinstall /data/iso-repo/pxe-ubuntu2404 /etc/opl-net-hub"

# Anti-rollback guard: if an operator updated the standby peer's git checkout first while VIP
# remained on this node (Keepalived nopreempt), pull newer tracked files from peer instead of
# clobbering them with an older local tree.
SKIP_GIT_TRACKED_PUSH=0
if [ -d "$SRC/.git" ]; then
  LOCAL_HEAD="$(git -C "$SRC" rev-parse HEAD 2>/dev/null || true)"
  PEER_HEAD="$(ssh -i "$HA_KEY" -o BatchMode=yes -o StrictHostKeyChecking=yes -o ConnectTimeout=8 "root@${PEER_IP}" "git -C '$SRC' rev-parse HEAD 2>/dev/null || true")"
  if [ -n "$LOCAL_HEAD" ] && [ -n "$PEER_HEAD" ] && [ "$LOCAL_HEAD" != "$PEER_HEAD" ]; then
    if ssh -i "$HA_KEY" -o BatchMode=yes -o StrictHostKeyChecking=yes -o ConnectTimeout=8 "root@${PEER_IP}" \
      "git -C '$SRC' merge-base --is-ancestor '$LOCAL_HEAD' '$PEER_HEAD' 2>/dev/null"; then
      echo "[ha-sync] standby peer ($PEER_IP) git HEAD $PEER_HEAD is ahead of local $LOCAL_HEAD; syncing peer -> local first"
      rsync -aH --delete -e "$SSH_CMD" "root@${PEER_IP}:${SRC}/.git/" "$SRC/.git/"
      git -C "$SRC" reset --hard "$PEER_HEAD" >/dev/null
    elif ! git -C "$SRC" merge-base --is-ancestor "$PEER_HEAD" "$LOCAL_HEAD" 2>/dev/null; then
      echo "[ha-sync] WARN: diverged git HEADs (local=$LOCAL_HEAD peer=$PEER_HEAD); skipping tracked dir overwrite"
      SKIP_GIT_TRACKED_PUSH=1
    fi
  fi
fi

if [ "$SKIP_GIT_TRACKED_PUSH" -eq 0 ]; then
  SYNC_ITEMS=()
  if [ -d "$SRC/.git" ]; then
    rsync -aH --delete -e "$SSH_CMD" "$SRC/.git/" "$DEST/.git/"
    while IFS= read -r tracked_item; do
      [ -n "$tracked_item" ] && SYNC_ITEMS+=("$tracked_item")
    done < <(git -C "$SRC" ls-tree --name-only HEAD)
    SYNC_ITEMS+=("manifests")
  else
    SYNC_ITEMS=(.github .gitignore AGENTS.md LICENSE NOTICE README.md configs docs engine.lock extensions inventory manifests operations ops-log schemas scripts tests tools vpn)
  fi
  for item in "${SYNC_ITEMS[@]}"; do
    if [ -e "$SRC/$item" ]; then
      rsync -aH --delete -e "$SSH_CMD" "$SRC/$item" "$DEST/"
    fi
  done
fi

rsync -aH --delete -e "$SSH_CMD" "$SRC/secrets/" "$DEST/secrets/"
rsync -aH --delete -e "$SSH_CMD" /data/iso-repo/autoinstall/ "root@${PEER_IP}:/data/iso-repo/autoinstall/"
rsync -aH --delete -e "$SSH_CMD" /data/iso-repo/pxe-ubuntu2404/ "root@${PEER_IP}:/data/iso-repo/pxe-ubuntu2404/"

# Bidirectional monotonic (--update, never --delete) backup convergence:
# slurmdbd + MariaDB run on ctrl-01 even when Keepalived VIP .86 is held by ctrl-02.
rsync -aH --update -e "$SSH_CMD" "root@${PEER_IP}:${SRC}/backups/" "$SRC/backups/" || true
if [ -d "$SRC/backups" ]; then
  rsync -aH --update -e "$SSH_CMD" "$SRC/backups/" "$DEST/backups/"
fi

# Sync async <20TiB local scratch user-storage cache, data catalog checkout & latest LAN compute snapshot so Keepalived VIP failover has 0-second gap
if [ -f "$LOCAL_CACHE" ]; then
  rsync -aH --update -e "$SSH_CMD" "$LOCAL_CACHE" "root@${PEER_IP}:${LOCAL_CACHE}"
fi
if [ -d "$DATA_CATALOG_DIR" ]; then
  rsync -aH --delete -e "$SSH_CMD" "${DATA_CATALOG_DIR}/" "root@${PEER_IP}:${DATA_CATALOG_DIR}/"
fi
if [ -d "/var/lib/${STATE_PREFIX}-qos-boost" ]; then
  rsync -aH --delete -e "$SSH_CMD" "/var/lib/${STATE_PREFIX}-qos-boost/" "root@${PEER_IP}:/var/lib/${STATE_PREFIX}-qos-boost/"
fi
if [ -d "/var/lib/${STATE_PREFIX}-gpu-idle-patrol" ]; then
  rsync -aH --delete -e "$SSH_CMD" "/var/lib/${STATE_PREFIX}-gpu-idle-patrol/" "root@${PEER_IP}:/var/lib/${STATE_PREFIX}-gpu-idle-patrol/"
fi
if [ -d "/var/lib/${STATE_PREFIX}-disk-fleet" ]; then
  rsync -aH --update -e "$SSH_CMD" "/var/lib/${STATE_PREFIX}-disk-fleet/" "root@${PEER_IP}:/var/lib/${STATE_PREFIX}-disk-fleet/"
fi
if [ -d "/var/lib/${STATE_PREFIX}-optical-fleet" ]; then
  rsync -aH --update -e "$SSH_CMD" "/var/lib/${STATE_PREFIX}-optical-fleet/" "root@${PEER_IP}:/var/lib/${STATE_PREFIX}-optical-fleet/"
fi
if [ -d "/var/lib/${STATE_PREFIX}-digest/ai-advice" ]; then
  ssh -i "$HA_KEY" -o BatchMode=yes -o StrictHostKeyChecking=yes -o ConnectTimeout=8 "root@${PEER_IP}" \
    "mkdir -p '/var/lib/${STATE_PREFIX}-digest/ai-advice'"
  rsync -aH --update -e "$SSH_CMD" "/var/lib/${STATE_PREFIX}-digest/ai-advice/" "root@${PEER_IP}:/var/lib/${STATE_PREFIX}-digest/ai-advice/"
fi
for snap_file in "/var/cache/${STATE_PREFIX}-storage-facts.json" /data/iso-repo/storage-facts.json /data/iso-repo/compute-status.json /data/iso-repo/cost-ledger.json /data/iso-repo/disk-fleet.json /data/iso-repo/optical-fleet.json; do
  if [ -f "$snap_file" ]; then
    rsync -aH --update -e "$SSH_CMD" "$snap_file" "root@${PEER_IP}:${snap_file}"
  fi
done
if [ -f "$METERING_DB" ]; then
  TMP_METER="$(mktemp "/run/.usage-ledger.sync.XXXXXX")"
  if python3 - "$METERING_DB" "$TMP_METER" <<'PY'
import sqlite3, sys
src = sqlite3.connect(sys.argv[1], timeout=10.0)
dst = sqlite3.connect(sys.argv[2])
with dst:
    src.backup(dst)
dst.close()
src.close()
PY
  then
    chmod 0644 "$TMP_METER"
    rsync -aH -e "$SSH_CMD" "$TMP_METER" "root@${PEER_IP}:${METERING_DB}.sync.tmp"
    ssh -i "$HA_KEY" -o BatchMode=yes -o StrictHostKeyChecking=yes -o ConnectTimeout=8 "root@${PEER_IP}" \
      "mv -f '${METERING_DB}.sync.tmp' '${METERING_DB}' && chmod 0644 '${METERING_DB}'"
  fi
  rm -f "$TMP_METER"
fi

# Keep all 17 repo-managed HA helper scripts atomically converged across both control-plane hosts
install_atomic() {
  local src="$1"
  local dst="$2"
  [ -f "$src" ] || return 0
  if [ -f "$dst" ] && cmp -s "$src" "$dst" && [ "$(stat -c '%a:%u:%g' "$dst" 2>/dev/null || true)" = "755:0:0" ]; then
    return 0
  fi
  local dst_dir tmp
  dst_dir="$(dirname "$dst")"
  tmp="$(mktemp "${dst_dir}/.$(basename "$dst").ha.XXXXXX")"
  cp -f "$src" "$tmp"
  chown root:root "$tmp"
  chmod 0755 "$tmp"
  mv -f "$tmp" "$dst"
  echo "[ha-sync] converged $dst from $src"
}

install_atomic "$SRC/scripts/opl_cluster_config.py" /usr/local/sbin/opl_cluster_config.py
install_atomic "$SRC/scripts/opl-bmc-redfish-metrics.py" /usr/local/sbin/opl-bmc-redfish-metrics.py
install_atomic "$SRC/scripts/opl-slurm-metrics.py" /usr/local/sbin/opl-slurm-metrics.py
install_atomic "$SRC/scripts/opl-weekly-digest.py" /usr/local/sbin/opl-weekly-digest.py
install_atomic "$SRC/scripts/opl-member-evidence.py" /usr/local/sbin/opl-member-evidence.py
install_atomic "$SRC/scripts/ha/opl-edge-watchdog.py" /usr/local/sbin/opl-edge-watchdog.py
install_atomic "$SRC/scripts/ha/${MGD_PREFIX}-slurmdbd-backup.sh" "/usr/local/sbin/${MGD_PREFIX}-slurmdbd-backup.sh"
install_atomic "$SRC/scripts/${MGD_PREFIX}-control-backup.sh" "/usr/local/sbin/${MGD_PREFIX}-control-backup.sh"
install_atomic "$SRC/scripts/ha/${MGD_PREFIX}-compute-collector-run.sh" "/usr/local/bin/${MGD_PREFIX}-compute-collector-run"
install_atomic "$SRC/scripts/ha/${MGD_PREFIX}-storage-facts-run.sh" "/usr/local/bin/${MGD_PREFIX}-storage-facts-run"
install_atomic "$SRC/scripts/ha/${MGD_PREFIX}-cost-ledger-run.sh" "/usr/local/bin/${MGD_PREFIX}-cost-ledger-run"
install_atomic "$SRC/scripts/ha/${MGD_PREFIX}-disk-fleet-run.sh" "/usr/local/bin/${MGD_PREFIX}-disk-fleet-run"
install_atomic "$SRC/scripts/ha/${MGD_PREFIX}-optical-fleet-run.sh" "/usr/local/bin/${MGD_PREFIX}-optical-fleet-run"
install_atomic "$SRC/scripts/ha/opl-data-catalog-sync.sh" /usr/local/sbin/opl-data-catalog-sync
install_atomic "$SRC/scripts/opl-archive.py" /usr/local/sbin/opl-archive.py
install_atomic "$SRC/scripts/opl-archive-ctl.py" /usr/local/sbin/opl-archive-ctl.py
install_atomic "$SRC/scripts/opl-evict-autopurge.py" /usr/local/sbin/opl-evict-autopurge.py
install_atomic "$SRC/scripts/opl-hw-metrics-collector.sh" /usr/local/sbin/opl-hw-metrics-collector.sh
install_atomic "$SRC/scripts/opl-net-hub-sync.py" /usr/local/sbin/opl-net-hub-sync.py
install_atomic "$SRC/scripts/opl-nic-ring-tune.sh" /usr/local/sbin/opl-nic-ring-tune.sh
install_atomic "$SRC/scripts/opl-deid-cohort.py" /usr/local/sbin/opl-deid-cohort
install_atomic "$SRC/scripts/opl-qos-boost.py" /usr/local/sbin/opl-qos-boost
install_atomic "$SRC/scripts/opl-gpu-idle-patrol.py" /usr/local/sbin/opl-gpu-idle-patrol
install_atomic "$SRC/scripts/ha/${MGD_PREFIX}-mgt-ha-sync.sh" "/usr/local/sbin/${MGD_PREFIX}-mgt-ha-sync"

if [ -d /etc/slurm ]; then
  rsync -aH --exclude='slurmdbd.conf' -e "$SSH_CMD" /etc/slurm/ "root@${PEER_IP}:/etc/slurm/"
fi
if [ -d /etc/opl-net-hub ]; then
  rsync -aH --delete -e "$SSH_CMD" /etc/opl-net-hub/ "root@${PEER_IP}:/etc/opl-net-hub/"
fi
for sbin_item in \
  /usr/local/sbin/opl_cluster_config.py \
  /usr/local/sbin/opl-net-hub-sync.py \
  /usr/local/sbin/opl-bmc-redfish-metrics.py \
  /usr/local/sbin/opl-slurm-metrics.py \
  /usr/local/sbin/opl-weekly-digest.py \
  /usr/local/sbin/opl-member-evidence.py \
  /usr/local/sbin/opl-edge-watchdog.py \
  "/usr/local/sbin/${MGD_PREFIX}-slurmdbd-backup.sh" \
  "/usr/local/sbin/${MGD_PREFIX}-control-backup.sh" \
  /usr/local/sbin/opl-data-catalog-sync \
  /usr/local/sbin/opl-archive.py \
  /usr/local/sbin/opl-archive-ctl.py \
  /usr/local/sbin/opl-evict-autopurge.py \
  /usr/local/sbin/opl-hw-metrics-collector.sh \
  /usr/local/sbin/opl-nic-ring-tune.sh \
  /usr/local/sbin/opl-deid-cohort \
  /usr/local/sbin/opl-qos-boost \
  /usr/local/sbin/opl-gpu-idle-patrol \
  "/usr/local/sbin/${MGD_PREFIX}-mgt-ha-sync"; do
  [ -f "$sbin_item" ] && rsync -aH -e "$SSH_CMD" "$sbin_item" "root@${PEER_IP}:${sbin_item}"
done
for bin_item in "/usr/local/bin/${MGD_PREFIX}-compute-collector-run" "/usr/local/bin/${MGD_PREFIX}-storage-facts-run" "/usr/local/bin/${MGD_PREFIX}-cost-ledger-run" "/usr/local/bin/${MGD_PREFIX}-disk-fleet-run" "/usr/local/bin/${MGD_PREFIX}-optical-fleet-run"; do
  [ -f "$bin_item" ] && rsync -aH -e "$SSH_CMD" "$bin_item" "root@${PEER_IP}:${bin_item}"
done
[ -f /etc/profile.d/opl-cluster-net.sh ] && rsync -aH -e "$SSH_CMD" /etc/profile.d/opl-cluster-net.sh "root@${PEER_IP}:/etc/profile.d/opl-cluster-net.sh"

# Atomically converge slurmctld state-ha resilience drop-in on both control-plane hosts (daemon-reload only, never restart slurmctld)
SLURM_DROPIN_REL="configs/systemd/slurmctld.service.d/20-opl-state-ha-resilience.conf"
SLURM_DROPIN_SRC="$SRC/$SLURM_DROPIN_REL"
SLURM_DROPIN_DIR="/etc/systemd/system/slurmctld.service.d"
SLURM_DROPIN_DST="$SLURM_DROPIN_DIR/20-opl-state-ha-resilience.conf"
if [ -f "$SLURM_DROPIN_SRC" ]; then
  if [ ! -f "$SLURM_DROPIN_DST" ] || ! cmp -s "$SLURM_DROPIN_SRC" "$SLURM_DROPIN_DST" || [ "$(stat -c '%a:%u:%g' "$SLURM_DROPIN_DST" 2>/dev/null || true)" != "644:0:0" ]; then
    mkdir -p "$SLURM_DROPIN_DIR"
    tmp_dropin="$(mktemp "${SLURM_DROPIN_DIR}/.20-opl-state-ha-resilience.conf.ha.XXXXXX")"
    cp -f "$SLURM_DROPIN_SRC" "$tmp_dropin"
    chown root:root "$tmp_dropin"
    chmod 0644 "$tmp_dropin"
    mv -f "$tmp_dropin" "$SLURM_DROPIN_DST"
    systemctl daemon-reload
    echo "[ha-sync] converged local $SLURM_DROPIN_DST and ran daemon-reload"
  fi
  LOCAL_DROPIN_SHA="$(sha256sum "$SLURM_DROPIN_DST" | awk '{print $1}')"
  PEER_DROPIN_STATE="$(ssh -i "$HA_KEY" -o BatchMode=yes -o StrictHostKeyChecking=yes -o ConnectTimeout=8 "root@${PEER_IP}" \
    "if [ -f '$SLURM_DROPIN_DST' ]; then printf '%s %s\n' \"\$(sha256sum '$SLURM_DROPIN_DST' | awk '{print \$1}')\" \"\$(stat -c '%a:%u:%g' '$SLURM_DROPIN_DST')\"; else echo 'MISSING -'; fi")"
  PEER_DROPIN_SHA="$(printf '%s' "$PEER_DROPIN_STATE" | awk '{print $1}')"
  PEER_DROPIN_META="$(printf '%s' "$PEER_DROPIN_STATE" | awk '{print $2}')"
  if [ "$PEER_DROPIN_SHA" != "$LOCAL_DROPIN_SHA" ] || [ "$PEER_DROPIN_META" != "644:0:0" ]; then
    ssh -i "$HA_KEY" -o BatchMode=yes -o StrictHostKeyChecking=yes -o ConnectTimeout=8 "root@${PEER_IP}" "mkdir -p '$SLURM_DROPIN_DIR'"
    rsync -aH -e "$SSH_CMD" "$SLURM_DROPIN_DST" "root@${PEER_IP}:${SLURM_DROPIN_DST}"
    ssh -i "$HA_KEY" -o BatchMode=yes -o StrictHostKeyChecking=yes -o ConnectTimeout=8 "root@${PEER_IP}" \
      "chown root:root '$SLURM_DROPIN_DST' && chmod 0644 '$SLURM_DROPIN_DST' && systemctl daemon-reload"
    echo "[ha-sync] converged peer ($PEER_IP) $SLURM_DROPIN_DST and ran daemon-reload"
  fi
fi

# Atomically converge Podman base_hosts_file="none" drop-in on both control-plane hosts (never restarts running FreeIPA containers)
PODMAN_DROPIN_REL="configs/containers/containers.conf.d/90-opl-no-host-hosts.conf"
PODMAN_DROPIN_SRC="$SRC/$PODMAN_DROPIN_REL"
PODMAN_DROPIN_DIR="/etc/containers/containers.conf.d"
PODMAN_DROPIN_DST="$PODMAN_DROPIN_DIR/90-opl-no-host-hosts.conf"
if [ -f "$PODMAN_DROPIN_SRC" ]; then
  if [ ! -f "$PODMAN_DROPIN_DST" ] || ! cmp -s "$PODMAN_DROPIN_SRC" "$PODMAN_DROPIN_DST" || [ "$(stat -c '%a:%u:%g' "$PODMAN_DROPIN_DST" 2>/dev/null || true)" != "644:0:0" ]; then
    mkdir -p "$PODMAN_DROPIN_DIR"
    chmod 0755 "$PODMAN_DROPIN_DIR"
    tmp_pdrop="$(mktemp "${PODMAN_DROPIN_DIR}/.90-opl-no-host-hosts.conf.ha.XXXXXX")"
    cp -f "$PODMAN_DROPIN_SRC" "$tmp_pdrop"
    chown root:root "$tmp_pdrop"
    chmod 0644 "$tmp_pdrop"
    mv -f "$tmp_pdrop" "$PODMAN_DROPIN_DST"
    echo "[ha-sync] converged local $PODMAN_DROPIN_DST"
  fi
  LOCAL_PDROP_SHA="$(sha256sum "$PODMAN_DROPIN_DST" | awk '{print $1}')"
  PEER_PDROP_STATE="$(ssh -i "$HA_KEY" -o BatchMode=yes -o StrictHostKeyChecking=yes -o ConnectTimeout=8 "root@${PEER_IP}" \
    "if [ -f '$PODMAN_DROPIN_DST' ]; then printf '%s %s\n' \"\$(sha256sum '$PODMAN_DROPIN_DST' | awk '{print \$1}')\" \"\$(stat -c '%a:%u:%g' '$PODMAN_DROPIN_DST')\"; else echo 'MISSING -'; fi")"
  PEER_PDROP_SHA="$(printf '%s' "$PEER_PDROP_STATE" | awk '{print $1}')"
  PEER_PDROP_META="$(printf '%s' "$PEER_PDROP_STATE" | awk '{print $2}')"
  if [ "$PEER_PDROP_SHA" != "$LOCAL_PDROP_SHA" ] || [ "$PEER_PDROP_META" != "644:0:0" ]; then
    ssh -i "$HA_KEY" -o BatchMode=yes -o StrictHostKeyChecking=yes -o ConnectTimeout=8 "root@${PEER_IP}" "mkdir -p '$PODMAN_DROPIN_DIR' && chmod 0755 '$PODMAN_DROPIN_DIR'"
    rsync -aH -e "$SSH_CMD" "$PODMAN_DROPIN_DST" "root@${PEER_IP}:${PODMAN_DROPIN_DST}"
    ssh -i "$HA_KEY" -o BatchMode=yes -o StrictHostKeyChecking=yes -o ConnectTimeout=8 "root@${PEER_IP}" \
      "chown root:root '$PODMAN_DROPIN_DST' && chmod 0644 '$PODMAN_DROPIN_DST'"
    echo "[ha-sync] converged peer ($PEER_IP) $PODMAN_DROPIN_DST"
  fi
fi

# Atomically converge control-plane systemd units & timers on both HA hosts
BOOST_RELOAD_LOCAL=0
BOOST_RELOAD_PEER=0
for unit_name in opl-qos-boost-reconcile.service opl-qos-boost-reconcile.timer opl-gpu-idle-patrol.service opl-gpu-idle-patrol.timer opl-slurm-metrics.service opl-slurm-metrics.timer opl-weekly-personal.service opl-weekly-personal.timer "${MGD_PREFIX}-compute-collector.service" "${MGD_PREFIX}-compute-collector.timer" "${MGD_PREFIX}-storage-facts.service" "${MGD_PREFIX}-storage-facts.timer" "${MGD_PREFIX}-cost-ledger.service" "${MGD_PREFIX}-cost-ledger.timer" "${MGD_PREFIX}-disk-fleet.service" "${MGD_PREFIX}-disk-fleet.timer" "${MGD_PREFIX}-optical-fleet.service" "${MGD_PREFIX}-optical-fleet.timer"; do
  UNIT_SRC="$SRC/configs/systemd/$unit_name"
  UNIT_DST="/etc/systemd/system/$unit_name"
  if [ -f "$UNIT_SRC" ]; then
    if [ ! -f "$UNIT_DST" ] || ! cmp -s "$UNIT_SRC" "$UNIT_DST" || [ "$(stat -c '%a:%u:%g' "$UNIT_DST" 2>/dev/null || true)" != "644:0:0" ]; then
      tmp_unit="$(mktemp "/etc/systemd/system/.${unit_name}.ha.XXXXXX")"
      cp -f "$UNIT_SRC" "$tmp_unit"
      chown root:root "$tmp_unit"
      chmod 0644 "$tmp_unit"
      mv -f "$tmp_unit" "$UNIT_DST"
      BOOST_RELOAD_LOCAL=1
      echo "[ha-sync] converged local $UNIT_DST"
    fi
    LOCAL_UNIT_SHA="$(sha256sum "$UNIT_DST" | awk '{print $1}')"
    PEER_UNIT_STATE="$(ssh -i "$HA_KEY" -o BatchMode=yes -o StrictHostKeyChecking=yes -o ConnectTimeout=8 "root@${PEER_IP}" \
      "if [ -f '$UNIT_DST' ]; then printf '%s %s\n' \"\$(sha256sum '$UNIT_DST' | awk '{print \$1}')\" \"\$(stat -c '%a:%u:%g' '$UNIT_DST')\"; else echo 'MISSING -'; fi")"
    PEER_UNIT_SHA="$(printf '%s' "$PEER_UNIT_STATE" | awk '{print $1}')"
    PEER_UNIT_META="$(printf '%s' "$PEER_UNIT_STATE" | awk '{print $2}')"
    if [ "$PEER_UNIT_SHA" != "$LOCAL_UNIT_SHA" ] || [ "$PEER_UNIT_META" != "644:0:0" ]; then
      rsync -aH -e "$SSH_CMD" "$UNIT_DST" "root@${PEER_IP}:${UNIT_DST}"
      ssh -i "$HA_KEY" -o BatchMode=yes -o StrictHostKeyChecking=yes -o ConnectTimeout=8 "root@${PEER_IP}" \
        "chown root:root '$UNIT_DST' && chmod 0644 '$UNIT_DST'"
      BOOST_RELOAD_PEER=1
      echo "[ha-sync] converged peer ($PEER_IP) $UNIT_DST"
    fi
  fi
done
if [ "$BOOST_RELOAD_LOCAL" -eq 1 ]; then
  systemctl daemon-reload
fi
for timer_name in opl-qos-boost-reconcile.timer opl-gpu-idle-patrol.timer opl-slurm-metrics.timer opl-weekly-personal.timer "${MGD_PREFIX}-compute-collector.timer" "${MGD_PREFIX}-storage-facts.timer" "${MGD_PREFIX}-cost-ledger.timer" "${MGD_PREFIX}-disk-fleet.timer" "${MGD_PREFIX}-optical-fleet.timer"; do
  if [ -f "/etc/systemd/system/$timer_name" ]; then
    systemctl enable --now "$timer_name" >/dev/null 2>&1 || true
  fi
done
if [ "$BOOST_RELOAD_PEER" -eq 1 ]; then
  ssh -i "$HA_KEY" -o BatchMode=yes -o StrictHostKeyChecking=yes -o ConnectTimeout=8 "root@${PEER_IP}" \
    "systemctl daemon-reload && for t in opl-qos-boost-reconcile.timer opl-gpu-idle-patrol.timer opl-slurm-metrics.timer opl-weekly-personal.timer ${MGD_PREFIX}-compute-collector.timer ${MGD_PREFIX}-storage-facts.timer ${MGD_PREFIX}-cost-ledger.timer ${MGD_PREFIX}-disk-fleet.timer ${MGD_PREFIX}-optical-fleet.timer; do [ -f /etc/systemd/system/\$t ] && systemctl enable --now \$t >/dev/null 2>&1 || true; done"
fi

# Optionally converge read-only opl-cluster-ops engine checkout & per-unit engine drop-ins (zero global --delete on systemd)
if [ -n "$ENGINE_DIR" ] && [ -d "$ENGINE_DIR/opl_cluster_ops" ]; then
  ssh -i "$HA_KEY" -o BatchMode=yes -o StrictHostKeyChecking=yes -o ConnectTimeout=8 "root@${PEER_IP}" "mkdir -p '$ENGINE_DIR'"
  rsync -aH --delete -e "$SSH_CMD" "${ENGINE_DIR}/" "root@${PEER_IP}:${ENGINE_DIR}/"
fi
ENGINE_DROPIN_RELOAD_PEER=0
for eng_unit in \
  opl-weekly-digest.service opl-weekly-personal.service opl-drift-check.service \
  "${MGD_PREFIX}-compute-collector.service" "${MGD_PREFIX}-storage-facts.service" \
  "${MGD_PREFIX}-cost-ledger.service" "${MGD_PREFIX}-disk-fleet.service" \
  "${MGD_PREFIX}-optical-fleet.service" opl-slurm-metrics.service \
  opl-bmc-redfish-metrics.service opl-hw-metrics@.service \
  opl-gpu-idle-patrol.service opl-qos-boost-reconcile.service \
  "${MGD_PREFIX}-mgt-ha-sync.service"; do
  eng_drop="/etc/systemd/system/${eng_unit}.d/30-opl-cluster-ops-engine.conf"
  if [ -f "$eng_drop" ]; then
    local_dsha="$(sha256sum "$eng_drop" | awk '{print $1}')"
    peer_dsha="$(ssh -i "$HA_KEY" -o BatchMode=yes -o StrictHostKeyChecking=yes -o ConnectTimeout=8 "root@${PEER_IP}" \
      "if [ -f '$eng_drop' ]; then sha256sum '$eng_drop' | awk '{print \$1}'; else echo MISSING; fi")"
    if [ "$peer_dsha" != "$local_dsha" ]; then
      ssh -i "$HA_KEY" -o BatchMode=yes -o StrictHostKeyChecking=yes -o ConnectTimeout=8 "root@${PEER_IP}" "mkdir -p '/etc/systemd/system/${eng_unit}.d'"
      rsync -aH -e "$SSH_CMD" "$eng_drop" "root@${PEER_IP}:${eng_drop}"
      ssh -i "$HA_KEY" -o BatchMode=yes -o StrictHostKeyChecking=yes -o ConnectTimeout=8 "root@${PEER_IP}" "chown root:root '$eng_drop' && chmod 0644 '$eng_drop'"
      ENGINE_DROPIN_RELOAD_PEER=1
      echo "[ha-sync] converged peer ($PEER_IP) $eng_drop"
    fi
  fi
done
if [ "$ENGINE_DROPIN_RELOAD_PEER" -eq 1 ]; then
  ssh -i "$HA_KEY" -o BatchMode=yes -o StrictHostKeyChecking=yes -o ConnectTimeout=8 "root@${PEER_IP}" "systemctl daemon-reload"
fi

mkdir -p "$SRC/logs"
MARK="$SRC/logs/last-ha-sync.txt"
TMP_MARK="$(mktemp "$SRC/logs/.last-ha-sync.XXXXXX")"
TS="$(date -u '+%Y-%m-%dT%H:%M:%SZ') ($(date '+%Y-%m-%d %H:%M:%S %Z'))"
printf 'last_sync=%s\nactive_host=%s\nstandby_peer=%s\nvip=%s\n' \
  "$TS" "$(hostname -s)" "$PEER_IP" "$VIP" > "$TMP_MARK"
chmod 0644 "$TMP_MARK"
python3 -c 'import os, sys; fd=os.open(sys.argv[1], os.O_RDONLY); os.fsync(fd); os.close(fd)' "$TMP_MARK"
mv -f "$TMP_MARK" "$MARK"
rsync -aH -e "$SSH_CMD" "$MARK" "$DEST/logs/last-ha-sync.txt"
echo "[ha-sync] OK at $TS -> $PEER_IP"
