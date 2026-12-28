# Progressive Adoption Profiles (`S` / `M` / `L`)

`opl-cluster-ops` scales progressively from a 2-node lab server rack to a 30+ node dual-master HA facility by toggling `enabledModules` and `adapters` in `configs/cluster.json` — never by forking code.

| Capability | Profile S (2–8 GPU Nodes) | Profile M (8–30 Slurm Nodes) | Profile L (30+ Node HA Facility) |
| :--- | :--- | :--- | :--- |
| Enabled Pillars | `telemetry`, `notify` | `telemetry`, `notify`, `governance`, `edgeStack` | All 5 (`+ archive`) |
| Control Plane Mode | `single` (`ctrl-01`) | `single` (`ctrl-01`) | `keepalived_ha` (`ctrl-01`, `ctrl-02` + VIP) |
| Identity Adapter | `local_unix` | `local_unix` | `freeipa` |
| Storage & Quota | `nfs` (`quota: none`) | `nfs`, `zfs` (`quota: zfs`) | `nfs`, `zfs` (`quota: zfs`, immutable cold ZFS pool) |
| Accelerators | `nvidia` | `nvidia` | `nvidia`, `rocm` (or `ppu`) |
| Open OnDemand (`bc_opl_*`) | Optional | Enabled | Enabled |
| Cold Archive FTS5 Portal | Disabled | Disabled | Enabled (`archive_portal` + SquashFS `.sqsh`) |
