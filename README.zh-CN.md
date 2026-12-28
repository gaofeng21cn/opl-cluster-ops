# OPL Cluster Ops (`opl-cluster-ops`)

面向高校课题组与 AI 实验室的零第三方依赖声明式集群运维控制面引擎（纯 Python 3.9+ 标准库 + `systemd`，Apache-2.0 开源许可）。

[English](./README.md) | 简体中文

## 架构定位：三引擎 + N 私有实例

`opl-cluster-ops` 与只读工作台 `opl-ops-portal`、公网独立故障域哨兵 `opl-status` 共同构成信任域物理隔离的三引擎体系：

1. **`opl-status`（公网哨兵）**：接收控制面死人心跳、外网可用性探测与加密状态空间。
2. **`opl-ops-portal`（纯只读门户）**：零 SSH 私钥、零控制面写权限，仅消费标准 JSON 契约（`compute-snapshot.v2.json`、`cost-ledger.v2.json`、`disk-fleet.v1.json`、`optical-fleet.v1.json`）与 Prometheus/Alertmanager 渲染工作台。
3. **`opl-cluster-ops`（本仓 · 控制面执行引擎）**：通过纯 JSON 总线 `cluster.json` 驱动 `telemetry`、`notify`、`governance`、`archive`、`edge_stack` 五大可插拔模块与四大极简适配器（`StorageAdapter`、`IdentityAdapter`、`AcceleratorAdapter`、`ControlPlaneSyncAdapter`），支持按 **Profile S → M → L** 渐进式启用。

团队私有拓扑、成员目录与专有业务脚本全部保存在独立的私有实例仓（Private Instance Repo）中，无需 fork 修改本开源引擎即可平滑升级。

## 快速上手

```bash
python3 -m opl_cluster_ops init ./lab-ops-example --profile m --cluster-id acme-hpc --brand "ACME Research Lab"
python3 -m opl_cluster_ops validate --instance ./lab-ops-example
python3 -m opl_cluster_ops render --instance ./lab-ops-example --out ./lab-ops-example/.rendered
python3 -m opl_cluster_ops render --instance ./lab-ops-example --out ./lab-ops-example/.rendered --check
python3 -m opl_cluster_ops doctor --instance ./lab-ops-example --offline
python3 -m opl_cluster_ops sync --instance ./lab-ops-example --dry-run
```

## 开源许可

基于 [Apache-2.0](./LICENSE) 许可发布。
