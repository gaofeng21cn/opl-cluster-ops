<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/branding/opl-cluster-ops-logo-dark.webp" />
    <source media="(prefers-color-scheme: light)" srcset="assets/branding/opl-cluster-ops-logo.webp" />
    <img src="assets/branding/opl-cluster-ops-logo.webp" alt="OPL Cluster Ops 标志" width="132" decoding="async" />
  </picture>
</p>

<p align="center"><a href="./README.md">English</a> | <strong>简体中文</strong></p>

<h1 align="center">OPL Cluster Ops</h1>

<p align="center"><strong>零第三方依赖的声明式科研 HPC 与 AI GPU 集群控制面及自动化运维引擎。</strong></p>

**OPL Cluster Ops** 将可复用的集群运维引擎——遥测采集与归因、Alertmanager 与 Syslog 多通道告警路由、温和公平的 GPU/存储治理、OpenZFS + SquashFS 不可变冷归档以及 Open OnDemand / 只读门户配置渲染——与团队私有实例仓（`cluster.json` + `configs/policies/*.json` + `inventory/`）彻底解耦。全栈基于**纯 Python 3.9+ 标准库 + `systemd`**，零第三方 `pip` 依赖，兼容 Ubuntu、CentOS 7、Enterprise Linux 与 macOS，团队只需锁定 `engine.lock` 即可零 Fork 平滑升级。

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/branding/opl-cluster-ops-overview-dark.webp" />
    <source media="(prefers-color-scheme: light)" srcset="assets/branding/opl-cluster-ops-overview.webp" />
    <img src="assets/branding/opl-cluster-ops-overview.webp" alt="OPL Cluster Ops 声明式控制面架构总览" width="100%" decoding="async" loading="lazy" />
  </picture>
</p>

## 核心特性

- **零第三方运行时依赖（`dependencies = []`）**：全部基于 Python 3.9+ 标准库（`sqlite3` WAL + FTS5、`http.server.ThreadingHTTPServer`、`urllib`、`hmac`、`hashlib`、`subprocess`）与 `systemd`，在 `python3 -I` 与 `--without-pip` 隔离环境下全量验证通过。
- **五大可插拔支柱 + 两大常驻服务（36 个生产模块）**：
  - **常驻服务（`serve`）**：`alert-bridge`（提供 `/webhook`、`/notify-user`、`/watchdog`、`/digest`、`/healthz`、`/recent`，支持 Resend / 腾讯云 SES / SMTP 三引擎故障切换、冷却去重、SSH 登录横幅原子写入及 UDP `:1514` Syslog 转发）与 `archive-portal`（只读 SQLite FTS5 冷归档与数据集目录检索门户，支持 `ETag` / `304`、Gzip 与有界 LRU 缓存）。
  - **遥测与计量（`run`）**：`collect-compute`（`compute-snapshot.v2`）、`prom-projection`、`collect-storage`、`collect-cost`（`cost-ledger.v2`）、`collect-disk-fleet`（`disk-fleet.v1`）、`collect-optical-fleet`（`optical-fleet.v1`）、`compute-attr`（cgroup v2 GPU/CPU 归因）、`slurm-metrics`、`bmc-redfish-metrics` 与 `hw-metrics`。
  - **告警与周报（`run`）**：`weekly-digest`（预计算建议 → OpenAI 兼容 LLM → 确定性规则三级回退）、`member-evidence`（五维效能证据诊断）与 `sync-member-dir`。
  - **公平治理（`run`）**：`gpu-idle-patrol`（30 分钟温和提醒 + 60 分钟自动恢复租约收敛）、`qos-boost`、`evict-autopurge`（四门禁核验清退）、`edge-login-guard`、`ipa-onboarding-card`、`sync-accounts`、`sync-bmc-accounts`、`sync-storage-quotas`、`sync-cluster-network` 与 `slurm-nhc`。
  - **冷归档与治理（`run`）**：`archive`（`fpsync` + `mksquashfs` zstd + SHA-256 + OpenZFS WORM）、`archive-ctl`、`archive-stream-pack`、`smallfile-remediate`（六阶段 SquashFS 容器化与回读门禁）与 `sync-archive-view`。
  - **边缘栈与同步（`run`）**：`sync-ood-portal`、`build-portal-docs`、`sync-control-plane` 与 `mgt-ha-sync`。
- **默认 Dry-Run 与生产稳定性护栏（`SM-R1..SM-R4` / `SE-R1..SE-R5`）**：所有变更命令默认 `--dry-run`（显式 `--apply` 才落盘）。全面采用单调终态封口、同目录临时文件 `fsync` + `os.replace` 原子写入、`WAL` SQLite + `BEGIN IMMEDIATE`、回读核验后推进水位、外部子进程死线与进程组回收以及 `(mtime_ns, size)` 增量缓存。
- **原生联动 `opl-ops-portal` 与成对 `systemd` 单元**：`render` 子命令在 Profile `S` / `M` / `L` 三档下直接生成通过校验的 `overlays/portal.edge.config.json`、`overlays/capabilities.config.json`、Prometheus/Alertmanager 配置、Open OnDemand（`bc_opl_*`）应用与 1:1 成对的 `systemd/*.{service,timer}` 单元。
- **27 条开源零隐私泄露门禁**：`scripts/public-release-check.py --check-git-history` 扫描全工作树、提交信息及 Git 历史中的每一个 Blob，拦截私有域名、内网 IPv4、真实 SSH 公钥、非测试 MAC 地址、邮箱与凭据。

## 快速上手与零 Fork 实例仓工作流

```bash
# 1. 初始化团队私有实例仓脚手架（支持 Profile s / m / l）
python3 -m opl_cluster_ops init ./acme-cluster-ops --profile m --cluster-id acme-hpc --brand "ACME Research Lab"

# 2. 校验 JSON Schema、适配器不变量与零明文密钥规则
python3 -m opl_cluster_ops validate --instance ./acme-cluster-ops

# 3. 渲染 Prometheus、Alertmanager、成对 systemd 单元、OOD 应用与 opl-ops-portal 覆盖层
python3 -m opl_cluster_ops render --instance ./acme-cluster-ops --out ./acme-cluster-ops/.rendered
python3 -m opl_cluster_ops render --instance ./acme-cluster-ops --out ./acme-cluster-ops/.rendered --check

# 4. 离线健康诊断与控制面同步预览（默认 dry-run）
python3 -m opl_cluster_ops doctor --instance ./acme-cluster-ops --offline
python3 -m opl_cluster_ops sync --instance ./acme-cluster-ops --dry-run

# 5. 启动常驻服务或按需执行单个模块
python3 -m opl_cluster_ops serve alert-bridge --instance ./acme-cluster-ops --http-host 127.0.0.1 --http-port 8095
python3 -m opl_cluster_ops serve archive-portal --instance ./acme-cluster-ops --host 127.0.0.1 --port 8088
python3 -m opl_cluster_ops run collect-compute --instance ./acme-cluster-ops --dry-run
python3 -m opl_cluster_ops run gpu-idle-patrol --instance ./acme-cluster-ops --dry-run
```

### 私有实例仓（Private Instance Repo）推荐结构

团队的私有拓扑、成员清单、策略与专属扩展全部保存在独立的私有仓库中，升级时只需修改 `engine.lock` 锁定的开源引擎版本：

```text
acme-cluster-ops/
├── cluster.json                  # 唯一权威 JSON 配置总线（零明文密钥）
├── engine.lock                   # 锁定 opl-cluster-ops 与 opl-ops-portal 的版本/SHA
├── configs/policies/             # notify / digest / governance / archive 策略覆盖
├── inventory/                    # 节点、成员、费率、BMC 与 infra-map.json 台账
├── overlays/                     # portal.edge.config.json、自定义告警与 OOD 定制
├── extensions/                   # 团队专有业务扩展（不污染上游开源核心）
└── scripts/check-no-secrets.py   # 防泄密门禁（真实凭据仅放控制面 0700 secrets/）
```

## 三档渐进式配置（`S` / `M` / `L`）与四大适配器

| 能力维度 | Profile S（2–8 卡小组） | Profile M（8–30 机 Slurm） | Profile L（30+ 机高可用） |
| --- | --- | --- | --- |
| 启用支柱 | `telemetry`、`notify` | `telemetry`、`notify`、`governance`、`edgeStack` | 全部 5 项（含 `archive`） |
| 控制面模式 | `single`（`ctrl-01`） | `single`（`ctrl-01`） | `keepalived_ha`（双机 + VIP） |
| 身份适配器 | `local_unix` | `local_unix` | `freeipa` |
| 存储与配额 | `nfs`（`quota: none`） | `nfs`、`zfs`（`quota: zfs`） | `nfs`、`zfs`（`quota: zfs` + 不可变冷归档） |
| 加速卡适配器 | `nvidia` | `nvidia` | `nvidia`、`rocm`（或 `ppu`） |
| OOD 与 FTS5 归档 | 可选 / 关闭 | 启用 OOD | 启用 OOD + 冷归档检索门户 |

| 适配器接口 | 内置实现 | 职责边界 |
| --- | --- | --- |
| `StorageAdapter` | `nfs` / `zfs` / 可选配额插件 | 容量与文件数采集，可选配额读写 |
| `IdentityAdapter` | `local_unix` / `freeipa` | 在籍成员解析、低 UID 与退役保护、`dry-run` 账号同步 |
| `AcceleratorAdapter` | `nvidia` / `rocm` / `ppu` / `none` | 统一输出 `gpus[]` 遥测与 PID→显存归因 |
| `ControlPlaneSyncAdapter` | `single` / `keepalived_ha` | 锁定版本分发引擎与配置，HA 模式带 VIP 与防回滚校验 |

## 三引擎架构分工与共享数据契约

**OPL Cluster Ops** 与只读工作台 [**OPL Ops Portal**](https://github.com/gaofeng21cn/opl-ops-portal)、公网独立故障域哨兵 [**OPL Status**](https://github.com/gaofeng21cn/opl-status) 组成物理信任域严格隔离的三引擎体系：

| 引擎 | 权限域与部署位置 | 核心职责 |
| --- | --- | --- |
| **`opl-cluster-ops`** | 控制面执行域（`systemd`，仓外 `0700` 凭据） | 遥测采集、告警通知、公平治理状态机、冷归档与配置渲染 |
| **`opl-ops-portal`** | 边缘/隧道纯只读域（零 SSH 私钥、零写权限） | `#overview`、`#alerts`、`#compute`、`#infra` 42U 机柜与 `/cost/` 账单 |
| **`opl-status`** | 独立公网云/边缘故障域 | 90 天可用率、死人告警接收、跨云 FinOps 与加密状态空间 |

`contracts/schemas/` 下的四份标准化只读契约：

- `compute-snapshot.v2.json` — 主机、调度器、逐卡槽位、分层存储与成员级三维资源归因。
- `cost-ledger.v2.json` — 算力与存储计量账本，直接对接 `opl-ops-portal` 成本视图。
- `disk-fleet.v1.json` — 物理硬盘 SMART 与 RAID 健康舰队台账。
- `optical-fleet.v1.json` — 光模块 DOM 发光/收光功率与交换机链路遥测。

## 本地校验与开源零泄露门禁

```bash
python3 -I scripts/public-release-check.py --self-test
python3 -I scripts/public-release-check.py --check-git-history
python3 -I -m opl_cluster_ops --help
python3 -I -m unittest discover -s tests -p "test_*.py" -v
```

## 安全策略、贡献指南与开源许可

发现安全漏洞请通过 GitHub Security Advisories 私密提交。详见 [安全策略](SECURITY.md) · [贡献指南](CONTRIBUTING.md) · [架构说明](docs/architecture.md) · [Profile 指南](docs/profiles.md) · [单仓迁移指南](docs/migration-from-monorepo.md)。

基于 Apache-2.0 许可证开源，详见 [LICENSE](LICENSE) 与 [NOTICE](NOTICE)。
