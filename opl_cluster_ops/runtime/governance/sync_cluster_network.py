#!/usr/bin/env python3
"""OplCluster 207 集群统一网络与 Docker 基线声明式同步工具。

覆盖范围：集群可控 207 边界/控制/计算/归档节点（含按 ADR-01 已摘除“临床”误标、并入通用标准 CPU 算力池的 cpu-node-01..03 [兼容别名 legacy-node-01..03] 与按 ADR-02 已恢复并承载集群代理枢纽的 edge-01；严格排除底层存储控面 stor-pool2p-* 与 stor-pool1p-*）。
架构现状（见 docs/cluster-architecture-decisions.md ADR-01/02/03）：
  - 当前唯一对外公共代理枢纽已按 ADR-02 迁移落地至边界网关 edge-01 (192.0.2.29:7890)，与存放密库的 ctrl-01/02 物理隔离（ctrl-01/02 仅留 127.0.0.1:7890 本机回环兜底）。
同步内容：
  1. 统一 DNS 基线（223.5.5.5 / 223.6.6.6 / 114.114.114.114），兼容 systemd-resolved 与直管 /etc/resolv.conf；
  2. /etc/hosts 托管块（保留已有条目，仅幂等更新 NET-HUB 块指向 192.0.2.29 opl-net-hub）；
  3. /etc/profile.d/opl-cluster-net.sh（默认走统一枢纽 192.0.2.29:7890 + 完整 NO_PROXY + proxy_on/off/status）；
  4. /etc/pip.conf（TUNA PyPI 国内源）；
  5. /etc/sysctl.d/99-opl-net-tune.conf（全网 集群现代内核节点启用 BBR+fq，>=20G 节点统一 32 MiB TCP 缓冲、10G 边界机 16 MiB；自动注释 /etc/sysctl.conf 冲突项并退役遗留 99-opl-net-tuning.conf 防止 sysctl --system 回退）；
  6. Docker HTTP/HTTPS 代理 drop-in（90-opl-proxy.conf）+ 清理 daemon.json 失效旧 mirrors；
     仅在实时 0 运行容器且策略为 only_if_empty 主机上重启 dockerd，有运行容器的主机只落盘+reload 绝不中断业务。

用法示例：
  ./scripts/sync-cluster-network.py --self-test
  ./scripts/sync-cluster-network.py --dry-run
  ./scripts/sync-cluster-network.py --apply --hosts gpu-ws-01,gpu-tier1-01
  ./scripts/sync-cluster-network.py --verify
"""

from __future__ import annotations

import os as _opl_os, sys as _opl_sys
for _opl_d in (_opl_os.path.dirname(_opl_os.path.abspath(__file__)), _opl_os.path.dirname(_opl_os.path.dirname(_opl_os.path.abspath(__file__))), _opl_os.path.join(_opl_os.path.dirname(_opl_os.path.dirname(_opl_os.path.abspath(__file__))), 'telemetry'), _opl_os.path.dirname(_opl_os.path.dirname(_opl_os.path.dirname(_opl_os.path.abspath(__file__))))):
    if _opl_os.path.isdir(_opl_d) and _opl_d not in _opl_sys.path:
        _opl_sys.path.insert(0, _opl_d)

import argparse
import base64
import concurrent.futures
import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import sys
import urllib.parse
from typing import Any, Dict, List, Optional, Sequence, Tuple

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))
from opl_cluster_config import load_cluster_config, load_policy  # noqa: E402

_CLUSTER_CFG = load_cluster_config()
_GOV_POLICY = load_policy("governance", _CLUSTER_CFG)
_CNET_POLICY = _GOV_POLICY.get("clusterNetwork") or {}
_CLUSTER_ID = str(_CLUSTER_CFG.get("clusterId") or "opl-cluster").strip()
BRAND_SHORT = str((_CLUSTER_CFG.get("brand") or {}).get("shortName") or "OplCluster").strip()
INTERNAL_DNS_DOMAIN = str((_CLUSTER_CFG.get("domain") or {}).get("internalDnsDomain") or "cluster.example.test").strip()
_RAW_PROXY_URL = str((_CLUSTER_CFG.get("edge") or {}).get("outboundProxyUrl") or "").strip()
_PARSED_PROXY = urllib.parse.urlsplit(_RAW_PROXY_URL) if _RAW_PROXY_URL else None

HUB_IP = str((_PARSED_PROXY.hostname if (_PARSED_PROXY and _PARSED_PROXY.hostname) else None) or (_CLUSTER_CFG.get("edge") or {}).get("ip") or "192.0.2.29").strip()
HUB_PORT = int((_PARSED_PROXY.port if (_PARSED_PROXY and _PARSED_PROXY.port) else None) or _CNET_POLICY.get("hubPort") or 7890)
HUB_PROXY_URL = _RAW_PROXY_URL or urllib.parse.urlunsplit(("http", f"{HUB_IP}:{HUB_PORT}", "", "", ""))
OCI_MIRROR_PORT = int(_CNET_POLICY.get("ociMirrorPort") or 5000)
LOCAL_OCI_MIRROR_ADDR = f"{HUB_IP}:{OCI_MIRROR_PORT}"
LOCAL_OCI_MIRROR_URL = urllib.parse.urlunsplit(("http", LOCAL_OCI_MIRROR_ADDR, "", "", ""))
LLM_API_IP = str(_CNET_POLICY.get("llmApiIp") or "").strip()
LLM_INTERNAL_HOSTNAME = str(
    ((_CLUSTER_CFG.get("telemetry") or {}).get("llmInternalHostname")) or f"llm.{INTERNAL_DNS_DOMAIN}"
).strip()

_CTRL_HOSTS = list((_CLUSTER_CFG.get("controlPlane") or {}).get("hosts") or [])
_CTRL_IPS = dict((_CLUSTER_CFG.get("controlPlane") or {}).get("hostIps") or {})
_IDENTITY_ADAPTER = str((_CLUSTER_CFG.get("adapters") or {}).get("identity") or "freeipa").strip()
IPA01_IP = str(_CTRL_IPS.get(_CTRL_HOSTS[0]) or "192.0.2.10").strip() if _CTRL_HOSTS else "192.0.2.10"
IPA02_IP = str(_CTRL_IPS.get(_CTRL_HOSTS[1]) or "").strip() if len(_CTRL_HOSTS) > 1 else ""
IPA_HOST_TOKENS = (
    frozenset({
        f"ipa-01.{INTERNAL_DNS_DOMAIN}",
        "ipa-01",
        f"ipa-02.{INTERNAL_DNS_DOMAIN}",
        "ipa-02",
    })
    if _IDENTITY_ADAPTER == "freeipa"
    else frozenset()
)
DNS_SERVERS = (
    tuple(str(x).strip() for x in _CNET_POLICY["dnsServers"] if str(x).strip())
    if isinstance(_CNET_POLICY.get("dnsServers"), list) and _CNET_POLICY["dnsServers"]
    else ("1.1.1.1", "8.8.8.8")
)
PYPI_INDEX_URL = str(_CNET_POLICY.get("pypiIndexUrl") or "https://pypi.org/simple").strip()
PYPI_TRUSTED_HOST = str(_CNET_POLICY.get("pypiTrustedHost") or "pypi.org").strip()
_NET_HUB_TAG = re.sub(r"[^A-Z0-9]+", "_", BRAND_SHORT.upper()).strip("_") or "CLUSTER"
_REPO_BANNER = f"opl-cluster-ops ({_CLUSTER_ID})"
BACKUP_SUFFIX = ".bak"

MANAGED_SYSCTL_KEYS = frozenset({
    "net.core.default_qdisc",
    "net.ipv4.tcp_congestion_control",
    "net.core.netdev_max_backlog",
    "net.core.netdev_budget",
    "net.core.optmem_max",
    "net.core.rmem_max",
    "net.core.wmem_max",
    "net.ipv4.tcp_rmem",
    "net.ipv4.tcp_wmem",
})

DEAD_MIRROR_SUBSTRINGS = (
    "docker-cn",
    "baidubce.com",
    "hub.docker.com",
    "xuanyuan.me",
    "hub.rat.dev",
    "1ms.run",
    "daocloud.io",
)


def _resolve_managed_nodes() -> List[Dict[str, Any]]:
    explicit = _CNET_POLICY.get("managedNodes")
    if isinstance(explicit, list) and explicit:
        return [dict(item) for item in explicit if isinstance(item, dict)]
    out: List[Dict[str, Any]] = []
    edge_cfg = _CLUSTER_CFG.get("edge") or {}
    edge_host = str(edge_cfg.get("host") or "").strip()
    edge_ip = str(edge_cfg.get("ip") or "").strip()
    if edge_host and edge_ip:
        out.append({
            "alias": edge_host,
            "ip": edge_ip,
            "legacy_ssh": False,
            "bbr": True,
            "high_speed": False,
            "docker_restart_policy": "never_running",
            "extra_names": ["opl-net-hub"],
        })
    for h_alias, h_ip in _CTRL_IPS.items():
        if h_alias and h_ip and h_alias != edge_host:
            out.append({
                "alias": str(h_alias),
                "ip": str(h_ip),
                "legacy_ssh": False,
                "bbr": True,
                "high_speed": True,
                "docker_restart_policy": "never_running",
            })
    return out


MANAGED_NODES: List[Dict[str, Any]] = _resolve_managed_nodes()

PROTECTED_EXCLUDED_HOSTS = set(str(x).strip() for x in (_CNET_POLICY.get("protectedExcludedHosts") or []) if str(x).strip())


def build_managed_hosts_block() -> str:
    """生成幂等写入各节点 /etc/hosts 的网管与逻辑入口映射块（与 CLUSTER 主块正交共存）。

    注意：ipa-01/ipa-02 必须独占独立行且以 FQDN 为第 1 列（AI_CANONNAME），严禁与 ctrl-01/02 同行混写。
    """
    lines = [f"# >>> OPL-{_NET_HUB_TAG}-NET-HUB-START >>>", f"{HUB_IP:16s} opl-net-hub"]
    if LLM_API_IP:
        lines.append(f"{LLM_API_IP:16s} {LLM_INTERNAL_HOSTNAME} llm")
    if _IDENTITY_ADAPTER == "freeipa":
        if IPA01_IP:
            lines.append(f"{IPA01_IP:16s} ipa-01.{INTERNAL_DNS_DOMAIN} ipa-01")
        if IPA02_IP:
            lines.append(f"{IPA02_IP:16s} ipa-02.{INTERNAL_DNS_DOMAIN} ipa-02")
    lines.append(f"# <<< OPL-{_NET_HUB_TAG}-NET-HUB-END <<<")
    return "\n".join(lines) + "\n"


def update_managed_hosts_text(existing: str, block: Optional[str] = None) -> str:
    """保留 /etc/hosts 原内容与 CLUSTER 主块，清理旧 BEGIN/END 块、剥离块外 ipa-01/02 混写别名并幂等更新 NET-HUB 块。"""
    legacy_begin = f"# BEGIN OPL-{_NET_HUB_TAG}-MANAGED-HOSTS"
    legacy_end = f"# END OPL-{_NET_HUB_TAG}-MANAGED-HOSTS"
    if block is None:
        block = build_managed_hosts_block()

    target_begin = f"# >>> OPL-{_NET_HUB_TAG}-NET-HUB-START >>>"
    target_end = f"# <<< OPL-{_NET_HUB_TAG}-NET-HUB-END <<<"

    lines = existing.splitlines(keepends=True)
    out: List[str] = []
    in_legacy = False
    in_target = False
    replaced = False
    for line in lines:
        stripped = line.strip()
        if stripped == legacy_begin:
            in_legacy = True
            continue
        if stripped == legacy_end:
            in_legacy = False
            continue
        if in_legacy:
            continue
        if stripped == target_begin:
            in_target = True
            if not replaced:
                out.append(block)
                replaced = True
            continue
        if stripped == target_end:
            in_target = False
            continue
        if not in_target:
            if stripped and not stripped.startswith("#"):
                parts = stripped.split()
                if len(parts) >= 2 and (set(parts[1:]) & IPA_HOST_TOKENS):
                    kept = [tok for tok in parts[1:] if tok not in IPA_HOST_TOKENS]
                    if kept:
                        nl = "\n" if line.endswith("\n") else ""
                        out.append(f"{parts[0]}  {' '.join(kept)}{nl}")
                    continue
            out.append(line)
    if not replaced:
        if out and not out[-1].endswith("\n"):
            out[-1] = out[-1] + "\n"
        if out and out[-1].strip() != "":
            out.append("\n")
        out.append(block)
    return "".join(out)


def render_profile_script() -> str:
    """生成 /etc/profile.d/opl-cluster-net.sh：单端口分流代理 + 国内白名单 NO_PROXY + 快捷开关。"""
    node_aliases = ",".join(n["alias"] for n in MANAGED_NODES)
    if _CLUSTER_ID == "opl-cluster":
        compat_aliases = "legacy-node-01,legacy-node-02,legacy-node-03,cpu-r740-01,ctrl-vip"
        domain_no_proxy = ".org.example.test,.vendor.example.test,.local,.internal"
        extra_mirrors = "example.test,opl-net-hub"
        tail_aliases = f"{node_aliases},{compat_aliases}"
    else:
        domain_no_proxy = f".{INTERNAL_DNS_DOMAIN},.local,.internal"
        extra_mirrors = f"mirrors.aliyun.com,mirrors.tuna.tsinghua.edu.cn,{PYPI_TRUSTED_HOST},mirrors.ustc.edu.cn,modelscope.cn,goproxy.cn,rsproxy.cn,registry.npmmirror.com,opl-net-hub"
        tail_aliases = node_aliases
    no_proxy = ",".join(
        part for part in (
            "localhost,127.0.0.1,::1,192.0.2.0/16,203.0.113.0/8,198.51.100.0/12",
            domain_no_proxy,
            extra_mirrors,
            tail_aliases,
        )
        if part
    )
    return f"""# Managed by {_REPO_BANNER} unified cluster network baseline (2026-12-12)
export OPL_CLUSTER_PROXY="{HUB_PROXY_URL}"
export OPL_CLUSTER_NO_PROXY="{no_proxy}"
export UV_DEFAULT_INDEX="${{UV_DEFAULT_INDEX:-{PYPI_INDEX_URL}}}"
export PIP_INDEX_URL="${{PIP_INDEX_URL:-{PYPI_INDEX_URL}}}"
export CONDARC="${{CONDARC:-/etc/conda/.condarc}}"
export GOPROXY="${{GOPROXY:-https://goproxy.cn,direct}}"
export RUSTUP_DIST_SERVER="${{RUSTUP_DIST_SERVER:-https://rsproxy.cn}}"
export RUSTUP_UPDATE_ROOT="${{RUSTUP_UPDATE_ROOT:-https://rsproxy.cn/rustup}}"
export NPM_CONFIG_REGISTRY="${{NPM_CONFIG_REGISTRY:-https://registry.npmmirror.com}}"

proxy_on() {{
  export http_proxy="$OPL_CLUSTER_PROXY"
  export https_proxy="$OPL_CLUSTER_PROXY"
  export HTTP_PROXY="$OPL_CLUSTER_PROXY"
  export HTTPS_PROXY="$OPL_CLUSTER_PROXY"
  export no_proxy="$OPL_CLUSTER_NO_PROXY"
  export NO_PROXY="$OPL_CLUSTER_NO_PROXY"
}}

proxy_off() {{
  unset http_proxy https_proxy HTTP_PROXY HTTPS_PROXY no_proxy NO_PROXY
}}

proxy_status() {{
  echo "OPL_CLUSTER_PROXY=${{OPL_CLUSTER_PROXY}}"
  echo "http_proxy=${{http_proxy:-<unset>}}"
  echo "https_proxy=${{https_proxy:-<unset>}}"
}}

if [ "${{OPL_NO_AUTO_PROXY:-0}}" != "1" ]; then
  proxy_on
fi
"""


def render_pip_conf() -> str:
    """生成 /etc/pip.conf（PyPI 加速源，免代理高并发直连）。"""
    return (
        f"# Managed by {_REPO_BANNER} unified PyPI baseline (2026-12-12)\n"
        "[global]\n"
        f"index-url = {PYPI_INDEX_URL}\n"
        f"trusted-host = {PYPI_TRUSTED_HOST}\n"
        "timeout = 30\n"
    )


def render_condarc() -> str:
    """生成 /etc/conda/.condarc（Conda/Bioconda 镜像源，默认 TUNA 国内镜像）。"""
    return (
        f"# Managed by {_REPO_BANNER} unified Conda mirror baseline (2027-01-01)\n"
        "show_channel_urls: true\n"
        "default_channels:\n"
        "  - https://mirrors.tuna.tsinghua.edu.cn/anaconda/pkgs/main\n"
        "  - https://mirrors.tuna.tsinghua.edu.cn/anaconda/pkgs/r\n"
        "  - https://mirrors.tuna.tsinghua.edu.cn/anaconda/pkgs/msys2\n"
        "custom_channels:\n"
        "  conda-forge: https://mirrors.tuna.tsinghua.edu.cn/anaconda/cloud\n"
        "  bioconda: https://mirrors.tuna.tsinghua.edu.cn/anaconda/cloud\n"
        "  pytorch: https://mirrors.tuna.tsinghua.edu.cn/anaconda/cloud\n"
        "  nvidia: https://mirrors.tuna.tsinghua.edu.cn/anaconda/cloud\n"
    )


def render_rprofile_site() -> str:
    """生成 /etc/R/Rprofile.site（条件设置 CRAN 与 Bioconductor 镜像，不覆盖 p3m.dev 等已配二进制源）。"""
    return (
        f"# Managed by {_REPO_BANNER} unified R mirror baseline (2027-01-01)\n"
        "local({\n"
        "  r <- getOption(\"repos\")\n"
        "  if (is.null(r) || is.na(r[\"CRAN\"]) || r[\"CRAN\"] == \"@CRAN@\" || !nzchar(r[\"CRAN\"])) {\n"
        "    if (is.null(r)) r <- c()\n"
        "    r[\"CRAN\"] <- \"https://mirrors.tuna.tsinghua.edu.cn/CRAN/\"\n"
        "    options(repos = r)\n"
        "  }\n"
        "  if (is.null(getOption(\"BioC_mirror\"))) {\n"
        "    options(BioC_mirror = \"https://mirrors.tuna.tsinghua.edu.cn/bioconductor\")\n"
        "  }\n"
        "})\n"
    )


def render_registries_conf() -> str:
    """生成 /etc/containers/registries.conf（v2 TOML，供 Apptainer/Podman 透明加速 OCI 拉取）。"""
    return (
        f"# Managed by {_REPO_BANNER} unified OCI mirror baseline (2027-01-01)\n"
        'unqualified-search-registries = ["docker.io"]\n\n'
        "[[registry]]\n"
        'prefix = "docker.io"\n'
        'location = "docker.io"\n\n'
        "[[registry.mirror]]\n"
        f'location = "{LOCAL_OCI_MIRROR_ADDR}"\n'
        "insecure = true\n\n"
        "[[registry]]\n"
        'prefix = "ghcr.io"\n'
        'location = "ghcr.io"\n\n'
        "[[registry.mirror]]\n"
        'location = "ghcr.nju.edu.cn"\n\n'
        "[[registry]]\n"
        'prefix = "nvcr.io"\n'
        'location = "nvcr.io"\n\n'
        "[[registry.mirror]]\n"
        'location = "nvcr.nju.edu.cn"\n\n'
        "[[registry]]\n"
        'prefix = "quay.io"\n'
        'location = "quay.io"\n\n'
        "[[registry.mirror]]\n"
        'location = "quay.nju.edu.cn"\n\n'
        "[[registry]]\n"
        'prefix = "gcr.io"\n'
        'location = "gcr.io"\n\n'
        "[[registry.mirror]]\n"
        'location = "gcr.nju.edu.cn"\n'
    )


def clean_ubuntu_apt_security_sources(raw_text: str) -> Optional[str]:
    """将 Ubuntu 24.04 ubuntu.sources 中仍指海外 security.ubuntu.com 的条目对齐至同文件国内主镜像。"""
    if not raw_text or "http://security.ubuntu.com/ubuntu/" not in raw_text:
        return None
    m = re.search(r"(?m)^URIs:\s*(https?://mirrors\.[^\s/]+/ubuntu)/?\s*$", raw_text)
    target_uri = m.group(1) if m else "https://mirrors.tuna.tsinghua.edu.cn/ubuntu"
    updated = raw_text.replace("http://security.ubuntu.com/ubuntu/", target_uri)
    return updated if updated != raw_text else None


def render_resolv_conf() -> str:
    """生成直管 /etc/resolv.conf 节点的统一 DNS 配置。"""
    lines = [f"# Managed by {_REPO_BANNER} unified DNS baseline (2026-12-12)", "options timeout:1 attempts:2 rotate"]
    for ns in DNS_SERVERS:
        lines.append(f"nameserver {ns}")
    return "\n".join(lines) + "\n"


def render_resolved_dropin() -> str:
    """生成 systemd-resolved 节点的 DNS drop-in。"""
    return (
        f"# Managed by {_REPO_BANNER} unified DNS baseline (2026-12-12)\n"
        "[Resolve]\n"
        f"DNS={' '.join(DNS_SERVERS)}\n"
        "FallbackDNS=100.112.21.250\n"
    )


def render_net_sysctl(use_bbr: bool = True, high_speed: bool = False) -> str:
    """生成系统网络队列与 TCP 缓冲配置；>=20G 节点使用 32 MiB 上限，10G 节点使用 16 MiB。"""
    buf = 33554432 if high_speed else 16777216
    lines = [f"# Managed by {_REPO_BANNER} unified network queue & TCP tuning (2026-12-15)"]
    if use_bbr:
        lines.extend([
            "net.core.default_qdisc = fq",
            "net.ipv4.tcp_congestion_control = bbr",
        ])
    lines.extend([
        "net.core.netdev_max_backlog = 32768",
        "net.core.netdev_budget = 600",
        "net.core.optmem_max = 16777216",
        f"net.core.rmem_max = {buf}",
        f"net.core.wmem_max = {buf}",
        f"net.ipv4.tcp_rmem = 4096 131072 {buf}",
        f"net.ipv4.tcp_wmem = 4096 65536 {buf}",
    ])
    return "\n".join(lines) + "\n"


def render_bbr_sysctl() -> str:
    """向后兼容旧调用入口：返回默认 16 MiB BBR 配置。"""
    return render_net_sysctl(use_bbr=True, high_speed=False)


def clean_sysctl_conf_overrides(raw_text: str) -> Tuple[Optional[str], List[str]]:
    """注释 /etc/sysctl.conf 中会覆盖 99-opl-net-tune.conf 的托管网络参数（防止 sysctl --system 回退）。"""
    if not raw_text:
        return None, []
    lines = raw_text.splitlines(keepends=True)
    out: List[str] = []
    commented: List[str] = []
    for line in lines:
        stripped = line.strip()
        if not stripped or stripped.startswith(("#", ";")):
            out.append(line)
            continue
        m = re.match(r"^([a-zA-Z0-9_.-]+)\s*=", stripped)
        if m and m.group(1) in MANAGED_SYSCTL_KEYS:
            key = m.group(1)
            commented.append(key)
            nl = "\n" if line.endswith("\n") else ""
            out.append(f"# [superseded by 99-opl-net-tune.conf] {line.rstrip()}{nl}")
        else:
            out.append(line)
    if not commented:
        return None, []
    return "".join(out), commented


def render_docker_proxy_dropin() -> str:
    """生成 Docker 守护进程代理 drop-in（90-opl-proxy.conf）。"""
    dom_part = ".org.example.test,.vendor.example.test,.local,.internal," if _CLUSTER_ID == "opl-cluster" else f".{INTERNAL_DNS_DOMAIN},.local,.internal,"
    no_proxy = (
        "localhost,127.0.0.1,::1,192.0.2.0/16,203.0.113.0/8,198.51.100.0/12,"
        + dom_part
        + "aliyuncs.com,.aliyuncs.com,tencentyun.com,.tencentyun.com,"
        "myhuaweicloud.com,.myhuaweicloud.com,.nju.edu.cn"
    )
    return (
        f"# Managed by {_REPO_BANNER} unified Docker egress baseline (2026-12-12)\n"
        "[Service]\n"
        f'Environment="HTTP_PROXY={HUB_PROXY_URL}"\n'
        f'Environment="HTTPS_PROXY={HUB_PROXY_URL}"\n'
        f'Environment="NO_PROXY={no_proxy}"\n'
    )


def clean_docker_daemon_json(raw_text: str) -> Tuple[Optional[str], List[str]]:
    """清理 daemon.json 中失效公网 registry-mirrors，并幂等置顶内网 Pull-Through OCI 缓存 :5000，严格保留其余全部键。"""
    stripped = raw_text.strip()
    if not stripped:
        data: Dict[str, Any] = {}
    else:
        try:
            data = json.loads(stripped)
        except Exception:
            return None, ["invalid_json_skipped"]
        if not isinstance(data, dict):
            return None, []

    changed = False
    removed: List[str] = []
    mirrors = data.get("registry-mirrors")
    kept: List[Any] = []
    if isinstance(mirrors, list):
        for item in mirrors:
            s = str(item)
            if any(dead in s.lower() for dead in DEAD_MIRROR_SUBSTRINGS):
                removed.append(s)
            elif s != LOCAL_OCI_MIRROR_URL:
                kept.append(item)
        want_mirrors = [LOCAL_OCI_MIRROR_URL] + kept
        if mirrors != want_mirrors:
            data["registry-mirrors"] = want_mirrors
            changed = True
    else:
        data["registry-mirrors"] = [LOCAL_OCI_MIRROR_URL]
        changed = True

    insecure = data.get("insecure-registries")
    if isinstance(insecure, list):
        if LOCAL_OCI_MIRROR_ADDR not in insecure:
            data["insecure-registries"] = list(insecure) + [LOCAL_OCI_MIRROR_ADDR]
            changed = True
    else:
        data["insecure-registries"] = [LOCAL_OCI_MIRROR_ADDR]
        changed = True

    if not changed and not removed:
        return None, []
    return json.dumps(data, indent=2, ensure_ascii=False) + "\n", removed


def ssh_run(target: str, script: str, timeout: int = 25) -> str:
    """在远端主机以 root 身份非交互执行 bash 脚本。"""
    wrapped = (
        "if [ \"$(id -u)\" -eq 0 ]; then exec bash -s; "
        "else exec sudo -n bash -s; fi"
    )
    proc = subprocess.run(
        ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=6", target, wrapped],
        input=script.encode("utf-8"),
        capture_output=True,
        timeout=timeout,
    )
    out = (proc.stdout + proc.stderr).decode("utf-8", errors="replace").strip()
    if proc.returncode != 0:
        raise RuntimeError(f"rc={proc.returncode}: {out}")
    return out


def node_ssh_target(node: Dict[str, Any]) -> str:
    return str(node.get("ssh_target") or node["alias"])


def b64(text: str) -> str:
    return base64.b64encode(text.encode("utf-8")).decode("ascii")


def build_inspect_probe_sh() -> str:
    return rf"""
set +e
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
resolv_link=$(readlink -f /etc/resolv.conf 2>/dev/null || echo /etc/resolv.conf)
has_resolved=0
if echo "$resolv_link" | grep -q systemd || grep -q '127.0.0.53' /etc/resolv.conf 2>/dev/null; then
  has_resolved=1
fi
dns_cur=$(grep -E '^nameserver ' /etc/resolv.conf 2>/dev/null | awk '{{print $2}}' | tr '\n' ',' | sed 's/,$//')
resolved_dropin_ok=0
if [ -f /etc/systemd/resolved.conf.d/99-opl-dns.conf ]; then
  resolved_dropin_ok=1
fi
has_docker=0
docker_running=-1
docker_proxy_active=0
if command -v docker >/dev/null 2>&1; then
  has_docker=1
  docker_running=$(docker ps -q 2>/dev/null | wc -l | tr -d ' ')
  dpid=$(systemctl show docker --property=MainPID 2>/dev/null | cut -d= -f2 || true)
  if [ -n "$dpid" ] && [ "$dpid" != "0" ] && tr '\0' '\n' < "/proc/$dpid/environ" 2>/dev/null | grep -q '{HUB_IP}:{HUB_PORT}'; then
    docker_proxy_active=1
  fi
fi
bbr_avail=$(sysctl -n net.ipv4.tcp_available_congestion_control 2>/dev/null | grep -qw bbr && echo 1 || echo 0)
if [ "$bbr_avail" != "1" ] && modinfo tcp_bbr >/dev/null 2>&1; then
  bbr_avail=1
fi
has_legacy_tuning_dropin=0
if [ -f /etc/sysctl.d/99-opl-net-tuning.conf ]; then
  has_legacy_tuning_dropin=1
fi
echo "__MARKER_META__"
echo "has_resolved=$has_resolved"
echo "dns_cur=$dns_cur"
echo "resolved_dropin_ok=$resolved_dropin_ok"
echo "has_docker=$has_docker"
echo "docker_running=$docker_running"
echo "docker_proxy_active=$docker_proxy_active"
echo "kern=$(uname -r)"
echo "cc=$(sysctl -n net.ipv4.tcp_congestion_control 2>/dev/null || echo unknown)"
echo "rmem=$(sysctl -n net.core.rmem_max 2>/dev/null || echo 0)"
echo "bbr_avail=$bbr_avail"
echo "has_legacy_tuning_dropin=$has_legacy_tuning_dropin"
echo "__MARKER_HOSTS__"
cat /etc/hosts 2>/dev/null || true
echo "__MARKER_DAEMON__"
cat /etc/docker/daemon.json 2>/dev/null || true
echo "__MARKER_PROFILE__"
cat /etc/profile.d/opl-cluster-net.sh 2>/dev/null || true
echo "__MARKER_PIP__"
cat /etc/pip.conf 2>/dev/null || true
echo "__MARKER_CONDARC__"
cat /etc/conda/.condarc 2>/dev/null || true
echo "__MARKER_RPROFILE__"
cat /etc/R/Rprofile.site 2>/dev/null || true
echo "__MARKER_REGISTRIES__"
cat /etc/containers/registries.conf 2>/dev/null || true
echo "__MARKER_UBUNTU_SOURCES__"
cat /etc/apt/sources.list.d/ubuntu.sources 2>/dev/null || true
echo "__MARKER_RESOLV__"
cat /etc/resolv.conf 2>/dev/null || true
echo "__MARKER_RESOLVED_DROPIN__"
cat /etc/systemd/resolved.conf.d/99-opl-dns.conf 2>/dev/null || true
echo "__MARKER_DOCKER_DROPIN__"
cat /etc/systemd/system/docker.service.d/90-opl-proxy.conf 2>/dev/null || true
echo "__MARKER_SYSCTL__"
cat /etc/sysctl.d/99-opl-net-tune.conf 2>/dev/null || true
echo "__MARKER_SYSCTL_CONF__"
cat /etc/sysctl.conf 2>/dev/null || true
echo "__MARKER_BBR_MOD__"
cat /etc/modules-load.d/opl-bbr.conf 2>/dev/null || true
echo "__MARKER_END__"
"""


def inspect_remote_state(node: Dict[str, Any]) -> Dict[str, Any]:
    """只读采集远端节点网络与 Docker 状态。"""
    target = node_ssh_target(node)
    raw = ssh_run(target, build_inspect_probe_sh(), timeout=20)
    sections: Dict[str, str] = {}
    cur_key: Optional[str] = None
    buf: List[str] = []
    for line in raw.splitlines(keepends=True):
        s = line.strip()
        if s.startswith("__MARKER_") and s.endswith("__"):
            if cur_key is not None:
                sections[cur_key] = "".join(buf)
            cur_key = s
            buf = []
        elif cur_key is not None:
            buf.append(line)
    if cur_key is not None:
        sections[cur_key] = "".join(buf)

    meta: Dict[str, str] = {}
    for line in sections.get("__MARKER_META__", "").splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            meta[k.strip()] = v.strip()

    return {
        "meta": meta,
        "hosts": sections.get("__MARKER_HOSTS__", ""),
        "daemon_json": sections.get("__MARKER_DAEMON__", ""),
        "profile": sections.get("__MARKER_PROFILE__", ""),
        "pip_conf": sections.get("__MARKER_PIP__", ""),
        "condarc": sections.get("__MARKER_CONDARC__", ""),
        "rprofile_site": sections.get("__MARKER_RPROFILE__", ""),
        "registries_conf": sections.get("__MARKER_REGISTRIES__", ""),
        "ubuntu_sources": sections.get("__MARKER_UBUNTU_SOURCES__", ""),
        "resolv_conf": sections.get("__MARKER_RESOLV__", ""),
        "resolved_dropin": sections.get("__MARKER_RESOLVED_DROPIN__", ""),
        "docker_dropin": sections.get("__MARKER_DOCKER_DROPIN__", ""),
        "sysctl_bbr": sections.get("__MARKER_SYSCTL__", ""),
        "sysctl_conf": sections.get("__MARKER_SYSCTL_CONF__", ""),
        "bbr_mod": sections.get("__MARKER_BBR_MOD__", ""),
    }


def sync_node(node: Dict[str, Any], apply: bool) -> str:
    """计算并按需下发单节点配置，返回精简状态摘要。"""
    alias = node["alias"]
    target = node_ssh_target(node)
    assert alias not in PROTECTED_EXCLUDED_HOSTS, f"Protected host {alias} cannot be modified"

    state = inspect_remote_state(node)
    meta = state["meta"]
    actions: List[str] = []
    notes: List[str] = []
    cmds: List[str] = [
        "set -e",
        "export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        "backup_once() { [ -f \"$1\" ] && [ ! -f \"${1}" + BACKUP_SUFFIX + "\" ] && cp -p \"$1\" \"${1}" + BACKUP_SUFFIX + "\" || true; }",
    ]

    # 1. DNS（保留既有三 DNS baseline 格式，仅在缺失 223.5.5.5/223.6.6.6/114.114.114.114 或存在坏 DNS 时修复）
    has_resolved = meta.get("has_resolved") == "1"
    if has_resolved:
        resolved_txt = state["resolved_dropin"]
        dns_ok = all(ip in resolved_txt for ip in DNS_SERVERS) and ("119.29.29.29" not in resolved_txt)
        if not dns_ok:
            want_resolved = render_resolved_dropin()
            actions.append("resolved_dns")
            cmds.extend(
                [
                    "mkdir -p /etc/systemd/resolved.conf.d",
                    "backup_once /etc/systemd/resolved.conf.d/99-opl-dns.conf",
                    f"printf '%s' {shlex.quote(b64(want_resolved))} | base64 -d > /etc/systemd/resolved.conf.d/99-opl-dns.conf",
                    "chmod 0644 /etc/systemd/resolved.conf.d/99-opl-dns.conf",
                    "systemctl restart systemd-resolved",
                ]
            )
    else:
        resolv_lines = [l.strip() for l in state["resolv_conf"].splitlines()]
        cur_ns = [l.split()[1] for l in resolv_lines if l.startswith("nameserver ") and len(l.split()) >= 2]
        if set(cur_ns) != set(DNS_SERVERS):
            want_resolv = render_resolv_conf()
            actions.append("resolv_conf")
            cmds.extend(
                [
                    "backup_once /etc/resolv.conf",
                    f"printf '%s' {shlex.quote(b64(want_resolv))} | base64 -d > /etc/resolv.conf",
                    "chmod 0644 /etc/resolv.conf",
                ]
            )

    # 2. /etc/hosts 托管块（保留 OPL-OPL_CLUSTER-CLUSTER-START 主块，仅维护极简 NET-HUB 块并清理旧 BEGIN/END 块）
    want_hosts = update_managed_hosts_text(state["hosts"])
    if state["hosts"] != want_hosts:
        actions.append("hosts_block")
        cmds.extend(
            [
                "backup_once /etc/hosts",
                f"printf '%s' {shlex.quote(b64(want_hosts))} | base64 -d > /etc/hosts",
                "chmod 0644 /etc/hosts",
            ]
        )

    # 3. /etc/profile.d/opl-cluster-net.sh
    want_profile = render_profile_script()
    if state["profile"] != want_profile:
        actions.append("profile_net")
        cmds.extend(
            [
                "mkdir -p /etc/profile.d",
                "backup_once /etc/profile.d/opl-cluster-net.sh",
                f"printf '%s' {shlex.quote(b64(want_profile))} | base64 -d > /etc/profile.d/opl-cluster-net.sh",
                "chmod 0644 /etc/profile.d/opl-cluster-net.sh",
            ]
        )

    # 4. /etc/pip.conf
    want_pip = render_pip_conf()
    if state["pip_conf"] != want_pip:
        actions.append("pip_conf")
        cmds.extend(
            [
                "backup_once /etc/pip.conf",
                f"printf '%s' {shlex.quote(b64(want_pip))} | base64 -d > /etc/pip.conf",
                "chmod 0644 /etc/pip.conf",
            ]
        )

    # 4b. /etc/conda/.condarc
    want_condarc = render_condarc()
    if state["condarc"] != want_condarc:
        actions.append("condarc")
        cmds.extend(
            [
                "mkdir -p /etc/conda",
                "backup_once /etc/conda/.condarc",
                f"printf '%s' {shlex.quote(b64(want_condarc))} | base64 -d > /etc/conda/.condarc",
                "chmod 0644 /etc/conda/.condarc",
            ]
        )

    # 4c. /etc/R/Rprofile.site
    want_rprofile = render_rprofile_site()
    if state["rprofile_site"] != want_rprofile:
        actions.append("rprofile_site")
        cmds.extend(
            [
                "mkdir -p /etc/R",
                "backup_once /etc/R/Rprofile.site",
                f"printf '%s' {shlex.quote(b64(want_rprofile))} | base64 -d > /etc/R/Rprofile.site",
                "chmod 0644 /etc/R/Rprofile.site",
            ]
        )

    # 4d. /etc/containers/registries.conf (Apptainer/Podman OCI mirror)
    want_reg = render_registries_conf()
    if state["registries_conf"] != want_reg:
        actions.append("registries_conf")
        cmds.extend(
            [
                "mkdir -p /etc/containers",
                "backup_once /etc/containers/registries.conf",
                f"printf '%s' {shlex.quote(b64(want_reg))} | base64 -d > /etc/containers/registries.conf",
                "chmod 0644 /etc/containers/registries.conf",
            ]
        )

    # 4e. Ubuntu 24.04 ubuntu.sources security mirror alignment
    cleaned_ubuntu_src = clean_ubuntu_apt_security_sources(state["ubuntu_sources"])
    if cleaned_ubuntu_src is not None:
        actions.append("apt_security_mirror")
        cmds.extend(
            [
                "backup_once /etc/apt/sources.list.d/ubuntu.sources",
                f"printf '%s' {shlex.quote(b64(cleaned_ubuntu_src))} | base64 -d > /etc/apt/sources.list.d/ubuntu.sources",
                "chmod 0644 /etc/apt/sources.list.d/ubuntu.sources",
            ]
        )

    # 5. 网络收发队列与 TCP 缓冲 + 清理 /etc/sysctl.conf 与 99-opl-net-tuning.conf 覆盖隐患
    use_bbr = bool(node.get("bbr") and meta.get("bbr_avail") == "1")
    high_speed = bool(node.get("high_speed"))
    want_buf = 33554432 if high_speed else 16777216
    want_sysctl = render_net_sysctl(use_bbr=use_bbr, high_speed=high_speed)
    cleaned_sysctl_conf, overridden_keys = clean_sysctl_conf_overrides(state["sysctl_conf"])
    has_legacy_dropin = meta.get("has_legacy_tuning_dropin") == "1"
    cur_rmem = int(meta.get("rmem") or "0") if str(meta.get("rmem") or "").isdigit() else 0

    need_sysctl = (
        (state["sysctl_bbr"] != want_sysctl)
        or (cleaned_sysctl_conf is not None)
        or has_legacy_dropin
        or (cur_rmem != want_buf)
        or (use_bbr and (state["bbr_mod"] != "tcp_bbr\n" or meta.get("cc") != "bbr"))
    )
    if need_sysctl:
        actions.append("net_sysctl_bbr" if use_bbr else "net_sysctl_queue")
        cmds.extend(
            [
                "mkdir -p /etc/sysctl.d /etc/modules-load.d",
                "backup_once /etc/sysctl.d/99-opl-net-tune.conf",
                f"printf '%s' {shlex.quote(b64(want_sysctl))} | base64 -d > /etc/sysctl.d/99-opl-net-tune.conf",
                "chmod 0644 /etc/sysctl.d/99-opl-net-tune.conf",
            ]
        )
        if cleaned_sysctl_conf is not None:
            actions.append(f"clean_sysctl_conf({len(overridden_keys)})")
            cmds.extend(
                [
                    "backup_once /etc/sysctl.conf",
                    f"printf '%s' {shlex.quote(b64(cleaned_sysctl_conf))} | base64 -d > /etc/sysctl.conf",
                    "chmod 0644 /etc/sysctl.conf",
                ]
            )
        if has_legacy_dropin:
            actions.append("retire_legacy_net_tuning_dropin")
            cmds.append(f"mv -f /etc/sysctl.d/99-opl-net-tuning.conf /root/99-opl-net-tuning.conf{BACKUP_SUFFIX}")
        if use_bbr:
            cmds.extend(
                [
                    "modprobe tcp_bbr || true",
                    f"printf '%s' {shlex.quote(b64('tcp_bbr\n'))} | base64 -d > /etc/modules-load.d/opl-bbr.conf",
                    "chmod 0644 /etc/modules-load.d/opl-bbr.conf",
                ]
            )
        cmds.extend(
            [
                "sysctl --system >/dev/null 2>&1 || true",
                "sysctl -p /etc/sysctl.d/99-opl-net-tune.conf >/dev/null",
            ]
        )

    # 6. Docker 代理 drop-in 与失效 mirror 清理
    if meta.get("has_docker") == "1":
        want_dropin = render_docker_proxy_dropin()
        need_reload = False
        if state["docker_dropin"] != want_dropin:
            actions.append("docker_proxy_dropin")
            need_reload = True
            cmds.extend(
                [
                    "mkdir -p /etc/systemd/system/docker.service.d",
                    "backup_once /etc/systemd/system/docker.service.d/90-opl-proxy.conf",
                    f"printf '%s' {shlex.quote(b64(want_dropin))} | base64 -d > /etc/systemd/system/docker.service.d/90-opl-proxy.conf",
                    "chmod 0644 /etc/systemd/system/docker.service.d/90-opl-proxy.conf",
                ]
            )

        cleaned_daemon, removed_mirrors = clean_docker_daemon_json(state["daemon_json"])
        if cleaned_daemon is not None:
            actions.append(f"daemon_mirror(rm={len(removed_mirrors)})")
            need_reload = True
            cmds.extend(
                [
                    "mkdir -p /etc/docker",
                    "backup_once /etc/docker/daemon.json",
                    f"printf '%s' {shlex.quote(b64(cleaned_daemon))} | base64 -d > /etc/docker/daemon.json",
                    "chmod 0644 /etc/docker/daemon.json",
                ]
            )

        if need_reload:
            cmds.append("systemctl daemon-reload")

        # 决定是否重启 dockerd
        try:
            running_cnt = int(meta.get("docker_running", "-1"))
        except ValueError:
            running_cnt = -1
        proxy_active = meta.get("docker_proxy_active") == "1"
        policy = node["docker_restart_policy"]
        if (not proxy_active) or need_reload:
            if policy == "authorized" or (policy == "only_if_empty" and running_cnt == 0):
                actions.append("docker_restart")
                cmds.append("systemctl restart docker")
            else:
                notes.append(f"staged_for_next_restart(run={running_cnt})")
        else:
            notes.append(f"docker_proxy_live(run={running_cnt})")

    if apply and actions:
        ssh_run(target, "\n".join(cmds) + "\n", timeout=40)

    act_str = ",".join(actions) if actions else "in_sync"
    note_str = f" | notes={','.join(notes)}" if notes else ""
    mode_tag = "APPLIED" if (apply and actions) else ("DRY-RUN" if actions else "OK")
    return f"{alias:15s} [{mode_tag:7s}] actions={act_str}{note_str}"


def verify_node(node: Dict[str, Any]) -> str:
    """在节点上验证 DNS 解析、代理脚本、pip 源、内核 BBR/RMEM 以及真实经过枢纽的 HTTPS 访问。"""
    alias = node["alias"]
    target = node_ssh_target(node)
    v_sh = rf"""
set +e
dns=$(grep -E '^nameserver ' /etc/resolv.conf 2>/dev/null | awk '{{print $2}}' | tr '\n' ',' | sed 's/,$//')
prof=$([ -f /etc/profile.d/opl-cluster-net.sh ] && echo 1 || echo 0)
pip=$(grep -q 'pypi.tuna.tsinghua.edu.cn' /etc/pip.conf 2>/dev/null && echo 1 || echo 0)
conda=$([ -f /etc/conda/.condarc ] && echo 1 || echo 0)
rprof=$([ -f /etc/R/Rprofile.site ] && echo 1 || echo 0)
reg=$([ -f /etc/containers/registries.conf ] && echo 1 || echo 0)
apt_sec=$(grep -qs 'security.ubuntu.com' /etc/apt/sources.list.d/ubuntu.sources && echo 0 || echo 1)
hosts=$(grep -qE 'OPL-OPL_CLUSTER-(NET-HUB|CLUSTER)-START' /etc/hosts 2>/dev/null && grep -q 'opl-net-hub' /etc/hosts 2>/dev/null && echo 1 || echo 0)
gh=$(curl -sSI -o /dev/null --max-time 12 -x {HUB_PROXY_URL} -w '%{{http_code}}' https://github.com/ 2>/dev/null)
[ -n "$gh" ] && [ "$gh" != "000" ] || gh=$(curl -sS -o /dev/null --max-time 12 -x {HUB_PROXY_URL} -w '%{{http_code}}' https://api.github.com/zen 2>/dev/null || echo 000)
hf=$(curl -sSI -o /dev/null --max-time 12 -x {HUB_PROXY_URL} -w '%{{http_code}}' https://huggingface.co/ 2>/dev/null || true)
[ -n "$hf" ] || hf=000
dk=$(curl -sSI -o /dev/null --max-time 12 -x {HUB_PROXY_URL} -w '%{{http_code}}' https://registry-1.docker.io/v2/ 2>/dev/null || true)
[ -n "$dk" ] || dk=000
ali=$(curl -sSI -o /dev/null --max-time 6 --noproxy '*' -w '%{{http_code}}' https://mirrors.aliyun.com/ 2>/dev/null || true)
[ -n "$ali" ] || ali=000
cc=$(sysctl -n net.ipv4.tcp_congestion_control 2>/dev/null || echo -)
rmem=$(sysctl -n net.core.rmem_max 2>/dev/null || echo -)
dpid=$(systemctl show docker --property=MainPID 2>/dev/null | cut -d= -f2 || true)
if [ -n "$dpid" ] && [ "$dpid" != "0" ] && tr '\0' '\n' < "/proc/$dpid/environ" 2>/dev/null | grep -q '{HUB_IP}:{HUB_PORT}'; then
  dpx=live
elif [ -f /etc/systemd/system/docker.service.d/90-opl-proxy.conf ]; then
  dpx=staged
else
  dpx=-
fi
echo "dns=$dns hosts=$hosts prof=$prof pip=$pip conda=$conda rprof=$rprof reg=$reg apt_sec=$apt_sec cc=$cc rmem=$rmem dpx=$dpx gh=$gh hf=$hf dk=$dk ali=$ali"
"""
    try:
        out = ssh_run(target, v_sh, timeout=25)
        return f"{alias:15s} | {out}"
    except Exception as exc:
        return f"{alias:15s} | ERROR: {exc}"


def self_test() -> None:
    aliases = {n["alias"] for n in MANAGED_NODES}
    assert len(MANAGED_NODES) >= 4, f"Expected >=4 managed nodes, got {len(MANAGED_NODES)}"
    for overlap in aliases & PROTECTED_EXCLUDED_HOSTS:
        raise AssertionError(f"Protected host leaked into MANAGED_NODES: {overlap}")
    assert "edge-01" in aliases and "cpu-node-01" in aliases

    for n in MANAGED_NODES:
        assert n["bbr"] is True and n["legacy_ssh"] is False, f"stale node flags on {n['alias']}"
        if n["alias"] == "edge-01":
            assert n["high_speed"] is False
        else:
            assert n["high_speed"] is True, f"{n['alias']} (>=20G) must have high_speed=True"

    probe_txt = build_inspect_probe_sh()
    assert f"{HUB_IP}:{HUB_PORT}" in probe_txt and "{HUB_IP}" not in probe_txt, "probe_sh f-string interpolation failed!"

    raw_sc = "vm.swappiness = 1\nnet.core.rmem_max = 8388608\nnet.core.wmem_max=8388608\n# net.core.rmem_max = 1\n"
    cleaned_sc, keys_sc = clean_sysctl_conf_overrides(raw_sc)
    assert cleaned_sc is not None and keys_sc == ["net.core.rmem_max", "net.core.wmem_max"]
    assert "vm.swappiness = 1" in cleaned_sc and "\nnet.core.rmem_max" not in cleaned_sc
    assert clean_sysctl_conf_overrides(cleaned_sc) == (None, [])

    orig_hosts = "127.0.0.1 localhost\n203.0.113.1 legacy\n"
    once = update_managed_hosts_text(orig_hosts)
    twice = update_managed_hosts_text(once)
    assert once == twice, "Hosts update must be idempotent!"
    assert "203.0.113.1 legacy" in once
    assert "opl-net-hub" in once
    assert f"llm.{INTERNAL_DNS_DOMAIN}" in once

    with_cluster = (
        "127.0.0.1 localhost\n"
        f"# >>> OPL-{_NET_HUB_TAG}-CLUSTER-START >>>\n{IPA01_IP} ctrl-01\n# <<< OPL-{_NET_HUB_TAG}-CLUSTER-END <<<\n"
        f"# BEGIN OPL-{_NET_HUB_TAG}-MANAGED-HOSTS\n{IPA01_IP} ctrl-01 opl-net-hub\n# END OPL-{_NET_HUB_TAG}-MANAGED-HOSTS\n"
        f"{IPA01_IP}  ctrl-01.{INTERNAL_DNS_DOMAIN} ctrl-01 ipa-01.{INTERNAL_DNS_DOMAIN} ipa-01 ctrl-01-alias\n"
    )
    merged = update_managed_hosts_text(with_cluster)
    merged2 = update_managed_hosts_text(merged)
    assert merged == merged2
    assert f"OPL-{_NET_HUB_TAG}-NET-HUB-START" in merged
    assert f"OPL-{_NET_HUB_TAG}-MANAGED-HOSTS" not in merged
    assert f"ctrl-01.{INTERNAL_DNS_DOMAIN} ctrl-01 ctrl-01-alias" in merged
    assert "ctrl-01 ipa-01" not in merged
    assert merged.count(f"ipa-01.{INTERNAL_DNS_DOMAIN}") == 1

    sample_daemon = json.dumps(
        {
            "data-root": "/data/docker",
            "runtimes": {"nvidia": {"path": "nvidia-container-runtime"}},
            "registry-mirrors": [
                "https://hub.docker.com",
                "https://docker.1ms.run",
                "https://private.internal.mirror",
            ],
        }
    )
    cleaned, removed = clean_docker_daemon_json(sample_daemon)
    assert cleaned is not None and len(removed) == 2
    parsed = json.loads(cleaned)
    assert parsed["data-root"] == "/data/docker"
    assert parsed["runtimes"]["nvidia"]["path"] == "nvidia-container-runtime"
    assert parsed["registry-mirrors"] == [LOCAL_OCI_MIRROR_URL, "https://private.internal.mirror"]
    assert parsed["insecure-registries"] == [LOCAL_OCI_MIRROR_ADDR]
    assert clean_docker_daemon_json(cleaned) == (None, [])

    all_dead = json.dumps({"live-restore": True, "registry-mirrors": ["https://docker.m.daocloud.io"]})
    cleaned2, removed2 = clean_docker_daemon_json(all_dead)
    assert cleaned2 is not None and removed2 == ["https://docker.m.daocloud.io"]
    parsed2 = json.loads(cleaned2)
    assert parsed2["registry-mirrors"] == [LOCAL_OCI_MIRROR_URL] and parsed2["insecure-registries"] == [LOCAL_OCI_MIRROR_ADDR] and parsed2["live-restore"] is True

    empty_daemon, empty_rm = clean_docker_daemon_json("")
    assert empty_daemon is not None and empty_rm == []

    prof = render_profile_script()
    assert HUB_PROXY_URL in prof and "all_proxy" not in prof.lower()
    assert "example.test" in prof and "cpu-node-01" in prof and "edge-01" in prof
    assert "UV_DEFAULT_INDEX" in prof and "PIP_INDEX_URL" in prof
    assert "CONDARC" in prof and "GOPROXY" in prof and "RUSTUP_DIST_SERVER" in prof and "NPM_CONFIG_REGISTRY" in prof
    assert "goproxy.cn" in prof and "rsproxy.cn" in prof and "registry.npmmirror.com" in prof
    crc = render_condarc()
    assert "conda-forge: https://mirrors.tuna.tsinghua.edu.cn/anaconda/cloud" in crc and "bioconda:" in crc
    rpf = render_rprofile_site()
    assert "@CRAN@" in rpf and "BioC_mirror" in rpf and "p3m.dev" not in rpf
    regc = render_registries_conf()
    assert LOCAL_OCI_MIRROR_ADDR in regc and "ghcr.nju.edu.cn" in regc and "nvcr.nju.edu.cn" in regc
    assert "quay.nju.edu.cn" in regc and "gcr.nju.edu.cn" in regc and "insecure = true" in regc
    ub_in = "Types: deb\nURIs: https://mirrors.ustc.edu.cn/ubuntu\n\nTypes: deb\nURIs: http://security.ubuntu.com/ubuntu/\n"
    ub_out = clean_ubuntu_apt_security_sources(ub_in)
    assert ub_out is not None and "security.ubuntu.com" not in ub_out and ub_out.count("https://mirrors.ustc.edu.cn/ubuntu") == 2
    assert clean_ubuntu_apt_security_sources(ub_out) is None
    assert clean_ubuntu_apt_security_sources("") is None
    dropin = render_docker_proxy_dropin()
    assert "example.test" in dropin
    sys_32m = render_net_sysctl(use_bbr=True, high_speed=True)
    assert "tcp_congestion_control = bbr" in sys_32m and "33554432" in sys_32m and "netdev_max_backlog = 32768" in sys_32m
    sys_no_bbr = render_net_sysctl(use_bbr=False, high_speed=True)
    assert "tcp_congestion_control" not in sys_no_bbr and "33554432" in sys_no_bbr and "netdev_budget = 600" in sys_no_bbr
    print(f"PASS sync-cluster-network self-test: protected exclusions, probe interpolation, sysctl.conf override cleanup & {len(MANAGED_NODES)}-node BBR/32MiB verified.")


def main() -> int:
    parser = argparse.ArgumentParser(description="同步集群统一网络、DNS 与 Docker 代理基线")
    parser.add_argument("--apply", action="store_true", help="真正下发配置")
    parser.add_argument("--dry-run", action="store_true", help="只读检查差异（默认）")
    parser.add_argument("--verify", action="store_true", help="全网实测端到端连通与配置状态")
    parser.add_argument("--hosts", default="", help="逗号分隔的目标主机别名子集")
    parser.add_argument("--workers", type=int, default=8, help="并发 SSH 工作线程数")
    parser.add_argument("--self-test", action="store_true", help="离线单元测试")
    args = parser.parse_args()

    if args.self_test:
        self_test()
        return 0

    targets = list(MANAGED_NODES)
    if args.hosts.strip():
        wanted = {h.strip() for h in args.hosts.split(",") if h.strip()}
        unknown = wanted - {n["alias"] for n in MANAGED_NODES}
        if unknown:
            print(f"[ERROR] Unknown or excluded host(s): {sorted(unknown)}", file=sys.stderr)
            return 2
        targets = [n for n in MANAGED_NODES if n["alias"] in wanted]
    else:
        skipped = [n["alias"] for n in targets if n.get("installing_skip")]
        if skipped:
            for s in skipped:
                print(f"{s:15s} [SKIPPED] OS reinstall in progress (subiquity); excluded from default batch")
            targets = [n for n in targets if not n.get("installing_skip")]

    if args.verify:
        with concurrent.futures.ThreadPoolExecutor(max_workers=args.workers) as ex:
            for line in ex.map(verify_node, targets):
                print(line)
        return 0

    with concurrent.futures.ThreadPoolExecutor(max_workers=args.workers) as ex:
        futs = {ex.submit(sync_node, n, args.apply): n["alias"] for n in targets}
        results: Dict[str, str] = {}
        rc = 0
        for fut in concurrent.futures.as_completed(futs):
            alias = futs[fut]
            try:
                results[alias] = fut.result()
            except Exception as exc:
                rc = 1
                results[alias] = f"{alias:15s} [ERROR  ] {exc}"
        for n in targets:
            print(results[n["alias"]])
        return rc


if __name__ == "__main__":
    sys.exit(main())
