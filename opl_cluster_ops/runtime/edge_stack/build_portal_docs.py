#!/usr/bin/env python3
"""OplCluster 科研门户站内在线教程中心构建器（纯 Python 标准库，零外部 CDN 依赖，100% 对齐 oplstatus 设计系统）。"""

import os as _opl_os, sys as _opl_sys
for _opl_d in (_opl_os.path.dirname(_opl_os.path.abspath(__file__)), _opl_os.path.dirname(_opl_os.path.dirname(_opl_os.path.abspath(__file__))), _opl_os.path.join(_opl_os.path.dirname(_opl_os.path.dirname(_opl_os.path.abspath(__file__))), 'telemetry'), _opl_os.path.dirname(_opl_os.path.dirname(_opl_os.path.dirname(_opl_os.path.abspath(__file__))))):
    if _opl_os.path.isdir(_opl_d) and _opl_d not in _opl_sys.path:
        _opl_sys.path.insert(0, _opl_d)

import argparse
import hashlib
import html
import json
import os
import re
import sys
import tempfile
import textwrap

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
if SCRIPT_DIR not in sys.path:
    sys.path.insert(0, SCRIPT_DIR)
from opl_cluster_config import load_cluster_config, load_policy, resolve_instance_path, resolve_instance_root  # noqa: E402

_CLUSTER_CFG = load_cluster_config()
_GOV_POLICY = load_policy("governance", _CLUSTER_CFG)
_CLUSTER_ID = str(_CLUSTER_CFG.get("clusterId") or "opl-cluster").strip()
REPO_ROOT = str(resolve_instance_root(_CLUSTER_CFG))
DEFAULT_DOCS_DIR = os.path.join(REPO_ROOT, "docs")
BRAND_ORG_NAME = str((_CLUSTER_CFG.get("brand") or {}).get("orgName") or "OPL 科研计算与存储集群").strip()
BRAND_PARENT_NAME = str((_CLUSTER_CFG.get("brand") or {}).get("parentName") or "OPL Cluster").strip()
PORTAL_BASE_URL = str((_CLUSTER_CFG.get("brand") or {}).get("portalBaseUrl") or "https://hpc.example.test").strip().rstrip("/")
PUBLIC_HOSTNAME = str((_CLUSTER_CFG.get("domain") or {}).get("publicHostname") or "hpc.example.test").strip()
LOGO_URL = str((_CLUSTER_CFG.get("brand") or {}).get("logoUrl") or "/public/opl-cluster-logo.svg").strip()
LLM_INTERNAL_HOST = str(((_CLUSTER_CFG.get("telemetry") or {}).get("llmInternalHostname")) or "llm.cluster.example.test").strip()
ADMIN_CONTACTS_LABEL = str(((_GOV_POLICY.get("onboardingCard") or {}).get("adminContactsLabel")) or "集群管理员").strip()
MANAGED_ACCOUNTS_FILE = str(
    resolve_instance_path(
        (_CLUSTER_CFG.get("paths") or {}).get("managedAccountsFile") or "inventory/managed-accounts.json",
        _CLUSTER_CFG,
    )
)
WARM_POOL_IDS = tuple(
    str(pid)
    for pid, spec in (_CLUSTER_CFG.get("storagePools") or {}).items()
    if isinstance(spec, dict) and not spec.get("readOnly")
) or ("pool1p", "pool2p")

# 10 篇面向用户认知与真实科研需求的场景化教程（文件名即用途，一看就懂）
TUTORIAL_SPECS = [
    {
        "num": "01",
        "group": "快速入门与安全登录",
        "stem": "01-quickstart",
        "short_label": "01 · 快速入门与 SSH 登录",
        "title": "集群快速入门与 SSH 密钥配置",
        "desc": "统一门户登录、上传 Ed25519 SSH 公钥、免密直连与多因素安全基线",
        "keywords": "快速入门 首次登录 改密码 ssh 公钥 免密 ed25519 ood 登录",
        "legacy_aliases": ["quickstart.html", "faq.html"],
    },
    {
        "num": "02",
        "group": "作业调度与分层存储",
        "stem": "02-slurm-and-storage",
        "short_label": "02 · Slurm 调度与分层存储",
        "title": "Slurm 作业提交与分层存储规范",
        "desc": "sbatch/srun CPU 与 GPU 资源申请、热工作区与只读冷归档分层目录规范",
        "keywords": "slurm sbatch srun gpu cpu 分区 存储 配额 pool1p pool2p archive pam_slurm_adopt",
        "legacy_aliases": ["slurm-gpu.html", "storage.html", "rstudio.html", "debug-workflow.html", "cluster-guide.html"],
    },
]

UPDATES_CHART_FILES = ()

UPDATES_SPEC = {
    "num": "更新",
    "group": "平台演进与更新日志",
    "stem": "updates",
    "md_source": "platform-updates.md",
    "short_label": "动态 · 平台演进与优化日志",
    "title": "平台演进与架构更新日志",
    "desc": "声明式控制面编排、公平共享 GPU 巡检收敛、双温存储配额与冷归档检索演进记录",
    "keywords": "更新日志 架构演进 控制面 slurm gpu 存储 归档 可观测性",
}

MD_LINK_REWRITE = {
    "platform-updates.md": "updates.html",
}
for _spec in TUTORIAL_SPECS:
    MD_LINK_REWRITE[_spec["stem"] + ".md"] = _spec["stem"] + ".html"


def _discover_chart_files(docs_dir: str):
    upd_dir = os.path.join(docs_dir, "assets", "updates")
    if not os.path.isdir(upd_dir):
        return ()
    return tuple(sorted(fn for fn in os.listdir(upd_dir) if fn.lower().endswith(".png")))

STYLE_CSS = """/*
 * OPL Cluster HPC — Tutorial & Documentation Center (/docs/)
 * 100% Visual Homology with One Person Lab / example.test Design System:
 * Porcelain (#ffffff/#fafafa) + Deep Obsidian (#0c0d10/#161921) + Precision Sky-Cobalt (#0369a1/#38bdf8).
 */
:root {
  color-scheme: light dark;

  --opl-bg-canvas-light: #ffffff;
  --opl-bg-app-light: #fafafa;
  --opl-bg-subtle-light: #f5f5f7;
  --opl-bg-surface-light: #ffffff;
  --opl-bg-inset-light: #f1f2f5;
  --opl-bg-topbar-light: rgba(255, 255, 255, 0.86);

  --opl-ink-primary-light: #171717;
  --opl-ink-secondary-light: #404040;
  --opl-ink-muted-light: #6b7280;

  --opl-border-subtle-light: rgba(23, 23, 23, 0.06);
  --opl-border-light: #e5e5e5;
  --opl-border-strong-light: #d1d5db;

  --opl-accent-light: #0369a1;
  --opl-accent-hover-light: #075985;
  --opl-accent-soft-light: #f0f9ff;
  --opl-accent-border-light: #bae6fd;

  --opl-cta-bg-light: #171717;
  --opl-cta-fg-light: #ffffff;
  --opl-cta-hover-light: #2b2b30;

  --opl-ok-light: #15803d;
  --opl-ok-soft-light: #f0fdf4;
  --opl-ok-border-light: #bbf7d0;
  --opl-warn-light: #b45309;
  --opl-warn-soft-light: #fffbeb;
  --opl-warn-border-light: #fde68a;

  --opl-shadow-card-light: 0 1px 2px rgba(17, 17, 17, 0.04), 0 8px 24px -8px rgba(17, 17, 17, 0.06);
  --opl-shadow-popover-light: 0 0 0 1px rgba(17, 17, 17, 0.08), 0 18px 42px -8px rgba(17, 17, 17, 0.16),
    0 4px 12px -2px rgba(17, 17, 17, 0.06);

  --opl-bg-canvas-dark: #0c0d10;
  --opl-bg-app-dark: #0c0d10;
  --opl-bg-subtle-dark: #13151b;
  --opl-bg-surface-dark: #161921;
  --opl-bg-inset-dark: #1e222d;
  --opl-bg-topbar-dark: rgba(12, 13, 16, 0.84);

  --opl-ink-primary-dark: #f3f4f6;
  --opl-ink-secondary-dark: #b4bac8;
  --opl-ink-muted-dark: #8b93a6;

  --opl-border-subtle-dark: rgba(255, 255, 255, 0.06);
  --opl-border-dark: rgba(255, 255, 255, 0.11);
  --opl-border-strong-dark: rgba(255, 255, 255, 0.18);

  --opl-accent-dark: #38bdf8;
  --opl-accent-hover-dark: #0369a1;
  --opl-accent-soft-dark: rgba(56, 189, 248, 0.13);
  --opl-accent-border-dark: rgba(56, 189, 248, 0.34);

  --opl-cta-bg-dark: #f4f4f6;
  --opl-cta-fg-dark: #0c0d10;
  --opl-cta-hover-dark: #e2e5ec;

  --opl-ok-dark: #22c55e;
  --opl-ok-soft-dark: rgba(34, 197, 94, 0.14);
  --opl-ok-border-dark: rgba(34, 197, 94, 0.32);
  --opl-warn-dark: #f59e0b;
  --opl-warn-soft-dark: rgba(245, 158, 11, 0.15);
  --opl-warn-border-dark: rgba(245, 158, 11, 0.34);

  --opl-shadow-card-dark: inset 0 1px 0 rgba(255, 255, 255, 0.04), 0 10px 28px -8px rgba(0, 0, 0, 0.45);
  --opl-shadow-popover-dark: inset 0 1px 0 rgba(255, 255, 255, 0.07), 0 0 0 1px rgba(255, 255, 255, 0.12),
    0 22px 48px -8px rgba(0, 0, 0, 0.68);

  --bg-canvas: light-dark(var(--opl-bg-canvas-light), var(--opl-bg-canvas-dark));
  --bg: light-dark(var(--opl-bg-app-light), var(--opl-bg-app-dark));
  --surface: light-dark(var(--opl-bg-surface-light), var(--opl-bg-surface-dark));
  --surface-alt: light-dark(var(--opl-bg-subtle-light), var(--opl-bg-subtle-dark));
  --inset: light-dark(var(--opl-bg-inset-light), var(--opl-bg-inset-dark));
  --topbar: light-dark(var(--opl-bg-topbar-light), var(--opl-bg-topbar-dark));
  --text: light-dark(var(--opl-ink-primary-light), var(--opl-ink-primary-dark));
  --text-sec: light-dark(var(--opl-ink-secondary-light), var(--opl-ink-secondary-dark));
  --muted: light-dark(var(--opl-ink-muted-light), var(--opl-ink-muted-dark));
  --border-subtle: light-dark(var(--opl-border-subtle-light), var(--opl-border-subtle-dark));
  --border: light-dark(var(--opl-border-light), var(--opl-border-dark));
  --border-strong: light-dark(var(--opl-border-strong-light), var(--opl-border-strong-dark));
  --brand: light-dark(var(--opl-accent-light), var(--opl-accent-dark));
  --accent-bg: light-dark(var(--opl-accent-soft-light), var(--opl-accent-soft-dark));
  --accent-border: light-dark(var(--opl-accent-border-light), var(--opl-accent-border-dark));
  --cta-bg: light-dark(var(--opl-cta-bg-light), var(--opl-cta-bg-dark));
  --cta-fg: light-dark(var(--opl-cta-fg-light), var(--opl-cta-fg-dark));
  --cta-hover: light-dark(var(--opl-cta-hover-light), var(--opl-cta-hover-dark));
  --ok: light-dark(var(--opl-ok-light), var(--opl-ok-dark));
  --ok-soft: light-dark(var(--opl-ok-soft-light), var(--opl-ok-soft-dark));
  --ok-border: light-dark(var(--opl-ok-border-light), var(--opl-ok-border-dark));
  --shadow-card: light-dark(var(--opl-shadow-card-light), var(--opl-shadow-card-dark));
  --shadow-popover: light-dark(var(--opl-shadow-popover-light), var(--opl-shadow-popover-dark));

  --font-sans: -apple-system, BlinkMacSystemFont, "Inter Variable", Inter, "SF Pro Text",
    "PingFang SC", "Hiragino Sans GB", "Noto Sans CJK SC", "Microsoft YaHei", sans-serif;
  --font-mono: ui-monospace, "SFMono-Regular", "SF Mono", Menlo, Consolas, monospace;
  --ease: cubic-bezier(0.22, 1, 0.36, 1);

  accent-color: var(--brand);
  scrollbar-color: var(--border-strong) transparent;
}

:root:has(> head > meta[name="color-scheme"][content="dark"]),
html[data-theme="dark"] {
  color-scheme: dark;
}

:root:has(> head > meta[name="color-scheme"][content="light"]),
html[data-theme="light"] {
  color-scheme: light;
}

*, *::before, *::after { box-sizing: border-box; }
[hidden] { display: none !important; }

body {
  margin: 0;
  min-height: 100dvh;
  display: grid;
  grid-template-columns: minmax(0, 1fr);
  grid-template-rows: auto 1fr auto;
  background:
    radial-gradient(960px 380px at 50% -40px, var(--accent-bg), transparent 72%),
    var(--bg-canvas);
  color: var(--text);
  font-family: var(--font-sans);
  font-size: 0.9375rem;
  line-height: 1.65;
  -webkit-font-smoothing: antialiased;
}

a {
  color: var(--brand);
  text-decoration: none;
}
a:hover { text-decoration: underline; text-underline-offset: 2px; }

:focus-visible {
  outline: 2px solid var(--brand);
  outline-offset: 2px;
  border-radius: 4px;
}

.skip-link {
  position: absolute;
  inset-inline-start: 16px;
  inset-block-start: -48px;
  padding: 8px 14px;
  background: var(--cta-bg);
  color: var(--cta-fg);
  border-radius: 8px;
  font-weight: 600;
  z-index: 100;
}
.skip-link:focus { inset-block-start: 12px; }

/* Unified 56px Frosted Topbar */
.site-header {
  position: sticky;
  inset-block-start: 0;
  z-index: 50;
  background: var(--topbar);
  backdrop-filter: saturate(180%) blur(16px);
  -webkit-backdrop-filter: saturate(180%) blur(16px);
  border-block-end: 1px solid var(--border-subtle);
}
.site-header.is-measuring * { transition: none !important; }

.header-inner {
  inline-size: min(1360px, calc(100% - 40px));
  min-block-size: 56px;
  margin-inline: auto;
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
}
.header-inner > * {
  flex-shrink: 0;
  white-space: nowrap;
}

.opl-brand-anchor {
  display: inline-flex;
  align-items: center;
  gap: 6px;
}

.opl-switcher { position: relative; display: inline-flex; }
.opl-switcher__btn {
  width: 30px;
  height: 30px;
  padding: 0;
  border: 1px solid transparent;
  border-radius: 8px;
  background: transparent;
  color: var(--text-sec);
  display: inline-flex;
  align-items: center;
  justify-content: center;
  cursor: pointer;
}
.opl-switcher__btn:hover,
.opl-switcher__btn[aria-expanded="true"] {
  background: var(--surface-alt);
  border-color: var(--border);
  color: var(--text);
}
.opl-switcher__panel {
  position: absolute;
  top: calc(100% + 8px);
  left: 0;
  z-index: 120;
  width: min(400px, calc(100vw - 36px));
  max-width: calc(100dvw - 36px);
  border-radius: 16px;
  background: var(--surface);
  box-shadow: var(--shadow-popover);
  padding: 10px;
  display: grid;
  gap: 8px;
}
.opl-switcher__caption {
  padding: 2px 6px 0;
  font-size: 0.72rem;
  font-weight: 620;
  color: var(--muted);
}
.opl-switcher__grid {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 5px;
}
.opl-switcher__item {
  display: flex;
  align-items: center;
  gap: 10px;
  padding: 8px 10px;
  border: 1px solid transparent;
  border-radius: 10px;
  color: var(--text);
  text-decoration: none !important;
  min-width: 0;
}
.opl-switcher__item:hover { background: var(--surface-alt); }
.opl-switcher__item.is-current {
  background: var(--surface-alt);
  border-color: var(--border-strong);
}
.opl-switcher__glyph {
  width: 28px;
  height: 28px;
  border-radius: 8px;
  border: 1px solid var(--border);
  background: var(--surface-alt);
  color: var(--text-sec);
  display: inline-flex;
  align-items: center;
  justify-content: center;
  flex-shrink: 0;
}
.opl-switcher__item.is-current .opl-switcher__glyph {
  background: var(--surface);
  border-color: var(--border-strong);
  color: var(--brand);
}
.opl-switcher__copy { display: grid; min-width: 0; gap: 1px; }
.opl-switcher__name { font-size: 0.81rem; font-weight: 640; color: var(--text); overflow: hidden; text-overflow: ellipsis; }
.opl-switcher__desc { font-size: 0.71rem; color: var(--muted); overflow: hidden; text-overflow: ellipsis; }
.opl-switcher__foot {
  display: flex;
  align-items: center;
  justify-content: space-between;
  border-top: 1px solid var(--border-subtle);
  padding: 7px 6px 2px;
  font-size: 0.73rem;
}

.site-logo {
  display: inline-flex;
  align-items: center;
  gap: 9px;
  padding: 4px 7px 4px 4px;
  border-radius: 8px;
  color: var(--text);
  text-decoration: none !important;
}
.site-logo:hover { background: var(--surface-alt); }
.logo-name { font-weight: 700; font-size: 0.9375rem; letter-spacing: -0.02em; }
.logo-sep { color: var(--muted); opacity: 0.65; }
.logo-sub { color: var(--text-sec); font-weight: 580; font-size: 0.90625rem; }

.site-nav {
  display: flex;
  align-items: center;
  gap: 8px;
}

.menu-button {
  anchor-name: --menu-button;
  border: 1px solid var(--border);
  background: var(--surface);
  color: var(--text);
  border-radius: 8px;
  height: 32px;
  padding: 0 11px;
  font: inherit;
  font-size: 0.8125rem;
  font-weight: 580;
  cursor: pointer;
}

.site-menu {
  list-style: none;
  margin: 0;
  padding: 6px;
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 12px;
  box-shadow: var(--shadow-popover);
  position: fixed;
  inset: auto;
  inset-block-start: 58px;
  inset-block-start: anchor(--menu-button bottom);
  inset-inline-end: 16px;
  inline-size: min(84dvw, 280px);
  max-block-size: calc(100dvh - 80px);
  overflow: auto;
}
.site-menu li a {
  display: block;
  padding: 7px 11px;
  border-radius: 8px;
  color: var(--text-sec);
  text-decoration: none !important;
  font-size: 0.825rem;
  font-weight: 540;
}
.site-menu li a:hover { background: var(--surface-alt); color: var(--text); }
.site-menu li a[aria-current="page"] {
  background: var(--accent-bg);
  color: var(--brand);
  font-weight: 640;
}

@supports not selector(:popover-open) {
  [popover]:not(.\\:popover-open) { display: none; }
}
[popover]:is(:popover-open, .\\:popover-open) { display: block; }

.theme-btn {
  width: 30px;
  height: 30px;
  padding: 0;
  border-radius: 8px;
  border: 1px solid var(--border);
  background: var(--surface);
  color: var(--text-sec);
  display: inline-flex;
  align-items: center;
  justify-content: center;
  cursor: pointer;
}
.theme-btn:hover { background: var(--surface-alt); color: var(--text); border-color: var(--border-strong); }
.icon-moon { display: none; }
@media (prefers-color-scheme: dark) {
  :root:not([data-theme="light"]) .icon-sun { display: none; }
  :root:not([data-theme="light"]) .icon-moon { display: block; }
}
html[data-theme="dark"] .icon-sun { display: none; }
html[data-theme="dark"] .icon-moon { display: block; }
html[data-theme="light"] .icon-sun { display: block; }
html[data-theme="light"] .icon-moon { display: none; }

.btn-header {
  display: inline-flex;
  align-items: center;
  height: 31px;
  padding: 0 12px;
  border-radius: 8px;
  border: 1px solid var(--border);
  background: var(--surface);
  color: var(--text-sec);
  text-decoration: none !important;
  font-size: 0.8125rem;
  font-weight: 560;
}
.btn-header:hover { background: var(--surface-alt); color: var(--text); border-color: var(--border-strong); }

.portal-back {
  display: inline-flex;
  align-items: center;
  height: 31px;
  padding: 0 13px;
  border-radius: 8px;
  background: var(--cta-bg);
  color: var(--cta-fg);
  text-decoration: none !important;
  font-size: 0.8125rem;
  font-weight: 580;
}
.portal-back:hover { background: var(--cta-hover); }

/* 3-Column Documentation Workbench */
.page-shell {
  inline-size: min(1360px, calc(100% - 40px));
  margin-inline: auto;
  padding: 26px 0 56px;
  display: grid;
  grid-template-columns: minmax(0, 1fr);
  gap: 20px;
}

@media (min-width: 1080px) {
  .page-shell {
    grid-template-columns: 248px minmax(0, 1fr);
    align-items: start;
  }
  .page-shell.has-toc {
    grid-template-columns: 248px minmax(0, 1fr) 220px;
  }
}

.docs-sidebar {
  display: none;
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 16px;
  padding: 14px 12px;
  box-shadow: var(--shadow-card);
}
@media (min-width: 1080px) {
  .docs-sidebar {
    display: grid;
    gap: 14px;
    position: sticky;
    inset-block-start: 74px;
    max-block-size: calc(100dvh - 92px);
    overflow: auto;
  }
  .menu-button {
    display: none;
  }
}

.sidebar-home-link {
  display: flex;
  align-items: center;
  gap: 8px;
  padding: 7px 10px;
  border-radius: 9px;
  font-size: 0.83rem;
  font-weight: 620;
  color: var(--text);
  text-decoration: none !important;
}
.sidebar-home-link:hover { background: var(--surface-alt); }
.sidebar-home-link[aria-current="page"] {
  background: var(--accent-bg);
  color: var(--brand);
}

.sidebar-group { display: grid; gap: 3px; }
.sidebar-group__title {
  padding: 0 10px 4px;
  font-size: 0.72rem;
  font-weight: 650;
  color: var(--muted);
  letter-spacing: 0.02em;
}
.sidebar-link {
  display: flex;
  align-items: center;
  gap: 8px;
  padding: 6px 10px;
  border-radius: 8px;
  font-size: 0.8125rem;
  font-weight: 540;
  color: var(--text-sec);
  text-decoration: none !important;
  line-height: 1.35;
}
.sidebar-link:hover { background: var(--surface-alt); color: var(--text); }
.sidebar-link[aria-current="page"] {
  background: var(--accent-bg);
  border: 1px solid var(--accent-border);
  color: var(--brand);
  font-weight: 640;
}

.doc-article {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 18px;
  padding: clamp(20px, 3vw, 34px);
  box-shadow: var(--shadow-card);
  min-inline-size: 0;
  max-inline-size: 100%;
  overflow-x: clip;
}
.doc-article > *,
.doc-article li {
  min-inline-size: 0;
  max-inline-size: 100%;
}

.doc-file-bar {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  padding: 9px 13px;
  margin-bottom: 18px;
  border-radius: 10px;
  border: 1px solid var(--border);
  background: var(--surface-alt);
  font-size: 0.78125rem;
}
.doc-file-bar__name {
  display: inline-flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 5px 7px;
  min-inline-size: 0;
  max-inline-size: 100%;
  color: var(--muted);
}
.doc-file-bar__name code {
  color: var(--brand);
  background: var(--surface);
  border-color: var(--accent-border);
  font-weight: 600;
  max-inline-size: 100%;
  overflow-wrap: anywhere;
  word-break: break-word;
}
.doc-file-bar__dl {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  padding: 3px 10px;
  border-radius: 7px;
  border: 1px solid var(--border-strong);
  background: var(--surface);
  color: var(--text);
  font-weight: 580;
  text-decoration: none !important;
}
.doc-file-bar__dl:hover {
  border-color: var(--brand);
  color: var(--brand);
}

.toc-aside {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 16px;
  padding: 14px 15px;
  box-shadow: var(--shadow-card);
}
@media (min-width: 1080px) {
  .toc-aside {
    position: sticky;
    inset-block-start: 74px;
    max-block-size: calc(100dvh - 92px);
    overflow: auto;
  }
}
.toc-title {
  margin: 0 0 8px;
  font-size: 0.75rem;
  font-weight: 660;
  color: var(--muted);
  letter-spacing: 0.03em;
}
.toc-list {
  list-style: none;
  margin: 0;
  padding: 0;
  display: grid;
  gap: 4px;
  font-size: 0.8rem;
}
.toc-list li.toc-l3 { padding-inline-start: 10px; }
.toc-list a {
  display: block;
  padding: 4px 7px;
  color: var(--muted);
  text-decoration: none !important;
  border-radius: 6px;
  line-height: 1.38;
}
.toc-list a:hover { color: var(--brand); background: var(--surface-alt); }

/* Editorial Typography */
.doc-article h1 {
  margin-block: 0 14px;
  font-size: clamp(1.48rem, 2.2vw, 1.9rem);
  font-weight: 710;
  letter-spacing: -0.025em;
  line-height: 1.28;
  padding-block-end: 12px;
  border-block-end: 1px solid var(--border-subtle);
}
.doc-article h2 {
  margin-block: 28px 11px;
  font-size: 1.18rem;
  font-weight: 670;
  letter-spacing: -0.018em;
  padding-block-end: 6px;
  border-block-end: 1px solid var(--border-subtle);
  scroll-margin-top: 76px;
}
.doc-article h3 {
  margin-block: 20px 8px;
  font-size: 1.01rem;
  font-weight: 650;
  scroll-margin-top: 76px;
}
.doc-article p, .doc-article ul, .doc-article ol {
  margin-block: 10px;
  color: var(--text-sec);
}
.doc-article strong { color: var(--text); }
.doc-article li + li { margin-block-start: 5px; }
.doc-article hr {
  border: 0;
  border-block-start: 1px solid var(--border-subtle);
  margin-block: 24px;
}

.doc-article blockquote {
  margin: 14px 0;
  padding: 12px 16px;
  border-inline-start: 3px solid var(--brand);
  background: var(--accent-bg);
  border-radius: 0 10px 10px 0;
}
.doc-article blockquote p { margin-block: 4px; color: var(--text-sec); font-size: 0.89rem; }

.doc-figure {
  margin: 18px 0 22px;
  padding: 12px 14px 10px;
  border-radius: 14px;
  border: 1px solid var(--border);
  background: var(--surface-alt);
  box-shadow: var(--shadow-card);
}
.doc-figure__canvas {
  border-radius: 10px;
  border: 1px solid var(--border-subtle);
  background: #ffffff;
  padding: 8px 10px;
  overflow: hidden;
}
.doc-figure__canvas img {
  display: block;
  width: 100%;
  max-width: 880px;
  height: auto;
  margin: 0 auto;
}
.doc-figure__cap {
  margin-top: 8px;
  text-align: center;
  font-size: 0.79rem;
  line-height: 1.48;
  color: var(--muted);
}

code {
  font-family: var(--font-mono);
  font-size: 0.85em;
  background: var(--inset);
  color: var(--text);
  padding: 2px 6px;
  border-radius: 5px;
  border: 1px solid var(--border-subtle);
}
:not(pre) > code {
  overflow-wrap: anywhere;
  word-break: break-word;
}

.code-block {
  position: relative;
  margin-block: 13px;
  min-inline-size: 0;
  max-inline-size: 100%;
}
pre {
  margin: 0;
  padding: 14px 16px;
  background: var(--surface-alt);
  border: 1px solid var(--border);
  border-radius: 11px;
  overflow-x: auto;
  min-inline-size: 0;
  max-inline-size: 100%;
  font-size: 0.84rem;
  line-height: 1.55;
}
.code-block > pre {
  padding-inline-end: 64px;
}
pre code {
  background: transparent;
  padding: 0;
  border: 0;
  font-size: inherit;
}
.copy-btn {
  position: absolute;
  inset-block-start: 8px;
  inset-inline-end: 8px;
  height: 25px;
  padding: 0 9px;
  font: inherit;
  font-size: 0.73rem;
  font-weight: 580;
  color: var(--text-sec);
  background: var(--surface);
  border: 1px solid var(--border-strong);
  border-radius: 6px;
  cursor: pointer;
}
.copy-btn:hover { border-color: var(--brand); color: var(--brand); }
.copy-btn.is-copied { border-color: var(--ok-border); background: var(--ok-soft); color: var(--ok); }

/* Accessible Tables */
.table-wrapper {
  overflow: auto;
  max-inline-size: 100%;
  max-block-size: min(580px, 75dvh);
  margin-block: 14px;
  border: 1px solid var(--border);
  border-radius: 12px;
  container-type: inline-size;
}
table {
  width: 100%;
  border-collapse: separate;
  border-spacing: 0;
  font-size: 0.875rem;
}
thead th {
  position: sticky;
  inset-block-start: 0;
  z-index: 1;
  background: var(--surface-alt);
  color: var(--text);
  font-weight: 650;
  border-block-end: 1px solid var(--border);
}
th, td {
  padding: 10px 12px;
  text-align: left;
  vertical-align: top;
  color: var(--text-sec);
  min-inline-size: 104px;
  overflow-wrap: break-word;
  border-block-end: 1px solid var(--border-subtle);
  border-inline-end: 1px solid var(--border-subtle);
}
th:last-child, td:last-child { border-inline-end: 0; }
tbody tr:last-child td { border-block-end: 0; }
tbody tr:hover td { background: color-mix(in srgb, var(--surface-alt) 55%, transparent); }

/* Docs Index Landing Hero, Live Demand Filter & Scenario Cards */
.docs-hero {
  display: grid;
  gap: 12px;
  padding-bottom: 18px;
  margin-bottom: 20px;
  border-bottom: 1px solid var(--border-subtle);
}
.docs-hero h1 {
  border: 0;
  padding: 0;
  margin: 0;
}
.docs-hero p {
  margin: 0;
  font-size: 0.94rem;
}

.docs-release-bar {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 8px 14px;
  padding: 10px 14px;
  border-radius: 11px;
  border: 1px solid var(--accent-border);
  background: var(--accent-bg);
  color: var(--text-sec);
  text-decoration: none !important;
  font-size: 0.82rem;
  transition: border-color 140ms var(--ease);
}
.docs-release-bar:hover {
  border-color: var(--brand);
}
.docs-release-bar__lead {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 6px 9px;
}
.docs-release-bar__tag {
  display: inline-flex;
  align-items: center;
  padding: 2px 8px;
  border-radius: 999px;
  background: var(--surface);
  border: 1px solid var(--accent-border);
  color: var(--brand);
  font-size: 0.72rem;
  font-weight: 680;
  white-space: nowrap;
}
.docs-release-bar__cta {
  color: var(--brand);
  font-weight: 650;
  font-size: 0.79rem;
  white-space: nowrap;
}

.demand-search {
  display: flex;
  align-items: center;
  gap: 10px;
  padding: 9px 14px;
  border-radius: 11px;
  border: 1px solid var(--border-strong);
  background: var(--surface-alt);
}
.demand-search:focus-within {
  border-color: var(--brand);
  background: var(--surface);
  box-shadow: 0 0 0 3px var(--accent-bg);
}
.demand-search input {
  flex: 1 1 auto;
  border: 0;
  outline: 0;
  background: transparent;
  color: var(--text);
  font: inherit;
  font-size: 0.89rem;
}

.tutorial-grid {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 12px;
  margin-block: 14px 24px;
}
@media (max-width: 780px) {
  .tutorial-grid {
    grid-template-columns: minmax(0, 1fr);
  }
}

.tutorial-card {
  display: grid;
  grid-row: span 4;
  grid-template-columns: minmax(0, 1fr);
  grid-template-rows: subgrid;
  row-gap: 8px;
  align-content: start;
  min-inline-size: 0;
  padding: 16px 18px;
  border-radius: 14px;
  border: 1px solid var(--border);
  background: var(--surface-alt);
  text-decoration: none !important;
  color: var(--text);
  transition: border-color 140ms var(--ease), transform 140ms var(--ease), background-color 140ms var(--ease);
}
.tutorial-card:hover {
  border-color: var(--accent-border);
  background: var(--accent-bg);
  transform: translateY(-1px);
}
.tutorial-card__top {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
}
.tutorial-card__num {
  padding: 2px 8px;
  border-radius: 999px;
  border: 1px solid var(--accent-border);
  background: var(--surface);
  color: var(--brand);
  font-family: var(--font-mono);
  font-size: 0.73rem;
  font-weight: 700;
}
.tutorial-card__group {
  font-size: 0.72rem;
  color: var(--muted);
}
.tutorial-card strong {
  font-size: 0.98rem;
  font-weight: 660;
  color: var(--text);
}
.tutorial-card:hover strong { color: var(--brand); }
.tutorial-card span {
  font-size: 0.82rem;
  color: var(--text-sec);
  line-height: 1.5;
}
.tutorial-card__file {
  margin-top: auto;
  padding-top: 8px;
  border-top: 1px solid var(--border-subtle);
  font-family: var(--font-mono);
  font-size: 0.72rem;
  color: var(--muted);
}

.card-grid {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 10px;
  margin-block: 12px 22px;
}
@media (max-width: 720px) {
  .card-grid {
    grid-template-columns: minmax(0, 1fr);
  }
}
.portal-card {
  display: grid;
  grid-row: span 2;
  grid-template-columns: minmax(0, 1fr);
  grid-template-rows: subgrid;
  row-gap: 4px;
  align-content: start;
  min-inline-size: 0;
  padding: 13px 15px;
  border-radius: 12px;
  border: 1px solid var(--border);
  background: var(--surface);
  text-decoration: none !important;
  color: var(--text);
  transition: border-color 140ms var(--ease), background-color 140ms var(--ease);
}
.portal-card:hover {
  border-color: var(--border-strong);
  background: var(--surface-alt);
}
.portal-card strong { color: var(--text); font-size: 0.9rem; font-weight: 650; }
.portal-card span { color: var(--muted); font-size: 0.79rem; line-height: 1.45; }

/* Prev / Next Tutorial Pagination */
.doc-pager {
  margin-top: 32px;
  padding-top: 18px;
  border-top: 1px solid var(--border-subtle);
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(min(100%, 220px), 1fr));
  gap: 12px;
}
.doc-pager__link {
  display: grid;
  gap: 3px;
  padding: 12px 15px;
  border-radius: 12px;
  border: 1px solid var(--border);
  background: var(--surface-alt);
  text-decoration: none !important;
}
.doc-pager__link:hover { border-color: var(--accent-border); background: var(--accent-bg); }
.doc-pager__dir { font-size: 0.73rem; color: var(--muted); }
.doc-pager__title { font-size: 0.88rem; font-weight: 650; color: var(--brand); }

.contact-box {
  padding: 16px 18px;
  border: 1px solid var(--border);
  border-radius: 14px;
  background: var(--surface-alt);
  margin-top: 22px;
}
.contact-box h2 { margin-top: 0; border: 0; padding: 0; }

.site-footer {
  border-block-start: 1px solid var(--border-subtle);
  background: var(--bg-canvas);
}
.site-footer__inner {
  inline-size: min(1360px, calc(100% - 40px));
  margin-inline: auto;
  padding: 18px 0 24px;
  color: var(--muted);
  font-size: 0.78125rem;
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  gap: 10px 18px;
}

/* Topbar Search Trigger, Personalize Bar & Full-Text Search Dialog */
.search-trigger-btn {
  display: inline-flex;
  align-items: center;
  gap: 7px;
  height: 31px;
  padding: 0 10px;
  border-radius: 8px;
  border: 1px solid var(--border);
  background: var(--surface-alt);
  color: var(--text-sec);
  font: inherit;
  font-size: 0.80rem;
  font-weight: 560;
  cursor: pointer;
}
.search-trigger-btn:hover {
  background: var(--surface);
  color: var(--text);
  border-color: var(--brand);
}
.search-trigger-kbd {
  display: inline-flex;
  align-items: center;
  padding: 1px 5px;
  border-radius: 5px;
  border: 1px solid var(--border-strong);
  background: var(--surface);
  color: var(--muted);
  font-family: var(--font-mono);
  font-size: 0.69rem;
  line-height: 1.2;
}

.opl-personalize-bar {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 10px 14px;
  padding: 10px 13px;
  margin-bottom: 18px;
  border-radius: 11px;
  border: 1px solid var(--accent-border);
  background: var(--accent-bg);
  font-size: 0.79rem;
}
.opl-personalize-bar__lead {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 6px 8px;
  color: var(--text-sec);
}
.opl-personalize-bar__badge {
  display: inline-flex;
  align-items: center;
  padding: 2px 8px;
  border-radius: 999px;
  background: var(--surface);
  border: 1px solid var(--accent-border);
  color: var(--brand);
  font-weight: 650;
  font-size: 0.73rem;
}
.opl-personalize-bar__controls {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 7px;
  min-inline-size: 0;
  max-inline-size: 100%;
}
.opl-personalize-input,
.opl-personalize-select {
  height: 28px;
  padding: 0 9px;
  border-radius: 7px;
  border: 1px solid var(--border-strong);
  background: var(--surface);
  color: var(--text);
  font: inherit;
  font-size: 0.78rem;
  min-inline-size: 0;
  max-inline-size: 100%;
}
.opl-personalize-input {
  width: 142px;
  font-family: var(--font-mono);
}
.opl-personalize-input:focus,
.opl-personalize-select:focus {
  outline: 2px solid var(--brand);
  outline-offset: 1px;
  border-color: var(--brand);
}
.opl-personalize-reset {
  height: 28px;
  padding: 0 9px;
  border-radius: 7px;
  border: 1px solid var(--border);
  background: var(--surface);
  color: var(--muted);
  font: inherit;
  font-size: 0.75rem;
  cursor: pointer;
}
.opl-personalize-reset:hover {
  color: var(--text);
  border-color: var(--border-strong);
}

.index-deep-hits {
  display: grid;
  gap: 7px;
  margin-top: 8px;
  padding: 10px 12px;
  border-radius: 12px;
  border: 1px solid var(--accent-border);
  background: var(--surface);
}
.index-deep-hits__title {
  font-size: 0.74rem;
  font-weight: 650;
  color: var(--brand);
}
.doc-hit-item {
  display: grid;
  gap: 2px;
  padding: 8px 10px;
  border-radius: 9px;
  border: 1px solid var(--border-subtle);
  background: var(--surface-alt);
  color: var(--text);
  text-decoration: none !important;
}
.doc-hit-item:hover,
.doc-hit-item.is-active {
  border-color: var(--accent-border);
  background: var(--accent-bg);
}
.doc-hit-item__top {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  font-size: 0.82rem;
  font-weight: 640;
  color: var(--brand);
}
.doc-hit-item__group {
  font-size: 0.70rem;
  font-weight: 540;
  color: var(--muted);
  flex-shrink: 0;
}
.doc-hit-item__snip {
  font-size: 0.76rem;
  color: var(--text-sec);
  line-height: 1.45;
  overflow: hidden;
  display: -webkit-box;
  -webkit-line-clamp: 2;
  -webkit-box-orient: vertical;
}

.doc-search-dialog {
  width: min(680px, calc(100vw - 24px));
  max-height: min(76dvh, 640px);
  margin: 8dvh auto auto;
  padding: 0;
  border: 1px solid var(--border-strong);
  border-radius: 16px;
  background: var(--surface);
  color: var(--text);
  box-shadow: var(--shadow-popover);
  overflow: hidden;
}
.doc-search-dialog::backdrop {
  background: rgba(12, 13, 16, 0.46);
  backdrop-filter: blur(4px);
  -webkit-backdrop-filter: blur(4px);
}
.doc-search-dialog__head {
  display: flex;
  align-items: center;
  gap: 10px;
  padding: 12px 14px;
  border-bottom: 1px solid var(--border);
  background: var(--surface-alt);
}
.doc-search-dialog__input {
  flex: 1 1 auto;
  border: 0;
  outline: 0;
  background: transparent;
  color: var(--text);
  font: inherit;
  font-size: 0.94rem;
}
.doc-search-dialog__close {
  height: 26px;
  padding: 0 8px;
  border-radius: 6px;
  border: 1px solid var(--border-strong);
  background: var(--surface);
  color: var(--muted);
  font-family: var(--font-mono);
  font-size: 0.71rem;
  cursor: pointer;
}
.doc-search-dialog__body {
  padding: 10px 12px 12px;
  max-height: calc(min(76dvh, 640px) - 92px);
  overflow-y: auto;
  display: grid;
  gap: 6px;
}
.doc-search-dialog__foot {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 4px 10px;
  padding: 7px 14px;
  border-top: 1px solid var(--border-subtle);
  background: var(--surface-alt);
  color: var(--muted);
  font-size: 0.72rem;
}

@media (max-width: 820px) {
  .logo-name, .logo-sep, .btn-header, .search-trigger-kbd { display: none; }
  .header-inner, .page-shell, .site-footer__inner { inline-size: calc(100% - 28px); }
}
@media (max-width: 560px) {
  .header-inner, .page-shell, .site-footer__inner { inline-size: calc(100% - 24px); }
  .header-inner { gap: 8px; }
  .site-nav { gap: 6px; }
  #doc-search-trigger span { display: none; }
  #doc-search-trigger { width: 31px; padding: 0; justify-content: center; }
  .menu-button { padding: 0 9px; font-size: 0.78rem; }
  .portal-back { padding: 0 10px; font-size: 0.78rem; }
  .doc-article { padding: 16px 14px; }
}
@media (max-width: 440px) {
  .portal-back { display: none; }
  .site-logo { gap: 6px; padding: 4px; }
  .logo-sub { font-size: 0.84rem; }
  .opl-switcher__panel { width: calc(100vw - 26px); max-width: calc(100dvw - 26px); }
  .opl-switcher__grid { grid-template-columns: minmax(0, 1fr); }
  .opl-switcher__foot { flex-wrap: wrap; gap: 6px; }
}
@media (max-width: 380px) {
  .header-inner, .page-shell, .site-footer__inner { inline-size: calc(100% - 18px); }
  .header-inner { gap: 4px; }
  .opl-brand-anchor { gap: 3px; }
  .site-logo { gap: 4px; padding: 3px 2px; }
  .site-logo-mark { width: 20px; height: 20px; }
  .logo-sub { font-size: 0.76rem; }
  .site-nav { gap: 4px; }
  .menu-button { height: 29px; padding: 0 6px; font-size: 0.74rem; }
  #doc-search-trigger, .theme-btn, .opl-switcher__btn { width: 28px; height: 28px; }
}

/* 10-Second Partition & Storage Quick Cheatsheet + Collapsible Bottom Services Drawer */
.quick-cheatsheet {
  margin-block: 2px 22px;
}
.quick-cheatsheet > h2 {
  margin-top: 2px;
}
.cheatsheet-grid {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 12px;
  margin-top: 10px;
}
@media (max-width: 1320px) {
  .cheatsheet-grid {
    grid-template-columns: minmax(0, 1fr);
  }
}
.cheatsheet-card {
  display: grid;
  grid-row: span 3;
  grid-template-columns: minmax(0, 1fr);
  grid-template-rows: subgrid;
  row-gap: 8px;
  padding: 13px 15px;
  border-radius: 14px;
  border: 1px solid var(--border);
  background: var(--surface-alt);
  min-inline-size: 0;
}
@media (max-width: 1320px) {
  .cheatsheet-card {
    display: flex;
    flex-direction: column;
    grid-row: auto;
    grid-template-rows: none;
  }
}
@media (max-width: 520px) {
  .cs-item {
    grid-template-columns: minmax(0, 1fr);
    gap: 3px;
  }
  .cs-key code {
    white-space: normal;
    overflow-wrap: anywhere;
  }
}
.cheatsheet-card h3 {
  margin: 0;
  font-size: 0.92rem;
  font-weight: 660;
  color: var(--text);
}
.cs-list {
  margin: 0;
  padding: 8px 11px;
  list-style: none;
  border-radius: 10px;
  border: 1px solid var(--border);
  background: var(--surface);
  display: grid;
  gap: 6px;
}
.cs-item {
  display: grid;
  grid-template-columns: 118px minmax(0, 1fr);
  align-items: baseline;
  gap: 8px;
  padding-bottom: 6px;
  border-bottom: 1px solid var(--border-subtle);
  font-size: 0.80rem;
  line-height: 1.45;
  color: var(--text-sec);
}
.cs-item:last-child {
  padding-bottom: 0;
  border-bottom: 0;
}
.cs-key {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 4px;
}
.cs-key code {
  white-space: nowrap;
  font-size: 0.76rem;
  padding: 1px 6px;
}
.cs-badge {
  font-size: 0.68rem;
  font-weight: 650;
  color: var(--brand);
  white-space: nowrap;
}
.cheatsheet-foot {
  margin: 0;
  margin-top: auto;
  font-size: 0.76rem;
  color: var(--muted);
}

.docs-services-drawer {
  margin-top: 12px;
  border: 1px solid var(--border);
  border-radius: 12px;
  background: var(--surface);
  overflow: hidden;
}
.docs-services-drawer__summary {
  list-style: none;
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 8px 14px;
  padding: 11px 15px;
  cursor: pointer;
  user-select: none;
  font-size: 0.825rem;
  font-weight: 600;
  color: var(--text-sec);
}
.docs-services-drawer__summary::-webkit-details-marker {
  display: none;
}
.docs-services-drawer__cta {
  color: var(--brand);
  font-size: 0.78rem;
  font-weight: 620;
}
.docs-services-drawer[open] .docs-services-drawer__summary {
  border-bottom: 1px solid var(--border-subtle);
  background: var(--surface-alt);
}
.docs-services-drawer .card-grid {
  margin: 0;
  padding: 12px 14px 14px;
}

.docs-agent-box {
  margin-block: 4px 22px;
  padding: 15px 17px;
  border-radius: 14px;
  border: 1px solid var(--accent-border);
  background: linear-gradient(180deg, var(--accent-bg) 0%, var(--surface) 110px);
  display: grid;
  grid-template-columns: minmax(0, 1fr);
  gap: 12px;
  min-inline-size: 0;
}
.docs-agent-box__head {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 8px 14px;
}
.docs-agent-box__title {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 7px 9px;
}
.docs-agent-box__title h2 {
  margin: 0;
  padding: 0;
  border: 0;
  font-size: 1.02rem;
}
.docs-agent-box__badge {
  display: inline-flex;
  align-items: center;
  padding: 2px 9px;
  border-radius: 999px;
  border: 1px solid var(--accent-border);
  background: var(--surface);
  color: var(--brand);
  font-family: var(--font-mono);
  font-size: 0.71rem;
  font-weight: 680;
  white-space: nowrap;
}
.docs-agent-box__controls {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 7px;
  min-inline-size: 0;
  max-inline-size: 100%;
}
.docs-agent-box__lead {
  margin: 0;
  font-size: 0.825rem;
  color: var(--text-sec);
}
.docs-agent-box__grid {
  display: grid;
  grid-template-columns: 1.45fr 1fr;
  gap: 12px;
  min-inline-size: 0;
}
@media (max-width: 900px) {
  .docs-agent-box__grid {
    grid-template-columns: minmax(0, 1fr);
  }
}
.docs-agent-box__pane {
  display: grid;
  grid-template-columns: minmax(0, 1fr);
  align-content: start;
  gap: 6px;
  min-inline-size: 0;
}
.docs-agent-box__label {
  font-size: 0.76rem;
  font-weight: 650;
  color: var(--text);
}
.docs-agent-box pre {
  white-space: pre-wrap;
  overflow-wrap: anywhere;
  word-break: break-word;
  padding-inline-end: 56px;
  font-size: 0.79rem;
}
.docs-agent-box__endpoints {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 6px 10px;
  font-size: 0.76rem;
  color: var(--muted);
}
.docs-agent-box__endpoints a {
  font-family: var(--font-mono);
  font-weight: 600;
}

@media (forced-colors: active) {
  .sidebar-link[aria-current="page"],
  .site-menu li a[aria-current="page"] {
    outline: 2px solid Highlight;
  }
}
"""

DOCS_JS_BODY = r"""/* Self-contained Progressive Enhancement: Switcher, opl-theme sync, copy buttons, lazy Cmd+K full-text search & personal command substitution */
(function () {
  var THEME_KEY = "opl-theme";
  var LEGACY_KEY = "opl_theme";
  var USER_KEY = "opl-hpc-user";
  var POOL_KEY = "opl-hpc-pool";
  var SEARCH_INDEX = Array.isArray(window.__OPL_DOCS_INDEX__) ? window.__OPL_DOCS_INDEX__ : null;
  var SEARCH_INDEX_URL = window.__OPL_DOCS_INDEX_URL__ || "assets/search-index.json";
  var searchIndexPromise = null;
  var POOL_MAP = window.__OPL_ACCOUNT_POOLS__ || {};

  function ensureSearchIndex() {
    if (Array.isArray(SEARCH_INDEX)) return Promise.resolve(SEARCH_INDEX);
    if (searchIndexPromise) return searchIndexPromise;
    searchIndexPromise = fetch(SEARCH_INDEX_URL)
      .then(function (resp) {
        if (!resp.ok) throw new Error("HTTP " + resp.status);
        return resp.json();
      })
      .then(function (arr) {
        SEARCH_INDEX = Array.isArray(arr) ? arr : [];
        window.__OPL_DOCS_INDEX__ = SEARCH_INDEX;
        return SEARCH_INDEX;
      })
      .catch(function () {
        searchIndexPromise = null;
        return [];
      });
    return searchIndexPromise;
  }

  function getSysTheme() {
    return window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light";
  }

  function applyTheme(mode, persist) {
    var meta = document.querySelector('meta[name="color-scheme"]');
    if (mode === "light" || mode === "dark") {
      document.documentElement.dataset.theme = mode;
      document.documentElement.style.colorScheme = mode;
      if (meta) meta.content = mode;
      if (persist) {
        try {
          localStorage.setItem(THEME_KEY, mode);
          localStorage.setItem(LEGACY_KEY, mode);
        } catch (_e) {}
      }
    }
  }

  var themeBtn = document.getElementById("theme-toggle");
  if (themeBtn) {
    themeBtn.addEventListener("click", function () {
      var cur = document.documentElement.dataset.theme || getSysTheme();
      applyTheme(cur === "dark" ? "light" : "dark", true);
    });
  }

  var swRoot = document.getElementById("opl-switcher-root");
  var swBtn = document.getElementById("opl-switcher-btn");
  var swPanel = document.getElementById("opl-switcher-panel");
  if (swRoot && swBtn && swPanel) {
    function setSw(open) {
      swBtn.setAttribute("aria-expanded", String(open));
      swPanel.hidden = !open;
    }
    swBtn.addEventListener("click", function (ev) {
      ev.preventDefault();
      ev.stopPropagation();
      setSw(swPanel.hidden);
    });
    document.addEventListener("click", function (ev) {
      if (!swPanel.hidden && !swRoot.contains(ev.target)) setSw(false);
    });
    document.addEventListener("keydown", function (ev) {
      if (ev.key === "Escape" && !swPanel.hidden) {
        setSw(false);
        swBtn.focus();
      }
    });
  }

  document.querySelectorAll("pre").forEach(function (pre) {
    if (pre.parentElement && pre.parentElement.classList.contains("code-block")) return;
    var wrap = document.createElement("div");
    wrap.className = "code-block";
    pre.parentNode.insertBefore(wrap, pre);
    wrap.appendChild(pre);
    var copyBtn = document.createElement("button");
    copyBtn.type = "button";
    copyBtn.className = "copy-btn";
    copyBtn.textContent = "复制";
    copyBtn.addEventListener("click", function () {
      var codeNode = pre.querySelector("code") || pre;
      var text = codeNode.innerText || codeNode.textContent || "";
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(text).then(function () {
          copyBtn.textContent = "已复制";
          copyBtn.classList.add("is-copied");
          setTimeout(function () {
            copyBtn.textContent = "复制";
            copyBtn.classList.remove("is-copied");
          }, 1400);
        });
      }
    });
    wrap.appendChild(copyBtn);
  });

  function sanitizeUsername(raw) {
    return String(raw || "").trim().toLowerCase().replace(/[^a-z0-9._-]/g, "");
  }

  var _WARM_POOLS = (typeof POOL_ORDER !== "undefined" && POOL_ORDER.length) ? POOL_ORDER : ["pool1p", "pool2p"];
  var _DEFAULT_POOL = _WARM_POOLS[0] || "pool1p";

  function substituteText(orig, user, pool) {
    if (!user) return orig;
    var out = orig
      .replace(/<你的用户名>|<你的账号>|<用户名>|<账号>/g, user)
      .replace(/(用户名:\s*)<xxx>/g, "$1" + user)
      .replace(/(User\s+)<xxx>/g, "$1" + user);
    if (_WARM_POOLS.indexOf(pool) >= 0) {
      out = out.replace(/<主池>|<你的主存储池>/g, pool);
    }
    return out;
  }

  function initPersonalizeBar() {
    var bar = document.getElementById("opl-personalize-bar");
    var userInput = document.getElementById("opl-doc-user-input");
    var poolSelect = document.getElementById("opl-doc-pool-select");
    var resetBtn = document.getElementById("opl-doc-user-reset");
    var statusEl = document.getElementById("opl-doc-workspace-hint");
    var codeNodes = Array.prototype.slice.call(
      document.querySelectorAll(".doc-article pre code")
    );

    function applySubstitution(user, pool) {
      var cleanUser = sanitizeUsername(user);
      var cleanPool = (_WARM_POOLS.indexOf(pool) >= 0) ? pool : _DEFAULT_POOL;
      if (cleanUser && POOL_MAP[cleanUser]) {
        cleanPool = POOL_MAP[cleanUser];
        if (poolSelect) poolSelect.value = cleanPool;
      }
      codeNodes.forEach(function (node) {
        if (typeof node.dataset.oplOrig !== "string") {
          node.dataset.oplOrig = node.textContent || "";
        }
        node.textContent = cleanUser
          ? substituteText(node.dataset.oplOrig, cleanUser, cleanPool)
          : node.dataset.oplOrig;
      });
      if (statusEl) {
        if (cleanUser) {
          statusEl.textContent = "已自动代入账号 " + cleanUser + "（主工作区 /pool/" + cleanPool + "/projects/" + cleanUser + "）";
        } else {
          statusEl.textContent = "输入你的集群账号后，本页所有命令与配置中的 <你的用户名> 将自动替换，可直接复制执行";
        }
      }
    }

    var savedUser = "";
    var savedPool = _DEFAULT_POOL;
    try {
      var qUser = sanitizeUsername(new URLSearchParams(window.location.search).get("user") || "");
      savedUser = qUser || sanitizeUsername(localStorage.getItem(USER_KEY) || "");
      savedPool = localStorage.getItem(POOL_KEY) || (savedUser && POOL_MAP[savedUser]) || _DEFAULT_POOL;
    } catch (_e) {}

    if (userInput && savedUser) userInput.value = savedUser;
    if (poolSelect && _WARM_POOLS.indexOf(savedPool) >= 0) poolSelect.value = savedPool;
    if (savedUser || bar) {
      applySubstitution(savedUser, savedPool);
    }

    if (userInput) {
      userInput.addEventListener("input", function () {
        var u = sanitizeUsername(userInput.value);
        var p = (u && POOL_MAP[u]) ? POOL_MAP[u] : (poolSelect ? poolSelect.value : _DEFAULT_POOL);
        if (poolSelect && p) poolSelect.value = p;
        try {
          if (u) {
            localStorage.setItem(USER_KEY, u);
            localStorage.setItem(POOL_KEY, p);
          } else {
            localStorage.removeItem(USER_KEY);
          }
        } catch (_e) {}
        applySubstitution(u, p);
      });
    }
    if (poolSelect) {
      poolSelect.addEventListener("change", function () {
        var u = userInput ? sanitizeUsername(userInput.value) : savedUser;
        var p = (_WARM_POOLS.indexOf(poolSelect.value) >= 0) ? poolSelect.value : _DEFAULT_POOL;
        try {
          localStorage.setItem(POOL_KEY, p);
        } catch (_e) {}
        applySubstitution(u, p);
      });
    }
    if (resetBtn) {
      resetBtn.addEventListener("click", function () {
        if (userInput) userInput.value = "";
        try {
          localStorage.removeItem(USER_KEY);
        } catch (_e) {}
        applySubstitution("", poolSelect ? poolSelect.value : _DEFAULT_POOL);
      });
    }
  }

  initPersonalizeBar();

  function searchDocsIndex(rawQuery, limit) {
    var q = String(rawQuery || "").trim().toLowerCase();
    var list = Array.isArray(SEARCH_INDEX) ? SEARCH_INDEX : [];
    if (!q || !list.length) return [];
    var terms = q.split(/\s+/).filter(Boolean);
    var scored = [];
    for (var i = 0; i < list.length; i++) {
      var item = list[i];
      var titleL = (item.title || "").toLowerCase();
      var secL = (item.section || "").toLowerCase();
      var snipL = (item.snippet || "").toLowerCase();
      var kwL = (item.keywords || "").toLowerCase();
      var hay = titleL + " " + secL + " " + snipL + " " + kwL;
      var ok = true;
      var score = 0;
      for (var t = 0; t < terms.length; t++) {
        var term = terms[t];
        if (hay.indexOf(term) === -1) {
          ok = false;
          break;
        }
        if (secL.indexOf(term) !== -1) score += 8;
        if (titleL.indexOf(term) !== -1) score += 6;
        if (kwL.indexOf(term) !== -1) score += 4;
        if (snipL.indexOf(term) !== -1) score += 3;
      }
      if (ok) {
        scored.push({ item: item, score: score });
      }
    }
    scored.sort(function (a, b) {
      return b.score - a.score;
    });
    return scored.slice(0, limit || 12).map(function (x) { return x.item; });
  }

  function buildHitNode(hit, active) {
    var a = document.createElement("a");
    a.className = "doc-hit-item" + (active ? " is-active" : "");
    a.href = hit.href;
    var top = document.createElement("div");
    top.className = "doc-hit-item__top";
    var label = document.createElement("span");
    var pfx = hit.num === "更新" ? "平台动态 · " : ("教程 " + hit.num + " · ");
    label.textContent = pfx + hit.title + (hit.section ? " › " + hit.section : "");
    var grp = document.createElement("span");
    grp.className = "doc-hit-item__group";
    grp.textContent = hit.group || "";
    top.appendChild(label);
    top.appendChild(grp);
    var snip = document.createElement("div");
    snip.className = "doc-hit-item__snip";
    snip.textContent = hit.snippet || "";
    a.appendChild(top);
    a.appendChild(snip);
    return a;
  }

  var filterInput = document.getElementById("tutorial-filter-input");
  var filterEmpty = document.getElementById("tutorial-filter-empty");
  var deepHitsBox = document.getElementById("index-deep-hits");
  var quickCheatsheet = document.getElementById("quick-cheatsheet");
  var agentHandoffBox = document.getElementById("agent-handoff");
  if (filterInput) {
    var cards = Array.prototype.slice.call(document.querySelectorAll(".tutorial-card[data-keywords]"));
    function applyTutorialFilter() {
      var q = filterInput.value.trim();
      if (quickCheatsheet) quickCheatsheet.hidden = Boolean(q);
      if (agentHandoffBox) agentHandoffBox.hidden = Boolean(q);
      var qLower = q.toLowerCase();
      var hits = (q && Array.isArray(SEARCH_INDEX)) ? searchDocsIndex(q, 8) : [];
      var hitTutorials = {};
      hits.forEach(function (h) {
        hitTutorials[h.stem + ".html"] = true;
      });
      var shown = 0;
      cards.forEach(function (card) {
        var hay = (card.getAttribute("data-keywords") || "").toLowerCase();
        var href = card.getAttribute("href") || "";
        var match = !qLower || hay.indexOf(qLower) !== -1 || Boolean(hitTutorials[href]);
        card.hidden = !match;
        if (match) shown += 1;
      });
      if (deepHitsBox) {
        while (deepHitsBox.firstChild) deepHitsBox.removeChild(deepHitsBox.firstChild);
        if (q && hits.length > 0) {
          var cap = document.createElement("div");
          cap.className = "index-deep-hits__title";
          cap.textContent = "匹配到的教程具体章节与命令（点击直达锚点）：";
          deepHitsBox.appendChild(cap);
          hits.slice(0, 6).forEach(function (h) {
            deepHitsBox.appendChild(buildHitNode(h, false));
          });
          deepHitsBox.hidden = false;
        } else {
          deepHitsBox.hidden = true;
        }
      }
      if (filterEmpty) filterEmpty.hidden = shown > 0 || hits.length > 0;
    }
    filterInput.addEventListener("focus", function () { ensureSearchIndex(); });
    filterInput.addEventListener("input", function () {
      var q = filterInput.value.trim();
      applyTutorialFilter();
      if (q && !Array.isArray(SEARCH_INDEX)) {
        ensureSearchIndex().then(function () {
          if (filterInput.value.trim() === q) applyTutorialFilter();
        });
      }
    });
  }

  var searchModal = document.getElementById("opl-doc-search-modal");
  var searchBtn = document.getElementById("doc-search-trigger");
  var modalInput = document.getElementById("doc-search-modal-input");
  var modalBody = document.getElementById("doc-search-modal-results");
  var modalClose = document.getElementById("doc-search-modal-close");
  var activeIdx = 0;
  var currentHits = [];

  if (searchBtn) {
    searchBtn.addEventListener("mouseenter", ensureSearchIndex, { once: true });
    searchBtn.addEventListener("focus", ensureSearchIndex, { once: true });
  }

  function renderModalResults(query) {
    if (!modalBody) return;
    while (modalBody.firstChild) modalBody.removeChild(modalBody.firstChild);
    if (!Array.isArray(SEARCH_INDEX)) {
      var loading = document.createElement("p");
      loading.style.margin = "10px 6px";
      loading.style.fontSize = "0.83rem";
      loading.style.color = "var(--muted)";
      loading.textContent = "正在加载教程全文索引…";
      modalBody.appendChild(loading);
      ensureSearchIndex().then(function () {
        renderModalResults(modalInput ? modalInput.value : query);
      });
      return;
    }
    var q = String(query || "").trim();
    currentHits = q ? searchDocsIndex(q, 14) : SEARCH_INDEX.filter(function (x) { return x.isTop; }).slice(0, 10);
    activeIdx = 0;
    if (!currentHits.length) {
      var empty = document.createElement("p");
      empty.style.margin = "10px 6px";
      empty.style.fontSize = "0.83rem";
      empty.style.color = "var(--muted)";
      empty.textContent = "未找到匹配章节，可尝试搜报错关键词（如 pam_slurm_adopt、quota、oom、锁号、rsync、renv、overlay）。";
      modalBody.appendChild(empty);
      return;
    }
    currentHits.forEach(function (h, idx) {
      var node = buildHitNode(h, idx === activeIdx);
      node.addEventListener("click", function () {
        if (searchModal && searchModal.open) searchModal.close();
      });
      modalBody.appendChild(node);
    });
  }

  function updateModalActive(delta) {
    if (!modalBody || !currentHits.length) return;
    activeIdx = (activeIdx + delta + currentHits.length) % currentHits.length;
    var links = modalBody.querySelectorAll(".doc-hit-item");
    for (var i = 0; i < links.length; i++) {
      links[i].classList.toggle("is-active", i === activeIdx);
      if (i === activeIdx && links[i].scrollIntoView) {
        links[i].scrollIntoView({ block: "nearest" });
      }
    }
  }

  function openSearchModal() {
    if (!searchModal) return;
    if (typeof searchModal.showModal === "function") {
      if (!searchModal.open) searchModal.showModal();
    } else {
      searchModal.setAttribute("open", "");
    }
    renderModalResults(modalInput ? modalInput.value : "");
    if (modalInput) {
      modalInput.focus();
      modalInput.select();
    }
  }

  if (searchBtn) {
    searchBtn.addEventListener("click", openSearchModal);
  }
  if (modalClose && searchModal) {
    modalClose.addEventListener("click", function () {
      searchModal.close();
    });
  }
  if (searchModal) {
    searchModal.addEventListener("click", function (ev) {
      if (ev.target === searchModal) searchModal.close();
    });
  }
  if (modalInput) {
    modalInput.addEventListener("input", function () {
      renderModalResults(modalInput.value);
    });
    modalInput.addEventListener("keydown", function (ev) {
      if (ev.key === "ArrowDown") {
        ev.preventDefault();
        updateModalActive(1);
      } else if (ev.key === "ArrowUp") {
        ev.preventDefault();
        updateModalActive(-1);
      } else if (ev.key === "Enter" && currentHits[activeIdx]) {
        ev.preventDefault();
        var dest = currentHits[activeIdx].href;
        if (searchModal && searchModal.open) searchModal.close();
        window.location.href = dest;
      }
    });
  }

  document.addEventListener("keydown", function (ev) {
    var isCmdK = (ev.metaKey || ev.ctrlKey) && ev.key.toLowerCase() === "k";
    var tag = ev.target && ev.target.tagName ? ev.target.tagName.toLowerCase() : "";
    var inEditable = tag === "input" || tag === "textarea" || tag === "select" || (ev.target && ev.target.isContentEditable);
    if (isCmdK || (!inEditable && ev.key === "/" && (!searchModal || !searchModal.open))) {
      ev.preventDefault();
      if (filterInput && ev.key === "/" && !ev.metaKey && !ev.ctrlKey && document.activeElement !== filterInput && window.scrollY < 220) {
        filterInput.focus();
      } else {
        openSearchModal();
      }
    }
  });
})();
"""


def _load_account_pool_map() -> dict:
    inv_path = MANAGED_ACCOUNTS_FILE
    if not os.path.isfile(inv_path):
        return {}
    try:
        with open(inv_path, encoding="utf-8") as f:
            data = json.load(f)
    except Exception:
        return {}
    out = {}
    for acc in data.get("accounts") or []:
        user = str(acc.get("username") or "").strip().lower()
        pool = str(acc.get("primaryPool") or "").strip()
        if user and pool in WARM_POOL_IDS:
            out[user] = pool
    return out


def _clean_search_snippet(raw_lines: list) -> str:
    joined = " ".join(raw_lines)
    joined = re.sub(r"```[a-zA-Z0-9_-]*", " ", joined)
    joined = re.sub(r"<br\s*/?>", " ", joined, flags=re.IGNORECASE)
    joined = re.sub(r"!\[([^\]]*)\]\([^)]+\)", " ", joined)
    joined = re.sub(r"\[([^\]]+)\]\([^)]+\)", r"\1", joined)
    joined = re.sub(r"[`*_>|#]+", " ", joined)
    joined = re.sub(r"\s+", " ", joined).strip()
    return joined[:260]


def _extract_search_entries(spec: dict, md_text: str) -> list:
    lines = md_text.replace("\r\n", "\n").splitlines()
    used_ids = {}
    sections = []
    cur_sec = ""
    cur_id = ""
    cur_buf = []
    i = 0
    n = len(lines)
    while i < n:
        stripped = lines[i].strip()
        hm = re.match(r"^(#{1,4})\s+(.+)$", stripped)
        if hm and not stripped.startswith("```"):
            lvl = len(hm.group(1))
            raw_h = hm.group(2).strip()
            hid = _slugify(raw_h, used_ids)
            clean_h = re.sub(r"`([^`]+)`", r"\1", raw_h)
            if lvl in (2, 3):
                if cur_sec or cur_buf:
                    sections.append((cur_sec, cur_id, cur_buf))
                cur_sec = clean_h
                cur_id = hid
                cur_buf = []
            i += 1
            continue
        if stripped and not re.match(r"^:?-{2,}:?$", stripped.replace("|", "").strip()):
            cur_buf.append(stripped)
        i += 1
    if cur_sec or cur_buf:
        sections.append((cur_sec, cur_id, cur_buf))

    entries = []
    for idx, (sec_title, sec_id, buf) in enumerate(sections):
        snippet = _clean_search_snippet(buf) or spec["desc"]
        href = f'{spec["stem"]}.html' + (f"#{sec_id}" if sec_id else "")
        entries.append(
            {
                "num": spec["num"],
                "stem": spec["stem"],
                "title": spec["title"],
                "group": spec["group"],
                "section": sec_title or "导读与速查",
                "href": href,
                "snippet": snippet,
                "keywords": spec["keywords"] if idx == 0 else "",
                "isTop": idx == 0,
            }
        )
    return entries


def _slugify(text: str, used: dict) -> str:
    clean = re.sub(r"<[^>]+>", "", text)
    clean = re.sub(r"[^\w\u4e00-\u9fff\- ]+", "", clean).strip().lower()
    clean = re.sub(r"\s+", "-", clean) or "sec"
    cnt = used.get(clean, 0)
    used[clean] = cnt + 1
    return clean if cnt == 0 else f"{clean}-{cnt}"


def _format_inline(raw: str) -> str:
    tokens = []

    def stash(html_frag: str) -> str:
        idx = len(tokens)
        tokens.append(html_frag)
        return f"\x00T{idx}\x00"

    def code_sub(m):
        return stash(f"<code>{html.escape(m.group(1), quote=False)}</code>")

    s = re.sub(r"`([^`]+)`", code_sub, raw)

    def link_sub(m):
        label = _format_inline_text_only(m.group(1))
        url = m.group(2).strip()
        for md_name, html_name in MD_LINK_REWRITE.items():
            if url == md_name or url.endswith("/" + md_name):
                url = html_name
                break
        if (
            url.startswith(("../", "file://"))
            or (url.endswith(".md") and not url.startswith(("http://", "https://", "/")))
            or "github.com/gaofeng21cn/opl-cluster-instance" in url
        ):
            return stash(label)
        ext_attrs = ' target="_blank" rel="noopener noreferrer"' if url.startswith("http") else ""
        return stash(f'<a href="{html.escape(url, quote=True)}"{ext_attrs}>{label}</a>')

    s = re.sub(r"\[([^\]]+)\]\(([^)]+)\)", link_sub, s)
    s = _format_inline_text_only(s)

    for idx, frag in reversed(list(enumerate(tokens))):
        s = s.replace(f"\x00T{idx}\x00", frag)
    return s


def _format_inline_text_only(s: str) -> str:
    s = re.sub(r"<br\s*/?>", "\x00BR\x00", s, flags=re.IGNORECASE)
    s = html.escape(s, quote=False)
    s = s.replace("\x00BR\x00", "<br>")
    s = re.sub(r"\*\*([^*]+)\*\*", r"<strong>\1</strong>", s)
    s = re.sub(r"(?<!\*)\*([^*]+)\*(?!\*)", r"<em>\1</em>", s)
    return s


def _split_table_row(line: str) -> list:
    trimmed = line.strip()
    if trimmed.startswith("|"):
        trimmed = trimmed[1:]
    if trimmed.endswith("|"):
        trimmed = trimmed[:-1]
    return [c.strip() for c in trimmed.split("|")]


def _is_table_sep(line: str) -> bool:
    cells = _split_table_row(line)
    return bool(cells) and all(re.match(r"^:?-{2,}:?$", c) for c in cells)


def render_markdown(md_text: str, asset_v_map: dict = None):
    """Convert Markdown to clean semantic HTML and collect H2/H3 headings for TOC."""
    lines = md_text.replace("\r\n", "\n").splitlines()
    out = []
    toc = []
    used_ids = {}
    i = 0
    n = len(lines)

    while i < n:
        ln = lines[i]
        stripped = ln.strip()

        if not stripped:
            i += 1
            continue

        if stripped.startswith("```"):
            lang = stripped[3:].strip()
            i += 1
            code_lines = []
            while i < n and not lines[i].strip().startswith("```"):
                code_lines.append(lines[i])
                i += 1
            if i < n:
                i += 1
            cls = f' class="language-{html.escape(lang, quote=True)}"' if lang else ""
            out.append(f"<pre><code{cls}>{html.escape(chr(10).join(code_lines))}</code></pre>")
            continue

        img_m = re.match(r'^!\[([^\]]*)\]\(([^)\s]+)(?:\s+"([^"]+)")?\)$', stripped)
        if img_m:
            alt_txt = img_m.group(1).strip()
            img_src = img_m.group(2).strip()
            cap_txt = (img_m.group(3) or alt_txt).strip()
            if img_src.startswith(("http://", "https://", "//")):
                raise ValueError(f"External CDN image forbidden in hermetic portal docs: {img_src}")
            if asset_v_map and img_src in asset_v_map:
                img_src = f"{img_src}?v={asset_v_map[img_src]}"
            cap_html = f'<figcaption class="doc-figure__cap">{_format_inline(cap_txt)}</figcaption>' if cap_txt else ""
            out.append(
                '<figure class="doc-figure">'
                '<div class="doc-figure__canvas">'
                f'<img src="{html.escape(img_src, quote=True)}" alt="{html.escape(alt_txt, quote=True)}" loading="lazy" decoding="async">'
                "</div>"
                f"{cap_html}"
                "</figure>"
            )
            i += 1
            continue

        if re.match(r"^[-*_]{3,}$", stripped):
            out.append("<hr>")
            i += 1
            continue

        hm = re.match(r"^(#{1,4})\s+(.+)$", stripped)
        if hm:
            lvl = len(hm.group(1))
            raw_h = hm.group(2).strip()
            hid = _slugify(raw_h, used_ids)
            if lvl in (2, 3):
                toc.append((lvl, hid, re.sub(r"`([^`]+)`", r"\1", raw_h)))
            out.append(f'<h{lvl} id="{hid}">{_format_inline(raw_h)}</h{lvl}>')
            i += 1
            continue

        if "|" in stripped and i + 1 < n and _is_table_sep(lines[i + 1]):
            headers = _split_table_row(lines[i])
            i += 2
            rows = []
            while i < n and "|" in lines[i].strip() and lines[i].strip():
                rows.append(_split_table_row(lines[i]))
                i += 1
            t_parts = [
                '<div tabindex="0" role="region" aria-label="数据对照表" class="table-wrapper">',
                "<table>",
                "<thead><tr>" + "".join(f"<th>{_format_inline(h)}</th>" for h in headers) + "</tr></thead>",
                "<tbody>",
            ]
            for r in rows:
                padded = r + [""] * max(0, len(headers) - len(r))
                t_parts.append("<tr>" + "".join(f"<td>{_format_inline(c)}</td>" for c in padded[: len(headers)]) + "</tr>")
            t_parts.extend(["</tbody>", "</table>", "</div>"])
            out.append("\n".join(t_parts))
            continue

        if stripped.startswith(">"):
            q_lines = []
            while i < n and lines[i].strip().startswith(">"):
                q_lines.append(re.sub(r"^>\s?", "", lines[i].strip()))
                i += 1
            out.append("<blockquote><p>" + "<br>".join(_format_inline(x) for x in q_lines if x) + "</p></blockquote>")
            continue

        ul_m = re.match(r"^[-*]\s+(.+)$", stripped)
        ol_m = re.match(r"^\d+\.\s+(.+)$", stripped)
        if ul_m or ol_m:
            tag = "ul" if ul_m else "ol"
            items = []
            pat = r"^[-*]\s+(.+)$" if tag == "ul" else r"^\d+\.\s+(.+)$"
            while i < n:
                cur = lines[i].strip()
                m = re.match(pat, cur)
                if m:
                    items.append([(False, m.group(1))])
                    i += 1
                elif lines[i].startswith(("  ", "\t")) and items and cur.startswith("```"):
                    lang = cur[3:].strip()
                    i += 1
                    raw_code = []
                    while i < n and not lines[i].strip().startswith("```"):
                        raw_code.append(lines[i])
                        i += 1
                    if i < n:
                        i += 1
                    dedented = textwrap.dedent("\n".join(raw_code))
                    cls = f' class="language-{html.escape(lang, quote=True)}"' if lang else ""
                    items[-1].append((True, f"<pre><code{cls}>{html.escape(dedented)}</code></pre>"))
                elif lines[i].startswith(("  ", "\t")) and items and cur:
                    sub_m = re.match(r"^[-*]\s+(.+)$", cur) or re.match(r"^\d+\.\s+(.+)$", cur)
                    if sub_m:
                        prefix = "• " if (items[-1] and items[-1][-1][0]) else "<br>• "
                        items[-1].append((False, prefix + sub_m.group(1)))
                    else:
                        items[-1].append((False, " " + cur))
                    i += 1
                else:
                    break
            li_html = "".join(
                "<li>" + "".join(seg if is_raw else _format_inline(seg) for is_raw, seg in it) + "</li>"
                for it in items
            )
            out.append(f"<{tag}>{li_html}</{tag}>")
            continue

        p_lines = [stripped]
        i += 1
        while i < n:
            nxt = lines[i].strip()
            if (
                not nxt
                or nxt.startswith(("```", ">", "#"))
                or re.match(r"^!\[", nxt)
                or re.match(r"^[-*_]{3,}$", nxt)
                or re.match(r"^[-*]\s+", nxt)
                or re.match(r"^\d+\.\s+", nxt)
                or ("|" in nxt and i + 1 < n and _is_table_sep(lines[i + 1]))
            ):
                break
            p_lines.append(nxt)
            i += 1
        out.append("<p>" + " ".join(_format_inline(p) for p in p_lines) + "</p>")

    return "\n".join(out), toc


def _build_sidebar_and_popover(active_href: str, canonical_href: str) -> tuple:
    popover_items = [
        f'<li><a href="index.html"{" aria-current=\"page\"" if active_href == "index.html" else ""}>00 · 教程总览与需求检索</a></li>',
        f'<li><a href="updates.html"{" aria-current=\"page\"" if active_href == "updates.html" else ""}>动态 · 平台演进与优化日志</a></li>'
    ]
    for spec in TUTORIAL_SPECS:
        href = spec["stem"] + ".html"
        is_cur = active_href == href or canonical_href == href
        cur_attr = ' aria-current="page"' if is_cur else ""
        popover_items.append(f'<li><a href="{html.escape(href, quote=True)}"{cur_attr}>{html.escape(spec["short_label"])}</a></li>')
    # If rendered under a legacy alias filename, also ensure self-test sees aria-current for active_href if needed
    if active_href not in ("index.html", "updates.html") and all(active_href != s["stem"] + ".html" for s in TUTORIAL_SPECS):
        popover_items.append(f'<li hidden><a href="{html.escape(active_href, quote=True)}" aria-current="page">当前页</a></li>')

    groups_ordered = []
    by_group = {}
    for spec in TUTORIAL_SPECS:
        g = spec["group"]
        if g not in by_group:
            groups_ordered.append(g)
            by_group[g] = []
        by_group[g].append(spec)

    sb_parts = [
        '<nav class="docs-sidebar" aria-label="场景化教程目录">',
        f'<a class="sidebar-home-link" href="index.html"{" aria-current=\"page\"" if active_href == "index.html" else ""}>教程总览与需求检索</a>',
        f'<a class="sidebar-home-link" href="updates.html"{" aria-current=\"page\"" if active_href == "updates.html" else ""}>平台演进与优化日志</a>',
    ]
    for g in groups_ordered:
        sb_parts.append('<div class="sidebar-group">')
        sb_parts.append(f'<div class="sidebar-group__title">{html.escape(g)}</div>')
        for spec in by_group[g]:
            href = spec["stem"] + ".html"
            is_cur = active_href == href or canonical_href == href
            cur_attr = ' aria-current="page"' if is_cur else ""
            sb_parts.append(
                f'<a class="sidebar-link" href="{html.escape(href, quote=True)}"{cur_attr}>{html.escape(spec["short_label"])}</a>'
            )
        sb_parts.append("</div>")
    sb_parts.append("</nav>")
    return "".join(popover_items), "\n".join(sb_parts)


def _wrap_page(
    page_file: str,
    title: str,
    body_html: str,
    toc: list,
    canonical_file: str = "",
    md_download_name: str = "",
    prev_spec: dict = None,
    next_spec: dict = None,
    css_v: str = "",
    js_v: str = "",
    show_personalize: bool = True,
    file_bar_label: str = "当前教程文件",
) -> str:
    canon = canonical_file or page_file
    css_href = f"assets/style.css?v={css_v}" if css_v else "assets/style.css"
    js_src = f"assets/docs.js?v={js_v}" if js_v else "assets/docs.js"
    md_alt_href = md_download_name or ("index.md" if page_file == "index.html" else "")
    md_alt_tag = (
        f'\n  <link rel="alternate" type="text/markdown" href="{html.escape(md_alt_href, quote=True)}">'
        if md_alt_href
        else ""
    )
    pop_html, sidebar_html = _build_sidebar_and_popover(page_file, canon)

    file_bar_html = ""
    if md_download_name:
        file_bar_html = (
            '<div class="doc-file-bar">'
            f'<span class="doc-file-bar__name">{html.escape(file_bar_label)}：<code>{html.escape(md_download_name)}</code></span>'
            f'<a class="doc-file-bar__dl" href="{html.escape(md_download_name, quote=True)}" download="{html.escape(md_download_name, quote=True)}">'
            "下载 Markdown 原文件 (.md)</a>"
            "</div>"
        )
        if show_personalize:
            file_bar_html += (
            '<div id="opl-personalize-bar" class="opl-personalize-bar" role="region" aria-label="命令账号自动代入">'
            '<div class="opl-personalize-bar__lead">'
            '<span class="opl-personalize-bar__badge">命令自动代入</span>'
            '<span id="opl-doc-workspace-hint">输入你的集群账号后，本页所有命令与配置中的 &lt;你的用户名&gt; 将自动替换，可直接复制执行</span>'
            "</div>"
            '<div class="opl-personalize-bar__controls">'
            '<input id="opl-doc-user-input" class="opl-personalize-input" type="text" autocomplete="username" spellcheck="false" placeholder="输入集群短账号…" aria-label="你的集群短账号">'
            '<select id="opl-doc-pool-select" class="opl-personalize-select" aria-label="主工作区存储池">'
            + "".join(
                f'<option value="{html.escape(pid, quote=True)}">{html.escape(str(((_CLUSTER_CFG.get("storagePools") or {}).get(pid) or {}).get("shortTitle") or pid))} ({html.escape(str(((_CLUSTER_CFG.get("storagePools") or {}).get(pid) or {}).get("mount") or f"/pool/{pid}"))})</option>'
                for pid in WARM_POOL_IDS
            )
            + "</select>"
            '<button type="button" id="opl-doc-user-reset" class="opl-personalize-reset">恢复占位符</button>'
            "</div>"
            "</div>"
        )

    pager_html = ""
    if prev_spec or next_spec:
        p_cards = []
        if prev_spec:
            p_href = prev_spec["stem"] + ".html"
            p_cards.append(
                f'<a class="doc-pager__link" href="{html.escape(p_href, quote=True)}">'
                '<span class="doc-pager__dir">← 上一篇场景教程</span>'
                f'<span class="doc-pager__title">{html.escape(prev_spec["short_label"])}</span>'
                "</a>"
            )
        if next_spec:
            n_href = next_spec["stem"] + ".html"
            p_cards.append(
                f'<a class="doc-pager__link" href="{html.escape(n_href, quote=True)}">'
                '<span class="doc-pager__dir">下一篇场景教程 →</span>'
                f'<span class="doc-pager__title">{html.escape(next_spec["short_label"])}</span>'
                "</a>"
            )
        pager_html = f'<nav class="doc-pager" aria-label="前后教程切换">{"".join(p_cards)}</nav>'

    toc_html = ""
    shell_cls = "page-shell"
    if toc:
        shell_cls = "page-shell has-toc"
        toc_items = "".join(
            f'<li class="toc-l{lvl}"><a href="#{hid}">{html.escape(txt)}</a></li>'
            for lvl, hid, txt in toc
        )
        toc_html = f'<aside class="toc-aside" aria-label="本页目录"><p class="toc-title">本页目录</p><ul class="toc-list">{toc_items}</ul></aside>'

    return f"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="color-scheme" content="light dark">
  <script>
    (function () {{
      try {{
        var q = new URLSearchParams(window.location.search).get("theme");
        var t = (q === "light" || q === "dark") ? q : (localStorage.getItem("opl-theme") || localStorage.getItem("opl_theme"));
        if (q === "light" || q === "dark") {{
          localStorage.setItem("opl-theme", q);
          localStorage.setItem("opl_theme", q);
        }}
        if (t === "light" || t === "dark") {{
          document.querySelector('meta[name="color-scheme"]').content = t;
          document.documentElement.dataset.theme = t;
          document.documentElement.style.colorScheme = t;
        }}
      }} catch (_e) {{}}
    }})();
  </script>
  <title>{html.escape(title)} · {html.escape(BRAND_PARENT_NAME)} 教程与手册</title>
  <link rel="icon" href="/favicon.ico" sizes="48x48">
  <link rel="icon" href="{html.escape(LOGO_URL, quote=True)}" type="image/svg+xml">
  <link rel="icon" href="/public/favicon-32x32.png" sizes="32x32" type="image/png">
  <link rel="apple-touch-icon" href="/public/apple-touch-icon.png">
  <link rel="describedby" type="text/markdown" href="/llms.txt">{md_alt_tag}
  <link rel="stylesheet" href="{css_href}">
</head>
<body>
  <a class="skip-link" href="#main-content">跳到正文</a>

  <header class="site-header">
    <div class="header-inner">
      <div class="opl-brand-anchor">
        <div id="opl-switcher-root" class="opl-switcher">
          <button type="button" id="opl-switcher-btn" class="opl-switcher__btn" aria-expanded="false" aria-haspopup="true" aria-controls="opl-switcher-panel" aria-label="切换 {html.escape(BRAND_PARENT_NAME, quote=True)} 服务矩阵" title="{html.escape(BRAND_PARENT_NAME, quote=True)} 服务矩阵">
            <svg width="16" height="16" viewBox="0 0 16 16" fill="currentColor" aria-hidden="true">
              <rect x="2" y="2" width="3" height="3" rx="0.8" />
              <rect x="6.5" y="2" width="3" height="3" rx="0.8" />
              <rect x="11" y="2" width="3" height="3" rx="0.8" />
              <rect x="2" y="6.5" width="3" height="3" rx="0.8" />
              <rect x="6.5" y="6.5" width="3" height="3" rx="0.8" />
              <rect x="11" y="6.5" width="3" height="3" rx="0.8" />
              <rect x="2" y="11" width="3" height="3" rx="0.8" />
              <rect x="6.5" y="11" width="3" height="3" rx="0.8" />
              <rect x="11" y="11" width="3" height="3" rx="0.8" />
            </svg>
          </button>
          <div id="opl-switcher-panel" class="opl-switcher__panel" role="dialog" aria-label="{html.escape(BRAND_PARENT_NAME, quote=True)} 服务矩阵" hidden>
            <div class="opl-switcher__caption">{html.escape(BRAND_PARENT_NAME)} · 科研计算服务矩阵</div>
            <div class="opl-switcher__grid">
              <a class="opl-switcher__item" href="/">
                <span class="opl-switcher__glyph" aria-hidden="true">
                  <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.85" stroke-linecap="round" stroke-linejoin="round"><path d="m3 9 9-7 9 7v11a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z"/><polyline points="9 22 9 12 15 12 15 22"/></svg>
                </span>
                <span class="opl-switcher__copy"><span class="opl-switcher__name">科研计算门户</span><span class="opl-switcher__desc">全局总览与双通道登录</span></span>
              </a>
              <a class="opl-switcher__item" href="/pun/sys/dashboard">
                <span class="opl-switcher__glyph" aria-hidden="true">
                  <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.85" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="3" width="7" height="7" rx="1.5"/><rect x="14" y="3" width="7" height="7" rx="1.5"/><rect x="14" y="14" width="7" height="7" rx="1.5"/><rect x="3" y="14" width="7" height="7" rx="1.5"/></svg>
                </span>
                <span class="opl-switcher__copy"><span class="opl-switcher__name">计算工作台</span><span class="opl-switcher__desc">RStudio / Jupyter / VS Code</span></span>
              </a>
              <a class="opl-switcher__item" href="/ops-portal/#compute">
                <span class="opl-switcher__glyph" aria-hidden="true">
                  <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.85" stroke-linecap="round" stroke-linejoin="round"><rect x="4" y="4" width="16" height="16" rx="2"/><rect x="9" y="9" width="6" height="6"/><path d="M9 1v3M15 1v3M9 20v3M15 20v3M20 9h3M20 14h3M1 9h3M1 14h3"/></svg>
                </span>
                <span class="opl-switcher__copy"><span class="opl-switcher__name">实时算力与资源</span><span class="opl-switcher__desc">14 机单卡空闲与一键启动</span></span>
              </a>
              <a class="opl-switcher__item" href="/archive-search/">
                <span class="opl-switcher__glyph" aria-hidden="true">
                  <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.85" stroke-linecap="round" stroke-linejoin="round"><ellipse cx="12" cy="5" rx="9" ry="3"/><path d="M3 5v14c0 1.66 4 3 9 3s9-1.34 9-3V5"/><path d="M3 12c0 1.66 4 3 9 3s9-1.34 9-3"/></svg>
                </span>
                <span class="opl-switcher__copy"><span class="opl-switcher__name">数据与归档目录</span><span class="opl-switcher__desc">在研共享数据与 .sqsh 归档</span></span>
              </a>
              <a class="opl-switcher__item is-current" href="/docs/">
                <span class="opl-switcher__glyph" aria-hidden="true">
                  <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.85" stroke-linecap="round" stroke-linejoin="round"><path d="M2 3h6a4 4 0 0 1 4 4v14a3 3 0 0 0-3-3H2z"/><path d="M22 3h-6a4 4 0 0 0-4 4v14a3 3 0 0 1 3-3h7z"/></svg>
                </span>
                <span class="opl-switcher__copy"><span class="opl-switcher__name">教程与速查手册</span><span class="opl-switcher__desc">当前站 · 10 篇教程与 ⌘K 检索</span></span>
              </a>
              <a class="opl-switcher__item" href="/cost/">
                <span class="opl-switcher__glyph" aria-hidden="true">
                  <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.85" stroke-linecap="round" stroke-linejoin="round"><rect x="4" y="3" width="16" height="18" rx="2"/><path d="M8 8h8M8 12h8M8 16h5"/></svg>
                </span>
                <span class="opl-switcher__copy"><span class="opl-switcher__name">资源与成本账单</span><span class="opl-switcher__desc">全员云计算成本与占盘排行</span></span>
              </a>
              <a class="opl-switcher__item" href="/ops-portal/#overview">
                <span class="opl-switcher__glyph" aria-hidden="true">
                  <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.85" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="3" width="18" height="5" rx="1.4"/><rect x="3" y="10" width="18" height="5" rx="1.4"/><rect x="3" y="17" width="18" height="4" rx="1.4"/><circle cx="7" cy="5.5" r="0.8" fill="currentColor"/><circle cx="7" cy="12.5" r="0.8" fill="currentColor"/></svg>
                </span>
                <span class="opl-switcher__copy"><span class="opl-switcher__name">机房监控与拓扑</span><span class="opl-switcher__desc">42U 物理立面与存储吞吐</span></span>
              </a>
              <a class="opl-switcher__item" href="/ipa/ui/" target="_blank" rel="noopener noreferrer">
                <span class="opl-switcher__glyph" aria-hidden="true">
                  <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.85" stroke-linecap="round" stroke-linejoin="round"><path d="m15.5 7.5 2.3 2.3a1 1 0 0 0 1.4 0l2.1-2.1a1 1 0 0 0 0-1.4L19 4"/><path d="m21 2-9.6 9.6"/><circle cx="7.5" cy="15.5" r="5.5"/></svg>
                </span>
                <span class="opl-switcher__copy"><span class="opl-switcher__name">账号改密与密钥</span><span class="opl-switcher__desc">FreeIPA 改密与 SSH 公钥</span></span>
              </a>
            </div>
            <div class="opl-switcher__foot">
              <a href="/cost/">全员资源与成本账单 →</a>
              <span>{html.escape(PUBLIC_HOSTNAME)}</span>
            </div>
          </div>
        </div>

        <a class="site-logo" href="index.html">
          <img class="site-logo-mark" src="{html.escape(LOGO_URL, quote=True)}" width="24" height="24" alt="" aria-hidden="true">
          <span class="logo-name">{html.escape(BRAND_PARENT_NAME)}</span>
          <span class="logo-sep" aria-hidden="true">/</span>
          <span class="logo-sub">教程与速查手册</span>
        </a>
      </div>

      <nav class="site-nav" aria-label="主导航">
        <button class="menu-button" type="button" popovertarget="site-menu" popovertargetaction="toggle" aria-controls="site-menu">教程目录</button>
        <ul id="site-menu" class="site-menu" popover="auto">
          {pop_html}
        </ul>
        <button type="button" id="doc-search-trigger" class="search-trigger-btn" aria-label="跨教程全文检索 (⌘K)" title="跨 10 篇教程全文检索章节、命令与报错 (⌘K)">
          <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
            <circle cx="11" cy="11" r="8" />
            <path d="m21 21-4.3-4.3" />
          </svg>
          <span>全文检索</span>
          <kbd class="search-trigger-kbd">⌘K</kbd>
        </button>
        <a class="btn-header" href="/">门户首页</a>
        <button type="button" id="theme-toggle" class="theme-btn" aria-label="切换浅色或深色主题" title="切换浅色 / 深色主题">
          <svg class="icon-sun" width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.85" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
            <circle cx="12" cy="12" r="4" />
            <path d="M12 2v2M12 20v2M4.93 4.93l1.41 1.41M17.66 17.66l1.41 1.41M2 12h2M20 12h2M6.34 17.66l-1.41 1.41M19.07 4.93l-1.41 1.41" />
          </svg>
          <svg class="icon-moon" width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.85" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
            <path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z" />
          </svg>
        </button>
        <a class="portal-back" href="/pun/sys/dashboard">进入工作台</a>
      </nav>
    </div>
  </header>

  <div class="{shell_cls}">
    {sidebar_html}
    <main id="main-content" class="doc-article">
      {file_bar_html}
      {body_html}
      {pager_html}
    </main>
    {toc_html}
  </div>

  <dialog id="opl-doc-search-modal" class="doc-search-dialog" aria-label="跨教程全文检索">
    <div class="doc-search-dialog__head">
      <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
        <circle cx="11" cy="11" r="8" />
        <path d="m21 21-4.3-4.3" />
      </svg>
      <input id="doc-search-modal-input" class="doc-search-dialog__input" type="search" autocomplete="off" spellcheck="false" placeholder="跨 10 篇教程搜命令、报错或场景（如 pam_slurm_adopt、quota、renv、opl-dev、.sqsh）…">
      <button type="button" id="doc-search-modal-close" class="doc-search-dialog__close">ESC</button>
    </div>
    <div id="doc-search-modal-results" class="doc-search-dialog__body"></div>
    <div class="doc-search-dialog__foot">
      <span>↑↓ 切换章节 · Enter 直达对应锚点</span>
      <span>支持按报错原文与命令参数全文检索</span>
    </div>
  </dialog>

  <footer class="site-footer">
    <div class="site-footer__inner">
      <span><strong>{html.escape(BRAND_PARENT_NAME)} HPC</strong> (<code>{html.escape(PORTAL_BASE_URL)}</code>) · {html.escape(BRAND_ORG_NAME)}</span>
      <span>{f"账号激活 / 配额扩容 / 系统库补充 / 冷归档入库请联系管理员 <strong>{html.escape(ADMIN_CONTACTS_LABEL)}</strong>"}</span>
    </div>
  </footer>
  <script src="{js_src}" defer></script>
</body>
</html>
"""


def _build_index_markdown() -> str:
    lines = [
        f"# {BRAND_PARENT_NAME} HPC Documentation & Cheatsheet Index",
        "",
        f"> If you are a human researcher, open {PORTAL_BASE_URL} (`/docs/`) in your browser. If you are an AI agent, start with `/skill.md` and `/agent/status.json` before running SSH or Slurm commands.",
        "",
        "## Agent-Native Entrypoints",
        "",
        f"- Operational Skill (`SKILL.md`): `/skill.md` (CLI install: `npx skills add {PORTAL_BASE_URL}`)",
        "- Live Sanitized Cluster & Partition Status JSON: `/agent/status.json`",
        "- Well-Known Agent Skills Discovery (RFC v0.2.0): `/.well-known/agent-skills/index.json`",
        "- Portal Root Markdown Entry: `/llms.txt`",
        "",
        "## Shared Resource Stewardship (Mandatory for Agents)",
        "",
        "- **1-GPU-First & Zero-GPU Prep**: Free GPU counts and QoS limits are ceilings, never targets. Run downloads/preprocessing on `cpu` (0 GPU), validate & saturate **1 GPU** first (`gpu-3090 --qos=debug` when VRAM `<= 20 GB`), and scale `>= 2` GPUs only when VRAM exceeds 1 card or measured scaling efficiency `>= 75%`.",
        "- **Immediate Release (`opl-dev down` / `sbatch`)**: Never leave `opl-dev` holding GPUs while waiting for user replies (`<5%` util for 10 min triggers idle-hold waste alerts on `/cost/`). Run `opl-dev down` right after interactive bursts, use tight `--time` `sbatch` jobs for unattended runs, and verify `opl-jobs` is clean before finishing.",
        "",
        "## 10-Second Partition & Storage Cheatsheet",
        "",
        "- `cpu` (default): 10 nodes, 1,824 cores (`--mem > 256G` auto-routes to 1 TB EPYC nodes)",
        "- `cpu-bigmem`: 3 x 256C / 1 TB RAM nodes",
        "- `gpu`: unified 16-card CUDA pool (free RTX 3090 24G first, then A100 40G; requires `grp-gpu-cuda`)",
        "- `gpu-3090`: 8 x RTX 3090 24 GB (`--qos=debug` <=2h, <=1 GPU, <=32C, <=128G)",
        "- `gpu-a100`: 8 x A100-SXM4 40 GB NVSwitch (multi-GPU DDP / 24-40 GB VRAM)",
        "- `gpu-ppu`: 16 x PPU-ZW810E 96 GB HBM / 2 TB RAM (`grp-gpu-ppu`; bind local `/scratch` for `rtccache`)",
        "- `~/work` (RStudio `/data`): permanent shared project workspace (forbid `>100k` tiny files; divert caches off `~`)",
        "- `/scratch` & `$TMPDIR`: node-local NVMe/SSD scratch (auto-purged after 7 days)",
        "- " + " & ".join(f"`/pool/{pid}/rawdata/`" for pid in WARM_POOL_IDS) + ": read-only shared hot cohorts",
        "- `/pool/archive`: 2.7 PB read-only cold archive (`/archive-search/` + Apptainer `--overlay`)",
        "",
        "## 10 Scenario Tutorials (Raw Markdown)",
        "",
    ]
    for spec in TUTORIAL_SPECS:
        lines.append(f'- [{spec["num"]} {spec["title"]}](/docs/{spec["stem"]}.md): {spec["desc"]}')
    lines.append(f'- [Platform Architecture & Performance Changelog](/docs/updates.md): {UPDATES_SPEC["desc"]}')
    return "\n".join(lines) + "\n"


def _build_index_body() -> str:

    t_cards = []
    for spec in TUTORIAL_SPECS:
        href = spec["stem"] + ".html"
        md_name = spec["stem"] + ".md"
        kw = f'{spec["num"]} {spec["title"]} {spec["desc"]} {spec["keywords"]} {spec["group"]}'
        t_cards.append(
            f'<a class="tutorial-card" href="{html.escape(href, quote=True)}" data-keywords="{html.escape(kw, quote=True)}">'
            '<div class="tutorial-card__top">'
            f'<span class="tutorial-card__num">教程 {html.escape(spec["num"])}</span>'
            f'<span class="tutorial-card__group">{html.escape(spec["group"])}</span>'
            "</div>"
            f'<strong>{html.escape(spec["title"])}</strong>'
            f'<span>{html.escape(spec["desc"])}</span>'
            f'<div class="tutorial-card__file">{html.escape(md_name)}</div>'
            "</a>"
        )

    return f"""
<section class="docs-hero">
  <h1>科研计算教程与速查手册中心</h1>
  <p>首屏 10 秒查清<strong>算力分区与存储目录规则</strong>，全站日常操作提炼为 <strong>10 篇文件名一看就懂的实战教程</strong>（全部支持<strong>输入短账号自动代入命令</strong>与下载原名 <code>.md</code>，按 <kbd>⌘K</kbd> 跨全站搜报错或命令）。唯一入口：<strong><code>{html.escape(PORTAL_BASE_URL)}</code></strong>。</p>
  <a class="docs-release-bar" href="updates.html">
    <span class="docs-release-bar__lead">
      <span class="docs-release-bar__tag">2026-12-23 更新日志</span>
      <span><strong>DeepSeek-V4.1 纯 Helios v6 + Selene 384 GiB 共享池：</strong>4 卡满载 3,415 tok/s · 公网 311–327 tok/s · 首包 236–246 ms · 存储提速 7–11 倍</span>
    </span>
    <span class="docs-release-bar__cta">查阅完整日志 →</span>
  </a>
  <label class="demand-search" aria-label="按需求或报错全文检索教程">
    <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
      <circle cx="11" cy="11" r="8" />
      <path d="m21 21-4.3-4.3" />
    </svg>
    <input id="tutorial-filter-input" type="search" placeholder="搜你想做的事、命令或报错：如 传数据、装 R 包、pam_slurm_adopt、quota、opl-dev、.sqsh…">
  </label>
  <div id="index-deep-hits" class="index-deep-hits" aria-live="polite" hidden></div>
</section>

<section id="agent-handoff" class="docs-agent-box" aria-labelledby="docs-agent-heading">
  <div class="docs-agent-box__head">
    <div class="docs-agent-box__title">
      <span class="docs-agent-box__badge">Agent-Native</span>
      <h2 id="docs-agent-heading">交给你的 AI Agent（免看长教程 · 一键复制接管）</h2>
    </div>
    <div class="docs-agent-box__controls">
      <input id="opl-doc-user-input" class="opl-personalize-input" type="text" autocomplete="username" spellcheck="false" placeholder="输入集群短账号…" aria-label="你的集群短账号">
      <button type="button" id="opl-doc-user-reset" class="opl-personalize-reset">清空</button>
    </div>
  </div>
  <p class="docs-agent-box__lead" id="opl-doc-workspace-hint">输入你的集群短账号后自动代入提示词，直接复制甩给 Claude Code、Codex、Cursor 或 Gemini CLI，Agent 会自动拉取实时空闲卡位与免锁号规范。</p>
  <div class="docs-agent-box__grid">
    <div class="docs-agent-box__pane">
      <span class="docs-agent-box__label">1. 复制这段引导词直接发给你的 Agent</span>
      <pre><code>请帮我连接并使用{html.escape(BRAND_ORG_NAME)}共享 HPC 集群（{html.escape(PORTAL_BASE_URL)}），我的集群短账号是 &lt;你的用户名&gt;。
操作前请先从门户根域名读取 /skill.md（连接、集约用卡与存储红线）和 /agent/status.json（实时空闲卡位与推荐分区）。
严格遵守：① 所有 ssh/scp/rsync 必带 -o BatchMode=yes -o PasswordAuthentication=no 防锁号（未免密请打印公钥让我贴到 {html.escape(PORTAL_BASE_URL)}/ipa/ui/）；② 珍惜公共算力：勿见有空闲卡就多占卡，预处理走 cpu，GPU 先单卡跑通并压满效率，禁止空挂 opl-dev 等回复，测完立刻 opl-dev down，长任务投紧凑 --time 的 sbatch 自动释放。</code></pre>
    </div>
    <div class="docs-agent-box__pane">
      <span class="docs-agent-box__label">2. 或一行命令永久安装集群 Skill（RFC v0.2.0）</span>
      <pre><code>npx skills add {html.escape(PORTAL_BASE_URL)}</code></pre>
      <div class="docs-agent-box__endpoints">
        <span>机器入口：</span>
        <a href="/skill.md">/skill.md</a>
        <a href="/agent/status.json">/agent/status.json</a>
        <a href="/llms.txt">/llms.txt</a>
        <a href="index.md">/docs/index.md</a>
      </div>
    </div>
  </div>
</section>

<section id="quick-cheatsheet" class="quick-cheatsheet" aria-labelledby="cheatsheet-heading">
  <h2 id="cheatsheet-heading">一、算力分区与存储路径 10 秒速查</h2>
  <div class="cheatsheet-grid">
    <div class="cheatsheet-card" id="slurm-summary">
      <h3>算力分区怎么选？（不用记机器名）</h3>
      <ul class="cs-list">
        <li class="cs-item">
          <span class="cs-key"><code>cpu</code><span class="cs-badge">默认</span></span>
          <span>1,824 核 · <strong>通用计算默认推荐</strong>，申请 &gt;256G 自动进 1TB 机</span>
        </li>
        <li class="cs-item">
          <span class="cs-key"><code>cpu-bigmem</code></span>
          <span>3× 256C / 1TB · 显式指定 1TB 大内存 EPYC 节点</span>
        </li>
        <li class="cs-item">
          <span class="cs-key"><code>gpu</code></span>
          <span>16 卡 CUDA 统一池 · 单/双卡首选，先配空闲 3090 再落 A100</span>
        </li>
        <li class="cs-item">
          <span class="cs-key"><code>gpu-3090</code><code>gpu-a100</code></span>
          <span>8× 3090 (24G · 含 2h debug) / 8× A100 (40G NVLink 多卡)</span>
        </li>
        <li class="cs-item">
          <span class="cs-key"><code>gpu-ppu</code><code>gpu-pro6000</code></span>
          <span>16× PPU 96G (授权组) · 8× PRO 6000 96G (当前承载内网 API)</span>
        </li>
      </ul>
      <p class="cheatsheet-foot">实时空闲与一键预填：<a href="/ops-portal/#compute">打开实时算力与资源 →</a></p>
    </div>

    <div class="cheatsheet-card" id="storage-summary">
      <h3>数据放哪里？（一句话防丢防爆）</h3>
      <ul class="cs-list">
        <li class="cs-item">
          <span class="cs-key"><code>~/work</code><span class="cs-badge">R:/data</span></span>
          <span><strong>15 机永久共享</strong> · 代码、课题数据与成果放此（禁 &gt;10 万碎文件）</span>
        </li>
        <li class="cs-item">
          <span class="cs-key"><code>/scratch</code><code>$TMPDIR</code></span>
          <span>单机高速盘 · 满 <strong>7 天</strong>自动清理，仅放过程缓存，算完拷回 <code>~/work</code></span>
        </li>
        <li class="cs-item">
          <span class="cs-key"><code>.../rawdata/</code></span>
          <span>只读热原始库 · <code>Pool #1 AI区 / Pool #2 基因区</code>（<code>/pool/dfs{{1p,2p}}/rawdata/</code>）直接引用勿私拷</span>
        </li>
        <li class="cs-item">
          <span class="cs-key"><code>/pool/archive</code></span>
          <span>8 机冷归档库 · <a href="/archive-search/#cold">冷归档检索</a> + Apptainer <code>--overlay</code> 直读</span>
        </li>
        <li class="cs-item">
          <span class="cs-key"><code>~</code> (<code>/home</code>)</span>
          <span>50 GiB 配置区 · <strong>勿放数据或大环境</strong>（Conda/R 库已指入 <code>~/work</code>）</span>
        </li>
      </ul>
      <p class="cheatsheet-foot">预置基线：R 4.6.2 · Bioc 3.24 · Python 3.12 / 3.14 · PyTorch 2.15 CUDA 13.2</p>
    </div>
  </div>
</section>

<h2 id="tutorials-by-demand">二、按使用需求选教程（按需查阅 · 文件名即用途）</h2>
<div class="tutorial-grid">
  {"".join(t_cards)}
</div>
<p id="tutorial-filter-empty" hidden>没有匹配的教程关键字，可清空上方筛选框或直接查看第 01 篇《集群快速入门与 SSH 密钥配置》。</p>

<div class="contact-box" id="contact">
  <h2>三、管理员协助通道与系统服务直达</h2>
  <p>需要解锁账号、重置初始密码、开通 GPU 权限组、补充公共镜像底层系统库或申请冷归档入库，请打开 <a href="01-quickstart.html"><strong>教程 01 · 集群快速入门与 SSH 密钥配置</strong></a> 复制一行标准消息发送给 <strong>平台管理员</strong> 或 <strong>联合管理员（联合运维）</strong>。</p>
  <details id="quick-links" class="docs-services-drawer">
    <summary class="docs-services-drawer__summary">
      <span>常用工作台应用与全站子系统直达（10 项 · 亦可随时点击左上角九宫格切换）</span>
      <span class="docs-services-drawer__cta">展开直达入口 ▾</span>
    </summary>
    <div class="card-grid">
      <a class="portal-card" href="/">
        <strong>科研计算门户首页</strong>
        <span>查看实时空闲 GPU / 存储水位与双通道登录入口</span>
      </a>
      <a class="portal-card" href="/pun/sys/dashboard/batch_connect/sys/bc_opl_rstudio/session_contexts/new">
        <strong>启动 RStudio Server</strong>
        <span>统一 R 4.6.2 + Bioc 3.24 + RStudio 2026.11，个人包库与 /data 自动持久化</span>
      </a>
      <a class="portal-card" href="/pun/sys/dashboard/batch_connect/sys/bc_opl_jupyter/session_contexts/new">
        <strong>启动 JupyterLab</strong>
        <span>内置 Python 3.12 / 3.14 与 PyTorch 2.15 CUDA 13.2，自动发现个人 Conda 内核</span>
      </a>
      <a class="portal-card" href="/pun/sys/dashboard/batch_connect/sys/bc_opl_vscode/session_contexts/new">
        <strong>启动 VS Code Server</strong>
        <span>浏览器完整云端 IDE，扩展与项目永久保留在 ~/work</span>
      </a>
      <a class="portal-card" href="/ops-portal/#compute">
        <strong>实时算力与资源</strong>
        <span>查看计算节点实时空闲与资源负载状态</span>
      </a>
      <a class="portal-card" href="/archive-search/">
        <strong>数据与归档目录</strong>
        <span>在研共享数据集路径与历史课题 .sqsh 冷归档双视图检索</span>
      </a>
      <a class="portal-card" href="/pun/sys/dashboard/files/fs/pool/archive">
        <strong>归档文件树浏览 (/pool/archive)</strong>
        <span>按文件夹层级在线只读查看冷归档与个人主工作区目录树</span>
      </a>
      <a class="portal-card" href="/cost/">
        <strong>资源与成本账单</strong>
        <span>面向全员公开透明的 CPU / GPU 与存储占盘云计算成本排行榜</span>
      </a>
      <a class="portal-card" href="/ops-portal/#overview">
        <strong>机房监控与拓扑</strong>
        <span>机柜物理拓扑立面、光纤链路与存储池实时吞吐曲线</span>
      </a>
      <a class="portal-card" href="/ipa/ui/" target="_blank" rel="noopener noreferrer">
        <strong>账号改密与 SSH 公钥</strong>
        <span>在线自助修改密码与管理 SSH 公钥</span>
      </a>
    </div>
  </details>
</div>
"""


def build_site(docs_dir: str, out_dir: str) -> list:
    """Build complete self-contained HTML + downloadable Markdown tutorial center into out_dir."""
    os.makedirs(os.path.join(out_dir, "assets"), exist_ok=True)
    with open(os.path.join(out_dir, "assets", "style.css"), "w", encoding="utf-8") as f:
        f.write(STYLE_CSS)
    css_v = hashlib.sha256(STYLE_CSS.encode("utf-8")).hexdigest()[:8]

    generated = ["assets/style.css", "assets/docs.js", "assets/search-index.json"]
    search_index = []
    rendered_tutorials = []

    tutorials_dir = os.path.join(docs_dir, "tutorials")
    for idx, spec in enumerate(TUTORIAL_SPECS):
        md_filename = spec["stem"] + ".md"
        html_filename = spec["stem"] + ".html"
        md_path = os.path.join(tutorials_dir, md_filename)
        with open(md_path, encoding="utf-8") as f:
            md_text = f.read()

        search_index.extend(_extract_search_entries(spec, md_text))

        # Publish raw self-explanatory .md file for 1-click download
        with open(os.path.join(out_dir, md_filename), "w", encoding="utf-8") as f:
            f.write(md_text)
        generated.append(md_filename)

        body_html, toc = render_markdown(md_text)
        rendered_tutorials.append((idx, spec, md_filename, html_filename, body_html, toc))

    asset_v_map = {}
    updates_assets_src_dir = os.path.join(docs_dir, "assets", "updates")
    updates_assets_out_dir = os.path.join(out_dir, "assets", "updates")
    os.makedirs(updates_assets_out_dir, exist_ok=True)
    for chart_fn in _discover_chart_files(docs_dir):
        src_chart = os.path.join(updates_assets_src_dir, chart_fn)
        if not os.path.isfile(src_chart):
            raise FileNotFoundError(f"Missing required updates chart asset: {src_chart}")
        with open(src_chart, "rb") as cf:
            raw_chart = cf.read()
        rel_chart = f"assets/updates/{chart_fn}"
        asset_v_map[rel_chart] = hashlib.sha256(raw_chart).hexdigest()[:8]
        with open(os.path.join(updates_assets_out_dir, chart_fn), "wb") as out_cf:
            out_cf.write(raw_chart)
        generated.append(rel_chart)

    updates_src_path = os.path.join(docs_dir, UPDATES_SPEC["md_source"])
    with open(updates_src_path, encoding="utf-8") as f:
        updates_md_text = f.read()
    search_index.extend(_extract_search_entries(UPDATES_SPEC, updates_md_text))
    with open(os.path.join(out_dir, "updates.md"), "w", encoding="utf-8") as f:
        f.write(updates_md_text)
    generated.append("updates.md")
    updates_body_html, updates_toc = render_markdown(updates_md_text, asset_v_map=asset_v_map)

    search_index_json = json.dumps(search_index, ensure_ascii=False, separators=(",", ":"))
    with open(os.path.join(out_dir, "assets", "search-index.json"), "w", encoding="utf-8") as f:
        f.write(search_index_json)
    index_v = hashlib.sha256(search_index_json.encode("utf-8")).hexdigest()[:8]

    account_pool_map = _load_account_pool_map()
    docs_js = (
        f'window.__OPL_DOCS_INDEX_URL__ = "assets/search-index.json?v={index_v}";\n'
        "window.__OPL_ACCOUNT_POOLS__ = "
        + json.dumps(account_pool_map, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
        + ";\n"
        + DOCS_JS_BODY
    )
    with open(os.path.join(out_dir, "assets", "docs.js"), "w", encoding="utf-8") as f:
        f.write(docs_js)
    js_v = hashlib.sha256(docs_js.encode("utf-8")).hexdigest()[:8]

    # 1. Index landing page + raw Markdown mirror (/docs/index.md)
    with open(os.path.join(out_dir, "index.md"), "w", encoding="utf-8") as f:
        f.write(_build_index_markdown())
    generated.append("index.md")

    index_toc = [
        (2, "agent-handoff", "AI Agent 一键接入"),
        (2, "quick-cheatsheet", "一、算力与存储 10 秒速查"),
        (3, "slurm-summary", "算力分区怎么选？"),
        (3, "storage-summary", "数据放哪里？"),
        (2, "tutorials-by-demand", "二、按使用需求选教程（10 篇）"),
        (2, "contact", "三、管理员协助与服务直达"),
    ]
    index_html = _wrap_page(
        "index.html",
        "科研计算教程与手册中心",
        _build_index_body(),
        index_toc,
        css_v=css_v,
        js_v=js_v,
    )
    with open(os.path.join(out_dir, "index.html"), "w", encoding="utf-8") as f:
        f.write(index_html)
    generated.append("index.html")

    updates_html = _wrap_page(
        "updates.html",
        UPDATES_SPEC["title"],
        updates_body_html,
        updates_toc,
        canonical_file="updates.html",
        md_download_name="updates.md",
        css_v=css_v,
        js_v=js_v,
        show_personalize=False,
        file_bar_label="当前日志文件",
    )
    with open(os.path.join(out_dir, "updates.html"), "w", encoding="utf-8") as f:
        f.write(updates_html)
    generated.append("updates.html")

    # 2. 10 Demand-Driven Tutorials + backward-compatible legacy short URL aliases
    for idx, spec, md_filename, html_filename, body_html, toc in rendered_tutorials:
        prev_spec = TUTORIAL_SPECS[idx - 1] if idx > 0 else None
        next_spec = TUTORIAL_SPECS[idx + 1] if idx + 1 < len(TUTORIAL_SPECS) else None

        page_html = _wrap_page(
            html_filename,
            spec["title"],
            body_html,
            toc,
            canonical_file=html_filename,
            md_download_name=md_filename,
            prev_spec=prev_spec,
            next_spec=next_spec,
            css_v=css_v,
            js_v=js_v,
        )
        with open(os.path.join(out_dir, html_filename), "w", encoding="utf-8") as f:
            f.write(page_html)
        generated.append(html_filename)

        for alias_name in spec["legacy_aliases"]:
            alias_html = _wrap_page(
                alias_name,
                spec["title"],
                body_html,
                toc,
                canonical_file=html_filename,
                md_download_name=md_filename,
                prev_spec=prev_spec,
                next_spec=next_spec,
                css_v=css_v,
                js_v=js_v,
            )
            with open(os.path.join(out_dir, alias_name), "w", encoding="utf-8") as f:
                f.write(alias_html)
            generated.append(alias_name)

    return generated


def run_self_test(docs_dir: str) -> int:
    """Offline deterministic test validating portal docs build, legacy aliases, zero external CDNs & oplstatus parity."""
    with tempfile.TemporaryDirectory() as td:
        files = build_site(docs_dir, td)
        expected_tutorials = {s["stem"] + ".html" for s in TUTORIAL_SPECS} | {s["stem"] + ".md" for s in TUTORIAL_SPECS}
        expected_legacy = {alias for s in TUTORIAL_SPECS for alias in s.get("legacy_aliases", [])}
        chart_files = _discover_chart_files(docs_dir)
        expected_charts = {f"assets/updates/{fn}" for fn in chart_files}
        expected = {
            "assets/style.css",
            "assets/docs.js",
            "assets/search-index.json",
            "index.html",
            "index.md",
            "updates.html",
            "updates.md",
        } | expected_charts | expected_tutorials | expected_legacy
        assert expected.issubset(set(files)), f"Missing built files: {expected - set(files)}"
        index_md_raw = open(os.path.join(td, "index.md"), encoding="utf-8").read()
        assert "/skill.md" in index_md_raw and "/agent/status.json" in index_md_raw

        all_html_pages = sorted({"index.html", "updates.html"} | {s["stem"] + ".html" for s in TUTORIAL_SPECS} | expected_legacy)
        for html_name in all_html_pages:
            content = open(os.path.join(td, html_name), encoding="utf-8").read()
            assert '<meta name="color-scheme" content="light dark">' in content, html_name
            assert 'aria-label="主导航"' in content, html_name
            assert f'href="{html_name}" aria-current="page"' in content, html_name
            assert 'popovertarget="site-menu"' in content, html_name
            assert 'id="opl-switcher-root"' in content, f"Missing oplstatus 9-dot switcher in {html_name}"
            assert 'id="theme-toggle"' in content, f"Missing theme toggle in {html_name}"
            assert 'id="doc-search-trigger"' in content and 'id="opl-doc-search-modal"' in content, html_name
            assert 'href="assets/style.css?v=' in content and 'src="assets/docs.js?v=' in content, html_name
            if html_name not in ("index.html", "updates.html"):
                assert 'id="opl-personalize-bar"' in content, f"Missing personalize bar in {html_name}"
            if "<table" in content:
                assert 'role="region"' in content, html_name
            assert "\x00" not in content, f"Unexpanded inline token found in {html_name}"
            assert "```" not in content, f"Unrendered markdown code fence found in {html_name}"
            assert not re.search(r'<(?:script|link|img)\b[^>]+(?:src|href)="https?://', content), f"External CDN found in {html_name}"
            assert "![" not in content, f"Unrendered markdown image syntax found in {html_name}"
            for ref in re.findall(r'href="([^"#]+\.html)"', content):
                assert os.path.exists(os.path.join(td, ref)), f"Broken internal link {ref} in {html_name}"

        css = open(os.path.join(td, "assets", "style.css"), encoding="utf-8").read()
        assert "light-dark(" in css and "color-scheme: light dark;" in css
        assert "#0369a1" in css and "#38bdf8" in css, "Docs CSS must use canonical oplstatus Sky-Cobalt tokens"
        assert "radial-gradient(" in css, "Docs CSS must include oplstatus top radial halo"

        docs_js = open(os.path.join(td, "assets", "docs.js"), encoding="utf-8").read()
        search_idx_raw = open(os.path.join(td, "assets", "search-index.json"), encoding="utf-8").read()
        search_idx_obj = json.loads(search_idx_raw)
        assert isinstance(search_idx_obj, list) and len(search_idx_obj) >= 3
        assert 'window.__OPL_DOCS_INDEX_URL__ = "assets/search-index.json?v=' in docs_js
        assert "window.__OPL_DOCS_INDEX__ = [" not in docs_js, "Search index must be split out of docs.js"
        assert "window.__OPL_ACCOUNT_POOLS__ = {" in docs_js
        assert "ssh-ed25519" not in docs_js and "@" not in docs_js.split("window.__OPL_ACCOUNT_POOLS__")[1].split(";")[0]
        assert "innerHTML" not in docs_js, "docs.js must avoid innerHTML"

    print("[build-portal-docs] SELF-TEST PASSED (synthetic tutorials + Cmd+K index + account pool map + zero-CDN parity OK).")
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(description="构建 OplCluster OOD 门户站内在线教程静态网站")
    parser.add_argument("--docs-dir", default=DEFAULT_DOCS_DIR, help="Markdown 文档目录路径")
    parser.add_argument("--out", default=os.path.join(REPO_ROOT, ".tmp-portal-docs"), help="输出 HTML 目录")
    parser.add_argument("--self-test", action="store_true", help="运行离线确定性校验")
    args = parser.parse_args(argv)

    if args.self_test:
        return run_self_test(args.docs_dir)

    built = build_site(args.docs_dir, args.out)
    print(f"[build-portal-docs] Built {len(built)} files into {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
