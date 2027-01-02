#!/usr/bin/env python3
"""OplCluster 中文多通道告警桥接器 + 定向成员邮件通知 + 活跃登录横幅 + Watchdog + Syslog->VictoriaLogs。

零第三方依赖（Python 3.11+ 标准库）：
1. POST /webhook     : 接收 Alertmanager v4 JSON，推送管理员渠道，并按 member/user/username 标签
                       定向发送可操作中文提醒邮件（24h 防轰炸冷却，critical 自动 CC 管理员），同时原子更新
                       /data/active-member-notices.json 供 edge-01 SSH 登录横幅实时展示。
2. POST /notify-user : 管理员手动定向发信 / 自测 / 月度个人报告统一入口（支持 dry_run 与 cooldown 控制）。
3. POST /watchdog    : 接收 Prometheus Always-Firing Watchdog，原子刷新 /data/watchdog.json 并按需转发外部心跳。
4. POST /digest      : 接收巡检/周报 Markdown 文本并推送至已启用渠道。
5. GET  /healthz     : 返回运行态健康、最近 Watchdog 时间、已配置邮件引擎名与成员目录/活跃提醒计数。
6. GET  /recent      : 返回最近 50 条告警与发信审计记录。
7. UDP :1514 后台线程: 接收全集群 rsyslog 转发日志，批量写入 VictoriaLogs (/insert/jsonline)。

邮件引擎（纯标准库 HTTPS :443 优先 + SMTP 兼容）：
- Resend      : 主推荐（example.test 已验权，免费 3,000 封/月，走 OUTBOUND_PROXY_URL / RESEND_PROXY_URL）
- Tencent SES : 备选直连（国内 HTTPS :443 直连无需代理，TC3-HMAC-SHA256 签名，默认模板模式）
- SMTP        : 历史兼容

支持离线单测：python3 server.py --self-test
"""

from __future__ import annotations

import os as _opl_os, sys as _opl_sys
for _opl_d in (_opl_os.path.dirname(_opl_os.path.abspath(__file__)), _opl_os.path.dirname(_opl_os.path.dirname(_opl_os.path.abspath(__file__))), _opl_os.path.join(_opl_os.path.dirname(_opl_os.path.dirname(_opl_os.path.abspath(__file__))), 'telemetry'), _opl_os.path.dirname(_opl_os.path.dirname(_opl_os.path.dirname(_opl_os.path.abspath(__file__))))):
    if _opl_os.path.isdir(_opl_d) and _opl_d not in _opl_sys.path:
        _opl_sys.path.insert(0, _opl_d)

import argparse
import base64
import datetime as dt
import email.message
import email.utils
import hashlib
import hmac
import html
import http.server
import ipaddress
import json
import os
import queue
import re
import smtplib
import socketserver
import ssl
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

_FILE_PARENTS = Path(__file__).resolve().parents
_REPO_SCRIPTS_DIR = (_FILE_PARENTS[3] if len(_FILE_PARENTS) > 3 else _FILE_PARENTS[-1]) / "scripts"
if _REPO_SCRIPTS_DIR.is_dir() and str(_REPO_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_REPO_SCRIPTS_DIR))

try:
    import opl_cluster_config as _opl_cfg  # type: ignore
except ImportError:
    _opl_cfg = None  # 独立容器内未挂载 scripts/ 时平滑回退内置与环境变量配置

DATA_DIR = Path(os.environ.get("ALERT_BRIDGE_DATA_DIR", "/data"))
MEMBER_DIR_FILENAME = "member-directory.json"
USER_STATE_FILENAME = "user-notify-state.json"
ACTIVE_NOTICES_FILENAME = "active-member-notices.json"
DIGEST_COOLDOWN_FILENAME = "digest-cooldown-state.json"
DEFAULT_DIGEST_COOLDOWN_SEC = 86400
DIGEST_COOLDOWN_MAX_ENTRIES = 200

_VALID_MEMBER_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,47}$")
_VALID_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
_TPL_VAR_RE = re.compile(r"\{([a-zA-Z0-9_]+)\}")

_DEFAULT_SMALL_FILE_RULE: Dict[str, Any] = {
    "id": "small_file",
    "matchAlertNames": [
        "IcfsSmallFileSpikeWarning",
        "IcfsSmallFileSpikeCritical",
        "IcfsMemberFilesRedZone",
    ],
    "subjectTemplate": "[{brand_short} {sev_zh}] 目录小文件提醒：{target_path}",
    "intro": "共享并行存储（dfs）检测到你的项目目录下散碎小文件数量较高或短期增长较快。大量散碎小文件会拖慢全组元数据响应（ls/训练加载变慢），麻烦抽空协助排查并容器化归整。",
    "commands": [
        {"cmd": "opl-files {target_path}", "note": "一键定位小文件最多的子目录"},
        {"cmd": "opl-pack <目录路径>", "note": "无损打包为只读 SquashFS 容器，并支持透明挂载复用"},
        {"cmd": "export HF_HOME=/scratch/jobs/$USER/.cache/huggingface", "note": "临时下载、解压和缓存目录请优先放在节点本地 /scratch"},
    ],
}
_DEFAULT_GENERIC_RULE: Dict[str, Any] = {
    "id": "default_resource_notice",
    "subjectTemplate": "[{brand_short} {sev_zh}] 集群资源提醒：{summary_short}",
    "intro": "集群监控检测到与你的账号相关的资源提醒，请留意并按需核查。",
    "commands": [
        {"cmd": "opl-jobs", "note": "查看本人当前 Slurm 作业与开发容器状态"},
        {"cmd": "opl-files", "note": "查看本人共享存储文件数与目录分布"},
    ],
}

BRAND_SHORT = "OplCluster"
STEWARD_TITLE = "科研计算集群 AI 管家"
PORTAL_URL = "https://hpc.example.test/ops-portal/"
DOCS_URL = "https://hpc.example.test/docs/"
COST_URL = "https://hpc.example.test/cost/"
SMTP_FALLBACK_FROM = "noreply@cluster.local"
WATCHDOG_SOURCE_ID = "opl-cluster-edge-01"
WATCHDOG_DEFAULT_INTERVAL_SEC = 240
EVENTS_MAX_BYTES = 10 * 1024 * 1024
DEFAULT_COOLDOWN_SEC = 86400
DEFAULT_ACTIVE_NOTICE_TTL_SEC = 7 * 86400
USER_STATE_MAX_ENTRIES = 500
USER_STATE_MAX_AGE_SEC = 30 * 86400
USER_AGENT = "OplCluster-AlertBridge/1.0"
BARK_GROUP = "OplCluster"
DEFAULT_DIGEST_TITLE = "📊 OplCluster 运维周报/巡检报告"
IGNORED_MEMBER_NAMES: Set[str] = {
    "argo", "root", "admin", "system", "nobody", "shared", "public", "cluster"
}
INACTIVE_MEMBER_STATES: Tuple[str, ...] = ("retired", "disabled", "locked")
CC_ON_SEVERITIES: Set[str] = {"critical"}
MEMBER_NOTICE_RULES: List[Dict[str, Any]] = [_DEFAULT_SMALL_FILE_RULE]
DEFAULT_MEMBER_NOTICE_RULE: Dict[str, Any] = _DEFAULT_GENERIC_RULE


def _load_optional_json(env_var: str) -> Dict[str, Any]:
    raw_p = os.environ.get(env_var, "").strip()
    if not raw_p:
        return {}
    p = Path(raw_p)
    if not p.is_file():
        return {}
    try:
        obj = json.loads(p.read_text(encoding="utf-8"))
        return obj if isinstance(obj, dict) else {}
    except Exception:
        return {}


def reload_runtime_config(
    config_path: Optional[str | Path] = None,
    policy_path: Optional[str | Path] = None,
) -> None:
    """从 cluster.json + notify-policy.json（或环境变量/容器内置默认值）加载通知与品牌策略。"""
    global BRAND_SHORT, STEWARD_TITLE, PORTAL_URL, DOCS_URL, COST_URL
    global SMTP_FALLBACK_FROM, WATCHDOG_SOURCE_ID, WATCHDOG_DEFAULT_INTERVAL_SEC
    global EVENTS_MAX_BYTES, DEFAULT_COOLDOWN_SEC, DEFAULT_ACTIVE_NOTICE_TTL_SEC
    global USER_STATE_MAX_ENTRIES, USER_STATE_MAX_AGE_SEC, USER_AGENT, BARK_GROUP
    global DEFAULT_DIGEST_TITLE, IGNORED_MEMBER_NAMES, INACTIVE_MEMBER_STATES
    global CC_ON_SEVERITIES, MEMBER_NOTICE_RULES, DEFAULT_MEMBER_NOTICE_RULE

    if _opl_cfg is not None:
        cluster_cfg = _opl_cfg.load_cluster_config(config_path)
        notify_pol = _opl_cfg.load_policy("notify", cluster_cfg, explicit_path=policy_path)
    else:
        cluster_cfg = _load_optional_json("OPL_CLUSTER_CONFIG")
        notify_pol = _load_optional_json("OPL_NOTIFY_POLICY")

    brand_cfg = cluster_cfg.get("brand") or {}
    edge_cfg = cluster_cfg.get("edge") or {}

    BRAND_SHORT = str(brand_cfg.get("shortName") or "OplCluster")
    STEWARD_TITLE = str(brand_cfg.get("stewardTitle") or "科研计算集群 AI 管家")
    PORTAL_URL = os.environ.get("PORTAL_BASE_URL") or str(
        brand_cfg.get("portalUrl") or "https://hpc.example.test/ops-portal/"
    )
    DOCS_URL = os.environ.get("DOCS_BASE_URL") or str(
        brand_cfg.get("docsUrl") or "https://hpc.example.test/docs/"
    )
    COST_URL = os.environ.get("COST_BASE_URL") or str(
        brand_cfg.get("costUrl") or "https://hpc.example.test/cost/"
    )
    SMTP_FALLBACK_FROM = str(brand_cfg.get("smtpFallbackFrom") or "noreply@cluster.local")
    WATCHDOG_SOURCE_ID = str(edge_cfg.get("watchdogSourceId") or "opl-cluster-edge-01")

    WATCHDOG_DEFAULT_INTERVAL_SEC = int(notify_pol.get("watchdogForwardIntervalSec") or 240)
    EVENTS_MAX_BYTES = int(notify_pol.get("eventsMaxBytes") or (10 * 1024 * 1024))
    DEFAULT_COOLDOWN_SEC = int(notify_pol.get("cooldownSec") or 86400)
    DEFAULT_ACTIVE_NOTICE_TTL_SEC = int(notify_pol.get("activeNoticeTtlSec") or (7 * 86400))
    USER_STATE_MAX_ENTRIES = int(notify_pol.get("userStateMaxEntries") or 500)
    USER_STATE_MAX_AGE_SEC = int(notify_pol.get("userStateMaxAgeSec") or (30 * 86400))
    USER_AGENT = str(notify_pol.get("userAgent") or f"{BRAND_SHORT}-AlertBridge/1.0")
    BARK_GROUP = str(notify_pol.get("barkGroup") or BRAND_SHORT)
    DEFAULT_DIGEST_TITLE = str(notify_pol.get("defaultDigestTitle") or f"📊 {BRAND_SHORT} 运维周报/巡检报告")

    raw_ignored = notify_pol.get("ignoredMemberNames")
    if isinstance(raw_ignored, list) and raw_ignored:
        IGNORED_MEMBER_NAMES = {str(x).strip().lower() for x in raw_ignored if str(x).strip()}
    else:
        IGNORED_MEMBER_NAMES = {"argo", "root", "admin", "system", "nobody", "shared", "public", "cluster"}

    raw_inact = notify_pol.get("inactiveMemberStates")
    if isinstance(raw_inact, list) and raw_inact:
        INACTIVE_MEMBER_STATES = tuple(str(x).strip().lower() for x in raw_inact if str(x).strip())
    else:
        INACTIVE_MEMBER_STATES = ("retired", "disabled", "locked")

    raw_cc_sevs = notify_pol.get("ccOnSeverities")
    if isinstance(raw_cc_sevs, list) and raw_cc_sevs:
        CC_ON_SEVERITIES = {str(x).strip().lower() for x in raw_cc_sevs if str(x).strip()}
    else:
        CC_ON_SEVERITIES = {"critical"}

    raw_rules = notify_pol.get("memberNoticeRules")
    if isinstance(raw_rules, list):
        MEMBER_NOTICE_RULES = [dict(r) for r in raw_rules if isinstance(r, dict)]
    else:
        MEMBER_NOTICE_RULES = [_DEFAULT_SMALL_FILE_RULE]

    raw_def_rule = notify_pol.get("defaultMemberNoticeRule")
    if isinstance(raw_def_rule, dict) and raw_def_rule:
        DEFAULT_MEMBER_NOTICE_RULE = dict(raw_def_rule)
    else:
        DEFAULT_MEMBER_NOTICE_RULE = dict(_DEFAULT_GENERIC_RULE)


reload_runtime_config()

SEVERITY_BADGE = {
    "critical": ("🔴", "严重"),
    "warning": ("🟠", "警告"),
    "info": ("🔵", "提示"),
}
SEVERITY_ORDER = {"critical": 3, "warning": 2, "info": 1, "none": 0}

SYSLOG_SEV_NAMES = [
    "emerg", "alert", "crit", "err", "warning", "notice", "info", "debug"
]

_FILE_LOCK = threading.Lock()
_STATE_LOCK = threading.Lock()
_LOG_QUEUE: "queue.Queue[Dict[str, Any]]" = queue.Queue(maxsize=5000)
_LAST_WD_FORWARD = 0.0
_WD_LOCK = threading.Lock()
_MEMBER_DIR_CACHE: Dict[str, Any] = {"path": "", "sig": None, "members": {}}
_MEMBER_DIR_LOCK = threading.Lock()


def atomic_write_json(path: Path, obj: Dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.tmp.{os.getpid()}.{threading.get_ident()}")
    data = json.dumps(obj, ensure_ascii=False, indent=2) + "\n"
    try:
        with tmp.open("w", encoding="utf-8") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp, 0o644)
        os.replace(tmp, path)
    except BaseException:
        try:
            tmp.unlink()
        except OSError:
            pass
        raise


def read_json_file(path: Path, default: Dict[str, Any]) -> Dict[str, Any]:
    if not path.is_file():
        return dict(default)
    try:
        loaded = json.loads(path.read_text(encoding="utf-8"))
        return loaded if isinstance(loaded, dict) else dict(default)
    except Exception:
        return dict(default)


def append_event_jsonl(event: Dict[str, Any]) -> None:
    log_path = DATA_DIR / "events.jsonl"
    line = json.dumps(event, ensure_ascii=False) + "\n"
    try:
        DATA_DIR.mkdir(parents=True, exist_ok=True)
        with _FILE_LOCK:
            if log_path.exists() and log_path.stat().st_size >= EVENTS_MAX_BYTES:
                bak = log_path.with_name("events.jsonl.1")
                if bak.exists():
                    bak.unlink()
                log_path.rename(bak)
            with log_path.open("a", encoding="utf-8") as fh:
                fh.write(line)
                fh.flush()
    except OSError as exc:
        print(f"[alert-bridge] WARN: append_event_jsonl failed: {exc}", file=sys.stderr, flush=True)


def read_recent_events(limit: int = 50) -> List[Dict[str, Any]]:
    log_path = DATA_DIR / "events.jsonl"
    if not log_path.is_file():
        return []
    with _FILE_LOCK:
        lines = log_path.read_text(encoding="utf-8", errors="replace").splitlines()
    out: List[Dict[str, Any]] = []
    for raw in lines[-limit:]:
        try:
            out.append(json.loads(raw))
        except Exception:
            continue
    return list(reversed(out))


def _env_truthy(name: str, default: bool = False) -> bool:
    raw = os.environ.get(name)
    if raw is None or raw.strip() == "":
        return default
    return raw.strip().lower() not in ("0", "false", "no", "off")


def _parse_addr_list(raw: str) -> List[str]:
    out: List[str] = []
    seen = set()
    for part in re.split(r"[,;\s]+", raw or ""):
        addr = part.strip().strip("<>")
        if not addr or not _VALID_EMAIL_RE.match(addr):
            continue
        low = addr.lower()
        if low not in seen:
            seen.add(low)
            out.append(addr)
    return out


def _extract_bare_email(addr: str) -> str:
    parsed = email.utils.parseaddr(addr or "")[1].strip().strip("<>")
    cand = parsed if parsed else (addr or "").strip().strip("<>")
    return cand if _VALID_EMAIL_RE.match(cand) else ""


def _sanitize_display_name(name: str) -> str:
    cleaned = re.sub(r"[\r\n\t<>\"\\,;:()@]+", " ", str(name or ""))
    cleaned = re.sub(r"\s+", " ", cleaned).strip()
    return cleaned[:64]


def _format_named_addr(addr: str, display_name: str = "") -> str:
    bare = _extract_bare_email(addr)
    if not bare:
        return str(addr or "").strip()
    clean_name = _sanitize_display_name(display_name)
    if clean_name and clean_name.lower() != bare.lower():
        return f"{clean_name} <{bare}>"
    return bare


def _build_email_name_map(directory: Dict[str, Dict[str, Any]]) -> Dict[str, str]:
    mapping: Dict[str, str] = {}
    for info in directory.values():
        if not isinstance(info, dict):
            continue
        bare = _extract_bare_email(str(info.get("email") or ""))
        clean_name = _sanitize_display_name(str(info.get("display_name") or ""))
        if bare and clean_name and bare.lower() not in mapping:
            mapping[bare.lower()] = clean_name
    return mapping


def _format_addr_list_with_names(
    addrs: List[str],
    directory: Dict[str, Dict[str, Any]],
    primary_name: str = "",
) -> List[str]:
    email_name_map = _build_email_name_map(directory)
    out: List[str] = []
    for raw in addrs:
        parsed_name, parsed_addr = email.utils.parseaddr(raw or "")
        bare = _extract_bare_email(parsed_addr or raw)
        if not bare:
            stripped = str(raw or "").strip()
            if stripped:
                out.append(stripped)
            continue
        dn = _sanitize_display_name(parsed_name)
        if not dn and len(addrs) == 1 and primary_name:
            dn = _sanitize_display_name(primary_name)
        if not dn:
            dn = email_name_map.get(bare.lower(), "")
        out.append(_format_named_addr(bare, dn))
    return out


def _get_int_env(name: str, default: int) -> int:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        val = int(raw)
        return val if val >= 0 else default
    except ValueError:
        return default


def feishu_sign(secret: str, timestamp: int) -> str:
    string_to_sign = f"{timestamp}\n{secret}".encode("utf-8")
    hmac_code = hmac.new(string_to_sign, digestmod=hashlib.sha256).digest()
    return base64.b64encode(hmac_code).decode("utf-8")


def fmt_bj_time(iso_str: str) -> str:
    if not iso_str or iso_str.startswith("0001-"):
        return "-"
    try:
        s = iso_str.replace("Z", "+00:00")
        t = dt.datetime.fromisoformat(s)
        bj = t.astimezone(dt.timezone(dt.timedelta(hours=8)))
        return bj.strftime("%Y-%m-%d %H:%M:%S CST")
    except Exception:
        return iso_str[:19]


def format_alertmanager_zh(payload: Dict[str, Any]) -> Tuple[str, str, str]:
    """返回 (title, body_markdown, worst_severity)。"""
    status = str(payload.get("status", "firing")).lower()
    alerts = payload.get("alerts") or []
    common_labels = payload.get("commonLabels") or {}
    worst = str(common_labels.get("severity", "warning")).lower()
    for a in alerts:
        s = str((a.get("labels") or {}).get("severity", "warning")).lower()
        if SEVERITY_ORDER.get(s, 0) > SEVERITY_ORDER.get(worst, 0):
            worst = s

    emoji, sev_zh = SEVERITY_BADGE.get(worst, ("🟠", "警告"))
    if status == "resolved":
        prefix = "✅ [已恢复]"
    else:
        prefix = f"{emoji} [{sev_zh}告警]"

    alert_name = str(
        common_labels.get("alertname")
        or (alerts[0].get("labels", {}).get("alertname") if alerts else "ClusterAlert")
    )
    title = f"{prefix} {alert_name} ({len(alerts)}条) · {BRAND_SHORT}"

    lines = [
        f"**{title}**",
        f"巡检面板: {PORTAL_URL}",
        "",
    ]
    for idx, a in enumerate(alerts[:12], 1):
        lbl = a.get("labels") or {}
        ann = a.get("annotations") or {}
        node = lbl.get("node") or lbl.get("member") or lbl.get("instance") or "cluster"
        aname = lbl.get("alertname") or alert_name
        summary = ann.get("summary") or aname
        desc = ann.get("description") or ""
        a_stat = "已恢复" if str(a.get("status", status)).lower() == "resolved" else "触发中"
        t_start = fmt_bj_time(str(a.get("startsAt", "")))
        lines.append(f"{idx}. **[{a_stat}] `{node}` · {aname}**")
        lines.append(f"   - 摘要: {summary}")
        if desc:
            lines.append(f"   - 详情: {desc}")
        lines.append(f"   - 触发时间: {t_start}")
    if len(alerts) > 12:
        lines.append(f"... 其余 {len(alerts) - 12} 条已在控制台聚合查看。")
    return title, "\n".join(lines), worst


def http_post(
    url: str,
    body_bytes: bytes,
    headers: Optional[Dict[str, str]] = None,
    timeout: float = 8.0,
    proxy_url: Optional[str] = None,
) -> Tuple[int, str]:
    req = urllib.request.Request(url, data=body_bytes, method="POST")
    for k, v in (headers or {}).items():
        req.add_header(k, v)
    handlers: List[Any] = []
    if proxy_url:
        handlers.append(urllib.request.ProxyHandler({"http": proxy_url, "https": proxy_url}))
    else:
        handlers.append(urllib.request.ProxyHandler({}))
    opener = urllib.request.build_opener(*handlers)
    try:
        with opener.open(req, timeout=timeout) as resp:
            return resp.status, resp.read().decode("utf-8", errors="replace")[:400]
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", errors="replace")[:400]
    except Exception as e:
        return 0, str(e)[:200]


def _resolve_resend_proxy() -> Optional[str]:
    override = os.environ.get("RESEND_PROXY_URL", "").strip()
    if override:
        return None if override.lower() in ("direct", "none", "off") else override
    return os.environ.get("OUTBOUND_PROXY_URL", "").strip() or None


def configured_email_providers() -> List[str]:
    """返回按优先级排序的已完整配置邮件引擎列表。"""
    available: List[str] = []
    if os.environ.get("RESEND_API_KEY", "").strip() and os.environ.get("RESEND_FROM", "").strip():
        available.append("resend")

    ses_id = os.environ.get("TENCENT_SES_SECRET_ID", "").strip()
    ses_key = os.environ.get("TENCENT_SES_SECRET_KEY", "").strip()
    ses_from = os.environ.get("TENCENT_SES_FROM", "").strip()
    ses_tpl = os.environ.get("TENCENT_SES_TEMPLATE_ID", "").strip()
    ses_simple = _env_truthy("TENCENT_SES_USE_SIMPLE", default=False)
    if ses_id and ses_key and ses_from and (ses_tpl or ses_simple):
        available.append("tencent_ses")

    if os.environ.get("SMTP_HOST", "").strip():
        available.append("smtp")

    pref = os.environ.get("EMAIL_PROVIDER", "auto").strip().lower() or "auto"
    if pref != "auto":
        return [pref] if pref in available else []
    return available


def send_email_resend(
    to_addrs: List[str],
    subject: str,
    text_body: str,
    html_body: str = "",
    cc_addrs: Optional[List[str]] = None,
    reply_to: str = "",
    timeout: float = 12.0,
) -> Tuple[bool, str]:
    api_key = os.environ.get("RESEND_API_KEY", "").strip()
    sender = os.environ.get("RESEND_FROM", "").strip()
    if not api_key or not sender or not to_addrs:
        return False, "resend_not_configured"
    endpoint = os.environ.get("RESEND_API_URL", "https://api.resend.com/emails").strip()
    payload: Dict[str, Any] = {
        "from": sender,
        "to": to_addrs,
        "subject": subject[:240],
        "text": text_body,
    }
    if html_body:
        payload["html"] = html_body
    if cc_addrs:
        payload["cc"] = cc_addrs
    r_to = (reply_to or os.environ.get("USER_NOTIFY_REPLY_TO", "")).strip()
    if r_to:
        payload["reply_to"] = r_to
    headers = {
        "Authorization": f"Bearer {api_key}",
        "Content-Type": "application/json; charset=utf-8",
        "User-Agent": USER_AGENT,
    }
    st, msg = http_post(
        endpoint,
        json.dumps(payload, ensure_ascii=False).encode("utf-8"),
        headers=headers,
        timeout=timeout,
        proxy_url=_resolve_resend_proxy(),
    )
    ok = 200 <= st < 300
    if not ok and st in (400, 422):
        bare_to = [_extract_bare_email(a) or a for a in to_addrs]
        bare_cc = [_extract_bare_email(a) or a for a in (cc_addrs or [])]
        if bare_to != to_addrs or bare_cc != (cc_addrs or []):
            retry_payload = dict(payload)
            retry_payload["to"] = bare_to
            if cc_addrs:
                retry_payload["cc"] = bare_cc
            st2, msg2 = http_post(
                endpoint,
                json.dumps(retry_payload, ensure_ascii=False).encode("utf-8"),
                headers=headers,
                timeout=timeout,
                proxy_url=_resolve_resend_proxy(),
            )
            if 200 <= st2 < 300:
                return True, f"http_{st2}:bare_fallback:{msg2[:100]}"
            return False, f"http_{st2}:{msg2[:120]}"
    return ok, f"http_{st}:{msg[:120]}"


def tencent_tc3_headers(
    secret_id: str,
    secret_key: str,
    service: str,
    host: str,
    action: str,
    version: str,
    region: str,
    payload_bytes: bytes,
    timestamp: Optional[int] = None,
) -> Dict[str, str]:
    """按腾讯云 API v3 (TC3-HMAC-SHA256) 生成请求头，纯标准库零依赖。"""
    ts = int(time.time()) if timestamp is None else int(timestamp)
    date_str = dt.datetime.fromtimestamp(ts, tz=dt.timezone.utc).strftime("%Y-%m-%d")
    content_type = "application/json; charset=utf-8"
    canonical_headers = (
        f"content-type:{content_type}\n"
        f"host:{host}\n"
        f"x-tc-action:{action.lower()}\n"
    )
    signed_headers = "content-type;host;x-tc-action"
    hashed_payload = hashlib.sha256(payload_bytes).hexdigest()
    canonical_request = "\n".join([
        "POST",
        "/",
        "",
        canonical_headers,
        signed_headers,
        hashed_payload,
    ])
    algorithm = "TC3-HMAC-SHA256"
    credential_scope = f"{date_str}/{service}/tc3_request"
    hashed_canonical = hashlib.sha256(canonical_request.encode("utf-8")).hexdigest()
    string_to_sign = "\n".join([
        algorithm,
        str(ts),
        credential_scope,
        hashed_canonical,
    ])

    def _hmac_sha256(key: bytes, msg: str) -> bytes:
        return hmac.new(key, msg.encode("utf-8"), hashlib.sha256).digest()

    secret_date = _hmac_sha256(("TC3" + secret_key).encode("utf-8"), date_str)
    secret_service = _hmac_sha256(secret_date, service)
    secret_signing = _hmac_sha256(secret_service, "tc3_request")
    signature = hmac.new(secret_signing, string_to_sign.encode("utf-8"), hashlib.sha256).hexdigest()

    authorization = (
        f"{algorithm} Credential={secret_id}/{credential_scope}, "
        f"SignedHeaders={signed_headers}, Signature={signature}"
    )
    return {
        "Authorization": authorization,
        "Content-Type": content_type,
        "Host": host,
        "X-TC-Action": action,
        "X-TC-Timestamp": str(ts),
        "X-TC-Version": version,
        "X-TC-Region": region,
    }


def _build_tencent_ses_payload(
    from_addr: str,
    to_addrs: List[str],
    subject: str,
    text_body: str,
    html_body: str = "",
    cc_addrs: Optional[List[str]] = None,
    reply_to: str = "",
    template_vars: Optional[Dict[str, str]] = None,
) -> Dict[str, Any]:
    payload: Dict[str, Any] = {
        "FromEmailAddress": from_addr,
        "Destination": [_extract_bare_email(a) or a for a in to_addrs][:50],
        "Subject": subject[:120],
    }
    if cc_addrs:
        payload["Cc"] = [_extract_bare_email(a) or a for a in cc_addrs][:20]
    r_to = (reply_to or os.environ.get("USER_NOTIFY_REPLY_TO", "")).strip()
    if r_to:
        payload["ReplyToAddresses"] = r_to
    tpl_id_raw = os.environ.get("TENCENT_SES_TEMPLATE_ID", "").strip()
    use_simple = _env_truthy("TENCENT_SES_USE_SIMPLE", default=False)
    if use_simple and not tpl_id_raw:
        simple: Dict[str, str] = {}
        if html_body:
            simple["Html"] = base64.b64encode(html_body.encode("utf-8")).decode("ascii")
        if text_body:
            simple["Text"] = base64.b64encode(text_body.encode("utf-8")).decode("ascii")
        payload["Simple"] = simple
    elif tpl_id_raw:
        vars_map = dict(template_vars or {
            "title": subject,
            "recipient_name": "",
            "summary": subject,
            "body": text_body,
            "action_hint": "",
            "portal_url": PORTAL_URL,
        })
        payload["Template"] = {
            "TemplateID": int(tpl_id_raw),
            "TemplateData": json.dumps(vars_map, ensure_ascii=False),
        }
    return payload


def send_email_tencent_ses(
    to_addrs: List[str],
    subject: str,
    text_body: str,
    html_body: str = "",
    cc_addrs: Optional[List[str]] = None,
    reply_to: str = "",
    template_vars: Optional[Dict[str, str]] = None,
    timeout: float = 12.0,
) -> Tuple[bool, str]:
    secret_id = os.environ.get("TENCENT_SES_SECRET_ID", "").strip()
    secret_key = os.environ.get("TENCENT_SES_SECRET_KEY", "").strip()
    from_addr = os.environ.get("TENCENT_SES_FROM", "").strip()
    region = os.environ.get("TENCENT_SES_REGION", "ap-guangzhou").strip() or "ap-guangzhou"
    if not secret_id or not secret_key or not from_addr or not to_addrs:
        return False, "tencent_ses_not_configured"
    host = os.environ.get("TENCENT_SES_HOST", "ses.tencentcloudapi.com").strip() or "ses.tencentcloudapi.com"
    body_obj = _build_tencent_ses_payload(
        from_addr, to_addrs, subject, text_body, html_body, cc_addrs, reply_to, template_vars
    )
    if "Template" not in body_obj and "Simple" not in body_obj:
        return False, "tencent_ses_missing_template_id"
    payload_bytes = json.dumps(body_obj, ensure_ascii=False).encode("utf-8")
    headers = tencent_tc3_headers(
        secret_id=secret_id,
        secret_key=secret_key,
        service="ses",
        host=host,
        action="SendEmail",
        version="2020-10-02",
        region=region,
        payload_bytes=payload_bytes,
    )
    # 腾讯云国内 API 强制直连 HTTPS :443，不走海外代理
    st, msg = http_post(f"https://{host}/", payload_bytes, headers=headers, timeout=timeout, proxy_url=None)
    if not (200 <= st < 300):
        return False, f"http_{st}:{msg[:120]}"
    try:
        resp_obj = json.loads(msg)
        err = (resp_obj.get("Response") or {}).get("Error")
        if err:
            return False, f"api_err:{err.get('Code', '')}:{str(err.get('Message', ''))[:80]}"
    except Exception:
        pass
    return True, f"http_{st}:ok"


def send_email_smtp(
    to_addrs: List[str],
    subject: str,
    text_body: str,
    html_body: str = "",
    cc_addrs: Optional[List[str]] = None,
    reply_to: str = "",
    timeout: float = 12.0,
) -> Tuple[bool, str]:
    smtp_host = os.environ.get("SMTP_HOST", "").strip()
    if not smtp_host or not to_addrs:
        return False, "smtp_not_configured"
    try:
        port = int(os.environ.get("SMTP_PORT", "465") or "465")
        user = os.environ.get("SMTP_USER", "").strip()
        passwd = os.environ.get("SMTP_PASS", "").strip()
        sender = os.environ.get("SMTP_FROM", "").strip() or user or SMTP_FALLBACK_FROM
        def _fmt_smtp(raw: str) -> str:
            parsed_name, parsed_addr = email.utils.parseaddr(raw or "")
            bare = _extract_bare_email(parsed_addr or raw)
            if not bare:
                return str(raw or "").strip()
            clean_name = _sanitize_display_name(parsed_name)
            return email.utils.formataddr((clean_name, bare)) if clean_name else bare

        msg_obj = email.message.EmailMessage()
        msg_obj["Subject"] = subject
        msg_obj["From"] = sender
        msg_obj["To"] = ", ".join(_fmt_smtp(a) for a in to_addrs)
        if cc_addrs:
            msg_obj["Cc"] = ", ".join(_fmt_smtp(a) for a in cc_addrs)
        r_to = (reply_to or os.environ.get("USER_NOTIFY_REPLY_TO", "")).strip()
        if r_to:
            msg_obj["Reply-To"] = r_to
        msg_obj.set_content(text_body)
        if html_body:
            msg_obj.add_alternative(html_body, subtype="html")
        ctx = ssl.create_default_context()
        if port == 465:
            with smtplib.SMTP_SSL(smtp_host, port, timeout=timeout, context=ctx) as s:
                if user and passwd:
                    s.login(user, passwd)
                s.send_message(msg_obj)
        else:
            with smtplib.SMTP(smtp_host, port, timeout=timeout) as s:
                s.ehlo()
                if os.environ.get("SMTP_STARTTLS", "1") == "1":
                    s.starttls(context=ctx)
                    s.ehlo()
                if user and passwd:
                    s.login(user, passwd)
                s.send_message(msg_obj)
        return True, "ok"
    except Exception as exc:
        return False, f"err:{str(exc)[:120]}"


def send_email_best(
    to_addrs: List[str],
    subject: str,
    text_body: str,
    html_body: str = "",
    cc_addrs: Optional[List[str]] = None,
    reply_to: str = "",
    template_vars: Optional[Dict[str, str]] = None,
) -> Tuple[bool, str, str]:
    """按 EMAIL_PROVIDER 选路并在 auto 模式下自动降级到下一已配置引擎。返回 (ok, provider, detail)。"""
    providers = configured_email_providers()
    if not providers:
        return False, "none", "no_email_provider_configured"
    errors: List[str] = []
    for prov in providers:
        if prov == "resend":
            ok, detail = send_email_resend(to_addrs, subject, text_body, html_body, cc_addrs, reply_to)
        elif prov == "tencent_ses":
            ok, detail = send_email_tencent_ses(
                to_addrs, subject, text_body, html_body, cc_addrs, reply_to, template_vars
            )
        elif prov == "smtp":
            ok, detail = send_email_smtp(to_addrs, subject, text_body, html_body, cc_addrs, reply_to)
        else:
            ok, detail = False, f"unknown_provider:{prov}"
        if ok:
            return True, prov, detail
        errors.append(f"{prov}={detail}")
    return False, providers[0], "; ".join(errors)[:220]


def load_member_directory(force: bool = False) -> Dict[str, Dict[str, Any]]:
    """读取 DATA_DIR/member-directory.json（按 mtime_ns+size 缓存，兼容未知字段，缺失则 fail-open）。"""
    path = DATA_DIR / MEMBER_DIR_FILENAME
    path_str = str(path)
    if not path.is_file():
        return {}
    try:
        st = path.stat()
        sig = (st.st_mtime_ns, st.st_size)
    except OSError:
        return {}
    with _MEMBER_DIR_LOCK:
        if not force and _MEMBER_DIR_CACHE["path"] == path_str and _MEMBER_DIR_CACHE["sig"] == sig:
            return dict(_MEMBER_DIR_CACHE["members"])
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
        src_members = raw.get("members") if isinstance(raw, dict) else {}
        if not isinstance(src_members, dict):
            src_members = {}
        clean: Dict[str, Dict[str, Any]] = {}
        for k, v in src_members.items():
            if isinstance(k, str) and isinstance(v, dict):
                clean[k.strip().lower()] = v
        with _MEMBER_DIR_LOCK:
            _MEMBER_DIR_CACHE["path"] = path_str
            _MEMBER_DIR_CACHE["sig"] = sig
            _MEMBER_DIR_CACHE["members"] = clean
        return dict(clean)
    except Exception:
        return {}


def extract_alert_member(alert: Dict[str, Any]) -> str:
    labels = alert.get("labels") or {}
    for key in ("member", "user", "username"):
        raw = str(labels.get(key) or "").strip().lower()
        if not raw:
            continue
        if raw in IGNORED_MEMBER_NAMES or not _VALID_MEMBER_RE.match(raw):
            return ""
        return raw
    return ""


def _inline_md_to_html(text: str) -> str:
    escaped = html.escape(text)
    code_slots: List[str] = []

    def _stash_code(m: re.Match[str]) -> str:
        code_html = (
            "<code style='background:#f4f6f8;border:1px solid #e1e6eb;border-radius:4px;"
            f"padding:1px 5px;font-family:monospace;font-size:12px;'>{m.group(1)}</code>"
        )
        code_slots.append(code_html)
        return f"\x00CODE{len(code_slots) - 1}\x00"

    escaped = re.sub(r"`([^`]+)`", _stash_code, escaped)
    escaped = re.sub(r"\*\*([^*]+)\*\*", r"<strong>\1</strong>", escaped)
    escaped = re.sub(
        r"(https?://[^\s<>'\"`&，。；、！？：）)]+(?:&amp;[^\s<>'\"`&，。；、！？：）)]+)*)",
        lambda m: (
            f"<a href='{m.group(1).rstrip('.,;:!?')}' style='color:#0b69a3;word-break:break-all;'>"
            f"{m.group(1).rstrip('.,;:!?')}</a>"
            + m.group(1)[len(m.group(1).rstrip('.,;:!?')):]
        ),
        escaped,
    )
    for idx, code_html in enumerate(code_slots):
        escaped = escaped.replace(f"\x00CODE{idx}\x00", code_html)
    return escaped


def _render_plain_text_blocks(text: str) -> str:
    """将纯文本/轻量 Markdown 段落转换为带分段、换行、<ol>/<ul>、代码与可点击链接的 HTML。"""
    normalized = (text or "").replace("\r\n", "\n").replace("\r", "\n")
    blocks: List[str] = []
    para_lines: List[str] = []
    list_kind: Optional[str] = None
    list_items: List[str] = []

    def _flush_para() -> None:
        if para_lines:
            inner = "<br>".join(_inline_md_to_html(ln) for ln in para_lines)
            blocks.append(
                f"<p style='margin:0 0 12px;font-size:14px;color:#3e4c59;line-height:1.7;'>{inner}</p>"
            )
            para_lines.clear()

    def _flush_list() -> None:
        nonlocal list_kind
        if list_kind and list_items:
            tag = list_kind
            pad = "22px" if tag == "ol" else "20px"
            items_html = "".join(
                f"<li style='margin:4px 0;'>{_inline_md_to_html(item)}</li>"
                for item in list_items
            )
            blocks.append(
                f"<{tag} style='margin:0 0 12px;padding-left:{pad};color:#3e4c59;font-size:14px;line-height:1.7;'>"
                f"{items_html}</{tag}>"
            )
        list_kind = None
        list_items.clear()

    for raw_line in normalized.splitlines():
        stripped = raw_line.strip()
        if not stripped:
            _flush_para()
            _flush_list()
            continue
        m_ol = re.match(r"^\d+[\.\)、]\s+(.*)$", stripped)
        if m_ol:
            _flush_para()
            if list_kind != "ol":
                _flush_list()
                list_kind = "ol"
            list_items.append(m_ol.group(1))
            continue
        m_ul = re.match(r"^[-*•]\s+(.*)$", stripped)
        if m_ul:
            _flush_para()
            if list_kind != "ul":
                _flush_list()
                list_kind = "ul"
            list_items.append(m_ul.group(1))
            continue
        _flush_list()
        para_lines.append(stripped)

    _flush_para()
    _flush_list()
    return "".join(blocks)


def _email_head_html() -> str:
    return (
        "<head>"
        "<meta charset='utf-8'>"
        "<meta name='viewport' content='width=device-width,initial-scale=1'>"
        "<meta name='color-scheme' content='light dark'>"
        "<meta name='supported-color-schemes' content='light dark'>"
        "<meta name='x-apple-disable-message-reformatting'>"
        "<style>"
        ":root{color-scheme:light dark;--opl-bg-canvas:#f8f9fb;--opl-bg-surface:#ffffff;--opl-bg-subtle:#f4f5f8;--opl-ink-primary:#171717;--opl-ink-secondary:#3f4756;--opl-ink-muted:#6b7280;--opl-border:#e5e7eb;--opl-accent:#0369a1;}"
        "a[x-apple-data-detectors]{color:inherit!important;text-decoration:none!important;}"
        ".hdr-title a{color:inherit!important;text-decoration:none!important;}"
        ".opl-tabular{font-variant-numeric:tabular-nums;}"
        "@media (prefers-color-scheme:dark){"
        ".opl-mail-body{background:#0c0d10!important;color:#f3f4f6!important;}"
        ".opl-mail-card,.opl-mail-hdr{background:#161921!important;border-color:rgba(255,255,255,0.12)!important;color:#f3f4f6!important;}"
        ".opl-mail-ftr,.opl-mail-cmd{background:#13151b!important;border-color:rgba(255,255,255,0.10)!important;}"
        ".hdr-title,.opl-mail-title,.opl-mail-val{color:#f3f4f6!important;}"
        ".opl-mail-muted{color:#9ca3af!important;}"
        ".opl-mail-code{background:#1e222d!important;border-color:rgba(255,255,255,0.14)!important;color:#e2e8f0!important;}"
        ".opl-mail-link{color:#38bdf8!important;}"
        "}"
        "</style>"
        "</head>"
    )


def _badge_palette(accent_color: str) -> Tuple[str, str, str]:
    c = (accent_color or "").strip().lower()
    if c == "#c53030":
        return "#fef2f2", "#b91c1c", "#fecaca"
    if c == "#c05621":
        return "#fffbeb", "#b45309", "#fde68a"
    return "#f0f9ff", "#0369a1", "#bae6fd"


def _render_html_shell(
    title: str,
    greeting: str,
    badge_text: str,
    badge_color: str,
    intro: str,
    meta_rows: List[Tuple[str, str]],
    commands: List[Tuple[str, str]],
    portal_url: str,
    docs_url: str,
    reply_hint: str,
) -> str:
    pill_bg, pill_fg, pill_bd = _badge_palette(badge_color)
    rows_html = "".join(
        f"<tr><td class='opl-mail-muted' style='padding:7px 12px;color:#6b7280;font-size:13px;white-space:nowrap;border-bottom:1px solid #eceef2;'>{html.escape(k)}</td>"
        f"<td class='opl-mail-val opl-tabular' style='padding:7px 12px;color:#171717;font-size:13px;font-variant-numeric:tabular-nums;border-bottom:1px solid #eceef2;'>{html.escape(v)}</td></tr>"
        for k, v in meta_rows
    )
    meta_table = (
        f"<table class='opl-mail-card' style='width:100%;margin-top:12px;border-collapse:collapse;border:1px solid #e5e7eb;border-radius:8px;'>{rows_html}</table>"
        if rows_html
        else ""
    )
    cmd_html = "".join(
        f"<li class='opl-mail-val' style='margin:6px 0;font-size:13px;color:#171717;'>"
        f"<code class='opl-mail-code' style='background:#f4f5f8;border:1px solid #e5e7eb;border-radius:5px;padding:2px 6px;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12px;'>{html.escape(cmd)}</code>"
        f" — {html.escape(note)}</li>"
        for cmd, note in commands
    )
    cmd_section = (
        f"<div class='opl-mail-cmd' style='margin-top:16px;padding:12px 14px;background:#f8f9fb;border-left:3px solid {badge_color};border-radius:6px;'>"
        f"<div class='opl-mail-title' style='font-size:13px;font-weight:600;color:#171717;margin-bottom:6px;'>推荐排查与处理命令（登录后直接复制执行）</div>"
        f"<ul style='margin:0;padding-left:18px;'>{cmd_html}</ul></div>"
        if commands
        else ""
    )
    intro_html = _render_plain_text_blocks(intro)
    return (
        f"<!doctype html><html>{_email_head_html()}"
        "<body class='opl-mail-body' style='margin:0;padding:20px 14px;background:#f8f9fb;font-family:Inter,-apple-system,BlinkMacSystemFont,\"PingFang SC\",\"Microsoft YaHei\",sans-serif;'>"
        f"<div class='opl-mail-card' style='max-width:640px;margin:0 auto;background:#ffffff;border:1px solid #e5e7eb;border-top:4px solid {badge_color};border-radius:12px;overflow:hidden;box-shadow:0 8px 24px -8px rgba(17,17,17,0.06);'>"
        "<div class='opl-mail-hdr' style='padding:18px 24px 16px;background:#ffffff;border-bottom:1px solid #eceef2;'>"
        "<div>"
        f"<span class='opl-mail-muted' style='font-size:12px;font-weight:600;color:#526071;letter-spacing:.2px;'>{html.escape(STEWARD_TITLE)}</span>"
        f"<span style='display:inline-block;margin-left:8px;padding:2px 9px;font-size:11.5px;font-weight:600;color:{pill_fg};background:{pill_bg};border:1px solid {pill_bd};border-radius:999px;'>集群提醒 · {html.escape(badge_text)}</span>"
        "</div>"
        f"<h1 class='hdr-title' style='margin:10px 0 0;font-size:18px;line-height:1.4;font-weight:700;color:#171717;'>{html.escape(title)}</h1>"
        "</div>"
        "<div class='opl-mail-val' style='padding:20px 24px;color:#171717;line-height:1.65;'>"
        f"<p class='opl-mail-title' style='margin:0 0 12px;font-size:14px;font-weight:600;color:#171717;'>{html.escape(greeting)}</p>"
        f"{intro_html}"
        f"{meta_table}"
        f"{cmd_section}"
        "</div>"
        "<div class='opl-mail-ftr' style='padding:14px 24px;background:#f8f9fb;border-top:1px solid #eceef2;'>"
        "<p class='opl-mail-muted' style='margin:0;font-size:12.5px;color:#526071;'>"
        f"<a href='{html.escape(portal_url)}' style='color:#0b69a3;text-decoration:none;font-weight:600;'>集群门户</a>"
        " &nbsp;·&nbsp; "
        f"<a href='{html.escape(docs_url)}' style='color:#0b69a3;text-decoration:none;font-weight:600;'>使用教程</a>"
        "</p>"
        f"<p style='margin:6px 0 0;font-size:11.5px;color:#7b8794;'>{html.escape(reply_hint)}</p>"
        "</div></div></body></html>"
    )


def _render_notice_template(template_str: str, ctx: Dict[str, str]) -> str:
    return _TPL_VAR_RE.sub(lambda m: ctx.get(m.group(1), m.group(0)), str(template_str or ""))


def _select_member_notice_rule(alertname: str) -> Dict[str, Any]:
    for rule in MEMBER_NOTICE_RULES:
        names = rule.get("matchAlertNames")
        if isinstance(names, list) and alertname in names:
            return rule
        pat = str(rule.get("matchAlertRegex") or "").strip()
        if pat:
            try:
                if re.search(pat, alertname):
                    return rule
            except re.error:
                pass
    return DEFAULT_MEMBER_NOTICE_RULE


def format_member_notice_email(
    member_info: Dict[str, Any],
    member: str,
    alert: Dict[str, Any],
    cc_display: Optional[List[str]] = None,
) -> Tuple[str, str, str, Dict[str, str]]:
    """按 notify-policy.json 规则表生成面向集群成员的可操作中文邮件 (subject, text_body, html_body, template_vars)。"""
    labels = alert.get("labels") or {}
    ann = alert.get("annotations") or {}
    alertname = str(labels.get("alertname") or "ClusterNotice")
    severity = str(labels.get("severity") or "warning").lower()
    pool = str(labels.get("pool") or "").strip()
    slot = str(labels.get("slot") or "").strip()
    target_path = f"/pool/{pool}/{slot}/{member}" if pool and slot else (f"/pool/{pool}/projects/{member}" if pool else f"~/work ({member})")
    display_name = str(member_info.get("display_name") or "").strip() or member
    summary = str(ann.get("summary") or alertname)
    desc = str(ann.get("description") or "")
    t_start = fmt_bj_time(str(alert.get("startsAt") or ""))
    _, sev_zh = SEVERITY_BADGE.get(severity, ("🟠", "警告"))
    badge_color = "#c53030" if severity == "critical" else ("#c05621" if severity == "warning" else "#0b69a3")
    reply_to = os.environ.get("USER_NOTIFY_REPLY_TO", "").strip()
    reply_hint = f"如有疑问或需协助打包，请直接回复本邮件联系管理员（{reply_to}）。" if reply_to else "如有疑问或需协助处理，请联系集群管理员。"

    fmt_ctx = {
        "brand_short": BRAND_SHORT,
        "steward_title": STEWARD_TITLE,
        "sev_zh": sev_zh,
        "severity": severity,
        "alertname": alertname,
        "member": member,
        "display_name": display_name,
        "pool": pool,
        "slot": slot,
        "target_path": target_path,
        "summary": summary,
        "summary_short": summary[:60],
        "portal_url": PORTAL_URL,
        "docs_url": DOCS_URL,
    }
    rule = _select_member_notice_rule(alertname)
    greeting = f"{display_name}（账号：{member}），你好："
    subject = _render_notice_template(
        str(rule.get("subjectTemplate") or "[{brand_short} {sev_zh}] 集群资源提醒：{summary_short}"),
        fmt_ctx,
    )
    intro = _render_notice_template(str(rule.get("intro") or ""), fmt_ctx)
    commands: List[Tuple[str, str]] = []
    for item in (rule.get("commands") or []):
        if isinstance(item, dict) and item.get("cmd"):
            commands.append((
                _render_notice_template(str(item["cmd"]), fmt_ctx),
                _render_notice_template(str(item.get("note") or ""), fmt_ctx),
            ))
        elif isinstance(item, (list, tuple)) and len(item) >= 2:
            commands.append((
                _render_notice_template(str(item[0]), fmt_ctx),
                _render_notice_template(str(item[1]), fmt_ctx),
            ))

    email_addr = _extract_bare_email(str(member_info.get("email") or ""))
    recipient_meta = f"{display_name} ({member}) <{email_addr}>" if email_addr else f"{display_name} ({member})"
    meta_rows = [("主送对象", recipient_meta)]
    if cc_display:
        meta_rows.append(("抄送", ", ".join(cc_display)))
    meta_rows.extend([
        ("告警类型", alertname),
        ("严重级别", sev_zh),
        ("涉及路径", target_path),
        ("检测摘要", summary),
    ])
    if desc:
        meta_rows.append(("详细信息", desc))
    meta_rows.append(("触发时间", t_start))

    text_lines = [
        greeting,
        "",
        intro,
        "",
        *[f"- {k}：{v}" for k, v in meta_rows],
        "",
        "推荐排查与处理命令（登录集群后直接复制执行）：",
        *[f"  * {cmd}  # {note}" for cmd, note in commands],
        "",
        f"集群门户：{PORTAL_URL}",
        f"使用教程：{DOCS_URL}",
        reply_hint,
    ]
    text_body = "\n".join(text_lines)
    html_body = _render_html_shell(
        title=subject,
        greeting=greeting,
        badge_text=sev_zh,
        badge_color=badge_color,
        intro=intro,
        meta_rows=meta_rows,
        commands=commands,
        portal_url=PORTAL_URL,
        docs_url=DOCS_URL,
        reply_hint=reply_hint,
    )
    tpl_vars = {
        "title": subject,
        "recipient_name": display_name,
        "summary": summary,
        "body": text_body,
        "action_hint": "; ".join(cmd for cmd, _ in commands),
        "portal_url": PORTAL_URL,
    }
    return subject, text_body, html_body, tpl_vars


def _prune_active_notices(notices: Dict[str, Any], now_ts: int, ttl_sec: int) -> None:
    members = notices.get("members")
    if not isinstance(members, dict):
        notices["members"] = {}
        return
    empty_users: List[str] = []
    for uname, items in members.items():
        if not isinstance(items, dict):
            empty_users.append(uname)
            continue
        stale_keys = [
            k for k, v in items.items()
            if not isinstance(v, dict) or (now_ts - int(v.get("updated_epoch", 0) or 0)) > ttl_sec
        ]
        for k in stale_keys:
            items.pop(k, None)
        if not items:
            empty_users.append(uname)
    for uname in empty_users:
        members.pop(uname, None)


def update_active_member_notices(
    alerts: List[Dict[str, Any]],
    payload_status: str = "firing",
    now_ts: Optional[int] = None,
) -> Dict[str, Any]:
    """原子维护 /data/active-member-notices.json，供 edge-01 登录横幅读取。"""
    ts = int(time.time()) if now_ts is None else int(now_ts)
    ttl_sec = _get_int_env("ACTIVE_NOTICE_TTL_SEC", DEFAULT_ACTIVE_NOTICE_TTL_SEC)
    path = DATA_DIR / ACTIVE_NOTICES_FILENAME
    changed = False

    with _STATE_LOCK:
        state = read_json_file(path, {"schema_version": 1, "members": {}})
        members = state.setdefault("members", {})
        if not isinstance(members, dict):
            members = {}
            state["members"] = members

        for a in alerts:
            member = extract_alert_member(a)
            if not member:
                continue
            labels = a.get("labels") or {}
            ann = a.get("annotations") or {}
            alertname = str(labels.get("alertname") or "ClusterNotice")
            pool = str(labels.get("pool") or "").strip()
            slot = str(labels.get("slot") or "").strip()
            notice_key = f"{alertname}:{pool}:{slot}" if (pool or slot) else alertname
            a_status = str(a.get("status") or payload_status or "firing").lower()

            if a_status == "resolved":
                bucket = members.get(member)
                if isinstance(bucket, dict) and notice_key in bucket:
                    bucket.pop(notice_key, None)
                    changed = True
                    if not bucket:
                        members.pop(member, None)
            else:
                bucket = members.setdefault(member, {})
                if not isinstance(bucket, dict):
                    bucket = {}
                    members[member] = bucket
                bucket[notice_key] = {
                    "alertname": alertname,
                    "severity": str(labels.get("severity") or "warning").lower(),
                    "summary": str(ann.get("summary") or alertname)[:200],
                    "pool": pool,
                    "slot": slot,
                    "starts_at": str(a.get("startsAt") or ""),
                    "updated_epoch": ts,
                }
                changed = True

        before_cnt = sum(len(v) for v in members.values() if isinstance(v, dict))
        _prune_active_notices(state, ts, ttl_sec)
        after_cnt = sum(len(v) for v in members.values() if isinstance(v, dict))
        if changed or after_cnt != before_cnt or not path.is_file():
            state["schema_version"] = 1
            state["updated_epoch"] = ts
            state["updated_iso"] = dt.datetime.fromtimestamp(ts, tz=dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            atomic_write_json(path, state)
        return state


def _prune_user_notify_state(entries: Dict[str, Any], now_ts: int) -> None:
    stale = [
        k for k, v in entries.items()
        if not isinstance(v, dict) or (now_ts - int(v.get("last_sent_epoch", 0) or 0)) > USER_STATE_MAX_AGE_SEC
    ]
    for k in stale:
        entries.pop(k, None)
    if len(entries) > USER_STATE_MAX_ENTRIES:
        ordered = sorted(entries.items(), key=lambda kv: int((kv[1] or {}).get("last_sent_epoch", 0) or 0))
        for k, _ in ordered[: len(entries) - USER_STATE_MAX_ENTRIES]:
            entries.pop(k, None)


def _should_send_member_alert(
    entry: Optional[Dict[str, Any]],
    severity: str,
    now_ts: int,
    cooldown_sec: int,
) -> bool:
    if not isinstance(entry, dict):
        return True
    last_ts = int(entry.get("last_sent_epoch", 0) or 0)
    last_sev = str(entry.get("last_severity") or "").lower()
    if last_ts <= 0:
        return True
    # warning -> critical 升级允许穿透冷却期立即通知
    if SEVERITY_ORDER.get(severity, 0) > SEVERITY_ORDER.get(last_sev, 0):
        return True
    return (now_ts - last_ts) >= cooldown_sec


def _build_cc_for_severity(severity: str, to_addrs: List[str], explicit_cc: Optional[List[str]] = None) -> List[str]:
    candidates: List[str] = []
    if explicit_cc is not None:
        candidates.extend(explicit_cc)
    elif severity in CC_ON_SEVERITIES:
        candidates.extend(_parse_addr_list(os.environ.get("USER_NOTIFY_CC", "")))
    to_low = {x.lower() for x in to_addrs}
    out: List[str] = []
    seen = set()
    for addr in candidates:
        low = addr.lower()
        if low in to_low or low in seen or not _VALID_EMAIL_RE.match(addr):
            continue
        seen.add(low)
        out.append(addr)
    return out


def dispatch_member_alerts(payload: Dict[str, Any], now_ts: Optional[int] = None) -> Dict[str, Any]:
    """更新活跃登录提醒，并按 24h 冷却 + 分级 CC 规则定向发送成员邮件。"""
    ts = int(time.time()) if now_ts is None else int(now_ts)
    alerts = payload.get("alerts") or []
    payload_status = str(payload.get("status") or "firing").lower()

    # 无论邮件是否启用，先同步 SSH 登录横幅账本（磁盘异常时 fail-open 避免阻断主告警路径）
    try:
        update_active_member_notices(alerts, payload_status=payload_status, now_ts=ts)
    except OSError as exc:
        print(f"[alert-bridge] WARN: update_active_member_notices failed: {exc}", file=sys.stderr, flush=True)

    if not _env_truthy("USER_NOTIFY_ENABLED", default=True):
        return {"status": "disabled", "sent": 0, "skipped": 0, "details": []}

    cooldown_sec = _get_int_env("USER_NOTIFY_COOLDOWN_SEC", DEFAULT_COOLDOWN_SEC)
    directory = load_member_directory()
    state_path = DATA_DIR / USER_STATE_FILENAME
    sent = 0
    skipped = 0
    details: List[Dict[str, Any]] = []

    for a in alerts:
        member = extract_alert_member(a)
        if not member:
            continue
        a_status = str(a.get("status") or payload_status).lower()
        if a_status == "resolved":
            continue
        labels = a.get("labels") or {}
        alertname = str(labels.get("alertname") or "ClusterNotice")
        severity = str(labels.get("severity") or "warning").lower()

        info = directory.get(member)
        if not info:
            skipped += 1
            details.append({"member": member, "alertname": alertname, "result": "skipped_no_directory_entry"})
            continue
        m_state = str(info.get("state") or "active").lower()
        if m_state in INACTIVE_MEMBER_STATES:
            skipped += 1
            details.append({"member": member, "alertname": alertname, "result": f"skipped_state_{m_state}"})
            continue
        email_addr = str(info.get("email") or "").strip()
        if not _VALID_EMAIL_RE.match(email_addr):
            skipped += 1
            details.append({"member": member, "alertname": alertname, "result": "skipped_no_email"})
            continue

        state_key = f"{alertname}::{member}"
        with _STATE_LOCK:
            st_obj = read_json_file(state_path, {"schema_version": 1, "entries": {}})
            entries = st_obj.get("entries") if isinstance(st_obj.get("entries"), dict) else {}
            allow_send = _should_send_member_alert(entries.get(state_key), severity, ts, cooldown_sec)

        if not allow_send:
            skipped += 1
            details.append({"member": member, "alertname": alertname, "result": "cooldown_skipped"})
            continue

        if not configured_email_providers():
            skipped += 1
            details.append({"member": member, "alertname": alertname, "result": "no_email_provider_configured"})
            continue

        cc_addrs = _build_cc_for_severity(severity, [email_addr])
        formatted_to = _format_addr_list_with_names(
            [email_addr], directory, primary_name=str(info.get("display_name") or "")
        )
        formatted_cc = _format_addr_list_with_names(cc_addrs, directory)
        subject, text_body, html_body, tpl_vars = format_member_notice_email(
            info, member, a, cc_display=formatted_cc
        )
        ok, prov, msg = send_email_best(
            to_addrs=formatted_to,
            subject=subject,
            text_body=text_body,
            html_body=html_body,
            cc_addrs=formatted_cc,
            template_vars=tpl_vars,
        )
        if ok:
            sent += 1
            # 仅发信确认成功后才推进冷却水位
            with _STATE_LOCK:
                st_obj = read_json_file(state_path, {"schema_version": 1, "entries": {}})
                entries = st_obj.setdefault("entries", {})
                if not isinstance(entries, dict):
                    entries = {}
                    st_obj["entries"] = entries
                prev = entries.get(state_key) if isinstance(entries.get(state_key), dict) else {}
                entries[state_key] = {
                    "last_sent_epoch": ts,
                    "last_severity": severity,
                    "provider": prov,
                    "sent_count": int(prev.get("sent_count", 0) or 0) + 1,
                }
                _prune_user_notify_state(entries, ts)
                st_obj["schema_version"] = 1
                try:
                    atomic_write_json(state_path, st_obj)
                except OSError as exc:
                    print(f"[alert-bridge] WARN: persist user notify state failed: {exc}", file=sys.stderr, flush=True)
            details.append({
                "member": member,
                "email": email_addr,
                "to_header": formatted_to,
                "cc": cc_addrs,
                "cc_header": formatted_cc,
                "alertname": alertname,
                "provider": prov,
                "result": "sent",
            })
        else:
            skipped += 1
            details.append({
                "member": member,
                "alertname": alertname,
                "provider": prov,
                "result": f"send_failed:{msg[:120]}",
            })

    return {"status": "ok", "sent": sent, "skipped": skipped, "details": details}


def _markdown_to_simple_html(title: str, md: str, severity: str = "info") -> str:
    badge_color = "#c53030" if severity == "critical" else ("#c05621" if severity == "warning" else "#0b69a3")
    _, sev_zh = SEVERITY_BADGE.get(severity, ("🔵", "报告"))
    blocks: List[str] = []
    in_list = False

    def _close_list() -> None:
        nonlocal in_list
        if in_list:
            blocks.append("</ul>")
            in_list = False

    for raw_line in (md or "").splitlines():
        line = raw_line.rstrip()
        stripped = line.strip()
        if not stripped:
            _close_list()
            continue
        if stripped.startswith("### ") or stripped.startswith("## "):
            _close_list()
            heading = stripped.lstrip("#").strip()
            blocks.append(f"<h3 style='margin:14px 0 6px;font-size:14px;color:#102a43;'>{_inline_md_to_html(heading)}</h3>")
            continue
        m_li = re.match(r"^(\s*)[-*]\s+(.*)$", line)
        if m_li:
            if not in_list:
                blocks.append("<ul style='margin:4px 0 10px;padding-left:20px;'>")
                in_list = True
            indent_px = 14 if len(m_li.group(1)) >= 2 else 0
            style = f"margin:3px 0;font-size:13px;color:#243b53;margin-left:{indent_px}px;"
            blocks.append(f"<li style='{style}'>{_inline_md_to_html(m_li.group(2))}</li>")
            continue
        _close_list()
        blocks.append(f"<p style='margin:6px 0;font-size:13px;color:#243b53;'>{_inline_md_to_html(stripped)}</p>")
    _close_list()

    body_inner = "\n".join(blocks)
    pill_bg, pill_fg, pill_bd = _badge_palette(badge_color)
    return (
        f"<!doctype html><html>{_email_head_html()}"
        "<body class='opl-mail-body' style='margin:0;padding:20px 14px;background:#f8f9fb;font-family:Inter,-apple-system,BlinkMacSystemFont,\"PingFang SC\",\"Microsoft YaHei\",sans-serif;'>"
        f"<div class='opl-mail-card' style='max-width:720px;margin:0 auto;background:#ffffff;border:1px solid #e5e7eb;border-top:4px solid {badge_color};border-radius:12px;overflow:hidden;box-shadow:0 8px 24px -8px rgba(17,17,17,0.06);'>"
        "<div class='opl-mail-hdr' style='padding:18px 24px 16px;background:#ffffff;border-bottom:1px solid #eceef2;'>"
        "<div>"
        f"<span class='opl-mail-muted' style='font-size:12px;font-weight:600;color:#526071;letter-spacing:.2px;'>{html.escape(STEWARD_TITLE)}</span>"
        f"<span style='display:inline-block;margin-left:8px;padding:2px 9px;font-size:11.5px;font-weight:600;color:{pill_fg};background:{pill_bg};border:1px solid {pill_bd};border-radius:999px;'>运维汇总 · {html.escape(sev_zh)}</span>"
        "</div>"
        f"<h1 class='hdr-title' style='margin:10px 0 0;font-size:18px;line-height:1.4;font-weight:700;color:#171717;'>{html.escape(title)}</h1>"
        "</div>"
        f"<div class='opl-mail-val opl-tabular' style='padding:18px 24px;line-height:1.65;font-variant-numeric:tabular-nums;'>{body_inner}</div>"
        "<div class='opl-mail-ftr' style='padding:14px 24px;background:#f8f9fb;border-top:1px solid #eceef2;'>"
        "<p class='opl-mail-muted' style='margin:0;font-size:12.5px;color:#526071;'>"
        f"<a class='opl-mail-link' href='{html.escape(PORTAL_URL)}' style='color:#0369a1;text-decoration:none;font-weight:600;'>运维看板</a>"
        " &nbsp;·&nbsp; "
        f"<a class='opl-mail-link' href='{html.escape(COST_URL)}' style='color:#0369a1;text-decoration:none;font-weight:600;'>成本中心</a>"
        "</p></div></div></body></html>"
    )


def _infer_digest_kind(payload: Dict[str, Any], title: str) -> str:
    raw = str(payload.get("kind") or "").strip().lower()
    if raw in ("weekly", "drift", "general"):
        return raw
    if "每周" in title or "周报" in title:
        return "weekly"
    if "漂移" in title:
        return "drift"
    return "general"


def _resolve_digest_email_to(kind: str) -> List[str]:
    if kind == "weekly":
        spec = os.environ.get("WEEKLY_DIGEST_EMAIL_TO", "").strip()
        if spec:
            return _parse_addr_list(spec)
    elif kind == "drift":
        # Drift digests have a dedicated opt-in recipient list; never silently inherit ADMIN_EMAIL_TO.
        return _parse_addr_list(os.environ.get("DRIFT_EMAIL_TO", "").strip())
    return _parse_addr_list(os.environ.get("ADMIN_EMAIL_TO", "") or os.environ.get("SMTP_TO", ""))


def _admin_email_min_severity() -> str:
    raw = os.environ.get("ADMIN_EMAIL_MIN_SEVERITY", "").strip().lower()
    return raw if raw in SEVERITY_ORDER else ""


def _admin_email_allowed_for_severity(severity: str) -> bool:
    min_sev = _admin_email_min_severity()
    if not min_sev:
        return True
    return SEVERITY_ORDER.get(str(severity or "").strip().lower(), 0) >= SEVERITY_ORDER[min_sev]


def _digest_source_key(payload: Dict[str, Any], title: str) -> str:
    raw_src = str(payload.get("source") or "").strip().lower()
    if raw_src:
        return re.sub(r"[^a-z0-9._:-]+", "-", raw_src)[:80]
    norm = re.sub(r"\d+", "#", str(title or "").strip().lower())
    norm = re.sub(r"\s+", " ", norm)
    return hashlib.sha1(norm.encode("utf-8")).hexdigest()[:16]


def _should_send_digest_general(
    entry: Optional[Dict[str, Any]],
    severity: str,
    now_ts: int,
    cooldown_sec: int,
) -> bool:
    if cooldown_sec <= 0 or not isinstance(entry, dict):
        return True
    last_ts = int(entry.get("last_sent_epoch", 0) or 0)
    last_sev = str(entry.get("last_severity") or "").lower()
    if last_ts <= 0:
        return True
    # 严重等级升级（如 warning -> critical）允许穿透冷却期立即通知
    if SEVERITY_ORDER.get(str(severity or "").lower(), 0) > SEVERITY_ORDER.get(last_sev, 0):
        return True
    return (now_ts - last_ts) >= cooldown_sec


def _prune_digest_cooldown_state(entries: Dict[str, Any], now_ts: int) -> None:
    stale = [
        k for k, v in entries.items()
        if not isinstance(v, dict) or (now_ts - int(v.get("last_sent_epoch", 0) or 0)) > USER_STATE_MAX_AGE_SEC
    ]
    for k in stale:
        entries.pop(k, None)
    if len(entries) > DIGEST_COOLDOWN_MAX_ENTRIES:
        ordered = sorted(entries.items(), key=lambda kv: int((kv[1] or {}).get("last_sent_epoch", 0) or 0))
        for k, _ in ordered[: len(entries) - DIGEST_COOLDOWN_MAX_ENTRIES]:
            entries.pop(k, None)


def _has_external_webhook_configured() -> bool:
    return any(
        os.environ.get(k, "").strip()
        for k in ("FEISHU_WEBHOOK_URL", "WECOM_WEBHOOK_URL", "BARK_URL", "NTFY_URL")
    )


def dispatch_channels(
    title: str,
    markdown_text: str,
    severity: str = "warning",
    email_to_override: Optional[List[str]] = None,
    html_body: str = "",
    enforce_min_severity: bool = False,
) -> Dict[str, str]:
    """向已配置的全部管理员通知渠道分发消息（未配置则跳过，单项失败不阻断其余渠道）。"""
    results: Dict[str, str] = {}
    proxy_url = os.environ.get("OUTBOUND_PROXY_URL", "").strip() or None

    # 1. 飞书群机器人（直连）
    feishu_url = os.environ.get("FEISHU_WEBHOOK_URL", "").strip()
    if feishu_url:
        payload: Dict[str, Any] = {
            "msg_type": "interactive",
            "card": {
                "header": {
                    "template": "green" if "[已恢复]" in title else ("red" if severity == "critical" else "orange"),
                    "title": {"tag": "plain_text", "content": title[:120]},
                },
                "elements": [{"tag": "markdown", "content": markdown_text[:3500]}],
            },
        }
        secret = os.environ.get("FEISHU_SECRET", "").strip()
        if secret:
            ts = int(time.time())
            payload["timestamp"] = str(ts)
            payload["sign"] = feishu_sign(secret, ts)
        st, msg = http_post(
            feishu_url,
            json.dumps(payload, ensure_ascii=False).encode("utf-8"),
            {"Content-Type": "application/json; charset=utf-8"},
        )
        results["feishu"] = f"http_{st}:{msg[:80]}"

    # 2. 企业微信群机器人（直连）
    wecom_url = os.environ.get("WECOM_WEBHOOK_URL", "").strip()
    if wecom_url:
        wecom_body = json.dumps(
            {"msgtype": "markdown", "markdown": {"content": markdown_text[:3800]}},
            ensure_ascii=False,
        ).encode("utf-8")
        st, msg = http_post(wecom_url, wecom_body, {"Content-Type": "application/json; charset=utf-8"})
        results["wecom"] = f"http_{st}:{msg[:80]}"

    # 3. Bark（按需走代理或直连）
    bark_url = os.environ.get("BARK_URL", "").strip()
    if bark_url:
        bark_payload = {
            "title": title[:120],
            "body": markdown_text.replace("**", "")[:1500],
            "group": BARK_GROUP,
            "level": "timeSensitive" if severity == "critical" else "active",
            "url": PORTAL_URL,
        }
        st, msg = http_post(
            bark_url,
            json.dumps(bark_payload, ensure_ascii=False).encode("utf-8"),
            {"Content-Type": "application/json; charset=utf-8"},
            proxy_url=proxy_url,
        )
        results["bark"] = f"http_{st}:{msg[:80]}"

    # 4. ntfy
    ntfy_url = os.environ.get("NTFY_URL", "").strip()
    if ntfy_url:
        hdrs = {
            "Title": title[:100].encode("utf-8").decode("latin-1", errors="ignore"),
            "Priority": "urgent" if severity == "critical" else "default",
            "Tags": "rotating_light" if severity == "critical" else "bell",
        }
        st, msg = http_post(ntfy_url, markdown_text.encode("utf-8"), hdrs, proxy_url=proxy_url)
        results["ntfy"] = f"http_{st}:{msg[:80]}"

    # 5. 统一管理员邮件通道（Resend / Tencent SES / SMTP 自动选路）
    admin_to: List[str] = []
    if email_to_override is not None:
        if enforce_min_severity and email_to_override and not _admin_email_allowed_for_severity(severity):
            results["email_filtered"] = f"below_min_severity:{severity}<{_admin_email_min_severity()}"
        else:
            admin_to = email_to_override
    else:
        raw_admin_to = _parse_addr_list(os.environ.get("ADMIN_EMAIL_TO", "") or os.environ.get("SMTP_TO", ""))
        if raw_admin_to and not _admin_email_allowed_for_severity(severity):
            results["email_filtered"] = f"below_min_severity:{severity}<{_admin_email_min_severity()}"
        else:
            admin_to = raw_admin_to
    if admin_to and configured_email_providers():
        rendered_html = html_body or _markdown_to_simple_html(title, markdown_text, severity=severity)
        ok, prov, detail = send_email_best(
            to_addrs=admin_to,
            subject=title,
            text_body=markdown_text,
            html_body=rendered_html,
        )
        results[f"email_{prov}"] = "ok" if ok else f"err:{detail[:100]}"

    if not results:
        results["local_only"] = "no_external_webhook_configured"
    return results


def handle_notify_user(payload: Dict[str, Any], now_ts: Optional[int] = None) -> Tuple[int, Dict[str, Any]]:
    """处理 POST /notify-user 请求（支持显式 username 查表、dry_run 预览、cooldown 控制）。"""
    ts = int(time.time()) if now_ts is None else int(now_ts)
    username = str(payload.get("username") or "").strip().lower()
    raw_to = str(payload.get("to_email") or "").strip()
    subject = str(payload.get("subject") or "").strip()
    body_text = str(payload.get("body_text") or "").strip()
    body_html = str(payload.get("body_html") or "").strip()
    severity = str(payload.get("severity") or "info").strip().lower()
    alertname = str(payload.get("alertname") or "").strip()
    dry_run = bool(payload.get("dry_run", False))
    bypass_cooldown = bool(payload.get("bypass_cooldown", True))

    directory = load_member_directory()
    info = directory.get(username, {}) if username else {}
    to_addrs = _parse_addr_list(raw_to) if raw_to else _parse_addr_list(str(info.get("email") or ""))
    if not to_addrs:
        return 400, {"ok": False, "error": "missing_recipient_email", "username": username}

    explicit_cc = _parse_addr_list(str(payload.get("cc") or "")) if "cc" in payload else None
    cc_addrs = _build_cc_for_severity(severity, to_addrs, explicit_cc=explicit_cc)
    formatted_to = _format_addr_list_with_names(
        to_addrs, directory, primary_name=str(info.get("display_name") or "")
    )
    formatted_cc = _format_addr_list_with_names(cc_addrs, directory)

    if not subject or not body_text:
        if payload.get("alert") and isinstance(payload["alert"], dict):
            s_auto, t_auto, h_auto, tpl_vars = format_member_notice_email(
                info, username or "member", payload["alert"], cc_display=formatted_cc
            )
            subject = subject or s_auto
            body_text = body_text or t_auto
            body_html = body_html or h_auto
        else:
            subject = subject or f"[{BRAND_SHORT}] 集群通知 ({username or to_addrs[0]})"
            body_text = body_text or f"请登录 {PORTAL_URL} 查看集群通知。"
            tpl_vars = None
    else:
        tpl_vars = None

    if not body_html:
        raw_dn = str(info.get("display_name") or "").strip()
        display_name = raw_dn or username or to_addrs[0]
        greeting = (
            f"{display_name}（账号：{username}），你好："
            if (username and raw_dn and raw_dn != username)
            else f"{display_name}，你好："
        )
        recipient_meta = (
            f"{display_name} ({username}) <{to_addrs[0]}>"
            if (username and len(to_addrs) == 1)
            else ", ".join(formatted_to)
        )
        meta_rows: List[Tuple[str, str]] = [("主送对象", recipient_meta)]
        if formatted_cc:
            meta_rows.append(("抄送", ", ".join(formatted_cc)))
        meta_rows.append(
            ("发送时间", fmt_bj_time(dt.datetime.fromtimestamp(ts, tz=dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")))
        )
        _, sev_zh = SEVERITY_BADGE.get(severity, ("🔵", "提示"))
        badge_color = "#c53030" if severity == "critical" else ("#c05621" if severity == "warning" else "#0b69a3")
        body_html = _render_html_shell(
            title=subject,
            greeting=greeting,
            badge_text=sev_zh,
            badge_color=badge_color,
            intro=body_text,
            meta_rows=meta_rows,
            commands=[],
            portal_url=PORTAL_URL,
            docs_url=DOCS_URL,
            reply_hint="如有疑问请直接回复本邮件联系管理员。",
        )

    providers = configured_email_providers()

    if alertname and username and not bypass_cooldown and not dry_run:
        state_path = DATA_DIR / USER_STATE_FILENAME
        cooldown_sec = _get_int_env("USER_NOTIFY_COOLDOWN_SEC", DEFAULT_COOLDOWN_SEC)
        state_key = f"{alertname}::{username}"
        with _STATE_LOCK:
            st_obj = read_json_file(state_path, {"schema_version": 1, "entries": {}})
            entries = st_obj.get("entries") if isinstance(st_obj.get("entries"), dict) else {}
            if not _should_send_member_alert(entries.get(state_key), severity, ts, cooldown_sec):
                return 200, {"ok": True, "skipped": "cooldown_skipped", "username": username, "to": to_addrs}

    if dry_run:
        return 200, {
            "ok": True,
            "dry_run": True,
            "username": username,
            "to": to_addrs,
            "to_header": formatted_to,
            "cc": cc_addrs,
            "cc_header": formatted_cc,
            "subject": subject,
            "providers_configured": providers,
            "preview_text": body_text[:600],
        }

    ok, prov, detail = send_email_best(
        to_addrs=formatted_to,
        subject=subject,
        text_body=body_text,
        html_body=body_html,
        cc_addrs=formatted_cc,
        template_vars=tpl_vars,
    )
    if ok and alertname and username:
        state_path = DATA_DIR / USER_STATE_FILENAME
        state_key = f"{alertname}::{username}"
        with _STATE_LOCK:
            st_obj = read_json_file(state_path, {"schema_version": 1, "entries": {}})
            entries = st_obj.setdefault("entries", {})
            prev = entries.get(state_key) if isinstance(entries.get(state_key), dict) else {}
            entries[state_key] = {
                "last_sent_epoch": ts,
                "last_severity": severity,
                "provider": prov,
                "sent_count": int(prev.get("sent_count", 0) or 0) + 1,
            }
            _prune_user_notify_state(entries, ts)
            st_obj["schema_version"] = 1
            atomic_write_json(state_path, st_obj)

    append_event_jsonl({
        "ts": dt.datetime.fromtimestamp(ts, tz=dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "type": "notify_user",
        "username": username,
        "to": to_addrs,
        "to_header": formatted_to,
        "cc": cc_addrs,
        "cc_header": formatted_cc,
        "subject": subject,
        "severity": severity,
        "ok": ok,
        "provider": prov,
        "detail": detail[:120],
    })
    return (200 if ok else 502), {
        "ok": ok,
        "username": username,
        "to": to_addrs,
        "to_header": formatted_to,
        "cc": cc_addrs,
        "cc_header": formatted_cc,
        "provider": prov,
        "detail": detail,
    }


def parse_syslog_packet(raw_bytes: bytes, peer_ip: str) -> Dict[str, Any]:
    """兼容 RFC3164/RFC5424 精简 Syslog 解析为 VictoriaLogs JSON 记录。"""
    text = raw_bytes.decode("utf-8", errors="replace").strip()
    sev = "info"
    pri_m = re.match(r"^<(\d+)>(.*)$", text)
    if pri_m:
        pri = int(pri_m.group(1))
        sev = SYSLOG_SEV_NAMES[pri & 0x7]
        text = pri_m.group(2).lstrip()

    now_iso = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    host = peer_ip
    app = "syslog"
    msg = text

    m5424 = re.match(r"^1\s+(\S+)\s+(\S+)\s+(\S+)\s+\S+\s+\S+\s+(?:\[.*?\]|-)\s*(.*)$", text)
    if m5424:
        _, host, app, msg = m5424.groups()
    else:
        m3164 = re.match(r"^[A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2}\s+(\S+)\s+([^:\s\[]+)(?:\[\d+\])?:\s*(.*)$", text)
        if m3164:
            host, app, msg = m3164.groups()

    return {
        "_time": now_iso,
        "_msg": msg or text,
        "host": host,
        "peer_ip": peer_ip,
        "app": app,
        "severity": sev,
    }


class SyslogUDPHandler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        data = self.request[0]
        peer_ip = self.client_address[0]
        rec = parse_syslog_packet(data, peer_ip)
        try:
            _LOG_QUEUE.put_nowait(rec)
        except queue.Full:
            try:
                _LOG_QUEUE.get_nowait()
                _LOG_QUEUE.put_nowait(rec)
            except Exception:
                pass


def syslog_flusher_loop(vlogs_url: str, stop_ev: threading.Event) -> None:
    while not stop_ev.is_set():
        batch: List[Dict[str, Any]] = []
        try:
            item = _LOG_QUEUE.get(timeout=2.0)
            batch.append(item)
            while len(batch) < 100:
                batch.append(_LOG_QUEUE.get_nowait())
        except queue.Empty:
            pass
        if not batch or not vlogs_url:
            continue
        ndjson = ("\n".join(json.dumps(x, ensure_ascii=False) for x in batch) + "\n").encode("utf-8")
        http_post(vlogs_url, ndjson, {"Content-Type": "application/stream+json"}, timeout=5.0)


class BridgeHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt: str, *args: Any) -> None:
        return

    def send_json(self, code: int, obj: Any) -> None:
        raw = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def read_json_body(self) -> Dict[str, Any]:
        clen = int(self.headers.get("Content-Length", "0") or 0)
        if clen <= 0 or clen > 2 * 1024 * 1024:
            return {}
        raw = self.rfile.read(clen).decode("utf-8", errors="replace")
        return json.loads(raw)

    def _is_loopback_client(self) -> bool:
        try:
            raw_ip = str(self.client_address[0])
            addr = ipaddress.ip_address(raw_ip)
            if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
                addr = addr.ipv4_mapped
            return addr.is_loopback
        except (IndexError, ValueError):
            return False

    def _is_trusted_cidr_client(self) -> bool:
        raw_cidrs = os.environ.get("ALERT_BRIDGE_TRUSTED_CIDRS", "").strip()
        if not raw_cidrs:
            return False
        try:
            addr = ipaddress.ip_address(str(self.client_address[0]))
            if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
                addr = addr.ipv4_mapped
        except (IndexError, ValueError):
            return False
        for tok in re.split(r"[,;\s]+", raw_cidrs):
            if not tok:
                continue
            try:
                if addr in ipaddress.ip_network(tok, strict=False):
                    return True
            except ValueError:
                continue
        return False

    def _check_endpoint_auth(self) -> bool:
        expected_token = os.environ.get("ALERT_BRIDGE_AUTH_TOKEN", "").strip()
        if expected_token:
            auth_hdr = str(self.headers.get("Authorization") or "")
            scheme, _, provided = auth_hdr.partition(" ")
            if scheme.lower() != "bearer" or not provided or not hmac.compare_digest(provided.strip(), expected_token):
                self.send_json(401, {"error": "unauthorized"})
                return False
            return True
        if self._is_loopback_client() or self._is_trusted_cidr_client():
            return True
        self.send_json(403, {"error": "auth_token_required_for_non_loopback"})
        return False

    def do_GET(self) -> None:
        path = urllib.parse.urlparse(self.path).path
        if path == "/healthz":
            wd = read_json_file(DATA_DIR / "watchdog.json", {})
            now = int(time.time())
            last_wd = int(wd.get("last_seen_epoch", 0) or 0)
            active_obj = read_json_file(DATA_DIR / ACTIVE_NOTICES_FILENAME, {"members": {}})
            active_members = active_obj.get("members") if isinstance(active_obj.get("members"), dict) else {}
            active_cnt = sum(len(v) for v in active_members.values() if isinstance(v, dict))
            self.send_json(200, {
                "ok": True,
                "now": now,
                "watchdog_last_seen_epoch": last_wd,
                "watchdog_age_seconds": (now - last_wd) if last_wd else None,
                "watchdog_last_iso": wd.get("last_seen_iso"),
                "syslog_queue_depth": _LOG_QUEUE.qsize(),
                "email_providers_configured": configured_email_providers(),
                "admin_email_recipients_count": len(_parse_addr_list(os.environ.get("ADMIN_EMAIL_TO", "") or os.environ.get("SMTP_TO", ""))),
                "admin_email_min_severity": _admin_email_min_severity() or "all",
                "user_notify_enabled": _env_truthy("USER_NOTIFY_ENABLED", default=True),
                "weekly_digest_recipients_count": len(_resolve_digest_email_to("weekly")),
                "member_directory_count": len(load_member_directory()),
                "active_member_notices_count": active_cnt,
            })
            return
        if path == "/recent":
            if not self._check_endpoint_auth():
                return
            self.send_json(200, {"events": read_recent_events(50)})
            return
        self.send_json(404, {"error": "not_found"})

    def do_POST(self) -> None:
        global _LAST_WD_FORWARD
        path = urllib.parse.urlparse(self.path).path
        if not self._check_endpoint_auth():
            return
        try:
            payload = self.read_json_body()
        except Exception as exc:
            self.send_json(400, {"error": f"invalid_json: {exc}"})
            return

        if path == "/webhook":
            title, md, worst = format_alertmanager_zh(payload)
            dispatch_res = dispatch_channels(title, md, severity=worst)
            member_res = dispatch_member_alerts(payload)
            append_event_jsonl({
                "ts": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "type": "alertmanager",
                "title": title,
                "severity": worst,
                "status": payload.get("status", ""),
                "alert_count": len(payload.get("alerts") or []),
                "dispatch": dispatch_res,
                "member_notify": member_res,
            })
            self.send_json(200, {"ok": True, "title": title, "dispatch": dispatch_res, "member_notify": member_res})
            return

        if path == "/notify-user":
            code, resp = handle_notify_user(payload)
            self.send_json(code, resp)
            return

        if path == "/watchdog":
            now = int(time.time())
            now_iso = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            hb_url = os.environ.get("WATCHDOG_HEARTBEAT_URL", "").strip()
            proxy_url = os.environ.get("OUTBOUND_PROXY_URL", "").strip() or None
            min_interval = int(os.environ.get("WATCHDOG_HEARTBEAT_INTERVAL_SEC", str(WATCHDOG_DEFAULT_INTERVAL_SEC)))
            fwd_status = "unconfigured"
            if hb_url:
                with _WD_LOCK:
                    due = (now - _LAST_WD_FORWARD) >= min_interval
                    if due:
                        _LAST_WD_FORWARD = now
                if due:
                    body = json.dumps({"source": WATCHDOG_SOURCE_ID, "ts": now, "iso": now_iso}).encode("utf-8")
                    st, msg = http_post(hb_url, body, {"Content-Type": "application/json"}, timeout=8.0, proxy_url=proxy_url)
                    fwd_status = f"http_{st}:{msg[:60]}"
                else:
                    fwd_status = "throttled_ok"
            resp_wd: Dict[str, Any] = {"ok": True, "ts": now, "forward": fwd_status}
            try:
                atomic_write_json(DATA_DIR / "watchdog.json", {
                    "last_seen_epoch": now,
                    "last_seen_iso": now_iso,
                    "forward_status": fwd_status,
                })
            except OSError as exc:
                print(f"[alert-bridge] WARN: persist watchdog.json failed: {exc}", file=sys.stderr, flush=True)
                resp_wd["persist_error"] = str(exc)[:120]
            self.send_json(200, resp_wd)
            return

        if path == "/digest":
            title = str(payload.get("title") or DEFAULT_DIGEST_TITLE)
            md = str(payload.get("markdown") or "")
            sev = str(payload.get("severity") or "info").lower()
            kind = _infer_digest_kind(payload, title)
            email_to = _resolve_digest_email_to(kind)
            enforce_min_sev = (kind == "general")
            would_filter_email = bool(enforce_min_sev and email_to and not _admin_email_allowed_for_severity(sev))
            source_key = _digest_source_key(payload, title)
            cooldown_sec = _get_int_env("DIGEST_GENERAL_COOLDOWN_SEC", DEFAULT_DIGEST_COOLDOWN_SEC)
            bypass_cd = bool(payload.get("bypass_cooldown", False))
            if payload.get("dry_run"):
                self.send_json(200, {
                    "ok": True,
                    "dry_run": True,
                    "kind": kind,
                    "source": source_key,
                    "title": title,
                    "email_to": email_to,
                    "would_filter_email": would_filter_email,
                    "cooldown_sec": cooldown_sec if enforce_min_sev else 0,
                    "providers_configured": configured_email_providers(),
                })
                return
            now_ts = int(time.time())
            would_deliver_email = bool(email_to and not would_filter_email and configured_email_providers())
            would_deliver_any = would_deliver_email or _has_external_webhook_configured()
            if enforce_min_sev and not bypass_cd and cooldown_sec > 0 and would_deliver_any:
                cd_path = DATA_DIR / DIGEST_COOLDOWN_FILENAME
                with _STATE_LOCK:
                    cd_state = read_json_file(cd_path, {"schema_version": 1, "entries": {}})
                    cd_entries = cd_state.get("entries")
                    if not isinstance(cd_entries, dict):
                        cd_entries = {}
                    allow_digest = _should_send_digest_general(cd_entries.get(source_key), sev, now_ts, cooldown_sec)
                if not allow_digest:
                    skip_res = {"digest_cooldown_skipped": f"{source_key}:{cooldown_sec}s"}
                    append_event_jsonl({
                        "ts": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                        "type": "digest",
                        "kind": kind,
                        "source": source_key,
                        "title": title,
                        "severity": sev,
                        "email_to_count": len(email_to),
                        "dispatch": skip_res,
                    })
                    self.send_json(200, {
                        "ok": True,
                        "kind": kind,
                        "skipped": "digest_cooldown",
                        "source": source_key,
                        "cooldown_sec": cooldown_sec,
                        "dispatch": skip_res,
                    })
                    return
            html_doc = _markdown_to_simple_html(title, md, severity=sev)
            dispatch_res = dispatch_channels(
                title,
                md,
                severity=sev,
                email_to_override=email_to,
                html_body=html_doc,
                enforce_min_severity=enforce_min_sev,
            )
            if enforce_min_sev and cooldown_sec > 0:
                delivered_ok = any(
                    (k.startswith("email_") and v == "ok")
                    or (k in ("feishu", "wecom", "bark", "ntfy") and v.startswith("http_2"))
                    for k, v in dispatch_res.items()
                )
                if delivered_ok:
                    cd_path = DATA_DIR / DIGEST_COOLDOWN_FILENAME
                    try:
                        with _STATE_LOCK:
                            cd_state = read_json_file(cd_path, {"schema_version": 1, "entries": {}})
                            cd_entries = cd_state.get("entries")
                            if not isinstance(cd_entries, dict):
                                cd_entries = {}
                            cd_entries[source_key] = {
                                "last_sent_epoch": now_ts,
                                "last_severity": sev,
                                "last_title": title[:120],
                            }
                            _prune_digest_cooldown_state(cd_entries, now_ts)
                            cd_state["schema_version"] = 1
                            cd_state["entries"] = cd_entries
                            atomic_write_json(cd_path, cd_state)
                    except OSError as exc:
                        print(f"[alert-bridge] WARN: persist {DIGEST_COOLDOWN_FILENAME} failed: {exc}", file=sys.stderr, flush=True)
            append_event_jsonl({
                "ts": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "type": "digest",
                "kind": kind,
                "source": source_key,
                "title": title,
                "severity": sev,
                "email_to_count": len(email_to),
                "dispatch": dispatch_res,
            })
            self.send_json(200, {"ok": True, "kind": kind, "email_to": email_to, "dispatch": dispatch_res})
            return

        self.send_json(404, {"error": "not_found"})


def self_test() -> int:
    import tempfile
    import unittest.mock as mock

    sig = feishu_sign("sec123", 1700000000)
    assert isinstance(sig, str) and len(sig) > 20

    # 1. Alertmanager 中文卡片格式化
    sample_am = {
        "status": "firing",
        "commonLabels": {"alertname": "IcfsOsdDown", "severity": "critical"},
        "alerts": [{
            "status": "firing",
            "labels": {"alertname": "IcfsOsdDown", "node": "stor-pool2p-01", "severity": "critical"},
            "annotations": {"summary": "pool2p has 2 OSDs down", "description": "osd.1, osd.2 down"},
            "startsAt": "2026-12-14T01:30:00Z",
        }],
    }
    title, md, worst = format_alertmanager_zh(sample_am)
    assert worst == "critical" and "严重告警" in title and "stor-pool2p-01" in md and "09:30:00 CST" in md

    # 2. Syslog RFC3164 解析
    rec = parse_syslog_packet(b"<132>Dec 14 09:31:02 gpu-tier1-01 kernel: NVRM: Xid (PCI:0000:07:00): 79", "192.0.2.9")
    assert rec["host"] == "gpu-tier1-01" and rec["app"] == "kernel" and rec["severity"] == "warning"

    # 3. 腾讯云 TC3-HMAC-SHA256 确定性签名
    h1 = tencent_tc3_headers(
        "test-id-placeholder",
        "test-key-placeholder",
        "ses",
        "ses.tencentcloudapi.com",
        "SendEmail",
        "2020-10-02",
        "ap-guangzhou",
        b'{"Subject":"hi"}',
        timestamp=1700000000,
    )
    h2 = tencent_tc3_headers(
        "test-id-placeholder",
        "test-key-placeholder",
        "ses",
        "ses.tencentcloudapi.com",
        "SendEmail",
        "2020-10-02",
        "ap-guangzhou",
        b'{"Subject":"hi"}',
        timestamp=1700000000,
    )
    assert h1["Authorization"] == h2["Authorization"]
    assert "TC3-HMAC-SHA256 Credential=test-id-placeholder/2023-11-14/ses/tc3_request" in h1["Authorization"]
    assert "SignedHeaders=content-type;host;x-tc-action" in h1["Authorization"]

    # 4. 成员识别与系统目录排除 + HTML 转义
    assert extract_alert_member({"labels": {"member": "member20"}}) == "member20"
    assert extract_alert_member({"labels": {"user": "alice"}}) == "alice"
    assert extract_alert_member({"labels": {"member": "argo"}}) == ""
    assert extract_alert_member({"labels": {"member": "root"}}) == ""
    assert extract_alert_member({"labels": {"member": "../bad"}}) == ""

    subj, txt_b, html_b, tpl_v = format_member_notice_email(
        {"display_name": "测试<用户>", "email": "alice@example.org"},
        "alice",
        {
            "labels": {"alertname": "IcfsSmallFileSpikeWarning", "severity": "warning", "pool": "pool1p", "slot": "projects", "member": "alice"},
            "annotations": {"summary": "净增 200000 文件", "description": "请容器化"},
            "startsAt": "2026-12-25T10:00:00Z",
        },
    )
    assert "opl-files" in txt_b and "opl-pack" in txt_b and "/pool/pool1p/projects/alice" in subj
    assert "&lt;用户&gt;" in html_b and "<script>" not in html_b and tpl_v["recipient_name"] == "测试<用户>"

    # 5. 双引擎选路、自动降级、冷却防轰炸、升级穿透、失败不推进水位、活跃横幅账本
    global DATA_DIR
    orig_dir = DATA_DIR
    with tempfile.TemporaryDirectory() as td:
        DATA_DIR = Path(td)
        atomic_write_json(DATA_DIR / "watchdog.json", {"last_seen_epoch": 123, "last_seen_iso": "ok"})
        assert json.loads((DATA_DIR / "watchdog.json").read_text())["last_seen_epoch"] == 123
        append_event_jsonl({"title": "t1"})
        assert len(read_recent_events(10)) == 1

        atomic_write_json(DATA_DIR / MEMBER_DIR_FILENAME, {
            "schema_version": 1,
            "members": {
                "alice": {"display_name": "Alice", "email": "alice@example.org", "state": "active"},
                "admin1": {"display_name": "Admin1", "email": "admin@example.org", "state": "active"},
                "olduser": {"display_name": "Old", "email": "old@example.org", "state": "retired"},
            },
        })
        load_member_directory(force=True)

        fake_env = {
            "EMAIL_PROVIDER": "auto",
            "RESEND_API_KEY": "placeholder-resend-token",
            "RESEND_FROM": "HPC <hpc-notify@example.org>",
            "TENCENT_SES_SECRET_ID": "placeholder-id",
            "TENCENT_SES_SECRET_KEY": "placeholder-key",
            "TENCENT_SES_FROM": "hpc@example.org",
            "TENCENT_SES_TEMPLATE_ID": "12345",
            "USER_NOTIFY_ENABLED": "1",
            "USER_NOTIFY_COOLDOWN_SEC": "86400",
            "USER_NOTIFY_CC": "admin@example.org",
            "USER_NOTIFY_REPLY_TO": "admin@example.org",
        }
        sent_calls: List[Dict[str, Any]] = []

        def fake_resend(to_addrs, subject, text_body, html_body="", cc_addrs=None, reply_to="", timeout=12.0):
            sent_calls.append({"prov": "resend", "to": to_addrs, "cc": cc_addrs, "subject": subject, "html": html_body})
            return True, "http_200:ok"

        def fake_resend_fail(*args, **kwargs):
            return False, "http_503:down"

        def fake_ses(to_addrs, subject, text_body, html_body="", cc_addrs=None, reply_to="", template_vars=None, timeout=12.0):
            sent_calls.append({"prov": "tencent_ses", "to": to_addrs, "cc": cc_addrs, "tpl": template_vars})
            return True, "http_200:ok"

        with mock.patch.dict(os.environ, fake_env, clear=False):
            assert configured_email_providers() == ["resend", "tencent_ses"]

            # auto 降级测试: resend 失败 -> 自动回退 tencent_ses
            with mock.patch.object(sys.modules[__name__], "send_email_resend", side_effect=fake_resend_fail), \
                 mock.patch.object(sys.modules[__name__], "send_email_tencent_ses", side_effect=fake_ses):
                ok_fb, prov_fb, _ = send_email_best(["alice@example.org"], "test", "body")
                assert ok_fb and prov_fb == "tencent_ses"
            sent_calls.clear()

            # 首次 warning 发送：不带 CC；同时写入活跃横幅；retired 跳过
            am_warn = {
                "status": "firing",
                "alerts": [
                    {
                        "status": "firing",
                        "labels": {"alertname": "IcfsSmallFileSpikeWarning", "severity": "warning", "pool": "pool1p", "slot": "projects", "member": "alice"},
                        "annotations": {"summary": "alice 200k"},
                        "startsAt": "2026-12-26T01:00:00Z",
                    },
                    {
                        "status": "firing",
                        "labels": {"alertname": "IcfsSmallFileSpikeWarning", "severity": "warning", "pool": "pool1p", "slot": "projects", "member": "olduser"},
                        "annotations": {"summary": "olduser"},
                    },
                ],
            }
            with mock.patch.object(sys.modules[__name__], "send_email_resend", side_effect=fake_resend):
                r1 = dispatch_member_alerts(am_warn, now_ts=1000)
                assert r1["sent"] == 1 and r1["skipped"] == 1
                assert sent_calls[0]["cc"] == []
                active = read_json_file(DATA_DIR / ACTIVE_NOTICES_FILENAME, {})
                assert "alice" in active["members"]

                # 1 小时后重复 warning -> 冷却跳过
                r2 = dispatch_member_alerts(am_warn, now_ts=4600)
                assert r2["sent"] == 0 and r2["details"][0]["result"] == "cooldown_skipped"

                # 升级为 critical -> 穿透冷却并自动 CC 管理员
                am_crit = {
                    "status": "firing",
                    "alerts": [{
                        "status": "firing",
                        "labels": {"alertname": "IcfsSmallFileSpikeWarning", "severity": "critical", "pool": "pool1p", "slot": "projects", "member": "alice"},
                        "annotations": {"summary": "alice 1M"},
                    }],
                }
                r3 = dispatch_member_alerts(am_crit, now_ts=5000)
                assert r3["sent"] == 1
                assert sent_calls[-1]["to"] == ["Alice <alice@example.org>"]
                assert sent_calls[-1]["cc"] == ["Admin1 <admin@example.org>"]
                assert r3["details"][0]["email"] == "alice@example.org"
                assert r3["details"][0]["to_header"] == ["Alice <alice@example.org>"]
                assert r3["details"][0]["cc"] == ["admin@example.org"]
                assert r3["details"][0]["cc_header"] == ["Admin1 <admin@example.org>"]

                # 超过 24h 后再次重发
                r4 = dispatch_member_alerts(am_crit, now_ts=5000 + 86401)
                assert r4["sent"] == 1

            # 发送失败时不推进冷却水位
            am_fail = {
                "status": "firing",
                "alerts": [{
                    "status": "firing",
                    "labels": {"alertname": "IcfsMemberFilesRedZone", "severity": "warning", "pool": "pool2p", "slot": "projects", "member": "alice"},
                    "annotations": {"summary": "5M"},
                }],
            }
            with mock.patch.object(sys.modules[__name__], "send_email_resend", side_effect=fake_resend_fail), \
                 mock.patch.object(sys.modules[__name__], "send_email_tencent_ses", side_effect=fake_resend_fail):
                rf = dispatch_member_alerts(am_fail, now_ts=6000)
                assert rf["sent"] == 0
                st_after = read_json_file(DATA_DIR / USER_STATE_FILENAME, {})
                assert "IcfsMemberFilesRedZone::alice" not in st_after["entries"]

            # 管理员本人收 critical 时去重不 CC 自己
            assert _build_cc_for_severity("critical", ["admin@example.org"]) == []

            # 显示名格式化、消毒、腾讯 SES 剥离裸邮箱及 Resend 422 自动回退验证
            assert _format_named_addr("zhangsan@example.org", "张三") == "张三 <zhangsan@example.org>"
            assert _format_named_addr("alice@example.org", "测试<用户>") == "测试 用户 <alice@example.org>"
            ses_pl = _build_tencent_ses_payload(
                "hpc@example.org",
                ["Alice <alice@example.org>"],
                "主题",
                "正文",
                cc_addrs=["Admin1 <admin@example.org>"],
            )
            assert ses_pl["Destination"] == ["alice@example.org"]
            assert ses_pl["Cc"] == ["admin@example.org"]

            http_attempts: List[Dict[str, Any]] = []

            def fake_http_422_then_200(url, body_bytes, headers=None, timeout=8.0, proxy_url=None):
                http_attempts.append(json.loads(body_bytes.decode("utf-8")))
                if len(http_attempts) == 1:
                    return 422, '{"message":"invalid to"}'
                return 200, '{"id":"fallback-ok"}'

            with mock.patch.object(sys.modules[__name__], "http_post", side_effect=fake_http_422_then_200):
                ok_r, msg_r = send_email_resend(
                    ["Alice <alice@example.org>"], "主题", "正文", cc_addrs=["Admin1 <admin@example.org>"]
                )
                assert ok_r and "bare_fallback" in msg_r
                assert len(http_attempts) == 2
                assert http_attempts[0]["to"] == ["Alice <alice@example.org>"]
                assert http_attempts[1]["to"] == ["alice@example.org"]
                assert http_attempts[1]["cc"] == ["admin@example.org"]

            # dry_run /notify-user 预览与实发 HTML 元信息表校验
            code_dry, dry_res = handle_notify_user(
                {"username": "alice", "cc": "admin@example.org", "subject": "测试", "body_text": "正文", "dry_run": True},
                now_ts=7000,
            )
            assert code_dry == 200
            assert dry_res["to"] == ["alice@example.org"]
            assert dry_res["to_header"] == ["Alice <alice@example.org>"]
            assert dry_res["cc"] == ["admin@example.org"]
            assert dry_res["cc_header"] == ["Admin1 <admin@example.org>"]
            with mock.patch.object(sys.modules[__name__], "send_email_resend", side_effect=fake_resend):
                code_live, live_res = handle_notify_user(
                    {"username": "alice", "cc": "admin@example.org", "subject": "测试", "body_text": "正文"},
                    now_ts=7001,
                )
                assert code_live == 200 and live_res["to_header"] == ["Alice <alice@example.org>"]
                assert live_res["cc_header"] == ["Admin1 <admin@example.org>"]
                last_html = sent_calls[-1]["html"]
                assert "主送对象" in last_html and "抄送" in last_html
                assert "Alice (alice) &lt;alice@example.org&gt;" in last_html
                assert "Admin1 &lt;admin@example.org&gt;" in last_html
                assert "Alice（账号：alice），你好：" in last_html

            # _render_html_shell / _render_plain_text_blocks 分段、换行、列表、代码、链接与 XSS 转义
            shell_html = _render_html_shell(
                title="通知",
                greeting="Alice，你好：",
                badge_text="警告",
                badge_color="#c05621",
                intro=(
                    "第一段第一行\n第一段第二行\n\n"
                    "第二段 <script>alert(1)</script> 详见 https://hpc.example.test/docs/。\n"
                    "1. 执行 `opl-dev up` 启动\n"
                    "2. 运行 **sbatch** 提交\n\n"
                    "- 项目 A\n"
                    "- 项目 B"
                ),
                meta_rows=[],
                commands=[],
                portal_url=PORTAL_URL,
                docs_url=DOCS_URL,
                reply_hint="联系管理员。",
            )
            assert shell_html.count("<p style='margin:0 0 12px;font-size:14px;color:#3e4c59;line-height:1.7;'>") == 2
            assert "第一段第一行<br>第一段第二行" in shell_html
            assert "&lt;script&gt;alert(1)&lt;/script&gt;" in shell_html and "<script>" not in shell_html
            assert "<a href='https://hpc.example.test/docs/' style='color:#0b69a3;word-break:break-all;'>https://hpc.example.test/docs/</a>。" in shell_html
            assert "<ol " in shell_html and "<code " in shell_html and "opl-dev up" in shell_html
            assert "<strong>sbatch</strong>" in shell_html
            assert "<ul " in shell_html and "项目 A" in shell_html and "项目 B" in shell_html
            assert "<table " not in shell_html
            assert "border-top:4px solid #c05621" in shell_html
            assert "a[x-apple-data-detectors]" in shell_html
            assert "class='hdr-title'" in shell_html
            assert "background:#0b69a3;color:#ffffff" not in shell_html
            assert "background:#c05621;color:#ffffff" not in shell_html

            # weekly/drift/webhook 邮件收件人严格隔离 + HTML 转义
            with mock.patch.dict(os.environ, {
                "WEEKLY_DIGEST_EMAIL_TO": "pi@example.org, coadmin@example.org",
                "DRIFT_EMAIL_TO": "",
                "ADMIN_EMAIL_TO": "",
                "SMTP_TO": "",
            }, clear=False):
                assert _infer_digest_kind({"kind": "weekly"}, "报告") == "weekly"
                assert _infer_digest_kind({}, "📊 OplCluster 运维周报 (2026-12-28)") == "weekly"
                assert _infer_digest_kind({}, "⚠️ OplCluster 配置漂移巡检 (2 项)") == "drift"
                assert _resolve_digest_email_to("weekly") == ["pi@example.org", "coadmin@example.org"]
                assert _resolve_digest_email_to("drift") == []
                assert _resolve_digest_email_to("general") == []
                d_html = _markdown_to_simple_html("周报 <test>", "### 小节\n- **系统管理员** (`opsadmin`) <ok>", "info")
                assert "<strong>系统管理员</strong>" in d_html and "&lt;ok&gt;" in d_html and "&lt;test&gt;" in d_html
                assert "border-top:4px solid #0b69a3" in d_html and "class='hdr-title'" in d_html
                assert "background:#0b69a3;color:#ffffff" not in d_html
                res_no_drift = dispatch_channels("drift", "body", email_to_override=_resolve_digest_email_to("drift"))
                assert res_no_drift == {"local_only": "no_external_webhook_configured"}
                with mock.patch.object(sys.modules[__name__], "send_email_resend", side_effect=fake_resend):
                    res_wk = dispatch_channels("weekly", "body", email_to_override=_resolve_digest_email_to("weekly"), html_body=d_html)
                    assert res_wk.get("email_resend") == "ok" and sent_calls[-1]["to"] == ["pi@example.org", "coadmin@example.org"]

            # ADMIN_EMAIL_TO 开启且 ADMIN_EMAIL_MIN_SEVERITY=critical 时：drift 绝不回退刷屏、warning 过滤、critical 穿透并自动渲染 HTML
            with mock.patch.dict(os.environ, {
                "ADMIN_EMAIL_TO": "pi@example.org",
                "ADMIN_EMAIL_MIN_SEVERITY": "critical",
                "DRIFT_EMAIL_TO": "",
                "SMTP_TO": "",
                "FEISHU_WEBHOOK_URL": "",
                "WECOM_WEBHOOK_URL": "",
                "BARK_URL": "",
                "NTFY_URL": "",
            }, clear=False):
                assert _resolve_digest_email_to("drift") == []
                sent_before = len(sent_calls)
                with mock.patch.object(sys.modules[__name__], "send_email_resend", side_effect=fake_resend):
                    res_warn = dispatch_channels("[警告] 测试", "warning body", severity="warning")
                    assert res_warn == {"email_filtered": "below_min_severity:warning<critical"}
                    assert len(sent_calls) == sent_before
                    res_crit = dispatch_channels("[严重告警] 测试", "### 故障\n- 根分区 95%", severity="critical")
                    assert res_crit.get("email_resend") == "ok"
                    assert len(sent_calls) == sent_before + 1
                    assert sent_calls[-1]["to"] == ["pi@example.org"]
                    assert "<h3 " in sent_calls[-1]["html"]
                    res_resv = dispatch_channels("[已恢复] 测试", "已恢复", severity="critical")
                    assert res_resv.get("email_resend") == "ok"
                    assert len(sent_calls) == sent_before + 2
                    # general /digest enforce_min_severity=True 必须拦截 warning、放行 critical
                    res_dg_warn = dispatch_channels(
                        "🔦 光模块巡检",
                        "body",
                        severity="warning",
                        email_to_override=["pi@example.org"],
                        enforce_min_severity=True,
                    )
                    assert res_dg_warn == {"email_filtered": "below_min_severity:warning<critical"}
                    assert len(sent_calls) == sent_before + 2
                    res_dg_crit = dispatch_channels(
                        "💾 硬盘巡检",
                        "body",
                        severity="critical",
                        email_to_override=["pi@example.org"],
                        enforce_min_severity=True,
                    )
                    assert res_dg_crit.get("email_resend") == "ok"
                    assert len(sent_calls) == sent_before + 3

            # general /digest 冷却与升级穿透校验
            cd_entry = {"last_sent_epoch": 1000, "last_severity": "warning"}
            assert not _should_send_digest_general(cd_entry, "warning", 1000 + 3600, 86400)
            assert _should_send_digest_general(cd_entry, "critical", 1000 + 60, 86400)
            assert _should_send_digest_general(cd_entry, "warning", 1000 + 86400, 86400)
            assert _should_send_digest_general(cd_entry, "warning", 1001, 0)
            assert _digest_source_key({"source": "Acme-Disk-Fleet"}, "t") == "acme-disk-fleet"
            assert _digest_source_key({}, "💾 硬盘 512->520") == _digest_source_key({}, "💾 硬盘 520->528")

            # ENOSPC/OSError 容错：atomic_write_json 异常清理 .tmp.*，append_event_jsonl fail-open 不抛异常
            err_target = Path(td) / "disk_full.json"
            with mock.patch("os.replace", side_effect=OSError(28, "No space left on device")):
                try:
                    atomic_write_json(err_target, {"k": "v"})
                    raise AssertionError("expected OSError from atomic_write_json")
                except OSError:
                    pass
            assert not list(Path(td).glob(".disk_full.json.tmp.*"))
            with mock.patch.object(Path, "open", side_effect=OSError(28, "No space left on device")):
                append_event_jsonl({"type": "enospc_probe"})

            # resolved 清除活跃横幅
            update_active_member_notices([{
                "status": "resolved",
                "labels": {"alertname": "IcfsSmallFileSpikeWarning", "pool": "pool1p", "slot": "projects", "member": "alice"},
            }], payload_status="resolved", now_ts=8000)
            update_active_member_notices([{
                "status": "resolved",
                "labels": {"alertname": "IcfsMemberFilesRedZone", "pool": "pool2p", "slot": "projects", "member": "alice"},
            }], payload_status="resolved", now_ts=8000)
            active2 = read_json_file(DATA_DIR / ACTIVE_NOTICES_FILENAME, {})
            assert "alice" not in active2["members"]

            # TTL 淘汰陈旧横幅
            update_active_member_notices([{
                "status": "firing",
                "labels": {"alertname": "OldAlert", "member": "alice"},
            }], payload_status="firing", now_ts=100)
            active3 = update_active_member_notices([], payload_status="firing", now_ts=100 + DEFAULT_ACTIVE_NOTICE_TTL_SEC + 10)
            assert "alice" not in active3["members"]

        # 6. 声明式 notify-policy.json + cluster.json 自定义规则覆盖验证
        cfg_file = Path(td) / "cluster.json"
        pol_file = Path(td) / "notify-policy.json"
        atomic_write_json(
            cfg_file,
            {
                "schemaVersion": 1,
                "clusterId": "acme-hpc",
                "brand": {
                    "shortName": "ACME-HPC",
                    "stewardTitle": "ACME 运维管家",
                    "portalUrl": "https://hpc.example.test/ops-portal/",
                    "docsUrl": "https://hpc.example.test/docs/",
                },
            },
        )
        atomic_write_json(
            pol_file,
            {
                "schemaVersion": 1,
                "memberNoticeRules": [
                    {
                        "id": "gpu_idle_custom",
                        "matchAlertNames": ["GpuLeaseIdleCustom"],
                        "subjectTemplate": "[{brand_short} {sev_zh}] GPU 租约提醒：{member}",
                        "intro": "请及时释放空闲 GPU 会话。",
                        "commands": [{"cmd": "opl-dev down", "note": "立即释放开发会话"}],
                    }
                ],
            },
        )
        with mock.patch.dict(os.environ, {"PORTAL_BASE_URL": "", "DOCS_BASE_URL": ""}, clear=False):
            if _opl_cfg is not None:
                _opl_cfg.clear_config_cache()
            reload_runtime_config(cfg_file, pol_file)
            c_subj, c_txt, c_html, _ = format_member_notice_email(
                {"display_name": "Alice", "email": "alice@example.org"},
                "alice",
                {"labels": {"alertname": "GpuLeaseIdleCustom", "severity": "warning", "member": "alice"}},
            )
            assert c_subj == "[ACME-HPC 警告] GPU 租约提醒：alice"
            assert "opl-dev down" in c_txt and "https://hpc.example.test/ops-portal/" in c_txt
            assert "ACME 运维管家" in c_html
        if _opl_cfg is not None:
            _opl_cfg.clear_config_cache()
        reload_runtime_config()
    DATA_DIR = orig_dir
    # 7. INV-S04-04 端点鉴权、可选信任 CIDR 与默认回环绑定校验
    def _probe_auth(ip: str, auth_header: str, token: str, trusted_cidrs: str = "") -> Tuple[bool, List[Tuple[int, Any]]]:
        handler = object.__new__(BridgeHandler)
        handler.client_address = (ip, 54321)
        handler.headers = {"Authorization": auth_header} if auth_header else {}
        captured: List[Tuple[int, Any]] = []
        handler.send_json = lambda code, obj: captured.append((code, obj))  # type: ignore[method-assign]
        with mock.patch.dict(os.environ, {
            "ALERT_BRIDGE_AUTH_TOKEN": token,
            "ALERT_BRIDGE_TRUSTED_CIDRS": trusted_cidrs,
        }, clear=False):
            return handler._check_endpoint_auth(), captured

    assert _probe_auth("127.0.0.1", "", "") == (True, [])
    assert _probe_auth("::ffff:127.0.0.1", "", "") == (True, [])
    ok_lan, cap_lan = _probe_auth("198.51.100.10", "", "")
    assert not ok_lan and cap_lan[0][0] == 403
    assert _probe_auth("192.0.2.4", "", "", "192.0.2.0/24") == (True, [])
    assert _probe_auth("::ffff:192.0.2.4", "", "", "192.0.2.0/24") == (True, [])
    ok_ext, cap_ext = _probe_auth("198.51.100.10", "", "", "192.0.2.0/24")
    assert not ok_ext and cap_ext[0][0] == 403
    ok_tok_cidr, cap_tok_cidr = _probe_auth("192.0.2.4", "", "secret-tok", "192.0.2.0/24")
    assert not ok_tok_cidr and cap_tok_cidr[0][0] == 401
    ok_bad, cap_bad = _probe_auth("127.0.0.1", "Bearer wrong", "secret-tok")
    assert not ok_bad and cap_bad[0][0] == 401
    ok_miss, cap_miss = _probe_auth("198.51.100.10", "", "secret-tok")
    assert not ok_miss and cap_miss[0][0] == 401
    assert _probe_auth("198.51.100.10", "Bearer secret-tok", "secret-tok") == (True, [])

    print("PASS alert-bridge self-test: Feishu HMAC, zh card, TC3 signing, dual-provider fallback, cooldown/escalation, CC dedup, policy rules, active notices, auth guard & RFC3164 verified.")
    return 0


def main() -> int:
    reload_runtime_config()
    parser = argparse.ArgumentParser(description="OPL Alert Bridge & Syslog->VictoriaLogs")
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("--http-host", default=os.environ.get("ALERT_BRIDGE_HOST", "127.0.0.1"))
    parser.add_argument("--http-port", type=int, default=int(os.environ.get("ALERT_BRIDGE_PORT", "8095")))
    parser.add_argument("--syslog-host", default=os.environ.get("SYSLOG_LISTEN_HOST", "0.0.0.0"))
    parser.add_argument("--syslog-port", type=int, default=int(os.environ.get("SYSLOG_LISTEN_PORT", "1514")))
    args = parser.parse_args()

    if args.self_test:
        return self_test()

    vlogs_url = os.environ.get("VICTORIALOGS_URL", "http://victorialogs:9428/insert/jsonline").strip()
    stop_ev = threading.Event()
    t_flush = threading.Thread(target=syslog_flusher_loop, args=(vlogs_url, stop_ev), daemon=True)
    t_flush.start()

    udp_srv = socketserver.ThreadingUDPServer((args.syslog_host, args.syslog_port), SyslogUDPHandler)
    t_udp = threading.Thread(target=udp_srv.serve_forever, daemon=True)
    t_udp.start()

    httpd = http.server.ThreadingHTTPServer((args.http_host, args.http_port), BridgeHandler)
    print(f"[alert-bridge] HTTP :{args.http_port}, Syslog UDP :{args.syslog_port} -> {vlogs_url}", flush=True)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        stop_ev.set()
        udp_srv.shutdown()
    return 0


if __name__ == "__main__":
    sys.exit(main())
