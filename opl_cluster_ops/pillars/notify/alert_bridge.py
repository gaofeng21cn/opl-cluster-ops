"""Policy-driven Alertmanager webhook router & SSH login banner notice state machine."""

from __future__ import annotations

import hashlib
import time
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Sequence, Union

from opl_cluster_ops.core.atomic import MonotonicStateStore, atomic_write_json

ALERT_TRANSITIONS = {
    "firing": {"notified", "suppressed", "resolved"},
    "notified": {"notified", "resolved"},
    "suppressed": {"notified", "resolved"},
    "resolved": set(),
}


class AlertBridgeRouter:
    """Routes Alertmanager alerts according to `notify-policy.json` with cooldown & retired-member guards."""

    def __init__(
        self,
        cluster_cfg: Mapping[str, Any],
        notify_policy: Mapping[str, Any],
        *,
        state_db_path: Union[str, Path],
        notices_dir: Union[str, Path],
    ) -> None:
        self._cfg = dict(cluster_cfg)
        self._policy = dict(notify_policy)
        self._store = MonotonicStateStore(state_db_path, ALERT_TRANSITIONS, terminal_states={"resolved"})
        self._notices_dir = Path(notices_dir)

    def _select_rule(self, alertname: str) -> Mapping[str, Any]:
        for rule in self._policy.get("memberNoticeRules") or ():
            if alertname in (rule.get("matchAlertNames") or ()):
                return rule
        return self._policy["defaultMemberNoticeRule"]

    def process_alerts(
        self,
        alerts: Sequence[Mapping[str, Any]],
        *,
        member_directory: Mapping[str, Mapping[str, Any]],
        now_ts: Optional[float] = None,
        dry_run: bool = True,
    ) -> Dict[str, Any]:
        now = float(time.time() if now_ts is None else now_ts)
        cooldown = int(self._policy.get("cooldownSec", 1800))
        ttl_sec = int(self._policy.get("activeNoticeTtlSec", 86400))
        ignored = {str(x).lower() for x in (self._policy.get("ignoredMemberNames") or ())}
        inactive_states = {str(x).lower() for x in (self._policy.get("inactiveMemberStates") or ("retired", "alumni", "disabled"))}
        short_name = str(self._cfg.get("brand", {}).get("shortName", "CLUSTER"))
        admin_emails = list(self._cfg.get("brand", {}).get("adminEmails") or [])
        cc_sevs = {str(s).lower() for s in (self._policy.get("ccOnSeverities") or ("critical",))}

        dispatched: List[Dict[str, Any]] = []
        suppressed: List[Dict[str, Any]] = []
        resolved_ids: List[str] = []

        for raw in alerts:
            labels = raw.get("labels") or {}
            annotations = raw.get("annotations") or {}
            status = str(raw.get("status", "firing")).lower()
            alertname = str(labels.get("alertname", "ClusterAlert"))
            member = str(labels.get("user") or labels.get("member") or "").strip()
            severity = str(labels.get("severity", "warning")).lower()
            fp_seed = f"{alertname}:{member}:{labels.get('instance', '')}:{raw.get('startsAt', '')}"
            fp = str(raw.get("fingerprint") or hashlib.sha256(fp_seed.encode("utf-8")).hexdigest()[:16])

            existing = self._store.get(fp)
            if status == "resolved":
                if existing and existing["state"] != "resolved":
                    self._store.transition(
                        fp,
                        "resolved",
                        expected_epoch=existing["epoch"],
                        worker_id="alert-bridge",
                        seal_terminal=True,
                        now_ts=now,
                    )
                notice_file = self._notices_dir / f"{fp}.json"
                if not dry_run and notice_file.is_file():
                    notice_file.unlink()
                resolved_ids.append(fp)
                continue

            if member and member.lower() in ignored:
                suppressed.append({"fingerprint": fp, "reason": "ignored_member", "member": member})
                continue

            m_info = member_directory.get(member, {}) if member else {}
            if member and str(m_info.get("state", "active")).lower() in inactive_states:
                suppressed.append({"fingerprint": fp, "reason": "inactive_member", "member": member})
                continue

            if existing and existing["state"] == "notified":
                last_sent = float(existing["payload"].get("lastNotifiedAt", 0.0))
                if (now - last_sent) < cooldown:
                    suppressed.append({"fingerprint": fp, "reason": "cooldown_active", "member": member})
                    continue

            rec = self._store.create_or_claim(fp, "firing", worker_id="alert-bridge", now_ts=now)
            rule = self._select_rule(alertname)
            sev_label = {"critical": "CRITICAL", "warning": "WARNING", "info": "INFO"}.get(severity, severity.upper())
            summary_str = str(annotations.get("summary") or annotations.get("description") or alertname)
            target_path = str(labels.get("path") or labels.get("mountpoint") or labels.get("target_path") or member or "cluster")

            class _SafeVars(dict):
                def __missing__(self, key: str) -> str:
                    return "{" + key + "}"

            tpl_vars = _SafeVars(
                shortName=short_name,
                brand_short=short_name,
                member=member or "cluster",
                user=member or "cluster",
                alertname=alertname,
                severity=severity,
                sev_zh=sev_label,
                target_path=target_path,
                summary_short=summary_str[:72],
            )
            subject = str(rule.get("subjectTemplate", "[{shortName}] {alertname}")).format_map(tpl_vars)
            recipients = [str(m_info["email"])] if m_info.get("email") else list(admin_emails)
            cc = list(admin_emails) if (severity in cc_sevs and recipients != admin_emails) else []

            notice_payload = {
                "fingerprint": fp,
                "alertname": alertname,
                "severity": severity,
                "member": member,
                "subject": subject,
                "intro": str(rule.get("intro", "")),
                "summary": str(annotations.get("summary", alertname)),
                "expiresAt": now + ttl_sec,
                "portalUrl": str(self._cfg.get("brand", {}).get("portalUrl", "")),
            }
            notice_file = self._notices_dir / f"{fp}.json"
            if not dry_run:
                atomic_write_json(notice_file, notice_payload)
                self._store.transition(
                    fp,
                    "notified",
                    expected_epoch=rec["epoch"],
                    worker_id="alert-bridge",
                    watermark=f"notified:{int(now)}",
                    readback_path=notice_file,
                    payload_updates={"lastNotifiedAt": now},
                    now_ts=now,
                )
            else:
                self._store.transition(
                    fp,
                    "notified",
                    expected_epoch=rec["epoch"],
                    worker_id="alert-bridge",
                    payload_updates={"lastNotifiedAt": now, "dryRun": True},
                    now_ts=now,
                )

            dispatched.append(
                {
                    "fingerprint": fp,
                    "to": recipients,
                    "cc": cc,
                    "subject": subject,
                    "dryRun": bool(dry_run),
                }
            )

        return {
            "dispatched": dispatched,
            "suppressed": suppressed,
            "resolved": resolved_ids,
        }
