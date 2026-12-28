"""Three-tier Weekly/Monthly Digest & Member Evidence builder driven by `digest-policy.json`."""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Union

from opl_cluster_ops.core.atomic import http_json_request


def build_member_evidence(
    compute_snapshot: Mapping[str, Any],
    cost_ledger: Mapping[str, Any],
    digest_policy: Mapping[str, Any],
    *,
    jobs: Sequence[Mapping[str, Any]] = (),
) -> List[Dict[str, Any]]:
    """Build per-member fair-share evidence while exempting configured background QoS & service roles."""
    exempt_cfg = digest_policy.get("backgroundWorkloadExemptions", {})
    exempt_qos = {str(q) for q in (exempt_cfg.get("opsBackgroundQos") or ())}
    exempt_roles = {str(r) for r in (exempt_cfg.get("excludedRoles") or ())}

    by_user_cost = (
        cost_ledger.get("cloudCost", {})
        .get("windows", {})
        .get("7d", {})
        .get("byUser", {})
    )
    job_stats: Dict[str, Dict[str, float]] = {}
    for j in jobs:
        if str(j.get("qos", "")) in exempt_qos or str(j.get("role", "")) in exempt_roles:
            continue
        uid = str(j.get("userId", ""))
        if not uid:
            continue
        st = job_stats.setdefault(uid, {"billableJobs": 0.0, "gpuHours": 0.0, "idleGpuHours": 0.0})
        st["billableJobs"] += 1
        st["gpuHours"] += float(j.get("gpuHours", 0.0))
        st["idleGpuHours"] += float(j.get("idleGpuHours", 0.0))

    evidence: List[Dict[str, Any]] = []
    for u in cost_ledger.get("userResources") or compute_snapshot.get("userResources") or ():
        uid = str(u["userId"])
        if str(u.get("role", "")) in exempt_roles:
            continue
        bill = by_user_cost.get(uid) or u.get("billing", {}).get("7d", {})
        tot_yuan = float(bill.get("totalYuan", 0.0))
        gpu_yuan = float(bill.get("gpuYuan", 0.0))
        idle_yuan = float(bill.get("idleGpuWasteYuan", 0.0))
        waste_ratio = round((idle_yuan / gpu_yuan) if gpu_yuan > 0 else 0.0, 3)
        j_st = job_stats.get(uid, {})
        evidence.append(
            {
                "userId": uid,
                "displayName": str(u.get("displayName", uid)),
                "storageUsedGib": float(u.get("storageUsedGib", 0.0)),
                "totalYuan7d": tot_yuan,
                "gpuYuan7d": gpu_yuan,
                "idleGpuWasteYuan7d": idle_yuan,
                "idleGpuWasteRatio": waste_ratio,
                "billableJobs": int(j_st.get("billableJobs", 0)),
            }
        )
    return sorted(evidence, key=lambda item: (-item["totalYuan7d"], item["userId"]))


def _build_rule_advice(
    evidence: Sequence[Mapping[str, Any]],
    storage_volumes: Sequence[Mapping[str, Any]],
    digest_policy: Mapping[str, Any],
) -> List[str]:
    thresh = digest_policy.get("ruleAdviceThresholds", {})
    personal_t = thresh.get("personal") if isinstance(thresh.get("personal"), dict) else {}
    waste_warn = float(thresh.get("idleGpuWasteRatioWarn", 0.25))
    stor_warn = float(thresh.get("storageUsedPctWarn", personal_t.get("quotaUsedPct", 80.0)))

    bullets: List[str] = []
    for vol in storage_volumes:
        pct = float(vol.get("usedPct", 0.0))
        if pct >= stor_warn:
            bullets.append(
                f"Storage pool {vol.get('shortTitle', vol.get('id'))} is at {pct:.1f}% (>= {stor_warn:.1f}% warning floor); schedule cold archive or scratch cleanup."
            )
    for ev in evidence:
        if float(ev["idleGpuWasteRatio"]) >= waste_warn and float(ev["gpuYuan7d"]) > 0:
            bullets.append(
                f"Member {ev['displayName']} ({ev['userId']}) recorded {ev['idleGpuWasteRatio'] * 100:.1f}% idle GPU hold ratio; prefer batch sbatch submissions over persistent idle interactive leases."
            )
    if not bullets:
        bullets.append("All active GPU allocations and shared storage pools operated within healthy fair-share thresholds over the past 7 days.")
    return bullets


def generate_weekly_digest(
    cluster_cfg: Mapping[str, Any],
    digest_policy: Mapping[str, Any],
    *,
    compute_snapshot: Mapping[str, Any],
    cost_ledger: Mapping[str, Any],
    jobs: Sequence[Mapping[str, Any]] = (),
    precomputed_path: Optional[Union[str, Path]] = None,
    llm_caller: Optional[Callable[[str], str]] = None,
    now_ts: Optional[float] = None,
) -> Dict[str, Any]:
    """Generate 3-tier weekly digest (Tier 1 precomputed -> Tier 2 bounded LLM -> Tier 3 deterministic rules)."""
    now = float(time.time() if now_ts is None else now_ts)
    evidence = build_member_evidence(compute_snapshot, cost_ledger, digest_policy, jobs=jobs)
    volumes = list(cost_ledger.get("storageVolumes") or compute_snapshot.get("storageVolumes") or ())

    advice_tier = "tier3_rules"
    advice_lines: List[str] = []

    # Tier 1: Precomputed fresh advice file
    pre_cfg = digest_policy.get("precomputedAdvice", {})
    if pre_cfg.get("enabled", True) and precomputed_path is not None:
        pp = Path(precomputed_path)
        if pp.is_file():
            max_age = float(pre_cfg.get("maxAgeSec", 86400))
            if (now - pp.stat().st_mtime) <= max_age:
                try:
                    pre_obj = json.loads(pp.read_text(encoding="utf-8"))
                    cand_lines = [str(x) for x in (pre_obj.get("advice") or ()) if str(x).strip()]
                    if cand_lines:
                        advice_lines = cand_lines
                        advice_tier = "tier1_precomputed"
                except Exception:
                    pass

    # Tier 2: Bounded OpenAI-compatible LLM advice
    llm_cfg = digest_policy.get("llmAdvice", {})
    if not advice_lines and llm_cfg.get("enabled", False):
        prompt = json.dumps({"evidence": evidence[:10], "volumes": volumes}, ensure_ascii=False)
        try:
            if llm_caller is not None:
                text = llm_caller(prompt).strip()
            else:
                endpoint = str(cluster_cfg.get("domain", {}).get("llmEndpoint", ""))
                model = str(cluster_cfg.get("domain", {}).get("llmModel", "default-chat-model"))
                resp = http_json_request(
                    endpoint,
                    method="POST",
                    payload={
                        "model": model,
                        "messages": [{"role": "user", "content": f"Summarize HPC fair-share recommendations: {prompt}"}],
                        "max_tokens": int(llm_cfg.get("maxTokens", 600)),
                    },
                    timeout_sec=float(llm_cfg.get("timeoutSec", 12.0)),
                    max_attempts=1,
                )
                text = str(resp.get("choices", [{}])[0].get("message", {}).get("content", "")).strip()
            if text:
                advice_lines = [ln.lstrip("-* ").strip() for ln in text.splitlines() if ln.strip()]
                advice_tier = "tier2_llm"
        except Exception:
            advice_lines = []

    # Tier 3: Deterministic rule advice fallback
    if not advice_lines:
        advice_lines = _build_rule_advice(evidence, volumes, digest_policy)
        advice_tier = "tier3_rules"

    brand = cluster_cfg.get("brand", {})
    title = str(digest_policy.get("branding", {}).get("reportTitle", "Weekly Resource & Fair-Share Digest"))
    org_name = str(brand.get("orgName", "OPL Cluster"))
    recipients = list(brand.get("digestEmails") or brand.get("adminEmails") or [])

    md_lines = [
        f"# {org_name} — {title}",
        "",
        f"- Cluster ID: `{cluster_cfg.get('clusterId')}`",
        f"- Portal: {brand.get('portalUrl', '')}",
        f"- Cost Ledger: {brand.get('costUrl', '')}",
        f"- Advice Source: `{advice_tier}`",
        "",
        "## Actionable Stewardship Recommendations",
    ]
    for item in advice_lines:
        md_lines.append(f"- {item}")
    md_lines.append("")
    md_lines.append("## Member 7-Day Fair-Share Summary")
    for ev in evidence:
        md_lines.append(
            f"- {ev['displayName']} (`{ev['userId']}`): total={ev['totalYuan7d']:.2f}, gpu={ev['gpuYuan7d']:.2f}, "
            f"idleRatio={ev['idleGpuWasteRatio'] * 100:.1f}%, storage={ev['storageUsedGib']:.1f} GiB"
        )

    return {
        "clusterId": cluster_cfg.get("clusterId"),
        "recipients": recipients,
        "subject": f"[{brand.get('shortName', 'CLUSTER')}] {title}",
        "adviceTier": advice_tier,
        "advice": advice_lines,
        "memberEvidence": evidence,
        "markdown": "\n".join(md_lines) + "\n",
    }
