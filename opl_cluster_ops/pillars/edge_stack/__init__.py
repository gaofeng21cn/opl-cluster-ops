"""Edge Stack pillar: generalized Open OnDemand (`bc_opl_*`) templates, Prometheus/Alertmanager/systemd/Keepalived renderers, and zero-CDN portal docs."""

from __future__ import annotations

from opl_cluster_ops.pillars.edge_stack.ood_templates import OOD_APP_IDS, render_ood_apps
from opl_cluster_ops.pillars.edge_stack.stack_renderer import render_instance_artifacts

__all__ = [
    "OOD_APP_IDS",
    "render_instance_artifacts",
    "render_ood_apps",
]
