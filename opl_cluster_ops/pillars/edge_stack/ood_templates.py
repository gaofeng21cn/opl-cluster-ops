"""Generalized Open OnDemand interactive app definitions (`bc_opl_*`).

Replaces legacy single-lab `bc_<lab>_*` prefixes with neutral `bc_opl_*` app bundles
parameterized cleanly via `cluster.json`.
"""

from __future__ import annotations

from typing import Any, Dict, List, Mapping, Sequence

from opl_cluster_ops.core.renderer import RenderArtifact, render_template_text

OOD_APP_SPECS = (
    ("bc_opl_desktop", "Interactive Linux Desktop", "desktop"),
    ("bc_opl_jupyter", "JupyterLab Interactive Notebook", "jupyter"),
    ("bc_opl_rstudio", "RStudio Server Workbench", "rstudio"),
    ("bc_opl_vscode", "Code Server (VS Code Web)", "vscode"),
    ("bc_opl_terminal", "Cluster Web Shell & Tmux", "terminal"),
)

OOD_APP_IDS = tuple(spec[0] for spec in OOD_APP_SPECS)

_MANIFEST_TMPL = """---
name: "{{APP_TITLE}} ({{SHORT_NAME}})"
category: "Interactive Apps"
subcategory: "OPL Workbench"
role: "batch_connect"
description: |
  Managed by opl-cluster-ops for {{ORG_NAME}}.
  Portal: {{PORTAL_URL}}
"""

_FORM_TMPL = """---
cluster: "{{CLUSTER_ID}}"
form:
  - bc_queue
  - bc_num_hours
  - num_cores
  - container_image
attributes:
  bc_queue:
    label: "Slurm Queue"
    widget: "select"
    options:
{{QUEUE_OPTIONS}}
  bc_num_hours:
    widget: "number_field"
    value: 4
    min: 1
    max: 72
  num_cores:
    widget: "number_field"
    value: 4
    min: 1
    max: 64
  container_image:
    value: "{{DEFAULT_CONTAINER_IMAGE}}"
"""


def render_ood_apps(
    cluster_cfg: Mapping[str, Any],
    partitions: Sequence[Mapping[str, Any]] = (),
) -> List[RenderArtifact]:
    brand = cluster_cfg.get("brand", {})
    cid = str(cluster_cfg.get("clusterId", "example-hpc"))
    short_name = str(brand.get("shortName", cid.upper()))
    org_name = str(brand.get("orgName", "OPL Cluster"))
    portal_url = str(brand.get("portalUrl", "https://hpc.example.test/ops-portal/"))
    default_img = str(cluster_cfg.get("paths", {}).get("defaultContainerImage", "/pool/shared/containers/runtime-base.sif"))

    q_lines: List[str] = []
    for p in partitions or [{"id": "cpu", "label": "CPU Default Queue"}]:
        q_lines.append(f'      - ["{p.get("label", p["id"])}", "{p["id"]}"]')
    queue_opts = "\n".join(q_lines)

    artifacts: List[RenderArtifact] = []
    for app_id, title, _kind in OOD_APP_SPECS:
        ctx: Dict[str, Any] = {
            "APP_ID": app_id,
            "APP_TITLE": title,
            "CLUSTER_ID": cid,
            "SHORT_NAME": short_name,
            "ORG_NAME": org_name,
            "PORTAL_URL": portal_url,
            "QUEUE_OPTIONS": queue_opts,
            "DEFAULT_CONTAINER_IMAGE": default_img,
        }
        artifacts.append(
            RenderArtifact(
                rel_path=f"ood/{app_id}/manifest.yml",
                content=render_template_text(_MANIFEST_TMPL, ctx),
            )
        )
        artifacts.append(
            RenderArtifact(
                rel_path=f"ood/{app_id}/form.yml.erb",
                content=render_template_text(_FORM_TMPL, ctx),
            )
        )
    return artifacts
