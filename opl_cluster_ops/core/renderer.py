"""Deterministic template renderer with strict unrendered-placeholder rejection and `--check` drift audit."""

from __future__ import annotations

import dataclasses
import hashlib
import json
import re
from pathlib import Path
from typing import Any, Dict, List, Mapping, Sequence, Union

from opl_cluster_ops.core.atomic import atomic_write_json, atomic_write_text

_PLACEHOLDER_RE = re.compile(r"\{\{\s*([A-Za-z0-9_.-]+)\s*\}\}")


@dataclasses.dataclass(frozen=True)
class RenderArtifact:
    rel_path: str
    content: str
    mode: int = 0o644

    @property
    def sha256(self) -> str:
        return hashlib.sha256(self.content.encode("utf-8")).hexdigest()


@dataclasses.dataclass(frozen=True)
class RenderManifest:
    cluster_id: str
    profile: str
    artifact_count: int
    files: Dict[str, str]
    drifted_files: List[str]

    @property
    def clean(self) -> bool:
        return len(self.drifted_files) == 0


def find_unrendered_placeholders(text: str) -> List[str]:
    return sorted({m.group(0) for m in _PLACEHOLDER_RE.finditer(text)})


def render_template_text(template: str, context: Mapping[str, Any], *, strict: bool = True) -> str:
    def _replace(match: re.Match[str]) -> str:
        key = match.group(1)
        if key in context:
            val = context[key]
            return "" if val is None else str(val)
        return match.group(0)

    rendered = _PLACEHOLDER_RE.sub(_replace, template)
    if strict:
        leftovers = find_unrendered_placeholders(rendered)
        if leftovers:
            raise ValueError(f"Unrendered template placeholders remain: {leftovers}")
    return rendered


def write_rendered_bundle(
    out_dir: Union[str, Path],
    artifacts: Sequence[RenderArtifact],
    *,
    cluster_id: str,
    profile: str,
    check_only: bool = False,
) -> RenderManifest:
    """Write or `--check` a deterministic set of rendered control-plane artifacts."""
    root = Path(out_dir).resolve()
    files_map: Dict[str, str] = {}
    drifted: List[str] = []

    for art in sorted(artifacts, key=lambda a: a.rel_path):
        leftovers = find_unrendered_placeholders(art.content)
        if leftovers:
            raise ValueError(f"Artifact {art.rel_path!r} contains unrendered placeholders: {leftovers}")
        files_map[art.rel_path] = art.sha256
        dest = root / art.rel_path
        if check_only:
            if not dest.is_file():
                drifted.append(art.rel_path)
            else:
                actual_sha = hashlib.sha256(dest.read_bytes()).hexdigest()
                if actual_sha != art.sha256:
                    drifted.append(art.rel_path)
        else:
            atomic_write_text(dest, art.content, mode=art.mode)

    manifest_obj = {
        "schemaVersion": 1,
        "clusterId": cluster_id,
        "profile": profile,
        "artifactCount": len(files_map),
        "files": files_map,
    }
    manifest_path = root / "render-manifest.json"
    if check_only:
        if not manifest_path.is_file():
            drifted.append("render-manifest.json")
        else:
            expected_manifest_bytes = (
                json.dumps(manifest_obj, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
            ).encode("utf-8")
            if manifest_path.read_bytes() != expected_manifest_bytes:
                drifted.append("render-manifest.json")
    else:
        atomic_write_json(manifest_path, manifest_obj)

    return RenderManifest(
        cluster_id=cluster_id,
        profile=profile,
        artifact_count=len(files_map),
        files=files_map,
        drifted_files=drifted,
    )
