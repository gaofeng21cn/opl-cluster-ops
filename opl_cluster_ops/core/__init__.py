"""Core runtime primitives for `opl_cluster_ops`."""

from __future__ import annotations

from opl_cluster_ops.core.adapters import (
    AcceleratorAdapter,
    AdapterSuite,
    ControlPlaneSyncAdapter,
    IdentityAdapter,
    StorageAdapter,
    build_adapter_suite,
)
from opl_cluster_ops.core.atomic import (
    CommandOutcome,
    FileLock,
    MonotonicStateStore,
    StatWatermarkCache,
    StateTransitionError,
    TerminalStateSealedError,
    atomic_write_bytes,
    atomic_write_json,
    atomic_write_text,
    http_json_request,
    open_wal_sqlite,
    run_command_bounded,
)
from opl_cluster_ops.core.config import (
    DEFAULT_POLICIES,
    PROFILE_PRESETS,
    STRUCTURAL_CLUSTER_SKELETON,
    build_profile_cluster_config,
    clear_config_cache,
    deep_merge,
    load_cluster_config,
    load_policy,
    resolve_instance_paths,
    validate_instance_bundle,
)
from opl_cluster_ops.core.renderer import (
    RenderArtifact,
    RenderManifest,
    find_unrendered_placeholders,
    render_template_text,
    write_rendered_bundle,
)
from opl_cluster_ops.core.schema_validator import (
    SchemaValidationError,
    load_contract_schema,
    validate_json_schema,
)

__all__ = [
    "AcceleratorAdapter",
    "AdapterSuite",
    "CommandOutcome",
    "ControlPlaneSyncAdapter",
    "DEFAULT_POLICIES",
    "FileLock",
    "IdentityAdapter",
    "MonotonicStateStore",
    "PROFILE_PRESETS",
    "RenderArtifact",
    "RenderManifest",
    "STRUCTURAL_CLUSTER_SKELETON",
    "SchemaValidationError",
    "StatWatermarkCache",
    "StateTransitionError",
    "StorageAdapter",
    "TerminalStateSealedError",
    "atomic_write_bytes",
    "atomic_write_json",
    "atomic_write_text",
    "build_adapter_suite",
    "build_profile_cluster_config",
    "clear_config_cache",
    "deep_merge",
    "find_unrendered_placeholders",
    "http_json_request",
    "load_cluster_config",
    "load_contract_schema",
    "load_policy",
    "open_wal_sqlite",
    "render_template_text",
    "resolve_instance_paths",
    "run_command_bounded",
    "validate_instance_bundle",
    "validate_json_schema",
    "write_rendered_bundle",
]
