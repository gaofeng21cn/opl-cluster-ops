"""`opl-cluster-ops serve <service>` subcommand."""

from __future__ import annotations

from typing import Sequence

from opl_cluster_ops.cli._runtime_exec import execute_runtime_target


def cmd_serve(rest_argv: Sequence[str]) -> int:
    return execute_runtime_target("serve", rest_argv)


__all__ = ["cmd_serve"]
