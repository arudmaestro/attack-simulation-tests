"""Targets: where simulation commands run (this machine, or a remote host over WinRM or SSH)."""

from __future__ import annotations

from typing import Any

from .base import ExecResult, Target, TargetError
from .local import LocalTarget


def get_target(name: str, config: dict[str, Any]) -> Target:
    if name in ("", "local", None):
        return LocalTarget()
    targets = config.get("targets") or {}
    if name not in targets:
        raise TargetError(f"Unknown target '{name}'. Define it under 'targets:' in config/config.yaml, or use 'local'.")
    spec = targets[name]
    transport = spec.get("transport")
    if transport == "winrm":
        from .winrm import WinRMTarget

        return WinRMTarget(name, spec)
    if transport == "ssh":
        from .ssh import SSHTarget

        return SSHTarget(name, spec)
    raise TargetError(f"Target '{name}': unsupported transport '{transport}' (use winrm or ssh)")


__all__ = ["ExecResult", "Target", "TargetError", "get_target"]
