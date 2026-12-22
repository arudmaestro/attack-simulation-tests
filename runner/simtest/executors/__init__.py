"""Targets: where simulation commands run (this machine, or a remote host over WinRM or SSH)."""

from __future__ import annotations

from typing import Any

from ..config import ConfigError
from .base import ExecResult, Target, TargetError
from .local import LocalTarget


def _connect(cls: type[Target], name: str, spec: dict[str, Any]) -> Target:
    """Connect, and turn the transport's own errors (refused, bad login, unknown host key) into one clear message."""
    try:
        return cls(name, spec)
    except (TargetError, ConfigError):
        raise
    except KeyError as exc:
        raise TargetError(f"Target '{name}': {exc} is missing from its entry in the config") from exc
    except Exception as exc:
        raise TargetError(f"Target '{name}': could not connect to {spec.get('host')}: {str(exc) or type(exc).__name__}") from exc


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

        return _connect(WinRMTarget, name, spec)
    if transport == "ssh":
        from .ssh import SSHTarget

        return _connect(SSHTarget, name, spec)
    raise TargetError(f"Target '{name}': unsupported transport '{transport}' (use winrm or ssh)")


__all__ = ["ExecResult", "Target", "TargetError", "get_target"]
