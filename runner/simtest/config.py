"""Locating the repository and loading config/config.yaml."""

from __future__ import annotations

import copy
import os
from pathlib import Path
from typing import Any

import yaml

from .packaged import app_dir, is_packaged

SCHEMA_MARKER = Path("schema") / "test.schema.json"

DEFAULTS: dict[str, Any] = {
    "runner": {"results_dir": "results", "max_risk": "medium"},
    "deps": {"cache_dir": "~/.simtest/cache", "mirror": "", "allow_internet": False},
    "feeds": {"cache_dir": "~/.simtest/feeds", "max_age_hours": 24, "count": 5, "block_addresses": []},
    "assistant": {"share_output": False},
    "targets": {},
}


class ConfigError(Exception):
    pass


def find_root(start: str | os.PathLike | None = None) -> Path:
    """Find the repo root: --root, then $SIMTEST_ROOT, then walk up from cwd, then the package location.

    A standalone executable uses only the library next to it, never one found from the current folder: it often runs
    as administrator, from folders such as Downloads.
    """
    if start:
        root = Path(start).expanduser().resolve()
        if not (root / SCHEMA_MARKER).is_file():
            raise ConfigError(f"{root} does not look like a SimTest repository (no {SCHEMA_MARKER})")
        return root
    env = os.environ.get("SIMTEST_ROOT")
    if env:
        return find_root(env)
    if is_packaged():
        root = app_dir()
        if (root / SCHEMA_MARKER).is_file():
            return root
        raise ConfigError(f"The simulation library is missing from {root}. Keep the executable in the folder it was "
                          "unpacked in, or pass --root / set SIMTEST_ROOT.")
    here = Path.cwd().resolve()
    for candidate in (here, *here.parents):
        if (candidate / SCHEMA_MARKER).is_file():
            return candidate
    pkg_root = Path(__file__).resolve().parents[2]
    if (pkg_root / SCHEMA_MARKER).is_file():
        return pkg_root
    raise ConfigError("Cannot find the SimTest repository. Run from inside it, or pass --root / set SIMTEST_ROOT.")


def _merge(base: dict, override: dict) -> dict:
    out = copy.deepcopy(base)
    for key, value in (override or {}).items():
        if isinstance(value, dict) and isinstance(out.get(key), dict):
            out[key] = _merge(out[key], value)
        else:
            out[key] = value
    return out


def load_config(root: Path, path: str | None = None) -> dict[str, Any]:
    """Load config/config.yaml (or the given path) over the defaults. A missing default file is fine."""
    cfg_path = Path(path).expanduser() if path else root / "config" / "config.yaml"
    data: dict[str, Any] = {}
    if cfg_path.is_file():
        with cfg_path.open(encoding="utf-8") as fh:
            data = yaml.safe_load(fh) or {}
    elif path:
        raise ConfigError(f"Config file not found: {cfg_path}")
    cfg = _merge(DEFAULTS, data)
    max_risk = str(cfg["runner"].get("max_risk", "medium")).lower()
    if max_risk not in ("low", "medium", "high"):
        raise ConfigError(f"runner.max_risk must be low, medium or high (got '{cfg['runner'].get('max_risk')}')")
    cfg["runner"]["max_risk"] = max_risk
    cfg["_path"] = str(cfg_path) if cfg_path.is_file() else None
    return cfg


def secret(section: dict, key: str, required: bool = True) -> str | None:
    """Read a secret from the environment variable named by section[key] (e.g. token_env)."""
    env_name = section.get(key)
    if not env_name:
        if required:
            raise ConfigError(f"Config is missing '{key}' (the name of the environment variable holding the secret)")
        return None
    value = os.environ.get(env_name)
    if required and not value:
        raise ConfigError(f"Environment variable {env_name} is not set")
    return value
