"""Locating the repository and loading config/config.yaml."""

from __future__ import annotations

import copy
import json
import os
import re
import tempfile
from pathlib import Path
from typing import Any

import yaml

from .packaged import app_dir, is_packaged

SCHEMA_MARKER = Path("schema") / "test.schema.json"

DEFAULTS: dict[str, Any] = {
    "runner": {"results_dir": "results", "max_risk": "medium"},
    "deps": {"cache_dir": "~/.simtest/cache", "mirror": "", "allow_internet": False},
    "feeds": {"cache_dir": "~/.simtest/feeds", "max_age_hours": 24, "count": 5, "block_addresses": []},
    "assistant": {"share_output": False, "chat": False, "model": "claude-opus-5-6"},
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


def _edit(text: str, section: str, key: str, value: Any) -> str:
    """text with section.key set, and every other line and comment as it was."""
    lines = text.splitlines()
    start = next((i for i, line in enumerate(lines) if re.match(rf"{re.escape(section)}:\s*(\{{\s*\}}\s*)?(#.*)?$", line)), None)
    if isinstance(value, dict):
        entry = yaml.safe_dump({key: value}, sort_keys=False, allow_unicode=True).splitlines()
    else:
        entry = [f"{key}: {json.dumps(value, ensure_ascii=False)}"]
    if start is None:
        return "\n".join([*lines, *([""] if lines else []), f"{section}:", *("  " + x for x in entry)]) + "\n"
    lines[start] = re.sub(r"\{\s*\}\s*", "", lines[start]).rstrip()
    end = next((i for i in range(start + 1, len(lines)) if re.match(r"[^\s#]", lines[i])), len(lines))
    child = next((m.group(1) for line in lines[start + 1:end] if (m := re.match(r"(\s+)[^\s#]", line))), "  ")
    for i in range(start + 1, end):
        old = re.match(rf"{child}{re.escape(key)}:(\s*(?:\"[^\"]*\"|'[^']*'|[^\s#\"'][^#]*?|))(\s+#.*)?$", lines[i])
        if old and len(entry) == 1:
            comment = old.group(2) or ""
            # Keep the comments of neighbouring lines in one column where there is room.
            width = len(lines[i]) - len(comment.lstrip()) if comment else 0
            line = child + entry[0]
            lines[i] = line + " " * max(2, width - len(line)) + comment.lstrip() if comment else line
            return "\n".join(lines) + "\n"
    lines[start + 1:start + 1] = [child + x for x in entry]
    return "\n".join(lines) + "\n"


def save_option(path: Path, section: str, key: str, value: Any) -> None:
    """Set one option in the config file. Refused if anything else in it would change."""
    text = path.read_text(encoding="utf-8") if path.is_file() else ""
    try:
        before = yaml.safe_load(text) or {}
        wanted = copy.deepcopy(before)
        wanted[section] = {**(wanted.get(section) or {}), key: value}
        new = _edit(text, section, key, value)
        same = yaml.safe_load(new) == wanted
    except (yaml.YAMLError, TypeError, AttributeError):
        same = False
    if not same:
        raise ConfigError(f"{section}.{key} could not be changed without touching other settings. Edit {path} by hand")
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".config-", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(new)
        if path.is_file():
            os.chmod(tmp, path.stat().st_mode & 0o777)
        os.replace(tmp, path)
    except OSError as exc:
        Path(tmp).unlink(missing_ok=True)
        raise ConfigError(f"cannot write {path} ({exc.strerror})") from None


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
