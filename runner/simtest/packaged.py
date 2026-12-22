"""What differs when SimTest runs as a standalone executable (built by packaging/build.py) instead of from Python."""

from __future__ import annotations

import os
import sys
from pathlib import Path


def is_packaged() -> bool:
    return bool(getattr(sys, "frozen", False))


def app_dir() -> Path:
    """The folder that holds the executable, with the simulation library next to it."""
    return Path(sys.executable).resolve().parent


def clean_child_env(env: dict[str, str]) -> dict[str, str]:
    """Environment for the programs a test starts, without anything the packaging added.

    The executable points the loader and OpenSSL at its own bundled libraries. If a test's curl, openssl or python
    inherited that, it would load SimTest's libraries instead of the host's and fail or behave differently.
    """
    if not is_packaged():
        return dict(env)
    bundle = os.path.normcase(str(getattr(sys, "_MEIPASS", app_dir())))
    out = {}
    for key, value in env.items():
        if key.startswith(("_PYI_", "_MEIPASS")) or key == "LD_LIBRARY_PATH_ORIG":
            continue
        if bundle in os.path.normcase(value):
            kept = [p for p in value.split(os.pathsep) if bundle not in os.path.normcase(p)]
            if not kept:
                continue
            value = os.pathsep.join(kept)
        out[key] = value
    if "LD_LIBRARY_PATH_ORIG" in env:
        out["LD_LIBRARY_PATH"] = env["LD_LIBRARY_PATH_ORIG"]
    return out


def reset_dll_search() -> None:
    """Windows child processes inherit the executable's DLL search folder; put the default back before starting one."""
    if is_packaged() and os.name == "nt":
        import ctypes

        ctypes.windll.kernel32.SetDllDirectoryW(None)  # type: ignore[attr-defined]
