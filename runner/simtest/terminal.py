"""Whether a person can type an answer. Runs need that, because a person has to type RUN."""

from __future__ import annotations

import os
import sys


def at_terminal() -> bool:
    if sys.stdin is None or not sys.stdin.isatty():
        return False
    if os.name != "nt":
        return True
    # On Windows, isatty() is also true for NUL, which is what a program gets when nobody can type. Only a console has a mode.
    import ctypes
    import msvcrt

    try:
        handle = ctypes.c_void_p(msvcrt.get_osfhandle(sys.stdin.fileno()))
        return bool(ctypes.windll.kernel32.GetConsoleMode(handle, ctypes.byref(ctypes.c_uint())))
    except (OSError, ValueError):
        return False
