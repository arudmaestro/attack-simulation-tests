"""Start-up code of the standalone executable."""

import os
import sys

from simtest.cli import build_parser, main


def own_console() -> bool:
    """True when Windows opened a console just for this program, i.e. it was double-clicked."""
    if os.name != "nt":
        return False
    import ctypes

    return ctypes.windll.kernel32.GetConsoleProcessList((ctypes.c_uint * 2)(), 2) == 1


if __name__ == "__main__":
    for stream in (sys.stdout, sys.stderr):
        if stream is not None:
            stream.reconfigure(errors="replace")  # an old Windows code page must not crash a run
    if len(sys.argv) == 1:
        build_parser().print_help()
        if own_console():
            input("\nSimTest is a command-line tool: open a terminal in this folder and run, for example, "
                  "simtest list\nPress Enter to close.")
        sys.exit(0)
    sys.exit(main())
