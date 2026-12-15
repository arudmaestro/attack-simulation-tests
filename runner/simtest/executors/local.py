from __future__ import annotations

import os
import platform
import shutil
import socket
import subprocess
import tempfile
from pathlib import Path

from .base import ExecResult, Target, TargetError


def _local_os() -> str:
    system = platform.system().lower()
    return {"darwin": "macos"}.get(system, system)


class LocalTarget(Target):
    """Runs commands on this machine."""

    def __init__(self) -> None:
        self.name = "local"
        self.os = _local_os()
        self.hostname = socket.gethostname().split(".")[0]
        if self.os == "windows":
            self.tools_dir = str(Path(os.environ.get("ProgramData", r"C:\ProgramData")) / "SimTest" / "tools")
        else:
            self.tools_dir = str(Path.home() / ".simtest" / "tools")

    # -------------------------------------------------------------- commands
    def _argv(self, shell: str, script: Path) -> list[str]:
        if shell == "powershell":
            exe = "powershell.exe" if self.os == "windows" else shutil.which("pwsh")
            if not exe:
                raise TargetError("PowerShell is not available on this machine (install pwsh)")
            return [exe, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", str(script)]
        if shell == "cmd":
            if self.os != "windows":
                raise TargetError("cmd tests need a Windows target")
            return ["cmd.exe", "/d", "/c", str(script)]
        if shell in ("bash", "sh"):
            exe = shutil.which(shell)
            if not exe:
                raise TargetError(f"{shell} is not available on this machine")
            return [exe, str(script)]
        raise TargetError(f"Unsupported shell '{shell}'")

    def run(self, shell, command, timeout=300, env=None, elevate=False):
        suffix = {"powershell": ".ps1", "cmd": ".cmd"}.get(shell, ".sh")
        # Windows PowerShell 5.1 reads BOM-less scripts as ANSI, so write UTF-8 with BOM.
        encoding = "utf-8-sig" if shell == "powershell" else "utf-8"
        newline = "\r\n" if shell == "cmd" else "\n"
        fd, name = tempfile.mkstemp(prefix="simtest-", suffix=suffix)
        script = Path(name)
        try:
            with os.fdopen(fd, "w", encoding=encoding, newline=newline) as fh:
                if shell == "cmd":
                    fh.write("@echo off\n")
                fh.write(command)
                if not command.endswith("\n"):
                    fh.write("\n")
            full_env = {**os.environ, **(env or {})}
            try:
                proc = subprocess.run(
                    self._argv(shell, script), capture_output=True, text=True, timeout=timeout,
                    env=full_env, errors="replace",
                )
                return ExecResult(proc.returncode, proc.stdout, proc.stderr)
            except subprocess.TimeoutExpired as exc:
                return ExecResult(-1, exc.stdout or "", (exc.stderr or "") + "\n[timed out]", timed_out=True)
        finally:
            script.unlink(missing_ok=True)

    # -------------------------------------------------------------- files
    def put_file(self, local: Path, remote: str) -> None:
        dest = Path(remote)
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(local, dest)
        if self.os != "windows":
            dest.chmod(0o755)

    def exists(self, path: str) -> bool:
        return Path(path).exists()

    def is_admin(self) -> bool:
        if self.os == "windows":
            import ctypes

            return bool(ctypes.windll.shell32.IsUserAnAdmin())  # type: ignore[attr-defined]
        return os.geteuid() == 0
