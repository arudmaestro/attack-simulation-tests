from __future__ import annotations

import os
import platform
import re
import shutil
import socket
import subprocess
import tempfile
import threading
import time
from pathlib import Path

from ..packaged import clean_child_env, reset_dll_search
from .base import ExecResult, Target, TargetError

AI_KEYS = ("ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN")


def _local_os() -> str:
    system = platform.system().lower()
    return {"darwin": "macos"}.get(system, system)


_PWSH_MODULE_DIR = re.compile(r"(?i)(^|\\)PowerShell\\")


def windows_powershell_env(env: dict[str, str]) -> dict[str, str]:
    """Environment for a Windows PowerShell 5.1 child process.

    When simtest itself is started from PowerShell 7, PSModulePath lists PowerShell 7's module folders first, and
    Windows PowerShell 5.1 then fails to load its own built-in modules (Get-FileHash and others are "not recognized").
    Drop the PowerShell 7 folders and make sure 5.1's own module folder is present.
    """
    out = dict(env)
    key = next((k for k in out if k.upper() == "PSMODULEPATH"), None)
    if key is None:
        return out
    keep = [p for p in out[key].split(";") if p and not _PWSH_MODULE_DIR.search(p)]
    root = next((out[k] for k in out if k.upper() == "SYSTEMROOT"), r"C:\Windows")
    system_modules = root.rstrip("\\") + r"\System32\WindowsPowerShell\v1.0\Modules"
    if not any(p.rstrip("\\").lower() == system_modules.lower() for p in keep):
        keep.append(system_modules)
    out[key] = ";".join(keep)
    return out


def windows_tools_first(env: dict[str, str]) -> dict[str, str]:
    """Environment whose PATH starts with Windows' own tool folders, in Windows' default order.

    When simtest is started from Git Bash (or MSYS2 or Cygwin), PATH lists that shell's folders first, and a test's
    whoami, find, tar or expand would run the Unix program of the same name instead of the Windows one.
    """
    out = dict(env)
    key = next((k for k in out if k.upper() == "PATH"), "PATH")
    root = next((out[k] for k in out if k.upper() == "SYSTEMROOT"), r"C:\Windows").rstrip("\\")
    system32 = root + r"\System32"
    first = [system32, root, system32 + r"\Wbem", system32 + r"\WindowsPowerShell\v1.0", system32 + r"\OpenSSH"]
    known = {p.lower() for p in first}
    rest = [p for p in out.get(key, "").split(";") if p and p.rstrip("\\").lower() not in known]
    out[key] = ";".join(first + rest)
    return out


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
            full_env = {**clean_child_env(dict(os.environ)), **(env or {})}
            for name in AI_KEYS:   # the AI chat's key is not for the tests, whose output ends up in reports
                full_env.pop(name, None)
            if self.os == "windows" and shell in ("powershell", "cmd"):
                full_env = windows_tools_first(full_env)
            if shell == "powershell" and self.os == "windows":
                full_env = windows_powershell_env(full_env)
            return self._run_group(self._argv(shell, script), timeout, full_env, self.stop)
        finally:
            script.unlink(missing_ok=True)

    @staticmethod
    def _run_group(argv: list[str], timeout: float, env: dict, stop: threading.Event | None = None) -> ExecResult:
        """Run argv in its own process group with no stdin, and kill the whole group on timeout.

        subprocess.run(timeout=...) kills only the direct child and then waits for its pipes,
        so a grandchild that keeps stdout open (a tool started in the background, a hung
        network client) would block the run forever. Closing stdin stops tools that prompt
        from waiting for an answer that never comes.
        """
        windows = os.name == "nt"
        reset_dll_search()
        kwargs = {"creationflags": subprocess.CREATE_NEW_PROCESS_GROUP} if windows else {"start_new_session": True}
        proc = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                text=True, errors="replace", env=env, **kwargs)

        def kill_group() -> None:
            if windows:
                subprocess.run(["taskkill", "/T", "/F", "/PID", str(proc.pid)], capture_output=True)
            else:
                import signal
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except (ProcessLookupError, PermissionError):
                    pass

        def wait() -> tuple[str, str]:
            if stop is None:
                return proc.communicate(timeout=timeout)
            end = time.monotonic() + timeout
            while True:
                if stop.is_set():
                    raise KeyboardInterrupt   # the same as Ctrl-C, which only reaches the main thread
                try:
                    return proc.communicate(timeout=max(0.01, min(0.25, end - time.monotonic())))
                except subprocess.TimeoutExpired:
                    if time.monotonic() >= end:
                        raise

        try:
            out, err = wait()
            return ExecResult(proc.returncode, out, err)
        except KeyboardInterrupt:
            # The group does not get the terminal's Ctrl-C, so the test would carry on during its own cleanup.
            kill_group()
            raise
        except subprocess.TimeoutExpired:
            kill_group()
            try:
                out, err = proc.communicate(timeout=10)
            except subprocess.TimeoutExpired:
                # Something outside the group still holds the pipes; stop waiting for it.
                proc.kill()
                for stream in (proc.stdout, proc.stderr):
                    if stream:
                        stream.close()
                out, err = "", ""
            return ExecResult(-1, out or "", (err or "") + "\n[timed out]", timed_out=True)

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
