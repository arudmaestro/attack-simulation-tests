from __future__ import annotations

import abc
import threading
from dataclasses import dataclass
from pathlib import Path


class TargetError(Exception):
    pass


@dataclass
class ExecResult:
    exit_code: int
    stdout: str
    stderr: str
    timed_out: bool = False

    @property
    def ok(self) -> bool:
        return self.exit_code == 0 and not self.timed_out


class Target(abc.ABC):
    """Somewhere commands run. Subclasses implement the transport."""

    name: str
    os: str  # windows | linux | macos
    hostname: str  # short host name, used in reports
    tools_dir: str
    # When set by the runner, a target that can do so ends the running command as soon as the event is set.
    stop: threading.Event | None = None

    @abc.abstractmethod
    def run(self, shell: str, command: str, timeout: int = 300, env: dict[str, str] | None = None,
            elevate: bool = False) -> ExecResult:
        """Run a command or multi-line script in the given shell."""

    @abc.abstractmethod
    def put_file(self, local: Path, remote: str) -> None:
        """Copy a local file to the target, creating parent folders."""

    @abc.abstractmethod
    def exists(self, path: str) -> bool:
        ...

    def is_admin(self) -> bool | None:
        """True/False if known, None if it cannot be checked up front."""
        return None

    def join(self, *parts: str) -> str:
        sep = "\\" if self.os == "windows" else "/"
        first, *rest = parts
        return sep.join([first.rstrip("\\/")] + [p.strip("\\/") for p in rest])

    def os_version(self) -> str:
        """Human-readable OS name and build, recorded with lab validations."""
        if self.os == "windows":
            r = self.run("powershell", "$o = Get-CimInstance Win32_OperatingSystem\n"
                                       "Write-Output \"$($o.Caption) $($o.Version)\"", timeout=60)
        elif self.os == "macos":
            r = self.run("sh", 'echo "macOS $(sw_vers -productVersion) ($(sw_vers -buildVersion))"', timeout=60)
        else:
            r = self.run("sh", '. /etc/os-release 2>/dev/null; echo "${PRETTY_NAME:-Linux} $(uname -r)"', timeout=60)
        return r.stdout.strip() or self.os if r.ok else self.os

    def close(self) -> None:
        pass

    def describe(self) -> str:
        return f"{self.name} ({self.os}, host {self.hostname})"
