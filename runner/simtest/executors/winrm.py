"""Run simulations on a remote Windows host over WinRM (PowerShell Remoting Protocol)."""

from __future__ import annotations

import tempfile
import uuid
from pathlib import Path

from ..config import secret
from .base import ExecResult, Target, TargetError


def _ps_quote(value: str) -> str:
    return "'" + value.replace("'", "''") + "'"


class WinRMTarget(Target):
    def __init__(self, name: str, spec: dict):
        try:
            from pypsrp.client import Client
        except ImportError as exc:  # pragma: no cover - depends on optional extra
            raise TargetError('WinRM targets need pypsrp: pip install "simtest[winrm]"') from exc
        self.name = name
        self.os = "windows"
        host = spec["host"]
        self.hostname = host.split(".")[0]
        self.tools_dir = spec.get("tools_dir", r"C:\ProgramData\SimTest\tools")
        self.work_dir = spec.get("work_dir", r"C:\ProgramData\SimTest\work")
        self.client = Client(
            host,
            port=int(spec.get("port", 5986)),
            ssl=bool(spec.get("ssl", True)),
            cert_validation=bool(spec.get("cert_validation", True)),
            username=secret(spec, "username_env"),
            password=secret(spec, "password_env"),
            auth=spec.get("auth", "negotiate"),
        )
        self._ps(f"New-Item -ItemType Directory -Force -Path {_ps_quote(self.work_dir)} | Out-Null")

    def _ps(self, script: str) -> str:
        output, streams, had_errors = self.client.execute_ps(script)
        if had_errors:
            errors = "; ".join(str(e) for e in streams.error)
            raise TargetError(f"{self.name}: PowerShell error: {errors}")
        return output

    def run(self, shell, command, timeout=300, env=None, elevate=False):
        # Note: pypsrp has no per-command timeout; a hung command blocks until WinRM's own limit.
        if shell not in ("powershell", "cmd"):
            raise TargetError(f"{self.name}: shell '{shell}' is not supported on Windows targets")
        env = env or {}
        if shell == "powershell":
            prefix = "".join(f"$env:{k} = {_ps_quote(v)}\n" for k, v in env.items())
            suffix, encoding, newline = ".ps1", "utf-8-sig", "\n"
        else:
            prefix = "@echo off\n" + "".join(f'set "{k}={v}"\n' for k, v in env.items())
            suffix, encoding, newline = ".cmd", "utf-8", "\r\n"
        remote = self.join(self.work_dir, f"simtest-{uuid.uuid4().hex}{suffix}")
        with tempfile.TemporaryDirectory() as tmp:
            local = Path(tmp) / f"script{suffix}"
            local.write_text(prefix + command + "\n", encoding=encoding, newline=newline)
            self.client.copy(str(local), remote)
        try:
            if shell == "powershell":
                cmdline = f'powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "{remote}"'
            else:
                cmdline = f'cmd.exe /d /c "{remote}"'
            stdout, stderr, rc = self.client.execute_cmd(cmdline)
            return ExecResult(rc, stdout, stderr)
        finally:
            self._ps(f"Remove-Item -LiteralPath {_ps_quote(remote)} -Force -ErrorAction SilentlyContinue")

    def put_file(self, local: Path, remote: str) -> None:
        parent = remote.rsplit("\\", 1)[0]
        self._ps(f"New-Item -ItemType Directory -Force -Path {_ps_quote(parent)} | Out-Null")
        self.client.copy(str(local), remote)

    def exists(self, path: str) -> bool:
        return self._ps(f"Test-Path -LiteralPath {_ps_quote(path)}").strip() == "True"

    def is_admin(self) -> bool:
        out = self._ps(
            "([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent())"
            ".IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)"
        )
        return out.strip() == "True"
