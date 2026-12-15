"""Run simulations on a remote Linux or macOS host over SSH."""

from __future__ import annotations

import shlex
import time
import uuid
from pathlib import Path

from ..config import secret
from .base import ExecResult, Target, TargetError


class SSHTarget(Target):
    def __init__(self, name: str, spec: dict):
        try:
            import paramiko
        except ImportError as exc:  # pragma: no cover - depends on optional extra
            raise TargetError('SSH targets need paramiko: pip install "simtest[ssh]"') from exc
        self.name = name
        host = spec["host"]
        self.hostname = host.split(".")[0]
        self.username = spec["username"]
        self.use_sudo = bool(spec.get("sudo", True)) and self.username != "root"
        self.tools_dir = spec.get("tools_dir", "/var/tmp/simtest/tools")
        self.work_dir = spec.get("work_dir", "/var/tmp/simtest/work")

        self.client = paramiko.SSHClient()
        self.client.load_system_host_keys()
        known_hosts = spec.get("known_hosts")
        if known_hosts:
            self.client.load_host_keys(str(Path(known_hosts).expanduser()))
        # Unknown host keys are rejected: add the key to known_hosts first.
        self.client.set_missing_host_key_policy(paramiko.RejectPolicy())
        key_file = spec.get("key_file")
        self.client.connect(
            host,
            port=int(spec.get("port", 22)),
            username=self.username,
            key_filename=str(Path(key_file).expanduser()) if key_file else None,
            password=secret(spec, "password_env", required=False),
            timeout=30,
        )
        self.sftp = self.client.open_sftp()
        system = self._exec("uname -s", 30).stdout.strip().lower()
        self.os = "macos" if system == "darwin" else "linux"
        self._exec(f"mkdir -p {shlex.quote(self.work_dir)} {shlex.quote(self.tools_dir)}", 30)

    def _exec(self, cmdline: str, timeout: int) -> ExecResult:
        stdin, stdout, stderr = self.client.exec_command(cmdline)
        channel = stdout.channel
        deadline = time.monotonic() + timeout
        while not channel.exit_status_ready():
            if time.monotonic() > deadline:
                channel.close()
                return ExecResult(-1, "", "[timed out]", timed_out=True)
            time.sleep(0.2)
        return ExecResult(
            channel.recv_exit_status(),
            stdout.read().decode(errors="replace"),
            stderr.read().decode(errors="replace"),
        )

    def run(self, shell, command, timeout=300, env=None, elevate=False):
        if shell == "cmd":
            raise TargetError(f"{self.name}: cmd tests need a Windows target")
        suffix = ".ps1" if shell == "powershell" else ".sh"
        remote = f"{self.work_dir}/simtest-{uuid.uuid4().hex}{suffix}"
        with self.sftp.open(remote, "w") as fh:
            fh.write(command if command.endswith("\n") else command + "\n")
        interpreter = "pwsh -NoProfile -NonInteractive -File" if shell == "powershell" else shell
        env_args = " ".join(f"{k}={shlex.quote(v)}" for k, v in (env or {}).items())
        sudo = "sudo -n " if (elevate and self.use_sudo) else ""
        cmdline = f"{sudo}env {env_args} {interpreter} {shlex.quote(remote)}"
        try:
            return self._exec(cmdline, timeout)
        finally:
            self._exec(f"rm -f {shlex.quote(remote)}", 30)

    def put_file(self, local: Path, remote: str) -> None:
        parent = remote.rsplit("/", 1)[0]
        self._exec(f"mkdir -p {shlex.quote(parent)}", 30)
        self.sftp.put(str(local), remote)
        self.sftp.chmod(remote, 0o755)

    def exists(self, path: str) -> bool:
        return self._exec(f"test -e {shlex.quote(path)}", 30).exit_code == 0

    def is_admin(self) -> bool:
        if not self.use_sudo:
            return self.username == "root"
        return self._exec("sudo -n true", 30).exit_code == 0

    def close(self) -> None:
        self.sftp.close()
        self.client.close()
