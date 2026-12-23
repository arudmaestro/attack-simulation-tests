from __future__ import annotations

import sys
from pathlib import Path

import pytest

from simtest.executors.base import ExecResult, Target

REPO_ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture(scope="session")
def repo_root() -> Path:
    return REPO_ROOT


class FakeTarget(Target):
    """Records commands instead of running them. Files live in a temp folder."""

    def __init__(self, tmp: Path, os_name: str = "windows", admin: bool = True, quarantine: set[str] | None = None,
                 results: dict[str, ExecResult] | None = None):
        self.name = "fake"
        self.os = os_name
        self.hostname = "LAB01"
        self.tools_dir = "C:\\SimTest\\tools" if os_name == "windows" else "/opt/simtest/tools"
        self.tmp = tmp
        self.admin = admin
        self.quarantine = quarantine or set()
        self.results = results or {}
        self.commands: list[tuple[str, str, bool]] = []
        self.files: dict[str, bytes] = {}

    def run(self, shell, command, timeout=300, env=None, elevate=False):
        self.commands.append((shell, command, elevate))
        for needle, result in self.results.items():
            if needle in command:
                return result
        if "Save-SimTestRegistry @'" in command:   # registry snapshot step: answer like a real host would
            return ExecResult(0, "SIMTEST-SNAPSHOT:W10=", "")
        return ExecResult(0, "ok", "")

    def put_file(self, local, remote):
        if Path(local).name not in self.quarantine:
            self.files[remote] = Path(local).read_bytes()

    def exists(self, path):
        return path in self.files

    def is_admin(self):
        return self.admin


@pytest.fixture
def fake_target_cls():
    return FakeTarget
