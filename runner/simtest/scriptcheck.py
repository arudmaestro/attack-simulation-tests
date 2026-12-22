"""Syntax-check every script in the library with the shell that will run it.

Schema and lint rules cannot tell whether a PowerShell or shell script parses. A script that
does not parse fails on its first real run, and a cleanup or verify script that does not parse
leaves artifacts behind, so CI parses them all: POSIX shells with `sh -n` / `bash -n`, and
PowerShell with PowerShell's own parser (Windows PowerShell on Windows, pwsh elsewhere).
"""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Iterator

from .loader import TestCase
from .packaged import clean_child_env
from .substitute import SubstitutionError, substitute

POSIX = {"sh", "bash"}

_PARSE_PS = r"""
param([string]$Dir)
Get-ChildItem -Path $Dir -Filter *.ps1 | Where-Object { $_.Name -ne "parse.ps1" } | Sort-Object Name | ForEach-Object {
  $tokens = $null; $errors = $null
  [System.Management.Automation.Language.Parser]::ParseFile($_.FullName, [ref]$tokens, [ref]$errors) | Out-Null
  foreach ($e in $errors) { "{0}`t{1}`t{2}" -f $_.BaseName, $e.Extent.StartLineNumber, $e.Message }
}
"""


@dataclass
class Block:
    test: TestCase
    part: str
    shell: str
    text: str


@dataclass
class Problem:
    test: TestCase
    part: str
    message: str

    def __str__(self) -> str:
        return f"{self.test.technique} {self.test.id[:8]} {self.test.name} [{self.part}]: {self.message}"


def blocks(t: TestCase) -> Iterator[Block]:
    """Every script of a test, with its placeholders filled the way a dry run fills them."""
    shell = t.data["execute"]["shell"]
    args = t.defaults()
    args.update(run_id="SIMTEST-RUNID", tools_dir="SIMTEST-TOOLS")
    tools = {}
    for dep in t.dependencies:
        if "tool" in dep:
            tools[dep["tool"]] = (rf"C:\SimTest\tools\{dep['tool']}\tool.exe" if shell in ("powershell", "cmd")
                                  else f"/opt/simtest/tools/{dep['tool']}/tool")

    def fill(text: str) -> str:
        try:
            return substitute(text, args, tools)
        except SubstitutionError:
            return text  # the dry run reports unfilled placeholders; here only syntax matters

    yield Block(t, "execute", shell, fill(t.data["execute"]["command"]))
    cleanup = t.data["cleanup"]
    cshell = cleanup.get("shell", shell)
    for key in ("command", "verify", "after_restore"):
        if cleanup.get(key):
            yield Block(t, f"cleanup.{key}", cshell, fill(cleanup[key]))
    for i, dep in enumerate(t.dependencies):
        for key in ("check", "install"):
            if dep.get(key):
                yield Block(t, f"dependencies[{i}].{key}", dep.get("shell", shell), fill(dep[key]))


def powershell_exe() -> str | None:
    return shutil.which("powershell.exe") or shutil.which("powershell") or shutil.which("pwsh")


def check_posix(items: list[Block]) -> list[Problem]:
    problems = []
    env = clean_child_env(dict(os.environ))
    for b in items:
        exe = shutil.which(b.shell) or shutil.which("sh")
        r = subprocess.run([exe, "-n"], input=b.text, text=True, capture_output=True, env=env)
        if r.returncode != 0:
            problems.append(Problem(b.test, b.part, (r.stderr.strip() or f"{b.shell} -n failed").splitlines()[0]))
    return problems


def check_powershell(items: list[Block], exe: str) -> list[Problem]:
    problems = []
    with tempfile.TemporaryDirectory() as d:
        folder = Path(d)
        for n, b in enumerate(items):
            (folder / f"{n:05d}.ps1").write_text(b.text, encoding="utf-8-sig")
        script = folder / "parse.ps1"
        script.write_text(_PARSE_PS, encoding="utf-8")
        cmd = [exe, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", str(script), "-Dir", str(folder)]
        r = subprocess.run(cmd, text=True, capture_output=True, env=clean_child_env(dict(os.environ)))
        if r.returncode != 0 and not r.stdout.strip():
            raise RuntimeError(f"PowerShell parser did not run: {r.stderr.strip()}")
        for line in r.stdout.splitlines():
            parts = line.split("\t", 2)
            if len(parts) == 3 and parts[0].isdigit():
                b = items[int(parts[0])]
                problems.append(Problem(b.test, b.part, f"line {parts[1]}: {parts[2]}"))
    return problems


def check(tests: list[TestCase], shells: set[str], require: bool = False) -> tuple[list[Problem], list[str]]:
    """Return (problems, notes). shells is a subset of {"posix", "powershell"}."""
    all_blocks = [b for t in tests for b in blocks(t)]
    problems: list[Problem] = []
    notes: list[str] = []
    if "posix" in shells:
        items = [b for b in all_blocks if b.shell in POSIX]
        problems += check_posix(items)
        notes.append(f"{len(items)} sh/bash script(s) parsed")
    if "powershell" in shells:
        items = [b for b in all_blocks if b.shell == "powershell"]
        exe = powershell_exe()
        if exe:
            problems += check_powershell(items, exe)
            notes.append(f"{len(items)} PowerShell script(s) parsed with {Path(exe).name}")
        elif require:
            raise RuntimeError("no PowerShell found to parse the PowerShell scripts")
        else:
            notes.append(f"{len(items)} PowerShell script(s) skipped: no PowerShell on this machine")
    return problems, notes
