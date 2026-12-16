"""lint-scripts must catch scripts that do not parse, in every part of a test."""
from pathlib import Path

import pytest

from simtest.loader import TestCase
from simtest.scriptcheck import blocks, check, powershell_exe


def _test(shell, execute, cleanup="true", verify=None, check_cmd=None):
    data = {"id": "00000000-0000-4000-8000-000000000000", "name": "fixture", "platforms": ["linux"],
            "input_arguments": {"file": {"description": "f", "type": "string", "default": "/tmp/x y"}},
            "dependencies": [{"tool": "demo"}] + ([{"check": check_cmd, "description": "d"}] if check_cmd else []),
            "execute": {"shell": shell, "command": execute}, "cleanup": {"command": cleanup}}
    if verify:
        data["cleanup"]["verify"] = verify
    return TestCase("T0000", "Fixture", ["execution"], Path("fixture.yaml"), data)


def test_blocks_cover_every_script_and_fill_placeholders():
    t = _test("sh", 'cat "#{file}" "#{tool:demo}"', verify="[ ! -e x ]", check_cmd="true")
    parts = {b.part: b.text for b in blocks(t)}
    assert set(parts) == {"execute", "cleanup.command", "cleanup.verify", "dependencies[1].check"}
    assert parts["execute"] == 'cat "/tmp/x y" "/opt/simtest/tools/demo/tool"'


def test_posix_syntax_errors_are_reported_per_part():
    good = _test("sh", "echo ok\n", verify="[ -e x ] || exit 0")
    bad = _test("bash", "if true; then echo missing fi\n", cleanup="rm -f x", verify="( echo unbalanced")
    problems, _ = check([good, bad], {"posix"})
    assert sorted(p.part for p in problems) == ["cleanup.verify", "execute"]


@pytest.mark.skipif(powershell_exe() is None, reason="no PowerShell on this machine")
def test_powershell_parse_errors_are_reported():
    ok = _test("powershell", "$a = 1\nif ($a -eq 1) { exit 0 }\n", cleanup="Remove-Item x -ErrorAction SilentlyContinue")
    broken = _test("powershell", "if ($before = @(1)\n@(2).Count -eq 0) { exit 1 }\n", cleanup="Write-Output ok")
    problems, _ = check([ok, broken], {"powershell"})
    assert [p.part for p in problems] and all(p.test is broken and p.part == "execute" for p in problems)
