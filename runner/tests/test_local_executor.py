"""The local executor must never hang on a test, whatever the test leaves running."""
import os
import time

import pytest

from simtest.executors.local import LocalTarget, windows_powershell_env

uses_sh = pytest.mark.skipif(os.name == "nt", reason="uses sh")


def _target():
    return LocalTarget()


@uses_sh
def test_timeout_kills_background_children_holding_stdout():
    # The background sleep keeps stdout open; subprocess.run(timeout=...) would wait for it forever.
    start = time.monotonic()
    res = _target().run("sh", "sleep 60 &\nsleep 60\n", timeout=2)
    assert res.timed_out
    assert time.monotonic() - start < 20


@uses_sh
def test_stdin_is_closed_so_prompts_do_not_wait():
    start = time.monotonic()
    res = _target().run("sh", "read answer || exit 3\necho got $answer\n", timeout=30)
    assert res.exit_code == 3
    assert time.monotonic() - start < 10


@uses_sh
def test_normal_command_output_and_exit_code():
    res = _target().run("sh", "echo hello\necho oops >&2\nexit 4\n", timeout=30)
    assert (res.exit_code, res.stdout.strip(), res.stderr.strip()) == (4, "hello", "oops")


PWSH_PATH = (r"C:\Users\runneradmin\Documents\PowerShell\Modules;C:\Program Files\PowerShell\Modules;"
             r"c:\program files\powershell\7\Modules;C:\Program Files\WindowsPowerShell\Modules;"
             r"C:\Windows\system32\WindowsPowerShell\v1.0\Modules;C:\Modules\az_1")


def test_powershell7_module_folders_are_dropped_for_windows_powershell():
    env = windows_powershell_env({"PSModulePath": PWSH_PATH, "SystemRoot": r"C:\Windows", "OTHER": "x"})
    parts = env["PSModulePath"].split(";")
    assert parts == [r"C:\Program Files\WindowsPowerShell\Modules", r"C:\Windows\system32\WindowsPowerShell\v1.0\Modules", r"C:\Modules\az_1"]
    assert env["OTHER"] == "x"


def test_system_module_folder_is_added_when_missing():
    env = windows_powershell_env({"PSModulePath": r"C:\Program Files\PowerShell\Modules", "SYSTEMROOT": r"D:\Win"})
    assert env["PSModulePath"] == r"D:\Win\System32\WindowsPowerShell\v1.0\Modules"


def test_environment_without_psmodulepath_is_unchanged():
    assert windows_powershell_env({"PATH": "x"}) == {"PATH": "x"}
