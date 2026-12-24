"""The local executor must never hang on a test, whatever the test leaves running."""
import os
import threading
import time

import pytest

from simtest.executors.local import LocalTarget, windows_powershell_env, windows_tools_first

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


WINDOWS_TOOLS = [r"C:\Windows\System32", r"C:\Windows", r"C:\Windows\System32\Wbem",
                 r"C:\Windows\System32\WindowsPowerShell\v1.0", r"C:\Windows\System32\OpenSSH"]
GIT_BASH_PATH = (r"C:\Program Files\Git\mingw64\bin;C:\Program Files\Git\usr\bin;C:\lab\bin;C:\WINDOWS\system32;"
                 r"C:\WINDOWS;C:\WINDOWS\System32\WindowsPowerShell\v1.0" + "\\;")


def test_windows_tools_come_before_git_bash_ones():
    env = windows_tools_first({"Path": GIT_BASH_PATH, "SystemRoot": r"C:\Windows", "OTHER": "x"})
    assert env["Path"].split(";") == WINDOWS_TOOLS + [
        r"C:\Program Files\Git\mingw64\bin", r"C:\Program Files\Git\usr\bin", r"C:\lab\bin"]
    assert env["OTHER"] == "x" and "PATH" not in env


def test_windows_tools_are_on_path_when_there_was_none():
    assert windows_tools_first({"SYSTEMROOT": "D:\\Win\\"})["PATH"].startswith(r"D:\Win\System32;D:\Win;")


@pytest.mark.parametrize("target_os, shell, first", [
    ("windows", "cmd", True), ("windows", "powershell", True), ("linux", "sh", False)])
def test_only_windows_shells_get_windows_tools_first(monkeypatch, target_os, shell, first):
    seen = {}
    target = _target()
    target.os = target_os
    monkeypatch.setattr(target, "_argv", lambda shell, script: [shell])
    monkeypatch.setattr(target, "_run_group", lambda argv, timeout, env, stop=None: seen.update(env))
    monkeypatch.setenv("PATH", GIT_BASH_PATH)
    monkeypatch.setenv("SYSTEMROOT", r"C:\Windows")
    target.run(shell, "whoami /all")
    assert (seen["PATH"].split(";")[:5] == WINDOWS_TOOLS) is first
    assert first or seen["PATH"] == GIT_BASH_PATH


def test_a_stop_from_another_thread_ends_the_command_and_what_it_started():
    target = LocalTarget()
    target.stop = threading.Event()
    shell, command = ("powershell", "Start-Sleep 30") if os.name == "nt" else ("sh", "sleep 30 & sleep 30; wait")
    threading.Timer(0.5, target.stop.set).start()
    began = time.monotonic()
    with pytest.raises(KeyboardInterrupt):
        target.run(shell, command)
    assert time.monotonic() - began < 15
