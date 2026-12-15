"""Registry save-and-restore: the runner records values before a test and restores them exactly."""

from __future__ import annotations

from simtest import registry
from simtest.deps import Resolver
from simtest.engine import EXECUTED, FAILED, RunOptions, Runner
from simtest.executors.base import ExecResult
from simtest.loader import TestCase as Case, load_all, load_manifest

ITEMS = [{"key": "HKLM\\SOFTWARE\\Policies\\SimTest", "value": "Enabled"}]


def _reg_test(repo_root):
    base = next(t for t in load_all(repo_root) if t.name == "Windows MachineGuid read from the registry")
    data = dict(base.data, privilege="admin", registry=ITEMS,
                execute={"shell": "cmd", "command": 'reg add "HKLM\\SOFTWARE\\Policies\\SimTest" /v Enabled /t REG_DWORD /d 1 /f'})
    return Case(base.technique, base.display_name, base.tactics, base.source_file, data)


def _runner(repo_root, target):
    resolver = Resolver(load_manifest(repo_root), cache_dir="/nonexistent", log=lambda m: None)
    return Runner(target, resolver, RunOptions(run_id="r"), log=lambda m: None)


def test_scripts_contain_items_and_snapshot():
    assert '"HKLM\\\\SOFTWARE\\\\Policies\\\\SimTest"' in registry.snapshot_script(ITEMS)
    assert registry.MARKER in registry.snapshot_script(ITEMS)
    assert "Restore-SimTestRegistry 'abc='" in registry.restore_script("abc=")
    assert "exit 1" in registry.verify_script("abc=")
    assert registry.parse_snapshot("noise\nSIMTEST-SNAPSHOT:abc=\n") == "abc="
    assert registry.parse_snapshot("nothing here") is None


def test_runner_snapshots_before_and_restores_after(repo_root, tmp_path, fake_target_cls):
    target = fake_target_cls(tmp_path, results={"Save-SimTestRegistry @'": ExecResult(0, "SIMTEST-SNAPSHOT:c25hcA==", "")})
    res = _runner(repo_root, target).run_test(_reg_test(repo_root))
    assert res["outcome"] == EXECUTED and res["cleanup"] == "verified"
    order = [("snapshot" if "Save-SimTestRegistry @'" in c else "restore" if "\nRestore-SimTestRegistry '" in c
              else "verify" if "Test-SimTestRegistry '" in c else "test") for _, c, _ in target.commands]
    assert order.index("snapshot") < order.index("test") < order.index("restore") < order.index("verify")
    assert res["registry_snapshot"] == "c25hcA=="


def test_no_snapshot_means_the_test_is_not_run(repo_root, tmp_path, fake_target_cls):
    target = fake_target_cls(tmp_path, results={"Save-SimTestRegistry @'": ExecResult(1, "", "access denied")})
    res = _runner(repo_root, target).run_test(_reg_test(repo_root))
    assert res["outcome"] == FAILED and "not run" in res["reason"]
    assert not any("reg add" in c for _, c, _ in target.commands)


def test_failed_restore_is_reported(repo_root, tmp_path, fake_target_cls):
    target = fake_target_cls(tmp_path, results={
        "Save-SimTestRegistry @'": ExecResult(0, "SIMTEST-SNAPSHOT:c25hcA==", ""),
        "Test-SimTestRegistry '": ExecResult(1, "Not restored: HKLM\\SOFTWARE\\Policies\\SimTest [Enabled]", ""),
    })
    res = _runner(repo_root, target).run_test(_reg_test(repo_root))
    assert res["cleanup"].startswith("VERIFY FAILED: registry values were not restored")


def test_helper_script_is_in_sync():
    assert registry.HELPER.read_text(encoding="utf-8") == registry.helper_script()



def test_after_restore_runs_after_registry_restore(repo_root, tmp_path, fake_target_cls):
    """after_restore runs once the saved values are back (e.g. to restart a service), before the verify step."""
    t = _reg_test(repo_root)
    t.data["cleanup"] = {"shell": "powershell", "command": "Write-Output CLEANUP", "after_restore": "Write-Output AFTER",
                         "verify": "Write-Output VERIFY"}
    target = fake_target_cls(tmp_path)
    res = _runner(repo_root, target).run_test(t)
    assert res["cleanup"] == "verified" and res["commands"]["after_restore"] == "Write-Output AFTER"
    order = [("restore" if "\nRestore-SimTestRegistry '" in c else c.strip()) for _, c, _ in target.commands]
    assert order.index("Write-Output CLEANUP") < order.index("restore") < order.index("Write-Output AFTER") < order.index("Write-Output VERIFY")


def test_after_restore_needs_registry_entries(repo_root):
    from simtest.loader import lint_context, quality_problems
    base = next(t for t in load_all(repo_root) if t.name == "Windows MachineGuid read from the registry")
    data = dict(base.data, cleanup=dict(base.data["cleanup"], after_restore="Write-Output x"))
    case = Case(base.technique, base.display_name, base.tactics, base.source_file, data)
    assert any("after_restore" in p for p in quality_problems(case, lint_context(repo_root)[0]))
