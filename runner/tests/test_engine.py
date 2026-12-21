from __future__ import annotations

import pytest

from simtest.deps import Resolver
from simtest.engine import EXECUTED, FAILED, PREVENTED, SKIPPED, RunOptions, Runner
from simtest.executors.base import ExecResult
from simtest.loader import load_all, load_manifest
from simtest.substitute import SubstitutionError, substitute

COMSVCS = "4b2c96b2"
PROCDUMP = "c0bccb67"
USERADD = "32e889f3"


def get(repo_root, prefix):
    return next(t for t in load_all(repo_root) if t.id.startswith(prefix))


def runner(repo_root, target, **opts):
    resolver = Resolver(load_manifest(repo_root), cache_dir="/nonexistent", log=lambda m: None)
    return Runner(target, resolver, RunOptions(run_id="simtest-test-run", **opts), log=lambda m: None)


def test_substitute():
    assert substitute("a #{x} #{tool:t}", {"x": "1"}, {"t": "C:\\t.exe"}) == "a 1 C:\\t.exe"
    with pytest.raises(SubstitutionError):
        substitute("#{missing}", {})


def test_executes_cleans_up_and_verifies(repo_root, tmp_path, fake_target_cls):
    target = fake_target_cls(tmp_path)
    res = runner(repo_root, target).run_test(get(repo_root, COMSVCS))
    assert res["outcome"] == EXECUTED
    assert res["cleanup"] == "verified"
    execute = target.commands[0]
    assert execute[0] == "powershell" and "simtest-lsass-comsvcs.dmp" in execute[1] and execute[2] is True
    assert "#{" not in res["commands"]["execute"]


def test_arg_override(repo_root, tmp_path, fake_target_cls):
    target = fake_target_cls(tmp_path)
    res = runner(repo_root, target, arg_overrides={"dump_file": "D:\\x.dmp"}).run_test(get(repo_root, COMSVCS))
    assert "D:\\x.dmp" in res["commands"]["execute"]


@pytest.mark.parametrize("kwargs,expected", [
    ({"os_name": "linux"}, "target is linux"),
    ({"admin": False}, "needs admin"),
])
def test_skips(repo_root, tmp_path, fake_target_cls, kwargs, expected):
    res = runner(repo_root, fake_target_cls(tmp_path, **kwargs)).run_test(get(repo_root, COMSVCS))
    assert res["outcome"] == SKIPPED and expected in res["reason"]


def test_risk_and_profile_skips(repo_root, tmp_path, fake_target_cls):
    t = get(repo_root, COMSVCS)
    assert "risk medium" in runner(repo_root, fake_target_cls(tmp_path), max_risk="low").run_test(t)["reason"]
    assert "prod_safe" in runner(repo_root, fake_target_cls(tmp_path), prod_safe_only=True).run_test(t)["reason"]


def test_dry_run_previews_other_platforms(repo_root, tmp_path, fake_target_cls):
    target = fake_target_cls(tmp_path, os_name="macos", admin=False)
    res = runner(repo_root, target, dry_run=True).run_test(get(repo_root, PROCDUMP))
    assert res["outcome"] == SKIPPED and res["reason"] == "dry run"
    assert "procdump" in res["commands"]["execute"] and target.commands == []


def test_block_marker_means_prevented(repo_root, tmp_path, fake_target_cls):
    blocked = ExecResult(1, "", "Operation did not complete successfully because the file contains a virus")
    target = fake_target_cls(tmp_path, results={"MiniDump": blocked})
    assert runner(repo_root, target).run_test(get(repo_root, COMSVCS))["outcome"] == PREVENTED


def test_failure_and_failed_verify(repo_root, tmp_path, fake_target_cls):
    target = fake_target_cls(tmp_path, results={
        "MiniDump": ExecResult(5, "", "boom"),
        "Test-Path \"": ExecResult(1, "", ""),  # the verify command
    })
    res = runner(repo_root, target).run_test(get(repo_root, COMSVCS))
    assert res["outcome"] == FAILED and res["cleanup"].startswith("VERIFY FAILED")


def test_missing_tool_without_deps_is_skipped(repo_root, tmp_path, fake_target_cls):
    res = runner(repo_root, fake_target_cls(tmp_path), resolve_deps=False).run_test(get(repo_root, PROCDUMP))
    assert res["outcome"] == SKIPPED and "procdump" in res["reason"]


def test_linux_admin_test_is_elevated_and_cleaned_up(repo_root, tmp_path, fake_target_cls):
    target = fake_target_cls(tmp_path, os_name="linux")
    res = runner(repo_root, target, arg_overrides={"username": "eviluser"}).run_test(get(repo_root, USERADD))
    assert res["outcome"] == EXECUTED and res["cleanup"] == "verified"
    shells = [(shell, cmd, elevate) for shell, cmd, elevate in target.commands]
    assert shells[0][0] == "sh" and shells[0][2] is True
    assert shells[0][1].startswith('useradd -M -N -r -s /bin/bash -c simtest_account "eviluser"')
    assert 'userdel "eviluser"' in shells[1][1]


def test_only_the_tool_build_for_the_target_os_is_staged(repo_root, tmp_path, fake_target_cls):
    # The VS Code tunnel test lists a Linux and a macOS build of the CLI; a macOS target gets only its own.
    t = next(x for x in load_all(repo_root) if x.technique == "T1219.001" and "Linux, macOS" in x.name)
    staged = []
    r = runner(repo_root, fake_target_cls(tmp_path, os_name="macos"))
    r.resolver.stage = lambda name, target, av_wait=None: staged.append(name) or f"/tools/{name}"
    res = r.run_test(t)
    assert staged == ["vscode-cli-macos"]
    assert res["outcome"] == EXECUTED
    assert 'cp "/tools/vscode-cli-macos"' in res["commands"]["execute"] and 'tar -xzf ""' in res["commands"]["execute"]


def test_control_plane_tests_run_from_the_local_target(repo_root, tmp_path, fake_target_cls):
    from simtest.loader import TestCase

    t = get(repo_root, USERADD)
    data = dict(t.data, platforms=["kubernetes"], privilege="user")
    k8s = TestCase(t.technique, t.display_name, t.tactics, t.source_file, data)
    local = fake_target_cls(tmp_path, os_name="macos")
    local.name = "local"
    assert runner(repo_root, local).run_test(k8s)["outcome"] == EXECUTED
    remote = fake_target_cls(tmp_path, os_name="windows")   # a remote host: not the operator machine
    assert runner(repo_root, remote).run_test(k8s)["outcome"] == SKIPPED


def test_run_all_returns_one_result_per_test(repo_root, tmp_path, fake_target_cls):
    tests = load_all(repo_root)
    results = runner(repo_root, fake_target_cls(tmp_path)).run_all(tests)
    assert len(results) == len(tests)
    assert {r["outcome"] for r in results} <= {EXECUTED, SKIPPED}


# ---------------------------------------------------------------- sensitive output and manual tests
OFFLINE_MIMIKATZ = "299f369a"
TASK_MANAGER = "455a0f39"


def test_sensitive_output_is_never_stored(repo_root, tmp_path, fake_target_cls):
    secret = "Authentication Id : 0 ; 999\n NTLM : 0123456789abcdef"
    target = fake_target_cls(tmp_path, results={"sekurlsa": ExecResult(0, secret, "")})
    r = runner(repo_root, target, max_risk="high")
    r.resolver.stage = lambda name, tgt, av_wait=None: "C:\\SimTest\\tools\\mimikatz\\x64\\mimikatz.exe"
    res = r.run_test(get(repo_root, OFFLINE_MIMIKATZ))
    assert res["outcome"] == EXECUTED
    assert "NTLM" not in res["stdout"] and res["stdout"].startswith("[not stored")


def test_manual_test_is_skipped_without_prompt(repo_root, tmp_path, fake_target_cls):
    res = runner(repo_root, fake_target_cls(tmp_path)).run_test(get(repo_root, TASK_MANAGER))
    assert res["outcome"] == SKIPPED and "--include-manual" in res["reason"]


@pytest.mark.parametrize("answer,outcome", [("done", EXECUTED), ("blocked", PREVENTED), ("skip", SKIPPED)])
def test_manual_test_with_prompt(repo_root, tmp_path, fake_target_cls, answer, outcome):
    seen = []
    target = fake_target_cls(tmp_path)

    def prompt(name, steps, where):
        seen.append(steps)
        return answer

    res = runner(repo_root, target, manual_prompt=prompt).run_test(get(repo_root, TASK_MANAGER))
    assert res["outcome"] == outcome
    assert "Task Manager" in seen[0]
    if outcome != SKIPPED:
        # Cleanup and verify still run automatically after a manual step.
        assert res["cleanup"] == "verified" and any("lsass.DMP" in c[1] for c in target.commands)
