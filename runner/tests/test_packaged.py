"""Behaviour that only matters in the standalone executable, tested by pretending to be one."""
import os
import sys

import pytest

from simtest import packaged
from simtest.config import ConfigError, find_root
from simtest.engine import SKIPPED
from simtest.executors import TargetError, get_target


@pytest.fixture
def frozen(tmp_path, monkeypatch):
    """An executable at <tmp>/app/simtest with its bundled libraries in _internal."""
    app = tmp_path / "app"
    (app / "_internal").mkdir(parents=True)
    (app / "simtest").touch()
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setattr(sys, "_MEIPASS", str(app / "_internal"), raising=False)
    monkeypatch.setattr(sys, "executable", str(app / "simtest"))
    monkeypatch.delenv("SIMTEST_ROOT", raising=False)
    return app


def test_executable_uses_the_library_next_to_it_not_the_current_folder(frozen, repo_root, monkeypatch):
    monkeypatch.chdir(repo_root)
    with pytest.raises(ConfigError, match="library is missing"):
        find_root()
    (frozen / "schema").mkdir()
    (frozen / "schema" / "test.schema.json").touch()
    assert find_root() == frozen.resolve()
    assert find_root(repo_root) == repo_root


def test_children_do_not_inherit_the_bundled_libraries(frozen):
    bundle = str(frozen / "_internal")
    env = {"PATH": os.pathsep.join([bundle, "/usr/bin", str(frozen)]), "LD_LIBRARY_PATH": bundle,
           "OPENSSL_MODULES": os.path.join(bundle, "ossl-modules"), "_PYI_ARCHIVE_FILE": "x", "HOME": "/root"}
    assert packaged.clean_child_env(env) == {"PATH": os.pathsep.join(["/usr/bin", str(frozen)]), "HOME": "/root"}
    env["LD_LIBRARY_PATH_ORIG"] = "/opt/lab/lib"
    assert packaged.clean_child_env(env)["LD_LIBRARY_PATH"] == "/opt/lab/lib"


def test_environment_is_untouched_when_run_from_python():
    env = {"LD_LIBRARY_PATH": "/x", "_PYI_ARCHIVE_FILE": "y"}
    assert packaged.clean_child_env(env) == env


def test_prerequisite_without_its_shell_skips_the_test_instead_of_ending_the_run(repo_root, tmp_path, fake_target_cls):
    from test_engine import runner

    from simtest.loader import load_all

    class NoPowerShell(fake_target_cls):
        def run(self, shell, command, **kwargs):
            raise TargetError("PowerShell is not available on this machine (install pwsh)")

    test = next(t for t in load_all(repo_root) if t.risk == "low" and any("check" in d for d in t.dependencies))
    target = NoPowerShell(tmp_path, os_name=test.platforms[0])
    [res] = runner(repo_root, target).run_all([test])
    assert res["outcome"] == SKIPPED and "PowerShell is not available" in res["reason"]


def test_failed_connection_is_one_clear_error(monkeypatch):
    pytest.importorskip("paramiko")
    spec = {"transport": "ssh", "host": "127.0.0.1", "port": 1, "username": "x"}
    with pytest.raises(TargetError, match="could not connect to 127.0.0.1"):
        get_target("lab", {"targets": {"lab": spec}})
    with pytest.raises(TargetError, match="'username' is missing"):
        get_target("lab", {"targets": {"lab": {"transport": "ssh", "host": "127.0.0.1"}}})


def test_unwritable_results_folder_is_reported_before_anything_runs(repo_root, tmp_path, monkeypatch, capsys):
    from simtest import cli, engine

    blocker = tmp_path / "file"
    blocker.touch()
    monkeypatch.setattr(engine.Runner, "run_all", lambda *a: pytest.fail("tests ran"))
    assert cli.main(["--root", str(repo_root), "run", "-t", "T1033", "-y", "--results-dir", str(blocker / "x")]) == 2
    assert "cannot write reports" in capsys.readouterr().err
