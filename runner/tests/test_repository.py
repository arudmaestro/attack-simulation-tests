"""Checks on the simulation library itself. These run in CI on every pull request."""

from __future__ import annotations

import copy
import re

import yaml

from simtest.loader import filter_tests, lint, load_all, load_file, _schema


def test_repository_passes_lint(repo_root):
    assert lint(repo_root) == []


def test_filters(repo_root):
    tests = load_all(repo_root)
    family = {t.technique for t in filter_tests(tests, techniques=["T1003"])}
    assert {"T1003", "T1003.001", "T1003.003"} <= family and all(x == "T1003" or x.startswith("T1003.") for x in family)
    assert {t.technique for t in filter_tests(tests, techniques=["T1003.001"])} == {"T1003.001"}
    assert all("windows" in t.platforms for t in filter_tests(tests, platforms=["windows"]))
    assert all(t.safety["prod_safe"] for t in filter_tests(tests, prod_safe_only=True))
    assert all(t.risk == "low" for t in filter_tests(tests, max_risk="low"))
    assert filter_tests(tests, test_ids=["4b2c96b2"])[0].name.startswith("LSASS dump with comsvcs")


def _write(tmp_path, doc):
    path = tmp_path / "T1003.001.yaml"
    path.write_text(yaml.safe_dump(doc))
    return path


def test_schema_rejects_destructive_prod_safe(repo_root, tmp_path):
    doc = yaml.safe_load((repo_root / "simulations/T1082/T1082.yaml").read_text())
    bad = copy.deepcopy(doc)
    bad["tests"][0]["safety"]["destructive"] = True  # still prod_safe: true
    tests, errors = load_file(_write(tmp_path, bad), _schema(repo_root, "test.schema.json"))
    assert errors and not tests


def test_cleanup_that_changes_the_system_needs_verify(repo_root):
    from simtest.loader import TestCase, lint_context, quality_problems

    t = load_all(repo_root)[0]
    ctx, _ = lint_context(repo_root)
    data = dict(t.data, cleanup={"shell": "powershell", "command": "Remove-Item C:\\x -Force"})
    assert any("no verify command" in p for p in quality_problems(TestCase(t.technique, t.display_name, t.tactics, t.source_file, data), ctx))
    data = dict(t.data, cleanup={"shell": "powershell", "command": "Write-Output nothing to do"})
    assert not any("no verify command" in p for p in quality_problems(TestCase(t.technique, t.display_name, t.tactics, t.source_file, data), ctx))


def test_schema_rejects_unknown_fields(repo_root, tmp_path):
    doc = yaml.safe_load((repo_root / "simulations/T1082/T1082.yaml").read_text())
    doc["tests"][0]["surprise"] = 1
    _, errors = load_file(_write(tmp_path, doc), _schema(repo_root, "test.schema.json"))
    assert any("surprise" in e for e in errors)


def test_cmd_for_loop_needs_double_percent(repo_root):
    from simtest.loader import TestCase, lint_context, quality_problems

    base = next(t for t in load_all(repo_root) if t.data["execute"]["shell"] == "cmd")
    ctx, _ = lint_context(repo_root)

    def problems(cmd):
        data = dict(base.data, execute={"shell": "cmd", "command": cmd + "\nexit /b 1"})
        return [p for p in quality_problems(TestCase(base.technique, base.display_name, base.tactics, base.source_file, data), ctx) if "FOR loop" in p]

    assert problems("for /l %i in (1,1,5) do ping -n 1 10.0.0.%i")
    assert not problems("for /l %%i in (1,1,5) do ping -n 1 10.0.0.%%i")
    assert not problems("echo %TEMP% & for %%f in (*.txt) do type %%f")


def test_url_rule_ignores_xml_namespaces_but_not_downloads(repo_root):
    from simtest.loader import TestCase, lint_context, quality_problems

    base = next(t for t in load_all(repo_root) if t.name == "Encoded PowerShell command")
    ctx, _ = lint_context(repo_root)

    def problems_for(command):
        data = dict(base.data, execute={"shell": "powershell", "command": command + "\nexit 1"})
        return quality_problems(TestCase(base.technique, base.display_name, base.tactics, base.source_file, data), ctx)

    assert not any("URL" in p for p in problems_for('$x = \'<Task xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">\''))
    assert any("URL" in p for p in problems_for("Invoke-WebRequest https://example.invalid/x.exe -OutFile x.exe"))


def test_lint_catches_placeholder_swallowed_by_yaml_comment(repo_root, tmp_path):
    import re
    import shutil

    shutil.copytree(repo_root / "schema", tmp_path / "schema")
    shutil.copytree(repo_root / "deps", tmp_path / "deps")
    (tmp_path / "simulations" / "T1053.005").mkdir(parents=True)
    src = (repo_root / "simulations/T1053.005/T1053.005.yaml").read_text()
    # Replace the block command with an unquoted one-line value: YAML reads " #{run_id}..." as a comment.
    broken, n = re.subn(r"      command: \|\n        schtasks /Create.*?\n        schtasks /Query[^\n]*\n",
                        '      command: schtasks /Create /TN "#{task_name}" /TR "cmd.exe /c echo SimTest #{run_id}" /F\n',
                        src, count=1, flags=re.S)
    assert n == 1
    (tmp_path / "simulations/T1053.005/T1053.005.yaml").write_text(broken)
    assert any("swallowed as YAML comments" in p for p in lint(tmp_path))


def test_architecture_document_names_every_module(repo_root):
    """The design document must not name files that are gone, or stay silent about a new part of the program."""
    text = "".join((repo_root / "documents" / f"architecture_{part}.py").read_text(encoding="utf-8") for part in ("doc", "figures"))
    text = text.replace("\\n", " ")
    package = repo_root / "runner" / "simtest"
    modules = {p.name for p in package.rglob("*.py") if p.parent.name != "scripts"}
    named = set(re.findall(r"\b([a-z_]+\.py)\b", text)) - {"build_docs.py"}
    assert named <= modules
    helpers = {"__init__.py", "base.py", "local.py", "ssh.py", "winrm.py", "config.py", "errors.py", "packaged.py",
               "substitute.py", "terminal.py"}  # small parts that the document describes without naming the file
    assert modules - helpers <= named
