from __future__ import annotations

import csv
import json

from simtest.cli import main
from simtest.htmlreport import MAX_OUTPUT, render_html
from simtest.reporters import navigator_from_results, summary, write_csv, write_json


def _r(technique, name, outcome, **extra):
    return {"run_id": "r1", "technique": technique, "technique_name": "x", "test_name": name, "test_id": "id",
            "tactics": ["discovery"], "target": "local", "host": "h", "outcome": outcome, "reason": "",
            "cleanup": "verified", "start": None, "end": None, "exit_code": 0, **extra}


def test_navigator_shows_failures_first():
    results = [_r("T1003.001", "a", "EXECUTED"), _r("T1003.001", "b", "FAILED"), _r("T1082", "c", "SKIPPED")]
    layer = navigator_from_results(results, "r1")
    assert [t["techniqueID"] for t in layer["techniques"]] == ["T1003.001"]
    assert layer["techniques"][0]["color"] == "#de2d26" and layer["techniques"][0]["score"] == 50


def test_csv_and_summary(tmp_path):
    results = [_r("T1082", "c", "EXECUTED"), _r("T1003.001", "a", "FAILED", cleanup="VERIFY FAILED: artifacts may remain")]
    out = tmp_path / "report.csv"
    write_csv(out, results)
    rows = list(csv.DictReader(out.open()))
    assert [r["outcome"] for r in rows] == ["EXECUTED", "FAILED"] and rows[0]["tactics"] == "discovery"
    text = summary(results)
    assert text.index("FAILED") < text.index("EXECUTED") and "WARNING: cleanup verification failed" in text


def test_html_report_escapes_output_and_flags_leftovers():
    results = [
        _r("T1082", "<b>bold</b> name", "EXECUTED", stdout="<script>alert(1)</script>", stderr="",
           commands={"execute": "echo '<img src=x onerror=alert(1)>'"}, start="2026-01-01T00:00:00+00:00",
           end="2026-01-01T00:01:05+00:00"),
        _r("T1003.001", "a", "FAILED", cleanup="VERIFY FAILED: artifacts may remain", stdout="x" * (MAX_OUTPUT + 50)),
        _r("T1003.001", "b", "PREVENTED", tactics=["credential-access"]),
        _r("T1016", "c", "SKIPPED", reason="test supports windows; target is macos"),
    ]
    page = render_html({"run_id": "r1", "target": "local", "host": "h", "results": results})
    # Nothing a test printed or ran can become markup or script.
    assert "<script>alert" not in page and "&lt;script&gt;alert(1)&lt;/script&gt;" in page
    assert "<img src=x" not in page and "<b>bold</b>" not in page
    assert "default-src 'none'" in page
    # Summary, leftovers, failures first, long output cut with a pointer to report.json.
    assert "Cleanup could not be confirmed for 1 test(s)" in page
    assert "3 of 4 tests ran, covering 2 of 3 techniques" in page and "Prevented: 33% of the tests that ran" in page
    assert page.index('data-outcome="FAILED"') < page.index('data-outcome="EXECUTED"') < page.index('data-outcome="SKIPPED"')
    assert "50 more characters in report.json" in page
    assert "1m 05s" in page and "https://attack.mitre.org/techniques/T1003/001/" in page
    # Skip reasons: grouped near the top with how to include them, and labelled on each test.
    assert "Why tests were skipped" in page and "Wrong platform for this target" in page
    assert "Run against a target with a supported operating system." in page
    assert "<b>Why skipped:</b> test supports windows; target is macos" in page
    assert "<b>Why it failed:</b>" not in page  # the failed test here recorded no reason


def test_skip_categories_cover_the_runner_reasons():
    from simtest.htmlreport import skip_category
    assert skip_category("risk high is above the maximum (medium); raise it")[0] == "Risk above the maximum"
    assert skip_category("needs admin/root on the target")[0] == "Needs admin or root"
    assert skip_category("prerequisite not met: Outlook installed")[0] == "Prerequisite not met"
    assert skip_category("manual test: run with --include-manual")[0] == "Manual test"
    assert skip_category("needs tool 'procdump' (run without --no-deps)")[0] == "Tool not available"
    assert skip_category("WinRM connection refused")[0] == "Could not run on the target"


def test_cli_report_rebuilds_html(repo_root, tmp_path, capsys):
    run_dir = tmp_path / "simtest-r1"
    run_dir.mkdir()
    write_json(run_dir / "report.json", {"run_id": "r1", "target": "local", "host": "h"}, [_r("T1082", "c", "EXECUTED")])
    assert main(["--root", str(repo_root), "report", str(run_dir)]) == 0
    assert "SimTest run report" in (run_dir / "report.html").read_text()
    assert main(["--root", str(repo_root), "report", str(tmp_path / "missing")]) == 1


def test_cli_validate_and_coverage(repo_root, tmp_path):
    assert main(["--root", str(repo_root), "validate"]) == 0
    out = tmp_path / "layer.json"
    assert main(["--root", str(repo_root), "navigator", "-o", str(out)]) == 0
    layer = json.loads(out.read_text())
    assert {t["techniqueID"] for t in layer["techniques"]} >= {"T1003.001", "T1059.001"}


def test_cli_dry_run_runs_nothing(repo_root, capsys):
    assert main(["--root", str(repo_root), "run", "-t", "T1053.005", "--dry-run"]) == 0
    out = capsys.readouterr().out
    assert 'schtasks /Create /TN "SimTest-Persistence"' in out and "/SC ONCE /ST 23:59 /F" in out


def _write_config(tmp_path, body):
    path = tmp_path / "config.yaml"
    path.write_text(body)
    return str(path)


def test_max_risk_from_config_and_override(repo_root, tmp_path, capsys):
    high = _write_config(tmp_path, "runner:\n  max_risk: high\n")
    # 40f73f2f is the high-risk Silent Process Exit test.
    assert main(["--root", str(repo_root), "--config", high, "run", "--test-id", "40f73f2f", "--dry-run"]) == 0
    out = capsys.readouterr().out
    assert "max risk: high (config)" in out and "-> SKIPPED (dry run)" in out

    assert main(["--root", str(repo_root), "--config", high, "run", "--test-id", "40f73f2f",
                 "--dry-run", "--max-risk", "medium"]) == 0
    out = capsys.readouterr().out
    assert "max risk: medium (--max-risk)" in out and "risk high is above the maximum (medium)" in out


def test_default_max_risk_is_medium(repo_root, tmp_path, capsys):
    empty = _write_config(tmp_path, "runner: {}\n")
    assert main(["--root", str(repo_root), "--config", empty, "run", "--test-id", "40f73f2f", "--dry-run"]) == 0
    assert "risk high is above the maximum (medium)" in capsys.readouterr().out


def test_invalid_max_risk_is_rejected(repo_root, tmp_path, capsys):
    bad = _write_config(tmp_path, "runner:\n  max_risk: extreme\n")
    assert main(["--root", str(repo_root), "--config", bad, "list"]) == 2
    assert "runner.max_risk must be low, medium or high" in capsys.readouterr().err


def test_dry_run_with_include_manual_needs_no_terminal(repo_root, capsys):
    # 455a0f39 is the manual Task Manager test; a dry run never prompts, so no terminal is needed.
    assert main(["--root", str(repo_root), "run", "--test-id", "455a0f39", "--include-manual", "--dry-run"]) == 0
    assert "Task Manager" in capsys.readouterr().out
