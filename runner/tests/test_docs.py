from __future__ import annotations

import re

from simtest.cli import main
from simtest.docs import doc_path, render
from simtest.loader import load_all


def test_committed_page_is_up_to_date(repo_root):
    """The checked-in T1003.001.md must match what the generator produces from the YAML."""
    assert doc_path(repo_root, "T1003.001").read_text(encoding="utf-8") == render(repo_root, "T1003.001")


def test_page_covers_every_test_with_both_procedures(repo_root):
    page = render(repo_root, "T1003.001")
    tests = [t for t in load_all(repo_root) if t.technique == "T1003.001"]
    for n, t in enumerate(tests, 1):
        assert f"## Test {n}: {t.name}" in page
        assert f"--test-id {t.id[:8]}" in page
    assert page.count("### Manual procedure") == len(tests)
    assert page.count("### Automated procedure") + page.count("### Guided procedure") == len(tests)


def test_no_unfilled_placeholders_and_tool_paths_marked(repo_root):
    page = render(repo_root, "T1003.001")
    assert "#{" not in page
    assert "<path to procdump64.exe>" in page and "<path to mimikatz.exe>" in page


def test_code_blocks_inside_steps_stay_indented(repo_root):
    page = render(repo_root, "T1003.001")
    # Every line between an indented fence pair must itself be indented, or Markdown breaks the list.
    for block in re.findall(r"\n   ```\w+\n(.*?)\n   ```", page, re.S):
        assert all(line.startswith("   ") or not line for line in block.split("\n")), block[:80]


def test_high_risk_and_manual_flags_in_commands(repo_root):
    page = render(repo_root, "T1003.001")
    assert "simtest run --test-id 40f73f2f --max-risk high" in page        # Silent Process Exit
    assert "simtest run --test-id 455a0f39 --include-manual" in page       # Task Manager


def test_docs_check_command(repo_root, capsys):
    assert main(["--root", str(repo_root), "docs", "--check"]) == 0
    assert "up to date" in capsys.readouterr().out
