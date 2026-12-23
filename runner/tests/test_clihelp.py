"""simtest help: every command is covered, and every example it prints really works."""
import re
import shlex
import sys

import pytest

from simtest import clihelp
from simtest.cli import build_parser, main
from simtest.loader import filter_tests, load_all


def _all_examples():
    for examples in [*clihelp.EXAMPLES.values(), clihelp.FIRST_STEPS]:
        yield from (command for command, _ in examples)
    for _, parts in clihelp.TOPICS.values():
        for part in parts:
            if isinstance(part, list):
                yield from (command for command, _ in part)


def test_every_command_has_examples_and_a_group():
    commands = set(clihelp._subparsers(build_parser()).choices)
    assert set(clihelp.EXAMPLES) == commands
    assert sorted(n for _, names in clihelp.GROUPS for n in names) == sorted(commands)
    assert not commands & set(clihelp.TOPICS)


def test_every_example_is_a_valid_command_that_matches_tests(repo_root):
    tests = load_all(repo_root)
    parser = build_parser()
    for command in _all_examples():
        program, *words = shlex.split(command)
        assert program == "simtest"
        args = parser.parse_args(words)
        picks = [getattr(args, k, None) for k in ("technique", "tactic", "platform", "test_id", "actor")]
        if args.command in ("list", "run", "deps", "docs") and any(picks):
            assert filter_tests(tests, *picks), command
        if args.command == "show":
            assert any(t.technique == args.ref or t.id.startswith(args.ref) for t in tests), command


def test_groups_named_in_help_have_tests(repo_root):
    tests = load_all(repo_root)
    text = clihelp.topic_page("select")
    for actor in re.findall(r"G\d{4}", text):
        assert filter_tests(tests, None, None, None, None, [actor])


@pytest.mark.parametrize("argv", [[], ["help"], *[["help", t] for t in clihelp.TOPICS]])
def test_pages_work_without_a_library_and_fit_a_plain_terminal(argv, tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("SIMTEST_ROOT", str(tmp_path / "missing"))
    assert main(argv) == 0
    out = capsys.readouterr().out
    assert out.isascii()   # old Windows code pages
    assert max(map(len, out.splitlines())) <= 100
    if len(argv) < 2:
        assert "First steps" in out and all(topic in out for topic in clihelp.TOPICS)


def test_help_for_a_command_is_its_own_help_with_examples(capsys):
    assert main(["help", "run"]) == 0
    text = capsys.readouterr().out
    assert "--dry-run" in text and "examples:" in text
    with pytest.raises(SystemExit) as stop:
        main(["run", "--help"])
    assert stop.value.code == 0 and capsys.readouterr().out == text
    assert main(["help", "deps", "fetch"]) == 0
    assert "usage: simtest deps fetch" in capsys.readouterr().out


@pytest.mark.parametrize("words, hint", [
    (["rnu"], "simtest help run"), (["T1003.001"], "simtest show T1003.001"), (["deps", "nope"], "simtest help")])
def test_unknown_words_point_the_right_way(words, hint, capsys):
    assert main(["help", *words]) == 2
    err = capsys.readouterr().err
    assert "No help for" in err and hint in err


def test_standalone_executable_shows_commands_that_run_from_its_folder(monkeypatch, capsys):
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    prefix = clihelp.program()
    assert prefix in ("./simtest", ".\\simtest")
    assert main(["help", "start"]) == 0
    assert f"  {prefix} show T1082" in capsys.readouterr().out
