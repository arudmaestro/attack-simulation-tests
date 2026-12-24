"""Text of `simtest help`: a short overview, one page per topic, and the examples shown with each command.

EXAMPLES is also used by `simtest <command> --help` and by the PDF Help Reference, so there is one copy to maintain.
"""

from __future__ import annotations

import argparse
import difflib
import os
import re
import sys

from . import __version__
from .packaged import is_packaged

# (command line, what it does) for each command.
EXAMPLES: dict[str, list[tuple[str, str]]] = {
    "help": [
        ("simtest help", "start here"),
        ("simtest help run", "options and examples of one command"),
        ("simtest help remote", "a topic: run tests on another machine"),
    ],
    "list": [
        ("simtest list --tactic persistence --platform linux", "tests for one tactic and system"),
        ("simtest list -t T1003", "a technique and its sub-techniques"),
        ("simtest list --prod-safe --max-risk low", "only the safest tests"),
    ],
    "show": [
        ("simtest show T1059.001", "every test of a technique"),
        ("simtest show 4b2c96b2", "one test, by the first characters of its ID"),
    ],
    "run": [
        ("simtest run -t T1082 --dry-run", "print the commands; run nothing"),
        ("simtest run -t T1082", "run on this machine (asks you to type RUN)"),
        ("simtest run --profile prod-safe --max-risk low -y", "only the safest tests, without asking"),
        ("simtest run -t T1003.001 --target win10-lab --max-risk high", "run on a host from your config"),
        ("simtest run --plan plan-20270115-1a2b3c4d", "run a plan from your AI app"),
    ],
    "scenario": [
        ("simtest scenario threats lockbit", "find a group or malware in MITRE ATT&CK"),
        ("simtest scenario create Akira", "build an attack chain from what MITRE knows about it"),
        ("simtest scenario show akira-windows --step 20", "why a test was chosen, and other choices"),
        ("simtest scenario run akira-windows --dry-run", "print the commands; run nothing"),
        ("simtest scenario run akira-windows --target win10-lab", "run the chain (asks you to type RUN)"),
    ],
    "ui": [
        ("simtest ui", "open SimTest in your browser"),
        ("simtest ui --no-browser", "print the link only"),
    ],
    "mcp": [("simtest mcp", "print the setup steps for your AI app")],
    "report": [
        ("simtest report results/simtest-20261221T075925Z-839121", "rebuild report.html for an earlier run"),
    ],
    "navigator": [
        ("simtest navigator -o coverage.json", "techniques the library covers"),
        ("simtest navigator --report results/<run_id>/report.json -o run.json", "outcomes of one run"),
    ],
    "deps": [
        ("simtest deps check -t T1003.001", "tools these tests need"),
        ("simtest deps fetch -t T1003.001 --allow-internet", "download and verify them"),
        ("simtest deps pin procdump --allow-internet", "print a tool's sha256"),
        ("simtest deps bundle --platform windows -o bundles/windows.zip", "bundle for offline networks"),
    ],
    "feeds": [
        ("simtest feeds fetch", "download the current threat feed"),
        ("simtest feeds show --list", "its age and every destination, defanged"),
    ],
    "validate": [("simtest validate", "check every test file")],
    "lint-scripts": [("simtest lint-scripts --shell powershell --require", "parse only the PowerShell scripts")],
    "docs": [
        ("simtest docs -t T1003.001", "rewrite one technique's page"),
        ("simtest docs --all --check", "fail if any page is out of date"),
    ],
    "coverage": [
        ("simtest coverage", "rewrite the coverage files"),
        ("simtest coverage --check", "fail if they are out of date"),
    ],
    "status": [
        ("simtest status --tactic credential-access", "curation state for one tactic"),
        ("simtest status --next 10", "what to curate next"),
    ],
    "import-art": [("simtest import-art --art ../atomic-red-team -t T1003.002", "import a technique as drafts")],
    "drafts": [("simtest drafts -t T1003.002", "what the drafts still need")],
    "promote": [("simtest promote 5add499f", "move a finished draft into simulations/")],
    "sync-attack": [("simtest sync-attack --stix enterprise-attack.json", "load a new ATT&CK version")],
    "sync-art": [("simtest sync-art --art ../atomic-red-team", "load the current list of ART tests")],
}

MAINTAIN = "Maintain the test library"

# Commands by purpose, in the order the overview and the PDF show them.
GROUPS: list[tuple[str, list[str]]] = [
    ("Use it in a browser", ["ui"]),
    ("Find and run tests", ["list", "show", "run"]),
    ("Copy a threat", ["scenario"]),
    ("Reports", ["report", "navigator"]),
    ("Tools and threat feed", ["deps", "feeds"]),
    ("AI apps", ["mcp"]),
    ("Help", ["help"]),
    (MAINTAIN, ["validate", "lint-scripts", "docs", "coverage", "status", "import-art", "drafts",
                "promote", "sync-attack", "sync-art"]),
]

FIRST_STEPS = [
    ("simtest list --tactic discovery", "see the tests for a tactic"),
    ("simtest show T1082", "read what a technique's tests do"),
    ("simtest run -t T1082 --dry-run", "print the commands; run nothing"),
    ("simtest run -t T1082", "run them (asks you to type RUN)"),
]

# Topic -> (summary, parts). A part is a paragraph, a list of (command, explanation) examples,
# or a dict of term -> meaning.
TOPICS: dict[str, tuple[str, list]] = {
    "start": ("your first run, step by step", [
        "Use a lab machine you are allowed to test, and take a snapshot of it first.",
        "1. Find a test and read what it does:",
        [("simtest list --tactic discovery", ""), ("simtest show T1082", "")],
        "2. See the exact commands without running anything:",
        [("simtest run -t T1082 --dry-run", "")],
        "3. Run it. SimTest lists the tests and waits until you type RUN. It cleans up after each test:",
        [("simtest run -t T1082", "")],
        "4. Open report.html in the results folder that the run prints at the end. 'simtest help results' explains "
        "the outcomes.",
    ]),
    "select": ("choose which tests to run", [
        "These options work with both list and run. Repeat an option to add more values. Different options narrow "
        "the selection. Try a selection with list first, then use it with run.",
        {"-t T1003": "a technique and its sub-techniques; -t T1003.001 for just one",
         "--tactic NAME": "for example credential-access, persistence or discovery",
         "--platform NAME": "windows, linux or macos, among others",
         "--test-id ID": "one test, by the first characters of the ID that list shows",
         "--actor ID": "tests tagged with an ATT&CK group, for example G0010 (few are tagged so far)",
         "--max-risk LEVEL": "low, medium or high: leave out anything riskier"},
        [("simtest list --tactic persistence --platform linux", ""),
         ("simtest run -t T1053 -t T1547 --platform windows --dry-run", "")],
        "To run only tests marked safe for production, use --prod-safe with list and --profile prod-safe with run.",
    ]),
    "safety": ("what protects you, and what does not", [
        "Tests carry out real attacker behaviour. Only run them on systems you are authorised to test.",
        {"Confirmation": "run lists the tests and waits until you type RUN; -y skips that",
         "Risk limit": "tests above medium are skipped; --max-risk high allows them",
         "Production": "--profile prod-safe runs only tests marked safe for production",
         "Cleanup": "runs after every test, and most tests check that it worked",
         "Downloads": "tools are fetched only with --allow-internet or from your mirror",
         "Live hosts": "tests that contact real malicious servers are skipped unless you add --live-destinations; "
                       "tell your SOC first"},
        "--no-cleanup leaves the test's files and settings in place for analysts to look at. Remove them yourself, "
        "or go back to the snapshot.",
        "Antivirus may block a test. That is a valid result, and the report shows it as PREVENTED.",
    ]),
    "remote": ("run tests on another Windows, Linux or macOS machine", [
        "The other machine needs no Python and no SimTest: only WinRM (Windows) or SSH (Linux, macOS).",
        "1. Copy config/config.example.yaml to config/config.yaml and edit the hosts under 'targets:'.",
        "2. Put the login in the environment variables that the config names, never in the file itself. For the "
        "example Windows host:",
        {"PowerShell": "$env:SIMTEST_WINRM_USER = 'LAB\\purple'; $env:SIMTEST_WINRM_PASS = '...'",
         "bash, zsh": "export SIMTEST_WINRM_USER='LAB\\purple' SIMTEST_WINRM_PASS='...'"},
        "3. Name the host with --target:",
        [("simtest run -t T1082 --target win10-lab --dry-run", ""), ("simtest run -t T1082 --target win10-lab", "")],
        "The standalone executable includes WinRM and SSH support. With Python, install it with: "
        "pip install -e \".[all]\"",
    ]),
    "results": ("read the outcomes and the reports", [
        {"EXECUTED": "the test ran and exited successfully: check that you detected it",
         "PREVENTED": "a security control blocked the tool, the command or the connection",
         "FAILED": "the command failed for another reason; the report shows its output",
         "SKIPPED": "not run; the report says why and what to change"},
        "Each run writes these files to results/<run_id>/, or to the folder you give with --results-dir:",
        {"report.html": "the report to read or share; it works offline",
         "report.json": "the full record, for scripts",
         "report.csv": "one row per test, for spreadsheets",
         "navigator.json": "open it in ATT&CK Navigator to see the outcomes on the matrix"},
        "Exit codes: 0 finished, 1 nothing to do, cancelled or a check failed, 2 wrong option, configuration or target "
        "problem, 3 a test FAILED (only with --fail-on-failure), 130 interrupted.",
    ]),
    "tools": ("third-party tools that some tests need", [
        "Some tests need a tool such as ProcDump. SimTest checks its sha256 and copies it to the tools folder on "
        "the target, where it stays for the next run. Downloads are off until you allow them.",
        [("simtest deps check -t T1003.001", "tools these tests need"),
         ("simtest deps fetch -t T1003.001 --allow-internet", "download and verify them"),
         ("simtest run -t T1003.001 --no-deps", "skip the tests that need a tool")],
        "For a network without internet, make a bundle, unzip it there and set deps.mirror in config/config.yaml "
        "to that folder:",
        [("simtest deps bundle --platform windows -o bundles/windows.zip", "")],
    ]),
    "chains": ("run an attack chain that copies a threat actor or malware", [
        "A scenario is a list of steps in the order of an attack. SimTest builds it from MITRE ATT&CK's data about a "
        "threat, using only tests from the library. It copies techniques, not the real malware.",
        "1. Find the threat and build a scenario. It is saved in the scenarios folder:",
        [("simtest scenario threats akira", ""), ("simtest scenario create Akira --platform windows", "")],
        "2. Check it. Every step says how closely its test copies the attacker:",
        {"exact": "the test uses the tool, command or registry key that MITRE's text names",
         "adjusted": "the same test, with some values changed for this step",
         "close": "the same technique, done in a different way",
         "gap": "no suitable test, so nothing runs for this step"},
        "The labels are set automatically from MITRE's text, so check them. For one step's reasons and other tests:",
        [("simtest scenario show akira-windows --step 20", "")],
        "3. Change a step if you know better: another test, another name for a file or task, or a request for a new test:",
        [("simtest scenario edit akira-windows 20 --test 882af75f", ""),
         ("simtest scenario edit akira-windows 18 --request \"download files from a lab SharePoint site\"", ""),
         ("simtest scenario requests", "")],
        "4. Run it. Changes stay on the machine until the last step, as in a real attack. Then cleanup runs, last step "
        "first. It also runs if you press Ctrl-C:",
        [("simtest scenario run akira-windows --target win10-lab", "")],
        "A scenario file cannot contain commands, hosts, logins or confirmations. Tests that need those say so, and you "
        "give them with --arg when you run it.",
    ]),
    "browser": ("use SimTest in your browser instead of typing commands", [
        "The pages do most of what the commands do: plan an attack chain from a threat actor or malware, change its steps, "
        "run it, and read the results. They also show the test library, your ATT&CK coverage and the settings.",
        "1. Start it, and keep the terminal open while you use it:",
        [("simtest ui", "")],
        "2. Find a threat, plan a scenario, then choose Review and run. The page shows what will happen on the target. "
        "Nothing starts until you type RUN.",
        "3. To stop SimTest, press Ctrl-C in the terminal. If a run is going, it is stopped and cleaned up first. "
        "Closing only the browser tab does not stop a run.",
        "Only this computer can open the pages, and each link works once. Press Enter in the terminal for a new link. The "
        "pages load nothing from the internet.",
        "Plan with AI, in the menu, plans a scenario from your own words or a threat report. It is off until you turn it on: "
        "see 'simtest help ai'.",
        "Give logins for other machines in environment variables, in the same terminal, before you start: see "
        "'simtest help remote'.",
    ]),
    "ai": ("plan with AI, in the browser or from an AI app such as Claude Desktop", [
        "In the browser: open Plan with AI. Ask in your own words, or paste a threat report. The AI "
        "plans a scenario; you check it and type RUN.",
        [("simtest ui", "")],
        "First sign in to a Claude Console account in the same terminal: run 'ant auth login', or set ANTHROPIC_API_KEY. "
        "The chat uses your account, which Anthropic charges. Your messages, reports and the results the AI looks up go to "
        "Anthropic. With Python, install the extra first: pip install -e \".[ai]\"",
        "From an AI app: the AI finds tests and saves a plan, you run the plan, and the AI explains the "
        "results. It cannot run tests, change them or see your logins.",
        "1. Print the setup steps for this machine, and follow them once:",
        [("simtest mcp", "")],
        "2. Ask your AI app, for example: \"Plan low-risk credential access tests for win10-lab.\"",
        "3. Run the plan it gives you. SimTest shows the tests and waits until you type RUN:",
        [("simtest run --plan plan-20270115-1a2b3c4d --dry-run", "print the commands; run nothing"),
         ("simtest run --plan plan-20270115-1a2b3c4d", "run it")],
        "4. Go back to the AI app and ask what happened.",
        "What the AI reads goes to the company that runs its model. That includes test names, target names and "
        "outcomes. Command output stays here unless you set assistant.share_output: true in config/config.yaml.",
        "Some AI apps can also use your terminal, and SimTest cannot stop them there. Keep the app's permission prompts "
        "on, and do not let it run SimTest by itself.",
        "With Python, install the extra first (Python 3.11 or later): pip install -e \".[mcp]\"",
    ]),
    "problems": ("common problems and what to do", [
        {"Test is for another system": "run it on a matching machine: simtest help remote",
         "Risk is above the maximum": "add --max-risk high, on a lab machine",
         "Needs admin or root": "start your terminal as administrator, or use sudo",
         "Prerequisite not met": "'simtest show' lists what the test needs; --install-prereqs sets it up where a "
                                 "test can do that",
         "Tool not found": "add --allow-internet, or see: simtest help tools",
         "Refusing to run": "there is no terminal to type RUN in; add -y in scripts",
         "VERIFY FAILED": "something may be left on the target: --dry-run prints the test's cleanup commands to run "
                          "by hand, or go back to the snapshot"},
        "The Help Reference PDF in the documents folder lists every skip reason and more problems.",
    ]),
}

WIDTH = 88


def _wrap(text: str, first: str, rest: str) -> str:
    import textwrap

    return textwrap.fill(text, WIDTH, initial_indent=first, subsequent_indent=rest, break_long_words=False,
                         break_on_hyphens=False)


def program() -> str:
    """How to start this copy of SimTest: the standalone executable is run from its own folder."""
    if not is_packaged():
        return "simtest"
    return ".\\simtest" if os.name == "nt" else "./simtest"


def format_examples(examples: list[tuple[str, str]]) -> str:
    lines = [(program() + command.removeprefix("simtest"), text) for command, text in examples]
    width = max((len(c) for c, text in lines if text), default=0) + 3
    if width > 60:   # too long for two columns: put the explanation above its command
        return "\n".join((f"  {text[:1].upper()}{text[1:]}:\n    {c}" if text else f"  {c}") for c, text in lines)
    return "\n".join(f"  {c:<{width}}{text}".rstrip() for c, text in lines)


def _terms(terms: dict[str, str]) -> str:
    width = max(len(t) for t in terms) + 3
    return "\n".join(_wrap(text, f"  {term:<{width}}", " " * (width + 2)) for term, text in terms.items())


def topic_page(name: str) -> str:
    summary, parts = TOPICS[name]
    out = [f"{name}: {summary}"]
    for part in parts:
        if isinstance(part, str):
            step = re.match(r"\d\. ", part)
            out.append(_wrap(part, "", "   " if step else ""))
        else:
            out.append(_terms(part) if isinstance(part, dict) else format_examples(part))
    return "\n\n".join(out)


def _subparsers(parser: argparse.ArgumentParser):
    return next((a for a in parser._actions if isinstance(a, argparse._SubParsersAction)), None)


def overview(parser: argparse.ArgumentParser) -> str:
    helps = {a.dest: a.help for a in _subparsers(parser)._choices_actions}
    width = max(len(n) for n in [*TOPICS, *(n for title, names in GROUPS if title != MAINTAIN for n in names)]) + 3
    st = program()
    out = [f"SimTest {__version__}: run MITRE ATT&CK attack simulations, then clean up.",
           "Only test systems you are authorised to test. Start on a lab machine with a snapshot.",
           "First steps\n" + format_examples(FIRST_STEPS)]
    for title, names in GROUPS:
        if title == MAINTAIN:   # most users never need these, so only their names
            maintain = _wrap(", ".join(names), "  ", "  ")
            continue
        out.append(f"{title}\n" + "\n".join(_wrap(helps[n], f"  {n:<{width}}", " " * (width + 2)) for n in names))
    out.append("Topics\n" + "\n".join(f"  {n:<{width}}{summary}" for n, (summary, _) in TOPICS.items()))
    out.append("More help\n" + format_examples([
        ("simtest help <command>", "options and examples, for example: " + st + " help run"),
        ("simtest help <topic>", "a short guide, for example: " + st + " help start")]))
    out.append(f"{MAINTAIN} (only if you write or port tests)\n{maintain}")
    return "\n\n".join(out)


def add_examples(parser: argparse.ArgumentParser) -> None:
    """Show each command's summary and examples in `simtest <command> --help` too."""
    sub = _subparsers(parser)
    helps = {a.dest: a.help for a in sub._choices_actions}
    for name, p in sub.choices.items():
        p.formatter_class = argparse.RawDescriptionHelpFormatter
        p.description = helps[name][:1].upper() + helps[name][1:] + "."
        p.epilog = "examples:\n" + format_examples(EXAMPLES[name])


def show_help(parser: argparse.ArgumentParser, words: list[str]) -> int:
    """`simtest help [command or topic]`. Needs no test library or configuration."""
    if not words:
        print(overview(parser))
        return 0
    names = [w.lower() for w in words]
    if len(names) == 1 and names[0] in TOPICS:
        print(topic_page(names[0]))
        return 0
    found = parser
    for name in names:
        sub = _subparsers(found)
        if sub is None or name not in sub.choices:
            break
        found = sub.choices[name]
    else:
        found.print_help()
        return 0

    st = program()
    asked = " ".join(words)
    print(f"No help for '{asked}'.", file=sys.stderr)
    if re.fullmatch(r"t\d{4}(\.\d{3})?", names[0]):
        print(f"To read about a technique's tests, run: {st} show {names[0].upper()}", file=sys.stderr)
    else:
        known = [*_subparsers(parser).choices, *TOPICS]
        close = difflib.get_close_matches(names[0], known, n=1)
        if close and close[0] != names[0]:
            print(f"Did you mean: {st} help {close[0]}", file=sys.stderr)
        print(f"To see every command and topic, run: {st} help", file=sys.stderr)
    return 2
