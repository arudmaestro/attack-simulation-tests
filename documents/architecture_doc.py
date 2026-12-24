"""The text of the Architecture Design Document. build_docs.py turns it into a PDF, with numbers read from the code."""

from __future__ import annotations

import json
from collections import Counter
from pathlib import Path

import architecture_figures as fig

from simtest.config import DEFAULTS
from simtest.engine import MAX_OUTPUT
from simtest.feeds import MAX_COUNT
from simtest.loader import load_all
from simtest.ui.chat import TOOLS
from simtest.ui.jobs import APPROVAL_SECONDS
from simtest.ui.server import MAX_BODY, MAX_CHAT_BODY, PORT

ROOT = Path(__file__).resolve().parents[1]


def write(d, f):
    """Fill d (a Doc) with the document. f holds the facts that build_docs.py counts for every guide."""
    tests = load_all(ROOT)
    n = {
        "net": Counter(t.safety["network_activity"] for t in tests),
        "shell": Counter(t.data["execute"]["shell"] for t in tests),
        "admin": sum(t.privilege == "admin" for t in tests),
        "secret": sum(bool(t.data.get("sensitive_output")) for t in tests),
        "registry": sum(bool(t.data.get("registry")) for t in tests),
        "tools": sum(bool(t.tools) for t in tests),
        "feeds": sum(bool(t.feeds) for t in tests),
        "verify": sum(bool(t.data["cleanup"].get("verify")) for t in tests),
        "now": sum(bool(t.data["cleanup"].get("immediate")) for t in tests),
        "threats": len(json.loads((ROOT / "coverage" / "threats.json").read_text())["threats"]),
    }
    assert DEFAULTS["runner"]["max_risk"] == "medium" and not DEFAULTS["deps"]["allow_internet"]
    assert not DEFAULTS["assistant"]["chat"] and not DEFAULTS["assistant"]["share_output"]

    # ------------------------------------------------------------------ 1
    d.h1("1. Overview", new_page=False)
    d.p("SimTest runs MITRE ATT&CK attack simulations so that a security team can check whether its controls block or detect "
        "them. This document explains how SimTest is built, how data and network traffic move through it, and why it was "
        "designed this way. It is for people who review, operate or extend SimTest.")
    d.h3("What SimTest does")
    d.bullets([
        f"**Holds a library** of {f['tests']:,} reviewed tests for {f['techniques']} ATT&CK techniques, as plain YAML files.",
        "**Runs tests** on this computer, or on a Windows, Linux or macOS machine over WinRM or SSH.",
        "**Prepares and cleans up:** it checks prerequisites, gets the tools a test needs, undoes the test and checks that the "
        "undo worked.",
        "**Builds attack chains** (scenarios) from a threat actor, a piece of malware or a threat report.",
        "**Writes a report** of what ran, what was blocked and what to look for.",
    ])
    d.h3("What it leaves out on purpose")
    d.bullets([
        "**It doesn't check detections.** SimTest has no connection to a SIEM or EDR. A person compares its report with the "
        "alerts.",
        "**It isn't a service.** There is no central server, database, user accounts or scheduler, and no agent on the "
        "machines it tests.",
        "**It doesn't write attacks.** Neither SimTest nor its AI chat creates attack commands. It only runs tests that are "
        "in the library.",
    ])
    d.h2("Design goals")
    d.table(["Goal", "What it means for the design"], [
        ["A person decides", "A person approves every run, by typing `RUN` or by adding `--yes` to a command. An AI can plan a run, but "
                              "SimTest gives it no way to start one."],
        ["Leave nothing behind", "Every test has a cleanup section, and the runner checks the result where the test defines how."],
        ["Safe defaults", "Medium risk at most, no internet downloads, no live malicious hosts and no AI until someone turns "
                          "them on."],
        ["Honest results", "A test that didn't run says why. A missing test is shown as a gap, and a blocked test is not a "
                           "failed one."],
        ["Reviewable", "Tests, scenarios and settings are text files that can be read, compared and kept in Git."],
        ["Works in closed labs", "Everything can run without internet access, with tools from an internal mirror."],
    ], [1.3, 5])

    # ------------------------------------------------------------------ 2
    d.h1("2. System context")
    d.p("SimTest is one program on the tester's computer. Everything else in Figure 1 is outside it.")
    d.diagram(fig.context(), "SimTest and everything it exchanges data with")
    d.table(["Who or what", "Relation to SimTest"], [
        ["Security tester", "Chooses or plans tests, approves every run and reads the report. Needs a terminal on this computer."],
        ["Target machine", "Where test commands run. It can be the same computer. SimTest installs nothing permanent, but copied "
                           "tools stay in its tools folder (section 11)."],
        ["AI app (optional)", "An app such as Claude Desktop that starts `simtest mcp` and uses it to search, plan and read."],
        ["Claude API (optional)", "Answers the AI chat in the web interface. Off by default."],
        ["Tool sources", "Third-party tools that some tests need, from an internal mirror or, if allowed, the internet."],
        ["Threat feed", "A list of current command-and-control servers, used only by tests that contact live hosts."],
        ["EDR, SIEM, analyst", "The controls and people being tested. They see the target's own logs, not SimTest's data."],
    ], [1.5, 5])

    # ------------------------------------------------------------------ 3
    d.h1("3. Components")
    d.p("The code is one Python package, `runner/simtest`, in three layers. The most important rule is the split between "
        "planning and execution: only the execution layer can run a command on a target.")
    d.diagram(fig.components(), "Components and their layers. File names are in runner/simtest")
    d.p("The MCP server and the AI chat can't reach the runner, so nothing an AI calls can start a run. They only ask the tool "
        "resolver whether a tool is available, without downloading it.")
    d.h2("Interfaces")
    d.table(["Component", "Responsibility"], [
        ["Command line\n`cli.py`, `scenario_cli.py`", "All commands. Asks for `RUN`, or takes `--yes` for single tests."],
        ["Web interface\n`ui/server.py`, `ui/api.py`", "A local web server, and pages in plain HTML, CSS and JavaScript."],
        ["AI chat\n`ui/chat.py`", f"Sends the conversation to Claude and runs the tools it asks for, from a fixed list of "
         f"{len(TOOLS)}."],
        ["MCP server\n`mcp_server.py`", "Offers seven tools to an AI app: search tests, show a test, list targets, create a plan, "
         "list runs, read results and check coverage."],
    ], [2, 5])
    d.h2("Planning and knowledge")
    d.table(["Component", "Responsibility"], [
        ["Library loader\n`loader.py`", "Reads the YAML files, checks them against the JSON schemas, and applies the lint rules "
         "behind `simtest validate`."],
        ["Scenario builder\n`scenario.py`", "Turns a threat, a report or a list of tests into an ordered chain, and labels how "
         "closely each step matches."],
        ["Assistant\n`assistant.py`", "Search, saved plans and result summaries for AI use, with logins and addresses taken out."],
        ["Coverage\n`coverage.py`, `attack_coverage.py`", "Compares the library with ATT&CK and Atomic Red Team (ART), and writes "
         "the ATT&CK Navigator layers."],
        ["ART import\n`art.py`", "Brings ART tests in as drafts. Drafts can't run until they are reviewed and promoted."],
        ["Pages and checks\n`docs.py`, `scriptcheck.py`", "Generates the page for each technique, and parses every script with "
         "the shell that will run it."],
    ], [2, 5])
    d.h2("Execution and output")
    d.table(["Component", "Responsibility"], [
        ["Runner\n`engine.py`", "Runs one test or a chain: limits, prerequisites, command, outcome and cleanup."],
        ["Approvals and jobs\n`ui/jobs.py`", "Holds what a person agreed to on the web page and runs it, one run at a time."],
        ["Targets\n`executors/`", "One interface with three implementations: this computer, WinRM and SSH. The Settings "
         "page also uses it, to test a connection."],
        ["Tool resolver\n`deps.py`", "Finds, checks, stores and copies third-party tools."],
        ["Threat feed store\n`feeds.py`", "Downloads the feed when asked, checks every value and picks a small sample."],
        ["Registry\n`registry.py`", "Records Windows registry values before a test and puts them back exactly."],
        ["Reporters\n`reporters.py`, `htmlreport.py`", "Write the report as JSON, CSV, HTML and a Navigator layer."],
    ], [2, 5])
    d.h3("Technology")
    d.table(["Part", "Choice"], [
        ["Language", "Python 3.10 or later. The MCP server needs 3.11 or later."],
        ["Always needed", "PyYAML, jsonschema and requests"],
        ["Only for some features", "pypsrp (WinRM), paramiko (SSH), mcp (AI apps), anthropic (AI chat)"],
        ["Web server", "Python's own `http.server`, one thread per request"],
        ["Test commands", ", ".join(f"{v:,} {k}" for k, v in n["shell"].most_common()) + " (number of tests)"],
        ["Standalone packages", "PyInstaller, for x86_64 and ARM64 on Windows, Linux and macOS"],
    ], [1.6, 5])

    # ------------------------------------------------------------------ 4
    d.h1("4. Data model and storage")
    d.p("SimTest has no database. Everything it knows is in files, and the library folder can be reviewed and versioned "
        "with Git.")
    d.h2("Main records")
    d.table(["Record", "Contents", "Linked by"], [
        ["Technique file", "ATT&CK ID, name, tactics, description and a list of tests", "Folder and file name are the ATT&CK ID"],
        ["Test", "Command, platforms, risk and safety labels, inputs, tools, cleanup, analyst notes and source",
         "A fixed UUID, which never changes"],
        ["Tool", "Version, platforms, download sources, licence and pinned SHA-256", "Name, used in a test's `dependencies`"],
        ["Scenario", "Title, source, system and ordered steps, each with a technique, a test, a match label and changed values",
         "Steps name tests by UUID"],
        ["Plan", "Tests an AI app proposed, the target and a reason", "Test UUID and a fingerprint of its content"],
        ["Run report", "Run details, and for each test its outcome, reason, times, commands, output and cleanup state",
         "Run ID and test UUID"],
        ["Lab validation", "Proof that a test worked and cleaned up on a given system", "Test UUID and fingerprint"],
    ], [1.2, 3.6, 2.2])
    d.p("A **fingerprint** is a hash of a test's content. If the test changes, saved plans that use it are refused, and earlier "
        "lab validations stop counting.")
    d.h2("Where data is stored")
    d.table(["Location", "Contents", "Sensitive?"], [
        ["`simulations/`, `schema/`, `deps/`", "The library, its rules and the tool list", "No"],
        ["`coverage/`", f"ATT&CK techniques, {n['threats']:,} threats, the ART index and lab validations", "No"],
        ["`scenarios/`", "Saved attack chains", "Perhaps: quotes from your reports"],
        ["`config/config.yaml`", "Settings and targets. Holds the names of login variables, not the logins. Ignored by Git",
         "Internal host names"],
        ["`results/<run>/`", "Reports of finished runs. Ignored by Git", "**Yes:** commands, output and host names"],
        ["`results/plans/`", "Plans saved by AI apps", "Target names"],
        ["`~/.simtest/cache`", "Downloaded tools", "Contains attack tools"],
        ["`~/.simtest/feeds`", "The latest threat feed", "Malicious addresses"],
        ["Tools folder on the target", "Tools copied for a test", "Contains attack tools"],
        ["Memory only", "Web session key, approvals and the AI conversation. Gone when SimTest stops", "Yes"],
    ], [2, 3.7, 1.8])

    # ------------------------------------------------------------------ 5
    d.h1("5. Data flow")
    d.p("Figure 3 follows data from a request to a report. Numbered boxes are processes, and boxes with open sides are stored "
        "files. The dashed frame is a trust boundary: everything outside it is another person, machine or company.")
    d.diagram(fig.data_flow(), "Data flow. The AI exchanges data with process 2 only")
    d.table(["Process", "In", "Out", "Checks"], [
        ["1 Load and check", "YAML files", "Tests in memory", "The schema. `simtest validate` adds unique IDs and the lint rules."],
        ["2 Plan and explain", "Threat name, report text, search words, saved results", "Scenario or plan file, summaries",
         "Tests exist and fit the system. Quotes are in the report."],
        ["3 Review, approve", "Scenario, target, limits", "The approved steps", "Risk, system, rights, `RUN`."],
        ["4 Run and clean up", "Approved steps, tools, logins", "Outcomes, output", "Tool hashes, prerequisites."],
        ["5 Report", "Results", "HTML, JSON, CSV, layer", "Secrets left out."],
    ], [1.5, 2.1, 2.1, 2.6])
    d.h2("Data that crosses the boundary")
    d.table(["Data", "Goes to", "Protection"], [
        ["Test commands and tools", "The target", "Encrypted by SSH, or by TLS with WinRM's default settings"],
        ["Login for a target", "The target", "Read from environment variables or a key file, never from the config file"],
        ["Names of tests, outcomes, reasons", "An AI app or Claude", "Known host addresses, logins and home folder paths are replaced"],
        ["Command output", "An AI app or Claude", "Not shared unless `assistant.share_output` is on"],
        ["Chat messages and attached reports", "Claude", "Only after the chat is turned on. Sent as written, so check them first"],
        ["Downloads", "This computer", "Tools must match their SHA-256. Feed values must match a strict format"],
    ], [2.2, 1.6, 3.6])

    # ------------------------------------------------------------------ 6
    d.h1("6. How a test runs")
    d.p("The runner takes every test through the same steps. A test can leave at any step, always with a reason that ends up "
        "in the report.")
    d.diagram(fig.lifecycle(), "The life of one test")
    d.h2("Outcomes")
    d.table(["Outcome", "Meaning", "How SimTest decides"], [
        ["EXECUTED", "The attack step worked. Check whether you detected it.", "The command ended with exit code 0."],
        ["PREVENTED", "A control blocked it.", "The output contains a known block message, or a copied tool disappeared. The "
                                               "first is marked as suspected."],
        ["FAILED", "It ran, but didn't work for another reason.", "Any other exit code, or the time limit was reached."],
        ["SKIPPED", "It didn't run.", "A limit, a missing prerequisite or tool, or a shell the target doesn't have."],
    ], [1.1, 2.6, 3.4])
    d.p("None of these says that an alert was raised, because SimTest can't see the SIEM. For tests with live destinations, no "
        "answer counts as **inconclusive**, because malicious servers are often offline.")
    d.h2("Cleanup")
    d.bullets([
        "**Every test has a cleanup section.** It also runs when the test failed or was blocked while running.",
        f"**{n['verify']:,} tests also check the result.** If something may be left, the report says `VERIFY FAILED`.",
        f"**Registry values are put back exactly** in the {n['registry']} tests that list them, including values that didn't "
        "exist before.",
        f"**Secrets are not stored.** Output of the {n['secret']} tests that print logins or private data is replaced with a note.",
    ])
    d.h2("Attack chains")
    d.p("In a scenario, later steps can depend on what earlier steps left behind. So cleanup waits until the last step, then "
        "runs in reverse order.")
    d.diagram(fig.chain(), "Running and cleaning up a chain")
    d.bullets([
        "The cleanup is put in the queue **before** the step starts, so a step that is interrupted is cleaned up too.",
        "One failed cleanup doesn't stop the others.",
        f"{n['now']} tests, such as a timed shutdown, are only harmless when undone at once. They never wait.",
        "A second Ctrl-C during cleanup leaves the rest in place, and the report lists what was left.",
    ])
    d.h2("Targets")
    d.table(["Target", "How a command runs", "Admin rights", "Stopping a command"], [
        ["This computer", "Script in a temporary file, started in its own process group", "Those of the terminal",
         "Ends the whole process group at once"],
        ["Linux, macOS over SSH", "Script copied with SFTP, then started", "`sudo -n`", "SimTest closes the channel at the time "
         "limit. The command may go on"],
        ["Windows over WinRM", "Script copied, then started with PowerShell or cmd", "Those of the login",
         "No time limit per command. It may go on"],
    ], [1.5, 2.6, 1.3, 2.4])

    # ------------------------------------------------------------------ 7
    d.h1("7. How runs are planned and approved")
    d.h2("Building a scenario")
    d.steps([
        "**Collect techniques.** They come from MITRE's data for a named threat, from a report, or from tests you pick.",
        "**Find candidates.** For each technique, take the tests for the chosen system. Tests that use the threat feed are left out.",
        "**Compare.** Look for the commands, paths and tools that the source names in each test.",
        "**Choose.** Prefer tests within the risk limit, then little manual setup, then the closest match.",
        "**Label.** Mark each step and keep the reason next to it.",
        "**Order.** Keep the order of a report. MITRE's data has no order, so there the steps follow the ATT&CK tactics.",
    ])
    d.table(["Label", "Meaning"], [
        ["Exact", "The test uses the same command, path or tool as the source."],
        ["Adjusted", "The same test, with values changed to match."],
        ["Close", "The same technique, done in another way."],
        ["Gap", "No suitable test. Nothing runs, and the gap stays visible in the report."],
    ], [1, 6])
    d.h2("Approving a run on the web page", room=17)
    d.p(f"A run needs two requests. The review returns an approval that works once and expires after "
        f"{APPROVAL_SECONDS // 60} minutes. It holds the scenario, target, limits and values that were shown, so a later edit "
        "can't change what the person agreed to.")
    d.diagram(fig.web_run(), "A run from the web interface")
    d.h2("Planning with the AI chat", room=15)
    d.p(f"Claude never talks to SimTest directly. The chat code sends the conversation with a fixed list of {len(TOOLS)} tools, "
        "checks each tool request against its schema, runs it and returns the result. No tool starts a run or changes "
        "settings.")
    d.diagram(fig.ai_plan(), "One message in the AI chat")
    d.h2("Planning with an AI app (MCP)", room=15)
    d.p("The AI app starts `simtest mcp` itself and talks to it through standard input and output. A saved plan is only a "
        "file: a person has to start it in a terminal and type `RUN`. SimTest refuses `--yes` together with a plan.")
    d.diagram(fig.mcp_plan(), "From a question in an AI app to a run")
    d.note("warn", "If the AI app can also use a terminal, SimTest can't tell who typed a command there. Keep that app's own "
                   "permission prompts on.")

    # ------------------------------------------------------------------ 8
    d.h1("8. Network flow")
    d.p("SimTest opens connections, but nothing connects to it from the network. Its only listening port is the web interface, "
        "which can be reached only from the same computer.")
    d.diagram(fig.network(), "Network connections. The table explains the numbers")
    d.table(["No.", "From, to", "Protocol and port", "When"], [
        ["1", "Browser to SimTest", f"HTTP on 127.0.0.1, TCP {PORT}. Another free port if it is taken", "While `simtest ui` runs"],
        ["2", "AI app to SimTest", "Standard input and output. No port", "While the AI app uses `simtest mcp`"],
        ["3", "SimTest to Claude API", "HTTPS, TCP 443", "Only if the AI chat is turned on"],
        ["4", "SimTest to tool websites", "HTTPS, TCP 443", "Only if internet downloads are allowed"],
        ["5", "SimTest to GitHub", "HTTPS, TCP 443", "Only for `simtest feeds fetch`"],
        ["6", "SimTest to a Windows target", "WinRM over HTTPS, TCP 5986. Can be changed", "During a review, connection test or run"],
        ["7", "SimTest to a Linux or macOS target", "SSH and SFTP, TCP 22. Can be changed", "During a review, connection test or run"],
        ["8", "SimTest to the tool mirror", "HTTPS or HTTP, or a shared folder", "If `deps.mirror` is set"],
        ["9", "Target to other systems", "Depends on the test", "While a test runs"],
    ], [0.5, 2.3, 3.1, 2.6])
    d.h2("Traffic made by the tests")
    d.p(f"Connection 9 comes from the test commands, not from SimTest itself. Each test says what to expect: "
        f"{n['net']['none']:,} tests use no network, {n['net']['internal']} use the internal network and {n['net']['internet']} "
        f"use the internet. If the target is this computer, that traffic starts here.")
    d.p(f"{n['feeds']} tests can contact servers that are malicious today. They run only with `--live-destinations` on the "
        f"command line, use at most {MAX_COUNT} destinations each, and can't be part of a scenario or an AI app's plan.")
    d.h3("Firewall rules")
    d.bullets([
        "**Tester's computer to the lab:** TCP 5986 for Windows, TCP 22 for Linux and macOS.",
        "**Into the tester's computer:** nothing.",
        "**Tester's computer to the internet:** nothing, if you use a mirror, leave the AI chat and threat feed "
        "off, and don't run tests on this computer.",
        "**Lab to the internet:** decide this yourself. Some tests need it, and keeping the lab closed is safer.",
    ])

    # ------------------------------------------------------------------ 9
    d.h1("9. Security design")
    d.p("SimTest runs attack commands, often with admin rights. The main risk is that someone or something other than the "
        "tester makes it do so. The controls below are in the code today.")
    d.table(["Threat", "Control"], [
        ["A website in the same browser starts a run", "Every API request needs a secret session key in a header, which another "
         "site can't send. Requests with another host name or origin are refused, which also stops DNS rebinding."],
        ["Another computer opens the web interface", "It listens on 127.0.0.1 only."],
        ["Someone reuses the link from the terminal", "Its code works once and stays out of requests and logs, because it is "
         "behind the # sign."],
        ["An edit changes a run after approval", "The approval holds a copy of what was shown. The run stops if the target is no "
         "longer the same machine."],
        ["An AI starts or widens a run", "It has no tool for that. It can't change the risk limit, use live hosts or accept a "
         "test of a related technique. A person types `RUN`."],
        ["A report or output contains instructions for the AI", "The AI is told to treat such text as data. Even if it is "
         "fooled, it can only search, plan and read."],
        ["The AI invents evidence", "A quote must appear word for word in the text the user gave, apart from capitals and line breaks. Otherwise nothing is saved."],
        ["A downloaded tool was replaced", "Every download must match the SHA-256 in the tool list, or the test is skipped."],
        ["The threat feed contains commands", "Values must be a plain domain name or a public address with a port. They are "
         "checked when stored and again when used."],
        ["A tested machine attacks the report reader", "Output is escaped. In the web interface, the report opens in a sandbox "
         "without network access."],
        ["Someone pretends to be the target", "Unknown SSH host keys are refused. WinRM checks the certificate by default."],
        ["Logins leak into files", "The config holds variable names only. Tests that print secrets have their output removed."],
        ["A plan's text hides something in the terminal", "Text from an AI is reduced to one line of printable characters."],
    ], [2.4, 5])
    d.h3("Rights")
    d.bullets([
        f"SimTest has the rights of the person who starts it. {n['admin']} tests need admin rights and are skipped without them.",
        "On this computer it never asks for more rights. On Linux and macOS targets it uses `sudo -n` for admin tests.",
        "Give SimTest its own lab account, not a personal or domain admin account.",
    ])
    d.h2("Remaining risks", room=9)
    d.p("These are known and not solved in the code. Plan for them.")
    d.table(["Risk", "What to do"], [
        ["Programs that run under the same user account can read SimTest's files and memory.", "Use a separate computer or "
         "account for testing."],
        ["Tests on this computer can read the environment variables of the terminal, including target logins. Only the "
         "Anthropic key variables are removed.", "Don't set lab logins in a terminal you use for tests on this computer."],
        ["Reports are not encrypted, and contain commands with the values you gave.", "Protect the results folder. Never pass a "
         "password with `--arg`."],
        ["Block messages are recognised by their text, so an unusual one is reported as FAILED.", "Read the output of failed "
         "tests."],
        ["The standalone packages aren't signed.", "Compare them with the published SHA256SUMS."],
        ["TLS and certificate checks for WinRM can be turned off in the config.", "Leave them on, or limit it to an isolated lab."],
    ], [3.6, 3.2])

    # ------------------------------------------------------------------ 10
    d.h1("10. Third-party tools")
    d.p(f"{n['tools']} tests need a tool that isn't part of the system. The tool list in `deps/manifest.yaml` has {f['tools']} "
        "entries. SimTest includes none of these tools. It gets them when a test needs them.")
    d.diagram(fig.supply(), "How a tool gets to the target")
    d.bullets([
        f"**Pinning:** {f['pinned']} of {f['tools']} tools have a fixed SHA-256. The others are skipped until someone pins them, "
        "unless a lab run allows unpinned tools with `--allow-unpinned`.",
        "**Closed networks:** `simtest deps bundle` writes a zip file with the layout of a mirror. Unpack it inside the lab and "
        "set `deps.mirror`.",
        "**Antivirus:** SimTest waits a moment after copying, then checks that the tool is still there. If not, the outcome is "
        "PREVENTED, because the control did its job.",
        "**Limit:** the hash covers the downloaded file. The unpacked copy in the cache is not checked again, so protect that "
        "folder.",
    ])

    # ------------------------------------------------------------------ 11
    d.h1("11. Operation and failures")
    d.h2("Running at the same time")
    d.bullets([
        "The runner handles one test at a time, on one target. A run never spans several machines.",
        "The web interface allows one run at a time and does its work on a separate thread, so pages stay usable.",
        "Two command lines are not kept apart. Don't run two on the same target, because their cleanups can affect each other.",
    ])
    d.h2("When something goes wrong")
    d.table(["Event", "What happens"], [
        ["A test fails or runs too long", "It is reported as FAILED and cleaned up. The next test runs. Over WinRM there is no "
                                          "time limit."],
        ["Stop button, or Ctrl-C in a chain", "The current step ends, the steps that ran are cleaned up, and a report is written."],
        ["Ctrl-C during single tests", "SimTest stops with a warning. The current test may not be cleaned up, and no report is "
                                       "written."],
        ["The terminal of `simtest ui` is closed", "On Linux and macOS, a running scenario is stopped and cleaned up first. On "
                                                   "Windows this isn't certain, so use Ctrl-C."],
        ["The browser tab is closed", "The run goes on. Open a new link to see it again."],
        ["SimTest or the computer dies", "Waiting cleanups and unwritten results are lost, because they are in memory only. Use "
                                         "a snapshot."],
        ["The connection to a target breaks", "In a chain, the step fails and SimTest tries the cleanups. During single tests, the "
                                              "run can end without a report. Check the target in both cases."],
        ["The results folder can't be written", "SimTest finds out before it runs anything, and stops."],
    ], [2.2, 4.8])
    d.p("**Exit codes:** 0 finished, 1 nothing to run or cancelled, 2 wrong input or no connection, 3 a test failed (only with "
        "`--fail-on-failure`), 130 stopped.")
    d.h3("Limits on size")
    d.table(["What", "Limit"], [
        ["Output stored per test", f"{MAX_OUTPUT:,} characters each for normal output and errors"],
        ["Web request", f"{MAX_BODY // 1024} KB, or {MAX_CHAT_BODY // 1024 // 1024} MB for a chat message with a report"],
        ["Steps in a scenario", "200"],
        ["What stays on the target", "Copied tools, until you delete the tools folder. Also anything `--install-prereqs` installed"],
    ], [2.2, 4.8])

    # ------------------------------------------------------------------ 12
    d.h1("12. Build, test and release")
    d.p("GitHub Actions checks every change on `main` and builds the packages.")
    d.diagram(fig.pipeline(), "From a change to a published package")
    d.table(["Check", "What it proves"], [
        ["Schema and lint", "Every test is complete, consistent and matches ATT&CK."],
        ["Generated pages and coverage", "The documentation shows the commands that really run."],
        ["Script syntax", "Every shell and PowerShell script can be parsed."],
        ["Unit tests", "The runner, limits, approvals and AI restrictions work as designed."],
        ["Safe tests on clean machines", f"The low-risk ones of the {f['prod_safe']:,} tests marked safe for production run and "
                                         "clean up on Windows, Linux and macOS."],
    ], [2.2, 5])
    d.p("Each package holds the program, Python, the library and the guides. It uses the library next to itself, never one "
        "in the current folder, so files planted in a download folder can't replace it. Only `--root` or `SIMTEST_ROOT` can "
        "point it to another library.")

    # ------------------------------------------------------------------ 13
    d.h1("13. Design decisions")
    d.table(["Decision", "Why", "Trade-off"], [
        ["Tests are YAML files, not code", "Easy to read, review and compare. The schema catches mistakes early.",
         "Loading the library takes a few seconds."],
        ["No agent on targets", "Nothing to install or maintain, and the target behaves as usual.",
         "Remote commands can't always be stopped. Logins are needed."],
        ["No central server or database", "Small attack surface, simple to set up, works offline.",
         "No shared history, users or schedule. Teams share files through Git."],
        ["Planning and running are separate layers", "An AI can be useful without being dangerous.",
         "One more step for the person."],
        ["A person types `RUN`", "Prevents accidents and unattended attacks.", "Scenarios can't run from a scheduler."],
        ["Cleanup of a chain waits until the end", "Later steps can use what earlier ones left, as in a real attack.",
         "The machine stays changed for longer."],
        ["Tools are pinned and not included", "Tests are repeatable, and the packages contain no third-party attack tools.",
         "Someone has to pin new versions."],
        ["Web interface without a framework", "No build step and few dependencies to watch.", "More code written by hand."],
        ["Detection checks left out", "Keeps SimTest simple and independent of products.", "Comparing with alerts is manual work."],
    ], [2, 2.8, 2.2])

    # ------------------------------------------------------------------ 14
    d.h1("14. Extending SimTest")
    d.table(["To add", "Change", "The rest follows"], [
        ["A test", "Its technique file in `simulations/`", "Search, scenarios, pages and coverage use it at once"],
        ["A tool", "`deps/manifest.yaml`, then `simtest deps pin`", "Tests name it under `dependencies`"],
        ["A kind of target", "A class in `executors/` that runs a command, copies a file and checks a path",
         "The runner needs no change"],
        ["A report format", "A function in `reporters.py`, called from `write_reports`", "Tests and scenarios both use it"],
        ["Another threat feed", "A `Source` and its parser in `feeds.py`", "The value checks stay the same"],
        ["A tool for the AI", "`ui/chat.py` or `mcp_server.py`", "Keep the rule: it must never start a run"],
        ["A newer ATT&CK version", "`simtest sync-attack`, then `simtest validate`", "Lint shows tests that no longer match"],
    ], [1.4, 3.2, 2.8])
    d.h2("What has been proven so far")
    validated = len({v["test_id"] for v in _validations()})
    d.bullets([
        f"**Lab validation:** {validated} of {f['tests']:,} tests have a recorded lab validation. The safe tests also run "
        "automatically on GitHub's machines.",
        "**Scenarios** have been run for real only on macOS, with low-risk tests. Runs over WinRM and SSH, and on Windows and "
        "Linux, still need a lab test.",
        "**The AI chat** has been tested with a simulated Claude, not with the real service.",
    ])
    d.h3("Related documents")
    d.bullets([
        "**User Guide:** configuration, targets, reports and writing tests.",
        "**Help Reference:** every command, option and field.",
        "**README:** the quality rules for tests and the folder layout.",
    ])
    return d


def _validations():
    from simtest.coverage import load_validations

    return load_validations(ROOT)
