"""The `simtest scenario` commands."""

from __future__ import annotations

import argparse
import sys
import textwrap
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from . import __version__
from . import scenario as sc
from .engine import FAILED, RunOptions, Runner, new_run_id
from .executors import get_target
from .loader import RISK_ORDER, load_all


def _wrap(text: str, indent: str = "  ") -> str:
    return textwrap.fill(" ".join(str(text).split()), 110, initial_indent=indent, subsequent_indent=indent + "  ")


def _table(s: sc.Scenario, skipped: dict[int, str] | None = None) -> str:
    rows = [f"{'STEP':<6}{'TACTIC':<22}{'TECHNIQUE':<11}{'MATCH':<10}{'RISK':<8}TEST"]
    for step in s.steps:
        head = f"{step.number:<6}{step.data.get('tactic', ''):<22}{step.technique:<11}{step.match:<10}"
        if step.test:
            rows.append(f"{head}{step.test.risk:<8}{step.test.name}")
            if skipped and step.number in skipped:
                rows.append(f"{'':<57}will be skipped: {skipped[step.number]}")
        else:
            rows.append(f"{head}{'-':<8}({step.data.get('why') or 'no test'})")
    return "\n".join(rows)


def _changes(s: sc.Scenario, overrides: dict[str, str] | None = None) -> str:
    """Every value that differs from the test's default, so that nothing changed is a surprise."""
    lines = []
    for step in s.runnable:
        defaults = step.test.defaults()
        for name, value in {**step.inputs, **{k: v for k, v in (overrides or {}).items() if k in defaults}}.items():
            source = "" if name not in (overrides or {}) else "  (from --arg)"
            lines.append(f"  step {step.number:<4}{name}: {defaults[name]} -> {value}{source}")
    return "\n".join(lines)


def _counts(s: sc.Scenario) -> str:
    c = Counter(x.match for x in s.steps)
    return ", ".join(f"{c[m]} {m}" for m in (sc.EXACT, sc.ADJUSTED, sc.CLOSE, sc.GAP) if c[m])


def cmd_threats(args, root, cfg) -> int:
    text = " ".join(args.text)
    threats, hits = sc.find_threats(root, text)
    if not hits:
        sc.resolve_threats(root, [text])   # raises, with suggestions
    print(f"{'ID':<8}{'TYPE':<10}{'TECHNIQUES':<12}NAME")
    for tid in hits[:40]:
        t = threats[tid]
        also = f"  (also {', '.join(t['aliases'][:4])})" if t["aliases"] else ""
        print(f"{tid:<8}{t['type']:<10}{len(t['techniques']):<12}{t['name']}{also}")
    if len(hits) > 40:
        print(f"... and {len(hits) - 40} more: use a longer name")
    print(f"\nBuild a scenario from one: simtest scenario create {hits[0]}")
    return 0


def cmd_create(args, root, cfg) -> int:
    tests = load_all(root)
    if not 1 <= args.steps <= 100:
        raise sc.ScenarioError("--steps must be between 1 and 100")
    max_risk = args.max_risk or cfg["runner"]["max_risk"]
    data = sc.build(root, tests, args.threat, args.platform, max_risk, args.steps, args.with_software, args.id)
    if not sc.SCENARIO_ID.fullmatch(data["id"]):
        raise sc.ScenarioError("--id may only contain lowercase letters, digits and hyphens")
    path = root / sc.FOLDER / f"{data['id']}.yaml"
    if path.exists() and not args.force:
        raise sc.ScenarioError(f"{sc.FOLDER}/{path.name} already exists. Add --force to replace it, or --id for another name")
    sc.write(root, data, tests)
    s = sc.read(root, data["id"], tests)
    print(f"{s.data['title']}  ({s.data['source']})")
    print(f"{len(s.steps)} steps: {_counts(s)}\n")
    print(_table(s))
    left = Counter("covered by a sub-technique's step" if x["reason"].startswith("covered") else x["reason"]
                   for x in s.data.get("left_out") or [])
    if left:
        print("\nNot in the chain: " + "; ".join(f"{n} technique(s) {r}" for r, n in left.items())
              + ". The file lists them under left_out.")
    print(f"\nSaved to {sc.FOLDER}/{path.name}. Check it, because the labels are set automatically:")
    print(f"  simtest scenario show {s.id} --step 1    why a test was chosen, and other choices")
    print(f"  simtest scenario run {s.id} --dry-run    the commands; runs nothing")
    return 0


def cmd_list(args, root, cfg) -> int:
    tests = load_all(root)
    files = sc.scenario_files(root)
    if not files:
        print("No scenarios yet. Build one from a threat: simtest scenario create Akira")
        return 0
    print(f"{'ID':<28}{'PLATFORM':<10}{'STEPS':<7}MATCHES")
    bad = 0
    for path in files:
        try:
            s = sc.read(root, path.stem, tests)
            print(f"{s.id:<28}{s.data['platform']:<10}{len(s.steps):<7}{_counts(s)}")
        except sc.ScenarioError as exc:
            bad += 1
            print(f"{path.stem:<28}not usable: {str(exc).splitlines()[-1].strip()}")
    return 1 if bad else 0


def _show_step(s: sc.Scenario, number: int, tests, max_risk: str, root: Path) -> None:
    if not 1 <= number <= len(s.steps):
        raise sc.ScenarioError(f"There is no step {number}: this scenario has {len(s.steps)}")
    step = s.steps[number - 1]
    d = step.data
    used = {x.test.id for x in s.runnable}
    print(f"Step {number}: {step.technique} {d.get('name', '')} ({d.get('tactic', '')})")
    if d.get("procedure"):
        print(_wrap(f"Attacker ({d.get('from', 'source')}): {d['procedure']}"))
    if step.test:
        print(_wrap(f"Test: {step.test.name} [{step.test.id[:8]}], {step.test.risk} risk"))
    print(_wrap(f"Match: {step.match}" + (f" ({d['why']})" if d.get("why") else "")))
    for key, label in (("note", "Note"), ("request", "New test requested")):
        if d.get(key):
            print(_wrap(f"{label}: {d[key]}"))
    if step.inputs:
        print(_changes(sc.Scenario(s.data, [step])))
    if step.test:
        can = sc.changeable(step.test)
        if can:
            print("\n  Values this step may change (default):")
            for name, default in can.items():
                print(f"    {name} = {default}")
            print("  Use names that do not exist on the target: cleanup deletes what they name.")
    linked = sc.named_software(root, d)
    rows = [r for r in sc.candidates(tests, step.technique, s.data["platform"], d.get("procedure", ""), linked, max_risk)
            if r[0].id not in used]
    if rows:
        print("\n  Other tests for this technique:")
        for t, label, why, note in rows[:8]:
            print(f"    {t.id[:8]}  {label:<7}{t.risk:<8}{t.name}  ({note or why})")
        if len(rows) > 8:
            print(f"    ... and {len(rows) - 8} more: simtest list -t {step.technique}")
        print(f"  Choose one: simtest scenario edit {s.id} {number} --test {rows[0][0].id[:8]}")
    elif not step.test:
        near = sc.suggestions(tests, step, s.data["platform"], used)
        if near:
            print("\n  Tests for related techniques, if one is close enough for you:")
            for t in near:
                print(f"    {t.id[:8]}  {t.technique:<11}{t.risk:<8}{t.name}")
            print(f"  Accept one: simtest scenario edit {s.id} {number} --test {near[0].id[:8]} --accept-related")
        if d.get("why") != sc.OUTSIDE_REASON:
            print(f'  Ask for a new test: simtest scenario edit {s.id} {number} --request "what it should do"')


def cmd_show(args, root, cfg) -> int:
    tests = load_all(root)
    s = sc.read(root, args.id, tests)
    if args.step:
        _show_step(s, args.step, tests, cfg["runner"]["max_risk"], root)
        return 0
    print(f"{s.data['title']}  [{s.id}]")
    if s.data.get("source"):
        print(f"Source: {s.data['source']}")
    if s.data.get("description"):
        print(_wrap(s.data["description"], ""))
    print(f"{len(s.steps)} steps: {_counts(s)}\n")
    print(_table(s))
    if _changes(s):
        print("\nChanged values:\n" + _changes(s))
    if s.data.get("left_out"):
        print("\nNot in the chain:")
        for x in s.data["left_out"]:
            print(f"  {x['technique']:<11}{x.get('name', '')}: {x['reason']}")
    print(f"\nOne step in detail: simtest scenario show {s.id} --step 1")
    return 0


def _pairs(items: list[str] | None, option: str) -> dict[str, str]:
    out = {}
    for item in items or []:
        key, sep, value = item.partition("=")
        if not sep:
            raise sc.ScenarioError(f"{option} must look like name=value, got: {item}")
        out[key] = value
    return out


def cmd_edit(args, root, cfg) -> int:
    tests = load_all(root)
    s = sc.read(root, args.id, tests)
    if not any([args.test, args.gap, args.input, args.reset_inputs, args.match, args.request]):
        raise sc.ScenarioError("Say what to change: --test, --gap, --input, --reset-inputs, --match or --request")
    if args.gap and (args.test or args.input or args.match):
        raise sc.ScenarioError("--gap removes the step's test, so it cannot be combined with --test, --input or --match")
    linked = sc.named_software(root, s.data["steps"][args.step - 1]) if 1 <= args.step <= len(s.steps) else []
    sc.change_step(s.data, args.step, tests, args.test, args.accept_related, _pairs(args.input, "--input"),
                   args.reset_inputs, args.gap, args.match, args.request, linked)
    sc.write(root, s.data, tests)
    _show_step(sc.read(root, args.id, tests), args.step, tests, cfg["runner"]["max_risk"], root)
    return 0


def cmd_requests(args, root, cfg) -> int:
    tests = load_all(root)
    rows = sc.requests([sc.read(root, p.stem, tests) for p in sc.scenario_files(root)], tests)
    if not rows:
        print("No scenario has a gap that needs a new test.")
        return 0
    print("Tests worth writing next, those that most scenarios need first:\n")
    for r in rows:
        names = sorted(set(r["scenarios"]))
        print(f"{r['technique']:<11}{r['platform']:<9}{r['name']}")
        print(f"  needed by {len(names)} scenario(s): {', '.join(names)}"
              + (f"; the library has {r['tests_now']} test(s) for this technique" if r["tests_now"] else ""))
        for text in dict.fromkeys(r["asked"]):
            print(_wrap(f"Requested: {text}"))
        for text in list(dict.fromkeys(r["procedures"]))[:3]:
            print(_wrap(f"Attacker: {text}"))
    print("\nNew tests start as drafts and run only after 'simtest promote' accepts them.")
    return 0


def cmd_run(args, root, cfg) -> int:
    from . import cli

    s = sc.read(root, args.id, load_all(root))
    overrides = _pairs(args.arg, "--arg")
    if not args.dry_run and not sys.stdin.isatty():
        print("A scenario needs a terminal: you check the chain and type RUN.")
        return 2
    target = get_target(args.target or "local", cfg)
    platform = s.data["platform"]
    if target.os != platform and not args.dry_run:
        raise sc.ScenarioError(f"This scenario is for {platform}, but the target runs {target.os}. "
                               "Choose another machine with --target")
    if not s.runnable:
        raise sc.ScenarioError("Every step of this scenario is a gap, so there is nothing to run")

    max_risk = args.max_risk or cfg["runner"]["max_risk"]
    run_id = new_run_id()
    opts = RunOptions(
        run_id=run_id, max_risk=max_risk, prod_safe_only=args.profile == "prod-safe", arg_overrides=overrides,
        cleanup=not args.no_cleanup, dry_run=args.dry_run, resolve_deps=not args.no_deps,
        manual_prompt=cli._manual_prompt if args.include_manual else None, install_prereqs=args.install_prereqs,
    )
    runner = Runner(target, cli._resolver(args, cfg, root), opts)
    print(f"SimTest {__version__}  run {run_id}")
    print(f"Scenario: {s.data['title']}  [{s.id}]")
    print(f"Target: {target.describe()}   max risk: {max_risk}   profile: {args.profile}\n")
    skipped = {x.number: r for x in s.runnable if (r := runner._skip_reason(x.test))}
    print(_table(s, skipped))
    changed = _changes(s, overrides)
    if changed:
        print("\nChanged values:\n" + changed)
        print("  Cleanup deletes what these values name, so they must not exist on the target yet.")
    will_run = [x for x in s.runnable if x.number not in skipped]
    notes = sc.warnings(s, skipped)
    gaps = sum(1 for x in s.steps if not x.test)
    if gaps:
        notes.append(f"{gaps} step(s) are gaps: nothing runs for them")
    destructive = [str(x.number) for x in will_run if x.test.safety["destructive"]]
    if destructive:
        notes.append(f"Marked destructive: step(s) {', '.join(destructive)}. Take a snapshot first")
    unsafe = sum(1 for x in will_run if not x.test.safety["prod_safe"])
    if unsafe:
        notes.append(f"{unsafe} step(s) are not marked safe for production: use a lab machine")
    notes.append("Nothing is cleaned up, so the machine stays changed" if args.no_cleanup else
                 "Changes stay on the machine until the last step has run. Then cleanup runs, last step first, "
                 "also if you press Ctrl-C")
    print("\nBefore you start:")
    for n in notes:
        print(textwrap.fill(n, 110, initial_indent="  - ", subsequent_indent="    "))
    if not args.dry_run:
        if not will_run:
            target.close()
            print("\nNo step can run with these settings.")
            return 1
        if input(f"\nType RUN to execute {len(will_run)} step(s) on {target.describe()}: ").strip() != "RUN":
            target.close()
            print("Cancelled.")
            return 1

    # Made before anything runs, so an unwritable folder cannot cost the results of a finished run.
    out_dir = None if args.dry_run else cli._results_dir(args, cfg, root, run_id)
    started = datetime.now(timezone.utc)
    print()
    try:
        results, stopped = runner.run_chain([(x.number, x.test, x.inputs) for x in s.runnable])
    finally:
        target.close()
    if args.dry_run:
        for r in results:
            if r["commands"]:
                print(f"\n# step {r['step']}: {r['technique']} {r['test_name']}")
                for k, v in r["commands"].items():
                    print(f"## {k}\n{v if isinstance(v, str) else chr(10).join(v)}")
        return 0

    part = sc.report_part(s, results, stopped)
    meta = {
        "run_id": run_id,
        "started": started.isoformat(timespec="seconds"),
        "finished": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "target": target.name, "host": target.hostname, "os": target.os,
        "max_risk": max_risk, "profile": args.profile, "live_destinations": False,
        "scenario": part,
    }
    cli.write_reports(out_dir, meta, results)
    print("\nThe chain:")
    for x in part["steps"]:
        print(f"  {x['number']:<4}{x['technique']:<11}{x['match']:<10}{x['outcome'] or 'GAP':<11}{x.get('test_name') or x['reason']}")
    print("\n" + textwrap.fill(part["progress"], 110))
    left = [r for r in results if str(r["cleanup"]).startswith(("VERIFY FAILED", "failed"))]
    if left:
        print(f"WARNING: cleanup could not be confirmed for step(s) {', '.join(str(r['step']) for r in left)}. "
              "Check the target.")
    print(f"\nReports: {out_dir}  (report.html, report.json, report.csv, navigator.json)")
    if stopped:
        return 130
    return 3 if args.fail_on_failure and any(r["outcome"] == FAILED for r in results) else 0


def add_parser(sub: argparse._SubParsersAction, add_run_options) -> None:
    p = sub.add_parser("scenario", help="build and run attack chains that copy a threat actor or malware")
    ss = p.add_subparsers(dest="scenario_cmd", required=True, metavar="ACTION")

    s = ss.add_parser("threats", help="find a group, campaign or malware in MITRE ATT&CK")
    s.add_argument("text", nargs="+", help="part of a name, or an ID such as G1024")
    s.set_defaults(func=cmd_threats)

    s = ss.add_parser("create", help="build a scenario from MITRE's data about a threat")
    s.add_argument("threat", nargs="+", help="names or IDs; quote names with spaces. Several are combined")
    s.add_argument("--platform", choices=["windows", "linux", "macos"], default="windows",
                   help="system of the machine to test (default: windows)")
    s.add_argument("--steps", type=int, default=sc.DEFAULT_STEPS, metavar="N",
                   help=f"most steps with a test (default: {sc.DEFAULT_STEPS}); the rest is listed in the file")
    s.add_argument("--max-risk", choices=list(RISK_ORDER),
                   help="prefer tests up to this risk (default: runner.max_risk in config, else medium)")
    s.add_argument("--with-software", action="store_true", help="add the techniques of the software the threat uses")
    s.add_argument("--id", help="name of the scenario and its file (default: from the threat and platform)")
    s.add_argument("--force", action="store_true", help="replace a scenario with the same name")
    s.set_defaults(func=cmd_create)

    s = ss.add_parser("list", help="list the saved scenarios")
    s.set_defaults(func=cmd_list)

    s = ss.add_parser("show", help="show a scenario, or one step with its reasons and other choices")
    s.add_argument("id", help="scenario ID")
    s.add_argument("--step", type=int, metavar="N", help="explain one step")
    s.set_defaults(func=cmd_show)

    s = ss.add_parser("edit", help="change one step: its test, values or label")
    s.add_argument("id", help="scenario ID")
    s.add_argument("step", type=int, help="step number")
    s.add_argument("--test", metavar="ID", help="use this test (first characters of its ID)")
    s.add_argument("--accept-related", action="store_true", help="allow a test for a related technique (always 'close')")
    s.add_argument("--input", action="append", metavar="NAME=VALUE", help="change a value for this step only (repeatable)")
    s.add_argument("--reset-inputs", action="store_true", help="go back to the test's own values")
    s.add_argument("--match", choices=[sc.EXACT, sc.ADJUSTED, sc.CLOSE], help="correct the label after checking it")
    s.add_argument("--gap", action="store_true", help="run nothing for this step")
    s.add_argument("--request", metavar="TEXT", help="ask for a new test and say what it should do")
    s.set_defaults(func=cmd_edit)

    s = ss.add_parser("requests", help="list the new tests your scenarios need most")
    s.set_defaults(func=cmd_requests)

    s = ss.add_parser("run", help="run a scenario step by step, then clean up in reverse order (you type RUN)")
    s.add_argument("id", help="scenario ID")
    add_run_options(s)
    s.set_defaults(func=cmd_run)
