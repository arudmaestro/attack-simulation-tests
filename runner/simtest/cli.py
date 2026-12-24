"""Command-line interface: simtest <command> ..."""

from __future__ import annotations

import argparse
import sys
import textwrap
from datetime import datetime, timezone
from pathlib import Path

from . import __version__, scenario_cli
from .clihelp import add_examples, show_help
from .config import ConfigError, find_root, load_config
from .deps import DependencyError, Resolver
from .engine import FAILED, RunOptions, Runner, new_run_id
from .executors import TargetError, get_target
from .feeds import KINDS, FeedError, FeedStore
from .art import ImportError_
from .coverage import CoverageError
from .loader import SimulationError, filter_tests, lint, load_all, load_manifest, load_raw
from .htmlreport import write_html
from .scenario import ScenarioError, check_all
from .terminal import at_terminal
from .reporters import (navigator_coverage, navigator_from_results, read_json, summary, write_csv, write_json,
                        write_navigator)


# ---------------------------------------------------------------------- helpers
def _add_filters(p: argparse.ArgumentParser) -> None:
    g = p.add_argument_group("selection")
    g.add_argument("-t", "--technique", action="append", help="T1003 or T1003.001 (repeatable; T1003 includes sub-techniques)")
    g.add_argument("--tactic", action="append", help="e.g. credential-access (repeatable)")
    g.add_argument("--platform", action="append", help="windows, linux, macos, ... (repeatable)")
    g.add_argument("--test-id", action="append", help="test GUID or its first characters (repeatable)")
    g.add_argument("--actor", action="append", help="ATT&CK group ID, e.g. G0010 (repeatable)")


def _add_run_options(s: argparse.ArgumentParser) -> None:
    """Options that `run` and `scenario run` share."""
    s.add_argument("--target", help="'local' or a target name from config (default: local)")
    s.add_argument("--max-risk", choices=["low", "medium", "high"],
                   help="skip tests above this risk (default: runner.max_risk in config, else medium)")
    s.add_argument("--profile", choices=["lab", "prod-safe"], default="lab",
                   help="prod-safe runs only tests marked prod_safe")
    s.add_argument("--arg", action="append", metavar="NAME=VALUE", help="override an input argument (repeatable)")
    s.add_argument("--dry-run", action="store_true", help="print the commands that would run; run nothing")
    s.add_argument("--no-cleanup", action="store_true", help="leave artifacts in place (for analysts to inspect)")
    s.add_argument("--no-deps", action="store_true", help="do not fetch tools; skip tests that need them")
    s.add_argument("--include-manual", action="store_true",
                   help="walk through manual tests step by step instead of skipping them")
    s.add_argument("--install-prereqs", action="store_true",
                   help="run a prerequisite's install step when its check fails (never used otherwise)")
    s.add_argument("--mirror", help="override deps.mirror")
    s.add_argument("--allow-internet", action="store_true", help="allow tool downloads from upstream URLs")
    s.add_argument("--allow-unpinned", action="store_true", help="accept tools with no pinned sha256 (lab only)")
    s.add_argument("--results-dir", help="where to write reports (default: results/)")
    s.add_argument("--fail-on-failure", action="store_true", help="exit 3 if any test FAILED (for CI)")


def _select(args, tests):
    return filter_tests(tests, args.technique, args.tactic, args.platform, args.test_id, args.actor)


def _resolver(args, cfg, root: Path) -> Resolver:
    d = cfg["deps"]
    return Resolver(
        load_manifest(root),
        cache_dir=d["cache_dir"],
        mirror=getattr(args, "mirror", None) or d.get("mirror", ""),
        allow_internet=bool(getattr(args, "allow_internet", False) or d.get("allow_internet")),
        allow_unpinned=bool(getattr(args, "allow_unpinned", False)),
    )


def _feed_store(cfg) -> FeedStore:
    f = cfg["feeds"]
    try:
        return FeedStore(f["cache_dir"], f["max_age_hours"], f["count"], f.get("block_addresses"))
    except (TypeError, ValueError):
        raise ConfigError("feeds.max_age_hours and feeds.count must be numbers") from None


def _results_dir(args, cfg, root: Path, run_id: str) -> Path:
    base = Path(args.results_dir or cfg["runner"]["results_dir"])
    if not base.is_absolute():
        base = root / base
    out = base / run_id
    try:
        out.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise ConfigError(f"cannot write reports to {out} ({exc.strerror}). Choose another folder with --results-dir "
                          "or runner.results_dir in the config") from None
    return out


# ---------------------------------------------------------------------- commands
def cmd_list(args, root, cfg) -> int:
    tests = filter_tests(load_all(root), args.technique, args.tactic, args.platform, args.test_id, args.actor,
                         max_risk=args.max_risk, prod_safe_only=args.prod_safe)
    if not tests:
        print("No tests match.")
        return 0
    print(f"{'TECHNIQUE':<11}{'TEST ID':<10}{'PLATFORMS':<16}{'RISK':<8}{'PROD-SAFE':<11}{'PRIV':<7}NAME")
    for t in tests:
        print(f"{t.technique:<11}{t.id[:8]:<10}{','.join(t.platforms):<16}{t.risk:<8}"
              f"{'yes' if t.safety['prod_safe'] else 'no':<11}{t.privilege:<7}{t.name}")
    print(f"\n{len(tests)} test(s)")
    return 0


def cmd_show(args, root, cfg) -> int:
    tests = [t for t in load_all(root) if t.technique == args.ref.upper() or t.id.startswith(args.ref.lower())]
    if not tests:
        print(f"Nothing matches {args.ref}")
        return 1
    for t in tests:
        d = t.data
        print(f"{t.technique}  {t.display_name}\n  {t.name}  [{t.id}]")
        print(f"  platforms: {', '.join(t.platforms)}   privilege: {t.privilege}   tactics: {', '.join(t.tactics)}")
        s = t.safety
        print(f"  risk: {s['risk']}  prod_safe: {s['prod_safe']}  destructive: {s['destructive']}  "
              f"av_trigger_likely: {s['av_trigger_likely']}  network: {s['network_activity']}")
        print(textwrap.indent(textwrap.fill(d["description"], 90), "  "))
        if t.dependencies:
            print("  dependencies: " + ", ".join(x.get("tool") or x.get("description") for x in t.dependencies))
        print(f"  execute ({d['execute']['shell']}):\n" + textwrap.indent(d["execute"]["command"].rstrip(), "    "))
        print("  cleanup:\n" + textwrap.indent(d["cleanup"]["command"].rstrip(), "    "))
        if d.get("analyst_notes"):
            for k, v in d["analyst_notes"].items():
                print(f"  {k}: {v.strip()}")
        print()
    return 0


def cmd_validate(args, root, cfg) -> int:
    problems = lint(root)
    if problems:
        print(f"{len(problems)} problem(s):")
        for p in problems:
            print(f"  - {p}")
        return 1
    tests = load_all(root)
    scenarios, wrong = check_all(root, tests)
    if wrong:
        print("\n".join(wrong))
        return 1
    print(f"OK: {len(tests)} tests in {len({t.technique for t in tests})} techniques passed schema and lint checks.")
    if scenarios:
        print(f"OK: {scenarios} scenario(s) passed.")
    return 0


def cmd_lint_scripts(args, root, cfg) -> int:
    from .scriptcheck import check
    shells = {"posix", "powershell"} if args.shell == "all" else {args.shell}
    tests = load_all(root)
    try:
        problems, notes = check(tests, shells, require=args.require)
    except RuntimeError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    for n in notes:
        print(n)
    if problems:
        print(f"{len(problems)} script(s) do not parse:")
        for p in problems:
            print(f"  - {p}")
        return 1
    print("OK: every script parsed.")
    return 0


def cmd_deps(args, root, cfg) -> int:
    resolver = _resolver(args, cfg, root)
    if args.deps_cmd == "pin":
        print(f"sha256 of {args.tool} from each source (verify against a trusted source before committing):")
        for source, digest in resolver.pin(args.tool):
            print(f"  {digest}  {source}")
        return 0

    tests = _select(args, load_all(root))
    tools = sorted({tool for t in tests for tool in t.tools})
    if not tools:
        print("The selected tests need no third-party tools.")
        return 0

    if args.deps_cmd == "check":
        w = max(len(n) for n in tools) + 2
        vw = max(len(resolver.spec(n).version) for n in tools) + 2
        print(f"{'TOOL':<{w}}{'VERSION':<{vw}}{'PINNED':<8}{'CACHED':<8}SOURCES")
        for name in tools:
            spec = resolver.spec(name)
            cached = resolver._artifact_path(spec).is_file()
            print(f"{name:<{w}}{spec.version:<{vw}}{'yes' if spec.pinned else 'NO':<8}{'yes' if cached else 'no':<8}"
                  f"{', '.join(spec.sources)}")
        print(f"\nmirror: {resolver.mirror or '(not set)'}   internet downloads: {'on' if resolver.allow_internet else 'off'}")
        return 0

    if args.deps_cmd == "fetch":
        failed = 0
        for name in tools:
            try:
                path = resolver.prepare(name)
                print(f"  ok  {name} -> {path}")
            except DependencyError as exc:
                failed += 1
                print(f"  FAIL {exc}")
        return 1 if failed else 0

    if args.deps_cmd == "bundle":
        out = Path(args.output)
        added = resolver.bundle(tools, out)
        print(f"Wrote {out} with {len(added)} artifact(s). Unzip it and set deps.mirror to that folder.")
        for rel in added:
            print(f"  {rel}")
        return 0
    return 2


def cmd_feeds(args, root, cfg) -> int:
    store = _feed_store(cfg)
    if args.feeds_cmd == "fetch":
        print(f"{store.source.name} ({store.source.homepage})\nLicence: {store.source.terms}. By using it you accept these terms.")
        data = store.fetch()
    else:
        data = store.load()
    hours = store.age(data).total_seconds() / 3600
    state = "ready" if hours <= store.max_age.total_seconds() / 3600 else "STALE: run simtest feeds fetch"
    print(f"{data['source']}: updated upstream {data['upstream_updated']}, downloaded {data['fetched']} "
          f"({hours:.1f} hours ago, {state})")
    for kind, what in KINDS.items():
        entries = data["entries"].get(kind) or []
        print(f"  {kind:<16}{len(entries):>5}  {what}")
        if getattr(args, "list", False):
            for e in entries:
                print(f"      {e['value'].replace('.', '[.]'):<60}{e.get('note', '')}")
    print(f"Each test uses a random sample of up to {store.count}. Cache: {store.path}")
    return 0


def _confirm(tests, target, args) -> bool:
    if args.yes or args.dry_run:
        return True
    if not at_terminal():
        print("Refusing to run without a terminal. Pass --yes to confirm.")
        return False
    answer = input(f"\nType RUN to execute {len(tests)} test(s) on {target.describe()}: ")
    return answer.strip() == "RUN"


def _manual_prompt(name: str, steps: str, target: str) -> str:
    """Guide the operator through a manual test. Returns done, blocked or skip."""
    print(f"\n  MANUAL TEST on {target}: {name}")
    print(textwrap.indent(steps.rstrip(), "    "))
    while True:
        answer = input("  Press Enter when done, b if it was blocked, or s to skip: ").strip().lower()
        if answer in ("", "b", "s"):
            return {"": "done", "b": "blocked", "s": "skip"}[answer]


def _record_validations(root, tests, results, os_version, resolver) -> None:
    """Append lab validations for tests that worked and cleaned up, then refresh their pages."""
    from datetime import date

    import yaml as _yaml

    from . import __version__
    from .coverage import VALIDATIONS, fingerprint
    from .docs import doc_path, render

    by_id = {t.id: t for t in tests}
    path = root / VALIDATIONS
    data = (_yaml.safe_load(path.read_text(encoding="utf-8")) if path.is_file() else None) or {}
    records = data.get("validations") or []
    added, refused = [], []
    for r in results:
        t = by_id.get(r["test_id"])
        if t is None or r["outcome"] not in ("EXECUTED", "PREVENTED"):
            continue
        if not (r["cleanup"] in ("verified", "n/a") or (r["cleanup"] == "ran" and not t.data["cleanup"].get("verify"))):
            refused.append(f"{t.name}: cleanup was not verified ({r['cleanup']})")
            continue
        unpinned = [tool for tool in t.tools if not resolver.spec(tool).pinned]
        if unpinned:
            refused.append(f"{t.name}: tools without a pinned sha256 ({', '.join(unpinned)})")
            continue
        records.append({
            "test_id": t.id,
            "technique": t.technique,
            "date": date.today().isoformat(),
            "outcome": r["outcome"],
            "os": r["os"],
            "os_version": os_version,
            "fingerprint": fingerprint(t),
            "tools": {tool: resolver.spec(tool).sha256 for tool in t.tools},
            "simtest_version": __version__,
        })
        added.append(t)
    if added:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("# Lab runs that proved a test works. Written by 'simtest run --record-validation'.\n"
                        "# A record only counts while the test's content still matches its fingerprint.\n"
                        + _yaml.safe_dump({"validations": records}, sort_keys=False), encoding="utf-8")
        for tech in sorted({t.technique for t in added}):
            if doc_path(root, tech).is_file():
                doc_path(root, tech).write_text(render(root, tech), encoding="utf-8")
    print(f"\nRecorded {len(added)} lab validation(s) in {VALIDATIONS}.")
    for reason in refused:
        print(f"  not recorded: {reason}")


def _planned(args, root, cfg):
    """The plan named with --plan and its tests. The plan decides what runs and where, and a person has to approve it."""
    from .assistant import load_plan

    if args.yes:
        raise ConfigError("--yes cannot be used with --plan: check the plan and type RUN")
    if args.target or any([args.technique, args.tactic, args.platform, args.test_id, args.actor]):
        raise ConfigError("a plan already names its tests and target: use --plan without --target or selection options")
    return load_plan(root, cfg, args.plan, load_all(root))


def write_reports(out_dir: Path, meta: dict, results: list[dict]) -> None:
    write_json(out_dir / "report.json", meta, results)
    write_csv(out_dir / "report.csv", results)
    write_navigator(out_dir / "navigator.json", navigator_from_results(results, meta["run_id"]))
    write_html(out_dir / "report.html", read_json(out_dir / "report.json"))


def cmd_run(args, root, cfg) -> int:
    plan = None
    if args.plan:
        plan, tests = _planned(args, root, cfg)
    else:
        tests = _select(args, load_all(root))
    if not tests:
        print("No tests match the selection.")
        return 1
    if args.include_manual and not args.dry_run and not at_terminal():
        print("--include-manual needs a terminal: you are asked to confirm each manual step.")
        return 2
    overrides = {}
    for item in args.arg or []:
        key, sep, value = item.partition("=")
        if not sep:
            print(f"--arg must look like name=value, got: {item}")
            return 2
        overrides[key] = value

    max_risk = args.max_risk or cfg["runner"]["max_risk"]
    risk_source = "--max-risk" if args.max_risk else ("config" if cfg.get("_path") else "default")
    target = get_target(plan["target"] if plan else args.target or "local", cfg)

    run_id = new_run_id()
    print(f"SimTest {__version__}  run {run_id}")
    print(f"Target: {target.describe()}   max risk: {max_risk} ({risk_source})   profile: {args.profile}\n")
    if plan:
        from .assistant import plain

        print(f"Plan {args.plan}, proposed by an AI app ({plain(plan.get('created'), 40)}). Check it before you type RUN.")
        print(textwrap.fill(f"Title: {plain(plan.get('title'), 120)}", 100, initial_indent="  ", subsequent_indent="    "))
        if plan.get("reason"):
            print(textwrap.fill(f"Reason: {plain(plan['reason'], 600)}", 100, initial_indent="  ", subsequent_indent="    "))
        print()
    print(f"{'TECHNIQUE':<11}{'RISK':<8}{'PRIV':<7}{'PROD-SAFE':<11}NAME")
    for t in tests:
        print(f"{t.technique:<11}{t.risk:<8}{t.privilege:<7}{'yes' if t.safety['prod_safe'] else 'no':<11}{t.name}")
    live = [t for t in tests if t.feeds]
    if live and args.live_destinations and not args.dry_run:
        print(f"\nWARNING: up to {len(live)} of these tests will contact servers that are malicious today, from "
              f"{target.describe()}.\nExpect real alerts: tell your SOC first, and use an authorised lab host only.")
    if not _confirm(tests, target, args):
        print("Cancelled.")
        return 1

    # Made before anything runs, so an unwritable folder cannot cost the results of a finished run.
    out_dir = None if args.dry_run else _results_dir(args, cfg, root, run_id)
    opts = RunOptions(
        run_id=run_id,
        max_risk=max_risk,
        prod_safe_only=args.profile == "prod-safe",
        arg_overrides=overrides,
        cleanup=not args.no_cleanup,
        dry_run=args.dry_run,
        resolve_deps=not args.no_deps,
        manual_prompt=_manual_prompt if args.include_manual else None,
        install_prereqs=args.install_prereqs,
        live_destinations=args.live_destinations,
        feeds=_feed_store(cfg),
    )
    runner = Runner(target, _resolver(args, cfg, root), opts)
    os_version = target.os_version() if args.record_validation and not args.dry_run else ""
    started = datetime.now(timezone.utc)
    print()
    try:
        results = runner.run_all(tests)
    finally:
        target.close()

    if args.dry_run:
        for r in results:
            if r["commands"]:
                print(f"\n# {r['technique']} {r['test_name']}")
                for k, v in r["commands"].items():
                    print(f"## {k}\n{v if isinstance(v, str) else chr(10).join(v)}")
        return 0

    meta = {
        "run_id": run_id,
        "started": started.isoformat(timespec="seconds"),
        "finished": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "target": target.name,
        "host": target.hostname,
        "os": target.os,
        "max_risk": max_risk,
        "profile": args.profile,
        "live_destinations": args.live_destinations,
    }
    if plan:
        meta.update(plan_id=args.plan, plan_title=str(plan.get("title") or ""))
    write_reports(out_dir, meta, results)
    print("\nResults:\n" + summary(results))
    print(f"\nReports: {out_dir}  (report.html, report.json, report.csv, navigator.json)")
    if args.record_validation:
        _record_validations(root, tests, results, os_version, runner.resolver)
    if args.fail_on_failure and any(r["outcome"] == FAILED for r in results):
        return 3
    return 0


def cmd_ui(args, root, cfg) -> int:
    from .ui.server import serve

    return serve(root, args.config, args.port, not args.no_browser)


def cmd_mcp(args, root, cfg) -> int:
    from .mcp_server import serve

    return serve(root, args.config)


def cmd_docs(args, root, cfg) -> int:
    from .docs import doc_path, render

    tests = load_all(root)
    every = sorted({t.technique for t in tests})
    if args.technique:
        wanted = sorted({t.technique for t in _select(args, tests)})
    elif args.all:
        wanted = every
    else:
        wanted = [tech for tech in every if doc_path(root, tech).is_file()]
    if not wanted:
        print("No technique pages to generate. Use -t T1003.001 or --all.")
        return 1
    stale = []
    tools = load_manifest(root)["tools"]
    for tech in wanted:
        path = doc_path(root, tech)
        text = render(root, tech, tests, tools)
        current = path.read_text(encoding="utf-8") if path.is_file() else None
        if args.check:
            if current != text:
                stale.append(str(path.relative_to(root)))
        elif current != text:
            path.write_text(text, encoding="utf-8")
            print(f"  wrote {path.relative_to(root)}")
        else:
            print(f"  up to date {path.relative_to(root)}")
    if stale:
        print("Out of date (run 'simtest docs'):\n  " + "\n  ".join(stale))
        return 1
    if args.check:
        print(f"OK: {len(wanted)} technique page(s) up to date.")
    return 0


def _status(root):
    from .coverage import compute_status

    return compute_status(root, load_all(root), load_raw(root, "drafts"), load_manifest(root)["tools"])


def cmd_sync_attack(args, root, cfg) -> int:
    from .coverage import sync_attack

    catalog = sync_attack(root, Path(args.stix))
    subs = sum(1 for t in catalog["techniques"].values() if t["is_subtechnique"])
    print(f"ATT&CK Enterprise v{catalog['attack_version']}: {len(catalog['techniques']) - subs} techniques, "
          f"{subs} sub-techniques -> coverage/attack-techniques.json; groups, campaigns and software -> coverage/threats.json")
    return 0


def cmd_sync_art(args, root, cfg) -> int:
    from .coverage import sync_art

    index = sync_art(root, Path(args.art), args.ref)
    print(f"ART {index['art_ref'][:12]}: {index['test_count']} tests -> coverage/art-index.json")
    for problem in index["problems"]:
        print(f"  ! {problem}")
    return 0


def cmd_status(args, root, cfg) -> int:
    from .coverage import STATES, next_batch

    status, meta = _status(root)
    rows = sorted(status.values(), key=lambda s: s.technique)
    if args.technique:
        rows = [s for s in rows if any(s.technique == x.upper() or s.technique.startswith(x.upper() + ".")
                                       for x in args.technique)]
    if args.tactic:
        rows = [s for s in rows if set(args.tactic) & set(s.tactics)]
    if args.state:
        rows = [s for s in rows if s.state.lower() == args.state.lower()]
    if args.next:
        rows = next_batch(root, {s.technique: s for s in rows}, args.next)
        print(f"Next {len(rows)} techniques to curate (coverage/priorities.yaml first, then most ART tests):")
    print(f"{'TECHNIQUE':<11}{'NAME':<44}{'ART':>4}{'PORTED':>8}{'EXCL':>6}{'DRAFT':>7}{'EXTRA':>7}{'VALID':>8}  STATE")
    for s in rows:
        valid = f"{s.validated}/{s.tests}" if s.tests else "-"
        print(f"{s.technique:<11}{s.name[:42]:<44}{s.art_total:>4}{s.ported:>8}{s.excluded:>6}{s.drafted:>7}"
              f"{s.extras:>7}{valid:>8}  {s.state}")
    counts = {state: sum(1 for s in rows if s.state == state) for state in STATES}
    print("\n" + ", ".join(f"{n} {state}" for state, n in counts.items() if n))
    print(f"ATT&CK v{meta['attack_version']}  ART {str(meta['art_ref'])[:12]}")
    if meta["exclusions_unknown"]:
        print(f"! {len(meta['exclusions_unknown'])} exclusion(s) name ART GUIDs that no longer exist")
    return 0


def cmd_coverage(args, root, cfg) -> int:
    import json as _json

    from . import attack_coverage
    from .coverage import coverage_layer, coverage_markdown, load_catalog

    status, meta = _status(root)
    outputs = {
        root / "COVERAGE.md": coverage_markdown(status, meta),
        root / "coverage" / "navigator-status.json": _json.dumps(coverage_layer(status, meta), indent=1) + "\n",
    }
    for path, content in attack_coverage.build(root, load_all(root), load_catalog(root), status, meta,
                                               slug=getattr(args, "repo", None) or attack_coverage.REPO_SLUG,
                                               branch=getattr(args, "branch", None) or attack_coverage.BRANCH).items():
        outputs[path] = content if isinstance(content, str) else _json.dumps(content, indent=1) + "\n"
    stale = [p for p, text in outputs.items() if not p.is_file() or p.read_text(encoding="utf-8") != text]
    if args.check:
        if stale:
            print("Out of date (run 'simtest coverage'): " + ", ".join(str(p.relative_to(root)) for p in stale))
            return 1
        print("OK: coverage report is up to date.")
        return 0
    for path, text in outputs.items():
        path.write_text(text, encoding="utf-8")
        print(f"  wrote {path.relative_to(root)}")
    return 0


def cmd_import_art(args, root, cfg) -> int:
    from .art import import_technique
    from .coverage import art_files

    if args.technique:
        techniques = sorted({t.upper() for t in args.technique})
    else:
        from .coverage import next_batch

        status, _ = _status(root)
        techniques = [s.technique for s in next_batch(root, status, args.next or 10)]
    available = {p.stem for p in art_files(Path(args.art))}
    total = 0
    for tech in techniques:
        # -t T1003 includes sub-techniques; --next names exact techniques.
        matching = sorted(a for a in available if a == tech or (args.technique and not args.exact and a.startswith(tech + ".")))
        if not matching:
            print(f"  {tech}: ART has no tests")
            continue
        for t in matching:
            c = import_technique(root, Path(args.art), t)
            total += c["added"]
            print(f"  {t}: {c['added']} drafted, {c['already_drafted']} already drafted, "
                  f"{c['already_ported']} already ported, {c['excluded']} excluded")
    print(f"{total} new draft test(s) in drafts/. Next: simtest drafts -t <technique>")
    return 0


def cmd_drafts(args, root, cfg) -> int:
    from .art import check_drafts

    report = check_drafts(root, args.technique)
    if not report:
        print("No drafts.")
        return 0
    ready = 0
    for tech, tests in sorted(report.items()):
        print(f"{tech}")
        for name, items in tests.items():
            if not items:
                ready += 1
                print(f"  READY  {name}   -> simtest promote {name.split()[0]}")
                continue
            print(f"  {len(items):>3} to do  {name}")
            if not args.summary:
                for item in items:
                    print(f"           - {item}")
    total = sum(len(t) for t in report.values())
    print(f"\n{ready}/{total} draft test(s) ready to promote.")
    return 0


def cmd_promote(args, root, cfg) -> int:
    from .art import promote
    from .docs import doc_path, render

    touched = []
    for test_id in args.test_id:
        sim_path, name = promote(root, test_id)
        if sim_path.stem not in touched:
            touched.append(sim_path.stem)
        print(f"  promoted {name} -> {sim_path.relative_to(root)}")
    # Pages are regenerated once per technique, after all promotions.
    for tech in touched:
        doc_path(root, tech).write_text(render(root, tech), encoding="utf-8")
        print(f"  page regenerated: {doc_path(root, tech).relative_to(root)}")
    if (root / "coverage" / "attack-techniques.json").is_file():
        cmd_coverage(argparse.Namespace(check=False), root, cfg)
    return 0


def cmd_report(args, root, cfg) -> int:
    src = Path(args.run)
    src = src / "report.json" if src.is_dir() else src
    if not src.is_file():
        print(f"No report.json at {src}")
        return 1
    out = Path(args.output) if args.output else src.with_name("report.html")
    write_html(out, read_json(src))
    print(f"Wrote {out}")
    return 0


def cmd_navigator(args, root, cfg) -> int:
    if args.report:
        report = read_json(Path(args.report))
        layer = navigator_from_results(report["results"], report["run_id"])
    else:
        layer = navigator_coverage(_select(args, load_all(root)))
    write_navigator(Path(args.output), layer)
    print(f"Wrote {args.output} ({len(layer['techniques'])} techniques). Open it at https://mitre-attack.github.io/attack-navigator/")
    return 0


# ---------------------------------------------------------------------- parser
def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="simtest",
        description="Run ATT&CK attack simulations with automatic third-party tool setup and cleanup.",
        epilog="New to SimTest? Run: simtest help",
    )
    p.add_argument("--version", action="version", version=f"simtest {__version__}")
    p.add_argument("--root", help="repository root (default: found from the current folder)")
    p.add_argument("--config", help="config file (default: config/config.yaml)")
    sub = p.add_subparsers(dest="command", required=True)

    s = sub.add_parser("help", help="show how to use SimTest, one command or one topic")
    s.add_argument("topic", nargs="*", help="a command such as run, or a topic such as start (default: an overview)")

    s = sub.add_parser("list", help="list simulation tests")
    _add_filters(s)
    s.add_argument("--max-risk", choices=["low", "medium", "high"], help="only tests at or below this risk")
    s.add_argument("--prod-safe", action="store_true", help="only tests marked prod_safe")
    s.set_defaults(func=cmd_list)

    s = sub.add_parser("show", help="show one technique or test in full")
    s.add_argument("ref", help="technique ID (T1003.001) or test ID prefix")
    s.set_defaults(func=cmd_show)

    s = sub.add_parser("validate", help="check every simulation file against the schema and lint rules")
    s.set_defaults(func=cmd_validate)

    s = sub.add_parser("lint-scripts", help="parse every test's scripts with sh/bash -n and PowerShell's parser")
    s.add_argument("--shell", choices=["all", "posix", "powershell"], default="all",
                   help="which scripts to parse (default: all)")
    s.add_argument("--require", action="store_true", help="fail if an interpreter needed for the check is missing")
    s.set_defaults(func=cmd_lint_scripts)

    s = sub.add_parser("deps", help="manage third-party tools")
    dsub = s.add_subparsers(dest="deps_cmd", required=True)
    for name, help_text in [("check", "show the tools the selected tests need"),
                            ("fetch", "download, verify and cache the tools"),
                            ("bundle", "write an offline bundle for air-gapped networks")]:
        d = dsub.add_parser(name, help=help_text)
        _add_filters(d)
        d.add_argument("--mirror", help="override deps.mirror")
        d.add_argument("--allow-internet", action="store_true", help="allow downloads from upstream URLs")
        d.add_argument("--allow-unpinned", action="store_true", help="accept tools with no pinned sha256 (lab only)")
        if name == "bundle":
            d.add_argument("-o", "--output", required=True, help="zip file to write")
        d.set_defaults(func=cmd_deps)
    d = dsub.add_parser("pin", help="print the sha256 of a tool from each source")
    d.add_argument("tool", help="tool name from deps/manifest.yaml")
    d.add_argument("--mirror", help="override deps.mirror")
    d.add_argument("--allow-internet", action="store_true", help="allow downloads from upstream URLs")
    d.set_defaults(func=cmd_deps)

    s = sub.add_parser("feeds", help="manage the threat feed of live malicious destinations")
    fsub = s.add_subparsers(dest="feeds_cmd", required=True)
    f = fsub.add_parser("fetch", help="download the current feed to this machine (refused if the feed is out of date)")
    f.set_defaults(func=cmd_feeds)
    f = fsub.add_parser("show", help="show the downloaded feed's age and size")
    f.add_argument("--list", action="store_true", help="also list every destination, defanged")
    f.set_defaults(func=cmd_feeds)

    s = sub.add_parser("run", help="run simulations and clean up")
    _add_filters(s)
    s.add_argument("--plan", metavar="PLAN_ID", help="run a plan that an AI app saved through 'simtest mcp' (you still type RUN)")
    _add_run_options(s)
    s.add_argument("--live-destinations", action="store_true",
                   help="also run tests that contact live malicious hosts from the threat feed (tell your SOC first)")
    s.add_argument("--record-validation", action="store_true",
                   help="record tests that worked and cleaned up as lab-validated (coverage/validations.yaml)")
    s.add_argument("-y", "--yes", action="store_true", help="do not ask for confirmation")
    s.set_defaults(func=cmd_run)

    scenario_cli.add_parser(sub, _add_run_options)

    s = sub.add_parser("ui", help="open SimTest in your browser: plan scenarios, run them and read the results")
    s.add_argument("--port", type=int, metavar="N", help="port on this computer (default: 8710, or a free one)")
    s.add_argument("--no-browser", action="store_true", help="print the link only; do not open a browser")
    s.set_defaults(func=cmd_ui)

    s = sub.add_parser("mcp", help="let an AI app find tests, plan runs and read results (run it once for the setup steps)")
    s.set_defaults(func=cmd_mcp)

    s = sub.add_parser("docs", help="generate the Markdown page for each technique from its YAML")
    _add_filters(s)
    s.add_argument("--all", action="store_true", help="generate pages for every technique")
    s.add_argument("--check", action="store_true", help="exit 1 if a page is missing or out of date (for CI)")
    s.set_defaults(func=cmd_docs)

    s = sub.add_parser("sync-attack", help="refresh the ATT&CK techniques and threats in coverage/ from MITRE's STIX bundle")
    s.add_argument("--stix", required=True, help="path to enterprise-attack.json from mitre-attack/attack-stix-data")
    s.set_defaults(func=cmd_sync_attack)

    s = sub.add_parser("sync-art", help="refresh coverage/art-index.json from an Atomic Red Team checkout")
    s.add_argument("--art", required=True, help="path to an atomic-red-team checkout (or its atomics/ folder)")
    s.add_argument("--ref", help="ART commit or tag (default: read from the checkout's .git)")
    s.set_defaults(func=cmd_sync_art)

    s = sub.add_parser("status", help="show curation state per technique")
    s.add_argument("-t", "--technique", action="append", help="technique (T1003 includes its sub-techniques; repeatable)")
    s.add_argument("--tactic", action="append", help="e.g. credential-access (repeatable)")
    s.add_argument("--state", help="e.g. 'Not started', 'Drafted', 'Curated'")
    s.add_argument("--next", type=int, metavar="N", help="suggest the next N techniques to curate")
    s.set_defaults(func=cmd_status)

    s = sub.add_parser("coverage", help="write COVERAGE.md, coverage/README.md and the ATT&CK Navigator coverage layers")
    s.add_argument("--check", action="store_true", help="exit 1 if they are out of date (for CI)")
    s.add_argument("--repo", default="arudmaestro/attack-simulation-tests",
                   help="GitHub OWNER/NAME the layers and links point to (for forks)")
    s.add_argument("--branch", default="main", help="branch the layers and links point to")
    s.set_defaults(func=cmd_coverage)

    s = sub.add_parser("import-art", help="import ART tests as drafts (drafts/<T>/<T>.yaml) for review")
    s.add_argument("--art", required=True, help="path to an atomic-red-team checkout")
    s.add_argument("-t", "--technique", action="append", help="technique (T1003 includes its sub-techniques)")
    s.add_argument("--next", type=int, metavar="N", help="import the next N techniques from 'simtest status --next'")
    s.add_argument("--exact", action="store_true", help="with -t, import only the named techniques, not their sub-techniques")
    s.set_defaults(func=cmd_import_art)

    s = sub.add_parser("drafts", help="list what each draft test still needs before it can be promoted")
    s.add_argument("-t", "--technique", action="append", help="only drafts for this technique (repeatable)")
    s.add_argument("--summary", action="store_true", help="counts only")
    s.set_defaults(func=cmd_drafts)

    s = sub.add_parser("promote", help="move reviewed draft tests into simulations/ (refused unless they pass every rule)")
    s.add_argument("test_id", nargs="+", help="draft test id or its first characters")
    s.set_defaults(func=cmd_promote)

    s = sub.add_parser("report", help="write report.html for an earlier run from its report.json")
    s.add_argument("run", help="a run's results folder (results/<run_id>) or its report.json")
    s.add_argument("-o", "--output", help="where to write the HTML (default: report.html next to report.json)")
    s.set_defaults(func=cmd_report)

    s = sub.add_parser("navigator", help="write an ATT&CK Navigator layer")
    _add_filters(s)
    s.add_argument("--report", help="colour by outcomes from a report.json (default: repository coverage)")
    s.add_argument("-o", "--output", default="navigator.json", help="file to write (default: navigator.json)")
    s.set_defaults(func=cmd_navigator)

    add_examples(p)
    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    argv = sys.argv[1:] if argv is None else argv
    if not argv:
        return show_help(parser, [])
    args = parser.parse_args(argv)
    if args.command == "help":   # before the library and config are loaded, so it works when those are broken
        return show_help(parser, args.topic)
    try:
        root = find_root(args.root)
        cfg = load_config(root, args.config)
        return args.func(args, root, cfg)
    except (ConfigError, SimulationError, TargetError, DependencyError, CoverageError, ImportError_,
            FeedError, ScenarioError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("\nInterrupted. Some tests may not have been cleaned up; check the target.", file=sys.stderr)
        return 130


if __name__ == "__main__":
    sys.exit(main())
