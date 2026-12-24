"""Running simulations: prerequisites, execution, cleanup and verification."""

from __future__ import annotations

import secrets
import threading
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable

from .deps import DependencyError, PreventedError, Resolver
from .executors import Target, TargetError
from . import registry
from .feeds import FeedError, FeedStore, control_failed, read_attempts, summarise
from .loader import CONTROL_PLANE, RISK_ORDER, TestCase
from .substitute import SubstitutionError, substitute

# Outcomes ------------------------------------------------------------------
EXECUTED = "EXECUTED"              # the command ran and exited 0
PREVENTED = "PREVENTED"            # endpoint protection blocked the tool or the command
FAILED = "FAILED"                  # the command failed for another reason
SKIPPED = "SKIPPED"                # not run (platform, risk, profile, privileges, prerequisites)

# Order used to sort summaries and colour ATT&CK Navigator layers.
OUTCOME_ORDER = [FAILED, EXECUTED, PREVENTED, SKIPPED]

# Text that suggests endpoint protection blocked a command. A match is reported as PREVENTED (suspected).
BLOCK_MARKERS = [
    "contains a virus",
    "potentially unwanted software",
    "scriptcontainedmaliciouscontent",
    "this script contains malicious content",
    "has been blocked by",
    "blocked by your antivirus",
    "operation did not complete successfully because the file",
]

MAX_OUTPUT = 4000



def new_run_id() -> str:
    return "simtest-" + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-" + secrets.token_hex(3)


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat(timespec="seconds")


def _trim(text: str) -> str:
    text = text or ""
    return text if len(text) <= MAX_OUTPUT else text[:MAX_OUTPUT] + f"\n... [{len(text) - MAX_OUTPUT} more characters]"


@dataclass
class RunOptions:
    run_id: str
    max_risk: str = "medium"
    prod_safe_only: bool = False
    arg_overrides: dict[str, str] = field(default_factory=dict)
    cleanup: bool = True
    dry_run: bool = False
    resolve_deps: bool = True
    av_wait: float | None = None
    install_prereqs: bool = False
    # Tests that contact live malicious hosts run only when this is on. feeds supplies their destinations.
    live_destinations: bool = False
    feeds: FeedStore | None = None
    # Called for manual tests with (test name, steps, target description). Returns "done", "blocked" or "skip".
    # None means manual tests are skipped.
    manual_prompt: Callable[[str, str, str], str] | None = None


class Runner:
    def __init__(self, target: Target, resolver: Resolver, options: RunOptions,
                 log: Callable[[str], None] = print,
                 on_event: Callable[[str, dict[str, Any]], None] | None = None):
        self.target = target
        self.resolver = resolver
        self.opt = options
        self.log = log
        # Told about a chain's progress: ("start" | "done" | "cleaned", the step's result so far).
        self.on_event = on_event or (lambda _kind, _result: None)
        # Set from another thread to stop a chain, as Ctrl-C does in a terminal. The steps that ran are cleaned up.
        self.stop = threading.Event()
        self._admin: bool | None = None
        self._admin_checked = False
        # Cleanups waiting for the end of a chain: (test name, result, cleanup). None outside a chain.
        self._waiting: list[tuple[str, dict[str, Any], Callable[[], str]]] | None = None

    # ------------------------------------------------------------------ helpers
    def _is_admin(self) -> bool | None:
        if not self._admin_checked:
            try:
                self._admin = self.target.is_admin()
            except Exception:  # noqa: BLE001 - unknown is fine here
                self._admin = None
            self._admin_checked = True
        return self._admin

    def _tool_fits(self, name: str) -> bool:
        """Whether the manifest has a build of this tool for the target's OS (unknown tools count as fitting)."""
        try:
            return self.target.os in self.resolver.spec(name).platforms
        except DependencyError:
            return True

    def _skip_reason(self, t: TestCase) -> str | None:
        # A dry run previews commands for any platform, so it skips only on risk and profile.
        control_plane = bool(set(t.platforms) & CONTROL_PLANE) and self.target.name == "local"
        if self.target.os not in t.platforms and not control_plane and not self.opt.dry_run:
            return f"test supports {', '.join(t.platforms)}; target is {self.target.os}"
        if RISK_ORDER[t.risk] > RISK_ORDER[self.opt.max_risk]:
            return f"risk {t.risk} is above the maximum ({self.opt.max_risk}); raise it with runner.max_risk or --max-risk"
        if self.opt.prod_safe_only and not t.safety["prod_safe"]:
            return "not marked prod_safe (profile prod-safe)"
        if t.feeds and not self.opt.live_destinations and not self.opt.dry_run:
            return "contacts live malicious hosts: run with --live-destinations"
        if t.data["execute"]["shell"] == "manual" and not self.opt.dry_run and self.opt.manual_prompt is None:
            return "manual test: run with --include-manual to be guided through it"
        if t.privilege == "admin" and not self.opt.dry_run and self._is_admin() is False:
            return "needs admin/root on the target"
        return None

    def _args(self, t: TestCase, inputs: dict[str, str] | None = None) -> dict[str, str]:
        args = {**t.defaults(), **(inputs or {})}
        for key, value in self.opt.arg_overrides.items():
            if key in args:
                args[key] = value
        args["run_id"] = self.opt.run_id
        args["tools_dir"] = self.target.tools_dir
        return args

    def _destinations(self, t: TestCase) -> tuple[dict[str, str], list[dict[str, str]]]:
        """Fill a test's feed inputs: ({input: comma-separated destinations}, the destinations chosen)."""
        store = self.opt.feeds or FeedStore()
        args: dict[str, str] = {}
        chosen: list[dict[str, str]] = []
        for name, kind in t.feeds.items():
            given = self.opt.arg_overrides.get(name)
            if given:
                picked = store.from_operator(kind, given)
            elif self.opt.dry_run:
                args[name] = f"<{store.count} {kind} destinations from the threat feed>"
                continue
            else:
                picked = store.sample(kind)
            args[name] = ",".join(d["value"] for d in picked)
            chosen += picked
        return args, chosen

    def _base_result(self, t: TestCase) -> dict[str, Any]:
        return {
            "run_id": self.opt.run_id,
            "test_id": t.id,
            "technique": t.technique,
            "technique_name": t.display_name,
            "test_name": t.name,
            "tactics": t.tactics,
            "risk": t.risk,
            "target": self.target.name,
            "host": self.target.hostname,
            "os": self.target.os,
            "outcome": None,
            "reason": "",
            "start": None,
            "end": None,
            "exit_code": None,
            "stdout": "",
            "stderr": "",
            "cleanup": "n/a",
            "commands": {},
        }

    def _judge_destinations(self, res: dict[str, Any], stdout: str, chosen: list[dict[str, str]]) -> None:
        """Record what happened to each live destination, and what that says about the controls.

        No answer is not proof of a block, because malicious servers go offline all the time. So a run counts
        as PREVENTED only on a clear block signal with nothing reached.
        """
        attempts = read_attempts(stdout, chosen, self.opt.feeds or FeedStore())
        res["destinations"] = attempts
        if res["outcome"] != EXECUTED:
            return
        found = {a["result"] for a in attempts}
        text = summarise(attempts)
        if found == {"not attempted"}:
            res.update(outcome=FAILED, reason="the test did not report any attempt")
        elif "reached" in found:
            res["reason"] = text
        elif "blocked" in found:
            res.update(outcome=PREVENTED, reason=text)
        else:
            control = control_failed(stdout)
            why = (f"the harmless control destination {control} was unreachable too, so this host may have no direct "
                   "internet access" if control else "no answer does not prove a block, because the servers may be offline")
            res["reason"] = f"inconclusive: {text}; {why}"

    # ------------------------------------------------------------------ main
    def run_test(self, t: TestCase, inputs: dict[str, str] | None = None) -> dict[str, Any]:
        """Run one test. inputs replace its default values for this run of it only; --arg values win over both."""
        res = self._base_result(t)
        reason = self._skip_reason(t)
        if reason:
            res.update(outcome=SKIPPED, reason=reason)
            return res

        args = self._args(t, inputs)
        tool_paths: dict[str, str] = {}
        chosen: list[dict[str, str]] = []
        if t.feeds:
            try:
                live_args, chosen = self._destinations(t)
            except FeedError as exc:
                res.update(outcome=SKIPPED, reason=f"threat feed: {exc}")
                return res
            args.update(live_args)

        # Prerequisites ---------------------------------------------------
        # A test may list one build of a tool per platform (cloudflared-linux, cloudflared-macos). Builds for
        # other platforms are not staged, and #{tool:...} for them is empty; the test picks the right one.
        tools = [d["tool"] for d in t.dependencies if "tool" in d]
        fits = {name: self._tool_fits(name) for name in tools}
        for dep in t.dependencies:
            if "tool" in dep:
                name = dep["tool"]
                if self.opt.dry_run:
                    tool_paths[name] = self.target.join(self.target.tools_dir, name, "<version>", "<entrypoint>")
                    continue
                if not fits[name] and any(fits[other] for other in tools if other != name):
                    tool_paths[name] = ""
                    continue
                if not self.opt.resolve_deps:
                    res.update(outcome=SKIPPED, reason=f"needs tool '{name}' (run without --no-deps to fetch it)")
                    return res
                try:
                    tool_paths[name] = self.resolver.stage(name, self.target, av_wait=self.opt.av_wait)
                except PreventedError as exc:
                    res.update(outcome=PREVENTED, reason=f"tool blocked at staging: {exc}")
                    res["start"] = res["end"] = _iso(datetime.now(timezone.utc))
                    return res
                except (DependencyError, TargetError, OSError) as exc:
                    res.update(outcome=SKIPPED, reason=f"dependency: {exc}")
                    return res
            else:
                try:
                    check = substitute(dep["check"], args, tool_paths)
                except SubstitutionError as exc:
                    res.update(outcome=FAILED, reason=str(exc))
                    return res
                if self.opt.dry_run:
                    res["commands"].setdefault("prereq_checks", []).append(check)
                    continue
                dep_shell = dep.get("shell", t.data["execute"]["shell"])
                elevate_dep = t.privilege == "admin"
                try:
                    out = self.target.run(dep_shell, check, timeout=60, elevate=elevate_dep)
                    if not out.ok and dep.get("install") and self.opt.install_prereqs:
                        install = substitute(dep["install"], args, tool_paths)
                        self.log(f"      installing prerequisite: {dep['description']}")
                        self.target.run(dep_shell, install, timeout=600, elevate=elevate_dep)
                        out = self.target.run(dep_shell, check, timeout=60, elevate=elevate_dep)
                except TargetError as exc:  # e.g. the check needs PowerShell and this host has none
                    res.update(outcome=SKIPPED, reason=str(exc))
                    return res
                if not out.ok:
                    hint = " (has an install step: add --install-prereqs)" if dep.get("install") and not self.opt.install_prereqs else ""
                    res.update(outcome=SKIPPED, reason=f"prerequisite not met: {dep['description']}{hint}")
                    return res

        # Commands ----------------------------------------------------------
        try:
            execute = substitute(t.data["execute"]["command"], args, tool_paths)
            cleanup = substitute(t.data["cleanup"]["command"], args, tool_paths)
            verify = substitute(t.data["cleanup"].get("verify", ""), args, tool_paths)
            after_restore = substitute(t.data["cleanup"].get("after_restore", ""), args, tool_paths)
        except SubstitutionError as exc:
            res.update(outcome=FAILED, reason=str(exc))
            return res
        res["commands"].update(execute=execute, cleanup=cleanup, verify=verify)
        if after_restore:
            res["commands"]["after_restore"] = after_restore
        reg_items = [{"key": substitute(i["key"], args, tool_paths), "value": substitute(i.get("value", ""), args, tool_paths)}
                     for i in t.data.get("registry") or []]
        if reg_items:
            res["commands"]["registry_saved_and_restored"] = registry.describe(reg_items)

        if self.opt.dry_run:
            res.update(outcome=SKIPPED, reason="dry run")
            return res

        shell = t.data["execute"]["shell"]
        cleanup_shell = t.data["cleanup"].get("shell", shell)
        timeout = t.data["execute"].get("timeout_seconds", 300)
        env = {"SIMTEST_RUN_ID": self.opt.run_id, "SIMTEST_TEST_ID": t.id}
        elevate = t.privilege == "admin"

        # Record the registry values the test changes, so cleanup can put back exactly what was there.
        snapshot = None
        if reg_items:
            snap = self.target.run("powershell", registry.snapshot_script(reg_items), timeout=120, elevate=elevate)
            snapshot = registry.parse_snapshot(snap.stdout)
            if not snapshot:
                res.update(outcome=FAILED, reason="could not record the registry values first, so the test was not run")
                return res
            res["registry_snapshot"] = snapshot

        def finish() -> str:
            return self._clean_up(cleanup_shell, cleanup, verify, after_restore, snapshot, env, elevate)

        # In a chain the cleanup is queued before the test starts, so that it also runs if the test is interrupted.
        # Some tests are only harmless because they are undone at once (a scheduled shutdown): those never wait.
        waits = self._waiting is not None and not t.data["cleanup"].get("immediate")
        if self._waiting is not None:
            self._waiting.append((t.name, res, finish))

        start = datetime.now(timezone.utc)
        if shell == "manual":
            answer = self.opt.manual_prompt(t.name, execute, self.target.describe())
            end = datetime.now(timezone.utc)
            res.update(start=_iso(start), end=_iso(end))
            if answer == "skip":
                self._forget(res)
                res.update(outcome=SKIPPED, reason="manual test skipped by the operator")
                return res
            if answer == "blocked":
                res.update(outcome=PREVENTED, reason="operator reported the action was blocked")
            else:
                res.update(outcome=EXECUTED, reason="performed manually")
        else:
            try:
                out = self.target.run(shell, execute, timeout=timeout, env=env, elevate=elevate)
            except TargetError as exc:
                self._forget(res)
                res.update(outcome=SKIPPED, reason=str(exc))
                return res
            end = datetime.now(timezone.utc)
            res.update(start=_iso(start), end=_iso(end), exit_code=out.exit_code,
                       stdout=_trim(out.stdout), stderr=_trim(out.stderr))

            combined = (out.stdout + "\n" + out.stderr).lower()
            marker = next((m for m in BLOCK_MARKERS if m in combined), None)
            if marker:
                res.update(outcome=PREVENTED, reason=f"suspected: output contains '{marker}'")
            elif out.timed_out:
                res.update(outcome=FAILED, reason=f"timed out after {timeout}s")
            elif out.exit_code != 0:
                res.update(outcome=FAILED, reason=f"exit code {out.exit_code}")
            else:
                res.update(outcome=EXECUTED)

            if chosen:
                self._judge_destinations(res, out.stdout, chosen)

            # Tests that print credentials (Mimikatz, pypykatz, lsassy...) never have their output stored.
            if t.data.get("sensitive_output"):
                res["stdout"] = f"[not stored: this test prints secrets or private data ({len(out.stdout)} characters)]"
                res["stderr"] = f"[not stored: {len(out.stderr)} characters]" if out.stderr else ""

        # Cleanup -----------------------------------------------------------
        if waits:
            res["cleanup"] = "waiting for the end of the chain"
        else:
            res["cleanup"] = finish()
            self._forget(res)
        return res

    def _forget(self, res: dict[str, Any]) -> None:
        """Take a test's cleanup out of the queue, because it ran already or there is nothing to clean."""
        if self._waiting is not None:
            self._waiting = [w for w in self._waiting if w[1] is not res]

    def _clean_up(self, cleanup_shell: str, cleanup: str, verify: str, after_restore: str, snapshot: Any,
                  env: dict[str, str], elevate: bool) -> str:
        """Undo a test and check that it worked. Returns the cleanup state for the report."""
        if not self.opt.cleanup:
            return "skipped (--no-cleanup)" + (
                "; registry snapshot kept in report.json (registry_snapshot)" if snapshot else "")
        if cleanup_shell == "manual":
            return "manual: follow the cleanup steps by hand"
        c = self.target.run(cleanup_shell, cleanup, timeout=120, env=env, elevate=elevate)
        reg_ok = True
        if snapshot:
            self.target.run("powershell", registry.restore_script(snapshot), timeout=120, elevate=elevate)
            rv = self.target.run("powershell", registry.verify_script(snapshot), timeout=120, elevate=elevate)
            reg_ok = rv.ok
        if after_restore:
            self.target.run(cleanup_shell, after_restore, timeout=300, env=env, elevate=elevate)
        if not verify and not snapshot:
            return "ran" if c.ok else f"failed (exit {c.exit_code})"
        v_ok = self.target.run(cleanup_shell, verify, timeout=60, env=env, elevate=elevate).ok if verify else True
        if v_ok and reg_ok:
            return "verified"
        if not reg_ok:
            return "VERIFY FAILED: registry values were not restored (snapshot in report.json)"
        return "VERIFY FAILED: artifacts may remain"

    # ------------------------------------------------------------------ chains
    def run_chain(self, steps: list[tuple[int, TestCase, dict[str, str]]]) -> tuple[list[dict[str, Any]], bool]:
        """Run (number, test, inputs) in order, leave everything in place until the last one, then clean up in
        reverse order. Cleanup also runs when a step crashes or the user stops the chain.

        Returns (results, whether the chain was stopped early).
        """
        self._waiting = []
        results: list[dict[str, Any]] = []
        stopped = False
        self.target.stop = self.stop
        try:
            for i, (number, t, inputs) in enumerate(steps):
                if self.stop.is_set():
                    stopped = True
                    self._not_reached(steps[i:], results)
                    break
                self.log(f"[step {number}] {t.technique} {t.name}")
                self.on_event("start", {**self._base_result(t), "step": number})
                queued = len(self._waiting)
                try:
                    res = self.run_test(t, inputs)
                except KeyboardInterrupt:
                    stopped = True
                    res = self._broken(t, queued, "stopped by the user while it ran")
                except Exception as exc:  # noqa: BLE001 - whatever happens, the earlier steps must still be cleaned up
                    res = self._broken(t, queued, f"the runner could not finish this step: {exc}")
                res["step"] = number
                results.append(res)
                self.log(f"      -> {res['outcome']}" + (f" ({res['reason']})" if res["reason"] else ""))
                self.on_event("done", res)
                if stopped:
                    if self.target.name != "local":
                        self.log(f"Check {self.target.name}: the command that was running there may not have stopped.")
                    self._not_reached(steps[i + 1:], results)
                    break
        finally:
            self.target.stop = None   # from here on nothing may be cut short
            self._clean_up_chain()
        return results, stopped

    def _not_reached(self, steps: list[tuple[int, TestCase, dict[str, str]]], results: list[dict[str, Any]]) -> None:
        self.log("\nStopped. The steps that ran are cleaned up now.")
        for number, t, _ in steps:
            results.append({**self._base_result(t), "step": number, "outcome": SKIPPED,
                            "reason": "not reached: the chain was stopped"})
            self.on_event("done", results[-1])

    def _broken(self, t: TestCase, queued: int, reason: str) -> dict[str, Any]:
        """The result of a step that did not return. If its cleanup was queued, that entry holds its result."""
        waiting = self._waiting or []
        res = waiting[queued][1] if len(waiting) > queued else self._base_result(t)
        res.update(outcome=FAILED, reason=reason, end=_iso(datetime.now(timezone.utc)))
        if t.data.get("sensitive_output"):
            res.update(stdout="", stderr="")
        return res

    def _clean_up_chain(self) -> None:
        waiting, self._waiting = self._waiting or [], None
        if waiting:
            self.log(f"\nCleaning up {len(waiting)} step(s), last one first:")
        interrupted = False
        while waiting:
            name, res, finish = waiting[-1]
            try:
                res["cleanup"] = finish()
            except KeyboardInterrupt:
                if not interrupted:   # an extra Ctrl-C is easily pressed by habit: ask for a second one
                    interrupted = True
                    self.log("  Cleanup is still running. Press Ctrl-C again to leave the rest on the target.")
                    continue
                for _, left, _ in waiting:
                    left["cleanup"] = "VERIFY FAILED: cleanup was stopped by the user"
                self.log(f"  Stopped: {len(waiting)} step(s) were not cleaned up. The report lists them.")
                return
            except Exception as exc:  # noqa: BLE001 - one failed cleanup must not stop the others
                res["cleanup"] = f"failed ({exc})"
            waiting.pop()
            self.log(f"  {name}: {res['cleanup']}")
            self.on_event("cleaned", res)

    def run_all(self, tests: list[TestCase]) -> list[dict[str, Any]]:
        results = []
        for i, t in enumerate(tests, 1):
            self.log(f"[{i}/{len(tests)}] {t.technique} {t.name}")
            res = self.run_test(t)
            line = f"      -> {res['outcome']}"
            if res["reason"]:
                line += f" ({res['reason']})"
            if res["cleanup"] not in ("n/a",):
                line += f"; cleanup {res['cleanup']}"
            self.log(line)
            results.append(res)
        return results
