"""Approving, running and stopping a scenario from the web interface.

A run takes two requests. review() connects to the target, works out what would run and returns an approval. start()
needs that approval and the word RUN. The approval holds the scenario, target, settings and values that were shown, so a
later edit cannot change what a person agreed to. It works once and expires.
"""

from __future__ import annotations

import argparse
import secrets
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .. import scenario as sc
from ..assistant import results_root
from ..deps import DependencyError
from ..engine import SKIPPED, RunOptions, Runner, new_run_id
from ..executors import Target, get_target
from ..loader import RISK_ORDER

APPROVAL_SECONDS = 15 * 60
NAMES = {"windows": "Windows", "linux": "Linux", "macos": "macOS"}
MAX_TEXT = 4000   # of one command or output in the live log


class JobError(Exception):
    pass


@dataclass
class Approval:
    scenario: sc.Scenario
    target: str
    system: str
    host: str
    cfg: dict[str, Any]
    values: dict[str, str]
    will_run: list[int]
    skipped: dict[int, str]
    expires: float = field(default_factory=lambda: time.monotonic() + APPROVAL_SECONDS)


def _runner(root: Path, target: Target, cfg: dict[str, Any], values: dict[str, str], **kwargs: Any) -> Runner:
    from .. import cli

    opts = RunOptions(run_id=new_run_id(), max_risk=cfg["runner"]["max_risk"], arg_overrides=dict(values))
    return Runner(target, cli._resolver(argparse.Namespace(), cfg, root), opts, **kwargs)


class Job:
    """One run, on its own thread. The page asks for state() while it goes on."""

    def __init__(self, root: Path, approval: Approval):
        self.root = root
        self.approval = approval
        self.phase = "connecting"   # connecting, running, stopping, cleaning, done, error
        self.error = ""
        self.message = ""
        self.started = datetime.now(timezone.utc)
        self.seconds: float | None = None
        self.log: list[dict[str, str]] = []
        self.waiting: dict[int, str] = {}   # steps that still have to be cleaned up
        self.run_id = ""
        self.folder: Path | None = None
        self._runner: Runner | None = None
        self._stop = False
        self._lock = threading.Lock()
        self._clock = time.monotonic()
        self.steps = [{
            "number": s.number, "technique": s.technique, "name": s.data.get("name", ""), "tactic": s.data.get("tactic", ""),
            "test": s.test.name if s.test else None, "risk": s.test.risk if s.test else None,
            "status": "GAP" if not s.test else SKIPPED if s.number in approval.skipped else "WAITING",
            "reason": s.data.get("why", "") if not s.test else approval.skipped.get(s.number, ""),
            "seconds": None, "cleanup": "",
        } for s in approval.scenario.steps]
        self.thread = threading.Thread(target=self._work, name="simtest-run", daemon=True)

    @property
    def active(self) -> bool:
        return self.phase not in ("done", "error")

    def stop(self) -> None:
        with self._lock:
            self._stop = True
            if self._runner:
                self._runner.stop.set()
            if self.phase in ("connecting", "running"):
                self.phase = "stopping"

    def state(self, since: int = 0) -> dict[str, Any]:
        with self._lock:
            return {
                "run_id": self.run_id, "scenario": self.approval.scenario.id, "title": self.approval.scenario.data["title"],
                "target": self.approval.target, "stopped": self._stop, "phase": self.phase, "active": self.active, "error": self.error,
                "message": self.message, "seconds": round(self.seconds or time.monotonic() - self._clock),
                "steps": [dict(s) for s in self.steps], "log": self.log[max(since, 0):], "log_size": len(self.log),
                "waiting": [self.waiting[n] for n in sorted(self.waiting, reverse=True)],
            }

    # -------------------------------------------------------------- on the worker thread
    def _say(self, kind: str, text: str) -> None:
        text = text.strip("\n")
        if text.strip():
            self.log.append({"kind": kind, "time": datetime.now().strftime("%H:%M:%S"),
                             "text": text if len(text) <= MAX_TEXT else text[:MAX_TEXT] + "\n... [shortened]"})

    def _on_event(self, kind: str, res: dict[str, Any]) -> None:
        with self._lock:
            step = self.steps[res["step"] - 1]
            if kind == "start":
                step["status"], self._step_clock = "RUNNING", time.monotonic()
                self._say("info", f"Step {res['step']} started: {res['test_name']}")
            elif kind == "done":
                ran = bool(res["start"])
                step.update(status=res["outcome"], reason=res["reason"],
                            seconds=round(time.monotonic() - self._step_clock, 1) if ran else None)
                if ran:
                    self._say("command", res["commands"].get("execute", ""))
                    self._say("output", res["stdout"])
                    self._say("error", res["stderr"])
                self._say("info", f"Step {res['step']}: {res['outcome']}" + (f" ({res['reason']})" if res["reason"] else ""))
                if res["cleanup"].startswith("waiting"):
                    self.waiting[res["step"]] = res["test_name"]
                elif ran:
                    step["cleanup"] = res["cleanup"]
            else:
                if self.phase != "cleaning":
                    self.phase = "cleaning"
                self.waiting.pop(res["step"], None)
                step["cleanup"] = res["cleanup"]
                self._say("info", f"Cleaned up step {res['step']}: {res['cleanup']}")

    def _work(self) -> None:
        try:
            self._run()
        except BaseException as exc:  # noqa: BLE001 - the page has to be told, whatever it was
            with self._lock:
                self.error = str(exc) or type(exc).__name__
                self.phase = "error"
        finally:
            self.seconds = time.monotonic() - self._clock

    def _run(self) -> None:
        a = self.approval
        target = get_target(a.target, a.cfg)
        try:
            if (target.os, target.hostname) != (a.system, a.host):
                raise JobError(f"{a.target} is not the machine you approved any more, so nothing was run")
            runner = _runner(self.root, target, a.cfg, a.values, log=lambda _text: None, on_event=self._on_event)
            # Made before anything runs, so an unwritable folder cannot cost the results of a finished run.
            out_dir = results_root(self.root, a.cfg) / runner.opt.run_id
            out_dir.mkdir(parents=True, exist_ok=True)
            with self._lock:
                self.run_id, self.folder = runner.opt.run_id, out_dir
                self._runner = runner
                if self._stop:
                    runner.stop.set()
                else:
                    self.phase = "running"
            by_number = {s.number: s for s in a.scenario.steps}
            results, stopped = runner.run_chain([(n, by_number[n].test, by_number[n].inputs) for n in a.will_run])
            results += [{**runner._base_result(by_number[n].test), "step": n, "outcome": SKIPPED, "reason": why}
                        for n, why in a.skipped.items()]
            results.sort(key=lambda r: r["step"])
        finally:
            target.close()
        from ..scenario_cli import save_results

        try:
            part = save_results(out_dir, a.scenario, runner.opt, target, self.started, results, stopped)
        except OSError as exc:
            raise JobError(f"The run finished and was cleaned up, but its report could not be saved ({exc.strerror})") from None
        with self._lock:
            self.message = part["progress"]
            self.phase = "done"


class Jobs:
    """At most one run at a time, because two chains on one machine would clean up each other's files."""

    def __init__(self, root: Path):
        self.root = root
        self.current: Job | None = None
        self._approvals: dict[str, Approval] = {}
        self._lock = threading.Lock()

    def review(self, s: sc.Scenario, target_name: str, cfg: dict[str, Any], values: dict[str, str]) -> dict[str, Any]:
        platform = s.data["platform"]
        asked = {name for step in s.runnable for name in sc.asks(step.test)}
        unknown = set(values) - asked
        if unknown:
            raise JobError(f"No step asks for: {', '.join(sorted(unknown))}")
        values = {k: v for k, v in values.items() if v}
        if any(len(v) > 500 or not v.isprintable() for v in values.values()):
            raise JobError("A value must be one line of up to 500 characters")
        target = get_target(target_name, cfg)
        try:
            if target.os != platform:
                where = "this machine" if target_name == "local" else target_name
                raise JobError(f"This scenario is for {NAMES[platform]}, but {where} runs {NAMES.get(target.os, target.os)}. "
                               f"Choose a {NAMES[platform]} target, or add one in Settings")
            runner = _runner(self.root, target, cfg, values)
            skipped = {x.number: why for x in s.runnable if (why := runner._skip_reason(x.test))}
            will_run, notes = sc.before_start(s, skipped)
            answer = {
                "title": s.data["title"], "target": target_name, "system": target.os, "count": len(will_run),
                "facts": self._facts(will_run, runner), "notes": notes,
                "left_out": [{"number": x.number, "technique": x.technique, "name": x.test.name if x.test else x.data.get("name", ""),
                              "why": skipped.get(x.number) or x.data.get("why") or "no test"}
                             for x in s.steps if not x.test or x.number in skipped],
                "changed": [{"number": x.number, "name": k, "from": x.test.defaults()[k], "to": v}
                            for x in will_run for k, v in x.inputs.items()],
                "asks": [{"name": name, "steps": [x.number for x in will_run if name in sc.asks(x.test)],
                          "about": next(x.test.data["input_arguments"][name].get("description", "") for x in will_run
                                        if name in sc.asks(x.test)),
                          "value": values.get(name, "")}
                         for name in sorted({n for x in will_run for n in sc.asks(x.test)})],
            }
            approval = Approval(s, target_name, target.os, target.hostname, cfg, values, [x.number for x in will_run], skipped)
        finally:
            target.close()
        if will_run:
            answer["approval"] = secrets.token_urlsafe(18)
            with self._lock:
                self._approvals = {answer["approval"]: approval}   # only the newest review can be started
        return answer

    @staticmethod
    def _facts(steps: list[sc.Step], runner: Runner) -> list[list[str]]:
        def which(pick) -> str:
            hits = [str(x.number) for x in steps if pick(x.test)]
            return "" if not hits else f"Step {hits[0]}" if len(hits) == 1 else f"Steps {', '.join(hits)}"

        out = []
        if steps:
            top = max((x.test.risk for x in steps), key=RISK_ORDER.get)
            out.append(["Highest risk", f"{top.capitalize()}: {which(lambda t: t.risk == top).lower()}"])
        for name, pick in (("Antivirus likely to react", lambda t: t.safety["av_trigger_likely"]),
                           ("Uses the internet", lambda t: t.safety["network_activity"] == "internet"),
                           ("Destructive", lambda t: t.safety["destructive"])):
            out.append([name, which(pick) or "No step"])
        missing = []
        for tool in sorted({x for s in steps for x in s.test.tools if runner._tool_fits(x)}):
            try:
                spec = runner.resolver.spec(tool)
                ready = spec.pinned and (runner.resolver._artifact_path(spec).is_file() or runner.resolver.allow_internet
                                         or runner.resolver.mirror)
            except DependencyError:
                ready = False
            if not ready:
                missing.append(tool)
        if missing:
            out.append(["Tools not available", ", ".join(missing) + ". Their steps are skipped. Settings can allow downloads"])
        out.append(["Cleanup", "After the last step, in reverse order, even if you stop early"])
        return out

    def start(self, approval_id: Any, word: Any) -> Job:
        if word != "RUN":
            raise JobError("Type RUN to start")
        with self._lock:
            if self.current and self.current.active:
                raise JobError(f"'{self.current.approval.scenario.data['title']}' is still running. Wait for it or stop it first")
            approval = self._approvals.pop(approval_id, None) if isinstance(approval_id, str) else None
            if approval is None or time.monotonic() > approval.expires:
                raise JobError("This approval was used or has expired. Check the scenario again")
            self.current = Job(self.root, approval)
            self.current.thread.start()
            return self.current
