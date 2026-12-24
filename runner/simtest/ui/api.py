"""What the web pages can ask for. Reading, editing scenarios and settings; jobs.py does the running."""

from __future__ import annotations

import os
import re
import threading
from collections import Counter
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Callable

from .. import __version__
from .. import scenario as sc
from ..assistant import RUN_ID, TRANSPORT_SYSTEMS, Assistant, plain, results_root
from ..config import load_config, save_option
from ..coverage import TACTIC_ORDER, current_validations, load_catalog
from ..executors import get_target
from ..executors.local import _local_os
from ..htmlreport import write_html
from ..loader import CONTROL_PLANE, RISK_ORDER, TestCase
from ..reporters import navigator_coverage, read_json
from .chat import MODELS, Chat, Tools
from .errors import KNOWN, ApiError, NotFound
from .jobs import JobError, Jobs

SYSTEMS = ("windows", "linux", "macos")
# Coverage filter -> (library platforms, ATT&CK platforms).
GROUPS = {
    "Windows": ({"windows"}, {"Windows"}), "Linux": ({"linux"}, {"Linux"}), "macOS": ({"macos"}, {"macOS"}),
    "Cloud": (CONTROL_PLANE - {"kubernetes", "containers"}, {"IaaS", "SaaS", "Office Suite", "Identity Provider"}),
    "Containers": ({"kubernetes", "containers"}, {"Containers"}),
}
# Setting -> (section, key, accepted values).
OPTIONS: dict[str, tuple[str, str, Callable[[Any], bool]]] = {
    "max_risk": ("runner", "max_risk", lambda v: isinstance(v, str) and v in RISK_ORDER),
    "allow_internet": ("deps", "allow_internet", lambda v: isinstance(v, bool)),
    "mirror": ("deps", "mirror", lambda v: isinstance(v, str) and len(v) <= 300 and (v.isprintable() or not v)),
    "share_output": ("assistant", "share_output", lambda v: isinstance(v, bool)),
    "chat": ("assistant", "chat", lambda v: isinstance(v, bool)),
    "model": ("assistant", "model", lambda v: isinstance(v, str) and v in MODELS),
}


def _text(data: dict[str, Any], key: str, limit: int = 200, required: bool = True) -> str:
    value = data.get(key, "")
    if not isinstance(value, str) or len(value) > limit or not (value.isprintable() or not value):
        raise ApiError(f"'{key}' must be one line of up to {limit} characters")
    if required and not value.strip():
        raise ApiError(f"'{key}' is missing")
    return value.strip()


def _number(value: Any, low: int, high: int, what: str) -> int:
    try:
        number = int(value)
    except (TypeError, ValueError):
        number = low - 1
    if not low <= number <= high:
        raise ApiError(f"{what} must be a number from {low} to {high}")
    return number


class Api:
    def __init__(self, root: Path, config: str | None = None):
        self.root = root
        self.config = config
        self.assistant = Assistant(root, config)
        self.jobs = Jobs(root)
        self._edit = threading.Lock()
        # All the AI chat gets. It has no way to reach self.jobs, which starts runs.
        pages = SimpleNamespace(**{do.__name__: do for do in (
            self.threats, self.scenarios, self.scenario, self.step, self.create, self.create_from_report, self.edit_step)})
        self.chat = Chat(self._cfg, lambda: Tools(self.assistant, pages))
        name = r"([a-z0-9][a-z0-9-]{0,59})"
        self.routes: list[tuple[str, re.Pattern[str], Callable[..., Any]]] = [
            (method, re.compile(path), do) for method, path, do in [
                ("GET", "/api/state", self.state),
                ("GET", "/api/tests", self.tests),
                ("GET", "/api/tests/([0-9a-f-]{8,36})", self.test),
                ("GET", "/api/coverage", self.coverage),
                ("GET", "/api/coverage/layer", self.layer),
                ("GET", "/api/threats", self.threats),
                ("GET", "/api/scenarios", self.scenarios),
                ("POST", "/api/scenarios", self.create),
                ("GET", f"/api/scenarios/{name}", self.scenario),
                ("GET", rf"/api/scenarios/{name}/steps/(\d{{1,3}})", self.step),
                ("POST", rf"/api/scenarios/{name}/steps/(\d{{1,3}})", self.edit_step),
                ("POST", f"/api/scenarios/{name}/tests", self.add_tests),
                ("POST", f"/api/scenarios/{name}/review", self.review),
                ("GET", "/api/job", self.job),
                ("POST", "/api/job", self.start),
                ("POST", "/api/job/stop", self.stop),
                ("GET", "/api/runs", self.runs),
                ("GET", r"/api/runs/([A-Za-z0-9][A-Za-z0-9_-]{0,100})", self.run),
                ("POST", r"/api/runs/([A-Za-z0-9][A-Za-z0-9_-]{0,100})/report", self.report),
                ("GET", "/api/chat", self.chat_state),
                ("POST", "/api/chat", lambda data: self.chat.send(data.get("text", ""), data.get("report", ""), data.get("name", ""))),
                ("POST", "/api/chat/stop", lambda _data: self.chat.stop()),
                ("POST", "/api/chat/new", lambda _data: self.chat.new()),
                ("GET", "/api/settings", self.settings),
                ("POST", "/api/settings", self.change_setting),
                ("POST", "/api/targets", self.add_target),
                ("POST", "/api/targets/([A-Za-z0-9][A-Za-z0-9_-]{0,39})/test", self.test_target),
            ]]

    def handle(self, method: str, path: str, data: dict[str, Any]) -> Any:
        for wanted, pattern, do in self.routes:
            found = pattern.fullmatch(path)
            if found and wanted == method:
                try:
                    return do(data, *found.groups())
                except (JobError, *KNOWN) as exc:
                    raise ApiError(str(exc)) from exc
        raise NotFound("SimTest has no such page")

    def warm_up(self) -> None:
        try:
            self.assistant.tests  # noqa: B018 - loads the library, so that the first page is quick
        except Exception:  # noqa: BLE001 - the first request reports the same problem to the page
            pass

    def _cfg(self) -> dict[str, Any]:
        return load_config(self.root, self.config)

    def _catalog(self) -> dict[str, Any]:
        catalog = load_catalog(self.root)
        if not catalog:
            raise ApiError("The ATT&CK catalog is missing (coverage/attack-techniques.json)")
        return catalog

    # -------------------------------------------------------------- start page and library
    def state(self, _data) -> dict[str, Any]:
        cfg, tests = self._cfg(), self.assistant.tests
        job = self.jobs.current
        return {
            "version": __version__, "system": _local_os(), "max_risk": cfg["runner"]["max_risk"],
            "targets": [{"name": t["name"], "systems": t["systems"]} for t in self.assistant.list_targets()["targets"]],
            "tests": len(tests), "techniques": len({t.technique for t in tests}),
            "platforms": sorted({p for t in tests for p in t.platforms}),
            "tactics": [t for t in TACTIC_ORDER if any(t in x.tactics for x in tests)],
            "job": {"title": job.approval.scenario.data["title"], "active": job.active} if job else None,
        }

    def tests(self, data) -> dict[str, Any]:
        text = _text(data, "text", required=False)
        technique = text.upper() if re.fullmatch(r"(?i)t\d{4}(\.\d{3})?", text) else None
        found = self.assistant.search_tests(
            "" if technique else text, technique, data.get("tactic") or None, data.get("platform") or None,
            data.get("risk") or None, data.get("safe") == "1", 50, _number(data.get("offset", 0), 0, 100000, "offset"))
        found.pop("hint", None)
        return found

    def test(self, _data, test_id: str) -> dict[str, Any]:
        t = self.assistant._find(test_id)
        source = t.data.get("source") or {}
        return {**self.assistant.show_test(test_id), "privilege": t.privilege, "can_chain": self._chain_problem(t),
                "source": "Atomic Red Team, adapted" if source.get("type") == "art" else "Written for SimTest",
                "asks": sc.asks(t)}

    @staticmethod
    def _chain_problem(t: TestCase) -> str:
        """Why a test cannot be a step of a scenario, or nothing."""
        if t.feeds:
            return "It contacts live malicious hosts, which a scenario may not do"
        if not set(t.platforms) & set(SYSTEMS):
            return "It runs against a cloud or container service, not on a machine"
        return ""

    # -------------------------------------------------------------- coverage
    def coverage(self, _data) -> dict[str, Any]:
        catalog, tests = self._catalog(), self.assistant.tests
        counts: dict[str, Counter] = {"All": Counter(t.technique for t in tests)}
        for group, (ours, _) in GROUPS.items():
            counts[group] = Counter(t.technique for t in tests if ours & set(t.platforms))
        rows = []
        for tid, info in sorted(catalog["techniques"].items()):
            groups = [g for g, (_, theirs) in GROUPS.items() if theirs & set(info["platforms"])]
            rows.append({"id": tid, "name": info["display_name"], "tactics": info["tactics"],
                         "tests": {"All": counts["All"][tid], **{g: counts[g][tid] for g in groups}}})
        valid = current_validations(self.root, tests)
        return {"version": catalog.get("attack_version"), "tactics": TACTIC_ORDER, "groups": ["All", *GROUPS],
                "techniques": rows, "tests": len(tests), "validated": sum(1 for t in tests if valid.get(t.id))}

    def layer(self, _data) -> dict[str, Any]:
        return navigator_coverage(self.assistant.tests)

    # -------------------------------------------------------------- scenarios
    def threats(self, data) -> dict[str, Any]:
        text = _text(data, "text", 80, required=False)
        if len(text) < 2:
            return {"threats": [], "total": 0}
        threats, hits = sc.find_threats(self.root, text)
        starts = text.lower()
        hits.sort(key=lambda i: (not threats[i]["name"].lower().startswith(starts), threats[i]["type"] not in ("group", "campaign"),
                                 threats[i]["name"].lower()))
        return {"total": len(hits), "threats": [
            {"id": i, "name": threats[i]["name"], "type": threats[i]["type"], "aliases": threats[i]["aliases"][:4],
             "techniques": len(threats[i]["techniques"]), "software": len(threats[i].get("software") or []),
             "description": plain(threats[i]["description"], 260)} for i in hits[:30]]}

    def _read(self, ref: str) -> sc.Scenario:
        if not (self.root / sc.FOLDER / f"{ref}.yaml").is_file():
            raise NotFound(f"There is no scenario '{ref}'")
        return sc.read(self.root, ref, self.assistant.tests)

    def scenarios(self, _data) -> dict[str, Any]:
        last: dict[str, dict[str, Any]] = {}
        for run in self.runs({})["runs"]:
            if run["scenario"]:
                last.setdefault(run["scenario"], run)
        rows = []
        for path in sc.scenario_files(self.root):
            row = {"id": path.stem, "changed": path.stat().st_mtime, "last": last.get(path.stem)}
            try:
                s = sc.read(self.root, path.stem, self.assistant.tests)
                row.update(title=s.data["title"], platform=s.data["platform"], steps=len(s.steps),
                           counts=Counter(x.match for x in s.steps))
            except sc.ScenarioError as exc:
                row.update(title=path.stem, problem=str(exc))
            rows.append(row)
        return {"scenarios": sorted(rows, key=lambda r: -r["changed"])}

    def _free_id(self, wanted: str) -> str:
        for n in range(1, 1000):
            ref = wanted if n == 1 else f"{wanted[:55].rstrip('-')}-{n}"
            if not (self.root / sc.FOLDER / f"{ref}.yaml").exists():
                return ref
        raise ApiError("Too many scenarios have this name")

    def create(self, data) -> dict[str, Any]:
        platform = data.get("platform")
        if platform not in SYSTEMS:
            raise ApiError("Choose Windows, Linux or macOS")
        tests = self.assistant.tests
        with self._edit:
            if data.get("tests"):
                made = sc.from_tests(self.root, _text(data, "title", 100), platform, self._picked(data["tests"]))
            else:
                picked = _text(data, "threat", 10)
                name = (sc.find_threats(self.root, picked)[0].get(picked) or {}).get("name", picked)
                try:   # a group and its own malware often share a name: then use both, as the command line does
                    wanted = name if sc.resolve_threats(self.root, [name])[1][0] == picked else picked
                except sc.ScenarioError:
                    wanted = picked
                made = sc.build(self.root, tests, [wanted], platform, self._cfg()["runner"]["max_risk"],
                                _number(data.get("steps", sc.DEFAULT_STEPS), 1, 100, "Steps"), data.get("software") is True)
            return self._save_new(made)

    def create_from_report(self, title: str, platform: str, found: list[dict[str, Any]]) -> dict[str, Any]:
        """For the AI chat, which checks the quotes first."""
        with self._edit:
            return self._save_new(sc.from_report(self.root, self.assistant.tests, _text({"title": title}, "title", 100), platform,
                                                 found, self._cfg()["runner"]["max_risk"]))

    def _save_new(self, made: dict[str, Any]) -> dict[str, Any]:
        base = made["id"]
        made["id"] = self._free_id(base)
        if made["id"] != base:
            made["title"] += f" ({made['id'].rsplit('-', 1)[-1]})"
        sc.write(self.root, made, self.assistant.tests)
        return self.scenario({}, made["id"])

    def _picked(self, ids: Any) -> list[TestCase]:
        if not isinstance(ids, list) or not 1 <= len(ids) <= 100 or not all(isinstance(i, str) for i in ids):
            raise ApiError("Pick 1 to 100 tests")
        picked = list({t.id: t for t in map(self.assistant._find, ids)}.values())
        for t in picked:
            if self._chain_problem(t):
                raise ApiError(f"'{t.name}' cannot be a step. {self._chain_problem(t)}")
        return picked

    def add_tests(self, data, ref: str) -> dict[str, Any]:
        with self._edit:
            s = self._read(ref)
            sc.add_tests(self.root, s.data, self._picked(data.get("tests")))
            sc.write(self.root, s.data, self.assistant.tests)
        return self.scenario({}, ref)

    def _step_json(self, x: sc.Step, max_risk: str) -> dict[str, Any]:
        d = x.data
        return {"number": x.number, "technique": x.technique, "match": x.match, "inputs": x.inputs,
                **{k: d.get(k, "") for k in ("name", "tactic", "why", "note", "procedure", "from", "request")},
                "guess": d.get("guess") is True,
                "by_hand": d.get("why", "").startswith("picked by hand"),
                "test": {"id": x.test.id, "name": x.test.name, "risk": x.test.risk,
                         "over_limit": RISK_ORDER[x.test.risk] > RISK_ORDER[max_risk]} if x.test else None}

    def scenario(self, _data, ref: str) -> dict[str, Any]:
        s, max_risk = self._read(ref), self._cfg()["runner"]["max_risk"]
        return {**{k: s.data.get(k, "") for k in ("id", "title", "platform", "description", "source")},
                "left_out": s.data.get("left_out") or [], "max_risk": max_risk,
                "steps": [self._step_json(x, max_risk) for x in s.steps]}

    def step(self, _data, ref: str, number: str) -> dict[str, Any]:
        s, tests, max_risk = self._read(ref), self.assistant.tests, self._cfg()["runner"]["max_risk"]
        if not 1 <= int(number) <= len(s.steps):
            raise NotFound(f"There is no step {number}")
        x = s.steps[int(number) - 1]
        used = {y.test.id for y in s.runnable}
        platform = s.data["platform"]
        others = [{"id": t.id, "name": t.name, "risk": t.risk, "match": label, "why": note or why, "related": ""}
                  for t, label, why, note in sc.candidates(tests, x.technique, platform, x.data.get("procedure", ""),
                                                           sc.named_software(self.root, x.data), max_risk) if t.id not in used]
        if not others and not x.test:
            others = [{"id": t.id, "name": t.name, "risk": t.risk, "match": sc.CLOSE, "related": t.technique,
                       "why": f"a test for {t.technique} {t.display_name}"} for t in sc.suggestions(tests, x, platform, used)]
        return {**self._step_json(x, max_risk), "others": others[:20], "more": max(0, len(others) - 20),
                "detail": self.test({}, x.test.id) if x.test else None,
                "changeable": sc.changeable(x.test) if x.test else {},
                "can_exact": bool(x.test) and x.test.technique == x.technique,
                "can_request": not x.test and x.data.get("why") != sc.OUTSIDE_REASON}

    def edit_step(self, data, ref: str, number: str) -> dict[str, Any]:
        tests, n, action = self.assistant.tests, int(number), data.get("action")
        with self._edit:
            s = self._read(ref)
            # The page may show an older version of the chain, for example after a change in another tab.
            if not 1 <= n <= len(s.steps) or s.steps[n - 1].technique != data.get("technique"):
                raise ApiError("This scenario was changed meanwhile. Reload the page")
            linked = sc.named_software(self.root, s.data["steps"][n - 1])
            if action == "remove":
                sc.remove_step(s.data, n)
            elif action == "test":
                sc.change_step(s.data, n, tests, test=_text(data, "test", 36), accept_related=data.get("related") is True,
                               linked=linked)
            elif action == "gap":
                sc.change_step(s.data, n, tests, gap=True)
            elif action == "sure":   # a person checked the sentence behind the AI's guess
                s.data["steps"][n - 1].pop("guess", None)
            elif action == "request":
                sc.change_step(s.data, n, tests, request=_text(data, "text", 1000))
            elif action == "match" and data.get("match") in (sc.EXACT, sc.CLOSE):
                sc.change_step(s.data, n, tests, match=data["match"])
            elif action == "inputs" and isinstance(data.get("inputs"), dict) and s.steps[n - 1].test:
                default = s.steps[n - 1].test.defaults()
                new = {str(k): str(v) for k, v in data["inputs"].items() if str(v) != default.get(k)}
                sc.change_step(s.data, n, tests, inputs=new or None, reset_inputs=True, linked=linked)
            else:
                raise ApiError("Unknown change")
            sc.write(self.root, s.data, tests)
        return self.scenario({}, ref)

    # -------------------------------------------------------------- running
    def review(self, data, ref: str) -> dict[str, Any]:
        values = data.get("values") or {}
        if not isinstance(values, dict) or not all(isinstance(v, str) for v in values.values()):
            raise ApiError("Values must be text")
        return self.jobs.review(self._read(ref), _text(data, "target", 40), self._cfg(), values)

    def start(self, data) -> dict[str, Any]:
        return self.jobs.start(data.get("approval"), data.get("confirm")).state()

    def job(self, data) -> dict[str, Any]:
        since = _number(data.get("since", 0), 0, 10**9, "since")
        return {"job": self.jobs.current.state(since) if self.jobs.current else None}

    def stop(self, _data) -> dict[str, Any]:
        if self.jobs.current and self.jobs.current.active:
            self.jobs.current.stop()
        return self.job({})

    # -------------------------------------------------------------- results
    def runs(self, _data) -> dict[str, Any]:
        rows = []
        for path in self.assistant._reports(self._cfg())[:100]:
            report = self.assistant._read(path)
            if not report:
                continue
            chain, n = report.get("scenario") or {}, len(report["results"])
            rows.append({**self.assistant._run_summary(report, path.parent.name), "scenario": chain.get("id"),
                         "title": chain.get("title") or report.get("plan_title") or f"{n} test{'' if n == 1 else 's'}",
                         "gaps": sum(1 for x in chain.get("steps") or [] if not x.get("outcome")),
                         "stopped": bool(chain.get("stopped"))})
        return {"runs": rows}

    def _report_path(self, run_id: str) -> Path:
        path = results_root(self.root, self._cfg()) / run_id / "report.json"
        if not RUN_ID.fullmatch(run_id) or not path.is_file():
            raise NotFound(f"There is no finished run '{run_id}'")
        return path

    def run(self, _data, run_id: str) -> dict[str, Any]:
        report = self.assistant._read(self._report_path(run_id))
        if not report:
            raise ApiError("The report of this run is damaged")
        library = {t.id: t for t in self.assistant.tests}
        chain = report.get("scenario") or {}
        by_step = {r.get("step"): r for r in report["results"]}
        pairs = [(x, by_step.get(x["number"])) for x in chain.get("steps") or []] or [
            ({"number": n, "technique": r["technique"], "name": r["technique_name"], "test_name": r["test_name"],
              "tactic": next((t for t in TACTIC_ORDER if t in r["tactics"]), "")}, r) for n, r in enumerate(report["results"], 1)]
        steps = []
        for x, r in pairs:
            r = r or {}
            known = library.get(r.get("test_id"))
            steps.append({
                "number": x["number"], "technique": x["technique"], "name": x.get("name", ""), "tactic": x.get("tactic", ""),
                "test": x.get("test_name"), "match": x.get("match", ""), "outcome": r.get("outcome") or "GAP",
                "reason": r.get("reason") if r else x.get("reason", ""), "cleanup": r.get("cleanup", ""),
                "start": r.get("start"), "end": r.get("end"), "exit_code": r.get("exit_code"),
                "command": (r.get("commands") or {}).get("execute", ""), "stdout": r.get("stdout", ""), "stderr": r.get("stderr", ""),
                "look_for": plain((known.data.get("analyst_notes") or {}).get("triage"), 400) if known else "",
            })
        exists = bool(chain.get("id")) and (self.root / sc.FOLDER / f"{chain['id']}.yaml").is_file()
        return {"run_id": run_id, "title": chain.get("title") or report.get("plan_title") or f"{len(steps)} tests",
                "scenario": chain["id"] if exists else None, "target": report.get("target"), "system": report.get("os"),
                "started": report.get("started"), "finished": report.get("finished"), "stopped": bool(chain.get("stopped")),
                "progress": chain.get("progress", ""), "steps": steps}

    def report(self, _data, run_id: str) -> Path:
        path = self._report_path(run_id)
        html = path.with_name("report.html")
        if not html.is_file():
            write_html(html, read_json(path))
        return html

    # -------------------------------------------------------------- AI chat
    def chat_state(self, data) -> dict[str, Any]:
        return self.chat.state(_number(data["seen"], 0, 10**9, "seen") if data.get("seen") else None)

    # -------------------------------------------------------------- settings
    def settings(self, _data) -> dict[str, Any]:
        cfg = self._cfg()
        targets = [{"name": "local", "about": "No connection needed", "problem": ""}]
        for name, spec in (cfg.get("targets") or {}).items():
            spec = spec if isinstance(spec, dict) else {}
            kind = {"winrm": "Windows over WinRM", "ssh": "Linux or macOS over SSH"}.get(spec.get("transport"), "Unknown connection")
            wanted = [spec.get(k) for k in ("username_env", "password_env") if spec.get(k)]
            missing = [e for e in wanted if not os.environ.get(str(e))]
            key = spec.get("key_file")
            problem = ("Set transport to winrm or ssh" if spec.get("transport") not in TRANSPORT_SYSTEMS else
                       f"Not set: {', '.join(map(str, missing))}" if missing else
                       "Key file not found" if key and not Path(str(key)).expanduser().is_file() else "")
            targets.append({"name": str(name), "about": kind, "problem": problem})
        path = Path(cfg["_path"]) if cfg["_path"] else self._config_path()
        return {"file": str(path.relative_to(self.root) if path.is_relative_to(self.root) else path), "targets": targets,
                "max_risk": cfg["runner"]["max_risk"], "allow_internet": cfg["deps"].get("allow_internet") is True,
                "mirror": str(cfg["deps"].get("mirror") or ""), "share_output": cfg["assistant"].get("share_output") is True,
                "chat": cfg["assistant"].get("chat") is True, "model": str(cfg["assistant"].get("model") or ""),
                "models": [{"id": k, "about": v} for k, v in MODELS.items()]}

    def _config_path(self) -> Path:
        return Path(self.config).expanduser() if self.config else self.root / "config" / "config.yaml"

    def change_setting(self, data) -> dict[str, Any]:
        section, key, fits = OPTIONS.get(str(data.get("name")), ("", "", lambda _v: False))
        if not fits(data.get("value")):
            raise ApiError("This setting cannot have that value")
        with self._edit:
            save_option(self._config_path(), section, key, data["value"])
        return self.settings({})

    def add_target(self, data) -> dict[str, Any]:
        name, kind = _text(data, "name", 40), data.get("transport")
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]*", name) or name.lower() == "local":
            raise ApiError("Use a name of letters, digits and hyphens, other than local")
        if name in (self._cfg().get("targets") or {}):
            raise ApiError(f"There is a target '{name}' already. Change it in the config file")
        host = _text(data, "host", 253)
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.:-]*", host):
            raise ApiError("The address must be a host name or an IP address")
        if kind == "winrm":
            envs = {k: _text(data, k, 80) for k in ("username_env", "password_env")}
            if not all(re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", v) for v in envs.values()):
                raise ApiError("Give the names of environment variables here, never the login itself")
            spec = {"transport": "winrm", "host": host, "port": _number(data.get("port") or 5986, 1, 65535, "Port"), "ssl": True,
                    "cert_validation": True, **envs}
        elif kind == "ssh":
            spec = {"transport": "ssh", "host": host, "port": _number(data.get("port") or 22, 1, 65535, "Port"),
                    "username": _text(data, "username", 64)}
            if _text(data, "key_file", 300, required=False):
                spec["key_file"] = _text(data, "key_file", 300)
        else:
            raise ApiError("Choose WinRM or SSH")
        with self._edit:
            save_option(self._config_path(), "targets", name, spec)
        return self.settings({})

    def test_target(self, _data, name: str) -> dict[str, Any]:
        target = get_target(name, self._cfg())
        try:
            admin = target.is_admin()
            return {"system": target.os, "admin": admin}
        finally:
            target.close()
