"""The web interface: who may use the server, what a person must approve, and how runs, results and settings work."""

from __future__ import annotations

import http.client
import json
import os
import re
import shutil
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest
import yaml

from simtest import cli, scenario as sc
from simtest.assistant import Assistant
from simtest.config import ConfigError, save_option
from simtest.engine import EXECUTED, SKIPPED
from simtest.executors import ExecResult
from simtest.loader import load_all
from simtest.ui import jobs as jobs_module
from simtest.ui import server as ui

STATIC = Path(ui.__file__).parent / "static"


@pytest.fixture(scope="module")
def library(repo_root):
    return load_all(repo_root)


class Client:
    """Sends requests as the page does. Headers can be changed to act as someone else."""

    def __init__(self, server):
        self.server, self.port, self.key = server, server.server_address[1], None

    def raw(self, method, path, body=None, headers=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=20)
        send = {"Content-Type": "application/json", **({ui.HEADER: self.key} if self.key else {}), **(headers or {})}
        conn.request(method, path, body=body if isinstance(body, (str, bytes, type(None))) else json.dumps(body),
                     headers={k: v for k, v in send.items() if v is not None})
        response = conn.getresponse()
        data = response.read()
        conn.close()
        return response.status, data, response.headers

    def call(self, method, path, body=None, status=200):
        code, data, _ = self.raw(method, f"/api/{path}", body)
        assert code == status, data
        return json.loads(data)

    def get(self, path, status=200):
        return self.call("GET", path, status=status)

    def post(self, path, body=None, status=200):
        return self.call("POST", path, body or {}, status)


@pytest.fixture
def workspace(tmp_path, repo_root):
    for name in ("simulations", "coverage", "deps"):
        try:
            (tmp_path / name).symlink_to(repo_root / name, target_is_directory=True)
        except OSError:
            shutil.copytree(repo_root / name, tmp_path / name)
    shutil.copytree(repo_root / "schema", tmp_path / "schema")
    return tmp_path


@pytest.fixture
def server(workspace, library, monkeypatch):
    monkeypatch.setattr(Assistant, "tests", property(lambda self: library))   # loaded once for all tests here
    s = ui.start(workspace, None, 0)
    threading.Thread(target=s.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()
    yield s
    s.shutdown()
    s.server_close()


@pytest.fixture
def page(server):
    client = Client(server)
    code = server.link().split("#code=")[1]
    client.key = json.loads(client.raw("POST", "/api/session", {"code": code})[1])["key"]
    return client


@pytest.fixture
def fake(monkeypatch, fake_target_cls, tmp_path):
    """A macOS target that records commands instead of running them."""
    target = fake_target_cls(tmp_path, "macos", admin=False)
    monkeypatch.setattr(jobs_module, "get_target", lambda name, cfg: target)
    return target


def pick(library, n=3, platform="macos"):
    return [t for t in library if platform in t.platforms and t.risk == "low" and t.privilege == "user" and not t.tools
            and not t.feeds and not sc.asks(t) and not t.data.get("prerequisites")][:n]


def make(page, library, n=3):
    return page.post("scenarios", {"tests": [t.id for t in pick(library, n)], "title": "My chain", "platform": "macos"})


def wait(page, seconds=20):
    end = time.monotonic() + seconds
    while (job := page.get("job")["job"])["active"]:
        assert time.monotonic() < end, job
        time.sleep(0.02)
    return job


# ------------------------------------------------------------------ who may use the server
def test_it_listens_on_this_computer_only(server):
    assert server.server_address[0] == "127.0.0.1"


@pytest.mark.parametrize("key", [None, "", "wrong"])
def test_every_api_address_needs_the_session_key(server, key):
    client = Client(server)
    client.key = key
    for method, pattern, _ in server.api.routes:
        path = re.sub(r"\([^)]*\)+", "a1b2c3d4", pattern.pattern).replace("\\", "")
        assert client.raw(method, path, {} if method == "POST" else None)[0] == 401, path


def test_a_link_works_once_and_a_new_link_replaces_an_unused_one(server):
    client = Client(server)
    old, new = (server.link().split("#code=")[1] for _ in range(2))
    assert client.raw("POST", "/api/session", {"code": old})[0] == 401
    assert client.raw("POST", "/api/session", {"code": new})[0] == 200
    assert client.raw("POST", "/api/session", {"code": new})[0] == 401
    for bad in (None, "", 5, ["x"], {"a": 1}):
        assert client.raw("POST", "/api/session", {"code": bad})[0] == 401


@pytest.mark.parametrize("headers", [
    {"Host": "evil.example"}, {"Host": "evil.example:8710"}, {"Origin": "https://evil.example"}, {"Origin": "null"},
    {"Sec-Fetch-Site": "cross-site"}, {"Sec-Fetch-Site": "same-site"},
])
def test_other_websites_are_refused_even_with_the_key(page, headers):
    assert page.raw("GET", "/api/state", headers=headers)[0] == 403
    assert page.raw("POST", "/api/job/stop", {}, headers=headers)[0] == 403


def test_bad_requests(page):
    assert page.raw("POST", "/api/settings", "{}", {"Content-Type": "text/plain"})[0] == 415
    assert page.raw("POST", "/api/settings", "[1]")[0] == 400
    assert page.raw("POST", "/api/settings", "{oops")[0] == 400
    assert page.raw("POST", "/api/settings", None, {"Content-Length": str(10**9)})[0] == 413
    for path in ("/api/nothing", "/static/../server.py", "/static/%2e%2e/server.py", "/server.py", "/api/runs/..%2f..%2fx"):
        assert page.raw("GET", path)[0] == 404, path


def test_the_page_is_locked_down(page):
    status, body, headers = page.raw("GET", "/")
    policy = headers["Content-Security-Policy"]
    assert status == 200 and b"SimTest" in body
    assert "default-src 'none'" in policy and "frame-ancestors 'none'" in policy and "unsafe" not in policy
    assert headers["X-Content-Type-Options"] == "nosniff" and headers["Cache-Control"] == "no-store"
    assert "Access-Control-Allow-Origin" not in headers and "Python" not in headers["Server"]


def test_the_pages_load_nothing_from_elsewhere_and_never_build_html_from_text():
    for path in STATIC.iterdir():
        text = path.read_text(encoding="utf-8")
        links = set(re.findall(r"https?://[^\s\"'`)]+", text)) - {"http://www.w3.org/2000/svg"}
        assert all(x.startswith("https://attack.mitre.org/") for x in links), (path.name, links)
        assert not re.search(r"innerHTML|outerHTML|insertAdjacentHTML|document\.write|\beval\(|new Function", text), path.name
    html = (STATIC / "index.html").read_text(encoding="utf-8")
    assert not re.search(r"\son\w+=|<script>|style=", html)   # the content policy would block these


def test_the_command_needs_a_terminal(repo_root, monkeypatch, capsys):
    monkeypatch.setattr("sys.stdin.isatty", lambda: False, raising=False)
    assert cli.main(["--root", str(repo_root), "ui"]) == 2
    assert "needs a terminal" in capsys.readouterr().err


def test_a_busy_port(server, workspace):
    busy = server.server_address[1]
    with pytest.raises(ConfigError, match="choose another"):
        ui.start(workspace, None, busy)


# ------------------------------------------------------------------ library and coverage
def test_library_pages(page, library):
    state = page.get("state")
    assert state["tests"] == len(library) and state["job"] is None and state["targets"][0]["name"] == "local"
    found = page.get("tests?text=T1053.005")
    assert found["total_matches"] == sum(t.technique == "T1053.005" for t in library)
    assert page.get("tests?risk=low&platform=linux&safe=1")["total_matches"] == sum(
        t.risk == "low" and "linux" in t.platforms and t.data["safety"]["prod_safe"] for t in library)
    shown = page.get(f"tests/{found['tests'][0]['test_id']}")
    assert shown["execute"]["command"] and shown["cleanup"]
    assert "offset" in page.get("tests?offset=-1", 400)["error"]
    assert page.get("tests/ffffffff", 400)["error"]


def test_coverage_counts_match_the_library(page, library):
    data = page.get("coverage")
    have = {t.technique for t in library}
    assert {x["id"] for x in data["techniques"] if x["tests"]["All"]} == have & {x["id"] for x in data["techniques"]}
    windows = [x for x in data["techniques"] if "Windows" in x["tests"]]
    assert 0 < sum(1 for x in windows if x["tests"]["Windows"]) < len(windows) < len(data["techniques"])
    assert page.get("coverage/layer")["techniques"]


# ------------------------------------------------------------------ scenarios
def test_a_scenario_from_a_threat(page, workspace):
    hit = page.get("threats?text=akira")["threats"][0]
    assert hit["type"] == "group" and hit["techniques"]
    made = page.post("scenarios", {"threat": hit["id"], "platform": "windows", "steps": 10})
    assert made["id"] == "akira-windows" and sum(1 for s in made["steps"] if s["test"]) == 10
    again = page.post("scenarios", {"threat": hit["id"], "platform": "windows", "steps": 5})
    assert again["id"] == "akira-windows-2"   # an existing scenario is never replaced
    assert (workspace / "scenarios" / "akira-windows.yaml").is_file()
    assert {s["id"] for s in page.get("scenarios")["scenarios"]} == {"akira-windows", "akira-windows-2"}
    assert page.post("scenarios", {"threat": "G0000", "platform": "windows"}, 400)["error"]
    assert page.post("scenarios", {"threat": hit["id"], "platform": "aws"}, 400)["error"]


def test_hand_picked_tests_are_placed_by_stage_and_never_called_exact(page, library):
    tests = pick(library, 6)
    made = page.post("scenarios", {"tests": [t.id for t in reversed(tests)], "title": "Mine", "platform": "macos"})
    assert {s["test"]["id"] for s in made["steps"]} == {t.id for t in tests}
    assert all(s["match"] == "close" and s["by_hand"] for s in made["steps"])
    more = next(t for t in pick(library, 12) if t not in tests)
    assert len(page.post("scenarios/mine/tests", {"tests": [more.id]})["steps"]) == 7


def test_tests_that_cannot_be_steps_are_refused(page, library):
    live = next(t for t in library if t.feeds)
    cloud = next(t for t in library if not set(t.platforms) & {"windows", "linux", "macos"})
    for t, why in ((live, "live malicious"), (cloud, "cloud")):
        assert why in page.post("scenarios", {"tests": [t.id], "title": "x", "platform": "linux"}, 400)["error"]
    for bad in (["zz"], [5], "abc", []):
        assert page.post("scenarios", {"tests": bad, "title": "x", "platform": "linux"}, 400)["error"]


def test_steps_can_be_changed_but_not_made_unsafe(page, library):
    t = next(t for t in library if "macos" in t.platforms and "output_file" in sc.changeable(t))
    page.post("scenarios", {"tests": [t.id, *(x.id for x in pick(library, 2))], "title": "Mine", "platform": "macos"})
    step = next(s for s in page.get("scenarios/mine")["steps"] if s["test"]["id"] == t.id)
    at, base = f"scenarios/mine/steps/{step['number']}", {"technique": step["technique"]}
    default = page.get(at)["changeable"]["output_file"]
    new = default.rsplit("/", 1)[0] + "/other-name.txt"
    changed = page.post(at, {**base, "action": "inputs", "inputs": {"output_file": new}})["steps"][step["number"] - 1]
    assert changed["inputs"] == {"output_file": new} and changed["match"] == "close"   # nothing to compare it with
    for bad in ("/tmp/x; id", "/etc/passwd", "$(id)"):
        page.post(at, {**base, "action": "inputs", "inputs": {"output_file": bad}}, 400)
    assert page.get("scenarios/mine")["steps"][step["number"] - 1]["inputs"] == {"output_file": new}   # not half saved
    assert not page.post(at, {**base, "action": "inputs", "inputs": {"output_file": default}})["steps"][step["number"] - 1]["inputs"]
    assert "Reload" in page.post(at, {"technique": "T9999", "action": "remove"}, 400)["error"]
    assert "Unknown" in page.post(at, {**base, "action": "run"}, 400)["error"]
    assert len(page.post(at, {**base, "action": "remove"})["steps"]) == 2


def test_a_step_can_become_a_gap_ask_for_a_test_or_use_another(page, library):
    first = pick(library, 1)[0]
    page.post("scenarios", {"tests": [first.id], "title": "Mine", "platform": "macos"})
    at, base = "scenarios/mine/steps/1", {"technique": first.technique}
    gap = page.post(at, {**base, "action": "gap"})["steps"][0]
    assert gap["match"] == "gap" and not gap["test"]
    back = page.post(at, {**base, "action": "test", "test": first.id})["steps"][0]
    assert back["test"]["id"] == first.id and back["match"] != "gap"
    page.post(at, {**base, "action": "test", "test": "ffffffff"}, 400)


# ------------------------------------------------------------------ approving and running
def test_a_run_needs_a_review_and_the_word_run(page, library, fake):
    ref = make(page, library)["id"]
    review = page.post(f"scenarios/{ref}/review", {"target": "local"})
    assert review["count"] == 3 and dict(review["facts"])["Highest risk"].startswith("Low")
    before = len(fake.commands)
    for body in ({}, {"approval": review["approval"]}, {"approval": review["approval"], "confirm": "run"},
                 {"approval": "made-up", "confirm": "RUN"}, {"approval": None, "confirm": "RUN"}):
        page.post("job", body, 400)
    assert len(fake.commands) == before and page.get("job")["job"] is None
    page.post("job", {"approval": review["approval"], "confirm": "RUN"})
    job = wait(page)
    assert job["phase"] == "done", job
    assert [s["status"] for s in job["steps"]] == [EXECUTED] * 3 and not job["waiting"]
    assert "used or has expired" in page.post("job", {"approval": review["approval"], "confirm": "RUN"}, 400)["error"]


def test_an_approval_covers_what_was_shown(page, library, fake):
    ref = make(page, library)["id"]
    review = page.post(f"scenarios/{ref}/review", {"target": "local"})
    first = page.get(f"scenarios/{ref}")["steps"][0]
    page.post(f"scenarios/{ref}/steps/1", {"technique": first["technique"], "action": "remove"})   # changed afterwards
    page.post("job", {"approval": review["approval"], "confirm": "RUN"})
    assert [s["test"] for s in wait(page)["steps"]][0] == first["test"]["name"]


def test_an_approval_expires_and_a_new_review_replaces_it(page, library, fake, monkeypatch):
    ref = make(page, library)["id"]
    old = page.post(f"scenarios/{ref}/review", {"target": "local"})["approval"]
    new = page.post(f"scenarios/{ref}/review", {"target": "local"})["approval"]
    page.post("job", {"approval": old, "confirm": "RUN"}, 400)
    now = time.monotonic()
    monkeypatch.setattr(jobs_module.time, "monotonic", lambda: now + jobs_module.APPROVAL_SECONDS + 5)
    assert "expired" in page.post("job", {"approval": new, "confirm": "RUN"}, 400)["error"]


def test_nothing_runs_if_the_target_became_another_machine(page, library, fake):
    ref = make(page, library)["id"]
    review = page.post(f"scenarios/{ref}/review", {"target": "local"})
    fake.hostname, before = "OTHER", len(fake.commands)
    page.post("job", {"approval": review["approval"], "confirm": "RUN"})
    job = wait(page)
    assert job["phase"] == "error" and "not the machine you approved" in job["error"] and len(fake.commands) == before


def test_wrong_system_and_risk_limit(page, library, fake, workspace):
    ref = make(page, library)["id"]
    fake.os = "windows"
    assert "is for macOS" in page.post(f"scenarios/{ref}/review", {"target": "local"}, 400)["error"]
    fake.os = "macos"
    risky = next(t for t in library if "macos" in t.platforms and t.risk == "high" and not t.feeds)
    page.post(f"scenarios/{ref}/tests", {"tests": [risky.id]})
    review = page.post(f"scenarios/{ref}/review", {"target": "local"})
    assert review["count"] == 3 and any("above the maximum" in x["why"] for x in review["left_out"])


def test_values_only_a_person_can_give(page, library, fake):
    t = next(t for t in library if "macos" in t.platforms and t.risk == "low" and sc.asks(t) and not t.feeds and not t.tools)
    ref = page.post("scenarios", {"tests": [t.id], "title": "Asks", "platform": "macos"})["id"]
    name = sc.asks(t)[0]
    review = page.post(f"scenarios/{ref}/review", {"target": "local"})
    assert name in [a["name"] for a in review["asks"]]
    assert "No step asks for" in page.post(f"scenarios/{ref}/review", {"target": "local", "values": {"other": "x"}}, 400)["error"]
    for bad in ("two\nlines", "x" * 501):
        page.post(f"scenarios/{ref}/review", {"target": "local", "values": {name: bad}}, 400)
    page.post(f"scenarios/{ref}/review", {"target": "local", "values": {name: "lab-value"}})
    assert "lab-value" not in (page.server.api.root / "scenarios" / f"{ref}.yaml").read_text(encoding="utf-8")


def test_stop_cleans_up_and_skips_the_rest(page, library, fake):
    ref = make(page, library)["id"]
    review = page.post(f"scenarios/{ref}/review", {"target": "local"})
    entered, go_on, plain_run = threading.Event(), threading.Event(), fake.run

    def slow(shell, command, *args, **kwargs):
        entered.set()
        go_on.wait(10)
        return plain_run(shell, command, *args, **kwargs)

    fake.run = slow
    page.post("job", {"approval": review["approval"], "confirm": "RUN"})
    assert entered.wait(10)
    assert "still running" in page.post("job", {"approval": "x", "confirm": "RUN"}, 400)["error"]   # one at a time
    page.post("job/stop")
    go_on.set()
    job = wait(page)
    assert job["phase"] == "done" and job["stopped"]
    assert job["steps"][-1]["status"] == SKIPPED and "not reached" in job["steps"][-1]["reason"]
    assert job["steps"][0]["cleanup"] and not job["waiting"]
    assert page.get(f"runs/{job['run_id']}")["stopped"]


def test_leaving_the_program_waits_for_cleanup(server, page, library, fake, capsys):
    ref = make(page, library)["id"]
    review = page.post(f"scenarios/{ref}/review", {"target": "local"})
    page.post("job", {"approval": review["approval"], "confirm": "RUN"})
    assert ui.finish(server) == 0
    assert not server.api.jobs.current.active and "SimTest has stopped" in capsys.readouterr().out


# ------------------------------------------------------------------ results
def test_results_and_the_report(page, library, fake, workspace):
    fake.results = {"": ExecResult(0, "<img src=x onerror=alert(1)>", "")}
    ref = make(page, library)["id"]
    page.post("job", {"approval": page.post(f"scenarios/{ref}/review", {"target": "local"})["approval"], "confirm": "RUN"})
    run_id = wait(page)["run_id"]
    row = page.get("runs")["runs"][0]
    assert row["run_id"] == run_id and row["scenario"] == ref
    run = page.get(f"runs/{run_id}")
    assert len(run["steps"]) == 3 and run["steps"][0]["command"] and run["steps"][0]["look_for"]
    link = page.post(f"runs/{run_id}/report")["link"]
    status, body, headers = page.raw("GET", link, headers={ui.HEADER: None})
    assert status == 200 and b"<img src=x" not in body   # output from a machine is shown as text
    assert headers["Content-Security-Policy"].startswith("sandbox allow-scripts")
    assert "allow-same-origin" not in headers["Content-Security-Policy"]
    assert page.raw("GET", "/report/guess")[0] == 404
    page.get("runs/nothing-here", 404)


# ------------------------------------------------------------------ settings
CONFIG = """# my lab
targets:
  win10-lab:           # the old one
    transport: winrm
    host: 192.0.2.7
    username_env: SIMTEST_NOT_SET_USER
    password_env: SIMTEST_NOT_SET_PASS

deps:
  mirror: ""           # e.g. \\\\fileserver\\tools
  allow_internet: false  # keep off

runner:
  max_risk: medium     # low | medium | high
"""


def test_settings_keep_the_rest_of_the_file(page, workspace):
    path = workspace / "config" / "config.yaml"
    path.parent.mkdir(exist_ok=True)
    path.write_text(CONFIG, encoding="utf-8")
    seen = page.get("settings")
    assert "192.0.2.7" not in json.dumps(seen)   # addresses stay out of the page
    assert "SIMTEST_NOT_SET_USER" in seen["targets"][1]["problem"]
    page.post("settings", {"name": "max_risk", "value": "low"})
    page.post("settings", {"name": "mirror", "value": "\\\\files\\sim # tools"})
    page.post("settings", {"name": "share_output", "value": True})
    assert page.post("settings", {"name": "allow_internet", "value": True})["allow_internet"] is True
    text = path.read_text(encoding="utf-8")
    want = yaml.safe_load(CONFIG)
    want["runner"]["max_risk"], want["deps"] = "low", {"mirror": "\\\\files\\sim # tools", "allow_internet": True}
    assert yaml.safe_load(text) == {**want, "assistant": {"share_output": True}}
    for comment in re.findall(r"#.*", CONFIG):
        assert comment in text


def test_only_known_settings_and_values(page, workspace):
    for name, value in (("max_risk", "extreme"), ("max_risk", ["low"]), ("allow_internet", "yes"), ("share_output", 1),
                        ("mirror", "a\nb"), ("_path", "x"), ("results_dir", "/etc"), (None, None)):
        page.post("settings", {"name": name, "value": value}, 400)
    assert not (workspace / "config" / "config.yaml").exists()


def test_adding_a_target(page, workspace):
    win = {"name": "win11", "transport": "winrm", "host": "win11.lab.example", "username_env": "LAB_USER", "password_env": "LAB_PASS"}
    page.post("targets", win)
    page.post("targets", {"name": "deb", "transport": "ssh", "host": "192.0.2.9", "port": "2222", "username": "purple", "key_file": "~/.ssh/lab"})
    got = yaml.safe_load((workspace / "config" / "config.yaml").read_text(encoding="utf-8"))["targets"]
    assert got["win11"]["ssl"] and got["win11"]["cert_validation"] and got["win11"]["port"] == 5986
    assert got["deb"] == {"transport": "ssh", "host": "192.0.2.9", "port": 2222, "username": "purple", "key_file": "~/.ssh/lab"}
    assert {t["name"] for t in page.get("state")["targets"]} == {"local", "win11", "deb"}
    for change in ({}, {"name": "local"}, {"name": "a b"}, {"name": "x", "host": "-oProxyCommand=id"}, {"name": "x", "host": "a b"},
                   {"name": "x", "password_env": "my secret!"}, {"name": "x", "port": 99999}, {"name": "x", "transport": "telnet"}):
        page.post("targets", {**win, **change}, 400)


@pytest.mark.parametrize("text", ["runner: {max_risk: medium, parallel: 1}\n", "runner:\n  <<: *x\n", "- a list\n", "a: [\n"])
def test_a_file_that_cannot_be_edited_safely_is_left_alone(tmp_path, text):
    path = tmp_path / "config.yaml"
    path.write_text(text, encoding="utf-8")
    with pytest.raises(ConfigError, match="by hand"):
        save_option(path, "runner", "max_risk", "low")
    assert path.read_text(encoding="utf-8") == text and [p.name for p in tmp_path.iterdir()] == ["config.yaml"]


@pytest.mark.parametrize("text", ["", "runner:\n", "runner: {}\n", "runner:   # note\n    max_risk: 'high'   # was high\n",
                                  "other: 1", "runner:\n  # max_risk: high\n  x: 1\n", "runner:\n  max_risk: high\nz:\n  max_risk: high\n"])
def test_setting_one_option_in_many_shapes_of_file(tmp_path, text):
    path = tmp_path / "config.yaml"
    path.write_text(text, encoding="utf-8")
    save_option(path, "runner", "max_risk", "low")
    before, after = yaml.safe_load(text) or {}, yaml.safe_load(path.read_text(encoding="utf-8"))
    assert after == {**before, "runner": {**(before.get("runner") or {}), "max_risk": "low"}}
    assert text.count("#") == path.read_text(encoding="utf-8").count("#")


def test_no_input_is_not_a_terminal(repo_root):
    """With nobody to type RUN, the page must not open. On Windows, NUL looks like a terminal to isatty()."""
    r = subprocess.run([sys.executable, "-m", "simtest.cli", "ui", "--no-browser"], cwd=repo_root, stdin=subprocess.DEVNULL,
                       env={**os.environ, "PYTHONPATH": str(repo_root / "runner")}, capture_output=True, text=True, timeout=60)
    assert r.returncode == 2 and "needs a terminal" in r.stderr and "#code=" not in r.stdout
