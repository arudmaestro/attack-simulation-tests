"""Scenarios: MITRE threat data, matching and labels, the file format's limits, chained runs and reports."""

from __future__ import annotations

import copy
import json
import shutil
import sys

import pytest

from simtest import cli, scenario as sc
from simtest.coverage import load_catalog, load_threats, parse_threats
from simtest.engine import EXECUTED, FAILED, PREVENTED, SKIPPED, RunOptions, Runner
from simtest.executors import ExecResult
from simtest.htmlreport import render_html, skip_category
from simtest.loader import RISK_ORDER, TestCase, load_all


@pytest.fixture(scope="module")
def library(repo_root):
    return load_all(repo_root)


@pytest.fixture(scope="module")
def known(repo_root):
    return load_catalog(repo_root)["techniques"]


@pytest.fixture(scope="module")
def akira(repo_root, library):
    return sc.build(repo_root, library, ["Akira"])


@pytest.fixture
def workspace(tmp_path, repo_root):
    """A copy that scenarios can be written to. The library itself is linked, because it is only read."""
    for name in ("simulations", "coverage", "deps"):
        try:
            (tmp_path / name).symlink_to(repo_root / name, target_is_directory=True)
        except OSError:
            shutil.copytree(repo_root / name, tmp_path / name)
    shutil.copytree(repo_root / "schema", tmp_path / "schema")
    return tmp_path


# ------------------------------------------------------------------ threat data
def _link(kind, tid):
    return {"external_references": [{"source_name": "mitre-attack", "external_id": tid}], "id": f"{kind}--{tid}"}


def _bundle():
    return {"objects": [
        {"type": "x-mitre-collection", "id": "c", "x_mitre_version": "20.1"},
        {"type": "attack-pattern", "name": "Domain Trust Discovery", **_link("attack-pattern", "T1482"),
         "kill_chain_phases": [{"kill_chain_name": "mitre-attack", "phase_name": "discovery"}]},
        {"type": "intrusion-set", "name": "Example", "aliases": ["Example", "Other"], **_link("intrusion-set", "G9999"),
         "description": "[Example](https://attack.mitre.org/groups/G9999) steals.(Citation: X) It has more text."},
        {"type": "tool", "name": "Nltest", **_link("tool", "S0359")},
        {"type": "malware", "name": "Gone", "revoked": True, **_link("malware", "S0001")},
        {"type": "relationship", "id": "r1", "relationship_type": "uses", "source_ref": "intrusion-set--G9999",
         "target_ref": "attack-pattern--T1482",
         "description": "Example ran <code>nltest\n/dclist</code> with [Nltest](https://attack.mitre.org/software/S0359).(Citation: Y (Z))"},
        {"type": "relationship", "id": "r2", "relationship_type": "uses", "source_ref": "intrusion-set--G9999",
         "target_ref": "tool--S0359"},
        {"type": "relationship", "id": "r3", "relationship_type": "uses", "source_ref": "intrusion-set--G9999",
         "target_ref": "malware--S0001"},
    ]}


def test_threats_are_read_from_mitres_bundle():
    threats = parse_threats(_bundle())["threats"]
    assert set(threats) == {"G9999", "S0359"}   # revoked entries are left out
    g = threats["G9999"]
    assert g["type"] == "group" and g["aliases"] == ["Other"] and g["software"] == ["S0359"]
    assert g["description"] == "Example steals."
    assert g["techniques"]["T1482"].startswith("Example ran `nltest /dclist` with Nltest.")
    assert g["named_tools"] == {"T1482": ["S0359"]}


def test_the_catalog_matches_the_technique_list(repo_root, known):
    catalog = load_threats(repo_root)
    assert catalog["attack_version"] == load_catalog(repo_root)["attack_version"]
    assert len(catalog["threats"]) > 1000
    assert {t for x in catalog["threats"].values() for t in x["techniques"]} <= set(known)


def test_names_aliases_and_ids_find_a_threat(repo_root):
    assert sc.resolve_threats(repo_root, ["G1024"])[1] == ["G1024"]
    assert sc.resolve_threats(repo_root, ["gold sahara"])[1] == ["G1024"]
    # The group and its own malware share a name: both are used.
    assert sc.resolve_threats(repo_root, ["Akira"])[1] == ["G1024", "S1129"]


@pytest.mark.parametrize("text, says", [("lockbit", "could be any of these"), ("akirra", "Did you mean Akira"),
                                        ("zzqqxx", "no group, campaign or software")])
def test_unclear_names_are_explained(repo_root, text, says):
    with pytest.raises(sc.ScenarioError, match=says):
        sc.resolve_threats(repo_root, [text])


# ------------------------------------------------------------------ building and labels
def test_a_built_scenario_is_valid_and_hides_nothing(repo_root, library, known, akira):
    assert sc.problems(akira, repo_root, {t.id: t for t in library}, known) == []
    threats = load_threats(repo_root)["threats"]
    wanted = set(threats["G1024"]["techniques"]) | set(threats["S1129"]["techniques"])
    listed = {s["technique"] for s in akira["steps"]} | {x["technique"] for x in akira.get("left_out", [])}
    assert listed == wanted
    order = [sc.TACTIC_ORDER.index(s["tactic"]) for s in akira["steps"]]
    assert order == sorted(order)


def test_every_technique_is_a_step_or_listed_when_there_are_too_many(repo_root, library):
    data = sc.build(repo_root, library, ["G0016"], max_steps=5)
    listed = {s["technique"] for s in data["steps"]} | {x["technique"] for x in data["left_out"]}
    assert listed == set(load_threats(repo_root)["threats"]["G0016"]["techniques"])
    assert sum(1 for s in data["steps"] if s["match"] != "gap") == 5
    assert all(s["why"] for s in data["steps"]) and all(x["reason"] for x in data["left_out"])


def test_labels_follow_the_source_text(akira):
    steps = {s["technique"]: s for s in akira["steps"]}
    assert steps["T1482"]["match"] == "exact" and "nltest" in steps["T1482"]["why"].lower()
    assert steps["T1567.002"]["match"] == "exact" and "rclone" in steps["T1567.002"]["why"].lower()
    assert steps["T1021.001"]["match"] == "close"          # "has used RDP": nothing to compare with
    assert steps["T1213.002"]["match"] == "gap" and "test" not in steps["T1213.002"]
    # MITRE names only the parent technique: a sub-technique's test is never exact.
    assert steps["T1558"]["match"] == "close" and "the source names T1558" in steps["T1558"]["why"]


@pytest.mark.parametrize("threat, platform", [("G0010", "windows"), ("G0032", "linux"), ("G0096", "macos")])
def test_exact_labels_always_have_evidence(repo_root, library, known, threat, platform):
    data = sc.build(repo_root, library, [threat], platform, "high", 100)
    by_id = {t.id: t for t in library}
    assert sc.problems(data, repo_root, by_id, known) == []
    for s in data["steps"]:
        if s["match"] == "exact":
            assert s["why"].startswith(("both run: ", "both use "))
            assert by_id[s["test"]].technique == s["technique"]
        if s["match"] != "gap":
            assert platform in by_id[s["test"]].platforms and not by_id[s["test"]].feeds


def make_test(name="t", command="echo hi", technique="T1482", **data):
    base = {"id": "00000000-0000-4000-8000-000000000001", "name": name, "description": "d", "platforms": ["linux"],
            "privilege": "user", "safety": {"risk": "low", "prod_safe": True, "destructive": False,
                                            "av_trigger_likely": False, "network_activity": "none"},
            "execute": {"shell": "sh", "command": command}, "cleanup": {"command": "true", "verify": "true"}}
    return TestCase(technique, "Name", ["discovery"], None, {**base, **data})


@pytest.mark.parametrize("procedure, command, label", [
    ("used `net group \"Domain Admins\" /domain`", 'net group "domain admins" /domain', "exact"),
    ("used `net group /domain`", "net localgroup administrators", "close"),            # same tool, other command
    ("used PowerShell to do it", "powershell -c x", "close"),                          # an interpreter proves nothing
    ("set `HKCU\\Software\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon`",
     'reg add "HKEY_CURRENT_USER\\Software\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon" /v Shell', "exact"),
    ("ran `Invoke-Kerberoast`", "Invoke-Kerberoast -OutputFormat hashcat", "exact"),
    ("used WinRAR to pack data", "rar a -hp x.rar", "exact"),
    ("used WinRAR to pack data", "tar czf library.tgz", "close"),
])
def test_what_counts_as_the_same_procedure(procedure, command, label):
    t = make_test(command=command)
    assert sc.compare(t, sc.clues(procedure, []), [t, make_test(command="other")])[0] == label


def test_a_tool_that_every_test_uses_is_not_evidence():
    a, b = make_test(command="nltest /dclist"), make_test(command="nltest /domain_trusts")
    assert sc.compare(a, sc.clues("used nltest", ["Nltest"]), [a, b])[0] == "close"


def test_tests_above_the_risk_limit_are_only_used_when_nothing_else_fits(repo_root, library):
    data = sc.build(repo_root, library, ["Akira"], max_risk="low")
    by_id = {t.id: t for t in library}
    for s in data["steps"]:
        if s["match"] == "gap" or by_id[s["test"]].risk == "low":
            continue
        assert "runs only with --max-risk" in s["note"]
        assert not [t for t in library if t.technique == by_id[s["test"]].technique and t.risk == "low" and "windows" in t.platforms
                    and not t.feeds and t.id not in {x.get("test") for x in data["steps"]} and sc._ready(t)[0] < 2]


# ------------------------------------------------------------------ what a file may not do
def _input_test(default, kind="string", name="output_file"):
    return make_test(input_arguments={name: {"description": "d", "type": kind, "default": default}})


@pytest.mark.parametrize("name, kind, default, value", [
    ("output_file", "path", "/tmp/simtest-x.txt", "/tmp/cache.txt"),
    ("task_name", "string", "SimTest-Persistence", "GoogleUpdateTask"),
    ("dump_file", "path", "%TEMP%\\simtest.dmp", "%TEMP%\\memory.bin"),
    ("seconds", "integer", 15, 30),
])
def test_names_and_numbers_can_change(name, kind, default, value):
    assert sc.input_problem(_input_test(default, kind, name), name, value) is None


@pytest.mark.parametrize("name, kind, default, value", [
    ("confirm_domain_change", "string", "no", "yes"),
    ("command", "string", "simtest", "whoami"),
    ("password", "string", "simtest", "x"),
    ("remote_host", "string", "simtest", "dc01"),
    ("username", "string", "simtest", "admin"),
    ("url", "url", "http://127.0.0.1/simtest", "http://evil.test/"),
    ("c2_name", "string", "", "x"),
    ("history_path", "path", "$HOME/.bash_history", "$HOME/.ssh"),        # was there before the test
    ("service_name", "string", "Spooler", "WinDefend"),
    ("work_folder", "path", "/tmp/simtest", "/"),
    ("output_file", "path", "/tmp/simtest-x.txt", "/etc/passwd"),         # another folder
    ("output_file", "path", "/tmp/simtest-x.txt", "/tmp/../etc"),
    ("output_file", "path", "/tmp/simtest-x.txt", "/tmp/"),
    ("output_file", "path", "/tmp/simtest-x.txt", "/tmp/.."),
    ("output_file", "path", "/tmp/simtest-x.txt", "/tmp/*"),
    ("output_file", "path", "/tmp/simtest-x.txt", "/tmp/$HOME"),
    ("output_file", "path", "/tmp/simtest-x.txt", "/tmp/a;id"),
    ("output_file", "path", "/tmp/simtest-x.txt", "/tmp/$(id)"),
    ("output_file", "path", "/tmp/simtest-x.txt", '/tmp/a" -o "b'),
    ("output_file", "path", "/tmp/simtest-x.txt", "/tmp/a\nid"),
    ("task_name", "string", "SimTest-Task", "..\\x"),
    ("seconds", "integer", 15, "15; id"),
    ("unknown", "string", "simtest", "x"),
])
def test_commands_systems_logins_and_other_paths_cannot(name, kind, default, value):
    t = _input_test(default, kind, name if name != "unknown" else "other")
    assert sc.input_problem(t, name, value)


def test_no_library_input_lets_a_scenario_set_a_confirmation_or_login(library):
    names = {k for t in library for k in sc.changeable(t)}
    assert names
    assert not [n for n in names if any(w in n.lower() for w in ("confirm", "pass", "user", "host", "command", "url", "exe"))]


def _edit(data, number, **changes):
    data = copy.deepcopy(data)
    step = data["steps"][number]
    for k, v in changes.items():
        if v is None:
            step.pop(k, None)
        else:
            step[k] = v
    return data


@pytest.mark.parametrize("changes, says", [
    ({"command": "whoami"}, "Additional properties"),
    ({"test": "00000000-0000-4000-8000-000000000000"}, "a draft cannot run"),
    ({"match": "gap"}, "a gap has no test"),
    ({"match": "adjusted"}, "'adjusted' needs inputs"),
    ({"technique": "T9999"}, "not a technique"),
    ({"technique": "T1003.001"}, "accept_related"),
    ({"needs": ["T1486"]}, "not an earlier step"),
])
def test_a_wrong_file_is_refused(repo_root, library, known, akira, changes, says):
    i = next(i for i, s in enumerate(akira["steps"]) if s["technique"] == "T1482")
    wrong = sc.problems(_edit(akira, i, **changes), repo_root, {t.id: t for t in library}, known)
    assert any(says in w for w in wrong), wrong


def test_live_hosts_wrong_platform_and_duplicates_are_refused(repo_root, library, known, akira):
    by_id = {t.id: t for t in library}
    i, j = [i for i, s in enumerate(akira["steps"]) if s["match"] != "gap"][:2]
    live = next(t for t in library if t.feeds and "windows" in t.platforms)
    mac = next(t for t in library if t.platforms == ["macos"])
    for test, says in ((live, "live malicious hosts"), (mac, "not windows"), (by_id[akira["steps"][i]["test"]], "same test")):
        data = _edit(akira, j, test=test.id, technique=test.technique, match="close")
        assert any(says in w for w in sc.problems(data, repo_root, by_id, known))


# ------------------------------------------------------------------ editing and requests
def test_a_related_test_needs_a_persons_yes_and_is_never_exact(repo_root, library, known, akira):
    data = copy.deepcopy(akira)
    n = next(i for i, s in enumerate(data["steps"], 1) if s["technique"] == "T1213.002")
    other = next(t for t in library if t.technique.startswith("T1213.") and "windows" in t.platforms)
    with pytest.raises(sc.ScenarioError, match="accept-related"):
        sc.change_step(data, n, library, test=other.id)
    step = sc.change_step(data, n, library, test=other.id, accept_related=True)
    assert step["match"] == "close" and step["accept_related"] is True
    step["match"] = "exact"
    assert sc.problems(data, repo_root, {t.id: t for t in library}, known)


def test_changed_values_turn_exact_into_adjusted(library, akira):
    data = copy.deepcopy(akira)
    n, t = next((i, t) for i, s in enumerate(data["steps"], 1) for t in library
                if "windows" in t.platforms and sc.changeable(t) and t.technique == s["technique"])
    sc.change_step(data, n, library, test=t.id)
    sc.change_step(data, n, library, match="exact")
    name, default = next(iter(sc.changeable(t).items()))
    step = sc.change_step(data, n, library, inputs={name: default})
    assert step["match"] == "adjusted"
    # Back to the defaults: labelled by the evidence again, not by what someone once set.
    assert sc.change_step(data, n, library, reset_inputs=True)["match"] == \
        sc.label(step, t, library, "windows", [])[0] and "inputs" not in step


def test_a_test_chosen_by_hand_gets_the_label_the_list_shows(repo_root, library, akira):
    data = copy.deepcopy(akira)
    n, step = next((i, s) for i, s in enumerate(data["steps"], 1) if s["technique"] == "T1219")
    linked = sc.named_software(repo_root, step)
    rows = sc.candidates(library, "T1219", "windows", step["procedure"], linked, "high")
    assert {label for _, label, _, _ in rows} == {"exact", "close"}
    for t, label, _, _ in rows:
        changed = sc.change_step(data, n, library, test=t.id, linked=linked)
        assert changed["match"] == label and changed["why"].startswith("chosen by the user"), t.name


def test_requests_put_what_most_scenarios_need_first(library):
    def make(sid, *steps):
        return sc.Scenario({"id": sid, "platform": "windows"}, [sc.Step(i, s) for i, s in enumerate(steps, 1)])
    rows = sc.requests([
        make("a", {"technique": "T1657", "match": "gap", "why": "no test", "procedure": "asks for money"},
             {"technique": "T1583", "match": "gap", "why": sc.OUTSIDE_REASON}),
        make("b", {"technique": "T1657", "match": "gap", "why": "no test"},
             {"technique": "T1486", "match": "close", "request": "encrypt with ChaCha20"}),
    ], library)
    assert [r["technique"] for r in rows] == ["T1657", "T1486"]     # and never what happens outside the network
    assert rows[1]["asked"] == ["encrypt with ChaCha20"] and rows[1]["tests_now"] > 0


# ------------------------------------------------------------------ running a chain
class FakeTarget:
    """Records commands. A command that is a key of `raises` raises; one in `fails` exits 1."""

    name, hostname, os, tools_dir = "fake", "fake", "linux", "/tools"

    def __init__(self, raises=None, out=None):
        self.ran, self.raises, self.out = [], raises or {}, out or {}

    def run(self, shell, command, timeout=0, env=None, elevate=False):
        self.ran.append(command)
        if self.raises.get(command):
            raise self.raises[command].pop(0) if isinstance(self.raises[command], list) else self.raises[command]
        return ExecResult(0, self.out.get(command, ""), "")

    def is_admin(self):
        return True

    def join(self, *parts):
        return "/".join(parts)

    def describe(self):
        return "fake"


def _chain_test(n, **data):
    cleanup = {"command": f"clean{n}", "verify": f"check{n}", **data.pop("cleanup", {})}
    return make_test(f"test{n}", f"do{n}", id=f"0000000{n}-0000-4000-8000-000000000001", cleanup=cleanup, **data)


def _run(target, tests, inputs=None, **opts):
    log = []
    runner = Runner(target, None, RunOptions("simtest-x", **opts), log.append)
    return (*runner.run_chain([(i, t, (inputs or {}).get(i, {})) for i, t in enumerate(tests, 1)]), "\n".join(log))


def test_cleanup_waits_for_the_last_step_and_runs_in_reverse():
    target = FakeTarget()
    results, stopped, _ = _run(target, [_chain_test(1), _chain_test(2), _chain_test(3)])
    assert target.ran == ["do1", "do2", "do3", "clean3", "check3", "clean2", "check2", "clean1", "check1"]
    assert [r["cleanup"] for r in results] == ["verified"] * 3 and not stopped
    assert [r["step"] for r in results] == [1, 2, 3]


def test_a_test_that_must_be_undone_at_once_never_waits():
    target = FakeTarget()
    _run(target, [_chain_test(1), _chain_test(2, cleanup={"immediate": True}), _chain_test(3)])
    assert target.ran == ["do1", "do2", "clean2", "check2", "do3", "clean3", "check3", "clean1", "check1"]


def test_every_scheduled_shutdown_is_undone_at_once(library):
    timed = [t for t in library if t.technique == "T1529" and "scheduled" in t.name.lower()]
    assert len(timed) == 4 and all(t.data["cleanup"].get("immediate") for t in timed)


def test_ctrl_c_cleans_up_what_ran_including_the_interrupted_step():
    target = FakeTarget(raises={"do2": KeyboardInterrupt()})
    results, stopped, log = _run(target, [_chain_test(1), _chain_test(2), _chain_test(3)])
    assert "may not have stopped" in log      # on a remote target, only the connection was interrupted
    assert stopped and target.ran == ["do1", "do2", "clean2", "check2", "clean1", "check1"]
    assert [r["outcome"] for r in results] == [EXECUTED, FAILED, SKIPPED]
    assert results[2]["reason"].startswith("not reached") and skip_category(results[2]["reason"])[0] == "Chain stopped early"


def test_a_crash_does_not_leave_earlier_steps_behind():
    target = FakeTarget(raises={"do2": RuntimeError("connection lost"), "clean3": OSError("gone")})
    results, stopped, _ = _run(target, [_chain_test(1), _chain_test(2), _chain_test(3)])
    assert not stopped and [r["outcome"] for r in results] == [EXECUTED, FAILED, EXECUTED]
    assert "connection lost" in results[1]["reason"]
    assert results[2]["cleanup"].startswith("failed (gone") and results[0]["cleanup"] == "verified"


def test_cleanup_needs_a_second_ctrl_c_to_stop():
    once = FakeTarget(raises={"clean2": [KeyboardInterrupt()]})
    results, _, log = _run(once, [_chain_test(1), _chain_test(2)])
    assert [r["cleanup"] for r in results] == ["verified", "verified"] and "Press Ctrl-C again" in log
    twice = FakeTarget(raises={"clean2": [KeyboardInterrupt(), KeyboardInterrupt()]})
    results, _, _ = _run(twice, [_chain_test(1), _chain_test(2)])
    assert all(r["cleanup"].startswith("VERIFY FAILED") for r in results)


def test_values_change_for_one_step_only():
    spec = {"input_arguments": {"seconds": {"description": "d", "type": "integer", "default": 5}}}
    a = _chain_test(1, **spec, execute={"shell": "sh", "command": "wait #{seconds}"})
    b = _chain_test(2, **spec, execute={"shell": "sh", "command": "wait #{seconds}"})
    target = FakeTarget()
    _run(target, [a, b], inputs={1: {"seconds": "9"}})
    assert target.ran[:2] == ["wait 9", "wait 5"]


def test_a_normal_run_still_cleans_up_after_each_test():
    target = FakeTarget()
    runner = Runner(target, None, RunOptions("simtest-x"), lambda _: None)
    runner.run_all([_chain_test(1), _chain_test(2)])
    assert target.ran == ["do1", "clean1", "check1", "do2", "clean2", "check2"]


# ------------------------------------------------------------------ results
def _steps(*outcomes):
    return [{"number": i, "technique": "T1000", "name": "n", "outcome": o} for i, o in enumerate(outcomes, 1)]


def test_how_far_the_attack_got():
    text = sc.progress(_steps(EXECUTED, None, PREVENTED, EXECUTED, FAILED, SKIPPED))
    assert "2 of the 4 steps that ran got through" in text and "first block was at step 3" in text
    assert "1 later step(s) still got through" in text and "not proof of a block" in text and "2 did not run" in text
    assert "Nothing was blocked" in sc.progress(_steps(EXECUTED))
    assert "says nothing about your defences" in sc.progress(_steps(None, SKIPPED))


def test_a_step_that_builds_on_a_gap_is_announced(akira):
    data = {"id": "x", "platform": "linux"}
    s = sc.Scenario(data, [sc.Step(1, {"technique": "T1078", "match": "gap"}),
                           sc.Step(2, {"technique": "T1021", "match": "close", "needs": ["T1078"]}, make_test()),
                           sc.Step(3, {"technique": "T1486", "match": "close", "needs": ["T1021"]}, make_test())])
    assert len(sc.warnings(s, {})) == 1 and len(sc.warnings(s, {2: "risk"})) == 1


def test_the_report_shows_the_chain_and_escapes_it():
    s = sc.Scenario({"id": "x", "title": "<b>T</b>", "platform": "linux", "source": "s",
                     "left_out": [{"technique": "T1005", "name": "n", "reason": "<i>r</i>"}]},
                    [sc.Step(1, {"technique": "T1078", "match": "gap", "why": "no test"}),
                     sc.Step(2, {"technique": "T1021", "match": "adjusted", "procedure": "<script>1</script>",
                                 "inputs": {"file": "<x>"}}, _chain_test(1))])
    result = {**Runner(FakeTarget(), None, RunOptions("r"))._base_result(s.steps[1].test), "outcome": EXECUTED, "step": 2}
    page = render_html({"run_id": "r", "results": [result], "scenario": sc.report_part(s, [result])})
    assert "Attack chain: &lt;b&gt;T&lt;/b&gt;" in page and ">GAP<" in page and "Adjusted" in page
    assert "<script>1" not in page and "<x>" not in page and "<i>r" not in page


# ------------------------------------------------------------------ commands
def _cli(root, *argv):
    return cli.main(["--root", str(root), *argv])


def test_create_show_edit_and_list(workspace, capsys):
    assert _cli(workspace, "scenario", "create", "Akira", "--steps", "6") == 0
    path = workspace / "scenarios" / "akira-windows.yaml"
    assert path.is_file()
    assert _cli(workspace, "scenario", "create", "Akira") == 2 and "--force" in capsys.readouterr().err
    assert _cli(workspace, "scenario", "show", "akira-windows") == 0
    assert "Not in the chain" in capsys.readouterr().out
    assert _cli(workspace, "scenario", "edit", "akira-windows", "1", "--gap", "--request", "Sign in to a lab VPN") == 0
    assert _cli(workspace, "scenario", "requests") == 0
    assert "Sign in to a lab VPN" in capsys.readouterr().out
    before = path.read_text(encoding="utf-8")
    assert _cli(workspace, "scenario", "edit", "akira-windows", "2", "--input", "password=x") == 2
    assert path.read_text(encoding="utf-8") == before                # a refused change is not saved
    path.write_text(before + "\ncommand: whoami\n", encoding="utf-8")
    assert _cli(workspace, "scenario", "list") == 1 and _cli(workspace, "validate") == 1


@pytest.mark.parametrize("ref", ["../config/config", "A", "nothing-here", "/etc/passwd"])
def test_only_files_in_the_scenarios_folder_are_read(workspace, library, ref):
    with pytest.raises(sc.ScenarioError):
        sc.read(workspace, ref, library)


def test_a_run_needs_a_terminal_and_the_word_run(workspace, monkeypatch, capsys, library):
    from simtest.executors.local import _local_os

    here = _local_os()
    t = next(t for t in library if here in t.platforms and t.risk == "low" and t.privilege == "user" and not t.dependencies
             and not t.feeds and t.data["execute"]["shell"] != "manual")
    (workspace / "scenarios").mkdir()
    (workspace / "scenarios" / "one.yaml").write_text(json.dumps({
        "id": "one", "title": "One step", "platform": here, "steps": [{"technique": t.technique, "match": "close", "test": t.id}]}),
        encoding="utf-8")
    monkeypatch.setattr(Runner, "run_chain", lambda *a: pytest.fail("ran without RUN"))
    monkeypatch.setattr(sys.stdin, "isatty", lambda: False, raising=False)
    assert _cli(workspace, "scenario", "run", "one") == 2
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True, raising=False)
    for answer in ("", "run", "yes"):
        monkeypatch.setattr("builtins.input", lambda _prompt, a=answer: a)
        assert _cli(workspace, "scenario", "run", "one") == 1
    assert "Cancelled" in capsys.readouterr().out
    with pytest.raises(SystemExit):      # there is no way to skip the question
        _cli(workspace, "scenario", "run", "one", "-y")


# ------------------------------------------------------------------ reports
@pytest.mark.parametrize("sentence, commands, strings", [
    ("They ran vssadmin.exe delete shadows /all /quiet.", [["vssadmin", "delete", "shadows", "/all", "/quiet"]], []),
    ("The operators ran net user /domain to list accounts", [["net", "user", "/domain"]], []),
    ("The net effect was a loss of data at the page level", [], []),
    ("Defender was turned off with Set-MpPreference.", [], ["Set-MpPreference"]),
    (r"A value was added under HKCU\Software\Microsoft\Windows\CurrentVersion\Run.", [],
     [r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run"]),
    (r"They changed HKLM\Software\Microsoft\Windows NT\CurrentVersion\Winlogon", [], []),
])
def test_commands_in_a_plain_sentence(sentence, commands, strings):
    found = sc.clues(sentence, [])
    assert found.commands == commands and found.strings == strings


def test_tools_in_a_plain_sentence(repo_root):
    assert set(sc.tools_in(repo_root, "They used AdFind, then Rclone and mimikatz.exe.")) >= {"AdFind", "Rclone", "Mimikatz"}
    assert sc.tools_in(repo_root, "At first the net page did not expand.") == []


def test_a_report_with_old_technique_ids(repo_root, library):
    found = [{"technique": "T1562.001", "quote": "Defender was turned off with Set-MpPreference.", "guess": False}]
    made = sc.from_report(repo_root, library, "Old IDs", "windows", found)
    # The test that does exactly this is above the default risk limit, so it is only pointed out.
    assert [x["technique"] for x in made["steps"]] == ["T1685"] and made["steps"][0]["match"] == "close"
    assert "a closer test exists" in made["steps"][0]["note"]
    assert sc.from_report(repo_root, library, "Old IDs", "windows", found, max_risk="high")["steps"][0]["match"] == "exact"
    assert sc.problems(made, repo_root, {t.id: t for t in library}, sc.load_catalog(repo_root)["techniques"]) == []


# ------------------------------------------------------------------ scenarios from a report
def _report(repo_root, library, *found, **more):
    return sc.from_report(repo_root, library, "A report", "windows",
                          [{"technique": t, "quote": q, "guess": False} for t, q in found], **more)


def test_a_report_scenario_keeps_the_attackers_order(repo_root, library):
    order = ["T1190", "T1033", "T1053.005", "T1489", "T1486", "T1685.005", "T1070.004"]
    made = _report(repo_root, library, *[(t, f"The report describes this behaviour as number {n}.") for n, t in enumerate(order)])
    # By tactic, the logs would be cleared and the files deleted before anything is encrypted.
    assert [s["technique"] for s in made["steps"]] == order


def test_a_parent_technique_with_its_own_sentence_stays(repo_root, library):
    logs = ("T1685.005", "The event logs were cleared.")
    made = _report(repo_root, library, ("T1685", "A Defender exclusion was added for the miner's folder."), logs, max_risk="high")
    assert [s["technique"] for s in made["steps"]] == ["T1685", "T1685.005"] and "left_out" not in made
    assert "exclusion" in made["steps"][0]["test_name"]
    # The same sentence twice is one behaviour, so the more specific technique is enough.
    made = _report(repo_root, library, ("T1685", logs[1]), logs)
    assert [s["technique"] for s in made["steps"]] == ["T1685.005"]
    assert made["left_out"][0]["reason"] == "covered by the step for T1685.005"


def test_specific_techniques_come_first_when_space_is_short(repo_root, library):
    found = [("T1685", "A Defender exclusion was added."), ("T1685.005", "The event logs were cleared.")]
    made = _report(repo_root, library, *found, max_steps=1)
    assert [s["technique"] for s in made["steps"]] == ["T1685.005"]
    assert made["left_out"][0]["reason"] == "over the limit of 1 steps"


def test_a_program_named_in_a_report_guides_the_choice(repo_root, library):
    made = _report(repo_root, library, ("T1055", "The web server starts notepad.exe and a payload runs inside its memory."))
    # Several tests only mention Notepad as a payload, so sharing it never makes a step exact.
    assert "notepad" in made["steps"][0]["test_name"] and made["steps"][0]["match"] == "close"
    assert set(sc.clues("They ran nltest.exe and Setup.exe, then lsass.exe was read. The net effect was small.", []).tools) == {"nltest"}


def test_a_test_added_to_a_report_scenario_goes_next_to_its_tactic(repo_root, library):
    made = _report(repo_root, library, ("T1190", "The server was exploited."), ("T1033", "They ran whoami."),
                   ("T1486", "Files were encrypted."), ("T1070.004", "The payload was deleted."))
    sc.add_tests(repo_root, made, [next(t for t in library if t.technique == "T1016" and "windows" in t.platforms)])
    assert [s["technique"] for s in made["steps"]] == ["T1190", "T1033", "T1016", "T1486", "T1070.004"]
