from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone

import pytest
from jsonschema import Draft202012Validator

from simtest.deps import Resolver
from simtest.engine import EXECUTED, FAILED, PREVENTED, SKIPPED, RunOptions, Runner
from simtest.executors.base import ExecResult
from simtest.feeds import (KINDS, FeedError, FeedStore, check_value, control_failed, parse_domains, parse_ip_ports)
from simtest.htmlreport import render_html, skip_category
from simtest.loader import filter_tests, lint_context, load_all, load_file, load_manifest, quality_problems

DNS_WIN, WEB_WIN = "84441f43", "a1a29492"

DOMAINS = '''#domain,ioc
bad.example.net,Possible Cobalt Strike C2 Domain
BAD.example.net,Possible Cobalt Strike C2 Domain
innocent.example.com,Possible Cobalt Strike C2 Fronting Domain
cdn.example.com,Possible Cobalt Strike C2 Fronted Domain
"evil.example.org"";calc.exe;""",Possible Cobalt Strike C2 Domain
$(id).example.org,Possible Cobalt Strike C2 Domain
'''
PAIRS = """#ip,port,ioc
8.8.8.8,443,Possible Cobaltstrike C2 IP
8.8.4.4,8443,Possible Cobaltstrike C2 IP
10.0.0.5,443,Possible Cobaltstrike C2 IP
127.0.0.1,80,Possible Cobaltstrike C2 IP
224.0.0.1,80,Possible Cobaltstrike C2 IP
1.1.1.1,99999,Possible Cobaltstrike C2 IP
1.1.1.1,80;id,Possible Cobaltstrike C2 IP
"""


def store(tmp_path, updated=None, domains=DOMAINS, pairs=PAIRS, **kw):
    updated = updated or datetime.now(timezone.utc)

    def http_get(url):
        if "api.github.com" in url:
            return json.dumps([{"commit": {"committer": {"date": updated.strftime("%Y-%m-%dT%H:%M:%SZ")}}}]).encode()
        return (domains if "domain" in url else pairs).encode()

    return FeedStore(cache_dir=tmp_path / "feeds", http_get=http_get, **kw)


# ---------------------------------------------------------------------- feed content
def test_parsing_keeps_only_safe_public_malicious_entries():
    # Fronting domains belong to legitimate sites; anything that is not a plain name or address is dropped.
    assert [e["value"] for e in parse_domains(DOMAINS)] == ["bad.example.net"]
    assert [e["value"] for e in parse_ip_ports(PAIRS)] == ["8.8.8.8:443", "8.8.4.4:8443"]


@pytest.mark.parametrize("value", ["a b.com", "x.com;id", "$(id).com", "x.com\nrm", "-x.com", "com", "x..com", "`id`.com",
                                   '"x.com', "1.2.3.4", "x.com|y", "a" * 64 + ".com"])
def test_unsafe_domains_are_refused(value):
    with pytest.raises(ValueError):
        check_value("c2-domains", value)


@pytest.mark.parametrize("value", ["8.8.8.8", "8.8.8.8:0", "8.8.8.8:70000", "8.8.8.8:80;id", "host:80", "192.168.1.1:80",
                                   "8.8.8.8:80\n", "::1:80"])
def test_unsafe_addresses_are_refused(value):
    if value.endswith("\n"):
        assert check_value("c2-web", value) == value.strip()  # surrounding space is trimmed, never passed on
        return
    with pytest.raises(ValueError):
        check_value("c2-web", value)


def test_fetch_and_sample(tmp_path):
    s = store(tmp_path)
    s.fetch()
    assert [e["value"] for e in s.sample("c2-domains")] == ["bad.example.net"]
    assert [e["value"] for e in s.sample("c2-web")] == ["8.8.8.8:443"]
    assert [e["value"] for e in s.sample("c2-nonstandard")] == ["8.8.4.4:8443"]


def test_dead_missing_stale_and_damaged_feeds_are_refused(tmp_path):
    with pytest.raises(FeedError, match="last updated on"):
        store(tmp_path, updated=datetime.now(timezone.utc) - timedelta(days=30)).fetch()
    s = store(tmp_path)
    with pytest.raises(FeedError, match="simtest feeds fetch"):
        s.sample("c2-domains")
    s.fetch()
    data = json.loads(s.path.read_text())
    for hours in (30, -30):  # too old, or a clock that cannot be trusted
        data["fetched"] = (datetime.now(timezone.utc) - timedelta(hours=hours)).isoformat()
        s.path.write_text(json.dumps(data))
        with pytest.raises(FeedError, match="hours old"):
            s.sample("c2-domains")
    s.path.write_text("{}")
    with pytest.raises(FeedError, match="damaged"):
        s.sample("c2-domains")
    with pytest.raises(FeedError, match="no usable entries"):
        store(tmp_path, domains="<html>", pairs="<html>").fetch()


def test_a_tampered_cache_cannot_inject_commands(tmp_path):
    s = store(tmp_path)
    s.fetch()
    data = json.loads(s.path.read_text())
    data["entries"]["c2-domains"] = [{"value": 'x.com"; calc; "'}, {"value": "bad.example.net"}, "junk"]
    s.path.write_text(json.dumps(data))
    assert [e["value"] for e in s.sample("c2-domains")] == ["bad.example.net"]


def test_settings_are_checked(tmp_path):
    for kw in ({"count": 0}, {"count": 500}, {"block_addresses": ["blockpage.corp"]}):
        with pytest.raises(FeedError):
            FeedStore(cache_dir=tmp_path, **kw)


def test_operator_destinations(tmp_path):
    s = store(tmp_path)
    assert [d["value"] for d in s.from_operator("c2-web", "127.0.0.1:8080, 10.0.0.5:443")] == ["127.0.0.1:8080", "10.0.0.5:443"]
    for bad in ("127.0.0.1:80;id", " , ", ",".join(f"10.0.0.{i}:80" for i in range(30))):
        with pytest.raises(FeedError):
            s.from_operator("c2-web", bad)


@pytest.mark.parametrize("status,detail,expected", [
    ("resolved", "8.8.8.8", "reached"),
    ("resolved", "0.0.0.0", "blocked"),
    ("resolved", "146.112.61.106", "blocked"),
    ("resolved", "9.9.9.9", "blocked"),        # from feeds.block_addresses below
    ("nxdomain", "NXDOMAIN", "inconclusive"),
    ("timeout", "", "inconclusive"),
    ("refused", "", "inconclusive"),
    ("denied", "", "blocked"),
    ("connected", "", "reached"),
    ("error", "no route to host", "inconclusive"),
])
def test_results_are_only_blocked_on_a_clear_signal(tmp_path, status, detail, expected):
    assert store(tmp_path, block_addresses=["9.9.9.9"]).classify(status, detail)[0] == expected


# ---------------------------------------------------------------------- running
def live_runner(repo_root, target, feeds, **opts):
    resolver = Resolver(load_manifest(repo_root), cache_dir="/nonexistent", log=lambda m: None)
    return Runner(target, resolver, RunOptions(run_id="simtest-test-run", feeds=feeds, **opts), log=lambda m: None)


def get(repo_root, prefix):
    technique = {DNS_WIN: "T1071.004", WEB_WIN: "T1071.001"}[prefix]
    validator = Draft202012Validator(json.loads((repo_root / "schema" / "test.schema.json").read_text(encoding="utf-8")))
    tests, errors = load_file(repo_root / "simulations" / technique / f"{technique}.yaml", validator)
    assert not errors
    return next(t for t in tests if t.id.startswith(prefix))


def dest(status, detail="", value="bad.example.net"):
    return ExecResult(0, f"SIMTEST-CONTROL|2026-01-01T00:00:00Z|example.com|resolved|1.2.3.4\r\n"
                         f"SIMTEST-DEST|2026-01-01T00:00:01Z|{value}|{status}|{detail}\r\n", "")


def test_live_tests_are_off_by_default(repo_root, tmp_path, fake_target_cls):
    s = store(tmp_path)
    s.fetch()
    target = fake_target_cls(tmp_path)
    res = live_runner(repo_root, target, s).run_test(get(repo_root, DNS_WIN))
    assert res["outcome"] == SKIPPED and "--live-destinations" in res["reason"] and target.commands == []
    assert skip_category(res["reason"])[0] == "Live malicious hosts not allowed"


def test_live_test_without_a_current_feed_is_skipped(repo_root, tmp_path, fake_target_cls):
    target = fake_target_cls(tmp_path)
    res = live_runner(repo_root, target, store(tmp_path), live_destinations=True).run_test(get(repo_root, DNS_WIN))
    assert res["outcome"] == SKIPPED and res["reason"].startswith("threat feed:") and target.commands == []
    assert skip_category(res["reason"])[0] == "Threat feed not ready"


def test_connections_need_their_own_confirmation(repo_root, tmp_path, fake_target_cls):
    s = store(tmp_path)
    s.fetch()
    target = fake_target_cls(tmp_path, results={'-eq "yes"': ExecResult(1, "", "")})
    res = live_runner(repo_root, target, s, live_destinations=True).run_test(get(repo_root, WEB_WIN))
    assert res["outcome"] == SKIPPED and "confirm_live_connections=yes" in res["reason"]
    assert len(target.commands) == 1  # only the check ran


@pytest.mark.parametrize("answer,outcome,reason", [
    (dest("resolved", "8.8.8.8"), EXECUTED, "1 reached"),
    (dest("resolved", "0.0.0.0"), PREVENTED, "1 blocked"),
    (dest("nxdomain"), EXECUTED, "inconclusive"),
    (ExecResult(0, "nothing useful", ""), FAILED, "did not report any attempt"),
    (ExecResult(1, "", "DNS is not working here"), FAILED, "exit code 1"),
])
def test_outcomes(repo_root, tmp_path, fake_target_cls, answer, outcome, reason):
    s = store(tmp_path)
    s.fetch()
    target = fake_target_cls(tmp_path, results={"SIMTEST-DEST": answer})
    res = live_runner(repo_root, target, s, live_destinations=True).run_test(get(repo_root, DNS_WIN))
    assert (res["outcome"], reason in res["reason"]) == (outcome, True), res["reason"]
    assert '"bad.example.net".Split' in res["commands"]["execute"]
    assert [d["value"] for d in res["destinations"]] == ["bad.example.net"]


def test_unreachable_control_is_reported(repo_root, tmp_path, fake_target_cls):
    out = ("SIMTEST-CONTROL|t|example.com:443|timeout|\nSIMTEST-DEST|t|8.8.8.8:443|timeout|\n")
    assert control_failed(out) == "example.com:443"
    s = store(tmp_path)
    s.fetch()
    target = fake_target_cls(tmp_path, results={"SIMTEST-DEST": ExecResult(0, out, "")})
    res = live_runner(repo_root, target, s, live_destinations=True,
                      arg_overrides={"confirm_live_connections": "yes"}).run_test(get(repo_root, WEB_WIN))
    assert res["outcome"] == EXECUTED and "no direct internet access" in res["reason"]


def test_dry_run_shows_no_live_destinations(repo_root, tmp_path, fake_target_cls):
    s = store(tmp_path)
    s.fetch()
    res = live_runner(repo_root, fake_target_cls(tmp_path), s, dry_run=True).run_test(get(repo_root, DNS_WIN))
    assert "<5 c2-domains destinations from the threat feed>" in res["commands"]["execute"]
    assert "bad.example.net" not in json.dumps(res)


def test_report_lists_destinations_escaped():
    row = {"value": "bad.example.net", "time": "2026-01-01T00:00:01Z", "result": "reached",
           "explanation": "<img src=x>", "source": "C2IntelFeeds", "note": "Cobalt Strike"}
    page = render_html({"run_id": "r", "results": [
        {"technique": "T1071.004", "test_name": "n", "outcome": "EXECUTED", "tactics": [], "destinations": [row]}]})
    assert "Live destinations contacted" in page and "<code>bad.example.net</code>" in page and "2026-01-01T00:00:01Z" in page
    assert "<img src=x>" not in page and 'href="http://bad' not in page


# ---------------------------------------------------------------------- library
def test_library_live_tests_follow_the_rules(repo_root):
    live = [t for t in load_all(repo_root) if t.feeds]
    assert {k for t in live for k in t.feeds.values()} == set(KINDS)
    assert not filter_tests(live, prod_safe_only=True)
    ctx, _ = lint_context(repo_root)
    t = next(x for x in live if x.id.startswith(WEB_WIN))
    assert quality_problems(t, ctx) == []
    t.data["safety"].update(prod_safe=True, network_activity="internal")
    t.data["input_arguments"]["c2_hosts"]["default"] = "8.8.8.8:443"
    t.data["input_arguments"]["ok_live"] = t.data["input_arguments"].pop("confirm_live_connections")
    text = "\n".join(quality_problems(t, ctx))
    for expected in ("prod_safe: false", "network_activity: internet", "empty default", "needs a confirm_* input"):
        assert expected in text
