"""A self-contained HTML report for one run: one file, no external resources, safe to email or archive.

Everything that came from a test (names, commands, stdout, stderr) is HTML-escaped, and a Content
Security Policy stops the page loading anything from the network.
"""

from __future__ import annotations

import html
from collections import Counter, defaultdict
from datetime import datetime
from pathlib import Path
from typing import Any

from . import __version__
from .coverage import TACTIC_ORDER
from .engine import EXECUTED, FAILED, OUTCOME_ORDER, PREVENTED, SKIPPED

OUTCOME_CLASS = {EXECUTED: "executed", PREVENTED: "prevented", FAILED: "failed", SKIPPED: "skipped"}
OUTCOME_MEANING = {
    EXECUTED: "The test ran and exited successfully. Check that your controls detected it.",
    PREVENTED: "A security control blocked the tool, the command or the connection.",
    FAILED: "The command failed for another reason. See its output below.",
    SKIPPED: "Not run: wrong OS, risk too high, not production-safe, no admin, or a prerequisite missing.",
}
MAX_OUTPUT = 20_000  # characters of stdout/stderr shown per test; report.json keeps the rest
ATTACK_URL = "https://attack.mitre.org/techniques/"

CSS = """
:root { --bg:#fff; --fg:#1d2330; --muted:#5b6475; --line:#dde1e8; --card:#f6f7f9; --code:#f2f3f5;
  --executed:#2f8f46; --prevented:#2f6fb3; --failed:#c8312b; --skipped:#7b8291; --warn:#a15c00; }
@media (prefers-color-scheme: dark) {
  :root { --bg:#14171c; --fg:#e6e8ec; --muted:#9aa2b1; --line:#2c323c; --card:#1c2027; --code:#1f242c;
    --executed:#4cb867; --prevented:#5a9be0; --failed:#ec5b54; --skipped:#8d95a4; --warn:#e0a040; } }
* { box-sizing:border-box; }
body { margin:0; background:var(--bg); color:var(--fg);
  font:14px/1.5 -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif; }
main { max-width:1180px; margin:0 auto; padding:28px 24px 60px; }
h1 { font-size:24px; margin:0 0 4px; } h2 { font-size:18px; margin:32px 0 10px; }
.sub { color:var(--muted); margin:0 0 20px; }
a { color:var(--prevented); }
table { border-collapse:collapse; width:100%; }
th, td { text-align:left; padding:6px 10px; border-bottom:1px solid var(--line); vertical-align:top; }
th { color:var(--muted); font-weight:600; font-size:12px; text-transform:uppercase; letter-spacing:.03em; }
td.num, th.num { text-align:right; font-variant-numeric:tabular-nums; }
.meta { display:grid; grid-template-columns:repeat(auto-fit,minmax(200px,1fr)); gap:4px 24px;
  background:var(--card); border:1px solid var(--line); border-radius:8px; padding:14px 18px; }
.meta div span { color:var(--muted); display:block; font-size:12px; }
.cards { display:grid; grid-template-columns:repeat(auto-fit,minmax(150px,1fr)); gap:12px; margin-top:16px; }
.card { border:1px solid var(--line); border-left:5px solid var(--skipped); border-radius:8px; padding:10px 14px; }
.card b { font-size:26px; display:block; font-variant-numeric:tabular-nums; }
.card.executed { border-left-color:var(--executed); } .card.prevented { border-left-color:var(--prevented); }
.card.failed { border-left-color:var(--failed); } .card.total { border-left-color:var(--fg); }
.bar { display:flex; height:10px; border-radius:5px; overflow:hidden; margin:14px 0 4px; background:var(--line); }
.bar span.executed { background:var(--executed); } .bar span.prevented { background:var(--prevented); }
.bar span.failed { background:var(--failed); } .bar span.skipped { background:var(--skipped); }
.badge { display:inline-block; min-width:84px; text-align:center; padding:1px 8px; border-radius:10px;
  font-size:11px; font-weight:700; letter-spacing:.04em; color:#fff; }
.badge.executed { background:var(--executed); } .badge.prevented { background:var(--prevented); }
.badge.failed { background:var(--failed); } .badge.skipped, .badge.gap { background:var(--skipped); }
.warn { border:1px solid var(--warn); border-left:5px solid var(--warn); border-radius:8px; padding:10px 14px;
  margin-top:16px; }
.warn b { color:var(--warn); }
.legend dt { font-weight:600; } .legend dd { margin:0 0 6px; color:var(--muted); }
.tools { display:flex; gap:8px; flex-wrap:wrap; align-items:center; margin:8px 0 12px; }
.tools button { border:1px solid var(--line); background:var(--card); color:var(--fg); border-radius:14px;
  padding:3px 12px; cursor:pointer; font:inherit; font-size:13px; }
.tools button.on { border-color:var(--fg); font-weight:600; }
.tools input { flex:1; min-width:200px; padding:5px 10px; border:1px solid var(--line); border-radius:6px;
  background:var(--bg); color:var(--fg); font:inherit; }
details.test { border:1px solid var(--line); border-radius:8px; margin:6px 0; }
details.test > summary { list-style:none; cursor:pointer; padding:8px 12px; display:grid;
  grid-template-columns:100px 90px 1fr auto; gap:10px; align-items:center; }
details.test > summary::-webkit-details-marker { display:none; }
details.test[open] > summary { border-bottom:1px solid var(--line); }
details.test .body { padding:10px 14px 14px; }
.tname { font-weight:600; } .reason { color:var(--muted); font-size:13px; }
.why { font-size:13px; } .why b { font-weight:600; }
.why.skipped b { color:var(--skipped); } .why.failed b { color:var(--failed); } .why.prevented b { color:var(--prevented); }
ul.reasons { margin:0; padding-left:18px; }
.cleanup-bad { color:var(--failed); font-weight:600; }
.kv { display:grid; grid-template-columns:140px 1fr; gap:2px 12px; margin-bottom:10px; }
.kv > span:nth-child(odd) { color:var(--muted); }
pre { background:var(--code); border:1px solid var(--line); border-radius:6px; padding:8px 10px; margin:4px 0 12px;
  overflow:auto; max-height:420px; white-space:pre-wrap; word-break:break-word;
  font:12px/1.45 ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; }
h4 { margin:10px 0 2px; font-size:13px; }
.note { color:var(--muted); font-size:12px; }
footer { margin-top:40px; color:var(--muted); font-size:12px; border-top:1px solid var(--line); padding-top:12px; }
@media print { .tools { display:none; } details.test { break-inside:avoid; } pre { max-height:none; } }
"""

SCRIPT = """
(function () {
  var filter = 'ALL', q = '';
  var tests = Array.prototype.slice.call(document.querySelectorAll('details.test'));
  function apply() {
    tests.forEach(function (d) {
      var ok = (filter === 'ALL' || d.dataset.outcome === filter) &&
               (!q || d.dataset.search.indexOf(q) !== -1);
      d.style.display = ok ? '' : 'none';
    });
  }
  document.querySelectorAll('.tools button[data-filter]').forEach(function (b) {
    b.addEventListener('click', function () {
      filter = b.dataset.filter;
      document.querySelectorAll('.tools button[data-filter]').forEach(function (x) {
        x.classList.toggle('on', x === b); });
      apply();
    });
  });
  var box = document.getElementById('q');
  box.addEventListener('input', function () { q = box.value.toLowerCase(); apply(); });
  document.getElementById('expand').addEventListener('click', function () {
    var open = !tests.every(function (d) { return d.open; });
    tests.forEach(function (d) { if (d.style.display !== 'none') d.open = open; });
  });
  window.addEventListener('beforeprint', function () { tests.forEach(function (d) { d.open = true; }); });
})();
"""


# (reason prefix, category, how to include these tests next time). Matches the runner's skip reasons.
SKIP_CATEGORIES = [
    ("test supports ", "Wrong platform for this target", "Run against a target with a supported operating system."),
    ("risk ", "Risk above the maximum", "Raise runner.max_risk in the config or pass --max-risk (lab hosts only)."),
    ("not marked prod_safe", "Not production-safe", "Run with --profile lab, on a lab host."),
    ("contacts live malicious hosts", "Live malicious hosts not allowed",
     "Run with --live-destinations, after telling the SOC (authorised lab hosts only)."),
    ("threat feed:", "Threat feed not ready", "Run simtest feeds fetch, then run the test again."),
    ("manual test:", "Manual test", "Run with --include-manual to be guided through the steps."),
    ("manual test skipped by the operator", "Skipped by the operator", "Run again and perform the manual steps."),
    ("needs admin/root", "Needs admin or root", "Run elevated (an administrator session, or root/passwordless sudo)."),
    ("needs tool", "Tool not available", "Allow downloads (--allow-internet), set deps.mirror, or drop --no-deps."),
    ("dependency:", "Tool not available", "Pin the tool (simtest deps pin) or provide it through deps.mirror."),
    ("prerequisite not met", "Prerequisite not met", "Set up the prerequisite named in each reason, or use --install-prereqs."),
    ("dry run", "Dry run", "Run without --dry-run."),
    ("not reached", "Chain stopped early", "Run the scenario again and let it finish."),
]


def skip_category(reason: str) -> tuple[str, str]:
    """Group a skip reason: (category, how to include the test next time)."""
    for prefix, category, hint in SKIP_CATEGORIES:
        if reason.startswith(prefix):
            return category, hint
    return "Could not run on the target", "Check the connection to the target and the reason shown."


def _e(value: Any) -> str:
    return html.escape("" if value is None else str(value), quote=True)


def _parse(ts: Any) -> datetime | None:
    try:
        return datetime.fromisoformat(str(ts).replace("Z", "+00:00")) if ts else None
    except ValueError:
        return None


def _duration(start: Any, end: Any) -> str:
    a, b = _parse(start), _parse(end)
    if not a or not b:
        return ""
    secs = int((b - a).total_seconds())
    if secs < 60:
        return f"{secs}s"
    if secs < 3600:
        return f"{secs // 60}m {secs % 60:02d}s"
    return f"{secs // 3600}h {secs % 3600 // 60:02d}m"


def _clip(text: Any) -> str:
    text = "" if text is None else str(text)
    if len(text) <= MAX_OUTPUT:
        return _e(text)
    return _e(text[:MAX_OUTPUT]) + _e(f"\n\n[... {len(text) - MAX_OUTPUT} more characters in report.json]")


def _cleanup_failed(r: dict[str, Any]) -> bool:
    c = str(r.get("cleanup", ""))
    return c.startswith("VERIFY FAILED") or c.startswith("failed")


def _badge(outcome: str) -> str:
    return f'<span class="badge {OUTCOME_CLASS.get(outcome, "skipped")}">{_e(outcome)}</span>'


def _tech_link(tid: str) -> str:
    return f'<a href="{_e(ATTACK_URL + tid.replace(".", "/"))}/" rel="noreferrer">{_e(tid)}</a>'


def _commands(cmds: dict[str, Any]) -> str:
    order = ["prereq_checks", "execute", "cleanup", "verify", "after_restore", "registry_saved_and_restored"]
    labels = {"prereq_checks": "Prerequisite checks", "execute": "Execute", "cleanup": "Cleanup",
              "verify": "Cleanup verification", "after_restore": "After registry restore",
              "registry_saved_and_restored": "Registry values saved and restored"}
    parts = []
    for key in order + [k for k in cmds if k not in order]:
        val = cmds.get(key)
        if not val:
            continue
        text = "\n\n".join(str(v) for v in val) if isinstance(val, list) else str(val)
        parts.append(f"<h4>{_e(labels.get(key, key))}</h4><pre>{_clip(text)}</pre>")
    return "".join(parts)


def _reason_label(outcome: str) -> str:
    return {SKIPPED: "Why skipped", FAILED: "Why it failed", PREVENTED: "What blocked it"}.get(outcome, "Note")


def _reason_detail(outcome: str, reason: str) -> str:
    if not reason:
        return "&ndash;"
    if outcome != SKIPPED:
        return _e(reason)
    category, hint = skip_category(reason)
    return f"{_e(reason)}<br><span class='note'>{_e(category)}. To include it: {_e(hint)}</span>"


def _destinations(rows: list[dict[str, Any]]) -> str:
    if not rows:
        return ""
    body = "".join(
        f"<tr><td>{_e(d.get('time') or '-')}</td><td><code>{_e(d.get('value'))}</code></td>"
        f"<td><b>{_e(str(d.get('result', '')).capitalize())}</b></td><td>{_e(d.get('explanation'))}</td>"
        f"<td>{_e(' - '.join(x for x in (d.get('source'), d.get('note')) if x))}</td></tr>" for d in rows)
    return ("<h4>Live destinations contacted</h4><p class='note'>Known malicious hosts: do not open them. Match the times "
            "against your DNS, proxy and firewall logs. Inconclusive means no answer, which does not prove a block.</p>"
            "<table><thead><tr><th>Time (UTC)</th><th>Destination</th><th>Result</th><th>What happened</th>"
            f"<th>Source</th></tr></thead><tbody>{body}</tbody></table>")


def _test_block(r: dict[str, Any]) -> str:
    outcome = r.get("outcome") or SKIPPED
    cleanup = str(r.get("cleanup", ""))
    cleanup_html = (f'<span class="cleanup-bad">{_e(cleanup)}</span>' if _cleanup_failed(r) else _e(cleanup))
    search = " ".join(str(r.get(k, "")) for k in ("technique", "technique_name", "test_name", "reason", "test_id"))
    if outcome == SKIPPED and r.get("reason"):
        search += " " + skip_category(r["reason"])[0]
    search += " " + " ".join(r.get("tactics") or [])
    kv = [
        ("Technique", f'{_tech_link(r["technique"])} {_e(r.get("technique_name", ""))}'),
        ("Tactics", _e(", ".join(r.get("tactics") or []))),
        ("Test ID", f"<code>{_e(r.get('test_id'))}</code>"),
        ("Risk", _e(r.get("risk", ""))),
        ("Outcome", _badge(outcome)),
        (_reason_label(outcome), _reason_detail(outcome, r.get("reason") or "")),
        ("Exit code", _e(r.get("exit_code"))),
        ("Started", _e(r.get("start"))),
        ("Ended", _e(r.get("end"))),
        ("Cleanup", cleanup_html),
    ]
    body = '<div class="kv">' + "".join(f"<span>{k}</span><span>{v}</span>" for k, v in kv) + "</div>"
    body += _destinations(r.get("destinations") or [])
    body += _commands(r.get("commands") or {})
    if r.get("stdout"):
        body += f"<h4>Output (stdout)</h4><pre>{_clip(r['stdout'])}</pre>"
    if r.get("stderr"):
        body += f"<h4>Errors (stderr)</h4><pre>{_clip(r['stderr'])}</pre>"
    if r.get("registry_snapshot"):
        body += '<p class="note">A registry snapshot for this test is kept in report.json (registry_snapshot).</p>'
    reason = r.get("reason") or ""
    side = cleanup_html if cleanup and cleanup != "n/a" else ""
    reason_html = (f'<br><span class="why {OUTCOME_CLASS.get(outcome, "skipped")}"><b>{_reason_label(outcome)}:</b> '
                   f"{_e(reason)}</span>" if reason else "")
    return (
        f'<details class="test" data-outcome="{_e(outcome)}" data-search="{_e(search.lower())}">'
        f"<summary>{_badge(outcome)}<span>{_e(r['technique'])}</span>"
        f'<span><span class="tname">{_e(r.get("test_name", ""))}</span>'
        f'{reason_html}</span>'
        f'<span class="reason">{side} {_e(_duration(r.get("start"), r.get("end")))}</span></summary>'
        f'<div class="body">{body}</div></details>'
    )


MATCH_MEANING = {
    "exact": "the test does what the source describes",
    "adjusted": "the same test, with some values changed",
    "close": "the same technique, done in a different way",
    "gap": "no suitable test, so nothing ran",
}


def _chain(scenario: dict[str, Any]) -> str:
    """The attack chain: every step in order, gaps included, with how closely it copies the attacker."""
    if not scenario:
        return ""
    rows = ""
    for s in scenario.get("steps") or []:
        state = _badge(s["outcome"]) if s.get("outcome") else '<span class="badge gap">GAP</span>'
        changed = "".join(f"<br><code>{_e(k)} = {_e(v)}</code>" for k, v in (s.get("inputs") or {}).items())
        procedure = f"<br><span class='note'>{_e(s['procedure'])}</span>" if s.get("procedure") else ""
        test = f"{_e(s['test_name'])}{changed}" if s.get("test_name") else "&ndash;"
        reason = f"<br><span class='note'>{_e(s['reason'])}</span>" if s.get("reason") else ""
        rows += (f"<tr><td class='num'>{_e(s.get('number'))}</td><td>{_tech_link(s['technique'])} {_e(s.get('name'))}"
                 f"<br><span class='note'>{_e(str(s.get('tactic', '')).replace('-', ' '))}</span></td>"
                 f"<td>{test}{procedure}</td><td><b>{_e(str(s.get('match', '')).capitalize())}</b>"
                 f"<br><span class='note'>{_e(s.get('why'))}</span></td><td>{state}{reason}</td></tr>")
    legend = "; ".join(f"<b>{k.capitalize()}</b>: {v}" for k, v in MATCH_MEANING.items())
    left = "".join(f"<li>{_e(x.get('technique'))} {_e(x.get('name'))}: {_e(x.get('reason'))}</li>"
                   for x in scenario.get("left_out") or [])
    left_html = (f"<details><summary>Techniques of this threat that are not in the chain "
                 f"({len(scenario['left_out'])})</summary><ul>{left}</ul></details>") if left else ""
    stopped = '<div class="warn"><b>The chain was stopped before the last step.</b></div>' if scenario.get("stopped") else ""
    return (f"<h2>Attack chain: {_e(scenario.get('title'))}</h2>{stopped}<p>{_e(scenario.get('progress'))}</p>"
            f"<table><thead><tr><th class='num'>Step</th><th>Technique</th><th>Test, and what the attacker did</th>"
            f"<th>Match</th><th>Result</th></tr></thead><tbody>{rows}</tbody></table>"
            f"<p class='note'>{legend}. Source: {_e(scenario.get('source')) or 'not given'}.</p>{left_html}")


def render_html(report: dict[str, Any]) -> str:
    """The whole report as one HTML document. `report` is the content of report.json."""
    results: list[dict[str, Any]] = report.get("results", [])
    counts = Counter(r.get("outcome") or SKIPPED for r in results)
    total = len(results)
    ran = total - counts[SKIPPED]
    leftovers = [r for r in results if _cleanup_failed(r)]

    meta = [
        ("Run ID", report.get("run_id")),
        ("Target", report.get("target")),
        ("Host", report.get("host")),
        ("Operating system", report.get("os") or (results[0].get("os") if results else "")),
        ("Started (UTC)", report.get("started")),
        ("Finished (UTC)", report.get("finished")),
        ("Duration", _duration(report.get("started"), report.get("finished"))),
        ("Max risk / profile", " / ".join(str(x) for x in (report.get("max_risk"), report.get("profile")) if x)),
    ]
    if report.get("plan_id"):
        meta.append(("Plan", f"{report['plan_id']}: {report.get('plan_title') or 'untitled'}"))
    meta_html = "".join(f"<div><span>{_e(k)}</span>{_e(v) or '&ndash;'}</div>" for k, v in meta)

    cards = [f'<div class="card total"><b>{total}</b>Tests selected</div>']
    for o in [EXECUTED, PREVENTED, FAILED, SKIPPED]:
        cards.append(f'<div class="card {OUTCOME_CLASS[o]}"><b>{counts[o]}</b>{_e(o.title())}</div>')
    bar = "".join(
        f'<span class="{OUTCOME_CLASS[o]}" style="width:{100 * counts[o] / total:.2f}%" title="{_e(o)}: {counts[o]}"></span>'
        for o in [EXECUTED, PREVENTED, FAILED, SKIPPED] if total and counts[o]
    )
    prevented_rate = f"{100 * counts[PREVENTED] / ran:.0f}%" if ran else "&ndash;"
    techniques_run = len({r["technique"] for r in results if (r.get("outcome") or SKIPPED) != SKIPPED})

    warn = ""
    if leftovers:
        items = "".join(f"<li>{_e(r['technique'])} {_e(r.get('test_name'))}: {_e(r.get('cleanup'))}</li>" for r in leftovers)
        warn = (f'<div class="warn"><b>Cleanup could not be confirmed for {len(leftovers)} test(s).</b> '
                f"Check the target for leftover artifacts.<ul>{items}</ul></div>")

    # Why tests were skipped, grouped, with the exact reasons and how to include them next time.
    groups: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for r in results:
        if (r.get("outcome") or SKIPPED) == SKIPPED:
            groups[skip_category(r.get("reason") or "")[0]].append(r)
    skip_rows = ""
    for category, rs in sorted(groups.items(), key=lambda kv: (-len(kv[1]), kv[0])):
        reasons = Counter(r.get("reason") or "(no reason recorded)" for r in rs)
        shown = "".join(f"<li>{_e(reason)} <span class='note'>({n})</span></li>" for reason, n in reasons.most_common(6))
        if len(reasons) > 6:
            shown += f"<li class='note'>{len(reasons) - 6} more reasons: see each test below</li>"
        hint = skip_category(rs[0].get("reason") or "")[1]
        skip_rows += (f"<tr><td><b>{_e(category)}</b></td><td class='num'>{len(rs)}</td>"
                      f"<td><ul class='reasons'>{shown}</ul></td><td>{_e(hint)}</td></tr>")
    skipped_html = ""
    if skip_rows:
        skipped_html = (f"<h2>Why tests were skipped</h2><table><thead><tr><th>Reason</th><th class='num'>Tests</th>"
                        f"<th>Details</th><th>To include them next time</th></tr></thead><tbody>{skip_rows}</tbody></table>")

    # By tactic: a test with several tactics counts under each of them.
    by_tactic: dict[str, Counter] = defaultdict(Counter)
    for r in results:
        for tac in r.get("tactics") or ["(none)"]:
            by_tactic[tac][r.get("outcome") or SKIPPED] += 1
    tac_rows = ""
    for tac in sorted(by_tactic, key=lambda t: TACTIC_ORDER.index(t) if t in TACTIC_ORDER else 99):
        c = by_tactic[tac]
        cells = "".join(f'<td class="num">{c[o] or ""}</td>' for o in [EXECUTED, PREVENTED, FAILED, SKIPPED])
        tac_rows += f"<tr><td>{_e(tac.replace('-', ' ').title())}</td>{cells}<td class='num'>{sum(c.values())}</td></tr>"

    # By technique, failures first.
    by_tech: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for r in results:
        by_tech[r["technique"]].append(r)

    def tech_key(item):
        tid, rs = item
        worst = min((r.get("outcome") or SKIPPED for r in rs), key=OUTCOME_ORDER.index)
        return OUTCOME_ORDER.index(worst), tid

    tech_rows = ""
    for tid, rs in sorted(by_tech.items(), key=tech_key):
        c = Counter(r.get("outcome") or SKIPPED for r in rs)
        cells = "".join(f'<td class="num">{c[o] or ""}</td>' for o in [EXECUTED, PREVENTED, FAILED, SKIPPED])
        tech_rows += (f"<tr><td>{_tech_link(tid)}</td><td>{_e(rs[0].get('technique_name', ''))}</td>"
                      f"{cells}<td class='num'>{len(rs)}</td></tr>")

    head_cols = "".join(f'<th class="num">{_e(o.title())}</th>' for o in [EXECUTED, PREVENTED, FAILED, SKIPPED])
    ordered = sorted(results, key=lambda r: (OUTCOME_ORDER.index(r.get("outcome") or SKIPPED), r["technique"]))
    buttons = '<button data-filter="ALL" class="on">All ' + str(total) + "</button>" + "".join(
        f'<button data-filter="{_e(o)}">{_e(o.title())} {counts[o]}</button>'
        for o in [FAILED, EXECUTED, PREVENTED, SKIPPED] if counts[o])
    legend = "".join(f"<dt>{_badge(o)}</dt><dd>{_e(OUTCOME_MEANING[o])}</dd>"
                     for o in [EXECUTED, PREVENTED, FAILED, SKIPPED])
    title = f"SimTest report {report.get('run_id', '')}"

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src data:">
<meta name="referrer" content="no-referrer">
<title>{_e(title)}</title>
<style>{CSS}</style>
</head>
<body>
<main>
<h1>SimTest run report</h1>
<p class="sub">ATT&amp;CK attack simulation results for <b>{_e(report.get('target'))}</b> ({_e(report.get('host'))})</p>
<div class="meta">{meta_html}</div>

<h2>Summary</h2>
<div class="cards">{''.join(cards)}</div>
<div class="bar">{bar}</div>
<p class="note">{ran} of {total} tests ran, covering {techniques_run} of {len(by_tech)} techniques.
Prevented: {prevented_rate} of the tests that ran.</p>
{warn}
{_chain(report.get('scenario') or {})}
{skipped_html}

<h2>By tactic</h2>
<table><thead><tr><th>Tactic</th>{head_cols}<th class="num">Tests</th></tr></thead><tbody>{tac_rows}</tbody></table>

<h2>By technique</h2>
<table><thead><tr><th>ID</th><th>Technique</th>{head_cols}<th class="num">Tests</th></tr></thead>
<tbody>{tech_rows}</tbody></table>

<h2>Tests</h2>
<div class="tools">{buttons}<input id="q" type="search" placeholder="Filter by technique, name, tactic or reason">
<button id="expand">Expand / collapse all</button></div>
{''.join(_test_block(r) for r in ordered)}

<h2>What the outcomes mean</h2>
<dl class="legend">{legend}</dl>
<p class="note">Output of tests that read credentials is never stored; the report shows only its length.
Long output is cut at {MAX_OUTPUT:,} characters here; report.json in the same folder has all of it.
Open navigator.json in the ATT&amp;CK Navigator to see these results on the ATT&amp;CK matrix.</p>

<footer>Generated by SimTest {_e(report.get('simtest_version') or __version__)}.
MITRE ATT&amp;CK and ATT&amp;CK are registered trademarks of The MITRE Corporation.</footer>
</main>
<script>{SCRIPT}</script>
</body>
</html>
"""


def write_html(path: Path, report: dict[str, Any]) -> None:
    path.write_text(render_html(report), encoding="utf-8")
