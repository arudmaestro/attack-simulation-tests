"""Writing run reports: JSON, CSV, ATT&CK Navigator layers and a console summary."""

from __future__ import annotations

import csv
import json
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Iterable

from . import __version__
from .engine import EXECUTED, FAILED, OUTCOME_ORDER, PREVENTED, SKIPPED
from .loader import TestCase

OUTCOME_COLORS = {
    EXECUTED: "#31a354",
    PREVENTED: "#3182bd",
    FAILED: "#de2d26",
}

OUTCOME_HELP = {
    EXECUTED: "the test ran successfully",
    PREVENTED: "a security control blocked the tool, command or connection",
    FAILED: "the command failed for another reason: see stderr in report.json",
    SKIPPED: "not run: see the reason",
}


def write_json(path: Path, meta: dict[str, Any], results: list[dict[str, Any]]) -> None:
    path.write_text(json.dumps({**meta, "simtest_version": __version__, "results": results}, indent=2), encoding="utf-8")


def read_json(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def write_csv(path: Path, results: list[dict[str, Any]]) -> None:
    cols = ["run_id", "technique", "technique_name", "test_name", "test_id", "tactics", "target", "host",
            "outcome", "reason", "cleanup", "start", "end", "exit_code"]
    if any("step" in r for r in results):
        cols.insert(0, "step")
    with path.open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=cols, extrasaction="ignore")
        w.writeheader()
        for r in results:
            w.writerow({**r, "tactics": ";".join(r["tactics"])})


def _layer(name: str, description: str, techniques: list[dict[str, Any]], legend: list[dict[str, str]]) -> dict:
    return {
        "name": name,
        "versions": {"layer": "4.5"},
        "domain": "enterprise-attack",
        "description": description,
        "techniques": techniques,
        "legendItems": legend,
        "showTacticRowBackground": True,
        "selectSubtechniquesWithParent": False,
        "hideDisabled": False,
    }


def navigator_from_results(results: list[dict[str, Any]], run_id: str) -> dict:
    """One entry per technique that ran, coloured by its first outcome in OUTCOME_ORDER (FAILED first)."""
    by_tech: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for r in results:
        if r["outcome"] != SKIPPED:
            by_tech[r["technique"]].append(r)
    techniques = []
    for tech, rs in sorted(by_tech.items()):
        shown = min((r["outcome"] for r in rs), key=OUTCOME_ORDER.index)
        ok = sum(1 for r in rs if r["outcome"] in (EXECUTED, PREVENTED))
        techniques.append({
            "techniqueID": tech,
            "score": round(100 * ok / len(rs)),
            "color": OUTCOME_COLORS.get(shown, "#ffffff"),
            "comment": "\n".join(f"{r['outcome']}: {r['test_name']}" for r in rs),
            "enabled": True,
        })
    legend = [{"label": f"{o}: {OUTCOME_HELP[o]}", "color": c} for o, c in OUTCOME_COLORS.items()]
    return _layer(f"SimTest results {run_id}", "Red if any of the technique's tests failed. "
                  "Score is the percent of tests that executed or were prevented.", techniques, legend)


def navigator_coverage(tests: Iterable[TestCase]) -> dict:
    """Which techniques have simulations at all. Score is the number of tests."""
    counts = Counter(t.technique for t in tests)
    techniques = [
        {"techniqueID": tech, "score": n, "color": "#9ecae1" if n == 1 else "#3182bd",
         "comment": f"{n} simulation test(s)", "enabled": True}
        for tech, n in sorted(counts.items())
    ]
    legend = [{"label": "1 test", "color": "#9ecae1"}, {"label": "2 or more tests", "color": "#3182bd"}]
    return _layer("SimTest coverage", "Techniques with at least one simulation in this repository.", techniques, legend)


def write_navigator(path: Path, layer: dict) -> None:
    path.write_text(json.dumps(layer, indent=2), encoding="utf-8")


def summary(results: list[dict[str, Any]]) -> str:
    lines = []
    width = min(max((len(r["test_name"]) for r in results), default=20), 60)
    for r in sorted(results, key=lambda r: (OUTCOME_ORDER.index(r["outcome"]), r["technique"])):
        lines.append(f"  {r['technique']:<10} {r['test_name'][:width]:<{width}}  {r['outcome']:<10} {r['reason']}")
    counts = Counter(r["outcome"] for r in results)
    totals = ", ".join(f"{counts[o]} {o}" for o in OUTCOME_ORDER if counts[o])
    lines.append("")
    lines.append(f"  Total: {len(results)} tests: {totals}")
    leftovers = [r for r in results if str(r.get("cleanup", "")).startswith("VERIFY FAILED")]
    if leftovers:
        lines.append(f"  WARNING: cleanup verification failed for {len(leftovers)} test(s); check the target for artifacts.")
    return "\n".join(lines)
