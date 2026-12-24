"""Coverage tracking, ART import, drafts, promotion and lab validations, on small fixture data."""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest
import yaml

from simtest.art import ImportError_, check_drafts, import_technique, promote
from simtest.cli import _record_validations, main
from simtest.coverage import (VALIDATIONS, compute_status, coverage_markdown, current_id, load_catalog, parse_stix, sync_art, sync_attack,
                              fingerprint)
from simtest.deps import Resolver
from simtest.loader import lint, load_all, load_manifest, load_raw

FX = Path(__file__).parent / "fixtures"
SAM_REG = "5c2571d0-1572-416d-9676-812e64ca9f44"
SAM_TOOL = "00000000-0000-4000-8000-000000000016"
LSASS_UNPORTED = "00000000-0000-4000-8000-000000000015"


@pytest.fixture
def repo(repo_root, tmp_path):
    """A copy of the repository with the fixture ATT&CK catalog and ART index synced in."""
    root = tmp_path / "repo"
    for folder in ("schema", "deps", "simulations"):
        shutil.copytree(repo_root / folder, root / folder)
    # These tests import and promote T1003.002 from the mini ART checkout, so start without the real port of it.
    shutil.rmtree(root / "simulations" / "T1003.002", ignore_errors=True)
    # The mini catalog's T1556.001 is the fixture's example of a technique with no ART coverage (with older
    # tactics than ATT&CK v20), so drop the real port of it too.
    shutil.rmtree(root / "simulations" / "T1556.001", ignore_errors=True)
    sync_attack(root, FX / "stix_mini.json")
    # The mini catalog covers only a few techniques; take the entries for every other technique the
    # library uses from the real snapshot, so the fixture keeps up as batches are curated.
    real = json.loads((repo_root / "coverage" / "attack-techniques.json").read_text())["techniques"]
    cat_path = root / "coverage" / "attack-techniques.json"
    cat = json.loads(cat_path.read_text())
    for t in load_raw(root, "simulations"):
        if t.technique not in cat["techniques"] and t.technique in real:
            cat["techniques"][t.technique] = real[t.technique]
    cat_path.write_text(json.dumps(cat))
    sync_art(root, FX / "art", ref="fixture")
    # The mini ART checkout only has T1003.001/.002. Add index entries for every other ART test the
    # library has ported, so the fixture keeps up as batches are curated.
    index_path = root / "coverage" / "art-index.json"
    index = json.loads(index_path.read_text())
    for t in load_raw(root, "simulations"):
        guid = (t.data.get("source") or {}).get("art_guid")
        if guid and guid not in index["tests"]:
            index["tests"][guid] = {"technique": t.technique, "number": 0, "name": t.name,
                                    "platforms": t.platforms, "executor": t.data["execute"]["shell"]}
    index_path.write_text(json.dumps(index))
    return root


def status_of(root):
    return compute_status(root, load_all(root), load_raw(root, "drafts"), load_manifest(root)["tools"])[0]


# ---------------------------------------------------------------- catalog and index
def test_parse_stix_keeps_only_current_enterprise_techniques():
    catalog = parse_stix(json.loads((FX / "stix_mini.json").read_text()))
    techs = catalog["techniques"]
    assert catalog["attack_version"] == "99.0"
    assert "T9998" not in techs and "T9997" not in techs and "T9996" not in techs   # deprecated, revoked, mobile
    assert techs["T1003.001"]["display_name"] == "OS Credential Dumping: LSASS Memory"
    assert techs["T1053.005"]["tactics"] == ["execution", "persistence", "privilege-escalation"]


def test_retired_technique_ids_lead_to_the_current_one(repo_root):
    def technique(n, tid, **more):
        return {"type": "attack-pattern", "id": f"attack-pattern--{n}", "name": tid, **more,
                "kill_chain_phases": [{"kill_chain_name": "mitre-attack", "phase_name": "execution"}],
                "external_references": [{"source_name": "mitre-attack", "external_id": tid}]}

    def by(a, b):
        return {"type": "relationship", "relationship_type": "revoked-by", "source_ref": f"attack-pattern--{a}",
                "target_ref": f"attack-pattern--{b}"}
    catalog = parse_stix({"objects": [
        technique(1, "T1001", revoked=True), technique(2, "T1002", revoked=True), technique(3, "T1003"),
        technique(4, "T1004", revoked=True), technique(5, "T1005", revoked=True), by(1, 2), by(2, 3), by(4, 5), by(5, 4)]})
    assert catalog["replaced"] == {"T1001": "T1003", "T1002": "T1003"}   # through two steps, and a loop leads nowhere
    assert current_id(catalog, "t1001") == "T1003" and current_id(catalog, "T1003") == "T1003" and current_id(None, "T1") == "T1"
    ours = load_catalog(repo_root)
    assert current_id(ours, "T1562.001") in ours["techniques"] and not set(ours["replaced"]) & set(ours["techniques"])


def test_sync_art_indexes_every_test(repo):
    index = json.loads((repo / "coverage" / "art-index.json").read_text())
    assert index["art_ref"] == "fixture" and index["test_count"] == 17
    assert index["tests"][SAM_REG]["technique"] == "T1003.002"


def test_current_library_passes_lint_against_catalog_and_art(repo):
    assert lint(repo) == []


# ---------------------------------------------------------------- status
def test_status_states(repo):
    st = status_of(repo)
    assert st["T1003.001"].state == "In progress" and st["T1003.001"].ported == 14 and st["T1003.001"].remaining == 1
    assert st["T1003.002"].state == "Not started" and st["T1003.002"].art_total == 2
    assert st["T1556.001"].state == "No ART coverage"
    assert st["T1059.001"].state == "Curated" and st["T1059.001"].extras == 1


def test_exclusion_with_reason_completes_a_technique(repo):
    (repo / "coverage" / "art-exclusions.yaml").write_text(yaml.safe_dump(
        {"exclusions": {LSASS_UNPORTED: {"reason": "Duplicate of the comsvcs.dll test"}}}))
    st = status_of(repo)
    assert st["T1003.001"].state == "Curated" and st["T1003.001"].excluded == 1
    assert st["T1003.001"].unpinned_tools  # still blocks "Lab validated"


def test_exclusion_without_reason_is_rejected(repo):
    from simtest.coverage import CoverageError

    (repo / "coverage" / "art-exclusions.yaml").write_text(yaml.safe_dump({"exclusions": {LSASS_UNPORTED: {"reason": " "}}}))
    with pytest.raises(CoverageError):
        status_of(repo)


def test_validation_counts_only_while_test_is_unchanged(repo):
    # T1136.001 needs no third-party tools, so it can reach "Lab validated".
    tests = [t for t in load_all(repo) if t.technique == "T1136.001"]
    assert not any(t.tools for t in tests)
    records = [{"test_id": t.id, "date": "2026-12-15", "outcome": "EXECUTED", "os": "linux", "os_version": "x",
                "fingerprint": fingerprint(t)} for t in tests]
    records[0]["fingerprint"] = "stale"
    (repo / VALIDATIONS).write_text(yaml.safe_dump({"validations": records}))
    st = status_of(repo)["T1136.001"]
    assert st.validated == len(tests) - 1 and st.state == "Curated"
    records[0]["fingerprint"] = fingerprint(tests[0])
    (repo / VALIDATIONS).write_text(yaml.safe_dump({"validations": records}))
    assert status_of(repo)["T1136.001"].state == "Lab validated"


def test_coverage_report_and_check(repo, capsys):
    assert main(["--root", str(repo), "coverage", "--check"]) == 1
    assert main(["--root", str(repo), "coverage"]) == 0
    assert main(["--root", str(repo), "coverage", "--check"]) == 0
    text = (repo / "COVERAGE.md").read_text()
    index = json.loads((repo / "coverage" / "art-index.json").read_text())
    ported = sum(1 for t in load_all(repo) if (t.data.get("source") or {}).get("type") == "art")
    # Only techniques in the mini catalog count, so compare against what the report itself computes.
    st = status_of(repo)
    assert ported == sum(s.ported for s in st.values())
    total = sum(s.art_total for s in st.values())
    assert "ATT&CK Enterprise v99.0" in text and f"| ART tests ported or excluded | {ported} / {total} |" in text
    assert total == sum(1 for g in index["tests"].values() if g["technique"] in json.loads(
        (repo / "coverage" / "attack-techniques.json").read_text())["techniques"])
    assert "[T1003.001](simulations/T1003.001/T1003.001.md)" in text


def test_attack_coverage_layers_and_readme_block(repo, capsys):
    (repo / "README.md").write_text("# X\n\n<!-- coverage:start (generated by `simtest coverage`; do not edit "
                                     "by hand) -->\nold\n<!-- coverage:end -->\n\nrest\n")
    assert main(["--root", str(repo), "coverage"]) == 0
    assert main(["--root", str(repo), "coverage", "--check"]) == 0
    tests = load_all(repo)
    catalog = json.loads((repo / "coverage" / "attack-techniques.json").read_text())
    every = json.loads((repo / "coverage" / "attack-coverage-all.json").read_text())
    assert len(every["techniques"]) == len(catalog["techniques"]) and "filters" not in every
    by_id = {t["techniqueID"]: t for t in every["techniques"]}
    lsass = [t for t in tests if t.technique == "T1003.001"]
    assert by_id["T1003.001"]["score"] == len(lsass) and by_id["T1003.001"]["color"] == "#66bb6a"
    assert by_id["T1003.001"]["links"][0]["url"].endswith("/blob/main/simulations/T1003.001/T1003.001.md")
    # A platform layer holds only that platform's techniques, and counts only that platform's tests.
    linux = json.loads((repo / "coverage" / "attack-coverage-linux.json").read_text())
    assert linux["filters"] == {"platforms": ["Linux"]}
    linux_ids = {t["techniqueID"] for t in linux["techniques"]}
    assert linux_ids == {tid for tid, t in catalog["techniques"].items() if "Linux" in t.get("platforms", [])}
    for t in linux["techniques"]:
        own = [x for x in tests if x.technique == t["techniqueID"] and "linux" in x.platforms]
        assert t["score"] == len(own)
        if not own and any(x.technique == t["techniqueID"] for x in tests):
            assert t["color"] == "#90caf9"
    # The README block is replaced, the rest of the file kept, and the page links every layer.
    readme = (repo / "README.md").read_text()
    assert "old" not in readme and readme.endswith("rest\n") and "attack-coverage-all.json" in readme
    page = (repo / "coverage" / "README.md").read_text()
    for key in ("all", "windows", "linux", "macos", "cloud", "containers"):
        assert f"[attack-coverage-{key}.json](attack-coverage-{key}.json)" in page
    # A stale layer fails the check.
    (repo / "coverage" / "attack-coverage-linux.json").write_text("{}")
    assert main(["--root", str(repo), "coverage", "--check"]) == 1


# ---------------------------------------------------------------- lint against the catalog
def test_lint_flags_wrong_tactic_name_and_platform(repo):
    path = repo / "simulations" / "T1082" / "T1082.yaml"
    text = path.read_text()
    path.write_text(text.replace("tactics: [discovery]", "tactics: [discovery, collection]")
                        .replace("display_name: System Information Discovery", "display_name: Sys Info"))
    problems = "\n".join(lint(repo))
    assert "are not ATT&CK tactics of T1082" in problems
    assert "display_name should be ATT&CK's" in problems


def test_lint_allows_loopback_urls_only(repo):
    # A test's own listener on 127.0.0.1 is not a download source; any other URL still needs network_activity
    # internet (and downloads go through the manifest).
    path = repo / "simulations" / "T1008" / "T1008.yaml"
    assert not [p for p in lint(repo) if "T1008" in p and "contains a URL" in p]
    data = yaml.safe_load(path.read_text())
    data["tests"][0]["execute"]["command"] += "\n# http://127.0.0.1.attacker.example/next\n"
    path.write_text(yaml.safe_dump(data, sort_keys=False))
    assert any("T1008" in p and "execute contains a URL" in p for p in lint(repo))


def test_lint_lets_pre_techniques_run_on_operator_platforms(repo):
    # ATT&CK lists only "PRE" for reconnaissance; the operator's Windows, Linux or macOS host stands in for the
    # attacker's infrastructure, but a cloud control plane does not.
    path = repo / "simulations" / "T1595.003" / "T1595.003.yaml"
    assert not [p for p in lint(repo) if "T1595.003" in p and "does not list" in p]
    data = yaml.safe_load(path.read_text())
    data["tests"][0]["platforms"] = ["aws"]
    path.write_text(yaml.safe_dump(data, sort_keys=False))
    assert any("T1595.003" in p and "ATT&CK does not list aws" in p for p in lint(repo))


# ---------------------------------------------------------------- import, drafts, promote
def test_import_creates_drafts_with_review_items(repo):
    counts = import_technique(repo, FX / "art", "T1003.002")
    assert counts == {"added": 2, "already_ported": 0, "excluded": 0, "already_drafted": 0}
    draft = yaml.safe_load((repo / "drafts" / "T1003.002" / "T1003.002.yaml").read_text())
    assert draft["display_name"] == "OS Credential Dumping: Security Account Manager"
    tool_test = next(t for t in draft["tests"] if t["source"]["art_guid"] == SAM_TOOL)
    review = "\n".join(tool_test["review"])
    assert "Downloads https://example.invalid/tool.exe" in review
    assert "PathToAtomicsFolder" in review and "'bool'" in review
    assert tool_test["platforms"] == ["aws", "windows"]   # ART's iaas:aws maps to aws
    assert tool_test["dependencies"][0]["install"].startswith("Invoke-WebRequest")
    assert tool_test["safety"]["network_activity"] == "internet" and tool_test["safety"]["prod_safe"] is False
    # Importing again adds nothing.
    assert import_technique(repo, FX / "art", "T1003.002")["added"] == 0
    # Drafts never count as library tests.
    assert all(t.technique != "T1003.002" for t in load_all(repo))
    assert status_of(repo)["T1003.002"].state == "Drafted"


def test_promote_refuses_until_every_rule_passes(repo):
    import_technique(repo, FX / "art", "T1003.002")
    path = repo / "drafts" / "T1003.002" / "T1003.002.yaml"
    draft = yaml.safe_load(path.read_text())
    reg = next(t for t in draft["tests"] if t["source"]["art_guid"] == SAM_REG)
    with pytest.raises(ImportError_, match="review"):
        promote(repo, reg["id"])

    # Clear the review list but leave the work undone: still refused, with the reasons.
    reg["review"] = []
    path.write_text(yaml.safe_dump(draft, sort_keys=False))
    with pytest.raises(ImportError_) as exc:
        promote(repo, reg["id"])
    reasons = str(exc.value)
    assert "success_criteria" in reasons and "no failure path" in reasons and "no verify command" in reasons

    # Do the curation properly.
    draft["description"] = ("Adversaries read the Security Account Manager database to extract local account "
                            "password hashes for offline cracking or pass-the-hash.")
    reg.update({
        "success_criteria": "Both hive copies exist in %temp% after reg save returns.",
        "analyst_notes": {"triage": "reg.exe saving HKLM\\SAM or SYSTEM is rarely legitimate.",
                          "false_positives": "Some backup software."},
        "execute": {"shell": "cmd", "command": "reg save HKLM\\sam %temp%\\sam /y\nreg save HKLM\\system %temp%\\system /y\n"
                                               "if not exist %temp%\\sam exit /b 1\n"},
        "cleanup": {"shell": "cmd", "command": "del %temp%\\sam >nul 2>nul\ndel %temp%\\system >nul 2>nul\n",
                    "verify": "if exist %temp%\\sam exit /b 1\nif exist %temp%\\system exit /b 1\n"},
    })
    reg["source"]["changes"] = "Adds a success check and a verified cleanup."
    reg["safety"]["network_activity"] = "none"
    path.write_text(yaml.safe_dump(draft, sort_keys=False))
    sim_path, name = promote(repo, reg["id"][:8])

    assert sim_path == repo / "simulations" / "T1003.002" / "T1003.002.yaml"
    assert lint(repo) == []
    promoted = [t for t in load_all(repo) if t.technique == "T1003.002"]
    assert [t.name for t in promoted] == ["Registry dump of SAM, creds, and secrets"]
    remaining = yaml.safe_load(path.read_text())["tests"]
    assert [t["source"]["art_guid"] for t in remaining] == [SAM_TOOL]
    assert status_of(repo)["T1003.002"].state == "In progress"


def test_drafts_check_lists_everything_still_needed(repo):
    import_technique(repo, FX / "art", "T1003.002")
    report = check_drafts(repo, ["T1003.002"])
    items = "\n".join(i for tests in report.values() for test in tests.values() for i in test)
    assert "review: Set safety labels" in items
    assert "schema:" in items and "rule:" in items


# ---------------------------------------------------------------- recording validations
def test_record_validations_refuses_unverified_or_unpinned(repo, capsys):
    tests = load_all(repo)
    by_name = {t.name: t for t in tests}
    uname = by_name["Linux and macOS OS information with uname and release files"]
    procdump = by_name["LSASS dump with Sysinternals ProcDump"]
    schtasks = by_name["Create a scheduled task with schtasks.exe"]
    results = [
        {"test_id": uname.id, "outcome": "EXECUTED", "cleanup": "verified", "os": "linux"},
        {"test_id": procdump.id, "outcome": "EXECUTED", "cleanup": "verified", "os": "windows"},
        {"test_id": schtasks.id, "outcome": "EXECUTED", "cleanup": "VERIFY FAILED: artifacts may remain", "os": "windows"},
    ]
    resolver = Resolver(load_manifest(repo), cache_dir="/nonexistent", log=lambda m: None)
    _record_validations(repo, tests, results, "Ubuntu 24.04 6.8.0", resolver)
    records = yaml.safe_load((repo / VALIDATIONS).read_text())["validations"]
    assert [r["test_id"] for r in records] == [uname.id]
    assert records[0]["os_version"] == "Ubuntu 24.04 6.8.0" and records[0]["fingerprint"] == fingerprint(uname)
    out = capsys.readouterr().out
    assert "tools without a pinned sha256 (procdump)" in out and "cleanup was not verified" in out
