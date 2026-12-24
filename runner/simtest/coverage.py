"""Coverage tracking: the ATT&CK catalog, the ART index, exclusions, lab validations and per-technique state.

Files under coverage/:
  attack-techniques.json  slim snapshot of MITRE ATT&CK Enterprise   (simtest sync-attack)
  art-index.json          every ART test by GUID, pinned to a commit (simtest sync-art)
  art-exclusions.yaml     ART tests deliberately not ported, with a reason
  validations.yaml        lab runs that proved a test works         (simtest run --record-validation)
  priorities.yaml         optional ordered list of techniques to curate first
"""

from __future__ import annotations

import hashlib
import json
import re
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

import yaml

from .deps import SHA256_RE
from .loader import TestCase

CATALOG = Path("coverage") / "attack-techniques.json"
ART_INDEX = Path("coverage") / "art-index.json"
THREATS = Path("coverage") / "threats.json"
EXCLUSIONS = Path("coverage") / "art-exclusions.yaml"
VALIDATIONS = Path("coverage") / "validations.yaml"
PRIORITIES = Path("coverage") / "priorities.yaml"

# ATT&CK v20 split defense-evasion into stealth and defense-impairment; the old name stays for older catalogs.
TACTIC_ORDER = [
    "reconnaissance", "resource-development", "initial-access", "execution", "persistence",
    "privilege-escalation", "stealth", "defense-impairment", "defense-evasion", "credential-access",
    "discovery", "lateral-movement", "collection", "command-and-control", "exfiltration", "impact",
]

# SimTest platform -> ATT&CK platform names that cover it.
PLATFORM_TO_ATTACK = {
    "windows": {"Windows"}, "linux": {"Linux"}, "macos": {"macOS"},
    "aws": {"IaaS"}, "azure": {"IaaS"}, "gcp": {"IaaS"},
    "entra-id": {"Identity Provider", "Azure AD"}, "m365": {"Office Suite", "Office 365", "SaaS"},
    "google-workspace": {"Office Suite", "Google Workspace", "SaaS"},
    "kubernetes": {"Containers"}, "containers": {"Containers"},
}

STATES = ["Lab validated", "Curated", "In progress", "Drafted", "Not started", "No ART coverage"]


class CoverageError(Exception):
    pass


# ---------------------------------------------------------------------- loading
def _read_json(root: Path, rel: Path) -> dict | None:
    path = root / rel
    return json.loads(path.read_text(encoding="utf-8")) if path.is_file() else None


def load_catalog(root: Path) -> dict | None:
    return _read_json(root, CATALOG)


def current_id(catalog: dict | None, technique: str) -> str:
    """The technique's ID in this version of ATT&CK. Older reports, and AI models, use IDs that MITRE has replaced."""
    technique = technique.strip().upper()
    return ((catalog or {}).get("replaced") or {}).get(technique, technique)


def load_threats(root: Path) -> dict | None:
    return _read_json(root, THREATS)


def load_art_index(root: Path) -> dict | None:
    return _read_json(root, ART_INDEX)


def load_exclusions(root: Path) -> dict[str, str]:
    path = root / EXCLUSIONS
    if not path.is_file():
        return {}
    data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    out = {}
    for guid, entry in (data.get("exclusions") or {}).items():
        reason = entry.get("reason") if isinstance(entry, dict) else entry
        if not reason or not str(reason).strip():
            raise CoverageError(f"{EXCLUSIONS}: exclusion {guid} has no reason")
        out[str(guid)] = str(reason).strip()
    return out


def load_validations(root: Path) -> list[dict[str, Any]]:
    path = root / VALIDATIONS
    if not path.is_file():
        return []
    return (yaml.safe_load(path.read_text(encoding="utf-8")) or {}).get("validations") or []


def load_priorities(root: Path) -> list[str]:
    path = root / PRIORITIES
    if not path.is_file():
        return []
    return [str(x).upper() for x in (yaml.safe_load(path.read_text(encoding="utf-8")) or {}).get("techniques") or []]


def fingerprint(t: TestCase) -> str:
    """Hash of a test's content. A lab validation only counts while the test is unchanged."""
    return hashlib.sha256(json.dumps(t.data, sort_keys=True).encode()).hexdigest()[:16]


# ---------------------------------------------------------------------- ATT&CK sync
def parse_stix(bundle: dict) -> dict:
    """Slim snapshot of Enterprise ATT&CK techniques from MITRE's STIX bundle."""
    version = "unknown"
    patterns: dict[str, dict] = {}
    for obj in bundle.get("objects", []):
        if obj.get("type") == "x-mitre-collection" and obj.get("x_mitre_version"):
            version = str(obj["x_mitre_version"])
        if obj.get("type") != "attack-pattern" or obj.get("revoked") or obj.get("x_mitre_deprecated"):
            continue
        ext = next((r for r in obj.get("external_references", []) if r.get("source_name") == "mitre-attack"), None)
        if not ext or not str(ext.get("external_id", "")).startswith("T"):
            continue
        tactics = [p["phase_name"] for p in obj.get("kill_chain_phases", []) if p.get("kill_chain_name") == "mitre-attack"]
        if not tactics:
            continue  # not Enterprise
        patterns[ext["external_id"]] = {
            "name": obj["name"],
            "tactics": sorted(tactics, key=lambda x: TACTIC_ORDER.index(x) if x in TACTIC_ORDER else 99),
            "platforms": sorted(obj.get("x_mitre_platforms", [])),
            "is_subtechnique": bool(obj.get("x_mitre_is_subtechnique")),
        }
    for tid, tech in patterns.items():
        if tech["is_subtechnique"]:
            parent = tid.split(".")[0]
            tech["parent"] = parent
            parent_name = patterns.get(parent, {}).get("name", parent)
            tech["display_name"] = f"{parent_name}: {tech['name']}"
        else:
            tech["display_name"] = tech["name"]
    return {
        "attack_version": version,
        "domain": "enterprise-attack",
        "generated": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "techniques": dict(sorted(patterns.items())),
        "replaced": _replaced(bundle, patterns),
    }


def _replaced(bundle: dict, live: dict[str, dict]) -> dict[str, str]:
    """Retired technique ID -> the ID that took its place."""
    ids = {o["id"]: _attack_id(o) for o in bundle.get("objects", []) if o.get("type") == "attack-pattern" and o.get("id")}
    step = {ids.get(o.get("source_ref")): ids.get(o.get("target_ref")) for o in bundle.get("objects", [])
            if o.get("type") == "relationship" and o.get("relationship_type") == "revoked-by"}
    out = {}
    for old in step:
        new, seen = old, set()
        while new in step and new not in live and new not in seen:
            seen.add(new)
            new = step[new]
        if old and old != new and old not in live and new in live:
            out[old] = new
    return dict(sorted(out.items()))


THREAT_TYPES = {"intrusion-set": "group", "malware": "malware", "tool": "tool", "campaign": "campaign"}
_SOFTWARE_LINK = re.compile(r"\]\(https?://attack\.mitre\.org/software/(S\d{4})")


def _attack_id(obj: dict) -> str | None:
    return next((r.get("external_id") for r in obj.get("external_references", [])
                 if r.get("source_name") == "mitre-attack"), None)


def _plain_text(text: str | None) -> str:
    """MITRE's descriptions without citations and link targets, on one line."""
    text = re.sub(r"\(Citation:[^)]*\)", "", text or "")
    text = re.sub(r"\[([^\]]+)\]\(https?://[^)]*\)", r"\1", text)
    text = re.sub(r"</?code>", "`", text)
    return " ".join("".join(c if c.isprintable() else " " for c in text).split())


def parse_threats(bundle: dict) -> dict:
    """Groups, campaigns and software from MITRE's STIX bundle, with how each one uses each technique."""
    known = parse_stix(bundle)
    live = {o["id"]: o for o in bundle.get("objects", [])
            if o.get("id") and not o.get("revoked") and not o.get("x_mitre_deprecated")}
    threats: dict[str, dict] = {}
    for obj in live.values():
        tid = _attack_id(obj)
        if obj.get("type") in THREAT_TYPES and tid:
            names = obj.get("aliases") or obj.get("x_mitre_aliases") or []
            threats[tid] = {
                "name": obj["name"], "type": THREAT_TYPES[obj["type"]],
                "aliases": [a for a in names if a != obj["name"]],
                "description": re.split(r"(?<=[a-z0-9)\"]\.) ", _plain_text(obj.get("description")))[0],
                "platforms": sorted(obj.get("x_mitre_platforms") or []),
                "software": [], "techniques": {}, "named_tools": {},
            }
    for rel in live.values():
        if rel.get("type") != "relationship" or rel.get("relationship_type") != "uses":
            continue
        source, target = live.get(rel.get("source_ref")), live.get(rel.get("target_ref"))
        if not source or not target:
            continue
        a, b = _attack_id(source), _attack_id(target)
        if a not in threats:
            continue
        if b in threats:
            threats[a]["software"].append(b)
        elif b in known["techniques"]:
            threats[a]["techniques"][b] = _plain_text(rel.get("description"))
            tools = sorted(set(_SOFTWARE_LINK.findall(rel.get("description") or "")) - {a})
            if tools:
                threats[a]["named_tools"][b] = tools
    for t in threats.values():
        t["software"] = sorted(set(t["software"]))
        t["techniques"] = dict(sorted(t["techniques"].items()))
        t["named_tools"] = dict(sorted(t["named_tools"].items()))
    return {"attack_version": known["attack_version"], "threats": dict(sorted(threats.items()))}


def write_threats(root: Path, catalog: dict) -> None:
    """One line per threat keeps the file small and its changes readable."""
    rows = ",\n".join(f"{json.dumps(k)}: {json.dumps(v, ensure_ascii=False, separators=(',', ':'))}"
                      for k, v in catalog["threats"].items())
    out = root / THREATS
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(f'{{"attack_version": {json.dumps(catalog["attack_version"])}, "threats": {{\n{rows}\n}}}}\n',
                   encoding="utf-8")


def sync_attack(root: Path, stix_path: Path) -> dict:
    bundle = json.loads(stix_path.read_text(encoding="utf-8"))
    catalog = parse_stix(bundle)
    if not catalog["techniques"]:
        raise CoverageError(f"{stix_path} contains no Enterprise ATT&CK techniques")
    out = root / CATALOG
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(catalog, indent=1) + "\n", encoding="utf-8")
    write_threats(root, parse_threats(bundle))
    return catalog


# ---------------------------------------------------------------------- ART sync
def _git_head(repo: Path) -> str | None:
    head = repo / ".git" / "HEAD"
    if not head.is_file():
        return None
    ref = head.read_text().strip()
    if not ref.startswith("ref:"):
        return ref
    ref = ref.split(" ", 1)[1]
    loose = repo / ".git" / ref
    if loose.is_file():
        return loose.read_text().strip()
    packed = repo / ".git" / "packed-refs"
    if packed.is_file():
        for line in packed.read_text().splitlines():
            if line.endswith(" " + ref):
                return line.split(" ", 1)[0]
    return None


def art_files(art_root: Path) -> list[Path]:
    atomics = art_root / "atomics" if (art_root / "atomics").is_dir() else art_root
    return sorted(p for p in atomics.glob("T*/T*.yaml") if p.parent.name == p.stem)


def sync_art(root: Path, art_root: Path, ref: str | None = None) -> dict:
    files = art_files(art_root)
    if not files:
        raise CoverageError(f"No ART atomics found under {art_root} (expected atomics/T*/T*.yaml)")
    tests: dict[str, dict] = {}
    problems: list[str] = []
    for path in files:
        doc = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        technique = str(doc.get("attack_technique", path.stem)).upper()
        for n, atomic in enumerate(doc.get("atomic_tests") or [], 1):
            guid = str(atomic.get("auto_generated_guid") or "").lower()
            if not guid:
                problems.append(f"{path.name} test {n} has no GUID")
                continue
            if guid in tests:
                problems.append(f"duplicate ART GUID {guid}")
            tests[guid] = {
                "technique": technique,
                "number": n,
                "name": atomic.get("name", ""),
                "platforms": atomic.get("supported_platforms", []),
                "executor": (atomic.get("executor") or {}).get("name", ""),
            }
    index = {
        "art_ref": ref or _git_head(art_root) or "unknown",
        "generated": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "test_count": len(tests),
        "problems": problems,
        "tests": dict(sorted(tests.items(), key=lambda kv: (kv[1]["technique"], kv[1]["number"]))),
    }
    out = root / ART_INDEX
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(index, indent=1) + "\n", encoding="utf-8")
    return index


# ---------------------------------------------------------------------- status
@dataclass
class TechniqueStatus:
    technique: str
    name: str
    tactics: list[str]
    art_total: int = 0
    ported: int = 0
    drafted: int = 0
    excluded: int = 0
    extras: int = 0
    tests: int = 0
    validated: int = 0
    unpinned_tools: list[str] = field(default_factory=list)
    state: str = "Not started"

    @property
    def remaining(self) -> int:
        return self.art_total - self.ported - self.excluded


def current_validations(root: Path, tests: Iterable[TestCase]) -> dict[str, list[dict]]:
    """Validation records per test id, keeping only those that match the test's current content."""
    prints = {t.id: fingerprint(t) for t in tests}
    out: dict[str, list[dict]] = defaultdict(list)
    for rec in load_validations(root):
        if prints.get(rec.get("test_id")) == rec.get("fingerprint"):
            out[rec["test_id"]].append(rec)
    return out


def compute_status(root: Path, simulations: list[TestCase], drafts: list[TestCase],
                   manifest_tools: dict[str, Any]) -> tuple[dict[str, TechniqueStatus], dict]:
    catalog = load_catalog(root)
    if catalog is None:
        raise CoverageError(f"{CATALOG} is missing. Run 'simtest sync-attack' first.")
    art = load_art_index(root) or {"tests": {}}
    exclusions = load_exclusions(root)
    validations = current_validations(root, simulations)

    art_by_tech: dict[str, set[str]] = defaultdict(set)
    for guid, info in art["tests"].items():
        art_by_tech[info["technique"]].add(guid)

    status: dict[str, TechniqueStatus] = {}
    for tid, tech in catalog["techniques"].items():
        status[tid] = TechniqueStatus(tid, tech["display_name"], tech["tactics"], art_total=len(art_by_tech.get(tid, ())))

    ported_guids: set[str] = set()
    for t in simulations:
        st = status.get(t.technique)
        if st is None:
            continue
        st.tests += 1
        src = t.data.get("source", {})
        if src.get("type") == "art" and src.get("art_guid") in art_by_tech.get(t.technique, ()):
            if src["art_guid"] not in ported_guids:
                st.ported += 1
                ported_guids.add(src["art_guid"])
        elif src.get("type") == "original":
            st.extras += 1
        if validations.get(t.id):
            st.validated += 1
        for tool in t.tools:
            spec = manifest_tools.get(tool, {})
            if not SHA256_RE.match(str(spec.get("sha256", "")).strip().lower()):
                if tool not in st.unpinned_tools:
                    st.unpinned_tools.append(tool)

    drafted_guids = {t.data.get("source", {}).get("art_guid") for t in drafts}
    for tid, st in status.items():
        guids = art_by_tech.get(tid, set())
        st.excluded = len(guids & set(exclusions))
        st.drafted = len((guids & drafted_guids) - ported_guids - set(exclusions))
        if st.tests and st.remaining <= 0:
            st.state = "Lab validated" if st.validated == st.tests and not st.unpinned_tools else "Curated"
        elif st.tests:
            st.state = "In progress"
        elif st.drafted:
            st.state = "Drafted"
        elif st.art_total == 0:
            st.state = "No ART coverage"
        else:
            st.state = "Not started"

    meta = {
        "attack_version": catalog.get("attack_version"),
        "art_ref": art.get("art_ref", "not synced"),
        "art_tests_for_retired_techniques": sorted(
            g for g, info in art["tests"].items() if info["technique"] not in catalog["techniques"]),
        "exclusions_unknown": sorted(g for g in exclusions if g not in art["tests"]),
    }
    return status, meta


def next_batch(root: Path, status: dict[str, TechniqueStatus], size: int) -> list[TechniqueStatus]:
    """Techniques to curate next: priorities.yaml first, then those with the most ART tests."""
    open_states = {"In progress", "Drafted", "Not started"}
    candidates = [s for s in status.values() if s.state in open_states]
    priorities = load_priorities(root)
    rank = {tid: i for i, tid in enumerate(priorities)}
    candidates.sort(key=lambda s: (rank.get(s.technique, len(rank)), s.state != "In progress", -s.art_total, s.technique))
    return candidates[:size]


# ---------------------------------------------------------------------- reports
def coverage_markdown(status: dict[str, TechniqueStatus], meta: dict) -> str:
    rows = sorted(status.values(), key=lambda s: s.technique)
    states = Counter(s.state for s in rows)
    art_total = sum(s.art_total for s in rows)
    art_done = sum(s.ported + s.excluded for s in rows)
    out = [
        "# Coverage",
        "",
        "<!-- Generated by `simtest coverage`. Do not edit by hand. -->",
        "",
        f"ATT&CK Enterprise v{meta['attack_version']} · ART at `{str(meta['art_ref'])[:12]}`",
        "",
        "| | |",
        "|---|---|",
        f"| Techniques and sub-techniques | {len(rows)} |",
    ]
    for state in STATES:
        out.append(f"| {state} | {states.get(state, 0)} |")
    out += [
        f"| ART tests ported or excluded | {art_done} / {art_total} |",
        f"| Original tests (beyond ART) | {sum(s.extras for s in rows)} |",
        f"| Tests lab validated | {sum(s.validated for s in rows)} / {sum(s.tests for s in rows)} |",
        "",
        "## By tactic",
        "",
        "| Tactic | Techniques | Curated or validated | ART tests remaining |",
        "|---|---|---|---|",
    ]
    for tactic in TACTIC_ORDER:
        in_tactic = [s for s in rows if tactic in s.tactics]
        if not in_tactic:
            continue
        done = sum(1 for s in in_tactic if s.state in ("Curated", "Lab validated"))
        out.append(f"| {tactic} | {len(in_tactic)} | {done} | {sum(max(s.remaining, 0) for s in in_tactic)} |")
    out += ["", "## Techniques", "",
            "| Technique | Name | State | ART | Ported | Excluded | Drafted | Extras | Validated |",
            "|---|---|---|---|---|---|---|---|---|"]
    for s in rows:
        validated = f"{s.validated}/{s.tests}" if s.tests else "-"
        link = f"[{s.technique}](simulations/{s.technique}/{s.technique}.md)" if s.tests else s.technique
        out.append(f"| {link} | {s.name} | {s.state} | {s.art_total} | {s.ported} | {s.excluded} | "
                   f"{s.drafted} | {s.extras} | {validated} |")
    if meta["art_tests_for_retired_techniques"]:
        out += ["", f"ART tests for retired techniques (not counted): {len(meta['art_tests_for_retired_techniques'])}"]
    return "\n".join(out) + "\n"


STATE_COLORS = {
    "Lab validated": "#238b45", "Curated": "#74c476", "In progress": "#fdae6b",
    "Drafted": "#fee6ce", "Not started": "#f0f0f0", "No ART coverage": "#d9d9d9",
}


def coverage_layer(status: dict[str, TechniqueStatus], meta: dict) -> dict:
    techniques = [{
        "techniqueID": s.technique,
        "color": STATE_COLORS[s.state],
        "score": s.tests,
        "comment": f"{s.state}. ART {s.art_total}, ported {s.ported}, excluded {s.excluded}, "
                   f"extras {s.extras}, validated {s.validated}/{s.tests}",
        "enabled": True,
    } for s in sorted(status.values(), key=lambda s: s.technique) if s.state != "Not started"]
    return {
        "name": "SimTest coverage status",
        "versions": {"layer": "4.5"},
        "domain": "enterprise-attack",
        "description": f"ATT&CK v{meta['attack_version']}. Colour is the curation state; score is the number of curated tests.",
        "techniques": techniques,
        "legendItems": [{"label": k, "color": v} for k, v in STATE_COLORS.items()],
        "showTacticRowBackground": True,
        "selectSubtechniquesWithParent": False,
    }
