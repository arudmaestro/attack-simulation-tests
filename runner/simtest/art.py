"""Importing Atomic Red Team tests as drafts, checking drafts, and promoting them into simulations/.

Drafts live in drafts/<T>/<T>.yaml. They are never run and never documented. A draft becomes
part of the library only through `simtest promote`, which refuses it unless it passes every
schema and quality rule that curated tests must pass.
"""

from __future__ import annotations

import json
import re
import uuid
from pathlib import Path
from typing import Any

import yaml
from jsonschema import Draft202012Validator

from .coverage import load_art_index, load_catalog, load_exclusions
from .loader import TestCase, file_problems, lint_context, load_raw, simulation_files, quality_problems

EXECUTOR = {"command_prompt": "cmd", "powershell": "powershell", "sh": "sh", "bash": "bash", "manual": "manual"}
PLATFORM = {
    "windows": "windows", "linux": "linux", "macos": "macos",
    "iaas:aws": "aws", "iaas:azure": "azure", "iaas:gcp": "gcp",
    "azure-ad": "entra-id", "office-365": "m365", "google-workspace": "google-workspace",
    "containers": "containers", "kubernetes": "kubernetes",
}
INPUT_TYPES = {"string", "path", "integer", "float", "url"}
ART_FILE_URL = "https://github.com/redcanaryco/atomic-red-team/blob/master/atomics/{t}/{t}.yaml"


class ImportError_(Exception):
    pass


# ---------------------------------------------------------------------- YAML output
class _Dumper(yaml.SafeDumper):
    def increase_indent(self, flow=False, indentless=False):  # indent lists under their key
        return super().increase_indent(flow, False)

    def ignore_aliases(self, data):  # write repeated values out in full: test files are read by people
        return True


def _str_presenter(dumper, data):
    if "\n" in data:
        return dumper.represent_scalar("tag:yaml.org,2002:str", data, style="|")
    return dumper.represent_scalar("tag:yaml.org,2002:str", data)


_Dumper.add_representer(str, _str_presenter)


def dump_yaml(data: Any) -> str:
    return yaml.dump(data, Dumper=_Dumper, sort_keys=False, allow_unicode=True, width=110, indent=2)


def _block(text: Any) -> str:
    text = str(text or "").replace("\r\n", "\n").strip("\n")
    return "\n".join(line.rstrip() for line in text.splitlines()) + ("\n" if "\n" in text else "")


# ---------------------------------------------------------------------- import
def convert_atomic(technique: str, atomic: dict[str, Any]) -> dict[str, Any]:
    """One ART atomic test -> one SimTest draft test, with a review list of what a human must still do."""
    review: list[str] = [
        "Set safety labels deliberately; the imported values are conservative guesses.",
        "Write success_criteria and make execute exit non-zero when it is not met.",
        "Write analyst_notes (triage and false_positives).",
        "Describe how this test differs from ART in source.changes, or write 'None'.",
        "Run it in a lab and record a validation before relying on it.",
    ]
    executor = atomic.get("executor") or {}
    art_shell = executor.get("name", "")
    shell = EXECUTOR.get(art_shell)
    if shell is None:
        review.append(f"ART executor '{art_shell}' has no SimTest shell.")
        shell = "manual"

    platforms = []
    for p in atomic.get("supported_platforms") or []:
        if p in PLATFORM:
            platforms.append(PLATFORM[p])
        else:
            review.append(f"ART platform '{p}' has no SimTest equivalent; pick one or drop it.")
    platforms = sorted(set(platforms)) or ["windows"]

    command = executor.get("steps") if shell == "manual" else executor.get("command")
    cleanup_cmd = executor.get("cleanup_command")
    input_defaults = [str((spec or {}).get("default", "")) for spec in (atomic.get("input_arguments") or {}).values()]
    all_text = " ".join(str(x or "") for x in [command, cleanup_cmd] + input_defaults +
                        [d.get("prereq_command") for d in atomic.get("dependencies") or []] +
                        [d.get("get_prereq_command") for d in atomic.get("dependencies") or []])

    inputs: dict[str, Any] = {}
    for name, spec in (atomic.get("input_arguments") or {}).items():
        spec = spec or {}
        typ = str(spec.get("type", "string")).lower()
        if typ not in INPUT_TYPES:
            review.append(f"Input '{name}' has ART type '{spec.get('type')}'; imported as string.")
            typ = "string"
        default = spec.get("default", "")
        inputs[name] = {"description": str(spec.get("description") or name),
                        "type": typ,
                        "default": default if isinstance(default, (int, float)) and not isinstance(default, bool)
                        else str(default if default is not None else "")}

    dep_shell = EXECUTOR.get(atomic.get("dependency_executor_name") or "", shell)
    deps = []
    for dep in atomic.get("dependencies") or []:
        entry = {"description": str(dep.get("description") or "Prerequisite").strip()}
        entry["check"] = _block(dep.get("prereq_command"))
        if dep.get("get_prereq_command"):
            entry["install"] = _block(dep.get("get_prereq_command"))
        entry["shell"] = dep_shell if dep_shell != "manual" else shell
        deps.append(entry)

    for url in sorted(set(re.findall(r"https?://[^\s\"'`)]+", all_text))):
        review.append(f"Downloads {url}: move it to deps/manifest.yaml with a pinned sha256 and use #{{tool:...}}.")
    if "pathtoatomicsfolder" in all_text.lower():
        review.append("Replace PathToAtomicsFolder paths: tools via #{tool:...}, other files via an input.")
    if re.search(r"\b(iex|invoke-expression)\b.*(downloadstring|iwr|invoke-webrequest)", all_text, re.I | re.S):
        review.append("Runs remote code in memory: stage the script through deps/manifest.yaml instead.")
    if not cleanup_cmd:
        review.append("ART has no cleanup: add one, or confirm the test leaves nothing behind.")
    if shell == "manual":
        review.append("Manual test: check the steps read clearly for a human operator.")

    network = "internet" if re.search(r"https?://", all_text) else "none"
    test: dict[str, Any] = {
        "id": str(uuid.uuid4()),
        "name": str(atomic.get("name", "")).strip(),
        "description": _block(atomic.get("description")),
        "source": {"type": "art", "art_guid": str(atomic.get("auto_generated_guid", "")).lower(),
                   "art_name": str(atomic.get("name", "")).strip(), "changes": ""},
        "platforms": platforms,
        "privilege": "admin" if executor.get("elevation_required") else "user",
        "safety": {"risk": "medium", "prod_safe": False, "destructive": False,
                   "av_trigger_likely": True, "network_activity": network},
    }
    if inputs:
        test["input_arguments"] = inputs
    if deps:
        test["dependencies"] = deps
    test["execute"] = {"shell": shell, "command": _block(command)}
    test["success_criteria"] = ""
    test["cleanup"] = {"shell": shell if shell != "manual" else "powershell",
                       "command": _block(cleanup_cmd) or ("true" if shell in ("sh", "bash") else "echo Nothing to clean up")}
    test["analyst_notes"] = {"triage": "", "false_positives": ""}
    test["references"] = ["https://attack.mitre.org/techniques/" + technique.replace(".", "/") + "/",
                          ART_FILE_URL.format(t=technique)]
    test["review"] = review
    return test


def _draft_path(root: Path, technique: str) -> Path:
    return root / "drafts" / technique / f"{technique}.yaml"


def import_technique(root: Path, art_root: Path, technique: str) -> dict[str, int]:
    """Add every not-yet-handled ART test of a technique to its draft file. Never overwrites existing drafts."""
    from .coverage import art_files

    src = next((p for p in art_files(art_root) if p.stem == technique), None)
    if src is None:
        raise ImportError_(f"ART has no file for {technique} under {art_root}")
    art_doc = yaml.safe_load(src.read_text(encoding="utf-8")) or {}

    catalog = load_catalog(root)
    exclusions = load_exclusions(root)
    ported = {(t.data.get("source") or {}).get("art_guid") for t in load_raw(root, "simulations")}
    path = _draft_path(root, technique)
    draft = yaml.safe_load(path.read_text(encoding="utf-8")) if path.is_file() else None
    if not draft:
        tech = (catalog or {}).get("techniques", {}).get(technique, {})
        draft = {
            "attack_technique": technique,
            "display_name": tech.get("display_name") or str(art_doc.get("display_name", technique)),
            "tactics": tech.get("tactics") or [],
            "description": "",
            "tests": [],
        }
    drafted = {(t.get("source") or {}).get("art_guid") for t in draft["tests"]}

    counts = {"added": 0, "already_ported": 0, "excluded": 0, "already_drafted": 0}
    for atomic in art_doc.get("atomic_tests") or []:
        guid = str(atomic.get("auto_generated_guid", "")).lower()
        if guid in ported:
            counts["already_ported"] += 1
        elif guid in exclusions:
            counts["excluded"] += 1
        elif guid in drafted:
            counts["already_drafted"] += 1
        else:
            draft["tests"].append(convert_atomic(technique, atomic))
            counts["added"] += 1
    if counts["added"]:
        path.parent.mkdir(parents=True, exist_ok=True)
        header = ("# DRAFT imported from Atomic Red Team. Not run and not documented until promoted.\n"
                  "# Resolve each item under 'review', delete it, then run: simtest promote <test-id>\n")
        path.write_text(header + dump_yaml(draft), encoding="utf-8")
    return counts


# ---------------------------------------------------------------------- check and promote
def _validator(root: Path) -> Draft202012Validator:
    return Draft202012Validator(json.loads((root / "schema" / "test.schema.json").read_text(encoding="utf-8")))


def schema_errors_for(validator: Draft202012Validator, header: dict, test: dict) -> list[str]:
    doc = {k: header[k] for k in ("attack_technique", "display_name", "tactics", "description", "defenses") if k in header}
    doc["tests"] = [test]
    out = []
    for e in validator.iter_errors(doc):
        path = list(e.absolute_path)
        if path[:1] == ["tests"]:
            out.append(f"{'/'.join(str(x) for x in path[2:]) or '(test)'}: {e.message}")
        else:
            out.append(f"(file) {'/'.join(map(str, path)) or '(root)'}: {e.message}")
    return out


def check_drafts(root: Path, techniques: list[str] | None = None) -> dict[str, dict[str, list[str]]]:
    """Every remaining problem per draft test: review items, schema errors and quality-rule failures."""
    validator = _validator(root)
    ctx, _ = lint_context(root)
    report: dict[str, dict[str, list[str]]] = {}
    for path in simulation_files(root, "drafts"):
        doc = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        tech = str(doc.get("attack_technique", path.stem))
        if techniques and not any(tech == x.upper() or tech.startswith(x.upper() + ".") for x in techniques):
            continue
        for problem in file_problems(path, [], ctx):
            report.setdefault(tech, {}).setdefault("(file)", []).append(f"file: {problem.split(': ', 1)[-1]}")
        for test in doc.get("tests") or []:
            items = [f"review: {r}" for r in test.get("review") or []]
            clean = {k: v for k, v in test.items() if k != "review"}
            items += [f"schema: {e}" for e in schema_errors_for(validator, doc, clean)]
            tc = TestCase(tech, str(doc.get("display_name", "")), list(doc.get("tactics") or []), path, clean)
            items += [f"rule: {p.split(': ', 1)[-1]}" for p in quality_problems(tc, ctx)]
            report.setdefault(tech, {})[f"{test.get('id', '?')[:8]} {test.get('name', '')}"] = items
    return report


def promote(root: Path, test_id_prefix: str) -> tuple[Path, str]:
    """Move one draft test into simulations/ if, and only if, it passes every rule."""
    matches = []
    for path in simulation_files(root, "drafts"):
        doc = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        for i, test in enumerate(doc.get("tests") or []):
            if str(test.get("id", "")).startswith(test_id_prefix.lower()):
                matches.append((path, doc, i, test))
    if not matches:
        raise ImportError_(f"No draft test id starts with {test_id_prefix}")
    if len(matches) > 1:
        raise ImportError_(f"{test_id_prefix} matches {len(matches)} drafts; use more characters")
    draft_path, draft_doc, index, test = matches[0]
    tech = draft_doc["attack_technique"]

    if test.get("review"):
        raise ImportError_("Not promoted: resolve and delete every item under 'review' first:\n  - "
                           + "\n  - ".join(test["review"]))
    test = {k: v for k, v in test.items() if k != "review"}

    sim_path = root / "simulations" / tech / f"{tech}.yaml"
    header = yaml.safe_load(sim_path.read_text(encoding="utf-8")) if sim_path.is_file() else draft_doc
    errors = schema_errors_for(_validator(root), header, test)
    ctx, _ = lint_context(root)
    tc = TestCase(tech, header.get("display_name", ""), header.get("tactics", []), sim_path, test)
    errors += quality_problems(tc, ctx)
    existing = load_raw(root, "simulations")
    if any(t.id == test["id"] for t in existing):
        errors.append(f"test id {test['id']} already exists in simulations/")
    guid = (test.get("source") or {}).get("art_guid")
    if guid and any((t.data.get("source") or {}).get("art_guid") == guid for t in existing):
        errors.append(f"ART test {guid} is already ported")
    if errors:
        raise ImportError_("Not promoted. Fix these first:\n  - " + "\n  - ".join(errors))

    block = "\n".join(("  " + line) if line else "" for line in dump_yaml([test]).rstrip("\n").splitlines())
    before = sim_path.read_text(encoding="utf-8") if sim_path.is_file() else None
    if before is None:
        sim_path.parent.mkdir(parents=True, exist_ok=True)
        head = {k: draft_doc[k] for k in ("attack_technique", "display_name", "tactics", "description", "defenses")
                if k in draft_doc}
        text = dump_yaml(head) + "tests:\n" + block + "\n"
    else:
        text = before.rstrip("\n") + "\n\n" + block + "\n"
    sim_path.write_text(text, encoding="utf-8")

    # Re-check the whole file as written; roll back if anything is wrong.
    validator = _validator(root)
    from .loader import load_file

    file_tests, file_errors = load_file(sim_path, validator)
    problems = file_errors + file_problems(sim_path, file_tests, ctx)
    if problems:
        if before is None:
            sim_path.unlink()
        else:
            sim_path.write_text(before, encoding="utf-8")
        raise ImportError_("Not promoted; the written file failed checks and was rolled back:\n  - " + "\n  - ".join(problems))

    del draft_doc["tests"][index]
    if draft_doc["tests"]:
        header_comment = "".join(l + "\n" for l in draft_path.read_text(encoding="utf-8").splitlines() if l.startswith("#"))
        draft_path.write_text(header_comment + dump_yaml(draft_doc), encoding="utf-8")
    else:
        draft_path.unlink()
        if not any(draft_path.parent.iterdir()):
            draft_path.parent.rmdir()
    return sim_path, test["name"]
