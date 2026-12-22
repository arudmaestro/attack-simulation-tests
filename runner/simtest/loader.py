"""Loading, schema-checking, linting and filtering simulation files."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable

import yaml
from jsonschema import Draft202012Validator

RISK_ORDER = {"low": 0, "medium": 1, "high": 2}

# The same safe loader, in C where PyYAML has it: the whole library loads several times faster.
_YAML = getattr(yaml, "CSafeLoader", yaml.SafeLoader)

# Platforms reached through an API or CLI (kubectl, aws, az, ...) rather than a host OS. Their tests run
# from the operator's machine, so their tools run on whatever OS that machine has.
CONTROL_PLANE = {"aws", "azure", "gcp", "entra-id", "m365", "google-workspace", "kubernetes", "containers"}


@dataclass
class TestCase:
    technique: str
    display_name: str
    tactics: list[str]
    source_file: Path
    data: dict[str, Any] = field(repr=False)

    # Convenience accessors -------------------------------------------------
    @property
    def id(self) -> str:
        return self.data["id"]

    @property
    def name(self) -> str:
        return self.data["name"]

    @property
    def platforms(self) -> list[str]:
        return self.data["platforms"]

    @property
    def safety(self) -> dict[str, Any]:
        return self.data["safety"]

    @property
    def risk(self) -> str:
        return self.safety["risk"]

    @property
    def privilege(self) -> str:
        return self.data["privilege"]

    @property
    def threat_actors(self) -> list[str]:
        return self.data.get("threat_actors", [])

    @property
    def dependencies(self) -> list[dict[str, Any]]:
        return self.data.get("dependencies", [])

    @property
    def tools(self) -> list[str]:
        return [d["tool"] for d in self.dependencies if "tool" in d]

    @property
    def feeds(self) -> dict[str, str]:
        """Inputs the runner fills with live malicious destinations: {input name: feed kind}."""
        return {k: v["feed"] for k, v in (self.data.get("input_arguments") or {}).items() if v.get("feed")}

    def defaults(self) -> dict[str, str]:
        return {k: str(v["default"]) for k, v in self.data.get("input_arguments", {}).items()}


class SimulationError(Exception):
    pass


def _schema(root: Path, name: str) -> Draft202012Validator:
    with (root / "schema" / name).open(encoding="utf-8") as fh:
        return Draft202012Validator(json.load(fh))


def simulation_files(root: Path, folder: str = "simulations") -> list[Path]:
    return sorted(p for p in (root / folder).glob("T*/T*.yaml") if p.parent.name == p.stem)


def load_file(path: Path, validator: Draft202012Validator) -> tuple[list[TestCase], list[str]]:
    """Load one simulation file. Returns (tests, schema errors)."""
    try:
        with path.open(encoding="utf-8") as fh:
            doc = yaml.load(fh, Loader=_YAML)
    except yaml.YAMLError as exc:
        return [], [f"{path}: YAML error: {exc}"]
    errors = [
        f"{path}: {'/'.join(str(p) for p in err.absolute_path) or '(root)'}: {err.message}"
        for err in sorted(validator.iter_errors(doc), key=lambda e: list(map(str, e.absolute_path)))
    ]
    if errors:
        return [], errors
    tests = [
        TestCase(doc["attack_technique"], doc["display_name"], doc["tactics"], path, t)
        for t in doc["tests"]
    ]
    return tests, []


def load_all(root: Path, strict: bool = True, folder: str = "simulations") -> list[TestCase]:
    validator = _schema(root, "test.schema.json")
    tests: list[TestCase] = []
    errors: list[str] = []
    for path in simulation_files(root, folder):
        file_tests, file_errors = load_file(path, validator)
        tests.extend(file_tests)
        errors.extend(file_errors)
    if errors and strict:
        raise SimulationError("Simulation files failed schema validation:\n  " + "\n  ".join(errors))
    return tests


def load_manifest(root: Path) -> dict[str, Any]:
    path = root / "deps" / "manifest.yaml"
    with path.open(encoding="utf-8") as fh:
        doc = yaml.load(fh, Loader=_YAML) or {"tools": {}}
    errors = [err.message for err in _schema(root, "manifest.schema.json").iter_errors(doc)]
    if errors:
        raise SimulationError(f"{path} failed schema validation:\n  " + "\n  ".join(errors))
    return doc


def _count_in(obj: Any, needle: str) -> int:
    if isinstance(obj, str):
        return obj.count(needle)
    if isinstance(obj, dict):
        return sum(_count_in(v, needle) for v in obj.values())
    if isinstance(obj, list):
        return sum(_count_in(v, needle) for v in obj)
    return 0


URL_RE = re.compile(r"https?://", re.IGNORECASE)
# XML namespace declarations (xmlns="http://...") name a schema; nothing is downloaded.
XMLNS_RE = re.compile(r"""\bxmlns(:\w+)?\s*=\s*["'][^"']*["']""", re.IGNORECASE)
# A listener the test itself runs on the loopback address is not a download source.
LOOPBACK_URL_RE = re.compile(r"https?://(127\.0\.0\.1|localhost|\[::1\])(?=[:/\s\"']|$)", re.IGNORECASE)
ARG_REF = re.compile(r"#\{([A-Za-z0-9_]+)\}")
TOOL_REF = re.compile(r"#\{tool:([a-z0-9_.-]+)\}")
BUILTIN_ARGS = {"run_id", "tools_dir"}
NOOP_LINE = re.compile(r"^\s*(true|:|exit 0|exit /b 0|@?echo\b.*|write-output\b.*|write-host\b.*|rem\b.*|#.*)?\s*$",
                       re.IGNORECASE)
FAIL_PATH = {
    # PowerShell -File does not pass a native command's exit code through, so an explicit failure is required.
    "powershell": re.compile(r"\bexit\s+[1-9]|\bthrow\b", re.IGNORECASE),
    "cmd": re.compile(r"\bexit\s+/b\s+[1-9]", re.IGNORECASE),
    "bash": re.compile(r"\bexit\s+[1-9]|\bset\s+-e\b"),
    "sh": re.compile(r"\bexit\s+[1-9]|\bset\s+-e\b"),
}


def _is_noop(command: str) -> bool:
    return all(NOOP_LINE.match(line) for line in (command or "").splitlines())


def quality_problems(t: TestCase, ctx: dict[str, Any]) -> list[str]:
    """Quality rules for one test, beyond the schema. Works on incomplete drafts too."""
    d = t.data
    where = f"{t.source_file.name} [{d.get('name', d.get('id', '?'))}]"
    out: list[str] = []
    execute = d.get("execute") or {}
    cleanup = d.get("cleanup") or {}
    shell = execute.get("shell", "")
    command = execute.get("command", "")
    safety = d.get("safety") or {}

    # In a .cmd file a FOR variable needs %%x; ART's commands are written for an interactive prompt (%x).
    if shell == "cmd":
        for line in command.splitlines():
            if re.search(r"(?i)\bfor\b", line) and re.search(r"(?<!%)%[a-z](?![a-z0-9_%])", line, re.I):
                out.append(f"{where}: cmd FOR loop variables must be written %%x in a script, not %x: {line.strip()[:60]}")
                break

    # Success must be checked, not assumed.
    if shell in FAIL_PATH:
        single = len([x for x in command.strip().splitlines() if x.strip()]) <= 1
        if not FAIL_PATH[shell].search(command) and (shell == "powershell" or not single):
            out.append(f"{where}: execute has no failure path; it must exit non-zero when success_criteria is not met")

    # Cleanup must be proven when it does anything.
    if cleanup.get("command") and not _is_noop(cleanup["command"]) and not cleanup.get("verify"):
        out.append(f"{where}: cleanup changes the system but has no verify command")

    # Downloads go through deps/manifest.yaml (hash-pinned), never straight from a URL.
    texts = {"execute": command, "cleanup": cleanup.get("command", ""), "verify": cleanup.get("verify", "")}
    for i, dep in enumerate(t.dependencies):
        texts[f"dependency {i + 1} check"] = dep.get("check", "")
        texts[f"dependency {i + 1} install"] = dep.get("install", "")
    for label, text in texts.items():
        if URL_RE.search(LOOPBACK_URL_RE.sub("", XMLNS_RE.sub("", text or ""))) and safety.get("network_activity") != "internet":
            out.append(f"{where}: {label} contains a URL; fetch tools through deps/manifest.yaml instead")
        if "pathtoatomicsfolder" in (text or "").lower():
            out.append(f"{where}: {label} still uses ART's PathToAtomicsFolder")
        for ref in ARG_REF.findall(text or ""):
            if ref not in d.get("input_arguments", {}) and ref not in BUILTIN_ARGS:
                out.append(f"{where}: #{{{ref}}} is used in {label} but not declared in input_arguments")
        for tool_ref in TOOL_REF.findall(text or ""):
            if tool_ref not in t.tools:
                out.append(f"{where}: #{{tool:{tool_ref}}} is used but '{tool_ref}' is not a dependency")
    used = " ".join(texts.values())
    for name in d.get("input_arguments", {}) or {}:
        if f"#{{{name}}}" not in used:
            out.append(f"{where}: input '{name}' is declared but never used")

    for tool in t.tools:
        spec = ctx["manifest_tools"].get(tool)
        if spec is None:
            out.append(f"{where}: tool '{tool}' is not in deps/manifest.yaml")
        elif not set(t.platforms) & (set(spec["platforms"]) | CONTROL_PLANE):
            out.append(f"{where}: tool '{tool}' does not support any of {t.platforms}")

    # Registry values the runner saves and restores must be real Windows values the test touches.
    reg = d.get("registry") or []
    if reg and set(t.platforms) != {"windows"}:
        out.append(f"{where}: registry entries are only for Windows-only tests")
    if cleanup.get("after_restore") and not reg:
        out.append(f"{where}: cleanup.after_restore only runs after a registry restore, so the test needs registry entries")
    flat = re.sub(r"\s+", " ", command.replace('"', "").replace("'", "")).lower()
    for item in reg:
        tail = item["key"].split("\\")[-1].lower()
        name = (item.get("value") or "").lower()
        if (name and name not in flat) or (not name and tail not in flat):
            out.append(f"{where}: registry entry {item['key']} [{item.get('value') or '(default)'}] does not appear in execute")

    # Tests that contact live malicious hosts are opt-in, and say what happened to each destination.
    if t.feeds:
        if safety.get("prod_safe") or safety.get("risk") == "low":
            out.append(f"{where}: tests with a feed input contact live malicious hosts; they need prod_safe: false and risk medium or high")
        if safety.get("network_activity") != "internet":
            out.append(f"{where}: tests with a feed input need network_activity: internet")
        if "SIMTEST-DEST" not in command:
            out.append(f"{where}: tests with a feed input must print a SIMTEST-DEST| line for each destination")
        for name, kind in t.feeds.items():
            if str(d["input_arguments"][name].get("default", "")) != "":
                out.append(f"{where}: feed input '{name}' must have an empty default; live destinations never go in the repository")
            if kind != "c2-domains" and not any(n.startswith("confirm_") for n in d["input_arguments"]):
                out.append(f"{where}: connecting to live malicious hosts needs a confirm_* input")

    if safety.get("av_trigger_likely") and safety.get("prod_safe"):
        out.append(f"{where}: av_trigger_likely tests should not be marked prod_safe")

    attack_url = "https://attack.mitre.org/techniques/" + t.technique.replace(".", "/") + "/"
    if attack_url not in (d.get("references") or []):
        out.append(f"{where}: references must include {attack_url}")

    # Against the ATT&CK catalog, when it has been synced.
    catalog = ctx.get("catalog")
    if catalog:
        tech = catalog["techniques"].get(t.technique)
        if tech is None:
            out.append(f"{where}: {t.technique} is not a current ATT&CK technique (deprecated, revoked or mistyped)")
        else:
            attack_platforms = set(tech["platforms"])
            for platform in t.platforms:
                # ATT&CK lists only "PRE" for reconnaissance and resource development: they run from the
                # attacker's own infrastructure, which the operator's Windows, Linux or macOS host stands in for.
                if attack_platforms == {"PRE"} and platform in PRE_OPERATOR_PLATFORMS:
                    continue
                if not PLATFORM_ATTACK_NAMES.get(platform, set()) & attack_platforms:
                    out.append(f"{where}: ATT&CK does not list {platform} for {t.technique} ({', '.join(sorted(attack_platforms))})")

    # Against the ART index, when it has been synced.
    src = d.get("source") or {}
    art = ctx.get("art_index")
    if art and src.get("type") == "art":
        info = art["tests"].get(src.get("art_guid", ""))
        if info is None:
            out.append(f"{where}: ART GUID {src.get('art_guid')} is not in the ART index")
        elif info["technique"] != t.technique:
            out.append(f"{where}: ART GUID {src['art_guid']} belongs to {info['technique']}, not {t.technique}")
    return out


PRE_OPERATOR_PLATFORMS = {"windows", "linux", "macos"}
PLATFORM_ATTACK_NAMES = {
    "windows": {"Windows"}, "linux": {"Linux"}, "macos": {"macOS"},
    "aws": {"IaaS"}, "azure": {"IaaS"}, "gcp": {"IaaS"},
    "entra-id": {"Identity Provider", "Azure AD"}, "m365": {"Office Suite", "Office 365", "SaaS"},
    "google-workspace": {"Office Suite", "Google Workspace", "SaaS"},
    "kubernetes": {"Containers"}, "containers": {"Containers"},
}


def lint_context(root: Path) -> tuple[dict[str, Any], list[str]]:
    problems: list[str] = []
    try:
        manifest_tools = load_manifest(root)["tools"]
    except SimulationError as exc:
        problems.append(str(exc))
        manifest_tools = {}
    ctx: dict[str, Any] = {"manifest_tools": manifest_tools, "catalog": None, "art_index": None}
    catalog_path = root / "coverage" / "attack-techniques.json"
    art_path = root / "coverage" / "art-index.json"
    if catalog_path.is_file():
        ctx["catalog"] = json.loads(catalog_path.read_text(encoding="utf-8"))
    if art_path.is_file():
        ctx["art_index"] = json.loads(art_path.read_text(encoding="utf-8"))
    return ctx, problems


def file_problems(path: Path, file_tests: list[TestCase], ctx: dict[str, Any]) -> list[str]:
    out: list[str] = []
    # In YAML, " #" in an unquoted value starts a comment, silently cutting "... #{arg}" off.
    text = path.read_text(encoding="utf-8")
    raw = text.count("#{")
    try:
        parsed = _count_in(yaml.safe_load(text), "#{")
    except yaml.YAMLError:
        parsed = raw  # the YAML error itself is reported elsewhere
    if parsed != raw:
        out.append(f"{path}: {raw - parsed} '#{{...}}' placeholder(s) were swallowed as YAML comments. "
                   "Quote values that contain ' #{', or use a | block.")
    if file_tests:
        tech = file_tests[0].technique
        if path.parent.name != tech or path.stem != tech:
            out.append(f"{path}: folder and file name must match attack_technique {tech}")
        catalog = ctx.get("catalog")
        entry = catalog["techniques"].get(tech) if catalog else None
        if entry:
            if file_tests[0].display_name != entry["display_name"]:
                out.append(f"{path}: display_name should be ATT&CK's \"{entry['display_name']}\"")
            extra = set(file_tests[0].tactics) - set(entry["tactics"])
            if extra:
                out.append(f"{path}: tactics {sorted(extra)} are not ATT&CK tactics of {tech} ({', '.join(entry['tactics'])})")
    return out


def load_raw(root: Path, folder: str) -> list[TestCase]:
    """Load tests without schema validation (for drafts, which are incomplete by design)."""
    tests: list[TestCase] = []
    for path in simulation_files(root, folder):
        try:
            doc = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        except yaml.YAMLError:
            continue
        for t in doc.get("tests") or []:
            if isinstance(t, dict):
                tests.append(TestCase(str(doc.get("attack_technique", path.stem)), str(doc.get("display_name", "")),
                                      list(doc.get("tactics") or []), path, t))
    return tests


def lint(root: Path, folder: str = "simulations") -> list[str]:
    """All quality checks beyond loading. Returns a list of problems (empty means OK)."""
    validator = _schema(root, "test.schema.json")
    ctx, problems = lint_context(root)
    tests: list[TestCase] = []
    for path in simulation_files(root, folder):
        file_tests, file_errors = load_file(path, validator)
        problems.extend(file_errors)
        problems.extend(file_problems(path, file_tests, ctx))
        tests.extend(file_tests)

    seen_ids: dict[str, Path] = {}
    seen_art: dict[str, str] = {}
    for t in tests:
        if t.id in seen_ids:
            problems.append(f"{t.source_file.name} [{t.name}]: duplicate test id {t.id} (also in {seen_ids[t.id].name})")
        seen_ids[t.id] = t.source_file
        guid = (t.data.get("source") or {}).get("art_guid")
        if guid:
            if guid in seen_art:
                problems.append(f"{t.source_file.name} [{t.name}]: ART test {guid} is already ported as '{seen_art[guid]}'")
            seen_art[guid] = t.name
        problems.extend(quality_problems(t, ctx))
    return problems


def filter_tests(
    tests: Iterable[TestCase],
    techniques: list[str] | None = None,
    tactics: list[str] | None = None,
    platforms: list[str] | None = None,
    test_ids: list[str] | None = None,
    actors: list[str] | None = None,
    max_risk: str | None = None,
    prod_safe_only: bool = False,
) -> list[TestCase]:
    out = []
    for t in tests:
        if techniques and not any(t.technique == x.upper() or t.technique.startswith(x.upper() + ".") for x in techniques):
            continue
        if tactics and not set(tactics) & set(t.tactics):
            continue
        if platforms and not set(platforms) & set(t.platforms):
            continue
        if test_ids and not any(t.id.startswith(x.lower()) for x in test_ids):
            continue
        if actors and not set(a.upper() for a in actors) & set(t.threat_actors):
            continue
        if max_risk and RISK_ORDER[t.risk] > RISK_ORDER[max_risk]:
            continue
        if prod_safe_only and not t.safety["prod_safe"]:
            continue
        out.append(t)
    return out
