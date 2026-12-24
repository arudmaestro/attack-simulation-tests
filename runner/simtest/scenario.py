"""Scenarios: ordered attack chains made of existing tests.

A scenario file names techniques, tests and, for some steps, changed values. It never contains commands. Each step
says how closely its test copies the attacker:

- exact:    the test does what the source describes (same tool, command or registry key)
- adjusted: the same test, with some values changed for this step
- close:    the same technique, done in a different way
- gap:      no suitable test, so nothing runs for this step
"""

from __future__ import annotations

import difflib
import re
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from .coverage import TACTIC_ORDER, current_id, load_catalog, load_threats
from .loader import CONTROL_PLANE, RISK_ORDER, TestCase, _schema

FOLDER = "scenarios"
SCENARIO_ID = re.compile(r"[a-z0-9][a-z0-9-]{0,59}")
EXACT, ADJUSTED, CLOSE, GAP = "exact", "adjusted", "close", "gap"
# These tactics happen on the attacker's side, before the attacker reaches the tested machine.
OUTSIDE = {"reconnaissance", "resource-development"}
OUTSIDE_REASON = "happens outside the tested machine"
DEFAULT_STEPS = 25


class ScenarioError(Exception):
    pass


# ---------------------------------------------------------------------- changed values
# Input values become part of the commands a test runs, and cleanup deletes what they name. So a scenario may change
# only numbers and the names of things the test itself creates. Everything else is set by the person who runs it,
# with --arg: commands, systems, logins, confirmations, and paths to files that were there before.
_CHANGEABLE = set("name filename file path port seconds interval timeout subject title message description mb size count "
                  "chunks subdomain prefix limit".split())
_MADE_BY_TEST = re.compile(r"simtest|atomic|t\d{4}|(^|[^a-z])(temp|tmp|tmpdir)([^a-z]|$)", re.IGNORECASE)
_NOT_CHANGEABLE = set(
    "confirm user username users account accounts principal email mailbox group groups owner role password passwords "
    "pass pwd secret token key hash ntlm credential credentials host hosts hostname hostkey server ip ips addr address "
    "domain domains domaincontroller computer target targets node dc controller region subscription project tenant url "
    "uri webhook repo endpoint proxy dns site interface drive profile namespace image function execute command cmd commands script code payload exe executable "
    "binary process program executor args arguments options optional dll action query scheme cmdlets engine sha256 "
    "folder dir directory".split())
_CODE = re.compile(r"[;|&`<>\"'\r\n]|\$\(|#\{")
_BAD_VALUE = re.compile(r"[;|&`<>\"'*?#{}()\[\]!^]|[^\x20-\x7e]")


def input_problem(t: TestCase, name: str, value: Any) -> str | None:
    """Why a scenario may not set this input to this value, or None if it may."""
    spec = (t.data.get("input_arguments") or {}).get(name)
    if spec is None:
        return f"the test has no input '{name}'"
    default, value = str(spec["default"]), str(value)
    words = [w for w in re.split(r"[_\d]+", name.lower()) if w]
    number = spec["type"] in ("integer", "float")
    if (spec.get("feed") or spec["type"] == "url" or {*words, name.lower()} & _NOT_CHANGEABLE or not words
            or words[-1] not in _CHANGEABLE or not default or _CODE.search(default)
            or not (number or _MADE_BY_TEST.search(default))):
        return (f"'{name}' cannot be changed in a scenario, only numbers and names of things the test creates can. "
                f"Set it when you run the scenario: --arg {name}=VALUE")
    if not value.strip() or len(value) > 120 or _BAD_VALUE.search(value):
        return f"the value for '{name}' may only contain plain letters, digits, spaces and . _ - : % $ / \\ (up to 120)"
    if number:
        return None if re.fullmatch(r"\d{1,6}(\.\d+)?", value) else f"'{name}' must be a number"
    old, new = re.split(r"[\\/]", default), re.split(r"[\\/]", value)
    if old[:-1] != new[:-1] or not new[-1].strip(". ") or not old[-1]:
        return (f"only the last part of '{name}' can change (default: {default}), because cleanup deletes what it names")
    if re.search(r"[%$:]", new[-1]) and not re.search(r"[%$:]", old[-1]):
        return f"the new part of '{name}' may not contain %, $ or :"
    return None


def changeable(t: TestCase) -> dict[str, str]:
    """Inputs a scenario may change: {name: default}."""
    out = {}
    for name, spec in (t.data.get("input_arguments") or {}).items():
        default = str(spec["default"])
        if input_problem(t, name, default) is None:
            out[name] = default
    return out


# ---------------------------------------------------------------------- the file
@dataclass
class Step:
    number: int
    data: dict[str, Any]
    test: TestCase | None = None

    @property
    def technique(self) -> str:
        return self.data["technique"]

    @property
    def match(self) -> str:
        return self.data["match"]

    @property
    def inputs(self) -> dict[str, str]:
        return {k: str(v) for k, v in (self.data.get("inputs") or {}).items()}


@dataclass
class Scenario:
    data: dict[str, Any]
    steps: list[Step] = field(default_factory=list)

    @property
    def id(self) -> str:
        return self.data["id"]

    @property
    def runnable(self) -> list[Step]:
        return [s for s in self.steps if s.test]


def _related(a: str, b: str) -> bool:
    """Same technique, or b is a sub-technique of a (a test for the sub-technique is a test for its parent)."""
    return a == b or b.startswith(a + ".")


def problems(data: Any, root: Path, tests: dict[str, TestCase], known: dict[str, Any]) -> list[str]:
    """Everything wrong with a scenario's content."""
    out = [f"{'/'.join(str(p) for p in e.absolute_path) or '(root)'}: {e.message}"
           for e in sorted(_schema(root, "scenario.schema.json").iter_errors(data),
                           key=lambda e: list(map(str, e.absolute_path)))]
    if out:
        return out
    used: dict[str, int] = {}
    earlier: set[str] = set()
    for n, s in enumerate(data["steps"], 1):
        where = f"step {n} ({s['technique']})"
        if known and s["technique"] not in known:
            out.append(f"{where}: not a technique in this version of ATT&CK")
        if s["match"] == GAP:
            if any(k in s for k in ("test", "inputs", "accept_related")):
                out.append(f"{where}: a gap has no test, inputs or accept_related")
        else:
            t = tests.get(s.get("test", ""))
            if t is None:
                out.append(f"{where}: " + (f"test {s['test']} is not in the library (a draft cannot run in a scenario)"
                                           if s.get("test") else "needs a test, or match: gap"))
            else:
                if data["platform"] not in t.platforms:
                    out.append(f"{where}: '{t.name}' is for {', '.join(t.platforms)}, not {data['platform']}")
                if t.id in used:
                    out.append(f"{where}: uses the same test as step {used[t.id]}")
                used[t.id] = n
                if t.feeds:
                    out.append(f"{where}: '{t.name}' contacts live malicious hosts, which a scenario may not do")
                if not _related(s["technique"], t.technique) and not s.get("accept_related"):
                    out.append(f"{where}: '{t.name}' is a test for {t.technique}. To use it anyway, set accept_related: true")
                if s["technique"] != t.technique and s["match"] != CLOSE:
                    out.append(f"{where}: a test for {t.technique} is never '{s['match']}' here: use match: close")
                for name, value in (s.get("inputs") or {}).items():
                    why = input_problem(t, name, value)
                    if why:
                        out.append(f"{where}: {why}")
            if s.get("inputs") and s["match"] == EXACT:
                out.append(f"{where}: values were changed, so the match is 'adjusted' or 'close', not 'exact'")
            if s["match"] == ADJUSTED and not s.get("inputs"):
                out.append(f"{where}: 'adjusted' needs inputs")
        for need in s.get("needs") or []:
            if need not in earlier:
                out.append(f"{where}: needs {need}, which is not an earlier step")
        earlier.add(s["technique"])
    return out


def scenario_files(root: Path) -> list[Path]:
    return sorted((root / FOLDER).glob("*.yaml"))


def read(root: Path, ref: str, tests: list[TestCase]) -> Scenario:
    """A checked scenario from scenarios/, by its ID."""
    if not SCENARIO_ID.fullmatch(ref):
        raise ScenarioError(f"'{ref[:60]}' is not a scenario ID. 'simtest scenario list' shows them")
    path = root / FOLDER / f"{ref}.yaml"
    if not path.is_file():
        near = difflib.get_close_matches(ref, [p.stem for p in scenario_files(root)], 1, 0.5)
        raise ScenarioError(f"No scenario '{ref}' in {FOLDER}/" + (f". Did you mean {near[0]}?" if near else ""))
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        raise ScenarioError(f"{path}: YAML error: {exc}") from None
    by_id = {t.id: t for t in tests}
    wrong = problems(data, root, by_id, (load_catalog(root) or {}).get("techniques") or {})
    if not wrong and data["id"] != ref:
        wrong = [f"id is '{data['id']}' but the file is {ref}.yaml"]
    if wrong:
        raise ScenarioError(f"{FOLDER}/{ref}.yaml has {len(wrong)} problem(s):\n  " + "\n  ".join(wrong))
    return Scenario(data, [Step(n, s, by_id.get(s.get("test", ""))) for n, s in enumerate(data["steps"], 1)])


def check_all(root: Path, tests: list[TestCase]) -> tuple[int, list[str]]:
    """(number of scenarios, problems) for `simtest validate`."""
    wrong = []
    files = scenario_files(root)
    for path in files:
        try:
            read(root, path.stem, tests)
        except ScenarioError as exc:
            wrong.append(str(exc))
    return len(files), wrong


HEADER = """# A SimTest scenario: an attack chain made of existing tests. Check it with: simtest scenario show {id}
# match: exact = same procedure, adjusted = same test with changed values, close = same technique done differently,
# gap = no test, nothing runs. Labels were set automatically from the text in 'procedure', so check them.
"""


def write(root: Path, data: dict[str, Any], tests: list[TestCase]) -> Path:
    wrong = problems(data, root, {t.id: t for t in tests}, (load_catalog(root) or {}).get("techniques") or {})
    if wrong:
        raise ScenarioError("The scenario was not saved:\n  " + "\n  ".join(wrong))
    path = root / FOLDER / f"{data['id']}.yaml"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(HEADER.format(id=data["id"]) +
                    yaml.safe_dump(data, sort_keys=False, allow_unicode=True, width=110), encoding="utf-8")
    return path


# ---------------------------------------------------------------------- threats
def find_threats(root: Path, text: str) -> tuple[dict[str, Any], list[str]]:
    """(all threats, IDs that fit the text: the exact ID, name or alias, else names that contain it)."""
    catalog = load_threats(root)
    if not catalog:
        raise ScenarioError("coverage/threats.json is missing: run simtest sync-attack --stix enterprise-attack.json")
    threats, wanted = catalog["threats"], " ".join(text.lower().split())
    if wanted.upper() in threats:
        return threats, [wanted.upper()]
    names = {tid: [n.lower() for n in (t["name"], *t["aliases"])] for tid, t in threats.items()}
    exact = [tid for tid, ns in names.items() if wanted in ns]
    return threats, exact or [tid for tid, ns in names.items() if len(wanted) > 2 and any(wanted in n for n in ns)]


def resolve_threats(root: Path, wanted: list[str]) -> tuple[dict[str, Any], list[str]]:
    """The threats a person named. One name can mean a group and its own malware (Akira): then both are used."""
    chosen: list[str] = []
    threats: dict[str, Any] = {}
    for text in wanted:
        threats, hits = find_threats(root, text)
        exact = [h for h in hits if h == text.strip().upper()
                 or text.strip().lower() in [n.lower() for n in (threats[h]["name"], *threats[h]["aliases"])]]
        owners = [h for h in exact if threats[h]["type"] in ("group", "campaign")]
        if len(exact) == 1:
            pass
        elif len(owners) == 1 and all(h in threats[owners[0]]["software"] for h in exact if h != owners[0]):
            exact = owners + [h for h in exact if h != owners[0]]
        else:
            options = exact or hits
            if not options:
                every = {n.lower(): f"{t['name']} ({tid})" for tid, t in threats.items() for n in (t["name"], *t["aliases"])}
                near = [every[n] for n in difflib.get_close_matches(text.lower(), every, 3, 0.7)]
                raise ScenarioError(f"MITRE ATT&CK has no group, campaign or software called '{text}'"
                                    + (f". Did you mean {' or '.join(near)}?" if near else
                                       ". Try another of its names: ATT&CK lists several for most groups"))
            lines = "\n  ".join(f"{h}  {threats[h]['name']} ({threats[h]['type']})" for h in options[:15])
            raise ScenarioError(f"'{text}' could be any of these. Use the ID:\n  {lines}")
        chosen += [h for h in exact if h not in chosen]
    empty = [f"{threats[h]['name']} ({h})" for h in chosen if not threats[h]["techniques"]]
    if len(empty) == len(chosen):
        raise ScenarioError(f"MITRE lists no techniques for {', '.join(empty)}")
    return threats, chosen


# ---------------------------------------------------------------------- matching
# Interpreters: "uses PowerShell" says nothing about what was done with it. Notepad and Calculator are what attackers inject
# into and what tests start as a harmless payload, so sharing them does not make two procedures the same.
_GENERIC = set("notepad calc "
               "powershell pwsh cmd command python python3 bash sh zsh perl ruby wscript cscript mshta rundll32 regsvr32 "
               "explorer svchost sudo start echo tor".split())
# Tools MITRE's texts name without linking to an ATT&CK entry: name in the text -> word in a command.
_TOOLS = {
    "winrar": "rar", "rar": "rar", "7-zip": "7z", "7zip": "7z", "7z": "7z", "anydesk": "anydesk", "teamviewer": "teamviewer",
    "screenconnect": "screenconnect", "ngrok": "ngrok", "procdump": "procdump", "comsvcs.dll": "comsvcs",
    "vssadmin": "vssadmin", "wmic": "wmic", "wevtutil": "wevtutil", "bcdedit": "bcdedit", "wbadmin": "wbadmin",
    "sharphound": "sharphound", "advanced ip scanner": "advanced_ip_scanner", "nmap": "nmap", "masscan": "masscan",
    "psexec": "psexec", "whoami": "whoami", "winscp": "winscp", "filezilla": "filezilla", "megasync": "megasync",
    "curl": "curl", "wget": "wget", "crontab": "crontab", "systemctl": "systemctl", "ntdsutil": "ntdsutil",
    "msiexec": "msiexec", "installutil": "installutil", "msbuild": "msbuild", "atera": "atera", "putty": "putty",
}
# ATT&CK software whose name is not the word used in a command.
_ALIASES = {"bitsadmin": "bitsadmin", "connectwise": "screenconnect", "cipher.exe": "cipher", "quick assist": "quickassist",
            "bloodhound": "sharphound"}


# Commands whose names are also everyday words. In a report they count only together with their options.
_EVERYDAY = set("at net reg cmd expand route ping arp ftp dig tor page havoc covenant responder ruler".split())
_PLAIN_COMMAND = re.compile(
    r"(?<![\w.\\/-])(" + "|".join(sorted({"net", "reg", "arp", "route", "ping", "sc", "schtasks", "netsh", "nltest", "ipconfig",
                                         "tasklist", "certutil", "attrib", "cipher", "fsutil", *_TOOLS.values()}, key=len, reverse=True))
    + r")(?:\.exe)?((?:\s+[\w-]+){0,3}(?:\s+[/-][\w:-]+)+)", re.IGNORECASE)


# PowerShell commands, and registry keys that clearly end: a key cut at a space would match far too much.
_PLAIN_NAME = re.compile(
    r"\b(?:Get|Set|Add|New|Remove|Invoke|Start|Stop|Disable|Enable|Import|Export|Clear|Copy|Register)-[A-Z][A-Za-z0-9]{3,}\b"
    r"|\b(?:HKCU|HKLM|HKEY_[A-Z_]+):?(?:\\[\w-]+){4,}(?=[,.;:)]*(?:$|\s+(?:key|registry|value|to|for|and|was|in|with)\b))")


# Windows programs a report may name as "notepad.exe". Without .exe many are everyday words, and other names ending in .exe
# are mostly the attacker's own files.
_PROGRAMS = ("arp at bcdedit bitsadmin certreq certutil cmdkey csc curl cvtres diskshadow dsquery esentutl expand findstr "
             "fltmc forfiles hostname icacls iisreset installutil ipconfig makecab mavinject msbuild msdt mshta msiexec mstsc "
             "nbtstat net net1 netsh netstat nltest ntdsutil odbcconf ping qwinsta quser reg regasm regsvcs route sc "
             "schtasks sdelete systeminfo takeown taskkill tasklist vbc vssadmin wbadmin wevtutil whoami wmic").split()
_PLAIN_PROGRAM = re.compile(r"(?<![\w.-])(" + "|".join(sorted(_PROGRAMS, key=len, reverse=True)) + r")\.exe(?![\w-])", re.IGNORECASE)


def _has(word: str, text: str) -> bool:
    return re.search(r"(?<![a-z0-9_])" + re.escape(word) + r"(\.exe|64|32|1)?(?![a-z0-9_])", text) is not None


def _command_words(text: str) -> list[str]:
    words = [w.strip("\"',.()[]") for w in text.lower().split()]
    return [w for w in words if w]


@dataclass
class Clues:
    """What a procedure text names: whole commands, tools, and other quoted strings (registry keys, API functions)."""
    commands: list[list[str]] = field(default_factory=list)
    tools: dict[str, str] = field(default_factory=dict)      # word in a command -> name shown to people
    strings: list[str] = field(default_factory=list)


def clues(text: str, linked: list[str]) -> Clues:
    out = Clues()
    for span in re.findall(r"`([^`]{3,200})`", text):
        words = _command_words(span)
        first = re.sub(r"\.exe$", "", re.split(r"[\\/]", words[0])[-1]) if words else ""
        if re.match(r"(HK|hkey_|software\\)", span, re.IGNORECASE) and len(span) > 12:   # a registry key
            out.strings.append(span)
        elif len(words) > 1 and re.fullmatch(r"[a-z][a-z0-9_-]+", first):
            out.commands.append([first, *words[1:]])
        elif re.fullmatch(r"(?:[A-Z][a-z0-9]+){2,}[AW]?|[A-Z][a-z]+-[A-Z][A-Za-z0-9]+", span):   # CreateRemoteThread, Get-ADUser
            out.strings.append(span)
        elif len(words) == 1 and re.fullmatch(r"[a-z0-9_-]+(\.exe)?", words[0]) and (words[0].endswith(".exe") or first in _TOOLS):
            out.tools[first] = span
    if "`" not in text:   # a report does not mark its commands: find a known one followed by its options
        for m in _PLAIN_COMMAND.finditer(text):
            out.commands.append([m[1].lower(), *_command_words(m[2])])
        out.strings += [m[0] for m in _PLAIN_NAME.finditer(text)]
        for m in _PLAIN_PROGRAM.finditer(text):
            out.tools.setdefault(m[1].lower(), m[0])
    for name, word in _TOOLS.items():
        found = re.search(r"(?<![a-z0-9])" + re.escape(name) + r"(?![a-z0-9])", text, re.IGNORECASE)
        if found:
            out.tools.setdefault(word, found.group(0))
    for name in linked:
        word = _ALIASES.get(name.lower(), name.lower())
        if re.fullmatch(r"[a-z0-9_-]+", word):
            out.tools.setdefault(word, name)
    out.tools = {w: n for w, n in out.tools.items() if w not in _GENERIC}
    return out


def _flat_key(text: str) -> str:
    text = text.lower().replace(":\\", "\\")
    for long, short in (("hkey_current_user", "hkcu"), ("hkey_local_machine", "hklm")):
        text = text.replace(long, short)
    return text


def compare(t: TestCase, c: Clues, siblings: list[TestCase]) -> tuple[str, str]:
    """(label, reason) for one test against what the procedure names."""
    text = f"{t.name}\n{t.data['execute']['command']}\n{' '.join(t.tools)}".lower()
    keys = _flat_key(text)
    words = set(_command_words(text)) | {re.sub(r"\.exe$", "", re.split(r"[\\/]", w)[-1]) for w in _command_words(text)}
    for cmd in c.commands:
        if (cmd[0] not in _GENERIC or len(cmd) > 3) and all(w in words for w in cmd):
            return EXACT, f"both run: {' '.join(cmd)}"
    for s in c.strings:
        if re.search(r"(?<![a-z0-9])" + re.escape(_flat_key(s).rstrip("\\")) + r"(?![a-z0-9])", keys):
            return EXACT, f"both use {s}"
    named = {cmd[0] for cmd in c.commands}
    for word, shown in c.tools.items():
        if not _has(word, text):
            continue
        if word in named:
            return CLOSE, f"same tool ({shown}) with other options"
        # A tool every test of the technique uses is the technique itself, not a detail that sets this test apart.
        if len(siblings) > 1 and all(_has(word, f"{x.name}\n{x.data['execute']['command']}\n{' '.join(x.tools)}".lower())
                                     for x in siblings):
            return CLOSE, f"same tool ({shown}), as in every test of this technique"
        return EXACT, f"both use {shown}"
    if c.tools or c.commands:
        shown = list(dict.fromkeys([*c.tools.values(), *(" ".join(x) for x in c.commands)]))
        return CLOSE, f"the source names {', '.join(shown[:3])}, which this test does not use"
    return CLOSE, "the source names no tool or command to compare with"


_FILLER = set("the and for with has have had can will use used uses using from that this such into been their its was were are "
              "also including include during within other through via not which when then them they group malware system "
              "systems victim victims attack attacks windows linux macos simtest test environment environments".split())


def _content_words(text: str) -> set[str]:
    words = re.findall(r"[a-z][a-z0-9]{2,}", text.lower())
    # Compare word stems, so that "disabled" and "disabling" meet.
    return {re.sub(r"(ations?|ing|ed|es|s|e)$", "", w) for w in words if w not in _FILLER}


def fit(t: TestCase, wanted: set[str]) -> float:
    """How much of what the source describes also appears in a test's name (counts double) and description."""
    name, rest = _content_words(t.name), _content_words(t.data["description"])
    return sum(2.0 if w in name else 1.0 for w in wanted if w in name or w in rest)


_PREVALENCE = {"very-common": 0.0, "common": 0.5, "uncommon": 1.5, "rare": 3.0}


def _ready(t: TestCase) -> tuple[int, str]:
    """(how much a person must add before the test can run, what)."""
    if t.data["execute"]["shell"] == "manual":
        return 3, "guided by hand: runs only with --include-manual"
    outside = sorted(set(t.platforms) & CONTROL_PLANE) or [
        what for word, what in (("kubectl", "kubernetes"), ("docker", "containers")) if _has(word, t.data["execute"]["command"])]
    if outside:
        return 2, f"also needs {' or '.join(outside)} set up"
    inputs = t.data.get("input_arguments") or {}
    command = t.data["execute"]["command"] + "".join(d.get("check", "") for d in t.dependencies)
    confirms = [k for k in inputs if k.startswith("confirm_") and "#{" + k + "}" in command]
    if confirms:
        return 2, "needs your confirmation: " + " ".join(f"--arg {k}=yes" for k in confirms)
    blank = [k for k, v in inputs.items() if str(v["default"]) == "" and "#{" + k + "}" in
             "".join(d.get("check", "") for d in t.dependencies)]
    if blank:
        return 1, "needs values from you: " + " ".join(f"--arg {k}=..." for k in blank)
    return 0, ""


def candidates(tests: list[TestCase], technique: str, platform: str, procedure: str, linked: list[str],
               max_risk: str) -> list[tuple[TestCase, str, str, str]]:
    """Tests for a technique on a platform, best first: (test, label, why, note)."""
    fits = [t for t in tests if platform in t.platforms and not t.feeds]
    pool = [t for t in fits if t.technique == technique] or [t for t in fits if t.technique.startswith(technique + ".")]
    c = clues(procedure, linked)
    wanted = _content_words(procedure)
    programs = set(re.findall(r"(?<![\w.-])([a-z][a-z0-9_-]+)\.exe(?![\w-])", procedure.lower())) - {"cmd", "powershell", "pwsh"}
    # Words every test of the technique shares do not help to choose between them.
    common = set.intersection(*(_content_words(t.name + " " + t.data["description"]) for t in pool)) if len(pool) > 1 else set()
    rows = []
    for t in pool:
        label, why = compare(t, c, [x for x in tests if x.technique == t.technique and platform in x.platforms])
        if t.technique != technique:
            label, why = CLOSE, f"the source names {technique}; this is a test for {t.technique} {t.display_name.split(': ')[-1]}"
        over = RISK_ORDER[t.risk] > RISK_ORDER[max_risk]
        effort, note = _ready(t)
        same_tool = why.startswith("same tool")
        # A program the source names, such as the one injected into, and that the test's name has too.
        same_program = any(_has(p, t.name.lower()) for p in programs)
        order = (over, effort >= 2, label != EXACT, not same_tool, not same_program, effort,
                 _PREVALENCE.get(t.data.get("prevalence"), 1.0) - fit(t, wanted - common), len(t.tools), RISK_ORDER[t.risk], t.name)
        rows.append((order, t, label, why, note))
    return [r[1:] for r in sorted(rows, key=lambda r: r[0])]


def tools_in(root: Path, text: str) -> list[str]:
    """Tools of MITRE's list that a report names. It has no links or marked commands, as MITRE's own texts do."""
    out = []
    for x in (load_threats(root) or {}).get("threats", {}).values():
        if x["type"] != "tool":
            continue
        name = re.sub(r"\.exe$", "", x["name"], flags=re.IGNORECASE)
        if name.lower() not in _EVERYDAY and re.search(r"(?<![\w.-])" + re.escape(name) + r"(?![\w-])", text, re.IGNORECASE):
            out.append(name)
    return out


def named_software(root: Path, step: dict[str, Any]) -> list[str]:
    """The software that MITRE's text for this step links to, or that a report's sentence names."""
    source = (load_threats(root) or {}).get("threats", {})
    if step.get("from") not in source:
        return tools_in(root, step.get("procedure", "")) if step.get("procedure") else []
    return [source[i]["name"] for i in source[step["from"]]["named_tools"].get(step["technique"], []) if i in source]


def label(step: dict[str, Any], t: TestCase, tests: list[TestCase], platform: str, linked: list[str]) -> tuple[str, str]:
    """How closely one test copies a step, by the same rules that build() uses."""
    if t.technique != step["technique"]:
        return CLOSE, f"a test for {t.technique} {t.display_name.split(': ')[-1]}"
    same = [x for x in tests if x.technique == t.technique and platform in x.platforms]
    return compare(t, clues(step.get("procedure", ""), linked), same)


# ---------------------------------------------------------------------- building from a threat
def _tactic(info: dict[str, Any]) -> str:
    order = [t for t in TACTIC_ORDER if t in info["tactics"]]
    # A technique with several tactics takes the first place it can have inside the network.
    return next((t for t in order if t not in OUTSIDE), order[0] if order else info["tactics"][0])


def slug(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")[:60].strip("-") or "scenario"


def _chain(in_order: list[dict[str, Any]], known: dict[str, Any], tests: list[TestCase], platform: str, max_risk: str,
           max_steps: int) -> tuple[list[dict[str, Any]], list[dict[str, str]]]:
    """(steps, left_out) from one row per technique, each with the source's text and the tests found for it."""
    left_out: list[dict[str, str]] = []

    def leave(r, reason):
        left_out.append({"technique": r["technique"], "name": known[r["technique"]]["display_name"], "reason": reason})

    # A parent technique adds nothing when a sub-technique is a step with a test, unless the source says something else
    # about the parent and the parent has a test of its own.
    kept = []
    for r in in_order:
        children = sorted((x for x in in_order if x["found"] and x["technique"].startswith(r["technique"] + ".")),
                          key=lambda x: x["technique"])
        own = any(t.technique == r["technique"] for t, *_ in r["found"])
        if children and (not own or any(r["text"] in x["text"] for x in children)):
            leave(r, f"covered by the step for {children[0]['technique']}")
        else:
            kept.append(r)

    # Too many steps: take turns between the tactics, so that the chain still runs from start to end.
    testable = [r for r in kept if r["found"]]
    if len(testable) > max_steps:
        turns = defaultdict(list)
        parents = {r["technique"].split(".")[0] for r in testable if "." in r["technique"]}
        for r in sorted(testable, key=lambda r: (r["technique"] in parents, r["found"][0][1] != EXACT, RISK_ORDER[r["found"][0][0].risk] > RISK_ORDER[max_risk],
                                                 _ready(r["found"][0][0])[0], r["technique"])):
            turns[r["tactic"]].append(r)
        picked: list[str] = []
        while len(picked) < max_steps:
            for tactic in sorted(turns, key=lambda t: TACTIC_ORDER.index(t) if t in TACTIC_ORDER else 99):
                if turns[tactic] and len(picked) < max_steps:
                    picked.append(turns[tactic].pop(0)["technique"])
        for r in testable:
            if r["technique"] not in picked:
                leave(r, f"over the limit of {max_steps} steps")
        kept = [r for r in kept if not r["found"] or r["technique"] in picked]

    steps, used = [], set()
    for r in kept:
        tech, info = r["technique"], known[r["technique"]]
        step: dict[str, Any] = {"technique": tech, "name": info["display_name"], "tactic": r["tactic"],
                                "procedure": r["text"], **({"from": r["from"]} if r.get("from") else {}),
                                **({"guess": True} if r.get("guess") else {})}
        free = [f for f in r["found"] if f[0].id not in used]
        if free:
            t, label, why, note = free[0]
            used.add(t.id)
            notes = [note] if note else []
            if RISK_ORDER[t.risk] > RISK_ORDER[max_risk]:
                notes.append(f"{t.risk} risk: runs only with --max-risk {t.risk}")
            better = next((f for f in free[1:] if f[1] == EXACT), None) if label != EXACT else None
            if better:
                extra = f"{better[0].risk} risk" if RISK_ORDER[better[0].risk] > RISK_ORDER[max_risk] else better[3]
                notes.append(f"a closer test exists: {better[0].id[:8]} {better[0].name} ({better[2]}; {extra or 'not chosen'})")
            step.update(match=label, why=why, test=t.id, test_name=t.name)
            if notes:
                step["note"] = "; ".join(notes)
        else:
            step.update(match=GAP, why=gap_reason(tests, tech, info, platform))
        steps.append(step)
    return steps, left_out


def build(root: Path, tests: list[TestCase], wanted: list[str], platform: str = "windows", max_risk: str = "medium",
          max_steps: int = DEFAULT_STEPS, with_software: bool = False, scenario_id: str | None = None) -> dict[str, Any]:
    """A scenario from MITRE's data. Every technique of the threat is a step, a gap, or listed in left_out."""
    threats, ids = resolve_threats(root, wanted)
    if with_software:
        ids = ids + [s for i in ids for s in threats[i]["software"] if s in threats and s not in ids]
        ids = list(dict.fromkeys(ids))
    catalog = load_catalog(root) or {}
    known = catalog.get("techniques") or {}

    # One row per technique: of the threats' texts about it, use the one a test copies best.
    rows: list[dict[str, Any]] = []
    for tech in sorted({x for i in ids for x in threats[i]["techniques"]} & set(known)):
        best = None
        for i in ids:
            text = threats[i]["techniques"].get(tech)
            if text is None:
                continue
            linked = [threats[s]["name"] for s in threats[i]["named_tools"].get(tech, []) if s in threats]
            found = candidates(tests, tech, platform, text, linked, max_risk)
            score = (not found, bool(found) and found[0][1] != EXACT)
            if best is None or score < best[0]:
                best = score, i, text, linked, found
        _, source, text, linked, found = best
        rows.append({"technique": tech, "tactic": _tactic(known[tech]), "from": source, "text": text, "linked": linked,
                     "found": found})

    in_order = sorted(rows, key=lambda r: (TACTIC_ORDER.index(r["tactic"]) if r["tactic"] in TACTIC_ORDER else 99, r["technique"]))
    steps, left_out = _chain(in_order, known, tests, platform, max_risk, max_steps)
    if not steps:
        raise ScenarioError("Nothing to build: MITRE's techniques for this threat are not in the ATT&CK catalog")

    names = [threats[i]["name"] for i in ids if i in ids[:3]]
    title = f"{threats[ids[0]]['name']} on {({'macos': 'macOS'}).get(platform, platform.capitalize())}"
    also = f" It also uses the techniques of {', '.join(dict.fromkeys(names[1:]))}." if len(ids) > 1 and names[1:] != names[:1] else ""
    data: dict[str, Any] = {
        "id": scenario_id or slug(f"{threats[ids[0]]['name']}-{platform}"),
        "title": title,
        "description": f"{threats[ids[0]]['description']}{also} The steps are in the usual order of an attack, "
                       "because ATT&CK does not record the order each attacker used."[:2000],
        "source": f"MITRE ATT&CK v{catalog.get('attack_version', '?')}: " + ", ".join(ids[:20]),
        "threats": ids, "platform": platform, "steps": steps,
    }
    if left_out:
        data["left_out"] = left_out
    return data


def from_report(root: Path, tests: list[TestCase], title: str, platform: str, found: list[dict[str, Any]],
                max_risk: str = "medium", max_steps: int = 60) -> dict[str, Any]:
    """A scenario from techniques someone found in a threat report: [{technique, quote, guess}], in the order the attacker
    used them, which the steps keep. The quote is the report's own sentence, and guess means that the reader was not sure.
    The caller checks the quotes and saves the result."""
    known = (load_catalog(root) or {}).get("techniques") or {}
    catalog = load_catalog(root)
    found = [{**f, "technique": current_id(catalog, f["technique"])} for f in found]
    unknown = sorted({f["technique"] for f in found} - set(known))
    if unknown:
        raise ScenarioError(f"Not in this version of ATT&CK Enterprise: {', '.join(unknown)}")
    rows: dict[str, dict[str, Any]] = {}
    for f in found:
        r = rows.setdefault(f["technique"], {"technique": f["technique"], "tactic": _tactic(known[f["technique"]]),
                                             "text": "", "guess": True})
        if f["quote"] not in r["text"]:
            r["text"] = f"{r['text']} [...] {f['quote']}" if r["text"] else f["quote"]
        r["guess"] = r["guess"] and bool(f.get("guess"))
    for r in rows.values():
        r["found"] = candidates(tests, r["technique"], platform, r["text"], tools_in(root, r["text"]), max_risk)
    steps, left_out = _chain(list(rows.values()), known, tests, platform, max_risk, max_steps)
    if not steps:
        raise ScenarioError("Name at least one technique from the report")
    data: dict[str, Any] = {
        "id": slug(title), "title": title, "source": f"Threat report read by an AI: {title}"[:300], "platform": platform,
        "description": "Techniques an AI found in a threat report, so check each one against its sentence from the report. "
                       "The steps are in the order the AI read from the report.",
        "steps": steps,
    }
    if left_out:
        data["left_out"] = left_out
    return data


def gap_reason(tests: list[TestCase], technique: str, info: dict[str, Any], platform: str) -> str:
    if set(info["tactics"]) <= OUTSIDE:
        return OUTSIDE_REASON
    related = [t for t in tests if _related(technique, t.technique)]
    if any(platform in t.platforms for t in related):
        return "the only tests contact live malicious hosts or are already used by another step"
    if related:
        return f"tests exist only for {', '.join(sorted({p for t in related for p in t.platforms}))}"
    return "no test in the library yet"


def suggestions(tests: list[TestCase], step: Step, platform: str, used: set[str], limit: int = 3) -> list[TestCase]:
    """Tests for related techniques (same parent) that a person could accept for a gap."""
    if step.data.get("why") == OUTSIDE_REASON:
        return []
    family = step.technique.split(".")[0]
    pool = [t for t in tests if t.technique.split(".")[0] == family and platform in t.platforms
            and t.id not in used and not t.feeds]
    return sorted(pool, key=lambda t: (_ready(t)[0], RISK_ORDER[t.risk], t.technique, t.name))[:limit]


# ---------------------------------------------------------------------- editing
def change_step(data: dict[str, Any], number: int, tests: list[TestCase], test: str | None = None,
                accept_related: bool = False, inputs: dict[str, str] | None = None, reset_inputs: bool = False,
                gap: bool = False, match: str | None = None, request: str | None = None,
                linked: list[str] | None = None) -> dict[str, Any]:
    """Apply a person's choice to one step. The caller saves it with write(), which checks the result.
    linked: the software MITRE's text names for the step, from named_software()."""
    if not 1 <= number <= len(data["steps"]):
        raise ScenarioError(f"There is no step {number}: this scenario has {len(data['steps'])}")
    s = data["steps"][number - 1]
    if gap:
        for k in ("test", "test_name", "inputs", "accept_related", "note"):
            s.pop(k, None)
        s.update(match=GAP, why="left as a gap by the user")
    if test:
        hits = [t for t in tests if t.id.startswith(test.lower())] if len(test) >= 6 else []
        if len(hits) != 1:
            raise ScenarioError(f"'{test}' " + ("matches more than one test" if hits else
                                "is not a test ID (use at least 6 characters; a draft cannot run in a scenario)"))
        t = hits[0]
        for k in ("inputs", "accept_related", "note"):
            s.pop(k, None)
        note = _ready(t)[1]
        how, why = label(s, t, tests, data["platform"], linked or [])
        s.update(match=how, why=f"chosen by the user; {why}" if why else "chosen by the user", test=t.id, test_name=t.name,
                 **({"note": note} if note else {}))
        if not _related(s["technique"], t.technique):
            if not accept_related:
                raise ScenarioError(f"'{t.name}' is a test for {t.technique} {t.display_name}, not {s['technique']}. "
                                    "Add --accept-related to use it anyway")
            s.update(match=CLOSE, accept_related=True, why=f"a related technique ({t.technique}), accepted by the user")
    if reset_inputs and s.pop("inputs", None) and s["match"] == ADJUSTED:
        used = next((t for t in tests if t.id == s.get("test")), None)
        s["match"] = label(s, used, tests, data["platform"], linked or [])[0] if used else CLOSE
    if inputs:
        if s["match"] == GAP:
            raise ScenarioError(f"Step {number} is a gap, so there is nothing to change. Choose a test first")
        s["inputs"] = {**(s.get("inputs") or {}), **inputs}
        if s["match"] == EXACT:
            s["match"] = ADJUSTED
    if match:
        s["match"] = match
        s["why"] = "label set by the user"
    if request:
        s["request"] = request
    return s


def requests(scenarios: list[Scenario], tests: list[TestCase]) -> list[dict[str, Any]]:
    """Tests worth writing next: techniques with gaps or requests, those in most scenarios first."""
    have = Counter(t.technique for t in tests)
    rows: dict[tuple[str, str], dict[str, Any]] = {}
    for sc in scenarios:
        for s in sc.steps:
            wanted = s.data.get("request")
            if not wanted and (s.match != GAP or s.data.get("why") == OUTSIDE_REASON):
                continue
            row = rows.setdefault((s.technique, sc.data["platform"]), {
                "technique": s.technique, "name": s.data.get("name", ""), "platform": sc.data["platform"],
                "tests_now": have[s.technique], "scenarios": [], "asked": [], "procedures": []})
            row["scenarios"].append(sc.id)
            if wanted:
                row["asked"].append(wanted)
            if s.data.get("procedure"):
                row["procedures"].append(s.data["procedure"])
    return sorted(rows.values(), key=lambda r: (-len(set(r["scenarios"])), not r["asked"], r["technique"]))


def _by_hand(t: TestCase, info: dict[str, Any]) -> dict[str, Any]:
    note = _ready(t)[1]
    return {"technique": t.technique, "name": info["display_name"], "tactic": _tactic(info), "match": CLOSE,
            "why": "picked by hand, so there is no attacker's procedure to compare it with",
            "test": t.id, "test_name": t.name, **({"note": note} if note else {})}


def _place(tactic: str) -> int:
    return TACTIC_ORDER.index(tactic) if tactic in TACTIC_ORDER else 99


def add_tests(root: Path, data: dict[str, Any], picked: list[TestCase]) -> None:
    """Add tests a person picked, each after the last step of its tactic, or else of an earlier one. The caller saves it."""
    known = (load_catalog(root) or {}).get("techniques") or {}
    for t in picked:
        if t.technique not in known:
            raise ScenarioError(f"{t.technique} is not a technique in this version of ATT&CK")
        step = _by_hand(t, known[t.technique])
        places = [_place(s.get("tactic", "")) for s in data["steps"]]
        here = _place(step["tactic"])
        # A chain from a report is not sorted by tactic, so look for the step's own tactic first.
        at = max((n for n, p in enumerate(places, 1) if p == here), default=0) or \
            max((n for n, p in enumerate(places, 1) if p < here), default=0)
        data["steps"].insert(at, step)


def from_tests(root: Path, title: str, platform: str, picked: list[TestCase]) -> dict[str, Any]:
    """A scenario made of tests a person picked."""
    if not picked:
        raise ScenarioError("Pick at least one test")
    data: dict[str, Any] = {"id": slug(title), "title": title, "source": "Tests picked by hand", "platform": platform,
                            "steps": []}
    add_tests(root, data, picked)
    return data


def remove_step(data: dict[str, Any], number: int) -> None:
    """Take a step out of the chain. It stays listed in left_out, so that the file hides nothing."""
    if not 1 <= number <= len(data["steps"]):
        raise ScenarioError(f"There is no step {number}: this scenario has {len(data['steps'])}")
    if len(data["steps"]) == 1:
        raise ScenarioError("A scenario needs at least one step")
    s = data["steps"].pop(number - 1)
    if s.get("procedure") and not any(x["technique"] == s["technique"] for x in data.get("left_out") or []):
        data.setdefault("left_out", []).append(
            {"technique": s["technique"], "name": s.get("name", ""), "reason": "removed by the user"})


# ---------------------------------------------------------------------- before and after a run
def asks(t: TestCase) -> list[str]:
    """Inputs only the person who runs the test can give: confirmations, and values without a default it checks for."""
    inputs = t.data.get("input_arguments") or {}
    checks = "".join(d.get("check", "") for d in t.dependencies)
    command = t.data["execute"]["command"] + checks
    return [k for k, v in inputs.items() if (k.startswith("confirm_") and "#{" + k + "}" in command)
            or (str(v["default"]) == "" and "#{" + k + "}" in checks)]


def before_start(s: Scenario, skipped: dict[int, str], cleanup: bool = True) -> tuple[list[Step], list[str]]:
    """(the steps that will run, what a person should know before starting them)."""
    will_run = [x for x in s.runnable if x.number not in skipped]
    notes = warnings(s, skipped)
    gaps = sum(1 for x in s.steps if not x.test)
    if gaps:
        notes.append(f"{gaps} {'step is a gap: nothing runs for it' if gaps == 1 else 'steps are gaps: nothing runs for them'}")
    destructive = [str(x.number) for x in will_run if x.test.safety["destructive"]]
    if destructive:
        notes.append(f"Marked destructive: step{'' if len(destructive) == 1 else 's'} {', '.join(destructive)}. Take a snapshot first")
    unsafe = sum(1 for x in will_run if not x.test.safety["prod_safe"])
    if unsafe:
        notes.append(f"{unsafe} {'step is' if unsafe == 1 else 'steps are'} not marked safe for production: use a lab machine")
    if not cleanup:
        notes.append("Nothing is cleaned up, so the machine stays changed")
    return will_run, notes


def warnings(sc: Scenario, skipped: dict[int, str]) -> list[str]:
    """Steps that build on something that will not be there. skipped: {step number: why it will not run}."""
    runs = {s.technique for s in sc.steps if s.test and s.number not in skipped}
    out = []
    for s in sc.steps:
        if s.test and s.number not in skipped:
            missing = [n for n in s.data.get("needs") or [] if n not in runs]
            if missing:
                out.append(f"Step {s.number} ({s.technique}) builds on {', '.join(missing)}, which will not run")
    return out


def report_part(sc: Scenario, results: list[dict[str, Any]], stopped: bool = False) -> dict[str, Any]:
    """The scenario section of report.json: every step in order, gaps included."""
    by_step = {r["step"]: r for r in results}
    steps = []
    for s in sc.steps:
        r = by_step.get(s.number)
        steps.append({
            "number": s.number, "technique": s.technique, "name": s.data.get("name", ""), "tactic": s.data.get("tactic", ""),
            "match": s.match, "why": s.data.get("why", ""), "procedure": s.data.get("procedure", ""),
            "from": s.data.get("from", ""), "test_id": s.test.id if s.test else None,
            "test_name": s.test.name if s.test else None, "inputs": s.inputs,
            "outcome": r["outcome"] if r else None, "reason": r["reason"] if r else s.data.get("why", "no test"),
        })
    return {"id": sc.id, "title": sc.data["title"], "source": sc.data.get("source", ""),
            "threats": sc.data.get("threats", []), "stopped": stopped, "steps": steps, "progress": progress(steps),
            "left_out": sc.data.get("left_out", [])}


def progress(steps: list[dict[str, Any]]) -> str:
    """One sentence on how far the attack got. steps: the 'steps' list of a report's scenario part."""
    ran = [s for s in steps if s.get("outcome") in ("EXECUTED", "PREVENTED", "FAILED")]
    if not ran:
        return "No step ran, so this says nothing about your defences."
    through = [s for s in ran if s["outcome"] == "EXECUTED"]
    blocked = [s for s in ran if s["outcome"] == "PREVENTED"]
    failed = len(ran) - len(through) - len(blocked)
    text = f"{len(through)} of the {len(ran)} steps that ran got through."
    if blocked:
        first = blocked[0]
        text += f" The first block was at step {first['number']} ({first['technique']} {first.get('name', '')}".rstrip() + ")."
        after = [s for s in through if s["number"] > first["number"]]
        if after:
            text += f" {len(after)} later step(s) still got through, because each step runs on its own."
    else:
        text += " Nothing was blocked."
    if failed:
        text += f" {failed} failed for another reason, which is not proof of a block."
    not_run = len(steps) - len(ran)
    if not_run:
        text += f" {not_run} did not run (gaps and skipped steps)."
    return text
