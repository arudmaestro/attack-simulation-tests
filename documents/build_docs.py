"""Build the SimTest PDF documentation: Quick Start Guide, User Guide and Help Reference.

    pip install reportlab
    python documents/build_docs.py

Counts (tests, techniques, tools, coverage) are read from the repository when the PDFs are built, so rebuild
after adding tests. The command reference is written from the CLI's own options.
"""

from __future__ import annotations

import json
import re
import sys
from collections import Counter
from datetime import date
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "runner"))

from reportlab.lib import colors  # noqa: E402
from reportlab.lib.enums import TA_CENTER  # noqa: E402
from reportlab.lib.pagesizes import A4  # noqa: E402
from reportlab.lib.styles import ParagraphStyle  # noqa: E402
from reportlab.lib.units import cm, mm  # noqa: E402
from reportlab.platypus import (BaseDocTemplate, CondPageBreak, Frame, KeepTogether, NextPageTemplate,  # noqa: E402
                                PageBreak, PageTemplate, Paragraph, Preformatted, Spacer, Table, TableStyle)
from reportlab.platypus.tableofcontents import TableOfContents  # noqa: E402

from simtest import __version__  # noqa: E402
from simtest.loader import load_all, load_manifest  # noqa: E402

OUT = ROOT / "documents"
NAVY = colors.HexColor("#1F3A5F")
TEAL = colors.HexColor("#2B6CB0")
INK = colors.HexColor("#1D2330")
MUTED = colors.HexColor("#5B6475")
LINE = colors.HexColor("#D5DAE1")
CODE_BG = colors.HexColor("#F3F5F8")
NOTE = {"tip": (colors.HexColor("#E8F5E9"), colors.HexColor("#2E7D32"), "Tip"),
        "note": (colors.HexColor("#E8F0FB"), colors.HexColor("#2B6CB0"), "Note"),
        "warn": (colors.HexColor("#FFF4E0"), colors.HexColor("#B26A00"), "Caution"),
        "danger": (colors.HexColor("#FDECEA"), colors.HexColor("#C62828"), "Important")}
WIDTH = A4[0] - 4.2 * cm

# ---------------------------------------------------------------------- styles
S = {
    "body": ParagraphStyle("body", fontName="Helvetica", fontSize=9.6, leading=13.6, textColor=INK, spaceAfter=6),
    "small": ParagraphStyle("small", fontName="Helvetica", fontSize=8.4, leading=11.2, textColor=MUTED),
    "cell": ParagraphStyle("cell", fontName="Helvetica", fontSize=8.6, leading=11.2, textColor=INK),
    "cellb": ParagraphStyle("cellb", fontName="Helvetica-Bold", fontSize=8.6, leading=11.2, textColor=colors.white),
    "h1": ParagraphStyle("h1", fontName="Helvetica-Bold", fontSize=17, leading=21, textColor=NAVY, spaceBefore=4,
                         spaceAfter=10),
    "h2": ParagraphStyle("h2", fontName="Helvetica-Bold", fontSize=12.5, leading=16, textColor=NAVY, spaceBefore=12,
                         spaceAfter=5),
    "h3": ParagraphStyle("h3", fontName="Helvetica-Bold", fontSize=10.4, leading=13.5, textColor=INK, spaceBefore=8,
                         spaceAfter=3),
    "bullet": ParagraphStyle("bullet", fontName="Helvetica", fontSize=9.6, leading=13.4, textColor=INK, leftIndent=14,
                             bulletIndent=4, spaceAfter=2.5),
    "code": ParagraphStyle("code", fontName="Courier", fontSize=8.3, leading=10.6, textColor=INK),
    "title": ParagraphStyle("title", fontName="Helvetica-Bold", fontSize=34, leading=40, textColor=NAVY),
    "subtitle": ParagraphStyle("subtitle", fontName="Helvetica", fontSize=17, leading=22, textColor=TEAL),
    "toc_title": ParagraphStyle("toc_title", fontName="Helvetica-Bold", fontSize=17, leading=21, textColor=NAVY,
                                spaceAfter=12),
}
TOC_LEVELS = [ParagraphStyle("toc1", fontName="Helvetica-Bold", fontSize=10, leading=14, leftIndent=0, textColor=INK),
              ParagraphStyle("toc2", fontName="Helvetica", fontSize=9, leading=11.6, leftIndent=14, textColor=MUTED)]


def fmt(text: str) -> str:
    """Escape XML, then turn `code` into Courier and **x** into bold."""
    text = text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    text = re.sub(r"`([^`]+)`", r'<font face="Courier" size="8.8">\1</font>', text)
    return re.sub(r"\*\*([^*]+)\*\*", r"<b>\1</b>", text)


# ---------------------------------------------------------------------- building blocks
class Doc:
    def __init__(self, title: str):
        self.title = title
        self.story: list = []

    def h1(self, text, new_page=True):
        if new_page and self.story:
            self.story.append(PageBreak())
        p = Paragraph(fmt(text), S["h1"]); p.toc_level = 0
        self.story.append(p)

    def h2(self, text):
        p = Paragraph(fmt(text), S["h2"]); p.toc_level = 1
        self.story.append(CondPageBreak(3.2 * cm))
        self.story.append(p)

    def h3(self, text):
        self.story.append(CondPageBreak(2.2 * cm))
        self.story.append(Paragraph(fmt(text), S["h3"]))

    def p(self, text):
        self.story.append(Paragraph(fmt(text), S["body"]))

    def bullets(self, items):
        for it in items:
            self.story.append(Paragraph(fmt(it), S["bullet"], bulletText="\u2022"))
        self.story.append(Spacer(1, 4))

    def steps(self, items):
        for i, it in enumerate(items, 1):
            self.story.append(Paragraph(fmt(it), S["bullet"], bulletText=f"{i}."))
        self.story.append(Spacer(1, 4))

    def code(self, text):
        import textwrap
        lines: list[str] = []
        moved = None          # indentation of the last code line whose trailing comment was moved above it
        code_at = 0           # index of that code line in lines
        for ln in text.strip("\n").splitlines():
            stripped = ln.lstrip()
            if stripped.startswith("#") and moved is not None and len(ln) - len(stripped) > len(moved) + 2:
                # A comment-only line continuing the moved comment: move it up too, at the same indentation.
                for w in textwrap.wrap(stripped[1:].strip(), 90 - len(moved)):
                    lines.insert(code_at, f"{moved}# {w}"); code_at += 1
                continue
            if len(ln) > 92 and "  # " in ln and not stripped.startswith("#"):
                code_part, comment = ln.split("  # ", 1)
                indent = code_part[:len(code_part) - len(code_part.lstrip())]
                for w in textwrap.wrap(comment.strip(), 90 - len(indent)):
                    lines.append(f"{indent}# {w}")
                lines.append(code_part.rstrip())
                moved, code_at = indent, len(lines) - 1
            else:
                lines.append(ln)
                moved = None
        too_long = [ln for ln in lines if len(ln) > 92]
        if too_long:
            raise ValueError(f"code line longer than 92 characters: {too_long[0]}")
        pre = Preformatted("\n".join(lines), S["code"])
        t = Table([[pre]], colWidths=[WIDTH])
        t.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, -1), CODE_BG), ("BOX", (0, 0), (-1, -1), 0.4, LINE),
                               ("LEFTPADDING", (0, 0), (-1, -1), 8), ("RIGHTPADDING", (0, 0), (-1, -1), 8),
                               ("TOPPADDING", (0, 0), (-1, -1), 6), ("BOTTOMPADDING", (0, 0), (-1, -1), 6)]))
        self.story.append(t)
        self.story.append(Spacer(1, 7))

    def note(self, kind, text):
        bg, edge, label = NOTE[kind]
        para = Paragraph(f'<font color="#{edge.hexval()[2:]}"><b>{label}.</b></font> ' + fmt(text), S["body"])
        t = Table([[para]], colWidths=[WIDTH])
        t.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, -1), bg), ("LINEBEFORE", (0, 0), (0, -1), 3, edge),
                               ("LEFTPADDING", (0, 0), (-1, -1), 9), ("RIGHTPADDING", (0, 0), (-1, -1), 8),
                               ("TOPPADDING", (0, 0), (-1, -1), 6), ("BOTTOMPADDING", (0, 0), (-1, -1), 1)]))
        self.story.append(KeepTogether([t, Spacer(1, 8)]))

    def table(self, header, rows, widths):
        total = sum(widths)
        cols = [w / total * WIDTH for w in widths]
        data = [[Paragraph(fmt(h), S["cellb"]) for h in header]]
        data += [[Paragraph(fmt(str(c)), S["cell"]) for c in r] for r in rows]
        t = Table(data, colWidths=cols, repeatRows=1)
        style = [("BACKGROUND", (0, 0), (-1, 0), NAVY), ("VALIGN", (0, 0), (-1, -1), "TOP"),
                 ("LINEBELOW", (0, 0), (-1, -1), 0.4, LINE), ("LEFTPADDING", (0, 0), (-1, -1), 5),
                 ("RIGHTPADDING", (0, 0), (-1, -1), 5), ("TOPPADDING", (0, 0), (-1, -1), 4),
                 ("BOTTOMPADDING", (0, 0), (-1, -1), 4)]
        for i in range(1, len(data)):
            if i % 2 == 0:
                style.append(("BACKGROUND", (0, i), (-1, i), colors.HexColor("#F7F9FB")))
        t.setStyle(TableStyle(style))
        self.story.append(t)
        self.story.append(Spacer(1, 9))

    def spacer(self, h=6):
        self.story.append(Spacer(1, h))


class Template(BaseDocTemplate):
    def __init__(self, path, title, subtitle, blurb, with_toc):
        super().__init__(str(path), pagesize=A4, leftMargin=2.1 * cm, rightMargin=2.1 * cm, topMargin=2.2 * cm,
                         bottomMargin=2 * cm, title=f"SimTest {subtitle}", author="SimTest contributors",
                         subject=blurb, creator="documents/build_docs.py")
        self.doc_title, self.subtitle, self.blurb, self.with_toc = title, subtitle, blurb, with_toc
        frame = Frame(self.leftMargin, self.bottomMargin, self.width, self.height, id="f")
        self.addPageTemplates([PageTemplate("cover", [frame], onPage=self._cover),
                               PageTemplate("body", [frame], onPage=self._page)])

    def _cover(self, c, doc):
        w, h = A4
        c.saveState()
        c.setFillColor(NAVY); c.rect(0, h - 7.5 * cm, w, 7.5 * cm, stroke=0, fill=1)
        c.setFillColor(colors.white); c.setFont("Helvetica-Bold", 38); c.drawString(2.1 * cm, h - 4 * cm, "SimTest")
        c.setFont("Helvetica", 13); c.drawString(2.1 * cm, h - 5 * cm, "ATT&CK attack simulations for purple teams")
        c.setFillColor(NAVY); c.setFont("Helvetica-Bold", 26); c.drawString(2.1 * cm, h - 10 * cm, self.subtitle)
        c.setFillColor(MUTED); c.setFont("Helvetica", 11)
        y = h - 11.2 * cm
        for line in _wrap(self.blurb, 80):
            c.drawString(2.1 * cm, y, line); y -= 15
        c.setFillColor(INK); c.setFont("Helvetica", 10)
        c.drawString(2.1 * cm, 4.2 * cm, f"SimTest {__version__}  |  {date.today():%d %B %Y}")
        c.setFillColor(colors.HexColor("#C62828")); c.setFont("Helvetica-Bold", 9.5)
        c.drawString(2.1 * cm, 3.4 * cm, "For authorised testing only. Run these simulations only on systems you are "
                                         "allowed to test.")
        c.setFillColor(MUTED); c.setFont("Helvetica", 7.5)
        c.drawString(2.1 * cm, 2.4 * cm, "MITRE ATT&CK and ATT&CK are registered trademarks of The MITRE Corporation. "
                                         "SimTest is not affiliated with or endorsed by MITRE.")
        c.restoreState()

    def _page(self, c, doc):
        w, h = A4
        c.saveState()
        c.setStrokeColor(LINE); c.setLineWidth(0.5)
        c.line(2.1 * cm, h - 1.5 * cm, w - 2.1 * cm, h - 1.5 * cm)
        c.line(2.1 * cm, 1.4 * cm, w - 2.1 * cm, 1.4 * cm)
        c.setFont("Helvetica", 8); c.setFillColor(MUTED)
        c.drawString(2.1 * cm, h - 1.25 * cm, f"SimTest {self.subtitle}")
        c.drawRightString(w - 2.1 * cm, h - 1.25 * cm, f"version {__version__}")
        c.drawString(2.1 * cm, 1.0 * cm, "For authorised testing only")
        c.drawRightString(w - 2.1 * cm, 1.0 * cm, f"Page {doc.page}")
        c.restoreState()

    def afterFlowable(self, flowable):
        level = getattr(flowable, "toc_level", None)
        if level is not None:
            import html
            text = html.unescape(flowable.getPlainText())
            key = f"h{level}-{abs(hash((text, self.page)))}"
            self.canv.bookmarkPage(key)
            self.canv.addOutlineEntry(text, key, level=level, closed=level > 0)
            self.notify("TOCEntry", (level, html.escape(text, quote=False), self.page, key))


def _wrap(text, n):
    words, lines, cur = text.split(), [], ""
    for w in words:
        if len(cur) + len(w) + 1 > n:
            lines.append(cur); cur = w
        else:
            cur = (cur + " " + w).strip()
    return lines + ([cur] if cur else [])


def build(path, d: Doc, subtitle, blurb, with_toc=True):
    doc = Template(path, d.title, subtitle, blurb, with_toc)
    story = [NextPageTemplate("body"), PageBreak()]
    if with_toc:
        toc = TableOfContents(levelStyles=TOC_LEVELS, dotsMinLevel=0)
        story += [Paragraph("Contents", S["toc_title"]), toc, PageBreak()]
    story += d.story
    doc.multiBuild(story)
    print(f"wrote {path.relative_to(ROOT)}")


# ---------------------------------------------------------------------- facts from the repository
def facts():
    tests = load_all(ROOT)
    tools = load_manifest(ROOT)["tools"]
    plat = Counter(p for t in tests for p in t.platforms)
    risk = Counter(t.risk for t in tests)
    src = Counter((t.data.get("source") or {}).get("type") for t in tests)
    pinned = sum(1 for v in tools.values() if re.fullmatch(r"[0-9a-f]{64}", str(v.get("sha256", "")).lower()))
    layers = {}
    for key in ("all", "windows", "linux", "macos", "cloud", "containers"):
        f = ROOT / "coverage" / f"attack-coverage-{key}.json"
        if f.is_file():
            techs = json.loads(f.read_text())["techniques"]
            states = Counter(((t.get("metadata") or [{}])[0]).get("value") for t in techs)
            layers[key] = (len(techs), states.get("Simulation tests", 0) + states.get("Lab validated", 0))
    return {
        "tests": len(tests), "techniques": len({t.technique for t in tests}), "plat": plat, "risk": risk,
        "art": src.get("art", 0), "original": src.get("original", 0),
        "prod_safe": sum(1 for t in tests if t.safety.get("prod_safe")),
        "manual": sum(1 for t in tests if t.data["execute"]["shell"] == "manual"),
        "tools": len(tools), "pinned": pinned, "layers": layers,
    }


F = facts()
CONFIG_EXAMPLE = (ROOT / "config" / "config.example.yaml").read_text()


def platform_rows():
    names = [("windows", "Windows"), ("linux", "Linux"), ("macos", "macOS"), ("aws", "AWS"), ("azure", "Azure"),
             ("gcp", "Google Cloud"), ("entra-id", "Entra ID"), ("m365", "Microsoft 365"),
             ("google-workspace", "Google Workspace"), ("kubernetes", "Kubernetes"), ("containers", "Containers")]
    return [[label, F["plat"].get(key, 0)] for key, label in names if F["plat"].get(key)]


OUTCOMES = [
    ["EXECUTED", "The test ran and exited successfully: the attack behaviour happened. Check that your controls "
                 "detected or alerted on it."],
    ["PREVENTED", "A security control blocked the tool, the command or the connection (the tool was quarantined when it "
                  "was copied, the output shows a block message, or live destinations were blocked and none reached)."],
    ["FAILED", "The command failed for another reason. Read stdout and stderr in report.json or report.html."],
    ["SKIPPED", "Not run: wrong platform, risk above the maximum, not production-safe under --profile prod-safe, "
                "admin rights missing, a tool or prerequisite missing, a manual test without --include-manual, or a "
                "live-destination test without --live-destinations."],
]


# ====================================================================== Quick Start Guide
def quick_start() -> Doc:
    d = Doc("Quick Start Guide")
    d.h1("What SimTest does", new_page=False)
    d.p(f"SimTest is a library of **{F['tests']:,} attack simulation tests** for **{F['techniques']} MITRE ATT&CK "
        f"techniques and sub-techniques**, with a Python runner that sets up third-party tools, runs each test, "
        f"cleans up after it, proves the cleanup worked and writes a report. {F['art']:,} tests are curated ports of "
        f"Atomic Red Team; {F['original']} are original tests for techniques Atomic Red Team doesn't cover.")
    d.p("Purple teams use it to answer one question per technique: **when this attack happens, do our controls "
        "prevent or detect it?** You run a test, then look for the matching alert in your EDR or SIEM.")
    d.note("danger", "Run SimTest only on systems you are authorised to test. Many tests handle credential material, "
                     "change security settings or create persistence. Use lab hosts or snapshotted VMs unless a test is "
                     "marked production-safe.")

    d.h2("1. Install")
    d.p("You need Python 3.10 or later on the machine you run SimTest from (the operator machine), or the standalone "
        "package for your system (User Guide chapter 3). The hosts you test need no Python.")
    d.code("""
git clone https://github.com/arudmaestro/attack-simulation-tests.git
cd attack-simulation-tests
python3 -m venv .venv && source .venv/bin/activate     # Windows: .venv\\Scripts\\activate
pip install -e ".[all]"                                # extras: winrm, ssh, mcp, ai
cp config/config.example.yaml config/config.yaml
""")
    d.h2("2. Check the library and look around")
    d.code("""
simtest help                         # first steps, commands and short guides
simtest validate                     # every test file passes the schema and quality rules
simtest list --platform windows      # tests for one platform
simtest list -t T1003                # a technique and its sub-techniques
simtest show T1003.001               # everything about one technique's tests
simtest run -t T1082 --dry-run       # print the exact commands, run nothing
""")
    d.h2("3. Run your first tests on this machine")
    d.p("Start with tests that are low risk and marked production-safe:")
    d.code("""
simtest run --profile prod-safe --max-risk low -t T1082 -t T1016
""")
    d.p("SimTest lists the selected tests and asks you to type `RUN` before anything executes. For each test you see "
        "the outcome and the cleanup result, then a summary:")
    d.table(["Outcome", "Meaning"], OUTCOMES, [1, 5])
    d.h2("4. Read the report")
    d.p("Every run writes four files to `results/<run_id>/`. Open **report.html** in a browser: it shows the totals, "
        "why tests were skipped, results by tactic and technique, and each test's commands, output and cleanup. It "
        "is a single offline file you can share.")
    d.code("""
results/simtest-20261221T075925Z-839121/
    report.html      readable report to share
    report.json      full machine-readable record
    report.csv       one row per test
    navigator.json   open in the ATT&CK Navigator to see results on the matrix
""")
    d.h2("5. Run against a lab VM")
    d.p("Describe the VM under `targets:` in `config/config.yaml`; credentials come from environment variables, never "
        "from the file. Windows targets use WinRM over HTTPS; Linux and macOS targets use SSH with a key.")
    d.code("""
export SIMTEST_WINRM_USER='LAB\\purple' SIMTEST_WINRM_PASS='...'
simtest run --target win10-lab --tactic discovery --max-risk low
simtest run --target ubuntu-lab -t T1053.003
""")
    d.h2("6. Go further")
    d.bullets([
        "**Pin tools** before using tests that need them: `simtest deps pin <tool> --allow-internet`, then put the "
        f"hash in `deps/manifest.yaml` ({F['pinned']} of {F['tools']} tools are already pinned).",
        "**Allow higher-risk tests** on dedicated lab hosts with `--max-risk high` or `runner.max_risk: high`.",
        "**Record lab validation** with `--record-validation` when a test worked and cleaned up.",
        "**Test against live C2 servers** from a lab host, after telling your SOC: `simtest feeds fetch`, then "
        "`simtest run -t T1071.004 --live-destinations`. Read User Guide chapter 4 first.",
        "**Use SimTest in your browser**: `simtest ui` opens pages for planning, running and reading results. See User "
        "Guide chapter 4.",
        "**Plan with AI** in the browser: ask for a scenario in your own words or give it a threat report. You still approve "
        "every run. See User Guide chapter 4.",
        "**Copy a threat actor or malware** with an attack chain: `simtest scenario create Akira`, then "
        "`simtest scenario run akira-windows --dry-run`. See User Guide chapter 4.",
        "**Ask an AI app to plan runs for you**: `simtest mcp` prints the setup steps. You still approve every run. See "
        "User Guide chapter 4.",
        "**Track coverage** in `coverage/README.md` and the ATT&CK Navigator layers.",
        "Read the **User Guide** for how everything works and the **Help Reference** for every command, option and "
        "error message.",
    ])
    d.h2("Command cheat sheet")
    d.table(["Task", "Command"], [
        ["Get help", "`simtest help`, `simtest help run`, `simtest help problems`"],
        ["Check every test file", "`simtest validate`"],
        ["List tests", "`simtest list --tactic credential-access --platform windows`"],
        ["Show one technique", "`simtest show T1059.001`"],
        ["Preview commands", "`simtest run -t T1059.001 --dry-run`"],
        ["Run production-safe tests", "`simtest run --profile prod-safe --max-risk low`"],
        ["Run on a lab VM", "`simtest run --target win10-lab -t T1082`"],
        ["Use it in your browser", "`simtest ui`"],
        ["Plan from a threat report", "`simtest ui`, then **Plan with AI**"],
        ["Find a threat actor or malware", "`simtest scenario threats akira`"],
        ["Build an attack chain", "`simtest scenario create Akira --platform windows`"],
        ["Run an attack chain", "`simtest scenario run akira-windows --target win10-lab`"],
        ["Set up an AI app", "`simtest mcp`"],
        ["Run an AI app's plan", "`simtest run --plan <plan-id>`"],
        ["Override an input", "`simtest run -t T1003.001 --arg dump_file=C:\\Temp\\x.dmp`"],
        ["Walk through guided tests", "`simtest run -t T1003.001 --include-manual`"],
        ["See tools a test needs", "`simtest deps check -t T1003.001`"],
        ["Rebuild a run's HTML report", "`simtest report results/<run_id>`"],
        ["Refresh coverage pages", "`simtest coverage`"],
    ], [2, 4])
    return d


# ====================================================================== User Guide
EXAMPLE_TEST = """
attack_technique: T1564.011
display_name: 'Hide Artifacts: Ignore Process Interrupts'
tactics: [stealth]
description: Adversaries make their processes ignore interrupt and hangup signals ...
defenses:
  - Endpoint tooling that can kill processes forcibly ...
tests:
  - id: 0b9f6a52-...                     # unique id (a UUID)
    name: Process started with nohup that ignores hangup, interrupt and terminate ...
    description: Starts a background loop under nohup that ignores SIGHUP ...
    source: {type: original}             # or: type: art, art_guid, art_name, changes
    platforms: [linux, macos]
    privilege: user                      # user | admin
    prevalence: common                   # very-common | common | uncommon | rare
    safety:
      risk: low                          # low | medium | high
      prod_safe: true
      destructive: false
      av_trigger_likely: false
      network_activity: none             # none | internal | internet
    execute:
      shell: sh                          # sh | bash | powershell | cmd | manual
      command: |
        ...                              # exits non-zero when the attack didn't work
    success_criteria: The process survives SIGHUP, SIGINT and SIGTERM.
    cleanup:
      shell: sh
      command: |
        kill -KILL "$(cat /tmp/simtest-T1564.011/loop.pid)"
        rm -rf /tmp/simtest-T1564.011
      verify: '[ ! -e /tmp/simtest-T1564.011 ]'
    analyst_notes:
      triage: nohup, setsid, disown and trap '' HUP/TERM in scripts ...
      false_positives: Admins run long jobs under nohup or tmux ...
    references: [https://attack.mitre.org/techniques/T1564/011/]
"""


def user_guide() -> Doc:
    d = Doc("User Guide")
    # 1 ------------------------------------------------------------------
    d.h1("1. Introduction", new_page=False)
    d.p("SimTest is an ATT&CK-based attack simulation library for purple teams, in the spirit of Atomic Red Team. Each "
        "test performs one adversary procedure on a host you choose, so you can check that your preventive controls "
        "block it and your detections fire. A Python runner does the repetitive work: it fetches and hash-checks "
        "third-party tools, checks prerequisites, runs the test locally or on a remote Windows, Linux or macOS host, "
        "cleans up, proves the cleanup with a verify command, and writes JSON, CSV, HTML and ATT&CK Navigator reports.")
    d.h2("What's in the library")
    d.table(["", "Count"], [
        ["Tests", f"{F['tests']:,}"],
        ["ATT&CK techniques and sub-techniques with tests", F["techniques"]],
        ["Tests ported from Atomic Red Team (curated)", f"{F['art']:,}"],
        ["Original tests beyond Atomic Red Team", F["original"]],
        ["Production-safe tests (prod_safe: true)", F["prod_safe"]],
        ["Guided (manual) tests", F["manual"]],
        ["Third-party tools in the manifest (hash-pinned)", f"{F['tools']} ({F['pinned']} pinned)"],
    ], [4, 1.4])
    d.p("Tests per platform (a test can support several):")
    d.table(["Platform", "Tests"], platform_rows(), [3, 1])
    if F["layers"]:
        rows = []
        for key, label in [("all", "All platforms"), ("windows", "Windows"), ("linux", "Linux"), ("macos", "macOS"),
                           ("cloud", "Cloud (IaaS, SaaS, Office Suite, Identity Provider)"), ("containers", "Containers")]:
            if key in F["layers"]:
                n, covered = F["layers"][key]
                rows.append([label, n, covered, f"{100 * covered / n:.0f}%"])
        d.p("ATT&CK Enterprise coverage (techniques and sub-techniques with at least one test for that platform):")
        d.table(["Layer", "In ATT&CK", "With tests", "Share"], rows, [3.4, 1, 1, 0.8])
    d.h2("How purple teams use it")
    d.steps([
        "**Pick** techniques: from threat intelligence, an actor profile, the coverage gaps, or a tactic you want to "
        "test.",
        "**Preview** with `--dry-run` and read each test's page (description, procedure, triage notes).",
        "**Run** on a lab host that mirrors production (same EDR, same logging).",
        "**Check** each EXECUTED test in your EDR and SIEM using the test's analyst notes; record whether it was "
        "detected, alerted or missed.",
        "**Improve** detections, then re-run the same tests to confirm.",
        "**Record** validated tests with `--record-validation` and track progress in the coverage pages.",
    ])

    # 2 ------------------------------------------------------------------
    d.h1("2. Concepts")
    d.h2("Techniques, tests and pages")
    d.p("Tests live in `simulations/<technique>/<technique>.yaml`, one file per ATT&CK technique or sub-technique, "
        "each holding one or more tests. Next to it, a generated Markdown page (`<technique>.md`) explains the "
        "technique and gives both the automated and the manual procedure for every test. Never edit the page by "
        "hand: edit the YAML and run `simtest docs -t <technique>`.")
    d.h2("Outcomes")
    d.table(["Outcome", "Meaning"], OUTCOMES, [1, 5])
    d.note("note", "EXECUTED means the attack behaviour happened, not that it went undetected. Detection is checked "
                   "in your own tools: SimTest tells you exactly what ran and when, and puts the run ID in the "
                   "environment (SIMTEST_RUN_ID) so you can find it in logs.")
    d.h2("Safety labels")
    d.table(["Field", "Values", "What it means"], [
        ["risk", "low, medium, high", "How much a test can disturb the host. Tests above the maximum risk are skipped "
                                      "(default maximum: medium)."],
        ["prod_safe", "true, false", "Safe to run on production hosts: no persistence, no credential access, no "
                                     "destructive change. Destructive or high-risk tests can never be prod_safe."],
        ["destructive", "true, false", "Deletes or overwrites data (only data the test created, or disk images it "
                                       "made)."],
        ["av_trigger_likely", "true, false", "Antivirus or EDR is expected to block or quarantine it."],
        ["network_activity", "none, internal, internet", "Whether the test talks to other hosts or the internet."],
        ["privilege", "user, admin", "Needs administrator or root rights; skipped otherwise."],
        ["prevalence", "very-common ... rare", "How often the procedure is seen in real intrusions."],
    ], [1.4, 1.5, 4])
    d.h2("Inputs and confirmations")
    d.p("Tests take input arguments with safe defaults (`#{name}` in commands). Override any of them with "
        "`--arg name=value`. Tests that need lab infrastructure (an FTP server, a database, a lab domain account) "
        "have empty required inputs and skip with a clear reason until you set them. Tests that change something "
        "outside the host, such as a domain account, a mailbox or a LAN, also need a `confirm_...=yes` input, so they "
        "never run by accident.")
    d.h2("Credentials")
    d.p("Secrets are never inputs and never in files. Tests read them from environment variables named "
        "`SIMTEST_...` (for example `SIMTEST_GRAPH_TOKEN`, `SIMTEST_FTP_USER` and `SIMTEST_FTP_PASSWORD`). Each test's "
        "prerequisites say which ones it needs. Remote targets read their login from environment variables named in "
        "the config. Use lab accounts only.")
    d.h2("Guided (manual) tests")
    d.p("Some procedures need a person at the keyboard, such as dumping LSASS from Task Manager or approving a "
        "password prompt. These tests (`shell: manual`) are skipped unless you pass `--include-manual`; then SimTest "
        "shows each step, waits for you to press Enter (or `b` if it was blocked, `s` to skip), and runs the cleanup "
        "and verify commands for you.")
    d.h2("Sensitive output")
    d.p("Tests that print secrets or private data (credential dumps, keychains, browser data, address books, "
        "database dumps) are marked `sensitive_output: true`. Their output is never stored or shown; the report "
        "records only its length. They still pass or fail on whether the data was read.")

    # 3 ------------------------------------------------------------------
    d.h1("3. Installing and configuring")
    d.h2("Requirements")
    d.bullets([
        "Python 3.10 or later on the operator machine. Targets need no Python.",
        "Extras: `winrm` (pypsrp) for Windows targets, `ssh` (paramiko) for Linux and macOS targets, and `mcp` for AI "
        "apps (Python 3.11 or later), and `ai` (anthropic) for the AI chat in the browser; `all` installs all four.",
        "To run PowerShell tests on the local machine you need Windows (Windows PowerShell 5.1); on Linux and macOS "
        "the local runner uses `pwsh` if it is installed.",
    ])
    d.code("""
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[all]"            # add ,dev for pytest
cp config/config.example.yaml config/config.yaml
simtest --version
""")
    d.h2("Standalone executables")
    d.p("The standalone packages run without Python or anything else installed. There is one for each of Windows, "
        "Linux and macOS, on x86_64 and ARM64. Each is a folder with the `simtest` executable, the whole test library "
        "and these guides, and supports WinRM and SSH targets.")
    d.bullets([
        "Unpack it, keep the files together and run `./simtest` (`.\\simtest.exe` on Windows) from its folder. Every "
        "command in this guide works the same.",
        "Settings go in `config/config.yaml` and reports in `results/`, both inside that folder. The executable uses "
        "only the library next to it, unless you pass `--root`.",
        "The Linux packages need glibc 2.28 or later (RHEL 8, Debian 10, Ubuntu 20.04 and later), so not Alpine.",
        "To build one for your own machine: `pip install -r packaging/requirements.txt`, then "
        "`python packaging/build.py`. The repository's `release` workflow builds and tests all six.",
    ])
    d.h2("The configuration file")
    d.p("`config/config.yaml` is git-ignored. Anything you leave out takes the default shown in the example. Pass "
        "`--config <file>` to use another file, and `--root <folder>` (or `SIMTEST_ROOT`) if you run SimTest from "
        "outside the repository.")
    d.code(CONFIG_EXAMPLE)
    d.table(["Setting", "Default", "Purpose"], [
        ["runner.results_dir", "results", "Where run reports are written (relative to the repository)."],
        ["runner.max_risk", "medium", "Highest risk that runs without --max-risk. Use high only on dedicated lab hosts."],
        ["deps.cache_dir", "~/.simtest/cache", "Verified tool downloads are cached here."],
        ["deps.mirror", "(empty)", "Folder, share or internal HTTPS URL that serves mirror:// tool sources."],
        ["deps.allow_internet", "false", "Allow tool downloads from upstream URLs (same as --allow-internet)."],
        ["feeds.max_age_hours", "24", "Oldest threat feed download that live-destination tests accept."],
        ["feeds.count", "5", "Live destinations per test (1 to 20)."],
        ["feeds.block_addresses", "(empty)", "Your DNS sinkhole or block page IPs, so reports can say 'blocked'."],
        ["assistant.chat", "false", "Turn on the AI chat of simtest ui. What you send it goes to Anthropic."],
        ["assistant.model", "claude-opus-5-6", "The Claude model of the AI chat. See User Guide chapter 4."],
        ["assistant.share_output", "false", "Let the AI chat, and AI apps through simtest mcp, read command output. It can hold private data."],
        ["targets.<name>", "-", "Remote hosts. 'local' always exists and needs no entry."],
    ], [1.7, 1.2, 4])
    d.h2("Remote Windows targets (WinRM)")
    d.table(["Key", "Default", "Notes"], [
        ["transport", "-", "winrm"],
        ["host / port", "- / 5986", "Host name or address; 5986 is WinRM over HTTPS."],
        ["ssl / cert_validation", "true / true", "Keep both on outside throwaway labs."],
        ["auth", "negotiate", "pypsrp authentication method."],
        ["username_env / password_env", "-", "Names of the environment variables holding the login."],
        ["tools_dir / work_dir", r"C:\ProgramData\SimTest\...", "Where tools and test scripts are copied."],
    ], [2, 1.6, 3.4])
    d.p("On the Windows VM: enable WinRM over HTTPS (`winrm quickconfig -transport:https` or Group Policy) and use an "
        "administrator account. A domain account in Administrators gets a full admin token; a local administrator "
        "only does if `LocalAccountTokenFilterPolicy` is 1. Over WinRM the session is already elevated, so UAC-bypass "
        "tests are skipped; they need an unelevated interactive session. Tests that need a desktop (keystrokes, "
        "Explorer windows) also skip over WinRM.")
    d.h2("Remote Linux and macOS targets (SSH)")
    d.table(["Key", "Default", "Notes"], [
        ["transport", "-", "ssh"],
        ["host / port", "- / 22", ""],
        ["username", "-", "Lab account to log in as."],
        ["key_file / password_env", "-", "Key file (preferred) or the environment variable holding a password."],
        ["known_hosts", "~/.ssh/known_hosts", "Unknown host keys are rejected."],
        ["sudo", "false", "Admin tests run through 'sudo -n'; needs passwordless sudo for this user."],
        ["tools_dir / work_dir", "/var/tmp/simtest/...", "Must be writable by the SSH user."],
    ], [2, 1.6, 3.4])
    d.note("tip", "Take a VM snapshot before the first run and before high-risk runs. Cleanup is verified test by "
                  "test, but snapshots make re-running from a clean state trivial.")

    # 4 ------------------------------------------------------------------
    d.h1("4. Choosing and running tests")
    d.h2("Help on the command line")
    d.p("`simtest help` shows the first steps, the commands and a list of topics. It works without a test library or "
        "configuration.")
    d.bullets([
        "`simtest help <command>`, such as `simtest help run`, shows a command's options and examples.",
        "`simtest help <topic>` opens a short guide: `start`, `select`, `safety`, `remote`, `results`, `tools`, "
        "`chains`, `ai` or `problems`.",
    ])
    d.h2("Selecting tests")
    d.p("`list`, `run`, `docs`, `navigator` and the `deps` commands share the same selection options; combine them "
        "freely. A technique ID without a sub-technique includes its sub-techniques.")
    d.table(["Option", "Example", "Selects"], [
        ["-t, --technique", "-t T1003 -t T1059.001", "Techniques (repeatable)"],
        ["--tactic", "--tactic credential-access", "Every technique in a tactic"],
        ["--platform", "--platform linux", "Tests for a platform"],
        ["--test-id", "--test-id 4b2c96b2", "One test by its id or the first characters"],
        ["--actor", "--actor G0010", "Tests tagged with an ATT&CK group"],
    ], [1.5, 2.2, 3])
    d.h2("What happens in a run")
    d.steps([
        "**Select** the tests and show them with their risk, privilege and production-safety.",
        "**Confirm**: type `RUN`, or pass `-y`. Without a terminal, SimTest refuses unless `-y` is given.",
        "**Skip** what doesn't fit, with the reason: wrong platform, risk too high, not prod-safe under "
        "`--profile prod-safe`, admin needed, or a guided test without `--include-manual`.",
        "**Prepare**: fetch and hash-check tools and copy them to the target (a tool quarantined on arrival is "
        "PREVENTED), then run prerequisite checks (a failed check skips the test).",
        "**Execute** with the run ID in `SIMTEST_RUN_ID`, save registry values the test changes, and judge the "
        "outcome from the exit code and block messages.",
        "**Clean up**, restore saved registry values exactly, then run the verify command. A failed verify is flagged "
        "everywhere so leftovers aren't missed. `--no-cleanup` keeps artifacts for analysts.",
        "**Report** to the console and to `results/<run_id>/`.",
    ])
    d.h2("Common runs")
    d.code("""
simtest run -t T1003.001 --dry-run                  # see exactly what would run
simtest run --profile prod-safe --max-risk low -y   # safe smoke test, no prompt
simtest run --tactic discovery --platform windows   # one tactic on this machine
simtest run --target win10-lab -t T1003 --max-risk high
simtest run -t T1110.003 --arg user_list=C:\\lab\\users.txt
simtest run -t T1003.001 --include-manual           # include guided tests
simtest run --profile prod-safe -y --fail-on-failure --results-dir ci-results
""")
    d.h2("Options that change a run")
    d.table(["Option", "Effect"], [
        ["--plan PLAN_ID", "Run a plan that an AI app saved; see the end of this chapter."],
        ["--max-risk low|medium|high", "Skip tests above this risk (overrides runner.max_risk)."],
        ["--profile lab|prod-safe", "prod-safe runs only tests marked prod_safe."],
        ["--arg NAME=VALUE", "Override an input argument (repeatable)."],
        ["--dry-run", "Print the commands that would run, for any platform; run nothing."],
        ["--no-cleanup", "Leave artifacts for inspection (the report says so)."],
        ["--include-manual", "Walk through guided tests step by step."],
        ["--install-prereqs", "When a prerequisite check fails, run its install step (never done otherwise)."],
        ["--no-deps", "Don't fetch tools; tests that need one are skipped."],
        ["--allow-internet / --mirror / --allow-unpinned", "Tool sources; see chapter 5."],
        ["--live-destinations", "Also run tests that contact live malicious hosts; see later in this chapter."],
        ["--record-validation", "Record tests that worked and cleaned up as lab-validated."],
        ["--results-dir", "Where to write the reports."],
        ["--fail-on-failure", "Exit with code 3 if any test FAILED (for CI)."],
        ["-y, --yes", "Don't ask for confirmation."],
    ], [2.2, 4])
    d.note("warn", "Pressing Ctrl+C stops the run between steps; a test that was interrupted may not have been "
                   "cleaned up. SimTest says so, and the test's page lists its cleanup commands.")

    d.h2("Live malicious destinations")
    d.p("A few tests contact servers that are malicious today, to check that your DNS filter, firewall and SIEM notice. "
        "The destinations come from a threat feed that you download; they are never stored in the repository. These tests "
        "are skipped unless you pass `--live-destinations`, and opening connections needs a second confirmation.")
    d.code("""
simtest feeds fetch                                    # on the operator machine, on the day of the test
simtest feeds show --list                              # age, size and entries (defanged)
simtest run -t T1071.004 --live-destinations           # look up live C2 domains; never connects
simtest run -t T1571 --live-destinations --arg confirm_live_connections=yes    # open connections too
""")
    d.table(["Result", "What it means"], [
        ["Reached", "The connection opened, or DNS gave a real answer. Your controls let it through."],
        ["Blocked", "A clear signal: a sinkhole or block page address, or the host refused to send it."],
        ["Inconclusive", "No answer. This doesn't prove a block, because malicious servers often go offline. Check your logs."],
    ], [1.2, 5])
    d.p("The report lists every destination with its UTC time, ready to match against DNS, proxy and firewall logs. A test "
        "is PREVENTED only when something was clearly blocked and nothing was reached. To rehearse safely, pass your own "
        "lab hosts, for example `--arg c2_hosts=10.0.0.5:8443`.")
    d.note("warn", "Tell your SOC first and use an authorised lab host: these tests should raise real alerts, and the "
                   "servers see your public address. No data is sent and nothing is downloaded. The feed (C2IntelFeeds) "
                   "is licensed CC BY-NC-SA 4.0, for non-commercial use.")

    d.h2("Running an attack chain")
    d.p("A **scenario** is a list of tests in the order of an attack. SimTest builds one from what MITRE ATT&CK records "
        "about a threat actor, malware or campaign. It copies the attacker's techniques, not the real malware.")
    d.code("""
simtest scenario threats akira                          # find the threat
simtest scenario create Akira --platform windows        # build scenarios/akira-windows.yaml
simtest scenario show akira-windows --step 20           # why this test, and other choices
simtest scenario run akira-windows --dry-run            # print the commands; run nothing
simtest scenario run akira-windows --target win10-lab   # run it, after you type RUN
""")
    d.table(["Label", "What it means"], [
        ["Exact", "The test uses the tool, command or registry key that MITRE's text names."],
        ["Adjusted", "The same test, with some values changed for this step."],
        ["Close", "The same technique, done in a different way."],
        ["Gap", "No suitable test, so nothing runs for this step."],
    ], [1.2, 5])
    d.note("warn", "Check the labels before you rely on them. They are set automatically from MITRE's text. Most steps are "
                   "Close, because MITRE often says what an attacker did but not how.")
    d.p("Change a step when you know better. A step can use another test, another name for a file or task that the test "
        "creates, or a related technique that you accept yourself. You can also ask for a new test:")
    d.code("""
simtest scenario edit akira-windows 20 --test 882af75f
simtest scenario edit akira-windows 18 --request "download files from a lab SharePoint site"
simtest scenario requests                               # what the library is missing, most needed first
""")
    d.steps([
        "**Before the run**, SimTest shows every step, changed value, gap and skipped step, and warns when a step builds on "
        "one that won't run. You type `RUN`; there is no `-y`.",
        "**During the run**, changes stay on the machine until the last step, as in a real attack. Timed shutdown tests are "
        "the exception: they are undone at once.",
        "**After the last step**, cleanup runs, last step first. Ctrl-C stops the chain and cleans up what ran. A second "
        "Ctrl-C during cleanup leaves the rest, and the report says what may remain. On a remote machine, the command that "
        "was running may carry on until it ends, so check that machine.",
        "**The report** shows the chain, how far the attack got and where it was first blocked.",
    ])
    d.p("A scenario runs on one machine and uses only tests from the library, never drafts. Its file can't contain "
        "commands, hosts, logins or confirmations. Tests that need those say so, and you give them with `--arg`. Tests above "
        "your risk limit are listed as skipped.")

    d.h2("Using SimTest in your browser")
    d.p("`simtest ui` opens a local web page that does most of what the commands do. Keep the terminal open while you use it.")
    d.table(["Page", "What you can do"], [
        ["New scenario", "Find a threat actor, malware or campaign, and plan an attack chain from it."],
        ["Scenarios", "See the chain with its gaps, swap or remove tests, change names, ask for a new test."],
        ["Plan with AI", "Ask for a scenario in your own words, give it a threat report, or have a run explained."],
        ["Runs", "Watch a run step by step, stop it, read the results and open the report."],
        ["Test library", "Search every test, read what it does, and add tests to a scenario."],
        ["Coverage", "See which ATT&CK techniques have tests, by tactic and system."],
        ["Settings", "Risk limit, tool downloads, lab machines and the AI chat, saved in config/config.yaml. The theme is kept in the browser."],
    ], [1.2, 5])
    d.steps([
        "Set the logins of your lab machines as environment variables in the terminal, then start `simtest ui`.",
        "Plan a scenario, or open one from **Scenarios**, and check its steps.",
        "Choose **Review and run**. The page connects to the target and shows what will happen, what is left out and why.",
        "Type `RUN`. **Stop and clean up** ends the running step and cleans up the steps that ran. Ctrl-C in the terminal does "
        "the same. Closing the browser tab doesn't stop a run.",
    ])
    d.p("Only this computer can open the pages: SimTest listens on 127.0.0.1, each link works once, and requests from other "
        "websites are refused. Press Enter in the terminal for a new link. The pages load nothing from the internet, "
        "and only the AI chat sends data out.")
    d.note("warn", "If an AI app can control your browser, don't let it use this page by itself. SimTest can't tell who typed "
                   "RUN. Single tests, saved AI plans and tests that contact live malicious hosts run from the terminal only.")

    d.h2("Planning with the AI chat")
    d.p("**Plan with AI** in `simtest ui` lets you ask in your own words. It is off until you turn it on, and everything else "
        "works without it. It uses Claude, an AI model from Anthropic.")
    d.steps([
        "With Python, install the extra: `pip install -e \".[ai]\"`. The standalone packages include it from 0.1.0-preview.3 on.",
        "Sign in, in the terminal where you start SimTest: `ant auth login`, or set `ANTHROPIC_API_KEY`. This needs a Claude "
        "Console account with credits, which is separate from a claude.ai account. To install ant, see "
        "platform.claude.com/docs/en/cli-sdks-libraries/cli/quickstart.",
        "Run `simtest ui`, open **Plan with AI**, read what leaves your computer, and turn it on.",
        "Ask, for example: \"Plan a scenario for Akira on Windows and explain the gaps\". Or paste or attach a threat report "
        "as text.",
        "Open the scenario it made, check every step, then choose **Review and run** and type `RUN`.",
    ])
    d.p("For a report, each step shows the sentence behind it. A **Guess** label means that the AI wasn't sure: choose **It "
        "fits** if the sentence does describe the technique, or remove the step.")
    d.table(["The AI can", "The AI can't"], [
        ["Search tests, coverage and threats", "Run a test or start a scenario"],
        ["Plan scenarios, and change those made in the same chat", "Write commands, or change your other scenarios"],
        ["Explain a finished run", "Change settings, targets or the risk limit, or use live malicious hosts"],
        ["See target names, results and reasons", "See logins, host addresses or your key"],
    ], [3, 3])
    d.p("**Model and cost:** Anthropic charges your account for what the chat uses. The default is Claude Opus 5.6, for which "
        "Anthropic keeps requests for 30 days. If your organization has zero data retention, choose Claude Opus 5.5 in "
        "Settings. If the model declines a message, the API may answer with another Claude model instead (not with Haiku).")
    d.note("warn", "Your messages, the reports you attach, and the tests, scenarios, target names and results the AI looks up go "
                   "to Anthropic. Command output goes only if you set assistant.share_output to true. Don't send a report you "
                   "may not share outside your organization. An AI can also miss a technique or misread a sentence, so check "
                   "what it plans.")

    d.h2("Using SimTest from an AI app")
    d.p("`simtest mcp` lets an AI app such as Claude Desktop or Claude Code work with SimTest through the Model Context "
        "Protocol (MCP). You ask in plain words, the AI finds the tests and saves a plan, and you run it.")
    d.steps([
        "With Python, install the extra: `pip install -e \".[mcp]\"` (Python 3.11 or later).",
        "Run `simtest mcp` in a terminal. It prints the settings for your AI app, with the right paths for your machine.",
        "Ask your AI app, for example: \"Plan low-risk credential access tests for win10-lab.\"",
        "Run the plan it gives you with `simtest run --plan <plan-id>`. SimTest shows the tests and waits until you type "
        "`RUN`. Add `--dry-run` to see the commands first.",
        "Go back to the AI app and ask what happened.",
    ])
    d.table(["The AI can", "The AI can't"], [
        ["Search tests and read what they do", "Run a test: no MCP tool does that, and --plan refuses -y"],
        ["Save a plan of up to 50 existing tests for one of your targets", "Write or change commands, or set their inputs"],
        ["Read outcomes, skip reasons and what to look for in the SIEM",
         "See logins, host addresses, or command output unless you allow it"],
        ["Check ATT&CK coverage", "Plan tests above runner.max_risk, or tests that contact live malicious hosts"],
    ], [3, 3.2])
    d.p("Plans are saved in `results/plans/`. A plan stops working if one of its tests changes after it was made, so you "
        "always run what was planned.")
    d.note("warn", "What the AI reads goes to the company that runs its model: test names, target names and outcomes, and "
                   "command output if you set assistant.share_output to true. Some AI apps can also use your terminal, "
                   "and SimTest can't tell who typed a command there. Keep the app's permission prompts on, and don't "
                   "let it run SimTest by itself.")

    # 5 ------------------------------------------------------------------
    d.h1("5. Third-party tools")
    d.p("Tests never contain download URLs. A test names a tool (`dependencies: [{tool: procdump}]`) and uses "
        "`#{tool:procdump}` in its commands. `deps/manifest.yaml` says where the tool comes from, its licence, and the "
        "SHA-256 it must have. The runner looks for a tool in this order, and uses it only if the hash matches:")
    d.steps(["The local cache (`deps.cache_dir`).",
             "Your mirror: `mirror://` sources resolved against `deps.mirror` (a folder, share or internal HTTPS URL).",
             "Upstream URLs, only with `--allow-internet`."])
    d.p(f"{F['pinned']} of the {F['tools']} tools are pinned today. A tool whose hash is still "
        "`REPLACE_WITH_VERIFIED_SHA256` is refused unless you pass `--allow-unpinned` (lab use only). Pin it once:")
    d.code("""
simtest deps check -t T1003.001                  # what the tests need: pinned? cached?
simtest deps pin procdump --allow-internet       # download and print the SHA-256
# verify the file, put the hash in deps/manifest.yaml, then:
simtest deps fetch --tactic credential-access    # fill the cache
simtest deps bundle --platform windows -o bundles/windows.zip   # air-gapped labs
""")
    d.p("For an air-gapped lab, build a bundle on a connected machine, copy it across, unzip it and point "
        "`deps.mirror` (or `--mirror`) at the folder. When a test lists one build of a tool per platform (for "
        "example a Linux and a macOS build), only the build for the target's OS is staged.")
    d.note("note", "If endpoint protection deletes a tool as soon as it is copied, the test is recorded as PREVENTED "
                   "with the reason 'tool blocked at staging', which is a result, not an error.")

    # 6 ------------------------------------------------------------------
    d.h1("6. Results and reports")
    d.p("Each run writes four files to `results/<run_id>/` (the run ID looks like `simtest-20261221T075925Z-839121`):")
    d.table(["File", "Use"], [
        ["report.html", "The report to read or share: one offline file with run details, totals, why tests were "
                        "skipped, results by tactic and technique, and each test's commands, output and cleanup."],
        ["report.json", "The complete record, including untruncated output, for scripts and archives."],
        ["report.csv", "One row per test for spreadsheets or importing into a purple-team platform."],
        ["navigator.json", "An ATT&CK Navigator layer coloured by outcome (red if any test of a technique failed)."],
    ], [1.4, 5])
    d.h2("The HTML report")
    d.bullets([
        "**Run details**: target, host, operating system, start, finish, duration, maximum risk and profile.",
        "**Summary**: totals per outcome, the share of tests that ran which were prevented, and a warning listing "
        "any test whose cleanup could not be confirmed.",
        "**Why tests were skipped**: skips grouped by cause, with the exact reasons and what to change to include "
        "them next time.",
        "**By tactic and by technique**: outcome counts, failures first, with links to ATT&CK.",
        "**Tests**: filter by outcome, search, and expand any test to see its commands, output and cleanup.",
    ])
    d.p("`simtest report results/<run_id>` rebuilds the HTML report from an earlier run's `report.json`. "
        "`simtest navigator --report results/<run_id>/report.json -o layer.json` writes the Navigator layer again.")
    d.h2("Recording detections")
    d.p("SimTest records what was executed; detection results live in your tools. A simple, effective habit: add "
        "a 'Detected' and 'Alert name' column to `report.csv` as you check each EXECUTED test, and keep the CSV with "
        "the HTML report as the record of the exercise.")

    # 7 ------------------------------------------------------------------
    d.h1("7. Tracking ATT&CK coverage")
    d.p("Coverage is computed from the repository, never kept by hand. `simtest coverage` writes, and CI checks:")
    d.bullets([
        "`coverage/README.md`: per-platform coverage with **Open in Navigator** links, coverage by tactic, and "
        "where the remaining gaps are.",
        "`coverage/attack-coverage-<layer>.json`: Navigator layers for all platforms, Windows, Linux, macOS, cloud "
        "and containers. Green: tests for that platform; dark green: lab validated; blue: tests for other platforms "
        "only; white: no test yet.",
        "`COVERAGE.md`: curation progress against Atomic Red Team, technique by technique.",
        "The coverage block at the top of `README.md`.",
    ])
    d.note("note", "The Open in Navigator links load the layer from GitHub, so they only work while the repository "
                   "is public. For a private copy, download the layer file and use Open Existing Layer > Upload from "
                   "local in the Navigator.")
    d.h2("Curation states")
    d.table(["State", "Meaning"], [
        ["Not started", "Atomic Red Team has tests for the technique; none imported yet."],
        ["No ART coverage", "Atomic Red Team has no tests; write original ones."],
        ["Drafted", "ART tests imported into drafts/ but not reviewed."],
        ["In progress", "Some tests curated, some ART tests still to do."],
        ["Curated", "Every ART test is ported or excluded with a reason, and every test passes all rules."],
        ["Lab validated", "Curated, every tool pinned, and every test has a recorded lab run for its current content."],
    ], [1.5, 5])
    d.p("`--record-validation` adds a record to `coverage/validations.yaml` only for tests that worked, cleaned up and "
        "used pinned tools. Each record carries a fingerprint of the test, so it stops counting as soon as the test "
        "changes.")

    # 8 ------------------------------------------------------------------
    d.h1("8. Writing and curating tests")
    d.h2("Anatomy of a test file")
    d.code(EXAMPLE_TEST)
    d.h2("Quality rules")
    d.p("A test is accepted into `simulations/` only if it passes the schema and these rules, enforced by "
        "`simtest validate`, `simtest promote` and CI:")
    d.bullets([
        "**Success is checked**: `success_criteria` is written and `execute` exits non-zero when it isn't met.",
        "**Cleanup is proven**: any cleanup that changes the system has a `verify` command.",
        "**No direct downloads**: URLs in commands are refused unless the test declares internet access (a listener "
        "the test runs on 127.0.0.1 is allowed); tools come from the manifest.",
        "**Inputs are honest**: every `#{input}` is declared and every declared input is used.",
        "**Labels and notes**: safety labels are set, and analyst triage and false-positive notes are written.",
        "**Matches ATT&CK**: technique, display name, tactics and platforms agree with MITRE's data.",
        "**Live destinations stay out of the repository**: an input with `feed: c2-domains`, `c2-web` or "
        "`c2-nonstandard` is filled at run time and has an empty default. Such a test can't be production-safe or low "
        "risk, needs a `confirm_*` input if it connects, and prints one `SIMTEST-DEST|time|destination|status|detail` "
        "line per destination.",
        "**Source recorded**: tests ported from Atomic Red Team keep the ART GUID and say how they differ.",
    ])
    d.h2("Adding a test")
    d.steps([
        "Create or edit `simulations/<technique>/<technique>.yaml` (or start from ART drafts, below). Give each test a "
        "new UUID: `python -c \"import uuid; print(uuid.uuid4())\"`.",
        "Write `execute` so it fails when the attack didn't work, and a `cleanup` that undoes everything, with a "
        "`verify`. Windows registry values the test changes go under `registry:`; the runner restores them exactly.",
        "Add any tool to `deps/manifest.yaml` with a verified SHA-256 and list it under `dependencies`.",
        "Run `simtest validate`, `simtest lint-scripts`, `simtest run -t <technique> --dry-run`, then run it in a lab.",
        "Generate the page and coverage: `simtest docs -t <technique>` and `simtest coverage`.",
    ])
    d.h2("Porting Atomic Red Team tests")
    d.code("""
simtest sync-attack --stix enterprise-attack.json   # pin MITRE's data (when it updates)
simtest sync-art --art ../atomic-red-team          # pin the ART checkout
simtest status --next 10                           # what to curate next
simtest import-art --art ../atomic-red-team -t T1003.002
simtest drafts -t T1003.002                        # what each draft still needs
simtest promote 5add499f                           # refused until every rule passes
""")
    d.p("Every ART test must end up ported, or listed in `coverage/art-exclusions.yaml` with a written reason; "
        "`simtest status` shows anything unaccounted for.")

    # 9 ------------------------------------------------------------------
    d.h1("9. Safety model and good practice")
    d.bullets([
        "Nothing runs without typing `RUN` or passing `--yes`.",
        "Maximum risk defaults to medium; high-risk tests need `--max-risk high` or `runner.max_risk: high`.",
        "`--profile prod-safe` runs only tests marked production-safe.",
        "Tests that touch anything outside the host (domain accounts, mailboxes, the LAN, cloud tenants) need an "
        "explicit `confirm_...=yes` input.",
        "Tests that contact live malicious hosts need `--live-destinations`, and connecting needs its own confirmation.",
        "AI apps can search, plan and read results through `simtest mcp`, but no MCP tool runs a test.",
        "The web interface is open only to this computer, and a run there also needs a person to type `RUN`. "
        "Its AI chat plans scenarios but can't start them.",
        "Tests stop only processes they started, restore settings exactly, and prove cleanup with `verify`.",
        "Destructive tests work only on data or disk images they create, and check that before writing.",
        "Tools are hash-pinned and come from your mirror; internet downloads are opt-in.",
        "Secrets come from environment variables and never appear in reports.",
        "SSH rejects unknown host keys; WinRM uses TLS with certificate validation by default.",
    ])
    d.h2("Before an exercise")
    d.steps([
        "Agree the scope and hosts in writing with the system owners.",
        "Snapshot lab VMs; tell the SOC the time window and the run ID prefix.",
        "Pin the tools you need and run `simtest deps fetch` for the selection.",
        "Dry-run the selection and read the pages of high-risk tests.",
        "Run, check detections, keep the reports.",
    ])
    d.h2("Continuous integration")
    d.p("The repository's CI checks every test file (schema, lint, every sh, bash and PowerShell script parsed, pages "
        "and coverage up to date, unit tests), then really runs the production-safe tests on Windows, macOS and "
        "Ubuntu runners. Use the same `--profile prod-safe --fail-on-failure` pattern in your own pipelines.")
    return d


# ====================================================================== Help Reference
def command_reference(d: Doc):
    """One section per command, written from the CLI's own argparse definitions."""
    import argparse

    from simtest.cli import build_parser
    from simtest.clihelp import EXAMPLES

    parser = build_parser()
    sub = next(a for a in parser._actions if isinstance(a, argparse._SubParsersAction))
    helps = {a.dest: a.help for a in sub._choices_actions}
    order = ["help", "run", "list", "show", "scenario", "ui", "mcp", "validate", "lint-scripts", "deps", "feeds", "report", "navigator", "docs",
             "coverage", "status", "import-art", "drafts", "promote", "sync-attack", "sync-art"]

    def examples(name):
        return "\n".join(f"# {text}\n{command}" for command, text in EXAMPLES[name])

    def options(p):
        rows = []
        for a in p._actions:
            if isinstance(a, argparse._HelpAction) or isinstance(a, argparse._SubParsersAction):
                continue
            if a.option_strings:
                name = ", ".join(a.option_strings)
                if a.nargs != 0:
                    name += " " + (a.metavar or (("{" + ",".join(a.choices) + "}") if a.choices else a.dest.upper()))
            else:
                name = a.metavar or a.dest
            text = (a.help or "").replace("%(default)s", str(a.default))
            if a.required and a.option_strings:
                text = (text + " Required.").strip()
            rows.append([f"`{name}`", fmt_sentence(text) or "-"])
        return rows

    d.p("Global options go before the command: `simtest [--root ROOT] [--config CONFIG] <command> ...`. `--root` "
        "points at the repository (default: found from the current folder or `SIMTEST_ROOT`); `--config` names a "
        "config file (default `config/config.yaml`).")
    for name in order:
        p = sub.choices[name]
        d.h2(f"simtest {name}")
        d.p(fmt_sentence(helps.get(name, "")))
        if name in ("deps", "scenario"):
            dsub = next(a for a in p._actions if isinstance(a, argparse._SubParsersAction))
            dhelps = {a.dest: a.help for a in dsub._choices_actions}
            for dname, dp in dsub.choices.items():
                d.h3(f"simtest {name} {dname}: {dhelps.get(dname, '')}")
                if options(dp):
                    d.table(["Option", "Description"], options(dp), [2.2, 4])
            d.code(examples(name))
            continue
        if name == "feeds":
            fsub = next(a for a in p._actions if isinstance(a, argparse._SubParsersAction))
            fhelps = {a.dest: a.help for a in fsub._choices_actions}
            d.table(["Command", "Description"], [[f"`simtest feeds {n}`", fmt_sentence(fhelps[n])] for n in fsub.choices]
                    + [[f"`simtest feeds show {o[0].strip('`')}`", o[1]] for o in options(fsub.choices["show"])], [2.6, 4])
            d.code(examples(name))
            continue
        rows = options(p)
        if rows:
            d.table(["Option", "Description"], rows, [2.2, 4])
        d.code(examples(name))


def fmt_sentence(text: str) -> str:
    text = text.strip()
    return (text[:1].upper() + text[1:] + ("." if text and not text.endswith(".") else "")) if text else ""


SKIP_REASONS = [
    ["test supports windows; target is macos", "The test is for another platform.", "Run it against a host with a "
     "supported OS (--target)."],
    ["risk high is above the maximum (medium)", "The test's risk is above the allowed maximum.",
     "Use --max-risk high or runner.max_risk: high on lab hosts."],
    ["not marked prod_safe (profile prod-safe)", "You chose --profile prod-safe.", "Use --profile lab on a lab host."],
    ["not reached: the chain was stopped", "A scenario was stopped before this step.", "Run the scenario again."],
    ["contacts live malicious hosts", "The test is off by default.", "Add --live-destinations, after telling the SOC."],
    ["threat feed: ...", "No feed downloaded, or it is too old.", "Run simtest feeds fetch."],
    ["manual test: run with --include-manual", "It's a guided test.", "Add --include-manual."],
    ["needs admin/root on the target", "The session isn't elevated.", "Run elevated, as root, or with passwordless "
     "sudo (sudo: true)."],
    ["prerequisite not met: ...", "A check failed (software missing, input empty, object already exists).",
     "Set it up or fill in the input; --install-prereqs runs install steps where a test has them."],
    ["needs tool 'x' (run without --no-deps ...)", "--no-deps was given.", "Drop --no-deps."],
    ["dependency: tool 'x' has no pinned sha256", "The tool isn't pinned yet.", "simtest deps pin x, then add the "
     "hash to deps/manifest.yaml (or --allow-unpinned in a lab)."],
    ["dependency: ... not found in cache or mirror", "The tool isn't cached and downloads are off.",
     "Set deps.mirror, use --allow-internet, or fetch a bundle."],
]

FAQ = [
    ("Windows or macOS warns about the standalone executable, or antivirus removes files from it",
     "The executables are not signed, so SmartScreen and Gatekeeper warn about downloaded copies. Check the file "
     "against its SHA-256 first; on macOS, then run xattr -dr com.apple.quarantine on the folder. Antivirus can also "
     "flag the test library, because it contains attack commands: use a lab folder your security team has agreed to "
     "exclude."),
    ("A test is SKIPPED and I don't know why",
     "The reason is printed next to the test, in report.csv and in the 'Why tests were skipped' table of "
     "report.html, which also says what to change. The common reasons are listed in the table above."),
    ("The report says 'VERIFY FAILED: artifacts may remain'",
     "Cleanup ran but its verify command still found something. Open the test's page (simulations/<T>/<T>.md), run "
     "its cleanup commands by hand on the target, and check again. Revert the VM snapshot if in doubt."),
    ("A test is PREVENTED but I expected it to run",
     "Endpoint protection blocked it: the tool was quarantined when it was copied ('tool blocked at staging') or the "
     "output contains a block message. That is a valid result. To test detection rather than prevention, use a lab "
     "host where the control is in audit mode."),
    ("A live destination is 'inconclusive'",
     "It gave no answer. The server may be offline, or your firewall may have silently dropped the traffic, so look in "
     "your DNS, proxy and firewall logs at the UTC time shown in the report."),
    ("A live destination shows 'reached' but we block it",
     "Your DNS filter or proxy probably answered with a block page on a public address. Add that address to "
     "feeds.block_addresses in config/config.yaml and run again."),
    ("'Refusing to run without a terminal'",
     "SimTest asks you to type RUN. In scripts and CI, pass -y."),
    ("My AI app doesn't show SimTest",
     "Restart the app after you change its settings. The command must use full paths, which 'simtest mcp' prints for you. "
     "If the app shows an error about the mcp package, install the extra with the same Python that the command names."),
    ("An AI app says a plan was refused",
     "The reason names each test: for example its risk is above runner.max_risk, or it is for another system. Only you can "
     "change the limit, in config/config.yaml. It takes effect without restarting the app."),
    ("'The test library changed after plan-... was made'",
     "A test in the plan was edited or removed, so it is no longer the one that was planned. Ask the AI app for a new plan."),
    ("The browser page of simtest ui says the link was used or the session ended",
     "Each link works once, and every start of SimTest needs a new one. Press Enter in the terminal where simtest ui "
     "is running, and open the link it prints."),
    ("simtest ui says it needs a terminal",
     "It only starts where a person can type, so scripts and AI apps can't open it. Start it in a normal terminal window."),
    ("The AI chat says SimTest could not sign in",
     "In a terminal, run 'ant auth login' and sign in to the Claude Console, or set ANTHROPIC_API_KEY. If you set a key, start "
     "simtest ui again from that terminal. Never paste a key into the chat."),
    ("The AI chat says Claude declined the message",
     "Its safety checks sometimes stop harmless security questions. Ask for tests by technique or name. Everything else in "
     "SimTest works without the chat."),
    ("PowerShell tests fail or skip on Linux or macOS",
     "Local PowerShell tests are for Windows targets. Run them with --target against a Windows host over WinRM."),
    ("WinRM connection errors",
     "Check that WinRM listens on HTTPS (5986), that the certificate is trusted or cert_validation is false in a "
     "throwaway lab, that the account is an administrator (LocalAccountTokenFilterPolicy=1 for local accounts), and "
     "that the variables named by username_env and password_env are set."),
    ("SSH admin tests are skipped",
     "Set sudo: true for the target and give the SSH user passwordless sudo. SimTest never types a sudo password."),
    ("The Open in Navigator links in coverage/README.md show an error",
     "The Navigator downloads the layer from GitHub, which only works for public repositories. Download the layer "
     "file and use Open Existing Layer > Upload from local."),
    ("I need to point a test at my lab infrastructure",
     "Override its inputs with --arg name=value; 'simtest show <technique>' lists every input and its default. "
     "Credentials go in the SIMTEST_ environment variables the test's prerequisites name."),
    ("A run was interrupted with Ctrl+C",
     "The test that was running may not have been cleaned up. Run its cleanup commands from its page, or rerun the "
     "same selection: tests check for leftovers in their prerequisites."),
    ("simtest validate fails after I edited a test",
     "Read each message: it names the file, the test and the rule. Common ones are a missing failure path (exit 1), "
     "an undeclared #{input}, a cleanup without verify, or a URL in a command."),
]

ENV_VARS = [
    ["SIMTEST_RUN_ID / SIMTEST_TEST_ID", "Set by the runner during each test, so activity can be found in logs."],
    ["SIMTEST_ROOT", "Repository folder, when SimTest runs from elsewhere."],
    ["SIMTEST_WINRM_USER / SIMTEST_WINRM_PASS", "Example names for a WinRM target's login (whatever the config names)."],
    ["SIMTEST_DOMAIN_TEST_USER / _PASSWORD", "Lab domain account for domain tests."],
    ["SIMTEST_M365_USER / _PASSWORD, SIMTEST_AZURE_*", "Lab Microsoft 365 and Azure credentials."],
    ["SIMTEST_ENTRA_TENANT_ID / _CLIENT_ID / _CLIENT_SECRET", "Lab Entra ID app registration."],
    ["SIMTEST_GRAPH_TOKEN", "Microsoft Graph token for mailbox tests."],
    ["SIMTEST_ESXI_PASSWORD", "Lab ESXi host root password."],
    ["SIMTEST_FTP_USER / _PASSWORD", "Lab FTP server login."],
    ["SIMTEST_GIT_TOKEN", "Token that can push to a lab Git repository."],
    ["SIMTEST_LDAP_BIND_DN / SIMTEST_LDAP_PASSWORD", "Lab LDAP bind for LDAP tests."],
    ["SIMTEST_MEGA_USER / _PASSWORD, SIMTEST_PASTEBIN_API_KEY, SIMTEST_NGROK_TOKEN",
     "Lab accounts for cloud-storage, paste and tunnelling tests."],
]

FILES = [
    ["simulations/<T>/<T>.yaml", "The tests for one technique."],
    ["simulations/<T>/<T>.md", "Generated page: description and automated and manual procedures."],
    ["scenarios/<name>.yaml", "Attack chains saved by simtest scenario create or simtest ui."],
    ["drafts/", "Imported ART tests awaiting review; never run."],
    ["deps/manifest.yaml", "Third-party tools: sources, SHA-256, licence, entrypoint."],
    ["config/config.yaml", "Your local configuration (git-ignored); start from config.example.yaml."],
    ["results/<run_id>/", "Reports of each run (git-ignored)."],
    ["results/plans/", "Plans saved by AI apps through simtest mcp (git-ignored)."],
    ["coverage/", "ATT&CK catalog, threat actors and malware, ART index, exclusions, validations, Navigator layers and coverage page."],
    ["COVERAGE.md", "Curation progress against Atomic Red Team."],
    ["schema/", "JSON Schemas for test files, scenarios and the tool manifest."],
    ["runner/simtest/", "The Python runner (CLI: simtest). Its web interface is in ui/."],
    ["documents/", "These PDFs and build_docs.py, which rebuilds them."],
]

GLOSSARY = [
    ["ATT&CK", "MITRE's knowledge base of adversary tactics and techniques; SimTest follows Enterprise v20.1."],
    ["Technique / sub-technique", "An ATT&CK behaviour (T1003) or a more specific variant (T1003.001)."],
    ["Test", "One procedure for a technique, with execute, cleanup and verify commands."],
    ["ART", "Atomic Red Team, Red Canary's open test library; SimTest ports and hardens its tests."],
    ["Original test", "A test written for SimTest, usually for techniques ART doesn't cover."],
    ["Operator machine", "Where you run simtest."],
    ["Target", "The host a test runs on: local, or a WinRM or SSH host from the config."],
    ["Prod-safe", "A test considered safe on production hosts (prod_safe: true)."],
    ["Guided test", "A manual test (shell: manual) that a person performs, with automatic cleanup."],
    ["Lab validated", "A test with a recorded successful lab run for its current content."],
    ["Live destination", "A server that is malicious today, taken from the threat feed for one run."],
    ["MCP", "Model Context Protocol, the standard that AI apps use to work with other software."],
    ["Scenario", "An attack chain: tests in order, each labelled Exact, Adjusted, Close or Gap."],
    ["Guess", "A step whose sentence in the report only hints at the technique, as the AI chat marked it."],
    ["Plan", "A list of tests and a target that an AI app proposes and a person runs with --plan."],
    ["Navigator layer", "A JSON file that colours techniques in MITRE's ATT&CK Navigator."],
]


def help_reference() -> Doc:
    d = Doc("Help Reference")
    d.h1("1. Command reference", new_page=False)
    command_reference(d)

    d.h1("2. Outcomes, skip reasons and exit codes")
    d.h2("Outcomes")
    d.table(["Outcome", "Meaning"], OUTCOMES, [1, 5])
    d.h2("Cleanup results")
    d.table(["Result", "Meaning"], [
        ["verified", "Cleanup ran and its verify command (and any registry restore) confirmed nothing is left."],
        ["ran", "Cleanup ran; the test has nothing to verify (it changes nothing that persists)."],
        ["VERIFY FAILED: artifacts may remain", "Verify still found something. Check the target."],
        ["VERIFY FAILED: registry values were not restored", "A saved registry value didn't come back exactly."],
        ["failed (exit N)", "The cleanup command itself failed."],
        ["skipped (--no-cleanup)", "You asked to keep the artifacts."],
        ["manual: follow the cleanup steps by hand", "The test's cleanup is a manual procedure."],
        ["n/a", "The test didn't run, so there was nothing to clean up."],
    ], [2.4, 4])
    d.h2("Skip reasons")
    d.table(["Reason shown", "Why", "To include it"], SKIP_REASONS, [2.6, 2.2, 2.6])
    d.h2("Exit codes")
    d.table(["Code", "Meaning"], [
        ["0", "Success. For run: the run completed (whatever the outcomes, unless --fail-on-failure)."],
        ["1", "Nothing matched the selection, the run was cancelled, or a check (--check, validate) found problems."],
        ["2", "Usage or configuration error: bad arguments, config or repository not found, target or tool errors."],
        ["3", "run --fail-on-failure: at least one test FAILED."],
        ["130", "Interrupted with Ctrl+C; some tests may not have been cleaned up."],
    ], [0.7, 6])

    d.h1("3. Test file reference")
    d.p("Each `simulations/<T>/<T>.yaml` has `attack_technique`, `display_name`, `tactics`, `description`, optional "
        "`defenses`, and a list of `tests`. Each test has these fields (required ones marked *):")
    d.table(["Field", "Contents"], [
        ["id *", "UUID, unique across the library."],
        ["name *, description *", "What the test does, in plain language."],
        ["source *", "type: art (with art_guid, art_name and changes) or type: original."],
        ["platforms *", "windows, linux, macos, aws, azure, gcp, entra-id, m365, google-workspace, kubernetes, "
                        "containers."],
        ["privilege *", "user or admin."],
        ["safety *", "risk, prod_safe, destructive, av_trigger_likely, network_activity."],
        ["prevalence", "very-common, common, uncommon or rare."],
        ["threat_actors", "ATT&CK group IDs (G####) known to use the procedure."],
        ["input_arguments", "name: {description, type, default[, feed]}. Used as #{name}. feed fills it with live "
                            "malicious destinations."],
        ["dependencies", "{tool: name} from the manifest, or {check, shell, description[, install]}."],
        ["registry", "{key, value} pairs the runner saves before the test and restores exactly afterwards."],
        ["execute *", "shell (sh, bash, powershell, cmd, manual), command, optional timeout_seconds."],
        ["sensitive_output", "true: output is never stored or shown."],
        ["success_criteria *", "What success looks like; execute must fail otherwise."],
        ["cleanup *", "shell, command, optional verify, after_restore, and immediate (true: undo at once, even in a "
                      "scenario)."],
        ["analyst_notes *", "triage and false_positives."],
        ["references", "Must include the technique's ATT&CK page."],
    ], [1.8, 4.6])
    d.p("Placeholders: `#{name}` is an input, `#{tool:name}` is the staged path of a tool, `#{run_id}` is the run ID.")

    d.h1("4. Troubleshooting and FAQ")
    for q, a in FAQ:
        d.h3(q)
        d.p(a)

    d.h1("5. Environment variables, files and glossary")
    d.h2("Environment variables")
    d.p("Each test's prerequisites name the variables it needs. Use lab credentials only; SimTest never writes them "
        "to reports.")
    d.table(["Variable", "Used for"], ENV_VARS, [2.8, 3.6])
    d.h2("Files and folders")
    d.table(["Path", "What it holds"], FILES, [2.2, 4])
    d.h2("Glossary")
    d.table(["Term", "Meaning"], GLOSSARY, [1.6, 4.8])
    d.h2("Getting help")
    d.bullets([
        "`simtest help` shows the first steps, every command and a list of short guides, such as `simtest help start`, "
        "`simtest help remote` and `simtest help problems`.",
        "`simtest help <command>` or `simtest <command> --help` shows a command's options and examples.",
        "Each technique's page (`simulations/<T>/<T>.md`) explains its tests, inputs, prerequisites and cleanup.",
        "The User Guide explains concepts, configuration, reports, coverage and writing tests.",
    ])
    return d


# ====================================================================== main
def main():
    OUT.mkdir(exist_ok=True)
    build(OUT / "SimTest-Quick-Start-Guide.pdf", quick_start(), "Quick Start Guide",
          "Install SimTest, run your first attack simulations, read the report and run against a lab VM, "
          "in a few pages.", with_toc=False)
    build(OUT / "SimTest-User-Guide.pdf", user_guide(), "User Guide",
          "Concepts, configuration, remote targets, running tests, third-party tools, reports, ATT&CK coverage, "
          "writing tests and the safety model.")
    build(OUT / "SimTest-Help-Reference.pdf", help_reference(), "Help Reference",
          "Every command and option, outcomes and skip reasons, exit codes, the test file format, troubleshooting, "
          "environment variables and a glossary.")


if __name__ == "__main__":
    main()
