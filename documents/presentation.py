"""Build the SimTest slides: part 1 for decision makers, part 2 for technical teams.

    python documents/presentation.py

build_docs.py builds them too. Numbers are read from the repository. The build fails when text does not fit its place, two
texts overlap or a claim taken from a file is no longer true.
"""

from __future__ import annotations

import json
import re
import sys
from collections import Counter
from pathlib import Path

import yaml
from PIL import Image
from reportlab.lib.colors import HexColor as C
from reportlab.lib.enums import TA_CENTER, TA_LEFT
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.utils import ImageReader
from reportlab.pdfbase.pdfmetrics import registerFont, registerFontFamily
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.pdfgen import canvas
from reportlab.platypus import Paragraph

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "runner")]

from simtest.config import DEFAULTS  # noqa: E402
from simtest.coverage import load_validations  # noqa: E402
from simtest.loader import load_all, load_manifest  # noqa: E402

W, H, M = 960, 540, 56
INK, MUTE, PURPLE, DEEP = C("#1F1338"), C("#5A5074"), C("#6431D6"), C("#34156F")
PANEL, LINE, TINT, WHITE, LILAC = C("#F6F2FE"), C("#DDD2F5"), C("#E6DCFC"), C("#FFFFFF"), C("#D8CBF5")
HIT, HITBG, STOP, STOPBG, GAP, GAPBG = C("#BD2145"), C("#FDE8EC"), C("#0A7562"), C("#DCF4EE"), C("#8D5200"), C("#FDF0DA")
# Stored in the PDF, so the slides look the same on any computer. The font comes with reportlab. It is wide, so it is set
# a little smaller than the sizes given below.
registerFont(TTFont("Vera", "Vera.ttf"))
registerFont(TTFont("Vera-Bold", "VeraBd.ttf"))
registerFontFamily("Vera", normal="Vera", bold="Vera-Bold", italic="Vera", boldItalic="Vera-Bold")
FIT = 0.885
REPO = "https://github.com/arudmaestro/attack-simulation-tests"


class Deck:
    def __init__(self, path):
        self.c = canvas.Canvas(str(path), pagesize=(W, H))
        self.c.setTitle("SimTest: attack simulations for security teams")
        self.c.setAuthor("SimTest contributors")
        self.c.setCreator("documents/presentation.py")
        self.n, self.used, self.dark, self.problems = 0, [], False, []

    # ------------------------------------------------------------ slides
    def slide(self, title, dark=False):
        self.finish()
        self.n, self.dark = self.n + 1, dark
        self.c.bookmarkPage(f"s{self.n}")
        self.c.addOutlineEntry(title, f"s{self.n}", 0)
        if dark:
            self.rect(0, 0, W, H, DEEP)
        else:
            self.text(M, 38, W - 2 * M, title, 28, bold=True, room=40)
            self.text(M, 508, 300, "SimTest", 11, colour=MUTE)
            self.text(W - M - 60, 508, 60, str(self.n), 11, colour=MUTE, right=True)

    def finish(self):
        if not self.n:
            return
        for i, (a, ta) in enumerate(self.used):
            if a[0] < 0 or a[1] < 0 or a[2] > W or a[3] > H:
                self.problems.append(f"slide {self.n}: '{ta[:50]}' leaves the page")
            for b, tb in self.used[i + 1:]:
                if a[0] + 1 < b[2] and b[0] + 1 < a[2] and a[1] + 1 < b[3] and b[1] + 1 < a[3]:
                    self.problems.append(f"slide {self.n}: '{ta[:50]}' and '{tb[:50]}' overlap")
        self.used = []
        self.c.showPage()

    def save(self):
        self.finish()
        if self.problems:
            raise ValueError("slide problems:\n  " + "\n  ".join(self.problems))
        self.c.save()

    # ------------------------------------------------------------ pieces
    def text(self, x, y, w, text, size=17, bold=False, colour=None, centre=False, right=False, room=None, mono=False,
             lead=1.28):
        """Text with its top left at (x, y). **bold** and `code` work. Returns the y below it."""
        colour = colour or (WHITE if self.dark else INK)
        font = "Courier" if mono else "Vera"
        style = ParagraphStyle("t", fontName=font + ("-Bold" if bold else ""), fontSize=size if mono else size * FIT, leading=size * lead,
                               textColor=colour, alignment=TA_CENTER if centre else 2 if right else TA_LEFT)
        html = text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
        html = re.sub(r"\*\*(.+?)\*\*", r"<b>\1</b>", html)
        html = re.sub(r"`(.+?)`", r'<font face="Courier">\1</font>', html).replace("\n", "<br/>")
        p = Paragraph(html, style)
        _, h = p.wrap(w, 1000)
        wide = max(p.getActualLineWidths0())
        if wide > w + 0.5 or h > (room or 1000):
            self.problems.append(f"slide {self.n}: '{text[:50]}' needs {wide:.0f} x {h:.0f} points, has {w} x {room}")
        p.drawOn(self.c, x, H - y - h)
        left = x + (w - wide) / 2 if centre else x + w - wide if right else x
        self.used.append(((left, y + size * 0.15, left + wide, y + h - size * 0.1), text))
        return y + h

    def rect(self, x, y, w, h, fill=None, stroke=None, r=0, dash=False, width=1.2):
        self.c.saveState()
        if fill:
            self.c.setFillColor(fill)
        if stroke:
            self.c.setStrokeColor(stroke)
            self.c.setLineWidth(width)
            if dash:
                self.c.setDash(5, 4)
        self.c.roundRect(x, H - y - h, w, h, r, stroke=bool(stroke), fill=bool(fill))
        self.c.restoreState()

    def line(self, *points, colour=MUTE, width=1.6, dash=False, arrow=False):
        self.c.saveState()
        self.c.setStrokeColor(colour)
        self.c.setFillColor(colour)
        self.c.setLineWidth(width)
        if dash:
            self.c.setDash(5, 4)
        p = self.c.beginPath()
        p.moveTo(points[0][0], H - points[0][1])
        for x, y in points[1:]:
            p.lineTo(x, H - y)
        self.c.drawPath(p)
        if arrow:
            (ax, ay), (x, y) = points[-2:]
            d = max(abs(x - ax), abs(y - ay))
            ux, uy = (x - ax) / d, (y - ay) / d
            self.c.setDash()
            p = self.c.beginPath()
            p.moveTo(x, H - y)
            p.lineTo(x - 9 * ux + 5 * uy, H - (y - 9 * uy + 5 * ux))
            p.lineTo(x - 9 * ux - 5 * uy, H - (y - 9 * uy - 5 * ux))
            p.close()
            self.c.drawPath(p, fill=1, stroke=0)
        self.c.restoreState()

    def box(self, x, y, w, h, title, text="", fill=PANEL, ink=INK, size=16, small=13, stroke=None):
        self.rect(x, y, w, h, fill, stroke, r=8)
        inner = w - 16
        tall = Paragraph(title, ParagraphStyle("m", fontName="Vera-Bold", fontSize=size * FIT, leading=size * 1.22)).wrap(inner, 999)[1]
        if text:
            plain = text.replace("\n", "<br/>")
            tall += 2 + Paragraph(plain, ParagraphStyle("m", fontName="Vera", fontSize=small * FIT, leading=small * 1.25)).wrap(inner, 999)[1]
        if tall > h - 8:
            self.problems.append(f"slide {self.n}: box '{title}' needs {tall + 8:.0f} points, has {h}")
        yy = self.text(x + 8, y + (h - tall) / 2, inner, title, size, bold=True, colour=ink, centre=True, lead=1.22)
        if text:
            self.text(x + 8, yy + 2, inner, text, small, colour=ink if ink == WHITE else MUTE, centre=True, lead=1.25)

    def node(self, x, y, r, kind):
        """One step of an attack: hit (got through), stop (blocked), gap (not tested) or later (never reached)."""
        self.c.saveState()
        self.c.setLineWidth(2.4)
        fill = {"hit": HIT, "stop": STOP, "gap": GAPBG, "later": None, "plan": PURPLE}[kind]
        edge = {"gap": GAP, "later": C("#8B73C4")}.get(kind)
        if edge:
            self.c.setStrokeColor(edge)
            self.c.setDash(4, 3)
        if fill:
            self.c.setFillColor(fill)
        self.c.circle(x, H - y, r, stroke=bool(edge), fill=bool(fill))
        self.c.setDash()
        self.c.setStrokeColor(WHITE)
        self.c.setLineWidth(max(2.2, r / 8))
        k = r * 0.42
        p = self.c.beginPath()
        if kind == "hit":
            p.moveTo(x - k, H - y), p.lineTo(x + k, H - y)
            p.moveTo(x + k * 0.25, H - y + k * 0.75), p.lineTo(x + k, H - y), p.lineTo(x + k * 0.25, H - y - k * 0.75)
        elif kind == "stop":
            p.moveTo(x - k * 0.9, H - y), p.lineTo(x - k * 0.2, H - y - k * 0.7), p.lineTo(x + k, H - y + k * 0.7)
        self.c.drawPath(p)
        self.c.restoreState()

    def picture(self, name, x, y, w, crop=None):
        im = Image.open(ROOT / "documents" / "screenshots" / name).convert("RGB")
        im = im.crop(crop) if crop else im
        h = w * im.height / im.width
        self.c.drawImage(ImageReader(im), x, H - y - h, w, h)
        self.rect(x, y, w, h, stroke=LINE, width=1)
        self.used.append(((x, y, x + w, y + h), f"picture {name}"))
        return y + h

    def rows(self, y, rows, left=230, x=M, w=W - 2 * M, size=16, pad=11, header=None):
        """Two columns of text with a line between the rows."""
        if header:
            self.text(x, y, left - 16, header[0], 13, bold=True, colour=PURPLE)
            y = self.text(x + left, y, w - left, header[1], 13, bold=True, colour=PURPLE) + 7
            self.line((x, y), (x + w, y), colour=PURPLE, width=1.4)
        for i, (a, b) in enumerate(rows):
            if i:
                self.line((x, y), (x + w, y), colour=LINE, width=1)
            y = max(self.text(x, y + pad, left - 16, a, size, bold=True), self.text(x + left, y + pad, w - left, b, size)) + pad
        if y > 502:
            self.problems.append(f"slide {self.n}: the rows end at {y:.0f}")
        return y


def facts():
    tests = load_all(ROOT)
    tools = load_manifest(ROOT)["tools"]
    attack = json.loads((ROOT / "coverage" / "attack-techniques.json").read_text(encoding="utf-8"))
    listed = attack["techniques"]
    listed = listed if isinstance(listed, list) else [{"id": k, **v} for k, v in listed.items()]
    have = {t.technique for t in tests}
    total, covered = Counter(), Counter()
    for t in listed:
        for tactic in t["tactics"]:
            total[tactic] += 1
            covered[tactic] += t["id"] in have
    return {
        "tests": len(tests), "techniques": len(have), "all": len(listed), "version": attack["attack_version"],
        "platforms": Counter(p for t in tests for p in t.platforms), "risk": Counter(t.risk for t in tests),
        "tactics": [(k, covered[k], total[k]) for k in total], "tools": len(tools),
        "pinned": sum(bool(re.fullmatch(r"[0-9a-f]{64}", str(v.get("sha256", "")).lower())) for v in tools.values()),
        "safe": sum(t.safety["prod_safe"] for t in tests), "validated": len({v["test_id"] for v in load_validations(ROOT)}),
        "verify": sum(bool(t.data["cleanup"].get("verify")) for t in tests),
        "art": sum((t.data.get("source") or {}).get("type") == "art" for t in tests),
        "threats": len(json.loads((ROOT / "coverage" / "threats.json").read_text(encoding="utf-8"))["threats"]),
        "by_id": {t.id: t for t in tests},
    }


# ====================================================================== part 1
def for_decision_makers(d, f):
    d.slide("SimTest", dark=True)
    xs = [M + 26 + i * 132 for i in range(7)]
    for i, (a, b) in enumerate(zip(xs, xs[1:])):
        d.line((a + 32, 128), (b - 32, 128), colour=C("#8B73C4"), width=3, dash=i >= 4)
    for x, kind in zip(xs, ["hit", "hit", "hit", "hit", "stop", "later", "later"]):
        d.node(x, 128, 26, kind)
    d.text(M, 212, 700, "SimTest", 66, bold=True, lead=1.1)
    d.text(M, 296, 760, "See how your defences handle a real attack, before an attacker tries one", 28, colour=LILAC, lead=1.25)
    d.text(M, 420, 800, "Part 1: for decision makers\nPart 2: for technical teams", 16, colour=LILAC, lead=1.5)
    d.text(M, 496, W - 2 * M, "MITRE ATT&CK is a registered trademark of The MITRE Corporation. SimTest is not affiliated with or endorsed by MITRE.",
           11, colour=C("#B7A3E6"))

    d.slide("Without a test, we only assume our defences work")
    y = 142
    for q, a in (("Would we block it?", "Do our security tools stop the attack, or let it pass?"),
                 ("Would we see it?", "Does an alert reach the team, with enough detail to act on?"),
                 ("Would we know what to do?", "Does someone recognise the alert and respond in time?")):
        d.text(M, y, 400, q, 27, bold=True, colour=PURPLE)
        d.text(M + 404, y + 5, 444, a, 19)
        y += 82
        d.line((M, y - 14), (W - M, y - 14), colour=LINE, width=1)
    d.rect(M, 412, W - 2 * M, 68, PANEL, r=8)
    d.text(M + 22, 432, W - 2 * M - 44, "If we don't test these ourselves, a real attacker will be the first to find out.", 20, bold=True)

    d.slide("SimTest turns a real threat into a test we can repeat")
    steps = [("Choose a threat", "A threat actor, malware or a report", False), ("Build the attack", "Matching steps from the library", True),
             ("Approve and run", "On a lab machine, never by itself", False), ("Compare", "The report with our alerts", False),
             ("Fix, run again", "The same test shows if it worked", False)]
    w, gap = 148, 27
    for i, (a, b, tool) in enumerate(steps):
        x = M + i * (w + gap)
        d.box(x, 158, w, 112, a, b, fill=PURPLE if tool else PANEL, ink=WHITE if tool else INK, size=17, small=14)
        if i < 4:
            d.line((x + w + 3, 214), (x + w + gap - 3, 214), arrow=True, colour=PURPLE)
    first, last = M + w / 2, M + 4 * (w + gap) + w / 2
    d.line((last, 274), (last, 312), (first, 312), (first, 274), colour=PURPLE, arrow=True)
    d.rect(M + 270, 298, 308, 28, WHITE)
    d.text(M + 270, 302, 308, "Repeat for the next threat", 15, centre=True, colour=PURPLE, bold=True)
    d.text(M, 360, 400, "**What SimTest does**\nPlans the attack, runs the approved steps, cleans up and writes the report.", 17)
    d.text(M + 448, 360, 400, "**What our people do**\nChoose, approve, compare the report with the alerts, and fix what was missed.", 17)

    d.slide("After a run, we can see how far the attack got")
    d.picture("results.png", M, 104, W - 2 * M, crop=(290, 18, 1580, 396))
    for x, colour, a, b in ((M, HIT, "Got through", "The step worked. Check whether an alert was raised, and add one if not."),
                            (M + 296, STOP, "Blocked", "A security tool stopped this step. This defence is doing its job."),
                            (M + 592, GAP, "Gap, not tested", "There is no suitable test. SimTest says so instead of hiding it.")):
        y = d.text(x, 372, 256, a, 20, bold=True, colour=colour)
        d.text(x, y + 2, 256, b, 15)
    d.text(M, 474, W - 2 * M, "Real screen with sample data. No real machine was attacked to make this picture.", 13, colour=MUTE)

    nemesis = yaml.safe_load((ROOT / "scenarios" / "nemesiis-windows.yaml").read_text(encoding="utf-8"))["steps"]
    match = [s["match"] for s in nemesis]
    count = Counter(match)
    assert (len(match), count["exact"], count["close"]) == (28, 5, 23), "the NemesIIS slide no longer matches the scenario"
    d.slide("Example: from three public reports to a 28-step test plan")
    d.text(M, 104, W - 2 * M, "**NemesIIS:** attackers are using a flaw in Microsoft's IIS web server to spread ransomware. An AI read "
           "what security companies published, and SimTest built the plan from its own tests.", 18, room=50)
    phases = [("Break in", 3), ("Look around", 6), ("Settle in", 8), ("Find logins, hide", 5), ("Ransomware, clean up", 6)]
    assert sum(n for _, n in phases) == len(match)
    cell, x, i = (W - 2 * M - 4 * 14) / 28, M, 0
    for name, n in phases:
        for k in range(n):
            exact = match[i] == "exact"
            d.rect(x + k * cell + 1.5, 184, cell - 3, 54, PURPLE if exact else TINT, r=4)
            d.text(x + k * cell, 203, cell, str(i + 1), 12, bold=True, colour=WHITE if exact else DEEP, centre=True)
            i += 1
        d.text(x + 1, 246, n * cell + 6, name, 14, bold=True, room=38, lead=1.2)
        x += n * cell + 14
    for x, n, colour, text in ((M, count["exact"], PURPLE, "use the same command or tool as the attackers"),
                               (M + 296, count["close"], DEEP, "use the same technique, done in another way"),
                               (M + 592, count["gap"], GAP, "have no suitable test")):
        y = d.text(x, 304, 256, str(n), 46, bold=True, colour=colour, lead=1.1)
        d.text(x, y, 250, text, 16)
    d.rect(M, 424, W - 2 * M, 62, GAPBG, r=8)
    d.text(M + 18, 434, W - 2 * M - 36, "**It is a plan so far.** It hasn't run on a Windows machine. It combines several intrusions, "
           "and doesn't use the IIS flaw itself.", 15.5, room=44)

    d.slide(f"The library covers {f['techniques']} of {f['all']} known attack techniques")
    order = sorted(f["tactics"], key=lambda t: -t[1] / t[2])
    y, bar = 106, 340
    for tactic, have, total in order:
        name = tactic.replace("-", " ").capitalize()
        d.text(M, y, 178, name, 13.5, right=True)
        d.rect(M + 190, y + 3, bar, 13, C("#EEE8FA"), r=2)
        if have:
            d.rect(M + 190, y + 3, bar * have / total, 13, PURPLE, r=2)
        d.text(M + 190 + bar + 8, y, 70, f"{have} of {total}", 13, colour=MUTE)
        y += 25.4
    d.text(M + 640, 104, 210, f"{f['tests']:,}", 46, bold=True, colour=PURPLE, lead=1.1)
    d.text(M + 640, 156, 208, "ready-made tests", 17, bold=True)
    p = f["platforms"]
    cloud = len([1 for t in f["by_id"].values() if set(t.platforms) & {"aws", "azure", "entra-id", "m365", "gcp"}])
    d.text(M + 640, 186, 208, f"{p['windows']:,} for Windows\n{p['linux']} for Linux\n{p['macos']} for macOS\n{cloud} for cloud services", 16, lead=1.4)
    d.text(M + 640, 300, 208, "**Why are the last two so low?** Those steps mostly happen outside our network, out of reach for a test.", 15)
    d.text(M + 640, 402, 208, f"Based on MITRE ATT&CK {f['version']}, the public list of how attackers work. A technique can count in "
           "several rows. Some tests run on more than one system.", 12.5, colour=MUTE)

    assert DEFAULTS["runner"]["max_risk"] == "medium" and not DEFAULTS["deps"]["allow_internet"] and not DEFAULTS["assistant"]["chat"]
    d.slide("People stay in control of every run")
    y = d.picture("review.png", M + 548, 104, 300)
    d.text(M + 548, y + 8, 300, "The last check before a run. Sample data", 13, colour=MUTE)
    d.rows(94, [
        ("A person approves", "In the web app, nothing starts until someone reviews the plan and types RUN."),
        ("Careful by default", "High-risk tests, tool downloads, live malicious sites and the AI chat start switched off."),
        ("It cleans up", "Each test has a cleanup part. We still use lab machines with a snapshot."),
        ("AI can only plan", "It can suggest and explain, but SimTest gives it no way to start a run."),
        ("Realistic, so careful", "It copies attackers' methods, not their malware. Some tests use real attack tools."),
    ], left=182, w=520, size=16.5, pad=11)

    d.slide("What is ready today, and what still needs proof")
    for x, colour, back, head, items in (
            (M, STOP, STOPBG, "Ready to use", [
                f"A library of {f['tests']:,} tests, each with its cleanup and notes for analysts",
                "A web app, a command line and an AI planning chat",
                "Preview downloads for Windows, Linux and macOS",
                "Free and open source, under the MIT licence"]),
            (M + 434, GAP, GAPBG, "Not proven yet", [
                f"{f['validated'] or 'None'} of the tests has a recorded check in our own lab. Low-risk ones do run on clean test machines",
                "Full attack chains have run for real only on a Mac, with low-risk tests",
                "The AI chat hasn't been tried with the live AI service",
                "The downloads aren't signed, so systems show a warning"])):
        d.rect(x, 104, 414, 288, back, r=10)
        y = d.text(x + 22, 120, 370, head, 21, bold=True, colour=colour) + 8
        for item in items:
            d.c.setFillColor(colour)
            d.c.circle(x + 27, H - y - 10, 3, stroke=0, fill=1)
            y = d.text(x + 42, y, 350, item, 16) + 9
        assert y < 396, y
    d.text(M, 412, W - 2 * M, "**SimTest doesn't watch our alerts.** It shows what ran and what was blocked. Our analysts check "
           "whether an alert was raised, so a pilot needs their time.", 17, room=50)

    d.slide("The decision: a small pilot in an isolated lab")
    d.text(M, 100, 400, "What the pilot needs", 20, bold=True, colour=PURPLE)
    d.rows(130, [("Lab machine", "One Windows machine with our usual security tools and a snapshot"),
                 ("Operator", "One person to plan and run the tests"),
                 ("Analyst", "One person to compare the report with our alerts"),
                 ("Budget", "No licence cost. AI use is optional and billed by usage")], left=120, w=400, size=16, pad=10)
    x = M + 448
    d.text(x, 100, 400, "What we get back", 20, bold=True, colour=PURPLE)
    for i, (a, b) in enumerate((("What was blocked, seen and missed", "for one realistic attack, step by step"),
                                ("A short list of fixes", "in order of importance"),
                                ("Proof that the fixes work", "by running the same attack again"))):
        y = 142 + i * 72
        d.rect(x, y, 38, 38, PURPLE, r=19)
        d.text(x, y + 8, 38, str(i + 1), 17, bold=True, colour=WHITE, centre=True)
        d.text(x + 54, y - 3, 346, f"**{a}**\n{b}", 16.5)
    d.rect(M, 402, W - 2 * M, 84, DEEP, r=10)
    d.text(M + 24, 416, W - 2 * M - 48, "**We ask for:** approval for the pilot, a named owner, and written permission to run simulated "
           "attacks on the lab machine.", 19, colour=WHITE, room=54)


# ====================================================================== part 2
def for_technical_teams(d, f):
    d.slide("For technical teams", dark=True)
    d.text(M, 190, 800, "Part 2", 24, colour=LILAC)
    d.text(M, 226, 800, "For technical teams", 50, bold=True, lead=1.15)
    d.text(M, 300, 760, "How SimTest is built, how a test runs,\nwhat the AI may do, and how to start", 24, colour=LILAC, lead=1.3)

    d.slide("Only one layer can run commands on a target")
    layers = [("Interfaces", 104, 82, [("Command line", "simtest run"), ("Web app", "simtest ui"), ("AI chat", "in the web app"),
                                       ("AI apps", "simtest mcp")], PANEL, INK),
              ("Planning", 216, 82, [("Test library", f"{f['tests']:,} YAML tests"), ("Scenario builder", "ordered attack chains"),
                                     ("Assistant", "search and explain"), ("Coverage", "MITRE ATT&CK")], TINT, INK),
              ("Execution", 340, 82, [("Runner", "limits, run, clean up"), ("Tools", "checked by SHA-256"), ("Targets", "local, WinRM, SSH"),
                                      ("Reports", "HTML, JSON, CSV")], PURPLE, WHITE)]
    for name, y, h, boxes, fill, ink in layers:
        d.text(M, y + 30, 112, name, 18, bold=True, colour=PURPLE)
        for i, (a, b) in enumerate(boxes):
            d.box(M + 124 + i * 183, y, 169, h, a, b, fill=fill, ink=ink, size=16.5, small=14)
    d.line((M + 483, 190), (M + 483, 212), colour=PURPLE, arrow=True)
    d.line((M + 483, 302), (M + 483, 336), colour=PURPLE, arrow=True)
    d.text(M + 496, 309, 330, "only after a person approves", 14, bold=True, colour=HIT)
    d.text(M, 442, W - 2 * M, "One Python program on the tester's computer. No central server, no database, and nothing installed on "
           "targets, except copied tools, which stay in a tools folder.", 16.5, room=48)

    test = next(t for t in f["by_id"].values() if t.name == "Logged-on users listed with users, w and who")
    raw = (ROOT / "simulations" / "T1033" / "T1033.yaml").read_text(encoding="utf-8")
    code = ["- id: 6b742e4f-ab9c-4da8-9b50-3c4afcfb38b9", "  name: Logged-on users listed with users, w and who", "  platforms:", "    - linux", "    - macos",
            "  privilege: user", "  safety:", "    risk: low", "    prod_safe: true", "  execute:", "    shell: sh", "    command: |",
            "      users", "      w", "      who", "  success_criteria: users, w and who report the sessions.", "  cleanup:", "    shell: sh",
            "    command: 'true'", "  analyst_notes:", "    triage: whoami (especially /all and /priv), ..."]
    assert test.id in code[0] and all(line.strip(" .").removesuffix(",") in raw for line in code)
    d.slide("Each test is a readable file with its own cleanup")
    d.rect(M, 104, 500, 386, C("#1B1133"), r=8)
    d.text(M + 20, 113, 474, "\n".join(x.replace(" ", "\u00a0") for x in code), 12.6, mono=True, colour=C("#EDE6FF"), lead=1.39)
    for y, a, b in ((112, "A fixed ID", "Plans and results always point to one exact test"),
                    (186, "Safety labels", "The runner compares them with your limits first"),
                    (260, "The real command", "Nothing hidden: this is what runs"),
                    (334, "Cleanup", f"Every test has one, and {f['verify']:,} also check the result. This one changes nothing"),
                    (424, "Analyst notes", "What to look for, and common false alarms")):
        y = d.text(M + 528, y, 320, a, 17, bold=True, colour=PURPLE)
        d.text(M + 528, y, 320, b, 15)
    d.text(M + 200, 493, 300, "Test from T1033, shortened", 12, colour=MUTE, right=True)

    d.slide("A test ends in one of four outcomes")
    for i, (a, b) in enumerate((("Check limits", "system, risk, rights"), ("Get tools", "verify the hash, copy"), ("Run", "with a time limit"),
                                ("Clean up", "undo and check"), ("Report", "what to look for"))):
        x = M + i * 175
        d.box(x, 104, 148, 70, a, b, fill=PURPLE if a == "Run" else PANEL, ink=WHITE if a == "Run" else INK, size=16, small=13)
        if i < 4:
            d.line((x + 151, 139), (x + 172, 139), colour=PURPLE, arrow=True)
    y = d.rows(196, [("EXECUTED", "The attack step worked. Look for the alert. If there is none, you found a detection gap."),
                     ("PREVENTED", "A control blocked it, or removed a copied tool. Check that it also raised an alert."),
                     ("FAILED", "It ran, but didn't work for another reason. Read the output before drawing conclusions."),
                     ("SKIPPED", "It didn't run. The report gives the reason, such as the risk limit or a missing tool.")],
               left=170, size=16.5, pad=9, header=("Outcome", "What it means and what to do"))
    d.text(M, y + 10, W - 2 * M, "Blocking is recognised by known messages, so SimTest marks those results as suspected. WinRM targets have no "
           "time limit per command yet.", 14, colour=MUTE)

    d.slide("Attack chains run forward and clean up backward")
    names = ["Phishing file", "Scheduled task", "Steal logins", "Look around", "Copy data"]
    for i, name in enumerate(names):
        x = M + i * 175
        d.box(x, 112, 148, 62, f"{i + 1}. {name}", fill=PURPLE, ink=WHITE, size=15.5)
        d.box(x, 226, 148, 62, f"Undo step {i + 1}", fill=STOPBG, ink=STOP, size=15.5)
        if i < 4:
            d.line((x + 151, 143), (x + 172, 143), colour=PURPLE, arrow=True)
            d.line((x + 172, 257), (x + 151, 257), colour=STOP, arrow=True)
    d.line((M + 774, 177), (M + 774, 223), colour=STOP, arrow=True)
    d.rows(306, [("Why wait?", "Later steps can use what earlier steps left behind, as in a real attack."),
                 ("If you stop it", "The Stop button or Ctrl-C ends the current step, then cleans up every step that ran."),
                 ("Exceptions", "A few tests, such as a timed shutdown, are undone at once."),
                 ("If it crashes", "If the computer itself fails, waiting cleanups are lost. That's why a snapshot matters.")],
           left=170, size=16, pad=8)

    d.slide("Every step shows how closely it matches the real attack")
    d.picture("scenario.png", M, 104, 500, crop=(300, 276, 1072, 826))
    d.text(M, 468, 500, "Real screen with sample data", 13, colour=MUTE)
    y = 102
    for a, b, colour in (("Exact", "The same command, path or tool as in the source", PURPLE),
                         ("Adjusted", "The same test, with a value such as a file name changed", PURPLE),
                         ("Close", "The same technique, done in another way", INK),
                         ("Gap", "No suitable test. Nothing runs, and the gap stays visible", GAP)):
        y = d.text(M + 528, y, 320, a, 18, bold=True, colour=colour)
        y = d.text(M + 528, y, 320, b, 15.5) + 13
    d.line((M + 528, y), (W - M, y), colour=LINE, width=1)
    d.text(M + 528, y + 12, 320, f"Start from one of {f['threats']:,} threats in MITRE's data, a report, or your own choice of tests. Expect mostly "
           "**Close** matches, because public reports often leave out the exact command.", 15.5)

    d.slide("AI plans the test. A person runs it")
    for x, a, b, fill, ink in ((M, "Report or question", "from a person", PANEL, INK), (M + 224, "AI", "Claude, or your own AI app", TINT, INK),
                               (M + 448, "Scenario or plan", "existing tests only", PANEL, INK), (M + 672, "Person", "checks it, types RUN", DEEP, WHITE)):
        d.box(x, 108, 176, 78, a, b, fill=fill, ink=ink, size=17, small=14)
        if x < M + 600:
            d.line((x + 180, 147), (x + 220, 147), colour=PURPLE, arrow=True)
    for x, head, colour, items in (
            (M, "The AI can", STOP, ["Search tests and explain them", "Pick techniques from a report, with the sentence behind each one", "Build a scenario and show its gaps",
                                     "Explain results"]),
            (M + 296, "The AI can't", HIT, ["Start or approve a run", "Write attack commands", "Raise the risk limit", "Use live malicious sites",
                                            "See logins or known host addresses"]),
            (M + 592, "Before you turn it on", GAP, ["Chat messages and reports go to Anthropic", "Command output stays private unless you allow it",
                                                     "If an AI app has its own terminal, keep its permission prompts on"])):
        y = d.text(x, 212, 256, head, 19, bold=True, colour=colour) + 5
        for item in items:
            d.c.setFillColor(colour)
            d.c.circle(x + 4, H - y - 10, 2.6, stroke=0, fill=1)
            y = d.text(x + 16, y, 240, item, 16) + 6
        assert y < 470, y

    d.slide("It connects out to the lab, and nothing connects in")
    d.rect(M, 104, 400, 200, stroke=C("#8B73C4"), r=8, dash=True)
    d.text(M + 14, 111, 200, "Tester's computer", 13, bold=True, colour=MUTE)
    d.box(M + 18, 170, 116, 66, "Browser", "", fill=PANEL, size=16)
    d.box(M + 236, 146, 146, 114, "SimTest", "listens on 127.0.0.1 only", fill=PURPLE, ink=WHITE, size=18, small=13.5)
    d.line((M + 137, 203), (M + 232, 203), colour=PURPLE, arrow=True)
    d.text(M + 137, 184, 95, "port 8710", 13, centre=True)
    d.rect(M + 580, 104, 268, 200, stroke=C("#8B73C4"), r=8, dash=True)
    d.text(M + 594, 111, 200, "Lab network", 13, bold=True, colour=MUTE)
    d.box(M + 634, 134, 196, 70, "Windows", "PowerShell remoting", fill=PANEL, size=16)
    d.box(M + 634, 218, 196, 70, "Linux, macOS", "SSH", fill=PANEL, size=16)
    for y, t in ((169, "WinRM, TCP 5986"), (246, "SSH, TCP 22")):
        d.line((M + 386, y), (M + 630, y), colour=PURPLE, arrow=True)
        d.text(M + 402, y - 20, 176, t, 14, bold=True, centre=True)
    d.rows(318, [("AI chat", "HTTPS to Anthropic. Only if you turn the chat on"),
                 ("Tool downloads", "HTTPS to the tool's website. Off by default, and an internal mirror works too"),
                 ("Threat feed", "HTTPS to GitHub. Only when you fetch it"),
                 ("Test traffic", "Some tests contact other systems from the target. Each test says whether it uses the network")],
           left=170, size=15.5, pad=7, header=("Optional", "Where it goes"))

    d.slide("Every change goes through the same checks")
    y = d.rows(102, [
        ("Complete", "Every test needs a risk level, cleanup, success criteria, analyst notes and a matching ATT&CK technique."),
        ("Syntax", "Every shell and PowerShell script is parsed to find mistakes."),
        ("Unit tests", "Limits, approvals, cleanup order and the limits on the AI are tested, including attempts to get around them."),
        ("Really run", "The low-risk, production-safe tests run and clean up on fresh machines. The macOS part is sometimes skipped when no Mac is free."),
        ("Pinned tools", f"{f['pinned']} of {f['tools']} third-party tools have a fixed hash. Tests that need the others are skipped."),
    ], left=170, size=16.5, pad=10)
    d.rect(M, y + 12, W - 2 * M, 66, PANEL, r=8)
    d.text(M + 18, y + 22, W - 2 * M - 36, f"**Where the tests come from:** {f['art']:,} are adapted from Atomic Red Team, the open source library by "
           f"Red Canary. {f['tests'] - f['art']} are our own.", 16.5, room=46)

    d.slide("Known limits, and how to work around them")
    d.rows(98, [
        ("No alert check", "SimTest can't see your SIEM or EDR. Compare the report with your alerts yourself."),
        ("Little lab proof", f"{f['validated']} of {f['tests']:,} tests have a recorded lab validation. Try each one in your lab first."),
        ("One target at a time", "A chain runs on one machine. It doesn't yet follow an attacker across several."),
        ("Remote stop", "Stopping a run may not end a command that is already running on a remote target. Check the target."),
        ("Leftover tools", "Copied tools stay on the target. Go back to the snapshot, or delete the tools folder."),
        ("Lab logins", "Tests on your own computer can read logins set in that terminal. Use a separate one."),
    ], left=200, size=16, pad=8, header=("Limit", "What to do"))

    d.slide("Start small: low-risk tests on a lab machine")
    y = 102
    for i, (a, b, cmd) in enumerate((
            ("Install", "Download the package for your system, or install from the repository with Python.", 'pip install -e ".[all]"'),
            ("Look first", "See what would run. This changes nothing.", "simtest run --profile prod-safe --max-risk low --dry-run"),
            ("Plan a real threat", "Build an attack chain, then read every step.", "simtest scenario create Akira --platform windows"),
            ("Use the web app", "Add your lab machine, review the scenario and type RUN.", "simtest ui"))):
        d.rect(M, y + 4, 34, 34, PURPLE, r=17)
        d.text(M, y + 10, 34, str(i + 1), 16, bold=True, colour=WHITE, centre=True)
        yy = d.text(M + 52, y, 310, a, 18, bold=True)
        d.text(M + 52, yy, 316, b, 14.5, room=40)
        d.rect(M + 392, y + 4, 456, 44, C("#1B1133"), r=6)
        d.text(M + 406, y + 17, 440, cmd, 12.6, mono=True, colour=C("#EDE6FF"))
        y += 78
    d.rect(M, 424, W - 2 * M, 66, PANEL, r=8)
    d.text(M + 18, 432, W - 2 * M - 36, f"**Downloads, guides and code:** {REPO.removeprefix('https://')}\nOnly test systems you have written permission to test.", 16, lead=1.4)
    d.c.linkURL(REPO, (M, H - 490, W - M, H - 424), relative=0)


def build(path=ROOT / "documents" / "SimTest-Presentation.pdf"):
    f = facts()
    d = Deck(path)
    for_decision_makers(d, f)
    for_technical_teams(d, f)
    d.save()
    print(f"wrote {path.relative_to(ROOT) if path.is_relative_to(ROOT) else path}")


if __name__ == "__main__":
    build()
