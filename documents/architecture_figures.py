"""The diagrams of the Architecture Design Document. Each function returns a finished drawing."""

from __future__ import annotations

from diagrams import WIDTH, Diagram, sequence


def context():
    g = Diagram(292)
    tools = g.box(64, 0, 104, 42, "Tool sources", "internal mirror, or the internet", "outside")
    feed = g.box(186, 0, 104, 42, "Threat feed", "C2IntelFeeds on GitHub", "outside")
    claude = g.box(308, 0, 104, 42, "Claude API", "Anthropic, for the AI chat", "outside")
    sim = g.box(148, 96, 180, 128, "SimTest", "A library of attack tests, and a program that plans, runs, cleans up and "
                                             "reports.\nRuns on one computer. No server, no database, no agent on targets.",
                "core", size=13, small=8)
    tester = g.box(0, 100, 86, 46, "Security tester", "plans, approves, reads results", "person")
    ai = g.box(0, 176, 86, 46, "AI app", "for example Claude Desktop", "outside")
    target = g.box(390, 100, 86, 46, "Target machine", "Windows, Linux or macOS", "run")
    edr = g.box(390, 184, 86, 46, "EDR and SIEM", "the controls being tested", "outside")
    soc = g.box(390, 254, 86, 34, "SOC analyst", kind="person")
    g.arrow(tester.right(), (148, 123)); g.label(117, 109, "approves", back=None)
    g.arrow((148, 135), (86, 135), dash=True); g.label(117, 145, "report", back=None)
    g.arrow(ai.right(), (148, 199)); g.label(117, 184, "searches,\nplans, reads", back=None)
    g.arrow((328, 123), target.left()); g.label(359, 109, "commands", back=None)
    g.arrow((390, 135), (328, 135), dash=True); g.label(359, 145, "output", back=None)
    g.arrow(target.bottom(), edr.top()); g.label(433, 165, "logs and events")
    g.arrow(edr.bottom(), soc.top()); g.label(433, 242, "alerts")
    g.arrow((158, 96), (158, 42)); g.label(158, 69, "download,\nif allowed")
    g.arrow((238, 96), feed.bottom()); g.label(238, 69, "download,\non request")
    g.arrow((318, 96), (318, 42)); g.label(318, 69, "chat,\nif turned on")
    g.label(238, 262, "SimTest has no connection to the EDR or SIEM.\nA person compares its report with the alerts.",
            size=7.6, colour=g_muted(), back=None)
    return g.check()


def g_muted():
    from diagrams import MUTED
    return MUTED


def components():
    g = Diagram(418)
    # Interfaces
    g.zone(0, 0, WIDTH, 72, "Interfaces: what people and AI apps use")
    mcp = g.box(10, 20, 104, 44, "MCP server", "mcp_server.py", "core")
    chat = g.box(124, 20, 104, 44, "AI chat", "ui/chat.py", "core")
    web = g.box(238, 20, 110, 44, "Web interface", "ui/server.py, api.py\nui/static/", "core")
    cli = g.box(358, 20, 108, 44, "Command line", "cli.py, scenario_cli.py\nclihelp.py", "core")
    # Planning
    g.zone(0, 100, 392, 118, "Planning and knowledge: reads and writes files, never runs a test")
    g.box(10, 120, 118, 42, "Assistant", "assistant.py: search, plans, results", "core")
    g.box(137, 120, 118, 42, "Scenario builder", "scenario.py", "core")
    g.box(264, 120, 118, 42, "Library loader", "loader.py: schema and lint rules", "core")
    g.box(10, 170, 118, 40, "Coverage", "coverage.py\nattack_coverage.py", "core")
    g.box(137, 170, 118, 40, "ART import", "art.py", "core")
    g.box(264, 170, 118, 40, "Pages and checks", "docs.py, scriptcheck.py", "core")
    # Execution
    g.zone(16, 246, WIDTH - 16, 104, "Execution: the only part that touches a target")
    jobs = g.box(358, 266, 108, 34, "Web approvals, jobs", "ui/jobs.py", "run")
    runner = g.box(182, 266, 146, 34, "Runner", "engine.py", "run")
    g.box(26, 266, 126, 34, "Tool resolver", "deps.py", "run")
    g.box(26, 308, 126, 34, "Threat feed store", "feeds.py", "run")
    g.box(182, 308, 146, 34, "Registry save and restore", "registry.py", "run")
    tgt = g.box(358, 308, 108, 34, "Targets", "executors/: local, WinRM, SSH", "run", small=6.8)
    g.arrow(jobs.left(), runner.right())
    g.arrow((152, 283), (182, 283), both=True)
    g.arrow((255, 300), (255, 308), both=True)
    g.arrow((328, 294), (343, 294), (343, 325), (358, 325))
    g.arrow((152, 325), (167, 325), (167, 291), (182, 291))
    # Output and files
    rep = g.box(182, 376, 146, 40, "Reporters", "reporters.py, htmlreport.py", "core")
    lib = g.box(0, 376, 152, 40, "Library and data files", "simulations, scenarios, coverage, deps, config", "store", small=6.8)
    out = g.box(358, 376, 118, 40, "Results folder", "HTML, JSON, CSV, layer", "store")
    g.arrow((255, 350), rep.top()); g.arrow(rep.right(), out.left())
    # Between layers
    g.arrow((62, 72), (62, 100)); g.arrow((176, 72), (176, 100)); g.arrow((293, 72), (293, 100)); g.arrow((375, 72), (375, 100))
    g.arrow((432, 72), (432, 246)); g.label(432, 160, "Only the web\ninterface and\ncommand line,\nafter a person\napproves", size=7.2)
    g.arrow((6, 218), (6, 376), both=True); g.arrow((76, 376), (76, 350))
    return g.check()


def data_flow():
    g = Diagram(436)
    g.zone(114, 0, 246, 436, "This computer")
    p = lambda y, title, text, w=94, x=120: g.box(x, y, w, 44, title, text, "core")   # noqa: E731
    s = lambda y, title, text, x=262: g.box(x, y, 88, 44, title, text, "store")        # noqa: E731
    p1, d1 = p(20, "1 Load and check", "schema, lint"), s(20, "Test library", "simulations/")
    p2, d2 = p(92, "2 Plan and explain", "match, search"), s(92, "Threat data", "coverage/")
    d3 = s(162, "Scenarios, plans", "scenarios/, results/plans/")
    p3, d4 = p(162, "3 Review, approve", "limits, RUN"), s(232, "Configuration", "and login variables")
    p4 = g.box(120, 304, 94, 44, "4 Run and clean up", "one test at a time", "run")
    d5 = s(304, "Tools and feed", "local caches")
    p5, d6 = p(378, "5 Report", "JSON to HTML, CSV"), s(378, "Results", "results/<run>/")
    tester = g.box(0, 92, 66, 256, "Security tester", kind="person", size=9)
    ai = g.box(0, 378, 78, 48, "AI (optional)", "AI app, or Claude in the chat", "outside")
    target = g.box(392, 376, 84, 48, "Target machine", "Windows, Linux or macOS", "run")
    src = g.box(392, 304, 84, 44, "Tool sources, threat feed", "", "outside")
    lab = lambda x, y, t: g.label(x, y, t, size=6.6, back=None)                       # noqa: E731
    g.arrow(d1.left(), p1.right()); lab(238, 35, "YAML")
    g.arrow(p1.bottom(), p2.top()); lab(186, 78, "tests")
    g.arrow(d2.left(), p2.right()); lab(238, 107, "threats")
    g.arrow((214, 128), (240, 128), (240, 176), (262, 176))
    g.arrow((262, 192), (214, 192)); lab(238, 200, "steps")
    g.arrow((262, 254), (238, 254), (238, 216), (190, 216), (190, 206)); lab(224, 224, "limits")
    g.arrow((140, 206), (140, 304)); lab(161, 262, "approved\nsteps")
    g.arrow((306, 276), (306, 290), (202, 290), (202, 304)); lab(252, 283, "logins")
    g.arrow(d5.left(), p4.right()); lab(238, 319, "tools")
    g.arrow(p4.bottom(), p5.top()); lab(190, 364, "results")
    g.arrow(p5.right(), d6.left()); lab(238, 393, "files")
    g.arrow((66, 114), (120, 114)); lab(88, 107, "request")
    g.arrow((66, 184), (120, 184)); lab(88, 177, "RUN")
    g.arrow((120, 326), (66, 326), dash=True); lab(87, 319, "progress")
    g.arrow((120, 390), (94, 390), (94, 362), (33, 362), tester.bottom(), dash=True); lab(62, 369, "report")
    g.arrow(src.left(), d5.right()); lab(371, 319, "files")
    g.arrow((214, 340), (240, 340), (240, 362), (434, 362), target.top(), both=True)
    g.label(306, 362, "commands out, output back", size=6.6, back="#F7F9FB")
    # The AI talks to process 2 only. The line runs under everything else, so it cannot be read as a way to process 4.
    g.arrow((78, 416), (108, 416), (108, 136), (120, 136), both=True)
    lab(88, 262, "tool\ncalls,\nfiltered\nresults")
    return g.check()


def network():
    g = Diagram(330)
    g.zone(0, 0, WIDTH, 82, "Internet", fill="#FFFBEF", stroke="#B7860B")
    claude = g.box(12, 22, 104, 48, "Claude API", "api.anthropic.com", "outside")
    up = g.box(126, 22, 104, 48, "Tool downloads", "GitHub and vendor sites", "outside")
    feed = g.box(240, 22, 104, 48, "Threat feed", "GitHub", "outside")
    live = g.box(354, 22, 112, 48, "Test destinations", "incl. live malicious hosts, only if turned on", "bad", small=6.8)
    g.zone(0, 122, 272, 204, "Tester's computer")
    browser = g.box(10, 146, 84, 46, "Browser", "SimTest pages", "plain")
    app = g.box(10, 210, 84, 46, "AI app", "starts simtest mcp itself", "outside")
    sim = g.box(136, 146, 124, 166, "SimTest", "Web server: 127.0.0.1, port 8710\nMCP server: no port\nNothing listens on "
                                              "the network.", "core", size=11, small=7.6)
    g.zone(306, 122, 170, 204, "Lab network")
    win = g.box(340, 146, 126, 46, "Windows target", "PowerShell remoting", "run")
    nix = g.box(340, 210, 126, 46, "Linux or macOS target", "SSH and SFTP", "run")
    mir = g.box(340, 270, 126, 42, "Tool mirror (optional)", "folder or web server", "outside")
    g.arrow(browser.right(), (136, 169)); g.number(115, 169, 1)
    g.arrow(app.right(), (136, 233)); g.number(115, 233, 2)
    g.arrow((148, 146), (148, 102), (64, 102), claude.bottom()); g.number(104, 102, 3)
    g.arrow((178, 146), up.bottom()); g.number(178, 102, 4)
    g.arrow((252, 146), (252, 102), (292, 102), feed.bottom()); g.number(272, 102, 5)
    g.arrow((260, 169), win.left()); g.number(289, 169, 6)
    g.arrow((260, 233), nix.left()); g.number(289, 233, 7)
    g.arrow((260, 291), mir.left()); g.number(289, 291, 8)
    g.arrow(win.top(), (403, 70)); g.number(403, 102, 9)
    return g.check()


def lifecycle():
    steps = [
        ("1  Check the limits", "system, risk, profile, live hosts, manual, admin rights", "SKIPPED", "outside a limit", "skip"),
        ("2  Choose live destinations", "only for tests that use the threat feed", "SKIPPED", "no feed, or older than allowed", "skip"),
        ("3  Get tools, check prerequisites", "SHA-256 check, copy to the target, look again", "SKIPPED or PREVENTED",
         "not available, or removed by antivirus", "skip"),
        ("4  Fill in the values", "every #{...} placeholder must have a value", "FAILED", "a value is missing", "bad"),
        ("5  Save registry values", "only for tests that list the values they change", "FAILED", "not saved, so the test doesn't run", "bad"),
        ("6  Run the command", "as a script file, with a time limit", "PREVENTED or FAILED", "blocked, timed out or exit code not 0", "bad"),
    ]
    g = Diagram(402)
    x, w, h, gap = 20, 236, 38, 12
    boxes = []
    for i, (title, text, out, why, kind) in enumerate(steps):
        b = g.box(x, i * (h + gap), w, h, title, text, "run" if i == 5 else "core", size=8.8, small=7.4)
        o = g.box(306, b.y + 2, 164, h - 4, out, why, kind, size=8.2, small=7.2)
        g.arrow(b.right(), o.left(), dash=i != 5)
        if boxes:
            g.arrow(boxes[-1].bottom(), b.top())
        boxes.append(b)
    ok = g.box(x, 6 * (h + gap), w, 30, "EXECUTED", "the attack step worked", "ok", size=8.8, small=7.4)
    g.arrow(boxes[-1].bottom(), ok.top())
    clean = g.box(x, 6 * (h + gap) + 48, w, 42, "7  Clean up, then verify", "undo, restore registry values, check that nothing is left",
                  "run", size=8.8, small=7.4)
    g.arrow(ok.bottom(), clean.top())
    end = g.box(306, clean.y + 2, 164, 38, "verified, or VERIFY FAILED", "recorded next to the outcome", "plain", size=8.2, small=7.2)
    g.arrow(clean.right(), end.left())
    # A test that failed or was blocked while it ran is cleaned up too.
    six = next(b for t, b in g.boxes if t == "PREVENTED or FAILED")
    g.arrow(six.bottom(), (388, 336 + 2), (270, 336 + 2), (270, clean.y + 12), (256, clean.y + 12))
    g.label(334, 330, "cleaned up too", size=7, back=None)
    return g.check()


def chain():
    g = Diagram(152)
    xs = [0, 124, 248, 372]
    names = [("Step 1", "runs, stays in place"), ("Step 2", "runs, stays in place"), ("Step 3", "a gap: nothing runs"),
             ("Step 4", "runs, stays in place")]
    top = [g.box(x, 14, 104, 42, t, s, "skip" if "gap" in s else "run") for x, (t, s) in zip(xs, names)]
    for a, b in zip(top, top[1:]):
        g.arrow(a.right(), b.left())
    low = [g.box(xs[0], 100, 104, 42, "Clean up step 1", "last", "ok"), g.box(xs[1], 100, 104, 42, "Clean up step 2", "", "ok"),
           g.box(xs[3], 100, 104, 42, "Clean up step 4", "first", "ok")]
    g.arrow(top[3].bottom(), low[2].top()); g.arrow(low[2].left(), low[1].right()); g.arrow(low[1].left(), low[0].right())
    g.label(300, 78, "Stop, Ctrl-C or a crash comes here too", size=7.4)
    return g.check()


def web_run():
    people = [("Tester", "person"), ("Browser page", "plain"), ("Web server", "core"), ("Jobs and runner", "run"), ("Target", "run")]
    return sequence(people, [
        (0, 1, "opens the link from the terminal"),
        (1, 2, "trades the one-time code"),
        (2, 1, "session key", "answer"),
        (0, 1, "Review and run"),
        (1, 2, "review: target, values"),
        (2, 3, "work out what would run"),
        (3, 4, "connect, read system"),
        (3, 1, "what would run, and an approval that works once", "answer"),
        (0, 1, "types RUN"),
        (1, 2, "start: approval, RUN"),
        (2, 3, "start one job"),
        (3, 4, "connect again"),
        (3, 3, "stop if it is another machine"),
        (3, 4, "steps, in order"),
        (1, 2, "every second: progress?"),
        (3, 4, "cleanup, last step first"),
        (3, 3, "write the reports"),
        (2, 1, "done, link to the report", "answer"),
    ])


def ai_plan():
    people = [("Tester", "person"), ("Chat page", "plain"), ("AI chat", "core"), ("Claude API", "outside"), ("Planning code", "core")]
    return sequence(people, [
        (0, 1, "question or threat report"),
        (1, 2, "message"),
        (2, 3, "messages and a fixed list of tools"),
        (3, 2, "asks for a tool", "answer"),
        (2, 2, "check the input against its schema"),
        (2, 4, "search, or plan a scenario"),
        (4, 4, "check quotes and tests"),
        (4, 2, "result, or a refusal", "answer"),
        (2, 3, "tool result"),
        (3, 2, "answer text", "answer"),
        (2, 1, "answer, and a card for the scenario", "answer"),
        (0, 1, "opens the card, reviews it and types RUN"),
        (2, None, "The AI chat takes no part in the run"),
    ])


def mcp_plan():
    people = [("Tester", "person"), ("AI app", "outside"), ("simtest mcp", "core"), ("Plan file", "store"), ("simtest run", "run")]
    return sequence(people, [
        (0, 1, "\"Plan low-risk discovery tests\""),
        (1, 2, "search_tests, list_targets"),
        (1, 2, "create_plan"),
        (2, 2, "refuse what is over a limit"),
        (2, 3, "tests, fingerprints"),
        (2, 1, "command to run", "answer"),
        (1, 0, "shows the plan", "answer"),
        (0, 4, "starts simtest run --plan <plan-id> in a terminal"),
        (4, 3, "read"),
        (4, 4, "refuse if a test changed"),
        (4, 0, "list of tests; asks for RUN", "answer"),
        (0, 4, "types RUN"),
        (1, 2, "read_results, when asked"),
    ])


def supply():
    g = Diagram(196)
    test = g.box(0, 20, 92, 46, "Test needs a tool", "by its name", "core")
    man = g.box(118, 20, 104, 46, "Tool list", "version, sources, pinned SHA-256", "store")
    cache = g.box(248, 20, 98, 46, "Cache", "already here?", "store")
    ver = g.box(372, 20, 104, 46, "Check SHA-256", "every time it is used", "run")
    mirror = g.box(172, 110, 100, 46, "Internal mirror", "asked first", "outside")
    net = g.box(318, 110, 104, 46, "Internet", "only if downloads are allowed", "outside")
    g.arrow(test.right(), man.left()); g.arrow(man.right(), cache.left()); g.arrow(cache.right(), ver.left())
    g.label(359, 34, "yes", size=7, back=None)
    g.arrow((262, 66), (262, 88), (222, 88), mirror.top()); g.label(242, 80, "no", size=7, back=None)
    g.arrow(mirror.right(), net.left()); g.label(295, 143, "not there", size=7, back=None)
    g.arrow((402, 110), (402, 66)); g.label(414, 88, "file", size=7, back=None)
    g.arrow((272, 118), (292, 118), (292, 84), (384, 84), (384, 66)); g.label(330, 76, "file", size=7, back=None)
    stage = g.box(0, 110, 156, 46, "Copy to the target, look again", "gone means PREVENTED: antivirus removed it", "run")
    g.arrow((464, 66), (464, 180), (78, 180), stage.bottom()); g.label(280, 180, "matches. If not, the test is SKIPPED", size=7.4)
    return g.check()


def pipeline():
    g = Diagram(214)
    g.zone(0, 0, WIDTH, 92, "On every push and pull request")
    a = g.box(10, 24, 82, 54, "Push", "to GitHub", "person")
    b = g.box(122, 24, 152, 54, "Checks on Linux", "schema and lint, generated pages, coverage, script syntax, unit tests, dry run", "core")
    c = g.box(304, 24, 162, 54, "Really run the safe tests", "on clean Windows, Linux and macOS machines", "run")
    g.arrow(a.right(), b.left()); g.arrow(b.right(), c.left())
    g.zone(0, 108, WIDTH, 106, "For a release: six packages, for x86_64 and ARM64")
    d = g.box(10, 134, 82, 64, "Start", "by hand, or push a version tag", "person")
    e = g.box(112, 134, 104, 64, "Build", "PyInstaller, one machine per package", "core")
    f = g.box(236, 134, 110, 64, "Test", "unpack on another machine, run the safe tests", "run")
    h = g.box(366, 134, 100, 64, "Publish", "a person reviews and publishes, with checksums", "person")
    g.arrow(d.right(), e.left()); g.arrow(e.right(), f.left()); g.arrow(f.right(), h.left())
    return g.check()
