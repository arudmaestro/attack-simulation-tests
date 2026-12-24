import { h, fill, icon, button, tag, id, riskTag, cap, tactic, system, plural, kv, get, post, dialog, formAction, toast } from "./lib.js";
import { app, go } from "./app.js";

const picked = new Map();   // test id -> test, kept while moving between pages

const option = (value, text, now) => h("option", { value, selected: value === now }, text);
const select = (label, now, options, onchange) => h("label", { cls: "fld" }, h("span", { cls: "m" }, label), h("select", { onchange }, options.map(([v, t]) => option(v, t, now))));

export async function library(_rest, query) {
  const filter = { text: query.get("text") || "", platform: query.get("platform") || "", risk: query.get("risk") || "", tactic: query.get("tactic") || "", safe: query.get("safe") || "" };
  const list = h("div", { cls: "scroll" }), side = h("aside", { cls: "box scroll", "aria-label": "Chosen test" });
  const add = button("Add to a scenario", () => addDialog(), "go", "plus");
  const drawAdd = () => { add.lastChild.textContent = picked.size ? `Add ${picked.size} to a scenario` : "Add to a scenario"; add.disabled = !picked.size; };
  let turn = 0;

  async function load(offset = 0) {
    const mine = ++turn;
    const found = await get("tests", { ...filter, offset });
    if (mine !== turn) return;
    const q = new URLSearchParams(Object.entries(filter).filter(([, v]) => v));
    history.replaceState(null, "", `#/library${q.size ? `?${q}` : ""}`);
    const rows = found.tests.map(line);
    if (offset) list.lastChild.remove(); else fill(list, h("div", { cls: "bar" }, h("h2", { cls: "sp" }, filter.text ? "Matches" : "All tests"), h("small", {}, plural(found.total_matches, "test"))));
    list.append(...rows);
    if (!found.total_matches) list.append(h("p", { cls: "empty" }, "No test matches. Try fewer words or filters."));
    const shown = offset + found.returned;
    list.append(shown < found.total_matches ? h("div", { cls: "empty" }, button(`Show more (${shown} of ${found.total_matches.toLocaleString("en")})`, () => load(shown))) : h("span"));
    if (!offset) { if (found.tests[0]) detail(found.tests[0].test_id, rows[0]); else fill(side, h("p", { cls: "m" }, "Choose a test to read what it does.")); }
  }
  function line(t) {
    const row = h("div", { cls: "row lib" },
      h("input", { type: "checkbox", "aria-label": `Pick ${t.name}`, checked: picked.has(t.test_id), onchange: (e) => { if (e.target.checked) picked.set(t.test_id, t); else picked.delete(t.test_id); drawAdd(); } }),
      h("button", { type: "button", onclick: () => detail(t.test_id, row) }, t.name, h("small", {}, `${t.technique} ${t.technique_name}`)),
      h("span", { cls: "end" }, t.prod_safe && tag("stop", "Production safe", "ok"), above(t.risk) && tag("gap", "Above limit", "warn"), riskTag(t.risk)));
    return row;
  }
  async function detail(testId, row) {
    list.querySelectorAll(".row.on").forEach((r) => r.classList.remove("on"));
    row?.classList.add("on");
    fill(side, ...testDetail(await get(`tests/${testId}`)));
    side.scrollTop = 0;
  }
  let timer;
  const change = (key) => (e) => { filter[key] = e.target.type === "checkbox" ? (e.target.checked ? "1" : "") : e.target.value; clearTimeout(timer); timer = setTimeout(load, key === "text" ? 220 : 0); };
  drawAdd();
  await load();
  const s = app.state;
  return [
    h("header", {}, h("div", {}, h("h1", {}, "Test library"), h("p", {}, `${plural(s.tests, "test")} across ${plural(s.techniques, "technique")}, for Windows, Linux, macOS, cloud and containers`)), add),
    h("div", { cls: "cols bar wrap", role: "search" },
      h("label", { cls: "fld sp" }, icon("find"), h("input", { type: "search", value: filter.text, placeholder: "Technique ID or words, such as T1053.005 or scheduled task", "aria-label": "Search tests", oninput: change("text") })),
      select("Platform", filter.platform, [["", "Any"], ...s.platforms.map((p) => [p, system(p)])], change("platform")),
      select("Risk", filter.risk, [["", "Any"], ["low", "Low"], ["medium", "Up to medium"]], change("risk")),
      select("Tactic", filter.tactic, [["", "Any"], ...s.tactics.map((t) => [t, tactic(t)])], change("tactic")),
      h("label", { cls: "fld check" }, h("input", { type: "checkbox", checked: filter.safe === "1", onchange: change("safe") }), "Safe for production")),
    h("div", { cls: "cols side" }, list, side),
  ];
}

const LEVEL = { low: 0, medium: 1, high: 2 };
export const above = (risk) => LEVEL[risk] > LEVEL[app.state.max_risk];

export function testDetail(t, heading = true) {
  const commands = `${t.execute.command}\n\n# Cleanup\n${t.cleanup}`;
  return [
    heading && h("div", {}, id(t.technique), h("h2", {}, t.name)),
    h("p", { cls: "small" }, t.summary),
    kv([["Risk", cap(t.risk) + (above(t.risk) ? ", above your limit" : "")], ["Runs on", t.platforms.map(system).join(", ")], ["Tactics", t.tactics.map(tactic).join(", ")],
      ["Needs", t.needs_admin ? "Administrator or root rights" : "A normal user account"],
      t.prerequisites.length && ["Also needs", t.prerequisites.join("; ")], t.third_party_tools.length && ["Tools", t.third_party_tools.join(", ")],
      ["Network", { none: "Not used", internal: "Local network", internet: "Uses the internet" }[t.safety.network_activity] || cap(t.safety.network_activity)],
      ["Antivirus", t.safety.av_trigger_likely ? "Likely to react" : "Unlikely to react"], ["Source", t.source]]),
    t.guided_by_hand && h("p", { cls: "note" }, h("b", {}, "Done by hand. "), "Start this one in the terminal with --include-manual."),
    h("details", { open: heading }, h("summary", {}, `Commands (${t.execute.shell})`), h("pre", { cls: "term", tabindex: 0 }, t.execute.command, "\n\n", h("span", { cls: "info" }, "# Cleanup"), "\n", t.cleanup)),
    t.success_criteria && h("p", { cls: "small" }, h("b", {}, "Success means "), t.success_criteria),
    t.analyst_notes?.triage && h("p", { cls: "small" }, h("b", {}, "What to look for "), t.analyst_notes.triage),
    h("div", { cls: "bar wrap" }, button("Copy commands", async () => { await navigator.clipboard.writeText(commands); toast("Copied"); }, "sm"),
      h("a", { cls: "btn sm", target: "_blank", rel: "noopener noreferrer", href: `https://attack.mitre.org/techniques/${t.technique.replace(".", "/")}/` }, "Open ATT&CK page")),
  ].filter(Boolean);
}

async function addDialog() {
  const tests = [...picked.values()], fits = ["windows", "linux", "macos"].filter((p) => tests.every((t) => t.platforms.includes(p)));
  const { scenarios } = await get("scenarios");
  dialog((close) => {
    if (!fits.length) {
      return h("div", {}, h("h1", {}, "These tests do not fit together"), h("p", {}, "A scenario runs on one Windows, Linux or macOS machine, and no system runs all the tests you picked."),
        h("ul", { cls: "plain" }, tests.map((t) => h("li", {}, `${t.name}: ${t.platforms.map(system).join(", ")}`))),
        h("div", { cls: "bar" }, h("span", { cls: "sp" }), button("Clear my picks", () => { picked.clear(); close(); go("library"); }), button("Close", close, "go")));
    }
    const here = app.state.targets.find((t) => t.name === app.target)?.systems || [];
    const own = scenarios.filter((s) => fits.includes(s.platform));
    const where = h("select", { cls: "in" }, option("", "A new scenario", ""), own.map((s) => option(s.id, s.title, "")));
    const title = h("input", { cls: "in", maxlength: 100, required: true, value: "My scenario" }), platform = h("select", { cls: "in" }, fits.map((p) => option(p, system(p), fits.find((f) => here.includes(f)) || fits[0])));
    const fresh = h("div", { cls: "grid" }, h("label", { cls: "f" }, "Name", title), h("label", { cls: "f" }, "System", platform));
    where.addEventListener("change", () => { fresh.hidden = where.value !== ""; title.required = where.value === ""; });
    return formAction(h("form", {}, h("h1", {}, `Add ${plural(tests.length, "test")} to a scenario`), h("label", { cls: "f" }, "Scenario", where), fresh,
      h("p", { cls: "m small" }, "Each test is placed by its stage in an attack. Nothing runs yet."),
      h("div", { cls: "bar" }, h("span", { cls: "sp" }), button("Cancel", close), h("button", { cls: "btn go", type: "submit" }, "Add"))), async () => {
      const ids = tests.map((t) => t.test_id);
      const made = where.value ? await post(`scenarios/${where.value}/tests`, { tests: ids }) : await post("scenarios", { tests: ids, title: title.value, platform: platform.value });
      picked.clear(); close(); go(`scenarios/${made.id}`);
    });
  });
}

export async function coverage(_rest, query) {
  const data = await get("coverage");
  let group = "All", chosen = query.get("tactic") || "impact";
  const board = h("div", { cls: "scroll" }), side = h("aside", { cls: "box scroll" }), title = h("h1"), seg = h("div", { cls: "seg", role: "group", "aria-label": "System" });
  const inGroup = (g) => data.techniques.filter((t) => g in t.tests);
  const covered = (rows, g) => rows.filter((t) => t.tests[g]).length;
  function draw() {
    const rows = inGroup(group), name = group === "All" ? "" : ` ${group}`;
    title.textContent = `${covered(rows, group)} of ${rows.length}${name} techniques have a test`;
    fill(seg, ...data.groups.map((g) => h("button", { type: "button", "aria-pressed": String(g === group), onclick: () => { group = g; draw(); } }, `${g} `, h("small", {}, `${covered(inGroup(g), g)} of ${inGroup(g).length}`))));
    const tactics = data.tactics.map((t) => [t, rows.filter((x) => x.tactics.includes(t)).sort((a, b) => b.tests[group] - a.tests[group] || a.id.localeCompare(b.id))]).filter(([, xs]) => xs.length);
    if (!tactics.some(([t]) => t === chosen)) chosen = tactics[0][0];
    fill(board, h("div", { cls: "key" }, "One square is one technique:", ...[["", "no test"], ["c", "1 to 4 tests"], ["b", "5 to 9"], ["a", "10 or more"]].map(([c, t]) => h("span", {}, h("i", { cls: c }), t))),
      ...tactics.map(([t, xs]) => h("button", { type: "button", cls: "tac", "aria-pressed": String(t === chosen), onclick: () => { chosen = t; draw(); } }, h("b", {}, tactic(t)),
        h("span", { cls: "dots", "aria-hidden": "true" }, xs.map((x) => { const n = x.tests[group]; return h("i", { cls: n > 9 ? "a" : n > 4 ? "b" : n ? "c" : "", title: `${x.id} ${x.name}: ${plural(n, "test")}` }); })),
        h("span", {}, `${covered(xs, group)} of ${xs.length}`))));
    const xs = tactics.find(([t]) => t === chosen)[1], yes = xs.filter((x) => x.tests[group]), no = xs.filter((x) => !x.tests[group]);
    const row = (x) => h(x.tests[group] ? "a" : "div", { cls: "tech", href: x.tests[group] ? `#/library?text=${x.id}` : null }, id(x.id), x.name, h("span", { cls: "m" }, x.tests[group] || ""));
    fill(side, h("div", {}, h("h2", {}, tactic(chosen)), h("p", { cls: "m small" }, `${plural(yes.length, "technique")} with tests, ${no.length} without`)),
      h("a", { cls: "btn", href: `#/library?tactic=${chosen}` }, `Show ${tactic(chosen)} tests`),
      yes.length > 0 && h("div", {}, h("h3", {}, "Most tests"), yes.slice(0, 8).map(row), yes.length > 8 && h("details", {}, h("summary", {}, `${yes.length - 8} more`), yes.slice(8).map(row))),
      no.length > 0 && h("div", {}, h("h3", {}, "No test yet"), no.slice(0, 8).map(row), no.length > 8 && h("details", {}, h("summary", {}, `${no.length - 8} more`), no.slice(8).map(row))),
      h("p", { cls: "small" }, h("b", {}, `${data.validated.toLocaleString("en")} of ${plural(data.tests, "test")}`), " are lab validated. Runs recorded with --record-validation count here."));
  }
  draw();
  const save = async () => {
    const link = h("a", { download: "simtest-coverage.json", href: URL.createObjectURL(new Blob([JSON.stringify(await get("coverage/layer"))], { type: "application/json" })) });
    link.click(); setTimeout(() => URL.revokeObjectURL(link.href), 1000);
  };
  return [h("header", {}, h("div", {}, title, h("p", {}, `MITRE ATT&CK Enterprise v${data.version}. A technique counts under every tactic it belongs to.`)), button("Save Navigator layer", save)),
    h("div", { cls: "pad" }, seg), h("div", { cls: "cols side" }, board, side)];
}
