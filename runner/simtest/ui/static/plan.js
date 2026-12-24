import { h, fill, icon, button, tag, id, riskTag, cap, tactic, system, plural, kv, get, post, dialog, formAction, toast, targetName } from "./lib.js";
import { app, go } from "./app.js";
import { testDetail } from "./library.js";

const SYSTEMS = ["windows", "linux", "macos"];
const KIND = { group: "Group", campaign: "Campaign", malware: "Malware", tool: "Tool" };
export const MATCH = {
  exact: ["Exact", "", "The test does what the source describes"], adjusted: ["Adjusted", "", "The same test with some values changed"],
  close: ["Close", "none", "The same technique, done in a different way"], gap: ["Gap", "gap", "No suitable test, so nothing runs for this step"],
};
const matchTag = (step) => { const [text, cls, about] = MATCH[step.match]; const el = tag(cls, step.by_hand && step.test ? "Picked by you" : text, step.match === "gap" ? "warn" : null); el.title = step.by_hand && step.test ? step.why : about; return el; };

const guessTag = () => { const el = tag("gap", "Guess", "warn"); el.title = "The AI was not sure that the report describes this technique"; return el; };

// One node per tactic, in order. steps need: tactic. state(steps of one tactic) returns [class, icon name or null].
export function chain(steps, state) {
  const stages = [];
  for (const s of steps) { if (stages.at(-1)?.[0] === s.tactic) stages.at(-1)[1].push(s); else stages.push([s.tactic, [s]]); }
  const list = h("ol", { cls: "chain", "aria-label": "Stages of the attack" }, stages.map(([name, xs], n) => {
    const [cls, ic, about] = state(xs);
    return h("li", { cls, title: `${tactic(name)}: ${plural(xs.length, "step")}${about ? `, ${about}` : ""}` }, h("i", {}, ic ? icon(ic) : n + 1), tactic(name) || "Other", xs.length > 1 && h("small", {}, ` ${xs.length}`));
  }));
  // A long chain scrolls: during a run, keep the running stage in the middle.
  requestAnimationFrame(() => { const now = list.querySelector(".n"); if (now) list.scrollLeft = now.offsetLeft - list.offsetLeft - (list.clientWidth - now.offsetWidth) / 2; });
  return list;
}

export async function start() {
  const { scenarios } = await get("scenarios");
  const hits = h("div", { cls: "hits", "aria-live": "polite" });
  const input = h("input", { type: "search", placeholder: "Threat actor, malware or campaign, such as Akira or APT29", "aria-label": "Threat actor, malware or campaign", autocomplete: "off", spellcheck: "false" });
  let turn = 0, timer;
  async function search() {
    const text = input.value.trim(), mine = ++turn;
    if (text.length < 2) { fill(hits); return; }
    const found = await get("threats", { text });
    if (mine !== turn) return;
    fill(hits, ...found.threats.map((t) => h("button", { type: "button", cls: "row hit-row", disabled: !t.techniques, onclick: () => createDialog(t) },
      h("span", {}, tag("", KIND[t.type] || cap(t.type))), h("span", {}, h("b", {}, t.name), h("small", {}, t.aliases.length ? `Also ${t.aliases.join(", ")}` : t.description)), h("span", { cls: "m" }, plural(t.techniques, "technique")))));
    if (!found.total) hits.append(h("p", { cls: "empty" }, "MITRE ATT&CK has no threat with this name. Try another of its names, or fewer letters."));
    if (found.total > found.threats.length) hits.append(h("p", { cls: "m small pad" }, `${found.total - found.threats.length} more. Type more of the name.`));
  }
  input.addEventListener("input", () => { clearTimeout(timer); timer = setTimeout(search, 200); });
  const example = (name) => { input.value = name; input.focus(); search(); };
  const card = (ic, title, about, act) => h(typeof act === "string" ? "a" : "button", typeof act === "string" ? { cls: "box card", href: act } : { type: "button", cls: "box card", onclick: act }, icon(ic), h("h2", {}, title), h("p", { cls: "m small" }, about));
  setTimeout(() => input.focus());
  return h("div", { cls: "start" }, h("h1", {}, "Which attack do you want to rehearse?"),
    h("form", { cls: "composer", role: "search", onsubmit: (e) => { e.preventDefault(); search(); } }, icon("find"), input, h("button", { cls: "btn go", type: "submit" }, "Find threat")), hits,
    h("div", { cls: "cards" }, card("user", "Threat actor", "Start from the techniques MITRE lists for a group. Try APT29.", () => example("APT29")),
      card("bug", "Malware", "Start from a malware family or tool. Try QakBot.", () => example("QakBot")), card("chat", "Threat report", "Paste a report into the AI chat, which finds the techniques in it.", "#/chat"), card("book", "Your own choice", "Pick tests in the library and add them to a scenario.", "#/library")),
    scenarios.length > 0 && h("section", {}, h("h2", {}, "Recent scenarios"), scenarios.slice(0, 4).map(savedRow)));
}

function createDialog(threat) {
  dialog((close) => {
    const now = app.state.targets.find((t) => t.name === app.target)?.systems || [];
    const platform = h("select", { cls: "in" }, SYSTEMS.map((p) => h("option", { value: p, selected: p === (now.length === 1 ? now[0] : "windows") }, system(p))));
    const steps = h("input", { cls: "in", type: "number", min: 1, max: 100, value: 25, required: true });
    const software = h("input", { type: "checkbox" });
    return formAction(h("form", {}, h("div", {}, h("h1", {}, `Plan a scenario from ${threat.name}`), h("p", { cls: "m small" }, threat.description)),
      h("label", { cls: "f" }, "System of the machine to test", platform), h("label", { cls: "f" }, "Most steps with a test", steps),
      threat.software > 0 && h("label", { cls: "check" }, software, `Add the techniques of the ${plural(threat.software, "program")} it uses`),
      h("p", { cls: "m small" }, "SimTest uses tests from its own library. It copies techniques, not the real malware. Nothing runs yet."),
      h("div", { cls: "bar" }, h("span", { cls: "sp" }), button("Cancel", close), h("button", { cls: "btn go", type: "submit" }, "Plan scenario"))), async () => {
      const made = await post("scenarios", { threat: threat.id, platform: platform.value, steps: Number(steps.value), software: software.checked });
      close(); go(`scenarios/${made.id}`);
    });
  });
}

const outcomeTags = (o) => [o.PREVENTED && tag("stop", `${o.PREVENTED} blocked`, "shield"), o.EXECUTED && tag("hit", `${o.EXECUTED} got through`, "through"), !o.PREVENTED && !o.EXECUTED && tag("none", "Nothing ran")].filter(Boolean);
function savedRow(s) {
  if (s.problem) return h("div", { cls: "row saved" }, h("span", {}, h("b", {}, s.title), h("small", {}, s.problem)), h("span", { cls: "hide" }), h("span", { cls: "hide" }), h("span", { cls: "end" }, tag("hit", "Cannot be used", "warn")));
  return h("a", { cls: "row saved", href: `#/scenarios/${s.id}` }, h("b", {}, s.title), h("span", { cls: "m hide" }, plural(s.steps, "step")), h("span", { cls: "m hide" }, system(s.platform)),
    h("span", { cls: "end" }, s.last ? outcomeTags(s.last.outcomes) : tag("none", "Not run yet")));
}

export async function scenarios([ref], query) {
  if (ref) return builder(ref, Number(query.get("step")) || 0);
  const list = (await get("scenarios")).scenarios;
  return [h("header", {}, h("div", {}, h("h1", {}, "Scenarios"), h("p", {}, "Attack chains saved in the scenarios folder")), h("a", { cls: "btn go", href: "#/new" }, icon("plus"), "New scenario")),
    h("div", { cls: "pad" }, list.length ? list.map(savedRow) : h("div", { cls: "empty" }, h("p", {}, "No scenarios yet. Start from a threat actor or malware, or pick tests yourself."), h("a", { cls: "btn go", href: "#/new" }, "Plan the first one")))];
}

async function builder(ref, first) {
  let s = await get(`scenarios/${ref}`), chosen = 0, turn = 0;
  const top = h("div", {}), path = h("div", {}), rows = h("div", { cls: "scroll" }), side = h("aside", { cls: "box scroll", "aria-label": "Chosen step" });

  function draw() {
    const withTest = s.steps.filter((x) => x.test), over = withTest.filter((x) => x.test.over_limit), gaps = s.steps.length - withTest.length;
    fill(top, h("h1", {}, s.title), h("p", {}, `${withTest.length} of ${plural(s.steps.length, "step")} have a test.`, gaps ? ` ${plural(gaps, "gap")}.` : "", over.length ? ` ${over.length} above your risk limit.` : "", ` For ${system(s.platform)}.`));
    fill(path, chain(s.steps, (xs) => {
      const missing = xs.filter((x) => !x.test || x.test.over_limit).length;
      return missing === xs.length ? ["g", "warn", "nothing can run"] : missing ? ["p", null, `${missing} cannot run`] : ["", null, ""];
    }));
    fill(rows, ...s.steps.map((x) => h("button", { type: "button", cls: `row ${x.number === chosen ? "on" : ""}`, "aria-pressed": String(x.number === chosen), onclick: () => pick(x.number) },
      h("span", { cls: "st" }, tactic(x.tactic)), id(x.technique), h("span", {}, h("b", {}, x.test ? x.test.name : x.name), h("small", {}, x.test ? x.name : cap(x.why))),
      h("span", { cls: "end" }, x.guess && guessTag(), x.test?.over_limit && tag("gap", "Above limit", "warn"), matchTag(x), x.test && riskTag(x.test.risk)))),
      ...(s.left_out.length ? [h("details", { cls: "pad" }, h("summary", {}, `Not in the chain: ${plural(s.left_out.length, "technique")}`), h("ul", { cls: "plain" }, s.left_out.map((x) => h("li", {}, `${x.technique} ${x.name || ""}: ${x.reason}`))))] : []));
  }

  async function pick(number) {
    chosen = number;
    rows.querySelectorAll("button.row").forEach((r, i) => { r.classList.toggle("on", i + 1 === number); r.setAttribute("aria-pressed", String(i + 1 === number)); });
    const mine = ++turn, d = await get(`scenarios/${ref}/steps/${number}`);
    if (mine === turn) { fill(side, ...stepDetail(d)); side.scrollTop = 0; }
  }
  async function change(step, data) {
    s = await post(`scenarios/${ref}/steps/${step.number}`, { technique: step.technique, ...data });
    draw(); await pick(Math.min(step.number, s.steps.length));
  }

  function stepDetail(d) {
    const use = (o) => button("Use", () => (o.related ? relatedDialog(o, () => change(d, { action: "test", test: o.id, related: true })) : change(d, { action: "test", test: o.id })), "sm", "swap", { "aria-label": `Use ${o.name}` });
    return [
      h("div", {}, h("span", { cls: "bar" }, h("span", { cls: "sp" }, h("small", {}, `Step ${d.number}. `), id(d.technique)), d.guess && guessTag(), matchTag(d)), h("h2", {}, d.test ? d.test.name : d.name)),
      d.procedure && h("p", { cls: "small" }, h("b", {}, s.source.startsWith("Threat report") ? "The report says " : "What the attacker did "), d.procedure),
      d.guess && h("p", { cls: "note" }, h("b", {}, "Guess "), "The AI was not sure that this sentence describes the technique. Remove the step if it does not."),
      d.why && h("p", { cls: "small" }, h("b", {}, d.test ? "Match " : "Why it is a gap "), d.why),
      d.note && h("p", { cls: "note" }, d.note),
      d.request && h("p", { cls: "note" }, h("b", {}, "New test requested "), d.request),
      Object.keys(d.inputs).length > 0 && h("div", { cls: "small" }, h("b", {}, "Changed values"), kv(Object.entries(d.inputs))),
      d.others.length > 0 && h("details", { open: !d.test }, h("summary", {}, d.others[0].related ? "Tests for related techniques" : `Other tests that fit (${d.others.length + d.more})`),
        h("div", { cls: "grid" }, d.others.map((o) => h("div", { cls: "bar small" }, h("span", { cls: "sp" }, o.name, h("small", { cls: "block" }, `${cap(o.risk)} risk. ${cap(o.match)}: ${o.why}`)), use(o))), d.more > 0 && h("small", {}, `${d.more} more in the test library`))),
      d.detail && h("details", {}, h("summary", {}, "What this test does"), h("div", { cls: "stack" }, testDetail(d.detail, false))),
      h("div", { cls: "bar wrap" },
        d.guess && button("It fits", () => change(d, { action: "sure" }), "sm", "ok"),
        Object.keys(d.changeable).length > 0 && button("Change values", () => valuesDialog(d, change), "sm"),
        d.test && !d.by_hand && (d.match === "exact" || d.match === "close" && d.can_exact) && button(d.match === "close" ? "Mark as exact" : "Mark as close", () => change(d, { action: "match", match: d.match === "close" ? "exact" : "close" }), "sm"),
        d.can_request && button(d.request ? "Change request" : "Request a new test", () => requestDialog(d, change), "sm"),
        d.test && !d.by_hand && button("Leave as gap", () => change(d, { action: "gap" }), "sm"),
        s.steps.length > 1 && button("Remove step", () => change(d, { action: "remove" }), "sm")),
    ].filter(Boolean);
  }

  draw();
  const start = s.steps.find((x) => x.number === first) || s.steps.find((x) => x.test) || s.steps[0];
  await pick(start.number);
  return [h("header", {}, top, s.steps.some((x) => x.test) && button("Review and run", () => reviewDialog(ref), "go", "play")), path,
    h("div", { cls: "cols side" }, rows, side)];
}

function relatedDialog(o, accept) {
  dialog((close) => formAction(h("form", {}, h("h1", {}, "Use a test for a related technique?"), h("p", {}, `"${o.name}" is a test for ${o.related}, not for this step's technique. The step will be marked Close, and the report will say so.`),
    h("div", { cls: "bar" }, h("span", { cls: "sp" }), button("Cancel", close), h("button", { cls: "btn go", type: "submit" }, "Use it"))), async () => { await accept(); close(); }));
}
function valuesDialog(d, change) {
  dialog((close) => {
    const fields = Object.entries(d.changeable).map(([name, normal]) => [name, h("input", { cls: "in", value: d.inputs[name] ?? normal, maxlength: 120, spellcheck: "false" }), normal]);
    return formAction(h("form", {}, h("h1", {}, "Change values for this step"), h("p", { cls: "note" }, h("b", {}, "Use names that do not exist on the target yet. "), "Cleanup deletes what these values name."),
      fields.map(([name, input, normal]) => h("label", { cls: "f" }, name, h("small", {}, `Usually ${normal}`), input)),
      h("div", { cls: "bar" }, button("Use the usual values", () => fields.forEach(([, input, normal]) => { input.value = normal; })), h("span", { cls: "sp" }), button("Cancel", close), h("button", { cls: "btn go", type: "submit" }, "Save"))),
    async () => { await change(d, { action: "inputs", inputs: Object.fromEntries(fields.map(([name, input]) => [name, input.value])) }); close(); });
  });
}
function requestDialog(d, change) {
  dialog((close) => {
    const text = h("textarea", { cls: "in", required: true, minlength: 5, maxlength: 1000 }); text.value = d.request;
    return formAction(h("form", {}, h("h1", {}, `Request a test for ${d.technique}`), h("label", { cls: "f" }, "What should it do?", text), h("p", { cls: "m small" }, "The request is saved in the scenario. simtest scenario requests lists what your scenarios need most."),
      h("div", { cls: "bar" }, h("span", { cls: "sp" }), button("Cancel", close), h("button", { cls: "btn go", type: "submit" }, "Save request"))), async () => { await change(d, { action: "request", text: text.value.replace(/\s+/g, " ").trim() }); close(); });
  });
}

// What will happen, and the word RUN. The server gives an approval for exactly what is shown here.
function reviewDialog(ref) {
  dialog((close) => {
    const root = h("div", {}, h("p", {}, "Checking the target..."));
    let target = app.target;
    async function load(values = {}) {
      fill(root, h("p", {}, `Connecting to ${targetName(target)}...`));
      let r;
      try { r = await post(`scenarios/${ref}/review`, { target, values }); } catch (e) {
        fill(root, h("h1", {}, "Not ready to run"), h("p", { cls: "note bad", role: "alert" }, e.message), pickTarget(), h("div", { cls: "bar" }, h("span", { cls: "sp" }), button("Close", close)));
        return;
      }
      const word = h("input", { cls: "type", autocomplete: "off", spellcheck: "false", "aria-label": "Type RUN to start", maxlength: 3 });
      const startButton = h("button", { cls: "btn go", type: "submit", disabled: true }, icon("play"), "Start run");
      const asks = r.asks.map((a) => [a, h("input", { cls: "in", value: a.value, maxlength: 500, autocomplete: "off", spellcheck: "false", type: /pass|secret|token|key|hash/i.test(a.name) ? "password" : "text" })]);
      const again = asks.length && button("Use these values", () => load(Object.fromEntries(asks.map(([a, input]) => [a.name, input.value.trim()]))), "sm");
      const stale = h("small", { hidden: true }, "You changed a value. Choose 'Use these values' first.");
      const changed = () => asks.some(([a, input]) => input.value.trim() !== a.value);
      const check = () => { stale.hidden = !changed(); startButton.disabled = word.value !== "RUN" || changed() || !r.approval; };
      word.addEventListener("input", check); asks.forEach(([, input]) => input.addEventListener("input", check));
      const form = formAction(h("form", {},
        h("div", {}, h("h1", {}, r.count ? `Run ${plural(r.count, "test")} on ${targetName(r.target)}?` : "Nothing can run with these settings"), h("p", { cls: "m" }, "These run real attack commands. Use a lab machine you are allowed to test.")),
        pickTarget(), kv(r.facts),
        r.notes.length > 0 && h("div", { cls: "note" }, h("ul", { cls: "plain" }, r.notes.map((n) => h("li", {}, n)))),
        r.changed.length > 0 && h("div", {}, h("h3", {}, "Changed values"), h("ul", { cls: "plain" }, r.changed.map((c) => h("li", {}, `Step ${c.number}, ${c.name}: ${c.from} is now ${c.to}`)))),
        r.left_out.length > 0 && h("details", {}, h("summary", {}, `Left out: ${plural(r.left_out.length, "step")}`), h("ul", { cls: "plain" }, r.left_out.map((x) => h("li", {}, `Step ${x.number}, ${x.technique} ${x.name}: ${x.why}`)))),
        asks.length > 0 && h("details", { open: asks.some(([a]) => a.value) }, h("summary", {}, `Values only you can give (${asks.length})`), h("div", { cls: "grid" }, h("p", { cls: "small m" }, "Steps without their value are skipped. Values become part of the commands and are kept in the report, so do not use real logins."),
          asks.map(([a, input]) => h("label", { cls: "f" }, a.name, h("small", {}, `Step ${a.steps.join(", ")}. ${a.about}`), input)), h("div", { cls: "bar" }, again, stale))),
        r.count > 0 && h("label", { cls: "f" }, "Type RUN to start", word),
        h("div", { cls: "bar" }, h("small", { cls: "sp" }, "Only you can start a run."), button("Cancel", close), r.count > 0 && startButton)), async () => {
        if (word.value !== "RUN") return;
        await post("job", { approval: r.approval, confirm: word.value });
        close(); go("runs/live");
      });
      fill(root, form);
      if (r.count) word.focus();
    }
    const pickTarget = () => app.state.targets.length > 1 && h("label", { cls: "f" }, "Target", h("select", { cls: "in", onchange: (e) => { target = e.target.value; load(); } }, app.state.targets.map((t) => h("option", { value: t.name, selected: t.name === target }, `${cap(targetName(t.name))} (${t.systems.map(system).join(" or ") || "not usable"})`))));
    load().catch((e) => toast(e.message, true));
    return root;
  });
}
