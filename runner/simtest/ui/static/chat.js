import { h, fill, icon, button, tag, get, post, dialog, plural, system, toast } from "./lib.js";
import { app, go } from "./app.js";

const EXAMPLES = [
  "Plan a scenario for Akira on Windows and explain the gaps",
  "Which low-risk tests check for credential theft on Linux?",
  "What happened in my latest run, and what should I look for in the SIEM?",
];

// The AI's text as elements: paragraphs, "- " and "1. " lists, ``` blocks, **bold** and `code`. Everything else stays text.
const inline = (text) => text.split(/(\*\*[^*\n]+\*\*|`[^`\n]+`|(?<![\w*])\*[A-Za-z][^*\n]*[A-Za-z]\*(?![\w*]))/).map((t) => (/^\*\*.+\*\*$/.test(t) ? h("b", {}, t.slice(2, -2)) : /^`.+`$/.test(t) ? h("code", {}, t.slice(1, -1)) : /^\*[A-Za-z].*\*$/.test(t) ? h("em", {}, t.slice(1, -1)) : t));
export function prose(text) {
  const out = [];
  let list = null, para = null, code = null;
  for (const line of text.split("\n")) {
    if (/^\s*```/.test(line)) { if (code) code = null; else { code = h("pre", { cls: "term" }); out.push(code); } list = para = null; continue; }
    if (code) { code.append(`${line}\n`); continue; }
    const item = /^\s*(?:([-*•])|(\d{1,3})[.)])\s+(.*)$/.exec(line);
    if (item) {
      const kind = item[1] ? "UL" : "OL";
      if (list?.tagName !== kind) { list = h(kind.toLowerCase(), { cls: "plain", start: item[2] }); out.push(list); }
      list.append(h("li", {}, inline(item[3]))); para = null;
    } else if (!line.trim()) { para = null; } else {
      const plain = line.replace(/^#{1,6}\s+/, "");
      if (para) para.append("\n", ...inline(plain)); else { para = h("p", {}, inline(plain)); out.push(para); }
      list = null;
    }
  }
  return out;
}

const signIn = (s) => [
  h("p", {}, "SimTest uses the sign-in or key you set up in your terminal. It never asks for one here, so do not paste a key into the chat."),
  h("ol", { cls: "plain" }, h("li", {}, "In a terminal, run ", h("code", {}, "ant auth login"), " and sign in to the Claude Console. Or set ", h("code", {}, "ANTHROPIC_API_KEY"), "."),
    h("li", {}, "If you set a key, start SimTest again from that terminal."), h("li", {}, "Send your message again.")),
  h("p", { cls: "m small" }, "How to install ant: ", h("span", { cls: "id" }, s.help)),
];

function item(x, s) {
  if (x.kind === "user") return h("div", { cls: "msg me" }, x.report && h("span", { cls: "tag" }, icon("clip"), `${x.report}, ${plural(x.size, "character")}`), h("p", {}, x.text));
  if (x.kind === "ai") return h("div", { cls: "msg" }, prose(x.text));
  if (x.kind === "did") return h("div", { cls: `did ${x.bad ? "bad" : ""}` }, icon(x.bad ? "warn" : "ok"), x.text);
  if (x.kind === "note") return h("div", { cls: "did" }, icon("cross"), x.text);
  if (x.kind === "signin") return h("div", { cls: "note" }, h("b", {}, x.text), ...signIn(s));
  if (x.kind === "card") {
    const gaps = x.steps - x.with_test;
    return h("section", { cls: "box plan", "aria-label": `Scenario ${x.text}` }, h("div", { cls: "bar wrap" }, icon("chain"), h("h2", { cls: "sp" }, x.text), h("a", { cls: "btn go sm", href: `#/scenarios/${x.scenario}` }, "Open scenario")),
      h("div", { cls: "bar wrap" }, tag("none", system(x.platform)), tag("", `${x.with_test} of ${plural(x.steps, "step")} with a test`), gaps > 0 && tag("gap", plural(gaps, "gap"), "warn"),
        x.guesses > 0 && tag("gap", plural(x.guesses, "guess", "guesses"), "warn"), x.over_limit > 0 && tag("gap", `${x.over_limit} above your risk limit`, "warn")));
  }
  return h("div", { cls: "note bad", role: "alert" }, x.text);
}

function setup(s) {
  const head = h("h1", {}, "Plan with AI");
  if (!s.installed) {
    return h("div", { cls: "start narrow" }, head, h("p", {}, "The AI chat needs one more package. Everything else in SimTest works without it."),
      h("ol", { cls: "plain" }, h("li", {}, "In the terminal where SimTest runs, press Ctrl-C."), h("li", {}, "Run ", h("code", {}, 'pip install "simtest[ai]"'), ", or in a copy of the repository ", h("code", {}, 'pip install -e ".[ai]"'), "."), h("li", {}, "Start SimTest again.")));
  }
  const on = button("Turn on AI chat", async () => { on.disabled = true; try { await post("settings", { name: "chat", value: true }); go("chat"); } catch (e) { toast(e.message, true); on.disabled = false; } }, "go", "chat");
  return h("div", { cls: "start narrow" }, head, h("p", {}, "Ask for a scenario in your own words, give it a threat report, or have a run explained. Claude, an AI model from Anthropic, does the work."),
    h("section", { cls: "box" }, h("h2", {}, "What leaves this computer"),
      h("ul", { cls: "plain" }, h("li", {}, "Your messages and the reports you attach go to Anthropic. So do the tests, scenarios and results Claude looks up."),
        h("li", {}, "Logins and the addresses of your targets are left out. Command output is too, unless you allow it in Settings."),
        h("li", {}, "Do not send a report you may not share outside your organization."))),
    h("section", { cls: "box" }, h("h2", {}, "What the AI cannot do"), h("p", {}, "It cannot run tests or change your settings. You open the scenario, check it, and type RUN yourself.")),
    h("section", { cls: "box" }, h("h2", {}, "What you need"), h("p", {}, "A Claude Console account with credits. Anthropic charges it for what the chat uses."), ...signIn(s).slice(0, 1)),
    h("div", {}, on));
}

export async function chat(_rest, query) {
  let s = await get("chat"), timer = null, closed = false, reading = 0, report = null;
  if (!s.installed || !s.on) return setup(s);
  const log = h("div", { cls: "log", role: "log", "aria-label": "Conversation", tabindex: "0" }), foot = h("p", { cls: "m small" });
  const text = h("textarea", { rows: 2, "aria-label": "Message", placeholder: "Ask for a scenario, or paste a threat report", maxlength: s.max_report });
  const file = h("input", { type: "file", accept: ".txt,.md,.markdown,.csv,.json,.log,text/*", hidden: true, onchange: () => { if (file.files[0]) attach(file.files[0]); file.value = ""; } });
  const attached = h("div", { cls: "bar" }), send = h("button", { cls: "btn go", type: "submit" }, "Send"), stop = button("Stop", halt, "", "cross");
  const blank = h("div", { cls: "blank" }, h("h2", {}, "What do you want to test?"), EXAMPLES.map((x) => button(x, () => { text.value = x; grow(); text.focus(); })));
  let nodes = [];
  const boxes = [log, document.getElementById("main")];   // on a narrow screen the whole page scrolls, not the conversation
  const atEnd = () => boxes.every((b) => b.scrollHeight - b.scrollTop - b.clientHeight < 80);
  const toEnd = () => boxes.forEach((b) => { b.scrollTop = b.scrollHeight; });

  function draw() {
    const items = s.items || [], low = atEnd();
    nodes = items.map((x, n) => { const key = JSON.stringify(x); return nodes[n]?.key === key ? nodes[n] : { key, el: item(x, s) }; });
    const wait = s.busy && items.at(-1)?.kind !== "ai" && h("div", { cls: "did wait" }, icon("clock"), "Claude is working");
    const want = items.length ? [...nodes.map((x) => x.el), wait].filter(Boolean) : [blank];
    want.forEach((el, n) => { if (log.childNodes[n] !== el) { if (log.childNodes[n]) log.childNodes[n].replaceWith(el); else log.append(el); } });
    while (log.childNodes.length > want.length) log.lastChild.remove();
    if (low) toEnd();
    send.hidden = s.busy; stop.hidden = !s.busy; fresh.hidden = !items.length;
    const used = s.used.read + s.used.written;
    fill(foot, `${s.model_name}. Messages and reports go to Anthropic. The AI cannot run tests.`, used > 0 && ` Used so far: about ${(Math.ceil(used / 1000) * 1000).toLocaleString("en")} tokens.`);
  }
  async function poll() {
    timer = null;
    if (closed) return;
    try { const now = await get("chat", { seen: s.version }); if (closed) return; s = { ...s, ...now }; draw(); } catch (e) { if (!closed) { toast(e.message, true); s.busy = false; draw(); } return; }
    if (s.busy) timer = setTimeout(poll, 350);
  }
  const show = (next) => { s = { ...s, ...next }; if (closed) return; draw(); clearTimeout(timer); if (s.busy) timer = setTimeout(poll, 250); };
  async function halt() { try { show(await post("chat/stop")); } catch (e) { toast(e.message, true); } }

  function hold(name, content) {
    report = { name, content };
    fill(attached, tag("", `${name}, ${plural(content.length, "character")}`, "clip"), button("Remove", () => { report = null; fill(attached); }, "sm"));
  }
  async function attach(f) {
    const mine = ++reading;
    if (f.size > s.max_report * 4) { toast("This file is too large. Paste the parts that describe the attack", true); return; }
    const content = await f.text();
    if (mine !== reading) return;
    if (content.includes("\u0000") || content.startsWith("%PDF") || content.startsWith("PK")) { toast("Only text files work here. Open the report, copy its text and paste it into the message", true); return; }
    if (content.length > s.max_report) { toast(`This report has more than ${s.max_report.toLocaleString("en")} characters. Paste the parts that describe the attack`, true); return; }
    hold(f.name, content); text.focus();
  }
  const grow = () => { text.rows = Math.min(8, Math.max(2, text.value.split("\n").length)); };
  async function submit(event) {
    event?.preventDefault();
    if (s.busy || send.disabled || (!text.value.trim() && !report)) return;
    send.disabled = true;
    try {
      const next = await post("chat", { text: text.value, report: report?.content || "", name: report?.name || "" });
      text.value = ""; report = null; fill(attached); grow(); show(next); toEnd();
    } catch (e) { toast(e.message, true); }
    send.disabled = false; text.focus();
  }
  text.addEventListener("input", grow);
  text.addEventListener("keydown", (e) => { if (e.key === "Enter" && !e.shiftKey && !e.isComposing) submit(e); });
  text.addEventListener("paste", (e) => {   // a long paste is a report, not a message
    const pasted = e.clipboardData?.getData("text/plain") || "";
    if (pasted.length <= 3000) return;
    e.preventDefault();
    if (pasted.length > s.max_report) toast(`A report can have up to ${s.max_report.toLocaleString("en")} characters. Paste the parts that describe the attack`, true); else hold("Pasted report", pasted);
  });
  const fresh = button("New chat", () => dialog((close) => h("div", {}, h("h1", {}, "Start a new chat?"), h("p", {}, "This conversation is not saved. Its scenarios stay in Scenarios."),
    h("div", { cls: "bar" }, h("span", { cls: "sp" }), button("Cancel", close), button("New chat", async () => { close(); try { nodes = []; show(await post("chat/new")); text.focus(); } catch (e) { toast(e.message, true); } }, "go")))), "", "plus");

  app.leave = () => { closed = true; clearTimeout(timer); };
  if (query.get("run")) { text.value = `Explain the results of run ${query.get("run")}. What should I look for in the SIEM first?`; grow(); }
  draw();
  if (s.busy) timer = setTimeout(poll, 250);
  setTimeout(() => { if (s.items.length) toEnd(); text.focus(); });
  return [h("header", {}, h("div", {}, h("h1", {}, "Plan with AI"), h("p", {}, "Claude finds tests, plans scenarios and explains results")), fresh), log,
    h("form", { cls: "ask", onsubmit: submit }, attached, h("div", { cls: "composer" }, text, file, button("Attach report", () => file.click(), "", "clip"), send, stop), foot)];
}
