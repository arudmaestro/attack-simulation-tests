import { h, fill, icon, button, tag, id, cap, tactic, system, plural, get, post, dialog, formAction, targetName, when, duration } from "./lib.js";
import { app, go, refresh } from "./app.js";
import { chain, MATCH } from "./plan.js";

const RESULT = {
  EXECUTED: ["hit", "Got through", "through"], PREVENTED: ["stop", "Blocked", "shield"], FAILED: ["gap", "Failed", "cross"], SKIPPED: ["none", "Skipped", "skip"],
  GAP: ["gap", "Gap", "warn"], RUNNING: ["", "Running", "play"], WAITING: ["none", "Waiting", "clock"],
};
const resultTag = (s) => tag(...(RESULT[s] || ["none", cap(s)]));
const cleanupFailed = (text) => /^(VERIFY FAILED|failed)/.test(text || "");

function stageState(xs, key) {
  const has = (v) => xs.some((x) => x[key] === v), about = Object.keys(RESULT).filter(has).map((v) => `${xs.filter((x) => x[key] === v).length} ${RESULT[v][1].toLowerCase()}`).join(", ");
  if (has("RUNNING")) return ["n", "play", about];
  if (has("WAITING")) return ["w", null, about];
  if (has("EXECUTED")) return ["h", "through", about];
  if (has("PREVENTED")) return ["s", "shield", about];
  if (has("FAILED")) return ["f", "cross", about];
  return has("GAP") && !has("SKIPPED") ? ["g", "warn", about] : ["k", "skip", about];
}

export async function runs([ref, part]) {
  if (ref === "live") return live();
  if (ref && part === "report") return report(ref);
  if (ref) return results(ref);
  const [{ runs: list }, { job }] = [await get("runs"), await get("job", { since: 1e9 })];
  return [h("header", {}, h("div", {}, h("h1", {}, "Runs"), h("p", {}, "Finished runs from this page and from the terminal"))),
    h("div", { cls: "pad" }, job?.active && h("a", { cls: "row saved on", href: "#/runs/live" }, h("b", {}, job.title), h("span", { cls: "hide" }), h("span", { cls: "m hide" }, cap(targetName(job.target))), h("span", { cls: "end" }, resultTag("RUNNING"))),
      list.map((r) => h("a", { cls: "row saved", href: `#/runs/${r.run_id}` }, h("span", {}, h("b", {}, r.title), h("small", {}, when(r.started), r.stopped ? ", stopped early" : "")), h("span", { cls: "m hide" }, r.scenario ? "Scenario" : "Tests"), h("span", { cls: "m hide" }, cap(targetName(r.target))),
        h("span", { cls: "end" }, Object.entries(r.outcomes).filter(([k]) => k !== "SKIPPED" || !r.outcomes.EXECUTED && !r.outcomes.PREVENTED).map(([k, n]) => tag(RESULT[k][0], `${n} ${RESULT[k][1].toLowerCase()}`))))),
      !list.length && !job?.active && h("div", { cls: "empty" }, h("p", {}, "No finished runs yet. Open a scenario and choose Review and run."), h("a", { cls: "btn go", href: "#/scenarios" }, "Open scenarios")))];
}

async function live() {
  let { job } = await get("job"), seen = 0, timer, gone = false;
  if (!job) { go("runs"); return []; }
  const top = h("div", { "aria-live": "polite" }), path = h("div", {}), rows = h("div", { cls: "scroll" }), log = h("div", { cls: "term fill", tabindex: 0, role: "log", "aria-label": "Output" }), left = h("div", { cls: "grid small" });
  const stop = button("Stop and clean up", () => dialog((close) => formAction(h("form", {}, h("h1", {}, "Stop this run?"), h("p", {}, "The running step ends, the rest is skipped, and the steps that ran are cleaned up."),
    job.target !== "local" && h("p", { cls: "note" }, `On ${job.target}, SimTest waits until the running command ends.`),
    h("div", { cls: "bar" }, h("span", { cls: "sp" }), button("Keep running", close), h("button", { cls: "btn bad", type: "submit" }, "Stop and clean up"))), async () => { await post("job/stop"); close(); })), "bad");
  const actions = h("div", { cls: "bar noflex" }, stop);

  function draw() {
    const total = job.steps.filter((s) => s.test && s.status !== "SKIPPED").length, now = job.steps.find((s) => s.status === "RUNNING");
    const place = job.steps.filter((s) => s.seconds !== null).length + 1;
    const title = { connecting: "Connecting to the target", stopping: "Stopping after the running step", cleaning: "Cleaning up, last step first", error: "The run could not finish", done: job.stopped ? "The run was stopped and cleaned up" : "The run has finished" }[job.phase] || (now ? `Test ${Math.min(place, total)} of ${total}: ${tactic(now.tactic)}` : "Running");
    if (top.dataset.title !== title) { top.dataset.title = title; fill(top, h("h1", {}, title), h("p", {})); }
    top.lastChild.textContent = `${job.title} on ${targetName(job.target)}, ${duration(job.seconds)}`;
    fill(path, chain(job.steps, (xs) => stageState(xs, "status")));
    fill(rows, job.error ? h("p", { cls: "note bad", role: "alert" }, h("b", {}, "Problem "), job.error) : "", ...job.steps.map((s) => h("div", { cls: `row ${s.status === "RUNNING" ? "on" : ""}` }, h("span", { cls: "st" }, tactic(s.tactic)), id(s.technique),
      h("span", {}, h("b", {}, s.test || s.name || "No test"), h("small", {}, s.reason, s.cleanup ? `${s.reason ? ". " : ""}Cleanup: ${s.cleanup}` : "")), h("span", { cls: "end" }, s.seconds !== null && h("span", { cls: "m small" }, duration(s.seconds)), resultTag(s.status)))));
    const follow = log.scrollHeight - log.scrollTop - log.clientHeight < 40;
    for (const e of job.log) log.append(h("div", { cls: e.kind === "command" ? "c" : e.kind }, e.kind === "info" ? `${e.time}  ${e.text}` : e.text));
    seen = job.log_size;
    if (follow) log.scrollTop = log.scrollHeight;
    fill(left, h("h3", {}, "Waiting to be cleaned up"), job.waiting.length ? h("ul", { cls: "plain" }, job.waiting.map((t) => h("li", {}, t))) : h("p", { cls: "m" }, "Nothing"));
    if (!job.active) fill(actions, job.phase === "done" ? h("a", { cls: "btn go", href: `#/runs/${job.run_id}` }, "See the results") : h("a", { cls: "btn", href: `#/scenarios/${job.scenario}` }, "Back to the scenario"));
    else stop.disabled = job.phase === "stopping" || job.phase === "cleaning";
  }
  async function poll() {
    try { ({ job } = await get("job", { since: seen })); } catch (e) { if (e.status === 0) { rows.prepend(h("p", { cls: "note bad", role: "alert" }, h("b", {}, "No connection to SimTest. "), "Check the terminal. If it was closed during the run, check the target for what is left.")); return; } }
    if (gone) return;
    draw();
    if (job.active) timer = setTimeout(poll, 1000);
    else refresh();
  }
  app.leave = () => { gone = true; clearTimeout(timer); };
  draw();
  if (job.active) timer = setTimeout(poll, 700);
  return [h("header", {}, top, actions), path, h("div", { cls: "cols side" }, rows, h("aside", { cls: "box" }, h("h2", {}, "Output"), h("small", {}, "A step's output appears when it ends"), log, left))];
}

function headline(r, count) {
  const ran = count.EXECUTED + count.PREVENTED + count.FAILED;
  if (!ran) return "No step ran";
  const blocked = count.PREVENTED ? `${plural(count.PREVENTED, "step")} ${count.PREVENTED === 1 ? "was" : "were"} blocked.` : "Nothing was blocked.";
  if (r.stopped) return `The run was stopped early. ${blocked}`;
  if (!count.EXECUTED) return count.PREVENTED ? "Nothing got through" : "Every step failed";
  return `${count.EXECUTED === ran ? (ran === 1 ? "The test" : `All ${ran} tests`) : `${count.EXECUTED} of ${ran} tests`} got through. ${blocked}`;
}

async function results(ref) {
  const r = await get(`runs/${ref}`), count = { EXECUTED: 0, PREVENTED: 0, FAILED: 0, SKIPPED: 0, GAP: 0 };
  for (const s of r.steps) count[s.outcome] = (count[s.outcome] || 0) + 1;
  const dirty = r.steps.filter((s) => cleanupFailed(s.cleanup)), kept = r.steps.filter((s) => /^(skipped|manual)/.test(s.cleanup)), ran = r.steps.filter((s) => s.start);
  const look = r.steps.filter((s) => s.outcome === "EXECUTED" && s.look_for), side = h("aside", { cls: "box scroll" });
  const advice = () => fill(side, h("h2", {}, "What to check next"), h("p", { cls: "small" }, h("b", {}, "Look for these in your SIEM. "), "SimTest knows that a test ran, not whether an alert fired."),
    ...look.slice(0, 12).map((s) => h("div", { cls: "small" }, id(s.technique), h("br"), s.look_for)), look.length > 12 ? h("small", {}, `${look.length - 12} more: choose a step to read its advice`) : "", look.length ? "" : h("p", { cls: "m small" }, "Nothing got through, so there is nothing to look for."));
  function detail(s, row) {
    rows.querySelectorAll(".on").forEach((x) => x.classList.remove("on")); row.classList.add("on");
    const out = [["Command", s.command], ["Output", s.stdout], ["Errors", s.stderr]].filter(([, t]) => t);
    fill(side, h("div", { cls: "bar" }, h("span", { cls: "sp" }, h("small", {}, `Step ${s.number}. `), id(s.technique)), resultTag(s.outcome)), h("h2", {}, s.test || s.name || "No test"),
      s.reason ? h("p", { cls: "small" }, h("b", {}, "Reason "), s.reason) : "", s.match ? h("p", { cls: "small" }, h("b", {}, "Match "), `${MATCH[s.match]?.[0]}. ${MATCH[s.match]?.[2]}`) : "", s.cleanup && s.cleanup !== "n/a" ? h("p", { cls: "small" }, h("b", {}, "Cleanup "), s.cleanup) : "",
      s.outcome === "EXECUTED" && s.look_for ? h("p", { cls: "small" }, h("b", {}, "What to look for "), s.look_for) : "", ...out.map(([name, text]) => h("details", { open: name !== "Command" }, h("summary", {}, name), h("pre", { cls: "term", tabindex: 0 }, text))), button("Back to the advice", () => { row.classList.remove("on"); advice(); }, "sm"));
    side.scrollTop = 0;
  }
  const rows = h("div", { cls: "scroll" }, r.steps.map((s) => {
    const row = h("button", { type: "button", cls: "row", onclick: () => detail(s, row) }, h("span", { cls: "st" }, tactic(s.tactic)), id(s.technique), h("span", {}, h("b", {}, s.test || s.name || "No test"), h("small", {}, s.reason)),
      h("span", { cls: "end" }, cleanupFailed(s.cleanup) && tag("hit", "Not cleaned up", "warn"), s.start && h("span", { cls: "m small" }, duration((new Date(s.end) - new Date(s.start)) / 1000)), resultTag(s.outcome)));
    return row;
  }));
  advice();
  const figure = (key, text, cls) => (count[key] ? h("div", { cls }, h("b", {}, count[key]), h("span", {}, text)) : null);
  return [
    h("header", {}, h("div", {}, h("h1", {}, headline(r, count)), h("p", {}, `${r.title} on ${targetName(r.target)} (${system(r.system)}), ${when(r.started)}, finished in ${duration((new Date(r.finished) - new Date(r.started)) / 1000)}`)),
      r.scenario && h("a", { cls: "btn", href: `#/scenarios/${r.scenario}` }, "Open scenario"), h("a", { cls: "btn", href: `#/chat?run=${ref}` }, "Explain with AI"), h("a", { cls: "btn go", href: `#/runs/${ref}/report` }, "Open report")),
    h("div", { cls: "fig" }, figure("EXECUTED", "got through", "hit"), figure("PREVENTED", "blocked", "stop"), figure("FAILED", "failed, not proof of a block", "gap"), figure("SKIPPED", "skipped", "mute"), figure("GAP", count.GAP === 1 ? "gap, not tested" : "gaps, not tested", "gap"), h("span", { cls: "sp" }),
      !ran.length ? null : dirty.length ? tag("hit", `${plural(dirty.length, "step")} not cleaned up`, "warn") : kept.length ? tag("gap", `${plural(kept.length, "step")} left for you to clean up`, "warn") : tag("stop", "Cleanup finished", "ok")),
    dirty.length > 0 && h("p", { cls: "note bad inset" }, h("b", {}, "Check the target. "), `Cleanup could not be confirmed for: ${dirty.map((s) => s.test).join(", ")}.`),
    r.steps.some((s) => s.tactic) && chain([...r.steps], (xs) => stageState(xs, "outcome")), h("div", { cls: "cols side" }, rows, side),
  ];
}

async function report(ref) {
  const { link } = await post(`runs/${ref}/report`);
  return [h("header", {}, h("div", {}, h("h1", {}, "Report"), h("p", {}, "Also saved as report.html in the run's results folder")), h("a", { cls: "btn", href: `#/runs/${ref}` }, "Back to the results"), h("a", { cls: "btn go", href: link, target: "_blank", rel: "noopener" }, "Open in a new tab")),
    h("iframe", { src: link, title: "Report of the run", sandbox: "allow-scripts allow-popups" })];
}
