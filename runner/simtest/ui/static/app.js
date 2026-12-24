import { h, icon, button, tag, get, openSession, toast, store, cap, targetName } from "./lib.js";
import * as chat from "./chat.js";
import * as plan from "./plan.js";
import * as run from "./run.js";
import * as library from "./library.js";
import * as settings from "./settings.js";

export const app = { state: null, target: store("target") || "local", leave: null, view: 0 };

const PAGES = [
  ["new", "New scenario", "plus", plan.start], ["chat", "Plan with AI", "chat", chat.chat], ["scenarios", "Scenarios", "chain", plan.scenarios], ["runs", "Runs", "play", run.runs],
  ["library", "Test library", "book", library.library], ["coverage", "Coverage", "grid", library.coverage], ["settings", "Settings", "gear", settings.settings],
];

export async function refresh() {
  app.state = await get("state");
  if (!app.state.targets.some((t) => t.name === app.target)) app.target = "local";
  drawNav();
}

function drawNav() {
  const now = location.hash.split(/[/?]/)[1] || "new";
  const target = h("select", { onchange: (e) => { app.target = e.target.value; store("target", app.target); } },
    app.state.targets.map((t) => h("option", { value: t.name, selected: t.name === app.target }, cap(targetName(t.name)))));
  const logo = h("div", { cls: "logo" }, h("img", { src: "/static/icon.svg", alt: "", width: 28, height: 28 }), "SimTest");
  document.getElementById("nav").replaceChildren(logo,
    ...PAGES.map(([path, name, ic]) => h("a", { href: `#/${path}`, "aria-current": path === now ? "page" : null }, icon(ic), name,
      path === "runs" && app.state.job?.active && h("span", { cls: "live", title: "A run is going" }))),
    h("div", { cls: "foot" }, h("label", {}, "Target", target), h("span", {}, "Risk limit ", h("b", {}, cap(app.state.max_risk))),
      h("span", {}, "Open on this computer only")));
}

async function show() {
  const [path, query] = location.hash.replace(/^#\/?/, "").split("?");
  const [page, ...rest] = path.split("/").map(decodeURIComponent);
  const entry = PAGES.find((p) => p[0] === page) || PAGES[0];
  if (app.leave) { app.leave(); app.leave = null; }
  document.querySelectorAll("dialog").forEach((d) => d.close());   // a dialog belongs to the page it was opened on
  const turn = ++app.view;   // a slow answer for a page that was left must not replace the new one
  const main = document.getElementById("main");
  document.title = `${entry[1]} - SimTest`;
  try {
    await refresh();
    const content = await entry[3](rest, new URLSearchParams(query || ""));
    if (turn === app.view) { main.replaceChildren(...[content].flat().filter(Boolean)); main.scrollTop = 0; }
  } catch (error) {
    if (turn === app.view) main.replaceChildren(problem(error));
  }
}

function problem(error) {
  if (error.status === 401) {
    return h("div", { cls: "empty start" }, h("h1", {}, "Open SimTest from your terminal"),
      h("p", {}, "Each link works once, so that nobody else can use this page. In the terminal where SimTest is running, press Enter for a new link."));
  }
  return h("div", { cls: "empty start" }, h("h1", {}, error.status === 0 ? "SimTest is not running" : "This did not work"),
    h("p", {}, error.message), button("Try again", show, "", "swap"));
}

export const go = (path) => { if (location.hash === `#/${path}`) show(); else location.hash = `#/${path}`; };
export { show, tag };

// Also when a new link is pasted into this tab, which changes only the part after the #.
const open = () => openSession().then(show, (error) => document.getElementById("main").replaceChildren(problem(error)));
addEventListener("hashchange", open);
open();
addEventListener("unhandledrejection", (event) => toast(event.reason?.message || "This did not work", true));
