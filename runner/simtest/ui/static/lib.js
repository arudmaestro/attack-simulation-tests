// Shared helpers. Text from tests, reports and machines only ever becomes text nodes, never HTML.
const PATHS = {
  plus: "M12 5v14M5 12h14", chain: "M9 12h6M7 8a4 4 0 100 8M17 8a4 4 0 110 8", book: "M5 4h11a3 3 0 013 3v13H8a3 3 0 01-3-3zM5 17a3 3 0 013-3h11",
  play: "M7 5l12 7-12 7z", grid: "M4 4h7v7H4zM13 4h7v7h-7zM4 13h7v7H4zM13 13h7v7h-7z", gear: "M4 7h10M18 7h2M4 17h2M10 17h10M16 5v4M8 15v4",
  user: "M12 12a4 4 0 100-8 4 4 0 000 8zM4 21c1-5 4-7 8-7s7 2 8 7", bug: "M8 9h8v6a4 4 0 01-8 0zM9 9a3 3 0 016 0M4 8l4 3M20 8l-4 3M3 14h5M21 14h-5M5 20l4-3M19 20l-4-3",
  through: "M4 12h15M13 6l6 6-6 6", ok: "M5 12l5 5L19 7", shield: "M12 3l8 3v6c0 5-4 8-8 9-4-1-8-4-8-9V6z", skip: "M6 6l8 6-8 6zM18 6v12",
  warn: "M12 4l9 16H3zM12 10v4M12 17v.1", swap: "M4 8h14l-3-3M20 16H6l3 3", find: "M11 18a7 7 0 100-14 7 7 0 000 14zM16 16l5 5",
  clock: "M12 21a9 9 0 100-18 9 9 0 000 18zM12 7v5l3 2", cross: "M6 6l12 12M18 6L6 18",
  chat: "M4 5h16v11H10l-4 4v-4H4z", clip: "M19 11l-7 7a4.5 4.5 0 01-6.400-6.400l7.500-7.500a3 3 0 014.200 4.200L10 15.500a1.500 1.500 0 01-2-2L14 7.500",
};
const SVG = "http://www.w3.org/2000/svg";

export function icon(name) {
  const svg = document.createElementNS(SVG, "svg"), path = document.createElementNS(SVG, "path");
  svg.setAttribute("class", "i"); svg.setAttribute("viewBox", "0 0 24 24"); svg.setAttribute("aria-hidden", "true");
  path.setAttribute("d", PATHS[name]); svg.append(path);
  return svg;
}

export function h(tag, props, ...children) {
  const el = document.createElement(tag);
  for (const [key, value] of Object.entries(props || {})) {
    if (value === undefined || value === null || value === false) continue;
    if (key.startsWith("on")) el.addEventListener(key.slice(2), value);
    else if (["value", "checked", "disabled", "selected"].includes(key)) el[key] = value;
    else el.setAttribute(key === "cls" ? "class" : key, value === true ? "" : value);
  }
  el.append(...shown(children));
  return el;
}
const shown = (children) => children.flat(3).filter((c) => c !== null && c !== undefined && c !== false && c !== "");
// Replace the content of el, leaving out what a condition switched off.
export const fill = (el, ...children) => el.replaceChildren(...shown(children));

export const button = (text, onclick, cls = "", ic = null, more = {}) => h("button", { type: "button", cls: `btn ${cls}`, onclick, ...more }, ic && icon(ic), text);
export const tag = (cls, text, ic = null) => h("span", { cls: `tag ${cls}` }, ic && icon(ic), text);
export const id = (text) => h("span", { cls: "id" }, text);
export const riskTag = (r) => tag(r === "high" ? "hit" : r === "medium" ? "" : "none", cap(r));
export const cap = (s) => (s ? s[0].toUpperCase() + s.slice(1) : "");
export const tactic = (t) => cap((t || "").replaceAll("-", " "));
export const system = (p) => ({ windows: "Windows", linux: "Linux", macos: "macOS" })[p] || p;
export const plural = (n, one, many = `${one}s`) => `${n.toLocaleString("en")} ${n === 1 ? one : many}`;
export const kv = (rows) => h("dl", { cls: "kv" }, rows.filter(Boolean).map(([k, v]) => [h("dt", {}, k), h("dd", {}, v)]));
export const targetName = (t) => (t === "local" ? "this machine" : t);

export function when(iso) {
  const d = new Date(iso);
  return isNaN(d) ? "" : d.toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" });
}
export function duration(seconds) {
  if (!(seconds >= 0)) return "";
  const s = Math.round(seconds);
  return seconds < 1 ? "under 1 s" : s < 60 ? `${s} s` : s < 3600 ? `${Math.floor(s / 60)} min ${s % 60} s` : `${Math.floor(s / 3600)} h ${Math.floor((s % 3600) / 60)} min`;
}

export function store(key, value) {   // preferences only, so it does not matter if storage is off
  try {
    if (value === undefined) return localStorage.getItem(`simtest-${key}`);
    localStorage.setItem(`simtest-${key}`, value);
  } catch { /* not kept */ }
  return null;
}

export function toast(text, bad = false) {
  const el = h("div", { cls: bad ? "bad" : "" }, text);
  document.getElementById("toast").replaceChildren(el);
  setTimeout(() => el.remove(), bad ? 9000 : 4000);
}

export class ApiError extends Error {
  constructor(message, status) { super(message); this.status = status; }
}
const session = {
  get key() { try { return sessionStorage.getItem("simtest-session"); } catch { return this.held; } },
  set key(v) { this.held = v; try { sessionStorage.setItem("simtest-session", v); } catch { /* kept in memory until the tab is reloaded */ } },
};
async function request(path, options) {
  let response;
  try { response = await fetch(path, options); } catch { throw new ApiError("SimTest is not running any more. Start it again with: simtest ui", 0); }
  const data = await response.json().catch(() => ({}));
  if (!response.ok) throw new ApiError(data.error || "SimTest could not do this", response.status);
  return data;
}
const body = (data) => ({ method: "POST", body: JSON.stringify(data) });
const JSON_TYPE = { "Content-Type": "application/json" };

export async function openSession() {
  const code = /^#code=([\w-]+)$/.exec(location.hash);
  if (!code) return;
  history.replaceState(null, "", "/#/new");   // the code must not stay in the address bar or history
  try { session.key = (await request("/api/session", { ...body({ code: code[1] }), headers: JSON_TYPE })).key; }
  catch (error) { if (error.status !== 401 || !session.key) throw error; }   // a used link does no harm in a tab that is signed in
}
export const get = (path, query) => {
  const q = new URLSearchParams(Object.entries(query || {}).filter(([, v]) => v !== "" && v !== null && v !== undefined));
  return request(`/api/${path}${q.size ? `?${q}` : ""}`, { headers: { "X-SimTest-Session": session.key || "" } });
};
export const post = (path, data = {}) => request(`/api/${path}`, { ...body(data), headers: { ...JSON_TYPE, "X-SimTest-Session": session.key || "" } });

// Open a dialog. build(close) returns its content.
export function dialog(build) {
  const el = h("dialog", {});
  el.append(build(() => el.close()));
  el.addEventListener("close", () => el.remove());
  document.body.append(el);
  el.showModal();
  return el;
}
// Run a form's action, show a problem inside the form, and block double clicks meanwhile.
export function formAction(form, action) {
  const problem = h("p", { cls: "note bad", role: "alert", hidden: true });
  form.append(problem);
  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    const go = form.querySelector("button[type=submit]");
    go.disabled = true; problem.hidden = true;
    try { await action(); } catch (e) { problem.textContent = e.message; problem.hidden = false; go.disabled = false; }
  });
  return form;
}
