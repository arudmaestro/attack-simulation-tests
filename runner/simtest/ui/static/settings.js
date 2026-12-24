import { h, fill, button, tag, cap, get, post, store, toast, dialog, formAction, system } from "./lib.js";
import { refresh, go } from "./app.js";

const line = (name, about, control) => h("div", { cls: "set" }, h("span", {}, h("b", {}, name), h("small", {}, about)), control);

export async function settings() {
  const s = await get("settings");
  async function save(name, value) {
    try { await post("settings", { name, value }); toast("Saved"); } catch (e) { toast(e.message, true); }
    await refresh(); go("settings");
  }
  const seg = (label, now, options, pick) => h("div", { cls: "seg", role: "group", "aria-label": label }, options.map(([v, text]) => h("button", { type: "button", "aria-pressed": String(v === now), onclick: () => pick(v) }, text)));
  const toggle = (label, name, on) => h("input", { type: "checkbox", role: "switch", cls: "sw", "aria-label": label, checked: on, onchange: (e) => save(name, e.target.checked) });

  const mirror = h("input", { cls: "in", value: s.mirror, maxlength: 300, placeholder: "Not set", "aria-label": "Tool mirror" });
  const targets = s.targets.map((t) => {
    const status = h("span", {}, t.problem ? tag("gap", "Not ready", "warn") : t.name === "local" ? tag("stop", "Ready", "ok") : tag("none", "Not tested"));
    const check = button("Test", async () => {
      check.disabled = true; fill(status, tag("", "Connecting"));
      try { const r = await post(`targets/${t.name}/test`); fill(status, tag("stop", `${system(r.system)}, ${r.admin ? "admin rights" : r.admin === false ? "no admin rights" : "connected"}`, "ok")); }
      catch (e) { fill(status, tag("hit", "Failed", "cross")); toast(e.message, true); }
      check.disabled = false;
    }, "sm");
    return line(t.name === "local" ? "This machine" : t.name, t.problem ? `${t.about}. ${t.problem}` : t.about, h("span", { cls: "bar" }, status, check));
  });
  const theme = store("theme") || "system";
  return [
    h("header", {}, h("div", {}, h("h1", {}, "Settings"), h("p", {}, `Saved in ${s.file} on this computer. Passwords and keys are never stored there.`))),
    h("div", { cls: "cols half" },
      h("div", { cls: "stack" },
        h("section", { cls: "box tight" }, h("h2", {}, "Safety"),
          line("Risk limit", "Tests above this are left out", seg("Risk limit", s.max_risk, ["low", "medium", "high"].map((r) => [r, cap(r)]), (v) => save("max_risk", v))),
          line("Type RUN before every run", "This app never starts tests without it", tag("", "Always on", "ok")),
          line("Tests that contact live malicious hosts", "This app never runs them. Use the terminal: simtest run --live-destinations", tag("none", "Terminal only"))),
        h("section", { cls: "box tight" }, h("h2", {}, "Targets"), targets, h("div", { cls: "set" }, button("Add target", addTarget, "sm", "plus")))),
      h("div", { cls: "stack" },
        h("section", { cls: "box tight" }, h("h2", {}, "Tools"),
          line("Download tools from the internet", "Each file is checked against its known fingerprint", toggle("Download tools from the internet", "allow_internet", s.allow_internet)),
          h("form", { cls: "set", onsubmit: (e) => { e.preventDefault(); save("mirror", mirror.value.trim()); } }, h("span", {}, h("b", {}, "Tool mirror"), h("small", {}, "A shared folder or internal web address")), h("span", { cls: "bar" }, mirror, h("button", { cls: "btn sm", type: "submit" }, "Save")))),
        h("section", { cls: "box tight" }, h("h2", {}, "AI"),
          line("AI chat", "On: messages, reports and the results Claude looks up go to Anthropic, which charges your account", toggle("AI chat", "chat", s.chat)),
          line("Model", s.models.find((m) => m.id === s.model)?.about || "Set in the config file", h("select", { cls: "in", "aria-label": "Model", onchange: (e) => save("model", e.target.value) },
            [...s.models.map((m) => m.id), ...(s.models.some((m) => m.id === s.model) ? [] : [s.model])].map((m) => h("option", { value: m, selected: m === s.model }, m)))),
          line("Share command output with AI", "Off: the chat, and AI apps connected with simtest mcp, see results and reasons only. Output can hold private data", toggle("Share command output with AI", "share_output", s.share_output))),
        h("section", { cls: "box tight" }, h("h2", {}, "Appearance"),
          line("Theme", "Kept in this browser", seg("Theme", theme, [["light", "Light"], ["dark", "Dark"], ["system", "Match system"]], (v) => { store("theme", v); window.applyTheme(); go("settings"); }))))),
  ];
}

function addTarget() {
  dialog((close) => {
    const field = (label, about, props) => { const input = h("input", { cls: "in", autocomplete: "off", spellcheck: "false", ...props }); return [input, h("label", { cls: "f" }, label, h("small", {}, about), input)]; };
    const [name, nameRow] = field("Name", "What you call it in SimTest", { required: true, maxlength: 40, placeholder: "win11-lab" });
    const [host, hostRow] = field("Address", "Host name or IP address", { required: true, placeholder: "win11.lab.local" });
    const [port, portRow] = field("Port", "Leave empty for the usual one", { inputmode: "numeric", maxlength: 5 });
    const [user, userRow] = field("Variable that holds the user name", "Set it in the terminal before you start SimTest", { value: "SIMTEST_WINRM_USER" });
    const [pass, passRow] = field("Variable that holds the password", "Never type the password itself here", { value: "SIMTEST_WINRM_PASS" });
    const [login, loginRow] = field("User name", "", { placeholder: "purple" });
    const [key, keyRow] = field("Key file", "Leave empty to use your SSH agent", { placeholder: "~/.ssh/lab_key" });
    const kind = h("select", { cls: "in" }, h("option", { value: "winrm" }, "Windows, over WinRM"), h("option", { value: "ssh" }, "Linux or macOS, over SSH"));
    const win = h("div", { cls: "grid" }, userRow, passRow), ssh = h("div", { cls: "grid", hidden: true }, loginRow, keyRow);
    kind.addEventListener("change", () => { win.hidden = kind.value !== "winrm"; ssh.hidden = !win.hidden; });
    return formAction(h("form", {}, h("h1", {}, "Add a target"), h("p", { cls: "m" }, "Only add machines you are allowed to test."), nameRow, h("label", { cls: "f" }, "Connection", kind), hostRow, portRow, win, ssh,
      h("div", { cls: "bar" }, h("span", { cls: "sp" }), button("Cancel", close), h("button", { cls: "btn go", type: "submit" }, "Add target"))), async () => {
      const spec = { name: name.value, transport: kind.value, host: host.value, port: port.value };
      await post("targets", kind.value === "winrm" ? { ...spec, username_env: user.value, password_env: pass.value } : { ...spec, username: login.value, key_file: key.value });
      close(); toast("Target added"); go("settings");
    });
  });
}
