"""Generating one Markdown page per technique from its simulation YAML.

The page is generated, never hand-edited, so the commands it documents are
always exactly the commands the runner executes.
"""

from __future__ import annotations

import re
from pathlib import Path, PurePosixPath
from typing import Any

import yaml

from .loader import TestCase, load_all, load_manifest
from .substitute import substitute

FENCE = {"powershell": "powershell", "cmd": "batch", "bash": "bash", "sh": "bash"}
# How to run a saved script by hand and see its exit code. {name} is the file name without extension.
SCRIPT = {
    "powershell": ("{name}.ps1", 'powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\\{name}.ps1; "exit code: $LASTEXITCODE"', "powershell"),
    "cmd": ("{name}.cmd", "{name}.cmd & echo exit code: %ERRORLEVEL%", "batch"),
    "bash": ("{name}.sh", 'bash {name}.sh; echo "exit code: $?"', "bash"),
    "sh": ("{name}.sh", 'sh {name}.sh; echo "exit code: $?"', "bash"),
}
USES_EXIT = re.compile(r"\bexit\b", re.IGNORECASE)
SHELL_NAME = {"powershell": "PowerShell", "cmd": "Command Prompt", "bash": "terminal", "sh": "terminal"}
MANUAL_RUN_ID = "simtest-manual"


def _attack_url(technique: str) -> str:
    return "https://attack.mitre.org/techniques/" + technique.replace(".", "/") + "/"


def _yes(value: bool) -> str:
    return "Yes" if value else "No"


def _cell(text: Any) -> str:
    return str(text).replace("|", "\\|").replace("\n", " ").strip()


def _code(lang: str, body: str) -> list[str]:
    return [f"```{lang}", body.rstrip(), "```", ""]


def _auto_command(t: TestCase) -> str:
    parts = ["simtest run", f"--test-id {t.id[:8]}"]
    if t.risk == "high":
        parts.append("--max-risk high")
    if t.data["execute"]["shell"] == "manual":
        parts.append("--include-manual")
    if t.feeds:
        parts.append("--live-destinations")
        parts += [f"--arg {n}=yes" for n in t.data["input_arguments"] if n.startswith("confirm_")]
    if t.tools:
        parts.append("--allow-internet   # or set deps.mirror")
    return " ".join(parts)


def _manual_args(t: TestCase, tools: dict[str, Any]) -> tuple[dict[str, str], dict[str, str]]:
    args = t.defaults()
    args.update({name: f"<comma-separated {kind} from simtest feeds show --list>" for name, kind in t.feeds.items()})
    args["run_id"] = MANUAL_RUN_ID
    args["tools_dir"] = r"C:\Tools" if "windows" in t.platforms else "/opt/tools"
    tool_paths = {}
    for name in t.tools:
        exe = PurePosixPath(tools[name]["entrypoint"]).name if name in tools else name
        tool_paths[name] = f"<path to {exe}>"
    return args, tool_paths


def _indent(lines: list[str]) -> list[str]:
    """Indent lines (which may contain newlines) so they stay inside a numbered list item."""
    out = []
    for line in lines:
        out += ["   " + part if part else "" for part in line.split("\n")]
    return out


def _script_steps(step: int, shell: str, body: str, what: str, success: str, name: str) -> tuple[int, list[str]]:
    """One numbered step. Commands that call exit are saved as a script, so they don't close the window."""
    if not USES_EXIT.search(body):
        lines = [f"{step}. {what} Run:", ""] + _indent(_code(FENCE[shell], body))
        return step + 1, lines
    file_name, run, lang = (x.format(name=name) for x in SCRIPT[shell])
    lines = [f"{step}. {what} Save these commands as `{file_name}`:", ""]
    lines += _indent(_code(FENCE[shell], body))
    lines += [f"   Then run it. {success}".rstrip(), ""]
    lines += _indent(_code(lang, run))
    return step + 1, lines


def _source_cell(t: TestCase) -> str:
    src = t.data.get("source") or {}
    if src.get("type") == "art":
        url = f"https://github.com/redcanaryco/atomic-red-team/blob/master/atomics/{t.technique}/{t.technique}.yaml"
        return f"Atomic Red Team: [{_cell(src.get('art_name', ''))}]({url}) (`{src.get('art_guid', '')}`)"
    return "Original SimTest test (not in Atomic Red Team)"


def _validation_cell(records: list[dict]) -> str:
    if not records:
        return "Not yet validated in a lab"
    latest = max(records, key=lambda r: r["date"])
    more = f" (+{len(records) - 1} earlier)" if len(records) > 1 else ""
    return f"{latest['outcome']} on {_cell(latest['os_version'] or latest['os'])}, {latest['date']}{more}"


def _registry_step(step: int, action: str, t: TestCase, what: str) -> tuple[int, list[str]]:
    from .registry import items_json

    path = f'"$env:TEMP\\simtest-registry-{t.id[:8]}.txt"'
    cmd = f"powershell.exe -ExecutionPolicy Bypass -File runner\\simtest\\scripts\\SimTest-Registry.ps1 -Action {action} -Path {path}"
    if action == "Save":
        cmd += f" -Items '{items_json(t.data['registry'])}'"
    lines = [f"{step}. {what} From the repository folder, in PowerShell, run:", ""] + _indent(_code("powershell", cmd))
    return step + 1, lines


def _test_section(n: int, t: TestCase, tools: dict[str, Any], validations: list[dict]) -> list[str]:
    d = t.data
    s = d["safety"]
    shell = d["execute"]["shell"]
    out = [f"## Test {n}: {t.name}", "", d["description"].strip(), ""]

    out += ["| | |", "|---|---|",
            f"| Test ID | `{t.id}` |",
            f"| Source | {_source_cell(t)} |",
            f"| Platforms | {', '.join(t.platforms)} |",
            f"| Privilege | {'Administrator / root' if t.privilege == 'admin' else 'Standard user'} |",
            f"| Risk | {s['risk']} |",
            f"| Safe for production | {_yes(s['prod_safe'])} |",
            f"| Destructive | {_yes(s['destructive'])} |",
            f"| Likely to trigger AV/EDR | {_yes(s['av_trigger_likely'])} |",
            f"| Network activity | {s['network_activity']} |"]
    if t.feeds:
        out.append("| Contacts live malicious hosts | Yes: runs only with `--live-destinations` |")
    if d.get("prevalence"):
        out.append(f"| Seen in the wild | {d['prevalence']} |")
    if d.get("sensitive_output"):
        out.append("| Prints credentials | Yes: the runner never stores its output |")
    if d.get("registry"):
        out.append("| Registry values saved and restored | " + "<br>".join(
            f"`{_cell(i['key'])}` [{_cell(i.get('value') or '(default)')}]" for i in d["registry"]) + " |")
    out += [f"| Mode | {'Manual (guided)' if shell == 'manual' else 'Automated'} |",
            f"| Lab validation | {_validation_cell(validations)} |", ""]
    changes = (d.get("source") or {}).get("changes", "")
    if changes and changes.strip().lower() != "none":
        out += [f"**Changes from Atomic Red Team:** {changes.strip()}", ""]
    out += ["### Expected result", "", d["success_criteria"].strip(), "",
            "The test fails (non-zero exit) when this is not met." if shell != "manual"
            else "Confirm this yourself before pressing Enter.", ""]

    inputs = d.get("input_arguments") or {}
    if inputs:
        out += ["### Inputs", "", "| Name | Type | Default | Description |", "|---|---|---|---|"]
        for name, spec in inputs.items():
            default = f"filled from the `{spec['feed']}` threat feed" if spec.get("feed") else f"`{_cell(spec['default'])}`"
            out.append(f"| `{name}` | {spec['type']} | {default} | {_cell(spec['description'])} |")
        out += ["", "Override an input with `--arg name=value` when running automatically.", ""]

    if t.feeds:
        out += ["### Threat feed", "",
                "This test contacts servers that are malicious today. Tell your SOC first, and run it only from an "
                "authorised lab host. The operator downloads the feed, and the runner picks a random sample from it; "
                "the target needs neither the feed nor any key.", ""]
        out += _code("bash", "simtest feeds fetch   # refuses stale data; run it on the day of the test")

    if t.dependencies:
        out += ["### Prerequisites", ""]
        for dep in t.dependencies:
            if "tool" in dep:
                spec = tools.get(dep["tool"], {})
                home = f" ([project]({spec['homepage']}))" if spec.get("homepage") else ""
                out.append(f"- **{dep['tool']}** {spec.get('version', '')}{home}: "
                           f"fetched, hash-checked and staged automatically from `deps/manifest.yaml`.")
            else:
                out.append(f"- {dep['description']}. Checked automatically; the test is skipped if this is not met.")
        out.append("")

    if shell == "manual":
        out += ["### Guided procedure (runner)", ""]
        out += _code("bash", _auto_command(t))
        out += ["The runner shows each step and waits for you. Press Enter when done, `b` if it was blocked or "
                "`s` to skip. It then runs the cleanup, verifies it and writes a report.", ""]
    else:
        out += ["### Automated procedure", ""]
        out += _code("bash", _auto_command(t))
        out += ["Add `--dry-run` to print the exact commands without running anything. "
                "The runner checks prerequisites, runs the test, cleans up, verifies the cleanup and writes a report.",
                ""]
        if d.get("registry"):
            out += ["Before the test runs, the runner records the registry values listed above; cleanup puts back "
                    "exactly what was there (or removes values and keys that did not exist) and verifies it.", ""]

    out += ["### Manual procedure", ""]
    args, tool_paths = _manual_args(t, tools)
    step = 1
    if shell == "manual":
        where = "On the target host, signed in"
        out += [f"{step}. {where} with an account that has administrator rights:", ""]
        out += ["   " + line for line in substitute(d["execute"]["command"], args, tool_paths).rstrip().splitlines()]
        out.append("")
        step += 1
    else:
        elevated = " as administrator" if t.privilege == "admin" else ""
        out += [f"{step}. On the target host, open {SHELL_NAME[shell]}{elevated}.", ""]
        step += 1
        for dep in t.dependencies:
            if "tool" in dep:
                spec = tools.get(dep["tool"], {})
                exe = PurePosixPath(spec.get("entrypoint", dep["tool"])).name
                artifact = PurePosixPath(spec["sources"][0]).name if spec.get("sources") else exe
                unpack = f" Unpack it; you need `{spec['entrypoint']}`." if spec.get("archive") == "zip" else ""
                out += [f"{step}. Get **{dep['tool']}** {spec.get('version', '')} (`{artifact}`) from your mirror or "
                        f"its project page. Check the SHA-256 of `{artifact}` matches `deps/manifest.yaml` "
                        f"(`Get-FileHash -Algorithm SHA256 {artifact}`).{unpack} "
                        f"In the commands below, replace `<path to {exe}>` with where you put `{exe}`.", ""]
                step += 1
            else:
                check = substitute(dep["check"], args, tool_paths)
                step, lines = _script_steps(step, dep.get("shell", shell), check,
                                            f"Check the prerequisite. {dep['description']}.",
                                            "Exit code 0 means the prerequisite is met.", "check")
                out += lines
        if d.get("registry"):
            step, lines = _registry_step(step, "Save", t, "Save the current values of the registry entries this test changes, so you can put them back exactly.")
            out += lines
        if d.get("sensitive_output"):
            out += [f"{step}. This test prints real credentials to the screen. Make sure nobody else can see it, "
                    "and don't paste the output into tickets, chat or reports.", ""]
            step += 1
        step, lines = _script_steps(step, shell, substitute(d["execute"]["command"], args, tool_paths),
                                    "Run the test.",
                                    "Exit code 0 means it worked. A non-zero code with a \"blocked\" message usually "
                                    "means endpoint protection stopped it.", "run")
        out += lines

    cleanup_shell = d["cleanup"].get("shell", shell)
    if cleanup_shell == "manual":
        out += [f"{step}. Clean up by hand:", "", "   " + d["cleanup"]["command"].strip(), ""]
        step += 1
    else:
        step, lines = _script_steps(step, cleanup_shell, substitute(d["cleanup"]["command"], args, tool_paths),
                                    "Clean up.", "", "cleanup")
        out += lines
        if d["cleanup"].get("verify"):
            step, lines = _script_steps(step, cleanup_shell, substitute(d["cleanup"]["verify"], args, tool_paths),
                                        "Verify the cleanup.",
                                        "Exit code 0 means everything the test created is gone.", "verify")
            out += lines
    if d.get("registry"):
        step, lines = _registry_step(step, "Restore", t, "Put the registry values back exactly as they were.")
        out += lines
        step, lines = _registry_step(step, "Verify", t, "Check every value matches what you saved (exit code 0 means it does).")
        out += lines
        if d["cleanup"].get("after_restore") and cleanup_shell != "manual":
            step, lines = _script_steps(step, cleanup_shell, substitute(d["cleanup"]["after_restore"], args, tool_paths),
                                        "Apply the restored values.", "", "after-restore")
            out += lines
    if shell != "manual":
        out += ["Commands are shown with their default inputs. Blocks that call `exit` are saved as a script "
                "first, because `exit` typed into an interactive window would close it.", ""]

    notes = d.get("analyst_notes") or {}
    if notes:
        out += ["### Analyst notes", ""]
        if notes.get("triage"):
            out.append(f"- **Triage:** {notes['triage'].strip()}")
        if notes.get("false_positives"):
            out.append(f"- **False positives:** {notes['false_positives'].strip()}")
        out.append("")

    if d.get("references"):
        out += ["### References", ""] + [f"- <{r}>" for r in d["references"]] + [""]
    return out


def render(root: Path, technique: str, library: list[TestCase] | None = None, tools: dict[str, Any] | None = None) -> str:
    """One technique's page. Pass the loaded library and tools when rendering many pages, so they load only once."""
    tests = [t for t in (load_all(root) if library is None else library) if t.technique == technique]
    if not tests:
        raise ValueError(f"No simulations for {technique}")
    doc = yaml.safe_load(tests[0].source_file.read_text(encoding="utf-8"))
    tools = load_manifest(root)["tools"] if tools is None else tools
    from .coverage import current_validations

    validations = current_validations(root, tests)

    out = [f"# {technique}: {doc['display_name']}", "",
           f"<!-- Generated from {technique}.yaml by `simtest docs`. Edit the YAML, then regenerate. -->", "",
           f"**ATT&CK:** [{technique}]({_attack_url(technique)}) · "
           f"**Tactics:** {', '.join(doc['tactics'])} · **Tests:** {len(tests)}", ""]
    out += ["> **Run these tests only on systems you are authorised to test.** Tests marked as not safe for "
            "production handle real credential material or change security settings. Use lab hosts.", ""]

    if doc.get("description"):
        out += ["## Description", "", doc["description"].strip(), ""]
    if doc.get("defenses"):
        out += ["### Defences that block or limit this technique", ""] + [f"- {x}" for x in doc["defenses"]] + [""]

    out += ["## Test summary", "",
            "| # | Test | Platforms | Privilege | Risk | Prod-safe | Needs | Mode | Source | Lab validated |",
            "|---|---|---|---|---|---|---|---|---|---|"]
    for n, t in enumerate(tests, 1):
        needs = ", ".join(t.tools) or ("prerequisite check" if t.dependencies else "built-in")
        mode = "manual" if t.data["execute"]["shell"] == "manual" else "auto"
        anchor = f"test-{n}-" + "".join(c if c.isalnum() or c in " -" else "" for c in t.name.lower()).replace(" ", "-")
        out.append(f"| {n} | [{_cell(t.name)}](#{anchor}) | {', '.join(t.platforms)} | {t.privilege} | {t.risk} | "
                   f"{_yes(t.safety['prod_safe'])} | {needs} | {mode} | "
                   f"{'ART' if (t.data.get('source') or {}).get('type') == 'art' else 'Original'} | "
                   f"{_yes(bool(validations.get(t.id)))} |")
    out.append("")

    out += ["## Running all tests for this technique", ""]
    out += _code("bash", f"simtest run -t {technique} --dry-run                  # preview every command\n"
                         f"simtest run -t {technique}                            # low and medium risk\n"
                         f"simtest run -t {technique} --max-risk high --include-manual   # everything")
    out += ["High-risk tests run only with `--max-risk high` or `runner.max_risk: high` in your config. "
            "Manual tests run only with `--include-manual`.", ""]

    for n, t in enumerate(tests, 1):
        out += _test_section(n, t, tools, validations.get(t.id, []))
    return "\n".join(out).rstrip() + "\n"


def doc_path(root: Path, technique: str) -> Path:
    return root / "simulations" / technique / f"{technique}.md"
