# SimTest

**ATT&CK attack simulations for purple teams, with automatic third-party tool setup, execution and cleanup on Windows and Linux.**

Like Atomic Red Team, SimTest is a library of small tests, one YAML file per ATT&CK technique. A Python runner reads those files and does the repetitive work for you:

- **Third-party tools:** downloads, hash-checks and copies them to the target, with no URLs in the tests.
- **Prerequisites:** checks them first, and skips the test with a clear reason when they aren't met.
- **Execution:** runs the test locally or on remote Windows (WinRM) and Linux/macOS (SSH) hosts.
- **Cleanup:** removes what the test created, then proves it with a verify command.
- **Reports:** writes an HTML report, JSON, CSV and an ATT&CK Navigator layer for every run.

Each test ends in one of these outcomes:

| Outcome | Meaning |
|---|---|
| `EXECUTED` | The test ran and exited successfully |
| `PREVENTED` | Endpoint protection blocked the tool or the command |
| `FAILED` | The command failed for another reason (see `stderr` in `report.json`) |
| `SKIPPED` | Not run: wrong OS, risk too high, not production-safe, no admin, or a prerequisite missing |

> **Only run these tests on systems you are authorised to test.** Several tests handle credential material or create persistence. Use lab hosts unless a test is marked `prod_safe: true`.

## Repository layout

```
simulations/<Txxxx.yyy>/<Txxxx.yyy>.yaml   The tests: one file per technique, one or more tests per file
simulations/<Txxxx.yyy>/<Txxxx.yyy>.md     Generated page: description, and automated and manual procedure for every test
drafts/<Txxxx.yyy>/<Txxxx.yyy>.yaml        Imported ART tests awaiting review. Never run, never documented
coverage/                                  ATT&CK catalog, ART index, exclusions, lab validations, priorities
COVERAGE.md                                Generated: curation state of every ATT&CK technique
schema/test.schema.json                   The format every simulation file must follow
schema/manifest.schema.json               The format of deps/manifest.yaml
deps/manifest.yaml                        Third-party tools: sources, pinned sha256, entrypoint
config/config.example.yaml                Tool cache and mirror, and remote targets
runner/simtest/                           The Python runner (CLI: simtest)
runner/tests/                             Unit tests for the runner and the test library
.github/workflows/ci.yml                  Checks every test file, and really runs the prod-safe tests
```

## Quick start

Requires Python 3.10 or later on the machine you run from. Targets need no Python.

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[all,dev]"        # or just: pip install -e .   (extras: winrm, ssh)
cp config/config.example.yaml config/config.yaml

simtest validate                   # check every simulation file
simtest lint-scripts               # parse every script (sh/bash -n; PowerShell's parser if PowerShell is installed)
simtest list --platform windows    # what's available
simtest show T1003.001             # full detail of a technique's tests
simtest run -t T1003.001 --dry-run # print the exact commands without running anything
```

Run on this machine:

```bash
simtest run -t T1082                          # asks you to type RUN before anything executes
simtest run --profile prod-safe --max-risk low -y
```

Run on a remote lab host defined under `targets:` in your config:

```bash
export SIMTEST_WINRM_USER='LAB\purple' SIMTEST_WINRM_PASS='...'
simtest run --target win10-lab --tactic credential-access
```

Each run writes four files to `results/<run_id>/`:

| File | What it's for |
|---|---|
| `report.html` | The report to read or share. One self-contained file with the run details, outcome totals, results by tactic and technique, and every test's commands, output and cleanup result. It loads nothing from the network and works offline. |
| `report.json` | The full machine-readable record, including untruncated output |
| `report.csv` | One row per test, for spreadsheets or importing into other tools |
| `navigator.json` | Open it in the [ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/) to see the results on the ATT&CK matrix |

`simtest report results/<run_id>` rebuilds `report.html` from an earlier run's `report.json`. `simtest navigator -o coverage.json` shows which techniques the library covers.

## How a run works

1. **Select** tests with `-t/--technique`, `--tactic`, `--platform`, `--test-id` or `--actor`.
2. **Skip** anything that does not fit: wrong OS, risk above the maximum (`runner.max_risk` in config, default `medium`; `--max-risk` overrides it), not `prod_safe` under `--profile prod-safe`, or admin needed but not available.
3. **Prepare dependencies**: tools are fetched, hash-checked and copied to the target (see below). If endpoint protection deletes a tool as soon as it lands, the test is recorded as `PREVENTED`.
4. **Execute** with the run ID in `SIMTEST_RUN_ID` and `#{run_id}`, so test activity is easy to recognise in logs.
5. **Clean up**, then run the test's `verify` command to prove the artifacts are gone. A failed verify is flagged in the summary. Use `--no-cleanup` to leave artifacts in place for inspection.
6. **Report** the outcome per test.

Override any input argument with `--arg name=value`, for example `--arg dump_file=C:\Temp\x.dmp`.

**Manual tests** (`shell: manual`), such as dumping LSASS from Task Manager, are skipped by default. Add `--include-manual` and the runner shows each step, waits for you to press Enter (or `b` if it was blocked, `s` to skip), then runs the cleanup and verify commands automatically.

**Tests that print credentials** (Mimikatz, pypykatz) are marked `sensitive_output: true`. The runner never stores or prints their output; the report records only its length. They still pass or fail on whether credentials were actually read.

## Third-party tools

Simulations never contain download URLs. They name a tool (`dependencies: [{tool: procdump}]`) and use `#{tool:procdump}` in commands. `deps/manifest.yaml` says where the tool comes from and what its sha256 must be. The runner looks in this order:

1. **Local cache** (`deps.cache_dir`, default `~/.simtest/cache`)
2. **Your mirror**: `mirror://` sources, resolved against `deps.mirror`. This can be a folder, a file share or an internal HTTPS URL.
3. **Upstream URLs**: only with `--allow-internet`. Off by default.

Every artifact must match its pinned sha256, or it is not used. Tools with no pinned hash are refused unless you pass `--allow-unpinned`, which is meant for lab use only.

```bash
simtest deps check -t T1003.001                 # what's needed, pinned, cached
simtest deps pin procdump --allow-internet      # print the hash, verify it, then put it in the manifest
simtest deps fetch --tactic credential-access   # warm the cache
simtest deps bundle --platform windows -o bundles/windows.zip   # offline bundle for air-gapped labs
```

Unzip a bundle anywhere and point `deps.mirror` (or `--mirror`) at it.

> Every tool in the manifest ships with `sha256: REPLACE_WITH_VERIFIED_SHA256`. Pin each one (and check its license before putting it on a shared mirror) before running the tests that need it.

## Coverage and curation workflow

The goal is every ATT&CK technique, every Atomic Red Team test, and original tests beyond ART, all at one quality bar. Progress is computed from the repository, never kept by hand.

```bash
# 1. Pin the reference data (repeat when MITRE or ART publish updates)
simtest sync-attack --stix /path/to/enterprise-attack.json     # from github.com/mitre-attack/attack-stix-data
simtest sync-art --art /path/to/atomic-red-team                # a local checkout

# 2. See where things stand and what to do next
simtest status --tactic credential-access
simtest status --next 10

# 3. Import a batch of ART tests as drafts, then curate them
simtest import-art --art /path/to/atomic-red-team --next 10    # or -t T1003
simtest drafts -t T1003.002                                    # everything each draft still needs

# 4. Promote reviewed drafts (refused unless they pass every rule), then validate in a lab
simtest promote 5add499f
simtest run -t T1003.002 --max-risk high --record-validation
simtest coverage                                               # refresh COVERAGE.md
```

Each technique moves through these states:

| State | Meaning |
|---|---|
| Not started | ART has tests, none imported yet |
| No ART coverage | ART has no tests: write original ones |
| Drafted | ART tests imported into `drafts/`, not yet reviewed |
| In progress | Some tests curated, some ART tests still to do |
| Curated | Every ART test is ported or excluded with a reason, and every test passes all rules |
| Lab validated | Curated, every tool hash-pinned, and every test has a lab run recorded against its current content |

**Proving every ART test is covered.** Each ported test records its ART GUID in `source`. An ART test is either ported, drafted, or listed in `coverage/art-exclusions.yaml` with a reason (for example, a duplicate). `simtest status` shows anything unaccounted for.

**Lab validation.** `--record-validation` writes to `coverage/validations.yaml` only for tests that worked, cleaned up, and used hash-pinned tools. Each record stores a fingerprint of the test, so it stops counting as soon as the test changes.

## Quality rules

A test is accepted into `simulations/` only if it passes the schema and these rules, checked by `simtest validate` in CI and by `simtest promote`:

- **Source and changes recorded:** ART-derived tests keep the ART GUID and say how they differ.
- **Success is checked:** `success_criteria` says what success looks like, and `execute` exits non-zero when it isn't met. PowerShell needs an explicit `exit`/`throw`, because `-File` does not pass a native command's exit code through.
- **Cleanup is proven:** any cleanup that changes the system has a `verify` command.
- **No direct downloads:** URLs in commands are refused unless the test declares internet access. Tools come from `deps/manifest.yaml` with pinned hashes. ART's `PathToAtomicsFolder` paths are refused.
- **Inputs are honest:** every `#{input}` is declared, and every declared input is used.
- **Safety labels and analyst notes:** risk, production safety, destructiveness, AV likelihood and network use are set, and triage and false-positive notes are written.
- **Matches ATT&CK:** the technique exists and isn't deprecated, and the display name, tactics and platforms agree with MITRE's data.
- **Placeholders survive YAML:** no `#{...}` lost to a YAML comment.

## Writing a new simulation

1. Create `simulations/<Txxxx.yyy>/<Txxxx.yyy>.yaml`, or start from an ART draft with `simtest import-art`. For an original test, set `source: {type: original}`.
2. Generate a new id with `python -c "import uuid; print(uuid.uuid4())"`.
3. Fill in `safety` honestly. `destructive` or `risk: high` tests can never be `prod_safe` (the schema enforces this), and any cleanup that changes the system needs a `cleanup.verify` command (lint enforces this).
4. Write the `execute` command and a `cleanup` that undoes everything it creates.
5. If it needs a tool, add it to `deps/manifest.yaml` with a verified sha256 and list it under `dependencies`.
6. Quote any one-line value that contains ` #{`, because YAML treats ` #` as the start of a comment. `simtest validate` catches this.
7. Add a `description` (and optionally `defenses`) at the top of the file, then run `simtest docs -t <technique>` to generate its Markdown page. Never edit the `.md` by hand: edit the YAML and regenerate. CI fails if a page is out of date.
8. Run `simtest validate`, `simtest lint-scripts`, `pytest`, and `simtest run -t <technique> --dry-run`. CI also parses every PowerShell script with Windows PowerShell 5.1.

## Safety model

- Nothing runs without typing `RUN` or passing `--yes`.
- The maximum risk defaults to `medium`. High-risk tests run only when you set `runner.max_risk: high` in your config (for dedicated lab hosts) or pass `--max-risk high`.
- `--profile prod-safe` runs only tests marked `prod_safe: true`.
- Cleanup is checked with a `verify` command, not assumed.
- Tools are hash-pinned and come from your mirror. Internet downloads are opt-in.
- SSH targets reject unknown host keys. WinRM uses TLS with certificate validation by default.

## Credits

Many tests are adapted from [Atomic Red Team](https://github.com/redcanaryco/atomic-red-team) by Red Canary (MIT License). Each adapted test says so in its description and links to the original.
Atomic Red Team's licence notice is kept in [NOTICE](NOTICE).

## Licence

SimTest is released under the [MIT License](LICENSE). Third-party tools in `deps/manifest.yaml` are not part of this repository and keep their own licences.

## Roadmap

- [ ] More Windows and Linux techniques
- [ ] Threat actor tags and packs (`--actor G0016`)
