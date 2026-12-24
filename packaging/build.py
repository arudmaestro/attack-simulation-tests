"""Build the standalone SimTest executable for the operating system and processor this runs on.

    pip install -r packaging/requirements.txt
    python packaging/build.py

Writes dist/simtest-<version>-<os>-<arch>.zip (.tar.gz on Linux and macOS) and its .sha256. PyInstaller cannot build
for another system, so each of the six packages is built on its own kind of machine: see .github/workflows/release.yml.

The package is a folder, not a single file. A single file would unpack itself to a temporary folder on every start,
which is slow, is often blocked by antivirus, and adds events of its own to the telemetry you are testing.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.metadata as md
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import sysconfig
import tarfile
import tempfile
import threading
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "runner"))

# The library the executable reads. Named one by one so that local files (config.yaml, results, drafts) never ship.
FOLDERS = ["simulations", "schema", "deps", "coverage"]
OPTIONAL_FOLDERS = ["scenarios"]
FILES = ["config/config.example.yaml", "README.md", "COVERAGE.md", "LICENSE", "NOTICE"]


def platform_tag() -> tuple[str, str]:
    """(os, arch) of the Python doing the build, which can differ from the machine's (x64 Python on Windows ARM)."""
    system = {"win32": "windows", "darwin": "macos", "linux": "linux"}.get(sys.platform)
    if not system:
        raise SystemExit(f"unsupported system: {sys.platform}")
    machine = sysconfig.get_platform().rsplit("-", 1)[-1] if system == "windows" else platform.machine()
    arch = {"amd64": "x86_64", "x86_64": "x86_64", "arm64": "arm64", "aarch64": "arm64"}.get(machine.lower())
    if not arch:
        raise SystemExit(f"unsupported processor: {machine}")
    return system, arch


def freeze(out: Path, work: Path) -> None:
    import PyInstaller.__main__

    PyInstaller.__main__.run([
        str(ROOT / "packaging" / "entry.py"), "--name", "simtest", "--onedir", "--console", "--noupx", "--noconfirm",
        "--clean", "--log-level", "WARN", "--paths", str(ROOT / "runner"),
        "--add-data", f"{ROOT / 'runner' / 'simtest' / 'scripts'}{os.pathsep}simtest/scripts",
        "--add-data", f"{ROOT / 'runner' / 'simtest' / 'ui' / 'static'}{os.pathsep}simtest/ui/static",
        "--collect-submodules", "simtest", "--collect-submodules", "pypsrp", "--collect-submodules", "spnego",
        "--copy-metadata", "mcp", "--copy-metadata", "opentelemetry-api",
        "--exclude-module", "tkinter", "--exclude-module", "pytest", "--exclude-module", "setuptools",
        "--distpath", str(out), "--workpath", str(work), "--specpath", str(work),
    ])


def third_party_licences() -> str:
    """Licence texts of Python and every package that goes into the executable."""
    todo, seen = ["PyYAML", "jsonschema", "requests", "pypsrp", "paramiko", "mcp", "anthropic", "pyinstaller"], {}
    while todo:
        name = re.sub(r"[-_.]+", "-", todo.pop()).lower()
        if name in seen:
            continue
        try:
            dist = seen[name] = md.distribution(name)
        except md.PackageNotFoundError:
            seen[name] = None  # only needed on another system
            continue
        if name != "pyinstaller":  # only its start-up code ships, not its own dependencies
            todo += [re.match(r"[\w.-]+", r).group() for r in dist.requires or [] if "extra ==" not in r]
    parts = ["This executable contains Python and the packages below. SimTest's own source, and packaging/build.py to "
             "rebuild it with changed versions of them, are in the SimTest repository."]
    python = next((p for p in (Path(sysconfig.get_path("stdlib")) / "LICENSE.txt", Path(sys.base_prefix) / "LICENSE.txt")
                   if p.is_file()), None)
    text = python.read_text(encoding="utf-8", errors="replace") if python else "PSF-2.0: https://docs.python.org/3/license.html"
    parts.append(f"Python {platform.python_version()}\n\n{text}")
    for name, dist in sorted((n, d) for n, d in seen.items() if d):
        texts = [Path(dist.locate_file(f)).read_text(encoding="utf-8", errors="replace") for f in dist.files or []
                 if re.search(r"(licen[cs]e|copying|notice)", f.name, re.I) and f.suffix not in (".py", ".pyc")]
        label = dist.metadata.get("License-Expression") or dist.metadata.get("License") or "see the project"
        parts.append(f"{dist.metadata['Name']} {dist.version} ({label.splitlines()[0]})\n\n" + "\n\n".join(texts))
    return ("\n\n" + "=" * 100 + "\n\n").join(parts) + "\n"


def add_library(app: Path) -> None:
    for name in FOLDERS + [n for n in OPTIONAL_FOLDERS if (ROOT / n).is_dir()]:
        shutil.copytree(ROOT / name, app / name, ignore=shutil.ignore_patterns("__pycache__", ".DS_Store"))
    for name in FILES:
        (app / name).parent.mkdir(exist_ok=True)
        shutil.copyfile(ROOT / name, app / name)
    (app / "documents").mkdir()
    for pdf in (ROOT / "documents").glob("*.pdf"):
        shutil.copyfile(pdf, app / "documents" / pdf.name)
    (app / "THIRD-PARTY-LICENSES.txt").write_text(third_party_licences(), encoding="utf-8")


def try_mcp(exe: Path, cwd: str, env: dict[str, str]) -> None:
    """Start `simtest mcp` as an AI app does, and ask it one question."""
    messages = [
        {"id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18", "capabilities": {},
                                                     "clientInfo": {"name": "build", "version": "1"}}},
        {"method": "notifications/initialized"},
        {"id": 2, "method": "tools/call", "params": {"name": "search_tests", "arguments": {"technique": "T1082"}}},
    ]
    p = subprocess.Popen([str(exe), "mcp"], cwd=cwd, env=env, text=True, encoding="utf-8", stdin=subprocess.PIPE,
                         stdout=subprocess.PIPE)
    timer = threading.Timer(120, p.kill)
    timer.start()
    reply = {}
    try:
        for message in messages:
            p.stdin.write(json.dumps({"jsonrpc": "2.0", **message}) + "\n")
            p.stdin.flush()
            while "id" in message and reply.get("id") != message["id"]:
                line = p.stdout.readline()
                if not line:
                    raise SystemExit(f"smoke test failed: simtest mcp stopped before it answered {message['method']}")
                reply = json.loads(line)
    finally:
        timer.cancel()
        p.stdin.close()   # the end of the input is how an AI app stops the server
        if p.poll() is None:
            try:
                p.wait(20)
            except subprocess.TimeoutExpired:
                p.kill()
    if "System Information Discovery" not in json.dumps(reply):
        raise SystemExit(f"smoke test failed: simtest mcp answered {json.dumps(reply)[:2000]}")
    print("  ok  simtest mcp")


def smoke_test(archive: Path, version: str) -> None:
    """Unpack the finished archive somewhere else and use it the way a user would, with no Python on PATH."""
    with tempfile.TemporaryDirectory() as tmp:
        shutil.unpack_archive(archive, tmp)
        app = next(p for p in Path(tmp).iterdir() if p.is_dir())
        exe = app / ("simtest.exe" if os.name == "nt" else "simtest")
        env = {k: v for k, v in os.environ.items() if not k.upper().startswith(("PYTHON", "VIRTUAL_ENV", "SIMTEST_"))}
        env["PATH"] = rf"{os.environ['SystemRoot']}\System32" if os.name == "nt" else "/usr/bin:/bin"
        for args, expected in [(["--version"], version), (["help"], "First steps"), (["validate"], "OK: "),
                               (["list", "-t", "T1082"], "test(s)"),
                               (["run", "-t", "T1082", "--dry-run", "-y"], "## execute")]:
            r = subprocess.run([str(exe), *args], cwd=tmp, env=env, capture_output=True, text=True, errors="replace")
            if r.returncode != 0 or expected not in r.stdout:
                raise SystemExit(f"smoke test failed: simtest {' '.join(args)} (exit {r.returncode})\n{r.stdout[-2000:]}\n{r.stderr[-2000:]}")
            print(f"  ok  simtest {' '.join(args)}")
        try_mcp(exe, tmp, env)
        # A build has no terminal, so the web interface refuses to start. It checks first that its pages are there, and
        # says whether the AI chat was packed. No request is sent.
        r = subprocess.run([str(exe), "ui"], cwd=tmp, env=env, capture_output=True, text=True, errors="replace",
                           stdin=subprocess.DEVNULL)
        if r.returncode != 2 or "needs a terminal" not in r.stderr or "AI chat: included" not in r.stderr:
            raise SystemExit(f"smoke test failed: simtest ui (exit {r.returncode})\n{r.stdout[-2000:]}\n{r.stderr[-2000:]}")
        print("  ok  simtest ui")


def make_archive(app: Path, dist: Path, system: str) -> Path:
    out = dist / f"{app.name}.{'zip' if system == 'windows' else 'tar.gz'}"
    out.unlink(missing_ok=True)
    if system == "windows":
        with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
            for p in sorted(app.rglob("*")):
                if p.is_file():
                    z.write(p, p.relative_to(app.parent))
    else:  # tar keeps the executable bit and the links inside macOS bundles
        def anonymous(info: tarfile.TarInfo) -> tarfile.TarInfo:
            info.uid = info.gid = 0
            info.uname = info.gname = ""
            return info
        with tarfile.open(out, "w:gz") as t:
            t.add(app, arcname=app.name, filter=anonymous)
    return out


def main() -> int:
    p = argparse.ArgumentParser(description="Build the standalone SimTest executable for this machine.")
    p.add_argument("--dist", type=Path, default=ROOT / "dist", help="where to write the package (default: dist/)")
    args = p.parse_args()
    from simtest import __version__

    system, arch = platform_tag()
    name = f"simtest-{__version__}-{system}-{arch}"
    dist = args.dist.resolve()
    dist.mkdir(parents=True, exist_ok=True)
    print(f"Building {name} with Python {platform.python_version()}")
    with tempfile.TemporaryDirectory(prefix="simtest-build-") as tmp:
        freeze(Path(tmp) / "out", Path(tmp) / "work")
        app = Path(tmp) / name
        (Path(tmp) / "out" / "simtest").rename(app)
        add_library(app)
        archive = make_archive(app, dist, system)
    smoke_test(archive, __version__)
    digest = hashlib.sha256(archive.read_bytes()).hexdigest()
    (dist / f"{archive.name}.sha256").write_text(f"{digest}  {archive.name}\n", encoding="utf-8", newline="\n")
    print(f"Wrote {archive} ({archive.stat().st_size / 1e6:.0f} MB)\nsha256 {digest}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
