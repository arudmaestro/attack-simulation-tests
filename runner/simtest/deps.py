"""Fetching, verifying, caching and staging third-party tools from deps/manifest.yaml.

Resolution order for each tool:
  1. local cache                     (deps.cache_dir)
  2. mirror:// sources               (resolved against deps.mirror: a folder or an internal http(s) URL)
  3. https:// sources                (upstream; only when allow_internet is on)
Every artifact is checked against its pinned sha256 before use.
"""

from __future__ import annotations

import hashlib
import re
import shutil
import tempfile
import time
import zipfile
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any, Callable
from urllib.parse import urlparse

import requests

SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


class DependencyError(Exception):
    """The tool could not be obtained or verified. The test is skipped."""


class PreventedError(Exception):
    """The tool vanished after staging: endpoint protection most likely quarantined it."""


@dataclass
class ToolSpec:
    name: str
    version: str
    platforms: list[str]
    sources: list[str]
    sha256: str
    entrypoint: str
    archive: str = "none"
    av_sensitive: bool = False
    license: str = ""

    @classmethod
    def from_manifest(cls, name: str, data: dict[str, Any]) -> "ToolSpec":
        return cls(
            name=name,
            version=str(data["version"]),
            platforms=data["platforms"],
            sources=data["sources"],
            sha256=str(data["sha256"]).strip().lower(),
            entrypoint=data["entrypoint"],
            archive=data.get("archive", "none"),
            av_sensitive=bool(data.get("av_sensitive", False)),
            license=data.get("license", ""),
        )

    @property
    def pinned(self) -> bool:
        return bool(SHA256_RE.match(self.sha256))


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _http_download(url: str, dest: Path, verify_tls: bool = True) -> None:
    with requests.get(url, stream=True, timeout=60, verify=verify_tls) as resp:
        resp.raise_for_status()
        with dest.open("wb") as fh:
            for chunk in resp.iter_content(1 << 20):
                fh.write(chunk)


class Resolver:
    def __init__(
        self,
        manifest: dict[str, Any],
        cache_dir: str | Path,
        mirror: str = "",
        allow_internet: bool = False,
        allow_unpinned: bool = False,
        downloader: Callable[[str, Path], None] | None = None,
        log: Callable[[str], None] = print,
    ):
        self.tools = {n: ToolSpec.from_manifest(n, d) for n, d in manifest.get("tools", {}).items()}
        self.cache_dir = Path(cache_dir).expanduser()
        self.mirror = (mirror or "").strip()
        self.allow_internet = allow_internet
        self.allow_unpinned = allow_unpinned
        self.download = downloader or _http_download
        self.log = log

    # ------------------------------------------------------------------ lookup
    def spec(self, name: str) -> ToolSpec:
        if name not in self.tools:
            raise DependencyError(f"tool '{name}' is not in deps/manifest.yaml")
        return self.tools[name]

    def _tool_dir(self, spec: ToolSpec) -> Path:
        return self.cache_dir / spec.name / spec.version

    @staticmethod
    def _filename(source: str) -> str:
        return PurePosixPath(urlparse(source).path).name or "artifact"

    def _artifact_path(self, spec: ToolSpec) -> Path:
        return self._tool_dir(spec) / self._filename(spec.sources[0])

    def mirror_relpath(self, spec: ToolSpec) -> str:
        """Path of the artifact inside a mirror or bundle."""
        for src in spec.sources:
            if src.startswith("mirror://"):
                return src[len("mirror://"):].lstrip("/")
        return f"{spec.name}/{spec.version}/{self._filename(spec.sources[0])}"

    # ------------------------------------------------------------------ fetch
    def _verify(self, spec: ToolSpec, path: Path) -> bool:
        actual = sha256_file(path)
        if spec.pinned:
            return actual == spec.sha256
        if self.allow_unpinned:
            self.log(f"  ! {spec.name}: no pinned sha256 in manifest; accepting {actual} because --allow-unpinned is set")
            return True
        return False

    def _candidate_locations(self, spec: ToolSpec) -> list[tuple[str, str]]:
        """(kind, location) pairs in resolution order. kind is 'local' or 'http'."""
        out: list[tuple[str, str]] = []
        for src in spec.sources:
            if src.startswith("mirror://"):
                if not self.mirror:
                    continue
                rel = src[len("mirror://"):].lstrip("/")
                if re.match(r"^https?://", self.mirror):
                    out.append(("http", self.mirror.rstrip("/") + "/" + rel))
                else:
                    out.append(("local", str(Path(self.mirror).expanduser() / rel)))
            elif src.startswith("file://"):
                out.append(("local", urlparse(src).path))
        for src in spec.sources:
            if src.startswith(("http://", "https://")):
                out.append(("upstream", src))
        return out

    def fetch(self, name: str) -> Path:
        """Return a verified local copy of the tool's artifact, downloading it if needed."""
        spec = self.spec(name)
        if not spec.pinned and not self.allow_unpinned:
            raise DependencyError(
                f"tool '{name}' has no pinned sha256 in deps/manifest.yaml. "
                f"Pin it with 'simtest deps pin {name}', or pass --allow-unpinned for a lab run."
            )
        target = self._artifact_path(spec)
        if target.is_file():
            if self._verify(spec, target):
                return target
            self.log(f"  ! {name}: cached copy failed the hash check; fetching again")
            target.unlink()

        tried: list[str] = []
        for kind, location in self._candidate_locations(spec):
            if kind == "upstream" and not self.allow_internet:
                tried.append(f"{location} (skipped: internet downloads are off; use --allow-internet)")
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            with tempfile.NamedTemporaryFile(dir=target.parent, delete=False, suffix=".part") as tmp:
                tmp_path = Path(tmp.name)
            try:
                if kind == "local":
                    if not Path(location).is_file():
                        tried.append(f"{location} (not found)")
                        continue
                    shutil.copyfile(location, tmp_path)
                else:
                    self.download(location, tmp_path)
                if not self._verify(spec, tmp_path):
                    tried.append(f"{location} (sha256 mismatch: got {sha256_file(tmp_path)})")
                    continue
                tmp_path.replace(target)
                self.log(f"  + {name} {spec.version} from {location}")
                return target
            except (OSError, requests.RequestException) as exc:
                tried.append(f"{location} ({exc.__class__.__name__}: {exc})")
            finally:
                tmp_path.unlink(missing_ok=True)
        detail = "\n      ".join(tried) or "no usable sources (set deps.mirror or add sources)"
        raise DependencyError(f"could not obtain '{name}':\n      {detail}")

    def prepare(self, name: str) -> Path:
        """Fetch and unpack the tool. Returns the local folder that holds its entrypoint."""
        spec = self.spec(name)
        artifact = self.fetch(name)
        if spec.archive == "zip":
            out_dir = self._tool_dir(spec) / "extracted"
            marker = out_dir / ".sha256"
            if not (marker.is_file() and marker.read_text().strip() == sha256_file(artifact)):
                shutil.rmtree(out_dir, ignore_errors=True)
                out_dir.mkdir(parents=True)
                with zipfile.ZipFile(artifact) as zf:
                    for member in zf.namelist():
                        dest = (out_dir / member).resolve()
                        if not dest.is_relative_to(out_dir.resolve()):
                            raise DependencyError(f"{name}: archive member escapes the folder: {member}")
                    zf.extractall(out_dir)
                marker.write_text(sha256_file(artifact))
        else:
            out_dir = self._tool_dir(spec) / "extracted"
            out_dir.mkdir(parents=True, exist_ok=True)
            dest = out_dir / spec.entrypoint
            if not dest.is_file():
                shutil.copyfile(artifact, dest)
        if not (out_dir / spec.entrypoint).is_file():
            raise DependencyError(f"{name}: entrypoint {spec.entrypoint} not found after unpacking")
        return out_dir

    def stage(self, name: str, target, av_wait: float | None = None) -> str:
        """Copy the tool to the target and return the entrypoint path on the target.

        After copying, wait briefly and check the entrypoint still exists. If endpoint
        protection removed it, raise PreventedError: that is a result, not a failure.
        """
        spec = self.spec(name)
        if target.os not in spec.platforms:
            raise DependencyError(f"tool '{name}' does not support {target.os}")
        local_dir = self.prepare(name)
        remote_dir = target.join(target.tools_dir, spec.name, spec.version)
        for path in sorted(p for p in local_dir.rglob("*") if p.is_file() and p.name != ".sha256"):
            rel = path.relative_to(local_dir).as_posix().split("/")
            target.put_file(path, target.join(remote_dir, *rel))
        entry = target.join(remote_dir, *spec.entrypoint.split("/"))
        time.sleep(av_wait if av_wait is not None else (5 if spec.av_sensitive else 1))
        if not target.exists(entry):
            raise PreventedError(f"{name} was removed from {entry} right after staging (quarantined?)")
        return entry

    # ------------------------------------------------------------------ pin & bundle
    def pin(self, name: str) -> list[tuple[str, str]]:
        """Download from every reachable source and return (source, sha256). Does not edit the manifest."""
        spec = self.spec(name)
        results = []
        for kind, location in self._candidate_locations(spec):
            if kind == "upstream" and not self.allow_internet:
                results.append((location, "skipped: needs --allow-internet"))
                continue
            with tempfile.TemporaryDirectory() as tmp:
                dest = Path(tmp) / "artifact"
                try:
                    if kind == "local":
                        shutil.copyfile(location, dest)
                    else:
                        self.download(location, dest)
                    results.append((location, sha256_file(dest)))
                except (OSError, requests.RequestException) as exc:
                    results.append((location, f"error: {exc}"))
        return results

    def bundle(self, names: list[str], out_zip: Path) -> list[str]:
        """Write an offline bundle laid out like a mirror. Unzip it and point deps.mirror at it."""
        added = []
        out_zip.parent.mkdir(parents=True, exist_ok=True)
        with zipfile.ZipFile(out_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            for name in sorted(set(names)):
                spec = self.spec(name)
                artifact = self.fetch(name)
                rel = self.mirror_relpath(spec)
                zf.write(artifact, rel)
                added.append(rel)
        return added
