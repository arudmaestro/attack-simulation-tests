from __future__ import annotations

import hashlib
import zipfile

import pytest

from simtest.deps import DependencyError, PreventedError, Resolver


@pytest.fixture
def mirror(tmp_path):
    """A mirror folder holding tool/1.0/Tool.zip with tool64.exe and Eula.txt inside."""
    root = tmp_path / "mirror"
    (root / "tool" / "1.0").mkdir(parents=True)
    artifact = root / "tool" / "1.0" / "Tool.zip"
    with zipfile.ZipFile(artifact, "w") as zf:
        zf.writestr("tool64.exe", b"MZ fake tool")
        zf.writestr("Eula.txt", b"terms")
    return root, hashlib.sha256(artifact.read_bytes()).hexdigest(), artifact.read_bytes()


def manifest(sha):
    return {"tools": {"tool": {
        "description": "test tool", "version": "1.0", "platforms": ["windows"], "license": "x",
        "sources": ["mirror://tool/1.0/Tool.zip", "https://example.invalid/Tool.zip"],
        "sha256": sha, "archive": "zip", "entrypoint": "tool64.exe",
    }}}


def resolver(tmp_path, sha, mirror_dir="", **kw):
    return Resolver(manifest(sha), cache_dir=tmp_path / "cache", mirror=str(mirror_dir), log=lambda m: None, **kw)


def test_fetch_from_mirror_and_stage(tmp_path, mirror, fake_target_cls):
    root, sha, _ = mirror
    r = resolver(tmp_path, sha, root)
    target = fake_target_cls(tmp_path)
    entry = r.stage("tool", target, av_wait=0)
    assert entry == "C:\\SimTest\\tools\\tool\\1.0\\tool64.exe"
    assert "C:\\SimTest\\tools\\tool\\1.0\\Eula.txt" in target.files


def test_hash_mismatch_is_refused(tmp_path, mirror):
    root, _, _ = mirror
    r = resolver(tmp_path, "0" * 64, root)
    with pytest.raises(DependencyError, match="sha256 mismatch"):
        r.fetch("tool")


def test_unpinned_needs_explicit_flag(tmp_path, mirror):
    root, _, _ = mirror
    with pytest.raises(DependencyError, match="no pinned sha256"):
        resolver(tmp_path, "REPLACE_ME", root).fetch("tool")
    assert resolver(tmp_path, "REPLACE_ME", root, allow_unpinned=True).fetch("tool").is_file()


def test_upstream_only_with_allow_internet(tmp_path, mirror):
    _, sha, data = mirror
    calls = []

    def fake_download(url, dest):
        calls.append(url)
        dest.write_bytes(data)

    with pytest.raises(DependencyError, match="internet downloads are off"):
        resolver(tmp_path, sha, downloader=fake_download).fetch("tool")
    assert calls == []

    path = resolver(tmp_path, sha, allow_internet=True, downloader=fake_download).fetch("tool")
    assert calls == ["https://example.invalid/Tool.zip"] and path.is_file()

    # Second call is served from the cache.
    resolver(tmp_path, sha, allow_internet=True, downloader=fake_download).fetch("tool")
    assert len(calls) == 1


def test_quarantine_is_reported_as_prevented(tmp_path, mirror, fake_target_cls):
    root, sha, _ = mirror
    target = fake_target_cls(tmp_path, quarantine={"tool64.exe"})
    with pytest.raises(PreventedError):
        resolver(tmp_path, sha, root).stage("tool", target, av_wait=0)


def test_wrong_platform(tmp_path, mirror, fake_target_cls):
    root, sha, _ = mirror
    with pytest.raises(DependencyError, match="does not support linux"):
        resolver(tmp_path, sha, root).stage("tool", fake_target_cls(tmp_path, os_name="linux"), av_wait=0)


def test_bundle_uses_mirror_layout(tmp_path, mirror):
    root, sha, _ = mirror
    out = tmp_path / "bundle.zip"
    added = resolver(tmp_path, sha, root).bundle(["tool"], out)
    assert added == ["tool/1.0/Tool.zip"]
    assert zipfile.ZipFile(out).namelist() == ["tool/1.0/Tool.zip"]


def test_real_manifest_loads(repo_root):
    from simtest.loader import load_manifest

    r = Resolver(load_manifest(repo_root), cache_dir="/nonexistent", log=lambda m: None)
    assert r.spec("procdump").entrypoint == "procdump64.exe"


def test_nested_entrypoint_uses_target_separator(tmp_path, fake_target_cls):
    root = tmp_path / "mirror"
    (root / "tool" / "1.0").mkdir(parents=True)
    artifact = root / "tool" / "1.0" / "Tool.zip"
    with zipfile.ZipFile(artifact, "w") as zf:
        zf.writestr("x64/tool.exe", b"MZ")
    sha = hashlib.sha256(artifact.read_bytes()).hexdigest()
    m = manifest(sha)
    m["tools"]["tool"]["entrypoint"] = "x64/tool.exe"
    r = Resolver(m, cache_dir=tmp_path / "cache", mirror=str(root), log=lambda msg: None)
    target = fake_target_cls(tmp_path)
    assert r.stage("tool", target, av_wait=0) == "C:\\SimTest\\tools\\tool\\1.0\\x64\\tool.exe"
