"""Threat feeds: current known-bad destinations for tests that contact live malicious hosts.

A test asks for destinations with `feed: <kind>` on an input argument. The operator downloads the feed
with `simtest feeds fetch`; the runner picks a small random sample from the local cache at run time and
fills the input. Feed data is never stored in the repository.

Feed content is untrusted. Every value must match a strict format (a plain hostname, or a public IPv4
address and port) before it is cached and again before it is used, so nothing in a feed can become part
of a command.
"""

from __future__ import annotations

import csv
import io
import ipaddress
import json
import random
import re
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable

import requests

WEB_PORTS = {80, 443}
MAX_COUNT = 20                       # destinations per test: enough to test a control, not to flood anyone
MAX_FEED_BYTES = 5_000_000
UPSTREAM_MAX_AGE = timedelta(days=7)  # a feed nobody has updated for a week is treated as dead

KINDS = {
    "c2-domains": "domains used as command-and-control servers",
    "c2-web": "command-and-control servers on ports 80 and 443 (ip:port)",
    "c2-nonstandard": "command-and-control servers on other ports (ip:port)",
}

# Addresses protective DNS services answer with instead of the real one. Add your own block page or
# sinkhole addresses with feeds.block_addresses in the config.
KNOWN_BLOCK_ADDRESSES = {
    **{f"146.112.61.{n}": "Cisco Umbrella block page" for n in range(104, 111)},
    "72.5.65.111": "Palo Alto Networks DNS sinkhole",
}

_LABEL = r"[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?"
DOMAIN_RE = re.compile(rf"(?=.{{4,253}}\Z)(?:{_LABEL}\.)+[a-z](?:[a-z0-9-]{{0,61}}[a-z0-9])\Z")


class FeedError(Exception):
    """The feed is missing, stale or could not be read. Tests that need it are skipped."""


@dataclass(frozen=True)
class Source:
    name: str
    homepage: str
    terms: str
    repo: str
    branch: str
    files: dict[str, str]      # role -> path in the repository

    def raw_url(self, role: str) -> str:
        return f"https://raw.githubusercontent.com/{self.repo}/{self.branch}/{self.files[role]}"

    def commits_url(self, role: str) -> str:
        return f"https://api.github.com/repos/{self.repo}/commits?path={self.files[role]}&sha={self.branch}&per_page=1"


# The 7-day files. The domain file is the maintainer's filtered one, without commonly abused legitimate services.
C2INTELFEEDS = Source(
    name="C2IntelFeeds",
    homepage="https://github.com/drb-ra/C2IntelFeeds",
    terms="CC BY-NC-SA 4.0: non-commercial use only, with attribution",
    repo="drb-ra/C2IntelFeeds",
    branch="master",
    files={"domains": "feeds/domainC2s-filter-abused.csv", "ip_ports": "feeds/IPPortC2s.csv"},
)


# ---------------------------------------------------------------------- values
def check_value(kind: str, value: str, allow_private: bool = False) -> str:
    """Return the value in canonical form, or raise ValueError. allow_private is for operator-supplied lab hosts."""
    value = value.strip().lower()
    if kind == "c2-domains":
        value = value.rstrip(".")
        if not DOMAIN_RE.match(value):
            raise ValueError(f"not a plain domain name: {value[:80]!r}")
        return value
    host, sep, port_text = value.partition(":")
    if not sep or not re.fullmatch(r"[0-9]{1,5}", port_text):
        raise ValueError(f"not an ip:port pair: {value[:80]!r}")
    try:
        ip = ipaddress.IPv4Address(host)
    except ValueError:
        raise ValueError(f"not an IPv4 address: {host[:80]!r}") from None
    port = int(port_text)
    if not 1 <= port <= 65535:
        raise ValueError(f"port out of range: {port}")
    if not allow_private and (not ip.is_global or ip.is_multicast):
        raise ValueError(f"not a public address: {ip}")
    return f"{ip}:{port}"


def parse_domains(text: str) -> list[dict[str, str]]:
    """Rows of the C2 domain file. Fronting and fronted domains belong to legitimate sites, so they are left out."""
    out, seen = [], set()
    for row in csv.reader(io.StringIO(text)):
        if len(row) < 2 or row[0].startswith("#") or "front" in row[1].lower():
            continue
        try:
            value = check_value("c2-domains", row[0])
        except ValueError:
            continue
        if value not in seen:
            seen.add(value)
            out.append({"value": value, "note": _note(row[1])})
    return out


def parse_ip_ports(text: str) -> list[dict[str, str]]:
    out, seen = [], set()
    for row in csv.reader(io.StringIO(text)):
        if len(row) < 3 or row[0].startswith("#"):
            continue
        try:
            value = check_value("c2-web", f"{row[0]}:{row[1]}")
        except ValueError:
            continue
        if value not in seen:
            seen.add(value)
            out.append({"value": value, "note": _note(row[2])})
    return out


def _note(text: str) -> str:
    return re.sub(r"[^A-Za-z0-9 ._/()-]", "", text).strip()[:80]


# ---------------------------------------------------------------------- store
def _now() -> datetime:
    return datetime.now(timezone.utc)


def _http_get(url: str) -> bytes:
    with requests.get(url, stream=True, timeout=30, headers={"User-Agent": "simtest"}) as resp:
        resp.raise_for_status()
        body = b""
        for chunk in resp.iter_content(1 << 16):
            body += chunk
            if len(body) > MAX_FEED_BYTES:
                raise FeedError(f"{url} is larger than {MAX_FEED_BYTES} bytes")
        return body


class FeedStore:
    def __init__(self, cache_dir: str | Path = "~/.simtest/feeds", max_age_hours: float = 24, count: int = 5,
                 block_addresses: list[str] | None = None, source: Source = C2INTELFEEDS,
                 http_get: Callable[[str], bytes] = _http_get):
        self.cache_dir = Path(cache_dir).expanduser()
        self.max_age = timedelta(hours=float(max_age_hours))
        self.count = int(count)
        if not 1 <= self.count <= MAX_COUNT:
            raise FeedError(f"feeds.count must be between 1 and {MAX_COUNT} (got {self.count})")
        self.block_addresses = dict(KNOWN_BLOCK_ADDRESSES)
        for addr in block_addresses or []:
            try:
                self.block_addresses[str(ipaddress.ip_address(str(addr)))] = "listed in feeds.block_addresses"
            except ValueError:
                raise FeedError(f"feeds.block_addresses: {addr!r} is not an IP address") from None
        self.source = source
        self.http_get = http_get

    @property
    def path(self) -> Path:
        return self.cache_dir / f"{self.source.name.lower()}.json"

    # ------------------------------------------------------------------ fetch
    def _upstream_updated(self, role: str) -> datetime:
        try:
            commits = json.loads(self.http_get(self.source.commits_url(role)))
            return datetime.fromisoformat(commits[0]["commit"]["committer"]["date"].replace("Z", "+00:00"))
        except (requests.RequestException, OSError) as exc:
            raise FeedError(f"could not check when {self.source.name} was last updated: {exc}") from exc
        except (ValueError, LookupError, TypeError) as exc:
            raise FeedError(f"could not read when {self.source.name} was last updated ({exc.__class__.__name__})") from exc

    def fetch(self) -> dict[str, Any]:
        """Download the feed, keep what passes every check, and replace the cache."""
        updated = min(self._upstream_updated(role) for role in self.source.files)
        if _now() - updated > UPSTREAM_MAX_AGE:
            raise FeedError(f"{self.source.name} was last updated on {updated:%Y-%m-%d}. Old indicators may belong to "
                            "someone innocent by now, so it was not used.")
        try:
            domains = parse_domains(self.http_get(self.source.raw_url("domains")).decode("utf-8", "replace"))
            pairs = parse_ip_ports(self.http_get(self.source.raw_url("ip_ports")).decode("utf-8", "replace"))
        except (requests.RequestException, OSError) as exc:
            raise FeedError(f"could not download {self.source.name}: {exc}") from exc

        def port(entry: dict[str, str]) -> int:
            return int(entry["value"].rsplit(":", 1)[1])

        entries = {
            "c2-domains": domains,
            "c2-web": [e for e in pairs if port(e) in WEB_PORTS],
            "c2-nonstandard": [e for e in pairs if port(e) not in WEB_PORTS],
        }
        if not any(entries.values()):
            raise FeedError(f"{self.source.name} had no usable entries; its format may have changed")
        data = {
            "source": self.source.name,
            "homepage": self.source.homepage,
            "fetched": _now().isoformat(timespec="seconds"),
            "upstream_updated": updated.isoformat(timespec="seconds"),
            "entries": entries,
        }
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(data, indent=1), encoding="utf-8")
        tmp.replace(self.path)
        return data

    # ------------------------------------------------------------------ read
    def load(self) -> dict[str, Any]:
        """The cached feed, whatever its age. Raises FeedError when there is none."""
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
            datetime.fromisoformat(data["fetched"])
            data["entries"].items()
            return data
        except FileNotFoundError:
            raise FeedError("no threat feed downloaded yet; run: simtest feeds fetch") from None
        except (OSError, ValueError, LookupError, TypeError, AttributeError):
            raise FeedError(f"{self.path} is damaged; run: simtest feeds fetch") from None

    def age(self, data: dict[str, Any]) -> timedelta:
        return _now() - datetime.fromisoformat(data["fetched"])

    def sample(self, kind: str) -> list[dict[str, str]]:
        """A random sample of current destinations. Raises FeedError when the cache is missing, stale or empty."""
        data = self.load()
        age = self.age(data)
        if age > self.max_age or age < timedelta(minutes=-5):
            raise FeedError(f"the threat feed is {age.total_seconds() / 3600:.0f} hours old "
                            f"(maximum {self.max_age.total_seconds() / 3600:.0f}); run: simtest feeds fetch")
        good = []
        for entry in data["entries"].get(kind) or []:
            try:
                good.append({"value": check_value(kind, entry["value"]), "note": _note(str(entry.get("note", ""))),
                             "source": str(data["source"])})
            except (ValueError, LookupError, TypeError, AttributeError):
                continue
        if not good:
            raise FeedError(f"the threat feed has no {kind} entries right now")
        return random.sample(good, min(self.count, len(good)))

    def from_operator(self, kind: str, text: str) -> list[dict[str, str]]:
        """Destinations the operator gave with --arg, held to the same format. Lab addresses are allowed."""
        try:
            values = [check_value(kind, v, allow_private=True) for v in text.split(",") if v.strip()]
        except ValueError as exc:
            raise FeedError(f"--arg value for a {kind} input: {exc}") from None
        if not values or len(values) > MAX_COUNT:
            raise FeedError(f"--arg value for a {kind} input must list 1 to {MAX_COUNT} destinations, separated by commas")
        return [{"value": v, "note": "", "source": "given with --arg"} for v in dict.fromkeys(values)]

    # ------------------------------------------------------------------ results
    def classify(self, status: str, detail: str) -> tuple[str, str]:
        """(result, explanation) for one attempt. result is reached, blocked or inconclusive."""
        if status == "resolved":
            addresses = [a for a in detail.split(",") if a]
            for addr in addresses:
                if addr in self.block_addresses:
                    return "blocked", f"DNS answered {addr} ({self.block_addresses[addr]})"
            if addresses and all(_not_routable(a) for a in addresses):
                return "blocked", f"DNS answered {', '.join(addresses)}, which is not a public address"
            return "reached", f"DNS answered {', '.join(addresses)}"
        if status == "connected":
            return "reached", "the TCP connection opened"
        if status == "denied":
            return "blocked", "this host refused to send it (local firewall or policy)"
        if status == "refused":
            return "inconclusive", "connection refused: offline, or rejected by a firewall"
        if status == "nxdomain":
            return "inconclusive", "no such domain: taken down, or blocked by DNS"
        if status == "timeout":
            return "inconclusive", "no answer: offline, or dropped by a firewall"
        return "inconclusive", "no usable answer" + (f" ({detail})" if detail else "")


def _not_routable(addr: str) -> bool:
    try:
        return not ipaddress.ip_address(addr).is_global
    except ValueError:
        return False


# ---------------------------------------------------------------------- what a test reports
# Tests print one line per attempt: SIMTEST-DEST|<UTC time>|<destination>|<status>|<detail>
DEST_LINE = re.compile(r"^SIMTEST-DEST\|([^|\r\n]*)\|([^|\r\n]*)\|([a-z]+)\|([^\r\n]*?)\r?$", re.MULTILINE)
CONTROL_LINE = re.compile(r"^SIMTEST-CONTROL\|([^|\r\n]*)\|([^|\r\n]*)\|([a-z]+)\|([^\r\n]*?)\r?$", re.MULTILINE)


def read_attempts(stdout: str, chosen: list[dict[str, str]], store: FeedStore) -> list[dict[str, str]]:
    """Match the attempts a test printed to the destinations it was given."""
    seen = {m.group(2): m for m in DEST_LINE.finditer(stdout or "")}
    out = []
    for dest in chosen:
        m = seen.get(dest["value"])
        if m is None:
            out.append({**dest, "time": "", "result": "not attempted", "explanation": "the test did not get to it"})
            continue
        result, explanation = store.classify(m.group(3), m.group(4).strip())
        out.append({**dest, "time": m.group(1), "result": result, "explanation": explanation})
    return out


def control_failed(stdout: str) -> str | None:
    """The harmless control destination that was unreachable too, if any."""
    for m in CONTROL_LINE.finditer(stdout or ""):
        if m.group(3) not in ("resolved", "connected"):
            return m.group(2)
    return None


def summarise(attempts: list[dict[str, str]]) -> str:
    order = ["reached", "blocked", "inconclusive", "not attempted"]
    parts = [f"{n} {r}" for r in order if (n := sum(1 for a in attempts if a["result"] == r))]
    return f"{len(attempts)} live destination(s): " + ", ".join(parts)
