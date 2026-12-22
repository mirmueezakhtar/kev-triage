"""The two public lists: KEV (what is attacked for sure) and EPSS (how likely it is in the next 30 days).

Both are kept in a folder and loaded again when they are older than a day. Only CVE numbers are sent, and only to FIRST.
"""

from __future__ import annotations

import csv
import gzip
import io
import json
import os
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path

KEV_URLS = ("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
            "https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json")    # official copy on GitHub
EPSS_URL = "https://api.first.org/data/v1/epss?cve="
CACHE = Path(os.environ.get("KEV_TRIAGE_CACHE", Path.home() / ".cache" / "kev-triage"))
DAY = 86400


class FeedError(Exception):
    pass


@dataclass
class Feeds:
    kev: dict[str, dict] = field(default_factory=dict)
    kev_version: str = ""
    epss: dict[str, float] = field(default_factory=dict)
    notes: list[str] = field(default_factory=list)


def get(url: str) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": "kev-triage/1.0"})
    with urllib.request.urlopen(req, timeout=30) as r:
        return r.read(100_000_000)


def parse_kev(data: bytes) -> tuple[dict[str, dict], str]:
    d = json.loads(data)
    if not isinstance(d, dict) or not isinstance(d.get("vulnerabilities"), list):
        raise ValueError("this is not the KEV list")
    return {v["cveID"].upper(): v for v in d["vulnerabilities"]}, str(d.get("catalogVersion", ""))


def parse_epss_file(data: bytes) -> dict[str, float]:
    """The daily CSV of FIRST, also as .gz. The first line is a comment with the date."""
    text = (gzip.decompress(data) if data[:2] == b"\x1f\x8b" else data).decode()
    rows = csv.DictReader(line for line in io.StringIO(text) if not line.startswith("#"))
    return {r["cve"].upper(): float(r["epss"]) for r in rows}


def load(cves: list[str], kev_file: str | None = None, epss_file: str | None = None, offline: bool = False, cache: Path | None = None) -> Feeds:
    cache, f = cache or CACHE, Feeds()
    try:
        if kev_file:
            f.kev, f.kev_version = parse_kev(Path(kev_file).read_bytes())
        else:
            f.kev, f.kev_version = _kev(cache, offline, f.notes)
        f.epss = parse_epss_file(Path(epss_file).read_bytes()) if epss_file else _epss(sorted(set(cves)), cache, offline, f.notes)
    except (OSError, ValueError, KeyError, EOFError) as e:
        raise FeedError(str(e))
    return f


def _kev(cache: Path, offline: bool, notes: list[str]) -> tuple[dict[str, dict], str]:
    file = cache / "kev.json"
    if file.exists() and (offline or time.time() - file.stat().st_mtime < DAY):
        return parse_kev(file.read_bytes())
    error = "no saved copy" if offline else ""
    for url in () if offline else KEV_URLS:
        try:
            data = get(url)
            out = parse_kev(data)
            cache.mkdir(parents=True, exist_ok=True)
            file.write_bytes(data)
            return out
        except (OSError, ValueError) as e:
            error = str(e)
    if file.exists():
        notes.append(f"the KEV list could not be loaded ({error}), using the copy from {time.strftime('%Y-%m-%d', time.localtime(file.stat().st_mtime))}")
        return parse_kev(file.read_bytes())
    # without this list the result would look safe and be wrong
    raise FeedError(f"the KEV list could not be loaded: {error}. Download it by hand and use --kev FILE")


def _epss(cves: list[str], cache: Path, offline: bool, notes: list[str]) -> dict[str, float]:
    file = cache / "epss.json"
    try:
        saved = json.loads(file.read_text())
    except (OSError, ValueError):
        saved = {}
    now = time.time()
    missing = [] if offline else [c for c in cves if now - saved.get(c, [0, 0])[1] > DAY]
    try:
        for i in range(0, len(missing), 100):        # the API takes 100 at a time
            part = missing[i:i + 100]
            answer = {x["cve"].upper(): float(x["epss"]) for x in json.loads(get(EPSS_URL + ",".join(part)))["data"]}
            for c in part:
                saved[c] = [answer.get(c), now]
    except (OSError, ValueError, KeyError, TypeError) as e:
        notes.append(f"EPSS could not be loaded ({e}), some findings have no value")
    if missing:
        try:
            cache.mkdir(parents=True, exist_ok=True)
            file.write_text(json.dumps(saved))
        except OSError:
            pass
    return {c: saved[c][0] for c in cves if c in saved and saved[c][0] is not None}
