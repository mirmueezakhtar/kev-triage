"""Puts every finding into one of four groups, with the reason in words."""

from __future__ import annotations

import csv
import fnmatch
import io
import re
from dataclasses import dataclass, field
from datetime import date, timedelta
from pathlib import Path

from .feeds import Feeds
from .findings import Finding, InputError

NAMES = {1: "now", 2: "this week", 3: "this month", 4: "normal updates"}
DAYS = {1: 3, 2: 7, 3: 30, 4: 90}


@dataclass
class Asset:
    exposure: str = "unknown"       # internet, internal or unknown
    critical: bool = False


@dataclass
class Ranked:
    finding: Finding
    group: int
    due: date
    reasons: list[str] = field(default_factory=list)
    kev: bool = False
    ransomware: bool = False
    epss: float | None = None
    asset: Asset = field(default_factory=Asset)
    title: str = ""


def read_assets(path: str | Path) -> list[tuple[str, Asset]]:
    """CSV with asset, exposure, critical. The name can have stars, the first line that fits counts."""
    out = []
    try:
        rows = list(csv.DictReader(io.StringIO(Path(path).read_text(encoding="utf-8-sig"))))
    except (OSError, UnicodeDecodeError) as e:
        raise InputError(f"cannot read {path}: {e}")
    for n, r in enumerate(rows, 2):
        r = {(k or "").strip().lower(): (v or "").strip() for k, v in r.items() if isinstance(v, str) or v is None}
        exposure = r.get("exposure", "").lower() or "unknown"
        if not r.get("asset") or exposure not in ("internet", "internal", "unknown"):
            raise InputError(f"{path}, line {n}: needs an asset and the exposure internet, internal or unknown")
        out.append((r["asset"], Asset(exposure, r.get("critical", "").lower() in ("yes", "true", "1", "x"))))
    return out


def chance(p: float) -> str:
    return "over 99%" if p > 0.99 else f"{p:.0%}"


def rank(findings: list[Finding], feeds: Feeds, assets: list[tuple[str, Asset]] | None = None, today: date | None = None, days: dict[int, int] | None = None) -> list[Ranked]:
    today, days, out = today or date.today(), {**DAYS, **(days or {})}, []
    for f in findings:
        a = next((x for name, x in assets or [] if fnmatch.fnmatch(f.asset.lower(), name.lower())), Asset())
        k, p = feeds.kev.get(f.cve), feeds.epss.get(f.cve)
        r = Ranked(f, 4, today, kev=bool(k), epss=p, asset=a)
        open_ = a.exposure != "internal"        # unknown counts as reachable, a wrong guess must not hide anything
        if k:
            r.title = k.get("vulnerabilityName", "")
            r.ransomware = k.get("knownRansomwareCampaignUse") == "Known"
            r.group = 1 if open_ or r.ransomware or a.critical else 2
            r.reasons.append(f"attacked for sure, on the CISA list since {k.get('dateAdded', '?')}")
            if r.ransomware:
                r.reasons.append("used by ransomware groups")
        elif p is not None and p >= 0.5:
            r.group = 2 if open_ or a.critical else 3
            r.reasons.append(f"{chance(p)} chance of attacks in the next 30 days")
        elif p is not None and p >= 0.1:
            r.group = 3
            r.reasons.append(f"{chance(p)} chance of attacks in the next 30 days")
        elif (f.cvss or 0) >= 9 and (a.exposure == "internet" or a.critical):
            r.group = 3
            r.reasons.append(f"no sign of attacks yet, but CVSS {f.cvss:g} on an important or open system")
        elif p is None and (f.cvss or 0) >= 9:
            r.group = 3
            r.reasons.append(f"CVSS {f.cvss:g} and no EPSS value, which happens with very new entries")
        else:
            r.reasons.append("no sign of attacks" + (f", EPSS {p:.1%}" if p is not None else ", no EPSS value"))
        if a.exposure == "internet":
            r.reasons.append("reachable from the internet")
        if a.critical:
            r.reasons.append("important system")
        if not f.fixed and r.group < 4:
            r.reasons.append("no fixed version known, so look for a workaround or take it off the network")
        r.due = today + timedelta(days=days[r.group])
        out.append(r)
    return sorted(out, key=lambda r: (r.group, not r.ransomware, not r.kev, r.asset.exposure != "internet", -(r.epss or 0), -(r.finding.cvss or 0), r.finding.asset, r.finding.cve))


def compare(ranked: list[Ranked]) -> dict[str, int]:
    """What the usual rule 'first everything with CVSS 9 and more' would have done."""
    cves = {r.finding.cve: r for r in ranked}.values()
    return {"cves": len(cves), "cvss9": sum((r.finding.cvss or 0) >= 9 for r in cves), "first": len({r.finding.cve for r in ranked if r.group <= 2}),
            "kev": sum(r.kev for r in cves), "missed": sum(r.kev and (r.finding.cvss or 0) < 9 for r in cves)}


def actions(ranked: list[Ranked]) -> list[tuple[int, str, str, str, list[Ranked]]]:
    """One update often closes many findings: [(group, asset, package, version to install, findings)]"""
    groups: dict[tuple, list[Ranked]] = {}
    for r in ranked:
        groups.setdefault((r.finding.asset, r.finding.package or r.finding.cve, r.finding.version), []).append(r)
    rows = []
    for (asset, package, _), rs in groups.items():
        fixes = sorted({r.finding.fixed for r in rs if r.finding.fixed}, key=_version)
        rows.append((min(r.group for r in rs), asset, package, fixes[-1] if fixes else "", rs))
    return sorted(rows, key=lambda x: (x[0], -len(x[4]), x[1], x[2]))


def _version(v: str) -> list:
    return [(1, int(x), "") if x.isdigit() else (0, 0, x) for x in re.findall(r"\d+|[a-z]+", v.lower())]
