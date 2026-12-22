"""What the dashboard shows. "kev-triage ui" opens it."""

from __future__ import annotations

import csv
import io
import json
import re
from datetime import date

from . import cli
from .feeds import FeedError, load
from .findings import CVE, Finding, InputError, read
from .rank import DAYS, NAMES, Ranked, actions, chance, compare, rank, read_assets
from .webapp import UserError, uploads

APP = {
    "name": "kev-triage", "colors": ["#2f7033", "#9fd89c", "#1c4720"], "icon": "target", "nav": "top",
    "about": "A scanner finds hundreds of vulnerabilities. This shows the few to fix first: those that attackers really use.",
    "foot": "Only CVE numbers are sent, to FIRST for the EPSS value. Names of your systems stay here.",
    "tabs": [
        {"id": "plan", "form": "bar", "icon": "plan", "title": "Patch plan", "looks": [["target", "On the CISA list of attacked vulnerabilities"], ["warn", "Used by ransomware groups"], ["pulse", "Chance of attacks in the next 30 days"], ["globe", "Reachable from the internet"]], "label": "Patch plan", "text": "Choose the result of your scanner.", "button": "Make patch plan", "example": True,
         "fields": [{"name": "files", "type": "files", "many": True, "label": "Scan results", "hint": "Trivy or Grype as JSON, SARIF, or a CSV with CVE numbers"},
                    {"name": "assets", "type": "area", "rows": 5, "label": "Your systems", "hint": "Name, internet or internal, and yes if important. Stars are allowed", "value": "web-*,internet,yes\ndb-*,internal,yes\n*,internal,"}],
         "empty": ["What has to be fixed this week?", "Every finding is checked against the CISA list of attacked vulnerabilities and the EPSS forecast."]},
        {"id": "cve", "icon": "search", "title": "Look up a CVE", "label": "Look up a CVE", "text": "You read about a vulnerability in the news and want to know if it matters.", "button": "Look up", "example": True,
         "fields": [{"name": "text", "type": "area", "rows": 5, "label": "CVE numbers", "hint": "Any text that has CVE numbers in it", "placeholder": "CVE-2021-44228"}],
         "empty": ["Is it being attacked?", "Paste one number or a whole article."]},
    ],
}
LEVEL = {1: "critical", 2: "high", 3: "medium", 4: "low"}
WORD = {1: "Now", 2: "This week", 3: "This month", 4: "Later"}
EXAMPLE = """web-01,CVE-2021-44228,log4j-core,2.14.1,2.17.1,10.0
web-01,CVE-2023-44487,nginx,1.24.0,1.25.3,7.5
web-02,CVE-2024-6387,openssh-server,9.6p1,9.8p1,8.1
hr-app,CVE-2023-4863,libwebp,1.2.4,1.3.2,8.8
hr-app,CVE-2019-10744,lodash,4.17.11,4.17.12,9.1
db-01,CVE-2022-37434,zlib,1.2.11,1.2.13,9.8
db-01,CVE-2023-38545,curl,7.88.0,8.4.0,9.8"""


def _plan(findings: list[Finding], assets: list) -> dict:
    if not findings:
        raise UserError("No CVE numbers found in this file.")
    try:
        feeds = load([f.cve for f in findings])
    except FeedError as e:
        raise UserError(f"{e}")
    ranked = rank(findings, feeds, assets)
    count = {g: sum(r.group == g for r in ranked) for g in NAMES}
    groups = []
    todo = actions(ranked)
    for g in NAMES:
        items = [_action(x) for x in todo if x[0] == g]
        due = min((r.due for r in ranked if r.group == g), default=None)
        groups.append({"title": WORD[g], "level": LEVEL[g], "note": f"until {due}" if due else "", "items": items})
    title = f"{count[1]} to fix now" if count[1] else f"{count[2]} to fix this week" if count[2] else "Nothing urgent"
    return {"verdict": {"level": "bad" if count[1] else "warn" if count[2] else "good", "title": title, "text": cli.summary(ranked) + "".join(f" Note: {n}." for n in feeds.notes)},
            "stats": [[count[g], WORD[g].lower()] for g in NAMES], "view": "board", "visual": _map(ranked), "groups": groups,
            "downloads": [{"label": "Save plan to print", "name": "patch-plan.html", "text": cli.html_report(ranked, feeds.kev_version)}, {"label": "Save as CSV", "name": "findings.csv", "text": "\ufeff" + cli.csv_report(ranked)}]}


def _map(ranked: list[Ranked]) -> dict | None:
    """CVSS against the chance of attacks. Shows why a high CVSS alone is a bad reason to hurry."""
    seen, points = set(), []
    for r in ranked:
        c = r.finding
        if c.cve in seen or c.cvss is None or r.epss is None:
            continue
        seen.add(c.cve)
        points.append({"x": r.epss, "y": c.cvss, "level": LEVEL[r.group], "label": f"{c.package or c.cve}", "tip": f"{c.cve} {c.package}, CVSS {c.cvss:g}, EPSS {chance(r.epss)}" + (", attacked" if r.kev else "")})
    if not points:
        return None
    return {"type": "scatter", "title": "Danger against severity", "text": "Attackers use what is on the right. What is high up on the left sounds bad, but can wait.", "points": points[:400][::-1],
            "key": [[LEVEL[g], WORD[g]] for g in WORD]}


def _action(x: tuple[int, str, str, str, list[Ranked]]) -> dict:
    g, asset, package, fix, rs = x
    first = next(r for r in rs if r.group == g)
    why = "; ".join(first.reasons)
    return {"level": LEVEL[g], "word": WORD[g], "title": f"{asset}: " + (f"update {package} to {fix}" if fix else f"{package}, no fixed version known"), "text": why[:1].upper() + why[1:] + ".",
            "tags": [r.finding.cve + (f" CVSS {r.finding.cvss:g}" if r.finding.cvss is not None else "") for r in rs[:12]] + ([f"and {len(rs) - 12} more"] if len(rs) > 12 else [])}


def plan(q: dict) -> dict:
    if q.get("example"):
        rows = [Finding(c, a, p, v, f, float(s)) for a, c, p, v, f, s in csv.reader(io.StringIO(EXAMPLE))]
    text = q.get("assets", "") if not q.get("example") else APP["tabs"][0]["fields"][1]["value"]
    try:
        with uploads([{"name": "assets.csv", "data": _b64("asset,exposure,critical\n" + text)}]) as p:
            assets = read_assets(p[0])
        if not q.get("example"):
            with uploads(q.get("files")) as files:
                if not files:
                    raise UserError("Choose the result of your scanner first.")
                rows = [f for p in files for f in read(p)]
    except InputError as e:
        raise UserError(re.sub(r"\S*[/\\](?=[^/\\\s]+)", "", str(e)).replace("assets.csv", "Your systems"))
    return _plan(rows, assets)


def _b64(s: str) -> str:
    import base64
    return base64.b64encode(s.encode()).decode()


def cve(q: dict) -> dict:
    text = "CVE-2021-44228, CVE-2023-38545, CVE-2019-10744" if q.get("example") else q.get("text", "")
    ids = list(dict.fromkeys(m.upper() for m in CVE.findall(text)))[:200]
    if not ids:
        raise UserError("No CVE number found. It looks like CVE-2021-44228.")
    try:
        feeds = load(ids)
    except FeedError as e:
        raise UserError(str(e))
    items = []
    for r in rank([Finding(i) for i in ids], feeds):
        k, p = feeds.kev.get(r.finding.cve), r.epss
        items.append({"level": LEVEL[r.group], "word": "Attacked" if k else "Likely" if (p or 0) >= 0.5 else "Possible" if (p or 0) >= 0.1 else "Quiet", "title": r.finding.cve + (f": {k.get('vulnerabilityName', '')}" if k else ""),
                      "text": (f"On the CISA list since {k.get('dateAdded')}. {k.get('requiredAction', '')}" if k else "Not on the CISA list of attacked vulnerabilities."),
                      "tags": [f"EPSS {chance(p) if p >= 0.01 else 'under 1%'}" if p is not None else "no EPSS value", "ransomware" if r.ransomware else "", k.get("product", "") if k else ""]})
    n = sum(r in feeds.kev for r in ids)
    return {"verdict": {"level": "bad" if n else "info", "title": f"{n} of {len(ids)} are attacked" if n else "No known attacks", "text": f"KEV list {feeds.kev_version}, looked up on {date.today()}." + "".join(f" Note: {x}." for x in feeds.notes)},
            "groups": [{"title": "Vulnerabilities", "items": items}], "fill": {"text": text}}


ACTIONS = {"plan": plan, "cve": cve}
