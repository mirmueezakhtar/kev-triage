from __future__ import annotations

import argparse
import csv
import html
import io
import json
import sys
from datetime import date
from pathlib import Path

from . import __version__
from .feeds import FeedError, load
from .findings import InputError, read
from .rank import DAYS, NAMES, Ranked, actions, compare, rank, read_assets
from .term import paint


def row(r: Ranked) -> dict:
    f = r.finding
    return {"group": r.group, "do": NAMES[r.group], "due": r.due.isoformat(), "cve": f.cve, "asset": f.asset, "package": f.package, "version": f.version, "fixed": f.fixed,
            "cvss": f.cvss, "epss": r.epss, "kev": r.kev, "ransomware": r.ransomware, "exposure": r.asset.exposure, "reason": "; ".join(r.reasons)}


def summary(ranked: list[Ranked]) -> str:
    c = compare(ranked)
    text = f"{len(ranked)} findings, {c['cves']} different CVEs. {c['first']} need work now or this week."
    if c["cvss9"]:
        text += f" With the rule 'CVSS 9 and more first' it would be {c['cvss9']}"
        text += f", and {c['missed']} that attackers really use would be left out." if c["missed"] else "."
    return text


def text_report(ranked: list[Ranked], limit: int) -> str:
    out = [summary(ranked)]
    for g in (1, 2, 3, 4):
        rows = [r for r in ranked if r.group == g]
        if not rows:
            continue
        out.append(f"\n{NAMES[g].upper()}  (until {rows[0].due}, {len(rows)} findings)")
        if g == 4:
            continue
        for r in rows[:limit]:
            f = r.finding
            what = " ".join(x for x in (f.package, f.version) if x) + (f" -> {f.fixed}" if f.fixed else "")
            out.append(f"  {f.cve:16} {f.asset[:28]:28} {what}\n                   {'; '.join(r.reasons)}")
        if len(rows) > limit:
            out.append(f"  ... and {len(rows) - limit} more, see --csv or --limit")
    return "\n".join(out)


def csv_report(ranked: list[Ranked]) -> str:
    buf = io.StringIO()
    w = csv.DictWriter(buf, list(row(ranked[0])) if ranked else ["cve"])
    w.writeheader()
    for r in ranked:
        w.writerow({k: "'" + v if isinstance(v, str) and v[:1] in tuple("=+-@") else v for k, v in row(r).items()})     # must not run as a formula in Excel
    return buf.getvalue()


def html_report(ranked: list[Ranked], version: str) -> str:
    e, color = html.escape, {1: "#a1141c", 2: "#b4460b", 3: "#7a6200", 4: "#5c6672"}
    link = lambda c: f'<a href="https://nvd.nist.gov/vuln/detail/{e(c)}">{e(c)}</a>'
    parts = []
    for g, asset, package, fix, rs in actions(ranked):
        if g == 4:
            continue
        cves = "".join(f"<li>{link(r.finding.cve)} {e(r.title)}<br><small>{e('; '.join(r.reasons))}</small></li>" for r in rs if r.group < 4)
        rest = sum(r.group == 4 for r in rs)
        parts.append(f'<tr><td style="color:{color[g]};font-weight:600">{NAMES[g]}<br><small>{min(r.due for r in rs)}</small></td><td>{e(asset)}</td><td><b>{e(package)}</b><br>'
                     f'{"update to " + e(fix) if fix else "no fixed version known"}</td><td><ul>{cves}</ul>{f"<small>and {rest} less urgent</small>" if rest else ""}</td></tr>')
    return ('<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>Patch plan</title><style>body{font:15px/1.5 system-ui,sans-serif;max-width:1100px;'
            'margin:28px auto;padding:0 16px;color:#1d2430}table{border-collapse:collapse;width:100%}td{border-top:1px solid #dfe3e8;padding:9px 14px 9px 0;vertical-align:top}ul{margin:0;padding-left:18px}'
            f'small{{color:#5c6672}}</style><h1>Patch plan</h1><p>{e(summary(ranked))}</p><p><small>KEV list {e(version)}, made on {date.today()}</small></p><table>{"".join(parts)}</table></html>')


def _ui(argv: list[str]) -> int:
    from .dashboard import APP, ACTIONS
    from .webapp import serve
    p = argparse.ArgumentParser(prog="kev-triage ui", description="Opens the dashboard in the browser.")
    p.add_argument("--port", type=int, default=0, help="default: a free one")
    p.add_argument("--no-browser", action="store_true", help="only print the address")
    a = p.parse_args(argv)
    return serve(APP, ACTIONS, a.port, not a.no_browser)


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv[:1] == ["ui"]:
        return _ui(argv[1:])
    p = argparse.ArgumentParser(prog="kev-triage", description="Which vulnerability first? Sorts scanner findings by what attackers really use.", epilog="'kev-triage ui' opens the dashboard in the browser.")
    p.add_argument("--version", action="version", version=__version__)
    p.add_argument("files", nargs="+", help="result of Trivy, Grype (JSON), SARIF, or a CSV with CVE numbers")
    p.add_argument("--assets", metavar="FILE", help="CSV with the columns asset, exposure (internet, internal) and critical (yes)")
    p.add_argument("--json", action="store_true")
    p.add_argument("--csv", metavar="FILE", help="write all findings as CSV")
    p.add_argument("--html", metavar="FILE", help="write a patch plan as a web page")
    p.add_argument("--limit", type=int, default=15, help="findings per group in the text (default 15)")
    p.add_argument("--days", metavar="A,B,C,D", help="days for the four groups (default " + ",".join(str(d) for d in DAYS.values()) + ")")
    p.add_argument("--kev", metavar="FILE", help="KEV list from a file")
    p.add_argument("--epss", metavar="FILE", help="EPSS scores from a file (CSV or CSV.gz)")
    p.add_argument("--offline", action="store_true", help="only use saved lists")
    p.add_argument("--fail-on", type=int, choices=[1, 2, 3], help="exit code 1 if there is a finding in this group or a more urgent one")
    a = p.parse_args(argv)
    try:
        days = None
        if a.days:
            n = [int(x) for x in a.days.split(",")]
            if len(n) != 4 or n != sorted(n) or n[0] < 0:
                raise InputError("--days needs four numbers that do not get smaller, like 3,7,30,90")
            days = dict(zip((1, 2, 3, 4), n))
        findings = [f for file in a.files for f in read(file)]
        assets = read_assets(a.assets) if a.assets else []
        feeds = load([f.cve for f in findings], a.kev, a.epss, a.offline)
        ranked = rank(findings, feeds, assets, days=days)
        if a.csv:
            Path(a.csv).write_text(csv_report(ranked), encoding="utf-8-sig", newline="")
        if a.html:
            Path(a.html).write_text(html_report(ranked, feeds.kev_version), encoding="utf-8")
    except (InputError, FeedError, OSError, ValueError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    for n in feeds.notes:
        print(f"note: {n}", file=sys.stderr)
    if a.json:
        print(json.dumps([row(r) for r in ranked], indent=2, ensure_ascii=False))
    else:
        print(paint(text_report(ranked, a.limit)))
        if not a.assets and ranked:
            print("\nTip: say with --assets which systems can be reached from the internet. Without it, all count as reachable.")
    return 1 if a.fail_on and any(r.group <= a.fail_on for r in ranked) else 0
