"""Reads the results of scanners: Trivy, Grype, SARIF, Nessus and any CSV with CVE numbers."""

from __future__ import annotations

import csv
import io
import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

CVE = re.compile(r"CVE-\d{4}-\d{4,}", re.I)


class InputError(Exception):
    pass


@dataclass(frozen=True)
class Finding:
    cve: str
    asset: str = ""         # server, image or application
    package: str = ""
    version: str = ""
    fixed: str = ""         # version with the fix
    cvss: float | None = None


def _num(v: Any) -> float | None:
    try:
        n = float(str(v).strip())
    except ValueError:
        return None
    return n if 0 <= n <= 10 else None


def _dict(v: Any) -> dict:
    return v if isinstance(v, dict) else {}


def from_trivy(d: dict) -> list[Finding]:
    out = []
    for r in d.get("Results") or []:
        for v in r.get("Vulnerabilities") or []:
            scores = [s.get(k) for s in _dict(v.get("CVSS")).values() if isinstance(s, dict) for k in ("V4Score", "V3Score") if s.get(k)]
            nvd = _dict(_dict(v.get("CVSS")).get("nvd")).get("V3Score")
            out.append(Finding(v.get("VulnerabilityID", ""), d.get("ArtifactName", ""), v.get("PkgName", ""), v.get("InstalledVersion", ""), v.get("FixedVersion", ""), _num(nvd or max(scores, default=""))))
    return out


def from_grype(d: dict) -> list[Finding]:
    target = _dict(d.get("source")).get("target")
    asset = target.get("userInput", "") if isinstance(target, dict) else str(target or "")
    out = []
    for m in d.get("matches") or []:
        v, a = _dict(m.get("vulnerability")), _dict(m.get("artifact"))
        related = [v, *[r for r in m.get("relatedVulnerabilities") or [] if isinstance(r, dict)]]
        # Grype names GitHub advisories (GHSA) first and the CVE under "related"
        cve = next((r["id"] for r in related if CVE.fullmatch(str(r.get("id", "")))), "")
        scores = [_num(_dict(c.get("metrics")).get("baseScore")) for r in related for c in r.get("cvss") or [] if isinstance(c, dict)]
        out.append(Finding(cve, asset, a.get("name", ""), a.get("version", ""), ", ".join(_dict(v.get("fix")).get("versions") or []), max((s for s in scores if s is not None), default=None)))
    return out


def from_sarif(d: dict) -> list[Finding]:
    out = []
    for run in d.get("runs") or []:
        rules = {r.get("id"): r for r in _dict(_dict(run.get("tool")).get("driver")).get("rules") or []}
        for r in run.get("results") or []:
            m = CVE.search(str(r.get("ruleId", "")))
            if m:
                loc = _dict(_dict(((r.get("locations") or [{}])[0]).get("physicalLocation")).get("artifactLocation")).get("uri", "")
                out.append(Finding(m[0], loc, cvss=_num(_dict(_dict(rules.get(r.get("ruleId"))).get("properties")).get("security-severity"))))
    return out


COLUMNS = {
    "cve": ("cve", "cve id", "cve_id", "cveid", "vulnerability", "vulnerabilityid", "id", "cves"),
    "asset": ("asset", "host", "hostname", "ip", "server", "image", "asset name", "target", "dns name"),
    "package": ("package", "product", "software", "name", "component", "pkgname", "plugin name"),
    "version": ("version", "installed", "installed version"),
    "fixed": ("fixed", "fixed version", "fix", "fix version"),
    "cvss": ("cvss", "cvss score", "cvss v3.0 base score", "cvss v3 base score", "cvss v3.1 base score", "score", "base score", "cvss_score"),
}


def from_csv(text: str) -> list[Finding]:
    dialect = ";" if text.split("\n", 1)[0].count(";") > text.split("\n", 1)[0].count(",") else ","
    rows = csv.DictReader(io.StringIO(text), delimiter=dialect)
    names = {(h or "").strip().lower(): h for h in rows.fieldnames or []}
    col = {k: next((names[n] for n in options if n in names), None) for k, options in COLUMNS.items()}
    if not col["cve"]:
        raise InputError(f"no column with the CVE number, found: {', '.join(names) or 'nothing'}")
    out = []
    for r in rows:
        get = lambda k: (r.get(col[k]) or "").strip() if col[k] else ""
        for cve in CVE.findall(get("cve")):     # Nessus writes several into one cell
            out.append(Finding(cve, get("asset"), get("package"), get("version"), get("fixed"), _num(get("cvss"))))
    return out


def read(path: str | Path) -> list[Finding]:
    p = Path(path)
    try:
        text = p.read_text(encoding="utf-8-sig")
    except (OSError, UnicodeDecodeError) as e:
        raise InputError(f"cannot read {p}: {getattr(e, 'strerror', None) or e}")
    if text.lstrip()[:1] in ("{", "["):
        try:
            d = json.loads(text)
        except ValueError as e:
            raise InputError(f"{p} is not valid JSON: {e}")
        docs = d if isinstance(d, list) else [d]
        out = []
        for d in docs:
            kind = from_trivy if "Results" in d or "ArtifactName" in d else from_grype if "matches" in d else from_sarif if "runs" in d else None
            if not kind:
                raise InputError(f"{p}: this JSON is not from Trivy, Grype or SARIF")
            out += kind(d)
    else:
        out = from_csv(text)
    # the same CVE in the same package counts once per asset
    seen: dict[tuple, Finding] = {}
    for f in out:
        if CVE.fullmatch(f.cve or ""):
            f = Finding(f.cve.upper(), f.asset or p.stem, f.package, f.version, f.fixed, f.cvss)
            seen.setdefault((f.cve, f.asset, f.package, f.version), f)
    return list(seen.values())
