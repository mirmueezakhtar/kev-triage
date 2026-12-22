import gzip
import io
import json
import urllib.error
from datetime import date
from pathlib import Path

import pytest

from kev_triage import feeds as fd
from kev_triage.cli import csv_report, html_report, main, summary
from kev_triage.feeds import FeedError, Feeds, load, parse_epss_file
from kev_triage.findings import Finding, InputError, read
from kev_triage.rank import Asset, actions, compare, rank

EX = Path(__file__).parent.parent / "examples"
KEV = {"CVE-2021-1000": {"cveID": "CVE-2021-1000", "vulnerabilityName": "Thing <RCE>", "dateAdded": "2026-01-01", "knownRansomwareCampaignUse": "Unknown"},
       "CVE-2021-2000": {"cveID": "CVE-2021-2000", "dateAdded": "2026-01-01", "knownRansomwareCampaignUse": "Known"}}
OPEN, INSIDE, KEY = Asset("internet"), Asset("internal"), Asset("internal", True)


def group(cve="CVE-2020-0001", asset=None, epss=None, cvss=None, **k):
    r = rank([Finding(cve, "s", "p", "1", "2", cvss)], Feeds(KEV, "", {cve: epss} if epss is not None else {}), [("*", asset)] if asset else [], date(2026, 12, 1))[0]
    return r.group


def test_groups():
    assert [group("CVE-2021-1000", a) for a in (OPEN, None, KEY, INSIDE)] == [1, 1, 1, 2]
    assert group("CVE-2021-2000", INSIDE) == 1                                   # ransomware
    assert [group(epss=0.7, asset=a) for a in (OPEN, None, INSIDE)] == [2, 2, 3]
    assert group(epss=0.2, cvss=4) == 3
    assert [group(epss=0.01, cvss=9.8, asset=a) for a in (OPEN, KEY, INSIDE, None)] == [3, 3, 4, 4]
    assert group(cvss=9.8) == 3 and group(cvss=8) == 4 and group() == 4


def test_order_and_due_day():
    fs = [Finding("CVE-2020-0001", cvss=10.0), Finding("CVE-2021-1000", cvss=5.0), Finding("CVE-2021-2000", cvss=4.0)]
    r = rank(fs, Feeds(KEV, "", {"CVE-2020-0001": 0.001}), today=date(2026, 12, 1))
    assert [x.finding.cve[-4:] for x in r] == ["2000", "1000", "0001"]
    assert r[0].due == date(2026, 12, 4) and rank(fs, Feeds(KEV), today=date(2026, 12, 1), days={1: 1})[0].due == date(2026, 12, 2)
    assert compare(r) == {"cves": 3, "cvss9": 1, "first": 2, "kev": 2, "missed": 2}
    assert "2 that attackers really use would be left out" in summary(r)


def test_first_matching_asset_line_counts():
    f = [Finding("CVE-2021-1000", "Web-01")]
    assert rank(f, Feeds(KEV), [("web-*", OPEN), ("*", INSIDE)])[0].asset.exposure == "internet"


def test_one_update_for_many_findings():
    fs = [Finding("CVE-2021-1000", "a", "log4j", "2.14", "2.15.0"), Finding("CVE-2020-0001", "a", "log4j", "2.14", "2.17.1"), Finding("CVE-2020-0001", "b", "log4j", "2.9", "2.17.1")]
    a = actions(rank(fs, Feeds(KEV)))
    assert [(x[0], x[1], x[3], len(x[4])) for x in a] == [(1, "a", "2.17.1", 2), (4, "b", "2.17.1", 1)]
    fs = [Finding("CVE-2020-0001", "a", "x", "1", v) for v in ("1.9.0", "1.10.0")]
    assert actions(rank(fs, Feeds()))[0][3] == "1.10.0"


def test_scanner_formats(tmp_path):
    f = tmp_path / "x"

    def go(d):
        f.write_text(d if isinstance(d, str) else json.dumps(d))
        return read(f)
    t = go({"ArtifactName": "app:1", "Results": [{"Vulnerabilities": [{"VulnerabilityID": "CVE-2021-1000", "PkgName": "p", "InstalledVersion": "1", "FixedVersion": "2", "CVSS": {"nvd": {"V3Score": 9.8}, "redhat": {"V3Score": 7}}},
                                                                    {"VulnerabilityID": "GHSA-xx"}]}, {"Vulnerabilities": None}]})
    assert t == [Finding("CVE-2021-1000", "app:1", "p", "1", "2", 9.8)]
    g = go({"source": {"target": {"userInput": "app:2"}}, "matches": [{"vulnerability": {"id": "GHSA-1", "fix": {"versions": ["3"]}}, "relatedVulnerabilities": [{"id": "CVE-2021-1000", "cvss": [{"metrics": {"baseScore": 8.1}}]}],
                                                                     "artifact": {"name": "p", "version": "1"}}]})
    assert g == [Finding("CVE-2021-1000", "app:2", "p", "1", "3", 8.1)]
    s = go({"runs": [{"tool": {"driver": {"rules": [{"id": "CVE-2021-1000", "properties": {"security-severity": "7.5"}}]}}, "results": [{"ruleId": "CVE-2021-1000", "locations": [{"physicalLocation": {"artifactLocation": {"uri": "a"}}}]}]}]})
    assert (s[0].asset, s[0].cvss) == ("a", 7.5)
    n = go("Plugin ID;CVE;CVSS v3.0 Base Score;Host;Name\n1;\"CVE-2021-1000,CVE-2021-2000\";9.8;10.0.0.1;Thing\n1;CVE-2021-1000;9.8;10.0.0.1;Thing\n2;;;10.0.0.1;Info\n")
    assert [x.cve for x in n] == ["CVE-2021-1000", "CVE-2021-2000"] and n[0].asset == "10.0.0.1"
    for bad in ("a,b\n1,2\n", "{", {"x": 1}):
        with pytest.raises(InputError):
            go(bad)
    assert go([]) == []


@pytest.fixture
def net(monkeypatch):
    calls = []

    def get(url):
        calls.append(url)
        if "cisa.gov" in url:
            raise urllib.error.URLError("blocked")
        if "first.org" in url:
            return json.dumps({"data": [{"cve": c, "epss": "0.5"} for c in url.split("=")[1].split(",") if not c.endswith("9")]}).encode()
        return json.dumps({"catalogVersion": "1", "vulnerabilities": list(KEV.values())}).encode()
    monkeypatch.setattr(fd, "get", get)
    return calls


def test_feeds_second_address_batches_and_cache(net, tmp_path):
    cves = [f"CVE-2020-{i:04}" for i in range(250)]
    f = load(cves, cache=tmp_path)
    assert set(f.kev) == set(KEV) and f.epss["CVE-2020-0001"] == 0.5 and "CVE-2020-0009" not in f.epss
    assert len([u for u in net if "first" in u]) == 3
    n = len(net)
    assert load(cves, cache=tmp_path).epss == f.epss and len(net) == n           # everything is saved, also "no value"
    assert load(["CVE-2020-0001"], cache=tmp_path, offline=True).epss == {"CVE-2020-0001": 0.5}


def test_no_kev_list_is_an_error_and_old_one_a_note(monkeypatch, tmp_path):
    def down(url):
        raise urllib.error.URLError("down")
    monkeypatch.setattr(fd, "get", down)
    with pytest.raises(FeedError, match="--kev"):
        load(["CVE-2020-0001"], cache=tmp_path)
    (tmp_path / "kev.json").write_text(json.dumps({"vulnerabilities": list(KEV.values())}))
    import os
    os.utime(tmp_path / "kev.json", (1, 1))
    f = load(["CVE-2020-0001"], cache=tmp_path)
    assert len(f.notes) == 2 and f.kev


def test_epss_file():
    text = b"#model_version:v2026,score_date:2026-12-22\ncve,epss,percentile\nCVE-2020-0001,0.5,0.9\n"
    assert parse_epss_file(text) == parse_epss_file(gzip.compress(text)) == {"CVE-2020-0001": 0.5}


def test_reports_are_safe():
    r = rank([Finding("CVE-2021-1000", "=cmd()", "<img src=x>", "1", "")], Feeds(KEV))
    page = html_report(r, "1")
    assert "<img" not in page and "<RCE>" not in page and "no fixed version known" in page
    assert "'=cmd()" in csv_report(r)


def test_cli(tmp_path, capsys, monkeypatch):
    k, e = tmp_path / "k.json", tmp_path / "e.csv"
    k.write_text(json.dumps({"catalogVersion": "2026.12.22", "vulnerabilities": [{"cveID": "CVE-2021-44228", "dateAdded": "2021-12-10", "knownRansomwareCampaignUse": "Known"}]}))
    e.write_text("cve,epss,percentile\nCVE-2022-37434,0.03,0.9\n")
    args = [str(EX / "scan.csv"), "--assets", str(EX / "assets.csv"), "--kev", str(k), "--epss", str(e)]
    assert main(args) == 0
    out = capsys.readouterr().out
    assert "NOW" in out and out.index("CVE-2021-44228") < out.index("CVE-2022-37434")
    assert main([*args, "--fail-on", "1", "--html", str(tmp_path / "r.html"), "--csv", str(tmp_path / "r.csv"), "--json"]) == 1
    assert main([*args, "--days", "9,1,2,3"]) == 2 and main([str(tmp_path / "no.csv"), "--kev", str(k)]) == 2
