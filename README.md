# kev-triage

![tests](https://github.com/mirmueezakhtar/kev-triage/actions/workflows/tests.yml/badge.svg)

A scanner finds hundreds of vulnerabilities. This tool says which ones to fix first: those that attackers really use, on systems they can reach.

![The dashboard of kev-triage](docs/demo.gif)

**Why?** Teams are too slow because they start at the wrong end. In the Verizon DBIR 2026, only 26% of the vulnerabilities that are known to be attacked were fully fixed, after 38% the year before ([SC Media](https://www.scworld.com/news/verizon-dbir-2026-vulnerability-exploits-top-initial-access-as-patching-coverage-falls)). CVSS says how bad a hole could be, not if anybody uses it.

```
$ kev-triage examples/scan.csv --assets examples/assets.csv
8 findings, 8 different CVEs. 6 need work now or this week. With the rule 'CVSS 9 and more first'
it would be 4, and 2 that attackers really use would be left out.

NOW  (until 2026-12-26, 2 findings)
  CVE-2021-44228   web-01                       log4j-core 2.14.1 -> 2.17.1
                   attacked for sure, on the CISA list since 2021-12-10; used by ransomware groups; reachable from the internet; important system
  CVE-2023-44487   web-01                       nginx 1.24.0 -> 1.25.3
                   attacked for sure, on the CISA list since 2023-10-10; reachable from the internet; important system
```

The second one has only CVSS 7.5. With "9 and more first" it would wait.

## Features

- Reads the results of Trivy, Grype, SARIF and any CSV with CVE numbers
- Checks each finding against the CISA list of attacked vulnerabilities and the EPSS forecast
- Looks at your systems: open to the internet, important, or internal
- Sorts everything into four groups with a date and a reason
- Groups by update, because one new version often closes many holes
- Plan to print, CSV, JSON and a GitHub Action

**Who is it for?** Teams with more findings than time, and students who learn vulnerability management.

## Install

```bash
pip install git+https://github.com/mirmueezakhtar/kev-triage
```

Every [release](https://github.com/mirmueezakhtar/kev-triage/releases) also has the whole program as one file. Start it with `python kev-triage.pyz`. It needs Python 3.10 or newer and no other libraries.

## Dashboard

```bash
kev-triage ui
```

Choose the scan, say which systems are open to the internet and save the plan for printing. **Look up a CVE** tells you if something from the news is really attacked.

The page runs on your computer, and only your computer can open it.

## Screenshots

### Patch plan

The chart shows why a high CVSS alone is a bad reason to hurry: what attackers use is on the right. Below, a board with four columns says what to do and until when.

![Patch plan](docs/screen-plan.png)

### Look up a CVE

Paste a number or a whole article and see if the vulnerability is really attacked.

![Look up a CVE](docs/screen-cve.png)

### Dark colors and phone

<img src="docs/dark.png" width="640" alt="Dark colors"> <img src="docs/phone.png" width="190" alt="On a phone">

## How it works

```mermaid
flowchart LR
  A[Scan result] --> D[Look at each CVE]
  B[CISA KEV and EPSS] --> D
  C[Your systems] --> D
  D --> E[Now, 3 days]
  D --> F[This week, 7 days]
  D --> G[This month, 30 days]
  D --> H[Normal updates, 90 days]
```

## Use

```bash
trivy image -f json -o scan.json my-app:1.0
kev-triage scan.json --assets assets.csv
kev-triage scan.json --html plan.html --csv all.csv
kev-triage scan.json --fail-on 1          # exit code 1 in CI, if something must be fixed now
```

It reads the JSON of **Trivy** and **Grype**, **SARIF**, and every **CSV** with a column for the CVE, also the export of Nessus.

The assets file says which systems matter. The first line that fits counts:

```csv
asset,exposure,critical
web-*,internet,yes
db-*,internal,yes
*,internal,
```

Without it, every system counts as reachable, so that a missing line hides nothing.

## The four groups

| Group | Days | When |
|---|---|---|
| Now | 3 | on the CISA list of attacked vulnerabilities (KEV), and reachable, important or used by ransomware |
| This week | 7 | on the KEV list on an internal system, or EPSS of 50% and more on a reachable or important one |
| This month | 30 | EPSS of 10% and more, or CVSS 9 on an open or important system |
| Normal updates | 90 | the rest |

These limits belong to this tool and are no official rule. `--days 1,7,14,60` changes the days. If a law or a customer gives you dates, use those.

The HTML page groups by update, because one new version often closes many holes.

## Where the data comes from

- **KEV:** the list of the US agency CISA, from its website or its copy on GitHub
- **EPSS:** the chance of an attack in the next 30 days, from FIRST

Both are saved for one day in `~/.cache/kev-triage`. Only CVE numbers are sent, no names of systems. For a computer without internet there are `--kev FILE`, `--epss FILE` and `--offline`. If the KEV list is missing, the tool stops, because an empty list would look safe.

The example uses EPSS values of 2026-12-22 (`examples/epss-2026-12-22.csv`), so your numbers can differ.

## Limitations

- Not on the KEV list does not mean not attacked. The list only has what CISA knows and what has a fix or workaround.
- Only CVE numbers are used. Findings that have only another number, like GHSA, are left out.
- It does not know if the vulnerable code is really used in your program.
- "Fixed version" comes from the scanner. Test the update.

## GitHub Action

```yaml
- run: trivy image -f json -o scan.json my-app:1.0
- uses: mirmueezakhtar/kev-triage@main
  with:
    scan: scan.json
    assets: assets.csv
    fail-on: 1
```

The result is also shown on the summary page of the run.

## Tests

```bash
pip install -e ".[dev]"
pytest
```

## License

MIT. The font of the dashboard is [Archivo](https://github.com/Omnibus-Type/Archivo), under the SIL Open Font License.
