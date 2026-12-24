# The Patch Gap

Dependency scanners such as Dependabot, npm audit and pip-audit can only warn you once a vulnerability reaches an advisory database. This project measures how long open source security fixes sit in public before that happens, and builds a model that spots security releases from the package registry alone, before any advisory exists.

**Live page:** https://satwik-kotta.github.io/patch-gap/ (includes a dependency checker: paste a requirements.txt or package.json)

## What I found

- I matched **12,361 security fixes** across **3,396 PyPI and npm packages** (GitHub reviewed advisories made public 2020 to 2026) to the moment each fixed version was uploaded.
- **48% of fixes were public at least 7 days before the advisory**, and 26.9% more than a month before. When the fix came first by over a week, the median gap was **36.4 days**.
- **1,845 critical or high severity fixes** sat unannounced for over a month.
- Only **18%** were disclosed on the same day as the fix, and 7.3% were announced before any fix existed.
- npm fixes go unannounced for 7+ days more often than PyPI fixes (53% against 43%). Access control and injection fixes wait longest, memory safety fixes the shortest (22%).
- The share left unannounced for over a week has stayed above a third every year since 2020.

## Spotting security releases early

A gradient boosting model scores every release from packages that already had a public advisory, using only what the registry shows at release time: days since the package's last advisory, how busy the release schedule was, days since the last release on the same version line, and whether several version lines were patched within 24 hours.

- Trained on 53,353 releases before 2024, tested on **131,839 releases from 2024 to 2026** (2.95% were security fixes).
- **ROC AUC 0.883**, against 0.507 for the obvious rule of flagging patch releases. Average precision 0.254 against 0.030.
- The top 5% of flagged releases were security fixes **25.1%** of the time, **8.5x** the base rate, catching 42.5% of all fixes.
- Reviewing the top 25 flagged releases a week would have caught 1,003 of 3,894 fixes, with 25.7% of alerts real.
- For 70.5% of caught fixes the flag came before the advisory, by a median of **13.2 days**.

A simpler model that predicts a fix's gap from the package's own history did poorly (AUC 0.56), and the page says so.

## How it works

```
src/patchgap/extract.py    advisories from the GitHub Advisory Database and CISA KEV, release times from PyPI and npm
src/patchgap/analysis.py   advisory and package pairs, fix time against disclosure time, outcome tables
src/patchgap/detector.py   release level features and the security release model, temporal split at 2024
src/patchgap/site.py       builds docs/index.html with the charts and the dependency checker
tests/                     pytest unit and output tests
data/                      raw snapshots with checksums (see data/PROVENANCE.md)
outputs/                   every table behind the page
```

Key choices

- Disclosure time is the earlier of the GitHub advisory date and the NVD date. Only vulnerabilities made public from 2020 on are used, because GitHub backfilled older advisories with import dates.
- Fix time is the registry upload time of the first fixed version across all patched version lines.
- Advisories with no listed fix (12.8%), fixes whose version is missing from the registry (3.6%), and malware takedowns are left out.
- The model only scores packages with an advisory already public at release time, so it never uses knowledge of a future advisory to choose what to watch.

## Limits

- "Before the advisory" does not mean secret. A changelog, commit or issue may have described the problem. It means no advisory existed, so scanners were silent.
- Late 2026 releases may be security fixes whose advisory has not been written yet. They count as negatives, so test precision is a lower bound.
- One fast growing project, openclaw, contributes many 2026 advisories.
- PyPI and npm only.

## Run it

```
pip install -r requirements.txt
PYTHONPATH=src python -m patchgap.analysis   # about 2 minutes
PYTHONPATH=src python -m patchgap.site
python -m pytest -q
```

Data: GitHub Advisory Database (CC BY 4.0), CISA KEV, PyPI and npm registry metadata.
