"""Build the raw tables from the GitHub Advisory Database, CISA KEV and the PyPI and npm registries.

  python -m patchgap.extract advisories /path/to/advisory-database /path/to/kev-data
  python -m patchgap.extract registry

advisories writes data/raw/advisories.json.gz: every GitHub reviewed, not withdrawn advisory that affects
a PyPI or npm package, reduced to the fields used here.
registry writes data/raw/release_times.json.gz: for every affected package, the upload time of each version,
from the public registry metadata that pip and npm themselves read.
"""
from __future__ import annotations

import concurrent.futures as cf
import csv
import glob
import gzip
import json
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
RAW = ROOT / "data" / "raw"
ECOSYSTEMS = {"PyPI", "npm"}
UA = "patch-gap research (github.com/satwik-kotta/patch-gap)"


def advisories(adb: Path, kev: Path) -> None:
    kev_ids = {r["cveID"]: r["dateAdded"] for r in csv.DictReader(open(kev / "known_exploited_vulnerabilities.csv"))}
    out = []
    for f in sorted(glob.glob(str(adb / "advisories" / "github-reviewed" / "**" / "*.json"), recursive=True)):
        a = json.load(open(f))
        if a.get("withdrawn"):
            continue
        aff = []
        for af in a.get("affected", []):
            eco = af["package"]["ecosystem"]
            if eco not in ECOSYSTEMS:
                continue
            for r in af.get("ranges", []):
                if r.get("type") != "ECOSYSTEM":
                    continue
                ev = {k: v for e in r.get("events", []) for k, v in e.items()}
                aff.append({"eco": eco, "pkg": af["package"]["name"], "introduced": ev.get("introduced"),
                            "fixed": ev.get("fixed"), "last_affected": ev.get("last_affected")})
        if not aff:
            continue
        ds = a.get("database_specific", {})
        cves = [x for x in a.get("aliases", []) if x.startswith("CVE-")]
        out.append({
            "id": a["id"], "cves": cves, "published": a.get("published"), "modified": a.get("modified"),
            "nvd_published": ds.get("nvd_published_at"), "reviewed": ds.get("github_reviewed_at"),
            "severity": ds.get("severity"), "cwes": ds.get("cwe_ids", []),
            "cvss": [s["score"] for s in a.get("severity", []) if s.get("type") == "CVSS_V3"][:1],
            "summary": a.get("summary", ""), "affected": aff,
            "kev_added": next((kev_ids[c] for c in cves if c in kev_ids), None),
        })
    RAW.mkdir(parents=True, exist_ok=True)
    with gzip.open(RAW / "advisories.json.gz", "wt") as fh:
        json.dump(out, fh)
    print(f"{len(out)} advisories")


def _get(url: str, tries: int = 4):
    for k in range(tries):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "application/json"})
            with urllib.request.urlopen(req, timeout=60) as r:
                return json.load(r)
        except urllib.error.HTTPError as e:
            if e.code == 404:
                return None
            time.sleep(2 ** k)
        except Exception:
            time.sleep(2 ** k)
    return "ERROR"


def _times(eco: str, pkg: str):
    if eco == "PyPI":
        d = _get(f"https://pypi.org/pypi/{urllib.parse.quote(pkg)}/json")
        if not isinstance(d, dict):
            return d
        t = {}
        for ver, files in d.get("releases", {}).items():
            ups = [f.get("upload_time_iso_8601") for f in files if f.get("upload_time_iso_8601")]
            if ups:
                t[ver] = min(ups)
        return {"times": t, "created": min(t.values()) if t else None}
    d = _get("https://registry.npmjs.org/" + urllib.parse.quote(pkg, safe="@"))
    if not isinstance(d, dict):
        return d
    t = {k: v for k, v in d.get("time", {}).items() if k not in ("created", "modified")}
    return {"times": t, "created": d.get("time", {}).get("created"), "maintainers": len(d.get("maintainers", []) or [])}


def registry() -> None:
    adv = json.load(gzip.open(RAW / "advisories.json.gz", "rt"))
    pkgs = sorted({(x["eco"], x["pkg"]) for a in adv for x in a["affected"]})
    path = RAW / "release_times.json.gz"
    done = json.load(gzip.open(path, "rt")) if path.exists() else {}
    todo = [p for p in pkgs if f"{p[0]}:{p[1]}" not in done or done[f"{p[0]}:{p[1]}"] == "ERROR"]
    print(f"{len(pkgs)} packages, {len(todo)} to fetch")
    with cf.ThreadPoolExecutor(6) as ex:
        for i, ((eco, pkg), res) in enumerate(zip(todo, ex.map(lambda p: _times(*p), todo))):
            done[f"{eco}:{pkg}"] = res
            if i % 500 == 0:
                print(i, flush=True)
    done["_fetched_at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    with gzip.open(path, "wt") as fh:
        json.dump(done, fh)
    print("errors", sum(v == "ERROR" for v in done.values()), "missing", sum(v is None for v in done.values()))


if __name__ == "__main__":
    if sys.argv[1] == "advisories":
        advisories(Path(sys.argv[2]), Path(sys.argv[3]))
    else:
        registry()
