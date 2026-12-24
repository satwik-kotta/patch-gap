"""The Patch Gap: how long a security fix sits in public before anyone is warned.

For every GitHub reviewed advisory on a PyPI or npm package, compare when the first fixed version was
uploaded to the registry with when the vulnerability became public (the earlier of the GitHub advisory
and the NVD record). Run from the repo root:  python -m patchgap.analysis
"""
from __future__ import annotations

import gzip
import json
import re
from pathlib import Path

import numpy as np
import pandas as pd
from cvss import CVSS3
from packaging.version import InvalidVersion, Version

ROOT = Path(__file__).resolve().parents[2]
RAW, OUT = ROOT / "data" / "raw", ROOT / "outputs"
START = pd.Timestamp("2020-01-01", tz="UTC")  # GitHub backfilled older advisories, so their dates are not disclosure dates
CUTOFF = pd.Timestamp("2024-01-01", tz="UTC")  # model trains on fixes before this, is tested on fixes after
SILENT_DAYS = 7
COORD_DAYS = 1

CWE_GROUPS = {
    "Injection": {"CWE-77", "CWE-78", "CWE-89", "CWE-94", "CWE-95", "CWE-917", "CWE-1336", "CWE-74", "CWE-943"},
    "Cross site scripting": {"CWE-79", "CWE-80"},
    "Path traversal": {"CWE-22", "CWE-23", "CWE-29", "CWE-35", "CWE-73"},
    "Prototype pollution": {"CWE-1321", "CWE-915"},
    "Denial of service": {"CWE-400", "CWE-1333", "CWE-770", "CWE-674", "CWE-835", "CWE-407", "CWE-776"},
    "Deserialization": {"CWE-502"},
    "Request forgery": {"CWE-918", "CWE-352"},
    "Auth and access": {"CWE-287", "CWE-285", "CWE-862", "CWE-863", "CWE-284", "CWE-639", "CWE-306", "CWE-269"},
    "Information leak": {"CWE-200", "CWE-201", "CWE-209", "CWE-532", "CWE-359"},
    "Memory safety": {"CWE-119", "CWE-120", "CWE-125", "CWE-787", "CWE-416", "CWE-190"},
    "Malicious package": {"CWE-506", "CWE-912"},
}


def cwe_group(cwes) -> str:
    s = set(cwes or [])
    for g, ids in CWE_GROUPS.items():
        if s & ids:
            return g
    return "Other" if s else "Unclassified"


def ts(x):
    return pd.Timestamp(x, tz="UTC") if x and "T" not in x else (pd.Timestamp(x).tz_convert("UTC") if x and pd.Timestamp(x).tzinfo else (pd.Timestamp(x, tz="UTC") if x else pd.NaT))


def norm_version(eco: str, v: str) -> str:
    if eco == "PyPI":
        try:
            return str(Version(v))
        except InvalidVersion:
            return v.strip()
    return v.strip().lstrip("v")


def bump(eco: str, prev: str | None, fixed: str) -> str:
    """patch, minor or major step from the previous release to the fix."""
    try:
        a, b = Version(prev), Version(fixed)
    except Exception:
        return "unknown"
    ra, rb = (list(a.release) + [0, 0, 0])[:3], (list(b.release) + [0, 0, 0])[:3]
    if rb[0] != ra[0]:
        return "major"
    if rb[1] != ra[1]:
        return "minor"
    return "patch"


def cvss_score(vec: list) -> float:
    try:
        return float(CVSS3(vec[0]).scores()[0]) if vec else np.nan
    except Exception:
        return np.nan


# ------------------------------------------------------------------ load
def load():
    adv = json.load(gzip.open(RAW / "advisories.json.gz", "rt"))
    reg = json.load(gzip.open(RAW / "release_times.json.gz", "rt"))
    return adv, reg


def pairs(adv, reg) -> pd.DataFrame:
    """One row per advisory and package: first fixed release time vs public disclosure time."""
    lookup = {}
    for key, v in reg.items():
        if isinstance(v, dict):
            eco = key.split(":", 1)[0]
            items = [(k, t) for k, t in v["times"].items() if isinstance(t, str)]
            parsed = pd.to_datetime([t for _, t in items], utc=True, errors="coerce", format="ISO8601")
            lookup[key] = {norm_version(eco, k): t for (k, _), t in zip(items, parsed) if not pd.isna(t)}
    rows = []
    for a in adv:
        pub = [pd.Timestamp(x).tz_convert("UTC") for x in (a["published"], a["nvd_published"]) if x]
        disclosed = min(pub)
        by_pkg = {}
        for x in a["affected"]:
            by_pkg.setdefault((x["eco"], x["pkg"]), []).append(x)
        for (eco, pkg), ranges in by_pkg.items():
            key = f"{eco}:{pkg}"
            meta = reg.get(key)
            times = lookup.get(key)
            fixed = [r["fixed"] for r in ranges if r.get("fixed")]
            fix_times = []
            for f in fixed:
                t = times.get(norm_version(eco, f)) if times else None
                if t is not None:
                    fix_times.append((t, f))
            row = {
                "id": a["id"], "cve": a["cves"][0] if a["cves"] else None, "eco": eco, "pkg": pkg,
                "disclosed": disclosed, "ghsa_published": pd.Timestamp(a["published"]).tz_convert("UTC"),
                "nvd_published": pd.Timestamp(a["nvd_published"]).tz_convert("UTC") if a["nvd_published"] else pd.NaT,
                "severity": a["severity"], "cvss": cvss_score(a["cvss"]), "cwe_group": cwe_group(a["cwes"]),
                "kev": a["kev_added"] is not None, "summary": a["summary"],
                "has_fix": bool(fixed), "fix_found": bool(fix_times), "registry": "ok" if isinstance(meta, dict) else str(meta),
            }
            if fix_times:
                t, f = min(fix_times)
                row["fix_time"], row["fix_version"] = t, f
                # release history before the fix, for the model
                earlier = sorted((tt, v) for v, tt in times.items() if tt < t)
                row["releases_prior_year"] = sum(1 for tt, _ in earlier if tt >= t - pd.Timedelta("365D"))
                row["package_age_days"] = (t - earlier[0][0]).days if earlier else 0
                row["bump"] = bump(eco, earlier[-1][1] if earlier else None, norm_version(eco, f)) if earlier else "first"
                row["maintainers"] = meta.get("maintainers", np.nan) if isinstance(meta, dict) else np.nan
            rows.append(row)
    df = pd.DataFrame(rows)
    df["gap_days"] = (df["disclosed"] - df["fix_time"]).dt.total_seconds() / 86400
    df["outcome"] = np.select(
        [~df["has_fix"], df["gap_days"] > SILENT_DAYS, df["gap_days"] > COORD_DAYS, df["gap_days"] >= -COORD_DAYS, df["gap_days"] < -COORD_DAYS],
        ["no fix listed", "fixed first, warned 7+ days later", "fixed first, warned within a week", "same day", "warned before the fix"],
        default="fix not found in registry")
    return df


def in_scope(df: pd.DataFrame) -> pd.DataFrame:
    """Disclosed since 2020, with a fix found in the registry, excluding malware takedowns (no real fix)."""
    m = (df.disclosed >= START) & df.fix_found & (df.cwe_group != "Malicious package")
    return df[m].copy()


# ------------------------------------------------------------------ descriptive
def summary_tables(df: pd.DataFrame, sc: pd.DataFrame) -> dict:
    order = ["warned before the fix", "same day", "fixed first, warned within a week", "fixed first, warned 7+ days later"]
    out = {}
    out["outcome_by_eco"] = (pd.crosstab(sc.eco, sc.outcome, normalize="index").reindex(columns=order) * 100).round(1)
    out["outcome_by_year"] = (pd.crosstab(sc.disclosed.dt.year, sc.outcome, normalize="index").reindex(columns=order) * 100).round(1)
    sev_order = ["LOW", "MODERATE", "HIGH", "CRITICAL"]
    g = sc.assign(silent=sc.gap_days > SILENT_DAYS)
    out["by_severity"] = g.groupby(["eco", "severity"]).agg(pairs=("id", "size"), silent_pct=("silent", "mean"),
                                                             median_gap=("gap_days", "median")).reindex(sev_order, level=1)
    out["by_cwe"] = g.groupby("cwe_group").agg(pairs=("id", "size"), silent_pct=("silent", "mean"), median_gap=("gap_days", "median")).sort_values("silent_pct", ascending=False)
    out["kev"] = g.groupby("kev").agg(pairs=("id", "size"), silent_pct=("silent", "mean"), median_gap=("gap_days", "median"))
    for k in ["by_severity", "by_cwe", "kev"]:
        out[k]["silent_pct"] = (100 * out[k]["silent_pct"]).round(1)
        out[k]["median_gap"] = out[k]["median_gap"].round(1)
    # GitHub reviewed vs NVD: who publishes first
    both = sc.dropna(subset=["nvd_published"])
    out["first_source"] = pd.Series({
        "GitHub first": int((both.ghsa_published < both.nvd_published - pd.Timedelta("1h")).sum()),
        "NVD first": int((both.nvd_published < both.ghsa_published - pd.Timedelta("1h")).sum()),
        "within an hour": int(((both.ghsa_published - both.nvd_published).abs() <= pd.Timedelta("1h")).sum()),
    })
    return out


# ------------------------------------------------------------------ model
FEATURES = ["eco", "cwe_group", "severity", "bump", "releases_prior_year", "package_age_days", "pkg_prior_advisories",
            "pkg_prior_silent_rate", "cvss"]


def add_history(sc: pd.DataFrame) -> pd.DataFrame:
    """For each pair, how the same package behaved on advisories whose fix came out earlier."""
    sc = sc.sort_values("fix_time").copy()
    sc["silent"] = sc.gap_days > SILENT_DAYS
    prior_n, prior_rate = [], []
    hist = {}
    for r in sc.itertuples():
        k = (r.eco, r.pkg)
        # only advisories already public at this fix's release time are known history
        h = [s for (t_pub, s) in hist.get(k, []) if t_pub < r.fix_time]
        prior_n.append(len(h))
        prior_rate.append(np.mean(h) if h else np.nan)
        hist.setdefault(k, []).append((r.disclosed, r.silent))
    sc["pkg_prior_advisories"] = prior_n
    sc["pkg_prior_silent_rate"] = prior_rate
    return sc


def model(sc: pd.DataFrame) -> dict:
    from sklearn.compose import ColumnTransformer
    from sklearn.ensemble import HistGradientBoostingClassifier
    from sklearn.linear_model import LogisticRegression
    from sklearn.metrics import average_precision_score, roc_auc_score
    from sklearn.pipeline import make_pipeline
    from sklearn.preprocessing import OneHotEncoder

    d = add_history(sc)
    d["prior_known"] = d.pkg_prior_advisories > 0
    d["pkg_prior_silent_rate"] = d["pkg_prior_silent_rate"].fillna(-1)
    d["severity"] = d["severity"].fillna("UNKNOWN")
    d["cvss"] = d["cvss"].fillna(-1)
    train, test = d[d.fix_time < CUTOFF], d[d.fix_time >= CUTOFF]
    cats = ["eco", "cwe_group", "severity", "bump"]
    pre = ColumnTransformer([("c", OneHotEncoder(handle_unknown="ignore", min_frequency=20), cats)], remainder="passthrough")
    gb = make_pipeline(pre, HistGradientBoostingClassifier(max_depth=3, learning_rate=0.06, max_iter=300, l2_regularization=1.0, random_state=7))
    gb.fit(train[FEATURES], train.silent)
    p = gb.predict_proba(test[FEATURES])[:, 1]
    base = make_pipeline(ColumnTransformer([("c", OneHotEncoder(handle_unknown="ignore"), ["eco"])]), LogisticRegression())
    base.fit(train[["eco"]], train.silent)
    pb = base.predict_proba(test[["eco"]])[:, 1]
    test = test.assign(score=p)
    top = test.nlargest(max(1, len(test) // 10), "score")
    res = {
        "train_pairs": int(len(train)), "test_pairs": int(len(test)),
        "test_silent_rate": round(100 * test.silent.mean(), 1),
        "auc": round(roc_auc_score(test.silent, p), 3), "auc_ecosystem_only": round(roc_auc_score(test.silent, pb), 3),
        "ap": round(average_precision_score(test.silent, p), 3), "ap_ecosystem_only": round(average_precision_score(test.silent, pb), 3),
        "top_decile_silent_rate": round(100 * top.silent.mean(), 1),
        "repeat_offender_rate": round(100 * test[test.pkg_prior_silent_rate >= 0.5].silent.mean(), 1),
        "repeat_offender_pairs": int((test.pkg_prior_silent_rate >= 0.5).sum()),
        "first_time_rate": round(100 * test[~test.prior_known].silent.mean(), 1),
    }
    # permutation importance on the test set (AUC drop)
    rng = np.random.default_rng(7)
    imp = {}
    for f in FEATURES:
        drops = []
        for _ in range(5):
            x = test[FEATURES].copy()
            x[f] = rng.permutation(x[f].values)
            drops.append(res["auc"] - roc_auc_score(test.silent, gb.predict_proba(x)[:, 1]))
        imp[f] = round(float(np.mean(drops)), 4)
    res["importance"] = dict(sorted(imp.items(), key=lambda kv: -kv[1]))
    return res, d


# ------------------------------------------------------------------ run
def run() -> dict:
    OUT.mkdir(exist_ok=True)
    adv, reg = load()
    df = pairs(adv, reg)
    sc = in_scope(df)
    tabs = summary_tables(df, sc)
    res, hist = model(sc)
    from . import detector
    rel = detector.releases(reg, adv)
    det, scored = detector.evaluate(rel)
    det["head_start"] = detector.head_start(scored, sc)
    flagged = scored.nlargest(int(round(len(scored) * 0.05)), "score")
    ex = flagged[flagged.y].merge(sc.assign(version=[norm_version(e, v) for e, v in zip(sc.eco, sc.fix_version)])
                                  [["eco", "pkg", "version", "id", "cve", "severity", "gap_days", "summary", "disclosed"]],
                                  on=["eco", "pkg", "version"])
    ex = ex[(ex.gap_days > 7) & ex.severity.isin(["CRITICAL", "HIGH"])].sort_values("gap_days", ascending=False)
    ex.drop_duplicates("id").head(40)[["eco", "pkg", "version", "time", "score", "id", "cve", "severity", "gap_days", "summary"]].to_csv(OUT / "caught_early.csv", index=False)
    rel.groupby(rel.time.dt.year).y.agg(["size", "mean"]).to_csv(OUT / "releases_by_year.csv")

    for k, t in tabs.items():
        t.to_csv(OUT / f"{k}.csv")
    keep = ["id", "cve", "eco", "pkg", "severity", "cvss", "cwe_group", "kev", "disclosed", "fix_time", "fix_version", "gap_days", "outcome", "summary"]
    sc[keep].sort_values("disclosed").to_csv(OUT / "pairs.csv.gz", index=False)

    s = sc.assign(silent=sc.gap_days > SILENT_DAYS)
    pk = (s.groupby(["eco", "pkg"]).agg(advisories=("id", "size"), silent=("silent", "sum"), median_gap=("gap_days", "median"))
            .reset_index())
    pk.to_csv(OUT / "packages.csv", index=False)

    funnel = df.assign(in_window=df.disclosed >= START).query("in_window")
    summary = {
        "advisories": int(len(adv)),
        "pairs_all": int(len(df)),
        "pairs_since_2020": int(len(funnel)),
        "no_fix_listed_pct": round(100 * (~funnel.has_fix).mean(), 1),
        "fix_not_in_registry_pct": round(100 * (funnel.has_fix & ~funnel.fix_found).mean(), 1),
        "pairs_in_scope": int(len(sc)),
        "packages_in_scope": int(sc[["eco", "pkg"]].drop_duplicates().shape[0]),
        "silent_7d_pct": round(100 * (sc.gap_days > SILENT_DAYS).mean(), 1),
        "silent_30d_pct": round(100 * (sc.gap_days > 30).mean(), 1),
        "silent_365d_pct": round(100 * (sc.gap_days > 365).mean(), 1),
        "same_day_pct": round(100 * (sc.gap_days.abs() <= COORD_DAYS).mean(), 1),
        "warned_first_pct": round(100 * (sc.gap_days < -COORD_DAYS).mean(), 1),
        "median_gap_days": round(float(sc.gap_days.median()), 1),
        "median_gap_when_silent": round(float(sc.loc[sc.gap_days > SILENT_DAYS, "gap_days"].median()), 1),
        "critical_high_silent_30d": int(((sc.gap_days > 30) & sc.severity.isin(["CRITICAL", "HIGH"])).sum()),
        "kev_pairs": int(sc.kev.sum()),
        "history_model": res,
        "detector": det,
        "registry_fetched_at": reg.get("_fetched_at"),
    }
    (OUT / "summary.json").write_text(json.dumps(summary, indent=2, default=str))
    return summary


if __name__ == "__main__":
    print(json.dumps(run(), indent=2, default=str))
