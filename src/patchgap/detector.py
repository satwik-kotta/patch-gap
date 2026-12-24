"""Can a security fix be spotted from the registry alone, before any advisory exists?

Every non pre-release version published since 2019 by a package that has had a GitHub reviewed advisory is one row.
A row is positive when that version is a fixed version in some advisory. Features use only what the registry shows
at the moment of release, plus advisories that were already public by then. Train on releases before 2024,
test on releases from 2024 on.
"""
from __future__ import annotations

import gzip
import json

import numpy as np
import pandas as pd
from packaging.version import InvalidVersion, Version

from .analysis import CUTOFF, RAW, norm_version

FEATURES = [
    "eco", "lines_same_day", "is_backport", "bump_major", "bump_minor", "bump_patch",
    "days_since_prev", "days_since_prev_in_line", "cadence_ratio", "hour_utc", "weekday",
    "prior_advisories_public", "days_since_last_advisory", "releases_prior_90d", "package_age_years",
]


def parse(v: str):
    try:
        return Version(v)
    except InvalidVersion:
        return None


def releases(reg: dict, adv: list) -> pd.DataFrame:
    fixed = set()
    public = {}
    for a in adv:
        disclosed = min(pd.Timestamp(x) for x in (a["published"], a["nvd_published"]) if x).tz_convert("UTC")
        for x in a["affected"]:
            k = f"{x['eco']}:{x['pkg']}"
            public.setdefault(k, set()).add((disclosed, a["id"]))
            if x.get("fixed"):
                fixed.add((k, norm_version(x["eco"], x["fixed"])))
    rows = []
    for k, v in reg.items():
        if not isinstance(v, dict):
            continue
        eco, pkg = k.split(":", 1)
        items = [(ver, t) for ver, t in v["times"].items() if isinstance(t, str)]
        tt = pd.to_datetime([t for _, t in items], utc=True, errors="coerce", format="ISO8601")
        rel = []
        for (ver, _), t in zip(items, tt):
            pv = parse(ver)
            if pv is None or pd.isna(t) or pv.is_prerelease or pv.is_devrelease:
                continue
            rel.append((t, pv, norm_version(eco, ver)))
        if len(rel) < 2:
            continue
        rel.sort(key=lambda r: r[0])
        times = np.array([r[0].value for r in rel], dtype="int64") / 864e11  # days
        pub = sorted(public.get(k, []))
        pub_days = np.array([p[0].value for p in pub], dtype="int64") / 864e11 if pub else np.array([])
        lines_arr = [(r[1].release + (0, 0))[:2] for r in rel]
        max_seen = None
        last_in_line = {}
        first_day = times[0]
        intervals = []
        for i, (t, pv, nv) in enumerate(rel):
            d = times[i]
            line = (pv.release + (0, 0))[:2]
            prev_v = rel[i - 1][1] if i else None
            is_backport = max_seen is not None and pv < max_seen
            if prev_v is not None and not is_backport:
                a, b = (prev_v.release + (0, 0, 0))[:3], (pv.release + (0, 0, 0))[:3]
                bump = "major" if b[0] != a[0] else "minor" if b[1] != a[1] else "patch"
            else:
                bump = "backport" if is_backport else "first"
            lo, hi = np.searchsorted(times, d - 1), np.searchsorted(times, d + 1, side="right")
            same_day_lines = set(lines_arr[lo:hi])
            gap_prev = d - times[i - 1] if i else np.nan
            gap_line = d - last_in_line[line] if line in last_in_line else np.nan
            med = np.median(intervals[-20:]) if len(intervals) >= 3 else np.nan
            n_pub = int(np.searchsorted(pub_days, d)) if len(pub_days) else 0
            rows.append({
                "eco": eco, "pkg": pkg, "version": nv, "time": t, "y": (k, nv) in fixed,
                "lines_same_day": len(same_day_lines), "is_backport": int(is_backport),
                "bump_major": int(bump == "major"), "bump_minor": int(bump == "minor"), "bump_patch": int(bump in ("patch", "backport")),
                "days_since_prev": gap_prev, "days_since_prev_in_line": gap_line,
                "cadence_ratio": gap_prev / med if med and med > 0 and not np.isnan(gap_prev) else np.nan,
                "hour_utc": t.hour, "weekday": t.weekday(),
                "prior_advisories_public": n_pub,
                "days_since_last_advisory": d - pub_days[n_pub - 1] if n_pub else np.nan,
                "releases_prior_90d": int(i - np.searchsorted(times, d - 90)),
                "package_age_years": (d - first_day) / 365.25,
            })
            if i:
                intervals.append(gap_prev)
            last_in_line[line] = d
            max_seen = pv if max_seen is None or pv > max_seen else max_seen
    df = pd.DataFrame(rows)
    return df[df.time >= pd.Timestamp("2019-01-01", tz="UTC")].reset_index(drop=True)


def evaluate(df: pd.DataFrame) -> tuple[dict, pd.DataFrame]:
    """Watchlist setting: a release is scored only if its package already had a public advisory at release time,
    which is the set of packages a security team would realistically be watching."""
    from sklearn.ensemble import HistGradientBoostingClassifier
    from sklearn.metrics import average_precision_score, roc_auc_score

    df = df[df.prior_advisories_public > 0].reset_index(drop=True)
    X = df[FEATURES].copy()
    X["eco"] = (X["eco"] == "npm").astype(int)
    train, test = df.time < CUTOFF, df.time >= CUTOFF
    clf = HistGradientBoostingClassifier(max_depth=4, learning_rate=0.05, max_iter=400, l2_regularization=1.0,
                                         class_weight="balanced", random_state=7)
    clf.fit(X[train], df.y[train])
    p = clf.predict_proba(X[test])[:, 1]
    yt = df.y[test].values
    # baseline: the one rule a person would write, "patch release from a package with a past advisory"
    rule = (X[test]["bump_patch"] * (1 + (X[test]["prior_advisories_public"] > 0))).values
    out = df[test].assign(score=p)
    k = int(round(len(out) * 0.05))
    top = out.nlargest(k, "score")
    res = {
        "releases": int(len(df)), "packages": int(df[["eco", "pkg"]].drop_duplicates().shape[0]),
        "train_releases": int(train.sum()), "test_releases": int(test.sum()),
        "base_rate_pct": round(100 * yt.mean(), 2),
        "auc": round(roc_auc_score(yt, p), 3), "ap": round(average_precision_score(yt, p), 3),
        "auc_rule": round(roc_auc_score(yt, rule), 3), "ap_rule": round(average_precision_score(yt, rule), 3),
        "top5_precision_pct": round(100 * top.y.mean(), 1),
        "top5_recall_pct": round(100 * top.y.sum() / yt.sum(), 1),
        "top5_lift": round(top.y.mean() / yt.mean(), 1),
    }
    rng = np.random.default_rng(7)
    imp = {}
    Xt = X[test]
    for f in FEATURES:
        drops = []
        for _ in range(3):
            x = Xt.copy()
            x[f] = rng.permutation(x[f].values)
            drops.append(res["ap"] - average_precision_score(yt, clf.predict_proba(x)[:, 1]))
        imp[f] = round(float(np.mean(drops)), 4)
    res["importance_ap_drop"] = dict(sorted(imp.items(), key=lambda kv: -kv[1]))
    # a fixed weekly review budget
    wk = out.assign(week=out.time.dt.strftime("%G-%V")).sort_values("score", ascending=False).groupby("week").head(25)
    res["weekly_budget"] = 25
    res["weekly_precision_pct"] = round(100 * wk.y.mean(), 1)
    res["weekly_recall_pct"] = round(100 * wk.y.sum() / yt.sum(), 1)
    res["test_fixes"] = int(yt.sum())
    res["weekly_true_alerts"] = int(wk.y.sum())
    return res, out


def head_start(scored: pd.DataFrame, pairs: pd.DataFrame) -> dict:
    """For flagged true fixes, how many days before the advisory would the flag have come."""
    k = int(round(len(scored) * 0.05))
    thr = scored.score.nlargest(k).min()
    flagged = scored[(scored.score >= thr) & scored.y][["eco", "pkg", "version"]]
    pp = pairs.assign(version=[norm_version(e, v) for e, v in zip(pairs.eco, pairs.fix_version)])
    m = flagged.merge(pp[["eco", "pkg", "version", "gap_days", "severity"]], on=["eco", "pkg", "version"])
    early = m[m.gap_days > 1]
    return {
        "flagged_fixes_matched": int(len(m)),
        "flagged_before_advisory_pct": round(100 * len(early) / max(1, len(m)), 1),
        "median_head_start_days": round(float(early.gap_days.median()), 1) if len(early) else None,
        "flagged_high_critical_early": int(early.severity.isin(["HIGH", "CRITICAL"]).sum()),
    }
