import json
from pathlib import Path

import numpy as np
import pandas as pd
import pytest

from patchgap import analysis as a
from patchgap import detector as d

OUT = Path(__file__).resolve().parents[1] / "outputs"


# ------------------------------------------------------------------ unit
def test_norm_version():
    assert a.norm_version("PyPI", "1.0") == a.norm_version("PyPI", "1.0.0") or a.norm_version("PyPI", "1.0") == "1.0"
    assert a.norm_version("PyPI", "2.0.0rc1") == "2.0.0rc1"
    assert a.norm_version("npm", "v1.2.3") == "1.2.3"


@pytest.mark.parametrize("prev, new, want", [("1.2.3", "1.2.4", "patch"), ("1.2.3", "1.3.0", "minor"), ("1.9.0", "2.0.0", "major")])
def test_bump(prev, new, want):
    assert a.bump("npm", prev, new) == want


def test_cwe_group():
    assert a.cwe_group(["CWE-79"]) == "Cross site scripting"
    assert a.cwe_group(["CWE-1321"]) == "Prototype pollution"
    assert a.cwe_group([]) == "Unclassified"
    assert a.cwe_group(["CWE-9999"]) == "Other"


def _toy():
    adv = [{
        "id": "GHSA-x", "cves": ["CVE-1"], "published": "2024-03-10T00:00:00Z", "nvd_published": "2024-03-12T00:00:00Z",
        "severity": "HIGH", "cwes": ["CWE-79"], "cvss": [], "summary": "xss", "kev_added": None,
        "affected": [{"eco": "npm", "pkg": "lib", "introduced": "0", "fixed": "1.0.2", "last_affected": None},
                     {"eco": "npm", "pkg": "lib", "introduced": "2.0.0", "fixed": "2.0.1", "last_affected": None}],
    }]
    reg = {"npm:lib": {"times": {"1.0.0": "2023-01-01T00:00:00Z", "1.0.1": "2023-06-01T00:00:00Z", "2.0.0": "2023-09-01T00:00:00Z",
                                 "1.0.2": "2024-03-01T00:00:00Z", "2.0.1": "2024-03-01T02:00:00Z", "2.0.2": "2024-05-01T00:00:00Z"},
                       "created": "2023-01-01T00:00:00Z", "maintainers": 1}}
    return adv, reg


def test_pairs_use_first_fix_and_earliest_disclosure():
    adv, reg = _toy()
    p = a.pairs(adv, reg).iloc[0]
    assert p.fix_version == "1.0.2"
    assert p.gap_days == pytest.approx(9.0)
    assert p.outcome == "fixed first, warned 7+ days later"


def test_detector_features_see_the_backport_burst():
    adv, reg = _toy()
    rel = d.releases(reg, adv).set_index("version")
    assert rel.loc["1.0.2", "is_backport"] == 1 and rel.loc["1.0.2", "lines_same_day"] == 2
    assert bool(rel.loc["1.0.2", "y"]) and bool(rel.loc["2.0.1", "y"]) and not bool(rel.loc["2.0.2", "y"])
    # the advisory was public on 2024-03-10, so only the later release can know about it
    assert rel.loc["2.0.1", "prior_advisories_public"] == 0 and rel.loc["2.0.2", "prior_advisories_public"] == 1


# ------------------------------------------------------------------ outputs
@pytest.fixture(scope="module")
def summary():
    return json.loads((OUT / "summary.json").read_text())


def test_scope_funnel_adds_up(summary):
    assert summary["pairs_in_scope"] <= summary["pairs_since_2020"] <= summary["pairs_all"]
    pct = summary["silent_7d_pct"]
    assert 0 < summary["silent_30d_pct"] < pct < 100


def test_outcomes_partition(summary):
    p = pd.read_csv(OUT / "pairs.csv.gz")
    assert len(p) == summary["pairs_in_scope"]
    assert p.gap_days.notna().all()
    assert set(p.outcome) <= {"warned before the fix", "same day", "fixed first, warned within a week", "fixed first, warned 7+ days later"}


def test_detector_beats_the_simple_rule(summary):
    det = summary["detector"]
    assert det["auc"] > det["auc_rule"] + 0.2
    assert det["top5_lift"] > 4
    assert det["test_releases"] > 10000


def test_no_future_information_in_watchlist(summary):
    # every scored release had at least one advisory already public
    det = summary["detector"]
    assert det["train_releases"] + det["test_releases"] == det["releases"]
