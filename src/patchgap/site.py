"""Build docs/index.html from outputs/. Run: python -m patchgap.site"""
from __future__ import annotations

import html
import json
import math

import numpy as np
import pandas as pd

from .analysis import OUT, ROOT

DOCS = ROOT / "docs"
E = html.escape
ZONES = [("warned before the fix", "#2f8f83"), ("same day", "#98a2b3"),
         ("fixed first, warned within a week", "#f0b866"), ("fixed first, warned 7+ days later", "#e0701c")]


def symlog(g):
    return math.copysign(math.log10(1 + abs(g)), g)


def build():
    s = json.loads((OUT / "summary.json").read_text())
    p = pd.read_csv(OUT / "pairs.csv.gz")
    yr = pd.read_csv(OUT / "outcome_by_year.csv", index_col=0)
    cwe = pd.read_csv(OUT / "by_cwe.csv")
    pk = pd.read_csv(OUT / "packages.csv")
    ex = pd.read_csv(OUT / "caught_early.csv")
    det = s["detector"]

    # histogram on a symmetric log scale of days
    edges = np.linspace(-3.1, 3.6, 68)
    xs = p.gap_days.map(symlog)
    bins = []
    for lo, hi in zip(edges[:-1], edges[1:]):
        m = (xs >= lo) & (xs < hi)
        sub = p[m]
        if not len(sub):
            bins.append({"lo": lo, "hi": hi, "n": 0})
            continue
        mid = (lo + hi) / 2
        zone = sub.outcome.mode().iloc[0]
        top = sub.sort_values("severity").head(3)
        bins.append({"lo": round(lo, 3), "hi": round(hi, 3), "n": int(len(sub)),
                     "zone": [z for z, _ in ZONES].index(zone),
                     "from": round(math.copysign(10 ** abs(lo) - 1, lo), 1), "to": round(math.copysign(10 ** abs(hi) - 1, hi), 1),
                     "ex": [f"{r.pkg} ({r.eco})" for r in sub.sample(min(3, len(sub)), random_state=1).itertuples()]})

    # package lookup for the dependency checker
    pkg_json = {f"{r.eco}:{r.pkg.lower()}": [int(r.advisories), int(r.silent), round(float(r.median_gap), 1)] for r in pk.itertuples()}
    worst = (p[p.gap_days > 7].sort_values("gap_days", ascending=False).groupby(["eco", "pkg"]).head(1)
             .set_index(p[p.gap_days > 7].sort_values("gap_days", ascending=False).groupby(["eco", "pkg"]).head(1).apply(lambda r: f"{r.eco}:{r.pkg.lower()}", axis=1)))
    worst_json = {k: [r.id, r.severity, round(float(r.gap_days)), r.fix_version, r.summary[:110]] for k, r in worst.iterrows()}

    yr_rows = [{"y": int(y), "v": [float(r[z]) for z, _ in ZONES]} for y, r in yr.iterrows()]
    cwe = cwe[~cwe.cwe_group.isin(["Unclassified"])].sort_values("silent_pct", ascending=False)
    imp = det["importance_ap_drop"]
    imp_names = {
        "days_since_last_advisory": "Days since this package last had a public advisory",
        "releases_prior_90d": "How busy the release schedule was in the last 90 days",
        "prior_advisories_public": "How many advisories the package already had",
        "days_since_prev_in_line": "Days since the last release on the same version line",
        "lines_same_day": "Several version lines patched within 24 hours",
        "cadence_ratio": "Release came early compared with the usual rhythm",
        "days_since_prev": "Days since the previous release",
        "package_age_years": "Package age",
    }
    imp_rows = [(imp_names[k], v) for k, v in imp.items() if k in imp_names][:6]
    exr = ex.head(14)

    data = {"bins": bins, "zones": ZONES, "years": yr_rows, "pk": pkg_json, "worst": worst_json}

    def pct(x):
        return f"{x:g}%"

    rows_html = "".join(
        f"<tr><td><b>{E(r.pkg)}</b> <span class='eco'>{E(r.eco)}</span></td><td>{E(str(r.version))}</td><td>{E(r.severity.title())}</td>"
        f"<td class='n'>{round(r.gap_days)} days</td><td>{E(r.summary[:90])}</td></tr>" for r in exr.itertuples())
    cwe_html = "".join(
        f"<div class='hb'><span class='hl'>{E(r.cwe_group)}</span><span class='bar'><i style='width:{r.silent_pct}%'></i></span><span class='hv'>{r.silent_pct:g}%</span></div>"
        for r in cwe.itertuples())
    imp_max = max(v for _, v in imp_rows)
    imp_html = "".join(
        f"<div class='hb'><span class='hl wide'>{E(n)}</span><span class='bar'><i class='blue' style='width:{100 * v / imp_max:.0f}%'></i></span></div>"
        for n, v in imp_rows)

    page = f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>The Patch Gap · how long open source security fixes sit in public before anyone is warned</title>
<meta name="description" content="{s['silent_7d_pct']:g}% of PyPI and npm security fixes were public at least a week before the advisory that scanners read. A model that spots them from the registry alone.">
<link rel="preconnect" href="https://fonts.googleapis.com"><link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=Schibsted+Grotesk:wght@400;500;600;700;800;900&family=IBM+Plex+Sans:wght@400;500;600&display=swap">
<style>
:root{{--bg:#f3f5f8;--card:#e7ebf1;--ink:#101828;--ink2:#475467;--rule:#d0d5dd;--night:#0d1626;--amber:#e0701c;--amber2:#f0b866;--teal:#2f8f83;--grey:#98a2b3;--blue:#3a6ea5;
--d:"Schibsted Grotesk",system-ui,sans-serif;--b:"IBM Plex Sans",system-ui,sans-serif}}
*{{box-sizing:border-box}} body{{margin:0;background:var(--bg);color:var(--ink);font:16px/1.6 var(--b)}}
a{{color:var(--blue)}} .w{{max-width:1080px;margin:0 auto;padding:0 22px}}
.hero{{background:var(--night);color:#e9edf5;padding:64px 0 40px;position:relative;overflow:hidden}}
.hero h1{{font:900 clamp(40px,6.4vw,82px)/.95 var(--d);letter-spacing:-.03em;margin:0 0 20px;max-width:15ch}}
.hero h1 em{{font-style:normal;color:var(--amber2)}}
.hero p.lede{{font-size:clamp(18px,2vw,21px);max-width:60ch;color:#c4cbd8;margin:0 0 28px}}
.kpis{{display:grid;grid-template-columns:repeat(4,1fr);gap:0;border-top:1px solid #2a3650;margin-top:8px}}
.kpis div{{padding:18px 18px 4px 0}} .kpis b{{display:block;font:800 clamp(30px,3.6vw,46px)/1 var(--d);color:#fff;letter-spacing:-.02em}}
.kpis span{{font-size:14px;color:#9aa6bd}}
.chartwrap{{position:relative;margin:30px 0 6px}}
canvas{{display:block;width:100%;height:300px}}
.axis{{display:flex;justify-content:space-between;font-size:13px;color:#9aa6bd;margin-top:6px}}
.legend{{display:flex;flex-wrap:wrap;gap:16px;font-size:13.5px;color:#c4cbd8;margin-top:14px}}
.legend i{{display:inline-block;width:10px;height:10px;border-radius:2px;margin-right:6px;vertical-align:-1px}}
#tip{{position:fixed;pointer-events:none;background:#fff;color:var(--ink);font-size:13px;padding:8px 10px;border-radius:8px;box-shadow:0 8px 24px rgba(0,0,0,.25);opacity:0;max-width:280px;z-index:9}}
section{{padding:64px 0 8px}} h2{{font:800 clamp(28px,3.6vw,42px)/1.05 var(--d);letter-spacing:-.02em;margin:0 0 14px;max-width:24ch}}
.lead{{color:var(--ink2);max-width:66ch;margin:0 0 22px;font-size:17px}}
.grid2{{display:grid;grid-template-columns:1fr 1fr;gap:28px}}
.card{{background:var(--card);border-radius:18px;padding:24px}}
.stack{{display:grid;gap:8px}} .yrow{{display:grid;grid-template-columns:44px 1fr;align-items:center;gap:10px;font-size:13.5px}}
.ybar{{display:flex;height:22px;border-radius:5px;overflow:hidden;gap:2px}} .ybar i{{display:block;height:100%}}
.hb{{display:grid;grid-template-columns:170px 1fr 48px;gap:10px;align-items:center;font-size:14px;margin:7px 0}}
.hb .hl.wide{{grid-column:1/-1;margin-bottom:-4px}} .hb:has(.wide){{grid-template-columns:1fr}}
.bar{{height:14px;background:#d8dee8;border-radius:4px;overflow:hidden}} .bar i{{display:block;height:100%;background:var(--amber);border-radius:4px}} .bar i.blue{{background:var(--blue)}}
.hv{{text-align:right;font-variant-numeric:tabular-nums}}
.check textarea{{width:100%;min-height:150px;font:14px/1.5 ui-monospace,Menlo,monospace;padding:14px;border-radius:12px;border:1px solid var(--rule);background:#fff;color:var(--ink)}}
.check .row{{display:flex;gap:10px;flex-wrap:wrap;margin:10px 0 18px;align-items:center}}
button{{font:600 15px var(--b);padding:10px 16px;border-radius:999px;border:1.5px solid var(--ink);background:var(--ink);color:#fff;cursor:pointer}}
button.ghost{{background:transparent;color:var(--ink)}}
table{{width:100%;border-collapse:collapse;font-size:14px}} th,td{{text-align:left;padding:8px 10px;border-bottom:1px solid var(--rule);vertical-align:top}}
th{{font-weight:600;color:var(--ink2)}} td.n{{white-space:nowrap;font-variant-numeric:tabular-nums;font-weight:600}} .eco{{font-size:12px;color:var(--ink2)}}
.tag{{display:inline-block;padding:1px 8px;border-radius:999px;font-size:12.5px;font-weight:600}}
.t-hi{{background:#fde2cc;color:#8a3b07}} .t-mid{{background:#fdf0d5;color:#7a5410}} .t-ok{{background:#dcefe9;color:#1d5f56}} .t-none{{background:#e4e7ec;color:#475467}}
.big3{{display:grid;grid-template-columns:repeat(3,1fr);gap:16px;margin:8px 0 22px}} .big3 div{{background:var(--card);border-radius:16px;padding:18px}}
.big3 b{{display:block;font:800 36px/1 var(--d);letter-spacing:-.02em;margin-bottom:6px}} .big3 span{{font-size:14px;color:var(--ink2)}}
.note{{font-size:14px;color:var(--ink2)}} footer{{padding:48px 0;color:var(--ink2);font-size:14px}}
ul.limits li{{margin:6px 0}}
@media(max-width:820px){{.kpis{{grid-template-columns:1fr 1fr}}.grid2,.big3{{grid-template-columns:1fr}}.hb{{grid-template-columns:120px 1fr 44px}} canvas{{height:220px}}}}
</style></head><body>
<header class="hero"><div class="w">
<h1>The fix was public. <em>The warning came weeks later.</em></h1>
<p class="lede">Dependency scanners like Dependabot, npm audit and pip-audit can only warn you once a vulnerability reaches an advisory database. I matched {s['pairs_in_scope']:,} PyPI and npm security fixes from GitHub's reviewed advisories (2020 to 2026) to the moment each fixed version was uploaded. In {s['silent_7d_pct']:g}% of cases the fix sat in public for at least a week before the advisory, long enough for anyone reading the patch to work out what it fixed.</p>
<div class="kpis">
<div><b>{s['silent_7d_pct']:g}%</b><span>of fixes were out 7+ days before the advisory</span></div>
<div><b>{s['median_gap_when_silent']:g} days</b><span>median head start for the fix in those cases</span></div>
<div><b>{s['critical_high_silent_30d']:,}</b><span>critical or high fixes sat unannounced for over a month</span></div>
<div><b>{s['same_day_pct']:g}%</b><span>were disclosed on the same day as the fix, the coordinated ideal</span></div>
</div>
<div class="chartwrap"><canvas id="hist" aria-label="Histogram of days between the fix release and the advisory"></canvas>
<div class="axis"><span>Warning came first, 3 years</span><span>1 month</span><span>Same day</span><span>1 month</span><span>1 year</span><span>Fix came first, 10 years</span></div></div>
<div class="legend" id="legend"></div>
<p style="font-size:13px;color:#9aa6bd;margin:10px 0 0">Each bar counts fixes. Bar height uses a square root scale so the smaller groups stay visible. Hover a bar for the count and example packages.</p>
</div></header>
<div id="tip"></div>
<main class="w">

<section>
<h2>Check your own dependencies</h2>
<p class="lead">Paste a requirements.txt or package.json. Each package is checked against its history in the reviewed advisory database: how many advisories it has had, and how often its fixes shipped a week or more before the warning. Everything runs in your browser.</p>
<div class="check">
<textarea id="deps" spellcheck="false" aria-label="Paste requirements.txt or package.json">gunicorn==21.2.0
django>=4.2
pillow
requests
"electron": "^28.0.0",
"next": "14.1.0",
"lodash": "4.17.21"</textarea>
<div class="row"><button id="run">Check packages</button><button class="ghost" id="clear">Clear</button><span class="note" id="checkNote"></span></div>
<div id="result"></div>
</div>
</section>

<section class="grid2">
<div>
<h2>It has not got better</h2>
<p class="lead">Share of fixes in each outcome, by the year the vulnerability became public. Same day disclosure has grown, but the share of fixes left unannounced for over a week has stayed above a third every year.</p>
<div class="card stack" id="years"></div>
</div>
<div>
<h2>Some bug types wait longer</h2>
<p class="lead">Share of fixes released 7+ days before the advisory, by weakness type. Access control and injection fixes sit unannounced most often. Memory safety fixes, mostly in native extensions, are announced fastest.</p>
<div class="card">{cwe_html}</div>
</div>
</section>

<section>
<h2>Can you see a security fix coming, before the advisory exists?</h2>
<p class="lead">I trained a gradient boosting model on {det['releases']:,} releases from {det['packages']:,} packages that already had at least one public advisory, using only what the registry shows at release time. It learned on releases before 2024 and was tested on {det['test_releases']:,} releases from 2024 to 2026, where {det['base_rate_pct']:g}% were security fixes.</p>
<div class="big3">
<div><b>{det['auc']:.2f}</b><span>ROC AUC on the later releases, against {det['auc_rule']:.2f} for the obvious rule of flagging patch releases</span></div>
<div><b>{det['top5_lift']:g}x</b><span>more security fixes in the top 5% of flagged releases than by chance ({det['top5_precision_pct']:g}% against {det['base_rate_pct']:g}%)</span></div>
<div><b>{det['head_start']['median_head_start_days']:g} days</b><span>median warning before the advisory, for the {det['head_start']['flagged_before_advisory_pct']:g}% of caught fixes that shipped first</span></div>
</div>
<div class="grid2">
<div class="card"><p class="note" style="margin-top:0">What gives a security release away, measured as the drop in average precision when each signal is shuffled</p>{imp_html}</div>
<div class="card"><p class="note" style="margin-top:0">A security team that reviews the top {det['weekly_budget']} flagged releases each week</p>
<p style="font:800 34px/1.1 var(--d);margin:4px 0 8px">{det['weekly_precision_pct']:g}% are real fixes</p>
<p class="note">Over {det['test_fixes']:,} security fixes in the test period, that review would have caught {det['weekly_true_alerts']:,} of them, {det['weekly_recall_pct']:g}%, while reading about 25 releases a week.</p></div>
</div>
</section>

<section>
<h2>Caught early</h2>
<p class="lead">High and critical fixes from the test period that the model put in its top 5% at release time, ranked by how long the advisory took to follow.</p>
<div class="card" style="overflow-x:auto"><table><thead><tr><th>Package</th><th>Fixed in</th><th>Severity</th><th>Advisory followed</th><th>Advisory</th></tr></thead><tbody>{rows_html}</tbody></table></div>
</section>

<section>
<h2>How it was measured</h2>
<ul class="limits">
<li><b>Advisories.</b> GitHub's reviewed advisories for PyPI and npm, withdrawn ones removed, joined to CISA's Known Exploited Vulnerabilities list. Only {s['kev_pairs']} pairs were later exploited, too few to compare reliably. Malware takedowns are excluded because they have no real fix.</li>
<li><b>When it became public.</b> The earlier of the GitHub advisory date and the NVD date, from 2020 on, because GitHub backfilled older advisories with import dates. NVD published first in {pd.read_csv(OUT/'first_source.csv', index_col=0).iloc[:,0].get('NVD first', 0):,} cases.</li>
<li><b>When the fix shipped.</b> The upload time of the first fixed version in the registry (PyPI JSON API, npm registry metadata), across all patched version lines. {s['no_fix_listed_pct']:g}% of advisories list no fix and {s['fix_not_in_registry_pct']:g}% name a version the registry does not have; both are left out.</li>
<li><b>What "silent" means here.</b> Not hidden. A changelog, commit or issue may have mentioned the problem. It means no advisory existed, so scanners stayed quiet.</li>
<li><b>Model limits.</b> Only packages that already had an advisory are scored, which is how a real watchlist works. Releases from late 2026 may be security fixes whose advisory has not been written yet, so precision there is a lower bound. One fast growing project, openclaw, contributes many 2026 advisories.</li>
</ul>
<p class="note">Code, data and tests: <a href="https://github.com/satwik-kotta/patch-gap">github.com/satwik-kotta/patch-gap</a>. Registry data fetched {E(str(s['registry_fetched_at']))}.</p>
</section>
</main>
<footer class="w">Satwik Kotta. Data from the GitHub Advisory Database (CC BY 4.0), CISA KEV, PyPI and npm.</footer>
<script>
const D = {json.dumps(data, separators=(",", ":")).replace("</", "<\\/")};
const tip = document.getElementById("tip");
const showTip = (e, h) => {{ tip.innerHTML = h; tip.style.left = Math.min(e.clientX + 14, innerWidth - 300) + "px"; tip.style.top = (e.clientY + 14) + "px"; tip.style.opacity = 1; }};
const hideTip = () => tip.style.opacity = 0;
document.getElementById("legend").innerHTML = D.zones.map(([n, c]) => `<span><i style="background:${{c}}"></i>${{n[0].toUpperCase() + n.slice(1)}}</span>`).join("");

// hero histogram, bars grow once on load
const cv = document.getElementById("hist"), cx = cv.getContext("2d");
let geo = [];
function draw(k) {{
  const r = cv.getBoundingClientRect(), dpr = Math.min(2, devicePixelRatio || 1);
  cv.width = r.width * dpr; cv.height = r.height * dpr; cx.setTransform(dpr, 0, 0, dpr, 0, 0);
  const W = r.width, H = r.height, lo = -3.1, hi = 3.6, max = Math.max(...D.bins.map(b => b.n));
  const X = v => (v - lo) / (hi - lo) * W;
  cx.clearRect(0, 0, W, H); geo = [];
  cx.strokeStyle = "#2a3650"; cx.beginPath(); cx.moveTo(X(0), 0); cx.lineTo(X(0), H); cx.stroke();
  D.bins.forEach(b => {{
    if (!b.n) return;
    const x0 = X(b.lo) + 1, x1 = X(b.hi) - 1, h = (H - 4) * Math.sqrt(b.n / max) * k;
    cx.fillStyle = D.zones[b.zone][1]; cx.beginPath(); cx.roundRect(x0, H - h, Math.max(1, x1 - x0), h, [3, 3, 0, 0]); cx.fill();
    geo.push([x0, x1, b]);
  }});
}}
const reduce = matchMedia("(prefers-reduced-motion: reduce)").matches;
(function grow(t0) {{ const go = now => {{ const k = reduce ? 1 : Math.min(1, (now - t0) / 900); draw(1 - Math.pow(1 - k, 3)); if (k < 1) requestAnimationFrame(go); }}; requestAnimationFrame(go); }})(performance.now());
addEventListener("resize", () => draw(1));
const fmt = d => {{ const a = Math.abs(d); return a < 1 ? "same day" : a < 60 ? `${{Math.round(a)}} days` : a < 730 ? `${{Math.round(a / 30)}} months` : `${{(a / 365).toFixed(1)}} years`; }};
cv.addEventListener("pointermove", e => {{
  const r = cv.getBoundingClientRect(), x = e.clientX - r.left, g = geo.find(([a, b]) => x >= a - 1 && x <= b + 1);
  if (!g) return hideTip(); const b = g[2];
  const side = b.to <= 0 ? "Warning came " + fmt(b.from) + " to " + fmt(b.to) + " before the fix" : b.from >= 0 ? "Fix came " + fmt(b.from) + " to " + fmt(b.to) + " before the warning" : "Fix and warning within a day";
  showTip(e, `<b>${{b.n.toLocaleString()}} fixes</b><br>${{side}}<br><span style="color:#475467">e.g. ${{b.ex.join(", ")}}</span>`);
}});
cv.addEventListener("pointerleave", hideTip);

// years
document.getElementById("years").innerHTML = D.years.map(y => `<div class="yrow"><span>${{y.y}}</span><span class="ybar">${{y.v.map((v, i) => `<i style="width:${{v}}%;background:${{D.zones[i][1]}}" data-t="${{y.y}}: ${{v}}% ${{D.zones[i][0]}}"></i>`).join("")}}</span></div>`).join("");
document.getElementById("years").addEventListener("pointermove", e => {{ const t = e.target.dataset.t; t ? showTip(e, t) : hideTip(); }});
document.getElementById("years").addEventListener("pointerleave", hideTip);

// dependency checker
function parseDeps(text) {{
  const out = new Map(), t = text.trim();
  try {{ const j = JSON.parse(t); ["dependencies", "devDependencies", "peerDependencies"].forEach(k => Object.keys(j[k] || {{}}).forEach(n => out.set("npm:" + n.toLowerCase(), n))); if (out.size) return out; }} catch (e) {{}}
  t.split(/\\n/).forEach(line => {{
    const l = line.trim(); if (!l || l.startsWith("#")) return;
    const m = l.match(/^"(@?[^"]+)"\\s*:/);
    if (m) {{ out.set("npm:" + m[1].toLowerCase(), m[1]); return; }}
    const p = l.match(/^([A-Za-z0-9._-]+)(\\[[^\\]]*\\])?\\s*([=<>!~].*)?$/);
    if (p) {{ const n = p[1].toLowerCase().replace(/[._]+/g, "-"); out.set("PyPI:" + n, p[1]); out.set("npm:" + p[1].toLowerCase(), p[1]); }}
  }});
  return out;
}}
function check() {{
  const deps = parseDeps(document.getElementById("deps").value), rows = [];
  const pyNorm = k => k; // keys are already normalised
  deps.forEach((name, key) => {{
    let rec = D.pk[key];
    if (!rec && key.startsWith("PyPI:")) rec = D.pk["PyPI:" + key.slice(5).replace(/-/g, "_")] || D.pk["PyPI:" + key.slice(5).replace(/-/g, ".")];
    if (!rec) return;
    const [n, silent, med] = rec, rate = silent / n, w = D.worst[key];
    const cls = rate >= .5 ? "t-hi" : rate >= .25 ? "t-mid" : "t-ok", lab = rate >= .5 ? "Usually ships fixes first" : rate >= .25 ? "Sometimes ships fixes first" : "Usually announced promptly";
    rows.push({{ name, eco: key.split(":")[0], n, silent, med, cls, lab, w, rate }});
  }});
  rows.sort((a, b) => b.rate - a.rate || b.n - a.n);
  const found = rows.length, total = new Set([...deps.values()]).size;
  document.getElementById("checkNote").textContent = found ? `${{found}} of your packages have reviewed advisories since 2020` : (total ? "None of these packages have reviewed advisories since 2020" : "");
  document.getElementById("result").innerHTML = found ? `<div class="card" style="overflow-x:auto"><table><thead><tr><th>Package</th><th>Advisories</th><th>Fixed 7+ days before warning</th><th>Pattern</th><th>Longest wait</th></tr></thead><tbody>${{rows.map(r => `<tr><td><b>${{r.name}}</b> <span class="eco">${{r.eco}}</span></td><td class="n">${{r.n}}</td><td class="n">${{r.silent}} (${{Math.round(100 * r.rate)}}%)</td><td><span class="tag ${{r.cls}}">${{r.lab}}</span></td><td>${{r.w ? `${{r.w[2]}} days, ${{r.w[1].toLowerCase()}}, fixed in ${{r.w[3]}}` : "none over a week"}}</td></tr>`).join("")}}</tbody></table></div><p class="note">A package that often ships fixes first is worth watching at release time, not only when an advisory arrives.</p>` : "";
}}
document.getElementById("run").addEventListener("click", check);
document.getElementById("clear").addEventListener("click", () => {{ document.getElementById("deps").value = ""; check(); }});
check();
</script></body></html>"""
    DOCS.mkdir(exist_ok=True)
    (DOCS / "index.html").write_text(page)
    return DOCS / "index.html"


if __name__ == "__main__":
    print(build())
