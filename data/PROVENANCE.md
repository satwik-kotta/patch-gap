# Data provenance

| File | Source | Snapshot | sha256 |
|---|---|---|---|
| `raw/advisories.json.gz` | [github/advisory-database](https://github.com/github/advisory-database) (CC BY 4.0), reviewed advisories for PyPI and npm, withdrawn ones removed, joined to [cisagov/kev-data](https://github.com/cisagov/kev-data) | advisory-database `54d2eb0f` (2026-12-24), kev-data `2907ab22` | `ba7c5aeac893a42b7b216a612244c637f3a79decf36cfbc28899be092fbe9d73` |
| `raw/release_times.json.gz` | Upload time of every version of every affected package, from the public PyPI JSON API (`pypi.org/pypi/<name>/json`) and the npm registry metadata (`registry.npmjs.org/<name>`) | fetched 2026-12-24T21:10Z | `882c1f3b8c34995de18ba3d82eda444e7b467b34e845908235005dafa3320da4` |

Rebuild from scratch:

```
git clone --depth 1 https://github.com/github/advisory-database
git clone --depth 1 https://github.com/cisagov/kev-data
PYTHONPATH=src python -m patchgap.extract advisories advisory-database kev-data
PYTHONPATH=src python -m patchgap.extract registry
```

Registry metadata changes as packages publish and unpublish versions, so a new fetch will differ slightly from the snapshot kept here.
For PyPI, a version's time is its earliest file upload. For npm it is the publish time recorded in the package document.
