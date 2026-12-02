# Sigma sources (SigmaHQ sync)

SiemLess can subscribe to [SigmaHQ](https://github.com/SigmaHQ/sigma), or to
any repository of Sigma rules, and keep the rules up to date without
overwriting your tuning.

Open **Rules → Sigma sources → Subscribe to SigmaHQ**. Start with
**Preview** to see what a sync would do, then **Sync now**.

## What a source is

| Setting | Default | |
| --- | --- | --- |
| URL | `https://github.com/SigmaHQ/sigma` | a GitHub repository, or any `https://` `.tar.gz` archive |
| Branch or tag | `master` | pin a release tag (for example `r2025-01-01`) to update only when you choose |
| Include / exclude | `rules/**/*.yml` / `**/deprecated/**`, `**/unsupported/**` | path globs; `**` crosses directories. Add `rules-emerging-threats/**/*.yml` or `rules-threat-hunting/**/*.yml` for those sets |
| Lowest status | `test` | `stable`; `test` and `stable`; or everything including `experimental`. `deprecated` and `unsupported` are never imported |
| Lowest level | `medium` | `informational` up to `critical` |
| Enable new rules | off | off imports new rules **disabled**, so you review before they alert |
| Sync every | 24 hours | the scheduler checks every 15 minutes |

Only admins can add, change, sync or delete a source, because a sync fetches
from the internet and changes the rule set. Anyone can view sources and
their sync history.

## What a sync does

1. **Checks the revision.** For GitHub it asks for the commit of the branch or
   tag. If that commit hasn't changed since the last sync, nothing is
   downloaded. Other archive URLs are identified by their SHA-256.
2. **Downloads safely.** The archive is limited to 64 MB, or 256 MB unpacked.
   Links and paths that escape the archive are skipped. Only YAML files
   selected by the include and exclude globs are read.
3. **Converts** each file with the same converter as **Import Sigma**. This
   runs in a worker thread.
4. **Compares** the result with the rules this source already owns, and
   records every outcome:

| Outcome | Meaning |
| --- | --- |
| **New** | Imported, enabled only if the source enables new rules. Unknown log sources stay disabled, as with manual import. |
| **Updated** | The upstream file changed. The rule's logic, severity, ATT&CK mapping and alert text are replaced, and a rule version is recorded (Rules → versions). Whether the rule is enabled, and its suppressions, are kept. |
| **Kept local edit** | The upstream file changed, but someone edited the rule here. Your version stays. **Reset** (`POST /detections/sigma/rules/{id}/reset`) lets the next sync take upstream's version. |
| **Disabled** | The rule was deleted upstream, deprecated, or now falls outside the source's filters. It is disabled and tagged `sigma-sync:removed`, never deleted, so its alerts keep their history. If it comes back, it is **restored**. |
| **Didn't convert** | The file uses something SiemLess can't evaluate exactly, for example `base64offset`. Any rule already imported from it is left as it was. |
| **Conflict** | The rule id already belongs to another source or to a manually imported rule. Nothing is overwritten. |

**Preview** runs steps 1–4 without saving anything.

Every sync is kept with its full change list. Rule names are unique in
SiemLess, so when two upstream rules share a title, the second one gets its
rule id appended.

## SigmaHQ in numbers

Measured against SigmaHQ's `rules/` directory, 3,164 files.

| Filter | Rules imported | Didn't convert |
| --- | --- | --- |
| `test`+ and `medium`+ (default) | 2,619 | 17 |
| everything | 3,144 | 20 |

- A full sync takes about 12 seconds, almost all of it conversion.
- A sync at an unchanged commit takes under a second.

Enable rules in batches: by log source you actually ingest, or by ATT&CK
technique from the coverage matrix. Thousands of community rules all
alerting at once will drown a SOC.

## API

| Method | Path | |
| --- | --- | --- |
| GET | `/api/v1/detections/sigma/sources` | sources, with rule counts and last run |
| POST | `/api/v1/detections/sigma/sources` | subscribe (admin) |
| PATCH / DELETE | `/api/v1/detections/sigma/sources/{id}` | change, or unsubscribe. Unsubscribing keeps the rules and disables them unless `disable_rules=false` |
| POST | `/api/v1/detections/sigma/sources/{id}/sync` | `{"dry_run": true}` to preview; `{"force": true}` to sync an unchanged revision |
| GET | `/api/v1/detections/sigma/sources/{id}/runs`, `/api/v1/detections/sigma/runs/{run_id}` | history, and one run with its changes |
| POST | `/api/v1/detections/sigma/rules/{id}/reset` | drop the local-edit flag so the next sync updates the rule |
