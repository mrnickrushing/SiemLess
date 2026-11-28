# Attack-emulation records

Real logs captured while attack-emulation tools ran against lab
environments, used by `detections/validation/*.yml` and
`python -m app.cli.detections validate`.

## `stratus/` — AWS CloudTrail, Stratus Red Team

| | |
|---|---|
| Source | [invictus-ir/aws_dataset](https://github.com/invictus-ir/aws_dataset) — "a dataset with CloudTrail events from an attack simulation using Stratus" |
| License | MIT, Copyright (c) 2023 Invictus Incident Response |
| Tool | [Stratus Red Team](https://stratus-red-team.cloud) by Datadog, detonated on 2023-07-10 |
| Extraction | `backend/scripts/extract_stratus_dataset.py` (reproducible from a fresh clone) |

* One file per Stratus technique, in CloudTrail log-file format
  (`{"Records": [...]}`), holding only the calls made by that detonation
  (identified by the `stratus-red-team_<uuid>` user agent Stratus sets).
  Records are verbatim except that the CA certificate body in the Roles
  Anywhere records is truncated.
* `benign/` holds real records from the same exercise that must **not**
  alert: Stratus's clean-up of each technique (reverting shares, restoring
  logging…), Terraform set-up that resembles an attack (443 open to the
  internet, bucket policies for the CloudTrail service) and the analyst's
  own MFA console sign-in.
* The dataset is unlabelled; the UUID→technique mapping in the extraction
  script was inferred from each detonation's API calls. The two SSM
  `SendCommand` detonations are the least certain and are marked
  `inferred: true` in the manifest.
* Account IDs, IAM user names and private IPs are the dataset authors' lab
  values, published by them; nothing here is SiemLess-specific data.
