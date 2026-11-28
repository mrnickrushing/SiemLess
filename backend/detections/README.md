# Detection library (detection-as-code)

Every built-in SiemLess detection is a YAML file in `rules/`, and every rule
has a test suite in `tests/` with logs that **must fire** and near-miss logs
that **must stay quiet**. CI runs all of them on every push and pull request
(`.github/workflows/ci.yml`), and the server syncs `rules/` into the database
at startup.

```
detections/
├── rules/     one rule per file, named <id>.yml
├── tests/       one suite per rule, same file name
├── samples/     vendor-format sample logs the tests replay (CloudTrail, Okta, Entra ID, k8s audit)
│   └── attacks/ real logs from attack-emulation tools (Stratus Red Team), with provenance
└── validation/  manifests: emulated attack → records → rules that must fire
```

`python -m app.cli.detections validate` replays the real attacks and fails if
an expected rule stops firing; see [docs/attack-validation.md](../../docs/attack-validation.md).
A test case can pick one record out of a CloudTrail log file with
`record: {eventName: StopLogging}` (or an index).

## Run the tests

```bash
cd backend
python -m app.cli.detections test                       # human-readable
python -m app.cli.detections test --format junit --output reports/detections.xml
python -m app.cli.detections coverage                   # ATT&CK coverage of the library
python -m app.cli.detections coverage --format navigator --output layer.json
python -m app.cli.detections export-sigma out/          # publish the library as Sigma
python -m app.cli.detections import-sigma ~/sigma/rules --report report.json
```

`python -m pytest tests/test_detections` runs the same cases as individual
pytest tests, plus a Sigma round trip of every rule.

## Rule format

```yaml
id: aws-console-login-without-mfa        # stable, unique, never reused
name: AWS Console Login Without MFA
description: ...
severity: high                           # low | medium | high | critical
category: authentication
mitre:
  tactic: Initial Access
  techniques: [T1078.004]                # validated against the bundled ATT&CK catalog
condition:
  operator: AND                          # AND | OR, groups nest, any node may have negate: true
  group_by: user                         # threshold / dedup key
  filters:
    - {field: log_type, op: equals, value: cloudtrail}
    - {field: parsed_fields.additionalEventData.MFAUsed, op: equals, value: "No"}
    - {field: parsed_fields.userIdentity.type, op: in, value: [IAMUser, Root]}
threshold: 1                             # events (or distinct values, see below) needed
time_window: 3600                        # seconds
alert:
  title: AWS console login without MFA by {group}
  description: "{group} signed in from {source_ip} without MFA."
tags: [aws, cloudtrail, mfa]
```

**Operators:** `equals` `not_equals` `in` `not_in` `contains` `not_contains`
`startswith` `endswith` `wildcard` (`*`, `?`) `regex` `cidr` `gt` `gte` `lt`
`lte` `exists` (`value: false` = field absent). `value` may be a list (any
of); add `all: true` to require every value. `value_field` compares against
another field of the same event.

**Fields:** top-level event fields (`source_ip`, `user`, `action`,
`log_type`, `category`, …), `parsed_fields.<path>` into the vendor record
(lists are searched element by element, keys are matched case-insensitively
as a fallback), `normalized_fields.<ecs.key>`, and `_text` (raw log + message).

**Correlation options** on the top-level condition:

* `distinct: <field>` — count distinct values instead of events (port scans,
  password sprays).
* `correlation: {type: impossible_travel, max_speed_kmh: 900, min_distance_km: 500}`
  — two matching events for the same `group_by` whose coordinates imply an
  impossible speed. Okta and Entra ID parsers expose `parsed_fields.geo_lat/geo_lon`.

## Test format

```yaml
rule: aws-console-login-without-mfa
cases:
  - name: IAM user console login without MFA fires
    expect: alert
    events:
      - sample: aws/console_login.json            # a file in samples/
        patch: {additionalEventData.MFAUsed: "No"}  # dotted-path edits
  - name: federated SSO login stays quiet
    expect: no_alert
    events:
      - sample: aws/console_login.json
        patch: {additionalEventData.MFAUsed: "No", userIdentity.type: AssumedRole}
  - name: five failures from one IP
    expect: alert
    events:
      - raw: "Jan 15 12:00:0{i} bastion sshd[1]: Failed password for root from 203.0.113.42 port 22 ssh2"
        repeat: 5        # {i} is replaced with 0..4
        every: 20        # seconds between events
    suppressions:        # optional: prove an allowlist works
      - {field: source_ip, op: equals, value: 198.51.100.250}
```

Event specs: `raw` (a log line through the real parser), `json` (a record),
`sample` (+ `patch`), or `event` (already-normalised fields). `set` overrides
fields after parsing; `at` places an event at an absolute offset in seconds.

The library contract, enforced in CI: every rule has a suite with at least
one `expect: alert` case and one `expect: no_alert` case, and maps to a
current ATT&CK technique. Write the negative case as the closest legitimate
activity you can think of — that is what keeps a rule from being noisy.
