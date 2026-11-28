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
├── samples/     logs the tests replay: CloudTrail, Okta, Entra ID, k8s audit, and real
│   │            Windows / Linux attack telemetry from OTRF Security-Datasets (see samples/README.md)
│   └── attacks/ real logs from attack-emulation tools (Stratus Red Team), with provenance
└── validation/  manifests: emulated attack → records → rules that must fire
```

`python -m app.cli.detections validate` replays the real attacks and fails if
an expected rule stops firing; see [docs/attack-validation.md](../../docs/attack-validation.md).
A test case can pick one record out of a CloudTrail log file with
`record: {eventName: StopLogging}` (or an index).

## Endpoint telemetry (Windows and Linux)

| Source | Shapes accepted | `log_type` | Notes |
|--------|-----------------|-----------|-------|
| Sysmon (Windows and Sysmon for Linux) | NXLog JSON, Winlogbeat / Elastic Agent JSON, EVTX→JSON (`evtx_dump`, python-evtx), raw event XML, XML over syslog | `sysmon` | `parsed_fields.sigma_category` is derived from the event ID (1 process_creation, 3 network_connection, 10 process_access, 12–14 registry_*, 22 dns_query…); `parsed_fields.os` is `windows` or `linux` |
| Windows Security | same | `windows` | 4688 also gets `Image` / `ParentImage` / `User` so `process_creation` Sigma rules apply |
| Windows System / Application | same | `windows_system`, `windows_application` | e.g. 7045 service installs |
| PowerShell | same | `powershell` | 4104 → `ps_script`, 4103 → `ps_module`, 400/600/800 classic |
| Other channels (Defender, TaskScheduler, WMI-Activity, BITS, AppLocker…) | same | `windows_event` | matched by `parsed_fields.Channel` |
| Linux auditd | raw `audit.log` (file upload groups records by serial), single lines over syslog | `auditd` | hex arguments decoded; `SYSCALL` holds the syscall name; execve events also get `Image` / `CommandLine` / `sigma_category: process_creation` |

Field names stay as the source writes them (`Image`, `CommandLine`,
`TargetObject`, `GrantedAccess`, `ScriptBlockText`, `a0`, `exe`, `name`…), so
SigmaHQ rules for these log sources import enabled and match unchanged.
Measured against SigmaHQ (3,164 rules): **2,717 import enabled, up from 273**;
with them, ATT&CK coverage of library + SigmaHQ goes from 35.7% to **72.2%**
of top-level techniques. Replayed over 154,025 real events from 14 OTRF
attack datasets, **80 distinct SigmaHQ rules fire**, on the techniques each
dataset simulated (comsvcs LSASS dump, Mimikatz, bitsadmin, schtasks,
Squiblydoo, fodhelper UAC bypass, Run keys, WMI persistence…), and every
built-in endpoint rule fires only inside the dataset for its attack.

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
