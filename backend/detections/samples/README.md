# Sample logs

Fixtures used by the detection test harness (`detections/tests/*.yml`).
They follow the record formats documented by each vendor; account IDs, IPs
(RFC 5737 / documentation ranges) and names are fictitious.

| Directory | Format | Vendor reference |
|-----------|--------|------------------|
| `aws/`    | CloudTrail record (one element of a log file's `Records` array) | AWS CloudTrail User Guide → "CloudTrail record contents" |
| `okta/`   | Okta System Log `LogEvent` | Okta developer docs → System Log API |
| `entra/`  | Microsoft Graph `signIn` resource and Azure Monitor `SignInLogs` export | Microsoft Graph docs → signIn resource type |
| `k8s/`    | `audit.k8s.io/v1` `Event` | Kubernetes docs → Auditing |

Test cases reference a sample with `sample: aws/console_login.json` and
change fields with `patch: {additionalEventData.MFAUsed: "Yes"}`, so one
realistic record yields both the firing case and its near-miss.

To test against your own logs, drop an exported record in here and point a
test case at it.
