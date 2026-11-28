# Attack-emulation validation

Unit tests prove a rule matches the log a detection engineer *imagined*.
This suite proves it matches what a real attack *produced*: CloudTrail records
captured while [Stratus Red Team](https://stratus-red-team.cloud) attacked a
real AWS account are replayed through the same parsers and correlation engine
the server uses, with their original timestamps, and CI fails if an expected
detection stops firing or a benign record from the same exercise starts
alerting.

```bash
cd backend
python -m app.cli.detections validate                      # table + pass/fail, exit 1 on regression
python -m app.cli.detections validate --format markdown    # the table below
python -m app.cli.detections validate --sigma ~/sigma/rules   # compare with SigmaHQ's CloudTrail rules
python -m pytest tests/test_detections/test_validation.py  # one pytest per attack (runs in CI)
```

## Results

Dataset: [invictus-ir/aws_dataset](https://github.com/invictus-ir/aws_dataset)
(MIT) — 2,900 CloudTrail records, 26 Stratus Red Team techniques detonated on
2023-07-10. Manifest: [`backend/detections/validation/stratus-red-team-aws.yml`](../backend/detections/validation/stratus-red-team-aws.yml).

| | Before this suite | Now |
|---|---|---|
| Attacks caught by the rule written for them | 4 of 26 | **25 of 26** |
| Attacks where *any* SiemLess rule fired | 8 of 26 (4 only via the generic failed-login rule tripping on denied `AssumeRole` calls) | 25 of 26 |
| Benign records from the same exercise that alerted | 1 (restoring CloudTrail event selectors) | 0 of 13 replays |
| SigmaHQ's 58 convertible CloudTrail rules, same data | 13 of 26 (4 of those only via `aws_sts_assumerole_misuse` on incidental `AssumeRole` calls) | — |

What the replay changed:

* **18 new CloudTrail rules**, each with a test suite built from the real
  records (positive) and a near-miss (negative) — often the real clean-up
  record Stratus produced when it reverted the attack.
* **Failed attempts count.** Several detonations were rejected by AWS
  (`TrailNotFoundException`, `VcpuLimitExceeded`, `AccessDenied` from an SCP).
  The original CloudTrail-tampering rule ignored errors, so a real
  `StopLogging` attempt went unseen; `aws-cloudtrail-tampering-attempt` now
  covers failed attempts, and the GPU-launch, password-data, user-data and
  leave-organization rules fire whether or not AWS allowed the call.
* **A false positive fixed.** `aws-cloudtrail-logging-tampered` alerted on
  Stratus's own clean-up, which *restored* full event selectors. It now only
  flags selectors that drop management events or writes.

### Noise on the rest of the dataset

Running every rule over the 2,723 records that are not part of a detonation
(Terraform set-up and tear-down, AWS-internal calls):

| Rule | Alerts | Why |
|---|---|---|
| `aws-secrets-manager-mass-retrieval` | 4 | Terraform refreshing its state reads every secret it manages. The principal is the same as an attacker's would be; suppress the IaC role/user. |
| `aws-cloudtrail-logging-tampered` | 2 | Terraform destroying the warm-up trails — a real trail deletion. |
| `aws-iam-login-profile-for-other-user` | 1 | Terraform creating the console user Stratus then logs in as — part of the attack set-up. |
| `aws-iam-admin-policy-attached` | 1 | Terraform attaching AdministratorAccess to a role for the attack — real. |

### Per-attack results

<!-- generated: python -m app.cli.detections validate --format markdown --sigma <SigmaHQ>/rules -->
**Detected 25 of 26 emulated attacks** (25/25 attacks had every expected rule fire; 13/13 benign replays stayed quiet)

| Technique | ATT&CK | Attack | Expected rule(s) | Fired | SigmaHQ rules fired |
|---|---|---|---|---|---|
| `aws.credential-access.ec2-get-password-data` | T1552 | Retrieve EC2 Windows password data for many instances | `aws-ec2-password-data-harvesting` | ✅ | `aws_sts_assumerole_misuse` |
| `aws.credential-access.ec2-steal-instance-credentials` ¹ | T1552.005 | Run a shell command on an instance via SSM to steal its role credentials | `aws-ssm-shell-command-on-instance` | ✅ | `aws_cloudtrail_ssm_malicious_usage` |
| `aws.credential-access.secretsmanager-retrieve-secrets` | T1555.006 | Retrieve many Secrets Manager secrets | `aws-secrets-manager-mass-retrieval` | ✅ | — |
| `aws.credential-access.ssm-retrieve-securestring-parameters` | T1555.006 | Retrieve and decrypt many SSM SecureString parameters | `aws-ssm-securestring-mass-decryption` | ✅ | — |
| `aws.defense-evasion.cloudtrail-delete` | T1685.002 | Delete a CloudTrail trail (attempt failed with TrailNotFoundException) | `aws-cloudtrail-tampering-attempt` | ✅ | `aws_cloudtrail_disable_logging` |
| `aws.defense-evasion.cloudtrail-event-selectors` | T1685.002 | Change trail event selectors to stop logging management events | `aws-cloudtrail-logging-tampered` | ✅ | — |
| `aws.defense-evasion.cloudtrail-lifecycle-rule` | T1685.002 | Lifecycle rule that deletes CloudTrail logs after one day | `aws-s3-short-expiration-lifecycle` | ✅ | — |
| `aws.defense-evasion.cloudtrail-stop` | T1685.002 | Stop CloudTrail logging (three attempts, all failed with TrailNotFoundException) | `aws-cloudtrail-tampering-attempt` | ✅ | `aws_cloudtrail_disable_logging` |
| `aws.defense-evasion.organizations-leave` | T1666 | Leave the AWS Organization (denied by SCP) | `aws-organizations-leave-attempt` | ✅ | `aws_sts_assumerole_misuse` |
| `aws.defense-evasion.vpc-remove-flow-logs` | T1685.002 | Delete VPC flow logs | `aws-vpc-flow-logs-deleted` | ✅ | `aws_cloudtrail_vpc_flow_logs_deleted` |
| `aws.discovery.ec2-download-user-data` | T1580 | Read EC2 user data from many instances | `aws-ec2-user-data-enumeration` | ✅ | `aws_sts_assumerole_misuse` |
| `aws.discovery.ec2-enumerate-from-instance` ¹ | T1580 | Run discovery commands on an instance via SSM (SendCommand failed, instance not ready) | `aws-ssm-shell-command-on-instance` | ✅ | — |
| `aws.execution.ec2-launch-unusual-instances` | T1578.002 | Launch ten GPU (p2.xlarge) instances (two detonations, blocked by vCPU quota) | `aws-ec2-gpu-instance-launch` | ✅ | `aws_sts_assumerole_misuse` |
| `aws.exfiltration.ec2-security-group-open-port-22-ingress` | T1686.001 | Open SSH (22/tcp) to 0.0.0.0/0 on a security group | `aws-security-group-admin-port-open-to-internet` | ✅ | `aws_cloudtrail_security_group_change_ingress_egress` |
| `aws.exfiltration.ec2-share-ami` | T1537 | Share an AMI with an external account | `aws-resource-shared-with-external-account` | ✅ | — |
| `aws.exfiltration.ec2-share-ebs-snapshot` | T1537 | Share an EBS snapshot with an external account | `aws-resource-shared-with-external-account` | ✅ | `aws_snapshot_backup_exfiltration` |
| `aws.exfiltration.rds-share-snapshot` | T1537 | Share an RDS snapshot with an external account | `aws-resource-shared-with-external-account` | ✅ | — |
| `aws.exfiltration.s3-backdoor-bucket-policy` | T1537 | Bucket policy granting an external account read access | `aws-s3-bucket-policy-external-principal` | ✅ | — |
| `aws.initial-access.console-login-without-mfa` | T1078.004 | Console login as an IAM user without MFA | `aws-console-login-without-mfa` | ✅ | `aws_cloudtrail_console_login_success_without_mfa` |
| `aws.persistence.iam-backdoor-role` | T1098.003 | Add an external account to a role's trust policy | `aws-iam-role-trust-external-principal` | ✅ | — |
| `aws.persistence.iam-backdoor-user` | T1098.001 | Create an access key for another IAM user | `aws-iam-access-key-created` | ✅ | `aws_iam_backdoor_users_keys` |
| `aws.persistence.iam-create-admin-user` | T1136.003 | Create an IAM user, attach AdministratorAccess, create an access key | `aws-iam-admin-policy-attached`, `aws-iam-access-key-created` | ✅ | `aws_iam_backdoor_users_keys` |
| `aws.persistence.iam-create-user-login-profile` | T1098.001 | Create a console password (login profile) for another IAM user | `aws-iam-login-profile-for-other-user` | ✅ | — |
| `aws.persistence.lambda-backdoor-function` | T1546 | Allow anyone ("*") to invoke a Lambda function | `aws-lambda-public-invoke-permission` | ✅ | — |
| `aws.persistence.lambda-overwrite-code` | T1546 | Overwrite a Lambda function's code | — | — gap (documented) | — |
| `aws.persistence.rolesanywhere-create-trust-anchor` | T1098.003 | Register an attacker CA as an IAM Roles Anywhere trust anchor | `aws-rolesanywhere-trust-anchor-created` | ✅ | — |

¹ technique inferred from the detonation's API calls (the dataset is unlabelled).

**Documented gaps**

- `aws.persistence.lambda-overwrite-code` — A single UpdateFunctionCode call by an IAM user is indistinguishable from a normal deployment in CloudTrail alone. Catching it needs context SiemLess doesn't have yet: a baseline of who normally deploys each function, or a CI/CD role allowlist (add it as a suppression once that rule exists).

## Reproduce it in your own AWS account

You need an AWS account you can break things in (a fresh free-tier account
is ideal; most techniques cost cents, the GPU launch is blocked by default
vCPU quotas), [Stratus Red Team](https://stratus-red-team.cloud/user-guide/getting-started/)
and a trail that writes to S3.

```bash
# 1. Credentials for the sandbox account only
export AWS_PROFILE=sandbox AWS_REGION=us-east-1

# 2. Detonate (warm-up creates prerequisites with Terraform, detonate runs the attack)
stratus list --platform aws
stratus detonate aws.defense-evasion.cloudtrail-stop
stratus detonate aws.persistence.iam-backdoor-role aws.exfiltration.ec2-share-ebs-snapshot
stratus cleanup --all      # reverts every technique; the clean-up calls are useful negatives

# 3. Export the CloudTrail log files written during the run (they land ~5-15 min later)
aws s3 sync s3://<your-trail-bucket>/AWSLogs/<account-id>/CloudTrail/us-east-1/$(date +%Y/%m/%d)/ ./ct/
gunzip ct/*.json.gz

# 4. Split them into per-technique fixtures (edit the UUID → technique map at the
#    top of the script; Stratus prints each detonation's UUID in its user agent)
python backend/scripts/extract_stratus_dataset.py ./ct

# 5. Add the attack to detections/validation/*.yml and run
python -m app.cli.detections validate
```

Or skip the files and send the logs straight into a running SiemLess: upload
each log file on the *Ingest* page or `POST /api/v1/ingest/file`
(CloudTrail log files are split into records automatically), then check the
Alerts page.

### Endpoints: Atomic Red Team

The same loop works for Windows and Linux hosts with
[Atomic Red Team](https://github.com/redcanaryco/atomic-red-team):

```powershell
Install-Module -Name invoke-atomicredteam -Scope CurrentUser
Invoke-AtomicTest T1003.001 -TestNumbers 1      # LSASS dump via procdump
Invoke-AtomicTest T1059.001 -TestNumbers 1      # PowerShell download cradle
```

Export the Sysmon / Security channels for the test window
(`wevtutil epl Microsoft-Windows-Sysmon/Operational sysmon.evtx`, converted to
JSON with your shipper), drop the records under
`backend/detections/samples/attacks/atomic/`, and add an `attacks:` entry with
the ATT&CK test number as its `id`. On Linux run the bash atomics and export
`/var/log/audit/audit.log`. Endpoint replay depends on the Windows Sysmon and
Linux auditd parsers.

## Limits

* The dataset is unlabelled; detonations were matched to techniques by their
  API calls. The two SSM `SendCommand` detonations are marked `inferred`.
* One run of one tool in one account: it proves the rules match these
  techniques as Stratus implements them, not every variant an attacker could
  use (different API, different principal type, Terraform instead of the CLI).
* Only AWS. No public, licensed attack-log datasets for Okta, Entra ID or
  Kubernetes audit were found; those rules are tested against vendor-format
  samples only (`detections/samples/{okta,entra,k8s}`). Stratus Red Team's
  Kubernetes techniques can be detonated against the kind cluster in
  `deploy/kind` to produce them.
