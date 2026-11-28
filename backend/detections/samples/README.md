# Sample logs

Fixtures used by the detection test harness (`detections/tests/*.yml`).

| Directory | Format | Source |
|-----------|--------|--------|
| `aws/`    | CloudTrail record (one element of a log file's `Records` array) | Written from the AWS CloudTrail User Guide ("CloudTrail record contents"); fictitious account IDs and RFC 5737 IPs |
| `okta/`   | Okta System Log `LogEvent` | Written from the Okta System Log API docs |
| `entra/`  | Microsoft Graph `signIn` resource and Azure Monitor `SignInLogs` export | Written from the Microsoft Graph signIn docs |
| `k8s/`    | `audit.k8s.io/v1` `Event` | Written from the Kubernetes auditing docs |
| `windows/` | NXLog-shipped Windows event JSON (Sysmon, Security, System, PowerShell) | **Real attack telemetry** from [OTRF Security-Datasets](https://github.com/OTRF/Security-Datasets) (Mordor), see below |
| `linux/auditd_arp_cache.audit`, `linux/auditd_dd_binary_padding.audit` | raw `audit.log` | **Real** auditd output from OTRF Security-Datasets (Atomic Red Team T1018 / T1027.001 on Ubuntu) |
| other `linux/auditd_*.audit` | raw `audit.log` (one audit event per file) | Written in exact auditd record format (hex-encoded arguments, PROCTITLE, EOE); fictitious host and IPs |

## OTRF Security-Datasets provenance

The `windows/` samples are single records copied unmodified (only NXLog
transport fields such as `port`, `tags` and the rendered `Message` were
dropped) from these datasets under `datasets/atomic/windows/`. Each record
keeps a `_dataset` field naming its origin.

| Sample | Dataset | What was simulated |
|--------|---------|--------------------|
| `sysmon10_lsass_access_rundll32.json`, `security4688_comsvcs_minidump.json` | `credential_access/host/psh_lsass_memory_dump_comsvcs` | LSASS dump with `rundll32 comsvcs.dll MiniDump` |
| `sysmon10_lsass_access_powershell.json`, `sysmon10_lsass_access_benign.json` | `credential_access/host/empire_mimikatz_logonpasswords` | Empire `Invoke-Mimikatz sekurlsa::logonpasswords` (plus normal svchost access) |
| `sysmon1_reg_save_sam.json` | `credential_access/host/empire_shell_reg_dump_sam` | `reg save HKLM\sam` |
| `sysmon1_bitsadmin_download.json` | `defense_evasion/host/cmd_bitsadmin_download_psh_script` | Atomic Red Team T1197 |
| `sysmon1_regsvr32_scriptlet.json` | `defense_evasion/host/empire_launcher_sct_regsvr32` | Squiblydoo scriptlet launcher |
| `sysmon1_powershell_encoded.json`, `ps4104_download_cradle.json` | `execution/host/empire_launcher_vbs` | Empire VBS launcher and its PowerShell stager |
| `security4104_scriptblock.json` | `defense_evasion/host/empire_dllinjection_LoadLibrary_CreateRemoteThread` | A benign, Windows-shipped DSC script block (negative case) |
| `sysmon1_schtasks_create.json` | `lateral_movement/host/schtask_create` | Remote scheduled task as SYSTEM |
| `sysmon13_run_key_powershell.json`, `sysmon13_run_key_benign.json` | `persistence/host/empire_persistence_registry_modification_run_keys_standard_user` | Empire Run-key persistence (plus Defender's own Run key) |
| `sysmon13_fodhelper_ms_settings.json` | `privilege_escalation/host/empire_uac_shellapi_fodhelper` | fodhelper UAC bypass |
| `system7045_service_powershell.json` | `lateral_movement/host/empire_psexec_dcerpc_tcp_svcctl` | Empire PsExec-style service install |
| `sysmon20_wmi_consumer.json` | `persistence/host/empire_wmi_local_event_subscriptions_elevated_user` | WMI event subscription persistence |

OTRF Security-Datasets is published by the Open Threat Research Forge
community under the MIT License. The hostnames, domains and accounts in these
records (`WORKSTATION5.theshire.local`, `pgustavo`, `wardog`…) belong to their
lab environment.

## Using samples in tests

Test cases reference a sample with `sample: aws/console_login.json` and
change fields with `patch: {additionalEventData.MFAUsed: "Yes"}`, so one
realistic record yields both the firing case and its near-miss. Text samples
(`.audit` — not `.log`, which the repository's .gitignore excludes) are
replayed through the parser as raw input; an auditd file holds one audit
event (several records sharing a serial).

To test against your own logs, drop an exported record in here and point a
test case at it.
