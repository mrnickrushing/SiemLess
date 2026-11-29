# CrowdStrike Falcon content pack

Parses Falcon `DetectionSummaryEvent` records (SIEM Connector / Event Streams) as `log_type: crowdstrike`.

| Detection | ATT&CK |
| --- | --- |
| Credential dumping detected | T1003.001 |
| High-severity detection not prevented | T1059 |

**Playbook**: case, then network-contain the host through the EDR integration after analyst approval.
