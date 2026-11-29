# Palo Alto Networks NGFW content pack

Parses PAN-OS TRAFFIC and THREAT logs (default CSV syslog format, with or without the syslog header) as `log_type: paloalto`.

| Detection | ATT&CK |
| --- | --- |
| High/critical threat allowed through (alert, not block) | T1190 |
| Port scan denied by the firewall (20+ ports / 2 min) | T1046 |

**Playbook**: block the source for 7 days after the safety check, open a case on the target, page on-call.

**Getting data in**: send PAN-OS syslog to SiemLess (UDP/TCP 5514) or through Vector to `/api/v1/ingest/lines`.
