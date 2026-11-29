# Microsoft 365 content pack

Parses Office 365 Management Activity records (Exchange, SharePoint/OneDrive,
Entra ID) as `log_type: m365` and ships three detections and one playbook.

| Detection | ATT&CK |
| --- | --- |
| Mailbox forwarding / redirect rule | T1114.003 |
| Mass SharePoint/OneDrive download (50 distinct files / 10 min) | T1530 |
| Privileged role granted | T1098.003 |

**Playbook**: on a forwarding rule, open a case and, after analyst approval,
revoke the user's Entra ID sessions and mark the account compromised.

**Getting data in**: poll the Management Activity API (or export from
Sentinel or Event Hub) and post the JSON records to `/api/v1/ingest/lines`
or `/api/v1/ingest/batch`.
