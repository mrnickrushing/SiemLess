# siemless-agent

The SiemLess endpoint agent is a single static Go binary for Linux (amd64 and
arm64) and Windows, built from the standard library only. It does six jobs:
- ships log files (with offsets saved across restarts, and rotation handled);
- runs file integrity monitoring;
- reports installed software into the asset inventory;
- network-isolates the host on request;
- finds and watches devices on the networks you list in its config, and no others
  (off by default, see [docs/network.md](../docs/network.md));
- runs purple-team tests, on lab hosts only.

## Install (Linux)

```bash
install -m 0755 siemless-agent-linux-amd64 /usr/local/bin/siemless-agent
install -d -m 0700 /etc/siemless /var/lib/siemless-agent
cp agent.json.example /etc/siemless/agent.json            # set "server"
cp siemless.rules /etc/audit/rules.d/ && augenrules --load # exec + shadow/sudoers auditing
siemless-agent -config /etc/siemless/agent.json -enroll-token "$ENROLL_TOKEN" -once   # enrol once
cp siemless-agent.service /etc/systemd/system/ && systemctl enable --now siemless-agent
```

Create the enrolment token in SiemLess under **Settings → API tokens** with
scope `enroll`, or with `POST /api/v1/admin/tokens {"scope": "enroll"}`. The
token can only enrol. Each host receives its own `endpoint` token, which can
reach only:
- its own heartbeat;
- its command queue;
- its inventory upload;
- its network reports;
- `POST /ingest/lines`.

The host's token is stored in the state file with mode `0600`. Revoking the
endpoint in the UI kills that token immediately.

## What the server can make it do

Only these commands, each implemented inside the agent. The server never
sends a command line or a file path. The two network commands name an address,
which the agent refuses unless it lies in the `networks` of its own config:

| Command | Effect |
| --- | --- |
| `isolate` | Linux: an nftables table that drops everything except loopback and the SiemLess server (which the agent resolves from its own config). Windows: block-all firewall policy plus allow rules for the server |
| `unisolate` | removes the nftables table, or restores the Windows default policy |
| `inventory` | re-sends installed packages (dpkg/rpm, or the Windows Uninstall registry keys) |
| `atomic` | runs one purple-team test from the catalog compiled into the binary, **only if the agent was started with `--allow-atomic`** |
| `net_scan` | looks for devices and open TCP ports on one network, **only inside the config's `networks`** (private IPv4, empty by default) |
| `net_tool` | pings or tries TCP ports of one device **inside `networks`**, or looks up one name or address in DNS; nothing without `networks` |

With `networks` set, the agent also checks once a minute the devices you chose to
watch, again only inside `networks`, and connects to its `internet_targets`.

Atomic tests (`internal/atomic`) are benign emulations that clean up after
themselves:
- **T1018**: read the ARP cache.
- **T1053.003**: install a comment-only crontab, then restore the previous one.
- **T1003.008**: open `/etc/shadow` and discard the byte read.

SiemLess then checks that the matching detection raised an alert for that
host (**Purple Team** page).

## Build and test

```bash
cd agent && go vet ./... && go test ./...
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=1.2.0" -o dist/ ./cmd/siemless-agent
```
