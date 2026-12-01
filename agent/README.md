# siemless-agent

The SiemLess endpoint agent is a single static Go binary for Linux (amd64 and
arm64) and Windows, built from the standard library only. It does these jobs:
- ships log files (with offsets saved across restarts, and rotation handled);
- runs file integrity monitoring;
- reports installed software into the asset inventory;
- network-isolates the host on request;
- finds and watches devices on the networks you list in its config, and no others
  (off by default, see [docs/network.md](../docs/network.md)). On a laptop, only behind the router you name there;
- reads the health of the switches and routers you list there, over SNMP, read-only;
- adds up the traffic summaries (NetFlow, IPFIX, sFlow) that routers you list send it;
- backs up the configurations of devices you list, over SSH, and tells the server what changed, without passwords;
- reports the health of its own machine, and the cloud apps that were looked up (both off by default);
- restarts services, runs commands and opens terminals and tunnels that its config lists, when you approve it
  (off by default);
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
- its network, health and cloud app reports;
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
| `net_config` | backs up one device **of the config's own `configs` list** now, with one fixed command that only reads |
| `remote_action` | restarts a service, runs a command or reboots, **only if the config's `remote` lists it and the approval that comes with it is genuine**: the agent checks that itself |
| `remote_open` | connects to a waiting session, which **only somebody with a key listed in the config** can open |

An entry of `networks` can name the router that has to be there, for machines that travel (Linux, version 1.7.0): see
[docs/network.md](../docs/network.md#on-a-laptop).

With `networks` set, the agent also checks once a minute the devices you chose to
watch, again only inside `networks`, and connects to its `internet_targets`.

With `snmp` set, it also reads those devices every two minutes. The server cannot
change that list, ask for other values or see the credentials, and the agent has no
code to write over SNMP. Because the config then holds secrets, it must be `chmod 600`
(on Windows, restrict it with its file permissions; the agent does not check there).

With `flows` set, it listens on the addresses there and only accepts packets from the
exporters listed. With `configs` set, it runs the system's `ssh` with fixed settings
and one constant command per type of device, once an hour. Complete configurations
stay in `/var/lib/siemless-agent/configs`; secrets are removed from what is sent
(`internal/devconf`, tested with planted secrets). See [docs/network.md](../docs/network.md).

With `computer` set, it reports the machine's load, disks and connection every two
minutes, the state of the services named there, and what else that block switches on.
With `dns_logs` or `"apps": true`, it compares looked up names with a built-in list of
cloud apps and reports only which of them it saw. The server cannot switch any of this
on, and gets no way to change the machine. See [docs/network.md](../docs/network.md).

With `remote` set, people you list can restart services, run complete commands, reboot, and open a terminal or tunnels,
each time with an approval that the server cannot make (`internal/remote`). The config must then belong to root or the
agent's user, be `chmod 600`, and `/var/lib/siemless-agent` must stay: it remembers which approvals were used. See
[docs/network.md](../docs/network.md#remote-control).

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
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=1.7.0" -o dist/ ./cmd/siemless-agent
```

The SNMP client is also tested against Net-SNMP, if you have it (not in CI). Passwords
here are test values:

```bash
cat > /tmp/snmpd.conf <<'EOF'
agentaddress udp:127.0.0.1:16161
rocommunity test-public
sysName lab-switch
createUser u-sha-aes SHA authpass123 AES privpass123
createUser u-sha256-aes SHA-256 authpass123 AES privpass123
createUser u-sha256 SHA-256 authpass123
rouser u-sha-aes priv
rouser u-sha256-aes priv
rouser u-sha256 auth
EOF
SNMP_PERSISTENT_DIR=$(mktemp -d) snmpd -f -Lo -C -c /tmp/snmpd.conf &
SNMP_TEST=127.0.0.1:16161 go test ./internal/snmp/ -run RealAgent -v
```
