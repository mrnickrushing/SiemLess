# Network section

Finds the devices on your own networks, tells you about new ones, watches the ones you choose, and reads the health of
switches and routers: load, ports, traffic, how they are connected, and known vulnerabilities. It also shows what the
traffic is about and notices when a device's configuration changes, how your computers are doing, and which cloud apps
are in use. If you allow it, it restarts services, runs commands and opens terminals and tunnels. It is in the web console under **Investigate → Network** and in the iOS app under **More → Network**.

## How it works

A hosted server cannot see your network, so the work is done by the [endpoint agent](../agent/README.md) (1.2.0 or
later, 1.3.0 for SNMP, 1.4.0 for traffic and configurations, 1.5.0 for computers and cloud apps, 1.6.0 for remote control, 1.7.0 for laptops, 1.8.0 for inspecting devices) on a machine there. An agent becomes a *probe* when its own config file lists networks:

```json
{ "networks": ["192.168.1.0/24"] }
```

Restart the agent after changing it. Good machines are ones that stay on: a small Linux box, a Raspberry Pi with a
64-bit system, or a Windows PC. Run it as root or administrator, as the packaged service does, or it cannot send pings.

- Networks must be private IPv4, at most a /20 each (4096 addresses), 16 in all.
- `internet_targets` (default `["1.1.1.1:443", "8.8.8.8:443"]`) are the public addresses the agent connects to once a
  minute to see whether the internet connection works. Set it to `[]` to switch that off.

**Only that file decides what is looked at.** The agent checks every address against it right before contacting it,
including what a name resolves to, so a compromised server or account cannot make it scan anything else.

### On a laptop

Half the world's networks have the same addresses, so on a machine that travels, name the router as well (Linux only, agent
1.7.0 or later):

```json
{ "networks": [{"network": "192.168.1.0/24", "router": "192.168.1.1", "mac": "aa:bb:cc:dd:ee:ff"}] }
```

At home, `ip neigh show 192.168.1.1` prints the router's hardware address. The agent asks the router for it, on the network
itself, right before it contacts anything there. It trusts the answer for two seconds at most, and not at all once the
connection was lost, the machine slept, or a VPN or a second connection leads to those addresses. Behind another router it
scans, checks, backs up and reads nothing, runs no tools, opens no tunnels into that network and counts no traffic. It tells
the server that it is in touch, but not what is around it.

- All another network gets to see is the question who has the router's address. If it leaves in the middle of something, what
  was already on its way goes out: up to 64 questions like that one, for about three seconds. If one network is exchanged
  for another without the connection being lost, that can be up to two seconds of work more.
- Whoever copies your router's hardware address on purpose can pass for it. This is against accidents, not against that.
- It travels and sleeps, so that it stops reporting raises no alert. Nothing is watched meanwhile.
- A new router needs a new `mac`. `dns_logs` cannot be used along with it, and networks with a router must not overlap others.
- An agent older than 1.7.0, or a typing error in the entry, keeps the agent from starting rather than being ignored.
- What `computer` reports (such as the connection to whatever router is there) and remote commands do not depend on it.

## What you get

| | |
| --- | --- |
| Discovery | Ping, TCP and ARP, with the hardware address, name and open TCP ports. Every 6 hours, or hourly, daily or only by hand |
| New devices | The first scan of a network is taken as what belongs there. A device first seen later raises an alert (more than five at once raise one). Low severity if its hardware address is private, as on phones, otherwise medium |
| Up and down | A watched device, or one of its ports, is checked every minute. Three failures in a row raise a high alert, which resolves itself when it is back. Up to 100 per probe. Checks are kept for 7 days |
| Internet | Whether it works, how fast it answers, and the outages, which are reported once it is back |
| Probe offline | A probe that stops reporting for five minutes raises a high alert, unless it travels (see above) |
| Risky ports | Open ports that usually deserve a look, such as Telnet or an unprotected Docker |
| Tools | Ping, TCP ports and DNS, run by the probe |

| Health | With SNMP: processor, memory, how long it runs, model, firmware and serial number, every 2 minutes |
| Ports | With SNMP: state, speed, traffic, errors and what is connected. A port that leads to another network device, or that you chose, raises a high alert when it goes down |
| Map | With SNMP: what is connected to what, read every half hour |
| Traffic | With NetFlow, IPFIX or sFlow: how much each device receives and sends, and over which services, for 7 days |
| Configurations | With SSH: hourly backups of switches, routers and firewalls, an alert when one changes, and what changed |
| Vulnerabilities | Known ones for the product and version a device reports, when you ask or daily |

Alerts are ordinary alerts: they reach the app's notifications, e-mail and Slack as you have set those up.

Anyone who can sign in can look. Scans, tools, watching and renaming need an analyst; the AI agent's tokens cannot use
them. With multi-tenancy, each customer sees only its own probes.

## Device health over SNMP

Switch SNMP on in the device, allow the agent's address to read it, and add the device to the agent's config:

```json
{
  "networks": ["192.168.1.0/24"],
  "snmp": [
    {"devices": ["192.168.1.2", "192.168.1.3"], "user": "siemless", "auth": "sha256",
     "auth_password": "...", "priv_password": "..."},
    {"devices": ["192.168.1.9"], "community": "..."}
  ]
}
```

Then `chmod 600` the file, since the agent refuses to start if others can read these, and restart the agent.

- Up to 50 devices, each a single address inside `networks`. `port` is 161 unless you say otherwise.
- Use SNMPv3 where the device can: `auth` is `sha256` or `sha`, passwords have at least 8 characters, and `priv_password` switches AES-128 on. Create
  an account in the device that may only read. MD5 and DES are not supported.
- A `community` (v2c) is sent unencrypted, so anyone who can capture traffic there can read it. Never reuse a password.
- **The credentials stay on the agent.** The server has no field for them, never receives them, and cannot add devices.
- **The agent can only read**: it contains no code that writes over SNMP, and it reads a fixed list of values.

Alerts: processor at 90% or memory at 95% for about ten minutes, and a device that stops answering (medium); a port that
is down twice in a row (high); a restart (low). All but the restart resolve themselves. Ports that were already down when
monitoring started, or that somebody switched off, do not alert. Readings are kept for 7 days.

### The map

Lines say how sure they are: *reported* by the device itself (LLDP or CDP); *alone on this port*, when a switch sees only
that device's hardware address on a port; or *somewhere behind this port*, when it sees several. A device that no switch
has seen is listed as "place unknown" and not guessed. A device that is down keeps the place it had.

### Known vulnerabilities

Off until somebody presses **Check now** or switches the daily check on for a probe. Then the server asks the US National
Vulnerability Database about the product and version, and sends nothing else. A vulnerability that CISA lists as used by
attackers, and that is listed for this very version, raises a high alert once.

- It recognizes Cisco IOS, IOS XE and NX-OS, Juniper Junos, Fortinet FortiOS, MikroTik RouterOS, Palo Alto PAN-OS,
  Arista EOS and QNAP QTS. For others you can enter the product's CPE name yourself.
- **Not matched does not mean safe.** Linux systems are not matched on purpose: distributions fix flaws without changing
  the version.
- Matches go by version. A feature that is off, or hardware that is not there, is still listed; those that depend on
  other hardware or software are marked. Set aside what does not apply.
- This product uses the NVD API but is not endorsed or certified by the NVD.

## Traffic by device and service

Many routers, firewalls and switches can send summaries of their traffic. Let the agent listen for them:

```json
{
  "networks": ["192.168.1.0/24"],
  "flows": {
    "listen": ["192.168.1.5:2055"],
    "exporters": ["192.168.1.1"]
  }
}
```

`listen` is the agent's own address, one to four of them; `exporters` are the devices that send, one to eight, inside
`networks`. Restart the agent, let that UDP port through the machine's firewall, and switch the export on in the device.
NetFlow 5 and 9, IPFIX and sFlow 5 are understood.

- **Only summaries.** Which device, which port, how many bytes. What was in the traffic never reaches the agent.
- **Whom devices talk to is left out** unless you add `"peers": true`. Without it those addresses do not leave the agent.
- Packets from any other sender are dropped before they are looked at. UDP senders can be forged, so somebody on the
  network can make up numbers; use a separate network for this if that matters.
- If the device only looks at one packet in so many and does not say so, add `"sampling": {"192.168.1.1": 1000}`.
- A report covers five minutes. If the server cannot be reached, the agent keeps the last two hours of them.

Services are named by port, so a service on an unusual port is named wrong, and everything inside HTTPS is "Web (TLS)".
What several exporters counted is never added together, since the same traffic passes them all. Traffic between two of
your devices counts for both. IPv6 is counted but not told apart by device.

## Configuration backups

The agent logs in over SSH once an hour, runs one command that prints the configuration, and keeps it.

```json
{
  "networks": ["192.168.1.0/24"],
  "configs": [
    {"device": "192.168.1.2", "type": "ios", "user": "backup",
     "key": "/etc/siemless/backup_key", "known_hosts": "/etc/siemless/known_hosts"}
  ]
}
```

1. Make a key without a passphrase: `ssh-keygen -t ed25519 -N "" -f /etc/siemless/backup_key` (`-t rsa -b 3072` for
   devices that do not know Ed25519). It must be readable by the agent's user only.
2. In the device, create an account that may only read, and give it that key. If it can, let it log in from the
   agent's address only, and switch paging off.
3. Record the device's own key: `ssh-keyscan 192.168.1.2 >> /etc/siemless/known_hosts`, and **compare its fingerprint
   with what the device shows on its console** (`ssh-keygen -lf /etc/siemless/known_hosts`).
4. Restart the agent.

| `type` | Command |
| --- | --- |
| `ios`, `nxos`, `eos` | `show running-config` |
| `junos` | <code>show configuration &#124; display set &#124; no-more</code> |
| `routeros` | `/export` |
| `fortios` | `show` |
| `openwrt` | `uci export` |
| `pfsense`, `opnsense` | `cat /conf/config.xml` |

- It uses the machine's OpenSSH client with fixed settings: keys only, never a password, and **never a device whose key
  is not in that file**. `port` is 22 unless you say otherwise. `"legacy": true` accepts the old algorithms some devices
  need, for that device only.
- **The server cannot choose a command, a device or an account.** It can only ask for a backup of a device in that list.
- **Complete backups stay on the agent's machine**, in `configs` next to its state file (or `backup_dir`), 30 versions of
  each, readable by the agent's user only. They contain every password of the device: treat that machine accordingly.
- **The server gets a copy without passwords and keys.** Each is replaced by a mark such as `<removed:1a2b3c4d>`, made
  with a secret that stays on the agent, so a changed password shows as a change. FortiOS scrambles its passwords anew
  each time, so there a changed password does not show.
- Removing works by words and shapes (password, secret, key, community, hashes, certificates and more) and rather takes
  too much. **It cannot know every vendor's syntax.** A password in a place nothing hints at, such as a description or a
  banner, is not recognized. Look at the first version of each device, and do not put passwords in descriptions.
- Reading a configuration takes an analyst account. Others, the AI agent and the demo only see that it changed. Alerts,
  and so e-mails and notifications, only say how many lines did.

The server keeps 50 versions of each device. A change raises a medium alert, and so do three failed backups in a row of a
device that worked before; that one resolves itself. Nothing is ever written to a device, so restoring is up to you.

## Computers

An agent can report how its own machine is doing, every two minutes. It does so only if its config has a `computer` block,
and only what is in it. No networks are needed.

```json
{
  "computer": {
    "always_on": true,
    "services": ["nginx", "postgresql"],
    "processes": true,
    "wifi": true,
    "speed_url": "https://files.example.com/25MB.bin"
  }
}
```

| | |
| --- | --- |
| Always | System, uptime, processor, memory, swap, disks, traffic of the connection in use, and how long the router (ping) and `internet_targets` take to answer |
| `always_on` | It is a server: alert when it restarts (low) or stops reporting for five minutes (high). Leave it out for laptops |
| `services` | Up to 20 systemd or Windows services: running, stopped or missing. Their names come from this file only |
| `processes` | The five busiest programs and the five with the most memory, **by name only**: no arguments, users or paths |
| `wifi` | The network's name, signal and link speed |
| `speed_url` | Downloads up to 25 MB from this https address every six hours and measures how fast. Off unless set: pick a file of your own, as it costs traffic |
| `apps` | See [Cloud apps](#cloud-apps) |

| Alert | When |
| --- | --- |
| Disk almost full | 95 %, or 90 % with less than 10 GB left (high at 98 %, else medium) |
| Service not running | Three reports in a row, about six minutes (high). A service whose state cannot be read changes nothing |
| Processor or memory busy | 95 % in five reports in a row, about ten minutes (medium, or low if it is not `always_on`) |
| Restarted, stopped reporting | `always_on` only. An agent that also watches networks already has an alert for going quiet |

All but the restart resolve themselves. History is kept for 7 days, and a computer that no longer reports for 30. **Nothing here changes anything on a computer**: the
server cannot start or stop a service, add one to the list, or ask for anything the file leaves out. While a host is
isolated, it does not measure the router, the internet or the speed.

## Cloud apps

Shows which well-known cloud apps are in use, from a built-in list of work apps (file storage, AI, remote access, chat and
so on), and lets you say which are allowed.

- **One Windows computer**: `"computer": {"apps": true}` lets the agent read the names in the computer's own DNS cache.
- **A whole network**: run the agent on the machine that answers lookups, with `networks` set, and name its log. It reads
  dnsmasq, Pi-hole, Unbound (`log-queries`), BIND (`querylog`) and AdGuard Home. The agent must be allowed to read the file.

```json
{ "networks": ["192.168.1.0/24"], "dns_logs": ["/var/log/pihole/pihole.log"] }
```

- **Only apps on the list leave the machine**, and only as "this device, this app". Every other name stays there, and so do
  the address looked up, the time and how often. The server adds the day, and keeps it for 30 days.
- What was in a log before the agent started is not read. Devices outside `networks` are left out, by the agent and again by
  the server.
- **A lookup does not prove that somebody used an app**: a page can load something from it.
- Installed software from the agents' inventories is compared with the same list, without any of this.
- *Allow* and *Do not allow* are yours. An app that is not allowed raises a medium alert when it is looked up by a device
  that did not yet do so that day. **It does not block anything.** After the first day, a new app for remote access, tunnels or file
  transfer raises a low alert. Allowing an app resolves its alerts.
- Who looked an app up is shown to analysts only. Others, the AI agent and the demo do not see it. Alerts, and so e-mails
  and notifications, name the app and not the device.
- It is about people. **Tell those on your network, and check what your law says**, before you switch it on.

## Remote control

Restart a service, run a command, reboot, open a terminal, or reach a device's own page through a tunnel. **Every use is
approved by a person, and the agent checks that itself.** The server passes approvals and encrypted bytes on. It has no
secret and no key, so somebody who breaks into it can stop remote control, but not use it.

It is off in three places until you switch it on: in the agent's config, on the server (`REMOTE_CONTROL=true`, never in
the demo), and for everybody but administrators. Neither API tokens nor the AI agent nor playbooks can use it.

### What a machine allows

Only what its agent's own config lists (version 1.6.0 or later). Leave out what you do not want:

```json
{
  "networks": ["192.168.1.0/24"],
  "remote": {
    "approvers": [
      {"name": "phone", "secret": "what new-secret printed"},
      {"name": "laptop", "key": "what my-key printed on the laptop"}
    ],
    "services": ["nginx"],
    "commands": {"disk-space": ["/usr/bin/df", "-h"]},
    "reboot": false,
    "terminal": {"user": "ana"},
    "tunnels": ["192.168.1.1:443"]
  }
}
```

- **Commands** are complete: the full path of a program and its arguments. There is no shell, and nothing can be added. They
  run as the agent does, usually as root, so list only programs that nobody else can change.
- **The terminal** is for that one user, and only on Linux. Do not name root.
- **Tunnels** lead to one address and port, inside `networks` or at 127.0.0.1.
- The file must belong to root or the agent's user and be `chmod 600`, or the agent does not start. On Windows, restrict it
  with its file permissions: the agent does not check there.

### On the phone: services, commands, reboot

1. On the machine, run `siemless-agent remote new-secret`, and enter it in the config. Use a new one for every machine and
   every phone.
2. Restart the agent. In the app, open **Network → Computers → Remote control**, choose the machine and enter the secret.

The secret stays in the phone's Keychain. Approving makes a code from it that is good for this machine, this action and
this target, once, for five minutes. Signing out removes the account's pairings from the phone. A lost phone: remove its
approver from the config and restart the agent.

One command can be run on several machines at once. Each gets an approval of its own. A machine does one thing at a time:
while it is busy it says so, and nothing waits in line.

### On your computer: terminal and tunnels

The agent's program is also the tool for this. Nothing has to be installed or running on that computer besides it.

```bash
siemless-agent remote my-key                                    # on your computer: enter it in the agent's config
siemless-agent remote agent-key                                 # on the machine, as the user the agent runs as
siemless-agent remote add web-01 AGENT-KEY https://siem.example # on your computer
```

Carry both keys over by hand. That is what makes it safe: each side recognizes the other by them, and the server cannot
take the place of either. For each session, make a code in the web console or the app and run what it shows:

```bash
siemless-agent remote terminal web-01 CODE
siemless-agent remote tunnel -listen 127.0.0.1:8443 web-01 CODE 192.168.1.1:443
```

- The code alone opens nothing, and works once, within five minutes. The key alone opens nothing either.
- A tunnel listens on your own computer only. Other programs and users on it can use it while it is open.
- A session ends after an hour, after 10 minutes without use, when either side or the console ends it, and when the server
  restarts. A machine carries two at once.
- It does not run in the browser on purpose. That page comes from the server, and a hacked server could change it.

### What is kept

Who asked, who approved, what, why, when and the result, for a year, for analysts. Output of commands is kept with it (the
last 16,000 characters), so do not list commands that print secrets. What is typed, shown or transferred in a session is not
recorded: the server cannot read it. Opening a session raises a medium alert, and a refusal by an agent a high one.

### Limits of remote control

- A hacked server can refuse, delay (by five minutes at most) or lock out approvals: five wrong ones in a row lock the agent for
  15 minutes. It can also show you wrong results, or an agent's name for another's. The app therefore shows the name you gave a
  machine when you paired it.
- The secret of a phone is also in the agent's config. Whoever is root on that machine can read it, and gains nothing by it
  that root does not have there already.
- The clocks of phone and machine may differ by five minutes at most.
- The packaged service runs with `NoNewPrivileges`, a read-only home and system, and its own `/tmp`. So do commands and the
  terminal: `sudo` does not work there. Loosen it in a drop-in (`systemctl edit siemless-agent`) only if you need to.
- Restarting a service runs whatever that service's own files say. List only services whose files nobody else can change.
- The terminal opens from Linux (and macOS, if you build the program yourself), tunnels also from Windows.
- The server must be a single process, as it is by default: both ends of a session have to reach the same one.
- Tested on Linux with the real programs. On Windows, approvals, commands and tunnels were tested under Wine only.

## Inspecting a device

With an agent of version 1.8.0 or later, a device's page has **Inspect**: the agent asks the device everything it tells
anybody, and the answer is kept on the server until the next one. It reads the same things as the phone's scanner (below), and also web
pages behind TLS, every TLS version and the certificate's fingerprint. Every port means all 65,535; that takes about three minutes on a device that answers on none.

- The agent inspects only addresses in its own config's networks, and only behind the router named there, which it checks before
  every packet. No passwords are tried, redirects are not followed, and no other address is fetched because a device says so.
- An answer counts only for the device that was asked: if the hardware address is another by then, it is thrown away.
- A device can claim anything. What it says is bounded, shown as text, and used for nothing else.
- The maker of a device's network part comes from the IEEE's public list, which ships with the server. Phones and laptops make
  their address up per network, so they have none.

## Nearby Wi-Fi from a computer

With `"wifi": true` in its own config, an agent on Linux with NetworkManager lists the Wi-Fi routers its computer has in reach,
for the app's **Nearby Wi-Fi** screen. It reads what NetworkManager found by itself; no scan is started. The list tells where the
computer is, so only analysts can ask for it and see it, read-only accounts do not see it among a host's commands either, and the
server keeps only the latest answer. Off by default, and the server cannot turn it on.

## Scanning from the phone

The app can scan the Wi-Fi the phone is on, without an agent and without the server: **More**, **Scan with this phone**. It
needs build 5 or later. Scan only networks that are yours or whose owner agreed.

- It finds devices by pinging them and by trying a few TCP ports, then, for each device you inspect, tries about 125 ports (or
  all 65,535) and reads what it tells anybody who asks: Bonjour, UPnP, Windows names, SNMPv3's engine, file sharing, web pages,
  certificates, cameras, printers and the first line of other services. No passwords are tried, and ports where an unexpected line can
  print or switch something (9100, 515, Modbus and the like) are only opened.
- It contacts only addresses of the phone's own Wi-Fi network, if those are private, and at most 1,022 of them. Both are
  checked in the native code for every address, and the scan ends when the phone leaves the network or the app is closed. Its
  connections are tied to Wi-Fi, so they do not go through a VPN or the mobile network.
- Results are kept until the app is closed. They leave the phone only if you share them. A device can claim anything.
- **Saved networks** can be joined from the app; iOS asks first. Names and passwords are in the phone's Keychain, never on the server.
- **Nearby Wi-Fi**: iOS gives no app that list. The app reads what Apple's AirPort Utility copies. It shows a network's name only for
  networks joined through SiemLess, since it does not ask for your location.

iOS hides hardware addresses, so one is shown only if the device tells it. Devices that answer neither pings nor ports are not
found. Guest networks often hide devices from each other. Certificates are read over TLS 1.2, so not from servers that only speak TLS 1.3.

## Limits


- A device is recognized by its hardware address. Beyond a router the agent cannot see those, so it goes by IP address.
  A phone that changes its private address looks like a new device.
- What a device looks like (printer, camera and so on) is a guess from its open ports.
- TCP only, IPv4 only. No traceroute.
- Traffic and configuration backups were tested with generated packets and with real SSH servers that play the devices
  listed above, not with the devices themselves.
- Without SNMP on the switches and routers there is no map, load or traffic. The newer LLDP-V2 tables are not read.
- Traffic is the average between two readings, so short peaks do not show.
- Scan and tool requests reach the agent the next time it asks, within about 15 seconds.
- An isolated host does not scan or check anything.
- Service names are those of systemd or Windows, so services show on neither OpenRC nor containers.
- Devices with encrypted DNS (DoH, a VPN, iCloud Private Relay) do not show up in a DNS log.
- The Windows parts of 1.5.0 were tested under Wine, and reading the DNS cache and Wi-Fi only with sample output. Of the
  DNS logs, only dnsmasq's was tested with the real program.

## Scanning from the server

Earlier versions scanned from the server itself, and any account could start one. That is now off. For a server on the
network it should scan, `NETWORK_SCAN_FROM_SERVER=true` allows administrators to use `POST /api/v1/network-scanner/scans`,
for private ranges only.
