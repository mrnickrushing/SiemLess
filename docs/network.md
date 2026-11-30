# Network section

Finds the devices on your own networks, tells you about new ones, watches the ones you choose, and reads the health of
switches and routers: load, ports, traffic, how they are connected, and known vulnerabilities. It is in the web
console under **Investigate → Network** and in the iOS app under **More → Network**.

## How it works

A hosted server cannot see your network, so the work is done by the [endpoint agent](../agent/README.md) (1.2.0 or
later, 1.3.0 for SNMP) on a machine there. An agent becomes a *probe* when its own config file lists networks:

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

## What you get

| | |
| --- | --- |
| Discovery | Ping, TCP and ARP, with the hardware address, name and open TCP ports. Every 6 hours, or hourly, daily or only by hand |
| New devices | The first scan of a network is taken as what belongs there. A device first seen later raises an alert (more than five at once raise one). Low severity if its hardware address is private, as on phones, otherwise medium |
| Up and down | A watched device, or one of its ports, is checked every minute. Three failures in a row raise a high alert, which resolves itself when it is back. Up to 100 per probe. Checks are kept for 7 days |
| Internet | Whether it works, how fast it answers, and the outages, which are reported once it is back |
| Probe offline | A probe that stops reporting for five minutes raises a high alert |
| Risky ports | Open ports that usually deserve a look, such as Telnet or an unprotected Docker |
| Tools | Ping, TCP ports and DNS, run by the probe |

| Health | With SNMP: processor, memory, how long it runs, model, firmware and serial number, every 2 minutes |
| Ports | With SNMP: state, speed, traffic, errors and what is connected. A port that leads to another network device, or that you chose, raises a high alert when it goes down |
| Map | With SNMP: what is connected to what, read every half hour |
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

## Limits

- A device is recognized by its hardware address. Beyond a router the agent cannot see those, so it goes by IP address.
  A phone that changes its private address looks like a new device.
- What a device looks like (printer, camera and so on) is a guess from its open ports.
- TCP only, IPv4 only. No traceroute, traffic flows or switch configurations.
- Without SNMP on the switches and routers there is no map, load or traffic. The newer LLDP-V2 tables are not read.
- Traffic is the average between two readings, so short peaks do not show.
- Scan and tool requests reach the agent the next time it asks, within about 15 seconds.
- An isolated host does not scan or check anything.

## Scanning from the server

Earlier versions scanned from the server itself, and any account could start one. That is now off. For a server on the
network it should scan, `NETWORK_SCAN_FROM_SERVER=true` allows administrators to use `POST /api/v1/network-scanner/scans`,
for private ranges only.
