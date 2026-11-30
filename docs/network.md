# Network section

Finds the devices on your own networks, tells you about new ones, and watches the ones you choose. It is in the web
console under **Investigate → Network** and in the iOS app under **More → Network**.

## How it works

A hosted server cannot see your network, so the work is done by the [endpoint agent](../agent/README.md) (1.2.0 or
later) on a machine there. An agent becomes a *probe* when its own config file lists networks:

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

Alerts are ordinary alerts: they reach the app's notifications, e-mail and Slack as you have set those up.

Anyone who can sign in can look. Scans, tools, watching and renaming need an analyst; the AI agent's tokens cannot use
them. With multi-tenancy, each customer sees only its own probes.

## Limits

- A device is recognized by its hardware address. Beyond a router the agent cannot see those, so it goes by IP address.
  A phone that changes its private address looks like a new device.
- What a device looks like (printer, camera and so on) is a guess from its open ports.
- TCP only, IPv4 only. No traceroute, traffic, SNMP, switch configurations or map.
- Scan and tool requests reach the agent the next time it asks, within about 15 seconds.
- An isolated host does not scan or check anything.

## Scanning from the server

Earlier versions scanned from the server itself, and any account could start one. That is now off. For a server on the
network it should scan, `NETWORK_SCAN_FROM_SERVER=true` allows administrators to use `POST /api/v1/network-scanner/scans`,
for private ranges only.
