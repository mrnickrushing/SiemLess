# Content packs

A content pack covers one product end to end: how to parse its logs, what
to detect in them, and how to respond. Packs are versioned, tested and
(when uploaded) signed. Installing one from **Collect & Manage → Content
Packs** takes a click.

| Built-in pack | Parsers | Detections | Playbook |
| --- | --- | --- | --- |
| `microsoft-365`: Office 365 Management Activity | O365 audit JSON | mailbox forwarding rule (T1114.003), mass SharePoint/OneDrive download (T1530), privileged role granted (T1098.003) | case, then revoke Entra sessions after approval |
| `paloalto-ngfw`: PAN-OS syslog | TRAFFIC and THREAT CSV | high/critical threat allowed through (T1190), port scan denied (T1046) | safety check, block source for 7 days, case, page |
| `crowdstrike-falcon`: Falcon SIEM Connector | DetectionSummaryEvent JSON | credential dumping (T1003.001), high-severity detection not prevented (T1059) | case, then network-contain the host after approval |

Zeek and Suricata parsing and their five detections ship in the core
product, not as a pack.

## Pack layout

```
my-pack/
  pack.yml               id, name, version (semver), description, author, license
  parsers/*.yml          declarative parsers (below)
  rules/*.yml            detections, same format as backend/detections/rules
  tests/*.yml            detection tests, same format as backend/detections/tests
  playbooks/*.yml        response playbooks, same format as backend/playbooks
  playbook-tests/*.yml   playbook tests
  samples/**             the logs the tests replay
  README.md
  pack.sig               Ed25519 signature (uploaded packs)
```

Every rule, playbook and parser id starts with `<pack id>-`, so a pack can
never overwrite another pack or the built-in content.

## Parsers are data, not code

A pack never runs code inside SiemLess. A parser declares which records it
claims and how their fields map onto the event model:

```yaml
id: acme-vpn-login
log_type: acmevpn
format: json                 # json | csv | regex
match:
  equals: {product: acme-vpn}  # json parsers must match on something
fields:
  timestamp: time
  user: who
  source_ip: ip              # "ip:port" and "[v6]:port" are accepted too
  action: {from: result, map: {ok: success, fail: failed}, default: unknown}
  message: "VPN {result} for {who} from {ip}"   # {dotted.path} substitution only
category: {value: authentication}
```

How the three formats work:
- **`csv`**: an optional `prefix` regex strips a syslog header, and its named
  groups become fields (for example the device name). Then `columns` name the
  CSV fields.
- **`regex`**: a single `pattern` with named groups.
- **`json`**: matched on keys and values after the built-in formats
  (CloudTrail, Okta, Zeek and so on) have had their turn.

Pack regexes run on [RE2](https://github.com/google/re2/wiki/Syntax), which
matches in linear time, so an uploaded pack cannot cause catastrophic
backtracking. RE2 has no backreferences or lookarounds, and patterns that use
them are refused, as are nested quantifiers. Templates substitute fields
only; there is no expression evaluation.

## The tests gate the install

`python -m app.cli.packs test` (and every install) enforces three things:
- every rule has a should-fire case and a should-stay-quiet case, replayed
  against the pack's own samples with the pack's parsers active;
- every playbook passes the playbook linter and at least two test cases;
- every test passes.

A pack that fails is not installed. CI runs the same tests for the
built-in packs.

## Signing and uploading

```bash
python -m app.cli.packs keygen                                   # once; keep the private key secret
PACK_SIGNING_KEY=... python -m app.cli.packs sign my-pack/       # writes my-pack/pack.sig
python -m app.cli.packs build my-pack/ -o my-pack-1.0.0.tar.gz
```

Add the public key to `PACK_TRUSTED_KEYS` on the server, then upload the
archive in the UI or with `POST /api/v1/packs/upload`.

- The signature covers a digest of every file, so any change after signing
  is rejected.
- Archives are checked for path traversal and links, an allowed file-type
  list (no executables), and size limits.
- `PACKS_ALLOW_UNSIGNED=true` lifts the signature requirement, for labs only.

## Lifecycle

- **Install or upgrade.** Rules arrive enabled and playbooks in dry-run.
  Rules a new version drops are disabled.
- **Uninstall.** Parsers go, and the pack's rules and playbooks are disabled
  rather than deleted, so their alerts and runs keep their history.
- **Several replicas.** The installed set lives in the database, and every
  replica reloads its parsers from it every minute.
- **`PACKS_AUTO_INSTALL`.** For example `microsoft-365,paloalto-ngfw`
  installs or upgrades those built-in packs at start-up.
