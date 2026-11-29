# Threat intelligence

SiemLess keeps indicators (IPs, domains, URLs, e-mail addresses, MD5/SHA-1/SHA-256
hashes) in one table. Events are matched against it as they arrive, and new
indicators are hunted back through stored history.

## Feeds

Add feeds under **Settings → Threat feeds**. Each is pulled on its own
interval, and **Pull now** pulls it at once.

| Type | URL | Key | What is pulled |
| --- | --- | --- | --- |
| TAXII 2.1 | an API root (`https://host/api1/`), which pulls every readable collection, or one collection (`…/collections/<id>/`) | `user:password` for Basic auth, or a bearer token | `indicator` objects added since the last pull, following `more`/`next` pages |
| MISP | the MISP base URL | an automation key | `to_ids` attributes changed since the last pull, page by page, including composites like `domain\|ip` and `filename\|sha256`, with MISP tags and event threat level |
| OpenCTI | the OpenCTI base URL | an API token | indicators with their observables |

Known indicators are refreshed rather than duplicated: `last_seen` moves on,
the higher confidence is kept, and tags are merged. A failed pull records its
error on the feed and changes nothing else.

## STIX 2.1

Only atomic STIX patterns become indicators: equality comparisons, joined by
`OR`, on `ipv4-addr`, `ipv6-addr`, `domain-name`, `url`, `email-addr` or
`file:hashes`. Some patterns describe behaviour rather than a single
observable:
- `AND`;
- `FOLLOWEDBY`;
- ranges such as `10.0.0.0/8`;
- other object types.

Those are counted and skipped, not guessed at. Revoked indicators are
ignored. `valid_until` becomes the indicator's expiry, and `confidence` is
carried over.

Import a bundle from **Threat Intelligence → Import** (a `.json` file), or with
`POST /api/v1/threat-intel/import/stix`.

## Retro-hunt

Every feed pull searches the last `RETROHUNT_DAYS` days (default 30, 0 turns
it off) of stored events for the indicators it added. Analysts can also run
a hunt from **Threat Intelligence → Retro-hunt**, or with
`POST /api/v1/threat-intel/retro-hunt`. A hunt takes values, a source (every
indicator from `taxii`, say) or indicator ids, and a window of 1 to 365 days.

- IPs match an event's source or destination IP.
- Other indicators match a whole string value anywhere in the event's parsed
  fields, ignoring case. So `evil.example` matches a DNS query for
  `EVIL.EXAMPLE`, but not one for `notevil.example`.
- Each indicator with hits raises one alert, deduplicated per indicator. The
  alert lists the matching events (up to 50), hosts and users, and its
  severity comes from the indicator. Running the hunt again updates that
  alert instead of opening another.
