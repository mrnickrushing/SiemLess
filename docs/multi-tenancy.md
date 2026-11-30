# Multi-tenancy (MSSP)

One SiemLess install can serve many customers. Each customer is a tenant
(an organization), and PostgreSQL keeps their data apart. Turn it on with
`MULTI_TENANT=true`.

## Who sees what

| Principal | Acts as |
| --- | --- |
| Provider staff (users of the `PROVIDER_TENANT` org, `default`, and the bootstrap admin) | every tenant. With `X-Tenant: <id>`, or the tenant picker in the UI, they act inside one tenant, and what they create lands there. |
| Customer users (any other org) | their own tenant only. Asking for another one with `X-Tenant` is a 403. |
| API tokens | the tenant they were minted in. A token a customer admin creates stays in that customer's tenant, whatever username it names. Deleting a user revokes their tokens; moving a user moves their tokens with them. |
| Identities with no organization | refused (403). Only the bootstrap admin and, with `DEMO_MODE`, the read-only demo viewer count as provider staff without an organization row. Tokens issued before multi-tenancy for such identities must be reissued. |
| Endpoint agents | the tenant of the token that enrolled them. |
| AI triage and copilot | the alert's tenant (triage) or the asking user's tenant (copilot tools). |
| Background jobs | no tenant. Work started by a request inherits its tenant: ingest, correlation, playbooks and UEBA. Scheduled searches run as the tenant that owns them. Retro-hunt alerts land in the tenant whose events matched. |

### Data that belongs to a tenant

Each of these rows carries a `tenant_id`:
- events;
- alerts;
- cases, with their comments, artifacts and links;
- assets, with their software and vulnerabilities;
- endpoints and their commands;
- purple-team runs;
- playbook runs and approvals;
- dashboards, scheduled searches and saved searches.
- UEBA profiles and anomalies. Profiles are unique per tenant and username;
  anomalies inherit the tenant of the event that produced them.

### Shared content

Detection rules, playbooks, threat intelligence, watchlists, content packs
and integrations are shared. The provider maintains them for every
customer.

- Customers can read rules, playbooks and intel.
- They can simulate a playbook, answer approvals on their own runs and run
  retro-hunts.
- They cannot change shared content, integrations, connectors, retention,
  SSO or the audit log.

Correlation state is kept per tenant. Five failed logins from `10.0.0.5`
at one customer and three at another are two separate counts, never
eight.

## How isolation is enforced

Migration `0028` sets up row-level security on every tenant table:
- an `ENABLE` / `FORCE ROW LEVEL SECURITY` policy;
- a trigger that gives child rows (a case comment, say) their parent's
  tenant, and rejects a child whose parent the writer cannot see.

Each transaction of a tenant-bound request starts with
`SET LOCAL ROLE siemless_tenant` and `set_config('siemless.tenant', …)`.
The role is a NOLOGIN role with ordinary table privileges, so the policies
apply even when the application connects as a database superuser. Without
it, superusers would bypass row-level security.

If the database user cannot create roles, the migration skips the role. The
policies still apply to a non-superuser table owner, through FORCE ROW
LEVEL SECURITY. The server logs a warning when the role is missing.

ClickHouse has no row-level security, so every ClickHouse query from a
tenant-bound request gets a `tenant_id` filter in the query compiler.

## Setting up a customer

```bash
# as a provider admin
curl -X POST $SIEMLESS/api/v1/tenants -H "Authorization: Bearer $TOKEN" \
     -d '{"id": "acme", "name": "Acme Corp"}'
curl -X POST $SIEMLESS/api/v1/admin/users -H "Authorization: Bearer $TOKEN" -H "X-Tenant: acme" \
     -d '{"username": "acme-admin", "role": "admin", "password": "…"}'
```

The customer's admin can then add their own users and mint their own
ingest and enroll tokens. Every event those tokens send is stored in the
customer's tenant. Usernames may repeat across organizations; when a username
is ambiguous, sign in with the organization's slug or ID. Session JWTs retain
the resolved tenant so later requests cannot silently switch to another
same-name identity. Legacy username-only tokens fail closed if the username is
ambiguous.

## Limits

- Syslog and Kafka have no per-message identity, so they feed the default
  tenant. Give each customer an HTTPS ingest token, or the endpoint agent.
- Integrations, and so response actions, are shared. For that reason
  customers cannot start live playbook runs.
