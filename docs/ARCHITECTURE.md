# Architecture

```mermaid
flowchart LR
  C[Client] --> A[Address lists, known threats and bans]
  A --> R[Route] --> L[Limit per address] --> I[API key or JWT] --> P[Limit per caller and scopes]
  P --> W[WAF] --> U[Your API]
  A & L & I & P & W -. decision .-> E[Events]
  E --> D[Detectors] -. ban .-> A
  E --> S[(Files or PostgreSQL)]
  E --> F[Wazuh or Splunk]
  D --> N[Alerts and webhooks]
  E --> B[Dashboard and API]
```

The gateway is one Go program with two listeners: a public one for traffic and an admin one for the dashboard, API, health checks and metrics.

## A request

Every request gets a random ID. The checks run in the order shown and the first failure answers it. The body is read only after authentication, up to a limit, and is forwarded unchanged. Forwarding and identity headers from the client are replaced.

- **Routing** uses the longest matching prefix. A path that would match another route once `..` or repeated slashes are resolved is refused with 400, because the upstream might resolve it past a protected route's checks.
- **API keys** are stored as SHA-256 hashes, which is enough because generated keys carry 256 random bits.
- **JWT** signing keys come from a JWKS cached for 10 minutes. An unknown key ID causes a refresh at most every 10 seconds. If the identity provider is down, cached keys work for up to an hour, and then requests fail closed with 503.
- **The WAF** decodes values repeatedly, normalizes them and matches them against YAML rule packs. Go's regular expressions run in linear time, so a payload cannot make them hang. Rules are skipped when words they require are absent. SQL and script checks also use a libinjection port. Matches add points, and the route's threshold decides.
- **Upstream errors** are replaced with a generic answer and the request ID, so stack traces do not leak.

## Events and detection

Events go through a queue and are written in batches. If the queue fills, events are dropped and counted rather than slowing requests. They are stored in rotating JSON-lines files or in PostgreSQL with one partition per day. If PostgreSQL fails, events wait in a local file and are sent later. Totals are saved about once a second.

Detectors look at recent events per address and per account. They raise alerts, group repeats, and can ban. Audit records are written immediately, not in batches.

## Shared state

Limits and bans live in memory, or in Redis so that several gateways share them. If Redis fails, each gateway uses its own memory until Redis returns.

## Admin

Accounts have PBKDF2 password hashes and one of three roles. Sessions live on the server, end after 30 idle minutes or 8 hours, and stop when the account changes. Each endpoint has a minimum role, changes need a CSRF token, and unlisted changes need an admin. The admin port accepts only loopback host names and those in `admin.hosts`. The session cookie is removed from upstream requests, because browsers share cookies between ports.

## Configuration

Unknown fields are rejected. The file is checked once a second, and a new version is validated completely before it replaces the old one, so a mistake leaves the running configuration in place.

## Lab

VulnShop is unsafe on purpose. Its flaws are simulated and it listens on loopback, or on a private network without a published port in Compose.
