# Architecture

Current request flow: client -> loopback gateway -> IP ban -> longest matching configured route -> per-IP limit -> authentication -> per-caller limit -> scopes -> bounded body read -> WAF -> sanitized reverse proxy -> private VulnShop. Every request receives a cryptographically random ID; body bytes are preserved. The proxy transport has explicit dial, TLS handshake, header and idle timeouts. Server read/write timeouts are also explicit.

Authentication accepts one API key or JWT and runs before the body is read. API keys are stored as SHA-256 hashes, which is sufficient because generated keys carry 256 random bits. JWT signing keys come from a JWKS cached for 10 minutes; an unknown key ID triggers a refresh at most every 10 seconds. During an identity-provider outage cached keys remain valid for up to one hour, then requests fail closed with 503.

A path that would match a different route after resolving dot segments and repeated slashes is refused with 400, since the upstream might resolve it past a protected route's checks.

The admin listener provides health, metrics, recent events, rules, routes, bans and the dashboard. Accounts come from the configuration with PBKDF2 password hashes. Sessions are server-side, expire after 30 idle minutes or 8 hours, and end when the account changes. Each endpoint has a minimum role, unlisted mutations need an admin, and mutations need a CSRF token. The proxy removes the session cookie from upstream requests, because browsers share cookies between ports.

Events are queued and written to disk in batches; a full queue drops and counts events rather than delaying requests. Audit records are written synchronously. Local configuration binds it to loopback. Compose binds the host port to loopback while the container listener binds internally.

Configuration is decoded with unknown-field rejection. Upstreams accept HTTP/HTTPS only and reject embedded credentials, query strings and fragments. Route limits have a hard ceiling. A file watcher checks once per second and validates a new route snapshot before atomic publication; a failed reload leaves the current snapshot in place. Listener, TLS and data_dir changes require restart.

Upstream network failures return generic 502 JSON with a request ID. Upstream 5xx bodies are replaced to suppress stack traces. Logs omit query strings, bodies, credentials and full URLs. This is a starting privacy boundary; full ECS redaction remains pending.

VulnShop is deliberately unsafe. Compose provides a private internal network and no target port mapping. Redis/PostgreSQL are optional infrastructure definitions, not connected adapters yet. Current readiness checks only upstream health. Production protection is not delivered in this phase.

Planned additions to the chain: distributed limiter and bans, response filter, PostgreSQL events. Redis failure will use a local limiter. PostgreSQL failures will spill events to disk. These are planned semantics, not current behaviors.
