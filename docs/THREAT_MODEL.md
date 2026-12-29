# Initial threat model

Trust boundaries: untrusted HTTP clients; gateway process; admin listener; private upstream; future shared Redis and durable PostgreSQL; future SIEM destinations.

| STRIDE category | Threat | Current control | Remaining work |
|---|---|---|---|
| Spoofing | Client forges source/request headers | Rewrite forwarded and identity headers; generate request ID; API keys and JWT/JWKS per route | Trusted proxy policy |
| Tampering | Unsafe routing/config changes | Strict config decoding; validate atomic swap | Authenticated mutations, audit trail, signed rules |
| Repudiation | Admin denies changing policy | None: ban changes are not attributed or recorded | Durable before/after audit records |
| Information disclosure | Stack traces, secrets in logs | Generic upstream errors; metadata-only logs | Event redaction, TLS defaults, durable data policy |
| Denial of service | Slow or oversized requests | Body/header limits and network timeouts | Distributed limiter, bounded counters, admin limits |
| Elevation of privilege | Public admin access, role bypass | Separate listener and loopback host bindings; route scopes; ambiguous paths refused | Admin per-endpoint RBAC, sessions, CSRF |

Routes are unauthenticated unless configured with `auth: required`; the shipped lab configuration leaves them open. The WAF is a small starter pack, not measured coverage. The admin listener has no authentication. The private demo target is intentionally SQL-injectable. Configuration and lab services must remain local until the enforcement and hardening work is verified.
