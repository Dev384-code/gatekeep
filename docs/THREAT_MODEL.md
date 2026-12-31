# Threat model

Trust boundaries: clients on the internet; the gateway; the admin listener; the private API behind it; Redis and PostgreSQL; the systems that receive events and alerts.

| STRIDE | Threat | Controls | What remains |
|---|---|---|---|
| Spoofing | Forged address or identity headers | Headers rewritten; `X-Forwarded-For` accepted from listed proxies only; API keys and JWT per route | A wrong proxy list makes many clients share one address |
| Tampering | Unsafe configuration or rule changes | Strict validation, rule self-tests, admin role, CSRF tokens, atomic swap | Rule files are not signed |
| Repudiation | An admin denies a change | Audit log with who, before and after | Someone with file access can edit the log |
| Information disclosure | Stack traces or secrets in logs and events | Generic errors; redacted excerpts; secrets read from the environment | Redaction is pattern-based and can miss a secret |
| Denial of service | Floods, slow or huge requests | Limits, bounded queues, timeouts, linear-time rules | Floods larger than the machine or its connection |
| Elevation of privilege | Reaching the dashboard or a protected route | Separate listener, roles per endpoint, scopes, ambiguous paths refused, new accounts wait for approval | No multi-factor sign-in |

## Known limits

- The WAF misses attacks: 10.8% in the [latest measurement](EVALUATION.md), and 24% of path traversal. Your API still needs its own input checks.
- It checks single requests. It cannot tell that a valid user is reading someone else's order.
- Routes are open unless they set `auth: required`, as in the demo.
- The admin port uses plain HTTP unless TLS is configured. Keep it on loopback.
- Bans by address can hit people who share one.
- There has been no outside review.
