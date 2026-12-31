# GateKeep

A Go API security gateway and local security lab, under active development from the project blueprint.

## Current state

The foundation is implemented: reverse proxy, strict YAML configuration with file-watcher hot reload, longest-prefix routing, bounded request bodies, generated request IDs, forwarding-header sanitation, server and upstream timeouts, generic upstream error responses, structured logs, health checks, graceful shutdown, and a private demo target. Enforcement includes per-route API key and JWT authentication with scopes, a 21-rule WAF, rate limits, and automatic escalating bans. The dashboard has accounts with viewer, analyst and admin roles, an audit log, and live monitoring. On attacks held back from tuning the WAF caught 97.8% and wrongly refused 0.31% of normal requests; on a separate project's attack list it caught 73.4% ([details and limits](docs/EVALUATION.md)). Limits and bans are not shared between instances. Do not use this version to protect a real API.

The complete delivery checklist is in [docs/ROADMAP.md](docs/ROADMAP.md). Measured results are in [docs/EVALUATION.md](docs/EVALUATION.md).

## Live demo (Windows)

```powershell
powershell -ExecutionPolicy Bypass -File scripts/start-demo.ps1
```

This builds the gateway, starts it with the lab app, and prints the dashboard address, a generated admin password and an API key (saved in the ignored `bin/demo-credentials.txt`). In the dashboard, **Run demo** sends attack scenarios and **Start live traffic** sends a continuous mix; both go through the real gateway from simulated addresses and are labeled. Stop with `scripts/stop-demo.ps1`.

## Run with Docker

Requires Docker Desktop with Compose. From this directory:

```powershell
Copy-Item .env.example .env
# Replace both passwords in .env, then:
docker compose up --build
```

The gateway listens at http://127.0.0.1:8443 (plain HTTP during foundation development). Admin health checks are at http://127.0.0.1:9090/healthz and /readyz. VulnShop has no published port. Redis and PostgreSQL are available with `docker compose --profile storage up --build`; their gateway adapters are pending.

```powershell
curl.exe "http://127.0.0.1:8443/api/products?search=hoodie"
curl.exe -i "http://127.0.0.1:8443/api/products?search=%27%20OR%201%3D1%20--"
curl.exe -i http://127.0.0.1:9090/readyz
```

The second request demonstrates the intentional SQL injection. The WAF blocks it with a 403; `scripts/smoke.py` checks this.

## Run without Docker

Requires Go 1.24+ and Python 3. In separate terminals:

```powershell
python vulnshop/app.py
```

```powershell
go run ./cmd/gatekeep -config deploy/gatekeep.local.yaml
```

Local configuration binds both listeners to loopback. An optional TLS certificate and key can be set using `tls_cert` and `tls_key`; TLS then requires version 1.2 or newer.

## Dashboard

The dashboard centers on a live 3D star fort: each request the gateway decides flies in and either reaches the keep or breaks against the wall. It has day and night themes (top right) and follows the system setting until you choose. Everything is served from the binary; nothing loads from the internet. See [docs/DASHBOARD.md](docs/DASHBOARD.md).

## Dashboard accounts

Without configured users the admin API is closed. Create a hash (the password is read from standard input, at least 12 characters) and add the user:

```powershell
go run ./cmd/gatekeep -hash-password
```

```yaml
admin:
  signup: true          # optional: people may request accounts; default false
  users:
    - {name: alice, role: admin, password_hash: "<printed hash>"}   # viewer, analyst or admin
data_dir: data          # optional: keep events and the audit log on disk
detection:              # optional: these are the defaults
  mode: ban             # or off
  window_seconds: 60
  auth_failures: 10     # per IP and window, before an automatic ban
  not_found: 20         # distinct missing paths
  waf_blocks: 10
```

With `signup` on, new accounts can do nothing until an admin approves them and picks a role under **People**. They are stored in `accounts.json` in `data_dir`, or lost on restart without one. At least one configured admin is needed to approve the first.

Viewers read, analysts also manage bans and run tests, and admins also change WAF policy and read the audit log. Bans last 1, 5, 15, then 60 minutes. If clients reach the gateway through a proxy or Docker Desktop they share one address, and one attacker can get all of them banned; use `mode: off` there.

A route can disable a rule that misfires: `waf_exclusions: [{rule: XSS-1001, field: query.html}]`.

## Authentication

Routes are open unless they set `auth: required`. Generate a key with `go run ./cmd/gatekeep -generate-api-key`; only its SHA-256 goes in the configuration.

```yaml
auth:
  api_keys:
    - id: ci
      sha256: "<hash printed by -generate-api-key>"
      scopes: [products:read]
      expires_at: 2027-06-01T00:00:00Z   # optional
      revoked: false                     # set true to revoke; applied on hot reload
  jwt:
    issuer: http://127.0.0.1:18081
    audience: gatekeep-lab
    jwks_url: http://127.0.0.1:18081/.well-known/jwks.json   # HTTPS unless loopback
    algorithms: [RS256, ES256]           # the only two allowed; this is the default
    clock_skew_seconds: 30               # 0..300, default 30
routes:
  - name: vulnshop
    path_prefix: /api/
    upstream: http://127.0.0.1:18080
    auth: required
    scopes:                              # optional; methods not listed get 403
      GET: [products:read]
```

Clients send exactly one credential: `X-API-Key: <key>` or `Authorization: Bearer <JWT>`. JWT scopes come from the space-separated `scope` claim. Missing or invalid credentials get 401, a missing scope 403, and 503 is returned when signing keys cannot be obtained. The upstream receives the caller as `X-Auth-Principal`, URL-encoded (`key%3Aci` or `jwt%3A<subject>`), never the API key.

End a protected `path_prefix` without a slash (`/api/admin`) if the bare path must be protected too.

For local testing only, `go run ./cmd/devissuer` serves a JWKS and signs any token requested. It refuses to listen beyond loopback:

```powershell
curl.exe -X POST "http://127.0.0.1:18081/token?sub=alice&scope=products:read"
```

## Verify

```powershell
go test ./...
go vet ./...
python -m unittest discover -s vulnshop -p 'test_*.py'
go build -o bin/gatekeep.exe ./cmd/gatekeep
go build -o bin/devissuer.exe ./cmd/devissuer
python scripts/smoke.py
go run ./cmd/loadtest
```

CI runs Go formatting, vet, race-enabled tests, Python fixture tests, Compose validation, and the gateway image build. A CI workflow file exists; no remote CI run has occurred yet. The smoke script starts the gateway, lab and development issuer on available localhost ports and stops them after verification. On Linux/macOS build to `bin/gatekeep` and `bin/devissuer` instead.

## Design and delivery

- [Architecture](docs/ARCHITECTURE.md)
- [Threat model](docs/THREAT_MODEL.md)
- [Complete implementation checklist](docs/ROADMAP.md)
- [Evaluation status](docs/EVALUATION.md)
- [Development log](docs/DEVLOG.md)
- [Security policy](SECURITY.md)

Attack only your own local lab. Keep the vulnerable target on the private network. No third-party scanning or public deployment is part of this project setup.
