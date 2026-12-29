# Bulwark

A Go API security gateway and local security lab, under active development from the project blueprint.

## Current state

The foundation is implemented: reverse proxy, strict YAML configuration with file-watcher hot reload, longest-prefix routing, bounded request bodies, generated request IDs, forwarding-header sanitation, server and upstream timeouts, generic upstream error responses, structured logs, health checks, graceful shutdown, and a private demo target. Enforcement now includes per-route API key and JWT authentication with scopes, a starter 10-rule WAF, and process-local rate limits and bans. The admin listener has no login, limits are not shared between instances, and events are kept in memory only. Do not use this version to protect a real API.

The complete delivery checklist is in [docs/ROADMAP.md](docs/ROADMAP.md). Measured results will be published only after the evaluation harness has run.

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
go run ./cmd/bulwark -config deploy/bulwark.local.yaml
```

Local configuration binds both listeners to loopback. An optional TLS certificate and key can be set using `tls_cert` and `tls_key`; TLS then requires version 1.2 or newer.

## Authentication

Routes are open unless they set `auth: required`. Generate a key with `go run ./cmd/bulwark -generate-api-key`; only its SHA-256 goes in the configuration.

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
    audience: bulwark-lab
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
go build -o bin/bulwark.exe ./cmd/bulwark
go build -o bin/devissuer.exe ./cmd/devissuer
python scripts/smoke.py
```

CI runs Go formatting, vet, race-enabled tests, Python fixture tests, Compose validation, and the gateway image build. A CI workflow file exists; no remote CI run has occurred yet. The smoke script starts the gateway, lab and development issuer on available localhost ports and stops them after verification. On Linux/macOS build to `bin/bulwark` and `bin/devissuer` instead.

## Design and delivery

- [Architecture](docs/ARCHITECTURE.md)
- [Threat model](docs/THREAT_MODEL.md)
- [Complete implementation checklist](docs/ROADMAP.md)
- [Evaluation status](docs/EVALUATION.md)
- [Development log](docs/DEVLOG.md)
- [Security policy](SECURITY.md)

Attack only your own local lab. Keep the vulnerable target on the private network. No third-party scanning or public deployment is part of this project setup.
