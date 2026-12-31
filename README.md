# GateKeep

An open-source security gateway for APIs, written in Go. It sits in front of your API, refuses attacks before they arrive, and shows every decision in a live dashboard.

![The GateKeep dashboard, with a 3D fort, the number of refused requests and simulated demo traffic](site/img/overview-night.webp)

> GateKeep is a learning and portfolio project. It has had no outside security review and misses about one attack in ten. Do not make it the only protection for a real service.

## What it does

- **Web application firewall.** 35 built-in rules for SQL injection, cross-site scripting, path traversal, command injection, SSRF, XXE, Log4Shell, scanners and protocol abuse. Input is decoded before it is checked. Rules can be turned off, excluded per field, or added from the dashboard.
- **Authentication.** API keys and JWTs (RS256, ES256) per route, with scopes for each method.
- **Rate limits.** Token buckets per address and per caller.
- **Detection and bans.** Password guessing, credential stuffing, password spraying, path scanning, traffic spikes and repeated attacks raise alerts and can ban an address for 15 minutes, then an hour, then a day.
- **Known threats (IOCs).** Watch or block addresses, tools and paths. Export as CSV or STIX 2.1.
- **Dashboard.** Live traffic, event search, alerts, rule testing, bans, accounts with three roles, and an audit log.
- **Integrations.** Prometheus and Grafana, Wazuh, Splunk, and Slack, Discord or generic webhooks. Redis can share limits and bans, and PostgreSQL can store events.

## Try the demo

The demo attacks VulnShop, a small shop in this repository that is weak on purpose. Everything listens on your own computer only. You need [Go 1.26+](https://go.dev/dl/), [Python 3](https://www.python.org/downloads/) and [Git](https://git-scm.com/downloads).

### Windows

```powershell
git clone https://github.com/Dev384-code/gatekeep
cd gatekeep
powershell -ExecutionPolicy Bypass -File scripts/start-demo.ps1
```

The script builds GateKeep and prints the dashboard address and a generated password, also saved in `bin/demo-credentials.txt`. Sign in and choose **Run attack** or **Start live traffic**. To stop it, run `scripts/stop-demo.ps1` the same way.

### macOS and Linux

Build GateKeep and choose a dashboard password of at least 12 characters. Type it, press Enter, and copy the hash that is printed. The password is visible while you type.

```sh
git clone https://github.com/Dev384-code/gatekeep
cd gatekeep
go build -o bin/gatekeep ./cmd/gatekeep
bin/gatekeep -hash-password
```

Save this as `bin/demo.yaml`, with your hash in it:

```yaml
listen: "127.0.0.1:8443"
admin_listen: "127.0.0.1:9090"
data_dir: bin/demo-data
admin:
  users:
    - {name: admin, role: admin, password_hash: 'PASTE THE HASH HERE'}
routes:
  - name: shop
    path_prefix: /api/
    upstream: http://127.0.0.1:18080
    login: {path: /api/login}
```

Start the shop and the gateway, then open http://127.0.0.1:9090:

```sh
python3 vulnshop/app.py &
bin/gatekeep -config bin/demo.yaml
```

### Send an attack yourself

```sh
curl -i "http://127.0.0.1:8443/api/products?search=hoodie"
curl -i "http://127.0.0.1:8443/api/products?search=%27%20OR%201%3D1%20--"
```

The first answers 200. The second is SQL injection and answers 403. In Windows PowerShell, write `curl.exe`.

### Docker

```sh
cp .env.example .env      # then replace the passwords in it
docker compose up --build
```

The dashboard stays closed until you add a user to `deploy/gatekeep.yaml`. For Redis, PostgreSQL, Prometheus and Grafana, see `deploy/gatekeep.storage.yaml`. The container setup has not been run yet, so please report problems.

## Results

Measured on 31 December 2026 with 6,908 attacks and 12,000 normal requests collected after the rules were finished. Coraza ran the OWASP Core Rule Set at paranoia level 1 without tuning, on the same requests.

| | GateKeep | Coraza, untuned | Goal |
|---|---|---|---|
| Attacks refused | 89.20% | 74.07% | 95% |
| Normal requests refused by mistake | 1.64% | 30.16% | 1% |

Path traversal is the weakest type at 75.83%, where Coraza reaches 95.69%. Command injection makes up 43% of the attacks and is the type GateKeep handles best, so the total flatters it. [Method, all results and limits](docs/EVALUATION.md).

## Protect your own API

Point a route at your API and send traffic to port 8443:

```yaml
listen: "127.0.0.1:8443"
admin_listen: "127.0.0.1:9090"
data_dir: data                 # keeps events, accounts and the audit log
routes:
  - name: my-api
    path_prefix: /
    upstream: http://127.0.0.1:3000
    waf_mode: detect           # record attacks without refusing them; then change to block
```

Start with `detect`, watch the Events page for normal requests that would have been refused, and exclude rules that misfire. Files are checked before use and reloaded when they change; listeners, TLS, `data_dir` and connections to other systems need a restart.

<details><summary><b>Accounts and detection</b></summary>

```yaml
admin:
  signup: true          # people may request accounts; an admin approves them
  users:
    - {name: alice, role: admin, password_hash: "<printed hash>"}   # viewer, analyst or admin
detection:              # these are the defaults
  mode: ban             # alert or off
  window_seconds: 60
  auth_failures: 10     # per address and window
  not_found: 20         # distinct missing paths
  waf_blocks: 10
access:
  trusted_proxies: [10.0.0.0/8]   # may name the client in X-Forwarded-For
```

Without a configured user the dashboard is closed. If clients arrive through a proxy that is not listed as trusted, they all share one address and one attacker can get everyone banned. The admin port uses plain HTTP unless TLS is configured, so keep it on loopback.

</details>

<details><summary><b>API keys, tokens and permissions</b></summary>

`gatekeep -generate-api-key` prints a key and its SHA-256. Only the hash goes in the file.

```yaml
auth:
  api_keys:
    - {id: ci, sha256: "<hash>", scopes: [products:read], expires_at: 2027-06-01T00:00:00Z}
  jwt:
    issuer: https://login.example.com
    audience: my-api
    jwks_url: https://login.example.com/.well-known/jwks.json
routes:
  - name: orders
    path_prefix: /api/orders
    upstream: http://127.0.0.1:3000
    auth: required
    scopes: {GET: [products:read]}     # methods not listed get 403
```

Clients send `X-API-Key` or `Authorization: Bearer`, not both. Your API receives the caller in `X-Auth-Principal`, never the API key. For local tests, `go run ./cmd/devissuer` signs any token you ask for and listens on loopback only.

</details>

<details><summary><b>Rules and limits per route</b></summary>

```yaml
routes:
  - name: my-api
    path_prefix: /
    upstream: http://127.0.0.1:3000
    waf_mode: block          # detect or off
    waf_threshold: 5         # points needed to refuse
    waf_paranoia: 1          # 2 adds stricter rules and more mistakes
    waf_exclusions: [{rule: XSS-1001, field: query.html}]
    rate_capacity: 120       # burst
    rate_refill: 20          # requests per second after that
    max_body_bytes: 1048576
```

</details>

<details><summary><b>Alerts, SIEM and storage</b></summary>

Secrets are read from the environment variables you name.

```yaml
alerts: {webhook_url_env: ALERT_WEBHOOK, min_severity: high}
forward:
  syslog: "wazuh.example:514"
  splunk: {url: "https://splunk.example:8088/services/collector/event", token_env: SPLUNK_TOKEN}
redis: {address: "redis:6379", password_env: REDIS_PASSWORD}
postgres: {url_env: GATEKEEP_POSTGRES_URL, retention_days: 30}
```

Wazuh decoders and Splunk searches are in [`deploy/`](deploy/).

</details>

`gkctl` manages a running gateway from the command line. Run `go run ./cmd/gkctl` for its commands. The admin API is described in [openapi.yaml](internal/proxy/openapi.yaml).

## Privacy

GateKeep sends nothing home, and the dashboard loads nothing from the internet. Events keep the client address, path, decision and, for blocked requests, a short piece of the matching text with likely secrets removed. They leave your machine only if you connect another system.

## Tests

```sh
go vet ./... && go test ./...
python -m unittest discover -s vulnshop -p 'test_*.py'
go build -o bin/gatekeep ./cmd/gatekeep && go build -o bin/devissuer ./cmd/devissuer && python scripts/smoke.py
```

On Windows, build to `bin/gatekeep.exe` and `bin/devissuer.exe`. The smoke test starts its own copies on free local ports and stops them.

So far everything has been tested on one Windows computer. Redis has been tested only with an in-memory stand-in. The PostgreSQL storage, containers, race detector, and the Wazuh, Splunk and Grafana files have not been run against the real systems.

## More

- [Architecture](docs/ARCHITECTURE.md) and [threat model](docs/THREAT_MODEL.md)
- [Evaluation](docs/EVALUATION.md)
- [Dashboard](docs/DASHBOARD.md)
- [Checklist](docs/ROADMAP.md) and [development log](docs/DEVLOG.md)
- [Report a security problem](SECURITY.md)

Attack only systems you own. Keep VulnShop off the internet.

## Licence

[MIT](LICENSE). The bundled three.js (MIT) and Archivo font (OFL 1.1) keep [their own licences](docs/DASHBOARD.md#third-party-licenses).
