# Checklist

Status on 2026-12-31: **47 complete, 28 partial, 5 pending** of 80 items from the original plan. Items differ in size, so this does not measure effort.

`[x]` done, `[~]` partly done or never run against the real system, `[ ]` not started.

- Written but never run: containers, real Redis and PostgreSQL, the race detector, the GitHub workflows, Grafana, Wazuh and Splunk.
- Changed from the plan: the dashboard is plain HTML, CSS and JavaScript instead of React, and VulnShop uses the Python standard library instead of FastAPI. Both keep the project small.
- Load tests come from the project's own tool instead of k6, and none has been run at fixed rates under good conditions.

## 1. Foundation

- [x] Go module, entry point, configuration package, proxy package
- [x] Strict YAML decoding and startup validation
- [x] Longest-prefix upstream routing
- [x] Header and body limits; explicit server and transport timeouts
- [x] Generated request IDs and structured JSON logs
- [x] Sanitize forwarded identity headers
- [x] Upstream error masking and basic security headers
- [x] Atomic validated configuration swap in gateway package
- [x] File watcher reload trigger and immutable listener validation (SIGHUP alternative not implemented)
- [x] Concurrent graceful server shutdown
- [x] Liveness and upstream readiness endpoints
- [x] Readiness for configured Redis and PostgreSQL dependencies
- [x] Compose private network, unexposed lab target, optional storage services
- [x] Non-root gateway image, read-only filesystem, dropped capabilities
- [x] Local demo product API with reproducible SQL injection
- [~] Remaining VulnShop endpoints; migrate fixture to FastAPI
- [x] Foundation CI definition
- [ ] Remote repository and first green CI run

## 2. Rate limiting and identity

- [~] Atomic Redis Lua token bucket, TTLs, per-IP/key/user/route keys
- [~] Login sorted-set sliding window; in-memory fallback and alerts
- [x] RateLimit-Limit, RateLimit-Remaining, Retry-After
- [~] Concurrent / multi-instance limiter verification
- [x] JWT RS256/ES256 allowlist and maintained verification library
- [x] JWKS caching, periodic/unknown-kid refresh and expiry behavior
- [x] Issuer, audience, expiration, not-before, issued-at, skew validation
- [x] Route method/scope authorization; 401 vs 403 behavior
- [x] Development-only token issuer
- [x] Hashed API keys, constant-time comparison, scopes, expiry, revocation

## 3. WAF

- [x] Repeated URL decoding, HTML entities, NFKC, whitespace/comments/null-byte handling
- [x] Path canonicalization while inspecting pre-canonical traversal
- [x] Query names/values, selected headers, bounded JSON walker, forms/multipart
- [x] YAML rule schema, precompiled RE2, rule self-tests
- [~] Tokenizer integration, multi-keyword matcher, structural checks
- [~] SQLi, XSS, traversal/LFI, command injection, SSRF, scanners/protocol packs
- [x] Scoring, severity, paranoia, block/detect/off, route/parameter exclusions
- [x] Fail-closed inspection errors; preserve original forwarded payload
- [~] Fuzzing, benchmarks, profiling and regression payloads

## 4. Detectors and actions

- [x] Brute force, password spraying, credential stuffing
- [x] Distinct 404 path enumeration and scanner fingerprinting
- [x] Traffic-spike median/MAD baseline
- [~] Redis TTL state and escalating bans
- [x] Block/throttle/ban/alert actions and deduplicated webhooks

## 5. Events and admin

- [~] ECS event schema and secret redaction
- [~] Buffered batching (500 events / 500 ms), PostgreSQL writer
- [~] Durable disk spill and replay; graceful queue flush
- [~] Daily partitions, indexes, 30-day retention
- [~] Wazuh TCP syslog / Splunk HEC forwarders
- [x] Authenticated events search with filters and cursor pagination
- [x] Authenticated SSE stream and summary statistics
- [x] Rules CRUD / dry run, bans CRUD, reload, audit API
- [x] Admin/analyst/viewer RBAC and endpoint authorization tests
- [x] Secure HttpOnly SameSite sessions, CSRF validation
- [x] Before/after audit records and OpenAPI specification

## 6. Dashboard and observability

- [ ] React/TypeScript/Vite, TanStack Query, Recharts, Tailwind
- [~] Overview charts, top rules/IPs and latency percentiles
- [x] Filterable live feed and event detail view
- [x] Rule editor, modes/thresholds and payload playground
- [x] Bans, routes/configuration, audit views
- [x] Strict CSP; no browser localStorage tokens
- [x] Prometheus request/block/latency/stage/limiter/error/queue metrics
- [~] Grafana provisioning and dashboard; admin-only pprof

## 7. Verification and evaluation

- [~] Core unit coverage >=80%; race, native fuzz, rule self-tests
- [~] Real Redis/PostgreSQL integration tests and full-stack e2e
- [x] >=2,000 labeled attacks, >=5,000 benign requests with sources/licenses
- [x] Corpus replay and generated per-category TPR/FPR/precision/F1 report
- [x] Coraza/CRS PL1 and PL2 baseline; normalization/scoring ablations
- [~] Echo upstream and k6 direct/checks-off/checks-on scenarios
- [~] 250/500/1,000/2,000 req/s; p50/p95/p99, errors, CPU/memory
- [~] Profile-guided optimization with before/after evidence
- [ ] Lab-only sqlmap/ZAP/ffuf/Hydra/k6 runbook and bypass regression log
- [~] Wazuh decoder/rules and Splunk saved searches

## 8. Hardening and launch

- [~] golangci-lint, ESLint, Prettier, Vitest
- [~] gosec, Semgrep, govulncheck, npm audit, gitleaks, Dependabot
- [~] Trivy image scanning, ZAP DAST, performance smoke comparison
- [~] Nightly heavier checks, release workflow, multiarch GHCR images, SBOM
- [~] Development TLS provisioning and verified headers throughout proxy path
- [~] Complete STRIDE review and threat-driven tests
- [~] README results, architecture diagram, detection catalog
- [ ] Three-minute demo recording, blog write-up and measured resume entries
- [ ] Public repository, branch protection and v1.0.0 release

## Optional post-v1 stretch goals

- [ ] OpenAPI enforcement; BOLA object enumeration
- [ ] Shared-Redis multi-instance demonstration
- [ ] Offline Isolation Forest comparison; OPA/Rego policy
- [ ] OpenTelemetry; Helm/Kubernetes; upstream mTLS; JA4
