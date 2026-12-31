# Development log

## 2026-10-29

- Read the 24-page blueprint and recorded the complete feature checklist.
- Created the Go proxy/configuration foundation, local/private deployment and SQLi lab fixture.
- Explicitly kept future enforcement and measured results marked pending.
- The initial environment lacked Go and Docker. Downloaded an official portable Go archive into ignored `.tools`, verifying its SHA-256 against official release metadata. Docker remains unavailable.
- Added tests for request body preservation/limits, forwarding spoof protection, error masking, failed configuration reloads and lab SQL injection reproducibility.
- Go tests, Go vet, compilation and both Python tests passed. Local process smoke test passed: readiness, liveness, forwarded product response, request ID, security header and unknown-route 404. No remote CI/Docker/race check has run locally.
- Windows denied binding port 8000. Changed the native lab default to the verified available port 18080; the internal Docker port remains 8000. The smoke test uses dynamic ports to avoid machine-specific reservations.
- Current package coverage is below the 80% target (config 50.0%, proxy 67.4%). The new watcher and readiness paths need additional tests.

## 2026-12-29

- Added route authentication: hashed API keys (scopes, expiry, revocation), RS256/ES256 JWTs through golang-jwt, JWKS caching with rotation and fail-closed staleness, method scopes, and a loopback-only development issuer.
- Added a per-caller rate limit bucket alongside the per-IP one; both are still process-local.
- Refused paths that resolve to a different route, which would otherwise bypass a protected route nested under a public one.
- Go tests, vet, Python tests and the extended smoke test passed on Windows. Coverage: auth 93.8%, config 73.0%, proxy 66.8%. Race tests need cgo, which is unavailable locally; Docker and remote CI remain unrun.
- Corrected README, architecture and threat-model statements that predated the WAF, limiter and dashboard.
- Added dashboard sign-in with roles, CSRF protection and an audit log; runtime WAF policy changes; automatic escalating bans; on-disk events that survive restart; latency metrics; and labeled live demo traffic.
- Closed WAF bypasses: duplicate JSON keys, malformed percent escapes, comments inside or between keywords, fullwidth characters, JSON sent under another content type, compressed bodies, unusual charsets, and multipart fields.
- Go, Python and smoke tests passed; the prefilter was fuzzed for 15 seconds; the dashboard was exercised in headless Chrome at desktop and mobile sizes.
- Rebuilt the dashboard around a live 3D star fort, with new sign-in and sign-up pages, day and night themes, and admin-approved accounts.

## 2026-12-30

- Added a corpus downloader and an evaluation tool, and measured the WAF for the first time. The original rules caught 84% of held-back attacks and wrongly refused 4.7% of normal requests.
- Rewrote the rules using only the tuning half, then measured the held-back half once: 97.8% caught, 0.31% wrongly refused. A separate project's attack list gave 73.4%, below the 95% target.
- Cookies are now inspected one at a time, raw binary bodies may contain null bytes, and queries containing semicolons are inspected and forwarded unchanged instead of refused.
- Fixed the rate limiter refusing every new address once it tracked 10,000. It now drops the entry closest to refilled.
- Added the dashboard's Accuracy page.

## 2026-12-31

- Renamed the project from Bulwark to GateKeep, because another open-source API firewall is called Bulwark. Entries above keep the old name. Metric names, environment variables, the session cookie and the command-line tool (now `gkctl`) changed with it.
- Measured the rules on data collected after they were finished: 89.2% of attacks caught, 1.64% of normal requests wrongly refused. Both miss the targets. Coraza with untuned default rules: 74.1% and 30.2%.
- Moved to Go 1.27.5, which fixes seven standard library vulnerabilities.
- Added alerts, history search, rule editing, known threats (IOCs) and an About page to the dashboard. Its totals now survive restarts.
- Fixed password guesses faster than the system clock being counted as one.
- Chose the MIT licence. Added the public website (`site/`), rewrote the README and brought the other documents up to date.
- Cleared all gosec warnings. One was a real flaw: a failure while closing the alerts file was not reported.
