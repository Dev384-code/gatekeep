# Evaluation

No detection or false-positive rates have been measured.

A local load test was run on 2026-12-29 with `go run ./cmd/loadtest -duration 4s`: Go 1.27.3, Windows, 16 logical CPUs, 16 workers, a 430-byte JSON body, three interleaved rounds, no failures. Client, gateway and echo server shared one process, and a demo gateway was running on the same machine.

| Scenario | Requests/s | p50 | p95 | p99 |
|---|---|---|---|---|
| Direct to echo server | 94,963-96,939 | below timer resolution | 1.1 ms | 2.0 ms |
| Gateway, WAF off | 8,294-8,382 | 1.8 ms | 3.3 ms | 4.1-4.2 ms |
| Gateway, WAF on | 7,196-7,311 | 2.1-2.2 ms | 3.6-3.7 ms | 4.6-4.8 ms |

These are closed-loop, saturated results, not latency at a fixed request rate, so they do not establish the blueprint's latency target. Skipping rules whose required substrings are absent reduced one benchmark inspection (about 950 bytes of JSON) from 318 to 27 microseconds.
 Blueprint values are targets only: TPR >=95%, FPR <=1%, p99 added latency <=5 ms at 1,000 req/s, throughput >=2,000 req/s, core coverage >=80%.

Required evaluation: independently labeled attack/benign corpora with hard negatives and provenance, per-category confusion matrices, Coraza/CRS baseline, normalization/scoring ablations, direct vs gateway load tests against a fast echo service, and published machine/tool configuration. Synthetic variations alone must not be presented as independent evidence.
