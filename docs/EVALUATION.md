# Evaluation

## Detection accuracy

Measured on 2026-12-30 by replaying recorded requests in-process through the whole gateway at the default threshold of 5. An attack counts as caught, and a normal request as wrongly refused, when the response is anything but 200.

| Set | | Rules at 8a89ed6 | Rules at 0b618bb |
|---|---|---|---|
| Held-back half | Attacks caught | 84.21% | **97.78%** (35,934 of 36,748) |
| Held-back half | Average over the 7 attack types | 62.95% | **96.15%** |
| Held-back half | Normal requests wrongly refused | 4.73% | **0.31%** (33 of 10,783, 54 sites) |
| Independent | Attacks caught | 50.23% | **73.39%** (2,041 of 2,781) |
| Independent | Average over the 4 attack types | 52.40% | **77.58%** |

| Caught at 0b618bb | Held-back half | Independent |
|---|---|---|
| Command injection | 97.58% of 1,238 | 80.33% of 478 |
| Log4Shell | 96.08% of 102 | |
| Shellshock | 94.12% of 34 | |
| SQL injection | 90.39% of 458 | 97.60% of 960 |
| Path traversal | 95.07% of 14,206 | 35.41% of 946 |
| Cross-site scripting | 99.84% of 20,676 | 96.98% of 397 |
| XML external entity | 100% of 34 | |

The blueprint targets (at least 95% caught, at most 1% wrongly refused) are met on the held-back half and **not** met on the independent set.

### Method

The main collection was split in two by a hash of the payload (attacks) or by website (normal requests). Only the tuning half was used to change rules. The rules were committed (0b618bb) before the held-back half and the independent set were run, once, and were not changed afterwards. On the tuning half the final rules caught 97.95% and wrongly refused 0.08%, which is not evidence of accuracy.

### Limits

- Attacks in one collection resemble each other, so the two halves are not truly independent. The independent set is the better guide to unfamiliar attacks.
- Path traversal and cross-site scripting make up 95% of the held-back attacks; use the average over types beside the total. Some types have few examples.
- Most independent path traversal misses are plain file names such as `/var/log/apache/access_log`, with no traversal in them. Refusing those would need a list of sensitive files. Others are base64 or use `2f` without a percent sign.
- Some entries in the independent list are not attacks at all, such as comment lines and `<h1>INJECTX</h1>`. They were left in.
- Normal requests are a sample: 100 of 426 eligible sites and at most 200 requests per file. There are none in the independent set.
- Coraza with the OWASP Core Rule Set has not been run for comparison.
- Having now seen the independent misses, any later rule change needs fresh data for an unbiased result.

### Sources

| Source | Licence | Version | Used for |
|---|---|---|---|
| openappsec/waf-comparison-project | Apache-2.0 | 8ec8263eebba76816601f7c7052f8ffb83e31312 | Main collection; archives pinned by ETag |
| swisskyrepo/PayloadsAllTheThings | MIT | 312b98eca820b031c679500d85619321c10f7bf5 | Independent set |

The data is not in this repository. To repeat the measurement:

```
python scripts/fetch_corpus.py
go run ./cmd/evaluate -set holdout,independent -out data/results.json data/corpus/attacks.jsonl data/corpus/normal.jsonl data/corpus/independent.jsonl
```

`scripts/publish_accuracy.py` writes the figures shown on the dashboard's Accuracy page.

## Speed

A local load test was run on 2026-12-29 with `go run ./cmd/loadtest -duration 4s`: Go 1.27.3, Windows, 16 logical CPUs, 16 workers, a 430-byte JSON body, three interleaved rounds, no failures. Client, gateway and echo server shared one process, and a demo gateway was running on the same machine.

| Scenario | Requests/s | p50 | p95 | p99 |
|---|---|---|---|---|
| Direct to echo server | 94,963-96,939 | below timer resolution | 1.1 ms | 2.0 ms |
| Gateway, WAF off | 8,294-8,382 | 1.8 ms | 3.3 ms | 4.1-4.2 ms |
| Gateway, WAF on | 7,196-7,311 | 2.1-2.2 ms | 3.6-3.7 ms | 4.6-4.8 ms |

These are closed-loop, saturated results, not latency at a fixed request rate, so they do not establish the blueprint's latency target. Skipping rules whose required substrings are absent reduced one benchmark inspection (about 950 bytes of JSON) from 318 to 27 microseconds. The larger rule set of 2026-12-30 takes about 81 microseconds on that benchmark; the load test above predates it.

Blueprint values are targets only: TPR >=95%, FPR <=1%, p99 added latency <=5 ms at 1,000 req/s, throughput >=2,000 req/s, core coverage >=80%.

Still to do: a Coraza/CRS baseline, normalization and scoring ablations, precision/F1 reporting, and fixed-rate load tests.
