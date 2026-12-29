# Evaluation

No detection, false-positive, throughput or latency claims have been measured yet. Blueprint values are targets only: TPR >=95%, FPR <=1%, p99 added latency <=5 ms at 1,000 req/s, throughput >=2,000 req/s, core coverage >=80%.

Required evaluation: independently labeled attack/benign corpora with hard negatives and provenance, per-category confusion matrices, Coraza/CRS baseline, normalization/scoring ablations, direct vs gateway load tests against a fast echo service, and published machine/tool configuration. Synthetic variations alone must not be presented as independent evidence.
