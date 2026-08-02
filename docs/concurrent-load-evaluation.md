# Concurrent-Load Evaluation

## Scope

This experiment tests whether the measured DAG-DDS costs remain stable when
multiple requesters operate concurrently. It supplements the single-requester
microbenchmarks. It does not model Internet-scale traffic or claim a maximum
deployment capacity.

Two campaigns were run on the validated AArch64 virtual-machine testbed:

1. concurrent secure DDS control round trips between Vendor and Plant; and
2. concurrent verification of signed permits on Security.

Both campaigns used 1, 2, 4, 8, and 16 concurrent clients or workers, 30
independent repetitions per level, 20 warm-up operations per worker, and 200
measured operations per worker. The condition order was randomized within each
repetition using fixed seeds. Confidence intervals use the repetition as the
independent experimental unit. Reported p95 values are message-level
percentiles.

## DDS round-trip campaign

The DDS campaign compared the existing security baseline with the custom
access-control plugin enabled. One Plant responder served concurrent Vendor
requesters. Every requester used a distinct command identifier. The benchmark
used reliable delivery and `KEEP_ALL` history so concurrent keyed
acknowledgements were not removed by a depth-one history limit.

The campaign completed all 300 randomized conditions. No condition or measured
operation failed.

| Mode | Clients | Mean RTT (ms) | Message p95 (ms) | Mean throughput (operations/s) | Throughput 95% CI half-width |
|---|---:|---:|---:|---:|---:|
| Baseline | 1 | 2.271 | 3.706 | 441.3 | 10.5 |
| Plugin | 1 | 2.231 | 3.680 | 449.3 | 10.6 |
| Baseline | 2 | 2.191 | 3.486 | 906.0 | 18.9 |
| Plugin | 2 | 2.197 | 3.502 | 905.8 | 19.1 |
| Baseline | 4 | 3.347 | 4.484 | 750.0 | 24.4 |
| Plugin | 4 | 3.308 | 4.555 | 786.0 | 33.2 |
| Baseline | 8 | 5.628 | 25.570 | 858.7 | 22.5 |
| Plugin | 8 | 5.631 | 27.054 | 852.1 | 19.4 |
| Baseline | 16 | 10.738 | 59.525 | 877.3 | 8.2 |
| Plugin | 16 | 10.754 | 58.696 | 882.5 | 8.3 |

The paired plugin-minus-baseline RTT difference at 16 clients was
0.0167 ms with a 95% confidence-interval half-width of 0.0546 ms. The
corresponding throughput difference was 5.1 operations/s with a half-width of
12.0 operations/s. Across the tested levels, the results show no systematic
material plugin penalty. They do not establish statistical equivalence or a
plugin performance improvement.

Throughput reached approximately 850--900 operations/s at the higher
concurrency levels, while tail latency increased substantially at 8 and 16
clients. The lower four-client throughput is reproducible in this dataset but
is nonmonotonic. On the two-vCPU virtual machines, scheduling and batching are
plausible contributors; the experiment does not isolate their individual
effects.

## Permit-verification campaign

The permit campaign ran independent copies of the permit benchmark concurrently
on Security. Each worker verified the same valid signed permit and recorded the
verification phase separately from setup and warm-up.

All 150 randomized conditions passed, producing 186,000 successful measured
verifications and no invalid samples.

| Concurrent workers | Mean verification (ms) | Message p95 (ms) | Run-mean 95% CI half-width (ms) |
|---:|---:|---:|---:|
| 1 | 0.323 | 0.350 | 0.0033 |
| 2 | 0.333 | 0.354 | 0.0033 |
| 4 | 0.438 | 1.147 | 0.0040 |
| 8 | 0.581 | 1.732 | 0.0069 |
| 16 | 0.630 | 2.132 | 0.0057 |

Mean verification time remained below 0.64 ms at 16 concurrent workers. Tail
latency increased after two workers, consistent with CPU contention on the
two-vCPU Security VM.

## Reproduction

Run the DDS campaign with:

```sh
./scripts/run-concurrency-evaluation.sh
```

Run the permit campaign with:

```sh
./scripts/run-permit-concurrency-evaluation.sh
```

Each runner creates a timestamped directory under `results/` containing raw
CSV records, the randomized schedule, execution metadata, and summary tables.
The repository excludes `results/` from version control. A publication artifact
should therefore archive the selected timestamped directories and publish a
SHA-256 checksum separately.

The results reported above were generated in:

- `results/concurrency-20260801T235227Z`
- `results/permit-concurrency-20260802T001804Z`

The two directories are packaged locally as
`results/dagdds-concurrent-load-evaluation-20260802.tar.gz`. Its SHA-256
checksum is
`9769f1a18acb709f07cd49a7b85f310f9f727d8f3aa7468dbe377bf728428f93`.
The archive is intentionally ignored by Git and is suitable for attachment to
the publication release.
