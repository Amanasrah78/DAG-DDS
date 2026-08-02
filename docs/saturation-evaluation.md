# Open-Loop Saturation Evaluation

## Purpose

This experiment measures the sustainable secure DDS control-request rate and
tests whether the DAG-DDS access-control plugin materially changes the
saturation point. It supplements the closed-loop concurrent-client experiment,
which measures contention but cannot impose a request rate independently of
response latency.

## Protocol

One Vendor requester sends `DAGDDS_ControlCommand` samples to one Plant
responder. A dedicated requester thread receives
`DAGDDS_ControlAcknowledgement` samples. The sender uses absolute monotonic
deadlines and does not wait for acknowledgements, so the offered load remains
independent of round-trip latency until a reliable DDS write blocks.

The tested offered rates are 5,000, 10,000, 12,500, 15,000, 17,500, 20,000,
22,500, and 25,000 operations/s. Each baseline and plugin condition is repeated
30 times. Conditions are randomized within each repetition using seed
`20260804`. Each condition uses a 2 s warm-up, a 5 s measurement window, and a
5 s drain window. The repetition is the independent experimental unit, and
reported uncertainty is a 95% confidence-interval half-width across runs.

The primary outcomes are delivered throughput during the measurement window
and the fraction of successfully written requests acknowledged by the end of
the drain window. The runner also records scheduling lag, missed send
deadlines, undispatched requests, outstanding requests, write latency, and RTT
quantiles. RTT after saturation is interpreted cautiously because the drain
deadline censors requests that remain queued.

The saturation knee is estimated with a continuous two-segment linear model.
The model searches candidate knees at a resolution no coarser than one two-
hundredth of the tested range. A 2,000-sample bootstrap over repetition IDs
provides a 95% interval for each mode and their paired difference. This fitted
knee is a descriptive estimate for this testbed, not a general Cyclone DDS
capacity limit.

## Reproduction

Run the full campaign with:

```sh
./scripts/run-saturation-evaluation.sh
```

The runner builds the benchmark on Plant and Vendor and creates a timestamped
directory under `results/`. Raw run records, condition order, VM metadata,
logs, summary tables, and the generated SVG figure remain excluded from Git as
experimental output. Regenerate the figure from a completed result directory
with:

```sh
./scripts/plot-saturation.rb results/saturation-TIMESTAMP
```

## Results

All 480 randomized conditions passed. Up to 10,000 operations/s, both modes
tracked offered load with 100% completion and approximately 2.5--2.6 ms mean
run-level p95 RTT. At 12,500 operations/s, both modes still completed 100% of
successfully written requests by the drain deadline. Variability increased at
15,000 operations/s and became substantial above that rate.

| Offered operations/s | Baseline delivered operations/s | Plugin delivered operations/s | Baseline completion (%) | Plugin completion (%) |
|---:|---:|---:|---:|---:|
| 5,000 | 4,998.2 ± 0.2 | 4,998.3 ± 0.2 | 100.0 ± 0.0 | 100.0 ± 0.0 |
| 10,000 | 9,996.4 ± 0.4 | 9,996.5 ± 0.3 | 100.0 ± 0.0 | 100.0 ± 0.0 |
| 12,500 | 12,266.3 ± 468.6 | 12,495.2 ± 0.4 | 100.0 ± 0.0 | 100.0 ± 0.0 |
| 15,000 | 13,481.0 ± 1,467.6 | 14,589.5 ± 828.7 | 96.3 ± 3.6 | 99.2 ± 1.6 |
| 17,500 | 14,927.4 ± 2,024.3 | 12,294.5 ± 2,614.1 | 94.0 ± 5.5 | 85.1 ± 7.6 |
| 20,000 | 12,338.3 ± 3,194.0 | 10,667.9 ± 3,026.9 | 80.3 ± 9.4 | 79.8 ± 8.8 |
| 22,500 | 13,290.2 ± 3,390.2 | 11,524.3 ± 3,030.3 | 80.8 ± 8.8 | 79.4 ± 9.0 |
| 25,000 | 6,010.8 ± 2,169.2 | 11,057.1 ± 3,193.7 | 61.5 ± 7.1 | 82.0 ± 7.1 |

Values are means across 30 runs with 95% confidence-interval half-widths. At
the tested 2,500 operations/s resolution near saturation, 15,000 operations/s
is the highest rate for which mean completion remains at least 95% in both
modes. Thus, the operational transition lies between 15,000 and 17,500
operations/s for this testbed.

The descriptive two-segment fit estimates a baseline knee of 16,900
operations/s (bootstrap 95% interval 14,895--22,200) and a plugin knee of
13,900 operations/s (12,300--15,502.5). The paired plugin-minus-baseline
estimate is -3,000 operations/s (-8,700 to -300). This fitted difference should
not be interpreted as isolated per-sample plugin cost. The plugin performs
capability admission when protected DDS entities are created, while the
post-saturation curves are nonmonotonic and have wide run-level intervals.
The directly observed result is therefore narrower: both modes sustain the
same tested load band through 15,000 operations/s, and neither sustains the next
tested point with 95% mean completion.

The selected result directory is
`results/saturation-20260802T075713Z`. The raw measurement CSV contains 480
records and has SHA-256 digest
`695d91d839fe3536737ef377b5e67228ef920d15b77bfb67d6766d6437955f0d`.
The generated SVG figure digest is
`d0d5323a22a0178069123b003c6c051516d86eee9dd3f92fb823dc41fb4f3a44`.
These files remain outside Git and should be included in the publication
artifact archive. The selected directory is packaged locally as
`results/dagdds-saturation-evaluation-20260802.tar.gz`; its SHA-256 digest is
`92b4afcb894bdb87baacf964b1098f2d6055f8f9a8761c97f72301d5c39f3ed1`.
