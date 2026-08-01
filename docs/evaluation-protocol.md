# Evaluation Protocol

## Purpose

The evaluation addresses four questions: correctness of graph and manifest decisions, authorization and DDS overhead, bounded graph scalability, and revocation precision and convergence. The protocol separates executable evidence from claims that the current implementation does not support.

## Repetition policy

- DDS baseline and plugin conditions use 30 independent process runs per condition.
- Each DDS run performs 20 warm-up exchanges followed by 200 measured command and acknowledgement exchanges.
- Endpoint-admission latency is measured once per independent DDS process run.
- Permit issuance, verification, and atomic capability installation use 30 repetitions.
- Each graph timing configuration uses 200 repetitions. Availability under
  path revocation exhaustively enumerates every revoked-path subset for up to
  16 independent alternatives.
- End-to-end revocation convergence uses 30 independent runs.

The protocol records every observation. It does not remove outliers. Summaries report the sample count, mean, median, sample standard deviation, 95th percentile, and a two-sided 95% Student-t confidence half-width for the mean.

## Conditions

The baseline condition uses the deployed Cyclone DDS Security configuration, including authenticated participants, signed governance, and participant-specific permissions. The plugin condition adds the DAG-DDS access-control plugin and an installed, authenticated-fingerprint-bound capability state. The same hosts, private networks, topics, partition, and payloads are used in both conditions.

The DDS benchmark is a sequential request-response latency measurement. It is not a saturation-throughput benchmark.

## Measurement definitions

- Graph and permit processing use `CLOCK_MONOTONIC` on `dagdds-security`.
- Graph bundle validation and validated target evaluation are timed
  separately. The latter is invoked only after the complete graph has passed
  validation. Grant-bundle parsing uses this separation when checking its
  configured bindings.
- Topology workloads cover sequential chains, OR alternatives, AND joins,
  and mixed binary-OR/AND products. Results report both topology parameters
  and the number of minimal supports produced.
- Revocation selectivity compares a full scan and a reverse-index scan over
  the same cached support families. Thirty-two bindings are held constant
  while 1, 2, 4, 8, 16, or 32 bindings share the revoked edge. Measurement
  order alternates by repetition, and every run checks that both paths return
  identical active states.
- Availability compares DAG-DDS, a retained single proof, and blanket epoch
  invalidation. For every revocation subset, a false denial means that the
  model denies while at least one independent graph support remains active.
- DDS round-trip and endpoint-admission measurements use `CLOCK_MONOTONIC` on the requester.
- Resource observations use GNU `time` elapsed time, user time, system time, and maximum resident set size.
- Revocation convergence is measured from the Security notice timestamp to completion of durable revocation persistence and local capability invalidation on Plant. This measurement depends on Chrony-synchronized VM realtime clocks and therefore remains sensitive to residual clock offset.

## Reproduction

Run `scripts/run-evaluation.sh` from the repository root while the Plant, Vendor, and Security VMs are reachable through their configured SSH aliases. The script builds the current tree on all three VMs and writes raw CSV observations under a timestamped `results` directory. Run `scripts/summarize-evaluation.rb RESULTS_DIRECTORY` to generate descriptive summary CSV files and the coverage matrix.

## Claim boundary

The current system does not implement scope, context, or delegation-depth attenuation. It does not implement guarded per-instance sample enforcement, because its access-control hook admits DDS endpoints at the domain, partition, direction, and topic level. The plugin also does not independently compare the runtime XTypes TypeIdentifier with the manifest commitment during endpoint admission. These cases must be reported as not evaluated, not as successful defenses.

The evaluation assumes uncompromised manifest and permit signing authorities. Byzantine-authority resilience is outside the implemented trust model.
