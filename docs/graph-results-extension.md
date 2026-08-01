# Graph-Centered Evaluation Extension

## Scope

This extension evaluates the claims that distinguish DAG-DDS from retaining one successful proof or invalidating an entire epoch after any revocation. It also separates complete graph validation from evaluation of one target after the graph has passed validation.

The measurements were collected on `dagdds-security` with 200 repetitions per timing configuration. The raw and summarized files are under the ignored result directory `results/20260801T203921Z-graph-extension`.

## Revocation selectivity

The experiment holds 32 cached support families constant. A shared edge is included in 1, 2, 4, 8, 16, or 32 bindings. After revoking that edge, the indexed path queries the reverse dependency index and reevaluates only affected support families. The comparison path scans every cached family with the same activity predicate. Measurement order alternates on every repetition, and each run asserts identical active states.

| Affected bindings | Indexed mean (µs) | Full-scan mean (µs) | Full/indexed |
|---:|---:|---:|---:|
| 1 | 0.259 | 1.038 | 4.01× |
| 2 | 0.249 | 0.925 | 3.71× |
| 4 | 0.325 | 0.938 | 2.89× |
| 8 | 0.396 | 0.977 | 2.47× |
| 16 | 0.673 | 0.965 | 1.43× |
| 32 | 1.073 | 0.976 | 0.91× |

The reverse index is advantageous when revocation is selective. When all bindings are affected, its traversal overhead makes it slightly slower than a full scan. This crossover bounds the superiority claim.

## Availability under path revocation

For 1, 2, 4, 8, and 16 independent alternatives, the benchmark exhaustively enumerates every revoked-path subset. DAG-DDS uses the implemented support-family activity predicate. The single-proof baseline retains the first proof, and the blanket baseline invalidates the epoch after any revocation. A false denial occurs when a model denies while at least one graph support remains active.

For 16 alternatives:

| Revoked paths | DAG-DDS availability | Single-proof availability | Blanket availability |
|---:|---:|---:|---:|
| 1 | 1.000 | 0.938 | 0.000 |
| 4 | 1.000 | 0.750 | 0.000 |
| 8 | 1.000 | 0.500 | 0.000 |
| 12 | 1.000 | 0.250 | 0.000 |
| 15 | 1.000 | 0.063 | 0.000 |
| 16 | 0.000 | 0.000 | 0.000 |

DAG-DDS preserved authorization in every enumerated case until the final support was revoked. The comparison is semantic and does not attribute cryptographic or DDS features to the simplified baselines.

## Topology sensitivity

Validated target evaluation depends on support structure, not node count alone.

| Topology | Nodes | Minimal supports | Mean (µs) | p95 (µs) |
|---|---:|---:|---:|---:|
| 16-edge sequential chain | 16 | 1 | 49.617 | 57.857 |
| 16-way OR | 17 | 16 | 51.530 | 59.019 |
| 16-input AND | 17 | 1 | 84.280 | 95.271 |
| Seven binary OR branches joined by AND | 22 | 128 | 378.335 | 399.126 |

The mixed topology reaches the configured 128-support output bound. Its cost illustrates the output-sensitive limitation of explicit minimal-support retention.

## Validation and target evaluation

The evaluator now provides two explicit operations:

1. `dagdds_graph_validate`, which validates every configured component;
2. `dagdds_graph_evaluate_validated`, which evaluates one target after validation and allocates memo state only for its visited dependency closure.

Grant-bundle parsing now performs complete validation once and then uses the
validated target operation to check configured bindings, instead of repeating
full-graph evaluation for every node and binding.

For a graph containing 128 independent roots, complete validation averaged 3.890 ms. Subsequent evaluation of a target with a one-node ancestor closure averaged 20.307 µs. Full validation still rejects an unrelated malformed component, as checked by the delegation-graph unit test. The target operation has an explicit precondition that validation succeeded.

## Validation evidence

- The delegation graph unit suite passes 11 tests, including validation/evaluation separation.
- AddressSanitizer and UndefinedBehaviorSanitizer pass on the graph unit suite on macOS, with leak detection disabled because it is unsupported on that platform.
- All CTest groups pass on Plant, Vendor, and Security.
- The complete three-VM typed DDS security suite passes after the evaluator change.
