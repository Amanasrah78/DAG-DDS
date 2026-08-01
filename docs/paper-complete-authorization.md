# Paper-complete authorization path

This branch closes four gaps between the prototype and the paper's claimed
authorization architecture.

## Signed dynamic delegation graph

`config/grants/grant-bundle.txt` is the canonical graph representation. Its
CMS-signed form is `config/grants/grant-bundle.p7s`. The Security service
verifies the certificate chain and requires the exact authorization signer
certificate before parsing the graph. The parser rejects duplicate IDs,
missing predecessors, cycles, invalid joins, unknown targets, malformed
validity intervals, and configured-limit violations. No authorization result
is produced after a verification or parsing failure.

The graph bundle contains grant nodes, AND and OR joins, request bindings, a
validity interval, and a graph epoch. The authorization engine evaluates this
verified graph object. Its former internal running-case graph is retained only
as an unsigned file loader for deterministic unit tests. The production
Security service never invokes that loader.

## Reverse dependency index

`dependency_index.c` derives an inverted edge-to-binding index from every
minimal support family. A revoked edge identifies only the authorization
bindings whose supports contain that edge. The signed production bundle test
shows that revoking `grant-operator-diagnose` marks the diagnostic binding but
not the independent control binding. Full recomputation remains the reference
oracle for experimental equivalence tests.

## Exact permit binding

Permit version 1 now commits to all earlier claims and to:

- the SHA-256 fingerprint of the authorized DDS participant certificate;
- the SHA-256 digest of the canonical exact DDS resource set;
- the receiving audience;
- DDS domain ID;
- exact partition.

The verifier compares every field. A permit for another participant,
resource set, audience, domain, or partition fails with a binding error even
when its CMS signature is otherwise valid.

## Cyclone DDS AccessControl plugin

`libdagdds_access_control.so` is an external Cyclone DDS 11.0.1 AccessControl
plugin. It initializes the standard `dds_security_ac` implementation and
interposes protected endpoint-creation checks. Standard governance and
permissions checks must pass first. The DAG-DDS check then requires a verified
capability-state entry matching the exact domain, partition, direction, topic,
graph epoch, and expiry time. Missing, malformed, stale, or nonmatching state
fails closed.

The runtime smoke tests establish both sides of the enforcement decision:

1. a protected endpoint is rejected when capability state is absent;
2. the exact endpoint is admitted when a valid matching entry is present;
3. a wrong partition and an expired entry are rejected by unit tests;
4. an ordinary secure participant remains compatible with the wrapper.

The plugin is an endpoint-admission mechanism. DDS Security's AccessControl SPI
does not inspect arbitrary application sample fields. Therefore, an
authorization permit must be verified and installed before the protected
endpoint is created. Experiments must not describe this as per-sample SPI
inspection.

## Reproducible validation

`scripts/test-typed-apps.sh` builds all targets on Plant, Vendor, and Security,
runs all unit tests, and executes the secure typed workflows. It verifies the
signed graph at runtime, issues exact-bound permits, accepts a fresh permit,
rejects replay, propagates a revocation to graph epoch 2, and denies subsequent
control authorization.

The result phase must additionally measure incremental update cost against
full recomputation, endpoint-admission latency, permit verification latency,
revocation convergence, memory consumption, and false-accept/false-reject
counts under the adversarial matrix. Performance claims require repeated runs,
reported distributions, confidence intervals, and fixed workload seeds.
