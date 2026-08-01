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
minimal support family. The Security service verifies the grant bundle and
builds this index once at startup. It then retains the support families across
requests. A monotonic revocation update queries only newly revoked edges and
recomputes only the affected bindings. Rewritten sets, removed revocations,
and inconsistent epochs fail closed. Full recomputation remains the reference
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
interposes protected endpoint-creation and remote-endpoint checks. Standard
governance and permissions checks must pass first. For a remote endpoint, the
wrapper hashes the identity certificate carried by Cyclone DDS's authenticated
peer-credential token and associates that fingerprint with the returned
permissions handle. The DAG-DDS check then requires a verified capability
entry matching that fingerprint, domain, partition, direction, topic, graph
epoch, and expiry time. Missing, malformed, stale, or nonmatching state fails
closed.

Plant writes capability state only after independent CMS verification,
semantic binding checks, graph-epoch checks, and persistent replay consumption
all succeed. The write uses a mode-0600 temporary file, `fsync`, and atomic
rename. Revocation processing atomically replaces the state with an empty
policy at the new epoch.

The runtime smoke tests establish both sides of the enforcement decision:

1. a protected endpoint is rejected when capability state is absent;
2. a verified permit installs state and the exact protected control workflow
   is admitted through the wrapper;
3. the Vendor certificate fingerprint observed in the authenticated DDS
   handshake is required by the remote-writer check;
4. substituting the Security fingerprint in the Vendor capability causes the
   authenticated Vendor writer to be rejected;
5. wrong partitions, wrong fingerprints, stale epochs, and expired entries
   are rejected by tests;
6. an ordinary secure participant remains compatible with the wrapper.

The plugin is an endpoint-admission mechanism. DDS Security's AccessControl SPI
does not inspect arbitrary application sample fields. Therefore, an
authorization permit must be verified and installed before the protected
endpoint is created. Experiments must not describe this as per-sample SPI
inspection.

## Reproducible validation

`scripts/test-typed-apps.sh` builds all targets on Plant, Vendor, and Security,
runs all unit tests, and executes the secure typed workflows. It first checks
that the deployed participant certificates match the committed RSA-2048
fingerprint records. It verifies the signed graph at runtime, issues
exact-bound permits, atomically installs a fresh capability, exercises the
custom plugin, rejects participant substitution and replay, and propagates a
revocation to graph epoch 2. The same running Security process reports one
affected binding recomputed and denies the subsequent control authorization.

The result phase must additionally measure incremental update cost against
full recomputation, endpoint-admission latency, permit verification latency,
revocation convergence, memory consumption, and false-accept/false-reject
counts under the adversarial matrix. Performance claims require repeated runs,
reported distributions, confidence intervals, and fixed workload seeds.
