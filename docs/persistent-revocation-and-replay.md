# Persistent Revocation and Replay Protection

## Security state

Security stores the current graph epoch and revoked grant-edge identifiers in `/var/lib/dagdds/revocation/security.state`. Updates use a separate lock file, require the next consecutive epoch, write a versioned replacement file, call `fsync`, and atomically rename the replacement. A malformed or inaccessible state file causes authorization to fail closed. The event-service test requires an explicit `--revoke-edge` argument; receipt of an audit event alone never selects a grant to revoke.

The authorization service reloads this state for every request. It supplies all revoked edges and the persisted epoch to the bounded AND-OR evaluator. The epoch is included in the provenance commitment and any permit issued from that evaluation.

The current manifest is bound to graph epoch 1. After the test revokes `grant-vendor-control`, the state advances to epoch 2. The control support becomes inactive and the epoch-1 manifest is also stale. Both conditions independently prevent permit issuance. A production recovery requires review and signing of a manifest for the new graph epoch.

## Plant state

Plant persists received revocations in `/var/lib/dagdds/revocation/plant.state`. Permit verification uses this local epoch rather than trusting the epoch carried by an authorization decision. A stale permit therefore fails its graph-epoch binding.

Plant records consumed permit and request identifiers in `/var/lib/dagdds/replay/consumed-permits.state`. The ledger is locked and synchronized before the control acknowledgement is accepted. Reuse of either identifier is rejected, including after the control process restarts. A corrupt or inaccessible ledger causes denial.

State directories use mode `0700` and belong to the `dagdds` service account. Run `scripts/deploy-revocation-state.sh` from the Mac to create them. Tests use explicit files under `/tmp` and remove those files before each run, so experimental state cannot alter production state.

## Validated behavior

The cross-VM suite establishes four relevant observations:

1. A fresh signed permit is verified and consumed exactly once.
2. Repeating the same command request is denied with `permit replay detected`.
3. Security and Plant persist the same revocation at graph epoch 2.
4. A subsequent Vendor control request receives no permit and Plant returns a negative acknowledgement.

## Limits

The explicit implementation limits are 128 revocations and 1,024 consumed permit/request pairs. Exceeding a limit fails closed. The files are suitable for the bounded research prototype, not an unbounded production history. Compaction, authenticated state replication, crash-injection measurements, rollback-resistant storage, and a signed administrative revocation-command interface remain future work.

The permit is bound to the request, asset, subject, operation, manifest, graph
epoch, provenance, participant certificate fingerprint, exact DDS resource-set
digest, audience, domain, partition, and lifetime. The verified permit is also
installed as capability state consumed by the custom DDS AccessControl plugin.
The current running case does not bind the permit to the arbitrary control
payload bytes because Cyclone DDS's endpoint AccessControl SPI does not expose
application sample fields.
