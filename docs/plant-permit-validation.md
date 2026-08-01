# Plant-Side Permit Validation

## Enforcement flow

Plant treats every Vendor-provided permit identifier as untrusted. After receiving a control command, Plant submits an authorization request for the exact asset, Vendor subject, and requested operation. Security evaluates the delegation graph, verifies the signed resource manifest, issues a short-lived permit, and returns the CMS artifact inside `DAGDDS_AuthorizationDecision`.

The authorization-decision topic is already authenticated, access-controlled, signed, and encrypted by DDS Security. Permit transport therefore does not use the management network or introduce an unauthenticated side channel.

Plant accepts the control command only when all checks succeed:

- CMS decoding and signature verification;
- chain validation against the Manifest CA;
- exact Permit Signer certificate match;
- content-address agreement with the permit identifier;
- request, asset, subject, operation, manifest, graph-epoch, and provenance bindings;
- issue time and expiry validation.
- agreement with the locally persisted graph epoch;
- single consumption of both permit and request identifiers.

Any missing decision, malformed payload, wrong signer, altered claim, expired permit, or local trust failure produces a negative acknowledgement.

## Trust material

Plant stores only public verification material:

- `/etc/dagdds/security/permit/manifest-ca-cert.pem`
- `/etc/dagdds/security/permit/permit-signer-cert.pem`

`scripts/deploy-permit-verifier-trust.sh` installs these public certificates. The Permit Signer private key remains only on Security.

## Persistent enforcement state

Revocation and replay behavior is documented in `docs/persistent-revocation-and-replay.md`. Plant rejects stale-epoch permits and any permit or request identifier already present in its synchronized consumption ledger.

## Current limitations

The permit authorizes the asset, subject, and operation for 300 seconds. It does not yet bind the exact command payload digest. The bounded file-backed ledgers also require later work on compaction, authenticated replication, and rollback-resistant storage.
