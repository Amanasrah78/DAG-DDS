# Signed Permit Issuance

## Scope

The Security authorization service issues a permit only after the delegation graph and signed resource manifest both authorize the request. The permit is a short-lived, content-addressed CMS artifact.

This phase implements issuance on `dagdds-security`. It does not yet transfer permits to Plant or validate them in the control-command service.

## Provenance commitment

The authorization engine computes a SHA-256 commitment over:

- the asset, subject, and operation;
- graph epoch;
- the deterministically ordered minimal-support family;
- the deterministically ordered revoked-edge set;
- the resulting active or inactive state.

Changing a support, revocation, binding, epoch, or authorization outcome changes the commitment. Reordering the same revoked-edge set does not.

## Permit payload

The attached CMS content is canonical compact JSON containing:

- format and version;
- request identifier;
- asset, subject, and operation;
- signed-manifest digest;
- graph epoch;
- provenance digest;
- issue and expiry times.

The permit lifetime is 300 seconds. The permit identifier is the lowercase SHA-256 digest of the exact JSON payload. Security stores the DER CMS artifact as:

`/var/lib/dagdds/permits/issued/<permit-id>.p7s`

An authorization response is allowed only after that artifact is signed and written successfully. Any graph, manifest, key, signing, or storage failure denies the request.

## Signing authority

The Permit Signer is a dedicated RSA-2048 end-entity certificate issued by the existing Manifest CA. The Manifest CA private key remains encrypted and is used only to certify the signer.

The operational Permit Signer key is intentionally unencrypted so the service can sign without an interactive passphrase. It exists only on `dagdds-security`, is owned by `dagdds`, and uses mode `0600`. This file-based key is acceptable for the research prototype but is not a production key-management design. A production deployment should use a hardware-backed or isolated signing service with explicit service authentication and audit logging.

## Runtime paths

- `/etc/dagdds/security/permit/permit-signer-cert.pem`
- `/etc/dagdds/security/permit/permit-signer-key.pem`
- `/etc/dagdds/security/permit/manifest-ca-cert.pem`
- `/var/lib/dagdds/permits/issued`

Only the public Permit Signer certificate may be committed to Git. The signer private key remains outside the repository.

## Validation

The test suite verifies:

- deterministic and revocation-sensitive provenance commitments;
- claim validation and fail-closed key handling;
- CMS signature and chain validation;
- exact signer identity;
- content-address agreement between payload and permit identifier;
- runtime creation and independent verification of the issued artifact;
- an allowed authorization response containing nonempty permit and provenance identifiers.

The existing Plant control service still rejects the identifier because retrieval and local validation are the next enforcement phase.
