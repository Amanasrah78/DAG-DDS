# Runtime Manifest Verifier Integration

## Scope

The Security authorization service now verifies the signed resource manifest after delegation-graph evaluation and before any authorization can become eligible for permit issuance.

The verifier uses OpenSSL CMS directly. It does not invoke the OpenSSL command-line program.

## Verification sequence

For a supported authorization request, the service:

1. evaluates the bounded delegation graph and active revocation set;
2. loads the attached CMS resource manifest;
3. validates the CMS signature against the Manifest CA;
4. requires exactly one signer;
5. compares that signer with the configured Manifest Signer certificate;
6. hashes the verified manifest content with SHA-256;
7. compares the digest with both the request digest and the compiled manifest profile;
8. checks the manifest validity interval;
9. checks graph epoch equality;
10. checks the exact asset, subject, and semantic operation binding.

Any failed condition clears the verifier result and leaves the request denied.

## Compiled profile

The initial implementation compiles the following immutable profile into the verifier:

- manifest digest;
- validity interval;
- graph epoch;
- admitted asset;
- `dagdds-plant` and `diagnose`;
- `dagdds-vendor` and `set-speed`.

The compiled digest binds this profile to the complete canonical manifest, including its domain, partition, topics, directions, keys, source digests, and XTypes identifiers.

Changing the signed manifest requires regenerating the manifest, updating the compiled profile, rebuilding the Security service, and rerunning all positive and negative tests.

## Runtime files

Only `dagdds-security` requires:

- `/etc/dagdds/security/manifest/resource-manifest.p7s`
- `/etc/dagdds/security/manifest/manifest-ca-cert.pem`
- `/etc/dagdds/security/manifest/manifest-signer-cert.pem`

All files are public artifacts owned by `root:root` with mode `0644`. Manifest Authority private keys remain under `/var/lib/dagdds/pki/manifest-authority/private` on `dagdds-security`.

## Current decision boundary

When graph evaluation and manifest verification both succeed, the service records `authorization_ready=true`.

The DDS `AuthorizationDecision` still carries:

- `allowed=false`;
- an empty permit identifier;
- an empty provenance digest.

This is intentional. Permit issuance is not implemented, so the service does not expose a positive authorization that downstream software could mistake for an enforceable permit.

## Current limitation

The runtime verifier recognizes the exact compiled semantic bindings but does not independently parse arbitrary manifest JSON. Trust therefore depends on the reviewed deterministic generator, the compiled profile, the expected content digest, and the CMS signature.

The next phase must issue a signed permit that carries the resolved resource set and provenance commitment. Plant-side validation must reject missing, altered, expired, revoked, or semantically mismatched permits.
