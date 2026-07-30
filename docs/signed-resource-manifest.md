# Signed Resource Manifest

## Purpose

The DAG-DDS resource manifest binds a semantic authorization decision to an exact DDS resource set. It prevents a valid delegation result from being reused for a different domain, partition, topic, type, direction, or asset key.

The manifest is independent of DDS governance and permissions. DDS Security controls participant-level access. The manifest constrains application-level authorization within that permitted DDS namespace.

## Canonical source

`scripts/generate-resource-manifest.rb` deterministically generates:

`config/manifest/resource-manifest.json`

The generator consumes:

- `schemas/dagdds_types.idl`
- `schemas/resource-map.yaml`
- `schemas/operation-map.yaml`
- `schemas/xtypes-identifiers.tsv`

The generated JSON contains no insignificant whitespace and ends with one line-feed byte. Array ordering and object-key insertion order are fixed by the generator. The SHA-256 digest therefore identifies the exact manifest bytes.

## Bound fields

Each manifest binds:

- manifest format and version;
- manifest identifier;
- delegation graph epoch;
- validity interval;
- default-deny behavior;
- asset identifier and key field;
- DDS domain and partition;
- semantic subject and operation;
- publish or subscribe direction;
- exact DDS topic name;
- exact IDL type name;
- minimal XTypes identifier;
- complete XTypes identifier;
- admitted asset-key value;
- SHA-256 digests of all generator inputs.

Wildcards are prohibited.

## Initial operations

The initial manifest defines two semantic operations:

- `dagdds-plant` performing `diagnose`;
- `dagdds-vendor` performing `set-speed`.

The diagnostic operation binds the Plant participant to subscribing to `DAGDDS_DiagnosticRequest` and publishing `DAGDDS_DiagnosticResult`.

The control operation binds the Vendor participant to publishing `DAGDDS_ControlCommand` and subscribing to `DAGDDS_ControlAcknowledgement`.

## Signature model

A dedicated Manifest Authority signs the exact canonical JSON bytes using CMS with SHA-256. Its private key remains on `dagdds-security`.

The Manifest Authority is separate from the DDS Identity CA and Permissions CA. This separation prevents identity issuance, DDS policy signing, and semantic resource authorization from sharing one signing authority.

## Verification requirements

A verifier must fail closed unless all conditions hold:

1. the CMS signature and certificate chain are valid;
2. the signer chains to the configured Manifest Authority;
3. the manifest digest matches the request;
4. the current time is within the manifest validity interval;
5. the graph epoch matches the authorization evaluation;
6. the subject, operation, asset, domain, and partition match;
7. every resolved topic, type identifier, direction, and key is exact;
8. the manifest uses default deny and prohibits wildcards;
9. every source digest has the required SHA-256 form;
10. no duplicate or unknown security-relevant field is accepted.

A valid graph proof without a valid manifest remains denied.
