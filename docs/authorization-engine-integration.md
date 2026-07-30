# Authorization Engine Integration

## Current behavior

The Security DDS participant evaluates each authorization request against a fixed graph epoch, currently epoch `1`.

Supported request mappings are exact:

| Asset | Subject | Operation | Graph target |
|---|---|---|---|
| `compressor-7` | `dagdds-plant` | `diagnose` | two alternative diagnostic paths |
| `compressor-7` | `dagdds-vendor` | `set-speed` | owner AND vendor approval |

Unknown assets, subjects, and operations fail closed.

## Running graph

Diagnostic authority has two inclusion-minimal supports:

1. owner root, owner-to-operator delegation, operator diagnostic grant;
2. owner root, owner-to-maintenance delegation, maintenance diagnostic grant.

Revoking one path-specific grant preserves the other path. Revoking both path-specific grants, or the shared owner root, removes diagnostic support.

Control authority requires one support containing both the owner-derived control grant and the vendor-derived control grant. Revoking either branch removes control support.

## Enforcement boundary

Graph support is necessary but not sufficient for final authorization.

The current Security service evaluates and logs graph support, but returns `allowed=false` because the following stages are not yet implemented:

- signed manifest verification;
- exact resource resolution;
- provenance digest generation;
- permit issuance;
- permit enforcement.

Denied decisions carry no permit identifier and no provenance digest. The graph epoch is returned so integration tests can confirm that graph evaluation occurred.

## Trust limitation

The running graph is compiled into the prototype. It does not yet load signed grants, validate issuer signatures, check validity intervals, enforce scope attenuation, or process a persistent revocation registry.
