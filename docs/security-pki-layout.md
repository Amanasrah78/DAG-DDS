# DAG-DDS DDS Security PKI Layout

## Scope

This PKI protects the baseline DDS communication layer. It is separate from the later DAG-DDS delegation-proof mechanism. Cyclone DDS 11.0.1 uses conventional DDS Security cryptography; post-quantum mechanisms will be evaluated as a separate authorization layer.

## Trust authorities

Two authorities are required:

1. Identity CA: signs DDS participant identity certificates.
2. Permissions CA: signs governance and participant permissions documents.

Both CA private keys remain only on `dagdds-security`. They must never be committed to Git or copied to the gateway.

## DDS participants

| Participant | Certificate subject | Private-key location |
|---|---|---|
| Plant | `CN=dagdds-plant,OU=Plant,O=DAG-DDS,C=JO` | Plant VM only |
| Vendor | `CN=dagdds-vendor,OU=Vendor,O=DAG-DDS,C=JO` | Vendor VM only |
| Security | `CN=dagdds-security,OU=Security,O=DAG-DDS,C=JO` | Security VM only |

A permissions document must use the exact subject from its participant identity certificate.

`dagdds-gateway` is only a controlled router. It receives no DDS participant certificate or private key.

## Authority storage

On `dagdds-security`:

- `/var/lib/dagdds/pki/identity-ca/private`
- `/var/lib/dagdds/pki/identity-ca/certs`
- `/var/lib/dagdds/pki/identity-ca/csr`
- `/var/lib/dagdds/pki/identity-ca/issued`
- `/var/lib/dagdds/pki/permissions-ca/private`
- `/var/lib/dagdds/pki/permissions-ca/certs`
- `/var/lib/dagdds/pki/policies/unsigned`
- `/var/lib/dagdds/pki/policies/signed`

Private directories use mode `0700`; private keys use mode `0600`.

## Participant storage

Each participant uses `/etc/dagdds/security` with:

- `identity/participant-cert.pem`
- `identity/participant-key.pem`
- `trust/identity-ca-cert.pem`
- `trust/permissions-ca-cert.pem`
- `policy/governance.p7s`
- `policy/permissions.p7s`

Participant keys are generated locally. Only certificate-signing requests leave their originating VM.

## Repository policy

Git may contain public CA certificates, policy templates, signed policy documents, certificate profiles, fingerprints, and generation scripts.

Git must not contain CA keys, participant keys, passphrases, tokens, credential archives, or unprotected PKCS#12 files.

The initial secured baseline uses DDS domain ID `0`. Plant communicates with Vendor and Security through explicit policies. Vendor and Security receive no direct cross-domain permission. Final experimental policies will not use wildcard topic grants.
