# DAG-DDS

DAG-DDS is a research testbed for revocation-precise authorization over signed AND-OR delegation graphs, enforced in cross-domain Cyclone DDS communication.

## Virtual machines

| VM | Role | Management IP | Private IP |
|---|---|---:|---:|
| `dagdds-base` | Powered-off template | None while isolated | None |
| `dagdds-plant` | Plant and asset-owner domain | `172.16.201.10` | `10.10.10.10` |
| `dagdds-vendor` | Vendor domain | `172.16.201.20` | `10.10.20.10` |
| `dagdds-security` | Security authority and services | `172.16.201.30` | `10.10.30.10` |
| `dagdds-gateway` | Controlled inter-domain router | `172.16.201.40` | `10.10.10.254`, `10.10.20.254`, `10.10.30.254` |

## Network model

The `172.16.201.0/24` VMware NAT network is used only for administration, software updates, and SSH from the Mac.

DDS traffic uses three isolated private networks:

- Plant: `10.10.10.0/24`
- Vendor: `10.10.20.0/24`
- Security: `10.10.30.0/24`

The gateway permits DDS UDP traffic on ports `7400:7609` between Plant and Vendor, and between Plant and Security. Direct Vendor-to-Security forwarding is denied.

Cyclone DDS binds to the private interface, disables multicast, and uses explicit discovery peers.

## Software baseline

- Ubuntu 24.04.4 LTS, AArch64
- Cyclone DDS 11.0.1
- Chrony time synchronization
- SSH public-key authentication
- UFW default-deny filtering

## Repository policy

Private keys, credentials, secrets, packet captures, runtime logs, build outputs, and experimental results are excluded from version control.

Only public certificates, public keys, example configuration, schemas, source code, tests, and reproducible deployment definitions may be committed.

## Current state

The isolated VM and DDS network baseline is validated. Plant, Vendor, and Security participants use RSA-2048 identity credentials, replacement Identity and Permissions CAs, signed governance, and participant-specific permissions. Cyclone DDS Security authentication, encryption, and access control are active.

An authorized `DAGDDS_VibrationTelemetry` exchange from Plant to Vendor passed end-to-end. An unauthorized Vendor publication of the same topic was denied. RSA-3072 rollback archives remain on the participant VMs.

Typed applications now cover every topic in `schemas/resource-map.yaml`, with reproducible cross-domain tests documented in `docs/typed-applications.md`.

A bounded AND-OR delegation graph evaluator is integrated with the Security authorization service. The diagnostic running case produces two inclusion-minimal supports and preserves an independent path after path-specific revocation.

The service verifies a canonical CMS-signed resource manifest against a dedicated Manifest CA and exact Manifest Signer. It checks the request digest, validity interval, graph epoch, asset, subject, and operation. When the delegation graph and manifest both authorize a request, Security produces a deterministic provenance commitment and a short-lived CMS-signed permit artifact.

Permit issuance changes the authorization decision to `allowed=true` only after the signed artifact has been written successfully. The encrypted authorization-decision topic carries the artifact to Plant, which independently verifies its signature, signer, content address, semantic bindings, graph epoch, provenance, and validity interval before accepting a Vendor control command.

Security and Plant now maintain persistent, fail-closed revocation state with monotonic graph epochs. Plant also maintains a synchronized consumed-permit ledger and rejects reuse of either a permit or request identifier after restart. Cross-VM tests demonstrate fresh-permit acceptance, replay rejection, epoch-2 revocation propagation, and denial of control after revoking the Vendor control edge.

The authorization service now consumes an exact-signer-verified CMS grant
bundle rather than constructing the running-case graph internally. It derives
an edge-to-authorization reverse dependency index for incremental revocation
processing. Signed permits additionally bind the participant certificate
fingerprint, exact DDS resource-set digest, audience, domain, and partition.
A Cyclone DDS AccessControl wrapper retains standard governance and permissions
checks and adds fail-closed capability-state admission for protected endpoints.
Plant installs this state atomically only after permit verification and replay
consumption. Remote admission is bound to the participant certificate observed
in the authenticated DDS handshake, not to a caller-supplied subject string.
The Security service retains its verified graph and reverse dependency index;
a live epoch-2 revocation recomputes only the affected control binding.

The experimental evaluation harness now measures incremental versus full graph
recomputation, permit processing, endpoint admission, DDS round-trip latency,
resource consumption, and revocation convergence. The fixed protocol and claim
boundary are documented in `docs/evaluation-protocol.md`.

Concurrent-load campaigns additionally cover secure DDS round trips and permit
verification with 1, 2, 4, 8, and 16 concurrent requesters or workers. The
method, aggregate results, limitations, and reproduction commands are recorded
in `docs/concurrent-load-evaluation.md`.

An open-loop saturation campaign compares the DDS Security baseline with the
custom access-control plugin at 5,000--25,000 offered operations/s. Its
randomized 30-repetition protocol, aggregate results, limitations, and
reproduction commands are recorded in `docs/saturation-evaluation.md`.

The complete evaluated source and all sanitized measurement campaigns are
archived together in the immutable `dagdds-paper-v1.1` GitHub release. Its
layout, checksums, reproduction entry points, and claim boundary are documented
in `docs/reproducibility-artifact.md`.

## Citation and authorship

Use `CITATION.cff` when citing the software. The academic author and affiliation
are recorded in `AUTHORS.md`; software-contribution metadata is recorded in
`CONTRIBUTORS.md` and the Git history. ORCID identifiers remain intentionally
unset until confirmed by the author.
