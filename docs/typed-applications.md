# Typed DAG-DDS applications

## Scope

The typed application layer uses the structures defined in
`schemas/dagdds_types.idl` and the exact domain, partition, topic, and
direction constraints defined in `schemas/resource-map.yaml`.

All participants use DDS domain `0` and partition
`dagdds.asset.compressor-7`.

## Applications

| Executable | VM | DDS behavior |
|---|---|---|
| `dagdds_plant` | Plant | Publishes vibration telemetry |
| `dagdds_vendor` | Vendor | Subscribes to vibration telemetry |
| `dagdds_plant_diagnostic_service` | Plant | Receives diagnostic requests and publishes results |
| `dagdds_vendor_diagnostic_client` | Vendor | Publishes a diagnostic request and receives its result |
| `dagdds_plant_control_service` | Plant | Receives control commands and publishes fail-closed acknowledgements |
| `dagdds_vendor_control_client` | Vendor | Publishes a control command and receives its acknowledgement |
| `dagdds_security` | Security | Receives authorization requests and publishes fail-closed decisions |
| `dagdds_security_event_service` | Security | Receives audit events and publishes test revocation notices |
| `dagdds_plant_event_client` | Plant | Publishes an audit event and receives its revocation notice |

## Build

Cyclone DDS 11.0.1 must be installed and discoverable by CMake.

    cmake \
      -S . \
      -B build \
      -DCMAKE_PREFIX_PATH=/opt/cyclonedds/11.0.1

    cmake --build build --parallel

The build uses Cyclone DDS `idlc_generate` to generate the C type support
from `schemas/dagdds_types.idl`.

## Validation

Run the host-side integration suite from the repository root:

    ./scripts/test-typed-apps.sh

The script performs the following operations:

1. Copies public source files to temporary build directories on Plant,
   Vendor, and Security.
2. Configures and builds all targets on each participant VM.
3. Verifies secure participant creation on each VM.
4. Tests Plant-to-Vendor telemetry delivery.
5. Tests the Vendor-to-Plant diagnostic request and result flow.
6. Tests the Plant-to-Security authorization request and decision flow.
7. Tests the Vendor-to-Plant control command and acknowledgement flow.
8. Tests Plant audit delivery and Security revocation distribution.

The suite succeeds only when every build, participant, and cross-domain
flow exits successfully.

## Fail-closed behavior

The authorization engine, signed manifest evaluation, delegation-graph
verification, and permit verification are not implemented yet.

Until those components exist:

- Security returns `allowed=false` for every authorization request.
- Plant returns `accepted=false` for every control command.
- The event service emits a deterministic test revocation only to validate
  the authorized DDS transport path.

These behaviors prevent the transport scaffolding from granting authority
that has not been established cryptographically and semantically.
