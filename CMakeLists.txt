cmake_minimum_required(VERSION 3.16)

project(dagdds VERSION 0.1.0 LANGUAGES C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

find_package(CycloneDDS REQUIRED)
find_package(OpenSSL REQUIRED)
find_package(Threads REQUIRED)

enable_testing()

include_directories(
  "${CMAKE_CURRENT_SOURCE_DIR}/config/manifest"
)

option(
  DAGDDS_ENABLE_PERMIT_ISSUER_TESTS
  "Run tests that require the Security VM permit-signing key"
  OFF
)

add_library(
  dagdds_revocation_state
  services/revocation/revocation_store.c
  services/revocation/replay_store.c
)
target_include_directories(
  dagdds_revocation_state
  PUBLIC services/revocation
)
target_compile_options(
  dagdds_revocation_state
  PRIVATE -Wall -Wextra -Wpedantic
)

add_executable(dagdds_revocation_store_test tests/revocation_store_test.c)
target_link_libraries(dagdds_revocation_store_test PRIVATE dagdds_revocation_state)
target_compile_options(dagdds_revocation_store_test PRIVATE -Wall -Wextra -Wpedantic)
add_test(NAME revocation_store COMMAND dagdds_revocation_store_test)

add_executable(dagdds_replay_store_test tests/replay_store_test.c)
target_link_libraries(dagdds_replay_store_test PRIVATE dagdds_revocation_state)
target_compile_options(dagdds_replay_store_test PRIVATE -Wall -Wextra -Wpedantic)
add_test(NAME replay_store COMMAND dagdds_replay_store_test)

add_library(
  dagdds_manifest_verifier
  services/manifest/manifest_verifier.c
)
target_include_directories(
  dagdds_manifest_verifier
  PUBLIC services/manifest
)
target_link_libraries(
  dagdds_manifest_verifier
  PUBLIC OpenSSL::Crypto
)
target_compile_options(
  dagdds_manifest_verifier
  PRIVATE -Wall -Wextra -Wpedantic
)

add_executable(
  dagdds_manifest_verifier_test
  tests/manifest_verifier_test.c
)
target_link_libraries(
  dagdds_manifest_verifier_test
  PRIVATE dagdds_manifest_verifier
)
target_compile_options(
  dagdds_manifest_verifier_test
  PRIVATE -Wall -Wextra -Wpedantic
)
add_test(
  NAME manifest_verifier
  COMMAND dagdds_manifest_verifier_test
    "${CMAKE_CURRENT_SOURCE_DIR}/config/manifest/resource-manifest.p7s"
    "${CMAKE_CURRENT_SOURCE_DIR}/config/security/public/manifest-ca-cert.pem"
    "${CMAKE_CURRENT_SOURCE_DIR}/config/security/public/manifest-signer-cert.pem"
    "${CMAKE_CURRENT_SOURCE_DIR}/config/manifest/resource-manifest.json"
)
add_library(
  dagdds_delegation_graph
  services/graph-authority/delegation_graph.c
  services/graph-authority/authorization_engine.c
  services/graph-authority/grant_bundle.c
  services/graph-authority/dependency_index.c
  services/graph-authority/authorization_runtime.c
)
target_include_directories(
  dagdds_delegation_graph
  PUBLIC services/graph-authority
)
target_link_libraries(
  dagdds_delegation_graph
  PUBLIC OpenSSL::Crypto
)
target_compile_options(
  dagdds_delegation_graph
  PRIVATE -Wall -Wextra -Wpedantic
)
target_compile_definitions(
  dagdds_delegation_graph
  PRIVATE
    _POSIX_C_SOURCE=200809L
    DAGDDS_GRANT_BUNDLE_SOURCE="${CMAKE_CURRENT_SOURCE_DIR}/config/grants/grant-bundle.txt"
)

add_executable(
  dagdds_delegation_graph_test
  tests/delegation_graph_test.c
)
target_link_libraries(
  dagdds_delegation_graph_test
  PRIVATE dagdds_delegation_graph
)
target_compile_options(
  dagdds_delegation_graph_test
  PRIVATE -Wall -Wextra -Wpedantic
)
add_test(
  NAME delegation_graph
  COMMAND dagdds_delegation_graph_test
)

add_executable(
  dagdds_authorization_engine_test
  tests/authorization_engine_test.c
)
target_link_libraries(
  dagdds_authorization_engine_test
  PRIVATE dagdds_delegation_graph
)
target_compile_options(
  dagdds_authorization_engine_test
  PRIVATE -Wall -Wextra -Wpedantic
)
add_test(
  NAME authorization_engine
  COMMAND dagdds_authorization_engine_test
)

add_executable(
  dagdds_evaluation_graph_benchmark
  tools/evaluation_graph_benchmark.c
)
target_link_libraries(
  dagdds_evaluation_graph_benchmark
  PRIVATE dagdds_delegation_graph
)
target_compile_options(
  dagdds_evaluation_graph_benchmark
  PRIVATE -Wall -Wextra -Wpedantic
)

add_executable(
  dagdds_grant_bundle_test
  tests/grant_bundle_test.c
)
target_link_libraries(
  dagdds_grant_bundle_test
  PRIVATE dagdds_delegation_graph
)
target_compile_options(
  dagdds_grant_bundle_test
  PRIVATE -Wall -Wextra -Wpedantic
)
add_test(
  NAME grant_bundle
  COMMAND dagdds_grant_bundle_test
    "${CMAKE_CURRENT_SOURCE_DIR}/config/grants/grant-bundle.p7s"
    "${CMAKE_CURRENT_SOURCE_DIR}/config/security/public/manifest-ca-cert.pem"
    "${CMAKE_CURRENT_SOURCE_DIR}/config/security/public/permit-signer-cert.pem"
    "${CMAKE_CURRENT_SOURCE_DIR}/config/security/public/manifest-signer-cert.pem"
)

add_library(
  dagdds_capability_policy
  plugins/access-control/capability_policy.c
)
target_include_directories(
  dagdds_capability_policy
  PUBLIC plugins/access-control
)
target_compile_options(
  dagdds_capability_policy
  PRIVATE -Wall -Wextra -Wpedantic
)
target_compile_definitions(
  dagdds_capability_policy
  PRIVATE _POSIX_C_SOURCE=200809L
)

add_executable(
  dagdds_capability_policy_test
  tests/capability_policy_test.c
)
target_link_libraries(
  dagdds_capability_policy_test
  PRIVATE dagdds_capability_policy
)
target_compile_options(
  dagdds_capability_policy_test
  PRIVATE -Wall -Wextra -Wpedantic
)
target_compile_definitions(
  dagdds_capability_policy_test
  PRIVATE _POSIX_C_SOURCE=200809L
)
add_test(NAME capability_policy COMMAND dagdds_capability_policy_test)

if(UNIX)
  add_library(
    dagdds_access_control MODULE
    plugins/access-control/dagdds_access_control.c
  )
  target_link_libraries(
    dagdds_access_control
    PRIVATE dagdds_capability_policy CycloneDDS::ddsc OpenSSL::Crypto
            Threads::Threads
            ${CMAKE_DL_LIBS}
  )
  target_compile_options(
    dagdds_access_control
    PRIVATE -Wall -Wextra -Wpedantic
  )
  target_compile_definitions(
    dagdds_access_control
    PRIVATE _POSIX_C_SOURCE=200809L
  )
  set_target_properties(
    dagdds_access_control
    PROPERTIES PREFIX "lib" OUTPUT_NAME "dagdds_access_control"
  )
endif()

add_library(
  dagdds_permit_issuer
  services/permit/permit_issuer.c
)
target_include_directories(
  dagdds_permit_issuer
  PUBLIC services/permit
)
target_link_libraries(
  dagdds_permit_issuer
  PUBLIC OpenSSL::Crypto
)
target_compile_options(
  dagdds_permit_issuer
  PRIVATE -Wall -Wextra -Wpedantic
)

add_library(
  dagdds_permit_verifier
  services/permit/permit_verifier.c
)
target_include_directories(
  dagdds_permit_verifier
  PUBLIC services/permit
)
target_link_libraries(
  dagdds_permit_verifier
  PUBLIC OpenSSL::Crypto
)
target_compile_options(
  dagdds_permit_verifier
  PRIVATE -Wall -Wextra -Wpedantic
)

add_executable(
  dagdds_permit_issuer_test
  tests/permit_issuer_test.c
)
target_link_libraries(
  dagdds_permit_issuer_test
  PRIVATE dagdds_permit_issuer dagdds_permit_verifier
)
target_compile_options(
  dagdds_permit_issuer_test
  PRIVATE -Wall -Wextra -Wpedantic
)

if(DAGDDS_ENABLE_PERMIT_ISSUER_TESTS)
  add_test(
    NAME permit_issuer
    COMMAND dagdds_permit_issuer_test
      "/etc/dagdds/security/permit/permit-signer-cert.pem"
      "/etc/dagdds/security/permit/permit-signer-key.pem"
      "/etc/dagdds/security/permit/manifest-ca-cert.pem"
  )
endif()

add_executable(
  dagdds_evaluation_permit_benchmark
  tools/evaluation_permit_benchmark.c
)
target_link_libraries(
  dagdds_evaluation_permit_benchmark
  PRIVATE dagdds_permit_issuer dagdds_permit_verifier
          dagdds_capability_policy
)
target_compile_options(
  dagdds_evaluation_permit_benchmark
  PRIVATE -Wall -Wextra -Wpedantic
)
target_compile_definitions(
  dagdds_evaluation_permit_benchmark
  PRIVATE _POSIX_C_SOURCE=200809L
)

idlc_generate(
  TARGET dagdds_types
  FILES schemas/dagdds_types.idl
  WARNINGS no-implicit-extensibility
)

add_executable(
  dagdds_xtypes_identifiers
  tools/xtypes_identifiers.c
)
target_link_libraries(
  dagdds_xtypes_identifiers
  PRIVATE dagdds_types CycloneDDS::ddsc
)
target_compile_options(
  dagdds_xtypes_identifiers
  PRIVATE -Wall -Wextra -Wpedantic
)

add_executable(
  dagdds_evaluation_dds_benchmark
  tools/evaluation_dds_benchmark.c
)
target_link_libraries(
  dagdds_evaluation_dds_benchmark
  PRIVATE dagdds_types CycloneDDS::ddsc
)
target_compile_options(
  dagdds_evaluation_dds_benchmark
  PRIVATE -Wall -Wextra -Wpedantic
)

add_executable(
  dagdds_evaluation_concurrency_benchmark
  tools/evaluation_concurrency_benchmark.c
)
target_link_libraries(
  dagdds_evaluation_concurrency_benchmark
  PRIVATE dagdds_types CycloneDDS::ddsc Threads::Threads
)
target_compile_options(
  dagdds_evaluation_concurrency_benchmark
  PRIVATE -Wall -Wextra -Wpedantic
)
target_compile_definitions(
  dagdds_evaluation_concurrency_benchmark
  PRIVATE _POSIX_C_SOURCE=200809L
)

add_executable(
  dagdds_evaluation_saturation_benchmark
  tools/evaluation_saturation_benchmark.c
)
target_link_libraries(
  dagdds_evaluation_saturation_benchmark
  PRIVATE dagdds_types CycloneDDS::ddsc Threads::Threads
)
target_compile_options(
  dagdds_evaluation_saturation_benchmark
  PRIVATE -Wall -Wextra -Wpedantic
)
target_compile_definitions(
  dagdds_evaluation_saturation_benchmark
  PRIVATE _POSIX_C_SOURCE=200809L
)

add_executable(
  dagdds_security_participant_smoke
  tests/security_participant_smoke.c
)
target_link_libraries(
  dagdds_security_participant_smoke
  PRIVATE CycloneDDS::ddsc
)

add_executable(
  dagdds_secure_topic_smoke
  tests/secure_topic_smoke.c
)
target_link_libraries(
  dagdds_secure_topic_smoke
  PRIVATE dagdds_types CycloneDDS::ddsc
)

add_executable(
  dagdds_authorization_roundtrip_smoke
  tests/authorization_roundtrip_smoke.c
)
target_link_libraries(
  dagdds_authorization_roundtrip_smoke
  PRIVATE dagdds_types CycloneDDS::ddsc
)

add_executable(
  dagdds_plant
  apps/plant/main.c
)
target_link_libraries(
  dagdds_plant
  PRIVATE dagdds_types CycloneDDS::ddsc
)

add_executable(
  dagdds_vendor
  apps/vendor/main.c
)
target_link_libraries(
  dagdds_vendor
  PRIVATE dagdds_types CycloneDDS::ddsc
)

add_executable(
  dagdds_plant_event_client
  apps/plant/event_client.c
)
target_link_libraries(
  dagdds_plant_event_client
  PRIVATE dagdds_revocation_state dagdds_capability_policy
          dagdds_types CycloneDDS::ddsc
)

add_executable(
  dagdds_security_event_service
  apps/security/event_service.c
)
target_link_libraries(
  dagdds_security_event_service
  PRIVATE dagdds_revocation_state dagdds_types CycloneDDS::ddsc
)

add_executable(
  dagdds_plant_control_service
  apps/plant/control_service.c
)
target_link_libraries(
  dagdds_plant_control_service
  PRIVATE dagdds_permit_verifier dagdds_revocation_state
          dagdds_capability_policy dagdds_types CycloneDDS::ddsc
)

add_executable(
  dagdds_vendor_control_client
  apps/vendor/control_client.c
)
target_link_libraries(
  dagdds_vendor_control_client
  PRIVATE dagdds_types CycloneDDS::ddsc
)

add_executable(
  dagdds_plant_diagnostic_service
  apps/plant/diagnostic_service.c
)
target_link_libraries(
  dagdds_plant_diagnostic_service
  PRIVATE dagdds_types CycloneDDS::ddsc
)

add_executable(
  dagdds_vendor_diagnostic_client
  apps/vendor/diagnostic_client.c
)
target_link_libraries(
  dagdds_vendor_diagnostic_client
  PRIVATE dagdds_types CycloneDDS::ddsc
)

add_executable(
  dagdds_security
  apps/security/main.c
)
target_link_libraries(
  dagdds_security
  PRIVATE
    dagdds_delegation_graph
    dagdds_manifest_verifier
    dagdds_permit_issuer
    dagdds_revocation_state
    dagdds_types
    CycloneDDS::ddsc
)

foreach(target
    dagdds_authorization_roundtrip_smoke
    dagdds_plant
    dagdds_plant_event_client
    dagdds_plant_control_service
    dagdds_plant_diagnostic_service
    dagdds_vendor
    dagdds_vendor_control_client
    dagdds_vendor_diagnostic_client
    dagdds_security
    dagdds_security_event_service
    dagdds_security_participant_smoke
    dagdds_secure_topic_smoke)
  target_compile_options(
    ${target}
    PRIVATE -Wall -Wextra -Wpedantic
  )
endforeach()
