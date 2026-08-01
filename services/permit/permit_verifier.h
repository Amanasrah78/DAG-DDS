#ifndef DAGDDS_PERMIT_VERIFIER_H
#define DAGDDS_PERMIT_VERIFIER_H

#include <stdbool.h>
#include <stdint.h>

typedef enum {
    DAGDDS_PERMIT_VERIFY_OK = 0,
    DAGDDS_PERMIT_VERIFY_INVALID_ARGUMENT,
    DAGDDS_PERMIT_VERIFY_ENCODING_ERROR,
    DAGDDS_PERMIT_VERIFY_SIGNATURE_ERROR,
    DAGDDS_PERMIT_VERIFY_SIGNER_ERROR,
    DAGDDS_PERMIT_VERIFY_PAYLOAD_ERROR,
    DAGDDS_PERMIT_VERIFY_BINDING_ERROR,
    DAGDDS_PERMIT_VERIFY_TIME_ERROR
} dagdds_permit_verify_status_t;

typedef struct {
    const char *permit_id;
    const char *request_id;
    const char *asset_id;
    const char *subject;
    const char *operation;
    const char *manifest_digest;
    uint64_t graph_epoch;
    const char *provenance_digest;
    int64_t current_time;
    const char *participant_fingerprint;
    const char *resource_digest;
    const char *audience;
    uint32_t domain_id;
    const char *partition;
} dagdds_permit_expectation_t;

dagdds_permit_verify_status_t dagdds_permit_verify_base64(
    const char *cms_base64,
    const char *manifest_ca_path,
    const char *expected_signer_path,
    const dagdds_permit_expectation_t *expected);

dagdds_permit_verify_status_t dagdds_permit_verify_base64_ex(
    const char *cms_base64,
    const char *manifest_ca_path,
    const char *expected_signer_path,
    const dagdds_permit_expectation_t *expected,
    int64_t *verified_expires_at);

const char *dagdds_permit_verify_status_string(
    dagdds_permit_verify_status_t status);

#endif
