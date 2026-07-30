#ifndef DAGDDS_MANIFEST_VERIFIER_H
#define DAGDDS_MANIFEST_VERIFIER_H

#include <stdbool.h>
#include <stdint.h>

#define DAGDDS_MANIFEST_SHA256_HEX_LENGTH 64U
#define DAGDDS_MANIFEST_SHA256_CAPACITY 65U

typedef enum {
    DAGDDS_MANIFEST_OK = 0,
    DAGDDS_MANIFEST_INVALID_ARGUMENT,
    DAGDDS_MANIFEST_IO_ERROR,
    DAGDDS_MANIFEST_CMS_INVALID,
    DAGDDS_MANIFEST_SIGNER_MISMATCH,
    DAGDDS_MANIFEST_DIGEST_MISMATCH,
    DAGDDS_MANIFEST_NOT_YET_VALID,
    DAGDDS_MANIFEST_EXPIRED,
    DAGDDS_MANIFEST_EPOCH_MISMATCH,
    DAGDDS_MANIFEST_UNSUPPORTED_BINDING,
    DAGDDS_MANIFEST_INTERNAL_ERROR
} dagdds_manifest_status_t;

typedef struct {
    bool verified;
    uint64_t graph_epoch;
    char manifest_digest[DAGDDS_MANIFEST_SHA256_CAPACITY];
} dagdds_manifest_result_t;

dagdds_manifest_status_t dagdds_manifest_verify_file(
    const char *signed_manifest_path,
    const char *manifest_ca_path,
    const char *expected_signer_path,
    const char *requested_manifest_digest,
    const char *asset_id,
    const char *subject,
    const char *operation,
    uint64_t evaluated_graph_epoch,
    int64_t current_time_epoch,
    dagdds_manifest_result_t *result);

const char *dagdds_manifest_status_string(
    dagdds_manifest_status_t status);

#endif
