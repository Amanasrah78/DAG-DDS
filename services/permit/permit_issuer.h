#ifndef DAGDDS_PERMIT_ISSUER_H
#define DAGDDS_PERMIT_ISSUER_H

#include <stdbool.h>
#include <stdint.h>

#define DAGDDS_PERMIT_DIGEST_LENGTH 64U
#define DAGDDS_PERMIT_DIGEST_CAPACITY 65U
#define DAGDDS_PERMIT_PATH_CAPACITY 512U
#define DAGDDS_PERMIT_BASE64_CAPACITY 8193U

typedef enum {
    DAGDDS_PERMIT_OK = 0,
    DAGDDS_PERMIT_INVALID_ARGUMENT,
    DAGDDS_PERMIT_INVALID_CLAIM,
    DAGDDS_PERMIT_KEY_ERROR,
    DAGDDS_PERMIT_SIGNING_ERROR,
    DAGDDS_PERMIT_WRITE_ERROR,
    DAGDDS_PERMIT_INTERNAL_ERROR
} dagdds_permit_status_t;

typedef struct {
    const char *request_id;
    const char *asset_id;
    const char *subject;
    const char *operation;
    const char *manifest_digest;
    uint64_t graph_epoch;
    const char *provenance_digest;
    int64_t issued_at;
    int64_t expires_at;
    const char *participant_fingerprint;
    const char *resource_digest;
    const char *audience;
    uint32_t domain_id;
    const char *partition;
} dagdds_permit_claims_t;

typedef struct {
    bool issued;
    char permit_id[DAGDDS_PERMIT_DIGEST_CAPACITY];
    char permit_path[DAGDDS_PERMIT_PATH_CAPACITY];
    char permit_cms_base64[DAGDDS_PERMIT_BASE64_CAPACITY];
    int64_t issued_at;
    int64_t expires_at;
} dagdds_permit_result_t;

dagdds_permit_status_t dagdds_permit_issue(
    const char *output_directory,
    const char *signer_certificate_path,
    const char *signer_private_key_path,
    const char *manifest_ca_path,
    const dagdds_permit_claims_t *claims,
    dagdds_permit_result_t *result);

const char *dagdds_permit_status_string(
    dagdds_permit_status_t status);

#endif
