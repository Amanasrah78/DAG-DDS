#ifndef DAGDDS_GRANT_BUNDLE_H
#define DAGDDS_GRANT_BUNDLE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "delegation_graph.h"

#define DAGDDS_GRANT_MAX_BINDINGS 32U
#define DAGDDS_GRANT_VALUE_CAPACITY 128U

typedef enum {
    DAGDDS_GRANT_OK = 0,
    DAGDDS_GRANT_INVALID_ARGUMENT,
    DAGDDS_GRANT_IO_ERROR,
    DAGDDS_GRANT_SIGNATURE_ERROR,
    DAGDDS_GRANT_SIGNER_ERROR,
    DAGDDS_GRANT_FORMAT_ERROR,
    DAGDDS_GRANT_TIME_ERROR,
    DAGDDS_GRANT_GRAPH_ERROR,
    DAGDDS_GRANT_LIMIT_EXCEEDED
} dagdds_grant_status_t;

typedef struct {
    char asset_id[DAGDDS_GRANT_VALUE_CAPACITY];
    char subject[DAGDDS_GRANT_VALUE_CAPACITY];
    char operation[DAGDDS_GRANT_VALUE_CAPACITY];
    char target_node[DAGDDS_GRAPH_ID_CAPACITY];
} dagdds_grant_binding_t;

typedef struct {
    bool verified;
    uint64_t graph_epoch;
    int64_t not_before;
    int64_t not_after;
    dagdds_graph_t graph;
    dagdds_grant_binding_t bindings[DAGDDS_GRANT_MAX_BINDINGS];
    size_t binding_count;
    char payload_digest[65];
} dagdds_grant_bundle_t;

dagdds_grant_status_t dagdds_grant_bundle_parse(
    const char *payload,
    size_t payload_length,
    int64_t current_time,
    dagdds_grant_bundle_t *bundle);

dagdds_grant_status_t dagdds_grant_bundle_verify_file(
    const char *signed_bundle_path,
    const char *authority_ca_path,
    const char *expected_signer_path,
    int64_t current_time,
    dagdds_grant_bundle_t *bundle);

const dagdds_grant_binding_t *dagdds_grant_bundle_resolve(
    const dagdds_grant_bundle_t *bundle,
    const char *asset_id,
    const char *subject,
    const char *operation);

const char *dagdds_grant_status_string(dagdds_grant_status_t status);

#endif
