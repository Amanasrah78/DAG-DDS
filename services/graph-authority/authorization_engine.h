#ifndef DAGDDS_AUTHORIZATION_ENGINE_H
#define DAGDDS_AUTHORIZATION_ENGINE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "delegation_graph.h"
#include "grant_bundle.h"

#define DAGDDS_AUTHORIZATION_GRAPH_EPOCH 1U
#define DAGDDS_AUTHORIZATION_DIGEST_LENGTH 64U
#define DAGDDS_AUTHORIZATION_DIGEST_CAPACITY 65U

typedef enum {
    DAGDDS_AUTHORIZATION_OK = 0,
    DAGDDS_AUTHORIZATION_INVALID_ARGUMENT,
    DAGDDS_AUTHORIZATION_UNSUPPORTED_REQUEST,
    DAGDDS_AUTHORIZATION_GRAPH_ERROR,
    DAGDDS_AUTHORIZATION_PROVENANCE_ERROR
} dagdds_authorization_status_t;

typedef struct {
    bool graph_supported;
    size_t minimal_support_count;
    uint64_t graph_epoch;
    dagdds_graph_status_t graph_status;
    char provenance_digest[DAGDDS_AUTHORIZATION_DIGEST_CAPACITY];
} dagdds_authorization_evaluation_t;

dagdds_authorization_status_t dagdds_authorization_evaluate(
    const char *asset_id,
    const char *subject,
    const char *operation,
    const char *const revoked_edge_ids[],
    size_t revoked_edge_count,
    dagdds_authorization_evaluation_t *result);

dagdds_authorization_status_t dagdds_authorization_evaluate_at_epoch(
    const char *asset_id,
    const char *subject,
    const char *operation,
    const char *const revoked_edge_ids[],
    size_t revoked_edge_count,
    uint64_t graph_epoch,
    dagdds_authorization_evaluation_t *result);

dagdds_authorization_status_t dagdds_authorization_evaluate_bundle(
    const dagdds_grant_bundle_t *bundle,
    const char *asset_id,
    const char *subject,
    const char *operation,
    const char *const revoked_edge_ids[],
    size_t revoked_edge_count,
    uint64_t graph_epoch,
    dagdds_authorization_evaluation_t *result);

dagdds_authorization_status_t dagdds_authorization_result_from_supports(
    const char *asset_id,
    const char *subject,
    const char *operation,
    const dagdds_support_family_t *supports,
    const char *const revoked_edge_ids[],
    size_t revoked_edge_count,
    uint64_t graph_epoch,
    bool active,
    dagdds_authorization_evaluation_t *result);

const char *dagdds_authorization_status_string(
    dagdds_authorization_status_t status);

#endif
