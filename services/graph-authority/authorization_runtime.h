#ifndef DAGDDS_AUTHORIZATION_RUNTIME_H
#define DAGDDS_AUTHORIZATION_RUNTIME_H

#include "authorization_engine.h"
#include "dependency_index.h"

typedef struct dagdds_authorization_runtime dagdds_authorization_runtime_t;

dagdds_authorization_status_t dagdds_authorization_runtime_create(
    const dagdds_grant_bundle_t *bundle,
    const char *const revoked_edge_ids[],
    size_t revoked_edge_count,
    uint64_t graph_epoch,
    dagdds_authorization_runtime_t **runtime);

dagdds_authorization_status_t dagdds_authorization_runtime_update(
    dagdds_authorization_runtime_t *runtime,
    const char *const revoked_edge_ids[],
    size_t revoked_edge_count,
    uint64_t graph_epoch,
    size_t *recomputed_bindings);

dagdds_authorization_status_t dagdds_authorization_runtime_evaluate(
    const dagdds_authorization_runtime_t *runtime,
    const char *asset_id,
    const char *subject,
    const char *operation,
    dagdds_authorization_evaluation_t *result);

void dagdds_authorization_runtime_free(
    dagdds_authorization_runtime_t *runtime);

#endif
