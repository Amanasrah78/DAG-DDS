#include "authorization_runtime.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct dagdds_authorization_runtime {
    const dagdds_grant_bundle_t *bundle;
    dagdds_dependency_index_t dependency_index;
    dagdds_support_family_t *supports;
    bool active[DAGDDS_GRANT_MAX_BINDINGS];
    char revoked[DAGDDS_GRAPH_MAX_EDGES][DAGDDS_GRAPH_ID_CAPACITY];
    const char *revoked_views[DAGDDS_GRAPH_MAX_EDGES];
    size_t revoked_count;
    uint64_t graph_epoch;
};

static size_t binding_index(const dagdds_grant_bundle_t *bundle,
                            const dagdds_grant_binding_t *binding)
{
    return (size_t)(binding - bundle->bindings);
}

static dagdds_authorization_status_t copy_revocations(
    dagdds_authorization_runtime_t *runtime,
    const char *const revoked_edge_ids[], size_t revoked_edge_count)
{
    size_t index;
    if (revoked_edge_count > DAGDDS_GRAPH_MAX_EDGES ||
        (revoked_edge_count > 0U && revoked_edge_ids == NULL))
        return DAGDDS_AUTHORIZATION_INVALID_ARGUMENT;
    memset(runtime->revoked, 0, sizeof(runtime->revoked));
    memset(runtime->revoked_views, 0, sizeof(runtime->revoked_views));
    for (index = 0U; index < revoked_edge_count; ++index) {
        if (revoked_edge_ids[index] == NULL ||
            revoked_edge_ids[index][0] == '\0' ||
            strlen(revoked_edge_ids[index]) >= DAGDDS_GRAPH_ID_CAPACITY)
            return DAGDDS_AUTHORIZATION_INVALID_ARGUMENT;
        (void)snprintf(runtime->revoked[index],
                       sizeof(runtime->revoked[index]), "%s",
                       revoked_edge_ids[index]);
        runtime->revoked_views[index] = runtime->revoked[index];
    }
    runtime->revoked_count = revoked_edge_count;
    return DAGDDS_AUTHORIZATION_OK;
}

static bool contains_revocation(
    const char *const revoked_edge_ids[], size_t revoked_edge_count,
    const char *edge_id)
{
    size_t index;
    for (index = 0U; index < revoked_edge_count; ++index)
        if (revoked_edge_ids[index] != NULL &&
            strcmp(revoked_edge_ids[index], edge_id) == 0)
            return true;
    return false;
}

dagdds_authorization_status_t dagdds_authorization_runtime_create(
    const dagdds_grant_bundle_t *bundle,
    const char *const revoked_edge_ids[], size_t revoked_edge_count,
    uint64_t graph_epoch, dagdds_authorization_runtime_t **runtime_output)
{
    dagdds_authorization_runtime_t *runtime;
    size_t index;
    if (runtime_output != NULL) *runtime_output = NULL;
    if (bundle == NULL || runtime_output == NULL || graph_epoch == 0U)
        return DAGDDS_AUTHORIZATION_INVALID_ARGUMENT;
    runtime = calloc(1U, sizeof(*runtime));
    if (runtime == NULL) return DAGDDS_AUTHORIZATION_GRAPH_ERROR;
    runtime->supports = calloc(bundle->binding_count,
                               sizeof(*runtime->supports));
    if (runtime->supports == NULL ||
        dagdds_dependency_index_build(bundle, &runtime->dependency_index) !=
            DAGDDS_GRAPH_OK ||
        copy_revocations(runtime, revoked_edge_ids, revoked_edge_count) !=
            DAGDDS_AUTHORIZATION_OK) {
        dagdds_authorization_runtime_free(runtime);
        return DAGDDS_AUTHORIZATION_GRAPH_ERROR;
    }
    runtime->bundle = bundle;
    runtime->graph_epoch = graph_epoch;
    for (index = 0U; index < bundle->binding_count; ++index) {
        if (dagdds_graph_evaluate(
                &bundle->graph, bundle->bindings[index].target_node,
                &runtime->supports[index]) != DAGDDS_GRAPH_OK ||
            dagdds_support_family_is_active(
                &runtime->supports[index], runtime->revoked_views,
                runtime->revoked_count, &runtime->active[index]) !=
                DAGDDS_GRAPH_OK) {
            dagdds_authorization_runtime_free(runtime);
            return DAGDDS_AUTHORIZATION_GRAPH_ERROR;
        }
    }
    *runtime_output = runtime;
    return DAGDDS_AUTHORIZATION_OK;
}

dagdds_authorization_status_t dagdds_authorization_runtime_update(
    dagdds_authorization_runtime_t *runtime,
    const char *const revoked_edge_ids[], size_t revoked_edge_count,
    uint64_t graph_epoch, size_t *recomputed_bindings)
{
    bool affected[DAGDDS_DEPENDENCY_MAX_TARGETS];
    const char *added[DAGDDS_GRAPH_MAX_EDGES];
    size_t added_count = 0U;
    size_t index, recomputed = 0U;
    if (recomputed_bindings != NULL) *recomputed_bindings = 0U;
    if (runtime == NULL || graph_epoch < runtime->graph_epoch ||
        graph_epoch == 0U || revoked_edge_count > DAGDDS_GRAPH_MAX_EDGES ||
        (revoked_edge_count > 0U && revoked_edge_ids == NULL))
        return DAGDDS_AUTHORIZATION_INVALID_ARGUMENT;
    if (graph_epoch == runtime->graph_epoch) {
        if (revoked_edge_count != runtime->revoked_count)
            return DAGDDS_AUTHORIZATION_INVALID_ARGUMENT;
        for (index = 0U; index < runtime->revoked_count; ++index)
            if (!contains_revocation(
                    revoked_edge_ids, revoked_edge_count,
                    runtime->revoked[index]))
                return DAGDDS_AUTHORIZATION_INVALID_ARGUMENT;
        return DAGDDS_AUTHORIZATION_OK;
    }
    if (revoked_edge_count <= runtime->revoked_count ||
        graph_epoch - runtime->graph_epoch !=
            revoked_edge_count - runtime->revoked_count)
        return DAGDDS_AUTHORIZATION_INVALID_ARGUMENT;
    for (index = 0U; index < runtime->revoked_count; ++index)
        if (!contains_revocation(
                revoked_edge_ids, revoked_edge_count,
                runtime->revoked[index]))
            return DAGDDS_AUTHORIZATION_INVALID_ARGUMENT;
    for (index = 0U; index < revoked_edge_count; ++index)
        if (!contains_revocation(
                runtime->revoked_views, runtime->revoked_count,
                revoked_edge_ids[index]))
            added[added_count++] = revoked_edge_ids[index];
    if (added_count != revoked_edge_count - runtime->revoked_count)
        return DAGDDS_AUTHORIZATION_INVALID_ARGUMENT;
    if (dagdds_dependency_index_affected(
            &runtime->dependency_index, added,
            added_count, affected) != DAGDDS_GRAPH_OK ||
        copy_revocations(runtime, revoked_edge_ids, revoked_edge_count) !=
            DAGDDS_AUTHORIZATION_OK)
        return DAGDDS_AUTHORIZATION_GRAPH_ERROR;
    for (index = 0U; index < runtime->bundle->binding_count; ++index) {
        if (!affected[index]) continue;
        if (dagdds_support_family_is_active(
                &runtime->supports[index], runtime->revoked_views,
                runtime->revoked_count, &runtime->active[index]) !=
            DAGDDS_GRAPH_OK)
            return DAGDDS_AUTHORIZATION_GRAPH_ERROR;
        ++recomputed;
    }
    runtime->graph_epoch = graph_epoch;
    if (recomputed_bindings != NULL) *recomputed_bindings = recomputed;
    return DAGDDS_AUTHORIZATION_OK;
}

dagdds_authorization_status_t dagdds_authorization_runtime_evaluate(
    const dagdds_authorization_runtime_t *runtime, const char *asset_id,
    const char *subject, const char *operation,
    dagdds_authorization_evaluation_t *result)
{
    const dagdds_grant_binding_t *binding;
    size_t index;
    if (runtime == NULL || result == NULL)
        return DAGDDS_AUTHORIZATION_INVALID_ARGUMENT;
    binding = dagdds_grant_bundle_resolve(
        runtime->bundle, asset_id, subject, operation);
    if (binding == NULL) {
        memset(result, 0, sizeof(*result));
        return DAGDDS_AUTHORIZATION_UNSUPPORTED_REQUEST;
    }
    index = binding_index(runtime->bundle, binding);
    return dagdds_authorization_result_from_supports(
        asset_id, subject, operation, &runtime->supports[index],
        runtime->revoked_views, runtime->revoked_count,
        runtime->graph_epoch, runtime->active[index], result);
}

void dagdds_authorization_runtime_free(
    dagdds_authorization_runtime_t *runtime)
{
    if (runtime != NULL) {
        free(runtime->supports);
        free(runtime);
    }
}
