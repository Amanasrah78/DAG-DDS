#include "dependency_index.h"

#include <stdio.h>
#include <string.h>

static size_t find_entry(const dagdds_dependency_index_t *index,
                         const char *edge_id)
{
    size_t entry;
    for (entry = 0U; entry < index->entry_count; ++entry)
        if (strcmp(index->entries[entry].edge_id, edge_id) == 0)
            return entry;
    return DAGDDS_DEPENDENCY_MAX_EDGES;
}

dagdds_graph_status_t dagdds_dependency_index_build(
    const dagdds_grant_bundle_t *bundle,
    dagdds_dependency_index_t *index)
{
    size_t target;
    if (bundle == NULL || index == NULL ||
        bundle->binding_count > DAGDDS_DEPENDENCY_MAX_TARGETS)
        return DAGDDS_GRAPH_INVALID_ARGUMENT;
    memset(index, 0, sizeof(*index));
    index->target_count = bundle->binding_count;
    for (target = 0U; target < bundle->binding_count; ++target) {
        dagdds_support_family_t supports;
        size_t support, edge;
        dagdds_graph_status_t status = dagdds_graph_evaluate(
            &bundle->graph, bundle->bindings[target].target_node,
            &supports);
        if (status != DAGDDS_GRAPH_OK) {
            memset(index, 0, sizeof(*index));
            return status;
        }
        for (support = 0U; support < supports.support_count; ++support) {
            for (edge = 0U;
                 edge < supports.supports[support].edge_count; ++edge) {
                const char *edge_id = supports.supports[support].edges[edge];
                size_t entry = find_entry(index, edge_id);
                if (entry == DAGDDS_DEPENDENCY_MAX_EDGES) {
                    if (index->entry_count >= DAGDDS_DEPENDENCY_MAX_EDGES) {
                        memset(index, 0, sizeof(*index));
                        return DAGDDS_GRAPH_LIMIT_EXCEEDED;
                    }
                    entry = index->entry_count++;
                    (void)snprintf(index->entries[entry].edge_id,
                                   sizeof(index->entries[entry].edge_id),
                                   "%s", edge_id);
                }
                index->entries[entry].targets[target] = true;
            }
        }
    }
    return DAGDDS_GRAPH_OK;
}

dagdds_graph_status_t dagdds_dependency_index_affected(
    const dagdds_dependency_index_t *index,
    const char *const revoked_edge_ids[], size_t revoked_edge_count,
    bool affected[DAGDDS_DEPENDENCY_MAX_TARGETS])
{
    size_t revoked, target;
    if (index == NULL || affected == NULL ||
        index->target_count > DAGDDS_DEPENDENCY_MAX_TARGETS ||
        revoked_edge_count > DAGDDS_DEPENDENCY_MAX_EDGES ||
        (revoked_edge_count > 0U && revoked_edge_ids == NULL))
        return DAGDDS_GRAPH_INVALID_ARGUMENT;
    memset(affected, 0, sizeof(bool) * DAGDDS_DEPENDENCY_MAX_TARGETS);
    for (revoked = 0U; revoked < revoked_edge_count; ++revoked) {
        size_t entry;
        if (revoked_edge_ids[revoked] == NULL ||
            revoked_edge_ids[revoked][0] == '\0')
            return DAGDDS_GRAPH_INVALID_ARGUMENT;
        entry = find_entry(index, revoked_edge_ids[revoked]);
        if (entry == DAGDDS_DEPENDENCY_MAX_EDGES) continue;
        for (target = 0U; target < index->target_count; ++target)
            affected[target] = affected[target] ||
                               index->entries[entry].targets[target];
    }
    return DAGDDS_GRAPH_OK;
}
