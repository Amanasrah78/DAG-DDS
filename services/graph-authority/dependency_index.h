#ifndef DAGDDS_DEPENDENCY_INDEX_H
#define DAGDDS_DEPENDENCY_INDEX_H

#include <stdbool.h>
#include <stddef.h>

#include "grant_bundle.h"

#define DAGDDS_DEPENDENCY_MAX_EDGES DAGDDS_GRAPH_MAX_EDGES
#define DAGDDS_DEPENDENCY_MAX_TARGETS DAGDDS_GRANT_MAX_BINDINGS

typedef struct {
    char edge_id[DAGDDS_GRAPH_ID_CAPACITY];
    bool targets[DAGDDS_DEPENDENCY_MAX_TARGETS];
} dagdds_dependency_entry_t;

typedef struct {
    dagdds_dependency_entry_t entries[DAGDDS_DEPENDENCY_MAX_EDGES];
    size_t entry_count;
    size_t target_count;
} dagdds_dependency_index_t;

dagdds_graph_status_t dagdds_dependency_index_build(
    const dagdds_grant_bundle_t *bundle,
    dagdds_dependency_index_t *index);

dagdds_graph_status_t dagdds_dependency_index_affected(
    const dagdds_dependency_index_t *index,
    const char *const revoked_edge_ids[],
    size_t revoked_edge_count,
    bool affected[DAGDDS_DEPENDENCY_MAX_TARGETS]);

#endif
