#ifndef DAGDDS_DELEGATION_GRAPH_H
#define DAGDDS_DELEGATION_GRAPH_H

#include <stdbool.h>
#include <stddef.h>

#define DAGDDS_GRAPH_MAX_NODES 128U
#define DAGDDS_GRAPH_MAX_EDGES 128U
#define DAGDDS_GRAPH_MAX_PREDECESSORS 16U
#define DAGDDS_GRAPH_MAX_SUPPORT_EDGES 32U
#define DAGDDS_GRAPH_MAX_SUPPORTS 128U
#define DAGDDS_GRAPH_ID_CAPACITY 64U

typedef enum {
    DAGDDS_GRAPH_OK = 0,
    DAGDDS_GRAPH_INVALID_ARGUMENT,
    DAGDDS_GRAPH_DUPLICATE_ID,
    DAGDDS_GRAPH_NODE_NOT_FOUND,
    DAGDDS_GRAPH_MISSING_PREDECESSOR,
    DAGDDS_GRAPH_CYCLE,
    DAGDDS_GRAPH_LIMIT_EXCEEDED,
    DAGDDS_GRAPH_INVALID_NODE
} dagdds_graph_status_t;

typedef enum {
    DAGDDS_NODE_ROOT_GRANT = 0,
    DAGDDS_NODE_SEQUENTIAL_GRANT,
    DAGDDS_NODE_OR,
    DAGDDS_NODE_AND
} dagdds_node_type_t;

typedef struct {
    size_t edge_count;
    char edges[DAGDDS_GRAPH_MAX_SUPPORT_EDGES][DAGDDS_GRAPH_ID_CAPACITY];
} dagdds_support_t;

typedef struct {
    size_t support_count;
    dagdds_support_t supports[DAGDDS_GRAPH_MAX_SUPPORTS];
} dagdds_support_family_t;

typedef struct {
    char node_id[DAGDDS_GRAPH_ID_CAPACITY];
    dagdds_node_type_t type;
    char edge_id[DAGDDS_GRAPH_ID_CAPACITY];
    size_t predecessor_count;
    char predecessors[DAGDDS_GRAPH_MAX_PREDECESSORS]
                     [DAGDDS_GRAPH_ID_CAPACITY];
} dagdds_graph_node_t;

typedef struct {
    size_t node_count;
    dagdds_graph_node_t nodes[DAGDDS_GRAPH_MAX_NODES];
} dagdds_graph_t;

void dagdds_graph_init(dagdds_graph_t *graph);

dagdds_graph_status_t dagdds_graph_add_node(
    dagdds_graph_t *graph,
    dagdds_node_type_t type,
    const char *node_id,
    const char *edge_id,
    const char *const predecessor_ids[],
    size_t predecessor_count);

dagdds_graph_status_t dagdds_graph_evaluate(
    const dagdds_graph_t *graph,
    const char *target_node_id,
    dagdds_support_family_t *result);

dagdds_graph_status_t dagdds_graph_validate(
    const dagdds_graph_t *graph);

/* The caller must first obtain DAGDDS_GRAPH_OK from dagdds_graph_validate. */
dagdds_graph_status_t dagdds_graph_evaluate_validated(
    const dagdds_graph_t *graph,
    const char *target_node_id,
    dagdds_support_family_t *result);

dagdds_graph_status_t dagdds_support_family_is_active(
    const dagdds_support_family_t *family,
    const char *const revoked_edge_ids[],
    size_t revoked_edge_count,
    bool *active);

const char *dagdds_graph_status_string(dagdds_graph_status_t status);

#endif
