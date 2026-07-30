#include "authorization_engine.h"

#include <stdlib.h>
#include <string.h>

#define DAGDDS_ASSET_ID "compressor-7"
#define DAGDDS_DIAGNOSTIC_SUBJECT "dagdds-plant"
#define DAGDDS_CONTROL_SUBJECT "dagdds-vendor"
#define DAGDDS_DIAGNOSTIC_OPERATION "diagnose"
#define DAGDDS_CONTROL_OPERATION "set-speed"

static dagdds_graph_status_t build_running_case_graph(
    dagdds_graph_t *graph)
{
    dagdds_graph_status_t status;
    const char *owner_parent[] = {"owner-root"};
    const char *operator_parent[] = {"operator-delegation"};
    const char *maintenance_parent[] = {"maintenance-delegation"};
    const char *diagnostic_paths[] = {
        "operator-diagnostic",
        "maintenance-diagnostic"
    };
    const char *vendor_parent[] = {"vendor-root"};
    const char *control_approvals[] = {
        "owner-control",
        "vendor-control"
    };

    status = dagdds_graph_add_node(
        graph, DAGDDS_NODE_ROOT_GRANT,
        "owner-root", "grant-owner-root", NULL, 0U);
    if (status != DAGDDS_GRAPH_OK) {
        return status;
    }

    status = dagdds_graph_add_node(
        graph, DAGDDS_NODE_SEQUENTIAL_GRANT,
        "operator-delegation", "grant-owner-operator",
        owner_parent, 1U);
    if (status != DAGDDS_GRAPH_OK) {
        return status;
    }

    status = dagdds_graph_add_node(
        graph, DAGDDS_NODE_SEQUENTIAL_GRANT,
        "operator-diagnostic", "grant-operator-diagnose",
        operator_parent, 1U);
    if (status != DAGDDS_GRAPH_OK) {
        return status;
    }

    status = dagdds_graph_add_node(
        graph, DAGDDS_NODE_SEQUENTIAL_GRANT,
        "maintenance-delegation", "grant-owner-maintenance",
        owner_parent, 1U);
    if (status != DAGDDS_GRAPH_OK) {
        return status;
    }

    status = dagdds_graph_add_node(
        graph, DAGDDS_NODE_SEQUENTIAL_GRANT,
        "maintenance-diagnostic", "grant-maintenance-diagnose",
        maintenance_parent, 1U);
    if (status != DAGDDS_GRAPH_OK) {
        return status;
    }

    status = dagdds_graph_add_node(
        graph, DAGDDS_NODE_OR,
        "diagnostic-target", NULL, diagnostic_paths, 2U);
    if (status != DAGDDS_GRAPH_OK) {
        return status;
    }

    status = dagdds_graph_add_node(
        graph, DAGDDS_NODE_SEQUENTIAL_GRANT,
        "owner-control", "grant-owner-control",
        owner_parent, 1U);
    if (status != DAGDDS_GRAPH_OK) {
        return status;
    }

    status = dagdds_graph_add_node(
        graph, DAGDDS_NODE_ROOT_GRANT,
        "vendor-root", "grant-vendor-root", NULL, 0U);
    if (status != DAGDDS_GRAPH_OK) {
        return status;
    }

    status = dagdds_graph_add_node(
        graph, DAGDDS_NODE_SEQUENTIAL_GRANT,
        "vendor-control", "grant-vendor-control",
        vendor_parent, 1U);
    if (status != DAGDDS_GRAPH_OK) {
        return status;
    }

    return dagdds_graph_add_node(
        graph, DAGDDS_NODE_AND,
        "control-target", NULL, control_approvals, 2U);
}

static const char *resolve_target(const char *asset_id,
                                  const char *subject,
                                  const char *operation)
{
    if (strcmp(asset_id, DAGDDS_ASSET_ID) != 0) {
        return NULL;
    }

    if (strcmp(subject, DAGDDS_DIAGNOSTIC_SUBJECT) == 0 &&
        strcmp(operation, DAGDDS_DIAGNOSTIC_OPERATION) == 0) {
        return "diagnostic-target";
    }

    if (strcmp(subject, DAGDDS_CONTROL_SUBJECT) == 0 &&
        strcmp(operation, DAGDDS_CONTROL_OPERATION) == 0) {
        return "control-target";
    }

    return NULL;
}

dagdds_authorization_status_t dagdds_authorization_evaluate(
    const char *asset_id,
    const char *subject,
    const char *operation,
    const char *const revoked_edge_ids[],
    size_t revoked_edge_count,
    dagdds_authorization_evaluation_t *result)
{
    dagdds_graph_t *graph;
    dagdds_support_family_t *supports;
    dagdds_graph_status_t graph_status;
    const char *target;
    bool active = false;

    if (result != NULL) {
        memset(result, 0, sizeof(*result));
        result->graph_epoch = DAGDDS_AUTHORIZATION_GRAPH_EPOCH;
    }

    if (asset_id == NULL || asset_id[0] == '\0' ||
        subject == NULL || subject[0] == '\0' ||
        operation == NULL || operation[0] == '\0' ||
        result == NULL ||
        (revoked_edge_count > 0U && revoked_edge_ids == NULL)) {
        return DAGDDS_AUTHORIZATION_INVALID_ARGUMENT;
    }

    target = resolve_target(asset_id, subject, operation);

    if (target == NULL) {
        return DAGDDS_AUTHORIZATION_UNSUPPORTED_REQUEST;
    }

    graph = calloc(1U, sizeof(*graph));
    supports = calloc(1U, sizeof(*supports));

    if (graph == NULL || supports == NULL) {
        free(graph);
        free(supports);
        result->graph_status = DAGDDS_GRAPH_LIMIT_EXCEEDED;
        return DAGDDS_AUTHORIZATION_GRAPH_ERROR;
    }

    dagdds_graph_init(graph);
    graph_status = build_running_case_graph(graph);

    if (graph_status == DAGDDS_GRAPH_OK) {
        graph_status =
            dagdds_graph_evaluate(graph, target, supports);
    }

    if (graph_status == DAGDDS_GRAPH_OK) {
        result->minimal_support_count = supports->support_count;
        graph_status = dagdds_support_family_is_active(
            supports,
            revoked_edge_ids,
            revoked_edge_count,
            &active);
    }

    result->graph_status = graph_status;

    if (graph_status == DAGDDS_GRAPH_OK) {
        result->graph_supported = active;
    }

    free(supports);
    free(graph);

    if (graph_status != DAGDDS_GRAPH_OK) {
        return DAGDDS_AUTHORIZATION_GRAPH_ERROR;
    }

    return DAGDDS_AUTHORIZATION_OK;
}

const char *dagdds_authorization_status_string(
    dagdds_authorization_status_t status)
{
    switch (status) {
    case DAGDDS_AUTHORIZATION_OK:
        return "ok";
    case DAGDDS_AUTHORIZATION_INVALID_ARGUMENT:
        return "invalid argument";
    case DAGDDS_AUTHORIZATION_UNSUPPORTED_REQUEST:
        return "unsupported request";
    case DAGDDS_AUTHORIZATION_GRAPH_ERROR:
        return "graph evaluation error";
    default:
        return "unknown authorization status";
    }
}
