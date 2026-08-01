#include "authorization_engine.h"

#include <openssl/evp.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define DAGDDS_ASSET_ID "compressor-7"
#define DAGDDS_DIAGNOSTIC_SUBJECT "dagdds-plant"
#define DAGDDS_CONTROL_SUBJECT "dagdds-vendor"
#define DAGDDS_DIAGNOSTIC_OPERATION "diagnose"
#define DAGDDS_CONTROL_OPERATION "set-speed"

static int compare_string_pointers(const void *left,
                                   const void *right)
{
    const char *const *left_string = left;
    const char *const *right_string = right;

    return strcmp(*left_string, *right_string);
}

static bool digest_text(EVP_MD_CTX *context, const char *text)
{
    return EVP_DigestUpdate(context, text, strlen(text)) == 1;
}

static bool digest_hex(const unsigned char *digest,
                       size_t digest_length,
                       char output[DAGDDS_AUTHORIZATION_DIGEST_CAPACITY])
{
    static const char hexadecimal[] = "0123456789abcdef";
    size_t index;

    if (digest_length * 2U != DAGDDS_AUTHORIZATION_DIGEST_LENGTH) {
        return false;
    }

    for (index = 0U; index < digest_length; ++index) {
        output[index * 2U] =
            hexadecimal[(digest[index] >> 4U) & 0x0fU];
        output[index * 2U + 1U] =
            hexadecimal[digest[index] & 0x0fU];
    }

    output[DAGDDS_AUTHORIZATION_DIGEST_LENGTH] = '\0';
    return true;
}

static bool compute_provenance_digest(
    const char *asset_id,
    const char *subject,
    const char *operation,
    const dagdds_support_family_t *supports,
    const char *const revoked_edge_ids[],
    size_t revoked_edge_count,
    uint64_t graph_epoch,
    bool active,
    char output[DAGDDS_AUTHORIZATION_DIGEST_CAPACITY])
{
    EVP_MD_CTX *context = NULL;
    const char **sorted_revocations = NULL;
    unsigned char digest[EVP_MAX_MD_SIZE];
    unsigned int digest_length = 0U;
    char number[32];
    size_t support_index;
    size_t edge_index;
    size_t revoked_index;
    bool valid = false;

    if (revoked_edge_count > 0U) {
        sorted_revocations =
            calloc(revoked_edge_count, sizeof(*sorted_revocations));

        if (sorted_revocations == NULL) {
            return false;
        }

        for (revoked_index = 0U;
             revoked_index < revoked_edge_count;
             ++revoked_index) {
            sorted_revocations[revoked_index] =
                revoked_edge_ids[revoked_index];
        }

        qsort(
            sorted_revocations,
            revoked_edge_count,
            sizeof(*sorted_revocations),
            compare_string_pointers);
    }

    context = EVP_MD_CTX_new();

    if (context == NULL ||
        EVP_DigestInit_ex(context, EVP_sha256(), NULL) != 1 ||
        !digest_text(context, "dagdds-provenance-v1\n") ||
        !digest_text(context, "asset=") ||
        !digest_text(context, asset_id) ||
        !digest_text(context, "\nsubject=") ||
        !digest_text(context, subject) ||
        !digest_text(context, "\noperation=") ||
        !digest_text(context, operation) ||
        !digest_text(context, "\ngraph_epoch=")) {
        goto cleanup;
    }

    (void)snprintf(
        number, sizeof(number), "%llu",
        (unsigned long long)graph_epoch);

    if (!digest_text(context, number) ||
        !digest_text(context, "\n")) {
        goto cleanup;
    }

    for (support_index = 0U;
         support_index < supports->support_count;
         ++support_index) {
        if (!digest_text(context, "support=")) {
            goto cleanup;
        }

        for (edge_index = 0U;
             edge_index < supports->supports[support_index].edge_count;
             ++edge_index) {
            if (edge_index > 0U &&
                !digest_text(context, ",")) {
                goto cleanup;
            }

            if (!digest_text(
                    context,
                    supports->supports[support_index]
                        .edges[edge_index])) {
                goto cleanup;
            }
        }

        if (!digest_text(context, "\n")) {
            goto cleanup;
        }
    }

    for (revoked_index = 0U;
         revoked_index < revoked_edge_count;
         ++revoked_index) {
        if (!digest_text(context, "revoked=") ||
            !digest_text(
                context, sorted_revocations[revoked_index]) ||
            !digest_text(context, "\n")) {
            goto cleanup;
        }
    }

    if (!digest_text(
            context,
            active ? "active=true\n" : "active=false\n") ||
        EVP_DigestFinal_ex(
            context, digest, &digest_length) != 1 ||
        !digest_hex(
            digest, digest_length, output)) {
        goto cleanup;
    }

    valid = true;

cleanup:
    EVP_MD_CTX_free(context);
    free(sorted_revocations);
    return valid;
}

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
    return dagdds_authorization_evaluate_at_epoch(
        asset_id, subject, operation, revoked_edge_ids,
        revoked_edge_count, DAGDDS_AUTHORIZATION_GRAPH_EPOCH, result);
}

dagdds_authorization_status_t dagdds_authorization_evaluate_at_epoch(
    const char *asset_id,
    const char *subject,
    const char *operation,
    const char *const revoked_edge_ids[],
    size_t revoked_edge_count,
    uint64_t graph_epoch,
    dagdds_authorization_evaluation_t *result)
{
    dagdds_graph_t *graph;
    dagdds_support_family_t *supports;
    dagdds_graph_status_t graph_status;
    const char *target;
    bool active = false;

    if (result != NULL) {
        memset(result, 0, sizeof(*result));
        result->graph_epoch = graph_epoch;
    }

    if (asset_id == NULL || asset_id[0] == '\0' ||
        subject == NULL || subject[0] == '\0' ||
        operation == NULL || operation[0] == '\0' ||
        result == NULL || graph_epoch == 0U ||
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

    if (graph_status == DAGDDS_GRAPH_OK &&
        !compute_provenance_digest(
            asset_id,
            subject,
            operation,
            supports,
            revoked_edge_ids,
            revoked_edge_count,
            graph_epoch,
            active,
            result->provenance_digest)) {
        result->graph_status = graph_status;
        free(supports);
        free(graph);
        return DAGDDS_AUTHORIZATION_PROVENANCE_ERROR;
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
    case DAGDDS_AUTHORIZATION_PROVENANCE_ERROR:
        return "provenance commitment error";
    default:
        return "unknown authorization status";
    }
}
