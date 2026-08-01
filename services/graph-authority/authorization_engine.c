#include "authorization_engine.h"

#include <openssl/evp.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifndef DAGDDS_GRANT_BUNDLE_SOURCE
#define DAGDDS_GRANT_BUNDLE_SOURCE "config/grants/grant-bundle.txt"
#endif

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

static dagdds_grant_status_t load_reference_bundle(
    dagdds_grant_bundle_t *bundle)
{
    FILE *input = fopen(DAGDDS_GRANT_BUNDLE_SOURCE, "rb");
    char *payload = NULL;
    long length;
    dagdds_grant_status_t status = DAGDDS_GRANT_IO_ERROR;
    if (input == NULL) return status;
    if (fseek(input, 0L, SEEK_END) != 0 ||
        (length = ftell(input)) <= 0L ||
        fseek(input, 0L, SEEK_SET) != 0) goto cleanup;
    payload = malloc((size_t)length);
    if (payload == NULL ||
        fread(payload, 1U, (size_t)length, input) != (size_t)length)
        goto cleanup;
    /* The reference entry point exists for deterministic unit tests. The
       Security service uses dagdds_grant_bundle_verify_file and never this
       unsigned loader. */
    status = dagdds_grant_bundle_parse(
        payload, (size_t)length, INT64_C(1785456000), bundle);
cleanup:
    free(payload);
    fclose(input);
    return status;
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
    dagdds_grant_bundle_t *bundle = calloc(1U, sizeof(*bundle));
    dagdds_authorization_status_t status;
    if (bundle == NULL) return DAGDDS_AUTHORIZATION_GRAPH_ERROR;
    if (load_reference_bundle(bundle) != DAGDDS_GRANT_OK) {
        free(bundle);
        if (result != NULL) memset(result, 0, sizeof(*result));
        return DAGDDS_AUTHORIZATION_GRAPH_ERROR;
    }
    status = dagdds_authorization_evaluate_bundle(
        bundle, asset_id, subject, operation, revoked_edge_ids,
        revoked_edge_count, graph_epoch, result);
    free(bundle);
    return status;
}

dagdds_authorization_status_t dagdds_authorization_evaluate_bundle(
    const dagdds_grant_bundle_t *bundle,
    const char *asset_id, const char *subject, const char *operation,
    const char *const revoked_edge_ids[], size_t revoked_edge_count,
    uint64_t graph_epoch, dagdds_authorization_evaluation_t *result)
{
    dagdds_support_family_t *supports;
    dagdds_graph_status_t graph_status;
    const dagdds_grant_binding_t *binding;
    bool active = false;

    if (result != NULL) {
        memset(result, 0, sizeof(*result));
        result->graph_epoch = graph_epoch;
    }

    if (asset_id == NULL || asset_id[0] == '\0' ||
        subject == NULL || subject[0] == '\0' ||
        operation == NULL || operation[0] == '\0' ||
        result == NULL || bundle == NULL || graph_epoch == 0U ||
        (revoked_edge_count > 0U && revoked_edge_ids == NULL)) {
        return DAGDDS_AUTHORIZATION_INVALID_ARGUMENT;
    }

    binding = dagdds_grant_bundle_resolve(
        bundle, asset_id, subject, operation);
    if (binding == NULL) {
        return DAGDDS_AUTHORIZATION_UNSUPPORTED_REQUEST;
    }

    supports = calloc(1U, sizeof(*supports));
    if (supports == NULL) {
        free(supports);
        result->graph_status = DAGDDS_GRAPH_LIMIT_EXCEEDED;
        return DAGDDS_AUTHORIZATION_GRAPH_ERROR;
    }
    graph_status = dagdds_graph_evaluate(
        &bundle->graph, binding->target_node, supports);

    if (graph_status == DAGDDS_GRAPH_OK) {
        result->minimal_support_count = supports->support_count;
        graph_status = dagdds_support_family_is_active(
            supports,
            revoked_edge_ids,
            revoked_edge_count,
            &active);
    }
    if (graph_status != DAGDDS_GRAPH_OK) {
        result->graph_status = graph_status;
        free(supports);
        return DAGDDS_AUTHORIZATION_GRAPH_ERROR;
    }
    dagdds_authorization_status_t status =
        dagdds_authorization_result_from_supports(
            asset_id, subject, operation, supports,
            revoked_edge_ids, revoked_edge_count, graph_epoch,
            active, result);
    free(supports);
    return status;
}

dagdds_authorization_status_t dagdds_authorization_result_from_supports(
    const char *asset_id, const char *subject, const char *operation,
    const dagdds_support_family_t *supports,
    const char *const revoked_edge_ids[], size_t revoked_edge_count,
    uint64_t graph_epoch, bool active,
    dagdds_authorization_evaluation_t *result)
{
    if (asset_id == NULL || subject == NULL || operation == NULL ||
        supports == NULL || result == NULL || graph_epoch == 0U ||
        (revoked_edge_count > 0U && revoked_edge_ids == NULL))
        return DAGDDS_AUTHORIZATION_INVALID_ARGUMENT;
    memset(result, 0, sizeof(*result));
    result->graph_epoch = graph_epoch;
    result->graph_status = DAGDDS_GRAPH_OK;
    result->graph_supported = active;
    result->minimal_support_count = supports->support_count;
    if (!compute_provenance_digest(
            asset_id, subject, operation, supports, revoked_edge_ids,
            revoked_edge_count, graph_epoch, active,
            result->provenance_digest))
        return DAGDDS_AUTHORIZATION_PROVENANCE_ERROR;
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
