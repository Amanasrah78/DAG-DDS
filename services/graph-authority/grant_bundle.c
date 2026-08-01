#include "grant_bundle.h"

#include <openssl/bio.h>
#include <openssl/buffer.h>
#include <openssl/cms.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/x509_vfy.h>
#include <openssl/x509v3.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define LINE_CAPACITY 1024U

static bool valid_value(const char *value, size_t capacity)
{
    size_t length;
    if (value == NULL || (length = strlen(value)) == 0U ||
        length >= capacity)
        return false;
    return strchr(value, '|') == NULL && strchr(value, '\n') == NULL &&
           strchr(value, '\r') == NULL;
}

static bool sha256_hex(const void *data, size_t length, char output[65])
{
    static const char hex[] = "0123456789abcdef";
    unsigned char digest[32];
    unsigned int digest_length = 0U;
    size_t index;
    if (EVP_Digest(data, length, digest, &digest_length,
                   EVP_sha256(), NULL) != 1 || digest_length != 32U)
        return false;
    for (index = 0U; index < 32U; ++index) {
        output[index * 2U] = hex[digest[index] >> 4U];
        output[index * 2U + 1U] = hex[digest[index] & 15U];
    }
    output[64] = '\0';
    return true;
}

static size_t split_fields(char *line, char *fields[], size_t capacity)
{
    size_t count = 0U;
    char *cursor = line;
    if (capacity == 0U)
        return 0U;
    fields[count++] = cursor;
    while (*cursor != '\0') {
        if (*cursor == '|') {
            *cursor = '\0';
            if (count >= capacity)
                return capacity + 1U;
            fields[count++] = cursor + 1;
        }
        ++cursor;
    }
    return count;
}

static dagdds_node_type_t parse_node_type(const char *value, bool *valid)
{
    *valid = true;
    if (strcmp(value, "root") == 0) return DAGDDS_NODE_ROOT_GRANT;
    if (strcmp(value, "sequential") == 0)
        return DAGDDS_NODE_SEQUENTIAL_GRANT;
    if (strcmp(value, "or") == 0) return DAGDDS_NODE_OR;
    if (strcmp(value, "and") == 0) return DAGDDS_NODE_AND;
    *valid = false;
    return DAGDDS_NODE_ROOT_GRANT;
}

dagdds_grant_status_t dagdds_grant_bundle_parse(
    const char *payload, size_t payload_length, int64_t current_time,
    dagdds_grant_bundle_t *bundle)
{
    char *copy = NULL;
    char *line;
    char *save = NULL;
    bool header = false, epoch = false, validity = false;
    dagdds_grant_status_t status = DAGDDS_GRANT_FORMAT_ERROR;

    if (payload == NULL || payload_length == 0U || bundle == NULL ||
        current_time < 0 || memchr(payload, '\0', payload_length) != NULL)
        return DAGDDS_GRANT_INVALID_ARGUMENT;
    memset(bundle, 0, sizeof(*bundle));
    copy = malloc(payload_length + 1U);
    if (copy == NULL) return DAGDDS_GRANT_LIMIT_EXCEEDED;
    memcpy(copy, payload, payload_length);
    copy[payload_length] = '\0';

    for (line = strtok_r(copy, "\n", &save); line != NULL;
         line = strtok_r(NULL, "\n", &save)) {
        char *fields[4U + DAGDDS_GRAPH_MAX_PREDECESSORS];
        size_t count;
        if (line[0] == '\0' || line[0] == '#') continue;
        if (!header) {
            if (strcmp(line, "DAGDDS-SIGNED-GRANT-BUNDLE-V1") != 0)
                goto cleanup;
            header = true;
            continue;
        }
        if (strncmp(line, "graph_epoch=", 12U) == 0) {
            char *end = NULL;
            unsigned long long value = strtoull(line + 12U, &end, 10);
            if (epoch || end == line + 12U || *end != '\0' || value == 0U)
                goto cleanup;
            bundle->graph_epoch = (uint64_t)value;
            epoch = true;
            continue;
        }
        if (strncmp(line, "validity|", 9U) == 0) {
            char *end_a = NULL, *end_b = NULL;
            count = split_fields(line, fields, 3U);
            if (validity || count != 3U) goto cleanup;
            bundle->not_before = strtoll(fields[1], &end_a, 10);
            bundle->not_after = strtoll(fields[2], &end_b, 10);
            if (*end_a != '\0' || *end_b != '\0' ||
                bundle->not_before < 0 ||
                bundle->not_after <= bundle->not_before)
                goto cleanup;
            validity = true;
            continue;
        }
        if (strncmp(line, "node|", 5U) == 0) {
            const char *predecessors[DAGDDS_GRAPH_MAX_PREDECESSORS];
            dagdds_node_type_t type;
            dagdds_graph_status_t graph_status;
            bool type_valid;
            size_t predecessor_count, index;
            count = split_fields(line, fields,
                                 4U + DAGDDS_GRAPH_MAX_PREDECESSORS);
            if (count < 4U || count > 4U + DAGDDS_GRAPH_MAX_PREDECESSORS)
                goto cleanup;
            type = parse_node_type(fields[2], &type_valid);
            if (!type_valid) goto cleanup;
            predecessor_count = count - 4U;
            for (index = 0U; index < predecessor_count; ++index)
                predecessors[index] = fields[index + 4U];
            graph_status = dagdds_graph_add_node(
                &bundle->graph, type, fields[1],
                fields[3][0] == '\0' ? NULL : fields[3],
                predecessor_count == 0U ? NULL : predecessors,
                predecessor_count);
            if (graph_status != DAGDDS_GRAPH_OK) {
                status = DAGDDS_GRANT_GRAPH_ERROR;
                goto cleanup;
            }
            continue;
        }
        if (strncmp(line, "binding|", 8U) == 0) {
            dagdds_grant_binding_t *binding;
            size_t existing;
            count = split_fields(line, fields, 5U);
            if (count != 5U ||
                bundle->binding_count >= DAGDDS_GRANT_MAX_BINDINGS ||
                !valid_value(fields[1], DAGDDS_GRANT_VALUE_CAPACITY) ||
                !valid_value(fields[2], DAGDDS_GRANT_VALUE_CAPACITY) ||
                !valid_value(fields[3], DAGDDS_GRANT_VALUE_CAPACITY) ||
                !valid_value(fields[4], DAGDDS_GRAPH_ID_CAPACITY))
                goto cleanup;
            for (existing = 0U; existing < bundle->binding_count;
                 ++existing) {
                if (strcmp(bundle->bindings[existing].asset_id,
                           fields[1]) == 0 &&
                    strcmp(bundle->bindings[existing].subject,
                           fields[2]) == 0 &&
                    strcmp(bundle->bindings[existing].operation,
                           fields[3]) == 0)
                    goto cleanup;
            }
            binding = &bundle->bindings[bundle->binding_count++];
            (void)snprintf(binding->asset_id, sizeof(binding->asset_id),
                           "%s", fields[1]);
            (void)snprintf(binding->subject, sizeof(binding->subject),
                           "%s", fields[2]);
            (void)snprintf(binding->operation, sizeof(binding->operation),
                           "%s", fields[3]);
            (void)snprintf(binding->target_node,
                           sizeof(binding->target_node), "%s", fields[4]);
            continue;
        }
        goto cleanup;
    }
    if (!header || !epoch || !validity || bundle->graph.node_count == 0U ||
        bundle->binding_count == 0U ||
        current_time < bundle->not_before || current_time >= bundle->not_after) {
        status = (header && epoch && validity &&
                  (current_time < bundle->not_before ||
                   current_time >= bundle->not_after))
                     ? DAGDDS_GRANT_TIME_ERROR : DAGDDS_GRANT_FORMAT_ERROR;
        goto cleanup;
    }
    for (size_t index = 0U; index < bundle->graph.node_count; ++index) {
        dagdds_support_family_t supports;
        if (dagdds_graph_evaluate(&bundle->graph,
                bundle->graph.nodes[index].node_id, &supports) !=
            DAGDDS_GRAPH_OK) {
            status = DAGDDS_GRANT_GRAPH_ERROR;
            goto cleanup;
        }
    }
    for (size_t index = 0U; index < bundle->binding_count; ++index) {
        dagdds_support_family_t supports;
        if (dagdds_graph_evaluate(&bundle->graph,
                bundle->bindings[index].target_node, &supports) !=
            DAGDDS_GRAPH_OK) {
            status = DAGDDS_GRANT_GRAPH_ERROR;
            goto cleanup;
        }
    }
    if (!sha256_hex(payload, payload_length, bundle->payload_digest))
        goto cleanup;
    bundle->verified = false;
    status = DAGDDS_GRANT_OK;
cleanup:
    free(copy);
    if (status != DAGDDS_GRANT_OK) memset(bundle, 0, sizeof(*bundle));
    return status;
}

static X509 *load_certificate(const char *path)
{
    BIO *bio = BIO_new_file(path, "rb");
    X509 *certificate = NULL;
    if (bio != NULL) certificate = PEM_read_bio_X509(bio, NULL, NULL, NULL);
    BIO_free(bio);
    return certificate;
}

dagdds_grant_status_t dagdds_grant_bundle_verify_file(
    const char *signed_bundle_path, const char *authority_ca_path,
    const char *expected_signer_path, int64_t current_time,
    dagdds_grant_bundle_t *bundle)
{
    BIO *input = NULL, *verified = NULL;
    CMS_ContentInfo *cms = NULL;
    X509_STORE *store = NULL;
    X509 *expected_signer = NULL;
    STACK_OF(X509) *signers = NULL;
    BUF_MEM *payload = NULL;
    dagdds_grant_status_t status = DAGDDS_GRANT_SIGNATURE_ERROR;
    if (signed_bundle_path == NULL || authority_ca_path == NULL ||
        expected_signer_path == NULL || bundle == NULL || current_time < 0)
        return DAGDDS_GRANT_INVALID_ARGUMENT;
    memset(bundle, 0, sizeof(*bundle));
    input = BIO_new_file(signed_bundle_path, "rb");
    if (input == NULL) return DAGDDS_GRANT_IO_ERROR;
    cms = SMIME_read_CMS(input, NULL);
    store = X509_STORE_new();
    expected_signer = load_certificate(expected_signer_path);
    verified = BIO_new(BIO_s_mem());
    if (cms == NULL || store == NULL || expected_signer == NULL ||
        verified == NULL ||
        X509_STORE_load_locations(store, authority_ca_path, NULL) != 1 ||
        X509_STORE_set_purpose(store, X509_PURPOSE_ANY) != 1 ||
        CMS_verify(cms, NULL, store, NULL, verified, CMS_BINARY) != 1)
        goto cleanup;
    signers = CMS_get0_signers(cms);
    if (signers == NULL || sk_X509_num(signers) != 1 ||
        X509_cmp(sk_X509_value(signers, 0), expected_signer) != 0) {
        status = DAGDDS_GRANT_SIGNER_ERROR;
        goto cleanup;
    }
    BIO_get_mem_ptr(verified, &payload);
    if (payload == NULL || payload->data == NULL) goto cleanup;
    status = dagdds_grant_bundle_parse(payload->data, payload->length,
                                       current_time, bundle);
    if (status == DAGDDS_GRANT_OK) bundle->verified = true;
cleanup:
    sk_X509_free(signers);
    X509_free(expected_signer);
    X509_STORE_free(store);
    CMS_ContentInfo_free(cms);
    BIO_free(verified);
    BIO_free(input);
    return status;
}

const dagdds_grant_binding_t *dagdds_grant_bundle_resolve(
    const dagdds_grant_bundle_t *bundle, const char *asset_id,
    const char *subject, const char *operation)
{
    size_t index;
    if (bundle == NULL || asset_id == NULL || subject == NULL ||
        operation == NULL) return NULL;
    for (index = 0U; index < bundle->binding_count; ++index) {
        const dagdds_grant_binding_t *binding = &bundle->bindings[index];
        if (strcmp(binding->asset_id, asset_id) == 0 &&
            strcmp(binding->subject, subject) == 0 &&
            strcmp(binding->operation, operation) == 0) return binding;
    }
    return NULL;
}

const char *dagdds_grant_status_string(dagdds_grant_status_t status)
{
    switch (status) {
    case DAGDDS_GRANT_OK: return "ok";
    case DAGDDS_GRANT_INVALID_ARGUMENT: return "invalid argument";
    case DAGDDS_GRANT_IO_ERROR: return "I/O error";
    case DAGDDS_GRANT_SIGNATURE_ERROR: return "signature error";
    case DAGDDS_GRANT_SIGNER_ERROR: return "unexpected signer";
    case DAGDDS_GRANT_FORMAT_ERROR: return "format error";
    case DAGDDS_GRANT_TIME_ERROR: return "time validity error";
    case DAGDDS_GRANT_GRAPH_ERROR: return "graph error";
    case DAGDDS_GRANT_LIMIT_EXCEEDED: return "limit exceeded";
    default: return "unknown grant status";
    }
}
