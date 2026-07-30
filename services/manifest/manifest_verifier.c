#include "manifest_verifier.h"

#include <openssl/bio.h>
#include <openssl/buffer.h>
#include <openssl/cms.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/x509_vfy.h>
#include <openssl/x509v3.h>

#include <stddef.h>
#include <string.h>

#define DAGDDS_MANIFEST_EXPECTED_DIGEST \
    "bf408998f88f618fddf4c5b49f6d0c7c5ec4bf7d60b9e1aada25a2bea584af53"
#define DAGDDS_MANIFEST_ASSET_ID "compressor-7"
#define DAGDDS_MANIFEST_GRAPH_EPOCH UINT64_C(1)
#define DAGDDS_MANIFEST_NOT_BEFORE INT64_C(1785369600)
#define DAGDDS_MANIFEST_NOT_AFTER INT64_C(1816905600)

static void reset_result(dagdds_manifest_result_t *result)
{
    if (result != NULL) {
        memset(result, 0, sizeof(*result));
    }
}

static bool valid_text(const char *value)
{
    return value != NULL && value[0] != '\0';
}

static bool valid_digest(const char *value)
{
    size_t index;

    if (value == NULL ||
        strlen(value) != DAGDDS_MANIFEST_SHA256_HEX_LENGTH) {
        return false;
    }

    for (index = 0U;
         index < DAGDDS_MANIFEST_SHA256_HEX_LENGTH;
         ++index) {
        const char character = value[index];

        if (!((character >= '0' && character <= '9') ||
              (character >= 'a' && character <= 'f'))) {
            return false;
        }
    }

    return true;
}

static bool binding_supported(const char *subject,
                              const char *operation)
{
    return
        (strcmp(subject, "dagdds-plant") == 0 &&
         strcmp(operation, "diagnose") == 0) ||
        (strcmp(subject, "dagdds-vendor") == 0 &&
         strcmp(operation, "set-speed") == 0);
}

static X509 *load_certificate(const char *path)
{
    BIO *input = NULL;
    X509 *certificate = NULL;

    input = BIO_new_file(path, "rb");

    if (input != NULL) {
        certificate = PEM_read_bio_X509(
            input, NULL, NULL, NULL);
    }

    BIO_free(input);
    return certificate;
}

static CMS_ContentInfo *load_cms(const char *path)
{
    BIO *input = NULL;
    CMS_ContentInfo *cms = NULL;
    unsigned char *der = NULL;
    const unsigned char *cursor = NULL;
    char *pem_name = NULL;
    long der_length = 0L;

    input = BIO_new_file(path, "rb");

    if (input != NULL &&
        PEM_bytes_read_bio(
            &der,
            &der_length,
            &pem_name,
            "CMS",
            input,
            NULL,
            NULL) == 1 &&
        der != NULL &&
        der_length > 0L) {
        cursor = der;
        cms = d2i_CMS_ContentInfo(
            NULL, &cursor, der_length);

        if (cms != NULL &&
            cursor != der + der_length) {
            CMS_ContentInfo_free(cms);
            cms = NULL;
        }
    }

    OPENSSL_free(pem_name);
    OPENSSL_free(der);
    BIO_free(input);

    return cms;
}

static bool digest_to_hex(const unsigned char *digest,
                          size_t digest_length,
                          char output[DAGDDS_MANIFEST_SHA256_CAPACITY])
{
    static const char hexadecimal[] = "0123456789abcdef";
    size_t index;

    if (digest == NULL || output == NULL ||
        digest_length * 2U !=
            DAGDDS_MANIFEST_SHA256_HEX_LENGTH) {
        return false;
    }

    for (index = 0U; index < digest_length; ++index) {
        output[index * 2U] =
            hexadecimal[(digest[index] >> 4U) & 0x0fU];
        output[index * 2U + 1U] =
            hexadecimal[digest[index] & 0x0fU];
    }

    output[DAGDDS_MANIFEST_SHA256_HEX_LENGTH] = '\0';
    return true;
}

dagdds_manifest_status_t dagdds_manifest_verify_file(
    const char *signed_manifest_path,
    const char *manifest_ca_path,
    const char *expected_signer_path,
    const char *requested_manifest_digest,
    const char *asset_id,
    const char *subject,
    const char *operation,
    uint64_t evaluated_graph_epoch,
    int64_t current_time_epoch,
    dagdds_manifest_result_t *result)
{
    dagdds_manifest_status_t status =
        DAGDDS_MANIFEST_INTERNAL_ERROR;
    CMS_ContentInfo *cms = NULL;
    X509_STORE *store = NULL;
    X509 *expected_signer = NULL;
    STACK_OF(X509) *actual_signers = NULL;
    BIO *verified_content = NULL;
    BUF_MEM *verified_buffer = NULL;
    unsigned char digest[EVP_MAX_MD_SIZE];
    unsigned int digest_length = 0U;
    char digest_hex[DAGDDS_MANIFEST_SHA256_CAPACITY];

    reset_result(result);

    if (!valid_text(signed_manifest_path) ||
        !valid_text(manifest_ca_path) ||
        !valid_text(expected_signer_path) ||
        !valid_digest(requested_manifest_digest) ||
        !valid_text(asset_id) ||
        !valid_text(subject) ||
        !valid_text(operation) ||
        result == NULL ||
        current_time_epoch < 0) {
        return DAGDDS_MANIFEST_INVALID_ARGUMENT;
    }

    if (current_time_epoch < DAGDDS_MANIFEST_NOT_BEFORE) {
        return DAGDDS_MANIFEST_NOT_YET_VALID;
    }

    if (current_time_epoch >= DAGDDS_MANIFEST_NOT_AFTER) {
        return DAGDDS_MANIFEST_EXPIRED;
    }

    if (evaluated_graph_epoch !=
        DAGDDS_MANIFEST_GRAPH_EPOCH) {
        return DAGDDS_MANIFEST_EPOCH_MISMATCH;
    }

    if (strcmp(asset_id, DAGDDS_MANIFEST_ASSET_ID) != 0 ||
        !binding_supported(subject, operation)) {
        return DAGDDS_MANIFEST_UNSUPPORTED_BINDING;
    }

    cms = load_cms(signed_manifest_path);

    if (cms == NULL) {
        status = DAGDDS_MANIFEST_IO_ERROR;
        goto cleanup;
    }

    expected_signer = load_certificate(expected_signer_path);

    if (expected_signer == NULL) {
        status = DAGDDS_MANIFEST_IO_ERROR;
        goto cleanup;
    }

    store = X509_STORE_new();

    if (store == NULL ||
        X509_STORE_load_locations(
            store, manifest_ca_path, NULL) != 1 ||
        X509_STORE_set_purpose(
            store, X509_PURPOSE_ANY) != 1) {
        status = DAGDDS_MANIFEST_IO_ERROR;
        goto cleanup;
    }

    verified_content = BIO_new(BIO_s_mem());

    if (verified_content == NULL) {
        status = DAGDDS_MANIFEST_INTERNAL_ERROR;
        goto cleanup;
    }

    if (CMS_verify(
            cms,
            NULL,
            store,
            NULL,
            verified_content,
            CMS_BINARY) != 1) {
        status = DAGDDS_MANIFEST_CMS_INVALID;
        goto cleanup;
    }

    actual_signers = CMS_get0_signers(cms);

    if (actual_signers == NULL ||
        sk_X509_num(actual_signers) != 1 ||
        X509_cmp(
            sk_X509_value(actual_signers, 0),
            expected_signer) != 0) {
        status = DAGDDS_MANIFEST_SIGNER_MISMATCH;
        goto cleanup;
    }

    BIO_get_mem_ptr(verified_content, &verified_buffer);

    if (verified_buffer == NULL ||
        verified_buffer->data == NULL ||
        EVP_Digest(
            verified_buffer->data,
            verified_buffer->length,
            digest,
            &digest_length,
            EVP_sha256(),
            NULL) != 1 ||
        !digest_to_hex(
            digest,
            digest_length,
            digest_hex)) {
        status = DAGDDS_MANIFEST_INTERNAL_ERROR;
        goto cleanup;
    }

    if (strcmp(digest_hex,
               DAGDDS_MANIFEST_EXPECTED_DIGEST) != 0 ||
        strcmp(digest_hex,
               requested_manifest_digest) != 0) {
        status = DAGDDS_MANIFEST_DIGEST_MISMATCH;
        goto cleanup;
    }

    result->verified = true;
    result->graph_epoch = DAGDDS_MANIFEST_GRAPH_EPOCH;
    memcpy(
        result->manifest_digest,
        digest_hex,
        sizeof(result->manifest_digest));

    status = DAGDDS_MANIFEST_OK;

cleanup:
    sk_X509_free(actual_signers);
    BIO_free(verified_content);
    X509_free(expected_signer);
    X509_STORE_free(store);
    CMS_ContentInfo_free(cms);

    if (status != DAGDDS_MANIFEST_OK) {
        reset_result(result);
    }

    return status;
}

const char *dagdds_manifest_status_string(
    dagdds_manifest_status_t status)
{
    switch (status) {
    case DAGDDS_MANIFEST_OK:
        return "ok";
    case DAGDDS_MANIFEST_INVALID_ARGUMENT:
        return "invalid argument";
    case DAGDDS_MANIFEST_IO_ERROR:
        return "I/O or trust-store error";
    case DAGDDS_MANIFEST_CMS_INVALID:
        return "CMS signature invalid";
    case DAGDDS_MANIFEST_SIGNER_MISMATCH:
        return "manifest signer mismatch";
    case DAGDDS_MANIFEST_DIGEST_MISMATCH:
        return "manifest digest mismatch";
    case DAGDDS_MANIFEST_NOT_YET_VALID:
        return "manifest not yet valid";
    case DAGDDS_MANIFEST_EXPIRED:
        return "manifest expired";
    case DAGDDS_MANIFEST_EPOCH_MISMATCH:
        return "graph epoch mismatch";
    case DAGDDS_MANIFEST_UNSUPPORTED_BINDING:
        return "unsupported manifest binding";
    case DAGDDS_MANIFEST_INTERNAL_ERROR:
        return "internal manifest verification error";
    default:
        return "unknown manifest verification status";
    }
}
