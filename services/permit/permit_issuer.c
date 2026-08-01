#include "permit_issuer.h"

#include <openssl/bio.h>
#include <openssl/cms.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>

#include <fcntl.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define DAGDDS_PERMIT_PAYLOAD_CAPACITY 2048U

static void reset_result(dagdds_permit_result_t *result)
{
    if (result != NULL) {
        memset(result, 0, sizeof(*result));
    }
}

static bool valid_token(const char *value)
{
    size_t index;

    if (value == NULL || value[0] == '\0') {
        return false;
    }

    for (index = 0U; value[index] != '\0'; ++index) {
        const char character = value[index];

        if (!((character >= 'a' && character <= 'z') ||
              (character >= 'A' && character <= 'Z') ||
              (character >= '0' && character <= '9') ||
              character == '-' ||
              character == '_' ||
              character == '.' ||
              character == ':')) {
            return false;
        }
    }

    return true;
}

static bool valid_digest(const char *value)
{
    size_t index;

    if (value == NULL ||
        strlen(value) != DAGDDS_PERMIT_DIGEST_LENGTH) {
        return false;
    }

    for (index = 0U;
         index < DAGDDS_PERMIT_DIGEST_LENGTH;
         ++index) {
        if (!((value[index] >= '0' && value[index] <= '9') ||
              (value[index] >= 'a' && value[index] <= 'f'))) {
            return false;
        }
    }

    return true;
}

static bool digest_to_hex(
    const unsigned char *digest,
    size_t digest_length,
    char output[DAGDDS_PERMIT_DIGEST_CAPACITY])
{
    static const char hexadecimal[] = "0123456789abcdef";
    size_t index;

    if (digest_length * 2U != DAGDDS_PERMIT_DIGEST_LENGTH) {
        return false;
    }

    for (index = 0U; index < digest_length; ++index) {
        output[index * 2U] =
            hexadecimal[(digest[index] >> 4U) & 0x0fU];
        output[index * 2U + 1U] =
            hexadecimal[digest[index] & 0x0fU];
    }

    output[DAGDDS_PERMIT_DIGEST_LENGTH] = '\0';
    return true;
}

static bool sha256_hex(
    const void *data,
    size_t data_length,
    char output[DAGDDS_PERMIT_DIGEST_CAPACITY])
{
    unsigned char digest[EVP_MAX_MD_SIZE];
    unsigned int digest_length = 0U;

    return EVP_Digest(
               data,
               data_length,
               digest,
               &digest_length,
               EVP_sha256(),
               NULL) == 1 &&
           digest_to_hex(digest, digest_length, output);
}

static X509 *load_certificate(const char *path)
{
    BIO *input = BIO_new_file(path, "rb");
    X509 *certificate = NULL;

    if (input != NULL) {
        certificate =
            PEM_read_bio_X509(input, NULL, NULL, NULL);
    }

    BIO_free(input);
    return certificate;
}

static EVP_PKEY *load_private_key(const char *path)
{
    BIO *input = BIO_new_file(path, "rb");
    EVP_PKEY *key = NULL;

    if (input != NULL) {
        key = PEM_read_bio_PrivateKey(
            input, NULL, NULL, NULL);
    }

    BIO_free(input);
    return key;
}

static bool write_all(int descriptor,
                      const unsigned char *data,
                      size_t length)
{
    size_t offset = 0U;

    while (offset < length) {
        const ssize_t written =
            write(descriptor, data + offset, length - offset);

        if (written <= 0) {
            return false;
        }

        offset += (size_t)written;
    }

    return true;
}

dagdds_permit_status_t dagdds_permit_issue(
    const char *output_directory,
    const char *signer_certificate_path,
    const char *signer_private_key_path,
    const char *manifest_ca_path,
    const dagdds_permit_claims_t *claims,
    dagdds_permit_result_t *result)
{
    dagdds_permit_status_t status =
        DAGDDS_PERMIT_INTERNAL_ERROR;
    X509 *signer = NULL;
    X509 *manifest_ca = NULL;
    EVP_PKEY *signer_key = NULL;
    STACK_OF(X509) *additional_certificates = NULL;
    BIO *payload_input = NULL;
    CMS_ContentInfo *cms = NULL;
    unsigned char *cms_der = NULL;
    unsigned char *cms_cursor = NULL;
    int cms_length;
    int descriptor = -1;
    char payload[DAGDDS_PERMIT_PAYLOAD_CAPACITY];
    int payload_length;
    char permit_id[DAGDDS_PERMIT_DIGEST_CAPACITY];
    char final_path[DAGDDS_PERMIT_PATH_CAPACITY];
    char temporary_path[DAGDDS_PERMIT_PATH_CAPACITY];
    int final_path_length;
    int temporary_path_length;

    reset_result(result);

    if (output_directory == NULL ||
        output_directory[0] == '\0' ||
        signer_certificate_path == NULL ||
        signer_certificate_path[0] == '\0' ||
        signer_private_key_path == NULL ||
        signer_private_key_path[0] == '\0' ||
        manifest_ca_path == NULL ||
        manifest_ca_path[0] == '\0' ||
        claims == NULL ||
        result == NULL) {
        return DAGDDS_PERMIT_INVALID_ARGUMENT;
    }

    if (!valid_token(claims->request_id) ||
        !valid_token(claims->asset_id) ||
        !valid_token(claims->subject) ||
        !valid_token(claims->operation) ||
        !valid_digest(claims->manifest_digest) ||
        claims->graph_epoch == 0U ||
        !valid_digest(claims->provenance_digest) ||
        claims->issued_at < 0 ||
        claims->expires_at <= claims->issued_at ||
        !valid_digest(claims->participant_fingerprint) ||
        !valid_digest(claims->resource_digest) ||
        !valid_token(claims->audience) ||
        !valid_token(claims->partition)) {
        return DAGDDS_PERMIT_INVALID_CLAIM;
    }

    payload_length = snprintf(
        payload,
        sizeof(payload),
        "{\"format\":\"dagdds-authorization-permit\","
        "\"version\":1,"
        "\"request_id\":\"%s\","
        "\"asset_id\":\"%s\","
        "\"subject\":\"%s\","
        "\"operation\":\"%s\","
        "\"manifest_digest\":\"%s\","
        "\"graph_epoch\":%llu,"
        "\"provenance_digest\":\"%s\","
        "\"issued_at\":%lld,"
        "\"expires_at\":%lld,"
        "\"participant_fingerprint\":\"%s\","
        "\"resource_digest\":\"%s\","
        "\"audience\":\"%s\","
        "\"domain_id\":%u,"
        "\"partition\":\"%s\"}\n",
        claims->request_id,
        claims->asset_id,
        claims->subject,
        claims->operation,
        claims->manifest_digest,
        (unsigned long long)claims->graph_epoch,
        claims->provenance_digest,
        (long long)claims->issued_at,
        (long long)claims->expires_at,
        claims->participant_fingerprint,
        claims->resource_digest,
        claims->audience,
        claims->domain_id,
        claims->partition);

    if (payload_length < 0 ||
        (size_t)payload_length >= sizeof(payload) ||
        !sha256_hex(
            payload, (size_t)payload_length, permit_id)) {
        return DAGDDS_PERMIT_INTERNAL_ERROR;
    }

    final_path_length = snprintf(
        final_path,
        sizeof(final_path),
        "%s/%s.p7s",
        output_directory,
        permit_id);
    temporary_path_length = snprintf(
        temporary_path,
        sizeof(temporary_path),
        "%s/.%s.tmp.%ld",
        output_directory,
        permit_id,
        (long)getpid());

    if (final_path_length < 0 ||
        (size_t)final_path_length >= sizeof(final_path) ||
        temporary_path_length < 0 ||
        (size_t)temporary_path_length >= sizeof(temporary_path)) {
        return DAGDDS_PERMIT_INVALID_ARGUMENT;
    }

    signer = load_certificate(signer_certificate_path);
    manifest_ca = load_certificate(manifest_ca_path);
    signer_key = load_private_key(signer_private_key_path);

    if (signer == NULL ||
        manifest_ca == NULL ||
        signer_key == NULL ||
        X509_check_private_key(signer, signer_key) != 1) {
        status = DAGDDS_PERMIT_KEY_ERROR;
        goto cleanup;
    }

    additional_certificates = sk_X509_new_null();

    if (additional_certificates == NULL ||
        sk_X509_push(
            additional_certificates, manifest_ca) == 0) {
        status = DAGDDS_PERMIT_INTERNAL_ERROR;
        goto cleanup;
    }

    payload_input = BIO_new_mem_buf(
        payload, payload_length);

    if (payload_input == NULL) {
        status = DAGDDS_PERMIT_INTERNAL_ERROR;
        goto cleanup;
    }

    cms = CMS_sign(
        signer,
        signer_key,
        additional_certificates,
        payload_input,
        CMS_BINARY);

    if (cms == NULL) {
        status = DAGDDS_PERMIT_SIGNING_ERROR;
        goto cleanup;
    }

    cms_length = i2d_CMS_ContentInfo(cms, NULL);

    if (cms_length <= 0) {
        status = DAGDDS_PERMIT_SIGNING_ERROR;
        goto cleanup;
    }

    cms_der = OPENSSL_malloc((size_t)cms_length);

    if (cms_der == NULL) {
        status = DAGDDS_PERMIT_INTERNAL_ERROR;
        goto cleanup;
    }

    cms_cursor = cms_der;

    if (i2d_CMS_ContentInfo(cms, &cms_cursor) != cms_length) {
        status = DAGDDS_PERMIT_SIGNING_ERROR;
        goto cleanup;
    }

    if (4U * (((size_t)cms_length + 2U) / 3U) + 1U >
            sizeof(result->permit_cms_base64) ||
        EVP_EncodeBlock(
            (unsigned char *)result->permit_cms_base64,
            cms_der,
            cms_length) <= 0) {
        status = DAGDDS_PERMIT_INTERNAL_ERROR;
        goto cleanup;
    }

    descriptor = open(
        temporary_path,
        O_WRONLY | O_CREAT | O_EXCL,
        S_IRUSR | S_IWUSR);

    if (descriptor < 0 ||
        !write_all(
            descriptor, cms_der, (size_t)cms_length) ||
        fsync(descriptor) != 0 ||
        close(descriptor) != 0) {
        status = DAGDDS_PERMIT_WRITE_ERROR;
        descriptor = -1;
        goto cleanup;
    }

    descriptor = -1;

    if (rename(temporary_path, final_path) != 0) {
        status = DAGDDS_PERMIT_WRITE_ERROR;
        goto cleanup;
    }

    result->issued = true;
    memcpy(
        result->permit_id,
        permit_id,
        sizeof(result->permit_id));
    memcpy(
        result->permit_path,
        final_path,
        (size_t)final_path_length + 1U);
    result->issued_at = claims->issued_at;
    result->expires_at = claims->expires_at;
    status = DAGDDS_PERMIT_OK;

cleanup:
    if (descriptor >= 0) {
        (void)close(descriptor);
    }

    if (status != DAGDDS_PERMIT_OK) {
        (void)unlink(temporary_path);
        reset_result(result);
    }

    OPENSSL_free(cms_der);
    CMS_ContentInfo_free(cms);
    BIO_free(payload_input);
    sk_X509_free(additional_certificates);
    EVP_PKEY_free(signer_key);
    X509_free(manifest_ca);
    X509_free(signer);
    return status;
}

const char *dagdds_permit_status_string(
    dagdds_permit_status_t status)
{
    switch (status) {
    case DAGDDS_PERMIT_OK:
        return "ok";
    case DAGDDS_PERMIT_INVALID_ARGUMENT:
        return "invalid argument";
    case DAGDDS_PERMIT_INVALID_CLAIM:
        return "invalid permit claim";
    case DAGDDS_PERMIT_KEY_ERROR:
        return "permit signing key error";
    case DAGDDS_PERMIT_SIGNING_ERROR:
        return "permit CMS signing error";
    case DAGDDS_PERMIT_WRITE_ERROR:
        return "permit artifact write error";
    case DAGDDS_PERMIT_INTERNAL_ERROR:
        return "internal permit issuer error";
    default:
        return "unknown permit issuer status";
    }
}
