#include "permit_verifier.h"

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

#define DIGEST_LENGTH 64U

static X509 *load_certificate(const char *path)
{
    BIO *bio = BIO_new_file(path, "rb");
    X509 *certificate = NULL;
    if (bio != NULL)
        certificate = PEM_read_bio_X509(bio, NULL, NULL, NULL);
    BIO_free(bio);
    return certificate;
}

static bool sha256_hex(const void *data, size_t length, char output[65])
{
    static const char hexadecimal[] = "0123456789abcdef";
    unsigned char digest[EVP_MAX_MD_SIZE];
    unsigned int digest_length = 0U;
    size_t index;

    if (EVP_Digest(data, length, digest, &digest_length,
                   EVP_sha256(), NULL) != 1 || digest_length != 32U)
        return false;
    for (index = 0U; index < digest_length; ++index) {
        output[index * 2U] = hexadecimal[digest[index] >> 4U];
        output[index * 2U + 1U] = hexadecimal[digest[index] & 15U];
    }
    output[DIGEST_LENGTH] = '\0';
    return true;
}

dagdds_permit_verify_status_t dagdds_permit_verify_base64(
    const char *cms_base64, const char *manifest_ca_path,
    const char *expected_signer_path,
    const dagdds_permit_expectation_t *expected)
{
    return dagdds_permit_verify_base64_ex(
        cms_base64, manifest_ca_path, expected_signer_path,
        expected, NULL);
}

dagdds_permit_verify_status_t dagdds_permit_verify_base64_ex(
    const char *cms_base64, const char *manifest_ca_path,
    const char *expected_signer_path,
    const dagdds_permit_expectation_t *expected,
    int64_t *verified_expires_at)
{
    unsigned char *der = NULL;
    size_t encoded_length;
    int decoded_length;
    const unsigned char *cursor;
    CMS_ContentInfo *cms = NULL;
    X509_STORE *store = NULL;
    X509 *expected_signer = NULL;
    STACK_OF(X509) *signers = NULL;
    BIO *verified = NULL;
    BUF_MEM *payload = NULL;
    char *payload_text = NULL;
    char request_id[65], asset_id[65], subject[129], operation[129];
    char manifest_digest[65], provenance_digest[65], payload_digest[65];
    char participant_fingerprint[65], resource_digest[65];
    char audience[129], partition[129];
    unsigned int domain_id;
    unsigned long long graph_epoch;
    long long issued_at, expires_at;
    int consumed = 0;
    dagdds_permit_verify_status_t status =
        DAGDDS_PERMIT_VERIFY_SIGNATURE_ERROR;

    if (verified_expires_at != NULL) *verified_expires_at = 0;

    if (cms_base64 == NULL || manifest_ca_path == NULL ||
        expected_signer_path == NULL || expected == NULL ||
        expected->permit_id == NULL || expected->request_id == NULL ||
        expected->asset_id == NULL || expected->subject == NULL ||
        expected->operation == NULL || expected->manifest_digest == NULL ||
        expected->provenance_digest == NULL || expected->current_time < 0 ||
        expected->participant_fingerprint == NULL ||
        expected->resource_digest == NULL || expected->audience == NULL ||
        expected->partition == NULL)
        return DAGDDS_PERMIT_VERIFY_INVALID_ARGUMENT;

    encoded_length = strlen(cms_base64);
    if (encoded_length == 0U || encoded_length % 4U != 0U)
        return DAGDDS_PERMIT_VERIFY_ENCODING_ERROR;
    der = malloc(encoded_length / 4U * 3U + 1U);
    if (der == NULL)
        return DAGDDS_PERMIT_VERIFY_ENCODING_ERROR;
    decoded_length = EVP_DecodeBlock(
        der, (const unsigned char *)cms_base64, (int)encoded_length);
    if (decoded_length < 0) {
        status = DAGDDS_PERMIT_VERIFY_ENCODING_ERROR;
        goto cleanup;
    }
    if (encoded_length >= 1U && cms_base64[encoded_length - 1U] == '=')
        --decoded_length;
    if (encoded_length >= 2U && cms_base64[encoded_length - 2U] == '=')
        --decoded_length;

    cursor = der;
    cms = d2i_CMS_ContentInfo(NULL, &cursor, decoded_length);
    store = X509_STORE_new();
    expected_signer = load_certificate(expected_signer_path);
    verified = BIO_new(BIO_s_mem());
    if (cms == NULL || store == NULL || expected_signer == NULL ||
        verified == NULL ||
        X509_STORE_load_locations(store, manifest_ca_path, NULL) != 1 ||
        X509_STORE_set_purpose(store, X509_PURPOSE_ANY) != 1 ||
        CMS_verify(cms, NULL, store, NULL, verified, CMS_BINARY) != 1)
        goto cleanup;

    signers = CMS_get0_signers(cms);
    if (signers == NULL || sk_X509_num(signers) != 1 ||
        X509_cmp(sk_X509_value(signers, 0), expected_signer) != 0) {
        status = DAGDDS_PERMIT_VERIFY_SIGNER_ERROR;
        goto cleanup;
    }

    BIO_get_mem_ptr(verified, &payload);
    if (payload == NULL || payload->data == NULL ||
        !sha256_hex(payload->data, payload->length, payload_digest) ||
        strcmp(payload_digest, expected->permit_id) != 0) {
        status = DAGDDS_PERMIT_VERIFY_PAYLOAD_ERROR;
        goto cleanup;
    }
    payload_text = malloc(payload->length + 1U);
    if (payload_text == NULL) {
        status = DAGDDS_PERMIT_VERIFY_PAYLOAD_ERROR;
        goto cleanup;
    }
    memcpy(payload_text, payload->data, payload->length);
    payload_text[payload->length] = '\0';
    if (sscanf(payload_text,
          "{\"format\":\"dagdds-authorization-permit\",\"version\":1,"
          "\"request_id\":\"%64[^\"]\",\"asset_id\":\"%64[^\"]\","
          "\"subject\":\"%128[^\"]\",\"operation\":\"%128[^\"]\","
          "\"manifest_digest\":\"%64[^\"]\",\"graph_epoch\":%llu,"
          "\"provenance_digest\":\"%64[^\"]\",\"issued_at\":%lld,"
          "\"expires_at\":%lld,"
          "\"participant_fingerprint\":\"%64[^\"]\","
          "\"resource_digest\":\"%64[^\"]\","
          "\"audience\":\"%128[^\"]\",\"domain_id\":%u,"
          "\"partition\":\"%128[^\"]\"}\n%n",
          request_id, asset_id, subject, operation, manifest_digest,
          &graph_epoch, provenance_digest, &issued_at, &expires_at,
          participant_fingerprint, resource_digest, audience, &domain_id,
          partition, &consumed) != 14 ||
        consumed != (int)payload->length) {
        status = DAGDDS_PERMIT_VERIFY_PAYLOAD_ERROR;
        goto cleanup;
    }

    if (strcmp(request_id, expected->request_id) != 0 ||
        strcmp(asset_id, expected->asset_id) != 0 ||
        strcmp(subject, expected->subject) != 0 ||
        strcmp(operation, expected->operation) != 0 ||
        strcmp(manifest_digest, expected->manifest_digest) != 0 ||
        graph_epoch != expected->graph_epoch ||
        strcmp(provenance_digest, expected->provenance_digest) != 0 ||
        strcmp(participant_fingerprint,
               expected->participant_fingerprint) != 0 ||
        strcmp(resource_digest, expected->resource_digest) != 0 ||
        strcmp(audience, expected->audience) != 0 ||
        domain_id != expected->domain_id ||
        strcmp(partition, expected->partition) != 0) {
        status = DAGDDS_PERMIT_VERIFY_BINDING_ERROR;
        goto cleanup;
    }
    if (issued_at > expected->current_time ||
        expires_at <= expected->current_time || expires_at <= issued_at) {
        status = DAGDDS_PERMIT_VERIFY_TIME_ERROR;
        goto cleanup;
    }
    status = DAGDDS_PERMIT_VERIFY_OK;
    if (verified_expires_at != NULL)
        *verified_expires_at = (int64_t)expires_at;

cleanup:
    sk_X509_free(signers);
    X509_free(expected_signer);
    X509_STORE_free(store);
    CMS_ContentInfo_free(cms);
    BIO_free(verified);
    free(payload_text);
    free(der);
    return status;
}

const char *dagdds_permit_verify_status_string(
    dagdds_permit_verify_status_t status)
{
    switch (status) {
    case DAGDDS_PERMIT_VERIFY_OK: return "ok";
    case DAGDDS_PERMIT_VERIFY_INVALID_ARGUMENT: return "invalid argument";
    case DAGDDS_PERMIT_VERIFY_ENCODING_ERROR: return "encoding error";
    case DAGDDS_PERMIT_VERIFY_SIGNATURE_ERROR: return "signature error";
    case DAGDDS_PERMIT_VERIFY_SIGNER_ERROR: return "unexpected signer";
    case DAGDDS_PERMIT_VERIFY_PAYLOAD_ERROR: return "payload error";
    case DAGDDS_PERMIT_VERIFY_BINDING_ERROR: return "binding error";
    case DAGDDS_PERMIT_VERIFY_TIME_ERROR: return "time validity error";
    default: return "unknown verifier status";
    }
}
