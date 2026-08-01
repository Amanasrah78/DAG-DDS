#define _POSIX_C_SOURCE 200809L
#define _DARWIN_C_SOURCE

#include "permit_issuer.h"
#include "permit_verifier.h"
#include "manifest_profile.h"

#include <openssl/bio.h>
#include <openssl/buffer.h>
#include <openssl/cms.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/x509_vfy.h>
#include <openssl/x509v3.h>

#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define CHECK(condition)                                                \
    do {                                                                \
        if (!(condition)) {                                             \
            fprintf(stderr, "CHECK failed at %s:%d: %s\n",             \
                    __FILE__, __LINE__, #condition);                     \
            return false;                                               \
        }                                                               \
    } while (0)

typedef struct {
    const char *signer_certificate;
    const char *signer_key;
    const char *manifest_ca;
} fixture_t;

static bool buffer_contains(const char *buffer,
                            size_t buffer_length,
                            const char *needle)
{
    const size_t needle_length = strlen(needle);
    size_t index;

    if (needle_length == 0U ||
        needle_length > buffer_length) {
        return false;
    }

    for (index = 0U;
         index + needle_length <= buffer_length;
         ++index) {
        if (memcmp(
                buffer + index,
                needle,
                needle_length) == 0) {
            return true;
        }
    }

    return false;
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

static bool verify_issued_permit(
    const fixture_t *fixture,
    const dagdds_permit_result_t *result)
{
    BIO *input = NULL;
    BIO *verified = NULL;
    CMS_ContentInfo *cms = NULL;
    X509_STORE *store = NULL;
    X509 *expected_signer = NULL;
    STACK_OF(X509) *actual_signers = NULL;
    BUF_MEM *buffer = NULL;
    unsigned char digest[EVP_MAX_MD_SIZE];
    unsigned int digest_length = 0U;
    char digest_hex[DAGDDS_PERMIT_DIGEST_CAPACITY];
    bool valid = false;

    input = BIO_new_file(result->permit_path, "rb");

    if (input == NULL) {
        goto cleanup;
    }

    cms = d2i_CMS_bio(input, NULL);
    store = X509_STORE_new();
    expected_signer =
        load_certificate(fixture->signer_certificate);
    verified = BIO_new(BIO_s_mem());

    if (cms == NULL ||
        store == NULL ||
        expected_signer == NULL ||
        verified == NULL ||
        X509_STORE_load_locations(
            store, fixture->manifest_ca, NULL) != 1 ||
        X509_STORE_set_purpose(
            store, X509_PURPOSE_ANY) != 1 ||
        CMS_verify(
            cms,
            NULL,
            store,
            NULL,
            verified,
            CMS_BINARY) != 1) {
        goto cleanup;
    }

    actual_signers = CMS_get0_signers(cms);

    if (actual_signers == NULL ||
        sk_X509_num(actual_signers) != 1 ||
        X509_cmp(
            sk_X509_value(actual_signers, 0),
            expected_signer) != 0) {
        goto cleanup;
    }

    BIO_get_mem_ptr(verified, &buffer);

    if (buffer == NULL ||
        buffer->data == NULL ||
        EVP_Digest(
            buffer->data,
            buffer->length,
            digest,
            &digest_length,
            EVP_sha256(),
            NULL) != 1 ||
        !digest_to_hex(
            digest, digest_length, digest_hex) ||
        strcmp(digest_hex, result->permit_id) != 0 ||
        !buffer_contains(
            buffer->data,
            buffer->length,
            "\"format\":\"dagdds-authorization-permit\"") ||
        !buffer_contains(
            buffer->data,
            buffer->length,
            "\"operation\":\"set-speed\"") ||
        !buffer_contains(
            buffer->data,
            buffer->length,
            "\"graph_epoch\":1")) {
        goto cleanup;
    }

    valid = true;

cleanup:
    sk_X509_free(actual_signers);
    X509_free(expected_signer);
    X509_STORE_free(store);
    CMS_ContentInfo_free(cms);
    BIO_free(verified);
    BIO_free(input);
    return valid;
}

static bool test_issue_and_verify(const fixture_t *fixture)
{
    char directory[] = "/tmp/dagdds-permit-test.XXXXXX";
    dagdds_permit_claims_t claims = {
        .request_id = "permit-test-001", .asset_id = "compressor-7",
        .subject = "dagdds-vendor", .operation = "set-speed",
        .manifest_digest = DAGDDS_MANIFEST_EXPECTED_DIGEST,
        .graph_epoch = 1U,
        .provenance_digest = "1111111111111111111111111111111111111111111111111111111111111111",
        .issued_at = INT64_C(1800000000),
        .expires_at = INT64_C(1800000300),
        .participant_fingerprint = "2222222222222222222222222222222222222222222222222222222222222222",
        .resource_digest = "3333333333333333333333333333333333333333333333333333333333333333",
        .audience = "dagdds-plant", .domain_id = 0U,
        .partition = "dagdds.asset.compressor-7"
    };
    dagdds_permit_result_t result;

    CHECK(mkdtemp(directory) != NULL);
    CHECK(dagdds_permit_issue(
              directory,
              fixture->signer_certificate,
              fixture->signer_key,
              fixture->manifest_ca,
              &claims,
              &result) == DAGDDS_PERMIT_OK);
    CHECK(result.issued);
    CHECK(strlen(result.permit_id) ==
          DAGDDS_PERMIT_DIGEST_LENGTH);
    CHECK(result.issued_at == claims.issued_at);
    CHECK(result.expires_at == claims.expires_at);
    CHECK(verify_issued_permit(fixture, &result));
    const dagdds_permit_expectation_t expected = {
        .permit_id = result.permit_id, .request_id = claims.request_id,
        .asset_id = claims.asset_id, .subject = claims.subject,
        .operation = claims.operation,
        .manifest_digest = claims.manifest_digest,
        .graph_epoch = claims.graph_epoch,
        .provenance_digest = claims.provenance_digest,
        .current_time = INT64_C(1800000100),
        .participant_fingerprint = claims.participant_fingerprint,
        .resource_digest = claims.resource_digest,
        .audience = claims.audience, .domain_id = claims.domain_id,
        .partition = claims.partition
    };
    CHECK(dagdds_permit_verify_base64(
              result.permit_cms_base64,
              fixture->manifest_ca,
              fixture->signer_certificate,
              &expected) == DAGDDS_PERMIT_VERIFY_OK);

    dagdds_permit_expectation_t wrong = expected;
    wrong.operation = "diagnose";
    CHECK(dagdds_permit_verify_base64(
              result.permit_cms_base64,
              fixture->manifest_ca,
              fixture->signer_certificate,
              &wrong) == DAGDDS_PERMIT_VERIFY_BINDING_ERROR);

    wrong = expected;
    wrong.participant_fingerprint =
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    CHECK(dagdds_permit_verify_base64(
              result.permit_cms_base64,
              fixture->manifest_ca,
              fixture->signer_certificate,
              &wrong) == DAGDDS_PERMIT_VERIFY_BINDING_ERROR);

    wrong = expected;
    wrong.resource_digest =
        "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    CHECK(dagdds_permit_verify_base64(
              result.permit_cms_base64,
              fixture->manifest_ca,
              fixture->signer_certificate,
              &wrong) == DAGDDS_PERMIT_VERIFY_BINDING_ERROR);

    wrong = expected;
    wrong.partition = "dagdds.asset.other";
    CHECK(dagdds_permit_verify_base64(
              result.permit_cms_base64,
              fixture->manifest_ca,
              fixture->signer_certificate,
              &wrong) == DAGDDS_PERMIT_VERIFY_BINDING_ERROR);

    char tampered[DAGDDS_PERMIT_BASE64_CAPACITY];
    snprintf(tampered, sizeof(tampered), "%s",
             result.permit_cms_base64);
    CHECK(strlen(tampered) > 32U);
    tampered[32] = tampered[32] == 'A' ? 'B' : 'A';
    CHECK(dagdds_permit_verify_base64(
              tampered,
              fixture->manifest_ca,
              fixture->signer_certificate,
              &expected) != DAGDDS_PERMIT_VERIFY_OK);
    CHECK(unlink(result.permit_path) == 0);
    CHECK(rmdir(directory) == 0);
    return true;
}

static bool test_invalid_claims(const fixture_t *fixture)
{
    dagdds_permit_claims_t claims = {
        .request_id = "bad request", .asset_id = "compressor-7",
        .subject = "dagdds-vendor", .operation = "set-speed",
        .manifest_digest = DAGDDS_MANIFEST_EXPECTED_DIGEST,
        .graph_epoch = 1U,
        .provenance_digest = "1111111111111111111111111111111111111111111111111111111111111111",
        .issued_at = INT64_C(1800000000),
        .expires_at = INT64_C(1800000300),
        .participant_fingerprint = "2222222222222222222222222222222222222222222222222222222222222222",
        .resource_digest = "3333333333333333333333333333333333333333333333333333333333333333",
        .audience = "dagdds-plant", .domain_id = 0U,
        .partition = "dagdds.asset.compressor-7"
    };
    dagdds_permit_result_t result = {0};

    result.issued = true;
    snprintf(result.permit_id, sizeof(result.permit_id), "%s", "stale");

    CHECK(dagdds_permit_issue(
              "/tmp",
              fixture->signer_certificate,
              fixture->signer_key,
              fixture->manifest_ca,
              &claims,
              &result) == DAGDDS_PERMIT_INVALID_CLAIM);
    CHECK(!result.issued);
    CHECK(result.permit_id[0] == '\0');

    claims.request_id = "permit-test-002";
    claims.expires_at = claims.issued_at;

    CHECK(dagdds_permit_issue(
              "/tmp",
              fixture->signer_certificate,
              fixture->signer_key,
              fixture->manifest_ca,
              &claims,
              &result) == DAGDDS_PERMIT_INVALID_CLAIM);
    return true;
}

static bool test_missing_key(const fixture_t *fixture)
{
    dagdds_permit_claims_t claims = {
        .request_id = "permit-test-003", .asset_id = "compressor-7",
        .subject = "dagdds-vendor", .operation = "set-speed",
        .manifest_digest = DAGDDS_MANIFEST_EXPECTED_DIGEST,
        .graph_epoch = 1U,
        .provenance_digest = "1111111111111111111111111111111111111111111111111111111111111111",
        .issued_at = INT64_C(1800000000),
        .expires_at = INT64_C(1800000300),
        .participant_fingerprint = "2222222222222222222222222222222222222222222222222222222222222222",
        .resource_digest = "3333333333333333333333333333333333333333333333333333333333333333",
        .audience = "dagdds-plant", .domain_id = 0U,
        .partition = "dagdds.asset.compressor-7"
    };
    dagdds_permit_result_t result;

    CHECK(dagdds_permit_issue(
              "/tmp",
              fixture->signer_certificate,
              "/nonexistent/permit-key.pem",
              fixture->manifest_ca,
              &claims,
              &result) == DAGDDS_PERMIT_KEY_ERROR);
    CHECK(!result.issued);
    return true;
}

int main(int argc, char *argv[])
{
    fixture_t fixture;
    size_t index;
    const struct {
        const char *name;
        bool (*function)(const fixture_t *);
    } tests[] = {
        {"issue and verify", test_issue_and_verify},
        {"invalid claims", test_invalid_claims},
        {"missing key", test_missing_key}
    };

    if (argc != 4) {
        fprintf(stderr, "usage: %s SIGNER KEY CA\n", argv[0]);
        return EXIT_FAILURE;
    }

    fixture.signer_certificate = argv[1];
    fixture.signer_key = argv[2];
    fixture.manifest_ca = argv[3];

    for (index = 0U;
         index < sizeof(tests) / sizeof(tests[0]);
         ++index) {
        if (!tests[index].function(&fixture)) {
            fprintf(stderr, "FAIL: %s\n", tests[index].name);
            return EXIT_FAILURE;
        }

        printf("PASS: %s\n", tests[index].name);
    }

    printf(
        "PERMIT ISSUER TESTS: PASS (%zu tests)\n",
        sizeof(tests) / sizeof(tests[0]));
    return EXIT_SUCCESS;
}
