#include "manifest_verifier.h"

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define EXPECTED_DIGEST \
    "bf408998f88f618fddf4c5b49f6d0c7c5ec4bf7d60b9e1aada25a2bea584af53"
#define VALID_TIME INT64_C(1800000000)

#define CHECK(condition)                                                \
    do {                                                                \
        if (!(condition)) {                                             \
            fprintf(stderr, "CHECK failed at %s:%d: %s\n",             \
                    __FILE__, __LINE__, #condition);                     \
            return false;                                               \
        }                                                               \
    } while (0)

typedef struct {
    const char *signed_manifest;
    const char *manifest_ca;
    const char *manifest_signer;
    const char *unsigned_manifest;
} fixture_t;

static dagdds_manifest_status_t verify(
    const fixture_t *fixture,
    const char *signed_manifest,
    const char *expected_signer,
    const char *digest,
    const char *asset,
    const char *subject,
    const char *operation,
    uint64_t graph_epoch,
    int64_t current_time,
    dagdds_manifest_result_t *result)
{
    return dagdds_manifest_verify_file(
        signed_manifest,
        fixture->manifest_ca,
        expected_signer,
        digest,
        asset,
        subject,
        operation,
        graph_epoch,
        current_time,
        result);
}

static bool test_valid_bindings(const fixture_t *fixture)
{
    dagdds_manifest_result_t result;

    CHECK(verify(
              fixture,
              fixture->signed_manifest,
              fixture->manifest_signer,
              EXPECTED_DIGEST,
              "compressor-7",
              "dagdds-plant",
              "diagnose",
              1U,
              VALID_TIME,
              &result) == DAGDDS_MANIFEST_OK);
    CHECK(result.verified);
    CHECK(result.graph_epoch == 1U);
    CHECK(strcmp(result.manifest_digest, EXPECTED_DIGEST) == 0);

    CHECK(verify(
              fixture,
              fixture->signed_manifest,
              fixture->manifest_signer,
              EXPECTED_DIGEST,
              "compressor-7",
              "dagdds-vendor",
              "set-speed",
              1U,
              VALID_TIME,
              &result) == DAGDDS_MANIFEST_OK);
    CHECK(result.verified);

    return true;
}

static bool test_digest_mismatch(const fixture_t *fixture)
{
    dagdds_manifest_result_t result = {
        true, 99U, "stale"
    };
    const char *wrong_digest =
        "0000000000000000000000000000000000000000000000000000000000000000";

    CHECK(verify(
              fixture,
              fixture->signed_manifest,
              fixture->manifest_signer,
              wrong_digest,
              "compressor-7",
              "dagdds-plant",
              "diagnose",
              1U,
              VALID_TIME,
              &result) == DAGDDS_MANIFEST_DIGEST_MISMATCH);
    CHECK(!result.verified);
    CHECK(result.graph_epoch == 0U);
    CHECK(result.manifest_digest[0] == '\0');

    return true;
}

static bool test_unsupported_bindings(const fixture_t *fixture)
{
    dagdds_manifest_result_t result;

    CHECK(verify(
              fixture,
              fixture->signed_manifest,
              fixture->manifest_signer,
              EXPECTED_DIGEST,
              "other-asset",
              "dagdds-plant",
              "diagnose",
              1U,
              VALID_TIME,
              &result) == DAGDDS_MANIFEST_UNSUPPORTED_BINDING);

    CHECK(verify(
              fixture,
              fixture->signed_manifest,
              fixture->manifest_signer,
              EXPECTED_DIGEST,
              "compressor-7",
              "dagdds-vendor",
              "diagnose",
              1U,
              VALID_TIME,
              &result) == DAGDDS_MANIFEST_UNSUPPORTED_BINDING);

    CHECK(verify(
              fixture,
              fixture->signed_manifest,
              fixture->manifest_signer,
              EXPECTED_DIGEST,
              "compressor-7",
              "dagdds-plant",
              "unknown-operation",
              1U,
              VALID_TIME,
              &result) == DAGDDS_MANIFEST_UNSUPPORTED_BINDING);

    return true;
}

static bool test_epoch_and_validity(const fixture_t *fixture)
{
    dagdds_manifest_result_t result;

    CHECK(verify(
              fixture,
              fixture->signed_manifest,
              fixture->manifest_signer,
              EXPECTED_DIGEST,
              "compressor-7",
              "dagdds-plant",
              "diagnose",
              0U,
              VALID_TIME,
              &result) == DAGDDS_MANIFEST_EPOCH_MISMATCH);

    CHECK(verify(
              fixture,
              fixture->signed_manifest,
              fixture->manifest_signer,
              EXPECTED_DIGEST,
              "compressor-7",
              "dagdds-plant",
              "diagnose",
              1U,
              INT64_C(1785369599),
              &result) == DAGDDS_MANIFEST_NOT_YET_VALID);

    CHECK(verify(
              fixture,
              fixture->signed_manifest,
              fixture->manifest_signer,
              EXPECTED_DIGEST,
              "compressor-7",
              "dagdds-plant",
              "diagnose",
              1U,
              INT64_C(1816905600),
              &result) == DAGDDS_MANIFEST_EXPIRED);

    return true;
}

static bool test_signer_and_container_rejection(
    const fixture_t *fixture)
{
    dagdds_manifest_result_t result;

    CHECK(verify(
              fixture,
              fixture->signed_manifest,
              fixture->manifest_ca,
              EXPECTED_DIGEST,
              "compressor-7",
              "dagdds-plant",
              "diagnose",
              1U,
              VALID_TIME,
              &result) == DAGDDS_MANIFEST_SIGNER_MISMATCH);

    CHECK(verify(
              fixture,
              fixture->unsigned_manifest,
              fixture->manifest_signer,
              EXPECTED_DIGEST,
              "compressor-7",
              "dagdds-plant",
              "diagnose",
              1U,
              VALID_TIME,
              &result) == DAGDDS_MANIFEST_IO_ERROR);

    return true;
}

static bool test_invalid_arguments(const fixture_t *fixture)
{
    dagdds_manifest_result_t result;

    CHECK(verify(
              fixture,
              fixture->signed_manifest,
              fixture->manifest_signer,
              "invalid",
              "compressor-7",
              "dagdds-plant",
              "diagnose",
              1U,
              VALID_TIME,
              &result) == DAGDDS_MANIFEST_INVALID_ARGUMENT);

    CHECK(dagdds_manifest_verify_file(
              NULL, NULL, NULL, NULL, NULL, NULL, NULL,
              0U, 0, NULL) ==
          DAGDDS_MANIFEST_INVALID_ARGUMENT);

    return true;
}

int main(int argc, char *argv[])
{
    fixture_t fixture;
    size_t index;
    size_t passed = 0U;

    struct {
        const char *name;
        bool (*run)(const fixture_t *);
    } tests[] = {
        {"valid bindings", test_valid_bindings},
        {"digest mismatch", test_digest_mismatch},
        {"unsupported bindings", test_unsupported_bindings},
        {"epoch and validity", test_epoch_and_validity},
        {"signer and container rejection",
         test_signer_and_container_rejection},
        {"invalid arguments", test_invalid_arguments}
    };

    if (argc != 5) {
        fprintf(stderr,
                "usage: %s SIGNED CA SIGNER UNSIGNED\n",
                argv[0]);
        return EXIT_FAILURE;
    }

    fixture.signed_manifest = argv[1];
    fixture.manifest_ca = argv[2];
    fixture.manifest_signer = argv[3];
    fixture.unsigned_manifest = argv[4];

    for (index = 0U;
         index < sizeof(tests) / sizeof(tests[0]);
         ++index) {
        if (!tests[index].run(&fixture)) {
            fprintf(stderr, "FAIL: %s\n", tests[index].name);
            return EXIT_FAILURE;
        }

        printf("PASS: %s\n", tests[index].name);
        ++passed;
    }

    printf("MANIFEST VERIFIER TESTS: PASS (%zu tests)\n", passed);
    return EXIT_SUCCESS;
}
