#include "authorization_engine.h"

#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(condition)                                                   \
    do {                                                                   \
        if (!(condition)) {                                                \
            fprintf(stderr, "CHECK failed at %s:%d: %s\n",                \
                    __FILE__, __LINE__, #condition);                       \
            return false;                                                  \
        }                                                                  \
    } while (0)

static bool is_lowercase_sha256(const char *value)
{
    size_t index;

    if (strlen(value) !=
        DAGDDS_AUTHORIZATION_DIGEST_LENGTH) {
        return false;
    }

    for (index = 0U;
         index < DAGDDS_AUTHORIZATION_DIGEST_LENGTH;
         ++index) {
        if (!((value[index] >= '0' && value[index] <= '9') ||
              (value[index] >= 'a' && value[index] <= 'f'))) {
            return false;
        }
    }

    return true;
}

static bool test_diagnostic_alternatives(void)
{
    dagdds_authorization_evaluation_t result;
    dagdds_authorization_evaluation_t repeated;
    const char *revoke_operator[] = {
        "grant-operator-diagnose"
    };
    const char *revoke_both_paths[] = {
        "grant-operator-diagnose",
        "grant-maintenance-diagnose"
    };

    CHECK(dagdds_authorization_evaluate(
              "compressor-7", "dagdds-plant", "diagnose",
              NULL, 0U, &result) == DAGDDS_AUTHORIZATION_OK);
    CHECK(result.graph_supported);
    CHECK(result.minimal_support_count == 2U);
    CHECK(result.graph_epoch == DAGDDS_AUTHORIZATION_GRAPH_EPOCH);
    CHECK(result.graph_status == DAGDDS_GRAPH_OK);
    CHECK(is_lowercase_sha256(result.provenance_digest));

    CHECK(dagdds_authorization_evaluate(
              "compressor-7", "dagdds-plant", "diagnose",
              NULL, 0U, &repeated) == DAGDDS_AUTHORIZATION_OK);
    CHECK(strcmp(
              result.provenance_digest,
              repeated.provenance_digest) == 0);

    CHECK(dagdds_authorization_evaluate(
              "compressor-7", "dagdds-plant", "diagnose",
              revoke_operator, 1U, &result) ==
          DAGDDS_AUTHORIZATION_OK);
    CHECK(result.graph_supported);
    CHECK(result.minimal_support_count == 2U);

    CHECK(dagdds_authorization_evaluate(
              "compressor-7", "dagdds-plant", "diagnose",
              revoke_both_paths, 2U, &result) ==
          DAGDDS_AUTHORIZATION_OK);
    CHECK(!result.graph_supported);
    CHECK(result.minimal_support_count == 2U);

    return true;
}

static bool test_shared_root_revocation(void)
{
    dagdds_authorization_evaluation_t result;
    const char *revoked[] = {"grant-owner-root"};

    CHECK(dagdds_authorization_evaluate(
              "compressor-7", "dagdds-plant", "diagnose",
              revoked, 1U, &result) == DAGDDS_AUTHORIZATION_OK);
    CHECK(!result.graph_supported);
    CHECK(result.minimal_support_count == 2U);

    return true;
}

static bool test_revocation_digest_canonicalization(void)
{
    dagdds_authorization_evaluation_t forward;
    dagdds_authorization_evaluation_t reversed;
    dagdds_authorization_evaluation_t different;
    const char *forward_revocations[] = {
        "grant-operator-diagnose",
        "grant-maintenance-diagnose"
    };
    const char *reversed_revocations[] = {
        "grant-maintenance-diagnose",
        "grant-operator-diagnose"
    };
    const char *different_revocations[] = {
        "grant-owner-root"
    };

    CHECK(dagdds_authorization_evaluate(
              "compressor-7", "dagdds-plant", "diagnose",
              forward_revocations, 2U, &forward) ==
          DAGDDS_AUTHORIZATION_OK);
    CHECK(dagdds_authorization_evaluate(
              "compressor-7", "dagdds-plant", "diagnose",
              reversed_revocations, 2U, &reversed) ==
          DAGDDS_AUTHORIZATION_OK);
    CHECK(dagdds_authorization_evaluate(
              "compressor-7", "dagdds-plant", "diagnose",
              different_revocations, 1U, &different) ==
          DAGDDS_AUTHORIZATION_OK);
    CHECK(strcmp(
              forward.provenance_digest,
              reversed.provenance_digest) == 0);
    CHECK(strcmp(
              forward.provenance_digest,
              different.provenance_digest) != 0);
    return true;
}

static bool test_control_and_join(void)
{
    dagdds_authorization_evaluation_t result;
    const char *revoked[] = {"grant-vendor-control"};

    CHECK(dagdds_authorization_evaluate(
              "compressor-7", "dagdds-vendor", "set-speed",
              NULL, 0U, &result) == DAGDDS_AUTHORIZATION_OK);
    CHECK(result.graph_supported);
    CHECK(result.minimal_support_count == 1U);

    CHECK(dagdds_authorization_evaluate(
              "compressor-7", "dagdds-vendor", "set-speed",
              revoked, 1U, &result) == DAGDDS_AUTHORIZATION_OK);
    CHECK(!result.graph_supported);
    CHECK(result.minimal_support_count == 1U);

    return true;
}

static bool test_dynamic_graph_epoch(void)
{
    dagdds_authorization_evaluation_t epoch_one;
    dagdds_authorization_evaluation_t epoch_two;
    const char *revoked[] = {"grant-vendor-control"};

    CHECK(dagdds_authorization_evaluate_at_epoch(
              "compressor-7", "dagdds-vendor", "set-speed",
              NULL, 0U, 1U, &epoch_one) == DAGDDS_AUTHORIZATION_OK);
    CHECK(epoch_one.graph_supported && epoch_one.graph_epoch == 1U);
    CHECK(dagdds_authorization_evaluate_at_epoch(
              "compressor-7", "dagdds-vendor", "set-speed",
              revoked, 1U, 2U, &epoch_two) == DAGDDS_AUTHORIZATION_OK);
    CHECK(!epoch_two.graph_supported && epoch_two.graph_epoch == 2U);
    CHECK(strcmp(epoch_one.provenance_digest,
                 epoch_two.provenance_digest) != 0);
    CHECK(dagdds_authorization_evaluate_at_epoch(
              "compressor-7", "dagdds-vendor", "set-speed",
              NULL, 0U, 0U, &epoch_two) ==
          DAGDDS_AUTHORIZATION_INVALID_ARGUMENT);
    return true;
}

static bool test_unsupported_requests_fail_closed(void)
{
    dagdds_authorization_evaluation_t result;

    CHECK(dagdds_authorization_evaluate(
              "other-asset", "dagdds-plant", "diagnose",
              NULL, 0U, &result) ==
          DAGDDS_AUTHORIZATION_UNSUPPORTED_REQUEST);
    CHECK(!result.graph_supported);

    CHECK(dagdds_authorization_evaluate(
              "compressor-7", "unknown-subject", "diagnose",
              NULL, 0U, &result) ==
          DAGDDS_AUTHORIZATION_UNSUPPORTED_REQUEST);
    CHECK(!result.graph_supported);

    CHECK(dagdds_authorization_evaluate(
              "compressor-7", "dagdds-plant", "unknown-operation",
              NULL, 0U, &result) ==
          DAGDDS_AUTHORIZATION_UNSUPPORTED_REQUEST);
    CHECK(!result.graph_supported);

    return true;
}

static bool test_invalid_arguments_fail_closed(void)
{
    dagdds_authorization_evaluation_t result;
    const char *invalid_revocation[] = {""};

    CHECK(dagdds_authorization_evaluate(
              NULL, "dagdds-plant", "diagnose",
              NULL, 0U, &result) ==
          DAGDDS_AUTHORIZATION_INVALID_ARGUMENT);
    CHECK(!result.graph_supported);

    CHECK(dagdds_authorization_evaluate(
              "compressor-7", "dagdds-plant", "diagnose",
              invalid_revocation, 1U, &result) ==
          DAGDDS_AUTHORIZATION_GRAPH_ERROR);
    CHECK(!result.graph_supported);
    CHECK(result.graph_status == DAGDDS_GRAPH_INVALID_ARGUMENT);

    return true;
}

typedef bool (*test_function_t)(void);

typedef struct {
    const char *name;
    test_function_t function;
} test_case_t;

int main(void)
{
    const test_case_t tests[] = {
        {"diagnostic alternatives", test_diagnostic_alternatives},
        {"shared root revocation", test_shared_root_revocation},
        {"revocation digest canonicalization",
         test_revocation_digest_canonicalization},
        {"control AND join", test_control_and_join},
        {"dynamic graph epoch", test_dynamic_graph_epoch},
        {"unsupported requests", test_unsupported_requests_fail_closed},
        {"invalid arguments", test_invalid_arguments_fail_closed}
    };
    const size_t test_count = sizeof(tests) / sizeof(tests[0]);
    size_t index;

    for (index = 0U; index < test_count; ++index) {
        if (!tests[index].function()) {
            fprintf(stderr, "FAIL: %s\n", tests[index].name);
            return EXIT_FAILURE;
        }

        printf("PASS: %s\n", tests[index].name);
    }

    printf("AUTHORIZATION ENGINE TESTS: PASS (%zu tests)\n",
           test_count);

    return EXIT_SUCCESS;
}
