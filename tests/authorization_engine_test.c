#include "authorization_engine.h"

#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>

#define CHECK(condition)                                                   \
    do {                                                                   \
        if (!(condition)) {                                                \
            fprintf(stderr, "CHECK failed at %s:%d: %s\n",                \
                    __FILE__, __LINE__, #condition);                       \
            return false;                                                  \
        }                                                                  \
    } while (0)

static bool test_diagnostic_alternatives(void)
{
    dagdds_authorization_evaluation_t result;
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
        {"control AND join", test_control_and_join},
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
