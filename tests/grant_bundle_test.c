#include "dependency_index.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(value) do { if (!(value)) { \
    fprintf(stderr, "CHECK failed at %s:%d: %s\n", \
            __FILE__, __LINE__, #value); return EXIT_FAILURE; } } while (0)

static const char payload[] =
    "DAGDDS-SIGNED-GRANT-BUNDLE-V1\n"
    "graph_epoch=7\n"
    "validity|100|1000\n"
    "node|root|root|edge-root\n"
    "node|left|sequential|edge-left|root\n"
    "node|right|sequential|edge-right|root\n"
    "node|target|or||left|right\n"
    "binding|asset-1|subject-1|operate|target\n";

int main(int argc, char *argv[])
{
    dagdds_grant_bundle_t bundle;
    dagdds_dependency_index_t index;
    dagdds_support_family_t supports;
    bool affected[DAGDDS_DEPENDENCY_MAX_TARGETS];
    const char *revoked[] = {"edge-left"};
    const char tampered[] =
        "DAGDDS-SIGNED-GRANT-BUNDLE-V1\n"
        "graph_epoch=7\nvalidity|100|1000\n"
        "node|target|or||missing\n"
        "binding|asset-1|subject-1|operate|target\n";

    CHECK(dagdds_grant_bundle_parse(payload, strlen(payload), 500,
                                    &bundle) == DAGDDS_GRANT_OK);
    CHECK(bundle.graph_epoch == 7U && bundle.binding_count == 1U);
    CHECK(dagdds_grant_bundle_resolve(
              &bundle, "asset-1", "subject-1", "operate") != NULL);
    CHECK(dagdds_graph_evaluate(&bundle.graph, "target", &supports) ==
          DAGDDS_GRAPH_OK);
    CHECK(supports.support_count == 2U);
    CHECK(dagdds_dependency_index_build(&bundle, &index) ==
          DAGDDS_GRAPH_OK);
    CHECK(dagdds_dependency_index_affected(
              &index, revoked, 1U, affected) == DAGDDS_GRAPH_OK);
    CHECK(affected[0]);
    CHECK(dagdds_grant_bundle_parse(payload, strlen(payload), 1000,
                                    &bundle) == DAGDDS_GRANT_TIME_ERROR);
    CHECK(dagdds_grant_bundle_parse(tampered, strlen(tampered), 500,
                                    &bundle) == DAGDDS_GRANT_GRAPH_ERROR);
    if (argc >= 4) {
        const char *diagnostic_revocation[] = {
            "grant-operator-diagnose"
        };
        CHECK(dagdds_grant_bundle_verify_file(
                  argv[1], argv[2], argv[3], INT64_C(1785456000),
                  &bundle) == DAGDDS_GRANT_OK);
        CHECK(bundle.verified && bundle.graph_epoch == 1U);
        CHECK(bundle.binding_count == 2U);
        CHECK(dagdds_dependency_index_build(&bundle, &index) ==
              DAGDDS_GRAPH_OK);
        CHECK(dagdds_dependency_index_affected(
                  &index, diagnostic_revocation, 1U, affected) ==
              DAGDDS_GRAPH_OK);
        CHECK(affected[0]);
        CHECK(!affected[1]);
        if (argc == 5) {
            CHECK(dagdds_grant_bundle_verify_file(
                      argv[1], argv[2], argv[4], INT64_C(1785456000),
                      &bundle) == DAGDDS_GRANT_SIGNER_ERROR);
        }
    }
    puts("SIGNED GRANT BUNDLE AND DEPENDENCY INDEX TESTS: PASS");
    return EXIT_SUCCESS;
}
