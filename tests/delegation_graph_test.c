#include "delegation_graph.h"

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

static dagdds_graph_t *new_graph(void)
{
    dagdds_graph_t *graph = calloc(1U, sizeof(*graph));

    if (graph != NULL) {
        dagdds_graph_init(graph);
    }

    return graph;
}

static bool support_equals(const dagdds_support_t *support,
                           const char *const expected[],
                           size_t expected_count)
{
    size_t index;

    if (support->edge_count != expected_count) {
        return false;
    }

    for (index = 0U; index < expected_count; ++index) {
        if (strcmp(support->edges[index], expected[index]) != 0) {
            return false;
        }
    }

    return true;
}

static bool test_sequential_path(void)
{
    dagdds_graph_t *graph = new_graph();
    dagdds_support_family_t result;
    const char *parent[] = {"root"};
    const char *expected[] = {"e-root", "e-sequential"};

    CHECK(graph != NULL);
    CHECK(dagdds_graph_add_node(
              graph, DAGDDS_NODE_ROOT_GRANT,
              "root", "e-root", NULL, 0U) == DAGDDS_GRAPH_OK);
    CHECK(dagdds_graph_add_node(
              graph, DAGDDS_NODE_SEQUENTIAL_GRANT,
              "sequential", "e-sequential", parent, 1U) ==
          DAGDDS_GRAPH_OK);
    CHECK(dagdds_graph_evaluate(graph, "sequential", &result) ==
          DAGDDS_GRAPH_OK);
    CHECK(result.support_count == 1U);
    CHECK(support_equals(&result.supports[0], expected, 2U));

    free(graph);
    return true;
}

static bool test_or_alternatives(void)
{
    dagdds_graph_t *graph = new_graph();
    dagdds_support_family_t result;
    const char *predecessors[] = {"path-b", "path-a"};
    const char *expected_a[] = {"e-a"};
    const char *expected_b[] = {"e-b"};

    CHECK(graph != NULL);
    CHECK(dagdds_graph_add_node(
              graph, DAGDDS_NODE_ROOT_GRANT,
              "path-a", "e-a", NULL, 0U) == DAGDDS_GRAPH_OK);
    CHECK(dagdds_graph_add_node(
              graph, DAGDDS_NODE_ROOT_GRANT,
              "path-b", "e-b", NULL, 0U) == DAGDDS_GRAPH_OK);
    CHECK(dagdds_graph_add_node(
              graph, DAGDDS_NODE_OR,
              "or-target", NULL, predecessors, 2U) ==
          DAGDDS_GRAPH_OK);
    CHECK(dagdds_graph_evaluate(graph, "or-target", &result) ==
          DAGDDS_GRAPH_OK);
    CHECK(result.support_count == 2U);
    CHECK(support_equals(&result.supports[0], expected_a, 1U));
    CHECK(support_equals(&result.supports[1], expected_b, 1U));

    free(graph);
    return true;
}

static bool test_and_join(void)
{
    dagdds_graph_t *graph = new_graph();
    dagdds_support_family_t result;
    const char *predecessors[] = {"owner", "vendor"};
    const char *expected[] = {"e-owner", "e-vendor"};

    CHECK(graph != NULL);
    CHECK(dagdds_graph_add_node(
              graph, DAGDDS_NODE_ROOT_GRANT,
              "owner", "e-owner", NULL, 0U) == DAGDDS_GRAPH_OK);
    CHECK(dagdds_graph_add_node(
              graph, DAGDDS_NODE_ROOT_GRANT,
              "vendor", "e-vendor", NULL, 0U) == DAGDDS_GRAPH_OK);
    CHECK(dagdds_graph_add_node(
              graph, DAGDDS_NODE_AND,
              "firmware-approval", NULL, predecessors, 2U) ==
          DAGDDS_GRAPH_OK);
    CHECK(dagdds_graph_evaluate(
              graph, "firmware-approval", &result) ==
          DAGDDS_GRAPH_OK);
    CHECK(result.support_count == 1U);
    CHECK(support_equals(&result.supports[0], expected, 2U));

    free(graph);
    return true;
}

static bool test_redundant_superset_removed(void)
{
    dagdds_graph_t *graph = new_graph();
    dagdds_support_family_t result;
    const char *base_parent[] = {"base"};
    const char *alternatives[] = {"extended", "base"};
    const char *expected[] = {"e-base"};

    CHECK(graph != NULL);
    CHECK(dagdds_graph_add_node(
              graph, DAGDDS_NODE_ROOT_GRANT,
              "base", "e-base", NULL, 0U) == DAGDDS_GRAPH_OK);
    CHECK(dagdds_graph_add_node(
              graph, DAGDDS_NODE_SEQUENTIAL_GRANT,
              "extended", "e-extra", base_parent, 1U) ==
          DAGDDS_GRAPH_OK);
    CHECK(dagdds_graph_add_node(
              graph, DAGDDS_NODE_OR,
              "target", NULL, alternatives, 2U) ==
          DAGDDS_GRAPH_OK);
    CHECK(dagdds_graph_evaluate(graph, "target", &result) ==
          DAGDDS_GRAPH_OK);
    CHECK(result.support_count == 1U);
    CHECK(support_equals(&result.supports[0], expected, 1U));

    free(graph);
    return true;
}

static bool test_revocation_precision(void)
{
    dagdds_graph_t *graph = new_graph();
    dagdds_support_family_t result;
    const char *alternatives[] = {"path-a", "path-b"};
    const char *revoke_a[] = {"e-a"};
    const char *revoke_all[] = {"e-a", "e-b"};
    bool active = false;

    CHECK(graph != NULL);
    CHECK(dagdds_graph_add_node(
              graph, DAGDDS_NODE_ROOT_GRANT,
              "path-a", "e-a", NULL, 0U) == DAGDDS_GRAPH_OK);
    CHECK(dagdds_graph_add_node(
              graph, DAGDDS_NODE_ROOT_GRANT,
              "path-b", "e-b", NULL, 0U) == DAGDDS_GRAPH_OK);
    CHECK(dagdds_graph_add_node(
              graph, DAGDDS_NODE_OR,
              "target", NULL, alternatives, 2U) ==
          DAGDDS_GRAPH_OK);
    CHECK(dagdds_graph_evaluate(graph, "target", &result) ==
          DAGDDS_GRAPH_OK);

    CHECK(dagdds_support_family_is_active(
              &result, revoke_a, 1U, &active) == DAGDDS_GRAPH_OK);
    CHECK(active);

    CHECK(dagdds_support_family_is_active(
              &result, revoke_all, 2U, &active) ==
          DAGDDS_GRAPH_OK);
    CHECK(!active);

    result.supports[1].edge_count = 0U;
    active = true;

    CHECK(dagdds_support_family_is_active(
              &result, NULL, 0U, &active) ==
          DAGDDS_GRAPH_INVALID_ARGUMENT);
    CHECK(!active);

    free(graph);
    return true;
}

static bool test_missing_predecessor(void)
{
    dagdds_graph_t *graph = new_graph();
    dagdds_support_family_t result;
    const char *predecessors[] = {"owner", "missing-vendor"};

    CHECK(graph != NULL);
    CHECK(dagdds_graph_add_node(
              graph, DAGDDS_NODE_ROOT_GRANT,
              "owner", "e-owner", NULL, 0U) == DAGDDS_GRAPH_OK);
    CHECK(dagdds_graph_add_node(
              graph, DAGDDS_NODE_AND,
              "target", NULL, predecessors, 2U) ==
          DAGDDS_GRAPH_OK);
    CHECK(dagdds_graph_evaluate(graph, "target", &result) ==
          DAGDDS_GRAPH_MISSING_PREDECESSOR);
    CHECK(result.support_count == 0U);

    free(graph);
    return true;
}

static bool test_cycle_rejected(void)
{
    dagdds_graph_t *graph = new_graph();
    dagdds_support_family_t result;
    const char *a_predecessor[] = {"node-b"};
    const char *b_predecessor[] = {"node-a"};

    CHECK(graph != NULL);
    CHECK(dagdds_graph_add_node(
              graph, DAGDDS_NODE_OR,
              "node-a", NULL, a_predecessor, 1U) ==
          DAGDDS_GRAPH_OK);
    CHECK(dagdds_graph_add_node(
              graph, DAGDDS_NODE_OR,
              "node-b", NULL, b_predecessor, 1U) ==
          DAGDDS_GRAPH_OK);
    CHECK(dagdds_graph_evaluate(graph, "node-a", &result) ==
          DAGDDS_GRAPH_CYCLE);
    CHECK(result.support_count == 0U);

    free(graph);
    return true;
}

static bool test_duplicate_identifiers(void)
{
    dagdds_graph_t *graph = new_graph();
    const char *repeated[] = {"root", "root"};

    CHECK(graph != NULL);
    CHECK(dagdds_graph_add_node(
              graph, DAGDDS_NODE_ROOT_GRANT,
              "root", "e-root", NULL, 0U) == DAGDDS_GRAPH_OK);
    CHECK(dagdds_graph_add_node(
              graph, DAGDDS_NODE_ROOT_GRANT,
              "root", "e-other", NULL, 0U) ==
          DAGDDS_GRAPH_DUPLICATE_ID);
    CHECK(dagdds_graph_add_node(
              graph, DAGDDS_NODE_ROOT_GRANT,
              "other", "e-root", NULL, 0U) ==
          DAGDDS_GRAPH_DUPLICATE_ID);
    CHECK(dagdds_graph_add_node(
              graph, DAGDDS_NODE_AND,
              "duplicate-and", NULL, repeated, 2U) ==
          DAGDDS_GRAPH_DUPLICATE_ID);

    free(graph);
    return true;
}

static bool test_invalid_nodes_and_missing_target(void)
{
    dagdds_graph_t *graph = new_graph();
    dagdds_support_family_t result;
    const char *one_predecessor[] = {"root"};

    CHECK(graph != NULL);
    CHECK(dagdds_graph_add_node(
              graph, DAGDDS_NODE_ROOT_GRANT,
              "root", "e-root", NULL, 0U) == DAGDDS_GRAPH_OK);
    CHECK(dagdds_graph_add_node(
              graph, DAGDDS_NODE_AND,
              "invalid-and", NULL, one_predecessor, 1U) ==
          DAGDDS_GRAPH_INVALID_NODE);
    CHECK(dagdds_graph_evaluate(graph, "absent", &result) ==
          DAGDDS_GRAPH_NODE_NOT_FOUND);
    CHECK(result.support_count == 0U);

    free(graph);
    return true;
}

static bool test_node_limit_failure(void)
{
    dagdds_graph_t *graph = new_graph();
    size_t index;
    char node_id[DAGDDS_GRAPH_ID_CAPACITY];
    char edge_id[DAGDDS_GRAPH_ID_CAPACITY];

    CHECK(graph != NULL);

    for (index = 0U; index < DAGDDS_GRAPH_MAX_NODES; ++index) {
        (void)snprintf(node_id, sizeof(node_id),
                       "node-%zu", index);
        (void)snprintf(edge_id, sizeof(edge_id),
                       "edge-%zu", index);

        CHECK(dagdds_graph_add_node(
                  graph, DAGDDS_NODE_ROOT_GRANT,
                  node_id, edge_id, NULL, 0U) ==
              DAGDDS_GRAPH_OK);
    }

    CHECK(dagdds_graph_add_node(
              graph, DAGDDS_NODE_ROOT_GRANT,
              "overflow-node", "overflow-edge", NULL, 0U) ==
          DAGDDS_GRAPH_LIMIT_EXCEEDED);

    free(graph);
    return true;
}

static bool test_validation_evaluation_separation(void)
{
    dagdds_graph_t *graph = new_graph();
    dagdds_support_family_t result;
    const char *expected[] = {"e-target"};

    CHECK(graph != NULL);
    CHECK(dagdds_graph_add_node(
              graph, DAGDDS_NODE_ROOT_GRANT,
              "unrelated", "e-unrelated", NULL, 0U) ==
          DAGDDS_GRAPH_OK);
    CHECK(dagdds_graph_add_node(
              graph, DAGDDS_NODE_ROOT_GRANT,
              "target", "e-target", NULL, 0U) ==
          DAGDDS_GRAPH_OK);
    CHECK(dagdds_graph_validate(graph) == DAGDDS_GRAPH_OK);
    CHECK(dagdds_graph_evaluate_validated(
              graph, "target", &result) == DAGDDS_GRAPH_OK);
    CHECK(result.support_count == 1U);
    CHECK(support_equals(&result.supports[0], expected, 1U));

    free(graph);
    graph = new_graph();
    CHECK(graph != NULL);
    {
        const char *missing[] = {"absent"};
        CHECK(dagdds_graph_add_node(
                  graph, DAGDDS_NODE_ROOT_GRANT,
                  "target", "e-target", NULL, 0U) ==
              DAGDDS_GRAPH_OK);
        CHECK(dagdds_graph_add_node(
                  graph, DAGDDS_NODE_OR,
                  "invalid-unrelated", NULL, missing, 1U) ==
              DAGDDS_GRAPH_OK);
        CHECK(dagdds_graph_validate(graph) ==
              DAGDDS_GRAPH_MISSING_PREDECESSOR);
    }

    free(graph);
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
        {"sequential path", test_sequential_path},
        {"OR alternatives", test_or_alternatives},
        {"AND join", test_and_join},
        {"minimal support reduction",
         test_redundant_superset_removed},
        {"revocation precision", test_revocation_precision},
        {"missing predecessor", test_missing_predecessor},
        {"cycle rejection", test_cycle_rejected},
        {"duplicate identifiers", test_duplicate_identifiers},
        {"invalid node and missing target",
         test_invalid_nodes_and_missing_target},
        {"node limit failure", test_node_limit_failure},
        {"validation and target evaluation separation",
         test_validation_evaluation_separation}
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

    printf("DELEGATION GRAPH TESTS: PASS (%zu tests)\n",
           test_count);

    return EXIT_SUCCESS;
}
