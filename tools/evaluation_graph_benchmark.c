#define _POSIX_C_SOURCE 200809L

#include "authorization_runtime.h"

#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static uint64_t now_ns(void)
{
    struct timespec value;
    if (clock_gettime(CLOCK_MONOTONIC, &value) != 0) exit(EXIT_FAILURE);
    return (uint64_t)value.tv_sec * UINT64_C(1000000000) +
           (uint64_t)value.tv_nsec;
}

static void require_status(dagdds_graph_status_t status)
{
    if (status != DAGDDS_GRAPH_OK) {
        fprintf(stderr, "graph benchmark: %s\n",
                dagdds_graph_status_string(status));
        exit(EXIT_FAILURE);
    }
}

static void sequential(size_t nodes, size_t iteration)
{
    dagdds_graph_t *graph = calloc(1U, sizeof(*graph));
    dagdds_support_family_t *result = calloc(1U, sizeof(*result));
    char node_ids[DAGDDS_GRAPH_MAX_NODES][DAGDDS_GRAPH_ID_CAPACITY];
    char edge_ids[DAGDDS_GRAPH_MAX_NODES][DAGDDS_GRAPH_ID_CAPACITY];
    size_t index;
    uint64_t start, elapsed;
    if (graph == NULL || result == NULL) exit(EXIT_FAILURE);
    dagdds_graph_init(graph);
    for (index = 0U; index < nodes; ++index) {
        const char *parents[1];
        snprintf(node_ids[index], sizeof(node_ids[index]), "node-%zu", index);
        snprintf(edge_ids[index], sizeof(edge_ids[index]), "edge-%zu", index);
        if (index == 0U)
            require_status(dagdds_graph_add_node(
                graph, DAGDDS_NODE_ROOT_GRANT, node_ids[index],
                edge_ids[index], NULL, 0U));
        else {
            parents[0] = node_ids[index - 1U];
            require_status(dagdds_graph_add_node(
                graph, DAGDDS_NODE_SEQUENTIAL_GRANT, node_ids[index],
                edge_ids[index], parents, 1U));
        }
    }
    start = now_ns();
    require_status(dagdds_graph_evaluate(
        graph, node_ids[nodes - 1U], result));
    elapsed = now_ns() - start;
    printf("graph_sequential,%zu,%zu,%" PRIu64 ",%zu,%zu\n",
           nodes, iteration, elapsed, result->support_count,
           sizeof(*graph) + sizeof(*result));
    free(result);
    free(graph);
}

static void graph_nodes(size_t nodes, size_t iteration)
{
    dagdds_graph_t *graph = calloc(1U, sizeof(*graph));
    dagdds_support_family_t *result = calloc(1U, sizeof(*result));
    char node_id[DAGDDS_GRAPH_ID_CAPACITY];
    char edge_id[DAGDDS_GRAPH_ID_CAPACITY];
    char target_id[DAGDDS_GRAPH_ID_CAPACITY] = {0};
    size_t index;
    uint64_t start, elapsed;
    if (graph == NULL || result == NULL) exit(EXIT_FAILURE);
    dagdds_graph_init(graph);
    for (index = 0U; index < nodes; ++index) {
        snprintf(node_id, sizeof(node_id), "node-%zu", index);
        snprintf(edge_id, sizeof(edge_id), "edge-%zu", index);
        require_status(dagdds_graph_add_node(
            graph, DAGDDS_NODE_ROOT_GRANT,
            node_id, edge_id, NULL, 0U));
        if (index + 1U == nodes)
            snprintf(target_id, sizeof(target_id), "%s", node_id);
    }
    start = now_ns();
    require_status(dagdds_graph_evaluate(graph, target_id, result));
    elapsed = now_ns() - start;
    printf("graph_nodes,%zu,%zu,%" PRIu64 ",%zu,%zu\n",
           nodes, iteration, elapsed, result->support_count,
           sizeof(*graph) + sizeof(*result));
    free(result);
    free(graph);
}

static void support_product(size_t branches, size_t iteration)
{
    dagdds_graph_t *graph = calloc(1U, sizeof(*graph));
    dagdds_support_family_t *result = calloc(1U, sizeof(*result));
    char root_ids[14][2][DAGDDS_GRAPH_ID_CAPACITY];
    char edge_ids[14][2][DAGDDS_GRAPH_ID_CAPACITY];
    char or_ids[14][DAGDDS_GRAPH_ID_CAPACITY];
    const char *and_parents[14];
    size_t branch, alternative;
    uint64_t start, elapsed;
    if (graph == NULL || result == NULL || branches > 7U)
        exit(EXIT_FAILURE);
    dagdds_graph_init(graph);
    for (branch = 0U; branch < branches; ++branch) {
        const char *or_parents[2];
        for (alternative = 0U; alternative < 2U; ++alternative) {
            snprintf(root_ids[branch][alternative],
                     sizeof(root_ids[branch][alternative]),
                     "root-%zu-%zu", branch, alternative);
            snprintf(edge_ids[branch][alternative],
                     sizeof(edge_ids[branch][alternative]),
                     "edge-%zu-%zu", branch, alternative);
            require_status(dagdds_graph_add_node(
                graph, DAGDDS_NODE_ROOT_GRANT,
                root_ids[branch][alternative],
                edge_ids[branch][alternative], NULL, 0U));
            or_parents[alternative] = root_ids[branch][alternative];
        }
        snprintf(or_ids[branch], sizeof(or_ids[branch]),
                 "or-%zu", branch);
        require_status(dagdds_graph_add_node(
            graph, DAGDDS_NODE_OR, or_ids[branch], NULL, or_parents, 2U));
        and_parents[branch] = or_ids[branch];
    }
    require_status(dagdds_graph_add_node(
        graph, branches == 1U ? DAGDDS_NODE_OR : DAGDDS_NODE_AND,
        "target", NULL, and_parents, branches));
    start = now_ns();
    require_status(dagdds_graph_evaluate(graph, "target", result));
    elapsed = now_ns() - start;
    printf("support_product,%zu,%zu,%" PRIu64 ",%zu,%zu\n",
           branches, iteration, elapsed, result->support_count,
           sizeof(*graph) + sizeof(*result));
    free(result);
    free(graph);
}

static void revocation(size_t bindings, size_t iteration)
{
    dagdds_grant_bundle_t *bundle = calloc(1U, sizeof(*bundle));
    dagdds_authorization_runtime_t *runtime = NULL;
    dagdds_authorization_evaluation_t evaluation;
    char node_ids[DAGDDS_GRANT_MAX_BINDINGS][DAGDDS_GRAPH_ID_CAPACITY];
    char edge_ids[DAGDDS_GRANT_MAX_BINDINGS][DAGDDS_GRAPH_ID_CAPACITY];
    const char *revoked[1];
    size_t index, recomputed = 0U;
    uint64_t start, incremental_ns, full_ns;
    if (bundle == NULL) exit(EXIT_FAILURE);
    dagdds_graph_init(&bundle->graph);
    bundle->verified = true;
    bundle->graph_epoch = 1U;
    bundle->binding_count = bindings;
    for (index = 0U; index < bindings; ++index) {
        snprintf(node_ids[index], sizeof(node_ids[index]), "node-%zu", index);
        snprintf(edge_ids[index], sizeof(edge_ids[index]), "edge-%zu", index);
        require_status(dagdds_graph_add_node(
            &bundle->graph, DAGDDS_NODE_ROOT_GRANT,
            node_ids[index], edge_ids[index], NULL, 0U));
        snprintf(bundle->bindings[index].asset_id,
                 sizeof(bundle->bindings[index].asset_id), "asset");
        snprintf(bundle->bindings[index].subject,
                 sizeof(bundle->bindings[index].subject), "subject-%zu", index);
        snprintf(bundle->bindings[index].operation,
                 sizeof(bundle->bindings[index].operation), "operate");
        snprintf(bundle->bindings[index].target_node,
                 sizeof(bundle->bindings[index].target_node), "%s",
                 node_ids[index]);
    }
    if (dagdds_authorization_runtime_create(
            bundle, NULL, 0U, 1U, &runtime) != DAGDDS_AUTHORIZATION_OK)
        exit(EXIT_FAILURE);
    revoked[0] = edge_ids[bindings / 2U];
    start = now_ns();
    if (dagdds_authorization_runtime_update(
            runtime, revoked, 1U, 2U, &recomputed) !=
        DAGDDS_AUTHORIZATION_OK)
        exit(EXIT_FAILURE);
    incremental_ns = now_ns() - start;
    start = now_ns();
    for (index = 0U; index < bindings; ++index)
        if (dagdds_authorization_evaluate_bundle(
                bundle, "asset", bundle->bindings[index].subject,
                "operate", revoked, 1U, 2U, &evaluation) !=
            DAGDDS_AUTHORIZATION_OK)
            exit(EXIT_FAILURE);
    full_ns = now_ns() - start;
    printf("revocation_incremental,%zu,%zu,%" PRIu64 ",%zu,%zu\n",
           bindings, iteration, incremental_ns, recomputed, sizeof(*bundle));
    printf("revocation_full,%zu,%zu,%" PRIu64 ",%zu,%zu\n",
           bindings, iteration, full_ns, bindings, sizeof(*bundle));
    dagdds_authorization_runtime_free(runtime);
    free(bundle);
}

int main(int argc, char **argv)
{
    const size_t repetitions = argc == 2 ? (size_t)strtoul(argv[1], NULL, 10) : 200U;
    const size_t node_sizes[] = {8U, 16U, 32U, 64U, 128U};
    const size_t sequential_sizes[] = {8U, 16U, 32U};
    const size_t binding_sizes[] = {2U, 4U, 8U, 16U, 32U};
    size_t repetition, index, branches;
    if (repetitions == 0U) return EXIT_FAILURE;
    puts("benchmark,parameter,iteration,latency_ns,count,static_bytes");
    for (repetition = 0U; repetition < repetitions; ++repetition) {
        for (index = 0U;
             index < sizeof(node_sizes) / sizeof(node_sizes[0]);
             ++index)
            graph_nodes(node_sizes[index], repetition);
        for (index = 0U;
             index < sizeof(sequential_sizes) /
                         sizeof(sequential_sizes[0]);
             ++index)
            sequential(sequential_sizes[index], repetition);
        for (branches = 1U; branches <= 7U; ++branches)
            support_product(branches, repetition);
        for (index = 0U;
             index < sizeof(binding_sizes) / sizeof(binding_sizes[0]);
             ++index)
            revocation(binding_sizes[index], repetition);
    }
    return EXIT_SUCCESS;
}
