#define _POSIX_C_SOURCE 200809L

#include "authorization_runtime.h"

#include <inttypes.h>
#include <stdbool.h>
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

static void print_measurement(const char *benchmark, size_t parameter,
                              size_t iteration, uint64_t elapsed,
                              size_t count, size_t static_bytes)
{
    printf("%s,%zu,%zu,%" PRIu64 ",%zu,%zu\n",
           benchmark, parameter, iteration, elapsed, count, static_bytes);
}

static void build_independent_roots(dagdds_graph_t *graph, size_t nodes,
                                    char target[DAGDDS_GRAPH_ID_CAPACITY])
{
    char node_id[DAGDDS_GRAPH_ID_CAPACITY];
    char edge_id[DAGDDS_GRAPH_ID_CAPACITY];
    size_t index;

    dagdds_graph_init(graph);
    for (index = 0U; index < nodes; ++index) {
        snprintf(node_id, sizeof(node_id), "node-%zu", index);
        snprintf(edge_id, sizeof(edge_id), "edge-%zu", index);
        require_status(dagdds_graph_add_node(
            graph, DAGDDS_NODE_ROOT_GRANT,
            node_id, edge_id, NULL, 0U));
        if (index + 1U == nodes)
            snprintf(target, DAGDDS_GRAPH_ID_CAPACITY, "%s", node_id);
    }
}

static void validation_and_target(size_t nodes, size_t iteration)
{
    dagdds_graph_t *graph = calloc(1U, sizeof(*graph));
    dagdds_support_family_t *result = calloc(1U, sizeof(*result));
    char target[DAGDDS_GRAPH_ID_CAPACITY] = {0};
    uint64_t start, validation_ns, target_ns;

    if (graph == NULL || result == NULL) exit(EXIT_FAILURE);
    build_independent_roots(graph, nodes, target);

    start = now_ns();
    require_status(dagdds_graph_validate(graph));
    validation_ns = now_ns() - start;

    start = now_ns();
    require_status(dagdds_graph_evaluate_validated(
        graph, target, result));
    target_ns = now_ns() - start;

    print_measurement("graph_validation", nodes, iteration,
                      validation_ns, graph->node_count,
                      sizeof(*graph) + sizeof(*result));
    print_measurement("graph_target_evaluation", nodes, iteration,
                      target_ns, result->support_count,
                      sizeof(*graph) + sizeof(*result));
    free(result);
    free(graph);
}

static void topology_chain(size_t nodes, size_t iteration)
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
        snprintf(node_ids[index], sizeof(node_ids[index]),
                 "chain-node-%zu", index);
        snprintf(edge_ids[index], sizeof(edge_ids[index]),
                 "chain-edge-%zu", index);
        if (index == 0U) {
            require_status(dagdds_graph_add_node(
                graph, DAGDDS_NODE_ROOT_GRANT, node_ids[index],
                edge_ids[index], NULL, 0U));
        } else {
            parents[0] = node_ids[index - 1U];
            require_status(dagdds_graph_add_node(
                graph, DAGDDS_NODE_SEQUENTIAL_GRANT, node_ids[index],
                edge_ids[index], parents, 1U));
        }
    }
    require_status(dagdds_graph_validate(graph));
    start = now_ns();
    require_status(dagdds_graph_evaluate_validated(
        graph, node_ids[nodes - 1U], result));
    elapsed = now_ns() - start;
    print_measurement("topology_chain", nodes, iteration, elapsed,
                      result->support_count,
                      sizeof(*graph) + sizeof(*result));
    free(result);
    free(graph);
}

static void topology_or(size_t alternatives, size_t iteration)
{
    dagdds_graph_t *graph = calloc(1U, sizeof(*graph));
    dagdds_support_family_t *result = calloc(1U, sizeof(*result));
    char roots[DAGDDS_GRAPH_MAX_PREDECESSORS][DAGDDS_GRAPH_ID_CAPACITY];
    char edges[DAGDDS_GRAPH_MAX_PREDECESSORS][DAGDDS_GRAPH_ID_CAPACITY];
    const char *parents[DAGDDS_GRAPH_MAX_PREDECESSORS];
    size_t index;
    uint64_t start, elapsed;

    if (graph == NULL || result == NULL ||
        alternatives > DAGDDS_GRAPH_MAX_PREDECESSORS)
        exit(EXIT_FAILURE);
    dagdds_graph_init(graph);
    for (index = 0U; index < alternatives; ++index) {
        snprintf(roots[index], sizeof(roots[index]), "or-root-%zu", index);
        snprintf(edges[index], sizeof(edges[index]), "or-edge-%zu", index);
        require_status(dagdds_graph_add_node(
            graph, DAGDDS_NODE_ROOT_GRANT,
            roots[index], edges[index], NULL, 0U));
        parents[index] = roots[index];
    }
    require_status(dagdds_graph_add_node(
        graph, DAGDDS_NODE_OR, "or-target", NULL,
        parents, alternatives));
    require_status(dagdds_graph_validate(graph));
    start = now_ns();
    require_status(dagdds_graph_evaluate_validated(
        graph, "or-target", result));
    elapsed = now_ns() - start;
    print_measurement("topology_or", alternatives, iteration, elapsed,
                      result->support_count,
                      sizeof(*graph) + sizeof(*result));
    free(result);
    free(graph);
}

static void topology_and(size_t branches, size_t iteration)
{
    dagdds_graph_t *graph = calloc(1U, sizeof(*graph));
    dagdds_support_family_t *result = calloc(1U, sizeof(*result));
    char roots[DAGDDS_GRAPH_MAX_PREDECESSORS][DAGDDS_GRAPH_ID_CAPACITY];
    char edges[DAGDDS_GRAPH_MAX_PREDECESSORS][DAGDDS_GRAPH_ID_CAPACITY];
    const char *parents[DAGDDS_GRAPH_MAX_PREDECESSORS];
    size_t index;
    uint64_t start, elapsed;

    if (graph == NULL || result == NULL ||
        branches > DAGDDS_GRAPH_MAX_PREDECESSORS)
        exit(EXIT_FAILURE);
    dagdds_graph_init(graph);
    for (index = 0U; index < branches; ++index) {
        snprintf(roots[index], sizeof(roots[index]), "and-root-%zu", index);
        snprintf(edges[index], sizeof(edges[index]), "and-edge-%zu", index);
        require_status(dagdds_graph_add_node(
            graph, DAGDDS_NODE_ROOT_GRANT,
            roots[index], edges[index], NULL, 0U));
        parents[index] = roots[index];
    }
    require_status(dagdds_graph_add_node(
        graph, DAGDDS_NODE_AND, "and-target", NULL, parents, branches));
    require_status(dagdds_graph_validate(graph));
    start = now_ns();
    require_status(dagdds_graph_evaluate_validated(
        graph, "and-target", result));
    elapsed = now_ns() - start;
    print_measurement("topology_and", branches, iteration, elapsed,
                      result->support_count,
                      sizeof(*graph) + sizeof(*result));
    free(result);
    free(graph);
}

static void topology_mixed(size_t branches, size_t iteration)
{
    dagdds_graph_t *graph = calloc(1U, sizeof(*graph));
    dagdds_support_family_t *result = calloc(1U, sizeof(*result));
    char root_ids[7][2][DAGDDS_GRAPH_ID_CAPACITY];
    char edge_ids[7][2][DAGDDS_GRAPH_ID_CAPACITY];
    char or_ids[7][DAGDDS_GRAPH_ID_CAPACITY];
    const char *and_parents[7];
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
                     "mixed-root-%zu-%zu", branch, alternative);
            snprintf(edge_ids[branch][alternative],
                     sizeof(edge_ids[branch][alternative]),
                     "mixed-edge-%zu-%zu", branch, alternative);
            require_status(dagdds_graph_add_node(
                graph, DAGDDS_NODE_ROOT_GRANT,
                root_ids[branch][alternative],
                edge_ids[branch][alternative], NULL, 0U));
            or_parents[alternative] = root_ids[branch][alternative];
        }
        snprintf(or_ids[branch], sizeof(or_ids[branch]),
                 "mixed-or-%zu", branch);
        require_status(dagdds_graph_add_node(
            graph, DAGDDS_NODE_OR, or_ids[branch], NULL,
            or_parents, 2U));
        and_parents[branch] = or_ids[branch];
    }
    require_status(dagdds_graph_add_node(
        graph, branches == 1U ? DAGDDS_NODE_OR : DAGDDS_NODE_AND,
        "mixed-target", NULL, and_parents, branches));
    require_status(dagdds_graph_validate(graph));
    start = now_ns();
    require_status(dagdds_graph_evaluate_validated(
        graph, "mixed-target", result));
    elapsed = now_ns() - start;
    print_measurement("topology_mixed", branches, iteration, elapsed,
                      result->support_count,
                      sizeof(*graph) + sizeof(*result));
    free(result);
    free(graph);
}

static void build_selectivity_bundle(
    dagdds_grant_bundle_t *bundle, size_t bindings, size_t affected,
    char edge_ids[DAGDDS_GRANT_MAX_BINDINGS]
                 [DAGDDS_GRAPH_ID_CAPACITY])
{
    char node_ids[DAGDDS_GRANT_MAX_BINDINGS]
                 [DAGDDS_GRAPH_ID_CAPACITY];
    size_t index;

    dagdds_graph_init(&bundle->graph);
    bundle->verified = true;
    bundle->graph_epoch = 1U;
    bundle->binding_count = bindings;
    require_status(dagdds_graph_add_node(
        &bundle->graph, DAGDDS_NODE_ROOT_GRANT,
        "shared-root", "shared-edge", NULL, 0U));
    for (index = 0U; index < bindings; ++index) {
        snprintf(node_ids[index], sizeof(node_ids[index]),
                 "binding-node-%zu", index);
        snprintf(edge_ids[index], sizeof(edge_ids[index]),
                 "binding-edge-%zu", index);
        if (index < affected) {
            const char *parent[] = {"shared-root"};
            require_status(dagdds_graph_add_node(
                &bundle->graph, DAGDDS_NODE_SEQUENTIAL_GRANT,
                node_ids[index], edge_ids[index], parent, 1U));
        } else {
            require_status(dagdds_graph_add_node(
                &bundle->graph, DAGDDS_NODE_ROOT_GRANT,
                node_ids[index], edge_ids[index], NULL, 0U));
        }
        snprintf(bundle->bindings[index].asset_id,
                 sizeof(bundle->bindings[index].asset_id), "asset");
        snprintf(bundle->bindings[index].subject,
                 sizeof(bundle->bindings[index].subject),
                 "subject-%zu", index);
        snprintf(bundle->bindings[index].operation,
                 sizeof(bundle->bindings[index].operation), "operate");
        snprintf(bundle->bindings[index].target_node,
                 sizeof(bundle->bindings[index].target_node),
                 "%s", node_ids[index]);
    }
    require_status(dagdds_graph_validate(&bundle->graph));
}

static uint64_t cached_full_scan(
    const dagdds_support_family_t *supports, size_t binding_count,
    const char *const revoked[], bool active[], size_t *scanned)
{
    uint64_t start = now_ns();
    size_t index;

    *scanned = 0U;
    for (index = 0U; index < binding_count; ++index) {
        require_status(dagdds_support_family_is_active(
            &supports[index], revoked, 1U, &active[index]));
        ++*scanned;
    }
    return now_ns() - start;
}

static uint64_t cached_indexed_scan(
    const dagdds_dependency_index_t *dependency_index,
    const dagdds_support_family_t *supports, size_t binding_count,
    const char *const revoked[], bool active[], size_t *scanned)
{
    bool affected[DAGDDS_DEPENDENCY_MAX_TARGETS];
    uint64_t start = now_ns();
    size_t index;

    require_status(dagdds_dependency_index_affected(
        dependency_index, revoked, 1U, affected));
    *scanned = 0U;
    for (index = 0U; index < binding_count; ++index) {
        if (!affected[index]) continue;
        require_status(dagdds_support_family_is_active(
            &supports[index], revoked, 1U, &active[index]));
        ++*scanned;
    }
    return now_ns() - start;
}

static void revocation_selectivity(size_t bindings, size_t affected,
                                   size_t iteration)
{
    dagdds_grant_bundle_t *bundle = calloc(1U, sizeof(*bundle));
    dagdds_support_family_t *supports = NULL;
    dagdds_dependency_index_t *dependency_index = NULL;
    char edge_ids[DAGDDS_GRANT_MAX_BINDINGS]
                 [DAGDDS_GRAPH_ID_CAPACITY];
    const char *revoked[] = {"shared-edge"};
    bool indexed_active[DAGDDS_GRANT_MAX_BINDINGS];
    bool full_active[DAGDDS_GRANT_MAX_BINDINGS];
    size_t index, indexed_scanned, full_scanned;
    uint64_t indexed_ns, full_ns;
    char benchmark[64];
    size_t static_bytes;

    if (bundle == NULL || affected == 0U || affected > bindings)
        exit(EXIT_FAILURE);
    supports = calloc(bindings, sizeof(*supports));
    dependency_index = calloc(1U, sizeof(*dependency_index));
    if (supports == NULL || dependency_index == NULL) exit(EXIT_FAILURE);
    build_selectivity_bundle(bundle, bindings, affected, edge_ids);
    for (index = 0U; index < bindings; ++index) {
        require_status(dagdds_graph_evaluate_validated(
            &bundle->graph, bundle->bindings[index].target_node,
            &supports[index]));
        indexed_active[index] = true;
        full_active[index] = true;
    }
    require_status(dagdds_dependency_index_build(
        bundle, dependency_index));

    if (iteration % 2U == 0U) {
        indexed_ns = cached_indexed_scan(
            dependency_index, supports, bindings, revoked,
            indexed_active, &indexed_scanned);
        full_ns = cached_full_scan(
            supports, bindings, revoked, full_active, &full_scanned);
    } else {
        full_ns = cached_full_scan(
            supports, bindings, revoked, full_active, &full_scanned);
        indexed_ns = cached_indexed_scan(
            dependency_index, supports, bindings, revoked,
            indexed_active, &indexed_scanned);
    }
    if (indexed_scanned != affected || full_scanned != bindings)
        exit(EXIT_FAILURE);
    for (index = 0U; index < bindings; ++index) {
        if (indexed_active[index] != full_active[index] ||
            full_active[index] != (index >= affected))
            exit(EXIT_FAILURE);
    }

    static_bytes = sizeof(*bundle) +
                   bindings * sizeof(*supports) +
                   sizeof(*dependency_index);
    snprintf(benchmark, sizeof(benchmark),
             "revocation_indexed_affected_%zu", affected);
    print_measurement(benchmark, bindings, iteration, indexed_ns,
                      indexed_scanned, static_bytes);
    snprintf(benchmark, sizeof(benchmark),
             "revocation_full_scan_affected_%zu", affected);
    print_measurement(benchmark, bindings, iteration, full_ns,
                      full_scanned, static_bytes);
    free(dependency_index);
    free(supports);
    free(bundle);
}

static unsigned int population_count(uint32_t value)
{
    unsigned int count = 0U;
    while (value != 0U) {
        count += value & 1U;
        value >>= 1U;
    }
    return count;
}

static void availability_results(void)
{
    const size_t sizes[] = {1U, 2U, 4U, 8U, 16U};
    size_t size_index;

    puts("model,alternatives,revoked_paths,cases,authorized,false_denials");
    for (size_index = 0U;
         size_index < sizeof(sizes) / sizeof(sizes[0]);
         ++size_index) {
        size_t alternatives = sizes[size_index];
        size_t revoked_count;
        uint32_t limit = UINT32_C(1) << alternatives;
        dagdds_graph_t *graph = calloc(1U, sizeof(*graph));
        dagdds_support_family_t *supports = calloc(1U, sizeof(*supports));
        char roots[DAGDDS_GRAPH_MAX_PREDECESSORS]
                  [DAGDDS_GRAPH_ID_CAPACITY];
        char edges[DAGDDS_GRAPH_MAX_PREDECESSORS]
                  [DAGDDS_GRAPH_ID_CAPACITY];
        const char *parents[DAGDDS_GRAPH_MAX_PREDECESSORS];
        size_t path;

        if (graph == NULL || supports == NULL) exit(EXIT_FAILURE);
        dagdds_graph_init(graph);
        for (path = 0U; path < alternatives; ++path) {
            snprintf(roots[path], sizeof(roots[path]),
                     "availability-root-%zu", path);
            snprintf(edges[path], sizeof(edges[path]),
                     "availability-edge-%zu", path);
            require_status(dagdds_graph_add_node(
                graph, DAGDDS_NODE_ROOT_GRANT,
                roots[path], edges[path], NULL, 0U));
            parents[path] = roots[path];
        }
        require_status(dagdds_graph_add_node(
            graph, DAGDDS_NODE_OR, "availability-target", NULL,
            parents, alternatives));
        require_status(dagdds_graph_validate(graph));
        require_status(dagdds_graph_evaluate_validated(
            graph, "availability-target", supports));

        for (revoked_count = 0U;
             revoked_count <= alternatives;
             ++revoked_count) {
            uint64_t cases = 0U;
            uint64_t dagdds_authorized = 0U;
            uint64_t single_authorized = 0U;
            uint64_t blanket_authorized = 0U;
            uint64_t single_false_denials = 0U;
            uint64_t blanket_false_denials = 0U;
            uint32_t mask;

            for (mask = 0U; mask < limit; ++mask) {
                bool valid_path;
                bool dagdds_active = false;
                bool single_active;
                bool blanket_active;
                const char *revoked[DAGDDS_GRAPH_MAX_PREDECESSORS];
                size_t revoked_index = 0U;
                if (population_count(mask) != revoked_count) continue;
                for (path = 0U; path < alternatives; ++path)
                    if ((mask & (UINT32_C(1) << path)) != 0U)
                        revoked[revoked_index++] = edges[path];
                ++cases;
                valid_path = revoked_count < alternatives;
                require_status(dagdds_support_family_is_active(
                    supports, revoked, revoked_count, &dagdds_active));
                if (dagdds_active != valid_path) exit(EXIT_FAILURE);
                single_active = (mask & UINT32_C(1)) == 0U;
                blanket_active = revoked_count == 0U;
                dagdds_authorized += dagdds_active ? 1U : 0U;
                single_authorized += single_active ? 1U : 0U;
                blanket_authorized += blanket_active ? 1U : 0U;
                single_false_denials +=
                    valid_path && !single_active ? 1U : 0U;
                blanket_false_denials +=
                    valid_path && !blanket_active ? 1U : 0U;
            }
            printf("dagdds,%zu,%zu,%" PRIu64 ",%" PRIu64 ",0\n",
                   alternatives, revoked_count, cases,
                   dagdds_authorized);
            printf("single_proof,%zu,%zu,%" PRIu64 ",%" PRIu64
                   ",%" PRIu64 "\n",
                   alternatives, revoked_count, cases,
                   single_authorized, single_false_denials);
            printf("blanket_epoch,%zu,%zu,%" PRIu64 ",%" PRIu64
                   ",%" PRIu64 "\n",
                   alternatives, revoked_count, cases,
                   blanket_authorized, blanket_false_denials);
        }
        free(supports);
        free(graph);
    }
}

static void performance_results(size_t repetitions)
{
    const size_t node_sizes[] = {8U, 16U, 32U, 64U, 128U};
    const size_t topology_sizes[] = {2U, 4U, 8U, 16U};
    const size_t affected_sizes[] = {1U, 2U, 4U, 8U, 16U, 32U};
    size_t repetition, index, branches;

    puts("benchmark,parameter,iteration,latency_ns,count,static_bytes");
    for (repetition = 0U; repetition < repetitions; ++repetition) {
        for (index = 0U;
             index < sizeof(node_sizes) / sizeof(node_sizes[0]);
             ++index)
            validation_and_target(node_sizes[index], repetition);
        for (index = 0U;
             index < sizeof(topology_sizes) / sizeof(topology_sizes[0]);
             ++index) {
            topology_chain(topology_sizes[index], repetition);
            topology_or(topology_sizes[index], repetition);
            topology_and(topology_sizes[index], repetition);
        }
        for (branches = 1U; branches <= 7U; ++branches)
            topology_mixed(branches, repetition);
        for (index = 0U;
             index < sizeof(affected_sizes) / sizeof(affected_sizes[0]);
             ++index)
            revocation_selectivity(
                32U, affected_sizes[index], repetition);
    }
}

int main(int argc, char **argv)
{
    size_t repetitions = 200U;

    if (argc >= 2 && strcmp(argv[1], "availability") == 0) {
        if (argc != 2) return EXIT_FAILURE;
        availability_results();
        return EXIT_SUCCESS;
    }
    if (argc == 2) {
        repetitions = (size_t)strtoul(argv[1], NULL, 10);
    } else if (argc != 1) {
        return EXIT_FAILURE;
    }
    if (repetitions == 0U) return EXIT_FAILURE;
    performance_results(repetitions);
    return EXIT_SUCCESS;
}
