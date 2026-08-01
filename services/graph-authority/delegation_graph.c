#include "delegation_graph.h"

#include <stdlib.h>
#include <string.h>

static bool valid_id(const char *value)
{
    size_t length;

    if (value == NULL) {
        return false;
    }

    length = strlen(value);

    return length > 0U && length < DAGDDS_GRAPH_ID_CAPACITY;
}

static void copy_id(char destination[DAGDDS_GRAPH_ID_CAPACITY],
                    const char *source)
{
    size_t length = strlen(source);

    memcpy(destination, source, length + 1U);
}

static int compare_ids(const void *left, const void *right)
{
    return strcmp((const char *)left, (const char *)right);
}

static void canonicalize_support(dagdds_support_t *support)
{
    size_t read_index;
    size_t write_index;

    qsort(support->edges,
          support->edge_count,
          sizeof(support->edges[0]),
          compare_ids);

    write_index = 0U;

    for (read_index = 0U; read_index < support->edge_count; ++read_index) {
        if (write_index == 0U ||
            strcmp(support->edges[read_index],
                   support->edges[write_index - 1U]) != 0) {
            if (write_index != read_index) {
                memcpy(support->edges[write_index],
                       support->edges[read_index],
                       sizeof(support->edges[write_index]));
            }
            ++write_index;
        }
    }

    support->edge_count = write_index;
}

static bool support_is_subset(const dagdds_support_t *left,
                              const dagdds_support_t *right)
{
    size_t left_index = 0U;
    size_t right_index = 0U;

    while (left_index < left->edge_count &&
           right_index < right->edge_count) {
        int comparison = strcmp(left->edges[left_index],
                                right->edges[right_index]);

        if (comparison == 0) {
            ++left_index;
            ++right_index;
        } else if (comparison > 0) {
            ++right_index;
        } else {
            return false;
        }
    }

    return left_index == left->edge_count;
}

static dagdds_graph_status_t family_insert_minimal(
    dagdds_support_family_t *family,
    const dagdds_support_t *candidate_input)
{
    dagdds_support_t candidate = *candidate_input;
    size_t index;
    size_t write_index;

    canonicalize_support(&candidate);

    for (index = 0U; index < family->support_count; ++index) {
        if (support_is_subset(&family->supports[index], &candidate)) {
            return DAGDDS_GRAPH_OK;
        }
    }

    write_index = 0U;

    for (index = 0U; index < family->support_count; ++index) {
        if (!support_is_subset(&candidate, &family->supports[index])) {
            if (write_index != index) {
                family->supports[write_index] = family->supports[index];
            }
            ++write_index;
        }
    }

    family->support_count = write_index;

    if (family->support_count >= DAGDDS_GRAPH_MAX_SUPPORTS) {
        return DAGDDS_GRAPH_LIMIT_EXCEEDED;
    }

    family->supports[family->support_count] = candidate;
    ++family->support_count;

    return DAGDDS_GRAPH_OK;
}

static size_t find_node_index(const dagdds_graph_t *graph,
                              const char *node_id)
{
    size_t index;

    for (index = 0U; index < graph->node_count; ++index) {
        if (strcmp(graph->nodes[index].node_id, node_id) == 0) {
            return index;
        }
    }

    return DAGDDS_GRAPH_MAX_NODES;
}

static bool node_type_uses_edge(dagdds_node_type_t type)
{
    return type == DAGDDS_NODE_ROOT_GRANT ||
           type == DAGDDS_NODE_SEQUENTIAL_GRANT;
}

static size_t graph_edge_count(const dagdds_graph_t *graph)
{
    size_t count = 0U;
    size_t index;

    for (index = 0U; index < graph->node_count; ++index) {
        if (node_type_uses_edge(graph->nodes[index].type)) {
            ++count;
        }
    }

    return count;
}

void dagdds_graph_init(dagdds_graph_t *graph)
{
    if (graph != NULL) {
        memset(graph, 0, sizeof(*graph));
    }
}

dagdds_graph_status_t dagdds_graph_add_node(
    dagdds_graph_t *graph,
    dagdds_node_type_t type,
    const char *node_id,
    const char *edge_id,
    const char *const predecessor_ids[],
    size_t predecessor_count)
{
    dagdds_graph_node_t *node;
    size_t index;

    if (graph == NULL || !valid_id(node_id) ||
        predecessor_count > DAGDDS_GRAPH_MAX_PREDECESSORS) {
        return DAGDDS_GRAPH_INVALID_ARGUMENT;
    }

    switch (type) {
    case DAGDDS_NODE_ROOT_GRANT:
        if (!valid_id(edge_id) || predecessor_count != 0U) {
            return DAGDDS_GRAPH_INVALID_NODE;
        }
        break;

    case DAGDDS_NODE_SEQUENTIAL_GRANT:
        if (!valid_id(edge_id) || predecessor_count != 1U) {
            return DAGDDS_GRAPH_INVALID_NODE;
        }
        break;

    case DAGDDS_NODE_OR:
        if ((edge_id != NULL && edge_id[0] != '\0') ||
            predecessor_count < 1U) {
            return DAGDDS_GRAPH_INVALID_NODE;
        }
        break;

    case DAGDDS_NODE_AND:
        if ((edge_id != NULL && edge_id[0] != '\0') ||
            predecessor_count < 2U) {
            return DAGDDS_GRAPH_INVALID_NODE;
        }
        break;

    default:
        return DAGDDS_GRAPH_INVALID_NODE;
    }

    if (predecessor_count > 0U && predecessor_ids == NULL) {
        return DAGDDS_GRAPH_INVALID_ARGUMENT;
    }

    for (index = 0U; index < predecessor_count; ++index) {
        size_t earlier_index;

        if (!valid_id(predecessor_ids[index])) {
            return DAGDDS_GRAPH_INVALID_ARGUMENT;
        }

        for (earlier_index = 0U; earlier_index < index; ++earlier_index) {
            if (strcmp(predecessor_ids[earlier_index],
                       predecessor_ids[index]) == 0) {
                return DAGDDS_GRAPH_DUPLICATE_ID;
            }
        }
    }

    if (find_node_index(graph, node_id) != DAGDDS_GRAPH_MAX_NODES) {
        return DAGDDS_GRAPH_DUPLICATE_ID;
    }

    if (node_type_uses_edge(type)) {
        for (index = 0U; index < graph->node_count; ++index) {
            if (node_type_uses_edge(graph->nodes[index].type) &&
                strcmp(graph->nodes[index].edge_id, edge_id) == 0) {
                return DAGDDS_GRAPH_DUPLICATE_ID;
            }
        }

        if (graph_edge_count(graph) >= DAGDDS_GRAPH_MAX_EDGES) {
            return DAGDDS_GRAPH_LIMIT_EXCEEDED;
        }
    }

    if (graph->node_count >= DAGDDS_GRAPH_MAX_NODES) {
        return DAGDDS_GRAPH_LIMIT_EXCEEDED;
    }

    node = &graph->nodes[graph->node_count];
    memset(node, 0, sizeof(*node));

    copy_id(node->node_id, node_id);
    node->type = type;
    node->predecessor_count = predecessor_count;

    if (node_type_uses_edge(type)) {
        copy_id(node->edge_id, edge_id);
    }

    for (index = 0U; index < predecessor_count; ++index) {
        copy_id(node->predecessors[index], predecessor_ids[index]);
    }

    ++graph->node_count;

    return DAGDDS_GRAPH_OK;
}

static dagdds_graph_status_t support_add_edge(
    const dagdds_support_t *source,
    const char *edge_id,
    dagdds_support_t *result)
{
    size_t index;

    *result = *source;

    for (index = 0U; index < result->edge_count; ++index) {
        if (strcmp(result->edges[index], edge_id) == 0) {
            return DAGDDS_GRAPH_OK;
        }
    }

    if (result->edge_count >= DAGDDS_GRAPH_MAX_SUPPORT_EDGES) {
        return DAGDDS_GRAPH_LIMIT_EXCEEDED;
    }

    copy_id(result->edges[result->edge_count], edge_id);
    ++result->edge_count;
    canonicalize_support(result);

    return DAGDDS_GRAPH_OK;
}

static dagdds_graph_status_t support_union(
    const dagdds_support_t *left,
    const dagdds_support_t *right,
    dagdds_support_t *result)
{
    size_t index;
    dagdds_graph_status_t status;

    memset(result, 0, sizeof(*result));

    for (index = 0U; index < left->edge_count; ++index) {
        status = support_add_edge(result, left->edges[index], result);
        if (status != DAGDDS_GRAPH_OK) {
            return status;
        }
    }

    for (index = 0U; index < right->edge_count; ++index) {
        status = support_add_edge(result, right->edges[index], result);
        if (status != DAGDDS_GRAPH_OK) {
            return status;
        }
    }

    return DAGDDS_GRAPH_OK;
}

typedef struct {
    const dagdds_graph_t *graph;
    unsigned char state[DAGDDS_GRAPH_MAX_NODES];
    dagdds_support_family_t *memo[DAGDDS_GRAPH_MAX_NODES];
} evaluation_context_t;

static dagdds_graph_status_t evaluate_node(evaluation_context_t *context,
                                           size_t node_index);

static dagdds_graph_status_t evaluate_and_node(
    evaluation_context_t *context,
    const dagdds_graph_node_t *node,
    dagdds_support_family_t *result)
{
    dagdds_support_family_t *current;
    dagdds_support_family_t *next;
    dagdds_support_family_t *swap;
    dagdds_graph_status_t status = DAGDDS_GRAPH_OK;
    size_t predecessor_index;
    size_t left_index;
    size_t right_index;

    current = calloc(1U, sizeof(*current));
    next = calloc(1U, sizeof(*next));

    if (current == NULL || next == NULL) {
        free(current);
        free(next);
        return DAGDDS_GRAPH_LIMIT_EXCEEDED;
    }

    current->support_count = 1U;

    for (predecessor_index = 0U;
         predecessor_index < node->predecessor_count;
         ++predecessor_index) {
        size_t resolved_index = find_node_index(
            context->graph,
            node->predecessors[predecessor_index]);

        if (resolved_index == DAGDDS_GRAPH_MAX_NODES) {
            status = DAGDDS_GRAPH_MISSING_PREDECESSOR;
            break;
        }

        status = evaluate_node(context, resolved_index);
        if (status != DAGDDS_GRAPH_OK) {
            break;
        }

        memset(next, 0, sizeof(*next));

        for (left_index = 0U;
             left_index < current->support_count;
             ++left_index) {
            for (right_index = 0U;
                 right_index <
                     context->memo[resolved_index]->support_count;
                 ++right_index) {
                dagdds_support_t combined;

                status = support_union(
                    &current->supports[left_index],
                    &context->memo[resolved_index]
                         ->supports[right_index],
                    &combined);

                if (status == DAGDDS_GRAPH_OK) {
                    status = family_insert_minimal(next, &combined);
                }

                if (status != DAGDDS_GRAPH_OK) {
                    break;
                }
            }

            if (status != DAGDDS_GRAPH_OK) {
                break;
            }
        }

        if (status != DAGDDS_GRAPH_OK) {
            break;
        }

        swap = current;
        current = next;
        next = swap;
    }

    if (status == DAGDDS_GRAPH_OK) {
        *result = *current;
    }

    free(current);
    free(next);

    return status;
}

static dagdds_graph_status_t evaluate_node(evaluation_context_t *context,
                                           size_t node_index)
{
    const dagdds_graph_node_t *node;
    dagdds_support_family_t *family;
    dagdds_graph_status_t status = DAGDDS_GRAPH_OK;
    size_t predecessor_index;
    size_t support_index;

    if (context->state[node_index] == 2U) {
        return DAGDDS_GRAPH_OK;
    }

    if (context->state[node_index] == 1U) {
        return DAGDDS_GRAPH_CYCLE;
    }

    context->state[node_index] = 1U;
    node = &context->graph->nodes[node_index];
    if (context->memo[node_index] == NULL) {
        context->memo[node_index] = calloc(1U, sizeof(*family));
        if (context->memo[node_index] == NULL) {
            context->state[node_index] = 0U;
            return DAGDDS_GRAPH_LIMIT_EXCEEDED;
        }
    }
    family = context->memo[node_index];
    memset(family, 0, sizeof(*family));

    switch (node->type) {
    case DAGDDS_NODE_ROOT_GRANT: {
        dagdds_support_t support = {0};

        status = support_add_edge(&support, node->edge_id, &support);
        if (status == DAGDDS_GRAPH_OK) {
            status = family_insert_minimal(family, &support);
        }
        break;
    }

    case DAGDDS_NODE_SEQUENTIAL_GRANT: {
        size_t resolved_index = find_node_index(
            context->graph,
            node->predecessors[0]);

        if (resolved_index == DAGDDS_GRAPH_MAX_NODES) {
            status = DAGDDS_GRAPH_MISSING_PREDECESSOR;
            break;
        }

        status = evaluate_node(context, resolved_index);
        if (status != DAGDDS_GRAPH_OK) {
            break;
        }

        for (support_index = 0U;
             support_index <
                 context->memo[resolved_index]->support_count;
             ++support_index) {
            dagdds_support_t extended;

            status = support_add_edge(
                &context->memo[resolved_index]
                     ->supports[support_index],
                node->edge_id,
                &extended);

            if (status == DAGDDS_GRAPH_OK) {
                status = family_insert_minimal(family, &extended);
            }

            if (status != DAGDDS_GRAPH_OK) {
                break;
            }
        }
        break;
    }

    case DAGDDS_NODE_OR:
        for (predecessor_index = 0U;
             predecessor_index < node->predecessor_count;
             ++predecessor_index) {
            size_t resolved_index = find_node_index(
                context->graph,
                node->predecessors[predecessor_index]);

            if (resolved_index == DAGDDS_GRAPH_MAX_NODES) {
                status = DAGDDS_GRAPH_MISSING_PREDECESSOR;
                break;
            }

            status = evaluate_node(context, resolved_index);
            if (status != DAGDDS_GRAPH_OK) {
                break;
            }

            for (support_index = 0U;
                 support_index <
                     context->memo[resolved_index]->support_count;
                 ++support_index) {
                status = family_insert_minimal(
                    family,
                    &context->memo[resolved_index]
                         ->supports[support_index]);

                if (status != DAGDDS_GRAPH_OK) {
                    break;
                }
            }

            if (status != DAGDDS_GRAPH_OK) {
                break;
            }
        }
        break;

    case DAGDDS_NODE_AND:
        status = evaluate_and_node(context, node, family);
        break;

    default:
        status = DAGDDS_GRAPH_INVALID_NODE;
        break;
    }

    if (status == DAGDDS_GRAPH_OK) {
        context->state[node_index] = 2U;
    } else {
        context->state[node_index] = 0U;
        memset(family, 0, sizeof(*family));
    }

    return status;
}

static int compare_supports(const void *left_value,
                            const void *right_value)
{
    const dagdds_support_t *left = left_value;
    const dagdds_support_t *right = right_value;
    size_t index;
    size_t common_count =
        left->edge_count < right->edge_count
            ? left->edge_count
            : right->edge_count;

    for (index = 0U; index < common_count; ++index) {
        int comparison = strcmp(left->edges[index],
                                right->edges[index]);

        if (comparison != 0) {
            return comparison;
        }
    }

    if (left->edge_count < right->edge_count) {
        return -1;
    }

    if (left->edge_count > right->edge_count) {
        return 1;
    }

    return 0;
}

static void evaluation_context_fini(evaluation_context_t *context)
{
    size_t index;

    for (index = 0U; index < DAGDDS_GRAPH_MAX_NODES; ++index) {
        free(context->memo[index]);
        context->memo[index] = NULL;
    }
}

static dagdds_graph_status_t evaluate_graph(
    const dagdds_graph_t *graph,
    const char *target_node_id,
    dagdds_support_family_t *result,
    bool validate_all_nodes)
{
    evaluation_context_t context;
    dagdds_graph_status_t status = DAGDDS_GRAPH_OK;
    size_t target_index;
    size_t index;

    if (result != NULL) {
        memset(result, 0, sizeof(*result));
    }

    if (graph == NULL || result == NULL || !valid_id(target_node_id)) {
        return DAGDDS_GRAPH_INVALID_ARGUMENT;
    }

    if (graph->node_count > DAGDDS_GRAPH_MAX_NODES) {
        return DAGDDS_GRAPH_LIMIT_EXCEEDED;
    }

    target_index = find_node_index(graph, target_node_id);

    if (target_index == DAGDDS_GRAPH_MAX_NODES) {
        return DAGDDS_GRAPH_NODE_NOT_FOUND;
    }

    memset(&context, 0, sizeof(context));
    context.graph = graph;

    if (validate_all_nodes) {
        for (index = 0U; index < graph->node_count; ++index) {
            status = evaluate_node(&context, index);

            if (status != DAGDDS_GRAPH_OK) {
                break;
            }
        }
    } else {
        status = evaluate_node(&context, target_index);
    }

    if (status == DAGDDS_GRAPH_OK) {
        *result = *context.memo[target_index];

        qsort(result->supports,
              result->support_count,
              sizeof(result->supports[0]),
              compare_supports);
    }

    evaluation_context_fini(&context);

    return status;
}

dagdds_graph_status_t dagdds_graph_evaluate(
    const dagdds_graph_t *graph,
    const char *target_node_id,
    dagdds_support_family_t *result)
{
    return evaluate_graph(graph, target_node_id, result, true);
}

dagdds_graph_status_t dagdds_graph_validate(const dagdds_graph_t *graph)
{
    dagdds_support_family_t result;

    if (graph == NULL || graph->node_count == 0U) {
        return DAGDDS_GRAPH_INVALID_ARGUMENT;
    }

    return evaluate_graph(
        graph, graph->nodes[graph->node_count - 1U].node_id,
        &result, true);
}

dagdds_graph_status_t dagdds_graph_evaluate_validated(
    const dagdds_graph_t *graph,
    const char *target_node_id,
    dagdds_support_family_t *result)
{
    return evaluate_graph(graph, target_node_id, result, false);
}

dagdds_graph_status_t dagdds_support_family_is_active(
    const dagdds_support_family_t *family,
    const char *const revoked_edge_ids[],
    size_t revoked_edge_count,
    bool *active)
{
    size_t support_index;
    size_t edge_index;
    size_t revoked_index;

    if (active != NULL) {
        *active = false;
    }

    if (family == NULL || active == NULL ||
        family->support_count > DAGDDS_GRAPH_MAX_SUPPORTS ||
        revoked_edge_count > DAGDDS_GRAPH_MAX_EDGES ||
        (revoked_edge_count > 0U && revoked_edge_ids == NULL)) {
        return DAGDDS_GRAPH_INVALID_ARGUMENT;
    }

    for (revoked_index = 0U;
         revoked_index < revoked_edge_count;
         ++revoked_index) {
        if (!valid_id(revoked_edge_ids[revoked_index])) {
            return DAGDDS_GRAPH_INVALID_ARGUMENT;
        }
    }

    /*
     * Validate the complete family before making a decision. This prevents
     * an early active support from hiding malformed later supports.
     */
    for (support_index = 0U;
         support_index < family->support_count;
         ++support_index) {
        const dagdds_support_t *support =
            &family->supports[support_index];

        if (support->edge_count == 0U ||
            support->edge_count > DAGDDS_GRAPH_MAX_SUPPORT_EDGES) {
            return DAGDDS_GRAPH_INVALID_ARGUMENT;
        }

        for (edge_index = 0U;
             edge_index < support->edge_count;
             ++edge_index) {
            if (!valid_id(support->edges[edge_index])) {
                return DAGDDS_GRAPH_INVALID_ARGUMENT;
            }
        }
    }

    for (support_index = 0U;
         support_index < family->support_count;
         ++support_index) {
        bool intersects_revocation = false;
        const dagdds_support_t *support =
            &family->supports[support_index];

        if (support->edge_count == 0U ||
            support->edge_count > DAGDDS_GRAPH_MAX_SUPPORT_EDGES) {
            return DAGDDS_GRAPH_INVALID_ARGUMENT;
        }

        for (edge_index = 0U;
             edge_index < support->edge_count;
             ++edge_index) {
            if (!valid_id(support->edges[edge_index])) {
                return DAGDDS_GRAPH_INVALID_ARGUMENT;
            }

            for (revoked_index = 0U;
                 revoked_index < revoked_edge_count;
                 ++revoked_index) {
                if (strcmp(support->edges[edge_index],
                           revoked_edge_ids[revoked_index]) == 0) {
                    intersects_revocation = true;
                    break;
                }
            }

            if (intersects_revocation) {
                break;
            }
        }

        if (!intersects_revocation) {
            *active = true;
            return DAGDDS_GRAPH_OK;
        }
    }

    return DAGDDS_GRAPH_OK;
}

const char *dagdds_graph_status_string(dagdds_graph_status_t status)
{
    switch (status) {
    case DAGDDS_GRAPH_OK:
        return "ok";
    case DAGDDS_GRAPH_INVALID_ARGUMENT:
        return "invalid argument";
    case DAGDDS_GRAPH_DUPLICATE_ID:
        return "duplicate identifier";
    case DAGDDS_GRAPH_NODE_NOT_FOUND:
        return "node not found";
    case DAGDDS_GRAPH_MISSING_PREDECESSOR:
        return "missing predecessor";
    case DAGDDS_GRAPH_CYCLE:
        return "cycle detected";
    case DAGDDS_GRAPH_LIMIT_EXCEEDED:
        return "configured limit exceeded";
    case DAGDDS_GRAPH_INVALID_NODE:
        return "invalid node";
    default:
        return "unknown graph status";
    }
}
