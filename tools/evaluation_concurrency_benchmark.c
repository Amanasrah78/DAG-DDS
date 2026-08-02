#include <dds/dds.h>

#include "dagdds_types.h"

#include <inttypes.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define PARTITION "dagdds.asset.compressor-7"
#define COMMAND_TOPIC "DAGDDS_ControlCommand"
#define ACK_TOPIC "DAGDDS_ControlAcknowledgement"
#define MATCH_ATTEMPTS 600U
#define TAKE_ATTEMPTS 30000U

typedef struct {
    size_t client_index;
    size_t sample_count;
    size_t warmup_count;
    dds_entity_t participant;
    dds_entity_t writer;
    dds_entity_t reader;
    uint64_t admission_ns;
    uint64_t *latencies;
    pthread_barrier_t *warmup_barrier;
    pthread_barrier_t *measurement_barrier;
    bool failed;
} client_context_t;

static uint64_t now_ns(void)
{
    struct timespec value;

    if (clock_gettime(CLOCK_MONOTONIC, &value) != 0) {
        perror("clock_gettime");
        exit(EXIT_FAILURE);
    }

    return (uint64_t)value.tv_sec * UINT64_C(1000000000) +
           (uint64_t)value.tv_nsec;
}

static bool wait_match(dds_entity_t writer)
{
    size_t attempt;

    for (attempt = 0U; attempt < MATCH_ATTEMPTS; ++attempt) {
        dds_publication_matched_status_t status = {0};

        if (dds_get_publication_matched_status(writer, &status) < 0)
            return false;
        if (status.current_count > 0)
            return true;
        dds_sleepfor(DDS_MSECS(50));
    }

    return false;
}

static bool create_client(client_context_t *context)
{
    const char *partitions[] = {PARTITION};
    dds_entity_t command_topic;
    dds_entity_t ack_topic;
    dds_entity_t publisher;
    dds_entity_t subscriber;
    dds_qos_t *qos;
    uint64_t start = now_ns();

    context->participant = dds_create_participant(0, NULL, NULL);
    if (context->participant < 0)
        return false;

    command_topic = dds_create_topic(
        context->participant, &dagdds_ControlCommand_desc,
        COMMAND_TOPIC, NULL, NULL);
    ack_topic = dds_create_topic(
        context->participant, &dagdds_ControlAcknowledgement_desc,
        ACK_TOPIC, NULL, NULL);
    if (command_topic < 0 || ack_topic < 0)
        return false;

    qos = dds_create_qos();
    if (qos == NULL)
        return false;
    dds_qset_partition(qos, 1U, partitions);
    publisher = dds_create_publisher(context->participant, qos, NULL);
    subscriber = dds_create_subscriber(context->participant, qos, NULL);
    dds_delete_qos(qos);
    if (publisher < 0 || subscriber < 0)
        return false;

    qos = dds_create_qos();
    if (qos == NULL)
        return false;
    dds_qset_reliability(qos, DDS_RELIABILITY_RELIABLE, DDS_SECS(5));
    dds_qset_history(qos, DDS_HISTORY_KEEP_ALL, 0);
    context->writer = dds_create_writer(
        publisher, command_topic, qos, NULL);
    context->reader = dds_create_reader(
        subscriber, ack_topic, qos, NULL);
    dds_delete_qos(qos);
    if (context->writer < 0 || context->reader < 0)
        return false;

    if (!wait_match(context->writer))
        return false;

    context->admission_ns = now_ns() - start;
    return true;
}

static bool exchange(client_context_t *context, size_t sequence,
                     uint64_t *latency)
{
    dagdds_ControlCommand command = {0};
    uint64_t start;
    size_t attempt;

    (void)snprintf(command.asset_id, sizeof(command.asset_id),
                   "compressor-7");
    (void)snprintf(command.command_id, sizeof(command.command_id),
                   "concurrent-%zu-%zu", context->client_index, sequence);
    command.timestamp_ns = (uint64_t)dds_time();
    (void)snprintf(command.operation, sizeof(command.operation),
                   "set-speed");
    (void)snprintf(command.payload_digest, sizeof(command.payload_digest),
                   "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                   "aaaaaaaaaaaaaaaa");
    (void)snprintf(command.permit_id, sizeof(command.permit_id),
                   "evaluation-permit");

    start = now_ns();
    if (dds_write(context->writer, &command) < 0)
        return false;

    for (attempt = 0U; attempt < TAKE_ATTEMPTS; ++attempt) {
        dagdds_ControlAcknowledgement acknowledgement = {0};
        void *samples[1] = {&acknowledgement};
        dds_sample_info_t information[1];
        dds_return_t taken = dds_take(
            context->reader, samples, information, 1, 1);

        if (taken < 0)
            return false;
        if (taken == 1 && information[0].valid_data &&
            strcmp(acknowledgement.command_id, command.command_id) == 0) {
            *latency = now_ns() - start;
            return true;
        }
        dds_sleepfor(DDS_MSECS(1));
    }

    return false;
}

static void *run_client(void *argument)
{
    client_context_t *context = argument;
    size_t index;
    uint64_t ignored_latency;
    int barrier_result;

    for (index = 0U; index < context->warmup_count; ++index) {
        if (!exchange(context, index, &ignored_latency)) {
            context->failed = true;
            break;
        }
    }

    barrier_result = pthread_barrier_wait(context->warmup_barrier);
    if (barrier_result != 0 &&
        barrier_result != PTHREAD_BARRIER_SERIAL_THREAD) {
        context->failed = true;
        return NULL;
    }

    barrier_result = pthread_barrier_wait(context->measurement_barrier);
    if (barrier_result != 0 &&
        barrier_result != PTHREAD_BARRIER_SERIAL_THREAD) {
        context->failed = true;
        return NULL;
    }

    if (context->failed)
        return NULL;

    for (index = 0U; index < context->sample_count; ++index) {
        if (!exchange(context, context->warmup_count + index,
                      &context->latencies[index])) {
            context->failed = true;
            return NULL;
        }
    }

    return NULL;
}

static size_t parse_positive(const char *text)
{
    char *end = NULL;
    unsigned long value;

    if (text == NULL || text[0] == '\0')
        return 0U;
    value = strtoul(text, &end, 10);
    if (end == NULL || *end != '\0' || value == 0UL)
        return 0U;
    return (size_t)value;
}

int main(int argc, char **argv)
{
    size_t client_count;
    size_t sample_count;
    size_t warmup_count;
    client_context_t *contexts;
    pthread_t *threads;
    pthread_barrier_t warmup_barrier;
    pthread_barrier_t measurement_barrier;
    size_t client_index;
    size_t created_threads = 0U;
    uint64_t measurement_start;
    uint64_t measurement_elapsed;
    bool failed = false;

    if (argc != 5 ||
        (client_count = parse_positive(argv[1])) == 0U ||
        (sample_count = parse_positive(argv[2])) == 0U) {
        fprintf(stderr,
                "usage: %s CLIENTS SAMPLES WARMUP MODE\n", argv[0]);
        return EXIT_FAILURE;
    }
    warmup_count = (size_t)strtoul(argv[3], NULL, 10);
    if (client_count > 64U || warmup_count > 100000U) {
        fprintf(stderr, "concurrency benchmark: invalid limit\n");
        return EXIT_FAILURE;
    }

    contexts = calloc(client_count, sizeof(*contexts));
    threads = calloc(client_count, sizeof(*threads));
    if (contexts == NULL || threads == NULL)
        return EXIT_FAILURE;
    if (pthread_barrier_init(&warmup_barrier, NULL,
                             (unsigned int)client_count + 1U) != 0 ||
        pthread_barrier_init(&measurement_barrier, NULL,
                             (unsigned int)client_count + 1U) != 0)
        return EXIT_FAILURE;

    for (client_index = 0U; client_index < client_count; ++client_index) {
        client_context_t *context = &contexts[client_index];

        context->client_index = client_index;
        context->sample_count = sample_count;
        context->warmup_count = warmup_count;
        context->warmup_barrier = &warmup_barrier;
        context->measurement_barrier = &measurement_barrier;
        context->latencies = calloc(sample_count,
                                    sizeof(*context->latencies));
        if (context->latencies == NULL || !create_client(context)) {
            fprintf(stderr,
                    "concurrency benchmark: client %zu setup failed\n",
                    client_index);
            failed = true;
            break;
        }
    }

    if (!failed) {
        for (client_index = 0U; client_index < client_count;
             ++client_index) {
            if (pthread_create(&threads[client_index], NULL, run_client,
                               &contexts[client_index]) != 0) {
                fprintf(stderr,
                        "concurrency benchmark: cannot create client thread\n");
                exit(EXIT_FAILURE);
            }
            ++created_threads;
        }
    }

    if (!failed) {
        (void)pthread_barrier_wait(&warmup_barrier);
        measurement_start = now_ns();
        (void)pthread_barrier_wait(&measurement_barrier);
    } else {
        measurement_start = now_ns();
    }

    for (client_index = 0U; client_index < created_threads;
         ++client_index)
        (void)pthread_join(threads[client_index], NULL);
    measurement_elapsed = now_ns() - measurement_start;

    for (client_index = 0U; client_index < client_count; ++client_index)
        failed = failed || contexts[client_index].failed;

    if (!failed) {
        size_t iteration;
        const size_t total_samples = client_count * sample_count;

        puts("benchmark,mode,clients,client,iteration,latency_ns,"
             "payload_bytes,total_samples");
        for (client_index = 0U; client_index < client_count;
             ++client_index) {
            printf("endpoint_admission,%s,%zu,%zu,0,%" PRIu64 ",0,%zu\n",
                   argv[4], client_count, client_index,
                   contexts[client_index].admission_ns, total_samples);
            for (iteration = 0U; iteration < sample_count; ++iteration) {
                printf("dds_rtt,%s,%zu,%zu,%zu,%" PRIu64 ",%zu,%zu\n",
                       argv[4], client_count, client_index, iteration,
                       contexts[client_index].latencies[iteration],
                       sizeof(dagdds_ControlCommand) +
                           sizeof(dagdds_ControlAcknowledgement),
                       total_samples);
            }
        }
        printf("batch_elapsed,%s,%zu,0,0,%" PRIu64 ",0,%zu\n",
               argv[4], client_count, measurement_elapsed, total_samples);
    }

    for (client_index = 0U; client_index < client_count; ++client_index) {
        if (contexts[client_index].participant > 0)
            (void)dds_delete(contexts[client_index].participant);
        free(contexts[client_index].latencies);
    }
    (void)pthread_barrier_destroy(&measurement_barrier);
    (void)pthread_barrier_destroy(&warmup_barrier);
    free(threads);
    free(contexts);

    if (failed) {
        fprintf(stderr, "concurrency benchmark: failed\n");
        return EXIT_FAILURE;
    }
    return EXIT_SUCCESS;
}
