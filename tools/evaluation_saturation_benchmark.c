#define _POSIX_C_SOURCE 200809L

#include <dds/dds.h>

#include "dagdds_types.h"

#include <errno.h>
#include <inttypes.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <time.h>

#define PARTITION "dagdds.asset.compressor-7"
#define COMMAND_TOPIC "DAGDDS_ControlCommand"
#define ACK_TOPIC "DAGDDS_ControlAcknowledgement"
#define MATCH_ATTEMPTS 600U
#define TAKE_BATCH 64U
#define NANOSECONDS_PER_SECOND UINT64_C(1000000000)

typedef struct {
    dds_entity_t reader;
    size_t sample_count;
    uint64_t *send_ns;
    _Atomic uint64_t *ack_ns;
    _Atomic size_t acknowledged;
    _Atomic size_t outstanding;
    _Atomic size_t max_outstanding;
    _Atomic bool stop;
    _Atomic bool failed;
} receiver_context_t;

static uint64_t now_ns(void)
{
    struct timespec value;

    if (clock_gettime(CLOCK_MONOTONIC, &value) != 0) {
        perror("clock_gettime");
        exit(EXIT_FAILURE);
    }
    return (uint64_t)value.tv_sec * NANOSECONDS_PER_SECOND +
           (uint64_t)value.tv_nsec;
}

static void sleep_until(uint64_t target_ns)
{
    struct timespec target;
    int result;

    target.tv_sec = (time_t)(target_ns / NANOSECONDS_PER_SECOND);
    target.tv_nsec = (long)(target_ns % NANOSECONDS_PER_SECOND);
    do {
        result = clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME,
                                 &target, NULL);
    } while (result == EINTR);
    if (result != 0) {
        errno = result;
        perror("clock_nanosleep");
        exit(EXIT_FAILURE);
    }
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

static void require_entity(dds_entity_t entity, const char *name)
{
    if (entity < 0) {
        fprintf(stderr, "%s: %s\n", name, dds_strretcode(entity));
        exit(EXIT_FAILURE);
    }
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

static void create_endpoints(bool requester,
                             dds_entity_t *participant,
                             dds_entity_t *writer,
                             dds_entity_t *reader,
                             uint64_t *admission_ns)
{
    const char *partitions[] = {PARTITION};
    dds_entity_t command_topic;
    dds_entity_t ack_topic;
    dds_entity_t publisher;
    dds_entity_t subscriber;
    dds_qos_t *qos;
    uint64_t start = now_ns();

    *participant = dds_create_participant(0, NULL, NULL);
    require_entity(*participant, "participant");
    command_topic = dds_create_topic(
        *participant, &dagdds_ControlCommand_desc,
        COMMAND_TOPIC, NULL, NULL);
    ack_topic = dds_create_topic(
        *participant, &dagdds_ControlAcknowledgement_desc,
        ACK_TOPIC, NULL, NULL);
    require_entity(command_topic, "command topic");
    require_entity(ack_topic, "ack topic");

    qos = dds_create_qos();
    if (qos == NULL)
        exit(EXIT_FAILURE);
    dds_qset_partition(qos, 1U, partitions);
    publisher = dds_create_publisher(*participant, qos, NULL);
    subscriber = dds_create_subscriber(*participant, qos, NULL);
    dds_delete_qos(qos);
    require_entity(publisher, "publisher");
    require_entity(subscriber, "subscriber");

    qos = dds_create_qos();
    if (qos == NULL)
        exit(EXIT_FAILURE);
    dds_qset_reliability(qos, DDS_RELIABILITY_RELIABLE, DDS_SECS(5));
    dds_qset_history(qos, DDS_HISTORY_KEEP_ALL, 0);
    *writer = dds_create_writer(
        publisher, requester ? command_topic : ack_topic, qos, NULL);
    *reader = dds_create_reader(
        subscriber, requester ? ack_topic : command_topic, qos, NULL);
    dds_delete_qos(qos);
    require_entity(*writer, "writer");
    require_entity(*reader, "reader");

    if (!wait_match(*writer)) {
        fprintf(stderr, "saturation benchmark: endpoint match timeout\n");
        exit(EXIT_FAILURE);
    }
    *admission_ns = now_ns() - start;
}

static void update_maximum(_Atomic size_t *maximum, size_t value)
{
    size_t observed = atomic_load(maximum);

    while (value > observed &&
           !atomic_compare_exchange_weak(maximum, &observed, value)) {
    }
}

static bool parse_measurement_id(const char *command_id, size_t *index)
{
    char trailing;

    return sscanf(command_id, "openloop-m-%zu%c", index, &trailing) == 1;
}

static void *receive_acknowledgements(void *argument)
{
    receiver_context_t *context = argument;

    while (!atomic_load(&context->stop)) {
        dagdds_ControlAcknowledgement values[TAKE_BATCH];
        void *samples[TAKE_BATCH];
        dds_sample_info_t information[TAKE_BATCH];
        dds_return_t taken;
        size_t index;

        memset(values, 0, sizeof(values));
        for (index = 0U; index < TAKE_BATCH; ++index)
            samples[index] = &values[index];
        taken = dds_take(context->reader, samples, information,
                         TAKE_BATCH, TAKE_BATCH);
        if (taken < 0) {
            atomic_store(&context->failed, true);
            return NULL;
        }
        if (taken == 0) {
            dds_sleepfor(DDS_MSECS(1));
            continue;
        }
        for (index = 0U; index < (size_t)taken; ++index) {
            size_t sequence;
            uint64_t acknowledgement_ns;
            uint64_t expected = 0U;

            if (!information[index].valid_data ||
                !parse_measurement_id(values[index].command_id,
                                      &sequence) ||
                sequence >= context->sample_count)
                continue;
            acknowledgement_ns = now_ns();
            if (atomic_compare_exchange_strong(
                    &context->ack_ns[sequence], &expected,
                    acknowledgement_ns)) {
                atomic_fetch_add(&context->acknowledged, 1U);
                if (context->send_ns[sequence] != 0U)
                    atomic_fetch_sub(&context->outstanding, 1U);
            }
        }
    }
    return NULL;
}

static void populate_command(dagdds_ControlCommand *command,
                             const char *prefix,
                             size_t sequence)
{
    memset(command, 0, sizeof(*command));
    (void)snprintf(command->asset_id, sizeof(command->asset_id),
                   "compressor-7");
    (void)snprintf(command->command_id, sizeof(command->command_id),
                   "%s%zu", prefix, sequence);
    command->timestamp_ns = (uint64_t)dds_time();
    (void)snprintf(command->operation, sizeof(command->operation),
                   "set-speed");
    (void)snprintf(command->payload_digest,
                   sizeof(command->payload_digest),
                   "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                   "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
    (void)snprintf(command->permit_id, sizeof(command->permit_id),
                   "evaluation-permit");
}

static int compare_u64(const void *left, const void *right)
{
    const uint64_t a = *(const uint64_t *)left;
    const uint64_t b = *(const uint64_t *)right;

    return (a > b) - (a < b);
}

static double percentile_ns(uint64_t *values, size_t count,
                            double probability)
{
    double rank;
    size_t lower;
    size_t upper;
    double fraction;

    if (count == 0U)
        return 0.0;
    qsort(values, count, sizeof(values[0]), compare_u64);
    rank = (double)(count - 1U) * probability;
    lower = (size_t)rank;
    upper = lower + (rank > (double)lower ? 1U : 0U);
    fraction = rank - (double)lower;
    return (double)values[lower] +
           ((double)values[upper] - (double)values[lower]) * fraction;
}

static double mean_ns(const uint64_t *values, size_t count)
{
    long double total = 0.0L;
    size_t index;

    if (count == 0U)
        return 0.0;
    for (index = 0U; index < count; ++index)
        total += (long double)values[index];
    return (double)(total / (long double)count);
}

static bool send_scheduled(dds_entity_t writer, size_t rate,
                           size_t count, uint64_t start_ns,
                           const char *prefix, bool measured,
                           uint64_t end_ns, uint64_t *send_ns,
                           uint64_t *write_ns, uint64_t *lag_ns,
                           bool *write_ok, size_t *attempted,
                           size_t *write_failures,
                           size_t *deadline_misses,
                           receiver_context_t *receiver)
{
    size_t index;
    const uint64_t period_ns = NANOSECONDS_PER_SECOND / rate;

    for (index = 0U; index < count; ++index) {
        dagdds_ControlCommand command;
        uint64_t target_ns = start_ns +
            (uint64_t)index * NANOSECONDS_PER_SECOND / rate;
        uint64_t actual_ns;
        uint64_t write_start;
        dds_return_t result;

        sleep_until(target_ns);
        actual_ns = now_ns();
        if (actual_ns >= end_ns)
            return true;
        populate_command(&command, prefix, index);
        if (measured) {
            send_ns[index] = actual_ns;
            lag_ns[index] = actual_ns > target_ns ?
                actual_ns - target_ns : 0U;
            if (lag_ns[index] > period_ns)
                ++*deadline_misses;
            {
                size_t outstanding =
                    atomic_fetch_add(&receiver->outstanding, 1U) + 1U;
                update_maximum(&receiver->max_outstanding, outstanding);
            }
        }
        write_start = now_ns();
        result = dds_write(writer, &command);
        if (measured) {
            write_ns[index] = now_ns() - write_start;
            ++*attempted;
            write_ok[index] = result >= 0;
            if (result < 0) {
                ++*write_failures;
                atomic_fetch_sub(&receiver->outstanding, 1U);
                send_ns[index] = 0U;
            }
        } else if (result < 0) {
            return false;
        }
    }
    return true;
}

static int run_requester(size_t rate, size_t warmup_seconds,
                         size_t measurement_seconds,
                         size_t drain_seconds, const char *mode)
{
    const size_t warmup_count = rate * warmup_seconds;
    const size_t sample_count = rate * measurement_seconds;
    dds_entity_t participant;
    dds_entity_t writer;
    dds_entity_t reader;
    uint64_t admission_ns;
    uint64_t *send_ns = calloc(sample_count, sizeof(*send_ns));
    _Atomic uint64_t *ack_ns = calloc(sample_count, sizeof(*ack_ns));
    uint64_t *write_ns = calloc(sample_count, sizeof(*write_ns));
    uint64_t *lag_ns = calloc(sample_count, sizeof(*lag_ns));
    bool *write_ok = calloc(sample_count, sizeof(*write_ok));
    uint64_t *latencies = calloc(sample_count, sizeof(*latencies));
    uint64_t *successful_write_times =
        calloc(sample_count, sizeof(*successful_write_times));
    uint64_t *successful_lags =
        calloc(sample_count, sizeof(*successful_lags));
    receiver_context_t receiver = {0};
    pthread_t receiver_thread;
    uint64_t warmup_start;
    uint64_t measurement_start;
    uint64_t measurement_end;
    uint64_t drain_end;
    size_t attempted = 0U;
    size_t write_failures = 0U;
    size_t deadline_misses = 0U;
    size_t index;
    size_t writes_ok = 0U;
    size_t acked_by_end = 0U;
    size_t acked_by_drain = 0U;
    size_t latency_count = 0U;
    size_t write_time_count = 0U;
    size_t lag_count = 0U;
    dagdds_ControlCommand stop_command;
    double completion_percent;
    struct rusage usage;

    if (send_ns == NULL || ack_ns == NULL || write_ns == NULL ||
        lag_ns == NULL || write_ok == NULL || latencies == NULL ||
        successful_write_times == NULL || successful_lags == NULL)
        return EXIT_FAILURE;

    create_endpoints(true, &participant, &writer, &reader,
                     &admission_ns);
    receiver.reader = reader;
    receiver.sample_count = sample_count;
    receiver.send_ns = send_ns;
    receiver.ack_ns = ack_ns;
    if (pthread_create(&receiver_thread, NULL,
                       receive_acknowledgements, &receiver) != 0)
        return EXIT_FAILURE;

    warmup_start = now_ns() + NANOSECONDS_PER_SECOND;
    if (!send_scheduled(writer, rate, warmup_count, warmup_start,
                        "openloop-w-", false,
                        warmup_start +
                            warmup_seconds * NANOSECONDS_PER_SECOND,
                        NULL, NULL, NULL, NULL, &attempted,
                        &write_failures, &deadline_misses, &receiver))
        atomic_store(&receiver.failed, true);

    measurement_start = warmup_start +
        warmup_seconds * NANOSECONDS_PER_SECOND;
    measurement_end = measurement_start +
        measurement_seconds * NANOSECONDS_PER_SECOND;
    if (!atomic_load(&receiver.failed) &&
        !send_scheduled(writer, rate, sample_count, measurement_start,
                        "openloop-m-", true, measurement_end,
                        send_ns, write_ns, lag_ns, write_ok, &attempted,
                        &write_failures, &deadline_misses, &receiver))
        atomic_store(&receiver.failed, true);

    sleep_until(measurement_end);
    drain_end = measurement_end +
        drain_seconds * NANOSECONDS_PER_SECOND;
    sleep_until(drain_end);
    atomic_store(&receiver.stop, true);
    (void)pthread_join(receiver_thread, NULL);

    populate_command(&stop_command, "openloop-stop-", 0U);
    (void)snprintf(stop_command.operation,
                   sizeof(stop_command.operation),
                   "evaluation-stop");
    if (dds_write(writer, &stop_command) < 0)
        atomic_store(&receiver.failed, true);

    for (index = 0U; index < sample_count; ++index) {
        const uint64_t acknowledgement_ns = atomic_load(&ack_ns[index]);

        if (write_ok[index]) {
            ++writes_ok;
            successful_write_times[write_time_count++] = write_ns[index];
            successful_lags[lag_count++] = lag_ns[index];
        }
        if (acknowledgement_ns != 0U && send_ns[index] != 0U) {
            ++acked_by_drain;
            if (acknowledgement_ns <= measurement_end)
                ++acked_by_end;
            latencies[latency_count++] =
                acknowledgement_ns - send_ns[index];
        }
    }
    completion_percent = writes_ok == 0U ? 0.0 :
        100.0 * (double)acked_by_drain / (double)writes_ok;
    if (getrusage(RUSAGE_SELF, &usage) != 0)
        memset(&usage, 0, sizeof(usage));

    puts("mode,offered_rate,warmup_s,measurement_s,drain_s,"
         "scheduled,writes_attempted,writes_ok,write_failures,"
         "undispatched,deadline_misses,acked_by_end,acked_by_drain,"
         "completion_pct,delivered_ops_s,mean_rtt_ms,p50_rtt_ms,"
         "p95_rtt_ms,p99_rtt_ms,mean_write_us,p95_write_us,"
         "mean_lag_us,p95_lag_us,max_outstanding,admission_ms,status");
    printf("%s,%zu,%zu,%zu,%zu,%zu,%zu,%zu,%zu,%zu,%zu,%zu,%zu,"
           "%.9f,%.9f,%.9f,%.9f,%.9f,%.9f,%.9f,%.9f,%.9f,%.9f,"
           "%zu,%.9f,%s\n",
           mode, rate, warmup_seconds, measurement_seconds,
           drain_seconds, sample_count, attempted, writes_ok,
           write_failures, sample_count - attempted, deadline_misses,
           acked_by_end, acked_by_drain, completion_percent,
           (double)acked_by_end / (double)measurement_seconds,
           mean_ns(latencies, latency_count) / 1.0e6,
           percentile_ns(latencies, latency_count, 0.50) / 1.0e6,
           percentile_ns(latencies, latency_count, 0.95) / 1.0e6,
           percentile_ns(latencies, latency_count, 0.99) / 1.0e6,
           mean_ns(successful_write_times, write_time_count) / 1.0e3,
           percentile_ns(successful_write_times, write_time_count,
                         0.95) / 1.0e3,
           mean_ns(successful_lags, lag_count) / 1.0e3,
           percentile_ns(successful_lags, lag_count, 0.95) / 1.0e3,
           atomic_load(&receiver.max_outstanding),
           (double)admission_ns / 1.0e6,
           atomic_load(&receiver.failed) ? "fail" : "pass");
    fprintf(stderr,
            "REQUESTER_RESOURCE,user_s=%.6f,system_s=%.6f,max_rss_kib=%ld\n",
            (double)usage.ru_utime.tv_sec +
                (double)usage.ru_utime.tv_usec / 1.0e6,
            (double)usage.ru_stime.tv_sec +
                (double)usage.ru_stime.tv_usec / 1.0e6,
            usage.ru_maxrss);

    (void)dds_delete(participant);
    free(successful_lags);
    free(successful_write_times);
    free(latencies);
    free(write_ok);
    free(lag_ns);
    free(write_ns);
    free(ack_ns);
    free(send_ns);
    return atomic_load(&receiver.failed) ? EXIT_FAILURE : EXIT_SUCCESS;
}

static int run_responder(void)
{
    dds_entity_t participant;
    dds_entity_t writer;
    dds_entity_t reader;
    uint64_t admission_ns;
    bool running = true;
    size_t received = 0U;
    size_t acknowledged = 0U;
    struct rusage usage;

    create_endpoints(false, &participant, &writer, &reader,
                     &admission_ns);
    (void)admission_ns;
    while (running) {
        dagdds_ControlCommand values[TAKE_BATCH];
        void *samples[TAKE_BATCH];
        dds_sample_info_t information[TAKE_BATCH];
        dds_return_t taken;
        size_t index;

        memset(values, 0, sizeof(values));
        for (index = 0U; index < TAKE_BATCH; ++index)
            samples[index] = &values[index];
        taken = dds_take(reader, samples, information,
                         TAKE_BATCH, TAKE_BATCH);
        if (taken < 0)
            return EXIT_FAILURE;
        if (taken == 0) {
            dds_sleepfor(DDS_MSECS(1));
            continue;
        }
        for (index = 0U; index < (size_t)taken; ++index) {
            dagdds_ControlAcknowledgement acknowledgement = {0};

            if (!information[index].valid_data)
                continue;
            if (strcmp(values[index].operation,
                       "evaluation-stop") == 0) {
                running = false;
                break;
            }
            ++received;
            (void)snprintf(acknowledgement.asset_id,
                           sizeof(acknowledgement.asset_id), "%s",
                           values[index].asset_id);
            (void)snprintf(acknowledgement.command_id,
                           sizeof(acknowledgement.command_id), "%s",
                           values[index].command_id);
            acknowledgement.timestamp_ns = (uint64_t)dds_time();
            acknowledgement.accepted = true;
            (void)snprintf(acknowledgement.reason,
                           sizeof(acknowledgement.reason),
                           "evaluation");
            if (dds_write(writer, &acknowledgement) < 0)
                return EXIT_FAILURE;
            ++acknowledged;
        }
    }
    if (getrusage(RUSAGE_SELF, &usage) != 0)
        memset(&usage, 0, sizeof(usage));
    printf("RESPONDER_RESOURCE,received=%zu,acknowledged=%zu,user_s=%.6f,"
           "system_s=%.6f,max_rss_kib=%ld\n",
           received, acknowledged,
           (double)usage.ru_utime.tv_sec +
               (double)usage.ru_utime.tv_usec / 1.0e6,
           (double)usage.ru_stime.tv_sec +
               (double)usage.ru_stime.tv_usec / 1.0e6,
           usage.ru_maxrss);
    (void)dds_delete(participant);
    return EXIT_SUCCESS;
}

int main(int argc, char **argv)
{
    size_t rate;
    size_t warmup_seconds;
    size_t measurement_seconds;
    size_t drain_seconds;

    if (argc == 2 && strcmp(argv[1], "responder") == 0)
        return run_responder();
    if (argc != 7 || strcmp(argv[1], "requester") != 0 ||
        (rate = parse_positive(argv[2])) == 0U ||
        (warmup_seconds = parse_positive(argv[3])) == 0U ||
        (measurement_seconds = parse_positive(argv[4])) == 0U ||
        (drain_seconds = parse_positive(argv[5])) == 0U ||
        rate > 100000U || measurement_seconds > 3600U) {
        fprintf(stderr,
                "usage: %s responder | requester RATE WARMUP_S "
                "MEASUREMENT_S DRAIN_S MODE\n",
                argv[0]);
        return EXIT_FAILURE;
    }
    return run_requester(rate, warmup_seconds, measurement_seconds,
                         drain_seconds, argv[6]);
}
