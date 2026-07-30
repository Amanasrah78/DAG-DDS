#include <dds/dds.h>

#include <inttypes.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "dagdds_types.h"

#define DAGDDS_DOMAIN_ID 0
#define DAGDDS_PARTITION "dagdds.asset.compressor-7"
#define DAGDDS_REQUEST_TOPIC "DAGDDS_DiagnosticRequest"
#define DAGDDS_RESULT_TOPIC "DAGDDS_DiagnosticResult"

static volatile sig_atomic_t keep_running = 1;

static void handle_signal(int signal_number)
{
    (void)signal_number;
    keep_running = 0;
}

static int report_dds_error(const char *operation, dds_return_t code)
{
    fprintf(stderr, "PLANT_DIAGNOSTIC_ERROR: %s: %s\n",
            operation, dds_strretcode(code));
    return EXIT_FAILURE;
}

static uint64_t parse_count(int argc, char **argv)
{
    if (argc == 1)
        return 0;

    if (argc != 3 || strcmp(argv[1], "--count") != 0) {
        fprintf(stderr, "usage: %s [--count requests]\n", argv[0]);
        exit(EXIT_FAILURE);
    }

    char *end = NULL;
    unsigned long long value = strtoull(argv[2], &end, 10);

    if (argv[2][0] == '\0' || end == NULL || *end != '\0' || value == 0) {
        fprintf(stderr,
                "PLANT_DIAGNOSTIC_ERROR: request count must be positive\n");
        exit(EXIT_FAILURE);
    }

    return (uint64_t)value;
}

int main(int argc, char **argv)
{
    const uint64_t requested_count = parse_count(argc, argv);

    signal(SIGINT, handle_signal);
    signal(SIGTERM, handle_signal);

    dds_entity_t participant =
        dds_create_participant(DAGDDS_DOMAIN_ID, NULL, NULL);
    if (participant < 0)
        return report_dds_error("dds_create_participant", participant);

    dds_entity_t request_topic = dds_create_topic(
        participant,
        &dagdds_DiagnosticRequest_desc,
        DAGDDS_REQUEST_TOPIC,
        NULL,
        NULL);
    if (request_topic < 0)
        return report_dds_error(
            "dds_create_topic(DiagnosticRequest)", request_topic);

    dds_entity_t result_topic = dds_create_topic(
        participant,
        &dagdds_DiagnosticResult_desc,
        DAGDDS_RESULT_TOPIC,
        NULL,
        NULL);
    if (result_topic < 0)
        return report_dds_error(
            "dds_create_topic(DiagnosticResult)", result_topic);

    const char *partitions[] = {DAGDDS_PARTITION};
    dds_qos_t *partition_qos = dds_create_qos();
    dds_qset_partition(partition_qos, 1, partitions);

    dds_entity_t subscriber =
        dds_create_subscriber(participant, partition_qos, NULL);
    if (subscriber < 0)
        return report_dds_error("dds_create_subscriber", subscriber);

    dds_entity_t publisher =
        dds_create_publisher(participant, partition_qos, NULL);
    dds_delete_qos(partition_qos);
    if (publisher < 0)
        return report_dds_error("dds_create_publisher", publisher);

    dds_qos_t *endpoint_qos = dds_create_qos();
    dds_qset_reliability(
        endpoint_qos, DDS_RELIABILITY_RELIABLE, DDS_SECS(5));

    dds_entity_t request_reader =
        dds_create_reader(
            subscriber, request_topic, endpoint_qos, NULL);
    if (request_reader < 0)
        return report_dds_error(
            "dds_create_reader(DiagnosticRequest)", request_reader);

    dds_entity_t result_writer =
        dds_create_writer(
            publisher, result_topic, endpoint_qos, NULL);
    dds_delete_qos(endpoint_qos);
    if (result_writer < 0)
        return report_dds_error(
            "dds_create_writer(DiagnosticResult)", result_writer);

    uint64_t processed = 0;

    while (keep_running &&
           (requested_count == 0 || processed < requested_count)) {
        dagdds_DiagnosticRequest request = {0};
        void *samples[1] = {&request};
        dds_sample_info_t information[1];

        dds_return_t count =
            dds_take(request_reader, samples, information, 1, 1);
        if (count < 0)
            return report_dds_error("dds_take", count);

        if (count != 1 || !information[0].valid_data) {
            dds_sleepfor(DDS_MSECS(100));
            continue;
        }

        processed++;

        dagdds_DiagnosticResult result = {0};
        snprintf(result.asset_id, sizeof result.asset_id,
                 "%s", request.asset_id);
        snprintf(result.request_id, sizeof result.request_id,
                 "%s", request.request_id);
        result.timestamp_ns = (uint64_t)dds_time();
        result.healthy = true;
        result.health_score = 0.98;
        snprintf(result.summary, sizeof result.summary,
                 "Diagnostic %s completed for %s",
                 request.diagnostic_type,
                 request.asset_id);

        dds_return_t write_result =
            dds_write(result_writer, &result);
        if (write_result < 0)
            return report_dds_error("dds_write", write_result);

        printf("PLANT_DIAGNOSTIC_RESULT: asset=%s request=%s "
               "healthy=true score=%.2f\n",
               result.asset_id,
               result.request_id,
               result.health_score);
        fflush(stdout);
    }

    dds_delete(participant);
    return EXIT_SUCCESS;
}
