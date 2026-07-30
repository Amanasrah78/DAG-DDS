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
#define DAGDDS_TELEMETRY_TOPIC "DAGDDS_VibrationTelemetry"
#define DAGDDS_ASSET_ID "compressor-7"

static volatile sig_atomic_t keep_running = 1;

static void handle_signal(int signal_number)
{
    (void)signal_number;
    keep_running = 0;
}

static int report_dds_error(const char *operation, dds_return_t code)
{
    fprintf(stderr, "PLANT_ERROR: %s: %s\n",
            operation, dds_strretcode(code));
    return EXIT_FAILURE;
}

static int wait_for_subscriber(dds_entity_t writer)
{
    for (int attempt = 0; attempt < 150; attempt++) {
        dds_publication_matched_status_t matched = {0};
        dds_return_t result =
            dds_get_publication_matched_status(writer, &matched);

        if (result < 0)
            return report_dds_error(
                "dds_get_publication_matched_status", result);

        if (matched.current_count > 0)
            return EXIT_SUCCESS;

        dds_sleepfor(DDS_MSECS(100));
    }

    fprintf(stderr,
            "PLANT_ERROR: timed out waiting for an authorized subscriber\n");
    return EXIT_FAILURE;
}

static uint64_t parse_count(int argc, char **argv)
{
    if (argc == 1)
        return 0;

    if (argc != 3 || strcmp(argv[1], "--count") != 0) {
        fprintf(stderr, "usage: %s [--count samples]\n", argv[0]);
        exit(EXIT_FAILURE);
    }

    char *end = NULL;
    unsigned long long value = strtoull(argv[2], &end, 10);

    if (argv[2][0] == '\0' || end == NULL || *end != '\0' || value == 0) {
        fprintf(stderr, "PLANT_ERROR: sample count must be positive\n");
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

    dds_entity_t topic = dds_create_topic(
        participant,
        &dagdds_VibrationTelemetry_desc,
        DAGDDS_TELEMETRY_TOPIC,
        NULL,
        NULL);
    if (topic < 0) {
        dds_delete(participant);
        return report_dds_error("dds_create_topic", topic);
    }

    const char *partitions[] = {DAGDDS_PARTITION};
    dds_qos_t *publisher_qos = dds_create_qos();
    dds_qset_partition(publisher_qos, 1, partitions);

    dds_entity_t publisher =
        dds_create_publisher(participant, publisher_qos, NULL);
    dds_delete_qos(publisher_qos);
    if (publisher < 0) {
        dds_delete(participant);
        return report_dds_error("dds_create_publisher", publisher);
    }

    dds_qos_t *writer_qos = dds_create_qos();
    dds_qset_reliability(
        writer_qos, DDS_RELIABILITY_RELIABLE, DDS_SECS(5));

    dds_entity_t writer =
        dds_create_writer(publisher, topic, writer_qos, NULL);
    dds_delete_qos(writer_qos);
    if (writer < 0) {
        dds_delete(participant);
        return report_dds_error("dds_create_writer", writer);
    }

    if (wait_for_subscriber(writer) != EXIT_SUCCESS) {
        dds_delete(participant);
        return EXIT_FAILURE;
    }

    uint64_t sequence = 0;

    while (keep_running &&
           (requested_count == 0 || sequence < requested_count)) {
        sequence++;

        dagdds_VibrationTelemetry sample = {0};
        snprintf(sample.asset_id, sizeof sample.asset_id, "%s",
                 DAGDDS_ASSET_ID);
        sample.sequence_number = sequence;
        sample.timestamp_ns = (uint64_t)dds_time();
        sample.vibration_mm_s = 4.0 + (double)(sequence % 10) * 0.05;
        sample.temperature_c = 60.0 + (double)(sequence % 6) * 0.25;

        dds_return_t result = dds_write(writer, &sample);
        if (result < 0) {
            dds_delete(participant);
            return report_dds_error("dds_write", result);
        }

        printf("PLANT_TELEMETRY: asset=%s sequence=%" PRIu64
               " vibration=%.2f temperature=%.2f\n",
               sample.asset_id,
               sample.sequence_number,
               sample.vibration_mm_s,
               sample.temperature_c);
        fflush(stdout);

        dds_sleepfor(DDS_SECS(1));
    }

    dds_delete(participant);
    return EXIT_SUCCESS;
}
