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

static volatile sig_atomic_t keep_running = 1;

static void handle_signal(int signal_number)
{
    (void)signal_number;
    keep_running = 0;
}

static int report_dds_error(const char *operation, dds_return_t code)
{
    fprintf(stderr, "VENDOR_ERROR: %s: %s\n",
            operation, dds_strretcode(code));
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
        fprintf(stderr, "VENDOR_ERROR: sample count must be positive\n");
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
    dds_qos_t *subscriber_qos = dds_create_qos();
    dds_qset_partition(subscriber_qos, 1, partitions);

    dds_entity_t subscriber =
        dds_create_subscriber(participant, subscriber_qos, NULL);
    dds_delete_qos(subscriber_qos);
    if (subscriber < 0) {
        dds_delete(participant);
        return report_dds_error("dds_create_subscriber", subscriber);
    }

    dds_qos_t *reader_qos = dds_create_qos();
    dds_qset_reliability(
        reader_qos, DDS_RELIABILITY_RELIABLE, DDS_SECS(5));

    dds_entity_t reader =
        dds_create_reader(subscriber, topic, reader_qos, NULL);
    dds_delete_qos(reader_qos);
    if (reader < 0) {
        dds_delete(participant);
        return report_dds_error("dds_create_reader", reader);
    }

    uint64_t received = 0;

    while (keep_running &&
           (requested_count == 0 || received < requested_count)) {
        dagdds_VibrationTelemetry sample = {0};
        void *samples[1] = {&sample};
        dds_sample_info_t information[1];

        dds_return_t count =
            dds_take(reader, samples, information, 1, 1);
        if (count < 0) {
            dds_delete(participant);
            return report_dds_error("dds_take", count);
        }

        if (count == 1 && information[0].valid_data) {
            received++;

            printf("VENDOR_TELEMETRY: asset=%s sequence=%" PRIu64
                   " vibration=%.2f temperature=%.2f\n",
                   sample.asset_id,
                   sample.sequence_number,
                   sample.vibration_mm_s,
                   sample.temperature_c);
            fflush(stdout);
        } else {
            dds_sleepfor(DDS_MSECS(100));
        }
    }

    dds_delete(participant);
    return EXIT_SUCCESS;
}
