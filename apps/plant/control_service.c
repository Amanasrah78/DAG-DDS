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
#define DAGDDS_COMMAND_TOPIC "DAGDDS_ControlCommand"
#define DAGDDS_ACK_TOPIC "DAGDDS_ControlAcknowledgement"

static volatile sig_atomic_t keep_running = 1;

static void handle_signal(int signal_number)
{
    (void)signal_number;
    keep_running = 0;
}

static int report_dds_error(const char *operation, dds_return_t code)
{
    fprintf(stderr, "PLANT_CONTROL_ERROR: %s: %s\n",
            operation, dds_strretcode(code));
    return EXIT_FAILURE;
}

static uint64_t parse_count(int argc, char **argv)
{
    if (argc == 1)
        return 0;

    if (argc != 3 || strcmp(argv[1], "--count") != 0) {
        fprintf(stderr, "usage: %s [--count commands]\n", argv[0]);
        exit(EXIT_FAILURE);
    }

    char *end = NULL;
    unsigned long long value = strtoull(argv[2], &end, 10);

    if (argv[2][0] == '\0' || end == NULL || *end != '\0' || value == 0) {
        fprintf(stderr,
                "PLANT_CONTROL_ERROR: command count must be positive\n");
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

    dds_entity_t command_topic = dds_create_topic(
        participant,
        &dagdds_ControlCommand_desc,
        DAGDDS_COMMAND_TOPIC,
        NULL,
        NULL);
    if (command_topic < 0)
        return report_dds_error(
            "dds_create_topic(ControlCommand)", command_topic);

    dds_entity_t ack_topic = dds_create_topic(
        participant,
        &dagdds_ControlAcknowledgement_desc,
        DAGDDS_ACK_TOPIC,
        NULL,
        NULL);
    if (ack_topic < 0)
        return report_dds_error(
            "dds_create_topic(ControlAcknowledgement)", ack_topic);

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

    dds_entity_t command_reader =
        dds_create_reader(
            subscriber, command_topic, endpoint_qos, NULL);
    if (command_reader < 0)
        return report_dds_error(
            "dds_create_reader(ControlCommand)", command_reader);

    dds_entity_t ack_writer =
        dds_create_writer(
            publisher, ack_topic, endpoint_qos, NULL);
    dds_delete_qos(endpoint_qos);
    if (ack_writer < 0)
        return report_dds_error(
            "dds_create_writer(ControlAcknowledgement)", ack_writer);

    uint64_t processed = 0;

    while (keep_running &&
           (requested_count == 0 || processed < requested_count)) {
        dagdds_ControlCommand command = {0};
        void *samples[1] = {&command};
        dds_sample_info_t information[1];

        dds_return_t count =
            dds_take(command_reader, samples, information, 1, 1);
        if (count < 0)
            return report_dds_error("dds_take", count);

        if (count != 1 || !information[0].valid_data) {
            dds_sleepfor(DDS_MSECS(100));
            continue;
        }

        processed++;

        dagdds_ControlAcknowledgement acknowledgement = {0};
        snprintf(acknowledgement.asset_id,
                 sizeof acknowledgement.asset_id,
                 "%s", command.asset_id);
        snprintf(acknowledgement.command_id,
                 sizeof acknowledgement.command_id,
                 "%s", command.command_id);
        acknowledgement.timestamp_ns = (uint64_t)dds_time();
        acknowledgement.accepted = false;
        snprintf(acknowledgement.reason,
                 sizeof acknowledgement.reason,
                 "%s", "permit validation is not configured");

        dds_return_t write_result =
            dds_write(ack_writer, &acknowledgement);
        if (write_result < 0)
            return report_dds_error("dds_write", write_result);

        printf("PLANT_CONTROL_ACK: asset=%s command=%s "
               "accepted=false reason=%s\n",
               acknowledgement.asset_id,
               acknowledgement.command_id,
               acknowledgement.reason);
        fflush(stdout);
    }

    dds_delete(participant);
    return EXIT_SUCCESS;
}
