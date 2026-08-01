#include <dds/dds.h>

#include <inttypes.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "dagdds_types.h"

#define DAGDDS_DOMAIN_ID 0
#define DAGDDS_PARTITION "dagdds.asset.compressor-7"
#define DAGDDS_COMMAND_TOPIC "DAGDDS_ControlCommand"
#define DAGDDS_ACK_TOPIC "DAGDDS_ControlAcknowledgement"
#define DAGDDS_ASSET_ID "compressor-7"

static int report_dds_error(const char *operation, dds_return_t code)
{
    fprintf(stderr, "VENDOR_CONTROL_ERROR: %s: %s\n",
            operation, dds_strretcode(code));
    return EXIT_FAILURE;
}

static int wait_for_plant(dds_entity_t writer)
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

    fprintf(stderr, "VENDOR_CONTROL_ERROR: timed out waiting for Plant\n");
    return EXIT_FAILURE;
}

int main(void)
{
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

    dds_entity_t publisher =
        dds_create_publisher(participant, partition_qos, NULL);
    if (publisher < 0)
        return report_dds_error("dds_create_publisher", publisher);

    dds_entity_t subscriber =
        dds_create_subscriber(participant, partition_qos, NULL);
    dds_delete_qos(partition_qos);
    if (subscriber < 0)
        return report_dds_error("dds_create_subscriber", subscriber);

    dds_qos_t *endpoint_qos = dds_create_qos();
    dds_qset_reliability(
        endpoint_qos, DDS_RELIABILITY_RELIABLE, DDS_SECS(5));

    dds_entity_t command_writer =
        dds_create_writer(
            publisher, command_topic, endpoint_qos, NULL);
    if (command_writer < 0)
        return report_dds_error(
            "dds_create_writer(ControlCommand)", command_writer);

    dds_entity_t ack_reader =
        dds_create_reader(
            subscriber, ack_topic, endpoint_qos, NULL);
    dds_delete_qos(endpoint_qos);
    if (ack_reader < 0)
        return report_dds_error(
            "dds_create_reader(ControlAcknowledgement)", ack_reader);

    if (wait_for_plant(command_writer) != EXIT_SUCCESS)
        return EXIT_FAILURE;

    const uint64_t command_number = (uint64_t)dds_time();

    dagdds_ControlCommand command = {0};
    snprintf(command.asset_id, sizeof command.asset_id,
             "%s", DAGDDS_ASSET_ID);
    snprintf(command.command_id, sizeof command.command_id,
             "control-%" PRIu64, command_number);
    command.timestamp_ns = command_number;
    snprintf(command.operation, sizeof command.operation,
             "%s", "set-speed");
    snprintf(command.payload_digest, sizeof command.payload_digest,
             "%s", "unverified-payload-digest");
    snprintf(command.permit_id, sizeof command.permit_id,
             "%s", "unverified-permit");

    dds_return_t result =
        dds_write(command_writer, &command);
    if (result < 0)
        return report_dds_error("dds_write", result);

    printf("VENDOR_CONTROL_COMMAND: asset=%s command=%s "
           "operation=%s permit=%s\n",
           command.asset_id,
           command.command_id,
           command.operation,
           command.permit_id);
    fflush(stdout);

    for (int attempt = 0; attempt < 200; attempt++) {
        dagdds_ControlAcknowledgement acknowledgement = {0};
        void *samples[1] = {&acknowledgement};
        dds_sample_info_t information[1];

        dds_return_t count =
            dds_take(ack_reader, samples, information, 1, 1);
        if (count < 0)
            return report_dds_error("dds_take", count);

        if (count == 1 && information[0].valid_data &&
            strcmp(acknowledgement.command_id, command.command_id) == 0) {
            printf("VENDOR_CONTROL_ACK: asset=%s command=%s "
                   "accepted=%s reason=%s\n",
                   acknowledgement.asset_id,
                   acknowledgement.command_id,
                   acknowledgement.accepted ? "true" : "false",
                   acknowledgement.reason);

            if (!acknowledgement.accepted) {
                fprintf(stderr,
                        "VENDOR_CONTROL_ERROR: "
                        "Plant rejected the Security-issued permit\n");
                return EXIT_FAILURE;
            }

            dds_delete(participant);
            return EXIT_SUCCESS;
        }

        dds_sleepfor(DDS_MSECS(100));
    }

    fprintf(stderr,
            "VENDOR_CONTROL_ERROR: timed out waiting for acknowledgement\n");
    return EXIT_FAILURE;
}
