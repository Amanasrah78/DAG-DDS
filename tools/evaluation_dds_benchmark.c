#define _POSIX_C_SOURCE 200809L

#include <dds/dds.h>

#include "dagdds_types.h"

#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define PARTITION "dagdds.asset.compressor-7"
#define COMMAND_TOPIC "DAGDDS_ControlCommand"
#define ACK_TOPIC "DAGDDS_ControlAcknowledgement"

static uint64_t now_ns(void)
{
    struct timespec value;
    if (clock_gettime(CLOCK_MONOTONIC, &value) != 0) exit(EXIT_FAILURE);
    return (uint64_t)value.tv_sec * UINT64_C(1000000000) +
           (uint64_t)value.tv_nsec;
}

static void require_entity(dds_entity_t entity, const char *name)
{
    if (entity < 0) {
        fprintf(stderr, "%s: %s\n", name, dds_strretcode(entity));
        exit(EXIT_FAILURE);
    }
}

static void wait_match(dds_entity_t writer)
{
    int attempt;
    for (attempt = 0; attempt < 300; ++attempt) {
        dds_publication_matched_status_t status = {0};
        if (dds_get_publication_matched_status(writer, &status) < 0)
            exit(EXIT_FAILURE);
        if (status.current_count > 0) return;
        dds_sleepfor(DDS_MSECS(50));
    }
    fprintf(stderr, "DDS evaluation: endpoint match timeout\n");
    exit(EXIT_FAILURE);
}

int main(int argc, char **argv)
{
    size_t count, warmup, processed = 0U;
    bool requester;
    dds_entity_t participant, command_topic, ack_topic;
    dds_qos_t *qos;
    const char *partitions[] = {PARTITION};
    dds_entity_t publisher, subscriber, writer, reader;
    uint64_t admission_start, admission_elapsed;
    if (argc != 5 ||
        (strcmp(argv[1], "requester") != 0 &&
         strcmp(argv[1], "responder") != 0) ||
        (count = (size_t)strtoul(argv[2], NULL, 10)) == 0U)
        return EXIT_FAILURE;
    warmup = (size_t)strtoul(argv[3], NULL, 10);
    requester = strcmp(argv[1], "requester") == 0;
    admission_start = now_ns();
    participant = dds_create_participant(0, NULL, NULL);
    require_entity(participant, "participant");
    command_topic = dds_create_topic(
        participant, &dagdds_ControlCommand_desc,
        COMMAND_TOPIC, NULL, NULL);
    ack_topic = dds_create_topic(
        participant, &dagdds_ControlAcknowledgement_desc,
        ACK_TOPIC, NULL, NULL);
    require_entity(command_topic, "command topic");
    require_entity(ack_topic, "ack topic");
    qos = dds_create_qos();
    dds_qset_partition(qos, 1U, partitions);
    publisher = dds_create_publisher(participant, qos, NULL);
    subscriber = dds_create_subscriber(participant, qos, NULL);
    dds_delete_qos(qos);
    require_entity(publisher, "publisher");
    require_entity(subscriber, "subscriber");
    qos = dds_create_qos();
    dds_qset_reliability(qos, DDS_RELIABILITY_RELIABLE, DDS_SECS(5));
    dds_qset_history(qos, DDS_HISTORY_KEEP_ALL, 0);
    writer = dds_create_writer(
        publisher, requester ? command_topic : ack_topic, qos, NULL);
    reader = dds_create_reader(
        subscriber, requester ? ack_topic : command_topic, qos, NULL);
    dds_delete_qos(qos);
    require_entity(writer, "writer");
    require_entity(reader, "reader");
    wait_match(writer);
    admission_elapsed = now_ns() - admission_start;
    if (requester) {
        puts("benchmark,mode,iteration,latency_ns,payload_bytes");
        printf("endpoint_admission,%s,0,%" PRIu64 ",0\n",
               argv[4], admission_elapsed);
    }
    while (processed < count + warmup) {
        if (requester) {
            dagdds_ControlCommand command = {0};
            uint64_t start;
            snprintf(command.asset_id, sizeof(command.asset_id), "compressor-7");
            snprintf(command.command_id, sizeof(command.command_id),
                     "eval-%zu", processed);
            command.timestamp_ns = (uint64_t)dds_time();
            snprintf(command.operation, sizeof(command.operation), "set-speed");
            snprintf(command.payload_digest, sizeof(command.payload_digest),
                     "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
            snprintf(command.permit_id, sizeof(command.permit_id),
                     "evaluation-permit");
            start = now_ns();
            if (dds_write(writer, &command) < 0) exit(EXIT_FAILURE);
            for (;;) {
                dagdds_ControlAcknowledgement ack = {0};
                void *samples[1] = {&ack};
                dds_sample_info_t info[1];
                dds_return_t taken = dds_take(reader, samples, info, 1, 1);
                if (taken < 0) exit(EXIT_FAILURE);
                if (taken == 1 && info[0].valid_data &&
                    strcmp(ack.command_id, command.command_id) == 0) {
                    uint64_t elapsed = now_ns() - start;
                    if (processed >= warmup)
                        printf("dds_rtt,%s,%zu,%" PRIu64 ",%zu\n",
                               argv[4], processed - warmup, elapsed,
                               sizeof(command) + sizeof(ack));
                    break;
                }
                dds_sleepfor(DDS_MSECS(1));
            }
        } else {
            dagdds_ControlCommand command = {0};
            void *samples[1] = {&command};
            dds_sample_info_t info[1];
            dds_return_t taken = dds_take(reader, samples, info, 1, 1);
            if (taken < 0) exit(EXIT_FAILURE);
            if (taken != 1 || !info[0].valid_data) {
                dds_sleepfor(DDS_MSECS(1));
                continue;
            }
            dagdds_ControlAcknowledgement ack = {0};
            snprintf(ack.asset_id, sizeof(ack.asset_id), "%s", command.asset_id);
            snprintf(ack.command_id, sizeof(ack.command_id), "%s", command.command_id);
            ack.timestamp_ns = (uint64_t)dds_time();
            ack.accepted = true;
            snprintf(ack.reason, sizeof(ack.reason), "evaluation");
            if (dds_write(writer, &ack) < 0) exit(EXIT_FAILURE);
        }
        ++processed;
    }
    dds_delete(participant);
    return EXIT_SUCCESS;
}
