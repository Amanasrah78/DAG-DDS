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
#define DAGDDS_AUDIT_TOPIC "DAGDDS_AuditEvent"
#define DAGDDS_REVOCATION_TOPIC "DAGDDS_RevocationNotice"

static volatile sig_atomic_t keep_running = 1;

static void handle_signal(int signal_number)
{
    (void)signal_number;
    keep_running = 0;
}

static int report_dds_error(const char *operation, dds_return_t code)
{
    fprintf(stderr, "SECURITY_EVENT_ERROR: %s: %s\n",
            operation, dds_strretcode(code));
    return EXIT_FAILURE;
}

static uint64_t parse_count(int argc, char **argv)
{
    if (argc == 1)
        return 0;

    if (argc != 3 || strcmp(argv[1], "--count") != 0) {
        fprintf(stderr, "usage: %s [--count events]\n", argv[0]);
        exit(EXIT_FAILURE);
    }

    char *end = NULL;
    unsigned long long value = strtoull(argv[2], &end, 10);

    if (argv[2][0] == '\0' || end == NULL || *end != '\0' || value == 0) {
        fprintf(stderr,
                "SECURITY_EVENT_ERROR: event count must be positive\n");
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

    dds_entity_t audit_topic = dds_create_topic(
        participant,
        &dagdds_AuditEvent_desc,
        DAGDDS_AUDIT_TOPIC,
        NULL,
        NULL);
    if (audit_topic < 0)
        return report_dds_error(
            "dds_create_topic(AuditEvent)", audit_topic);

    dds_entity_t revocation_topic = dds_create_topic(
        participant,
        &dagdds_RevocationNotice_desc,
        DAGDDS_REVOCATION_TOPIC,
        NULL,
        NULL);
    if (revocation_topic < 0)
        return report_dds_error(
            "dds_create_topic(RevocationNotice)", revocation_topic);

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

    dds_entity_t audit_reader =
        dds_create_reader(
            subscriber, audit_topic, endpoint_qos, NULL);
    if (audit_reader < 0)
        return report_dds_error(
            "dds_create_reader(AuditEvent)", audit_reader);

    dds_entity_t revocation_writer =
        dds_create_writer(
            publisher, revocation_topic, endpoint_qos, NULL);
    dds_delete_qos(endpoint_qos);
    if (revocation_writer < 0)
        return report_dds_error(
            "dds_create_writer(RevocationNotice)", revocation_writer);

    uint64_t processed = 0;

    while (keep_running &&
           (requested_count == 0 || processed < requested_count)) {
        dagdds_AuditEvent audit = {0};
        void *samples[1] = {&audit};
        dds_sample_info_t information[1];

        dds_return_t count =
            dds_take(audit_reader, samples, information, 1, 1);
        if (count < 0)
            return report_dds_error("dds_take", count);

        if (count != 1 || !information[0].valid_data) {
            dds_sleepfor(DDS_MSECS(100));
            continue;
        }

        processed++;

        printf("SECURITY_AUDIT_EVENT: asset=%s event=%s "
               "actor=%s action=%s outcome=%s\n",
               audit.asset_id,
               audit.event_id,
               audit.actor,
               audit.action,
               audit.outcome);
        fflush(stdout);

        dagdds_RevocationNotice revocation = {0};
        snprintf(revocation.asset_id, sizeof revocation.asset_id,
                 "%s", audit.asset_id);
        snprintf(revocation.revocation_id,
                 sizeof revocation.revocation_id,
                 "revoke-%.57s", audit.event_id);
        revocation.timestamp_ns = (uint64_t)dds_time();
        revocation.graph_epoch = 1;
        snprintf(revocation.revoked_grant_id,
                 sizeof revocation.revoked_grant_id,
                 "%s", "test-grant");

        dds_return_t result =
            dds_write(revocation_writer, &revocation);
        if (result < 0)
            return report_dds_error("dds_write", result);

        printf("SECURITY_REVOCATION_NOTICE: asset=%s revocation=%s "
               "grant=%s graph_epoch=%" PRIu64 "\n",
               revocation.asset_id,
               revocation.revocation_id,
               revocation.revoked_grant_id,
               revocation.graph_epoch);
        fflush(stdout);
    }

    dds_delete(participant);
    return EXIT_SUCCESS;
}
