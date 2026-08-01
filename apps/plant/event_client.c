#include <dds/dds.h>

#include <inttypes.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "dagdds_types.h"
#include "capability_policy.h"
#include "revocation_store.h"

#define DAGDDS_DOMAIN_ID 0
#define DAGDDS_PARTITION "dagdds.asset.compressor-7"
#define DAGDDS_AUDIT_TOPIC "DAGDDS_AuditEvent"
#define DAGDDS_REVOCATION_TOPIC "DAGDDS_RevocationNotice"
#define DAGDDS_ASSET_ID "compressor-7"
#define DAGDDS_REVOCATION_STATE_DEFAULT \
    "/var/lib/dagdds/revocation/plant.state"
#define DAGDDS_CAPABILITY_STATE_DEFAULT \
    "/var/lib/dagdds/capabilities/active.state"

static const char *revocation_state_path(void)
{
    const char *path = getenv("DAGDDS_REVOCATION_STATE");
    return path != NULL && path[0] != '\0'
               ? path : DAGDDS_REVOCATION_STATE_DEFAULT;
}

static int report_dds_error(const char *operation, dds_return_t code)
{
    fprintf(stderr, "PLANT_EVENT_ERROR: %s: %s\n",
            operation, dds_strretcode(code));
    return EXIT_FAILURE;
}

static int wait_for_security(dds_entity_t writer)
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
            "PLANT_EVENT_ERROR: timed out waiting for Security\n");
    return EXIT_FAILURE;
}

int main(void)
{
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

    dds_entity_t audit_writer =
        dds_create_writer(
            publisher, audit_topic, endpoint_qos, NULL);
    if (audit_writer < 0)
        return report_dds_error(
            "dds_create_writer(AuditEvent)", audit_writer);

    dds_entity_t revocation_reader =
        dds_create_reader(
            subscriber, revocation_topic, endpoint_qos, NULL);
    dds_delete_qos(endpoint_qos);
    if (revocation_reader < 0)
        return report_dds_error(
            "dds_create_reader(RevocationNotice)", revocation_reader);

    if (wait_for_security(audit_writer) != EXIT_SUCCESS)
        return EXIT_FAILURE;

    const uint64_t event_number = (uint64_t)dds_time();

    dagdds_AuditEvent audit = {0};
    snprintf(audit.asset_id, sizeof audit.asset_id,
             "%s", DAGDDS_ASSET_ID);
    snprintf(audit.event_id, sizeof audit.event_id,
             "audit-%" PRIu64, event_number);
    audit.timestamp_ns = event_number;
    snprintf(audit.actor, sizeof audit.actor,
             "%s", "dagdds-plant");
    snprintf(audit.action, sizeof audit.action,
             "%s", "security-event-test");
    snprintf(audit.outcome, sizeof audit.outcome,
             "%s", "observed");
    snprintf(audit.evidence_digest, sizeof audit.evidence_digest,
             "%s", "test-evidence-digest");

    dds_return_t result = dds_write(audit_writer, &audit);
    if (result < 0)
        return report_dds_error("dds_write", result);

    printf("PLANT_AUDIT_EVENT: asset=%s event=%s action=%s\n",
           audit.asset_id,
           audit.event_id,
           audit.action);
    fflush(stdout);

    char expected_revocation_id[65] = {0};
    snprintf(expected_revocation_id, sizeof expected_revocation_id,
             "revoke-%.57s", audit.event_id);

    for (int attempt = 0; attempt < 200; attempt++) {
        dagdds_RevocationNotice revocation = {0};
        void *samples[1] = {&revocation};
        dds_sample_info_t information[1];

        dds_return_t count =
            dds_take(revocation_reader, samples, information, 1, 1);
        if (count < 0)
            return report_dds_error("dds_take", count);

        if (count == 1 && information[0].valid_data &&
            strcmp(revocation.revocation_id,
                   expected_revocation_id) == 0) {
            bool changed = false;
            dagdds_revocation_status_t status = dagdds_revocation_apply(
                revocation_state_path(), revocation.revocation_id,
                revocation.revoked_grant_id,
                revocation.graph_epoch, &changed);
            if (status != DAGDDS_REVOCATION_OK || !changed) {
                fprintf(stderr, "PLANT_EVENT_ERROR: revocation: %s\n",
                        dagdds_revocation_status_string(status));
                return EXIT_FAILURE;
            }
            dagdds_capability_policy_t invalidated = {0};
            const char *capability_path =
                getenv("DAGDDS_CAPABILITY_STATE");
            invalidated.graph_epoch = revocation.graph_epoch;
            if (!dagdds_capability_policy_save_atomic(
                    capability_path != NULL && capability_path[0] != '\0'
                      ? capability_path
                      : DAGDDS_CAPABILITY_STATE_DEFAULT,
                    &invalidated)) {
                fprintf(stderr,
                        "PLANT_EVENT_ERROR: capability invalidation failed\n");
                return EXIT_FAILURE;
            }
            printf("PLANT_REVOCATION_NOTICE: asset=%s revocation=%s "
                   "grant=%s graph_epoch=%" PRIu64
                   " convergence_ns=%" PRIi64 "\n",
                   revocation.asset_id,
                   revocation.revocation_id,
                   revocation.revoked_grant_id,
                   revocation.graph_epoch,
                   (int64_t)dds_time() -
                   (int64_t)revocation.timestamp_ns);

            if (revocation.graph_epoch == 0) {
                fprintf(stderr,
                        "PLANT_EVENT_ERROR: invalid graph epoch\n");
                return EXIT_FAILURE;
            }

            dds_delete(participant);
            return EXIT_SUCCESS;
        }

        dds_sleepfor(DDS_MSECS(100));
    }

    fprintf(stderr,
            "PLANT_EVENT_ERROR: timed out waiting for revocation\n");
    return EXIT_FAILURE;
}
