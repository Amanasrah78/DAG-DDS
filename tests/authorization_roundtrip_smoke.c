#include <dds/dds.h>

#include <inttypes.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "dagdds_types.h"

#define DAGDDS_DOMAIN_ID 0
#define DAGDDS_PARTITION "dagdds.asset.compressor-7"
#define DAGDDS_REQUEST_TOPIC "DAGDDS_AuthorizationRequest"
#define DAGDDS_DECISION_TOPIC "DAGDDS_AuthorizationDecision"
#define DAGDDS_MANIFEST_DIGEST \
    "bf408998f88f618fddf4c5b49f6d0c7c5ec4bf7d60b9e1aada25a2bea584af53"

static int fail(const char *operation, dds_return_t code)
{
    fprintf(stderr, "AUTHORIZATION_SMOKE_FAIL: %s: %s\n",
            operation, dds_strretcode(code));
    return EXIT_FAILURE;
}

static int wait_for_reader(dds_entity_t writer)
{
    for (int attempt = 0; attempt < 150; attempt++) {
        dds_publication_matched_status_t matched = {0};
        dds_return_t result =
            dds_get_publication_matched_status(writer, &matched);

        if (result < 0)
            return fail("dds_get_publication_matched_status", result);

        if (matched.current_count > 0)
            return EXIT_SUCCESS;

        dds_sleepfor(DDS_MSECS(100));
    }

    fprintf(stderr,
            "AUTHORIZATION_SMOKE_FAIL: timed out waiting for Security\n");
    return EXIT_FAILURE;
}

static bool is_lowercase_sha256(const char *value)
{
    size_t index;

    if (strlen(value) != 64U) {
        return false;
    }

    for (index = 0U; index < 64U; ++index) {
        if (!((value[index] >= '0' && value[index] <= '9') ||
              (value[index] >= 'a' && value[index] <= 'f'))) {
            return false;
        }
    }

    return true;
}

int main(void)
{
    dds_entity_t participant =
        dds_create_participant(DAGDDS_DOMAIN_ID, NULL, NULL);
    if (participant < 0)
        return fail("dds_create_participant", participant);

    dds_entity_t request_topic = dds_create_topic(
        participant,
        &dagdds_AuthorizationRequest_desc,
        DAGDDS_REQUEST_TOPIC,
        NULL,
        NULL);
    if (request_topic < 0)
        return fail("dds_create_topic(AuthorizationRequest)", request_topic);

    dds_entity_t decision_topic = dds_create_topic(
        participant,
        &dagdds_AuthorizationDecision_desc,
        DAGDDS_DECISION_TOPIC,
        NULL,
        NULL);
    if (decision_topic < 0)
        return fail("dds_create_topic(AuthorizationDecision)", decision_topic);

    const char *partitions[] = {DAGDDS_PARTITION};
    dds_qos_t *partition_qos = dds_create_qos();
    dds_qset_partition(partition_qos, 1, partitions);

    dds_entity_t publisher =
        dds_create_publisher(participant, partition_qos, NULL);
    if (publisher < 0)
        return fail("dds_create_publisher", publisher);

    dds_entity_t subscriber =
        dds_create_subscriber(participant, partition_qos, NULL);
    dds_delete_qos(partition_qos);
    if (subscriber < 0)
        return fail("dds_create_subscriber", subscriber);

    dds_qos_t *endpoint_qos = dds_create_qos();
    dds_qset_reliability(
        endpoint_qos, DDS_RELIABILITY_RELIABLE, DDS_SECS(5));

    dds_entity_t request_writer =
        dds_create_writer(
            publisher, request_topic, endpoint_qos, NULL);
    if (request_writer < 0)
        return fail("dds_create_writer(AuthorizationRequest)",
                    request_writer);

    dds_entity_t decision_reader =
        dds_create_reader(
            subscriber, decision_topic, endpoint_qos, NULL);
    dds_delete_qos(endpoint_qos);
    if (decision_reader < 0)
        return fail("dds_create_reader(AuthorizationDecision)",
                    decision_reader);

    if (wait_for_reader(request_writer) != EXIT_SUCCESS)
        return EXIT_FAILURE;

    dagdds_AuthorizationRequest request = {0};
    snprintf(request.asset_id, sizeof request.asset_id,
             "%s", "compressor-7");
    snprintf(request.request_id, sizeof request.request_id,
             "%s", "authorization-smoke-001");
    request.timestamp_ns = (uint64_t)dds_time();
    snprintf(request.subject, sizeof request.subject,
             "%s", "dagdds-plant");
    snprintf(request.operation, sizeof request.operation,
             "%s", "diagnose");
    snprintf(request.manifest_digest, sizeof request.manifest_digest,
             "%s", DAGDDS_MANIFEST_DIGEST);

    dds_return_t result = dds_write(request_writer, &request);
    if (result < 0)
        return fail("dds_write(AuthorizationRequest)", result);

    for (int attempt = 0; attempt < 200; attempt++) {
        dagdds_AuthorizationDecision decision = {0};
        void *samples[1] = {&decision};
        dds_sample_info_t information[1];

        dds_return_t count =
            dds_take(decision_reader, samples, information, 1, 1);
        if (count < 0)
            return fail("dds_take(AuthorizationDecision)", count);

        if (count == 1 && information[0].valid_data &&
            strcmp(decision.request_id, request.request_id) == 0) {
            if (!decision.allowed) {
                fprintf(stderr,
                        "AUTHORIZATION_SMOKE_FAIL: "
                        "eligible request was denied\n");
                return EXIT_FAILURE;
            }

            if (decision.graph_epoch != 1U) {
                fprintf(stderr,
                        "AUTHORIZATION_SMOKE_FAIL: "
                        "expected graph epoch 1, received %" PRIu64 "\n",
                        decision.graph_epoch);
                return EXIT_FAILURE;
            }

            if (!is_lowercase_sha256(decision.permit_id) ||
                !is_lowercase_sha256(
                    decision.provenance_digest)) {
                fprintf(stderr,
                        "AUTHORIZATION_SMOKE_FAIL: decision lacks "
                        "a valid permit or provenance digest\n");
                return EXIT_FAILURE;
            }

            printf("AUTHORIZATION_SMOKE_PASS: request=%s "
                   "allowed=true graph_epoch=%" PRIu64
                   " manifest_submitted=true permit_issued=true "
                   "permit=%s provenance=%s\n",
                   decision.request_id,
                   decision.graph_epoch,
                   decision.permit_id,
                   decision.provenance_digest);
            dds_delete(participant);
            return EXIT_SUCCESS;
        }

        dds_sleepfor(DDS_MSECS(100));
    }

    fprintf(stderr,
            "AUTHORIZATION_SMOKE_FAIL: timed out waiting for decision\n");
    return EXIT_FAILURE;
}
