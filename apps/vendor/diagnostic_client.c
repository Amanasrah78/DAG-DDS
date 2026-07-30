#include <dds/dds.h>

#include <inttypes.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "dagdds_types.h"

#define DAGDDS_DOMAIN_ID 0
#define DAGDDS_PARTITION "dagdds.asset.compressor-7"
#define DAGDDS_REQUEST_TOPIC "DAGDDS_DiagnosticRequest"
#define DAGDDS_RESULT_TOPIC "DAGDDS_DiagnosticResult"
#define DAGDDS_ASSET_ID "compressor-7"

static int report_dds_error(const char *operation, dds_return_t code)
{
    fprintf(stderr, "VENDOR_DIAGNOSTIC_ERROR: %s: %s\n",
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

    fprintf(stderr,
            "VENDOR_DIAGNOSTIC_ERROR: timed out waiting for Plant\n");
    return EXIT_FAILURE;
}

int main(void)
{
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

    dds_entity_t request_writer =
        dds_create_writer(
            publisher, request_topic, endpoint_qos, NULL);
    if (request_writer < 0)
        return report_dds_error(
            "dds_create_writer(DiagnosticRequest)", request_writer);

    dds_entity_t result_reader =
        dds_create_reader(
            subscriber, result_topic, endpoint_qos, NULL);
    dds_delete_qos(endpoint_qos);
    if (result_reader < 0)
        return report_dds_error(
            "dds_create_reader(DiagnosticResult)", result_reader);

    if (wait_for_plant(request_writer) != EXIT_SUCCESS)
        return EXIT_FAILURE;

    const uint64_t request_number = (uint64_t)dds_time();

    dagdds_DiagnosticRequest request = {0};
    snprintf(request.asset_id, sizeof request.asset_id,
             "%s", DAGDDS_ASSET_ID);
    snprintf(request.request_id, sizeof request.request_id,
             "diagnostic-%" PRIu64, request_number);
    request.timestamp_ns = request_number;
    snprintf(request.diagnostic_type, sizeof request.diagnostic_type,
             "%s", "bearing-health");

    dds_return_t result =
        dds_write(request_writer, &request);
    if (result < 0)
        return report_dds_error("dds_write", result);

    printf("VENDOR_DIAGNOSTIC_REQUEST: asset=%s request=%s type=%s\n",
           request.asset_id,
           request.request_id,
           request.diagnostic_type);
    fflush(stdout);

    for (int attempt = 0; attempt < 200; attempt++) {
        dagdds_DiagnosticResult diagnostic = {0};
        void *samples[1] = {&diagnostic};
        dds_sample_info_t information[1];

        dds_return_t count =
            dds_take(result_reader, samples, information, 1, 1);
        if (count < 0)
            return report_dds_error("dds_take", count);

        if (count == 1 && information[0].valid_data &&
            strcmp(diagnostic.request_id, request.request_id) == 0) {
            printf("VENDOR_DIAGNOSTIC_RESULT: asset=%s request=%s "
                   "healthy=%s score=%.2f summary=%s\n",
                   diagnostic.asset_id,
                   diagnostic.request_id,
                   diagnostic.healthy ? "true" : "false",
                   diagnostic.health_score,
                   diagnostic.summary);
            dds_delete(participant);
            return EXIT_SUCCESS;
        }

        dds_sleepfor(DDS_MSECS(100));
    }

    fprintf(stderr,
            "VENDOR_DIAGNOSTIC_ERROR: timed out waiting for result\n");
    return EXIT_FAILURE;
}
