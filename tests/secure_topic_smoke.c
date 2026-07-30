#include <dds/dds.h>
#include <inttypes.h>
#include <stdio.h>
#include <string.h>

#include "dagdds_types.h"

static int fail(const char *operation, dds_return_t code)
{
    fprintf(stderr, "SECURE_TOPIC_FAIL: %s: %s\n",
            operation, dds_strretcode(code));
    return 1;
}

int main(int argc, char **argv)
{
    if (argc != 2 ||
        (strcmp(argv[1], "publish") != 0 &&
         strcmp(argv[1], "subscribe") != 0)) {
        fprintf(stderr, "usage: %s publish|subscribe\n", argv[0]);
        return 2;
    }

    dds_entity_t participant = dds_create_participant(0, NULL, NULL);
    if (participant < 0)
        return fail("dds_create_participant", participant);

    dds_entity_t topic = dds_create_topic(
        participant,
        &dagdds_VibrationTelemetry_desc,
        "DAGDDS_VibrationTelemetry",
        NULL,
        NULL);
    if (topic < 0)
        return fail("dds_create_topic", topic);

    const char *partitions[] = {"dagdds.asset.compressor-7"};
    dds_qos_t *partition_qos = dds_create_qos();
    dds_qset_partition(partition_qos, 1, partitions);

    dds_qos_t *endpoint_qos = dds_create_qos();
    dds_qset_reliability(
        endpoint_qos, DDS_RELIABILITY_RELIABLE, DDS_SECS(5));

    if (strcmp(argv[1], "publish") == 0) {
        dds_entity_t publisher =
            dds_create_publisher(participant, partition_qos, NULL);
        if (publisher < 0)
            return fail("dds_create_publisher", publisher);

        dds_entity_t writer =
            dds_create_writer(publisher, topic, endpoint_qos, NULL);
        if (writer < 0)
            return fail("dds_create_writer", writer);

        dagdds_VibrationTelemetry sample = {0};
        snprintf(sample.asset_id, sizeof sample.asset_id, "compressor-7");
        sample.sequence_number = 1;
        sample.timestamp_ns = (uint64_t)dds_time();
        sample.vibration_mm_s = 4.25;
        sample.temperature_c = 61.5;

        for (int attempt = 0; attempt < 30; attempt++) {
            dds_return_t result = dds_write(writer, &sample);
            if (result < 0)
                return fail("dds_write", result);
            dds_sleepfor(DDS_MSECS(500));
        }

        puts("SECURE_TOPIC_PUBLISH_PASS");
    } else {
        dds_entity_t subscriber =
            dds_create_subscriber(participant, partition_qos, NULL);
        if (subscriber < 0)
            return fail("dds_create_subscriber", subscriber);

        dds_entity_t reader =
            dds_create_reader(subscriber, topic, endpoint_qos, NULL);
        if (reader < 0)
            return fail("dds_create_reader", reader);

        for (int attempt = 0; attempt < 200; attempt++) {
            dagdds_VibrationTelemetry sample = {0};
            void *samples[1] = {&sample};
            dds_sample_info_t info[1];

            dds_return_t count =
                dds_take(reader, samples, info, 1, 1);
            if (count < 0)
                return fail("dds_take", count);

            if (count == 1 && info[0].valid_data) {
                printf("SECURE_TOPIC_SUBSCRIBE_PASS: "
                       "asset=%s sequence=%" PRIu64
                       " vibration=%.2f temperature=%.2f\n",
                       sample.asset_id,
                       sample.sequence_number,
                       sample.vibration_mm_s,
                       sample.temperature_c);
                dds_delete(participant);
                dds_delete_qos(endpoint_qos);
                dds_delete_qos(partition_qos);
                return 0;
            }

            dds_sleepfor(DDS_MSECS(100));
        }

        fprintf(stderr, "SECURE_TOPIC_FAIL: timed out waiting for sample\n");
        return 1;
    }

    dds_delete(participant);
    dds_delete_qos(endpoint_qos);
    dds_delete_qos(partition_qos);
    return 0;
}
