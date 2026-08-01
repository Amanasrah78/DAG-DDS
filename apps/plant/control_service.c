#include <dds/dds.h>

#include <inttypes.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "dagdds_types.h"
#include "manifest_profile.h"
#include "capability_policy.h"
#include "permit_verifier.h"
#include "replay_store.h"
#include "revocation_store.h"

#define DAGDDS_DOMAIN_ID 0
#define DAGDDS_PARTITION "dagdds.asset.compressor-7"
#define DAGDDS_COMMAND_TOPIC "DAGDDS_ControlCommand"
#define DAGDDS_ACK_TOPIC "DAGDDS_ControlAcknowledgement"
#define DAGDDS_REQUEST_TOPIC "DAGDDS_AuthorizationRequest"
#define DAGDDS_DECISION_TOPIC "DAGDDS_AuthorizationDecision"
#define DAGDDS_PERMIT_CA \
    "/etc/dagdds/security/permit/manifest-ca-cert.pem"
#define DAGDDS_PERMIT_SIGNER \
    "/etc/dagdds/security/permit/permit-signer-cert.pem"
#define DAGDDS_REVOCATION_STATE_DEFAULT \
    "/var/lib/dagdds/revocation/plant.state"
#define DAGDDS_REPLAY_STATE_DEFAULT \
    "/var/lib/dagdds/replay/consumed-permits.state"
#define DAGDDS_CAPABILITY_STATE_DEFAULT \
    "/var/lib/dagdds/capabilities/active.state"
#define DAGDDS_VENDOR_FINGERPRINT \
    "4fbc88a643b60a24a7bf865013f680cba7d2c889c7059ef73c6445920d44cf0e"
#define DAGDDS_PLANT_FINGERPRINT \
    "2f775213894a6ee0279bceab1436c5462759697446bd7924f7137d489cc9f7d1"
#define DAGDDS_CONTROL_RESOURCE_DIGEST \
    "5e1c151a15d200a6bb1c2a8adf4f08ec6e528d7acd13fa42f04b88a64515165d"

static const char *state_path(const char *environment_name,
                              const char *default_path)
{
    const char *path = getenv(environment_name);
    return path != NULL && path[0] != '\0' ? path : default_path;
}

static volatile sig_atomic_t keep_running = 1;

static bool install_control_capability(uint64_t graph_epoch,
                                       int64_t expires_at)
{
    dagdds_capability_policy_t policy = {0};
    static const struct {
        const char *subject;
        const char *fingerprint;
        const char *direction;
        const char *topic;
    } resources[] = {
        {"dagdds-vendor", DAGDDS_VENDOR_FINGERPRINT,
         "publish", DAGDDS_COMMAND_TOPIC},
        {"dagdds-plant", DAGDDS_PLANT_FINGERPRINT,
         "subscribe", DAGDDS_COMMAND_TOPIC},
        {"dagdds-plant", DAGDDS_PLANT_FINGERPRINT,
         "publish", DAGDDS_ACK_TOPIC},
        {"dagdds-vendor", DAGDDS_VENDOR_FINGERPRINT,
         "subscribe", DAGDDS_ACK_TOPIC}
    };
    size_t index;
    policy.graph_epoch = graph_epoch;
    policy.entry_count = sizeof(resources) / sizeof(resources[0]);
    for (index = 0U; index < policy.entry_count; ++index) {
        dagdds_capability_entry_t *entry = &policy.entries[index];
        (void)snprintf(entry->subject, sizeof(entry->subject), "%s",
                       resources[index].subject);
        (void)snprintf(entry->participant_fingerprint,
                       sizeof(entry->participant_fingerprint), "%s",
                       resources[index].fingerprint);
        entry->domain_id = DAGDDS_DOMAIN_ID;
        (void)snprintf(entry->partition, sizeof(entry->partition), "%s",
                       DAGDDS_PARTITION);
        (void)snprintf(entry->direction, sizeof(entry->direction), "%s",
                       resources[index].direction);
        (void)snprintf(entry->topic, sizeof(entry->topic), "%s",
                       resources[index].topic);
        (void)snprintf(entry->resource_digest,
                       sizeof(entry->resource_digest), "%s",
                       DAGDDS_CONTROL_RESOURCE_DIGEST);
        entry->graph_epoch = graph_epoch;
        entry->expires_at = expires_at;
    }
    return dagdds_capability_policy_save_atomic(
        state_path("DAGDDS_CAPABILITY_STATE",
                   DAGDDS_CAPABILITY_STATE_DEFAULT),
        &policy);
}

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

static int wait_for_security(dds_entity_t writer)
{
    for (int attempt = 0; attempt < 150; ++attempt) {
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
            "PLANT_CONTROL_ERROR: timed out waiting for Security\n");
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

    dds_entity_t request_topic = dds_create_topic(
        participant, &dagdds_AuthorizationRequest_desc,
        DAGDDS_REQUEST_TOPIC, NULL, NULL);
    dds_entity_t decision_topic = dds_create_topic(
        participant, &dagdds_AuthorizationDecision_desc,
        DAGDDS_DECISION_TOPIC, NULL, NULL);
    if (request_topic < 0 || decision_topic < 0)
        return report_dds_error("dds_create_topic(Authorization)",
                                request_topic < 0 ? request_topic : decision_topic);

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

    endpoint_qos = dds_create_qos();
    dds_qset_reliability(
        endpoint_qos, DDS_RELIABILITY_RELIABLE, DDS_SECS(5));
    dds_entity_t request_writer = dds_create_writer(
        publisher, request_topic, endpoint_qos, NULL);
    dds_entity_t decision_reader = dds_create_reader(
        subscriber, decision_topic, endpoint_qos, NULL);
    dds_delete_qos(endpoint_qos);
    if (request_writer < 0 || decision_reader < 0)
        return report_dds_error("dds_create_endpoint(Authorization)",
                                request_writer < 0 ? request_writer : decision_reader);

    if (wait_for_security(request_writer) != EXIT_SUCCESS)
        return EXIT_FAILURE;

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

        dagdds_AuthorizationRequest authorization_request = {0};
        snprintf(authorization_request.asset_id,
                 sizeof authorization_request.asset_id,
                 "%s", command.asset_id);
        snprintf(authorization_request.request_id,
                 sizeof authorization_request.request_id,
                 "%s", command.command_id);
        authorization_request.timestamp_ns = (uint64_t)dds_time();
        snprintf(authorization_request.subject,
                 sizeof authorization_request.subject,
                 "%s", "dagdds-vendor");
        snprintf(authorization_request.operation,
                 sizeof authorization_request.operation,
                 "%s", command.operation);
        snprintf(authorization_request.manifest_digest,
                 sizeof authorization_request.manifest_digest,
                 "%s", DAGDDS_MANIFEST_EXPECTED_DIGEST);

        dds_return_t authorization_write =
            dds_write(request_writer, &authorization_request);
        if (authorization_write < 0)
            return report_dds_error(
                "dds_write(AuthorizationRequest)", authorization_write);

        bool permit_valid = false;
        char permit_reason[128] = "authorization decision denied";
        dagdds_permit_verify_status_t verify_status =
            DAGDDS_PERMIT_VERIFY_SIGNATURE_ERROR;
        for (int attempt = 0; attempt < 200; ++attempt) {
            dagdds_AuthorizationDecision decision = {0};
            void *decision_samples[1] = {&decision};
            dds_sample_info_t decision_information[1];
            dds_return_t decision_count = dds_take(
                decision_reader, decision_samples,
                decision_information, 1, 1);
            if (decision_count < 0)
                return report_dds_error(
                    "dds_take(AuthorizationDecision)", decision_count);
            if (decision_count == 1 &&
                decision_information[0].valid_data &&
                strcmp(decision.request_id,
                       authorization_request.request_id) == 0) {
                if (decision.allowed) {
                    dagdds_revocation_state_t revocation_state = {0};
                    dagdds_revocation_status_t revocation_status =
                        dagdds_revocation_load(
                            state_path("DAGDDS_REVOCATION_STATE",
                                       DAGDDS_REVOCATION_STATE_DEFAULT),
                            &revocation_state);
                    if (revocation_status != DAGDDS_REVOCATION_OK) {
                        snprintf(permit_reason, sizeof(permit_reason),
                                 "revocation %s",
                                 dagdds_revocation_status_string(
                                     revocation_status));
                        break;
                    }
                    const dagdds_permit_expectation_t expected = {
                        .permit_id = decision.permit_id,
                        .request_id = authorization_request.request_id,
                        .asset_id = command.asset_id,
                        .subject = "dagdds-vendor",
                        .operation = command.operation,
                        .manifest_digest = DAGDDS_MANIFEST_EXPECTED_DIGEST,
                        .graph_epoch = revocation_state.graph_epoch,
                        .provenance_digest = decision.provenance_digest,
                        .current_time = (int64_t)time(NULL),
                        .participant_fingerprint =
                            DAGDDS_VENDOR_FINGERPRINT,
                        .resource_digest =
                            DAGDDS_CONTROL_RESOURCE_DIGEST,
                        .audience = "dagdds-plant",
                        .domain_id = 0U,
                        .partition = DAGDDS_PARTITION
                    };
                    int64_t verified_expires_at = 0;
                    verify_status = dagdds_permit_verify_base64_ex(
                        decision.permit_cms_base64,
                        DAGDDS_PERMIT_CA,
                        DAGDDS_PERMIT_SIGNER,
                        &expected,
                        &verified_expires_at);
                    permit_valid =
                        verify_status == DAGDDS_PERMIT_VERIFY_OK;
                    snprintf(permit_reason, sizeof(permit_reason), "%s",
                             dagdds_permit_verify_status_string(
                                 verify_status));
                    if (permit_valid) {
                        bool consumed = false;
                        dagdds_replay_status_t replay_status =
                            dagdds_replay_consume(
                                state_path("DAGDDS_REPLAY_STATE",
                                           DAGDDS_REPLAY_STATE_DEFAULT),
                                decision.permit_id,
                                authorization_request.request_id,
                                &consumed);
                        permit_valid = replay_status == DAGDDS_REPLAY_OK &&
                                       consumed;
                        if (!permit_valid) {
                            snprintf(permit_reason,
                                     sizeof(permit_reason), "%s",
                                     dagdds_replay_status_string(
                                         replay_status));
                        } else if (!install_control_capability(
                                       revocation_state.graph_epoch,
                                       verified_expires_at)) {
                            permit_valid = false;
                            snprintf(permit_reason,
                                     sizeof(permit_reason), "%s",
                                     "capability installation failed");
                        } else {
                            snprintf(
                                permit_reason, sizeof(permit_reason), "%s",
                                "signed permit validated and installed");
                        }
                    }
                }
                break;
            }
            dds_sleepfor(DDS_MSECS(100));
        }

        dagdds_ControlAcknowledgement acknowledgement = {0};
        snprintf(acknowledgement.asset_id,
                 sizeof acknowledgement.asset_id,
                 "%s", command.asset_id);
        snprintf(acknowledgement.command_id,
                 sizeof acknowledgement.command_id,
                 "%s", command.command_id);
        acknowledgement.timestamp_ns = (uint64_t)dds_time();
        acknowledgement.accepted = permit_valid;
        snprintf(acknowledgement.reason,
                 sizeof acknowledgement.reason,
                 "%s", permit_reason);

        dds_return_t write_result =
            dds_write(ack_writer, &acknowledgement);
        if (write_result < 0)
            return report_dds_error("dds_write", write_result);

        printf("PLANT_CONTROL_ACK: asset=%s command=%s "
               "accepted=%s reason=%s\n",
               acknowledgement.asset_id,
               acknowledgement.command_id,
               acknowledgement.accepted ? "true" : "false",
               acknowledgement.reason);
        fflush(stdout);
    }

    dds_delete(participant);
    return EXIT_SUCCESS;
}
