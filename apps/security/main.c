#include <dds/dds.h>

#include <inttypes.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "dagdds_types.h"
#include "authorization_engine.h"
#include "authorization_runtime.h"
#include "grant_bundle.h"
#include "manifest_verifier.h"
#include "permit_issuer.h"
#include "revocation_store.h"

#define DAGDDS_DOMAIN_ID 0
#define DAGDDS_PARTITION "dagdds.asset.compressor-7"
#define DAGDDS_REQUEST_TOPIC "DAGDDS_AuthorizationRequest"
#define DAGDDS_DECISION_TOPIC "DAGDDS_AuthorizationDecision"
#define DAGDDS_SIGNED_MANIFEST \
    "/etc/dagdds/security/manifest/resource-manifest.p7s"
#define DAGDDS_MANIFEST_CA \
    "/etc/dagdds/security/manifest/manifest-ca-cert.pem"
#define DAGDDS_MANIFEST_SIGNER \
    "/etc/dagdds/security/manifest/manifest-signer-cert.pem"
#define DAGDDS_PERMIT_SIGNER \
    "/etc/dagdds/security/permit/permit-signer-cert.pem"
#define DAGDDS_PERMIT_SIGNER_KEY \
    "/etc/dagdds/security/permit/permit-signer-key.pem"
#define DAGDDS_PERMIT_CA \
    "/etc/dagdds/security/permit/manifest-ca-cert.pem"
#define DAGDDS_PERMIT_DIRECTORY \
    "/var/lib/dagdds/permits/issued"
#define DAGDDS_PERMIT_LIFETIME_SECONDS INT64_C(300)
#define DAGDDS_REVOCATION_STATE_DEFAULT \
    "/var/lib/dagdds/revocation/security.state"
#define DAGDDS_SIGNED_GRANT_BUNDLE \
    "/etc/dagdds/security/grants/grant-bundle.p7s"
#define DAGDDS_GRANT_CA DAGDDS_MANIFEST_CA
#define DAGDDS_GRANT_SIGNER DAGDDS_PERMIT_SIGNER

static const char *revocation_state_path(void)
{
    const char *path = getenv("DAGDDS_REVOCATION_STATE");
    return path != NULL && path[0] != '\0'
               ? path : DAGDDS_REVOCATION_STATE_DEFAULT;
}

static const char *signed_grant_bundle_path(void)
{
    const char *path = getenv("DAGDDS_SIGNED_GRANT_BUNDLE");
    return path != NULL && path[0] != '\0'
               ? path : DAGDDS_SIGNED_GRANT_BUNDLE;
}

static volatile sig_atomic_t keep_running = 1;

static void handle_signal(int signal_number)
{
    (void)signal_number;
    keep_running = 0;
}

static int report_dds_error(const char *operation, dds_return_t code)
{
    fprintf(stderr, "SECURITY_ERROR: %s: %s\n",
            operation, dds_strretcode(code));
    return EXIT_FAILURE;
}

static uint64_t parse_count(int argc, char **argv)
{
    if (argc == 1)
        return 0;

    if (argc != 3 || strcmp(argv[1], "--count") != 0) {
        fprintf(stderr, "usage: %s [--count requests]\n", argv[0]);
        exit(EXIT_FAILURE);
    }

    char *end = NULL;
    unsigned long long value = strtoull(argv[2], &end, 10);

    if (argv[2][0] == '\0' || end == NULL || *end != '\0' || value == 0) {
        fprintf(stderr, "SECURITY_ERROR: request count must be positive\n");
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

    dds_entity_t request_topic = dds_create_topic(
        participant,
        &dagdds_AuthorizationRequest_desc,
        DAGDDS_REQUEST_TOPIC,
        NULL,
        NULL);
    if (request_topic < 0) {
        dds_delete(participant);
        return report_dds_error(
            "dds_create_topic(AuthorizationRequest)", request_topic);
    }

    dds_entity_t decision_topic = dds_create_topic(
        participant,
        &dagdds_AuthorizationDecision_desc,
        DAGDDS_DECISION_TOPIC,
        NULL,
        NULL);
    if (decision_topic < 0) {
        dds_delete(participant);
        return report_dds_error(
            "dds_create_topic(AuthorizationDecision)", decision_topic);
    }

    const char *partitions[] = {DAGDDS_PARTITION};

    dds_qos_t *partition_qos = dds_create_qos();
    dds_qset_partition(partition_qos, 1, partitions);

    dds_entity_t subscriber =
        dds_create_subscriber(participant, partition_qos, NULL);
    if (subscriber < 0) {
        dds_delete_qos(partition_qos);
        dds_delete(participant);
        return report_dds_error("dds_create_subscriber", subscriber);
    }

    dds_entity_t publisher =
        dds_create_publisher(participant, partition_qos, NULL);
    dds_delete_qos(partition_qos);
    if (publisher < 0) {
        dds_delete(participant);
        return report_dds_error("dds_create_publisher", publisher);
    }

    dds_qos_t *endpoint_qos = dds_create_qos();
    dds_qset_reliability(
        endpoint_qos, DDS_RELIABILITY_RELIABLE, DDS_SECS(5));

    dds_entity_t request_reader =
        dds_create_reader(
            subscriber, request_topic, endpoint_qos, NULL);
    if (request_reader < 0) {
        dds_delete_qos(endpoint_qos);
        dds_delete(participant);
        return report_dds_error(
            "dds_create_reader(AuthorizationRequest)", request_reader);
    }

    dds_entity_t decision_writer =
        dds_create_writer(
            publisher, decision_topic, endpoint_qos, NULL);
    dds_delete_qos(endpoint_qos);
    if (decision_writer < 0) {
        dds_delete(participant);
        return report_dds_error(
            "dds_create_writer(AuthorizationDecision)", decision_writer);
    }

    dagdds_grant_bundle_t *grant_bundle =
        calloc(1U, sizeof(*grant_bundle));
    dagdds_authorization_runtime_t *authorization_runtime = NULL;
    dagdds_revocation_state_t startup_revocations = {0};
    const char *startup_revoked_edges[DAGDDS_REVOCATION_MAX_ENTRIES];
    const time_t startup_time = time(NULL);
    dagdds_grant_status_t grant_status = DAGDDS_GRANT_INVALID_ARGUMENT;
    dagdds_revocation_status_t startup_revocation_status =
        dagdds_revocation_load(
            revocation_state_path(), &startup_revocations);
    size_t startup_index;

    for (startup_index = 0U;
         startup_index < startup_revocations.entry_count;
         ++startup_index)
        startup_revoked_edges[startup_index] =
            startup_revocations.entries[startup_index].edge_id;

    if (grant_bundle != NULL && startup_time >= 0)
        grant_status = dagdds_grant_bundle_verify_file(
            signed_grant_bundle_path(),
            DAGDDS_GRANT_CA,
            DAGDDS_GRANT_SIGNER,
            (int64_t)startup_time,
            grant_bundle);

    dagdds_authorization_status_t runtime_status =
        DAGDDS_AUTHORIZATION_GRAPH_ERROR;
    if (startup_revocation_status == DAGDDS_REVOCATION_OK &&
        grant_status == DAGDDS_GRANT_OK && grant_bundle->verified)
        runtime_status = dagdds_authorization_runtime_create(
            grant_bundle,
            startup_revoked_edges,
            startup_revocations.entry_count,
            startup_revocations.graph_epoch,
            &authorization_runtime);

    if (runtime_status != DAGDDS_AUTHORIZATION_OK) {
        fprintf(stderr,
                "SECURITY_ERROR: authorization runtime initialization "
                "failed: grant=%s revocation=%s runtime=%s\n",
                dagdds_grant_status_string(grant_status),
                dagdds_revocation_status_string(
                    startup_revocation_status),
                dagdds_authorization_status_string(runtime_status));
        free(grant_bundle);
        dds_delete(participant);
        return EXIT_FAILURE;
    }

    uint64_t processed = 0;

    while (keep_running &&
           (requested_count == 0 || processed < requested_count)) {
        dagdds_AuthorizationRequest request = {0};
        void *samples[1] = {&request};
        dds_sample_info_t information[1];

        dds_return_t count =
            dds_take(request_reader, samples, information, 1, 1);
        if (count < 0) {
            dds_delete(participant);
            return report_dds_error("dds_take", count);
        }

        if (count != 1 || !information[0].valid_data) {
            dds_sleepfor(DDS_MSECS(100));
            continue;
        }

        processed++;

        dagdds_authorization_evaluation_t authorization = {0};
        dagdds_revocation_state_t revocations = {0};
        dagdds_revocation_status_t revocation_status =
            dagdds_revocation_load(
                revocation_state_path(), &revocations);
        const char *revoked_edges[DAGDDS_REVOCATION_MAX_ENTRIES];
        size_t revoked_index;
        for (revoked_index = 0U;
             revoked_index < revocations.entry_count;
             ++revoked_index)
            revoked_edges[revoked_index] =
                revocations.entries[revoked_index].edge_id;
        dagdds_authorization_status_t authorization_status =
            DAGDDS_AUTHORIZATION_GRAPH_ERROR;
        size_t recomputed_bindings = 0U;
        const time_t current_time = time(NULL);
        if (revocation_status == DAGDDS_REVOCATION_OK)
            authorization_status = dagdds_authorization_runtime_update(
                authorization_runtime,
                revoked_edges,
                revocations.entry_count,
                revocations.graph_epoch,
                &recomputed_bindings);
        if (authorization_status == DAGDDS_AUTHORIZATION_OK)
            authorization_status = dagdds_authorization_runtime_evaluate(
                authorization_runtime,
                request.asset_id,
                request.subject,
                request.operation,
                &authorization);
        const bool graph_supported =
            authorization_status == DAGDDS_AUTHORIZATION_OK &&
            authorization.graph_supported;

        dagdds_manifest_result_t manifest = {0};
        dagdds_manifest_status_t manifest_status =
            DAGDDS_MANIFEST_INVALID_ARGUMENT;

        if (authorization_status == DAGDDS_AUTHORIZATION_OK &&
            current_time >= 0) {
            manifest_status = dagdds_manifest_verify_file(
                DAGDDS_SIGNED_MANIFEST,
                DAGDDS_MANIFEST_CA,
                DAGDDS_MANIFEST_SIGNER,
                request.manifest_digest,
                request.asset_id,
                request.subject,
                request.operation,
                authorization.graph_epoch,
                (int64_t)current_time,
                &manifest);
        }

        const bool manifest_verified =
            manifest_status == DAGDDS_MANIFEST_OK &&
            manifest.verified;
        const bool authorization_ready =
            graph_supported && manifest_verified;
        dagdds_permit_result_t permit = {0};
        dagdds_permit_status_t permit_status =
            DAGDDS_PERMIT_INVALID_ARGUMENT;

        if (authorization_ready && current_time >= 0) {
            const bool control_request =
                strcmp(request.subject, "dagdds-vendor") == 0 &&
                strcmp(request.operation, "set-speed") == 0;
            const dagdds_permit_claims_t claims = {
                .request_id = request.request_id,
                .asset_id = request.asset_id,
                .subject = request.subject,
                .operation = request.operation,
                .manifest_digest = request.manifest_digest,
                .graph_epoch = authorization.graph_epoch,
                .provenance_digest = authorization.provenance_digest,
                .issued_at = (int64_t)current_time,
                .expires_at = (int64_t)current_time +
                    DAGDDS_PERMIT_LIFETIME_SECONDS,
                .participant_fingerprint =
                    control_request
                      ? "4fbc88a643b60a24a7bf865013f680cba7d2c889c7059ef73c6445920d44cf0e"
                      : "2f775213894a6ee0279bceab1436c5462759697446bd7924f7137d489cc9f7d1",
                .resource_digest =
                    control_request
                      ? "5e1c151a15d200a6bb1c2a8adf4f08ec6e528d7acd13fa42f04b88a64515165d"
                      : "4af35b977e9b1b6af563c510604523108990a9884df4c0268c8dbfbc4b443fd9",
                .audience = control_request
                      ? "dagdds-plant" : "dagdds-security",
                .domain_id = 0U,
                .partition = "dagdds.asset.compressor-7"
            };

            permit_status = dagdds_permit_issue(
                DAGDDS_PERMIT_DIRECTORY,
                DAGDDS_PERMIT_SIGNER,
                DAGDDS_PERMIT_SIGNER_KEY,
                DAGDDS_PERMIT_CA,
                &claims,
                &permit);
        }

        const bool permit_issued =
            permit_status == DAGDDS_PERMIT_OK &&
            permit.issued;

        dagdds_AuthorizationDecision decision = {0};
        snprintf(decision.asset_id, sizeof decision.asset_id,
                 "%s", request.asset_id);
        snprintf(decision.request_id, sizeof decision.request_id,
                 "%s", request.request_id);
        decision.timestamp_ns = (uint64_t)dds_time();

        decision.allowed = permit_issued;
        decision.graph_epoch = authorization.graph_epoch;

        if (permit_issued) {
            snprintf(
                decision.permit_id,
                sizeof(decision.permit_id),
                "%s",
                permit.permit_id);
            snprintf(
                decision.provenance_digest,
                sizeof(decision.provenance_digest),
                "%s",
                authorization.provenance_digest);
            snprintf(
                decision.permit_cms_base64,
                sizeof(decision.permit_cms_base64),
                "%s",
                permit.permit_cms_base64);
        }

        dds_return_t result =
            dds_write(decision_writer, &decision);
        if (result < 0) {
            dds_delete(participant);
            return report_dds_error("dds_write", result);
        }

        printf("SECURITY_DECISION: asset=%s request=%s "
               "status=%s grant_status=%s "
               "revocation_status=%s revoked_edges=%zu "
               "recomputed_bindings=%zu "
               "graph_supported=%s supports=%zu "
               "manifest_status=%s manifest_verified=%s "
               "authorization_ready=%s permit_status=%s "
               "permit_issued=%s final_allowed=%s "
               "graph_epoch=%" PRIu64 "\n",
               decision.asset_id,
               decision.request_id,
               dagdds_authorization_status_string(
                   authorization_status),
               dagdds_grant_status_string(grant_status),
               dagdds_revocation_status_string(revocation_status),
               revocations.entry_count,
               recomputed_bindings,
               graph_supported ? "true" : "false",
               authorization.minimal_support_count,
               dagdds_manifest_status_string(manifest_status),
               manifest_verified ? "true" : "false",
               authorization_ready ? "true" : "false",
               dagdds_permit_status_string(permit_status),
               permit_issued ? "true" : "false",
               decision.allowed ? "true" : "false",
               decision.graph_epoch);
        fflush(stdout);
    }

    dagdds_authorization_runtime_free(authorization_runtime);
    free(grant_bundle);
    dds_delete(participant);
    return EXIT_SUCCESS;
}
