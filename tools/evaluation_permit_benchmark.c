#define _POSIX_C_SOURCE 200809L

#include "capability_policy.h"
#include "permit_issuer.h"
#include "permit_verifier.h"

#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

static uint64_t now_ns(void)
{
    struct timespec value;
    if (clock_gettime(CLOCK_MONOTONIC, &value) != 0) exit(EXIT_FAILURE);
    return (uint64_t)value.tv_sec * UINT64_C(1000000000) +
           (uint64_t)value.tv_nsec;
}

int main(int argc, char **argv)
{
    char directory[] = "/tmp/dagdds-evaluation-permits.XXXXXX";
    char state_path[] = "/tmp/dagdds-evaluation-capability.XXXXXX";
    int state_descriptor;
    size_t iteration, repetitions;
    const int64_t current_time = (int64_t)time(NULL);
    if (argc != 5 || current_time < 0 ||
        (repetitions = (size_t)strtoul(argv[4], NULL, 10)) == 0U ||
        mkdtemp(directory) == NULL)
        return EXIT_FAILURE;
    state_descriptor = mkstemp(state_path);
    if (state_descriptor < 0 || close(state_descriptor) != 0)
        return EXIT_FAILURE;
    puts("benchmark,iteration,latency_ns,bytes,status");
    for (iteration = 0U; iteration < repetitions; ++iteration) {
        char request_id[64];
        dagdds_permit_result_t *permit = calloc(1U, sizeof(*permit));
        dagdds_capability_policy_t policy = {0};
        uint64_t start, elapsed;
        int64_t verified_expiry = 0;
        if (permit == NULL) return EXIT_FAILURE;
        snprintf(request_id, sizeof(request_id), "evaluation-%zu", iteration);
        const dagdds_permit_claims_t claims = {
            .request_id = request_id,
            .asset_id = "compressor-7",
            .subject = "dagdds-vendor",
            .operation = "set-speed",
            .manifest_digest = "2ce664dabcb0856bc2f9c58b7aaeeb0caad21a95e3fb6fa2fa6502dae41448cf",
            .graph_epoch = 1U,
            .provenance_digest = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            .issued_at = current_time,
            .expires_at = current_time + 3600,
            .participant_fingerprint = "4fbc88a643b60a24a7bf865013f680cba7d2c889c7059ef73c6445920d44cf0e",
            .resource_digest = "5e1c151a15d200a6bb1c2a8adf4f08ec6e528d7acd13fa42f04b88a64515165d",
            .audience = "dagdds-plant",
            .domain_id = 0U,
            .partition = "dagdds.asset.compressor-7"
        };
        start = now_ns();
        if (dagdds_permit_issue(
                directory, argv[1], argv[2], argv[3],
                &claims, permit) != DAGDDS_PERMIT_OK)
            return EXIT_FAILURE;
        elapsed = now_ns() - start;
        printf("permit_issue,%zu,%" PRIu64 ",%zu,pass\n",
               iteration, elapsed, strlen(permit->permit_cms_base64));
        const dagdds_permit_expectation_t expected = {
            .permit_id = permit->permit_id,
            .request_id = request_id,
            .asset_id = claims.asset_id,
            .subject = claims.subject,
            .operation = claims.operation,
            .manifest_digest = claims.manifest_digest,
            .graph_epoch = claims.graph_epoch,
            .provenance_digest = claims.provenance_digest,
            .current_time = current_time,
            .participant_fingerprint = claims.participant_fingerprint,
            .resource_digest = claims.resource_digest,
            .audience = claims.audience,
            .domain_id = claims.domain_id,
            .partition = claims.partition
        };
        start = now_ns();
        if (dagdds_permit_verify_base64_ex(
                permit->permit_cms_base64, argv[3], argv[1],
                &expected, &verified_expiry) != DAGDDS_PERMIT_VERIFY_OK)
            return EXIT_FAILURE;
        elapsed = now_ns() - start;
        printf("permit_verify,%zu,%" PRIu64 ",%zu,pass\n",
               iteration, elapsed, strlen(permit->permit_cms_base64));
        policy.graph_epoch = 1U;
        policy.entry_count = 1U;
        snprintf(policy.entries[0].subject,
                 sizeof(policy.entries[0].subject), "%s", claims.subject);
        snprintf(policy.entries[0].participant_fingerprint,
                 sizeof(policy.entries[0].participant_fingerprint), "%s",
                 claims.participant_fingerprint);
        policy.entries[0].domain_id = 0U;
        snprintf(policy.entries[0].partition,
                 sizeof(policy.entries[0].partition), "%s", claims.partition);
        snprintf(policy.entries[0].direction,
                 sizeof(policy.entries[0].direction), "publish");
        snprintf(policy.entries[0].topic,
                 sizeof(policy.entries[0].topic), "DAGDDS_ControlCommand");
        snprintf(policy.entries[0].resource_digest,
                 sizeof(policy.entries[0].resource_digest), "%s",
                 claims.resource_digest);
        policy.entries[0].graph_epoch = 1U;
        policy.entries[0].expires_at = verified_expiry;
        start = now_ns();
        if (!dagdds_capability_policy_save_atomic(state_path, &policy))
            return EXIT_FAILURE;
        elapsed = now_ns() - start;
        printf("capability_install,%zu,%" PRIu64 ",%zu,pass\n",
               iteration, elapsed, sizeof(policy.entries[0]));
        if (unlink(permit->permit_path) != 0) return EXIT_FAILURE;
        free(permit);
    }
    unlink(state_path);
    rmdir(directory);
    return EXIT_SUCCESS;
}
