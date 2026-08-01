#include "capability_policy.h"

#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

int main(void)
{
    char path[] = "/tmp/dagdds-capability-test.XXXXXX";
    int descriptor = mkstemp(path);
    FILE *output;
    dagdds_capability_policy_t policy;
    if (descriptor < 0 || (output = fdopen(descriptor, "w")) == NULL)
        return EXIT_FAILURE;
    fputs("DAGDDS-VERIFIED-CAPABILITY-STATE-V1\n"
          "graph_epoch=4\n"
          "capability|dagdds-vendor|2222222222222222222222222222222222222222222222222222222222222222|0|dagdds.asset.compressor-7|publish|DAGDDS_ControlCommand|3333333333333333333333333333333333333333333333333333333333333333|4|2000\n",
          output);
    fclose(output);
    if (!dagdds_capability_policy_load(path, &policy) ||
        !dagdds_capability_policy_allows(
            &policy,
            "2222222222222222222222222222222222222222222222222222222222222222",
            0U, "dagdds.asset.compressor-7", "publish",
            "DAGDDS_ControlCommand", 1500) ||
        dagdds_capability_policy_allows(
            &policy,
            "2222222222222222222222222222222222222222222222222222222222222222",
            0U, "wrong", "publish",
            "DAGDDS_ControlCommand", 1500) ||
        dagdds_capability_policy_allows(
            &policy,
            "2222222222222222222222222222222222222222222222222222222222222222",
            0U, "dagdds.asset.compressor-7", "publish",
            "DAGDDS_ControlCommand", 2000)) {
        unlink(path);
        return EXIT_FAILURE;
    }
    if (dagdds_capability_policy_allows(
            &policy,
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            0U, "dagdds.asset.compressor-7", "publish",
            "DAGDDS_ControlCommand", 1500)) {
        unlink(path);
        return EXIT_FAILURE;
    }
    policy.graph_epoch = 5U;
    policy.entries[0].graph_epoch = 5U;
    policy.entries[0].expires_at = 3000;
    if (!dagdds_capability_policy_save_atomic(path, &policy) ||
        !dagdds_capability_policy_load(path, &policy) ||
        policy.graph_epoch != 5U ||
        !dagdds_capability_policy_allows(
            &policy,
            "2222222222222222222222222222222222222222222222222222222222222222",
            0U, "dagdds.asset.compressor-7", "publish",
            "DAGDDS_ControlCommand", 2500)) {
        unlink(path);
        return EXIT_FAILURE;
    }
    unlink(path);
    puts("CAPABILITY POLICY TESTS: PASS");
    return EXIT_SUCCESS;
}
