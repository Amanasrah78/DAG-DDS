#define _POSIX_C_SOURCE 200809L
#include "revocation_store.h"
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#define CHECK(v) do { if (!(v)) { fprintf(stderr, "CHECK failed %s:%d: %s\n", __FILE__, __LINE__, #v); return EXIT_FAILURE; } } while (0)
int main(void)
{
    char path[256], lock_path[272];
    dagdds_revocation_state_t state;
    bool changed;
    snprintf(path, sizeof(path), "/tmp/dagdds-revocation-test.%ld.state",
             (long)getpid());
    snprintf(lock_path, sizeof(lock_path), "%s.lock", path);
    CHECK(dagdds_revocation_load(path, &state) == DAGDDS_REVOCATION_OK);
    CHECK(state.graph_epoch == 1U && state.entry_count == 0U);
    CHECK(dagdds_revocation_apply(path, "revoke-1", "grant-vendor-control", 2U, &changed) == DAGDDS_REVOCATION_OK);
    CHECK(changed);
    CHECK(dagdds_revocation_load(path, &state) == DAGDDS_REVOCATION_OK);
    CHECK(state.graph_epoch == 2U && state.entry_count == 1U);
    CHECK(strcmp(state.entries[0].edge_id, "grant-vendor-control") == 0);
    CHECK(dagdds_revocation_apply(path, "revoke-1", "grant-vendor-control", 2U, &changed) == DAGDDS_REVOCATION_OK);
    CHECK(!changed);
    CHECK(dagdds_revocation_apply(path, "revoke-2", "grant-owner-control", 4U, &changed) == DAGDDS_REVOCATION_EPOCH_ERROR);
    CHECK(dagdds_revocation_apply(path, "revoke-2", "grant-owner-control", 3U, &changed) == DAGDDS_REVOCATION_OK);
    CHECK(changed);
    CHECK(dagdds_revocation_load(path, &state) == DAGDDS_REVOCATION_OK);
    CHECK(state.graph_epoch == 3U && state.entry_count == 2U);
    {
        FILE *corrupt = fopen(path, "w");
        CHECK(corrupt != NULL);
        CHECK(fputs("invalid state\n", corrupt) >= 0);
        CHECK(fclose(corrupt) == 0);
    }
    CHECK(dagdds_revocation_load(path, &state) ==
          DAGDDS_REVOCATION_FORMAT_ERROR);
    CHECK(unlink(path) == 0); CHECK(unlink(lock_path) == 0);
    puts("REVOCATION STORE TESTS: PASS");
    return EXIT_SUCCESS;
}
