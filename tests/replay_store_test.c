#define _POSIX_C_SOURCE 200809L
#include "replay_store.h"
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#define CHECK(v) do { if (!(v)) { fprintf(stderr, "CHECK failed %s:%d: %s\n", __FILE__, __LINE__, #v); return EXIT_FAILURE; } } while (0)
int main(void)
{
    char path[256], lock_path[272];
    bool consumed;
    snprintf(path, sizeof(path), "/tmp/dagdds-replay-test.%ld.state",
             (long)getpid());
    snprintf(lock_path, sizeof(lock_path), "%s.lock", path);
    CHECK(dagdds_replay_consume(path, "permit-1", "request-1", &consumed) == DAGDDS_REPLAY_OK && consumed);
    CHECK(dagdds_replay_consume(path, "permit-1", "request-2", &consumed) == DAGDDS_REPLAY_DETECTED && !consumed);
    CHECK(dagdds_replay_consume(path, "permit-2", "request-1", &consumed) == DAGDDS_REPLAY_DETECTED && !consumed);
    CHECK(dagdds_replay_consume(path, "permit-2", "request-2", &consumed) == DAGDDS_REPLAY_OK && consumed);
    {
        FILE *corrupt = fopen(path, "w");
        CHECK(corrupt != NULL);
        CHECK(fputs("invalid state\n", corrupt) >= 0);
        CHECK(fclose(corrupt) == 0);
    }
    CHECK(dagdds_replay_consume(path, "permit-3", "request-3",
                               &consumed) == DAGDDS_REPLAY_FORMAT_ERROR);
    CHECK(!consumed);
    CHECK(unlink(path) == 0); CHECK(unlink(lock_path) == 0);
    puts("REPLAY STORE TESTS: PASS");
    return EXIT_SUCCESS;
}
