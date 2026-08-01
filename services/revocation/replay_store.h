#ifndef DAGDDS_REPLAY_STORE_H
#define DAGDDS_REPLAY_STORE_H

#include <stdbool.h>

typedef enum {
    DAGDDS_REPLAY_OK = 0,
    DAGDDS_REPLAY_DETECTED,
    DAGDDS_REPLAY_INVALID_ARGUMENT,
    DAGDDS_REPLAY_IO_ERROR,
    DAGDDS_REPLAY_FORMAT_ERROR,
    DAGDDS_REPLAY_LIMIT_EXCEEDED
} dagdds_replay_status_t;

dagdds_replay_status_t dagdds_replay_consume(
    const char *path, const char *permit_id, const char *request_id,
    bool *consumed);

const char *dagdds_replay_status_string(dagdds_replay_status_t status);

#endif
