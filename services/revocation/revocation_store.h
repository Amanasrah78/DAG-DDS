#ifndef DAGDDS_REVOCATION_STORE_H
#define DAGDDS_REVOCATION_STORE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define DAGDDS_REVOCATION_MAX_ENTRIES 128U
#define DAGDDS_REVOCATION_ID_CAPACITY 129U

typedef enum {
    DAGDDS_REVOCATION_OK = 0,
    DAGDDS_REVOCATION_INVALID_ARGUMENT,
    DAGDDS_REVOCATION_IO_ERROR,
    DAGDDS_REVOCATION_FORMAT_ERROR,
    DAGDDS_REVOCATION_EPOCH_ERROR,
    DAGDDS_REVOCATION_LIMIT_EXCEEDED
} dagdds_revocation_status_t;

typedef struct {
    char revocation_id[DAGDDS_REVOCATION_ID_CAPACITY];
    char edge_id[DAGDDS_REVOCATION_ID_CAPACITY];
} dagdds_revocation_entry_t;

typedef struct {
    uint64_t graph_epoch;
    size_t entry_count;
    dagdds_revocation_entry_t entries[DAGDDS_REVOCATION_MAX_ENTRIES];
} dagdds_revocation_state_t;

dagdds_revocation_status_t dagdds_revocation_load(
    const char *path, dagdds_revocation_state_t *state);

dagdds_revocation_status_t dagdds_revocation_apply(
    const char *path, const char *revocation_id, const char *edge_id,
    uint64_t announced_epoch, bool *changed);

const char *dagdds_revocation_status_string(
    dagdds_revocation_status_t status);

#endif
