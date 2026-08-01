#ifndef DAGDDS_CAPABILITY_POLICY_H
#define DAGDDS_CAPABILITY_POLICY_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define DAGDDS_CAPABILITY_MAX_ENTRIES 128U
#define DAGDDS_CAPABILITY_VALUE_CAPACITY 129U

typedef struct {
    char subject[DAGDDS_CAPABILITY_VALUE_CAPACITY];
    char participant_fingerprint[65];
    uint32_t domain_id;
    char partition[DAGDDS_CAPABILITY_VALUE_CAPACITY];
    char direction[16];
    char topic[DAGDDS_CAPABILITY_VALUE_CAPACITY];
    char resource_digest[65];
    uint64_t graph_epoch;
    int64_t expires_at;
} dagdds_capability_entry_t;

typedef struct {
    uint64_t graph_epoch;
    dagdds_capability_entry_t entries[DAGDDS_CAPABILITY_MAX_ENTRIES];
    size_t entry_count;
} dagdds_capability_policy_t;

bool dagdds_capability_policy_load(
    const char *path, dagdds_capability_policy_t *policy);

bool dagdds_capability_policy_save_atomic(
    const char *path, const dagdds_capability_policy_t *policy);

bool dagdds_capability_policy_allows(
    const dagdds_capability_policy_t *policy,
    const char *participant_fingerprint,
    uint32_t domain_id, const char *partition, const char *direction,
    const char *topic, int64_t current_time);

#endif
