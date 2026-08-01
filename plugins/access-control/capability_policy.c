#include "capability_policy.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

static size_t split(char *line, char *fields[], size_t capacity)
{
    size_t count = 0U;
    char *cursor = line;
    fields[count++] = cursor;
    while (*cursor != '\0') {
        if (*cursor == '|') {
            *cursor = '\0';
            if (count >= capacity) return capacity + 1U;
            fields[count++] = cursor + 1;
        }
        ++cursor;
    }
    return count;
}

bool dagdds_capability_policy_load(
    const char *path, dagdds_capability_policy_t *policy)
{
    FILE *input;
    char line[1024];
    bool header = false, epoch = false;
    if (path == NULL || policy == NULL) return false;
    memset(policy, 0, sizeof(*policy));
    input = fopen(path, "rb");
    if (input == NULL) return false;
    while (fgets(line, sizeof(line), input) != NULL) {
        size_t length = strlen(line);
        char *fields[10];
        char *end = NULL;
        size_t count;
        if (length == 0U || (line[length - 1U] != '\n' && !feof(input)))
            goto invalid;
        if (length > 0U && line[length - 1U] == '\n') line[--length] = '\0';
        if (length > 0U && line[length - 1U] == '\r') line[--length] = '\0';
        if (line[0] == '\0' || line[0] == '#') continue;
        if (!header) {
            if (strcmp(line, "DAGDDS-VERIFIED-CAPABILITY-STATE-V1") != 0)
                goto invalid;
            header = true;
            continue;
        }
        if (strncmp(line, "graph_epoch=", 12U) == 0) {
            unsigned long long value = strtoull(line + 12U, &end, 10);
            if (epoch || end == line + 12U || *end != '\0' || value == 0U)
                goto invalid;
            policy->graph_epoch = (uint64_t)value;
            epoch = true;
            continue;
        }
        count = split(line, fields, 10U);
        if (count == 10U && strcmp(fields[0], "capability") == 0) {
            dagdds_capability_entry_t *entry;
            unsigned long domain;
            unsigned long long graph_epoch;
            long long expires;
            char *end_domain = NULL, *end_epoch = NULL, *end_expires = NULL;
            if (policy->entry_count >= DAGDDS_CAPABILITY_MAX_ENTRIES)
                goto invalid;
            domain = strtoul(fields[3], &end_domain, 10);
            graph_epoch = strtoull(fields[8], &end_epoch, 10);
            expires = strtoll(fields[9], &end_expires, 10);
            if (*end_domain || *end_epoch || *end_expires ||
                strlen(fields[2]) != 64U || strlen(fields[7]) != 64U ||
                (strcmp(fields[5], "publish") != 0 &&
                 strcmp(fields[5], "subscribe") != 0)) goto invalid;
            entry = &policy->entries[policy->entry_count++];
            (void)snprintf(entry->subject, sizeof(entry->subject), "%s", fields[1]);
            (void)snprintf(entry->participant_fingerprint,
                           sizeof(entry->participant_fingerprint), "%s", fields[2]);
            entry->domain_id = (uint32_t)domain;
            (void)snprintf(entry->partition, sizeof(entry->partition), "%s", fields[4]);
            (void)snprintf(entry->direction, sizeof(entry->direction), "%s", fields[5]);
            (void)snprintf(entry->topic, sizeof(entry->topic), "%s", fields[6]);
            (void)snprintf(entry->resource_digest,
                           sizeof(entry->resource_digest), "%s", fields[7]);
            entry->graph_epoch = (uint64_t)graph_epoch;
            entry->expires_at = (int64_t)expires;
            continue;
        }
        goto invalid;
    }
    fclose(input);
    return header && epoch;
invalid:
    fclose(input);
    memset(policy, 0, sizeof(*policy));
    return false;
}

bool dagdds_capability_policy_allows(
    const dagdds_capability_policy_t *policy,
    const char *participant_fingerprint, uint32_t domain_id,
    const char *partition, const char *direction, const char *topic,
    int64_t current_time)
{
    size_t index;
    if (policy == NULL || participant_fingerprint == NULL ||
        strlen(participant_fingerprint) != 64U || partition == NULL ||
        direction == NULL ||
        topic == NULL || current_time < 0) return false;
    for (index = 0U; index < policy->entry_count; ++index) {
        const dagdds_capability_entry_t *entry = &policy->entries[index];
        if (entry->graph_epoch == policy->graph_epoch &&
            strcmp(entry->participant_fingerprint,
                   participant_fingerprint) == 0 &&
            entry->domain_id == domain_id &&
            entry->expires_at > current_time &&
            strcmp(entry->partition, partition) == 0 &&
            strcmp(entry->direction, direction) == 0 &&
            strcmp(entry->topic, topic) == 0) return true;
    }
    return false;
}

bool dagdds_capability_policy_save_atomic(
    const char *path, const dagdds_capability_policy_t *policy)
{
    char temporary[1024];
    int descriptor = -1;
    FILE *output = NULL;
    size_t index;
    bool valid = false;
    if (path == NULL || path[0] == '\0' || policy == NULL ||
        policy->graph_epoch == 0U ||
        policy->entry_count > DAGDDS_CAPABILITY_MAX_ENTRIES ||
        snprintf(temporary, sizeof(temporary), "%s.tmp.%ld", path,
                 (long)getpid()) < 0 || strlen(path) + 32U >= sizeof(temporary))
        return false;
    descriptor = open(temporary, O_WRONLY | O_CREAT | O_EXCL, S_IRUSR | S_IWUSR);
    if (descriptor < 0 || (output = fdopen(descriptor, "w")) == NULL)
        goto cleanup;
    descriptor = -1;
    if (fprintf(output, "DAGDDS-VERIFIED-CAPABILITY-STATE-V1\n"
                        "graph_epoch=%llu\n",
                (unsigned long long)policy->graph_epoch) < 0)
        goto cleanup;
    for (index = 0U; index < policy->entry_count; ++index) {
        const dagdds_capability_entry_t *entry = &policy->entries[index];
        if (entry->graph_epoch != policy->graph_epoch ||
            strlen(entry->participant_fingerprint) != 64U ||
            strlen(entry->resource_digest) != 64U ||
            fprintf(output,
                "capability|%s|%s|%u|%s|%s|%s|%s|%llu|%lld\n",
                entry->subject, entry->participant_fingerprint,
                entry->domain_id, entry->partition, entry->direction,
                entry->topic, entry->resource_digest,
                (unsigned long long)entry->graph_epoch,
                (long long)entry->expires_at) < 0)
            goto cleanup;
    }
    if (fflush(output) != 0 || fsync(fileno(output)) != 0 ||
        fclose(output) != 0) {
        output = NULL;
        goto cleanup;
    }
    output = NULL;
    if (rename(temporary, path) != 0) goto cleanup;
    valid = true;
cleanup:
    if (output != NULL) fclose(output);
    else if (descriptor >= 0) close(descriptor);
    if (!valid) unlink(temporary);
    return valid;
}
