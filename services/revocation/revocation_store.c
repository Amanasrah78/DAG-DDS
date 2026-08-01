#define _POSIX_C_SOURCE 200809L
#include "revocation_store.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define STATE_HEADER "DAGDDS_REVOCATION_STATE_V1"
#define PATH_CAPACITY 1024U

static int set_lock(int descriptor, short type)
{
    struct flock lock = {0};
    lock.l_type = type;
    lock.l_whence = SEEK_SET;
    return fcntl(descriptor, F_SETLKW, &lock);
}

static bool valid_id(const char *value)
{
    size_t index;
    if (value == NULL || value[0] == '\0' ||
        strlen(value) >= DAGDDS_REVOCATION_ID_CAPACITY)
        return false;
    for (index = 0U; value[index] != '\0'; ++index) {
        const char c = value[index];
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
              (c >= '0' && c <= '9') || c == '-' || c == '_' ||
              c == '.' || c == ':'))
            return false;
    }
    return true;
}

static dagdds_revocation_status_t load_stream(
    FILE *input, dagdds_revocation_state_t *state)
{
    char line[320];
    unsigned long long epoch;
    char trailing;

    memset(state, 0, sizeof(*state));
    if (fgets(line, sizeof(line), input) == NULL ||
        strcmp(line, STATE_HEADER "\n") != 0 ||
        fgets(line, sizeof(line), input) == NULL ||
        sscanf(line, "epoch=%llu %c", &epoch, &trailing) != 1 ||
        epoch == 0U)
        return DAGDDS_REVOCATION_FORMAT_ERROR;
    state->graph_epoch = (uint64_t)epoch;

    while (fgets(line, sizeof(line), input) != NULL) {
        dagdds_revocation_entry_t *entry;
        if (state->entry_count >= DAGDDS_REVOCATION_MAX_ENTRIES)
            return DAGDDS_REVOCATION_LIMIT_EXCEEDED;
        entry = &state->entries[state->entry_count];
        if (sscanf(line, "revocation=%128s edge=%128s %c",
                   entry->revocation_id, entry->edge_id, &trailing) != 2 ||
            !valid_id(entry->revocation_id) || !valid_id(entry->edge_id))
            return DAGDDS_REVOCATION_FORMAT_ERROR;
        ++state->entry_count;
    }
    if (ferror(input))
        return DAGDDS_REVOCATION_IO_ERROR;
    if (state->graph_epoch != (uint64_t)state->entry_count + 1U)
        return DAGDDS_REVOCATION_FORMAT_ERROR;
    return DAGDDS_REVOCATION_OK;
}

dagdds_revocation_status_t dagdds_revocation_load(
    const char *path, dagdds_revocation_state_t *state)
{
    FILE *input;
    dagdds_revocation_status_t status;
    if (path == NULL || path[0] == '\0' || state == NULL)
        return DAGDDS_REVOCATION_INVALID_ARGUMENT;
    input = fopen(path, "r");
    if (input == NULL) {
        if (errno == ENOENT) {
            memset(state, 0, sizeof(*state));
            state->graph_epoch = 1U;
            return DAGDDS_REVOCATION_OK;
        }
        return DAGDDS_REVOCATION_IO_ERROR;
    }
    status = load_stream(input, state);
    if (fclose(input) != 0 && status == DAGDDS_REVOCATION_OK)
        status = DAGDDS_REVOCATION_IO_ERROR;
    return status;
}

static dagdds_revocation_status_t persist(
    const char *path, const dagdds_revocation_state_t *state)
{
    char temporary[PATH_CAPACITY];
    int length = snprintf(temporary, sizeof(temporary), "%s.tmp.%ld",
                          path, (long)getpid());
    FILE *output;
    size_t index;
    if (length < 0 || (size_t)length >= sizeof(temporary))
        return DAGDDS_REVOCATION_INVALID_ARGUMENT;
    output = fopen(temporary, "wx");
    if (output == NULL)
        return DAGDDS_REVOCATION_IO_ERROR;
    (void)chmod(temporary, S_IRUSR | S_IWUSR);
    if (fprintf(output, STATE_HEADER "\nepoch=%llu\n",
                (unsigned long long)state->graph_epoch) < 0)
        goto error;
    for (index = 0U; index < state->entry_count; ++index) {
        if (fprintf(output, "revocation=%s edge=%s\n",
                    state->entries[index].revocation_id,
                    state->entries[index].edge_id) < 0)
            goto error;
    }
    if (fflush(output) != 0 || fsync(fileno(output)) != 0 ||
        fclose(output) != 0) {
        output = NULL;
        goto error;
    }
    output = NULL;
    if (rename(temporary, path) != 0)
        goto error;
    return DAGDDS_REVOCATION_OK;
error:
    if (output != NULL)
        (void)fclose(output);
    (void)unlink(temporary);
    return DAGDDS_REVOCATION_IO_ERROR;
}

dagdds_revocation_status_t dagdds_revocation_apply(
    const char *path, const char *revocation_id, const char *edge_id,
    uint64_t announced_epoch, bool *changed)
{
    char lock_path[PATH_CAPACITY];
    int lock_length;
    int lock_fd;
    dagdds_revocation_state_t *state;
    dagdds_revocation_status_t status;
    size_t index;

    if (changed != NULL)
        *changed = false;
    if (path == NULL || path[0] == '\0' || !valid_id(revocation_id) ||
        !valid_id(edge_id) || announced_epoch < 2U || changed == NULL)
        return DAGDDS_REVOCATION_INVALID_ARGUMENT;
    lock_length = snprintf(lock_path, sizeof(lock_path), "%s.lock", path);
    if (lock_length < 0 || (size_t)lock_length >= sizeof(lock_path))
        return DAGDDS_REVOCATION_INVALID_ARGUMENT;
    lock_fd = open(lock_path, O_RDWR | O_CREAT, S_IRUSR | S_IWUSR);
    if (lock_fd < 0 || set_lock(lock_fd, F_WRLCK) != 0) {
        if (lock_fd >= 0) (void)close(lock_fd);
        return DAGDDS_REVOCATION_IO_ERROR;
    }
    state = calloc(1U, sizeof(*state));
    if (state == NULL) {
        status = DAGDDS_REVOCATION_IO_ERROR;
        goto cleanup;
    }
    status = dagdds_revocation_load(path, state);
    if (status != DAGDDS_REVOCATION_OK)
        goto cleanup;
    for (index = 0U; index < state->entry_count; ++index) {
        if (strcmp(state->entries[index].revocation_id, revocation_id) == 0) {
            status = (strcmp(state->entries[index].edge_id, edge_id) == 0 &&
                      announced_epoch == state->graph_epoch)
                         ? DAGDDS_REVOCATION_OK
                         : DAGDDS_REVOCATION_EPOCH_ERROR;
            goto cleanup;
        }
    }
    if (announced_epoch != state->graph_epoch + 1U) {
        status = DAGDDS_REVOCATION_EPOCH_ERROR;
        goto cleanup;
    }
    if (state->entry_count >= DAGDDS_REVOCATION_MAX_ENTRIES) {
        status = DAGDDS_REVOCATION_LIMIT_EXCEEDED;
        goto cleanup;
    }
    snprintf(state->entries[state->entry_count].revocation_id,
             DAGDDS_REVOCATION_ID_CAPACITY, "%s", revocation_id);
    snprintf(state->entries[state->entry_count].edge_id,
             DAGDDS_REVOCATION_ID_CAPACITY, "%s", edge_id);
    ++state->entry_count;
    state->graph_epoch = announced_epoch;
    status = persist(path, state);
    if (status == DAGDDS_REVOCATION_OK)
        *changed = true;
cleanup:
    free(state);
    (void)set_lock(lock_fd, F_UNLCK);
    (void)close(lock_fd);
    return status;
}

const char *dagdds_revocation_status_string(dagdds_revocation_status_t status)
{
    switch (status) {
    case DAGDDS_REVOCATION_OK: return "ok";
    case DAGDDS_REVOCATION_INVALID_ARGUMENT: return "invalid argument";
    case DAGDDS_REVOCATION_IO_ERROR: return "I/O error";
    case DAGDDS_REVOCATION_FORMAT_ERROR: return "state format error";
    case DAGDDS_REVOCATION_EPOCH_ERROR: return "graph epoch error";
    case DAGDDS_REVOCATION_LIMIT_EXCEEDED: return "state limit exceeded";
    default: return "unknown revocation status";
    }
}
