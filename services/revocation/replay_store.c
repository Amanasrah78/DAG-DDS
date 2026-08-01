#define _POSIX_C_SOURCE 200809L
#include "replay_store.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define REPLAY_HEADER "DAGDDS_REPLAY_STATE_V1"
#define REPLAY_MAX_ENTRIES 1024U
#define TOKEN_CAPACITY 129U
#define PATH_CAPACITY 1024U

static int set_lock(int descriptor, short type)
{
    struct flock lock = {0};
    lock.l_type = type;
    lock.l_whence = SEEK_SET;
    return fcntl(descriptor, F_SETLKW, &lock);
}

typedef struct {
    char permit_id[TOKEN_CAPACITY];
    char request_id[TOKEN_CAPACITY];
} replay_entry_t;

static bool valid_token(const char *value)
{
    size_t index;
    if (value == NULL || value[0] == '\0' || strlen(value) >= TOKEN_CAPACITY)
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

dagdds_replay_status_t dagdds_replay_consume(
    const char *path, const char *permit_id, const char *request_id,
    bool *consumed)
{
    char lock_path[PATH_CAPACITY];
    int length;
    int lock_fd;
    FILE *state_file = NULL;
    replay_entry_t *entries = NULL;
    size_t count = 0U;
    char line[320];
    dagdds_replay_status_t status = DAGDDS_REPLAY_IO_ERROR;
    size_t index;

    if (consumed != NULL) *consumed = false;
    if (path == NULL || path[0] == '\0' || !valid_token(permit_id) ||
        !valid_token(request_id) || consumed == NULL)
        return DAGDDS_REPLAY_INVALID_ARGUMENT;
    length = snprintf(lock_path, sizeof(lock_path), "%s.lock", path);
    if (length < 0 || (size_t)length >= sizeof(lock_path))
        return DAGDDS_REPLAY_INVALID_ARGUMENT;
    lock_fd = open(lock_path, O_RDWR | O_CREAT, S_IRUSR | S_IWUSR);
    if (lock_fd < 0 || set_lock(lock_fd, F_WRLCK) != 0) {
        if (lock_fd >= 0) (void)close(lock_fd);
        return DAGDDS_REPLAY_IO_ERROR;
    }
    entries = calloc(REPLAY_MAX_ENTRIES, sizeof(*entries));
    if (entries == NULL)
        goto cleanup;
    state_file = fopen(path, "r");
    if (state_file != NULL) {
        if (fgets(line, sizeof(line), state_file) == NULL ||
            strcmp(line, REPLAY_HEADER "\n") != 0) {
            status = DAGDDS_REPLAY_FORMAT_ERROR;
            goto cleanup;
        }
        while (fgets(line, sizeof(line), state_file) != NULL) {
            char trailing;
            if (count >= REPLAY_MAX_ENTRIES) {
                status = DAGDDS_REPLAY_LIMIT_EXCEEDED;
                goto cleanup;
            }
            if (sscanf(line, "permit=%128s request=%128s %c",
                       entries[count].permit_id,
                       entries[count].request_id, &trailing) != 2 ||
                !valid_token(entries[count].permit_id) ||
                !valid_token(entries[count].request_id)) {
                status = DAGDDS_REPLAY_FORMAT_ERROR;
                goto cleanup;
            }
            ++count;
        }
        if (ferror(state_file)) {
            status = DAGDDS_REPLAY_IO_ERROR;
            goto cleanup;
        }
        (void)fclose(state_file);
        state_file = NULL;
    } else if (errno != ENOENT) {
        goto cleanup;
    }
    for (index = 0U; index < count; ++index) {
        if (strcmp(entries[index].permit_id, permit_id) == 0 ||
            strcmp(entries[index].request_id, request_id) == 0) {
            status = DAGDDS_REPLAY_DETECTED;
            goto cleanup;
        }
    }
    if (count >= REPLAY_MAX_ENTRIES) {
        status = DAGDDS_REPLAY_LIMIT_EXCEEDED;
        goto cleanup;
    }
    state_file = fopen(path, count == 0U ? "wx" : "a");
    if (state_file == NULL)
        goto cleanup;
    (void)chmod(path, S_IRUSR | S_IWUSR);
    if ((count == 0U && fprintf(state_file, REPLAY_HEADER "\n") < 0) ||
        fprintf(state_file, "permit=%s request=%s\n",
                permit_id, request_id) < 0 ||
        fflush(state_file) != 0 || fsync(fileno(state_file)) != 0)
        goto cleanup;
    if (fclose(state_file) != 0) {
        state_file = NULL;
        goto cleanup;
    }
    state_file = NULL;
    *consumed = true;
    status = DAGDDS_REPLAY_OK;
cleanup:
    if (state_file != NULL) (void)fclose(state_file);
    free(entries);
    (void)set_lock(lock_fd, F_UNLCK);
    (void)close(lock_fd);
    return status;
}

const char *dagdds_replay_status_string(dagdds_replay_status_t status)
{
    switch (status) {
    case DAGDDS_REPLAY_OK: return "ok";
    case DAGDDS_REPLAY_DETECTED: return "permit replay detected";
    case DAGDDS_REPLAY_INVALID_ARGUMENT: return "invalid argument";
    case DAGDDS_REPLAY_IO_ERROR: return "I/O error";
    case DAGDDS_REPLAY_FORMAT_ERROR: return "state format error";
    case DAGDDS_REPLAY_LIMIT_EXCEEDED: return "state limit exceeded";
    default: return "unknown replay status";
    }
}
