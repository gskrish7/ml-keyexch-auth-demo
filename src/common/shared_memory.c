#define _POSIX_C_SOURCE 200809L
#include "shared_memory.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

struct demo_shared_memory *demo_shm_create(const char *name, int *fd_out)
{
    int fd;
    struct demo_shared_memory *shared;
    pthread_mutexattr_t mutex_attr;
    pthread_condattr_t cond_attr;
    int mutex_attr_ready = 0;
    int cond_attr_ready = 0;

    if (name == NULL || fd_out == NULL) {
        errno = EINVAL;
        return NULL;
    }

    fd = shm_open(name, O_CREAT | O_EXCL | O_RDWR, S_IRUSR | S_IWUSR);
    if (fd < 0 && errno == EEXIST) {
        /* A prior run may have died before unlinking its per-process object. */
        if (shm_unlink(name) != 0) {
            return NULL;
        }
        fd = shm_open(name, O_CREAT | O_EXCL | O_RDWR, S_IRUSR | S_IWUSR);
    }
    if (fd < 0) {
        return NULL;
    }
    if (ftruncate(fd, (off_t)sizeof(*shared)) != 0) {
        close(fd);
        shm_unlink(name);
        return NULL;
    }

    shared = mmap(NULL, sizeof(*shared), PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (shared == MAP_FAILED) {
        close(fd);
        shm_unlink(name);
        return NULL;
    }
    memset(shared, 0, sizeof(*shared));

    if (pthread_mutexattr_init(&mutex_attr) != 0) {
        goto fail;
    }
    mutex_attr_ready = 1;
    if (pthread_mutexattr_setpshared(&mutex_attr, PTHREAD_PROCESS_SHARED) != 0 ||
        pthread_mutex_init(&shared->mutex, &mutex_attr) != 0) {
        goto fail;
    }
    if (pthread_condattr_init(&cond_attr) != 0) {
        goto fail_mutex;
    }
    cond_attr_ready = 1;
    if (pthread_condattr_setpshared(&cond_attr, PTHREAD_PROCESS_SHARED) != 0 ||
        pthread_condattr_setclock(&cond_attr, CLOCK_MONOTONIC) != 0 ||
        pthread_cond_init(&shared->changed, &cond_attr) != 0) {
        goto fail_mutex;
    }

    (void)pthread_condattr_destroy(&cond_attr);
    (void)pthread_mutexattr_destroy(&mutex_attr);
    *fd_out = fd;
    return shared;

fail_mutex:
    (void)pthread_mutex_destroy(&shared->mutex);
fail:
    if (cond_attr_ready) {
        (void)pthread_condattr_destroy(&cond_attr);
    }
    if (mutex_attr_ready) {
        (void)pthread_mutexattr_destroy(&mutex_attr);
    }
    (void)munmap(shared, sizeof(*shared));
    (void)close(fd);
    (void)shm_unlink(name);
    errno = ENOTSUP;
    return NULL;
}

void demo_shm_destroy(const char *name, int fd, struct demo_shared_memory *shared)
{
    if (shared != NULL && shared != MAP_FAILED) {
        (void)pthread_cond_destroy(&shared->changed);
        (void)pthread_mutex_destroy(&shared->mutex);
        (void)munmap(shared, sizeof(*shared));
    }
    if (fd >= 0) {
        (void)close(fd);
    }
    if (name != NULL) {
        (void)shm_unlink(name);
    }
}

void demo_shm_fail(struct demo_shared_memory *shared, const char *reason)
{
    if (shared == NULL) {
        return;
    }
    (void)pthread_mutex_lock(&shared->mutex);
    if (shared->stage != DEMO_STAGE_ERROR) {
        shared->stage = DEMO_STAGE_ERROR;
        (void)snprintf(shared->error, sizeof(shared->error), "%s",
                       reason != NULL ? reason : "unspecified endpoint failure");
    }
    (void)pthread_cond_broadcast(&shared->changed);
    (void)pthread_mutex_unlock(&shared->mutex);
}

int demo_wait_for_stage_change(struct demo_shared_memory *shared,
                               enum demo_stage waiting_stage,
                               const char *timeout_reason)
{
    struct timespec deadline;
    int rc;

    if (clock_gettime(CLOCK_MONOTONIC, &deadline) != 0) {
        shared->stage = DEMO_STAGE_ERROR;
        (void)snprintf(shared->error, sizeof(shared->error),
                       "could not read clock for shared-memory timeout");
        (void)pthread_cond_broadcast(&shared->changed);
        return -1;
    }
    deadline.tv_sec += DEMO_WAIT_TIMEOUT_SECONDS;

    while (shared->stage == waiting_stage) {
        rc = pthread_cond_timedwait(&shared->changed, &shared->mutex, &deadline);
        if (rc != 0) {
            shared->stage = DEMO_STAGE_ERROR;
            (void)snprintf(shared->error, sizeof(shared->error), "%s",
                           timeout_reason != NULL ? timeout_reason :
                           "shared-memory wait failed or timed out");
            (void)pthread_cond_broadcast(&shared->changed);
            return -1;
        }
    }
    return shared->stage == DEMO_STAGE_ERROR ? -1 : 0;
}
