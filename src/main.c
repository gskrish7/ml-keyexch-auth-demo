#define _POSIX_C_SOURCE 200809L
#include "shared_memory.h"

#include <openssl/crypto.h>
#include <pthread.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

void *client_worker(void *opaque);
void *server_worker(void *opaque);

static void erase_secret(void *buffer, size_t length)
{
    volatile unsigned char *p = buffer;
    while (length-- != 0) {
        *p++ = 0;
    }
}

static void print_secret(const char *label, const uint8_t secret[32])
{
    printf("%s", label);
    for (size_t i = 0; i < 32; ++i) {
        printf("%02x", secret[i]);
    }
    putchar('\n');
}

int main(int argc, char **argv)
{
    char shm_name[DEMO_SHM_NAME_MAX];
    int shm_fd = -1;
    int name_len;
    int server_started = 0;
    int client_started = 0;
    int status = 1;
    int show_secrets = 0;
    int show_positive = 1;
    int run_negative_checks = 1;
    pthread_t server_thread;
    pthread_t client_thread;
    struct demo_shared_memory *shared = NULL;
    struct demo_endpoint_result server_result;
    struct demo_endpoint_result client_result;
    struct demo_worker_args server_args;
    struct demo_worker_args client_args;

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--show-secrets") == 0) {
            show_secrets = 1;
        } else if (strcmp(argv[i], "--positive-only") == 0) {
            run_negative_checks = 0;
        } else if (strcmp(argv[i], "--negative-only") == 0) {
            show_positive = 0;
        } else {
            fprintf(stderr, "Usage: %s [--show-secrets] [--positive-only|--negative-only]\n",
                    argv[0]);
            return 2;
        }
    }

    memset(&server_result, 0, sizeof(server_result));
    memset(&client_result, 0, sizeof(client_result));
    name_len = snprintf(shm_name, sizeof(shm_name), "/ml-keyexch-auth-%ld",
                       (long)getpid());
    if (name_len < 0 || (size_t)name_len >= sizeof(shm_name)) {
        fputs("Could not construct shared-memory name\n", stderr);
        goto cleanup;
    }
    shared = demo_shm_create(shm_name, &shm_fd);
    if (shared == NULL) {
        perror("shared-memory initialization");
        goto cleanup;
    }
    shared->run_negative_checks = run_negative_checks;

    server_args.shared = shared;
    server_args.result = &server_result;
    client_args.shared = shared;
    client_args.result = &client_result;

    if (pthread_create(&server_thread, NULL, server_worker, &server_args) != 0) {
        fputs("Could not start server thread\n", stderr);
        goto cleanup;
    }
    server_started = 1;
    if (pthread_create(&client_thread, NULL, client_worker, &client_args) != 0) {
        fputs("Could not start client thread\n", stderr);
        demo_shm_fail(shared, "could not start client thread");
        goto join_threads;
    }
    client_started = 1;

join_threads:
    if (client_started) {
        (void)pthread_join(client_thread, NULL);
    }
    if (server_started) {
        (void)pthread_join(server_thread, NULL);
    }
    if (!client_started || !server_started) {
        goto cleanup;
    }
    if (!client_result.ok || !server_result.ok) {
        if (shared->error[0] != '\0') {
            fprintf(stderr, "Exchange failed: %s\n", shared->error);
        } else {
            fputs("Exchange failed in an endpoint thread\n", stderr);
        }
        goto cleanup;
    }

    if (CRYPTO_memcmp(client_result.shared_secret, server_result.shared_secret,
                      sizeof(client_result.shared_secret)) == 0) {
        if (show_positive) {
            puts("PASS: wolfCrypt ML-KEM-512 decapsulation matches OpenSSL encapsulation");
        }
        status = 0;
    } else {
        fputs("FAIL: ML-KEM shared secrets differ\n", stderr);
    }
    if (status == 0 && show_secrets) {
        print_secret("OpenSSL server shared secret: ", server_result.shared_secret);
        print_secret("wolfCrypt client shared secret: ", client_result.shared_secret);
    }
    if (run_negative_checks && status == 0 &&
        client_result.tampered_ciphertext_decapsulation_succeeded &&
        CRYPTO_memcmp(client_result.tampered_ciphertext_secret,
                      server_result.shared_secret,
                      sizeof(client_result.tampered_ciphertext_secret)) != 0) {
        puts("PASS: modified ML-KEM ciphertext yields a different secret (implicit rejection)");
    } else if (run_negative_checks) {
        fputs("FAIL: modified ML-KEM ciphertext check failed\n", stderr);
        status = 1;
    }

cleanup:
    erase_secret(server_result.shared_secret, sizeof(server_result.shared_secret));
    erase_secret(client_result.shared_secret, sizeof(client_result.shared_secret));
    erase_secret(client_result.tampered_ciphertext_secret,
                 sizeof(client_result.tampered_ciphertext_secret));
    if (shared != NULL) {
        demo_shm_destroy(shm_name, shm_fd, shared);
    } else if (shm_fd >= 0) {
        (void)close(shm_fd);
    }
    return status;
}
