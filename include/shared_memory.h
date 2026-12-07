#ifndef ML_KEYEXCH_AUTH_SHARED_MEMORY_H
#define ML_KEYEXCH_AUTH_SHARED_MEMORY_H

#include <pthread.h>
#include <stddef.h>
#include <stdint.h>

#define DEMO_SHM_NAME_MAX 96
#define DEMO_SESSION_ID_SIZE 32
#define DEMO_MLKEM512_PUBLIC_KEY_SIZE 800
#define DEMO_MLKEM512_CIPHERTEXT_SIZE 768
#define DEMO_MLDSA44_SIGNATURE_SIZE 2420
#define DEMO_CERTIFICATE_MAX_SIZE 16384
#define DEMO_CSR_MAX_SIZE 16384
#define DEMO_PROTOCOL_VERSION 1U
#define DEMO_WAIT_TIMEOUT_SECONDS 30

enum demo_message_type {
    DEMO_MESSAGE_CLIENT_MLKEM_KEY = 1,
    DEMO_MESSAGE_SERVER_MLKEM_CIPHERTEXT = 2
};

enum demo_stage {
    DEMO_STAGE_EMPTY = 0,
    DEMO_STAGE_CLIENT_KEY_READY,
    DEMO_STAGE_SERVER_RESPONSE_READY,
    DEMO_STAGE_COMPLETE,
    DEMO_STAGE_ERROR
};

struct demo_shared_memory {
    pthread_mutex_t mutex;
    pthread_cond_t changed;
    enum demo_stage stage;
    uint32_t protocol_version;
    uint32_t message_type;
    uint32_t payload_length;
    int run_negative_checks;
    uint8_t session_id[DEMO_SESSION_ID_SIZE];
    char error[256];

    /* Public artifacts only. Endpoint private keys and shared secrets stay local. */
    uint8_t client_mlkem_public_key[DEMO_MLKEM512_PUBLIC_KEY_SIZE];
    uint8_t server_mlkem_ciphertext[DEMO_MLKEM512_CIPHERTEXT_SIZE];
    uint8_t ca_certificate[DEMO_CERTIFICATE_MAX_SIZE];
    uint32_t ca_certificate_length;
    uint8_t client_certificate[DEMO_CERTIFICATE_MAX_SIZE];
    uint32_t client_certificate_length;
    uint8_t server_certificate[DEMO_CERTIFICATE_MAX_SIZE];
    uint32_t server_certificate_length;
    uint8_t client_csr[DEMO_CSR_MAX_SIZE];
    uint32_t client_csr_length;
    uint8_t server_csr[DEMO_CSR_MAX_SIZE];
    uint32_t server_csr_length;
    uint8_t client_signature[DEMO_MLDSA44_SIGNATURE_SIZE];
    uint32_t client_signature_length;
    uint8_t server_signature[DEMO_MLDSA44_SIGNATURE_SIZE];
    uint32_t server_signature_length;
};

struct demo_endpoint_result {
    int ok;
    int tampered_ciphertext_decapsulation_succeeded;
    uint8_t shared_secret[32];
    uint8_t tampered_ciphertext_secret[32];
};

struct demo_worker_args {
    struct demo_shared_memory *shared;
    struct demo_endpoint_result *result;
};

struct demo_shared_memory *demo_shm_create(const char *name, int *fd_out);
void demo_shm_destroy(const char *name, int fd, struct demo_shared_memory *shared);
void demo_shm_fail(struct demo_shared_memory *shared, const char *reason);
int demo_wait_for_stage_change(struct demo_shared_memory *shared,
                               enum demo_stage waiting_stage,
                               const char *timeout_reason);

#endif
