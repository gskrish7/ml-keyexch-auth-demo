#include "shared_memory.h"

#include <wolfssl/options.h>
#include <wolfssl/wolfcrypt/random.h>
#include <wolfssl/wolfcrypt/wc_mlkem.h>

#include <stdio.h>
#include <string.h>

void *client_worker(void *opaque)
{
    struct demo_worker_args *args = opaque;
    struct demo_shared_memory *shared = args != NULL ? args->shared : NULL;
    struct demo_endpoint_result *result = args != NULL ? args->result : NULL;
    MlKemKey key;
    WC_RNG rng;
    uint8_t ciphertext[DEMO_MLKEM512_CIPHERTEXT_SIZE];
    int key_ready = 0;
    int rng_ready = 0;
    int rc;

    if (shared == NULL) {
        return NULL;
    }
    if (result == NULL) {
        demo_shm_fail(shared, "client result storage is missing");
        return NULL;
    }

    memset(&key, 0, sizeof(key));
    memset(&rng, 0, sizeof(rng));
    memset(ciphertext, 0, sizeof(ciphertext));
    memset(result, 0, sizeof(*result));

    rc = wc_InitRng(&rng);
    if (rc != 0) {
        demo_shm_fail(shared, "wolfCrypt RNG initialization failed");
        goto done;
    }
    rng_ready = 1;
    rc = wc_MlKemKey_Init(&key, WC_ML_KEM_512, NULL, INVALID_DEVID);
    if (rc != 0) {
        demo_shm_fail(shared, "wolfCrypt ML-KEM-512 initialization failed");
        goto done;
    }
    key_ready = 1;
    rc = wc_MlKemKey_MakeKey(&key, &rng);
    if (rc != 0) {
        demo_shm_fail(shared, "wolfCrypt ML-KEM-512 key generation failed");
        goto done;
    }

    (void)pthread_mutex_lock(&shared->mutex);
    rc = wc_MlKemKey_EncodePublicKey(&key, shared->client_mlkem_public_key,
                                     sizeof(shared->client_mlkem_public_key));
    if (rc == 0) {
        rc = wc_RNG_GenerateBlock(&rng, shared->session_id,
                                  sizeof(shared->session_id));
    }
    if (rc != 0) {
        shared->stage = DEMO_STAGE_ERROR;
        (void)snprintf(shared->error, sizeof(shared->error),
                       "wolfCrypt public key encoding failed: %d", rc);
        (void)pthread_cond_broadcast(&shared->changed);
        (void)pthread_mutex_unlock(&shared->mutex);
        goto done;
    }
    shared->protocol_version = DEMO_PROTOCOL_VERSION;
    shared->message_type = DEMO_MESSAGE_CLIENT_MLKEM_KEY;
    shared->payload_length = (uint32_t)sizeof(shared->client_mlkem_public_key);
    shared->stage = DEMO_STAGE_CLIENT_KEY_READY;
    (void)pthread_cond_broadcast(&shared->changed);

    (void)demo_wait_for_stage_change(shared, DEMO_STAGE_CLIENT_KEY_READY,
                                     "client timed out waiting for server response");
    if (shared->stage != DEMO_STAGE_SERVER_RESPONSE_READY ||
        shared->protocol_version != DEMO_PROTOCOL_VERSION ||
        shared->message_type != DEMO_MESSAGE_SERVER_MLKEM_CIPHERTEXT ||
        shared->payload_length != sizeof(shared->server_mlkem_ciphertext)) {
        if (shared->stage != DEMO_STAGE_ERROR) {
            shared->stage = DEMO_STAGE_ERROR;
            (void)snprintf(shared->error, sizeof(shared->error),
                           "client received an invalid server ML-KEM response");
            (void)pthread_cond_broadcast(&shared->changed);
        }
        (void)pthread_mutex_unlock(&shared->mutex);
        goto done;
    }
    memcpy(ciphertext, shared->server_mlkem_ciphertext, sizeof(ciphertext));
    (void)pthread_mutex_unlock(&shared->mutex);

    rc = wc_MlKemKey_Decapsulate(&key, result->shared_secret, ciphertext,
                                 sizeof(ciphertext));
    if (rc != 0) {
        demo_shm_fail(shared, "wolfCrypt ML-KEM-512 decapsulation failed");
        goto done;
    }
    result->ok = 1;

    if (shared->run_negative_checks) {
        /* ML-KEM uses implicit rejection: corrupted ciphertexts may still
         * decapsulate successfully, but must yield a different secret. */
        ciphertext[0] ^= 0x01U;
        rc = wc_MlKemKey_Decapsulate(&key, result->tampered_ciphertext_secret,
                                     ciphertext, sizeof(ciphertext));
        result->tampered_ciphertext_decapsulation_succeeded = (rc == 0);
    }

    (void)pthread_mutex_lock(&shared->mutex);
    shared->stage = DEMO_STAGE_COMPLETE;
    (void)pthread_cond_broadcast(&shared->changed);
    (void)pthread_mutex_unlock(&shared->mutex);

done:
    if (key_ready) {
        (void)wc_MlKemKey_Free(&key);
    }
    if (rng_ready) {
        (void)wc_FreeRng(&rng);
    }
    memset(ciphertext, 0, sizeof(ciphertext));
    return NULL;
}
