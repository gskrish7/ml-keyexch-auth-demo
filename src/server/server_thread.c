#include "shared_memory.h"

#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/params.h>

#include <stdio.h>
#include <string.h>

void *server_worker(void *opaque)
{
    struct demo_worker_args *args = opaque;
    struct demo_shared_memory *shared = args != NULL ? args->shared : NULL;
    struct demo_endpoint_result *result = args != NULL ? args->result : NULL;
    uint8_t public_key[DEMO_MLKEM512_PUBLIC_KEY_SIZE];
    uint8_t ciphertext[DEMO_MLKEM512_CIPHERTEXT_SIZE];
    EVP_PKEY_CTX *import_ctx = NULL;
    EVP_PKEY_CTX *kem_ctx = NULL;
    EVP_PKEY *key = NULL;
    OSSL_PARAM params[2];
    size_t ciphertext_length = sizeof(ciphertext);
    size_t secret_length = sizeof(result->shared_secret);
    int ok = 0;

    if (shared == NULL || result == NULL) {
        if (shared != NULL) {
            demo_shm_fail(shared, "server result storage is missing");
        }
        return NULL;
    }
    memset(result, 0, sizeof(*result));
    memset(public_key, 0, sizeof(public_key));
    memset(ciphertext, 0, sizeof(ciphertext));

    (void)pthread_mutex_lock(&shared->mutex);
    (void)demo_wait_for_stage_change(shared, DEMO_STAGE_EMPTY,
                                     "server timed out waiting for client key");
    if (shared->stage != DEMO_STAGE_CLIENT_KEY_READY ||
        shared->protocol_version != DEMO_PROTOCOL_VERSION ||
        shared->message_type != DEMO_MESSAGE_CLIENT_MLKEM_KEY ||
        shared->payload_length != sizeof(public_key)) {
        if (shared->stage != DEMO_STAGE_ERROR) {
            shared->stage = DEMO_STAGE_ERROR;
            (void)snprintf(shared->error, sizeof(shared->error),
                           "server received an invalid client ML-KEM key message");
            (void)pthread_cond_broadcast(&shared->changed);
        }
        (void)pthread_mutex_unlock(&shared->mutex);
        goto done;
    }
    memcpy(public_key, shared->client_mlkem_public_key, sizeof(public_key));
    (void)pthread_mutex_unlock(&shared->mutex);

    import_ctx = EVP_PKEY_CTX_new_from_name(NULL, "ML-KEM-512", NULL);
    params[0] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY,
                                                  public_key, sizeof(public_key));
    params[1] = OSSL_PARAM_construct_end();
    if (import_ctx == NULL || EVP_PKEY_fromdata_init(import_ctx) <= 0 ||
        EVP_PKEY_fromdata(import_ctx, &key, EVP_PKEY_PUBLIC_KEY, params) <= 0) {
        demo_shm_fail(shared, "OpenSSL could not import the wolfCrypt ML-KEM public key");
        goto done;
    }
    kem_ctx = EVP_PKEY_CTX_new(key, NULL);
    if (kem_ctx == NULL || EVP_PKEY_encapsulate_init(kem_ctx, NULL) <= 0 ||
        EVP_PKEY_encapsulate(kem_ctx, ciphertext, &ciphertext_length,
                             result->shared_secret, &secret_length) <= 0 ||
        ciphertext_length != sizeof(ciphertext) ||
        secret_length != sizeof(result->shared_secret)) {
        demo_shm_fail(shared, "OpenSSL ML-KEM-512 encapsulation failed");
        goto done;
    }

    (void)pthread_mutex_lock(&shared->mutex);
    memcpy(shared->server_mlkem_ciphertext, ciphertext, sizeof(ciphertext));
    shared->message_type = DEMO_MESSAGE_SERVER_MLKEM_CIPHERTEXT;
    shared->payload_length = (uint32_t)sizeof(ciphertext);
    shared->stage = DEMO_STAGE_SERVER_RESPONSE_READY;
    (void)pthread_cond_broadcast(&shared->changed);
    (void)demo_wait_for_stage_change(shared, DEMO_STAGE_SERVER_RESPONSE_READY,
                                     "server timed out waiting for client decapsulation");
    ok = shared->stage == DEMO_STAGE_COMPLETE;
    (void)pthread_mutex_unlock(&shared->mutex);
    result->ok = ok;

done:
    EVP_PKEY_CTX_free(kem_ctx);
    EVP_PKEY_free(key);
    EVP_PKEY_CTX_free(import_ctx);
    memset(public_key, 0, sizeof(public_key));
    memset(ciphertext, 0, sizeof(ciphertext));
    return NULL;
}
