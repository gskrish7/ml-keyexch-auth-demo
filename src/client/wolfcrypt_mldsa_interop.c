#include "mldsa_interop.h"

#include <wolfssl/options.h>
#include <wolfssl/wolfcrypt/random.h>
#include <wolfssl/wolfcrypt/wc_mldsa.h>

#include <string.h>

int wolfcrypt_mldsa44_sign(const uint8_t *message, size_t message_length,
                           uint8_t public_key[INTEROP_MLDSA44_PUBLIC_KEY_SIZE],
                           uint8_t signature[INTEROP_MLDSA44_SIGNATURE_SIZE])
{
    wc_MlDsaKey key;
    WC_RNG rng;
    word32 public_key_length = INTEROP_MLDSA44_PUBLIC_KEY_SIZE;
    word32 signature_length = INTEROP_MLDSA44_SIGNATURE_SIZE;
    int rng_ready = 0;
    int key_ready = 0;
    int rc;

    if (message == NULL || public_key == NULL || signature == NULL ||
        message_length > UINT32_MAX) {
        return -1;
    }
    memset(&key, 0, sizeof(key));
    memset(&rng, 0, sizeof(rng));

    rc = wc_InitRng(&rng);
    if (rc != 0) {
        goto done;
    }
    rng_ready = 1;
    rc = wc_MlDsaKey_Init(&key, NULL, INVALID_DEVID);
    if (rc != 0) {
        goto done;
    }
    key_ready = 1;
    rc = wc_MlDsaKey_SetParams(&key, WC_ML_DSA_44);
    if (rc == 0) {
        rc = wc_MlDsaKey_MakeKey(&key, &rng);
    }
    if (rc == 0) {
        rc = wc_MlDsaKey_ExportPubRaw(&key, public_key, &public_key_length);
    }
    if (rc == 0) {
        if (public_key_length != INTEROP_MLDSA44_PUBLIC_KEY_SIZE) {
            rc = -1;
        } else {
            rc = wc_MlDsaKey_SignCtx(&key, NULL, 0, signature, &signature_length,
                                     message, (word32)message_length, &rng);
        }
    }
    if (rc == 0 && signature_length != INTEROP_MLDSA44_SIGNATURE_SIZE) {
        rc = -1;
    }

done:
    if (key_ready) {
        wc_MlDsaKey_Free(&key);
    }
    if (rng_ready) {
        (void)wc_FreeRng(&rng);
    }
    return rc;
}

int wolfcrypt_mldsa44_verify(const uint8_t *message, size_t message_length,
                             const uint8_t public_key[INTEROP_MLDSA44_PUBLIC_KEY_SIZE],
                             const uint8_t signature[INTEROP_MLDSA44_SIGNATURE_SIZE])
{
    wc_MlDsaKey key;
    int key_ready = 0;
    int verified = 0;
    int rc;

    if (message == NULL || public_key == NULL || signature == NULL ||
        message_length > UINT32_MAX) {
        return -1;
    }
    memset(&key, 0, sizeof(key));
    rc = wc_MlDsaKey_Init(&key, NULL, INVALID_DEVID);
    if (rc != 0) {
        return rc;
    }
    key_ready = 1;
    rc = wc_MlDsaKey_SetParams(&key, WC_ML_DSA_44);
    if (rc == 0) {
        rc = wc_MlDsaKey_ImportPubRaw(&key, public_key,
                                      INTEROP_MLDSA44_PUBLIC_KEY_SIZE);
    }
    if (rc == 0) {
        rc = wc_MlDsaKey_VerifyCtx(&key, signature,
                                   INTEROP_MLDSA44_SIGNATURE_SIZE, NULL, 0,
                                   message, (word32)message_length, &verified);
    }
    if (key_ready) {
        wc_MlDsaKey_Free(&key);
    }
    return rc == 0 && verified == 1 ? 0 : -1;
}
