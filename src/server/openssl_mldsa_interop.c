#include "mldsa_interop.h"

#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/params.h>

#include <limits.h>

static EVP_PKEY *import_public_key(
    const uint8_t public_key[INTEROP_MLDSA44_PUBLIC_KEY_SIZE])
{
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(NULL, "ML-DSA-44", NULL);
    EVP_PKEY *key = NULL;
    OSSL_PARAM params[2];

    if (ctx == NULL) {
        return NULL;
    }
    params[0] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY,
                                                   (void *)public_key,
                                                   INTEROP_MLDSA44_PUBLIC_KEY_SIZE);
    params[1] = OSSL_PARAM_construct_end();
    if (EVP_PKEY_fromdata_init(ctx) <= 0 ||
        EVP_PKEY_fromdata(ctx, &key, EVP_PKEY_PUBLIC_KEY, params) <= 0) {
        EVP_PKEY_free(key);
        key = NULL;
    }
    EVP_PKEY_CTX_free(ctx);
    return key;
}

int openssl_mldsa44_sign(const uint8_t *message, size_t message_length,
                         uint8_t public_key[INTEROP_MLDSA44_PUBLIC_KEY_SIZE],
                         uint8_t signature[INTEROP_MLDSA44_SIGNATURE_SIZE])
{
    EVP_PKEY_CTX *keygen_ctx = NULL;
    EVP_MD_CTX *sign_ctx = NULL;
    EVP_PKEY *key = NULL;
    size_t public_key_length = INTEROP_MLDSA44_PUBLIC_KEY_SIZE;
    size_t signature_length = INTEROP_MLDSA44_SIGNATURE_SIZE;
    int ok = 0;

    if (message == NULL || public_key == NULL || signature == NULL ||
        message_length > (size_t)INT_MAX) {
        return 0;
    }
    keygen_ctx = EVP_PKEY_CTX_new_from_name(NULL, "ML-DSA-44", NULL);
    if (keygen_ctx == NULL || EVP_PKEY_keygen_init(keygen_ctx) <= 0 ||
        EVP_PKEY_generate(keygen_ctx, &key) <= 0 ||
        EVP_PKEY_get_octet_string_param(key, OSSL_PKEY_PARAM_PUB_KEY,
                                        public_key, public_key_length,
                                        &public_key_length) <= 0 ||
        public_key_length != INTEROP_MLDSA44_PUBLIC_KEY_SIZE) {
        goto done;
    }
    sign_ctx = EVP_MD_CTX_new();
    if (sign_ctx == NULL ||
        EVP_DigestSignInit_ex(sign_ctx, NULL, NULL, NULL, NULL, key, NULL) <= 0 ||
        EVP_DigestSign(sign_ctx, signature, &signature_length,
                       message, message_length) <= 0 ||
        signature_length != INTEROP_MLDSA44_SIGNATURE_SIZE) {
        goto done;
    }
    ok = 1;

done:
    EVP_MD_CTX_free(sign_ctx);
    EVP_PKEY_free(key);
    EVP_PKEY_CTX_free(keygen_ctx);
    return ok;
}

int openssl_mldsa44_verify(const uint8_t *message, size_t message_length,
                           const uint8_t public_key[INTEROP_MLDSA44_PUBLIC_KEY_SIZE],
                           const uint8_t signature[INTEROP_MLDSA44_SIGNATURE_SIZE])
{
    EVP_PKEY *key = NULL;
    EVP_MD_CTX *verify_ctx = NULL;
    int ok = 0;

    if (message == NULL || public_key == NULL || signature == NULL ||
        message_length > (size_t)INT_MAX) {
        return 0;
    }
    key = import_public_key(public_key);
    verify_ctx = EVP_MD_CTX_new();
    if (key != NULL && verify_ctx != NULL &&
        EVP_DigestVerifyInit_ex(verify_ctx, NULL, NULL, NULL, NULL, key, NULL) > 0 &&
        EVP_DigestVerify(verify_ctx, signature, INTEROP_MLDSA44_SIGNATURE_SIZE,
                         message, message_length) == 1) {
        ok = 1;
    }
    EVP_MD_CTX_free(verify_ctx);
    EVP_PKEY_free(key);
    return ok;
}
