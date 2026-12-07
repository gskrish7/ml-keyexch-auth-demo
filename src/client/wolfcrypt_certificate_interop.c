#include "certificate_interop.h"

#include <wolfssl/options.h>
#include <wolfssl/openssl/ssl.h>
#include <wolfssl/wolfcrypt/random.h>
#include <wolfssl/wolfcrypt/wc_mldsa.h>

#include <string.h>

/* This API is exported by wolfSSL with OPENSSL_EXTRA; its declaration in
 * ssl.h is additionally guarded for legacy STUNNEL/LIGHTY consumers. */
WOLFSSL_EVP_PKEY *wolfSSL_d2i_PrivateKey(int type, WOLFSSL_EVP_PKEY **out,
    const unsigned char **in, long inSz);

int wolfcrypt_create_mldsa44_csr(struct certificate_interop_bundle *bundle)
{
    wc_MlDsaKey key;
    WC_RNG rng;
    uint8_t private_der[WC_MLDSA_44_BOTH_KEY_DER_SIZE];
    word32 der_capacity = (word32)sizeof(private_der);
    int der_length;
    int public_key_der_length;
    const unsigned char *der_cursor;
    WOLFSSL_EVP_PKEY *pkey = NULL;
    WOLFSSL_X509 *csr = NULL;
    WOLFSSL_X509_NAME *name = NULL;
    unsigned char *csr_der = NULL;
    int rng_ready = 0;
    int key_ready = 0;
    int ok = 0;

    if (bundle == NULL) {
        return 0;
    }
    memset(&key, 0, sizeof(key));
    memset(&rng, 0, sizeof(rng));
    memset(private_der, 0, sizeof(private_der));

    if (wc_InitRng(&rng) != 0) {
        goto done;
    }
    rng_ready = 1;
    if (wc_MlDsaKey_Init(&key, NULL, INVALID_DEVID) != 0) {
        goto done;
    }
    key_ready = 1;
    if (wc_MlDsaKey_SetParams(&key, WC_ML_DSA_44) != 0 ||
        wc_MlDsaKey_MakeKey(&key, &rng) != 0) {
        goto done;
    }
    public_key_der_length = wc_MlDsaKey_PublicKeyToDer(
        &key, bundle->client_public_key_der,
        (word32)sizeof(bundle->client_public_key_der), 1);
    if (public_key_der_length <= 0 ||
        (size_t)public_key_der_length > sizeof(bundle->client_public_key_der)) {
        goto done;
    }
    bundle->client_public_key_der_length = (size_t)public_key_der_length;
    der_length = wc_MlDsaKey_KeyToDer(&key, private_der, der_capacity);
    if (der_length <= 0 || der_length > (int)sizeof(private_der)) {
        goto done;
    }
    der_cursor = private_der;
    pkey = wolfSSL_d2i_PrivateKey(WC_EVP_PKEY_DILITHIUM, NULL, &der_cursor,
                                  der_length);
    csr = wolfSSL_X509_REQ_new();
    name = wolfSSL_X509_NAME_new();
    if (pkey == NULL || csr == NULL || name == NULL ||
        wolfSSL_X509_NAME_add_entry_by_txt(name, "commonName", MBSTRING_UTF8,
            (const unsigned char *)"ml-keyexch-client", -1, -1, 0) != WOLFSSL_SUCCESS ||
        wolfSSL_X509_REQ_set_version(csr, 0) != WOLFSSL_SUCCESS ||
        wolfSSL_X509_REQ_set_subject_name(csr, name) != WOLFSSL_SUCCESS ||
        wolfSSL_X509_REQ_set_pubkey(csr, pkey) != WOLFSSL_SUCCESS ||
        wolfSSL_X509_REQ_sign(csr, pkey, NULL) != WOLFSSL_SUCCESS) {
        goto done;
    }

    der_length = wolfSSL_i2d_X509_REQ(csr, &csr_der);
    if (der_length <= 0 || csr_der == NULL ||
        (size_t)der_length > sizeof(bundle->csr)) {
        goto done;
    }
    /* Keep the signed request in bounded storage for the OpenSSL issuer. */
    bundle->csr_length = (size_t)der_length;
    memcpy(bundle->csr, csr_der, bundle->csr_length);
    ok = 1;

done:
    if (csr_der != NULL) {
        XFREE(csr_der, NULL, DYNAMIC_TYPE_OPENSSL);
    }
    wolfSSL_X509_NAME_free(name);
    wolfSSL_X509_REQ_free(csr);
    wolfSSL_EVP_PKEY_free(pkey);
    if (key_ready) {
        wc_MlDsaKey_Free(&key);
    }
    if (rng_ready) {
        (void)wc_FreeRng(&rng);
    }
    memset(private_der, 0, sizeof(private_der));
    return ok;
}

int wolfcrypt_validate_mldsa44_certificate_chain(
    const struct certificate_interop_bundle *bundle)
{
    const unsigned char *ca_cursor;
    const unsigned char *client_cursor;
    WOLFSSL_X509 *ca = NULL;
    WOLFSSL_X509 *client = NULL;
    WOLFSSL_X509_STORE *store = NULL;
    WOLFSSL_X509_STORE_CTX *ctx = NULL;
    int ok = 0;

    if (bundle == NULL || bundle->ca_certificate_length == 0 ||
        bundle->client_certificate_length == 0 ||
        bundle->ca_certificate_length > sizeof(bundle->ca_certificate) ||
        bundle->client_certificate_length > sizeof(bundle->client_certificate)) {
        return 0;
    }
    ca_cursor = bundle->ca_certificate;
    client_cursor = bundle->client_certificate;
    ca = wolfSSL_d2i_X509(NULL, &ca_cursor, (int)bundle->ca_certificate_length);
    client = wolfSSL_d2i_X509(NULL, &client_cursor,
                              (int)bundle->client_certificate_length);
    store = wolfSSL_X509_STORE_new();
    ctx = wolfSSL_X509_STORE_CTX_new();
    if (ca != NULL && client != NULL && store != NULL && ctx != NULL &&
        wolfSSL_X509_STORE_add_cert(store, ca) == WOLFSSL_SUCCESS &&
        wolfSSL_X509_STORE_CTX_init(ctx, store, client, NULL) == WOLFSSL_SUCCESS &&
        wolfSSL_X509_verify_cert(ctx) == WOLFSSL_SUCCESS) {
        ok = 1;
    }
    wolfSSL_X509_STORE_CTX_free(ctx);
    wolfSSL_X509_STORE_free(store);
    wolfSSL_X509_free(client);
    wolfSSL_X509_free(ca);
    return ok;
}
