#include <openssl/crypto.h>
#include <openssl/evp.h>

#include <stdio.h>

static int has_algorithm(const char *name)
{
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(NULL, name, NULL);
    if (ctx == NULL) {
        return 0;
    }
    EVP_PKEY_CTX_free(ctx);
    return 1;
}

int main(void)
{
    int mldsa = has_algorithm("ML-DSA-44");
    int mlkem = has_algorithm("ML-KEM-512");

    printf("OpenSSL: %s\n", OpenSSL_version(OPENSSL_VERSION));
    printf("OpenSSL ML-DSA-44 provider: %s\n", mldsa ? "available" : "unavailable");
    printf("OpenSSL ML-KEM-512 provider: %s\n", mlkem ? "available" : "unavailable");
    return (mldsa && mlkem) ? 0 : 1;
}

