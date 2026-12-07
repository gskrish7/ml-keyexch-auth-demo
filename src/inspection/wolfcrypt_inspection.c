#include <wolfssl/options.h>
#include <wolfssl/version.h>

#include <stdio.h>

int main(void)
{
    printf("wolfSSL: %s\n", LIBWOLFSSL_VERSION_STRING);

#if defined(WOLFSSL_HAVE_MLDSA)
    puts("wolfCrypt ML-DSA: compiled in");
#else
    puts("wolfCrypt ML-DSA: not compiled in");
#endif

#if defined(WOLFSSL_HAVE_MLKEM)
    puts("wolfCrypt ML-KEM: compiled in");
#else
    puts("wolfCrypt ML-KEM: not compiled in");
#endif

#if defined(WOLFSSL_HAVE_MLDSA) && defined(WOLFSSL_HAVE_MLKEM)
    return 0;
#else
    return 1;
#endif
}

