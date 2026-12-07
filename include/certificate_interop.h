#ifndef ML_KEYEXCH_AUTH_CERTIFICATE_INTEROP_H
#define ML_KEYEXCH_AUTH_CERTIFICATE_INTEROP_H

#include <stddef.h>
#include <stdint.h>

#define INTEROP_CERTIFICATE_MAX_SIZE 16384
#define INTEROP_CSR_MAX_SIZE 8192
#define INTEROP_PUBLIC_KEY_DER_MAX_SIZE 2048

struct certificate_interop_bundle {
    uint8_t client_public_key_der[INTEROP_PUBLIC_KEY_DER_MAX_SIZE];
    size_t client_public_key_der_length;
    uint8_t csr[INTEROP_CSR_MAX_SIZE];
    size_t csr_length;
    uint8_t ca_certificate[INTEROP_CERTIFICATE_MAX_SIZE];
    size_t ca_certificate_length;
    uint8_t client_certificate[INTEROP_CERTIFICATE_MAX_SIZE];
    size_t client_certificate_length;
};

int wolfcrypt_create_mldsa44_csr(struct certificate_interop_bundle *bundle);
int openssl_issue_mldsa44_client_certificate(
    struct certificate_interop_bundle *bundle);
int wolfcrypt_validate_mldsa44_certificate_chain(
    const struct certificate_interop_bundle *bundle);

#endif
