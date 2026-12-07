#ifndef ML_KEYEXCH_AUTH_MLDSA_INTEROP_H
#define ML_KEYEXCH_AUTH_MLDSA_INTEROP_H

#include <stddef.h>
#include <stdint.h>

#define INTEROP_MLDSA44_PUBLIC_KEY_SIZE 1312
#define INTEROP_MLDSA44_SIGNATURE_SIZE 2420

int wolfcrypt_mldsa44_sign(const uint8_t *message, size_t message_length,
                           uint8_t public_key[INTEROP_MLDSA44_PUBLIC_KEY_SIZE],
                           uint8_t signature[INTEROP_MLDSA44_SIGNATURE_SIZE]);
int wolfcrypt_mldsa44_verify(const uint8_t *message, size_t message_length,
                             const uint8_t public_key[INTEROP_MLDSA44_PUBLIC_KEY_SIZE],
                             const uint8_t signature[INTEROP_MLDSA44_SIGNATURE_SIZE]);
int openssl_mldsa44_sign(const uint8_t *message, size_t message_length,
                         uint8_t public_key[INTEROP_MLDSA44_PUBLIC_KEY_SIZE],
                         uint8_t signature[INTEROP_MLDSA44_SIGNATURE_SIZE]);
int openssl_mldsa44_verify(const uint8_t *message, size_t message_length,
                           const uint8_t public_key[INTEROP_MLDSA44_PUBLIC_KEY_SIZE],
                           const uint8_t signature[INTEROP_MLDSA44_SIGNATURE_SIZE]);

#endif
