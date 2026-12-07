#include "mldsa_interop.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int write_artifact(const char *directory, const char *filename,
                          const uint8_t *data, size_t length)
{
    char path[512];
    int fd;
    size_t offset = 0;
    int path_length = snprintf(path, sizeof(path), "%s/%s", directory, filename);
    if (path_length < 0 || (size_t)path_length >= sizeof(path)) {
        return 0;
    }
    fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) {
        perror(path);
        return 0;
    }
    while (offset < length) {
        ssize_t count = write(fd, data + offset, length - offset);
        if (count < 0 && errno == EINTR) {
            continue;
        }
        if (count <= 0) {
            perror(path);
            close(fd);
            return 0;
        }
        offset += (size_t)count;
    }
    return close(fd) == 0;
}

int main(int argc, char **argv)
{
    static const uint8_t message[] =
        "ML-DSA-44 interoperability, pure mode, empty context";
    uint8_t wolf_public[INTEROP_MLDSA44_PUBLIC_KEY_SIZE];
    uint8_t wolf_signature[INTEROP_MLDSA44_SIGNATURE_SIZE];
    uint8_t openssl_public[INTEROP_MLDSA44_PUBLIC_KEY_SIZE];
    uint8_t openssl_signature[INTEROP_MLDSA44_SIGNATURE_SIZE];
    const char *artifact_directory = NULL;
    int show_positive = 1;
    int run_negative = 1;
    int ok;

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--positive-only") == 0) {
            run_negative = 0;
        } else if (strcmp(argv[i], "--negative-only") == 0) {
            show_positive = 0;
        } else if (strcmp(argv[i], "--artifacts") == 0 && i + 1 < argc) {
            artifact_directory = argv[++i];
        } else {
            fprintf(stderr, "Usage: %s [--positive-only|--negative-only] [--artifacts DIR]\n",
                    argv[0]);
            return 2;
        }
    }

    memset(wolf_public, 0, sizeof(wolf_public));
    memset(wolf_signature, 0, sizeof(wolf_signature));
    memset(openssl_public, 0, sizeof(openssl_public));
    memset(openssl_signature, 0, sizeof(openssl_signature));

    ok = wolfcrypt_mldsa44_sign(message, sizeof(message) - 1,
                                wolf_public, wolf_signature) == 0 &&
         openssl_mldsa44_verify(message, sizeof(message) - 1,
                                wolf_public, wolf_signature);
    if (!ok) {
        fputs("FAIL: OpenSSL could not verify the wolfCrypt ML-DSA-44 signature\n", stderr);
        goto done;
    }
    if (artifact_directory != NULL) {
        if (mkdir(artifact_directory, 0700) != 0 && errno != EEXIST) {
            perror(artifact_directory);
            ok = 0;
            goto done;
        }
        if (!write_artifact(artifact_directory, "wolfcrypt-signature.bin",
                            wolf_signature, sizeof(wolf_signature))) {
            ok = 0;
            goto done;
        }
    }
    if (show_positive) {
        puts("PASS: OpenSSL verifies wolfCrypt ML-DSA-44 signature");
    }

    ok = openssl_mldsa44_sign(message, sizeof(message) - 1,
                              openssl_public, openssl_signature) &&
         wolfcrypt_mldsa44_verify(message, sizeof(message) - 1,
                                  openssl_public, openssl_signature) == 0;
    if (!ok) {
        fputs("FAIL: wolfCrypt could not verify the OpenSSL ML-DSA-44 signature\n", stderr);
        goto done;
    }
    if (artifact_directory != NULL &&
        !write_artifact(artifact_directory, "openssl-signature.bin",
                        openssl_signature, sizeof(openssl_signature))) {
        ok = 0;
        goto done;
    }
    if (show_positive) {
        puts("PASS: wolfCrypt verifies OpenSSL ML-DSA-44 signature");
    }

    if (run_negative) {
      wolf_signature[0] ^= 0x01U;
      if (openssl_mldsa44_verify(message, sizeof(message) - 1,
                               wolf_public, wolf_signature)) {
        fputs("FAIL: OpenSSL accepted a modified wolfCrypt signature\n", stderr);
        ok = 0;
        goto done;
      }
      puts("PASS: OpenSSL rejects a modified wolfCrypt signature");
      wolf_signature[0] ^= 0x01U;

      openssl_signature[0] ^= 0x01U;
      if (wolfcrypt_mldsa44_verify(message, sizeof(message) - 1,
                                 openssl_public, openssl_signature) == 0) {
        fputs("FAIL: wolfCrypt accepted a modified OpenSSL signature\n", stderr);
        ok = 0;
        goto done;
      }
      puts("PASS: wolfCrypt rejects a modified OpenSSL signature");
      openssl_signature[0] ^= 0x01U;

      if (openssl_mldsa44_verify(message, sizeof(message) - 1,
                               openssl_public, wolf_signature) ||
        wolfcrypt_mldsa44_verify(message, sizeof(message) - 1,
                                 wolf_public, openssl_signature) == 0) {
        fputs("FAIL: an ML-DSA signature verified with the wrong public key\n", stderr);
        ok = 0;
        goto done;
      }
      puts("PASS: both libraries reject signatures with the wrong public key");
    }

done:
    memset(wolf_signature, 0, sizeof(wolf_signature));
    memset(openssl_signature, 0, sizeof(openssl_signature));
    memset(wolf_public, 0, sizeof(wolf_public));
    memset(openssl_public, 0, sizeof(openssl_public));
    return ok ? 0 : 1;
}
