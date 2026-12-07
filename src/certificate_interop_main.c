#include "certificate_interop.h"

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
    struct certificate_interop_bundle *bundle = calloc(1, sizeof(*bundle));
    const char *artifact_directory = NULL;
    int show_positive = 1;
    int run_negative = 1;
    int ok = 0;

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
            free(bundle);
            return 2;
        }
    }

    if (bundle == NULL) {
        fputs("FAIL: could not allocate certificate test data\n", stderr);
        return 1;
    }
    if (!wolfcrypt_create_mldsa44_csr(bundle)) {
        fputs("FAIL: wolfCrypt ML-DSA-44 CSR generation failed\n", stderr);
        goto done;
    }
    if (show_positive) {
        puts("PASS: wolfCrypt generates an ML-DSA-44 key and CSR");
    }

    if (!openssl_issue_mldsa44_client_certificate(bundle)) {
        fputs("FAIL: OpenSSL could not verify the CSR and issue ML-DSA-44 certificates\n",
              stderr);
        goto done;
    }
    if (show_positive) {
        puts("PASS: OpenSSL verifies the CSR and issues ML-DSA-44 certificates");
    }

    if (!wolfcrypt_validate_mldsa44_certificate_chain(bundle)) {
        fputs("FAIL: wolfCrypt could not validate the OpenSSL ML-DSA-44 certificate chain\n",
              stderr);
        goto done;
    }
    if (show_positive) {
        puts("PASS: wolfCrypt validates the OpenSSL ML-DSA-44 certificate chain");
    }

    if (artifact_directory != NULL) {
        if (mkdir(artifact_directory, 0700) != 0 && errno != EEXIST) {
            perror(artifact_directory);
            goto done;
        }
        if (!write_artifact(artifact_directory, "client-public.der",
                            bundle->client_public_key_der,
                            bundle->client_public_key_der_length) ||
            !write_artifact(artifact_directory, "client.csr.der",
                            bundle->csr, bundle->csr_length) ||
            !write_artifact(artifact_directory, "ca-cert.der",
                            bundle->ca_certificate,
                            bundle->ca_certificate_length) ||
            !write_artifact(artifact_directory, "client-cert.der",
                            bundle->client_certificate,
                            bundle->client_certificate_length)) {
            goto done;
        }
    }

    if (run_negative) {
        bundle->client_certificate[bundle->client_certificate_length / 2] ^= 0x01U;
        if (wolfcrypt_validate_mldsa44_certificate_chain(bundle)) {
            fputs("FAIL: wolfCrypt accepted a modified client certificate\n", stderr);
            goto done;
        }
        puts("PASS: wolfCrypt rejects a modified client certificate");
    }
    ok = 1;

done:
    memset(bundle, 0, sizeof(*bundle));
    free(bundle);
    return ok ? 0 : 1;
}
