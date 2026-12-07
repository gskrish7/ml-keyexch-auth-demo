# ML-KEM Mutual Authentication Demo

C11 proof of concept for mutually authenticated ML-KEM-512 key establishment using ML-DSA-44 identities. The client cryptographic implementation uses wolfCrypt; TTP and server operations use OpenSSL EVP.

## Current milestone

The current executable starts independent client and server pthreads. The client creates an ML-KEM-512 key with wolfCrypt; the server imports its public key and encapsulates with OpenSSL. They exchange the public key and ciphertext through POSIX shared memory. The test runner confirms the client decapsulated the same 32-byte secret and that a modified ciphertext yields a different secret. Private keys and shared secrets stay outside the shared-memory region. This live exchange is not authenticated yet.

The selected wolfSSL source is the official `wolfSSL/wolfssl` repository, pinned by the submodule at commit `a54a18f921d3b7180557ae3e7721211e84a26e07` (wolfSSL 5.9.4). The build enables wolfCrypt ML-DSA and ML-KEM plus wolfSSL X.509 compatibility, certificate generation, and CSR APIs. The test runner validates pure-mode ML-DSA signatures in both directions, a wolfCrypt CSR verified by OpenSSL, an OpenSSL-issued ML-DSA certificate chain validated by wolfCrypt, and rejection of altered signatures and certificates.

## Structure

```text
external/WolfCrypto/       wolfSSL/wolfCrypt submodule
src/inspection/            dependency and provider inspection
include/                   shared-memory protocol structures
src/common/                POSIX shared-memory setup and synchronization
src/main.c                 pthread lifecycle and demo coordinator
src/client/                wolfCrypt client worker
src/server/                OpenSSL server worker
src/ttp/                   OpenSSL certificate issuance checks
test/                      build and interoperability runner
```

## Dependencies

- CMake 3.20 or later and a C11 compiler
- OpenSSL 3.5 or later with ML-DSA-44 and ML-KEM-512 provider support
- Git (to initialize the wolfSSL submodule)

Initialize the submodule when cloning this project:

```sh
git submodule update --init --recursive
```

## Build

```sh
./test/run_test.sh
```

The script configures and builds the targets, checks library versions and algorithm availability, then runs ML-KEM, ML-DSA, CSR and certificate interoperability checks. Set `BUILD_JOBS` to control parallelism.

The current pthread exchange proves ML-KEM-512 interoperability but is not authenticated yet. Separate interoperability checks prove ML-DSA-44 signatures, wolfCrypt CSR generation, OpenSSL certificate issuance and wolfCrypt chain validation. Wiring these identities into the live exchange, then adding the full negative suite, dashboard and performance measurements, remains.
