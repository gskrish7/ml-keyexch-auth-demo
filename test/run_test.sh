#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
build="${root}/build"
artifacts="${build}/demo-output"

if ! cmake -S "${root}" -B "${build}" -DCMAKE_BUILD_TYPE=Release \
  >"${build}/configure.log" 2>&1; then
  cat "${build}/configure.log" >&2
  exit 1
fi
if ! cmake --build "${build}" --parallel "${BUILD_JOBS:-2}" \
  >"${build}/build.log" 2>&1; then
  cat "${build}/build.log" >&2
  exit 1
fi

wolfcrypt_report="$("${build}/wolfcrypt_inspection")" || {
  printf '%s\n' "$wolfcrypt_report" >&2
  printf 'FAIL: required wolfCrypt algorithm is unavailable\n' >&2
  exit 1
}
openssl_report="$("${build}/openssl_inspection")" || {
  printf '%s\n' "$openssl_report" >&2
  printf 'FAIL: required OpenSSL provider algorithm is unavailable\n' >&2
  exit 1
}
printf '%s\n' "$wolfcrypt_report" "$openssl_report"

for feature in \
  'wolfCrypt ML-DSA: compiled in' \
  'wolfCrypt ML-KEM: compiled in'; do
  if [[ "$wolfcrypt_report" != *"$feature"* ]]; then
    printf 'FAIL: missing dependency capability: %s\n' "$feature" >&2
    exit 1
  fi
  printf 'PASS: %s\n' "$feature"
done

mkdir -p "${artifacts}"

printf '\n=== Positive POC run ===\n'
kem_output="$("${build}/mlkem_thread_demo" --positive-only --show-secrets)"
certificate_output="$("${build}/certificate_interop_test" --positive-only --artifacts "${artifacts}")"
mldsa_output="$("${build}/mldsa_interop_test" --positive-only --artifacts "${artifacts}")"

printf '\n1. Fresh ML-DSA-44 public key and client CSR (OpenSSL display)\n'
openssl pkey -pubin -inform DER -in "${artifacts}/client-public.der" -text -noout
openssl req -inform DER -in "${artifacts}/client.csr.der" -noout -text

printf '\n2. OpenSSL-issued CA and client X.509 certificates\n'
openssl x509 -inform DER -in "${artifacts}/ca-cert.der" -noout -text
openssl x509 -inform DER -in "${artifacts}/client-cert.der" -noout -text
printf '%s\n' "$certificate_output"

printf '\n3. ML-DSA-44 signatures (full hex, 32 bytes per line)\n'
printf '%s\n' 'wolfCrypt signature:'
printf 'bytes: '; wc -c < "${artifacts}/wolfcrypt-signature.bin"
od -An -v -tx1 -w32 "${artifacts}/wolfcrypt-signature.bin"
printf '%s\n' 'OpenSSL signature:'
printf 'bytes: '; wc -c < "${artifacts}/openssl-signature.bin"
od -An -v -tx1 -w32 "${artifacts}/openssl-signature.bin"
printf '%s\n' "$mldsa_output"

printf '\n4. ML-KEM-512 shared-secret comparison\n%s\n' "$kem_output"

printf '\n=== Negative tests ===\n'
"${build}/mlkem_thread_demo" --negative-only
"${build}/mldsa_interop_test" --negative-only --artifacts "${artifacts}"
"${build}/certificate_interop_test" --negative-only --artifacts "${artifacts}"

for feature in \
  'OpenSSL ML-DSA-44 provider: available' \
  'OpenSSL ML-KEM-512 provider: available'; do
  if [[ "$openssl_report" != *"$feature"* ]]; then
    printf 'FAIL: missing dependency capability: %s\n' "$feature" >&2
    exit 1
  fi
  printf 'PASS: %s\n' "$feature"
done
