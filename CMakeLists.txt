cmake_minimum_required(VERSION 3.20)
project(ml_keyexch_auth_demo VERSION 0.1.0 LANGUAGES C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

find_package(OpenSSL 3.5 REQUIRED COMPONENTS Crypto)
find_package(Threads REQUIRED)

set(WOLFSSL_MLDSA yes CACHE STRING "Enable wolfCrypt ML-DSA" FORCE)
set(WOLFSSL_MLKEM yes CACHE STRING "Enable wolfCrypt ML-KEM" FORCE)
set(WOLFSSL_OPENSSLEXTRA yes CACHE STRING "Enable wolfSSL X.509 compatibility APIs" FORCE)
set(WOLFSSL_CERTGEN yes CACHE STRING "Enable wolfSSL certificate generation APIs" FORCE)
set(WOLFSSL_CERTREQ yes CACHE STRING "Enable wolfSSL CSR generation APIs" FORCE)
set(WOLFSSL_CERTEXT yes CACHE STRING "Enable wolfSSL certificate request extensions" FORCE)
set(WOLFSSL_EXAMPLES no CACHE STRING "Disable upstream examples" FORCE)
set(WOLFSSL_CRYPT_TESTS no CACHE STRING "Disable upstream test and benchmark programs" FORCE)

set(WOLFSSL_SOURCE_DIR "${CMAKE_CURRENT_SOURCE_DIR}/external/WolfCrypto")
if(NOT EXISTS "${WOLFSSL_SOURCE_DIR}/CMakeLists.txt")
  message(FATAL_ERROR
    "wolfSSL submodule missing. Run: git submodule update --init --recursive")
endif()

add_subdirectory(external/WolfCrypto "${CMAKE_BINARY_DIR}/wolfssl" EXCLUDE_FROM_ALL)
target_compile_definitions(wolfssl PRIVATE _POSIX_C_SOURCE=200809L)

add_executable(openssl_inspection src/inspection/openssl_inspection.c)
target_link_libraries(openssl_inspection PRIVATE OpenSSL::Crypto)
target_compile_options(openssl_inspection PRIVATE
  $<$<C_COMPILER_ID:GNU,Clang>:-Wall;-Wextra;-Wpedantic;-Wconversion;-Wshadow>)

add_executable(wolfcrypt_inspection src/inspection/wolfcrypt_inspection.c)
target_link_libraries(wolfcrypt_inspection PRIVATE wolfssl::wolfssl)
target_compile_options(wolfcrypt_inspection PRIVATE
  $<$<C_COMPILER_ID:GNU,Clang>:-Wall;-Wextra;-Wpedantic;-Wconversion;-Wshadow>)

add_executable(mlkem_thread_demo
  src/main.c
  src/common/shared_memory.c
  src/client/client_thread.c
  src/server/server_thread.c)
target_include_directories(mlkem_thread_demo PRIVATE include)
target_link_libraries(mlkem_thread_demo PRIVATE
  OpenSSL::Crypto wolfssl::wolfssl Threads::Threads)
target_compile_options(mlkem_thread_demo PRIVATE
  $<$<C_COMPILER_ID:GNU,Clang>:-Wall;-Wextra;-Wpedantic;-Wconversion;-Wshadow>)

add_executable(mldsa_interop_test
  src/mldsa_interop_main.c
  src/client/wolfcrypt_mldsa_interop.c
  src/server/openssl_mldsa_interop.c)
target_include_directories(mldsa_interop_test PRIVATE include)
target_link_libraries(mldsa_interop_test PRIVATE OpenSSL::Crypto wolfssl::wolfssl)
target_compile_options(mldsa_interop_test PRIVATE
  $<$<C_COMPILER_ID:GNU,Clang>:-Wall;-Wextra;-Wpedantic;-Wconversion;-Wshadow>)

add_executable(certificate_interop_test
  src/certificate_interop_main.c
  src/client/wolfcrypt_certificate_interop.c
  src/ttp/openssl_certificate_interop.c)
target_include_directories(certificate_interop_test PRIVATE include)
target_link_libraries(certificate_interop_test PRIVATE OpenSSL::Crypto wolfssl::wolfssl)
target_compile_options(certificate_interop_test PRIVATE
  $<$<C_COMPILER_ID:GNU,Clang>:-Wall;-Wextra;-Wpedantic;-Wconversion;-Wshadow>)

