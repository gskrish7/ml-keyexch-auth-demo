#include "certificate_interop.h"

#include <openssl/evp.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <limits.h>

static EVP_PKEY *generate_mldsa44_key(void)
{
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(NULL, "ML-DSA-44", NULL);
    EVP_PKEY *key = NULL;
    if (ctx != NULL && EVP_PKEY_keygen_init(ctx) > 0) {
        (void)EVP_PKEY_generate(ctx, &key);
    }
    EVP_PKEY_CTX_free(ctx);
    return key;
}

static int add_extension(X509 *cert, X509 *issuer, X509_REQ *req, int nid,
                         const char *value)
{
    X509V3_CTX ctx;
    X509_EXTENSION *extension;
    X509V3_set_ctx(&ctx, issuer, cert, req, NULL, 0);
    extension = X509V3_EXT_conf_nid(NULL, &ctx, nid, (char *)value);
    if (extension == NULL) {
        return 0;
    }
    int ok = X509_add_ext(cert, extension, -1) == 1;
    X509_EXTENSION_free(extension);
    return ok;
}

static int set_validity(X509 *cert, long serial)
{
    return X509_set_version(cert, 2) == 1 &&
           ASN1_INTEGER_set(X509_get_serialNumber(cert), serial) == 1 &&
           X509_gmtime_adj(X509_getm_notBefore(cert), 0) != NULL &&
           X509_gmtime_adj(X509_getm_notAfter(cert), 86400L) != NULL;
}

static int export_certificate(X509 *cert, uint8_t *output, size_t capacity,
                              size_t *length_out)
{
    int length = i2d_X509(cert, NULL);
    unsigned char *cursor;
    if (length <= 0 || (size_t)length > capacity) {
        return 0;
    }
    cursor = output;
    if (i2d_X509(cert, &cursor) != length) {
        return 0;
    }
    *length_out = (size_t)length;
    return 1;
}

int openssl_issue_mldsa44_client_certificate(
    struct certificate_interop_bundle *bundle)
{
    const unsigned char *csr_cursor;
    X509_REQ *csr = NULL;
    EVP_PKEY *client_key = NULL;
    EVP_PKEY *ca_key = NULL;
    X509 *ca = NULL;
    X509 *client = NULL;
    X509_NAME *ca_name;
    int ok = 0;

    if (bundle == NULL || bundle->csr_length == 0 ||
        bundle->csr_length > sizeof(bundle->csr) || bundle->csr_length > LONG_MAX) {
        return 0;
    }
    csr_cursor = bundle->csr;
    csr = d2i_X509_REQ(NULL, &csr_cursor, (long)bundle->csr_length);
    client_key = csr != NULL ? X509_REQ_get_pubkey(csr) : NULL;
    if (csr == NULL || client_key == NULL || X509_REQ_verify(csr, client_key) != 1) {
        goto done;
    }

    ca_key = generate_mldsa44_key();
    ca = X509_new();
    client = X509_new();
    if (ca_key == NULL || ca == NULL || client == NULL) {
        goto done;
    }
    ca_name = X509_get_subject_name(ca);
    if (ca_name == NULL ||
        X509_NAME_add_entry_by_txt(ca_name, "CN", MBSTRING_UTF8,
            (const unsigned char *)"ML Key Exchange Demo CA", -1, -1, 0) != 1 ||
        X509_set_issuer_name(ca, ca_name) != 1 ||
        X509_set_pubkey(ca, ca_key) != 1 || !set_validity(ca, 1) ||
        !add_extension(ca, ca, NULL, NID_basic_constraints, "critical,CA:TRUE") ||
        !add_extension(ca, ca, NULL, NID_key_usage, "critical,keyCertSign,cRLSign") ||
        !add_extension(ca, ca, NULL, NID_subject_key_identifier, "hash") ||
        X509_sign(ca, ca_key, NULL) <= 0) {
        goto done;
    }

    if (X509_set_version(client, 2) != 1 ||
        ASN1_INTEGER_set(X509_get_serialNumber(client), 2) != 1 ||
        X509_gmtime_adj(X509_getm_notBefore(client), 0) == NULL ||
        X509_gmtime_adj(X509_getm_notAfter(client), 86400L) == NULL ||
        X509_set_subject_name(client, X509_REQ_get_subject_name(csr)) != 1 ||
        X509_set_issuer_name(client, ca_name) != 1 ||
        X509_set_pubkey(client, client_key) != 1 ||
        !add_extension(client, ca, csr, NID_basic_constraints, "critical,CA:FALSE") ||
        !add_extension(client, ca, csr, NID_key_usage, "critical,digitalSignature") ||
        !add_extension(client, ca, csr, NID_subject_key_identifier, "hash") ||
        !add_extension(client, ca, csr, NID_authority_key_identifier, "keyid:always") ||
        X509_sign(client, ca_key, NULL) <= 0) {
        goto done;
    }
    ok = export_certificate(ca, bundle->ca_certificate,
                            sizeof(bundle->ca_certificate),
                            &bundle->ca_certificate_length) &&
         export_certificate(client, bundle->client_certificate,
                            sizeof(bundle->client_certificate),
                            &bundle->client_certificate_length);

done:
    X509_free(client);
    X509_free(ca);
    EVP_PKEY_free(ca_key);
    EVP_PKEY_free(client_key);
    X509_REQ_free(csr);
    return ok;
}
