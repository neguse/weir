/* WebTransport's TLS on OpenSSL 3.5 or later, and on those that share its interface: BoringSSL,
 * AWS-LC and LibreSSL, whose helpers in ngtcp2 differ only in how a session is prepared. */
#include "weir_rt.h"
#include "wt_tls.h"

#include <openssl/ec.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#if defined(OPENSSL_IS_BORINGSSL) || defined(OPENSSL_IS_AWSLC)
#include <ngtcp2/ngtcp2_crypto_boringssl.h>
#define WT_TLS_SERVER_SETUP ngtcp2_crypto_boringssl_configure_server_context
#define WT_TLS_CLIENT_SETUP ngtcp2_crypto_boringssl_configure_client_context
#elif defined(LIBRESSL_VERSION_NUMBER)
#include <ngtcp2/ngtcp2_crypto_quictls.h>
#define WT_TLS_SERVER_SETUP ngtcp2_crypto_quictls_configure_server_context
#define WT_TLS_CLIENT_SETUP ngtcp2_crypto_quictls_configure_client_context
#else
#include <ngtcp2/ngtcp2_crypto_ossl.h>
#define WT_TLS_OSSL 1
#endif

struct wt_tls_side {
    SSL_CTX *ctx;
    bool client, pinned;
    uint8_t hash[32];
};

struct wt_tls {
    SSL *ssl;
#ifdef WT_TLS_OSSL
    ngtcp2_crypto_ossl_ctx *quic;
#endif
};

static wt_tls_side *side_new(bool client)
{
    wt_tls_side *side = (wt_tls_side *)calloc(1, sizeof *side);
    if (!side) return NULL;
    side->client = client;
    side->ctx = SSL_CTX_new(client ? TLS_client_method() : TLS_server_method());
    if (side->ctx && SSL_CTX_set_min_proto_version(side->ctx, TLS1_3_VERSION) == 1
#ifndef WT_TLS_OSSL
        && (client ? WT_TLS_CLIENT_SETUP(side->ctx) : WT_TLS_SERVER_SETUP(side->ctx)) == 0
#endif
    )
        return side;
    wt_tls_side_free(side);
    return NULL;
}

void wt_tls_side_free(wt_tls_side *side)
{
    if (!side) return;
    SSL_CTX_free(side->ctx);
    free(side);
}

/* In place of a chain of authorities: the certificate has the pinned hash. */
static int client_verify(X509_STORE_CTX *store, void *arg)
{
    const wt_tls_side *side = (const wt_tls_side *)arg;
    uint8_t hash[EVP_MAX_MD_SIZE];
    unsigned int n = 0;
    if (!side->pinned) return 1; /* the application accepts any certificate (development) */
    if (X509_digest(X509_STORE_CTX_get0_cert(store), EVP_sha256(), hash, &n) == 1 && n == sizeof side->hash &&
        memcmp(hash, side->hash, sizeof side->hash) == 0)
        return 1;
    X509_STORE_CTX_set_error(store, X509_V_ERR_CERT_REJECTED);
    return 0;
}

wt_tls_side *wt_tls_client(const uint8_t *cert_sha256)
{
    wt_tls_side *side = side_new(true);
    if (!side) return NULL;
    if (cert_sha256) memcpy(side->hash, cert_sha256, sizeof side->hash);
    side->pinned = cert_sha256 != NULL;
    SSL_CTX_set_verify(side->ctx, SSL_VERIFY_PEER, NULL);
    SSL_CTX_set_cert_verify_callback(side->ctx, client_verify, side);
    return side;
}

static int server_alpn(SSL *ssl, const uint8_t **out, uint8_t *out_len, const uint8_t *in, unsigned int len, void *arg)
{
    unsigned int i;
    (void)ssl, (void)arg;
    for (i = 0; i + 2 < len; i += 1u + in[i]) {
        if (in[i] != 2 || memcmp(in + i + 1, "h3", 2) != 0) continue;
        *out = in + i + 1;
        *out_len = 2;
        return SSL_TLSEXT_ERR_OK;
    }
    return SSL_TLSEXT_ERR_ALERT_FATAL;
}

/* Whether reading certificates ended for want of another one, not at one that is broken. */
static bool certs_over(void)
{
    return ERR_GET_LIB(ERR_peek_last_error()) == ERR_LIB_PEM &&
           ERR_GET_REASON(ERR_peek_last_error()) == PEM_R_NO_START_LINE;
}

wt_tls_side *wt_tls_server(const char *cert_pem, const char *key_pem)
{
    static char no_password[] = ""; /* or a key that needs one is asked for on the terminal */
    wt_tls_side *side = side_new(false);
    BIO *certs = BIO_new_mem_buf(cert_pem, -1), *text = BIO_new_mem_buf(key_pem, -1);
    X509 *crt;
    EVP_PKEY *key;
    bool ok;
    ERR_set_mark(); /* the application may have errors of its own there */
    crt = certs ? PEM_read_bio_X509(certs, NULL, NULL, NULL) : NULL;
    key = text ? PEM_read_bio_PrivateKey(text, NULL, NULL, no_password) : NULL;
    ok = side && crt && key && SSL_CTX_use_certificate(side->ctx, crt) == 1 &&
         SSL_CTX_use_PrivateKey(side->ctx, key) == 1 && SSL_CTX_check_private_key(side->ctx) == 1;
    X509_free(crt);
    while (ok && (crt = PEM_read_bio_X509(certs, NULL, NULL, NULL)) != NULL) {
        ok = SSL_CTX_add0_chain_cert(side->ctx, crt) == 1;
        if (!ok) X509_free(crt);
    }
    ok = ok && certs_over();
    ERR_pop_to_mark();
    EVP_PKEY_free(key);
    BIO_free(text);
    BIO_free(certs);
    if (ok) {
        SSL_CTX_set_alpn_select_cb(side->ctx, server_alpn, NULL);
        SSL_CTX_set_num_tickets(side->ctx, 0); /* nobody comes back to an old session */
        return side;
    }
    wt_tls_side_free(side);
    return NULL;
}

wt_tls *wt_tls_new(wt_tls_side *side, ngtcp2_crypto_conn_ref *ref, const char *host)
{
    static const uint8_t alpn[] = {2, 'h', '3'};
    wt_tls *tls = (wt_tls *)calloc(1, sizeof *tls);
    if (!tls) return NULL;
    if ((tls->ssl = SSL_new(side->ctx)) == NULL) goto fail;
    SSL_set_app_data(tls->ssl, ref);
    if (side->client) {
        SSL_set_connect_state(tls->ssl);
        SSL_set_tlsext_host_name(tls->ssl, host);
        if (SSL_set_alpn_protos(tls->ssl, alpn, sizeof alpn) != 0) goto fail; /* 0 is success, unlike the rest */
    } else {
        SSL_set_accept_state(tls->ssl);
    }
#ifdef WT_TLS_OSSL
    if (ngtcp2_crypto_ossl_ctx_new(&tls->quic, tls->ssl) != 0) goto fail;
    if ((side->client ? ngtcp2_crypto_ossl_configure_client_session(tls->ssl)
                      : ngtcp2_crypto_ossl_configure_server_session(tls->ssl)) != 0)
        goto fail;
#endif
    return tls;
fail:
    wt_tls_free(tls);
    return NULL;
}

int wt_tls_attach(wt_tls *tls, ngtcp2_conn *conn)
{
#ifdef WT_TLS_OSSL
    ngtcp2_conn_set_tls_native_handle(conn, tls->quic);
#else
    ngtcp2_conn_set_tls_native_handle(conn, tls->ssl);
#endif
    return 0;
}

void wt_tls_free(wt_tls *tls)
{
    if (!tls) return;
    if (tls->ssl) SSL_set_app_data(tls->ssl, NULL); /* the connection it led to is gone */
    SSL_free(tls->ssl);
#ifdef WT_TLS_OSSL
    ngtcp2_crypto_ossl_ctx_del(tls->quic);
#endif
    free(tls);
}

static EVP_PKEY *p256_key(void)
{
    EVP_PKEY *key = NULL;
    EVP_PKEY_CTX *gen = EVP_PKEY_CTX_new_id(EVP_PKEY_EC, NULL);
    if (gen && EVP_PKEY_keygen_init(gen) == 1 &&
        EVP_PKEY_CTX_set_ec_paramgen_curve_nid(gen, NID_X9_62_prime256v1) == 1 && EVP_PKEY_keygen(gen, &key) != 1)
        key = NULL;
    EVP_PKEY_CTX_free(gen);
    return key;
}

/* The subject, which is also the issuer, and the name a client looks for. */
static bool crt_name(X509 *crt, const char *cn)
{
    X509_NAME *subject = X509_NAME_new();
    GENERAL_NAMES *names = GENERAL_NAMES_new();
    GENERAL_NAME *dns = GENERAL_NAME_new();
    ASN1_IA5STRING *text = NULL;
    bool ok = subject && names && dns &&
              ASN1_mbstring_copy(&text, (const uint8_t *)cn, -1, MBSTRING_UTF8, B_ASN1_IA5STRING) == V_ASN1_IA5STRING;
    if (ok) {
        GENERAL_NAME_set0_value(dns, GEN_DNS, text);
        text = NULL;
        ok = sk_GENERAL_NAME_push(names, dns) > 0;
        if (ok) dns = NULL;
    }
    ok = ok &&
         X509_NAME_add_entry_by_NID(subject, NID_commonName, MBSTRING_UTF8, (const uint8_t *)cn, -1, -1, 0) == 1 &&
         X509_set_subject_name(crt, subject) == 1 && X509_set_issuer_name(crt, subject) == 1 &&
         X509_add1_ext_i2d(crt, NID_subject_alt_name, names, 0, 0) == 1;
    ASN1_IA5STRING_free(text);
    GENERAL_NAME_free(dns);
    GENERAL_NAMES_free(names);
    X509_NAME_free(subject);
    return ok;
}

static bool pem_copy(BIO *text, char *out, size_t cap)
{
    char *pem = NULL;
    long n = BIO_get_mem_data(text, &pem);
    if (n <= 0 || (size_t)n >= cap) return false;
    memcpy(out, pem, (size_t)n);
    out[n] = 0;
    return true;
}

int wt_tls_selfsigned(const char *cn, char *cert_pem, size_t cert_cap, char *key_pem, size_t key_cap, uint8_t *sha256)
{
    EVP_PKEY *key = p256_key();
    X509 *crt = X509_new();
    BIO *cert_text = BIO_new(BIO_s_mem()), *key_text = BIO_new(BIO_s_mem());
    uint64_t serial = 0;
    unsigned int n = 0;
    time_t now = (time_t)weir_rt_wall_s();
    bool ok = key && crt && cert_text && key_text && weir_rt_random((uint8_t *)&serial, sizeof serial) == 0 &&
              X509_set_version(crt, 2) == 1 && X509_set_pubkey(crt, key) == 1 && crt_name(crt, cn) &&
              ASN1_INTEGER_set_uint64(X509_get_serialNumber(crt), serial >> 1) == 1 &&
              X509_time_adj_ex(X509_getm_notBefore(crt), 0, -3600, &now) != NULL &&
              X509_time_adj_ex(X509_getm_notAfter(crt), 13, 0, &now) != NULL && /* browsers cap at 14 days */
              X509_sign(crt, key, EVP_sha256()) > 0 && PEM_write_bio_X509(cert_text, crt) == 1 &&
              PEM_write_bio_PrivateKey(key_text, key, NULL, NULL, 0, NULL, NULL) == 1 &&
              pem_copy(cert_text, cert_pem, cert_cap) && pem_copy(key_text, key_pem, key_cap) &&
              (!sha256 || X509_digest(crt, EVP_sha256(), sha256, &n) == 1);
    BIO_free(key_text);
    BIO_free(cert_text);
    X509_free(crt);
    EVP_PKEY_free(key);
    return ok ? 0 : -1;
}
