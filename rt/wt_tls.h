/* What WebTransport needs from a TLS library. webtransport.c names none: one file implements
 * this for each (wt_tls_openssl.c), and a build takes the one it is told to, or a file of its
 * own. QUIC's packet protection comes with the library too, through the ngtcp2_crypto helper
 * that is linked beside it. */
#ifndef WT_TLS_H
#define WT_TLS_H

#include <ngtcp2/ngtcp2.h>
#include <ngtcp2/ngtcp2_crypto.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef struct wt_tls_side wt_tls_side; /* what a listener's sessions share, or a client's one */
typedef struct wt_tls wt_tls;           /* the handshake of one session */

/* The certificate, those of its issuers that follow it, and its key, as PEM; NULL if they do
 * not fit together. */
wt_tls_side *wt_tls_server(const char *cert_pem, const char *key_pem);
/* The SHA-256 the server's certificate must have; NULL takes any. */
wt_tls_side *wt_tls_client(const uint8_t *cert_sha256);
void wt_tls_side_free(wt_tls_side *side);

/* A session for the QUIC connection that ref leads to, over ALPN "h3": a peer that wants another
 * protocol is refused. A client says which host it wants, a server passes NULL. The side outlives it. */
wt_tls *wt_tls_new(wt_tls_side *side, ngtcp2_crypto_conn_ref *ref, const char *host);
int wt_tls_attach(wt_tls *tls, ngtcp2_conn *conn); /* once conn exists; 0 on success */
void wt_tls_free(wt_tls *tls);

/* weir_rt_wt_selfsigned, for arguments that are there. */
int wt_tls_selfsigned(const char *cn, char *cert_pem, size_t cert_cap, char *key_pem, size_t key_cap, uint8_t *sha256);

#endif
