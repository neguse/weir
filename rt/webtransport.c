/* WebTransport transport: our datagrams as HTTP/3 datagrams inside a QUIC connection, for
 * browsers and paths that only pass HTTPS. QUIC, TLS 1.3 and HTTP/3 come from ngtcp2,
 * GnuTLS and nghttp3; this file only wires them so that one WebTransport session is one
 * weir_rt. Built when the libraries are found (WEIR_HAVE_WEBTRANSPORT); otherwise every
 * entry point says no. The core never sees any of it. */
#include "rt_internal.h"

#ifdef WEIR_HAVE_WEBTRANSPORT

#include <gnutls/crypto.h>
#include <gnutls/gnutls.h>
#include <gnutls/x509.h>
#include <nghttp3/nghttp3.h>
#include <ngtcp2/ngtcp2.h>
#include <ngtcp2/ngtcp2_crypto.h>
#include <ngtcp2/ngtcp2_crypto_gnutls.h>

#define WT_SESSIONS_MAX 64
#define WT_CIDS_PER_SESSION 8
#define WT_CIDLEN 17
#define WT_DGRAM_QUEUE 64
#define WT_PKT_MAX 1500
/* What fits in a 1200-byte QUIC packet next to the short header, the AEAD tag and the
 * DATAGRAM frame header: the largest datagram a session carries. */
#define WT_MTU_MAX 1100
#define WT_PRIORITY                                                                                        \
    "%DISABLE_TLS13_COMPAT_MODE:NORMAL:-VERS-ALL:+VERS-TLS1.3:-CIPHER-ALL:+AES-128-GCM:+CHACHA20-POLY1305:" \
    "+AES-256-GCM:+AES-128-CCM"

typedef struct weir_rt_wt_listener wt_listener;

typedef struct wt_ep {
    weir_rt t; /* first: a session is a weir_rt */
    bool client;
    wt_listener *owner; /* server sessions share the listener's socket */
    ngtcp2_conn *qc;
    nghttp3_conn *h3;
    gnutls_session_t tls;
    gnutls_certificate_credentials_t cred; /* the client's own; the server's belong to the listener */
    ngtcp2_crypto_conn_ref ref;
    struct sockaddr_storage local, remote;
    socklen_t local_len, remote_len;
    ngtcp2_path path;
    uint8_t static_secret[32];
    int64_t session_stream; /* the CONNECT stream, -1 until opened */
    /* our control stream: written here, not by nghttp3, so that its SETTINGS can carry
     * the WebTransport entries nghttp3 has no field for */
    int64_t ctrl_stream;
    uint8_t ctrl_buf[64];
    size_t ctrl_len, ctrl_sent;
    bool session_open;
    bool h3_ready;
    bool handed_out; /* server: accept returned it */
    bool verify_hash;
    bool is_connect; /* server: the request in flight is CONNECT with the webtransport protocol */
    uint8_t cert_hash[32];
    char host[256];
    char wpath[256];
    char status[4];
    /* received datagrams waiting for the application, and sent ones waiting for QUIC's
     * pacer and congestion window: a send never blocks on either, it queues */
    uint8_t dq[WT_DGRAM_QUEUE][WT_MTU_MAX], sq[WT_DGRAM_QUEUE][WT_MTU_MAX];
    size_t dq_len[WT_DGRAM_QUEUE], sq_len[WT_DGRAM_QUEUE];
    uint32_t dq_head, dq_count, sq_head, sq_count;
} wt_ep;

typedef struct wt_cidmap {
    uint8_t cid[NGTCP2_MAX_CIDLEN];
    size_t len;
    wt_ep *ep;
} wt_cidmap;

struct weir_rt_wt_listener {
    weir_sock fd;
    bool v6;
    uint32_t mtu;
    gnutls_certificate_credentials_t cred;
    uint8_t static_secret[32];
    wt_ep *sessions[WT_SESSIONS_MAX];
    wt_cidmap cids[WT_SESSIONS_MAX * WT_CIDS_PER_SESSION];
    struct sockaddr_storage local;
    socklen_t local_len;
};

static ngtcp2_tstamp wt_now(void) { return (ngtcp2_tstamp)weir_rt_now_us() * 1000; }

static void wt_rand(uint8_t *dest, size_t destlen, const ngtcp2_rand_ctx *ctx)
{
    (void)ctx;
    gnutls_rnd(GNUTLS_RND_RANDOM, dest, destlen);
}

static void h3_rand(uint8_t *dest, size_t destlen) { gnutls_rnd(GNUTLS_RND_RANDOM, dest, destlen); }

static ngtcp2_conn *get_conn(ngtcp2_crypto_conn_ref *ref) { return ((wt_ep *)ref->user_data)->qc; }

/* QUIC variable-length integers (RFC 9000 16), big-endian with the length in the top bits. */
static size_t wt_varint_write(uint8_t *out, uint64_t v)
{
    size_t n = v < 64 ? 1 : v < 16384 ? 2 : v < 1073741824 ? 4 : 8, i;
    for (i = n; i-- > 0;) {
        out[i] = (uint8_t)v;
        v >>= 8;
    }
    out[0] = (uint8_t)(out[0] | (uint8_t)((n == 1 ? 0u : n == 2 ? 1u : n == 4 ? 2u : 3u) << 6));
    return n;
}

/* The control stream: its type, then one SETTINGS frame. Beyond what nghttp3 would send
 * (no QPACK dynamic table, CONNECT protocol, HTTP/3 datagrams), the WebTransport entries
 * a browser looks for: ENABLE_WEBTRANSPORT (draft02) and WT_MAX_SESSIONS (draft07+). */
static size_t wt_control_stream(uint8_t *out)
{
    static const uint64_t settings[][2] = {
        {0x01, 0}, {0x07, 0}, {0x08, 1}, {0x33, 1}, {0x2b603742, 1}, {0xc671706a, 1},
    };
    uint8_t body[48];
    size_t bl = 0, n = 0, i;
    for (i = 0; i < sizeof settings / sizeof settings[0]; i++) {
        bl += wt_varint_write(body + bl, settings[i][0]);
        bl += wt_varint_write(body + bl, settings[i][1]);
    }
    out[n++] = 0x00; /* stream type: control */
    out[n++] = 0x04; /* frame type: SETTINGS */
    n += wt_varint_write(out + n, bl);
    memcpy(out + n, body, bl);
    return n + bl;
}

static size_t wt_varint_read(const uint8_t *in, size_t len, uint64_t *v)
{
    size_t n, i;
    uint64_t x;
    if (len == 0) return 0;
    n = (size_t)1 << (in[0] >> 6);
    if (n > len) return 0;
    x = in[0] & 0x3fu;
    for (i = 1; i < n; i++) x = (x << 8) | in[i];
    *v = x;
    return n;
}

/* ---- the socket ---- */

static void wt_sendto(wt_ep *ep, const uint8_t *data, size_t len)
{
#ifdef _WIN32
    sendto(ep->t.fd, (const char *)data, (int)len, 0, (struct sockaddr *)&ep->remote, (int)ep->remote_len);
#else
    ssize_t r = sendto(ep->t.fd, data, len, 0, (struct sockaddr *)&ep->remote, ep->remote_len);
    (void)r; /* a lost packet is QUIC's problem */
#endif
}

static void map_cid(wt_listener *l, const ngtcp2_cid *cid, wt_ep *ep)
{
    size_t i;
    for (i = 0; i < WT_SESSIONS_MAX * WT_CIDS_PER_SESSION; i++) {
        if (l->cids[i].ep == NULL) {
            memcpy(l->cids[i].cid, cid->data, cid->datalen);
            l->cids[i].len = cid->datalen;
            l->cids[i].ep = ep;
            return;
        }
    }
}

static void unmap_ep(wt_listener *l, wt_ep *ep)
{
    size_t i;
    for (i = 0; i < WT_SESSIONS_MAX * WT_CIDS_PER_SESSION; i++)
        if (l->cids[i].ep == ep) l->cids[i].ep = NULL;
}

static wt_ep *find_cid(wt_listener *l, const uint8_t *cid, size_t len)
{
    size_t i;
    for (i = 0; i < WT_SESSIONS_MAX * WT_CIDS_PER_SESSION; i++)
        if (l->cids[i].ep && l->cids[i].len == len && memcmp(l->cids[i].cid, cid, len) == 0) return l->cids[i].ep;
    return NULL;
}

/* ---- HTTP/3 ---- */

/* The CONNECT request and its 200 carry no body, but the stream must stay open for as
 * long as the session: the reader never has data and never ends. */
static nghttp3_ssize wt_no_body(nghttp3_conn *conn, int64_t stream_id, nghttp3_vec *vec, size_t veccnt,
                                uint32_t *pflags, void *user_data, void *stream_user_data)
{
    (void)conn, (void)stream_id, (void)vec, (void)veccnt, (void)pflags, (void)user_data, (void)stream_user_data;
    return NGHTTP3_ERR_WOULDBLOCK;
}

static const nghttp3_data_reader wt_no_body_reader = {wt_no_body};

static int h3_acked_stream_data(nghttp3_conn *conn, int64_t stream_id, uint64_t datalen, void *user_data,
                                void *stream_user_data)
{
    (void)conn, (void)stream_id, (void)datalen, (void)user_data, (void)stream_user_data;
    return 0;
}

static int h3_stream_close(nghttp3_conn *conn, int64_t stream_id, uint64_t app_error_code, void *user_data,
                           void *stream_user_data)
{
    wt_ep *ep = (wt_ep *)user_data;
    (void)conn, (void)app_error_code, (void)stream_user_data;
    if (stream_id == ep->session_stream) ep->t.failed = true; /* the session ends with its stream */
    return 0;
}

static void consume(wt_ep *ep, int64_t stream_id, size_t n)
{
    ngtcp2_conn_extend_max_stream_offset(ep->qc, stream_id, n);
    ngtcp2_conn_extend_max_offset(ep->qc, n);
}

static int h3_recv_data(nghttp3_conn *conn, int64_t stream_id, const uint8_t *data, size_t datalen, void *user_data,
                        void *stream_user_data)
{
    (void)conn, (void)data, (void)stream_user_data;
    consume((wt_ep *)user_data, stream_id, datalen); /* capsules are read and ignored */
    return 0;
}

static int h3_deferred_consume(nghttp3_conn *conn, int64_t stream_id, size_t consumed, void *user_data,
                               void *stream_user_data)
{
    (void)conn, (void)stream_user_data;
    consume((wt_ep *)user_data, stream_id, consumed);
    return 0;
}

static int h3_begin_headers(nghttp3_conn *conn, int64_t stream_id, void *user_data, void *stream_user_data)
{
    wt_ep *ep = (wt_ep *)user_data;
    (void)conn, (void)stream_id, (void)stream_user_data;
    ep->is_connect = false;
    ep->status[0] = 0;
    return 0;
}

static bool nv_is(nghttp3_rcbuf *buf, const char *s)
{
    nghttp3_vec v = nghttp3_rcbuf_get_buf(buf);
    return v.len == strlen(s) && memcmp(v.base, s, v.len) == 0;
}

static int h3_recv_header(nghttp3_conn *conn, int64_t stream_id, int32_t token, nghttp3_rcbuf *name,
                          nghttp3_rcbuf *value, uint8_t flags, void *user_data, void *stream_user_data)
{
    wt_ep *ep = (wt_ep *)user_data;
    nghttp3_vec v = nghttp3_rcbuf_get_buf(value);
    (void)conn, (void)stream_id, (void)token, (void)flags, (void)stream_user_data;
    if (ep->client) {
        if (nv_is(name, ":status") && v.len < sizeof ep->status) {
            memcpy(ep->status, v.base, v.len);
            ep->status[v.len] = 0;
        }
        return 0;
    }
    if (nv_is(name, ":method")) ep->is_connect = nv_is(value, "CONNECT");
    else if (nv_is(name, ":protocol") && !nv_is(value, "webtransport")) ep->is_connect = false;
    return 0;
}

static int h3_end_headers(nghttp3_conn *conn, int64_t stream_id, int fin, void *user_data, void *stream_user_data)
{
    wt_ep *ep = (wt_ep *)user_data;
    static const nghttp3_nv ok[] = {
        {(uint8_t *)":status", (uint8_t *)"200", 7, 3, NGHTTP3_NV_FLAG_NONE},
        {(uint8_t *)"sec-webtransport-http3-draft", (uint8_t *)"draft02", 28, 7, NGHTTP3_NV_FLAG_NONE},
    };
    static const nghttp3_nv not_found[] = {{(uint8_t *)":status", (uint8_t *)"404", 7, 3, NGHTTP3_NV_FLAG_NONE}};
    (void)fin, (void)stream_user_data;
    if (ep->client) {
        if (stream_id == ep->session_stream && strcmp(ep->status, "200") == 0) ep->session_open = true;
        else ep->t.failed = true;
        return 0;
    }
    if (ep->is_connect && !ep->session_open) {
        if (nghttp3_conn_submit_response(conn, stream_id, ok, 2, &wt_no_body_reader) != 0)
            return NGHTTP3_ERR_CALLBACK_FAILURE;
        ep->session_stream = stream_id;
        ep->session_open = true;
        return 0;
    }
    nghttp3_conn_submit_response(conn, stream_id, not_found, 1, NULL);
    return 0;
}

static int h3_stop_sending(nghttp3_conn *conn, int64_t stream_id, uint64_t app_error_code, void *user_data,
                           void *stream_user_data)
{
    (void)conn, (void)stream_user_data;
    ngtcp2_conn_shutdown_stream_read(((wt_ep *)user_data)->qc, 0, stream_id, app_error_code);
    return 0;
}

static int h3_reset_stream(nghttp3_conn *conn, int64_t stream_id, uint64_t app_error_code, void *user_data,
                           void *stream_user_data)
{
    (void)conn, (void)stream_user_data;
    ngtcp2_conn_shutdown_stream_write(((wt_ep *)user_data)->qc, 0, stream_id, app_error_code);
    return 0;
}

/* Once 1-RTT keys exist: the control and QPACK streams, and for a client the CONNECT. */
static int h3_setup(wt_ep *ep)
{
    nghttp3_callbacks cb;
    nghttp3_settings st;
    int64_t qenc, qdec;
    memset(&cb, 0, sizeof cb);
    cb.acked_stream_data = h3_acked_stream_data;
    cb.stream_close = h3_stream_close;
    cb.recv_data = h3_recv_data;
    cb.deferred_consume = h3_deferred_consume;
    cb.begin_headers = h3_begin_headers;
    cb.recv_header = h3_recv_header;
    cb.end_headers = h3_end_headers;
    cb.stop_sending = h3_stop_sending;
    cb.reset_stream = h3_reset_stream;
    cb.rand = h3_rand;
    nghttp3_settings_default(&st);
    st.enable_connect_protocol = 1;
    st.h3_datagram = 1;
    if (ep->client ? nghttp3_conn_client_new(&ep->h3, &cb, &st, NULL, ep)
                   : nghttp3_conn_server_new(&ep->h3, &cb, &st, NULL, ep))
        return -1;
    if (ngtcp2_conn_open_uni_stream(ep->qc, &ep->ctrl_stream, NULL) != 0) return -1;
    ep->ctrl_len = wt_control_stream(ep->ctrl_buf);
    if (ngtcp2_conn_open_uni_stream(ep->qc, &qenc, NULL) != 0) return -1;
    if (ngtcp2_conn_open_uni_stream(ep->qc, &qdec, NULL) != 0) return -1;
    if (nghttp3_conn_bind_qpack_streams(ep->h3, qenc, qdec) != 0) return -1;
    ep->h3_ready = true;
    if (ep->client) {
        nghttp3_nv nv[5] = {
            {(uint8_t *)":method", (uint8_t *)"CONNECT", 7, 7, NGHTTP3_NV_FLAG_NONE},
            {(uint8_t *)":protocol", (uint8_t *)"webtransport", 9, 12, NGHTTP3_NV_FLAG_NONE},
            {(uint8_t *)":scheme", (uint8_t *)"https", 7, 5, NGHTTP3_NV_FLAG_NONE},
            {(uint8_t *)":authority", NULL, 10, 0, NGHTTP3_NV_FLAG_NONE},
            {(uint8_t *)":path", NULL, 5, 0, NGHTTP3_NV_FLAG_NONE},
        };
        nv[3].value = (uint8_t *)ep->host;
        nv[3].valuelen = strlen(ep->host);
        nv[4].value = (uint8_t *)ep->wpath;
        nv[4].valuelen = strlen(ep->wpath);
        if (ngtcp2_conn_open_bidi_stream(ep->qc, &ep->session_stream, NULL) != 0) return -1;
        if (nghttp3_conn_submit_request(ep->h3, ep->session_stream, nv, 5, &wt_no_body_reader, NULL) != 0) return -1;
    }
    return 0;
}

/* ---- QUIC ---- */

static int q_recv_stream_data(ngtcp2_conn *conn, uint32_t flags, int64_t stream_id, uint64_t offset,
                              const uint8_t *data, size_t datalen, void *user_data, void *stream_user_data)
{
    wt_ep *ep = (wt_ep *)user_data;
    nghttp3_ssize n;
    (void)conn, (void)offset, (void)stream_user_data;
    if (!ep->h3) return 0;
    n = nghttp3_conn_read_stream(ep->h3, stream_id, data, datalen, (flags & NGTCP2_STREAM_DATA_FLAG_FIN) != 0);
    if (n < 0) return NGTCP2_ERR_CALLBACK_FAILURE;
    consume(ep, stream_id, (size_t)n);
    return 0;
}

static int q_acked_stream_data_offset(ngtcp2_conn *conn, int64_t stream_id, uint64_t offset, uint64_t datalen,
                                      void *user_data, void *stream_user_data)
{
    wt_ep *ep = (wt_ep *)user_data;
    (void)conn, (void)offset, (void)stream_user_data;
    if (stream_id == ep->ctrl_stream) return 0; /* ours, not nghttp3's */
    if (ep->h3 && nghttp3_conn_add_ack_offset(ep->h3, stream_id, datalen) != 0) return NGTCP2_ERR_CALLBACK_FAILURE;
    return 0;
}

static int q_stream_close(ngtcp2_conn *conn, uint32_t flags, int64_t stream_id, uint64_t app_error_code,
                          void *user_data, void *stream_user_data)
{
    wt_ep *ep = (wt_ep *)user_data;
    (void)conn, (void)flags, (void)stream_user_data;
    if (ep->h3) nghttp3_conn_close_stream(ep->h3, stream_id, app_error_code);
    return 0;
}

static int q_stream_reset(ngtcp2_conn *conn, int64_t stream_id, uint64_t final_size, uint64_t app_error_code,
                          void *user_data, void *stream_user_data)
{
    wt_ep *ep = (wt_ep *)user_data;
    (void)conn, (void)final_size, (void)app_error_code, (void)stream_user_data;
    if (ep->h3) nghttp3_conn_shutdown_stream_read(ep->h3, stream_id);
    return 0;
}

static int q_get_new_connection_id(ngtcp2_conn *conn, ngtcp2_cid *cid, uint8_t *token, size_t cidlen, void *user_data)
{
    wt_ep *ep = (wt_ep *)user_data;
    (void)conn;
    gnutls_rnd(GNUTLS_RND_RANDOM, cid->data, cidlen);
    cid->datalen = cidlen;
    if (ngtcp2_crypto_generate_stateless_reset_token(token, ep->static_secret, sizeof ep->static_secret, cid) != 0)
        return NGTCP2_ERR_CALLBACK_FAILURE;
    if (ep->owner) map_cid(ep->owner, cid, ep);
    return 0;
}

static int q_remove_connection_id(ngtcp2_conn *conn, const ngtcp2_cid *cid, void *user_data)
{
    wt_ep *ep = (wt_ep *)user_data;
    size_t i;
    (void)conn;
    if (!ep->owner) return 0;
    for (i = 0; i < WT_SESSIONS_MAX * WT_CIDS_PER_SESSION; i++)
        if (ep->owner->cids[i].ep == ep && ep->owner->cids[i].len == cid->datalen &&
            memcmp(ep->owner->cids[i].cid, cid->data, cid->datalen) == 0)
            ep->owner->cids[i].ep = NULL;
    return 0;
}

static int q_recv_rx_key(ngtcp2_conn *conn, ngtcp2_encryption_level level, void *user_data)
{
    wt_ep *ep = (wt_ep *)user_data;
    (void)conn;
    if (level != NGTCP2_ENCRYPTION_LEVEL_1RTT || ep->h3_ready) return 0;
    return h3_setup(ep) == 0 ? 0 : NGTCP2_ERR_CALLBACK_FAILURE;
}

/* An HTTP/3 datagram: the session's quarter stream id, then the application's bytes. */
static int q_recv_datagram(ngtcp2_conn *conn, uint32_t flags, const uint8_t *data, size_t datalen, void *user_data)
{
    wt_ep *ep = (wt_ep *)user_data;
    uint64_t qid;
    size_t n;
    uint32_t slot;
    (void)conn, (void)flags;
    if ((n = wt_varint_read(data, datalen, &qid)) == 0) return 0;
    if (ep->session_stream < 0 || qid != (uint64_t)ep->session_stream / 4) return 0;
    if (datalen - n > WT_MTU_MAX || ep->dq_count == WT_DGRAM_QUEUE) return 0; /* dropped, as datagrams may be */
    slot = (ep->dq_head + ep->dq_count) % WT_DGRAM_QUEUE;
    memcpy(ep->dq[slot], data + n, datalen - n);
    ep->dq_len[slot] = datalen - n;
    ep->dq_count++;
    return 0;
}

static void q_fill_callbacks(ngtcp2_callbacks *cb, bool client)
{
    memset(cb, 0, sizeof *cb);
    if (client) {
        cb->client_initial = ngtcp2_crypto_client_initial_cb;
        cb->recv_retry = ngtcp2_crypto_recv_retry_cb;
    } else {
        cb->recv_client_initial = ngtcp2_crypto_recv_client_initial_cb;
    }
    cb->recv_crypto_data = ngtcp2_crypto_recv_crypto_data_cb;
    cb->encrypt = ngtcp2_crypto_encrypt_cb;
    cb->decrypt = ngtcp2_crypto_decrypt_cb;
    cb->hp_mask = ngtcp2_crypto_hp_mask_cb;
    cb->update_key = ngtcp2_crypto_update_key_cb;
    cb->delete_crypto_aead_ctx = ngtcp2_crypto_delete_crypto_aead_ctx_cb;
    cb->delete_crypto_cipher_ctx = ngtcp2_crypto_delete_crypto_cipher_ctx_cb;
    cb->get_path_challenge_data = ngtcp2_crypto_get_path_challenge_data_cb;
    cb->version_negotiation = ngtcp2_crypto_version_negotiation_cb;
    cb->recv_stream_data = q_recv_stream_data;
    cb->acked_stream_data_offset = q_acked_stream_data_offset;
    cb->stream_close = q_stream_close;
    cb->stream_reset = q_stream_reset;
    cb->rand = wt_rand;
    cb->get_new_connection_id = q_get_new_connection_id;
    cb->remove_connection_id = q_remove_connection_id;
    cb->recv_rx_key = q_recv_rx_key;
    cb->recv_datagram = q_recv_datagram;
}

static void q_fill_params(ngtcp2_transport_params *p)
{
    ngtcp2_transport_params_default(p);
    p->initial_max_stream_data_bidi_local = 256 * 1024;
    p->initial_max_stream_data_bidi_remote = 256 * 1024;
    p->initial_max_stream_data_uni = 256 * 1024;
    p->initial_max_data = 1024 * 1024;
    p->initial_max_streams_bidi = 8;
    p->initial_max_streams_uni = 8;
    p->max_idle_timeout = 30 * NGTCP2_SECONDS;
    p->max_udp_payload_size = WT_PKT_MAX;
    p->max_datagram_frame_size = 65535;
    p->active_connection_id_limit = WT_CIDS_PER_SESSION;
}

/* Sends what QUIC and HTTP/3 have to say: handshake, control streams, acks.
 * ngtcp2_conn_update_pkt_tx_time is deliberately never called: it is what arms ngtcp2's
 * pacer, which would hold a datagram back for microseconds that this contract has no
 * timer to come back for, and the core paces already. Without it, packets go whenever
 * the congestion window allows (ngtcp2 1.25: tx.pacing.next_ts stays unset). */
static void wt_write(wt_ep *ep, ngtcp2_tstamp now)
{
    uint8_t buf[WT_PKT_MAX];
    ngtcp2_pkt_info pi;
    for (;;) {
        int64_t sid = -1;
        int fin = 0;
        nghttp3_vec vec[8];
        nghttp3_ssize cnt = 0;
        ngtcp2_ssize n, written = 0;
        uint32_t flags = NGTCP2_WRITE_STREAM_FLAG_MORE;
        bool ours = ep->h3 && ep->ctrl_sent < ep->ctrl_len;
        if (ours) {
            sid = ep->ctrl_stream;
            vec[0].base = ep->ctrl_buf + ep->ctrl_sent;
            vec[0].len = ep->ctrl_len - ep->ctrl_sent;
            cnt = 1;
        } else if (ep->h3) {
            cnt = nghttp3_conn_writev_stream(ep->h3, &sid, &fin, vec, 8);
            if (cnt < 0) {
                ep->t.failed = true;
                return;
            }
        }
        if (fin) flags |= NGTCP2_WRITE_STREAM_FLAG_FIN;
        n = ngtcp2_conn_writev_stream(ep->qc, &ep->path, &pi, buf, sizeof buf, &written, flags, sid,
                                      (const ngtcp2_vec *)vec, (size_t)cnt, now);
        if (written > 0) {
            if (ours) ep->ctrl_sent += (size_t)written;
            else if (nghttp3_conn_add_write_offset(ep->h3, sid, (size_t)written) != 0) {
                ep->t.failed = true;
                return;
            }
        }
        if (n == NGTCP2_ERR_WRITE_MORE) continue;
        if (n == NGTCP2_ERR_STREAM_DATA_BLOCKED) {
            if (ours) break; /* the peer's window for it opens with an ack; try then */
            nghttp3_conn_block_stream(ep->h3, sid);
            continue;
        }
        if (n == NGTCP2_ERR_STREAM_SHUT_WR) {
            nghttp3_conn_shutdown_stream_write(ep->h3, sid);
            continue;
        }
        if (n < 0) {
            ep->t.failed = true;
            return;
        }
        if (n == 0) break; /* nothing more now, or congestion limited */
        wt_sendto(ep, buf, (size_t)n);
    }
}

/* Queued datagrams, one per packet, as far as the pacer and the window allow now. */
static void wt_flush(wt_ep *ep, ngtcp2_tstamp now)
{
    uint8_t buf[WT_PKT_MAX], prefix[8];
    ngtcp2_vec v[2];
    ngtcp2_pkt_info pi;
    while (ep->sq_count > 0 && ep->session_open && !ep->t.failed) {
        int accepted = 0;
        ngtcp2_ssize n;
        v[0].base = prefix;
        v[0].len = wt_varint_write(prefix, (uint64_t)ep->session_stream / 4);
        v[1].base = ep->sq[ep->sq_head];
        v[1].len = ep->sq_len[ep->sq_head];
        n = ngtcp2_conn_writev_datagram(ep->qc, &ep->path, &pi, buf, sizeof buf, &accepted, 0, 0, v, 2, now);
        if (n < 0) {
            ep->t.failed = true;
            return;
        }
        if (n > 0) wt_sendto(ep, buf, (size_t)n);
        if (!accepted) return; /* window-limited: it waits for the ack that opens it */
        ep->sq_head = (ep->sq_head + 1) % WT_DGRAM_QUEUE;
        ep->sq_count--;
    }
}

static void wt_feed(wt_ep *ep, const uint8_t *pkt, size_t len, const struct sockaddr *from, socklen_t from_len,
                    ngtcp2_tstamp now)
{
    ngtcp2_pkt_info pi;
    ngtcp2_path path;
    int rc;
    if (ep->t.failed) return;
    memset(&pi, 0, sizeof pi);
    path.local.addr = (ngtcp2_sockaddr *)&ep->local;
    path.local.addrlen = ep->local_len;
    path.remote.addr = (ngtcp2_sockaddr *)from;
    path.remote.addrlen = from_len;
    path.user_data = NULL;
    rc = ngtcp2_conn_read_pkt(ep->qc, &path, &pi, pkt, len, now);
    if (rc == 0) return;
    if (rc != NGTCP2_ERR_DRAINING && rc != NGTCP2_ERR_CLOSING && rc != NGTCP2_ERR_DROP_CONN) {
        uint8_t buf[WT_PKT_MAX];
        ngtcp2_ccerr err;
        ngtcp2_ssize n;
        ngtcp2_ccerr_set_liberr(&err, rc, NULL, 0);
        n = ngtcp2_conn_write_connection_close(ep->qc, &ep->path, &pi, buf, sizeof buf, &err, now);
        if (n > 0) wt_sendto(ep, buf, (size_t)n);
    }
    ep->t.failed = true;
}

static void wt_tick(wt_ep *ep, ngtcp2_tstamp now)
{
    if (ep->t.failed) return;
    if (ngtcp2_conn_get_expiry2(ep->qc) <= now && ngtcp2_conn_handle_expiry(ep->qc, now) != 0) {
        ep->t.failed = true;
        return;
    }
    wt_write(ep, now);
    if (ep->session_open && ngtcp2_conn_get_remote_transport_params(ep->qc)->max_datagram_frame_size == 0)
        ep->t.failed = true; /* the peer takes no datagrams: nothing to carry ours */
    wt_flush(ep, now);
}

static void listener_pump(wt_listener *l);

/* Everything waiting on the socket, then the timers. */
static void wt_poll(wt_ep *ep, ngtcp2_tstamp now)
{
    uint8_t pkt[WT_PKT_MAX];
    struct sockaddr_storage from;
    weir_socklen fl;
    if (ep->owner) {
        listener_pump(ep->owner);
        return;
    }
    for (;;) {
#ifdef _WIN32
        int r;
        fl = sizeof from;
        r = recvfrom(ep->t.fd, (char *)pkt, (int)sizeof pkt, 0, (struct sockaddr *)&from, &fl);
#else
        ssize_t r;
        fl = sizeof from;
        r = recvfrom(ep->t.fd, pkt, sizeof pkt, 0, (struct sockaddr *)&from, &fl);
#endif
        if (r <= 0) break;
        wt_feed(ep, pkt, (size_t)r, (struct sockaddr *)&from, (socklen_t)fl, now);
    }
    wt_tick(ep, now);
}

/* ---- the transport contract ---- */

static int wt_send_impl(weir_rt *t, const void *data, size_t len, const uint8_t *addr, size_t addr_len, uint32_t ecn)
{
    wt_ep *ep = (wt_ep *)t;
    uint32_t slot;
    (void)addr, (void)addr_len, (void)ecn;
    if (t->failed || !ep->session_open || len == 0 || len > t->mtu) return -1;
    if (ep->sq_count == WT_DGRAM_QUEUE) return -1; /* would block */
    slot = (ep->sq_head + ep->sq_count) % WT_DGRAM_QUEUE;
    memcpy(ep->sq[slot], data, len);
    ep->sq_len[slot] = len;
    ep->sq_count++;
    wt_tick(ep, wt_now()); /* acks and timers, then the queue */
    return t->failed ? -1 : 0;
}

static int wt_recv_impl(weir_rt *t, void *buf, size_t cap, uint8_t *addr, size_t *addr_len, uint32_t *ecn)
{
    wt_ep *ep = (wt_ep *)t;
    size_t n;
    if (ecn) *ecn = WEIR_ECN_NONE;
    if (t->failed) return -1;
    wt_poll(ep, wt_now());
    if (ep->dq_count == 0) return t->failed ? -1 : 0;
    n = ep->dq_len[ep->dq_head];
    if (n > cap) n = cap;
    memcpy(buf, ep->dq[ep->dq_head], n);
    ep->dq_head = (ep->dq_head + 1) % WT_DGRAM_QUEUE;
    ep->dq_count--;
    if (addr && addr_len) *addr_len = weir_rt_from_sockaddr((struct sockaddr *)&ep->remote, addr, WEIR_ADDR_MAX);
    return (int)n;
}

/* Tears the session down; the weir_rt itself is freed by the caller (weir_rt_close or the listener). */
static void wt_close_impl(weir_rt *t)
{
    wt_ep *ep = (wt_ep *)t;
    if (ep->qc && !t->failed) {
        uint8_t buf[WT_PKT_MAX];
        ngtcp2_ccerr err;
        ngtcp2_pkt_info pi;
        ngtcp2_ssize n;
        ngtcp2_ccerr_default(&err);
        n = ngtcp2_conn_write_connection_close(ep->qc, &ep->path, &pi, buf, sizeof buf, &err, wt_now());
        if (n > 0) wt_sendto(ep, buf, (size_t)n);
    }
    if (ep->owner) {
        size_t i;
        unmap_ep(ep->owner, ep);
        for (i = 0; i < WT_SESSIONS_MAX; i++)
            if (ep->owner->sessions[i] == ep) ep->owner->sessions[i] = NULL;
    }
    if (ep->h3) nghttp3_conn_del(ep->h3);
    if (ep->qc) ngtcp2_conn_del(ep->qc);
    if (ep->tls) gnutls_deinit(ep->tls);
    if (ep->cred) gnutls_certificate_free_credentials(ep->cred);
    if (ep->client && t->fd != WEIR_BAD_SOCK) weir_sock_close(t->fd);
    ep->h3 = NULL;
    ep->qc = NULL;
    ep->tls = NULL;
    ep->cred = NULL;
    ep->owner = NULL;
    t->fd = WEIR_BAD_SOCK;
}

static const weir_rt_ops wt_ops = {wt_send_impl, wt_recv_impl, NULL, NULL, wt_close_impl};

static int ep_tls_init(wt_ep *ep, gnutls_certificate_credentials_t cred)
{
    static const gnutls_datum_t alpn = {(unsigned char *)"h3", 2};
    unsigned int flags = GNUTLS_ENABLE_EARLY_DATA | GNUTLS_NO_END_OF_EARLY_DATA;
    flags |= ep->client ? GNUTLS_CLIENT : GNUTLS_SERVER;
    if (gnutls_init(&ep->tls, flags) != 0) return -1;
    if ((ep->client ? ngtcp2_crypto_gnutls_configure_client_session(ep->tls)
                    : ngtcp2_crypto_gnutls_configure_server_session(ep->tls)) != 0)
        return -1;
    if (gnutls_priority_set_direct(ep->tls, WT_PRIORITY, NULL) != 0) return -1;
    gnutls_session_set_ptr(ep->tls, &ep->ref);
    if (gnutls_credentials_set(ep->tls, GNUTLS_CRD_CERTIFICATE, cred) != 0) return -1;
    if (gnutls_alpn_set_protocols(ep->tls, &alpn, 1, GNUTLS_ALPN_MANDATORY) != 0) return -1;
    return 0;
}

static wt_ep *ep_new(bool client, uint32_t mtu)
{
    wt_ep *ep = (wt_ep *)calloc(1, sizeof *ep);
    if (!ep) return NULL;
    ep->t.ops = &wt_ops;
    ep->t.fd = WEIR_BAD_SOCK;
    ep->t.mtu = mtu == 0 || mtu > WT_MTU_MAX ? WT_MTU_MAX : mtu;
    ep->client = client;
    ep->session_stream = -1;
    ep->ctrl_stream = -1;
    ep->ref.get_conn = get_conn;
    ep->ref.user_data = ep;
    return ep;
}

static void ep_set_path(wt_ep *ep)
{
    ep->path.local.addr = (ngtcp2_sockaddr *)&ep->local;
    ep->path.local.addrlen = ep->local_len;
    ep->path.remote.addr = (ngtcp2_sockaddr *)&ep->remote;
    ep->path.remote.addrlen = ep->remote_len;
}

/* ---- the client ---- */

static int client_verify(gnutls_session_t session)
{
    ngtcp2_crypto_conn_ref *ref = (ngtcp2_crypto_conn_ref *)gnutls_session_get_ptr(session);
    wt_ep *ep = (wt_ep *)ref->user_data;
    const gnutls_datum_t *certs;
    unsigned int n = 0;
    uint8_t hash[32];
    size_t hl = sizeof hash;
    if (!ep->verify_hash) return 0; /* the application accepts any certificate (development) */
    certs = gnutls_certificate_get_peers(session, &n);
    if (!certs || n == 0) return GNUTLS_E_CERTIFICATE_ERROR;
    if (gnutls_fingerprint(GNUTLS_DIG_SHA256, &certs[0], hash, &hl) != 0 || hl != 32) return GNUTLS_E_CERTIFICATE_ERROR;
    return memcmp(hash, ep->cert_hash, 32) == 0 ? 0 : GNUTLS_E_CERTIFICATE_ERROR;
}

weir_rt *weir_rt_wt_connect(const uint8_t *addr, size_t addr_len, const char *host, const char *path,
                            const uint8_t *cert_sha256, uint32_t mtu)
{
    wt_ep *ep;
    struct sockaddr_storage ss;
    size_t sl;
    bool v6 = addr_len == WEIR_RT_ADDR_V6;
    ngtcp2_callbacks cb;
    ngtcp2_settings st;
    ngtcp2_transport_params tp;
    ngtcp2_cid dcid, scid;
    if (!addr || !host || !path || strlen(host) >= 256 || strlen(path) >= 256) return NULL;
    if (weir_rt_platform_init() != 0) return NULL;
    sl = weir_rt_to_sockaddr(addr, addr_len, v6, &ss);
    if (sl == 0) return NULL;
    ep = ep_new(true, mtu);
    if (!ep) return NULL;
    strcpy(ep->host, host);
    strcpy(ep->wpath, path);
    if (cert_sha256) {
        memcpy(ep->cert_hash, cert_sha256, 32);
        ep->verify_hash = true;
    }
    ep->t.fd = socket(v6 ? AF_INET6 : AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (ep->t.fd == WEIR_BAD_SOCK || !weir_rt_set_nonblocking(ep->t.fd)) goto fail;
    memcpy(&ep->remote, &ss, sl);
    ep->remote_len = (socklen_t)sl;
    if (connect(ep->t.fd, (struct sockaddr *)&ss, (weir_socklen)sl) != 0) goto fail; /* fixes the local address */
    ep->local_len = sizeof ep->local;
    if (getsockname(ep->t.fd, (struct sockaddr *)&ep->local, &ep->local_len) != 0) goto fail;
    ep_set_path(ep);
    if (gnutls_certificate_allocate_credentials(&ep->cred) != 0) goto fail;
    gnutls_certificate_set_verify_function(ep->cred, client_verify);
    if (ep_tls_init(ep, ep->cred) != 0) goto fail;
    gnutls_server_name_set(ep->tls, GNUTLS_NAME_DNS, host, strlen(host));
    gnutls_rnd(GNUTLS_RND_RANDOM, ep->static_secret, sizeof ep->static_secret);
    q_fill_callbacks(&cb, true);
    ngtcp2_settings_default(&st);
    st.initial_ts = wt_now();
    st.max_tx_udp_payload_size = WT_PKT_MAX;
    q_fill_params(&tp);
    dcid.datalen = 18;
    gnutls_rnd(GNUTLS_RND_RANDOM, dcid.data, dcid.datalen);
    scid.datalen = WT_CIDLEN;
    gnutls_rnd(GNUTLS_RND_RANDOM, scid.data, scid.datalen);
    if (ngtcp2_conn_client_new(&ep->qc, &dcid, &scid, &ep->path, NGTCP2_PROTO_VER_V1, &cb, &st, &tp, NULL, ep) != 0)
        goto fail;
    ngtcp2_conn_set_tls_native_handle(ep->qc, ep->tls);
    wt_write(ep, wt_now()); /* the Initial goes out now */
    return &ep->t;
fail:
    wt_close_impl(&ep->t);
    free(ep);
    return NULL;
}

int weir_rt_wt_ready(weir_rt *t)
{
    wt_ep *ep = (wt_ep *)t;
    if (!t || t->failed) return -1;
    if (ep->session_open) return 1;
    wt_poll(ep, wt_now());
    if (t->failed) return -1;
    return ep->session_open ? 1 : 0;
}

/* ---- the server ---- */

weir_rt_wt_listener *weir_rt_wt_listen(const uint8_t *addr, size_t addr_len, const char *cert_pem,
                                       const char *key_pem, uint32_t mtu)
{
    wt_listener *l;
    struct sockaddr_storage ss;
    size_t sl;
    gnutls_datum_t cert, key;
    int zero = 0;
    if (!addr || !cert_pem || !key_pem || weir_rt_platform_init() != 0) return NULL;
    l = (wt_listener *)calloc(1, sizeof *l);
    if (!l) return NULL;
    l->v6 = addr_len == WEIR_RT_ADDR_V6;
    l->mtu = mtu == 0 || mtu > WT_MTU_MAX ? WT_MTU_MAX : mtu;
    l->fd = socket(l->v6 ? AF_INET6 : AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (l->fd == WEIR_BAD_SOCK) goto fail;
    if (l->v6) setsockopt(l->fd, IPPROTO_IPV6, IPV6_V6ONLY, (const char *)&zero, sizeof zero);
    sl = weir_rt_to_sockaddr(addr, addr_len, l->v6, &ss);
    if (sl == 0 || bind(l->fd, (struct sockaddr *)&ss, (weir_socklen)sl) != 0) goto fail;
    if (!weir_rt_set_nonblocking(l->fd)) goto fail;
    l->local_len = sizeof l->local;
    if (getsockname(l->fd, (struct sockaddr *)&l->local, &l->local_len) != 0) goto fail;
    if (gnutls_certificate_allocate_credentials(&l->cred) != 0) goto fail;
    cert.data = (unsigned char *)cert_pem;
    cert.size = (unsigned int)strlen(cert_pem);
    key.data = (unsigned char *)key_pem;
    key.size = (unsigned int)strlen(key_pem);
    if (gnutls_certificate_set_x509_key_mem(l->cred, &cert, &key, GNUTLS_X509_FMT_PEM) < 0) goto fail;
    gnutls_rnd(GNUTLS_RND_RANDOM, l->static_secret, sizeof l->static_secret);
    return l;
fail:
    if (l->cred) gnutls_certificate_free_credentials(l->cred);
    if (l->fd != WEIR_BAD_SOCK) weir_sock_close(l->fd);
    free(l);
    return NULL;
}

static wt_ep *server_new_session(wt_listener *l, const ngtcp2_pkt_hd *hd, const struct sockaddr *from,
                                 socklen_t from_len, ngtcp2_tstamp now)
{
    wt_ep *ep;
    ngtcp2_callbacks cb;
    ngtcp2_settings st;
    ngtcp2_transport_params tp;
    ngtcp2_cid scid;
    size_t i, slot = WT_SESSIONS_MAX;
    for (i = 0; i < WT_SESSIONS_MAX && slot == WT_SESSIONS_MAX; i++)
        if (!l->sessions[i]) slot = i;
    if (slot == WT_SESSIONS_MAX) return NULL;
    ep = ep_new(false, l->mtu);
    if (!ep) return NULL;
    ep->t.fd = l->fd;
    ep->owner = l;
    memcpy(ep->static_secret, l->static_secret, sizeof ep->static_secret);
    memcpy(&ep->local, &l->local, l->local_len);
    ep->local_len = l->local_len;
    memcpy(&ep->remote, from, from_len);
    ep->remote_len = from_len;
    ep_set_path(ep);
    if (ep_tls_init(ep, l->cred) != 0) goto fail;
    q_fill_callbacks(&cb, false);
    ngtcp2_settings_default(&st);
    st.initial_ts = now; /* never later than the Initial that is fed next */
    st.max_tx_udp_payload_size = WT_PKT_MAX;
    q_fill_params(&tp);
    tp.original_dcid = hd->dcid;
    tp.original_dcid_present = 1;
    scid.datalen = WT_CIDLEN;
    gnutls_rnd(GNUTLS_RND_RANDOM, scid.data, scid.datalen);
    if (ngtcp2_crypto_generate_stateless_reset_token(tp.stateless_reset_token, l->static_secret,
                                                     sizeof l->static_secret, &scid) != 0)
        goto fail;
    tp.stateless_reset_token_present = 1;
    if (ngtcp2_conn_server_new(&ep->qc, &hd->scid, &scid, &ep->path, hd->version, &cb, &st, &tp, NULL, ep) != 0)
        goto fail;
    ngtcp2_conn_set_tls_native_handle(ep->qc, ep->tls);
    map_cid(l, &scid, ep);
    map_cid(l, &hd->dcid, ep); /* the client keeps using its chosen id until it sees ours */
    l->sessions[slot] = ep;
    return ep;
fail:
    wt_close_impl(&ep->t);
    free(ep);
    return NULL;
}

/* Reads the shared socket: known connection ids get their packets, Initials start new
 * sessions, everything else is dropped. Then the timers of every session. */
static void listener_pump(wt_listener *l)
{
    uint8_t pkt[WT_PKT_MAX];
    struct sockaddr_storage from;
    weir_socklen fl;
    ngtcp2_tstamp now = wt_now();
    size_t i;
    for (;;) {
        ngtcp2_version_cid vc;
        wt_ep *target;
#ifdef _WIN32
        int r;
        fl = sizeof from;
        r = recvfrom(l->fd, (char *)pkt, (int)sizeof pkt, 0, (struct sockaddr *)&from, &fl);
#else
        ssize_t r;
        fl = sizeof from;
        r = recvfrom(l->fd, pkt, sizeof pkt, 0, (struct sockaddr *)&from, &fl);
#endif
        if (r <= 0) break;
        if (ngtcp2_pkt_decode_version_cid(&vc, pkt, (size_t)r, WT_CIDLEN) != 0) continue;
        target = find_cid(l, vc.dcid, vc.dcidlen);
        if (!target) {
            ngtcp2_pkt_hd hd;
            if (ngtcp2_accept(&hd, pkt, (size_t)r) != 0) continue; /* not an Initial to start from */
            target = server_new_session(l, &hd, (struct sockaddr *)&from, (socklen_t)fl, now);
            if (!target) continue;
        }
        wt_feed(target, pkt, (size_t)r, (struct sockaddr *)&from, (socklen_t)fl, now);
    }
    for (i = 0; i < WT_SESSIONS_MAX; i++) {
        wt_ep *ep = l->sessions[i];
        if (!ep) continue;
        wt_tick(ep, now);
        if (ep->t.failed && !ep->handed_out) { /* died before anyone took it */
            wt_close_impl(&ep->t);
            free(ep);
        }
    }
}

weir_rt *weir_rt_wt_accept(weir_rt_wt_listener *l)
{
    size_t i;
    if (!l) return NULL;
    listener_pump(l);
    for (i = 0; i < WT_SESSIONS_MAX; i++) {
        wt_ep *ep = l->sessions[i];
        if (ep && ep->session_open && !ep->handed_out) {
            ep->handed_out = true;
            return &ep->t;
        }
    }
    return NULL;
}

int weir_rt_wt_listener_fd(const weir_rt_wt_listener *l) { return l ? (int)l->fd : -1; }

size_t weir_rt_wt_listener_addr(const weir_rt_wt_listener *l, uint8_t *addr, size_t cap)
{
    return l ? weir_rt_from_sockaddr((const struct sockaddr *)&l->local, addr, cap) : 0;
}

void weir_rt_wt_listener_close(weir_rt_wt_listener *l)
{
    size_t i;
    if (!l) return;
    for (i = 0; i < WT_SESSIONS_MAX; i++) {
        wt_ep *ep = l->sessions[i];
        if (!ep) continue;
        if (ep->handed_out) { /* the application still holds it: it loses its socket now */
            ep->owner = NULL;
            ep->t.failed = true;
            ep->t.fd = WEIR_BAD_SOCK;
        } else {
            wt_close_impl(&ep->t);
            free(ep);
        }
    }
    gnutls_certificate_free_credentials(l->cred);
    weir_sock_close(l->fd);
    free(l);
}

/* A self-signed certificate for development: the client pins its SHA-256. */
int weir_rt_wt_selfsigned(const char *cn, char *cert_pem, size_t cert_cap, char *key_pem, size_t key_cap,
                          uint8_t *sha256)
{
    gnutls_x509_privkey_t key = NULL;
    gnutls_x509_crt_t crt = NULL;
    gnutls_datum_t der = {NULL, 0};
    size_t n;
    int rc = -1;
    uint8_t serial[8];
    time_t now = (time_t)weir_rt_wall_s();
    if (!cn || !cert_pem || !key_pem) return -1;
    if (gnutls_x509_privkey_init(&key) != 0) return -1;
    if (gnutls_x509_crt_init(&crt) != 0) goto done;
    if (gnutls_x509_privkey_generate(key, GNUTLS_PK_ECDSA, GNUTLS_CURVE_TO_BITS(GNUTLS_ECC_CURVE_SECP256R1), 0) != 0)
        goto done;
    if (gnutls_x509_crt_set_version(crt, 3) != 0 || gnutls_x509_crt_set_key(crt, key) != 0) goto done;
    if (gnutls_x509_crt_set_dn_by_oid(crt, GNUTLS_OID_X520_COMMON_NAME, 0, cn, (unsigned int)strlen(cn)) != 0) goto done;
    if (gnutls_x509_crt_set_subject_alt_name(crt, GNUTLS_SAN_DNSNAME, cn, (unsigned int)strlen(cn), GNUTLS_FSAN_SET) != 0)
        goto done;
    gnutls_rnd(GNUTLS_RND_RANDOM, serial, sizeof serial);
    serial[0] &= 0x7f;
    if (gnutls_x509_crt_set_serial(crt, serial, sizeof serial) != 0) goto done;
    if (gnutls_x509_crt_set_activation_time(crt, now - 3600) != 0) goto done;
    if (gnutls_x509_crt_set_expiration_time(crt, now + 13 * 24 * 3600) != 0) goto done; /* browsers cap at 14 days */
    if (gnutls_x509_crt_sign2(crt, crt, key, GNUTLS_DIG_SHA256, 0) != 0) goto done;
    n = cert_cap;
    if (gnutls_x509_crt_export(crt, GNUTLS_X509_FMT_PEM, cert_pem, &n) != 0) goto done;
    n = key_cap;
    if (gnutls_x509_privkey_export(key, GNUTLS_X509_FMT_PEM, key_pem, &n) != 0) goto done;
    if (sha256) {
        size_t hl = 32;
        if (gnutls_x509_crt_export2(crt, GNUTLS_X509_FMT_DER, &der) != 0) goto done;
        if (gnutls_fingerprint(GNUTLS_DIG_SHA256, &der, sha256, &hl) != 0) goto done;
    }
    rc = 0;
done:
    gnutls_free(der.data);
    if (crt) gnutls_x509_crt_deinit(crt);
    if (key) gnutls_x509_privkey_deinit(key);
    return rc;
}

#else /* without ngtcp2 / nghttp3 / GnuTLS there is no WebTransport */

weir_rt *weir_rt_wt_connect(const uint8_t *addr, size_t addr_len, const char *host, const char *path,
                            const uint8_t *cert_sha256, uint32_t mtu)
{
    (void)addr, (void)addr_len, (void)host, (void)path, (void)cert_sha256, (void)mtu;
    return NULL;
}
int weir_rt_wt_ready(weir_rt *t)
{
    (void)t;
    return -1;
}
weir_rt_wt_listener *weir_rt_wt_listen(const uint8_t *addr, size_t addr_len, const char *cert_pem,
                                       const char *key_pem, uint32_t mtu)
{
    (void)addr, (void)addr_len, (void)cert_pem, (void)key_pem, (void)mtu;
    return NULL;
}
weir_rt *weir_rt_wt_accept(weir_rt_wt_listener *l)
{
    (void)l;
    return NULL;
}
int weir_rt_wt_listener_fd(const weir_rt_wt_listener *l)
{
    (void)l;
    return -1;
}
size_t weir_rt_wt_listener_addr(const weir_rt_wt_listener *l, uint8_t *addr, size_t cap)
{
    (void)l, (void)addr, (void)cap;
    return 0;
}
void weir_rt_wt_listener_close(weir_rt_wt_listener *l) { (void)l; }
int weir_rt_wt_selfsigned(const char *cn, char *cert_pem, size_t cert_cap, char *key_pem, size_t key_cap,
                          uint8_t *sha256)
{
    (void)cn, (void)cert_pem, (void)cert_cap, (void)key_pem, (void)key_cap, (void)sha256;
    return -1;
}

#endif
