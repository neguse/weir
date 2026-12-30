/* Client side of the handshake: REQUEST until a CHALLENGE, RESPONSE until an ACCEPT, then
 * the connection runs. The connection exists from the start, so the application can queue
 * messages before the server has answered. */
#include "weir_internal.h"

#define ALIGN16(x) (((x) + (size_t)15) & ~(size_t)15)

struct weir_client {
    weir_client_config cfg;
    weir_conn *conn;
    uint8_t token[WEIR_TOKEN_SIZE];
    uint8_t secret[WEIR_SECRET_SIZE];
    uint8_t salt[WEIR_SALT_SIZE];
    uint8_t cookie[WEIR_COOKIE_SIZE];
    uint8_t c2s[32]; /* the keys of this try, not the token's */
    uint8_t s2c[32];
    uint32_t state;
    uint32_t deny_reason;
    uint32_t server_version;
    bool have_cookie;
    bool heard; /* something has come over the connection */
    uint64_t started;
    uint64_t next_send;
    uint64_t resp_seq;
};

void weir_client_config_default(weir_client_config *cfg)
{
    memset(cfg, 0, sizeof *cfg);
    weir_config_default(&cfg->conn);
    cfg->handshake_timeout_us = 10000000;
    cfg->retry_interval_us = 250000;
}

static bool conn_config(const weir_client_config *cfg, weir_config *out)
{
    *out = cfg->conn;
    out->local_cid_len = 0;
    out->remote_cid_len = WEIR_CID_MAX; /* assigned by the server at accept */
    return cfg->retry_interval_us > 0 && cfg->handshake_timeout_us > 0;
}

size_t weir_client_size(const weir_client_config *cfg)
{
    weir_config cc;
    size_t n;
    if (!cfg || !conn_config(cfg, &cc)) return 0;
    n = weir_conn_size(&cc);
    return n == 0 ? 0 : ALIGN16(sizeof(struct weir_client)) + n;
}

/* Without a cookie these open what answers a REQUEST. No data comes under them. */
static void set_keys(weir_client *cl, const uint8_t *cookie)
{
    weir_hs_key(cl->token + WEIR_TOK_C2S, cl->salt, cookie, cl->c2s);
    weir_hs_key(cl->token + WEIR_TOK_S2C, cl->salt, cookie, cl->s2c);
    weir_conn_set_keys(cl->conn, cl->c2s, cl->s2c);
}

static void begin(weir_client *cl, const uint8_t *random, uint64_t now_us)
{
    size_t off = ALIGN16(sizeof(struct weir_client));
    weir_config cc;
    memcpy(cl->salt, random, WEIR_SALT_SIZE);
    conn_config(&cl->cfg, &cc);
    cl->conn = weir_conn_init((uint8_t *)cl + off, weir_client_size(&cl->cfg) - off, &cc, now_us);
    set_keys(cl, NULL);
    cl->state = WEIR_CLIENT_CONNECTING;
    cl->deny_reason = 0;
    cl->server_version = 0;
    cl->have_cookie = false;
    cl->heard = false;
    cl->started = now_us;
    cl->next_send = now_us;
}

weir_client *weir_client_init(void *mem, size_t mem_len, const weir_client_config *cfg, const uint8_t *token,
                              size_t token_len, const uint8_t *random, uint64_t now_us)
{
    weir_client *cl;
    size_t need = weir_client_size(cfg);
    if (!mem || need == 0 || mem_len < need || !token || token_len != WEIR_TOKEN_SIZE || !random) return NULL;
    if (((uintptr_t)mem & 15u) != 0) return NULL;
    memset(mem, 0, need);
    cl = (weir_client *)mem;
    cl->cfg = *cfg;
    memcpy(cl->token, token, WEIR_TOKEN_SIZE);
    memcpy(cl->secret, random + WEIR_SALT_SIZE, WEIR_SECRET_SIZE);
    begin(cl, random, now_us);
    return cl;
}

int weir_client_reconnect(weir_client *cl, const uint8_t *random, uint64_t now_us)
{
    if (!cl || !random || !weir_conn_closed(cl->conn) || !weir_conn_polled_dry(cl->conn)) return WEIR_E_INVALID;
    begin(cl, random, now_us);
    return WEIR_OK;
}

/* There will be no connection. */
static void client_fail(weir_client *cl, uint32_t state, uint32_t reason)
{
    cl->state = state;
    cl->deny_reason = reason;
    weir_conn_end(cl->conn);
}

/* The first cookie comes for a REQUEST. Another answer to one does not open after that: the server may have made the
 * connection by then. What answers a RESPONSE opens: our address has changed, and the cookie was for the old one. */
static int handle_challenge(weir_client *cl, const uint8_t *d, size_t len)
{
    uint8_t nonce[12];
    size_t body = WEIR_COOKIE_SIZE;
    if (len != WEIR_HS_HEADER + body + 16) return WEIR_E_DROPPED;
    weir_hs_nonce(nonce, WEIR_NONCE_CHALLENGE, weir_ld64(d + 5));
    if (weir_crypto_default()->open(NULL, cl->s2c, nonce, d, WEIR_HS_HEADER, d + WEIR_HS_HEADER, body,
                                    d + WEIR_HS_HEADER + body, cl->cookie) != 0)
        return WEIR_E_DROPPED;
    if (cl->heard) { /* the connection has begun at the old address, and cannot begin again with other keys */
        client_fail(cl, WEIR_CLIENT_FAILED, 0);
        return WEIR_OK;
    }
    set_keys(cl, cl->cookie);
    cl->have_cookie = true;
    cl->next_send = 0; /* answer right away */
    return WEIR_OK;
}

static int handle_accept(weir_client *cl, const uint8_t *d, size_t len)
{
    uint8_t nonce[12], body[WEIR_ACCEPT_BODY];
    if (len != WEIR_HS_HEADER + sizeof body + 16) return WEIR_E_DROPPED;
    weir_hs_nonce(nonce, WEIR_NONCE_ACCEPT, weir_ld64(d + 5));
    if (weir_crypto_default()->open(NULL, cl->s2c, nonce, d, WEIR_HS_HEADER, d + WEIR_HS_HEADER, sizeof body,
                                    d + len - 16, body) != 0)
        return WEIR_E_DROPPED;
    cl->server_version = weir_ld32(body + 1);
    if (body[0] != 0) {
        client_fail(cl, WEIR_CLIENT_DENIED, body[0]);
        return WEIR_OK;
    }
    weir_conn_set_remote_cid(cl->conn, body + 5, WEIR_CID_MAX);
    weir_conn_set_peer_credit(cl->conn, weir_ld32(body + 5 + WEIR_CID_MAX));
    cl->state = WEIR_CLIENT_CONNECTED;
    return WEIR_OK;
}

int weir_client_recv(weir_client *cl, const void *datagram, size_t len, uint64_t now_us)
{
    const uint8_t *d = (const uint8_t *)datagram;
    int r;
    if (!cl || !datagram || len == 0) return WEIR_E_INVALID;
    if ((d[0] & WEIR_FIRST_LONG_MASK) == WEIR_FIRST_LONG) {
        /* the version in the header is authenticated with the packet; a server on another
         * version says so in a sealed ACCEPT, so it is not filtered here */
        if (len < WEIR_HS_HEADER || weir_client_state(cl) != WEIR_CLIENT_CONNECTING) return WEIR_E_DROPPED;
        if (d[0] == WEIR_HS_CHALLENGE) return handle_challenge(cl, d, len);
        if (d[0] == WEIR_HS_ACCEPT) return handle_accept(cl, d, len);
        return WEIR_E_DROPPED;
    }
    r = weir_recv(cl->conn, datagram, len, now_us);
    if (r != WEIR_E_DROPPED) cl->heard = true;
    return r;
}

static size_t write_request(weir_client *cl, uint8_t *out, size_t cap)
{
    if (cap < WEIR_REQUEST_SIZE) return 0;
    memset(out, 0, WEIR_REQUEST_SIZE);
    out[0] = WEIR_HS_REQUEST;
    weir_st32(out + 1, cl->cfg.version);
    memcpy(out + 5, cl->token + WEIR_TOK_CORE, WEIR_TOKEN_CORE);
    memcpy(out + 5 + WEIR_TOKEN_CORE, cl->salt, WEIR_SALT_SIZE);
    return WEIR_REQUEST_SIZE;
}

/* The tag proves that we hold the token's key, and the secret that we are the client that connected with it before. */
static size_t write_response(weir_client *cl, uint8_t *out, size_t cap)
{
    uint8_t nonce[12], body[WEIR_RESPONSE_BODY];
    size_t pos = WEIR_HS_HEADER + WEIR_COOKIE_SIZE + WEIR_SALT_SIZE;
    if (cap < WEIR_RESPONSE_SIZE) return 0;
    memset(out, 0, WEIR_RESPONSE_SIZE);
    out[0] = WEIR_HS_RESPONSE;
    weir_st32(out + 1, cl->cfg.version);
    weir_st64(out + 5, cl->resp_seq);
    memcpy(out + WEIR_HS_HEADER, cl->cookie, WEIR_COOKIE_SIZE);
    memcpy(out + WEIR_HS_HEADER + WEIR_COOKIE_SIZE, cl->salt, WEIR_SALT_SIZE);
    weir_st32(body, weir_conn_own_credit(cl->conn));
    memcpy(body + WEIR_RS_SECRET, cl->secret, WEIR_SECRET_SIZE);
    weir_hs_nonce(nonce, WEIR_NONCE_RESPONSE, cl->resp_seq++);
    weir_crypto_default()->seal(NULL, cl->c2s, nonce, out, pos, body, sizeof body, out + pos, out + pos + sizeof body);
    return WEIR_RESPONSE_SIZE;
}

size_t weir_client_emit(weir_client *cl, void *out, size_t cap, uint64_t now_us)
{
    uint32_t state = weir_client_state(cl);
    size_t n;
    if (state == WEIR_CLIENT_CONNECTED) return weir_emit(cl->conn, out, cap, now_us);
    if (state != WEIR_CLIENT_CONNECTING) return 0;
    if (now_us >= cl->started + cl->cfg.handshake_timeout_us) {
        client_fail(cl, WEIR_CLIENT_FAILED, 0);
        return 0;
    }
    if (now_us < cl->next_send) return 0;
    if (!out) cap = 0;
    n = cl->have_cookie ? write_response(cl, (uint8_t *)out, cap) : write_request(cl, (uint8_t *)out, cap);
    cl->next_send = now_us + (n > 0 ? cl->cfg.retry_interval_us : WEIR_ROOM_RETRY_US);
    return n;
}

uint64_t weir_client_next_timeout(const weir_client *cl)
{
    uint32_t state = weir_client_state(cl);
    if (state == WEIR_CLIENT_CONNECTED) return weir_next_timeout(cl->conn);
    return state == WEIR_CLIENT_CONNECTING ? cl->next_send : WEIR_NO_TIME;
}

uint32_t weir_client_state(const weir_client *cl)
{
    if (!cl) return WEIR_CLIENT_FAILED;
    if (cl->state <= WEIR_CLIENT_CONNECTED && weir_conn_closed(cl->conn)) return WEIR_CLIENT_CLOSED;
    return cl->state;
}

uint32_t weir_client_deny_reason(const weir_client *cl) { return cl ? cl->deny_reason : 0; }

uint32_t weir_client_server_version(const weir_client *cl) { return cl ? cl->server_version : 0; }

weir_conn *weir_client_conn(weir_client *cl) { return cl ? cl->conn : NULL; }

void weir_client_close(weir_client *cl)
{
    uint32_t state = weir_client_state(cl);
    if (state == WEIR_CLIENT_CONNECTED) weir_conn_close(cl->conn);
    else if (state == WEIR_CLIENT_CONNECTING) client_fail(cl, WEIR_CLIENT_CLOSED, 0);
}
