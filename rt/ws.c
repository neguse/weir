/* WebSocket transport (RFC 6455, ws:// without TLS): datagrams as binary frames on a
 * TCP stream, for browsers and the HTTP-only paths that pass neither UDP nor raw TCP.
 * One stream is one peer. The HTTP upgrade and the frame layer are all that is here;
 * fragmented messages and extensions are refused. */
#include "rt_internal.h"

#include <stdio.h>

#define WS_GUID "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
#define WS_OUT_CAP (256u * 1024u)
#define WS_HTTP_MAX 4096

enum { WS_CONNECTING = 0, WS_HANDSHAKE = 1, WS_OPEN = 2 };

struct weir_rt_listener; /* the TCP listener type, reused: see tcp.c */

/* ---- SHA-1 (FIPS 180-4), only for Sec-WebSocket-Accept ---- */

static uint32_t rol(uint32_t v, uint32_t n) { return (v << n) | (v >> (32 - n)); }

static void sha1_block(uint32_t h[5], const uint8_t *p)
{
    uint32_t w[80], a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], i;
    for (i = 0; i < 16; i++)
        w[i] = ((uint32_t)p[4 * i] << 24) | ((uint32_t)p[4 * i + 1] << 16) | ((uint32_t)p[4 * i + 2] << 8) | p[4 * i + 3];
    for (; i < 80; i++) w[i] = rol(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
    for (i = 0; i < 80; i++) {
        uint32_t f, k, t;
        if (i < 20) {
            f = (b & c) | (~b & d);
            k = 0x5A827999u;
        } else if (i < 40) {
            f = b ^ c ^ d;
            k = 0x6ED9EBA1u;
        } else if (i < 60) {
            f = (b & c) | (b & d) | (c & d);
            k = 0x8F1BBCDCu;
        } else {
            f = b ^ c ^ d;
            k = 0xCA62C1D6u;
        }
        t = rol(a, 5) + f + e + k + w[i];
        e = d;
        d = c;
        c = rol(b, 30);
        b = a;
        a = t;
    }
    h[0] += a;
    h[1] += b;
    h[2] += c;
    h[3] += d;
    h[4] += e;
}

static void sha1(const uint8_t *m, size_t len, uint8_t *out)
{
    uint32_t h[5] = {0x67452301u, 0xEFCDAB89u, 0x98BADCFEu, 0x10325476u, 0xC3D2E1F0u};
    uint8_t tail[128];
    size_t i, rem = len % 64, tl;
    uint64_t bits = (uint64_t)len * 8;
    for (i = 0; i + 64 <= len; i += 64) sha1_block(h, m + i);
    memset(tail, 0, sizeof tail);
    memcpy(tail, m + i, rem);
    tail[rem] = 0x80;
    tl = rem < 56 ? 64 : 128;
    for (i = 0; i < 8; i++) tail[tl - 1 - i] = (uint8_t)(bits >> (8 * i));
    sha1_block(h, tail);
    if (tl == 128) sha1_block(h, tail + 64);
    for (i = 0; i < 5; i++) {
        out[4 * i] = (uint8_t)(h[i] >> 24);
        out[4 * i + 1] = (uint8_t)(h[i] >> 16);
        out[4 * i + 2] = (uint8_t)(h[i] >> 8);
        out[4 * i + 3] = (uint8_t)h[i];
    }
}

static size_t base64(const uint8_t *in, size_t len, char *out)
{
    static const char tab[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    size_t i, o = 0;
    for (i = 0; i + 2 < len; i += 3) {
        uint32_t v = ((uint32_t)in[i] << 16) | ((uint32_t)in[i + 1] << 8) | in[i + 2];
        out[o++] = tab[(v >> 18) & 63];
        out[o++] = tab[(v >> 12) & 63];
        out[o++] = tab[(v >> 6) & 63];
        out[o++] = tab[v & 63];
    }
    if (len - i == 1) {
        uint32_t v = (uint32_t)in[i] << 16;
        out[o++] = tab[(v >> 18) & 63];
        out[o++] = tab[(v >> 12) & 63];
        out[o++] = '=';
        out[o++] = '=';
    } else if (len - i == 2) {
        uint32_t v = ((uint32_t)in[i] << 16) | ((uint32_t)in[i + 1] << 8);
        out[o++] = tab[(v >> 18) & 63];
        out[o++] = tab[(v >> 12) & 63];
        out[o++] = tab[(v >> 6) & 63];
        out[o++] = '=';
    }
    out[o] = 0;
    return o;
}

static void accept_key(const char *key, size_t key_len, char *out)
{
    uint8_t buf[64 + sizeof WS_GUID], digest[20];
    size_t n = key_len > 64 ? 64 : key_len;
    memcpy(buf, key, n);
    memcpy(buf + n, WS_GUID, sizeof WS_GUID - 1);
    sha1(buf, n + sizeof WS_GUID - 1, digest);
    base64(digest, 20, out);
}

/* ---- stream helpers, as in tcp.c ---- */

typedef struct ws {
    weir_rt t; /* must be first: a ws transport is a weir_rt */
    uint8_t state;
    bool client;
    uint32_t mask_seed;
    char key[32];     /* client: our Sec-WebSocket-Key; server: the client's */
    char host[256];
    char path[256];
} ws;

static int ws_flush(weir_rt *t)
{
    while (t->out_len > 0) {
#ifdef _WIN32
        int r = send(t->fd, (const char *)t->out, (int)t->out_len, 0);
#else
        ssize_t r = send(t->fd, t->out, t->out_len, MSG_NOSIGNAL);
#endif
        if (r < 0) {
            int err = weir_sock_errno();
            if (weir_rt_would_block(err)) return 0;
            t->error = err;
            t->failed = true;
            return -1;
        }
        memmove(t->out, t->out + r, t->out_len - (size_t)r);
        t->out_len -= (size_t)r;
    }
    return 0;
}

static int ws_fill(weir_rt *t)
{
#ifdef _WIN32
    int r = recv(t->fd, (char *)t->in + t->in_len, (int)(t->in_cap - t->in_len), 0);
#else
    ssize_t r = recv(t->fd, t->in + t->in_len, t->in_cap - t->in_len, 0);
#endif
    if (r == 0) {
        t->failed = true;
        return -1;
    }
    if (r < 0) {
        int err = weir_sock_errno();
        if (weir_rt_would_block(err)) return 0;
        t->error = err;
        t->failed = true;
        return -1;
    }
    t->in_len += (size_t)r;
    return 1;
}

static int ws_queue(weir_rt *t, const void *data, size_t len)
{
    if (t->out_len + len > t->out_cap) {
        ws_flush(t);
        if (t->out_len + len > t->out_cap) return -1;
    }
    memcpy(t->out + t->out_len, data, len);
    t->out_len += len;
    return ws_flush(t);
}

/* ---- the HTTP upgrade ---- */

static const char *find_header(const char *req, size_t len, const char *name, size_t *vlen)
{
    size_t nl = strlen(name), i;
    for (i = 0; i + nl < len; i++) {
        if ((i == 0 || req[i - 1] == '\n') && strncmp(req + i, name, nl) == 0 && req[i + nl] == ':') {
            const char *v = req + i + nl + 1, *e;
            while (v < req + len && (*v == ' ' || *v == '\t')) v++;
            e = v;
            while (e < req + len && *e != '\r' && *e != '\n') e++;
            *vlen = (size_t)(e - v);
            return v;
        }
    }
    return NULL;
}

static int ws_send_request(ws *w)
{
    char req[WS_HTTP_MAX];
    int n = snprintf(req, sizeof req,
                     "GET %s HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                     "Sec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\n\r\n",
                     w->path, w->host, w->key);
    if (n <= 0 || (size_t)n >= sizeof req) return -1;
    return ws_queue(&w->t, req, (size_t)n);
}

/* Returns 1 when the handshake completed, 0 while waiting, -1 on failure. */
static int ws_handshake(ws *w)
{
    weir_rt *t = &w->t;
    size_t hl, vlen;
    const char *end, *v;
    char expect[32];
    if (ws_fill(t) < 0) return -1;
    end = NULL;
    {
        size_t i;
        for (i = 0; i + 3 < t->in_len; i++)
            if (memcmp(t->in + i, "\r\n\r\n", 4) == 0) {
                end = (const char *)t->in + i + 4;
                break;
            }
    }
    if (!end) {
        if (t->in_len >= WS_HTTP_MAX) {
            t->failed = true;
            return -1;
        }
        return 0;
    }
    hl = (size_t)(end - (const char *)t->in);
    if (w->client) {
        if (hl < 12 || memcmp(t->in, "HTTP/1.1 101", 12) != 0) goto bad;
        v = find_header((const char *)t->in, hl, "Sec-WebSocket-Accept", &vlen);
        accept_key(w->key, strlen(w->key), expect);
        if (!v || vlen != strlen(expect) || memcmp(v, expect, vlen) != 0) goto bad;
    } else {
        char resp[256];
        int n;
        if (hl < 4 || memcmp(t->in, "GET ", 4) != 0) goto bad;
        v = find_header((const char *)t->in, hl, "Sec-WebSocket-Key", &vlen);
        if (!v || vlen == 0 || vlen >= sizeof w->key) goto bad;
        memcpy(w->key, v, vlen);
        w->key[vlen] = 0;
        accept_key(w->key, vlen, expect);
        n = snprintf(resp, sizeof resp,
                     "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                     "Sec-WebSocket-Accept: %s\r\n\r\n",
                     expect);
        if (n <= 0 || ws_queue(t, resp, (size_t)n) < 0) goto bad;
    }
    memmove(t->in, t->in + hl, t->in_len - hl);
    t->in_len -= hl;
    w->state = WS_OPEN;
    t->connected = true;
    return 1;
bad:
    t->failed = true;
    return -1;
}

int weir_rt_ws_ready(weir_rt *t)
{
    ws *w = (ws *)t;
    if (!t) return -1;
    if (t->failed) return -1;
    if (w->state == WS_OPEN) return 1;
    if (w->state == WS_CONNECTING) {
        int err = 0;
        weir_socklen len = sizeof err;
        struct sockaddr_storage ss;
        weir_socklen sl = sizeof ss;
        if (getpeername(t->fd, (struct sockaddr *)&ss, &sl) != 0) {
            if (getsockopt(t->fd, SOL_SOCKET, SO_ERROR, (char *)&err, &len) == 0 && err != 0) {
                t->error = err;
                t->failed = true;
                return -1;
            }
            return 0;
        }
        w->state = WS_HANDSHAKE;
        if (w->client && ws_send_request(w) < 0) return -1;
    }
    return ws_handshake(w);
}

/* ---- frames ---- */

static int ws_send(weir_rt *t, const void *data, size_t len, const uint8_t *addr, size_t addr_len, uint32_t ecn)
{
    ws *w = (ws *)t;
    uint8_t hdr[8];
    size_t hl = 2;
    (void)addr, (void)addr_len, (void)ecn;
    if (len == 0 || len > 65535 || len > t->mtu) return 1;
    if (t->failed) return -1;
    if (w->state != WS_OPEN && weir_rt_ws_ready(t) <= 0) return -1;
    hdr[0] = 0x82; /* FIN, binary */
    if (len < 126) {
        hdr[1] = (uint8_t)len;
    } else {
        hdr[1] = 126;
        hdr[2] = (uint8_t)(len >> 8);
        hdr[3] = (uint8_t)len;
        hl = 4;
    }
    if (w->client) {
        uint8_t mask[4], *body;
        size_t i;
        uint32_t m = w->mask_seed = w->mask_seed * 1664525u + 1013904223u;
        hdr[1] |= 0x80;
        mask[0] = (uint8_t)m;
        mask[1] = (uint8_t)(m >> 8);
        mask[2] = (uint8_t)(m >> 16);
        mask[3] = (uint8_t)(m >> 24);
        if (t->out_len + hl + 4 + len > t->out_cap) {
            ws_flush(t);
            if (t->out_len + hl + 4 + len > t->out_cap) return -1;
        }
        memcpy(t->out + t->out_len, hdr, hl);
        memcpy(t->out + t->out_len + hl, mask, 4);
        body = t->out + t->out_len + hl + 4;
        for (i = 0; i < len; i++) body[i] = (uint8_t)(((const uint8_t *)data)[i] ^ mask[i & 3]);
        t->out_len += hl + 4 + len;
        return ws_flush(t);
    }
    if (t->out_len + hl + len > t->out_cap) {
        ws_flush(t);
        if (t->out_len + hl + len > t->out_cap) return -1;
    }
    memcpy(t->out + t->out_len, hdr, hl);
    memcpy(t->out + t->out_len + hl, data, len);
    t->out_len += hl + len;
    return ws_flush(t);
}

static int ws_recv(weir_rt *t, void *buf, size_t cap, uint8_t *addr, size_t *addr_len, uint32_t *ecn)
{
    ws *w = (ws *)t;
    if (ecn) *ecn = WEIR_ECN_NONE;
    if (t->failed) return -1;
    if (w->state != WS_OPEN) return weir_rt_ws_ready(t) < 0 ? -1 : 0;
    ws_flush(t);
    for (;;) {
        if (t->in_len >= 2) {
            uint8_t b0 = t->in[0], b1 = t->in[1], op = b0 & 0x0f;
            bool masked = (b1 & 0x80) != 0;
            size_t hl = 2, plen = b1 & 0x7f, need;
            if (plen == 126) {
                if (t->in_len < 4) goto more;
                plen = ((size_t)t->in[2] << 8) | t->in[3];
                hl = 4;
            } else if (plen == 127) {
                t->failed = true; /* longer than any datagram */
                return -1;
            }
            if (masked) hl += 4;
            need = hl + plen;
            if (need > t->in_cap || (b0 & 0x80) == 0 || (op != 2 && op != 8 && op != 9 && op != 10)) {
                t->failed = true; /* fragments, text and extensions are not for us */
                return -1;
            }
            if (t->in_len < need) goto more;
            if (masked) {
                uint8_t *m = t->in + hl - 4, *p = t->in + hl;
                size_t i;
                for (i = 0; i < plen; i++) p[i] ^= m[i & 3];
            }
            if (op == 8) {
                t->failed = true; /* close */
                return -1;
            }
            if (op == 9) { /* ping: pong with the same payload */
                uint8_t ph[2] = {0x8a, (uint8_t)plen};
                if (plen < 126 && t->out_len + 2 + plen <= t->out_cap) {
                    memcpy(t->out + t->out_len, ph, 2);
                    memcpy(t->out + t->out_len + 2, t->in + hl, plen);
                    t->out_len += 2 + plen;
                    ws_flush(t);
                }
            } else if (op == 2) {
                if (plen > cap || plen > t->mtu) {
                    t->failed = true;
                    return -1;
                }
                memcpy(buf, t->in + hl, plen);
                memmove(t->in, t->in + need, t->in_len - need);
                t->in_len -= need;
                if (addr && addr_len) {
                    memcpy(addr, t->peer, t->peer_len);
                    *addr_len = t->peer_len;
                }
                return (int)plen;
            }
            memmove(t->in, t->in + need, t->in_len - need);
            t->in_len -= need;
            continue;
        }
    more: {
        int r = ws_fill(t);
        if (r <= 0) return r;
    }
    }
}

static void ws_close(weir_rt *t)
{
    static const uint8_t close_frame[2] = {0x88, 0x00};
    if (!t->failed && ((ws *)t)->state == WS_OPEN) {
        if (((ws *)t)->client) {
            uint8_t masked[6] = {0x88, 0x80, 0, 0, 0, 0};
            ws_queue(t, masked, sizeof masked);
        } else {
            ws_queue(t, close_frame, sizeof close_frame);
        }
    }
    weir_sock_close(t->fd);
}

static const weir_rt_ops ws_ops = {ws_send, ws_recv, NULL, NULL, ws_close};

static ws *ws_new(weir_sock fd, uint32_t mtu, bool client)
{
    ws *w = (ws *)calloc(1, sizeof *w);
    if (!w) return NULL;
    w->t.ops = &ws_ops;
    w->t.fd = fd;
    w->t.mtu = mtu ? mtu : 1200;
    w->t.in_cap = WS_HTTP_MAX + 8 + 65535;
    w->t.out_cap = WS_OUT_CAP;
    w->t.in = (uint8_t *)malloc(w->t.in_cap);
    w->t.out = (uint8_t *)malloc(w->t.out_cap);
    w->client = client;
    if (!w->t.in || !w->t.out) {
        free(w->t.in);
        free(w->t.out);
        free(w);
        return NULL;
    }
    return w;
}

weir_rt *weir_rt_ws_connect(const uint8_t *addr, size_t addr_len, const char *host, const char *path, uint32_t mtu)
{
    struct sockaddr_storage ss;
    size_t sl;
    weir_sock fd;
    ws *w;
    bool v6 = addr_len == WEIR_RT_ADDR_V6;
    int one = 1;
    uint8_t rnd[16];
    if (!addr || !host || !path || weir_rt_platform_init() != 0) return NULL;
    if (strlen(host) >= 255 || strlen(path) >= 255) return NULL;
    sl = weir_rt_to_sockaddr(addr, addr_len, v6, &ss);
    if (sl == 0) return NULL;
    fd = socket(v6 ? AF_INET6 : AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (fd == WEIR_BAD_SOCK) return NULL;
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, (const char *)&one, sizeof one);
    if (!weir_rt_set_nonblocking(fd)) {
        weir_sock_close(fd);
        return NULL;
    }
    w = ws_new(fd, mtu, true);
    if (!w) {
        weir_sock_close(fd);
        return NULL;
    }
    memcpy(w->t.peer, addr, addr_len);
    w->t.peer_len = addr_len;
    strcpy(w->host, host);
    strcpy(w->path, path);
    if (weir_rt_random(rnd, sizeof rnd) != 0) memset(rnd, 0x5a, sizeof rnd);
    base64(rnd, sizeof rnd, w->key);
    memcpy(&w->mask_seed, rnd, 4);
    w->state = WS_CONNECTING;
    if (connect(fd, (struct sockaddr *)&ss, (weir_socklen)sl) != 0) {
        int err = weir_sock_errno();
        if (!weir_rt_would_block(err)) {
            w->t.error = err;
            w->t.failed = true;
        }
    }
    return &w->t;
}

weir_rt *weir_rt_ws_accept(weir_rt_listener *l)
{
    weir_rt *tcp = weir_rt_tcp_accept(l);
    ws *w;
    if (!tcp) return NULL;
    /* the accepted stream becomes a WebSocket endpoint that still has to read the upgrade */
    w = ws_new(tcp->fd, tcp->mtu, false);
    if (!w) {
        weir_rt_close(tcp);
        return NULL;
    }
    memcpy(w->t.peer, tcp->peer, tcp->peer_len);
    w->t.peer_len = tcp->peer_len;
    w->state = WS_HANDSHAKE;
    tcp->fd = WEIR_BAD_SOCK; /* ownership moved */
    free(tcp->in);
    free(tcp->out);
    free(tcp->scratch);
    free(tcp);
    return &w->t;
}
