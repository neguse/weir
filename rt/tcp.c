/* TCP transport: datagrams framed as a 2-byte big-endian length on a stream. The stream
 * never reorders or loses, so the core only sees a lossless datagram path with head of
 * line blocking it cannot fix; the fallback is for where UDP does not pass. */
#include "rt_internal.h"

#define TCP_OUT_CAP (256u * 1024u)

struct weir_rt_listener {
    weir_sock fd;
    uint32_t mtu;
    int error;
    bool v6;
};

static int tcp_flush(weir_rt *t)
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

static int tcp_send(weir_rt *t, const void *data, size_t len, const uint8_t *addr, size_t addr_len, uint32_t ecn)
{
    (void)addr, (void)addr_len, (void)ecn;
    if (len == 0 || len > 65535 || len > t->mtu) return 1; /* empty frames cannot be told from idle */
    if (t->failed) return -1;
    if (!t->connected && weir_rt_tcp_ready(t) <= 0) return -1;
    if (t->out_len + 2 + len > t->out_cap) {
        tcp_flush(t);
        if (t->out_len + 2 + len > t->out_cap) return -1; /* the peer is not reading: back pressure */
    }
    t->out[t->out_len++] = (uint8_t)(len >> 8);
    t->out[t->out_len++] = (uint8_t)len;
    memcpy(t->out + t->out_len, data, len);
    t->out_len += len;
    return tcp_flush(t);
}

static int tcp_recv(weir_rt *t, void *buf, size_t cap, uint8_t *addr, size_t *addr_len, uint32_t *ecn)
{
    size_t flen;
    if (ecn) *ecn = WEIR_ECN_NONE;
    if (t->failed) return -1;
    if (!t->connected && weir_rt_tcp_ready(t) <= 0) return t->failed ? -1 : 0;
    tcp_flush(t);
    for (;;) {
        if (t->in_len >= 2) {
            flen = ((size_t)t->in[0] << 8) | t->in[1];
            if (flen > t->mtu || flen > cap) {
                t->failed = true; /* a frame we cannot hold: the stream is unusable */
                return -1;
            }
            if (t->in_len >= 2 + flen) {
                memcpy(buf, t->in + 2, flen);
                memmove(t->in, t->in + 2 + flen, t->in_len - 2 - flen);
                t->in_len -= 2 + flen;
                if (addr && addr_len) {
                    memcpy(addr, t->peer, t->peer_len);
                    *addr_len = t->peer_len;
                }
                return (int)flen;
            }
        }
        {
#ifdef _WIN32
            int r = recv(t->fd, (char *)t->in + t->in_len, (int)(t->in_cap - t->in_len), 0);
#else
            ssize_t r = recv(t->fd, t->in + t->in_len, t->in_cap - t->in_len, 0);
#endif
            if (r == 0) {
                t->failed = true; /* closed by the peer */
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
        }
    }
}

static void tcp_close(weir_rt *t)
{
    tcp_flush(t);
    weir_sock_close(t->fd);
}

static const weir_rt_ops tcp_ops = {tcp_send, tcp_recv, NULL, NULL, tcp_close};

static weir_rt *tcp_new(weir_sock fd, uint32_t mtu, bool v6)
{
    weir_rt *t = (weir_rt *)calloc(1, sizeof *t);
    if (!t) return NULL;
    t->ops = &tcp_ops;
    t->fd = fd;
    t->mtu = mtu ? mtu : 1200;
    t->v6 = v6;
    t->in_cap = 2 + 65535;
    t->out_cap = TCP_OUT_CAP;
    t->in = (uint8_t *)malloc(t->in_cap);
    t->out = (uint8_t *)malloc(t->out_cap);
    if (!t->in || !t->out) {
        free(t->in);
        free(t->out);
        free(t);
        return NULL;
    }
    return t;
}

weir_rt *weir_rt_tcp_connect(const uint8_t *addr, size_t addr_len, uint32_t mtu)
{
    struct sockaddr_storage ss;
    size_t sl;
    weir_sock fd;
    weir_rt *t;
    bool v6 = addr_len == WEIR_RT_ADDR_V6;
    int one = 1;
    if (!addr || weir_rt_platform_init() != 0) return NULL;
    sl = weir_rt_to_sockaddr(addr, addr_len, v6, &ss);
    if (sl == 0) return NULL;
    fd = socket(v6 ? AF_INET6 : AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (fd == WEIR_BAD_SOCK) return NULL;
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, (const char *)&one, sizeof one);
    if (!weir_rt_set_nonblocking(fd)) {
        weir_sock_close(fd);
        return NULL;
    }
    t = tcp_new(fd, mtu, v6);
    if (!t) {
        weir_sock_close(fd);
        return NULL;
    }
    memcpy(t->peer, addr, addr_len);
    t->peer_len = addr_len;
    if (connect(fd, (struct sockaddr *)&ss, (weir_socklen)sl) == 0) {
        t->connected = true;
    } else {
        int err = weir_sock_errno();
        if (!weir_rt_would_block(err)) {
            t->error = err;
            t->failed = true;
        }
    }
    return t;
}

int weir_rt_tcp_ready(weir_rt *t)
{
    int err = 0;
    weir_socklen len = sizeof err;
    struct sockaddr_storage ss;
    weir_socklen sl = sizeof ss;
    if (!t) return -1;
    if (t->connected) return 1;
    if (t->failed) return 1;
    if (getpeername(t->fd, (struct sockaddr *)&ss, &sl) == 0) {
        t->connected = true;
        return 1;
    }
    if (getsockopt(t->fd, SOL_SOCKET, SO_ERROR, (char *)&err, &len) == 0 && err != 0) {
        t->error = err;
        t->failed = true;
        return 1;
    }
    return 0;
}

weir_rt_listener *weir_rt_tcp_listen(const uint8_t *addr, size_t addr_len, uint32_t mtu)
{
    struct sockaddr_storage ss;
    size_t sl;
    weir_rt_listener *l;
    bool v6 = addr_len == WEIR_RT_ADDR_V6;
    int one = 1, zero = 0;
    if (!addr || weir_rt_platform_init() != 0) return NULL;
    sl = weir_rt_to_sockaddr(addr, addr_len, v6, &ss);
    if (sl == 0) return NULL;
    l = (weir_rt_listener *)calloc(1, sizeof *l);
    if (!l) return NULL;
    l->mtu = mtu ? mtu : 1200;
    l->v6 = v6;
    l->fd = socket(v6 ? AF_INET6 : AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (l->fd == WEIR_BAD_SOCK) goto fail;
    setsockopt(l->fd, SOL_SOCKET, SO_REUSEADDR, (const char *)&one, sizeof one);
    if (v6) setsockopt(l->fd, IPPROTO_IPV6, IPV6_V6ONLY, (const char *)&zero, sizeof zero);
    if (bind(l->fd, (struct sockaddr *)&ss, (weir_socklen)sl) != 0 || listen(l->fd, 64) != 0) goto fail;
    if (!weir_rt_set_nonblocking(l->fd)) goto fail;
    return l;
fail:
    l->error = weir_sock_errno();
    if (l->fd != WEIR_BAD_SOCK) weir_sock_close(l->fd);
    free(l);
    return NULL;
}

weir_rt *weir_rt_tcp_accept(weir_rt_listener *l)
{
    struct sockaddr_storage ss;
    weir_socklen sl = sizeof ss;
    weir_sock fd;
    weir_rt *t;
    int one = 1;
    if (!l) return NULL;
    fd = accept(l->fd, (struct sockaddr *)&ss, &sl);
    if (fd == WEIR_BAD_SOCK) {
        int err = weir_sock_errno();
        if (!weir_rt_would_block(err)) l->error = err;
        return NULL;
    }
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, (const char *)&one, sizeof one);
    if (!weir_rt_set_nonblocking(fd)) {
        weir_sock_close(fd);
        return NULL;
    }
    t = tcp_new(fd, l->mtu, l->v6);
    if (!t) {
        weir_sock_close(fd);
        return NULL;
    }
    t->connected = true;
    t->peer_len = weir_rt_from_sockaddr((struct sockaddr *)&ss, t->peer, sizeof t->peer);
    return t;
}

int weir_rt_listener_fd(const weir_rt_listener *l) { return l ? (int)l->fd : -1; }

size_t weir_rt_listener_addr(const weir_rt_listener *l, uint8_t *addr, size_t cap)
{
    struct sockaddr_storage ss;
    weir_socklen len = sizeof ss;
    if (!l || getsockname(l->fd, (struct sockaddr *)&ss, &len) != 0) return 0;
    return weir_rt_from_sockaddr((struct sockaddr *)&ss, addr, cap);
}

void weir_rt_listener_close(weir_rt_listener *l)
{
    if (!l) return;
    weir_sock_close(l->fd);
    free(l);
}
