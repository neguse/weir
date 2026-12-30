/* UDP transport: one socket, any number of peers. Dual stack when bound to a v6 address,
 * DSCP and ECN on the IP header, batched receive and send on Linux. */
#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE /* recvmmsg, sendmmsg */
#endif
#include "rt_internal.h"
#ifdef __linux__
#include <netinet/udp.h>
#endif

/* Oversized datagrams must vanish, not fragment, or mtu probes would prove nothing. On a dual-stack socket the v4
 * option is for the v4 peers. Apple refuses it there, and the v6 one covers them; FreeBSD refuses it too, and has
 * nothing for them. */
static void never_fragment(weir_sock fd, bool v6)
{
#ifdef __linux__
    int v4_on = IP_PMTUDISC_DO, v6_on = IPV6_PMTUDISC_DO;
    setsockopt(fd, IPPROTO_IP, IP_MTU_DISCOVER, &v4_on, sizeof v4_on);
    if (v6) setsockopt(fd, IPPROTO_IPV6, IPV6_MTU_DISCOVER, &v6_on, sizeof v6_on);
#else
    int on = 1;
#if defined(IP_DONTFRAGMENT) /* Windows */
    setsockopt(fd, IPPROTO_IP, IP_DONTFRAGMENT, (const char *)&on, sizeof on);
#elif defined(IP_DONTFRAG)
    setsockopt(fd, IPPROTO_IP, IP_DONTFRAG, &on, sizeof on);
#endif
#ifdef IPV6_DONTFRAG
    if (v6) setsockopt(fd, IPPROTO_IPV6, IPV6_DONTFRAG, (const char *)&on, sizeof on);
#endif
    (void)on, (void)fd, (void)v6;
#endif
}

weir_sock weir_rt_udp_socket(bool v6)
{
    int zero = 0;
    weir_sock fd = socket(v6 ? AF_INET6 : AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (fd == WEIR_BAD_SOCK) return fd;
    if (v6) setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, (const char *)&zero, sizeof zero);
    never_fragment(fd, v6);
    if (weir_rt_set_nonblocking(fd)) return fd;
    weir_sock_close(fd);
    return WEIR_BAD_SOCK;
}

static int tos_of(const weir_rt *t, uint32_t ecn)
{
    return (int)(((uint32_t)t->dscp << 2) | (t->ecn ? (ecn & 3u) : 0u));
}

/* Out of room for now, the socket or the interface under it: the next one would not go either. */
static bool no_room(int err)
{
#ifdef _WIN32
    return weir_rt_would_block(err) || err == WSAENOBUFS;
#else
    return weir_rt_would_block(err) || err == ENOBUFS;
#endif
}

static int udp_send(weir_rt *t, const void *data, size_t len, const uint8_t *addr, size_t addr_len, uint32_t ecn)
{
    struct sockaddr_storage ss;
    size_t sl = weir_rt_to_sockaddr(addr, addr_len, t->v6, &ss);
    if (sl == 0) return 1;
    if (t->ecn) { /* per-datagram marks: set the TOS before each send */
        int tos = tos_of(t, ecn ? ecn : WEIR_ECN_ECT0);
        if (t->v6) setsockopt(t->fd, IPPROTO_IPV6, IPV6_TCLASS, (const char *)&tos, sizeof tos);
        else setsockopt(t->fd, IPPROTO_IP, IP_TOS, (const char *)&tos, sizeof tos);
    }
#ifdef _WIN32
    if (sendto(t->fd, (const char *)data, (int)len, 0, (struct sockaddr *)&ss, (int)sl) == (int)len) return 0;
#else
    if (sendto(t->fd, data, len, 0, (struct sockaddr *)&ss, (weir_socklen)sl) == (ssize_t)len) return 0;
#endif
    t->error = weir_sock_errno();
    return no_room(t->error) ? -1 : 1;
}

#ifndef _WIN32
/* The received TOS arrives as IP_TOS (int) on Linux and as IP_RECVTOS (one byte) on the
 * BSDs and Apple; IPv6 is IPV6_TCLASS everywhere. */
uint32_t weir_rt_ecn_of(struct msghdr *msg)
{
    struct cmsghdr *c;
    for (c = CMSG_FIRSTHDR(msg); c; c = CMSG_NXTHDR(msg, c)) {
        bool v4 = c->cmsg_level == IPPROTO_IP && c->cmsg_type == IP_TOS;
#ifdef IP_RECVTOS
        v4 = v4 || (c->cmsg_level == IPPROTO_IP && c->cmsg_type == IP_RECVTOS);
#endif
        if (v4 || (c->cmsg_level == IPPROTO_IPV6 && c->cmsg_type == IPV6_TCLASS)) {
            int tos = 0;
            if (c->cmsg_len >= CMSG_LEN(sizeof(int))) memcpy(&tos, CMSG_DATA(c), sizeof tos);
            else if (c->cmsg_len >= CMSG_LEN(1)) tos = *(unsigned char *)CMSG_DATA(c);
            return (uint32_t)tos & 3u;
        }
    }
    return WEIR_ECN_NONE;
}
#endif

/* What is about one datagram and not about the socket is gone past, or whatever waits behind it would stay there until
 * the next look, and anybody can send such a one: an empty datagram everywhere; on Windows also one that is longer than
 * cap, and the news that a peer is not there. */
int weir_rt_udp_take(weir_sock fd, void *buf, size_t cap, struct sockaddr_storage *from, weir_socklen *from_len,
                     uint32_t *ecn)
{
#ifdef _WIN32
    int r, err;
    do {
        *from_len = sizeof *from;
        r = recvfrom(fd, (char *)buf, (int)cap, 0, (struct sockaddr *)from, from_len);
        err = r < 0 ? weir_sock_errno() : 0;
    } while (r == 0 || err == WSAEMSGSIZE || err == WSAECONNRESET || err == WSAENETRESET);
    *ecn = WEIR_ECN_NONE;
#else
    struct iovec iov;
    struct msghdr msg;
    uint8_t ctl[64];
    ssize_t r;
    iov.iov_base = buf;
    iov.iov_len = cap;
    do {
        memset(&msg, 0, sizeof msg);
        msg.msg_name = from;
        msg.msg_namelen = sizeof *from;
        msg.msg_iov = &iov;
        msg.msg_iovlen = 1;
        msg.msg_control = ctl;
        msg.msg_controllen = sizeof ctl;
        r = recvmsg(fd, &msg, 0);
    } while (r == 0);
    *from_len = msg.msg_namelen;
    *ecn = r > 0 ? weir_rt_ecn_of(&msg) : WEIR_ECN_NONE;
#endif
    if (r > 0) return (int)r;
    return weir_rt_would_block(weir_sock_errno()) ? 0 : -1;
}

static int udp_recv(weir_rt *t, void *buf, size_t cap, uint8_t *addr, size_t *addr_len, uint32_t *ecn)
{
    struct sockaddr_storage ss;
    weir_socklen sl;
    uint32_t mark;
    int r = weir_rt_udp_take(t->fd, buf, cap, &ss, &sl, &mark);
    if (r < 0) t->error = weir_sock_errno();
    if (r <= 0) return r;
    if (ecn) *ecn = t->ecn ? mark : WEIR_ECN_NONE;
    if (addr && addr_len) *addr_len = weir_rt_from_sockaddr((struct sockaddr *)&ss, addr, WEIR_ADDR_MAX);
    return r;
}

#ifdef __linux__
static size_t udp_recv_batch(weir_rt *t, uint8_t *bufs, size_t *lens, uint8_t *addrs, size_t *addr_lens,
                             uint32_t *ecns, size_t count)
{
    struct mmsghdr msgs[WEIR_RT_BATCH];
    struct iovec iovs[WEIR_RT_BATCH];
    struct sockaddr_storage names[WEIR_RT_BATCH];
    uint8_t ctls[WEIR_RT_BATCH][64];
    size_t i;
    int r;
    if (count > WEIR_RT_BATCH) count = WEIR_RT_BATCH;
    memset(msgs, 0, sizeof msgs);
    for (i = 0; i < count; i++) {
        iovs[i].iov_base = bufs + i * t->mtu;
        iovs[i].iov_len = t->mtu;
        msgs[i].msg_hdr.msg_name = &names[i];
        msgs[i].msg_hdr.msg_namelen = sizeof names[i];
        msgs[i].msg_hdr.msg_iov = &iovs[i];
        msgs[i].msg_hdr.msg_iovlen = 1;
        msgs[i].msg_hdr.msg_control = ctls[i];
        msgs[i].msg_hdr.msg_controllen = sizeof ctls[i];
    }
    r = recvmmsg(t->fd, msgs, (unsigned int)count, 0, NULL);
    if (r < 0) {
        int err = weir_sock_errno();
        if (!weir_rt_would_block(err)) t->error = err;
        return 0;
    }
    for (i = 0; i < (size_t)r; i++) {
        lens[i] = msgs[i].msg_len;
        addr_lens[i] = weir_rt_from_sockaddr((struct sockaddr *)&names[i], addrs + i * WEIR_ADDR_MAX, WEIR_ADDR_MAX);
        ecns[i] = t->ecn ? weir_rt_ecn_of(&msgs[i].msg_hdr) : WEIR_ECN_NONE;
    }
    return (size_t)r;
}

/* Generic segmentation offload: a run of equal-sized datagrams to one peer leaves as one
 * buffer the kernel cuts up. Returns how many went, 0 to fall back to sendmmsg. */
static size_t udp_send_gso(weir_rt *t, const uint8_t *bufs, const size_t *lens, const uint8_t *addrs,
                           const size_t *addr_lens, size_t count)
{
#ifdef UDP_SEGMENT
    uint8_t *scratch = t->gso_buf ? t->gso_buf : (t->gso_buf = (uint8_t *)malloc(65536));
    struct sockaddr_storage name;
    struct msghdr msg;
    struct iovec iov;
    uint8_t ctl[CMSG_SPACE(sizeof(uint16_t))];
    struct cmsghdr *c;
    size_t i, run = 1, sl, total;
    uint16_t seg;
    if (!t->gso || count < 2 || lens[0] == 0 || lens[0] > 65535 || !scratch) return 0;
    while (run < count && lens[run] == lens[0] && addr_lens[run] == addr_lens[0] &&
           memcmp(addrs + run * WEIR_ADDR_MAX, addrs, addr_lens[0]) == 0)
        run++;
    if (run < 2) return 0;
    if (run < count && lens[run] < lens[0] && addr_lens[run] == addr_lens[0] &&
        memcmp(addrs + run * WEIR_ADDR_MAX, addrs, addr_lens[0]) == 0)
        run++; /* a shorter last segment is allowed */
    total = 0;
    for (i = 0; i < run; i++) {
        memcpy(scratch + total, bufs + i * t->mtu, lens[i]);
        total += lens[i];
    }
    if (total > 65535) return 0;
    sl = weir_rt_to_sockaddr(addrs, addr_lens[0], t->v6, &name);
    if (sl == 0) return 0;
    memset(&msg, 0, sizeof msg);
    iov.iov_base = scratch;
    iov.iov_len = total;
    msg.msg_name = &name;
    msg.msg_namelen = (socklen_t)sl;
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = ctl;
    msg.msg_controllen = sizeof ctl;
    memset(ctl, 0, sizeof ctl);
    c = CMSG_FIRSTHDR(&msg);
    c->cmsg_level = SOL_UDP;
    c->cmsg_type = UDP_SEGMENT;
    c->cmsg_len = CMSG_LEN(sizeof seg);
    seg = (uint16_t)lens[0];
    memcpy(CMSG_DATA(c), &seg, sizeof seg);
    if (sendmsg(t->fd, &msg, 0) < 0) {
        int err = weir_sock_errno();
        if (no_room(err)) return 0;
        t->gso = false; /* the kernel or the interface has no offload: never again on this socket */
        return 0;
    }
    return run;
#else
    (void)t, (void)bufs, (void)lens, (void)addrs, (void)addr_lens, (void)count;
    return 0;
#endif
}

static size_t udp_send_batch(weir_rt *t, const uint8_t *bufs, const size_t *lens, const uint8_t *addrs,
                             const size_t *addr_lens, uint32_t ecn, size_t count)
{
    struct mmsghdr msgs[WEIR_RT_BATCH];
    struct iovec iovs[WEIR_RT_BATCH];
    struct sockaddr_storage names[WEIR_RT_BATCH];
    size_t i, n, gso;
    if (count > WEIR_RT_BATCH) count = WEIR_RT_BATCH;
    if (t->ecn) {
        int tos = tos_of(t, ecn ? ecn : WEIR_ECN_ECT0);
        if (t->v6) setsockopt(t->fd, IPPROTO_IPV6, IPV6_TCLASS, &tos, sizeof tos);
        else setsockopt(t->fd, IPPROTO_IP, IP_TOS, &tos, sizeof tos);
    }
    gso = udp_send_gso(t, bufs, lens, addrs, addr_lens, count);
    if (gso > 0) {
        if (gso == count) return gso;
        return gso + udp_send_batch(t, bufs + gso * t->mtu, lens + gso, addrs + gso * WEIR_ADDR_MAX, addr_lens + gso,
                                    ecn, count - gso);
    }
    memset(msgs, 0, sizeof msgs);
    for (i = 0; i < count; i++) {
        iovs[i].iov_base = (void *)(bufs + i * t->mtu);
        iovs[i].iov_len = lens[i];
        msgs[i].msg_hdr.msg_name = &names[i]; /* 0 long for an address of the other family, which the kernel refuses */
        msgs[i].msg_hdr.msg_namelen =
            (socklen_t)weir_rt_to_sockaddr(addrs + i * WEIR_ADDR_MAX, addr_lens[i], t->v6, &names[i]);
        msgs[i].msg_hdr.msg_iov = &iovs[i];
        msgs[i].msg_hdr.msg_iovlen = 1;
    }
    for (n = 0; n < count;) { /* the kernel stops at one that it refuses, and says why when asked to start with it */
        int r = sendmmsg(t->fd, msgs + n, (unsigned int)(count - n), 0);
        if (r < 0) {
            int err = weir_sock_errno();
            if (no_room(err)) break;
            t->error = err;
            r = 1;
        }
        n += (size_t)r;
    }
    return n;
}
#endif

static void udp_close(weir_rt *t) { weir_sock_close(t->fd); }

static const weir_rt_ops udp_ops = {udp_send, udp_recv,
#ifdef __linux__
                                    udp_recv_batch, udp_send_batch,
#else
                                    NULL, NULL,
#endif
                                    udp_close};

void weir_rt_udp_config_default(weir_rt_udp_config *cfg)
{
    memset(cfg, 0, sizeof *cfg);
    cfg->bind_addr[0] = 6; /* [::]:0, dual stack */
    cfg->bind_len = WEIR_RT_ADDR_V6;
    cfg->mtu = 1200;
    cfg->gso = 1;
    cfg->recv_buffer = 1u << 20;
    cfg->send_buffer = 1u << 20;
}

weir_rt *weir_rt_udp_open(const weir_rt_udp_config *cfg)
{
    weir_rt *t;
    struct sockaddr_storage ss;
    size_t sl;
    bool v6;
    if (!cfg || weir_rt_platform_init() != 0) return NULL;
    v6 = cfg->bind_len == WEIR_RT_ADDR_V6 && cfg->bind_addr[0] == 6;
    if (!v6 && !(cfg->bind_len == WEIR_RT_ADDR_V4 && cfg->bind_addr[0] == 4)) return NULL;
    t = (weir_rt *)calloc(1, sizeof *t);
    if (!t) return NULL;
    t->ops = &udp_ops;
    t->mtu = cfg->mtu ? cfg->mtu : 1200;
    t->v6 = v6;
    t->ecn = cfg->ecn != 0;
    t->gso = cfg->gso != 0;
    t->dscp = (uint8_t)(cfg->dscp & 63u);
    t->fd = weir_rt_udp_socket(v6);
    if (t->fd == WEIR_BAD_SOCK) goto fail;
    if (cfg->recv_buffer) {
        int v = (int)cfg->recv_buffer;
        setsockopt(t->fd, SOL_SOCKET, SO_RCVBUF, (const char *)&v, sizeof v);
    }
    if (cfg->send_buffer) {
        int v = (int)cfg->send_buffer;
        setsockopt(t->fd, SOL_SOCKET, SO_SNDBUF, (const char *)&v, sizeof v);
    }
    {
        int tos = tos_of(t, t->ecn ? WEIR_ECN_ECT0 : 0);
        if (v6) setsockopt(t->fd, IPPROTO_IPV6, IPV6_TCLASS, (const char *)&tos, sizeof tos);
        setsockopt(t->fd, IPPROTO_IP, IP_TOS, (const char *)&tos, sizeof tos); /* v4 peers of a dual-stack socket */
    }
#ifndef _WIN32
    if (t->ecn) { /* read marks back; absent on platforms without the option */
        int one = 1;
#ifdef IP_RECVTOS
        setsockopt(t->fd, IPPROTO_IP, IP_RECVTOS, &one, sizeof one);
#endif
#ifdef IPV6_RECVTCLASS
        if (v6) setsockopt(t->fd, IPPROTO_IPV6, IPV6_RECVTCLASS, &one, sizeof one);
#endif
        (void)one;
    }
#endif
    sl = weir_rt_to_sockaddr(cfg->bind_addr, cfg->bind_len, v6, &ss);
    if (sl == 0 || bind(t->fd, (struct sockaddr *)&ss, (weir_socklen)sl) != 0) goto fail;
    return t;
fail:
    t->error = weir_sock_errno();
    if (t->fd != WEIR_BAD_SOCK) weir_sock_close(t->fd);
    free(t);
    return NULL;
}
