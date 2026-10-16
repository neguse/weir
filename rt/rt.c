/* Common runtime pieces: addresses, clocks, randomness, the transport entry points. */
#include "rt_internal.h"

#include <stdio.h>
#include <time.h>
#ifndef _WIN32
#include <fcntl.h>
#endif

#ifdef _WIN32
#include <bcrypt.h>
#ifdef _MSC_VER
#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "bcrypt.lib")
#endif
#elif defined(__linux__)
#include <sys/random.h>
#endif

void *weir_rt_open_private(const char *path)
{
#ifdef _WIN32
    return fopen(path, "wb");
#else
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0600);
    FILE *f;
    if (fd < 0) return NULL;
    f = fdopen(fd, "wb");
    if (!f) close(fd);
    return f;
#endif
}

int weir_rt_platform_init(void)
{
#ifdef _WIN32
    static int done;
    WSADATA wsa;
    if (!done) {
        if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) return -1;
        done = 1;
    }
#endif
    return 0;
}

bool weir_rt_set_nonblocking(weir_sock fd)
{
#ifdef _WIN32
    u_long one = 1;
    return ioctlsocket(fd, (long)FIONBIO, &one) == 0;
#else
    int flags = fcntl(fd, F_GETFL, 0);
    return flags >= 0 && fcntl(fd, F_SETFL, flags | O_NONBLOCK) == 0;
#endif
}

bool weir_rt_would_block(int err)
{
    return err == WEIR_EWOULDBLOCK || err == WEIR_EAGAIN || err == WEIR_EINPROGRESS;
}

size_t weir_rt_to_sockaddr(const uint8_t *addr, size_t addr_len, bool v6_socket, struct sockaddr_storage *ss)
{
    memset(ss, 0, sizeof *ss);
    if (addr_len == WEIR_RT_ADDR_V4 && addr[0] == 4) {
        if (v6_socket) {
            struct sockaddr_in6 *s6 = (struct sockaddr_in6 *)ss;
            s6->sin6_family = AF_INET6;
            memcpy(&s6->sin6_port, addr + 1, 2);
            memset(&s6->sin6_addr, 0, 16);
            ((uint8_t *)&s6->sin6_addr)[10] = 0xff;
            ((uint8_t *)&s6->sin6_addr)[11] = 0xff;
            memcpy((uint8_t *)&s6->sin6_addr + 12, addr + 3, 4);
            return sizeof *s6;
        } else {
            struct sockaddr_in *s4 = (struct sockaddr_in *)ss;
            s4->sin_family = AF_INET;
            memcpy(&s4->sin_port, addr + 1, 2);
            memcpy(&s4->sin_addr, addr + 3, 4);
            return sizeof *s4;
        }
    }
    if (addr_len == WEIR_RT_ADDR_V6 && addr[0] == 6 && v6_socket) {
        struct sockaddr_in6 *s6 = (struct sockaddr_in6 *)ss;
        s6->sin6_family = AF_INET6;
        memcpy(&s6->sin6_port, addr + 1, 2);
        memcpy(&s6->sin6_addr, addr + 3, 16);
        return sizeof *s6;
    }
    return 0;
}

size_t weir_rt_from_sockaddr(const struct sockaddr *sa, uint8_t *addr, size_t cap)
{
    if (sa->sa_family == AF_INET && cap >= WEIR_RT_ADDR_V4) {
        const struct sockaddr_in *s4 = (const struct sockaddr_in *)sa;
        addr[0] = 4;
        memcpy(addr + 1, &s4->sin_port, 2);
        memcpy(addr + 3, &s4->sin_addr, 4);
        return WEIR_RT_ADDR_V4;
    }
    if (sa->sa_family == AF_INET6 && cap >= WEIR_RT_ADDR_V6) {
        const struct sockaddr_in6 *s6 = (const struct sockaddr_in6 *)sa;
        const uint8_t *ip = (const uint8_t *)&s6->sin6_addr;
        static const uint8_t mapped[12] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff};
        if (memcmp(ip, mapped, 12) == 0) { /* a v4 peer on a dual-stack socket */
            addr[0] = 4;
            memcpy(addr + 1, &s6->sin6_port, 2);
            memcpy(addr + 3, ip + 12, 4);
            return WEIR_RT_ADDR_V4;
        }
        addr[0] = 6;
        memcpy(addr + 1, &s6->sin6_port, 2);
        memcpy(addr + 3, ip, 16);
        return WEIR_RT_ADDR_V6;
    }
    return 0;
}

size_t weir_rt_addr_parse(const char *text, uint8_t *addr, size_t cap)
{
    char host[64];
    const char *colon;
    size_t hl;
    uint32_t port = 0;
    const char *p;
    if (!text || !addr) return 0;
    if (text[0] == '[') {
        const char *close = strchr(text, ']');
        if (!close || close[1] != ':') return 0;
        hl = (size_t)(close - text - 1);
        if (hl >= sizeof host) return 0;
        memcpy(host, text + 1, hl);
        host[hl] = 0;
        p = close + 2;
    } else {
        colon = strrchr(text, ':');
        if (!colon) return 0;
        hl = (size_t)(colon - text);
        if (hl >= sizeof host) return 0;
        memcpy(host, text, hl);
        host[hl] = 0;
        p = colon + 1;
    }
    if (*p == 0) return 0;
    for (; *p; p++) {
        if (*p < '0' || *p > '9') return 0;
        port = port * 10 + (uint32_t)(*p - '0');
        if (port > 65535) return 0;
    }
    {
        struct in_addr a4;
        struct in6_addr a6;
        if (inet_pton(AF_INET, host, &a4) == 1) {
            if (cap < WEIR_RT_ADDR_V4) return 0;
            addr[0] = 4;
            addr[1] = (uint8_t)(port >> 8);
            addr[2] = (uint8_t)port;
            memcpy(addr + 3, &a4, 4);
            return WEIR_RT_ADDR_V4;
        }
        if (inet_pton(AF_INET6, host, &a6) == 1) {
            if (cap < WEIR_RT_ADDR_V6) return 0;
            addr[0] = 6;
            addr[1] = (uint8_t)(port >> 8);
            addr[2] = (uint8_t)port;
            memcpy(addr + 3, &a6, 16);
            return WEIR_RT_ADDR_V6;
        }
    }
    return 0;
}

size_t weir_rt_addr_format(const uint8_t *addr, size_t addr_len, char *out, size_t cap)
{
    char host[64];
    int n;
    uint32_t port;
    if (!addr || !out || cap == 0) return 0;
    port = ((uint32_t)addr[1] << 8) | addr[2];
    if (addr_len == WEIR_RT_ADDR_V4 && addr[0] == 4) {
        if (!inet_ntop(AF_INET, addr + 3, host, sizeof host)) return 0;
        n = snprintf(out, cap, "%s:%u", host, port);
    } else if (addr_len == WEIR_RT_ADDR_V6 && addr[0] == 6) {
        if (!inet_ntop(AF_INET6, addr + 3, host, sizeof host)) return 0;
        n = snprintf(out, cap, "[%s]:%u", host, port);
    } else {
        return 0;
    }
    return n > 0 && (size_t)n < cap ? (size_t)n : 0;
}

uint64_t weir_rt_now_us(void)
{
#ifdef _WIN32
    LARGE_INTEGER f, c;
    QueryPerformanceFrequency(&f);
    QueryPerformanceCounter(&c);
    return (uint64_t)c.QuadPart * 1000000u / (uint64_t)f.QuadPart;
#else
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000u + (uint64_t)ts.tv_nsec / 1000u;
#endif
}

uint64_t weir_rt_wall_s(void) { return (uint64_t)time(NULL); }

int weir_rt_random(uint8_t *out, size_t n)
{
#ifdef _WIN32
    return BCryptGenRandom(NULL, out, (ULONG)n, BCRYPT_USE_SYSTEM_PREFERRED_RNG) == 0 ? 0 : -1;
#elif defined(__linux__)
    while (n > 0) {
        ssize_t r = getrandom(out, n, 0);
        if (r < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        out += r;
        n -= (size_t)r;
    }
    return 0;
#else
    arc4random_buf(out, n);
    return 0;
#endif
}

int weir_rt_send(weir_rt *t, const void *data, size_t len, const uint8_t *addr, size_t addr_len, uint32_t ecn)
{
    if (!t || !data) return -1;
    return t->ops->send(t, data, len, addr, addr_len, ecn);
}

int weir_rt_recv(weir_rt *t, void *buf, size_t cap, uint8_t *addr, size_t *addr_len, uint32_t *ecn)
{
    if (!t || !buf) return -1;
    return t->ops->recv(t, buf, cap, addr, addr_len, ecn);
}

size_t weir_rt_recv_batch(weir_rt *t, uint8_t *bufs, size_t *lens, uint8_t *addrs, size_t *addr_lens, uint32_t *ecns,
                          size_t count)
{
    size_t i, n = 0;
    if (!t) return 0;
    if (t->ops->recv_batch) return t->ops->recv_batch(t, bufs, lens, addrs, addr_lens, ecns, count);
    for (i = 0; i < count; i++) {
        int r = t->ops->recv(t, bufs + i * t->mtu, t->mtu, addrs + i * WEIR_ADDR_MAX, &addr_lens[i], &ecns[i]);
        if (r <= 0) break;
        lens[i] = (size_t)r;
        n++;
    }
    return n;
}

size_t weir_rt_send_batch(weir_rt *t, const uint8_t *bufs, const size_t *lens, const uint8_t *addrs,
                          const size_t *addr_lens, uint32_t ecn, size_t count)
{
    size_t i, n = 0;
    if (!t) return 0;
    if (t->ops->send_batch) return t->ops->send_batch(t, bufs, lens, addrs, addr_lens, ecn, count);
    for (i = 0; i < count; i++) {
        if (t->ops->send(t, bufs + i * t->mtu, lens[i], addrs + i * WEIR_ADDR_MAX, addr_lens[i], ecn) != 0) break;
        n++;
    }
    return n;
}

uint32_t weir_rt_mtu(const weir_rt *t) { return t ? t->mtu : 0; }

int weir_rt_fd(const weir_rt *t) { return t ? (int)t->fd : -1; }

int weir_rt_error(const weir_rt *t) { return t ? t->error : 0; }

void weir_rt_close(weir_rt *t)
{
    if (!t) return;
    t->ops->close(t);
    free(t->in);
    free(t->out);
    free(t->scratch);
    free(t->gso_buf);
    free(t);
}

uint8_t *weir_rt_scratch(weir_rt *t)
{
    if (!t->scratch) t->scratch = (uint8_t *)malloc((size_t)t->mtu * (2 * WEIR_RT_BATCH + 1));
    return t->scratch;
}

size_t weir_rt_local_addr(const weir_rt *t, uint8_t *addr, size_t cap)
{
    struct sockaddr_storage ss;
    weir_socklen len = sizeof ss;
    if (!t || getsockname(t->fd, (struct sockaddr *)&ss, &len) != 0) return 0;
    return weir_rt_from_sockaddr((struct sockaddr *)&ss, addr, cap);
}

int weir_rt_wait_ms(uint64_t next_timeout_us, uint64_t now_us)
{
    uint64_t d;
    if (next_timeout_us == UINT64_MAX) return -1;
    if (next_timeout_us <= now_us) return 0;
    d = (next_timeout_us - now_us + 999) / 1000;
    return d > 1000000 ? 1000000 : (int)d;
}
