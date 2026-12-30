/* Internal to rt/: platform socket shims and the transport object. */
#ifndef WEIR_RT_INTERNAL_H
#define WEIR_RT_INTERNAL_H

#if !defined(_WIN32) && !defined(_DEFAULT_SOURCE)
#define _DEFAULT_SOURCE /* clock_gettime, getrandom, MSG_NOSIGNAL with -std=c99 */
#endif
#ifdef __APPLE__
#define __APPLE_USE_RFC_3542 /* IPV6_DONTFRAG */
#endif

#include <stdbool.h>
#include <stdlib.h>
#include <string.h>

#include "weir_rt.h"

#ifdef _WIN32
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0602 /* Windows 8: registered I/O */
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
typedef SOCKET weir_sock;
#define WEIR_BAD_SOCK INVALID_SOCKET
#define weir_sock_close closesocket
#define weir_sock_errno() WSAGetLastError()
#define WEIR_EWOULDBLOCK WSAEWOULDBLOCK
#define WEIR_EINPROGRESS WSAEWOULDBLOCK
#define WEIR_EAGAIN WSAEWOULDBLOCK
typedef int weir_socklen;
#else
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/ip.h>
#include <netinet/tcp.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>
typedef int weir_sock;
#define WEIR_BAD_SOCK (-1)
#define weir_sock_close close
#define weir_sock_errno() errno
#define WEIR_EWOULDBLOCK EWOULDBLOCK
#define WEIR_EINPROGRESS EINPROGRESS
#define WEIR_EAGAIN EAGAIN
typedef socklen_t weir_socklen;
#endif

#define WEIR_RT_BATCH 16

typedef struct weir_rt_ops {
    /* 0 when it went; 1 when the system refused this one alone (too long for the link, no way there), and the next may
     * go; -1 when there is no room for more, or the transport failed */
    int (*send)(weir_rt *t, const void *data, size_t len, const uint8_t *addr, size_t addr_len, uint32_t ecn);
    int (*recv)(weir_rt *t, void *buf, size_t cap, uint8_t *addr, size_t *addr_len, uint32_t *ecn);
    size_t (*recv_batch)(weir_rt *t, uint8_t *bufs, size_t *lens, uint8_t *addrs, size_t *addr_lens, uint32_t *ecns,
                         size_t count);
    size_t (*send_batch)(weir_rt *t, const uint8_t *bufs, const size_t *lens, const uint8_t *addrs,
                         const size_t *addr_lens, uint32_t ecn, size_t count);
    void (*close)(weir_rt *t);
} weir_rt_ops;

struct weir_rt {
    const weir_rt_ops *ops;
    weir_sock fd;
    uint32_t mtu;
    int error;
    bool v6;  /* the socket is AF_INET6 (dual stack for UDP) */
    bool ecn; /* UDP: marks requested and read */
    bool gso; /* UDP on Linux: equal-sized datagrams to one peer go as one segmented send */
    uint8_t dscp;
    /* TCP framing */
    uint8_t *in;
    size_t in_len;
    size_t in_cap;
    uint8_t *out;
    size_t out_len;
    size_t out_cap;
    bool connected;
    bool failed;
    uint8_t peer[WEIR_ADDR_MAX];
    size_t peer_len;
    struct weir_rt_pump *pump; /* what the pumps keep, one allocation */
    uint8_t *gso_buf; /* one segmented send, up to 64 KB */
};

/* A file for keys or captures: created readable by the owner only, never through a symlink. */
void *weir_rt_open_private(const char *path);

bool weir_rt_set_nonblocking(weir_sock fd);
bool weir_rt_would_block(int err);
/* A UDP socket, not bound yet: dual stack for v6, non-blocking, and it never fragments. */
weir_sock weir_rt_udp_socket(bool v6);
/* One datagram off it: its length, 0 when nothing waits, -1 on an error of the socket (weir_sock_errno). */
int weir_rt_udp_take(weir_sock fd, void *buf, size_t cap, struct sockaddr_storage *from, weir_socklen *from_len,
                     uint32_t *ecn);
#ifndef _WIN32
uint32_t weir_rt_ecn_of(struct msghdr *msg);
#endif
/* opaque address <-> sockaddr; v4 addresses map into v6 sockets */
size_t weir_rt_to_sockaddr(const uint8_t *addr, size_t addr_len, bool v6_socket, struct sockaddr_storage *ss);
size_t weir_rt_from_sockaddr(const struct sockaddr *sa, uint8_t *addr, size_t cap);
int weir_rt_platform_init(void);

#endif
