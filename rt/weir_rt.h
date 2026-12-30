/* Weir runtime: sockets, clocks and randomness for the sans-IO core. Not freestanding;
 * links against the platform's socket library. Addresses are the opaque bytes the core
 * passes around: family, port and ip, see weir_rt_addr. */
#ifndef WEIR_RT_H
#define WEIR_RT_H

#include <stddef.h>
#include <stdint.h>

#include "../ffi/weir.h"

#ifdef __cplusplus
extern "C" {
#endif

/* An address as the core sees it: 1 byte family (4 or 6), 2 bytes port (big-endian),
 * then 4 or 16 bytes of ip. 7 or 19 bytes, within WEIR_ADDR_MAX. */
#define WEIR_RT_ADDR_V4 7
#define WEIR_RT_ADDR_V6 19

/* "host:port" or "[v6]:port"; numeric hosts only, no resolution. Returns the length or 0. */
WEIR_API size_t weir_rt_addr_parse(const char *text, uint8_t *addr, size_t cap);
/* Writes "host:port" or "[v6]:port" with a terminating NUL. Returns the length or 0. */
WEIR_API size_t weir_rt_addr_format(const uint8_t *addr, size_t addr_len, char *out, size_t cap);

WEIR_API uint64_t weir_rt_now_us(void);  /* monotonic */
WEIR_API uint64_t weir_rt_wall_s(void);  /* Unix time */
WEIR_API int weir_rt_random(uint8_t *out, size_t n); /* 0 on success */

/* A transport carries datagrams. UDP sockets and TCP streams (framed) both implement it.
 * send and recv never block; recv returns 0 when nothing is waiting. */
typedef struct weir_rt weir_rt;

WEIR_API int weir_rt_send(weir_rt *t, const void *data, size_t len, const uint8_t *addr, size_t addr_len,
                          uint32_t ecn); /* 0 sent, -1 would block or failed */
WEIR_API int weir_rt_recv(weir_rt *t, void *buf, size_t cap, uint8_t *addr, size_t *addr_len,
                          uint32_t *ecn); /* bytes, 0 none, -1 error */
WEIR_API uint32_t weir_rt_mtu(const weir_rt *t);
WEIR_API int weir_rt_fd(const weir_rt *t); /* for the caller's poll loop; -1 if none */
WEIR_API void weir_rt_close(weir_rt *t);
WEIR_API int weir_rt_error(const weir_rt *t); /* last platform error code */

/* ---- UDP ---- */
typedef struct weir_rt_udp_config {
    uint8_t bind_addr[WEIR_ADDR_MAX]; /* family 6 gives a dual-stack socket when the platform allows */
    uint8_t bind_len;
    uint8_t dscp;    /* 0..63, set on every datagram. A WAN strips it, a LAN and WiFi go by it */
    uint8_t ecn;     /* 1: mark datagrams ECT(0) and read marks on receive */
    uint8_t gso;     /* 1: on Linux, equal-sized datagrams to one peer in a batch go as one segmented
                        send (UDP_SEGMENT); turned off by itself where the kernel refuses */
    uint32_t mtu;    /* largest datagram sent or received through it: the core's max_mtu. 0 for 1200 */
    uint32_t recv_buffer;
    uint32_t send_buffer;
} weir_rt_udp_config;

WEIR_API void weir_rt_udp_config_default(weir_rt_udp_config *cfg);
WEIR_API weir_rt *weir_rt_udp_open(const weir_rt_udp_config *cfg);
/* The bound address, useful after binding port 0. */
WEIR_API size_t weir_rt_local_addr(const weir_rt *t, uint8_t *addr, size_t cap);
/* Batches on Linux (recvmmsg / sendmmsg), loops elsewhere. Each buffer holds mtu bytes;
 * lens, addrs (WEIR_ADDR_MAX each), addr_lens and ecns are per datagram. A send answers how
 * many it is done with, to go on from there when the socket has room again; one that the
 * system refuses, for its length or its address, is lost alone and counts. */
WEIR_API size_t weir_rt_recv_batch(weir_rt *t, uint8_t *bufs, size_t *lens, uint8_t *addrs, size_t *addr_lens,
                                   uint32_t *ecns, size_t count);
WEIR_API size_t weir_rt_send_batch(weir_rt *t, const uint8_t *bufs, const size_t *lens, const uint8_t *addrs,
                                   const size_t *addr_lens, uint32_t ecn, size_t count);

/* ---- io_uring (Linux) ----
 * Receives stay posted on a ring and sends are queued to it: a look for what has come costs
 * no system call, a batch costs one. Measure before choosing it: over loopback it is slower than
 * the plain batches above, because each datagram wakes every receive that is posted, and more
 * entries make it worse. Opens on a UDP transport; NULL where the platform or the kernel (before
 * 5.7, or with io_uring switched off) has none, in which case the plain batches still work. The
 * ring's fd is readable when completions wait, those of sends too. Sends are copied, so the
 * caller's buffers are free on return. Close the ring before the transport, which goes on as a
 * plain one; what the ring received and nobody took is lost then. */
typedef struct weir_rt_uring weir_rt_uring;
WEIR_API weir_rt_uring *weir_rt_uring_open(weir_rt *udp, uint32_t entries);
WEIR_API void weir_rt_uring_close(weir_rt_uring *u);
WEIR_API int weir_rt_uring_fd(const weir_rt_uring *u);
WEIR_API size_t weir_rt_uring_recv_batch(weir_rt_uring *u, uint8_t *bufs, size_t *lens, uint8_t *addrs,
                                         size_t *addr_lens, uint32_t *ecns, size_t count);
WEIR_API size_t weir_rt_uring_send_batch(weir_rt_uring *u, const uint8_t *bufs, const size_t *lens,
                                         const uint8_t *addrs, const size_t *addr_lens, size_t count);

/* ---- registered I/O (Windows 8+) ----
 * The Windows counterpart of the ring above, and so far only its shape: it opens nowhere, and
 * NULL is always the answer. Windows gives registered I/O to sockets that were made for it, and
 * those refuse the ordinary calls that a weir_rt makes. */
typedef struct weir_rt_rio weir_rt_rio;
WEIR_API weir_rt_rio *weir_rt_rio_open(weir_rt *udp, uint32_t entries);
WEIR_API void weir_rt_rio_close(weir_rt_rio *r);
WEIR_API size_t weir_rt_rio_recv_batch(weir_rt_rio *r, uint8_t *bufs, size_t *lens, uint8_t *addrs,
                                       size_t *addr_lens, uint32_t *ecns, size_t count);
WEIR_API size_t weir_rt_rio_send_batch(weir_rt_rio *r, const uint8_t *bufs, const size_t *lens,
                                       const uint8_t *addrs, const size_t *addr_lens, size_t count);

/* ---- TCP ----
 * A fallback where UDP does not pass: each datagram goes as a 2-byte big-endian length and
 * its bytes. One stream is one peer; addresses are the peer's, ECN is ignored. */
WEIR_API weir_rt *weir_rt_tcp_connect(const uint8_t *addr, size_t addr_len, uint32_t mtu);
typedef struct weir_rt_listener weir_rt_listener;
WEIR_API weir_rt_listener *weir_rt_tcp_listen(const uint8_t *addr, size_t addr_len, uint32_t mtu);
WEIR_API weir_rt *weir_rt_tcp_accept(weir_rt_listener *l); /* NULL when nobody is waiting */
WEIR_API int weir_rt_listener_fd(const weir_rt_listener *l);
WEIR_API size_t weir_rt_listener_addr(const weir_rt_listener *l, uint8_t *addr, size_t cap);
WEIR_API void weir_rt_listener_close(weir_rt_listener *l);
/* 1 once the stream is connected (or failed, see weir_rt_error), 0 while connecting. */
WEIR_API int weir_rt_tcp_ready(weir_rt *t);

/* ---- WebSocket ----
 * ws:// (no TLS) binary frames on a TCP stream, for browsers and HTTP-only paths. The
 * listener is a TCP listener (weir_rt_tcp_listen); weir_rt_ws_accept upgrades what it
 * accepts. weir_rt_ws_ready: 1 open, 0 still connecting or upgrading, -1 failed. */
WEIR_API weir_rt *weir_rt_ws_connect(const uint8_t *addr, size_t addr_len, const char *host, const char *path,
                                     uint32_t mtu);
WEIR_API weir_rt *weir_rt_ws_accept(weir_rt_listener *l);
WEIR_API int weir_rt_ws_ready(weir_rt *t);

/* ---- WebTransport ----
 * A WebTransport session over HTTP/3 and QUIC with TLS 1.3, for browsers and paths that
 * only pass HTTPS; each datagram goes as one HTTP/3 datagram. Built on ngtcp2, nghttp3 and
 * the TLS library the build chose (WEIR_HAVE_WEBTRANSPORT); without them every call here says no.
 * The listener owns one UDP socket that all its sessions share, so close the sessions
 * before the listener. A session's mtu is at most 1100: what fits in a 1200-byte QUIC
 * packet. cert_sha256 pins the server certificate's SHA-256 (what a browser's
 * serverCertificateHashes takes); NULL accepts any certificate, for development only.
 * weir_rt_wt_listen takes the certificate, those of its issuers after it, and the key as PEM;
 * it answers NULL if they do not fit together.
 * weir_rt_wt_ready: 1 open, 0 still connecting, -1 failed. */
WEIR_API weir_rt *weir_rt_wt_connect(const uint8_t *addr, size_t addr_len, const char *host, const char *path,
                                     const uint8_t *cert_sha256, uint32_t mtu);
WEIR_API int weir_rt_wt_ready(weir_rt *t);
typedef struct weir_rt_wt_listener weir_rt_wt_listener;
WEIR_API weir_rt_wt_listener *weir_rt_wt_listen(const uint8_t *addr, size_t addr_len, const char *cert_pem,
                                                const char *key_pem, uint32_t mtu);
WEIR_API weir_rt *weir_rt_wt_accept(weir_rt_wt_listener *l); /* NULL while no session is open */
WEIR_API int weir_rt_wt_listener_fd(const weir_rt_wt_listener *l);
WEIR_API size_t weir_rt_wt_listener_addr(const weir_rt_wt_listener *l, uint8_t *addr, size_t cap);
WEIR_API void weir_rt_wt_listener_close(weir_rt_wt_listener *l);
/* A self-signed ECDSA P-256 certificate valid for 13 days, as PEM, with its SHA-256 for
 * pinning; for development. 0 on success. */
WEIR_API int weir_rt_wt_selfsigned(const char *cn, char *cert_pem, size_t cert_cap, char *key_pem, size_t key_cap,
                                   uint8_t *sha256);

/* ---- driving the core ----
 * One call moves everything waiting on the transport into the server and everything the
 * server has to say back out, as far as there is room. The rest goes with the next call,
 * which the core's next timeout then asks for within a millisecond. Returns datagrams
 * received. */
WEIR_API size_t weir_rt_server_pump(weir_server *sv, weir_rt *t, uint64_t now_us, uint64_t wall_s);
WEIR_API size_t weir_rt_client_pump(weir_client *cl, weir_rt *t, const uint8_t *server_addr, size_t addr_len,
                                    uint64_t now_us);
/* Milliseconds until the next timer, for the caller's wait; 0 if something is due. */
WEIR_API int weir_rt_wait_ms(uint64_t next_timeout_us, uint64_t now_us);

/* ---- pcap-ng capture for development ----
 * Datagrams are written inside synthetic IPv4 or IPv6 + UDP headers carrying the real
 * addresses, so Wireshark shows the conversation; the AEAD keys go into a comment block. */
typedef struct weir_pcap weir_pcap;
WEIR_API weir_pcap *weir_pcap_open(const char *path, const char *comment);
WEIR_API int weir_pcap_write(weir_pcap *p, uint64_t now_us, const void *datagram, size_t len, const uint8_t *src,
                             size_t src_len, const uint8_t *dst, size_t dst_len);
WEIR_API int weir_pcap_keys(weir_pcap *p, const uint8_t *send_key, const uint8_t *recv_key);
WEIR_API void weir_pcap_close(weir_pcap *p);

/* Reading a capture back. weir_pcap_next returns 1 with the next datagram, its
 * timestamp and addresses, 0 at the end. The keys block, if the capture has one, is
 * available once it was passed. weir_pcap_replay feeds every datagram addressed to `to`
 * into a connection at its recorded time (the receive side runs again, decryption
 * included, given a connection set up with the recorded keys); returns how many were
 * fed and, through accepted, how many the connection took. */
typedef struct weir_pcap_reader weir_pcap_reader;
WEIR_API weir_pcap_reader *weir_pcap_open_read(const char *path);
WEIR_API int weir_pcap_next(weir_pcap_reader *r, uint64_t *ts_us, uint8_t *out, size_t cap, size_t *len,
                            uint8_t *src, size_t *src_len, uint8_t *dst, size_t *dst_len);
WEIR_API int weir_pcap_reader_keys(const weir_pcap_reader *r, uint8_t *send_key, uint8_t *recv_key);
WEIR_API void weir_pcap_close_read(weir_pcap_reader *r);
WEIR_API size_t weir_pcap_replay(weir_pcap_reader *r, weir_conn *c, const uint8_t *to, size_t to_len,
                                 size_t *accepted);

/* ---- session record and replay ----
 * weir_rec_open starts a recording; the application then calls the weir_rec_* forms of
 * the connection's API, which do the call and write it down (time, bytes, results).
 * weir_replay builds a connection from the recorded configuration in mem (at least
 * weir_replay_size bytes, 16-byte aligned), runs every call again and compares every
 * datagram and event that comes out: 0 when identical, 1 at the first divergence (its
 * record index in at), -1 for a file it cannot read. Keys are in the configuration, so a
 * recording is as sensitive as the session was. */
typedef struct weir_rec weir_rec;
WEIR_API weir_rec *weir_rec_open(const char *path, const weir_config *cfg, uint64_t now_us);
WEIR_API void weir_rec_close(weir_rec *r);
WEIR_API int weir_rec_send(weir_rec *r, weir_conn *c, const weir_msg *m, const void *data, size_t len);
WEIR_API int weir_rec_recv(weir_rec *r, weir_conn *c, const void *datagram, size_t len, uint64_t now_us);
WEIR_API int weir_rec_recv_ecn(weir_rec *r, weir_conn *c, const void *datagram, size_t len, uint64_t now_us,
                               uint32_t ecn);
WEIR_API size_t weir_rec_emit(weir_rec *r, weir_conn *c, void *out, size_t cap, uint64_t now_us);
WEIR_API size_t weir_rec_poll(weir_rec *r, weir_conn *c, weir_event *out, size_t cap);
WEIR_API void weir_rec_conn_close(weir_rec *r, weir_conn *c);
WEIR_API void weir_rec_resume(weir_rec *r, weir_conn *c, uint64_t now_us);
WEIR_API int weir_rec_rotate_keys(weir_rec *r, weir_conn *c);
WEIR_API void weir_rec_set_rate_bounds(weir_rec *r, weir_conn *c, uint64_t min_bps, uint64_t max_bps);
WEIR_API int weir_rec_probe(weir_rec *r, weir_conn *c, uint32_t bytes);
WEIR_API size_t weir_replay_size(const char *path);
WEIR_API int weir_replay(const char *path, void *mem, size_t mem_len, uint64_t *at);

#ifdef __cplusplus
}
#endif

#endif
