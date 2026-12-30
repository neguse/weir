/* Internal to proto/: wire primitives and constants shared by its sources and tests. */
#ifndef WEIR_INTERNAL_H
#define WEIR_INTERNAL_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "../ffi/weir.h"

#define WEIR_MAX_RANGES 256 /* ranges in which what arrived is remembered: under heavy loss fewer would forget
                               packets that did arrive, and the peer would send them again */
#define WEIR_NO_TIME UINT64_MAX
#define WEIR_ROOM_RETRY_US 1000 /* no room to send: look for some again after the shortest wait poll() knows */
#define WEIR_NONE UINT32_MAX

/* A data packet is its first byte, the connection id (0..8 bytes, always as many in one direction),
 * the packet number cut to 1..4 bytes, then the frames, sealed. What comes before the frames is their
 * associated data, the packet number is the nonce, and a 16-byte tag comes last. Each direction has
 * its own key. No frame is read before the tag has been verified.
 *
 * First byte: 0b0000_1kpp. Values 8..15 are unassigned in RFC 7983 / RFC 9443 demultiplexing, so
 * Weir can share a port with STUN, DTLS, RTP and QUIC. k = key phase, which tells the two keys of a
 * rotation apart, pp = packet number length - 1.
 * 0b0000_01tt (4..7) are handshake packets, which carry a version. */
#define WEIR_FIRST_SHORT 0x08u
#define WEIR_FIRST_SHORT_MASK 0xF8u
#define WEIR_FIRST_LONG 0x04u
#define WEIR_FIRST_LONG_MASK 0xFCu
#define WEIR_FIRST_KEY_PHASE 0x04u
#define WEIR_FIRST_PN_MASK 0x03u

/* Frames are type (1 byte), length (varint), body. Unknown types are skipped, and still acknowledged. */
#define WEIR_FR_PADDING 0x00u
#define WEIR_FR_PING 0x01u
#define WEIR_FR_ACK 0x02u    /* ranges, delay and ECN counts as in QUIC; the first one in a packet counts */
#define WEIR_FR_CLOSE 0x03u
#define WEIR_FR_MOVED 0x04u /* from the server, to where a datagram came from that is not the client's address */
#define WEIR_FR_FLOW 0x05u  /* body: varint, the total reliable bytes the sender may have sent */
/* 0x10..0x17: low bits below. Body: the lane, the sequence number unless the mode is unreliable, the length of
 * the whole message and the offset of this part if it is a fragment, all varints, then the bytes. */
#define WEIR_FR_MSG 0x10u
#define WEIR_FR_MSG_MASK 0xF8u
#define WEIR_FR_MSG_RELIABLE 0x01u
#define WEIR_FR_MSG_ORDERED 0x02u /* sequenced when unreliable */
#define WEIR_FR_MSG_FRAGMENT 0x04u

typedef struct weir_range {
    uint64_t lo;
    uint64_t hi;
} weir_range;

size_t weir_varint_size(uint64_t v);
size_t weir_varint_write(uint8_t *out, size_t cap, uint64_t v);
size_t weir_varint_read(const uint8_t *in, size_t len, uint64_t *v);

uint32_t weir_pn_len(uint64_t pn, bool has_acked, uint64_t largest_acked);
void weir_pn_write(uint8_t *out, uint64_t pn, uint32_t len);
uint64_t weir_pn_read(const uint8_t *in, uint32_t len);
uint64_t weir_pn_decode(bool has_received, uint64_t largest_received, uint64_t truncated, uint32_t len);

/* Writes a whole ACK frame from descending ranges, as many as fit, with ECN counts
 * (ECT0, ECT1, CE) when ecn is given. 0 if none fit. */
size_t weir_ack_write(uint8_t *out, size_t cap, const weir_range *r, uint32_t n, uint64_t ack_delay_us,
                      const uint64_t *ecn);

typedef struct weir_ack_reader {
    const uint8_t *p;
    size_t len;
    uint64_t largest;
    uint64_t ack_delay_us;
    uint64_t remaining;
    uint64_t first_range;
    uint64_t next_lo;
    uint64_t ecn[3];
    bool first;
    bool has_ecn;
} weir_ack_reader;

int weir_ack_open(weir_ack_reader *r, const uint8_t *body, size_t len);
int weir_ack_next(weir_ack_reader *r, uint64_t *lo, uint64_t *hi);
int weir_ack_ecn(weir_ack_reader *r);

/* Received packet numbers as merged ranges, descending. Overflow drops the lowest
 * range and raises floor: packets below it have unknown status and must be dropped. */
typedef struct weir_rangeset {
    weir_range r[WEIR_MAX_RANGES];
    uint32_t n;
    uint64_t floor;
} weir_rangeset;

bool weir_rangeset_contains(const weir_rangeset *s, uint64_t pn);
void weir_rangeset_insert(weir_rangeset *s, uint64_t pn);

/* ChaCha20 keystream xor (RFC 8439 2.4) and the Poly1305 one-shot MAC (2.5). */
void weir_chacha20_xor(const uint8_t *key, const uint8_t *nonce, uint32_t counter, const uint8_t *in, size_t len,
                       uint8_t *out);
void weir_poly1305(const uint8_t *key, const uint8_t *m, size_t len, uint8_t *tag);
/* The next key of a rotation: one way, so an old key cannot be recovered from a new one. */
void weir_key_next(const uint8_t *key, uint8_t *next);
/* HChaCha20 (draft-irtf-cfrg-xchacha): 32 bytes from a key and 16 bytes, which without the key look random. key and
 * out may be the same. */
void weir_hchacha20(const uint8_t *key, const uint8_t *in16, uint8_t *out);
void weir_xaead_seal(const uint8_t *key, const uint8_t *nonce24, const uint8_t *aad, size_t aad_len,
                     const uint8_t *pt, size_t len, uint8_t *ct, uint8_t *tag);
int weir_xaead_open(const uint8_t *key, const uint8_t *nonce24, const uint8_t *aad, size_t aad_len, const uint8_t *ct,
                    size_t len, const uint8_t *tag, uint8_t *pt);
/* Are these 16 bytes the same? It takes as long wherever they differ. */
bool weir_same16(const uint8_t *a, const uint8_t *b);

/* Little-endian field access for tokens and handshake packets. */
static inline uint32_t weir_ld32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
static inline uint64_t weir_ld64(const uint8_t *p)
{
    return (uint64_t)weir_ld32(p) | ((uint64_t)weir_ld32(p + 4) << 32);
}
static inline void weir_st32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
}
static inline void weir_st64(uint8_t *p, uint64_t v)
{
    weir_st32(p, (uint32_t)v);
    weir_st32(p + 4, (uint32_t)(v >> 32));
}

/* Handshake packets: the first byte 0b0000_01tt, the sender's version u32 and, except in a REQUEST, a sequence number
 * u64. Then, with what is sealed in brackets:
 *   REQUEST    core of the token | salt 16 | zeros
 *   CHALLENGE  [cookie], for a REQUEST, and for a RESPONSE from an address that its cookie is not for
 *   RESPONSE   cookie | salt 16 | [the client's credit u32 | the client's secret 16] | zeros
 *   ACCEPT     [status u8 | the server's version u32 | cid 8 | the server's credit u32], with zeros after a status that
 *              is not 0 but an enum weir_deny_reason
 * The nonce is the sequence number behind a prefix that keeps it apart from the packet numbers of data. */
#define WEIR_HS_REQUEST 0x04u
#define WEIR_HS_CHALLENGE 0x05u
#define WEIR_HS_RESPONSE 0x06u
#define WEIR_HS_ACCEPT 0x07u
#define WEIR_HS_HEADER 13 /* first byte, version u32, sequence u64 */
#define WEIR_NONCE_DATA 0u
#define WEIR_NONCE_CHALLENGE 1u
#define WEIR_NONCE_RESPONSE 2u
#define WEIR_NONCE_ACCEPT 3u
#define WEIR_NONCE_COOKIE 4u
#define WEIR_REQUEST_SIZE 1024  /* requests are padded so a reply never amplifies */
#define WEIR_RESPONSE_SIZE 512
#define WEIR_TOKEN_PRIVATE 140 /* version, client_id, two keys, user data */
#define WEIR_TOKEN_SEALED (WEIR_TOKEN_PRIVATE + 16)
/* What a REQUEST carries of a token, and the token's last part: expire_s u64 | nonce 24 | sealed */
#define WEIR_TOKEN_CORE (8 + 24 + WEIR_TOKEN_SEALED)
/* Token layout: version u32 | client_id u64 | c2s 32 | s2c 32 | core */
#define WEIR_TOK_CLIENT 4
#define WEIR_TOK_C2S 12
#define WEIR_TOK_S2C 44
#define WEIR_TOK_CORE 76
/* Cookie: client_id u64 | c2s 32 | s2c 32 | user data 64 | addr_len u8 | addr 32 | issued_us u64 | token's tag u64 */
#define WEIR_CK_C2S 8
#define WEIR_CK_S2C 40
#define WEIR_CK_USER 72
#define WEIR_CK_ADDR_LEN 136
#define WEIR_CK_ADDR 137
#define WEIR_CK_ISSUED 169
#define WEIR_CK_TOKEN 177
#define WEIR_COOKIE_PLAIN 185
#define WEIR_ACCEPT_BODY (1 + 4 + WEIR_CID_MAX + 4)
/* What a RESPONSE seals: credit u32 | secret 16 */
#define WEIR_RS_SECRET 4
#define WEIR_RESPONSE_BODY (WEIR_RS_SECRET + WEIR_SECRET_SIZE)
#define WEIR_COOKIE_SIZE (8 + WEIR_COOKIE_PLAIN + 16) /* its number, which is its nonce | sealed */
#define WEIR_SALT_SIZE 16   /* random bytes, new for each try */
#define WEIR_SECRET_SIZE 16 /* random bytes, new for each weir_client, which shows them whenever it connects */

/* What takes the place of one of the token's keys in a handshake and in the connection that comes of it. A token can be
 * used more than once, by a client that comes back and at a server that does not know of it, so its own keys seal
 * nothing. With the salt in it, what answered an earlier try does not open. With the cookie in it, every cookie that
 * the server gives out makes a connection with keys of its own. cookie is NULL for what answers a REQUEST. */
void weir_hs_key(const uint8_t *token_key, const uint8_t *salt, const uint8_t *cookie, uint8_t *out);
void weir_hs_nonce(uint8_t *nonce, uint32_t kind, uint64_t seq);
int weir_token_open(const uint8_t *core, const uint8_t *server_key, uint8_t *plain);

/* conn hooks for the handshake layer */
void weir_conn_set_keys(weir_conn *c, const uint8_t *send_key, const uint8_t *recv_key);
void weir_conn_set_remote_cid(weir_conn *c, const uint8_t *cid, uint8_t len);
bool weir_conn_closed(const weir_conn *c);
bool weir_conn_polled_dry(const weir_conn *c);
/* Ends it at once. The peer is not told. */
void weir_conn_end(weir_conn *c);
/* A datagram for an address that is not the client's, but that something from the client has come from. */
size_t weir_conn_tell_moved(weir_conn *c, uint8_t *out, uint64_t now);
/* Byte credit in the handshake: what the peer buffers, told before anything is sent, and what we advertise first. */
void weir_conn_set_peer_credit(weir_conn *c, uint32_t bytes);
uint32_t weir_conn_own_credit(const weir_conn *c);

#endif
