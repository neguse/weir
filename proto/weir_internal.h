/* Internal to proto/: wire primitives and constants shared by its sources and tests. */
#ifndef WEIR_INTERNAL_H
#define WEIR_INTERNAL_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "../ffi/weir.h"

#define WEIR_MAX_RANGES 256
#define WEIR_NO_TIME UINT64_MAX
#define WEIR_NONE UINT32_MAX

/* First byte of a data packet: 0b0000_1kpp. Values 8..15 are unassigned in
 * RFC 7983 / RFC 9443 demultiplexing, so Weir can share a port with STUN, DTLS,
 * RTP and QUIC. k = key phase (reserved, must be 0), pp = packet number length - 1.
 * 0b0000_01tt (4..7) is reserved for handshake packets that carry a version. */
#define WEIR_FIRST_SHORT 0x08u
#define WEIR_FIRST_SHORT_MASK 0xF8u
#define WEIR_FIRST_LONG 0x04u
#define WEIR_FIRST_LONG_MASK 0xFCu
#define WEIR_FIRST_KEY_PHASE 0x04u
#define WEIR_FIRST_PN_MASK 0x03u

/* Frames are type (1 byte), length (varint), body. Unknown types are skipped. */
#define WEIR_FR_PADDING 0x00u
#define WEIR_FR_PING 0x01u
#define WEIR_FR_ACK 0x02u
#define WEIR_FR_MSG 0x10u /* 0x10..0x17: low bits below */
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

/* Writes a whole ACK frame from descending ranges, as many as fit. 0 if none fit. */
size_t weir_ack_write(uint8_t *out, size_t cap, const weir_range *r, uint32_t n, uint64_t ack_delay_us);

typedef struct weir_ack_reader {
    const uint8_t *p;
    size_t len;
    uint64_t largest;
    uint64_t ack_delay_us;
    uint64_t remaining;
    uint64_t first_range;
    uint64_t next_lo;
    bool first;
} weir_ack_reader;

int weir_ack_open(weir_ack_reader *r, const uint8_t *body, size_t len);
int weir_ack_next(weir_ack_reader *r, uint64_t *lo, uint64_t *hi);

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

#endif
