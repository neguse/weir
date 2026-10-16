/* Session record and replay. The recorder sits in front of a connection's API and writes
 * every call with its time and bytes: what the application sent, every datagram fed in,
 * every datagram and event that came out. The connection is deterministic in its
 * inputs, so a replay runs the same calls on a fresh connection and compares what comes
 * out byte for byte: a bug seen once in the field runs again under a debugger. */
#include "rt_internal.h"

#include <stdio.h>

#define REC_MAGIC "WEIRREC1"

enum {
    R_SEND = 1,
    R_RECV = 2,
    R_EMIT = 3,
    R_POLL = 4,
    R_CLOSE = 5,
    R_RESUME = 6,
    R_ROTATE = 7,
    R_BOUNDS = 8,
    R_PROBE = 9
};

struct weir_rec {
    FILE *f;
};

static void put32(FILE *f, uint32_t v) { fwrite(&v, 4, 1, f); }
static void put64(FILE *f, uint64_t v) { fwrite(&v, 8, 1, f); }

static void rec_head(weir_rec *r, uint8_t kind, uint64_t now, uint32_t len)
{
    fputc(kind, r->f);
    put64(r->f, now);
    put32(r->f, len);
}

weir_rec *weir_rec_open(const char *path, const weir_config *cfg, uint64_t now_us)
{
    weir_rec *r;
    if (!path || !cfg) return NULL;
    r = (weir_rec *)calloc(1, sizeof *r);
    if (!r) return NULL;
    r->f = (FILE *)weir_rt_open_private(path); /* the configuration holds the keys */
    if (!r->f) {
        free(r);
        return NULL;
    }
    fwrite(REC_MAGIC, 1, 8, r->f);
    put32(r->f, (uint32_t)sizeof *cfg);
    fwrite(cfg, 1, sizeof *cfg, r->f);
    put64(r->f, now_us);
    return r;
}

void weir_rec_close(weir_rec *r)
{
    if (!r) return;
    fclose(r->f);
    free(r);
}

int weir_rec_send(weir_rec *r, weir_conn *c, const weir_msg *m, const void *data, size_t len)
{
    int rc = weir_send(c, m, data, len);
    if (r && m && len <= UINT32_MAX) {
        rec_head(r, R_SEND, 0, (uint32_t)(sizeof *m + len));
        fwrite(m, 1, sizeof *m, r->f);
        if (len) fwrite(data, 1, len, r->f);
        put32(r->f, (uint32_t)rc);
    }
    return rc;
}

int weir_rec_recv_ecn(weir_rec *r, weir_conn *c, const void *datagram, size_t len, uint64_t now_us, uint32_t ecn)
{
    int rc = weir_recv_ecn(c, datagram, len, now_us, ecn);
    if (r && len <= UINT32_MAX) {
        rec_head(r, R_RECV, now_us, (uint32_t)len);
        put32(r->f, ecn);
        if (len) fwrite(datagram, 1, len, r->f);
        put32(r->f, (uint32_t)rc);
    }
    return rc;
}

int weir_rec_recv(weir_rec *r, weir_conn *c, const void *datagram, size_t len, uint64_t now_us)
{
    return weir_rec_recv_ecn(r, c, datagram, len, now_us, WEIR_ECN_NONE);
}

size_t weir_rec_emit(weir_rec *r, weir_conn *c, void *out, size_t cap, uint64_t now_us)
{
    size_t n = weir_emit(c, out, cap, now_us);
    if (r) {
        rec_head(r, R_EMIT, now_us, (uint32_t)n);
        put32(r->f, (uint32_t)cap);
        if (n) fwrite(out, 1, n, r->f);
    }
    return n;
}

size_t weir_rec_poll(weir_rec *r, weir_conn *c, weir_event *out, size_t cap)
{
    size_t n = weir_poll(c, out, cap);
    if (r) {
        const uint8_t *base = weir_recv_base(c);
        size_t i;
        rec_head(r, R_POLL, 0, (uint32_t)n);
        put32(r->f, (uint32_t)cap);
        for (i = 0; i < n; i++) {
            fwrite(&out[i], 1, sizeof out[i], r->f);
            if (out[i].type == WEIR_EV_MESSAGE) fwrite(base + out[i].offset, 1, out[i].length, r->f);
        }
    }
    return n;
}

void weir_rec_conn_close(weir_rec *r, weir_conn *c)
{
    weir_conn_close(c);
    if (r) rec_head(r, R_CLOSE, 0, 0);
}

void weir_rec_resume(weir_rec *r, weir_conn *c, uint64_t now_us)
{
    weir_conn_resume(c, now_us);
    if (r) rec_head(r, R_RESUME, now_us, 0);
}

int weir_rec_rotate_keys(weir_rec *r, weir_conn *c)
{
    int rc = weir_conn_rotate_keys(c);
    if (r) {
        rec_head(r, R_ROTATE, 0, 0);
        put32(r->f, (uint32_t)rc);
    }
    return rc;
}

void weir_rec_set_rate_bounds(weir_rec *r, weir_conn *c, uint64_t min_bps, uint64_t max_bps)
{
    weir_set_rate_bounds(c, min_bps, max_bps);
    if (r) {
        rec_head(r, R_BOUNDS, 0, 16);
        put64(r->f, min_bps);
        put64(r->f, max_bps);
    }
}

int weir_rec_probe(weir_rec *r, weir_conn *c, uint32_t bytes)
{
    int rc = weir_probe(c, bytes);
    if (r) {
        rec_head(r, R_PROBE, 0, 4);
        put32(r->f, bytes);
        put32(r->f, (uint32_t)rc);
    }
    return rc;
}

/* ---- replay ---- */

static bool get32(FILE *f, uint32_t *v) { return fread(v, 4, 1, f) == 1; }
static bool get64(FILE *f, uint64_t *v) { return fread(v, 8, 1, f) == 1; }

static bool read_config(FILE *f, weir_config *cfg, uint64_t *start)
{
    char magic[8];
    uint32_t n;
    if (fread(magic, 1, 8, f) != 8 || memcmp(magic, REC_MAGIC, 8) != 0) return false;
    if (!get32(f, &n) || n != sizeof *cfg) return false;
    if (fread(cfg, 1, sizeof *cfg, f) != sizeof *cfg) return false;
    return get64(f, start);
}

size_t weir_replay_size(const char *path)
{
    FILE *f = path ? fopen(path, "rb") : NULL;
    weir_config cfg;
    uint64_t start;
    size_t n = 0;
    if (!f) return 0;
    if (read_config(f, &cfg, &start)) n = weir_conn_size(&cfg);
    fclose(f);
    return n;
}

int weir_replay(const char *path, void *mem, size_t mem_len, uint64_t *at)
{
    FILE *f = path ? fopen(path, "rb") : NULL;
    weir_config cfg;
    weir_conn *c = NULL;
    uint8_t *data = NULL, *out = NULL;
    weir_event *evs = NULL;
    size_t data_cap = 65536 + sizeof(weir_msg), out_cap, evs_cap;
    uint64_t index = 0, start;
    int result = -1;
    if (!f) return -1;
    if (!read_config(f, &cfg, &start)) goto done;
    out_cap = cfg.max_mtu > cfg.mtu ? cfg.max_mtu : cfg.mtu;
    evs_cap = cfg.max_messages + cfg.max_recv_messages + 1;
    data = (uint8_t *)malloc(data_cap);
    out = (uint8_t *)malloc(out_cap);
    evs = (weir_event *)malloc(evs_cap * sizeof *evs);
    if (!data || !out || !evs) goto done;
    c = weir_conn_init(mem, mem_len, &cfg, start);
    if (!c) goto done;
    for (;;) {
        int kind = fgetc(f);
        uint64_t now;
        uint32_t len, cap, rc, want;
        if (kind == EOF) {
            result = 0;
            break;
        }
        if (!get64(f, &now) || !get32(f, &len)) break;
        result = 1; /* a divergence unless the record says otherwise */
        switch (kind) {
        case R_SEND: {
            weir_msg m;
            if (len < sizeof m || len > data_cap || fread(data, 1, len, f) != len || !get32(f, &rc)) goto done;
            memcpy(&m, data, sizeof m);
            if ((uint32_t)weir_send(c, &m, data + sizeof m, len - sizeof m) != rc) goto diverged;
            break;
        }
        case R_RECV: {
            uint32_t ecn;
            if (!get32(f, &ecn) || len > data_cap || fread(data, 1, len, f) != len || !get32(f, &rc)) goto done;
            if ((uint32_t)weir_recv_ecn(c, data, len, now, ecn) != rc) goto diverged;
            break;
        }
        case R_EMIT: {
            size_t n;
            if (!get32(f, &cap) || len > data_cap || fread(data, 1, len, f) != len) goto done;
            n = weir_emit(c, out, cap < out_cap ? cap : out_cap, now);
            if (n != len || (n && memcmp(out, data, n) != 0)) goto diverged;
            break;
        }
        case R_POLL: {
            size_t n, i;
            const uint8_t *base = weir_recv_base(c);
            if (!get32(f, &cap)) goto done;
            n = weir_poll(c, evs, cap < evs_cap ? cap : evs_cap);
            if (n != len) goto diverged;
            for (i = 0; i < n; i++) {
                weir_event e;
                if (fread(&e, 1, sizeof e, f) != sizeof e) goto done;
                if (memcmp(&e, &evs[i], sizeof e) != 0) goto diverged;
                if (e.type == WEIR_EV_MESSAGE) {
                    if (e.length > data_cap || fread(data, 1, e.length, f) != e.length) goto done;
                    if (memcmp(data, base + e.offset, e.length) != 0) goto diverged;
                }
            }
            break;
        }
        case R_CLOSE:
            weir_conn_close(c);
            break;
        case R_RESUME:
            weir_conn_resume(c, now);
            break;
        case R_ROTATE:
            if (!get32(f, &rc)) goto done;
            if ((uint32_t)weir_conn_rotate_keys(c) != rc) goto diverged;
            break;
        case R_BOUNDS: {
            uint64_t lo, hi;
            if (!get64(f, &lo) || !get64(f, &hi)) goto done;
            weir_set_rate_bounds(c, lo, hi);
            break;
        }
        case R_PROBE:
            if (!get32(f, &want) || !get32(f, &rc)) goto done;
            if ((uint32_t)weir_probe(c, want) != rc) goto diverged;
            break;
        default:
            goto done;
        }
        index++;
    }
    if (result != 0) result = -1; /* a truncated file */
    goto done;
diverged:
    result = 1;
done:
    if (at) *at = index;
    free(data);
    free(out);
    free(evs);
    fclose(f);
    return result;
}
