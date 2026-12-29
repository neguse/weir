/* libFuzzer harness for the pcap-ng reader. The first byte picks what the rest is: a whole
 * file, or damage to a capture our own writer made. Hardly any input gets past the first
 * block of a file by itself, and the packets behind it are what the reader takes apart. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "../rt/weir_rt.h"

static uint8_t good[2048];
static size_t good_len;
static char path[64];

static void make_good(void)
{
    uint8_t v4[WEIR_ADDR_MAX], v6[WEIR_ADDR_MAX], key[32] = {7}, body[300] = {0};
    size_t l4 = weir_rt_addr_parse("127.0.0.1:4433", v4, sizeof v4), l6 = weir_rt_addr_parse("[::1]:4433", v6, sizeof v6);
    weir_pcap *p;
    FILE *f;
    snprintf(path, sizeof path, "/tmp/weir_fuzz_pcap_%d", (int)getpid());
    p = weir_pcap_open(path, "fuzz");
    if (!p || weir_pcap_write(p, 1, body, 40, v4, l4, v4, l4) != 0 || weir_pcap_keys(p, key, key) != 0 ||
        weir_pcap_write(p, 2, body, sizeof body, v6, l6, v6, l6) != 0 || weir_pcap_write(p, 3, body, 1, v4, l4, v4, l4) != 0)
        abort();
    weir_pcap_close(p);
    f = fopen(path, "rb");
    if (!f) abort();
    good_len = fread(good, 1, sizeof good, f);
    fclose(f);
    if (good_len == 0 || good_len == sizeof good) abort();
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    FILE *f;
    weir_pcap_reader *r;
    uint8_t file[sizeof good], buf[256], src[WEIR_ADDR_MAX], dst[WEIR_ADDR_MAX], k1[32], k2[32];
    size_t len, sl, dl;
    uint64_t ts;
    int n = 0;
    if (good_len == 0) make_good();
    if (size == 0) return 0;
    f = fopen(path, "wb");
    if (!f) return 0;
    if (data[0] & 1) {
        fwrite(data + 1, 1, size - 1, f);
    } else {
        memcpy(file, good, good_len);
        for (data++, size--; size >= 3; data += 3, size -= 3)
            file[(data[0] | (size_t)data[1] << 8) % good_len] = data[2];
        if (size == 2) {
            fwrite(file, 1, (data[0] | (size_t)data[1] << 8) % good_len, f); /* cut short */
        } else {
            fwrite(file, 1, good_len, f);
            if (size == 1) { /* and on: a damaged length finds more than the reader has room for */
                fseek(f, 1 << 17, SEEK_CUR);
                fputc(0, f);
            }
        }
    }
    fclose(f);
    r = weir_pcap_open_read(path);
    if (r) {
        while (n < 10000 && weir_pcap_next(r, &ts, buf, sizeof buf, &len, src, &sl, dst, &dl) == 1) n++;
        weir_pcap_reader_keys(r, k1, k2);
        weir_pcap_close_read(r);
    }
    remove(path);
    return 0;
}
