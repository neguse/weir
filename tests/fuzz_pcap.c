/* libFuzzer harness for the pcap-ng reader: the input is the file. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "../rt/weir_rt.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    char path[64];
    FILE *f;
    weir_pcap_reader *r;
    uint8_t buf[2048], src[WEIR_ADDR_MAX], dst[WEIR_ADDR_MAX], k1[32], k2[32];
    size_t len, sl, dl;
    uint64_t ts;
    int n = 0;
    snprintf(path, sizeof path, "/tmp/weir_fuzz_pcap_%d", (int)getpid());
    f = fopen(path, "wb");
    if (!f) return 0;
    fwrite(data, 1, size, f);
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
