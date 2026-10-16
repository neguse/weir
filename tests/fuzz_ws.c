/* libFuzzer harness for the WebSocket layer: the input is what the peer wrote on the
 * stream, first as the upgrade response to a client, then as frames. */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <fcntl.h>
#include <sys/socket.h>
#include <unistd.h>

#include "../rt/weir_rt.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    int sv[2];
    uint8_t addr[WEIR_ADDR_MAX], buf[2048], from[WEIR_ADDR_MAX];
    size_t alen = weir_rt_addr_parse("127.0.0.1:1", addr, sizeof addr), flen, pos = 0;
    uint32_t ecn;
    weir_rt *t;
    int i;
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0) return 0;
    fcntl(sv[0], F_SETFL, fcntl(sv[0], F_GETFL, 0) | O_NONBLOCK);
    fcntl(sv[1], F_SETFL, fcntl(sv[1], F_GETFL, 0) | O_NONBLOCK);
    /* a client transport whose "server" is the other end of the pair */
    t = weir_rt_ws_connect(addr, alen, "fuzz", "/", 1200);
    if (!t) {
        close(sv[0]);
        close(sv[1]);
        return 0;
    }
    /* swap the connecting socket for our pair end: the upgrade request goes to sv[1] */
    close(weir_rt_fd(t));
    dup2(sv[0], weir_rt_fd(t));
    close(sv[0]);
    for (i = 0; i < 64; i++) {
        size_t chunk = size - pos > 200 ? 200 : size - pos;
        uint8_t sink[4096];
        if (chunk > 0) {
            if (write(sv[1], data + pos, chunk) < 0) break;
            pos += chunk;
        }
        while (read(sv[1], sink, sizeof sink) > 0) {
        } /* drain what the client wrote, blocking is avoided by the pair's buffer */
        weir_rt_ws_ready(t);
        while (weir_rt_recv(t, buf, sizeof buf, from, &flen, &ecn) > 0) {
        }
        weir_rt_send(t, "x", 1, addr, alen, WEIR_ECN_NONE);
        if (pos >= size) break;
    }
    weir_rt_close(t);
    close(sv[1]);
    return 0;
}
