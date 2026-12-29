/* libFuzzer harness for the WebSocket layer. The first byte picks the end under test, client or
 * server, and whether the upgrade is already behind it: a server has to answer with a hash of
 * the client's random key, so the input alone never gets a client that far. It also picks
 * the room there is for a datagram, and a start for the request. The rest is what the peer
 * writes on the stream. */
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <unistd.h>

#include "../rt/weir_rt.h"

static weir_rt_listener *listener(void)
{
    static weir_rt_listener *l;
    if (!l) {
        uint8_t any[WEIR_ADDR_MAX];
        l = weir_rt_tcp_listen(any, weir_rt_addr_parse("127.0.0.1:0", any, sizeof any), 1200);
        if (!l) abort();
    }
    return l;
}

/* A reset instead of an orderly close: a run is a connection, and ports would run out. */
static void drop(weir_rt *t)
{
    struct linger now = {1, 0};
    if (!t) return;
    setsockopt(weir_rt_fd(t), SOL_SOCKET, SO_LINGER, &now, sizeof now);
    weir_rt_close(t);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    weir_rt_listener *l = listener();
    static const char request[] = "GET / HTTP/1.1\r\nSec-WebSocket-Key: ";
    uint8_t addr[WEIR_ADDR_MAX], buf[2048] = {0}, small[32], from[WEIR_ADDR_MAX];
    size_t alen = weir_rt_listener_addr(l, addr, sizeof addr), flen, pos = 1;
    weir_rt *client, *server = NULL, *end, *peer;
    bool test_server, open, cramped;
    uint32_t ecn;
    int i;
    if (size == 0) return 0;
    test_server = data[0] & 1;
    open = data[0] & 2;
    cramped = data[0] & 4;
    /* an end that is not under test and need not upgrade is only a stream to write to */
    client = !open && test_server ? weir_rt_tcp_connect(addr, alen, 1200) : weir_rt_ws_connect(addr, alen, "fuzz", "/", 1200);
    for (i = 0; i < 1000 && client && !server; i++)
        server = !open && !test_server ? weir_rt_tcp_accept(l) : weir_rt_ws_accept(l);
    if (!client || !server) goto done;
    for (i = 0; open && i < 1000; i++) { /* each end needs the other to move */
        int c = weir_rt_ws_ready(client), s = weir_rt_ws_ready(server);
        if (c == 1 && s == 1) break;
    }
    end = test_server ? server : client;
    peer = test_server ? client : server;
    if ((data[0] & 8) && write(weir_rt_fd(peer), request, sizeof request - 1) < 0) goto done;
    for (i = 0; i < 64; i++) {
        size_t chunk = size - pos > 200 ? 200 : size - pos;
        if (chunk > 0 && write(weir_rt_fd(peer), data + pos, chunk) < 0) break;
        pos += chunk;
        weir_rt_ws_ready(end);
        while (weir_rt_recv(end, cramped ? small : buf, cramped ? sizeof small : sizeof buf, from, &flen, &ecn) > 0) {
        }
        weir_rt_send(end, buf, 1 + (chunk > 0 ? data[pos - 1] * 5u : 0), addr, alen, WEIR_ECN_NONE);
        while (read(weir_rt_fd(peer), buf, sizeof buf) > 0) {
        } /* the answers are not the point, but must not fill the stream */
        if (pos >= size) break;
    }
done:
    drop(client);
    drop(server);
    return 0;
}
