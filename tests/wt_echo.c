/* A WebTransport echo server for the browser check (tests/wt_browser.sh): listens on the
 * given address with a fresh self-signed certificate, prints the port and the
 * certificate's SHA-256, echoes every datagram of every session, and exits when a
 * session ends or the timeout passes. Not a test by itself. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <windows.h>
#else
#include <poll.h>
#endif

#include "../rt/weir_rt.h"

#define SESSIONS 8

int main(int argc, char **argv)
{
    const char *bind = argc > 1 ? argv[1] : "127.0.0.1:0";
    int timeout_s = argc > 2 ? atoi(argv[2]) : 30;
    static char cert[4096], key[4096];
    uint8_t hash[32], addr[WEIR_ADDR_MAX], buf[2048], from[WEIR_ADDR_MAX];
    size_t alen, flen, i;
    weir_rt_wt_listener *l;
    weir_rt *sessions[SESSIONS] = {0};
    uint64_t deadline;
    int echoed = 0, ended = 0;
    if (weir_rt_wt_selfsigned("localhost", cert, sizeof cert, key, sizeof key, hash) != 0) {
        fprintf(stderr, "wt_echo: WebTransport is not built in\n");
        return 2;
    }
    alen = weir_rt_addr_parse(bind, addr, sizeof addr);
    l = alen ? weir_rt_wt_listen(addr, alen, cert, key, 0) : NULL;
    if (!l) {
        fprintf(stderr, "wt_echo: cannot listen on %s\n", bind);
        return 2;
    }
    alen = weir_rt_wt_listener_addr(l, addr, sizeof addr);
    printf("port=%u hash=", ((unsigned)addr[1] << 8) | addr[2]);
    for (i = 0; i < 32; i++) printf("%02x", hash[i]);
    printf("\n");
    fflush(stdout);
    deadline = weir_rt_now_us() + (uint64_t)timeout_s * 1000000u;
    while (!ended && weir_rt_now_us() < deadline) {
        weir_rt *s = weir_rt_wt_accept(l);
        if (s) {
            for (i = 0; i < SESSIONS && sessions[i]; i++) {
            }
            if (i < SESSIONS) {
                sessions[i] = s;
                printf("session %u open\n", (unsigned)i);
                fflush(stdout);
            } else {
                weir_rt_close(s);
            }
        }
        for (i = 0; i < SESSIONS; i++) {
            int n;
            if (!sessions[i]) continue;
            while ((n = weir_rt_recv(sessions[i], buf, sizeof buf, from, &flen, NULL)) > 0) {
                if (weir_rt_send(sessions[i], buf, (size_t)n, from, flen, WEIR_ECN_NONE) == 0) echoed++;
            }
            if (n < 0) {
                printf("session %u closed\n", (unsigned)i);
                fflush(stdout);
                weir_rt_close(sessions[i]);
                sessions[i] = NULL;
                ended = 1;
            }
        }
#ifdef _WIN32
        Sleep(2);
#else
        poll(NULL, 0, 2);
#endif
    }
    for (i = 0; i < SESSIONS; i++)
        if (sessions[i]) weir_rt_close(sessions[i]);
    weir_rt_wt_listener_close(l);
    printf("echoed=%d\n", echoed);
    return 0;
}
