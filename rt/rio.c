/* Windows registered I/O for a UDP transport: buffers registered once, receives kept
 * posted on a request queue, completions dequeued in batches without a system call per
 * datagram. It opens nowhere so far, and the plain path stays in use. Windows 8 and later
 * have the extension, but no request queue for a socket that was made without
 * WSA_FLAG_REGISTERED_IO, and with it the socket refuses sendto, recvfrom, WSAPoll and
 * non-blocking mode: this needs a socket of its own, not that of a weir_rt. */
#include "rt_internal.h"

#if defined(_WIN32) && (_WIN32_WINNT >= 0x0602)
#include <mswsock.h>

/* The registered I/O declarations of the Windows SDK (mswsockdef.h); mingw-w64 does not
 * ship them, so they are spelled out here as the SDK defines them. */
#ifndef WSAID_MULTIPLE_RIO
typedef PVOID RIO_BUFFERID, *PRIO_BUFFERID;
typedef PVOID RIO_CQ, *PRIO_CQ;
typedef PVOID RIO_RQ, *PRIO_RQ;
#define RIO_INVALID_BUFFERID ((RIO_BUFFERID)(ULONG_PTR)0xFFFFFFFF)
#define RIO_INVALID_CQ ((RIO_CQ)0)
#define RIO_INVALID_RQ ((RIO_RQ)0)
#define RIO_CORRUPT_CQ 0xFFFFFFFF
typedef struct _RIO_BUF {
    RIO_BUFFERID BufferId;
    ULONG Offset;
    ULONG Length;
} RIO_BUF, *PRIO_BUF;
typedef struct _RIORESULT {
    LONG Status;
    ULONG BytesTransferred;
    ULONGLONG SocketContext;
    ULONGLONG RequestContext;
} RIORESULT, *PRIORESULT;
typedef struct _RIO_NOTIFICATION_COMPLETION *PRIO_NOTIFICATION_COMPLETION;
typedef BOOL(WINAPI *LPFN_RIORECEIVE)(RIO_RQ, PRIO_BUF, ULONG, DWORD, PVOID);
typedef BOOL(WINAPI *LPFN_RIORECEIVEEX)(RIO_RQ, PRIO_BUF, ULONG, PRIO_BUF, PRIO_BUF, PRIO_BUF, PRIO_BUF, DWORD, PVOID);
typedef BOOL(WINAPI *LPFN_RIOSEND)(RIO_RQ, PRIO_BUF, ULONG, DWORD, PVOID);
typedef BOOL(WINAPI *LPFN_RIOSENDEX)(RIO_RQ, PRIO_BUF, ULONG, PRIO_BUF, PRIO_BUF, PRIO_BUF, PRIO_BUF, DWORD, PVOID);
typedef VOID(WINAPI *LPFN_RIOCLOSECOMPLETIONQUEUE)(RIO_CQ);
typedef RIO_CQ(WINAPI *LPFN_RIOCREATECOMPLETIONQUEUE)(DWORD, PRIO_NOTIFICATION_COMPLETION);
typedef RIO_RQ(WINAPI *LPFN_RIOCREATEREQUESTQUEUE)(SOCKET, ULONG, ULONG, ULONG, ULONG, RIO_CQ, RIO_CQ, PVOID);
typedef ULONG(WINAPI *LPFN_RIODEQUEUECOMPLETION)(RIO_CQ, PRIORESULT, ULONG);
typedef VOID(WINAPI *LPFN_RIODEREGISTERBUFFER)(RIO_BUFFERID);
typedef INT(WINAPI *LPFN_RIONOTIFY)(RIO_CQ);
typedef RIO_BUFFERID(WINAPI *LPFN_RIOREGISTERBUFFER)(PCHAR, DWORD);
typedef BOOL(WINAPI *LPFN_RIORESIZECOMPLETIONQUEUE)(RIO_CQ, DWORD);
typedef BOOL(WINAPI *LPFN_RIORESIZEREQUESTQUEUE)(RIO_RQ, DWORD, DWORD);
typedef struct _RIO_EXTENSION_FUNCTION_TABLE {
    DWORD cbSize;
    LPFN_RIORECEIVE RIOReceive;
    LPFN_RIORECEIVEEX RIOReceiveEx;
    LPFN_RIOSEND RIOSend;
    LPFN_RIOSENDEX RIOSendEx;
    LPFN_RIOCLOSECOMPLETIONQUEUE RIOCloseCompletionQueue;
    LPFN_RIOCREATECOMPLETIONQUEUE RIOCreateCompletionQueue;
    LPFN_RIOCREATEREQUESTQUEUE RIOCreateRequestQueue;
    LPFN_RIODEQUEUECOMPLETION RIODequeueCompletion;
    LPFN_RIODEREGISTERBUFFER RIODeregisterBuffer;
    LPFN_RIONOTIFY RIONotify;
    LPFN_RIOREGISTERBUFFER RIORegisterBuffer;
    LPFN_RIORESIZECOMPLETIONQUEUE RIOResizeCompletionQueue;
    LPFN_RIORESIZEREQUESTQUEUE RIOResizeRequestQueue;
} RIO_EXTENSION_FUNCTION_TABLE;
#define WSAID_MULTIPLE_RIO {0x8509e081, 0x96dd, 0x4005, {0xb1, 0x65, 0x9e, 0x2e, 0xe8, 0xc7, 0x9e, 0x3f}}
#endif
#ifndef SIO_GET_MULTIPLE_EXTENSION_FUNCTION_POINTER
#define SIO_GET_MULTIPLE_EXTENSION_FUNCTION_POINTER _WSAIORW(IOC_WS2, 36)
#endif

#define RIO_SLOTS_MAX 1024

typedef struct rio_slot {
    RIO_BUF data;
    RIO_BUF addr;
    bool busy;
} rio_slot;

struct weir_rt_rio {
    weir_rt *t;
    RIO_EXTENSION_FUNCTION_TABLE fn;
    RIO_CQ cq;
    RIO_RQ rq;
    RIO_BUFFERID data_id;
    RIO_BUFFERID addr_id;
    uint8_t *data;
    uint8_t *addrs; /* SOCKADDR_INET per slot */
    rio_slot *recv;
    rio_slot *send;
    uint32_t nrecv, nsend;
};

static bool rio_post_recv(weir_rt_rio *r, uint32_t i)
{
    rio_slot *s = &r->recv[i];
    if (!r->fn.RIOReceiveEx(r->rq, &s->data, 1, NULL, &s->addr, NULL, NULL, 0, (PVOID)(uintptr_t)i)) return false;
    s->busy = true;
    return true;
}

weir_rt_rio *weir_rt_rio_open(weir_rt *t, uint32_t entries)
{
    weir_rt_rio *r;
    GUID guid = WSAID_MULTIPLE_RIO;
    DWORD bytes = 0;
    uint32_t i, nrecv, nsend;
    size_t data_len, addr_len;
    if (!t || entries < 4 || entries > RIO_SLOTS_MAX) return NULL;
    (void)guid;
    r = (weir_rt_rio *)calloc(1, sizeof *r);
    if (!r) return NULL;
    r->t = t;
    if (WSAIoctl(t->fd, SIO_GET_MULTIPLE_EXTENSION_FUNCTION_POINTER, &guid, sizeof guid, &r->fn, sizeof r->fn, &bytes,
                 NULL, NULL) != 0) {
        free(r);
        return NULL; /* no registered I/O on this system */
    }
    nrecv = entries / 2;
    nsend = entries - nrecv;
    data_len = (size_t)t->mtu * entries;
    addr_len = sizeof(struct sockaddr_storage) * entries;
    r->data = (uint8_t *)VirtualAlloc(NULL, data_len, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    r->addrs = (uint8_t *)VirtualAlloc(NULL, addr_len, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    r->recv = (rio_slot *)calloc(nrecv, sizeof(rio_slot));
    r->send = (rio_slot *)calloc(nsend, sizeof(rio_slot));
    if (!r->data || !r->addrs || !r->recv || !r->send) goto fail;
    r->data_id = r->fn.RIORegisterBuffer((PCHAR)r->data, (DWORD)data_len);
    r->addr_id = r->fn.RIORegisterBuffer((PCHAR)r->addrs, (DWORD)addr_len);
    if (r->data_id == RIO_INVALID_BUFFERID || r->addr_id == RIO_INVALID_BUFFERID) goto fail;
    r->fn.cbSize = sizeof r->fn;
    r->cq = r->fn.RIOCreateCompletionQueue(entries, NULL);
    if (r->cq == RIO_INVALID_CQ) goto fail;
    r->rq = r->fn.RIOCreateRequestQueue(t->fd, nrecv, 1, nsend, 1, r->cq, r->cq, NULL);
    if (r->rq == RIO_INVALID_RQ) goto fail;
    r->nrecv = nrecv;
    r->nsend = nsend;
    for (i = 0; i < entries; i++) {
        rio_slot *s = i < nrecv ? &r->recv[i] : &r->send[i - nrecv];
        s->data.BufferId = r->data_id;
        s->data.Offset = (ULONG)((size_t)t->mtu * i);
        s->data.Length = t->mtu;
        s->addr.BufferId = r->addr_id;
        s->addr.Offset = (ULONG)(sizeof(struct sockaddr_storage) * i);
        s->addr.Length = sizeof(struct sockaddr_storage);
    }
    for (i = 0; i < nrecv; i++)
        if (!rio_post_recv(r, i)) goto fail;
    return r;
fail:
    weir_rt_rio_close(r);
    return NULL;
}

void weir_rt_rio_close(weir_rt_rio *r)
{
    if (!r) return;
    if (r->rq != RIO_INVALID_RQ && r->rq) { /* request queues go with the socket */
    }
    if (r->cq && r->cq != RIO_INVALID_CQ) r->fn.RIOCloseCompletionQueue(r->cq);
    if (r->data_id && r->data_id != RIO_INVALID_BUFFERID) r->fn.RIODeregisterBuffer(r->data_id);
    if (r->addr_id && r->addr_id != RIO_INVALID_BUFFERID) r->fn.RIODeregisterBuffer(r->addr_id);
    if (r->data) VirtualFree(r->data, 0, MEM_RELEASE);
    if (r->addrs) VirtualFree(r->addrs, 0, MEM_RELEASE);
    free(r->recv);
    free(r->send);
    free(r);
}

size_t weir_rt_rio_recv_batch(weir_rt_rio *r, uint8_t *bufs, size_t *lens, uint8_t *addrs, size_t *addr_lens,
                              uint32_t *ecns, size_t count)
{
    RIORESULT results[64];
    ULONG n, i;
    size_t out = 0;
    if (!r) return 0;
    n = r->fn.RIODequeueCompletion(r->cq, results, count < 64 ? (ULONG)count : 64);
    if (n == RIO_CORRUPT_CQ) return 0;
    for (i = 0; i < n; i++) {
        uintptr_t slot = (uintptr_t)results[i].RequestContext;
        if (slot < r->nrecv) {
            rio_slot *s = &r->recv[slot];
            if (results[i].Status == 0 && out < count) {
                size_t len = results[i].BytesTransferred;
                if (len > r->t->mtu) len = r->t->mtu;
                memcpy(bufs + out * r->t->mtu, r->data + s->data.Offset, len);
                lens[out] = len;
                addr_lens[out] =
                    weir_rt_from_sockaddr((struct sockaddr *)(r->addrs + s->addr.Offset), addrs + out * WEIR_ADDR_MAX,
                                          WEIR_ADDR_MAX);
                ecns[out] = WEIR_ECN_NONE;
                out++;
            }
            rio_post_recv(r, (uint32_t)slot);
        } else if (slot - r->nrecv < r->nsend) {
            r->send[slot - r->nrecv].busy = false;
        }
    }
    return out;
}

size_t weir_rt_rio_send_batch(weir_rt_rio *r, const uint8_t *bufs, const size_t *lens, const uint8_t *addrs,
                              const size_t *addr_lens, size_t count)
{
    size_t i, n = 0;
    uint32_t k = 0;
    if (!r) return 0;
    for (i = 0; i < count; i++) {
        rio_slot *s;
        struct sockaddr_storage ss;
        size_t sl;
        while (k < r->nsend && r->send[k].busy) k++;
        if (k == r->nsend || lens[i] > r->t->mtu) break;
        s = &r->send[k];
        sl = weir_rt_to_sockaddr(addrs + i * WEIR_ADDR_MAX, addr_lens[i], r->t->v6, &ss);
        if (sl == 0) break;
        memcpy(r->data + s->data.Offset, bufs + i * r->t->mtu, lens[i]);
        memcpy(r->addrs + s->addr.Offset, &ss, sl);
        s->data.Length = (ULONG)lens[i];
        if (!r->fn.RIOSendEx(r->rq, &s->data, 1, NULL, &s->addr, NULL, NULL, 0, (PVOID)(uintptr_t)(r->nrecv + k)))
            break;
        s->busy = true;
        n++;
        k++;
    }
    return n;
}

#else /* not Windows 8+: no registered I/O */

weir_rt_rio *weir_rt_rio_open(weir_rt *t, uint32_t entries)
{
    (void)t, (void)entries;
    return NULL;
}
void weir_rt_rio_close(weir_rt_rio *r) { (void)r; }
size_t weir_rt_rio_recv_batch(weir_rt_rio *r, uint8_t *bufs, size_t *lens, uint8_t *addrs, size_t *addr_lens,
                              uint32_t *ecns, size_t count)
{
    (void)r, (void)bufs, (void)lens, (void)addrs, (void)addr_lens, (void)ecns, (void)count;
    return 0;
}
size_t weir_rt_rio_send_batch(weir_rt_rio *r, const uint8_t *bufs, const size_t *lens, const uint8_t *addrs,
                              const size_t *addr_lens, size_t count)
{
    (void)r, (void)bufs, (void)lens, (void)addrs, (void)addr_lens, (void)count;
    return 0;
}

#endif
