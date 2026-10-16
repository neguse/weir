/* io_uring path for a UDP transport on Linux: receives and sends are queued to the ring
 * and completed in batches, one system call for many datagrams and none when the ring
 * is already busy. Raw syscalls, no liburing. Elsewhere every entry point says no. */
#include "rt_internal.h"

#ifdef __linux__
#include <linux/io_uring.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>

#ifndef IORING_OP_RECVMSG
#define WEIR_NO_URING 1
#endif
#else
#define WEIR_NO_URING 1
#endif

#ifndef WEIR_NO_URING

typedef struct slot {
    struct msghdr msg;
    struct iovec iov;
    struct sockaddr_storage name;
    uint8_t ctl[64];
    uint8_t *buf;
    bool busy;
} slot;

struct weir_rt_uring {
    weir_rt *t;
    int ring_fd;
    uint32_t entries;
    /* submission queue */
    uint8_t *sq_ptr;
    size_t sq_len;
    uint32_t *sq_head, *sq_tail, *sq_mask, *sq_array, *sq_flags;
    struct io_uring_sqe *sqes;
    size_t sqes_len;
    /* completion queue */
    uint8_t *cq_ptr;
    size_t cq_len;
    uint32_t *cq_head, *cq_tail, *cq_mask;
    struct io_uring_cqe *cqes;
    bool single_mmap;
    /* receive slots stay posted; send slots are freed by their completions */
    slot *rslots;
    slot *sslots;
    uint32_t nrecv, nsend;
    uint32_t pending_recv; /* posted and not yet completed */
    uint32_t ready_recv;   /* completed, waiting to be handed out */
    uint32_t *ready;       /* indices of completed receive slots */
    int32_t *ready_res;
    uint32_t *ecn_cache;
};

static int sys_setup(uint32_t entries, struct io_uring_params *p) { return (int)syscall(__NR_io_uring_setup, entries, p); }

static int sys_enter(int fd, uint32_t to_submit, uint32_t min_complete, uint32_t flags)
{
    return (int)syscall(__NR_io_uring_enter, fd, to_submit, min_complete, flags, NULL, 0);
}

static struct io_uring_sqe *get_sqe(weir_rt_uring *u)
{
    uint32_t tail = *u->sq_tail, head;
    __atomic_load(u->sq_head, &head, __ATOMIC_ACQUIRE);
    if (tail - head >= u->entries) return NULL;
    return &u->sqes[tail & *u->sq_mask];
}

static void push_sqe(weir_rt_uring *u)
{
    uint32_t tail = *u->sq_tail;
    u->sq_array[tail & *u->sq_mask] = tail & *u->sq_mask;
    tail++;
    __atomic_store(u->sq_tail, &tail, __ATOMIC_RELEASE);
}

static void post_recv(weir_rt_uring *u, uint32_t i)
{
    slot *s = &u->rslots[i];
    struct io_uring_sqe *sqe = get_sqe(u);
    if (!sqe) return;
    memset(sqe, 0, sizeof *sqe);
    s->iov.iov_base = s->buf;
    s->iov.iov_len = u->t->mtu;
    memset(&s->msg, 0, sizeof s->msg);
    s->msg.msg_name = &s->name;
    s->msg.msg_namelen = sizeof s->name;
    s->msg.msg_iov = &s->iov;
    s->msg.msg_iovlen = 1;
    s->msg.msg_control = s->ctl;
    s->msg.msg_controllen = sizeof s->ctl;
    sqe->opcode = IORING_OP_RECVMSG;
    sqe->fd = (int)u->t->fd;
    sqe->addr = (uint64_t)(uintptr_t)&s->msg;
    sqe->len = 1;
    sqe->user_data = i; /* receive slots: 0..nrecv-1 */
    push_sqe(u);
    s->busy = true;
    u->pending_recv++;
}

static uint32_t ecn_of(struct msghdr *msg)
{
    struct cmsghdr *c;
    for (c = CMSG_FIRSTHDR(msg); c; c = CMSG_NXTHDR(msg, c)) {
        if ((c->cmsg_level == IPPROTO_IP && c->cmsg_type == IP_TOS) ||
            (c->cmsg_level == IPPROTO_IPV6 && c->cmsg_type == IPV6_TCLASS)) {
            int tos = 0;
            if (c->cmsg_len >= CMSG_LEN(sizeof(int))) memcpy(&tos, CMSG_DATA(c), sizeof tos);
            else if (c->cmsg_len >= CMSG_LEN(1)) tos = *(unsigned char *)CMSG_DATA(c);
            return (uint32_t)tos & 3u;
        }
    }
    return WEIR_ECN_NONE;
}

/* Harvests completions: receives go to the ready list, sends free their slot. */
static void reap(weir_rt_uring *u)
{
    uint32_t head = *u->cq_head, tail;
    __atomic_load(u->cq_tail, &tail, __ATOMIC_ACQUIRE);
    while (head != tail) {
        struct io_uring_cqe *cqe = &u->cqes[head & *u->cq_mask];
        uint64_t ud = cqe->user_data;
        if (ud < u->nrecv) {
            u->pending_recv--;
            u->rslots[ud].busy = false;
            if (cqe->res >= 0 && u->ready_recv < u->nrecv) {
                u->ready[u->ready_recv] = (uint32_t)ud;
                u->ready_res[u->ready_recv] = cqe->res;
                u->ready_recv++;
            } else {
                post_recv(u, (uint32_t)ud); /* an error on one receive: post it again */
            }
        } else if (ud - u->nrecv < u->nsend) {
            u->sslots[ud - u->nrecv].busy = false;
        }
        head++;
    }
    __atomic_store(u->cq_head, &head, __ATOMIC_RELEASE);
}

weir_rt_uring *weir_rt_uring_open(weir_rt *t, uint32_t entries)
{
    struct io_uring_params p;
    weir_rt_uring *u;
    uint32_t i;
    if (!t || entries < 4 || entries > 4096) return NULL;
    u = (weir_rt_uring *)calloc(1, sizeof *u);
    if (!u) return NULL;
    memset(&p, 0, sizeof p);
    u->ring_fd = sys_setup(entries, &p);
    if (u->ring_fd < 0) {
        free(u);
        return NULL;
    }
    u->t = t;
    u->entries = p.sq_entries;
    u->sq_len = p.sq_off.array + p.sq_entries * sizeof(uint32_t);
    u->cq_len = p.cq_off.cqes + p.cq_entries * sizeof(struct io_uring_cqe);
    u->single_mmap = (p.features & IORING_FEAT_SINGLE_MMAP) != 0;
    if (u->single_mmap && u->cq_len > u->sq_len) u->sq_len = u->cq_len;
    u->sq_ptr = (uint8_t *)mmap(NULL, u->sq_len, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_POPULATE, u->ring_fd,
                                IORING_OFF_SQ_RING);
    if (u->sq_ptr == MAP_FAILED) goto fail;
    if (u->single_mmap) {
        u->cq_ptr = u->sq_ptr;
    } else {
        u->cq_ptr = (uint8_t *)mmap(NULL, u->cq_len, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_POPULATE, u->ring_fd,
                                    IORING_OFF_CQ_RING);
        if (u->cq_ptr == MAP_FAILED) goto fail;
    }
    u->sq_head = (uint32_t *)(u->sq_ptr + p.sq_off.head);
    u->sq_tail = (uint32_t *)(u->sq_ptr + p.sq_off.tail);
    u->sq_mask = (uint32_t *)(u->sq_ptr + p.sq_off.ring_mask);
    u->sq_array = (uint32_t *)(u->sq_ptr + p.sq_off.array);
    u->sq_flags = (uint32_t *)(u->sq_ptr + p.sq_off.flags);
    u->cq_head = (uint32_t *)(u->cq_ptr + p.cq_off.head);
    u->cq_tail = (uint32_t *)(u->cq_ptr + p.cq_off.tail);
    u->cq_mask = (uint32_t *)(u->cq_ptr + p.cq_off.ring_mask);
    u->cqes = (struct io_uring_cqe *)(u->cq_ptr + p.cq_off.cqes);
    u->sqes_len = p.sq_entries * sizeof(struct io_uring_sqe);
    u->sqes = (struct io_uring_sqe *)mmap(NULL, u->sqes_len, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_POPULATE,
                                          u->ring_fd, IORING_OFF_SQES);
    if (u->sqes == MAP_FAILED) goto fail;
    u->nrecv = u->entries / 2;
    u->nsend = u->entries - u->nrecv;
    u->rslots = (slot *)calloc(u->nrecv, sizeof(slot));
    u->sslots = (slot *)calloc(u->nsend, sizeof(slot));
    u->ready = (uint32_t *)calloc(u->nrecv, sizeof(uint32_t));
    u->ready_res = (int32_t *)calloc(u->nrecv, sizeof(int32_t));
    if (!u->rslots || !u->sslots || !u->ready || !u->ready_res) goto fail;
    for (i = 0; i < u->nrecv; i++) {
        u->rslots[i].buf = (uint8_t *)malloc(t->mtu);
        if (!u->rslots[i].buf) goto fail;
    }
    for (i = 0; i < u->nsend; i++) {
        u->sslots[i].buf = (uint8_t *)malloc(t->mtu);
        if (!u->sslots[i].buf) goto fail;
    }
    for (i = 0; i < u->nrecv; i++) post_recv(u, i);
    sys_enter(u->ring_fd, u->pending_recv, 0, 0);
    return u;
fail:
    weir_rt_uring_close(u);
    return NULL;
}

void weir_rt_uring_close(weir_rt_uring *u)
{
    uint32_t i;
    if (!u) return;
    if (u->rslots)
        for (i = 0; i < u->nrecv; i++) free(u->rslots[i].buf);
    if (u->sslots)
        for (i = 0; i < u->nsend; i++) free(u->sslots[i].buf);
    free(u->rslots);
    free(u->sslots);
    free(u->ready);
    free(u->ready_res);
    if (u->sqes && u->sqes != MAP_FAILED) munmap(u->sqes, u->sqes_len);
    if (u->cq_ptr && u->cq_ptr != MAP_FAILED && !u->single_mmap) munmap(u->cq_ptr, u->cq_len);
    if (u->sq_ptr && u->sq_ptr != MAP_FAILED) munmap(u->sq_ptr, u->sq_len);
    if (u->ring_fd >= 0) close(u->ring_fd);
    free(u);
}

int weir_rt_uring_fd(const weir_rt_uring *u) { return u ? u->ring_fd : -1; }

size_t weir_rt_uring_recv_batch(weir_rt_uring *u, uint8_t *bufs, size_t *lens, uint8_t *addrs, size_t *addr_lens,
                                uint32_t *ecns, size_t count)
{
    size_t n = 0;
    uint32_t i, reposted = 0;
    if (!u) return 0;
    sys_enter(u->ring_fd, 0, 0, IORING_ENTER_GETEVENTS); /* nothing to submit: just look */
    reap(u);
    for (i = 0; i < u->ready_recv && n < count; i++) {
        slot *s = &u->rslots[u->ready[i]];
        size_t len = (size_t)u->ready_res[i];
        if (len > u->t->mtu) len = u->t->mtu;
        memcpy(bufs + n * u->t->mtu, s->buf, len);
        lens[n] = len;
        addr_lens[n] = weir_rt_from_sockaddr((struct sockaddr *)&s->name, addrs + n * WEIR_ADDR_MAX, WEIR_ADDR_MAX);
        ecns[n] = u->t->ecn ? ecn_of(&s->msg) : WEIR_ECN_NONE;
        post_recv(u, u->ready[i]);
        reposted++;
        n++;
    }
    if (i < u->ready_recv) { /* more completed than the caller took: keep them for next time */
        memmove(u->ready, u->ready + i, (u->ready_recv - i) * sizeof(uint32_t));
        memmove(u->ready_res, u->ready_res + i, (u->ready_recv - i) * sizeof(int32_t));
    }
    u->ready_recv -= i;
    if (reposted) sys_enter(u->ring_fd, reposted, 0, 0);
    return n;
}

size_t weir_rt_uring_send_batch(weir_rt_uring *u, const uint8_t *bufs, const size_t *lens, const uint8_t *addrs,
                                const size_t *addr_lens, size_t count)
{
    size_t i, n = 0;
    uint32_t k = 0;
    if (!u) return 0;
    reap(u); /* frees send slots whose datagrams left */
    for (i = 0; i < count; i++) {
        slot *s = NULL;
        struct io_uring_sqe *sqe;
        size_t sl;
        while (k < u->nsend && u->sslots[k].busy) k++;
        if (k == u->nsend) break;
        s = &u->sslots[k];
        if (lens[i] > u->t->mtu) break;
        sl = weir_rt_to_sockaddr(addrs + i * WEIR_ADDR_MAX, addr_lens[i], u->t->v6, &s->name);
        if (sl == 0) break;
        sqe = get_sqe(u);
        if (!sqe) break;
        memcpy(s->buf, bufs + i * u->t->mtu, lens[i]);
        s->iov.iov_base = s->buf;
        s->iov.iov_len = lens[i];
        memset(&s->msg, 0, sizeof s->msg);
        s->msg.msg_name = &s->name;
        s->msg.msg_namelen = (socklen_t)sl;
        s->msg.msg_iov = &s->iov;
        s->msg.msg_iovlen = 1;
        memset(sqe, 0, sizeof *sqe);
        sqe->opcode = IORING_OP_SENDMSG;
        sqe->fd = (int)u->t->fd;
        sqe->addr = (uint64_t)(uintptr_t)&s->msg;
        sqe->len = 1;
        sqe->user_data = u->nrecv + k;
        push_sqe(u);
        s->busy = true;
        n++;
        k++;
    }
    if (n) sys_enter(u->ring_fd, (uint32_t)n, 0, 0);
    return n;
}

#else /* no io_uring here */

weir_rt_uring *weir_rt_uring_open(weir_rt *t, uint32_t entries)
{
    (void)t, (void)entries;
    return NULL;
}
void weir_rt_uring_close(weir_rt_uring *u) { (void)u; }
int weir_rt_uring_fd(const weir_rt_uring *u)
{
    (void)u;
    return -1;
}
size_t weir_rt_uring_recv_batch(weir_rt_uring *u, uint8_t *bufs, size_t *lens, uint8_t *addrs, size_t *addr_lens,
                                uint32_t *ecns, size_t count)
{
    (void)u, (void)bufs, (void)lens, (void)addrs, (void)addr_lens, (void)ecns, (void)count;
    return 0;
}
size_t weir_rt_uring_send_batch(weir_rt_uring *u, const uint8_t *bufs, const size_t *lens, const uint8_t *addrs,
                                const size_t *addr_lens, size_t count)
{
    (void)u, (void)bufs, (void)lens, (void)addrs, (void)addr_lens, (void)count;
    return 0;
}

#endif
