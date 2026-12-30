/* io_uring path for a UDP transport on Linux: receives and sends are queued to the ring
 * and completed in batches, one system call for many datagrams. Raw syscalls, no
 * liburing. Elsewhere every entry point says no. */
#include "rt_internal.h"

#ifdef __linux__
#include <linux/io_uring.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#endif

#ifdef IORING_FEAT_FAST_POLL /* a macro, unlike the opcodes: headers that know how sockets wait on a ring */

typedef struct slot {
    struct msghdr msg;
    struct iovec iov;
    struct sockaddr_storage name;
    uint8_t ctl[64];
    uint8_t *buf;
    size_t len; /* of a datagram that is ready */
    bool held;  /* the kernel reads or writes it until its completion is here */
} slot;

struct weir_rt_uring {
    weir_rt *t;
    int fd;
    uint8_t *rings; /* both queues */
    size_t rings_len;
    struct io_uring_sqe *sqes;
    size_t sqes_len;
    uint32_t *sq_head, *sq_tail, sq_mask;
    uint32_t *cq_head, *cq_tail, cq_mask;
    struct io_uring_cqe *cqes;
    slot *slots; /* nrecv receives, which stay posted, then nsend sends; the queues have room for all of them */
    uint32_t nrecv, nsend;
    uint32_t held;
    uint8_t *bufs;
    uint32_t *ready; /* received and not handed out yet, oldest first */
    uint32_t nready;
};

#define NO_SLOT UINT64_MAX /* the completion of a cancellation */

static struct io_uring_sqe *queue(weir_rt_uring *u, uint8_t op, uint64_t who)
{
    uint32_t tail = *u->sq_tail;
    struct io_uring_sqe *sqe = &u->sqes[tail & u->sq_mask];
    memset(sqe, 0, sizeof *sqe);
    sqe->opcode = op;
    sqe->fd = -1;
    sqe->user_data = who;
    tail++;
    __atomic_store(u->sq_tail, &tail, __ATOMIC_RELEASE);
    return sqe;
}

/* Hands over all that is queued; with wait, also stays until a completion is there. */
static bool submit(weir_rt_uring *u, bool wait)
{
    for (;;) { /* the kernel stops at a request it refuses, and goes on when asked again */
        uint32_t head, n;
        __atomic_load(u->sq_head, &head, __ATOMIC_ACQUIRE);
        n = *u->sq_tail - head;
        if (n == 0 && !wait) return true;
        if (syscall(__NR_io_uring_enter, u->fd, n, wait, wait ? IORING_ENTER_GETEVENTS : 0, NULL, 0) < 0) return false;
        wait = false;
    }
}

static bool completed(weir_rt_uring *u, uint64_t *who, int32_t *res)
{
    uint32_t head = *u->cq_head, tail;
    __atomic_load(u->cq_tail, &tail, __ATOMIC_ACQUIRE);
    if (head == tail) return false;
    *who = u->cqes[head & u->cq_mask].user_data;
    *res = u->cqes[head & u->cq_mask].res;
    head++;
    __atomic_store(u->cq_head, &head, __ATOMIC_RELEASE);
    if (*who != NO_SLOT) {
        u->slots[*who].held = false;
        u->held--;
    }
    return true;
}

static void queue_msg(weir_rt_uring *u, uint32_t i, uint8_t op, size_t len, size_t name_len, size_t ctl_len)
{
    slot *s = &u->slots[i];
    struct io_uring_sqe *sqe = queue(u, op, i);
    s->iov.iov_base = s->buf;
    s->iov.iov_len = len;
    memset(&s->msg, 0, sizeof s->msg);
    s->msg.msg_name = &s->name;
    s->msg.msg_namelen = (socklen_t)name_len;
    s->msg.msg_iov = &s->iov;
    s->msg.msg_iovlen = 1;
    s->msg.msg_control = ctl_len ? s->ctl : NULL;
    s->msg.msg_controllen = ctl_len;
    sqe->fd = (int)u->t->fd;
    sqe->addr = (uint64_t)(uintptr_t)&s->msg;
    sqe->len = 1;
    s->held = true;
    u->held++;
}

static void queue_recv(weir_rt_uring *u, uint32_t i)
{
    queue_msg(u, i, IORING_OP_RECVMSG, u->t->mtu, sizeof u->slots[i].name, sizeof u->slots[i].ctl);
}

/* Receives go to the ready list, sends free their slot. */
static void reap(weir_rt_uring *u)
{
    uint64_t who;
    int32_t res;
    while (completed(u, &who, &res)) {
        if (who >= u->nrecv) continue;
        if (res < 0) {
            queue_recv(u, (uint32_t)who); /* one receive failed, not the socket */
            continue;
        }
        u->slots[who].len = (size_t)res;
        u->ready[u->nready++] = (uint32_t)who;
    }
}

/* Closing a ring does not by itself end what the kernel holds for it: a datagram can still come for that memory. */
static bool take_back(weir_rt_uring *u)
{
    uint64_t who;
    int32_t res;
    uint32_t i;
    if (!submit(u, false)) return false;
    for (i = 0; i < u->nrecv + u->nsend; i++)
        if (u->slots[i].held) queue(u, IORING_OP_ASYNC_CANCEL, NO_SLOT)->addr = i;
    while (u->held) {
        if (!submit(u, true) && errno != EINTR && errno != EAGAIN) return false;
        while (completed(u, &who, &res)) {}
    }
    return true;
}

weir_rt_uring *weir_rt_uring_open(weir_rt *t, uint32_t entries)
{
    struct io_uring_params p;
    weir_rt_uring *u;
    uint32_t i, *sq_array;
    size_t cq_len;
    if (!t || entries < 4 || entries > 4096) return NULL;
    u = (weir_rt_uring *)calloc(1, sizeof *u);
    if (!u) return NULL;
    u->t = t;
    memset(&p, 0, sizeof p);
    u->fd = (int)syscall(__NR_io_uring_setup, entries, &p);
    if (u->fd < 0 || !(p.features & IORING_FEAT_FAST_POLL)) goto fail;
    u->rings_len = p.sq_off.array + p.sq_entries * sizeof(uint32_t);
    cq_len = p.cq_off.cqes + p.cq_entries * sizeof(struct io_uring_cqe);
    if (cq_len > u->rings_len) u->rings_len = cq_len;
    u->rings = (uint8_t *)mmap(NULL, u->rings_len, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_POPULATE, u->fd,
                               IORING_OFF_SQ_RING);
    if (u->rings == MAP_FAILED) goto fail;
    u->sqes_len = p.sq_entries * sizeof(struct io_uring_sqe);
    u->sqes = (struct io_uring_sqe *)mmap(NULL, u->sqes_len, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_POPULATE, u->fd,
                                          IORING_OFF_SQES);
    if (u->sqes == MAP_FAILED) goto fail;
    u->sq_head = (uint32_t *)(u->rings + p.sq_off.head);
    u->sq_tail = (uint32_t *)(u->rings + p.sq_off.tail);
    u->sq_mask = p.sq_entries - 1;
    u->cq_head = (uint32_t *)(u->rings + p.cq_off.head);
    u->cq_tail = (uint32_t *)(u->rings + p.cq_off.tail);
    u->cq_mask = p.cq_entries - 1;
    u->cqes = (struct io_uring_cqe *)(u->rings + p.cq_off.cqes);
    sq_array = (uint32_t *)(u->rings + p.sq_off.array);
    for (i = 0; i < p.sq_entries; i++) sq_array[i] = i;
    u->nrecv = p.sq_entries / 2;
    u->nsend = p.sq_entries - u->nrecv;
    u->slots = (slot *)calloc(p.sq_entries, sizeof(slot));
    u->bufs = (uint8_t *)malloc((size_t)p.sq_entries * t->mtu);
    u->ready = (uint32_t *)calloc(u->nrecv, sizeof(uint32_t));
    if (!u->slots || !u->bufs || !u->ready) goto fail;
    for (i = 0; i < p.sq_entries; i++) u->slots[i].buf = u->bufs + (size_t)i * t->mtu;
    for (i = 0; i < u->nrecv; i++) queue_recv(u, i);
    submit(u, false);
    return u;
fail:
    weir_rt_uring_close(u);
    return NULL;
}

void weir_rt_uring_close(weir_rt_uring *u)
{
    if (!u) return;
    if (u->held && !take_back(u)) return; /* memory the kernel may still write to is better lost than reused */
    free(u->slots);
    free(u->bufs);
    free(u->ready);
    if (u->sqes && u->sqes != MAP_FAILED) munmap(u->sqes, u->sqes_len);
    if (u->rings && u->rings != MAP_FAILED) munmap(u->rings, u->rings_len);
    if (u->fd >= 0) close(u->fd);
    free(u);
}

int weir_rt_uring_fd(const weir_rt_uring *u) { return u ? u->fd : -1; }

size_t weir_rt_uring_recv_batch(weir_rt_uring *u, uint8_t *bufs, size_t *lens, uint8_t *addrs, size_t *addr_lens,
                                uint32_t *ecns, size_t count)
{
    uint32_t n;
    if (!u) return 0;
    reap(u);
    for (n = 0; n < u->nready && n < count; n++) {
        slot *s = &u->slots[u->ready[n]];
        memcpy(bufs + n * u->t->mtu, s->buf, s->len);
        lens[n] = s->len;
        addr_lens[n] = weir_rt_from_sockaddr((struct sockaddr *)&s->name, addrs + n * WEIR_ADDR_MAX, WEIR_ADDR_MAX);
        ecns[n] = u->t->ecn ? weir_rt_ecn_of(&s->msg) : WEIR_ECN_NONE;
        queue_recv(u, u->ready[n]);
    }
    u->nready -= n; /* more than the caller took: kept for next time */
    memmove(u->ready, u->ready + n, u->nready * sizeof(uint32_t));
    submit(u, false);
    return n;
}

size_t weir_rt_uring_send_batch(weir_rt_uring *u, const uint8_t *bufs, const size_t *lens, const uint8_t *addrs,
                                const size_t *addr_lens, size_t count)
{
    size_t n = 0;
    uint32_t i;
    if (!u) return 0;
    reap(u);
    for (i = u->nrecv; i < u->nrecv + u->nsend && n < count; i++) {
        slot *s = &u->slots[i];
        size_t name_len;
        if (s->held) continue;
        if (lens[n] > u->t->mtu) break;
        name_len = weir_rt_to_sockaddr(addrs + n * WEIR_ADDR_MAX, addr_lens[n], u->t->v6, &s->name);
        memcpy(s->buf, bufs + n * u->t->mtu, lens[n]);
        queue_msg(u, i, IORING_OP_SENDMSG, lens[n], name_len, 0);
        n++;
    }
    submit(u, false);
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
