// SPDX-License-Identifier: Dual BSD/GPL
// tls-xray Layer 1 (TCP + QUIC Initial) & Layer 2 (OpenSSL + Go + GnuTLS) CO-RE eBPF observability probe
// Zero-plaintext invariant:
//   - TCP: strictly samples ContentType 0x16 (<= 8KB/dir); fail-closed on 0x17, invalid, >4 iovecs, -EFAULT.
//   - QUIC: strictly samples RFC 9001/9369 Initial Long Header packets (public Initial Salt only), clamped
//           in-kernel to the Initial varint Length so coalesced Handshake/1-RTT bytes NEVER touch RingBuf.
//   - Layer 2: public X.509 DER only (d2i_X509 / i2d_X509 / Go crypto/x509.ParseCertificate / GnuTLS gnutls_x509_crt_import).
//   - Zero hooks on SSL_read / SSL_write or GnuTLS record recv/send APIs. Zero uretprobes on Go functions (safe against runtime.morestack).

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_endian.h>
#include "tls_xray.h"

char LICENSE[] SEC("license") = "Dual BSD/GPL";

#define STATE_INIT        0
#define STATE_HANDSHAKING 1
#define STATE_DONE        2
#define MAX_IOV_SEGS      4
#define MAX_REC_ITERS     12
#define MSG_SKIP_MASK     (0x02U | 0x2000U) /* MSG_PEEK | MSG_ERRQUEUE (UDP allows MSG_TRUNC; TCP fails closed on MSG_TRUNC_FLAG) */
#define MSG_TRUNC_FLAG    0x20U             /* MSG_TRUNC: fail-closed on TCP (never read stale user buffer) */
#define TLS_ACTIVE_NS          5000000000ULL
#define GO_CERT_BUDGET         16U
#define GO_SELFSIGNED_BUDGET   4U
#define GNUTLS_FALLBACK_BUDGET 16U
#define GO_REFILL_INTERVAL_NS  250000000ULL /* 250 ms saturated token refill window */
#define GO_REFILL_STEP         4U

#define QUIC_V1_MAGIC     0x00000001U
#define QUIC_V2_MAGIC     0x6b3343cfU

/* Dedicated per-CPU scratch slots guarded by per-slot atomic `in_use` occupancy bit.
 * Safe under PREEMPT_DYNAMIC / PREEMPT_RT: same-hook preemption collision never clobbers
 * an in-progress frame (L1 fails closed to STATE_DONE; L2/QUIC drops cleanly). */
#define SCRATCH_TX      0U
#define SCRATCH_RX      1U
#define SCRATCH_D2I     2U
#define SCRATCH_I2D     3U
#define SCRATCH_GO_X509 4U
#define SCRATCH_GNUTLS  5U

#define SCRATCH_QUIC_TX 0U
#define SCRATCH_QUIC_RX 1U

enum iter_type___core { ITER_IOVEC___core = 0, ITER_UBUF___core = 5 };
struct iov_iter___core {
    __u8 iter_type;
    __u64 iov_offset;
    __u64 count;
    union { const struct iovec *iov; const struct iovec *__iov; void *ubuf; };
    unsigned long nr_segs;
} __attribute__((preserve_access_index));

struct dir_state {
    __u8  state;
    __u8  cur_type;
    __u8  hdr_len;
    __u8  _pad;
    __u16 rec_rem;
    __u16 captured;
    __u8  hdr_buf[12];
    __u32 seq;
};

struct sk_tls_state {
    struct bpf_spin_lock lock;
    __u32 _pad;
    struct dir_state tx;
    struct dir_state rx;
};
struct io_seg { __u64 base; __u32 len, _pad; };
struct inflight_io { __u64 sk; __u32 nr_segs, _pad; struct io_seg segs[MAX_IOV_SEGS]; };

struct inflight_udp_rx {
    __u64 sk;
    __u64 msg_name;
    __u32 nr_segs;
    __u32 msg_namelen;
    __u8  is_v6;
    __u8  _pad[7];
    struct io_seg segs[MAX_IOV_SEGS];
};

struct hs_ctx {
    __u32 hs_depth, verify_depth;
    __u64 ssl_ptr, sock_cookie, last_tls_ns;
    __u8  peer_cert_idx, local_cert_idx, peer_cert_pending, _pad[5];
};

struct ssl_key { __u32 tgid, _pad; __u64 ssl_ptr; };
struct ssl_conn_state {
    __u64 sock_cookie;
    __u8  peer_cert_idx, local_cert_idx, peer_cert_pending, _pad[5];
};
struct der_ctx { __u64 ptr_slot, orig_ptr; };

struct gnutls_datum_abi {
    __u64 data;
    __u32 size;
    __u32 _pad;
};

struct gnutls_vfy_ctx {
    __u64 session;
    __u64 status_ptr;
    __u64 enter_ns;
    __u32 depth;
    __u32 _pad;
};

struct tgid_tls_state {
    __u64 last_tls_ns;
    __u64 last_refill_ns;
    __s32 go_cert_budget;
    __s32 go_selfsigned_budget;
    __s32 gnutls_fallback_budget;
    __u32 _pad;
};

struct tls_xray_scratch_l1 {
    struct tls_xray_event_hdr hdr;
    __u8 data[TLS_XRAY_MAX_DATA];
    struct dir_state dir_work;
    __u32 in_use;
    __u32 _pad_use;
};

struct tls_xray_quic_scratch {
    struct tls_xray_event_hdr hdr;
    __u8 data[TLS_XRAY_MAX_CHUNK];
    __u8 gather_buf[TLS_XRAY_MAX_CHUNK * 2];
    __u32 in_use;
    __u32 _pad_use;
};

#define DEFINE_LRU_MAP(name, ktype, vtype, maxe) \
    struct { __uint(type, BPF_MAP_TYPE_LRU_HASH); __uint(max_entries, maxe); \
             __type(key, ktype); __type(value, vtype); } name SEC(".maps")

struct {
    __uint(type, BPF_MAP_TYPE_SK_STORAGE); __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, int); __type(value, struct sk_tls_state);
} sk_state_map SEC(".maps");

DEFINE_LRU_MAP(inflight_tx_map, __u64, struct inflight_io, 65536);
DEFINE_LRU_MAP(inflight_rx_map, __u64, struct inflight_io, 65536);
DEFINE_LRU_MAP(inflight_udp_tx_map, __u64, struct inflight_udp_rx, 65536);
DEFINE_LRU_MAP(inflight_udp_rx_map, __u64, struct inflight_udp_rx, 65536);
DEFINE_LRU_MAP(hs_map, __u64, struct hs_ctx, 16384);
DEFINE_LRU_MAP(ssl_sock_map, struct ssl_key, struct ssl_conn_state, 16384);
DEFINE_LRU_MAP(d2i_map, __u64, struct der_ctx, 4096);
DEFINE_LRU_MAP(i2d_map, __u64, struct der_ctx, 4096);
DEFINE_LRU_MAP(gnutls_vfy_map, __u64, struct gnutls_vfy_ctx, 4096);
DEFINE_LRU_MAP(tgid_tls_map, __u32, struct tgid_tls_state, 8192);

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY); __uint(max_entries, 6);
    __type(key, __u32); __type(value, struct tls_xray_scratch_l1);
} scratch_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY); __uint(max_entries, 2);
    __type(key, __u32); __type(value, struct tls_xray_quic_scratch);
} quic_scratch_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY); __uint(max_entries, STAT_COUNT);
    __type(key, __u32); __type(value, __u64);
} stats_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF); __uint(max_entries, 4 * 1024 * 1024);
} events SEC(".maps");

static __always_inline void bump_stat(__u32 idx) {
    __u64 *c = bpf_map_lookup_elem(&stats_map, &idx);
    if (c) (*c) += 1;
}

static __always_inline int try_acquire_busy(__u32 *flag) {
    return __sync_val_compare_and_swap(flag, 0, 1) == 0;
}

static __always_inline void release_busy(__u32 *flag) {
    (void)__sync_val_compare_and_swap(flag, 1, 0);
}

static __always_inline int try_consume_token(__s32 *bucket) {
    __s32 cur = *(volatile __s32 *)bucket;
    if (cur <= 0)
        return 0;
    __s32 prev = __sync_fetch_and_add(bucket, -1);
    if (prev <= 0) {
        __sync_fetch_and_add(bucket, 1);
        return 0;
    }
    return 1;
}

static __always_inline void refill_token_bucket(__s32 *bucket, __s32 step, __s32 cap) {
    __s32 cur = *(volatile __s32 *)bucket;
    if (cur < 0) cur = 0;
    if (cur >= cap) return;
    __s32 add = step;
    if (cur + add > cap)
        add = cap - cur;
    if (add > 0)
        __sync_fetch_and_add(bucket, add);
}

static __always_inline void stamp_tgid_tls_active(void) {
    __u32 tgid = (__u32)(bpf_get_current_pid_tgid() >> 32);
    __u64 now = bpf_ktime_get_ns();
    struct tgid_tls_state *ts = bpf_map_lookup_elem(&tgid_tls_map, &tgid);
    if (!ts) {
        struct tgid_tls_state init = {
            .last_tls_ns = now,
            .last_refill_ns = now,
            .go_cert_budget = (__s32)GO_CERT_BUDGET,
            .go_selfsigned_budget = (__s32)GO_SELFSIGNED_BUDGET,
            .gnutls_fallback_budget = (__s32)GNUTLS_FALLBACK_BUDGET,
        };
        bpf_map_update_elem(&tgid_tls_map, &tgid, &init, BPF_NOEXIST);
        return;
    }
    *(volatile __u64 *)&ts->last_tls_ns = now;
    __u64 prev_refill = *(volatile __u64 *)&ts->last_refill_ns;
    if (now > prev_refill && (now - prev_refill) >= GO_REFILL_INTERVAL_NS) {
        if (__sync_val_compare_and_swap(&ts->last_refill_ns, prev_refill, now) == prev_refill) {
            refill_token_bucket(&ts->go_cert_budget, (__s32)GO_REFILL_STEP, (__s32)GO_CERT_BUDGET);
            refill_token_bucket(&ts->go_selfsigned_budget, 1, (__s32)GO_SELFSIGNED_BUDGET);
            refill_token_bucket(&ts->gnutls_fallback_budget, (__s32)GO_REFILL_STEP,
                                (__s32)GNUTLS_FALLBACK_BUDGET);
        }
    }
}

static __always_inline int is_ipv4_mapped_v6(const __u8 ip[16]) {
    return ip[0] == 0 && ip[1] == 0 && ip[2] == 0 && ip[3] == 0 &&
           ip[4] == 0 && ip[5] == 0 && ip[6] == 0 && ip[7] == 0 &&
           ip[8] == 0 && ip[9] == 0 && ip[10] == 0xff && ip[11] == 0xff;
}

static __always_inline void fill_common_hdr(struct tls_xray_event_hdr *h, __u32 kind,
                                            __u64 cookie, __u64 ssl_ptr, struct sock *sk) {
    __u64 pt = bpf_get_current_pid_tgid();
    __builtin_memset(h, 0, sizeof(*h));
    h->ts_ns = bpf_ktime_get_ns();
    h->sock_cookie = cookie;
    h->cgroup_id = bpf_get_current_cgroup_id();
    h->ssl_ptr = ssl_ptr;
    h->kind = kind;
    h->pid = (__u32)(pt >> 32);
    h->tid = (__u32)pt;
    bpf_get_current_comm(&h->comm, sizeof(h->comm));

    if (sk) {
        __u16 fam = BPF_CORE_READ(sk, __sk_common.skc_family);
        h->src_port = BPF_CORE_READ(sk, __sk_common.skc_num);
        h->dst_port = bpf_ntohs(BPF_CORE_READ(sk, __sk_common.skc_dport));
        if (fam == AF_INET_VAL) {
            h->ip_family = AF_INET_VAL;
            __u32 sa = BPF_CORE_READ(sk, __sk_common.skc_rcv_saddr);
            __u32 da = BPF_CORE_READ(sk, __sk_common.skc_daddr);
            __builtin_memcpy(h->src_ip, &sa, 4);
            __builtin_memcpy(h->dst_ip, &da, 4);
        } else if (fam == AF_INET6_VAL) {
            __u8 v6_src[16] = {};
            __u8 v6_dst[16] = {};
            BPF_CORE_READ_INTO(&v6_src, sk, __sk_common.skc_v6_rcv_saddr.in6_u.u6_addr8);
            BPF_CORE_READ_INTO(&v6_dst, sk, __sk_common.skc_v6_daddr.in6_u.u6_addr8);
            if (is_ipv4_mapped_v6(v6_dst) || is_ipv4_mapped_v6(v6_src)) {
                /* Dual-stack AF_INET6 socket carrying IPv4-mapped ::ffff:a.b.c.d traffic:
                 * extract canonical IPv4 src/dst (falling back to skc_rcv_saddr/skc_daddr
                 * because Linux leaves skc_v6_rcv_saddr zeroed on dual-stack IPv4 connections). */
                h->ip_family = AF_INET_VAL;
                if (is_ipv4_mapped_v6(v6_src)) {
                    __builtin_memcpy(h->src_ip, &v6_src[12], 4);
                } else {
                    __u32 sa = BPF_CORE_READ(sk, __sk_common.skc_rcv_saddr);
                    __builtin_memcpy(h->src_ip, &sa, 4);
                }
                if (is_ipv4_mapped_v6(v6_dst)) {
                    __builtin_memcpy(h->dst_ip, &v6_dst[12], 4);
                } else {
                    __u32 da = BPF_CORE_READ(sk, __sk_common.skc_daddr);
                    __builtin_memcpy(h->dst_ip, &da, 4);
                }
            } else {
                h->ip_family = AF_INET6_VAL;
                __builtin_memcpy(h->src_ip, v6_src, 16);
                __builtin_memcpy(h->dst_ip, v6_dst, 16);
            }
        }
    }
}

/* Fill peer address from kernel-space `msg->msg_name` for unconnected UDP sockets (`skc_dport == 0`) */
static __always_inline void fill_udp_peer_from_msg_name(struct tls_xray_event_hdr *h,
                                                        struct sock *sk,
                                                        __u64 msg_name_ptr, __u32 msg_namelen) {
    if (!msg_name_ptr || msg_namelen < 16) return;
    __u16 fam = 0;
    if (bpf_probe_read_kernel(&fam, sizeof(fam), (const void *)msg_name_ptr) < 0) return;
    if (fam == AF_INET_VAL) {
        struct sockaddr_in sin = {};
        if (bpf_probe_read_kernel(&sin, sizeof(sin), (const void *)msg_name_ptr) < 0) return;
        h->ip_family = AF_INET_VAL;
        h->dst_port = bpf_ntohs(sin.sin_port);
        __builtin_memset(h->dst_ip, 0, sizeof(h->dst_ip));
        __builtin_memcpy(h->dst_ip, &sin.sin_addr.s_addr, 4);
        if (sk) {
            __u32 sa = BPF_CORE_READ(sk, __sk_common.skc_rcv_saddr);
            __builtin_memset(h->src_ip, 0, sizeof(h->src_ip));
            if (sa != 0)
                __builtin_memcpy(h->src_ip, &sa, 4);
        }
    } else if (fam == AF_INET6_VAL && msg_namelen >= 28) {
        struct sockaddr_in6 sin6 = {};
        if (bpf_probe_read_kernel(&sin6, sizeof(sin6), (const void *)msg_name_ptr) < 0) return;
        h->dst_port = bpf_ntohs(sin6.sin6_port);
        if (is_ipv4_mapped_v6(sin6.sin6_addr.in6_u.u6_addr8)) {
            h->ip_family = AF_INET_VAL;
            __builtin_memset(h->dst_ip, 0, sizeof(h->dst_ip));
            __builtin_memcpy(h->dst_ip, &sin6.sin6_addr.in6_u.u6_addr8[12], 4);
            if (sk) {
                __u32 sa = BPF_CORE_READ(sk, __sk_common.skc_rcv_saddr);
                __builtin_memset(h->src_ip, 0, sizeof(h->src_ip));
                if (sa != 0)
                    __builtin_memcpy(h->src_ip, &sa, 4);
            }
        } else {
            h->ip_family = AF_INET6_VAL;
            __builtin_memcpy(h->dst_ip, &sin6.sin6_addr.in6_u.u6_addr8, 16);
        }
    }
}

static __always_inline int is_user_iov_iter(struct msghdr *msg) {
    struct iov_iter___core *it = (struct iov_iter___core *)&msg->msg_iter;
    __u8 iter_type = BPF_CORE_READ(it, iter_type);
    if (iter_type == bpf_core_enum_value(enum iter_type___core, ITER_IOVEC___core))
        return 1;
    if (bpf_core_enum_value_exists(enum iter_type___core, ITER_UBUF___core) &&
        bpf_core_field_exists(it->ubuf) &&
        iter_type == bpf_core_enum_value(enum iter_type___core, ITER_UBUF___core))
        return 1;
    return 0;
}

static __always_inline int snapshot_iov_iter(struct msghdr *msg, struct inflight_io *io) {
    struct iov_iter___core *it = (struct iov_iter___core *)&msg->msg_iter;
    __u8 iter_type = BPF_CORE_READ(it, iter_type);
    __u64 iov_off  = BPF_CORE_READ(it, iov_offset);
    __u64 count    = BPF_CORE_READ(it, count);
    if (count == 0) return 0;

    if (bpf_core_enum_value_exists(enum iter_type___core, ITER_UBUF___core) &&
        bpf_core_field_exists(it->ubuf) &&
        iter_type == bpf_core_enum_value(enum iter_type___core, ITER_UBUF___core)) {
        void *ubuf = BPF_CORE_READ(it, ubuf);
        if (!ubuf) return -1;
        io->nr_segs = 1;
        io->segs[0].base = (__u64)ubuf + iov_off;
        io->segs[0].len = count > TLS_XRAY_TLS_BUDGET ? TLS_XRAY_TLS_BUDGET : (__u32)count;
        return 1;
    }

    if (iter_type != bpf_core_enum_value(enum iter_type___core, ITER_IOVEC___core))
        return -1;

    const struct iovec *iov_ptr = bpf_core_field_exists(it->__iov)
        ? BPF_CORE_READ(it, __iov) : BPF_CORE_READ(it, iov);
    unsigned long nr_segs = BPF_CORE_READ(it, nr_segs);
    if (!iov_ptr || nr_segs == 0) return -1;

    __u32 out_n = 0;
    __u64 rem = count;
#pragma unroll
    for (int i = 0; i < MAX_IOV_SEGS; i++) {
        if ((unsigned long)i >= nr_segs || rem == 0) break;
        struct iovec iv = {};
        if (bpf_core_read(&iv, sizeof(iv), iov_ptr + i) < 0) break;
        __u64 off = (i == 0) ? iov_off : 0;
        if (!iv.iov_base || iv.iov_len <= off) continue;
        __u64 seg_len = iv.iov_len - off;
        if (seg_len > rem) seg_len = rem;
        if (seg_len > TLS_XRAY_TLS_BUDGET) seg_len = TLS_XRAY_TLS_BUDGET;
        io->segs[out_n].base = (__u64)iv.iov_base + off;
        io->segs[out_n].len = (__u32)seg_len;
        out_n++;
        rem -= seg_len;
    }
    io->nr_segs = out_n;
    return out_n > 0 ? 1 : -1;
}

static __always_inline int emit_l1_ready(struct tls_xray_scratch_l1 *sc, __u64 user_ptr, __u32 chunk_len) {
    if (chunk_len > TLS_XRAY_MAX_CHUNK - 1) chunk_len = TLS_XRAY_MAX_CHUNK - 1;
    asm volatile("" : "+r"(chunk_len));
    __u32 clamped = chunk_len & (TLS_XRAY_MAX_CHUNK - 1);
    if (clamped == 0) return 0;

    if (bpf_probe_read_user(sc->data, clamped, (const void *)user_ptr) < 0) {
        bump_stat(STAT_FAIL_CLOSED_ERRORS);
        return -1;
    }
    sc->hdr.data_len = clamped;
    asm volatile("" : "+r"(clamped));
    __u64 out_sz = sizeof(struct tls_xray_event_hdr) + ((__u64)clamped & (TLS_XRAY_MAX_CHUNK - 1));
    if (bpf_ringbuf_output(&events, sc, out_sz, 0) < 0) bump_stat(STAT_RINGBUF_DROPS_L1);
    else bump_stat(STAT_TLS_EVENTS_EMITTED);
    return 0;
}

static __always_inline void emit_l1_hdr_ready(struct tls_xray_scratch_l1 *sc, const __u8 hdr[5]) {
    sc->hdr.data_len = 5;
    __builtin_memcpy(sc->data, hdr, 5);
    if (bpf_ringbuf_output(&events, sc, sizeof(struct tls_xray_event_hdr) + 5, 0) < 0)
        bump_stat(STAT_RINGBUF_DROPS_L1);
    else
        bump_stat(STAT_TLS_EVENTS_EMITTED);
}

static __always_inline void stamp_l1_to_l2(__u64 cookie) {
    stamp_tgid_tls_active();
    __u64 tid = bpf_get_current_pid_tgid();
    __u64 now = bpf_ktime_get_ns();
    struct hs_ctx *h = bpf_map_lookup_elem(&hs_map, &tid);
    if (h) {
        if (h->sock_cookie != cookie) {
            h->sock_cookie = cookie;
            h->peer_cert_idx = 0;
            h->local_cert_idx = 0;
            h->peer_cert_pending = 0;
        }
        h->last_tls_ns = now;
        /* Only bind ssl_sock_map while inside an active SSL handshake (hs_depth > 0) so
         * cross-thread SSL_free() cannot be resurrected during the 5s post-handshake window. */
        if (h->hs_depth > 0 && h->ssl_ptr) {
            struct ssl_key k = { .tgid = (__u32)(tid >> 32), .ssl_ptr = h->ssl_ptr };
            struct ssl_conn_state *cs = bpf_map_lookup_elem(&ssl_sock_map, &k);
            if (cs) {
                if (cs->sock_cookie != cookie) {
                    cs->sock_cookie = cookie;
                    cs->peer_cert_idx = 0;
                    cs->local_cert_idx = 0;
                    cs->peer_cert_pending = 0;
                }
            } else {
                struct ssl_conn_state init_cs = { .sock_cookie = cookie };
                bpf_map_update_elem(&ssl_sock_map, &k, &init_cs, BPF_ANY);
            }
        }
    } else {
        struct hs_ctx init = { .sock_cookie = cookie, .last_tls_ns = now };
        bpf_map_update_elem(&hs_map, &tid, &init, BPF_ANY);
    }
}

/* Global BPF subprogram (O(1) verifier complexity across RHEL 9.4+ / Linux 5.15 through 6.12+) */
__noinline int tls_xray_step_record(__u32 slot, __u64 cookie, __u64 base, __u32 len, __u32 off) {
    struct tls_xray_scratch_l1 *sc = bpf_map_lookup_elem(&scratch_map, &slot);
    if (!sc) return -1;
    struct dir_state *d = &sc->dir_work;
    if (d->state == STATE_DONE || off >= len) return -1;

    __u32 avail = len - off;

    if (d->rec_rem == 0) {
        __u32 cur_hl = d->hdr_len;
        if (cur_hl > 5 || (cur_hl == 5 && d->state != STATE_INIT)) {
            d->state = STATE_DONE;
            bump_stat(STAT_FAIL_CLOSED_ERRORS);
            return -1;
        }
        __u32 hdr_start = off;
        int fast_contig = (cur_hl == 0 && avail >= 5);
        if (cur_hl < 5) {
            __u32 need = 5 - cur_hl;
            __u32 take = avail < need ? avail : need;
            asm volatile("" : "+r"(take));
            take &= 7;
            if (take == 0 || take > 5 ||
                bpf_probe_read_user(&d->hdr_buf[cur_hl], take, (const void *)(base + off)) < 0) {
                d->state = STATE_DONE;
                bump_stat(STAT_FAIL_CLOSED_ERRORS);
                return -1;
            }
            off += take;
            cur_hl += take;
            if (cur_hl < 5) {
                d->hdr_len = (__u8)cur_hl;
                return (int)off;
            }
        }

        __u8 rtype = d->hdr_buf[0], vmaj = d->hdr_buf[1], vmin = d->hdr_buf[2];
        __u16 rlen = ((__u16)d->hdr_buf[3] << 8) | d->hdr_buf[4];

        if (d->state == STATE_INIT) {
            if (rtype != 0x16 || vmaj != 0x03 || vmin > 0x04 || rlen == 0 || rlen > 16384) {
                d->state = STATE_DONE;
                bump_stat(STAT_NON_TLS_DONE);
                return -1;
            }
            /* Require the 6th byte (handshake message type) == ClientHello (0x01) or ServerHello (0x02)
             * before emitting any bytes. Hold hdr_len = 5 across fragmented 5-byte header reads. */
            if (off >= len) {
                d->hdr_len = 5;
                return (int)off;
            }
            __u8 hs_type = 0;
            if (bpf_probe_read_user(&hs_type, 1, (const void *)(base + off)) < 0) {
                d->state = STATE_DONE;
                bump_stat(STAT_FAIL_CLOSED_ERRORS);
                return -1;
            }
            if (hs_type != 0x01 && hs_type != 0x02) {
                d->state = STATE_DONE;
                bump_stat(STAT_NON_TLS_DONE);
                return -1;
            }
            d->state = STATE_HANDSHAKING;
        }
        d->hdr_len = 0;

        if (rtype == 0x17) {
            d->state = STATE_DONE;
            bump_stat(STAT_APPDATA_0X17_DONE);
            return -1;
        } else if (rtype == 0x14 && vmaj == 0x03 && rlen > 0 && rlen <= 64) {
            d->cur_type = 0x14;
            __u32 body_avail = len - off;
            __u32 skip = body_avail < rlen ? body_avail : rlen;
            off += skip;
            d->rec_rem = (__u16)(rlen - skip);
            return (int)off;
        } else if (rtype == 0x16 && vmaj == 0x03 && vmin <= 0x04 && rlen > 0 && rlen <= 16384) {
            if (d->captured + 5 > TLS_XRAY_TLS_BUDGET) {
                d->state = STATE_DONE;
                return -1;
            }
            d->cur_type = 0x16;
            d->rec_rem = rlen;
            stamp_l1_to_l2(cookie);
            if (fast_contig && off < len) {
                __u32 body_avail = len - off;
                __u32 body_step = body_avail < rlen ? body_avail : rlen;
                __u32 bleft = TLS_XRAY_TLS_BUDGET - d->captured;
                __u32 total = 5 + body_step;
                if (total > bleft) total = bleft;
                if (total > TLS_XRAY_MAX_CHUNK - 1) total = TLS_XRAY_MAX_CHUNK - 1;
                if (total >= 5) {
                    if (emit_l1_ready(sc, base + hdr_start, total) < 0) {
                        d->state = STATE_DONE;
                        return -1;
                    }
                    d->captured += (__u16)total;
                    __u32 body_done = total - 5;
                    off += body_done;
                    d->rec_rem -= (__u16)body_done;
                    if (d->captured >= TLS_XRAY_TLS_BUDGET) {
                        d->state = STATE_DONE;
                        return -1;
                    }
                    return (int)off;
                }
            }
            emit_l1_hdr_ready(sc, d->hdr_buf);
            d->captured += 5;
            return (int)off;
        } else {
            d->state = STATE_DONE;
            return -1;
        }
    }

    __u32 step = avail < d->rec_rem ? avail : d->rec_rem;
    if (d->cur_type == 0x16) {
        if (d->captured >= TLS_XRAY_TLS_BUDGET) {
            d->state = STATE_DONE;
            return -1;
        }
        __u32 bleft = TLS_XRAY_TLS_BUDGET - d->captured;
        __u32 elen = step < bleft ? step : bleft;
        if (elen > TLS_XRAY_MAX_CHUNK - 1) elen = TLS_XRAY_MAX_CHUNK - 1;
        if (elen > 0) {
            if (emit_l1_ready(sc, base + off, elen) < 0) {
                d->state = STATE_DONE;
                return -1;
            }
            d->captured += (__u16)elen;
            step = elen;
        }
    }
    off += step;
    d->rec_rem -= (__u16)step;
    if (d->cur_type == 0x16 && d->captured >= TLS_XRAY_TLS_BUDGET) {
        d->state = STATE_DONE;
        return -1;
    }
    return (int)off;
}

__noinline int tls_xray_consume_seg(__u32 slot, __u64 cookie, __u64 base, __u32 len) {
    __u32 off = 0;
    for (int i = 0; i < MAX_REC_ITERS; i++) {
        if (off >= len) return 0;
        int next = tls_xray_step_record(slot, cookie, base, len, off);
        if (next < 0) return -1;
        off = (__u32)next;
    }
    if (off < len) {
        struct tls_xray_scratch_l1 *sc = bpf_map_lookup_elem(&scratch_map, &slot);
        if (sc && sc->dir_work.state != STATE_DONE) {
            sc->dir_work.state = STATE_DONE;
            bump_stat(STAT_FAIL_CLOSED_ERRORS);
        }
        return -1;
    }
    return 0;
}

/* Monotonically transition a direction to STATE_DONE under bpf_spin_lock.
 * Returns 1 if this call performed the transition, 0 if it was already STATE_DONE. */
static __always_inline int mark_dir_done(struct sk_tls_state *st, int is_rx) {
    int transitioned = 0;
    bpf_spin_lock(&st->lock);
    struct dir_state *d = is_rx ? &st->rx : &st->tx;
    if (d->state != STATE_DONE) {
        d->state = STATE_DONE;
        d->seq += 1;
        transitioned = 1;
    }
    bpf_spin_unlock(&st->lock);
    return transitioned;
}

static __always_inline void fail_closed_dir(struct sock *sk, struct sk_tls_state *st, int is_rx) {
    if (!st)
        st = bpf_sk_storage_get(&sk_state_map, sk, 0, BPF_LOCAL_STORAGE_GET_F_CREATE);
    if (st)
        mark_dir_done(st, is_rx);
    bump_stat(STAT_FAIL_CLOSED_ERRORS);
}

/* Verify TCP stream is at byte offset 0 before the first TLS record in this direction.
 * Prevents mid-stream attach from misinterpreting arbitrary application payload as a TLS header. */
static __always_inline int is_tcp_stream_at_start(struct sock *sk, int is_rx) {
    struct tcp_sock *tp = (struct tcp_sock *)sk;
    if (is_rx) {
        /* Lockless read boundary against softirq tcp_rcv_nxt_update():
         * tp->rcv_nxt and tp->bytes_received advance in softirq without holding a lock shared
         * with this fentry probe. Reading rcv_nxt/copied_seq BEFORE bytes_received is fail-closed:
         * a concurrent softirq arrival increases bytes_received relative to the earlier unread
         * snapshot, so a mid-stream socket can never slip through as offset 0 (in the rare race
         * on byte-0 it safely fails closed). */
        __u32 rcv_nxt = BPF_CORE_READ(tp, rcv_nxt);
        __u32 copied = BPF_CORE_READ(tp, copied_seq);
        __u64 bytes_rx = BPF_CORE_READ(tp, bytes_received);
        if (bytes_rx == 0)
            return 1;
        __s32 diff = (__s32)(rcv_nxt - copied);
        if (diff < 0)
            return 0;
        __u64 unread = (__u64)(__u32)diff;
        return bytes_rx <= unread;
    } else {
        /* Before the first tcp_sendmsg() queues or sends data, bytes_sent == 0 and write_seq == snd_nxt. */
        __u64 bytes_tx = BPF_CORE_READ(tp, bytes_sent);
        if (bytes_tx != 0)
            return 0;
        __u32 write_seq = BPF_CORE_READ(tp, write_seq);
        __u32 snd_nxt = BPF_CORE_READ(tp, snd_nxt);
        return write_seq == snd_nxt;
    }
}

static __always_inline int enter_l1(struct sock *sk, struct msghdr *msg, void *inflight_map, int is_rx) {
    struct sk_tls_state *st = bpf_sk_storage_get(&sk_state_map, sk, 0, BPF_LOCAL_STORAGE_GET_F_CREATE);
    if (!st) return 0;

    bpf_spin_lock(&st->lock);
    struct dir_state *d = is_rx ? &st->rx : &st->tx;
    __u8 cur_state = d->state;
    __u8 cur_hdr_len = d->hdr_len;
    bpf_spin_unlock(&st->lock);

    if (cur_state == STATE_DONE) {
        bump_stat(STAT_HOTPATH_SKIPPED);
        return 0;
    }

    if (cur_state == STATE_INIT && cur_hdr_len == 0 && !is_tcp_stream_at_start(sk, is_rx)) {
        if (mark_dir_done(st, is_rx))
            bump_stat(STAT_NON_TLS_DONE);
        return 0;
    }

    struct inflight_io io = { .sk = (__u64)sk };
    int snap = snapshot_iov_iter(msg, &io);
    if (snap <= 0) {
        if (snap < 0) {
            if (mark_dir_done(st, is_rx))
                bump_stat(STAT_FAIL_CLOSED_ERRORS);
        }
        return 0;
    }
    __u64 tid = bpf_get_current_pid_tgid();
    if (bpf_map_update_elem(inflight_map, &tid, &io, BPF_ANY) < 0) {
        if (mark_dir_done(st, is_rx))
            bump_stat(STAT_FAIL_CLOSED_ERRORS);
    }
    return 0;
}

static __always_inline int exit_l1(struct sock *sk, void *inflight_map, int is_rx, int ret) {
    /* Always drain any inflight_map[tid] entry BEFORE STATE_DONE early return so
     * concurrent transitions to STATE_DONE never leave stale per-tid entries behind. */
    __u64 tid = bpf_get_current_pid_tgid();
    struct inflight_io *io = bpf_map_lookup_elem(inflight_map, &tid);
    int has_io = 0;
    struct inflight_io copy = {};
    if (io) {
        copy = *io;
        has_io = 1;
        bpf_map_delete_elem(inflight_map, &tid);
    }

    struct sk_tls_state *st = bpf_sk_storage_get(&sk_state_map, sk, 0, 0);
    if (st) {
        bpf_spin_lock(&st->lock);
        __u8 cur_state = is_rx ? st->rx.state : st->tx.state;
        bpf_spin_unlock(&st->lock);
        if (cur_state == STATE_DONE) return 0;
    }

    if (ret <= 0) return 0;

    if (!has_io || copy.sk != (__u64)sk || !st) {
        fail_closed_dir(sk, st, is_rx);
        return 0;
    }

    __u32 slot = is_rx ? SCRATCH_RX : SCRATCH_TX;
    struct tls_xray_scratch_l1 *sc = bpf_map_lookup_elem(&scratch_map, &slot);
    if (!sc || !try_acquire_busy(&sc->in_use)) {
        fail_closed_dir(sk, st, is_rx);
        return 0;
    }

    __u64 cookie = bpf_get_socket_cookie(sk);
    __u32 kind = is_rx ? EV_TLS_RX : EV_TLS_TX;
    fill_common_hdr(&sc->hdr, kind, cookie, 0, sk);

    __u8 already_done = 0;
    __u32 start_seq = 0;
    bpf_spin_lock(&st->lock);
    struct dir_state *d = is_rx ? &st->rx : &st->tx;
    if (d->state == STATE_DONE) {
        already_done = 1;
    } else {
        sc->dir_work = *d;
        start_seq = d->seq;
    }
    bpf_spin_unlock(&st->lock);
    if (already_done) {
        release_busy(&sc->in_use);
        return 0;
    }

    __u32 total_ret = (__u32)ret;
    __u32 rem = total_ret > TLS_XRAY_TLS_BUDGET ? TLS_XRAY_TLS_BUDGET : total_ret;
    __u32 n = copy.nr_segs > MAX_IOV_SEGS ? MAX_IOV_SEGS : copy.nr_segs;
    __u32 consumed = 0;

    for (int i = 0; i < MAX_IOV_SEGS; i++) {
        if ((__u32)i >= n || rem == 0) break;
        __u32 seg_len = copy.segs[i].len > rem ? rem : copy.segs[i].len;
        if (tls_xray_consume_seg(slot, cookie, copy.segs[i].base, seg_len) < 0) break;
        consumed += seg_len;
        rem -= seg_len;
    }

    if (sc->dir_work.state != STATE_DONE && consumed < total_ret) {
        sc->dir_work.state = STATE_DONE;
        bump_stat(STAT_FAIL_CLOSED_ERRORS);
    }

    /* Monotonic write-back under spinlock with seq version guard: never revert STATE_DONE
     * and never clobber a concurrent handshake-phase update on the same direction. */
    int seq_raced = 0;
    bpf_spin_lock(&st->lock);
    d = is_rx ? &st->rx : &st->tx;
    if (d->state != STATE_DONE) {
        if (d->seq != start_seq) {
            d->state = STATE_DONE;
            d->seq += 1;
            seq_raced = 1;
        } else {
            sc->dir_work.seq = start_seq + 1;
            *d = sc->dir_work;
        }
    }
    bpf_spin_unlock(&st->lock);
    release_busy(&sc->in_use);
    if (seq_raced)
        bump_stat(STAT_FAIL_CLOSED_ERRORS);
    return 0;
}

static __always_inline int fail_closed_tcp_msg_trunc(struct sock *sk) {
    __u64 tid = bpf_get_current_pid_tgid();
    bpf_map_delete_elem(&inflight_rx_map, &tid);
    struct sk_tls_state *st = bpf_sk_storage_get(&sk_state_map, sk, 0, BPF_LOCAL_STORAGE_GET_F_CREATE);
    int need_bump = 1;
    if (st)
        need_bump = mark_dir_done(st, 1);
    if (need_bump)
        bump_stat(STAT_FAIL_CLOSED_ERRORS);
    return 0;
}

static __always_inline int handle_tcp_recv_enter(struct sock *sk, struct msghdr *msg, int flags) {
    if ((__u32)flags & MSG_TRUNC_FLAG)
        return fail_closed_tcp_msg_trunc(sk);
    if ((__u32)flags & MSG_SKIP_MASK)
        return 0;
    return enter_l1(sk, msg, &inflight_rx_map, 1);
}

static __always_inline int handle_tcp_recv_exit(struct sock *sk, int flags, int ret) {
    if ((__u32)flags & MSG_TRUNC_FLAG)
        return fail_closed_tcp_msg_trunc(sk);
    if ((__u32)flags & MSG_SKIP_MASK)
        return 0;
    return exit_l1(sk, &inflight_rx_map, 1, ret);
}

/* --- Layer 1A: TCP Sendmsg / Recvmsg --- */
SEC("fentry/tcp_sendmsg")
int BPF_PROG(tcp_sendmsg_enter, struct sock *sk, struct msghdr *msg, size_t size) {
    return enter_l1(sk, msg, &inflight_tx_map, 0);
}

SEC("fexit/tcp_sendmsg")
int BPF_PROG(tcp_sendmsg_exit, struct sock *sk, struct msghdr *msg, size_t size, int ret) {
    return exit_l1(sk, &inflight_tx_map, 0, ret);
}

SEC("fentry/tcp_recvmsg")
int BPF_PROG(tcp_recvmsg_enter_v515, struct sock *sk, struct msghdr *msg, size_t len,
             int nonblock, int flags, int *addr_len) {
    return handle_tcp_recv_enter(sk, msg, flags);
}

SEC("fexit/tcp_recvmsg")
int BPF_PROG(tcp_recvmsg_exit_v515, struct sock *sk, struct msghdr *msg, size_t len,
             int nonblock, int flags, int *addr_len, int ret) {
    return handle_tcp_recv_exit(sk, flags, ret);
}

SEC("fentry/tcp_recvmsg")
int BPF_PROG(tcp_recvmsg_enter_v519, struct sock *sk, struct msghdr *msg, size_t len,
             int flags, int *addr_len) {
    return handle_tcp_recv_enter(sk, msg, flags);
}

SEC("fexit/tcp_recvmsg")
int BPF_PROG(tcp_recvmsg_exit_v519, struct sock *sk, struct msghdr *msg, size_t len,
             int flags, int *addr_len, int ret) {
    return handle_tcp_recv_exit(sk, flags, ret);
}

SEC("fentry/tcp_recvmsg")
int BPF_PROG(tcp_recvmsg_enter_v619, struct sock *sk, struct msghdr *msg, size_t len,
             int flags) {
    return handle_tcp_recv_enter(sk, msg, flags);
}

SEC("fexit/tcp_recvmsg")
int BPF_PROG(tcp_recvmsg_exit_v619, struct sock *sk, struct msghdr *msg, size_t len,
             int flags, int ret) {
    return handle_tcp_recv_exit(sk, flags, ret);
}

/* --- Layer 1B: QUIC v1/v2 Initial-Only Zero-Plaintext UDP Capture --- */
/* Endian-independent explicit big-endian RFC 9000 §16 varint decoder (1/2/4-byte forms). */
static __always_inline int decode_quic_varint4(const __u8 b[4], __u32 *val_out, __u32 *sz_out) {
    /* Load all 4 bytes eagerly at constant stack offsets so LLVM 14 cannot fold
     * branch-dependent &b[1]/&b[3] into `(fp - off) | idx`, which Linux 5.15 rejects. */
    __u32 b0 = b[0];
    __u32 b1 = b[1];
    __u32 b2 = b[2];
    __u32 b3 = b[3];
    asm volatile("" : "+r"(b0), "+r"(b1), "+r"(b2), "+r"(b3));
    __u32 prefix = b0 >> 6;
    if (prefix == 0) {
        *val_out = b0 & 0x3fU;
        *sz_out = 1;
        return 1;
    } else if (prefix == 1) {
        *val_out = ((b0 & 0x3fU) << 8) | b1;
        *sz_out = 2;
        return 1;
    } else if (prefix == 2) {
        *val_out = ((b0 & 0x3fU) << 24) |
                   (b1 << 16) |
                   (b2 << 8) |
                   b3;
        *sz_out = 4;
        return 1;
    }
    return 0; /* 8-byte varint cannot fit in an Initial packet <= 4095B */
}

/* Inspect & emit ONE QUIC v1/v2 Initial packet from linearized `qsc->gather_buf + buf_off`,
 * strictly clamped to its varint Length. Returns total bytes consumed (>0) or 0 if not Initial. */
__noinline int tls_xray_emit_quic_initial(__u32 qslot, __u32 buf_off, __u32 avail_len) {
    if (avail_len < 24 || buf_off >= TLS_XRAY_MAX_CHUNK) return 0;
    struct tls_xray_quic_scratch *qsc = bpf_map_lookup_elem(&quic_scratch_map, &qslot);
    if (!qsc) return 0;

    __u32 boff = buf_off & (TLS_XRAY_MAX_CHUNK - 1);
    __u8 hdr[64] = {};
    /* P2-1: Strictly bound header read to min(avail_len, 64) to avoid over-reading short packets */
    __u32 hdr_read = avail_len < 64 ? avail_len : 64;
    asm volatile("" : "+r"(hdr_read));
    hdr_read &= 0x7f;
    if (hdr_read < 24 || hdr_read > 64) return 0;
    if (bpf_probe_read_kernel(hdr, hdr_read, &qsc->gather_buf[boff]) < 0) return 0;

    __u8 b0 = hdr[0];
    /* Fast rejection of ALL Short Header 1-RTT packets ((b0 & 0x80) == 0) and non-QUIC UDP */
    if ((b0 & 0xC0) != 0xC0) return 0;

    __u32 ver = ((__u32)hdr[1] << 24) | ((__u32)hdr[2] << 16) | ((__u32)hdr[3] << 8) | hdr[4];
    __u8 ptype = (b0 & 0x30) >> 4;
    int is_initial = (ver == QUIC_V1_MAGIC && ptype == 0) || (ver == QUIC_V2_MAGIC && ptype == 1);
    if (!is_initial) return 0;

    __u32 dcid_len = hdr[5];
    if (dcid_len > 20) return 0;
    __u32 scid_pos = 6 + dcid_len; /* 6..26 */
    if (scid_pos >= hdr_read) return 0;
    __u32 scid_len = hdr[scid_pos & 63];
    if (scid_len > 20) return 0;

    __u32 pos = scid_pos + 1 + scid_len; /* 7..47 */
    if (pos + 4 > avail_len) return 0;
    __u32 tok_off = (boff + pos) & (TLS_XRAY_MAX_CHUNK - 1);
    __u8 tok_bytes[4] = {};
    if (bpf_probe_read_kernel(tok_bytes, 4, &qsc->gather_buf[tok_off]) < 0) return 0;
    __u32 tok_len = 0, tok_sz = 0;
    if (!decode_quic_varint4(tok_bytes, &tok_len, &tok_sz) || tok_len > 1024) return 0;

    __u32 len_off = pos + tok_sz + tok_len;
    if (len_off + 4 > avail_len) return 0;

    __u32 len_abs = (boff + len_off) & (TLS_XRAY_MAX_CHUNK - 1);
    __u8 len_bytes[4] = {};
    if (bpf_probe_read_kernel(len_bytes, 4, &qsc->gather_buf[len_abs]) < 0) return 0;
    __u32 pkt_len = 0, len_sz = 0;
    /* RFC 9001 §5.4.2 requires >= 20 bytes (4-byte PN sample offset + 16-byte AEAD tag/sample) */
    if (!decode_quic_varint4(len_bytes, &pkt_len, &len_sz) || pkt_len < 20 || pkt_len > 4095) return 0;

    __u32 initial_total = len_off + len_sz + pkt_len;
    /* Fail closed on truncated or oversized Initial packets (zero mid-packet/coalesced leak!) */
    if (initial_total > avail_len || initial_total >= TLS_XRAY_MAX_CHUNK) return 0;

    asm volatile("" : "+r"(initial_total));
    __u32 clamped = initial_total & (TLS_XRAY_MAX_CHUNK - 1);
    if (clamped < 24) return 0;

    if (bpf_probe_read_kernel(qsc->data, clamped, &qsc->gather_buf[boff]) < 0) return 0;

    qsc->hdr.data_len = clamped;
    asm volatile("" : "+r"(clamped));
    __u64 out_sz = sizeof(struct tls_xray_event_hdr) + ((__u64)clamped & (TLS_XRAY_MAX_CHUNK - 1));
    if (bpf_ringbuf_output(&events, qsc, out_sz, 0) < 0) bump_stat(STAT_RINGBUF_DROPS_L1);
    else bump_stat(STAT_TLS_EVENTS_EMITTED);
    return (int)initial_total;
}

/* Linearize up to MAX_IOV_SEGS scatter-gather UDP iovecs into qsc->gather_buf and emit QUIC Initials. */
static __always_inline void process_quic_iovecs(struct sock *sk, const struct io_seg *segs,
                                                __u32 nr_segs, __u32 dlen,
                                                __u64 msg_name, __u32 msg_namelen, int is_rx) {
    if (dlen < 24 || nr_segs == 0) return;

    /* Fast 1-byte Short-Header / non-QUIC reject BEFORE locking quic_scratch_map! */
    __u8 b0 = 0;
    if (bpf_probe_read_user(&b0, 1, (const void *)segs[0].base) < 0 || (b0 & 0xC0) != 0xC0)
        return;

    __u32 qslot = is_rx ? SCRATCH_QUIC_RX : SCRATCH_QUIC_TX;
    struct tls_xray_quic_scratch *qsc = bpf_map_lookup_elem(&quic_scratch_map, &qslot);
    if (!qsc || !try_acquire_busy(&qsc->in_use)) {
        bump_stat(STAT_RINGBUF_DROPS_L1);
        return;
    }

    __u32 rem = dlen >= TLS_XRAY_MAX_CHUNK ? (TLS_XRAY_MAX_CHUNK - 1) : dlen;
    __u32 total = 0;
    #pragma unroll
    for (int i = 0; i < MAX_IOV_SEGS; i++) {
        if ((__u32)i >= nr_segs || rem == 0) break;
        __u32 take = segs[i].len;
        if (take > rem) take = rem;
        asm volatile("" : "+r"(take));
        take &= (TLS_XRAY_MAX_CHUNK - 1);
        __u32 dst_off = total & (TLS_XRAY_MAX_CHUNK - 1);
        if (take == 0 || dst_off + take >= TLS_XRAY_MAX_CHUNK) break;
        if (bpf_probe_read_user(&qsc->gather_buf[dst_off], take, (const void *)segs[i].base) < 0)
            break;
        total = dst_off + take;
        rem -= take;
    }

    if (total < 24)
        goto out_release;

    __u64 cookie = bpf_get_socket_cookie(sk);
    fill_common_hdr(&qsc->hdr, is_rx ? EV_QUIC_RX : EV_QUIC_TX, cookie, 0, sk);
    if (qsc->hdr.dst_port == 0) {
        qsc->hdr.flags |= FLAG_UDP_UNCONNECTED;
        fill_udp_peer_from_msg_name(&qsc->hdr, sk, msg_name, msg_namelen);
    }

    /* Emit up to 2 Initial packets (supports coalesced / UDP_SEGMENT GSO ML-KEM ClientHello);
     * stops immediately on non-Initial packets so Handshake/1-RTT bytes never enter RingBuf. */
    int c1 = tls_xray_emit_quic_initial(qslot, 0, total);
    if (c1 > 0) {
        stamp_tgid_tls_active();
        if (!(qsc->hdr.flags & FLAG_UDP_UNCONNECTED))
            stamp_l1_to_l2(cookie);
        __u32 consumed = (__u32)c1;
        if (consumed + 24 <= total)
            tls_xray_emit_quic_initial(qslot, consumed, total - consumed);
    }

out_release:
    release_busy(&qsc->in_use);
}

static __always_inline int handle_udp_send_enter(struct sock *sk, struct msghdr *msg, size_t len, int is_v6) {
    if (len < 24) return 0;
    __u64 msg_name = (__u64)BPF_CORE_READ(msg, msg_name);
    __u32 msg_namelen = BPF_CORE_READ(msg, msg_namelen);

    if (is_v6) {
        /* Mirror net/ipv6/udp.c udpv6_sendmsg() delegation to udp_sendmsg() so nested
         * udpv6_sendmsg -> udp_sendmsg never double-tracks or collides on inflight_udp_tx_map:
         *   1. Corked IPv4 pending on AF_INET6 socket (`up->pending == AF_INET`)
         *   2. Explicit `msg_name` (even on connected sockets) with AF_INET or ::ffff:0:0/96
         *   3. Connected peer `skc_v6_daddr` in ::ffff:0:0/96 when `msg_name` is absent */
        struct udp_sock *up = (struct udp_sock *)sk;
        if (BPF_CORE_READ(up, pending) == AF_INET_VAL)
            return 0;
        if (msg_name && msg_namelen >= 2) {
            __u16 fam = 0;
            if (bpf_probe_read_kernel(&fam, sizeof(fam), (const void *)msg_name) == 0) {
                if (fam == AF_INET_VAL)
                    return 0;
                if (fam == AF_INET6_VAL && msg_namelen >= 28) {
                    struct sockaddr_in6 sin6 = {};
                    if (bpf_probe_read_kernel(&sin6, sizeof(sin6), (const void *)msg_name) == 0 &&
                        is_ipv4_mapped_v6(sin6.sin6_addr.in6_u.u6_addr8))
                        return 0;
                }
            }
        } else {
            __u16 dport = BPF_CORE_READ(sk, __sk_common.skc_dport);
            if (dport != 0) {
                __u8 v6[16] = {};
                BPF_CORE_READ_INTO(&v6, sk, __sk_common.skc_v6_daddr.in6_u.u6_addr8);
                if (is_ipv4_mapped_v6(v6)) return 0;
            }
        }
    }

    struct inflight_io io = {};
    if (snapshot_iov_iter(msg, &io) <= 0 || io.nr_segs == 0) return 0;

    /* Fast pre-filter before inserting into inflight_udp_tx_map (drops DNS/1-RTT UDP upfront) */
    __u8 b0 = 0;
    if (bpf_probe_read_user(&b0, 1, (const void *)io.segs[0].base) < 0 || (b0 & 0xC0) != 0xC0)
        return 0;

    struct inflight_udp_rx tx = {
        .sk = (__u64)sk,
        .msg_name = msg_name,
        .nr_segs = io.nr_segs,
        .msg_namelen = msg_namelen,
        .is_v6 = (__u8)is_v6,
    };
    #pragma unroll
    for (int i = 0; i < MAX_IOV_SEGS; i++) {
        tx.segs[i] = io.segs[i];
    }
    __u64 tid = bpf_get_current_pid_tgid();
    if (bpf_map_update_elem(&inflight_udp_tx_map, &tid, &tx, BPF_ANY) < 0)
        bump_stat(STAT_RINGBUF_DROPS_L1);
    return 0;
}

static __always_inline int handle_udp_send_exit(struct sock *sk, size_t len, int ret, int is_v6) {
    __u64 tid = bpf_get_current_pid_tgid();
    struct inflight_udp_rx *tx = bpf_map_lookup_elem(&inflight_udp_tx_map, &tid);
    if (!tx || tx->is_v6 != (__u8)is_v6) return 0;
    struct inflight_udp_rx copy = *tx;
    bpf_map_delete_elem(&inflight_udp_tx_map, &tid);

    /* Never emit QUIC TX events when udp_sendmsg/udpv6_sendmsg failed (ret <= 0) */
    if (ret < 24 || copy.sk != (__u64)sk) return 0;
    __u32 dlen = (__u32)ret;
    if ((__u64)dlen > len) dlen = (__u32)len;
    if (dlen >= TLS_XRAY_MAX_CHUNK) dlen = TLS_XRAY_MAX_CHUNK - 1;
    process_quic_iovecs(sk, copy.segs, copy.nr_segs, dlen, copy.msg_name, copy.msg_namelen, 0);
    return 0;
}

static __always_inline int handle_udp_recv_enter(struct sock *sk, struct msghdr *msg, size_t len, int flags) {
    if (len < 24 || ((__u32)flags & MSG_SKIP_MASK)) return 0;
    struct inflight_io io = {};
    if (snapshot_iov_iter(msg, &io) <= 0 || io.nr_segs == 0) return 0;
    struct inflight_udp_rx rx = {
        .sk = (__u64)sk,
        .msg_name = (__u64)BPF_CORE_READ(msg, msg_name),
        .nr_segs = io.nr_segs,
        .msg_namelen = BPF_CORE_READ(msg, msg_namelen),
    };
    #pragma unroll
    for (int i = 0; i < MAX_IOV_SEGS; i++) {
        rx.segs[i] = io.segs[i];
    }
    __u64 tid = bpf_get_current_pid_tgid();
    if (bpf_map_update_elem(&inflight_udp_rx_map, &tid, &rx, BPF_ANY) < 0)
        bump_stat(STAT_RINGBUF_DROPS_L1);
    return 0;
}

static __always_inline int handle_udp_recv_exit(struct sock *sk, struct msghdr *msg, size_t len, int flags, int ret) {
    __u64 tid = bpf_get_current_pid_tgid();
    struct inflight_udp_rx *rx = bpf_map_lookup_elem(&inflight_udp_rx_map, &tid);
    int has_rx = 0;
    struct inflight_udp_rx copy = {};
    if (rx) {
        copy = *rx;
        has_rx = 1;
        bpf_map_delete_elem(&inflight_udp_rx_map, &tid);
    }
    if (len < 24 || ret < 24 || ((__u32)flags & MSG_SKIP_MASK)) return 0;
    if (!has_rx || copy.sk != (__u64)sk) {
        /* Do not charge expected kernel-buffer skips (e.g. ITER_KVEC/ITER_BVEC) to drop metrics. */
        if (has_rx || is_user_iov_iter(msg))
            bump_stat(STAT_RINGBUF_DROPS_L1);
        return 0;
    }
    __u32 dlen = (__u32)ret;
    if ((__u64)dlen > len) dlen = (__u32)len;
    if (dlen >= TLS_XRAY_MAX_CHUNK) dlen = TLS_XRAY_MAX_CHUNK - 1;
    /* In Linux ____sys_recvmsg(), msg->msg_name points to a kernel struct sockaddr_storage (128B)
     * populated by udp_recvmsg() before fexit while msg->msg_namelen is 0 until inet_recvmsg returns.
     * Avoid reading `int *addr_len` from fexit ctx for Linux 5.15 btf_ctx_access compatibility! */
    __u32 namelen = copy.msg_name ? 128 : 0;
    process_quic_iovecs(sk, copy.segs, copy.nr_segs, dlen, copy.msg_name, namelen, 1);
    return 0;
}

SEC("fentry/udp_sendmsg")
int BPF_PROG(udp_sendmsg_enter, struct sock *sk, struct msghdr *msg, size_t len) {
    return handle_udp_send_enter(sk, msg, len, 0);
}

SEC("fexit/udp_sendmsg")
int BPF_PROG(udp_sendmsg_exit, struct sock *sk, struct msghdr *msg, size_t len, int ret) {
    return handle_udp_send_exit(sk, len, ret, 0);
}

SEC("fentry/udpv6_sendmsg")
int BPF_PROG(udpv6_sendmsg_enter, struct sock *sk, struct msghdr *msg, size_t len) {
    return handle_udp_send_enter(sk, msg, len, 1);
}

SEC("fexit/udpv6_sendmsg")
int BPF_PROG(udpv6_sendmsg_exit, struct sock *sk, struct msghdr *msg, size_t len, int ret) {
    return handle_udp_send_exit(sk, len, ret, 1);
}

SEC("fentry/udp_recvmsg")
int BPF_PROG(udp_recvmsg_enter_v515, struct sock *sk, struct msghdr *msg, size_t len,
             int noblock, int flags) {
    return handle_udp_recv_enter(sk, msg, len, flags);
}

SEC("fexit/udp_recvmsg")
int BPF_PROG(udp_recvmsg_exit_v515, struct sock *sk, struct msghdr *msg, size_t len,
             int noblock, int flags, int *addr_len, int ret) {
    return handle_udp_recv_exit(sk, msg, len, flags, ret);
}

SEC("fentry/udp_recvmsg")
int BPF_PROG(udp_recvmsg_enter_v519, struct sock *sk, struct msghdr *msg, size_t len,
             int flags) {
    return handle_udp_recv_enter(sk, msg, len, flags);
}

SEC("fexit/udp_recvmsg")
int BPF_PROG(udp_recvmsg_exit_v519, struct sock *sk, struct msghdr *msg, size_t len,
             int flags, int *addr_len, int ret) {
    return handle_udp_recv_exit(sk, msg, len, flags, ret);
}

SEC("fentry/udp_recvmsg")
int BPF_PROG(udp_recvmsg_enter_v619, struct sock *sk, struct msghdr *msg, size_t len,
             int flags) {
    return handle_udp_recv_enter(sk, msg, len, flags);
}

SEC("fexit/udp_recvmsg")
int BPF_PROG(udp_recvmsg_exit_v619, struct sock *sk, struct msghdr *msg, size_t len,
             int flags, int ret) {
    return handle_udp_recv_exit(sk, msg, len, flags, ret);
}

SEC("fentry/udpv6_recvmsg")
int BPF_PROG(udpv6_recvmsg_enter_v515, struct sock *sk, struct msghdr *msg, size_t len,
             int noblock, int flags) {
    return handle_udp_recv_enter(sk, msg, len, flags);
}

SEC("fexit/udpv6_recvmsg")
int BPF_PROG(udpv6_recvmsg_exit_v515, struct sock *sk, struct msghdr *msg, size_t len,
             int noblock, int flags, int *addr_len, int ret) {
    return handle_udp_recv_exit(sk, msg, len, flags, ret);
}

SEC("fentry/udpv6_recvmsg")
int BPF_PROG(udpv6_recvmsg_enter_v519, struct sock *sk, struct msghdr *msg, size_t len,
             int flags) {
    return handle_udp_recv_enter(sk, msg, len, flags);
}

SEC("fexit/udpv6_recvmsg")
int BPF_PROG(udpv6_recvmsg_exit_v519, struct sock *sk, struct msghdr *msg, size_t len,
             int flags, int *addr_len, int ret) {
    return handle_udp_recv_exit(sk, msg, len, flags, ret);
}

SEC("fentry/udpv6_recvmsg")
int BPF_PROG(udpv6_recvmsg_enter_v619, struct sock *sk, struct msghdr *msg, size_t len,
             int flags) {
    return handle_udp_recv_enter(sk, msg, len, flags);
}

SEC("fexit/udpv6_recvmsg")
int BPF_PROG(udpv6_recvmsg_exit_v619, struct sock *sk, struct msghdr *msg, size_t len,
             int flags, int ret) {
    return handle_udp_recv_exit(sk, msg, len, flags, ret);
}

/* --- Layer 2A: OpenSSL / BoringSSL ABI-Stable X.509 DER & Verification Probes --- */
static __always_inline int is_l2_gated(struct hs_ctx *h) {
    if (!h || h->verify_depth != 0)
        return 0;
    if (h->hs_depth > 0)
        return 1;
    __u64 last = *(volatile __u64 *)&h->last_tls_ns;
    if (last == 0)
        return 0;
    __u64 now = bpf_ktime_get_ns();
    return now <= last || (now - last) < TLS_ACTIVE_NS;
}

static __always_inline __u64 resolve_l2_state(__u64 tid, struct hs_ctx *h,
                                              struct ssl_conn_state **out_cs) {
    *out_cs = NULL;
    if (!h) return 0;
    if (h->ssl_ptr) {
        struct ssl_key k = { .tgid = (__u32)(tid >> 32), .ssl_ptr = h->ssl_ptr };
        struct ssl_conn_state *cs = bpf_map_lookup_elem(&ssl_sock_map, &k);
        if (cs) {
            *out_cs = cs;
            if (cs->sock_cookie) return cs->sock_cookie;
        }
    }
    return h->sock_cookie;
}

static __always_inline void emit_der_event(__u32 slot, __u64 tid, __u64 orig, __u32 der_len, int is_local) {
    asm volatile("" : "+r"(der_len));
    der_len &= (TLS_XRAY_MAX_DER - 1);
    if (der_len < 32) return;

    struct tls_xray_scratch_l1 *sc = bpf_map_lookup_elem(&scratch_map, &slot);
    if (!sc || !try_acquire_busy(&sc->in_use)) {
        bump_stat(STAT_RINGBUF_DROPS_L2);
        return;
    }
    if (bpf_probe_read_user(sc->data, der_len, (const void *)orig) < 0 || sc->data[0] != 0x30)
        goto out_release;

    struct hs_ctx *h = bpf_map_lookup_elem(&hs_map, &tid);
    if (!h || h->verify_depth > 0)
        goto out_release;

    struct ssl_conn_state *cs = NULL;
    __u64 cookie = resolve_l2_state(tid, h, &cs);
    fill_common_hdr(&sc->hdr, EV_X509_DER, cookie, h->ssl_ptr, NULL);
    sc->hdr.data_len = der_len;

    if (is_local) {
        sc->hdr.cert_source = CERT_SRC_LOCAL_I2D;
        sc->hdr.cert_index = cs ? cs->local_cert_idx++ : h->local_cert_idx++;
    } else {
        sc->hdr.cert_source = CERT_SRC_PEER_D2I;
        sc->hdr.cert_index = cs ? cs->peer_cert_idx++ : h->peer_cert_idx++;
        if (cs) cs->peer_cert_pending = 1;
        h->peer_cert_pending = 1;
    }

    asm volatile("" : "+r"(der_len));
    __u64 out_sz = sizeof(struct tls_xray_event_hdr) + ((__u64)der_len & (TLS_XRAY_MAX_DER - 1));
    if (bpf_ringbuf_output(&events, sc, out_sz, 0) < 0) bump_stat(STAT_RINGBUF_DROPS_L2);
    else bump_stat(STAT_DER_EVENTS_EMITTED);

out_release:
    release_busy(&sc->in_use);
}

SEC("uprobe")
int BPF_KPROBE(on_ssl_handshake_enter, void *ssl) {
    __u64 tid = bpf_get_current_pid_tgid();
    __u64 now = bpf_ktime_get_ns();
    struct hs_ctx *h = bpf_map_lookup_elem(&hs_map, &tid);
    if (h) {
        if (h->hs_depth == 0 || (ssl && (__u64)ssl != h->ssl_ptr)) {
            h->sock_cookie = 0;
            h->peer_cert_idx = 0;
            h->local_cert_idx = 0;
            h->peer_cert_pending = 0;
            h->last_tls_ns = now;
        }
        h->hs_depth += 1;
        if (ssl) h->ssl_ptr = (__u64)ssl;
    } else {
        struct hs_ctx init = { .hs_depth = 1, .ssl_ptr = (__u64)ssl, .last_tls_ns = now };
        bpf_map_update_elem(&hs_map, &tid, &init, BPF_ANY);
    }
    return 0;
}

SEC("uretprobe")
int BPF_KRETPROBE(on_ssl_handshake_exit, int ret) {
    __u64 tid = bpf_get_current_pid_tgid();
    struct hs_ctx *h = bpf_map_lookup_elem(&hs_map, &tid);
    if (!h) return 0;
    if (h->hs_depth > 0) h->hs_depth -= 1;
    if (h->hs_depth == 0 && (ret == 1 || ret == 0)) {
        if (h->ssl_ptr) {
            struct ssl_key k = { .tgid = (__u32)(tid >> 32), .ssl_ptr = h->ssl_ptr };
            bpf_map_delete_elem(&ssl_sock_map, &k);
        }
        bpf_map_delete_elem(&hs_map, &tid);
    }
    return 0;
}

SEC("uprobe")
int BPF_KPROBE(on_ssl_free, void *ssl) {
    if (!ssl) return 0;
    __u64 tid = bpf_get_current_pid_tgid();
    struct ssl_key k = { .tgid = (__u32)(tid >> 32), .ssl_ptr = (__u64)ssl };
    bpf_map_delete_elem(&ssl_sock_map, &k);
    struct hs_ctx *h = bpf_map_lookup_elem(&hs_map, &tid);
    if (h && h->ssl_ptr == (__u64)ssl && h->hs_depth == 0) {
        bpf_map_delete_elem(&hs_map, &tid);
    }
    return 0;
}

SEC("uprobe")
int BPF_KPROBE(on_d2i_x509_enter, void *px, const unsigned char **in_pp, long len) {
    __u64 tid = bpf_get_current_pid_tgid();
    struct hs_ctx *h = bpf_map_lookup_elem(&hs_map, &tid);
    if (!is_l2_gated(h) || !in_pp) return 0;
    __u64 orig = 0;
    if (bpf_probe_read_user(&orig, sizeof(orig), in_pp) < 0 || !orig) return 0;
    struct der_ctx d = { .ptr_slot = (__u64)in_pp, .orig_ptr = orig };
    bpf_map_update_elem(&d2i_map, &tid, &d, BPF_ANY);
    return 0;
}

SEC("uretprobe")
int BPF_KRETPROBE(on_d2i_x509_exit, void *ret) {
    __u64 tid = bpf_get_current_pid_tgid();
    struct der_ctx *d = bpf_map_lookup_elem(&d2i_map, &tid);
    if (!d) return 0;
    __u64 in_pp = d->ptr_slot, orig = d->orig_ptr;
    bpf_map_delete_elem(&d2i_map, &tid);
    if (!ret || !in_pp || !orig) return 0;
    __u64 new_ptr = 0;
    if (bpf_probe_read_user(&new_ptr, sizeof(new_ptr), (const void *)in_pp) < 0 || new_ptr <= orig)
        return 0;
    __u64 diff = new_ptr - orig;
    if (diff < 32) return 0;
    if (diff >= TLS_XRAY_MAX_DER) {
        bump_stat(STAT_RINGBUF_DROPS_L2);
        return 0;
    }
    emit_der_event(SCRATCH_D2I, tid, orig, (__u32)diff, 0);
    return 0;
}

SEC("uprobe")
int BPF_KPROBE(on_i2d_x509_enter, const void *x, unsigned char **out_pp) {
    __u64 tid = bpf_get_current_pid_tgid();
    struct hs_ctx *h = bpf_map_lookup_elem(&hs_map, &tid);
    if (!is_l2_gated(h) || !out_pp) return 0;
    __u64 orig = 0;
    if (bpf_probe_read_user(&orig, sizeof(orig), out_pp) < 0) return 0;
    struct der_ctx d = { .ptr_slot = (__u64)out_pp, .orig_ptr = orig };
    bpf_map_update_elem(&i2d_map, &tid, &d, BPF_ANY);
    return 0;
}

SEC("uretprobe")
int BPF_KRETPROBE(on_i2d_x509_exit, int ret) {
    __u64 tid = bpf_get_current_pid_tgid();
    struct der_ctx *d = bpf_map_lookup_elem(&i2d_map, &tid);
    if (!d) return 0;
    __u64 out_pp = d->ptr_slot, orig = d->orig_ptr;
    bpf_map_delete_elem(&i2d_map, &tid);
    if (ret < 32) return 0;
    if ((__u32)ret >= TLS_XRAY_MAX_DER) {
        bump_stat(STAT_RINGBUF_DROPS_L2);
        return 0;
    }
    if (!orig) {
        if (!out_pp || bpf_probe_read_user(&orig, sizeof(orig), (const void *)out_pp) < 0 || !orig)
            return 0;
    }
    emit_der_event(SCRATCH_I2D, tid, orig, (__u32)ret, 1);
    return 0;
}

SEC("uprobe")
int BPF_KPROBE(on_x509_verify_enter) {
    __u64 tid = bpf_get_current_pid_tgid();
    struct hs_ctx *h = bpf_map_lookup_elem(&hs_map, &tid);
    if (h) h->verify_depth += 1;
    return 0;
}

SEC("uretprobe")
int BPF_KRETPROBE(on_x509_verify_exit, int ret) {
    __u64 tid = bpf_get_current_pid_tgid();
    struct hs_ctx *h = bpf_map_lookup_elem(&hs_map, &tid);
    if (!h) return 0;
    if (h->verify_depth > 0) h->verify_depth -= 1;
    if (h->verify_depth > 0) return 0;

    struct ssl_conn_state *cs = NULL;
    __u64 cookie = resolve_l2_state(tid, h, &cs);
    __u8 pending = cs ? cs->peer_cert_pending : h->peer_cert_pending;
    if (!pending) return 0;
    if (cs) cs->peer_cert_pending = 0;
    h->peer_cert_pending = 0;

    struct tls_xray_event_hdr hdr;
    fill_common_hdr(&hdr, EV_X509_VFY, cookie, h->ssl_ptr, NULL);
    hdr.verify_ret = ret;
    if (bpf_ringbuf_output(&events, &hdr, sizeof(hdr), 0) < 0)
        bump_stat(STAT_RINGBUF_DROPS_L2);
    return 0;
}

/* --- Layer 2B: Go Runtime Entry-Only Uprobe (`crypto/x509.ParseCertificate`, Go >= 1.18 ABIInternal) ---
 * Zero uretprobe (immune to runtime.morestack stack relocation crashes!).
 * Gated by per-tgid L1 TLS/QUIC active window + two-bucket atomic token rate limiter:
 * self-signed root CAs (e.g. ~140 SystemCertPool() loads) draw from `go_selfsigned_budget`
 * so they can NEVER starve CA-issued TLS 1.3 leaf/intermediate certificates (`go_cert_budget`). */
#define DER_TL_VAL_OFF(r)     ((__u32)(r) & 0x3FFFU)
#define DER_TL_VAL_LEN(r)     (((__u32)(r) >> 14) & 0x3FFFU)
#define DER_TL_MATCHED_OPT(r) (((__u32)(r) >> 28) & 1U)

/* Opaque-mask byte load into `sc->data[TLS_XRAY_MAX_DER]`: prevents LLVM 19+/23 from eliding
 * `& (TLS_XRAY_MAX_DER - 1)` after reordering scalar comparisons, keeping Linux 5.14/5.15 verifier happy. */
static __always_inline __u8 der_byte_at(const __u8 *buf, __u32 idx) {
    asm volatile("" : "+r"(idx));
    return buf[idx & (TLS_XRAY_MAX_DER - 1)];
}

/* Global BPF subprogram (pure scalar args, Linux 5.14 EL9 & 5.15 WSL2 compatible):
 * Parse one ASN.1 DER Tag-Length at `off` inside `scratch_map[slot]->data[0..der_len)`.
 * Returns -1 on bounds/encoding/tag failure, else packed non-negative 32-bit int:
 *   bit 28      = matched_opt (1 if tag == opt_tag, 0 if tag == req_tag)
 *   bits 14..27 = vlen (0..16383)
 *   bits 0..13  = val_off (0..16383) */
__noinline int tls_xray_der_read_tl(__u32 slot, __u32 der_len, __u32 off,
                                    __u32 req_tag, __u32 opt_tag) {
    struct tls_xray_scratch_l1 *sc = bpf_map_lookup_elem(&scratch_map, &slot);
    if (!sc || der_len < 32 || der_len >= TLS_XRAY_MAX_DER)
        return -1;
    if (off >= der_len || der_len - off < 2)
        return -1;

    const __u8 *buf = sc->data;
    __u8 tag = der_byte_at(buf, off);
    __u32 matched_opt = 0;
    if (tag == (__u8)req_tag) {
        matched_opt = 0;
    } else if (opt_tag != 0 && tag == (__u8)opt_tag) {
        matched_opt = 1;
    } else {
        return -1;
    }

    __u8 b1 = der_byte_at(buf, off + 1);
    __u32 hdr_sz = 2;
    __u32 vlen = 0;
    if (b1 < 0x80) {
        vlen = b1;
    } else if (b1 == 0x81) {
        if (der_len - off < 3)
            return -1;
        hdr_sz = 3;
        vlen = der_byte_at(buf, off + 2);
    } else if (b1 == 0x82) {
        if (der_len - off < 4)
            return -1;
        hdr_sz = 4;
        vlen = ((__u32)der_byte_at(buf, off + 2) << 8) |
               (__u32)der_byte_at(buf, off + 3);
    } else {
        return -1;
    }

    __u32 val_off = off + hdr_sz;
    if (val_off > der_len || vlen > der_len - val_off)
        return -1;
    if (val_off >= TLS_XRAY_MAX_DER || vlen >= TLS_XRAY_MAX_DER)
        return -1;

    return (int)((matched_opt << 28) | ((vlen & 0x3FFFU) << 14) | (val_off & 0x3FFFU));
}

/* Branchless 1..8-byte slice equality helper (eliminates 8-way per-iteration verifier branching).
 * Returns 0 if equal, 1 if different, -1 on invalid arguments or map lookup failure. */
__noinline int tls_xray_der_cmp8(__u32 slot, __u32 a_off, __u32 b_off, __u32 chunk_len) {
    if (chunk_len < 1 || chunk_len > 8)
        return -1;
    struct tls_xray_scratch_l1 *sc = bpf_map_lookup_elem(&scratch_map, &slot);
    if (!sc)
        return -1;

    const __u8 *buf = sc->data;
    __u32 diff = 0;
#pragma unroll
    for (__u32 j = 0; j < 8; j++) {
        __u8 va = der_byte_at(buf, a_off + j);
        __u8 vb = der_byte_at(buf, b_off + j);
        __u32 active = ((__u32)(j - chunk_len)) >> 31;
        asm volatile("" : "+r"(active));
        __u32 mask = 0U - active;
        diff |= ((__u32)(va ^ vb)) & mask;
    }
    return diff != 0 ? 1 : 0;
}

/* Linear O(len/8) full DN comparison for 4..256-byte DER Name slices.
 * Returns 1 if equal, 0 if unequal or out of supported range. */
__noinline int tls_xray_der_dn_equal(__u32 slot, __u32 a_off, __u32 b_off, __u32 len) {
    if (len < 4 || len > 256)
        return 0;

    for (__u32 i = 0; i < 32; i++) {
        __u32 base = i * 8;
        if (base >= len)
            return 1;
        __u32 rem = len - base;
        if (rem <= 8)
            return tls_xray_der_cmp8(slot, a_off + base, b_off + base, rem) == 0 ? 1 : 0;
        if (tls_xray_der_cmp8(slot, a_off + base, b_off + base, 8) != 0)
            return 0;
    }
    return 1;
}

/* Check whether DER X.509 certificate in `scratch_map[slot]->data[0..der_len)` is self-signed
 * (issuer DN == subject DN, 4..256 bytes). DNs > 256 bytes conservatively return 0 so normal
 * leaf certs are never misclassified into the 4-slot self-signed root CA bucket. */
__noinline int tls_xray_der_is_self_signed(__u32 slot, __u32 der_len) {
    if (der_len < 32 || der_len >= TLS_XRAY_MAX_DER)
        return 0;

    int tl;
    __u32 pos = 0;

    /* Outer Certificate SEQUENCE */
    tl = tls_xray_der_read_tl(slot, der_len, pos, 0x30, 0);
    if (tl < 0) return 0;
    pos = DER_TL_VAL_OFF(tl);

    /* tbsCertificate SEQUENCE */
    tl = tls_xray_der_read_tl(slot, der_len, pos, 0x30, 0);
    if (tl < 0) return 0;
    pos = DER_TL_VAL_OFF(tl);

    /* serialNumber INTEGER (0x02) or optional [0] EXPLICIT Version (0xA0) */
    tl = tls_xray_der_read_tl(slot, der_len, pos, 0x02, 0xA0);
    if (tl < 0) return 0;
    if (DER_TL_MATCHED_OPT(tl)) {
        pos = DER_TL_VAL_OFF(tl) + DER_TL_VAL_LEN(tl);
        tl = tls_xray_der_read_tl(slot, der_len, pos, 0x02, 0);
        if (tl < 0) return 0;
    }
    /* Skip serialNumber INTEGER */
    pos = DER_TL_VAL_OFF(tl) + DER_TL_VAL_LEN(tl);

    /* signature AlgorithmIdentifier SEQUENCE */
    tl = tls_xray_der_read_tl(slot, der_len, pos, 0x30, 0);
    if (tl < 0) return 0;
    pos = DER_TL_VAL_OFF(tl) + DER_TL_VAL_LEN(tl);

    /* issuer Name SEQUENCE */
    tl = tls_xray_der_read_tl(slot, der_len, pos, 0x30, 0);
    if (tl < 0) return 0;
    __u32 issuer_off = DER_TL_VAL_OFF(tl);
    __u32 issuer_len = DER_TL_VAL_LEN(tl);
    pos = issuer_off + issuer_len;

    /* validity Validity SEQUENCE */
    tl = tls_xray_der_read_tl(slot, der_len, pos, 0x30, 0);
    if (tl < 0) return 0;
    pos = DER_TL_VAL_OFF(tl) + DER_TL_VAL_LEN(tl);

    /* subject Name SEQUENCE */
    tl = tls_xray_der_read_tl(slot, der_len, pos, 0x30, 0);
    if (tl < 0) return 0;
    __u32 subject_off = DER_TL_VAL_OFF(tl);
    __u32 subject_len = DER_TL_VAL_LEN(tl);

    if (issuer_len != subject_len || issuer_len < 4 || issuer_len > 256)
        return 0;

    return tls_xray_der_dn_equal(slot, issuer_off, subject_off, issuer_len);
}

SEC("uprobe")
int on_go_x509_parse_cert(struct pt_regs *ctx) {
    __u32 tgid = (__u32)(bpf_get_current_pid_tgid() >> 32);
    struct tgid_tls_state *ts = bpf_map_lookup_elem(&tgid_tls_map, &tgid);
    if (!ts) return 0;

    __u64 now = bpf_ktime_get_ns();
    __u64 last = *(volatile __u64 *)&ts->last_tls_ns;
    if (now > last && (now - last) >= TLS_ACTIVE_NS) return 0;

    /* Fast-path skip only if BOTH leaf and self-signed buckets are exhausted */
    if (*(volatile __s32 *)&ts->go_cert_budget <= 0 &&
        *(volatile __s32 *)&ts->go_selfsigned_budget <= 0)
        return 0;

#if defined(__TARGET_ARCH_x86)
    __u64 der_ptr = ctx->ax;
    __u64 der_len_64 = ctx->bx;
#elif defined(__TARGET_ARCH_arm64)
    __u64 der_ptr = PT_REGS_PARM1(ctx);
    __u64 der_len_64 = PT_REGS_PARM2(ctx);
#else
    return 0;
#endif

    if (!der_ptr || der_len_64 < 32) return 0;
    if (der_len_64 >= TLS_XRAY_MAX_DER) {
        bump_stat(STAT_RINGBUF_DROPS_L2);
        return 0;
    }
    __u32 der_len = (__u32)der_len_64;
    asm volatile("" : "+r"(der_len));
    der_len &= (TLS_XRAY_MAX_DER - 1);
    if (der_len < 32) return 0;

    __u32 slot = SCRATCH_GO_X509;
    struct tls_xray_scratch_l1 *sc = bpf_map_lookup_elem(&scratch_map, &slot);
    if (!sc || !try_acquire_busy(&sc->in_use)) {
        bump_stat(STAT_RINGBUF_DROPS_L2);
        return 0;
    }
    if (bpf_probe_read_user(sc->data, der_len, (const void *)der_ptr) < 0 || sc->data[0] != 0x30)
        goto out_release;

    int is_self_signed = tls_xray_der_is_self_signed(slot, der_len);
    __s32 *bucket = is_self_signed ? &ts->go_selfsigned_budget : &ts->go_cert_budget;
    if (!try_consume_token(bucket))
        goto out_release;

    /* Always emit sock_cookie = 0 (Go M:N goroutines multiplex across OS tids); userspace joins by (pid, ±500ms, SNI) */
    fill_common_hdr(&sc->hdr, EV_X509_DER, 0, 0, NULL);
    sc->hdr.data_len = der_len;
    sc->hdr.cert_source = CERT_SRC_GO_X509;
    sc->hdr.cert_index = 0;

    asm volatile("" : "+r"(der_len));
    __u64 out_sz = sizeof(struct tls_xray_event_hdr) + ((__u64)der_len & (TLS_XRAY_MAX_DER - 1));
    if (bpf_ringbuf_output(&events, sc, out_sz, 0) < 0) bump_stat(STAT_RINGBUF_DROPS_L2);
    else bump_stat(STAT_DER_EVENTS_EMITTED);

out_release:
    release_busy(&sc->in_use);
    return 0;
}

/* --- Layer 2C: GnuTLS Public X.509 DER & Verify Peers Probes (Strictly Zero-Plaintext) ---
 * Never hooks GnuTLS record recv/send/cork/uncork or gnutls_x509_crt_export*.
 * `gnutls_handshake` entry reuses `on_ssl_handshake_enter`; `gnutls_deinit` reuses `on_ssl_free`. */

SEC("uretprobe")
int BPF_KRETPROBE(on_gnutls_handshake_exit, int ret) {
    (void)ret;
    __u64 tid = bpf_get_current_pid_tgid();
    struct hs_ctx *h = bpf_map_lookup_elem(&hs_map, &tid);
    if (!h)
        return 0;
    if (h->hs_depth > 0)
        h->hs_depth -= 1;
    /* Preserve hs_map and ssl_sock_map after gnutls_handshake returns 0 because gnutls-cli
     * and libcurl-gnutls invoke gnutls_certificate_verify_peers3() -> gnutls_x509_crt_import()
     * immediately AFTER gnutls_handshake() returns 0. */
    h->last_tls_ns = bpf_ktime_get_ns();
    return 0;
}

SEC("uprobe")
int BPF_KPROBE(on_gnutls_x509_crt_import, void *cert, const void *datum_ptr, unsigned int format) {
    (void)cert;
    /* Strictly GNUTLS_X509_FMT_DER (0) only. */
    if (format != 0U || !datum_ptr)
        return 0;

    __u64 tid = bpf_get_current_pid_tgid();
    __u32 tgid = (__u32)(tid >> 32);
    __u64 now = bpf_ktime_get_ns();

    struct hs_ctx *h = bpf_map_lookup_elem(&hs_map, &tid);
    struct ssl_conn_state *cs = NULL;
    struct tgid_tls_state *fallback_ts = NULL;
    __u64 cookie = 0;
    __u64 ssl_ptr = 0;
    __u8 idx = 0;
    int has_hs = 0;

    if (h) {
        if (h->hs_depth > 0) {
            has_hs = 1;
        } else {
            __u64 last = *(volatile __u64 *)&h->last_tls_ns;
            if (last != 0 && (now <= last || (now - last) < TLS_ACTIVE_NS))
                has_hs = 1;
        }
    }

    if (has_hs && h) {
        cookie = resolve_l2_state(tid, h, &cs);
        ssl_ptr = h->ssl_ptr;
        idx = cs ? cs->peer_cert_idx : h->peer_cert_idx;
        if (idx >= 12)
            return 0;
    } else {
        fallback_ts = bpf_map_lookup_elem(&tgid_tls_map, &tgid);
        if (!fallback_ts)
            return 0;
        __u64 last = *(volatile __u64 *)&fallback_ts->last_tls_ns;
        if (last == 0 || (now > last && (now - last) >= TLS_ACTIVE_NS))
            return 0;
        if (*(volatile __s32 *)&fallback_ts->gnutls_fallback_budget <= 0)
            return 0;
    }

    struct gnutls_datum_abi d = {};
    if (bpf_probe_read_user(&d, sizeof(d), datum_ptr) < 0)
        return 0;
    if (!d.data || d.size < 32)
        return 0;
    if (d.size >= TLS_XRAY_MAX_DER) {
        bump_stat(STAT_RINGBUF_DROPS_L2);
        return 0;
    }

    __u32 der_len = d.size;
    asm volatile("" : "+r"(der_len));
    der_len &= (TLS_XRAY_MAX_DER - 1);
    if (der_len < 32)
        return 0;

    __u32 slot = SCRATCH_GNUTLS;
    struct tls_xray_scratch_l1 *sc = bpf_map_lookup_elem(&scratch_map, &slot);
    if (!sc || !try_acquire_busy(&sc->in_use)) {
        bump_stat(STAT_RINGBUF_DROPS_L2);
        return 0;
    }
    if (bpf_probe_read_user(sc->data, der_len, (const void *)d.data) < 0 || sc->data[0] != 0x30)
        goto out_release;

    /* Drop p11-kit DER self-signed root CAs:
     * - Active handshake (has_hs): drop self-signed at idx > 0 while preserving self-signed leaves (idx == 0).
     * - Cross-thread fallback (!has_hs): always drop self-signed certs and enforce per-tgid atomic rate limit. */
    if ((!has_hs || idx > 0) && tls_xray_der_is_self_signed(slot, der_len))
        goto out_release;
    if (!has_hs) {
        if (!fallback_ts || !try_consume_token(&fallback_ts->gnutls_fallback_budget))
            goto out_release;
    }

    fill_common_hdr(&sc->hdr, EV_X509_DER, cookie, ssl_ptr, NULL);
    sc->hdr.data_len = der_len;
    sc->hdr.cert_source = CERT_SRC_GNUTLS_X509;
    sc->hdr.cert_index = idx;

    if (has_hs && h) {
        __u8 next_idx = idx + 1;
        if (cs) {
            cs->peer_cert_idx = next_idx;
            cs->peer_cert_pending = 1;
        }
        h->peer_cert_idx = next_idx;
        h->peer_cert_pending = 1;
    }

    asm volatile("" : "+r"(der_len));
    __u64 out_sz = sizeof(struct tls_xray_event_hdr) + ((__u64)der_len & (TLS_XRAY_MAX_DER - 1));
    if (bpf_ringbuf_output(&events, sc, out_sz, 0) < 0)
        bump_stat(STAT_RINGBUF_DROPS_L2);
    else
        bump_stat(STAT_DER_EVENTS_EMITTED);

out_release:
    release_busy(&sc->in_use);
    return 0;
}

static __always_inline int enter_gnutls_vfy(void *session, void *status_ptr) {
    __u64 tid = bpf_get_current_pid_tgid();
    __u64 now = bpf_ktime_get_ns();
    struct gnutls_vfy_ctx *v = bpf_map_lookup_elem(&gnutls_vfy_map, &tid);
    if (v) {
        __u64 entered = *(volatile __u64 *)&v->enter_ns;
        if (now > entered && (now - entered) > TLS_ACTIVE_NS) {
            /* Stale entry left by an abnormal unwind (> 5s): self-heal instead of wedging. */
            v->session = (__u64)session;
            v->status_ptr = (__u64)status_ptr;
            v->enter_ns = now;
            v->depth = 1;
        } else {
            /* Keep nested enter/exit balanced (including status_ptr == NULL) without clobbering outer ctx. */
            v->depth += 1;
        }
        return 0;
    }
    struct gnutls_vfy_ctx init = {
        .session = (__u64)session,
        .status_ptr = (__u64)status_ptr,
        .enter_ns = now,
        .depth = 1,
    };
    bpf_map_update_elem(&gnutls_vfy_map, &tid, &init, BPF_ANY);
    return 0;
}

SEC("uprobe")
int BPF_KPROBE(on_gnutls_vfy_enter, void *session, const void *data, unsigned int elements,
               unsigned int *status) {
    (void)data;
    (void)elements;
    return enter_gnutls_vfy(session, status);
}

SEC("uprobe")
int BPF_KPROBE(on_gnutls_vfy3_enter, void *session, const char *hostname, unsigned int *status) {
    (void)hostname;
    return enter_gnutls_vfy(session, status);
}

SEC("uprobe")
int BPF_KPROBE(on_gnutls_vfy2_enter, void *session, unsigned int *status) {
    return enter_gnutls_vfy(session, status);
}

SEC("uretprobe")
int BPF_KRETPROBE(on_gnutls_vfy_exit, int ret) {
    __u64 tid = bpf_get_current_pid_tgid();
    struct gnutls_vfy_ctx *v = bpf_map_lookup_elem(&gnutls_vfy_map, &tid);
    if (!v)
        return 0;
    if (v->depth > 1) {
        v->depth -= 1;
        return 0;
    }
    __u64 session = v->session;
    __u64 status_ptr = v->status_ptr;
    bpf_map_delete_elem(&gnutls_vfy_map, &tid);

    if (!status_ptr)
        return 0;

    __s32 vfy_ret = -1;
    if (ret == 0) {
        __u32 status = 0;
        if (bpf_probe_read_user(&status, sizeof(status), (const void *)status_ptr) == 0) {
            vfy_ret = (status == 0) ? 1 : 0;
        }
    } else if (ret < 0) {
        vfy_ret = -1;
    }

    __u64 cookie = 0;
    __u64 ssl_ptr = session;
    struct hs_ctx *h = bpf_map_lookup_elem(&hs_map, &tid);
    if (h) {
        struct ssl_conn_state *cs = NULL;
        cookie = resolve_l2_state(tid, h, &cs);
        if (!ssl_ptr)
            ssl_ptr = h->ssl_ptr;
        if (cs)
            cs->peer_cert_pending = 0;
        h->peer_cert_pending = 0;
    } else if (session) {
        struct ssl_key k = { .tgid = (__u32)(tid >> 32), .ssl_ptr = session };
        struct ssl_conn_state *cs = bpf_map_lookup_elem(&ssl_sock_map, &k);
        if (cs) {
            cookie = cs->sock_cookie;
            cs->peer_cert_pending = 0;
        }
    }

    struct tls_xray_event_hdr hdr;
    fill_common_hdr(&hdr, EV_X509_VFY, cookie, ssl_ptr, NULL);
    hdr.verify_ret = vfy_ret;
    if (bpf_ringbuf_output(&events, &hdr, sizeof(hdr), 0) < 0)
        bump_stat(STAT_RINGBUF_DROPS_L2);
    return 0;
}
