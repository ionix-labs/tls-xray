/* SPDX-License-Identifier: Dual BSD/GPL */
#ifndef __TLS_XRAY_H
#define __TLS_XRAY_H

#define TLS_XRAY_MAX_CHUNK   4096U
#define TLS_XRAY_MAX_DER     16384U
#define TLS_XRAY_MAX_DATA    16384U
#define TLS_XRAY_TLS_BUDGET  8192U

#define EV_TLS_TX    1U
#define EV_TLS_RX    2U
#define EV_X509_DER  3U
#define EV_X509_VFY  4U
#define EV_QUIC_TX   5U
#define EV_QUIC_RX   6U

#define CERT_SRC_PEER_D2I      0U
#define CERT_SRC_VERIFY_STORE  1U
#define CERT_SRC_LOCAL_I2D     2U
#define CERT_SRC_GO_X509       3U
#define CERT_SRC_GNUTLS_X509   4U

#define FLAG_UDP_UNCONNECTED   0x01U

#define STAT_HOTPATH_SKIPPED    0U
#define STAT_NON_TLS_DONE       1U
#define STAT_APPDATA_0X17_DONE  2U
#define STAT_TLS_EVENTS_EMITTED 3U
#define STAT_DER_EVENTS_EMITTED 4U
#define STAT_RINGBUF_DROPS_L1   5U
#define STAT_RINGBUF_DROPS_L2   6U
#define STAT_FAIL_CLOSED_ERRORS 7U
#define STAT_COUNT              8U

#define AF_INET_VAL   2U
#define AF_INET6_VAL  10U

/* 112-byte 8-byte-aligned fixed header preceding variable payload `data[data_len]` */
struct tls_xray_event_hdr {
    __u64 ts_ns;
    __u64 sock_cookie;
    __u64 cgroup_id;
    __u64 ssl_ptr;
    __u32 kind;
    __u32 pid;
    __u32 tid;
    __u32 data_len;
    __s32 verify_ret;
    __u16 src_port;
    __u16 dst_port;
    __u8  ip_family;
    __u8  cert_source;
    __u8  cert_index;
    __u8  flags;
    __u8  src_ip[16];
    __u8  dst_ip[16];
    char  comm[16];
    __u32 _pad;
};

struct tls_xray_scratch {
    struct tls_xray_event_hdr hdr;
    __u8 data[TLS_XRAY_MAX_DATA];
};

#endif /* __TLS_XRAY_H */
