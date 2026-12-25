use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicU64, Ordering};

static TRUNCATED_RINGBUF_EVENTS: AtomicU64 = AtomicU64::new(0);

/// Total number of RingBuf records that arrived shorter than `RawEventHdr` or shorter than
/// their declared `hdr.data_len` since process start.
pub fn truncated_ringbuf_event_count() -> u64 {
    TRUNCATED_RINGBUF_EVENTS.load(Ordering::Relaxed)
}

fn record_truncated_event(reason: &str, declared: usize, actual: usize) {
    let count = TRUNCATED_RINGBUF_EVENTS.fetch_add(1, Ordering::Relaxed) + 1;
    // Emit immediately for the first 5 occurrences and on powers of two thereafter to avoid flooding stderr.
    if count <= 5 || count.is_power_of_two() {
        eprintln!(
            "tls-xray: warning: truncated RingBuf event #{count} ({reason}: declared={declared}B, actual={actual}B)"
        );
    }
}

pub const EV_TLS_TX: u32 = 1;
pub const EV_TLS_RX: u32 = 2;
pub const EV_X509_DER: u32 = 3;
pub const EV_X509_VFY: u32 = 4;
pub const EV_QUIC_TX: u32 = 5;
pub const EV_QUIC_RX: u32 = 6;

pub const CERT_SRC_PEER_D2I: u8 = 0;
pub const CERT_SRC_VERIFY_STORE: u8 = 1;
pub const CERT_SRC_LOCAL_I2D: u8 = 2;
pub const CERT_SRC_GO_X509: u8 = 3;
pub const CERT_SRC_GNUTLS_X509: u8 = 4;

pub const FLAG_UDP_UNCONNECTED: u8 = 0x01;

pub const STAT_HOTPATH_SKIPPED: usize = 0;
pub const STAT_NON_TLS_DONE: usize = 1;
pub const STAT_APPDATA_0X17_DONE: usize = 2;
pub const STAT_TLS_EVENTS_EMITTED: usize = 3;
pub const STAT_DER_EVENTS_EMITTED: usize = 4;
pub const STAT_RINGBUF_DROPS_L1: usize = 5;
pub const STAT_RINGBUF_DROPS_L2: usize = 6;
pub const STAT_FAIL_CLOSED_ERRORS: usize = 7;
pub const STAT_COUNT: usize = 8;

pub const AF_INET_VAL: u8 = 2;
pub const AF_INET6_VAL: u8 = 10;

/// Exact C ABI header emitted by `bpf/tls_xray.bpf.c` (112 bytes, 8-byte aligned).
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct RawEventHdr {
    pub ts_ns: u64,
    pub sock_cookie: u64,
    pub cgroup_id: u64,
    pub ssl_ptr: u64,
    pub kind: u32,
    pub pid: u32,
    pub tid: u32,
    pub data_len: u32,
    pub verify_ret: i32,
    pub src_port: u16,
    pub dst_port: u16,
    pub ip_family: u8,
    pub cert_source: u8,
    pub cert_index: u8,
    pub flags: u8,
    pub src_ip: [u8; 16],
    pub dst_ip: [u8; 16],
    pub comm: [u8; 16],
    pub _pad: u32,
}

const _: () = assert!(std::mem::size_of::<RawEventHdr>() == 112);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EventKind {
    TlsTx,
    TlsRx,
    X509Der,
    X509Verify,
    QuicTx,
    QuicRx,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum CertSource {
    PeerD2i,
    VerifyStore,
    LocalI2d,
    GoX509,
    GnuTlsX509,
}

#[derive(Debug, Clone)]
pub struct KernelEvent {
    pub ts_ns: u64,
    pub sock_cookie: u64,
    pub cgroup_id: u64,
    pub ssl_ptr: u64,
    pub kind: EventKind,
    pub pid: u32,
    pub tid: u32,
    pub verify_ret: i32,
    pub src_ip: Option<IpAddr>,
    pub dst_ip: Option<IpAddr>,
    pub src_port: u16,
    pub dst_port: u16,
    pub cert_source: CertSource,
    pub cert_index: u8,
    pub flags: u8,
    pub comm: String,
    pub payload: Vec<u8>,
}

#[derive(Debug, Default, Clone, Copy, serde::Serialize)]
pub struct ProbeStats {
    pub hotpath_skipped: u64,
    pub non_tls_done: u64,
    pub appdata_0x17_done: u64,
    pub tls_events_emitted: u64,
    pub der_events_emitted: u64,
    pub ringbuf_drops_l1: u64,
    pub ringbuf_drops_l2: u64,
    pub fail_closed_errors: u64,
}

impl ProbeStats {
    pub fn from_counters(c: &[u64; STAT_COUNT]) -> Self {
        Self {
            hotpath_skipped: c[STAT_HOTPATH_SKIPPED],
            non_tls_done: c[STAT_NON_TLS_DONE],
            appdata_0x17_done: c[STAT_APPDATA_0X17_DONE],
            tls_events_emitted: c[STAT_TLS_EVENTS_EMITTED],
            der_events_emitted: c[STAT_DER_EVENTS_EMITTED],
            ringbuf_drops_l1: c[STAT_RINGBUF_DROPS_L1],
            ringbuf_drops_l2: c[STAT_RINGBUF_DROPS_L2],
            fail_closed_errors: c[STAT_FAIL_CLOSED_ERRORS],
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct KernelEventRef<'a> {
    pub ts_ns: u64,
    pub sock_cookie: u64,
    pub cgroup_id: u64,
    pub ssl_ptr: u64,
    pub kind: EventKind,
    pub pid: u32,
    pub tid: u32,
    pub verify_ret: i32,
    pub src_ip: Option<IpAddr>,
    pub dst_ip: Option<IpAddr>,
    pub src_port: u16,
    pub dst_port: u16,
    pub cert_source: CertSource,
    pub cert_index: u8,
    pub flags: u8,
    pub comm_raw: [u8; 16],
    pub payload: &'a [u8],
}

impl<'a> KernelEventRef<'a> {
    pub fn comm_str(&self) -> std::borrow::Cow<'_, str> {
        let nul_pos = self
            .comm_raw
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(self.comm_raw.len());
        String::from_utf8_lossy(&self.comm_raw[..nul_pos])
    }

    pub fn to_owned_event(&self) -> KernelEvent {
        KernelEvent {
            ts_ns: self.ts_ns,
            sock_cookie: self.sock_cookie,
            cgroup_id: self.cgroup_id,
            ssl_ptr: self.ssl_ptr,
            kind: self.kind,
            pid: self.pid,
            tid: self.tid,
            verify_ret: self.verify_ret,
            src_ip: self.src_ip,
            dst_ip: self.dst_ip,
            src_port: self.src_port,
            dst_port: self.dst_port,
            cert_source: self.cert_source,
            cert_index: self.cert_index,
            flags: self.flags,
            comm: self.comm_str().into_owned(),
            payload: self.payload.to_vec(),
        }
    }
}

/// Zero-copy decode of a RingBuf byte slice into a borrowed `KernelEventRef<'a>` (0 heap allocations).
pub fn decode_ringbuf_event_ref(raw: &[u8]) -> Option<KernelEventRef<'_>> {
    let hdr_len = std::mem::size_of::<RawEventHdr>();
    if raw.len() < hdr_len {
        record_truncated_event("short header", hdr_len, raw.len());
        return None;
    }

    let hdr = unsafe { std::ptr::read_unaligned(raw.as_ptr() as *const RawEventHdr) };

    let kind = match hdr.kind {
        EV_TLS_TX => EventKind::TlsTx,
        EV_TLS_RX => EventKind::TlsRx,
        EV_X509_DER => EventKind::X509Der,
        EV_X509_VFY => EventKind::X509Verify,
        EV_QUIC_TX => EventKind::QuicTx,
        EV_QUIC_RX => EventKind::QuicRx,
        _ => return None,
    };

    let cert_source = match hdr.cert_source {
        CERT_SRC_PEER_D2I => CertSource::PeerD2i,
        CERT_SRC_VERIFY_STORE => CertSource::VerifyStore,
        CERT_SRC_LOCAL_I2D => CertSource::LocalI2d,
        CERT_SRC_GO_X509 => CertSource::GoX509,
        CERT_SRC_GNUTLS_X509 => CertSource::GnuTlsX509,
        _ => CertSource::PeerD2i,
    };

    let avail = raw.len().saturating_sub(hdr_len);
    let declared = hdr.data_len as usize;
    if declared > avail {
        record_truncated_event("payload shorter than header data_len", declared, avail);
    }
    let data_len = declared.min(avail).min(16384);
    let payload = raw.get(hdr_len..hdr_len + data_len)?;

    let (src_ip, dst_ip) = match hdr.ip_family {
        AF_INET_VAL => (
            Some(IpAddr::V4(Ipv4Addr::new(
                hdr.src_ip[0],
                hdr.src_ip[1],
                hdr.src_ip[2],
                hdr.src_ip[3],
            ))),
            Some(IpAddr::V4(Ipv4Addr::new(
                hdr.dst_ip[0],
                hdr.dst_ip[1],
                hdr.dst_ip[2],
                hdr.dst_ip[3],
            ))),
        ),
        AF_INET6_VAL => (
            Some(IpAddr::V6(Ipv6Addr::from(hdr.src_ip))),
            Some(IpAddr::V6(Ipv6Addr::from(hdr.dst_ip))),
        ),
        _ => (None, None),
    };

    Some(KernelEventRef {
        ts_ns: hdr.ts_ns,
        sock_cookie: hdr.sock_cookie,
        cgroup_id: hdr.cgroup_id,
        ssl_ptr: hdr.ssl_ptr,
        kind,
        pid: hdr.pid,
        tid: hdr.tid,
        verify_ret: hdr.verify_ret,
        src_ip,
        dst_ip,
        src_port: hdr.src_port,
        dst_port: hdr.dst_port,
        cert_source,
        cert_index: hdr.cert_index,
        flags: hdr.flags,
        comm_raw: hdr.comm,
        payload,
    })
}

/// Safely decode a RingBuf byte slice into an owned `KernelEvent` without UB or panics.
pub fn decode_ringbuf_event(raw: &[u8]) -> Option<KernelEvent> {
    decode_ringbuf_event_ref(raw).map(|r| r.to_owned_event())
}
