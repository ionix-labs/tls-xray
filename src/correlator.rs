use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::net::IpAddr;
use std::time::Instant;

use chrono::{DateTime, Utc};

use crate::events::{
    CertSource, EventKind, KernelEvent, KernelEventRef, ProbeStats, FLAG_UDP_UNCONNECTED,
};
use crate::metrics::MetricsSnapshot;
use crate::model::{
    classify_risk_level_ref, evaluate_risk, RiskLevel, TlsCryptoObservation, Transport,
};
use crate::quic::{
    peek_initial_header, try_authenticate_client_initial, QuicInitialTracker,
    MAX_PENDING_INITIAL_PACKET,
};
use crate::tls::{is_pqc_signature_scheme, signature_scheme_display, TlsHandshakeTracker};
use crate::x509::{
    days_until_sc081_100d_milestone, evaluate_sc081_leaf, parse_x509_der, ParsedCertificate,
    Sc081Status,
};

/// Derive a deterministic synthetic flow key for unconnected UDP QUIC sockets
/// (high bit set so it never collides with kernel socket cookies).
fn synthetic_quic_flow_key(sock_cookie: u64, dst_ip: Option<IpAddr>, dst_port: u16) -> u64 {
    const FNV_OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
    const FNV_PRIME: u64 = 0x0100_0000_01b3;

    let mut hash = FNV_OFFSET_BASIS;
    let mut mix = |bytes: &[u8]| {
        for &b in bytes {
            hash ^= b as u64;
            hash = hash.wrapping_mul(FNV_PRIME);
        }
    };

    mix(&sock_cookie.to_le_bytes());
    match dst_ip.map(|ip| ip.to_canonical()) {
        Some(IpAddr::V4(v4)) => {
            mix(&[4]);
            mix(&v4.octets());
        }
        Some(IpAddr::V6(v6)) => {
            mix(&[6]);
            mix(&v6.octets());
        }
        None => {
            mix(&[0]);
        }
    }
    mix(&dst_port.to_le_bytes());
    0x8000_0000_0000_0000 | (hash & 0x7fff_ffff_ffff_ffff)
}

/// Derive a distinct synthetic flow key scoped by QUIC Client Initial DCID so a second new
/// connection on the same 5-tuple never overwrites or pollutes an earlier connection.
fn synthetic_quic_cid_flow_key(base_flow_key: u64, dcid: &[u8]) -> u64 {
    const FNV_OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
    const FNV_PRIME: u64 = 0x0100_0000_01b3;

    let mut hash = FNV_OFFSET_BASIS;
    let mut mix = |bytes: &[u8]| {
        for &b in bytes {
            hash ^= b as u64;
            hash = hash.wrapping_mul(FNV_PRIME);
        }
    };
    mix(&base_flow_key.to_le_bytes());
    mix(&[0xff]);
    mix(dcid);
    0x8000_0000_0000_0000 | (hash & 0x7fff_ffff_ffff_ffff)
}

pub const DEFAULT_MAX_CONNECTIONS: usize = 16_384;
pub const DEFAULT_MAX_CERTS_PER_CONN: usize = 10;
pub const DEFAULT_INCOMPLETE_TTL_NS: u64 = 60_000_000_000; // 60 seconds
pub const DEFAULT_COMPLETED_TTL_NS: u64 = 300_000_000_000; // 300 seconds
pub const MEMORY_BIO_WINDOW_NS: u64 = 500_000_000; // ±500 ms
pub const MAX_EARLY_QUIC_PACKETS: usize = 256;
pub const MAX_EARLY_QUIC_PACKETS_PER_FLOW: usize = 4;
pub const EARLY_QUIC_TTL_NS: u64 = 2_000_000_000; // 2 seconds
pub const MAX_ACTIVE_QUIC_FLOWS_PER_BASE: usize = 16;
pub const MAX_QUIC_CIDS_PER_CONN: usize = 4;
const MAX_ORPHAN_DRAIN_PASSES: usize = 4;
const MAX_PENDING_ORPHANS: usize = 1_024;
const MAX_CGROUP_META: usize = 4_096;
const EVICTION_SWEEP_INTERVAL: u64 = 256;

#[derive(Debug, Clone)]
struct CapturedCert {
    cert: ParsedCertificate,
    source: CertSource,
    cert_index: u8,
}

#[derive(Debug)]
struct ConnectionState {
    sock_cookie: u64,
    transport: Transport,
    pid: u32,
    comm: String,
    cgroup_id: u64,
    ssl_ptr: u64,
    src_ip: Option<IpAddr>,
    src_port: u16,
    dst_ip: Option<IpAddr>,
    dst_port: u16,
    first_seen_ns: u64,
    last_seen_ns: u64,
    handshake: TlsHandshakeTracker,
    quic_tracker: Option<QuicInitialTracker>,
    quic_cids: Vec<(u64, Vec<u8>)>,
    certs: Vec<CapturedCert>,
    tls12_fallback_certs: Vec<ParsedCertificate>,
    cert_verify_ret: Option<i32>,
}

impl ConnectionState {
    fn from_event_ref(ev: &KernelEventRef<'_>, flow_key: u64) -> Self {
        let transport = if matches!(ev.kind, EventKind::QuicTx | EventKind::QuicRx) {
            Transport::Quic
        } else {
            Transport::Tcp
        };
        Self {
            sock_cookie: flow_key,
            transport,
            pid: ev.pid,
            comm: if ev.comm_raw[0] == 0 {
                String::new()
            } else {
                ev.comm_str().into_owned()
            },
            cgroup_id: ev.cgroup_id,
            ssl_ptr: ev.ssl_ptr,
            src_ip: ev.src_ip,
            src_port: ev.src_port,
            dst_ip: ev.dst_ip,
            dst_port: ev.dst_port,
            first_seen_ns: ev.ts_ns,
            last_seen_ns: ev.ts_ns,
            handshake: TlsHandshakeTracker::new(),
            quic_tracker: None,
            quic_cids: Vec::new(),
            certs: Vec::new(),
            tls12_fallback_certs: Vec::new(),
            cert_verify_ret: None,
        }
    }

    fn update_meta_ref(&mut self, ev: &KernelEventRef<'_>) {
        if ev.ts_ns < self.first_seen_ns || self.first_seen_ns == 0 {
            self.first_seen_ns = ev.ts_ns;
        }
        if ev.ts_ns > self.last_seen_ns {
            self.last_seen_ns = ev.ts_ns;
        }
        if self.pid == 0 && ev.pid != 0 {
            self.pid = ev.pid;
        }
        if self.comm.is_empty() && ev.comm_raw[0] != 0 {
            let comm = ev.comm_str();
            if !comm.is_empty() {
                self.comm = comm.into_owned();
            }
        }
        if self.cgroup_id == 0 && ev.cgroup_id != 0 {
            self.cgroup_id = ev.cgroup_id;
        }
        if self.ssl_ptr == 0 && ev.ssl_ptr != 0 {
            self.ssl_ptr = ev.ssl_ptr;
        }
        if self.src_ip.is_none() && ev.src_ip.is_some() {
            self.src_ip = ev.src_ip;
        }
        if self.dst_ip.is_none() && ev.dst_ip.is_some() {
            self.dst_ip = ev.dst_ip;
        }
        if self.src_port == 0 && ev.src_port != 0 {
            self.src_port = ev.src_port;
        }
        if self.dst_port == 0 && ev.dst_port != 0 {
            self.dst_port = ev.dst_port;
        }
    }

    fn is_completed(&self) -> bool {
        self.handshake.server_hello_count > 0
            && (self.handshake.negotiated_group.is_some() || !self.certs.is_empty())
    }

    /// Unified observability filter shared by `observations_at` and `metrics_snapshot_at`.
    fn is_observable(&self) -> bool {
        self.handshake.has_handshake_data()
            || !self.certs.is_empty()
            || !self.tls12_fallback_certs.is_empty()
            || self.cert_verify_ret.is_some()
    }

    fn add_cert(
        &mut self,
        cert: ParsedCertificate,
        source: CertSource,
        cert_index: u8,
        max_certs: usize,
    ) {
        // Never allow trust-store CA loads to consume per-connection cert slots or evict leaf certs.
        if source == CertSource::VerifyStore {
            return;
        }
        if self
            .certs
            .iter()
            .any(|c| c.cert.sha256_fingerprint == cert.sha256_fingerprint && c.source == source)
        {
            return;
        }
        if self.certs.len() >= max_certs {
            // CA certificates must never block or evict an end-entity leaf certificate.
            if !cert.is_ca {
                if let Some(ca_slot) = self.certs.iter().position(|c| c.cert.is_ca) {
                    self.certs[ca_slot] = CapturedCert {
                        cert,
                        source,
                        cert_index,
                    };
                }
            }
            return;
        }
        self.certs.push(CapturedCert {
            cert,
            source,
            cert_index,
        });
    }

    fn add_tls12_fallback_certs(&mut self, der_list: Vec<Vec<u8>>, max_certs: usize) {
        for der in der_list {
            if self.tls12_fallback_certs.len() >= max_certs {
                break;
            }
            if let Ok(parsed) = parse_x509_der(&der) {
                if !self
                    .tls12_fallback_certs
                    .iter()
                    .any(|c| c.sha256_fingerprint == parsed.sha256_fingerprint)
                {
                    self.tls12_fallback_certs.push(parsed);
                }
            }
        }
    }

    fn select_leaf_ref_matching<F>(&self, pred: F) -> Option<(&ParsedCertificate, CertSource, bool)>
    where
        F: Fn(CertSource) -> bool,
    {
        if let Some(c) = self
            .certs
            .iter()
            .find(|c| pred(c.source) && c.cert_index == 0 && !c.cert.is_ca)
        {
            return Some((&c.cert, c.source, true));
        }
        if let Some(c) = self.certs.iter().find(|c| pred(c.source) && !c.cert.is_ca) {
            return Some((&c.cert, c.source, true));
        }
        self.certs
            .iter()
            .find(|c| pred(c.source))
            .map(|c| (&c.cert, c.source, c.cert_index == 0))
    }

    fn select_leaf_cert_ref(&self) -> Option<(&ParsedCertificate, CertSource, bool)> {
        if let Some(leaf) = self.select_leaf_ref_matching(|s| {
            matches!(
                s,
                CertSource::PeerD2i | CertSource::GoX509 | CertSource::GnuTlsX509
            )
        }) {
            return Some(leaf);
        }
        if let Some(leaf) = self.select_leaf_ref_matching(|s| s == CertSource::LocalI2d) {
            return Some(leaf);
        }
        if let Some(c) = self.tls12_fallback_certs.iter().find(|c| !c.is_ca) {
            return Some((c, CertSource::PeerD2i, true));
        }
        self.tls12_fallback_certs
            .first()
            .map(|c| (c, CertSource::PeerD2i, true))
    }

    fn select_leaf_cert(&self) -> Option<(ParsedCertificate, CertSource, bool)> {
        self.select_leaf_cert_ref()
            .map(|(c, src, is_leaf)| (c.clone(), src, is_leaf))
    }

    fn chain_len(&self) -> usize {
        // Compute peer (OpenSSL/BoringSSL PeerD2i, GoX509, or GnuTlsX509) and local chain lengths
        // separately so mTLS does not double-count.
        let peer_count = self
            .certs
            .iter()
            .filter(|c| {
                matches!(
                    c.source,
                    CertSource::PeerD2i | CertSource::GoX509 | CertSource::GnuTlsX509
                )
            })
            .count();
        if peer_count > 0 {
            return peer_count;
        }
        let local_count = self
            .certs
            .iter()
            .filter(|c| c.source == CertSource::LocalI2d)
            .count();
        if local_count > 0 {
            return local_count;
        }
        self.tls12_fallback_certs.len()
    }

    fn to_observation(
        &self,
        now: DateTime<Utc>,
        container_meta: Option<&(String, Option<String>)>,
    ) -> TlsCryptoObservation {
        let analysis = self.handshake.downgrade_analysis();
        let leaf = self.select_leaf_cert();
        let (leaf_cert, cert_source, sc081) = match leaf {
            Some((cert, source, is_leaf)) => {
                let sc = evaluate_sc081_leaf(&cert, source, is_leaf, now);
                (Some(cert), Some(source), Some(sc))
            }
            None => (None, None, None),
        };
        let (container_id, pod_uid) = match container_meta {
            Some((cid, puid)) => (Some(cid.clone()), puid.clone()),
            None => (None, None),
        };

        let offered_pqc_signature_algorithms: Vec<String> = self
            .handshake
            .signature_algorithms
            .iter()
            .chain(self.handshake.signature_algorithms_cert.iter())
            .copied()
            .filter(|&s| is_pqc_signature_scheme(s))
            .map(signature_scheme_display)
            .collect::<BTreeSet<String>>()
            .into_iter()
            .collect();

        let mut obs = TlsCryptoObservation {
            sock_cookie: self.sock_cookie,
            transport: self.transport,
            pid: self.pid,
            comm: self.comm.clone(),
            cgroup_id: self.cgroup_id,
            container_id,
            pod_uid,
            src_ip: self.src_ip,
            src_port: self.src_port,
            dst_ip: self.dst_ip,
            dst_port: self.dst_port,
            first_seen_ns: self.first_seen_ns,
            last_seen_ns: self.last_seen_ns,
            tls_version: self.handshake.tls_version,
            sni: self.handshake.sni.clone(),
            alpn: self.handshake.alpn.clone(),
            cipher_suite: self.handshake.cipher_suite,
            offered_groups: self.handshake.offered_groups.clone(),
            key_share_groups: self.handshake.key_share_groups.clone(),
            offered_signature_algorithms: self.handshake.signature_algorithms.clone(),
            offered_pqc_signature_algorithms,
            negotiated_group: self.handshake.negotiated_group,
            ech_offered: self.handshake.ech_offered,
            ech_config_id: self.handshake.ech_config_id,
            hrr_triggered: self.handshake.hrr_triggered,
            hrr_requested_group: self.handshake.hrr_requested_group,
            pqc_downgrade: analysis.pqc_downgrade,
            draft_pqc: analysis.draft_pqc,
            leaf_cert,
            cert_source,
            chain_len: self.chain_len(),
            cert_verify_ret: self.cert_verify_ret,
            sc081,
            risk_level: RiskLevel::HighPqcVulnerable,
            risk_reasons: Vec::new(),
        };

        let (level, reasons) = evaluate_risk(&obs);
        obs.risk_level = level;
        obs.risk_reasons = reasons;
        obs
    }
}

#[derive(Debug)]
enum OrphanPayload {
    Cert {
        cert: Box<ParsedCertificate>,
        source: CertSource,
        cert_index: u8,
    },
    Verify {
        verify_ret: i32,
    },
}

#[derive(Debug)]
struct PendingOrphanL2 {
    ts_ns: u64,
    pid: u32,
    ssl_ptr: u64,
    payload: OrphanPayload,
}

#[derive(Debug)]
struct EarlyQuicPacket {
    ts_ns: u64,
    base_flow_key: u64,
    is_tx: bool,
    dcid: Vec<u8>,
    payload: Vec<u8>,
}

/// Stateful Layer-1 (socket TLS handshake) + Layer-2 (X.509 DER & verify) correlator.
#[derive(Debug)]
pub struct Correlator {
    connections: HashMap<u64, ConnectionState>,
    /// Secondary `pid -> {sock_cookie}` index kept strictly synchronized with `connections`
    /// so `find_memory_bio_match` runs in O(K_pid) instead of O(N) full-table scans.
    connections_by_pid: HashMap<u32, HashSet<u64>>,
    /// Bounded most-recent-first active authenticated QUIC connection keys per base 5-tuple/socket key.
    quic_active_flows: HashMap<u64, VecDeque<u64>>,
    /// Bounded lookup from `(base_flow_key, cid)` (client DCID or client SCID) -> connection key.
    quic_cid_to_flow: HashMap<(u64, Vec<u8>), u64>,
    /// Bounded global FIFO cache for Server Initial packets arriving before Client Initial.
    early_quic_packets: VecDeque<EarlyQuicPacket>,
    cgroup_meta: HashMap<u64, (String, Option<String>)>,
    /// PID-bucketed orphan L2 events (eliminates O(N*M) full-queue scans on every handshake event).
    pending_orphans_by_pid: HashMap<u32, VecDeque<PendingOrphanL2>>,
    /// Global FIFO insertion order of PIDs for O(1) bounded orphan eviction.
    orphan_pid_order: VecDeque<u32>,
    pending_orphan_count: usize,
    max_connections: usize,
    max_certs_per_conn: usize,
    incomplete_ttl_ns: u64,
    completed_ttl_ns: u64,
    latest_ts_ns: u64,
    last_ingest_instant: Option<Instant>,
    ingest_counter: u64,
}

impl Default for Correlator {
    fn default() -> Self {
        Self::new()
    }
}

impl Correlator {
    pub fn new() -> Self {
        Self::with_limits(DEFAULT_MAX_CONNECTIONS, DEFAULT_MAX_CERTS_PER_CONN)
    }

    pub fn with_limits(max_connections: usize, max_certs_per_conn: usize) -> Self {
        Self {
            connections: HashMap::new(),
            connections_by_pid: HashMap::new(),
            quic_active_flows: HashMap::new(),
            quic_cid_to_flow: HashMap::new(),
            early_quic_packets: VecDeque::new(),
            cgroup_meta: HashMap::new(),
            pending_orphans_by_pid: HashMap::new(),
            orphan_pid_order: VecDeque::new(),
            pending_orphan_count: 0,
            max_connections: max_connections.max(1),
            max_certs_per_conn: max_certs_per_conn.max(1),
            incomplete_ttl_ns: DEFAULT_INCOMPLETE_TTL_NS,
            completed_ttl_ns: DEFAULT_COMPLETED_TTL_NS,
            latest_ts_ns: 0,
            last_ingest_instant: None,
            ingest_counter: 0,
        }
    }

    /// Configure custom TTLs (nanoseconds) for incomplete and completed connection records.
    pub fn with_ttls(mut self, incomplete_ttl_ns: u64, completed_ttl_ns: u64) -> Self {
        self.incomplete_ttl_ns = incomplete_ttl_ns;
        self.completed_ttl_ns = completed_ttl_ns;
        self
    }

    /// Associate a kernel `cgroup_id` with its resolved container ID and optional Kubernetes Pod UID.
    pub fn attach_container_meta(
        &mut self,
        cgroup_id: u64,
        container_id: &str,
        pod_uid: Option<&str>,
    ) {
        if cgroup_id == 0 || container_id.is_empty() {
            return;
        }
        if let Some((existing_cid, existing_pod)) = self.cgroup_meta.get(&cgroup_id) {
            if existing_cid == container_id && existing_pod.as_deref() == pod_uid {
                return;
            }
        }
        if !self.cgroup_meta.contains_key(&cgroup_id) && self.cgroup_meta.len() >= MAX_CGROUP_META {
            let active: HashSet<u64> = self
                .connections
                .values()
                .map(|c| c.cgroup_id)
                .filter(|&id| id != 0)
                .collect();
            self.cgroup_meta.retain(|id, _| active.contains(id));
            if self.cgroup_meta.len() >= MAX_CGROUP_META {
                self.cgroup_meta.clear();
            }
        }
        self.cgroup_meta.insert(
            cgroup_id,
            (container_id.to_string(), pod_uid.map(str::to_string)),
        );
    }

    /// Number of currently tracked active connections.
    #[inline]
    pub fn active_count(&self) -> usize {
        self.connections.len()
    }

    /// Number of currently buffered early QUIC Initial packets waiting for Client Initial.
    #[inline]
    pub fn early_quic_cache_len(&self) -> usize {
        self.early_quic_packets.len()
    }

    /// Number of currently indexed `(base_flow_key, cid)` entries in `quic_cid_to_flow`.
    #[inline]
    pub fn quic_cid_index_len(&self) -> usize {
        self.quic_cid_to_flow.len()
    }

    /// Total number of currently buffered Layer-2 orphan events across all PID buckets.
    #[inline]
    pub fn pending_orphan_count(&self) -> usize {
        self.pending_orphan_count
    }

    /// Number of connections indexed for a given `pid` in the secondary `connections_by_pid` index.
    #[inline]
    pub fn pid_indexed_connections(&self, pid: u32) -> usize {
        self.connections_by_pid.get(&pid).map_or(0, HashSet::len)
    }

    /// Total number of `(pid, cookie)` entries across the secondary `connections_by_pid` index.
    #[inline]
    pub fn pid_index_total(&self) -> usize {
        self.connections_by_pid.values().map(HashSet::len).sum()
    }

    fn index_connection_pid(&mut self, pid: u32, cookie: u64) {
        self.connections_by_pid
            .entry(pid)
            .or_default()
            .insert(cookie);
    }

    fn unindex_connection_pid(&mut self, pid: u32, cookie: u64) {
        if let Some(cookies) = self.connections_by_pid.get_mut(&pid) {
            cookies.remove(&cookie);
            if cookies.is_empty() {
                self.connections_by_pid.remove(&pid);
            }
        }
    }

    fn insert_connection(&mut self, cookie: u64, conn: ConnectionState) {
        let new_pid = conn.pid;
        if let Some(old) = self.connections.insert(cookie, conn) {
            if old.pid != new_pid {
                self.unindex_connection_pid(old.pid, cookie);
            }
        }
        self.index_connection_pid(new_pid, cookie);
    }

    fn remove_connection(&mut self, cookie: u64) -> Option<ConnectionState> {
        let removed = self.connections.remove(&cookie)?;
        self.unindex_connection_pid(removed.pid, cookie);
        Some(removed)
    }

    fn sync_connection_pid(&mut self, cookie: u64, old_pid: u32, new_pid: u32) {
        if old_pid != new_pid {
            self.unindex_connection_pid(old_pid, cookie);
            self.index_connection_pid(new_pid, cookie);
        }
    }

    /// Evict expired connections, orphans, and early QUIC packets at an explicit monotonic timestamp.
    pub fn evict_expired_at(&mut self, now_ns: u64) {
        self.evict_expired(now_ns);
    }

    /// Drive TTL eviction from a periodic wall-clock tick even when no new traffic arrives.
    pub fn evict_expired_tick(&mut self) {
        if self.latest_ts_ns == 0 {
            return;
        }
        let elapsed_ns = self
            .last_ingest_instant
            .map(|inst| inst.elapsed().as_nanos().min(u64::MAX as u128) as u64)
            .unwrap_or(0);
        let effective_now = self.latest_ts_ns.saturating_add(elapsed_ns);
        self.evict_expired(effective_now);
    }

    fn max_quic_cid_entries(&self) -> usize {
        self.max_connections.saturating_mul(4).max(4)
    }

    fn touch_active_quic_flow(&mut self, base_key: u64, conn_key: u64) {
        let list = self.quic_active_flows.entry(base_key).or_default();
        if let Some(pos) = list.iter().position(|&k| k == conn_key) {
            list.remove(pos);
        }
        list.push_front(conn_key);
        while list.len() > MAX_ACTIVE_QUIC_FLOWS_PER_BASE {
            list.pop_back();
        }
    }

    fn clear_conn_quic_cids(&mut self, conn_key: u64) {
        let old_cids = match self.connections.get_mut(&conn_key) {
            Some(conn) => std::mem::take(&mut conn.quic_cids),
            None => return,
        };
        for key in old_cids {
            if self.quic_cid_to_flow.get(&key).copied() == Some(conn_key) {
                self.quic_cid_to_flow.remove(&key);
            }
        }
    }

    fn register_quic_cid(&mut self, base_key: u64, cid: Vec<u8>, conn_key: u64) {
        if cid.is_empty() {
            return;
        }
        let cid_key = (base_key, cid);
        let already_on_conn = self
            .connections
            .get(&conn_key)
            .is_some_and(|c| c.quic_cids.contains(&cid_key));

        if !already_on_conn {
            if let Some(conn) = self.connections.get_mut(&conn_key) {
                while conn.quic_cids.len() >= MAX_QUIC_CIDS_PER_CONN {
                    let oldest = conn.quic_cids.remove(0);
                    if self.quic_cid_to_flow.get(&oldest).copied() == Some(conn_key) {
                        self.quic_cid_to_flow.remove(&oldest);
                    }
                }
            }
        }

        let max_entries = self.max_quic_cid_entries();
        if !self.quic_cid_to_flow.contains_key(&cid_key)
            && self.quic_cid_to_flow.len() >= max_entries
        {
            self.prune_quic_indices();
            if self.quic_cid_to_flow.len() >= max_entries {
                return;
            }
        }

        self.quic_cid_to_flow.insert(cid_key.clone(), conn_key);
        if !already_on_conn {
            if let Some(conn) = self.connections.get_mut(&conn_key) {
                conn.quic_cids.push(cid_key);
            }
        }
    }

    fn push_early_quic_packet(
        &mut self,
        ts_ns: u64,
        base_flow_key: u64,
        is_tx: bool,
        dcid: Vec<u8>,
        payload: &[u8],
    ) {
        if payload.len() > MAX_PENDING_INITIAL_PACKET {
            return;
        }
        // Expire stale early packets past the short 2s TTL before enforcing quotas.
        self.early_quic_packets
            .retain(|p| ts_ns.saturating_sub(p.ts_ns) <= EARLY_QUIC_TTL_NS);

        // Per-flow quota: keep at most MAX_EARLY_QUIC_PACKETS_PER_FLOW slots per base_flow_key.
        let mut flow_count = self
            .early_quic_packets
            .iter()
            .filter(|p| p.base_flow_key == base_flow_key)
            .count();
        while flow_count >= MAX_EARLY_QUIC_PACKETS_PER_FLOW {
            if let Some(pos) = self
                .early_quic_packets
                .iter()
                .position(|p| p.base_flow_key == base_flow_key)
            {
                self.early_quic_packets.remove(pos);
                flow_count -= 1;
            } else {
                break;
            }
        }

        while self.early_quic_packets.len() >= MAX_EARLY_QUIC_PACKETS {
            self.early_quic_packets.pop_front();
        }
        self.early_quic_packets.push_back(EarlyQuicPacket {
            ts_ns,
            base_flow_key,
            is_tx,
            dcid,
            payload: payload.to_vec(),
        });
    }

    fn ingest_quic_ref(&mut self, ev: KernelEventRef<'_>) {
        let is_tx = ev.kind == EventKind::QuicTx;
        let base_key = if (ev.flags & FLAG_UDP_UNCONNECTED) == 0 && ev.sock_cookie != 0 {
            ev.sock_cookie
        } else {
            synthetic_quic_flow_key(ev.sock_cookie, ev.dst_ip, ev.dst_port)
        };

        let Some(peek) = peek_initial_header(ev.payload) else {
            return;
        };

        // Authenticate Client Initial BEFORE allocating any ConnectionState.
        if let Some(dec) = try_authenticate_client_initial(ev.payload) {
            let cid_lookup = (base_key, dec.dcid.clone());
            let existing_by_dcid = self.quic_cid_to_flow.get(&cid_lookup).copied().filter(|k| {
                self.connections.get(k).is_some_and(|c| {
                    c.quic_tracker.as_ref().is_some_and(|t| {
                        t.client_is_tx() == Some(is_tx)
                            && t.latest_client_initial_dcid() == Some(dec.dcid.as_slice())
                    })
                })
            });

            let retry_candidate = if existing_by_dcid.is_none() && !dec.token.is_empty() {
                self.quic_active_flows.get(&base_key).and_then(|flows| {
                    flows.iter().copied().find(|&active_key| {
                        self.connections.get(&active_key).is_some_and(|c| {
                            c.quic_tracker.as_ref().is_some_and(|t| {
                                t.client_is_tx() == Some(is_tx)
                                    && !t.retry_seen()
                                    && t.largest_server_pn().is_none()
                                    && t.client_scid() == Some(dec.scid.as_slice())
                            }) && c.handshake.server_hello_count == 0
                        })
                    })
                })
            } else {
                None
            };

            let conn_key = if let Some(existing_key) = existing_by_dcid {
                existing_key
            } else if let Some(retry_key) = retry_candidate {
                retry_key
            } else if self.connections.contains_key(&base_key)
                || self
                    .quic_active_flows
                    .get(&base_key)
                    .is_some_and(|flows| flows.iter().any(|k| self.connections.contains_key(k)))
            {
                // Distinct concurrent/subsequent QUIC connection on same 5-tuple -> CID-scoped state
                let mut candidate = synthetic_quic_cid_flow_key(base_key, &dec.dcid);
                while self.connections.contains_key(&candidate) {
                    candidate =
                        0x8000_0000_0000_0000 | (candidate.wrapping_add(1) & 0x7fff_ffff_ffff_ffff);
                }
                candidate
            } else {
                base_key
            };

            let existed = self.connections.contains_key(&conn_key);
            if !existed {
                self.ensure_capacity(ev.ts_ns);
                self.insert_connection(conn_key, ConnectionState::from_event_ref(&ev, conn_key));
            }
            let (out, pid_change) = {
                let conn = self.connections.get_mut(&conn_key).expect("key checked");
                conn.transport = Transport::Quic;
                let out = conn
                    .quic_tracker
                    .get_or_insert_with(QuicInitialTracker::new)
                    .ingest(is_tx, ev.payload);
                let mut pid_change = None;
                if out.authenticated {
                    if existed {
                        let old_pid = conn.pid;
                        conn.update_meta_ref(&ev);
                        if old_pid != conn.pid {
                            pid_change = Some((old_pid, conn.pid));
                        }
                    }
                    if out.retry_reset {
                        conn.handshake = TlsHandshakeTracker::new();
                    }
                    if !out.client_crypto.is_empty() {
                        conn.handshake.ingest_quic_tx(&out.client_crypto);
                    }
                    if !out.server_crypto.is_empty() {
                        conn.handshake.ingest_quic_rx(&out.server_crypto);
                    }
                }
                (out, pid_change)
            };
            if let Some((old_pid, new_pid)) = pid_change {
                self.sync_connection_pid(conn_key, old_pid, new_pid);
            }

            if !out.authenticated {
                return;
            }
            if out.retry_reset {
                self.clear_conn_quic_cids(conn_key);
            }
            self.touch_active_quic_flow(base_key, conn_key);
            self.register_quic_cid(base_key, dec.dcid.clone(), conn_key);
            if !dec.scid.is_empty() {
                self.register_quic_cid(base_key, dec.scid.clone(), conn_key);
            }

            // Replay any matching early Server Initial packets; keep packets whose AEAD fails
            // so concurrent 0B-SCID connections do not lose each other's early Server Initials.
            if !self.early_quic_packets.is_empty() {
                let mut candidates = Vec::new();
                let mut remaining = VecDeque::with_capacity(self.early_quic_packets.len());
                while let Some(early) = self.early_quic_packets.pop_front() {
                    if ev.ts_ns.saturating_sub(early.ts_ns) > EARLY_QUIC_TTL_NS {
                        continue;
                    }
                    let matches = early.base_flow_key == base_key
                        && early.is_tx != is_tx
                        && (dec.scid.is_empty() || early.dcid == dec.scid);
                    if matches {
                        candidates.push(early);
                    } else {
                        remaining.push_back(early);
                    }
                }
                self.early_quic_packets = remaining;

                let mut unauthenticated = Vec::new();
                if let Some(conn) = self.connections.get_mut(&conn_key) {
                    for early in candidates {
                        let srv_out = conn
                            .quic_tracker
                            .get_or_insert_with(QuicInitialTracker::new)
                            .ingest(early.is_tx, &early.payload);
                        if srv_out.authenticated {
                            if !srv_out.server_crypto.is_empty() {
                                conn.handshake.ingest_quic_rx(&srv_out.server_crypto);
                            }
                        } else {
                            unauthenticated.push(early);
                        }
                    }
                } else {
                    unauthenticated = candidates;
                }
                for early in unauthenticated {
                    self.early_quic_packets.push_back(early);
                }
            }

            if self.pending_orphans_by_pid.contains_key(&ev.pid) {
                self.drain_matching_orphans(ev.pid, ev.ts_ns);
            }
            return;
        }

        // Not a valid Client Initial: try AEAD decryption against exact CID match first,
        // then recent active flows on `base_key` (handles 0B Client SCID concurrency).
        // Only refresh TTL/metadata and consume the packet if AEAD authentication succeeds.
        let mut candidate_keys: Vec<u64> = Vec::with_capacity(MAX_ACTIVE_QUIC_FLOWS_PER_BASE + 1);
        if !peek.dcid.is_empty() {
            if let Some(&k) = self.quic_cid_to_flow.get(&(base_key, peek.dcid.clone())) {
                if self.connections.contains_key(&k) {
                    candidate_keys.push(k);
                }
            }
        }
        if let Some(active_list) = self.quic_active_flows.get(&base_key) {
            for &k in active_list {
                if self.connections.contains_key(&k) && !candidate_keys.contains(&k) {
                    candidate_keys.push(k);
                }
            }
        }

        for conn_key in candidate_keys {
            let can_decrypt_server = self.connections.get(&conn_key).is_some_and(|c| {
                c.quic_tracker
                    .as_ref()
                    .and_then(QuicInitialTracker::client_is_tx)
                    .is_some_and(|c_tx| c_tx != is_tx)
            });
            if !can_decrypt_server {
                continue;
            }
            let out = {
                let conn = self.connections.get_mut(&conn_key).expect("key checked");
                conn.quic_tracker
                    .get_or_insert_with(QuicInitialTracker::new)
                    .ingest(is_tx, ev.payload)
            };
            if out.authenticated {
                let pid_change = {
                    let conn = self.connections.get_mut(&conn_key).expect("key checked");
                    let old_pid = conn.pid;
                    conn.update_meta_ref(&ev);
                    if !out.server_crypto.is_empty() {
                        conn.handshake.ingest_quic_rx(&out.server_crypto);
                    }
                    (old_pid != conn.pid).then_some((old_pid, conn.pid))
                };
                if let Some((old_pid, new_pid)) = pid_change {
                    self.sync_connection_pid(conn_key, old_pid, new_pid);
                }
                if self.pending_orphans_by_pid.contains_key(&ev.pid) {
                    self.drain_matching_orphans(ev.pid, ev.ts_ns);
                }
                return;
            }
        }

        // Never allocate ConnectionState for unauthenticated/early packets;
        // store in bounded global + per-flow FIFO cache with short 2s TTL.
        self.push_early_quic_packet(ev.ts_ns, base_key, is_tx, peek.dcid, ev.payload);
    }

    /// Primary zero-copy hot path: ingest a borrowed kernel RingBuf event without payload clones.
    pub fn ingest_ref(&mut self, ev: KernelEventRef<'_>) {
        if ev.ts_ns > self.latest_ts_ns {
            self.latest_ts_ns = ev.ts_ns;
            self.last_ingest_instant = Some(Instant::now());
        }
        self.ingest_counter = self.ingest_counter.saturating_add(1);
        if self.ingest_counter.is_multiple_of(EVICTION_SWEEP_INTERVAL) {
            self.evict_expired(self.latest_ts_ns);
        }

        // Ignore VerifyStore trust-store CA loads upfront so they never consume connection or orphan slots.
        if ev.kind == EventKind::X509Der && ev.cert_source == CertSource::VerifyStore {
            return;
        }

        // QUIC Initial packets go through AEAD-authenticated CID-aware routing (P1-3 / P1-4).
        if matches!(ev.kind, EventKind::QuicTx | EventKind::QuicRx) {
            self.ingest_quic_ref(ev);
            return;
        }

        if ev.sock_cookie == 0 {
            match ev.kind {
                EventKind::X509Der => self.ingest_orphan_der_ref(ev),
                EventKind::X509Verify => self.ingest_orphan_verify_ref(ev),
                EventKind::TlsTx | EventKind::TlsRx => {
                    // Layer-1 TCP events always carry a non-zero sock_cookie; ignore malformed 0.
                }
                EventKind::QuicTx | EventKind::QuicRx => unreachable!(),
            }
            return;
        }

        let cookie = ev.sock_cookie;
        let max_certs = self.max_certs_per_conn;
        let pid = ev.pid;
        let ts_ns = ev.ts_ns;

        if self.connections.contains_key(&cookie) {
            let pid_change = {
                let c = self.connections.get_mut(&cookie).expect("key checked");
                let old_pid = c.pid;
                c.update_meta_ref(&ev);
                (old_pid != c.pid).then_some((old_pid, c.pid))
            };
            if let Some((old_pid, new_pid)) = pid_change {
                self.sync_connection_pid(cookie, old_pid, new_pid);
            }
        } else {
            self.ensure_capacity(ev.ts_ns);
            self.insert_connection(cookie, ConnectionState::from_event_ref(&ev, cookie));
        }
        let conn = self.connections.get_mut(&cookie).expect("key checked");

        let mut cert_attached = false;
        match ev.kind {
            EventKind::TlsTx => {
                let tls12_certs = conn.handshake.ingest_tx(ev.payload);
                if !tls12_certs.is_empty() {
                    conn.add_tls12_fallback_certs(tls12_certs, max_certs);
                }
            }
            EventKind::TlsRx => {
                let tls12_certs = conn.handshake.ingest_rx(ev.payload);
                if !tls12_certs.is_empty() {
                    conn.add_tls12_fallback_certs(tls12_certs, max_certs);
                }
            }
            EventKind::QuicTx | EventKind::QuicRx => unreachable!(),
            EventKind::X509Der => {
                if let Ok(parsed) = parse_x509_der(ev.payload) {
                    conn.add_cert(parsed, ev.cert_source, ev.cert_index, max_certs);
                    cert_attached = true;
                }
            }
            EventKind::X509Verify => {
                conn.cert_verify_ret = Some(ev.verify_ret);
            }
        }

        // If Layer-1 handshake bytes or a cookie-bound leaf cert just arrived, resolve any
        // buffered orphans for this PID (e.g. intermediate CA chaining to the new leaf).
        if (matches!(ev.kind, EventKind::TlsTx | EventKind::TlsRx) || cert_attached)
            && self.pending_orphans_by_pid.contains_key(&pid)
        {
            self.drain_matching_orphans(pid, ts_ns);
        }
    }

    /// Ingest an owned `KernelEvent` by delegating to the zero-copy `ingest_ref` path.
    pub fn ingest(&mut self, ev: KernelEvent) {
        let mut comm_raw = [0u8; 16];
        let comm_bytes = ev.comm.as_bytes();
        let copy_len = comm_bytes.len().min(comm_raw.len());
        comm_raw[..copy_len].copy_from_slice(&comm_bytes[..copy_len]);

        let ev_ref = KernelEventRef {
            ts_ns: ev.ts_ns,
            sock_cookie: ev.sock_cookie,
            cgroup_id: ev.cgroup_id,
            ssl_ptr: ev.ssl_ptr,
            kind: ev.kind,
            pid: ev.pid,
            tid: ev.tid,
            verify_ret: ev.verify_ret,
            src_ip: ev.src_ip,
            dst_ip: ev.dst_ip,
            src_port: ev.src_port,
            dst_port: ev.dst_port,
            cert_source: ev.cert_source,
            cert_index: ev.cert_index,
            flags: ev.flags,
            comm_raw,
            payload: &ev.payload,
        };
        self.ingest_ref(ev_ref);
    }

    /// Snapshot all correlated observations evaluated at the current UTC wall clock.
    pub fn observations(&self) -> Vec<TlsCryptoObservation> {
        self.observations_at(Utc::now())
    }

    /// Snapshot all correlated observations evaluated at an explicit UTC timestamp (deterministic testing).
    pub fn observations_at(&self, now: DateTime<Utc>) -> Vec<TlsCryptoObservation> {
        let mut out: Vec<TlsCryptoObservation> = self
            .connections
            .values()
            .filter(|c| c.is_observable())
            .map(|c| c.to_observation(now, self.cgroup_meta.get(&c.cgroup_id)))
            .collect();

        out.sort_by_key(|o| (o.first_seen_ns, o.sock_cookie));
        out
    }

    /// Build a Prometheus `MetricsSnapshot` from current observations and kernel `ProbeStats`.
    pub fn metrics_snapshot(&self, stats: ProbeStats) -> MetricsSnapshot {
        self.metrics_snapshot_at(Utc::now(), stats)
    }

    /// Build a Prometheus `MetricsSnapshot` in place with zero observation cloning or sorting.
    pub fn metrics_snapshot_at(&self, now: DateTime<Utc>, stats: ProbeStats) -> MetricsSnapshot {
        let mut snap = MetricsSnapshot {
            sc081_100d_countdown_days: days_until_sc081_100d_milestone(now),
            probe_stats: stats,
            ..MetricsSnapshot::default()
        };

        for conn in self.connections.values() {
            if !conn.is_observable() {
                continue;
            }

            snap.total_connections += 1;
            let analysis = conn.handshake.downgrade_analysis();
            let leaf = conn.select_leaf_cert_ref();
            let (leaf_cert, cert_source, sc081) = match leaf {
                Some((cert, src, is_leaf)) => {
                    let sc = evaluate_sc081_leaf(cert, src, is_leaf, now);
                    (Some(cert), Some(src), Some(sc))
                }
                None => (None, None, None),
            };

            let risk = classify_risk_level_ref(
                conn.handshake.tls_version,
                conn.handshake.cipher_suite,
                conn.handshake.negotiated_group,
                analysis.pqc_downgrade,
                analysis.draft_pqc,
                leaf_cert,
                cert_source,
                conn.cert_verify_ret,
                sc081.as_ref(),
            );
            match risk {
                RiskLevel::Critical => snap.critical += 1,
                RiskLevel::HighPqcVulnerable => snap.high_pqc_vulnerable += 1,
                RiskLevel::MediumHybridPartial => snap.medium_hybrid_partial += 1,
                RiskLevel::QuantumSafe => snap.quantum_safe += 1,
            }
            if analysis.pqc_downgrade {
                snap.pqc_downgrades += 1;
            }
            if conn.handshake.hrr_triggered {
                snap.hrr_triggered += 1;
            }
            if conn.handshake.ech_offered {
                snap.ech_offered += 1;
            }
            if let Some(ref sc) = sc081 {
                if sc.is_public_active_violation() {
                    snap.sc081_active_violations += 1;
                } else if sc.is_private_pki_advisory() {
                    snap.sc081_private_pki_advisories += 1;
                } else if matches!(sc.status, Sc081Status::FutureReadinessWarning { .. }) {
                    snap.sc081_future_warnings += 1;
                }
                if sc.exceeds_100d_limit {
                    snap.sc081_100d_at_risk += 1;
                }
            }
        }

        snap
    }

    fn ingest_orphan_der_ref(&mut self, ev: KernelEventRef<'_>) {
        if ev.cert_source == CertSource::VerifyStore {
            return;
        }
        let Ok(parsed) = parse_x509_der(ev.payload) else {
            return;
        };
        // Drop self-signed root CAs on orphan `ssl_ptr == 0` events (e.g., Go runtime parsing
        // ~140 system trust-store root CAs on first TLS handshake via `crypto/x509.ParseCertificate`).
        if ev.ssl_ptr == 0 && parsed.is_ca && parsed.subject_dn == parsed.issuer_dn {
            return;
        }
        if let Some(cookie) =
            self.find_memory_bio_match(ev.pid, ev.ts_ns, ev.ssl_ptr, Some(&parsed))
        {
            let max_certs = self.max_certs_per_conn;
            if let Some(conn) = self.connections.get_mut(&cookie) {
                if conn.ssl_ptr == 0 && ev.ssl_ptr != 0 {
                    conn.ssl_ptr = ev.ssl_ptr;
                }
                conn.add_cert(parsed, ev.cert_source, ev.cert_index, max_certs);
            }
            if self.pending_orphans_by_pid.contains_key(&ev.pid) {
                self.drain_matching_orphans(ev.pid, ev.ts_ns);
            }
        } else {
            self.push_orphan(PendingOrphanL2 {
                ts_ns: ev.ts_ns,
                pid: ev.pid,
                ssl_ptr: ev.ssl_ptr,
                payload: OrphanPayload::Cert {
                    cert: Box::new(parsed),
                    source: ev.cert_source,
                    cert_index: ev.cert_index,
                },
            });
        }
    }

    fn ingest_orphan_verify_ref(&mut self, ev: KernelEventRef<'_>) {
        if let Some(cookie) = self.find_memory_bio_match(ev.pid, ev.ts_ns, ev.ssl_ptr, None) {
            if let Some(conn) = self.connections.get_mut(&cookie) {
                if conn.ssl_ptr == 0 && ev.ssl_ptr != 0 {
                    conn.ssl_ptr = ev.ssl_ptr;
                }
                conn.cert_verify_ret = Some(ev.verify_ret);
            }
        } else {
            self.push_orphan(PendingOrphanL2 {
                ts_ns: ev.ts_ns,
                pid: ev.pid,
                ssl_ptr: ev.ssl_ptr,
                payload: OrphanPayload::Verify {
                    verify_ret: ev.verify_ret,
                },
            });
        }
    }

    fn push_orphan(&mut self, orphan: PendingOrphanL2) {
        while self.pending_orphan_count >= MAX_PENDING_ORPHANS {
            let Some(evict_pid) = self.orphan_pid_order.pop_front() else {
                self.pending_orphans_by_pid.clear();
                self.pending_orphan_count = 0;
                break;
            };
            let mut remove_bucket = false;
            if let Some(bucket) = self.pending_orphans_by_pid.get_mut(&evict_pid) {
                if bucket.pop_front().is_some() {
                    self.pending_orphan_count = self.pending_orphan_count.saturating_sub(1);
                }
                remove_bucket = bucket.is_empty();
            }
            if remove_bucket {
                self.pending_orphans_by_pid.remove(&evict_pid);
            }
        }

        let pid = orphan.pid;
        self.pending_orphans_by_pid
            .entry(pid)
            .or_default()
            .push_back(orphan);
        self.orphan_pid_order.push_back(pid);
        self.pending_orphan_count += 1;
    }

    fn drain_matching_orphans(&mut self, pid: u32, now_ns: u64) {
        let Some(mut bucket) = self.pending_orphans_by_pid.remove(&pid) else {
            return;
        };
        let max_certs = self.max_certs_per_conn;

        // Bounded multi-pass fixed-point (cap 4 passes) so out-of-order chains
        // (e.g. [Intermediate CA, Leaf Cert]) resolve cleanly once the leaf attaches.
        for _pass in 0..MAX_ORPHAN_DRAIN_PASSES {
            let mut remaining = VecDeque::with_capacity(bucket.len());
            let mut matched_any = false;

            while let Some(orphan) = bucket.pop_front() {
                // Drop expired orphans (> 2x Memory BIO window).
                if now_ns.saturating_sub(orphan.ts_ns) > MEMORY_BIO_WINDOW_NS.saturating_mul(2) {
                    self.pending_orphan_count = self.pending_orphan_count.saturating_sub(1);
                    continue;
                }
                let cert_ref = match &orphan.payload {
                    OrphanPayload::Cert { cert, .. } => Some(cert.as_ref()),
                    OrphanPayload::Verify { .. } => None,
                };
                if let Some(cookie) =
                    self.find_memory_bio_match(orphan.pid, orphan.ts_ns, orphan.ssl_ptr, cert_ref)
                {
                    if let Some(conn) = self.connections.get_mut(&cookie) {
                        if conn.ssl_ptr == 0 && orphan.ssl_ptr != 0 {
                            conn.ssl_ptr = orphan.ssl_ptr;
                        }
                        match orphan.payload {
                            OrphanPayload::Cert {
                                cert,
                                source,
                                cert_index,
                            } => conn.add_cert(*cert, source, cert_index, max_certs),
                            OrphanPayload::Verify { verify_ret } => {
                                conn.cert_verify_ret = Some(verify_ret);
                            }
                        }
                        self.pending_orphan_count = self.pending_orphan_count.saturating_sub(1);
                        matched_any = true;
                        continue;
                    }
                }
                remaining.push_back(orphan);
            }

            bucket = remaining;
            if !matched_any || bucket.is_empty() {
                break;
            }
        }

        if !bucket.is_empty() {
            self.pending_orphans_by_pid.insert(pid, bucket);
        }
        if self.orphan_pid_order.len() > MAX_PENDING_ORPHANS.saturating_mul(2) {
            self.compact_orphan_pid_order();
        }
    }

    fn compact_orphan_pid_order(&mut self) {
        self.orphan_pid_order.clear();
        let mut entries: Vec<(u64, u32)> = Vec::with_capacity(self.pending_orphan_count);
        for (&pid, bucket) in &self.pending_orphans_by_pid {
            for orphan in bucket {
                entries.push((orphan.ts_ns, pid));
            }
        }
        entries.sort_unstable_by_key(|&(ts, _)| ts);
        for (_, pid) in entries {
            self.orphan_pid_order.push_back(pid);
        }
    }

    /// Memory BIO fallback matching: same `pid`, within ±500ms, enforcing strict `ssl_ptr`
    /// non-conflict, SNI <-> SAN/CN matching, bare-IP `dst_ip` <-> `san_ips` matching,
    /// intermediate CA chain ownership (`existing.issuer_dn == ca.subject_dn`), and
    /// fail-closed single-candidate ECH fallback (strictly skipped on >= 2 concurrent ECH flows).
    fn find_memory_bio_match(
        &self,
        pid: u32,
        ts_ns: u64,
        ssl_ptr: u64,
        cert: Option<&ParsedCertificate>,
    ) -> Option<u64> {
        let cookies = self.connections_by_pid.get(&pid)?;
        let mut best: Option<(i32, u64, u64)> = None; // (score, time_delta, cookie)
        let mut ech_empty_candidates: Option<usize> = None;

        for &cookie in cookies {
            let Some(conn) = self.connections.get(&cookie) else {
                continue;
            };
            // P1-7: Hard reject mismatched non-zero ssl_ptr to prevent cross-connection bleeding.
            if ssl_ptr != 0 && conn.ssl_ptr != 0 && conn.ssl_ptr != ssl_ptr {
                continue;
            }
            let delta_last = conn.last_seen_ns.abs_diff(ts_ns);
            let delta_first = conn.first_seen_ns.abs_diff(ts_ns);
            let delta = delta_last.min(delta_first);
            if delta > MEMORY_BIO_WINDOW_NS {
                continue;
            }

            let ssl_matched = ssl_ptr != 0 && conn.ssl_ptr == ssl_ptr;
            let mut score = 0i32;
            let mut ech_unique_fallback = false;

            if let Some(c) = cert {
                if c.is_ca {
                    // P1-7: Intermediate / parent CA certificates must chain to a cert already
                    // attached to this connection (`existing.issuer_dn == ca.subject_dn`) or
                    // match an exact non-zero `ssl_ptr`.
                    let chain_matched = conn.certs.iter().any(|existing| {
                        existing.cert.issuer_dn == c.subject_dn
                            && existing.cert.sha256_fingerprint != c.sha256_fingerprint
                    }) || conn.tls12_fallback_certs.iter().any(|existing| {
                        existing.issuer_dn == c.subject_dn
                            && existing.sha256_fingerprint != c.sha256_fingerprint
                    });
                    if chain_matched {
                        score += 1000;
                    } else if !ssl_matched {
                        continue;
                    }
                } else if let Some(sni) = conn.handshake.sni.as_deref() {
                    if c.matches_hostname(sni) {
                        score += 1000;
                    } else if !ssl_matched {
                        // RFC 9849 ECH: outer ClientHello SNI is `public_name`, while the inner
                        // server leaf certificate matches the encrypted inner SNI. Allow a
                        // low-priority fallback ONLY when there is a single unambiguous empty
                        // ECH candidate for this PID within ±500ms; >= 2 concurrent flows fail
                        // closed to prevent cross-connection certificate pollution.
                        if conn.handshake.ech_offered && conn.certs.is_empty() {
                            let count = *ech_empty_candidates.get_or_insert_with(|| {
                                cookies
                                    .iter()
                                    .filter_map(|c_key| self.connections.get(c_key))
                                    .filter(|cand| {
                                        cand.handshake.ech_offered
                                            && cand.certs.is_empty()
                                            && !(ssl_ptr != 0
                                                && cand.ssl_ptr != 0
                                                && cand.ssl_ptr != ssl_ptr)
                                            && cand
                                                .last_seen_ns
                                                .abs_diff(ts_ns)
                                                .min(cand.first_seen_ns.abs_diff(ts_ns))
                                                <= MEMORY_BIO_WINDOW_NS
                                    })
                                    .count()
                            });
                            if count == 1 {
                                score += 100;
                                ech_unique_fallback = true;
                            } else {
                                continue;
                            }
                        } else {
                            // Reject leaf certificate candidates whose SAN/CN does not match the connection SNI
                            // unless anchored by an exact non-zero ssl_ptr match.
                            continue;
                        }
                    }
                } else {
                    // P1-7: Bare-IP connection (no SNI): require dst_ip <-> cert.san_ips match
                    // unless anchored by an exact non-zero ssl_ptr match.
                    let ip_matched = conn.dst_ip.is_some_and(|dst_ip| {
                        let dst_canon = dst_ip.to_canonical();
                        c.san_ips.iter().any(|san_ip| {
                            san_ip
                                .parse::<IpAddr>()
                                .ok()
                                .is_some_and(|parsed| parsed.to_canonical() == dst_canon)
                        })
                    });
                    if ip_matched {
                        score += 1000;
                    } else if !ssl_matched {
                        if conn.handshake.ech_offered && conn.certs.is_empty() {
                            let count = *ech_empty_candidates.get_or_insert_with(|| {
                                cookies
                                    .iter()
                                    .filter_map(|c_key| self.connections.get(c_key))
                                    .filter(|cand| {
                                        cand.handshake.ech_offered
                                            && cand.certs.is_empty()
                                            && !(ssl_ptr != 0
                                                && cand.ssl_ptr != 0
                                                && cand.ssl_ptr != ssl_ptr)
                                            && cand
                                                .last_seen_ns
                                                .abs_diff(ts_ns)
                                                .min(cand.first_seen_ns.abs_diff(ts_ns))
                                                <= MEMORY_BIO_WINDOW_NS
                                    })
                                    .count()
                            });
                            if count == 1 {
                                score += 100;
                                ech_unique_fallback = true;
                            } else {
                                continue;
                            }
                        } else {
                            continue;
                        }
                    }
                }
            }

            if ssl_matched {
                score += 500;
            }
            if cert.is_some() && conn.certs.is_empty() && !ech_unique_fallback {
                score += 100;
            }

            let candidate = (score, delta, cookie);
            match best {
                None => best = Some(candidate),
                Some((best_score, best_delta, best_cookie)) => {
                    if score > best_score
                        || (score == best_score
                            && (delta < best_delta
                                || (delta == best_delta && cookie < best_cookie)))
                    {
                        best = Some(candidate);
                    }
                }
            }
        }

        best.map(|(_, _, cookie)| cookie)
    }

    fn prune_quic_indices(&mut self) {
        let connections = &self.connections;
        self.quic_active_flows.retain(|_, list| {
            list.retain(|conn_key| connections.contains_key(conn_key));
            !list.is_empty()
        });
        self.quic_cid_to_flow
            .retain(|_, conn_key| connections.contains_key(conn_key));

        let max_entries = self.max_quic_cid_entries();
        if self.quic_cid_to_flow.len() > max_entries {
            let excess = self.quic_cid_to_flow.len() - max_entries;
            let to_remove: Vec<(u64, Vec<u8>)> =
                self.quic_cid_to_flow.keys().take(excess).cloned().collect();
            for key in to_remove {
                self.quic_cid_to_flow.remove(&key);
            }
        }
    }

    fn ensure_capacity(&mut self, now_ns: u64) {
        if self.connections.len() < self.max_connections {
            return;
        }
        self.evict_expired(now_ns);
        if self.connections.len() >= self.max_connections {
            // Evict an oldest batch (5% of max_connections, minimum 1) using O(N) quickselect
            // to amortize eviction cost under burst traffic while enforcing the hard memory cap.
            let batch_size = (self.max_connections / 20).max(1);
            let to_evict = self
                .connections
                .len()
                .saturating_sub(self.max_connections)
                .saturating_add(batch_size)
                .min(self.connections.len());
            let mut entries: Vec<(u64, u64)> = self
                .connections
                .iter()
                .map(|(&cookie, conn)| (conn.last_seen_ns, cookie))
                .collect();
            if to_evict < entries.len() {
                entries.select_nth_unstable_by_key(to_evict, |&(ts, cookie)| (ts, cookie));
            }
            for &(_, cookie) in &entries[..to_evict] {
                self.remove_connection(cookie);
            }
            self.prune_quic_indices();
        }
    }

    fn evict_expired(&mut self, now_ns: u64) {
        if now_ns == 0 {
            return;
        }
        let inc_ttl = self.incomplete_ttl_ns;
        let cmp_ttl = self.completed_ttl_ns;
        let mut evicted: Vec<(u32, u64)> = Vec::new();
        self.connections.retain(|&cookie, conn| {
            let age = now_ns.saturating_sub(conn.last_seen_ns);
            let ttl = if conn.is_completed() {
                cmp_ttl
            } else {
                inc_ttl
            };
            if age <= ttl {
                true
            } else {
                evicted.push((conn.pid, cookie));
                false
            }
        });
        for (pid, cookie) in evicted {
            self.unindex_connection_pid(pid, cookie);
        }
        self.prune_quic_indices();
        let max_orphan_age = MEMORY_BIO_WINDOW_NS.saturating_mul(2);
        let mut new_count = 0usize;
        self.pending_orphans_by_pid.retain(|_, bucket| {
            bucket.retain(|o| now_ns.saturating_sub(o.ts_ns) <= max_orphan_age);
            new_count += bucket.len();
            !bucket.is_empty()
        });
        self.pending_orphan_count = new_count;
        if self.orphan_pid_order.len() > MAX_PENDING_ORPHANS.saturating_mul(2)
            || (self.pending_orphan_count == 0 && !self.orphan_pid_order.is_empty())
        {
            self.compact_orphan_pid_order();
        }
        self.early_quic_packets
            .retain(|p| now_ns.saturating_sub(p.ts_ns) <= EARLY_QUIC_TTL_NS);
    }
}
