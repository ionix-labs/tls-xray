use std::collections::HashSet;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::Duration as StdDuration;

use aes::cipher::{BlockEncrypt, KeyInit};
use aes::{Aes128, Block};
use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes128Gcm, Nonce};
use chrono::{Duration, TimeZone, Utc};
use clap::Parser;
use serde_json::Value;

use tls_xray::cbom::{
    atomic_tmp_path, build_cbom, build_cbom_with_spec, export_cbom_json,
    export_cbom_json_with_spec, write_bytes_atomic, write_cbom_atomic, write_cbom_atomic_with_spec,
    CbomSpecVersion,
};
use tls_xray::cli::{render_observations_table, render_summary, Cli};
use tls_xray::correlator::{
    Correlator, EARLY_QUIC_TTL_NS, MAX_EARLY_QUIC_PACKETS, MAX_EARLY_QUIC_PACKETS_PER_FLOW,
};
use tls_xray::events::{
    decode_ringbuf_event, decode_ringbuf_event_ref, truncated_ringbuf_event_count, CertSource,
    EventKind, KernelEvent, ProbeStats, RawEventHdr, AF_INET_VAL, CERT_SRC_PEER_D2I, EV_TLS_RX,
    EV_TLS_TX, EV_X509_DER, EV_X509_VFY, FLAG_UDP_UNCONNECTED,
};
use tls_xray::metrics::{render_prometheus_metrics, MetricsServer, MetricsSnapshot};
use tls_xray::model::{
    classify_risk_level_ref, evaluate_risk, RiskLevel, TlsCryptoObservation, Transport,
};
use tls_xray::probe::cgroup::parse_proc_cgroup;
use tls_xray::probe::discovery::{
    is_tls_lib_filename, is_tls_lib_name, process_discovery_candidates, resolve_confined_root_with,
    strip_elf_symbol_version, validate_elf_host_header, CandidateInspection, CanonicalFileKey,
    DiscoveryCache, DiscoveryCandidate, ElfReadBudget, UprobeLinkRegistry, ELF_MACHINE_AARCH64,
    ELF_MACHINE_X86_64, MAX_ATTACHED_INODES, MAX_ELF_TOTAL_READ_BYTES,
};
use tls_xray::probe::{
    diagnose_bpf_load_error, is_likely_unbackported_kernel, parse_os_error_from_display,
    BpfLoadFailureKind,
};
use tls_xray::quic::{
    decode_packet_number, decrypt_initial_packet, derive_initial_keys, parse_initial_crypto_frames,
    QuicCryptoBuffer, QuicError, QuicInitialTracker, QuicRole, QuicVersion,
    MAX_QUIC_CRYPTO_SEGMENTS,
};
use tls_xray::tls::parser::{
    parse_client_hello, parse_ech_extension, parse_tls12_certificate,
    parse_tls12_server_key_exchange, TlsParseError, EXT_ENCRYPTED_CLIENT_HELLO,
    EXT_SIGNATURE_ALGORITHMS_CERT, MAX_CERT_DER_LEN,
};
use tls_xray::tls::{
    analyze_pqc_downgrade, is_grease, is_pqc_signature_scheme, lookup_named_group,
    lookup_signature_scheme, signature_scheme_display, HandshakeEvent, NamedGroupKind,
    TlsStreamReassembler, HRR_MAGIC_RANDOM, TLS_VERSION_1_2, TLS_VERSION_1_3,
};
use tls_xray::x509::{
    evaluate_sc081, lookup_algorithm_oid, parse_x509_der, ParsedCertificate, Sc081Status,
    SC081_LIMIT_100D_SECS, SC081_LIMIT_200D_SECS, SC081_LIMIT_47D_SECS,
};

/// Validate a serialized CBOM JSON document against the official OWASP CycloneDX 1.6
/// `bom-1.6.schema.json` + local `spdx.schema.json` + local `jsf-0.82.schema.json` (100% offline),
/// with strict format validation enabled (`should_validate_formats(true)`).
fn try_validate_official_cyclonedx_16_cbom(root: &Value) -> Result<(), Vec<String>> {
    static VALIDATOR: OnceLock<jsonschema::JSONSchema> = OnceLock::new();
    let validator = VALIDATOR.get_or_init(|| {
        let bom_schema: Value =
            serde_json::from_str(include_str!("fixtures/cyclonedx-1.6/bom-1.6.schema.json"))
                .expect("parse official bom-1.6.schema.json");
        let spdx_schema: Value =
            serde_json::from_str(include_str!("fixtures/cyclonedx-1.6/spdx.schema.json"))
                .expect("parse official spdx.schema.json");
        let jsf_schema: Value =
            serde_json::from_str(include_str!("fixtures/cyclonedx-1.6/jsf-0.82.schema.json"))
                .expect("parse official jsf-0.82.schema.json");

        jsonschema::JSONSchema::options()
            .should_validate_formats(true)
            .with_document(
                "http://cyclonedx.org/schema/spdx.schema.json".to_string(),
                spdx_schema.clone(),
            )
            .with_document("spdx.schema.json".to_string(), spdx_schema)
            .with_document(
                "http://cyclonedx.org/schema/jsf-0.82.schema.json".to_string(),
                jsf_schema.clone(),
            )
            .with_document("jsf-0.82.schema.json".to_string(), jsf_schema)
            .compile(&bom_schema)
            .expect("compile official OWASP CycloneDX 1.6 bom-1.6.schema.json")
    });

    if let Err(errors) = validator.validate(root) {
        let msgs: Vec<String> = errors
            .take(20)
            .map(|e| format!("{} (at {})", e, e.instance_path))
            .collect();
        return Err(msgs);
    }
    Ok(())
}

fn validate_official_cyclonedx_16_cbom(root: &Value) {
    if let Err(msgs) = try_validate_official_cyclonedx_16_cbom(root) {
        panic!(
            "CBOM failed official OWASP CycloneDX 1.6 schema validation:\n{}",
            msgs.join("\n")
        );
    }
}

/// Validate a serialized CBOM JSON document against the official OWASP CycloneDX 1.7
/// `bom-1.7.schema.json` + `cryptography-defs.schema.json` + `spdx.schema.json` + `jsf-0.82.schema.json`
/// (100% offline), with strict format validation enabled (`should_validate_formats(true)`).
fn try_validate_official_cyclonedx_17_cbom(root: &Value) -> Result<(), Vec<String>> {
    static VALIDATOR: OnceLock<jsonschema::JSONSchema> = OnceLock::new();
    let validator = VALIDATOR.get_or_init(|| {
        let bom_schema: Value =
            serde_json::from_str(include_str!("fixtures/cyclonedx-1.7/bom-1.7.schema.json"))
                .expect("parse official bom-1.7.schema.json");
        let crypto_defs: Value = serde_json::from_str(include_str!(
            "fixtures/cyclonedx-1.7/cryptography-defs.schema.json"
        ))
        .expect("parse official cryptography-defs.schema.json");
        let spdx_schema: Value =
            serde_json::from_str(include_str!("fixtures/cyclonedx-1.7/spdx.schema.json"))
                .expect("parse official spdx.schema.json");
        let jsf_schema: Value =
            serde_json::from_str(include_str!("fixtures/cyclonedx-1.7/jsf-0.82.schema.json"))
                .expect("parse official jsf-0.82.schema.json");

        jsonschema::JSONSchema::options()
            .should_validate_formats(true)
            .with_document(
                "http://cyclonedx.org/schema/cryptography-defs.schema.json".to_string(),
                crypto_defs.clone(),
            )
            .with_document("cryptography-defs.schema.json".to_string(), crypto_defs)
            .with_document(
                "http://cyclonedx.org/schema/spdx.schema.json".to_string(),
                spdx_schema.clone(),
            )
            .with_document("spdx.schema.json".to_string(), spdx_schema)
            .with_document(
                "http://cyclonedx.org/schema/jsf-0.82.schema.json".to_string(),
                jsf_schema.clone(),
            )
            .with_document("jsf-0.82.schema.json".to_string(), jsf_schema)
            .compile(&bom_schema)
            .expect("compile official OWASP CycloneDX 1.7 bom-1.7.schema.json")
    });

    if let Err(errors) = validator.validate(root) {
        let msgs: Vec<String> = errors
            .take(20)
            .map(|e| format!("{} (at {})", e, e.instance_path))
            .collect();
        return Err(msgs);
    }
    Ok(())
}

fn validate_official_cyclonedx_17_cbom(root: &Value) {
    if let Err(msgs) = try_validate_official_cyclonedx_17_cbom(root) {
        panic!(
            "CBOM failed official OWASP CycloneDX 1.7 schema validation:\n{}",
            msgs.join("\n")
        );
    }
}

fn collect_object_keys_recursive(val: &Value, keys: &mut HashSet<String>) {
    match val {
        Value::Object(map) => {
            for (k, v) in map {
                keys.insert(k.clone());
                collect_object_keys_recursive(v, keys);
            }
        }
        Value::Array(arr) => {
            for item in arr {
                collect_object_keys_recursive(item, keys);
            }
        }
        _ => {}
    }
}

// ---------------------------------------------------------------------------
// Wire-format builders for deterministic protocol tests
// ---------------------------------------------------------------------------

fn wrap_tls_record(content_type: u8, version: u16, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(5 + payload.len());
    out.push(content_type);
    out.extend_from_slice(&version.to_be_bytes());
    out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    out.extend_from_slice(payload);
    out
}

fn wrap_handshake_msg(msg_type: u8, body: &[u8]) -> Vec<u8> {
    let len = body.len();
    let mut out = Vec::with_capacity(4 + len);
    out.push(msg_type);
    out.push(((len >> 16) & 0xff) as u8);
    out.push(((len >> 8) & 0xff) as u8);
    out.push((len & 0xff) as u8);
    out.extend_from_slice(body);
    out
}

fn build_ext(ext_type: u16, data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + data.len());
    out.extend_from_slice(&ext_type.to_be_bytes());
    out.extend_from_slice(&(data.len() as u16).to_be_bytes());
    out.extend_from_slice(data);
    out
}

fn build_sni_ext(host: &str) -> Vec<u8> {
    let mut entry = Vec::new();
    entry.push(0x00); // host_name
    entry.extend_from_slice(&(host.len() as u16).to_be_bytes());
    entry.extend_from_slice(host.as_bytes());
    let mut list = Vec::new();
    list.extend_from_slice(&(entry.len() as u16).to_be_bytes());
    list.extend_from_slice(&entry);
    build_ext(0x0000, &list)
}

fn build_alpn_ext(protos: &[&str]) -> Vec<u8> {
    let mut entries = Vec::new();
    for p in protos {
        entries.push(p.len() as u8);
        entries.extend_from_slice(p.as_bytes());
    }
    let mut list = Vec::new();
    list.extend_from_slice(&(entries.len() as u16).to_be_bytes());
    list.extend_from_slice(&entries);
    build_ext(0x0010, &list)
}

fn build_supported_groups_ext(groups: &[u16]) -> Vec<u8> {
    let mut list = Vec::new();
    list.extend_from_slice(&((groups.len() * 2) as u16).to_be_bytes());
    for g in groups {
        list.extend_from_slice(&g.to_be_bytes());
    }
    build_ext(0x000A, &list)
}

fn build_client_supported_versions_ext(versions: &[u16]) -> Vec<u8> {
    let mut data = Vec::new();
    data.push((versions.len() * 2) as u8);
    for v in versions {
        data.extend_from_slice(&v.to_be_bytes());
    }
    build_ext(0x002B, &data)
}

fn build_client_key_share_ext(shares: &[(u16, usize)]) -> Vec<u8> {
    let mut entries = Vec::new();
    for &(group, key_len) in shares {
        entries.extend_from_slice(&group.to_be_bytes());
        entries.extend_from_slice(&(key_len as u16).to_be_bytes());
        entries.extend(std::iter::repeat_n(0x42u8, key_len));
    }
    let mut data = Vec::new();
    data.extend_from_slice(&(entries.len() as u16).to_be_bytes());
    data.extend_from_slice(&entries);
    build_ext(0x0033, &data)
}

fn build_client_hello_body(
    sni: &str,
    alpn: &[&str],
    cipher_suites: &[u16],
    versions: &[u16],
    groups: &[u16],
    shares: &[(u16, usize)],
    include_grease_ext: bool,
) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&0x0303u16.to_be_bytes()); // legacy_version = TLS 1.2
    body.extend_from_slice(&[0x11u8; 32]); // client random
    body.push(32); // session_id len
    body.extend_from_slice(&[0x22u8; 32]);

    body.extend_from_slice(&((cipher_suites.len() * 2) as u16).to_be_bytes());
    for cs in cipher_suites {
        body.extend_from_slice(&cs.to_be_bytes());
    }
    body.push(1); // compression methods len
    body.push(0); // null compression

    let mut exts = Vec::new();
    if include_grease_ext {
        exts.extend_from_slice(&build_ext(0x0A0A, &[0x00]));
    }
    exts.extend_from_slice(&build_sni_ext(sni));
    if !alpn.is_empty() {
        exts.extend_from_slice(&build_alpn_ext(alpn));
    }
    exts.extend_from_slice(&build_supported_groups_ext(groups));
    exts.extend_from_slice(&build_client_supported_versions_ext(versions));
    exts.extend_from_slice(&build_client_key_share_ext(shares));
    if include_grease_ext {
        exts.extend_from_slice(&build_ext(0xFAFA, &[]));
    }

    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);
    body
}

fn build_server_hello_body(
    is_hrr: bool,
    cipher_suite: u16,
    supported_version: Option<u16>,
    key_share: Option<(u16, usize)>,
) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&0x0303u16.to_be_bytes()); // legacy_version
    if is_hrr {
        body.extend_from_slice(&HRR_MAGIC_RANDOM);
    } else {
        body.extend_from_slice(&[0x33u8; 32]);
    }
    body.push(32);
    body.extend_from_slice(&[0x22u8; 32]);
    body.extend_from_slice(&cipher_suite.to_be_bytes());
    body.push(0x00); // compression

    let mut exts = Vec::new();
    if let Some(ver) = supported_version {
        exts.extend_from_slice(&build_ext(0x002B, &ver.to_be_bytes()));
    }
    if let Some((group, key_len)) = key_share {
        if is_hrr {
            // RFC 8446 §4.2.8: HRR key_share is strictly 2 bytes!
            exts.extend_from_slice(&build_ext(0x0033, &group.to_be_bytes()));
        } else {
            let mut ks = Vec::with_capacity(4 + key_len);
            ks.extend_from_slice(&group.to_be_bytes());
            ks.extend_from_slice(&(key_len as u16).to_be_bytes());
            ks.extend(std::iter::repeat_n(0x55u8, key_len));
            exts.extend_from_slice(&build_ext(0x0033, &ks));
        }
    }

    if !exts.is_empty() {
        body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        body.extend_from_slice(&exts);
    }
    body
}

fn make_event(
    ts_ns: u64,
    sock_cookie: u64,
    pid: u32,
    kind: EventKind,
    payload: Vec<u8>,
) -> KernelEvent {
    KernelEvent {
        ts_ns,
        sock_cookie,
        cgroup_id: 4242,
        ssl_ptr: 0x7f00_1234,
        kind,
        pid,
        tid: pid,
        verify_ret: 0,
        src_ip: Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5))),
        dst_ip: Some(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))),
        src_port: 54321,
        dst_port: 443,
        cert_source: CertSource::PeerD2i,
        cert_index: 0,
        flags: 0,
        comm: "openssl".to_string(),
        payload,
    }
}

fn generate_test_cert_der(cn: &str, san_dns: &[&str], san_ips: &[IpAddr], is_ca: bool) -> Vec<u8> {
    let mut params =
        rcgen::CertificateParams::new(san_dns.iter().map(|s| (*s).to_string()).collect::<Vec<_>>())
            .expect("valid cert params");
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, cn);
    for &ip in san_ips {
        params.subject_alt_names.push(rcgen::SanType::IpAddress(ip));
    }
    if is_ca {
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    }
    let key_pair = rcgen::KeyPair::generate().expect("generate ECDSA keypair");
    let cert = params.self_signed(&key_pair).expect("self-sign cert");
    cert.der().as_ref().to_vec()
}

fn synthetic_cert(
    not_before: chrono::DateTime<Utc>,
    not_after: chrono::DateTime<Utc>,
    is_ca: bool,
    sig_oid: &str,
) -> ParsedCertificate {
    let meta = lookup_algorithm_oid(sig_oid).expect("known OID");
    ParsedCertificate {
        sha256_fingerprint: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
            .to_string(),
        subject_dn: "CN=pqc.example.com".to_string(),
        subject_cn: Some("pqc.example.com".to_string()),
        issuer_dn: "CN=Test PQC CA".to_string(),
        issuer_cn: Some("Test PQC CA".to_string()),
        san_dns: vec!["pqc.example.com".to_string()],
        san_ips: vec![],
        not_before,
        not_after,
        is_ca,
        is_self_signed: false,
        has_ct_scts: false,
        has_cabf_policy_oid: false,
        sig_alg_oid: sig_oid.to_string(),
        sig_alg_name: meta.name.to_string(),
        sig_alg_is_pqc: meta.is_pqc,
        sig_alg_is_weak: meta.is_weak,
        sig_alg_quantum_level: meta.nist_quantum_level,
        pubkey_oid: sig_oid.to_string(),
        pubkey_alg_name: meta.name.to_string(),
        pubkey_bits: meta.default_bits,
        pubkey_is_pqc: meta.is_pqc,
        pubkey_is_weak: false,
        pubkey_quantum_level: meta.nist_quantum_level,
        der_len: 2048,
    }
}

// ---------------------------------------------------------------------------
// 1. Fragmented >1500B X25519MLKEM768 ClientHello + ServerHello across split chunks
// ---------------------------------------------------------------------------

#[test]
fn test_fragmented_mlkem_client_hello_and_server_hello() {
    // Realistic X25519MLKEM768 share (32 + 1184 = 1216 bytes) + X25519 (32 bytes) -> >1500B total
    let ch_body = build_client_hello_body(
        "cloudflare.com",
        &["h2", "http/1.1"],
        &[0x0A0A, 0x1302, 0x1301, 0xFAFA],
        &[0x2A2A, TLS_VERSION_1_3, TLS_VERSION_1_2],
        &[0x1A1A, 0x11EC, 0x001D, 0x0017],
        &[(0x3A3A, 1), (0x11EC, 1216), (0x001D, 32)],
        true,
    );
    let ch_hs = wrap_handshake_msg(0x01, &ch_body);
    assert!(ch_hs.len() > 1400, "ML-KEM ClientHello must exceed 1400B");

    // Split the single handshake message across TWO TLS records (simulating record-level fragmentation)
    let split_pt = 900;
    let mut wire_tx = Vec::new();
    wire_tx.extend_from_slice(&wrap_tls_record(0x16, 0x0301, &ch_hs[..split_pt]));
    wire_tx.extend_from_slice(&wrap_tls_record(0x16, 0x0303, &ch_hs[split_pt..]));
    assert!(wire_tx.len() > 1410);

    // Build ServerHello with X25519MLKEM768 server share (32 + 1088 = 1120 bytes)
    let sh_body =
        build_server_hello_body(false, 0x1302, Some(TLS_VERSION_1_3), Some((0x11EC, 1120)));
    let sh_hs = wrap_handshake_msg(0x02, &sh_body);
    let wire_rx = wrap_tls_record(0x16, 0x0303, &sh_hs);

    // Feed TX in awkward chunks that split right through the 5-byte record header and 4-byte HS header!
    let mut correlator = Correlator::new();
    let tx_cuts = [2usize, 5, 7, 400, 903, 907, wire_tx.len()];
    let mut prev = 0;
    for (idx, &end) in tx_cuts.iter().enumerate() {
        let chunk = wire_tx[prev..end].to_vec();
        correlator.ingest(make_event(
            1_000_000 + (idx as u64) * 1000,
            0x2001,
            1234,
            EventKind::TlsTx,
            chunk,
        ));
        prev = end;
    }

    // Feed RX split right across the 5-byte record header (3 bytes + rest)
    correlator.ingest(make_event(
        1_020_000,
        0x2001,
        1234,
        EventKind::TlsRx,
        wire_rx[..3].to_vec(),
    ));
    correlator.ingest(make_event(
        1_021_000,
        0x2001,
        1234,
        EventKind::TlsRx,
        wire_rx[3..].to_vec(),
    ));

    let obs = correlator.observations();
    assert_eq!(obs.len(), 1);
    let o = &obs[0];
    assert_eq!(o.sni.as_deref(), Some("cloudflare.com"));
    assert_eq!(o.alpn, vec!["h2", "http/1.1"]);
    assert_eq!(o.tls_version, Some(TLS_VERSION_1_3));
    assert_eq!(o.cipher_suite, Some(0x1302));
    assert_eq!(o.offered_groups, vec![0x11EC, 0x001D, 0x0017]);
    assert_eq!(o.key_share_groups, vec![0x11EC, 0x001D]);
    assert_eq!(o.negotiated_group, Some(0x11EC));
    assert!(!o.hrr_triggered);
    assert!(!o.pqc_downgrade);
    assert!(!o.draft_pqc);
    // No PQC cert attached yet -> MediumHybridPartial
    assert_eq!(o.risk_level, RiskLevel::MediumHybridPartial);
}

// ---------------------------------------------------------------------------
// 2. HelloRetryRequest (HRR) flow with 2-byte key_share and ChangeCipherSpec
// ---------------------------------------------------------------------------

#[test]
fn test_hello_retry_request_flow() {
    let ch1 = wrap_tls_record(
        0x16,
        0x0301,
        &wrap_handshake_msg(
            0x01,
            &build_client_hello_body(
                "hrr.example.com",
                &["h2"],
                &[0x1302, 0x1301],
                &[TLS_VERSION_1_3],
                &[0x11EC, 0x001D],
                &[(0x001D, 32)], // Client only guessed X25519 initially
                false,
            ),
        ),
    );

    // Server replies with HRR requesting 0x11EC (2-byte key_share!) + CCS (0x14)
    let mut rx_hrr = wrap_tls_record(
        0x16,
        0x0303,
        &wrap_handshake_msg(
            0x02,
            &build_server_hello_body(true, 0x1302, Some(TLS_VERSION_1_3), Some((0x11EC, 0))),
        ),
    );
    rx_hrr.extend_from_slice(&wrap_tls_record(0x14, 0x0303, &[0x01]));

    // Client sends CCS + ClientHello #2 with 0x11EC key_share
    let mut tx_ch2 = wrap_tls_record(0x14, 0x0303, &[0x01]);
    tx_ch2.extend_from_slice(&wrap_tls_record(
        0x16,
        0x0303,
        &wrap_handshake_msg(
            0x01,
            &build_client_hello_body(
                "hrr.example.com",
                &["h2"],
                &[0x1302, 0x1301],
                &[TLS_VERSION_1_3],
                &[0x11EC, 0x001D],
                &[(0x11EC, 1216)],
                false,
            ),
        ),
    ));

    // Server sends final ServerHello #2 with 0x11EC key_share
    let rx_sh2 = wrap_tls_record(
        0x16,
        0x0303,
        &wrap_handshake_msg(
            0x02,
            &build_server_hello_body(false, 0x1302, Some(TLS_VERSION_1_3), Some((0x11EC, 1120))),
        ),
    );

    let mut corr = Correlator::new();
    corr.ingest(make_event(10_000, 0x3001, 2000, EventKind::TlsTx, ch1));
    corr.ingest(make_event(20_000, 0x3001, 2000, EventKind::TlsRx, rx_hrr));
    corr.ingest(make_event(30_000, 0x3001, 2000, EventKind::TlsTx, tx_ch2));
    corr.ingest(make_event(40_000, 0x3001, 2000, EventKind::TlsRx, rx_sh2));

    let obs = corr.observations();
    assert_eq!(obs.len(), 1);
    let o = &obs[0];
    assert!(o.hrr_triggered);
    assert_eq!(o.hrr_requested_group, Some(0x11EC));
    assert_eq!(o.negotiated_group, Some(0x11EC));
    assert_eq!(o.tls_version, Some(TLS_VERSION_1_3));
    assert!(!o.pqc_downgrade);
    assert!(o.key_share_groups.contains(&0x001D));
    assert!(o.key_share_groups.contains(&0x11EC));
}

// ---------------------------------------------------------------------------
// 3. Silent PQC downgrade detection + TLS 1.2 ServerKeyExchange & Certificate fallback
// ---------------------------------------------------------------------------

#[test]
fn test_pqc_silent_downgrade_tls13_and_tls12_fallback() {
    // Case A: TLS 1.3 silent downgrade (client offers 0x11EC, server picks 0x001D X25519)
    let ch = wrap_tls_record(
        0x16,
        0x0301,
        &wrap_handshake_msg(
            0x01,
            &build_client_hello_body(
                "legacy-origin.example.com",
                &["http/1.1"],
                &[0x1301, 0xC02F],
                &[TLS_VERSION_1_3, TLS_VERSION_1_2],
                &[0x11EC, 0x001D],
                &[(0x11EC, 1216), (0x001D, 32)],
                false,
            ),
        ),
    );
    let sh = wrap_tls_record(
        0x16,
        0x0303,
        &wrap_handshake_msg(
            0x02,
            &build_server_hello_body(false, 0x1301, Some(TLS_VERSION_1_3), Some((0x001D, 32))),
        ),
    );

    let mut corr = Correlator::new();
    corr.ingest(make_event(
        100_000,
        0x4001,
        3000,
        EventKind::TlsTx,
        ch.clone(),
    ));
    corr.ingest(make_event(110_000, 0x4001, 3000, EventKind::TlsRx, sh));

    let obs = corr.observations();
    assert_eq!(obs.len(), 1);
    assert!(obs[0].pqc_downgrade);
    assert_eq!(obs[0].negotiated_group, Some(0x001D));
    assert_eq!(obs[0].risk_level, RiskLevel::HighPqcVulnerable);

    // Case B: TLS 1.2 multi-message record (ServerHello + Certificate + ServerKeyExchange packed in ONE 0x16 record)
    let cert_der = generate_test_cert_der("tls12.example.com", &["tls12.example.com"], &[], false);
    let sh12 = wrap_handshake_msg(0x02, &build_server_hello_body(false, 0xC02F, None, None));

    // TLS 1.2 Certificate message body: list_len(3) + cert_len(3) + der
    let cert_entry_len = cert_der.len();
    let list_len = 3 + cert_entry_len;
    let mut cert_body = Vec::with_capacity(6 + cert_entry_len);
    cert_body.extend_from_slice(&[
        ((list_len >> 16) & 0xff) as u8,
        ((list_len >> 8) & 0xff) as u8,
        (list_len & 0xff) as u8,
    ]);
    cert_body.extend_from_slice(&[
        ((cert_entry_len >> 16) & 0xff) as u8,
        ((cert_entry_len >> 8) & 0xff) as u8,
        (cert_entry_len & 0xff) as u8,
    ]);
    cert_body.extend_from_slice(&cert_der);
    let cert_hs = wrap_handshake_msg(0x0B, &cert_body);

    // TLS 1.2 ServerKeyExchange: curve_type=0x03 (named_curve), named_curve=0x0017 (secp256r1), pubkey(1+65)
    let mut ske_body = vec![0x03, 0x00, 0x17, 65];
    ske_body.extend(std::iter::repeat_n(0x04u8, 65));
    let ske_hs = wrap_handshake_msg(0x0C, &ske_body);

    let mut combined_hs = Vec::new();
    combined_hs.extend_from_slice(&sh12);
    combined_hs.extend_from_slice(&cert_hs);
    combined_hs.extend_from_slice(&ske_hs);
    let combined_rec = wrap_tls_record(0x16, 0x0303, &combined_hs);

    let mut corr12 = Correlator::new();
    corr12.ingest(make_event(200_000, 0x4002, 3001, EventKind::TlsTx, ch));
    corr12.ingest(make_event(
        210_000,
        0x4002,
        3001,
        EventKind::TlsRx,
        combined_rec,
    ));

    let obs12 = corr12.observations();
    assert_eq!(obs12.len(), 1);
    let o12 = &obs12[0];
    assert_eq!(o12.tls_version, Some(TLS_VERSION_1_2));
    assert_eq!(o12.negotiated_group, Some(0x0017)); // secp256r1 from ServerKeyExchange
    assert!(o12.pqc_downgrade);
    assert_eq!(o12.chain_len, 1);
    assert_eq!(
        o12.leaf_cert.as_ref().and_then(|c| c.subject_cn.as_deref()),
        Some("tls12.example.com")
    );
}

// ---------------------------------------------------------------------------
// 4. GREASE filter + legacy draft PQC 0x6399 detection
// ---------------------------------------------------------------------------

#[test]
fn test_grease_and_draft_pqc_0x6399() {
    for hi in 0u16..=15 {
        let g = (hi << 12) | 0x0A00 | (hi << 4) | 0x000A;
        assert!(is_grease(g), "0x{g:04X} must be detected as GREASE");
    }
    assert!(!is_grease(0x11EC));
    assert!(!is_grease(0x6399));
    assert!(!is_grease(0x0A1A)); // mismatched nibbles

    let info = lookup_named_group(0x6399).expect("0x6399 registered");
    assert_eq!(info.kind, NamedGroupKind::DraftPqc);
    assert_eq!(info.name, "X25519Kyber768Draft00");

    let analysis = analyze_pqc_downgrade(
        Some(TLS_VERSION_1_3),
        &[0x6399, 0x001D],
        &[0x6399],
        Some(0x6399),
    );
    assert!(analysis.draft_pqc);
    assert!(!analysis.pqc_downgrade);
}

// ---------------------------------------------------------------------------
// 5. Malformed / truncated / adversarial fuzzing verifying zero panics
// ---------------------------------------------------------------------------

#[test]
fn test_adversarial_and_truncated_inputs_zero_panics() {
    let ch_wire = wrap_tls_record(
        0x16,
        0x0301,
        &wrap_handshake_msg(
            0x01,
            &build_client_hello_body(
                "fuzz.example.com",
                &["h2"],
                &[0x1301],
                &[TLS_VERSION_1_3],
                &[0x11EC],
                &[(0x11EC, 1216)],
                true,
            ),
        ),
    );

    // Every possible truncation prefix must never panic
    for cut in 0..=ch_wire.len() {
        let mut r = TlsStreamReassembler::new();
        let _ = r.push(&ch_wire[..cut]);
    }

    // 0x17 Application Data triggers immediate fail-closed
    let mut r = TlsStreamReassembler::new();
    let appdata = wrap_tls_record(0x17, 0x0303, b"GET /secret HTTP/1.1\r\n");
    let evs = r.push(&appdata);
    assert!(evs.is_empty());
    assert!(r.is_closed());

    // Deterministic xorshift64 fuzzing across 500 malformed streams & DER blobs
    let mut seed: u64 = 0xDEAD_BEEF_CAFE_BABEu64;
    for case in 0..500u64 {
        let len = ((seed % 257) + 1) as usize;
        let mut buf = Vec::with_capacity(len);
        for _ in 0..len {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            buf.push((seed & 0xff) as u8);
        }

        // Prefix with TLS-like header on half the cases to penetrate deeper into handshake parsing
        if case % 2 == 0 && buf.len() >= 9 {
            buf[0] = 0x16;
            buf[1] = 0x03;
            buf[2] = 0x03;
            let rlen = (buf.len() - 5) as u16;
            buf[3] = (rlen >> 8) as u8;
            buf[4] = (rlen & 0xff) as u8;
            buf[5] = match case % 4 {
                0 => 0x01,
                1 => 0x02,
                2 => 0x0B,
                _ => 0x0C,
            };
        }

        let mut reasm = TlsStreamReassembler::new();
        let _ = reasm.push(&buf);
        let _ = parse_x509_der(&buf);
    }

    // Also test oversized handshake length (0xFFFFFF) doesn't OOM or panic
    let bogus = wrap_tls_record(0x16, 0x0303, &[0x01, 0xFF, 0xFF, 0xFF, 0x03, 0x03]);
    let mut reasm = TlsStreamReassembler::new();
    let evs: Vec<HandshakeEvent> = reasm.push(&bogus);
    assert!(evs.is_empty());
    assert!(reasm.is_closed());
}

// ---------------------------------------------------------------------------
// 6. SC-081v3 exact boundaries (200d / 100d / 47d), CA & VerifyStore exemption,
//    real rcgen DER parsing, and ML-DSA / SLH-DSA OID recognition
// ---------------------------------------------------------------------------

#[test]
fn test_sc081_exact_boundaries_and_exemptions() {
    let now = Utc.with_ymd_and_hms(2026, 6, 1, 0, 0, 0).unwrap();

    // 200-day milestone (issued 2026-04-01 >= 2026-03-15):
    // Inclusive seconds = (not_after - not_before) + 1
    let nb_2026 = Utc.with_ymd_and_hms(2026, 4, 1, 0, 0, 0).unwrap();
    let exact_200d = synthetic_cert(
        nb_2026,
        nb_2026 + Duration::seconds(SC081_LIMIT_200D_SECS - 1),
        false,
        "1.2.840.10045.4.3.2",
    );
    let res = evaluate_sc081(&exact_200d, CertSource::PeerD2i, 0, now);
    assert_eq!(res.inclusive_secs, Some(17_280_000));
    assert_eq!(res.validity_days_ceil, Some(200));
    assert_eq!(
        res.status,
        Sc081Status::FutureReadinessWarning {
            exceeds_limit_days: 100
        }
    );

    let over_200d = synthetic_cert(
        nb_2026,
        nb_2026 + Duration::seconds(SC081_LIMIT_200D_SECS), // inclusive = 17,280,001s
        false,
        "1.2.840.10045.4.3.2",
    );
    let res_over = evaluate_sc081(&over_200d, CertSource::PeerD2i, 0, now);
    assert_eq!(res_over.inclusive_secs, Some(17_280_001));
    assert_eq!(res_over.validity_days_ceil, Some(201));
    assert_eq!(
        res_over.status,
        Sc081Status::ActiveViolation {
            active_limit_days: 200
        }
    );

    // 100-day milestone (issued 2027-04-01 >= 2027-03-15):
    let nb_2027 = Utc.with_ymd_and_hms(2027, 4, 1, 0, 0, 0).unwrap();
    let now_2027 = Utc.with_ymd_and_hms(2027, 4, 15, 0, 0, 0).unwrap();
    let exact_100d = synthetic_cert(
        nb_2027,
        nb_2027 + Duration::seconds(SC081_LIMIT_100D_SECS - 1),
        false,
        "1.2.840.10045.4.3.2",
    );
    let res100 = evaluate_sc081(&exact_100d, CertSource::PeerD2i, 0, now_2027);
    assert_eq!(res100.validity_days_ceil, Some(100));
    assert_eq!(
        res100.status,
        Sc081Status::FutureReadinessWarning {
            exceeds_limit_days: 47
        }
    );

    let over_100d = synthetic_cert(
        nb_2027,
        nb_2027 + Duration::seconds(SC081_LIMIT_100D_SECS),
        false,
        "1.2.840.10045.4.3.2",
    );
    let res100_over = evaluate_sc081(&over_100d, CertSource::PeerD2i, 0, now_2027);
    assert_eq!(res100_over.validity_days_ceil, Some(101));
    assert_eq!(
        res100_over.status,
        Sc081Status::ActiveViolation {
            active_limit_days: 100
        }
    );

    // 47-day milestone (issued 2029-04-01 >= 2029-03-15):
    let nb_2029 = Utc.with_ymd_and_hms(2029, 4, 1, 0, 0, 0).unwrap();
    let now_2029 = Utc.with_ymd_and_hms(2029, 4, 10, 0, 0, 0).unwrap();
    let exact_47d = synthetic_cert(
        nb_2029,
        nb_2029 + Duration::seconds(SC081_LIMIT_47D_SECS - 1),
        false,
        "2.16.840.1.101.3.4.3.18", // ML-DSA-65
    );
    let res47 = evaluate_sc081(&exact_47d, CertSource::PeerD2i, 0, now_2029);
    assert_eq!(res47.inclusive_secs, Some(4_060_800));
    assert_eq!(res47.validity_days_ceil, Some(47));
    assert_eq!(res47.status, Sc081Status::Compliant47d);

    let over_47d = synthetic_cert(
        nb_2029,
        nb_2029 + Duration::seconds(SC081_LIMIT_47D_SECS),
        false,
        "2.16.840.1.101.3.4.3.18",
    );
    let res47_over = evaluate_sc081(&over_47d, CertSource::PeerD2i, 0, now_2029);
    assert_eq!(res47_over.inclusive_secs, Some(4_060_801));
    assert_eq!(res47_over.validity_days_ceil, Some(48));
    assert_eq!(
        res47_over.status,
        Sc081Status::ActiveViolation {
            active_limit_days: 47
        }
    );

    // CA exemption (`is_ca = true`) and VerifyStore exemption
    let ca_cert = synthetic_cert(
        nb_2029,
        nb_2029 + Duration::days(3650),
        true,
        "1.2.840.10045.4.3.2",
    );
    assert_eq!(
        evaluate_sc081(&ca_cert, CertSource::PeerD2i, 0, now_2029).status,
        Sc081Status::NotApplicableCa
    );
    assert_eq!(
        evaluate_sc081(&over_47d, CertSource::VerifyStore, 0, now_2029).status,
        Sc081Status::NotApplicableCa
    );

    // Invalid dates (`not_after < not_before`)
    let bad_dates = synthetic_cert(
        nb_2029,
        nb_2029 - Duration::seconds(10),
        false,
        "1.2.840.10045.4.3.2",
    );
    assert_eq!(
        evaluate_sc081(&bad_dates, CertSource::PeerD2i, 0, now_2029).status,
        Sc081Status::InvalidDates
    );
}

#[test]
fn test_rcgen_real_x509_der_and_mldsa_oids() {
    let der = generate_test_cert_der(
        "api.tls-xray.io",
        &["api.tls-xray.io", "*.edge.tls-xray.io"],
        &[IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10))],
        false,
    );
    let parsed = parse_x509_der(&der).expect("parse rcgen X.509 DER");
    assert_eq!(parsed.subject_cn.as_deref(), Some("api.tls-xray.io"));
    assert_eq!(parsed.sha256_fingerprint.len(), 64);
    assert!(!parsed.is_ca);
    assert!(parsed.matches_hostname("api.tls-xray.io"));
    assert!(parsed.matches_hostname("us.edge.tls-xray.io"));
    assert!(!parsed.matches_hostname("a.b.edge.tls-xray.io"));
    assert!(parsed.matches_hostname("192.0.2.10"));

    let ca_der = generate_test_cert_der("Root Test CA", &[], &[], true);
    let ca_parsed = parse_x509_der(&ca_der).expect("parse CA DER");
    assert!(ca_parsed.is_ca);

    // NIST FIPS 204 ML-DSA & FIPS 205 SLH-DSA OID recognition
    let mldsa44 = lookup_algorithm_oid("2.16.840.1.101.3.4.3.17").unwrap();
    assert_eq!(mldsa44.name, "ML-DSA-44");
    assert_eq!(mldsa44.nist_quantum_level, 2);
    assert!(mldsa44.is_pqc);

    let mldsa65 = lookup_algorithm_oid("2.16.840.1.101.3.4.3.18").unwrap();
    assert_eq!(mldsa65.name, "ML-DSA-65");
    assert_eq!(mldsa65.nist_quantum_level, 3);

    let mldsa87 = lookup_algorithm_oid("2.16.840.1.101.3.4.3.19").unwrap();
    assert_eq!(mldsa87.name, "ML-DSA-87");
    assert_eq!(mldsa87.nist_quantum_level, 5);

    for suffix in 20..=31 {
        let oid = format!("2.16.840.1.101.3.4.3.{suffix}");
        let meta = lookup_algorithm_oid(&oid).expect("SLH-DSA OID registered");
        assert!(meta.is_pqc);
        assert!(meta.name.starts_with("SLH-DSA-"));
    }
}

// ---------------------------------------------------------------------------
// 7. Memory BIO (`sock_cookie == 0`) correlator matching by (pid, ±500ms, SNI ↔ SAN)
// ---------------------------------------------------------------------------

#[test]
fn test_memory_bio_fallback_matching_by_pid_window_and_sni() {
    let mut corr = Correlator::new();
    let pid = 7777;
    let base_ts = 10_000_000_000u64;

    // Two concurrent TLS connections in the same process within 10ms
    let ch_alpha = wrap_tls_record(
        0x16,
        0x0301,
        &wrap_handshake_msg(
            0x01,
            &build_client_hello_body(
                "alpha.example.com",
                &["h2"],
                &[0x1302],
                &[TLS_VERSION_1_3],
                &[0x11EC],
                &[(0x11EC, 1216)],
                false,
            ),
        ),
    );
    let ch_beta = wrap_tls_record(
        0x16,
        0x0301,
        &wrap_handshake_msg(
            0x01,
            &build_client_hello_body(
                "api.beta.example.com",
                &["h2"],
                &[0x1302],
                &[TLS_VERSION_1_3],
                &[0x11EC],
                &[(0x11EC, 1216)],
                false,
            ),
        ),
    );

    corr.ingest(make_event(base_ts, 0xA001, pid, EventKind::TlsTx, ch_alpha));
    corr.ingest(make_event(
        base_ts + 10_000_000,
        0xA002,
        pid,
        EventKind::TlsTx,
        ch_beta,
    ));

    // Orphan Memory BIO X509Der (`sock_cookie == 0`) for `*.beta.example.com` within 100ms
    let beta_der = generate_test_cert_der("beta", &["*.beta.example.com"], &[], false);
    let mut orphan_ev = make_event(base_ts + 100_000_000, 0, pid, EventKind::X509Der, beta_der);
    orphan_ev.ssl_ptr = 0; // force pure (pid, ±500ms, SNI ↔ SAN) match
    corr.ingest(orphan_ev);

    // Another orphan outside ±500ms window (+2s) must NOT attach to alpha
    let alpha_der = generate_test_cert_der("alpha", &["alpha.example.com"], &[], false);
    let mut late_orphan = make_event(
        base_ts + 2_000_000_000,
        0,
        pid,
        EventKind::X509Der,
        alpha_der,
    );
    late_orphan.ssl_ptr = 0;
    corr.ingest(late_orphan);

    let obs = corr.observations();
    assert_eq!(obs.len(), 2);

    let alpha_obs = obs.iter().find(|o| o.sock_cookie == 0xA001).unwrap();
    let beta_obs = obs.iter().find(|o| o.sock_cookie == 0xA002).unwrap();

    assert!(
        alpha_obs.leaf_cert.is_none(),
        "late orphan outside ±500ms must not match alpha"
    );
    assert_eq!(
        beta_obs
            .leaf_cert
            .as_ref()
            .and_then(|c| c.subject_cn.as_deref()),
        Some("beta"),
        "Memory BIO cert must match beta connection via SNI ↔ SAN"
    );
}

// ---------------------------------------------------------------------------
// 8. CycloneDX 1.6 CBOM JSON structural + strict `additionalProperties: false` validation
// ---------------------------------------------------------------------------

#[test]
fn test_cyclonedx_16_cbom_strict_schema_and_quantum_levels() {
    let nb = Utc.with_ymd_and_hms(2029, 4, 1, 0, 0, 0).unwrap();
    let now = Utc.with_ymd_and_hms(2029, 4, 10, 0, 0, 0).unwrap();

    // Obs 1: QUANTUM-SAFE (TLS 1.3 + X25519MLKEM768 + AES-256-GCM + ML-DSA-65 + 45d SC-081 + verified)
    let cert_pqc = synthetic_cert(
        nb,
        nb + Duration::days(45),
        false,
        "2.16.840.1.101.3.4.3.18",
    );
    let sc_pqc = evaluate_sc081(&cert_pqc, CertSource::PeerD2i, 0, now);
    let mut obs_qs = TlsCryptoObservation {
        sock_cookie: 0x9001,
        transport: Transport::Tcp,
        pid: 1001,
        comm: "envoy".to_string(),
        cgroup_id: 99,
        container_id: None,
        pod_uid: None,
        src_ip: Some(IpAddr::V4(Ipv4Addr::new(10, 1, 0, 2))),
        src_port: 40000,
        dst_ip: Some(IpAddr::V4(Ipv4Addr::new(10, 1, 0, 9))),
        dst_port: 443,
        first_seen_ns: 1_000,
        last_seen_ns: 2_000,
        tls_version: Some(TLS_VERSION_1_3),
        sni: Some("pqc.example.com".to_string()),
        alpn: vec!["h2".to_string()],
        cipher_suite: Some(0x1302), // AES-256-GCM (L5)
        offered_groups: vec![0x11EC, 0x001D],
        key_share_groups: vec![0x11EC],
        offered_signature_algorithms: vec![],
        offered_pqc_signature_algorithms: vec![],
        negotiated_group: Some(0x11EC), // X25519MLKEM768 (L3)
        ech_offered: false,
        ech_config_id: None,
        hrr_triggered: false,
        hrr_requested_group: None,
        pqc_downgrade: false,
        draft_pqc: false,
        leaf_cert: Some(cert_pqc),
        cert_source: Some(CertSource::PeerD2i),
        chain_len: 1,
        cert_verify_ret: Some(1),
        sc081: Some(sc_pqc),
        risk_level: RiskLevel::QuantumSafe,
        risk_reasons: vec![],
    };
    let (lvl, reasons) = evaluate_risk(&obs_qs);
    obs_qs.risk_level = lvl;
    obs_qs.risk_reasons = reasons;
    assert_eq!(obs_qs.risk_level, RiskLevel::QuantumSafe);

    // Obs 2: HIGH (PQC-VULNERABLE) downgraded to X25519 + AES-128-GCM + ECDSA
    let cert_cls = synthetic_cert(nb, nb + Duration::days(30), false, "1.2.840.10045.4.3.2");
    let sc_cls = evaluate_sc081(&cert_cls, CertSource::PeerD2i, 0, now);
    let mut obs_high = obs_qs.clone();
    obs_high.sock_cookie = 0x9002;
    obs_high.sni = Some("classic.example.com".to_string());
    obs_high.cipher_suite = Some(0x1301); // AES-128-GCM (L1)
    obs_high.negotiated_group = Some(0x001D); // X25519 (L0)
    obs_high.pqc_downgrade = true;
    obs_high.leaf_cert = Some(cert_cls);
    obs_high.sc081 = Some(sc_cls);
    obs_high.recompute_risk();
    assert_eq!(obs_high.risk_level, RiskLevel::HighPqcVulnerable);

    // Obs 3: SecP384r1MLKEM1024 (L5) + ML-DSA-87 (L5)
    let mut cert_l5 = synthetic_cert(
        nb,
        nb + Duration::days(30),
        false,
        "2.16.840.1.101.3.4.3.19",
    );
    cert_l5.sha256_fingerprint =
        "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_string();
    let sc_l5 = evaluate_sc081(&cert_l5, CertSource::PeerD2i, 0, now);
    let mut obs_l5 = obs_qs.clone();
    obs_l5.sock_cookie = 0x9003;
    obs_l5.sni = Some("l5.example.com".to_string());
    obs_l5.negotiated_group = Some(0x11ED); // SecP384r1MLKEM1024 (L5)
    obs_l5.leaf_cert = Some(cert_l5);
    obs_l5.sc081 = Some(sc_l5);
    obs_l5.recompute_risk();
    assert_eq!(obs_l5.risk_level, RiskLevel::QuantumSafe);

    let observations = vec![obs_qs, obs_high, obs_l5];
    let doc = build_cbom(&observations);
    let json_str = export_cbom_json(&observations).expect("export CBOM JSON");
    let root: Value = serde_json::from_str(&json_str).expect("valid JSON");

    // Top-level CycloneDX 1.6 checks
    assert_eq!(root["bomFormat"], "CycloneDX");
    assert_eq!(root["specVersion"], "1.6");
    assert!(root["serialNumber"]
        .as_str()
        .unwrap()
        .starts_with("urn:uuid:"));
    assert_eq!(root["version"], 1);
    assert!(root["metadata"]["timestamp"].is_string());

    // Official OWASP CycloneDX 1.6 full schema validation (bom-1.6 + spdx + jsf-0.82, offline)
    validate_official_cyclonedx_16_cbom(&root);

    // Verify exact NIST quantum security levels & deduplication
    let components = root["components"].as_array().unwrap();
    let mut seen_refs = HashSet::new();
    let mut alg_levels = std::collections::HashMap::new();

    for comp in components {
        let bref = comp["bom-ref"].as_str().unwrap().to_string();
        assert!(seen_refs.insert(bref.clone()), "duplicate bom-ref: {bref}");

        let cp = &comp["cryptoProperties"];
        if cp["assetType"] == "algorithm" {
            let name = comp["name"].as_str().unwrap().to_string();
            let q = cp["algorithmProperties"]["nistQuantumSecurityLevel"]
                .as_u64()
                .unwrap();
            alg_levels.insert(name, q);
        } else if cp["assetType"] == "protocol" {
            let prop_names: HashSet<&str> = comp["properties"]
                .as_array()
                .unwrap()
                .iter()
                .map(|p| p["name"].as_str().unwrap())
                .collect();
            for required in [
                "tls-xray:transport",
                "tls-xray:risk_level",
                "tls-xray:sc081_status",
                "tls-xray:sc081_validity_days",
                "tls-xray:pqc_downgrade",
                "tls-xray:hrr_triggered",
                "tls-xray:pid",
                "tls-xray:comm",
                "tls-xray:cgroup_id",
                "tls-xray:sni",
                "tls-xray:endpoint",
            ] {
                assert!(
                    prop_names.contains(required),
                    "protocol component missing property {required}"
                );
            }
        }
    }

    assert_eq!(alg_levels.get("X25519"), Some(&0));
    assert_eq!(alg_levels.get("ECDSA-SHA256"), Some(&0));
    assert_eq!(alg_levels.get("AES-128-GCM"), Some(&1));
    assert_eq!(alg_levels.get("X25519MLKEM768"), Some(&3));
    assert_eq!(alg_levels.get("ML-DSA-65"), Some(&3));
    assert_eq!(alg_levels.get("AES-256-GCM"), Some(&5));
    assert_eq!(alg_levels.get("SHA-384"), Some(&4));
    assert_eq!(alg_levels.get("SecP384r1MLKEM1024"), Some(&5));
    assert_eq!(alg_levels.get("ML-DSA-87"), Some(&5));

    // Verify every dependency ref & dependsOn target exists in components
    for dep in &doc.dependencies {
        assert!(
            seen_refs.contains(&dep.dep_ref),
            "dangling dep ref {}",
            dep.dep_ref
        );
        for target in &dep.depends_on {
            assert!(
                seen_refs.contains(target),
                "dangling dependsOn target {target} from {}",
                dep.dep_ref
            );
        }
    }
}

// ---------------------------------------------------------------------------
// 9. Critical risk triggers, pure ML-KEM + ML-DSA-44 levels, & bounded eviction
// ---------------------------------------------------------------------------

#[test]
fn test_critical_risk_rules_and_bounded_correlator_eviction() {
    let nb = Utc.with_ymd_and_hms(2026, 4, 1, 0, 0, 0).unwrap();
    let now = Utc.with_ymd_and_hms(2026, 4, 15, 0, 0, 0).unwrap();
    let expired_now = Utc.with_ymd_and_hms(2026, 6, 1, 0, 0, 0).unwrap();

    // Verify failed X509_verify_cert (ret == 0) => Critical
    let cert_ok = synthetic_cert(
        nb,
        nb + Duration::days(30),
        false,
        "2.16.840.1.101.3.4.3.17",
    ); // ML-DSA-44
    let sc_ok = evaluate_sc081(&cert_ok, CertSource::PeerD2i, 0, now);
    let mut obs = TlsCryptoObservation {
        sock_cookie: 0xC001,
        transport: Transport::Tcp,
        pid: 42,
        comm: "svc".to_string(),
        cgroup_id: 1,
        container_id: None,
        pod_uid: None,
        src_ip: None,
        src_port: 12345,
        dst_ip: Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))),
        dst_port: 443,
        first_seen_ns: 1,
        last_seen_ns: 2,
        tls_version: Some(TLS_VERSION_1_3),
        sni: Some("crit.example.com".to_string()),
        alpn: vec![],
        cipher_suite: Some(0x1302),
        offered_groups: vec![0x0201],
        key_share_groups: vec![0x0201],
        offered_signature_algorithms: vec![],
        offered_pqc_signature_algorithms: vec![],
        negotiated_group: Some(0x0201), // Pure ML-KEM-768
        ech_offered: false,
        ech_config_id: None,
        hrr_triggered: false,
        hrr_requested_group: None,
        pqc_downgrade: false,
        draft_pqc: false,
        leaf_cert: Some(cert_ok.clone()),
        cert_source: Some(CertSource::PeerD2i),
        chain_len: 1,
        cert_verify_ret: Some(0), // FAILED verify!
        sc081: Some(sc_ok),
        risk_level: RiskLevel::QuantumSafe,
        risk_reasons: vec![],
    };
    obs.recompute_risk();
    assert_eq!(obs.risk_level, RiskLevel::Critical);

    // Fix verify_ret = 1 -> QuantumSafe with Pure ML-KEM-768 + ML-DSA-44
    obs.cert_verify_ret = Some(1);
    obs.recompute_risk();
    assert_eq!(obs.risk_level, RiskLevel::QuantumSafe);

    // Expired cert => Critical
    let mut obs_expired = obs.clone();
    obs_expired.sc081 = Some(evaluate_sc081(
        &cert_ok,
        CertSource::PeerD2i,
        0,
        expired_now,
    ));
    obs_expired.recompute_risk();
    assert_eq!(obs_expired.risk_level, RiskLevel::Critical);

    // Export CBOM and verify ML-DSA-44 has nistQuantumSecurityLevel == 2 and ML-KEM-768 == 3
    let cbom = build_cbom(&[obs.clone()]);
    let mldsa44_comp = cbom
        .components
        .iter()
        .find(|c| c.name == "ML-DSA-44")
        .expect("ML-DSA-44 component");
    assert_eq!(
        mldsa44_comp
            .crypto_properties
            .algorithm_properties
            .as_ref()
            .unwrap()
            .nist_quantum_security_level,
        Some(2)
    );
    let mlkem768_comp = cbom
        .components
        .iter()
        .find(|c| c.name == "ML-KEM-768")
        .expect("ML-KEM-768 component");
    assert_eq!(
        mlkem768_comp
            .crypto_properties
            .algorithm_properties
            .as_ref()
            .unwrap()
            .nist_quantum_security_level,
        Some(3)
    );

    // TLS 1.1 => Critical
    let mut obs_11 = obs.clone();
    obs_11.tls_version = Some(0x0302);
    obs_11.recompute_risk();
    assert_eq!(obs_11.risk_level, RiskLevel::Critical);

    // SHA-1 weak signature => Critical
    let cert_sha1 = synthetic_cert(nb, nb + Duration::days(30), false, "1.2.840.113549.1.1.5");
    let mut obs_sha1 = obs.clone();
    obs_sha1.leaf_cert = Some(cert_sha1);
    obs_sha1.recompute_risk();
    assert_eq!(obs_sha1.risk_level, RiskLevel::Critical);

    // Bounded Correlator eviction & out-of-order orphan Memory BIO arrival
    let mut bounded = Correlator::with_limits(2, 2);
    let ch = wrap_tls_record(
        0x16,
        0x0301,
        &wrap_handshake_msg(
            0x01,
            &build_client_hello_body(
                "ooo.example.com",
                &[],
                &[0x1302],
                &[TLS_VERSION_1_3],
                &[0x11EC],
                &[(0x11EC, 1216)],
                false,
            ),
        ),
    );
    let ooo_der = generate_test_cert_der("ooo.example.com", &["ooo.example.com"], &[], false);
    // Orphan arrives BEFORE Layer-1 TlsTx by 50ms
    let mut orphan = make_event(1_000_000_000, 0, 555, EventKind::X509Der, ooo_der);
    orphan.ssl_ptr = 0;
    bounded.ingest(orphan);
    bounded.ingest(make_event(
        1_050_000_000,
        0xE001,
        555,
        EventKind::TlsTx,
        ch.clone(),
    ));
    let after_first = bounded.observations();
    assert_eq!(after_first.len(), 1);
    assert_eq!(
        after_first[0]
            .leaf_cert
            .as_ref()
            .and_then(|c| c.subject_cn.as_deref()),
        Some("ooo.example.com"),
        "out-of-order Memory BIO orphan must attach once Layer-1 TlsTx arrives"
    );
    bounded.ingest(make_event(
        1_060_000_000,
        0xE002,
        556,
        EventKind::TlsTx,
        ch.clone(),
    ));
    bounded.ingest(make_event(1_070_000_000, 0xE003, 557, EventKind::TlsTx, ch));
    assert_eq!(
        bounded.active_count(),
        2,
        "must enforce max_connections cap"
    );
}

// ---------------------------------------------------------------------------
// 10. Regression tests for architect-reviewer P1/P2/P3 audit findings
// ---------------------------------------------------------------------------

#[test]
fn test_verify_ret_negative_is_critical_and_local_i2d_server_is_quantum_safe() {
    let nb = Utc.with_ymd_and_hms(2029, 4, 1, 0, 0, 0).unwrap();
    let now = Utc.with_ymd_and_hms(2029, 4, 10, 0, 0, 0).unwrap();
    let cert_pqc = synthetic_cert(
        nb,
        nb + Duration::days(30),
        false,
        "2.16.840.1.101.3.4.3.18",
    );
    let sc_local = evaluate_sc081(&cert_pqc, CertSource::LocalI2d, 0, now);

    // Non-mTLS local server serving ML-DSA-65 + SecP256r1MLKEM768 + 30d SC-081 + cert_verify_ret=None
    let mut obs_server = TlsCryptoObservation {
        sock_cookie: 0xD001,
        transport: Transport::Tcp,
        pid: 8001,
        comm: "nginx".to_string(),
        cgroup_id: 77,
        container_id: None,
        pod_uid: None,
        src_ip: Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 10))),
        src_port: 443,
        dst_ip: Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 20))),
        dst_port: 52000,
        first_seen_ns: 1_000,
        last_seen_ns: 2_000,
        tls_version: Some(TLS_VERSION_1_3),
        sni: Some("pqc.example.com".to_string()),
        alpn: vec!["h2".to_string()],
        cipher_suite: Some(0x1302),
        offered_groups: vec![0x11EB, 0x001D],
        key_share_groups: vec![0x11EB],
        offered_signature_algorithms: vec![],
        offered_pqc_signature_algorithms: vec![],
        negotiated_group: Some(0x11EB), // SecP256r1MLKEM768
        ech_offered: false,
        ech_config_id: None,
        hrr_triggered: false,
        hrr_requested_group: None,
        pqc_downgrade: false,
        draft_pqc: false,
        leaf_cert: Some(cert_pqc.clone()),
        cert_source: Some(CertSource::LocalI2d),
        chain_len: 1,
        cert_verify_ret: None,
        sc081: Some(sc_local),
        risk_level: RiskLevel::HighPqcVulnerable,
        risk_reasons: vec![],
    };
    obs_server.recompute_risk();
    assert_eq!(
        obs_server.risk_level,
        RiskLevel::QuantumSafe,
        "non-mTLS LocalI2d server with ML-DSA-65 + PQC KEX + SC-081 47d must classify as QUANTUM-SAFE"
    );

    // PeerD2i without observed X509_verify_cert still stays MediumHybridPartial
    let mut obs_peer_unverified = obs_server.clone();
    obs_peer_unverified.cert_source = Some(CertSource::PeerD2i);
    obs_peer_unverified.cert_verify_ret = None;
    obs_peer_unverified.recompute_risk();
    assert_eq!(
        obs_peer_unverified.risk_level,
        RiskLevel::MediumHybridPartial
    );

    // OpenSSL X509_verify_cert < 0 (e.g. -1 or -2) must classify as Critical for both PeerD2i and LocalI2d
    for neg_ret in [-1, -2, i32::MIN] {
        let mut obs_neg = obs_peer_unverified.clone();
        obs_neg.cert_verify_ret = Some(neg_ret);
        obs_neg.recompute_risk();
        assert_eq!(
            obs_neg.risk_level,
            RiskLevel::Critical,
            "cert_verify_ret={neg_ret} must classify as Critical"
        );

        let mut obs_local_neg = obs_server.clone();
        obs_local_neg.cert_verify_ret = Some(neg_ret);
        obs_local_neg.recompute_risk();
        assert_eq!(
            obs_local_neg.risk_level,
            RiskLevel::Critical,
            "LocalI2d with cert_verify_ret={neg_ret} must still classify as Critical"
        );
    }
}

#[test]
fn test_memory_bio_rejects_sni_mismatch_on_same_pid() {
    let mut corr = Correlator::new();
    let pid = 8888;
    let base_ts = 20_000_000_000u64;

    // Only `beta.example.com` is currently active on this PID
    let ch_beta = wrap_tls_record(
        0x16,
        0x0301,
        &wrap_handshake_msg(
            0x01,
            &build_client_hello_body(
                "beta.example.com",
                &["h2"],
                &[0x1302],
                &[TLS_VERSION_1_3],
                &[0x11EC],
                &[(0x11EC, 1216)],
                false,
            ),
        ),
    );
    let mut tx_beta = make_event(base_ts, 0xB001, pid, EventKind::TlsTx, ch_beta);
    tx_beta.ssl_ptr = 0;
    corr.ingest(tx_beta);

    // Orphan leaf cert for `alpha.example.com` arrives 20ms later on the same PID (ssl_ptr=0)
    let alpha_der = generate_test_cert_der("alpha.example.com", &["alpha.example.com"], &[], false);
    let mut orphan_alpha = make_event(base_ts + 20_000_000, 0, pid, EventKind::X509Der, alpha_der);
    orphan_alpha.ssl_ptr = 0;
    corr.ingest(orphan_alpha);

    // Verify `alpha.example.com` was NOT misattributed to `beta.example.com`
    let obs_before = corr.observations();
    assert_eq!(obs_before.len(), 1);
    assert_eq!(obs_before[0].sni.as_deref(), Some("beta.example.com"));
    assert!(
        obs_before[0].leaf_cert.is_none(),
        "alpha.example.com cert must NOT be misattributed to beta.example.com on same PID"
    );

    // Once `alpha.example.com` Layer-1 ClientHello arrives within window, the buffered orphan attaches to it!
    let ch_alpha = wrap_tls_record(
        0x16,
        0x0301,
        &wrap_handshake_msg(
            0x01,
            &build_client_hello_body(
                "alpha.example.com",
                &["h2"],
                &[0x1302],
                &[TLS_VERSION_1_3],
                &[0x11EC],
                &[(0x11EC, 1216)],
                false,
            ),
        ),
    );
    let mut tx_alpha = make_event(
        base_ts + 40_000_000,
        0xB002,
        pid,
        EventKind::TlsTx,
        ch_alpha,
    );
    tx_alpha.ssl_ptr = 0;
    corr.ingest(tx_alpha);

    let obs_after = corr.observations();
    assert_eq!(obs_after.len(), 2);
    let beta_obs = obs_after.iter().find(|o| o.sock_cookie == 0xB001).unwrap();
    let alpha_obs = obs_after.iter().find(|o| o.sock_cookie == 0xB002).unwrap();
    assert!(beta_obs.leaf_cert.is_none());
    assert_eq!(
        alpha_obs
            .leaf_cert
            .as_ref()
            .and_then(|c| c.subject_cn.as_deref()),
        Some("alpha.example.com")
    );
}

#[test]
fn test_verify_store_certs_ignored_and_mtls_chain_len_not_double_counted() {
    // Limit max_certs_per_conn to 2 so VerifyStore CAs would fill slots if not ignored
    let mut corr = Correlator::with_limits(16, 2);
    let cookie = 0xF001;
    let base_ts = 30_000_000_000u64;

    // Flood 5 distinct VerifyStore CA certs on this socket BEFORE the real leaf cert
    for i in 0..5u8 {
        let ca_der = generate_test_cert_der(&format!("Trust Store CA {i}"), &[], &[], true);
        let mut ev = make_event(
            base_ts + (i as u64) * 1_000,
            cookie,
            9001,
            EventKind::X509Der,
            ca_der,
        );
        ev.cert_source = CertSource::VerifyStore;
        ev.cert_index = i;
        corr.ingest(ev);
    }

    // VerifyStore-only traffic must not even create phantom observations
    assert!(corr.observations().is_empty());

    // Now ingest the real PeerD2i leaf cert — must NOT be blocked by the 5 VerifyStore certs!
    let leaf_der = generate_test_cert_der(
        "real-leaf.example.com",
        &["real-leaf.example.com"],
        &[],
        false,
    );
    let mut leaf_ev = make_event(base_ts + 10_000, cookie, 9001, EventKind::X509Der, leaf_der);
    leaf_ev.cert_source = CertSource::PeerD2i;
    leaf_ev.cert_index = 0;
    corr.ingest(leaf_ev);

    let obs = corr.observations();
    assert_eq!(obs.len(), 1);
    assert_eq!(obs[0].chain_len, 1);
    assert_eq!(obs[0].cert_source, Some(CertSource::PeerD2i));
    assert_eq!(
        obs[0]
            .leaf_cert
            .as_ref()
            .and_then(|c| c.subject_cn.as_deref()),
        Some("real-leaf.example.com")
    );

    // Test mTLS chain_len separation (2 LocalI2d + 2 PeerD2i on same connection -> chain_len == 2, not 4)
    let mut mtls_corr = Correlator::new();
    let mtls_cookie = 0xF002;
    for (idx, (cn, is_ca, src)) in [
        ("server-leaf.internal", false, CertSource::LocalI2d),
        ("server-int-ca.internal", true, CertSource::LocalI2d),
        ("client-leaf.internal", false, CertSource::PeerD2i),
        ("client-int-ca.internal", true, CertSource::PeerD2i),
    ]
    .into_iter()
    .enumerate()
    {
        let der = generate_test_cert_der(cn, &[cn], &[], is_ca);
        let mut ev = make_event(
            base_ts + (idx as u64) * 1_000,
            mtls_cookie,
            9002,
            EventKind::X509Der,
            der,
        );
        ev.cert_source = src;
        ev.cert_index = (idx % 2) as u8;
        mtls_corr.ingest(ev);
    }
    let mtls_obs = mtls_corr.observations();
    assert_eq!(mtls_obs.len(), 1);
    assert_eq!(
        mtls_obs[0].chain_len, 2,
        "mTLS must not double-count PeerD2i + LocalI2d chains"
    );
    assert_eq!(mtls_obs[0].cert_source, Some(CertSource::PeerD2i));
    assert_eq!(
        mtls_obs[0]
            .leaf_cert
            .as_ref()
            .and_then(|c| c.subject_cn.as_deref()),
        Some("client-leaf.internal")
    );
}

#[test]
fn test_cbom_cbc_block_cipher_and_san_only_cert_strict_schema() {
    let nb = Utc.with_ymd_and_hms(2026, 4, 1, 0, 0, 0).unwrap();
    let now = Utc.with_ymd_and_hms(2026, 4, 10, 0, 0, 0).unwrap();

    // RFC 5280 SAN-only certificate: empty subject_dn and subject_cn = None
    let mut san_only_cert =
        synthetic_cert(nb, nb + Duration::days(30), false, "1.2.840.10045.4.3.2");
    san_only_cert.subject_cn = None;
    san_only_cert.subject_dn = String::new();
    san_only_cert.san_dns = vec!["san-only.example.com".to_string()];
    san_only_cert.sha256_fingerprint =
        "1111111111112222222222223333333333334444444444445555555555556666".to_string();

    // Extreme fallback certificate: empty CN, empty DN, empty SANs -> cert:<12 hex>
    let mut empty_id_cert = san_only_cert.clone();
    empty_id_cert.san_dns = vec![];
    empty_id_cert.sha256_fingerprint =
        "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789".to_string();

    let sc1 = evaluate_sc081(&san_only_cert, CertSource::PeerD2i, 0, now);
    let sc2 = evaluate_sc081(&empty_id_cert, CertSource::PeerD2i, 0, now);

    // Obs 1: TLS 1.2 CBC suite (0xC027 TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256) + SAN-only cert
    let mut obs_cbc = TlsCryptoObservation {
        sock_cookie: 0xC101,
        transport: Transport::Tcp,
        pid: 4001,
        comm: "legacy-app".to_string(),
        cgroup_id: 10,
        container_id: None,
        pod_uid: None,
        src_ip: Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))),
        src_port: 41000,
        dst_ip: Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))),
        dst_port: 443,
        first_seen_ns: 1_000,
        last_seen_ns: 2_000,
        tls_version: Some(TLS_VERSION_1_2),
        sni: Some("san-only.example.com".to_string()),
        alpn: vec![],
        cipher_suite: Some(0xC027), // AES-128-CBC (mode = "cbc")
        offered_groups: vec![0x0017],
        key_share_groups: vec![],
        offered_signature_algorithms: vec![],
        offered_pqc_signature_algorithms: vec![],
        negotiated_group: Some(0x0017),
        ech_offered: false,
        ech_config_id: None,
        hrr_triggered: false,
        hrr_requested_group: None,
        pqc_downgrade: false,
        draft_pqc: false,
        leaf_cert: Some(san_only_cert),
        cert_source: Some(CertSource::PeerD2i),
        chain_len: 1,
        cert_verify_ret: Some(1),
        sc081: Some(sc1),
        risk_level: RiskLevel::HighPqcVulnerable,
        risk_reasons: vec![],
    };
    obs_cbc.recompute_risk();

    // Obs 2: TLS 1.3 AEAD suite (0x1302 AES-256-GCM) + empty-CN/DN/SAN cert
    let mut obs_aead = obs_cbc.clone();
    obs_aead.sock_cookie = 0xC102;
    obs_aead.tls_version = Some(TLS_VERSION_1_3);
    obs_aead.cipher_suite = Some(0x1302);
    obs_aead.negotiated_group = Some(0x11EC);
    obs_aead.leaf_cert = Some(empty_id_cert);
    obs_aead.sc081 = Some(sc2);
    obs_aead.recompute_risk();

    let json_str = export_cbom_json(&[obs_cbc, obs_aead]).expect("export CBOM");
    let root: Value = serde_json::from_str(&json_str).expect("valid JSON");

    // Official OWASP CycloneDX 1.6 full schema validation
    validate_official_cyclonedx_16_cbom(&root);

    let components = root["components"].as_array().unwrap();
    let cbc_comp = components
        .iter()
        .find(|c| c["name"] == "AES-128-CBC")
        .expect("AES-128-CBC algorithm component");
    assert_eq!(cbc_comp["bom-ref"], "alg:cipher:aes-128-cbc");
    assert_eq!(
        cbc_comp["cryptoProperties"]["algorithmProperties"]["primitive"],
        "block-cipher"
    );
    assert_eq!(
        cbc_comp["cryptoProperties"]["algorithmProperties"]["mode"],
        "cbc"
    );

    let aead_comp = components
        .iter()
        .find(|c| c["name"] == "AES-256-GCM")
        .expect("AES-256-GCM algorithm component");
    assert_eq!(aead_comp["bom-ref"], "alg:aead:aes-256-gcm");
    assert_eq!(
        aead_comp["cryptoProperties"]["algorithmProperties"]["primitive"],
        "ae"
    );

    let san_cert_comp = components
        .iter()
        .find(|c| {
            c["bom-ref"]
                == "cert:sha256:1111111111112222222222223333333333334444444444445555555555556666"
        })
        .expect("SAN-only cert component");
    assert_eq!(san_cert_comp["name"], "san-only.example.com");

    let fallback_cert_comp = components
        .iter()
        .find(|c| {
            c["bom-ref"]
                == "cert:sha256:abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"
        })
        .expect("fingerprint fallback cert component");
    assert_eq!(fallback_cert_comp["name"], "cert:abcdef012345");
}

// Minimal DER TLV helpers to construct syntactically valid X.509 v3 DER with arbitrary EC curves
fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + content.len());
    out.push(tag);
    if content.len() < 128 {
        out.push(content.len() as u8);
    } else if content.len() < 256 {
        out.push(0x81);
        out.push(content.len() as u8);
    } else {
        out.push(0x82);
        out.push(((content.len() >> 8) & 0xff) as u8);
        out.push((content.len() & 0xff) as u8);
    }
    out.extend_from_slice(content);
    out
}

fn build_minimal_ecdsa_x509_der(curve_oid_bytes: &[u8], ec_point: &[u8]) -> Vec<u8> {
    // version [0] EXPLICIT INTEGER 2 (v3)
    let version = der_tlv(0xA0, &der_tlv(0x02, &[0x02]));
    // serialNumber INTEGER 1
    let serial = der_tlv(0x02, &[0x01]);
    // signature AlgorithmIdentifier: ecdsa-with-SHA512 (1.2.840.10045.4.3.4)
    let sig_oid = der_tlv(0x06, &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x04]);
    let sig_alg = der_tlv(0x30, &sig_oid);
    // issuer & subject: CN=ecdsa-test
    let cn_oid = der_tlv(0x06, &[0x55, 0x04, 0x03]);
    let cn_val = der_tlv(0x0C, b"ecdsa-test");
    let atv = der_tlv(0x30, &[cn_oid, cn_val].concat());
    let rdn = der_tlv(0x31, &atv);
    let name = der_tlv(0x30, &rdn);
    // validity: UTCTime 260401000000Z .. 260501000000Z
    let nb = der_tlv(0x17, b"260401000000Z");
    let na = der_tlv(0x17, b"260501000000Z");
    let validity = der_tlv(0x30, &[nb, na].concat());
    // SubjectPublicKeyInfo: id-ecPublicKey (1.2.840.10045.2.1) + curve OID + BIT STRING
    let ec_pub_oid = der_tlv(0x06, &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01]);
    let curve_oid = der_tlv(0x06, curve_oid_bytes);
    let spki_alg = der_tlv(0x30, &[ec_pub_oid, curve_oid].concat());
    let mut bitstr_content = Vec::with_capacity(1 + ec_point.len());
    bitstr_content.push(0x00); // 0 unused bits
    bitstr_content.extend_from_slice(ec_point);
    let spki_key = der_tlv(0x03, &bitstr_content);
    let spki = der_tlv(0x30, &[spki_alg, spki_key].concat());

    let tbs = der_tlv(
        0x30,
        &[
            version,
            serial,
            sig_alg.clone(),
            name.clone(),
            validity,
            name,
            spki,
        ]
        .concat(),
    );
    let sig_val = der_tlv(
        0x03,
        &[0x00, 0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01],
    );
    der_tlv(0x30, &[tbs, sig_alg, sig_val].concat())
}

#[test]
fn test_ecdsa_p521_and_compressed_point_exact_curve_bits() {
    // secp521r1 OID 1.3.132.0.35 -> DER content [0x2B, 0x81, 0x04, 0x00, 0x23]
    // Uncompressed P-521 point = 0x04 || X(66 bytes) || Y(66 bytes) = 133 bytes (66*8=528 padded bits!)
    let mut p521_uncompressed = Vec::with_capacity(133);
    p521_uncompressed.push(0x04);
    p521_uncompressed.extend(std::iter::repeat_n(0x01u8, 132));
    let p521_der =
        build_minimal_ecdsa_x509_der(&[0x2B, 0x81, 0x04, 0x00, 0x23], &p521_uncompressed);
    let parsed_p521 = parse_x509_der(&p521_der).expect("parse P-521 DER");
    assert_eq!(parsed_p521.pubkey_alg_name, "ECDSA-P-521");
    assert_eq!(
        parsed_p521.pubkey_bits,
        Some(521),
        "P-521 must report exact 521 bits, not 528 padded bytes"
    );

    // secp256r1 OID 1.2.840.10045.3.1.7 -> DER content [0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07]
    // Compressed P-256 point = 0x02 || X(32 bytes) = 33 bytes
    let mut p256_compressed = Vec::with_capacity(33);
    p256_compressed.push(0x02);
    p256_compressed.extend(std::iter::repeat_n(0x05u8, 32));
    let p256_der = build_minimal_ecdsa_x509_der(
        &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07],
        &p256_compressed,
    );
    let parsed_p256 = parse_x509_der(&p256_der).expect("parse compressed P-256 DER");
    assert_eq!(parsed_p256.pubkey_alg_name, "ECDSA-P-256");
    assert_eq!(
        parsed_p256.pubkey_bits,
        Some(256),
        "compressed P-256 point must still report exact 256 bits"
    );
}

#[test]
fn test_tls12_dhe_guard_mldsa87_der_limit_and_fail_closed_memory_release() {
    // 1. TLS 1.2 DHE 6144-bit dh_p (length 768 = 0x0300, MSB of prime >= 0x80) must NOT false-match ECDHE!
    let mut dhe_6144_ske = vec![0x03, 0x00, 0xFF, 0x04];
    dhe_6144_ske.extend(std::iter::repeat_n(0xAAu8, 64));
    assert_eq!(
        parse_tls12_server_key_exchange(&dhe_6144_ske),
        Err(TlsParseError::UnsupportedKeyExchange),
        "unknown curve_id 0x00FF in 6144-bit DHE ServerKeyExchange must be rejected"
    );

    // Valid ECDHE secp256r1 (0x0017) still parses cleanly
    let mut valid_ecdhe = vec![0x03, 0x00, 0x17, 65];
    valid_ecdhe.extend(std::iter::repeat_n(0x04u8, 65));
    assert_eq!(parse_tls12_server_key_exchange(&valid_ecdhe), Ok(0x0017));

    // 2. MAX_CERT_DER_LEN bumped to 16_384 for ML-DSA-87 DER certificates
    assert_eq!(MAX_CERT_DER_LEN, 16_384);
    let mut large_der = vec![0x30u8; 12_000];
    large_der[1] = 0x82;
    let cert_len = large_der.len();
    let list_len = 3 + cert_len;
    let mut cert_msg = Vec::with_capacity(6 + cert_len);
    cert_msg.extend_from_slice(&[
        ((list_len >> 16) & 0xff) as u8,
        ((list_len >> 8) & 0xff) as u8,
        (list_len & 0xff) as u8,
    ]);
    cert_msg.extend_from_slice(&[
        ((cert_len >> 16) & 0xff) as u8,
        ((cert_len >> 8) & 0xff) as u8,
        (cert_len & 0xff) as u8,
    ]);
    cert_msg.extend_from_slice(&large_der);
    let parsed_certs = parse_tls12_certificate(&cert_msg).expect("12 KiB ML-DSA-87 cert accepted");
    assert_eq!(parsed_certs.len(), 1);
    assert_eq!(parsed_certs[0].len(), 12_000);

    // 3. Reassembler releases hs_buf heap capacity immediately on 0x17 Application Data fail-closed
    let mut reasm = TlsStreamReassembler::new();
    // Push a partial 2 KiB handshake fragment so hs_buf allocates heap memory
    let mut partial_hs = vec![0x01, 0x00, 0x10, 0x00]; // ClientHello declaring 4096B body
    partial_hs.extend(std::iter::repeat_n(0x11u8, 2048));
    let rec1 = wrap_tls_record(0x16, 0x0303, &partial_hs);
    let _ = reasm.push(&rec1);
    assert!(
        reasm.hs_buf_capacity() >= 2048,
        "partial handshake must have allocated hs_buf capacity"
    );

    // Now push 0x17 Application Data -> must fail closed and drop hs_buf capacity to 0
    let app_rec = wrap_tls_record(0x17, 0x0303, b"encrypted-app-data");
    let _ = reasm.push(&app_rec);
    assert!(reasm.is_closed());
    assert_eq!(
        reasm.hs_buf_capacity(),
        0,
        "0x17 fail-closed must release hs_buf heap capacity immediately"
    );
}

#[test]
fn test_correlator_batch_eviction_under_burst() {
    let mut corr = Correlator::with_limits(100, 4);
    let ch = wrap_tls_record(
        0x16,
        0x0301,
        &wrap_handshake_msg(
            0x01,
            &build_client_hello_body(
                "burst.example.com",
                &["h2"],
                &[0x1302],
                &[TLS_VERSION_1_3],
                &[0x11EC],
                &[(0x11EC, 1216)],
                false,
            ),
        ),
    );

    // Fill to exact capacity (100 connections with strictly increasing timestamps)
    for i in 1u64..=100 {
        corr.ingest(make_event(i * 1_000, i, 5000, EventKind::TlsTx, ch.clone()));
    }
    assert_eq!(corr.active_count(), 100);

    // Inserting connection #101 triggers batch eviction of oldest 5% (5 entries: cookies 1..=5) -> 95 + 1 = 96
    corr.ingest(make_event(101_000, 101, 5000, EventKind::TlsTx, ch.clone()));
    assert_eq!(
        corr.active_count(),
        96,
        "batch eviction must remove oldest 5% (5 entries) on overflow"
    );

    let remaining_cookies: HashSet<u64> = corr
        .observations()
        .into_iter()
        .map(|o| o.sock_cookie)
        .collect();
    for evicted in 1u64..=5 {
        assert!(
            !remaining_cookies.contains(&evicted),
            "oldest cookie {evicted} must have been batch-evicted"
        );
    }
    for kept in 6u64..=101 {
        assert!(
            remaining_cookies.contains(&kept),
            "newer cookie {kept} must remain after batch eviction"
        );
    }

    // Burst 50 more connections and confirm hard cap is never exceeded
    for i in 102u64..=151 {
        corr.ingest(make_event(i * 1_000, i, 5000, EventKind::TlsTx, ch.clone()));
        assert!(
            corr.active_count() <= 100,
            "active_count must never exceed max_connections"
        );
    }
}

// ---------------------------------------------------------------------------
// 11. Phase-2: Zero-copy RingBuf decode/ingest, cgroup parsing, Prometheus
//     `/metrics` server, and CBOM container/pod attribution
// ---------------------------------------------------------------------------

fn encode_raw_ringbuf_frame(
    ts_ns: u64,
    sock_cookie: u64,
    cgroup_id: u64,
    pid: u32,
    kind: u32,
    verify_ret: i32,
    payload: &[u8],
) -> Vec<u8> {
    let mut comm_bytes = [0u8; 16];
    let cb = b"envoy";
    comm_bytes[..cb.len()].copy_from_slice(cb);

    let mut src_ip = [0u8; 16];
    src_ip[..4].copy_from_slice(&[10, 244, 0, 15]);
    let mut dst_ip = [0u8; 16];
    dst_ip[..4].copy_from_slice(&[1, 1, 1, 1]);

    let hdr = RawEventHdr {
        ts_ns,
        sock_cookie,
        cgroup_id,
        ssl_ptr: 0x7f00_9999,
        kind,
        pid,
        tid: pid,
        data_len: payload.len() as u32,
        verify_ret,
        src_port: 49152,
        dst_port: 443,
        ip_family: AF_INET_VAL,
        cert_source: CERT_SRC_PEER_D2I,
        cert_index: 0,
        flags: 0,
        src_ip,
        dst_ip,
        comm: comm_bytes,
        _pad: 0,
    };

    let hdr_bytes = unsafe {
        std::slice::from_raw_parts(
            (&hdr as *const RawEventHdr) as *const u8,
            std::mem::size_of::<RawEventHdr>(),
        )
    };
    let mut frame = Vec::with_capacity(hdr_bytes.len() + payload.len());
    frame.extend_from_slice(hdr_bytes);
    frame.extend_from_slice(payload);
    frame
}

#[test]
fn test_zero_copy_ringbuf_decode_ref_and_ingest_ref_equivalence() {
    // Truncated frame must cleanly return None without panicking
    assert!(decode_ringbuf_event_ref(&[0u8; 16]).is_none());

    let ch_wire = wrap_tls_record(
        0x16,
        0x0301,
        &wrap_handshake_msg(
            0x01,
            &build_client_hello_body(
                "zerocopy.example.com",
                &["h2"],
                &[0x1302, 0x1301],
                &[TLS_VERSION_1_3],
                &[0x11EC, 0x001D],
                &[(0x11EC, 1216), (0x001D, 32)],
                true,
            ),
        ),
    );
    let sh_wire = wrap_tls_record(
        0x16,
        0x0303,
        &wrap_handshake_msg(
            0x02,
            &build_server_hello_body(false, 0x1302, Some(TLS_VERSION_1_3), Some((0x11EC, 1120))),
        ),
    );
    let cert_der = generate_test_cert_der(
        "zerocopy.example.com",
        &["zerocopy.example.com"],
        &[],
        false,
    );

    let cgroup_id = 0xCAFE_1234u64;
    let frames = vec![
        encode_raw_ringbuf_frame(
            1_000_000,
            0x5555,
            cgroup_id,
            3333,
            EV_TLS_TX,
            0,
            &ch_wire[..200],
        ),
        encode_raw_ringbuf_frame(
            1_001_000,
            0x5555,
            cgroup_id,
            3333,
            EV_TLS_TX,
            0,
            &ch_wire[200..],
        ),
        encode_raw_ringbuf_frame(1_002_000, 0x5555, cgroup_id, 3333, EV_TLS_RX, 0, &sh_wire),
        encode_raw_ringbuf_frame(
            1_003_000,
            0x5555,
            cgroup_id,
            3333,
            EV_X509_DER,
            0,
            &cert_der,
        ),
        encode_raw_ringbuf_frame(1_004_000, 0x5555, cgroup_id, 3333, EV_X509_VFY, 1, &[]),
    ];

    let mut corr_ref = Correlator::new();
    let mut corr_owned = Correlator::new();

    for frame in &frames {
        let ev_ref = decode_ringbuf_event_ref(frame).expect("decode_ringbuf_event_ref");
        assert_eq!(ev_ref.comm_str(), "envoy");
        corr_ref.ingest_ref(ev_ref);

        let ev_owned = decode_ringbuf_event(frame).expect("decode_ringbuf_event");
        corr_owned.ingest(ev_owned);
    }

    corr_ref.attach_container_meta(
        cgroup_id,
        "a1b2c3d4e5f6",
        Some("12345678-9abc-def0-1234-56789abcdef0"),
    );
    corr_owned.attach_container_meta(
        cgroup_id,
        "a1b2c3d4e5f6",
        Some("12345678-9abc-def0-1234-56789abcdef0"),
    );

    let now = Utc.with_ymd_and_hms(2026, 6, 1, 0, 0, 0).unwrap();
    let obs_ref = corr_ref.observations_at(now);
    let obs_owned = corr_owned.observations_at(now);

    assert_eq!(obs_ref.len(), 1);
    assert_eq!(
        obs_ref, obs_owned,
        "zero-copy ingest_ref must produce bit-for-bit identical observations to owned ingest"
    );
    assert_eq!(obs_ref[0].sni.as_deref(), Some("zerocopy.example.com"));
    assert_eq!(obs_ref[0].negotiated_group, Some(0x11EC));
    assert_eq!(obs_ref[0].cert_verify_ret, Some(1));
    assert_eq!(obs_ref[0].container_id.as_deref(), Some("a1b2c3d4e5f6"));
    assert_eq!(
        obs_ref[0].pod_uid.as_deref(),
        Some("12345678-9abc-def0-1234-56789abcdef0")
    );
}

#[test]
fn test_parse_proc_cgroup_docker_k8s_cgroupfs_and_host() {
    // 1. Docker systemd scope (cgroup v2)
    let docker_v2 =
        "0::/system.slice/docker-0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef.scope\n";
    let meta = parse_proc_cgroup(docker_v2).expect("parse docker systemd scope");
    assert_eq!(meta.runtime, "docker");
    assert_eq!(meta.container_id, "0123456789ab");
    assert_eq!(meta.pod_uid, None);

    // 2. containerd Kubernetes systemd slice + cri-containerd scope
    let k8s_systemd = "0::/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod12345678_9abc_def0_1234_56789abcdef0.slice/cri-containerd-fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210.scope\n";
    let meta = parse_proc_cgroup(k8s_systemd).expect("parse containerd k8s systemd scope");
    assert_eq!(meta.runtime, "containerd");
    assert_eq!(meta.container_id, "fedcba987654");
    assert_eq!(
        meta.pod_uid.as_deref(),
        Some("12345678-9abc-def0-1234-56789abcdef0")
    );

    // 3. cgroupfs kubepods (cgroup v1 multi-line)
    let k8s_cgroupfs = "\
12:memory:/kubepods/burstable/podaaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee/aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899
11:cpu,cpuacct:/kubepods/burstable/podaaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee/aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899
";
    let meta = parse_proc_cgroup(k8s_cgroupfs).expect("parse cgroupfs kubepods");
    assert_eq!(meta.runtime, "containerd");
    assert_eq!(meta.container_id, "aabbccddeeff");
    assert_eq!(
        meta.pod_uid.as_deref(),
        Some("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee")
    );

    // 4. Host root `/` and non-container systemd service must return None
    assert_eq!(parse_proc_cgroup("0::/\n"), None);
    assert_eq!(parse_proc_cgroup("0::/system.slice/sshd.service\n"), None);
    assert_eq!(parse_proc_cgroup(""), None);
}

fn http_get(addr: std::net::SocketAddr, path: &str) -> String {
    let mut stream = TcpStream::connect(addr).expect("connect to MetricsServer");
    stream
        .set_read_timeout(Some(StdDuration::from_secs(2)))
        .expect("set read timeout");
    stream
        .set_write_timeout(Some(StdDuration::from_secs(2)))
        .expect("set write timeout");
    let req = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    stream
        .write_all(req.as_bytes())
        .expect("write HTTP request");
    let mut resp = String::new();
    stream
        .read_to_string(&mut resp)
        .expect("read HTTP response");
    resp
}

#[test]
fn test_prometheus_metrics_rendering_and_live_http_server() {
    let probe_stats = ProbeStats {
        hotpath_skipped: 1200,
        non_tls_done: 45,
        appdata_0x17_done: 300,
        tls_events_emitted: 620,
        der_events_emitted: 88,
        ringbuf_drops_l1: 2,
        ringbuf_drops_l2: 1,
        fail_closed_errors: 3,
    };

    // Build a deterministic Correlator with a downgraded connection to test metrics_snapshot_at
    let ch = wrap_tls_record(
        0x16,
        0x0301,
        &wrap_handshake_msg(
            0x01,
            &build_client_hello_body(
                "metrics.example.com",
                &["h2"],
                &[0x1301],
                &[TLS_VERSION_1_3],
                &[0x11EC, 0x001D],
                &[(0x11EC, 1216), (0x001D, 32)],
                false,
            ),
        ),
    );
    let sh = wrap_tls_record(
        0x16,
        0x0303,
        &wrap_handshake_msg(
            0x02,
            &build_server_hello_body(false, 0x1301, Some(TLS_VERSION_1_3), Some((0x001D, 32))),
        ),
    );

    let mut corr = Correlator::new();
    corr.ingest(make_event(10_000, 0x7701, 4444, EventKind::TlsTx, ch));
    corr.ingest(make_event(20_000, 0x7701, 4444, EventKind::TlsRx, sh));

    let now = Utc.with_ymd_and_hms(2026, 6, 1, 0, 0, 0).unwrap();
    let corr_snap = corr.metrics_snapshot_at(now, probe_stats);
    assert_eq!(corr_snap.total_connections, 1);
    assert_eq!(corr_snap.high_pqc_vulnerable, 1);
    assert_eq!(corr_snap.pqc_downgrades, 1);

    let snap = MetricsSnapshot {
        total_connections: 10,
        critical: 1,
        high_pqc_vulnerable: 4,
        medium_hybrid_partial: 3,
        quantum_safe: 2,
        pqc_downgrades: 2,
        hrr_triggered: 1,
        ech_offered: 3,
        sc081_active_violations: 1,
        sc081_future_warnings: 3,
        sc081_100d_at_risk: 2,
        sc081_private_pki_advisories: 1,
        sc081_100d_countdown_days: 80,
        probe_stats,
    };

    let rendered = render_prometheus_metrics(&snap);
    for expected in [
        "# HELP tls_xray_connections_observed ",
        "# TYPE tls_xray_connections_observed gauge",
        "tls_xray_connections_observed{risk=\"critical\"} 1",
        "tls_xray_connections_observed{risk=\"high_pqc_vulnerable\"} 4",
        "tls_xray_connections_observed{risk=\"medium_hybrid_partial\"} 3",
        "tls_xray_connections_observed{risk=\"quantum_safe\"} 2",
        "# TYPE tls_xray_pqc_downgrades gauge",
        "tls_xray_pqc_downgrades 2",
        "# TYPE tls_xray_hrr gauge",
        "tls_xray_hrr 1",
        "# TYPE tls_xray_ech_offered gauge",
        "tls_xray_ech_offered 3",
        "# TYPE tls_xray_sc081_violations gauge",
        "tls_xray_sc081_violations 1",
        "# TYPE tls_xray_sc081_future_warnings gauge",
        "tls_xray_sc081_future_warnings 3",
        "# TYPE tls_xray_sc081_100d_at_risk gauge",
        "tls_xray_sc081_100d_at_risk 2",
        "# TYPE tls_xray_sc081_private_pki_advisories gauge",
        "tls_xray_sc081_private_pki_advisories 1",
        "# TYPE tls_xray_sc081_100d_countdown_days gauge",
        "tls_xray_sc081_100d_countdown_days 80",
        "tls_xray_ebpf_hotpath_skipped_total 1200",
        "tls_xray_ebpf_non_tls_done_total 45",
        "tls_xray_ebpf_appdata_0x17_done_total 300",
        "tls_xray_ebpf_tls_events_emitted_total 620",
        "tls_xray_ebpf_der_events_emitted_total 88",
        "tls_xray_ebpf_ringbuf_drops_total{layer=\"l1\"} 2",
        "tls_xray_ebpf_ringbuf_drops_total{layer=\"l2\"} 1",
        "tls_xray_ebpf_fail_closed_errors_total 3",
        "# HELP tls_xray_uprobe_capacity_rejections_total ",
        "# TYPE tls_xray_uprobe_capacity_rejections_total counter",
        "tls_xray_uprobe_capacity_rejections_total ",
    ] {
        assert!(
            rendered.contains(expected),
            "rendered Prometheus metrics missing line `{expected}`:\n{rendered}"
        );
    }

    // Live localhost HTTP smoke test
    let server = MetricsServer::start("127.0.0.1:0".parse().unwrap()).expect("start MetricsServer");
    server.update(snap);
    let addr = server.local_addr();

    let metrics_resp = http_get(addr, "/metrics");
    assert!(metrics_resp.starts_with("HTTP/1.1 200 OK\r\n"));
    assert!(metrics_resp.contains("Content-Type: text/plain; version=0.0.4; charset=utf-8\r\n"));
    let (_, body) = metrics_resp
        .split_once("\r\n\r\n")
        .expect("HTTP header/body separator");
    assert_eq!(body, rendered);

    let health_resp = http_get(addr, "/healthz");
    assert!(health_resp.starts_with("HTTP/1.1 200 OK\r\n"));

    let not_found_resp = http_get(addr, "/unknown");
    assert!(not_found_resp.starts_with("HTTP/1.1 404 Not Found\r\n"));

    drop(server);
}

#[test]
fn test_cbom_container_id_and_pod_uid_strict_cyclonedx_16() {
    let nb = Utc.with_ymd_and_hms(2029, 4, 1, 0, 0, 0).unwrap();
    let now = Utc.with_ymd_and_hms(2029, 4, 10, 0, 0, 0).unwrap();
    let cert = synthetic_cert(
        nb,
        nb + Duration::days(30),
        false,
        "2.16.840.1.101.3.4.3.18",
    );
    let sc = evaluate_sc081(&cert, CertSource::PeerD2i, 0, now);

    let mut obs = TlsCryptoObservation {
        sock_cookie: 0xAA01,
        transport: Transport::Tcp,
        pid: 6001,
        comm: "envoy".to_string(),
        cgroup_id: 9999,
        container_id: Some("fedcba987654".to_string()),
        pod_uid: Some("12345678-9abc-def0-1234-56789abcdef0".to_string()),
        src_ip: Some(IpAddr::V4(Ipv4Addr::new(10, 2, 0, 5))),
        src_port: 50001,
        dst_ip: Some(IpAddr::V4(Ipv4Addr::new(10, 2, 0, 9))),
        dst_port: 443,
        first_seen_ns: 1_000,
        last_seen_ns: 2_000,
        tls_version: Some(TLS_VERSION_1_3),
        sni: Some("k8s-pqc.internal".to_string()),
        alpn: vec!["h2".to_string()],
        cipher_suite: Some(0x1302),
        offered_groups: vec![0x11EC],
        key_share_groups: vec![0x11EC],
        offered_signature_algorithms: vec![],
        offered_pqc_signature_algorithms: vec![],
        negotiated_group: Some(0x11EC),
        ech_offered: false,
        ech_config_id: None,
        hrr_triggered: false,
        hrr_requested_group: None,
        pqc_downgrade: false,
        draft_pqc: false,
        leaf_cert: Some(cert),
        cert_source: Some(CertSource::PeerD2i),
        chain_len: 1,
        cert_verify_ret: Some(1),
        sc081: Some(sc),
        risk_level: RiskLevel::QuantumSafe,
        risk_reasons: vec![],
    };
    obs.recompute_risk();

    let json_str = export_cbom_json(&[obs]).expect("export CBOM JSON");
    let root: Value = serde_json::from_str(&json_str).expect("parse CBOM JSON");

    // Official OWASP CycloneDX 1.6 full schema validation
    validate_official_cyclonedx_16_cbom(&root);

    let proto = root["components"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["cryptoProperties"]["assetType"] == "protocol")
        .expect("protocol component");

    let props = proto["properties"].as_array().unwrap();
    assert!(
        props
            .iter()
            .any(|p| p["name"] == "tls-xray:container_id" && p["value"] == "fedcba987654"),
        "protocol component missing tls-xray:container_id property"
    );
    assert!(
        props.iter().any(|p| {
            p["name"] == "tls-xray:pod_uid" && p["value"] == "12345678-9abc-def0-1234-56789abcdef0"
        }),
        "protocol component missing tls-xray:pod_uid property"
    );
}

// ---------------------------------------------------------------------------
// 12. v0.2: Pure-Rust QUIC v1 (RFC 9001) & v2 (RFC 9369) Initial decryption,
//     ML-KEM-768 out-of-order CRYPTO reassembly, Retry, server role,
//     unconnected UDP multiplexing, Go 140-root-CA flood immunity, & QUIC CBOM
// ---------------------------------------------------------------------------

fn hex_to_bytes(hex: &str) -> Vec<u8> {
    let clean: Vec<u8> = hex.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    assert_eq!(clean.len() % 2, 0, "hex string must have even length");
    (0..clean.len())
        .step_by(2)
        .map(|i| {
            let s = std::str::from_utf8(&clean[i..i + 2]).expect("valid ASCII hex");
            u8::from_str_radix(s, 16).expect("valid hex byte")
        })
        .collect()
}

fn encode_quic_varint(val: u64, out: &mut Vec<u8>) {
    if val < 64 {
        out.push(val as u8);
    } else if val < 16_384 {
        let v = (val as u16) | 0x4000;
        out.extend_from_slice(&v.to_be_bytes());
    } else if val < 1_073_741_824 {
        let v = (val as u32) | 0x8000_0000;
        out.extend_from_slice(&v.to_be_bytes());
    } else {
        let v = val | 0xc000_0000_0000_0000;
        out.extend_from_slice(&v.to_be_bytes());
    }
}

fn build_crypto_frame(offset: u64, data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(16 + data.len());
    out.push(0x06); // CRYPTO frame
    encode_quic_varint(offset, &mut out);
    encode_quic_varint(data.len() as u64, &mut out);
    out.extend_from_slice(data);
    out
}

#[allow(clippy::too_many_arguments)]
fn build_protected_quic_initial(
    version: QuicVersion,
    role: QuicRole,
    key_dcid: &[u8],
    hdr_dcid: &[u8],
    hdr_scid: &[u8],
    token: &[u8],
    pn: u64,
    pn_len: usize,
    plaintext_payload: &[u8],
) -> Vec<u8> {
    assert!((1..=4).contains(&pn_len));
    let keys = derive_initial_keys(version, key_dcid, role).expect("derive keys");

    // Ensure ciphertext + pn has at least 20 bytes after pn_offset for HP sampling
    let mut padded_payload = plaintext_payload.to_vec();
    let min_payload = 4usize.saturating_sub(pn_len);
    if padded_payload.len() < min_payload {
        padded_payload.resize(min_payload, 0x00);
    }

    let first_byte = 0xc0 | version.initial_type_bits() | ((pn_len - 1) as u8);
    let wire_ver: u32 = match version {
        QuicVersion::V1 => 0x0000_0001,
        QuicVersion::V2 => 0x6b33_43cf,
    };

    let mut header = Vec::new();
    header.push(first_byte);
    header.extend_from_slice(&wire_ver.to_be_bytes());
    header.push(hdr_dcid.len() as u8);
    header.extend_from_slice(hdr_dcid);
    header.push(hdr_scid.len() as u8);
    header.extend_from_slice(hdr_scid);
    encode_quic_varint(token.len() as u64, &mut header);
    header.extend_from_slice(token);
    let total_len = (pn_len + padded_payload.len() + 16) as u64;
    encode_quic_varint(total_len, &mut header);

    let pn_offset = header.len();
    let pn_be = pn.to_be_bytes();
    header.extend_from_slice(&pn_be[8 - pn_len..8]);

    let mut nonce = keys.iv;
    for i in 0..8 {
        nonce[4 + i] ^= pn_be[i];
    }
    let aead = Aes128Gcm::new_from_slice(&keys.key).expect("AES-128-GCM key");
    let ciphertext = aead
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: &padded_payload,
                aad: &header,
            },
        )
        .expect("encrypt Initial payload");

    let mut pkt = header;
    pkt.extend_from_slice(&ciphertext);

    let mut mask = Block::default();
    mask.copy_from_slice(&pkt[pn_offset + 4..pn_offset + 20]);
    let hp_cipher = Aes128::new_from_slice(&keys.hp).expect("AES-128 HP key");
    hp_cipher.encrypt_block(&mut mask);

    pkt[0] ^= mask[0] & 0x0f;
    for i in 0..pn_len {
        pkt[pn_offset + i] ^= mask[1 + i];
    }
    pkt
}

#[test]
fn test_quic_v1_rfc9001_appendix_a_official_vectors() {
    let client_dcid = hex_to_bytes("8394c8f03e515708");

    // RFC 9001 Appendix A.1: exact derived Client & Server Initial keys
    let client_keys = derive_initial_keys(QuicVersion::V1, &client_dcid, QuicRole::Client)
        .expect("RFC 9001 A.1 client keys");
    assert_eq!(
        client_keys.key.as_slice(),
        hex_to_bytes("1f369613dd76d5467730efcbe3b1a22d").as_slice()
    );
    assert_eq!(
        client_keys.iv.as_slice(),
        hex_to_bytes("fa044b2f42a3fd3b46fb255c").as_slice()
    );
    assert_eq!(
        client_keys.hp.as_slice(),
        hex_to_bytes("9f50449e04a0e810283a1e9933adedd2").as_slice()
    );

    let server_keys = derive_initial_keys(QuicVersion::V1, &client_dcid, QuicRole::Server)
        .expect("RFC 9001 A.1 server keys");
    assert_eq!(
        server_keys.key.as_slice(),
        hex_to_bytes("cf3a5331653c364c88f0f379b6067e37").as_slice()
    );
    assert_eq!(
        server_keys.iv.as_slice(),
        hex_to_bytes("0ac1493ca1905853b0bba03e").as_slice()
    );
    assert_eq!(
        server_keys.hp.as_slice(),
        hex_to_bytes("c206b8d9b9f0f37644430b490eeaa314").as_slice()
    );

    // RFC 9000 Appendix A.3: packet number reconstruction vector
    assert_eq!(
        decode_packet_number(Some(0xa82f_30ea), 0x9b32, 2),
        0xa82f_9b32
    );

    // RFC 9001 Appendix A.2: exact 1200-byte protected Client Initial packet
    let rfc9001_client_initial = hex_to_bytes(
        "c000000001088394c8f03e5157080000 449e7b9aec34d1b1c98dd7689fb8ec11
         d242b123dc9bd8bab936b47d92ec356c 0bab7df5976d27cd449f63300099f399
         1c260ec4c60d17b31f8429157bb35a12 82a643a8d2262cad67500cadb8e7378c
         8eb7539ec4d4905fed1bee1fc8aafba1 7c750e2c7ace01e6005f80fcb7df6212
         30c83711b39343fa028cea7f7fb5ff89 eac2308249a02252155e2347b63d58c5
         457afd84d05dfffdb20392844ae81215 4682e9cf012f9021a6f0be17ddd0c208
         4dce25ff9b06cde535d0f920a2db1bf3 62c23e596d11a4f5a6cf3948838a3aec
         4e15daf8500a6ef69ec4e3feb6b1d98e 610ac8b7ec3faf6ad760b7bad1db4ba3
         485e8a94dc250ae3fdb41ed15fb6a8e5 eba0fc3dd60bc8e30c5c4287e53805db
         059ae0648db2f64264ed5e39be2e20d8 2df566da8dd5998ccabdae053060ae6c
         7b4378e846d29f37ed7b4ea9ec5d82e7 961b7f25a9323851f681d582363aa5f8
         9937f5a67258bf63ad6f1a0b1d96dbd4 faddfcefc5266ba6611722395c906556
         be52afe3f565636ad1b17d508b73d874 3eeb524be22b3dcbc2c7468d54119c74
         68449a13d8e3b95811a198f3491de3e7 fe942b330407abf82a4ed7c1b311663a
         c69890f4157015853d91e923037c227a 33cdd5ec281ca3f79c44546b9d90ca00
         f064c99e3dd97911d39fe9c5d0b23a22 9a234cb36186c4819e8b9c5927726632
         291d6a418211cc2962e20fe47feb3edf 330f2c603a9d48c0fcb5699dbfe58964
         25c5bac4aee82e57a85aaf4e2513e4f0 5796b07ba2ee47d80506f8d2c25e50fd
         14de71e6c418559302f939b0e1abd576 f279c4b2e0feb85c1f28ff18f58891ff
         ef132eef2fa09346aee33c28eb130ff2 8f5b766953334113211996d20011a198
         e3fc433f9f2541010ae17c1bf202580f 6047472fb36857fe843b19f5984009dd
         c324044e847a4f4a0ab34f719595de37 252d6235365e9b84392b061085349d73
         203a4a13e96f5432ec0fd4a1ee65accd d5e3904df54c1da510b0ff20dcc0c77f
         cb2c0e0eb605cb0504db87632cf3d8b4 dae6e705769d1de354270123cb11450e
         fc60ac47683d7b8d0f811365565fd98c 4c8eb936bcab8d069fc33bd801b03ade
         a2e1fbc5aa463d08ca19896d2bf59a07 1b851e6c239052172f296bfb5e724047
         90a2181014f3b94a4e97d117b4381303 68cc39dbb2d198065ae3986547926cd2
         162f40a29f0c3c8745c0f50fba3852e5 66d44575c29d39a03f0cda721984b6f4
         40591f355e12d439ff150aab7613499d bd49adabc8676eef023b15b65bfc5ca0
         6948109f23f350db82123535eb8a7433 bdabcb909271a6ecbcb58b936a88cd4e
         8f2e6ff5800175f113253d8fa9ca8885 c2f552e657dc603f252e1a8e308f76f0
         be79e2fb8f5d5fbbe2e30ecadd220723 c8c0aea8078cdfcb3868263ff8f09400
         54da48781893a7e49ad5aff4af300cd8 04a6b6279ab3ff3afb64491c85194aab
         760d58a606654f9f4400e8b38591356f bf6425aca26dc85244259ff2b19c41b9
         f96f3ca9ec1dde434da7d2d392b905dd f3d1f9af93d1af5950bd493f5aa731b4
         056df31bd267b6b90a079831aaf579be 0a39013137aac6d404f518cfd4684064
         7e78bfe706ca4cf5e9c5453e9f7cfd2b 8b4c8d169a44e55c88d4a9a7f9474241
         e221af44860018ab0856972e194cd934",
    );
    assert_eq!(rfc9001_client_initial.len(), 1200);

    let dec_c = decrypt_initial_packet(&rfc9001_client_initial, QuicRole::Client, None, None)
        .expect("decrypt RFC 9001 A.2 Client Initial");
    assert_eq!(dec_c.version, QuicVersion::V1);
    assert_eq!(dec_c.packet_number, 2);
    assert_eq!(dec_c.dcid, client_dcid);
    assert_eq!(
        dec_c.header,
        hex_to_bytes("c300000001088394c8f03e5157080000449e00000002")
    );
    assert_eq!(dec_c.payload.len(), 1162);
    let c_frames = parse_initial_crypto_frames(&dec_c.payload);
    assert_eq!(c_frames.len(), 1);
    assert_eq!(c_frames[0].offset, 0);
    assert_eq!(c_frames[0].data.len(), 241);

    // RFC 9001 Appendix A.3: exact Server Initial packet (ACK + CRYPTO)
    let rfc9001_server_initial = hex_to_bytes(
        "cf000000010008f067a5502a4262b500 4075c0d95a482cd0991cd25b0aac406a
         5816b6394100f37a1c69797554780bb3 8cc5a99f5ede4cf73c3ec2493a1839b3
         dbcba3f6ea46c5b7684df3548e7ddeb9 c3bf9c73cc3f3bded74b562bfb19fb84
         022f8ef4cdd93795d77d06edbb7aaf2f 58891850abbdca3d20398c276456cbc4
         2158407dd074ee",
    );
    let dec_s = decrypt_initial_packet(
        &rfc9001_server_initial,
        QuicRole::Server,
        Some(&client_dcid),
        None,
    )
    .expect("decrypt RFC 9001 A.3 Server Initial");
    assert_eq!(dec_s.version, QuicVersion::V1);
    assert_eq!(dec_s.packet_number, 1);
    assert_eq!(
        dec_s.header,
        hex_to_bytes("c1000000010008f067a5502a4262b50040750001")
    );
    let expected_server_payload = hex_to_bytes(
        "02000000000600405a020000560303ee fce7f7b37ba1d1632e96677825ddf739
         88cfc79825df566dc5430b9a045a1200 130100002e00330024001d00209d3c94
         0d89690b84d08a60993c144eca684d10 81287c834d5311bcf32bb9da1a002b00
         020304",
    );
    assert_eq!(dec_s.payload, expected_server_payload);
    let s_frames = parse_initial_crypto_frames(&dec_s.payload);
    assert_eq!(s_frames.len(), 1);
    assert_eq!(s_frames[0].offset, 0);
    assert_eq!(s_frames[0].data.len(), 90);

    // End-to-end Correlator verification with the official RFC 9001 A.2 & A.3 wire packets
    let mut corr = Correlator::new();
    corr.ingest(make_event(
        10_000,
        0x9001,
        5001,
        EventKind::QuicTx,
        rfc9001_client_initial,
    ));
    corr.ingest(make_event(
        20_000,
        0x9001,
        5001,
        EventKind::QuicRx,
        rfc9001_server_initial,
    ));
    let obs = corr.observations();
    assert_eq!(obs.len(), 1);
    let o = &obs[0];
    assert_eq!(o.transport, Transport::Quic);
    assert_eq!(o.sni.as_deref(), Some("example.com"));
    assert_eq!(o.alpn, vec!["alpn"]);
    assert_eq!(o.tls_version, Some(TLS_VERSION_1_3));
    assert_eq!(o.cipher_suite, Some(0x1301));
    assert_eq!(o.negotiated_group, Some(0x001D));
    assert_eq!(o.offered_groups, vec![0x001D, 0x0017, 0x0018]);
}

#[test]
fn test_quic_v2_rfc9369_appendix_a_official_vectors() {
    let client_dcid = hex_to_bytes("8394c8f03e515708");

    // RFC 9369 Appendix A.1: exact derived QUIC v2 Client & Server Initial keys
    let client_keys = derive_initial_keys(QuicVersion::V2, &client_dcid, QuicRole::Client)
        .expect("RFC 9369 A.1 client keys");
    assert_eq!(
        client_keys.key.as_slice(),
        hex_to_bytes("8b1a0bc121284290a29e0971b5cd045d").as_slice()
    );
    assert_eq!(
        client_keys.iv.as_slice(),
        hex_to_bytes("91f73e2351d8fa91660e909f").as_slice()
    );
    assert_eq!(
        client_keys.hp.as_slice(),
        hex_to_bytes("45b95e15235d6f45a6b19cbcb0294ba9").as_slice()
    );

    let server_keys = derive_initial_keys(QuicVersion::V2, &client_dcid, QuicRole::Server)
        .expect("RFC 9369 A.1 server keys");
    assert_eq!(
        server_keys.key.as_slice(),
        hex_to_bytes("82db637861d55e1d011f19ea71d5d2a7").as_slice()
    );
    assert_eq!(
        server_keys.iv.as_slice(),
        hex_to_bytes("dd13c276499c0249d3310652").as_slice()
    );
    assert_eq!(
        server_keys.hp.as_slice(),
        hex_to_bytes("edf6d05c83121201b436e16877593c3a").as_slice()
    );

    // RFC 9369 Appendix A.2: exact 1200-byte protected QUIC v2 Client Initial
    let rfc9369_client_initial = hex_to_bytes(
        "d76b3343cf088394c8f03e5157080000 449ea0c95e82ffe67b6abcdb4298b485
         dd04de806071bf03dceebfa162e75d6c 96058bdbfb127cdfcbf903388e99ad04
         9f9a3dd4425ae4d0992cfff18ecf0fdb 5a842d09747052f17ac2053d21f57c5d
         250f2c4f0e0202b70785b7946e992e58 a59ac52dea6774d4f03b55545243cf1a
         12834e3f249a78d395e0d18f4d766004 f1a2674802a747eaa901c3f10cda5500
         cb9122faa9f1df66c392079a1b40f0de 1c6054196a11cbea40afb6ef5253cd68
         18f6625efce3b6def6ba7e4b37a40f77 32e093daa7d52190935b8da58976ff33
         12ae50b187c1433c0f028edcc4c2838b 6a9bfc226ca4b4530e7a4ccee1bfa2a3
         d396ae5a3fb512384b2fdd851f784a65 e03f2c4fbe11a53c7777c023462239dd
         6f7521a3f6c7d5dd3ec9b3f233773d4b 46d23cc375eb198c63301c21801f6520
         bcfb7966fc49b393f0061d974a2706df 8c4a9449f11d7f3d2dcbb90c6b877045
         636e7c0c0fe4eb0f697545460c806910 d2c355f1d253bc9d2452aaa549e27a1f
         ac7cf4ed77f322e8fa894b6a83810a34 b361901751a6f5eb65a0326e07de7c12
         16ccce2d0193f958bb3850a833f7ae43 2b65bc5a53975c155aa4bcb4f7b2c4e5
         4df16efaf6ddea94e2c50b4cd1dfe060 17e0e9d02900cffe1935e0491d77ffb4
         fdf85290fdd893d577b1131a610ef6a5 c32b2ee0293617a37cbb08b847741c3b
         8017c25ca9052ca1079d8b78aebd4787 6d330a30f6a8c6d61dd1ab5589329de7
         14d19d61370f8149748c72f132f0fc99 f34d766c6938597040d8f9e2bb522ff9
         9c63a344d6a2ae8aa8e51b7b90a4a806 105fcbca31506c446151adfeceb51b91
         abfe43960977c87471cf9ad4074d30e1 0d6a7f03c63bd5d4317f68ff325ba3bd
         80bf4dc8b52a0ba031758022eb025cdd 770b44d6d6cf0670f4e990b22347a7db
         848265e3e5eb72dfe8299ad7481a4083 22cac55786e52f633b2fb6b614eaed18
         d703dd84045a274ae8bfa73379661388 d6991fe39b0d93debb41700b41f90a15
         c4d526250235ddcd6776fc77bc97e7a4 17ebcb31600d01e57f32162a8560cacc
         7e27a096d37a1a86952ec71bd89a3e9a 30a2a26162984d7740f81193e8238e61
         f6b5b984d4d3dfa033c1bb7e4f0037fe bf406d91c0dccf32acf423cfa1e70710
         10d3f270121b493ce85054ef58bada42 310138fe081adb04e2bd901f2f13458b
         3d6758158197107c14ebb193230cd115 7380aa79cae1374a7c1e5bbcb80ee23e
         06ebfde206bfb0fcbc0edc4ebec30966 1bdd908d532eb0c6adc38b7ca7331dce
         8dfce39ab71e7c32d318d136b6100671 a1ae6a6600e3899f31f0eed19e3417d1
         34b90c9058f8632c798d4490da498730 7cba922d61c39805d072b589bd52fdf1
         e86215c2d54e6670e07383a27bbffb5a ddf47d66aa85a0c6f9f32e59d85a44dd
         5d3b22dc2be80919b490437ae4f36a0a e55edf1d0b5cb4e9a3ecabee93dfc6e3
         8d209d0fa6536d27a5d6fbb17641cde2 7525d61093f1b28072d111b2b4ae5f89
         d5974ee12e5cf7d5da4d6a31123041f3 3e61407e76cffcdcfd7e19ba58cf4b53
         6f4c4938ae79324dc402894b44faf8af bab35282ab659d13c93f70412e85cb19
         9a37ddec600545473cfb5a05e08d0b20 9973b2172b4d21fb69745a262ccde96b
         a18b2faa745b6fe189cf772a9f84cbfc",
    );
    assert_eq!(rfc9369_client_initial.len(), 1200);

    let dec_c = decrypt_initial_packet(&rfc9369_client_initial, QuicRole::Client, None, None)
        .expect("decrypt RFC 9369 A.2 QUIC v2 Client Initial");
    assert_eq!(dec_c.version, QuicVersion::V2);
    assert_eq!(dec_c.packet_number, 2);
    assert_eq!(
        dec_c.header,
        hex_to_bytes("d36b3343cf088394c8f03e5157080000449e00000002")
    );

    // RFC 9369 Appendix A.3: exact QUIC v2 Server Initial packet
    let rfc9369_server_initial = hex_to_bytes(
        "dc6b3343cf0008f067a5502a4262b500 4075d92faaf16f05d8a4398c47089698
         baeea26b91eb761d9b89237bbf872630 17915358230035f7fd3945d88965cf17
         f9af6e16886c61bfc703106fbaf3cb4c fa52382dd16a393e42757507698075b2
         c984c707f0a0812d8cd5a6881eaf21ce da98f4bd23f6fe1a3e2c43edd9ce7ca8
         4bed8521e2e140",
    );
    let dec_s = decrypt_initial_packet(
        &rfc9369_server_initial,
        QuicRole::Server,
        Some(&client_dcid),
        None,
    )
    .expect("decrypt RFC 9369 A.3 QUIC v2 Server Initial");
    assert_eq!(dec_s.version, QuicVersion::V2);
    assert_eq!(dec_s.packet_number, 1);
    assert_eq!(
        dec_s.header,
        hex_to_bytes("d16b3343cf0008f067a5502a4262b50040750001")
    );

    let mut corr = Correlator::new();
    corr.ingest(make_event(
        30_000,
        0x9369,
        5002,
        EventKind::QuicTx,
        rfc9369_client_initial,
    ));
    corr.ingest(make_event(
        40_000,
        0x9369,
        5002,
        EventKind::QuicRx,
        rfc9369_server_initial,
    ));
    let obs = corr.observations();
    assert_eq!(obs.len(), 1);
    assert_eq!(obs[0].transport, Transport::Quic);
    assert_eq!(obs[0].sni.as_deref(), Some("example.com"));
    assert_eq!(obs[0].tls_version, Some(TLS_VERSION_1_3));
    assert_eq!(obs[0].cipher_suite, Some(0x1301));
    assert_eq!(obs[0].negotiated_group, Some(0x001D));
}

#[test]
fn test_quic_mlkem_ooo_reassembly_ack_retry_server_role_and_unconnected_udp() {
    // 1. Multi-packet OUT-OF-ORDER ML-KEM-768 (0x11EC) Client Initial + ACK/ACK_ECN-before-CRYPTO Server Initial
    let ch_hs = wrap_handshake_msg(
        0x01,
        &build_client_hello_body(
            "mlkem-quic.example.com",
            &["h3"],
            &[0x1302, 0x1301],
            &[TLS_VERSION_1_3],
            &[0x11EC, 0x001D],
            &[(0x11EC, 1216), (0x001D, 32)],
            true,
        ),
    );
    assert!(
        ch_hs.len() > 1350,
        "ML-KEM-768 QUIC ClientHello must exceed 1350B"
    );

    let sh_hs = wrap_handshake_msg(
        0x02,
        &build_server_hello_body(false, 0x1302, Some(TLS_VERSION_1_3), Some((0x11EC, 1120))),
    );

    let dcid = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
    let scid = [0xaa, 0xbb, 0xcc, 0xdd];
    let split = 900usize;

    let pkt_c1 = build_protected_quic_initial(
        QuicVersion::V1,
        QuicRole::Client,
        &dcid,
        &dcid,
        &scid,
        &[],
        0,
        2,
        &build_crypto_frame(0, &ch_hs[..split]),
    );
    let pkt_c2 = build_protected_quic_initial(
        QuicVersion::V1,
        QuicRole::Client,
        &dcid,
        &dcid,
        &scid,
        &[],
        1,
        2,
        &build_crypto_frame(split as u64, &ch_hs[split..]),
    );

    // Server Initial carries PADDING + ACK (with 1 range) + ACK_ECN + PING BEFORE CRYPTO!
    let mut srv_payload = vec![0x00, 0x00, 0x01]; // PADDING, PADDING, PING
                                                  // ACK (0x02): largest=1, delay=5, range_count=1, first_range=0, gap=0, range_len=0
    srv_payload.extend_from_slice(&[0x02, 0x01, 0x05, 0x01, 0x00, 0x00, 0x00]);
    // ACK_ECN (0x03): largest=1, delay=2, range_count=0, first_range=1, ect0=3, ect1=0, ce=0
    srv_payload.extend_from_slice(&[0x03, 0x01, 0x02, 0x00, 0x01, 0x03, 0x00, 0x00]);
    srv_payload.extend_from_slice(&build_crypto_frame(0, &sh_hs));
    let mut pkt_s = build_protected_quic_initial(
        QuicVersion::V1,
        QuicRole::Server,
        &dcid,
        &scid,
        &[0xde, 0xad, 0xbe, 0xef],
        &[],
        0,
        2,
        &srv_payload,
    );
    // Append trailing non-Initial coalesced Handshake bytes to confirm clean boundary stop
    pkt_s.extend_from_slice(&[0xe0, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00]);

    let mut corr = Correlator::new();
    // Deliver Client Initial #2 (offset=900) BEFORE Client Initial #1 (offset=0)!
    corr.ingest(make_event(100_000, 0x5101, 6100, EventKind::QuicTx, pkt_c2));
    corr.ingest(make_event(101_000, 0x5101, 6100, EventKind::QuicTx, pkt_c1));
    corr.ingest(make_event(102_000, 0x5101, 6100, EventKind::QuicRx, pkt_s));

    let obs = corr.observations();
    assert_eq!(obs.len(), 1);
    assert_eq!(obs[0].transport, Transport::Quic);
    assert_eq!(obs[0].sni.as_deref(), Some("mlkem-quic.example.com"));
    assert_eq!(obs[0].alpn, vec!["h3"]);
    assert_eq!(obs[0].tls_version, Some(TLS_VERSION_1_3));
    assert_eq!(obs[0].cipher_suite, Some(0x1302));
    assert_eq!(obs[0].negotiated_group, Some(0x11EC));
    assert!(!obs[0].pqc_downgrade);

    // 2. Post-Retry DCID update (Client Initial #1 DCID_1 -> Retry -> Client Initial #2 DCID_2 -> Server Initial using DCID_2)
    let dcid_before_retry = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08];
    let dcid_after_retry = [0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8];
    let retry_token = b"retry-token-v1";
    let ch_small = wrap_handshake_msg(
        0x01,
        &build_client_hello_body(
            "retry-quic.example.com",
            &["h3"],
            &[0x1302],
            &[TLS_VERSION_1_3],
            &[0x11EC],
            &[(0x11EC, 1216)],
            false,
        ),
    );
    let init1 = build_protected_quic_initial(
        QuicVersion::V1,
        QuicRole::Client,
        &dcid_before_retry,
        &dcid_before_retry,
        &scid,
        &[],
        0,
        2,
        &build_crypto_frame(0, &ch_small[..500]),
    );
    let init2_p1 = build_protected_quic_initial(
        QuicVersion::V1,
        QuicRole::Client,
        &dcid_after_retry,
        &dcid_after_retry,
        &scid,
        retry_token,
        1,
        2,
        &build_crypto_frame(0, &ch_small[..500]),
    );
    let init2_p2 = build_protected_quic_initial(
        QuicVersion::V1,
        QuicRole::Client,
        &dcid_after_retry,
        &dcid_after_retry,
        &scid,
        retry_token,
        2,
        2,
        &build_crypto_frame(500, &ch_small[500..]),
    );
    let srv_after_retry = build_protected_quic_initial(
        QuicVersion::V1,
        QuicRole::Server,
        &dcid_after_retry,
        &scid,
        &[0x99, 0x88, 0x77, 0x66],
        &[],
        0,
        2,
        &build_crypto_frame(0, &sh_hs),
    );

    let mut corr_retry = Correlator::new();
    corr_retry.ingest(make_event(200_000, 0x5102, 6101, EventKind::QuicTx, init1));
    corr_retry.ingest(make_event(
        201_000,
        0x5102,
        6101,
        EventKind::QuicTx,
        init2_p1,
    ));
    corr_retry.ingest(make_event(
        202_000,
        0x5102,
        6101,
        EventKind::QuicTx,
        init2_p2,
    ));
    corr_retry.ingest(make_event(
        203_000,
        0x5102,
        6101,
        EventKind::QuicRx,
        srv_after_retry,
    ));
    let retry_obs = corr_retry.observations();
    assert_eq!(retry_obs.len(), 1);
    assert_eq!(retry_obs[0].sni.as_deref(), Some("retry-quic.example.com"));
    assert_eq!(retry_obs[0].negotiated_group, Some(0x11EC));

    // 3. Server-side QUIC role detection (Client Initial on RX, Server Initial on TX) + early Server Initial race
    let dcid_srv = [0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38];
    let ch_srv_role = wrap_handshake_msg(
        0x01,
        &build_client_hello_body(
            "server-role.quic.internal",
            &["h3"],
            &[0x1302],
            &[TLS_VERSION_1_3],
            &[0x11EC, 0x001D],
            &[(0x001D, 32)],
            false,
        ),
    );
    let sh_srv_role = wrap_handshake_msg(
        0x02,
        &build_server_hello_body(false, 0x1302, Some(TLS_VERSION_1_3), Some((0x001D, 32))),
    );
    let c_rx_pkt = build_protected_quic_initial(
        QuicVersion::V2,
        QuicRole::Client,
        &dcid_srv,
        &dcid_srv,
        &scid,
        &[],
        0,
        2,
        &build_crypto_frame(0, &ch_srv_role),
    );
    let s_tx_pkt = build_protected_quic_initial(
        QuicVersion::V2,
        QuicRole::Server,
        &dcid_srv,
        &scid,
        &[0x44, 0x55],
        &[],
        0,
        2,
        &build_crypto_frame(0, &sh_srv_role),
    );

    let mut tracker = QuicInitialTracker::new();
    // Feed Server Initial (TX) slightly BEFORE Client Initial (RX) to test early-packet buffering
    let out_early = tracker.ingest(true, &s_tx_pkt);
    assert!(out_early.client_crypto.is_empty());
    assert!(out_early.server_crypto.is_empty());
    let out_replay = tracker.ingest(false, &c_rx_pkt);
    assert_eq!(tracker.client_is_tx(), Some(false));
    assert_eq!(
        tracker.latest_client_initial_dcid(),
        Some(dcid_srv.as_slice())
    );
    assert_eq!(out_replay.client_crypto, ch_srv_role);
    assert_eq!(out_replay.server_crypto, sh_srv_role);

    // 4. Unconnected UDP two-peer multiplexing (`FLAG_UDP_UNCONNECTED`) on ONE shared sock_cookie,
    //    including IPv4-mapped IPv6 (`::ffff:192.0.2.10`) canonicalization!
    let dcid_a = [0xa1; 8];
    let dcid_b = [0xb2; 8];
    let ch_a = wrap_handshake_msg(
        0x01,
        &build_client_hello_body(
            "peer-a.quic.example",
            &["h3"],
            &[0x1302],
            &[TLS_VERSION_1_3],
            &[0x11EC, 0x001D],
            &[(0x001D, 32)],
            false,
        ),
    );
    let sh_a = wrap_handshake_msg(
        0x02,
        &build_server_hello_body(false, 0x1302, Some(TLS_VERSION_1_3), Some((0x11EC, 1120))),
    );
    let ch_b = wrap_handshake_msg(
        0x01,
        &build_client_hello_body(
            "peer-b.quic.example",
            &["h3"],
            &[0x1301],
            &[TLS_VERSION_1_3],
            &[0x11EC, 0x001D],
            &[(0x001D, 32)],
            false,
        ),
    );
    let sh_b = wrap_handshake_msg(
        0x02,
        &build_server_hello_body(false, 0x1301, Some(TLS_VERSION_1_3), Some((0x001D, 32))),
    );

    let shared_cookie = 0x5000u64;
    let peer_a_v4 = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10));
    let peer_a_v6_mapped = IpAddr::V6(Ipv4Addr::new(192, 0, 2, 10).to_ipv6_mapped());
    let peer_b_v6 = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x20));

    let mut ev_a_tx = make_event(
        300_000,
        shared_cookie,
        6200,
        EventKind::QuicTx,
        build_protected_quic_initial(
            QuicVersion::V1,
            QuicRole::Client,
            &dcid_a,
            &dcid_a,
            &scid,
            &[],
            0,
            2,
            &build_crypto_frame(0, &ch_a),
        ),
    );
    ev_a_tx.flags = FLAG_UDP_UNCONNECTED;
    ev_a_tx.dst_ip = Some(peer_a_v4);
    ev_a_tx.dst_port = 443;

    let mut ev_a_rx = make_event(
        301_000,
        shared_cookie,
        6200,
        EventKind::QuicRx,
        build_protected_quic_initial(
            QuicVersion::V1,
            QuicRole::Server,
            &dcid_a,
            &scid,
            &[0x01, 0x02],
            &[],
            0,
            2,
            &build_crypto_frame(0, &sh_a),
        ),
    );
    ev_a_rx.flags = FLAG_UDP_UNCONNECTED;
    ev_a_rx.dst_ip = Some(peer_a_v6_mapped); // ::ffff:192.0.2.10 must canonicalize to 192.0.2.10!
    ev_a_rx.dst_port = 443;

    let mut ev_b_tx = make_event(
        302_000,
        shared_cookie,
        6200,
        EventKind::QuicTx,
        build_protected_quic_initial(
            QuicVersion::V1,
            QuicRole::Client,
            &dcid_b,
            &dcid_b,
            &scid,
            &[],
            0,
            2,
            &build_crypto_frame(0, &ch_b),
        ),
    );
    ev_b_tx.flags = FLAG_UDP_UNCONNECTED;
    ev_b_tx.dst_ip = Some(peer_b_v6);
    ev_b_tx.dst_port = 8443;

    let mut ev_b_rx = make_event(
        303_000,
        shared_cookie,
        6200,
        EventKind::QuicRx,
        build_protected_quic_initial(
            QuicVersion::V1,
            QuicRole::Server,
            &dcid_b,
            &scid,
            &[0x03, 0x04],
            &[],
            0,
            2,
            &build_crypto_frame(0, &sh_b),
        ),
    );
    ev_b_rx.flags = FLAG_UDP_UNCONNECTED;
    ev_b_rx.dst_ip = Some(peer_b_v6);
    ev_b_rx.dst_port = 8443;

    let mut corr_udp = Correlator::new();
    corr_udp.ingest(ev_a_tx);
    corr_udp.ingest(ev_b_tx);
    corr_udp.ingest(ev_a_rx);
    corr_udp.ingest(ev_b_rx);

    let udp_obs = corr_udp.observations();
    assert_eq!(
        udp_obs.len(),
        2,
        "unconnected UDP socket with 2 peers must track 2 isolated QUIC flows"
    );
    let obs_a = udp_obs
        .iter()
        .find(|o| o.sni.as_deref() == Some("peer-a.quic.example"))
        .expect("peer A observation");
    let obs_b = udp_obs
        .iter()
        .find(|o| o.sni.as_deref() == Some("peer-b.quic.example"))
        .expect("peer B observation");
    assert_ne!(obs_a.sock_cookie, obs_b.sock_cookie);
    assert_ne!(obs_a.sock_cookie & 0x8000_0000_0000_0000, 0);
    assert_eq!(obs_a.negotiated_group, Some(0x11EC));
    assert!(!obs_a.pqc_downgrade);
    assert_eq!(obs_b.negotiated_group, Some(0x001D));
    assert!(obs_b.pqc_downgrade);

    // 5. Malformed / truncated QUIC packets never panic
    assert_eq!(
        decrypt_initial_packet(&[], QuicRole::Client, None, None),
        Err(QuicError::Truncated)
    );
    assert_eq!(
        decrypt_initial_packet(&[0x40; 32], QuicRole::Client, None, None),
        Err(QuicError::NotInitialPacket)
    );
    // Adversarial huge ACK range count must terminate immediately without panicking
    let bad_ack = [
        0x02, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00,
    ];
    assert!(parse_initial_crypto_frames(&bad_ack).is_empty());
}

#[test]
fn test_go_x509_140_root_ca_flood_and_concurrent_handshakes_immunity() {
    // Tight max_certs_per_conn = 2 to prove 140 Go system root CAs cannot exhaust slots or pending_orphans
    let mut corr = Correlator::with_limits(16, 2);
    let pid = 9900;
    let base_ts = 50_000_000_000u64;

    let ch_alpha = wrap_tls_record(
        0x16,
        0x0301,
        &wrap_handshake_msg(
            0x01,
            &build_client_hello_body(
                "alpha.go.internal",
                &["h2"],
                &[0x1302],
                &[TLS_VERSION_1_3],
                &[0x11EC],
                &[(0x11EC, 1216)],
                false,
            ),
        ),
    );
    let sh_alpha = wrap_tls_record(
        0x16,
        0x0303,
        &wrap_handshake_msg(
            0x02,
            &build_server_hello_body(false, 0x1302, Some(TLS_VERSION_1_3), Some((0x11EC, 1120))),
        ),
    );
    let ch_beta = wrap_tls_record(
        0x16,
        0x0301,
        &wrap_handshake_msg(
            0x01,
            &build_client_hello_body(
                "beta.go.internal",
                &["h2"],
                &[0x1302],
                &[TLS_VERSION_1_3],
                &[0x11EC],
                &[(0x11EC, 1216)],
                false,
            ),
        ),
    );
    let sh_beta = wrap_tls_record(
        0x16,
        0x0303,
        &wrap_handshake_msg(
            0x02,
            &build_server_hello_body(false, 0x1302, Some(TLS_VERSION_1_3), Some((0x11EC, 1120))),
        ),
    );

    // Start 2 concurrent Go TLS handshakes on the SAME pid
    let mut tx_a = make_event(base_ts, 0x7001, pid, EventKind::TlsTx, ch_alpha);
    tx_a.ssl_ptr = 0;
    tx_a.comm = "go-client".to_string();
    let mut rx_a = make_event(base_ts + 1_000_000, 0x7001, pid, EventKind::TlsRx, sh_alpha);
    rx_a.ssl_ptr = 0;

    let mut tx_b = make_event(base_ts + 2_000_000, 0x7002, pid, EventKind::TlsTx, ch_beta);
    tx_b.ssl_ptr = 0;
    tx_b.comm = "go-client".to_string();
    let mut rx_b = make_event(base_ts + 3_000_000, 0x7002, pid, EventKind::TlsRx, sh_beta);
    rx_b.ssl_ptr = 0;

    corr.ingest(tx_a);
    corr.ingest(rx_a);
    corr.ingest(tx_b);
    corr.ingest(rx_b);

    // Flood 140 distinct self-signed root CAs (`is_ca = true`, `subject_dn == issuer_dn`,
    // `sock_cookie = 0`, `ssl_ptr = 0`, `CertSource::GoX509`) interleaved with the 2 real leaf certs!
    let alpha_der = generate_test_cert_der("alpha.go.internal", &["alpha.go.internal"], &[], false);
    let beta_der = generate_test_cert_der("beta.go.internal", &["beta.go.internal"], &[], false);

    for i in 0..140u32 {
        let root_der = generate_test_cert_der(&format!("System Root CA #{i}"), &[], &[], true);
        let mut ca_ev = make_event(
            base_ts + 10_000_000 + (i as u64) * 10_000,
            0,
            pid,
            EventKind::X509Der,
            root_der,
        );
        ca_ev.ssl_ptr = 0;
        ca_ev.cert_source = CertSource::GoX509;
        corr.ingest(ca_ev);

        if i == 70 {
            let mut leaf_a = make_event(
                base_ts + 15_000_000,
                0,
                pid,
                EventKind::X509Der,
                alpha_der.clone(),
            );
            leaf_a.ssl_ptr = 0;
            leaf_a.cert_source = CertSource::GoX509;
            corr.ingest(leaf_a);
        }
    }

    let mut leaf_b = make_event(base_ts + 20_000_000, 0, pid, EventKind::X509Der, beta_der);
    leaf_b.ssl_ptr = 0;
    leaf_b.cert_source = CertSource::GoX509;
    corr.ingest(leaf_b);

    let obs = corr.observations();
    assert_eq!(obs.len(), 2);

    let obs_a = obs
        .iter()
        .find(|o| o.sock_cookie == 0x7001)
        .expect("alpha obs");
    let obs_b = obs
        .iter()
        .find(|o| o.sock_cookie == 0x7002)
        .expect("beta obs");

    assert_eq!(
        obs_a
            .leaf_cert
            .as_ref()
            .and_then(|c| c.subject_cn.as_deref()),
        Some("alpha.go.internal"),
        "alpha leaf cert must not be displaced or misattributed by 140 Go root CAs"
    );
    assert_eq!(obs_a.cert_source, Some(CertSource::GoX509));
    assert_eq!(obs_a.chain_len, 1);
    assert_eq!(obs_a.risk_level, RiskLevel::MediumHybridPartial);
    assert!(
        obs_a
            .risk_reasons
            .iter()
            .any(|r| r == "Certificate verification result not observed (Go runtime)"),
        "GoX509 without verify_ret must emit Go runtime reason, got: {:?}",
        obs_a.risk_reasons
    );

    assert_eq!(
        obs_b
            .leaf_cert
            .as_ref()
            .and_then(|c| c.subject_cn.as_deref()),
        Some("beta.go.internal"),
        "beta leaf cert must not be displaced or misattributed by 140 Go root CAs"
    );
    assert_eq!(obs_b.cert_source, Some(CertSource::GoX509));
    assert_eq!(obs_b.chain_len, 1);

    // Also test ConnectionState::add_cert CA eviction protection: fill max_certs=2 slots on a
    // direct socket with CA certs, then ingest a leaf cert -> leaf cert MUST replace a CA slot!
    let mut corr_cap = Correlator::with_limits(8, 2);
    for i in 0..2u8 {
        let ca_der = generate_test_cert_der(&format!("Intermediate CA {i}"), &[], &[], true);
        let mut ev = make_event(
            base_ts + (i as u64) * 1_000,
            0x7099,
            pid,
            EventKind::X509Der,
            ca_der,
        );
        ev.cert_source = CertSource::GoX509;
        ev.cert_index = i;
        corr_cap.ingest(ev);
    }
    let mut leaf_ev = make_event(base_ts + 5_000, 0x7099, pid, EventKind::X509Der, alpha_der);
    leaf_ev.cert_source = CertSource::GoX509;
    leaf_ev.cert_index = 2;
    corr_cap.ingest(leaf_ev);

    let cap_obs = corr_cap.observations();
    assert_eq!(cap_obs.len(), 1);
    assert_eq!(
        cap_obs[0]
            .leaf_cert
            .as_ref()
            .and_then(|c| c.subject_cn.as_deref()),
        Some("alpha.go.internal"),
        "leaf cert must replace an existing CA slot when max_certs_per_conn is reached"
    );
}

#[test]
fn test_cyclonedx_16_cbom_quic_mlkem_strict_schema() {
    let nb = Utc.with_ymd_and_hms(2029, 4, 1, 0, 0, 0).unwrap();
    let now = Utc.with_ymd_and_hms(2029, 4, 10, 0, 0, 0).unwrap();
    let cert_pqc = synthetic_cert(
        nb,
        nb + Duration::days(45),
        false,
        "2.16.840.1.101.3.4.3.18",
    );
    let sc_pqc = evaluate_sc081(&cert_pqc, CertSource::PeerD2i, 0, now);

    let mut obs_quic = TlsCryptoObservation {
        sock_cookie: 0x8801,
        transport: Transport::Quic,
        pid: 7001,
        comm: "caddy".to_string(),
        cgroup_id: 555,
        container_id: Some("001122334455".to_string()),
        pod_uid: None,
        src_ip: Some(IpAddr::V4(Ipv4Addr::new(10, 3, 0, 1))),
        src_port: 51234,
        dst_ip: Some(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))),
        dst_port: 443,
        first_seen_ns: 1_000,
        last_seen_ns: 2_000,
        tls_version: Some(TLS_VERSION_1_3),
        sni: Some("quic-pqc.example.com".to_string()),
        alpn: vec!["h3".to_string()],
        cipher_suite: Some(0x1302),
        offered_groups: vec![0x11EC, 0x001D],
        key_share_groups: vec![0x11EC],
        offered_signature_algorithms: vec![],
        offered_pqc_signature_algorithms: vec![],
        negotiated_group: Some(0x11EC), // X25519MLKEM768
        ech_offered: false,
        ech_config_id: None,
        hrr_triggered: false,
        hrr_requested_group: None,
        pqc_downgrade: false,
        draft_pqc: false,
        leaf_cert: Some(cert_pqc),
        cert_source: Some(CertSource::PeerD2i),
        chain_len: 1,
        cert_verify_ret: Some(1),
        sc081: Some(sc_pqc),
        risk_level: RiskLevel::QuantumSafe,
        risk_reasons: vec![],
    };
    obs_quic.recompute_risk();
    assert_eq!(obs_quic.risk_level, RiskLevel::QuantumSafe);

    let json_str = export_cbom_json(&[obs_quic]).expect("export QUIC CBOM JSON");
    let root: Value = serde_json::from_str(&json_str).expect("valid JSON");

    // Official OWASP CycloneDX 1.6 full schema validation (`protocolProperties.type` MUST be `"tls"`)
    validate_official_cyclonedx_16_cbom(&root);

    let proto = root["components"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["cryptoProperties"]["assetType"] == "protocol")
        .expect("protocol component");
    assert_eq!(proto["name"], "TLS 1.3 / QUIC (quic-pqc.example.com)");
    assert_eq!(
        proto["cryptoProperties"]["protocolProperties"]["type"],
        "tls"
    );
    assert_eq!(
        proto["cryptoProperties"]["protocolProperties"]["version"],
        "1.3"
    );

    let props = proto["properties"].as_array().unwrap();
    assert!(
        props
            .iter()
            .any(|p| p["name"] == "tls-xray:transport" && p["value"] == "quic"),
        "QUIC protocol component must carry tls-xray:transport == quic"
    );
}

fn build_synthetic_gopclntab(magic: u32, text_start: u64, funcs: &[(&str, u32)]) -> Vec<u8> {
    let ptr_size = 8usize;
    let header_len = 8 + 8 * ptr_size; // 72 bytes
    let mut funcnames = Vec::new();
    let mut name_offsets = Vec::with_capacity(funcs.len());
    for (name, _) in funcs {
        name_offsets.push(funcnames.len() as u32);
        funcnames.extend_from_slice(name.as_bytes());
        funcnames.push(0);
    }

    let funcname_off = header_len;
    let pcln_off = (funcname_off + funcnames.len() + 7) & !7;
    let ftab_len = funcs.len() * 8 + 8; // nfunc entries + sentinel
    let mut pcln = vec![0u8; ftab_len];
    for (idx, ((_, entry_off), &name_off)) in funcs.iter().zip(&name_offsets).enumerate() {
        let func_struct_off = pcln.len() as u32;
        pcln.extend_from_slice(&entry_off.to_le_bytes());
        pcln.extend_from_slice(&(name_off as i32).to_le_bytes());
        pcln[idx * 8..idx * 8 + 4].copy_from_slice(&entry_off.to_le_bytes());
        pcln[idx * 8 + 4..idx * 8 + 8].copy_from_slice(&func_struct_off.to_le_bytes());
    }

    let mut out = vec![0u8; pcln_off + pcln.len()];
    out[0..4].copy_from_slice(&magic.to_le_bytes());
    out[4] = 0; // pad1
    out[5] = 0; // pad2
    out[6] = 1; // minLC (x86_64)
    out[7] = ptr_size as u8;
    out[8..16].copy_from_slice(&(funcs.len() as u64).to_le_bytes());
    out[16..24].copy_from_slice(&0u64.to_le_bytes()); // nfiles
    out[24..32].copy_from_slice(&text_start.to_le_bytes());
    out[32..40].copy_from_slice(&(funcname_off as u64).to_le_bytes());
    out[64..72].copy_from_slice(&(pcln_off as u64).to_le_bytes());
    out[funcname_off..funcname_off + funcnames.len()].copy_from_slice(&funcnames);
    out[pcln_off..pcln_off + pcln.len()].copy_from_slice(&pcln);
    out
}

#[test]
fn test_gopclntab_parser_go118_go120_pie_legacy_rejection_and_fuzz() {
    use tls_xray::probe::gopclntab::{
        detect_gopclntab_version, find_go_func_vaddr, GoPclntabVersion,
    };

    // 1. Go 1.20+ (0xfffffff1) non-PIE with explicit textStart
    let tab120 = build_synthetic_gopclntab(
        0xffff_fff1,
        0x0040_1000,
        &[
            ("runtime.main", 0x0000_0100),
            ("crypto/x509.ParseCertificate", 0x0012_3450),
            ("crypto/x509.ParseCertificates", 0x0012_4000),
        ],
    );
    assert_eq!(
        detect_gopclntab_version(&tab120),
        Some(GoPclntabVersion::Go120Plus)
    );
    assert_eq!(
        find_go_func_vaddr(&tab120, 0x9999_0000, "crypto/x509.ParseCertificate"),
        Some(0x0052_4450),
        "must match exact NUL-terminated function name, not ParseCertificates prefix"
    );
    assert_eq!(
        find_go_func_vaddr(&tab120, 0x9999_0000, "crypto/x509.Parse"),
        None,
        "prefix-only lookup must not match"
    );

    // 2. Go 1.18 (0xfffffff0) PIE binary with textStart == 0 -> fallback to .text sh_addr
    let tab118_pie = build_synthetic_gopclntab(
        0xffff_fff0,
        0,
        &[("crypto/x509.ParseCertificate", 0x0002_0500)],
    );
    assert_eq!(
        detect_gopclntab_version(&tab118_pie),
        Some(GoPclntabVersion::Go118)
    );
    assert_eq!(
        find_go_func_vaddr(&tab118_pie, 0x0001_0000, "crypto/x509.ParseCertificate"),
        Some(0x0003_0500),
        "PIE binary with textStart==0 must fall back to .text sh_addr"
    );

    // 3. Go 1.16 legacy (0xfffffffa) ABI0 MUST be rejected
    let tab116 = build_synthetic_gopclntab(
        0xffff_fffa,
        0x0040_1000,
        &[("crypto/x509.ParseCertificate", 0x0000_2000)],
    );
    assert_eq!(detect_gopclntab_version(&tab116), None);
    assert_eq!(
        find_go_func_vaddr(&tab116, 0x0040_1000, "crypto/x509.ParseCertificate"),
        None
    );

    // 4. Truncated & adversarial fuzz inputs must NEVER panic
    for cut in 0..tab120.len().min(96) {
        let _ = find_go_func_vaddr(&tab120[..cut], 0x1000, "crypto/x509.ParseCertificate");
    }
    let mut bad_nfunc = tab120.clone();
    bad_nfunc[8..16].copy_from_slice(&999_999u64.to_le_bytes());
    assert_eq!(
        find_go_func_vaddr(&bad_nfunc, 0x1000, "crypto/x509.ParseCertificate"),
        None
    );

    // 5. CLI QUIC rendering & JSONL export smoke check
    let mut quic_obs = TlsCryptoObservation {
        sock_cookie: 0xABCD,
        transport: Transport::Quic,
        pid: 42,
        comm: "curl".to_string(),
        cgroup_id: 1,
        container_id: Some("1234567890ab".to_string()),
        pod_uid: None,
        src_ip: Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))),
        src_port: 50000,
        dst_ip: Some(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))),
        dst_port: 443,
        first_seen_ns: 1,
        last_seen_ns: 2,
        tls_version: Some(TLS_VERSION_1_3),
        sni: Some("cloudflare.com".to_string()),
        alpn: vec!["h3".to_string()],
        cipher_suite: Some(0x1301),
        offered_groups: vec![0x11EC],
        key_share_groups: vec![0x11EC],
        offered_signature_algorithms: vec![],
        offered_pqc_signature_algorithms: vec![],
        negotiated_group: Some(0x11EC),
        ech_offered: false,
        ech_config_id: None,
        hrr_triggered: false,
        hrr_requested_group: None,
        pqc_downgrade: false,
        draft_pqc: false,
        leaf_cert: None,
        cert_source: None,
        chain_len: 0,
        cert_verify_ret: None,
        sc081: None,
        risk_level: RiskLevel::MediumHybridPartial,
        risk_reasons: vec![],
    };
    quic_obs.recompute_risk();
    let table = tls_xray::cli::render_observations_table(std::slice::from_ref(&quic_obs));
    assert!(table.contains("TLS 1.3 (QUIC)"));
    let jsonl = tls_xray::cli::render_observations_jsonl(std::slice::from_ref(&quic_obs))
        .expect("render jsonl");
    let lines: Vec<&str> = jsonl.lines().collect();
    assert_eq!(lines.len(), 1);
    let parsed: Value = serde_json::from_str(lines[0]).expect("valid JSONL line");
    assert_eq!(parsed["transport"], "quic");
}

// ---------------------------------------------------------------------------
// Stage 2 P1 Regression Tests (P1-2, P1-3, P1-4, P1-7, P1-8, P1-9, P1-10)
// ---------------------------------------------------------------------------

#[test]
fn test_p1_2_uprobe_link_registry_cap_and_liveness_eviction() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    struct TrackedLink(Arc<AtomicUsize>);
    impl Drop for TrackedLink {
        fn drop(&mut self) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    let dropped = Arc::new(AtomicUsize::new(0));
    let mut reg: UprobeLinkRegistry<TrackedLink> = UprobeLinkRegistry::new(2, 3);
    let mut cache = DiscoveryCache::new();

    // 1. Insert 1 system inode and 1 container inode; 3rd inode hits hard cap (2).
    assert!(reg.insert(
        (1, 100),
        PathBuf::from("/usr/lib64/libssl.so.3"),
        true,
        vec![TrackedLink(Arc::clone(&dropped))],
    ));
    cache.mark_attached((1, 100));

    assert!(reg.insert(
        (2, 200),
        PathBuf::from("/proc/500/root/usr/lib/libssl.so.3"),
        false,
        vec![
            TrackedLink(Arc::clone(&dropped)),
            TrackedLink(Arc::clone(&dropped)),
        ],
    ));
    cache.mark_attached((2, 200));

    assert!(!reg.can_attach(&(3, 300)));
    assert!(!reg.insert(
        (3, 300),
        PathBuf::from("/proc/501/root/usr/lib/libssl.so.3"),
        false,
        vec![TrackedLink(Arc::clone(&dropped))],
    ));
    assert_eq!(reg.len(), 2);
    assert_eq!(
        dropped.load(Ordering::SeqCst),
        1,
        "rejected link dropped immediately"
    );

    // 2. Miss 2 rounds -> not evicted yet; re-appearing on round 3 resets missed counter.
    let empty_live = HashSet::new();
    assert!(reg.record_scan_round(&empty_live).is_empty());
    assert!(reg.record_scan_round(&empty_live).is_empty());
    let mut live_with_container = HashSet::new();
    live_with_container.insert((2, 200));
    assert!(reg.record_scan_round(&live_with_container).is_empty());
    assert!(reg.contains(&(2, 200)));

    // 3. Miss 3 consecutive rounds -> container inode evicted and its 2 links dropped;
    //    system inode (1, 100) stays pinned forever.
    assert!(reg.record_scan_round(&empty_live).is_empty());
    assert!(reg.record_scan_round(&empty_live).is_empty());
    let evicted = reg.record_scan_round(&empty_live);
    assert_eq!(evicted, vec![(2, 200)]);
    assert_eq!(dropped.load(Ordering::SeqCst), 3, "2 evicted links dropped");
    assert!(
        reg.contains(&(1, 100)),
        "system library must not be evicted"
    );
    assert!(!reg.contains(&(2, 200)));

    cache.evict_inodes(&evicted, &empty_live);
    assert!(!cache.attached_inodes.contains(&(2, 200)));
    assert!(cache.attached_inodes.contains(&(1, 100)));
    assert!(reg.can_attach(&(3, 300)), "capacity freed after eviction");
}

#[test]
fn test_p1_3_quic_retry_variable_length_and_same_5tuple_second_connection() {
    // 1. QUIC Retry with variable-length ClientHello (pre-Retry CH is LONGER than post-Retry CH!)
    let dcid_initial = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08];
    let dcid_retry = [0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8];
    let scid_retry = [0x10, 0x20, 0x30, 0x40];

    let ch_pre_retry = wrap_handshake_msg(
        0x01,
        &build_client_hello_body(
            "pre-retry-longer-host.example.com",
            &["h3"],
            &[0x1302, 0x1301],
            &[TLS_VERSION_1_3],
            &[0x11EC, 0x001D],
            &[(0x11EC, 1216)],
            true,
        ),
    );
    let ch_post_retry = wrap_handshake_msg(
        0x01,
        &build_client_hello_body(
            "post-retry.example.com",
            &["h3"],
            &[0x1301],
            &[TLS_VERSION_1_3],
            &[0x11EC, 0x001D],
            &[(0x001D, 32)],
            false,
        ),
    );
    assert!(
        ch_pre_retry.len() > ch_post_retry.len() + 500,
        "post-Retry CH must be significantly shorter than pre-Retry CH to test CRYPTO offset reset"
    );
    let sh_retry = wrap_handshake_msg(
        0x02,
        &build_server_hello_body(false, 0x1301, Some(TLS_VERSION_1_3), Some((0x11EC, 1120))),
    );

    let pkt_pre = build_protected_quic_initial(
        QuicVersion::V1,
        QuicRole::Client,
        &dcid_initial,
        &dcid_initial,
        &scid_retry,
        &[],
        0,
        2,
        &build_crypto_frame(0, &ch_pre_retry[..800]),
    );
    let pkt_post = build_protected_quic_initial(
        QuicVersion::V1,
        QuicRole::Client,
        &dcid_retry,
        &dcid_retry,
        &scid_retry,
        b"retry-token-9000",
        1,
        2,
        &build_crypto_frame(0, &ch_post_retry),
    );
    let pkt_srv_retry = build_protected_quic_initial(
        QuicVersion::V1,
        QuicRole::Server,
        &dcid_retry,
        &scid_retry,
        &[0x55, 0x66],
        &[],
        0,
        2,
        &build_crypto_frame(0, &sh_retry),
    );

    let mut corr = Correlator::new();
    corr.ingest(make_event(10_000, 0x7001, 7000, EventKind::QuicTx, pkt_pre));
    corr.ingest(make_event(
        11_000,
        0x7001,
        7000,
        EventKind::QuicTx,
        pkt_post,
    ));
    corr.ingest(make_event(
        12_000,
        0x7001,
        7000,
        EventKind::QuicRx,
        pkt_srv_retry,
    ));

    let obs = corr.observations();
    assert_eq!(obs.len(), 1, "Retry must reuse same connection");
    assert_eq!(obs[0].sni.as_deref(), Some("post-retry.example.com"));
    assert_eq!(obs[0].cipher_suite, Some(0x1301));
    assert_eq!(obs[0].negotiated_group, Some(0x11EC));

    // 2. Second new QUIC connection on the EXACT SAME unconnected UDP 5-tuple with a new DCID
    let dcid_conn1 = [0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11];
    let scid_conn1 = [0xaa, 0x01, 0x02, 0x03];
    let dcid_conn2 = [0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22];
    let scid_conn2 = [0xbb, 0x01, 0x02, 0x03];

    let ch1 = wrap_handshake_msg(
        0x01,
        &build_client_hello_body(
            "first-conn.quic.example",
            &["h3"],
            &[0x1302],
            &[TLS_VERSION_1_3],
            &[0x11EC],
            &[(0x001D, 32)],
            false,
        ),
    );
    let sh1 = wrap_handshake_msg(
        0x02,
        &build_server_hello_body(false, 0x1302, Some(TLS_VERSION_1_3), Some((0x11EC, 32))),
    );
    let ch2 = wrap_handshake_msg(
        0x01,
        &build_client_hello_body(
            "second-conn.quic.example",
            &["h3"],
            &[0x1301],
            &[TLS_VERSION_1_3],
            &[0x001D],
            &[(0x001D, 32)],
            false,
        ),
    );
    let sh2 = wrap_handshake_msg(
        0x02,
        &build_server_hello_body(false, 0x1301, Some(TLS_VERSION_1_3), Some((0x001D, 32))),
    );

    let mk_unconn = |ts: u64, kind: EventKind, payload: Vec<u8>| {
        let mut ev = make_event(ts, 0x7002, 7001, kind, payload);
        ev.flags = FLAG_UDP_UNCONNECTED;
        ev
    };

    let mut corr2 = Correlator::new();
    corr2.ingest(mk_unconn(
        20_000,
        EventKind::QuicTx,
        build_protected_quic_initial(
            QuicVersion::V1,
            QuicRole::Client,
            &dcid_conn1,
            &dcid_conn1,
            &scid_conn1,
            &[],
            0,
            2,
            &build_crypto_frame(0, &ch1),
        ),
    ));
    corr2.ingest(mk_unconn(
        21_000,
        EventKind::QuicRx,
        build_protected_quic_initial(
            QuicVersion::V1,
            QuicRole::Server,
            &dcid_conn1,
            &scid_conn1,
            &[0x91, 0x92],
            &[],
            0,
            2,
            &build_crypto_frame(0, &sh1),
        ),
    ));
    corr2.ingest(mk_unconn(
        30_000,
        EventKind::QuicTx,
        build_protected_quic_initial(
            QuicVersion::V1,
            QuicRole::Client,
            &dcid_conn2,
            &dcid_conn2,
            &scid_conn2,
            &[],
            0,
            2,
            &build_crypto_frame(0, &ch2),
        ),
    ));
    corr2.ingest(mk_unconn(
        31_000,
        EventKind::QuicRx,
        build_protected_quic_initial(
            QuicVersion::V1,
            QuicRole::Server,
            &dcid_conn2,
            &scid_conn2,
            &[0x93, 0x94],
            &[],
            0,
            2,
            &build_crypto_frame(0, &sh2),
        ),
    ));

    let obs2 = corr2.observations();
    assert_eq!(
        obs2.len(),
        2,
        "second new QUIC connection on same 5-tuple must be distinct"
    );
    assert_eq!(obs2[0].sni.as_deref(), Some("first-conn.quic.example"));
    assert_eq!(obs2[0].negotiated_group, Some(0x11EC));
    assert_eq!(obs2[1].sni.as_deref(), Some("second-conn.quic.example"));
    assert_eq!(obs2[1].negotiated_group, Some(0x001D));
}

#[test]
fn test_p1_4_quic_crypto_buffer_coalesce_cap_unauth_reject_and_early_cache_cap() {
    // 1. QuicCryptoBuffer coalesces adjacent and overlapping intervals & enforces segment cap (64)
    let mut buf = QuicCryptoBuffer::new();
    assert!(buf.insert(10, b"AAAA").is_empty());
    assert!(buf.insert(14, b"BBBB").is_empty()); // adjacent -> coalesces into [10..18]
    assert_eq!(buf.segment_count(), 1);
    assert_eq!(buf.buffered_bytes(), 8);
    assert!(buf.insert(12, b"XXYYZZ").is_empty()); // overlapping -> coalesces into [10..18]
    assert_eq!(buf.segment_count(), 1);
    assert_eq!(buf.buffered_bytes(), 8);
    assert!(buf.insert(16, b"CCCC").is_empty()); // extends right -> [10..20]
    assert_eq!(buf.segment_count(), 1);
    assert_eq!(buf.buffered_bytes(), 10);

    // Fill 100 disjoint 1-byte segments -> must cap strictly at MAX_QUIC_CRYPTO_SEGMENTS (64)
    for i in 0..100u64 {
        let off = 100 + i * 3;
        assert!(buf.insert(off, b"z").is_empty());
    }
    assert_eq!(buf.segment_count(), MAX_QUIC_CRYPTO_SEGMENTS);

    // Draining offset 0..10 flushes the coalesced [10..20] block cleanly
    let drained = buf.insert(0, b"0123456789");
    assert_eq!(drained.len(), 20);
    assert_eq!(&drained[..10], b"0123456789");

    // 2. Unauthenticated/forged Client Initial packets MUST NOT allocate ConnectionState,
    //    and early/forged Server Initial cache is strictly capped at MAX_EARLY_QUIC_PACKETS (256).
    let mut corr = Correlator::new();
    for i in 0..320u64 {
        let dcid = i.to_be_bytes();
        let scid = (i + 1000).to_be_bytes();
        // Construct a syntactically valid QUIC v1 Initial header with garbage ciphertext/AEAD tag
        let mut forged = vec![0xc3, 0x00, 0x00, 0x00, 0x01, 8];
        forged.extend_from_slice(&dcid);
        forged.push(8);
        forged.extend_from_slice(&scid);
        forged.push(0); // token_len = 0
        forged.push(40); // length = 40 (>= 20)
        forged.extend(std::iter::repeat_n(0xab, 40));
        corr.ingest(make_event(
            1000 + i,
            0x8000 + i,
            8000,
            EventKind::QuicTx,
            forged,
        ));
    }
    assert_eq!(
        corr.active_count(),
        0,
        "forged/unauthenticated QUIC Initial packets must never create ConnectionState"
    );
    assert_eq!(
        corr.early_quic_cache_len(),
        MAX_EARLY_QUIC_PACKETS,
        "early QUIC packet cache must be strictly bounded at 256 FIFO slots"
    );
}

#[test]
fn test_p1_7_memory_bio_ssl_ptr_conflict_bare_ip_and_intermediate_ca_chain() {
    let mut corr = Correlator::new();

    // Connection A: SNI = alpha.example.com, ssl_ptr = 0xAAA1
    let ch_a = wrap_tls_record(
        0x16,
        0x0301,
        &wrap_handshake_msg(
            0x01,
            &build_client_hello_body(
                "alpha.example.com",
                &["h2"],
                &[0x1301],
                &[TLS_VERSION_1_3],
                &[0x11EC],
                &[(0x11EC, 32)],
                false,
            ),
        ),
    );
    let mut ev_a = make_event(1_000_000, 0x9101, 9100, EventKind::TlsTx, ch_a);
    ev_a.ssl_ptr = 0xAAA1;
    corr.ingest(ev_a);

    // 1. Hard reject ssl_ptr mismatch: orphan cert with ssl_ptr = 0xBBB2 must NOT attach to conn A (0xAAA1)
    let cert_alpha =
        generate_test_cert_der("alpha.example.com", &["alpha.example.com"], &[], false);
    let mut ev_conflict = make_event(1_001_000, 0, 9100, EventKind::X509Der, cert_alpha.clone());
    ev_conflict.ssl_ptr = 0xBBB2;
    corr.ingest(ev_conflict);
    let obs_after_conflict = corr.observations();
    assert!(
        obs_after_conflict[0].leaf_cert.is_none(),
        "non-zero mismatched ssl_ptr must be hard rejected even if SNI matches"
    );

    // 2. Bare-IP connection (no SNI): dst_ip = 198.51.100.10 must match cert with SAN IP 198.51.100.10
    //    and reject cert with SAN IP 203.0.113.99
    let mut body_no_sni = Vec::new();
    body_no_sni.extend_from_slice(&0x0303u16.to_be_bytes());
    body_no_sni.extend_from_slice(&[0x11u8; 32]);
    body_no_sni.push(0);
    body_no_sni.extend_from_slice(&2u16.to_be_bytes());
    body_no_sni.extend_from_slice(&0x1301u16.to_be_bytes());
    body_no_sni.push(1);
    body_no_sni.push(0);
    let mut exts = Vec::new();
    exts.extend_from_slice(&build_supported_groups_ext(&[0x11EC]));
    exts.extend_from_slice(&build_client_supported_versions_ext(&[TLS_VERSION_1_3]));
    exts.extend_from_slice(&build_client_key_share_ext(&[(0x11EC, 32)]));
    body_no_sni.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body_no_sni.extend_from_slice(&exts);
    let ch_bare_ip = wrap_tls_record(0x16, 0x0301, &wrap_handshake_msg(0x01, &body_no_sni));

    let mut ev_ip = make_event(2_000_000, 0x9102, 9101, EventKind::TlsTx, ch_bare_ip);
    ev_ip.ssl_ptr = 0;
    ev_ip.dst_ip = Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10)));
    corr.ingest(ev_ip);

    let wrong_ip_cert = generate_test_cert_der(
        "wrong-ip",
        &[],
        &[IpAddr::V4(Ipv4Addr::new(203, 0, 113, 99))],
        false,
    );
    let mut ev_wrong_ip = make_event(2_001_000, 0, 9101, EventKind::X509Der, wrong_ip_cert);
    ev_wrong_ip.ssl_ptr = 0;
    corr.ingest(ev_wrong_ip);

    let bare_obs = corr
        .observations()
        .into_iter()
        .find(|o| o.sock_cookie == 0x9102)
        .expect("bare-ip conn");
    assert!(
        bare_obs.leaf_cert.is_none(),
        "bare-IP connection must reject certificate whose san_ips does not contain dst_ip"
    );

    let right_ip_cert = generate_test_cert_der(
        "right-ip",
        &[],
        &[IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10))],
        false,
    );
    let mut ev_right_ip = make_event(2_002_000, 0, 9101, EventKind::X509Der, right_ip_cert);
    ev_right_ip.ssl_ptr = 0;
    corr.ingest(ev_right_ip);

    let bare_obs2 = corr
        .observations()
        .into_iter()
        .find(|o| o.sock_cookie == 0x9102)
        .expect("bare-ip conn");
    assert_eq!(
        bare_obs2
            .leaf_cert
            .as_ref()
            .and_then(|c| c.subject_cn.as_deref()),
        Some("right-ip")
    );

    // 3. Intermediate CA matching: must attach ONLY to connection whose leaf has issuer_dn == ca.subject_dn
    let mut ca_params = rcgen::CertificateParams::default();
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    ca_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "Alpha Intermediate CA");
    let ca_key = rcgen::KeyPair::generate().expect("ca key");
    let ca_cert = ca_params.self_signed(&ca_key).expect("ca self-signed");

    // Sign a leaf for conn1 with ca_cert
    let mut leaf1_params =
        rcgen::CertificateParams::new(vec!["chain1.example.com".to_string()]).expect("leaf1");
    leaf1_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "chain1.example.com");
    let leaf1_key = rcgen::KeyPair::generate().expect("leaf1 key");
    let leaf1_cert = leaf1_params
        .signed_by(&leaf1_key, &ca_cert, &ca_key)
        .expect("signed leaf1");

    // Create a second non-self-signed intermediate CA signed by an unrelated root CA
    let mut root_params = rcgen::CertificateParams::default();
    root_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    root_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "Root CA");
    let root_key = rcgen::KeyPair::generate().expect("root key");
    let root_cert = root_params.self_signed(&root_key).expect("root");

    let mut inter_params = rcgen::CertificateParams::default();
    inter_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    inter_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "Alpha Intermediate CA");
    let inter_key = rcgen::KeyPair::generate().expect("inter key");
    let inter_cert = inter_params
        .signed_by(&inter_key, &root_cert, &root_key)
        .expect("inter signed by root");

    let mut corr_ca = Correlator::new();
    let ch_c1 = wrap_tls_record(
        0x16,
        0x0301,
        &wrap_handshake_msg(
            0x01,
            &build_client_hello_body(
                "chain1.example.com",
                &["h2"],
                &[0x1301],
                &[TLS_VERSION_1_3],
                &[0x11EC],
                &[(0x11EC, 32)],
                false,
            ),
        ),
    );
    let ch_c2 = wrap_tls_record(
        0x16,
        0x0301,
        &wrap_handshake_msg(
            0x01,
            &build_client_hello_body(
                "other.example.com",
                &["h2"],
                &[0x1301],
                &[TLS_VERSION_1_3],
                &[0x11EC],
                &[(0x11EC, 32)],
                false,
            ),
        ),
    );
    let mut ev1 = make_event(3_000_000, 0x9201, 9200, EventKind::TlsTx, ch_c1);
    ev1.ssl_ptr = 0;
    let mut ev2 = make_event(3_000_500, 0x9202, 9200, EventKind::TlsTx, ch_c2);
    ev2.ssl_ptr = 0;
    corr_ca.ingest(ev1);
    corr_ca.ingest(ev2);

    // Attach leaf1 to chain1.example.com
    let mut ev_leaf1 = make_event(
        3_001_000,
        0,
        9200,
        EventKind::X509Der,
        leaf1_cert.der().to_vec(),
    );
    ev_leaf1.ssl_ptr = 0;
    ev_leaf1.cert_source = CertSource::GoX509;
    corr_ca.ingest(ev_leaf1);

    // Emit intermediate CA (timestamp closer to ev2 than ev1!) -> MUST still attach ONLY to ev1 via issuer_dn!
    let mut ev_inter = make_event(
        3_000_600,
        0,
        9200,
        EventKind::X509Der,
        inter_cert.der().to_vec(),
    );
    ev_inter.ssl_ptr = 0;
    ev_inter.cert_source = CertSource::GoX509;
    corr_ca.ingest(ev_inter);

    let obs_ca = corr_ca.observations();
    let o1 = obs_ca.iter().find(|o| o.sock_cookie == 0x9201).expect("o1");
    let o2 = obs_ca.iter().find(|o| o.sock_cookie == 0x9202).expect("o2");
    assert_eq!(
        o1.chain_len, 2,
        "intermediate CA must attach to owning chain1 connection"
    );
    assert_eq!(
        o2.chain_len, 0,
        "intermediate CA must NOT bleed into unrelated same-PID connection"
    );
}

#[test]
fn test_p1_8_write_cbom_atomic_tmp_paths_and_replacement() {
    let pid = std::process::id();
    assert_eq!(
        atomic_tmp_path(Path::new("cbom")),
        PathBuf::from(format!("cbom.tmp.{pid}"))
    );
    assert_eq!(
        atomic_tmp_path(Path::new("prod.2026.cbom.json")),
        PathBuf::from(format!("prod.2026.cbom.json.tmp.{pid}"))
    );
    assert_ne!(
        atomic_tmp_path(Path::new("report.json")),
        atomic_tmp_path(Path::new("report.cbom")),
        "same prefix with different extensions must never collide"
    );

    let tmp_dir = std::env::temp_dir().join(format!("tls_xray_p1_8_test_{pid}"));
    std::fs::create_dir_all(&tmp_dir).expect("create temp dir");

    for fname in [
        "cbom_noext",
        "multi.dot.cbom.json",
        "same.json",
        "same.cbom",
    ] {
        let p = tmp_dir.join(fname);
        // First write
        write_cbom_atomic(&p, &[]).expect("initial atomic write");
        assert!(p.exists());
        assert!(
            !atomic_tmp_path(&p).exists(),
            "no stale tmp file left behind"
        );
        // Second write (atomic replacement over existing file)
        write_cbom_atomic(&p, &[]).expect("replacement atomic write");
        let parsed: Value =
            serde_json::from_str(&std::fs::read_to_string(&p).expect("read written CBOM"))
                .expect("valid JSON");
        assert_eq!(parsed["bomFormat"], "CycloneDX");
        assert_eq!(parsed["specVersion"], "1.6");
    }

    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[test]
fn test_p1_9_quantum_safe_requires_both_sig_and_pubkey_pqc() {
    let now = Utc.with_ymd_and_hms(2026, 6, 1, 0, 0, 0).unwrap();
    let cert_pqc_sig_classical_pk = ParsedCertificate {
        sha256_fingerprint: "11".repeat(32),
        subject_dn: "CN=hybrid-cert.example.com".to_string(),
        subject_cn: Some("hybrid-cert.example.com".to_string()),
        issuer_dn: "CN=PQC Issuing CA".to_string(),
        issuer_cn: Some("PQC Issuing CA".to_string()),
        san_dns: vec!["hybrid-cert.example.com".to_string()],
        san_ips: vec![],
        not_before: now - Duration::days(1),
        not_after: now + Duration::days(30),
        is_ca: false,
        is_self_signed: false,
        has_ct_scts: false,
        has_cabf_policy_oid: false,
        sig_alg_oid: "2.16.840.1.101.3.4.3.18".to_string(),
        sig_alg_name: "ML-DSA-65".to_string(),
        sig_alg_is_pqc: true,
        sig_alg_is_weak: false,
        sig_alg_quantum_level: 3,
        pubkey_oid: "1.2.840.10045.2.1".to_string(),
        pubkey_alg_name: "ECDSA-P-256".to_string(),
        pubkey_bits: Some(256),
        pubkey_is_pqc: false,
        pubkey_is_weak: false,
        pubkey_quantum_level: 0,
        der_len: 1200,
    };
    let sc = evaluate_sc081(&cert_pqc_sig_classical_pk, CertSource::PeerD2i, 0, now);

    let obs_partial = TlsCryptoObservation {
        sock_cookie: 0x9901,
        transport: Transport::Tcp,
        pid: 9900,
        comm: "openssl".to_string(),
        cgroup_id: 1,
        container_id: None,
        pod_uid: None,
        src_ip: None,
        src_port: 12345,
        dst_ip: None,
        dst_port: 443,
        first_seen_ns: 1,
        last_seen_ns: 2,
        tls_version: Some(TLS_VERSION_1_3),
        sni: Some("hybrid-cert.example.com".to_string()),
        alpn: vec!["h2".to_string()],
        cipher_suite: Some(0x1302),
        offered_groups: vec![0x11EC],
        key_share_groups: vec![0x11EC],
        offered_signature_algorithms: vec![],
        offered_pqc_signature_algorithms: vec![],
        negotiated_group: Some(0x11EC),
        ech_offered: false,
        ech_config_id: None,
        hrr_triggered: false,
        hrr_requested_group: None,
        pqc_downgrade: false,
        draft_pqc: false,
        leaf_cert: Some(cert_pqc_sig_classical_pk.clone()),
        cert_source: Some(CertSource::PeerD2i),
        chain_len: 1,
        cert_verify_ret: Some(1),
        sc081: Some(sc),
        risk_level: RiskLevel::QuantumSafe,
        risk_reasons: vec![],
    };

    let (lvl_partial, reasons_partial) = evaluate_risk(&obs_partial);
    assert_eq!(lvl_partial, RiskLevel::MediumHybridPartial);
    assert!(reasons_partial.iter().any(|r| r.contains("public key")));
    assert_eq!(
        classify_risk_level_ref(
            obs_partial.tls_version,
            obs_partial.cipher_suite,
            obs_partial.negotiated_group,
            obs_partial.pqc_downgrade,
            obs_partial.draft_pqc,
            obs_partial.leaf_cert.as_ref(),
            obs_partial.cert_source,
            obs_partial.cert_verify_ret,
            obs_partial.sc081.as_ref(),
        ),
        RiskLevel::MediumHybridPartial
    );

    let mut obs_full = obs_partial;
    if let Some(ref mut c) = obs_full.leaf_cert {
        c.pubkey_oid = "2.16.840.1.101.3.4.3.18".to_string();
        c.pubkey_alg_name = "ML-DSA-65".to_string();
        c.pubkey_is_pqc = true;
        c.pubkey_quantum_level = 3;
    }
    let (lvl_full, _) = evaluate_risk(&obs_full);
    assert_eq!(lvl_full, RiskLevel::QuantumSafe);
    assert_eq!(
        classify_risk_level_ref(
            obs_full.tls_version,
            obs_full.cipher_suite,
            obs_full.negotiated_group,
            obs_full.pqc_downgrade,
            obs_full.draft_pqc,
            obs_full.leaf_cert.as_ref(),
            obs_full.cert_source,
            obs_full.cert_verify_ret,
            obs_full.sc081.as_ref(),
        ),
        RiskLevel::QuantumSafe
    );
}

#[test]
fn test_p1_10_discovery_tls_lib_whitelist_and_negatives() {
    let positives = [
        "libssl.so",
        "libssl.so.3",
        "libssl.so.1.1",
        "libssl.so.4",
        "libssl.so.4.0",
        "libssl-4_0.so.4",
        "libcrypto.so",
        "libcrypto.so.3",
        "libcrypto.so.4",
        "libcrypto.so.4.0",
        "libssl-3f9b2a1c.so.3",
        "libssl-1_1.so",
        "libcrypto-deadbeef.so.3",
        "libboringssl.so",
        "libboringssl.so.0",
        "libboringssl-1.2.so",
        "libaws-lc.so",
        "libaws-lc.so.1",
        "libaws-lc-crypto.so.1",
        "libnetty_tcnative_linux_x86_64.so",
        "libnetty_tcnative_openssl_static_linux_aarch_64.so.2",
        "_ssl.cpython-312-x86_64-linux-gnu.so",
        "_ssl.cpython-313-aarch64-linux-gnu.so",
    ];
    for name in positives {
        assert!(is_tls_lib_name(name), "expected positive match for {name}");
        assert!(is_tls_lib_filename(Path::new(&format!("/usr/lib/{name}"))));
    }

    // OpenSSL 4.0 / 3.x GNU symbol version suffix stripping regression checks
    assert_eq!(
        strip_elf_symbol_version("SSL_do_handshake@@OPENSSL_4.0.0"),
        "SSL_do_handshake"
    );
    assert_eq!(
        strip_elf_symbol_version("d2i_X509@@OPENSSL_4.0.0"),
        "d2i_X509"
    );
    assert_eq!(
        strip_elf_symbol_version("X509_verify_cert@OPENSSL_3.0.0"),
        "X509_verify_cert"
    );
    assert_eq!(strip_elf_symbol_version("SSL_connect"), "SSL_connect");

    let negatives = [
        "libc.so.6",
        "libssl.a",
        "libssl-foo.txt",
        "libssl2.so",
        "libcrypto_custom.so",
        "libboringssl_unrelated.so",
        "libaws_lc.so",
        "not_libssl.so",
        "_ssl.py",
        "_ssl.cpython-312.pyc",
        "libnetty_tcnative_.so",
    ];
    for name in negatives {
        assert!(!is_tls_lib_name(name), "expected negative match for {name}");
    }
}

// ---------------------------------------------------------------------------
// P2 Regression Tests (P2-2 .. P2-6)
// ---------------------------------------------------------------------------

#[test]
fn test_p2_2_elf_host_arch_endian_validation_and_read_budget() {
    let make_ehdr = |class: u8, data: u8, machine: u16| -> [u8; 64] {
        let mut hdr = [0u8; 64];
        hdr[0..4].copy_from_slice(b"\x7fELF");
        hdr[4] = class;
        hdr[5] = data;
        let mb = if data == 1 {
            machine.to_le_bytes()
        } else {
            machine.to_be_bytes()
        };
        hdr[18] = mb[0];
        hdr[19] = mb[1];
        hdr
    };

    // Valid x86_64 LE and aarch64 LE headers pass matching hosts
    assert!(validate_elf_host_header(
        &make_ehdr(2, 1, ELF_MACHINE_X86_64),
        ELF_MACHINE_X86_64,
        true
    )
    .is_ok());
    assert!(validate_elf_host_header(
        &make_ehdr(2, 1, ELF_MACHINE_AARCH64),
        ELF_MACHINE_AARCH64,
        true
    )
    .is_ok());

    // Architecture mismatch rejected (aarch64 binary on x86_64 host)
    assert!(validate_elf_host_header(
        &make_ehdr(2, 1, ELF_MACHINE_AARCH64),
        ELF_MACHINE_X86_64,
        true
    )
    .is_err());
    // Big-endian mismatch rejected on little-endian host
    assert!(validate_elf_host_header(
        &make_ehdr(2, 2, ELF_MACHINE_X86_64),
        ELF_MACHINE_X86_64,
        true
    )
    .is_err());
    // 32-bit ELF rejected
    assert!(validate_elf_host_header(
        &make_ehdr(1, 1, ELF_MACHINE_X86_64),
        ELF_MACHINE_X86_64,
        true
    )
    .is_err());

    // Cumulative read budget prevents ~96 MiB multi-section OOM
    let mut budget = ElfReadBudget::new(MAX_ELF_TOTAL_READ_BYTES);
    assert!(budget.consume(24 * 1024 * 1024).is_ok());
    assert!(budget.consume(20 * 1024 * 1024).is_ok());
    assert!(
        budget.consume(8 * 1024 * 1024).is_err(),
        "cumulative ELF reads > 48 MiB must be rejected"
    );
    assert!(budget.remaining() == 4 * 1024 * 1024);
}

#[test]
fn test_p2_3_orphan_pid_bucketing_and_metrics_slowloris_resilience() {
    // Part A: High orphan volume across many PIDs still matches target PID cleanly & stays bounded
    let mut corr = Correlator::new();
    let mut leaf_params =
        rcgen::CertificateParams::new(vec!["bucket-target.example.com".to_string()]).unwrap();
    leaf_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "bucket-target.example.com");
    let leaf_kp = rcgen::KeyPair::generate().unwrap();
    let leaf_der = leaf_params.self_signed(&leaf_kp).unwrap().der().to_vec();

    // Flood 600 unrelated orphans across 200 distinct PIDs
    for i in 0u32..600 {
        let mut ev = make_event(
            10_000_000 + i as u64,
            0,
            20_000 + (i % 200),
            EventKind::X509Verify,
            vec![],
        );
        ev.verify_ret = 1;
        corr.ingest(ev);
    }
    assert_eq!(corr.pending_orphan_count(), 600);

    // Push target PID orphan DER before ClientHello arrives
    let mut ev_der = make_event(10_001_000, 0, 55_555, EventKind::X509Der, leaf_der);
    ev_der.cert_source = CertSource::GoX509;
    corr.ingest(ev_der);
    assert_eq!(corr.pending_orphan_count(), 601);

    let ch = wrap_tls_record(
        0x16,
        0x0301,
        &wrap_handshake_msg(
            0x01,
            &build_client_hello_body(
                "bucket-target.example.com",
                &["h2"],
                &[0x1301],
                &[TLS_VERSION_1_3],
                &[0x11EC],
                &[(0x11EC, 32)],
                false,
            ),
        ),
    );
    corr.ingest(make_event(
        10_001_500,
        0xABCD_5555,
        55_555,
        EventKind::TlsTx,
        ch,
    ));
    assert_eq!(corr.pending_orphan_count(), 600);

    let target_obs = corr
        .observations()
        .into_iter()
        .find(|o| o.sock_cookie == 0xABCD_5555)
        .expect("target conn");
    assert_eq!(
        target_obs
            .leaf_cert
            .as_ref()
            .and_then(|c| c.subject_cn.as_deref()),
        Some("bucket-target.example.com")
    );

    // Part B: 5 concurrent slowloris connections must NOT block /healthz or /metrics
    let srv = MetricsServer::start("127.0.0.1:0".parse().unwrap()).expect("start metrics server");
    let addr = srv.local_addr();
    let _slow_conns: Vec<TcpStream> = (0..5)
        .map(|_| {
            let s = TcpStream::connect(addr).expect("connect slowloris");
            s.set_read_timeout(Some(StdDuration::from_secs(2))).unwrap();
            s
        })
        .collect();

    let start = std::time::Instant::now();
    let mut fast = TcpStream::connect(addr).expect("connect healthz");
    fast.set_read_timeout(Some(StdDuration::from_secs(2)))
        .unwrap();
    fast.write_all(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .unwrap();
    let mut resp = String::new();
    fast.read_to_string(&mut resp).unwrap();
    assert!(
        resp.starts_with("HTTP/1.1 200 OK"),
        "unexpected /healthz response: {resp}"
    );
    assert!(
        start.elapsed() < StdDuration::from_millis(1200),
        "/healthz was blocked by slowloris connections ({:?})",
        start.elapsed()
    );
}

#[test]
fn test_p2_4_cyclonedx_16_quantum_levels_rcm_and_ecdsa_curve() {
    let now = Utc.with_ymd_and_hms(2026, 6, 1, 0, 0, 0).unwrap();
    let mut ec_params =
        rcgen::CertificateParams::new(vec!["ecdsa-rcm.example.com".to_string()]).unwrap();
    ec_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "ecdsa-rcm.example.com");
    ec_params.not_before = rcgen::date_time_ymd(2026, 5, 25);
    ec_params.not_after = rcgen::date_time_ymd(2026, 7, 1);
    let ec_kp = rcgen::KeyPair::generate().unwrap();
    let ecdsa_der = ec_params.self_signed(&ec_kp).unwrap().der().to_vec();
    let ecdsa_cert = parse_x509_der(&ecdsa_der).expect("parse ECDSA P-256 cert");
    assert_eq!(ecdsa_cert.pubkey_alg_name, "ECDSA-P-256");

    let sc = evaluate_sc081(&ecdsa_cert, CertSource::PeerD2i, 0, now);
    let make_obs = |cookie: u64, cipher_suite: u16| -> TlsCryptoObservation {
        let mut obs = TlsCryptoObservation {
            sock_cookie: cookie,
            transport: Transport::Tcp,
            pid: 4242,
            comm: "curl".to_string(),
            cgroup_id: 1,
            container_id: None,
            pod_uid: None,
            src_ip: Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))),
            src_port: 50000,
            dst_ip: Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))),
            dst_port: 443,
            first_seen_ns: 1,
            last_seen_ns: 2,
            tls_version: Some(TLS_VERSION_1_3),
            sni: Some("ecdsa-rcm.example.com".to_string()),
            alpn: vec!["h2".to_string()],
            cipher_suite: Some(cipher_suite),
            offered_groups: vec![0x11EC],
            key_share_groups: vec![0x11EC],
            offered_signature_algorithms: vec![0x0403, 0x0905],
            offered_pqc_signature_algorithms: vec!["ML-DSA-65".to_string()],
            negotiated_group: Some(0x11EC),
            ech_offered: false,
            ech_config_id: None,
            hrr_triggered: false,
            hrr_requested_group: None,
            pqc_downgrade: false,
            draft_pqc: false,
            leaf_cert: Some(ecdsa_cert.clone()),
            cert_source: Some(CertSource::PeerD2i),
            chain_len: 1,
            cert_verify_ret: Some(1),
            sc081: Some(sc),
            risk_level: RiskLevel::MediumHybridPartial,
            risk_reasons: vec![],
        };
        obs.recompute_risk();
        obs
    };

    // Include AES-256-GCM+SHA-384 (0x1302) AND ChaCha20-Poly1305+SHA-256 (0x1303)
    let obs_list = vec![make_obs(0x4001, 0x1302), make_obs(0x4002, 0x1303)];
    let json = export_cbom_json(&obs_list).expect("export CBOM");
    let root: Value = serde_json::from_str(&json).expect("valid JSON");

    // 100% official OWASP CycloneDX 1.6 full schema validation
    validate_official_cyclonedx_16_cbom(&root);

    let comps = root["components"].as_array().expect("components");
    let find_comp = |name: &str| {
        comps
            .iter()
            .find(|c| c["name"].as_str() == Some(name))
            .unwrap_or_else(|| panic!("missing component {name}"))
    };

    assert_eq!(
        find_comp("AES-256-GCM")["cryptoProperties"]["algorithmProperties"]
            ["nistQuantumSecurityLevel"]
            .as_u64(),
        Some(5)
    );
    assert_eq!(
        find_comp("ChaCha20-Poly1305")["cryptoProperties"]["algorithmProperties"]
            ["nistQuantumSecurityLevel"]
            .as_u64(),
        Some(5)
    );
    assert_eq!(
        find_comp("SHA-384")["cryptoProperties"]["algorithmProperties"]["nistQuantumSecurityLevel"]
            .as_u64(),
        Some(4)
    );

    // ECDSA public-key algorithm must carry standard CycloneDX curve = "secp256r1"
    let pk_alg = find_comp("ECDSA-P-256");
    assert_eq!(
        pk_alg["cryptoProperties"]["algorithmProperties"]["curve"].as_str(),
        Some("secp256r1")
    );

    // Certificate `subjectPublicKeyRef` must point to a `related-crypto-material` component
    let cert_comp = comps
        .iter()
        .find(|c| c["cryptoProperties"]["assetType"] == "certificate")
        .expect("certificate component");
    let spk_ref = cert_comp["cryptoProperties"]["certificateProperties"]["subjectPublicKeyRef"]
        .as_str()
        .expect("subjectPublicKeyRef");
    let rcm_comp = comps
        .iter()
        .find(|c| c["bom-ref"].as_str() == Some(spk_ref))
        .expect("related-crypto-material component referenced by subjectPublicKeyRef");
    assert_eq!(
        rcm_comp["cryptoProperties"]["assetType"].as_str(),
        Some("related-crypto-material")
    );
    assert_eq!(
        rcm_comp["cryptoProperties"]["relatedCryptoMaterialProperties"]["type"].as_str(),
        Some("public-key")
    );
    assert_eq!(
        rcm_comp["cryptoProperties"]["relatedCryptoMaterialProperties"]["algorithmRef"].as_str(),
        pk_alg["bom-ref"].as_str()
    );
}

#[test]
fn test_p2_5_client_hello_pqc_signature_schemes_mldsa() {
    assert!(is_pqc_signature_scheme(0x0904));
    assert!(is_pqc_signature_scheme(0x0905));
    assert!(is_pqc_signature_scheme(0x0906));
    assert!(!is_pqc_signature_scheme(0x0403));
    assert_eq!(lookup_signature_scheme(0x0904).unwrap().name, "ML-DSA-44");
    assert_eq!(lookup_signature_scheme(0x0905).unwrap().name, "ML-DSA-65");
    assert_eq!(lookup_signature_scheme(0x0906).unwrap().name, "ML-DSA-87");
    assert_eq!(signature_scheme_display(0x0906), "ML-DSA-87");

    // Build ClientHello with signature_algorithms extension (0x000d) advertising ML-DSA-44/65/87
    let mut ch_body = build_client_hello_body(
        "mldsa-sig.example.com",
        &["h2"],
        &[0x1302],
        &[TLS_VERSION_1_3],
        &[0x11EC],
        &[(0x11EC, 32)],
        false,
    );
    // Append signature_algorithms extension (type 0x000d) into the existing extensions block
    let schemes: [u16; 4] = [0x0403, 0x0904, 0x0905, 0x0906];
    let mut sig_ext = Vec::new();
    sig_ext.extend_from_slice(&0x000du16.to_be_bytes());
    let list_len = (schemes.len() * 2) as u16;
    sig_ext.extend_from_slice(&(list_len + 2).to_be_bytes());
    sig_ext.extend_from_slice(&list_len.to_be_bytes());
    for s in schemes {
        sig_ext.extend_from_slice(&s.to_be_bytes());
    }
    // Locate extensions length field at end of ClientHello fixed fields
    let mut pos = 2 + 32; // version + random
    let sid_len = ch_body[pos] as usize;
    pos += 1 + sid_len;
    let cs_len = u16::from_be_bytes([ch_body[pos], ch_body[pos + 1]]) as usize;
    pos += 2 + cs_len;
    let comp_len = ch_body[pos] as usize;
    pos += 1 + comp_len;
    let old_ext_len = u16::from_be_bytes([ch_body[pos], ch_body[pos + 1]]);
    let new_ext_len = old_ext_len + sig_ext.len() as u16;
    ch_body[pos..pos + 2].copy_from_slice(&new_ext_len.to_be_bytes());
    ch_body.extend_from_slice(&sig_ext);

    let ch_rec = wrap_tls_record(0x16, 0x0301, &wrap_handshake_msg(0x01, &ch_body));
    let mut corr = Correlator::new();
    corr.ingest(make_event(1_000, 0x7777, 777, EventKind::TlsTx, ch_rec));

    let obs = corr.observations();
    assert_eq!(obs.len(), 1);
    assert_eq!(
        obs[0].offered_signature_algorithms,
        vec![0x0403, 0x0904, 0x0905, 0x0906]
    );
    assert_eq!(
        obs[0].offered_pqc_signature_algorithms,
        vec!["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"]
    );
}

#[test]
fn test_p2_6_correlator_metrics_parity_invalid_dates_and_tick_eviction() {
    let now = Utc.with_ymd_and_hms(2026, 6, 1, 0, 0, 0).unwrap();
    let mut corr = Correlator::new().with_ttls(5_000, 10_000);

    // 1. Verify-only connection (cert_verify_ret present, no handshake/cert) must be counted in BOTH
    let mut ev_vfy = make_event(1_000, 0x6001, 600, EventKind::X509Verify, vec![]);
    ev_vfy.verify_ret = 0;
    corr.ingest(ev_vfy);

    // 2. Certificate with inverted validity dates (InvalidDates -> counts as sc081_active_violations)
    let mut inv_params =
        rcgen::CertificateParams::new(vec!["inv-dates.example.com".to_string()]).unwrap();
    inv_params.not_before = rcgen::date_time_ymd(2026, 8, 1);
    inv_params.not_after = rcgen::date_time_ymd(2026, 5, 1);
    let inv_kp = rcgen::KeyPair::generate().unwrap();
    let inv_der = inv_params.self_signed(&inv_kp).unwrap().der().to_vec();
    corr.ingest(make_event(1_100, 0x6002, 601, EventKind::X509Der, inv_der));

    let obs = corr.observations_at(now);
    let snap_direct = corr.metrics_snapshot_at(now, ProbeStats::default());
    let snap_from_obs = MetricsSnapshot::from_observations(&obs, ProbeStats::default());

    assert_eq!(obs.len(), 2);
    assert_eq!(snap_direct.total_connections, obs.len() as u64);
    assert_eq!(snap_direct.critical, snap_from_obs.critical);
    assert_eq!(snap_direct.sc081_active_violations, 1);
    assert_eq!(snap_from_obs.sc081_active_violations, 1);

    // 3. Explicit tick eviction removes stale incomplete connections without needing new traffic
    corr.evict_expired_at(10_000);
    assert_eq!(corr.active_count(), 0);
}

#[test]
fn test_p2_6_truncated_event_counter_and_cli_cbom_interval_validation() {
    let before = truncated_ringbuf_event_count();
    // Short header (< 112B)
    assert!(decode_ringbuf_event_ref(&[0u8; 32]).is_none());
    let after_short = truncated_ringbuf_event_count();
    assert!(after_short > before);

    // Header declaring data_len = 500 when only 4 bytes follow
    let hdr = RawEventHdr {
        ts_ns: 1,
        sock_cookie: 0x1234,
        cgroup_id: 1,
        ssl_ptr: 0,
        kind: EV_TLS_TX,
        pid: 1,
        tid: 1,
        data_len: 500,
        verify_ret: 0,
        src_port: 1000,
        dst_port: 443,
        ip_family: AF_INET_VAL,
        cert_source: CERT_SRC_PEER_D2I,
        cert_index: 0,
        flags: 0,
        src_ip: [0; 16],
        dst_ip: [0; 16],
        comm: [0; 16],
        _pad: 0,
    };
    let mut raw = Vec::with_capacity(116);
    let hdr_bytes = unsafe {
        std::slice::from_raw_parts(
            (&hdr as *const RawEventHdr) as *const u8,
            std::mem::size_of::<RawEventHdr>(),
        )
    };
    raw.extend_from_slice(hdr_bytes);
    raw.extend_from_slice(&[0x16, 0x03, 0x01, 0x00]);
    let decoded = decode_ringbuf_event_ref(&raw).expect("clamped decode still succeeds");
    assert_eq!(decoded.payload.len(), 4);
    assert!(truncated_ringbuf_event_count() > after_short);

    // CLI --cbom-interval validation: requires --cbom AND must be > 0
    assert!(
        Cli::try_parse_from(["tls-xray", "scan", "--cbom-interval", "30s"]).is_err(),
        "--cbom-interval without --cbom must fail"
    );
    assert!(
        Cli::try_parse_from([
            "tls-xray",
            "scan",
            "--cbom",
            "out.json",
            "--cbom-interval",
            "0s"
        ])
        .is_err(),
        "--cbom-interval 0s must fail"
    );
    assert!(
        Cli::try_parse_from([
            "tls-xray",
            "scan",
            "--cbom",
            "out.json",
            "--cbom-interval",
            "30s"
        ])
        .is_ok(),
        "valid --cbom + --cbom-interval must succeed"
    );
}

// ---------------------------------------------------------------------------
// Round 3 Regression Tests: P1-1, P1-3, P1-4, P2-1, P2-5, P2-7, P2-8, P2-9
// ---------------------------------------------------------------------------

#[test]
fn test_r3_p1_1_quic_forged_retry_loop_cid_map_bounded() {
    let ch_hs = wrap_handshake_msg(
        0x01,
        &build_client_hello_body(
            "retry-dos.example.com",
            &["h3"],
            &[0x1302],
            &[TLS_VERSION_1_3],
            &[0x11EC, 0x001D],
            &[(0x11EC, 64)],
            false,
        ),
    );
    let crypto_frame = build_crypto_frame(0, &ch_hs);

    let max_conns = 8usize;
    let mut corr = Correlator::with_limits(max_conns, 10);

    // Legitimate first Client Initial
    let orig_dcid = [0x10u8; 8];
    let orig_scid = [0x20u8; 8];
    let pkt0 = build_protected_quic_initial(
        QuicVersion::V1,
        QuicRole::Client,
        &orig_dcid,
        &orig_dcid,
        &orig_scid,
        &[],
        0,
        2,
        &crypto_frame,
    );
    corr.ingest(make_event(10_000, 0x9901, 5001, EventKind::QuicTx, pkt0));
    assert_eq!(corr.active_count(), 1);

    // Flood 300 forged Retry packets with random DCIDs + same SCID + non-empty token on same 5-tuple
    for i in 1u32..=300 {
        let mut fake_dcid = [0u8; 8];
        fake_dcid[0..4].copy_from_slice(&i.to_be_bytes());
        fake_dcid[4..8].copy_from_slice(&0xDEAD_BEEFu32.to_be_bytes());
        let pkt = build_protected_quic_initial(
            QuicVersion::V1,
            QuicRole::Client,
            &fake_dcid,
            &fake_dcid,
            &orig_scid,
            b"forged-retry-token",
            i as u64,
            2,
            &crypto_frame,
        );
        corr.ingest(make_event(
            10_000 + (i as u64) * 100,
            0x9901,
            5001,
            EventKind::QuicTx,
            pkt,
        ));
    }

    // Hard memory invariants: both active connections and quic_cid_to_flow remain strictly bounded!
    assert!(
        corr.active_count() <= max_conns,
        "active_count {} exceeded max_conns {}",
        corr.active_count(),
        max_conns
    );
    assert!(
        corr.quic_cid_index_len() <= max_conns * 4,
        "quic_cid_to_flow len {} exceeded hard cap {}",
        corr.quic_cid_index_len(),
        max_conns * 4
    );

    // Also verify single-tracker RFC 9000 §8.1 single-Retry enforcement directly
    let mut tracker = QuicInitialTracker::new();
    let init_pkt = build_protected_quic_initial(
        QuicVersion::V1,
        QuicRole::Client,
        &orig_dcid,
        &orig_dcid,
        &orig_scid,
        &[],
        0,
        2,
        &crypto_frame,
    );
    let out0 = tracker.ingest(true, &init_pkt);
    assert!(out0.authenticated);
    assert!(!out0.retry_reset);
    assert!(!tracker.retry_seen());

    // 1st Retry (same SCID, non-empty token) succeeds once
    let retry1 = build_protected_quic_initial(
        QuicVersion::V1,
        QuicRole::Client,
        &[0x31u8; 8],
        &[0x31u8; 8],
        &orig_scid,
        b"retry-tok-1",
        1,
        2,
        &crypto_frame,
    );
    let out1 = tracker.ingest(true, &retry1);
    assert!(out1.authenticated);
    assert!(out1.retry_reset);
    assert!(tracker.retry_seen());

    // 2nd forged Retry on same connection is strictly rejected!
    let retry2 = build_protected_quic_initial(
        QuicVersion::V1,
        QuicRole::Client,
        &[0x32u8; 8],
        &[0x32u8; 8],
        &orig_scid,
        b"retry-tok-2",
        2,
        2,
        &crypto_frame,
    );
    let out2 = tracker.ingest(true, &retry2);
    assert!(!out2.authenticated);
    assert!(!out2.retry_reset);
    assert_eq!(
        tracker.latest_client_initial_dcid(),
        Some([0x31u8; 8].as_slice())
    );
}

#[test]
fn test_r3_p1_3_quic_early_server_initial_0b_scid_and_new_token() {
    let make_ch = |sni: &str| {
        build_crypto_frame(
            0,
            &wrap_handshake_msg(
                0x01,
                &build_client_hello_body(
                    sni,
                    &["h3"],
                    &[0x1302],
                    &[TLS_VERSION_1_3],
                    &[0x11EC, 0x001D],
                    &[(0x11EC, 64)],
                    false,
                ),
            ),
        )
    };
    let make_sh = |group: u16| {
        build_crypto_frame(
            0,
            &wrap_handshake_msg(
                0x02,
                &build_server_hello_body(false, 0x1302, Some(TLS_VERSION_1_3), Some((group, 32))),
            ),
        )
    };

    // --- Scenario A: Early Server Initial for Conn 2 arrives while Conn 1 is active on same base_key ---
    let mut corr = Correlator::new();
    let c1_dcid = [0xA1u8; 8];
    let c1_scid = [0xB1u8; 8];
    let c2_dcid = [0xA2u8; 8];
    let c2_scid = [0xB2u8; 8];

    let c1_cli = build_protected_quic_initial(
        QuicVersion::V1,
        QuicRole::Client,
        &c1_dcid,
        &c1_dcid,
        &c1_scid,
        &[],
        0,
        2,
        &make_ch("conn1.example.com"),
    );
    let c2_cli = build_protected_quic_initial(
        QuicVersion::V1,
        QuicRole::Client,
        &c2_dcid,
        &c2_dcid,
        &c2_scid,
        &[],
        0,
        2,
        &make_ch("conn2.example.com"),
    );
    let c2_srv = build_protected_quic_initial(
        QuicVersion::V1,
        QuicRole::Server,
        &c2_dcid,
        &c2_scid,
        &[0xC2u8; 8],
        &[],
        0,
        2,
        &make_sh(0x11EC),
    );

    corr.ingest(make_event(
        1_000_000,
        0x8801,
        6001,
        EventKind::QuicTx,
        c1_cli,
    ));
    // Conn 2 Server Initial arrives EARLY before Conn 2 Client Initial!
    corr.ingest(make_event(
        5_000_000,
        0x8801,
        6001,
        EventKind::QuicRx,
        c2_srv,
    ));

    // Conn 1's last_seen_ns must NOT have been refreshed to 5_000_000 by Conn 2's unauthenticated Server Initial!
    let obs_mid = corr.observations();
    assert_eq!(obs_mid.len(), 1);
    assert_eq!(obs_mid[0].sni.as_deref(), Some("conn1.example.com"));
    assert_eq!(obs_mid[0].last_seen_ns, 1_000_000);
    assert_eq!(corr.early_quic_cache_len(), 1);

    // Now Conn 2 Client Initial arrives -> replays buffered early Server Initial cleanly!
    corr.ingest(make_event(
        5_500_000,
        0x8801,
        6001,
        EventKind::QuicTx,
        c2_cli,
    ));
    let obs_after = corr.observations();
    assert_eq!(obs_after.len(), 2);
    let o2 = obs_after
        .iter()
        .find(|o| o.sni.as_deref() == Some("conn2.example.com"))
        .expect("conn2 present");
    assert_eq!(o2.negotiated_group, Some(0x11EC));

    // --- Scenario B: 0-byte Client SCID concurrent interleaving ---
    let mut corr_0b = Correlator::new();
    let z1_dcid = [0xD1u8; 8];
    let z2_dcid = [0xD2u8; 8];

    let z1_cli = build_protected_quic_initial(
        QuicVersion::V1,
        QuicRole::Client,
        &z1_dcid,
        &z1_dcid,
        &[],
        &[],
        0,
        2,
        &make_ch("zero-scid-1.example.com"),
    );
    let z2_cli = build_protected_quic_initial(
        QuicVersion::V1,
        QuicRole::Client,
        &z2_dcid,
        &z2_dcid,
        &[],
        &[],
        0,
        2,
        &make_ch("zero-scid-2.example.com"),
    );
    let z1_srv = build_protected_quic_initial(
        QuicVersion::V1,
        QuicRole::Server,
        &z1_dcid,
        &[],
        &[0xE1u8; 8],
        &[],
        0,
        2,
        &make_sh(0x11EC),
    );
    let z2_srv = build_protected_quic_initial(
        QuicVersion::V1,
        QuicRole::Server,
        &z2_dcid,
        &[],
        &[0xE2u8; 8],
        &[],
        0,
        2,
        &make_sh(0x001D),
    );

    // Interleaved: Client1, Client2, Server1 (older active flow!), Server2
    corr_0b.ingest(make_event(10_000, 0x8802, 6002, EventKind::QuicTx, z1_cli));
    corr_0b.ingest(make_event(20_000, 0x8802, 6002, EventKind::QuicTx, z2_cli));
    corr_0b.ingest(make_event(30_000, 0x8802, 6002, EventKind::QuicRx, z1_srv));
    corr_0b.ingest(make_event(40_000, 0x8802, 6002, EventKind::QuicRx, z2_srv));

    let obs_0b = corr_0b.observations();
    assert_eq!(obs_0b.len(), 2);
    let oz1 = obs_0b
        .iter()
        .find(|o| o.sni.as_deref() == Some("zero-scid-1.example.com"))
        .expect("z1 present");
    let oz2 = obs_0b
        .iter()
        .find(|o| o.sni.as_deref() == Some("zero-scid-2.example.com"))
        .expect("z2 present");
    assert_eq!(oz1.negotiated_group, Some(0x11EC));
    assert_eq!(oz2.negotiated_group, Some(0x001D));

    // --- Scenario C: Concurrent NEW_TOKEN connection must NOT hijack Conn 1 as Retry ---
    let mut corr_nt = Correlator::new();
    let n1_dcid = [0xF1u8; 8];
    let n1_scid = [0x11u8; 8];
    let n2_dcid = [0xF2u8; 8];
    let n2_scid = [0x22u8; 8]; // Distinct SCID!

    let n1_cli = build_protected_quic_initial(
        QuicVersion::V1,
        QuicRole::Client,
        &n1_dcid,
        &n1_dcid,
        &n1_scid,
        &[],
        0,
        2,
        &make_ch("first-conn.example.com"),
    );
    let n2_cli_new_token = build_protected_quic_initial(
        QuicVersion::V1,
        QuicRole::Client,
        &n2_dcid,
        &n2_dcid,
        &n2_scid,
        b"new-token-from-prev-session",
        0,
        2,
        &make_ch("new-token-conn.example.com"),
    );
    let n1_srv = build_protected_quic_initial(
        QuicVersion::V1,
        QuicRole::Server,
        &n1_dcid,
        &n1_scid,
        &[0x91u8; 8],
        &[],
        0,
        2,
        &make_sh(0x11EC),
    );
    let n2_srv = build_protected_quic_initial(
        QuicVersion::V1,
        QuicRole::Server,
        &n2_dcid,
        &n2_scid,
        &[0x92u8; 8],
        &[],
        0,
        2,
        &make_sh(0x11EB),
    );

    corr_nt.ingest(make_event(10_000, 0x8803, 6003, EventKind::QuicTx, n1_cli));
    corr_nt.ingest(make_event(
        20_000,
        0x8803,
        6003,
        EventKind::QuicTx,
        n2_cli_new_token,
    ));
    corr_nt.ingest(make_event(30_000, 0x8803, 6003, EventKind::QuicRx, n1_srv));
    corr_nt.ingest(make_event(40_000, 0x8803, 6003, EventKind::QuicRx, n2_srv));

    let obs_nt = corr_nt.observations();
    assert_eq!(
        obs_nt.len(),
        2,
        "NEW_TOKEN flow must stay separate from Conn 1"
    );
    let on1 = obs_nt
        .iter()
        .find(|o| o.sni.as_deref() == Some("first-conn.example.com"))
        .expect("conn1 preserved");
    let on2 = obs_nt
        .iter()
        .find(|o| o.sni.as_deref() == Some("new-token-conn.example.com"))
        .expect("new_token conn preserved");
    assert_eq!(on1.negotiated_group, Some(0x11EC));
    assert_eq!(on2.negotiated_group, Some(0x11EB));
}

#[test]
fn test_r3_p2_1_early_quic_per_flow_quota_and_short_ttl() {
    let mut corr = Correlator::new();
    let dummy_srv = build_protected_quic_initial(
        QuicVersion::V1,
        QuicRole::Server,
        &[0x77u8; 8],
        &[0x88u8; 8],
        &[0x99u8; 8],
        &[],
        0,
        2,
        &[0x01, 0x00],
    );

    // Send 10 early Server Initials on flow A (sock_cookie 0x7001) and 2 on flow B (0x7002)
    for i in 0..10u64 {
        corr.ingest(make_event(
            1_000_000 + i * 1_000,
            0x7001,
            7001,
            EventKind::QuicRx,
            dummy_srv.clone(),
        ));
    }
    for i in 0..2u64 {
        corr.ingest(make_event(
            1_020_000 + i * 1_000,
            0x7002,
            7002,
            EventKind::QuicRx,
            dummy_srv.clone(),
        ));
    }

    assert_eq!(
        corr.early_quic_cache_len(),
        MAX_EARLY_QUIC_PACKETS_PER_FLOW + 2,
        "per-flow quota must cap flow A to {MAX_EARLY_QUIC_PACKETS_PER_FLOW} slots"
    );

    // Advance beyond EARLY_QUIC_TTL_NS (2s) -> all early packets evicted
    corr.evict_expired_at(1_021_000 + EARLY_QUIC_TTL_NS + 1);
    assert_eq!(corr.early_quic_cache_len(), 0);
}

#[test]
fn test_r3_p1_4_and_p2_7_uprobe_registry_capacity_gate_and_evict_before_attach() {
    // 1. Test full 256-inode capacity cap prevents repeated ELF inspection storms across rescans
    let mut reg = UprobeLinkRegistry::<u32>::new(MAX_ATTACHED_INODES, 3);
    let mut cache = DiscoveryCache::new();
    let mut all_cands = Vec::new();
    let mut live_set = HashSet::new();

    for i in 0..(MAX_ATTACHED_INODES + 20) as u64 {
        let key = (1u64, 10_000 + i);
        live_set.insert(key);
        all_cands.push(DiscoveryCandidate {
            path: PathBuf::from(format!("/opt/libssl-{i}.so")),
            fallback_path: None,
            dev: key.0,
            ino: key.1,
            alt_inode: None,
            canonical_key: None,
            check_go: false,
            is_system: false,
        });
    }

    let mut elf_parse_calls = 0usize;
    let attached = process_discovery_candidates(
        &all_cands,
        None,
        &mut reg,
        &mut cache,
        false,
        |cand| {
            elf_parse_calls += 1;
            CandidateInspection::Target((cand.dev, cand.ino, cand.path.clone(), cand.is_system))
        },
        |registry, &(dev, ino, ref path, is_sys)| {
            registry.insert((dev, ino), path.clone(), is_sys, vec![1u32])
        },
    );
    assert_eq!(attached, MAX_ATTACHED_INODES);
    assert_eq!(reg.len(), MAX_ATTACHED_INODES);
    assert_eq!(
        elf_parse_calls, MAX_ATTACHED_INODES,
        "ELF parser must NOT be called for the 20 overflowing inodes once registry hits 256"
    );
    assert_eq!(cache.capacity_rejections(), 20);

    // Simulate repeated 3s rescans while full -> ZERO additional ELF parses, ZERO duplicate rejection inflation
    for _round in 0..3 {
        let parses_before = elf_parse_calls;
        let rej_before = cache.capacity_rejections();
        let newly = process_discovery_candidates(
            &all_cands,
            Some(&live_set),
            &mut reg,
            &mut cache,
            false,
            |cand| {
                elf_parse_calls += 1;
                CandidateInspection::Target((cand.dev, cand.ino, cand.path.clone(), cand.is_system))
            },
            |registry, &(dev, ino, ref path, is_sys)| {
                registry.insert((dev, ino), path.clone(), is_sys, vec![1u32])
            },
        );
        assert_eq!(newly, 0);
        assert_eq!(
            elf_parse_calls, parses_before,
            "full registry must incur 0 ELF parses on subsequent 3s rescans"
        );
        assert_eq!(cache.capacity_rejections(), rej_before);
    }

    // Verify dead overflow inodes are pruned from `capacity_rejected_inodes` on every scan round
    // even while the registry remains continuously full at 256/256.
    assert_eq!(cache.capacity_rejected_inodes.len(), 20);
    for exited in 0..5u64 {
        let exited_key = (1u64, 10_000 + (MAX_ATTACHED_INODES as u64) + exited);
        live_set.remove(&exited_key);
    }
    let live_cands: Vec<DiscoveryCandidate> = all_cands
        .iter()
        .filter(|c| live_set.contains(&(c.dev, c.ino)))
        .cloned()
        .collect();
    let parses_before_prune = elf_parse_calls;
    let newly_after_prune = process_discovery_candidates(
        &live_cands,
        Some(&live_set),
        &mut reg,
        &mut cache,
        false,
        |cand| {
            elf_parse_calls += 1;
            CandidateInspection::Target((cand.dev, cand.ino, cand.path.clone(), cand.is_system))
        },
        |registry, &(dev, ino, ref path, is_sys)| {
            registry.insert((dev, ino), path.clone(), is_sys, vec![1u32])
        },
    );
    assert_eq!(newly_after_prune, 0);
    assert_eq!(elf_parse_calls, parses_before_prune);
    assert_eq!(
        cache.capacity_rejected_inodes.len(),
        15,
        "exited overflow inodes must be pruned from capacity_rejected_inodes every scan round"
    );

    // 2. P2-7: Drop 2 stale inodes from live_set for 3 rounds; on round 3, eviction MUST run
    //    BEFORE attachment so 2 previously deferred overflow inodes attach in THAT SAME ROUND!
    live_set.remove(&(1, 10_000));
    live_set.remove(&(1, 10_001));
    let active_cands: Vec<DiscoveryCandidate> = all_cands
        .into_iter()
        .filter(|c| live_set.contains(&(c.dev, c.ino)))
        .collect();

    for miss_round in 1..=3 {
        let newly = process_discovery_candidates(
            &active_cands,
            Some(&live_set),
            &mut reg,
            &mut cache,
            false,
            |cand| {
                elf_parse_calls += 1;
                CandidateInspection::Target((cand.dev, cand.ino, cand.path.clone(), cand.is_system))
            },
            |registry, &(dev, ino, ref path, is_sys)| {
                registry.insert((dev, ino), path.clone(), is_sys, vec![1u32])
            },
        );
        if miss_round < 3 {
            assert_eq!(newly, 0);
        } else {
            assert_eq!(
                newly, 2,
                "eviction must free slots BEFORE attach loop in the same round (no 3s lag)"
            );
            assert_eq!(reg.len(), MAX_ATTACHED_INODES);
            assert!(!reg.contains(&(1, 10_000)));
            assert!(!reg.contains(&(1, 10_001)));
        }
    }
}

#[test]
fn test_r3_p2_5_cbom_offered_pqc_signature_algorithms_and_schema() {
    let now = Utc.with_ymd_and_hms(2026, 6, 1, 0, 0, 0).unwrap();
    let leaf = synthetic_cert(
        now - Duration::days(1),
        now + Duration::days(30),
        false,
        "2.16.840.1.101.3.4.3.18", // ML-DSA-65
    );
    let mut obs = TlsCryptoObservation {
        sock_cookie: 0x5555,
        transport: Transport::Tcp,
        pid: 9001,
        comm: "openssl".to_string(),
        cgroup_id: 1,
        container_id: None,
        pod_uid: None,
        src_ip: Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))),
        src_port: 40000,
        dst_ip: Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 3))),
        dst_port: 443,
        first_seen_ns: 1_000,
        last_seen_ns: 2_000,
        tls_version: Some(TLS_VERSION_1_3),
        sni: Some("mldsa.example.com".to_string()),
        alpn: vec!["h2".to_string()],
        cipher_suite: Some(0x1302),
        offered_groups: vec![0x11EC],
        key_share_groups: vec![0x11EC],
        offered_signature_algorithms: vec![0x0403, 0x0905, 0x0906],
        offered_pqc_signature_algorithms: vec!["ML-DSA-65".to_string(), "ML-DSA-87".to_string()],
        negotiated_group: Some(0x11EC),
        ech_offered: false,
        ech_config_id: None,
        hrr_triggered: false,
        hrr_requested_group: None,
        pqc_downgrade: false,
        draft_pqc: false,
        leaf_cert: Some(leaf),
        cert_source: Some(CertSource::PeerD2i),
        chain_len: 1,
        cert_verify_ret: Some(1),
        sc081: None,
        risk_level: RiskLevel::QuantumSafe,
        risk_reasons: vec![],
    };
    obs.recompute_risk();

    let json = export_cbom_json(&[obs]).expect("export CBOM");
    let root: Value = serde_json::from_str(&json).expect("parse CBOM");
    validate_official_cyclonedx_16_cbom(&root);

    let proto = root["components"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["cryptoProperties"]["assetType"] == "protocol")
        .expect("protocol component");
    let props = proto["properties"].as_array().unwrap();
    let pqc_sigs = props
        .iter()
        .find(|p| p["name"] == "tls-xray:offered_pqc_signature_algorithms")
        .expect("tls-xray:offered_pqc_signature_algorithms property must be present");
    assert_eq!(pqc_sigs["value"], "ML-DSA-65,ML-DSA-87");
}

#[test]
fn test_r3_p2_8_orphan_multipass_fixed_point_and_cookie_x509_drain() {
    // Build a real 3-cert chain: Root CA -> Intermediate CA -> Leaf ("chain.example.com")
    let mut root_params = rcgen::CertificateParams::new(vec![]).unwrap();
    root_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "Test Root CA R3");
    root_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let root_kp = rcgen::KeyPair::generate().unwrap();
    let root_cert = root_params.self_signed(&root_kp).unwrap();

    let mut inter_params = rcgen::CertificateParams::new(vec![]).unwrap();
    inter_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "Test Intermediate CA R3");
    inter_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let inter_kp = rcgen::KeyPair::generate().unwrap();
    let inter_cert = inter_params
        .signed_by(&inter_kp, &root_cert, &root_kp)
        .unwrap();
    let inter_der = inter_cert.der().as_ref().to_vec();

    let mut leaf_params =
        rcgen::CertificateParams::new(vec!["chain.example.com".to_string()]).unwrap();
    leaf_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "chain.example.com");
    let leaf_kp = rcgen::KeyPair::generate().unwrap();
    let leaf_cert = leaf_params
        .signed_by(&leaf_kp, &inter_cert, &inter_kp)
        .unwrap();
    let leaf_der = leaf_cert.der().as_ref().to_vec();

    let ch = wrap_tls_record(
        0x16,
        0x0301,
        &wrap_handshake_msg(
            0x01,
            &build_client_hello_body(
                "chain.example.com",
                &["h2"],
                &[0x1302],
                &[TLS_VERSION_1_3],
                &[0x11EC],
                &[(0x11EC, 64)],
                false,
            ),
        ),
    );

    // Case 1: Out-of-order orphan [Intermediate CA, Leaf Cert] before L1 ClientHello -> resolved in one drain
    let mut corr1 = Correlator::new();
    let mut ev_inter = make_event(100_000, 0, 8100, EventKind::X509Der, inter_der.clone());
    ev_inter.ssl_ptr = 0;
    ev_inter.cert_source = CertSource::GoX509;
    let mut ev_leaf = make_event(101_000, 0, 8100, EventKind::X509Der, leaf_der.clone());
    ev_leaf.ssl_ptr = 0;
    ev_leaf.cert_source = CertSource::GoX509;

    corr1.ingest(ev_inter);
    corr1.ingest(ev_leaf);
    assert_eq!(corr1.pending_orphan_count(), 2);

    corr1.ingest(make_event(
        102_000,
        0xAAAA,
        8100,
        EventKind::TlsTx,
        ch.clone(),
    ));
    assert_eq!(
        corr1.pending_orphan_count(),
        0,
        "multi-pass drain must resolve both leaf and intermediate CA in one call"
    );
    let obs1 = corr1.observations();
    assert_eq!(obs1.len(), 1);
    assert_eq!(obs1[0].chain_len, 2);

    // Case 2: Orphan Intermediate CA buffered after ClientHello, then cookie-bound X509Der Leaf arrives
    let mut corr2 = Correlator::new();
    corr2.ingest(make_event(200_000, 0xBBBB, 8200, EventKind::TlsTx, ch));
    let mut ev_inter2 = make_event(201_000, 0, 8200, EventKind::X509Der, inter_der);
    ev_inter2.ssl_ptr = 0;
    ev_inter2.cert_source = CertSource::GoX509;
    corr2.ingest(ev_inter2);
    assert_eq!(corr2.pending_orphan_count(), 1);

    // Cookie-bound X509Der leaf arrives -> must trigger drain_matching_orphans and pull in intermediate CA!
    corr2.ingest(make_event(
        202_000,
        0xBBBB,
        8200,
        EventKind::X509Der,
        leaf_der,
    ));
    assert_eq!(
        corr2.pending_orphan_count(),
        0,
        "cookie-bound X509Der arrival must drain chained orphan intermediate CA"
    );
    let obs2 = corr2.observations();
    assert_eq!(obs2.len(), 1);
    assert_eq!(obs2[0].chain_len, 2);
}

#[test]
fn test_r3_p2_9_atomic_write_cleanup_ca_risk_reason_cbc_order_and_schema_negative() {
    // 1. write_bytes_atomic cleans up tmp file on failure (writing to nonexistent directory fails cleanly)
    let bad_target = std::env::temp_dir()
        .join("tls_xray_nonexistent_dir_r3_p2_9")
        .join("out.json");
    assert!(write_bytes_atomic(&bad_target, b"{}").is_err());
    assert!(!atomic_tmp_path(&bad_target).exists());

    // 2. evaluate_risk with NotApplicableCa must NOT claim "SC-081v3 47d compliance"
    let now = Utc.with_ymd_and_hms(2026, 6, 1, 0, 0, 0).unwrap();
    let ca_cert = synthetic_cert(
        now - Duration::days(1),
        now + Duration::days(3650),
        true,
        "2.16.840.1.101.3.4.3.18",
    );
    let sc_ca = tls_xray::x509::evaluate_sc081_leaf(&ca_cert, CertSource::PeerD2i, false, now);
    assert_eq!(sc_ca.status, Sc081Status::NotApplicableCa);
    let ca_obs = TlsCryptoObservation {
        sock_cookie: 0x6101,
        transport: Transport::Tcp,
        pid: 1,
        comm: "test".to_string(),
        cgroup_id: 0,
        container_id: None,
        pod_uid: None,
        src_ip: None,
        src_port: 1234,
        dst_ip: None,
        dst_port: 443,
        first_seen_ns: 1,
        last_seen_ns: 2,
        tls_version: Some(TLS_VERSION_1_3),
        sni: Some("ca.example.com".to_string()),
        alpn: vec![],
        cipher_suite: Some(0x1302),
        offered_groups: vec![0x11EC],
        key_share_groups: vec![0x11EC],
        offered_signature_algorithms: vec![],
        offered_pqc_signature_algorithms: vec![],
        negotiated_group: Some(0x11EC),
        ech_offered: false,
        ech_config_id: None,
        hrr_triggered: false,
        hrr_requested_group: None,
        pqc_downgrade: false,
        draft_pqc: false,
        leaf_cert: Some(ca_cert),
        cert_source: Some(CertSource::PeerD2i),
        chain_len: 1,
        cert_verify_ret: Some(1),
        sc081: Some(sc_ca),
        risk_level: RiskLevel::QuantumSafe,
        risk_reasons: vec![],
    };
    let (lvl, reasons) = evaluate_risk(&ca_obs);
    assert_eq!(lvl, RiskLevel::QuantumSafe);
    assert!(
        !reasons[0].contains("47d compliance"),
        "NotApplicableCa must not say '47d compliance': {}",
        reasons[0]
    );
    assert!(reasons[0].contains("SC-081v3 N/A"));

    // 3. CBOM CBC algorithm quantum level is order-independent (0xC013 vs 0xC027)
    let make_cbc_obs = |cookie: u64, cs: u16| TlsCryptoObservation {
        sock_cookie: cookie,
        transport: Transport::Tcp,
        pid: 10,
        comm: "test".to_string(),
        cgroup_id: 0,
        container_id: None,
        pod_uid: None,
        src_ip: None,
        src_port: 1000,
        dst_ip: None,
        dst_port: 443,
        first_seen_ns: cookie,
        last_seen_ns: cookie,
        tls_version: Some(TLS_VERSION_1_2),
        sni: Some(format!("cbc-{cookie}.example.com")),
        alpn: vec![],
        cipher_suite: Some(cs),
        offered_groups: vec![0x001D],
        key_share_groups: vec![],
        offered_signature_algorithms: vec![],
        offered_pqc_signature_algorithms: vec![],
        negotiated_group: Some(0x001D),
        ech_offered: false,
        ech_config_id: None,
        hrr_triggered: false,
        hrr_requested_group: None,
        pqc_downgrade: false,
        draft_pqc: false,
        leaf_cert: None,
        cert_source: None,
        chain_len: 0,
        cert_verify_ret: None,
        sc081: None,
        risk_level: RiskLevel::Critical,
        risk_reasons: vec![],
    };
    let obs_sha1 = make_cbc_obs(1, 0xC013);
    let obs_sha256 = make_cbc_obs(2, 0xC027);

    let cbom_ab = build_cbom(&[obs_sha1.clone(), obs_sha256.clone()]);
    let cbom_ba = build_cbom(&[obs_sha256, obs_sha1]);
    let find_qlevel = |doc: &tls_xray::cbom::CbomDocument, bref: &str| {
        doc.components
            .iter()
            .find(|c| c.bom_ref == bref)
            .and_then(|c| c.crypto_properties.algorithm_properties.as_ref())
            .and_then(|a| a.nist_quantum_security_level)
    };
    assert_eq!(find_qlevel(&cbom_ab, "alg:cipher:aes-128-cbc"), Some(1));
    assert_eq!(find_qlevel(&cbom_ba, "alg:cipher:aes-128-cbc"), Some(1));
    assert_eq!(find_qlevel(&cbom_ab, "alg:hash:sha-1"), Some(0));
    assert_eq!(find_qlevel(&cbom_ba, "alg:hash:sha-1"), Some(0));

    // 4. Official OWASP CycloneDX 1.6 Schema negative rejection tests (with format validation enabled)
    let valid_json = export_cbom_json(&[ca_obs]).expect("export valid CBOM");
    let valid_root: Value = serde_json::from_str(&valid_json).unwrap();
    validate_official_cyclonedx_16_cbom(&valid_root);

    // 4a. Invalid bomFormat
    let mut bad_format = valid_root.clone();
    bad_format["bomFormat"] = serde_json::json!("NotCycloneDX");
    assert!(
        try_validate_official_cyclonedx_16_cbom(&bad_format).is_err(),
        "schema must reject invalid bomFormat"
    );

    // 4b. Invalid algorithmProperties.primitive enum
    let mut bad_prim = valid_root.clone();
    let alg = bad_prim["components"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|c| c["cryptoProperties"]["assetType"] == "algorithm")
        .unwrap();
    alg["cryptoProperties"]["algorithmProperties"]["primitive"] =
        serde_json::json!("not-a-valid-primitive");
    assert!(
        try_validate_official_cyclonedx_16_cbom(&bad_prim).is_err(),
        "schema must reject invalid algorithmProperties.primitive"
    );

    // 4c. Disallowed extra property under cryptoProperties (additionalProperties: false)
    let mut bad_extra = valid_root.clone();
    bad_extra["components"][0]["cryptoProperties"]["bogusExtraField"] = serde_json::json!(true);
    assert!(
        try_validate_official_cyclonedx_16_cbom(&bad_extra).is_err(),
        "schema must reject disallowed additionalProperties in cryptoProperties"
    );

    // 4d. Invalid date-time format in metadata.timestamp (exercises should_validate_formats(true))
    let mut bad_ts = valid_root;
    bad_ts["metadata"]["timestamp"] = serde_json::json!("not-an-rfc3339-timestamp");
    assert!(
        try_validate_official_cyclonedx_16_cbom(&bad_ts).is_err(),
        "schema with should_validate_formats(true) must reject invalid date-time timestamp"
    );
}

// ---------------------------------------------------------------------------
// Round 4 Regression Tests: R3-P1-1, R3-P2-2, R3-P2-3, R3-P2-4, R3-P2-5, R3-P2-9
// ---------------------------------------------------------------------------

#[test]
fn test_r4_p1_1_bpf_load_error_diagnostics_matrix() {
    assert_eq!(
        parse_os_error_from_display("failed to load object: Invalid argument (os error 22)"),
        Some(22)
    );
    assert_eq!(parse_os_error_from_display("no errno here"), None);

    // Kernel backport heuristics
    assert!(is_likely_unbackported_kernel("5.14.0", "x86_64"));
    assert!(is_likely_unbackported_kernel(
        "5.14.0-284.el9.x86_64",
        "x86_64"
    ));
    assert!(!is_likely_unbackported_kernel(
        "5.14.0-427.el9.x86_64",
        "x86_64"
    ));
    assert!(!is_likely_unbackported_kernel(
        "5.14.0-763.el9.x86_64",
        "x86_64"
    ));
    assert!(!is_likely_unbackported_kernel(
        "5.15.167.4-microsoft-standard-WSL2",
        "x86_64"
    ));
    assert!(is_likely_unbackported_kernel("5.15.0-generic", "aarch64"));
    assert!(!is_likely_unbackported_kernel("5.18.0-generic", "aarch64"));

    // 1. EPERM (1) -> PermissionDenied (never misreport kernel unsupported)
    let (kind, msg) = diagnose_bpf_load_error(
        "BPF object load failed: Operation not permitted (os error 1)",
        Some(1),
        Some("5.14.0"),
        "x86_64",
        Some(true),
    );
    assert_eq!(kind, BpfLoadFailureKind::PermissionDenied);
    assert!(msg.contains("CAP_BPF") && msg.contains("CAP_PERFMON"));
    assert!(!msg.contains("kernel rejected BPF_PROG_TYPE_TRACING"));

    // 2. EACCES (13) -> PermissionDenied
    let (kind, msg) = diagnose_bpf_load_error(
        "Permission denied (os error 13)",
        Some(13),
        Some("6.8.0"),
        "x86_64",
        Some(true),
    );
    assert_eq!(kind, BpfLoadFailureKind::PermissionDenied);
    assert!(msg.contains("CAP_BPF"));

    // 3. Vanilla 5.14.0 + EINVAL -> KernelTracingSpinLockUnsupported
    let (kind, msg) = diagnose_bpf_load_error(
        "failed to load BPF object: Invalid argument (os error 22)",
        Some(22),
        Some("5.14.0"),
        "x86_64",
        Some(true),
    );
    assert_eq!(kind, BpfLoadFailureKind::KernelTracingSpinLockUnsupported);
    assert!(msg.contains("5.14.0") && msg.contains("bpf_spin_lock") && msg.contains("5.15"));

    // 4. Early RHEL 9.2 (5.14.0-284.el9.x86_64) + EINVAL -> KernelTracingSpinLockUnsupported
    let (kind, msg) = diagnose_bpf_load_error(
        "Invalid argument (os error 22)",
        Some(22),
        Some("5.14.0-284.el9.x86_64"),
        "x86_64",
        Some(true),
    );
    assert_eq!(kind, BpfLoadFailureKind::KernelTracingSpinLockUnsupported);
    assert!(msg.contains("5.14.0-284.el9.x86_64") && msg.contains("RHEL 9.4+"));

    // 5a. Backported 5.14.0-763.el9.x86_64 + generic EINVAL -> Other (not misclassified as unbackported)
    let (kind, msg) = diagnose_bpf_load_error(
        "Invalid argument (os error 22)",
        Some(22),
        Some("5.14.0-763.el9.x86_64"),
        "x86_64",
        Some(true),
    );
    assert_eq!(kind, BpfLoadFailureKind::Other);
    assert!(msg.contains("5.14.0-763.el9.x86_64") && msg.contains("Invalid argument"));

    // 5b. Backported kernel + explicit verifier spin_lock error -> KernelTracingSpinLockUnsupported
    let (kind, msg) = diagnose_bpf_load_error(
        "verifier rejected unknown func bpf_spin_lock#93 (os error 22)",
        Some(22),
        Some("5.14.0-763.el9.x86_64"),
        "x86_64",
        Some(true),
    );
    assert_eq!(kind, BpfLoadFailureKind::KernelTracingSpinLockUnsupported);
    assert!(msg.contains("bpf_spin_lock"));

    // 6. 5.15+ + EOPNOTSUPP (95) -> KernelTracingSpinLockUnsupported
    let (kind, msg) = diagnose_bpf_load_error(
        "Operation not supported (os error 95)",
        Some(95),
        Some("5.15.167.4-microsoft-standard-WSL2"),
        "x86_64",
        Some(true),
    );
    assert_eq!(kind, BpfLoadFailureKind::KernelTracingSpinLockUnsupported);
    assert!(msg.contains("5.15.167.4-microsoft-standard-WSL2"));

    // 7. ENOENT / missing BTF -> MissingBtf
    let (kind, msg) = diagnose_bpf_load_error(
        "failed to load vmlinux BTF: No such file or directory (os error 2)",
        Some(2),
        Some("6.6.0"),
        "x86_64",
        Some(false),
    );
    assert_eq!(kind, BpfLoadFailureKind::MissingBtf);
    assert!(msg.contains("CONFIG_DEBUG_INFO_BTF=y"));

    // 8. Unknown error & None kernel release -> Other preserving original text + requirement hint
    let (kind, msg) = diagnose_bpf_load_error(
        "unexpected libbpf internal error",
        None,
        None,
        "x86_64",
        None,
    );
    assert_eq!(kind, BpfLoadFailureKind::Other);
    assert!(
        msg.contains("unknown")
            && msg.contains("unexpected libbpf internal error")
            && msg.contains("5.15")
    );
}

#[test]
fn test_r4_p2_2_grafana_dashboard_and_metrics_100pct_parity() {
    let rendered = render_prometheus_metrics(&MetricsSnapshot::default());
    let mut rendered_metrics: HashSet<String> = HashSet::new();
    for line in rendered.lines() {
        if let Some(rest) = line.strip_prefix("# TYPE ") {
            if let Some(metric_name) = rest.split_whitespace().next() {
                rendered_metrics.insert(metric_name.to_string());
            }
        }
    }
    assert!(
        rendered_metrics.contains("tls_xray_uprobe_capacity_rejections_total"),
        "Prometheus renderer must expose tls_xray_uprobe_capacity_rejections_total"
    );

    let dash_txt = include_str!("../deploy/grafana-dashboard.json");
    let dash_val: Value = serde_json::from_str(dash_txt).expect("valid Grafana dashboard JSON");
    assert!(dash_val["panels"].is_array());

    for metric in &rendered_metrics {
        assert!(
            dash_txt.contains(metric),
            "Grafana dashboard missing Prometheus metric `{metric}`"
        );
    }

    // Verify every tls_xray_* metric referenced in Grafana dashboard exists in src/metrics.rs
    let mut i = 0usize;
    let bytes = dash_txt.as_bytes();
    while let Some(pos) = dash_txt[i..].find("tls_xray_") {
        let start = i + pos;
        let mut end = start;
        while end < bytes.len() && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_') {
            end += 1;
        }
        let ident = &dash_txt[start..end];
        assert!(
            rendered_metrics.contains(ident),
            "Grafana dashboard references unknown metric `{ident}` not emitted by src/metrics.rs"
        );
        i = end;
    }
}

#[test]
fn test_r4_p2_3_cbom_offered_pqc_sig_algs_dedup_sorted_and_empty() {
    // 1. ClientHello with unsorted duplicate PQC signature schemes -> deduplicated & sorted
    let mut ch_body = build_client_hello_body(
        "mldsa-dedup.example.com",
        &["h2"],
        &[0x1302],
        &[TLS_VERSION_1_3],
        &[0x11EC],
        &[(0x11EC, 64)],
        false,
    );
    let schemes: [u16; 6] = [0x0906, 0x0403, 0x0904, 0x0906, 0x0905, 0x0904];
    let mut sig_ext = Vec::new();
    sig_ext.extend_from_slice(&0x000du16.to_be_bytes());
    let list_len = (schemes.len() * 2) as u16;
    sig_ext.extend_from_slice(&(list_len + 2).to_be_bytes());
    sig_ext.extend_from_slice(&list_len.to_be_bytes());
    for s in schemes {
        sig_ext.extend_from_slice(&s.to_be_bytes());
    }
    let mut pos = 2 + 32;
    pos += 1 + ch_body[pos] as usize;
    pos += 2 + u16::from_be_bytes([ch_body[pos], ch_body[pos + 1]]) as usize;
    pos += 1 + ch_body[pos] as usize;
    let old_ext_len = u16::from_be_bytes([ch_body[pos], ch_body[pos + 1]]);
    ch_body[pos..pos + 2].copy_from_slice(&(old_ext_len + sig_ext.len() as u16).to_be_bytes());
    ch_body.extend_from_slice(&sig_ext);

    let ch_rec = wrap_tls_record(0x16, 0x0301, &wrap_handshake_msg(0x01, &ch_body));
    let mut corr = Correlator::new();
    corr.ingest(make_event(1_000, 0x7788, 778, EventKind::TlsTx, ch_rec));
    let obs = corr.observations();
    assert_eq!(obs.len(), 1);
    assert_eq!(
        obs[0].offered_pqc_signature_algorithms,
        vec!["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"]
    );

    // Also test CBOM-level dedup & canonical sort when observation has unsorted duplicates directly
    let mut direct_obs = obs[0].clone();
    direct_obs.offered_pqc_signature_algorithms = vec![
        "ML-DSA-87".to_string(),
        "ML-DSA-44".to_string(),
        "ML-DSA-87".to_string(),
        "ML-DSA-65".to_string(),
    ];
    let json = export_cbom_json(&[direct_obs]).expect("export CBOM");
    let root: Value = serde_json::from_str(&json).unwrap();
    validate_official_cyclonedx_16_cbom(&root);
    let proto = root["components"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["cryptoProperties"]["assetType"] == "protocol")
        .unwrap();
    let prop = proto["properties"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["name"] == "tls-xray:offered_pqc_signature_algorithms")
        .expect("property must exist");
    assert_eq!(prop["value"], "ML-DSA-44,ML-DSA-65,ML-DSA-87");

    // 2. Empty PQC signature schemes -> property must be omitted from CBOM
    let mut empty_obs = obs[0].clone();
    empty_obs.offered_pqc_signature_algorithms.clear();
    let empty_json = export_cbom_json(&[empty_obs]).expect("export empty-pqc-sig CBOM");
    let empty_root: Value = serde_json::from_str(&empty_json).unwrap();
    validate_official_cyclonedx_16_cbom(&empty_root);
    let empty_proto = empty_root["components"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["cryptoProperties"]["assetType"] == "protocol")
        .unwrap();
    assert!(
        !empty_proto["properties"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p["name"] == "tls-xray:offered_pqc_signature_algorithms"),
        "empty offered_pqc_signature_algorithms must not emit an empty CBOM property"
    );
}

#[test]
fn test_r4_p2_4_and_p2_5_quic_scid_spoof_rejection_and_dcid_direction_guard() {
    let make_ch = |sni: &str| {
        build_crypto_frame(
            0,
            &wrap_handshake_msg(
                0x01,
                &build_client_hello_body(
                    sni,
                    &["h3"],
                    &[0x1302],
                    &[TLS_VERSION_1_3],
                    &[0x11EC, 0x001D],
                    &[(0x11EC, 64)],
                    false,
                ),
            ),
        )
    };
    let make_sh = |group: u16| {
        build_crypto_frame(
            0,
            &wrap_handshake_msg(
                0x02,
                &build_server_hello_body(false, 0x1302, Some(TLS_VERSION_1_3), Some((group, 32))),
            ),
        )
    };

    // --- R3-P2-4 + R3-P2-5: Spoofed same-DCID / different-SCID Client Initials must be rejected,
    //     must NOT refresh last_seen_ns, and must NOT evict the real SCID from quic_cid_to_flow! ---
    let mut corr = Correlator::new();
    let dcid = [0x41u8; 8];
    let real_scid = [0x51u8; 8];

    let real_cli = build_protected_quic_initial(
        QuicVersion::V1,
        QuicRole::Client,
        &dcid,
        &dcid,
        &real_scid,
        &[],
        0,
        2,
        &make_ch("real-quic.example.com"),
    );
    corr.ingest(make_event(
        10_000,
        0x9101,
        9101,
        EventKind::QuicTx,
        real_cli,
    ));

    // Flood 10 spoofed Client Initials reusing public `dcid` with bogus SCIDs
    for i in 1u8..=10 {
        let fake_scid = [0xA0 + i; 8];
        let spoof = build_protected_quic_initial(
            QuicVersion::V1,
            QuicRole::Client,
            &dcid,
            &dcid,
            &fake_scid,
            &[],
            i as u64,
            2,
            &make_ch("spoof.example.com"),
        );
        corr.ingest(make_event(
            50_000 + (i as u64) * 1_000,
            0x9101,
            9101,
            EventKind::QuicTx,
            spoof,
        ));
    }

    // Conn 1's last_seen_ns must NOT have been refreshed by spoofed packets (R3-P2-5)
    let obs_mid = corr.observations();
    assert_eq!(obs_mid.len(), 1);
    assert_eq!(obs_mid[0].sni.as_deref(), Some("real-quic.example.com"));
    assert_eq!(obs_mid[0].last_seen_ns, 10_000);

    // Real Server Initial addressed to `real_scid` must still route & decrypt cleanly (R3-P2-4)
    let real_srv = build_protected_quic_initial(
        QuicVersion::V1,
        QuicRole::Server,
        &dcid,
        &real_scid,
        &[0x61u8; 8],
        &[],
        0,
        2,
        &make_sh(0x11EC),
    );
    corr.ingest(make_event(
        80_000,
        0x9101,
        9101,
        EventKind::QuicRx,
        real_srv,
    ));
    let obs_after = corr.observations();
    assert_eq!(obs_after.len(), 1);
    assert_eq!(obs_after[0].negotiated_group, Some(0x11EC));
    assert_eq!(obs_after[0].last_seen_ns, 80_000);

    // --- R3-P2-5: Opposite-direction Client Initial whose DCID equals Conn 1's SCID must NOT hijack Conn 1 ---
    let opp_cli = build_protected_quic_initial(
        QuicVersion::V1,
        QuicRole::Client,
        &real_scid,
        &real_scid,
        &[0x77u8; 8],
        &[],
        0,
        2,
        &make_ch("opposite-dir.example.com"),
    );
    corr.ingest(make_event(90_000, 0x9101, 9101, EventKind::QuicRx, opp_cli));
    let obs_both = corr.observations();
    assert_eq!(
        obs_both.len(),
        2,
        "opposite-direction Client Initial must not hijack Conn 1"
    );
    let orig = obs_both
        .iter()
        .find(|o| o.sni.as_deref() == Some("real-quic.example.com"))
        .unwrap();
    assert_eq!(orig.last_seen_ns, 80_000);
}

#[test]
fn test_r4_p2_9_write_bytes_atomic_rename_failure_cleans_tmp() {
    let dir_target =
        std::env::temp_dir().join(format!("tls_xray_r4_p2_9_dir_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir_target);
    std::fs::create_dir_all(&dir_target).expect("create target directory");

    let tmp_path = atomic_tmp_path(&dir_target);
    assert!(!tmp_path.exists());

    // Target is an existing directory: fs::write(&tmp_path) succeeds, fs::rename(&tmp_path, &dir_target) fails!
    let res = write_bytes_atomic(&dir_target, b"{\"test\":true}");
    assert!(
        res.is_err(),
        "atomic rename over an existing directory must fail"
    );
    assert!(
        !tmp_path.exists(),
        "residual temporary file {} must be removed when rename fails",
        tmp_path.display()
    );

    let _ = std::fs::remove_dir_all(&dir_target);
}

// ---------------------------------------------------------------------------
// Stage 2 (v0.4.0): CycloneDX 1.7 (ECMA-424 2nd Edition) CBOM Tests
// ---------------------------------------------------------------------------

#[test]
fn test_cyclonedx_17_cbom_full_matrix_isolation_and_cli() {
    let now = Utc.with_ymd_and_hms(2026, 6, 1, 0, 0, 0).unwrap();
    let nb = Utc.with_ymd_and_hms(2026, 5, 20, 0, 0, 0).unwrap();
    let na_ok = nb + Duration::days(30);

    // 1. TCP PQC (X25519MLKEM768) + ECDSA-P-256 cert + container metadata
    let mut ec_cert = synthetic_cert(nb, na_ok, false, "1.2.840.10045.4.3.2");
    ec_cert.sha256_fingerprint =
        "1111111111111111111111111111111111111111111111111111111111111111".to_string();
    ec_cert.pubkey_oid = "1.2.840.10045.2.1".to_string();
    ec_cert.pubkey_alg_name = "ECDSA-P-256".to_string();
    ec_cert.pubkey_bits = Some(256);

    let obs_tcp_pqc = TlsCryptoObservation {
        sock_cookie: 0x1701,
        transport: Transport::Tcp,
        pid: 1001,
        comm: "curl".to_string(),
        cgroup_id: 9001,
        container_id: Some("aabbccddeeff".to_string()),
        pod_uid: Some("12345678-1234-1234-1234-123456789abc".to_string()),
        src_ip: Some(IpAddr::V4(Ipv4Addr::new(10, 1, 0, 2))),
        src_port: 51001,
        dst_ip: Some(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))),
        dst_port: 443,
        first_seen_ns: 1_000,
        last_seen_ns: 2_000,
        tls_version: Some(TLS_VERSION_1_3),
        sni: Some("pqc-tcp.example.com".to_string()),
        alpn: vec!["h2".to_string()],
        cipher_suite: Some(0x1302),
        offered_groups: vec![0x11EC, 0x001D],
        key_share_groups: vec![0x11EC],
        offered_signature_algorithms: vec![0x0904, 0x0403],
        offered_pqc_signature_algorithms: vec!["ML-DSA-44".to_string()],
        negotiated_group: Some(0x11EC),
        ech_offered: false,
        ech_config_id: None,
        hrr_triggered: false,
        hrr_requested_group: None,
        pqc_downgrade: false,
        draft_pqc: false,
        sc081: Some(evaluate_sc081(&ec_cert, CertSource::PeerD2i, 0, now)),
        leaf_cert: Some(ec_cert),
        cert_source: Some(CertSource::PeerD2i),
        chain_len: 1,
        cert_verify_ret: Some(1),
        risk_level: RiskLevel::MediumHybridPartial,
        risk_reasons: vec![],
    };

    // 2. QUIC/HTTP3 PQC (X25519MLKEM768) + Ed25519 cert
    let mut ed_cert = synthetic_cert(nb, na_ok, false, "1.3.101.112");
    ed_cert.sha256_fingerprint =
        "2222222222222222222222222222222222222222222222222222222222222222".to_string();
    ed_cert.subject_cn = Some("quic.example.com".to_string());
    let obs_quic = TlsCryptoObservation {
        sock_cookie: 0x1702,
        transport: Transport::Quic,
        pid: 1002,
        comm: "caddy".to_string(),
        cgroup_id: 9002,
        container_id: None,
        pod_uid: None,
        src_ip: Some(IpAddr::V4(Ipv4Addr::new(10, 1, 0, 3))),
        src_port: 51002,
        dst_ip: Some(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))),
        dst_port: 443,
        first_seen_ns: 2_000,
        last_seen_ns: 3_000,
        tls_version: Some(TLS_VERSION_1_3),
        sni: Some("quic.example.com".to_string()),
        alpn: vec!["h3".to_string()],
        cipher_suite: Some(0x1303),
        offered_groups: vec![0x11EC, 0x001D],
        key_share_groups: vec![0x11EC],
        offered_signature_algorithms: vec![0x0807],
        offered_pqc_signature_algorithms: vec![],
        negotiated_group: Some(0x11EC),
        ech_offered: false,
        ech_config_id: None,
        hrr_triggered: false,
        hrr_requested_group: None,
        pqc_downgrade: false,
        draft_pqc: false,
        sc081: Some(evaluate_sc081(&ed_cert, CertSource::GoX509, 0, now)),
        leaf_cert: Some(ed_cert),
        cert_source: Some(CertSource::GoX509),
        chain_len: 1,
        cert_verify_ret: None,
        risk_level: RiskLevel::MediumHybridPartial,
        risk_reasons: vec![],
    };

    // 3. Classical RSA-2048 SPKI + RSA-SHA256 + TLS 1.2 weak 3DES-EDE-CBC-SHA + X25519
    let mut rsa_cert = synthetic_cert(nb, na_ok, false, "1.2.840.113549.1.1.11");
    rsa_cert.sha256_fingerprint =
        "3333333333333333333333333333333333333333333333333333333333333333".to_string();
    rsa_cert.subject_cn = Some("legacy-rsa.example.com".to_string());
    rsa_cert.pubkey_oid = "1.2.840.113549.1.1.1".to_string();
    rsa_cert.pubkey_alg_name = "RSA-2048".to_string();
    rsa_cert.pubkey_bits = Some(2048);
    let obs_legacy = TlsCryptoObservation {
        sock_cookie: 0x1703,
        transport: Transport::Tcp,
        pid: 1003,
        comm: "openssl".to_string(),
        cgroup_id: 9003,
        container_id: None,
        pod_uid: None,
        src_ip: Some(IpAddr::V4(Ipv4Addr::new(10, 1, 0, 4))),
        src_port: 51003,
        dst_ip: Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))),
        dst_port: 443,
        first_seen_ns: 3_000,
        last_seen_ns: 4_000,
        tls_version: Some(TLS_VERSION_1_2),
        sni: Some("legacy-rsa.example.com".to_string()),
        alpn: vec![],
        cipher_suite: Some(0x000A), // TLS_RSA_WITH_3DES_EDE_CBC_SHA
        offered_groups: vec![0x001D, 0x0100],
        key_share_groups: vec![],
        offered_signature_algorithms: vec![0x0401],
        offered_pqc_signature_algorithms: vec![],
        negotiated_group: Some(0x001D), // X25519
        ech_offered: false,
        ech_config_id: None,
        hrr_triggered: false,
        hrr_requested_group: None,
        pqc_downgrade: false,
        draft_pqc: false,
        sc081: Some(evaluate_sc081(&rsa_cert, CertSource::PeerD2i, 0, now)),
        leaf_cert: Some(rsa_cert),
        cert_source: Some(CertSource::PeerD2i),
        chain_len: 1,
        cert_verify_ret: Some(1),
        risk_level: RiskLevel::Critical,
        risk_reasons: vec![],
    };

    // 4. ML-DSA-65 cert + FFDHE2048 + draft PQC 0x6399 (separate obs)
    let mut mldsa_cert = synthetic_cert(nb, na_ok, false, "2.16.840.1.101.3.4.3.18");
    mldsa_cert.sha256_fingerprint =
        "4444444444444444444444444444444444444444444444444444444444444444".to_string();
    mldsa_cert.subject_cn = Some("mldsa.example.com".to_string());
    let obs_mldsa = TlsCryptoObservation {
        sock_cookie: 0x1704,
        transport: Transport::Tcp,
        pid: 1004,
        comm: "pqc-srv".to_string(),
        cgroup_id: 9004,
        container_id: None,
        pod_uid: None,
        src_ip: Some(IpAddr::V4(Ipv4Addr::new(10, 1, 0, 5))),
        src_port: 51004,
        dst_ip: Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2))),
        dst_port: 443,
        first_seen_ns: 4_000,
        last_seen_ns: 5_000,
        tls_version: Some(TLS_VERSION_1_3),
        sni: Some("mldsa.example.com".to_string()),
        alpn: vec!["h2".to_string()],
        cipher_suite: Some(0x1301),
        offered_groups: vec![0x6399, 0x0100],
        key_share_groups: vec![0x6399],
        offered_signature_algorithms: vec![0x0905],
        offered_pqc_signature_algorithms: vec!["ML-DSA-65".to_string()],
        negotiated_group: Some(0x6399), // X25519Kyber768Draft00 -> algorithmFamily must be None
        ech_offered: false,
        ech_config_id: None,
        hrr_triggered: false,
        hrr_requested_group: None,
        pqc_downgrade: false,
        draft_pqc: true,
        sc081: Some(evaluate_sc081(&mldsa_cert, CertSource::PeerD2i, 0, now)),
        leaf_cert: Some(mldsa_cert),
        cert_source: Some(CertSource::PeerD2i),
        chain_len: 1,
        cert_verify_ret: Some(1),
        risk_level: RiskLevel::MediumHybridPartial,
        risk_reasons: vec![],
    };

    // 5. Composite ML-DSA cert + secp384r1 KEX
    let mut comp_cert = synthetic_cert(nb, na_ok, false, "2.16.840.1.101.3.4.3.18");
    comp_cert.sha256_fingerprint =
        "5555555555555555555555555555555555555555555555555555555555555555".to_string();
    comp_cert.subject_cn = Some("composite.example.com".to_string());
    comp_cert.sig_alg_oid = "1.3.6.1.5.5.7.6.46".to_string();
    comp_cert.sig_alg_name = "id-MLDSA65-ECDSA-P384-SHA512".to_string();
    comp_cert.pubkey_oid = "1.3.6.1.5.5.7.6.46".to_string();
    comp_cert.pubkey_alg_name = "id-MLDSA65-ECDSA-P384-SHA512".to_string();
    let obs_comp = TlsCryptoObservation {
        sock_cookie: 0x1705,
        transport: Transport::Tcp,
        pid: 1005,
        comm: "comp-cli".to_string(),
        cgroup_id: 9005,
        container_id: None,
        pod_uid: None,
        src_ip: Some(IpAddr::V4(Ipv4Addr::new(10, 1, 0, 6))),
        src_port: 51005,
        dst_ip: Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 3))),
        dst_port: 443,
        first_seen_ns: 5_000,
        last_seen_ns: 6_000,
        tls_version: Some(TLS_VERSION_1_3),
        sni: Some("composite.example.com".to_string()),
        alpn: vec!["h2".to_string()],
        cipher_suite: Some(0x1302),
        offered_groups: vec![0x0018, 0x0100],
        key_share_groups: vec![0x0018],
        offered_signature_algorithms: vec![],
        offered_pqc_signature_algorithms: vec![],
        negotiated_group: Some(0x0018), // secp384r1 -> ECDH + nist/P-384
        ech_offered: false,
        ech_config_id: None,
        hrr_triggered: false,
        hrr_requested_group: None,
        pqc_downgrade: false,
        draft_pqc: false,
        sc081: Some(evaluate_sc081(&comp_cert, CertSource::PeerD2i, 0, now)),
        leaf_cert: Some(comp_cert),
        cert_source: Some(CertSource::PeerD2i),
        chain_len: 1,
        cert_verify_ret: Some(1),
        risk_level: RiskLevel::HighPqcVulnerable,
        risk_reasons: vec![],
    };

    let all_obs = vec![obs_tcp_pqc, obs_quic, obs_legacy, obs_mldsa, obs_comp];

    // --- Verify CycloneDX 1.6 strict schema + ZERO 1.7 key leaks ---
    let json_16 = export_cbom_json_with_spec(&all_obs, CbomSpecVersion::V1_6).unwrap();
    let root_16: Value = serde_json::from_str(&json_16).unwrap();
    validate_official_cyclonedx_16_cbom(&root_16);
    assert_eq!(root_16["specVersion"], "1.6");
    assert!(root_16.get("$schema").is_none());

    let mut keys_16 = HashSet::new();
    collect_object_keys_recursive(&root_16, &mut keys_16);
    for forbidden_17_key in [
        "certificateFileExtension",
        "relatedCryptographicAssets",
        "ellipticCurve",
        "algorithmFamily",
        "citations",
    ] {
        assert!(
            !keys_16.contains(forbidden_17_key),
            "CycloneDX 1.6 CBOM leaked 1.7 key `{forbidden_17_key}`"
        );
    }
    assert!(
        root_16["metadata"]["tools"]["components"][0]
            .get("bom-ref")
            .is_none(),
        "CycloneDX 1.6 tool component must omit bom-ref for byte-level parity"
    );

    // --- Verify CycloneDX 1.7 strict schema + ZERO deprecated 1.6 keys ---
    let json_17 = export_cbom_json_with_spec(&all_obs, CbomSpecVersion::V1_7).unwrap();
    let root_17: Value = serde_json::from_str(&json_17).unwrap();
    validate_official_cyclonedx_17_cbom(&root_17);
    assert_eq!(
        root_17["$schema"],
        "http://cyclonedx.org/schema/bom-1.7.schema.json"
    );
    assert_eq!(root_17["specVersion"], "1.7");

    let mut keys_17 = HashSet::new();
    collect_object_keys_recursive(&root_17, &mut keys_17);
    for deprecated_16_key in [
        "curve",
        "signatureAlgorithmRef",
        "subjectPublicKeyRef",
        "certificateExtension",
        "algorithmRef",
        "cryptoRefArray",
    ] {
        assert!(
            !keys_17.contains(deprecated_16_key),
            "CycloneDX 1.7 CBOM emitted deprecated 1.6 key `{deprecated_16_key}`"
        );
    }

    // Verify specific 1.7 field mappings
    let comps = root_17["components"].as_array().unwrap();
    let find_comp = |bom_ref: &str| {
        comps
            .iter()
            .find(|c| c["bom-ref"] == bom_ref)
            .unwrap_or_else(|| panic!("missing component {bom_ref}"))
    };

    // X25519MLKEM768 -> algorithmFamily="ML-KEM", ellipticCurve=None
    let kex_mlkem = find_comp("alg:kem:x25519mlkem768");
    assert_eq!(
        kex_mlkem["cryptoProperties"]["algorithmProperties"]["algorithmFamily"],
        "ML-KEM"
    );
    assert!(kex_mlkem["cryptoProperties"]["algorithmProperties"]
        .get("ellipticCurve")
        .is_none());

    // X25519Kyber768Draft00 -> algorithmFamily=None
    let kex_draft = find_comp("alg:kem:x25519kyber768draft00");
    assert!(kex_draft["cryptoProperties"]["algorithmProperties"]
        .get("algorithmFamily")
        .is_none());

    // X25519 -> ECDH + other/Curve25519
    let kex_x25519 = find_comp("alg:key-agree:x25519");
    assert_eq!(
        kex_x25519["cryptoProperties"]["algorithmProperties"]["algorithmFamily"],
        "ECDH"
    );
    assert_eq!(
        kex_x25519["cryptoProperties"]["algorithmProperties"]["ellipticCurve"],
        "other/Curve25519"
    );

    // secp384r1 -> ECDH + nist/P-384
    let kex_p384 = find_comp("alg:key-agree:secp384r1");
    assert_eq!(
        kex_p384["cryptoProperties"]["algorithmProperties"]["algorithmFamily"],
        "ECDH"
    );
    assert_eq!(
        kex_p384["cryptoProperties"]["algorithmProperties"]["ellipticCurve"],
        "nist/P-384"
    );

    // ECDSA-P-256 pubkey -> ECDSA + nist/P-256
    let pk_ecdsa = find_comp("alg:pubkey:ecdsa-p-256");
    assert_eq!(
        pk_ecdsa["cryptoProperties"]["algorithmProperties"]["algorithmFamily"],
        "ECDSA"
    );
    assert_eq!(
        pk_ecdsa["cryptoProperties"]["algorithmProperties"]["ellipticCurve"],
        "nist/P-256"
    );

    // Ed25519 pubkey -> EdDSA + other/Ed25519
    let pk_ed = find_comp("alg:pubkey:ed25519");
    assert_eq!(
        pk_ed["cryptoProperties"]["algorithmProperties"]["algorithmFamily"],
        "EdDSA"
    );
    assert_eq!(
        pk_ed["cryptoProperties"]["algorithmProperties"]["ellipticCurve"],
        "other/Ed25519"
    );

    // Generic RSA-2048 SPKI -> algorithmFamily=None (no bare "RSA" in CycloneDX 1.7 enum!)
    let pk_rsa = find_comp("alg:pubkey:rsa-2048");
    assert!(pk_rsa["cryptoProperties"]["algorithmProperties"]
        .get("algorithmFamily")
        .is_none());

    // RSA-SHA256 sig -> RSASSA-PKCS1
    let sig_rsa = find_comp("alg:signature:rsa-sha256");
    assert_eq!(
        sig_rsa["cryptoProperties"]["algorithmProperties"]["algorithmFamily"],
        "RSASSA-PKCS1"
    );

    // Composite ML-DSA -> Composite-ML-DSA + no ellipticCurve
    let sig_comp = find_comp("alg:signature:id-mldsa65-ecdsa-p384-sha512");
    assert_eq!(
        sig_comp["cryptoProperties"]["algorithmProperties"]["algorithmFamily"],
        "Composite-ML-DSA"
    );
    assert!(sig_comp["cryptoProperties"]["algorithmProperties"]
        .get("ellipticCurve")
        .is_none());

    // Certificate 1.7 uses certificateFileExtension="der" and relatedCryptographicAssets
    let cert_comp =
        find_comp("cert:sha256:1111111111111111111111111111111111111111111111111111111111111111");
    assert_eq!(
        cert_comp["cryptoProperties"]["certificateProperties"]["certificateFileExtension"],
        "der"
    );
    let cert_rel = cert_comp["cryptoProperties"]["certificateProperties"]
        ["relatedCryptographicAssets"]
        .as_array()
        .unwrap();
    assert_eq!(cert_rel.len(), 2);
    assert_eq!(cert_rel[0]["type"], "algorithm");
    assert_eq!(cert_rel[1]["type"], "publicKey");

    // Protocol (including QUIC) stays protocolProperties.type="tls" and has relatedCryptographicAssets
    for proto in comps
        .iter()
        .filter(|c| c["cryptoProperties"]["assetType"] == "protocol")
    {
        assert_eq!(
            proto["cryptoProperties"]["protocolProperties"]["type"],
            "tls"
        );
        assert!(
            proto["cryptoProperties"]["protocolProperties"]["relatedCryptographicAssets"]
                .as_array()
                .is_some_and(|a| !a.is_empty())
        );
    }

    // Atomic writer + CLI `--cbom-spec` (allowed without `--cbom`!)
    let tmp_17 = std::env::temp_dir().join(format!("tls_xray_cbom17_{}.json", std::process::id()));
    write_cbom_atomic_with_spec(&tmp_17, &all_obs, CbomSpecVersion::V1_7).unwrap();
    let disk_val: Value = serde_json::from_str(&std::fs::read_to_string(&tmp_17).unwrap()).unwrap();
    validate_official_cyclonedx_17_cbom(&disk_val);
    let _ = std::fs::remove_file(&tmp_17);

    let cli_default = Cli::try_parse_from(["tls-xray", "scan"]).unwrap();
    let tls_xray::cli::Commands::Scan(args_def) = cli_default.command;
    assert_eq!(args_def.cbom_spec, CbomSpecVersion::V1_6);

    let cli_17_no_cbom = Cli::try_parse_from(["tls-xray", "scan", "--cbom-spec", "1.7"])
        .expect("--cbom-spec must not require --cbom");
    let tls_xray::cli::Commands::Scan(args_17) = cli_17_no_cbom.command;
    assert_eq!(args_17.cbom_spec, CbomSpecVersion::V1_7);

    let doc_17 = build_cbom_with_spec(&all_obs, CbomSpecVersion::V1_7);
    assert_eq!(doc_17.spec_version, "1.7");
}

#[test]
fn test_cyclonedx_17_cbom_negative_schema_tampering_cases() {
    let now = Utc.with_ymd_and_hms(2026, 6, 1, 0, 0, 0).unwrap();
    let nb = Utc.with_ymd_and_hms(2026, 5, 20, 0, 0, 0).unwrap();
    let na = nb + Duration::days(30);
    let mut cert = synthetic_cert(nb, na, false, "1.2.840.10045.4.3.2");
    cert.pubkey_oid = "1.2.840.10045.2.1".to_string();
    cert.pubkey_alg_name = "ECDSA-P-256".to_string();
    cert.pubkey_bits = Some(256);

    let obs = TlsCryptoObservation {
        sock_cookie: 0x1799,
        transport: Transport::Tcp,
        pid: 1799,
        comm: "curl".to_string(),
        cgroup_id: 1,
        container_id: None,
        pod_uid: None,
        src_ip: Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))),
        src_port: 40000,
        dst_ip: Some(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))),
        dst_port: 443,
        first_seen_ns: 1,
        last_seen_ns: 2,
        tls_version: Some(TLS_VERSION_1_3),
        sni: Some("neg17.example.com".to_string()),
        alpn: vec!["h2".to_string()],
        cipher_suite: Some(0x1302),
        offered_groups: vec![0x001D],
        key_share_groups: vec![0x001D],
        offered_signature_algorithms: vec![0x0403],
        offered_pqc_signature_algorithms: vec![],
        negotiated_group: Some(0x001D),
        ech_offered: false,
        ech_config_id: None,
        hrr_triggered: false,
        hrr_requested_group: None,
        pqc_downgrade: false,
        draft_pqc: false,
        sc081: Some(evaluate_sc081(&cert, CertSource::PeerD2i, 0, now)),
        leaf_cert: Some(cert),
        cert_source: Some(CertSource::PeerD2i),
        chain_len: 1,
        cert_verify_ret: Some(1),
        risk_level: RiskLevel::HighPqcVulnerable,
        risk_reasons: vec![],
    };

    let base_json = export_cbom_json_with_spec(&[obs], CbomSpecVersion::V1_7).unwrap();
    let base: Value = serde_json::from_str(&base_json).unwrap();
    validate_official_cyclonedx_17_cbom(&base);

    // 1. Invalid algorithmFamily = "RSA" (not in official closed enum)
    let mut t1 = base.clone();
    let alg = t1["components"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|c| c["cryptoProperties"]["assetType"] == "algorithm")
        .unwrap();
    alg["cryptoProperties"]["algorithmProperties"]["algorithmFamily"] =
        Value::String("RSA".to_string());
    assert!(
        try_validate_official_cyclonedx_17_cbom(&t1).is_err(),
        "invalid algorithmFamily='RSA' must fail 1.7 schema"
    );

    // 2. Unnamespaced ellipticCurve = "X25519" (must be "other/Curve25519")
    let mut t2 = base.clone();
    let alg2 = t2["components"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|c| c["bom-ref"] == "alg:key-agree:x25519")
        .unwrap();
    alg2["cryptoProperties"]["algorithmProperties"]["ellipticCurve"] =
        Value::String("X25519".to_string());
    assert!(
        try_validate_official_cyclonedx_17_cbom(&t2).is_err(),
        "unnamespaced ellipticCurve='X25519' must fail 1.7 schema"
    );

    // 3. Additional unknown field on relatedCryptographicAssets item
    let mut t3 = base.clone();
    let cert_c = t3["components"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|c| c["cryptoProperties"]["assetType"] == "certificate")
        .unwrap();
    cert_c["cryptoProperties"]["certificateProperties"]["relatedCryptographicAssets"][0]
        .as_object_mut()
        .unwrap()
        .insert("extraBogus".to_string(), Value::Bool(true));
    assert!(
        try_validate_official_cyclonedx_17_cbom(&t3).is_err(),
        "extra field on relatedCryptographicAssets must fail 1.7 schema"
    );

    // 4. Invalid bomFormat & invalid RFC3339 timestamp
    let mut t4a = base.clone();
    t4a["bomFormat"] = Value::String("NotCycloneDX".to_string());
    assert!(
        try_validate_official_cyclonedx_17_cbom(&t4a).is_err(),
        "invalid bomFormat must fail 1.7 schema"
    );
    let mut t4b = base.clone();
    t4b["metadata"]["timestamp"] = Value::String("not-a-timestamp".to_string());
    assert!(
        try_validate_official_cyclonedx_17_cbom(&t4b).is_err(),
        "invalid metadata.timestamp must fail 1.7 schema format check"
    );

    // 5. Additional unknown field on cryptoProperties (additionalProperties: false)
    let mut t5 = base.clone();
    t5["components"][0]["cryptoProperties"]
        .as_object_mut()
        .unwrap()
        .insert(
            "bogusCryptoField".to_string(),
            Value::String("bad".to_string()),
        );
    assert!(
        try_validate_official_cyclonedx_17_cbom(&t5).is_err(),
        "extra field on cryptoProperties must fail 1.7 schema"
    );
}

// ---------------------------------------------------------------------------
// Stage 2 (v0.4.0): ECH (RFC 9849), RFC 10073 Composite ML-DSA, SLH-DSA, & R4
// ---------------------------------------------------------------------------

fn append_extension_to_ch_body(ch_body: &mut Vec<u8>, ext: &[u8]) {
    let mut pos = 2 + 32; // legacy_version + random
    pos += 1 + ch_body[pos] as usize; // session_id
    pos += 2 + u16::from_be_bytes([ch_body[pos], ch_body[pos + 1]]) as usize; // cipher_suites
    pos += 1 + ch_body[pos] as usize; // compression_methods
    let old_ext_len = u16::from_be_bytes([ch_body[pos], ch_body[pos + 1]]);
    ch_body[pos..pos + 2].copy_from_slice(&(old_ext_len + ext.len() as u16).to_be_bytes());
    ch_body.extend_from_slice(ext);
}

fn build_ech_outer_ext(config_id: u8, enc: &[u8], payload: &[u8]) -> Vec<u8> {
    let mut data = Vec::new();
    data.push(0x00); // outer(0)
    data.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]); // HKDF-SHA256 / AES-128-GCM
    data.push(config_id);
    data.extend_from_slice(&(enc.len() as u16).to_be_bytes());
    data.extend_from_slice(enc);
    data.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    data.extend_from_slice(payload);
    build_ext(EXT_ENCRYPTED_CLIENT_HELLO, &data)
}

#[test]
fn test_ech_rfc9849_parser_cli_cbom_and_metrics() {
    // Valid outer(0)
    let mut outer_valid = vec![0x00, 0x00, 0x01, 0x00, 0x01, 0x2A];
    outer_valid.extend_from_slice(&32u16.to_be_bytes());
    outer_valid.extend_from_slice(&[0xEEu8; 32]);
    outer_valid.extend_from_slice(&16u16.to_be_bytes());
    outer_valid.extend_from_slice(&[0xAAu8; 16]);
    assert_eq!(parse_ech_extension(&outer_valid), Some((true, Some(0x2A))));

    // Valid outer(0) with 0-byte enc (e.g. HRR CH2) and non-empty payload
    let outer_zero_enc = vec![
        0x00, 0x00, 0x01, 0x00, 0x01, 0x07, 0x00, 0x00, 0x00, 0x01, 0xFF,
    ];
    assert_eq!(parse_ech_extension(&outer_zero_enc), Some((true, Some(7))));

    // Valid inner(1) with 0 trailing bytes
    assert_eq!(parse_ech_extension(&[0x01]), Some((true, None)));

    // Fail-closed negatives:
    assert_eq!(parse_ech_extension(&[]), None); // empty
    assert_eq!(parse_ech_extension(&[0x02]), None); // unknown ech_type
    assert_eq!(
        parse_ech_extension(&[0xFF, 0x00, 0x01, 0x00, 0x01, 0x01]),
        None
    ); // invalid type
    assert_eq!(parse_ech_extension(&[0x01, 0x00]), None); // inner with trailing byte
                                                          // Too-short outer (< 5B after type byte: missing cipher_suite or config_id)
    for short_len in 1..=5 {
        assert_eq!(
            parse_ech_extension(&outer_valid[..short_len]),
            None,
            "outer truncated to {short_len} bytes must fail closed"
        );
    }
    // Truncated enc length prefix (only 1 byte of 2-byte length)
    assert_eq!(
        parse_ech_extension(&[0x00, 0x00, 0x01, 0x00, 0x01, 0x2A, 0x00]),
        None
    );
    // Truncated enc body (declares 32B enc, provides only 10B)
    let mut trunc_enc = vec![0x00, 0x00, 0x01, 0x00, 0x01, 0x2A];
    trunc_enc.extend_from_slice(&32u16.to_be_bytes());
    trunc_enc.extend_from_slice(&[0xEEu8; 10]);
    assert_eq!(parse_ech_extension(&trunc_enc), None);
    // Truncated enc with huge declared length (u16::MAX overflow / out-of-bounds check)
    let mut huge_enc = vec![0x00, 0x00, 0x01, 0x00, 0x01, 0x2A];
    huge_enc.extend_from_slice(&u16::MAX.to_be_bytes());
    huge_enc.extend_from_slice(&[0xEEu8; 4]);
    assert_eq!(parse_ech_extension(&huge_enc), None);
    // Missing / truncated payload length prefix after valid enc
    let mut missing_payload_hdr = vec![0x00, 0x00, 0x01, 0x00, 0x01, 0x2A, 0x00, 0x00];
    assert_eq!(parse_ech_extension(&missing_payload_hdr), None);
    missing_payload_hdr.push(0x00); // only 1 byte of 2-byte payload length
    assert_eq!(parse_ech_extension(&missing_payload_hdr), None);
    // outer with empty payload (< 1)
    assert_eq!(
        parse_ech_extension(&[0x00, 0x00, 0x01, 0x00, 0x01, 0x01, 0x00, 0x00, 0x00, 0x00]),
        None
    );
    // Truncated payload body (declares 16B payload, provides 15B or 0B)
    assert_eq!(
        parse_ech_extension(&outer_valid[..outer_valid.len() - 1]),
        None
    );
    let mut trunc_payload_zero = vec![0x00, 0x00, 0x01, 0x00, 0x01, 0x2A, 0x00, 0x00];
    trunc_payload_zero.extend_from_slice(&16u16.to_be_bytes());
    assert_eq!(parse_ech_extension(&trunc_payload_zero), None);
    // outer with extra trailing garbage byte
    let mut outer_trailing = outer_valid.clone();
    outer_trailing.push(0x99);
    assert_eq!(parse_ech_extension(&outer_trailing), None);

    // Static source-level guard: `parse_ech_extension` must remain strictly zero-copy / zero-alloc
    // (must never invoke `read_vec_u16`, `to_vec`, `Vec::`, or `vec!`).
    let parser_src = include_str!("../src/tls/parser.rs");
    let fn_start = parser_src
        .find("pub fn parse_ech_extension(")
        .expect("locate parse_ech_extension in src/tls/parser.rs");
    let fn_tail = &parser_src[fn_start..];
    let fn_end = fn_tail
        .find("\nfn parse_sni_extension(")
        .expect("locate end of parse_ech_extension in src/tls/parser.rs");
    let ech_fn_body = &fn_tail[..fn_end];
    assert!(
        ech_fn_body.contains("skip_vec_u16"),
        "parse_ech_extension must use zero-copy skip_vec_u16"
    );
    for forbidden in ["read_vec_u16", "to_vec", "Vec::", "vec!["] {
        assert!(
            !ech_fn_body.contains(forbidden),
            "parse_ech_extension must not call `{forbidden}` (zero-plaintext / zero-alloc invariant)"
        );
    }

    // End-to-end ClientHello + ServerHello + cookie-bound leaf cert with outer SNI != leaf CN
    let mut ch_body = build_client_hello_body(
        "cloudflare-ech.com",
        &["h2"],
        &[0x1302],
        &[TLS_VERSION_1_3],
        &[0x11EC, 0x001D],
        &[(0x11EC, 1216)],
        false,
    );
    let canary_enc = b"CANARY_ECH_ENC_MUST_NOT_LEAK_123";
    let canary_payload = b"CANARY_ECH_PAYLOAD_SECRET_999";
    append_extension_to_ch_body(
        &mut ch_body,
        &build_ech_outer_ext(42, canary_enc, canary_payload),
    );

    let ch_rec = wrap_tls_record(0x16, 0x0301, &wrap_handshake_msg(0x01, &ch_body));
    let sh_rec = wrap_tls_record(
        0x16,
        0x0303,
        &wrap_handshake_msg(
            0x02,
            &build_server_hello_body(false, 0x1302, Some(TLS_VERSION_1_3), Some((0x11EC, 1120))),
        ),
    );
    let inner_der = generate_test_cert_der(
        "secret-inner.example.com",
        &["secret-inner.example.com"],
        &[],
        false,
    );

    let mut corr = Correlator::new();
    corr.ingest(make_event(10_000, 0xEC01, 8001, EventKind::TlsTx, ch_rec));
    corr.ingest(make_event(20_000, 0xEC01, 8001, EventKind::TlsRx, sh_rec));
    corr.ingest(make_event(
        25_000,
        0xEC01,
        8001,
        EventKind::X509Der,
        inner_der,
    ));
    let mut vfy = make_event(26_000, 0xEC01, 8001, EventKind::X509Verify, vec![]);
    vfy.verify_ret = 1;
    corr.ingest(vfy);

    let obs = corr.observations();
    assert_eq!(obs.len(), 1);
    assert!(obs[0].ech_offered);
    assert_eq!(obs[0].ech_config_id, Some(42));
    assert_eq!(obs[0].sni.as_deref(), Some("cloudflare-ech.com"));
    assert_eq!(
        obs[0].leaf_cert.as_ref().and_then(|c| c.subject_cn.as_deref()),
        Some("secret-inner.example.com"),
        "sock_cookie != 0 ECH connection must retain inner leaf cert without outer-SNI mismatch rejection"
    );

    // Zero-plaintext: serialized observation, CBOM 1.6, CBOM 1.7, CLI table/summary must NEVER contain enc/payload
    let obs_json = serde_json::to_string(&obs).unwrap();
    assert!(!obs_json.contains("CANARY_ECH_ENC") && !obs_json.contains("CANARY_ECH_PAYLOAD"));
    assert!(!obs_json.contains("ech_accepted"));

    let table = render_observations_table(&obs);
    assert!(
        table.contains("[ECH]"),
        "CLI table must mark ECH connections: {table}"
    );
    let summary = render_summary(&obs, &ProbeStats::default());
    assert!(
        summary.contains("ech=1"),
        "CLI summary must report ech=1: {summary}"
    );

    // Prometheus zero-label metric parity
    let snap = corr.metrics_snapshot(ProbeStats::default());
    assert_eq!(snap.ech_offered, 1);
    let prom = render_prometheus_metrics(&snap);
    assert!(prom.contains("tls_xray_ech_offered 1"));

    // CBOM 1.6 + 1.7 strict schema & ECH properties
    for spec in [CbomSpecVersion::V1_6, CbomSpecVersion::V1_7] {
        let cbom_json = export_cbom_json_with_spec(&obs, spec).unwrap();
        assert!(!cbom_json.contains("CANARY_ECH_ENC") && !cbom_json.contains("CANARY_ECH_PAYLOAD"));
        let root: Value = serde_json::from_str(&cbom_json).unwrap();
        match spec {
            CbomSpecVersion::V1_6 => validate_official_cyclonedx_16_cbom(&root),
            CbomSpecVersion::V1_7 => validate_official_cyclonedx_17_cbom(&root),
        }
        let proto = root["components"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["cryptoProperties"]["assetType"] == "protocol")
            .unwrap();
        let props = proto["properties"].as_array().unwrap();
        let find_prop = |name: &str| {
            props
                .iter()
                .find(|p| p["name"] == name)
                .and_then(|p| p["value"].as_str())
        };
        assert_eq!(find_prop("tls-xray:ech_offered"), Some("true"));
        assert_eq!(find_prop("tls-xray:sni_scope"), Some("ech_outer"));
        assert_eq!(find_prop("tls-xray:ech_config_id"), Some("42"));
    }
}

#[test]
fn test_ech_memory_bio_fallback_unique_concurrent_ssl_ptr_and_non_ech() {
    let make_ech_ch = |outer_sni: &str, cfg_id: u8| {
        let mut body = build_client_hello_body(
            outer_sni,
            &["h2"],
            &[0x1302],
            &[TLS_VERSION_1_3],
            &[0x11EC],
            &[(0x11EC, 64)],
            false,
        );
        append_extension_to_ch_body(&mut body, &build_ech_outer_ext(cfg_id, &[1, 2], &[3, 4]));
        wrap_tls_record(0x16, 0x0301, &wrap_handshake_msg(0x01, &body))
    };

    let inner_der = generate_test_cert_der(
        "inner-hidden.example.com",
        &["inner-hidden.example.com"],
        &[],
        false,
    );

    // 1. Single unambiguous ECH candidate (same PID, +-500ms, empty certs) -> matches!
    {
        let mut corr = Correlator::new();
        let mut ch_ev = make_event(
            1_000_000,
            0xE001,
            5001,
            EventKind::TlsTx,
            make_ech_ch("outer.example.com", 1),
        );
        ch_ev.ssl_ptr = 0;
        corr.ingest(ch_ev);

        let mut der_ev = make_event(1_050_000, 0, 5001, EventKind::X509Der, inner_der.clone());
        der_ev.ssl_ptr = 0;
        der_ev.cert_source = CertSource::GoX509;
        corr.ingest(der_ev);

        let obs = corr.observations();
        assert_eq!(obs.len(), 1);
        assert_eq!(
            obs[0]
                .leaf_cert
                .as_ref()
                .and_then(|c| c.subject_cn.as_deref()),
            Some("inner-hidden.example.com")
        );
    }

    // 2. Two concurrent ECH candidates on same PID within +-500ms -> strictly fail-closed skipped!
    {
        let mut corr = Correlator::new();
        let mut ch1 = make_event(
            2_000_000,
            0xE101,
            5002,
            EventKind::TlsTx,
            make_ech_ch("outer1.example.com", 1),
        );
        ch1.ssl_ptr = 0;
        let mut ch2 = make_event(
            2_010_000,
            0xE102,
            5002,
            EventKind::TlsTx,
            make_ech_ch("outer2.example.com", 2),
        );
        ch2.ssl_ptr = 0;
        corr.ingest(ch1);
        corr.ingest(ch2);

        let mut der_ev = make_event(2_020_000, 0, 5002, EventKind::X509Der, inner_der.clone());
        der_ev.ssl_ptr = 0;
        der_ev.cert_source = CertSource::GoX509;
        corr.ingest(der_ev);

        let obs = corr.observations();
        assert_eq!(obs.len(), 2);
        assert!(
            obs.iter().all(|o| o.leaf_cert.is_none()),
            "concurrent ECH flows must fail-closed to avoid cross-connection cert pollution"
        );
    }

    // 3. Mismatched non-zero ssl_ptr hard-rejected even on single ECH candidate!
    {
        let mut corr = Correlator::new();
        let mut ch1 = make_event(
            3_000_000,
            0xE201,
            5003,
            EventKind::TlsTx,
            make_ech_ch("outer.example.com", 3),
        );
        ch1.ssl_ptr = 0xDEAD_0001;
        corr.ingest(ch1);

        let mut der_ev = make_event(3_010_000, 0, 5003, EventKind::X509Der, inner_der.clone());
        der_ev.ssl_ptr = 0xDEAD_0002; // conflicting non-zero ssl_ptr
        corr.ingest(der_ev);

        let obs = corr.observations();
        assert_eq!(obs.len(), 1);
        assert!(
            obs[0].leaf_cert.is_none(),
            "ssl_ptr conflict must be hard-rejected on ECH"
        );
    }

    // 4. Non-ECH single candidate with mismatched SNI must NOT trigger ECH fallback!
    {
        let mut corr = Correlator::new();
        let non_ech_ch = wrap_tls_record(
            0x16,
            0x0301,
            &wrap_handshake_msg(
                0x01,
                &build_client_hello_body(
                    "different-host.example.com",
                    &["h2"],
                    &[0x1302],
                    &[TLS_VERSION_1_3],
                    &[0x11EC],
                    &[(0x11EC, 64)],
                    false,
                ),
            ),
        );
        let mut ch1 = make_event(4_000_000, 0xE301, 5004, EventKind::TlsTx, non_ech_ch);
        ch1.ssl_ptr = 0;
        corr.ingest(ch1);

        let mut der_ev = make_event(4_010_000, 0, 5004, EventKind::X509Der, inner_der);
        der_ev.ssl_ptr = 0;
        der_ev.cert_source = CertSource::GoX509;
        corr.ingest(der_ev);

        let obs = corr.observations();
        assert_eq!(obs.len(), 1);
        assert!(
            obs[0].leaf_cert.is_none(),
            "non-ECH connection must never trigger ECH fallback"
        );
    }
}

#[test]
fn test_rfc10073_composite_mldsa_18_oids_and_cbom17() {
    let expected: [(&str, &str, u8, &str); 18] = [
        (
            "1.3.6.1.5.5.7.6.37",
            "id-MLDSA44-RSA2048-PSS-SHA256",
            2,
            "44",
        ),
        (
            "1.3.6.1.5.5.7.6.38",
            "id-MLDSA44-RSA2048-PKCS15-SHA256",
            2,
            "44",
        ),
        ("1.3.6.1.5.5.7.6.39", "id-MLDSA44-Ed25519-SHA512", 2, "44"),
        (
            "1.3.6.1.5.5.7.6.40",
            "id-MLDSA44-ECDSA-P256-SHA256",
            2,
            "44",
        ),
        (
            "1.3.6.1.5.5.7.6.41",
            "id-MLDSA65-RSA3072-PSS-SHA512",
            3,
            "65",
        ),
        (
            "1.3.6.1.5.5.7.6.42",
            "id-MLDSA65-RSA3072-PKCS15-SHA512",
            3,
            "65",
        ),
        (
            "1.3.6.1.5.5.7.6.43",
            "id-MLDSA65-RSA4096-PSS-SHA512",
            3,
            "65",
        ),
        (
            "1.3.6.1.5.5.7.6.44",
            "id-MLDSA65-RSA4096-PKCS15-SHA512",
            3,
            "65",
        ),
        (
            "1.3.6.1.5.5.7.6.45",
            "id-MLDSA65-ECDSA-P256-SHA512",
            3,
            "65",
        ),
        (
            "1.3.6.1.5.5.7.6.46",
            "id-MLDSA65-ECDSA-P384-SHA512",
            3,
            "65",
        ),
        (
            "1.3.6.1.5.5.7.6.47",
            "id-MLDSA65-ECDSA-brainpoolP256r1-SHA512",
            3,
            "65",
        ),
        ("1.3.6.1.5.5.7.6.48", "id-MLDSA65-Ed25519-SHA512", 3, "65"),
        (
            "1.3.6.1.5.5.7.6.49",
            "id-MLDSA87-ECDSA-P384-SHA512",
            5,
            "87",
        ),
        (
            "1.3.6.1.5.5.7.6.50",
            "id-MLDSA87-ECDSA-brainpoolP384r1-SHA512",
            5,
            "87",
        ),
        ("1.3.6.1.5.5.7.6.51", "id-MLDSA87-Ed448-SHAKE256", 5, "87"),
        (
            "1.3.6.1.5.5.7.6.52",
            "id-MLDSA87-RSA3072-PSS-SHA512",
            5,
            "87",
        ),
        (
            "1.3.6.1.5.5.7.6.53",
            "id-MLDSA87-RSA4096-PSS-SHA512",
            5,
            "87",
        ),
        (
            "1.3.6.1.5.5.7.6.54",
            "id-MLDSA87-ECDSA-P521-SHA512",
            5,
            "87",
        ),
    ];

    let now = Utc.with_ymd_and_hms(2026, 6, 1, 0, 0, 0).unwrap();
    let nb = Utc.with_ymd_and_hms(2026, 5, 25, 0, 0, 0).unwrap();
    let na = nb + Duration::days(30);

    for (oid, name, q_level, param) in expected {
        let meta =
            lookup_algorithm_oid(oid).unwrap_or_else(|| panic!("missing RFC 10073 OID {oid}"));
        assert_eq!(meta.oid, oid);
        assert_eq!(meta.name, name);
        assert!(meta.is_pqc);
        assert!(!meta.is_weak);
        assert!(meta.is_composite);
        assert_eq!(meta.nist_quantum_level, q_level);
        assert_eq!(meta.parameter_set, Some(param));
    }

    // Non-composite ML-DSA-65 must have is_composite == false
    assert!(
        !lookup_algorithm_oid("2.16.840.1.101.3.4.3.18")
            .unwrap()
            .is_composite
    );

    // Verify CBOM 1.7 maps RFC 10073 composite cert to algorithmFamily="Composite-ML-DSA", ellipticCurve=None
    let cert = synthetic_cert(nb, na, false, "1.3.6.1.5.5.7.6.37");
    let obs = TlsCryptoObservation {
        sock_cookie: 0xC037,
        transport: Transport::Tcp,
        pid: 9037,
        comm: "pqc".to_string(),
        cgroup_id: 1,
        container_id: None,
        pod_uid: None,
        src_ip: Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))),
        src_port: 40037,
        dst_ip: Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))),
        dst_port: 443,
        first_seen_ns: 1,
        last_seen_ns: 2,
        tls_version: Some(TLS_VERSION_1_3),
        sni: Some("comp37.example.com".to_string()),
        alpn: vec!["h2".to_string()],
        cipher_suite: Some(0x1302),
        offered_groups: vec![0x11EC],
        key_share_groups: vec![0x11EC],
        offered_signature_algorithms: vec![],
        offered_pqc_signature_algorithms: vec![],
        negotiated_group: Some(0x11EC),
        ech_offered: false,
        ech_config_id: None,
        hrr_triggered: false,
        hrr_requested_group: None,
        pqc_downgrade: false,
        draft_pqc: false,
        sc081: Some(evaluate_sc081(&cert, CertSource::PeerD2i, 0, now)),
        leaf_cert: Some(cert),
        cert_source: Some(CertSource::PeerD2i),
        chain_len: 1,
        cert_verify_ret: Some(1),
        risk_level: RiskLevel::QuantumSafe,
        risk_reasons: vec![],
    };
    let json_17 = export_cbom_json_with_spec(&[obs], CbomSpecVersion::V1_7).unwrap();
    let root: Value = serde_json::from_str(&json_17).unwrap();
    validate_official_cyclonedx_17_cbom(&root);
    let sig_alg = root["components"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["bom-ref"] == "alg:signature:id-mldsa44-rsa2048-pss-sha256")
        .unwrap();
    assert_eq!(
        sig_alg["cryptoProperties"]["algorithmProperties"]["algorithmFamily"],
        "Composite-ML-DSA"
    );
    assert!(sig_alg["cryptoProperties"]["algorithmProperties"]
        .get("ellipticCurve")
        .is_none());
}

#[test]
fn test_slhdsa_12_signature_schemes_and_sig_algs_cert_extension() {
    let slh_cases: [(u16, &str, u8, &str); 12] = [
        (0x0911, "slhdsa_sha2_128s", 1, "2.16.840.1.101.3.4.3.20"),
        (0x0912, "slhdsa_sha2_128f", 1, "2.16.840.1.101.3.4.3.21"),
        (0x0913, "slhdsa_sha2_192s", 3, "2.16.840.1.101.3.4.3.22"),
        (0x0914, "slhdsa_sha2_192f", 3, "2.16.840.1.101.3.4.3.23"),
        (0x0915, "slhdsa_sha2_256s", 5, "2.16.840.1.101.3.4.3.24"),
        (0x0916, "slhdsa_sha2_256f", 5, "2.16.840.1.101.3.4.3.25"),
        (0x0917, "slhdsa_shake_128s", 1, "2.16.840.1.101.3.4.3.26"),
        (0x0918, "slhdsa_shake_128f", 1, "2.16.840.1.101.3.4.3.27"),
        (0x0919, "slhdsa_shake_192s", 3, "2.16.840.1.101.3.4.3.28"),
        (0x091A, "slhdsa_shake_192f", 3, "2.16.840.1.101.3.4.3.29"),
        (0x091B, "slhdsa_shake_256s", 5, "2.16.840.1.101.3.4.3.30"),
        (0x091C, "slhdsa_shake_256f", 5, "2.16.840.1.101.3.4.3.31"),
    ];

    for (code, name, level, oid) in slh_cases {
        let info =
            lookup_signature_scheme(code).unwrap_or_else(|| panic!("missing SLH-DSA 0x{code:04X}"));
        assert_eq!(info.name, name);
        assert!(info.is_pqc);
        assert!(is_pqc_signature_scheme(code));
        assert_eq!(info.nist_quantum_level, level);
        assert_eq!(info.oid, Some(oid));
        assert_eq!(signature_scheme_display(code), name);
    }

    // Unassigned IANA ranges must remain unmapped (zero guessed TBD codepoints)
    for unassigned in [0x0907u16, 0x0910, 0x091D, 0x0920] {
        assert!(lookup_signature_scheme(unassigned).is_none());
    }

    // Parse ClientHello carrying EXT_SIGNATURE_ALGORITHMS_CERT (0x0032) with SLH-DSA
    let mut ch_body = build_client_hello_body(
        "slhdsa-cert-ext.example.com",
        &["h2"],
        &[0x1302],
        &[TLS_VERSION_1_3],
        &[0x11EC],
        &[(0x11EC, 64)],
        false,
    );
    let cert_schemes: [u16; 3] = [0x0911, 0x091C, 0x0403];
    let mut cert_sig_data = Vec::new();
    cert_sig_data.extend_from_slice(&((cert_schemes.len() * 2) as u16).to_be_bytes());
    for s in cert_schemes {
        cert_sig_data.extend_from_slice(&s.to_be_bytes());
    }
    append_extension_to_ch_body(
        &mut ch_body,
        &build_ext(EXT_SIGNATURE_ALGORITHMS_CERT, &cert_sig_data),
    );

    let parsed = parse_client_hello(&ch_body).expect("parse CH with signature_algorithms_cert");
    assert_eq!(
        parsed.signature_algorithms_cert,
        vec![0x0911, 0x091C, 0x0403]
    );

    let mut corr = Correlator::new();
    corr.ingest(make_event(
        1_000,
        0x511D,
        5110,
        EventKind::TlsTx,
        wrap_tls_record(0x16, 0x0301, &wrap_handshake_msg(0x01, &ch_body)),
    ));
    let obs = corr.observations();
    assert_eq!(obs.len(), 1);
    assert_eq!(
        obs[0].offered_pqc_signature_algorithms,
        vec!["slhdsa_sha2_128s", "slhdsa_shake_256f"]
    );
}

#[test]
fn test_r4_quic_unauthenticated_client_initial_returns_without_state_pollution() {
    let make_ch = |sni: &str| {
        build_crypto_frame(
            0,
            &wrap_handshake_msg(
                0x01,
                &build_client_hello_body(
                    sni,
                    &["h3"],
                    &[0x1302],
                    &[TLS_VERSION_1_3],
                    &[0x11EC],
                    &[(0x11EC, 64)],
                    false,
                ),
            ),
        )
    };

    let mut corr = Correlator::new();
    let dcid = [0x71u8; 8];
    let scid = [0x81u8; 8];
    let real_cli = build_protected_quic_initial(
        QuicVersion::V1,
        QuicRole::Client,
        &dcid,
        &dcid,
        &scid,
        &[],
        0,
        2,
        &make_ch("r4-quic-clean.example.com"),
    );
    corr.ingest(make_event(
        10_000,
        0x9401,
        9401,
        EventKind::QuicTx,
        real_cli,
    ));
    let cid_len_before = corr.quic_cid_index_len();

    // Send a second packet with the same DCID and a retry token but mismatched SCID:
    // `try_authenticate_client_initial` passes statelessly, but `QuicInitialTracker::ingest`
    // rejects it (`out.authenticated == false`). With `if !out.authenticated { return; }`,
    // it must NOT reset handshake, clear CIDs, or touch `last_seen_ns`.
    let forged_retry_cli = build_protected_quic_initial(
        QuicVersion::V1,
        QuicRole::Client,
        &dcid,
        &dcid,
        &[0x99u8; 8],
        b"forged-token",
        1,
        2,
        &make_ch("attacker.example.com"),
    );
    corr.ingest(make_event(
        50_000,
        0x9401,
        9401,
        EventKind::QuicTx,
        forged_retry_cli,
    ));

    assert_eq!(corr.quic_cid_index_len(), cid_len_before);
    let obs = corr.observations();
    assert_eq!(obs.len(), 1);
    assert_eq!(obs[0].sni.as_deref(), Some("r4-quic-clean.example.com"));
    assert_eq!(obs[0].last_seen_ns, 10_000);
}

// ---------------------------------------------------------------------------
// v0.5.0 Module 2: OpenSSL 4.0 curveSM2MLKEM768 & RFC 8998 ShangMi Codepoints + CBOM 1.7
// ---------------------------------------------------------------------------

#[test]
fn test_v050_openssl40_sm2mlkem768_and_rfc8998_codepoints_and_cbom17() {
    use tls_xray::tls::{is_standardized_pqc_group, lookup_cipher_suite};

    // 1. NamedGroup 0x11EE (4590) curveSM2MLKEM768
    let sm2_mlkem = lookup_named_group(0x11EE).expect("0x11EE curveSM2MLKEM768 registered");
    assert_eq!(sm2_mlkem.id, 4590);
    assert_eq!(sm2_mlkem.name, "curveSM2MLKEM768");
    assert_eq!(sm2_mlkem.kind, NamedGroupKind::HybridPqc);
    assert_eq!(sm2_mlkem.nist_quantum_level, 3);
    assert_eq!(sm2_mlkem.cbom_primitive, "kem");
    assert_eq!(sm2_mlkem.parameter_set_identifier, Some("768"));
    assert_eq!(sm2_mlkem.curve, None);
    assert_eq!(sm2_mlkem.oid, None);
    assert!(is_standardized_pqc_group(0x11EE));

    // 2. NamedGroup 0x0029 (41) curveSM2 (RFC 8998)
    let sm2 = lookup_named_group(0x0029).expect("0x0029 curveSM2 registered");
    assert_eq!(sm2.id, 41);
    assert_eq!(sm2.name, "curveSM2");
    assert_eq!(sm2.kind, NamedGroupKind::Classical);
    assert_eq!(sm2.nist_quantum_level, 0);
    assert_eq!(sm2.cbom_primitive, "key-agree");
    assert_eq!(sm2.parameter_set_identifier, Some("256"));
    assert_eq!(sm2.curve, Some("SM2"));
    assert_eq!(sm2.oid, Some("1.2.156.10197.1.301"));
    assert!(!is_standardized_pqc_group(0x0029));

    // 3. CipherSuites 0x00C6 TLS_SM4_GCM_SM3 and 0x00C7 TLS_SM4_CCM_SM3
    let sm4_gcm = lookup_cipher_suite(0x00C6).expect("0x00C6 TLS_SM4_GCM_SM3 registered");
    assert_eq!(sm4_gcm.name, "TLS_SM4_GCM_SM3");
    assert_eq!(sm4_gcm.aead, "SM4-GCM");
    assert_eq!(sm4_gcm.mode, Some("gcm"));
    assert_eq!(sm4_gcm.hash, "SM3");
    assert_eq!(sm4_gcm.symmetric_bits, 128);
    assert_eq!(sm4_gcm.nist_quantum_level, 1);
    assert!(sm4_gcm.is_tls13);
    assert!(!sm4_gcm.is_weak);

    let sm4_ccm = lookup_cipher_suite(0x00C7).expect("0x00C7 TLS_SM4_CCM_SM3 registered");
    assert_eq!(sm4_ccm.name, "TLS_SM4_CCM_SM3");
    assert_eq!(sm4_ccm.aead, "SM4-CCM");
    assert_eq!(sm4_ccm.mode, Some("ccm"));
    assert_eq!(sm4_ccm.hash, "SM3");
    assert_eq!(sm4_ccm.symmetric_bits, 128);
    assert_eq!(sm4_ccm.nist_quantum_level, 1);
    assert!(sm4_ccm.is_tls13);
    assert!(!sm4_ccm.is_weak);

    // 4. SignatureScheme 0x0708 sm2sig_sm3
    let sm2_sig = lookup_signature_scheme(0x0708).expect("0x0708 sm2sig_sm3 registered");
    assert_eq!(sm2_sig.name, "sm2sig_sm3");
    assert!(!sm2_sig.is_pqc);
    assert_eq!(sm2_sig.nist_quantum_level, 0);
    assert_eq!(sm2_sig.oid, Some("1.2.156.10197.1.501"));
    assert!(!is_pqc_signature_scheme(0x0708));

    // 5. X.509 OIDs: SM2-SM3 & SM2
    let oid_sig = lookup_algorithm_oid("1.2.156.10197.1.501").expect("SM2-SM3 OID");
    assert_eq!(oid_sig.name, "SM2-SM3");
    assert!(!oid_sig.is_pqc);
    assert!(!oid_sig.is_weak);
    assert_eq!(oid_sig.nist_quantum_level, 0);

    let oid_pk = lookup_algorithm_oid("1.2.156.10197.1.301").expect("SM2 pubkey OID");
    assert_eq!(oid_pk.name, "SM2");
    assert_eq!(oid_pk.default_bits, Some(256));
    assert!(!oid_pk.is_pqc);

    // 6. Silent downgrade check: client offers curveSM2MLKEM768 (0x11EE), server selects curveSM2 (0x0029)
    let dg = analyze_pqc_downgrade(
        Some(TLS_VERSION_1_3),
        &[0x11EE, 0x0029],
        &[0x11EE],
        Some(0x0029),
    );
    assert!(dg.client_offered_rfc10024_pqc);
    assert!(dg.pqc_downgrade);

    // 7. CycloneDX 1.6 and 1.7 strict schema & exact CBOM 1.7 property mappings
    let now = Utc.with_ymd_and_hms(2026, 12, 25, 0, 0, 0).unwrap();
    let nb = Utc.with_ymd_and_hms(2026, 12, 1, 0, 0, 0).unwrap();
    let na = nb + Duration::days(30);
    let mut sm2_cert = synthetic_cert(nb, na, false, "1.2.156.10197.1.501");
    sm2_cert.sha256_fingerprint =
        "5555555555555555555555555555555555555555555555555555555555555555".to_string();
    sm2_cert.subject_cn = Some("sm2.example.com".to_string());
    sm2_cert.pubkey_oid = "1.2.156.10197.1.301".to_string();
    sm2_cert.pubkey_alg_name = "SM2".to_string();
    sm2_cert.pubkey_bits = Some(256);

    let obs_hybrid = TlsCryptoObservation {
        sock_cookie: 0x5001,
        transport: Transport::Tcp,
        pid: 5001,
        comm: "openssl".to_string(),
        cgroup_id: 1,
        container_id: None,
        pod_uid: None,
        src_ip: Some(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))),
        src_port: 45001,
        dst_ip: Some(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))),
        dst_port: 443,
        first_seen_ns: 1_000,
        last_seen_ns: 2_000,
        tls_version: Some(TLS_VERSION_1_3),
        sni: Some("sm2-mlkem.example.com".to_string()),
        alpn: vec!["h2".to_string()],
        cipher_suite: Some(0x00C6),
        offered_groups: vec![0x11EE, 0x0029],
        key_share_groups: vec![0x11EE],
        offered_signature_algorithms: vec![0x0708],
        offered_pqc_signature_algorithms: vec![],
        negotiated_group: Some(0x11EE),
        ech_offered: false,
        ech_config_id: None,
        hrr_triggered: false,
        hrr_requested_group: None,
        pqc_downgrade: false,
        draft_pqc: false,
        sc081: Some(evaluate_sc081(&sm2_cert, CertSource::PeerD2i, 0, now)),
        leaf_cert: Some(sm2_cert),
        cert_source: Some(CertSource::PeerD2i),
        chain_len: 1,
        cert_verify_ret: Some(1),
        risk_level: RiskLevel::MediumHybridPartial,
        risk_reasons: vec![],
    };

    let obs_classical = TlsCryptoObservation {
        sock_cookie: 0x5002,
        cipher_suite: Some(0x00C7),
        negotiated_group: Some(0x0029),
        pqc_downgrade: true,
        leaf_cert: None,
        sc081: None,
        cert_source: None,
        chain_len: 0,
        cert_verify_ret: None,
        risk_level: RiskLevel::HighPqcVulnerable,
        ..obs_hybrid.clone()
    };

    let all = vec![obs_hybrid, obs_classical];

    let json16 = export_cbom_json_with_spec(&all, CbomSpecVersion::V1_6).unwrap();
    let root16: Value = serde_json::from_str(&json16).unwrap();
    validate_official_cyclonedx_16_cbom(&root16);

    let json17 = export_cbom_json_with_spec(&all, CbomSpecVersion::V1_7).unwrap();
    let root17: Value = serde_json::from_str(&json17).unwrap();
    validate_official_cyclonedx_17_cbom(&root17);

    let comps = root17["components"].as_array().unwrap();
    let find_comp = |r: &str| {
        comps
            .iter()
            .find(|c| c["bom-ref"] == r)
            .unwrap_or_else(|| panic!("missing CBOM 1.7 component {r}"))
    };

    // curveSM2MLKEM768 -> algorithmFamily="ML-KEM", ellipticCurve=None
    let c_mlkem = find_comp("alg:kem:curvesm2mlkem768");
    assert_eq!(
        c_mlkem["cryptoProperties"]["algorithmProperties"]["algorithmFamily"],
        "ML-KEM"
    );
    assert_eq!(
        c_mlkem["cryptoProperties"]["algorithmProperties"]["parameterSetIdentifier"],
        "768"
    );
    assert_eq!(
        c_mlkem["cryptoProperties"]["algorithmProperties"]["nistQuantumSecurityLevel"],
        3
    );
    assert!(c_mlkem["cryptoProperties"]["algorithmProperties"]
        .get("ellipticCurve")
        .is_none());

    // curveSM2 -> algorithmFamily="SM2", ellipticCurve="oscaa/SM2", OID 1.2.156.10197.1.301
    let c_sm2_kex = find_comp("alg:key-agree:curvesm2");
    assert_eq!(
        c_sm2_kex["cryptoProperties"]["algorithmProperties"]["algorithmFamily"],
        "SM2"
    );
    assert_eq!(
        c_sm2_kex["cryptoProperties"]["algorithmProperties"]["ellipticCurve"],
        "oscaa/SM2"
    );
    assert_eq!(c_sm2_kex["cryptoProperties"]["oid"], "1.2.156.10197.1.301");

    // SM4-GCM & SM4-CCM -> algorithmFamily="SM4", L1
    for (bom_ref, expected_mode) in [("alg:aead:sm4-gcm", "gcm"), ("alg:aead:sm4-ccm", "ccm")] {
        let c_sm4 = find_comp(bom_ref);
        assert_eq!(
            c_sm4["cryptoProperties"]["algorithmProperties"]["algorithmFamily"],
            "SM4"
        );
        assert_eq!(
            c_sm4["cryptoProperties"]["algorithmProperties"]["mode"],
            expected_mode
        );
        assert_eq!(
            c_sm4["cryptoProperties"]["algorithmProperties"]["nistQuantumSecurityLevel"],
            1
        );
    }

    // SM3 -> algorithmFamily="SM3", L2, param="256", OID 1.2.156.10197.1.401
    let c_sm3 = find_comp("alg:hash:sm3");
    assert_eq!(
        c_sm3["cryptoProperties"]["algorithmProperties"]["algorithmFamily"],
        "SM3"
    );
    assert_eq!(
        c_sm3["cryptoProperties"]["algorithmProperties"]["parameterSetIdentifier"],
        "256"
    );
    assert_eq!(
        c_sm3["cryptoProperties"]["algorithmProperties"]["nistQuantumSecurityLevel"],
        2
    );
    assert_eq!(c_sm3["cryptoProperties"]["oid"], "1.2.156.10197.1.401");

    // X.509 SM2-SM3 signature & SM2 public key
    let c_sig = find_comp("alg:signature:sm2-sm3");
    assert_eq!(
        c_sig["cryptoProperties"]["algorithmProperties"]["algorithmFamily"],
        "SM2"
    );
    assert_eq!(c_sig["cryptoProperties"]["oid"], "1.2.156.10197.1.501");

    let c_pk = find_comp("alg:pubkey:sm2");
    assert_eq!(
        c_pk["cryptoProperties"]["algorithmProperties"]["algorithmFamily"],
        "SM2"
    );
    assert_eq!(
        c_pk["cryptoProperties"]["algorithmProperties"]["ellipticCurve"],
        "oscaa/SM2"
    );
    assert_eq!(
        c_pk["cryptoProperties"]["algorithmProperties"]["parameterSetIdentifier"],
        "256"
    );
    assert_eq!(c_pk["cryptoProperties"]["oid"], "1.2.156.10197.1.301");
}

// ---------------------------------------------------------------------------
// v0.5.0 Module 3: Layer-2C GnuTLS Public X.509 ABI, Discovery, Correlation & Risk
// ---------------------------------------------------------------------------

#[test]
fn test_v050_gnutls_l2c_abi_discovery_correlation_and_verify_risk() {
    use tls_xray::events::CERT_SRC_GNUTLS_X509;
    use tls_xray::probe::discovery::L2_GNUTLS_SYMBOLS;

    // 1. Discovery whitelist & symbol table hygiene (zero gnutls_record_* or export symbols)
    assert!(is_tls_lib_name("libgnutls.so"));
    assert!(is_tls_lib_name("libgnutls.so.30"));
    assert!(is_tls_lib_name("libgnutls.so.30.37.1"));
    assert!(is_tls_lib_filename(Path::new(
        "/usr/lib/x86_64-linux-gnu/libgnutls.so.30"
    )));
    assert!(!is_tls_lib_name("libgnutlsxx.so.30"));
    assert!(!is_tls_lib_name("libgnutls-dane.so.0"));
    assert!(!is_tls_lib_name("libgnutls.a"));

    assert_eq!(L2_GNUTLS_SYMBOLS.len(), 6);
    assert!(L2_GNUTLS_SYMBOLS.contains(&"gnutls_x509_crt_import"));
    assert!(L2_GNUTLS_SYMBOLS.contains(&"gnutls_certificate_verify_peers"));
    assert!(L2_GNUTLS_SYMBOLS.contains(&"gnutls_certificate_verify_peers3"));
    assert!(L2_GNUTLS_SYMBOLS.contains(&"gnutls_certificate_verify_peers2"));
    assert!(L2_GNUTLS_SYMBOLS
        .iter()
        .all(|s| !s.contains("record_") && !s.contains("export")));

    // 2. RingBuf zero-copy decode for CERT_SRC_GNUTLS_X509 (= 4) with 112B RawEventHdr preserved
    assert_eq!(std::mem::size_of::<RawEventHdr>(), 112);
    assert_eq!(CERT_SRC_GNUTLS_X509, 4);
    let cert_der =
        generate_test_cert_der("gnutls.example.com", &["gnutls.example.com"], &[], false);
    let mut raw = vec![0u8; 112 + cert_der.len()];
    let hdr = RawEventHdr {
        ts_ns: 1_000_000,
        sock_cookie: 0x6701,
        cgroup_id: 99,
        ssl_ptr: 0x5555_1000,
        kind: EV_X509_DER,
        pid: 6701,
        tid: 6701,
        data_len: cert_der.len() as u32,
        verify_ret: 0,
        src_port: 44444,
        dst_port: 443,
        ip_family: AF_INET_VAL,
        cert_source: CERT_SRC_GNUTLS_X509,
        cert_index: 0,
        flags: 0,
        src_ip: [127, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        dst_ip: [127, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        comm: *b"gnutls-cli\0\0\0\0\0\0",
        _pad: 0,
    };
    unsafe {
        std::ptr::write_unaligned(raw.as_mut_ptr() as *mut RawEventHdr, hdr);
    }
    raw[112..].copy_from_slice(&cert_der);
    let decoded = decode_ringbuf_event_ref(&raw).expect("decode GnuTLS X509 event");
    assert_eq!(decoded.cert_source, CertSource::GnuTlsX509);
    assert_eq!(decoded.comm_str(), "gnutls-cli");
    assert_eq!(decoded.payload, cert_der.as_slice());

    // 3. Correlator links L1 TLS 1.3 + L2C GnuTlsX509 DER + EV_X509_VFY (ok, fail, unconfirmed)
    let ch = wrap_tls_record(
        0x16,
        0x0301,
        &wrap_handshake_msg(
            0x01,
            &build_client_hello_body(
                "gnutls.example.com",
                &["h2"],
                &[0x1302],
                &[TLS_VERSION_1_3],
                &[0x11EC, 0x001D],
                &[(0x11EC, 1216)],
                false,
            ),
        ),
    );
    let sh = wrap_tls_record(
        0x16,
        0x0303,
        &wrap_handshake_msg(
            0x02,
            &build_server_hello_body(false, 0x1302, Some(TLS_VERSION_1_3), Some((0x11EC, 1120))),
        ),
    );

    let mut corr = Correlator::new();
    corr.ingest(make_event(10_000, 0x6701, 6701, EventKind::TlsTx, ch));
    corr.ingest(make_event(20_000, 0x6701, 6701, EventKind::TlsRx, sh));
    let mut der_ev = make_event(30_000, 0x6701, 6701, EventKind::X509Der, cert_der);
    der_ev.cert_source = CertSource::GnuTlsX509;
    der_ev.comm = "gnutls-cli".to_string();
    corr.ingest(der_ev);

    // Before verify event -> unconfirmed GnuTLS reason
    let obs_unverified = corr.observations();
    assert_eq!(obs_unverified.len(), 1);
    assert_eq!(obs_unverified[0].cert_source, Some(CertSource::GnuTlsX509));
    assert_eq!(obs_unverified[0].chain_len, 1);
    assert!(obs_unverified[0]
        .risk_reasons
        .iter()
        .any(|r| r.contains("GnuTLS verify_peers not observed")));

    // After verify_ret == 1 -> verified
    let mut vfy_ok = make_event(40_000, 0x6701, 6701, EventKind::X509Verify, vec![]);
    vfy_ok.verify_ret = 1;
    corr.ingest(vfy_ok);
    let obs_ok = corr.observations();
    assert_eq!(obs_ok[0].cert_verify_ret, Some(1));
    assert!(!obs_ok[0]
        .risk_reasons
        .iter()
        .any(|r| r.contains("verify_peers")));

    // Failed verify_ret == 0 -> Critical with GnuTLS message
    let mut vfy_fail = make_event(50_000, 0x6701, 6701, EventKind::X509Verify, vec![]);
    vfy_fail.verify_ret = 0;
    corr.ingest(vfy_fail);
    let obs_fail = corr.observations();
    assert_eq!(obs_fail[0].risk_level, RiskLevel::Critical);
    assert!(obs_fail[0]
        .risk_reasons
        .iter()
        .any(|r| r.contains("GnuTLS verify_peers=0")));
}

// ---------------------------------------------------------------------------
// v0.5.0 Module 4A: CycloneDX 1.7 Root-Level Citations + 7 Negative Tampering Tests
// ---------------------------------------------------------------------------

#[test]
fn test_v050_cbom17_citations_coverage_and_7_negative_tampering_cases() {
    let now = Utc.with_ymd_and_hms(2026, 12, 25, 0, 0, 0).unwrap();
    let nb = Utc.with_ymd_and_hms(2026, 12, 1, 0, 0, 0).unwrap();
    let na = nb + Duration::days(30);
    let mut cert = synthetic_cert(nb, na, false, "1.2.840.10045.4.3.2");
    cert.has_ct_scts = true;
    cert.pubkey_oid = "1.2.840.10045.2.1".to_string();
    cert.pubkey_alg_name = "ECDSA-P-256".to_string();
    cert.pubkey_bits = Some(256);

    let obs = TlsCryptoObservation {
        sock_cookie: 0x17A1,
        transport: Transport::Tcp,
        pid: 1701,
        comm: "curl".to_string(),
        cgroup_id: 1,
        container_id: None,
        pod_uid: None,
        src_ip: Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))),
        src_port: 50001,
        dst_ip: Some(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))),
        dst_port: 443,
        first_seen_ns: 100,
        last_seen_ns: 200,
        tls_version: Some(TLS_VERSION_1_3),
        sni: Some("cite.example.com".to_string()),
        alpn: vec!["h2".to_string()],
        cipher_suite: Some(0x1302),
        offered_groups: vec![0x11EC, 0x001D],
        key_share_groups: vec![0x11EC],
        offered_signature_algorithms: vec![0x0403],
        offered_pqc_signature_algorithms: vec![],
        negotiated_group: Some(0x11EC),
        ech_offered: false,
        ech_config_id: None,
        hrr_triggered: false,
        hrr_requested_group: None,
        pqc_downgrade: false,
        draft_pqc: false,
        sc081: Some(evaluate_sc081(&cert, CertSource::PeerD2i, 0, now)),
        leaf_cert: Some(cert),
        cert_source: Some(CertSource::PeerD2i),
        chain_len: 1,
        cert_verify_ret: Some(1),
        risk_level: RiskLevel::MediumHybridPartial,
        risk_reasons: vec![],
    };

    // Empty observations -> no citations emitted in 1.7
    let empty17_json = export_cbom_json_with_spec(&[], CbomSpecVersion::V1_7).unwrap();
    let empty17: Value = serde_json::from_str(&empty17_json).unwrap();
    validate_official_cyclonedx_17_cbom(&empty17);
    assert!(empty17.get("citations").is_none());

    // Positive 1.7 citations: tool bom-ref set, 3 groups covering 100% of components[]
    let json17 =
        export_cbom_json_with_spec(std::slice::from_ref(&obs), CbomSpecVersion::V1_7).unwrap();
    let root17: Value = serde_json::from_str(&json17).unwrap();
    validate_official_cyclonedx_17_cbom(&root17);

    assert_eq!(
        root17["metadata"]["tools"]["components"][0]["bom-ref"],
        "tool:tls-xray:ebpf-probe"
    );
    let citations = root17["citations"]
        .as_array()
        .expect("1.7 CBOM must emit citations");
    assert_eq!(citations.len(), 3);
    let cite_refs: HashSet<&str> = citations
        .iter()
        .map(|c| c["bom-ref"].as_str().unwrap())
        .collect();
    assert!(cite_refs.contains("cite:ebpf:l1-handshakes"));
    assert!(cite_refs.contains("cite:ebpf:l2-certificates"));
    assert!(cite_refs.contains("cite:ebpf:derived-crypto-assets"));

    let total_components = root17["components"].as_array().unwrap().len();
    let mut covered_ptrs: HashSet<String> = HashSet::new();
    for c in citations {
        assert_eq!(c["attributedTo"], "tool:tls-xray:ebpf-probe");
        let ptrs = c["pointers"].as_array().unwrap();
        assert!(!ptrs.is_empty());
        for p in ptrs {
            let pstr = p.as_str().unwrap();
            assert!(
                root17.pointer(pstr).is_some(),
                "RFC 6901 pointer {pstr} must resolve"
            );
            assert!(
                covered_ptrs.insert(pstr.to_string()),
                "duplicate pointer {pstr}"
            );
        }
    }
    assert_eq!(
        covered_ptrs.len(),
        total_components,
        "citations must cover 100% of components[]"
    );

    // 1.6 isolation check: ZERO citations, ZERO tool bom-ref
    let json16 = export_cbom_json_with_spec(&[obs], CbomSpecVersion::V1_6).unwrap();
    let root16: Value = serde_json::from_str(&json16).unwrap();
    validate_official_cyclonedx_16_cbom(&root16);
    assert!(root16.get("citations").is_none());
    assert!(root16["metadata"]["tools"]["components"][0]
        .get("bom-ref")
        .is_none());

    // Negative 1: Injecting citations into CycloneDX 1.6 must fail bom-1.6.schema.json
    let mut neg1_16 = root16.clone();
    neg1_16
        .as_object_mut()
        .unwrap()
        .insert("citations".to_string(), root17["citations"].clone());
    assert!(
        try_validate_official_cyclonedx_16_cbom(&neg1_16).is_err(),
        "CycloneDX 1.6 schema must reject injected citations"
    );

    // Negative 2: Empty pointers array (violates minItems: 1)
    let mut neg2 = root17.clone();
    neg2["citations"][0]["pointers"] = Value::Array(vec![]);
    assert!(try_validate_official_cyclonedx_17_cbom(&neg2).is_err());

    // Negative 3: Both pointers and expressions present (violates oneOf)
    let mut neg3 = root17.clone();
    neg3["citations"][0].as_object_mut().unwrap().insert(
        "expressions".to_string(),
        serde_json::json!(["$.components[0]"]),
    );
    assert!(try_validate_official_cyclonedx_17_cbom(&neg3).is_err());

    // Negative 4: Missing both attributedTo and process (violates anyOf)
    let mut neg4 = root17.clone();
    neg4["citations"][0]
        .as_object_mut()
        .unwrap()
        .remove("attributedTo");
    assert!(try_validate_official_cyclonedx_17_cbom(&neg4).is_err());

    // Negative 5: Missing required timestamp
    let mut neg5 = root17.clone();
    neg5["citations"][0]
        .as_object_mut()
        .unwrap()
        .remove("timestamp");
    assert!(try_validate_official_cyclonedx_17_cbom(&neg5).is_err());

    // Negative 6: Invalid RFC 3339 date-time format in citation timestamp
    let mut neg6 = root17.clone();
    neg6["citations"][0]["timestamp"] = Value::String("2026-13-99 not-a-date".to_string());
    assert!(try_validate_official_cyclonedx_17_cbom(&neg6).is_err());

    // Negative 7: Unknown extra property on citation (violates additionalProperties: false)
    let mut neg7 = root17.clone();
    neg7["citations"][0]
        .as_object_mut()
        .unwrap()
        .insert("unknownField".to_string(), Value::Bool(true));
    assert!(try_validate_official_cyclonedx_17_cbom(&neg7).is_err());
}

// ---------------------------------------------------------------------------
// v0.5.0 Module 4B: SC-081v3 100-Day Countdown, Public/Private Trust Scope, CLI & Metrics
// ---------------------------------------------------------------------------

#[test]
fn test_v050_sc081_100d_countdown_trust_scope_risk_parity_cbom_cli_and_metrics() {
    use tls_xray::x509::{
        classify_cert_trust_scope, days_until_sc081_100d_milestone, CertTrustScope,
    };

    // 1. Exact 100-day countdown math (2026-12-25 -> 80d, 2027-03-15+ -> 0d)
    let d_xmas = Utc.with_ymd_and_hms(2026, 12, 25, 0, 0, 0).unwrap();
    let d_milestone = Utc.with_ymd_and_hms(2027, 3, 15, 0, 0, 0).unwrap();
    let d_after = Utc.with_ymd_and_hms(2027, 5, 1, 0, 0, 0).unwrap();
    assert_eq!(days_until_sc081_100d_milestone(d_xmas), 80);
    assert_eq!(days_until_sc081_100d_milestone(d_milestone), 0);
    assert_eq!(days_until_sc081_100d_milestone(d_after), 0);

    // 2. Real rcgen DER self-signed cert sets is_self_signed=true -> SelfSigned
    let ss_der = generate_test_cert_der("dev.local", &["dev.local"], &[], false);
    let ss_parsed = parse_x509_der(&ss_der).expect("parse self-signed DER");
    assert!(ss_parsed.is_self_signed);
    assert!(!ss_parsed.has_ct_scts);
    assert!(!ss_parsed.has_cabf_policy_oid);
    assert_eq!(
        classify_cert_trust_scope(&ss_parsed),
        CertTrustScope::SelfSigned
    );

    // 3. PublicTrusted vs LikelyPrivatePki vs SelfSigned on 250-day cert issued after 2026-03-15
    let nb = Utc.with_ymd_and_hms(2026, 12, 1, 0, 0, 0).unwrap();
    let na_250d = nb + Duration::days(250);

    let mut cert_pub = synthetic_cert(nb, na_250d, false, "2.16.840.1.101.3.4.3.18");
    cert_pub.has_ct_scts = true;
    cert_pub.san_dns = vec!["api.example.com".to_string()];

    // Even with CA/B policy OID, pure internal/private SANs remain LikelyPrivatePki
    let mut cert_internal = cert_pub.clone();
    cert_internal.has_ct_scts = false;
    cert_internal.has_cabf_policy_oid = true;
    cert_internal.san_dns = vec!["svc.default.svc.cluster.local".to_string()];
    cert_internal.san_ips = vec!["10.0.0.5".to_string()];

    let mut cert_ss = synthetic_cert(nb, na_250d, false, "2.16.840.1.101.3.4.3.18");
    cert_ss.is_self_signed = true;
    cert_ss.issuer_dn = cert_ss.subject_dn.clone();

    let sc_pub = evaluate_sc081(&cert_pub, CertSource::PeerD2i, 0, d_xmas);
    let sc_int = evaluate_sc081(&cert_internal, CertSource::PeerD2i, 0, d_xmas);
    let sc_ss = evaluate_sc081(&cert_ss, CertSource::PeerD2i, 0, d_xmas);

    assert_eq!(sc_pub.trust_scope, CertTrustScope::PublicTrusted);
    assert_eq!(sc_int.trust_scope, CertTrustScope::LikelyPrivatePki);
    assert_eq!(sc_ss.trust_scope, CertTrustScope::SelfSigned);
    assert_eq!(sc_pub.days_until_100d_milestone, 80);
    assert!(sc_pub.exceeds_100d_limit);
    assert!(sc_int.exceeds_100d_limit);
    assert!(sc_ss.exceeds_100d_limit);

    let make_obs = |cookie: u64, cert: ParsedCertificate, sc: tls_xray::x509::Sc081Assessment| {
        let mut o = TlsCryptoObservation {
            sock_cookie: cookie,
            transport: Transport::Tcp,
            pid: 4000,
            comm: "curl".to_string(),
            cgroup_id: 1,
            container_id: None,
            pod_uid: None,
            src_ip: None,
            src_port: 50000,
            dst_ip: Some(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))),
            dst_port: 443,
            first_seen_ns: cookie,
            last_seen_ns: cookie + 10,
            tls_version: Some(TLS_VERSION_1_3),
            sni: Some("sc081.example.com".to_string()),
            alpn: vec!["h2".to_string()],
            cipher_suite: Some(0x1302),
            offered_groups: vec![0x11EC],
            key_share_groups: vec![0x11EC],
            offered_signature_algorithms: vec![],
            offered_pqc_signature_algorithms: vec![],
            negotiated_group: Some(0x11EC),
            ech_offered: false,
            ech_config_id: None,
            hrr_triggered: false,
            hrr_requested_group: None,
            pqc_downgrade: false,
            draft_pqc: false,
            leaf_cert: Some(cert),
            cert_source: Some(CertSource::PeerD2i),
            chain_len: 1,
            cert_verify_ret: Some(1),
            sc081: Some(sc),
            risk_level: RiskLevel::QuantumSafe,
            risk_reasons: vec![],
        };
        o.recompute_risk();
        o
    };

    let obs_pub = make_obs(0x8101, cert_pub, sc_pub);
    let obs_int = make_obs(0x8102, cert_internal, sc_int);
    let obs_ss = make_obs(0x8103, cert_ss, sc_ss);

    // PublicTrusted ActiveViolation -> Critical; PrivatePki & SelfSigned -> advisory MediumHybridPartial
    assert_eq!(obs_pub.risk_level, RiskLevel::Critical);
    assert_eq!(obs_int.risk_level, RiskLevel::MediumHybridPartial);
    assert_eq!(obs_ss.risk_level, RiskLevel::MediumHybridPartial);

    // 100% parity between evaluate_risk and classify_risk_level_ref
    for o in [&obs_pub, &obs_int, &obs_ss] {
        let fast = classify_risk_level_ref(
            o.tls_version,
            o.cipher_suite,
            o.negotiated_group,
            o.pqc_downgrade,
            o.draft_pqc,
            o.leaf_cert.as_ref(),
            o.cert_source,
            o.cert_verify_ret,
            o.sc081.as_ref(),
        );
        assert_eq!(fast, o.risk_level);
    }

    // CLI output appends [private-pki] and [self-signed], omits tag for public_trusted
    let tbl = render_observations_table(&[obs_pub.clone(), obs_int.clone(), obs_ss.clone()]);
    assert!(tbl.contains("[private-pki]"));
    assert!(tbl.contains("[self-signed]"));

    // CBOM properties include sc081_trust_scope and sc081_100d_countdown_days
    let cbom17_str = export_cbom_json_with_spec(
        &[obs_pub.clone(), obs_int.clone(), obs_ss.clone()],
        CbomSpecVersion::V1_7,
    )
    .unwrap();
    let cbom17: Value = serde_json::from_str(&cbom17_str).unwrap();
    validate_official_cyclonedx_17_cbom(&cbom17);
    assert!(cbom17_str.contains("tls-xray:sc081_trust_scope"));
    assert!(cbom17_str.contains("tls-xray:sc081_100d_countdown_days"));
    assert!(cbom17_str.contains("public_trusted"));
    assert!(cbom17_str.contains("likely_private_pki"));
    assert!(cbom17_str.contains("self_signed"));

    // Prometheus metrics snapshot counts ONLY PublicTrusted in violations, private/self-signed in advisories
    let snap =
        MetricsSnapshot::from_observations(&[obs_pub, obs_int, obs_ss], ProbeStats::default());
    assert_eq!(snap.sc081_active_violations, 1);
    assert_eq!(snap.sc081_private_pki_advisories, 2);
    assert_eq!(snap.sc081_100d_at_risk, 3);
    assert_eq!(snap.sc081_100d_countdown_days, 80);
}

#[test]
fn test_r2_p2_1_confined_root_symlink_resolution_and_overlayfs_dedup() {
    use std::collections::HashMap;

    // 1. Confined /proc/1/root symlink resolution: absolute symlinks, chained relative symlinks,
    //    parent-dir clamping, and loop protection must NEVER escape the host root.
    let root = PathBuf::from("/proc/1/root");
    let mut links: HashMap<PathBuf, PathBuf> = HashMap::new();
    links.insert(root.join("lib64"), PathBuf::from("/usr/lib64"));
    links.insert(
        root.join("usr").join("lib64").join("libssl.so.3"),
        PathBuf::from("/opt/openssl-4.0/lib64/libssl.so.4"),
    );
    links.insert(
        root.join("opt")
            .join("openssl-4.0")
            .join("lib64")
            .join("libssl.so.4"),
        PathBuf::from("../../../../opt/real/libssl.so.4.0.4"),
    );
    links.insert(
        root.join("usr").join("lib64").join("loop_a.so"),
        PathBuf::from("/usr/lib64/loop_b.so"),
    );
    links.insert(
        root.join("usr").join("lib64").join("loop_b.so"),
        PathBuf::from("loop_a.so"),
    );

    let (full, logical) = resolve_confined_root_with(&root, Path::new("/lib64/libssl.so.3"), |p| {
        Ok(links.get(p).cloned())
    })
    .expect("chained confined symlink resolution should succeed");
    assert_eq!(
        full,
        root.join("opt").join("real").join("libssl.so.4.0.4"),
        "absolute and ../../../../ symlinks must remain confined under /proc/1/root"
    );
    assert_eq!(
        logical,
        PathBuf::from("/")
            .join("opt")
            .join("real")
            .join("libssl.so.4.0.4")
    );

    // Symlink loop must fail cleanly instead of hanging.
    let loop_err = resolve_confined_root_with(&root, Path::new("/usr/lib64/loop_a.so"), |p| {
        Ok(links.get(p).cloned())
    });
    assert!(loop_err.is_err(), "symlink loop must fail closed");

    // Real filesystem symlink test on Linux.
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::symlink;
        use tls_xray::probe::discovery::resolve_confined_root_path;

        let tmp = std::env::temp_dir().join(format!(
            "tls_xray_confined_symlink_test_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(tmp.join("usr/lib64")).unwrap();
        std::fs::create_dir_all(tmp.join("opt/real")).unwrap();
        std::fs::write(tmp.join("opt/real/libssl.so.4.0.4"), vec![0u8; 128]).unwrap();
        symlink("/usr/lib64", tmp.join("lib64")).unwrap();
        symlink(
            "/opt/real/libssl.so.4.0.4",
            tmp.join("usr/lib64/libssl.so.4"),
        )
        .unwrap();

        let (fs_full, fs_logical) =
            resolve_confined_root_path(&tmp, Path::new("/lib64/libssl.so.4"))
                .expect("real confined symlink must resolve inside tmp root");
        assert_eq!(fs_full, tmp.join("opt/real/libssl.so.4.0.4"));
        assert_eq!(fs_logical, PathBuf::from("/opt/real/libssl.so.4.0.4"));

        let _ = std::fs::remove_dir_all(&tmp);
    }

    // 2. Overlayfs (dev, ino) mismatch dedup:
    //    Case A: SYS_DIRS attaches via overlay stat inode (dev=90, ino=100) + canonical_key;
    //    subsequent /proc/<pid>/maps candidate with backing inode (dev=8, ino=5000) + alt_inode=(90,100)
    //    and same canonical_key MUST NOT duplicate-attach.
    let ck = CanonicalFileKey {
        mnt_ns_dev: 4,
        mnt_ns_ino: 4026532200,
        logical_path: PathBuf::from("/usr/lib64/libssl.so.3.5.10"),
    };
    let sys_cand = DiscoveryCandidate {
        path: PathBuf::from("/usr/lib64/libssl.so.3.5.10"),
        fallback_path: None,
        dev: 90,
        ino: 100,
        alt_inode: None,
        canonical_key: Some(ck.clone()),
        check_go: false,
        is_system: true,
    };
    let maps_cand = DiscoveryCandidate {
        path: PathBuf::from("/proc/1234/root/usr/lib64/libssl.so.3.5.10"),
        fallback_path: Some(PathBuf::from("/usr/lib64/libssl.so.3.5.10")),
        dev: 8,
        ino: 5000,
        alt_inode: Some((90, 100)),
        canonical_key: Some(ck.clone()),
        check_go: false,
        is_system: false,
    };

    let mut reg = UprobeLinkRegistry::<u32>::new(16, 3);
    let mut cache = DiscoveryCache::new();
    let mut inspect_calls = 0usize;
    let attached = process_discovery_candidates(
        &[sys_cand.clone(), maps_cand.clone()],
        None,
        &mut reg,
        &mut cache,
        false,
        |c| {
            inspect_calls += 1;
            CandidateInspection::Target((c.dev, c.ino, c.path.clone(), c.is_system))
        },
        |r, &(dev, ino, ref path, is_sys)| r.insert((dev, ino), path.clone(), is_sys, vec![1u32]),
    );
    assert_eq!(
        attached, 1,
        "overlayfs SYS_DIRS + /proc/maps must attach once"
    );
    assert_eq!(
        inspect_calls, 1,
        "duplicate overlayfs candidate must skip ELF inspection"
    );
    assert_eq!(reg.len(), 1);

    //    Case B: Reverse order (/proc/<pid>/maps attaches first with backing inode + alt_inode,
    //    then SYS_DIRS scans overlay stat inode) -> still attaches once, stays alive via alias,
    //    and cleans up aliases upon eviction!
    let mut reg2 = UprobeLinkRegistry::<u32>::new(16, 2);
    let mut cache2 = DiscoveryCache::new();
    let mut inspect_calls2 = 0usize;
    let attached2 = process_discovery_candidates(
        &[maps_cand.clone(), sys_cand.clone()],
        None,
        &mut reg2,
        &mut cache2,
        false,
        |c| {
            inspect_calls2 += 1;
            CandidateInspection::Target((c.dev, c.ino, c.path.clone(), c.is_system))
        },
        |r, &(dev, ino, ref path, is_sys)| r.insert((dev, ino), path.clone(), is_sys, vec![1u32]),
    );
    assert_eq!(
        attached2, 1,
        "reverse-order /proc/maps + SYS_DIRS must attach once"
    );
    assert_eq!(inspect_calls2, 1);

    // Liveness check using only the overlayfs alias inode keeps the primary entry alive.
    let alias_live: HashSet<(u64, u64)> = [(90, 100)].into_iter().collect();
    for _ in 0..3 {
        let _ = process_discovery_candidates(
            &[],
            Some(&alias_live),
            &mut reg2,
            &mut cache2,
            false,
            |_| CandidateInspection::<()>::NoSymbols,
            |_, _| false,
        );
    }
    assert_eq!(
        reg2.len(),
        1,
        "live overlayfs alias must prevent premature eviction"
    );

    // Once neither backing nor alias inode is live for 2 rounds, eviction clears aliases cleanly.
    let empty_live: HashSet<(u64, u64)> = HashSet::new();
    for _ in 0..2 {
        let _ = process_discovery_candidates(
            &[],
            Some(&empty_live),
            &mut reg2,
            &mut cache2,
            false,
            |_| CandidateInspection::<()>::NoSymbols,
            |_, _| false,
        );
    }
    assert_eq!(reg2.len(), 0);
    assert!(!cache2.is_known_candidate(&sys_cand));
    assert!(!cache2.is_known_candidate(&maps_cand));
}

#[test]
fn test_r2_p2_2_sc081_empty_identifiers_and_rfc_reserved_ranges() {
    use tls_xray::x509::{classify_cert_trust_scope, CertTrustScope};

    let nb = Utc.with_ymd_and_hms(2026, 4, 1, 0, 0, 0).unwrap();
    let na = Utc.with_ymd_and_hms(2026, 6, 1, 0, 0, 0).unwrap();
    let base_cert = || {
        let mut c = synthetic_cert(nb, na, false, "1.2.840.10045.4.3.2");
        c.subject_cn = None;
        c.san_dns.clear();
        c.san_ips.clear();
        c.is_self_signed = false;
        c.has_ct_scts = true;
        c.has_cabf_policy_oid = true;
        c
    };

    // Empty SAN DNS, empty SAN IPs, and subject_cn == None MUST NEVER be classified PublicTrusted.
    let empty_id_cert = base_cert();
    assert_eq!(
        classify_cert_trust_scope(&empty_id_cert),
        CertTrustScope::LikelyPrivatePki
    );

    // RFC 2606 (.test, .example, .invalid, .localhost) + .private + .alt -> LikelyPrivatePki
    for host in [
        "api.service.test",
        "portal.example",
        "broken.invalid",
        "app.localhost",
        "db.mesh.private",
        "overlay.alt",
    ] {
        let mut c = base_cert();
        c.san_dns = vec![host.to_string()];
        assert_eq!(
            classify_cert_trust_scope(&c),
            CertTrustScope::LikelyPrivatePki,
            "reserved/private DNS '{host}' must classify as LikelyPrivatePki"
        );
    }

    // RFC 5737 (192.0.2/24, 198.51.100/24, 203.0.113/24), RFC 2544 (198.18/15), RFC 3849 (2001:db8::/32)
    for ip in [
        "192.0.2.10",
        "198.51.100.42",
        "203.0.113.99",
        "198.18.0.1",
        "198.19.255.254",
        "2001:db8::1",
        "2001:db8:abcd::42",
    ] {
        let mut c = base_cert();
        c.san_ips = vec![ip.to_string()];
        assert_eq!(
            classify_cert_trust_scope(&c),
            CertTrustScope::LikelyPrivatePki,
            "reserved/documentation IP '{ip}' must classify as LikelyPrivatePki"
        );
    }

    // Public DNS & public IPs with public CA signals still classify PublicTrusted.
    let mut pub_dns = base_cert();
    pub_dns.san_dns = vec!["api.cloudflare.com".to_string()];
    assert_eq!(
        classify_cert_trust_scope(&pub_dns),
        CertTrustScope::PublicTrusted
    );

    let mut pub_v4 = base_cert();
    pub_v4.san_ips = vec!["1.1.1.1".to_string()];
    assert_eq!(
        classify_cert_trust_scope(&pub_v4),
        CertTrustScope::PublicTrusted
    );

    let mut pub_v6 = base_cert();
    pub_v6.san_ips = vec!["2606:4700:4700::1111".to_string()];
    assert_eq!(
        classify_cert_trust_scope(&pub_v6),
        CertTrustScope::PublicTrusted
    );
}

#[test]
fn test_r2_p2_3_correlator_pid_secondary_index_sync_match_evict_cleanup() {
    let mut corr = Correlator::with_limits(4, 4).with_ttls(1_000_000_000, 2_000_000_000);
    let ch_body = build_client_hello_body(
        "idx.example.com",
        &["h2"],
        &[0x1302],
        &[TLS_VERSION_1_3],
        &[0x11EC],
        &[(0x11EC, 32)],
        false,
    );
    let ch = wrap_tls_record(0x16, 0x0301, &wrap_handshake_msg(0x01, &ch_body));
    let leaf_der = generate_test_cert_der("idx.example.com", &["idx.example.com"], &[], false);

    // 1. Insert connections across multiple PIDs, including a connection starting with pid=0
    //    whose pid later populates to 2002 via metadata update.
    corr.ingest(KernelEvent {
        ts_ns: 100_000_000,
        sock_cookie: 101,
        cgroup_id: 0,
        ssl_ptr: 0,
        kind: EventKind::TlsTx,
        pid: 0,
        tid: 0,
        verify_ret: 0,
        src_ip: None,
        dst_ip: None,
        src_port: 40001,
        dst_port: 443,
        cert_source: CertSource::PeerD2i,
        cert_index: 0,
        flags: 0,
        comm: String::new(),
        payload: ch.clone(),
    });
    assert_eq!(corr.pid_indexed_connections(0), 1);
    assert_eq!(corr.pid_index_total(), 1);

    // Updating metadata with pid=2002 must move cookie 101 from pid 0 to pid 2002.
    corr.ingest(KernelEvent {
        ts_ns: 110_000_000,
        sock_cookie: 101,
        cgroup_id: 0,
        ssl_ptr: 0,
        kind: EventKind::TlsRx,
        pid: 2002,
        tid: 2002,
        verify_ret: 0,
        src_ip: None,
        dst_ip: None,
        src_port: 40001,
        dst_port: 443,
        cert_source: CertSource::PeerD2i,
        cert_index: 0,
        flags: 0,
        comm: "worker".to_string(),
        payload: vec![],
    });
    assert_eq!(corr.pid_indexed_connections(0), 0);
    assert_eq!(corr.pid_indexed_connections(2002), 1);
    assert_eq!(corr.pid_index_total(), corr.active_count());

    // 2. Orphan Memory BIO DER event for pid=2002 resolves via O(K) pid index.
    corr.ingest(KernelEvent {
        ts_ns: 120_000_000,
        sock_cookie: 0,
        cgroup_id: 0,
        ssl_ptr: 0,
        kind: EventKind::X509Der,
        pid: 2002,
        tid: 2002,
        verify_ret: 0,
        src_ip: None,
        dst_ip: None,
        src_port: 0,
        dst_port: 0,
        cert_source: CertSource::GoX509,
        cert_index: 0,
        flags: 0,
        comm: "worker".to_string(),
        payload: leaf_der,
    });
    let obs = corr.observations();
    assert_eq!(obs.len(), 1);
    assert!(
        obs[0].leaf_cert.is_some(),
        "orphan DER must attach via pid secondary index after pid 0 -> 2002 transition"
    );

    // 3. Fill beyond max_connections=4 to trigger capacity eviction; secondary index must stay exact.
    for i in 0u64..6 {
        corr.ingest(KernelEvent {
            ts_ns: 200_000_000 + i * 10_000_000,
            sock_cookie: 200 + i,
            cgroup_id: 0,
            ssl_ptr: 0,
            kind: EventKind::TlsTx,
            pid: 3000 + (i as u32 % 3),
            tid: 3000,
            verify_ret: 0,
            src_ip: None,
            dst_ip: None,
            src_port: 41000 + i as u16,
            dst_port: 443,
            cert_source: CertSource::PeerD2i,
            cert_index: 0,
            flags: 0,
            comm: "curl".to_string(),
            payload: ch.clone(),
        });
        assert_eq!(
            corr.pid_index_total(),
            corr.active_count(),
            "secondary pid index count must strictly match active_count after capacity eviction"
        );
    }

    // 4. TTL expiration clears both primary connections map and secondary pid index completely.
    corr.evict_expired_at(10_000_000_000);
    assert_eq!(corr.active_count(), 0);
    assert_eq!(corr.pid_index_total(), 0);
    assert_eq!(corr.pid_indexed_connections(2002), 0);
    assert_eq!(corr.pid_indexed_connections(3000), 0);
}

#[test]
fn test_r2_p1_1_same_device_atomic_hot_swap_and_eviction_invariant() {
    use tls_xray::probe::discovery::{
        process_discovery_candidates, CandidateInspection, CanonicalFileKey, DiscoveryCache,
        DiscoveryCandidate, UprobeLinkRegistry,
    };

    let ck = CanonicalFileKey {
        mnt_ns_dev: 4,
        mnt_ns_ino: 4026532200,
        logical_path: PathBuf::from("/usr/local/bin/tls-server"),
    };
    let old_primary = (8u64, 1001u64);
    let new_primary = (8u64, 2002u64);

    let old_cand = DiscoveryCandidate {
        path: PathBuf::from("/proc/100/root/usr/local/bin/tls-server"),
        fallback_path: Some(PathBuf::from("/usr/local/bin/tls-server")),
        dev: old_primary.0,
        ino: old_primary.1,
        alt_inode: None,
        canonical_key: Some(ck.clone()),
        check_go: true,
        is_system: false,
    };
    // Atomic binary replacement (`mv tls-server.new tls-server && restart`):
    // same st_dev (8), different st_ino (2002), identical CanonicalFileKey.
    // Even if a stale same-device alt_inode points to old_primary, it MUST NOT alias.
    let new_cand = DiscoveryCandidate {
        path: PathBuf::from("/proc/200/root/usr/local/bin/tls-server"),
        fallback_path: Some(PathBuf::from("/usr/local/bin/tls-server")),
        dev: new_primary.0,
        ino: new_primary.1,
        alt_inode: Some(old_primary),
        canonical_key: Some(ck.clone()),
        check_go: true,
        is_system: false,
    };

    let mut reg = UprobeLinkRegistry::<u32>::new(16, 3);
    let mut cache = DiscoveryCache::new();
    let mut inspected = Vec::new();

    // Tick 0: attach initial inode (8, 1001).
    let live0: HashSet<(u64, u64)> = [old_primary].into_iter().collect();
    let attached0 = process_discovery_candidates(
        std::slice::from_ref(&old_cand),
        Some(&live0),
        &mut reg,
        &mut cache,
        false,
        |c| {
            inspected.push((c.dev, c.ino));
            CandidateInspection::Target((c.dev, c.ino, c.path.clone(), c.is_system))
        },
        |r, &(dev, ino, ref path, is_sys)| r.insert((dev, ino), path.clone(), is_sys, vec![1u32]),
    );
    assert_eq!(attached0, 1);
    assert!(reg.contains(&old_primary));
    assert_eq!(cache.attached_canonical_keys.get(&ck), Some(&old_primary));

    // After hot-swap: new_primary (8, 2002) MUST NOT match old_primary (8, 1001) as an alias.
    assert_eq!(
        cache.attached_primary_for_alias(new_primary, Some(old_primary), Some(&ck)),
        None,
        "same-device distinct inode must never alias old_primary"
    );
    assert!(
        !cache.is_known_candidate(&new_cand),
        "new_primary must not be treated as already-known after same-device hot-swap"
    );

    // Tick 1: old process gone, only new_primary is live; new_primary attaches cleanly,
    // old_primary misses round 1 (not kept alive), and attached_canonical_keys[ck] -> new_primary.
    let live_new_only: HashSet<(u64, u64)> = [new_primary].into_iter().collect();
    let attached1 = process_discovery_candidates(
        std::slice::from_ref(&new_cand),
        Some(&live_new_only),
        &mut reg,
        &mut cache,
        false,
        |c| {
            inspected.push((c.dev, c.ino));
            CandidateInspection::Target((c.dev, c.ino, c.path.clone(), c.is_system))
        },
        |r, &(dev, ino, ref path, is_sys)| r.insert((dev, ino), path.clone(), is_sys, vec![2u32]),
    );
    assert_eq!(attached1, 1, "hot-swapped new_primary must attach cleanly");
    assert_eq!(inspected, vec![old_primary, new_primary]);
    assert!(reg.contains(&old_primary));
    assert!(reg.contains(&new_primary));
    assert_eq!(cache.attached_canonical_keys.get(&ck), Some(&new_primary));
    assert!(
        !cache.attached_inode_aliases.contains_key(&old_primary),
        "same-device alt_inode must never be inserted into attached_inode_aliases"
    );

    // Ticks 2 & 3: only new_primary is live; old_primary reaches 3 dead ticks and is evicted.
    for _ in 0..2 {
        assert_eq!(
            cache.attached_primary_for_alias(new_primary, None, Some(&ck)),
            Some(new_primary),
            "new_primary resolves directly to itself"
        );
        let attached_noop = process_discovery_candidates(
            std::slice::from_ref(&new_cand),
            Some(&live_new_only),
            &mut reg,
            &mut cache,
            false,
            |_| -> CandidateInspection<()> {
                panic!("already-attached new_primary must not be re-inspected");
            },
            |_, _: &()| false,
        );
        assert_eq!(attached_noop, 0);
    }

    // Critical eviction invariant: old_primary evicted after 3 dead ticks, while new_primary
    // remains registered AND attached_canonical_keys[ck] STILL maps to new_primary!
    assert_eq!(reg.len(), 1);
    assert!(
        !reg.contains(&old_primary),
        "dead old_primary must evict after 3 missed rounds"
    );
    assert!(
        reg.contains(&new_primary),
        "live new_primary must remain attached"
    );
    assert!(
        !cache.attached_inodes.contains(&old_primary),
        "evicted old_primary must be removed from attached_inodes"
    );
    assert!(
        cache.attached_inodes.contains(&new_primary),
        "new_primary must remain in attached_inodes"
    );
    assert_eq!(
        cache.attached_canonical_keys.get(&ck),
        Some(&new_primary),
        "evicting dead old_primary must NEVER wipe attached_canonical_keys[ck] pointing to new_primary"
    );

    // Cross-device overlayfs alias (dev=90) for the same canonical_key STILL deduplicates to new_primary!
    let overlay_alias = (90u64, 7777u64);
    assert_eq!(
        cache.attached_primary_for_alias(overlay_alias, None, Some(&ck)),
        Some(new_primary),
        "cross-device overlayfs alias must still resolve to new_primary via preserved canonical_key"
    );
}

#[test]
fn test_r3_p1_1_overlayfs_upgrades_never_merge_into_dead_inode() {
    use tls_xray::probe::discovery::{
        process_discovery_candidates, CandidateInspection, CanonicalFileKey, DiscoveryCache,
        DiscoveryCandidate, UprobeLinkRegistry,
    };

    let ck = CanonicalFileKey {
        mnt_ns_dev: 4,
        mnt_ns_ino: 4026532200,
        logical_path: PathBuf::from("/usr/lib64/libssl.so.3"),
    };

    // Case 1: stat-first overlayfs upgrade:
    // existing=(90,101) -> new maps candidate inode=(8,2002), alt=Some((90,202))
    {
        let old_primary = (90u64, 101u64);
        let new_primary = (8u64, 2002u64);
        let new_alt = (90u64, 202u64);
        let old_cand = DiscoveryCandidate {
            path: PathBuf::from("/usr/lib64/libssl.so.3"),
            fallback_path: None,
            dev: old_primary.0,
            ino: old_primary.1,
            alt_inode: None,
            canonical_key: Some(ck.clone()),
            check_go: false,
            is_system: false,
        };
        let new_cand = DiscoveryCandidate {
            path: PathBuf::from("/proc/200/root/usr/lib64/libssl.so.3"),
            fallback_path: Some(PathBuf::from("/usr/lib64/libssl.so.3")),
            dev: new_primary.0,
            ino: new_primary.1,
            alt_inode: Some(new_alt),
            canonical_key: Some(ck.clone()),
            check_go: false,
            is_system: false,
        };

        let mut reg = UprobeLinkRegistry::<u32>::new(16, 3);
        let mut cache = DiscoveryCache::new();

        let live0: HashSet<(u64, u64)> = [old_primary].into_iter().collect();
        assert_eq!(
            process_discovery_candidates(
                std::slice::from_ref(&old_cand),
                Some(&live0),
                &mut reg,
                &mut cache,
                false,
                |c| CandidateInspection::Target((c.dev, c.ino, c.path.clone(), c.is_system)),
                |r, &(d, i, ref p, s)| r.insert((d, i), p.clone(), s, vec![1u32]),
            ),
            1
        );

        assert!(
            !cache.is_known_candidate(&new_cand),
            "stat-first overlayfs upgrade must NOT merge new (8,2002)+alt(90,202) into (90,101)"
        );
        assert_eq!(
            cache.attached_primary_for_alias(new_primary, Some(new_alt), Some(&ck)),
            None
        );

        let live_new: HashSet<(u64, u64)> = [new_primary, new_alt].into_iter().collect();
        assert_eq!(
            process_discovery_candidates(
                std::slice::from_ref(&new_cand),
                Some(&live_new),
                &mut reg,
                &mut cache,
                false,
                |c| CandidateInspection::Target((c.dev, c.ino, c.path.clone(), c.is_system)),
                |r, &(d, i, ref p, s)| r.insert((d, i), p.clone(), s, vec![2u32]),
            ),
            1
        );
        assert_eq!(cache.attached_canonical_keys.get(&ck), Some(&new_primary));
        assert_eq!(
            cache.attached_inode_aliases.get(&new_alt),
            Some(&new_primary)
        );

        // Two more ticks (total 3 missed rounds for old_primary) -> old_primary evicts cleanly.
        for _ in 0..2 {
            assert_eq!(
                process_discovery_candidates(
                    std::slice::from_ref(&new_cand),
                    Some(&live_new),
                    &mut reg,
                    &mut cache,
                    false,
                    |_| -> CandidateInspection<()> {
                        panic!("already-attached new_primary must not be re-inspected")
                    },
                    |_, _: &()| false,
                ),
                0
            );
        }
        assert_eq!(reg.len(), 1);
        assert!(!reg.contains(&old_primary));
        assert!(reg.contains(&new_primary));
        assert!(!cache.attached_inodes.contains(&old_primary));
        assert_eq!(cache.attached_canonical_keys.get(&ck), Some(&new_primary));
        assert_eq!(
            cache.attached_inode_aliases.get(&new_alt),
            Some(&new_primary)
        );
    }

    // Case 2: maps-first overlayfs upgrade:
    // existing=(8,1001), alias=(90,101) -> stat scans (90,202)
    {
        let old_primary = (8u64, 1001u64);
        let old_alt = (90u64, 101u64);
        let new_primary = (90u64, 202u64);
        let old_cand = DiscoveryCandidate {
            path: PathBuf::from("/proc/100/root/usr/lib64/libssl.so.3"),
            fallback_path: Some(PathBuf::from("/usr/lib64/libssl.so.3")),
            dev: old_primary.0,
            ino: old_primary.1,
            alt_inode: Some(old_alt),
            canonical_key: Some(ck.clone()),
            check_go: false,
            is_system: false,
        };
        let new_cand = DiscoveryCandidate {
            path: PathBuf::from("/usr/lib64/libssl.so.3"),
            fallback_path: None,
            dev: new_primary.0,
            ino: new_primary.1,
            alt_inode: None,
            canonical_key: Some(ck.clone()),
            check_go: false,
            is_system: false,
        };

        let mut reg = UprobeLinkRegistry::<u32>::new(16, 3);
        let mut cache = DiscoveryCache::new();

        let live0: HashSet<(u64, u64)> = [old_primary, old_alt].into_iter().collect();
        assert_eq!(
            process_discovery_candidates(
                std::slice::from_ref(&old_cand),
                Some(&live0),
                &mut reg,
                &mut cache,
                false,
                |c| CandidateInspection::Target((c.dev, c.ino, c.path.clone(), c.is_system)),
                |r, &(d, i, ref p, s)| r.insert((d, i), p.clone(), s, vec![1u32]),
            ),
            1
        );

        assert!(
            !cache.is_known_candidate(&new_cand),
            "maps-first overlayfs upgrade must NOT merge stat (90,202) into (8,1001) via alias (90,101)"
        );
        assert_eq!(
            cache.attached_primary_for_alias(new_primary, None, Some(&ck)),
            None
        );

        let live_new: HashSet<(u64, u64)> = [new_primary].into_iter().collect();
        assert_eq!(
            process_discovery_candidates(
                std::slice::from_ref(&new_cand),
                Some(&live_new),
                &mut reg,
                &mut cache,
                false,
                |c| CandidateInspection::Target((c.dev, c.ino, c.path.clone(), c.is_system)),
                |r, &(d, i, ref p, s)| r.insert((d, i), p.clone(), s, vec![2u32]),
            ),
            1
        );
        assert_eq!(cache.attached_canonical_keys.get(&ck), Some(&new_primary));

        for _ in 0..2 {
            assert_eq!(
                process_discovery_candidates(
                    std::slice::from_ref(&new_cand),
                    Some(&live_new),
                    &mut reg,
                    &mut cache,
                    false,
                    |_| -> CandidateInspection<()> {
                        panic!("already-attached new_primary must not be re-inspected")
                    },
                    |_, _: &()| false,
                ),
                0
            );
        }
        assert_eq!(reg.len(), 1);
        assert!(!reg.contains(&old_primary));
        assert!(reg.contains(&new_primary));
        assert!(!cache.attached_inode_aliases.contains_key(&old_alt));
        assert_eq!(cache.attached_canonical_keys.get(&ck), Some(&new_primary));
    }

    // Case 3: lowerdir (dev=7) -> upperdir (dev=8) cross-backing-device copy-up upgrade:
    // existing=(7,1001), alias=(90,101) -> inode=(8,2002), alt=Some((90,202))
    {
        let old_primary = (7u64, 1001u64);
        let old_alt = (90u64, 101u64);
        let new_primary = (8u64, 2002u64);
        let new_alt = (90u64, 202u64);
        let old_cand = DiscoveryCandidate {
            path: PathBuf::from("/proc/100/root/usr/lib64/libssl.so.3"),
            fallback_path: Some(PathBuf::from("/usr/lib64/libssl.so.3")),
            dev: old_primary.0,
            ino: old_primary.1,
            alt_inode: Some(old_alt),
            canonical_key: Some(ck.clone()),
            check_go: false,
            is_system: false,
        };
        let new_cand = DiscoveryCandidate {
            path: PathBuf::from("/proc/200/root/usr/lib64/libssl.so.3"),
            fallback_path: Some(PathBuf::from("/usr/lib64/libssl.so.3")),
            dev: new_primary.0,
            ino: new_primary.1,
            alt_inode: Some(new_alt),
            canonical_key: Some(ck.clone()),
            check_go: false,
            is_system: false,
        };

        let mut reg = UprobeLinkRegistry::<u32>::new(16, 3);
        let mut cache = DiscoveryCache::new();

        let live0: HashSet<(u64, u64)> = [old_primary, old_alt].into_iter().collect();
        assert_eq!(
            process_discovery_candidates(
                std::slice::from_ref(&old_cand),
                Some(&live0),
                &mut reg,
                &mut cache,
                false,
                |c| CandidateInspection::Target((c.dev, c.ino, c.path.clone(), c.is_system)),
                |r, &(d, i, ref p, s)| r.insert((d, i), p.clone(), s, vec![1u32]),
            ),
            1
        );

        assert!(
            !cache.is_known_candidate(&new_cand),
            "lowerdir->upperdir copy-up upgrade must NOT merge (8,2002)+alt(90,202) into (7,1001)+alias(90,101)"
        );
        assert_eq!(
            cache.attached_primary_for_alias(new_primary, Some(new_alt), Some(&ck)),
            None
        );

        let live_new: HashSet<(u64, u64)> = [new_primary, new_alt].into_iter().collect();
        assert_eq!(
            process_discovery_candidates(
                std::slice::from_ref(&new_cand),
                Some(&live_new),
                &mut reg,
                &mut cache,
                false,
                |c| CandidateInspection::Target((c.dev, c.ino, c.path.clone(), c.is_system)),
                |r, &(d, i, ref p, s)| r.insert((d, i), p.clone(), s, vec![2u32]),
            ),
            1
        );
        assert_eq!(cache.attached_canonical_keys.get(&ck), Some(&new_primary));
        assert_eq!(
            cache.attached_inode_aliases.get(&new_alt),
            Some(&new_primary)
        );

        for _ in 0..2 {
            assert_eq!(
                process_discovery_candidates(
                    std::slice::from_ref(&new_cand),
                    Some(&live_new),
                    &mut reg,
                    &mut cache,
                    false,
                    |_| -> CandidateInspection<()> {
                        panic!("already-attached new_primary must not be re-inspected")
                    },
                    |_, _: &()| false,
                ),
                0
            );
        }
        assert_eq!(reg.len(), 1);
        assert!(!reg.contains(&old_primary));
        assert!(reg.contains(&new_primary));
        assert!(!cache.attached_inode_aliases.contains_key(&old_alt));
        assert_eq!(
            cache.attached_inode_aliases.get(&new_alt),
            Some(&new_primary)
        );
        assert_eq!(cache.attached_canonical_keys.get(&ck), Some(&new_primary));
    }
}

#[test]
fn test_r3_p1_2_cross_device_alias_same_dev_primary_invariant() {
    use tls_xray::probe::discovery::{
        process_discovery_candidates, CandidateInspection, CanonicalFileKey, DiscoveryCache,
        DiscoveryCandidate, UprobeLinkRegistry,
    };

    let ck = CanonicalFileKey {
        mnt_ns_dev: 4,
        mnt_ns_ino: 4026532200,
        logical_path: PathBuf::from("/usr/lib64/libssl.so.3"),
    };
    let old_primary = (8u64, 1001u64);
    let shared_overlay_alt = (90u64, 101u64);
    let new_primary = (8u64, 2002u64);

    let old_cand = DiscoveryCandidate {
        path: PathBuf::from("/proc/100/root/usr/lib64/libssl.so.3"),
        fallback_path: Some(PathBuf::from("/usr/lib64/libssl.so.3")),
        dev: old_primary.0,
        ino: old_primary.1,
        alt_inode: Some(shared_overlay_alt),
        canonical_key: Some(ck.clone()),
        check_go: false,
        is_system: false,
    };
    let new_cand = DiscoveryCandidate {
        path: PathBuf::from("/proc/200/root/usr/lib64/libssl.so.3"),
        fallback_path: Some(PathBuf::from("/usr/lib64/libssl.so.3")),
        dev: new_primary.0,
        ino: new_primary.1,
        alt_inode: Some(shared_overlay_alt),
        canonical_key: Some(ck.clone()),
        check_go: false,
        is_system: false,
    };

    let mut reg = UprobeLinkRegistry::<u32>::new(16, 3);
    let mut cache = DiscoveryCache::new();

    // Attach old_primary=(8,1001) with cross-device alias (90,101).
    let live0: HashSet<(u64, u64)> = [old_primary, shared_overlay_alt].into_iter().collect();
    assert_eq!(
        process_discovery_candidates(
            std::slice::from_ref(&old_cand),
            Some(&live0),
            &mut reg,
            &mut cache,
            false,
            |c| CandidateInspection::Target((c.dev, c.ino, c.path.clone(), c.is_system)),
            |r, &(d, i, ref p, s)| r.insert((d, i), p.clone(), s, vec![1u32]),
        ),
        1
    );
    assert_eq!(
        cache.attached_inode_aliases.get(&shared_overlay_alt),
        Some(&old_primary)
    );

    // Core R3-P1-2 invariant: new_primary=(8,2002) shares st_dev=8 with old_primary=(8,1001),
    // so even though shared_overlay_alt=(90,101) is a cross-device alias of old_primary,
    // ALL three predicates MUST agree that new_primary is NOT known / NOT an alias.
    assert!(
        !cache.is_known_cross_device_alias(new_primary, shared_overlay_alt),
        "is_known_cross_device_alias must reject alias whose primary shares st_dev with new_primary"
    );
    assert!(
        !cache.is_known_candidate(&new_cand),
        "is_known_candidate must return false for (8,2002)+alt(90,101) when (90,101)->(8,1001)"
    );
    assert_eq!(
        cache.attached_primary_for_alias(new_primary, Some(shared_overlay_alt), Some(&ck)),
        None,
        "attached_primary_for_alias must return None for same-dev new_primary"
    );
    // Collection filter check mirrors collect_candidates_for_pid_with_seen: must NOT drop (8,2002).
    let dropped_by_collector = cache.is_known(&new_primary)
        || cache.is_known_cross_device_alias(new_primary, shared_overlay_alt);
    assert!(
        !dropped_by_collector,
        "candidate collection must not drop (8,2002)"
    );

    // Cross-device candidate on a DIFFERENT backing dev (7,3003) with alt=(90,101) still deduplicates.
    assert!(
        cache.is_known_cross_device_alias((7, 3003), shared_overlay_alt),
        "cross-device alias whose primary is on a different st_dev must still resolve as known"
    );

    // Attachment pipeline attaches (8,2002), re-points alias (90,101) -> (8,2002), and evicts dead (8,1001)
    // cleanly after 3 dead ticks without wiping (90,101) -> (8,2002) or ck -> (8,2002).
    let live_new: HashSet<(u64, u64)> = [new_primary, shared_overlay_alt].into_iter().collect();
    assert_eq!(
        process_discovery_candidates(
            std::slice::from_ref(&new_cand),
            Some(&live_new),
            &mut reg,
            &mut cache,
            false,
            |c| CandidateInspection::Target((c.dev, c.ino, c.path.clone(), c.is_system)),
            |r, &(d, i, ref p, s)| r.insert((d, i), p.clone(), s, vec![2u32]),
        ),
        1
    );
    assert_eq!(
        cache.attached_inode_aliases.get(&shared_overlay_alt),
        Some(&new_primary)
    );
    assert_eq!(cache.attached_canonical_keys.get(&ck), Some(&new_primary));

    // Tick 1 evicted BEFORE attach while alias (90,101) still pointed to old_primary;
    // after new_primary re-points (90,101) -> new_primary, 3 subsequent dead ticks evict old_primary.
    for _ in 0..3 {
        assert_eq!(
            process_discovery_candidates(
                std::slice::from_ref(&new_cand),
                Some(&live_new),
                &mut reg,
                &mut cache,
                false,
                |_| -> CandidateInspection<()> {
                    panic!("already-attached new_primary must not be re-inspected")
                },
                |_, _: &()| false,
            ),
            0
        );
    }
    assert_eq!(reg.len(), 1);
    assert!(!reg.contains(&old_primary));
    assert!(reg.contains(&new_primary));
    assert_eq!(
        cache.attached_inode_aliases.get(&shared_overlay_alt),
        Some(&new_primary),
        "evicting old_primary must preserve alias re-pointed to new_primary"
    );
    assert_eq!(cache.attached_canonical_keys.get(&ck), Some(&new_primary));
}

#[test]
fn test_r3_p2_1_superseded_system_library_demoted_and_evicted() {
    use tls_xray::probe::discovery::{
        process_discovery_candidates, CandidateInspection, CanonicalFileKey, DiscoveryCache,
        DiscoveryCandidate, UprobeLinkRegistry,
    };

    let ck = CanonicalFileKey {
        mnt_ns_dev: 4,
        mnt_ns_ino: 4026532200,
        logical_path: PathBuf::from("/usr/lib64/libssl.so.3"),
    };
    let old_sys = (8u64, 1001u64);
    let new_sys = (8u64, 2002u64);

    let old_cand = DiscoveryCandidate {
        path: PathBuf::from("/usr/lib64/libssl.so.3"),
        fallback_path: None,
        dev: old_sys.0,
        ino: old_sys.1,
        alt_inode: None,
        canonical_key: Some(ck.clone()),
        check_go: false,
        is_system: true,
    };
    let new_cand = DiscoveryCandidate {
        path: PathBuf::from("/usr/lib64/libssl.so.3"),
        fallback_path: None,
        dev: new_sys.0,
        ino: new_sys.1,
        alt_inode: None,
        canonical_key: Some(ck.clone()),
        check_go: false,
        is_system: true,
    };

    let mut reg = UprobeLinkRegistry::<u32>::new(16, 3);
    let mut cache = DiscoveryCache::new();

    // Attach initial system library (is_system = true).
    assert_eq!(
        process_discovery_candidates(
            std::slice::from_ref(&old_cand),
            None,
            &mut reg,
            &mut cache,
            false,
            |c| CandidateInspection::Target((c.dev, c.ino, c.path.clone(), c.is_system)),
            |r, &(d, i, ref p, s)| r.insert((d, i), p.clone(), s, vec![1u32]),
        ),
        1
    );

    // While active (not superseded), is_system = true must stay pinned across empty live rounds.
    let empty_live: HashSet<(u64, u64)> = HashSet::new();
    for _ in 0..4 {
        let _ = process_discovery_candidates(
            &[],
            Some(&empty_live),
            &mut reg,
            &mut cache,
            false,
            |_| CandidateInspection::<()>::NoSymbols,
            |_, _| false,
        );
    }
    assert!(
        reg.contains(&old_sys),
        "active system library must remain pinned before upgrade"
    );

    // Package upgrade installs new_sys at the same canonical_key: old_sys is demoted to is_system=false.
    assert_eq!(
        process_discovery_candidates(
            std::slice::from_ref(&new_cand),
            None,
            &mut reg,
            &mut cache,
            false,
            |c| CandidateInspection::Target((c.dev, c.ino, c.path.clone(), c.is_system)),
            |r, &(d, i, ref p, s)| r.insert((d, i), p.clone(), s, vec![2u32]),
        ),
        1
    );
    assert_eq!(reg.len(), 2);
    assert_eq!(cache.attached_canonical_keys.get(&ck), Some(&new_sys));

    // After 2 dead rounds, demoted old_sys is not evicted yet; on the 3rd dead round it evicts cleanly,
    // while new_sys (is_system = true) remains pinned even with empty live_inodes!
    for round in 1..=3 {
        let _ = process_discovery_candidates(
            &[],
            Some(&empty_live),
            &mut reg,
            &mut cache,
            false,
            |_| CandidateInspection::<()>::NoSymbols,
            |_, _| false,
        );
        if round < 3 {
            assert!(
                reg.contains(&old_sys),
                "demoted system library should wait for full 3 missed rounds (round {round})"
            );
        }
    }
    assert_eq!(reg.len(), 1);
    assert!(
        !reg.contains(&old_sys),
        "demoted superseded system library must evict after 3 dead ticks"
    );
    assert!(
        reg.contains(&new_sys),
        "newly installed system library must remain pinned"
    );
    assert!(!cache.attached_inodes.contains(&old_sys));
    assert!(cache.attached_inodes.contains(&new_sys));
    assert_eq!(cache.attached_canonical_keys.get(&ck), Some(&new_sys));
}
