pub mod parser;
pub mod pqc;

pub use parser::{
    parse_client_hello, parse_ech_extension, parse_server_hello, parse_tls12_certificate,
    parse_tls12_server_key_exchange, tls_version_name, tls_version_short, HandshakeEvent,
    ParsedClientHello, ParsedServerHello, TlsParseError, TlsStreamReassembler,
    EXT_ENCRYPTED_CLIENT_HELLO, EXT_SIGNATURE_ALGORITHMS_CERT, HRR_MAGIC_RANDOM,
    MAX_DIRECTION_BUFFER, TLS_VERSION_1_0, TLS_VERSION_1_1, TLS_VERSION_1_2, TLS_VERSION_1_3,
    TLS_VERSION_SSL_3_0,
};
pub use pqc::{
    analyze_pqc_downgrade, cipher_suite_display, is_draft_pqc_group, is_grease,
    is_pqc_signature_scheme, is_standardized_pqc_group, lookup_cipher_suite, lookup_named_group,
    lookup_signature_scheme, named_group_display, signature_scheme_display, CipherSuiteInfo,
    NamedGroupInfo, NamedGroupKind, PqcDowngradeAnalysis, SignatureSchemeInfo,
};

/// Bidirectional TLS handshake state tracker (client-side or server-side).
#[derive(Debug, Default)]
pub struct TlsHandshakeTracker {
    tx: TlsStreamReassembler,
    rx: TlsStreamReassembler,
    pub tls_version: Option<u16>,
    pub sni: Option<String>,
    pub alpn: Vec<String>,
    pub cipher_suite: Option<u16>,
    pub offered_groups: Vec<u16>,
    pub key_share_groups: Vec<u16>,
    pub signature_algorithms: Vec<u16>,
    pub signature_algorithms_cert: Vec<u16>,
    pub negotiated_group: Option<u16>,
    pub ech_offered: bool,
    pub ech_config_id: Option<u8>,
    pub hrr_triggered: bool,
    pub hrr_requested_group: Option<u16>,
    pub client_hello_count: u8,
    pub server_hello_count: u8,
}

impl TlsHandshakeTracker {
    pub fn new() -> Self {
        Self::default()
    }

    /// Ingest outbound (`EV_TLS_TX`) bytes; returns any TLS 1.2 plaintext DER certs observed.
    pub fn ingest_tx(&mut self, chunk: &[u8]) -> Vec<Vec<u8>> {
        let events = self.tx.push(chunk);
        self.apply_events(events)
    }

    /// Ingest inbound (`EV_TLS_RX`) bytes; returns any TLS 1.2 plaintext DER certs observed.
    pub fn ingest_rx(&mut self, chunk: &[u8]) -> Vec<Vec<u8>> {
        let events = self.rx.push(chunk);
        self.apply_events(events)
    }

    /// Ingest decrypted QUIC client-direction `CRYPTO` bytes (raw TLS 1.3 handshake framing).
    pub fn ingest_quic_tx(&mut self, crypto_bytes: &[u8]) {
        let events = self.tx.push_raw_handshake(crypto_bytes);
        if !events.is_empty() && self.tls_version.is_none() {
            self.tls_version = Some(TLS_VERSION_1_3);
        }
        let _ = self.apply_events(events);
    }

    /// Ingest decrypted QUIC server-direction `CRYPTO` bytes (raw TLS 1.3 handshake framing).
    pub fn ingest_quic_rx(&mut self, crypto_bytes: &[u8]) {
        let events = self.rx.push_raw_handshake(crypto_bytes);
        if !events.is_empty() && self.tls_version.is_none() {
            self.tls_version = Some(TLS_VERSION_1_3);
        }
        let _ = self.apply_events(events);
    }

    /// True if at least one ClientHello or ServerHello has been parsed.
    #[inline]
    pub fn has_handshake_data(&self) -> bool {
        self.client_hello_count > 0 || self.server_hello_count > 0
    }

    /// Compute PQC silent downgrade / legacy draft status from current handshake state.
    pub fn downgrade_analysis(&self) -> PqcDowngradeAnalysis {
        analyze_pqc_downgrade(
            self.tls_version,
            &self.offered_groups,
            &self.key_share_groups,
            self.negotiated_group,
        )
    }

    fn apply_events(&mut self, events: Vec<HandshakeEvent>) -> Vec<Vec<u8>> {
        let mut tls12_certs = Vec::new();
        for ev in events {
            match ev {
                HandshakeEvent::ClientHello(ch) => {
                    self.client_hello_count = self.client_hello_count.saturating_add(1);
                    if self.sni.is_none() {
                        self.sni = ch.sni;
                    }
                    if self.alpn.is_empty() && !ch.alpn.is_empty() {
                        self.alpn = ch.alpn;
                    }
                    if self.offered_groups.is_empty() && !ch.offered_groups.is_empty() {
                        self.offered_groups = ch.offered_groups;
                    }
                    if !ch.key_share_groups.is_empty() {
                        // In HRR, ClientHello #2 carries the updated key_share group requested by HRR.
                        for g in ch.key_share_groups {
                            if !self.key_share_groups.contains(&g) {
                                self.key_share_groups.push(g);
                            }
                        }
                    }
                    if self.signature_algorithms.is_empty() && !ch.signature_algorithms.is_empty() {
                        self.signature_algorithms = ch.signature_algorithms;
                    }
                    if self.signature_algorithms_cert.is_empty()
                        && !ch.signature_algorithms_cert.is_empty()
                    {
                        self.signature_algorithms_cert = ch.signature_algorithms_cert;
                    }
                    if ch.ech_offered {
                        self.ech_offered = true;
                        if ch.ech_config_id.is_some() {
                            self.ech_config_id = ch.ech_config_id;
                        }
                    }
                }
                HandshakeEvent::ServerHello(sh) => {
                    self.server_hello_count = self.server_hello_count.saturating_add(1);
                    self.tls_version = Some(sh.negotiated_version);
                    self.cipher_suite = Some(sh.cipher_suite);
                    if sh.is_hrr {
                        self.hrr_triggered = true;
                        if sh.selected_group.is_some() {
                            self.hrr_requested_group = sh.selected_group;
                        }
                    } else if sh.selected_group.is_some() {
                        self.negotiated_group = sh.selected_group;
                    }
                }
                HandshakeEvent::ServerKeyExchangeCurve(curve) => {
                    if self.negotiated_group.is_none() {
                        self.negotiated_group = Some(curve);
                    }
                }
                HandshakeEvent::Tls12Certificates(certs) => {
                    tls12_certs.extend(certs);
                }
            }
        }
        tls12_certs
    }
}
