use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use chrono::{SecondsFormat, Utc};
use clap::ValueEnum;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::model::{TlsCryptoObservation, Transport};
use crate::tls::{
    cipher_suite_display, lookup_cipher_suite, lookup_named_group, named_group_display,
    tls_version_short, NamedGroupKind,
};
use crate::x509::{lookup_algorithm_oid, ParsedCertificate};

/// Supported OWASP CycloneDX CBOM specification versions (ECMA-424).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, ValueEnum)]
pub enum CbomSpecVersion {
    /// CycloneDX 1.6 (ECMA-424 1st Edition; default for backward compatibility)
    #[default]
    #[value(name = "1.6")]
    V1_6,
    /// CycloneDX 1.7 (ECMA-424 2nd Edition)
    #[value(name = "1.7")]
    V1_7,
}

impl CbomSpecVersion {
    pub const fn as_str(self) -> &'static str {
        match self {
            CbomSpecVersion::V1_6 => "1.6",
            CbomSpecVersion::V1_7 => "1.7",
        }
    }
}

impl fmt::Display for CbomSpecVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Top-level CycloneDX 1.6 / 1.7 Cryptography Bill of Materials (CBOM) JSON document (ECMA-424).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CbomDocument {
    #[serde(rename = "$schema", skip_serializing_if = "Option::is_none")]
    pub schema: Option<String>,
    #[serde(rename = "bomFormat")]
    pub bom_format: String,
    #[serde(rename = "specVersion")]
    pub spec_version: String,
    #[serde(rename = "serialNumber")]
    pub serial_number: String,
    pub version: u32,
    pub metadata: CbomMetadata,
    pub components: Vec<CbomComponent>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dependencies: Vec<CbomDependency>,
    /// CycloneDX 1.7 root-level data attribution (`#/definitions/citation`; omitted in 1.6).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub citations: Vec<CbomCitation>,
}

/// Strictly compliant CycloneDX 1.7 `citation` (`additionalProperties: false`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CbomCitation {
    #[serde(rename = "bom-ref", skip_serializing_if = "Option::is_none")]
    pub bom_ref: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pointers: Vec<String>,
    pub timestamp: String,
    #[serde(rename = "attributedTo", skip_serializing_if = "Option::is_none")]
    pub attributed_to: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CbomMetadata {
    pub timestamp: String,
    pub tools: CbomTools,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CbomTools {
    pub components: Vec<CbomToolComponent>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CbomToolComponent {
    #[serde(rename = "type")]
    pub component_type: String,
    /// CycloneDX 1.7 only (target of `citations[].attributedTo`; omitted in 1.6).
    #[serde(rename = "bom-ref", skip_serializing_if = "Option::is_none")]
    pub bom_ref: Option<String>,
    pub name: String,
    pub version: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CbomComponent {
    #[serde(rename = "type")]
    pub component_type: String,
    #[serde(rename = "bom-ref")]
    pub bom_ref: String,
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(rename = "cryptoProperties")]
    pub crypto_properties: CryptoProperties,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub properties: Vec<CbomProperty>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CbomProperty {
    pub name: String,
    pub value: String,
}

/// Strictly compliant CycloneDX 1.6 `cryptoProperties` (`additionalProperties: false`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CryptoProperties {
    #[serde(rename = "assetType")]
    pub asset_type: String,
    #[serde(
        rename = "algorithmProperties",
        skip_serializing_if = "Option::is_none"
    )]
    pub algorithm_properties: Option<AlgorithmProperties>,
    #[serde(
        rename = "certificateProperties",
        skip_serializing_if = "Option::is_none"
    )]
    pub certificate_properties: Option<CertificateProperties>,
    #[serde(
        rename = "relatedCryptoMaterialProperties",
        skip_serializing_if = "Option::is_none"
    )]
    pub related_crypto_material_properties: Option<RelatedCryptoMaterialProperties>,
    #[serde(rename = "protocolProperties", skip_serializing_if = "Option::is_none")]
    pub protocol_properties: Option<ProtocolProperties>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub oid: Option<String>,
}

/// CycloneDX 1.7 `relatedCryptographicAsset` reference (`additionalProperties: false`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct RelatedCryptographicAsset {
    #[serde(rename = "type")]
    pub asset_type: String,
    #[serde(rename = "ref")]
    pub asset_ref: String,
}

/// Strictly compliant CycloneDX 1.6 / 1.7 `relatedCryptoMaterialProperties` (`additionalProperties: false`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelatedCryptoMaterialProperties {
    #[serde(rename = "type")]
    pub material_type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
    /// CycloneDX 1.6 only (omitted in 1.7).
    #[serde(rename = "algorithmRef", skip_serializing_if = "Option::is_none")]
    pub algorithm_ref: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub size: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub format: Option<String>,
    /// CycloneDX 1.7 only (omitted in 1.6).
    #[serde(
        rename = "relatedCryptographicAssets",
        skip_serializing_if = "Option::is_none"
    )]
    pub related_cryptographic_assets: Option<Vec<RelatedCryptographicAsset>>,
}

/// Strictly compliant CycloneDX 1.6 / 1.7 `algorithmProperties`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AlgorithmProperties {
    /// Strict CycloneDX enum values only: `"kem"`, `"key-agree"`, `"signature"`, `"ae"`, `"block-cipher"`, `"hash"`.
    pub primitive: String,
    /// CycloneDX 1.7 only (`cryptography-defs.schema.json#/definitions/algorithmFamiliesEnum`; omitted in 1.6).
    #[serde(rename = "algorithmFamily", skip_serializing_if = "Option::is_none")]
    pub algorithm_family: Option<String>,
    #[serde(
        rename = "parameterSetIdentifier",
        skip_serializing_if = "Option::is_none"
    )]
    pub parameter_set_identifier: Option<String>,
    /// CycloneDX 1.6 only (deprecated in 1.7; omitted in 1.7).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub curve: Option<String>,
    /// CycloneDX 1.7 only (`cryptography-defs.schema.json#/definitions/ellipticCurvesEnum`; omitted in 1.6).
    #[serde(rename = "ellipticCurve", skip_serializing_if = "Option::is_none")]
    pub elliptic_curve: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
    #[serde(rename = "cryptoFunctions", skip_serializing_if = "Option::is_none")]
    pub crypto_functions: Option<Vec<String>>,
    #[serde(
        rename = "classicalSecurityLevel",
        skip_serializing_if = "Option::is_none"
    )]
    pub classical_security_level: Option<u32>,
    #[serde(
        rename = "nistQuantumSecurityLevel",
        skip_serializing_if = "Option::is_none"
    )]
    pub nist_quantum_security_level: Option<u8>,
}

/// Strictly compliant CycloneDX 1.6 / 1.7 `certificateProperties`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CertificateProperties {
    #[serde(rename = "subjectName", skip_serializing_if = "Option::is_none")]
    pub subject_name: Option<String>,
    #[serde(rename = "issuerName", skip_serializing_if = "Option::is_none")]
    pub issuer_name: Option<String>,
    #[serde(rename = "notValidBefore", skip_serializing_if = "Option::is_none")]
    pub not_valid_before: Option<String>,
    #[serde(rename = "notValidAfter", skip_serializing_if = "Option::is_none")]
    pub not_valid_after: Option<String>,
    /// CycloneDX 1.6 only (omitted in 1.7).
    #[serde(
        rename = "signatureAlgorithmRef",
        skip_serializing_if = "Option::is_none"
    )]
    pub signature_algorithm_ref: Option<String>,
    /// CycloneDX 1.6 only (omitted in 1.7).
    #[serde(
        rename = "subjectPublicKeyRef",
        skip_serializing_if = "Option::is_none"
    )]
    pub subject_public_key_ref: Option<String>,
    #[serde(rename = "certificateFormat", skip_serializing_if = "Option::is_none")]
    pub certificate_format: Option<String>,
    /// CycloneDX 1.6 only (omitted in 1.7).
    #[serde(
        rename = "certificateExtension",
        skip_serializing_if = "Option::is_none"
    )]
    pub certificate_extension: Option<String>,
    /// CycloneDX 1.7 only (omitted in 1.6).
    #[serde(
        rename = "certificateFileExtension",
        skip_serializing_if = "Option::is_none"
    )]
    pub certificate_file_extension: Option<String>,
    /// CycloneDX 1.7 only (omitted in 1.6).
    #[serde(
        rename = "relatedCryptographicAssets",
        skip_serializing_if = "Option::is_none"
    )]
    pub related_cryptographic_assets: Option<Vec<RelatedCryptographicAsset>>,
}

/// Strictly compliant CycloneDX 1.6 / 1.7 `protocolProperties`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtocolProperties {
    #[serde(rename = "type")]
    pub protocol_type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(rename = "cipherSuites", skip_serializing_if = "Option::is_none")]
    pub cipher_suites: Option<Vec<ProtocolCipherSuite>>,
    /// CycloneDX 1.6 only (omitted in 1.7).
    #[serde(rename = "cryptoRefArray", skip_serializing_if = "Option::is_none")]
    pub crypto_ref_array: Option<Vec<String>>,
    /// CycloneDX 1.7 only (omitted in 1.6).
    #[serde(
        rename = "relatedCryptographicAssets",
        skip_serializing_if = "Option::is_none"
    )]
    pub related_cryptographic_assets: Option<Vec<RelatedCryptographicAsset>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtocolCipherSuite {
    pub name: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub algorithms: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub identifiers: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CbomDependency {
    #[serde(rename = "ref")]
    pub dep_ref: String,
    #[serde(rename = "dependsOn", default, skip_serializing_if = "Vec::is_empty")]
    pub depends_on: Vec<String>,
}

/// Build a deduplicated, strictly CycloneDX 1.6 compliant CBOM document from correlated observations.
pub fn build_cbom(observations: &[TlsCryptoObservation]) -> CbomDocument {
    build_cbom_with_spec(observations, CbomSpecVersion::V1_6)
}

/// Build a deduplicated, strictly CycloneDX 1.6 or 1.7 compliant CBOM document from correlated observations.
pub fn build_cbom_with_spec(
    observations: &[TlsCryptoObservation],
    spec: CbomSpecVersion,
) -> CbomDocument {
    let mut protocol_components: Vec<CbomComponent> = Vec::with_capacity(observations.len());
    let mut algorithm_components: BTreeMap<String, CbomComponent> = BTreeMap::new();
    let mut material_components: BTreeMap<String, CbomComponent> = BTreeMap::new();
    let mut cert_components: BTreeMap<String, CbomComponent> = BTreeMap::new();
    let mut dependencies: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut used_proto_refs: BTreeSet<String> = BTreeSet::new();

    for (idx, obs) in observations.iter().enumerate() {
        let mut proto_deps: BTreeSet<String> = BTreeSet::new();
        let mut proto_related: BTreeSet<RelatedCryptographicAsset> = BTreeSet::new();
        let mut cipher_suites_out: Vec<ProtocolCipherSuite> = Vec::new();

        // 1. Key exchange algorithm component (KEM or classical key-agree)
        if let Some(group_id) = obs.negotiated_group {
            let kex_ref = register_named_group_algorithm(group_id, spec, &mut algorithm_components);
            proto_deps.insert(kex_ref.clone());
            proto_related.insert(RelatedCryptographicAsset {
                asset_type: "algorithm".to_string(),
                asset_ref: kex_ref,
            });
        }

        // 2. Cipher suite AEAD & hash algorithm components
        if let Some(cs_id) = obs.cipher_suite {
            let mut cs_alg_refs = Vec::new();
            if let Some(cs_info) = lookup_cipher_suite(cs_id) {
                let aead_ref = register_aead_algorithm(
                    cs_info.aead,
                    cs_info.mode,
                    cs_info.symmetric_bits,
                    cs_info.nist_quantum_level,
                    spec,
                    &mut algorithm_components,
                );
                proto_deps.insert(aead_ref.clone());
                proto_related.insert(RelatedCryptographicAsset {
                    asset_type: "algorithm".to_string(),
                    asset_ref: aead_ref.clone(),
                });
                cs_alg_refs.push(aead_ref);

                let hash_ref =
                    register_hash_algorithm(cs_info.hash, spec, &mut algorithm_components);
                proto_deps.insert(hash_ref.clone());
                proto_related.insert(RelatedCryptographicAsset {
                    asset_type: "algorithm".to_string(),
                    asset_ref: hash_ref.clone(),
                });
                cs_alg_refs.push(hash_ref);
            }

            let hi = (cs_id >> 8) as u8;
            let lo = (cs_id & 0xff) as u8;
            cipher_suites_out.push(ProtocolCipherSuite {
                name: cipher_suite_display(cs_id),
                algorithms: cs_alg_refs,
                identifiers: vec![format!("0x{hi:02X}"), format!("0x{lo:02X}")],
            });
        }

        // 3. Leaf certificate + signature, public-key material, & public-key algorithm components
        if let Some(ref cert) = obs.leaf_cert {
            let (cert_ref, sig_ref, pk_mat_ref, pk_alg_ref) = register_certificate_component(
                cert,
                obs.sc081.as_ref(),
                spec,
                &mut algorithm_components,
                &mut material_components,
                &mut cert_components,
            );
            proto_deps.insert(cert_ref.clone());
            proto_related.insert(RelatedCryptographicAsset {
                asset_type: "certificate".to_string(),
                asset_ref: cert_ref.clone(),
            });

            let cert_deps = dependencies.entry(cert_ref).or_default();
            cert_deps.insert(sig_ref);
            cert_deps.insert(pk_mat_ref.clone());

            dependencies
                .entry(pk_mat_ref)
                .or_default()
                .insert(pk_alg_ref);
        }

        // 4. Protocol component representing this observed runtime TLS connection
        let endpoint = obs.endpoint_display();
        let base_proto_ref = format!(
            "proto:tls:{}:{}:{}",
            obs.sock_cookie,
            obs.pid,
            sanitize_ref(&endpoint)
        );
        let proto_ref = if used_proto_refs.insert(base_proto_ref.clone()) {
            base_proto_ref
        } else {
            let dedup_ref = format!("{base_proto_ref}:{idx}");
            used_proto_refs.insert(dedup_ref.clone());
            dedup_ref
        };

        let ver_short = obs
            .tls_version
            .and_then(tls_version_short)
            .map(str::to_string);
        let target_label = obs.sni.as_deref().unwrap_or(endpoint.as_str());
        let proto_name = match (obs.transport, ver_short.as_deref()) {
            (Transport::Quic, Some(v)) => format!("TLS {v} / QUIC ({target_label})"),
            (Transport::Quic, None) => format!("TLS 1.3 / QUIC ({target_label})"),
            (Transport::Tcp, Some(v)) => format!("TLS {v} ({target_label})"),
            (Transport::Tcp, None) => format!("TLS ({target_label})"),
        };

        let mut props = vec![
            CbomProperty {
                name: "tls-xray:transport".to_string(),
                value: match obs.transport {
                    Transport::Tcp => "tcp",
                    Transport::Quic => "quic",
                }
                .to_string(),
            },
            CbomProperty {
                name: "tls-xray:risk_level".to_string(),
                value: obs.risk_level.as_cbom_value().to_string(),
            },
            CbomProperty {
                name: "tls-xray:pqc_downgrade".to_string(),
                value: obs.pqc_downgrade.to_string(),
            },
            CbomProperty {
                name: "tls-xray:hrr_triggered".to_string(),
                value: obs.hrr_triggered.to_string(),
            },
            CbomProperty {
                name: "tls-xray:ech_offered".to_string(),
                value: obs.ech_offered.to_string(),
            },
            CbomProperty {
                name: "tls-xray:pid".to_string(),
                value: obs.pid.to_string(),
            },
            CbomProperty {
                name: "tls-xray:comm".to_string(),
                value: obs.comm.clone(),
            },
            CbomProperty {
                name: "tls-xray:cgroup_id".to_string(),
                value: obs.cgroup_id.to_string(),
            },
            CbomProperty {
                name: "tls-xray:endpoint".to_string(),
                value: endpoint,
            },
        ];

        if let Some(ref cid) = obs.container_id {
            props.push(CbomProperty {
                name: "tls-xray:container_id".to_string(),
                value: cid.clone(),
            });
        }

        if let Some(ref pod_uid) = obs.pod_uid {
            props.push(CbomProperty {
                name: "tls-xray:pod_uid".to_string(),
                value: pod_uid.clone(),
            });
        }

        if let Some(ref sni) = obs.sni {
            props.push(CbomProperty {
                name: "tls-xray:sni".to_string(),
                value: sni.clone(),
            });
            if obs.ech_offered {
                props.push(CbomProperty {
                    name: "tls-xray:sni_scope".to_string(),
                    value: "ech_outer".to_string(),
                });
            }
        }

        if obs.ech_offered {
            if let Some(cfg_id) = obs.ech_config_id {
                props.push(CbomProperty {
                    name: "tls-xray:ech_config_id".to_string(),
                    value: cfg_id.to_string(),
                });
            }
        }

        let pqc_sigs: BTreeSet<&str> = obs
            .offered_pqc_signature_algorithms
            .iter()
            .map(String::as_str)
            .filter(|s| !s.is_empty())
            .collect();
        if !pqc_sigs.is_empty() {
            props.push(CbomProperty {
                name: "tls-xray:offered_pqc_signature_algorithms".to_string(),
                value: pqc_sigs.into_iter().collect::<Vec<_>>().join(","),
            });
        }

        if let Some(ref sc) = obs.sc081 {
            props.push(CbomProperty {
                name: "tls-xray:sc081_status".to_string(),
                value: sc.status.as_label().to_string(),
            });
            props.push(CbomProperty {
                name: "tls-xray:sc081_trust_scope".to_string(),
                value: sc.trust_scope.as_label().to_string(),
            });
            props.push(CbomProperty {
                name: "tls-xray:sc081_100d_countdown_days".to_string(),
                value: sc.days_until_100d_milestone.to_string(),
            });
            if let Some(days) = sc.validity_days_ceil {
                props.push(CbomProperty {
                    name: "tls-xray:sc081_validity_days".to_string(),
                    value: days.to_string(),
                });
            }
        }

        let (crypto_ref_array, related_cryptographic_assets) = match spec {
            CbomSpecVersion::V1_6 => {
                let refs: Vec<String> = proto_deps.iter().cloned().collect();
                (if refs.is_empty() { None } else { Some(refs) }, None)
            }
            CbomSpecVersion::V1_7 => {
                let assets: Vec<RelatedCryptographicAsset> = proto_related.into_iter().collect();
                (
                    None,
                    if assets.is_empty() {
                        None
                    } else {
                        Some(assets)
                    },
                )
            }
        };

        protocol_components.push(CbomComponent {
            component_type: "cryptographic-asset".to_string(),
            bom_ref: proto_ref.clone(),
            name: proto_name,
            version: ver_short.clone(),
            crypto_properties: CryptoProperties {
                asset_type: "protocol".to_string(),
                algorithm_properties: None,
                certificate_properties: None,
                related_crypto_material_properties: None,
                protocol_properties: Some(ProtocolProperties {
                    protocol_type: "tls".to_string(),
                    version: ver_short,
                    cipher_suites: if cipher_suites_out.is_empty() {
                        None
                    } else {
                        Some(cipher_suites_out)
                    },
                    crypto_ref_array,
                    related_cryptographic_assets,
                }),
                oid: None,
            },
            properties: props,
        });

        dependencies.insert(proto_ref, proto_deps);
    }

    let mut components = Vec::with_capacity(
        protocol_components.len()
            + algorithm_components.len()
            + material_components.len()
            + cert_components.len(),
    );
    components.extend(protocol_components);
    components.extend(algorithm_components.into_values());
    components.extend(material_components.into_values());
    components.extend(cert_components.into_values());

    let dep_list: Vec<CbomDependency> = dependencies
        .into_iter()
        .map(|(dep_ref, set)| CbomDependency {
            dep_ref,
            depends_on: set.into_iter().collect(),
        })
        .collect();

    let schema = match spec {
        CbomSpecVersion::V1_6 => None,
        CbomSpecVersion::V1_7 => {
            Some("http://cyclonedx.org/schema/bom-1.7.schema.json".to_string())
        }
    };

    let timestamp = Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true);
    let tool_bom_ref = match spec {
        CbomSpecVersion::V1_6 => None,
        CbomSpecVersion::V1_7 => Some("tool:tls-xray:ebpf-probe".to_string()),
    };

    let citations = match spec {
        CbomSpecVersion::V1_6 => Vec::new(),
        CbomSpecVersion::V1_7 if !components.is_empty() => {
            let mut l1_ptrs = Vec::new();
            let mut l2_ptrs = Vec::new();
            let mut derived_ptrs = Vec::new();
            for (idx, comp) in components.iter().enumerate() {
                let ptr = format!("/components/{idx}");
                match comp.crypto_properties.asset_type.as_str() {
                    "protocol" => l1_ptrs.push(ptr),
                    "certificate" => l2_ptrs.push(ptr),
                    "algorithm" | "related-crypto-material" => derived_ptrs.push(ptr),
                    _ => derived_ptrs.push(ptr),
                }
            }
            let mut cites = Vec::with_capacity(3);
            if !l1_ptrs.is_empty() {
                cites.push(CbomCitation {
                    bom_ref: Some("cite:ebpf:l1-handshakes".to_string()),
                    pointers: l1_ptrs,
                    timestamp: timestamp.clone(),
                    attributed_to: tool_bom_ref.clone(),
                    note: Some(
                        "Layer-1 zero-plaintext eBPF TCP/QUIC handshake telemetry".to_string(),
                    ),
                });
            }
            if !l2_ptrs.is_empty() {
                cites.push(CbomCitation {
                    bom_ref: Some("cite:ebpf:l2-certificates".to_string()),
                    pointers: l2_ptrs,
                    timestamp: timestamp.clone(),
                    attributed_to: tool_bom_ref.clone(),
                    note: Some(
                        "Layer-2 zero-plaintext eBPF X.509 public DER certificate capture (OpenSSL/Go/GnuTLS)"
                            .to_string(),
                    ),
                });
            }
            if !derived_ptrs.is_empty() {
                cites.push(CbomCitation {
                    bom_ref: Some("cite:ebpf:derived-crypto-assets".to_string()),
                    pointers: derived_ptrs,
                    timestamp: timestamp.clone(),
                    attributed_to: tool_bom_ref.clone(),
                    note: Some(
                        "Cryptographic algorithm and SPKI public-key assets derived from observed handshakes and certificates"
                            .to_string(),
                    ),
                });
            }
            cites
        }
        CbomSpecVersion::V1_7 => Vec::new(),
    };

    CbomDocument {
        schema,
        bom_format: "CycloneDX".to_string(),
        spec_version: spec.as_str().to_string(),
        serial_number: format!("urn:uuid:{}", Uuid::new_v4()),
        version: 1,
        metadata: CbomMetadata {
            timestamp,
            tools: CbomTools {
                components: vec![CbomToolComponent {
                    component_type: "application".to_string(),
                    bom_ref: tool_bom_ref,
                    name: "tls-xray".to_string(),
                    version: env!("CARGO_PKG_VERSION").to_string(),
                }],
            },
        },
        components,
        dependencies: dep_list,
        citations,
    }
}

/// Export correlated TLS observations as pretty-printed CycloneDX 1.6 CBOM JSON.
pub fn export_cbom_json(observations: &[TlsCryptoObservation]) -> anyhow::Result<String> {
    export_cbom_json_with_spec(observations, CbomSpecVersion::V1_6)
}

/// Export correlated TLS observations as pretty-printed CycloneDX 1.6 or 1.7 CBOM JSON.
pub fn export_cbom_json_with_spec(
    observations: &[TlsCryptoObservation],
    spec: CbomSpecVersion,
) -> anyhow::Result<String> {
    let doc = build_cbom_with_spec(observations, spec);
    Ok(serde_json::to_string_pretty(&doc)?)
}

/// Build the collision-free temporary path `<orig_path>.tmp.<pid>` without using `with_extension`.
pub fn atomic_tmp_path(target: &std::path::Path) -> std::path::PathBuf {
    let mut os = target.as_os_str().to_os_string();
    os.push(format!(".tmp.{}", std::process::id()));
    std::path::PathBuf::from(os)
}

/// Atomically write arbitrary bytes to `target` via `<target>.tmp.<pid>` + rename.
pub fn write_bytes_atomic(target: &std::path::Path, data: &[u8]) -> anyhow::Result<()> {
    use anyhow::Context;

    let tmp_path = atomic_tmp_path(target);
    if let Err(err) = std::fs::write(&tmp_path, data) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(err).with_context(|| format!("write temporary file to {}", tmp_path.display()));
    }
    if let Err(err) = std::fs::rename(&tmp_path, target) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(err).with_context(|| {
            format!(
                "atomically rename temporary file {} to {}",
                tmp_path.display(),
                target.display()
            )
        });
    }
    Ok(())
}

/// Atomically serialize and write a CycloneDX 1.6 CBOM JSON document via `<path>.tmp.<pid>` + rename.
pub fn write_cbom_atomic(
    cbom_path: &std::path::Path,
    observations: &[TlsCryptoObservation],
) -> anyhow::Result<()> {
    write_cbom_atomic_with_spec(cbom_path, observations, CbomSpecVersion::V1_6)
}

/// Atomically serialize and write a CycloneDX 1.6 or 1.7 CBOM JSON document via `<path>.tmp.<pid>` + rename.
pub fn write_cbom_atomic_with_spec(
    cbom_path: &std::path::Path,
    observations: &[TlsCryptoObservation],
    spec: CbomSpecVersion,
) -> anyhow::Result<()> {
    use anyhow::Context;

    let json = export_cbom_json_with_spec(observations, spec)
        .with_context(|| format!("serialize CycloneDX {spec} CBOM"))?;
    write_bytes_atomic(cbom_path, json.as_bytes())
        .with_context(|| format!("atomically write CBOM JSON to {}", cbom_path.display()))
}

/// Map curve / ECDSA algorithm names to CycloneDX 1.7 `cryptography-defs.schema.json`
/// `ellipticCurvesEnum` values. Hybrid KEMs and composite signatures map to `None`.
fn cbom17_elliptic_curve(name_or_curve: &str) -> Option<&'static str> {
    match name_or_curve {
        "secp256r1" | "ECDSA-P-256" => Some("nist/P-256"),
        "secp384r1" | "ECDSA-P-384" => Some("nist/P-384"),
        "secp521r1" | "ECDSA-P-521" => Some("nist/P-521"),
        "X25519" => Some("other/Curve25519"),
        "X448" => Some("other/Curve448"),
        "Ed25519" => Some("other/Ed25519"),
        "Ed448" => Some("other/Ed448"),
        "SM2" | "ECDSA-SM2" => Some("oscaa/SM2"),
        "brainpoolP256r1" | "ECDSA-brainpoolP256r1" => Some("brainpool/brainpoolP256r1"),
        "brainpoolP384r1" | "ECDSA-brainpoolP384r1" => Some("brainpool/brainpoolP384r1"),
        _ => None,
    }
}

/// Map TLS NamedGroup metadata to CycloneDX 1.7 `cryptography-defs.schema.json`
/// `algorithmFamiliesEnum` values.
fn cbom17_kex_algorithm_family(kind: NamedGroupKind, name: &str) -> Option<&'static str> {
    match kind {
        NamedGroupKind::HybridPqc | NamedGroupKind::PurePqc => Some("ML-KEM"),
        NamedGroupKind::DraftPqc | NamedGroupKind::Unknown => None,
        NamedGroupKind::Classical => {
            if name == "curveSM2" {
                Some("SM2")
            } else if name.starts_with("ffdhe") {
                Some("FFDH")
            } else if matches!(
                name,
                "X25519" | "X448" | "secp256r1" | "secp384r1" | "secp521r1"
            ) || name.starts_with("secp")
                || name.starts_with("brainpool")
            {
                Some("ECDH")
            } else {
                None
            }
        }
    }
}

/// Map symmetric AEAD / block-cipher names to CycloneDX 1.7 `algorithmFamiliesEnum`.
fn cbom17_cipher_algorithm_family(name: &str) -> Option<&'static str> {
    if name.starts_with("AES-") {
        Some("AES")
    } else if name.starts_with("SM4-") {
        Some("SM4")
    } else if name == "ChaCha20-Poly1305" {
        Some("ChaCha20")
    } else if name == "3DES-EDE-CBC" {
        Some("3DES")
    } else {
        None
    }
}

/// Map hash names to CycloneDX 1.7 `algorithmFamiliesEnum`.
fn cbom17_hash_algorithm_family(hash_name: &str) -> Option<&'static str> {
    match hash_name {
        "SHA-256" | "SHA-384" | "SHA-512" => Some("SHA-2"),
        "SM3" => Some("SM3"),
        "SHA-1" => Some("SHA-1"),
        _ => None,
    }
}

/// Map X.509 signature / public-key algorithm names to CycloneDX 1.7 `algorithmFamiliesEnum`.
/// Generic RSA SPKI keys without a specified padding scheme map to `None` (no bare `"RSA"` in enum).
fn cbom17_sig_or_pubkey_algorithm_family(alg_name: &str) -> Option<&'static str> {
    if alg_name.starts_with("ML-DSA-") {
        Some("ML-DSA")
    } else if alg_name.starts_with("SLH-DSA-") {
        Some("SLH-DSA")
    } else if alg_name.starts_with("id-MLDSA")
        || alg_name.starts_with("MLDSA")
        || alg_name.starts_with("Composite-ML-DSA")
    {
        Some("Composite-ML-DSA")
    } else if alg_name == "SM2" || alg_name == "SM2-SM3" || alg_name == "ECDSA-SM2" {
        Some("SM2")
    } else if alg_name.starts_with("ECDSA") {
        Some("ECDSA")
    } else if alg_name == "Ed25519" || alg_name == "Ed448" {
        Some("EdDSA")
    } else if alg_name.starts_with("RSA-SHA") || alg_name.starts_with("RSA-MD") {
        Some("RSASSA-PKCS1")
    } else if alg_name == "RSASSA-PSS" {
        Some("RSASSA-PSS")
    } else {
        None
    }
}

fn register_named_group_algorithm(
    group_id: u16,
    spec: CbomSpecVersion,
    algs: &mut BTreeMap<String, CbomComponent>,
) -> String {
    if let Some(info) = lookup_named_group(group_id) {
        let bom_ref = format!("alg:{}:{}", info.cbom_primitive, sanitize_ref(info.name));
        algs.entry(bom_ref.clone()).or_insert_with(|| {
            let funcs = match info.kind {
                NamedGroupKind::HybridPqc | NamedGroupKind::PurePqc | NamedGroupKind::DraftPqc => {
                    vec!["encapsulate".to_string(), "decapsulate".to_string()]
                }
                NamedGroupKind::Classical | NamedGroupKind::Unknown => {
                    vec!["keygen".to_string(), "keyderive".to_string()]
                }
            };
            let (algorithm_family, curve, elliptic_curve) = match spec {
                CbomSpecVersion::V1_6 => (None, info.curve.map(str::to_string), None),
                CbomSpecVersion::V1_7 => (
                    cbom17_kex_algorithm_family(info.kind, info.name).map(str::to_string),
                    None,
                    info.curve
                        .and_then(cbom17_elliptic_curve)
                        .map(str::to_string),
                ),
            };
            CbomComponent {
                component_type: "cryptographic-asset".to_string(),
                bom_ref: bom_ref.clone(),
                name: info.name.to_string(),
                version: None,
                crypto_properties: CryptoProperties {
                    asset_type: "algorithm".to_string(),
                    algorithm_properties: Some(AlgorithmProperties {
                        primitive: info.cbom_primitive.to_string(),
                        algorithm_family,
                        parameter_set_identifier: info.parameter_set_identifier.map(str::to_string),
                        curve,
                        elliptic_curve,
                        mode: None,
                        crypto_functions: Some(funcs),
                        classical_security_level: None,
                        nist_quantum_security_level: Some(info.nist_quantum_level),
                    }),
                    certificate_properties: None,
                    related_crypto_material_properties: None,
                    protocol_properties: None,
                    oid: info.oid.map(str::to_string),
                },
                properties: Vec::new(),
            }
        });
        bom_ref
    } else {
        let name = named_group_display(group_id);
        let bom_ref = format!("alg:key-agree:{}", sanitize_ref(&name));
        algs.entry(bom_ref.clone())
            .or_insert_with(|| CbomComponent {
                component_type: "cryptographic-asset".to_string(),
                bom_ref: bom_ref.clone(),
                name,
                version: None,
                crypto_properties: CryptoProperties {
                    asset_type: "algorithm".to_string(),
                    algorithm_properties: Some(AlgorithmProperties {
                        primitive: "key-agree".to_string(),
                        algorithm_family: None,
                        parameter_set_identifier: None,
                        curve: None,
                        elliptic_curve: None,
                        mode: None,
                        crypto_functions: Some(vec!["keyderive".to_string()]),
                        classical_security_level: None,
                        nist_quantum_security_level: Some(0),
                    }),
                    certificate_properties: None,
                    related_crypto_material_properties: None,
                    protocol_properties: None,
                    oid: None,
                },
                properties: Vec::new(),
            });
        bom_ref
    }
}

fn register_aead_algorithm(
    name: &str,
    mode: Option<&str>,
    bits: u16,
    quantum_level: u8,
    spec: CbomSpecVersion,
    algs: &mut BTreeMap<String, CbomComponent>,
) -> String {
    let (primitive, ref_prefix) = if mode == Some("cbc") {
        ("block-cipher", "alg:cipher")
    } else {
        ("ae", "alg:aead")
    };
    // Canonicalize the symmetric cipher primitive's own NIST quantum security level so
    // deduplicated CBC algorithm components (e.g. AES-128-CBC / AES-256-CBC shared across
    // SHA-1 and SHA-256/384 cipher suites) never depend on observation ordering.
    // The weak SHA-1 MAC is represented separately by its `alg:hash:sha-1` component (level 0).
    let canonical_quantum_level = match name {
        "AES-128-CBC" | "AES-128-GCM" | "AES-128-CCM" | "AES-128-CCM-8" | "SM4-GCM" | "SM4-CCM" => {
            1
        }
        "AES-256-CBC" | "AES-256-GCM" | "ChaCha20-Poly1305" => 5,
        "3DES-EDE-CBC" => 0,
        _ => quantum_level,
    };
    let algorithm_family = match spec {
        CbomSpecVersion::V1_6 => None,
        CbomSpecVersion::V1_7 => cbom17_cipher_algorithm_family(name).map(str::to_string),
    };
    let bom_ref = format!("{ref_prefix}:{}", sanitize_ref(name));
    algs.entry(bom_ref.clone())
        .or_insert_with(|| CbomComponent {
            component_type: "cryptographic-asset".to_string(),
            bom_ref: bom_ref.clone(),
            name: name.to_string(),
            version: None,
            crypto_properties: CryptoProperties {
                asset_type: "algorithm".to_string(),
                algorithm_properties: Some(AlgorithmProperties {
                    primitive: primitive.to_string(),
                    algorithm_family,
                    parameter_set_identifier: Some(bits.to_string()),
                    curve: None,
                    elliptic_curve: None,
                    mode: mode.map(str::to_string),
                    crypto_functions: Some(vec!["encrypt".to_string(), "decrypt".to_string()]),
                    classical_security_level: Some(bits as u32),
                    nist_quantum_security_level: Some(canonical_quantum_level),
                }),
                certificate_properties: None,
                related_crypto_material_properties: None,
                protocol_properties: None,
                oid: None,
            },
            properties: Vec::new(),
        });
    bom_ref
}

fn register_hash_algorithm(
    hash_name: &str,
    spec: CbomSpecVersion,
    algs: &mut BTreeMap<String, CbomComponent>,
) -> String {
    let bom_ref = format!("alg:hash:{}", sanitize_ref(hash_name));
    // NIST PQC Security Category mapping for collision resistance:
    // SHA-256 -> Level 2, SHA-384 -> Level 4, SHA-512 -> Level 5, SHA-1 -> Level 0.
    let (param_set, q_level, oid) = match hash_name {
        "SHA-256" => (Some("256"), 2u8, Some("2.16.840.1.101.3.4.2.1")),
        "SHA-384" => (Some("384"), 4u8, Some("2.16.840.1.101.3.4.2.2")),
        "SHA-512" => (Some("512"), 5u8, Some("2.16.840.1.101.3.4.2.3")),
        "SM3" => (Some("256"), 2u8, Some("1.2.156.10197.1.401")),
        "SHA-1" => (Some("160"), 0u8, Some("1.3.14.3.2.26")),
        _ => (None, 0u8, None),
    };
    let algorithm_family = match spec {
        CbomSpecVersion::V1_6 => None,
        CbomSpecVersion::V1_7 => cbom17_hash_algorithm_family(hash_name).map(str::to_string),
    };
    algs.entry(bom_ref.clone())
        .or_insert_with(|| CbomComponent {
            component_type: "cryptographic-asset".to_string(),
            bom_ref: bom_ref.clone(),
            name: hash_name.to_string(),
            version: None,
            crypto_properties: CryptoProperties {
                asset_type: "algorithm".to_string(),
                algorithm_properties: Some(AlgorithmProperties {
                    primitive: "hash".to_string(),
                    algorithm_family,
                    parameter_set_identifier: param_set.map(str::to_string),
                    curve: None,
                    elliptic_curve: None,
                    mode: None,
                    crypto_functions: Some(vec!["digest".to_string()]),
                    classical_security_level: None,
                    nist_quantum_security_level: Some(q_level),
                }),
                certificate_properties: None,
                related_crypto_material_properties: None,
                protocol_properties: None,
                oid: oid.map(str::to_string),
            },
            properties: Vec::new(),
        });
    bom_ref
}

fn ec_curve_for_cert_pubkey(cert: &ParsedCertificate) -> Option<&'static str> {
    match cert.pubkey_alg_name.as_str() {
        "ECDSA-P-256" => Some("secp256r1"),
        "ECDSA-P-384" => Some("secp384r1"),
        "ECDSA-P-521" => Some("secp521r1"),
        "ECDSA-brainpoolP256r1" => Some("brainpoolP256r1"),
        "ECDSA-brainpoolP384r1" => Some("brainpoolP384r1"),
        "Ed25519" => Some("Ed25519"),
        "Ed448" => Some("Ed448"),
        "SM2" | "ECDSA-SM2" => Some("SM2"),
        _ if cert.pubkey_oid == "1.2.156.10197.1.301" => Some("SM2"),
        _ if cert.pubkey_oid == "1.2.840.10045.2.1" => match cert.pubkey_bits {
            Some(256) => Some("secp256r1"),
            Some(384) => Some("secp384r1"),
            Some(521) => Some("secp521r1"),
            _ => None,
        },
        _ => None,
    }
}

fn register_certificate_component(
    cert: &ParsedCertificate,
    sc081: Option<&crate::x509::Sc081Assessment>,
    spec: CbomSpecVersion,
    algs: &mut BTreeMap<String, CbomComponent>,
    materials: &mut BTreeMap<String, CbomComponent>,
    certs: &mut BTreeMap<String, CbomComponent>,
) -> (String, String, String, String) {
    // Register signature algorithm component
    let sig_ref = format!("alg:signature:{}", sanitize_ref(&cert.sig_alg_name));
    let sig_meta = lookup_algorithm_oid(&cert.sig_alg_oid);
    let sig_family = match spec {
        CbomSpecVersion::V1_6 => None,
        CbomSpecVersion::V1_7 => {
            if sig_meta.is_some_and(|m| m.is_composite) {
                Some("Composite-ML-DSA".to_string())
            } else {
                cbom17_sig_or_pubkey_algorithm_family(&cert.sig_alg_name).map(str::to_string)
            }
        }
    };
    algs.entry(sig_ref.clone())
        .or_insert_with(|| CbomComponent {
            component_type: "cryptographic-asset".to_string(),
            bom_ref: sig_ref.clone(),
            name: cert.sig_alg_name.clone(),
            version: None,
            crypto_properties: CryptoProperties {
                asset_type: "algorithm".to_string(),
                algorithm_properties: Some(AlgorithmProperties {
                    primitive: "signature".to_string(),
                    algorithm_family: sig_family,
                    parameter_set_identifier: sig_meta
                        .and_then(|m| m.parameter_set)
                        .map(str::to_string),
                    curve: None,
                    elliptic_curve: None,
                    mode: None,
                    crypto_functions: Some(vec!["sign".to_string(), "verify".to_string()]),
                    classical_security_level: None,
                    nist_quantum_security_level: Some(cert.sig_alg_quantum_level),
                }),
                certificate_properties: None,
                related_crypto_material_properties: None,
                protocol_properties: None,
                oid: Some(cert.sig_alg_oid.clone()),
            },
            properties: Vec::new(),
        });

    // Register subject public key algorithm component (primitive = "signature" per CycloneDX enum)
    let pk_alg_ref = format!("alg:pubkey:{}", sanitize_ref(&cert.pubkey_alg_name));
    let pk_meta = lookup_algorithm_oid(&cert.pubkey_oid);
    let pk_param = cert
        .pubkey_bits
        .map(|b| b.to_string())
        .or_else(|| pk_meta.and_then(|m| m.parameter_set).map(str::to_string));
    let raw_pk_curve = ec_curve_for_cert_pubkey(cert);
    let (pk_family, pk_curve, pk_elliptic_curve) = match spec {
        CbomSpecVersion::V1_6 => (None, raw_pk_curve.map(str::to_string), None),
        CbomSpecVersion::V1_7 => {
            if pk_meta.is_some_and(|m| m.is_composite) {
                (Some("Composite-ML-DSA".to_string()), None, None)
            } else {
                (
                    cbom17_sig_or_pubkey_algorithm_family(&cert.pubkey_alg_name)
                        .map(str::to_string),
                    None,
                    raw_pk_curve
                        .and_then(cbom17_elliptic_curve)
                        .map(str::to_string),
                )
            }
        }
    };

    algs.entry(pk_alg_ref.clone())
        .or_insert_with(|| CbomComponent {
            component_type: "cryptographic-asset".to_string(),
            bom_ref: pk_alg_ref.clone(),
            name: cert.pubkey_alg_name.clone(),
            version: None,
            crypto_properties: CryptoProperties {
                asset_type: "algorithm".to_string(),
                algorithm_properties: Some(AlgorithmProperties {
                    primitive: "signature".to_string(),
                    algorithm_family: pk_family,
                    parameter_set_identifier: pk_param,
                    curve: pk_curve,
                    elliptic_curve: pk_elliptic_curve,
                    mode: None,
                    crypto_functions: Some(vec!["keygen".to_string(), "verify".to_string()]),
                    classical_security_level: None,
                    nist_quantum_security_level: Some(cert.pubkey_quantum_level),
                }),
                certificate_properties: None,
                related_crypto_material_properties: None,
                protocol_properties: None,
                oid: Some(cert.pubkey_oid.clone()),
            },
            properties: Vec::new(),
        });

    // Register `related-crypto-material` public-key component
    let pk_mat_ref = format!("key:spki:sha256:{}", cert.sha256_fingerprint);
    let (rcm_algorithm_ref, rcm_related_assets) = match spec {
        CbomSpecVersion::V1_6 => (Some(pk_alg_ref.clone()), None),
        CbomSpecVersion::V1_7 => (
            None,
            Some(vec![RelatedCryptographicAsset {
                asset_type: "algorithm".to_string(),
                asset_ref: pk_alg_ref.clone(),
            }]),
        ),
    };
    materials
        .entry(pk_mat_ref.clone())
        .or_insert_with(|| CbomComponent {
            component_type: "cryptographic-asset".to_string(),
            bom_ref: pk_mat_ref.clone(),
            name: format!("{} public key", cert.pubkey_alg_name),
            version: None,
            crypto_properties: CryptoProperties {
                asset_type: "related-crypto-material".to_string(),
                algorithm_properties: None,
                certificate_properties: None,
                related_crypto_material_properties: Some(RelatedCryptoMaterialProperties {
                    material_type: "public-key".to_string(),
                    state: Some("active".to_string()),
                    algorithm_ref: rcm_algorithm_ref,
                    size: cert.pubkey_bits,
                    format: Some("SPKI".to_string()),
                    related_cryptographic_assets: rcm_related_assets,
                }),
                protocol_properties: None,
                oid: None,
            },
            properties: Vec::new(),
        });

    // Register deduplicated X.509 certificate component
    let cert_ref = format!("cert:sha256:{}", cert.sha256_fingerprint);
    certs.entry(cert_ref.clone()).or_insert_with(|| {
        let mut props = vec![CbomProperty {
            name: "tls-xray:sha256_fingerprint".to_string(),
            value: cert.sha256_fingerprint.clone(),
        }];
        if let Some(sc) = sc081 {
            props.push(CbomProperty {
                name: "tls-xray:sc081_status".to_string(),
                value: sc.status.as_label().to_string(),
            });
            props.push(CbomProperty {
                name: "tls-xray:sc081_trust_scope".to_string(),
                value: sc.trust_scope.as_label().to_string(),
            });
            props.push(CbomProperty {
                name: "tls-xray:sc081_100d_countdown_days".to_string(),
                value: sc.days_until_100d_milestone.to_string(),
            });
            if let Some(days) = sc.validity_days_ceil {
                props.push(CbomProperty {
                    name: "tls-xray:sc081_validity_days".to_string(),
                    value: days.to_string(),
                });
            }
        }

        let cert_name = cert
            .subject_cn
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .or_else(|| {
                cert.san_dns
                    .iter()
                    .map(String::as_str)
                    .find(|s| !s.trim().is_empty())
            })
            .or_else(|| {
                let dn = cert.subject_dn.as_str();
                (!dn.trim().is_empty()).then_some(dn)
            })
            .map(str::to_string)
            .unwrap_or_else(|| {
                let fp = cert
                    .sha256_fingerprint
                    .get(..12)
                    .unwrap_or(&cert.sha256_fingerprint);
                format!("cert:{fp}")
            });

        let (
            signature_algorithm_ref,
            subject_public_key_ref,
            certificate_extension,
            certificate_file_extension,
            related_cryptographic_assets,
        ) = match spec {
            CbomSpecVersion::V1_6 => (
                Some(sig_ref.clone()),
                Some(pk_mat_ref.clone()),
                Some("der".to_string()),
                None,
                None,
            ),
            CbomSpecVersion::V1_7 => (
                None,
                None,
                None,
                Some("der".to_string()),
                Some(vec![
                    RelatedCryptographicAsset {
                        asset_type: "algorithm".to_string(),
                        asset_ref: sig_ref.clone(),
                    },
                    RelatedCryptographicAsset {
                        asset_type: "publicKey".to_string(),
                        asset_ref: pk_mat_ref.clone(),
                    },
                ]),
            ),
        };

        CbomComponent {
            component_type: "cryptographic-asset".to_string(),
            bom_ref: cert_ref.clone(),
            name: cert_name,
            version: None,
            crypto_properties: CryptoProperties {
                asset_type: "certificate".to_string(),
                algorithm_properties: None,
                certificate_properties: Some(CertificateProperties {
                    subject_name: Some(cert.subject_dn.clone()),
                    issuer_name: Some(cert.issuer_dn.clone()),
                    not_valid_before: Some(
                        cert.not_before.to_rfc3339_opts(SecondsFormat::Secs, true),
                    ),
                    not_valid_after: Some(
                        cert.not_after.to_rfc3339_opts(SecondsFormat::Secs, true),
                    ),
                    signature_algorithm_ref,
                    subject_public_key_ref,
                    certificate_format: Some("X.509".to_string()),
                    certificate_extension,
                    certificate_file_extension,
                    related_cryptographic_assets,
                }),
                related_crypto_material_properties: None,
                protocol_properties: None,
                oid: None,
            },
            properties: props,
        }
    });

    (cert_ref, sig_ref, pk_mat_ref, pk_alg_ref)
}

fn sanitize_ref(s: &str) -> String {
    s.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.' {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect()
}
