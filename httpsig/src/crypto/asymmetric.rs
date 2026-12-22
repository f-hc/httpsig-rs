#[cfg(feature = "haetae-signature")]
use super::HaetaeSigningMode;
#[cfg(feature = "mldsa-signature")]
use super::MlDsaSigningMode;
use super::{AlgorithmName, KeyIdFormat, key_id_from_bytes};
use crate::{
    error::{HttpSigError, HttpSigResult},
    trace::debug,
};
use pkcs8::{
    AlgorithmIdentifierRef, Document, LineEnding, PrivateKeyInfo, SubjectPublicKeyInfoRef,
    der::{Decode, Encode, asn1::BitStringRef},
};

#[cfg(feature = "mldsa-signature")]
use ml_dsa::{
    EncodedVerifyingKey as MlDsaEncodedVerifyingKey, Keypair as MlDsaKeypair, MlDsa44, MlDsa65,
    MlDsa87, MlDsaParams, Seed as MlDsaSeed, Signature as MlDsaSignature,
    SigningKey as MlDsaSigningKey, Verifier as MlDsaVerifier, VerifyingKey as MlDsaVerifyingKey,
    pkcs8::{
        DecodePrivateKey as MlDsaDecodePrivateKey, EncodePrivateKey as MlDsaEncodePrivateKey,
        EncodePublicKey as MlDsaEncodePublicKey,
    },
};

#[allow(non_upper_case_globals, dead_code)]
/// Algorithm OIDs
mod algorithm_oids {
    /// OID for `id-Ed25519`, if you're curious
    pub const Ed25519: &str = "1.3.101.112";
    #[cfg(feature = "mldsa-signature")]
    /// OID for `id-ml-dsa-44`
    pub const MlDsa44: &str = "2.16.840.1.101.3.4.3.17";
    #[cfg(feature = "mldsa-signature")]
    /// OID for `id-ml-dsa-65`
    pub const MlDsa65: &str = "2.16.840.1.101.3.4.3.18";
    #[cfg(feature = "mldsa-signature")]
    /// OID for `id-ml-dsa-87`
    pub const MlDsa87: &str = "2.16.840.1.101.3.4.3.19";
    #[cfg(feature = "haetae-signature")]
    /// `BouncyCastle` OID for HAETAE mode 2
    pub const Haetae2: &str = "1.3.6.1.4.1.22554.2.18.1";
    #[cfg(feature = "haetae-signature")]
    /// `BouncyCastle` OID for HAETAE mode 3
    pub const Haetae3: &str = "1.3.6.1.4.1.22554.2.18.2";
    #[cfg(feature = "haetae-signature")]
    /// `BouncyCastle` OID for HAETAE mode 5
    pub const Haetae5: &str = "1.3.6.1.4.1.22554.2.18.3";
}
#[allow(non_upper_case_globals, dead_code)]
/// Params OIDs
mod params_oids {
    // OID for the NIST P-256 elliptic curve.
    pub const Secp256r1: &str = "1.2.840.10045.3.1.7";
    // OID for the NIST P-384 elliptic curve.
    pub const Secp384r1: &str = "1.3.132.0.34";
}

fn encode_pkcs8_der(
    algorithm: AlgorithmIdentifierRef<'_>,
    private_key: &[u8],
) -> HttpSigResult<Vec<u8>> {
    PrivateKeyInfo::new(algorithm, private_key)
        .to_der()
        .map_err(|e| HttpSigError::EncodePrivateKeyError(e.to_string()))
}

fn encode_spki_der(
    algorithm: AlgorithmIdentifierRef<'_>,
    subject_public_key: &[u8],
) -> HttpSigResult<Vec<u8>> {
    let subject_public_key = BitStringRef::from_bytes(subject_public_key)
        .map_err(|e| HttpSigError::EncodePublicKeyError(e.to_string()))?;
    SubjectPublicKeyInfoRef {
        algorithm,
        subject_public_key,
    }
    .to_der()
    .map_err(|e| HttpSigError::EncodePublicKeyError(e.to_string()))
}

#[cfg(feature = "haetae-signature")]
fn encode_haetae_pkcs8_der(oid: &str, raw_secret_key: &[u8]) -> HttpSigResult<Vec<u8>> {
    let inner = OctetStringRef::new(raw_secret_key)
        .map_err(|e| HttpSigError::EncodePrivateKeyError(e.to_string()))?
        .to_der()
        .map_err(|e| HttpSigError::EncodePrivateKeyError(e.to_string()))?;
    let algorithm = AlgorithmIdentifierRef {
        oid: ObjectIdentifier::new_unwrap(oid),
        parameters: None,
    };
    encode_pkcs8_der(algorithm, &inner)
}

#[cfg(feature = "haetae-signature")]
fn encode_haetae_spki_der(oid: &str, raw_public_key: &[u8]) -> HttpSigResult<Vec<u8>> {
    let inner = OctetStringRef::new(raw_public_key)
        .map_err(|e| HttpSigError::EncodePublicKeyError(e.to_string()))?
        .to_der()
        .map_err(|e| HttpSigError::EncodePublicKeyError(e.to_string()))?;
    let algorithm = AlgorithmIdentifierRef {
        oid: ObjectIdentifier::new_unwrap(oid),
        parameters: None,
    };
    encode_spki_der(algorithm, &inner)
}

#[cfg(feature = "mldsa-signature")]
/// Derive an ML-DSA signing key from its 32-byte FIPS 204 seed.
fn mldsa_signing_key_from_bytes<P: MlDsaParams>(bytes: &[u8]) -> HttpSigResult<MlDsaSigningKey<P>> {
    let seed = MlDsaSeed::try_from(bytes).map_err(|_| {
        HttpSigError::ParsePrivateKeyError(format!(
            "ML-DSA private key must be exactly 32 bytes (the FIPS 204 seed), got {} bytes",
            bytes.len()
        ))
    })?;
    Ok(MlDsaSigningKey::from_seed(&seed))
}

#[cfg(feature = "mldsa-signature")]
/// Decode an ML-DSA public key from its raw `pkEncode` representation.
fn mldsa_verifying_key_from_bytes<P: MlDsaParams>(
    alg: &str,
    bytes: &[u8],
) -> HttpSigResult<MlDsaVerifyingKey<P>> {
    let encoded = MlDsaEncodedVerifyingKey::<P>::try_from(bytes).map_err(|_| {
        HttpSigError::ParsePublicKeyError(format!(
            "Invalid {alg} public key length: expected the raw pkEncode value, got {} bytes",
            bytes.len()
        ))
    })?;
    Ok(MlDsaVerifyingKey::decode(&encoded))
}

#[cfg(feature = "mldsa-signature")]
/// Sign bytes with ML-DSA using the requested FIPS 204 variant and an empty context.
fn mldsa_sign<P: MlDsaParams>(
    key: &MlDsaSigningKey<P>,
    mode: MlDsaSigningMode,
    data: &[u8],
) -> HttpSigResult<Vec<u8>> {
    let signature = match mode {
        MlDsaSigningMode::Deterministic => key.expanded_key().sign_deterministic(data, &[]),
        MlDsaSigningMode::Randomized => {
            key.expanded_key()
                .sign_randomized(data, &[], &mut rand::rng())
        }
    }
    .map_err(|e| HttpSigError::SignError(e.to_string()))?;
    Ok(signature.encode().to_vec())
}

#[cfg(feature = "mldsa-signature")]
/// Verify an ML-DSA signature with an empty context.
fn mldsa_verify<P: MlDsaParams>(
    key: &MlDsaVerifyingKey<P>,
    data: &[u8],
    signature: &[u8],
) -> HttpSigResult<()> {
    let signature = MlDsaSignature::<P>::try_from(signature)
        .map_err(|e| HttpSigError::ParseSignatureError(e.to_string()))?;
    key.verify(data, &signature)
        .map_err(|e| HttpSigError::InvalidSignature(e.to_string()))
}

#[cfg(feature = "haetae-signature")]
macro_rules! define_haetae_mode {
    ($name:ident, $mode:ident, $label:literal) => {
        mod $name {
            use super::{HaetaeSigningMode, HttpSigError, HttpSigResult};

            pub type SigningKey = kpqc_haetae::$mode::SigningKey;
            pub type VerifyingKey = kpqc_haetae::$mode::VerifyingKey;

            /// Parse the raw `as_bytes()` secret key encoding.
            pub fn secret_from_raw_bytes(bytes: &[u8]) -> HttpSigResult<SigningKey> {
                let raw = <[u8; kpqc_haetae::$mode::SECRET_KEY_BYTES]>::try_from(bytes).map_err(
                    |_| {
                        HttpSigError::ParsePrivateKeyError(format!(
                            "{} raw private key must be {} bytes, got {} bytes",
                            $label,
                            kpqc_haetae::$mode::SECRET_KEY_BYTES,
                            bytes.len()
                        ))
                    },
                )?;
                Ok(SigningKey::from_bytes(raw))
            }

            /// Accept the 32-byte seed or the raw `as_bytes()` secret key.
            pub fn secret_from_bytes(bytes: &[u8]) -> HttpSigResult<SigningKey> {
                if let Ok(seed) = <&[u8; kpqc_haetae::params::SEEDBYTES]>::try_from(bytes) {
                    return Ok(SigningKey::from_seed(seed).0);
                }
                secret_from_raw_bytes(bytes).map_err(|_| {
                    HttpSigError::ParsePrivateKeyError(format!(
                        "{} private key must be a 32-byte seed or {} raw bytes, got {} bytes",
                        $label,
                        kpqc_haetae::$mode::SECRET_KEY_BYTES,
                        bytes.len()
                    ))
                })
            }

            pub fn public_from_bytes(bytes: &[u8]) -> HttpSigResult<VerifyingKey> {
                let raw = <[u8; kpqc_haetae::$mode::PUBLIC_KEY_BYTES]>::try_from(bytes).map_err(
                    |_| {
                        HttpSigError::ParsePublicKeyError(format!(
                            "{} public key must be {} bytes, got {} bytes",
                            $label,
                            kpqc_haetae::$mode::PUBLIC_KEY_BYTES,
                            bytes.len()
                        ))
                    },
                )?;
                Ok(VerifyingKey::from_bytes(raw))
            }

            pub fn sign(
                key: &SigningKey,
                mode: HaetaeSigningMode,
                data: &[u8],
            ) -> HttpSigResult<Vec<u8>> {
                let signature = match mode {
                    HaetaeSigningMode::Randomized => key.sign(data, b""),
                    HaetaeSigningMode::Deterministic => {
                        key.sign_with_rnd(data, b"", &[0u8; kpqc_haetae::params::SEEDBYTES])
                    }
                }
                .map_err(|e| HttpSigError::SignError(e.to_string()))?;
                Ok(signature.as_bytes().to_vec())
            }

            pub fn verify(key: &VerifyingKey, data: &[u8], signature: &[u8]) -> HttpSigResult<()> {
                let raw = <[u8; kpqc_haetae::$mode::SIGNATURE_BYTES]>::try_from(signature)
                    .map_err(|_| {
                        HttpSigError::ParseSignatureError(format!(
                            "{} signature must be {} bytes, got {} bytes",
                            $label,
                            kpqc_haetae::$mode::SIGNATURE_BYTES,
                            signature.len()
                        ))
                    })?;
                key.verify(data, b"", &kpqc_haetae::$mode::Signature::from_bytes(raw))
                    .map_err(|e| HttpSigError::InvalidSignature(e.to_string()))
            }

            /// `kpqc_haetae` signing keys are not `Clone`; copy the raw encoding.
            pub const fn clone(key: &SigningKey) -> SigningKey {
                SigningKey::from_bytes(*key.as_bytes())
            }
        }
    };
}

#[cfg(feature = "haetae-signature")]
define_haetae_mode!(haetae2, mode2, "HAETAE-2");
#[cfg(feature = "haetae-signature")]
define_haetae_mode!(haetae3, mode3, "HAETAE-3");
#[cfg(feature = "haetae-signature")]
define_haetae_mode!(haetae5, mode5, "HAETAE-5");

/* -------------------------------- */
#[derive(Debug)]
/// Secret key for http signature
/// Name conventions follow [Section-6.2.2, RFC9421](https://datatracker.ietf.org/doc/html/rfc9421#section-6.2.2)
pub enum SecretKey {
    #[cfg(feature = "mldsa-signature")]
    /// ml-dsa-44
    MlDsa44 {
        key: MlDsaSigningKey<MlDsa44>,
        mode: MlDsaSigningMode,
    },
    #[cfg(feature = "mldsa-signature")]
    /// ml-dsa-65
    MlDsa65 {
        key: MlDsaSigningKey<MlDsa65>,
        mode: MlDsaSigningMode,
    },
    #[cfg(feature = "mldsa-signature")]
    /// ml-dsa-87
    MlDsa87 {
        key: MlDsaSigningKey<MlDsa87>,
        mode: MlDsaSigningMode,
    },
    #[cfg(feature = "haetae-signature")]
    /// haetae-2
    Haetae2 {
        key: haetae2::SigningKey,
        mode: HaetaeSigningMode,
    },
    #[cfg(feature = "haetae-signature")]
    /// haetae-3
    Haetae3 {
        key: haetae3::SigningKey,
        mode: HaetaeSigningMode,
    },
    #[cfg(feature = "haetae-signature")]
    /// haetae-5
    Haetae5 {
        key: haetae5::SigningKey,
        mode: HaetaeSigningMode,
    },
}

impl Clone for SecretKey {
    fn clone(&self) -> Self {
        match self {
            #[cfg(feature = "mldsa-signature")]
            Self::MlDsa44 { key, mode } => Self::MlDsa44 {
                key: key.clone(),
                mode: *mode,
            },
            #[cfg(feature = "mldsa-signature")]
            Self::MlDsa65 { key, mode } => Self::MlDsa65 {
                key: key.clone(),
                mode: *mode,
            },
            #[cfg(feature = "mldsa-signature")]
            Self::MlDsa87 { key, mode } => Self::MlDsa87 {
                key: key.clone(),
                mode: *mode,
            },
            #[cfg(feature = "haetae-signature")]
            Self::Haetae2 { key, mode } => Self::Haetae2 {
                key: haetae2::clone(key),
                mode: *mode,
            },
            #[cfg(feature = "haetae-signature")]
            Self::Haetae3 { key, mode } => Self::Haetae3 {
                key: haetae3::clone(key),
                mode: *mode,
            },
            #[cfg(feature = "haetae-signature")]
            Self::Haetae5 { key, mode } => Self::Haetae5 {
                key: haetae5::clone(key),
                mode: *mode,
            },
        }
    }
}

impl SecretKey {
    /// from plain bytes
    pub fn from_bytes(alg: &AlgorithmName, bytes: &[u8]) -> HttpSigResult<Self> {
        match alg {
            #[cfg(feature = "mldsa-signature")]
            AlgorithmName::MlDsa44 => {
                debug!("Read ML-DSA-44 private key");
                Ok(Self::MlDsa44 {
                    key: mldsa_signing_key_from_bytes::<MlDsa44>(bytes)?,
                    mode: MlDsaSigningMode::default(),
                })
            }
            #[cfg(feature = "mldsa-signature")]
            AlgorithmName::MlDsa65 => {
                debug!("Read ML-DSA-65 private key");
                Ok(Self::MlDsa65 {
                    key: mldsa_signing_key_from_bytes::<MlDsa65>(bytes)?,
                    mode: MlDsaSigningMode::default(),
                })
            }
            #[cfg(feature = "mldsa-signature")]
            AlgorithmName::MlDsa87 => {
                debug!("Read ML-DSA-87 private key");
                Ok(Self::MlDsa87 {
                    key: mldsa_signing_key_from_bytes::<MlDsa87>(bytes)?,
                    mode: MlDsaSigningMode::default(),
                })
            }
            #[cfg(feature = "haetae-signature")]
            AlgorithmName::Haetae2 => {
                debug!("Read HAETAE-2 private key");
                Ok(Self::Haetae2 {
                    key: haetae2::secret_from_bytes(bytes)?,
                    mode: HaetaeSigningMode::default(),
                })
            }
            #[cfg(feature = "haetae-signature")]
            AlgorithmName::Haetae3 => {
                debug!("Read HAETAE-3 private key");
                Ok(Self::Haetae3 {
                    key: haetae3::secret_from_bytes(bytes)?,
                    mode: HaetaeSigningMode::default(),
                })
            }
            #[cfg(feature = "haetae-signature")]
            AlgorithmName::Haetae5 => {
                debug!("Read HAETAE-5 private key");
                Ok(Self::Haetae5 {
                    key: haetae5::secret_from_bytes(bytes)?,
                    mode: HaetaeSigningMode::default(),
                })
            }
            _ => Err(HttpSigError::ParsePrivateKeyError(
                "Unsupported algorithm".to_string(),
            )),
        }
    }
    /// Parse DER-encoded private key bytes.
    ///
    /// Accepts unencrypted PKCS#8 `PrivateKeyInfo` documents for all supported
    /// asymmetric algorithms. The requested algorithm must match the key's
    /// algorithm and curve. HAETAE keys use the BouncyCastle-compatible OIDs
    /// `1.3.6.1.4.1.22554.2.18.1` (mode 2), `.2` (mode 3), and `.3` (mode 5)
    /// with no `AlgorithmIdentifier` parameters and a nested `OCTET STRING`
    /// layout: the PKCS#8 `privateKey` contains a DER `OCTET STRING` wrapping
    /// the raw `SigningKey::as_bytes()` secret key. Alternate HAETAE layouts are
    /// rejected.
    ///
    /// Encrypted PKCS#8 keys are not supported.
    pub fn from_der(alg: &AlgorithmName, der: &[u8]) -> HttpSigResult<Self> {
        let pki = PrivateKeyInfo::from_der(der)
            .map_err(|e| HttpSigError::ParsePrivateKeyError(e.to_string()))?;

        let sk_bytes = match pki.algorithm.oid.to_string().as_ref() {
            // ml-dsa
            #[cfg(feature = "mldsa-signature")]
            algorithm_oids::MlDsa44 => {
                if *alg != AlgorithmName::MlDsa44 {
                    return Err(HttpSigError::ParsePrivateKeyError(
                        "Algorithm mismatch".to_string(),
                    ));
                }
                if pki.algorithm.parameters.is_some() {
                    return Err(HttpSigError::ParsePrivateKeyError(
                        "ML-DSA AlgorithmIdentifier must not contain parameters".to_string(),
                    ));
                }
                return MlDsaSigningKey::<MlDsa44>::from_pkcs8_der(der)
                    .map(|key| Self::MlDsa44 {
                        key,
                        mode: MlDsaSigningMode::default(),
                    })
                    .map_err(|e| HttpSigError::ParsePrivateKeyError(e.to_string()));
            }
            #[cfg(feature = "mldsa-signature")]
            algorithm_oids::MlDsa65 => {
                if *alg != AlgorithmName::MlDsa65 {
                    return Err(HttpSigError::ParsePrivateKeyError(
                        "Algorithm mismatch".to_string(),
                    ));
                }
                if pki.algorithm.parameters.is_some() {
                    return Err(HttpSigError::ParsePrivateKeyError(
                        "ML-DSA AlgorithmIdentifier must not contain parameters".to_string(),
                    ));
                }
                return MlDsaSigningKey::<MlDsa65>::from_pkcs8_der(der)
                    .map(|key| Self::MlDsa65 {
                        key,
                        mode: MlDsaSigningMode::default(),
                    })
                    .map_err(|e| HttpSigError::ParsePrivateKeyError(e.to_string()));
            }
            #[cfg(feature = "mldsa-signature")]
            algorithm_oids::MlDsa87 => {
                if *alg != AlgorithmName::MlDsa87 {
                    return Err(HttpSigError::ParsePrivateKeyError(
                        "Algorithm mismatch".to_string(),
                    ));
                }
                if pki.algorithm.parameters.is_some() {
                    return Err(HttpSigError::ParsePrivateKeyError(
                        "ML-DSA AlgorithmIdentifier must not contain parameters".to_string(),
                    ));
                }
                return MlDsaSigningKey::<MlDsa87>::from_pkcs8_der(der)
                    .map(|key| Self::MlDsa87 {
                        key,
                        mode: MlDsaSigningMode::default(),
                    })
                    .map_err(|e| HttpSigError::ParsePrivateKeyError(e.to_string()));
            }
            // haetae
            #[cfg(feature = "haetae-signature")]
            algorithm_oids::Haetae2 => {
                if *alg != AlgorithmName::Haetae2 {
                    return Err(HttpSigError::ParsePrivateKeyError(
                        "Algorithm mismatch".to_string(),
                    ));
                }
                if pki.algorithm.parameters.is_some() {
                    return Err(HttpSigError::ParsePrivateKeyError(
                        "HAETAE AlgorithmIdentifier must not contain parameters".to_string(),
                    ));
                }
                let inner = OctetStringRef::from_der(pki.private_key).map_err(|e| {
                    HttpSigError::ParsePrivateKeyError(format!(
                        "Error decoding HAETAE private key: {e}"
                    ))
                })?;
                return Ok(Self::Haetae2 {
                    key: haetae2::secret_from_raw_bytes(inner.as_bytes())?,
                    mode: HaetaeSigningMode::default(),
                });
            }
            #[cfg(feature = "haetae-signature")]
            algorithm_oids::Haetae3 => {
                if *alg != AlgorithmName::Haetae3 {
                    return Err(HttpSigError::ParsePrivateKeyError(
                        "Algorithm mismatch".to_string(),
                    ));
                }
                if pki.algorithm.parameters.is_some() {
                    return Err(HttpSigError::ParsePrivateKeyError(
                        "HAETAE AlgorithmIdentifier must not contain parameters".to_string(),
                    ));
                }
                let inner = OctetStringRef::from_der(pki.private_key).map_err(|e| {
                    HttpSigError::ParsePrivateKeyError(format!(
                        "Error decoding HAETAE private key: {e}"
                    ))
                })?;
                return Ok(Self::Haetae3 {
                    key: haetae3::secret_from_raw_bytes(inner.as_bytes())?,
                    mode: HaetaeSigningMode::default(),
                });
            }
            #[cfg(feature = "haetae-signature")]
            algorithm_oids::Haetae5 => {
                if *alg != AlgorithmName::Haetae5 {
                    return Err(HttpSigError::ParsePrivateKeyError(
                        "Algorithm mismatch".to_string(),
                    ));
                }
                if pki.algorithm.parameters.is_some() {
                    return Err(HttpSigError::ParsePrivateKeyError(
                        "HAETAE AlgorithmIdentifier must not contain parameters".to_string(),
                    ));
                }
                let inner = OctetStringRef::from_der(pki.private_key).map_err(|e| {
                    HttpSigError::ParsePrivateKeyError(format!(
                        "Error decoding HAETAE private key: {e}"
                    ))
                })?;
                return Ok(Self::Haetae5 {
                    key: haetae5::secret_from_raw_bytes(inner.as_bytes())?,
                    mode: HaetaeSigningMode::default(),
                });
            }
            _ => {
                return Err(HttpSigError::ParsePrivateKeyError(
                    "Unsupported algorithm".to_string(),
                ));
            }
        };
        let sk = Self::from_bytes(alg, sk_bytes)?;
        Ok(sk)
    }

    /// Parse an unencrypted PKCS#8 `PRIVATE KEY` PEM string.
    ///
    /// The payload is decoded with [`SecretKey::from_der`]. Encrypted
    /// `ENCRYPTED PRIVATE KEY` PEM and non-PKCS#8 labels are rejected with
    /// `Invalid tag`.
    pub fn from_pem(alg: &AlgorithmName, pem: &str) -> HttpSigResult<Self> {
        let (tag, doc) = Document::from_pem(pem)
            .map_err(|e| HttpSigError::ParsePrivateKeyError(e.to_string()))?;
        if tag != "PRIVATE KEY" {
            return Err(HttpSigError::ParsePrivateKeyError(
                "Invalid tag".to_string(),
            ));
        }
        Self::from_der(alg, doc.as_bytes())
    }

    /// Encode the private key as an unencrypted PKCS#8 DER document.
    ///
    /// - Ed25519 keys use the RFC 8410 nested `OCTET STRING` seed encoding.
    /// - ML-DSA keys use the RFC 9881 seed-only PKCS#8 encoding.
    /// - HAETAE keys use the BouncyCastle-compatible OIDs
    ///   `1.3.6.1.4.1.22554.2.18.1` (mode 2), `.2` (mode 3), and `.3` (mode 5)
    ///   with no parameters and a nested DER `OCTET STRING` wrapping the raw
    ///   `SigningKey::as_bytes()` value.
    pub fn to_der(&self) -> HttpSigResult<Vec<u8>> {
        match self {
            #[cfg(feature = "mldsa-signature")]
            Self::MlDsa44 { key, .. } => MlDsaEncodePrivateKey::to_pkcs8_der(key)
                .map(|doc| doc.as_bytes().to_vec())
                .map_err(|e| HttpSigError::EncodePrivateKeyError(e.to_string())),
            #[cfg(feature = "mldsa-signature")]
            Self::MlDsa65 { key, .. } => MlDsaEncodePrivateKey::to_pkcs8_der(key)
                .map(|doc| doc.as_bytes().to_vec())
                .map_err(|e| HttpSigError::EncodePrivateKeyError(e.to_string())),
            #[cfg(feature = "mldsa-signature")]
            Self::MlDsa87 { key, .. } => MlDsaEncodePrivateKey::to_pkcs8_der(key)
                .map(|doc| doc.as_bytes().to_vec())
                .map_err(|e| HttpSigError::EncodePrivateKeyError(e.to_string())),
            #[cfg(feature = "haetae-signature")]
            Self::Haetae2 { key, .. } => {
                encode_haetae_pkcs8_der(algorithm_oids::Haetae2, key.as_bytes())
            }
            #[cfg(feature = "haetae-signature")]
            Self::Haetae3 { key, .. } => {
                encode_haetae_pkcs8_der(algorithm_oids::Haetae3, key.as_bytes())
            }
            #[cfg(feature = "haetae-signature")]
            Self::Haetae5 { key, .. } => {
                encode_haetae_pkcs8_der(algorithm_oids::Haetae5, key.as_bytes())
            }
        }
    }

    /// Encode the private key as an unencrypted PKCS#8 PEM string.
    ///
    /// Uses LF line endings and the `PRIVATE KEY` label. The payload is the
    /// same as [`SecretKey::to_der`].
    pub fn to_pem(&self) -> HttpSigResult<String> {
        let der = self.to_der()?;
        let doc = Document::from_der(&der)
            .map_err(|e| HttpSigError::EncodePrivateKeyError(e.to_string()))?;
        doc.to_pem("PRIVATE KEY", LineEnding::LF)
            .map_err(|e| HttpSigError::EncodePrivateKeyError(e.to_string()))
    }

    /// Get public key from secret key
    #[must_use]
    pub fn public_key(&self) -> PublicKey {
        match &self {
            #[cfg(feature = "mldsa-signature")]
            Self::MlDsa44 { key, .. } => PublicKey::MlDsa44(key.verifying_key()),
            #[cfg(feature = "mldsa-signature")]
            Self::MlDsa65 { key, .. } => PublicKey::MlDsa65(key.verifying_key()),
            #[cfg(feature = "mldsa-signature")]
            Self::MlDsa87 { key, .. } => PublicKey::MlDsa87(key.verifying_key()),
            #[cfg(feature = "haetae-signature")]
            Self::Haetae2 { key, .. } => PublicKey::Haetae2(key.verifying_key()),
            #[cfg(feature = "haetae-signature")]
            Self::Haetae3 { key, .. } => PublicKey::Haetae3(key.verifying_key()),
            #[cfg(feature = "haetae-signature")]
            Self::Haetae5 { key, .. } => PublicKey::Haetae5(key.verifying_key()),
        }
    }

    /// Set the signing mode used for ML-DSA keys.
    ///
    /// This has no effect on non-ML-DSA keys.
    #[cfg(feature = "mldsa-signature")]
    #[must_use]
    pub const fn with_mldsa_signing_mode(mut self, mode: MlDsaSigningMode) -> Self {
        match &mut self {
            Self::MlDsa44 { mode: current, .. }
            | Self::MlDsa65 { mode: current, .. }
            | Self::MlDsa87 { mode: current, .. } => *current = mode,
            _ => {}
        }
        self
    }

    /// Return the ML-DSA signing mode, or `None` for non-ML-DSA keys.
    #[cfg(feature = "mldsa-signature")]
    #[must_use]
    pub const fn mldsa_signing_mode(&self) -> Option<MlDsaSigningMode> {
        match self {
            Self::MlDsa44 { mode, .. }
            | Self::MlDsa65 { mode, .. }
            | Self::MlDsa87 { mode, .. } => Some(*mode),
            _ => None,
        }
    }

    /// Set the signing mode used for HAETAE keys.
    ///
    /// This has no effect on non-HAETAE keys.
    #[cfg(feature = "haetae-signature")]
    #[must_use]
    pub const fn with_haetae_signing_mode(mut self, mode: HaetaeSigningMode) -> Self {
        match &mut self {
            Self::Haetae2 { mode: current, .. }
            | Self::Haetae3 { mode: current, .. }
            | Self::Haetae5 { mode: current, .. } => *current = mode,
            _ => {}
        }
        self
    }

    /// Return the HAETAE signing mode, or `None` for non-HAETAE keys.
    ///
    /// Deterministic mode uses an all-zero 32-byte randomizer and is a crate
    /// convention for reproducible signatures, not a standardized upstream
    /// HAETAE mode.
    #[cfg(feature = "haetae-signature")]
    #[must_use]
    pub const fn haetae_signing_mode(&self) -> Option<HaetaeSigningMode> {
        match self {
            Self::Haetae2 { mode, .. }
            | Self::Haetae3 { mode, .. }
            | Self::Haetae5 { mode, .. } => Some(*mode),
            _ => None,
        }
    }
}

impl super::SigningKey for SecretKey {
    /// Sign data
    fn sign(&self, data: &[u8]) -> HttpSigResult<Vec<u8>> {
        match &self {
            #[cfg(feature = "mldsa-signature")]
            Self::MlDsa44 { key, mode } => {
                debug!("Sign MlDsa44 ({mode:?})");
                mldsa_sign(key, *mode, data)
            }
            #[cfg(feature = "mldsa-signature")]
            Self::MlDsa65 { key, mode } => {
                debug!("Sign MlDsa65 ({mode:?})");
                mldsa_sign(key, *mode, data)
            }
            #[cfg(feature = "mldsa-signature")]
            Self::MlDsa87 { key, mode } => {
                debug!("Sign MlDsa87 ({mode:?})");
                mldsa_sign(key, *mode, data)
            }
            #[cfg(feature = "haetae-signature")]
            Self::Haetae2 { key, mode } => {
                debug!("Sign Haetae2 ({mode:?})");
                haetae2::sign(key, *mode, data)
            }
            #[cfg(feature = "haetae-signature")]
            Self::Haetae3 { key, mode } => {
                debug!("Sign Haetae3 ({mode:?})");
                haetae3::sign(key, *mode, data)
            }
            #[cfg(feature = "haetae-signature")]
            Self::Haetae5 { key, mode } => {
                debug!("Sign Haetae5 ({mode:?})");
                haetae5::sign(key, *mode, data)
            }
        }
    }

    fn key_id_with_format(&self, format: KeyIdFormat) -> String {
        use super::VerifyingKey;
        self.public_key().key_id_with_format(format)
    }

    fn alg(&self) -> AlgorithmName {
        use super::VerifyingKey;
        self.public_key().alg()
    }
}

impl super::VerifyingKey for SecretKey {
    fn verify(&self, data: &[u8], signature: &[u8]) -> HttpSigResult<()> {
        self.public_key().verify(data, signature)
    }

    fn key_id_with_format(&self, format: KeyIdFormat) -> String {
        self.public_key().key_id_with_format(format)
    }

    fn alg(&self) -> AlgorithmName {
        self.public_key().alg()
    }
}

/* -------------------------------- */
#[derive(Debug, Clone)]
/// Public key for http signature, only for asymmetric algorithm
/// Name conventions follow [Section 6.2.2, RFC9421](https://datatracker.ietf.org/doc/html/rfc9421#section-6.2.2)
pub enum PublicKey {
    #[cfg(feature = "mldsa-signature")]
    /// ml-dsa-44
    MlDsa44(MlDsaVerifyingKey<MlDsa44>),
    #[cfg(feature = "mldsa-signature")]
    /// ml-dsa-65
    MlDsa65(MlDsaVerifyingKey<MlDsa65>),
    #[cfg(feature = "mldsa-signature")]
    /// ml-dsa-87
    MlDsa87(MlDsaVerifyingKey<MlDsa87>),
    #[cfg(feature = "haetae-signature")]
    /// haetae-2
    Haetae2(haetae2::VerifyingKey),
    #[cfg(feature = "haetae-signature")]
    /// haetae-3
    Haetae3(haetae3::VerifyingKey),
    #[cfg(feature = "haetae-signature")]
    /// haetae-5
    Haetae5(haetae5::VerifyingKey),
}

impl PublicKey {
    /// from plain bytes
    pub fn from_bytes(alg: &AlgorithmName, bytes: &[u8]) -> HttpSigResult<Self> {
        match alg {
            #[cfg(feature = "mldsa-signature")]
            AlgorithmName::MlDsa44 => {
                debug!("Read ML-DSA-44 public key");
                Ok(Self::MlDsa44(mldsa_verifying_key_from_bytes::<MlDsa44>(
                    "ML-DSA-44",
                    bytes,
                )?))
            }
            #[cfg(feature = "mldsa-signature")]
            AlgorithmName::MlDsa65 => {
                debug!("Read ML-DSA-65 public key");
                Ok(Self::MlDsa65(mldsa_verifying_key_from_bytes::<MlDsa65>(
                    "ML-DSA-65",
                    bytes,
                )?))
            }
            #[cfg(feature = "mldsa-signature")]
            AlgorithmName::MlDsa87 => {
                debug!("Read ML-DSA-87 public key");
                Ok(Self::MlDsa87(mldsa_verifying_key_from_bytes::<MlDsa87>(
                    "ML-DSA-87",
                    bytes,
                )?))
            }
            #[cfg(feature = "haetae-signature")]
            AlgorithmName::Haetae2 => {
                debug!("Read HAETAE-2 public key");
                Ok(Self::Haetae2(haetae2::public_from_bytes(bytes)?))
            }
            #[cfg(feature = "haetae-signature")]
            AlgorithmName::Haetae3 => {
                debug!("Read HAETAE-3 public key");
                Ok(Self::Haetae3(haetae3::public_from_bytes(bytes)?))
            }
            #[cfg(feature = "haetae-signature")]
            AlgorithmName::Haetae5 => {
                debug!("Read HAETAE-5 public key");
                Ok(Self::Haetae5(haetae5::public_from_bytes(bytes)?))
            }
            _ => Err(HttpSigError::ParsePublicKeyError(
                "Unsupported algorithm".to_string(),
            )),
        }
    }

    /// Parse DER-encoded public key bytes.
    ///
    /// Accepts X.509 `SubjectPublicKeyInfo` documents for all supported
    /// asymmetric algorithms. The requested algorithm must match the encoded
    /// key and curve. HAETAE keys use the BouncyCastle-compatible OIDs
    /// `1.3.6.1.4.1.22554.2.18.1` (mode 2), `.2` (mode 3), and `.3` (mode 5)
    /// with no `AlgorithmIdentifier` parameters and a nested `OCTET STRING`
    /// layout: the `BIT STRING` contains a DER `OCTET STRING` wrapping the raw
    /// `VerifyingKey::as_bytes()` public key. Alternate HAETAE layouts are
    /// rejected.
    pub fn from_der(alg: &AlgorithmName, der: &[u8]) -> HttpSigResult<Self> {
        let spki_ref = SubjectPublicKeyInfoRef::from_der(der).map_err(|e| {
            HttpSigError::ParsePublicKeyError(format!("Error decoding SubjectPublicKeyInfo: {e}"))
        })?;

        let pk_bytes = match spki_ref.algorithm.oid.to_string().as_ref() {
            // ml-dsa
            #[cfg(feature = "mldsa-signature")]
            algorithm_oids::MlDsa44 => {
                if *alg != AlgorithmName::MlDsa44 {
                    return Err(HttpSigError::ParsePublicKeyError(
                        "Algorithm mismatch".to_string(),
                    ));
                }
                if spki_ref.algorithm.parameters.is_some() {
                    return Err(HttpSigError::ParsePublicKeyError(
                        "ML-DSA AlgorithmIdentifier must not contain parameters".to_string(),
                    ));
                }
                spki_ref.subject_public_key.as_bytes().ok_or_else(|| {
                    HttpSigError::ParsePublicKeyError("Invalid public key".to_string())
                })?
            }
            #[cfg(feature = "mldsa-signature")]
            algorithm_oids::MlDsa65 => {
                if *alg != AlgorithmName::MlDsa65 {
                    return Err(HttpSigError::ParsePublicKeyError(
                        "Algorithm mismatch".to_string(),
                    ));
                }
                if spki_ref.algorithm.parameters.is_some() {
                    return Err(HttpSigError::ParsePublicKeyError(
                        "ML-DSA AlgorithmIdentifier must not contain parameters".to_string(),
                    ));
                }
                spki_ref.subject_public_key.as_bytes().ok_or_else(|| {
                    HttpSigError::ParsePublicKeyError("Invalid public key".to_string())
                })?
            }
            #[cfg(feature = "mldsa-signature")]
            algorithm_oids::MlDsa87 => {
                if *alg != AlgorithmName::MlDsa87 {
                    return Err(HttpSigError::ParsePublicKeyError(
                        "Algorithm mismatch".to_string(),
                    ));
                }
                if spki_ref.algorithm.parameters.is_some() {
                    return Err(HttpSigError::ParsePublicKeyError(
                        "ML-DSA AlgorithmIdentifier must not contain parameters".to_string(),
                    ));
                }
                spki_ref.subject_public_key.as_bytes().ok_or_else(|| {
                    HttpSigError::ParsePublicKeyError("Invalid public key".to_string())
                })?
            }
            // haetae
            #[cfg(feature = "haetae-signature")]
            algorithm_oids::Haetae2 => {
                if *alg != AlgorithmName::Haetae2 {
                    return Err(HttpSigError::ParsePublicKeyError(
                        "Algorithm mismatch".to_string(),
                    ));
                }
                if spki_ref.algorithm.parameters.is_some() {
                    return Err(HttpSigError::ParsePublicKeyError(
                        "HAETAE AlgorithmIdentifier must not contain parameters".to_string(),
                    ));
                }
                let wrapped = spki_ref.subject_public_key.as_bytes().ok_or_else(|| {
                    HttpSigError::ParsePublicKeyError("Invalid public key".to_string())
                })?;
                let inner = OctetStringRef::from_der(wrapped).map_err(|e| {
                    HttpSigError::ParsePublicKeyError(format!(
                        "Error decoding HAETAE public key: {e}"
                    ))
                })?;
                inner.as_bytes()
            }
            #[cfg(feature = "haetae-signature")]
            algorithm_oids::Haetae3 => {
                if *alg != AlgorithmName::Haetae3 {
                    return Err(HttpSigError::ParsePublicKeyError(
                        "Algorithm mismatch".to_string(),
                    ));
                }
                if spki_ref.algorithm.parameters.is_some() {
                    return Err(HttpSigError::ParsePublicKeyError(
                        "HAETAE AlgorithmIdentifier must not contain parameters".to_string(),
                    ));
                }
                let wrapped = spki_ref.subject_public_key.as_bytes().ok_or_else(|| {
                    HttpSigError::ParsePublicKeyError("Invalid public key".to_string())
                })?;
                let inner = OctetStringRef::from_der(wrapped).map_err(|e| {
                    HttpSigError::ParsePublicKeyError(format!(
                        "Error decoding HAETAE public key: {e}"
                    ))
                })?;
                inner.as_bytes()
            }
            #[cfg(feature = "haetae-signature")]
            algorithm_oids::Haetae5 => {
                if *alg != AlgorithmName::Haetae5 {
                    return Err(HttpSigError::ParsePublicKeyError(
                        "Algorithm mismatch".to_string(),
                    ));
                }
                if spki_ref.algorithm.parameters.is_some() {
                    return Err(HttpSigError::ParsePublicKeyError(
                        "HAETAE AlgorithmIdentifier must not contain parameters".to_string(),
                    ));
                }
                let wrapped = spki_ref.subject_public_key.as_bytes().ok_or_else(|| {
                    HttpSigError::ParsePublicKeyError("Invalid public key".to_string())
                })?;
                let inner = OctetStringRef::from_der(wrapped).map_err(|e| {
                    HttpSigError::ParsePublicKeyError(format!(
                        "Error decoding HAETAE public key: {e}"
                    ))
                })?;
                inner.as_bytes()
            }
            _ => {
                return Err(HttpSigError::ParsePublicKeyError(
                    "Unsupported algorithm".to_string(),
                ));
            }
        };
        Self::from_bytes(alg, pk_bytes)
    }

    /// Convert from PEM string.
    ///
    /// Accepts unencrypted `PUBLIC KEY` `SubjectPublicKeyInfo` PEM. The payload is
    /// decoded with [`PublicKey::from_der`].
    pub fn from_pem(alg: &AlgorithmName, pem: &str) -> HttpSigResult<Self> {
        let (tag, doc) = Document::from_pem(pem)
            .map_err(|e| HttpSigError::ParsePublicKeyError(e.to_string()))?;
        if tag != "PUBLIC KEY" {
            return Err(HttpSigError::ParsePublicKeyError("Invalid tag".to_string()));
        }
        Self::from_der(alg, doc.as_bytes())
    }

    /// Encode the public key as an X.509 `SubjectPublicKeyInfo` DER document.
    ///
    /// - Ed25519 keys use the RFC 8410 raw 32-byte key.
    /// - ML-DSA keys use RFC 9881 `SubjectPublicKeyInfo`.
    /// - HAETAE keys use the BouncyCastle-compatible OIDs
    ///   `1.3.6.1.4.1.22554.2.18.1` (mode 2), `.2` (mode 3), and `.3` (mode 5)
    ///   with no parameters and a nested DER `OCTET STRING` wrapping the raw
    ///   `VerifyingKey::as_bytes()` public key inside the `BIT STRING`.
    pub fn to_der(&self) -> HttpSigResult<Vec<u8>> {
        match self {
            #[cfg(feature = "mldsa-signature")]
            Self::MlDsa44(key) => MlDsaEncodePublicKey::to_public_key_der(key)
                .map(|doc| doc.as_bytes().to_vec())
                .map_err(|e| HttpSigError::EncodePublicKeyError(e.to_string())),
            #[cfg(feature = "mldsa-signature")]
            Self::MlDsa65(key) => MlDsaEncodePublicKey::to_public_key_der(key)
                .map(|doc| doc.as_bytes().to_vec())
                .map_err(|e| HttpSigError::EncodePublicKeyError(e.to_string())),
            #[cfg(feature = "mldsa-signature")]
            Self::MlDsa87(key) => MlDsaEncodePublicKey::to_public_key_der(key)
                .map(|doc| doc.as_bytes().to_vec())
                .map_err(|e| HttpSigError::EncodePublicKeyError(e.to_string())),
            #[cfg(feature = "haetae-signature")]
            Self::Haetae2(key) => encode_haetae_spki_der(algorithm_oids::Haetae2, key.as_bytes()),
            #[cfg(feature = "haetae-signature")]
            Self::Haetae3(key) => encode_haetae_spki_der(algorithm_oids::Haetae3, key.as_bytes()),
            #[cfg(feature = "haetae-signature")]
            Self::Haetae5(key) => encode_haetae_spki_der(algorithm_oids::Haetae5, key.as_bytes()),
        }
    }

    /// Encode the public key as a `PUBLIC KEY` `SubjectPublicKeyInfo` PEM string.
    ///
    /// Uses LF line endings. The payload is the same as [`PublicKey::to_der`].
    pub fn to_pem(&self) -> HttpSigResult<String> {
        let der = self.to_der()?;
        let doc = Document::from_der(&der)
            .map_err(|e| HttpSigError::EncodePublicKeyError(e.to_string()))?;
        doc.to_pem("PUBLIC KEY", LineEnding::LF)
            .map_err(|e| HttpSigError::EncodePublicKeyError(e.to_string()))
    }
}

impl super::VerifyingKey for PublicKey {
    /// Verify signature
    fn verify(&self, data: &[u8], signature: &[u8]) -> HttpSigResult<()> {
        match self {
            #[cfg(feature = "mldsa-signature")]
            Self::MlDsa44(pk) => {
                debug!("Verify MlDsa44");
                mldsa_verify(pk, data, signature)
            }
            #[cfg(feature = "mldsa-signature")]
            Self::MlDsa65(pk) => {
                debug!("Verify MlDsa65");
                mldsa_verify(pk, data, signature)
            }
            #[cfg(feature = "mldsa-signature")]
            Self::MlDsa87(pk) => {
                debug!("Verify MlDsa87");
                mldsa_verify(pk, data, signature)
            }
            #[cfg(feature = "haetae-signature")]
            Self::Haetae2(pk) => {
                debug!("Verify Haetae2");
                haetae2::verify(pk, data, signature)
            }
            #[cfg(feature = "haetae-signature")]
            Self::Haetae3(pk) => {
                debug!("Verify Haetae3");
                haetae3::verify(pk, data, signature)
            }
            #[cfg(feature = "haetae-signature")]
            Self::Haetae5(pk) => {
                debug!("Verify Haetae5");
                haetae5::verify(pk, data, signature)
            }
        }
    }

    /// Create a key id by hashing the public key bytes with the given format, then encoding in base64
    /// - For Ed25519 keys, use the raw 32-byte public key.
    /// - For ML-DSA keys, use the raw `pkEncode` public key bytes.
    /// - For HAETAE keys, use the raw public key encoding bytes.
    fn key_id_with_format(&self, format: KeyIdFormat) -> String {
        let bytes = match self {
            #[cfg(feature = "mldsa-signature")]
            Self::MlDsa44(vk) => vk.encode().to_vec(),
            #[cfg(feature = "mldsa-signature")]
            Self::MlDsa65(vk) => vk.encode().to_vec(),
            #[cfg(feature = "mldsa-signature")]
            Self::MlDsa87(vk) => vk.encode().to_vec(),
            #[cfg(feature = "haetae-signature")]
            Self::Haetae2(vk) => vk.as_bytes().to_vec(),
            #[cfg(feature = "haetae-signature")]
            Self::Haetae3(vk) => vk.as_bytes().to_vec(),
            #[cfg(feature = "haetae-signature")]
            Self::Haetae5(vk) => vk.as_bytes().to_vec(),
        };
        key_id_from_bytes(&bytes, format)
    }

    /// Get the algorithm name
    fn alg(&self) -> AlgorithmName {
        match self {
            #[cfg(feature = "mldsa-signature")]
            Self::MlDsa44(_) => AlgorithmName::MlDsa44,
            #[cfg(feature = "mldsa-signature")]
            Self::MlDsa65(_) => AlgorithmName::MlDsa65,
            #[cfg(feature = "mldsa-signature")]
            Self::MlDsa87(_) => AlgorithmName::MlDsa87,
            #[cfg(feature = "haetae-signature")]
            Self::Haetae2(_) => AlgorithmName::Haetae2,
            #[cfg(feature = "haetae-signature")]
            Self::Haetae3(_) => AlgorithmName::Haetae3,
            #[cfg(feature = "haetae-signature")]
            Self::Haetae5(_) => AlgorithmName::Haetae5,
        }
    }
}

#[cfg(test)]
mod tests {

    use pkcs8::ObjectIdentifier;
    use sec1::der::AnyRef;

    use super::*;
    use std::matches;

    fn all_asymmetric_algs() -> Vec<AlgorithmName> {
        let mut algs = vec![];

        #[cfg(feature = "mldsa-signature")]
        {
            algs.push(AlgorithmName::MlDsa44);
            algs.push(AlgorithmName::MlDsa65);
            algs.push(AlgorithmName::MlDsa87);
        }
        #[cfg(feature = "haetae-signature")]
        {
            algs.push(AlgorithmName::Haetae2);
            algs.push(AlgorithmName::Haetae3);
            algs.push(AlgorithmName::Haetae5);
        }
        algs
    }

    fn keypair_for_test(alg: &AlgorithmName) -> (SecretKey, PublicKey) {
        match alg {
            #[cfg(feature = "mldsa-signature")]
            AlgorithmName::MlDsa44 | AlgorithmName::MlDsa65 | AlgorithmName::MlDsa87 => {
                let sk = SecretKey::from_bytes(alg, &[0x2a; 32]).unwrap();
                let pk = sk.public_key();
                (sk, pk)
            }
            #[cfg(feature = "haetae-signature")]
            AlgorithmName::Haetae2 | AlgorithmName::Haetae3 | AlgorithmName::Haetae5 => {
                let sk = SecretKey::from_bytes(alg, &[0x2a; 32]).unwrap();
                let pk = sk.public_key();
                (sk, pk)
            }
            AlgorithmName::HmacSha256 => {
                unreachable!("HAETAE/MLDSA/key fixtures cover asymmetric algorithms")
            }
        }
    }

    fn expected_oid(alg: &AlgorithmName) -> &'static str {
        match alg {
            #[cfg(feature = "mldsa-signature")]
            AlgorithmName::MlDsa44 => algorithm_oids::MlDsa44,
            #[cfg(feature = "mldsa-signature")]
            AlgorithmName::MlDsa65 => algorithm_oids::MlDsa65,
            #[cfg(feature = "mldsa-signature")]
            AlgorithmName::MlDsa87 => algorithm_oids::MlDsa87,
            #[cfg(feature = "haetae-signature")]
            AlgorithmName::Haetae2 => algorithm_oids::Haetae2,
            #[cfg(feature = "haetae-signature")]
            AlgorithmName::Haetae3 => algorithm_oids::Haetae3,
            #[cfg(feature = "haetae-signature")]
            AlgorithmName::Haetae5 => algorithm_oids::Haetae5,
            AlgorithmName::HmacSha256 => unreachable!(),
        }
    }

    fn pem_from_der(label: &str, der: &[u8]) -> String {
        use base64::{Engine as _, engine::general_purpose};

        let encoded = general_purpose::STANDARD.encode(der);
        let body = encoded
            .as_bytes()
            .chunks(64)
            .map(|chunk| std::str::from_utf8(chunk).unwrap())
            .collect::<Vec<_>>()
            .join("\n");
        format!("-----BEGIN {label}-----\n{body}\n-----END {label}-----\n")
    }

    fn pkcs8_der_with(
        algorithm_oid: &str,
        parameters: Option<AnyRef<'_>>,
        private_key: &[u8],
    ) -> Vec<u8> {
        let algorithm = AlgorithmIdentifierRef {
            oid: ObjectIdentifier::new_unwrap(algorithm_oid),
            parameters,
        };
        PrivateKeyInfo::new(algorithm, private_key)
            .to_der()
            .unwrap()
    }

    fn spki_der_with(
        algorithm_oid: &str,
        parameters: Option<AnyRef<'_>>,
        public_key: &[u8],
    ) -> Vec<u8> {
        let algorithm = AlgorithmIdentifierRef {
            oid: ObjectIdentifier::new_unwrap(algorithm_oid),
            parameters,
        };
        SubjectPublicKeyInfoRef {
            algorithm,
            subject_public_key: BitStringRef::from_bytes(public_key).unwrap(),
        }
        .to_der()
        .unwrap()
    }

    #[test]
    fn test_export_import_round_trip_and_key_ids() {
        use super::super::{SigningKey, VerifyingKey};
        use crate::crypto::KeyIdFormat;

        let data = b"PEM/DER round trip test data";
        for alg in all_asymmetric_algs() {
            let (sk, pk) = keypair_for_test(&alg);

            let sk_der = sk.to_der().unwrap();
            let sk_pem = sk.to_pem().unwrap();
            let pk_der = pk.to_der().unwrap();
            let pk_pem = pk.to_pem().unwrap();

            assert_eq!(sk.to_der().unwrap(), sk_der);
            assert_eq!(pk.to_der().unwrap(), pk_der);
            assert_eq!(sk_pem, pem_from_der("PRIVATE KEY", &sk_der));
            assert_eq!(pk_pem, pem_from_der("PUBLIC KEY", &pk_der));
            assert!(!sk_pem.contains('\r'));
            assert!(!pk_pem.contains('\r'));
            assert!(sk_pem.ends_with('\n'));
            assert!(pk_pem.ends_with('\n'));

            let pki = PrivateKeyInfo::from_der(&sk_der).unwrap();
            let spki = SubjectPublicKeyInfoRef::from_der(&pk_der).unwrap();
            assert_eq!(pki.algorithm.oid.to_string(), expected_oid(&alg));
            assert_eq!(spki.algorithm.oid.to_string(), expected_oid(&alg));

            match alg {
                #[cfg(feature = "mldsa-signature")]
                AlgorithmName::MlDsa44 | AlgorithmName::MlDsa65 | AlgorithmName::MlDsa87 => {
                    assert!(pki.algorithm.parameters.is_none());
                    assert!(spki.algorithm.parameters.is_none());
                }
                #[cfg(feature = "haetae-signature")]
                AlgorithmName::Haetae2 | AlgorithmName::Haetae3 | AlgorithmName::Haetae5 => {
                    assert!(pki.algorithm.parameters.is_none());
                    assert!(spki.algorithm.parameters.is_none());
                    let inner_sk = OctetStringRef::from_der(pki.private_key).unwrap();
                    let inner_pk =
                        OctetStringRef::from_der(spki.subject_public_key.as_bytes().unwrap())
                            .unwrap();
                    assert!(!inner_sk.as_bytes().is_empty());
                    assert!(!inner_pk.as_bytes().is_empty());
                }
                AlgorithmName::HmacSha256 => unreachable!(),
            }

            let sk_from_der = SecretKey::from_der(&alg, &sk_der).unwrap();
            let sk_from_pem = SecretKey::from_pem(&alg, &sk_pem).unwrap();
            let pk_from_der = PublicKey::from_der(&alg, &pk_der).unwrap();
            let pk_from_pem = PublicKey::from_pem(&alg, &pk_pem).unwrap();

            assert_eq!(sk_from_der.to_der().unwrap(), sk_der);
            assert_eq!(sk_from_pem.to_der().unwrap(), sk_der);
            assert_eq!(pk_from_der.to_der().unwrap(), pk_der);
            assert_eq!(pk_from_pem.to_der().unwrap(), pk_der);
            assert_eq!(SigningKey::alg(&sk_from_der), alg);
            assert_eq!(SigningKey::alg(&sk_from_pem), alg);
            assert_eq!(pk_from_der.alg(), alg);
            assert_eq!(pk_from_pem.alg(), alg);

            for format in [KeyIdFormat::Sha256, KeyIdFormat::Sha3, KeyIdFormat::Blake3] {
                let expected = pk.key_id_with_format(format);
                assert_eq!(sk.public_key().key_id_with_format(format), expected);
                assert_eq!(
                    sk_from_der.public_key().key_id_with_format(format),
                    expected
                );
                assert_eq!(
                    sk_from_pem.public_key().key_id_with_format(format),
                    expected
                );
                assert_eq!(pk_from_der.key_id_with_format(format), expected);
                assert_eq!(pk_from_pem.key_id_with_format(format), expected);
            }

            let signature = sk_from_der.sign(data).unwrap();
            pk_from_pem.verify(data, &signature).unwrap();
            let signature = sk_from_pem.sign(data).unwrap();
            pk_from_der.verify(data, &signature).unwrap();
        }
    }

    #[test]
    fn test_exact_parse_errors() {
        #[cfg(feature = "mldsa-signature")]
        {
            let mldsa_params_sk = pkcs8_der_with(algorithm_oids::MlDsa44, Some(AnyRef::NULL), b"");
            let err = SecretKey::from_der(&AlgorithmName::MlDsa44, &mldsa_params_sk).unwrap_err();
            assert!(matches!(
                &err,
                HttpSigError::ParsePrivateKeyError(message)
                    if message == "ML-DSA AlgorithmIdentifier must not contain parameters"
            ));
            let mldsa_params_pk =
                spki_der_with(algorithm_oids::MlDsa44, Some(AnyRef::NULL), b"key");
            let err = PublicKey::from_der(&AlgorithmName::MlDsa44, &mldsa_params_pk).unwrap_err();
            assert!(matches!(
                &err,
                HttpSigError::ParsePublicKeyError(message)
                    if message == "ML-DSA AlgorithmIdentifier must not contain parameters"
            ));
        }

        #[cfg(feature = "haetae-signature")]
        {
            let haetae_params_sk = pkcs8_der_with(algorithm_oids::Haetae2, Some(AnyRef::NULL), b"");
            let err = SecretKey::from_der(&AlgorithmName::Haetae2, &haetae_params_sk).unwrap_err();
            assert!(matches!(
                &err,
                HttpSigError::ParsePrivateKeyError(message)
                    if message == "HAETAE AlgorithmIdentifier must not contain parameters"
            ));
            let haetae_params_pk =
                spki_der_with(algorithm_oids::Haetae2, Some(AnyRef::NULL), b"key");
            let err = PublicKey::from_der(&AlgorithmName::Haetae2, &haetae_params_pk).unwrap_err();
            assert!(matches!(
                &err,
                HttpSigError::ParsePublicKeyError(message)
                    if message == "HAETAE AlgorithmIdentifier must not contain parameters"
            ));
        }

        let err = HttpSigError::EncodePrivateKeyError("detail".to_string());
        assert_eq!(err.to_string(), "Failed to encode private key: detail");
        let err = HttpSigError::EncodePublicKeyError("detail".to_string());
        assert_eq!(err.to_string(), "Failed to encode public key: detail");
    }

    #[test]
    fn test_malformed_inputs_do_not_panic() {
        use super::super::{SigningKey, VerifyingKey};

        let lengths = [
            0usize, 1, 2, 3, 16, 31, 32, 33, 47, 48, 49, 64, 65, 96, 97, 127, 128, 255, 256, 991,
            992, 1407, 1408, 1471, 1472, 1473, 2079, 2080, 2111, 2112, 2349, 2751, 2752, 2948,
        ];
        for alg in all_asymmetric_algs() {
            for len in lengths {
                for fill in [0x00u8, 0x01, 0x30, 0xff] {
                    let bytes = vec![fill; len];
                    let _ = SecretKey::from_bytes(&alg, &bytes);
                    let _ = PublicKey::from_bytes(&alg, &bytes);
                    let _ = SecretKey::from_der(&alg, &bytes);
                    let _ = PublicKey::from_der(&alg, &bytes);
                }
            }
        }

        let data = b"malformed signature test";
        for alg in all_asymmetric_algs() {
            let (sk, pk) = keypair_for_test(&alg);
            let valid = sk.sign(data).unwrap();
            let mut malformed = vec![
                Vec::new(),
                vec![0u8; 1],
                valid[..valid.len() - 1].to_vec(),
                vec![0u8; valid.len()],
                vec![0xff; valid.len()],
            ];
            let mut extended = valid.clone();
            extended.push(0);
            malformed.push(extended);
            let mut flipped = valid;
            flipped[0] ^= 0x01;
            malformed.push(flipped);
            for signature in malformed {
                assert!(
                    pk.verify(data, &signature).is_err(),
                    "{alg:?}: malformed signature unexpectedly verified"
                );
            }
        }
    }

    #[cfg(feature = "mldsa-signature")]
    mod mldsa {
        use super::*;
        use crate::{
            crypto::{SigningKey, VerifyingKey},
            signature_base::{HttpSignatureBase, HttpSignatureHeaders},
            signature_params::HttpSignatureParams,
        };
        use ml_dsa::pkcs8::{EncodePrivateKey, EncodePublicKey};

        /// Deterministic conformance vectors from C2SP httpsig-pq v1.0.1.
        /// `<https://c2sp.org/httpsig-pq@v1.0.1>`
        const C2SP_VECTORS: &str = include_str!("../../tests/fixtures/httpsig-pq-v1.0.1.json");

        struct MlDsaVector {
            algorithm: String,
            seed: Vec<u8>,
            public_key: Vec<u8>,
            signature_base: Vec<u8>,
            signature_input: String,
            signature: Vec<u8>,
        }

        fn vectors() -> Vec<MlDsaVector> {
            use base64::{Engine as _, engine::general_purpose};

            let json: serde_json::Value = serde_json::from_str(C2SP_VECTORS).unwrap();
            json["vectors"]
                .as_array()
                .unwrap()
                .iter()
                .map(|v| MlDsaVector {
                    algorithm: v["algorithm"].as_str().unwrap().to_string(),
                    seed: hex::decode(v["private_key_seed_hex"].as_str().unwrap()).unwrap(),
                    public_key: general_purpose::STANDARD
                        .decode(v["public_key_base64"].as_str().unwrap())
                        .unwrap(),
                    signature_base: general_purpose::STANDARD
                        .decode(v["signature_base_base64"].as_str().unwrap())
                        .unwrap(),
                    signature_input: v["serialized_signature_input"]
                        .as_str()
                        .unwrap()
                        .to_string(),
                    signature: general_purpose::STANDARD
                        .decode(v["deterministic_signature_base64"].as_str().unwrap())
                        .unwrap(),
                })
                .collect()
        }

        fn alg_for(name: &str) -> AlgorithmName {
            match name {
                "ml-dsa-44" => AlgorithmName::MlDsa44,
                "ml-dsa-65" => AlgorithmName::MlDsa65,
                "ml-dsa-87" => AlgorithmName::MlDsa87,
                _ => panic!("unexpected algorithm in C2SP vector: {name}"),
            }
        }

        fn expected_key_id(alg: &AlgorithmName) -> &'static str {
            match alg {
                AlgorithmName::MlDsa44 => "J17oOEhtpQA0LAQO+fDN8eaZVySOO00b8F07H+oqHDw=",
                AlgorithmName::MlDsa65 => "GQKLfWBTUQQtTT+dzRwcOpP1Q9HBzh2BfbJGSoHa0RY=",
                AlgorithmName::MlDsa87 => "mKWuLTqItMB+OmtmJXifKZwxweTFPKJ1aZiWJYvaprs=",
                _ => unreachable!(),
            }
        }

        fn pem_from_der(label: &str, der: &[u8]) -> String {
            use base64::{Engine as _, engine::general_purpose};

            let encoded = general_purpose::STANDARD.encode(der);
            let body = encoded
                .as_bytes()
                .chunks(64)
                .map(|chunk| std::str::from_utf8(chunk).unwrap())
                .collect::<Vec<_>>()
                .join("\n");
            format!("-----BEGIN {label}-----\n{body}\n-----END {label}-----\n")
        }

        #[test]
        fn test_c2sp_deterministic_vectors() {
            for vector in vectors() {
                let alg = alg_for(&vector.algorithm);
                let data = vector.signature_base.as_slice();

                let sk = SecretKey::from_bytes(&alg, &vector.seed)
                    .unwrap()
                    .with_mldsa_signing_mode(MlDsaSigningMode::Deterministic);
                let pk = PublicKey::from_bytes(&alg, &vector.public_key).unwrap();

                assert_eq!(
                    sk.mldsa_signing_mode(),
                    Some(MlDsaSigningMode::Deterministic)
                );
                assert_eq!(
                    sk.public_key().key_id(),
                    pk.key_id(),
                    "{}",
                    vector.algorithm
                );
                assert_eq!(pk.key_id(), expected_key_id(&alg), "{}", vector.algorithm);
                assert_eq!(pk.alg(), alg);

                pk.verify(data, &vector.signature).unwrap_or_else(|e| {
                    panic!(
                        "{}: published signature failed to verify: {e}",
                        vector.algorithm
                    )
                });

                let signature = sk
                    .sign(data)
                    .unwrap_or_else(|e| panic!("{}: signing failed: {e}", vector.algorithm));
                assert_eq!(
                    signature, vector.signature,
                    "{}: deterministic signature mismatch",
                    vector.algorithm
                );
            }
        }

        #[test]
        fn test_randomized_signing_is_default() {
            for vector in vectors() {
                let alg = alg_for(&vector.algorithm);
                let data = vector.signature_base.as_slice();
                let sk = SecretKey::from_bytes(&alg, &vector.seed).unwrap();
                let pk = PublicKey::from_bytes(&alg, &vector.public_key).unwrap();

                assert_eq!(sk.mldsa_signing_mode(), Some(MlDsaSigningMode::Randomized));
                assert_ne!(
                    sk.sign(data).unwrap(),
                    vector.signature,
                    "{}",
                    vector.algorithm
                );

                let signature_1 = sk.sign(data).unwrap();
                let signature_2 = sk.sign(data).unwrap();
                assert_ne!(
                    signature_1, signature_2,
                    "{}: hedged signatures must differ",
                    vector.algorithm
                );
                pk.verify(data, &signature_1).unwrap();
                pk.verify(data, &signature_2).unwrap();
                assert!(pk.verify(b"tampered message", &signature_1).is_err());
            }
        }

        fn check_pem_and_der<P>(alg: &AlgorithmName, seed: &[u8])
        where
            P: MlDsaParams
                + ml_dsa::pkcs8::spki::AssociatedAlgorithmIdentifier<
                    Params = ml_dsa::pkcs8::der::AnyRef<'static>,
                >,
        {
            let sk_from_bytes = SecretKey::from_bytes(&alg, seed).unwrap();
            let pk_from_bytes = sk_from_bytes.public_key();

            let key = MlDsaSigningKey::<P>::from_seed(&MlDsaSeed::try_from(seed).unwrap());
            let sk_der = key.to_pkcs8_der().unwrap();
            let pk_der = key.verifying_key().to_public_key_der().unwrap();
            let sk_pem = pem_from_der("PRIVATE KEY", sk_der.as_bytes());
            let pk_pem = pem_from_der("PUBLIC KEY", pk_der.as_bytes());

            assert_eq!(sk_from_bytes.to_der().unwrap(), sk_der.as_bytes());
            assert_eq!(pk_from_bytes.to_der().unwrap(), pk_der.as_bytes());
            assert_eq!(sk_from_bytes.to_pem().unwrap(), sk_pem);
            assert_eq!(pk_from_bytes.to_pem().unwrap(), pk_pem);

            let pki = PrivateKeyInfo::from_der(sk_der.as_bytes()).unwrap();
            assert!(pki.algorithm.parameters.is_none());
            let spki = SubjectPublicKeyInfoRef::from_der(pk_der.as_bytes()).unwrap();
            assert!(spki.algorithm.parameters.is_none());

            let sk_from_der = SecretKey::from_der(&alg, sk_der.as_bytes()).unwrap();
            let sk_from_pem = SecretKey::from_pem(&alg, &sk_pem).unwrap();
            let pk_from_der = PublicKey::from_der(&alg, pk_der.as_bytes()).unwrap();
            let pk_from_pem = PublicKey::from_pem(&alg, &pk_pem).unwrap();

            assert_eq!(sk_from_der.public_key().key_id(), pk_from_bytes.key_id());
            assert_eq!(sk_from_pem.public_key().key_id(), pk_from_bytes.key_id());
            assert_eq!(pk_from_der.key_id(), pk_from_bytes.key_id());
            assert_eq!(pk_from_pem.key_id(), pk_from_bytes.key_id());
            assert_eq!(pk_from_der.alg(), *alg);
            assert_eq!(pk_from_pem.alg(), *alg);
            for format in [
                crate::crypto::KeyIdFormat::Sha256,
                crate::crypto::KeyIdFormat::Sha3,
                crate::crypto::KeyIdFormat::Blake3,
            ] {
                let expected = pk_from_bytes.key_id_with_format(format);
                assert_eq!(
                    sk_from_der.public_key().key_id_with_format(format),
                    expected
                );
                assert_eq!(
                    sk_from_pem.public_key().key_id_with_format(format),
                    expected
                );
                assert_eq!(pk_from_der.key_id_with_format(format), expected);
                assert_eq!(pk_from_pem.key_id_with_format(format), expected);
            }

            let data = b"ML-DSA PEM/DER round trip";
            let signature = sk_from_pem.sign(data).unwrap();
            pk_from_pem.verify(data, &signature).unwrap();
            let signature = sk_from_der.sign(data).unwrap();
            pk_from_der.verify(data, &signature).unwrap();
        }

        #[test]
        fn test_from_pem_and_der() {
            for vector in vectors() {
                match alg_for(&vector.algorithm) {
                    AlgorithmName::MlDsa44 => {
                        check_pem_and_der::<MlDsa44>(&AlgorithmName::MlDsa44, &vector.seed);
                    }
                    AlgorithmName::MlDsa65 => {
                        check_pem_and_der::<MlDsa65>(&AlgorithmName::MlDsa65, &vector.seed);
                    }
                    AlgorithmName::MlDsa87 => {
                        check_pem_and_der::<MlDsa87>(&AlgorithmName::MlDsa87, &vector.seed);
                    }
                    _ => unreachable!(),
                }
            }
        }

        #[test]
        fn test_http_signature_flow() {
            let component_lines = [
                r#""@method": GET"#,
                r#""@target-uri": https://example.com/foo?param=Value&Pet=dog"#,
                r#""host": example.com"#,
                r#""date": Mon, 06 Jul 2026 20:00:00 GMT"#,
            ];

            for vector in vectors() {
                let alg = alg_for(&vector.algorithm);
                let component_lines = component_lines
                    .iter()
                    .map(|line| {
                        crate::message_component::HttpMessageComponent::try_from(*line).unwrap()
                    })
                    .collect::<Vec<_>>();

                let signature_params_value = vector
                    .signature_input
                    .strip_prefix("Signature-Input: sig1=")
                    .unwrap();
                let signature_params =
                    HttpSignatureParams::try_from(signature_params_value).unwrap();
                assert_eq!(signature_params.alg.as_deref(), Some(alg.as_str()));
                assert_eq!(
                    signature_params.keyid.as_deref(),
                    Some(match alg {
                        AlgorithmName::MlDsa44 => "test-key-mldsa44",
                        AlgorithmName::MlDsa65 => "test-key-mldsa65",
                        AlgorithmName::MlDsa87 => "test-key-mldsa87",
                        _ => unreachable!(),
                    })
                );

                // The published signature verifies against the exact signature base from C2SP.
                let pk = PublicKey::from_bytes(&alg, &vector.public_key).unwrap();
                pk.verify(&vector.signature_base, &vector.signature)
                    .unwrap();

                // The library serializes signature parameters in its own canonical order, so
                // sign and verify through the library's own header pipeline.
                let base = HttpSignatureBase::try_new(&component_lines, &signature_params).unwrap();
                assert_eq!(base.keyid(), signature_params.keyid.as_deref());
                assert_eq!(base.alg(), Some(alg.as_str()));
                assert_eq!(base.covered_components().len(), 4);

                let sk = SecretKey::from_bytes(&alg, &vector.seed)
                    .unwrap()
                    .with_mldsa_signing_mode(MlDsaSigningMode::Deterministic);
                let headers = base.build_signature_headers(&sk, Some("sig1")).unwrap();

                let signature_input = headers.signature_input_header_value();
                assert_eq!(signature_input, format!("sig1={signature_params}"));
                let signature_header = headers.signature_header_value();
                assert!(signature_header.starts_with("sig1=:") && signature_header.ends_with(':'));

                // Receiver side: parse, rebuild the base, and verify.
                let header_map =
                    HttpSignatureHeaders::try_parse(&signature_header, &signature_input).unwrap();
                let received = header_map.get("sig1").unwrap();
                let received_base =
                    HttpSignatureBase::try_new(&component_lines, received.signature_params())
                        .unwrap();
                assert_eq!(received_base.as_bytes(), base.as_bytes());
                received_base
                    .verify_signature_headers(&pk, received)
                    .unwrap();

                // Negative: tampered signature and tampered signature base must fail.
                let mut tampered_signature = vector.signature.clone();
                tampered_signature[0] ^= 0x01;
                assert!(
                    pk.verify(&vector.signature_base, &tampered_signature)
                        .is_err()
                );

                let mut tampered_base = vector.signature_base.clone();
                tampered_base[0] ^= 0x01;
                assert!(pk.verify(&tampered_base, &vector.signature).is_err());
                assert!(
                    pk.verify(
                        &vector.signature_base,
                        &vector.signature[..vector.signature.len() - 1]
                    )
                    .is_err()
                );

                // The same signature must not verify under a different signature base.
                assert!(pk.verify(&base.as_bytes(), &vector.signature).is_err());
            }
        }

        #[test]
        fn test_invalid_mldsa_inputs() {
            let vector = vectors().into_iter().next().unwrap(); // ML-DSA-44
            let alg = AlgorithmName::MlDsa44;

            // Seeds must be exactly 32 bytes.
            assert!(SecretKey::from_bytes(&alg, &[0u8; 31]).is_err());
            assert!(SecretKey::from_bytes(&alg, &[0u8; 33]).is_err());
            assert!(SecretKey::from_bytes(&AlgorithmName::MlDsa65, &vector.seed).is_ok());

            // Public keys must be exactly the pkEncode length for the selected parameter set.
            let mut short_public_key = vector.public_key.clone();
            short_public_key.pop();
            assert!(PublicKey::from_bytes(&alg, &short_public_key).is_err());
            let mut long_public_key = vector.public_key.clone();
            long_public_key.push(0);
            assert!(PublicKey::from_bytes(&alg, &long_public_key).is_err());
            assert!(PublicKey::from_bytes(&AlgorithmName::MlDsa65, &vector.public_key).is_err());

            // The same seed under another parameter set derives a different key.
            let sk_65 = SecretKey::from_bytes(&AlgorithmName::MlDsa65, &vector.seed).unwrap();
            assert_ne!(
                sk_65.public_key().key_id(),
                PublicKey::from_bytes(&alg, &vector.public_key)
                    .unwrap()
                    .key_id()
            );

            // Signature length and bit changes must be rejected.
            let pk = PublicKey::from_bytes(&alg, &vector.public_key).unwrap();
            let mut tampered = vector.signature.clone();
            tampered[0] ^= 0x01;
            assert!(pk.verify(&vector.signature_base, &tampered).is_err());
            assert!(
                pk.verify(
                    &vector.signature_base,
                    &vector.signature[..vector.signature.len() - 1]
                )
                .is_err()
            );

            // A PKCS#8 document carrying a non-seed private key must be rejected.
            let expanded_pkcs8 = pkcs8_with_private_key(0x11, &[0u8; 2560]);
            assert!(SecretKey::from_der(&alg, &expanded_pkcs8).is_err());

            // Algorithm mismatch between the requested algorithm and the key material.
            let key = MlDsaSigningKey::<MlDsa44>::from_seed(
                &MlDsaSeed::try_from(vector.seed.as_slice()).unwrap(),
            );
            let sk_der = key.to_pkcs8_der().unwrap();
            assert!(SecretKey::from_der(&AlgorithmName::MlDsa65, sk_der.as_bytes()).is_err());
            let pk_der = key.verifying_key().to_public_key_der().unwrap();
            let pk_pem = pem_from_der("PUBLIC KEY", pk_der.as_bytes());
            assert!(PublicKey::from_pem(&AlgorithmName::MlDsa65, &pk_pem).is_err());
        }

        /// Build a PKCS#8 document whose privateKey OCTET STRING is not the seed-only `[0]` form.
        fn pkcs8_with_private_key(oid_last_byte: u8, private_key: &[u8]) -> Vec<u8> {
            fn push_len(out: &mut Vec<u8>, len: usize) {
                if len < 0x80 {
                    out.push(len as u8);
                } else {
                    let bytes = len.to_be_bytes();
                    let first = bytes.iter().position(|&b| b != 0).unwrap();
                    let bytes = &bytes[first..];
                    out.push(0x80 | bytes.len() as u8);
                    out.extend_from_slice(bytes);
                }
            }

            let mut oid = vec![0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03];
            oid.push(oid_last_byte);
            let mut algorithm = vec![0x30];
            push_len(&mut algorithm, oid.len());
            algorithm.extend_from_slice(&oid);

            let mut private_key_octets = vec![0x04];
            push_len(&mut private_key_octets, private_key.len());
            private_key_octets.extend_from_slice(private_key);

            let mut body = vec![0x02, 0x01, 0x00];
            body.extend_from_slice(&algorithm);
            body.extend_from_slice(&private_key_octets);

            let mut der = vec![0x30];
            push_len(&mut der, body.len());
            der.extend_from_slice(&body);
            der
        }

        #[test]
        fn test_algorithm_names() {
            for (alg, name) in [
                (AlgorithmName::MlDsa44, "ml-dsa-44"),
                (AlgorithmName::MlDsa65, "ml-dsa-65"),
                (AlgorithmName::MlDsa87, "ml-dsa-87"),
            ] {
                assert_eq!(alg.as_str(), name);
                assert_eq!(alg.to_string(), name);
                assert_eq!(name.parse::<AlgorithmName>().unwrap(), alg);
            }
            assert!("ml-dsa".parse::<AlgorithmName>().is_err());
            assert!("ML-DSA-44".parse::<AlgorithmName>().is_err());
        }
    }

    #[cfg(feature = "haetae-signature")]
    mod haetae {
        use super::*;
        use crate::{
            crypto::{SigningKey, VerifyingKey},
            message_component::{HttpMessageComponent, HttpMessageComponentId},
            signature_base::{HttpSignatureBase, HttpSignatureHeaders},
            signature_params::HttpSignatureParams,
        };
        use base64::{Engine as _, engine::general_purpose};
        use kpqc_haetae::{mode2, mode3, mode5};
        use sha2::{Digest, Sha256};

        const SEED: [u8; 32] = [0x2a; 32];

        fn mode_keypair(alg: &AlgorithmName) -> (Vec<u8>, Vec<u8>, usize) {
            let (sk, vk, sig_len) = match alg {
                AlgorithmName::Haetae2 => {
                    let (sk, vk) = mode2::SigningKey::from_seed(&SEED);
                    (
                        sk.as_bytes().to_vec(),
                        vk.as_bytes().to_vec(),
                        mode2::SIGNATURE_BYTES,
                    )
                }
                AlgorithmName::Haetae3 => {
                    let (sk, vk) = mode3::SigningKey::from_seed(&SEED);
                    (
                        sk.as_bytes().to_vec(),
                        vk.as_bytes().to_vec(),
                        mode3::SIGNATURE_BYTES,
                    )
                }
                AlgorithmName::Haetae5 => {
                    let (sk, vk) = mode5::SigningKey::from_seed(&SEED);
                    (
                        sk.as_bytes().to_vec(),
                        vk.as_bytes().to_vec(),
                        mode5::SIGNATURE_BYTES,
                    )
                }
                _ => unreachable!(),
            };
            (sk, vk, sig_len)
        }

        const ALGS: [AlgorithmName; 3] = [
            AlgorithmName::Haetae2,
            AlgorithmName::Haetae3,
            AlgorithmName::Haetae5,
        ];

        #[test]
        fn test_algorithm_names() {
            for (alg, name) in [
                (AlgorithmName::Haetae2, "haetae-2"),
                (AlgorithmName::Haetae3, "haetae-3"),
                (AlgorithmName::Haetae5, "haetae-5"),
            ] {
                assert_eq!(alg.as_str(), name);
                assert_eq!(alg.to_string(), name);
                assert_eq!(name.parse::<AlgorithmName>().unwrap(), alg);
            }
            assert!("haetae".parse::<AlgorithmName>().is_err());
            assert!("HAETAE-2".parse::<AlgorithmName>().is_err());
        }

        #[test]
        fn test_sign_verify_and_keys() {
            for alg in ALGS {
                let (sk_bytes, pk_bytes, sig_len) = mode_keypair(&alg);

                let sk_seed = SecretKey::from_bytes(&alg, &SEED).unwrap();
                let sk_raw = SecretKey::from_bytes(&alg, &sk_bytes).unwrap();
                let pk = PublicKey::from_bytes(&alg, &pk_bytes).unwrap();

                assert_eq!(sk_seed.public_key().alg(), alg);
                assert_eq!(pk.alg(), alg);
                assert_eq!(sk_seed.public_key().key_id(), pk.key_id());
                assert_eq!(sk_raw.public_key().key_id(), pk.key_id());
                assert_eq!(
                    pk.key_id(),
                    general_purpose::STANDARD.encode(Sha256::digest(&pk_bytes))
                );

                let data = b"HAETAE HTTP message signature test";
                let signature = sk_seed.sign(data).unwrap();
                assert_eq!(signature.len(), sig_len);
                pk.verify(data, &signature).unwrap();
                sk_raw.verify(data, &signature).unwrap();
                assert!(pk.verify(b"tampered message", &signature).is_err());

                // Hedged signing: a second signature differs and still verifies.
                let signature2 = sk_raw.sign(data).unwrap();
                assert_ne!(signature, signature2);
                pk.verify(data, &signature2).unwrap();

                let mut tampered = signature.clone();
                tampered[0] ^= 0x01;
                assert!(pk.verify(data, &tampered).is_err());
                assert!(matches!(
                    pk.verify(data, &signature[..signature.len() - 1]),
                    Err(HttpSigError::ParseSignatureError(_))
                ));
            }
        }

        #[test]
        fn test_invalid_inputs() {
            for alg in ALGS {
                let (sk_bytes, pk_bytes, _) = mode_keypair(&alg);

                assert!(matches!(
                    SecretKey::from_bytes(&alg, &sk_bytes[..sk_bytes.len() - 1]),
                    Err(HttpSigError::ParsePrivateKeyError(_))
                ));
                assert!(matches!(
                    SecretKey::from_bytes(&alg, &[0u8; 31]),
                    Err(HttpSigError::ParsePrivateKeyError(_))
                ));
                assert!(matches!(
                    PublicKey::from_bytes(&alg, &pk_bytes[..pk_bytes.len() - 1]),
                    Err(HttpSigError::ParsePublicKeyError(_))
                ));

                for other in ALGS {
                    if other == alg {
                        continue;
                    }
                    assert!(SecretKey::from_bytes(&other, &sk_bytes).is_err());
                    assert!(PublicKey::from_bytes(&other, &pk_bytes).is_err());
                }
            }
        }

        #[test]
        fn test_http_signature_flow() {
            let covered = [
                HttpMessageComponentId::try_from("@method").unwrap(),
                HttpMessageComponentId::try_from("date").unwrap(),
            ];
            let component_lines = [
                r#""@method": POST"#,
                r#""date": Tue, 20 Apr 2021 02:07:55 GMT"#,
            ]
            .iter()
            .map(|line| HttpMessageComponent::try_from(*line).unwrap())
            .collect::<Vec<_>>();

            for alg in ALGS {
                let (_, pk_bytes, _) = mode_keypair(&alg);
                let sk = SecretKey::from_bytes(&alg, &SEED)
                    .unwrap()
                    .with_haetae_signing_mode(HaetaeSigningMode::Deterministic);
                let pk = PublicKey::from_bytes(&alg, &pk_bytes).unwrap();

                let mut params = HttpSignatureParams::try_new(&covered).unwrap();
                params.set_created(1_618_884_473);
                params.set_key_info(&sk);
                assert_eq!(params.alg.as_deref(), Some(alg.as_str()));
                assert_eq!(params.keyid.as_deref(), Some(pk.key_id().as_str()));

                let base = HttpSignatureBase::try_new(&component_lines, &params).unwrap();
                let headers = base.build_signature_headers(&sk, Some("sig1")).unwrap();
                assert_eq!(
                    headers.signature_input_header_value(),
                    format!("sig1={params}")
                );
                let headers_again = base.build_signature_headers(&sk, Some("sig1")).unwrap();
                assert_eq!(
                    headers.signature_header_value(),
                    headers_again.signature_header_value()
                );

                let header_map = HttpSignatureHeaders::try_parse(
                    &headers.signature_header_value(),
                    &headers.signature_input_header_value(),
                )
                .unwrap();
                let received = header_map.get("sig1").unwrap();
                let received_base =
                    HttpSignatureBase::try_new(&component_lines, received.signature_params())
                        .unwrap();
                assert_eq!(received_base.as_bytes(), base.as_bytes());
                received_base
                    .verify_signature_headers(&pk, received)
                    .unwrap();
            }
        }

        fn haetae_oid(alg: &AlgorithmName) -> &'static str {
            match alg {
                AlgorithmName::Haetae2 => algorithm_oids::Haetae2,
                AlgorithmName::Haetae3 => algorithm_oids::Haetae3,
                AlgorithmName::Haetae5 => algorithm_oids::Haetae5,
                _ => unreachable!(),
            }
        }

        fn haetae_info(alg: &AlgorithmName) -> (&'static str, usize, usize, usize) {
            match alg {
                AlgorithmName::Haetae2 => (
                    "HAETAE-2",
                    mode2::SECRET_KEY_BYTES,
                    mode2::PUBLIC_KEY_BYTES,
                    mode2::SIGNATURE_BYTES,
                ),
                AlgorithmName::Haetae3 => (
                    "HAETAE-3",
                    mode3::SECRET_KEY_BYTES,
                    mode3::PUBLIC_KEY_BYTES,
                    mode3::SIGNATURE_BYTES,
                ),
                AlgorithmName::Haetae5 => (
                    "HAETAE-5",
                    mode5::SECRET_KEY_BYTES,
                    mode5::PUBLIC_KEY_BYTES,
                    mode5::SIGNATURE_BYTES,
                ),
                _ => unreachable!(),
            }
        }

        fn der_tlv(tag: u8, contents: &[u8]) -> Vec<u8> {
            let mut out = vec![tag];
            let len = contents.len();
            if len < 0x80 {
                out.push(len as u8);
            } else {
                let bytes = len.to_be_bytes();
                let first = bytes.iter().position(|&b| b != 0).unwrap();
                let len_bytes = &bytes[first..];
                out.push(0x80 | len_bytes.len() as u8);
                out.extend_from_slice(len_bytes);
            }
            out.extend_from_slice(contents);
            out
        }

        /// Expected BouncyCastle-compatible HAETAE PKCS#8 layout: the outer
        /// privateKey OCTET STRING contains a DER OCTET STRING wrapping the raw
        /// `SigningKey::as_bytes()` encoding, with no `AlgorithmIdentifier` params.
        fn expected_haetae_pkcs8_der(oid: &str, raw_sk: &[u8]) -> Vec<u8> {
            let oid_tlv = ObjectIdentifier::new_unwrap(oid).to_der().unwrap();
            let algorithm = der_tlv(0x30, &oid_tlv);
            let inner_octet = der_tlv(0x04, raw_sk);
            let outer_private_key = der_tlv(0x04, &inner_octet);
            let version = der_tlv(0x02, &[0x00]);
            let mut body = Vec::new();
            body.extend_from_slice(&version);
            body.extend_from_slice(&algorithm);
            body.extend_from_slice(&outer_private_key);
            der_tlv(0x30, &body)
        }

        /// Expected BouncyCastle-compatible HAETAE SPKI layout: the BIT STRING
        /// contains a DER OCTET STRING wrapping the raw `VerifyingKey::as_bytes()`
        /// encoding, with no `AlgorithmIdentifier` params.
        fn expected_haetae_spki_der(oid: &str, raw_pk: &[u8]) -> Vec<u8> {
            let oid_tlv = ObjectIdentifier::new_unwrap(oid).to_der().unwrap();
            let algorithm = der_tlv(0x30, &oid_tlv);
            let inner_octet = der_tlv(0x04, raw_pk);
            let mut bit_string = vec![0x00];
            bit_string.extend_from_slice(&inner_octet);
            let subject_public_key = der_tlv(0x03, &bit_string);
            let mut body = Vec::new();
            body.extend_from_slice(&algorithm);
            body.extend_from_slice(&subject_public_key);
            der_tlv(0x30, &body)
        }

        #[test]
        fn test_haetae_export_import_bc_encoding() {
            use crate::crypto::KeyIdFormat;

            let data = b"HAETAE PEM/DER round trip";
            for alg in ALGS {
                let (raw_sk, raw_pk, sig_len) = mode_keypair(&alg);
                let oid = haetae_oid(&alg);
                let expected_sk_der = expected_haetae_pkcs8_der(oid, &raw_sk);
                let expected_pk_der = expected_haetae_spki_der(oid, &raw_pk);

                let sk = SecretKey::from_bytes(&alg, &SEED).unwrap();
                let sk_raw = SecretKey::from_bytes(&alg, &raw_sk).unwrap();
                let pk = PublicKey::from_bytes(&alg, &raw_pk).unwrap();
                assert_eq!(
                    sk.haetae_signing_mode(),
                    Some(HaetaeSigningMode::Randomized)
                );
                assert_eq!(
                    sk_raw.haetae_signing_mode(),
                    Some(HaetaeSigningMode::Randomized)
                );

                assert_eq!(sk.to_der().unwrap(), expected_sk_der);
                assert_eq!(sk_raw.to_der().unwrap(), expected_sk_der);
                assert_eq!(pk.to_der().unwrap(), expected_pk_der);
                assert_eq!(
                    sk.to_pem().unwrap(),
                    pem_from_der("PRIVATE KEY", &expected_sk_der)
                );
                assert_eq!(
                    pk.to_pem().unwrap(),
                    pem_from_der("PUBLIC KEY", &expected_pk_der)
                );
                assert!(!sk.to_pem().unwrap().contains('\r'));
                assert!(!pk.to_pem().unwrap().contains('\r'));

                let pki = PrivateKeyInfo::from_der(&expected_sk_der).unwrap();
                assert_eq!(pki.algorithm.oid.to_string(), oid);
                assert!(pki.algorithm.parameters.is_none());
                assert_eq!(pki.private_key, der_tlv(0x04, &raw_sk).as_slice());
                let inner_sk = OctetStringRef::from_der(pki.private_key).unwrap();
                assert_eq!(inner_sk.as_bytes(), raw_sk.as_slice());

                let spki = SubjectPublicKeyInfoRef::from_der(&expected_pk_der).unwrap();
                assert_eq!(spki.algorithm.oid.to_string(), oid);
                assert!(spki.algorithm.parameters.is_none());
                assert_eq!(spki.subject_public_key.unused_bits(), 0);
                assert_eq!(
                    spki.subject_public_key.as_bytes().unwrap(),
                    der_tlv(0x04, &raw_pk).as_slice()
                );
                let inner_pk =
                    OctetStringRef::from_der(spki.subject_public_key.as_bytes().unwrap()).unwrap();
                assert_eq!(inner_pk.as_bytes(), raw_pk.as_slice());

                let sk_from_der = SecretKey::from_der(&alg, &expected_sk_der).unwrap();
                let sk_from_pem =
                    SecretKey::from_pem(&alg, &pem_from_der("PRIVATE KEY", &expected_sk_der))
                        .unwrap();
                let pk_from_der = PublicKey::from_der(&alg, &expected_pk_der).unwrap();
                let pk_from_pem =
                    PublicKey::from_pem(&alg, &pem_from_der("PUBLIC KEY", &expected_pk_der))
                        .unwrap();
                assert_eq!(sk_from_der.to_der().unwrap(), expected_sk_der);
                assert_eq!(sk_from_pem.to_der().unwrap(), expected_sk_der);
                assert_eq!(pk_from_der.to_der().unwrap(), expected_pk_der);
                assert_eq!(pk_from_pem.to_der().unwrap(), expected_pk_der);
                assert_eq!(
                    sk_from_der.haetae_signing_mode(),
                    Some(HaetaeSigningMode::Randomized)
                );
                assert_eq!(
                    sk_from_pem.haetae_signing_mode(),
                    Some(HaetaeSigningMode::Randomized)
                );

                for format in [KeyIdFormat::Sha256, KeyIdFormat::Sha3, KeyIdFormat::Blake3] {
                    let expected = pk.key_id_with_format(format);
                    assert_eq!(sk.public_key().key_id_with_format(format), expected);
                    assert_eq!(sk_raw.public_key().key_id_with_format(format), expected);
                    assert_eq!(
                        sk_from_der.public_key().key_id_with_format(format),
                        expected
                    );
                    assert_eq!(
                        sk_from_pem.public_key().key_id_with_format(format),
                        expected
                    );
                    assert_eq!(pk_from_der.key_id_with_format(format), expected);
                    assert_eq!(pk_from_pem.key_id_with_format(format), expected);
                }

                let signature = sk_from_pem.sign(data).unwrap();
                assert_eq!(signature.len(), sig_len);
                pk_from_der.verify(data, &signature).unwrap();
            }
        }

        #[test]
        fn test_haetae_signing_modes_and_deterministic_vectors() {
            let data = b"HAETAE deterministic signing vector";
            for alg in ALGS {
                let (raw_sk, raw_pk, sig_len) = mode_keypair(&alg);
                let expected_digest = match alg {
                    AlgorithmName::Haetae2 => {
                        "8557c91ae3a72c3ea5c937c998213b978b3ab7ff68b4f9e7d7acbd49a9c31011"
                    }
                    AlgorithmName::Haetae3 => {
                        "b1a57acc411cb0289a5a8b07721f8d310b551615abac9a9df6e7d0248fc09247"
                    }
                    AlgorithmName::Haetae5 => {
                        "b6bb694bbc0d63b8429d47910685d1072a748f9154e5a5cd3e67c2d659ea3be0"
                    }
                    _ => unreachable!(),
                };
                let pk = PublicKey::from_bytes(&alg, &raw_pk).unwrap();
                let sk = SecretKey::from_bytes(&alg, &SEED).unwrap();
                assert_eq!(
                    sk.haetae_signing_mode(),
                    Some(HaetaeSigningMode::Randomized)
                );

                let sk_det = sk
                    .clone()
                    .with_haetae_signing_mode(HaetaeSigningMode::Deterministic);
                assert_eq!(
                    sk_det.haetae_signing_mode(),
                    Some(HaetaeSigningMode::Deterministic)
                );
                let sk_det_clone = sk_det.clone();
                assert_eq!(
                    sk_det_clone.haetae_signing_mode(),
                    Some(HaetaeSigningMode::Deterministic)
                );
                assert_eq!(
                    sk.haetae_signing_mode(),
                    Some(HaetaeSigningMode::Randomized)
                );

                let signature = sk_det.sign(data).unwrap();
                let signature_again = sk_det_clone.sign(data).unwrap();
                assert_eq!(signature, signature_again);
                assert_eq!(signature.len(), sig_len);
                assert_eq!(
                    hex::encode(Sha256::digest(&signature)),
                    expected_digest,
                    "{alg:?}: deterministic signature digest changed"
                );
                pk.verify(data, &signature).unwrap();

                let sk_raw_det = SecretKey::from_bytes(&alg, &raw_sk)
                    .unwrap()
                    .with_haetae_signing_mode(HaetaeSigningMode::Deterministic);
                assert_eq!(sk_raw_det.sign(data).unwrap(), signature);

                let randomized_1 = sk.sign(data).unwrap();
                let randomized_2 = sk.sign(data).unwrap();
                assert_eq!(randomized_1.len(), sig_len);
                assert_eq!(randomized_2.len(), sig_len);
                assert_ne!(randomized_1, randomized_2);
                assert_ne!(randomized_1, signature);
                pk.verify(data, &randomized_1).unwrap();
                pk.verify(data, &randomized_2).unwrap();

                let randomized_again = sk_det
                    .clone()
                    .with_haetae_signing_mode(HaetaeSigningMode::Randomized);
                assert_eq!(
                    randomized_again.haetae_signing_mode(),
                    Some(HaetaeSigningMode::Randomized)
                );
                let signature_random = randomized_again.sign(data).unwrap();
                pk.verify(data, &signature_random).unwrap();
                assert_ne!(signature_random, signature);

                let deterministic_after_import =
                    SecretKey::from_der(&alg, &sk_det.to_der().unwrap()).unwrap();
                assert_eq!(
                    deterministic_after_import.haetae_signing_mode(),
                    Some(HaetaeSigningMode::Randomized)
                );
            }

            let ed = SecretKey::from_pem(&AlgorithmName::Ed25519, EDDSA_SECRET_KEY).unwrap();
            assert_eq!(ed.haetae_signing_mode(), None);
            let ed = ed.with_haetae_signing_mode(HaetaeSigningMode::Deterministic);
            assert_eq!(ed.haetae_signing_mode(), None);
        }

        #[test]
        fn test_haetae_upstream_interop() {
            macro_rules! check_interop {
                ($alg:expr, $mode:ident) => {{
                    let data = b"HAETAE upstream interoperability";
                    let (raw_sk, raw_pk, sig_len) = mode_keypair(&$alg);
                    let (upstream_sk, upstream_pk) =
                        kpqc_haetae::$mode::SigningKey::from_seed(&SEED);
                    assert_eq!(upstream_sk.as_bytes().as_slice(), raw_sk.as_slice());
                    assert_eq!(upstream_pk.as_bytes().as_slice(), raw_pk.as_slice());

                    let our_sk = SecretKey::from_bytes(&$alg, &SEED).unwrap();
                    let our_pk = PublicKey::from_bytes(&$alg, &raw_pk).unwrap();

                    let upstream_randomized = upstream_sk.sign(data, b"").unwrap();
                    assert_eq!(upstream_randomized.as_bytes().len(), sig_len);
                    our_pk.verify(data, upstream_randomized.as_bytes()).unwrap();

                    let our_randomized = our_sk.sign(data).unwrap();
                    let upstream_randomized_signature = kpqc_haetae::$mode::Signature::from_bytes(
                        our_randomized.as_slice().try_into().unwrap(),
                    );
                    upstream_pk
                        .verify(data, b"", &upstream_randomized_signature)
                        .unwrap();
                    assert!(
                        upstream_pk
                            .verify(data, b"context", &upstream_randomized_signature)
                            .is_err()
                    );

                    let upstream_deterministic = upstream_sk
                        .sign_with_rnd(data, b"", &[0u8; kpqc_haetae::params::SEEDBYTES])
                        .unwrap();
                    let our_deterministic = our_sk
                        .clone()
                        .with_haetae_signing_mode(HaetaeSigningMode::Deterministic)
                        .sign(data)
                        .unwrap();
                    assert_eq!(our_deterministic, upstream_deterministic.as_bytes());
                    our_pk
                        .verify(data, upstream_deterministic.as_bytes())
                        .unwrap();
                    let upstream_deterministic_signature =
                        kpqc_haetae::$mode::Signature::from_bytes(
                            our_deterministic.as_slice().try_into().unwrap(),
                        );
                    upstream_pk
                        .verify(data, b"", &upstream_deterministic_signature)
                        .unwrap();
                }};
            }

            check_interop!(AlgorithmName::Haetae2, mode2);
            check_interop!(AlgorithmName::Haetae3, mode3);
            check_interop!(AlgorithmName::Haetae5, mode5);
        }

        #[test]
        fn test_haetae_cross_mode_rejection() {
            let data = b"HAETAE cross-mode rejection";
            for alg in ALGS {
                let (raw_sk, raw_pk, _) = mode_keypair(&alg);
                let oid = haetae_oid(&alg);
                let sk_der = SecretKey::from_bytes(&alg, &SEED)
                    .unwrap()
                    .to_der()
                    .unwrap();
                let pk_der = PublicKey::from_bytes(&alg, &raw_pk)
                    .unwrap()
                    .to_der()
                    .unwrap();
                assert_eq!(sk_der, expected_haetae_pkcs8_der(oid, &raw_sk));
                let sk = SecretKey::from_bytes(&alg, &SEED).unwrap();
                let signature_det = sk
                    .clone()
                    .with_haetae_signing_mode(HaetaeSigningMode::Deterministic)
                    .sign(data)
                    .unwrap();
                let signature_rand = sk.sign(data).unwrap();

                for other in ALGS {
                    if other == alg {
                        continue;
                    }
                    let (_, other_raw_pk, _) = mode_keypair(&other);
                    let other_pk = PublicKey::from_bytes(&other, &other_raw_pk).unwrap();
                    let (label, _, _, other_sig_len) = haetae_info(&other);
                    for signature in [&signature_det, &signature_rand] {
                        let err = other_pk.verify(data, signature).unwrap_err();
                        let expected = format!(
                            "{label} signature must be {other_sig_len} bytes, got {} bytes",
                            signature.len()
                        );
                        assert!(
                            matches!(&err, HttpSigError::ParseSignatureError(message) if message == &expected),
                            "unexpected error for {alg:?} under {label}: {err:?}"
                        );
                    }
                    let err = SecretKey::from_der(&other, &sk_der).unwrap_err();
                    assert!(matches!(
                        &err,
                        HttpSigError::ParsePrivateKeyError(message) if message == "Algorithm mismatch"
                    ));
                    let err = PublicKey::from_der(&other, &pk_der).unwrap_err();
                    assert!(matches!(
                        &err,
                        HttpSigError::ParsePublicKeyError(message) if message == "Algorithm mismatch"
                    ));
                    let (label, sk_len, pk_len, _) = haetae_info(&other);
                    let err = SecretKey::from_bytes(&other, &raw_sk).unwrap_err();
                    let expected = format!(
                        "{label} private key must be a 32-byte seed or {sk_len} raw bytes, got {} bytes",
                        raw_sk.len()
                    );
                    assert!(matches!(
                        &err,
                        HttpSigError::ParsePrivateKeyError(message) if message == &expected
                    ));
                    let err = PublicKey::from_bytes(&other, &raw_pk).unwrap_err();
                    let expected = format!(
                        "{label} public key must be {pk_len} bytes, got {} bytes",
                        raw_pk.len()
                    );
                    assert!(matches!(
                        &err,
                        HttpSigError::ParsePublicKeyError(message) if message == &expected
                    ));
                }
            }
        }

        #[test]
        fn test_haetae_invalid_inputs_exact_errors() {
            let data = b"HAETAE invalid inputs";
            for alg in ALGS {
                let (raw_sk, raw_pk, sig_len) = mode_keypair(&alg);
                let (label, sk_len, pk_len, _) = haetae_info(&alg);
                let oid = haetae_oid(&alg);

                let err = SecretKey::from_bytes(&alg, &[0u8; 31]).unwrap_err();
                let expected = format!(
                    "{label} private key must be a 32-byte seed or {sk_len} raw bytes, got 31 bytes"
                );
                assert!(matches!(
                    &err,
                    HttpSigError::ParsePrivateKeyError(message) if message == &expected
                ));
                let err = SecretKey::from_bytes(&alg, &vec![0u8; sk_len - 1]).unwrap_err();
                let expected = format!(
                    "{label} private key must be a 32-byte seed or {sk_len} raw bytes, got {} bytes",
                    sk_len - 1
                );
                assert!(matches!(
                    &err,
                    HttpSigError::ParsePrivateKeyError(message) if message == &expected
                ));
                let err = PublicKey::from_bytes(&alg, &vec![0u8; pk_len - 1]).unwrap_err();
                let expected = format!(
                    "{label} public key must be {pk_len} bytes, got {} bytes",
                    pk_len - 1
                );
                assert!(matches!(
                    &err,
                    HttpSigError::ParsePublicKeyError(message) if message == &expected
                ));

                let pk = PublicKey::from_bytes(&alg, &raw_pk).unwrap();
                let sk = SecretKey::from_bytes(&alg, &SEED).unwrap();
                let signature = sk.sign(data).unwrap();
                assert_eq!(signature.len(), sig_len);
                let err = pk
                    .verify(data, &signature[..signature.len() - 1])
                    .unwrap_err();
                let expected = format!(
                    "{label} signature must be {sig_len} bytes, got {} bytes",
                    sig_len - 1
                );
                assert!(matches!(
                    &err,
                    HttpSigError::ParseSignatureError(message) if message == &expected
                ));

                // Bare raw private key in PKCS#8 (missing inner OCTET STRING).
                let bare_sk_der = pkcs8_der_with(oid, None, &raw_sk);
                assert!(SecretKey::from_der(&alg, &bare_sk_der).is_err());

                // Bare raw public key in SPKI BIT STRING (missing inner OCTET STRING).
                let bare_pk_der = spki_der_with(oid, None, &raw_pk);
                assert!(PublicKey::from_der(&alg, &bare_pk_der).is_err());

                // Correctly nested OCTET STRING carrying the wrong raw length.
                let short_sk_der = OctetStringRef::new(&raw_sk[..raw_sk.len() - 1])
                    .unwrap()
                    .to_der()
                    .unwrap();
                let der = pkcs8_der_with(oid, None, &short_sk_der);
                let err = SecretKey::from_der(&alg, &der).unwrap_err();
                let expected = format!(
                    "{label} raw private key must be {sk_len} bytes, got {} bytes",
                    sk_len - 1
                );
                assert!(matches!(
                    &err,
                    HttpSigError::ParsePrivateKeyError(message) if message == &expected
                ));
                let short_pk_der = OctetStringRef::new(&raw_pk[..raw_pk.len() - 1])
                    .unwrap()
                    .to_der()
                    .unwrap();
                let der = spki_der_with(oid, None, &short_pk_der);
                let err = PublicKey::from_der(&alg, &der).unwrap_err();
                let expected = format!(
                    "{label} public key must be {pk_len} bytes, got {} bytes",
                    pk_len - 1
                );
                assert!(matches!(
                    &err,
                    HttpSigError::ParsePublicKeyError(message) if message == &expected
                ));
                let one_byte_pk = OctetStringRef::new(&[0u8]).unwrap().to_der().unwrap();
                let der = spki_der_with(oid, None, &one_byte_pk);
                let err = PublicKey::from_der(&alg, &der).unwrap_err();
                let expected = format!("{label} public key must be {pk_len} bytes, got 1 bytes");
                assert!(matches!(
                    &err,
                    HttpSigError::ParsePublicKeyError(message) if message == &expected
                ));

                // The wrapped value must itself be a DER OCTET STRING.
                let non_octet = [0x02u8, 0x01, 0x00];
                let der = pkcs8_der_with(oid, None, &non_octet);
                let err = SecretKey::from_der(&alg, &der).unwrap_err();
                assert!(matches!(
                    &err,
                    HttpSigError::ParsePrivateKeyError(message)
                        if message.starts_with("Error decoding HAETAE private key: ")
                ));
                let der = spki_der_with(oid, None, &non_octet);
                let err = PublicKey::from_der(&alg, &der).unwrap_err();
                assert!(matches!(
                    &err,
                    HttpSigError::ParsePublicKeyError(message)
                        if message.starts_with("Error decoding HAETAE public key: ")
                ));

                // Trailing bytes after the inner OCTET STRING are rejected.
                let mut trailing_sk = OctetStringRef::new(&raw_sk).unwrap().to_der().unwrap();
                trailing_sk.push(0);
                let der = pkcs8_der_with(oid, None, &trailing_sk);
                let err = SecretKey::from_der(&alg, &der).unwrap_err();
                assert!(matches!(
                    &err,
                    HttpSigError::ParsePrivateKeyError(message)
                        if message.starts_with("Error decoding HAETAE private key: ")
                ));
                let mut trailing_pk = OctetStringRef::new(&raw_pk).unwrap().to_der().unwrap();
                trailing_pk.push(0);
                let der = spki_der_with(oid, None, &trailing_pk);
                let err = PublicKey::from_der(&alg, &der).unwrap_err();
                assert!(matches!(
                    &err,
                    HttpSigError::ParsePublicKeyError(message)
                        if message.starts_with("Error decoding HAETAE public key: ")
                ));

                // A double-wrapped OCTET STRING carries the wrong raw length.
                let inner_sk_der = OctetStringRef::new(&raw_sk).unwrap().to_der().unwrap();
                let double_wrapped = OctetStringRef::new(&inner_sk_der)
                    .unwrap()
                    .to_der()
                    .unwrap();
                let der = pkcs8_der_with(oid, None, &double_wrapped);
                let err = SecretKey::from_der(&alg, &der).unwrap_err();
                let expected = format!(
                    "{label} raw private key must be {sk_len} bytes, got {} bytes",
                    inner_sk_der.len()
                );
                assert!(matches!(
                    &err,
                    HttpSigError::ParsePrivateKeyError(message) if message == &expected
                ));

                // Trailing bytes outside the enclosing PKCS#8/SPKI structure.
                let mut trailing = expected_haetae_pkcs8_der(oid, &raw_sk);
                trailing.push(0);
                assert!(SecretKey::from_der(&alg, &trailing).is_err());
                let mut trailing = expected_haetae_spki_der(oid, &raw_pk);
                trailing.push(0);
                assert!(PublicKey::from_der(&alg, &trailing).is_err());
            }
        }
    }
}
