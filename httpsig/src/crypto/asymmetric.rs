#[cfg(feature = "mldsa-signature")]
use super::MlDsaSigningMode;
use super::{AlgorithmName, KeyIdFormat, key_id_from_bytes};
use crate::{
    error::{HttpSigError, HttpSigResult},
    trace::debug,
};
use ecdsa::{
    elliptic_curve::{PublicKey as EcPublicKey, SecretKey as EcSecretKey, sec1::ToEncodedPoint},
    signature::{DigestSigner, DigestVerifier},
};
use ed25519_compact::{PublicKey as Ed25519PublicKey, SecretKey as Ed25519SecretKey};
use p256::NistP256;
use p384::NistP384;
use pkcs8::{
    AlgorithmIdentifierRef, Document, LineEnding, ObjectIdentifier, PrivateKeyInfo,
    SubjectPublicKeyInfoRef,
    der::{
        Decode, Encode,
        asn1::{AnyRef, BitStringRef, OctetStringRef},
    },
};
use sha2::{Digest, Sha256, Sha384};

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

#[cfg(feature = "rsa-signature")]
use rsa::{
    RsaPrivateKey, RsaPublicKey,
    pkcs1::{DecodeRsaPrivateKey, DecodeRsaPublicKey, EncodeRsaPrivateKey, EncodeRsaPublicKey},
    pkcs1v15, pss,
    signature::{Keypair, RandomizedSigner, SignatureEncoding, Verifier},
};

#[allow(non_upper_case_globals, dead_code)]
/// Algorithm OIDs
mod algorithm_oids {
    /// OID for `id-ecPublicKey`, if you're curious
    pub const EC: &str = "1.2.840.10045.2.1";
    /// OID for `id-Ed25519`, if you're curious
    pub const Ed25519: &str = "1.3.101.112";
    #[cfg(feature = "rsa-signature")]
    /// OID for `id-rsaEncryption`, if you're curious
    pub const rsaEncryption: &str = "1.2.840.113549.1.1.1";
    #[cfg(feature = "mldsa-signature")]
    /// OID for `id-ml-dsa-44`
    pub const MlDsa44: &str = "2.16.840.1.101.3.4.3.17";
    #[cfg(feature = "mldsa-signature")]
    /// OID for `id-ml-dsa-65`
    pub const MlDsa65: &str = "2.16.840.1.101.3.4.3.18";
    #[cfg(feature = "mldsa-signature")]
    /// OID for `id-ml-dsa-87`
    pub const MlDsa87: &str = "2.16.840.1.101.3.4.3.19";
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

fn encode_ec_pkcs8_der(
    curve_oid: ObjectIdentifier,
    private_key: &[u8],
    public_key: &[u8],
) -> HttpSigResult<Vec<u8>> {
    let ec_private_key = sec1::EcPrivateKey {
        private_key,
        parameters: Some(sec1::EcParameters::NamedCurve(curve_oid)),
        public_key: Some(public_key),
    };
    let sec1_der = ec_private_key
        .to_der()
        .map_err(|e| HttpSigError::EncodePrivateKeyError(e.to_string()))?;
    let algorithm = AlgorithmIdentifierRef {
        oid: ObjectIdentifier::new_unwrap(algorithm_oids::EC),
        parameters: Some(AnyRef::from(&curve_oid)),
    };
    encode_pkcs8_der(algorithm, &sec1_der)
}

fn encode_ec_spki_der(curve_oid: ObjectIdentifier, public_key: &[u8]) -> HttpSigResult<Vec<u8>> {
    let algorithm = AlgorithmIdentifierRef {
        oid: ObjectIdentifier::new_unwrap(algorithm_oids::EC),
        parameters: Some(AnyRef::from(&curve_oid)),
    };
    encode_spki_der(algorithm, public_key)
}

fn encode_ed25519_pkcs8_der(seed: &[u8]) -> HttpSigResult<Vec<u8>> {
    let inner = OctetStringRef::new(seed)
        .map_err(|e| HttpSigError::EncodePrivateKeyError(e.to_string()))?
        .to_der()
        .map_err(|e| HttpSigError::EncodePrivateKeyError(e.to_string()))?;
    let algorithm = AlgorithmIdentifierRef {
        oid: ObjectIdentifier::new_unwrap(algorithm_oids::Ed25519),
        parameters: None,
    };
    encode_pkcs8_der(algorithm, &inner)
}

fn encode_ed25519_spki_der(public_key: &[u8]) -> HttpSigResult<Vec<u8>> {
    let algorithm = AlgorithmIdentifierRef {
        oid: ObjectIdentifier::new_unwrap(algorithm_oids::Ed25519),
        parameters: None,
    };
    encode_spki_der(algorithm, public_key)
}

#[cfg(feature = "rsa-signature")]
fn encode_rsa_pkcs8_der(key: &RsaPrivateKey) -> HttpSigResult<Vec<u8>> {
    let pkcs1_der = key
        .to_pkcs1_der()
        .map_err(|e| HttpSigError::EncodePrivateKeyError(e.to_string()))?;
    let algorithm = AlgorithmIdentifierRef {
        oid: ObjectIdentifier::new_unwrap(algorithm_oids::rsaEncryption),
        parameters: Some(AnyRef::NULL),
    };
    encode_pkcs8_der(algorithm, pkcs1_der.as_bytes())
}

#[cfg(feature = "rsa-signature")]
fn encode_rsa_spki_der(key: &RsaPublicKey) -> HttpSigResult<Vec<u8>> {
    let pkcs1_der = key
        .to_pkcs1_der()
        .map_err(|e| HttpSigError::EncodePublicKeyError(e.to_string()))?;
    let algorithm = AlgorithmIdentifierRef {
        oid: ObjectIdentifier::new_unwrap(algorithm_oids::rsaEncryption),
        parameters: Some(AnyRef::NULL),
    };
    encode_spki_der(algorithm, pkcs1_der.as_bytes())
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

/* -------------------------------- */
#[derive(Debug, Clone)]
/// Secret key for http signature
/// Name conventions follow [Section-6.2.2, RFC9421](https://datatracker.ietf.org/doc/html/rfc9421#section-6.2.2)
pub enum SecretKey {
    /// ecdsa-p384-sha384
    EcdsaP384Sha384(EcSecretKey<NistP384>),
    /// ecdsa-p256-sha256
    EcdsaP256Sha256(EcSecretKey<NistP256>),
    /// ed25519
    Ed25519(Ed25519SecretKey),
    #[cfg(feature = "rsa-signature")]
    /// rsa-v1_5-sha256
    RsaV1_5Sha256(pkcs1v15::SigningKey<rsa::sha2::Sha256>),
    #[cfg(feature = "rsa-signature")]
    RsaPssSha512(pss::SigningKey<rsa::sha2::Sha512>),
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
}

impl SecretKey {
    /// from plain bytes
    pub fn from_bytes(alg: &AlgorithmName, bytes: &[u8]) -> HttpSigResult<Self> {
        match alg {
            AlgorithmName::EcdsaP256Sha256 => {
                debug!("Read P256 private key");
                if bytes.len() != 32 {
                    return Err(HttpSigError::ParsePrivateKeyError(format!(
                        "ECDSA P-256 private key must be 32 bytes, got {} bytes",
                        bytes.len()
                    )));
                }
                let sk = EcSecretKey::from_slice(bytes)
                    .map_err(|e| HttpSigError::ParsePrivateKeyError(e.to_string()))?;
                Ok(Self::EcdsaP256Sha256(sk))
            }
            AlgorithmName::EcdsaP384Sha384 => {
                debug!("Read P384 private key");
                if bytes.len() != 48 {
                    return Err(HttpSigError::ParsePrivateKeyError(format!(
                        "ECDSA P-384 private key must be 48 bytes, got {} bytes",
                        bytes.len()
                    )));
                }
                let sk = EcSecretKey::from_slice(bytes)
                    .map_err(|e| HttpSigError::ParsePrivateKeyError(e.to_string()))?;
                Ok(Self::EcdsaP384Sha384(sk))
            }
            AlgorithmName::Ed25519 => {
                debug!("Read Ed25519 private key");
                if bytes.len() != 32 {
                    return Err(HttpSigError::ParsePrivateKeyError(format!(
                        "Ed25519 private key must be a 32-byte seed, got {} bytes",
                        bytes.len()
                    )));
                }
                let mut seed = [0u8; 32];
                seed.copy_from_slice(bytes);
                let key_pair =
                    ed25519_compact::KeyPair::try_from_seed(ed25519_compact::Seed::new(seed))
                        .map_err(|e| HttpSigError::ParsePrivateKeyError(e.to_string()))?;
                Ok(Self::Ed25519(key_pair.sk))
            }
            #[cfg(feature = "rsa-signature")]
            AlgorithmName::RsaV1_5Sha256 => {
                debug!("Read RSA private key");
                // read PrivateKeyInfo.private_key as RsaPrivateKey (RFC 3447), which is DER encoded RSAPrivateKey in PKCS#1
                let sk = RsaPrivateKey::from_pkcs1_der(bytes)
                    .map_err(|e| HttpSigError::ParsePrivateKeyError(e.to_string()))?;
                Ok(Self::RsaV1_5Sha256(
                    pkcs1v15::SigningKey::<rsa::sha2::Sha256>::new(sk),
                ))
            }
            #[cfg(feature = "rsa-signature")]
            AlgorithmName::RsaPssSha512 => {
                debug!("Read RSA-PSS private key");
                // read PrivateKeyInfo.private_key as RsaPrivateKey (RFC 3447), which is DER encoded RSAPrivateKey in PKCS#1
                let sk = RsaPrivateKey::from_pkcs1_der(bytes)
                    .map_err(|e| HttpSigError::ParsePrivateKeyError(e.to_string()))?;
                Ok(Self::RsaPssSha512(
                    pss::SigningKey::<rsa::sha2::Sha512>::new(sk),
                ))
            }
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
            _ => Err(HttpSigError::ParsePrivateKeyError(
                "Unsupported algorithm".to_string(),
            )),
        }
    }
    /// Parse DER-encoded private key bytes.
    ///
    /// Accepts unencrypted PKCS#8 `PrivateKeyInfo` documents for all supported
    /// algorithms. The requested algorithm must match the key's algorithm and
    /// curve.
    ///
    /// Encrypted PKCS#8 keys are not supported.
    pub fn from_der(alg: &AlgorithmName, der: &[u8]) -> HttpSigResult<Self> {
        let pki = PrivateKeyInfo::from_der(der)
            .map_err(|e| HttpSigError::ParsePrivateKeyError(e.to_string()))?;

        let sk_bytes = match pki.algorithm.oid.to_string().as_ref() {
            // ec
            algorithm_oids::EC => {
                let curve_oid = pki
                    .algorithm
                    .parameters_oid()
                    .map_err(|e| HttpSigError::ParsePrivateKeyError(e.to_string()))?;
                let algorithm_name = match curve_oid.to_string().as_ref() {
                    params_oids::Secp256r1 => AlgorithmName::EcdsaP256Sha256,
                    params_oids::Secp384r1 => AlgorithmName::EcdsaP384Sha384,
                    _ => {
                        return Err(HttpSigError::ParsePrivateKeyError(
                            "Unsupported curve".to_string(),
                        ));
                    }
                };
                if algorithm_name != *alg {
                    return Err(HttpSigError::ParsePrivateKeyError(
                        "Algorithm mismatch".to_string(),
                    ));
                }
                let ec_private = sec1::EcPrivateKey::try_from(pki.private_key).map_err(|e| {
                    HttpSigError::ParsePrivateKeyError(format!("Error decoding EcPrivateKey: {e}"))
                })?;
                if let Some(params) = ec_private.parameters {
                    if params.named_curve() != Some(curve_oid) {
                        return Err(HttpSigError::ParsePrivateKeyError(
                            "EC private key parameters do not match the PKCS#8 curve".to_string(),
                        ));
                    }
                }
                match algorithm_name {
                    AlgorithmName::EcdsaP256Sha256 => {
                        if ec_private.private_key.len() != 32 {
                            return Err(HttpSigError::ParsePrivateKeyError(format!(
                                "ECDSA P-256 private key must be 32 bytes, got {} bytes",
                                ec_private.private_key.len()
                            )));
                        }
                        let key = EcSecretKey::<NistP256>::from_slice(ec_private.private_key)
                            .map_err(|e| HttpSigError::ParsePrivateKeyError(e.to_string()))?;
                        if let Some(pub_bytes) = ec_private.public_key {
                            let supplied = EcPublicKey::<NistP256>::from_sec1_bytes(pub_bytes)
                                .map_err(|e| {
                                    HttpSigError::ParsePrivateKeyError(format!(
                                        "Invalid EC public key in ECPrivateKey: {e}"
                                    ))
                                })?;
                            if supplied != key.public_key() {
                                return Err(HttpSigError::ParsePrivateKeyError(
                                    "EC public key in ECPrivateKey does not match its private key"
                                        .to_string(),
                                ));
                            }
                        }
                        return Ok(Self::EcdsaP256Sha256(key));
                    }
                    AlgorithmName::EcdsaP384Sha384 => {
                        if ec_private.private_key.len() != 48 {
                            return Err(HttpSigError::ParsePrivateKeyError(format!(
                                "ECDSA P-384 private key must be 48 bytes, got {} bytes",
                                ec_private.private_key.len()
                            )));
                        }
                        let key = EcSecretKey::<NistP384>::from_slice(ec_private.private_key)
                            .map_err(|e| HttpSigError::ParsePrivateKeyError(e.to_string()))?;
                        if let Some(pub_bytes) = ec_private.public_key {
                            let supplied = EcPublicKey::<NistP384>::from_sec1_bytes(pub_bytes)
                                .map_err(|e| {
                                    HttpSigError::ParsePrivateKeyError(format!(
                                        "Invalid EC public key in ECPrivateKey: {e}"
                                    ))
                                })?;
                            if supplied != key.public_key() {
                                return Err(HttpSigError::ParsePrivateKeyError(
                                    "EC public key in ECPrivateKey does not match its private key"
                                        .to_string(),
                                ));
                            }
                        }
                        return Ok(Self::EcdsaP384Sha384(key));
                    }
                    _ => unreachable!(),
                }
            }
            // ed25519
            algorithm_oids::Ed25519 => {
                // assert algorithm
                if AlgorithmName::Ed25519 != *alg {
                    return Err(HttpSigError::ParsePrivateKeyError(
                        "Algorithm mismatch".to_string(),
                    ));
                }
                if pki.algorithm.parameters.is_some() {
                    return Err(HttpSigError::ParsePrivateKeyError(
                        "Ed25519 AlgorithmIdentifier must not contain parameters".to_string(),
                    ));
                }
                let inner = OctetStringRef::from_der(pki.private_key).map_err(|e| {
                    HttpSigError::ParsePrivateKeyError(format!(
                        "Error decoding Ed25519 private key: {e}"
                    ))
                })?;
                inner.as_bytes()
            }
            // rsa
            #[cfg(feature = "rsa-signature")]
            algorithm_oids::rsaEncryption => {
                // assert algorithm
                match alg {
                    AlgorithmName::RsaV1_5Sha256 | AlgorithmName::RsaPssSha512 => {}
                    _ => {
                        return Err(HttpSigError::ParsePrivateKeyError(
                            "Algorithm mismatch".to_string(),
                        ));
                    }
                }
                if pki.algorithm.parameters != Some(AnyRef::NULL) {
                    return Err(HttpSigError::ParsePrivateKeyError(
                        "RSA AlgorithmIdentifier parameters must be NULL".to_string(),
                    ));
                }
                pki.private_key
            }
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
        };
        Self::from_der(alg, doc.as_bytes())
    }

    /// Encode the private key as an unencrypted PKCS#8 DER document.
    ///
    /// - ECDSA keys use the EC OID with named-curve parameters and a SEC1
    ///   `ECPrivateKey` payload containing the uncompressed public key.
    /// - Ed25519 keys use the RFC 8410 nested `OCTET STRING` seed encoding.
    /// - RSA keys use standard PKCS#8 with a PKCS#1 `RSAPrivateKey` payload.
    /// - ML-DSA keys use the RFC 9881 seed-only PKCS#8 encoding.
    pub fn to_der(&self) -> HttpSigResult<Vec<u8>> {
        match self {
            Self::EcdsaP256Sha256(key) => {
                let curve_oid = ObjectIdentifier::new_unwrap(params_oids::Secp256r1);
                let private_key = key.to_bytes();
                let public_key = key.public_key();
                let public_key = public_key.to_encoded_point(false);
                encode_ec_pkcs8_der(curve_oid, &private_key, public_key.as_bytes())
            }
            Self::EcdsaP384Sha384(key) => {
                let curve_oid = ObjectIdentifier::new_unwrap(params_oids::Secp384r1);
                let private_key = key.to_bytes();
                let public_key = key.public_key();
                let public_key = public_key.to_encoded_point(false);
                encode_ec_pkcs8_der(curve_oid, &private_key, public_key.as_bytes())
            }
            Self::Ed25519(key) => {
                let seed = key.seed();
                encode_ed25519_pkcs8_der(&seed[..])
            }
            #[cfg(feature = "rsa-signature")]
            Self::RsaV1_5Sha256(key) => encode_rsa_pkcs8_der(key.as_ref()),
            #[cfg(feature = "rsa-signature")]
            Self::RsaPssSha512(key) => encode_rsa_pkcs8_der(key.as_ref()),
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
            Self::EcdsaP256Sha256(key) => PublicKey::EcdsaP256Sha256(key.public_key()),
            Self::EcdsaP384Sha384(key) => PublicKey::EcdsaP384Sha384(key.public_key()),
            Self::Ed25519(key) => PublicKey::Ed25519(key.public_key()),
            #[cfg(feature = "rsa-signature")]
            Self::RsaV1_5Sha256(key) => PublicKey::RsaV1_5Sha256(key.verifying_key()),
            #[cfg(feature = "rsa-signature")]
            Self::RsaPssSha512(key) => PublicKey::RsaPssSha512(key.verifying_key()),
            #[cfg(feature = "mldsa-signature")]
            Self::MlDsa44 { key, .. } => PublicKey::MlDsa44(key.verifying_key()),
            #[cfg(feature = "mldsa-signature")]
            Self::MlDsa65 { key, .. } => PublicKey::MlDsa65(key.verifying_key()),
            #[cfg(feature = "mldsa-signature")]
            Self::MlDsa87 { key, .. } => PublicKey::MlDsa87(key.verifying_key()),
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
}

impl super::SigningKey for SecretKey {
    /// Sign data
    fn sign(&self, data: &[u8]) -> HttpSigResult<Vec<u8>> {
        match &self {
            Self::EcdsaP256Sha256(sk) => {
                debug!("Sign EcdsaP256Sha256");
                let sk = ecdsa::SigningKey::from(sk);
                let mut digest = <Sha256 as Digest>::new();
                digest.update(data);
                let sig: ecdsa::Signature<NistP256> = sk.sign_digest(digest);
                Ok(sig.to_bytes().to_vec())
            }
            Self::EcdsaP384Sha384(sk) => {
                debug!("Sign EcdsaP384Sha384");
                let sk = ecdsa::SigningKey::from(sk);
                let mut digest = <Sha384 as Digest>::new();
                digest.update(data);
                let sig: ecdsa::Signature<NistP384> = sk.sign_digest(digest);
                Ok(sig.to_bytes().to_vec())
            }
            Self::Ed25519(sk) => {
                debug!("Sign Ed25519");
                let sig = sk.sign(data, Some(ed25519_compact::Noise::default()));
                Ok(sig.as_ref().to_vec())
            }
            #[cfg(feature = "rsa-signature")]
            Self::RsaV1_5Sha256(sk) => {
                debug!("Sign RsaV1_5Sha256");
                let sig = sk.sign_with_rng(&mut rand::rng(), data);
                Ok(sig.to_vec())
            }
            #[cfg(feature = "rsa-signature")]
            Self::RsaPssSha512(sk) => {
                debug!("Sign RsaPssSha512");
                let sig = sk.sign_with_rng(&mut rand::rng(), data);
                Ok(sig.to_vec())
            }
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
    /// ecdsa-p256-sha256
    EcdsaP256Sha256(EcPublicKey<NistP256>),
    /// ecdsa-p384-sha384
    EcdsaP384Sha384(EcPublicKey<NistP384>),
    /// ed25519
    Ed25519(Ed25519PublicKey),
    #[cfg(feature = "rsa-signature")]
    /// rsa-v1_5-sha256
    RsaV1_5Sha256(pkcs1v15::VerifyingKey<rsa::sha2::Sha256>),
    #[cfg(feature = "rsa-signature")]
    /// rsa-pss-sha512
    RsaPssSha512(pss::VerifyingKey<rsa::sha2::Sha512>),
    #[cfg(feature = "mldsa-signature")]
    /// ml-dsa-44
    MlDsa44(MlDsaVerifyingKey<MlDsa44>),
    #[cfg(feature = "mldsa-signature")]
    /// ml-dsa-65
    MlDsa65(MlDsaVerifyingKey<MlDsa65>),
    #[cfg(feature = "mldsa-signature")]
    /// ml-dsa-87
    MlDsa87(MlDsaVerifyingKey<MlDsa87>),
}

impl PublicKey {
    /// from plain bytes
    pub fn from_bytes(alg: &AlgorithmName, bytes: &[u8]) -> HttpSigResult<Self> {
        match alg {
            AlgorithmName::EcdsaP256Sha256 => {
                debug!("Read P256 public key");
                let pk = EcPublicKey::from_sec1_bytes(bytes)
                    .map_err(|e| HttpSigError::ParsePublicKeyError(e.to_string()))?;
                Ok(Self::EcdsaP256Sha256(pk))
            }
            AlgorithmName::EcdsaP384Sha384 => {
                debug!("Read P384 public key");
                let pk = EcPublicKey::from_sec1_bytes(bytes)
                    .map_err(|e| HttpSigError::ParsePublicKeyError(e.to_string()))?;
                Ok(Self::EcdsaP384Sha384(pk))
            }
            AlgorithmName::Ed25519 => {
                debug!("Read Ed25519 public key");
                let pk = ed25519_compact::PublicKey::from_slice(bytes)
                    .map_err(|e| HttpSigError::ParsePublicKeyError(e.to_string()))?;
                Ok(Self::Ed25519(pk))
            }
            #[cfg(feature = "rsa-signature")]
            AlgorithmName::RsaV1_5Sha256 => {
                debug!("Read RSA public key");
                // read RsaPublicKey in PKCS#1 DER format
                let pk = RsaPublicKey::from_pkcs1_der(bytes)
                    .map_err(|e| HttpSigError::ParsePublicKeyError(e.to_string()))?;
                Ok(Self::RsaV1_5Sha256(pkcs1v15::VerifyingKey::new(pk)))
            }
            #[cfg(feature = "rsa-signature")]
            AlgorithmName::RsaPssSha512 => {
                debug!("Read RSA-PSS public key");
                // read RsaPublicKey in PKCS#1 DER format
                let pk = RsaPublicKey::from_pkcs1_der(bytes)
                    .map_err(|e| HttpSigError::ParsePublicKeyError(e.to_string()))?;
                Ok(Self::RsaPssSha512(pss::VerifyingKey::new(pk)))
            }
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
            _ => Err(HttpSigError::ParsePublicKeyError(
                "Unsupported algorithm".to_string(),
            )),
        }
    }

    /// Parse DER-encoded public key bytes.
    ///
    /// Accepts X.509 `SubjectPublicKeyInfo` documents for all supported
    /// asymmetric algorithms. The requested algorithm must match the encoded
    /// key and curve.
    pub fn from_der(alg: &AlgorithmName, der: &[u8]) -> HttpSigResult<Self> {
        let spki_ref = SubjectPublicKeyInfoRef::from_der(der).map_err(|e| {
            HttpSigError::ParsePublicKeyError(format!("Error decoding SubjectPublicKeyInfo: {e}"))
        })?;

        let pk_bytes = match spki_ref.algorithm.oid.to_string().as_ref() {
            // ec
            algorithm_oids::EC => {
                let param = spki_ref
                    .algorithm
                    .parameters_oid()
                    .map_err(|e| HttpSigError::ParsePublicKeyError(e.to_string()))?;
                let algorithm_name = match param.to_string().as_ref() {
                    params_oids::Secp256r1 => AlgorithmName::EcdsaP256Sha256,
                    params_oids::Secp384r1 => AlgorithmName::EcdsaP384Sha384,
                    _ => {
                        return Err(HttpSigError::ParsePublicKeyError(
                            "Unsupported curve".to_string(),
                        ));
                    }
                };
                // assert algorithm
                if algorithm_name != *alg {
                    return Err(HttpSigError::ParsePublicKeyError(
                        "Algorithm mismatch".to_string(),
                    ));
                }
                spki_ref.subject_public_key.as_bytes().ok_or_else(|| {
                    HttpSigError::ParsePublicKeyError("Invalid public key".to_string())
                })?
            }
            // ed25519
            algorithm_oids::Ed25519 => {
                // assert algorithm
                if AlgorithmName::Ed25519 != *alg {
                    return Err(HttpSigError::ParsePublicKeyError(
                        "Algorithm mismatch".to_string(),
                    ));
                }
                if spki_ref.algorithm.parameters.is_some() {
                    return Err(HttpSigError::ParsePublicKeyError(
                        "Ed25519 AlgorithmIdentifier must not contain parameters".to_string(),
                    ));
                }
                spki_ref.subject_public_key.as_bytes().ok_or_else(|| {
                    HttpSigError::ParsePublicKeyError("Invalid public key".to_string())
                })?
            }
            // rsa
            #[cfg(feature = "rsa-signature")]
            algorithm_oids::rsaEncryption => {
                match alg {
                    AlgorithmName::RsaV1_5Sha256 | AlgorithmName::RsaPssSha512 => {}
                    _ => {
                        return Err(HttpSigError::ParsePublicKeyError(
                            "Algorithm mismatch".to_string(),
                        ));
                    }
                }
                if spki_ref.algorithm.parameters != Some(AnyRef::NULL) {
                    return Err(HttpSigError::ParsePublicKeyError(
                        "RSA AlgorithmIdentifier parameters must be NULL".to_string(),
                    ));
                }
                spki_ref.subject_public_key.as_bytes().ok_or_else(|| {
                    HttpSigError::ParsePublicKeyError("Invalid public key".to_string())
                })?
            }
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
    /// Accepts unencrypted `PUBLIC KEY` SubjectPublicKeyInfo PEM. The payload is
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
    /// - ECDSA keys use the EC OID with named-curve parameters and the
    ///   uncompressed SEC1 point in the `BIT STRING`.
    /// - Ed25519 keys use the RFC 8410 raw 32-byte key.
    /// - RSA keys use standard SPKI with a PKCS#1 `RSAPublicKey` payload.
    /// - ML-DSA keys use RFC 9881 SubjectPublicKeyInfo.
    pub fn to_der(&self) -> HttpSigResult<Vec<u8>> {
        match self {
            Self::EcdsaP256Sha256(key) => {
                let curve_oid = ObjectIdentifier::new_unwrap(params_oids::Secp256r1);
                let point = key.to_encoded_point(false);
                encode_ec_spki_der(curve_oid, point.as_bytes())
            }
            Self::EcdsaP384Sha384(key) => {
                let curve_oid = ObjectIdentifier::new_unwrap(params_oids::Secp384r1);
                let point = key.to_encoded_point(false);
                encode_ec_spki_der(curve_oid, point.as_bytes())
            }
            Self::Ed25519(key) => encode_ed25519_spki_der(key.as_ref()),
            #[cfg(feature = "rsa-signature")]
            Self::RsaV1_5Sha256(key) => encode_rsa_spki_der(key.as_ref()),
            #[cfg(feature = "rsa-signature")]
            Self::RsaPssSha512(key) => encode_rsa_spki_der(key.as_ref()),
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
        }
    }

    /// Encode the public key as a `PUBLIC KEY` SubjectPublicKeyInfo PEM string.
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
            Self::EcdsaP256Sha256(pk) => {
                debug!("Verify EcdsaP256Sha256");
                let signature = ecdsa::Signature::<NistP256>::from_slice(signature)
                    .map_err(|e| HttpSigError::ParseSignatureError(e.to_string()))?;
                let vk = ecdsa::VerifyingKey::from(pk);
                let mut digest = <Sha256 as Digest>::new();
                digest.update(data);
                vk.verify_digest(digest, &signature)
                    .map_err(|e| HttpSigError::InvalidSignature(e.to_string()))
            }
            Self::EcdsaP384Sha384(pk) => {
                debug!("Verify EcdsaP384Sha384");
                let signature = ecdsa::Signature::<NistP384>::from_slice(signature)
                    .map_err(|e| HttpSigError::ParseSignatureError(e.to_string()))?;
                let vk = ecdsa::VerifyingKey::from(pk);
                let mut digest = <Sha384 as Digest>::new();
                digest.update(data);
                vk.verify_digest(digest, &signature)
                    .map_err(|e| HttpSigError::InvalidSignature(e.to_string()))
            }
            Self::Ed25519(pk) => {
                debug!("Verify Ed25519");
                let sig = ed25519_compact::Signature::from_slice(signature)
                    .map_err(|e| HttpSigError::ParseSignatureError(e.to_string()))?;
                pk.verify(data, &sig)
                    .map_err(|e| HttpSigError::InvalidSignature(e.to_string()))
            }
            #[cfg(feature = "rsa-signature")]
            Self::RsaV1_5Sha256(pk) => {
                debug!("Verify RsaV1_5Sha256");
                let sig = pkcs1v15::Signature::try_from(signature)
                    .map_err(|e| HttpSigError::ParseSignatureError(e.to_string()))?;
                pk.verify(data, &sig)
                    .map_err(|e| HttpSigError::InvalidSignature(e.to_string()))
            }
            #[cfg(feature = "rsa-signature")]
            Self::RsaPssSha512(pk) => {
                debug!("Verify RsaPssSha512");
                let sig = pss::Signature::try_from(signature)
                    .map_err(|e| HttpSigError::ParseSignatureError(e.to_string()))?;
                pk.verify(data, &sig)
                    .map_err(|e| HttpSigError::InvalidSignature(e.to_string()))
            }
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
        }
    }

    /// Create a key id by hashing the public key bytes with the given format, then encoding in base64
    /// - For ECDSA keys, use the uncompressed SEC1 encoding of the public key point as the byte representation.
    /// - For Ed25519 keys, use the raw 32-byte public key.
    /// - For RSA keys, use the DER encoding of the `RSAPublicKey` structure in PKCS#1 format.
    /// - For ML-DSA keys, use the raw `pkEncode` public key bytes.
    fn key_id_with_format(&self, format: KeyIdFormat) -> String {
        let bytes = match self {
            Self::EcdsaP256Sha256(vk) => vk.to_encoded_point(true).as_bytes().to_vec(),
            Self::EcdsaP384Sha384(vk) => vk.to_encoded_point(true).as_bytes().to_vec(),
            Self::Ed25519(vk) => vk.as_ref().to_vec(),
            #[cfg(feature = "rsa-signature")]
            Self::RsaV1_5Sha256(vk) => vk
                .as_ref()
                .to_pkcs1_der()
                .map(|der| der.as_bytes().to_vec())
                .unwrap_or_else(|_| b"rsa-der-serialization-failed".to_vec()),
            #[cfg(feature = "rsa-signature")]
            Self::RsaPssSha512(vk) => vk
                .as_ref()
                .to_pkcs1_der()
                .map(|der| der.as_bytes().to_vec())
                .unwrap_or_else(|_| b"rsa-der-serialization-failed".to_vec()),
            #[cfg(feature = "mldsa-signature")]
            Self::MlDsa44(vk) => vk.encode().to_vec(),
            #[cfg(feature = "mldsa-signature")]
            Self::MlDsa65(vk) => vk.encode().to_vec(),
            #[cfg(feature = "mldsa-signature")]
            Self::MlDsa87(vk) => vk.encode().to_vec(),
        };
        key_id_from_bytes(&bytes, format)
    }

    /// Get the algorithm name
    fn alg(&self) -> AlgorithmName {
        match self {
            Self::EcdsaP256Sha256(_) => AlgorithmName::EcdsaP256Sha256,
            Self::EcdsaP384Sha384(_) => AlgorithmName::EcdsaP384Sha384,
            Self::Ed25519(_) => AlgorithmName::Ed25519,
            #[cfg(feature = "rsa-signature")]
            Self::RsaV1_5Sha256(_) => AlgorithmName::RsaV1_5Sha256,
            #[cfg(feature = "rsa-signature")]
            Self::RsaPssSha512(_) => AlgorithmName::RsaPssSha512,
            #[cfg(feature = "mldsa-signature")]
            Self::MlDsa44(_) => AlgorithmName::MlDsa44,
            #[cfg(feature = "mldsa-signature")]
            Self::MlDsa65(_) => AlgorithmName::MlDsa65,
            #[cfg(feature = "mldsa-signature")]
            Self::MlDsa87(_) => AlgorithmName::MlDsa87,
        }
    }
}

#[cfg(test)]
mod tests {
    use p256::elliptic_curve::group::GroupEncoding;

    use super::*;
    use std::matches;

    const P256_SECRET_KEY: &str = r"-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgv7zxW56ojrWwmSo1
4uOdbVhUfj9Jd+5aZIB9u8gtWnihRANCAARGYsMe0CT6pIypwRvoJlLNs4+cTh2K
L7fUNb5i6WbKxkpAoO+6T3pMBG5Yw7+8NuGTvvtrZAXduA2giPxQ8zCf
-----END PRIVATE KEY-----
";
    const P256_PUBLIC_KEY: &str = r"-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAERmLDHtAk+qSMqcEb6CZSzbOPnE4d
ii+31DW+YulmysZKQKDvuk96TARuWMO/vDbhk777a2QF3bgNoIj8UPMwnw==
-----END PUBLIC KEY-----
";
    const P384_SECRET_KEY: &str = r"-----BEGIN PRIVATE KEY-----
MIG2AgEAMBAGByqGSM49AgEGBSuBBAAiBIGeMIGbAgEBBDCPYbeLLlIQKUzVyVGH
MeuFp/9o2Lr+4GrI3bsbHuViMMceiuM+8xqzFCSm4Ltl5UyhZANiAARKg3yM+Ltx
n4ZptF3hI6Q167crEtPRklCEsRTyWUqy+VrrnM5LU/+fqxVbyniBZHd4vmQVYtjF
xsv8P3DpjvpKJZqFfVdIr2ZR+kYDKHwIruIF9fCPawAH2tnbuc3xEzQ=
-----END PRIVATE KEY-----
";
    const P384_PUBLIC_KEY: &str = r"-----BEGIN PUBLIC KEY-----
MHYwEAYHKoZIzj0CAQYFK4EEACIDYgAESoN8jPi7cZ+GabRd4SOkNeu3KxLT0ZJQ
hLEU8llKsvla65zOS1P/n6sVW8p4gWR3eL5kFWLYxcbL/D9w6Y76SiWahX1XSK9m
UfpGAyh8CK7iBfXwj2sAB9rZ27nN8RM0
-----END PUBLIC KEY-----
";

    const EDDSA_SECRET_KEY: &str = r"-----BEGIN PRIVATE KEY-----
MC4CAQAwBQYDK2VwBCIEIDSHAE++q1BP7T8tk+mJtS+hLf81B0o6CFyWgucDFN/C
-----END PRIVATE KEY-----
";
    const EDDSA_PUBLIC_KEY: &str = r"-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEA1ixMQcxO46PLlgQfYS46ivFd+n0CcDHSKUnuhm3i1O0=
-----END PUBLIC KEY-----
";

    #[cfg(feature = "rsa-signature")]
    const RSA2048_SECRET_KEY: &str = r"-----BEGIN PRIVATE KEY-----
MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQCrjtdIxemmmL9V
wfp7qqwytfRDZqQM6XNWcAi3x+j5dHFFIKKWQktJ7eCTRYQrBwjQs5sb0ieNUYwQ
vTIH53z9PqKl1bCIk/6Pago2JNBQAUP9DSs+zcYYC1TYwPM12mxIqz6tHVBabBuG
49OoqWGgU4J5YkXvjyNFPVK1+dePLalm4/jUJb4VpbppN5NQ9qaqRTB3vQPW9i3D
uy2hefxh7FGfKx9BwrtKcV4JmjN9IjPpdjZTex/8GF3eIiePkHIJS88w8lkC4F03
06EuaMRs6KyWpj1aof+LvMG6iIRAigc0K//4tTwfKALRky4tW9JAYe3cFACDulu2
VXKGatq1AgMBAAECggEAH/cOb9XIci0VwXHSLQag7RXv/Dr8qBc7UUiwpyWNaCVl
EX9CLAMQKiczZ91VAftejhxY8zcV/YPLODc4QjbEmB76iTGmodwJW0lju7DiS3Xg
6B5zB1Gp7kL2PSi+aDNZZ7TYicLjfOWVv21lu5BLy2aj8d/4rekapkUFyzhRDLEk
E9/mvztCrLjLXMS6SFXY/rjfwckBT/tACbmgHInzRcoyX75FYyGtOc3w1S1tXEM8
7j/7EHZf+mNcHlpV5OMw+StVfl1Qwx8eJ9ZW1TmZEoysRe4zj/ej7+wTBSAC7AoA
UVB6G8hVU1NP+KD7Z9/6SvfJGvj8yR1HdBE5BZ54JQKBgQDfkpDEH4EH0pRSd867
nrijAwnqd4xdP11aOwgrrppxavUWAmd3vmki8k4O3ghkz8MtNd+bTcZNKcl4ioS3
boFA++wZQuzPBu6dbwlM9QX0VyzKAmGITrcnFrxCk3k8d6r9DzTVrzY8oK7nvo+1
n9QYtlBs/SyJZl4McEOCV0fsowKBgQDEcO6KkwQPt//Qm6Qb1ImrQQ1kgvOu77iG
R5Gn/FkURJvy+I4g9ANRXmHFTcdMSIS3dzY5Zr4kwa0UYJ/ivQ5QYwzYISiW3kgj
jmoLhxfWOXaO+vGNBXoZb5JkKrT2pnLlbbeiHaur6jfg20T2w2whts4vJ8aI6V3k
HagrXuz4xwKBgQDWhMhZFq109w4QTxrTFYmuCAVkr07ETj9hi5DccQ2J1AnUE3x5
/f7dZEeXpl3BdUSeRboHR0oF0hmZirerVeG5m7+/wWJ9hvY/o0H2UIhlGZxFPKGe
64B7hiofa2eBqIUtiYC1pAfTho4smMFFkVUuXQiwewBX2hxVrQZpsxu1JwKBgEwH
fXuqvPase1ks9A5Fa2cZzWoqeNArPdrS1mAS/hMnHsiiRLgiWSpkAilQGiO/KYas
oBMFXfBx+WAaqacjDugz/eOkqcYCkB8a3pZJmgMyyF08aMLw7LntgdY85T9VWsDL
fzhCjZADHc9sbjunlTFTRGfh2ChjUhCZHd5zZfo/AoGBANk7kXrHZlAsmEEoeA8R
yVpIaTIu64SzCsn4lWzh02zuSB20uNzYdNYBkHT/JHMvV4ctxjAXjDWI8aYzHaHY
KDYy4jUp2TeTPBpqwS24KzFaFx0y2U99TWrzt6sQJr7Y9NlR7S0znc/L7wwFobjr
XVdlU40OaPP7xs0er/tWVAPY
-----END PRIVATE KEY-----";

    #[cfg(feature = "rsa-signature")]
    const RSA2048_PUBLIC_KEY: &str = r"-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAq47XSMXpppi/VcH6e6qs
MrX0Q2akDOlzVnAIt8fo+XRxRSCilkJLSe3gk0WEKwcI0LObG9InjVGMEL0yB+d8
/T6ipdWwiJP+j2oKNiTQUAFD/Q0rPs3GGAtU2MDzNdpsSKs+rR1QWmwbhuPTqKlh
oFOCeWJF748jRT1StfnXjy2pZuP41CW+FaW6aTeTUPamqkUwd70D1vYtw7stoXn8
YexRnysfQcK7SnFeCZozfSIz6XY2U3sf/Bhd3iInj5ByCUvPMPJZAuBdN9OhLmjE
bOislqY9WqH/i7zBuoiEQIoHNCv/+LU8HygC0ZMuLVvSQGHt3BQAg7pbtlVyhmra
tQIDAQAB
-----END PUBLIC KEY-----";

    #[test]
    fn test_from_bytes() {
        let ed25519_kp = ed25519_compact::KeyPair::from_seed(ed25519_compact::Seed::default());
        let ed25519_sk = ed25519_kp.sk.seed().to_vec();
        let ed25519_pk = ed25519_kp.pk.as_ref();
        let sk = SecretKey::from_bytes(&AlgorithmName::Ed25519, &ed25519_sk).unwrap();
        assert!(matches!(sk, SecretKey::Ed25519(_)));
        let pk = PublicKey::from_bytes(&AlgorithmName::Ed25519, ed25519_pk).unwrap();
        assert!(matches!(pk, PublicKey::Ed25519(_)));

        let mut rng = rand_085::thread_rng();
        let es256_sk = p256::ecdsa::SigningKey::random(&mut rng);
        let es256_pk = es256_sk.verifying_key();
        let sk = SecretKey::from_bytes(
            &AlgorithmName::EcdsaP256Sha256,
            es256_sk.to_bytes().as_ref(),
        )
        .unwrap();
        assert!(matches!(sk, SecretKey::EcdsaP256Sha256(_)));
        let pk_bytes = es256_pk.as_affine().to_bytes();
        let pk = PublicKey::from_bytes(&AlgorithmName::EcdsaP256Sha256, pk_bytes.as_ref()).unwrap();
        assert!(matches!(pk, PublicKey::EcdsaP256Sha256(_)));
    }

    #[test]
    fn test_from_pem() {
        let sk = SecretKey::from_pem(&AlgorithmName::EcdsaP256Sha256, P256_SECRET_KEY).unwrap();
        assert!(matches!(sk, SecretKey::EcdsaP256Sha256(_)));
        let pk = PublicKey::from_pem(&AlgorithmName::EcdsaP256Sha256, P256_PUBLIC_KEY).unwrap();
        assert!(matches!(pk, PublicKey::EcdsaP256Sha256(_)));

        let sk = SecretKey::from_pem(&AlgorithmName::EcdsaP384Sha384, P384_SECRET_KEY).unwrap();
        assert!(matches!(sk, SecretKey::EcdsaP384Sha384(_)));
        let pk = PublicKey::from_pem(&AlgorithmName::EcdsaP384Sha384, P384_PUBLIC_KEY).unwrap();
        assert!(matches!(pk, PublicKey::EcdsaP384Sha384(_)));

        let sk = SecretKey::from_pem(&AlgorithmName::Ed25519, EDDSA_SECRET_KEY).unwrap();
        assert!(matches!(sk, SecretKey::Ed25519(_)));
        let pk = PublicKey::from_pem(&AlgorithmName::Ed25519, EDDSA_PUBLIC_KEY).unwrap();
        assert!(matches!(pk, PublicKey::Ed25519(_)));
    }

    #[cfg(feature = "rsa-signature")]
    #[test]
    fn test_from_pem_rsa() {
        let sk = SecretKey::from_pem(&AlgorithmName::RsaV1_5Sha256, RSA2048_SECRET_KEY).unwrap();
        assert!(matches!(sk, SecretKey::RsaV1_5Sha256(_)));
        let pk = PublicKey::from_pem(&AlgorithmName::RsaV1_5Sha256, RSA2048_PUBLIC_KEY).unwrap();
        assert!(matches!(pk, PublicKey::RsaV1_5Sha256(_)));

        let sk = SecretKey::from_pem(&AlgorithmName::RsaPssSha512, RSA2048_SECRET_KEY).unwrap();
        assert!(matches!(sk, SecretKey::RsaPssSha512(_)));
        let pk = PublicKey::from_pem(&AlgorithmName::RsaPssSha512, RSA2048_PUBLIC_KEY).unwrap();
        assert!(matches!(pk, PublicKey::RsaPssSha512(_)));
    }

    #[test]
    fn test_sign_verify() {
        use super::super::{SigningKey, VerifyingKey};
        let sk = SecretKey::from_pem(&AlgorithmName::EcdsaP256Sha256, P256_SECRET_KEY).unwrap();
        let pk = PublicKey::from_pem(&AlgorithmName::EcdsaP256Sha256, P256_PUBLIC_KEY).unwrap();
        let data = b"hello world";
        let signature = sk.sign(data).unwrap();
        pk.verify(data, &signature).unwrap();
        assert!(pk.verify(b"hello", &signature).is_err());

        let sk = SecretKey::from_pem(&AlgorithmName::EcdsaP384Sha384, P384_SECRET_KEY).unwrap();
        let pk = PublicKey::from_pem(&AlgorithmName::EcdsaP384Sha384, P384_PUBLIC_KEY).unwrap();
        let data = b"hello world";
        let signature = sk.sign(data).unwrap();
        pk.verify(data, &signature).unwrap();
        assert!(pk.verify(b"hello", &signature).is_err());

        let sk = SecretKey::from_pem(&AlgorithmName::Ed25519, EDDSA_SECRET_KEY).unwrap();
        let pk = PublicKey::from_pem(&AlgorithmName::Ed25519, EDDSA_PUBLIC_KEY).unwrap();
        let data = b"hello world";
        let signature = sk.sign(data).unwrap();
        pk.verify(data, &signature).unwrap();
        assert!(pk.verify(b"hello", &signature).is_err());
    }

    #[cfg(feature = "rsa-signature")]
    #[test]
    fn test_sign_verify_rsa() {
        use super::super::{SigningKey, VerifyingKey};
        let sk = SecretKey::from_pem(&AlgorithmName::RsaV1_5Sha256, RSA2048_SECRET_KEY).unwrap();
        let pk = PublicKey::from_pem(&AlgorithmName::RsaV1_5Sha256, RSA2048_PUBLIC_KEY).unwrap();
        let data = b"hello world";
        let signature = sk.sign(data).unwrap();
        pk.verify(data, &signature).unwrap();
        assert!(pk.verify(b"hello", &signature).is_err());

        let sk = SecretKey::from_pem(&AlgorithmName::RsaPssSha512, RSA2048_SECRET_KEY).unwrap();
        let pk = PublicKey::from_pem(&AlgorithmName::RsaPssSha512, RSA2048_PUBLIC_KEY).unwrap();
        let data = b"hello world";
        let signature = sk.sign(data).unwrap();
        pk.verify(data, &signature).unwrap();
        assert!(pk.verify(b"hello", &signature).is_err());
    }

    #[test]
    fn test_kid() -> HttpSigResult<()> {
        use super::super::{KeyIdFormat, VerifyingKey};
        let sk = SecretKey::from_pem(&AlgorithmName::EcdsaP256Sha256, P256_SECRET_KEY)?;
        let pk = PublicKey::from_pem(&AlgorithmName::EcdsaP256Sha256, P256_PUBLIC_KEY)?;
        assert_eq!(sk.public_key().key_id(), pk.key_id());
        assert_eq!(pk.key_id(), "k34r3Nqfak67bhJSXTjTRo5tCIr1Bsre1cPoJ3LJ9xE=");

        let sk = SecretKey::from_pem(&AlgorithmName::EcdsaP384Sha384, P384_SECRET_KEY)?;
        let pk = PublicKey::from_pem(&AlgorithmName::EcdsaP384Sha384, P384_PUBLIC_KEY)?;
        assert_eq!(sk.public_key().key_id(), pk.key_id());
        assert_eq!(pk.key_id(), "JluSJKLaQsbGcgg1Ves4FfP/Kf7qS11RT88TvU0eNSo=");

        let sk = SecretKey::from_pem(&AlgorithmName::Ed25519, EDDSA_SECRET_KEY)?;
        let pk = PublicKey::from_pem(&AlgorithmName::Ed25519, EDDSA_PUBLIC_KEY)?;
        assert_eq!(sk.public_key().key_id(), pk.key_id());
        assert_eq!(pk.key_id(), "gjrE7ACMxgzYfFHgabgf4kLTg1eKIdsJ94AiFTFj1is=");
        assert_eq!(
            pk.key_id_with_format(KeyIdFormat::Sha3),
            "T8FkLxHTRe+Ij6dkb3ugMJ48Bdq0ZCVJdSn7pLRvwqw="
        );
        assert_eq!(
            pk.key_id_with_format(KeyIdFormat::Blake3),
            "0kIGJ4YTDGuK6ExbLO9+t7jqli1HtTi5eLBTBvRD63g="
        );
        assert_eq!(
            sk.key_id_with_format(KeyIdFormat::Blake3),
            pk.key_id_with_format(KeyIdFormat::Blake3)
        );
        Ok(())
    }

    #[cfg(feature = "rsa-signature")]
    #[test]
    fn test_kid_rsa() -> HttpSigResult<()> {
        use super::super::VerifyingKey;
        let sk = SecretKey::from_pem(&AlgorithmName::RsaV1_5Sha256, RSA2048_SECRET_KEY)?;
        let pk = PublicKey::from_pem(&AlgorithmName::RsaV1_5Sha256, RSA2048_PUBLIC_KEY)?;
        assert_eq!(sk.public_key().key_id(), pk.key_id());
        assert_eq!(pk.key_id(), "NoJFUyf2XUdhrTK66RlrGEemIlr1tOScYVeNVCv+5Ns=");

        let sk = SecretKey::from_pem(&AlgorithmName::RsaPssSha512, RSA2048_SECRET_KEY)?;
        let pk = PublicKey::from_pem(&AlgorithmName::RsaPssSha512, RSA2048_PUBLIC_KEY)?;
        assert_eq!(sk.public_key().key_id(), pk.key_id());
        assert_eq!(pk.key_id(), "NoJFUyf2XUdhrTK66RlrGEemIlr1tOScYVeNVCv+5Ns="); // same as above nothing changes for RSA
        Ok(())
    }

    fn all_asymmetric_algs() -> Vec<AlgorithmName> {
        let mut algs = vec![
            AlgorithmName::EcdsaP256Sha256,
            AlgorithmName::EcdsaP384Sha384,
            AlgorithmName::Ed25519,
        ];
        #[cfg(feature = "rsa-signature")]
        {
            algs.push(AlgorithmName::RsaV1_5Sha256);
            algs.push(AlgorithmName::RsaPssSha512);
        }
        #[cfg(feature = "mldsa-signature")]
        {
            algs.push(AlgorithmName::MlDsa44);
            algs.push(AlgorithmName::MlDsa65);
            algs.push(AlgorithmName::MlDsa87);
        }
        algs
    }

    fn keypair_for_test(alg: &AlgorithmName) -> (SecretKey, PublicKey) {
        match alg {
            AlgorithmName::EcdsaP256Sha256 => (
                SecretKey::from_pem(alg, P256_SECRET_KEY).unwrap(),
                PublicKey::from_pem(alg, P256_PUBLIC_KEY).unwrap(),
            ),
            AlgorithmName::EcdsaP384Sha384 => (
                SecretKey::from_pem(alg, P384_SECRET_KEY).unwrap(),
                PublicKey::from_pem(alg, P384_PUBLIC_KEY).unwrap(),
            ),
            AlgorithmName::Ed25519 => (
                SecretKey::from_pem(alg, EDDSA_SECRET_KEY).unwrap(),
                PublicKey::from_pem(alg, EDDSA_PUBLIC_KEY).unwrap(),
            ),
            #[cfg(feature = "rsa-signature")]
            AlgorithmName::RsaV1_5Sha256 | AlgorithmName::RsaPssSha512 => (
                SecretKey::from_pem(alg, RSA2048_SECRET_KEY).unwrap(),
                PublicKey::from_pem(alg, RSA2048_PUBLIC_KEY).unwrap(),
            ),
            #[cfg(feature = "mldsa-signature")]
            AlgorithmName::MlDsa44 | AlgorithmName::MlDsa65 | AlgorithmName::MlDsa87 => {
                let sk = SecretKey::from_bytes(alg, &[0x2a; 32]).unwrap();
                let pk = sk.public_key();
                (sk, pk)
            }
            AlgorithmName::HmacSha256 => {
                unreachable!("key fixtures cover asymmetric algorithms")
            }
        }
    }

    fn expected_oid(alg: &AlgorithmName) -> &'static str {
        match alg {
            AlgorithmName::EcdsaP256Sha256 | AlgorithmName::EcdsaP384Sha384 => algorithm_oids::EC,
            AlgorithmName::Ed25519 => algorithm_oids::Ed25519,
            #[cfg(feature = "rsa-signature")]
            AlgorithmName::RsaV1_5Sha256 | AlgorithmName::RsaPssSha512 => {
                algorithm_oids::rsaEncryption
            }
            #[cfg(feature = "mldsa-signature")]
            AlgorithmName::MlDsa44 => algorithm_oids::MlDsa44,
            #[cfg(feature = "mldsa-signature")]
            AlgorithmName::MlDsa65 => algorithm_oids::MlDsa65,
            #[cfg(feature = "mldsa-signature")]
            AlgorithmName::MlDsa87 => algorithm_oids::MlDsa87,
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
                AlgorithmName::EcdsaP256Sha256 | AlgorithmName::EcdsaP384Sha384 => {
                    let (expected_curve, private_len, point_len) =
                        if alg == AlgorithmName::EcdsaP256Sha256 {
                            (params_oids::Secp256r1, 32, 65)
                        } else {
                            (params_oids::Secp384r1, 48, 97)
                        };
                    assert_eq!(
                        pki.algorithm.parameters_oid().unwrap().to_string(),
                        expected_curve
                    );
                    assert_eq!(
                        spki.algorithm.parameters_oid().unwrap().to_string(),
                        expected_curve
                    );
                    let ec_private = sec1::EcPrivateKey::try_from(pki.private_key).unwrap();
                    assert_eq!(ec_private.private_key.len(), private_len);
                    let ec_public = ec_private.public_key.unwrap();
                    assert_eq!(ec_public.len(), point_len);
                    assert_eq!(ec_public[0], 0x04);
                    let spki_point = spki.subject_public_key.as_bytes().unwrap();
                    assert_eq!(spki_point.len(), point_len);
                    assert_eq!(spki_point[0], 0x04);
                    assert_eq!(spki.subject_public_key.unused_bits(), 0);
                }
                AlgorithmName::Ed25519 => {
                    assert!(pki.algorithm.parameters.is_none());
                    assert!(spki.algorithm.parameters.is_none());
                    let seed = OctetStringRef::from_der(pki.private_key).unwrap();
                    assert_eq!(seed.as_bytes().len(), 32);
                    assert_eq!(spki.subject_public_key.as_bytes().unwrap().len(), 32);
                }
                #[cfg(feature = "rsa-signature")]
                AlgorithmName::RsaV1_5Sha256 | AlgorithmName::RsaPssSha512 => {
                    assert_eq!(pki.algorithm.parameters, Some(AnyRef::NULL));
                    assert_eq!(spki.algorithm.parameters, Some(AnyRef::NULL));
                    let rsa_sk = RsaPrivateKey::from_pkcs1_der(pki.private_key).unwrap();
                    let rsa_pk =
                        RsaPublicKey::from_pkcs1_der(spki.subject_public_key.as_bytes().unwrap())
                            .unwrap();
                    assert_eq!(rsa_sk.to_public_key(), rsa_pk);
                }
                #[cfg(feature = "mldsa-signature")]
                AlgorithmName::MlDsa44 | AlgorithmName::MlDsa65 | AlgorithmName::MlDsa87 => {
                    assert!(pki.algorithm.parameters.is_none());
                    assert!(spki.algorithm.parameters.is_none());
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
        use super::super::VerifyingKey;

        let err = SecretKey::from_pem(&AlgorithmName::Ed25519, P256_PUBLIC_KEY).unwrap_err();
        assert!(matches!(
            &err,
            HttpSigError::ParsePrivateKeyError(message) if message == "Invalid tag"
        ));
        assert_eq!(err.to_string(), "Failed to parse private key: Invalid tag");

        let err = PublicKey::from_pem(&AlgorithmName::Ed25519, P256_SECRET_KEY).unwrap_err();
        assert!(matches!(
            &err,
            HttpSigError::ParsePublicKeyError(message) if message == "Invalid tag"
        ));
        assert_eq!(err.to_string(), "Failed to parse public key: Invalid tag");

        let err =
            SecretKey::from_pem(&AlgorithmName::EcdsaP384Sha384, P256_SECRET_KEY).unwrap_err();
        assert!(matches!(
            &err,
            HttpSigError::ParsePrivateKeyError(message) if message == "Algorithm mismatch"
        ));
        let err =
            PublicKey::from_pem(&AlgorithmName::EcdsaP384Sha384, P256_PUBLIC_KEY).unwrap_err();
        assert!(matches!(
            &err,
            HttpSigError::ParsePublicKeyError(message) if message == "Algorithm mismatch"
        ));

        let unknown_curve = ObjectIdentifier::new_unwrap("1.2.3.4");
        let err = SecretKey::from_der(
            &AlgorithmName::EcdsaP256Sha256,
            &pkcs8_der_with(algorithm_oids::EC, Some(AnyRef::from(&unknown_curve)), b""),
        )
        .unwrap_err();
        assert!(matches!(
            &err,
            HttpSigError::ParsePrivateKeyError(message) if message == "Unsupported curve"
        ));
        let err = PublicKey::from_der(
            &AlgorithmName::EcdsaP256Sha256,
            &spki_der_with(algorithm_oids::EC, Some(AnyRef::from(&unknown_curve)), b""),
        )
        .unwrap_err();
        assert!(matches!(
            &err,
            HttpSigError::ParsePublicKeyError(message) if message == "Unsupported curve"
        ));

        let err = SecretKey::from_der(
            &AlgorithmName::EcdsaP256Sha256,
            &pkcs8_der_with("1.2.3.4", None, b""),
        )
        .unwrap_err();
        assert!(matches!(
            &err,
            HttpSigError::ParsePrivateKeyError(message) if message == "Unsupported algorithm"
        ));
        let err = PublicKey::from_der(
            &AlgorithmName::EcdsaP256Sha256,
            &spki_der_with("1.2.3.4", None, b"key"),
        )
        .unwrap_err();
        assert!(matches!(
            &err,
            HttpSigError::ParsePublicKeyError(message) if message == "Unsupported algorithm"
        ));

        let ed_params_sk = pkcs8_der_with(algorithm_oids::Ed25519, Some(AnyRef::NULL), b"");
        let err = SecretKey::from_der(&AlgorithmName::Ed25519, &ed_params_sk).unwrap_err();
        assert!(matches!(
            &err,
            HttpSigError::ParsePrivateKeyError(message)
                if message == "Ed25519 AlgorithmIdentifier must not contain parameters"
        ));
        let ed_params_pk = spki_der_with(algorithm_oids::Ed25519, Some(AnyRef::NULL), b"key");
        let err = PublicKey::from_der(&AlgorithmName::Ed25519, &ed_params_pk).unwrap_err();
        assert!(matches!(
            &err,
            HttpSigError::ParsePublicKeyError(message)
                if message == "Ed25519 AlgorithmIdentifier must not contain parameters"
        ));

        #[cfg(feature = "rsa-signature")]
        {
            let rsa_params_sk = pkcs8_der_with(algorithm_oids::rsaEncryption, None, b"");
            let err =
                SecretKey::from_der(&AlgorithmName::RsaV1_5Sha256, &rsa_params_sk).unwrap_err();
            assert!(matches!(
                &err,
                HttpSigError::ParsePrivateKeyError(message)
                    if message == "RSA AlgorithmIdentifier parameters must be NULL"
            ));
            let rsa_params_pk = spki_der_with(algorithm_oids::rsaEncryption, None, b"key");
            let err =
                PublicKey::from_der(&AlgorithmName::RsaV1_5Sha256, &rsa_params_pk).unwrap_err();
            assert!(matches!(
                &err,
                HttpSigError::ParsePublicKeyError(message)
                    if message == "RSA AlgorithmIdentifier parameters must be NULL"
            ));
        }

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

        let err = PublicKey::from_der(&AlgorithmName::Ed25519, &[0x30, 0x00]).unwrap_err();
        assert!(matches!(
            &err,
            HttpSigError::ParsePublicKeyError(message)
                if message.starts_with("Error decoding SubjectPublicKeyInfo: ")
        ));

        let err = SecretKey::from_bytes(&AlgorithmName::EcdsaP256Sha256, &[1u8; 31]).unwrap_err();
        assert!(matches!(
            &err,
            HttpSigError::ParsePrivateKeyError(message)
                if message == "ECDSA P-256 private key must be 32 bytes, got 31 bytes"
        ));
        let err = SecretKey::from_bytes(&AlgorithmName::EcdsaP384Sha384, &[1u8; 49]).unwrap_err();
        assert!(matches!(
            &err,
            HttpSigError::ParsePrivateKeyError(message)
                if message == "ECDSA P-384 private key must be 48 bytes, got 49 bytes"
        ));
        let err = SecretKey::from_bytes(&AlgorithmName::Ed25519, &[0u8; 32]).unwrap_err();
        assert!(matches!(&err, HttpSigError::ParsePrivateKeyError(_)));
        assert!(!err.to_string().is_empty());

        let (_, pk) = keypair_for_test(&AlgorithmName::EcdsaP256Sha256);
        let err = pk.verify(b"data", &[0u8; 1]).unwrap_err();
        assert!(matches!(&err, HttpSigError::ParseSignatureError(_)));
        let err = pk.verify(b"data", &[0u8; 64]).unwrap_err();
        assert!(matches!(err, HttpSigError::ParseSignatureError(_)));

        let SecretKey::EcdsaP256Sha256(ec_sk) = keypair_for_test(&AlgorithmName::EcdsaP256Sha256).0
        else {
            unreachable!()
        };
        let private_key = ec_sk.to_bytes();
        let wrong_key = EcSecretKey::<NistP256>::from_slice(&[1u8; 32]).unwrap();
        let wrong_point = wrong_key.public_key().to_encoded_point(false);
        let ec_payload = sec1::EcPrivateKey {
            private_key: &private_key[..],
            parameters: None,
            public_key: Some(wrong_point.as_bytes()),
        }
        .to_der()
        .unwrap();
        let p256_oid = ObjectIdentifier::new_unwrap(params_oids::Secp256r1);
        let der = pkcs8_der_with(
            algorithm_oids::EC,
            Some(AnyRef::from(&p256_oid)),
            &ec_payload,
        );
        let err = SecretKey::from_der(&AlgorithmName::EcdsaP256Sha256, &der).unwrap_err();
        assert!(matches!(
            &err,
            HttpSigError::ParsePrivateKeyError(message)
                if message == "EC public key in ECPrivateKey does not match its private key"
        ));

        let p384_oid = ObjectIdentifier::new_unwrap(params_oids::Secp384r1);
        let ec_payload = sec1::EcPrivateKey {
            private_key: &private_key[..],
            parameters: Some(sec1::EcParameters::NamedCurve(p384_oid)),
            public_key: None,
        }
        .to_der()
        .unwrap();
        let der = pkcs8_der_with(
            algorithm_oids::EC,
            Some(AnyRef::from(&p256_oid)),
            &ec_payload,
        );
        let err = SecretKey::from_der(&AlgorithmName::EcdsaP256Sha256, &der).unwrap_err();
        assert!(matches!(
            &err,
            HttpSigError::ParsePrivateKeyError(message)
                if message == "EC private key parameters do not match the PKCS#8 curve"
        ));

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
            let mut flipped = valid.clone();
            flipped[0] ^= 0x01;
            malformed.push(flipped);
            for signature in malformed {
                assert!(
                    pk.verify(data, &signature).is_err(),
                    "{alg:?}: malformed signature unexpectedly verified"
                );
            }
        }

        let sk_pem = SecretKey::from_pem(&AlgorithmName::Ed25519, EDDSA_SECRET_KEY)
            .unwrap()
            .to_pem()
            .unwrap();
        let pk_pem = PublicKey::from_pem(&AlgorithmName::Ed25519, EDDSA_PUBLIC_KEY)
            .unwrap()
            .to_pem()
            .unwrap();
        let malformed_pems = [
            String::new(),
            "not a pem document".to_string(),
            "-----BEGIN PRIVATE KEY-----\n!!!!\n-----END PRIVATE KEY-----\n".to_string(),
            "-----BEGIN PRIVATE KEY-----\nAAAA\n".to_string(),
            "-----BEGIN ENCRYPTED PRIVATE KEY-----\nAAAA\n-----END ENCRYPTED PRIVATE KEY-----\n"
                .to_string(),
            sk_pem[..sk_pem.len() / 2].to_string(),
            pk_pem[..pk_pem.len() / 2].to_string(),
        ];
        for pem in &malformed_pems {
            assert!(SecretKey::from_pem(&AlgorithmName::Ed25519, pem).is_err());
            assert!(PublicKey::from_pem(&AlgorithmName::Ed25519, pem).is_err());
        }
        assert!(SecretKey::from_pem(&AlgorithmName::Ed25519, &pk_pem).is_err());
        assert!(PublicKey::from_pem(&AlgorithmName::Ed25519, &sk_pem).is_err());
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

        fn check_pem_and_der<P>(alg: AlgorithmName, seed: &[u8])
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
            assert_eq!(pk_from_der.alg(), alg);
            assert_eq!(pk_from_pem.alg(), alg);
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
                        check_pem_and_der::<MlDsa44>(AlgorithmName::MlDsa44, &vector.seed);
                    }
                    AlgorithmName::MlDsa65 => {
                        check_pem_and_der::<MlDsa65>(AlgorithmName::MlDsa65, &vector.seed);
                    }
                    AlgorithmName::MlDsa87 => {
                        check_pem_and_der::<MlDsa87>(AlgorithmName::MlDsa87, &vector.seed);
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
}
