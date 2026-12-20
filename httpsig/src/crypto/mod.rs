mod asymmetric;
mod symmetric;

use crate::error::{HttpSigError, HttpSigResult};
use base64::{Engine as _, engine::general_purpose};
use sha2::{Digest, Sha256};

pub use asymmetric::{PublicKey, SecretKey};
pub use symmetric::SharedKey;

/// Hash function used to derive a key ID from the public key bytes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum KeyIdFormat {
    /// SHA-256 (existing behavior).
    #[default]
    Sha256,
    /// SHA3-256.
    Sha3,
    /// BLAKE3 with a 32-byte output.
    Blake3,
}

impl KeyIdFormat {
    fn digest(self, bytes: &[u8]) -> Vec<u8> {
        match self {
            Self::Sha256 => Sha256::digest(bytes).to_vec(),
            Self::Sha3 => sha3::Sha3_256::digest(bytes).to_vec(),
            Self::Blake3 => blake3::hash(bytes).as_bytes().to_vec(),
        }
    }
}

pub(crate) fn key_id_from_bytes(bytes: &[u8], format: KeyIdFormat) -> String {
    general_purpose::STANDARD.encode(format.digest(bytes))
}

#[derive(Debug, PartialEq, Eq)]
/// Algorithm names
pub enum AlgorithmName {
    HmacSha256,
    EcdsaP256Sha256,
    EcdsaP384Sha384,
    Ed25519,
    #[cfg(feature = "rsa-signature")]
    RsaV1_5Sha256,
    #[cfg(feature = "rsa-signature")]
    RsaPssSha512,
    #[cfg(feature = "mldsa-signature")]
    MlDsa44,
    #[cfg(feature = "mldsa-signature")]
    MlDsa65,
    #[cfg(feature = "mldsa-signature")]
    MlDsa87,
    #[cfg(feature = "haetae-signature")]
    Haetae2,
    #[cfg(feature = "haetae-signature")]
    Haetae3,
    #[cfg(feature = "haetae-signature")]
    Haetae5,
}

#[cfg(feature = "mldsa-signature")]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
/// ML-DSA signing mode.
///
/// Both modes produce signatures that verify identically. Randomized (hedged)
/// signing is the FIPS 204 default and is recommended for production use.
/// Deterministic signing is useful for reproducible signatures and test vectors.
pub enum MlDsaSigningMode {
    /// Use a fresh random value for the FIPS 204 `rnd` input.
    #[default]
    Randomized,
    /// Use the deterministic FIPS 204 variant (`rnd` is all zeros).
    Deterministic,
}

#[cfg(feature = "haetae-signature")]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
/// HAETAE signing mode.
///
/// Both modes produce signatures that verify identically. Randomized (hedged)
/// signing is the default and is recommended for production use.
///
/// Deterministic signing passes an all-zero 32-byte randomizer to the upstream
/// `sign_with_rnd` API. This is a crate convention for reproducible signatures
/// and test vectors, not a standardized upstream HAETAE signing mode.
///
/// The upstream `kpqc-haetae` implementation has not been independently audited;
/// review its security status before using it in production.
pub enum HaetaeSigningMode {
    /// Use a fresh randomizer for each signature.
    #[default]
    Randomized,
    /// Use an all-zero 32-byte randomizer for reproducible signatures.
    Deterministic,
}

impl AlgorithmName {
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::HmacSha256 => "hmac-sha256",
            Self::EcdsaP256Sha256 => "ecdsa-p256-sha256",
            Self::EcdsaP384Sha384 => "ecdsa-p384-sha384",
            Self::Ed25519 => "ed25519",
            #[cfg(feature = "rsa-signature")]
            Self::RsaV1_5Sha256 => "rsa-v1_5-sha256",
            #[cfg(feature = "rsa-signature")]
            Self::RsaPssSha512 => "rsa-pss-sha512",
            #[cfg(feature = "mldsa-signature")]
            Self::MlDsa44 => "ml-dsa-44",
            #[cfg(feature = "mldsa-signature")]
            Self::MlDsa65 => "ml-dsa-65",
            #[cfg(feature = "mldsa-signature")]
            Self::MlDsa87 => "ml-dsa-87",
            #[cfg(feature = "haetae-signature")]
            Self::Haetae2 => "haetae-2",
            #[cfg(feature = "haetae-signature")]
            Self::Haetae3 => "haetae-3",
            #[cfg(feature = "haetae-signature")]
            Self::Haetae5 => "haetae-5",
        }
    }
}

impl std::fmt::Display for AlgorithmName {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.as_str())
    }
}

impl core::str::FromStr for AlgorithmName {
    type Err = HttpSigError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "hmac-sha256" => Ok(Self::HmacSha256),
            "ecdsa-p256-sha256" => Ok(Self::EcdsaP256Sha256),
            "ecdsa-p384-sha384" => Ok(Self::EcdsaP384Sha384),
            "ed25519" => Ok(Self::Ed25519),
            #[cfg(feature = "rsa-signature")]
            "rsa-v1_5-sha256" => Ok(Self::RsaV1_5Sha256),
            #[cfg(feature = "rsa-signature")]
            "rsa-pss-sha512" => Ok(Self::RsaPssSha512),
            #[cfg(feature = "mldsa-signature")]
            "ml-dsa-44" => Ok(Self::MlDsa44),
            #[cfg(feature = "mldsa-signature")]
            "ml-dsa-65" => Ok(Self::MlDsa65),
            #[cfg(feature = "mldsa-signature")]
            "ml-dsa-87" => Ok(Self::MlDsa87),
            #[cfg(feature = "haetae-signature")]
            "haetae-2" => Ok(Self::Haetae2),
            #[cfg(feature = "haetae-signature")]
            "haetae-3" => Ok(Self::Haetae3),
            #[cfg(feature = "haetae-signature")]
            "haetae-5" => Ok(Self::Haetae5),
            _ => Err(HttpSigError::InvalidAlgorithmName(s.to_string())),
        }
    }
}

/// `SigningKey` trait
pub trait SigningKey {
    fn sign(&self, data: &[u8]) -> HttpSigResult<Vec<u8>>;
    /// Get the key ID using the given digest format.
    fn key_id_with_format(&self, format: KeyIdFormat) -> String;
    /// Get the key ID using SHA-256.
    fn key_id(&self) -> String {
        self.key_id_with_format(KeyIdFormat::Sha256)
    }
    fn alg(&self) -> AlgorithmName;
}

/// `VerifyingKey` trait
pub trait VerifyingKey {
    fn verify(&self, data: &[u8], signature: &[u8]) -> HttpSigResult<()>;
    /// Get the key ID using the given digest format.
    fn key_id_with_format(&self, format: KeyIdFormat) -> String;
    /// Get the key ID using SHA-256.
    fn key_id(&self) -> String {
        self.key_id_with_format(KeyIdFormat::Sha256)
    }
    fn alg(&self) -> AlgorithmName;
}
