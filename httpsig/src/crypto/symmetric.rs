use super::{AlgorithmName, KeyIdFormat, key_id_from_bytes};
use crate::{
    error::{HttpSigError, HttpSigResult},
    trace::debug,
};
use base64::{Engine as _, engine::general_purpose};
use hmac::{Hmac, Mac};

type HmacSha256 = Hmac<sha2::Sha256>;

/* -------------------------------- */
#[derive(Debug, Clone)]
/// Shared key for http signature
/// Name conventions follow [Section 6.2.2, RFC9421](https://datatracker.ietf.org/doc/html/rfc9421#section-6.2.2)
pub enum SharedKey {
    /// hmac-sha256
    HmacSha256(Vec<u8>),
}

impl SharedKey {
    /// Create a new shared key from base64 encoded string
    pub fn from_base64(alg: &AlgorithmName, key: &str) -> HttpSigResult<Self> {
        debug!("Create SharedKey from base64 string");
        let key = general_purpose::STANDARD.decode(key)?;
        match alg {
            AlgorithmName::HmacSha256 => Ok(Self::HmacSha256(key)),
            _ => Err(HttpSigError::InvalidAlgorithmName(format!(
                "Unsupported algorithm for SharedKey: {alg}"
            ))),
        }
    }
}

impl super::SigningKey for SharedKey {
    /// Sign the data
    fn sign(&self, data: &[u8]) -> HttpSigResult<Vec<u8>> {
        match self {
            Self::HmacSha256(key) => {
                debug!("Sign HmacSha256");
                let mut mac = HmacSha256::new_from_slice(key).unwrap();
                mac.update(data);
                Ok(mac.finalize().into_bytes().to_vec())
            }
        }
    }
    /// Get the key id
    fn key_id_with_format(&self, format: KeyIdFormat) -> String {
        use super::VerifyingKey;
        <Self as VerifyingKey>::key_id_with_format(self, format)
    }
    /// Get the algorithm name
    fn alg(&self) -> AlgorithmName {
        use super::VerifyingKey;
        <Self as VerifyingKey>::alg(self)
    }
}
impl super::VerifyingKey for SharedKey {
    /// Verify the mac
    fn verify(&self, data: &[u8], expected_mac: &[u8]) -> HttpSigResult<()> {
        match self {
            Self::HmacSha256(key) => {
                debug!("Verify HmacSha256");
                let mut mac = HmacSha256::new_from_slice(key).unwrap();
                mac.update(data);
                mac.verify_slice(expected_mac)
                    .map_err(|_| HttpSigError::InvalidSignature("Invalid MAC".to_string()))
            }
        }
    }

    /// Get the key id
    fn key_id_with_format(&self, format: KeyIdFormat) -> String {
        match self {
            Self::HmacSha256(key) => key_id_from_bytes(key, format),
        }
    }
    /// Get the algorithm name
    fn alg(&self) -> AlgorithmName {
        match self {
            Self::HmacSha256(_) => AlgorithmName::HmacSha256,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn symmetric_key_works() {
        use super::super::{SigningKey, VerifyingKey};
        let inner = b"01234567890123456789012345678901";
        let key = SharedKey::HmacSha256(inner.to_vec());
        let data = b"hello";
        let signature = key.sign(data).unwrap();
        let res = key.verify(data, &signature);
        assert!(res.is_ok());
    }

    #[test]
    fn key_id_formats() {
        use super::super::VerifyingKey;
        let key = SharedKey::HmacSha256(b"01234567890123456789012345678901".to_vec());

        assert_eq!(key.key_id(), "hhAJ7E1Zn6sfQKvHbm+JiAz/WDPHnFSMmfkEXxkc2Qs=");
        assert_eq!(
            key.key_id_with_format(KeyIdFormat::Sha3),
            "zQ084Yq+z4T4mIF2lS6jJ/s1X552o2SdS61owPRnZKc="
        );
        assert_eq!(
            key.key_id_with_format(KeyIdFormat::Blake3),
            "GVLL7E/C0D2ZoSG9riTLgzOm6JRMzx9axMO09O50Tt8="
        );
    }
}
