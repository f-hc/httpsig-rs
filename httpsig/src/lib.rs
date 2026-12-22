//! # httpsig
//!
//! `httpsig` is a library for raw HTTP Signature.
//! It provides a simple API for signing and verifying HTTP messages, and does not depends on any HTTP framework.
//! It simply handles header keys and values in `String` or `&str` as HTTP message components, which means it can be used in any HTTP framework but requires complicated handling of HTTP headers.
//! We thus recommend to use [`httpsig-hyper`](https://crates.io/crates/httpsig-hyper) for `Hyper` users, which provides a more convenient API.
//!
//! # Asymmetric key formats
//!
//! All supported asymmetric keys can be imported from and exported to unencrypted DER and PEM:
//!
//! - Private keys use PKCS#8 with [`SecretKey::from_der`](crate::prelude::SecretKey::from_der)/[`SecretKey::to_der`](crate::prelude::SecretKey::to_der) and the
//!   `PRIVATE KEY` PEM label with [`SecretKey::from_pem`](crate::prelude::SecretKey::from_pem)/[`SecretKey::to_pem`](crate::prelude::SecretKey::to_pem).
//! - Public keys use X.509 `SubjectPublicKeyInfo` with [`PublicKey::from_der`](crate::prelude::PublicKey::from_der)/[`PublicKey::to_der`](crate::prelude::PublicKey::to_der)
//!   and the `PUBLIC KEY` PEM label with [`PublicKey::from_pem`](crate::prelude::PublicKey::from_pem)/[`PublicKey::to_pem`](crate::prelude::PublicKey::to_pem).
//! - PEM output uses LF line endings and the requested [`AlgorithmName`](crate::prelude::AlgorithmName) must match the encoded
//!   algorithm and curve. Encrypted PKCS#8 keys and non-PKCS#8 PEM labels are not supported.
//!
//! Ed25519 uses RFC 8410 nested seed PKCS#8 and raw public keys. ML-DSA uses the seed-only
//! RFC 9881 PKCS#8 form with no `AlgorithmIdentifier` parameters. HAETAE uses the
//! BouncyCastle-compatible OIDs `1.3.6.1.4.1.22554.2.18.1` (mode 2), `.2` (mode 3), and `.3`
//! (mode 5) with no parameters and nested DER `OCTET STRING` values: the PKCS#8 `privateKey`
//! wraps the raw secret key and the SPKI `BIT STRING` wraps the raw public key.
//!
//! The upstream `ml-dsa` and `kpqc-haetae` implementations have not been independently audited;
//! review their security status before using them in production.

mod crypto;
mod error;
mod message_component;
mod signature_base;
mod signature_params;
mod trace;
mod util;

pub mod prelude {
    pub mod message_component {
        pub use crate::message_component::{
            DerivedComponentName, HttpMessageComponent, HttpMessageComponentId,
            HttpMessageComponentName, HttpMessageComponentParam,
        };
    }

    #[cfg(feature = "haetae-signature")]
    pub use crate::crypto::HaetaeSigningMode;
    #[cfg(feature = "mldsa-signature")]
    pub use crate::crypto::MlDsaSigningMode;
    pub use crate::{
        crypto::{
            AlgorithmName, KeyIdFormat, PublicKey, SecretKey, SharedKey, SigningKey, VerifyingKey,
        },
        error::{HttpSigError, HttpSigResult},
        signature_base::{
            HttpSignature, HttpSignatureBase, HttpSignatureHeaders, HttpSignatureHeadersMap,
        },
        signature_params::HttpSignatureParams,
    };
}

/* ----------------------------------------------------------------- */
#[cfg(test)]
mod tests {
    use super::prelude::*;
    use base64::{Engine as _, engine::general_purpose};

    /* ----------------------------------------------------------------- */
    // params from https://datatracker.ietf.org/doc/html/rfc9421#name-signing-a-request-using-ed2
    const EDDSA_SECRET_KEY: &str = r"-----BEGIN PRIVATE KEY-----
MC4CAQAwBQYDK2VwBCIEIJ+DYvh6SEqVTm50DFtMDoQikTmiCqirVv9mWG9qfSnF
-----END PRIVATE KEY-----
";
    const EDDSA_PUBLIC_KEY: &str = r"-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEAJrQLj5P/89iXES9+vFgrIy29clF9CC/oPPsw3c5D0bs=
-----END PUBLIC KEY-----
";
    const EDDSA_SIGNATURE_BASE: &str = r#""date": Tue, 20 Apr 2021 02:07:55 GMT
"@method": POST
"@path": /foo
"@authority": example.com
"content-type": application/json
"content-length": 18
"@signature-params": ("date" "@method" "@path" "@authority" "content-type" "content-length");created=1618884473;keyid="test-key-ed25519""#;
    const EDDSA_SIGNATURE_VALUE: &str =
        "wqcAqbmYJ2ji2glfAMaRy4gruYYnx2nEFN2HN6jrnDnQCK1u02Gb04v9EDgwUPiu4A0w6vuQv5lIp5WPpBKRCw==";
    const _EDDSA_SIGNATURE_RESULT: &str = r#"Signature-Input: sig-b26=("date" "@method" "@path" "@authority" "content-type" "content-length");created=1618884473;keyid="test-key-ed25519"
Signature: sig-b26=:wqcAqbmYJ2ji2glfAMaRy4gruYYnx2nEFN2HN6jrnDnQCK1u02Gb04v9EDgwUPiu4A0w6vuQv5lIp5WPpBKRCw==:"#;

    /* ----------------------------------------------------------------- */
    // params from https://datatracker.ietf.org/doc/html/rfc9421#name-signing-a-request-using-hma
    const HMACSHA256_SECRET_KEY: &str =
        r"uzvJfB4u3N0Jy4T7NZ75MDVcr8zSTInedJtkgcu46YW4XByzNJjxBdtjUkdJPBtbmHhIDi6pcl8jsasjlTMtDQ==";
    const HMACSHA256_SIGNATURE_BASE: &str = r#""date": Tue, 20 Apr 2021 02:07:55 GMT
"@authority": example.com
"content-type": application/json
"@signature-params": ("date" "@authority" "content-type");created=1618884473;keyid="test-shared-secret""#;
    const HMACSHA256_SIGNATURE_VALUE: &str = r"pxcQw6G3AjtMBQjwo8XzkZf/bws5LelbaMk5rGIGtE8=";

    #[test]
    fn test_using_test_vector_hmac_sha256() {
        let sk = SharedKey::from_base64(&AlgorithmName::HmacSha256, HMACSHA256_SECRET_KEY).unwrap();

        let data = HMACSHA256_SIGNATURE_BASE.as_bytes();
        let binary_signature = general_purpose::STANDARD
            .decode(HMACSHA256_SIGNATURE_VALUE)
            .unwrap();
        let verification_result = sk.verify(data, &binary_signature);
        assert!(verification_result.is_ok());

        let signature = sk.sign(HMACSHA256_SIGNATURE_BASE.as_bytes()).unwrap();
        let signature_value = general_purpose::STANDARD.encode(signature);
        assert_eq!(signature_value, HMACSHA256_SIGNATURE_VALUE.to_string());

        let signature_bytes = general_purpose::STANDARD.decode(signature_value).unwrap();
        let verification_result = sk.verify(HMACSHA256_SIGNATURE_BASE.as_bytes(), &signature_bytes);
        assert!(verification_result.is_ok());
    }

    /* ----------------------------------------------------------------- */
    const COMPONENT_LINES: &[&str] = &[
        r#""date": Tue, 20 Apr 2021 02:07:55 GMT"#,
        r#""@method": POST"#,
        r#""@path": /foo"#,
        r#""@authority": example.com"#,
        r#""content-type": application/json"#,
        r#""content-length": 18"#,
    ];
    const SIGNATURE_PARAMS: &str = r#"("date" "@method" "@path" "@authority" "content-type" "content-length");created=1618884473;keyid="test-key-ed25519""#;
}
