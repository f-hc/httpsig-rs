# httpsig-rs

> **Work in Progress**

[![License: MITNC-1.0](https://img.shields.io/badge/License-MITNC--1.0-red.svg)](https://github.com/the-shop/mitnc/blob/main/LICENSE)

Implementation of [IETF RFC 9421](https://datatracker.ietf.org/doc/html/rfc9421) of http message signatures.

This crates provides a basic library [httpsig](./httpsig) and [its extension](./httpsig-hyper/) of [`hyper`](https://github.com/hyperium/hyper)'s http library. At this point, our library can sign and verify request and response messages of only `hyper`.

## Supported Signature Algorithms

- [x] HMAC using SHA-256
- [x] Ed25519
- [x] ECDSA-P256 using SHA-256
- [x] ECDSA-P384 using SHA-384
- [x] RSASSA-PSS using SHA-512
- [x] RSASSA-PKCS1-v1_5 using SHA-256
- [x] ML-DSA-44, ML-DSA-65, and ML-DSA-87 (FIPS 204, [C2SP httpsig-pq v1.0.1](https://c2sp.org/httpsig-pq@v1.0.1))
- [x] HAETAE-2, HAETAE-3, and HAETAE-5 (KpqC HAETAE 1.2.1)

At this point, **RSA signature is non-default** due to [the problem related to the non-constant time operation](https://github.com/RustCrypto/RSA/issues/19), i.e., [Marvin Attack](https://people.redhat.com/~hkario/marvin/). If you want to use RSA signature, please enable the `rsa-signature` feature flag in your `Cargo.toml`.

ML-DSA support is enabled by default through the `mldsa-signature` feature and requires Rust 1.87 or later. To build without it, disable default features:

```toml
[dependencies]
httpsig = { version = "0.0.24", default-features = false }
```

### ML-DSA notes

- The `alg` values are `ml-dsa-44`, `ml-dsa-65`, and `ml-dsa-87`, as defined by C2SP `httpsig-pq`.
- Signing uses the FIPS 204 **hedged (randomized)** variant by default, as recommended for production. Deterministic signing is available for reproducible vectors and tests:
  ```rust
  use httpsig::prelude::*;

  let sk = SecretKey::from_pem(&AlgorithmName::MlDsa65, SECRET_KEY_STRING)?
    .with_mldsa_signing_mode(MlDsaSigningMode::Deterministic);
  ```
  Both variants produce signatures that verify identically; the `alg` value is the same.
- Private keys supplied to `SecretKey::from_bytes`/`from_der`/`from_pem` must be the 32-byte FIPS 204 seed `Ks`. PKCS#8 input must use the seed-only `[0]` form from RFC 9881. OpenSSL's default expanded-key PKCS#8 output is rejected; use `-provparam ml-dsa.output_formats=seed-only` when exporting.
- Public keys supplied to `PublicKey::from_bytes` are the raw `pkEncode` bytes (1312, 1952, or 2592 bytes). `PublicKey::from_pem` accepts RFC 9881 SubjectPublicKeyInfo PEM for the corresponding ML-DSA OID.
- The key ID is derived from the raw `pkEncode` bytes (SHA-256 by default; see [Key ID formats](#key-id-formats)).
- The `ml-dsa` RustCrypto implementation has not been independently audited. Review its security status before using it in production.

### HAETAE notes

HAETAE support is disabled by default. Enable the `haetae-signature` feature (requires Rust 1.100 or later through `kpqc-haetae`):

```toml
[dependencies]
httpsig = { version = "0.0.24", features = ["haetae-signature"] }
```

- The `alg` values are `haetae-2`, `haetae-3`, and `haetae-5` for modes 2, 3, and 5. These identifiers are not yet registered in the IANA HTTP Signature Algorithms registry.
- `SecretKey::from_bytes` accepts either the 32-byte seed or the raw secret key from `SigningKey::as_bytes()` (1408, 2112, or 2752 bytes). `PublicKey::from_bytes` accepts the raw public key (992, 1472, or 2080 bytes).
- `SecretKey::from_der`/`to_der` and `PublicKey::from_der`/`to_der` support unencrypted PKCS#8 and SubjectPublicKeyInfo DER for HAETAE; `from_pem`/`to_pem` wrap the same DER documents in `PRIVATE KEY`/`PUBLIC KEY` PEM with LF line endings. Encrypted PKCS#8 keys are not supported.
- HAETAE uses BouncyCastle-compatible OIDs `1.3.6.1.4.1.22554.2.18.1` (mode 2), `.2` (mode 3), and `.3` (mode 5), with no `AlgorithmIdentifier` parameters. In BouncyCastle's nested encoding, the PKCS#8 `privateKey` OCTET STRING contains a DER OCTET STRING wrapping the raw secret key from `SigningKey::as_bytes()`, and the SubjectPublicKeyInfo `BIT STRING` contains a DER OCTET STRING wrapping the raw public key from `VerifyingKey::as_bytes()`. Import strictly accepts this layout and rejects alternate encodings.
- Signing uses an empty context string and the default hedged (randomized) signing mode. Deterministic signing is available for reproducible signatures and test vectors:
  ```rust
  use httpsig::prelude::*;

  let sk = SecretKey::from_pem(&AlgorithmName::Haetae3, SECRET_KEY_STRING)?
    .with_haetae_signing_mode(HaetaeSigningMode::Deterministic);
  ```
  Deterministic mode passes an all-zero 32-byte randomizer to the upstream `SigningKey::sign_with_rnd` API. This is a crate convention for reproducible signatures, not a standardized upstream HAETAE signing mode. Both modes produce signatures that verify identically with the same `alg` value.
- The `kpqc-haetae` implementation has not been independently audited. Review its security status before using it in production.

### Asymmetric key formats

All supported asymmetric keys can be imported from and exported to unencrypted DER and PEM:

```rust
// Private keys: PKCS#8 PrivateKeyInfo DER or `PRIVATE KEY` PEM.
let sk = SecretKey::from_der(&alg, &private_der)?;
let private_pem = sk.to_pem()?;
let sk = SecretKey::from_pem(&alg, &private_pem)?;

// Public keys: X.509 SubjectPublicKeyInfo DER or `PUBLIC KEY` PEM.
let pk = PublicKey::from_der(&alg, &public_der)?;
let public_pem = pk.to_pem()?;
```

- `from_der`/`from_pem` and `to_der`/`to_pem` are available on both `SecretKey` and `PublicKey`. PEM output uses LF line endings, and the requested `AlgorithmName` must match the encoded algorithm and curve.
- ECDSA PKCS#8 uses the EC OID with named-curve parameters and a SEC1 `ECPrivateKey` payload (including the uncompressed public key); ECDSA SubjectPublicKeyInfo uses the uncompressed SEC1 point. Ed25519 uses RFC 8410 nested seed PKCS#8 and raw 32-byte SubjectPublicKeyInfo. RSA uses standard PKCS#8/SubjectPublicKeyInfo with PKCS#1 payloads and `NULL` parameters.
- ML-DSA PKCS#8 must be the seed-only RFC 9881 form, with no `AlgorithmIdentifier` parameters; SubjectPublicKeyInfo uses the standard RFC 9881 encoding. HAETAE uses the BouncyCastle-compatible nested `OCTET STRING` layout and OIDs described in [HAETAE notes](#haetae-notes).
- Encrypted PKCS#8 keys are not supported. PEM import requires the `PRIVATE KEY` label for secret keys and the `PUBLIC KEY` label for public keys.

### Key ID formats

Key IDs are base64-encoded digests of the public key bytes. SHA-256 is the default and preserves the existing behavior. SHA3-256 and BLAKE3 can be selected explicitly:

```rust
use httpsig::prelude::*;

let key = SecretKey::from_pem(&AlgorithmName::Ed25519, SECRET_KEY_STRING)?;
let key_id = key.public_key().key_id_with_format(KeyIdFormat::Blake3);

let mut params = HttpSignatureParams::try_new(&covered_components)?;
params.set_key_info_with_format(&key, KeyIdFormat::Blake3);
```

The format is not encoded in the signature parameters, so the verifier must use the same format when comparing key IDs.

## Usage of Extension for `hyper` (`httpsig-hyper`)

This is a case signing and verifying a signature generated with asymmetric cryptography (like EdDSA), where `PUBLIC_KEY_STRING` and `SECRET_KEY_STRING` is a public and private keys in PEM format, respectively. Generating and verifying a MAC through symmetric crypto (HMAC-SHA256) is also supported.

### Signing and Verifying a Request

```rust
use http::Request;
use http_body_util::Full;
use httpsig_hyper::{prelude::*, *};

type SignatureName = String;
const COVERED_COMPONENTS: &[&str] = &["@method", "date", "content-type", "content-digest"];

/// Signer function that generates a request with a signature
async fn signer<B>(&mut req: Request<B>) -> HttpSigResult<()> {
  // build signature params that indicates objects to be signed
  let covered_components = COVERED_COMPONENTS
    .iter()
    .map(|v| message_component::HttpMessageComponentId::try_from(*v))
    .collect::<Result<Vec<_>, _>>()
    .unwrap();
  let mut signature_params = HttpSignatureParams::try_new(&covered_components).unwrap();

  // specify algorithm name since we cannot always infer it from key info
  let alg = AlgorithmName::Ed25519;

  // set signing/verifying key information, alg and keyid
  let secret_key = SecretKey::from_pem(&alg, SECRET_KEY_STRING).unwrap();
  signature_params.set_key_info(&secret_key);

  req
    .set_message_signature(&signature_params, &secret_key, Some("custom_sig_name"))
    .await
}

/// Validation function that verifies a request with a signature
async fn verifier<B>(req: &Request<B>) -> HttpSigResult<SignatureName> {
  // specify algorithm name since we cannot always infer it from key info
  let alg = AlgorithmName::Ed25519; // directly use Ed25519 algorithm
  // or else infer it from the request. Find your public key from IndexMap with alg and key_id pairs
  // let alg_key_id_map = req.get_alg_key_ids().unwrap();
  let public_key = PublicKey::from_pem(&alg, PUBLIC_KEY_STRING).unwrap();
  let key_id = public_key.key_id();

  // verify signature with checking key_id
  req.verify_message_signature(&public_key, Some(&key_id)).await
}

#[tokio::main]
async fn main() {
  let mut request_from_sender = ...;
  let res = signer(request_from_sender).await;
  assert!(res.is_ok())

  // receiver verifies the request with a signature
  let verified_message = receiver(&request_from_sender).await;
  assert!(verification_res.is_ok());

  // if needed, content-digest can be verified separately
  let verified_request = request_from_sender.verify_content_digest().await;
  assert!(verified_request.is_ok());
}

```

### Signing and Verifying a Response

```rust
use http::{Request, Response};
use http_body_util::Full;
use httpsig_hyper::{prelude::*, *};

type SignatureName = String;

/// This includes the method of the request corresponding to the request (the second element)
const COVERED_COMPONENTS: &[&str] = &["@status", "\"@method\";req", "date", "content-type", "content-digest"];

/// Signer function that generates a response with a signature from response itself and corresponding request
async fn signer<B>(&mut res: Response<B>, corresponding_req: &Request<B>) -> HttpSigResult<()> {
  // build signature params that indicates objects to be signed
  let covered_components = COVERED_COMPONENTS
    .iter()
    .map(|v| message_component::HttpMessageComponentId::try_from(*v))
    .collect::<Result<Vec<_>, _>>()
    .unwrap();
  let mut signature_params = HttpSignatureParams::try_new(&covered_components).unwrap();

  // specify algorithm name since we cannot always infer it from key info
  let alg = AlgorithmName::Ed25519;

  // set signing/verifying key information, alg and keyid
  let secret_key = SecretKey::from_pem(&alg, SECRET_KEY_STRING).unwrap();
  signature_params.set_key_info(&secret_key);

  req
    .set_message_signature(&signature_params, &secret_key, Some("custom_sig_name"), Some(corresponding_req))
    .await
}

/// Validation function that verifies a response with a signature from response itself and sent request
async fn verifier<B>(res: &Response<B>, sent_req: &Request<B>) -> HttpSigResult<SignatureName> {
  // specify algorithm name since we cannot always infer it from key info
  let alg = AlgorithmName::Ed25519; // directly use Ed25519 algorithm
  // or else infer it from the response. Find your public key from IndexMap with alg and key_id pairs
  // let alg_key_id_map = res.get_alg_key_ids().unwrap();
  let public_key = PublicKey::from_pem(&alg, PUBLIC_KEY_STRING).unwrap();
  let key_id = public_key.key_id();

  // verify signature with checking key_id
  res.verify_message_signature(&public_key, Some(&key_id), Some(sent_req)).await
}
```

## Examples

See [./httpsig-hyper/examples](./httpsig-hyper/examples/) for detailed examples with `hyper` extension.
