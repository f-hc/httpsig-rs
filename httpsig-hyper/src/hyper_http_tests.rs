use super::{
    super::{
        ContentDigestType,
        error::HyperDigestError,
        hyper_content_digest::{RequestContentDigest, ResponseContentDigest},
    },
    *,
};
use http_body_util::{BodyExt, Full};
use httpsig::prelude::{AlgorithmName, PublicKey, SecretKey, SharedKey};

type BoxBody = http_body_util::combinators::BoxBody<bytes::Bytes, HyperDigestError>;

const EDDSA_SECRET_KEY: &str = r##"-----BEGIN PRIVATE KEY-----
MC4CAQAwBQYDK2VwBCIEIDSHAE++q1BP7T8tk+mJtS+hLf81B0o6CFyWgucDFN/C
-----END PRIVATE KEY-----
"##;
const EDDSA_PUBLIC_KEY: &str = r##"-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEA1ixMQcxO46PLlgQfYS46ivFd+n0CcDHSKUnuhm3i1O0=
-----END PUBLIC KEY-----
"##;
// const EDDSA_KEY_ID: &str = "gjrE7ACMxgzYfFHgabgf4kLTg1eKIdsJ94AiFTFj1is=";
const COVERED_COMPONENTS_REQ: &[&str] = &["@method", "date", "content-type", "content-digest"];
const COVERED_COMPONENTS_RES: &[&str] = &[
    "@status",
    "\"@method\";req",
    "date",
    "content-type",
    "\"content-digest\";req",
];

async fn build_request() -> Request<BoxBody> {
    let body = Full::new(&b"{\"hello\": \"world\"}"[..]);
    let req = Request::builder()
    .method("GET")
    .uri("https://example.com/parameters?var=this%20is%20a%20big%0Amultiline%20value&bar=with+plus+whitespace&fa%C3%A7ade%22%3A%20=something")
    .header("date", "Sun, 09 May 2021 18:30:00 GMT")
    .header("content-type", "application/json")
    .header("content-type", "application/json-patch+json")
    .body(body)
    .unwrap();
    req.set_content_digest(&ContentDigestType::Sha256)
        .await
        .unwrap()
}

async fn build_response() -> Response<BoxBody> {
    let body = Full::new(&b"{\"hello\": \"world!!\"}"[..]);
    let res = Response::builder()
        .status(200)
        .header("date", "Sun, 09 May 2021 18:30:00 GMT")
        .header("content-type", "application/json")
        .header("content-type", "application/json-patch+json")
        .body(body)
        .unwrap();
    res.set_content_digest(&ContentDigestType::Sha256)
        .await
        .unwrap()
}

fn build_covered_components_req() -> Vec<HttpMessageComponentId> {
    COVERED_COMPONENTS_REQ
        .iter()
        .map(|&s| HttpMessageComponentId::try_from(s).unwrap())
        .collect()
}

fn build_covered_components_res() -> Vec<HttpMessageComponentId> {
    COVERED_COMPONENTS_RES
        .iter()
        .map(|&s| HttpMessageComponentId::try_from(s).unwrap())
        .collect()
}

/// Helper to build a request with query parameters (no content-digest needed)
fn build_query_request() -> Request<BoxBody> {
    let body = Full::new(bytes::Bytes::new())
        .map_err(|never| match never {})
        .boxed();
    Request::builder()
        .method("GET")
        .uri("https://example.com/path?foo=bar&id=123&x=y")
        .header("date", "Sun, 09 May 2021 18:30:00 GMT")
        .body(body)
        .unwrap()
}

// ---- Component extraction ----

#[tokio::test]
async fn test_extract_component_from_request() {
    let req = build_request().await;
    let req_or_res = RequestOrResponse::Request(&req);

    let component_id_method = HttpMessageComponentId::try_from("\"@method\"").unwrap();
    let component = extract_http_message_component(&req_or_res, &component_id_method).unwrap();
    assert_eq!(component.to_string(), "\"@method\": GET");

    let component_id = HttpMessageComponentId::try_from("\"date\"").unwrap();
    let component = extract_http_message_component(&req_or_res, &component_id).unwrap();
    assert_eq!(
        component.to_string(),
        "\"date\": Sun, 09 May 2021 18:30:00 GMT"
    );

    let component_id = HttpMessageComponentId::try_from("content-type").unwrap();
    let component = extract_http_field(&req_or_res, &component_id).unwrap();
    assert_eq!(
        component.to_string(),
        "\"content-type\": application/json, application/json-patch+json"
    );

    let component_id = HttpMessageComponentId::try_from("content-digest").unwrap();
    let component = extract_http_message_component(&req_or_res, &component_id).unwrap();
    assert_eq!(
        component.to_string(),
        "\"content-digest\": sha-256=:X48E9qOokqqrvdts8nOJRJN3OWDUoyWxBf7kbu9DBPE=:"
    );
}

#[tokio::test]
async fn test_extract_signature_params_from_request() {
    let mut req = build_request().await;
    let headers = req.headers_mut();
    headers.insert(
        "signature-input",
        http::HeaderValue::from_static(r##"sig1=("@method" "@authority")"##),
    );
    let component_id = HttpMessageComponentId::try_from("@signature-params").unwrap();
    let req_or_res = RequestOrResponse::Request(&req);
    let component = extract_http_message_component(&req_or_res, &component_id).unwrap();
    assert_eq!(
        component.to_string(),
        "\"@signature-params\": (\"@method\" \"@authority\")"
    );
    assert_eq!(component.value.to_string(), r##"("@method" "@authority")"##);
    assert_eq!(
        component.value.as_field_value(),
        r##"sig1=("@method" "@authority")"##
    );
    assert_eq!(
        component.value.as_component_value(),
        r##"("@method" "@authority")"##
    );
    assert_eq!(component.value.key(), Some("sig1"));
}

#[tokio::test]
async fn test_build_signature_base_from_request() {
    let req = build_request().await;

    const SIGPARA: &str = r##";created=1704972031;alg="ed25519";keyid="gjrE7ACMxgzYfFHgabgf4kLTg1eKIdsJ94AiFTFj1is=""##;
    let values = (
        r##""@method" "content-type" "date" "content-digest""##,
        SIGPARA,
    );
    let signature_params =
        HttpSignatureParams::try_from(format!("({}){}", values.0, values.1).as_str()).unwrap();

    let req_or_res = RequestOrResponse::Request(&req);
    let signature_base =
        build_signature_base(&req_or_res, &signature_params, None as Option<&Request<()>>).unwrap();
    assert_eq!(
        signature_base.to_string(),
        r##""@method": GET
"content-type": application/json, application/json-patch+json
"date": Sun, 09 May 2021 18:30:00 GMT
"content-digest": sha-256=:X48E9qOokqqrvdts8nOJRJN3OWDUoyWxBf7kbu9DBPE=:
"@signature-params": ("@method" "content-type" "date" "content-digest");created=1704972031;alg="ed25519";keyid="gjrE7ACMxgzYfFHgabgf4kLTg1eKIdsJ94AiFTFj1is=""##
    );
}

#[tokio::test]
async fn test_extract_tuples_from_request() {
    let mut req = build_request().await;
    let headers = req.headers_mut();
    headers.insert(
        "signature-input",
        http::HeaderValue::from_static(r##"sig11=("@method" "@authority");created=1704972031"##),
    );
    headers.insert(
    "signature",
    http::HeaderValue::from_static(
      r##"sig11=:wqcAqbmYJ2ji2glfAMaRy4gruYYnx2nEFN2HN6jrnDnQCK1u02Gb04v9EDgwUPiu4A0w6vuQv5lIp5WPpBKRCw==:"##,
    ),
  );

    let req_or_res = RequestOrResponse::Request(&req);
    let tuples = extract_signature_headers_with_name(&req_or_res).unwrap();
    assert_eq!(tuples.len(), 1);
    assert_eq!(tuples.get("sig11").unwrap().signature_name(), "sig11");
    assert_eq!(
        tuples.get("sig11").unwrap().signature_params().to_string(),
        r##"("@method" "@authority");created=1704972031"##
    );
}

// ---- Sign and verify ----
const HMACSHA256_SECRET_KEY: &str =
    r##"uzvJfB4u3N0Jy4T7NZ75MDVcr8zSTInedJtkgcu46YW4XByzNJjxBdtjUkdJPBtbmHhIDi6pcl8jsasjlTMtDQ=="##;

#[tokio::test]
async fn test_set_verify_with_key_id_hmac_sha256() {
    let mut req = build_request().await;
    let secret_key =
        SharedKey::from_base64(&AlgorithmName::HmacSha256, HMACSHA256_SECRET_KEY).unwrap();
    let mut signature_params =
        HttpSignatureParams::try_new(&build_covered_components_req()).unwrap();
    signature_params.set_key_info(&secret_key);
    // Random nonce is highly recommended for HMAC
    signature_params.set_random_nonce();

    req.set_message_signature(&signature_params, &secret_key, None)
        .await
        .unwrap();

    let org_key_id = VerifyingKey::key_id(&secret_key);
    let (alg, key_id) = req.get_alg_key_ids().unwrap().into_iter().next().unwrap().1;
    let alg = alg.unwrap();
    let key_id = key_id.unwrap();
    assert_eq!(org_key_id, key_id);
    let verification_key = SharedKey::from_base64(&alg, HMACSHA256_SECRET_KEY).unwrap();
    let verification_res = req
        .verify_message_signature(&verification_key, Some(&key_id))
        .await;
    assert!(verification_res.is_ok());

    let verification_res = req
        .verify_message_signature(&verification_key, Some("NotFoundKeyId"))
        .await;
    assert!(verification_res.is_err());
}

// ---- Derived component parameter validation ----

#[test]
fn test_extract_derived_component_rejects_name_on_non_query_param() {
    let req = build_query_request();
    let req_or_res = RequestOrResponse::Request(&req);
    // `@method;name="foo"` is invalid — `name` is only for `@query-param`
    let id = HttpMessageComponentId::try_from("\"@method\";name=\"foo\"");
    // component_id parsing itself may reject this; if it doesn't, extraction should
    if let Ok(id) = id {
        let result = extract_derived_component(&req_or_res, &id);
        assert!(result.is_err(), "expected error for `name` on `@method`");
    }
}

#[test]
fn test_extract_derived_component_rejects_sf_on_derived() {
    let req = build_query_request();
    let req_or_res = RequestOrResponse::Request(&req);
    // `@method;sf` is invalid — `sf` is only for HTTP field components
    let id = HttpMessageComponentId::try_from("\"@method\";sf");
    if let Ok(id) = id {
        let result = extract_derived_component(&req_or_res, &id);
        assert!(
            result.is_err(),
            "expected error for `sf` on derived component"
        );
    }
}

// ---- RFC 9421 §2.2: Derived component extraction values ----

#[test]
fn test_extract_derived_components_values() {
    let req = build_query_request();
    // URI: https://example.com/path?foo=bar&id=123&x=y
    let req_or_res = RequestOrResponse::Request(&req);

    // @method (§2.2.1)
    let id = HttpMessageComponentId::try_from("@method").unwrap();
    let c = extract_derived_component(&req_or_res, &id).unwrap();
    assert_eq!(c.to_string(), "\"@method\": GET");

    // @target-uri (§2.2.2)
    let id = HttpMessageComponentId::try_from("@target-uri").unwrap();
    let c = extract_derived_component(&req_or_res, &id).unwrap();
    assert_eq!(
        c.to_string(),
        "\"@target-uri\": https://example.com/path?foo=bar&id=123&x=y"
    );

    // @authority (§2.2.3)
    let id = HttpMessageComponentId::try_from("@authority").unwrap();
    let c = extract_derived_component(&req_or_res, &id).unwrap();
    assert_eq!(c.to_string(), "\"@authority\": example.com");

    // @scheme (§2.2.4)
    let id = HttpMessageComponentId::try_from("@scheme").unwrap();
    let c = extract_derived_component(&req_or_res, &id).unwrap();
    assert_eq!(c.to_string(), "\"@scheme\": https");

    // @path (§2.2.6)
    let id = HttpMessageComponentId::try_from("@path").unwrap();
    let c = extract_derived_component(&req_or_res, &id).unwrap();
    assert_eq!(c.to_string(), "\"@path\": /path");

    // @query (§2.2.7)
    let id = HttpMessageComponentId::try_from("@query").unwrap();
    let c = extract_derived_component(&req_or_res, &id).unwrap();
    assert_eq!(c.to_string(), "\"@query\": ?foo=bar&id=123&x=y");

    // @query-param;name="id" (§2.2.8)
    let id = HttpMessageComponentId::try_from("\"@query-param\";name=\"id\"").unwrap();
    let c = extract_derived_component(&req_or_res, &id).unwrap();
    assert_eq!(c.to_string(), "\"@query-param\";name=\"id\": 123");
}

// ---- RFC 9421 §2.4: @query-param;name="...";req on response ----

#[cfg(feature = "haetae-signature")]
mod haetae_tests {
    use super::*;
    use httpsig::prelude::{HaetaeSigningMode, VerifyingKey};

    const HAETAE_SEED: [u8; 32] = [0x2a; 32];

    #[tokio::test]
    async fn test_haetae_request_sign_verify_all_modes() {
        for alg in [
            AlgorithmName::Haetae2,
            AlgorithmName::Haetae3,
            AlgorithmName::Haetae5,
        ] {
            let mut req = build_request().await;
            let secret_key = SecretKey::from_bytes(&alg, &HAETAE_SEED)
                .unwrap()
                .with_haetae_signing_mode(HaetaeSigningMode::Deterministic);
            let public_key = secret_key.public_key();
            let mut signature_params =
                HttpSignatureParams::try_new(&build_covered_components_req()).unwrap();
            signature_params.set_key_info(&secret_key);

            req.set_message_signature(&signature_params, &secret_key, None)
                .await
                .unwrap();
            let signature_input = req
                .headers()
                .get("signature-input")
                .unwrap()
                .to_str()
                .unwrap();
            assert!(signature_input.contains(&format!("alg=\"{}\"", alg.as_str())));
            assert!(signature_input.contains(&format!("keyid=\"{}\"", public_key.key_id())));
            req.verify_message_signature(&public_key, None)
                .await
                .unwrap();
            assert!(
                req.verify_message_signature(&public_key, Some("NotFoundKeyId"))
                    .await
                    .is_err()
            );

            // Import the exported PEM keys and verify a fresh signed request.
            let secret_key_pem = secret_key.to_pem().unwrap();
            let public_key_pem = public_key.to_pem().unwrap();
            assert!(!secret_key_pem.contains('\r'));
            assert!(!public_key_pem.contains('\r'));
            let imported_secret = SecretKey::from_pem(&alg, &secret_key_pem).unwrap();
            let imported_public = PublicKey::from_pem(&alg, &public_key_pem).unwrap();
            assert_eq!(imported_secret.public_key().key_id(), public_key.key_id());
            assert_eq!(imported_public.key_id(), public_key.key_id());
            assert_eq!(
                imported_secret.haetae_signing_mode(),
                Some(HaetaeSigningMode::Randomized)
            );

            let mut req_from_pem = build_request().await;
            let mut params_from_pem =
                HttpSignatureParams::try_new(&build_covered_components_req()).unwrap();
            params_from_pem.set_key_info(&imported_secret);
            req_from_pem
                .set_message_signature(&params_from_pem, &imported_secret, None)
                .await
                .unwrap();
            req_from_pem
                .verify_message_signature(&imported_public, None)
                .await
                .unwrap();

            // Tampering with a covered header must make verification fail.
            req_from_pem.headers_mut().insert(
                "date",
                http::HeaderValue::from_static("Mon, 01 Jan 2024 00:00:00 GMT"),
            );
            assert!(
                req_from_pem
                    .verify_message_signature(&imported_public, None)
                    .await
                    .is_err()
            );
        }
    }

    #[tokio::test]
    async fn test_haetae_response_sign_verify() {
        let req = build_request().await;
        let mut res = build_response().await;
        let alg = AlgorithmName::Haetae3;
        let secret_key = SecretKey::from_bytes(&alg, &HAETAE_SEED).unwrap();
        let public_key = secret_key.public_key();
        let mut signature_params =
            HttpSignatureParams::try_new(&build_covered_components_res()).unwrap();
        signature_params.set_key_info(&secret_key);

        res.set_message_signature(&signature_params, &secret_key, None, Some(&req))
            .await
            .unwrap();
        res.verify_message_signature(&public_key, None, Some(&req))
            .await
            .unwrap();
        assert!(
            res.verify_message_signature(&public_key, Some("NotFoundKeyId"), Some(&req))
                .await
                .is_err()
        );

        let public_key_der = public_key.to_der().unwrap();
        let imported_public = PublicKey::from_der(&alg, &public_key_der).unwrap();
        res.verify_message_signature(&imported_public, None, Some(&req))
            .await
            .unwrap();

        let other_mode_key = SecretKey::from_bytes(&AlgorithmName::Haetae2, &HAETAE_SEED)
            .unwrap()
            .public_key();
        assert!(
            res.verify_message_signature(&other_mode_key, None, Some(&req))
                .await
                .is_err()
        );
    }
}
