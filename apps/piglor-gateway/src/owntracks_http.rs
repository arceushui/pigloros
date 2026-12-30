//! Strict local HTTP decoding for V1 `OwnTracks` ingress.

use crate::{
    problem::{ProblemCodeV1, ProblemV1},
    Gateway, GatewayError, OwnTracksIngressResult,
};
use axum::{
    body::{to_bytes, Body},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
};
use pos_core::{CanonicalBytes, ConsentError, CoreError};
use pos_plugin_geo::{
    CompactLocationMetadata, CompactLocationObservation, SourceTimeBucket, V1SpatialCloaker,
    Wgs84Point,
};
pub(crate) const OWNTRACKS_MAX_BODY_BYTES: usize = 65_536;

pub(crate) async fn post_owntracks(gateway: Gateway, headers: HeaderMap, body: Body) -> Response {
    let Ok(bytes) = to_bytes(body, OWNTRACKS_MAX_BODY_BYTES).await else {
        return error(ProblemV1::new(
            ProblemCodeV1::ResourceLimitExceeded,
            StatusCode::PAYLOAD_TOO_LARGE,
            "body_too_large",
        ));
    };
    if bytes.is_empty() {
        return accepted();
    }
    if !is_json(&headers) {
        return error(ProblemV1::new(
            ProblemCodeV1::InvalidRequest,
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "unsupported_media_type",
        ));
    }
    let Some((handle, secret)) = basic_credentials(&headers) else {
        return error(ProblemV1::new(
            ProblemCodeV1::Unauthenticated,
            StatusCode::UNAUTHORIZED,
            "unauthorized",
        ));
    };
    let payload = match minimize_location(&bytes) {
        Ok(payload) => payload,
        Err(LocationDecodeError::MalformedJson) => {
            return error(ProblemV1::new(
                ProblemCodeV1::InvalidRequest,
                StatusCode::BAD_REQUEST,
                "malformed_json",
            ));
        }
        Err(LocationDecodeError::InvalidLocation) => {
            return error(ProblemV1::new(
                ProblemCodeV1::InvalidRequest,
                StatusCode::UNPROCESSABLE_ENTITY,
                "invalid_location",
            ));
        }
    };
    drop(bytes);
    let result = gateway
        .admit_owntracks_ingress(handle, secret, payload)
        .await;
    owntracks_response(&result)
}

/// The empty JSON list an `OwnTracks` client reads as success.
fn accepted() -> Response {
    let json = (header::CONTENT_TYPE, "application/json");
    (StatusCode::OK, [json], "[]").into_response()
}

fn owntracks_response(result: &Result<OwnTracksIngressResult, GatewayError>) -> Response {
    match result {
        Ok(OwnTracksIngressResult::RateLimited) => {
            let mut response = error(
                ProblemV1::new(
                    ProblemCodeV1::ResourceLimitExceeded,
                    StatusCode::TOO_MANY_REQUESTS,
                    "rate_limited",
                )
                .retryable(),
            );
            response
                .headers_mut()
                .insert(header::RETRY_AFTER, HeaderValue::from_static("1"));
            response
        }
        Ok(OwnTracksIngressResult::Accepted | OwnTracksIngressResult::Duplicate) => accepted(),
        Ok(OwnTracksIngressResult::Conflict)
        | Err(GatewayError::Store(CoreError::GeographicAdmissionValidationFailed)) => {
            error(ProblemV1::new(
                ProblemCodeV1::Unauthorized,
                StatusCode::FORBIDDEN,
                "forbidden",
            ))
        }
        Err(GatewayError::Store(CoreError::GeographicAdmissionAuthenticationFailed)) => {
            error(ProblemV1::new(
                ProblemCodeV1::Unauthenticated,
                StatusCode::UNAUTHORIZED,
                "unauthorized",
            ))
        }
        Ok(OwnTracksIngressResult::Unavailable) | Err(_) => {
            error(unserved_problem(result.as_ref().err()))
        }
    }
}

/// The answer for a location whose Timeline an erasure froze, or that the
/// host takes no person's data for.
fn refused_problem(error: &GatewayError) -> ProblemV1 {
    if matches!(error, GatewayError::Store(_)) {
        ProblemV1::new(ProblemCodeV1::Deleted, StatusCode::FORBIDDEN, "deleted")
    } else {
        ProblemV1::new(
            ProblemCodeV1::IncompatibleProfile,
            StatusCode::CONFLICT,
            "incompatible-profile",
        )
    }
}

/// The problem of a location that was not served: a consent or erasure refusal
/// is final, anything else is worth retrying.
fn unserved_problem(failure: Option<&GatewayError>) -> ProblemV1 {
    match failure {
        Some(GatewayError::Consent(
            ConsentError::NoConsent
            | ConsentError::Revoked
            | ConsentError::Expired
            | ConsentError::ModalityNotGranted
            | ConsentError::GeoResolutionNotPermitted,
        )) => ProblemV1::new(
            ProblemCodeV1::Unauthorized,
            StatusCode::FORBIDDEN,
            "forbidden",
        ),
        Some(
            error @ (GatewayError::Store(CoreError::ErasureAccessFrozen)
            | GatewayError::IncompatibleProfile
            | GatewayError::NoResidentKeys),
        ) => refused_problem(error),
        _ => ProblemV1::new(
            ProblemCodeV1::TemporarilyUnavailable,
            StatusCode::SERVICE_UNAVAILABLE,
            "unavailable",
        )
        .retryable(),
    }
}

fn is_json(headers: &HeaderMap) -> bool {
    headers
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
        .is_some_and(|value| value.trim().eq_ignore_ascii_case("application/json"))
}

fn basic_credentials(headers: &HeaderMap) -> Option<([u8; 32], [u8; 32])> {
    let value = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let encoded = value.strip_prefix("Basic ")?;
    let decoded = decode_base64(encoded)?;
    let separator = decoded.iter().position(|byte| *byte == b':')?;
    let (handle, secret_with_separator) = decoded.split_at(separator);
    let secret = &secret_with_separator[1..];
    Some((decode_hex_32(handle)?, decode_hex_32(secret)?))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LocationDecodeError {
    MalformedJson,
    InvalidLocation,
}

fn minimize_location(bytes: &[u8]) -> Result<CanonicalBytes, LocationDecodeError> {
    let value: serde_json::Value =
        serde_json::from_slice(bytes).map_err(|_| LocationDecodeError::MalformedJson)?;
    let object = value
        .as_object()
        .ok_or(LocationDecodeError::InvalidLocation)?;
    if object.get("_type").and_then(serde_json::Value::as_str) != Some("location") {
        return Err(LocationDecodeError::InvalidLocation);
    }
    let latitude = object
        .get("lat")
        .and_then(serde_json::Value::as_f64)
        .ok_or(LocationDecodeError::InvalidLocation)?;
    let longitude = object
        .get("lon")
        .and_then(serde_json::Value::as_f64)
        .ok_or(LocationDecodeError::InvalidLocation)?;
    let source_time = object
        .get("tst")
        .and_then(serde_json::Value::as_i64)
        .ok_or(LocationDecodeError::InvalidLocation)?;
    let point =
        Wgs84Point::new(latitude, longitude).map_err(|_| LocationDecodeError::InvalidLocation)?;
    let cell = V1SpatialCloaker::new().cloak(point);
    let metadata =
        CompactLocationMetadata::v1(SourceTimeBucket::new(source_time.div_euclid(15 * 60)));
    CompactLocationObservation::new(cell, metadata)
        .canonical_bytes()
        .map_err(|_| LocationDecodeError::InvalidLocation)
}

fn decode_hex_32(value: &[u8]) -> Option<[u8; 32]> {
    if value.len() != 64 {
        return None;
    }
    let mut decoded = [0; 32];
    for (index, pair) in value.chunks_exact(2).enumerate() {
        decoded[index] = (hex_nibble(pair[0])? << 4) | hex_nibble(pair[1])?;
    }
    Some(decoded)
}

const fn hex_nibble(value: u8) -> Option<u8> {
    match value {
        b'0'..=b'9' => Some(value - b'0'),
        b'a'..=b'f' => Some(value - b'a' + 10),
        _ => None,
    }
}

fn decode_base64(value: &str) -> Option<Vec<u8>> {
    let bytes = value.as_bytes();
    if bytes.is_empty() || !bytes.len().is_multiple_of(4) {
        return None;
    }
    let mut decoded = Vec::with_capacity((bytes.len() / 4) * 3);
    for (index, chunk) in bytes.chunks_exact(4).enumerate() {
        let last = index + 1 == bytes.len() / 4;
        let a = base64_value(chunk[0])?;
        let b = base64_value(chunk[1])?;
        let c = if chunk[2] == b'=' {
            None
        } else {
            Some(base64_value(chunk[2])?)
        };
        let d = if chunk[3] == b'=' {
            None
        } else {
            Some(base64_value(chunk[3])?)
        };
        if !last && (c.is_none() || d.is_none()) || c.is_none() && d.is_some() {
            return None;
        }
        decoded.push((a << 2) | (b >> 4));
        if let Some(c) = c {
            decoded.push((b << 4) | (c >> 2));
            if let Some(d) = d {
                decoded.push((c << 6) | d);
            }
        }
    }
    Some(decoded)
}

const fn base64_value(value: u8) -> Option<u8> {
    match value {
        b'A'..=b'Z' => Some(value - b'A'),
        b'a'..=b'z' => Some(value - b'a' + 26),
        b'0'..=b'9' => Some(value - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

/// An `OwnTracks` ingress failure as a v1 problem; the Gateway router renders its body.
fn error(problem: ProblemV1) -> Response {
    problem.into_response()
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    trait TestResultExt<T> {
        fn test_ok(self) -> Result<T, Box<dyn std::error::Error + Send + Sync>>;
    }

    impl<T, E: std::fmt::Debug> TestResultExt<T> for Result<T, E> {
        fn test_ok(self) -> Result<T, Box<dyn std::error::Error + Send + Sync>> {
            self.map_err(|error| format!("unexpected error: {error:?}").into())
        }
    }

    use super::{basic_credentials, minimize_location, owntracks_response, post_owntracks};
    use crate::telemetry::tests::{assert_commits, commits};
    use crate::{
        problem::{ProblemCodeV1, ProblemV1},
        Gateway, GatewayError, OwnTracksIngressResult, OwnTracksOwnerKey,
    };
    use axum::{
        body::{to_bytes, Body},
        http::{header, HeaderMap, HeaderValue, StatusCode},
    };
    use pos_core::{
        geo_admission::{GeoLocationAdmissionInputV1, GeoLocationAdmissionRequestV1},
        CanonicalBytes, ConsentError, ConsentGrantPolicyV1, CoreError, EntityId,
        ErasureContainmentGateV1, ErasureRecoveryLimitsV1, EventStore, GeoLocationAdmissionFenceV1,
        OwnTracksEnrollmentRequestV1, OwnTracksEnrollmentStore, Seq, TimelineId, TimelineMeta,
    };
    use pos_runtime::ErasureExecutionHostV1;
    use pos_store::{memory::MemoryStore, open_store, sqlite::SqliteStore, StoreConfig};
    use std::sync::Arc;
    use tokio::sync::mpsc;

    #[test]
    fn basic_credentials_reject_malformed_values() -> Result<(), Box<dyn std::error::Error>> {
        let mut headers = HeaderMap::new();
        assert_eq!(basic_credentials(&headers), None);
        headers.insert(
            header::AUTHORIZATION,
            HeaderValue::from_static(
                "Basic MDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwOjExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMQ==",
            ),
        );
        assert_eq!(basic_credentials(&headers), None);
        headers.insert(
            header::AUTHORIZATION,
            HeaderValue::from_static("Basic not-base64"),
        );
        assert_eq!(basic_credentials(&headers), None);
        headers.insert(
            header::AUTHORIZATION,
            HeaderValue::from_static("Bearer YWJj"),
        );
        assert_eq!(basic_credentials(&headers), None);
        headers.insert(
            header::AUTHORIZATION,
            HeaderValue::from_static("Basic YWJj"),
        );
        assert_eq!(basic_credentials(&headers), None);
        headers.insert(
            header::AUTHORIZATION,
            HeaderValue::from_static("Basic OmJi"),
        );
        assert_eq!(basic_credentials(&headers), None);
        headers.insert(
            header::AUTHORIZATION,
            HeaderValue::from_bytes(b"Basic \xff")?,
        );
        assert_eq!(basic_credentials(&headers), None);
        Ok(())
    }

    #[test]
    fn basic_credentials_accept_pairing_hex() -> Result<(), Box<dyn std::error::Error + Send + Sync>>
    {
        let credential = format!("{}:{}", "0".repeat(64), "1".repeat(64));
        let mut headers = HeaderMap::new();
        headers.insert(
            header::AUTHORIZATION,
            HeaderValue::from_str(&format!("Basic {}", base64_encode(&credential))).test_ok()?,
        );
        assert_eq!(basic_credentials(&headers), Some(([0; 32], [17; 32])));

        Ok(())
    }

    fn base64_encode(value: &str) -> String {
        const TABLE: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut encoded = String::new();
        for chunk in value.as_bytes().chunks(3) {
            let first = chunk[0];
            let second = *chunk.get(1).unwrap_or(&0);
            let third = *chunk.get(2).unwrap_or(&0);
            encoded.push(char::from(TABLE[usize::from(first >> 2)]));
            encoded.push(char::from(
                TABLE[usize::from((first & 0x03) << 4 | second >> 4)],
            ));
            encoded.push(if chunk.len() > 1 {
                char::from(TABLE[usize::from((second & 0x0f) << 2 | third >> 6)])
            } else {
                '='
            });
            encoded.push(if chunk.len() > 2 {
                char::from(TABLE[usize::from(third & 0x3f)])
            } else {
                '='
            });
        }
        encoded
    }

    fn authenticated_headers(
        content_type: &'static str,
    ) -> Result<HeaderMap, Box<dyn std::error::Error + Send + Sync>> {
        let credential = format!("{}:{}", "0".repeat(64), "1".repeat(64));
        let mut headers = HeaderMap::new();
        headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
        headers.insert(
            header::AUTHORIZATION,
            HeaderValue::from_str(&format!("Basic {}", base64_encode(&credential))).test_ok()?,
        );
        Ok(headers)
    }

    fn location_body() -> Body {
        Body::from(&br#"{"_type":"location","lat":37.7749,"lon":-122.4194,"tst":1}"#[..])
    }

    fn enrolled_store(
    ) -> Result<(MemoryStore, TimelineId, EntityId), Box<dyn std::error::Error + Send + Sync>> {
        let entity = EntityId::new();
        let mut store = MemoryStore::new();
        let meta = TimelineMeta::root_owned("owntracks-http-test", entity);
        let timeline = store.create_timeline_with_meta(meta).test_ok()?.id();
        pair(&mut store, timeline, entity)?;
        Ok((store, timeline, entity))
    }

    /// Pair `entity` on `timeline` with the credential of `authenticated_headers`.
    fn pair(
        store: &mut impl OwnTracksEnrollmentStore,
        timeline: TimelineId,
        entity: EntityId,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        const OWNER_KEY: [u8; 32] = [7; 32];
        let handle = [0; 32];
        let secret = [17; 32];
        let mut material = Vec::with_capacity(96);
        material.extend_from_slice(b"pigloros/owntracks/verifier/v1\0");
        material.extend_from_slice(&handle);
        material.extend_from_slice(&secret);
        store
            .pair_owntracks_enrollment(OwnTracksEnrollmentRequestV1::new(
                timeline,
                entity,
                GeoLocationAdmissionFenceV1::new(1, ([1; 32], 2, [2; 32]), (1, false, 3)),
                *blake3::keyed_hash(&OWNER_KEY, &material).as_bytes(),
            ))
            .test_ok()?;
        Ok(())
    }

    fn consent_grant(subject_id: EntityId) -> ConsentGrantPolicyV1 {
        ConsentGrantPolicyV1 {
            subject_id,
            grantee_id: EntityId::new(),
            purpose_digest: [0; 32],
            modalities: pos_core::MODALITY_LOCATION,
            min_geo_resolution: 1,
            fork_permitted: false,
            export_permitted: false,
            retention_days: 0,
            expiry_secs: 0,
            grant_seq: 1,
        }
    }

    #[test]
    fn minimization_discards_extra_telemetry_and_rejects_invalid_locations(
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let first = minimize_location(
            br#"{"_type":"location","lat":37.7749,"lon":-122.4194,"tst":1,"acc":2,"tid":"x"}"#,
        )
        .test_ok()?;
        let second = minimize_location(
            br#"{"_type":"location","lat":37.7749,"lon":-122.4194,"tst":901,"acc":2,"tid":"x"}"#,
        )
        .test_ok()?;
        assert_ne!(first, second);
        assert!(minimize_location(br#"{"_type":"waypoint","lat":0,"lon":0,"tst":1}"#).is_err());
        assert!(minimize_location(br#"{"_type":"location","lat":91,"lon":0,"tst":1}"#).is_err());
        assert!(minimize_location(br#"{"_type":"location","lat":0,"lon":0,"tst":1.5}"#).is_err());
        for missing in [
            br"{}".as_slice(),
            br"[]".as_slice(),
            br#"{"_type":"location","lon":0,"tst":1}"#.as_slice(),
            br#"{"_type":"location","lat":0,"tst":1}"#.as_slice(),
            br#"{"_type":"location","lat":0,"lon":0}"#.as_slice(),
        ] {
            assert!(minimize_location(missing).is_err());
        }

        Ok(())
    }

    #[test]
    fn decoders_cover_hex_base64_alphabets_and_padding() {
        assert_eq!(super::hex_nibble(b'a'), Some(10));
        assert_eq!(super::hex_nibble(b'X'), None);
        assert_eq!(super::decode_hex_32(&[b'0'; 64]), Some([0; 32]));
        assert_eq!(super::decode_hex_32(&[b'0'; 63]), None);

        assert_eq!(super::decode_base64("YWJj"), Some(b"abc".to_vec()));
        assert_eq!(super::decode_base64("YWJjZA=="), Some(b"abcd".to_vec()));
        assert!(super::decode_base64("YQ==YQ==").is_none());
        assert!(super::decode_base64("YQ=A").is_none());
        assert_eq!(super::base64_value(b'a'), Some(26));
        assert_eq!(super::base64_value(b'0'), Some(52));
        assert_eq!(super::base64_value(b'+'), Some(62));
        assert_eq!(super::base64_value(b'/'), Some(63));
        assert_eq!(super::base64_value(b'?'), None);
    }

    #[test]
    fn maps_conflict_and_unavailable_ingress_results() {
        assert_eq!(
            owntracks_response(&Ok(OwnTracksIngressResult::Accepted)).status(),
            StatusCode::OK
        );
        assert_eq!(
            owntracks_response(&Ok(OwnTracksIngressResult::Duplicate)).status(),
            StatusCode::OK
        );
        let rate_limited = owntracks_response(&Ok(OwnTracksIngressResult::RateLimited));
        assert_eq!(rate_limited.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(
            rate_limited
                .headers()
                .get(header::RETRY_AFTER)
                .and_then(|value| value.to_str().ok()),
            Some("1")
        );
        assert_eq!(
            owntracks_response(&Ok(OwnTracksIngressResult::Conflict)).status(),
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            owntracks_response(&Ok(OwnTracksIngressResult::Unavailable)).status(),
            StatusCode::SERVICE_UNAVAILABLE
        );
        for refusal in [
            ConsentError::NoConsent,
            ConsentError::Revoked,
            ConsentError::Expired,
            ConsentError::ModalityNotGranted,
            ConsentError::GeoResolutionNotPermitted,
        ] {
            assert_eq!(
                owntracks_response(&Err(GatewayError::Consent(refusal))).status(),
                StatusCode::FORBIDDEN
            );
        }
        assert_eq!(
            owntracks_response(&Err(GatewayError::Consent(ConsentError::Quarantined))).status(),
            StatusCode::SERVICE_UNAVAILABLE
        );
        assert_eq!(
            owntracks_response(&Err(GatewayError::Store(CoreError::ErasureAccessFrozen))).status(),
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            owntracks_response(&Err(GatewayError::Store(
                CoreError::GeographicAdmissionAuthenticationFailed,
            )))
            .status(),
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            owntracks_response(&Err(GatewayError::Store(CoreError::Storage(
                "closed".to_owned(),
            ))))
            .status(),
            StatusCode::SERVICE_UNAVAILABLE
        );
    }

    #[test]
    fn decode_base64_covers_all_branching_paths() {
        // is_empty() → None
        drop(super::decode_base64(""));
        // non-multiple-of-4 length → None
        drop(super::decode_base64("ab"));
        // single padding '=' (c=valid, d='=') — "hello" is "aGVsbG8="
        drop(super::decode_base64("aGVsbG8="));
        // double padding '==' — "a" is "YQ=="
        drop(super::decode_base64("YQ=="));
        // invalid char → base64_value returns None → outer None
        drop(super::decode_base64("!abc"));
        // URL-safe base64 chars '-' and '_'
        drop(super::decode_base64("ab-_"));
    }

    #[tokio::test]
    async fn empty_body_is_the_only_unauthenticated_success() {
        let result = empty_body_is_the_only_unauthenticated_success_impl().await;
        assert!(
            result.is_ok(),
            "empty_body_is_the_only_unauthenticated_success failed: {result:?}"
        );
    }

    async fn empty_body_is_the_only_unauthenticated_success_impl(
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let response = post_owntracks(
            Gateway::new(open_store(StoreConfig::Memory).test_ok()?),
            HeaderMap::new(),
            Body::empty(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()[header::CONTENT_TYPE], "application/json");
        assert_eq!(
            to_bytes(response.into_body(), 1024)
                .await
                .test_ok()?
                .as_ref(),
            b"[]"
        );

        Ok(())
    }

    #[tokio::test]
    async fn rejects_unsupported_media_type_unauthorized_and_invalid_location() {
        let result = rejects_unsupported_media_type_unauthorized_and_invalid_location_impl().await;
        assert!(
            result.is_ok(),
            "rejects_unsupported_media_type_unauthorized_and_invalid_location failed: {result:?}"
        );
    }

    async fn rejects_unsupported_media_type_unauthorized_and_invalid_location_impl(
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let gateway = Gateway::new(open_store(StoreConfig::Memory).test_ok()?);
        let response = post_owntracks(gateway.clone(), HeaderMap::new(), location_body()).await;
        assert_eq!(response.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);

        let mut json_headers = HeaderMap::new();
        json_headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json; charset=utf-8"),
        );
        let response = post_owntracks(gateway.clone(), json_headers, location_body()).await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

        let malformed_headers = authenticated_headers("application/json")?;
        let response = post_owntracks(
            gateway.clone(),
            malformed_headers,
            Body::from(&br#"{"_type":"location""#[..]),
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);

        let response = post_owntracks(
            gateway.clone(),
            authenticated_headers("application/json")?,
            Body::from(&br#"{"_type":"location","lat":91,"lon":0,"tst":1}"#[..]),
        )
        .await;
        assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);

        drop(gateway);

        Ok(())
    }

    #[tokio::test]
    async fn rejects_unauthorized_location_and_closed_executor() {
        let result = rejects_unauthorized_location_and_closed_executor_impl().await;
        assert!(
            result.is_ok(),
            "rejects_unauthorized_location_and_closed_executor failed: {result:?}"
        );
    }

    async fn rejects_unauthorized_location_and_closed_executor_impl(
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        const OWNER_KEY: [u8; 32] = [7; 32];
        const HANDLE: [u8; 32] = [0; 32];
        const SECRET: [u8; 32] = [17; 32];
        let response = post_owntracks(
            Gateway::new_with_owntracks_ingress_for_test(
                pos_store::memory::MemoryStore::new(),
                [0; 32],
            ),
            authenticated_headers("application/json")?,
            location_body(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

        let mut material = Vec::with_capacity(96);
        material.extend_from_slice(b"pigloros/owntracks/verifier/v1\0");
        material.extend_from_slice(&HANDLE);
        material.extend_from_slice(&SECRET);
        let mut store = pos_store::memory::MemoryStore::new();
        let timeline = store.create_timeline("owntracks-auth-status").test_ok()?;
        store
            .pair_owntracks_enrollment(OwnTracksEnrollmentRequestV1::new(
                timeline.id(),
                EntityId::new(),
                GeoLocationAdmissionFenceV1::new(1, ([1; 32], 2, [2; 32]), (1, false, 3)),
                *blake3::keyed_hash(&OWNER_KEY, &material).as_bytes(),
            ))
            .test_ok()?;
        let mut invalid_headers = authenticated_headers("application/json")?;
        let invalid_credential = format!("{}:{}", "0".repeat(64), "2".repeat(64));
        invalid_headers.insert(
            header::AUTHORIZATION,
            HeaderValue::from_str(&format!("Basic {}", base64_encode(&invalid_credential)))
                .test_ok()?,
        );
        let response = post_owntracks(
            Gateway::new_with_owntracks_ingress_for_test(store, OWNER_KEY),
            invalid_headers,
            location_body(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

        let (tx, rx) = mpsc::channel(1);
        drop(rx);
        let gateway = Gateway::with_executor_for_test(
            crate::executor::StoreExecutor::from_sender_for_test(tx),
        );
        let response = post_owntracks(
            gateway.clone(),
            authenticated_headers("application/json")?,
            location_body(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);

        drop(gateway);

        Ok(())
    }

    #[tokio::test]
    async fn oversized_body_is_rejected_before_authentication() {
        let result = oversized_body_is_rejected_before_authentication_impl().await;
        assert!(
            result.is_ok(),
            "oversized_body_is_rejected_before_authentication failed: {result:?}"
        );
    }

    async fn oversized_body_is_rejected_before_authentication_impl(
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let response = post_owntracks(
            Gateway::new(open_store(StoreConfig::Memory).test_ok()?),
            HeaderMap::new(),
            Body::from(vec![0; super::OWNTRACKS_MAX_BODY_BYTES + 1]),
        )
        .await;
        assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);

        Ok(())
    }

    #[tokio::test]
    async fn authenticated_location_is_minimized_and_admitted() {
        let result = authenticated_location_is_minimized_and_admitted_impl().await;
        assert!(
            result.is_ok(),
            "authenticated_location_is_minimized_and_admitted failed: {result:?}"
        );
    }

    async fn authenticated_location_is_minimized_and_admitted_impl(
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        const OWNER_KEY: [u8; 32] = [7; 32];
        let handle = [0; 32];
        let secret = [17; 32];
        let mut material = Vec::with_capacity(96);
        material.extend_from_slice(b"pigloros/owntracks/verifier/v1\0");
        material.extend_from_slice(&handle);
        material.extend_from_slice(&secret);
        let mut store = pos_store::memory::MemoryStore::new();
        let entity = EntityId::new();
        let timeline = store
            .create_timeline_with_meta(TimelineMeta::root_owned("owntracks-http", entity))
            .test_ok()?;
        store
            .pair_owntracks_enrollment(OwnTracksEnrollmentRequestV1::new(
                timeline.id(),
                entity,
                GeoLocationAdmissionFenceV1::new(1, ([1; 32], 2, [2; 32]), (1, false, 3)),
                *blake3::keyed_hash(&OWNER_KEY, &material).as_bytes(),
            ))
            .test_ok()?;
        let gateway = Gateway::new_with_owntracks_ingress_for_test(store, OWNER_KEY);
        let _token = gateway.record_grant_for_test(timeline.id(), &consent_grant(entity));
        let mut notices = gateway.subscribe();
        let example: serde_json::Value = serde_json::from_str(include_str!(
            "../../../contracts/gateway/v1/examples/owntracks-accepted.json"
        ))?;
        let mut location = example["request"]["body"].clone();
        location["batt"] = serde_json::json!(90);
        let response = post_owntracks(
            gateway.clone(),
            authenticated_headers("application/json")?,
            Body::from(location.to_string()),
        )
        .await;
        assert_eq!(
            serde_json::json!(response.status().as_u16()),
            example["response"]["status"]
        );
        let accepted = to_bytes(response.into_body(), 1024).await.test_ok()?;
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&accepted)?,
            example["response"]["body"]
        );
        assert_eq!(notices.recv().await.test_ok()?.event_type, "geo.location");

        let response = post_owntracks(
            gateway.clone(),
            authenticated_headers("application/json")?,
            Body::from(
                &br#"{"_type":"location","lat":37.7749,"lon":-122.4194,"tst":901,"batt":90}"#[..],
            ),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(notices.recv().await.test_ok()?.event_type, "geo.location");

        drop(gateway);

        Ok(())
    }

    /// The store behind one production host.
    #[derive(Clone, Copy, Debug)]
    enum Backend {
        Memory,
        Sqlite,
    }

    /// What is wrong with one location sent to the production host.
    #[derive(Clone, Copy)]
    enum Condition {
        Sound,
        WrongCredential,
        FrozenTimeline,
        FailingEventWrite,
        /// A database host that was handed no person key service.
        NoKeyFile,
    }

    /// What the sender, the Timeline and a subscriber get from one location.
    #[derive(Debug, Eq, PartialEq)]
    struct HostAnswer {
        status: StatusCode,
        problem: Option<ProblemV1>,
        head: Seq,
        notified: bool,
    }

    /// An answer that carries `problem`, writes nothing and notifies no one.
    const fn unwritten(problem: ProblemV1) -> HostAnswer {
        HostAnswer {
            status: problem.status(),
            problem: Some(problem),
            head: Seq::ZERO,
            notified: false,
        }
    }

    fn refused() -> ProblemV1 {
        ProblemV1::new(
            ProblemCodeV1::Unauthorized,
            StatusCode::FORBIDDEN,
            "forbidden",
        )
    }

    #[tokio::test]
    async fn the_production_host_admits_only_the_consenting_timeline_owner() {
        for backend in [Backend::Memory, Backend::Sqlite] {
            let result = the_production_host_admits_only_the_consenting_owner(backend).await;
            assert!(result.is_ok(), "{backend:?} host failed: {result:?}");
        }
    }

    async fn the_production_host_admits_only_the_consenting_owner(
        backend: Backend,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let person = EntityId::new();
        let own = || TimelineMeta::root_owned("own", person);
        let others = || TimelineMeta::root_owned("another-persons", EntityId::new());

        let accepted = host_answer(backend, own(), person, Some(person), Condition::Sound).await?;
        assert_eq!(
            accepted,
            HostAnswer {
                status: StatusCode::OK,
                problem: None,
                head: Seq::from_u64(1),
                notified: true,
            }
        );

        for (meta, consenting, condition) in [
            (others(), Some(person), Condition::Sound),
            (
                TimelineMeta::root("ownerless"),
                Some(person),
                Condition::Sound,
            ),
            (own(), Some(EntityId::new()), Condition::Sound),
            (own(), None, Condition::Sound),
            (others(), None, Condition::FrozenTimeline),
        ] {
            let answer = host_answer(backend, meta, person, consenting, condition).await?;
            assert_eq!(answer, unwritten(refused()));
        }

        let wrong = host_answer(
            backend,
            own(),
            person,
            Some(person),
            Condition::WrongCredential,
        )
        .await?;
        assert_eq!(
            wrong,
            unwritten(ProblemV1::new(
                ProblemCodeV1::Unauthenticated,
                StatusCode::UNAUTHORIZED,
                "unauthorized",
            ))
        );
        let frozen = host_answer(backend, own(), person, None, Condition::FrozenTimeline).await?;
        assert_eq!(
            frozen,
            unwritten(ProblemV1::new(
                ProblemCodeV1::Deleted,
                StatusCode::FORBIDDEN,
                "deleted",
            ))
        );
        Ok(())
    }

    #[tokio::test]
    async fn a_failed_event_write_on_the_production_host_is_retryable() {
        let person = EntityId::new();
        let answer = host_answer(
            Backend::Sqlite,
            TimelineMeta::root_owned("own", person),
            person,
            Some(person),
            Condition::FailingEventWrite,
        )
        .await;
        assert_eq!(
            answer.ok(),
            Some(unwritten(
                ProblemV1::new(
                    ProblemCodeV1::TemporarilyUnavailable,
                    StatusCode::SERVICE_UNAVAILABLE,
                    "unavailable",
                )
                .retryable()
            ))
        );
    }

    /// A production Gateway whose store holds one Timeline made from `meta`,
    /// with `person` paired on it.
    struct PairedHost {
        gateway: Gateway,
        timeline: TimelineId,
        /// Keeps a `SQLite` store's file alive.
        _directory: tempfile::TempDir,
    }

    fn paired_host(
        backend: Backend,
        meta: TimelineMeta,
        person: EntityId,
        condition: Condition,
    ) -> Result<PairedHost, Box<dyn std::error::Error + Send + Sync>> {
        let directory = tempfile::tempdir()?;
        let (mut host, timeline) = match backend {
            Backend::Memory => {
                let mut store = MemoryStore::new().with_unbound_open_gate_for_test();
                let timeline = store.create_timeline_with_meta(meta).test_ok()?.id();
                pair(&mut store, timeline, person)?;
                let host = ErasureExecutionHostV1::recover_memory_gateway_fixture(
                    store,
                    ErasureRecoveryLimitsV1::compiled_maximum(),
                );
                (host.test_ok()?, timeline)
            }
            Backend::Sqlite => sqlite_host(&directory, meta, person, condition)?,
        };
        if matches!(condition, Condition::FrozenTimeline) {
            host.freeze_timeline_for_test(timeline);
        }
        if matches!(condition, Condition::NoKeyFile) {
            host.serve_person_keys(None).test_ok()?;
        }
        let gateway =
            Gateway::new_with_owntracks_erasure_host(host, &OwnTracksOwnerKey([7; 32]), None)
                .test_ok()?;
        Ok(PairedHost {
            gateway,
            timeline,
            _directory: directory,
        })
    }

    fn sqlite_host(
        directory: &tempfile::TempDir,
        meta: TimelineMeta,
        person: EntityId,
        condition: Condition,
    ) -> Result<(ErasureExecutionHostV1, TimelineId), Box<dyn std::error::Error + Send + Sync>>
    {
        let path = directory.path().join("owntracks.db");
        let path = path.to_str().ok_or("fixture path is not UTF-8")?;
        let mut store = SqliteStore::open(path).test_ok()?;
        store
            .bind_erasure_gate(Arc::new(ErasureContainmentGateV1::new_test_open()))
            .test_ok()?;
        let timeline = store.create_timeline_with_meta(meta).test_ok()?.id();
        pair(&mut store, timeline, person)?;
        drop(store);
        if matches!(condition, Condition::FailingEventWrite) {
            rusqlite::Connection::open(path)
                .test_ok()?
                .execute_batch(
                    "CREATE TRIGGER deny_event BEFORE INSERT ON events
                     BEGIN SELECT RAISE(ABORT, 'deny'); END;",
                )
                .test_ok()?;
        }
        let host = ErasureExecutionHostV1::open_gateway_verified_empty(
            StoreConfig::Sqlite {
                path: path.to_owned(),
            },
            ErasureRecoveryLimitsV1::compiled_maximum(),
        )
        .test_ok()?;
        Ok((host, timeline))
    }

    /// The answer of the production host to a location of `person`, while only
    /// `consenting` has consented on their Timeline.
    async fn host_answer(
        backend: Backend,
        meta: TimelineMeta,
        person: EntityId,
        consenting: Option<EntityId>,
        condition: Condition,
    ) -> Result<HostAnswer, Box<dyn std::error::Error + Send + Sync>> {
        let PairedHost {
            gateway,
            timeline,
            _directory,
        } = paired_host(backend, meta, person, condition)?;
        if let Some(subject) = consenting {
            let _token = gateway.record_grant_for_test(timeline, &consent_grant(subject));
        }
        let mut notices = gateway.subscribe();
        let mut headers = authenticated_headers("application/json")?;
        if matches!(condition, Condition::WrongCredential) {
            let credential = format!("{}:{}", "0".repeat(64), "2".repeat(64));
            headers.insert(
                header::AUTHORIZATION,
                HeaderValue::from_str(&format!("Basic {}", base64_encode(&credential)))
                    .test_ok()?,
            );
        }
        let response = post_owntracks(gateway.clone(), headers, location_body()).await;
        let head = gateway
            .store
            .protected_logical_head(timeline)
            .await
            .test_ok()?;
        let notified = notices.try_recv().is_ok();
        gateway.shutdown().await.test_ok()?;
        drop(gateway);
        Ok(HostAnswer {
            status: response.status(),
            problem: response.extensions().get::<ProblemV1>().cloned(),
            head,
            notified,
        })
    }

    /// Without a key service a location is `409 incompatible-profile`, on the
    /// served route and on the privileged path, and nothing is stored.
    #[tokio::test]
    async fn a_database_without_a_key_file_takes_no_location(
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let person = EntityId::new();
        let meta = TimelineMeta::root_owned("unkeyed", person);
        let PairedHost {
            gateway,
            timeline,
            _directory: directory,
        } = paired_host(Backend::Sqlite, meta, person, Condition::NoKeyFile)?;
        let token = gateway.record_grant_for_test(timeline, &consent_grant(person));
        let headers = authenticated_headers("application/json")?;
        let response = post_owntracks(gateway.clone(), headers, location_body()).await;
        assert_eq!(response.status(), StatusCode::CONFLICT);
        let problem = response.extensions().get::<ProblemV1>().cloned();
        assert_eq!(
            problem.map(|problem| problem.code()),
            Some(ProblemCodeV1::IncompatibleProfile)
        );
        let request = GeoLocationAdmissionRequestV1::from_input(GeoLocationAdmissionInputV1::new(
            timeline,
            person,
            CanonicalBytes::from_static(b"payload"),
            1,
            ([1; 32], 2, [2; 32]),
            (1, false, 4),
            ([4; 32], [5; 32]),
        ));
        let refusal = gateway
            .admit_geo_location_with_consent(request, &token, 0)
            .await;
        assert!(
            matches!(refusal, Err(GatewayError::NoResidentKeys)),
            "{refusal:?}"
        );
        gateway.shutdown().await.test_ok()?;
        drop(gateway);
        let database = rusqlite::Connection::open(directory.path().join("owntracks.db"))?;
        let events: i64 =
            database.query_row("SELECT COUNT(*) FROM events", [], |row| row.get(0))?;
        assert_eq!(events, 0);
        Ok(())
    }

    #[tokio::test]
    async fn the_privileged_path_refuses_the_owner_then_the_erasure_before_consent() {
        for backend in [Backend::Memory, Backend::Sqlite] {
            let person = EntityId::new();
            let own = privileged_refusal(backend, person, person).await;
            assert!(
                matches!(
                    own,
                    Ok(Some(GatewayError::Store(CoreError::ErasureAccessFrozen)))
                ),
                "{backend:?} owner: {own:?}"
            );
            let others = privileged_refusal(backend, person, EntityId::new()).await;
            assert!(
                matches!(
                    others,
                    Ok(Some(GatewayError::Store(
                        CoreError::GeographicAdmissionValidationFailed
                    )))
                ),
                "{backend:?} another person: {others:?}"
            );
        }
    }

    /// How the privileged admission refuses a location of `person` on a frozen
    /// Timeline of `owner` that holds no grant.
    async fn privileged_refusal(
        backend: Backend,
        person: EntityId,
        owner: EntityId,
    ) -> Result<Option<GatewayError>, Box<dyn std::error::Error + Send + Sync>> {
        let PairedHost {
            gateway,
            timeline,
            _directory,
        } = paired_host(
            backend,
            TimelineMeta::root_owned("frozen", owner),
            person,
            Condition::FrozenTimeline,
        )?;
        let token = gateway.record_grant_for_test(TimelineId::new(), &consent_grant(person));
        let request = GeoLocationAdmissionRequestV1::from_input(GeoLocationAdmissionInputV1::new(
            timeline,
            person,
            CanonicalBytes::from_static(b"payload"),
            1,
            ([1; 32], 2, [2; 32]),
            (1, false, 4),
            ([4; 32], [5; 32]),
        ));
        let refusal = gateway
            .admit_geo_location_with_consent(request, &token, 0)
            .await
            .err();
        gateway.shutdown().await.test_ok()?;
        drop(gateway);
        Ok(refusal)
    }

    #[tokio::test]
    async fn duplicate_is_successful_without_a_second_notice_and_revocation_denies() {
        let result =
            duplicate_is_successful_without_a_second_notice_and_revocation_denies_impl().await;
        assert!(result.is_ok(), "duplicate_is_successful_without_a_second_notice_and_revocation_denies failed: {result:?}");
    }

    async fn duplicate_is_successful_without_a_second_notice_and_revocation_denies_impl(
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        const OWNER_KEY: [u8; 32] = [7; 32];
        let (store, timeline, entity) = enrolled_store()?;
        let gateway = Gateway::new_with_owntracks_ingress_for_test(store, OWNER_KEY);
        let _token = gateway.record_grant_for_test(timeline, &consent_grant(entity));
        let mut notices = gateway.subscribe();
        let before = commits(&gateway);
        let response = post_owntracks(
            gateway.clone(),
            authenticated_headers("application/json")?,
            location_body(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_commits(&gateway, "/v1/bridges/owntracks", before);
        assert_eq!(notices.recv().await.test_ok()?.event_type, "geo.location");

        let response = post_owntracks(
            gateway.clone(),
            authenticated_headers("application/json")?,
            location_body(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        assert!(notices.try_recv().is_err());

        let (mut revoked_store, revoked_timeline, revoked_entity) = enrolled_store()?;
        revoked_store.revoke_owntracks_enrollment().test_ok()?;
        let revoked_gateway =
            Gateway::new_with_owntracks_ingress_for_test(revoked_store, OWNER_KEY);
        let _revoked_token = revoked_gateway
            .consent_authority
            .record_grant_on_timeline(revoked_timeline, &consent_grant(revoked_entity));
        let response = post_owntracks(
            revoked_gateway.clone(),
            authenticated_headers("application/json")?,
            location_body(),
        )
        .await;
        drop(revoked_gateway);
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

        drop(gateway);

        Ok(())
    }

    #[tokio::test]
    async fn rate_limit_response_is_retryable_after_authentication() {
        let result = rate_limit_response_is_retryable_after_authentication_impl().await;
        assert!(
            result.is_ok(),
            "rate_limit_response_is_retryable_after_authentication failed: {result:?}"
        );
    }

    async fn rate_limit_response_is_retryable_after_authentication_impl(
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        const OWNER_KEY: [u8; 32] = [7; 32];
        let handle = [0; 32];
        let secret = [17; 32];
        let mut material = Vec::with_capacity(96);
        material.extend_from_slice(b"pigloros/owntracks/verifier/v1\0");
        material.extend_from_slice(&handle);
        material.extend_from_slice(&secret);
        let mut store = pos_store::memory::MemoryStore::new();
        let entity = EntityId::new();
        let timeline = store
            .create_timeline_with_meta(TimelineMeta::root_owned("owntracks-rate-http", entity))
            .test_ok()?;
        store
            .pair_owntracks_enrollment(OwnTracksEnrollmentRequestV1::new(
                timeline.id(),
                entity,
                GeoLocationAdmissionFenceV1::new(1, ([1; 32], 2, [2; 32]), (1, false, 3)),
                *blake3::keyed_hash(&OWNER_KEY, &material).as_bytes(),
            ))
            .test_ok()?;
        let gateway = Gateway::new_with_owntracks_ingress_for_test(store, OWNER_KEY);
        let _token = gateway.record_grant_for_test(timeline.id(), &consent_grant(entity));

        for _ in 0..5 {
            let response = post_owntracks(
                gateway.clone(),
                authenticated_headers("application/json")?,
                location_body(),
            )
            .await;
            assert_eq!(response.status(), StatusCode::OK);
        }
        let response = post_owntracks(
            gateway.clone(),
            authenticated_headers("application/json")?,
            location_body(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(response.headers()[header::RETRY_AFTER], "1");

        drop(gateway);

        Ok(())
    }
}
