//! Authentication, Host/Origin and CORS behaviour of the `tarfsd` router.

use axum::body::Body;
use axum::http::{Request, StatusCode};
use std::net::SocketAddr;
use std::sync::Arc;
use tarfsd::{build_router, ApiAuth, DaemonState, TransportKind};
use tower::ServiceExt;
use zeroize::Zeroizing;

const TOKEN: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

fn app() -> axum::Router {
    let auth = ApiAuth::new(
        Zeroizing::new(TOKEN.to_string()),
        tarfsd::auth::allowed_hosts_for_bind("127.0.0.1:7860".parse().unwrap()),
    );
    build_router(Arc::new(DaemonState::default().with_api_auth(auth)))
}

fn req(builder: axum::http::request::Builder) -> Request<Body> {
    builder.body(Body::empty()).unwrap()
}

fn get(path: &str) -> axum::http::request::Builder {
    Request::builder()
        .method("GET")
        .uri(path)
        .header("host", "127.0.0.1:7860")
}

async fn status(app: &axum::Router, r: Request<Body>) -> StatusCode {
    app.clone().oneshot(r).await.unwrap().status()
}

#[tokio::test]
async fn missing_and_malformed_tokens_are_rejected() {
    let app = app();
    assert_eq!(status(&app, req(get("/api/v1/status"))).await, StatusCode::UNAUTHORIZED);
    let bad = [
        "Bearer wrong",
        "Bearer ",
        "Bearer",
        "Basic dXNlcjpwYXNz",
        &format!("Bearer {}", &TOKEN[..TOKEN.len() - 1]),
        &format!("Bearer {TOKEN}x"),
        TOKEN,
    ];
    for h in bad {
        let r = req(get("/api/v1/status").header("authorization", h));
        assert_eq!(status(&app, r).await, StatusCode::UNAUTHORIZED, "header {h:?}");
    }
}

#[tokio::test]
async fn valid_token_is_accepted() {
    let app = app();
    let r = req(get("/api/v1/status").header("authorization", format!("Bearer {TOKEN}")));
    assert_eq!(status(&app, r).await, StatusCode::OK);
    let r = req(get("/api/v1/status").header("authorization", format!("bearer {TOKEN}")));
    assert_eq!(status(&app, r).await, StatusCode::OK);
}

#[tokio::test]
async fn unauthorized_response_carries_no_secret_and_challenges() {
    let app = app();
    let resp = app.clone().oneshot(req(get("/api/v1/vaults"))).await.unwrap();
    assert_eq!(resp.headers().get("www-authenticate").unwrap(), "Bearer");
    let body = axum::body::to_bytes(resp.into_body(), 1 << 16).await.unwrap();
    assert!(!String::from_utf8_lossy(&body).contains(TOKEN));
}

#[tokio::test]
async fn bad_host_header_is_forbidden_even_with_token() {
    let app = app();
    for host in ["evil.example", "evil.example:7860", "127.0.0.1:1", "127.0.0.1.evil.com:7860"] {
        let r = req(Request::builder()
            .uri("/api/v1/status")
            .header("host", host)
            .header("authorization", format!("Bearer {TOKEN}")));
        assert_eq!(status(&app, r).await, StatusCode::FORBIDDEN, "host {host}");
    }
    // Missing Host header.
    let r = req(Request::builder()
        .uri("/api/v1/status")
        .header("authorization", format!("Bearer {TOKEN}")));
    assert_eq!(status(&app, r).await, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn localhost_and_ipv6_hosts_are_allowed() {
    let app = app();
    for host in ["localhost:7860", "LOCALHOST:7860", "[::1]:7860"] {
        let r = req(Request::builder()
            .uri("/api/v1/status")
            .header("host", host)
            .header("authorization", format!("Bearer {TOKEN}")));
        assert_eq!(status(&app, r).await, StatusCode::OK, "host {host}");
    }
}

#[tokio::test]
async fn http2_uri_authority_is_accepted_when_host_header_is_absent() {
    let app = app();
    for authority in ["127.0.0.1:7860", "localhost:7860", "[::1]:7860"] {
        let r = req(Request::builder()
            .uri(format!("https://{authority}/api/v1/status"))
            .header("authorization", format!("Bearer {TOKEN}")));
        assert_eq!(status(&app, r).await, StatusCode::OK, "authority {authority}");
    }

    // Disallowed HTTP/2 :authority is still forbidden.
    let r = req(Request::builder()
        .uri("https://evil.example:7860/api/v1/status")
        .header("authorization", format!("Bearer {TOKEN}")));
    assert_eq!(status(&app, r).await, StatusCode::FORBIDDEN);

    // Mismatched Host header and URI authority is forbidden.
    let r = req(Request::builder()
        .uri("https://127.0.0.1:7860/api/v1/status")
        .header("host", "localhost:7860")
        .header("authorization", format!("Bearer {TOKEN}")));
    assert_eq!(status(&app, r).await, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn cross_origin_requests_are_forbidden_and_get_no_cors_headers() {
    let app = app();
    let r = req(get("/api/v1/status")
        .header("origin", "https://evil.example")
        .header("authorization", format!("Bearer {TOKEN}")));
    let resp = app.clone().oneshot(r).await.unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    assert!(resp.headers().get("access-control-allow-origin").is_none());

    // Preflight from a foreign origin is refused and carries no CORS allowance.
    let r = req(Request::builder()
        .method("OPTIONS")
        .uri("/api/v1/vaults/unlock")
        .header("host", "127.0.0.1:7860")
        .header("origin", "https://evil.example")
        .header("access-control-request-method", "POST"));
    let resp = app.clone().oneshot(r).await.unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    assert!(resp.headers().get("access-control-allow-origin").is_none());
}

#[tokio::test]
async fn same_origin_request_with_token_is_allowed_without_cors_headers() {
    let app = app();
    let r = req(get("/api/v1/status")
        .header("origin", "https://127.0.0.1:7860")
        .header("authorization", format!("Bearer {TOKEN}")));
    let resp = app.clone().oneshot(r).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(resp.headers().get("access-control-allow-origin").is_none());
}

#[tokio::test]
async fn dashboard_shell_is_served_without_token_but_still_host_checked() {
    let app = app();
    assert_eq!(status(&app, req(get("/"))).await, StatusCode::OK);
    let r = req(Request::builder().uri("/").header("host", "evil.example"));
    assert_eq!(status(&app, r).await, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn unix_socket_transport_is_exempt_from_token() {
    let app = app();
    let mut r = req(Request::builder().uri("/api/v1/status"));
    r.extensions_mut().insert(TransportKind::Unix);
    assert_eq!(status(&app, r).await, StatusCode::OK);
    // Https/Tcp tags are not exempt.
    let mut r = req(get("/api/v1/status"));
    r.extensions_mut().insert(TransportKind::Https);
    assert_eq!(status(&app, r).await, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn auth_disabled_state_keeps_in_process_behaviour() {
    let app = build_router(Arc::new(DaemonState::default()));
    assert_eq!(status(&app, req(Request::builder().uri("/api/v1/status"))).await, StatusCode::OK);
}

#[test]
fn token_file_is_random_owner_only_and_regenerated() {
    let tmp = tempfile::tempdir().unwrap();
    let bind: SocketAddr = "127.0.0.1:7860".parse().unwrap();
    let a = ApiAuth::generate_and_persist(tmp.path(), bind).unwrap();
    let path = ApiAuth::token_path(tmp.path());
    let on_disk = std::fs::read_to_string(&path).unwrap();
    assert_eq!(on_disk, a.token());
    assert_eq!(on_disk.len(), 64);
    assert!(on_disk.bytes().all(|b| b.is_ascii_hexdigit()));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
    }
    let b = ApiAuth::generate_and_persist(tmp.path(), bind).unwrap();
    assert_ne!(a.token(), b.token());
    assert_eq!(std::fs::read_to_string(&path).unwrap(), b.token());
    // No leftover temp files.
    let leftovers: Vec<_> = std::fs::read_dir(tmp.path())
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_name().to_string_lossy().contains(".tmp."))
        .collect();
    assert!(leftovers.is_empty());
    tarfsd::auth::remove_token_file(tmp.path());
    assert!(!path.exists());
}

#[test]
fn debug_output_redacts_token() {
    let auth = ApiAuth::new(Zeroizing::new(TOKEN.to_string()), vec![]);
    assert!(!format!("{auth:?}").contains(TOKEN));
}
