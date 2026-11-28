//! Axum routers are values built by method chains. These tests pin the semantics that differ from
//! Actix: prefixes come from `nest`, and a layer covers only the routes registered before it.
use super::tests::TempRepo;
use super::*;
use std::sync::atomic::{AtomicUsize, Ordering};

// TempRepo directories are keyed by name and process id, so parallel tests need distinct names.
fn unique(prefix: &str) -> String {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    format!("{prefix}-{}", NEXT.fetch_add(1, Ordering::Relaxed))
}

fn analyze(files: &[(&str, &str)]) -> Report {
    TempRepo::new(&unique("axum"), files).analyze()
}

fn paths(report: &Report) -> Vec<String> {
    let mut found: Vec<_> = report.routes.iter().map(|r| format!("{} {}", r.method, r.path)).collect();
    found.sort();
    found
}

fn route<'a>(report: &'a Report, method: &str, path: &str) -> &'a Route {
    report
        .routes
        .iter()
        .find(|r| r.method == method && r.path == path)
        .unwrap_or_else(|| panic!("no {method} {path} in {:?}", paths(report)))
}

fn mechanisms(route: &Route) -> Vec<&str> {
    route.authorization.iter().map(|e| e.mechanism.as_str()).collect()
}

const PRELUDE: &str = "use axum::{routing::{get, post, put, delete, any, on, MethodFilter}, Router, middleware::from_fn};\n\
    async fn a() {} async fn b() {} async fn c() {} async fn d() {}\n";

fn source(body: &str) -> String {
    format!("{PRELUDE}{body}")
}

#[test]
fn method_routers_become_one_route_per_method_with_normalized_paths() {
    let report = analyze(&[(
        "main.rs",
        &source(
            r#"fn app() -> Router { Router::new()
                .route("/items", get(a).post(b))
                .route("/items/:id", get(c).delete(d))
                .route("/things/{id}", put(a))
                .route("/any", any(b))
                .route("/filtered", on(MethodFilter::GET, c))
                .route("/files/*path", get(d)) }"#,
        ),
    )]);
    assert_eq!(
        paths(&report),
        [
            "ANY /any", "DELETE /items/{id}", "GET /files/{path}", "GET /filtered", "GET /items",
            "GET /items/{id}", "POST /items", "PUT /things/{id}"
        ]
    );
    assert_eq!(route(&report, "GET", "/items").handler.as_deref(), Some("a"));
    assert_eq!(route(&report, "POST", "/items").handler.as_deref(), Some("b"));
}

#[test]
fn nest_and_merge_prefix_routes_across_functions_and_files() {
    let report = analyze(&[
        (
            "main.rs",
            &source(
                r#"mod admin;
                fn users() -> Router { Router::new().route("/", get(a)).route("/:id", get(b)) }
                fn public() -> Router { Router::new().route("/health", get(c)) }
                fn app() -> Router {
                    let api = Router::new().nest("/users", users()).route("/ping", get(d));
                    Router::new()
                        .merge(public())
                        .nest("/api", api)
                        .nest("/admin", admin::routes())
                        .nest("/inline", Router::new().route("/x", get(a)))
                }"#,
            ),
        ),
        ("admin.rs", "use axum::{routing::get, Router}; async fn stats() {} pub fn routes() -> Router { Router::new().route(\"/stats\", get(stats)) }"),
    ]);
    assert_eq!(
        paths(&report),
        ["GET /admin/stats", "GET /api/ping", "GET /api/users", "GET /api/users/{id}", "GET /health", "GET /inline/x"]
    );
    assert_eq!(route(&report, "GET", "/api/users/{id}").scope_prefix, "/api/users");
    assert_eq!(route(&report, "GET", "/health").scope_prefix, "/");
    // Each router of a registered application shares one application identity.
    let applications: HashSet<_> = report.routes.iter().map(|r| r.application.clone()).collect();
    assert_eq!(applications.len(), 1, "{applications:?}");
}

#[test]
fn a_router_that_is_nested_is_not_also_reported_standalone() {
    let report = analyze(&[(
        "main.rs",
        &source(r#"fn inner() -> Router { Router::new().route("/x", get(a)) }
            fn app() -> Router { Router::new().nest("/p", inner()) }"#),
    )]);
    assert_eq!(paths(&report), ["GET /p/x"]);
}

#[test]
fn a_layer_covers_only_the_routes_registered_before_it() {
    let report = analyze(&[(
        "main.rs",
        &source(
            r#"async fn require_admin() {}
            fn app() -> Router { Router::new()
                .route("/before", get(a))
                .route_layer(from_fn(require_admin))
                .route("/after", get(b)) }"#,
        ),
    )]);
    assert!(mechanisms(route(&report, "GET", "/before")).contains(&"require_admin"));
    assert!(!mechanisms(route(&report, "GET", "/after")).contains(&"require_admin"));
}

#[test]
fn a_later_layer_also_covers_every_earlier_route_in_the_chain() {
    // Axum wraps all routes registered so far, so the last layer reaches routes added long before it.
    let report = analyze(&[(
        "main.rs",
        &source(r#"async fn require_admin() {} fn app() -> Router { Router::new()
            .route("/first", get(a)).route("/second", get(b)).layer(from_fn(require_admin)).route("/third", get(c)) }"#),
    )]);
    assert!(mechanisms(route(&report, "GET", "/first")).contains(&"require_admin"));
    assert!(mechanisms(route(&report, "GET", "/second")).contains(&"require_admin"));
    assert!(!mechanisms(route(&report, "GET", "/third")).contains(&"require_admin"));
}

#[test]
fn a_layer_after_nest_covers_the_nested_routes_but_not_later_siblings() {
    let report = analyze(&[(
        "main.rs",
        &source(
            r#"async fn require_auth() {}
            fn app() -> Router { Router::new()
                .nest("/api", Router::new().route("/items", get(a)))
                .layer(from_fn(require_auth))
                .route("/open", get(b)) }"#,
        ),
    )]);
    assert!(mechanisms(route(&report, "GET", "/api/items")).contains(&"require_auth"));
    assert!(mechanisms(route(&report, "GET", "/open")).is_empty());
}

#[test]
fn a_layer_on_a_method_router_covers_that_route_only() {
    let report = analyze(&[(
        "main.rs",
        &source(
            r#"async fn require_admin() {}
            fn app() -> Router { Router::new()
                .route("/guarded", get(a).layer(from_fn(require_admin)))
                .route("/plain", get(b)) }"#,
        ),
    )]);
    assert!(mechanisms(route(&report, "GET", "/guarded")).contains(&"require_admin"));
    assert!(mechanisms(route(&report, "GET", "/plain")).is_empty());
}

#[test]
fn known_library_layers_are_not_unresolved_but_unknown_ones_are() {
    let known = analyze(&[(
        "main.rs",
        &format!(
            "use tower::ServiceBuilder; use tower_http::{{trace::TraceLayer, cors::CorsLayer}}; use axum::Extension;\n{}",
            source(
                r#"fn app() -> Router { Router::new().route("/a", get(a))
                    .layer(ServiceBuilder::new().layer(TraceLayer::new_for_http()).layer(CorsLayer::permissive()))
                    .layer(Extension(1)) }"#
            )
        ),
    )]);
    assert!(mechanisms(route(&known, "GET", "/a")).is_empty(), "{:?}", mechanisms(route(&known, "GET", "/a")));

    // The same names without the library import prove nothing, and neither does an unknown layer.
    let unknown = analyze(&[(
        "main.rs",
        &source(r#"fn app() -> Router { Router::new().route("/a", get(a)).layer(TraceLayer::new_for_http()).layer(MysteryLayer::new()) }"#),
    )]);
    assert_eq!(mechanisms(route(&unknown, "GET", "/a")), ["UnresolvedMiddleware", "UnresolvedMiddleware"]);
    assert!(unknown.diagnostics.iter().any(|d| d.code == "unresolved_middleware"));
    assert!(matches!(route(&unknown, "GET", "/a").security_status(), RouteSecurityStatus::Unknown { .. }));
}

#[test]
fn unsupported_shapes_are_diagnosed_and_never_reported_as_public_routes() {
    let report = analyze(&[(
        "main.rs",
        &source(
            r#"fn app(prefix: &str) -> Router { Router::new()
                .route("/closure", get(|| async {}))
                .route(prefix, get(a))
                .nest_service("/static", tower_http::services::ServeDir::new("x"))
                .nest("/missing", unknown_router()) }"#,
        ),
    )]);
    assert_eq!(paths(&report), ["GET /closure"]);
    assert!(!matches!(route(&report, "GET", "/closure").security_status(), RouteSecurityStatus::Protected));
    let codes: Vec<_> = report.diagnostics.iter().filter(|d| d.code == "unsupported_registration").map(|d| d.message.as_str()).collect();
    assert!(codes.iter().any(|m| m.contains("string literal")), "{codes:?}");
    assert!(codes.iter().any(|m| m.contains("tower service")), "{codes:?}");
    assert!(codes.iter().any(|m| m.contains("could not be resolved")), "{codes:?}");
}

#[test]
fn axum_files_do_not_produce_actix_style_phantom_routes() {
    // The Actix visitor matches any `.route(path, ..)` call by name; Axum files must bypass it.
    let report = analyze(&[("main.rs", &source(r#"fn app() -> Router { Router::new().route("/a", get(a)) }"#))]);
    assert_eq!(report.routes.len(), 1, "{:?}", paths(&report));
    assert!(report.routes.iter().all(|r| !mechanisms(r).contains(&"UnsupportedRegistration")));
}

#[test]
fn actix_files_are_unaffected_by_axum_support() {
    let report = analyze(&[(
        "main.rs",
        "use actix_web::{web, App}; async fn a() {} fn app() { App::new().route(\"/a\", web::get().to(a)); }",
    )]);
    assert_eq!(paths(&report), ["GET /a"]);
}

#[test]
fn axum_routes_reach_the_drift_pipeline() {
    // Three siblings verify the same role check through a real rejecting helper; the fourth omits it.
    let report = analyze(&[(
        "main.rs",
        &source(
            r#"fn check_role(role: &str) -> Result<(), Error> { if !allowed(role) { return Err(denied()); } Ok(()) }
            async fn users() -> Result<(), Error> { check_role("Admin")?; Ok(()) }
            async fn orders() -> Result<(), Error> { check_role("Admin")?; Ok(()) }
            async fn reports() -> Result<(), Error> { check_role("Admin")?; Ok(()) }
            async fn payments() -> Result<(), Error> { Ok(()) }
            fn app() -> Router { Router::new().nest("/admin", Router::new()
                .route("/users", get(users)).route("/orders", get(orders))
                .route("/reports", get(reports)).route("/payments", get(payments))) }"#,
        ),
    )]);
    assert_eq!(report.routes.len(), 4);
    assert_eq!(report.finding_details.len(), 1, "{:?}", report.findings);
    assert_eq!(report.finding_details[0].suspicious_route.path, "/admin/payments");
}

fn authentication(route: &str, report: &Report) -> Vec<security::Enforcement> {
    report
        .security_assessments
        .iter()
        .filter(|a| a.route.path == route)
        .flat_map(|a| a.requirements.iter())
        .filter(|r| r.dimension == "authentication")
        .map(|r| r.enforcement.clone())
        .collect()
}

#[test]
fn bearer_validation_layer_is_verified_authentication_only_through_its_import() {
    let wrapped = |imports: &str, layer: &str| {
        analyze(&[(
            "main.rs",
            &format!("{imports}\n{}", source(&format!(r#"fn app() -> Router {{ Router::new().route("/admin", get(a)).layer({layer}).route("/open", get(b)) }}"#))),
        )])
    };
    for layer in [r#"ValidateRequestHeaderLayer::bearer("t")"#, r#"ValidateRequestHeaderLayer::basic("u", "p")"#] {
        let report = wrapped("use tower_http::validate_request::ValidateRequestHeaderLayer;", layer);
        assert_eq!(authentication("/admin", &report), [security::Enforcement::Observed], "{layer}");
        assert!(matches!(route(&report, "GET", "/admin").security_status(), RouteSecurityStatus::Protected), "{layer}");
        // Registered after the layer, so not covered by it.
        assert!(authentication("/open", &report).is_empty(), "{layer}");
    }
    // `custom` runs arbitrary code, so the library cannot vouch for it.
    let custom = wrapped("use tower_http::validate_request::ValidateRequestHeaderLayer;", "ValidateRequestHeaderLayer::custom(check)");
    assert!(authentication("/admin", &custom).is_empty());
    // Without the import, or from a different crate, the name proves nothing.
    for imports in ["", "use my_auth::ValidateRequestHeaderLayer;"] {
        let report = wrapped(imports, r#"ValidateRequestHeaderLayer::bearer("t")"#);
        assert!(authentication("/admin", &report).is_empty(), "{imports}");
        assert!(matches!(route(&report, "GET", "/admin").security_status(), RouteSecurityStatus::Unknown { .. }), "{imports}");
    }
}

#[test]
fn layer_tuples_and_service_builder_chains_are_split_into_their_layers() {
    let report = analyze(&[(
        "main.rs",
        &format!(
            "use tower::ServiceBuilder; use tower_http::{{trace::TraceLayer, validate_request::ValidateRequestHeaderLayer, timeout::TimeoutLayer}}; use axum::error_handling::HandleErrorLayer;\n{}",
            source(
                r#"fn app() -> Router { Router::new()
                    .merge(Router::new().route("/a", get(a)).layer((TraceLayer::new_for_http(), TimeoutLayer::new(d()))))
                    .merge(Router::new().route("/b", get(b)).layer(ServiceBuilder::new()
                        .layer(HandleErrorLayer::new(handle)).timeout(d()).layer(TraceLayer::new_for_http()).into_inner()))
                    .merge(Router::new().route("/c", get(c)).layer(ServiceBuilder::new().layer(ValidateRequestHeaderLayer::bearer("t")).timeout(d()))) }"#
            )
        ),
    )]);
    assert!(mechanisms(route(&report, "GET", "/a")).is_empty(), "{:?}", mechanisms(route(&report, "GET", "/a")));
    assert!(mechanisms(route(&report, "GET", "/b")).is_empty(), "{:?}", mechanisms(route(&report, "GET", "/b")));
    assert_eq!(authentication("/c", &report), [security::Enforcement::Observed]);
    assert!(authentication("/a", &report).is_empty() && authentication("/b", &report).is_empty());
}

#[test]
fn a_handler_wrapped_in_a_layer_still_resolves_and_carries_the_layer() {
    let report = analyze(&[(
        "main.rs",
        &format!(
            "use tower_http::compression::CompressionLayer;\n{}",
            source(r#"async fn guarded() {} fn app() -> Router { Router::new()
                .route("/zip", get(a.layer(CompressionLayer::new())))
                .route("/by", get(guarded.layer(from_fn(require_admin)))) }"#)
        ),
    )]);
    assert_eq!(route(&report, "GET", "/zip").handler.as_deref(), Some("a"));
    assert!(mechanisms(route(&report, "GET", "/zip")).is_empty());
    assert_eq!(route(&report, "GET", "/by").handler.as_deref(), Some("guarded"));
    assert!(mechanisms(route(&report, "GET", "/by")).contains(&"require_admin"));
}

#[test]
fn routers_built_inside_nested_blocks_and_async_blocks_are_found_once() {
    let report = analyze(&[(
        "main.rs",
        &source(
            r#"async fn main() {
                let frontend = async {
                    let app = Router::new().route("/", get(a));
                    serve(app, 3000).await;
                };
                let backend = async {
                    let app = Router::new().route("/json", get(b)).layer(from_fn(require_admin));
                    serve(app, 4000).await;
                };
                tokio::join!(frontend, backend);
            }"#,
        ),
    )]);
    assert_eq!(paths(&report), ["GET /", "GET /json"]);
    assert!(mechanisms(route(&report, "GET", "/json")).contains(&"require_admin"));
    // Two applications, one per `serve`d router.
    let applications: HashSet<_> = report.routes.iter().map(|r| r.application.clone()).collect();
    assert_eq!(applications.len(), 2, "{applications:?}");
}

#[test]
fn conversion_methods_at_the_end_of_a_chain_do_not_hide_the_router() {
    let report = analyze(&[(
        "main.rs",
        &source(
            r#"async fn server() {
                let app = Router::new().route("/", get(a)).into_make_service_with_connect_info::<Info>();
                serve(listener, app).await;
            }"#,
        ),
    )]);
    assert_eq!(paths(&report), ["GET /"]);
}

#[test]
fn a_router_function_called_from_main_is_reported_once() {
    let report = analyze(&[(
        "main.rs",
        &source(
            r#"fn app() -> Router { Router::new().route("/", get(a)).route("/items", get(b)) }
            async fn main() { let app = app(); serve(listener, app).await; }"#,
        ),
    )]);
    assert_eq!(paths(&report), ["GET /", "GET /items"]);
}

#[test]
fn a_router_function_nobody_calls_is_still_reported() {
    // A library crate's `pub fn router()` has no caller here, but it is the application's routes.
    let report = analyze(&[("lib.rs", &source(r#"pub fn router() -> Router { Router::new().route("/ping", get(a)) }"#))]);
    assert_eq!(paths(&report), ["GET /ping"]);
}

const AXUM_EXTRACTOR: &str = r#"
use axum::{extract::FromRequestParts, http::{request::Parts, StatusCode}, routing::get, Router};
struct Claims;
impl<S> FromRequestParts<S> for Claims where S: Send + Sync {
    type Rejection = AuthError;
    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        BODY
    }
}
async fn protected(claims: Claims) {}
fn app() -> Router { Router::new().route("/protected", get(protected)) }
"#;

fn extractor_report(body: &str) -> Report {
    analyze(&[("main.rs", &AXUM_EXTRACTOR.replace("BODY", body))])
}

#[test]
fn axum_extractor_that_rejects_before_every_success_is_required_authentication() {
    for body in [
        r#"let token = parts.headers.get("authorization").ok_or((StatusCode::UNAUTHORIZED, "missing"))?; Ok(Claims)"#,
        r#"if !valid(parts) { return Err((StatusCode::UNAUTHORIZED, "no")); } Ok(Claims)"#,
    ] {
        let report = extractor_report(body);
        assert_eq!(authentication("/protected", &report), [security::Enforcement::Observed], "{body}");
        assert!(matches!(route(&report, "GET", "/protected").security_status(), RouteSecurityStatus::Protected), "{body}");
    }
}

#[test]
fn axum_extractor_with_a_bypass_is_only_potential() {
    let report = extractor_report(
        r#"if trusted(parts) { return Ok(Claims); } let t = parts.headers.get("authorization").ok_or((StatusCode::UNAUTHORIZED, "no"))?; Ok(Claims)"#,
    );
    assert_eq!(authentication("/protected", &report), [security::Enforcement::Potential]);
    // The Potential comes from the extractor analysis, not from the parameter's name alone.
    let requirement = &report.security_assessments[0].requirements.iter().find(|r| r.dimension == "authentication").unwrap();
    assert!(requirement.explanation.contains("not every success path"), "{}", requirement.explanation);
    assert!(!matches!(route(&report, "GET", "/protected").security_status(), RouteSecurityStatus::Protected));
}

#[test]
fn axum_extractor_with_custom_errors_stays_unverified_never_unprotected() {
    // The upstream jwt example rejects with `AuthError::InvalidToken`, whose status lives in an
    // `IntoResponse` impl. That cannot be read as an authorization failure, so the route is unverified.
    let report = extractor_report(r#"let t = decode(parts).map_err(|_| AuthError::InvalidToken)?; Ok(Claims)"#);
    let route = route(&report, "GET", "/protected");
    assert!(route.authorization.iter().any(|e| e.mechanism == "UnmodeledExtractor"), "{:?}", mechanisms(route));
    assert!(matches!(route.security_status(), RouteSecurityStatus::Unknown { .. }), "{:?}", route.security_status());
}
