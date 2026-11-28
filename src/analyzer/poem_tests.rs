//! Poem builds routers like Axum (`Route::new().at(path, get(h)).nest(prefix, r).with(m)`), so the
//! evaluator is shared. These tests pin Poem's own spellings, its middleware idiom (an in-crate
//! `Middleware` whose `call` forwards only past a rejection) and the same proof for Axum's
//! `from_fn(auth)`.
use super::tests::TempRepo;
use super::*;
use std::sync::atomic::{AtomicUsize, Ordering};

// TempRepo directories are keyed by name and process id, so parallel tests need distinct names.
fn unique(prefix: &str) -> String {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    format!("{prefix}-{}", NEXT.fetch_add(1, Ordering::Relaxed))
}

fn analyze(files: &[(&str, &str)]) -> Report {
    TempRepo::new(&unique("poem"), files).analyze()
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

fn authentication(report: &Report, path: &str) -> Vec<security::Enforcement> {
    report
        .security_assessments
        .iter()
        .filter(|a| a.route.path == path)
        .flat_map(|a| a.requirements.iter())
        .filter(|r| r.dimension == "authentication")
        .map(|r| r.enforcement.clone())
        .collect()
}

const PRELUDE: &str = "use poem::{get, post, put, handler, Route, RouteScheme, RouteMethod, Endpoint, EndpointExt, Middleware, Request, Response, Result, Error, IntoResponse, http::StatusCode};\n\
    #[handler] fn a() {} #[handler] fn b() {} #[handler] fn c() {}\n";

fn source(body: &str) -> String {
    format!("{PRELUDE}{body}")
}

#[test]
fn poem_routes_methods_and_paths_are_extracted_and_normalized() {
    let report = analyze(&[(
        "main.rs",
        &source(
            r#"fn app() -> impl Endpoint { Route::new()
                .at("/items", get(a).post(b))
                .at("/items/:id", put(c))
                .at("/files/*path", get(a))
                .at("/plain", a)
                .at("/method", RouteMethod::new().get(a).post(b)) }"#,
        ),
    )]);
    assert_eq!(
        paths(&report),
        ["ANY /plain", "GET /files/{path}", "GET /items", "GET /method", "POST /items", "POST /method", "PUT /items/{id}"]
    );
    assert_eq!(route(&report, "GET", "/items").handler.as_deref(), Some("a"));
}

#[test]
fn poem_nesting_across_functions_and_files_and_route_schemes() {
    let report = analyze(&[
        (
            "main.rs",
            &source(
                r#"mod admin;
                fn api() -> Route { Route::new().at("/hello", get(a)).nest("/deep", Route::new().at("/x", get(b))) }
                fn app() -> impl Endpoint {
                    RouteScheme::new().https(Route::new().nest("/api", api()).nest("/admin", admin::routes()))
                }"#,
            ),
        ),
        ("admin.rs", "use poem::{get, handler, Route}; #[handler] fn stats() {} pub fn routes() -> Route { Route::new().at(\"/stats\", get(stats)) }"),
    ]);
    assert_eq!(paths(&report), ["GET /admin/stats", "GET /api/deep/x", "GET /api/hello"]);
    assert_eq!(route(&report, "GET", "/api/deep/x").scope_prefix, "/api/deep");
    let applications: HashSet<_> = report.routes.iter().map(|r| r.application.clone()).collect();
    assert_eq!(applications.len(), 1, "{applications:?}");
}

#[test]
fn a_router_built_inline_where_it_is_served_is_found_once() {
    // The router is an argument of `run(..)`, not bound to a variable or returned.
    let report = analyze(&[(
        "main.rs",
        &source(r#"async fn main() { Server::new(listener()).run(Route::new().at("/", get(a)).at("/x", get(b)).with(Tracing)).await; }"#),
    )]);
    assert_eq!(paths(&report), ["GET /", "GET /x"]);
    // ...and a variable passed the same way is not counted twice.
    let report = analyze(&[(
        "main.rs",
        &source(r#"async fn main() { let app = Route::new().at("/", get(a)); Server::new(listener()).run(app).await; }"#),
    )]);
    assert_eq!(paths(&report), ["GET /"]);
}

#[test]
fn handlers_declared_inside_the_function_that_builds_the_router_resolve() {
    let report = analyze(&[(
        "main.rs",
        "use poem::{get, handler, Route}; fn main() { #[handler] fn hello() -> &'static str { require_admin(); \"x\" } let app = Route::new().at(\"/\", get(hello)); serve(app); }",
    )]);
    let route = route(&report, "GET", "/");
    assert!(!route.authorization.iter().any(|e| e.mechanism == "UnsupportedRegistration"));
    // The handler is not in the repository-wide index, so its own body supplies the evidence.
    assert!(mechanisms(route).contains(&"require_admin"), "{:?}", mechanisms(route));
    assert!(matches!(route.handler_resolution, Some(HandlerResolution::Local)), "{:?}", route.handler_resolution);
}

#[test]
fn poem_with_wraps_every_route_registered_and_a_handler_with_wraps_that_route_only() {
    let report = analyze(&[(
        "main.rs",
        &source(
            r#"async fn require_admin() {}
            fn app() -> impl Endpoint { Route::new()
                .at("/one", get(a)).at("/two", get(b.with(MysteryLayer))).at("/three", get(c))
                .with(Mystery) }"#,
        ),
    )]);
    // `.with(Mystery)` is unresolved middleware on all three; `/two` carries its own extra one.
    for path in ["/one", "/two", "/three"] {
        assert!(mechanisms(route(&report, "GET", path)).contains(&"UnresolvedMiddleware"), "{path}");
    }
    assert_eq!(mechanisms(route(&report, "GET", "/two")).iter().filter(|m| **m == "UnresolvedMiddleware").count(), 2);
    assert_eq!(mechanisms(route(&report, "GET", "/one")).iter().filter(|m| **m == "UnresolvedMiddleware").count(), 1);
}

const MIDDLEWARE: &str = r#"
struct Guard;
impl<E: Endpoint> Middleware<E> for Guard { type Output = GuardImpl<E>; fn transform(&self, ep: E) -> Self::Output { GuardImpl(ep) } }
struct GuardImpl<E>(E);
impl<E: Endpoint> Endpoint for GuardImpl<E> {
    type Output = Response;
    async fn call(&self, req: Request) -> Result<Self::Output> {
        CALL
    }
}
fn app() -> impl Endpoint { Route::new().at("/secret", get(a)).with(Guard) }
"#;

fn guarded(call: &str) -> Report {
    analyze(&[("main.rs", &source(&MIDDLEWARE.replace("CALL", call)))])
}

#[test]
fn a_middleware_that_forwards_only_past_an_unauthorized_rejection_gates_the_route() {
    for call in [
        // Forward inside the branch that passed the check, reject otherwise.
        r#"if req.headers().get("authorization").is_some() { return self.0.call(req).await.map(|r| r.into_response()); } Err(Error::from_status(StatusCode::UNAUTHORIZED))"#,
        // Reject first; the forward after it is unconditional but guarded.
        r#"let token = req.headers().get("authorization").ok_or(Error::from_status(StatusCode::UNAUTHORIZED))?; self.0.call(req).await.map(|r| r.into_response())"#,
        r#"if req.headers().get("authorization").is_none() { return Err(Error::from_status(StatusCode::UNAUTHORIZED)); } self.0.call(req).await.map(|r| r.into_response())"#,
        r#"match check(&req) { true => self.0.call(req).await.map(|r| r.into_response()), false => Err(Error::from_status(StatusCode::UNAUTHORIZED)) }"#,
    ] {
        let report = guarded(call);
        assert_eq!(authentication(&report, "/secret"), [security::Enforcement::Observed], "{call}");
        assert!(matches!(route(&report, "GET", "/secret").security_status(), RouteSecurityStatus::Protected), "{call}");
    }
}

#[test]
fn a_middleware_that_can_forward_without_passing_a_rejection_is_not_a_gate() {
    for call in [
        // The forward is unconditional; the rejection mention is unreachable decoration.
        r#"let _unused = Error::from_status(StatusCode::UNAUTHORIZED); self.0.call(req).await.map(|r| r.into_response())"#,
        // Only a 403: authorization, not authentication, so it is not credited here.
        r#"if check(&req) { return self.0.call(req).await.map(|r| r.into_response()); } Err(Error::from_status(StatusCode::FORBIDDEN))"#,
        // Never forwards at all.
        r#"Err(Error::from_status(StatusCode::UNAUTHORIZED))"#,
    ] {
        let report = guarded(call);
        assert!(authentication(&report, "/secret").is_empty(), "{call}");
        assert!(!matches!(route(&report, "GET", "/secret").security_status(), RouteSecurityStatus::Protected), "{call}");
    }
}

#[test]
fn a_logging_middleware_is_non_security_but_one_that_builds_a_response_is_not() {
    let logging = guarded(
        r#"println!("request"); let res = self.0.call(req).await; match res { Ok(resp) => Ok(resp.into_response()), Err(err) => { println!("error"); Err(err) } }"#,
    );
    assert!(mechanisms(route(&logging, "GET", "/secret")).is_empty(), "{:?}", mechanisms(route(&logging, "GET", "/secret")));
    let limiter = guarded(r#"if busy() { return Ok(StatusCode::TOO_MANY_REQUESTS.into_response()); } self.0.call(req).await.map(|r| r.into_response())"#);
    assert!(mechanisms(route(&limiter, "GET", "/secret")).contains(&"UnresolvedMiddleware"));
}

#[test]
fn poem_library_middleware_is_non_security_only_through_its_import() {
    let wrapped = |imports: &str, with: &str| {
        analyze(&[("main.rs", &format!("{imports}\n{}", source(&format!(r#"fn app() -> impl Endpoint {{ Route::new().at("/", get(a)).with({with}) }}"#))))])
    };
    for with in ["Tracing", "Cors::new()", "SizeLimit::new(1024)"] {
        let report = wrapped("use poem::middleware::{Tracing, Cors, SizeLimit};", with);
        assert!(mechanisms(route(&report, "GET", "/")).is_empty(), "{with}: {:?}", mechanisms(route(&report, "GET", "/")));
    }
    let unimported = wrapped("", "Tracing");
    assert_eq!(mechanisms(route(&unimported, "GET", "/")), ["UnresolvedMiddleware"]);
}

#[test]
fn poem_grants_protect_is_a_verified_gate_through_its_import() {
    let report = analyze(&[(
        "main.rs",
        &format!(
            "use poem_grants::protect;\n{}",
            source(r#"#[protect("ROLE_ADMIN")] #[handler] fn admin() {} #[handler] fn open() {}
                fn app() -> impl Endpoint { Route::new().at("/admin", get(admin)).at("/open", get(open)) }"#)
        ),
    )]);
    assert!(matches!(route(&report, "GET", "/admin").security_status(), RouteSecurityStatus::Protected));
    assert!(matches!(route(&report, "GET", "/open").security_status(), RouteSecurityStatus::Unprotected));
}

const EXTRACTOR: &str = r#"
use poem::{FromRequest, RequestBody};
struct Token;
impl<'a> FromRequest<'a> for Token {
    async fn from_request(req: &'a Request, _body: &mut RequestBody) -> Result<Self> {
        BODY
    }
}
#[handler] fn me(token: Token) {}
fn app() -> impl Endpoint { Route::new().at("/me", get(me)) }
"#;

fn extractor(body: &str) -> Report {
    analyze(&[("main.rs", &source(&EXTRACTOR.replace("BODY", body)))])
}

#[test]
fn a_poem_extractor_that_rejects_before_every_success_is_required_authentication() {
    for body in [
        r#"let t = req.headers().get("authorization").ok_or(Error::from_status(StatusCode::UNAUTHORIZED))?; Ok(Token)"#,
        r#"if !valid(req) { return Err(Error::from_status(StatusCode::UNAUTHORIZED)); } Ok(Token)"#,
    ] {
        let report = extractor(body);
        assert_eq!(authentication(&report, "/me"), [security::Enforcement::Observed], "{body}");
        assert!(matches!(route(&report, "GET", "/me").security_status(), RouteSecurityStatus::Protected), "{body}");
    }
    // A custom error whose status lives elsewhere cannot be read as an authentication failure.
    let custom = extractor(r#"let t = req.headers().get("x").ok_or(MyError::InvalidToken)?; Ok(Token)"#);
    assert!(matches!(route(&custom, "GET", "/me").security_status(), RouteSecurityStatus::Unknown { .. }));
}

const AXUM_FN: &str = r#"
use axum::{routing::get, Router, middleware::{self, Next}, extract::Request, response::Response, http::StatusCode};
async fn a() {}
async fn auth(req: Request, next: Next) -> Result<Response, StatusCode> {
    BODY
}
fn app() -> Router { Router::new().route("/secret", get(a)).layer(middleware::from_fn(auth)) }
"#;

fn axum_fn(body: &str) -> Report {
    analyze(&[("main.rs", &AXUM_FN.replace("BODY", body))])
}

#[test]
fn axum_from_fn_that_forwards_only_past_an_unauthorized_rejection_gates_the_route() {
    for body in [
        r#"let h = req.headers().get("authorization").ok_or(StatusCode::UNAUTHORIZED)?; Ok(next.run(req).await)"#,
        r#"if ok(&req) { Ok(next.run(req).await) } else { Err(StatusCode::UNAUTHORIZED) }"#,
        r#"if req.headers().get("authorization").is_none() { return Err(StatusCode::UNAUTHORIZED); } Ok(next.run(req).await)"#,
    ] {
        let report = axum_fn(body);
        assert_eq!(authentication(&report, "/secret"), [security::Enforcement::Observed], "{body}");
        assert!(matches!(route(&report, "GET", "/secret").security_status(), RouteSecurityStatus::Protected), "{body}");
    }
    // A logger that always forwards is non-security, and an unconditional forward is not a gate.
    let logger = axum_fn(r#"println!("hit"); Ok(next.run(req).await)"#);
    assert!(mechanisms(route(&logger, "GET", "/secret")).is_empty(), "{:?}", mechanisms(route(&logger, "GET", "/secret")));
    let bypass = axum_fn(r#"let _x = StatusCode::UNAUTHORIZED; Ok(next.run(req).await)"#);
    assert!(authentication(&bypass, "/secret").is_empty());
}

#[test]
fn axum_from_fn_is_recognised_only_through_its_import() {
    let source = AXUM_FN
        .replace("BODY", r#"let h = req.headers().get("authorization").ok_or(StatusCode::UNAUTHORIZED)?; Ok(next.run(req).await)"#)
        .replace("middleware::{self, Next}", "Next")
        .replace("middleware::from_fn(auth)", "from_fn(auth)");
    let report = analyze(&[("main.rs", &source)]);
    assert!(authentication(&report, "/secret").is_empty());
    assert!(mechanisms(route(&report, "GET", "/secret")).contains(&"UnresolvedMiddleware"));
}

#[test]
fn axum_routers_served_inline_and_handlers_declared_in_main_are_found() {
    let report = analyze(&[(
        "main.rs",
        "use axum::{routing::get, Router}; async fn main() { async fn hello() {} axum::serve(listener(), Router::new().route(\"/\", get(hello))).await; }",
    )]);
    assert_eq!(paths(&report), ["GET /"]);
    assert!(matches!(route(&report, "GET", "/").security_status(), RouteSecurityStatus::Unprotected));
}
