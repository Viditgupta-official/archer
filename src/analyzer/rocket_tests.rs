//! Rocket routes are attributes on handlers that only become reachable where they are mounted, and
//! most authorization is a request guard. These tests pin how the two halves are joined and how a
//! guard's outcome is read.
use super::tests::TempRepo;
use super::*;
use std::sync::atomic::{AtomicUsize, Ordering};

// TempRepo directories are keyed by name and process id, so parallel tests need distinct names.
fn unique(prefix: &str) -> String {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    format!("{prefix}-{}", NEXT.fetch_add(1, Ordering::Relaxed))
}

fn analyze(files: &[(&str, &str)]) -> Report {
    TempRepo::new(&unique("rocket"), files).analyze()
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

fn handler_route<'a>(report: &'a Report, handler: &str) -> &'a Route {
    report.routes.iter().find(|r| r.handler.as_deref() == Some(handler)).unwrap_or_else(|| panic!("no handler {handler} in {:?}", paths(report)))
}

const PRELUDE: &str = "use rocket::{get, post, put, delete, routes};\n";

fn source(body: &str) -> String {
    format!("{PRELUDE}{body}")
}

fn requirements<'a>(report: &'a Report, handler: &str) -> Vec<&'a security::Requirement> {
    report
        .security_assessments
        .iter()
        .filter(|a| a.route.handler.as_deref() == Some(handler))
        .flat_map(|a| a.requirements.iter())
        .collect()
}

#[test]
fn attributes_and_mount_prefixes_become_routes_with_normalized_paths() {
    let report = analyze(&[(
        "main.rs",
        &source(
            r##"#[get("/")] fn index() {}
            #[get("/<id>", rank = 2, format = "json")] fn item(id: u32) {}
            #[post("/items?<sort>&<page>", data = "<body>")] fn create(body: String, sort: Option<u8>, page: Option<u8>) {}
            #[delete("/files/<path..>")] fn remove(path: std::path::PathBuf) {}
            #[rocket::put("/qualified")] fn qualified() {}
            #[rocket::route(PATCH, uri = "/patched")] fn patched() {}
            #[rocket::route("/any")] fn any() {}
            #[rocket::launch]
            fn rocket() -> _ { rocket::build()
                .mount("/", routes![index])
                .mount("/api", routes![item, create, remove, qualified, patched, any]) }"##,
        ),
    )]);
    assert_eq!(
        paths(&report),
        [
            "ANY /api/any", "DELETE /api/files/{path}", "GET /", "GET /api/{id}", "PATCH /api/patched",
            "POST /api/items", "PUT /api/qualified"
        ]
    );
    assert_eq!(route(&report, "GET", "/api/{id}").scope_prefix, "/api");
    assert_eq!(route(&report, "GET", "/").scope_prefix, "/");
    let applications: HashSet<_> = report.routes.iter().map(|r| r.application.clone()).collect();
    assert_eq!(applications.len(), 1, "{applications:?}");
}

#[test]
fn a_handler_mounted_twice_is_two_routes() {
    let report = analyze(&[(
        "main.rs",
        &source(r#"#[get("/ping")] fn ping() {}
            fn rocket() -> rocket::Rocket<rocket::Build> { rocket::build().mount("/v1", routes![ping]).mount("/v2", routes![ping]) }"#),
    )]);
    assert_eq!(paths(&report), ["GET /v1/ping", "GET /v2/ping"]);
}

#[test]
fn routes_listed_by_a_called_function_resolve_in_that_functions_own_scope() {
    // `index` exists in three modules; `session::routes()` must mount session's, not main's.
    let report = analyze(&[
        (
            "main.rs",
            &source(
                r#"mod session; mod message;
                #[get("/")] fn index() {}
                fn rocket() -> rocket::Rocket<rocket::Build> { rocket::build()
                    .mount("/", routes![index])
                    .mount("/session", session::routes())
                    .mount("/message", message::routes()) }"#,
            ),
        ),
        ("session.rs", "use rocket::{get, routes}; #[get(\"/\")] fn index() {} #[get(\"/login\")] fn login() {} pub fn routes() -> Vec<rocket::Route> { routes![index, login] }"),
        ("message.rs", "use rocket::{get, routes}; #[get(\"/\")] fn index() {} pub fn routes() -> Vec<rocket::Route> { routes![index] }"),
    ]);
    assert_eq!(paths(&report), ["GET /", "GET /message", "GET /session", "GET /session/login"]);
    let files: HashSet<_> = report.routes.iter().filter(|r| r.handler.as_deref() == Some("index")).map(|r| r.file.file_name().unwrap().to_string_lossy().to_string()).collect();
    assert_eq!(files, HashSet::from(["main.rs".to_string(), "session.rs".to_string(), "message.rs".to_string()]));
    assert!(report.diagnostics.iter().all(|d| d.code != "unsupported_registration"), "{:?}", report.diagnostics);
}

#[test]
fn mounts_on_variables_and_inside_fairings_with_local_handlers_are_found() {
    let report = analyze(&[(
        "main.rs",
        &source(
            r#"use rocket::fairing::{Fairing, Info, Kind};
            #[get("/")] fn index() {}
            struct Counter;
            #[rocket::async_trait]
            impl Fairing for Counter {
                fn info(&self) -> Info { Info { name: "c", kind: Kind::Ignite } }
                async fn on_ignite(&self, rocket: rocket::Rocket<rocket::Build>) -> rocket::fairing::Result {
                    #[get("/counts")]
                    fn counts() -> String { String::new() }
                    Ok(rocket.mount("/", routes![counts]))
                }
            }
            fn rocket() -> rocket::Rocket<rocket::Build> {
                let rocket = rocket::build();
                let rocket = rocket.mount("/", routes![index]);
                rocket.attach(Counter)
            }"#,
        ),
    )]);
    assert_eq!(paths(&report), ["GET /", "GET /counts"]);
    assert!(handler_route(&report, "counts").authorization.is_empty());
}

#[test]
fn an_unmounted_handler_is_reported_with_a_diagnostic_and_test_only_files_are_ignored() {
    let report = analyze(&[
        (
            "main.rs",
            &source(
                r#"#[cfg(test)] mod tests;
                #[get("/mounted")] fn mounted() {}
                #[get("/orphan")] fn orphan() {}
                fn rocket() -> rocket::Rocket<rocket::Build> { rocket::build().mount("/", routes![mounted]) }"#,
            ),
        ),
        ("tests.rs", "use rocket::get; #[get(\"/from-tests\")] fn only_in_tests() {}"),
    ]);
    assert_eq!(paths(&report), ["GET /mounted", "GET /orphan"]);
    assert!(report.diagnostics.iter().any(|d| d.code == "missing_route_context" && d.line == 4));
}

#[test]
fn unsupported_mounts_are_diagnosed_and_never_reported_as_public_routes() {
    let report = analyze(&[(
        "main.rs",
        &source(
            r#"#[get("/ok")] fn ok() {}
            fn rocket(prefix: &str) -> rocket::Rocket<rocket::Build> { rocket::build()
                .mount("/", routes![ok, missing])
                .mount(prefix, routes![ok])
                .mount("/static", FileServer::from("public")) }"#,
        ),
    )]);
    assert_eq!(paths(&report), ["GET /ok"]);
    let messages: Vec<_> = report.diagnostics.iter().filter(|d| d.code == "unsupported_registration").map(|d| d.message.as_str()).collect();
    assert!(messages.iter().any(|m| m.contains("could not be resolved")), "{messages:?}");
    assert!(messages.iter().any(|m| m.contains("string literal")), "{messages:?}");
    assert!(messages.iter().any(|m| m.contains("routes![..]")), "{messages:?}");
}

#[test]
fn rocket_attribute_routes_are_not_doubled_and_actix_attribute_routes_are_unaffected() {
    // `#[macro_use] extern crate rocket;` imports nothing, so the Actix visitor would read the bare
    // `#[get("/x")]` as its own route and add an unprefixed duplicate of the mounted one.
    let rocket = analyze(&[(
        "main.rs",
        "#[macro_use] extern crate rocket;\n#[get(\"/x\")] fn x() {}\n#[launch] fn rocket() -> _ { rocket::build().mount(\"/m\", routes![x]) }",
    )]);
    assert_eq!(paths(&rocket), ["GET /m/x"]);
    assert!(rocket.routes.iter().all(|r| r.application.is_some()));
    let actix = analyze(&[("main.rs", "use actix_web::{get, App}; #[get(\"/x\")] async fn x() {} fn app() { App::new().service(x); }")]);
    assert_eq!(paths(&actix), ["GET /x"]);
}

#[test]
fn fairings_add_no_evidence_because_they_cannot_reject_a_request() {
    let report = analyze(&[(
        "main.rs",
        &source(r#"#[get("/x")] fn x() {} fn rocket() -> rocket::Rocket<rocket::Build> { rocket::build().mount("/", routes![x]).attach(MysteryFairing::new()) }"#),
    )]);
    assert!(route(&report, "GET", "/x").authorization.is_empty());
    assert!(matches!(route(&report, "GET", "/x").security_status(), RouteSecurityStatus::Unprotected));
}

#[test]
fn protect_attribute_is_a_verified_gate_only_through_its_import() {
    let wrapped = |imports: &str, attribute: &str| {
        analyze(&[(
            "main.rs",
            &format!("{imports}\n{}", source(&format!(r#"{attribute} #[get("/admin")] fn admin() {{}} #[get("/open")] fn open() {{}}
                fn rocket() -> rocket::Rocket<rocket::Build> {{ rocket::build().mount("/", routes![admin, open]) }}"#))),
        )])
    };
    let verified = wrapped("use rocket_grants::protect;", r#"#[protect("ROLE_ADMIN")]"#);
    let gate = requirements(&verified, "admin");
    assert_eq!(gate.len(), 1);
    assert_eq!((gate[0].dimension.as_str(), gate[0].enforcement.clone(), gate[0].values.clone()), ("roles", security::Enforcement::Observed, vec!["ROLE_ADMIN".to_string()]));
    assert!(matches!(handler_route(&verified, "admin").security_status(), RouteSecurityStatus::Protected));
    assert!(requirements(&verified, "open").is_empty());

    let qualified = wrapped("", r#"#[rocket_grants::protect(any("OP_READ", "OP_WRITE"))]"#);
    let gate = requirements(&qualified, "admin");
    assert_eq!((gate[0].dimension.as_str(), gate[0].values.clone()), ("permissions", vec!["OP_READ".to_string(), "OP_WRITE".to_string()]));

    // Without the import, or from another crate, the name proves nothing.
    for (imports, attribute) in [("", r#"#[protect("ROLE_ADMIN")]"#), ("use my_auth::protect;", r#"#[protect("ROLE_ADMIN")]"#)] {
        let report = wrapped(imports, attribute);
        assert!(requirements(&report, "admin").is_empty(), "{imports}");
        assert!(!matches!(handler_route(&report, "admin").security_status(), RouteSecurityStatus::Protected), "{imports}");
    }
}

#[test]
fn protect_gates_feed_the_drift_pipeline() {
    let report = analyze(&[(
        "main.rs",
        &format!(
            "use rocket_grants::protect;\n{}",
            source(
                r#"#[protect("ROLE_ADMIN")] #[get("/users")] fn users() {}
                #[protect("ROLE_ADMIN")] #[get("/orders")] fn orders() {}
                #[protect("ROLE_ADMIN")] #[get("/reports")] fn reports() {}
                #[get("/payments")] fn payments() {}
                fn rocket() -> rocket::Rocket<rocket::Build> { rocket::build().mount("/admin", routes![users, orders, reports, payments]) }"#
            )
        ),
    )]);
    assert_eq!(report.finding_details.len(), 1, "{:?}", report.findings);
    assert_eq!(report.finding_details[0].suspicious_route.path, "/admin/payments");
    assert_eq!(report.finding_details[0].confidence, DriftConfidence::Medium);
}

const GUARD: &str = r#"
use rocket::{get, routes, http::Status, request::{self, FromRequest, Outcome, Request}, outcome::IntoOutcome};
struct User(usize);
#[rocket::async_trait]
impl<'r> FromRequest<'r> for User {
    type Error = ();
    async fn from_request(request: &'r Request<'_>) -> request::Outcome<User, Self::Error> {
        BODY
    }
}
#[get("/me")] fn me(user: PARAM) {}
fn rocket() -> rocket::Rocket<rocket::Build> { rocket::build().mount("/", routes![me]) }
"#;

fn guard_report(body: &str, param: &str) -> Report {
    analyze(&[("main.rs", &GUARD.replace("BODY", body).replace("PARAM", param))])
}

fn authentication(report: &Report) -> Vec<security::Enforcement> {
    requirements(report, "me").iter().filter(|r| r.dimension == "authentication").map(|r| r.enforcement.clone()).collect()
}

#[test]
fn a_guard_whose_every_exit_is_success_or_an_unauthorized_rejection_is_required_authentication() {
    for body in [
        r#"request.cookies().get_private("id").and_then(|c| c.value().parse().ok()).map(User).or_forward(Status::Unauthorized)"#,
        r#"match request.cookies().get_private("id") { Some(c) => Outcome::Success(User(1)), None => Outcome::Forward(Status::Unauthorized) }"#,
        r#"match token(request) { Some(t) => Outcome::Success(User(t)), None => Outcome::Error((Status::Unauthorized, ())) }"#,
        r#"if request.headers().get_one("x-key").is_some() { Outcome::Success(User(1)) } else { Outcome::Error((Status::Forbidden, ())) }"#,
        r#"let id = match lookup(request) { Some(id) => id, None => return Outcome::Forward(Status::Unauthorized) }; Outcome::Success(User(id))"#,
    ] {
        let report = guard_report(body, "User");
        assert_eq!(authentication(&report), [security::Enforcement::Observed], "{body}");
        assert!(matches!(handler_route(&report, "me").security_status(), RouteSecurityStatus::Protected), "{body}");
    }
}

#[test]
fn a_guard_with_an_exit_it_cannot_classify_is_only_potential() {
    for body in [
        // The final outcome comes from a helper, so its exits are unknown.
        r#"authenticate(request).await"#,
        // An unknown macro may expand to an early success.
        r#"allow_if!(request); match token(request) { Some(t) => Outcome::Success(User(t)), None => Outcome::Forward(Status::Unauthorized) }"#,
        // A branch without an `else` falls through to an unknown value.
        r#"if token(request).is_none() { return Outcome::Forward(Status::Unauthorized); } finish(request)"#,
    ] {
        let report = guard_report(body, "User");
        let found = authentication(&report);
        assert!(!found.contains(&security::Enforcement::Observed), "{body}: {found:?}");
        assert!(!matches!(handler_route(&report, "me").security_status(), RouteSecurityStatus::Protected), "{body}");
    }
}

#[test]
fn a_guard_that_only_rejects_for_other_reasons_stays_unverified_not_unprotected() {
    let report = guard_report(r#"match parse(request) { Some(v) => Outcome::Success(User(v)), None => Outcome::Error((Status::BadRequest, ())) }"#, "User");
    let route = handler_route(&report, "me");
    assert!(route.authorization.iter().any(|e| e.mechanism == "UnmodeledExtractor"), "{:?}", route.authorization);
    assert!(matches!(route.security_status(), RouteSecurityStatus::Unknown { .. }), "{:?}", route.security_status());
}

#[test]
fn a_guard_wrapped_in_option_or_result_is_never_a_gate() {
    for param in ["Option<User>", "Result<User, ()>"] {
        let report = guard_report(r#"request.cookies().get_private("id").map(|c| User(1)).or_forward(Status::Unauthorized)"#, param);
        assert!(!authentication(&report).contains(&security::Enforcement::Observed), "{param}");
        assert!(!matches!(handler_route(&report, "me").security_status(), RouteSecurityStatus::Protected), "{param}");
    }
}
