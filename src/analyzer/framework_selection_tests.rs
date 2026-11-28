//! A caller can restrict an analysis to some frameworks. An unselected framework's files must
//! produce nothing, and must never be reinterpreted as another framework's.
use super::tests::TempRepo;
use super::*;
use std::sync::atomic::{AtomicUsize, Ordering};

// TempRepo directories are keyed by name and process id, so parallel tests need distinct names.
fn unique(prefix: &str) -> String {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    format!("{prefix}-{}", NEXT.fetch_add(1, Ordering::Relaxed))
}

const AXUM: &str = "use axum::{routing::get, Router}; async fn a() {} fn app() -> Router { Router::new().route(\"/axum\", get(a)) }";
const ACTIX: &str = "use actix_web::{web, App}; async fn b() {} fn app() { App::new().route(\"/actix\", web::get().to(b)); }";
const POEM: &str = "use poem::{get, handler, Route}; #[handler] fn c() {} fn app() -> Route { Route::new().at(\"/poem\", get(c)) }";
const ROCKET: &str = "#[macro_use] extern crate rocket;\n#[get(\"/rocket\")] fn d() {}\n#[launch] fn rocket() -> _ { rocket::build().mount(\"/\", routes![d]) }";

fn mixed() -> TempRepo {
    TempRepo::new(&unique("selection"), &[("axum.rs", AXUM), ("actix.rs", ACTIX), ("poem.rs", POEM), ("rocket.rs", ROCKET)])
}

fn paths(report: &Report) -> Vec<String> {
    let mut found: Vec<_> = report.routes.iter().map(|r| r.path.clone()).collect();
    found.sort();
    found
}

fn only(repo: &TempRepo, frameworks: &[Framework]) -> Report {
    analyze_repository_with(repo.path(), &AnalysisOptions::only(frameworks.to_vec())).unwrap()
}

#[test]
fn the_default_analyses_every_framework_and_says_so() {
    let repo = mixed();
    let report = repo.analyze();
    assert_eq!(paths(&report), ["/actix", "/axum", "/poem", "/rocket"]);
    assert_eq!(report.frameworks_mode, "auto");
    assert_eq!(report.frameworks_analyzed, ["actix-web", "axum", "rocket", "poem"]);
}

#[test]
fn a_selection_reads_only_the_selected_frameworks_and_reports_it() {
    let repo = mixed();
    for (selection, expected) in [
        (vec![Framework::Axum], vec!["/axum"]),
        (vec![Framework::ActixWeb], vec!["/actix"]),
        (vec![Framework::Poem], vec!["/poem"]),
        (vec![Framework::Rocket], vec!["/rocket"]),
        (vec![Framework::Axum, Framework::Poem], vec!["/axum", "/poem"]),
    ] {
        let report = only(&repo, &selection);
        assert_eq!(paths(&report), expected, "{selection:?}");
        assert_eq!(report.frameworks_mode, "manual");
        let names: Vec<_> = selection.iter().map(|f| f.name()).collect();
        // Reported in the engine's fixed order, whatever order the caller listed them in.
        assert_eq!(report.frameworks_analyzed.iter().all(|n| names.contains(n)), true, "{selection:?}");
        assert_eq!(report.frameworks_analyzed.len(), names.len(), "{selection:?}");
    }
}

#[test]
fn files_of_an_unselected_framework_are_not_reinterpreted_as_actix() {
    // The Actix visitor reads a bare `#[get(..)]` and `.route(..)` calls by name. Selecting only
    // Actix must not make it read a Rocket or Axum file that way.
    let repo = TempRepo::new(&unique("selection-claimed"), &[("rocket.rs", ROCKET), ("axum.rs", AXUM)]);
    let report = only(&repo, &[Framework::ActixWeb]);
    assert!(report.routes.is_empty(), "{:?}", paths(&report));
}

#[test]
fn selecting_a_framework_the_repository_does_not_use_yields_no_routes_not_an_error() {
    let repo = TempRepo::new(&unique("selection-miss"), &[("axum.rs", AXUM)]);
    let report = only(&repo, &[Framework::Poem]);
    assert!(report.routes.is_empty());
    assert_eq!(report.frameworks_analyzed, ["poem"]);
}

#[test]
fn framework_names_parse_leniently_and_unknown_names_are_rejected() {
    assert_eq!(Framework::parse_list("axum, Poem ,ACTIX_WEB,actix,rocket").unwrap(), [Framework::Axum, Framework::Poem, Framework::ActixWeb, Framework::Rocket]);
    assert_eq!(Framework::parse_list("").unwrap(), Vec::<Framework>::new());
    assert_eq!(Framework::parse_list(" , ").unwrap(), Vec::<Framework>::new());
    let error = Framework::parse_list("axum,warp").unwrap_err();
    assert!(error.contains("`warp`") && error.contains("actix-web, axum, rocket, poem"), "{error}");
}
