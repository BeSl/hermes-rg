//! Сценарии spec `gateway-profiles`, «Импорт профилей Hermes» (задача 4.6),
//! на образцах `tests/fixtures/hermes/`.

use std::path::PathBuf;

use hrg_core::ErrorCode;
use hrg_core::hermes::{HermesFormat, ImportStatus};
use hrg_core::profile::{AuthMethod, ProfileDraft};
use hrg_store::Store;
use tempfile::TempDir;

fn tempdir() -> TempDir {
    tempfile::Builder::new()
        .prefix("hrg-hermes-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("временный каталог")
}

fn fixture_path(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../../tests/fixtures/hermes")
        .join(name)
}

fn fixture(name: &str) -> String {
    std::fs::read_to_string(fixture_path(name)).expect("образец Hermes")
}

fn open(dir: &TempDir) -> Store {
    Store::open(dir.path().join("hermes-rg.db")).expect("база открыта")
}

fn create(store: &mut Store, name: &str, url: &str) {
    store
        .create_profile(&ProfileDraft {
            name: name.to_owned(),
            url: url.to_owned(),
            auth_method: AuthMethod::Token,
            tags: Vec::new(),
            note: None,
            connect_on_launch: false,
        })
        .expect("профиль создан");
}

fn audit_actions(store: &Store) -> Vec<String> {
    let mut stmt = store
        .reader()
        .prepare("SELECT action FROM audit_log ORDER BY seq")
        .expect("аудит");
    stmt.query_map([], |row| row.get(0))
        .expect("аудит")
        .collect::<Result<_, _>>()
        .expect("аудит")
}

#[test]
fn dry_run_reports_counts_and_saves_nothing() {
    let dir = tempdir();
    let mut store = open(&dir);
    create(&mut store, "Prod EU", "https://other.example.com");

    let report = store
        .preview_hermes_import(&fixture("connections.json"))
        .expect("отчёт");
    assert_eq!(report.format, HermesFormat::Registry);
    assert_eq!((report.create, report.skip, report.conflict), (1, 1, 1));

    assert_eq!(store.list_profiles().expect("список").len(), 1);
    assert_eq!(audit_actions(&store), ["profile.create"]);
}

#[test]
fn conflict_gets_suffix_and_imported_profiles_require_login() {
    let dir = tempdir();
    let mut store = open(&dir);
    create(&mut store, "Prod EU", "https://other.example.com");
    let path = fixture_path("connections.json");
    let before = std::fs::read(&path).expect("образец");

    let result = store
        .import_hermes(&String::from_utf8(before.clone()).expect("UTF-8"))
        .expect("импорт");

    let names: Vec<&str> = result.profiles.iter().map(|p| p.name.as_str()).collect();
    assert_eq!(names, ["Prod EU (Hermes)", "Stage"]);
    assert!(result.profiles.iter().all(|p| p.login_required));
    assert!(result.profiles.iter().all(|p| !p.connect_on_launch));
    assert!(
        result
            .profiles
            .iter()
            .all(|p| p.auth_method == AuthMethod::Oidc)
    );
    assert!(result.profiles.iter().all(|p| p.tags == ["hermes"]));

    let listed = store.list_profiles().expect("список");
    assert_eq!(listed.len(), 3);
    let own = listed
        .iter()
        .find(|p| p.name == "Prod EU")
        .expect("свой профиль");
    assert!(!own.login_required, "существующий профиль не меняется");

    assert_eq!(
        audit_actions(&store),
        ["profile.create", "profile.import", "profile.import"]
    );
    assert_eq!(
        std::fs::read(&path).expect("образец"),
        before,
        "исходный файл Hermes не изменён"
    );
}

#[test]
fn repeated_import_creates_no_duplicates() {
    let dir = tempdir();
    let mut store = open(&dir);
    store
        .import_hermes(&fixture("connections.json"))
        .expect("первый импорт");
    let again = store
        .import_hermes(&fixture("gateway-connections.json"))
        .expect("второй импорт");

    assert!(again.profiles.is_empty());
    assert_eq!(again.report.skip, 3, "local, уже импортированный, http://");
    let lab = again
        .report
        .items
        .iter()
        .find(|i| i.source_name == "Lab (HTTP)")
        .expect("Lab");
    assert_eq!(lab.status, ImportStatus::Skip);
    assert_eq!(store.list_profiles().expect("список").len(), 2);
}

#[test]
fn legacy_connection_file_is_imported() {
    let dir = tempdir();
    let mut store = open(&dir);
    let result = store
        .import_hermes(&fixture("connection.json"))
        .expect("импорт");
    assert_eq!(result.report.format, HermesFormat::Legacy);
    assert_eq!(result.profiles.len(), 1);
    assert_eq!(result.profiles[0].name, "10.0.0.5");
    assert_eq!(result.profiles[0].url, "https://10.0.0.5:9443");
}

#[test]
fn unrecognized_file_is_rejected_without_changes() {
    let dir = tempdir();
    let mut store = open(&dir);
    let error = store
        .import_hermes(&fixture("not-hermes.json"))
        .expect_err("не Hermes");
    assert_eq!(error.code, ErrorCode::ValidationFailed);
    assert!(store.list_profiles().expect("список").is_empty());
    assert!(audit_actions(&store).is_empty());
}
