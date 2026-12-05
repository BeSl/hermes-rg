//! Сценарии spec `gateway-profiles` на уровне хранилища (задача 4.1).

use hrg_core::ErrorCode;
use hrg_core::profile::{
    AuthMethod, DUPLICATE_NAME_MESSAGE, FieldError, ProfileDraft, ProfileField, URL_SCHEME_MESSAGE,
};
use hrg_store::Store;
use tempfile::TempDir;

/// Временный каталог в `target/`: тест не зависит от прав на системный `%TEMP%`.
fn tempdir() -> TempDir {
    tempfile::Builder::new()
        .prefix("hrg-profiles-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("временный каталог")
}

fn draft(name: &str, url: &str) -> ProfileDraft {
    ProfileDraft {
        name: name.to_owned(),
        url: url.to_owned(),
        auth_method: AuthMethod::Token,
        tags: Vec::new(),
        note: None,
        connect_on_launch: false,
    }
}

fn open(dir: &TempDir) -> Store {
    Store::open(dir.path().join("hermes-rg.db")).expect("база открыта")
}

#[test]
fn created_profile_gets_unique_id_and_appears_in_list() {
    let dir = tempdir();
    let mut store = open(&dir);

    let eu = store
        .create_profile(&draft("Prod EU", "https://gw-eu.example.com"))
        .expect("профиль создан");
    let us = store
        .create_profile(&draft("Prod US", "wss://gw-us.example.com/ws"))
        .expect("профиль создан");

    assert_eq!(eu.name, "Prod EU");
    assert_eq!(eu.url, "https://gw-eu.example.com");
    assert_eq!(eu.auth_method, AuthMethod::Token);
    assert_eq!(eu.id.len(), 36, "UUID: {}", eu.id);
    assert_ne!(eu.id, us.id);
    assert!(eu.created_at.ends_with('Z'), "{}", eu.created_at);

    let names: Vec<String> = store
        .list_profiles()
        .expect("список")
        .into_iter()
        .map(|p| p.name)
        .collect();
    assert_eq!(names, ["Prod EU", "Prod US"]);
    assert_eq!(store.profile(&eu.id).expect("чтение"), Some(eu));
}

#[test]
fn http_url_is_rejected_next_to_url_field() {
    let dir = tempdir();
    let mut store = open(&dir);

    let error = store
        .create_profile(&draft("Stage", "http://gw.example.com"))
        .expect_err("http запрещён");

    assert_eq!(error.code, ErrorCode::ValidationFailed);
    assert_eq!(
        error.fields,
        [FieldError {
            field: ProfileField::Url,
            message: URL_SCHEME_MESSAGE.to_owned(),
        }]
    );
    assert!(store.list_profiles().expect("список").is_empty());
}

#[test]
fn duplicate_name_is_rejected_case_insensitively() {
    let dir = tempdir();
    let mut store = open(&dir);
    store
        .create_profile(&draft("Prod EU", "https://gw-eu.example.com"))
        .expect("первый профиль");
    store
        .create_profile(&draft("Прод", "https://gw-ru.example.com"))
        .expect("кириллица");

    for name in ["prod eu", "  PROD   eu ", "ПРОД"] {
        let error = store
            .create_profile(&draft(name, "https://other.example.com"))
            .expect_err(name);
        assert_eq!(error.code, ErrorCode::ValidationFailed, "{name}");
        assert_eq!(error.fields[0].field, ProfileField::Name, "{name}");
        assert_eq!(error.fields[0].message, DUPLICATE_NAME_MESSAGE, "{name}");
    }

    let stage = store
        .create_profile(&draft("Stage", "https://stage.example.com"))
        .expect("третий профиль");
    let error = store
        .update_profile(&stage.id, &draft("PROD eu", "https://stage.example.com"))
        .expect_err("переименование в занятое имя");
    assert_eq!(error.fields[0].message, DUPLICATE_NAME_MESSAGE);
    assert_eq!(store.list_profiles().expect("список").len(), 3);
}

#[test]
fn update_keeps_id_and_reports_connection_changes() {
    let dir = tempdir();
    let mut store = open(&dir);
    let created = store
        .create_profile(&draft("Prod EU", "https://gw-eu.example.com"))
        .expect("профиль");

    let mut edit = draft("prod eu", "https://gw-eu.example.com");
    edit.tags = vec!["prod".to_owned(), "eu".to_owned()];
    edit.note = Some("дежурный — Иванов".to_owned());
    let update = store.update_profile(&created.id, &edit).expect("изменение");
    assert_eq!(update.profile.id, created.id);
    assert_eq!(
        update.profile.name, "prod eu",
        "смена регистра своего имени"
    );
    assert_eq!(update.profile.tags, ["prod", "eu"]);
    assert_eq!(update.profile.created_at, created.created_at);
    assert!(!update.connection_changed);

    edit.url = "https://gw-eu2.example.com".to_owned();
    assert!(
        store
            .update_profile(&created.id, &edit)
            .expect("URL")
            .connection_changed
    );

    edit.auth_method = AuthMethod::Oidc;
    assert!(
        store
            .update_profile(&created.id, &edit)
            .expect("метод")
            .connection_changed
    );

    let error = store
        .update_profile("00000000-0000-0000-0000-000000000000", &edit)
        .expect_err("нет профиля");
    assert_eq!(error.code, ErrorCode::NotFound);
}

#[test]
fn delete_removes_profile_and_active_choice() {
    let dir = tempdir();
    let mut store = open(&dir);
    let eu = store
        .create_profile(&draft("Prod EU", "https://gw-eu.example.com"))
        .expect("профиль");
    store.set_active_profile(Some(&eu.id)).expect("выбор");

    assert_eq!(store.delete_profile(&eu.id).expect("удаление").id, eu.id);
    assert!(store.list_profiles().expect("список").is_empty());
    assert_eq!(store.active_profile_id().expect("активный"), None);
    assert_eq!(
        store.delete_profile(&eu.id).expect_err("повтор").code,
        ErrorCode::NotFound
    );

    // Имя освобождается.
    store
        .create_profile(&draft("PROD EU", "https://gw-eu.example.com"))
        .expect("имя снова свободно");
}

#[test]
fn active_profile_survives_restart() {
    let dir = tempdir();
    let eu_id = {
        let mut store = open(&dir);
        let eu = store
            .create_profile(&draft("Prod EU", "https://gw-eu.example.com"))
            .expect("профиль");
        store
            .create_profile(&draft("Stage", "https://stage.example.com"))
            .expect("профиль");
        assert_eq!(store.active_profile_id().expect("активный"), None);
        store.set_active_profile(Some(&eu.id)).expect("выбор");
        eu.id
    };

    let mut store = open(&dir);
    assert_eq!(store.active_profile_id().expect("активный"), Some(eu_id));

    let error = store
        .set_active_profile(Some("unknown"))
        .expect_err("нет профиля");
    assert_eq!(error.code, ErrorCode::NotFound);

    store.set_active_profile(None).expect("снять выбор");
    assert_eq!(store.active_profile_id().expect("активный"), None);
}

#[test]
fn profile_table_has_no_secret_columns() {
    let dir = tempdir();
    let store = open(&dir);
    let mut stmt = store
        .reader()
        .prepare("SELECT name FROM pragma_table_info('profiles') ORDER BY cid")
        .expect("pragma");
    let columns: Vec<String> = stmt
        .query_map([], |row| row.get(0))
        .expect("столбцы")
        .collect::<Result<_, _>>()
        .expect("столбцы");
    assert_eq!(
        columns,
        [
            "id",
            "name",
            "name_key",
            "url",
            "auth_method",
            "tags",
            "note",
            "created_at",
            "updated_at",
            "connect_on_launch",
            "login_required",
        ]
    );
}

#[test]
fn url_with_credentials_is_not_stored() {
    let dir = tempdir();
    let mut store = open(&dir);
    let error = store
        .create_profile(&draft("Prod", "https://admin:hunter2@gw.example.com"))
        .expect_err("пароль в URL");
    assert_eq!(error.fields[0].field, ProfileField::Url);
    drop(store);

    let raw = std::fs::read(dir.path().join("hermes-rg.db")).expect("файл базы");
    assert!(!raw.windows(7).any(|w| w == b"hunter2"));
}

/// Задача 4.5: активный профиль и «Подключаться при запуске» переживают
/// перезапуск; без опции активный профиль не подключается автоматически.
#[test]
fn launch_settings_survive_restart() {
    let dir = tempdir();
    let (eu_id, stage_id) = {
        let mut store = open(&dir);
        let eu = store
            .create_profile(&draft("Prod EU", "https://gw-eu.example.com"))
            .expect("профиль");
        assert!(!eu.connect_on_launch, "по умолчанию выключено");
        let mut stage_draft = draft("Stage", "https://stage.example.com");
        stage_draft.connect_on_launch = true;
        let stage = store.create_profile(&stage_draft).expect("профиль");
        store.set_active_profile(Some(&eu.id)).expect("выбор");
        (eu.id, stage.id)
    };

    // Первый перезапуск: выбор и опция восстановлены.
    let mut store = open(&dir);
    assert_eq!(
        store.active_profile_id().expect("активный"),
        Some(eu_id.clone())
    );
    let launch: Vec<String> = store
        .launch_profiles()
        .expect("автоподключение")
        .into_iter()
        .map(|p| p.id)
        .collect();
    assert_eq!(
        launch,
        std::slice::from_ref(&stage_id),
        "активный без опции не подключается"
    );

    // Оператор включает опцию у Prod EU и выключает у Stage.
    let mut eu_draft = draft("Prod EU", "https://gw-eu.example.com");
    eu_draft.connect_on_launch = true;
    let update = store.update_profile(&eu_id, &eu_draft).expect("изменение");
    assert!(update.profile.connect_on_launch);
    assert!(!update.connection_changed, "опция не меняет подключение");
    store
        .update_profile(&stage_id, &draft("Stage", "https://stage.example.com"))
        .expect("изменение");
    drop(store);

    // Второй перезапуск.
    let store = open(&dir);
    assert_eq!(
        store.active_profile_id().expect("активный"),
        Some(eu_id.clone())
    );
    let launch: Vec<String> = store
        .launch_profiles()
        .expect("автоподключение")
        .into_iter()
        .map(|p| p.id)
        .collect();
    assert_eq!(launch, std::slice::from_ref(&eu_id));
    let stage = store.profile(&stage_id).expect("чтение").expect("есть");
    assert!(!stage.connect_on_launch);
}
