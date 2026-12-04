//! Удаление профиля с очисткой секретов и записью аудита (spec `gateway-profiles`,
//! «Удаление с подтверждением»; задача 4.2).

use std::path::Path;
use std::sync::Arc;

use hermes_rg_lib::profiles::delete_profile;
use hrg_core::ErrorCode;
use hrg_core::audit::{AuditOutcome, INITIATOR_USER, action};
use hrg_core::profile::{AuthMethod, Profile, ProfileDraft};
use hrg_secrets::{KeyStore, KeyringStore, SecretKey, SecretStore, SecretString, SessionSecrets};
use hrg_store::{GENESIS_HASH, Store, record_hash};
use keyring_core::CredentialStore;

const TOKEN: &str = "pat-SECRET-VALUE-0001";

fn tempdir() -> tempfile::TempDir {
    tempfile::Builder::new()
        .prefix("hrg-profile-delete-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("временный каталог")
}

struct Fixture {
    _dir: tempfile::TempDir,
    store: Store,
    keys: Arc<KeyringStore>,
    secrets: SecretStore,
    session: SessionSecrets,
    secrets_dir: std::path::PathBuf,
}

fn fixture() -> Fixture {
    let dir = tempdir();
    let store = Store::open(dir.path().join("hermes-rg.db")).expect("база");
    let mock: Arc<CredentialStore> = keyring_core::mock::Store::new().expect("mock-хранилище");
    let keys = Arc::new(KeyringStore::new(mock));
    let secrets_dir = dir.path().join("secrets");
    let secrets = SecretStore::new(keys.clone(), &secrets_dir);
    Fixture {
        _dir: dir,
        store,
        keys,
        secrets,
        session: SessionSecrets::new(),
        secrets_dir,
    }
}

fn create(store: &mut Store, name: &str) -> Profile {
    store
        .create_profile(&ProfileDraft {
            name: name.to_owned(),
            url: "https://gw-eu.example.com".to_owned(),
            auth_method: AuthMethod::Token,
            tags: vec!["prod".to_owned()],
            note: None,
            connect_on_launch: false,
        })
        .expect("профиль создан")
}

fn key(profile: &str, name: &str) -> SecretKey {
    SecretKey::new(profile, name).expect("имя секрета")
}

fn files(dir: &Path) -> Vec<String> {
    std::fs::read_dir(dir)
        .map(|entries| {
            entries
                .filter_map(Result::ok)
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .collect()
        })
        .unwrap_or_default()
}

#[test]
fn deleting_profile_removes_secrets_and_writes_audit() {
    let mut f = fixture();
    let profile = create(&mut f.store, "Prod EU");
    let other = create(&mut f.store, "Stage");
    f.store
        .set_active_profile(Some(&profile.id))
        .expect("активный профиль");

    // Маленький токен — в записи хранилища ОС, большой — в зашифрованном файле.
    f.secrets
        .put(&key(&profile.id, "access-token"), TOKEN.as_bytes())
        .expect("access-токен");
    let large = "REFRESH-".repeat(400);
    f.secrets
        .put(&key(&profile.id, "refresh-token"), large.as_bytes())
        .expect("refresh-токен");
    f.secrets
        .put(&key(&other.id, "access-token"), b"other-token")
        .expect("токен другого профиля");
    f.session.put(
        key(&profile.id, "access-token"),
        SecretString::from(TOKEN.to_owned()),
    );
    assert_eq!(files(&f.secrets_dir).len(), 1, "большой секрет в файле");

    let deleted =
        delete_profile(&mut f.store, Ok(&f.secrets), &f.session, &profile.id).expect("удалён");
    assert_eq!(deleted.id, profile.id);

    // Профиль исчез из списка, выбор активного снят.
    let names: Vec<String> = f
        .store
        .list_profiles()
        .expect("список")
        .into_iter()
        .map(|p| p.name)
        .collect();
    assert_eq!(names, ["Stage"]);
    assert_eq!(f.store.active_profile_id().expect("активный"), None);

    // Секреты удалены из хранилища ОС, файла и памяти; чужие — на месте.
    for name in ["access-token", "refresh-token"] {
        let account = key(&profile.id, name).account();
        assert!(
            f.keys.get(&account).expect("чтение").is_none(),
            "{name} удалён"
        );
    }
    assert!(files(&f.secrets_dir).is_empty(), "файлы секретов удалены");
    assert!(!f.session.contains(&key(&profile.id, "access-token")));
    assert!(
        f.secrets
            .contains(&key(&other.id, "access-token"))
            .expect("чтение")
    );

    // В журнале аудита — событие удаления от оператора.
    let records = f.store.audit_records().expect("журнал");
    let last = records.last().expect("запись есть");
    assert_eq!(last.action, action::PROFILE_DELETE);
    assert_eq!(last.initiator, INITIATOR_USER);
    assert_eq!(last.profile_id.as_deref(), Some(profile.id.as_str()));
    assert_eq!(last.outcome, AuditOutcome::Succeeded);
    assert!(last.params.contains("Prod EU"));
    assert!(!last.params.contains(TOKEN), "в аудите нет значения токена");

    // Записи связаны hash chain.
    let mut prev = GENESIS_HASH.to_owned();
    for record in &records {
        assert_eq!(record.prev_hash, prev);
        assert_eq!(record.hash, record_hash(record));
        prev.clone_from(&record.hash);
    }
}

#[test]
fn unavailable_secret_store_keeps_profile_and_audits_failure() {
    let mut f = fixture();
    let profile = create(&mut f.store, "Prod EU");

    let error = delete_profile(
        &mut f.store,
        Err("запись запрещена политикой"),
        &f.session,
        &profile.id,
    )
    .expect_err("удаление не выполнено");
    assert_eq!(error.code, ErrorCode::SecretStoreUnavailable);

    // Профиль не удалён: иначе его секреты остались бы без владельца.
    assert!(f.store.profile(&profile.id).expect("чтение").is_some());
    let last = f
        .store
        .audit_records()
        .expect("журнал")
        .pop()
        .expect("запись");
    assert_eq!(last.action, action::PROFILE_DELETE);
    assert_eq!(last.outcome, AuditOutcome::Failed);
    assert!(last.params.contains("SECRET_STORE_UNAVAILABLE"));
}

#[test]
fn deleting_missing_profile_is_not_found() {
    let mut f = fixture();
    let error = delete_profile(&mut f.store, Ok(&f.secrets), &f.session, "missing")
        .expect_err("профиля нет");
    assert_eq!(error.code, ErrorCode::NotFound);
    assert!(f.store.audit_records().expect("журнал").is_empty());
}
