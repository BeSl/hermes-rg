//! Журнал аудита: hash chain, обезличивание параметров, только дописывание
//! (spec `audit-log`; задача 4.2).

use hrg_core::audit::{AuditOutcome, action};
use hrg_core::profile::{AuthMethod, ProfileDraft};
use hrg_store::{AuditEntry, GENESIS_HASH, Store, record_hash};
use serde_json::json;

fn tempdir() -> tempfile::TempDir {
    tempfile::Builder::new()
        .prefix("hrg-audit-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("временный каталог")
}

#[test]
fn records_are_chained_and_params_redacted() {
    let dir = tempdir();
    let mut store = Store::open(dir.path().join("hermes-rg.db")).expect("база");

    let first = store
        .append_audit(&AuditEntry::user(
            "node.restart",
            Some("p1"),
            AuditOutcome::Succeeded,
            json!({ "name": "Prod EU", "token": "abc", "password": "pw", "note": "x" }),
        ))
        .expect("запись");
    let second = store
        .append_audit(&AuditEntry::user(
            "node.restart",
            Some("p1"),
            AuditOutcome::Denied,
            json!({ "url": "https://user:pw@gw.example.com" }),
        ))
        .expect("запись");

    assert_eq!(first.seq, 1);
    assert_eq!(first.prev_hash, GENESIS_HASH);
    assert_eq!(second.seq, 2);
    assert_eq!(second.prev_hash, first.hash);
    assert_eq!(first.hash, record_hash(&first));
    assert!(first.ts.ends_with('Z'), "время в UTC: {}", first.ts);

    for secret in ["abc", "\"pw\"", "user:pw@", "\"x\""] {
        assert!(
            !first.params.contains(secret) && !second.params.contains(secret),
            "значение {secret} скрыто"
        );
    }
    assert!(first.params.contains("Prod EU"));
    assert_eq!(store.audit_records().expect("журнал"), vec![first, second]);
}

#[test]
fn changed_record_breaks_hash() {
    let dir = tempdir();
    let mut store = Store::open(dir.path().join("hermes-rg.db")).expect("база");
    let mut record = store
        .append_audit(&AuditEntry::user(
            action::PROFILE_CREATE,
            Some("p1"),
            AuditOutcome::Succeeded,
            json!({ "name": "Prod EU" }),
        ))
        .expect("запись");
    record.outcome = AuditOutcome::Failed;
    assert_ne!(record_hash(&record), record.hash);
}

#[test]
fn journal_is_append_only() {
    let dir = tempdir();
    let mut store = Store::open(dir.path().join("hermes-rg.db")).expect("база");
    store
        .append_audit(&AuditEntry::user(
            action::PROFILE_CREATE,
            None,
            AuditOutcome::Succeeded,
            json!({}),
        ))
        .expect("запись");
    let result = store
        .writer()
        .expect("запись")
        .execute("UPDATE audit_log SET outcome = 'failed'", []);
    assert!(result.is_err(), "изменение записи запрещено");
}

#[test]
fn profile_changes_are_audited() {
    let dir = tempdir();
    let mut store = Store::open(dir.path().join("hermes-rg.db")).expect("база");
    let mut draft = ProfileDraft {
        name: "Prod EU".to_owned(),
        url: "https://gw-eu.example.com".to_owned(),
        auth_method: AuthMethod::Token,
        tags: Vec::new(),
        note: Some("заметка".to_owned()),
        connect_on_launch: false,
    };
    let profile = store.create_profile(&draft).expect("создан");
    draft.url = "https://gw-eu2.example.com".to_owned();
    store.update_profile(&profile.id, &draft).expect("изменён");
    store.delete_profile(&profile.id).expect("удалён");

    let records = store.audit_records().expect("журнал");
    let actions: Vec<&str> = records.iter().map(|r| r.action.as_str()).collect();
    assert_eq!(
        actions,
        [
            action::PROFILE_CREATE,
            action::PROFILE_UPDATE,
            action::PROFILE_DELETE
        ]
    );
    assert!(
        records
            .iter()
            .all(|r| r.profile_id.as_deref() == Some(profile.id.as_str()))
    );
    assert!(records[1].params.contains("\"connectionChanged\":true"));
    assert!(records.iter().all(|r| !r.params.contains("заметка")));
}
