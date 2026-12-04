-- Журнал аудита (spec `audit-log`, design.md D7; задача 4.2).
-- hash = SHA-256(prev_hash ‖ canonical_json(record)), см. `hrg_store::record_hash`.
-- `profile_id` без внешнего ключа: запись остаётся после удаления профиля.
CREATE TABLE audit_log (
    seq        INTEGER PRIMARY KEY NOT NULL,
    ts         TEXT NOT NULL,
    action     TEXT NOT NULL,
    initiator  TEXT NOT NULL,
    profile_id TEXT,
    request_id TEXT,
    capability TEXT,
    params     TEXT NOT NULL,
    outcome    TEXT NOT NULL CHECK (outcome IN ('succeeded', 'failed', 'denied', 'unknown')),
    prev_hash  TEXT NOT NULL,
    hash       TEXT NOT NULL
) STRICT;

CREATE INDEX audit_log_ts ON audit_log (ts);

-- Журнал только дописывается. Удаление старых записей — ротация (задача 7.2).
CREATE TRIGGER audit_log_append_only BEFORE UPDATE ON audit_log
BEGIN
    SELECT RAISE(ABORT, 'журнал аудита только дописывается');
END;
