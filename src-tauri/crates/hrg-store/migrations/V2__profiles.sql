-- Профили шлюзов (spec `gateway-profiles`, задача 4.1).
-- Секретов здесь нет: они в хранилище ОС под ключом из `id` (hrg-secrets).
-- `name_key` — имя в нижнем регистре Unicode со схлопнутыми пробелами:
-- `COLLATE NOCASE` не учитывает регистр только для ASCII.
CREATE TABLE profiles (
    id          TEXT PRIMARY KEY NOT NULL,
    name        TEXT NOT NULL,
    name_key    TEXT NOT NULL UNIQUE,
    url         TEXT NOT NULL,
    auth_method TEXT NOT NULL CHECK (auth_method IN ('token', 'oidc', 'mtls')),
    tags        TEXT NOT NULL DEFAULT '[]',
    note        TEXT,
    created_at  TEXT NOT NULL,
    updated_at  TEXT NOT NULL
) STRICT;
