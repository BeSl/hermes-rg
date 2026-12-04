-- Начальная схема (design.md D7). Таблицы профилей, истории команд и аудита
-- добавляют миграции соответствующих задач.
CREATE TABLE settings (
    key   TEXT PRIMARY KEY NOT NULL,
    value TEXT NOT NULL
) STRICT;
