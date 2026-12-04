-- «Подключаться при запуске» (spec `gateway-session`, задача 4.5).
-- Выключено по умолчанию, в том числе у профилей, созданных до миграции.
ALTER TABLE profiles ADD COLUMN connect_on_launch INTEGER NOT NULL DEFAULT 0
    CHECK (connect_on_launch IN (0, 1));