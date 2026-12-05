-- «Требуется вход» (spec `gateway-profiles`, «Импорт профилей Hermes»; задача 4.6).
-- Импортированные профили создаются без учётных данных и с отметкой 1.
-- У профилей, созданных до миграции, отметки нет.
ALTER TABLE profiles ADD COLUMN login_required INTEGER NOT NULL DEFAULT 0
    CHECK (login_required IN (0, 1));
