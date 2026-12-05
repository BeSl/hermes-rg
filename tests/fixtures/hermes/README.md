# Образцы конфигурации Hermes Desktop

Синтетические файлы для тестов импорта профилей (задача 4.6, spec `gateway-profiles`).
Структура повторяет файлы Hermes Desktop, значения вымышлены. Секретов здесь нет:
токены Hermes хранит в отдельных файлах (`gateway-connection-tokens.json` и др.),
импорт их не читает.

| Файл                       | Источник в Hermes                                | Что проверяет                                                     |
| -------------------------- | ------------------------------------------------ | ----------------------------------------------------------------- |
| `connections.json`         | `%APPDATA%\Hermes\connections.json`              | реестр v2: локальный режим пропускается, `authMode: oauth` → OIDC |
| `gateway-connections.json` | `%LOCALAPPDATA%\hermes\gateway-connections.json` | реестр с `revision`/`importedFrom`, пропуск `http://`             |
| `connection.json`          | `%APPDATA%\Hermes\connection.json`               | старый формат одного подключения, имя из хоста                    |
| `not-hermes.json`          | —                                                | нераспознанный файл отклоняется                                   |
