# Hermes Desktop: предварительный план переработки

**Статус:** draft для обсуждения  
**Цель:** заменить только сценарии Hermes Desktop, нужные в режиме удалённого шлюза, на приложение Rust + Tauri 2 + React/TypeScript. Сохранить расширяемость через плагины, не перенося весь исторический функционал.

## 1. Краткое решение

Не переписывать Hermes «целиком». Создать самостоятельный **Gateway Desktop Client** с минимальным доменным ядром:

- управление профилями удалённых шлюзов;
- аутентификация и безопасное хранение учётных данных;
- подключение, переподключение и наблюдение за состоянием;
- выполнение необходимых операторских команд и поток событий/логов;
- управляемые плагины с явными разрешениями.

Glisse использовать только в presentation layer. Это React-библиотека Liquid Glass-компонентов; она уместна для оболочки приложения, навигации, карточек подключений и диалогов. Рабочие зоны с логами, таблицами и терминальными данными должны прежде всего оставаться контрастными и быстро читаемыми.

## 2. Границы первой версии

### Входит в MVP

| Область | Результат |
|---|---|
| Профили | Создание, редактирование, удаление и выбор gateway-профиля |
| Auth | Токены / сертификаты, refresh, очистка при logout |
| Сессия | Connect, disconnect, статус, reconnect с exponential backoff |
| Операции | Минимальный согласованный набор команд remote-gateway mode |
| Наблюдаемость | События, фильтруемые логи, экспорт обезличенного diagnostic bundle |
| Плагины | Установка, включение, отключение, manifest, разрешения, UI-вкладки |
| Обновления | Проверка совместимости client / gateway / plugin; механизм обновления приложения |

### Не входит без отдельного решения

- локальные режимы исполнения Hermes;
- полная миграция всех экранов и автомаций;
- выполнение произвольного нативного кода плагинов внутри процесса приложения;
- произвольные shell-команды из UI;
- «универсальный» marketplace плагинов.

## 3. Целевая архитектура

```text
┌──────────────────────────────────────────────────────────────────┐
│ React + TypeScript                                                  │
│ Glisse shell │ рабочие экраны │ plugin UI host                     │
└───────────────────────────┬──────────────────────────────────────┘
                            │ typed Tauri commands/events
┌───────────────────────────▼──────────────────────────────────────┐
│ Rust / Tauri 2                                                      │
│ Connection Manager │ Gateway API client │ Secret store │ Audit log  │
│ Plugin registry    │ Capability broker  │ Updater      │ Diagnostics│
└───────────────────────────┬──────────────────────────────────────┘
                            │ HTTPS / WSS (или согласованный gRPC)
┌───────────────────────────▼──────────────────────────────────────┐
│ Remote Gateway                                                       │
│ Auth │ commands │ event stream │ configuration │ policy             │
└──────────────────────────────────────────────────────────────────┘
```

### Разделение ответственности

**Frontend** не получает секреты и не реализует транспорт. Он показывает состояние и вызывает типизированные команды.

**Rust core** владеет соединением, TLS, refresh токенов, retry-политикой, redaction и отправкой событий в UI.

**Gateway adapter** скрывает конкретный протокол. При смене REST/WebSocket на gRPC контракт приложения остаётся прежним.

**Plugin host** выдаёт плагинам только ограниченные возможности, а не полный доступ к Tauri API.

## 4. Доменный контракт gateway

До разработки UI нужен versioned API contract. Предлагаемый минимум:

```text
GatewayProfile → authenticate() → GatewaySession
GatewaySession → connect() / disconnect() / status()
GatewaySession → execute(command, idempotency_key)
GatewaySession → subscribe(topics, cursor) → event stream
GatewaySession → diagnostics(redacted: true)
```

Для каждого endpoint/события зафиксировать:

- схему запросов и ответов (OpenAPI / Protobuf);
- machine-readable error codes, пользовательские сообщения и retryability;
- стратегию истечения и обновления токенов;
- номера версий и окно совместимости;
- semantics reconnect: что можно повторять, а что нельзя;
- cursor/sequence number для восстановления event stream без потери или дублирования;
- ограничения rate limit и максимальный размер сообщений.

## 5. Плагины: безопасная модель v1

### Принцип

Плагин — это пакет с manifest и фронтенд-ресурсами. В первой версии он не загружает Rust dynamic library и не получает `invoke` напрямую. UI плагина работает изолированно, а к возможностям хоста обращается через brokered RPC.

```json
{
  "id": "com.example.audit",
  "name": "Audit view",
  "version": "1.0.0",
  "apiVersion": 1,
  "entry": "ui/index.html",
  "permissions": ["gateway.read", "logs.read"],
  "contributes": {
    "routes": [{ "path": "/audit", "title": "Audit" }],
    "commands": [{ "id": "audit.export", "title": "Export audit" }]
  }
}
```

### Первые capability-группы

| Capability | Назначение | По умолчанию |
|---|---|---|
| `gateway.read` | Читать разрешённые данные gateway | Запрашивается |
| `gateway.write` | Выполнять изменяющие команды | Запрашивается, явное подтверждение |
| `logs.read` | Читать redacted логи | Запрашивается |
| `diagnostics.export` | Экспортировать bundle | Запрашивается |
| `network.external` | Доступ к внешним URL | Запрещён в v1, кроме allowlist |
| `filesystem.export` | Сохранить файл через native dialog | Запрашивается |

### Доверие и доставка

1. На старте: локальная установка только администратором / разработчиком, предупреждение о неподписанном пакете.
2. Для production: подписанный manifest, trusted publisher keys и allowlist источников.
3. Плагин получает совместимую версию Plugin API; несовместимый не активируется.
4. Каждая операция пишется в audit log: plugin ID, capability, gateway, request ID, outcome.

**Позднее:** при необходимости фоновой вычислительной логики рассмотреть WASM/WASI sandbox или отдельный plugin-host process. Не вводить это в MVP без подтверждённого use case.

## 6. UI и Glisse

### Где применять

- onboarding и выбор профиля;
- верхняя панель состояния соединения;
- navigation rail / sidebar;
- cards с gateway health;
- settings и permission dialogs;
- bottom sheets и подтверждения чувствительных команд.

### Где ограничить эффект

- поток логов, таблицы, JSON/конфигурация, terminal-like output;
- long-form формы;
- low-end hardware и режим reduced motion.

Нужны настройки: `reduced motion`, высокая контрастность, отключение refraction/blur и светлая/тёмная тема. Визуальный эффект не должен быть единственным индикатором состояния: всегда нужны текст, иконка и цвет, доступные для screen reader.

## 7. Предлагаемый стек

| Слой | Выбор | Примечание |
|---|---|---|
| Desktop shell | Tauri 2 | Небольшой native host, IPC и bundle |
| Core | Rust | async runtime, typed domain model, transport, storage |
| UI | React + TypeScript | Отделённый presentation слой |
| UI styling | Glisse + собственные токены | Glisse для shell, не как единственный design system |
| State | Zustand/Jotai или Redux Toolkit | Выбрать после прототипа event model |
| API schemas | OpenAPI или Protobuf | Генерация типов для Rust/TS |
| Secrets | OS keychain | Не хранить токены в frontend store/файлах |
| Storage | SQLite / JSON settings + migration | Секреты отдельно от профилей |
| Testing | Rust unit/integration + Playwright | Contract tests обязательны |

## 8. Этапы реализации

### Этап 0 — инвентаризация и контракт (1–2 недели)

- описать текущие сценарии Hermes remote-gateway mode;
- отметить: must-have / nice-to-have / remove;
- собрать сетевые вызовы, ошибки, auth flow и event types;
- утвердить API contract и матрицу совместимости;
- сделать threat model для credentials и плагинов.

**Выход:** согласованный scope MVP, протокол, UX-map и acceptance criteria.

### Этап 1 — технический vertical slice (2–3 недели)

- Tauri 2 shell, один тестовый gateway profile;
- secure secret storage;
- connect → status → live events → reconnect → disconnect;
- логирование с redaction;
- один e2e test против mock gateway.

**Выход:** рабочий сквозной поток без финального дизайна.

### Этап 2 — операторский MVP (3–5 недель)

- профили и onboarding;
- нужные команды шлюза с явным подтверждением destructive actions;
- логи, фильтры и diagnostic export;
- базовые настройки, error states, доступность;
- импорт профилей Hermes, если формат пригоден.

**Выход:** приложение, которым можно выполнять целевые remote-операции.

### Этап 3 — Plugin SDK v1 (2–4 недели)

- manifest validation и registry;
- isolated plugin UI + RPC broker;
- permission prompt и audit logging;
- sample plugin, fixtures и compatibility tests;
- политика доверия/подписей.

**Выход:** один production-like плагин проходит весь жизненный цикл.

### Этап 4 — дизайн, hardening и rollout (2–4 недели)

- Glisse-based UI polish и performance budget;
- updater, telemetry opt-in, crash reporting;
- security review, reconnect/chaos tests, load test event stream;
- пилотная группа, параллельное использование со старым Hermes;
- план отката и миграции.

## 9. Критерии готовности MVP

- Пользователь подключается к поддерживаемому gateway без передачи секрета в UI/логи.
- После обрыва сети сессия предсказуемо восстанавливается или показывает понятную причину.
- Нужные операции имеют audit trail и корреляционный ID.
- Пользователь может экспортировать диагностический пакет без токенов и персональных данных.
- Плагин без нужного capability не может выполнить закрытую операцию.
- Несовместимый plugin/client/gateway блокируется до выполнения операции.
- Основной сценарий работает с отключёнными glass effects и поддерживает keyboard/screen reader.

## 10. Риски и решения

| Риск | Последствие | Митигирование |
|---|---|---|
| Неясный объём remote-mode | Scope creep | Сначала таблица функций и утверждённые acceptance criteria |
| Нестабильный gateway API | Дорогие переделки UI | Adapter layer, contract tests, семантическое версионирование |
| Слишком сильные права плагинов | Компрометация данных/шлюза | Capability broker, подписи, audit, isolate-by-default |
| Обрывы/дубли event stream | Неверное состояние UI | sequence/cursor, idempotency keys, reconnection tests |
| Эффекты Glisse ухудшают UX | Плохая читаемость/производительность | Ограниченный shell usage, reduced motion, performance budget |
| Миграция профилей | Потеря доступа пользователей | Read-only importer, dry-run, backup, отчёт миграции |

## 11. Открытые вопросы для первого обсуждения

1. Что именно считается «remote gateway mode»: перечень операций, ролей и экранов?
2. Какой актуальный протокол gateway: REST/WSS, gRPC, SSH-туннель или иной?
3. Нужны ли офлайн-очереди команд или только online-session?
4. Какая модель аутентификации: OAuth/OIDC, PAT, mTLS, SSO, несколько одновременно?
5. Кто устанавливает плагины: конечный пользователь, администратор, CI/MDM?
6. Нужен ли plugin marketplace в первой годовой версии или достаточно private registry/side-load?
7. Какие ОС обязательны в первом релизе: Windows, macOS, Linux?
8. Какие compliance-требования: аудит, retention, прокси, сертификаты, FIPS, air-gapped environments?

## 12. Ближайшее практическое действие

Провести 60–90 минутную сессию по инвентаризации текущего Hermes и заполнить таблицу:

| Функция Hermes | Пользователь/роль | Нужна в remote-mode | Приоритет | Решение | Примечание |
|---|---|---:|---:|---|---|
| _пример: список шлюзов_ | оператор | да | P0 | переносим | нужен импорт профилей |
| _пример: локальный runtime_ | инженер | нет | — | исключаем | вне новой области |

После этой таблицы можно превратить draft в PRD, разбить работу на эпики и оценить сроки с приемлемой точностью.
