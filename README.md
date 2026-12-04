# Hermes RG — Gateway Desktop Client

Лёгкий desktop-клиент для работы с Hermes в режиме удалённого шлюза (remote gateway mode).
Стек: Rust + Tauri 2 (ядро), React + TypeScript (интерфейс), Glisse / Liquid Glass (оболочка).

> Статус: **проектирование**. Код ещё не написан; разработка ведётся по спецификациям OpenSpec.

## Документы

| Что                                  | Где                                                                                                |
| ------------------------------------ | -------------------------------------------------------------------------------------------------- |
| Исходный план                        | [docs/plan/hermes-tauri2-remote-gateway-plan.md](docs/plan/hermes-tauri2-remote-gateway-plan.md)   |
| Макеты интерфейса                    | [docs/design/](docs/design/)                                                                       |
| Change MVP (proposal, design, tasks) | [openspec/changes/add-gateway-desktop-mvp/](openspec/changes/add-gateway-desktop-mvp/)             |
| Спецификации по capability           | [openspec/changes/add-gateway-desktop-mvp/specs/](openspec/changes/add-gateway-desktop-mvp/specs/) |
| Архитектурные решения                | [docs/adr/](docs/adr/)                                                                             |

## Работа со спецификациями

Проект использует [OpenSpec](https://github.com/Fission-AI/OpenSpec) (схема `spec-driven`, артефакты на русском).

```bash
npx @fission-ai/openspec@2.3.0 list                       # активные changes
npx @fission-ai/openspec@2.3.0 show add-gateway-desktop-mvp
npx @fission-ai/openspec@2.3.0 validate add-gateway-desktop-mvp --strict
```

Порядок работы:

1. Любое изменение поведения начинается с change в `openspec/changes/<name>/`.
2. Реализация идёт по `tasks.md`, задачи отмечаются по мере выполнения.
3. После приёмки change архивируется, спецификации переносятся в `openspec/specs/`.

## Требования к окружению (для разработки)

- Целевая платформа: Windows 10 (21H2+) / 11 x64.
- Rust stable (MSRV фиксируется в задаче 1.2), Node.js ≥ 22.20, pnpm.
- WebView2 Runtime, Visual Studio 2022 Build Tools (MSVC + Windows SDK).
