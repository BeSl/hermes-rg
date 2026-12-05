// Стенд e2e экрана «Шлюзы» (задача 4.4): настоящий UI, команды профилей
// обслуживает модель в памяти вместо моста Tauri, сессию моделирует стенд
// (сессии появятся в группе задач 5).
import { StrictMode, useCallback, useState } from "react";
import { createRoot } from "react-dom/client";

import type { ProfileDraft_Deserialize, ProfileError } from "../bindings";
import { GatewaysScreen } from "../profiles/GatewaysScreen";
import { SESSION_STATE_LABELS, type Profile, type SessionState } from "../profiles/model";
import "../styles.css";

const profiles: Profile[] = [
  {
    id: "p1",
    name: "Prod EU",
    url: "https://gw-eu.example.com",
    authMethod: "token",
    tags: ["prod"],
    note: null,
    connectOnLaunch: false,
    loginRequired: false,
    createdAt: "2026-12-01T10:00:00Z",
    updatedAt: "2026-12-01T10:00:00Z",
  },
  {
    id: "p2",
    name: "Stage",
    url: "wss://stage.example.com",
    authMethod: "oidc",
    tags: ["stage"],
    note: null,
    connectOnLaunch: false,
    loginRequired: false,
    createdAt: "2026-12-01T10:00:00Z",
    updatedAt: "2026-12-01T10:00:00Z",
  },
];
let active: string | null = "p1";

/** Журнал вызовов команд — тест проверяет по нему, что было сохранено. */
const calls: string[] = [];
declare global {
  interface Window {
    __E2E_CALLS__: string[];
    __TAURI_INTERNALS__: { invoke: (cmd: string, args?: Record<string, unknown>) => unknown };
  }
}
window.__E2E_CALLS__ = calls;

function fail(field: "url" | "name", message: string): ProfileError {
  return {
    code: "VALIDATION_FAILED",
    message: "Проверьте поля формы",
    fields: [{ field, message }],
  };
}

function apply(id: string, draft: ProfileDraft_Deserialize): Profile {
  if (!/^(https|wss):\/\//.test(draft.url.trim())) {
    throw fail("url", "Разрешены только https:// и wss://");
  }
  const index = profiles.findIndex((p) => p.id === id);
  const before = profiles[index];
  if (!before) throw { code: "NOT_FOUND", message: "профиль не найден", fields: [] };
  const after: Profile = {
    ...before,
    name: draft.name.trim(),
    url: draft.url.trim(),
    authMethod: draft.authMethod,
    tags: draft.tags ?? [],
    note: draft.note ?? null,
    updatedAt: new Date().toISOString(),
  };
  profiles[index] = after;
  return after;
}

window.__TAURI_INTERNALS__ = {
  async invoke(cmd, args = {}) {
    calls.push(cmd);
    switch (cmd) {
      case "profiles_list":
        return structuredClone(profiles);
      case "profile_active":
        return active;
      case "profile_set_active":
        active = args.id as string | null;
        return null;
      case "profile_update": {
        const before = profiles.find((p) => p.id === args.id);
        const draft = args.draft as ProfileDraft_Deserialize;
        const profile = apply(args.id as string, draft);
        const connectionChanged =
          before !== undefined &&
          (before.url !== profile.url || before.authMethod !== profile.authMethod);
        return { profile, connectionChanged };
      }
      default:
        throw { code: "INTERNAL", message: `команда ${cmd} не моделируется`, fields: [] };
    }
  },
};

function Stand() {
  const [sessions, setSessions] = useState<Record<string, SessionState>>({ p1: "connected" });
  const statusOf = useCallback((id: string) => sessions[id] ?? "disconnected", [sessions]);
  const onDisconnect = useCallback(async (id: string) => {
    calls.push(`disconnect:${id}`);
    setSessions((prev) => ({ ...prev, [id]: "disconnected" }));
  }, []);

  return (
    <main className="app">
      <p data-testid="session-p1">Сессия Prod EU: {SESSION_STATE_LABELS[statusOf("p1")]}</p>
      <GatewaysScreen statusOf={statusOf} onDisconnect={onDisconnect} />
    </main>
  );
}

const root = document.getElementById("root");
if (root) {
  createRoot(root).render(
    <StrictMode>
      <Stand />
    </StrictMode>,
  );
}
