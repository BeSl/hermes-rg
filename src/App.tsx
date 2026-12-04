import { useEffect, useState } from "react";
import { commands, type AppInfo } from "./bindings";
import { PluginLab } from "./plugins/PluginLab";
import { GatewaysScreen } from "./profiles/GatewaysScreen";

type LoadState =
  { kind: "loading" } | { kind: "ready"; info: AppInfo } | { kind: "error"; message: string };

/** Временный стартовый экран: проверяет связку UI ↔ Rust через типизированный IPC. */
export function App() {
  const [state, setState] = useState<LoadState>({ kind: "loading" });

  useEffect(() => {
    let cancelled = false;
    commands
      .appInfo()
      .then((info) => {
        if (!cancelled) setState({ kind: "ready", info });
      })
      .catch((e: unknown) => {
        if (!cancelled) setState({ kind: "error", message: String(e) });
      });
    return () => {
      cancelled = true;
    };
  }, []);

  return (
    <main className="app">
      <h1>Hermes RG</h1>
      {state.kind === "loading" && <p role="status">Загрузка…</p>}
      {state.kind === "error" && (
        <p role="alert">Не удалось получить сведения о приложении: {state.message}</p>
      )}
      {state.kind === "ready" && (
        <dl aria-label="Сведения о приложении">
          <dt>Версия</dt>
          <dd>{state.info.version}</dd>
          <dt>Plugin API</dt>
          <dd>{state.info.pluginApiVersions.join(", ")}</dd>
          <dt>Шлюзов одновременно</dt>
          <dd>до {state.info.maxSessions}</dd>
        </dl>
      )}
      <GatewaysScreen />
      {import.meta.env.DEV && import.meta.env.MODE !== "test" && <PluginLab />}
    </main>
  );
}
