// Минимальные типы Node для playwright.config.ts: @types/node в проекте не установлен.
declare const process: {
  readonly env: Record<string, string | undefined>;
  readonly platform: string;
};

// Журнал вызовов команд стенда экрана «Шлюзы» (src/e2e/gateways.tsx).
interface Window {
  __E2E_CALLS__: string[];
}
