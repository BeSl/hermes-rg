import { defineConfig, devices } from "@playwright/test";
import { APP_ORIGIN, INVOKE_KEY, STAND, STAND_PORT } from "./e2e/constants";

// cargo не всегда есть в PATH процесса, который запускает Playwright.
const home = process.env.USERPROFILE ?? process.env.HOME ?? "";
const pathSep = process.platform === "win32" ? ";" : ":";
const cargoPath = `${home}/.cargo/bin${pathSep}${process.env.PATH ?? ""}`;

/**
 * E2E-проверка изоляции плагинов (задача 1.6, ADR 0001).
 *
 * Chromium (движок WebView2) + Vite (окно приложения) + `e2e_server`
 * (настоящие обработчик схемы `hrgplugin` и брокер из `hrg-plugins`).
 */
export default defineConfig({
  testDir: "e2e",
  workers: 1,
  reporter: "list",
  use: { ...devices["Desktop Chrome"], baseURL: APP_ORIGIN },
  webServer: [
    {
      command: `cargo run -q -p hrg-plugins --example e2e_server -- ${STAND_PORT} ${APP_ORIGIN} ${INVOKE_KEY}`,
      cwd: "src-tauri",
      url: `${STAND}/__health`,
      env: { PATH: cargoPath },
      timeout: 600_000,
      reuseExistingServer: false,
    },
    {
      command: "node node_modules/vite/bin/vite.js",
      url: APP_ORIGIN,
      timeout: 120_000,
      reuseExistingServer: false,
    },
  ],
});
