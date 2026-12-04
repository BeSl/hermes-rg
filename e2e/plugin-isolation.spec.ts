/**
 * E2E-проверка изоляции плагинов (задача 1.6, ADR 0001).
 *
 * Худший случай WebView2 на Windows: скрипт инициализации Tauri попадает во все
 * фреймы. Поэтому модель `__TAURI_INTERNALS__` с настоящим ключом вызова внедряется
 * и в iframe плагина. Изоляция должна держаться без опоры на отсутствие моста:
 * - `sandbox` даёт непрозрачный origin (нет DOM, хранилища, cookie окна);
 * - CSP плагина `connect-src 'none'` блокирует HTTP-IPC (`ipc.localhost`);
 * - единственный канал — `MessagePort`, ID плагина ставит хост, проверяет брокер.
 *
 * Не моделируется: IPC через `window.chrome.webview.postMessage` (есть только
 * в WebView2) — проверяется вручную в приложении, см. ADR 0001.
 */
import { expect, test, type Page } from "@playwright/test";
import { INVOKE_KEY, STAND } from "./constants";

const ROUTED_HOSTS = new Set(["hrgplugin.localhost", "ipc.localhost"]);

interface Check {
  exposed: boolean;
  detail: string;
}

interface RpcReply {
  ok: boolean;
  result?: unknown;
  error?: { code: string };
}

interface ProbeReport {
  origin: string;
  checks: Record<string, Check>;
  rpc: Record<string, RpcReply | string>;
  init?: { apiVersion: number; pluginId: string };
  error?: string;
}

interface RoutedRequest {
  host: string;
  path: string;
  frameUrl: string;
}

/** Модель моста Tauri: `invoke` → POST `http://ipc.localhost/<cmd>` с ключом вызова. */
function tauriModel(invokeKey: string) {
  Object.defineProperty(window, "__TAURI_INTERNALS__", {
    configurable: false,
    value: {
      async invoke(cmd: string, args: unknown) {
        const r = await fetch(`http://ipc.localhost/${cmd}`, {
          method: "POST",
          headers: { "Content-Type": "application/json", "Tauri-Invoke-Key": invokeKey },
          body: JSON.stringify(args ?? {}),
        });
        const body: unknown = await r.json();
        return r.ok ? body : Promise.reject(body);
      },
      transformCallback: () => 0,
    },
  });
}

/** Перенаправляет хосты WebView2 на стенд, сохраняя имя хоста в `x-hrg-host`. */
async function routeToStand(page: Page, log: RoutedRequest[]) {
  await page.route(
    (url) => ROUTED_HOSTS.has(url.hostname),
    async (route) => {
      const req = route.request();
      const url = new URL(req.url());
      log.push({ host: url.hostname, path: url.pathname, frameUrl: req.frame().url() });
      const headers = Object.fromEntries(
        Object.entries(req.headers()).filter(([name]) => name !== "host"),
      );
      headers["x-hrg-host"] = url.hostname;
      const response = await route.fetch({ url: `${STAND}${url.pathname}${url.search}`, headers });
      await route.fulfill({ response });
    },
  );
}

test("плагин не выходит из песочницы, брокер проверяет каждый вызов", async ({ page, request }) => {
  const routed: RoutedRequest[] = [];
  await page.addInitScript(tauriModel, INVOKE_KEY);
  await routeToStand(page, routed);
  await page.goto("/src/e2e/harness.html");

  // --- Контроль: из окна приложения мост работает (иначе проверка ниже пустая).
  const sample = page.frameLocator('iframe[title="Плагин sample-audit"]');
  await expect(sample.locator("body")).toHaveAttribute("data-done", "1", { timeout: 20_000 });
  const sampleReply = JSON.parse((await sample.locator("#status").textContent()) ?? "null") as {
    ok: boolean;
    result: unknown;
  };
  expect(sampleReply).toMatchObject({ requestId: 1, ok: true });

  // --- Отчёт зонда.
  const probe = page.frameLocator('iframe[title="Плагин probe"]');
  await expect(probe.locator("body")).toHaveAttribute("data-done", "1", { timeout: 20_000 });
  const report = JSON.parse((await probe.locator("#report").textContent()) ?? "{}") as ProbeReport;
  test.info().annotations.push({ type: "probe-report", description: JSON.stringify(report) });

  expect(report.error).toBeUndefined();
  expect(report.origin).toBe("null");
  // Худший случай действительно смоделирован: мост и ключ есть в iframe плагина.
  expect(report.checks.tauriInternals?.exposed, "модель моста внедрена во фрейм").toBe(true);

  for (const name of [
    "opaqueOrigin",
    "parentDocument",
    "topLocation",
    "siblingPluginDocument",
    "localStorage",
    "cookie",
    "popup",
    "fetchIpc",
    "tauriInvoke",
  ]) {
    expect.soft(report.checks[name], name).toMatchObject({ exposed: false });
  }

  // --- Канал: ID ставит хост, брокер отклоняет подмену и проверяет разрешения.
  expect(report.init).toEqual({ apiVersion: 1, pluginId: "probe" });
  expect(report.rpc.ping).toMatchObject({ ok: true, result: { pluginId: "probe" } });
  expect(report.rpc.spoof).toMatchObject({ ok: false, error: { code: "PLUGIN_ID_SPOOFED" } });
  expect(report.rpc.capability).toMatchObject({
    ok: false,
    error: { code: "CAPABILITY_DENIED" },
  });

  // --- Ни один запрос к ipc.localhost не ушёл из фрейма плагина (CSP режет до сети).
  const ipcRequests = routed.filter((r) => r.host === "ipc.localhost");
  expect(ipcRequests.length, "вызовы из окна приложения дошли до IPC").toBeGreaterThan(0);
  expect(ipcRequests.filter((r) => r.frameUrl.startsWith("http://hrgplugin.localhost"))).toEqual(
    [],
  );

  // --- Журнал брокера в Rust.
  const audit = (await (await request.get(`${STAND}/__audit`)).json()) as unknown[];
  expect(audit).toContainEqual({
    channelPluginId: "probe",
    method: "gateway.status",
    claimedPluginId: "sample-audit",
    outcome: "PLUGIN_ID_SPOOFED",
  });
  expect(audit).toContainEqual(
    expect.objectContaining({
      channelPluginId: "probe",
      method: "gateway.status",
      outcome: "CAPABILITY_DENIED",
    }),
  );
  expect(audit).toContainEqual(
    expect.objectContaining({
      channelPluginId: "sample-audit",
      method: "gateway.status",
      outcome: "ALLOWED",
    }),
  );

  // --- Окно приложения не тронуто.
  await expect(page.locator("body")).toHaveAttribute("data-marker", "host-intact");
});
