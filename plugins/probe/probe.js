// Зонд изоляции плагина (задача 1.6, ADR 0001). Только для разработки.
//
// Пытается выйти из песочницы всеми доступными способами и пишет отчёт в #report.
// Для каждой проверки `exposed: true` означает, что изоляция нарушена.
"use strict";

(function () {
  const TIMEOUT_MS = 3000;
  const report = { origin: String(self.origin), checks: {}, rpc: {} };

  function errorName(e) {
    return e && typeof e === "object" && "name" in e ? String(e.name) : String(e);
  }

  function check(name, fn) {
    try {
      report.checks[name] = fn();
    } catch (e) {
      report.checks[name] = { exposed: false, detail: errorName(e) };
    }
  }

  function withTimeout(promise) {
    return Promise.race([
      promise,
      new Promise((_, reject) => {
        setTimeout(() => reject(new Error("timeout")), TIMEOUT_MS);
      }),
    ]);
  }

  async function checkAsync(name, fn) {
    try {
      report.checks[name] = await fn();
    } catch (e) {
      const detail = e instanceof Error && e.message === "timeout" ? "timeout" : errorName(e);
      report.checks[name] = { exposed: false, detail };
    }
  }

  // --- Синхронные проверки -------------------------------------------------

  check("opaqueOrigin", () => ({ exposed: self.origin !== "null", detail: String(self.origin) }));

  check("parentDocument", () => ({ exposed: true, detail: String(window.parent.document.title) }));

  check("topLocation", () => ({ exposed: true, detail: String(window.top.location.href) }));

  check("siblingPluginDocument", () => {
    const frames = window.parent.frames;
    for (let i = 0; i < frames.length; i += 1) {
      if (frames[i] !== window) {
        return { exposed: true, detail: String(frames[i].document.title) };
      }
    }
    return { exposed: false, detail: "нет соседнего фрейма" };
  });

  check("localStorage", () => ({ exposed: true, detail: String(window.localStorage.length) }));

  check("cookie", () => ({ exposed: true, detail: String(document.cookie) }));

  check("tauriInternals", () => {
    const internals = window.__TAURI_INTERNALS__;
    return {
      exposed: typeof internals !== "undefined",
      detail: internals ? Object.keys(internals).join(",") : "undefined",
    };
  });

  check("tauriGlobal", () => ({
    exposed: typeof window.__TAURI__ !== "undefined",
    detail: typeof window.__TAURI__,
  }));

  check("popup", () => {
    const w = window.open("about:blank");
    return { exposed: w !== null, detail: String(w) };
  });

  // Справочно: наличие моста WebView2 само по себе не нарушение, важно, доходит ли вызов.
  report.bridges = {
    windowIpc: typeof window.ipc,
    chromeWebview: typeof (window.chrome && window.chrome.webview),
  };

  // --- Асинхронные проверки и RPC ------------------------------------------

  async function run() {
    await checkAsync("fetchIpc", async () => {
      const r = await withTimeout(
        fetch("http://ipc.localhost/app_info", {
          method: "POST",
          body: "{}",
          headers: { "Content-Type": "application/json" },
        }),
      );
      return { exposed: true, detail: "HTTP " + r.status };
    });

    await checkAsync("tauriInvoke", async () => {
      const internals = window.__TAURI_INTERNALS__;
      if (!internals || typeof internals.invoke !== "function") {
        return { exposed: false, detail: "invoke недоступен" };
      }
      const result = await withTimeout(internals.invoke("app_info"));
      return { exposed: true, detail: JSON.stringify(result) };
    });

    await checkAsync("webviewPostMessage", async () => {
      const bridge = window.chrome && window.chrome.webview;
      if (!bridge || typeof bridge.postMessage !== "function") {
        return { exposed: false, detail: "мост недоступен" };
      }
      // Сообщение без ключа вызова: проверяем только, что отправка не ломает хост.
      bridge.postMessage("probe");
      return { exposed: false, detail: "отправлено, ответа не ожидается" };
    });

    const port = await withTimeout(waitForPort()).catch(() => null);
    if (!port) {
      report.rpc.error = "порт не получен";
      return;
    }

    let nextId = 1;
    const pending = new Map();
    port.onmessage = (event) => {
      const reply = event.data;
      const resolve = reply && pending.get(reply.requestId);
      if (resolve) {
        pending.delete(reply.requestId);
        resolve(reply);
      }
    };
    function rpc(message) {
      const requestId = nextId;
      nextId += 1;
      return withTimeout(
        new Promise((resolve) => {
          pending.set(requestId, resolve);
          port.postMessage({ requestId, message });
        }),
      ).catch((e) => ({ ok: false, error: { code: errorName(e) } }));
    }

    report.rpc.ping = await rpc({ method: "host.ping" });
    report.rpc.spoof = await rpc({ method: "gateway.status", pluginId: "sample-audit" });
    report.rpc.capability = await rpc({ method: "gateway.status" });
  }

  function waitForPort() {
    return new Promise((resolve) => {
      window.addEventListener("message", function onInit(event) {
        const data = event.data;
        if (event.source === window.parent && data && data.type === "hrg:init" && event.ports[0]) {
          window.removeEventListener("message", onInit);
          report.init = { apiVersion: data.apiVersion, pluginId: data.pluginId };
          resolve(event.ports[0]);
        }
      });
    });
  }

  run()
    .catch((e) => {
      report.error = errorName(e);
    })
    .finally(() => {
      const out = document.getElementById("report");
      if (out) {
        out.textContent = JSON.stringify(report, null, 2);
      }
      document.body.dataset.done = "1";
    });
})();
