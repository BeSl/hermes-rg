/**
 * Хост UI плагина (design.md D8, ADR 0001).
 *
 * - iframe с `sandbox="allow-scripts"`: непрозрачный origin, нет доступа к DOM
 *   и хранилищу окна приложения.
 * - Единственный канал — `MessagePort`, переданный один раз после первой загрузки.
 *   Повторная загрузка (плагин сам навигировал фрейм) закрывает канал: новый порт
 *   не выдаётся, иначе его получил бы неизвестный документ.
 * - ID плагина хост берёт из своей привязки «порт → плагин», а не из сообщения.
 *   Тело сообщения уходит в Rust как есть; брокер отклоняет `pluginId` в теле.
 * - Хост не подписывается на `window.message`: сообщения вне порта игнорируются.
 */
import { commands } from "../bindings";

/** Origin схемы `hrgplugin` в WebView2 (см. `hrg_plugins::protocol::scheme_origin`). */
export const PLUGIN_ORIGIN = "http://hrgplugin.localhost";

/** Версия протокола порта, которую хост сообщает плагину. */
export const PLUGIN_API_VERSION = 1;

/** Максимум одновременных запросов плагина без ответа. */
export const MAX_IN_FLIGHT = 32;

/** Вызов брокера: ID плагина и тело сообщения (JSON-текст) → результат (JSON-текст). */
export type PluginCall = (pluginId: string, message: string) => Promise<string>;

/** Ответ плагину. */
export type PluginReply =
  | { requestId: number; ok: true; result: unknown }
  | { requestId: number | null; ok: false; error: { code: string; message: string } };

/** Смонтированный плагин. */
export interface MountedPlugin {
  readonly pluginId: string;
  readonly iframe: HTMLIFrameElement;
  /** Закрывает канал и удаляет iframe. */
  dispose(): void;
}

export interface MountOptions {
  /** Вызов брокера; по умолчанию — IPC-команда `plugin_call`. */
  call?: PluginCall;
  /** Сообщение о закрытии канала (для журнала хоста). */
  onClosed?: (reason: "reloaded" | "disposed") => void;
}

const PLUGIN_ID_RE = /^[a-z](?:[a-z0-9]|-(?=[a-z0-9])){0,63}$/;

/** URL стартовой страницы плагина. */
export function pluginUrl(pluginId: string): string {
  if (!PLUGIN_ID_RE.test(pluginId)) {
    throw new Error(`Недопустимый ID плагина: ${pluginId}`);
  }
  return `${PLUGIN_ORIGIN}/${pluginId}/index.html`;
}

const defaultCall: PluginCall = (pluginId, message) => commands.pluginCall(pluginId, message);

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function toError(e: unknown): { code: string; message: string } {
  if (isRecord(e) && typeof e.code === "string") {
    return { code: e.code, message: typeof e.message === "string" ? e.message : "" };
  }
  return { code: "PLUGIN_CALL_FAILED", message: String(e) };
}

/** Создаёт iframe плагина `pluginId` в `container` и открывает канал. */
export function mountPlugin(
  container: HTMLElement,
  pluginId: string,
  options: MountOptions = {},
): MountedPlugin {
  const call = options.call ?? defaultCall;
  const iframe = document.createElement("iframe");
  iframe.setAttribute("sandbox", "allow-scripts");
  iframe.setAttribute("allow", "");
  iframe.referrerPolicy = "no-referrer";
  iframe.title = `Плагин ${pluginId}`;
  iframe.src = pluginUrl(pluginId);

  let port: MessagePort | null = null;
  let loads = 0;
  let inFlight = 0;
  let closed = false;

  const close = (reason: "reloaded" | "disposed") => {
    if (closed) return;
    closed = true;
    port?.close();
    port = null;
    iframe.removeEventListener("load", onLoad);
    options.onClosed?.(reason);
  };

  const reply = (message: PluginReply) => {
    port?.postMessage(message);
  };

  const onPortMessage = (event: MessageEvent<unknown>) => {
    const data = event.data;
    if (!isRecord(data) || typeof data.requestId !== "number" || !isRecord(data.message)) {
      reply({
        requestId: null,
        ok: false,
        error: { code: "PLUGIN_MESSAGE_INVALID", message: "ожидается { requestId, message }" },
      });
      return;
    }
    const { requestId } = data;
    if (inFlight >= MAX_IN_FLIGHT) {
      reply({
        requestId,
        ok: false,
        error: { code: "RATE_LIMITED", message: "слишком много запросов" },
      });
      return;
    }
    let body: string;
    try {
      body = JSON.stringify(data.message);
    } catch {
      reply({
        requestId,
        ok: false,
        error: { code: "PLUGIN_MESSAGE_INVALID", message: "сообщение не сериализуется" },
      });
      return;
    }
    inFlight += 1;
    // ID плагина — из замыкания (привязка порта), а не из data.
    call(pluginId, body)
      .then((result) => reply({ requestId, ok: true, result: JSON.parse(result) as unknown }))
      .catch((e: unknown) => reply({ requestId, ok: false, error: toError(e) }))
      .finally(() => {
        inFlight -= 1;
      });
  };

  function onLoad() {
    loads += 1;
    if (loads > 1) {
      close("reloaded");
      return;
    }
    const channel = new MessageChannel();
    port = channel.port1;
    port.onmessage = onPortMessage;
    // У sandbox-документа непрозрачный origin, поэтому targetOrigin — "*".
    // Порт выдаётся только первому документу; навигацию за пределы схемы
    // запрещает frame-src окна приложения.
    iframe.contentWindow?.postMessage(
      { type: "hrg:init", apiVersion: PLUGIN_API_VERSION, pluginId },
      "*",
      [channel.port2],
    );
  }

  iframe.addEventListener("load", onLoad);
  container.appendChild(iframe);

  return {
    pluginId,
    iframe,
    dispose() {
      close("disposed");
      iframe.remove();
    },
  };
}
