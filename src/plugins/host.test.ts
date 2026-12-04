import { afterEach, describe, expect, it, vi } from "vitest";
import { MAX_IN_FLIGHT, mountPlugin, pluginUrl, type MountedPlugin, type PluginCall } from "./host";

vi.mock("../bindings", () => ({ commands: { pluginCall: vi.fn() } }));

type Reply = { requestId: number | null; ok: boolean; result?: unknown; error?: { code: string } };

let mounted: MountedPlugin[] = [];
let ports: MessagePort[] = [];

afterEach(() => {
  for (const m of mounted) m.dispose();
  for (const p of ports) p.close();
  mounted = [];
  ports = [];
  document.body.innerHTML = "";
});

/** Монтирует плагин и имитирует загрузку iframe; возвращает порт на стороне плагина. */
function mount(pluginId: string, call: PluginCall, onClosed?: (r: string) => void) {
  const container = document.createElement("div");
  document.body.appendChild(container);
  const plugin = mountPlugin(container, pluginId, { call, ...(onClosed ? { onClosed } : {}) });
  mounted.push(plugin);

  const frameWindow = plugin.iframe.contentWindow;
  if (!frameWindow) throw new Error("нет contentWindow");
  const postMessage = vi.spyOn(frameWindow, "postMessage").mockImplementation(() => undefined);
  plugin.iframe.dispatchEvent(new Event("load"));

  const [init, targetOrigin, transfer] = postMessage.mock.calls[0] as unknown as [
    unknown,
    string,
    MessagePort[],
  ];
  const port = transfer[0];
  if (!port) throw new Error("порт не передан");
  ports.push(port);
  return { plugin, port, init, targetOrigin, postMessage };
}

function request(port: MessagePort, data: unknown): Promise<Reply> {
  return new Promise((resolve) => {
    port.onmessage = (event: MessageEvent<Reply>) => {
      resolve(event.data);
    };
    port.postMessage(data);
  });
}

describe("pluginUrl", () => {
  it("строит URL схемы hrgplugin", () => {
    expect(pluginUrl("sample-audit")).toBe("http://hrgplugin.localhost/sample-audit/index.html");
  });

  it.each(["", "Probe", "../x", "a/b", "a--b", "a-", "1a", "a".repeat(65)])(
    "отклоняет ID %j",
    (id) => {
      expect(() => pluginUrl(id)).toThrow();
    },
  );
});

describe("mountPlugin", () => {
  it("создаёт iframe только с allow-scripts", () => {
    const { plugin, init, targetOrigin } = mount("probe", vi.fn());
    expect(plugin.iframe.getAttribute("sandbox")).toBe("allow-scripts");
    expect(plugin.iframe.getAttribute("sandbox")).not.toContain("allow-same-origin");
    expect(plugin.iframe.src).toBe("http://hrgplugin.localhost/probe/index.html");
    expect(init).toEqual({ type: "hrg:init", apiVersion: 1, pluginId: "probe" });
    // У sandbox-документа непрозрачный origin.
    expect(targetOrigin).toBe("*");
  });

  it("передаёт брокеру ID из привязки порта, а не из сообщения", async () => {
    const call = vi.fn<PluginCall>(() => Promise.resolve('{"pong":true}'));
    const { port } = mount("probe", call);

    const reply = await request(port, {
      requestId: 7,
      pluginId: "sample-audit",
      message: { method: "host.ping", pluginId: "sample-audit" },
    });

    expect(call).toHaveBeenCalledTimes(1);
    const [pluginId, body] = call.mock.calls[0] ?? [];
    expect(pluginId).toBe("probe");
    // Тело уходит в Rust как есть: брокер сам отклонит pluginId.
    expect(JSON.parse(body ?? "null")).toEqual({ method: "host.ping", pluginId: "sample-audit" });
    expect(reply).toEqual({ requestId: 7, ok: true, result: { pong: true } });
  });

  it("возвращает плагину код отказа брокера", async () => {
    // Так tauri-specta отдаёт Err(BrokerError) из команды: объект, а не Error.
    const brokerError = { code: "PLUGIN_ID_SPOOFED", message: "запрещено" };
    const call = vi.fn<PluginCall>(() => Promise.reject(brokerError as unknown as Error));
    const { port } = mount("probe", call);
    const reply = await request(port, { requestId: 1, message: { method: "x" } });
    expect(reply).toEqual({
      requestId: 1,
      ok: false,
      error: { code: "PLUGIN_ID_SPOOFED", message: "запрещено" },
    });
  });

  it.each([null, "text", [], { message: {} }, { requestId: "1", message: {} }, { requestId: 1 }])(
    "отклоняет конверт %j без вызова брокера",
    async (data) => {
      const call = vi.fn<PluginCall>();
      const { port } = mount("probe", call);
      const reply = await request(port, data);
      expect(reply.ok).toBe(false);
      expect(reply.error?.code).toBe("PLUGIN_MESSAGE_INVALID");
      expect(call).not.toHaveBeenCalled();
    },
  );

  it("ограничивает число одновременных запросов", async () => {
    const call = vi.fn<PluginCall>(() => new Promise<string>(() => undefined));
    const { port } = mount("probe", call);
    const replies: Reply[] = [];
    const limited = new Promise<void>((resolve) => {
      port.onmessage = (event: MessageEvent<Reply>) => {
        replies.push(event.data);
        resolve();
      };
    });
    for (let i = 0; i <= MAX_IN_FLIGHT; i += 1) {
      port.postMessage({ requestId: i, message: { method: "host.ping" } });
    }
    await limited;
    expect(call).toHaveBeenCalledTimes(MAX_IN_FLIGHT);
    expect(replies).toEqual([
      {
        requestId: MAX_IN_FLIGHT,
        ok: false,
        error: expect.objectContaining({ code: "RATE_LIMITED" }) as unknown,
      },
    ]);
  });

  it("закрывает канал при повторной загрузке и не выдаёт новый порт", () => {
    const onClosed = vi.fn();
    const { plugin, postMessage } = mount("probe", vi.fn(), onClosed);
    plugin.iframe.dispatchEvent(new Event("load"));
    expect(onClosed).toHaveBeenCalledWith("reloaded");
    expect(postMessage).toHaveBeenCalledTimes(1);
  });

  it("не слушает window.message", () => {
    const add = vi.spyOn(window, "addEventListener");
    mount("probe", vi.fn());
    expect(add.mock.calls.some(([type]) => type === "message")).toBe(false);
    add.mockRestore();
  });
});
