// Пример плагина с разрешением gateway.read (задача 1.6). Только для разработки.
"use strict";

window.addEventListener("message", function onInit(event) {
  const data = event.data;
  if (event.source !== window.parent || !data || data.type !== "hrg:init" || !event.ports[0]) {
    return;
  }
  window.removeEventListener("message", onInit);
  const port = event.ports[0];
  const out = document.getElementById("status");
  port.onmessage = (reply) => {
    if (out) {
      out.textContent = JSON.stringify(reply.data, null, 2);
    }
    document.body.dataset.done = "1";
  };
  port.postMessage({ requestId: 1, message: { method: "gateway.status" } });
});
