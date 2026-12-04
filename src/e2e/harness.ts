// Стенд e2e-проверки изоляции (задача 1.6, ADR 0001): тот же хост, что в приложении.
import { mountPlugin } from "../plugins/host";

const container = document.getElementById("plugins");
if (container) {
  for (const id of ["probe", "sample-audit"]) {
    mountPlugin(container, id);
  }
}
