import { useEffect, useRef } from "react";
import { mountPlugin } from "./host";

/** Плагины прототипа (см. `Registry::prototype`). */
const LAB_PLUGINS = ["probe", "sample-audit"] as const;

/**
 * Стенд прототипа изоляции (задача 1.6, ADR 0001). Показывается только в dev-сборке:
 * монтирует зонд и пример плагина, отчёт зонда читает e2e-проверка через CDP.
 */
export function PluginLab() {
  const ref = useRef<HTMLDivElement>(null);

  useEffect(() => {
    const container = ref.current;
    if (!container) return;
    const mounted = LAB_PLUGINS.map((id) => mountPlugin(container, id));
    return () => {
      for (const m of mounted) m.dispose();
    };
  }, []);

  return (
    <section aria-label="Прототип изоляции плагинов" className="plugin-lab">
      <h2>Прототип изоляции плагинов</h2>
      <div ref={ref} className="plugin-lab__frames" />
    </section>
  );
}
