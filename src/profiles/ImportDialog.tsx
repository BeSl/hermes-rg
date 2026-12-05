import { useEffect, useId, useRef, useState } from "react";

import { commands, type ImportReport_Serialize, type ImportStatus } from "../bindings";
import { AUTH_METHOD_LABELS, errorMessage, type Profile } from "./model";

/** Максимальный размер файла Hermes (как `hermes::MAX_FILE_BYTES`). */
const MAX_FILE_BYTES = 1024 * 1024;

const STATUS_LABELS: Record<ImportStatus, string> = {
  create: "Будет создан",
  conflict: "Конфликт имени",
  skip: "Пропущен",
};

type Step =
  | { kind: "choose" }
  | { kind: "reading" }
  | { kind: "report"; fileName: string; content: string; report: ImportReport_Serialize }
  | { kind: "importing"; fileName: string; content: string; report: ImportReport_Serialize };

export type ImportDialogProps = {
  /** Профили созданы; диалог закрывается вызывающим кодом. */
  onImported: (profiles: Profile[]) => void;
  onCancel: () => void;
};

/**
 * Импорт профилей Hermes Desktop (spec `gateway-profiles`, «Импорт профилей Hermes»):
 * выбор файла → dry-run отчёт → подтверждение. Файл читается в WebView только на
 * чтение, в бэкенд передаётся его текст; исходный файл не меняется.
 */
export function ImportDialog({ onImported, onCancel }: ImportDialogProps) {
  const id = useId();
  const fileRef = useRef<HTMLInputElement>(null);
  const [step, setStep] = useState<Step>({ kind: "choose" });
  const [error, setError] = useState<string | null>(null);
  const busy = step.kind === "reading" || step.kind === "importing";

  useEffect(() => {
    fileRef.current?.focus();
  }, []);

  async function choose(file: File | undefined) {
    if (!file) return;
    setError(null);
    if (file.size > MAX_FILE_BYTES) {
      setError("Файл больше 1024 КиБ: это не конфигурация подключений Hermes");
      return;
    }
    setStep({ kind: "reading" });
    try {
      const content = await file.text();
      const report = await commands.profilesImportPreview(content);
      setStep({ kind: "report", fileName: file.name, content, report });
    } catch (e) {
      setError(errorMessage(e));
      setStep({ kind: "choose" });
    }
  }

  async function confirm() {
    if (step.kind !== "report") return;
    setError(null);
    setStep({ ...step, kind: "importing" });
    try {
      const result = await commands.profilesImport(step.content);
      onImported(result.profiles);
    } catch (e) {
      setError(`Импорт не выполнен, профили не созданы: ${errorMessage(e)}`);
      setStep({ ...step, kind: "report" });
    }
  }

  const report = step.kind === "report" || step.kind === "importing" ? step.report : null;
  const toCreate = report ? report.create + report.conflict : 0;

  return (
    <div className="dialog-backdrop">
      <div
        className="dialog dialog--wide"
        role="dialog"
        aria-modal="true"
        aria-labelledby={`${id}-title`}
        onKeyDown={(e) => {
          if (e.key === "Escape" && !busy) onCancel();
        }}
      >
        <h3 id={`${id}-title`}>Импорт из Hermes Desktop</h3>
        <p>
          Выберите файл подключений Hermes: <code>connections.json</code>,{" "}
          <code>gateway-connections.json</code> или <code>connection.json</code>. Файл только
          читается. Учётные данные не переносятся: после импорта для каждого шлюза нужно будет войти
          заново.
        </p>

        <div className="field">
          <label htmlFor={`${id}-file`}>Файл конфигурации Hermes</label>
          <input
            ref={fileRef}
            id={`${id}-file`}
            type="file"
            accept=".json,application/json"
            disabled={busy}
            onChange={(e) => {
              void choose(e.target.files?.[0]);
              e.target.value = "";
            }}
          />
        </div>

        {step.kind === "reading" && <p role="status">Чтение файла…</p>}
        {error && <p role="alert">{error}</p>}

        {report && (step.kind === "report" || step.kind === "importing") && (
          <>
            <p role="status" aria-live="polite">
              Файл «{step.fileName}»: новых — {report.create}, конфликтов — {report.conflict},
              пропущено — {report.skip}.
            </p>
            {report.items.length > 0 && (
              <table className="import__table">
                <caption className="visually-hidden">Отчёт об импорте</caption>
                <thead>
                  <tr>
                    <th scope="col">В Hermes</th>
                    <th scope="col">URL</th>
                    <th scope="col">Вход</th>
                    <th scope="col">Итог</th>
                  </tr>
                </thead>
                <tbody>
                  {report.items.map((item, index) => (
                    <tr key={index} className={`import__row import__row--${item.status}`}>
                      <th scope="row">{item.sourceName}</th>
                      <td className="gateways__url">{item.url ?? "—"}</td>
                      <td>{item.authMethod ? AUTH_METHOD_LABELS[item.authMethod] : "—"}</td>
                      <td>
                        <span className="badge">{STATUS_LABELS[item.status]}</span>
                        {item.status === "conflict" && item.targetName && (
                          <> → «{item.targetName}»</>
                        )}
                        {item.reason && <div className="field__hint">{item.reason}</div>}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </>
        )}

        <div className="dialog__actions">
          <button type="button" disabled={busy} onClick={onCancel}>
            Отмена
          </button>
          {report && (
            <button type="button" disabled={busy || toCreate === 0} onClick={() => void confirm()}>
              {step.kind === "importing"
                ? "Импорт…"
                : toCreate === 0
                  ? "Нечего импортировать"
                  : `Импортировать (${toCreate})`}
            </button>
          )}
        </div>
      </div>
    </div>
  );
}
