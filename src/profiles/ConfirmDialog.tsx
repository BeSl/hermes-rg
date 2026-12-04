import { useEffect, useId, useRef, useState, type ReactNode } from "react";

export type ConfirmDialogProps = {
  title: string;
  /** Пояснение последствий. */
  children: ReactNode;
  confirmLabel: string;
  /** Необратимое действие. */
  danger?: boolean;
  onConfirm: () => unknown;
  onCancel: () => void;
};

/**
 * Явное подтверждение действия. Фокус по умолчанию — на «Отмена», Escape отменяет.
 * Модальные окна Liquid Glass — задача 9.2.
 */
export function ConfirmDialog({
  title,
  children,
  confirmLabel,
  danger = false,
  onConfirm,
  onCancel,
}: ConfirmDialogProps) {
  const id = useId();
  const cancelRef = useRef<HTMLButtonElement>(null);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    cancelRef.current?.focus();
  }, []);

  return (
    <div className="dialog-backdrop">
      <div
        className="dialog"
        role="alertdialog"
        aria-modal="true"
        aria-labelledby={`${id}-title`}
        aria-describedby={`${id}-desc`}
        onKeyDown={(e) => {
          if (e.key === "Escape" && !busy) onCancel();
        }}
      >
        <h3 id={`${id}-title`}>{title}</h3>
        <p id={`${id}-desc`}>{children}</p>
        <div className="dialog__actions">
          <button ref={cancelRef} type="button" disabled={busy} onClick={onCancel}>
            Отмена
          </button>
          <button
            type="button"
            className={danger ? "danger" : undefined}
            disabled={busy}
            onClick={() => {
              setBusy(true);
              void onConfirm();
            }}
          >
            {confirmLabel}
          </button>
        </div>
      </div>
    </div>
  );
}
