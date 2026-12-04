import { useEffect, useId, useRef, useState, type FormEvent } from "react";

import type { AuthMethod, FieldError, ProfileDraft_Deserialize, ProfileField } from "../bindings";
import {
  AUTH_METHODS,
  AUTH_METHOD_LABELS,
  errorMessage,
  isProfileError,
  type Profile,
} from "./model";

type Values = {
  name: string;
  url: string;
  authMethod: AuthMethod;
  tags: string;
  note: string;
  connectOnLaunch: boolean;
};

function initialValues(profile: Profile | undefined): Values {
  return {
    name: profile?.name ?? "",
    url: profile?.url ?? "",
    authMethod: profile?.authMethod ?? "token",
    tags: profile?.tags.join(", ") ?? "",
    note: profile?.note ?? "",
    connectOnLaunch: profile?.connectOnLaunch ?? false,
  };
}

/** Поля формы → черновик профиля. Проверку полей выполняет Rust. */
export function toDraft(values: Values): ProfileDraft_Deserialize {
  return {
    name: values.name,
    url: values.url,
    authMethod: values.authMethod,
    tags: values.tags
      .split(",")
      .map((tag) => tag.trim())
      .filter((tag) => tag !== ""),
    note: values.note.trim() === "" ? null : values.note,
    connectOnLaunch: values.connectOnLaunch,
  };
}

export type ProfileFormProps = {
  /** Изменяемый профиль; без него форма создаёт новый. */
  profile?: Profile | undefined;
  /**
   * Сохраняет черновик. `false` — оператор отказался от сохранения, форма
   * остаётся открытой; отказ с `ProfileError` показывается в форме.
   */
  onSave: (draft: ProfileDraft_Deserialize) => Promise<boolean>;
  onCancel: () => void;
};

/** Форма профиля шлюза с ошибками полей (spec `gateway-profiles`). */
export function ProfileForm({ profile, onSave, onCancel }: ProfileFormProps) {
  const id = useId();
  const formRef = useRef<HTMLFormElement>(null);
  const [values, setValues] = useState(() => initialValues(profile));
  const [fieldErrors, setFieldErrors] = useState<FieldError[]>([]);
  const [formError, setFormError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);

  // Фокус на первое поле с ошибкой.
  useEffect(() => {
    if (fieldErrors.length > 0) {
      formRef.current?.querySelector<HTMLElement>("[aria-invalid='true']")?.focus();
    }
  }, [fieldErrors]);

  const titleId = `${id}-title`;
  const controlId = (field: ProfileField) => `${id}-${field}`;
  const errorId = (field: ProfileField) => `${id}-${field}-error`;
  const hintId = (field: ProfileField) => `${id}-${field}-hint`;
  const errorFor = (field: ProfileField) =>
    fieldErrors
      .filter((e) => e.field === field)
      .map((e) => e.message)
      .join(" ");

  function control(field: ProfileField, hint = false) {
    const error = errorFor(field);
    const describedBy = [hint ? hintId(field) : "", error ? errorId(field) : ""]
      .filter(Boolean)
      .join(" ");
    return {
      id: controlId(field),
      name: field,
      "aria-invalid": error ? true : undefined,
      "aria-describedby": describedBy || undefined,
    };
  }

  function errorText(field: ProfileField) {
    const error = errorFor(field);
    return error ? (
      <p id={errorId(field)} className="field__error">
        {error}
      </p>
    ) : null;
  }

  function change<K extends keyof Values>(field: K & ProfileField, value: Values[K]) {
    setValues((prev) => ({ ...prev, [field]: value }));
    setFieldErrors((prev) => prev.filter((e) => e.field !== field));
  }

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setSaving(true);
    setFormError(null);
    try {
      if (!(await onSave(toDraft(values)))) setSaving(false);
    } catch (error) {
      if (isProfileError(error) && error.fields.length > 0) {
        setFieldErrors(error.fields);
      } else {
        setFieldErrors([]);
        setFormError(errorMessage(error));
      }
      setSaving(false);
    }
  }

  return (
    <form
      ref={formRef}
      className="profile-form"
      aria-labelledby={titleId}
      noValidate
      onSubmit={(event) => void submit(event)}
    >
      <h3 id={titleId}>{profile ? `Изменение шлюза «${profile.name}»` : "Новый шлюз"}</h3>
      {formError && <p role="alert">{formError}</p>}

      <div className="field">
        <label htmlFor={controlId("name")}>Имя</label>
        <input
          {...control("name")}
          type="text"
          autoComplete="off"
          required
          value={values.name}
          onChange={(e) => change("name", e.target.value)}
        />
        {errorText("name")}
      </div>

      <div className="field">
        <label htmlFor={controlId("url")}>URL</label>
        <input
          {...control("url", true)}
          type="url"
          inputMode="url"
          autoComplete="off"
          spellCheck={false}
          required
          placeholder="https://gw.example.com"
          value={values.url}
          onChange={(e) => change("url", e.target.value)}
        />
        <p id={hintId("url")} className="field__hint">
          Только https:// или wss://
        </p>
        {errorText("url")}
      </div>

      <div className="field">
        <label htmlFor={controlId("authMethod")}>Метод входа</label>
        <select
          {...control("authMethod")}
          value={values.authMethod}
          onChange={(e) => change("authMethod", e.target.value as AuthMethod)}
        >
          {AUTH_METHODS.map((method) => (
            <option key={method} value={method}>
              {AUTH_METHOD_LABELS[method]}
            </option>
          ))}
        </select>
        {errorText("authMethod")}
      </div>

      <div className="field">
        <label htmlFor={controlId("tags")}>Теги</label>
        <input
          {...control("tags", true)}
          type="text"
          autoComplete="off"
          value={values.tags}
          onChange={(e) => change("tags", e.target.value)}
        />
        <p id={hintId("tags")} className="field__hint">
          Через запятую, например: prod, eu
        </p>
        {errorText("tags")}
      </div>

      <div className="field">
        <label htmlFor={controlId("note")}>Заметка</label>
        <textarea
          {...control("note")}
          rows={3}
          value={values.note}
          onChange={(e) => change("note", e.target.value)}
        />
        {errorText("note")}
      </div>

      <div className="field field--checkbox">
        <input
          id={`${id}-connectOnLaunch`}
          name="connectOnLaunch"
          type="checkbox"
          checked={values.connectOnLaunch}
          aria-describedby={`${id}-connectOnLaunch-hint`}
          onChange={(e) => {
            const checked = e.target.checked;
            setValues((prev) => ({ ...prev, connectOnLaunch: checked }));
          }}
        />
        <label htmlFor={`${id}-connectOnLaunch`}>Подключаться при запуске</label>
        <p id={`${id}-connectOnLaunch-hint`} className="field__hint">
          Сессия откроется сама при старте приложения
        </p>
      </div>

      <div className="profile-form__actions">
        <button type="submit" disabled={saving}>
          {saving ? "Сохранение…" : "Сохранить"}
        </button>
        <button type="button" onClick={onCancel} disabled={saving}>
          Отмена
        </button>
      </div>
    </form>
  );
}
