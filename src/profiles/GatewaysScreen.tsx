import { useEffect, useId, useMemo, useRef, useState } from "react";

import { commands, type ProfileDraft_Deserialize } from "../bindings";
import {
  AUTH_METHOD_LABELS,
  EMPTY_FILTER,
  SESSION_STATES,
  SESSION_STATE_LABELS,
  errorMessage,
  filterProfiles,
  isFilterActive,
  profileTags,
  sortProfiles,
  type Profile,
  type ProfileFilter,
  type SessionState,
} from "./model";
import { ProfileForm } from "./ProfileForm";

type Load = { kind: "loading" } | { kind: "ready" } | { kind: "error"; message: string };

type Editing = { mode: "create" } | { mode: "edit"; profile: Profile } | null;

/** Пока нет сессий (группа задач 5), все профили не подключены. */
const allDisconnected = (): SessionState => "disconnected";

export type GatewaysScreenProps = {
  /** Состояние сессии профиля. */
  statusOf?: (profileId: string) => SessionState;
};

/** Экран «Шлюзы»: список профилей, поиск, фильтры и форма (spec `gateway-profiles`). */
export function GatewaysScreen({ statusOf = allDisconnected }: GatewaysScreenProps) {
  const id = useId();
  const [load, setLoad] = useState<Load>({ kind: "loading" });
  const [attempt, setAttempt] = useState(0);
  const [profiles, setProfiles] = useState<Profile[]>([]);
  const [activeId, setActiveId] = useState<string | null>(null);
  const [filter, setFilter] = useState<ProfileFilter>(EMPTY_FILTER);
  const [editing, setEditing] = useState<Editing>(null);
  const [deleting, setDeleting] = useState<Profile | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);
  const [notice, setNotice] = useState("");

  useEffect(() => {
    let cancelled = false;
    Promise.all([commands.profilesList(), commands.profileActive()]).then(
      ([list, active]) => {
        if (cancelled) return;
        setProfiles(sortProfiles(list));
        setActiveId(active);
        setLoad({ kind: "ready" });
      },
      (error: unknown) => {
        if (!cancelled) setLoad({ kind: "error", message: errorMessage(error) });
      },
    );
    return () => {
      cancelled = true;
    };
  }, [attempt]);

  const tags = useMemo(() => profileTags(profiles), [profiles]);
  const visible = useMemo(
    () => filterProfiles(profiles, filter, statusOf),
    [profiles, filter, statusOf],
  );

  function retry() {
    setLoad({ kind: "loading" });
    setAttempt((n) => n + 1);
  }

  async function save(draft: ProfileDraft_Deserialize) {
    if (editing?.mode === "edit") {
      // Подтверждение смены URL/метода входа при активной сессии — задача 4.4.
      const { profile } = await commands.profileUpdate(editing.profile.id, draft);
      setProfiles((prev) => sortProfiles(prev.map((p) => (p.id === profile.id ? profile : p))));
      setNotice(`Шлюз «${profile.name}» сохранён`);
    } else {
      const profile = await commands.profileCreate(draft);
      setProfiles((prev) => sortProfiles([...prev, profile]));
      setNotice(`Шлюз «${profile.name}» добавлен`);
    }
    setActionError(null);
    setEditing(null);
  }

  async function remove(profile: Profile) {
    try {
      await commands.profileDelete(profile.id);
      setProfiles((prev) => prev.filter((p) => p.id !== profile.id));
      setActiveId((current) => (current === profile.id ? null : current));
      setActionError(null);
      setNotice(`Шлюз «${profile.name}» удалён`);
    } catch (error) {
      setActionError(`Не удалось удалить шлюз «${profile.name}»: ${errorMessage(error)}`);
    } finally {
      setDeleting(null);
    }
  }

  async function makeActive(profile: Profile) {
    try {
      await commands.profileSetActive(profile.id);
      setActiveId(profile.id);
      setActionError(null);
      setNotice(`Активный шлюз: «${profile.name}»`);
    } catch (error) {
      setActionError(`Не удалось выбрать шлюз «${profile.name}»: ${errorMessage(error)}`);
    }
  }

  const titleId = `${id}-title`;
  const searchId = `${id}-search`;
  const tagId = `${id}-tag`;
  const statusId = `${id}-status`;

  return (
    <section className="gateways" aria-labelledby={titleId}>
      <header className="gateways__header">
        <h2 id={titleId}>Шлюзы</h2>
        <button
          type="button"
          disabled={load.kind !== "ready" || editing !== null}
          onClick={() => setEditing({ mode: "create" })}
        >
          Добавить шлюз
        </button>
      </header>

      <p className="gateways__notice" aria-live="polite">
        {notice}
      </p>
      {actionError && <p role="alert">{actionError}</p>}

      {editing && (
        <ProfileForm
          key={editing.mode === "edit" ? editing.profile.id : "new"}
          profile={editing.mode === "edit" ? editing.profile : undefined}
          onSave={save}
          onCancel={() => setEditing(null)}
        />
      )}

      {load.kind === "loading" && <p role="status">Загрузка шлюзов…</p>}
      {load.kind === "error" && (
        <div role="alert">
          <p>Не удалось загрузить шлюзы: {load.message}</p>
          <button type="button" onClick={retry}>
            Повторить
          </button>
        </div>
      )}

      {load.kind === "ready" && profiles.length === 0 && (
        <p>Шлюзов пока нет. Добавьте первый шлюз.</p>
      )}

      {load.kind === "ready" && profiles.length > 0 && (
        <>
          <div className="gateways__filters" role="search" aria-label="Фильтры шлюзов">
            <div className="field">
              <label htmlFor={searchId}>Поиск</label>
              <input
                id={searchId}
                type="search"
                placeholder="Имя или URL"
                value={filter.query}
                onChange={(e) => setFilter((f) => ({ ...f, query: e.target.value }))}
              />
            </div>
            <div className="field">
              <label htmlFor={tagId}>Тег</label>
              <select
                id={tagId}
                value={filter.tag ?? ""}
                onChange={(e) => setFilter((f) => ({ ...f, tag: e.target.value || null }))}
              >
                <option value="">Все теги</option>
                {tags.map((tag) => (
                  <option key={tag} value={tag}>
                    {tag}
                  </option>
                ))}
              </select>
            </div>
            <div className="field">
              <label htmlFor={statusId}>Статус</label>
              <select
                id={statusId}
                value={filter.status ?? ""}
                onChange={(e) =>
                  setFilter((f) => ({
                    ...f,
                    status: (e.target.value || null) as SessionState | null,
                  }))
                }
              >
                <option value="">Все статусы</option>
                {SESSION_STATES.map((state) => (
                  <option key={state} value={state}>
                    {SESSION_STATE_LABELS[state]}
                  </option>
                ))}
              </select>
            </div>
            {isFilterActive(filter) && (
              <button type="button" onClick={() => setFilter(EMPTY_FILTER)}>
                Сбросить фильтры
              </button>
            )}
          </div>

          <p className="gateways__count" aria-live="polite">
            Показано {visible.length} из {profiles.length}
          </p>

          {visible.length === 0 ? (
            <p>Нет шлюзов, подходящих под фильтры.</p>
          ) : (
            <table className="gateways__table">
              <caption className="visually-hidden">Профили шлюзов</caption>
              <thead>
                <tr>
                  <th scope="col">Имя</th>
                  <th scope="col">URL</th>
                  <th scope="col">Вход</th>
                  <th scope="col">Теги</th>
                  <th scope="col">Статус</th>
                  <th scope="col">
                    <span className="visually-hidden">Действия</span>
                  </th>
                </tr>
              </thead>
              <tbody>
                {visible.map((profile) => {
                  const state = statusOf(profile.id);
                  return (
                    <tr key={profile.id}>
                      <th scope="row">{profile.name}</th>
                      <td className="gateways__url">{profile.url}</td>
                      <td>{AUTH_METHOD_LABELS[profile.authMethod]}</td>
                      <td>
                        {profile.tags.length > 0 && (
                          <ul className="tags">
                            {profile.tags.map((tag) => (
                              <li key={tag}>{tag}</li>
                            ))}
                          </ul>
                        )}
                      </td>
                      <td>
                        <span className={`status status--${state}`}>
                          {SESSION_STATE_LABELS[state]}
                        </span>
                      </td>
                      <td className="gateways__actions">
                        {profile.id === activeId ? (
                          <span className="badge">Активный</span>
                        ) : (
                          <button
                            type="button"
                            aria-label={`Сделать активным ${profile.name}`}
                            onClick={() => void makeActive(profile)}
                          >
                            Сделать активным
                          </button>
                        )}
                        <button
                          type="button"
                          aria-label={`Изменить ${profile.name}`}
                          disabled={editing !== null}
                          onClick={() => setEditing({ mode: "edit", profile })}
                        >
                          Изменить
                        </button>
                        <button
                          type="button"
                          aria-label={`Удалить ${profile.name}`}
                          onClick={() => setDeleting(profile)}
                        >
                          Удалить
                        </button>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          )}
        </>
      )}

      {deleting && (
        <ConfirmDelete
          profile={deleting}
          onConfirm={() => remove(deleting)}
          onCancel={() => setDeleting(null)}
        />
      )}
    </section>
  );
}

type ConfirmDeleteProps = {
  profile: Profile;
  onConfirm: () => Promise<void>;
  onCancel: () => void;
};

/** Явное подтверждение удаления (spec `gateway-profiles`, «Удаление профиля»). */
function ConfirmDelete({ profile, onConfirm, onCancel }: ConfirmDeleteProps) {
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
        <h3 id={`${id}-title`}>Удалить шлюз «{profile.name}»?</h3>
        <p id={`${id}-desc`}>
          Профиль и сохранённые для него учётные данные будут удалены из хранилища ОС. Действие
          нельзя отменить.
        </p>
        <div className="dialog__actions">
          <button ref={cancelRef} type="button" disabled={busy} onClick={onCancel}>
            Отмена
          </button>
          <button
            type="button"
            className="danger"
            disabled={busy}
            onClick={() => {
              setBusy(true);
              void onConfirm();
            }}
          >
            Удалить
          </button>
        </div>
      </div>
    </div>
  );
}
