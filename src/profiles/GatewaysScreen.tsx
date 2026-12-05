import { useEffect, useId, useMemo, useState } from "react";

import { commands, type ProfileDraft_Deserialize } from "../bindings";
import {
  AUTH_METHOD_LABELS,
  EMPTY_FILTER,
  changesConnection,
  hasActiveSession,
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
import { ConfirmDialog } from "./ConfirmDialog";
import { ImportDialog } from "./ImportDialog";
import { ProfileForm } from "./ProfileForm";

type Load = { kind: "loading" } | { kind: "ready" } | { kind: "error"; message: string };

type Editing = { mode: "create" } | { mode: "edit"; profile: Profile } | null;

/** Пока нет сессий (группа задач 5), все профили не подключены. */
const allDisconnected = (): SessionState => "disconnected";
const noSession = async (): Promise<void> => {};

/** Ожидание решения оператора о смене URL или метода входа. */
type ConnectionConfirm = { profile: Profile; resolve: (confirmed: boolean) => void };

export type GatewaysScreenProps = {
  /** Состояние сессии профиля. */
  statusOf?: (profileId: string) => SessionState;
  /** Отключает сессию профиля (действие «Отключить», spec `gateway-session`). */
  onDisconnect?: (profileId: string) => Promise<void>;
};

/** Экран «Шлюзы»: список профилей, поиск, фильтры и форма (spec `gateway-profiles`). */
export function GatewaysScreen({
  statusOf = allDisconnected,
  onDisconnect = noSession,
}: GatewaysScreenProps) {
  const id = useId();
  const [load, setLoad] = useState<Load>({ kind: "loading" });
  const [attempt, setAttempt] = useState(0);
  const [profiles, setProfiles] = useState<Profile[]>([]);
  const [activeId, setActiveId] = useState<string | null>(null);
  const [filter, setFilter] = useState<ProfileFilter>(EMPTY_FILTER);
  const [editing, setEditing] = useState<Editing>(null);
  const [deleting, setDeleting] = useState<Profile | null>(null);
  const [importing, setImporting] = useState(false);
  const [connectionConfirm, setConnectionConfirm] = useState<ConnectionConfirm | null>(null);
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

  /** Спрашивает оператора, отключить ли сессию ради смены URL или метода входа. */
  function confirmConnectionChange(profile: Profile): Promise<boolean> {
    return new Promise((resolve) => {
      setConnectionConfirm({
        profile,
        resolve: (confirmed) => {
          setConnectionConfirm(null);
          resolve(confirmed);
        },
      });
    });
  }

  async function save(draft: ProfileDraft_Deserialize): Promise<boolean> {
    if (editing?.mode === "edit") {
      const before = editing.profile;
      const hadSession = hasActiveSession(statusOf(before.id));
      // spec `gateway-profiles`: смена URL или метода входа при активной сессии
      // требует подтверждения; при отказе профиль и сессия не меняются.
      if (hadSession && changesConnection(before, draft)) {
        if (!(await confirmConnectionChange(before))) return false;
      }
      const { profile, connectionChanged } = await commands.profileUpdate(before.id, draft);
      setProfiles((prev) => sortProfiles(prev.map((p) => (p.id === profile.id ? profile : p))));
      if (hadSession && connectionChanged) {
        try {
          await onDisconnect(profile.id);
          setNotice(`Шлюз «${profile.name}» сохранён, сессия отключена`);
        } catch (error) {
          setActionError(
            `Шлюз «${profile.name}» сохранён, но сессию не удалось отключить: ${errorMessage(error)}`,
          );
          setEditing(null);
          return true;
        }
      } else {
        setNotice(`Шлюз «${profile.name}» сохранён`);
      }
    } else {
      const profile = await commands.profileCreate(draft);
      setProfiles((prev) => sortProfiles([...prev, profile]));
      setNotice(`Шлюз «${profile.name}» добавлен`);
    }
    setActionError(null);
    setEditing(null);
    return true;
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

  function imported(created: Profile[]) {
    setImporting(false);
    setProfiles((prev) => sortProfiles([...prev, ...created]));
    setActionError(null);
    setNotice(
      created.length === 1
        ? `Импортирован шлюз «${created[0]?.name ?? ""}», требуется вход`
        : `Импортировано шлюзов: ${created.length}, требуется вход`,
    );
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
        <button
          type="button"
          disabled={load.kind !== "ready" || editing !== null}
          onClick={() => setImporting(true)}
        >
          Импорт из Hermes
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
                      <th scope="row">
                        {profile.name}
                        {profile.loginRequired && (
                          <span className="badge badge--warning">Требуется вход</span>
                        )}
                      </th>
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

      {importing && <ImportDialog onImported={imported} onCancel={() => setImporting(false)} />}

      {deleting && (
        <ConfirmDialog
          title={`Удалить шлюз «${deleting.name}»?`}
          confirmLabel="Удалить"
          danger
          onConfirm={() => remove(deleting)}
          onCancel={() => setDeleting(null)}
        >
          Профиль и сохранённые для него учётные данные будут удалены из хранилища ОС. Действие
          нельзя отменить.
        </ConfirmDialog>
      )}

      {connectionConfirm && (
        <ConfirmDialog
          title={`Отключить «${connectionConfirm.profile.name}» и сохранить изменения?`}
          confirmLabel="Отключить и сохранить"
          onConfirm={() => connectionConfirm.resolve(true)}
          onCancel={() => connectionConfirm.resolve(false)}
        >
          Изменились URL или метод входа. Текущая сессия с шлюзом будет отключена, профиль
          сохранится со статусом «Не подключён». Учётные данные не удаляются.
        </ConfirmDialog>
      )}
    </section>
  );
}
