import type {
  AuthMethod,
  ProfileDraft_Deserialize,
  ProfileError,
  Profile_Serialize,
} from "../bindings";

/** Профиль шлюза в том виде, в каком его возвращают команды. */
export type Profile = Profile_Serialize;

/** Состояние сессии (spec `gateway-session`, «Машина состояний сессии»). */
export type SessionState =
  | "disconnected"
  | "connecting"
  | "authenticating"
  | "connected"
  | "degraded"
  | "reconnecting"
  | "auth_required"
  | "incompatible"
  | "failed";

export const SESSION_STATES: readonly SessionState[] = [
  "disconnected",
  "connecting",
  "authenticating",
  "connected",
  "degraded",
  "reconnecting",
  "auth_required",
  "incompatible",
  "failed",
];

export const SESSION_STATE_LABELS: Record<SessionState, string> = {
  disconnected: "Не подключён",
  connecting: "Подключение",
  authenticating: "Вход",
  connected: "Подключён",
  degraded: "Ухудшенная связь",
  reconnecting: "Переподключение",
  auth_required: "Требуется вход",
  incompatible: "Несовместимая версия",
  failed: "Ошибка",
};

/**
 * У профиля есть сессия со шлюзом (открыта или открывается). Смена URL или
 * метода входа такую сессию отключает (spec `gateway-profiles`, «Редактирование»).
 */
export function hasActiveSession(state: SessionState): boolean {
  return state !== "disconnected" && state !== "failed" && state !== "incompatible";
}

/** Черновик меняет URL или метод входа профиля. */
export function changesConnection(profile: Profile, draft: ProfileDraft_Deserialize): boolean {
  return draft.url.trim() !== profile.url || draft.authMethod !== profile.authMethod;
}

export const AUTH_METHODS: readonly AuthMethod[] = ["token", "oidc", "mtls"];

export const AUTH_METHOD_LABELS: Record<AuthMethod, string> = {
  token: "Токен",
  oidc: "Корпоративный SSO (OIDC)",
  mtls: "Сертификат (mTLS)",
};

/** Фильтры списка профилей (spec `gateway-profiles`, «Поиск и фильтрация»). */
export type ProfileFilter = {
  /** Подстрока имени или URL. */
  query: string;
  /** Тег; `null` — все. */
  tag: string | null;
  /** Состояние сессии; `null` — все. */
  status: SessionState | null;
};

export const EMPTY_FILTER: ProfileFilter = { query: "", tag: null, status: null };

export function isFilterActive(filter: ProfileFilter): boolean {
  return filter.query.trim() !== "" || filter.tag !== null || filter.status !== null;
}

function compareNames(a: string, b: string): number {
  return a.localeCompare(b, undefined, { sensitivity: "base" });
}

/** Профили по имени без учёта регистра. */
export function sortProfiles(profiles: readonly Profile[]): Profile[] {
  return [...profiles].sort((a, b) => compareNames(a.name, b.name) || a.id.localeCompare(b.id));
}

/** Все теги профилей без повторов, по алфавиту. */
export function profileTags(profiles: readonly Profile[]): string[] {
  return [...new Set(profiles.flatMap((p) => p.tags))].sort(compareNames);
}

/** Профили, которые подходят под все заданные фильтры. */
export function filterProfiles(
  profiles: readonly Profile[],
  filter: ProfileFilter,
  statusOf: (profileId: string) => SessionState,
): Profile[] {
  const query = filter.query.trim().toLocaleLowerCase();
  return profiles.filter(
    (p) =>
      (query === "" ||
        p.name.toLocaleLowerCase().includes(query) ||
        p.url.toLocaleLowerCase().includes(query)) &&
      (filter.tag === null || p.tags.includes(filter.tag)) &&
      (filter.status === null || statusOf(p.id) === filter.status),
  );
}

/** Отказ команды профилей (`ProfileError` из Rust). */
export function isProfileError(error: unknown): error is ProfileError {
  return (
    typeof error === "object" &&
    error !== null &&
    "code" in error &&
    typeof error.code === "string" &&
    "message" in error &&
    typeof error.message === "string" &&
    "fields" in error &&
    Array.isArray(error.fields)
  );
}

/** Текст ошибки для оператора. */
export function errorMessage(error: unknown): string {
  if (
    typeof error === "object" &&
    error !== null &&
    "message" in error &&
    typeof error.message === "string"
  ) {
    return error.message;
  }
  return String(error);
}
