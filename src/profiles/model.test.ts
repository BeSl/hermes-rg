import { describe, expect, it } from "vitest";

import { toDraft } from "./ProfileForm";
import {
  EMPTY_FILTER,
  SESSION_STATES,
  changesConnection,
  hasActiveSession,
  filterProfiles,
  isFilterActive,
  isProfileError,
  profileTags,
  sortProfiles,
  type Profile,
} from "./model";

function profile(id: string, name: string, url: string, tags: string[]): Profile {
  return {
    id,
    name,
    url,
    authMethod: "token",
    tags,
    note: null,
    connectOnLaunch: false,
    loginRequired: false,
    createdAt: "2026-12-01T10:00:00Z",
    updatedAt: "2026-12-01T10:00:00Z",
  };
}

const list = [
  profile("b", "stage", "wss://stage.example.com", ["stage"]),
  profile("a", "Prod EU", "https://gw-eu.example.com", ["prod", "eu"]),
];

describe("profiles model", () => {
  it("сортирует по имени без учёта регистра", () => {
    expect(sortProfiles(list).map((p) => p.name)).toEqual(["Prod EU", "stage"]);
  });

  it("собирает теги без повторов", () => {
    expect(profileTags([...list, list[1] as Profile])).toEqual(["eu", "prod", "stage"]);
  });

  it("без фильтров возвращает все профили", () => {
    expect(filterProfiles(list, EMPTY_FILTER, () => "disconnected")).toHaveLength(2);
    expect(isFilterActive(EMPTY_FILTER)).toBe(false);
    expect(isFilterActive({ ...EMPTY_FILTER, query: "  " })).toBe(false);
    expect(isFilterActive({ ...EMPTY_FILTER, tag: "prod" })).toBe(true);
  });

  it("тег сравнивается точно", () => {
    const filtered = filterProfiles(list, { ...EMPTY_FILTER, tag: "pro" }, () => "disconnected");
    expect(filtered).toEqual([]);
  });

  it("распознаёт ProfileError", () => {
    expect(isProfileError({ code: "NOT_FOUND", message: "нет", fields: [] })).toBe(true);
    expect(isProfileError({ code: "NOT_FOUND", message: "нет" })).toBe(false);
    expect(isProfileError("ошибка")).toBe(false);
  });

  it("форма превращает теги и пустую заметку в черновик", () => {
    const values = { name: "A", url: "https://a", authMethod: "mtls" as const, tags: "x, ,y" };
    expect(toDraft({ ...values, note: "  ", connectOnLaunch: false })).toEqual({
      name: "A",
      url: "https://a",
      authMethod: "mtls",
      tags: ["x", "y"],
      note: null,
      connectOnLaunch: false,
    });
    expect(toDraft({ ...values, note: "", connectOnLaunch: true }).connectOnLaunch).toBe(true);
  });
});

describe("смена подключения", () => {
  const base = list[1] as Profile;
  const draft = { name: base.name, url: base.url, authMethod: base.authMethod, tags: base.tags };

  it("определяет смену URL или метода входа", () => {
    expect(changesConnection(base, draft)).toBe(false);
    expect(changesConnection(base, { ...draft, url: ` ${base.url} ` })).toBe(false);
    expect(changesConnection(base, { ...draft, url: "https://other.example.com" })).toBe(true);
    expect(changesConnection(base, { ...draft, authMethod: "oidc" })).toBe(true);
    expect(changesConnection(base, { ...draft, name: "Другое" })).toBe(false);
  });

  it("активной считается открытая или открывающаяся сессия", () => {
    for (const state of SESSION_STATES) {
      const expected = !["disconnected", "failed", "incompatible"].includes(state);
      expect(hasActiveSession(state), state).toBe(expected);
    }
  });
});
