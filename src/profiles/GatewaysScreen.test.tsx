import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

import type { ProfileError } from "../bindings";
import { GatewaysScreen } from "./GatewaysScreen";
import type { Profile, SessionState } from "./model";

// Задача 4.3: экран «Шлюзы» — список, поиск, фильтры по тегу и статусу,
// форма профиля с ошибками полей (spec `gateway-profiles`).

const mocks = vi.hoisted(() => ({
  profilesList: vi.fn(),
  profileActive: vi.fn(),
  profileCreate: vi.fn(),
  profileUpdate: vi.fn(),
  profileDelete: vi.fn(),
  profileSetActive: vi.fn(),
}));

vi.mock("../bindings", () => ({ commands: mocks }));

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

const prod = profile("p1", "Prod EU", "https://gw-eu.example.com", ["prod"]);
const stage = profile("p2", "Stage", "wss://stage.example.com", ["stage"]);
const prodUs = profile("p3", "Prod US", "https://gw-us.example.com", ["prod", "us"]);

function rows(): string[] {
  const table = screen.getByRole("table");
  return within(table)
    .getAllByRole("rowheader")
    .map((cell) => cell.textContent ?? "");
}

function change(label: RegExp | string, value: string) {
  fireEvent.change(screen.getByLabelText(label), { target: { value } });
}

beforeEach(() => {
  for (const mock of Object.values(mocks)) mock.mockReset();
  mocks.profilesList.mockResolvedValue([stage, prod, prodUs]);
  mocks.profileActive.mockResolvedValue(null);
});

describe("GatewaysScreen: список", () => {
  it("показывает профили по имени со статусом «Не подключён»", async () => {
    render(<GatewaysScreen />);
    expect(screen.getByRole("status")).toHaveTextContent("Загрузка");
    const table = await screen.findByRole("table");
    expect(rows()).toEqual(["Prod EU", "Prod US", "Stage"]);
    expect(within(table).getAllByText("Не подключён")).toHaveLength(3);
    expect(screen.getByText("Показано 3 из 3")).toBeInTheDocument();
  });

  it("пустой список предлагает добавить шлюз", async () => {
    mocks.profilesList.mockResolvedValue([]);
    render(<GatewaysScreen />);
    expect(await screen.findByText(/Шлюзов пока нет/)).toBeInTheDocument();
    expect(screen.queryByRole("search")).not.toBeInTheDocument();
  });

  it("ошибка загрузки показывается и загрузку можно повторить", async () => {
    mocks.profilesList.mockRejectedValueOnce({
      code: "STORAGE_FAILED",
      message: "база недоступна",
      fields: [],
    });
    render(<GatewaysScreen />);
    expect(await screen.findByRole("alert")).toHaveTextContent("база недоступна");
    fireEvent.click(screen.getByRole("button", { name: "Повторить" }));
    await screen.findByRole("table");
    expect(rows()).toHaveLength(3);
  });

  it("отмечает активный профиль и позволяет выбрать другой", async () => {
    mocks.profileActive.mockResolvedValue("p2");
    mocks.profileSetActive.mockResolvedValue(null);
    render(<GatewaysScreen />);
    await screen.findByRole("table");
    const stageRow = screen.getByRole("rowheader", { name: "Stage" }).closest("tr");
    expect(stageRow).not.toBeNull();
    expect(within(stageRow as HTMLElement).getByText("Активный")).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: "Сделать активным Prod EU" }));
    await waitFor(() => expect(mocks.profileSetActive).toHaveBeenCalledWith("p1"));
    expect(await screen.findByText("Активный шлюз: «Prod EU»")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Сделать активным Stage" })).toBeInTheDocument();
  });
});

describe("GatewaysScreen: поиск и фильтры", () => {
  it("ищет по подстроке имени без учёта регистра", async () => {
    render(<GatewaysScreen />);
    await screen.findByRole("table");
    change("Поиск", "prod");
    expect(rows()).toEqual(["Prod EU", "Prod US"]);
    expect(screen.getByText("Показано 2 из 3")).toBeInTheDocument();
  });

  it("ищет по подстроке URL", async () => {
    render(<GatewaysScreen />);
    await screen.findByRole("table");
    change("Поиск", "wss://stage");
    expect(rows()).toEqual(["Stage"]);
  });

  it("фильтр по тегу «prod» оставляет только профили с этим тегом", async () => {
    render(<GatewaysScreen />);
    await screen.findByRole("table");
    const tag = screen.getByLabelText("Тег");
    expect(
      within(tag)
        .getAllByRole("option")
        .map((o) => o.textContent),
    ).toEqual(["Все теги", "prod", "stage", "us"]);
    change("Тег", "prod");
    expect(rows()).toEqual(["Prod EU", "Prod US"]);
  });

  it("фильтрует по статусу сессии", async () => {
    const states: Record<string, SessionState> = { p1: "connected", p2: "failed" };
    const statusOf = (id: string): SessionState => states[id] ?? "disconnected";
    render(<GatewaysScreen statusOf={statusOf} />);
    await screen.findByRole("table");
    change("Статус", "connected");
    expect(rows()).toEqual(["Prod EU"]);
    change("Статус", "disconnected");
    expect(rows()).toEqual(["Prod US"]);
  });

  it("фильтры сочетаются и сбрасываются", async () => {
    render(<GatewaysScreen />);
    await screen.findByRole("table");
    change("Тег", "prod");
    change("Поиск", "us");
    expect(rows()).toEqual(["Prod US"]);
    change("Поиск", "stage");
    expect(screen.queryByRole("table")).not.toBeInTheDocument();
    expect(screen.getByText("Нет шлюзов, подходящих под фильтры.")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Сбросить фильтры" }));
    expect(rows()).toHaveLength(3);
    expect(screen.getByLabelText("Поиск")).toHaveValue("");
  });
});

describe("GatewaysScreen: форма профиля", () => {
  it("создаёт профиль, и он появляется в списке со статусом «Не подключён»", async () => {
    mocks.profilesList.mockResolvedValue([stage]);
    const created = profile("p9", "Prod EU", "https://gw-eu.example.com", ["prod", "eu"]);
    mocks.profileCreate.mockResolvedValue(created);
    render(<GatewaysScreen />);
    await screen.findByRole("table");

    fireEvent.click(screen.getByRole("button", { name: "Добавить шлюз" }));
    const form = screen.getByRole("form", { name: "Новый шлюз" });
    change("Имя", "Prod EU");
    change("URL", "https://gw-eu.example.com");
    change("Теги", " prod, eu ,, ");
    fireEvent.click(within(form).getByRole("button", { name: "Сохранить" }));

    await waitFor(() =>
      expect(mocks.profileCreate).toHaveBeenCalledWith({
        name: "Prod EU",
        url: "https://gw-eu.example.com",
        authMethod: "token",
        tags: ["prod", "eu"],
        note: null,
        connectOnLaunch: false,
      }),
    );
    await waitFor(() => expect(screen.queryByRole("form")).not.toBeInTheDocument());
    expect(rows()).toEqual(["Prod EU", "Stage"]);
    const row = screen.getByRole("rowheader", { name: "Prod EU" }).closest("tr") as HTMLElement;
    expect(within(row).getByText("Не подключён")).toBeInTheDocument();
    expect(screen.getByText("Шлюз «Prod EU» добавлен")).toBeInTheDocument();
  });

  it("показывает ошибку недопустимой схемы URL рядом с полем и не закрывает форму", async () => {
    const error: ProfileError = {
      code: "VALIDATION_FAILED",
      message: "Проверьте поля формы",
      fields: [{ field: "url", message: "Разрешены только https:// и wss://" }],
    };
    mocks.profileCreate.mockRejectedValue(error);
    render(<GatewaysScreen />);
    await screen.findByRole("table");

    fireEvent.click(screen.getByRole("button", { name: "Добавить шлюз" }));
    change("Имя", "Insecure");
    change("URL", "http://gw.example.com");
    fireEvent.click(screen.getByRole("button", { name: "Сохранить" }));

    const url = screen.getByLabelText("URL");
    await waitFor(() => expect(url).toHaveAttribute("aria-invalid", "true"));
    expect(url).toHaveAccessibleDescription(/Разрешены только https:\/\/ и wss:\/\//);
    expect(url).toHaveFocus();
    expect(screen.getByLabelText("Имя")).not.toHaveAttribute("aria-invalid");
    expect(screen.getByRole("form", { name: "Новый шлюз" })).toBeInTheDocument();
    expect(rows()).toHaveLength(3);

    // Исправление поля убирает его ошибку.
    change("URL", "https://gw.example.com");
    expect(url).not.toHaveAttribute("aria-invalid");
  });

  it("показывает ошибку дублирующегося имени у поля «Имя»", async () => {
    mocks.profileCreate.mockRejectedValue({
      code: "VALIDATION_FAILED",
      message: "Проверьте поля формы",
      fields: [{ field: "name", message: "Профиль с именем «Prod EU» уже существует" }],
    } satisfies ProfileError);
    render(<GatewaysScreen />);
    await screen.findByRole("table");

    fireEvent.click(screen.getByRole("button", { name: "Добавить шлюз" }));
    change("Имя", "prod eu");
    change("URL", "https://other.example.com");
    fireEvent.click(screen.getByRole("button", { name: "Сохранить" }));

    const name = screen.getByLabelText("Имя");
    await waitFor(() => expect(name).toHaveAttribute("aria-invalid", "true"));
    expect(name).toHaveAccessibleDescription(/уже существует/);
  });

  it("ошибка без полей показывается над формой", async () => {
    mocks.profileCreate.mockRejectedValue({
      code: "STORAGE_FAILED",
      message: "Не удалось записать базу",
      fields: [],
    } satisfies ProfileError);
    render(<GatewaysScreen />);
    await screen.findByRole("table");
    fireEvent.click(screen.getByRole("button", { name: "Добавить шлюз" }));
    change("Имя", "X");
    change("URL", "https://x.example.com");
    fireEvent.click(screen.getByRole("button", { name: "Сохранить" }));
    const form = screen.getByRole("form", { name: "Новый шлюз" });
    expect(await within(form).findByRole("alert")).toHaveTextContent("Не удалось записать базу");
  });

  it("изменяет профиль с заполненными полями", async () => {
    const updated = { ...prod, name: "Prod EU-1", tags: ["prod", "eu"], note: "основной" };
    mocks.profileUpdate.mockResolvedValue({ profile: updated, connectionChanged: false });
    render(<GatewaysScreen />);
    await screen.findByRole("table");

    fireEvent.click(screen.getByRole("button", { name: "Изменить Prod EU" }));
    screen.getByRole("form", { name: "Изменение шлюза «Prod EU»" });
    expect(screen.getByLabelText("Имя")).toHaveValue("Prod EU");
    expect(screen.getByLabelText("URL")).toHaveValue("https://gw-eu.example.com");
    expect(screen.getByLabelText("Теги")).toHaveValue("prod");

    change("Имя", "Prod EU-1");
    change("Теги", "prod, eu");
    change("Заметка", "основной");
    change("Метод входа", "oidc");
    fireEvent.click(screen.getByRole("button", { name: "Сохранить" }));

    await waitFor(() =>
      expect(mocks.profileUpdate).toHaveBeenCalledWith("p1", {
        name: "Prod EU-1",
        url: "https://gw-eu.example.com",
        authMethod: "oidc",
        tags: ["prod", "eu"],
        note: "основной",
        connectOnLaunch: false,
      }),
    );
    await waitFor(() => expect(rows()).toEqual(["Prod EU-1", "Prod US", "Stage"]));
  });

  it("сохраняет опцию «Подключаться при запуске», по умолчанию она выключена", async () => {
    const updated = { ...prod, connectOnLaunch: true };
    mocks.profileUpdate.mockResolvedValue({ profile: updated, connectionChanged: false });
    render(<GatewaysScreen />);
    await screen.findByRole("table");

    fireEvent.click(screen.getByRole("button", { name: "Добавить шлюз" }));
    expect(screen.getByRole("checkbox", { name: "Подключаться при запуске" })).not.toBeChecked();
    fireEvent.click(screen.getByRole("button", { name: "Отмена" }));

    fireEvent.click(screen.getByRole("button", { name: "Изменить Prod EU" }));
    const option = screen.getByRole("checkbox", { name: "Подключаться при запуске" });
    expect(option).not.toBeChecked();
    fireEvent.click(option);
    expect(option).toBeChecked();
    fireEvent.click(screen.getByRole("button", { name: "Сохранить" }));

    await waitFor(() =>
      expect(mocks.profileUpdate).toHaveBeenCalledWith(
        "p1",
        expect.objectContaining({ connectOnLaunch: true }),
      ),
    );
    await waitFor(() => expect(screen.queryByRole("form")).not.toBeInTheDocument());
    fireEvent.click(screen.getByRole("button", { name: "Изменить Prod EU" }));
    expect(screen.getByRole("checkbox", { name: "Подключаться при запуске" })).toBeChecked();
  });
  it("отмена закрывает форму без сохранения", async () => {
    render(<GatewaysScreen />);
    await screen.findByRole("table");
    fireEvent.click(screen.getByRole("button", { name: "Добавить шлюз" }));
    change("Имя", "Черновик");
    fireEvent.click(screen.getByRole("button", { name: "Отмена" }));
    expect(screen.queryByRole("form")).not.toBeInTheDocument();
    expect(mocks.profileCreate).not.toHaveBeenCalled();
  });
});

describe("GatewaysScreen: удаление", () => {
  it("удаляет профиль только после подтверждения", async () => {
    mocks.profileDelete.mockResolvedValue(prod);
    render(<GatewaysScreen />);
    await screen.findByRole("table");

    fireEvent.click(screen.getByRole("button", { name: "Удалить Prod EU" }));
    const dialog = screen.getByRole("alertdialog", { name: "Удалить шлюз «Prod EU»?" });
    expect(within(dialog).getByRole("button", { name: "Отмена" })).toHaveFocus();
    expect(mocks.profileDelete).not.toHaveBeenCalled();

    fireEvent.click(within(dialog).getByRole("button", { name: "Удалить" }));
    await waitFor(() => expect(mocks.profileDelete).toHaveBeenCalledWith("p1"));
    await waitFor(() => expect(screen.queryByRole("alertdialog")).not.toBeInTheDocument());
    expect(rows()).toEqual(["Prod US", "Stage"]);
    expect(screen.getByText("Шлюз «Prod EU» удалён")).toBeInTheDocument();
  });

  it("отмена подтверждения оставляет профиль", async () => {
    render(<GatewaysScreen />);
    await screen.findByRole("table");
    fireEvent.click(screen.getByRole("button", { name: "Удалить Stage" }));
    fireEvent.keyDown(screen.getByRole("alertdialog"), { key: "Escape" });
    expect(screen.queryByRole("alertdialog")).not.toBeInTheDocument();
    expect(mocks.profileDelete).not.toHaveBeenCalled();
    expect(rows()).toHaveLength(3);
  });

  it("ошибка удаления показывается, профиль остаётся в списке", async () => {
    mocks.profileDelete.mockRejectedValue({
      code: "SECRET_STORE_UNAVAILABLE",
      message: "хранилище секретов недоступно",
      fields: [],
    } satisfies ProfileError);
    render(<GatewaysScreen />);
    await screen.findByRole("table");
    fireEvent.click(screen.getByRole("button", { name: "Удалить Prod EU" }));
    fireEvent.click(
      within(screen.getByRole("alertdialog")).getByRole("button", { name: "Удалить" }),
    );
    expect(await screen.findByRole("alert")).toHaveTextContent("хранилище секретов недоступно");
    expect(rows()).toEqual(["Prod EU", "Prod US", "Stage"]);
  });
});

describe("GatewaysScreen: смена подключения при активной сессии (задача 4.4)", () => {
  const connected = (id: string): SessionState => (id === "p1" ? "connected" : "disconnected");

  async function editUrl(statusOf: (id: string) => SessionState, onDisconnect = vi.fn()) {
    render(<GatewaysScreen statusOf={statusOf} onDisconnect={onDisconnect} />);
    await screen.findByRole("table");
    fireEvent.click(screen.getByRole("button", { name: "Изменить Prod EU" }));
    change("URL", "https://gw-eu2.example.com");
    fireEvent.click(screen.getByRole("button", { name: "Сохранить" }));
    return onDisconnect;
  }

  it("подтверждение отключает сессию и сохраняет новый URL", async () => {
    const updated = { ...prod, url: "https://gw-eu2.example.com" };
    mocks.profileUpdate.mockResolvedValue({ profile: updated, connectionChanged: true });
    const onDisconnect = vi.fn().mockResolvedValue(undefined);
    await editUrl(connected, onDisconnect);

    const dialog = await screen.findByRole("alertdialog", {
      name: "Отключить «Prod EU» и сохранить изменения?",
    });
    expect(within(dialog).getByRole("button", { name: "Отмена" })).toHaveFocus();
    expect(mocks.profileUpdate).not.toHaveBeenCalled();

    fireEvent.click(within(dialog).getByRole("button", { name: "Отключить и сохранить" }));
    await waitFor(() =>
      expect(mocks.profileUpdate).toHaveBeenCalledWith(
        "p1",
        expect.objectContaining({ url: "https://gw-eu2.example.com" }),
      ),
    );
    await waitFor(() => expect(onDisconnect).toHaveBeenCalledWith("p1"));
    await waitFor(() => expect(screen.queryByRole("form")).not.toBeInTheDocument());
    expect(screen.getByText("https://gw-eu2.example.com")).toBeInTheDocument();
    expect(screen.getByText("Шлюз «Prod EU» сохранён, сессия отключена")).toBeInTheDocument();
  });

  it("отказ от подтверждения оставляет профиль и сессию без изменений", async () => {
    const onDisconnect = await editUrl(connected);
    const dialog = await screen.findByRole("alertdialog");
    fireEvent.click(within(dialog).getByRole("button", { name: "Отмена" }));

    await waitFor(() => expect(screen.queryByRole("alertdialog")).not.toBeInTheDocument());
    expect(mocks.profileUpdate).not.toHaveBeenCalled();
    expect(onDisconnect).not.toHaveBeenCalled();
    // Форма остаётся открытой с введённым значением, список не изменён.
    expect(screen.getByLabelText("URL")).toHaveValue("https://gw-eu2.example.com");
    expect(screen.getByRole("button", { name: "Сохранить" })).toBeEnabled();
    expect(screen.getByText("https://gw-eu.example.com")).toBeInTheDocument();
  });

  it("смена метода входа тоже требует подтверждения", async () => {
    render(<GatewaysScreen statusOf={connected} />);
    await screen.findByRole("table");
    fireEvent.click(screen.getByRole("button", { name: "Изменить Prod EU" }));
    change("Метод входа", "mtls");
    fireEvent.click(screen.getByRole("button", { name: "Сохранить" }));
    expect(await screen.findByRole("alertdialog")).toBeInTheDocument();
  });

  it("изменение имени и тегов при активной сессии не требует подтверждения", async () => {
    const updated = { ...prod, name: "Prod EU-1" };
    mocks.profileUpdate.mockResolvedValue({ profile: updated, connectionChanged: false });
    const onDisconnect = vi.fn();
    render(<GatewaysScreen statusOf={connected} onDisconnect={onDisconnect} />);
    await screen.findByRole("table");
    fireEvent.click(screen.getByRole("button", { name: "Изменить Prod EU" }));
    change("Имя", "Prod EU-1");
    fireEvent.click(screen.getByRole("button", { name: "Сохранить" }));

    await waitFor(() => expect(mocks.profileUpdate).toHaveBeenCalled());
    expect(screen.queryByRole("alertdialog")).not.toBeInTheDocument();
    expect(onDisconnect).not.toHaveBeenCalled();
  });

  it("без активной сессии смена URL не требует подтверждения", async () => {
    mocks.profileUpdate.mockResolvedValue({
      profile: { ...prod, url: "https://gw-eu2.example.com" },
      connectionChanged: true,
    });
    const onDisconnect = await editUrl(() => "disconnected");
    await waitFor(() => expect(mocks.profileUpdate).toHaveBeenCalled());
    expect(screen.queryByRole("alertdialog")).not.toBeInTheDocument();
    expect(onDisconnect).not.toHaveBeenCalled();
  });

  it("ошибка отключения показывается, профиль сохранён", async () => {
    mocks.profileUpdate.mockResolvedValue({
      profile: { ...prod, url: "https://gw-eu2.example.com" },
      connectionChanged: true,
    });
    const onDisconnect = vi.fn().mockRejectedValue({ code: "INTERNAL", message: "сбой" });
    await editUrl(connected, onDisconnect);
    fireEvent.click(
      within(await screen.findByRole("alertdialog")).getByRole("button", {
        name: "Отключить и сохранить",
      }),
    );
    expect(await screen.findByRole("alert")).toHaveTextContent("сессию не удалось отключить: сбой");
    expect(screen.getByText("https://gw-eu2.example.com")).toBeInTheDocument();
  });
});
