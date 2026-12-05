import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

import type { ImportReport_Serialize } from "../bindings";
import { GatewaysScreen } from "./GatewaysScreen";
import type { Profile } from "./model";

// Задача 4.6: импорт профилей Hermes (spec `gateway-profiles`, «Импорт профилей Hermes»).

const mocks = vi.hoisted(() => ({
  profilesList: vi.fn(),
  profileActive: vi.fn(),
  profilesImportPreview: vi.fn(),
  profilesImport: vi.fn(),
}));

vi.mock("../bindings", () => ({ commands: mocks }));

function profile(id: string, name: string, loginRequired = false): Profile {
  return {
    id,
    name,
    url: `https://${id}.example.com`,
    authMethod: "oidc",
    tags: loginRequired ? ["hermes"] : [],
    note: null,
    connectOnLaunch: false,
    loginRequired,
    createdAt: "2026-12-01T10:00:00Z",
    updatedAt: "2026-12-01T10:00:00Z",
  };
}

const FILE_TEXT = '{ "connections": [] }';

const report: ImportReport_Serialize = {
  format: "registry",
  create: 1,
  skip: 1,
  conflict: 1,
  items: [
    {
      sourceName: "Этот ПК",
      url: null,
      authMethod: null,
      status: "skip",
      targetName: null,
      reason: "Локальный режим Hermes не переносится",
    },
    {
      sourceName: "Prod EU",
      url: "https://gw-eu.example.com",
      authMethod: "oidc",
      status: "conflict",
      targetName: "Prod EU (Hermes)",
      reason: null,
    },
    {
      sourceName: "Stage",
      url: "wss://stage.example.com/ws",
      authMethod: "oidc",
      status: "create",
      targetName: "Stage",
      reason: null,
    },
  ],
};

async function openImport() {
  render(<GatewaysScreen />);
  await screen.findByRole("table");
  fireEvent.click(screen.getByRole("button", { name: "Импорт из Hermes" }));
  return screen.getByRole("dialog", { name: "Импорт из Hermes Desktop" });
}

function chooseFile(dialog: HTMLElement, text = FILE_TEXT, name = "connections.json") {
  const input = within(dialog).getByLabelText("Файл конфигурации Hermes");
  const file = new File([text], name, { type: "application/json" });
  fireEvent.change(input, { target: { files: [file] } });
}

beforeEach(() => {
  for (const mock of Object.values(mocks)) mock.mockReset();
  mocks.profilesList.mockResolvedValue([profile("p1", "Prod EU")]);
  mocks.profileActive.mockResolvedValue(null);
  mocks.profilesImportPreview.mockResolvedValue(report);
});

describe("Импорт из Hermes", () => {
  it("dry-run показывает отчёт и ничего не сохраняет до подтверждения", async () => {
    const dialog = await openImport();
    chooseFile(dialog);

    expect(
      await within(dialog).findByText(/новых — 1, конфликтов — 1, пропущено — 1/),
    ).toBeInTheDocument();
    expect(mocks.profilesImportPreview).toHaveBeenCalledWith(FILE_TEXT);
    expect(mocks.profilesImport).not.toHaveBeenCalled();

    const table = within(dialog).getByRole("table", { name: "Отчёт об импорте" });
    expect(within(table).getByText(/«Prod EU \(Hermes\)»/)).toBeInTheDocument();
    expect(within(table).getByText("Локальный режим Hermes не переносится")).toBeInTheDocument();

    fireEvent.click(within(dialog).getByRole("button", { name: "Отмена" }));
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
    expect(mocks.profilesImport).not.toHaveBeenCalled();
  });

  it("после подтверждения профили появляются с отметкой «Требуется вход»", async () => {
    mocks.profilesImport.mockResolvedValue({
      report,
      profiles: [profile("p2", "Prod EU (Hermes)", true), profile("p3", "Stage", true)],
    });
    const dialog = await openImport();
    chooseFile(dialog);

    fireEvent.click(await within(dialog).findByRole("button", { name: "Импортировать (2)" }));

    await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());
    expect(mocks.profilesImport).toHaveBeenCalledWith(FILE_TEXT);
    expect(screen.getByText("Импортировано шлюзов: 2, требуется вход")).toBeInTheDocument();

    const table = screen.getByRole("table");
    const imported = within(table).getByRole("rowheader", { name: /Stage/ });
    expect(imported).toHaveTextContent("Требуется вход");
    const own = within(table).getByRole("rowheader", { name: "Prod EU" });
    expect(own).not.toHaveTextContent("Требуется вход");
  });

  it("нераспознанный файл показывает ошибку и не открывает отчёт", async () => {
    mocks.profilesImportPreview.mockRejectedValue({
      code: "VALIDATION_FAILED",
      message: "Формат файла не распознан",
      fields: [],
    });
    const dialog = await openImport();
    chooseFile(dialog, '{ "theme": "dark" }', "settings.json");

    expect(await within(dialog).findByRole("alert")).toHaveTextContent("Формат файла не распознан");
    expect(within(dialog).queryByRole("table")).not.toBeInTheDocument();
    expect(within(dialog).queryByRole("button", { name: /Импортировать/ })).toBeNull();
  });

  it("если импортировать нечего, подтверждение недоступно", async () => {
    mocks.profilesImportPreview.mockResolvedValue({
      ...report,
      create: 0,
      conflict: 0,
      skip: 1,
      items: [report.items[0]],
    });
    const dialog = await openImport();
    chooseFile(dialog);

    expect(
      await within(dialog).findByRole("button", { name: "Нечего импортировать" }),
    ).toBeDisabled();
  });

  it("ошибка импорта сохраняет отчёт и сообщает, что профили не созданы", async () => {
    mocks.profilesImport.mockRejectedValue({
      code: "STORAGE_FAILED",
      message: "база только для чтения",
      fields: [],
    });
    const dialog = await openImport();
    chooseFile(dialog);
    fireEvent.click(await within(dialog).findByRole("button", { name: "Импортировать (2)" }));

    expect(await within(dialog).findByRole("alert")).toHaveTextContent(
      "Импорт не выполнен, профили не созданы",
    );
    expect(within(dialog).getByRole("button", { name: "Импортировать (2)" })).toBeEnabled();
  });
});
