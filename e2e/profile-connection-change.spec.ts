/**
 * E2E: смена URL профиля при активной сессии (задача 4.4,
 * spec `gateway-profiles`, «Редактирование профиля»).
 *
 * Chromium (движок WebView2) + Vite: настоящий экран «Шлюзы», команды профилей
 * обслуживает модель в памяти (`src/e2e/gateways.tsx`).
 */
import { expect, test, type Page } from "@playwright/test";

const STAND_PAGE = "/src/e2e/gateways.html";
const NEW_URL = "https://gw-eu2.example.com";

async function openAndEditUrl(page: Page) {
  await page.goto(STAND_PAGE);
  await expect(page.getByTestId("session-p1")).toHaveText("Сессия Prod EU: Подключён");
  const row = page.getByRole("row", { name: /Prod EU/ });
  await expect(row.getByText("Подключён", { exact: true })).toBeVisible();

  await page.getByRole("button", { name: "Изменить Prod EU" }).click();
  const url = page.getByLabel("URL");
  await url.fill(NEW_URL);
  await page.getByRole("button", { name: "Сохранить" }).click();
  return row;
}

async function calls(page: Page): Promise<string[]> {
  return page.evaluate(() => window.__E2E_CALLS__);
}

test("подтверждение смены URL отключает сессию и сохраняет профиль", async ({ page }) => {
  const row = await openAndEditUrl(page);

  const dialog = page.getByRole("alertdialog", {
    name: "Отключить «Prod EU» и сохранить изменения?",
  });
  await expect(dialog).toBeVisible();
  await expect(dialog.getByRole("button", { name: "Отмена" })).toBeFocused();
  expect(await calls(page)).not.toContain("profile_update");

  await dialog.getByRole("button", { name: "Отключить и сохранить" }).click();

  await expect(dialog).toBeHidden();
  await expect(page.getByRole("form")).toBeHidden();
  await expect(page.getByTestId("session-p1")).toHaveText("Сессия Prod EU: Не подключён");
  await expect(row.getByText(NEW_URL)).toBeVisible();
  await expect(row.getByText("Не подключён", { exact: true })).toBeVisible();
  await expect(page.getByText("Шлюз «Prod EU» сохранён, сессия отключена")).toBeVisible();
  const log = await calls(page);
  expect(log).toContain("profile_update");
  expect(log).toContain("disconnect:p1");
});

test("отказ от подтверждения оставляет профиль и сессию без изменений", async ({ page }) => {
  const row = await openAndEditUrl(page);

  const dialog = page.getByRole("alertdialog");
  await expect(dialog).toBeVisible();
  // Escape — то же, что «Отмена».
  await page.keyboard.press("Escape");
  await expect(dialog).toBeHidden();

  await expect(page.getByTestId("session-p1")).toHaveText("Сессия Prod EU: Подключён");
  await expect(row.getByText("https://gw-eu.example.com")).toBeVisible();
  await expect(page.getByLabel("URL")).toHaveValue(NEW_URL);
  const log = await calls(page);
  expect(log).not.toContain("profile_update");
  expect(log).not.toContain("disconnect:p1");

  // После отказа из формы тоже можно выйти без изменений.
  await page.getByRole("button", { name: "Отмена" }).click();
  await expect(page.getByRole("form")).toBeHidden();
  await page.reload();
  await expect(
    page.getByRole("row", { name: /Prod EU/ }).getByText("https://gw-eu.example.com"),
  ).toBeVisible();
});
