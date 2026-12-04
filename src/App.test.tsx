import { render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { App } from "./App";

vi.mock("./bindings", () => ({
  commands: {
    appInfo: vi.fn(() =>
      Promise.resolve({
        name: "Hermes RG",
        version: "0.1.0",
        pluginApiVersions: [1],
        maxSessions: 5,
      }),
    ),
    profilesList: vi.fn(() => Promise.resolve([])),
    profileActive: vi.fn(() => Promise.resolve(null)),
  },
}));

describe("App", () => {
  it("показывает сведения, полученные из Rust через IPC", async () => {
    render(<App />);
    expect(screen.getByText("Загрузка…")).toHaveAttribute("role", "status");
    expect(await screen.findByText("0.1.0")).toBeInTheDocument();
    expect(screen.getByText("до 5")).toBeInTheDocument();
    expect(screen.getByRole("heading", { name: "Шлюзы" })).toBeInTheDocument();
  });
});
