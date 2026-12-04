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
  },
}));

describe("App", () => {
  it("показывает сведения, полученные из Rust через IPC", async () => {
    render(<App />);
    expect(screen.getByRole("status")).toHaveTextContent("Загрузка");
    expect(await screen.findByText("0.1.0")).toBeInTheDocument();
    expect(screen.getByText("до 5")).toBeInTheDocument();
  });
});
