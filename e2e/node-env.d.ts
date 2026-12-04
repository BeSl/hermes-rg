// Минимальные типы Node для playwright.config.ts: @types/node в проекте не установлен.
declare const process: {
  readonly env: Record<string, string | undefined>;
  readonly platform: string;
};
