import { describe, expect, expectTypeOf, it } from "vitest";

import { ERROR_CODE_RETRYABLE, type BrokerError, type ErrorCode } from "./bindings";

// Задача 2.4: перечень ErrorCode (design.md D14) экспортирован из Rust в TS
// вместе с признаком retryable, и сериализованные значения совпадают.

const codes = Object.keys(ERROR_CODE_RETRYABLE) as ErrorCode[];

describe("ErrorCode export", () => {
  it("таблица retryable покрывает ровно тип ErrorCode", () => {
    expectTypeOf<keyof typeof ERROR_CODE_RETRYABLE>().toEqualTypeOf<ErrorCode>();
    expect(codes.length).toBeGreaterThan(0);
  });

  it("коды в формате SCREAMING_SNAKE_CASE и без повторов", () => {
    expect(new Set(codes).size).toBe(codes.length);
    for (const code of codes) {
      expect(code).toMatch(/^[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)*$/);
    }
  });

  it("коды из спецификаций присутствуют", () => {
    for (const code of [
      "NETWORK_DNS",
      "TLS_UNTRUSTED",
      "TLS_PIN_MISMATCH",
      "AUTH_METHOD_UNSUPPORTED",
      "AUTH_ISSUER_MISMATCH",
      "SECRET_STORE_UNAVAILABLE",
      "CURSOR_EXPIRED",
      "RATE_LIMITED",
      "SESSION_LIMIT_REACHED",
      "HEARTBEAT_TIMEOUT",
      "CAPABILITY_DENIED",
      "PLUGIN_SIGNATURE_REQUIRED",
      "PLUGIN_INTEGRITY_FAILED",
    ]) {
      expect(codes).toContain(code);
    }
  });

  it("признак retryable соответствует spec gateway-session", () => {
    expect(ERROR_CODE_RETRYABLE.NETWORK_DNS).toBe(true);
    expect(ERROR_CODE_RETRYABLE.RATE_LIMITED).toBe(true);
    expect(ERROR_CODE_RETRYABLE.TLS_UNTRUSTED).toBe(false);
    expect(ERROR_CODE_RETRYABLE.AUTH_REQUIRED).toBe(false);
    expect(ERROR_CODE_RETRYABLE.VERSION_INCOMPATIBLE).toBe(false);
  });

  it("ошибка брокера сериализуется с кодом из общего перечня", () => {
    const wire = '{"code":"PLUGIN_ID_SPOOFED","message":"подмена ID"}';
    const error = JSON.parse(wire) as BrokerError;
    expectTypeOf(error.code).toEqualTypeOf<ErrorCode>();
    expect(codes).toContain(error.code);
  });
});
