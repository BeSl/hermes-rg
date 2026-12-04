/** Origin Vite dev-сервера (окно приложения в e2e). */
export const APP_ORIGIN = "http://localhost:1420";

/** Порт HTTP-стенда `hrg-plugins/examples/e2e_server.rs`. */
export const STAND_PORT = 14710;

/** Адрес стенда для служебных запросов и перенаправления. */
export const STAND = `http://127.0.0.1:${STAND_PORT}`;

/** Ключ вызова IPC, который знает «Tauri» стенда. */
export const INVOKE_KEY = "e2e-invoke-key";
