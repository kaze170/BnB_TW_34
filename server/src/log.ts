/** Minimal leveled logger. */

import type { Logger } from "./net/connection.ts";

const LEVELS: Record<string, number> = { debug: 0, info: 1, warn: 2, error: 3 };

export function makeLogger(level: string): Logger {
  const threshold = LEVELS[level] ?? 1;
  const emit = (lvl: keyof typeof LEVELS, msg: string): void => {
    if (LEVELS[lvl]! < threshold) return;
    const line = `${new Date().toISOString()} ${lvl.toUpperCase().padEnd(5)} ${msg}`;
    if (lvl === "error" || lvl === "warn") console.error(line);
    else console.log(line);
  };
  return {
    debug: (m) => emit("debug", m),
    info: (m) => emit("info", m),
    warn: (m) => emit("warn", m),
    error: (m) => emit("error", m),
  };
}

export function nullLogger(): Logger {
  return { debug() {}, info() {}, warn() {}, error() {} };
}
