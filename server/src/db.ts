/**
 * SQLite persistence (bun:sqlite) — schema + helpers.
 *
 * Scope: protocol-session bookkeeping and an accounts scaffold. The login
 * exchange carries NO credentials (id0 = opaque config u32s, §7; id4 is the
 * server→client login result, §7.4), so verifyAccount() has no wire trigger in
 * the mapped protocol and stays an unwired scaffold — revisit only if a
 * real-server capture surfaces a credential-bearing packet.
 */

import { Database } from "bun:sqlite";
import { createHash, randomBytes, scryptSync, timingSafeEqual } from "node:crypto";
import { dirname } from "node:path";
import { mkdirSync } from "node:fs";

export interface Account {
  id: number;
  username: string;
  createdAt: number;
}

export interface LoginAttempt {
  ip: string;
  id0Count: number;
  id0PayloadHex: string;
  sentId67: boolean;
  ok: boolean;
}

const SCHEMA = `
CREATE TABLE IF NOT EXISTS accounts (
  id            INTEGER PRIMARY KEY AUTOINCREMENT,
  username      TEXT    NOT NULL UNIQUE,
  password_hash TEXT    NOT NULL,
  salt          TEXT    NOT NULL,
  created_at    INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS login_attempts (
  id             INTEGER PRIMARY KEY AUTOINCREMENT,
  ip             TEXT    NOT NULL,
  id0_count      INTEGER NOT NULL,
  id0_payload    TEXT    NOT NULL,
  sent_id67      INTEGER NOT NULL,
  ok             INTEGER NOT NULL,
  created_at     INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS characters (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  account_id INTEGER NOT NULL REFERENCES accounts(id),
  name       TEXT    NOT NULL UNIQUE,
  payload    TEXT    NOT NULL DEFAULT '{}',
  created_at INTEGER NOT NULL
);
`;

export class Store {
  private db: Database;

  constructor(path: string) {
    if (path !== ":memory:") mkdirSync(dirname(path), { recursive: true });
    this.db = new Database(path);
    this.db.exec("PRAGMA journal_mode = WAL;");
    this.db.exec(SCHEMA);
  }

  close(): void {
    this.db.close();
  }

  // ---- accounts -------------------------------------------------------------

  createAccount(username: string, password: string): Account {
    const salt = randomBytes(16).toString("hex");
    const hash = hashPassword(password, salt);
    const createdAt = Math.floor(Date.now() / 1000);
    const res = this.db
      .query("INSERT INTO accounts (username, password_hash, salt, created_at) VALUES (?, ?, ?, ?) RETURNING id, username, created_at")
      .get(username, hash, salt, createdAt) as Account | null;
    if (!res) throw new Error("insert failed");
    return res;
  }

  verifyAccount(username: string, password: string): Account | null {
    const row = this.db
      .query("SELECT id, username, password_hash, salt, created_at FROM accounts WHERE username = ?")
      .get(username) as { id: number; username: string; password_hash: string; salt: string; created_at: number } | null;
    if (!row) return null;
    const a = Buffer.from(hashPassword(password, row.salt), "hex");
    const b = Buffer.from(row.password_hash, "hex");
    if (a.length !== b.length || !timingSafeEqual(a, b)) return null;
    return { id: row.id, username: row.username, createdAt: row.created_at };
  }

  // ---- login bookkeeping ----------------------------------------------------

  recordLoginAttempt(attempt: LoginAttempt): void {
    this.db
      .query(
        "INSERT INTO login_attempts (ip, id0_count, id0_payload, sent_id67, ok, created_at) VALUES (?, ?, ?, ?, ?, ?)",
      )
      .run(attempt.ip, attempt.id0Count, attempt.id0PayloadHex, attempt.sentId67 ? 1 : 0, attempt.ok ? 1 : 0, Math.floor(Date.now() / 1000));
  }

  /** All recorded login attempts (tests + admin inspection). */
  listLoginAttempts(): Array<{ id0_count: number; sent_id67: number }> {
    return this.db
      .query("SELECT id0_count, sent_id67 FROM login_attempts ORDER BY id")
      .all() as Array<{ id0_count: number; sent_id67: number }>;
  }
}

function hashPassword(password: string, saltHex: string): string {
  return scryptSync(password, saltHex, 32).toString("hex");
}

/** Stable short hash for logging (not security-sensitive). */
export function shortHash(data: Uint8Array): string {
  return createHash("sha256").update(data).digest("hex").slice(0, 16);
}
