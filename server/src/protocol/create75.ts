/**
 * C→S 75 create-room parser — adaptive over the five per-strategy send
 * shapes (PROTOCOL.md §13.10, notes_strategy_75_83.txt), each validated by
 * exact consumption (PayloadReader throws PayloadError on overrun, so a wrong
 * shape fails fast; trailing bytes also fail — `remaining === 0`):
 *
 *   normal      str name, str pwd, u8 a4, u8 count, count×u8 modes, u8 a5,
 *               u32 tail (sub_438F32 = vector size, always 1 — validated)
 *   mission     str, str, u8 a4, u8 count, modes, u8 0, u32 0   (consts)
 *   tournament  str, str, u8 1, u8 count, modes, u32 0          (consts)
 *   ladder      str, str, u8 a4, u8 count, modes, u32 (state value)
 *   exchangeMain u8 1, str name, str pwd, u8 count, modes, u8 item
 *               (item = strategy+12 selected-slot index; flag is the bool
 *                (dialog field == 4) from sub_4F0FC8 → always 1 on this path)
 *   exchangeElse u8 0, str name, u8 count, modes   (no pwd, no tail)
 *
 * The modes loop is identical in every sender (12 if (sub_4E3974(i) ∧
 * sub_621479()) else sub_676E91(i)) — the historical "=12" table entries are
 * MODE bytes, not constant fields.
 *
 * Shape order: normal first (SERVER_LIST=self writes .ssd flag 0 → Normal is
 * what we serve), then mission/tournament/ladder (their constrained tails —
 * Normal's u32==1 validation is what keeps short foreign packets from being
 * swallowed), then the two exchange shapes (b0 == 1 / b0 == 0, structurally
 * 1-tail-byte / no-tail). Ladder and Tournament share one layout and are
 * only separable by value (a4==1 ∧ u32==0); both replies are byte-identical
 * (3-field 82, tail-only 83), so a mislabel is log-only — same best-effort
 * policy as parseJoin76: a payload matching nothing → null; the caller logs
 * and drops it with the connection intact.
 */

import { PayloadError, PayloadReader } from "./primitives.ts";
import type { RoomStrategy } from "../rooms.ts";

export interface Create75 {
  strategy: RoomStrategy;
  name: string;
  password: string;
  count: number;
  modes: number[];
  /** Byte after the two strings — Normal/Ladder/Mission a4; Tournament const 1. */
  a4: number;
  /** Normal/Mission a5 (post-modes u8); -1 when the shape has no a5 (tournament/exchange). */
  a5: number;
  /** Trailing u32 (Normal = 1, Ladder = state, Mission/Tournament = 0); -1 when absent. */
  tail: number;
  /** Exchange only: leading flag (main 1 / else 0) → S→C 82/83 stage 16/17 selector. */
  exchangeFlag: number;
  /** Exchange main only: trailing item byte (strategy+12); -1 otherwise. */
  item: number;
}

function ignorePayloadError(e: unknown): void {
  if (!(e instanceof PayloadError)) throw e;
}

function readModes(r: PayloadReader): number[] {
  const count = r.u8();
  const modes: number[] = [];
  for (let i = 0; i < count; i++) modes.push(r.u8());
  return modes;
}

/** Normal / Mission / Ladder / Tournament family: two strings, then count+modes. */
function parseFamily(raw: Uint8Array): Create75 | null {
  // normal — u32 tail must be the evidenced size constant 1
  try {
    const r = new PayloadReader(raw);
    r.id();
    const name = r.str();
    const password = r.str();
    const a4 = r.u8();
    const modes = readModes(r);
    const a5 = r.u8();
    const tail = r.u32();
    if (tail === 1 && r.remaining === 0) {
      return { strategy: "normal", name, password, count: modes.length, modes, a4, a5, tail, exchangeFlag: -1, item: -1 };
    }
  } catch (e) {
    ignorePayloadError(e);
  }
  // mission — const u8 0 + u32 0 tail
  try {
    const r = new PayloadReader(raw);
    r.id();
    const name = r.str();
    const password = r.str();
    const a4 = r.u8();
    const modes = readModes(r);
    const a5 = r.u8();
    const tail = r.u32();
    if (a5 === 0 && tail === 0 && r.remaining === 0) {
      return { strategy: "mission", name, password, count: modes.length, modes, a4, a5, tail, exchangeFlag: -1, item: -1 };
    }
  } catch (e) {
    ignorePayloadError(e);
  }
  // tournament — const u8 1 after pwd + u32 0 tail (no a5)
  try {
    const r = new PayloadReader(raw);
    r.id();
    const name = r.str();
    const password = r.str();
    const a4 = r.u8();
    const modes = readModes(r);
    const tail = r.u32();
    if (a4 === 1 && tail === 0 && r.remaining === 0) {
      return { strategy: "tournament", name, password, count: modes.length, modes, a4, a5: -1, tail, exchangeFlag: -1, item: -1 };
    }
  } catch (e) {
    ignorePayloadError(e);
  }
  // ladder — u32 tail only (state value; unconstrained)
  try {
    const r = new PayloadReader(raw);
    r.id();
    const name = r.str();
    const password = r.str();
    const a4 = r.u8();
    const modes = readModes(r);
    const tail = r.u32();
    if (r.remaining === 0) {
      return { strategy: "ladder", name, password, count: modes.length, modes, a4, a5: -1, tail, exchangeFlag: -1, item: -1 };
    }
  } catch (e) {
    ignorePayloadError(e);
  }
  return null;
}

function parseExchange(raw: Uint8Array): Create75 | null {
  // main — b0 == 1: flag, name, pwd, count, modes, item (exactly 1 tail byte)
  try {
    const r = new PayloadReader(raw);
    r.id();
    if (r.u8() === 1) {
      const name = r.str();
      const password = r.str();
      const modes = readModes(r);
      const item = r.u8();
      if (r.remaining === 0) {
        return {
          strategy: "exchange",
          name,
          password,
          count: modes.length,
          modes,
          a4: 1,
          a5: -1,
          tail: -1,
          exchangeFlag: 1,
          item,
        };
      }
    }
  } catch (e) {
    ignorePayloadError(e);
  }
  // else — b0 == 0: flag, name (NO password), count, modes (no tail)
  try {
    const r = new PayloadReader(raw);
    r.id();
    if (r.u8() === 0) {
      const name = r.str();
      const modes = readModes(r);
      if (r.remaining === 0) {
        return {
          strategy: "exchange",
          name,
          password: "",
          count: modes.length,
          modes,
          a4: 0,
          a5: -1,
          tail: -1,
          exchangeFlag: 0,
          item: -1,
        };
      }
    }
  } catch (e) {
    ignorePayloadError(e);
  }
  return null;
}

export function parseCreate75(raw: Uint8Array): Create75 | null {
  return parseFamily(raw) ?? parseExchange(raw);
}
