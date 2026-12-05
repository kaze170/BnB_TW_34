/**
 * C→S 76 join-room parser — adaptive over the three client send shapes
 * (PROTOCOL.md §13.8/§13.9), each validated by exact consumption
 * (PayloadReader throws PayloadError on overrun, so a wrong shape fails fast):
 *
 *   dialog          L205152 `sub_4E6C69` (dialog accept) and L433690
 *                   `sub_5EC6B5` (square relay) in normal mode:
 *                   u16 roomNo, u32 sessionId, str pwd, u8 count, count×u8
 *   dialogExchange  the same builders when `sub_621479()` (mode byte 128,
 *                   Exchange channels) is true — one flag byte `u8 1` after
 *                   the sessionId, before the password str
 *   inviteExchange  L208003 inside `sub_4EA384` (S→C 24 exchange-invite
 *                   accept): `u8 0` after the sessionId and NO password str —
 *                   unreachable unless the server sends id24 (§13.8)
 *
 * Shape order: normal dialog first (what SERVER_LIST=self advertises), then
 * the flag-validated variants (`1` → dialogExchange, `0` → inviteExchange).
 * A payload matching nothing → null; the caller logs and drops it.
 */

import { PayloadError, PayloadReader } from "./primitives.ts";

export type Join76Shape = "dialog" | "dialogExchange" | "inviteExchange";

export interface Join76 {
  shape: Join76Shape;
  roomNo: number;
  sessionId: number;
  password: string;
  count: number;
  modes: number[];
}

function ignorePayloadError(e: unknown): void {
  if (!(e instanceof PayloadError)) throw e;
}

export function parseJoin76(raw: Uint8Array): Join76 | null {
  // Shape A — normal dialog: u16, u32, str, u8 count, modes.
  try {
    const r = new PayloadReader(raw);
    r.id();
    const roomNo = r.u16();
    const sessionId = r.u32();
    const password = r.str();
    const count = r.u8();
    const modes: number[] = [];
    for (let i = 0; i < count; i++) modes.push(r.u8());
    if (r.remaining === 0) return { shape: "dialog", roomNo, sessionId, password, count, modes };
  } catch (e) {
    ignorePayloadError(e);
  }

  // Shape B — exchange dialog: flag byte must unmask to 1, then str.
  try {
    const r = new PayloadReader(raw);
    r.id();
    const roomNo = r.u16();
    const sessionId = r.u32();
    if (r.u8() === 1) {
      const password = r.str();
      const count = r.u8();
      const modes: number[] = [];
      for (let i = 0; i < count; i++) modes.push(r.u8());
      if (r.remaining === 0) return { shape: "dialogExchange", roomNo, sessionId, password, count, modes };
    }
  } catch (e) {
    ignorePayloadError(e);
  }

  // Shape C — exchange invite accept: flag byte must unmask to 0, no str.
  try {
    const r = new PayloadReader(raw);
    r.id();
    const roomNo = r.u16();
    const sessionId = r.u32();
    if (r.u8() === 0) {
      const count = r.u8();
      const modes: number[] = [];
      for (let i = 0; i < count; i++) modes.push(r.u8());
      if (r.remaining === 0) return { shape: "inviteExchange", roomNo, sessionId, password: "", count, modes };
    }
  } catch (e) {
    ignorePayloadError(e);
  }

  return null;
}
