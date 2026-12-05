/**
 * Slot-list push builders — byte-exact ports of the client's S→C slot
 * handlers (PROTOCOL.md §13.7):
 *
 *   85 full update   sub_4E37F7 (VT+372) → sub_4E3583
 *   87 partial       sub_4E3830 (VT+376) → sub_4E368A  (+27:=0, +30:=255 locally)
 *   88 mask update   sub_4E4C7C (VT+380) — u32 sessionId guard, then bits in
 *                    the handler's CODE order (b6 is emitted before b5!)
 *   89 invalidate    sub_4E3FA0 → sub_4E3B2F — u32 sessionId match → valid:=0
 *
 * All wrappers share the pattern: u16 slot → bounds check (sub_4E352E) →
 * fill → VT+392(this,1) list refresh. The valid flag (slot+8) is set
 * client-side by the fill handlers — never on the wire.
 *
 * Field → slot offsets (dword indices; byte = ×4):
 *   +2 name · +8 valid (implicit) · +17 sessionId · +18 has-password flag
 *   (join opens the pwd dialog iff ≠0, L205152) · +21 · +24 (bool) · +27
 *   locked/in-progress flag · +30 u16 (join never reads it) · +33 members ·
 *   +36 · +39 capacity · +42 · +45 (bool)
 *
 * Evidenced semantics (sub_4E3AC9, L202445 — the "joinable" predicate used by
 * the per-row join-button state, the list scan, and id24's RoomDestroyed gate):
 *   valid(+8) ∧ members(+33) < capacity(+39) ∧ locked(+27) == 0.
 * An88 update carrying only the member count is therefore mask bit 0x004.
 */

import type { PayloadWriter } from "./primitives.ts";

/**
 * S→C 85 — full slot update. Non-core fields default to 0; `members`/`capacity`
 * feed the joinable predicate (sub_4E3AC9: +33 < +39) — push real values or the
 * client's per-row join button stays disabled.
 */
export function writeId85(
  w: PayloadWriter,
  slot: number,
  sessionId: number,
  name: string,
  hasPassword = false,
  members = 0,
  capacity = 0,
): void {
  w.u16(slot);
  w.u32(sessionId);
  w.str(name);
  w.u8(hasPassword ? 1 : 0); // +18 has-password flag → ≠0: join opens the pwd dialog (L205152)
  w.u8(0); // +21
  w.u8(0); // +27 locked/in-progress (id87 hard-resets this to 0 as well)
  w.u16(0); // +30 (id87 hard-resets this to 255; join never reads it)
  w.u8(members); // +33 current member count (joinable: members < capacity, L202445)
  w.u8(0); // +36
  w.u8(capacity); // +39 member capacity (joinable upper bound, L202445)
  w.u8(0); // +24 (bool-ish, sub_438C73)
  w.u32(0); // +45 (bool-ish, sub_438C73)
  w.u8(0); // +42
}

/** id87 wire fields between str and the tail u32 — order is +18,+21,+33,+36,+39,+24. */
export interface Id87U8s {
  pwd: number; // +18
  a21: number; // +21
  a33: number; // +33
  a36: number; // +36
  a39: number; // +39
  a24: number; // +24 (bool-ish)
}

/** S→C 87 — partial slot update (6×u8 between str and u32; +27/+30 reset locally, not on the wire). */
export function writeId87(
  w: PayloadWriter,
  slot: number,
  sessionId: number,
  name: string,
  u8s: Id87U8s,
  tail: { u45: number; a42: number },
): void {
  w.u16(slot);
  w.u32(sessionId);
  w.str(name);
  w.u8(u8s.pwd);
  w.u8(u8s.a21);
  w.u8(u8s.a33);
  w.u8(u8s.a36);
  w.u8(u8s.a39);
  w.u8(u8s.a24);
  w.u32(tail.u45);
  w.u8(tail.a42);
}

/** S→C 88 optional parts. Bit → payload mapping per sub_4E4C7C. */
export interface Id88Parts {
  b0?: number; // bit0 → u8 +27
  b1?: { u30: number; u45: number }; // bit1 → u16 +30, u32 +45
  b2?: number; // bit2 → u8 +33
  b3?: number; // bit3 → u8 +36
  b4?: number; // bit4 → u8 +39
  b6?: number; // bit6 → u8 +18 (emitted BEFORE b5 — code order)
  b5?: string; // bit5 → str name
  b7?: number; // bit7 → u8 +42
  b8?: { name: string; pwd: number; u24: number; u21: number }; // bit8 → str + u8(+18) + u8(+24) + u8(+21)
}

/**
 * S→C 88 — mask-based partial update. `u16 slot, u32 sessionId` (the client
 * drops the packet unless the slot is valid AND sessionId matches), `u16 mask`,
 * then one payload per set bit **in the handler's code order**:
 * b0, b1, b2, b3, b4, b6, b5, b7, b8.
 */
export function writeId88(w: PayloadWriter, slot: number, sessionId: number, parts: Id88Parts): void {
  let mask = 0;
  if (parts.b0 !== undefined) mask |= 0x001;
  if (parts.b1 !== undefined) mask |= 0x002;
  if (parts.b2 !== undefined) mask |= 0x004;
  if (parts.b3 !== undefined) mask |= 0x008;
  if (parts.b4 !== undefined) mask |= 0x010;
  if (parts.b5 !== undefined) mask |= 0x020;
  if (parts.b6 !== undefined) mask |= 0x040;
  if (parts.b7 !== undefined) mask |= 0x080;
  if (parts.b8 !== undefined) mask |= 0x100;
  w.u16(slot);
  w.u32(sessionId);
  w.u16(mask);
  if (parts.b0 !== undefined) w.u8(parts.b0);
  if (parts.b1 !== undefined) {
    w.u16(parts.b1.u30);
    w.u32(parts.b1.u45);
  }
  if (parts.b2 !== undefined) w.u8(parts.b2);
  if (parts.b3 !== undefined) w.u8(parts.b3);
  if (parts.b4 !== undefined) w.u8(parts.b4);
  if (parts.b6 !== undefined) w.u8(parts.b6); // code order: b6 precedes b5
  if (parts.b5 !== undefined) w.str(parts.b5);
  if (parts.b7 !== undefined) w.u8(parts.b7);
  if (parts.b8 !== undefined) {
    w.str(parts.b8.name);
    w.u8(parts.b8.pwd); // +18
    w.u8(parts.b8.u24); // +24 (bool-ish)
    w.u8(parts.b8.u21); // +21
  }
}

/** S→C 89 — invalidate: on sessionId match the client sets valid := 0 (sub_4E3B2F). */
export function writeId89(w: PayloadWriter, slot: number, sessionId: number): void {
  w.u16(slot);
  w.u32(sessionId);
}
