/**
 * Lobby roster + invite push builders (round R, PROTOCOL.md §13.13;
 * round T adds S→C 78, §13.14):
 *
 *   S→C 72 roster page   reply to the C→S 64 page fetch (sub_4C4798):
 *                        [u16 header, u8 count, count × UserSimpleInfo]
 *                        fill = sub_4C5051 (group at CUserMap+8, capacity 11)
 *   S→C 24 invite push   §13.4 flag0 shape: [u16 roomNo, u32 roomSessionId,
 *                        str inviterName, str password] — sub_4EA384 shows
 *                        ReceiveInvite; accept validates u16 < slotCount,
 *                        joinable triple, slot.sessionId == u32, then joins
 *                        with the invite password (dialog-path 76).
 *   S→C 78 field map     [u32 count, count×(u32 key, str value)] — sub_649EB8
 *                        clears the dword_8D1790 map first, then inserts each
 *                        pair; the client answers C→S 9 [u32] (first push,
 *                        stage+97 latch) + C→S 82 [empty] (+365 with
 *                        config(25)) — §13.14.
 *
 * UserSimpleInfo entry = sub_4C4D20's read order (wire):
 *   str name, u8, u8, u32, u16, u32, u32, u32, u32, u8, u32,
 *   [config(30): str], u16, u16, u16, [stage-code 120/121: u16]
 *
 * Both client-side conditionals resolve OFF in the lobby context we send in:
 *   - config(30) (CNewConfig sub_654FE8 — absent key → 0) omits the extra
 *     str; a config(30)-on client would desync the tail (no capture settles
 *     the TW default — LOBBY_ROSTER knob, default off).
 *   - sub_6214E5() = stage-code ∈ {120, 121} (sub_62132B) — false in the
 *     lobby, so the trailing u16 is absent.
 *
 * Unnamed fields are pushed 0 except the id-bearing u32s (+80/+188/+232/
 * +236/+260), which all carry the player's sessionId: the binary never names
 * them, and the row-click triple (sub_62BE5E row / sub_62A5A9 sessionId /
 * name) reads one of them — a uniform fill makes any read correct. +80 feeds
 * a table lookup (sub_63812B → sub_61C8CF): a miss just clears the derived
 * string, so a large id is safe.
 */

import type { PayloadWriter } from "./primitives.ts";

export interface RosterEntry {
  /** Server-minted display name (Connection.playerName). */
  name: string;
  /** Server-minted player id (Connection.playerSessionId) — namespace of its own. */
  sessionId: number;
}

/** One UserSimpleInfo record (sub_4C4D20 read order, lobby context). */
export function writeUserSimpleInfo(w: PayloadWriter, entry: RosterEntry): void {
  w.str(entry.name); // +8 name
  w.u8(0); // +32
  w.u8(0); // +44
  w.u32(0); // +56
  w.u16(0); // +68
  w.u32(entry.sessionId); // +80 (+92 = derived table lookup, miss → clear)
  w.u32(entry.sessionId); // +188 (+192 derived)
  w.u32(entry.sessionId); // +232
  w.u32(entry.sessionId); // +236
  w.u8(0); // +248
  w.u32(entry.sessionId); // +260 (config(30) str omitted — see header)
  w.u16(0); // +288
  w.u16(0); // +292
  w.u16(0); // +296
  // sub_6214E5() u16 absent (stage-code 120/121 only)
}

/** S→C 72 — roster page fill. `header` echoes the C→S 64 index; count ≤ 11. */
export function writeId72(w: PayloadWriter, header: number, entries: readonly RosterEntry[]): void {
  w.u16(header);
  w.u8(entries.length);
  for (const entry of entries) writeUserSimpleInfo(w, entry);
}

/** S→C 24 — invite push to the target (§13.4, flag0 channels: no extra bytes). */
export function writeId24(
  w: PayloadWriter,
  roomNo: number,
  roomSessionId: number,
  inviterName: string,
  password: string,
): void {
  w.u16(roomNo);
  w.u32(roomSessionId);
  w.str(inviterName);
  w.str(password);
}

/** One field-map entry (S→C 78): opaque u32 key → display string. */
export interface FieldMapEntry {
  key: number;
  value: string;
}

/** S→C 78 — lobby-state field map (§13.14): the client clears + refills. */
export function writeId78(w: PayloadWriter, entries: readonly FieldMapEntry[]): void {
  w.u32(entries.length);
  for (const e of entries) {
    w.u32(e.key);
    w.str(e.value);
  }
}
