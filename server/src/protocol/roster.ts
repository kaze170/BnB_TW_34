/**
 * Lobby roster + invite push builders (round R, PROTOCOL.md §13.13;
 * round T adds S→C 78, §13.14):
 *
 *   S→C 72 roster page   reply to the C→S 64 page fetch (sub_4C4798):
 *                        [u16 header, u8 count, count × UserSimpleInfo]
 *                        fill = sub_4C5051 (group at CUserMap+8, capacity 11)
 *   S→C 240 group3 list  round BB (§13.13): [u8 count, count × UserSimpleInfo],
 *                        no header/pending — fill sub_4C5168 clears exactly
 *                        3×380-byte slots at obj+8388 then loops the count
 *                        with NO clamp (L175581–175594) → cap at 3 rows here
 *   S→C 24 invite push   §13.4 flag0 shape: [u16 roomNo, u32 roomSessionId,
 *                        str inviterName, str password] — sub_4EA384 shows
 *                        ReceiveInvite; accept validates u16 < slotCount,
 *                        joinable triple, slot.sessionId == u32, then joins
 *                        with the invite password (dialog-path 76).
 *   S→C 328 square list  round Z (§13.17): [u16 count, count × squareRow]
 *                        squareRow = u16 idx, u32 sessionId, UserSimpleInfo,
 *                        [config(13): str, u32], u8, u8, u16, u16, u8,
 *                        u16 (≠0 → u32), accessory(u16, u8, u8, u8, u8, u32,
 *                        u8 — all counts 0), [config(1): u8, (str)] —
 *                        sub_5F08BF (count) → sub_5F08A0 (idx) → sub_5EF80B
 *                        → sub_4C42FB (UserSimpleInfo) + CSlotAccessoryPacket::possible_ctor_or_dtor (0x43801F, accessory);
 *                        client answers C→S 367 [empty] (§13.17).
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
 *     the TW default — CONFIG_30 knob, default off; round BB ships the
 *     on-form with an empty str, content unevidenced).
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
  /** Stable square slot idx (round BY) — emitted by the 328/330 rows; falls
   *  back to the array position when absent (fresh sequential lists). */
  squareIdx?: number;
}

/** One UserSimpleInfo record (sub_4C4D20 read order, lobby context).
 * `cfg30` emits the config(30)-gated `str(+264)` after `u32(+260)` (CONFIG_30=on). */
export function writeUserSimpleInfo(w: PayloadWriter, entry: RosterEntry, cfg30 = false): void {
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
  w.u32(entry.sessionId); // +260
  if (cfg30) w.str(""); // config(30) str(+264) — CONFIG_30=on (content unevidenced)
  w.u16(0); // +288
  w.u16(0); // +292
  w.u16(0); // +296
  // sub_6214E5() u16 absent (stage-code 120/121 only)
}

/** S→C 72 — roster page fill. `header` echoes the C→S 64 index; count ≤ 11. */
export function writeId72(
  w: PayloadWriter,
  header: number,
  entries: readonly RosterEntry[],
  cfg30 = false,
): void {
  w.u16(header);
  w.u8(entries.length);
  for (const entry of entries) writeUserSimpleInfo(w, entry, cfg30);
}

/** S→C 240 — group3 userid list (round BB, §13.13): `[u8 count, count×UserSimpleInfo]`,
 * no header/pending. The client's reader `sub_4C5168` (L175571) clears exactly
 * 3×380-byte slots at obj+8388 and then loops the count **without a clamp** —
 * cap at 3 rows so a larger peer set can never overrun the client's buffer. */
export function writeId240(w: PayloadWriter, entries: readonly RosterEntry[], cfg30 = false): void {
  const rows = entries.slice(0, 3);
  w.u8(rows.length);
  for (const entry of rows) writeUserSimpleInfo(w, entry, cfg30);
}

/** S→C 328 — square player list (round Z, §13.17). Stage-20 occupants. */
export function writeId328(w: PayloadWriter, entries: readonly RosterEntry[], cfg30 = false): void {
  w.u16(entries.length);
  for (let i = 0; i < entries.length; i++) {
    const entry = entries[i]!;
    w.u16(entry.squareIdx ?? i); // idx — square slot (sub_5F08A0 → sub_50D35D
    // lookup; the caller guards `!= nullptr` at L436087 — an absent slot skips
    // the stale-row removal, so sequential server idx 0..n-1 is always safe).
    // Round BY: SQUARE_JOIN=push tracks stable per-occupant idxs (first-free,
    // freed on leave) so the 330 upserts and 331 destroys stay coherent.
    w.u32(entry.sessionId); // v5 → CUser+32 (sub_4C42FB stores it)
    writeUserSimpleInfo(w, entry, cfg30);
    // config(13) [str, u32] omitted — absent key → 0 (same caveat as config(30))
    w.u8(0); // v46 — 6-bit mask
    w.u8(0); // v43 — 5-bit mask
    w.u16(0); // v40 — square grid x (÷40 → cell)
    w.u16(0); // v41 — square grid y
    w.u8(0); // Block — facing bits
    w.u16(0); // v11 = 0 → no trailing u32 (v45)
    // CSlotAccessoryPacket::possible_ctor_or_dtor (0x43801F): prelude + three zero-count lists
    w.u16(0); // discarded prelude
    w.u8(0); // n1 = 0 → no (u8, u16) pairs
    w.u8(0); // n2 = 0 → no (u32 × 3) triples
    w.u8(0);
    w.u8(0);
    w.u32(0);
    w.u8(0); // n3 = 0 → no (u32 × 3) triples
    // config(1) off — u8 [str] omitted
  }
}

/** S→C 330 — square presence upsert (round BY, §13.17): ONE 328 entry with
 * its leading `u16 idx`, no count. Handler sub_5F0878 (L436822) reads the u16
 * and calls the SAME sub_5EF80B the 328 loop uses — destroy+rebuild upsert of
 * the slot (join/refresh semantics); gated by the square-stage flag
 * `this+17244`, same as 328. */
export function writeId330(w: PayloadWriter, entry: RosterEntry, cfg30 = false): void {
  const idx = entry.squareIdx ?? 0;
  w.u16(idx);
  w.u32(entry.sessionId); // v5 → CUser+32 (sub_4C42FB stores it)
  writeUserSimpleInfo(w, entry, cfg30);
  // config(13) [str, u32] omitted — absent key → 0 (same caveat as config(30))
  w.u8(0); // v46 — 6-bit mask
  w.u8(0); // v43 — 5-bit mask
  w.u16(0); // v40 — square grid x (÷40 → cell)
  w.u16(0); // v41 — square grid y
  w.u8(0); // Block — facing bits
  w.u16(0); // v11 = 0 → no trailing u32 (v45)
  // CSlotAccessoryPacket::possible_ctor_or_dtor (0x43801F): prelude + three zero-count lists
  w.u16(0); // discarded prelude
  w.u8(0); // n1 = 0 → no (u8, u16) pairs
  w.u8(0); // n2 = 0 → no (u32 × 3) triples
  w.u8(0);
  w.u8(0);
  w.u32(0);
  w.u8(0); // n3 = 0 → no (u32 × 3) triples
  // config(1) off — u8 [str] omitted
}

/** S→C 331 — square presence removal (round BY, §13.17): `[u16 idx]` only.
 * Handler sub_5EAE0D (L432408) looks the slot up (sub_50D35D), destroys the
 * object, refreshes the map, removes the id from mgr lists and clears the
 * selection when it matched; gated by the square-map flag `this+4311`. */
export function writeId331(w: PayloadWriter, idx: number): void {
  w.u16(idx);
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
