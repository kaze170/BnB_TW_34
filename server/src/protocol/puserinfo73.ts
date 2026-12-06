/**
 * S→C 73 PUserInfoResult body (round S, PROTOCOL.md §13.3) — byte-exact
 * against the client reader `sub_4374A5` (CA.exe L55956-56047):
 *
 *   u32 present        stop-if-0 (0 → NotRegisteredId box, sub_4DDDCB)
 *   u32 a7             1 = MyPage dialog (CMyPageDialog ctor), 0 = UserPage
 *   [a7==1] u8 a8      session slot (dword_8D1934 registry index; TW solo = 0;
 *                      stored CMyPageDialog+30992, echoed in C→S 293/68/296)
 *   str a17            MyPage nickname (≤12 — minted Player{n} fits)
 *   u8 a35             gender
 *   str a109           birthday / avatar tail
 *   str a103           status text (a102 = content-visible gate for it)
 *   u8 a102            content-visible flag
 *   [config(4) str a78]  omitted = absent key → 0 (default config)
 *   u32×6 a36,a37,a38,a41,a42,a43      counters
 *   u8  byte@345       unread (flag byte)
 *   u32 a87, str a88, u16 a94, str a95  couple block
 *   u32 a101, u32 a46, u8 a47           misc
 *   u32×7 a48..a54     counters
 *   [config(8) ×10 {u32,u8,u32}]        omitted = absent key → 0
 *   u32 a39, u32 a40, str a115, u16 a121
 *   str a11            id/name key (session-list lookup sub_662852, UserPage
 *                      name line +3928, payload of auto C→S 292)
 *   str a23, str a29   avatar/misc strings
 *   u32×4 a44,a45,a84,a85, u8 a86
 *   u32 a122           0 → the a123..a126 stats block is NOT on the wire
 *   u32 a10, u32 a127, u8 a128, str a129, u32 a135, str a136, str a142
 *   [config(30) u32 a149, u32 a150]     omitted = absent key → 0
 *
 * Fill policy (round S): every unnamed numeric field 0, every unnamed str
 * "" — the dialog branches only read present / a7 / a8 / a17 / a11 /
 * a102+a103 (§13.3 consumer table). a122=0 skips the stats block, so a
 * short body is complete for the default client config.
 */

import type { PayloadWriter } from "./primitives.ts";

export interface Profile73 {
  /** MyPage (1) / UserPage (0) discriminator — 1 only for the querying connection itself. */
  a7: 0 | 1;
  /** Session slot (peers insertion order) — present only on the wire when a7 === 1. */
  a8: number;
  /** Queried player name — a17 (MyPage nickname) and a11 (id/name key + 292 payload). */
  key: string;
}

/** One full S→C 73 body (config(4)/config(8)/config(30) blocks omitted — absent key). */
export function writeId73(w: PayloadWriter, p: Profile73): void {
  w.u32(1); // present ≠ 0 → sub_4DDDCB continues into the dialog branch
  w.u32(p.a7);
  if (p.a7 === 1) w.u8(p.a8);
  w.str(p.key); // a17 MyPage nickname
  w.u8(0); // a35 gender
  w.str(""); // a109
  w.str(""); // a103 status text
  w.u8(0); // a102 content-visible (MyPage shows via a7==1 regardless)
  // config(4) str a78 omitted
  w.u32(0); // a36
  w.u32(0); // a37
  w.u32(0); // a38
  w.u32(0); // a41
  w.u32(0); // a42
  w.u32(0); // a43
  w.u8(0); // byte@345
  w.u32(0); // a87
  w.str(""); // a88
  w.u16(0); // a94
  w.str(""); // a95
  w.u32(0); // a101
  w.u32(0); // a46
  w.u8(0); // a47
  w.u32(0); // a48
  w.u32(0); // a49
  w.u32(0); // a50
  w.u32(0); // a51
  w.u32(0); // a52
  w.u32(0); // a53
  w.u32(0); // a54
  // config(8) ×10 {u32,u8,u32} omitted
  w.u32(0); // a39
  w.u32(0); // a40
  w.str(""); // a115
  w.u16(0); // a121
  w.str(p.key); // a11 id/name key (292 payload / UserPage name line)
  w.str(""); // a23
  w.str(""); // a29
  w.u32(0); // a44
  w.u32(0); // a45
  w.u32(0); // a84
  w.u32(0); // a85
  w.u8(0); // a86
  w.u32(0); // a122 = 0 → a123..a126 stats block absent from the wire
  w.u32(0); // a10
  w.u32(0); // a127
  w.u8(0); // a128
  w.str(""); // a129
  w.u32(0); // a135
  w.str(""); // a136
  w.str(""); // a142
  // config(30) a149/a150 omitted
}

/** present=0 miss answer — the client's evidenced NotRegisteredId box (§13.3). */
export function writeId73Miss(w: PayloadWriter): void {
  w.u32(0);
}
