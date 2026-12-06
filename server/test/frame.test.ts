/**
 * Frame + greeting codec tests — byte-exact against the decompile
 * (PROTOCOL.md §3, §5, §6).
 */

import { describe, expect, test } from "bun:test";
import {
  decodeConnectFrame,
  decodeFrameD2,
  decodeFrameD3,
  encodeConnectFrame,
  encodeFrameD2,
  encodeFrameD3,
  peekId,
  stampC2S,
  stampS2C,
} from "../src/protocol/frame.ts";
import { buildGreetingFrame, parseGreetingFrame, stampForRow } from "../src/protocol/greeting.ts";
import { PayloadReader, PayloadWriter } from "../src/protocol/primitives.ts";
import { writeId85, writeId87, writeId88, writeId89 } from "../src/protocol/roomPushes.ts";
import { writeId72, writeId240, writeId328 } from "../src/protocol/roster.ts";

function hex(s: string): Uint8Array {
  const out = new Uint8Array(s.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(s.slice(i * 2, i * 2 + 2), 16);
  return out;
}
function toHex(b: Uint8Array): string {
  return [...b].map((x) => x.toString(16).padStart(2, "0")).join("");
}

describe("stamps", () => {
  test("C→S (client send): (key8+231)^(192+seed)", () => {
    expect(stampC2S(0, 40)).toBe(15); // id0 with key8=0 → original TW B=15
    expect(stampC2S(0, 43)).toBe(12);
    expect(stampC2S(0, 46)).toBe(9);
  });
  test("S→C (server send): (key8+231)^(102+seed)", () => {
    expect(stampS2C(0, 43)).toBe(118); // 231 ^ 145 = 0x76
    expect(stampS2C(0, 46)).toBe(115); // 231 ^ 148 = 0x73
    expect(stampS2C(0, 52)).toBe(125);
  });
});

describe("greeting (connect frame)", () => {
  test("byte-exact frame for row=0, channel=34, key=0, empty name", () => {
    const frame = buildGreetingFrame({ row: 0, channel: 34, key: 0, name: "" });
    expect(toHex(frame)).toBe("69000b0000000022000000000000");
    expect(frame[0]).toBe(105); // B = ((0+231)&0xFF)^142 = 105
  });
  test("client-side parse round-trip", () => {
    const frame = buildGreetingFrame({ row: 7, channel: 31, key: 0x11223344, name: "BnB" });
    const g = parseGreetingFrame(frame);
    expect(g.row).toBe(7);
    expect(g.connectType).toBe(0);
    expect(g.channel).toBe(31);
    expect(g.key).toBe(0x11223344);
    expect(g.name).toBe("BnB");
    expect(g.stamp).toBe(stampForRow(7));
  });
  test("row derivation is an involution of stampForRow", () => {
    for (let row = 0; row <= 15; row++) {
      const B = stampForRow(row);
      expect(((B ^ (102 + 40)) - 231) & 0xff).toBe(row);
    }
  });
  test("connect frame helpers", () => {
    const payload = hex("0000000022000000000000");
    const frame = encodeConnectFrame(payload, 105);
    const back = decodeConnectFrame(frame);
    expect(back.stamp).toBe(105);
    expect(toHex(back.payload)).toBe(toHex(payload));
  });
});

describe("normal frames", () => {
  test("d3 encode is byte-exact (id192, key8=0, seed=43)", () => {
    const w = new PayloadWriter();
    w.id(192);
    w.u8(0);
    const frame = encodeFrameD3(w.bytes(), 0, 43);
    expect(toHex(frame)).toBe("760096ca539612b46f03");
  });
  test("d3 encode is byte-exact (id51, key8=0, seed=52)", () => {
    const w = new PayloadWriter();
    w.id(51);
    w.u8(0);
    const frame = encodeFrameD3(w.bytes(), 0, 52);
    expect(toHex(frame)).toBe("7d0096ca53960d476fcd");
  });
  test("d2 decode accepts a client-style id0 frame (N=4, key8=0, seed=40)", () => {
    const frame = hex("0f00a57b11740922eb51c156211acbef7f9b19ebcc4449");
    const payload = decodeFrameD2(frame, 0, 40);
    expect(peekId(payload)).toBe(0);
    const r = new PayloadReader(payload);
    r.id();
    expect(r.u32()).toBe(0xaabbccdd);
    expect(r.u32()).toBe(0x01020304);
    expect(r.u32()).toBe(0x55667788);
    expect(r.u32()).toBe(0x99aabbcc);
  });
  test("d2 encode → decode round-trip", () => {
    const w = new PayloadWriter();
    w.id(37);
    w.u8(1);
    w.str("hello");
    w.u16(0xbeef);
    const payload = w.bytes();
    for (const seed of [40, 43, 46]) {
      const frame = encodeFrameD2(payload, 7, seed);
      const back = decodeFrameD2(frame, 7, seed);
      expect(toHex(back)).toBe(toHex(payload));
    }
  });
  test("d3 encode → decode round-trip", () => {
    const w = new PayloadWriter();
    w.id(103);
    w.u8(0);
    w.str("chan");
    w.u32(0xdeadbeef);
    const payload = w.bytes();
    const frame = encodeFrameD3(payload, 3, 46);
    const back = decodeFrameD3(frame, 3, 46);
    expect(toHex(back)).toBe(toHex(payload));
  });
  test("stamp mismatch is rejected", () => {
    const frame = encodeFrameD2(hex("a569"), 0, 40);
    frame[0] = frame[0]! ^ 0xff;
    expect(() => decodeFrameD2(frame, 0, 40)).toThrow(/stamp/);
  });
  test("crc mismatch is rejected", () => {
    const frame = encodeFrameD2(hex("a569"), 0, 40);
    frame[frame.length - 1] = frame[frame.length - 1]! ^ 0xff;
    expect(() => decodeFrameD2(frame, 0, 40)).toThrow(/crc/);
  });
});

describe("payload primitives", () => {
  test("masked field round-trip", () => {
    const w = new PayloadWriter();
    w.u8(0);
    w.u16(0xa569);
    w.u32(0x96ca5395);
    const r = new PayloadReader(w.bytes());
    expect(r.u8()).toBe(0);
    expect(r.u16()).toBe(0xa569);
    expect(r.u32()).toBe(0x96ca5395);
  });
  test("str / strX / stream round-trip", () => {
    const w = new PayloadWriter();
    w.str("台灣 test");
    w.strX("secret", 40);
    w.stream(new Uint8Array([1, 2, 3, 4, 5]));
    const r = new PayloadReader(w.bytes());
    expect(r.str()).toBe("台灣 test");
    expect(r.strX(40)).toBe("secret");
    expect([...r.stream()]).toEqual([1, 2, 3, 4, 5]);
  });
  test("id192 masked id bytes", () => {
    const w = new PayloadWriter();
    w.id(192);
    expect(toHex(w.bytes())).toBe("a5a9"); // 192 ^ 0xA569
  });
});

describe("slot-list push builders (PROTOCOL.md §13.7)", () => {
  test("id89 byte-exact: u16 slot + u32 sessionId", () => {
    const w = new PayloadWriter();
    w.id(89);
    writeId89(w, 3, 0x01020304);
    // id 89=0x0059^0xA569, slot 3^0xA569, sessionId^0x96CA5395
    expect(toHex(w.bytes())).toBe("a530a56a97c85091");
  });

  test("id85 round-trip: slot, sessionId, name, 10 zero fields", () => {
    const w = new PayloadWriter();
    w.id(85);
    writeId85(w, 2, 7, "房間 A");
    const r = new PayloadReader(w.bytes());
    expect(r.id()).toBe(85);
    expect(r.u16()).toBe(2);
    expect(r.u32()).toBe(7);
    expect(r.str()).toBe("房間 A");
    expect(r.u8()).toBe(0); // +18 has-password flag
    expect(r.u8()).toBe(0); // +21
    expect(r.u8()).toBe(0); // +27
    expect(r.u16()).toBe(0); // +30
    expect(r.u8()).toBe(0); // +33
    expect(r.u8()).toBe(0); // +36
    expect(r.u8()).toBe(0); // +39
    expect(r.u8()).toBe(0); // +24
    expect(r.u32()).toBe(0); // +45
    expect(r.u8()).toBe(0); // +42
    expect(r.remaining).toBe(0);
  });

  test("id85 has-password flag (+18) toggles with the 5th builder argument", () => {
    const w = new PayloadWriter();
    w.id(85);
    writeId85(w, 9, 4, "Sec", true);
    const r = new PayloadReader(w.bytes());
    expect(r.id()).toBe(85);
    expect(r.u16()).toBe(9);
    expect(r.u32()).toBe(4);
    expect(r.str()).toBe("Sec");
    expect(r.u8()).toBe(1); // +18 → join opens the password dialog (L205152)
    expect(r.u8()).toBe(0); // +21 … remaining zero fields
    expect(r.u8()).toBe(0);
    expect(r.u16()).toBe(0);
    expect(r.u8()).toBe(0);
    expect(r.u8()).toBe(0);
    expect(r.u8()).toBe(0);
    expect(r.u8()).toBe(0);
    expect(r.u32()).toBe(0);
    expect(r.u8()).toBe(0);
    expect(r.remaining).toBe(0);
  });

  test("id87 round-trip: 6×u8 between str and u32 in code order (+18,+21,+33,+36,+39,+24)", () => {
    const w = new PayloadWriter();
    w.id(87);
    writeId87(w, 1, 9, "P", { pwd: 1, a21: 2, a33: 3, a36: 4, a39: 5, a24: 6 }, { u45: 0x11223344, a42: 7 });
    const r = new PayloadReader(w.bytes());
    expect(r.id()).toBe(87);
    expect(r.u16()).toBe(1);
    expect(r.u32()).toBe(9);
    expect(r.str()).toBe("P");
    expect(r.u8()).toBe(1); // +18
    expect(r.u8()).toBe(2); // +21
    expect(r.u8()).toBe(3); // +33
    expect(r.u8()).toBe(4); // +36
    expect(r.u8()).toBe(5); // +39
    expect(r.u8()).toBe(6); // +24
    expect(r.u32()).toBe(0x11223344); // +45
    expect(r.u8()).toBe(7); // +42
    expect(r.remaining).toBe(0);
  });

  test("id88 mask + CODE order: b6 is emitted before b5 (sub_4E4C7C)", () => {
    const w = new PayloadWriter();
    w.id(88);
    writeId88(w, 4, 0x2222, { b0: 9, b5: "R", b6: 7 }); // mask = 0x001|0x020|0x040 = 0x61
    const r = new PayloadReader(w.bytes());
    expect(r.id()).toBe(88);
    expect(r.u16()).toBe(4);
    expect(r.u32()).toBe(0x2222);
    expect(r.u16()).toBe(0x61);
    expect(r.u8()).toBe(9); // b0 → +27
    expect(r.u8()).toBe(7); // b6 → +18 comes NEXT (before b5!)
    expect(r.str()).toBe("R"); // b5 → name
    expect(r.remaining).toBe(0);
  });

  test("id88 b1 (u16+u32) and b8 (str + u8×3 = +18,+24,+21)", () => {
    const w = new PayloadWriter();
    w.id(88);
    writeId88(w, 0, 1, { b1: { u30: 5, u45: 6 }, b8: { name: "N", pwd: 1, u24: 2, u21: 3 } }); // mask 0x102
    const r = new PayloadReader(w.bytes());
    expect(r.id()).toBe(88);
    expect(r.u16()).toBe(0);
    expect(r.u32()).toBe(1);
    expect(r.u16()).toBe(0x102);
    expect(r.u16()).toBe(5); // +30
    expect(r.u32()).toBe(6); // +45
    expect(r.str()).toBe("N");
    expect(r.u8()).toBe(1); // +18
    expect(r.u8()).toBe(2); // +24
    expect(r.u8()).toBe(3); // +21
    expect(r.remaining).toBe(0);
  });
});

describe("roster builders (PROTOCOL.md §13.13, round BB)", () => {
  /** Read one UserSimpleInfo row in sub_4C4D20 wire order; returns the name. */
  function readUSI(r: PayloadReader, cfg30 = false): string {
    const name = r.str();
    r.u8(); // +32
    r.u8(); // +44
    r.u32(); // +56
    r.u16(); // +68
    r.u32(); // +80
    r.u32(); // +188
    r.u32(); // +232
    r.u32(); // +236
    r.u8(); // +248
    r.u32(); // +260
    if (cfg30) expect(r.str()).toBe(""); // config(30) str(+264) — empty, unevidenced
    r.u16(); // +288
    r.u16(); // +292
    r.u16(); // +296
    return name;
  }

  test("id240 byte-exact: u8 count + UserSimpleInfo rows, capped at 3", () => {
    const w = new PayloadWriter();
    w.id(240);
    writeId240(w, [
      { name: "A", sessionId: 1 },
      { name: "B", sessionId: 2 },
      { name: "C", sessionId: 3 },
      { name: "D", sessionId: 4 },
      { name: "E", sessionId: 5 },
    ]);
    const r = new PayloadReader(w.bytes());
    expect(r.id()).toBe(240);
    expect(r.u8()).toBe(3); // reader sub_4C5168 clears 3×380 B with NO clamp → hard cap
    expect(readUSI(r)).toBe("A");
    expect(readUSI(r)).toBe("B");
    expect(readUSI(r)).toBe("C");
    expect(r.remaining).toBe(0);
  });

  test("config(30) form: CONFIG_30=on adds str(+264) after u32(+260) in every id72 row", () => {
    const rows = [{ name: "P", sessionId: 7 }];
    const off = new PayloadWriter();
    off.id(72);
    writeId72(off, 0, rows, false);
    const on = new PayloadWriter();
    on.id(72);
    writeId72(on, 0, rows, true);
    expect(on.bytes().length - off.bytes().length).toBe(2); // empty str = masked u16 len
    const r = new PayloadReader(on.bytes());
    expect(r.id()).toBe(72);
    expect(r.u16()).toBe(0); // header
    expect(r.u8()).toBe(1); // count
    expect(readUSI(r, true)).toBe("P");
    expect(r.remaining).toBe(0);
    // off form stays the absent-key default (existing72 tests cover the full row)
    const ro = new PayloadReader(off.bytes());
    expect(ro.id()).toBe(72);
    expect(ro.u16()).toBe(0);
    expect(ro.u8()).toBe(1);
    expect(readUSI(ro, false)).toBe("P");
    expect(ro.remaining).toBe(0);
  });

  test("config(30) form threads through id328's embedded UserSimpleInfo", () => {
    const rows = [{ name: "Q", sessionId: 9 }];
    const off = new PayloadWriter();
    writeId328(off, rows);
    const on = new PayloadWriter();
    writeId328(on, rows, true);
    expect(on.bytes().length - off.bytes().length).toBe(2);
  });
});
