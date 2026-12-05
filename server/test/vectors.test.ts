/**
 * Byte-exact crypto vectors — generated from a Python reference implementation
 * that mirrors CA.exe's decompiled routines (see PROTOCOL.md §4).
 */

import { describe, expect, test } from "bun:test";
import { crc8, crc32 } from "../src/crypto/crc.ts";
import { chunkMaskRead, chunkMaskWrite } from "../src/crypto/masks.ts";
import { sboxDecode, sboxEncode } from "../src/crypto/sboxTable.ts";
import { xorDecrypt, xorEncrypt } from "../src/crypto/xor.ts";

function hex(s: string): Uint8Array {
  const out = new Uint8Array(s.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(s.slice(i * 2, i * 2 + 2), 16);
  return out;
}
function toHex(b: Uint8Array): string {
  return [...b].map((x) => x.toString(16).padStart(2, "0")).join("");
}

describe("xor cipher (sub_720F10 / sub_720FB0)", () => {
  const vectors: Array<[string, string, number, string]> = [
    ["empty", "", 40, ""],
    ["one", "41", 40, "f5"],
    ["three", "616263", 43, "d67f56"],
    ["four", "61626364", 40, "d57f5637"],
    ["five", "68656c6c6f", 46, "da78593f07"],
    ["len13", "30313233343536373839616263", 40, "842c0760d5746eebe2cfc8de5b"],
    ["id0payload", "a56987db4284b4e871b7a5f960a6d28e17d1", 40, "1174b288369d59dcddf08e9a1a06a2507777"],
  ];
  for (const [name, plain, seed, cipher] of vectors) {
    test(`encrypt ${name}`, () => {
      expect(toHex(xorEncrypt(hex(plain), seed))).toBe(cipher);
    });
    test(`decrypt ${name}`, () => {
      expect(toHex(xorDecrypt(hex(cipher), seed))).toBe(plain);
    });
  }

  test("round-trip lengths 0..257, several seeds", () => {
    for (const seed of [40, 43, 46, 1000, 0xffffffff]) {
      for (let len = 0; len <= 257; len++) {
        const plain = new Uint8Array(len);
        for (let i = 0; i < len; i++) plain[i] = (i * 7 + 3) & 0xff;
        expect(toHex(xorDecrypt(xorEncrypt(plain, seed), seed))).toBe(toHex(plain));
      }
    }
  });
});

describe("CRC (sub_6F2360/6F2400/6F24F0/6F2590)", () => {
  test("crc8 vectors", () => {
    expect(crc8(hex("313233343536373839"), 0)).toBe(244);
    expect(crc8(hex("313233343536373839"), 40)).toBe(56);
    expect(crc8(new Uint8Array(0), 40)).toBe(40);
  });
  test("crc32 vectors", () => {
    expect(crc32(hex("313233343536373839"), 0)).toBe(2309065087);
    expect(crc32(hex("313233343536373839"), 40)).toBe(950233958);
  });
});

describe("masks (sub_6F2900 / sub_6F2AB0)", () => {
  const vectors: Array<[string, string, string]> = [
    ["len1", "01", "5b"],
    ["len2", "0203", "a66b"],
    ["len3", "040506", "a06d5c"],
    ["len4", "0708090a", "9cc35b92"],
    ["len5", "0b0c0d0e0f", "98c75f9e55"],
    ["len7", "00010203040506", "95c85295a06d5c"],
    ["len8", "0001020304050607", "95c8529591cc5691"],
  ];
  for (const [name, src, masked] of vectors) {
    test(`chunk write ${name}`, () => {
      expect(toHex(chunkMaskWrite(hex(src)))).toBe(masked);
    });
    test(`chunk read ${name}`, () => {
      expect(toHex(chunkMaskRead(hex(masked)))).toBe(src);
    });
  }
  test("round-trip 0..64", () => {
    for (let len = 0; len <= 64; len++) {
      const b = new Uint8Array(len);
      for (let i = 0; i < len; i++) b[i] = (i * 5 + 11) & 0xff;
      expect(toHex(chunkMaskRead(chunkMaskWrite(b)))).toBe(toHex(b));
      expect(toHex(chunkMaskWrite(chunkMaskRead(b)))).toBe(toHex(b));
    }
  });
});

describe("sbox (file 0x4CE480)", () => {
  test("row0 first bytes", () => {
    expect(sboxEncode(0, 0)).toBe(0x00);
    expect(sboxEncode(0, 1)).toBe(0x01);
    expect(sboxEncode(0, 2)).toBe(0x29);
    expect(sboxEncode(0, 3)).toBe(0x23);
    expect(sboxDecode(0, 0x00)).toBe(0x00);
    expect(sboxDecode(0, 0x29)).toBe(0x02); // ENC[0][2] = 0x29
  });
  test("encode/decode are inverses for keys 0..15", () => {
    for (let k = 0; k <= 15; k++) {
      for (let v = 0; v < 256; v += 17) {
        expect(sboxDecode(k, sboxEncode(k, v))).toBe(v);
      }
    }
  });
  test("key range is 0..15", () => {
    expect(() => sboxEncode(16, 0)).toThrow(RangeError);
  });
});
