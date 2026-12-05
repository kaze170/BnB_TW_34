/**
 * CRC8 (poly 0x07, MSB-first) and CRC32 (poly 0x04C11DB7, MSB-first) —
 * exact equivalents of the client's runtime-built tables:
 *   CRC8:  sub_6F24F0 (builder, 9-bit 0x107 doublings) / sub_6F2590 (compute: crc = table[crc ^ b], init = seed & 0xFF)
 *   CRC32: sub_6F2360 (builder) / sub_6F2400 (compute: crc = table[b ^ HIBYTE(crc)] ^ (crc << 8), init = seed)
 * Both builders were verified (256/256 entries) against the standard tables.
 * CRC8 covers the PLAINTEXT payload of d2/d3 frames; CRC32 is only used by unused d1 frames.
 */

function buildCrc8Table(): Uint8Array {
  const t = new Uint8Array(256);
  for (let i = 0; i < 256; i++) {
    let v = i;
    for (let b = 0; b < 8; b++) v = v & 0x80 ? ((v << 1) ^ 0x07) & 0xff : (v << 1) & 0xff;
    t[i] = v;
  }
  return t;
}

function buildCrc32Table(): Uint32Array {
  const t = new Uint32Array(256);
  for (let i = 0; i < 256; i++) {
    let v = i << 24;
    for (let b = 0; b < 8; b++) v = v & 0x80000000 ? ((v << 1) ^ 0x04c11db7) >>> 0 : (v << 1) >>> 0;
    t[i] = v >>> 0;
  }
  return t;
}

const CRC8_TABLE = buildCrc8Table();
const CRC32_TABLE = buildCrc32Table();

/** CRC8 over data; init = seed & 0xFF (client: sub_6F2590). */
export function crc8(data: Uint8Array, init: number): number {
  let crc = init & 0xff;
  for (let i = 0; i < data.length; i++) crc = CRC8_TABLE[crc ^ data[i]!]!;
  return crc;
}

/** CRC32 over data; init = seed (u32, no pre/post inversion) — client: sub_6F2400. */
export function crc32(data: Uint8Array, init: number): number {
  let crc = init >>> 0;
  for (let i = 0; i < data.length; i++) crc = (CRC32_TABLE[(crc >>> 24) ^ data[i]!]! ^ ((crc << 8) >>> 0)) >>> 0;
  return crc >>> 0;
}
