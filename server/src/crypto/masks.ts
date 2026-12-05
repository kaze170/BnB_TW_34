/**
 * Field masks and the chunk mask — exact ports of the client's mask family
 * (degree 1–3 readers/writers; degree 0 is plain, see protocol/primitives.ts).
 *
 * Field masks (value-level):
 *   u8  : b ^ 0x5A                        (write sub_6F2830 / read sub_6F29C0)
 *   u16 : BE16(v ^ 0xA569)                (write sub_6F2840 / read sub_6F29D0)
 *   u32 : BE32(v ^ 0x96CA5395)            (write sub_6F2860 / read sub_6F29F0)
 *   u64 : low dword ^ 0x71B18589          (write sub_6F2890 / read sub_6F2A20) — rare
 *
 * Chunk mask (byte-level, greedy4/2/1 chunks — sub_6F2900 write / sub_6F2AB0 read):
 *   write chunk: LE-read ^ mask → BE-write
 *   read  chunk: BE-read ^ mask → LE-store
 *   i.e. write(4) = reverse4(src) ^ [0x96,0xCA,0x53,0x95],  read(4) = reverse4(w) ^ [0x95,0x53,0xCA,0x96]
 *        write(2) = [src1^0xA5, src0^0x69],                 read(2)  = [w1^0x69, w0^0xA5]
 *        (1)      = b ^ 0x5A (both directions)
 *   Chunking: as long as >=4 bytes remain → 4-byte chunk; then a 2-byte chunk if >=2 remain; then 1-byte.
 *   NOTE: write and read are DIFFERENT functions (each is the other's inverse).
 */

export function maskU8(b: number): number {
  return b ^ 0x5a;
}
export function unmaskU8(b: number): number {
  return b ^ 0x5a;
}
export function maskU16(v: number): number {
  return (v ^ 0xa569) & 0xffff;
}
export function unmaskU16(v: number): number {
  return (v ^ 0xa569) & 0xffff;
}
export function maskU32(v: number): number {
  return (v ^ 0x96ca5395) >>> 0;
}
export function unmaskU32(v: number): number {
  return (v ^ 0x96ca5395) >>> 0;
}

function chunkCount(len: number): { dwords: number; tail: number } {
  const dwords = len >> 2;
  const tail = len & 3;
  return { dwords, tail };
}

/** Chunk-mask write direction (client serialize): LE-read ^ mask → BE-write. */
export function chunkMaskWrite(src: Uint8Array): Uint8Array {
  const out = new Uint8Array(src.length);
  const { dwords, tail } = chunkCount(src.length);
  for (let c = 0; c < dwords; c++) {
    const i = c * 4;
    const v = (src[i]! | (src[i + 1]! << 8) | (src[i + 2]! << 16) | (src[i + 3]! << 24)) >>> 0;
    const m = (v ^ 0x96ca5395) >>> 0;
    out[i] = (m >>> 24) & 0xff;
    out[i + 1] = (m >>> 16) & 0xff;
    out[i + 2] = (m >>> 8) & 0xff;
    out[i + 3] = m & 0xff;
  }
  let i = dwords * 4;
  if (tail >= 2) {
    const v = src[i]! | (src[i + 1]! << 8);
    const m = (v ^ 0xa569) & 0xffff;
    out[i] = (m >>> 8) & 0xff;
    out[i + 1] = m & 0xff;
    i += 2;
  }
  if (tail === 1 || tail === 3) {
    out[i] = src[i]! ^ 0x5a;
  }
  return out;
}

/** Chunk-mask read direction (client parse): BE-read ^ mask → LE-store. */
export function chunkMaskRead(wire: Uint8Array): Uint8Array {
  const out = new Uint8Array(wire.length);
  const { dwords, tail } = chunkCount(wire.length);
  for (let c = 0; c < dwords; c++) {
    const i = c * 4;
    const v = (wire[i]! << 24) | (wire[i + 1]! << 16) | (wire[i + 2]! << 8) | wire[i + 3]!;
    const m = (v ^ 0x96ca5395) >>> 0;
    out[i] = m & 0xff;
    out[i + 1] = (m >>> 8) & 0xff;
    out[i + 2] = (m >>> 16) & 0xff;
    out[i + 3] = (m >>> 24) & 0xff;
  }
  let i = dwords * 4;
  if (tail >= 2) {
    const v = (wire[i]! << 8) | wire[i + 1]!;
    const m = (v ^ 0xa569) & 0xffff;
    out[i] = m & 0xff;
    out[i + 1] = (m >>> 8) & 0xff;
    i += 2;
  }
  if (tail === 1 || tail === 3) {
    out[i] = wire[i]! ^ 0x5a;
  }
  return out;
}
