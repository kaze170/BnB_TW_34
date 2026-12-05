/**
 * XOR payload cipher — exact port of sub_720F10 (encrypt) / sub_720FB0 (decrypt).
 *
 * All dwords are little-endian in memory; arithmetic mod 2^32.
 *   STEP = 0x63CAACE3,  K0 = seed ^ 0x53351D9C
 *   enc: out[0] = K0 ^ in[0]; for i>=1: k -= STEP; out[i] = k ^ in[i] ^ in[i-1]
 *        tail bytes: in ^ ((tailBase >>> 8j) & 0xFF), tailBase = plaintext last full dword (or K0 if n == 0)
 *   dec: mirror — out[i] = k ^ out[i-1] ^ in[i]; tailBase = decrypted last dword (or K0)
 * Round-trip verified for lengths 0..257 and several seeds (see test/vectors.test.ts).
 */

const STEP = 0x63caace3;
const K_INIT = 0x53351d9c;

function readU32LE(d: Uint8Array, i: number): number {
  return (d[i]! | (d[i + 1]! << 8) | (d[i + 2]! << 16) | (d[i + 3]! << 24)) >>> 0;
}

function writeU32LE(d: Uint8Array, i: number, v: number): void {
  d[i] = v & 0xff;
  d[i + 1] = (v >>> 8) & 0xff;
  d[i + 2] = (v >>> 16) & 0xff;
  d[i + 3] = (v >>> 24) & 0xff;
}

export function xorEncrypt(plain: Uint8Array, seed: number): Uint8Array {
  const n = plain.length >> 2;
  const tail = plain.length & 3;
  const out = new Uint8Array(plain.length);
  let k = (seed ^ K_INIT) >>> 0;
  let tailBase: number;
  if (n > 0) {
    let prev = readU32LE(plain, 0);
    writeU32LE(out, 0, (k ^ prev) >>> 0);
    for (let i = 1; i < n; i++) {
      k = (k - STEP) >>> 0;
      const cur = readU32LE(plain, i * 4);
      writeU32LE(out, i * 4, (k ^ cur ^ prev) >>> 0);
      prev = cur;
    }
    tailBase = prev;
  } else {
    tailBase = k;
  }
  for (let j = 0; j < tail; j++) {
    out[n * 4 + j] = plain[n * 4 + j]! ^ ((tailBase >>> (8 * j)) & 0xff);
  }
  return out;
}

export function xorDecrypt(cipher: Uint8Array, seed: number): Uint8Array {
  const n = cipher.length >> 2;
  const tail = cipher.length & 3;
  const out = new Uint8Array(cipher.length);
  let k = (seed ^ K_INIT) >>> 0;
  let tailBase: number;
  if (n > 0) {
    const c0 = readU32LE(cipher, 0);
    const p0 = (k ^ c0) >>> 0;
    writeU32LE(out, 0, p0);
    let prev = p0;
    for (let i = 1; i < n; i++) {
      k = (k - STEP) >>> 0;
      const ci = readU32LE(cipher, i * 4);
      const pi = (k ^ prev ^ ci) >>> 0;
      writeU32LE(out, i * 4, pi);
      prev = pi;
    }
    tailBase = prev;
  } else {
    tailBase = k;
  }
  for (let j = 0; j < tail; j++) {
    out[n * 4 + j] = cipher[n * 4 + j]! ^ ((tailBase >>> (8 * j)) & 0xff);
  }
  return out;
}
