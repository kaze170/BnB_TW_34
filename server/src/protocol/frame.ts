/**
 * TCP frame codec — exact ports of the client's frame layer (PROTOCOL.md §3).
 *
 * Connect frames (greeting, degree 0):
 *   [0] stamp B (free) | [1..2] BE16 P (plain) | [3..] payload, T = P + 3
 *   Only payload[0] (connect type) is S-boxed; no CRC.
 *
 * Normal frames C→S (degree 2, what the client SENDS), T = P + 5:
 *   [0] stamp = (key8+231) ^ (192 + seed)   | [1] unused
 *   [2..3] BE16(P) ^ 0xA569 | [4..T-2] xor(payload, seed) | [T-1] crc8(payload, seed & 0xFF)
 *
 * Normal frames S→C (degree 3, what the client EXPECTS), T = P + 7:
 *   [0] stamp = (key8+231) ^ (102 + seed)   | [1] unused (0)
 *   [2..5] BE32(P) ^ 0x96CA5395 | [6..T-2] xor(payload, seed) | [T-1] crc8(payload, seed & 0xFF)
 *
 * Seeds advance +3 after every frame in that direction; the greeting consumes one
 * server-send increment (sendSeed 40 → 43) and one client-recv increment.
 *
 * The server: encodes connect (greeting), decodes d2 (recv), encodes d3 (send).
 * The test client-sim uses the mirrored sides (decode connect, encode d2, decode d3).
 */

import { crc8 } from "../crypto/crc.ts";
import { unmaskU16, unmaskU32 } from "../crypto/masks.ts";
import { xorDecrypt, xorEncrypt } from "../crypto/xor.ts";

export const MAX_FRAME = 0x1fffe;

export class FrameError extends Error {}

const MASK16 = 0xa569;
const MASK32 = 0x96ca5395;

function be16(v: number): [number, number] {
  return [(v >>> 8) & 0xff, v & 0xff];
}
function be32(v: number): [number, number, number, number] {
  return [(v >>> 24) & 0xff, (v >>> 16) & 0xff, (v >>> 8) & 0xff, v & 0xff];
}

/** Client send stamp (sub_724FA0): (key8 + 231) ^ (192 + sendSeed). */
export function stampC2S(key8: number, seed: number): number {
  return ((key8 + 231) ^ (192 + seed)) & 0xff;
}

/** Server send stamp / client recv expectation (sub_724F30): (key8 + 231) ^ (102 + seed). */
export function stampS2C(key8: number, seed: number): number {
  return ((key8 + 231) ^ (102 + seed)) & 0xff;
}

/** Connect (greeting) frame: stamp byte + plain BE16 length + payload. */
export function encodeConnectFrame(payload: Uint8Array, stamp: number): Uint8Array {
  if (payload.length + 3 > MAX_FRAME) throw new FrameError("connect frame too large");
  const out = new Uint8Array(payload.length + 3);
  out[0] = stamp & 0xff;
  out[1] = (payload.length >>> 8) & 0xff;
  out[2] = payload.length & 0xff;
  out.set(payload, 3);
  return out;
}

/** Parse a complete connect frame (greeting as seen by the test client-sim). */
export function decodeConnectFrame(frame: Uint8Array): { stamp: number; payload: Uint8Array } {
  if (frame.length < 3) throw new FrameError("connect frame too short");
  const p = (frame[1]! << 8) | frame[2]!;
  if (frame.length !== p + 3) throw new FrameError("connect frame length mismatch");
  return { stamp: frame[0]!, payload: frame.subarray(3) };
}

/** Encode a d2 frame (client → server direction). */
export function encodeFrameD2(payload: Uint8Array, key8: number, seed: number): Uint8Array {
  const p = payload.length;
  const t = p + 5;
  if (t > MAX_FRAME) throw new FrameError("frame too large");
  const out = new Uint8Array(t);
  out[0] = stampC2S(key8, seed);
  out[1] = 0;
  const len = (p ^ MASK16) & 0xffff;
  out[2] = (len >>> 8) & 0xff;
  out[3] = len & 0xff;
  out.set(xorEncrypt(payload, seed), 4);
  out[t - 1] = crc8(payload, seed & 0xff);
  return out;
}

/** Encode a d3 frame (server → client direction). */
export function encodeFrameD3(payload: Uint8Array, key8: number, seed: number): Uint8Array {
  const p = payload.length;
  const t = p + 7;
  if (t > MAX_FRAME) throw new FrameError("frame too large");
  const out = new Uint8Array(t);
  out[0] = stampS2C(key8, seed);
  out[1] = 0;
  const len = (p ^ MASK32) >>> 0;
  out.set(be32(len), 2);
  out.set(xorEncrypt(payload, seed), 6);
  out[t - 1] = crc8(payload, seed & 0xff);
  return out;
}

/**
 * Decode a d2 frame (server side). Verifies stamp, length, CRC; returns plaintext payload.
 * Throws FrameError on any mismatch (caller should drop the connection).
 */
export function decodeFrameD2(frame: Uint8Array, key8: number, seed: number): Uint8Array {
  if (frame.length < 5) throw new FrameError("d2 frame too short");
  const p = unmaskU16((frame[2]! << 8) | frame[3]!);
  const t = p + 5;
  if (t > MAX_FRAME) throw new FrameError("frame too large");
  if (frame.length !== t) throw new FrameError("d2 frame length mismatch");
  const expected = stampC2S(key8, seed);
  if (frame[0] !== expected) throw new FrameError(`bad stamp: got ${frame[0]}, want ${expected}`);
  const payload = xorDecrypt(frame.subarray(4, t - 1), seed);
  const crc = crc8(payload, seed & 0xff);
  if (frame[t - 1] !== crc) throw new FrameError(`bad crc8: got ${frame[t - 1]}, want ${crc}`);
  return payload;
}

/** Decode a d3 frame (test client-sim side): verify stamp + CRC, decrypt. */
export function decodeFrameD3(frame: Uint8Array, key8: number, seed: number): Uint8Array {
  if (frame.length < 7) throw new FrameError("d3 frame too short");
  const p = unmaskU32(((frame[2]! << 24) | (frame[3]! << 16) | (frame[4]! << 8) | frame[5]!) >>> 0);
  const t = p + 7;
  if (t > MAX_FRAME) throw new FrameError("frame too large");
  if (frame.length !== t) throw new FrameError("d3 frame length mismatch");
  const expected = stampS2C(key8, seed);
  if (frame[0] !== expected) throw new FrameError(`bad stamp: got ${frame[0]}, want ${expected}`);
  const payload = xorDecrypt(frame.subarray(6, t - 1), seed);
  const crc = crc8(payload, seed & 0xff);
  if (frame[t - 1] !== crc) throw new FrameError(`bad crc8: got ${frame[t - 1]}, want ${crc}`);
  return payload;
}

/** Extract the masked packet id from a decrypted payload (first u16, no cursor side effects). */
export function peekId(payload: Uint8Array): number {
  if (payload.length < 2) throw new FrameError("payload too short for id");
  return unmaskU16((payload[0]! << 8) | payload[1]!);
}
