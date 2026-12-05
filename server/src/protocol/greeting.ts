/**
 * Greeting (S→C connect frame) — exact layout from sub_66163D (PROTOCOL.md §6).
 *
 * payload (plain except payload[0]):
 *   off 0 : u8  connect type — S-boxed with row; must decode to 0
 *   off 1 : u16 A           — unused on success (server sends 0)
 *   off 3 : u16 channel     — must equal the client's sub_62EE5B() on the startup path (34 for TW bit8);
 *                             never 0xFFFF / 0xFFFE (error returns)
 *   off 5 : u32 key         — key8 = key & 0xFF is used in every later stamp
 *   off 9 : u16 len + string — server name (empty allowed)
 *   (no trailing byte → client takes the short branch: degree 3 + key set)
 *
 * Stamp byte B is FREE (byte120 == 0 → no verify): the client derives
 *   row = (u8)((B ^ (102 + 40)) - 231) = (B ^ 142) - 231   (mod 256)
 * so the server picks row ∈ 0..15 and sets B = ((row + 231) & 0xFF) ^ 142.
 * payload[0] = ENC[256*row + 0] (S-box encode of connect type 0).
 */

import { sboxDecode, sboxEncode } from "../crypto/sboxTable.ts";
import { encodeConnectFrame } from "./frame.ts";

export interface GreetingConfig {
  /** S-box row 0..15 (table key range). */
  row: number;
  /** Channel number the client expects (sub_62EE5B): 34 for TW config bit8, 31 for bit64. */
  channel: number;
  /** Session key u32; key8 = key & 0xFF feeds all stamps. */
  key: number;
  /** Server display name (plain string). */
  name: string;
  /** Field A (unused by the client on success). */
  a?: number;
}

/** Derive the greeting stamp byte B from the chosen row (inverse of the client's derive). */
export function stampForRow(row: number): number {
  if (row < 0 || row > 15) throw new RangeError("greeting row must be 0..15");
  return ((row + 231) & 0xff) ^ 142;
}

export function buildGreetingPayload(cfg: GreetingConfig): Uint8Array {
  const { row, channel, key, name } = cfg;
  const a = cfg.a ?? 0;
  const nameBytes = new TextEncoder().encode(name);
  const out = new Uint8Array(1 + 2 + 2 + 4 + 2 + nameBytes.length);
  out[0] = sboxEncode(row, 0);
  out[1] = (a >>> 8) & 0xff;
  out[2] = a & 0xff;
  out[3] = (channel >>> 8) & 0xff;
  out[4] = channel & 0xff;
  out[5] = (key >>> 24) & 0xff;
  out[6] = (key >>> 16) & 0xff;
  out[7] = (key >>> 8) & 0xff;
  out[8] = key & 0xff;
  out[9] = (nameBytes.length >>> 8) & 0xff;
  out[10] = nameBytes.length & 0xff;
  out.set(nameBytes, 11);
  return out;
}

export function buildGreetingFrame(cfg: GreetingConfig): Uint8Array {
  return encodeConnectFrame(buildGreetingPayload(cfg), stampForRow(cfg.row));
}

export interface ParsedGreeting {
  stamp: number;
  row: number;
  connectType: number;
  a: number;
  channel: number;
  key: number;
  name: string;
}

/**
 * Parse a greeting frame the way the client does (test client-sim):
 * derive row from the stamp, S-box-decode payload[0], read plain fields.
 */
export function parseGreetingFrame(frame: Uint8Array): ParsedGreeting {
  if (frame.length < 3) throw new Error("greeting too short");
  const stamp = frame[0]!;
  const p = (frame[1]! << 8) | frame[2]!;
  if (frame.length !== p + 3) throw new Error("greeting length mismatch");
  const payload = frame.subarray(3);
  if (payload.length < 11) throw new Error("greeting payload too short");
  // client: row = (u8)((B ^ (102 + 40)) - 231)
  const row = ((stamp ^ (102 + 40)) - 231) & 0xff;
  if (row > 15) throw new Error(`derived s-box row out of range: ${row}`);
  const connectType = sboxDecode(row, payload[0]!);
  const a = (payload[1]! << 8) | payload[2]!;
  const channel = (payload[3]! << 8) | payload[4]!;
  const key = ((payload[5]! << 24) | (payload[6]! << 16) | (payload[7]! << 8) | payload[8]!) >>> 0;
  const nameLen = (payload[9]! << 8) | payload[10]!;
  if (payload.length < 11 + nameLen) throw new Error("greeting name truncated");
  const name = new TextDecoder().decode(payload.subarray(11, 11 + nameLen));
  if (payload.length > 11 + nameLen) throw new Error("unexpected trailing greeting bytes (extended form not sent by this server)");
  return { stamp, row, connectType, a, channel, key, name };
}
