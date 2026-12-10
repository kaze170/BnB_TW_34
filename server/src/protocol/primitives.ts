/**
 * Packet payload primitives — masked field IO for degree 1–3 payloads
 * (degree 0 = plain, used only by connect frames, see frame.ts / greeting.ts).
 *
 * Wire layouts (PROTOCOL.md §5):
 *   u8/u16/u32 : §4.4 masks
 *   str        : BE16(len ^ 0xA569) + chunk-masked UTF-8 bytes      (sub_720AD0 → sub_722DC0 / read sub_723410)
 *   buf        : chunk-masked bytes, NO length (caller supplies it)  (sub_720B20 → sub_721620 / read sub_720B50)
 *   stream     : BE32(len ^ 0x96CA5395) + chunk-masked bytes        (sub_7216B0 / read sub_722A70 → sub_721BE0)
 *   strX       : BE16(len ^ 0xA569) + xor-cipher(bytes, seed=key)   (sub_720AF0 → sub_722EE0 / read sub_723570)
 *   id         : first field, BE16(id ^ 0xA569)                     (sub_720A60 / read sub_722920)
 *
 * S→C handlers read fields from payload offset 2 (dispatcher consumes the id).
 */

import { chunkMaskRead, chunkMaskWrite, maskU8, maskU16, maskU32, unmaskU8, unmaskU16, unmaskU32 } from "../crypto/masks.ts";
import { xorDecrypt, xorEncrypt } from "../crypto/xor.ts";

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

export class PayloadError extends Error {}

export class PayloadWriter {
  private parts: Uint8Array[] = [];

  id(id: number): this {
    return this.u16(id);
  }

  u8(v: number): this {
    this.parts.push(Uint8Array.of(maskU8(v & 0xff)));
    return this;
  }

  u16(v: number): this {
    const m = maskU16(v & 0xffff);
    this.parts.push(Uint8Array.of((m >>> 8) & 0xff, m & 0xff));
    return this;
  }

  u32(v: number): this {
    const m = maskU32(v >>> 0);
    this.parts.push(Uint8Array.of((m >>> 24) & 0xff, (m >>> 16) & 0xff, (m >>> 8) & 0xff, m & 0xff));
    return this;
  }

  /** String: masked length prefix + chunk-masked bytes. */
  str(s: string): this {
    const bytes = textEncoder.encode(s);
    this.u16(bytes.length);
    this.parts.push(chunkMaskWrite(bytes));
    return this;
  }

  /** Raw buffer: chunk-masked bytes, no length prefix. */
  buf(data: Uint8Array): this {
    this.parts.push(chunkMaskWrite(data));
    return this;
  }

  /** Stream: masked u32 length + chunk-masked bytes. */
  stream(data: Uint8Array): this {
    this.u32(data.length);
    this.parts.push(chunkMaskWrite(data));
    return this;
  }

  /** Keyed string: masked length prefix + XOR-ciphered bytes (seed = key). */
  strX(s: string, key: number): this {
    const bytes = textEncoder.encode(s);
    this.u16(bytes.length);
    this.parts.push(xorEncrypt(bytes, key >>> 0));
    return this;
  }

  raw(data: Uint8Array): this {
    this.parts.push(data);
    return this;
  }

  bytes(): Uint8Array {
    let len = 0;
    for (const p of this.parts) len += p.length;
    const out = new Uint8Array(len);
    let off = 0;
    for (const p of this.parts) {
      out.set(p, off);
      off += p.length;
    }
    return out;
  }
}

export class PayloadReader {
  private data: Uint8Array;
  private pos = 0;

  constructor(data: Uint8Array) {
    this.data = data;
  }

  get cursor(): number {
    return this.pos;
  }

  /** Rewind to an absolute position — speculative two-hypothesis parses. */
  seek(pos: number): void {
    if (pos < 0 || pos > this.data.length) {
      throw new PayloadError(`seek out of bounds: ${pos} not in 0..${this.data.length}`);
    }
    this.pos = pos;
  }

  get remaining(): number {
    return this.data.length - this.pos;
  }

  private need(n: number): void {
    if (this.pos + n > this.data.length) {
      throw new PayloadError(`payload overrun: need ${n} at ${this.pos}, have ${this.remaining}`);
    }
  }

  id(): number {
    return this.u16();
  }

  u8(): number {
    this.need(1);
    const v = unmaskU8(this.data[this.pos]!);
    this.pos += 1;
    return v;
  }

  u16(): number {
    this.need(2);
    const v = unmaskU16((this.data[this.pos]! << 8) | this.data[this.pos + 1]!);
    this.pos += 2;
    return v;
  }

  u32(): number {
    this.need(4);
    const v = unmaskU32(
      ((this.data[this.pos]! << 24) | (this.data[this.pos + 1]! << 16) | (this.data[this.pos + 2]! << 8) | this.data[this.pos + 3]!) >>> 0,
    );
    this.pos += 4;
    return v;
  }

  str(): string {
    const len = this.u16();
    this.need(len);
    const wire = this.data.subarray(this.pos, this.pos + len);
    this.pos += len;
    return textDecoder.decode(chunkMaskRead(wire));
  }

  /** Buffer of n raw (chunk-masked) bytes. */
  buf(n: number): Uint8Array {
    this.need(n);
    const wire = this.data.subarray(this.pos, this.pos + n);
    this.pos += n;
    return chunkMaskRead(wire);
  }

  /** Stream: masked u32 length + chunk-masked bytes. */
  stream(): Uint8Array {
    const len = this.u32();
    return this.buf(len);
  }

  /** Keyed string (seed = key). */
  strX(key: number): string {
    const len = this.u16();
    this.need(len);
    const wire = this.data.subarray(this.pos, this.pos + len);
    this.pos += len;
    return textDecoder.decode(xorDecrypt(wire, key >>> 0));
  }

  raw(n: number): Uint8Array {
    this.need(n);
    const out = this.data.subarray(this.pos, this.pos + n);
    this.pos += n;
    return out;
  }
}
