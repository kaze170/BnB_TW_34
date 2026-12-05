/**
 * Minimal client simulator — mirrors CA.exe's connect/login behavior
 * (PROTOCOL.md §2, §6): parses the greeting with the client's own derivation,
 * sends id0 as a d2 frame, verifies every S→C d3 frame (stamp + crc8 + decrypt)
 * with the client's expectations.
 */

import { decodeFrameD3, encodeFrameD2 } from "../src/protocol/frame.ts";
import { parseGreetingFrame, type ParsedGreeting } from "../src/protocol/greeting.ts";
import { PayloadReader, PayloadWriter } from "../src/protocol/primitives.ts";

export interface ReceivedPacket {
  id: number;
  reader: PayloadReader;
  raw: Uint8Array;
}

export class ClientSim {
  greeting!: ParsedGreeting;
  key8 = 0;
  sendSeed = 40;
  recvSeed = 40; // set to 43 once the greeting is processed
  private sock: Bun.Socket | null = null;
  private recvBuf = new Uint8Array(0);
  private waiters: Array<() => void> = [];
  private done = false;
  private failure: Error | null = null;
  private gotGreeting = false;
  private pendingFrames: Uint8Array[] = [];

  async connect(hostname: string, port: number): Promise<ParsedGreeting> {
    const sock = await Bun.connect({
      hostname,
      port,
      socket: {
        data: (_s, data) => this.onData(data),
        close: () => {
          this.done = true;
          this.wake();
        },
        error: (_s, err) => {
          this.failure = err;
          this.done = true;
          this.wake();
        },
      },
    });
    this.sock = sock;
    // Greeting is the first (and only connect-direction) frame.
    const frame = await this.nextFrame();
    this.greeting = parseGreetingFrame(frame);
    if (this.greeting.connectType !== 0) throw new Error(`greeting connect type ${this.greeting.connectType} != 0`);
    if (this.greeting.channel === 0xffff || this.greeting.channel === 0xfffe) {
      throw new Error(`greeting channel error value 0x${this.greeting.channel.toString(16)}`);
    }
    this.key8 = this.greeting.key & 0xff;
    this.recvSeed = 43; // greeting consumed one recv increment (40 → 43)
    return this.greeting;
  }

  /** Send id0 with the given u32 values (N must be 4..6). */
  sendId0(values: number[]): void {
    const w = new PayloadWriter();
    w.id(0);
    for (const v of values) w.u32(v);
    const payload = w.bytes();
    const frame = encodeFrameD2(payload, this.key8, this.sendSeed);
    this.sendSeed += 3;
    this.sock!.write(frame);
  }

  /** Await the next S→C packet, verifying stamp + crc8 exactly like the client. */
  async nextPacket(): Promise<ReceivedPacket> {
    const frame = await this.nextFrame();
    const payload = decodeFrameD3(frame, this.key8, this.recvSeed);
    this.recvSeed += 3;
    const r = new PayloadReader(payload);
    const id = r.id(); // consume the masked id — reader is positioned at the body
    return { id, reader: r, raw: payload };
  }

  /** Send a normal game packet (id + optional body) as a d2 frame; advances sendSeed. */
  sendPacket(id: number, body?: (w: PayloadWriter) => void): void {
    const w = new PayloadWriter();
    w.id(id);
    body?.(w);
    const frame = encodeFrameD2(w.bytes(), this.key8, this.sendSeed);
    this.sendSeed += 3;
    this.sock!.write(frame);
  }

  /** Test hook: send a prebuilt frame WITHOUT advancing sendSeed. */
  sendRawForTest(frame: Uint8Array): void {
    this.sock!.write(frame);
  }

  isConnected(): boolean {
    return !this.done && this.sock !== null;
  }

  /**
   * True when a fully decoded frame is already buffered. Use this for
   * "must stay silent" assertions instead of racing `nextPacket()` — a
   * losing race leaves an orphan waiter that steals a later packet.
   */
  hasQueuedPacket(): boolean {
    return this.pendingFrames.length > 0;
  }

  close(): void {
    try {
      this.sock?.end();
    } catch {
      /* ignore */
    }
  }

  private wake(): void {
    const ws = this.waiters;
    this.waiters = [];
    for (const w of ws) w();
  }

  private onData(data: Uint8Array): void {
    const merged = new Uint8Array(this.recvBuf.length + data.length);
    merged.set(this.recvBuf, 0);
    merged.set(data, this.recvBuf.length);
    this.recvBuf = merged;
    this.drain();
  }

  private drain(): void {
    for (;;) {
      const size = this.completeSize();
      if (size < 0) break;
      const frame = this.recvBuf.subarray(0, size);
      this.recvBuf = this.recvBuf.subarray(size);
      if (!this.gotGreeting) this.gotGreeting = true;
      this.pendingFrames.push(frame);
    }
    this.wake(); // always wake: frames may have been queued for a waiting nextFrame()
  }

  private completeSize(): number {
    const buf = this.recvBuf;
    if (!this.gotGreeting) {
      // greeting framing: [B][BE16 P][payload]
      if (buf.length < 3) return -1;
      const p = (buf[1]! << 8) | buf[2]!;
      return buf.length >= p + 3 ? p + 3 : -1;
    }
    if (buf.length < 6) return -1;
    // d3 length is masked: P = BE32(buf[2..5]) ^ 0x96CA5395
    const raw = ((buf[2]! << 24) | (buf[3]! << 16) | (buf[4]! << 8) | buf[5]!) >>> 0;
    const p = (raw ^ 0x96ca5395) >>> 0;
    return buf.length >= p + 7 ? p + 7 : -1;
  }

  private async nextFrame(): Promise<Uint8Array> {
    for (;;) {
      if (this.pendingFrames.length > 0) return this.pendingFrames.shift()!;
      if (this.failure) throw this.failure;
      if (this.done && this.pendingFrames.length === 0) throw new Error("connection closed while waiting for frame");
      await new Promise<void>((resolve) => this.waiters.push(resolve));
    }
  }
}
