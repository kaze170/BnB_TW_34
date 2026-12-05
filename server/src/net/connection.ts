/**
 * Per-connection protocol state machine (PROTOCOL.md §2/§7).
 *
 * Stages:
 *   login — greeting sent on open; first inbound frame must be id0 (N u32s, N ∈ 4..7);
 *           replies 192, 2, [67], 1, 51 (all flag=0 no-ops, or id1 carrying the
 *           server list when SERVER_LIST=self) → game
 *   game  — frames handed to the dispatch hook (game logic is out of scope; see
 *           PROTOCOL.md §12 "post-login game flow"; POST_LOGIN pushes the chosen
 *           stage-transition packet right after the id51 reply)
 *
 * Seed discipline: recvSeed/sendSeed start at 40; the greeting consumes one
 * server-send increment (→ 43); +3 after every frame per direction.
 * C→S stamp = (key8+231)^(192+recvSeed), S→C stamp = (key8+231)^(102+sendSeed).
 */

import type { ServerConfig } from "../config.ts";
import type { Store } from "../db.ts";
import {
  decodeFrameD2,
  encodeFrameD3,
  FrameError,
  MAX_FRAME,
  peekId,
} from "../protocol/frame.ts";
import { buildGreetingFrame } from "../protocol/greeting.ts";
import { PayloadReader, PayloadWriter } from "../protocol/primitives.ts";
import { buildMultisvrRaw } from "../protocol/ssd.ts";

export type Stage = "login" | "game";

export interface SocketLike {
  write(data: Uint8Array): number | Promise<number> | void;
  end(): void;
  remoteAddress?: string;
}

export interface Logger {
  debug(msg: string): void;
  info(msg: string): void;
  warn(msg: string): void;
  error(msg: string): void;
}

export interface Id0Info {
  count: number;
  values: number[];
  payloadHex: string;
}

export class Connection {
  readonly ip: string;
  stage: Stage = "login";
  recvSeed = 40;
  sendSeed = 40;
  readonly key8: number;
  sentId67 = false;
  id0: Id0Info | null = null;
  /**
   * Inferred CLIENT stage (PROTOCOL.md §12.3 stage ids), updated from evidence
   * only: C→S 389 / lobby entry → 11, room success push → 12, C→S 12 → 10.
   * Starts at 1 (CLoginStage); POST_LOGIN=id13's destination (11 vs 20) is
   * client-config-dependent and not guessed here — the lobby entry sequence
   * is what proves stage 11.
   */
  clientStage = 1;
  /**
   * Slot of the room this connection is in (RoomRegistry, §13.7), or null.
   * Set by C→S 75/76 success, cleared by C→S 77 (ROOM_LEAVE=id156) and by
   * the server's disconnect hook (registry.vacate).
   */
  inRoomSlot: number | null = null;

  private recvBuf = new Uint8Array(0);
  private closed = false;
  private id0Timer: ReturnType<typeof setTimeout> | null = null;
  private readonly cfg: ServerConfig;
  private readonly sock: SocketLike;
  readonly log: Logger;
  private readonly store: Store;
  private readonly onGamePacket: (conn: Connection, id: number, reader: PayloadReader, raw: Uint8Array) => void;

  constructor(
    sock: SocketLike,
    cfg: ServerConfig,
    store: Store,
    log: Logger,
    onGamePacket: (conn: Connection, id: number, reader: PayloadReader, raw: Uint8Array) => void,
  ) {
    this.sock = sock;
    this.cfg = cfg;
    this.store = store;
    this.log = log;
    this.onGamePacket = onGamePacket;
    this.ip = sock.remoteAddress ?? "unknown";
    this.key8 = cfg.key & 0xff;
  }

  /** Send the greeting immediately on accept (client allows 10 s). */
  sendGreeting(): void {
    const frame = buildGreetingFrame({
      row: this.cfg.row,
      channel: this.cfg.channel,
      key: this.cfg.key,
      name: this.cfg.name,
    });
    this.sendRaw(frame);
    this.sendSeed = 43; // greeting consumes one send increment (40 → 43)
    this.log.info(
      `${this.ip} greeting sent: row=${this.cfg.row} channel=${this.cfg.channel} key8=${this.key8} sendSeed→43`,
    );
    // Client-side spec: id0 must arrive within 10 s of the greeting (§2/§10 item 2).
    if (this.cfg.id0TimeoutMs > 0) {
      this.id0Timer = setTimeout(() => {
        if (this.stage === "login" && !this.closed) {
          this.log.warn(`${this.ip} no id0 within ${this.cfg.id0TimeoutMs} ms — closing`);
          this.close();
        }
      }, this.cfg.id0TimeoutMs);
    }
  }

  /** Feed raw TCP bytes; processes every complete d2 frame. */
  feed(chunk: Uint8Array): void {
    if (this.closed) return;
    const merged = new Uint8Array(this.recvBuf.length + chunk.length);
    merged.set(this.recvBuf, 0);
    merged.set(chunk, this.recvBuf.length);
    this.recvBuf = merged;
    try {
      this.processFrames();
    } catch (e) {
      if (e instanceof FrameError || e instanceof Error) {
        this.log.warn(`${this.ip} dropping connection: ${e instanceof Error ? e.message : String(e)}`);
      }
      this.close();
    }
  }

  close(): void {
    if (this.closed) return;
    this.closed = true;
    if (this.id0Timer !== null) {
      clearTimeout(this.id0Timer);
      this.id0Timer = null;
    }
    try {
      this.sock.end();
    } catch {
      /* already gone */
    }
  }

  get isClosed(): boolean {
    return this.closed;
  }

  /** Record an observed/inferred client-stage transition (no-op when unchanged). */
  setClientStage(stage: number, reason: string): void {
    if (this.clientStage === stage) return;
    const from = this.clientStage;
    this.clientStage = stage;
    this.log.info(`${this.ip} client stage ${from} → ${stage} (${reason})`);
  }

  /** Send a masked S→C packet (id + writer body) as a d3 frame; advances sendSeed. */
  sendPacket(id: number, body?: (w: PayloadWriter) => void): void {
    const w = new PayloadWriter();
    w.id(id);
    body?.(w);
    const payload = w.bytes();
    const frame = encodeFrameD3(payload, this.key8, this.sendSeed);
    this.sendRaw(frame);
    this.sendSeed += 3;
  }

  private sendRaw(frame: Uint8Array): void {
    if (this.closed) return;
    try {
      const r = this.sock.write(frame) as number | Promise<number> | void;
      if (r && typeof (r as Promise<number>).then === "function") {
        void (r as Promise<number>).catch(() => {
          /* peer vanished mid-write — the socket close callback cleans up */
        });
      }
    } catch {
      /* socket already gone */
    }
  }

  private processFrames(): void {
    for (;;) {
      if (this.recvBuf.length < 4) return; // need length field at [2..3]
      const p = (((this.recvBuf[2]! << 8) | this.recvBuf[3]!) ^ 0xa569) & 0xffff;
      const t = p + 5;
      if (t > MAX_FRAME) throw new FrameError(`frame too large: ${t}`);
      if (this.recvBuf.length < t) return;
      const frame = this.recvBuf.subarray(0, t);
      this.recvBuf = this.recvBuf.subarray(t);
      const payload = decodeFrameD2(frame, this.key8, this.recvSeed);
      this.recvSeed += 3;
      const id = peekId(payload);
      if (this.stage === "login") {
        this.handleLoginFrame(id, payload);
      } else {
        // Dispatcher consumes the id; handlers read fields from payload offset 2
        // (same convention as the client's stage dispatchers — PROTOCOL.md §8).
        const r = new PayloadReader(payload);
        r.id();
        this.onGamePacket(this, id, r, payload);
      }
    }
  }

  private handleLoginFrame(id: number, payload: Uint8Array): void {
    if (this.id0Timer !== null) {
      clearTimeout(this.id0Timer); // id0 arrived in time
      this.id0Timer = null;
    }
    if (id !== 0) throw new FrameError(`expected id0 as first C→S packet, got id=${id}`);
    const r = new PayloadReader(payload);
    r.id();
    const bytes = r.remaining;
    if (bytes < 2 || bytes % 4 !== 0) throw new FrameError(`id0 payload has ${bytes} field bytes (not a multiple of 4)`);
    const count = bytes / 4;
    if (count < 4 || count > 6) throw new FrameError(`id0 u32 count ${count} outside 4..6`);
    const values: number[] = [];
    for (let i = 0; i < count; i++) values.push(r.u32());
    this.id0 = { count, values, payloadHex: Buffer.from(payload).toString("hex") };

    // Infer flag37 (gates packet 67) from the u32 count:
    //   N = 4 + [flag37] + [bit4]  →  4: neither, 6: both, 5: ambiguous → config (max 6).
    let sendId67: boolean;
    if (this.cfg.sendId67 !== "auto") sendId67 = this.cfg.sendId67;
    else if (count === 4) sendId67 = false;
    else if (count === 6) sendId67 = true;
    else sendId67 = false; // count === 5 → ambiguous; default false, override via SEND_ID67
    this.sentId67 = sendId67;

    this.log.info(`${this.ip} id0: N=${count} sendId67=${sendId67} values=[${values.map((v) => "0x" + v.toString(16)).join(", ")}]`);

    // Login responses (all no-op flag=0 except id1 when SERVER_LIST=self):
    this.sendPacket(192, (w) => w.u8(0));
    this.sendPacket(2, (w) => w.u8(0));
    if (sendId67) this.sendPacket(67, (w) => w.u8(0));
    this.sendPacket(1, (w) => {
      if (this.cfg.serverList === "self") {
        w.u8(1);
        w.stream(buildMultisvrRaw([{ ip: this.cfg.advertisedHost, port: this.cfg.port }]));
        w.u8(0); // consumed as the bit4-gated trailing read (or ignored)
      } else {
        w.u8(0);
      }
    });
    this.sendPacket(51, (w) => w.u8(0));

    this.stage = "game";
    this.store.recordLoginAttempt({
      ip: this.ip,
      id0Count: count,
      id0PayloadHex: this.id0.payloadHex,
      sentId67: sendId67,
      ok: true,
    });
    this.log.info(`${this.ip} login complete → game stage (sendSeed=${this.sendSeed}, recvSeed=${this.recvSeed})`);

    // Post-login push (PROTOCOL.md §12.4): advance the client out of CLoginStage.
    //   id13  → CStage::sub_4DB6BE → stage 21 → lobby(11)/square(20) per client config; no reply.
    //   id381 → sub_630792(mgr,2) → lobby(11); client replies C→S 389 [u32] (= session-list size, 0 here).
    // Both payloads are empty — sub_4DB6BE's u8 reads return 0 past end, and id381's handler reads nothing.
    if (this.cfg.postLogin === "id13") {
      this.sendPacket(13);
      this.log.info(`${this.ip} POST_LOGIN=id13 pushed (sendSeed=${this.sendSeed})`);
    } else if (this.cfg.postLogin === "id381") {
      this.sendPacket(381);
      this.log.info(`${this.ip} POST_LOGIN=id381 pushed (sendSeed=${this.sendSeed})`);
    }
  }
}
