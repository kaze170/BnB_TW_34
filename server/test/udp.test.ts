/**
 * UDP datagram codec + listener (round UDP盤點, PROTOCOL.md §3.4).
 *
 * Unit layer: crc append-trick round-trips, multi-frame datagrams, the
 * degree-0 record parse (4-byte header, 3-byte fallback, bare hello),
 * and every evidenced id's field shape.
 *
 * Integration layer: a real UDP_LISTEN=auto listener on tcpPort+1 receives
 * a client-sim datagram (hello + id2 packet + corrupt crc) and logs the
 * evidenced absorb lines; UDP_LISTEN=none binds nothing.
 */
import { describe, expect, test } from "bun:test";
import dgram from "node:dgram";
import {
  checkUdpFields,
  encodeUdpDatagram,
  hex,
  parseUdpDatagram,
  parseUdpRecord,
  UdpError,
} from "../src/protocol/udp.ts";
import { startUdpServer } from "../src/net/udpServer.ts";
import { loadConfig } from "../src/config.ts";
import type { Logger } from "../src/net/connection.ts";

function collectingLog(): { log: Logger; lines: string[] } {
  const lines: string[] = [];
  const log: Logger = {
    debug: (m) => lines.push(m),
    info: (m) => lines.push(m),
    warn: (m) => lines.push(m),
    error: (m) => lines.push(m),
  };
  return { log, lines };
}

/** Build a degree-0 packet frame: [b0 b1][BE16 len][BE16 id + fields]. */
function packetFrame(id: number, fields: number[], headerLen: 4 | 3 = 4): Uint8Array {
  const payload = new Uint8Array(2 + fields.length);
  payload[0] = (id >> 8) & 0xff;
  payload[1] = id & 0xff;
  payload.set(fields, 2);
  const len = payload.length;
  const out = new Uint8Array(headerLen + len);
  if (headerLen === 4) {
    out[2] = (len >> 8) & 0xff;
    out[3] = len & 0xff;
    out.set(payload, 4);
  } else {
    out[1] = (len >> 8) & 0xff;
    out[2] = len & 0xff;
    out.set(payload, 3);
  }
  return out;
}

/** Find a free UDP port by binding :0 and releasing it. */
function freeUdpPort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const s = dgram.createSocket("udp4");
    s.once("error", reject);
    s.bind(0, "127.0.0.1", () => {
      const p = s.address().port;
      s.close(() => resolve(p));
    });
  });
}

function sendDatagram(port: number, payload: Uint8Array): Promise<void> {
  return new Promise((resolve, reject) => {
    const c = dgram.createSocket("udp4");
    c.send(payload, port, "127.0.0.1", (err) => {
      c.close();
      if (err) reject(err);
      else resolve();
    });
  });
}

async function waitFor(lines: string[], needle: string, ms = 3000): Promise<string> {
  const t0 = Date.now();
  for (;;) {
    const hit = lines.find((l) => l.includes(needle));
    if (hit) return hit;
    if (Date.now() - t0 > ms) throw new Error(`timeout waiting for ${needle}; lines=${JSON.stringify(lines)}`);
    await new Promise((r) => setTimeout(r, 25));
  }
}

describe("udp codec (PROTOCOL.md §3.4)", () => {
  test("encode → parse round-trip (crc8 append trick)", () => {
    const frame = packetFrame(2, [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77]);
    const dgram = encodeUdpDatagram(frame);
    expect(dgram[0]).toBe(frame.length + 1);
    const frames = parseUdpDatagram(dgram);
    expect(frames).toHaveLength(1);
    expect(hex(frames[0]!)).toBe(hex(frame));
  });

  test("corrupt byte → crc mismatch", () => {
    const dgram = encodeUdpDatagram(packetFrame(5, []));
    dgram[2] = dgram[2]! ^ 0xff;
    expect(() => parseUdpDatagram(dgram)).toThrow(UdpError);
    expect(() => parseUdpDatagram(dgram)).toThrow(/crc mismatch/);
  });

  test("multi-frame datagram (two independently crc'd chunks)", () => {
    const a = encodeUdpDatagram(packetFrame(8, [1, 2, 3, 4, 5]));
    const b = encodeUdpDatagram(packetFrame(11, [2, 1, 2, 3, 4]));
    const both = new Uint8Array(a.length + b.length);
    both.set(a, 0);
    both.set(b, a.length);
    const frames = parseUdpDatagram(both);
    expect(frames).toHaveLength(2);
    expect(parseUdpRecord(frames[0]!)).toMatchObject({ kind: "packet", id: 8 });
    expect(parseUdpRecord(frames[1]!)).toMatchObject({ kind: "packet", id: 11 });
  });

  test("bare [BE16 5] frame is the sub_5CADEE hello", () => {
    const rec = parseUdpRecord(new Uint8Array([0x00, 0x05]));
    expect(rec).toEqual({ kind: "hello", id: 5 });
  });

  test("4-byte header parse (evidenced sub_720A00 size = len+4)", () => {
    const rec = parseUdpRecord(packetFrame(3, new Array(24).fill(7)));
    expect(rec.kind).toBe("packet");
    if (rec.kind !== "packet") throw new Error("unreachable");
    expect(rec.id).toBe(3);
    expect(rec.headerLen).toBe(4);
    expect(rec.fields).toHaveLength(24);
  });

  test("3-byte header fallback (sub_721E00 variant)", () => {
    const rec = parseUdpRecord(packetFrame(9, [1, 0x0a, 0x0b], 3));
    expect(rec.kind).toBe("packet");
    if (rec.kind !== "packet") throw new Error("unreachable");
    expect(rec.id).toBe(9);
    expect(rec.headerLen).toBe(3);
    expect(rec.fields).toHaveLength(3);
  });

  test("unparseable frame throws with hex", () => {
    expect(() => parseUdpRecord(new Uint8Array([1, 2, 3, 4, 5, 6, 7]))).toThrow(/unparseable frame/);
  });
});

describe("udp field shapes (client builders)", () => {
  test("id0/1/2/3 exact sizes (CGameMsgCache sub_511ED3/sub_512114)", () => {
    expect(checkUdpFields(0, new Uint8Array(6))).toBeNull();
    expect(checkUdpFields(0, new Uint8Array(7))).toMatch(/expected 6B/);
    expect(checkUdpFields(1, new Uint8Array(10))).toBeNull();
    expect(checkUdpFields(2, new Uint8Array(7))).toBeNull();
    expect(checkUdpFields(3, new Uint8Array(24))).toBeNull();
    expect(checkUdpFields(3, new Uint8Array(23))).toMatch(/expected 24B/);
  });

  test("id4 prefix + variable tail (vt+140 per-class)", () => {
    expect(checkUdpFields(4, new Uint8Array([0, 1, 2]))).toBeNull();
    expect(checkUdpFields(4, new Uint8Array([0, 1]))).toMatch(/prefix < 3B/);
  });

  test("id7 list structure (n pairs + cols + rows + row masks)", () => {
    // n=2, cols=4, rows=2 → 1 + 4 + 2 + 4 = 11B
    const ok = new Uint8Array(11);
    ok[0] = 2;
    ok[5] = 4; // cols at 1+2*2
    ok[6] = 2; // rows
    expect(checkUdpFields(7, ok)).toBeNull();
    // n=2 declared but only 10 bytes present → size message with n in it
    const short = new Uint8Array([2, 0, 0, 0, 0, 4, 2, 0, 0, 0]);
    expect(checkUdpFields(7, short)).toMatch(/expected 11B/);
  });

  test("id8/id9/id11 fixed structures", () => {
    expect(checkUdpFields(8, new Uint8Array(5))).toBeNull();
    expect(checkUdpFields(9, new Uint8Array([2, 1, 0, 5, 2, 0, 6]))).toBeNull(); // 1+3*2
    expect(checkUdpFields(9, new Uint8Array([2, 1, 0, 5]))).toMatch(/expected 7B/);
    expect(checkUdpFields(11, new Uint8Array([3, 0, 1, 1, 2, 2, 3]))).toBeNull(); // 1+2*3
  });

  test("id10 greedy list (0-terminator / 1+2 entries)", () => {
    expect(checkUdpFields(10, new Uint8Array([0, 1, 9, 8, 0]))).toBeNull();
    expect(checkUdpFields(10, new Uint8Array([1, 9]))).toMatch(/entry overrun/);
    expect(checkUdpFields(10, new Uint8Array([7]))).toMatch(/bad flag 7/);
  });

  test("id5 hello fields must be empty", () => {
    expect(checkUdpFields(5, new Uint8Array(0))).toBeNull();
    expect(checkUdpFields(5, new Uint8Array([1]))).toMatch(/expected 0B/);
  });
});

describe("udp listener (UDP_LISTEN=auto)", () => {
  test("none (default) binds nothing", async () => {
    const { log } = collectingLog();
    const cfg = loadConfig(); // UDP_LISTEN unset → none
    expect(cfg.udpListen).toBe("none");
    expect(await startUdpServer(cfg, log)).toBeNull();
  });

  test("auto: tcpPort+1 receives hello + id2 packet, rejects bad crc", async () => {
    const udpPort = await freeUdpPort();
    const tcpPort = udpPort - 1; // listener binds cfg.port + 1
    const { log, lines } = collectingLog();
    const cfg = { ...loadConfig(), port: tcpPort, udpListen: "auto" as const };
    const running = await startUdpServer(cfg, log);
    if (!running) throw new Error("UDP listener failed to bind");
    expect(running.port).toBe(udpPort);
    try {
      // 1. the bare hello [BE16 5] (sub_5CADEE)
      await sendDatagram(udpPort, encodeUdpDatagram(new Uint8Array([0x00, 0x05])));
      await waitFor(lines, "UDP C→S id 5 hello");

      // 2. an evidenced id2 packet (7 fields — CGameMsgCache sub_512114)
      await sendDatagram(udpPort, encodeUdpDatagram(packetFrame(2, [0x40, 1, 2, 0, 10, 0, 20])));
      await waitFor(lines, "UDP C→S id 2 [key=64");

      // 3. corrupt crc → warn, no crash
      const bad = encodeUdpDatagram(packetFrame(2, [1, 2, 3, 4, 5, 6, 7]));
      bad[3] = bad[3]! ^ 0x55;
      await sendDatagram(udpPort, bad);
      await waitFor(lines, "UDP bad datagram");

      // 4. an unknown id logs at debug with hex
      await sendDatagram(udpPort, encodeUdpDatagram(packetFrame(42, [0xde, 0xad])));
      await waitFor(lines, "UDP C→S id 42 unknown: dead");
    } finally {
      running.close();
    }
  });
});
