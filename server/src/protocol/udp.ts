/**
 * UDP datagram codec — MTUDP wire format (PROTOCOL.md §3.4).
 *
 * Datagram (sub_71E510 send / recv loops L498657, L558894):
 *   [0]      flen = frameLen + 1
 *   [1..]    frame (frameLen bytes)
 *   [last]   crc8 over [flen || frame]  — receiver verifies
 *            crc8(entire datagram incl. this byte) == 0 (append trick).
 *   Multiple frames may share one datagram (recv loop advances by flen+1);
 *   the client's sender emits one frame per sendto.
 *
 * Frame (degree-0 packet, sub_721230 case 0 via CPacketSocket::sub_7252F0):
 *   [0..1]  stamp/unused (d2-analogy byte0 = stamp, byte1 = 0; not parsed —
 *           the serializer never writes them, vtable data not dumped)
 *   [2..3]  BE16 len   — frame size = len + 4 (sub_720A00 case 0)
 *   [4..]   payload: [BE16 id][fields]  (id written by the ctor,
 *           CSendPacketBase::possible_ctor_or_dtor_2 → sub_720A60)
 *   No xor, no frame-level crc (the datagram crc covers it).
 *   Fallback: the 3-byte-header variant of sub_721E00 (CPacketSocket::
 *   sub_7253C0) — [0..1] unused? [1..2] wait: [0] stamp, [1..2] BE16 len,
 *   [3..] payload, size = len + 3. Both are tried; strict mismatch logs hex.
 *
 * Hello (sub_5CADEE): a RAW 2-byte record [BE16 5] — no packet-layer
 * header — sent to (serverIP, tcpPort + 1) on the a2==1 event and retried
 * from the stage tick every 1 s up to 3 times (config bit25 gate).
 */

import { crc8 } from "../crypto/crc.ts";

export class UdpError extends Error {}

/** CRC8 (poly 0x07, init 0) — sub_6F2590(0, …). */
export function udpCrc8(data: Uint8Array): number {
  return crc8(data, 0);
}

/**
 * Append the datagram crc: crc8(body) where body = [flen || frame].
 * The receiver checks crc8(body || crc) == 0 — the append trick holds for
 * this CRC (no final xorout), so encodeUdpFrame writes the running value.
 */
export function encodeUdpDatagram(frame: Uint8Array): Uint8Array {
  if (frame.length > 0xfe) throw new UdpError(`frame too large: ${frame.length}`);
  const flen = frame.length + 1;
  const out = new Uint8Array(flen + 1);
  out[0] = flen;
  out.set(frame, 1);
  out[flen] = udpCrc8(out.subarray(0, flen));
  return out;
}

/**
 * Split a datagram into frames, verifying each crc. Returns the raw frames
 * (without the flen/crc wrapper).
 */
export function parseUdpDatagram(datagram: Uint8Array): Uint8Array[] {
  const frames: Uint8Array[] = [];
  let off = 0;
  while (off < datagram.length) {
    if (datagram.length - off < 2) throw new UdpError(`truncated datagram at ${off}`);
    const flen = datagram[off]!;
    if (flen < 2) throw new UdpError(`bad flen ${flen} at ${off}`);
    if (datagram.length - off < flen + 1) throw new UdpError(`datagram short at ${off}`);
    const chunk = datagram.subarray(off, off + flen + 1);
    if (udpCrc8(chunk) !== 0) throw new UdpError(`crc mismatch at ${off}`);
    frames.push(chunk.subarray(1, flen));
    off += flen + 1;
  }
  if (frames.length === 0) throw new UdpError("empty datagram");
  return frames;
}

export type UdpRecord =
  /** Raw [BE16 5] hello — sub_5CADEE, no packet-layer header. */
  | { kind: "hello"; id: number }
  /** Degree-0 packet: headerLen 4 (evidenced) or 3 (sub_721E00 fallback). */
  | { kind: "packet"; id: number; headerLen: 4 | 3; fields: Uint8Array };

function be16(b: Uint8Array, i: number): number {
  return ((b[i]! << 8) | b[i + 1]!) >>> 0;
}

/**
 * Parse one frame into a record. Two-byte frames are bare-id records
 * (the evidenced hello [BE16 5]). Otherwise the 4-byte header is tried
 * first (sub_720A00 size = len + 4), then the 3-byte variant.
 */
export function parseUdpRecord(frame: Uint8Array): UdpRecord {
  if (frame.length === 2) {
    return { kind: "hello", id: be16(frame, 0) };
  }
  if (frame.length < 5) throw new UdpError(`frame too short: ${frame.length}`);
  // 4-byte header: [b0 b1][BE16 len][payload], total = len + 4
  const len4 = be16(frame, 2);
  if (frame.length === len4 + 4 && len4 >= 2) {
    const payload = frame.subarray(4);
    return { kind: "packet", id: be16(payload, 0), headerLen: 4, fields: payload.subarray(2) };
  }
  // 3-byte header: [b0][BE16 len][payload], total = len + 3
  const len3 = be16(frame, 1);
  if (frame.length === len3 + 3 && len3 >= 2) {
    const payload = frame.subarray(3);
    return { kind: "packet", id: be16(payload, 0), headerLen: 3, fields: payload.subarray(2) };
  }
  throw new UdpError(`unparseable frame (${frame.length}B): ${hex(frame)}`);
}

export function hex(b: Uint8Array): string {
  return Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
}

/* ------------------------------------------------------------------ */
/* Field-shape validators — evidence: the client's UDP builders.       */
/* Each returns null when the fields match, else a description.        */
/* ------------------------------------------------------------------ */

/**
 * CGameMsgCache::sub_511ED3 (L242052) + sub_512114 (L242136):
 *   id0 = [u8 key][raw4 packed][u8 seq]                          (6B)
 *   id1 = [u8 key][u8 slot][u8 flag][u8 b][u16 w][u16 w][u8×3]  (10B)
 *   id2 = [u8 key][u8 slot|flags][u8 b][u16 w][u16 w]            (7B)
 *   id3 = [u8 key][raw4 packed][raw16][u8][u8][u8 seq]          (24B)
 */
export function checkUdpFields(id: number, f: Uint8Array): string | null {
  const need = (n: number): string | null =>
    f.length === n ? null : `id${id}: expected ${n}B, got ${f.length}B`;
  switch (id) {
    case 0:
      return need(6);
    case 1:
      return need(10);
    case 2:
      return need(7);
    case 3:
      return need(24);
    case 4: {
      // sub_5FB97B (L447353) / sub_5FC085 (L447923): [u8 key][u16 objId]
      // + per-class vt+140 tail (variable, class-dependent → raw).
      if (f.length < 3) return `id4: prefix < 3B (${f.length}B)`;
      return null;
    }
    case 5:
      return f.length === 0 ? null : `id5 hello: expected 0B, got ${f.length}B`;
    case 7: {
      // sub_51AFAE (L250651): [u8 n][n×[u8,u8]][u8 cols][u8 rows][rows×u16]
      if (f.length < 3) return `id7: header < 3B (${f.length}B)`;
      const n = f[0]!;
      let o = 1 + 2 * n;
      if (f.length < o + 2) return `id7: list overrun (n=${n})`;
      const cols = f[o]!;
      const rows = f[o + 1]!;
      o += 2;
      if (f.length !== o + 2 * rows) {
        return `id7: expected ${o + 2 * rows}B (n=${n} cols=${cols} rows=${rows}), got ${f.length}B`;
      }
      return null;
    }
    case 8:
      // sub_51B146 (L250738): [u8][u16][u8][u8]
      return need(5);
    case 9: {
      // sub_…(L246786): [u8 n][n×[u8 i][u16 v]]
      if (f.length < 1) return "id9: empty";
      const n = f[0]!;
      return f.length === 1 + 3 * n ? null : `id9: expected ${1 + 3 * n}B (n=${n}), got ${f.length}B`;
    }
    case 10: {
      // sub_…(L250795): greedy list — [u8 1][u8][u8] | [u8 0] … to the end.
      let o = 0;
      while (o < f.length) {
        const flag = f[o++]!;
        if (flag === 0) continue;
        if (flag === 1) {
          if (f.length - o < 2) return `id10: entry overrun at ${o}`;
          o += 2;
          continue;
        }
        return `id10: bad flag ${flag} at ${o - 1}`;
      }
      return null;
    }
    case 11: {
      // sub_51B323 (L250833): [u8 n][n×[u8 slot][u8 val]]
      if (f.length < 1) return "id11: empty";
      const n = f[0]!;
      return f.length === 1 + 2 * n ? null : `id11: expected ${1 + 2 * n}B (n=${n}), got ${f.length}B`;
    }
    default:
      return null; // unknown ids pass through — logged as hex by the server
  }
}

/** Human-readable summary of an id's fields (for log lines). */
export function describeUdpFields(id: number, f: Uint8Array): string {
  switch (id) {
    case 0:
      return `key=${f[0]} packed=0x${hex(f.subarray(1, 5))} seq=${f[5]}`;
    case 1:
      return (
        `key=${f[0]} slot=${f[1]} flag=${f[2]} b=${f[3]} ` +
        `w0=${be16(f, 4)} w1=${be16(f, 6)} b2=${f[8]} b3=${f[9]}`
      );
    case 2:
      return `key=${f[0]} slotFlags=0x${f[1]!.toString(16)} b=${f[2]} w0=${be16(f, 3)} w1=${be16(f, 5)}`;
    case 3:
      return `key=${f[0]} packed=0x${hex(f.subarray(1, 5))} raw16=${hex(f.subarray(5, 21))} b=${f[21]} b=${f[22]} seq=${f[23]}`;
    case 4:
      return `key=${f[0]} objId=${be16(f, 1)} tail=${hex(f.subarray(3))}`;
    case 7: {
      const n = f[0]!;
      const o = 1 + 2 * n;
      const cols = f[o]!;
      const rows = f[o + 1]!;
      const masks: number[] = [];
      for (let r = 0; r < rows; r++) masks.push(be16(f, o + 2 + 2 * r));
      return `n=${n} cols=${cols} rows=${rows} masks=[${masks.join(",")}]`;
    }
    case 8:
      return `b=${f[0]} w=${be16(f, 1)} b=${f[3]} b=${f[4]}`;
    case 9: {
      const n = f[0]!;
      const pairs: string[] = [];
      for (let i = 0; i < n; i++) pairs.push(`${f[1 + 3 * i]}:${be16(f, 2 + 3 * i)}`);
      return `n=${n} [${pairs.join(" ")}]`;
    }
    case 10:
      return `entries=${hex(f)}`;
    case 11: {
      const n = f[0]!;
      const pairs: string[] = [];
      for (let i = 0; i < n; i++) pairs.push(`${f[1 + 2 * i]}=${f[2 + 2 * i]}`);
      return `n=${n} [${pairs.join(" ")}]`;
    }
    default:
      return hex(f);
  }
}
