/**
 * S→C 79 / S→C 10 channel-table payload — exact port of the client's
 * CChannelCache fill path (PROTOCOL.md §13.15).
 *
 * The packet-level wrapper differs by id (sub_4DB449 / sub_65D2A1):
 *   id79: [u32 echo][u8 flag≠0][stream]   — echo must equal the cache checksum
 *          (sub_65CC09 = cache+48140) and stage+97 (sub_62F001) must be 0;
 *          both gates are client-side; this server sends echo = 0 (fresh TW
 *          clients have no channel2_???.ssd → checksum 0).
 *   id10: [u8 flag≠0][stream]             — ungated, same parse body.
 *
 * The stream below is the un-chunk-masked content inside the packet-level
 * stream field (masked u32 length + chunk-masked bytes — PayloadWriter.stream).
 * Layout is a direct port of sub_65CCC7 (L537510), all little-endian:
 *   u16 count
 *   count × row:
 *     str name        u32 len + bytes  (client keeps ≤32 bytes, stride 33 @+12)
 *     u16 field1      dword slot @37900
 *     u8  field2      @41996
 *     u8  field3      @43020   (client normalizer: field6/5==1 && field3==10
 *     u16 field4      @44044              → field6 %= 5, field3 = 18)
 *     u8  field5      @46092
 *     u8  field6      @47116
 *     u8  field7      @48144
 *     u8  field8      @52240
 *     u16 field9      @56336
 *     u16 field10     @60432
 *     u8  field11     @64528
 *     u8  field12     @68624
 *
 * Row semantics are unknown (no capture); the server ships one row with the
 * channel name and all twelve fields zero — the client normalizer stays idle
 * and the row lands verbatim in the cache.
 */

const textEncoder = new TextEncoder();

/** One channel-table row — fieldN map to the cache offsets documented above. */
export interface ChannelTableRow {
  name: string;
  field1: number;
  field2: number;
  field3: number;
  field4: number;
  field5: number;
  field6: number;
  field7: number;
  field8: number;
  field9: number;
  field10: number;
  field11: number;
  field12: number;
}

/** Per-row bytes after the name: 2+1+1+2+1+1+1+1+2+2+1+1 = 16. */
const ROW_FIXED = 16;

/** The table this server distributes: one row, channel name, fields zeroed. */
export function defaultChannelTableRows(name = "Channel"): ChannelTableRow[] {
  return [
    {
      name,
      field1: 0,
      field2: 0,
      field3: 0,
      field4: 0,
      field5: 0,
      field6: 0,
      field7: 0,
      field8: 0,
      field9: 0,
      field10: 0,
      field11: 0,
      field12: 0,
    },
  ];
}

function putU16LE(out: Uint8Array, off: number, v: number): void {
  out[off] = v & 0xff;
  out[off + 1] = (v >>> 8) & 0xff;
}

function putU32LE(out: Uint8Array, off: number, v: number): void {
  out[off] = v & 0xff;
  out[off + 1] = (v >>> 8) & 0xff;
  out[off + 2] = (v >>> 16) & 0xff;
  out[off + 3] = (v >>> 24) & 0xff;
}

/** Build the raw (unmasked) channel-table stream: u16 count + rows, LE. */
export function buildChannelTableStream(rows: ChannelTableRow[]): Uint8Array {
  if (rows.length > 0xffff) throw new Error(`channel table: ${rows.length} rows > u16`);
  const names = rows.map((r) => textEncoder.encode(r.name));
  let size = 2;
  for (const n of names) {
    if (n.length > 0xffffffff) throw new Error("channel table: name too long");
    size += 4 + n.length + ROW_FIXED;
  }
  const out = new Uint8Array(size);
  putU16LE(out, 0, rows.length);
  let off = 2;
  for (let i = 0; i < rows.length; i++) {
    const r = rows[i]!;
    const n = names[i]!;
    putU32LE(out, off, n.length);
    off += 4;
    out.set(n, off);
    off += n.length;
    putU16LE(out, off, r.field1);
    off += 2;
    out[off++] = r.field2 & 0xff;
    out[off++] = r.field3 & 0xff;
    putU16LE(out, off, r.field4);
    off += 2;
    out[off++] = r.field5 & 0xff;
    out[off++] = r.field6 & 0xff;
    out[off++] = r.field7 & 0xff;
    out[off++] = r.field8 & 0xff;
    putU16LE(out, off, r.field9);
    off += 2;
    putU16LE(out, off, r.field10);
    off += 2;
    out[off++] = r.field11 & 0xff;
    out[off++] = r.field12 & 0xff;
  }
  if (off !== size) throw new Error(`channel table: size mismatch ${off} != ${size}`);
  return out;
}
