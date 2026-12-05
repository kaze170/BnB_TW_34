/**
 * .ssd raw content builders — what goes INSIDE an id1/id67 stream (PROTOCOL.md §7.3).
 *
 * The client wraps the raw content into the file container itself
 * (sub_723DD0 → sub_7239D0: 0x18 + adler32 + ssi1 header, optional zlib),
 * so the server only sends the raw multisvr list:
 *
 *   u8  count1 (= 0)                      — {str,str,u32} group entries (unused)
 *   u16 count2 (LE)
 *   count2 × { u32 ip (4 bytes, network order), u16 port (LE), u8 flag }
 *   u8  trailing byte
 *
 * Reference: the repo's own multisvr.ssd decompresses to exactly this
 * (16 entries, 210.208.92.71-78, ports 3838/3848).
 */

/** Parse a dotted-quad IPv4 into 4 network-order bytes. */
export function ipv4Bytes(host: string): Uint8Array {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(host);
  if (!m) throw new Error(`ADVERTISED_HOST must be an IPv4 dotted quad (got "${host}")`);
  const out = new Uint8Array(4);
  for (let i = 0; i < 4; i++) {
    const n = Number(m[i + 1]);
    if (n > 255) throw new Error(`invalid IPv4 octet in "${host}"`);
    out[i] = n;
  }
  return out;
}

export interface ServerListEntry {
  ip: string;
  port: number;
  flag?: number;
}

/** Raw multisvr.ssd content advertising the given servers. */
export function buildMultisvrRaw(entries: ServerListEntry[]): Uint8Array {
  if (entries.length === 0 || entries.length > 0xffff) throw new Error("bad entry count");
  const out = new Uint8Array(1 + 2 + entries.length * 7 + 1);
  let off = 0;
  out[off++] = 0; // count1 = 0 (no group entries)
  out[off++] = entries.length & 0xff;
  out[off++] = (entries.length >>> 8) & 0xff;
  for (const e of entries) {
    out.set(ipv4Bytes(e.ip), off);
    off += 4;
    out[off++] = e.port & 0xff;
    out[off++] = (e.port >>> 8) & 0xff;
    out[off++] = (e.flag ?? 0) & 0xff;
  }
  out[off++] = 0; // trailing byte (stored to a client global)
  return out;
}
