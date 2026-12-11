/**
 * UDP listener — MTUDP receive side (PROTOCOL.md §3.4).
 *
 * The client derives the server's UDP endpoint as (serverIP, tcpPort + 1)
 * (four derivations: L406547 sub_5CADEE, L247396, L408757, L412398) and
 * only accepts datagrams FROM that source. With UDP_LISTEN=auto we bind
 * tcpPort + 1, verify the datagram crc, split frames, parse the degree-0
 * records and log/absorb the evidenced ids (0,1,2,3,4,5,7,8,9,10,11).
 *
 * No replies are sent: no server→client UDP format was ever captured
 * (capture-open → never invent wire behaviour). The client's hello retry
 * gives up after 3 attempts (sub_4DB353 tick, 1 s apart), so silence is
 * a safe, evidenced-compatible answer.
 *
 * UDP_LISTEN=none (default) keeps the pre-UDP baseline: no socket at all.
 */

import dgram from "node:dgram";
import type { ServerConfig } from "../config.ts";
import type { Logger } from "./connection.ts";
import {
  checkUdpFields,
  describeUdpFields,
  hex,
  parseUdpDatagram,
  parseUdpRecord,
} from "../protocol/udp.ts";

export interface RunningUdp {
  /** Bound port (tcpPort + 1 when auto). */
  port: number;
  close(): void;
}

/** Ids with evidenced client-side builders — everything else logs as unknown. */
export const UDP_KNOWN_IDS = new Set([0, 1, 2, 3, 4, 5, 7, 8, 9, 10, 11]);

export async function startUdpServer(cfg: ServerConfig, log: Logger): Promise<RunningUdp | null> {
  if (cfg.udpListen !== "auto") return null;
  const port = cfg.port + 1;
  const socket = dgram.createSocket("udp4");
  const stats = { datagrams: 0, records: 0, bad: 0 };

  socket.on("message", (msg, rinfo) => {
    stats.datagrams++;
    let frames;
    try {
      frames = parseUdpDatagram(new Uint8Array(msg));
    } catch (e) {
      stats.bad++;
      log.warn(`UDP bad datagram from ${rinfo.address}:${rinfo.port} (${msg.length}B): ${String(e)}`);
      return;
    }
    for (const frame of frames) {
      let rec;
      try {
        rec = parseUdpRecord(frame);
      } catch (e) {
        stats.bad++;
        log.warn(`UDP bad frame from ${rinfo.address}:${rinfo.port}: ${String(e)}`);
        continue;
      }
      stats.records++;
      if (rec.kind === "hello") {
        // Bare [BE16 5] — the sub_5CADEE hello. Known-id 5.
        log.info(`UDP C→S id ${rec.id} hello: from ${rinfo.address}:${rinfo.port}`);
        continue;
      }
      const shapeErr = checkUdpFields(rec.id, rec.fields);
      if (shapeErr) {
        stats.bad++;
        log.warn(`UDP C→S id ${rec.id} malformed: ${shapeErr} (fields=${hex(rec.fields)})`);
        continue;
      }
      if (UDP_KNOWN_IDS.has(rec.id)) {
        log.info(
          `UDP C→S id ${rec.id} [${describeUdpFields(rec.id, rec.fields)}] from ${rinfo.address}:${rinfo.port}`,
        );
      } else {
        log.debug(
          `UDP C→S id ${rec.id} unknown: ${hex(rec.fields)} from ${rinfo.address}:${rinfo.port}`,
        );
      }
    }
  });

  socket.on("error", (err) => {
    log.warn(`UDP socket error: ${String(err)}`);
  });

  return await new Promise<RunningUdp | null>((resolve) => {
    socket.once("error", (err: Error) => {
      log.warn(`UDP_LISTEN=auto could not bind udp/${port}: ${String(err)}`);
      resolve(null);
    });
    socket.bind(port, cfg.host, () => {
      log.info(`UDP listening on ${cfg.host}:${port} (tcpPort+1), absorb-only`);
      resolve({
        port,
        close: () => {
          try {
            socket.close();
          } catch {
            /* already closed */
          }
        },
      });
    });
  });
}
