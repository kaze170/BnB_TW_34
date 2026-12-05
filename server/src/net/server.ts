/**
 * Bun TCP server — accepts connections, runs the greeting + login handshake,
 * dispatches post-login packets.
 */

import type { ServerConfig } from "../config.ts";
import type { Store } from "../db.ts";
import type { Dispatcher } from "../dispatch.ts";
import type { RoomRegistry } from "../rooms.ts";
import { Connection, type Logger, type SocketLike } from "./connection.ts";

export interface RunningServer {
  port: number;
  close(): void;
}

/** Shared per-server state handed to both dispatch registration and accept loop. */
export interface ServerCtx {
  /** All accepted connections (id85 create broadcasts target lobby peers). */
  peers?: Set<Connection>;
  /** Room registry — vacated on disconnect so rooms don't leak members. */
  rooms?: RoomRegistry;
}

export function startServer(
  cfg: ServerConfig,
  store: Store,
  dispatcher: Dispatcher,
  log: Logger,
  ctx: ServerCtx = {},
): RunningServer {
  let active = 0;

  const drop = (conn: Connection | undefined): void => {
    if (!conn) return;
    ctx.peers?.delete(conn);
    ctx.rooms?.vacate(conn); // disconnect → drop room membership (§13.7)
  };

  const server = Bun.listen({
    hostname: cfg.host,
    port: cfg.port,
    socket: {
      open(socket: SocketLike) {
        const conn = new Connection(socket, cfg, store, log, (c, id, reader, raw) => {
          if (!dispatcher.handle(c, id, reader, raw)) {
            log.debug(`${c.ip} unhandled packet id=${id} (len=${raw.length}) — register a handler in dispatch.ts`);
          }
        });
        (socket as unknown as { __conn?: Connection }).__conn = conn;
        ctx.peers?.add(conn);
        active += 1;
        log.debug(`${conn.ip} accepted (active=${active})`);
        conn.sendGreeting();
      },
      data(socket: SocketLike, chunk: Uint8Array) {
        const conn = (socket as unknown as { __conn?: Connection }).__conn;
        if (conn) conn.feed(chunk);
      },
      close(socket: SocketLike) {
        const conn = (socket as unknown as { __conn?: Connection }).__conn;
        active -= 1;
        if (conn) {
          // Peer-initiated hang-up: mark the connection closed so the id0
          // timer is cancelled (no phantom "no id0 within" timeout), further
          // feed() is ignored, and sendPacket() stops writing to a dead socket.
          conn.close();
          drop(conn);
          log.debug(`${conn.ip} disconnected (active=${active})`);
        }
      },
      error(socket: SocketLike, error: Error) {
        const conn = (socket as unknown as { __conn?: Connection }).__conn;
        log.warn(`${conn?.ip ?? "unknown"} socket error: ${error.message}`);
        conn?.close(); // broken socket → same cleanup as close()
        drop(conn);
      },
    },
  });

  return {
    port: server.port,
    close() {
      server.stop(true);
    },
  };
}
