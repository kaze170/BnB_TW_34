/**
 * Bun TCP server — accepts connections, runs the greeting + login handshake,
 * dispatches post-login packets.
 */

import type { ServerConfig } from "../config.ts";
import type { Store } from "../db.ts";
import type { Dispatcher } from "../dispatch.ts";
import type { Room, RoomRegistry } from "../rooms.ts";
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
  /**
   * Vacated-room broadcast hook (§13.7): a peer dropped mid-room is a leave
   * the 77 handler never sees, so the id88/id989 slot updates are emitted from
   * here (wired to `createRoomNotifier` — `deleted` on room removal, member
   * count otherwise). Called after the leaver is removed from `peers`.
   */
  onVacated?: (room: Room, deleted: boolean) => void;
  /**
   * Client-stage transition hook (round S — LOBBY_ROSTER=push): fired from
   * `Connection.setClientStage` for every tracked transition.
   */
  onStageChange?: (conn: Connection, from: number, to: number) => void;
  /**
   * Disconnect hook (round S — LOBBY_ROSTER=push): fired from `drop` AFTER
   * the connection left `peers`, so a stage-11 departure push sees the
   * remaining roster only.
   */
  onDisconnected?: (conn: Connection) => void;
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
    // Disconnect → drop room membership (§13.7) and broadcast the evidenced
    // slot update the dropped peer's77 would have triggered (id88 count move
    // or id89 clear when the room empties).
    const vacated = ctx.rooms?.vacate(conn);
    if (vacated && ctx.onVacated) ctx.onVacated(vacated.room, vacated.deleted);
    ctx.onDisconnected?.(conn);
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
        if (ctx.onStageChange) {
          conn.onStageChange = (from, to) => ctx.onStageChange!(conn, from, to);
        }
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
