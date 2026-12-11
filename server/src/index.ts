/**
 * Entry point — `bun src/index.ts` (see package.json scripts).
 *
 * Handshake implemented here is byte-exact against CA.exe (PROTOCOL.md §2, §6, §7).
 */

import { loadConfig } from "./config.ts";
import { Store } from "./db.ts";
import {
  createRoomNotifier,
  createRosterRefresher, createSquareBroadcaster,
  Dispatcher,
  registerLobbyHandlers,
  registerPostLoginHandlers,
  registerSlotStageHandlers,
} from "./dispatch.ts";
import { startServer } from "./net/server.ts";
import { startUdpServer } from "./net/udpServer.ts";
import { makeLogger } from "./log.ts";
import { RoomRegistry } from "./rooms.ts";
import type { Connection } from "./net/connection.ts";

const cfg = loadConfig();
const log = makeLogger(cfg.logLevel);
const store = new Store(cfg.dbPath);
const dispatcher = new Dispatcher();
const rooms = new RoomRegistry();
const peers = new Set<Connection>();
// Evidenced slot broadcasts (id85 create / id88 members / id89 clear — §13.7).
const notifier = createRoomNotifier(cfg.roomList, peers, log);
// Roster live refresh (round S, §13.13): LOBBY_ROSTER=push → bare S→C 316
// to the other stage-11 peers on every stage-11 set change; round BB adds
// ROSTER_GROUP3=push → S→C 240 userid list to the current stage-11 peers.
const refresher = createRosterRefresher(cfg.lobbyRoster, cfg.rosterGroup3, cfg.config30, peers, log);
// Square presence (round BY, §13.17): SQUARE_JOIN=push → S→C 330 upsert to the
// stage-20 peers on entry and S→C 331 [u16 stable idx] on leave/disconnect —
// the join-broadcast pair the inventory long listed as capture-needed.
const squareBc = createSquareBroadcaster(cfg.squareJoin, cfg.config30, peers, log);

// Handlers for the mapped post-login protocol (PROTOCOL.md §12: id389 lobby-enter)
// and the lobby-entry sequence (PROTOCOL.md §13: 314/64/79/299/297/…).
registerPostLoginHandlers(dispatcher);
registerSlotStageHandlers(dispatcher, { prepareClear: cfg.prepareClear }); // C→S 85–104 (§13.12)
registerLobbyHandlers(dispatcher, {
  postLobby: cfg.postLobby,
  roomJoin: cfg.roomJoin,
  roomCreate: cfg.roomCreate,
  roomList: cfg.roomList,
  roomName: cfg.roomName,
  roomLeave: cfg.roomLeave,
  roomQuickJoin: cfg.roomQuickJoin,
  roomDetail: cfg.roomDetail,
  lobbyRoster: cfg.lobbyRoster,
  config30: cfg.config30,
  profile73: cfg.profile73,
  lobbyState: cfg.lobbyState,
  roomInvite: cfg.roomInvite,
  squareEntry: cfg.squareEntry,
  squareAutoJoinReply: cfg.squareAutoJoinReply,
  peers,
  rooms,
  notifier,
});
// Further game-stage handlers get registered here as the protocol is mapped
// (see notes_dispatch_tables.txt / notes_cs_sequences.txt).

const running = startServer(cfg, store, dispatcher, log, {
  peers,
  rooms,
  // Disconnect is a leave the77 handler never sees — mirror its broadcasts.
  onVacated: (room, deleted) => {
    if (deleted) notifier.deleted(room);
    else notifier.membersChanged(room);
  },
  // Round S: stage-11 set changes (arrival/departure/disconnect) → id316.
  // Round BY: stage-20 set changes → square 330/331 (SQUARE_JOIN=push).
  onStageChange: (conn, from, to) => {
    refresher.stageChanged(conn, from, to);
    squareBc.stageChanged(conn, from, to);
  },
  onDisconnected: (conn) => {
    refresher.disconnected(conn);
    squareBc.disconnected(conn);
  },
});
log.info(
  `BnB TW server listening on ${cfg.host}:${running.port} (channel=${cfg.channel}, row=${cfg.row}, ` +
    `key=${cfg.key}, sendId67=${cfg.sendId67}, serverList=${cfg.serverList}, postLogin=${cfg.postLogin}, ` +
    `postLobby=${cfg.postLobby}, roomJoin=${cfg.roomJoin}, roomCreate=${cfg.roomCreate}, roomList=${cfg.roomList}, roomLeave=${cfg.roomLeave}, roomQuickJoin=${cfg.roomQuickJoin}, roomDetail=${cfg.roomDetail}, lobbyRoster=${cfg.lobbyRoster}, rosterGroup3=${cfg.rosterGroup3}, config30=${cfg.config30}, profile73=${cfg.profile73}, lobbyState=${cfg.lobbyState}, roomInvite=${cfg.roomInvite}, channelTable=${cfg.channelTable}, squareEntry=${cfg.squareEntry}, squareJoin=${cfg.squareJoin}, udpListen=${cfg.udpListen}, id0TimeoutMs=${cfg.id0TimeoutMs}, db=${cfg.dbPath})`,
);
// UDP receive side (PROTOCOL.md §3.4): UDP_LISTEN=auto → bind tcpPort+1
// (the endpoint the client derives), absorb+log only — no replies.
const udp = await startUdpServer(cfg, log);
if (dispatcher.size > 0) log.info(`registered game handlers: ${dispatcher.describe().join(", ")}`);

function shutdown(): void {
  log.info("shutting down");
  udp?.close();
  running.close();
  store.close();
  process.exit(0);
}
process.on("SIGINT", shutdown);
process.on("SIGTERM", shutdown);
