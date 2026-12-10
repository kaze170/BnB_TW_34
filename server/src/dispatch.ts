/**
 * C→S packet dispatch (game stage).
 *
 * The full id→handler maps for the CLIENT (S→C direction) live in
 * notes_dispatch_tables.txt; C→S field sequences in notes_cs_sequences.txt.
 * Post-login flow is mapped in PROTOCOL.md §12 (stage machine + the first
 * pushes after id51); register real game handlers here as more of the
 * protocol is reverse-engineered. Unknown ids are logged at debug level.
 *
 * Core post-login handler: id389 (sent by the client when it enters the
 * lobby via S→C 381 / sub_630792 — payload = one u32, the session-list
 * size, 0 right after login; wire mask ^0x96CA5395, already unmasked by
 * PayloadReader.u32()).
 *
 * Lobby entry (PROTOCOL.md §13): registerLobbyHandlers logs the enter
 * sequence 314 → 64 → [79] → [299] → 297 (…), with POST_LOBBY=id73
 * answering the unconditional 297 by pushing S→C 73 [u32 0].
 *
 * Stage scoping (§10 item 5): handlers register the clientStage values their
 * sender can legitimately run in (see Dispatcher.register's `stages`); the
 * entry sequence, C→S 12, the round-I state-sync/click ids 73/66, and the
 * round-L profile-visit 292 are deliberately ungated — their senders span stages the tracker does not fully
 * enumerate (§10 status; senders inventoried in notes_c2s_census.txt).
 * Round J adds the C→S 85–104 slot-stage side-protocol (§13.12).
 */

import type {
  Config30Mode,
  LobbyRosterMode,
  LobbyStateMode,
  PostLobbyPush,
  PrepareClearMode,
  Profile73Mode,
  RosterGroup3Mode,
  RoomCreateMode,
  RoomInviteMode,
  RoomJoinMode,
  RoomDetailMode,
  RoomLeaveMode,
  RoomListMode,
  RoomQuickJoinMode,
  SquareAutoJoinReplyMode,
  SquareEntryMode,
  SquareJoinMode,
} from "./config.ts";
import { PayloadError, type PayloadReader } from "./protocol/primitives.ts";
import type { Connection } from "./net/connection.ts";
import type { Room, RoomRegistry } from "./rooms.ts";
import { writeId85, writeId88, writeId89 } from "./protocol/roomPushes.ts";
import { writeId24, writeId240, writeId328, writeId330, writeId331, writeId72, writeId78 } from "./protocol/roster.ts";
import { writeId73, writeId73Miss } from "./protocol/puserinfo73.ts";
import { parseJoin76 } from "./protocol/join76.ts";
import { parseCreate75 } from "./protocol/create75.ts";

export type PacketHandler = (conn: Connection, reader: PayloadReader, raw: Uint8Array) => void;

/**
 * Evidenced slot-update broadcasts (PROTOCOL.md §13.7, wired in round E):
 *   created       → id85 full update to lobby peers (§13.7 trigger: entry-era
 *                   list fill; our server also announces new rooms live)
 *   membersChanged→ id88 mask 0x004 (+33 members) — the joinable predicate
 *                   sub_4E3AC9 (L202445) is members < capacity, so every
 *                   join/leave must move peers' row state
 *   deleted       → id89 `u16 slot, u32 sessionId` sid-guarded clear (§13.7:
 *                   "slot clear"; the only shape that can mean "room gone")
 * All three are no-ops when ROOM_LIST=none (no85/88/89 traffic at all).
 * id87 (full-update variant) still has no distinct evidenced trigger — the
 * reference server uses id85 for every full update.
 */
export interface RoomNotifier {
  created(room: Room, except: Connection): void;
  membersChanged(room: Room): void;
  deleted(room: Room): void;
}

export function createRoomNotifier(
  roomList: RoomListMode,
  peers: Set<Connection>,
  log: { info(msg: string): void },
): RoomNotifier {
  const lobbyPeers = (): Connection[] => [...peers].filter((c) => c.clientStage === 11);
  const gate = roomList !== "none";
  return {
    created(room, except) {
      if (!gate) return;
      let n = 0;
      for (const c of lobbyPeers()) {
        if (c === except) continue;
        c.sendPacket(85, (w) =>
          writeId85(w, room.slot, room.sessionId, room.name, room.password !== "", room.members.size, room.capacity),
        );
        n += 1;
      }
      if (n > 0) log.info(`ROOM_CREATE broadcast id85 slot=${room.slot} to ${n} lobby peer(s)`);
    },
    membersChanged(room) {
      if (!gate) return;
      let n = 0;
      for (const c of lobbyPeers()) {
        c.sendPacket(88, (w) => writeId88(w, room.slot, room.sessionId, { b2: room.members.size }));
        n += 1;
      }
      if (n > 0) {
        log.info(`slot update id88 broadcast slot=${room.slot} members=${room.members.size} to ${n} lobby peer(s)`);
      }
    },
    deleted(room) {
      if (!gate) return;
      let n = 0;
      for (const c of lobbyPeers()) {
        c.sendPacket(89, (w) => writeId89(w, room.slot, room.sessionId));
        n += 1;
      }
      if (n > 0) {
        log.info(`slot clear id89 broadcast slot=${room.slot} sessionId=${room.sessionId} to ${n} lobby peer(s)`);
      }
    },
  };
}

/**
 * Lobby roster live refresh (round S, §13.13 `LOBBY_ROSTER=push`): the
 * client's own "refetch" command — a bare S→C 316 [u16 0] whose second
 * pass (`sub_59A573` L368058, LABEL_33) issues C→S 64 → S→C 72 — sent to
 * the OTHER stage-11 peers whenever the stage-11 set changes:
 *
 *   arrival   → to === 11 from ≠ 11 (entry sequence, POST_LOGIN push)
 *   departure → from === 11 to ≠ 11 (C→S 12 / create-room / chat / exchange…)
 *   drop      → disconnect while stage 11 (wired via ServerCtx.onDisconnected,
 *               after the leaver left `peers`)
 *
 * 316 is only *acted on* while CMyPageDialog is up (dword_8D89E8 set by
 * the a7==1 73 answer — §13.13); every other consumer behind that
 * listener is id-gated and no-ops on a mismatched id, so a bare
 * [u16 0] is safe for all of them. `page`/`none` → no-op.
 */
export interface RosterRefresher {
  stageChanged(conn: Connection, from: number, to: number): void;
  disconnected(conn: Connection): void;
}

export function createRosterRefresher(
  mode: LobbyRosterMode,
  group3: RosterGroup3Mode,
  config30: Config30Mode,
  peers: Set<Connection>,
  log: { info(msg: string): void },
): RosterRefresher {
  const refresh = (except: Connection | null, reason: string): void => {
    if (mode !== "push") return;
    let n = 0;
    for (const p of peers) {
      if (p === except || p.clientStage !== 11 || p.isClosed) continue;
      p.sendPacket(316, (w) => w.u16(0));
      p.log.info(`${p.ip} → S→C 316 rosterRefresh (${reason})`);
      n += 1;
    }
    if (n > 0) log.info(`roster refresh id316 to ${n} lobby peer(s): ${reason}`);
  };
  // Round BB (§13.13): group3 userid list. Unlike316 (a refetch command the
  // enterer answers with its own C→S 64),240 is a pure push with no fetch —
  // the enterer needs it too, so every current stage-11 peer receives the
  // same capped list. Reader sub_4C5168 has no count clamp (3×380-byte slots)
  // → writeId240 caps at 3 rows. Real event capture-needed; this mirrors the
  // 316 stage-11 set-change hooks as the evidenced analog.
  const pushGroup3 = (reason: string): void => {
    if (group3 !== "push") return;
    const targets = [...peers].filter((p) => p.clientStage === 11 && !p.isClosed);
    if (targets.length === 0) return;
    const entries = targets
      .slice(0, 3)
      .map((p) => ({ name: p.playerName, sessionId: p.playerSessionId }));
    for (const p of targets) {
      p.sendPacket(240, (w) => writeId240(w, entries, config30 === "on"));
      p.log.info(`${p.ip} → S→C 240 group3 (${reason})`);
    }
    log.info(`group3 id240 push to ${targets.length} lobby peer(s) (${entries.length} rows): ${reason}`);
  };
  return {
    stageChanged(conn, from, to) {
      if (to === 11 && from !== 11) refresh(conn, `${conn.playerName} entered stage 11`);
      else if (from === 11 && to !== 11) refresh(null, `${conn.playerName} left stage 11 → ${to}`);
      if (to === 11 && from !== 11) pushGroup3(`${conn.playerName} entered stage 11`);
      else if (from === 11 && to !== 11) pushGroup3(`${conn.playerName} left stage 11 → ${to}`);
    },
    disconnected(conn) {
      if (conn.clientStage === 11) {
        refresh(null, `${conn.playerName} disconnected`);
        pushGroup3(`${conn.playerName} disconnected`);
      }
    },
  };
}

/**
 * Square presence broadcast (round BY, §13.17) — the join-broadcast pair the
 * inventory long listed as capture-needed. Both handlers are evidenced in the
 * binary's square dispatch (sub_5F0B15):
 *   enter (stage →20): S→C 330 `[u16 idx, 328-entry]` upsert to the OTHER
 *     stage-20 peers — handler sub_5F0878 (L436822) reads the u16 and runs the
 *     SAME sub_5EF80B the 328 loop uses (destroy+rebuild of the slot);
 *   leave (stage 20 → other, or disconnect): S→C 331 `[u16 idx]` to the
 *     remaining stage-20 peers — handler sub_5EAE0D (L432408) destroys the
 *     slot object, refreshes the map and clears the mgr lists.
 * Slot idxs are stable per occupant (first-free in Connection.squareIdx,
 * freed on leave) so a peer's cached list stays coherent across churn; the
 * client only acts while its own square gates are up (this+17244 / this+4311),
 * which is exactly the stage-20 filter this push applies. The real server's
 * event timing is still capture-blocked — this ships the evidenced analog,
 * gated behind SQUARE_JOIN=push (default none), mirroring LOBBY_ROSTER=push.
 */
export function createSquareBroadcaster(
  mode: SquareJoinMode,
  config30: Config30Mode,
  peers: Set<Connection>,
  log: { info(msg: string): void },
): {
  stageChanged(conn: Connection, from: number, to: number): void;
  disconnected(conn: Connection): void;
} {
  const occupied = (): Connection[] => [...peers].filter((p) => p.clientStage === 20 && !p.isClosed);
  const assignIdx = (conn: Connection): number => {
    const taken = new Set(
      occupied()
        .map((p) => p.squareIdx)
        .filter((i): i is number => i !== null),
    );
    let idx = 0;
    while (taken.has(idx)) idx += 1;
    conn.squareIdx = idx;
    return idx;
  };
  const broadcastLeave = (conn: Connection, idx: number, why: string): void => {
    let n = 0;
    for (const p of occupied()) {
      if (p === conn) continue;
      p.sendPacket(331, (w) => writeId331(w, idx));
      p.log.info(`${p.ip} → S→C 331 squareLeave331: idx=${idx} (${why})`);
      n += 1;
    }
    if (n > 0) log.info(`square leave id331 to ${n} stage-20 peer(s) (idx=${idx}): ${why}`);
  };
  return {
    stageChanged(conn, from, to) {
      if (mode !== "push") return;
      if (to === 20 && from !== 20) {
        const idx = assignIdx(conn);
        const row = { name: conn.playerName, sessionId: conn.playerSessionId, squareIdx: idx };
        let n = 0;
        for (const p of occupied()) {
          if (p === conn) continue;
          p.sendPacket(330, (w) => writeId330(w, row, config30 === "on"));
          p.log.info(`${p.ip} → S→C 330 squareJoin330: idx=${idx} name=${conn.playerName}`);
          n += 1;
        }
        if (n > 0) log.info(`square join id330 to ${n} stage-20 peer(s) (idx=${idx}): ${conn.playerName} entered stage 20`);
      } else if (from === 20 && to !== 20) {
        const idx = conn.squareIdx;
        conn.squareIdx = null;
        if (idx !== null) broadcastLeave(conn, idx, `${conn.playerName} left stage 20 → ${to}`);
      }
    },
    disconnected(conn) {
      if (mode !== "push" || conn.clientStage !== 20) return;
      const idx = conn.squareIdx;
      conn.squareIdx = null;
      if (idx !== null) broadcastLeave(conn, idx, `${conn.playerName} disconnected`);
    },
  };
}

/**
 * Stage-scoped dispatch (PROTOCOL.md §10 item 5, server half).
 *
 * `stages` = the clientStage values at which the client can legitimately send
 * this id (evidence: the sender's owning stage — see the register sites).
 * Out-of-stage packets are logged and dropped, mirroring the client's own
 * stage-aware receive pipeline (§12.2: general table → game table → stage
 * VT+184) on the C→S side. Ids without a scope stay ungated — their senders
 * span stages we have not fully enumerated (entry sequence, C→S 12, C→S 73/66).
 */
export class Dispatcher {
  private handlers = new Map<number, { name: string; fn: PacketHandler; stages?: readonly number[] }>();

  register(id: number, name: string, fn: PacketHandler, stages?: readonly number[]): void {
    if (this.handlers.has(id)) throw new Error(`duplicate handler for id ${id}`);
    this.handlers.set(id, { name, fn, stages });
  }

  handle(conn: Connection, id: number, reader: PayloadReader, raw: Uint8Array): boolean {
    const h = this.handlers.get(id);
    if (!h) return false;
    if (h.stages && !h.stages.includes(conn.clientStage)) {
      conn.log.warn(
        `${conn.ip} C→S ${id} ignored: client stage ${conn.clientStage}, expected ${h.stages.join("/")} (${reader.remaining} byte(s) left)`,
      );
      return true; // known id, dropped by stage scope — not "unhandled"
    }
    h.fn(conn, reader, raw);
    return true;
  }

  get size(): number {
    return this.handlers.size;
  }

  describe(): string[] {
    return [...this.handlers.entries()].map(([id, h]) => `${id}=${h.name}`);
  }
}

/** Handlers that are part of the mapped post-login protocol (PROTOCOL.md §12.6). */
export function registerPostLoginHandlers(dispatcher: Dispatcher): void {
  // scope [1]: sub_630792 (the S→C 381 handler) sets stage 11 locally, then
  // sends 389 as the reply — our tracker is still at 1 when it arrives, and
  // no other path emits 389 (re-pushing 381 later would need a scope review).
  dispatcher.register(
    389,
    "lobbyEnter",
    (conn, reader) => {
      const sessionListSize = reader.u32();
      // Client entered the lobby (S→C 381 path) and reports its session-list size.
      conn.log.info(`${conn.ip} C→S 389 lobbyEnter: sessionListSize=${sessionListSize}`);
      conn.setClientStage(11, "C→S 389 lobbyEnter"); // §12.6: sent on lobby entry
    },
    [1],
  );

  // C→S 13 = keepalive ping (round Q, §12.6): sub_62F4F7 (L495923) — the
  // main loop (CMainSystem tick sub_6301DB L496648 + WndProc sub_632FED
  // L499175) calls sub_62F94D whenever timeGetTime() − last > 0x1388 (5 s),
  // so a real client sends this every 5 seconds in any stage. Payload =
  // [u32 timeGetTime, u32 *(92176C+24), u32 *(92176C+28)] plus a 4th u32
  // (this+58) when client-config flag53 is set — flag53's only read site in
  // the whole binary. No reply is evidenced (the post-send stores to
  // 92176C+32 / this+16 have no readers) → absorb-only, ungated.
  dispatcher.register(
    13,
    "heartbeat13",
    (conn, reader) => {
      try {
        const time = reader.u32();
        const a = reader.u32();
        const b = reader.u32();
        let extra = "";
        if (reader.remaining === 4) extra = ` c=${reader.u32()}`;
        else if (reader.remaining !== 0) throw new PayloadError(`trailing ${reader.remaining} byte(s)`);
        conn.log.info(`${conn.ip} C→S 13 heartbeat13: time=${time} a=${a} b=${b}${extra}`);
      } catch (e) {
        if (e instanceof PayloadError) {
          conn.log.warn(`${conn.ip} C→S 13 heartbeat13: malformed (${e.message})`);
          return;
        }
        throw e;
      }
    },
  );

  // C→S 7 = crash-info upload (round V, §12.6): sub_62D843 (L494271) reads
  // %WINDIR%\CA_Crash_info.nfo (fopen "rt", ≤0x6400) → [str] and deletes the
  // file; sub_6589AD (L533838) reads %WINDIR%\Crash_CA.dmp.log (≤0x10000) →
  // same [str] wire. Triggers: crash-report case 3 of sub_5CDF83 (L409181,
  // stage→10 then upload) and sub_5D2D3C case 3 → sub_5D22BF (L412374: id8
  // header → id7 log → … → stage 10). No reply evidenced → absorb-only,
  // ungated (a crash can fire from any stage).
  registerAbsorb(
    dispatcher,
    7,
    undefined,
    (r) => {
      const text = r.str();
      const preview = text.slice(0, 120).replace(/\r/g, "\\r").replace(/\n/g, "\\n");
      const more = text.length > 120 ? "…" : "";
      return `len=${text.length} text="${preview}${more}"`;
    },
    true,
    "crashInfo7",
  );

  // C→S 8 = crash-dump transfer (round V, §12.6): flag 0 header
  // [u8 0, u32 v] from sub_65941E (L534322; v = sub_658F1C dump-parse output,
  // size/count semantics unmapped) and flag 1 data chunk [u8 1, u32 len, len
  // raw bytes] from sub_65879D (L533739, ≤0x3E80 per chunk; offset-driven via
  // sub_4DAA8D ← S→C 9 [u32 offset] in CStage::sub_4E1393 L199997). Flow B
  // (sub_5D22BF) sends the flag-0 header before the id7 log. Absorb-only,
  // ungated; chunk bytes are consumed byte-exact but not logged.
  registerAbsorb(
    dispatcher,
    8,
    undefined,
    (r) => {
      const kind = r.u8();
      if (kind === 0) return `flag=0 v=${r.u32()}`;
      if (kind === 1) {
        const len = r.u32();
        r.buf(len);
        return `flag=1 len=${len}`;
      }
      throw new PayloadError(`unknown flag ${kind}`);
    },
    true,
    "crashDump8",
  );
}

/**
 * Lobby-stage (stage 11) entry handlers — PROTOCOL.md §13.
 *
 * On enter (CLobbyStage::sub_4EF2D0) the client fires, in code order:
 *   314 (empty, once-flag) → 64 [u16] (once) → [79 if session-list > 0] →
 *   [299 if mode predicates] → 297 (unconditional) → [264] → [304] → [11].
 * A fresh login → lobby therefore sends 314, 64, 297.
 *
 * POST_LOBBY=id73 answers the unconditional 297 with the typed S→C 73
 * PUserInfoResult carrying only `present = 0` (sub_4374A5 stops after the
 * first u32 when it is 0). The 73↔297 pairing is inferred from the packet
 * name + timing, not proven by a client-side wait (§13.2). Round-L caveat:
 * a real client renders present=0 as its "NotRegisteredId" message box
 * (sub_4DDDCB, §13.3) — this knob tests the push path, not profile UX.
 */
export function registerLobbyHandlers(
  dispatcher: Dispatcher,
  opts: {
    postLobby: PostLobbyPush;
    roomJoin: RoomJoinMode;
    roomCreate: RoomCreateMode;
    roomList: RoomListMode;
    roomName: string;
    roomLeave: RoomLeaveMode;
    /** C→S 77 quick-join branch (§13.11) — any mode → S→C 84 when enabled (round M). */
    roomQuickJoin: RoomQuickJoinMode;
    /** C→S 67 room-detail request → S→C 86 seat body (§13.7/§13.8). */
    roomDetail: RoomDetailMode;
    /**
     * C→S 64 page fetch → S→C 72 roster fill (round R, §13.13) — `page`
     * answers with the stage-11 peers; `push` (round S) additionally arms
     * the arrival/departure S→C 316 refresh (wired in index.ts);
     * `none` = log only (default).
     */
    lobbyRoster: LobbyRosterMode;
    /**
     * UserSimpleInfo config(30) form (round BB, §13.13) — `on` emits the
     * gated `str(+264)` in every UserSimpleInfo row (72/69/328 answers).
     */
    config30: Config30Mode;
    /**
     * C→S 66 name/session click → S→C 73 profile answer (round S, §13.3) —
     * `auto` answers; `none` = absorb only (default).
     */
    profile73: Profile73Mode;
    /**
     * Lobby-state field map (round T, §13.14): `id78` pushes S→C 78 on
     * every lobby entry (C→S 297); `none` = no push (default).
     */
    lobbyState: LobbyStateMode;
    /** C→S 21 invite → S→C 24 relay (round R, §13.4) — `none` = absorb only (default). */
    roomInvite: RoomInviteMode;
    /**
     * Square entry (rounds Y/Z, §13.16/§13.17): `id100` = after the client's
     * C→S 368 arrival, push the S→C 328 square player list (stage-20 peers);
     * `none` = no list push (default —368 still absorbed).
     */
    squareEntry: SquareEntryMode;
    /**
     * C→S 391 auto-join answer (round BY, §13.16) — `none` (default) keeps the
     * absorb-only behavior; `375`/`376` reply S→C <id> [u8 0], the two evidenced
     * result packets (both clear the client's pending flag this+3053; code0 →
     * NoEmptySlot / CantFindEmptyRoom box).
     */
    squareAutoJoinReply: SquareAutoJoinReplyMode;
    /** All accepted connections — roster source (stage-11 peers) + invite targets. */
    peers: Set<Connection>;
    /** Server-side room state (§13.7) — one registry per harness/server. */
    rooms: RoomRegistry;
    /**
     * Evidenced slot broadcasts (id85 create / id88 members / id89 clear,
     * §13.7). Required — the lobby handlers are where76-join and77-leave
     * membership changes are observed.
     */
    notifier: RoomNotifier;
  },
): void {
  const {
    postLobby,
    roomJoin,
    roomCreate,
    roomList,
    roomName,
    roomLeave,
    roomQuickJoin,
    roomDetail,
    lobbyRoster,
    config30,
    profile73,
    lobbyState,
    roomInvite,
    squareEntry,
    squareAutoJoinReply,
    peers,
    rooms,
    notifier,
  } = opts;
  const logOnly = (id: number, name: string): void => {
    dispatcher.register(id, name, (conn) => {
      conn.log.info(`${conn.ip} C→S ${id} ${name} (empty)`);
    });
  };

  dispatcher.register(314, "lobbyInit", (conn) => {
    // once-flag: dword_8D61AC obj+2572 — first entry packet of a fresh session.
    conn.log.info(`${conn.ip} C→S 314 lobbyInit (empty)`);
    conn.setClientStage(11, "lobby entry (C→S 314)");
  });
  dispatcher.register(64, "lobbyPage64", (conn, reader) => {
    // u16 page index — written with sub_720A60 (2-byte writer, sub_721480);
    // sub_4C4798 aborts when the int value is negative, so the wire value is
    // always a plain u16 (obj+1047, PROTOCOL.md §13.1).
    const index = reader.u16();
    conn.log.info(`${conn.ip} C→S 64 lobbyPage64: index=${index}`);
    // Round R (§13.13): the fetch is CUserMap's page request (sub_4C4798 —
    // pending flag +1049 set until the fill lands) and S→C 72 is its answer.
    // Entries = connections currently in the lobby (stage 11), peers
    // insertion order, page = index..index+10 (group capacity 11); the
    // header echoes the requested absolute index (client stores it as
    // obj+1047 and derives the next fetch as header+rel).
    if (lobbyRoster !== "none" && conn.clientStage === 11) {
      const entries = [...peers]
        .filter((p) => p.clientStage === 11)
        .slice(index, index + 11)
        .map((p) => ({ name: p.playerName, sessionId: p.playerSessionId }));
      conn.sendPacket(72, (w) => writeId72(w, index, entries, config30 === "on"));
      conn.log.info(`${conn.ip} → S→C 72 rosterPage: header=${index} count=${entries.length}`);
    }
  });
  dispatcher.register(79, "lobbyPage79", (conn, reader) => {
    // u16 absIndex = obj+2095 + rel (sub_4C4815, §13.1 step 3); pending
    // obj+2096 set until the fill lands. Round AA (§13.13): the reply is
    // **S→C 69** — sub_4C50F2 (the fill that clears pending 2096 and stores
    // header 2095) is dispatched only by the base-table id69 branch; the
    // earlier "S→C 3" attribution was a step-number misfile (decision 17).
    // Same [u16 header, u8 count, rows] body as 72; TW never asks (§7.4's
    // id4 count must be 0 → session list 0 → this fetch is gate-skipped).
    const index = reader.u16();
    conn.log.info(`${conn.ip} C→S 79 lobbyPage79: index=${index}`);
    if (lobbyRoster !== "none" && conn.clientStage === 11) {
      const entries = [...peers]
        .filter((p) => p.clientStage === 11)
        .slice(index, index + 11)
        .map((p) => ({ name: p.playerName, sessionId: p.playerSessionId }));
      conn.sendPacket(69, (w) => writeId72(w, index, entries, config30 === "on"));
      conn.log.info(`${conn.ip} → S→C 69 group2Page: header=${index} count=${entries.length}`);
    }
  });
  logOnly(299, "lobbyFlag299"); // mode predicates !sub_62138C ∧ sub_62136D
  // --- room ops (PROTOCOL.md §13.8/§13.9/§13.10) ---
  // 75 = create room — five per-strategy shapes (§13.10), detected adaptively
  // by exact consumption (protocol/create75.ts, notes_strategy_75_83.txt):
  // normal / mission / tournament / ladder / exchange(main|else). The
  // strategy is stored on the room and selects the82/83/84/86 layouts.
  dispatcher.register(
    75,
    "roomCreate75",
    (conn, reader, raw) => {
      if (roomCreate === "none") {
        conn.log.info(`${conn.ip} C→S 75 roomCreate75 (raw, ${reader.remaining} byte(s) left)`);
        return;
      }
      const create = parseCreate75(raw);
      if (!create) {
        conn.log.warn(
          `${conn.ip} C→S 75 roomCreate75: unrecognized shape (${raw.length - 2} byte(s) payload) — ignored`,
        );
        return;
      }
      const { strategy, name, password, count, modes, a4, a5, tail, exchangeFlag, item } = create;
      if (strategy === "exchange") {
        conn.log.info(
          `${conn.ip} C→S 75 roomCreate75 (exchange flag=${exchangeFlag}): name="${name}" ` +
            `passwordLen=${password.length} sessions=${count} modes=[${modes.join(",")}]` +
            (item >= 0 ? ` item=${item}` : ""),
        );
      } else if (strategy === "tournament") {
        conn.log.info(
          `${conn.ip} C→S 75 roomCreate75 (tournament): name="${name}" passwordLen=${password.length} ` +
            `a4=${a4} sessions=${count} modes=[${modes.join(",")}] tail=${tail}`,
        );
      } else if (strategy === "ladder") {
        conn.log.info(
          `${conn.ip} C→S 75 roomCreate75 (ladder): name="${name}" passwordLen=${password.length} ` +
            `a4=${a4} sessions=${count} modes=[${modes.join(",")}] tail=${tail}`,
        );
      } else {
        conn.log.info(
          `${conn.ip} C→S 75 roomCreate75 (${strategy}): name="${name}" passwordLen=${password.length} a4=${a4} ` +
            `sessions=${count} modes=[${modes.join(",")}] a5=${a5} tail=${tail}`,
        );
      }
      if (roomCreate === "success") {
        // Slot + sessionId come from the registry (lowest free slot, monotonic id).
        // Every success reply carries the leading u8 code=0 the shared handler
        // reads first (sub_4E52D1 → strategy vt+16; round-K framing fix,
        // notes_strategy_75_83.txt §A) — then the per-strategy body (§13.10).
        const room = rooms.create(name, password, strategy, exchangeFlag);
        if (!room) {
          conn.sendPacket(82, (w) => w.u8(2)); // vector full → NoEmptySlot
          conn.log.info(`${conn.ip} ROOM_CREATE=success rejected: slot vector full (sendSeed=${conn.sendSeed})`);
          return;
        }
        if (strategy === "exchange") {
          // Exchange vt+16 sub_4F0C5D: u8 flag, u16 slot, u32 sessionId —
          // flag ≠ 0 → stage 16 (CChattingStage), == 0 → stage 17.
          conn.sendPacket(82, (w) => {
            w.u8(0); // code
            w.u8(exchangeFlag); // stage selector (echo of the create flag)
            w.u16(room.slot);
            w.u32(room.sessionId);
          });
          conn.setClientStage(exchangeFlag !== 0 ? 16 : 17, "S→C 82 create success (exchange)");
        } else if (strategy === "ladder" || strategy === "mission" || strategy === "tournament") {
          // Ladder/Mission/Tournament vt+16 (sub_4F15CF / sub_4F2233 /
          // sub_4F3ED2): u16 slot, u32 sessionId, u8 A — 62A785 := 0 locally.
          conn.sendPacket(82, (w) => {
            w.u8(0); // code
            w.u16(room.slot);
            w.u32(room.sessionId);
            w.u8(0); // A → sub_62B5CA
          });
          conn.setClientStage(12, "S→C 82 create success");
        } else {
          // Normal vt+16 sub_4F2EA6: u16 slot, u32 sessionId, u8 A, u8 B, u8 C.
          conn.sendPacket(82, (w) => {
            w.u8(0); // code
            w.u16(room.slot); // slot index (registry)
            w.u32(room.sessionId);
            w.u8(0); // A → sub_62B5CA
            w.u8(0); // B → sub_62A785
            w.u8(0); // C → sub_62A5B7
          });
          conn.setClientStage(12, "S→C 82 create success"); // vt+16 → sub_62F96A(…,12)
        }
        conn.log.info(
          `${conn.ip} ROOM_CREATE=success pushed slot=${room.slot} sessionId=${room.sessionId} ` +
            `strategy=${strategy} (sendSeed=${conn.sendSeed})`,
        );
        room.members.add(conn);
        conn.inRoomSlot = room.slot;
        notifier.created(room, conn); // id85 full update to remaining lobby peers
      } else if (roomCreate === "fail") {
        conn.sendPacket(82, (w) => w.u8(2)); // 2 = NoEmptySlot → message box only
        conn.log.info(`${conn.ip} ROOM_CREATE=fail pushed (sendSeed=${conn.sendSeed})`);
      }
    },
    [11], // create UI lives on CLobbyStage's room list (stage 11)
  );
  // 76 = join room — normal mode (§13.9): u16 roomNo, u32 sessionId,
  // str password, u8 count, count×u8 session-mode bytes. Mode 128 inserts
  // one u8 after the sessionId and is not what SERVER_LIST=self advertises.
  // 76 has three client-side shapes (§13.8) — parse adaptively from the raw
  // payload (normal dialog / exchange dialog / exchange invite-accept); a
  // payload matching nothing is warned about and dropped, connection intact.
  dispatcher.register(
    76,
    "roomJoin76",
    (conn, _reader, raw) => {
      const join = parseJoin76(raw);
      if (!join) {
        conn.log.warn(
          `${conn.ip} C→S 76 roomJoin76: unrecognized shape (${raw.length} byte(s) payload) — ignored`,
        );
        return;
      }
      const { shape, roomNo, sessionId, password, count, modes } = join;
      conn.log.info(
        `${conn.ip} C→S 76 roomJoin76 (${shape}): roomNo=${roomNo} sessionId=0x${sessionId.toString(16)} ` +
          `passwordLen=${password.length} sessions=${count} modes=[${modes.join(",")}]`,
      );
      if (roomJoin === "success") {
        // Validated answer: roomNo = slot must exist (§13.10), and a
        // password-protected room only accepts the right password —
        // otherwise 83 [u8 2] CantJoinRoom (message box, stage unchanged).
        const room = rooms.get(join.roomNo);
        if (!room) {
          conn.sendPacket(83, (w) => w.u8(2));
          conn.log.info(
            `${conn.ip} ROOM_JOIN=success rejected: no room at slot ${join.roomNo} (sendSeed=${conn.sendSeed})`,
          );
          return;
        }
        if (room.password !== "" && room.password !== join.password) {
          // §13.7: 83 code 1 = WrongPassword (distinct from 2 = CantJoinRoom,
          // which stays for "no room at slot" — round G distinct-result-codes).
          conn.sendPacket(83, (w) => w.u8(1));
          conn.log.info(
            `${conn.ip} ROOM_JOIN=success rejected: WrongPassword (code 1) at slot ${room.slot} (sendSeed=${conn.sendSeed})`,
          );
          return;
        }
        // S→C 83 success (round K): shared handler sub_4E5BAD reads the
        // leading u8 code first (framing fix, notes_strategy_75_83.txt §A),
        // then the strategy's vt+24 body + the sub_4E3FD9 tail (u16 slot,
        // u8 B, u8 A — best-effort lookup, zeros are valid). The body shape
        // follows the joining client's strategy (§13.9):
        //   - dialogExchange / inviteExchange are definitive Exchange signals
        //     (mode-128 builders) → flag echoed (≠0 → stage 16, ==0 → 17);
        //   - plain dialog → the room's create strategy (channels segregate;
        //     SERVER_LIST=self serves Normal only).
        const exFlag =
          join.shape === "dialogExchange"
            ? 1
            : join.shape === "inviteExchange"
              ? 0
              : room.strategy === "exchange"
                ? room.exchangeFlag
                : -1;
        if (exFlag >= 0) {
          // Exchange vt+24 sub_4F0B66: reads u8 (stage selector) + tail.
          conn.sendPacket(83, (w) => {
            w.u8(0); // code
            w.u8(exFlag); // ≠0 → stage 16 (CChattingStage), ==0 → stage 17
            w.u16(room.slot);
            w.u8(0); // B → sub_62A785
            w.u8(0); // A → sub_62B5CA
          });
          conn.setClientStage(exFlag !== 0 ? 16 : 17, "S→C 83 join success (exchange)");
        } else if (room.strategy === "ladder" || room.strategy === "tournament") {
          // Ladder/Tournament vt+24 (sub_4F15BF / sub_4F3EC2) read NOTHING —
          // the wire body is just the sub_4E3FD9 tail.
          conn.sendPacket(83, (w) => {
            w.u8(0); // code
            w.u16(room.slot); // tail: slot index (registry)
            w.u8(0); // B → sub_62A785
            w.u8(0); // A → sub_62B5CA
          });
          conn.setClientStage(12, "S→C 83 join success");
        } else {
          // Normal / Mission vt+24 read u8 C (sub_4F2C4B / sub_4F220B →
          // sub_62A5B7) + tail.
          conn.sendPacket(83, (w) => {
            w.u8(0); // code
            w.u8(0); // C → sub_62A5B7
            w.u16(room.slot); // slot index (registry)
            w.u8(0); // B → sub_62A785 (room type)
            w.u8(0); // A → sub_62B5CA
          });
          conn.setClientStage(12, "S→C 83 join success"); // vt+24 → sub_62F96A(…,12)
        }
        conn.log.info(
          `${conn.ip} ROOM_JOIN=success pushed slot=${room.slot} strategy=${room.strategy} ` +
            (exFlag >= 0 ? `exchangeFlag=${exFlag} ` : "") +
            `(sendSeed=${conn.sendSeed})`,
        );
        room.members.add(conn);
        conn.inRoomSlot = room.slot;
        // Stage first, then broadcast: the joiner is already stage 12, so the
        // mask 0x004 update reaches only peers still browsing the list — the
        // joinable predicate (sub_4E3AC9) must see the new count immediately.
        notifier.membersChanged(room);
      } else if (roomJoin === "fail") {
        conn.sendPacket(83, (w) => w.u8(2)); // 2 = CantJoinRoom → message box only
        conn.log.info(`${conn.ip} ROOM_JOIN=fail pushed (sendSeed=${conn.sendSeed})`);
      }
    },
    [11], // join reads the lobby's slot vector (L205152) — only valid from the list view
  );
  // 77 = u8 count, count×u8, u8 mode (§13.8/§13.11). Round-G evidence: the
  // ONLY 77 builder is `sub_4E86E4` (L206437), called exclusively from
  // quick-join senders — lobby commands 2012 AutoJoin / 2015 QuickJoin, the
  // autojoin-type dialog, and S→C 239's pending branch. Mode byte (round M,
  // §13.11): flag61 off → 8 (cmd2012) / 2 (cmd2015); flag61 on → the picker
  // registry value dword_8D1ACC+340 ∈ 0..7 (0 All, 1 Default, 2 NpcBattle,
  // 3 AIBattle, 4 Rehab, 5 Hedgehog, 6 FlagHunt, 7 TimeBomb — labels from
  // CSelectAutoJoinTypeDlg::sub_495E96). ANY mode is a quick-join request
  // when ROOM_QUICKJOIN is on (the only 77 builder is the quick-join
  // family); the knob-off default keeps the original ROOM_LEAVE=id156 model
  // (S→C 156 → sub_518501 → stage 11).
  // The client's OWN leave path sends C→S 78 instead (handler below).
  dispatcher.register(
    77,
    "roomLeave77",
    (conn, reader) => {
      const count = reader.u8();
      const sessions: number[] = [];
      for (let i = 0; i < count; i++) sessions.push(reader.u8());
      const mode = reader.u8();
      conn.log.info(
        `${conn.ip} C→S 77 roomLeave77: sessions=[${sessions.join(",")}] mode=${mode}`,
      );
      if (roomQuickJoin !== "none") {
        // Quick-join (§13.11): pick the lowest empty password-less room.
        // Stage gate keeps the sender in the lobby — the joiner is excluded
        // from the members broadcast exactly like a76 join.
        if (roomQuickJoin === "fail") {
          conn.sendPacket(84, (w) => w.u8(2)); // CantFindEmptyRoom → message box only
          conn.log.info(`${conn.ip} ROOM_QUICKJOIN=fail pushed 84 [u8 2] (sendSeed=${conn.sendSeed})`);
          return;
        }
        const room = rooms.findQuickJoin();
        if (!room) {
          conn.sendPacket(84, (w) => w.u8(2)); // CantFindEmptyRoom
          conn.log.info(`${conn.ip} ROOM_QUICKJOIN=success: no open room → 84 [u8 2] (sendSeed=${conn.sendSeed})`);
          return;
        }
        // S→C 84 code0 → strategy vt+20 (sub_4F2C2E, no further reads):
        // u16 slot, u32 (client discards — sessionId comes from the local
        // slot), u8 B, u8 A (sub_62A785 / sub_62B5CA — zeros like 83).
        conn.sendPacket(84, (w) => {
          w.u8(0);
          w.u16(room.slot);
          w.u32(room.sessionId);
          w.u8(0); // B → sub_62A785
          w.u8(0); // A → sub_62B5CA
        });
        conn.log.info(
          `${conn.ip} ROOM_QUICKJOIN=success pushed 84 slot=${room.slot} sessionId=${room.sessionId} mode=${mode} (sendSeed=${conn.sendSeed})`,
        );
        // vt+20 stage is strategy-side: Exchange sub_4F0B56 → 16, everyone
        // else → 12 (§13.10) — mirror the target room's strategy.
        conn.setClientStage(
          room.strategy === "exchange" ? 16 : 12,
          "S→C 84 quick-join success",
        );
        room.members.add(conn);
        conn.inRoomSlot = room.slot;
        notifier.membersChanged(room);
        return;
      }
      if (roomLeave === "id156") {
        // Vacate first (bookkeeping), then the stage transition, then the
        // evidenced slot broadcast — the leaver is back in stage 11, so both
        // the member-count update (id88 bit 0x004) and a room-deletion clear
        // (id89) reach them along with any other list browsers.
        const vacated = rooms.vacate(conn);
        conn.sendPacket(156); // empty body — sub_518501 reads no fields
        conn.log.info(`${conn.ip} ROOM_LEAVE=id156 pushed (sendSeed=${conn.sendSeed})`);
        conn.setClientStage(11, "S→C 156 room leave"); // sub_518501 → sub_62F96A(11) (Normal path)
        if (vacated) {
          if (vacated.deleted) notifier.deleted(vacated.room);
          else notifier.membersChanged(vacated.room);
        }
      }
    },
    [11, 12],
  );

  // C→S 391 = square-stage auto-join (round M, §13.11): the same
  // autojoin-type registry byte as77's flag61 mode (dword_8D1ACC+340, 0..7).
  // Senders: CSquareStage button6001 (sub_5ED03F L434226) and the type
  // picker's item-activate at stage 20 (sub_4952E4 L136669) — both funnel
  // through sub_5E9A2E (once-flag this+3053). Reply resolved round BY: the
  // pending flag is cleared by S→C 375/376 (handlers sub_5ECE69/sub_5ECF54
  // zero this+3053 before reading their u8) — 375 code0 → "NoEmptySlot",
  // 376 code0 → "CantFindEmptyRoom"; which failure the real TW server picks
  // is capture-blocked, so the answer ships behind SQUARE_AUTOJOIN_REPLY
  // (default none = absorb-only, unchanged behavior).
  // Ungated (settled round M): the senders are stage-20 UI, but the absorb
  // predates the square-entry mapping and stays scope-free.
  dispatcher.register(391, "squareAutoJoin391", (conn, reader) => {
    try {
      const mode = reader.u8();
      if (reader.remaining !== 0) throw new PayloadError(`trailing ${reader.remaining} byte(s)`);
      conn.log.info(`${conn.ip} C→S 391 squareAutoJoin391: mode=${mode}`);
      if (squareAutoJoinReply !== "none") {
        const replyId = Number(squareAutoJoinReply);
        conn.sendPacket(replyId, (w) => w.u8(0));
        conn.log.info(`${conn.ip} → S→C ${replyId} squareAutoJoinResult: code=0 (SQUARE_AUTOJOIN_REPLY=${squareAutoJoinReply})`);
      }
    } catch (e) {
      if (e instanceof PayloadError) {
        conn.log.warn(`${conn.ip} C→S 391 squareAutoJoin391: malformed (${e.message})`);
        return;
      }
      throw e;
    }
  });

  // 78 = lobby-arrival sync (§13.11): the bare C→S 78 (`sub_62F476`, L495896)
  // is sent on EVERY stage→11 transition — S→C 156's handler, the local leave
  // command path (CGameStage → sub_518501), chatting/exchange exits, and the
  // S→C 100 stage directive. The real client's own room-leave therefore
  // notifies the server ONLY via 78: vacate any membership and broadcast the
  // evidenced slot update (88 count move / 89 clear) — idempotent for arrivals
  // that were never in a room. Gate [11,12]: the client is already at 11 when
  // it sends, while our tracker may still read 12 (client-initiated leave).
  dispatcher.register(
    78,
    "lobbyArrival78",
    (conn) => {
      conn.log.info(`${conn.ip} C→S 78 lobbyArrival78 (empty)`);
      const vacated = rooms.vacate(conn);
      if (vacated) {
        conn.log.info(`${conn.ip} lobby arrival vacated slot=${vacated.room.slot} deleted=${vacated.deleted}`);
        if (vacated.deleted) notifier.deleted(vacated.room);
        else notifier.membersChanged(vacated.room);
      }
    },
    [11, 12],
  );
  // 368 = square arrival (round Y, §13.16) — the square mirror of 78: bare
  // [empty] from sub_62F4B5 (selection-state reset + send), called by five
  // stage-transition sites — S→C 100 [20] is the unconditional one, the other
  // four are stage-code 120/121 square-channel branches — plus four cancel/
  // error paths inside CSquareStage's S→C 12 handler (sub_5E9BA6). Ungated:
  // senders span stages 10/11/12/20. Vacates like 78 (idempotent); unlike 78
  // it updates the tracker — making stage 20 visible is the point of the
  // absorb (slot-stage gates and the square absorbs key off clientStage).
  dispatcher.register(368, "squareArrival368", (conn, reader) => {
    if (reader.remaining !== 0) {
      conn.log.warn(`${conn.ip} C→S 368 squareArrival368: malformed (trailing ${reader.remaining} byte(s))`);
      return;
    }
    conn.log.info(`${conn.ip} C→S 368 squareArrival368 (empty)`);
    const vacated = rooms.vacate(conn);
    if (vacated) {
      conn.log.info(`${conn.ip} square arrival vacated slot=${vacated.room.slot} deleted=${vacated.deleted}`);
      if (vacated.deleted) notifier.deleted(vacated.room);
      else notifier.membersChanged(vacated.room);
    }
    conn.setClientStage(20, "C→S 368 square arrival");
    // Round Z (§13.17): the evidenced square flow — after its arrival the
    // client's sub_5F08BF waits for the player list (gate this+17244, set by
    // the stage transition that precedes the 368 send at L195374-195375).
    // Stage-20 occupants only (mirror of the lobby roster's stage-11 filter).
    // Round BY: the join-broadcast half ships as S→C 330/331 behind
    // SQUARE_JOIN=push (createSquareBroadcaster, fired by this very
    // setClientStage via onStageChange); this 328 then hands the newcomer the
    // current set with each occupant's stable squareIdx.
    if (squareEntry === "id100") {
      const entries = [...peers]
        .filter((p) => p.clientStage === 20)
        .map((p) => ({ name: p.playerName, sessionId: p.playerSessionId, squareIdx: p.squareIdx ?? undefined }));
      conn.sendPacket(328, (w) => writeId328(w, entries, config30 === "on"));
      conn.log.info(`${conn.ip} → S→C 328 squareList328: count=${entries.length} (sendSeed=${conn.sendSeed})`);
    }
  });
  // 367 = square player-list ack (round Z, §13.17): bare reply emitted by
  // sub_5F08BF after it consumes a 328 (refetches C→S 64 at L436882 too).
  // Gate [20]: the sender lives in CSquareStage's dispatch table, which only
  // runs at stage 20 — and our tracker is at 20 whenever a 328 went out.
  dispatcher.register(367, "squareList367", (conn, reader) => {
    if (reader.remaining !== 0) {
      conn.log.warn(`${conn.ip} C→S 367 squareList367: malformed (trailing ${reader.remaining} byte(s))`);
      return;
    }
    conn.log.info(`${conn.ip} C→S 367 squareList367 (empty)`);
  }, [20]);

  // Round BY: the rest of the square C→S family (§13.16) — every sender is a
  // CSquareStage method (0x5E8..0x5EF region), so each is stage-gated [20]
  // like 367. None of them arms a client-side pending flag (374's 3054/3055
  // pair is a 1.5 s rate-limit latch cleared on send; 379 shows the
  // "SquareOtherRequesting" box instead of sending while 3053/3930 are
  // latched), so absorb-with-parse is wire-safe. Shapes are the exact
  // builder write sequences (A40=u8, A60=u16, A80=u32).
  dispatcher.register(366, "squareReady366", (conn, reader) => {
    if (reader.remaining !== 0) {
      conn.log.warn(`${conn.ip} C→S 366 squareReady366: malformed (trailing ${reader.remaining} byte(s))`);
      return;
    }
    conn.log.info(`${conn.ip} C→S 366 squareReady366 (empty — square stage init done, sub_5EE8B4)`);
  }, [20]);
  dispatcher.register(373, "squareObjSync373", (conn, reader) => {
    try {
      const state = reader.u16();
      const countA = reader.u8();
      const countB = reader.u16();
      if (reader.remaining !== 0) throw new PayloadError(`trailing ${reader.remaining} byte(s)`);
      conn.log.info(`${conn.ip} C→S 373 squareObjSync373: state=${state} countA=${countA} countB=${countB}`);
    } catch (e) {
      if (e instanceof PayloadError) {
        conn.log.warn(`${conn.ip} C→S 373 squareObjSync373: malformed (${e.message})`);
        return;
      }
      throw e;
    }
  }, [20]);
  dispatcher.register(374, "squareRateAction374", (conn, reader) => {
    try {
      const state = reader.u16();
      const count = reader.u8();
      if (reader.remaining !== 0) throw new PayloadError(`trailing ${reader.remaining} byte(s)`);
      conn.log.info(`${conn.ip} C→S 374 squareRateAction374: state=${state} count=${count}`);
    } catch (e) {
      if (e instanceof PayloadError) {
        conn.log.warn(`${conn.ip} C→S 374 squareRateAction374: malformed (${e.message})`);
        return;
      }
      throw e;
    }
  }, [20]);
  dispatcher.register(375, "squareEnter375", (conn, reader) => {
    try {
      const state = reader.u16();
      const a = reader.u8();
      const b = reader.u8();
      if (reader.remaining !== 0) throw new PayloadError(`trailing ${reader.remaining} byte(s)`);
      conn.log.info(`${conn.ip} C→S 375 squareEnter375: state=${state} a=${a} b=${b}`);
    } catch (e) {
      if (e instanceof PayloadError) {
        conn.log.warn(`${conn.ip} C→S 375 squareEnter375: malformed (${e.message})`);
        return;
      }
      throw e;
    }
  }, [20]);
  dispatcher.register(376, "squareBomber376", (conn, reader) => {
    try {
      const state = reader.u16();
      const key = reader.u32();
      const a = reader.u8();
      const b = reader.u8();
      if (reader.remaining !== 0) throw new PayloadError(`trailing ${reader.remaining} byte(s)`);
      conn.log.info(`${conn.ip} C→S 376 squareBomber376: state=${state} key=${key} a=${a} b=${b}`);
    } catch (e) {
      if (e instanceof PayloadError) {
        conn.log.warn(`${conn.ip} C→S 376 squareBomber376: malformed (${e.message})`);
        return;
      }
      throw e;
    }
  }, [20]);
  dispatcher.register(378, "squareNotify378", (conn, reader) => {
    try {
      const v = reader.u16();
      if (reader.remaining !== 0) throw new PayloadError(`trailing ${reader.remaining} byte(s)`);
      conn.log.info(`${conn.ip} C→S 378 squareNotify378: v=${v} (client-side gated by config bitmask key1, sub_655057(1))`);
    } catch (e) {
      if (e instanceof PayloadError) {
        conn.log.warn(`${conn.ip} C→S 378 squareNotify378: malformed (${e.message})`);
        return;
      }
      throw e;
    }
  }, [20]);
  dispatcher.register(379, "squareRequest379", (conn, reader) => {
    try {
      const a = reader.u16();
      const b = reader.u16();
      if (reader.remaining !== 0) throw new PayloadError(`trailing ${reader.remaining} byte(s)`);
      conn.log.info(`${conn.ip} C→S 379 squareRequest379: a=${a} b=${b}`);
    } catch (e) {
      if (e instanceof PayloadError) {
        conn.log.warn(`${conn.ip} C→S 379 squareRequest379: malformed (${e.message})`);
        return;
      }
      throw e;
    }
  }, [20]);
  dispatcher.register(380, "squarePlayPrompt380", (conn, reader) => {
    try {
      const state = reader.u16();
      const target = reader.u16();
      const code = reader.u8();
      if (reader.remaining !== 0) throw new PayloadError(`trailing ${reader.remaining} byte(s)`);
      conn.log.info(`${conn.ip} C→S 380 squarePlayPrompt380: state=${state} target=${target} code=${code} (reply to S→C 350)`);
    } catch (e) {
      if (e instanceof PayloadError) {
        conn.log.warn(`${conn.ip} C→S 380 squarePlayPrompt380: malformed (${e.message})`);
        return;
      }
      throw e;
    }
  }, [20]);
  dispatcher.register(382, "squareObjList382", (conn, reader) => {
    try {
      const a = reader.u8();
      const b = reader.u8();
      const n = reader.u16();
      const rows: string[] = [];
      for (let i = 0; i < n; i++) rows.push(`${reader.u8()}/${reader.u8()}`);
      if (reader.remaining !== 0) throw new PayloadError(`trailing ${reader.remaining} byte(s)`);
      conn.log.info(`${conn.ip} C→S 382 squareObjList382: a=${a} b=${b} n=${n} rows=[${rows.join(" ")}] (reply to S→C 354)`);
    } catch (e) {
      if (e instanceof PayloadError) {
        conn.log.warn(`${conn.ip} C→S 382 squareObjList382: malformed (${e.message})`);
        return;
      }
      throw e;
    }
  }, [20]);
  // Round BZ-cont: quest / profile / login-dialog / chat-config absorbs —
  // the reachable remainder of the census open set after the re-id sweep
  // (all shapes are the exact builder write sequences; A40=u8, A60=u16,
  // A80=u32, AD0=str).
  // 43/44 = CQuestWnd quest action `[u8, u32, u32]` (43: sub_4B2195
  // L375246, u8 = this+304, u32 = sub_64AFBE result, u32 = slot; 44:
  // sub_59F41B L371831, same shape) — the quest UI opens over the lobby
  // (clientStage 11, LOBBY_STATE=id78 pushes the S→C 78 state that lists
  // quest rows); both pair with S→C 78.
  registerAbsorb(dispatcher, 43, [11], (r) => {
    const a = r.u8(), b = r.u32(), c = r.u32();
    return `u8=${a} u32a=${b} u32b=${c}`;
  }, true, "questAction43");
  registerAbsorb(dispatcher, 44, [11], (r) => {
    const a = r.u8(), b = r.u32(), c = r.u32();
    return `u8=${a} u32a=${b} u32b=${c}`;
  }, true, "questAction44");
  // 65 = MyPage form submit `[u8, str, str, u8, str, u8, str, str, u8]`
  // (sub_598BB3 L366744-62 single path; the conditional tail
  // sub_595A5F(this+50076) re-ids the SAME packet to 295 `[u8, str]` —
  // see 295 below, registered as its own id).
  registerAbsorb(dispatcher, 65, [11], (r) => {
    const u8a = r.u8(), s1 = r.str(), s2 = r.str(), u8b = r.u8();
    const s3 = r.str(), u8c = r.u8(), s4 = r.str(), s5 = r.str(), u8d = r.u8();
    return `u8a=${u8a} s1=${s1} s2=${s2} u8b=${u8b} s3=${s3} u8c=${u8c} s4=${s4} s5=${s5} u8d=${u8d}`;
  }, true, "profileForm65");
  // 68 = MyPage string request `[str]` (sub_58D1EB L357938 + parallel
  // senders L182085/L196565/L368766); the same builder re-ids the packet
  // to 293 `[str]` then conditionally to 296 `[str]` — three sends, one
  // ctor (gated *(this+3065)==0 for 296).
  registerAbsorb(dispatcher, 68, [11], (r) => {
    const v = r.str();
    return `str=${v}`;
  }, true, "profileStr68");
  registerAbsorb(dispatcher, 293, [11], (r) => {
    const v = r.str();
    return `str=${v}`;
  }, true, "profileMyPage293");
  // 295 = the 65 follow-up `[u8, str]` (re-id at L366759 after the 65
  // finalize — send order: 65, then 295).
  registerAbsorb(dispatcher, 295, [11], (r) => {
    const a = r.u8(), b = r.str();
    return `u8=${a} str=${b}`;
  }, true, "profileFormTail295");
  // 296 = the 68/293 sequence's conditional third send `[str]` (re-id
  // L357921).
  registerAbsorb(dispatcher, 296, [11], (r) => {
    const v = r.str();
    return `str=${v}`;
  }, true, "profileStr296");
  // 29 = CNexonClubDlg `[str, str]` (sub_4BF67A L113398-23 — str1
  // unconditional, str2 from the flag64 md5 branch or the plain field)
  // — login-stage dialog (clientStage 1).
  registerAbsorb(dispatcher, 29, [1], (r) => {
    const a = r.str(), b = r.str();
    return `a=${a} b=${b}`;
  }, true, "nexonClub29");
  // 32 = CEKeyClientHandler `[u8 count, count×(str, u8, u32)]`
  // (sub_5EF629 L406809-39 — count byte then the entry loop) —
  // login-stage key auth.
  registerAbsorb(dispatcher, 32, [1], (r) => {
    const n = r.u8();
    const items: string[] = [];
    for (let i = 0; i < n; i++) items.push(`str="${r.str()}" u8=${r.u8()} u32=${r.u32()}`);
    return `count=${n} items=[${items.join(", ")}]`;
  }, true, "keyAuth32");
  // 34 = CNewUserWithPTDlg `[u8, str]` ×2 (L163549/L164196 region),
  // 36 = `[str, str, u8]` (L164196-98), 35 = `[str×5, u8, str, str]`
  // (L163790-97) — login-stage new-user dialogs.
  registerAbsorb(dispatcher, 34, [1], (r) => {
    const a = r.u8(), b = r.str();
    return `u8=${a} str=${b}`;
  }, true, "newUser34");
  registerAbsorb(dispatcher, 35, [1], (r) => {
    const s1 = r.str(), s2 = r.str(), s3 = r.str(), s4 = r.str(), s5 = r.str();
    const a = r.u8(), s6 = r.str(), s7 = r.str();
    return `s1=${s1} s2=${s2} s3=${s3} s4=${s4} s5=${s5} u8=${a} s6=${s6} s7=${s7}`;
  }, true, "newUser35");
  registerAbsorb(dispatcher, 36, [1], (r) => {
    const a = r.str(), b = r.str(), c = r.u8();
    return `s1=${a} s2=${b} u8=${c}`;
  }, true, "newUser36");
  // 45 = CFindPasswordDlg `[str, str, str]` (L158229-55 — str1, the
  // flag64 md5/plain str2, str3) — login stage.
  registerAbsorb(dispatcher, 45, [1], (r) => {
    const a = r.str(), b = r.str(), c = r.str();
    return `a=${a} b=${b} c=${c}`;
  }, true, "findPassword45");
  // 16 = chat-config submit `[u8 count, count×str]` — two send sites:
  // L173300 (instance-manager family, count = v5) and L184831 (the
  // count=1 variant of the DenyAllChatOn save path, shared with 47).
  // Stage uncertain (dialog over lobby or chatting) → ungated.
  registerAbsorb(dispatcher, 16, undefined, (r) => {
    const n = r.u8();
    const items: string[] = [];
    for (let i = 0; i < n; i++) items.push(r.str());
    return `count=${n} items=[${items.join(", ")}]`;
  }, true, "chatConfig16");
  // 39 = `[u8 0]` permission ack (CPermissionMan region, L170082-84) —
  // stage uncertain → ungated.
  registerAbsorb(dispatcher, 39, undefined, (r) => {
    const v = r.u8();
    return `u8=${v}`;
  }, true, "permission39");
  // 47 = the chat-config save's dword_8D1928 variant `[u32, u8, str]`
  // (L184825-34, v14[2540]==1 path; the shared tail after the id split
  // writes nothing more to the packet — send via sub_661042 rate limiter).
  registerAbsorb(dispatcher, 47, undefined, (r) => {
    const a = r.u32(), b = r.u8(), c = r.str();
    return `u32=${a} u8=${b} str=${c}`;
  }, true, "chatConfig47");
  // 22 = instance/notice name `[u8 key, str name]` — nine send sites, all
  // guarded by a non-empty instance-manager lookup (sub_618F3D on
  // dword_8D1934): square 373-companions L431968/432042, CChatStage
  // L188684/189535, CPrepareStage L221750, CPrepareStagePractice L225859,
  // CGameStage L252104/252603, and the in-game '-' chat command
  // (sub_609172 case '-' → sub_453F3B, L81421). The receive side
  // (S→C 22, sub_521F98 L256084) parses a delimited notice string
  // (" : " / ", " → kind 0/1/2) — different shape, id reuse. Absorb-only;
  // stages = the five sender families.
  registerAbsorb(dispatcher, 22, [12, 13, 16, 18, 20], (r) => {
    const key = r.u8();
    const name = r.str();
    return `key=${key} name=${name}`;
  }, true, "instanceName22");
  // 20 = chat-context pair `[str, str]` — single site sub_4CF61D L184627
  // (AD0 ×2: stored field-string at chat+10068, then the input Src), called
  // only from CChatStage::sub_4D0121 L185025/185044 — the chat family's
  // VT+184 override (CChattingStage/CSessionStage +9 inherit it; every
  // other numbered stage defines its own: lobby sub_4EC5C2, game sub_524A9A,
  // square sub_5F0B15, prepare sub_5053AF, exchange sub_5C80FF). The send
  // runs behind the receive guard `a2 == 256 && a3 == 13` (a server push
  // our reference never sends) + local sub_4986EC/sub_4CEF0A field checks;
  // no pending flag is written, so the absorb is wire-safe. Stage 16 only.
  registerAbsorb(dispatcher, 20, [16], (r) => {
    const a = r.str();
    const b = r.str();
    return `s1="${a}" s2="${b}"`;
  }, true, "chatPair20");

  // 37 = shop session-list upload `[u8 state, u8 n, n×(str, u32), u8 b,
  // u32 c]` — single site sub_577B7D L340061 (CShopConnectionMan): state =
  // shop-object this+8, names/ids pulled from the lobby session list
  // (sub_662288/sub_662268), b = this+28, trailing u32 = dword_8D2A24+8.
  // Trigger = S→C 261 shop-connect ok (§13.7 row; routed in stages
  // 10/11/12/16 via sub_4DBF05 wrappers sub_5DEC5A/sub_4E2BDF/
  // sub_4F898F/L191897) — we never push 261, so it never fires; no wire
  // pending is armed (shop state is local). Companion 321 below.
  registerAbsorb(dispatcher, 37, [10, 11, 12, 16], (r) => {
    const state = r.u8();
    const n = r.u8();
    const rows: string[] = [];
    for (let i = 0; i < n; i++) rows.push(`${r.str()}=${r.u32()}`);
    const b = r.u8();
    const c = r.u32();
    return `state=${state} count=${n} rows=[${rows.join(", ")}] b=${b} c=${c}`;
  }, true, "shopSession37");
  // 321 = bare companion sent right after 37 when shop state this+8 == 2
  // (L340085-92, no payload writes). Same trigger/gate as 37.
  registerAbsorb(dispatcher, 321, [10, 11, 12, 16], () => "(empty)", true, "shopFlag321");

  // 70 = chat notice `[u8 kind, str]` — three sites, kinds 0/1/2:
  // L185127 (kind0, inside sub_4D025E — routed from CChatStage::
  // sub_4D27EA's id chain at L187058, i.e. an S→C push response),
  // L186326 (kind2, guard dword_8D1ACC+3380) and L186416 (kind1, guards
  // v9==3 ∧ sub_62F67C(dword_8D1AC0)==-1) inside the chat-family virtual
  // sub_4D185E (CChatStage/CChattingStage/CSessionStage +9 — its wire id
  // sits in the unmapped VT slot). Both triggers are server pushes we
  // never send; no pending flag is written. Gate = the CChatStage
  // dispatch chain (lobby sub_4EC5C2 → sub_4D27EA → CStage per §13.7,
  // plus prepare/chat/exchange/practice descendants).
  registerAbsorb(dispatcher, 70, [11, 12, 16, 17, 18], (r) => {
    const kind = r.u8();
    const text = r.str();
    return `kind=${kind} str="${text}"`;
  }, true, "chatNotice70");
  // 72 = chat-instance report `[u8, u8, u8, count×str]` — single site
  // sub_4C2765 L173288 (dword_8D1934 instance manager). It sends through
  // the connection's +13/+14 dispatchers (channel sockets — our reference
  // server never issues a channel directive, so it never arrives), then
  // RE-IDS the same buffer to 16 via sub_5FDBDA → sub_721200 which resets
  // the payload cursor (`*(this+6)=0`) and re-sends as
  // `[u8 count, count×str]` — this rewind is why the 16 absorb's shape
  // is correct. Stage moot on the main socket → ungated.
  registerAbsorb(dispatcher, 72, undefined, (r) => {
    const a = r.u8(), b = r.u8(), n = r.u8();
    const items: string[] = [];
    for (let i = 0; i < n; i++) items.push(r.str());
    return `u8a=${a} u8b=${b} count=${n} items=[${items.join(", ")}]`;
  }, true, "chatInstance72");
  // 74 = type/record state report `[u8, u8]` — global helper sub_67698A
  // L560413 (dword_91D134 game-type table), four callers across
  // shop/profile/misc regions (L355867/L362967/L471361/L476653) →
  // fire-from-many-places state report → ungated.
  registerAbsorb(dispatcher, 74, undefined, (r) => {
    const a = r.u8(), b = r.u8();
    return `u8a=${a} u8b=${b}`;
  }, true, "typeState74");

  // 81 = shop/market-stage state announce `[u16, u32]` — twin sites
  // sub_584602 L350898 (CShopStageNew dispatch) + sub_5DEEF0 L422698
  // (CUserMarketStage dispatch), both id==100 handlers INSIDE those
  // stages' own tables (L356836/L424493): read the incoming u16 stage
  // code, guard sub_4DAC0B, then build from dword_8D1814 state
  // (sub_62C147 u16 + sub_62A76A u32) and transition sub_62F96A(...,v1).
  // The CStage fall-through's own id100 handler (sub_4DBE0A, §13.16) is
  // the one our SQUARE_ENTRY=id100 push reaches — the shop/market
  // handlers only run inside stages we never enter → unreachable today,
  // no pending written → ungated.
  registerAbsorb(dispatcher, 81, undefined, (r) => {
    const a = r.u16(), b = r.u32();
    return `u16=${a} u32=${b}`;
  }, true, "shopStage81");

  // 105 = CUserRestrictDlg confirm `[str, u16 period, u8, str, (u8 iff
  // init.xml config map key32)]` — builder sub_488713 L127223 (round-BX
  // pinned); the optional trailing u8 is config-gated client-side, so the
  // absorb reads it LENIENTLY (only if bytes remain). Follow-up 364 below
  // fires when period != 1021. Dialog opens only on a server push we
  // never send → ungated, no pending.
  registerAbsorb(dispatcher, 105, undefined, (r) => {
    const reason = r.str();
    const period = r.u16();
    const code = r.u8();
    const target = r.str();
    const extra = r.remaining > 0 ? r.u8() : undefined;
    return `str="${reason}" period=${period} u8=${code} target="${target}"${extra !== undefined ? ` extra=${extra}` : ""}`;
  }, false, "restrictConfirm105");
  // 364 = slash-command packet `[str, str]` — three sites, all
  // AD0(str)+AD0(str): L127239 ("/kickoff" + reason, the 105 follow-up),
  // L187440 (chat region, Src+Str), L352466 ("/sc" + "UpdateFxItem",
  // after the 291 shop sync). Mixed dialog/chat/shop stages → ungated.
  registerAbsorb(dispatcher, 364, undefined, (r) => {
    const a = r.str(), b = r.str();
    return `cmd="${a}" arg="${b}"`;
  }, true, "slashCmd364");
  // 291 = fx-item sync `[u32, u32 count, count×(u32,u32,u32)]` — single
  // site sub_585EFA L352438 (dword_8D2A20 fx table; census [u32×5] =
  // count=1 rendering), sent via sub_62F011 then followed by 364
  // ("/sc","UpdateFxItem"). Shop-region, never entered → ungated.
  registerAbsorb(dispatcher, 291, undefined, (r) => {
    const a = r.u32(), n = r.u32();
    const rows: number[] = [];
    for (let i = 0; i < n; i++) rows.push(r.u32(), r.u32(), r.u32());
    return `u32a=${a} count=${n} rows=[${rows.join(", ")}]`;
  }, true, "fxSync291");
  // 392 = square play-map object announce `[u16 objectId, u8 mode]` —
  // single site sub_5FA01B L445721 (CSquarePlayMap::sub_5FAB8C tick,
  // round-BX pinned), routed through the connection's +14 dispatcher
  // (alternate transport — never our TCP stream) → ungated, never fires.
  registerAbsorb(dispatcher, 392, undefined, (r) => {
    const id = r.u16(), mode = r.u8();
    return `objectId=${id} mode=${mode}`;
  }, true, "playMap392");
  // 394 = UI-selection announce `[u16]` — two builders: sub_473B9D
  // L110250 (sends 0xFFFF clear; CGlobalButtonDlg command 6012, config
  // map key52) and sub_482D39 L122677 (selected row; tournament-table
  // commands 0x443-0x449). Global/tournament dialogs → ungated.
  registerAbsorb(dispatcher, 394, undefined, (r) => {
    const v = r.u16();
    return `u16=${v}`;
  }, true, "uiSelect394");
  // (106 = builder sub_4BB968 L166564 is bare with ZERO callers/refs —
  // dead code; the client can never build it → stays unregistered.)

  // ── shop/market-stage batch (all single-site, no pending; the stages
  // are CShopStageNew/CUserMarketStage — never entered in our flows, so
  // every one is unreachable-today and ungated, like 81/291). ──────────
  // 298 = [u8] — default ctor + re-id sub_5FDBE8(298) L350853 (shop
  //   state byte this+69484), send sub_62F011.
  registerAbsorb(dispatcher, 298, undefined, (r) => {
    const v = r.u8();
    return `u8=${v}`;
  }, true, "shopState298");
  // 320 = [u8] — sub_5C6770 region L339792 (shop), arg byte.
  registerAbsorb(dispatcher, 320, undefined, (r) => {
    const v = r.u8();
    return `u8=${v}`;
  }, true, "shopCmd320");
  // 324 = [u8, u8] — CUserMarketStage L422656 (guard this+17372==0),
  //   kind + shop state this+69484.
  registerAbsorb(dispatcher, 324, undefined, (r) => {
    const a = r.u8(), b = r.u8();
    return `u8a=${a} u8b=${b}`;
  }, true, "marketFlag324");
  // 327 = [u8] — CUserMarketStage L422599 (guard this+2549≠0 after the
  //   6202 command), shop state this+69484.
  registerAbsorb(dispatcher, 327, undefined, (r) => {
    const v = r.u8();
    return `u8=${v}`;
  }, true, "marketState327");
  // 328 = [u8, u8, u16, u8] — CUserMarketStage L421575 (row identity:
  //   sub_5DB6CD + a2 fallback sub_5DB6DE, u16 this+23292, u8 this+23296).
  registerAbsorb(dispatcher, 328, undefined, (r) => {
    const a = r.u8(), b = r.u8(), c = r.u16(), d = r.u8();
    return `u8a=${a} u8b=${b} u16=${c} u8c=${d}`;
  }, true, "marketRow328");
  // 329 = [u32, u32] — CUserMarketStage L425490 (purchase confirm; the
  //   nearby UMErrNotEnoughLucci box is the failure path).
  registerAbsorb(dispatcher, 329, undefined, (r) => {
    const a = r.u32(), b = r.u32();
    return `u32a=${a} u32b=${b}`;
  }, true, "marketBuy329");
  // 330 = [u32] — CUserMarketStage L420108 (single u32 request).
  registerAbsorb(dispatcher, 330, undefined, (r) => {
    const v = r.u32();
    return `u32=${v}`;
  }, true, "marketReq330");
  // 331 = [str, u16, u8] — CUserMarketStage L420132 (name + u16
  //   this+23292 + u8 this+23296 — the same tail as 328).
  registerAbsorb(dispatcher, 331, undefined, (r) => {
    const a = r.str(), b = r.u16(), c = r.u8();
    return `str="${a}" u16=${b} u8=${c}`;
  }, true, "marketName331");
  // 332 = [u8, u32] — CUserMarketStage L422964 (state + atol amount).
  registerAbsorb(dispatcher, 332, undefined, (r) => {
    const a = r.u8(), b = r.u32();
    return `u8=${a} u32=${b}`;
  }, true, "marketAmt332");
  // 333 = [u32] — CUserMarketStage L427097 (guard this+563<=this+554 —
  //   the lucci balance check before the UMErrNotEnoughLucci box).
  registerAbsorb(dispatcher, 333, undefined, (r) => {
    const v = r.u32();
    return `u32=${v}`;
  }, true, "marketLucci333");

  // ── in-match batch (CGOBomber/CCtrlMsgView/game-state regions — the
  // stage-13 class family; our flows never set clientStage 13, so these
  // never fire, but every shape is wire-safe). ─────────────────────────
  // 288 = [empty] — sub_63AFFB L507075 (state words this+272/230).
  registerAbsorb(dispatcher, 288, [13], () => "(empty)", true, "gameFlag288");
  // 289 = [u32] — L506249 (sub_47CC46 string-checked arg).
  registerAbsorb(dispatcher, 289, [13], (r) => `u32=${r.u32()}`, true, "gameCmd289");
  // 307 = [u8, str, str] — L509549.
  registerAbsorb(dispatcher, 307, [13], (r) => {
    const a = r.u8(), b = r.str(), c = r.str();
    return `u8=${a} str1="${b}" str2="${c}"`;
  }, true, "gameMsg307");
  // 308 = [u8, u8] — L509435.
  registerAbsorb(dispatcher, 308, [13], (r) => {
    const a = r.u8(), b = r.u8();
    return `u8a=${a} u8b=${b}`;
  }, true, "gamePair308");
  // 309 = [u8] — L510179 (msgbox follow-up on dword_8D1928).
  registerAbsorb(dispatcher, 309, [13], (r) => `u8=${r.u8()}`, true, "gameCode309");
  // 310 = [u32] — L518243 (guard v18&4).
  registerAbsorb(dispatcher, 310, [13], (r) => `u32=${r.u32()}`, true, "gameId310");
  // 311 = [empty] — twin sites L514170 (game-state guards sub_6426E4
  //   5/7) + L517556 (this+77), both bare.
  registerAbsorb(dispatcher, 311, [13], () => "(empty)", true, "gamePing311");
  // 315 = [u8, u32, u32, u32, u32] — CCtrlMsgView L516785 (guard
  //   sub_6426E4(1)+v13==5 — in-match score math).
  registerAbsorb(dispatcher, 315, [13], (r) => {
    const a = r.u8();
    const nums = [r.u32(), r.u32(), r.u32(), r.u32()];
    return `u8=${a} u32s=[${nums.join(", ")}]`;
  }, true, "ctrlView315");
  // 316 = [empty] — L516127 sends BARE then re-ids the same buffer to
  //   317 via sub_5FDBE8 and sends [u8] (the census missed 317's re-id
  //   site — added round BZ-cont, census → 227 ids).
  registerAbsorb(dispatcher, 316, [13], () => "(empty)", true, "ctrlFlush316");
  // 317 = [u8] — re-id target of the 316 block (L516130), byte =
  //   *(this+180); receive side routes 317 → sub_4DBF28 (§12.2 table).
  registerAbsorb(dispatcher, 317, [13], (r) => `u8=${r.u8()}`, true, "ctrlMsg317");
  // 318 = [u32, u8] — L514150.
  registerAbsorb(dispatcher, 318, [13], (r) => {
    const a = r.u32(), b = r.u8();
    return `u32=${a} u8=${b}`;
  }, true, "gameRow318");
  // ── CStage-base batch (sub_4DF000/sub_4E0571/sub_4DBF28/CStage
  // virtuals — the fall-through serves every stage → ungated). ────────
  // 287 = [u8, str] ×3 — L198263/L198386/L198431 (kind byte a3 + text).
  registerAbsorb(dispatcher, 287, undefined, (r) => {
    const a = r.u8(), b = r.str(), c = r.str();
    return `u8=${a} str1="${b}" str2="${c}"`;
  }, true, "stageNote287");
  // 306 = [u8] ×3 — L196473 (CStage virtual) + L354141/L375138 (both
  //   config map key1-gated client-side), byte always 0.
  registerAbsorb(dispatcher, 306, undefined, (r) => `u8=${r.u8()}`, true, "stageFlag306");
  // 357 = [u8 kind, str, str] ×4 — L199228 (kind2) + L199290/L199304
  //   (kind1) + L199317 (kind0), sub_4E0571 CStage region.
  registerAbsorb(dispatcher, 357, undefined, (r) => {
    const k = r.u8(), a = r.str(), b = r.str();
    return `kind=${k} str1="${a}" str2="${b}"`;
  }, true, "stageAsk357");
  // 358 = [u32] — sub_4DBF28 L195462 (the S→C 317 receive target also
  //   lives here — dual-direction id).
  registerAbsorb(dispatcher, 358, undefined, (r) => `u32=${r.u32()}`, true, "stageReq358");
  // 359 = [u32] — L196248 (same region).
  registerAbsorb(dispatcher, 359, undefined, (r) => `u32=${r.u32()}`, true, "stageAck359");
  // 363 = [u32] — CStage virtual L200171 (config map key25-gated tail).
  registerAbsorb(dispatcher, 363, undefined, (r) => `u32=${r.u32()}`, true, "stageData363");

  // ── Batch B: social/guild region (sub_5AA..sub_5BC methods; guild
  // dialogs over the lobby — "InviteUserToGuild" L399136; several are
  // receive-driven families whose S→C push we never send). No stage
  // attribution on the builders → ungated, like the other dialog traffic.
  // ────────────────────────────────────────────────────────────────────
  // 335 = [u8, u32] — sub_5BCCD0 L395650 (session-list check).
  registerAbsorb(dispatcher, 335, undefined, (r) => {
    const a = r.u8(), b = r.u32();
    return `u8=${a} u32=${b}`;
  }, true, "socialState335");
  // 336 = [str, u32, u8, u8] — sub_5AA269 L381216 (session name from
  //   dword_8D1810, trailing bytes constant 0).
  registerAbsorb(dispatcher, 336, undefined, (r) => {
    const a = r.str(), b = r.u32(), c = r.u8(), d = r.u8();
    return `str="${a}" u32=${b} u8a=${c} u8b=${d}`;
  }, true, "socialRow336");
  // 337 = [u32, u16] — sub_5B5B42 L390149.
  registerAbsorb(dispatcher, 337, undefined, (r) => {
    const a = r.u32(), b = r.u16();
    return `u32=${a} u16=${b}`;
  }, true, "socialIdx337");
  // 338 = tagged union — kind byte first (self-describing):
  //   0 → [u32, str] (L390631); 1 → [u32, u32] (L390754);
  //   2 → [u32, str, str] + kind4 → [u32, u32, str, str] (L392538);
  //   3 → [u32, u32] (L392655).
  registerAbsorb(dispatcher, 338, undefined, (r) => {
    const kind = r.u8();
    const a = r.u32();
    if (kind === 0) return `kind=0 u32=${a} str="${r.str()}"`;
    if (kind === 2) return `kind=2 u32=${a} str1="${r.str()}" str2="${r.str()}"`;
    if (kind === 4) {
      const b = r.u32();
      return `kind=4 u32a=${a} u32b=${b} str1="${r.str()}" str2="${r.str()}"`;
    }
    const b = r.u32();
    return `kind=${kind} u32a=${a} u32b=${b}`;
  }, true, "socialTag338");
  // 339 = tagged union — 0/1 → [u32, u16 count, count×str] (L387513/
  //   L387550); 2 → [u32, str, u16] (L389175); 3 → [u32, str] (L389102).
  registerAbsorb(dispatcher, 339, undefined, (r) => {
    const kind = r.u8();
    const a = r.u32();
    if (kind === 0 || kind === 1) {
      const n = r.u16();
      const items: string[] = [];
      for (let i = 0; i < n; i++) items.push(r.str());
      return `kind=${kind} u32=${a} count=${n} items=[${items.join(", ")}]`;
    }
    if (kind === 2) return `kind=2 u32=${a} str="${r.str()}" u16=${r.u16()}`;
    return `kind=${kind} u32=${a} str="${r.str()}"`;
  }, true, "socialList339");
  // 340 = [str, u32] ×2 (L392452/L399730).
  registerAbsorb(dispatcher, 340, undefined, (r) => {
    const a = r.str(), b = r.u32();
    return `str="${a}" u32=${b}`;
  }, true, "socialName340");
  // 341 = [str, u32] — L393628.
  registerAbsorb(dispatcher, 341, undefined, (r) => {
    const a = r.str(), b = r.u32();
    return `str="${a}" u32=${b}`;
  }, true, "socialAsk341");
  // 342 = [str, str] — L384356.
  registerAbsorb(dispatcher, 342, undefined, (r) => {
    const a = r.str(), b = r.str();
    return `str1="${a}" str2="${b}"`;
  }, true, "socialPair342");
  // 343 = [str] or [str, str] (L395294 single-str under the ≥4 guard;
  //   L381287 two-str) → lenient second str.
  registerAbsorb(dispatcher, 343, undefined, (r) => {
    const a = r.str();
    const b = r.remaining > 0 ? r.str() : undefined;
    return `str1="${a}"${b !== undefined ? ` str2="${b}"` : ""}`;
  }, false, "socialTxt343");
  // 344 = [u32, str] — L393465.
  registerAbsorb(dispatcher, 344, undefined, (r) => {
    const a = r.u32(), b = r.str();
    return `u32=${a} str="${b}"`;
  }, true, "socialReq344");
  // 345 = [u32, u32, u32] ×2 (L393358/L393806, trailing constant 10).
  registerAbsorb(dispatcher, 345, undefined, (r) => {
    const a = r.u32(), b = r.u32(), c = r.u32();
    return `u32a=${a} u32b=${b} u32c=${c}`;
  }, true, "socialNum345");
  // 346 = [u32, u32, u32] ×2 (L385316/L387681, trailing constant 12).
  registerAbsorb(dispatcher, 346, undefined, (r) => {
    const a = r.u32(), b = r.u32(), c = r.u32();
    return `u32a=${a} u32b=${b} u32c=${c}`;
  }, true, "socialCmd346");
  // 347 = [str, u32, (u32)] — the 356→347 re-id sequence (L386733-49,
  //   L387467-82: send 356 [u32], re-id via sub_5FDBE8 (cursor reset),
  //   then [str, u32, u32]) vs the standalone L386480 [str, u32] →
  //   lenient second u32.
  registerAbsorb(dispatcher, 347, undefined, (r) => {
    const a = r.str(), b = r.u32();
    const c = r.remaining > 0 ? r.u32() : undefined;
    return `str="${a}" u32a=${b}${c !== undefined ? ` u32b=${c}` : ""}`;
  }, false, "socialSel347");
  // 348 = [str, u32] ×2 (L395401/L395578).
  registerAbsorb(dispatcher, 348, undefined, (r) => {
    const a = r.str(), b = r.u32();
    return `str="${a}" u32=${b}`;
  }, true, "socialStr348");
  // 349 = [str, str] — L383313.
  registerAbsorb(dispatcher, 349, undefined, (r) => {
    const a = r.str(), b = r.str();
    return `str1="${a}" str2="${b}"`;
  }, true, "socialDlg349");
  // 350 = [str, u32] ×3 (L391555/L399549/L399821).
  registerAbsorb(dispatcher, 350, undefined, (r) => {
    const a = r.str(), b = r.u32();
    return `str="${a}" u32=${b}`;
  }, true, "socialSend350");
  // 352 = [u32, u8, str] — L386348.
  registerAbsorb(dispatcher, 352, undefined, (r) => {
    const a = r.u32(), b = r.u8(), c = r.str();
    return `u32=${a} u8=${b} str="${c}"`;
  }, true, "socialQ352");
  // 353 = [str, str] — L399525.
  registerAbsorb(dispatcher, 353, undefined, (r) => {
    const a = r.str(), b = r.str();
    return `str1="${a}" str2="${b}"`;
  }, true, "socialMsg353");
  // 354 = [str, str, u32, u32] — L399116 (guild invite: name +
  //   this+2133 + two dword_8D1810 lookups; "InviteUserToGuild" box).
  registerAbsorb(dispatcher, 354, undefined, (r) => {
    const a = r.str(), b = r.str(), c = r.u32(), d = r.u32();
    return `str1="${a}" str2="${b}" u32a=${c} u32b=${d}`;
  }, true, "guildInvite354");
  // 355 = [str] — L397994.
  registerAbsorb(dispatcher, 355, undefined, (r) => `str="${r.str()}"`, true, "socialOne355");
  // 356 = [u32] — twin sequence heads (L386733/L387467, session index;
  //   each is followed by the re-id to 347).
  registerAbsorb(dispatcher, 356, undefined, (r) => `u32=${r.u32()}`, true, "socialIdx356");

  // ── Batch C: square msg-cache + e-card/market/lobby stragglers. ─────
  // 369 = [u16, u32, u8, u8, u8, u8] — CSquareMsgCache::sub_5E8199
  //   L430145 (re-id via sub_5FDBE8, VT writers +36=u16, +40=u32,
  //   +32=u8 ×4, +100 finalize) — square → gated [20].
  registerAbsorb(dispatcher, 369, [20], (r) => {
    const a = r.u16(), b = r.u32();
    const c = [r.u8(), r.u8(), r.u8(), r.u8()];
    return `u16=${a} u32=${b} u8s=[${c.join(", ")}]`;
  }, true, "sqCache369");
  // 370 = [u16, u8, u8, u8, u8] — CSquareMsgCache::sub_5E825D L430189
  //   (re-id; VT+36 then VT+32 ×4, VT+100).
  registerAbsorb(dispatcher, 370, [20], (r) => {
    const a = r.u16();
    const c = [r.u8(), r.u8(), r.u8(), r.u8()];
    return `u16=${a} u8s=[${c.join(", ")}]`;
  }, true, "sqCache370");
  // 371 = [u8, str] — L428535 (market region, single site).
  registerAbsorb(dispatcher, 371, undefined, (r) => {
    const a = r.u8(), b = r.str();
    return `u8=${a} str="${b}"`;
  }, true, "mktNote371");
  // 372 = [u16 ×4] — CSquareMsgCache::sub_5E80FB L430111 (re-id, then
  //   sub_720B20 raw8-byte write = four packed u16s).
  registerAbsorb(dispatcher, 372, [20], (r) => {
    const v = [r.u16(), r.u16(), r.u16(), r.u16()];
    return `u16s=[${v.join(", ")}]`;
  }, true, "sqCache372");
  // 377 = [u32] ×2 (L454071/L454281) — announce pairs with 383.
  registerAbsorb(dispatcher, 377, undefined, (r) => `u32=${r.u32()}`, true, "lateAnn377");
  // 383 = [u32] ×2 (L454064/L454274) — each immediately precedes a 377
  //   build in the same block.
  registerAbsorb(dispatcher, 383, undefined, (r) => `u32=${r.u32()}`, true, "lateAnn383");
  // 384 = [u8 kind, u32, u32] ×3 (kinds 0/1/2, L55561/L55631/L55690 —
  //   early-region counter announces with /30 and /3 math).
  registerAbsorb(dispatcher, 384, undefined, (r) => {
    const k = r.u8(), a = r.u32(), b = r.u32(), c = r.str();
    return `kind=${k} u32a=${a} u32b=${b} str="${c}"`;
  }, true, "earlyCnt384");
  // 385 = [u8, u8, u8] — CECardDlg L410169 (loop sends exactly three
  //   validated u8s, range [0,100)).
  registerAbsorb(dispatcher, 385, undefined, (r) => {
    const v = [r.u8(), r.u8(), r.u8()];
    return `u8s=[${v.join(", ")}]`;
  }, true, "ecardSel385");
  // 386 = [u8, u8] — CECardDlg L410215 (the v11≥2 path sends two u8 0s;
  //   the reader-driven break path is a different branch) → lenient.
  registerAbsorb(dispatcher, 386, undefined, (r) => {
    const a = r.u8(), b = r.u8();
    return `u8a=${a} u8b=${b}`;
  }, false, "ecardAck386");
  // 387 = 2×[u8 flag, flag→str] — CECardNumberDlg L411381 (slot loop:
  //   flag0 → bare u8, flag1 → u8 + str; two slots).
  // ── Batch D: the final late-region stragglers (F group close). ─────
  // 258/280/281/282 = [empty] — flush-only builders (sub_62F011, no
  //   writes) at L474697/L474667/L464840/L474727.
  registerAbsorb(dispatcher, 258, undefined, () => "(empty)", true, "lateFlush258");
  // ── Batch E: the profile/menu E-group (49 ids — census 106-159
  // minus dead 106; multi-region so ungated). Shapes from the ctor/
  // re-id sites; VT writers resolved via +32=u8/+36=u16/+40=u32/
  // +48=str/+96-100=finalize. ─────────────────────────────────────────
  // 107 = [u16] + raw tail — CGameMsgCache re-id L242189 (the +36 call
  //   carries an ambiguous extra arg → absorb the rest as bytes).
  registerAbsorb(dispatcher, 107, undefined, (r) => {
    const f0 = r.u16(), f1 = r.u8(), f2 = r.u32(), f3 = r.u8(), f4 = r.u8(), f5 = r.u8();
    const flag = r.u8();
    let extra = "";
    if ((flag & 0x20) !== 0) {
      const g = [r.u8(), r.u8(), r.u8(), r.u16()];
      extra = ` extra=[${g.join(", ")}]`;
    }
    return `u16=${f0} u8=${f1} u32=${f2} u8=${f3} u8=${f4} u8=${f5} flag=0x${flag.toString(16)}${extra}`;
  }, true, "msgCache107");
  // 108 = [u8, u16, u8, u8, u8, u8, u16] — re-id L242384.
  registerAbsorb(dispatcher, 108, undefined, (r) => {
    const v = [r.u8(), r.u16(), r.u8(), r.u8(), r.u8(), r.u8(), r.u16()];
    return `fields=[${v.join(", ")}]`;
  }, true, "msgRow108");
  // 109 = [u16, u8, u8, u16] ×3 (L75382/L80401/L86376).
  registerAbsorb(dispatcher, 109, undefined, (r) => {
    const v = [r.u16(), r.u8(), r.u8(), r.u16()];
    return `fields=[${v.join(", ")}]`;
  }, true, "selRow109");
  // 110 = [u8 ×6] — re-id L242356.
  registerAbsorb(dispatcher, 110, undefined, (r) => {
    const v = [r.u8(), r.u8(), r.u8(), r.u8(), r.u8(), r.u8()];
    return `u8s=[${v.join(", ")}]`;
  }, true, "msgSix110");
  // 111 = [u8×5, u32, u32, u32, str] — re-id L242258.
  registerAbsorb(dispatcher, 111, undefined, (r) => {
    const k = [r.u8(), r.u8(), r.u8(), r.u8(), r.u8()];
    const a = r.u32(), b = r.u32(), c = r.u32(), d = r.str();
    return `u8s=[${k.join(", ")}] u32s=[${a}, ${b}, ${c}] str="${d}"`;
  }, true, "msgRich111");
  // 112 = [u8×3] — re-id L242299.
  registerAbsorb(dispatcher, 112, undefined, (r) => {
    const v = [r.u8(), r.u8(), r.u8()];
    return `u8s=[${v.join(", ")}]`;
  }, true, "msgThree112");
  // 113 = [u8, u16, u16] ×3 (L76507/L77267/L78048 — kind-style first byte).
  registerAbsorb(dispatcher, 113, undefined, (r) => {
    const a = r.u8(), b = r.u16(), c = r.u16();
    return `u8=${a} u16a=${b} u16b=${c}`;
  }, true, "prepRow113");
  // 114 = [u16, u16, u16 count, count×(u8,u8)] — L292151.
  registerAbsorb(dispatcher, 114, undefined, (r) => {
    const a = r.u16(), b = r.u16(), n = r.u16();
    const items: string[] = [];
    for (let i = 0; i < n; i++) items.push(`(${r.u8()}, ${r.u8()})`);
    return `u16a=${a} u16b=${b} count=${n} items=[${items.join(", ")}]`;
  }, true, "prepList114");
  // 115 = [u16, u16] ×3 (L301857/L302854/L304085).
  registerAbsorb(dispatcher, 115, undefined, (r) => {
    const a = r.u16(), b = r.u16();
    return `u16a=${a} u16b=${b}`;
  }, true, "prepPair115");
  // 116 = [u16, u16] — L300890.
  registerAbsorb(dispatcher, 116, undefined, (r) => {
    const a = r.u16(), b = r.u16();
    return `u16a=${a} u16b=${b}`;
  }, true, "prepIdx116");
  // 117 = [u16, u16, str] ×3 (L94351/L304396/L304537 — middle u16 const 0).
  registerAbsorb(dispatcher, 117, undefined, (r) => {
    const a = r.u16(), b = r.u16(), c = r.str();
    return `u16a=${a} u16b=${b} str="${c}"`;
  }, true, "prepName117");
  // 118 = [u16, u8×5] ×3 (L246549/L246571/L246592 — byte2 const 1).
  registerAbsorb(dispatcher, 118, undefined, (r) => {
    const a = r.u16();
    const v = [r.u8(), r.u8(), r.u8(), r.u8(), r.u8()];
    return `u16=${a} u8s=[${v.join(", ")}]`;
  }, true, "prepTag118");
  // 120 = union by first u16 — four re-id blocks L311150/L311241/
  //   L311262/L311280: kind1/4 → [u16,u32,u16,u16]; kind2 → [u16,u16];
  //   kind3 → [u16,u16,u32,u16,u16].
  registerAbsorb(dispatcher, 120, undefined, (r) => {
    const kind = r.u16();
    if (kind === 2) return `kind=2 u16=${r.u16()}`;
    const a = r.u16();
    if (kind === 3) {
      const b = r.u32(), c = r.u16(), d = r.u16();
      return `kind=3 u16=${a} u32=${b} u16a=${c} u16b=${d}`;
    }
    const b = r.u32(), c = r.u16(), d = r.u16();
    return `kind=${kind} u16=${a} u32=${b} u16a=${c} u16b=${d}`;
  }, true, "menuKind120");
  // 121 = [u8, u16, u16, u8, u16] — re-id L242327 (first byte const 0).
  registerAbsorb(dispatcher, 121, undefined, (r) => {
    const v = [r.u8(), r.u16(), r.u16(), r.u8(), r.u16()];
    return `fields=[${v.join(", ")}]`;
  }, true, "menuRow121");
  // 122 = [u8×4] — L248880.
  registerAbsorb(dispatcher, 122, undefined, (r) => {
    const v = [r.u8(), r.u8(), r.u8(), r.u8()];
    return `u8s=[${v.join(", ")}]`;
  }, true, "selFour122");
  // 123 = [u8, str] — L80308.
  registerAbsorb(dispatcher, 123, undefined, (r) => {
    const a = r.u8(), b = r.str();
    return `u8=${a} str="${b}"`;
  }, true, "selNote123");
  // 124 = [u8×3] — L80533.
  registerAbsorb(dispatcher, 124, undefined, (r) => {
    const v = [r.u8(), r.u8(), r.u8()];
    return `u8s=[${v.join(", ")}]`;
  }, true, "selThree124");
  // 126 = [u8×4] — L250235.
  registerAbsorb(dispatcher, 126, undefined, (r) => {
    const v = [r.u8(), r.u8(), r.u8(), r.u8()];
    return `u8s=[${v.join(", ")}]`;
  }, true, "menuFour126");
  // 127 = [u8] — L292059.
  registerAbsorb(dispatcher, 127, undefined, (r) => `u8=${r.u8()}`, true, "menuOne127");
  // 128 = [u8] — L246483.
  registerAbsorb(dispatcher, 128, undefined, (r) => `u8=${r.u8()}`, true, "prepOne128");
  // 129 = [u8×3] ×3 (L78492/L78505/L81303).
  registerAbsorb(dispatcher, 129, undefined, (r) => {
    const v = [r.u8(), r.u8(), r.u8()];
    return `u8s=[${v.join(", ")}]`;
  }, true, "selTrio129");
  // 130 = [u8] — L250351 (const 1).
  registerAbsorb(dispatcher, 130, undefined, (r) => `u8=${r.u8()}`, true, "menuSet130");
  // 131 = [u8] — L250309 (const 1).
  registerAbsorb(dispatcher, 131, undefined, (r) => `u8=${r.u8()}`, true, "menuSet131");
  // 132 = [u16, u16, u8 count, count×(u8,u8,u8)] — L255182.
  registerAbsorb(dispatcher, 132, undefined, (r) => {
    const a = r.u16(), b = r.u16(), n = r.u8();
    const items: string[] = [];
    for (let i = 0; i < n; i++) items.push(`(${r.u8()}, ${r.u8()}, ${r.u8()})`);
    return `u16a=${a} u16b=${b} count=${n} items=[${items.join(", ")}]`;
  }, true, "grid132");
  // 133 = [u8 count, u16, u16, u8, u16, count×(u8,u8)] — L252501.
  registerAbsorb(dispatcher, 133, undefined, (r) => {
    const n = r.u8();
    const a = r.u16(), b = r.u16(), c = r.u8(), d = r.u16();
    const items: string[] = [];
    for (let i = 0; i < n; i++) items.push(`(${r.u8()}, ${r.u8()})`);
    return `count=${n} u16a=${a} u16b=${b} u8=${c} u16c=${d} items=[${items.join(", ")}]`;
  }, true, "grid133");
  // 134 = [u8 count, u32, u32, count×(u8,u8)] — L290121 (the loop bound
  //   aliases the count byte).
  registerAbsorb(dispatcher, 134, undefined, (r) => {
    const n = r.u8();
    const a = r.u32(), b = r.u32();
    const items: string[] = [];
    for (let i = 0; i < n; i++) items.push(`(${r.u8()}, ${r.u8()})`);
    return `count=${n} u32a=${a} u32b=${b} items=[${items.join(", ")}]`;
  }, true, "grid134");
  // 135 = [u8×6, u16] — re-id L242415 (first byte kind-style).
  registerAbsorb(dispatcher, 135, undefined, (r) => {
    const v = [r.u8(), r.u8(), r.u8(), r.u8(), r.u8(), r.u8(), r.u16()];
    return `fields=[${v.join(", ")}]`;
  }, true, "msgRow135");
  // 136 = [u32×5] — L247534 (epoch-ms timestamps).
  registerAbsorb(dispatcher, 136, undefined, (r) => {
    const v = [r.u32(), r.u32(), r.u32(), r.u32(), r.u32()];
    return `u32s=[${v.join(", ")}]`;
  }, true, "timeFive136");
  // 137 = [u16] — L446669.
  registerAbsorb(dispatcher, 137, undefined, (r) => `u16=${r.u16()}`, true, "uiOne137");
  // 138 = [u16, u32] — L448168.
  registerAbsorb(dispatcher, 138, undefined, (r) => {
    const a = r.u16(), b = r.u32();
    return `u16=${a} u32=${b}`;
  }, true, "uiPair138");
  // 139 = [u8, u8 count, count×(u8,u8)] — L244629.
  registerAbsorb(dispatcher, 139, undefined, (r) => {
    const a = r.u8(), n = r.u8();
    const items: string[] = [];
    for (let i = 0; i < n; i++) items.push(`(${r.u8()}, ${r.u8()})`);
    return `u8=${a} count=${n} items=[${items.join(", ")}]`;
  }, true, "grid139");
  // 140 = [u8, u8 n1, n1×(u8,u8), u8 n2, n2×(u8,u8,u8)] — L272997.
  registerAbsorb(dispatcher, 140, undefined, (r) => {
    const a = r.u8(), n1 = r.u8();
    const p1: string[] = [];
    for (let i = 0; i < n1; i++) p1.push(`(${r.u8()}, ${r.u8()})`);
    const n2 = r.u8();
    const p2: string[] = [];
    for (let i = 0; i < n2; i++) p2.push(`(${r.u8()}, ${r.u8()}, ${r.u8()})`);
    return `u8=${a} n1=${n1} pairs1=[${p1.join(", ")}] n2=${n2} pairs2=[${p2.join(", ")}]`;
  }, true, "grid140");
  // 141 = [u8] — L273339 (const 0).
  registerAbsorb(dispatcher, 141, undefined, (r) => `u8=${r.u8()}`, true, "gridFlag141");
  // 142 = [u8×3] — L460235.
  registerAbsorb(dispatcher, 142, undefined, (r) => {
    const v = [r.u8(), r.u8(), r.u8()];
    return `u8s=[${v.join(", ")}]`;
  }, true, "uiTrio142");
  // 143 = [u8×4] — re-id L242038.
  registerAbsorb(dispatcher, 143, undefined, (r) => {
    const v = [r.u8(), r.u8(), r.u8(), r.u8()];
    return `u8s=[${v.join(", ")}]`;
  }, true, "msgFour143");
  // 144 = [str, u8, u8] — L461831.
  registerAbsorb(dispatcher, 144, undefined, (r) => {
    const a = r.str(), b = r.u8(), c = r.u8();
    return `str="${a}" u8a=${b} u8b=${c}`;
  }, true, "uiNamed144");
  // 145 = [u8] ×3 (L279837/L283918/L291959).
  registerAbsorb(dispatcher, 145, undefined, (r) => `u8=${r.u8()}`, true, "prepSel145");
  // 146 = [u8] — L246388 (const 1).
  registerAbsorb(dispatcher, 146, undefined, (r) => `u8=${r.u8()}`, true, "prepOne146");
  // 147 = union — kind3 → [u8, u8]; kind6 → [u8, str]
  //   (L285423/L285464/L286582).
  registerAbsorb(dispatcher, 147, undefined, (r) => {
    const kind = r.u8();
    if (kind === 6) return `kind=6 str="${r.str()}"`;
    return `kind=${kind} u8=${r.u8()}`;
  }, true, "prepKind147");
  // 148 = [u8, u32, u8] — L450250.
  registerAbsorb(dispatcher, 148, undefined, (r) => {
    const a = r.u8(), b = r.u32(), c = r.u8();
    return `u8=${a} u32=${b} u8b=${c}`;
  }, true, "uiTime148");
  // 149 = [u8, u32, u8, u32] — L58007/L58054 (shared LABEL_10/12 tail;
  //   constants0 and -1).
  registerAbsorb(dispatcher, 149, undefined, (r) => {
    const a = r.u8(), b = r.u32(), c = r.u8(), d = r.u32();
    return `u8=${a} u32a=${b} u8b=${c} u32b=${d}`;
  }, true, "selState149");
  // 150 = [u8] — L450260 (sibling of 148's block).
  registerAbsorb(dispatcher, 150, undefined, (r) => `u8=${r.u8()}`, true, "uiFlag150");
  // 151 = [empty] — L219071 (ctor → send, no writes).
  registerAbsorb(dispatcher, 151, undefined, () => "(empty)", true, "uiEmpty151");
  // 154 = [u16×4] — re-id ×3 (L77100/L86386/L86615; second u16 const 0).
  registerAbsorb(dispatcher, 154, undefined, (r) => {
    const v = [r.u16(), r.u16(), r.u16(), r.u16()];
    return `u16s=[${v.join(", ")}]`;
  }, true, "selFour154");
  // 155 = [u16, u8×8, u32] — L307348 (byte3 const 9).
  registerAbsorb(dispatcher, 155, undefined, (r) => {
    const a = r.u16();
    const v = [r.u8(), r.u8(), r.u8(), r.u8(), r.u8(), r.u8(), r.u8(), r.u8()];
    const b = r.u32();
    return `u16=${a} u8s=[${v.join(", ")}] u32=${b}`;
  }, true, "prepWide155");
  // 156 = [u16×3] ×3 (L231260/L316324/L316349 — middle u16 = kind 8/0/1).
  registerAbsorb(dispatcher, 156, undefined, (r) => {
    const v = [r.u16(), r.u16(), r.u16()];
    return `u16s=[${v.join(", ")}]`;
  }, true, "prepKind156");
  // 157 = union by first u16 — kind0 → [u16×3] (L236878); else →
  //   [u16×4, greedy (u16,u16) pairs] (L238857 linked-list loop).
  registerAbsorb(dispatcher, 157, undefined, (r) => {
    const k = r.u16();
    if (k === 0) return `kind=0 u16s=[${k}, ${r.u16()}, ${r.u16()}]`;
    const a = r.u16(), b = r.u16(), c = r.u16();
    const pairs: string[] = [];
    while (r.remaining >= 4) pairs.push(`(${r.u16()}, ${r.u16()})`);
    return `kind=${k} u16s=[${a}, ${b}, ${c}] pairs=[${pairs.join(", ")}]`;
  }, false, "prepList157");
  // 158 = [empty] — L219097 (sibling of 151).
  registerAbsorb(dispatcher, 158, undefined, () => "(empty)", true, "uiEmpty158");
  // 159 = [u8, u16, u16] — L316272.
  registerAbsorb(dispatcher, 159, undefined, (r) => {
    const a = r.u8(), b = r.u16(), c = r.u16();
    return `u8=${a} u16a=${b} u16b=${c}`;
  }, true, "prepIdx159");
  // ── Batch F: the final A-group + dead-106 close (census 227/227). ──
  // 0 = [u32 ×N] (N ∈ 4..7) — the id0 keepalive/config packet (L488104;
  //   the FIRST id0 is consumed by connection.ts's login check, later
  //   keepalives land here) → ungated (any stage).
  registerAbsorb(dispatcher, 0, undefined, (r) => {
    const v: number[] = [];
    while (r.remaining >= 4) v.push(r.u32());
    if (r.remaining !== 0) throw new PayloadError(`id0 tail: ${r.remaining} byte(s) left`);
    return `u32s=[${v.join(", ")}]`;
  }, true, "keepalive0");
  // 3 = [str] or [str, u8] — L158981 (str + byte) vs L160121 (str only)
  //   → lenient byte; login-dialog region → [1].
  registerAbsorb(dispatcher, 3, [1], (r) => {
    const a = r.str();
    const b = r.remaining > 0 ? r.u8() : undefined;
    return `str="${a}"${b !== undefined ? ` u8=${b}` : ""}`;
  }, false, "loginNote3");
  // 4 = dual-shape: variant A [u8 2, str, str] (L159101, kind-constant 2)
  //   vs variant B [str×5, u8] (L160251, dialog-choice path) — no wire
  //   discriminator, so absorb A and fail-safe B to malformed (documented
  //   residual in the inventory) → [1].
  registerAbsorb(dispatcher, 4, [1], (r) => {
    const start = r.cursor;
    // Variant A (L159101): [u8 kind=2, str, str] — exact consumption.
    try {
      if (r.u8() === 2) {
        const a = r.str(), b = r.str();
        if (r.remaining === 0) return `kind=2 str1="${a}" str2="${b}"`;
      }
    } catch (e) {
      if (!(e instanceof PayloadError)) throw e;
    }
    // Variant B (L160251): [str×5, u8] — exact consumption.
    r.seek(start);
    try {
      const s5 = [r.str(), r.str(), r.str(), r.str(), r.str()];
      const n = r.u8();
      if (r.remaining === 0) {
        return `variantB strs=[${s5.map((x) => `"${x}"`).join(", ")}] u8=${n}`;
      }
    } catch (e) {
      if (!(e instanceof PayloadError)) throw e;
    }
    r.seek(start);
    throw new PayloadError("id4: neither [u8 2,str,str] nor [str×5,u8] matches");
  }, true, "loginPair4");
  // 5 = [u8, u32, u16] — L172184 (login-dialog region) → [1].
  registerAbsorb(dispatcher, 5, [1], (r) => {
    const a = r.u8(), b = r.u32(), c = r.u16();
    return `u8=${a} u32=${b} u16=${c}`;
  }, true, "loginCfg5");
  // 6 = [u8, str] — L205663 (lobby slot-vector region) → [11].
  registerAbsorb(dispatcher, 6, [11], (r) => {
    const a = r.u8(), b = r.str();
    return `u8=${a} str="${b}"`;
  }, true, "lobbyAsk6");
  // 10 = [str] or [empty] — L410828 (str) vs L415069 (no writes) →
  //   lenient str; e-card dialog region → ungated.
  registerAbsorb(dispatcher, 10, undefined, (r) =>
    r.remaining > 0 ? `str="${r.str()}"` : "(empty)", false, "ecardNote10");
  // 106 = [empty] — L166569 (dead builder — registered for census
  //   completeness; the handler never fires on a reachable path) → [1].
  registerAbsorb(dispatcher, 106, [1], () => "(empty)", true, "deadEmpty106");
  // 2/31/33 — census sweep v3 (round BZ-cont wave 3): the ctor_2/ctor_3
  // 3-arg `(v, id, 2u)` degree form was never swept (the `u` suffix
  // defeats \d+\) regexes) — three literal-id sites surfaced.
  // 31 = [u8 count, count×(strX 0x11223344, strX 0x44332211)] —
  //   sub_661531 (L541476) is DEAD (defined, never called) → [1].
  registerAbsorb(dispatcher, 31, [1], (r) => {
    const n = r.u8();
    const parts: string[] = [];
    for (let i = 0; i < n; i++) parts.push(`"${r.strX(0x11223344)}"/"${r.strX(0x44332211)}"`);
    return `entries=[${parts.join(", ")}]`;
  }, true, "sessionList31");
  // 33 = [u8 count, u8 nonce, count×(strX, strX, str, u8)] — CLoginStageChina
  //   CEKeyDlg confirm response (sub_5CCB9B L408246; keys = the same
  //   session name/id pair, the str is the list node or "000000") → [1].
  registerAbsorb(dispatcher, 33, [1], (r) => {
    const n = r.u8(), nonce = r.u8();
    const parts: string[] = [];
    for (let i = 0; i < n; i++) {
      parts.push(`"${r.strX(0x11223344)}"/"${r.strX(0x44332211)}"/"${r.str()}"u8=${r.u8()}`);
    }
    return `count=${n} nonce=${nonce} entries=[${parts.join(", ")}]`;
  }, true, "keyDlg33");
  // 2 = session upload (sub_661B90 L541788) — config-bit-branched entries
  //   (client-side sub_655057 bits 2/4) + fixed tail [raw16, u32, u32]:
  //   H1 bit2: count×[u32 len, len×raw]; H2 bit0+bit4: count×[strX,strX,str,u8];
  //   H3 bit0: count×[strX,strX] — exact-consumption hypotheses via seek → [1].
  registerAbsorb(dispatcher, 2, [1], (r) => {
    const start = r.cursor;
    try {
      const n = r.u8();
      const parts: string[] = [];
      for (let i = 0; i < n; i++) {
        const len = r.u32();
        r.buf(len);
        parts.push(`bin(${len})`);
      }
      r.buf(16); r.u32(); r.u32();
      if (r.remaining === 0) return `bit2 entries=[${parts.join(", ")}]`;
    } catch (e) {
      if (!(e instanceof PayloadError)) throw e;
    }
    r.seek(start);
    try {
      const n = r.u8();
      const parts: string[] = [];
      for (let i = 0; i < n; i++) {
        parts.push(`"${r.strX(0x11223344)}"/"${r.strX(0x44332211)}"/"${r.str()}"u8=${r.u8()}`);
      }
      r.buf(16); r.u32(); r.u32();
      if (r.remaining === 0) return `bit4 entries=[${parts.join(", ")}]`;
    } catch (e) {
      if (!(e instanceof PayloadError)) throw e;
    }
    r.seek(start);
    try {
      const n = r.u8();
      const parts: string[] = [];
      for (let i = 0; i < n; i++) parts.push(`"${r.strX(0x11223344)}"/"${r.strX(0x44332211)}"`);
      r.buf(16); r.u32(); r.u32();
      if (r.remaining === 0) return `entries=[${parts.join(", ")}]`;
    } catch (e) {
      if (!(e instanceof PayloadError)) throw e;
    }
    r.seek(start);
    throw new PayloadError("id2: no hypothesis (bit2/bit4/bit0) matches");
  }, true, "sessionUpload2");
  // (264/299/304 are already logOnly-registered as lobbyFlag264/299/304
  //  — the client's empty acks mirror the server's login-reply pushes.)



  registerAbsorb(dispatcher, 280, undefined, () => "(empty)", true, "lateFlush280");
  registerAbsorb(dispatcher, 281, undefined, () => "(empty)", true, "lateFlush281");
  registerAbsorb(dispatcher, 282, undefined, () => "(empty)", true, "lateFlush282");
  // 272 = [u8 kind] ×3 (kinds 0/1 — L464855/L350836/L352724).
  registerAbsorb(dispatcher, 272, undefined, (r) => `kind=${r.u8()}`, true, "lateKind272");
  // 273 = [u32, u32] — re-id at L470071, writes via sub_60E293
  //   (VT+40 ×2) — the shop-buy pair with 312.
  registerAbsorb(dispatcher, 273, undefined, (r) => {
    const a = r.u32(), b = r.u32();
    return `u32a=${a} u32b=${b}`;
  }, true, "shopBuy273");
  // 274 = [u32, str, u32] — L453891.
  registerAbsorb(dispatcher, 274, undefined, (r) => {
    const a = r.u32(), b = r.str(), c = r.u32();
    return `u32a=${a} str="${b}" u32b=${c}`;
  }, true, "lateAsk274");
  // 275 = [u8, u16, greedy (u32, u32) pairs] — L477382 (linked-list
  //   loop with no count prefix → parse pairs until the end).
  registerAbsorb(dispatcher, 275, undefined, (r) => {
    const a = r.u8(), b = r.u16();
    const pairs: string[] = [];
    while (r.remaining >= 8) pairs.push(`(${r.u32()}, ${r.u32()})`);
    return `u8=${a} u16=${b} pairs=[${pairs.join(", ")}]`;
  }, false, "lateList275");
  // 277 = tagged union — kind0/2 → [u8, u8]; kind1/3 → [u8 ×4]
  //   (L111024/L350672/L350704/L350733/L356878/L363271).
  registerAbsorb(dispatcher, 277, undefined, (r) => {
    const kind = r.u8();
    const a = r.u8();
    if (kind === 1 || kind === 3) {
      const b = r.u8(), c = r.u8();
      return `kind=${kind} u8s=[${a}, ${b}, ${c}]`;
    }
    return `kind=${kind} u8a=${a} u8b=${r.u8()}`;
  }, true, "lateTag277");
  // 278 = [u8, u8, u32, str] ×4 (L360466/L475411/L510231/L510330).
  registerAbsorb(dispatcher, 278, undefined, (r) => {
    const a = r.u8(), b = r.u8(), c = r.u32(), d = r.str();
    return `u8a=${a} u8b=${b} u32=${c} str="${d}"`;
  }, true, "lateRow278");
  // 279 = [u8, u8, greedy (u32, str) pairs] — L151457 (two conditional
  //   loops with no count prefix; lobby-dialog region → [11]).
  registerAbsorb(dispatcher, 279, [11], (r) => {
    const a = r.u8(), b = r.u8();
    const items: string[] = [];
    while (r.remaining > 0) items.push(`(${r.u32()}, "${r.str()}")`);
    return `u8a=${a} u8b=${b} items=[${items.join(", ")}]`;
  }, false, "lobbyGrid279");
  // 283 = [u32, str, str] ×2 (L342727/L470646).
  registerAbsorb(dispatcher, 283, undefined, (r) => {
    const a = r.u32(), b = r.str(), c = r.str();
    return `u32=${a} str1="${b}" str2="${c}"`;
  }, true, "latePair283");
  // 284 = [str, str] ×2 (L153618/L156909 — the sub_4B10F6 lobby-dialog
  //   region → [11]).
  registerAbsorb(dispatcher, 284, [11], (r) => {
    const a = r.str(), b = r.str();
    return `str1="${a}" str2="${b}"`;
  }, true, "lobbyDlg284");
  // 285 = [empty] — ctor → flush → send with no writes (L232279).
  registerAbsorb(dispatcher, 285, undefined, () => "(empty)", true, "lateEmpty285");
  // 286 = [u32, u32] — L468604.
  registerAbsorb(dispatcher, 286, undefined, (r) => {
    const a = r.u32(), b = r.u32();
    return `u32a=${a} u32b=${b}`;
  }, true, "lateNum286");
  // 300 = [str, str, str] — L140519 (login/profile dialog region → [11]).
  registerAbsorb(dispatcher, 300, [11], (r) => {
    const a = r.str(), b = r.str(), c = r.str();
    return `str1="${a}" str2="${b}" str3="${c}"`;
  }, true, "lobbyAsk300");
  // 301 = [str, u8] ×3 (L138773/L552683/L552701 — kind byte from the
  //   a1/0 variants) → [11].
  registerAbsorb(dispatcher, 301, [11], (r) => {
    const a = r.str(), b = r.u8();
    return `str="${a}" u8=${b}`;
  }, true, "lobbySel301");
  // 302 = [str, u32] — L139287 → [11].
  registerAbsorb(dispatcher, 302, [11], (r) => {
    const a = r.str(), b = r.u32();
    return `str="${a}" u32=${b}`;
  }, true, "lobbyRow302");
  // 303 = [str] — L138788 → [11].
  registerAbsorb(dispatcher, 303, [11], (r) => `str="${r.str()}"`, true, "lobbyTxt303");
  // 312 = [str, u32, u32] — re-id at L470060, writes via sub_60E9D4
  //   (VT+48 str, VT+40 ×2 — the Nexon-pass shop-buy request).
  registerAbsorb(dispatcher, 312, undefined, (r) => {
    const a = r.str(), b = r.u32(), c = r.u32();
    return `str="${a}" u32a=${b} u32b=${c}`;
  }, true, "shopPass312");
  // 313 = [u8] — L471701.
  registerAbsorb(dispatcher, 313, undefined, (r) => `u8=${r.u8()}`, true, "shopNote313");
  registerAbsorb(dispatcher, 387, undefined, (r) => {
    const parts: string[] = [];
    for (let i = 0; i < 2; i++) {
      const f = r.u8();
      parts.push(f ? `flag1="${r.str()}"` : "flag0");
    }
    return `slots=[${parts.join(", ")}]`;
  }, true, "ecardNum387");
  // 325 = [str, str] — chat dispatch sub_4D27EA block L187036
  //   (CNexonClubDlg branch).
  registerAbsorb(dispatcher, 325, undefined, (r) => {
    const a = r.str(), b = r.str();
    return `str1="${a}" str2="${b}"`;
  }, true, "clubCmd325");
  // 326 = [u8, u8] — L197756 (dword_8D1930 table byte).
  registerAbsorb(dispatcher, 326, undefined, (r) => {
    const a = r.u8(), b = r.u8();
    return `u8a=${a} u8b=${b}`;
  }, true, "stagePair326");
  // 67 = room-detail request (§13.8): `u16 roomNo, u32 sessionId` — sent by
  // lobby command 2600+i (`sub_4E3EEB`, L202648) and the row action in
  // `sub_4E70F2` (L205509). Pairs with S→C 86 (`sub_4E51B3`, L203674): code 0
  // → NotValidRoomInfo box; code ≠0 → strategy vt+28 = `sub_4F319F` (L214582)
  // reads 8 seat rows `u8 present; [present → u8, str, u16, u8, u8]` + a
  // trailing u32 and opens CRoomDetailInfoDialog. Seat fields beyond
  // presence/name are unnamed in the binary; player names live in the
  // unmapped login/character flow — the reference server pushes empty seat
  // names (server policy, documented).
  dispatcher.register(
    67,
    "roomDetail67",
    (conn, reader) => {
      const roomNo = reader.u16();
      const sid = reader.u32();
      conn.log.info(`${conn.ip} C→S 67 roomDetail67: roomNo=${roomNo} sessionId=0x${sid.toString(16)}`);
      if (roomDetail === "none") return;
      const room = rooms.get(roomNo);
      const valid = roomDetail === "success" && room !== undefined && room.sessionId === sid;
      if (!valid) {
        conn.sendPacket(86, (w) => w.u8(0)); // NotValidRoomInfo → message box only
        conn.log.info(`${conn.ip} ROOM_DETAIL=${roomDetail} pushed 86 [u8 0] (sendSeed=${conn.sendSeed})`);
        return;
      }
      // S→C 86 code≠0 → strategy vt+28 body: Normal sub_4F319F loops 8
      // seats, Exchange sub_4F0EB2 loops 12 (notes_strategy_75_83.txt §H) —
      // then the shared trailing u32 → sub_49472F.
      const seatCount = room.strategy === "exchange" ? 12 : 8;
      conn.sendPacket(86, (w) => {
        w.u8(1); // ≠0 → strategy reads the body (the code value itself is unused)
        const members = [...room.members]; // insertion order = seat order
        for (let seat = 0; seat < seatCount; seat++) {
          const member = members[seat];
          if (member === undefined) {
            w.u8(0); // empty seat — nothing follows
            continue;
          }
          w.u8(1); // present
          w.u8(0); // seat u8 #1 (unnamed in the binary)
          w.str(""); // player name (game-logic layer — empty, server policy)
          w.u16(0); // seat u16 (unnamed)
          w.u8(0); // seat u8 #2 (unnamed)
          w.u8(0); // seat u8 #3 (unnamed)
        }
        w.u32(0); // trailing u32 → sub_49472F (unnamed; 0)
      });
      conn.log.info(
        `${conn.ip} ROOM_DETAIL=success pushed 86 slot=${room.slot} members=${room.members.size} (sendSeed=${conn.sendSeed})`,
      );
    },
    [11],
  );
  dispatcher.register(297, "lobbyHello297", (conn) => {
    conn.log.info(`${conn.ip} C→S 297 lobbyHello297 (empty)`);
    conn.setClientStage(11, "lobby entry (C→S 297)"); // fires on every enter (314 is once-only)
    if (postLobby === "id73") {
      conn.sendPacket(73, (w) => w.u32(0)); // present = 0 → client reads nothing else
      conn.log.info(`${conn.ip} POST_LOBBY=id73 pushed (sendSeed=${conn.sendSeed})`);
    }
    // Round T (§13.14): lobby-state field map — every connected player as
    // (playerSessionId → playerName); the client clears + refills its
    // dword_8D1790 map (sub_649EB8) and acks C→S 82 (first push also C→S 9).
    if (lobbyState === "id78") {
      const entries = [...peers].map((p) => ({ key: p.playerSessionId, value: p.playerName }));
      conn.sendPacket(78, (w) => writeId78(w, entries));
      conn.log.info(`${conn.ip} LOBBY_STATE=id78 pushed: count=${entries.length}`);
    }
  });
  // C→S 82 = the S→C 78 ack (sub_4DB48D L194818 — always after the field-map
  // parse; empty). C→S 365 = the same handler's config(25) branch (empty,
  // default-off client config). C→S 9 [u32] (first-push, stage+97 latch) is
  // already absorbed as loginState9. All three live in the general receive
  // table (§12.2) → ungated (round T, §13.14).
  dispatcher.register(82, "lobbyState82", (conn, reader) => {
    if (reader.remaining !== 0) {
      conn.log.warn(`${conn.ip} C→S 82 lobbyState82: trailing ${reader.remaining} byte(s)`);
      return;
    }
    conn.log.info(`${conn.ip} C→S 82 lobbyState82 (empty)`);
  });
  dispatcher.register(365, "lobbyFlag365", (conn, reader) => {
    if (reader.remaining !== 0) {
      conn.log.warn(`${conn.ip} C→S 365 lobbyFlag365: trailing ${reader.remaining} byte(s)`);
      return;
    }
    conn.log.info(`${conn.ip} C→S 365 lobbyFlag365 (empty)`);
  });
  logOnly(264, "lobbyFlag264"); // flag14 ∧ sub_62132B()==79 ∧ session
  logOnly(304, "lobbyFlag304"); // config bit1 ∧ sub_6769F0(i) ∈ 7..10
  dispatcher.register(11, "sysInfo11", (conn, reader) => {
    // flag5-gated report: u8 flag → (flag=1: 5×str + u32 len + u32 ms; flag=0: stop).
    conn.log.info(`${conn.ip} C→S 11 sysInfo11: flag=${reader.u8()} remaining=${reader.remaining}`);
    // Last step of the enter sequence: the slot vector (§13.10) has been
    // resized and cleared by then, so a room-list push is safe here. The
    // client fills slot[idx] via sub_4E37F7 (u16 idx → bounds check →
    // sub_4E3583 → VT+392 refresh) — the valid flag (+8) is set client-side,
    // not on the wire. Builders live in protocol/roomPushes.ts (§13.7).
    if (roomList !== "none") {
      // Seed on first entry (idempotent — created rooms keep their names),
      // then list EVERY known room: the knob sets the initial seed size
      // (single=1, multi=3), not a push cap (§13.7).
      rooms.seed(roomList, roomName);
      for (const room of rooms.list()) {
        conn.sendPacket(85, (w) =>
          writeId85(w, room.slot, room.sessionId, room.name, room.password !== "", room.members.size, room.capacity),
        );
        conn.log.info(
          `${conn.ip} ROOM_LIST=${roomList} pushed id85 slot=${room.slot} sessionId=${room.sessionId} ` +
            `name="${room.name}" (sendSeed=${conn.sendSeed})`,
        );
      }
    }
  });
  // 388 = lobby global-button command (CGlobalButtonDlg cmd 6003 → stage
  // VT+248, §13.4) — sent only from CLobbyStage::sub_4E4E45 (stage 11).
  dispatcher.register(388, "lobbyBtn388", (conn) => {
    conn.log.info(`${conn.ip} C→S 388 lobbyBtn388 (empty)`);
  }, [11]);
  dispatcher.register(12, "lobbyLeave12", (conn) => {
    // Leave lobby → client goes to select-server (stage 10), preceded by
    // C→S 73 on the lobby/room leave paths (§13.4; round-I correction — an
    // earlier note paired 12 with 389).
    conn.log.info(`${conn.ip} C→S 12 lobbyLeave12 (empty)`);
    conn.setClientStage(10, "C→S 12 leave lobby");
  });

  // --- round I: state-sync + click-query (PROTOCOL.md §13.4) ---
  // Absorb-only handlers: parse + validate + log, no evidenced response.
  // PayloadReader throws PayloadError on overrun — an uncaught throw would
  // hit Connection.feed's catch and drop the socket, so each handler wraps
  // its shape attempt and warns instead (same policy as the76 parser).

  // C→S 73 = sub_4DBD68 (L195318): `u8 count, count×u8` — the client's
  // per-room 3-bit local states (sub_676E91 = value & 7), pushed before
  // stage changes: lobby entry sub_630792 (then389), lobby leave sub_4E325D
  // and room leave sub_4CE82E (each then12), shop enter sub_584313, exit
  // confirm. S→C 73 is the unrelated POST_LOBBY PUserInfoResult (§13.2).
  // Callers skip the packet when the session list is empty.
  dispatcher.register(73, "roomStateSync73", (conn, reader) => {
    try {
      const count = reader.u8();
      const states: number[] = [];
      for (let i = 0; i < count; i++) states.push(reader.u8());
      if (reader.remaining !== 0) throw new PayloadError(`trailing ${reader.remaining} byte(s)`);
      conn.log.info(`${conn.ip} C→S 73 roomStateSync73: count=${count} states=[${states.join(",")}]`);
    } catch (e) {
      if (e instanceof PayloadError) {
        conn.log.warn(`${conn.ip} C→S 73 roomStateSync73: malformed (${e.message})`);
        return;
      }
      throw e;
    }
  });

  // C→S 80 = CNormalLobbyStrategy::sub_4F2D3A (L214396): same array as 73
  // but with sub_4E865F's 12-substitution (record non-empty ∧ mode 128);
  // strategy vtable method → lobby only.
  dispatcher.register(
    80,
    "roomStateSync80",
    (conn, reader) => {
      try {
        const count = reader.u8();
        const states: number[] = [];
        for (let i = 0; i < count; i++) states.push(reader.u8());
        if (reader.remaining !== 0) throw new PayloadError(`trailing ${reader.remaining} byte(s)`);
        conn.log.info(`${conn.ip} C→S 80 roomStateSync80: count=${count} states=[${states.join(",")}]`);
      } catch (e) {
        if (e instanceof PayloadError) {
          conn.log.warn(`${conn.ip} C→S 80 roomStateSync80: malformed (${e.message})`);
          return;
        }
        throw e;
      }
    },
    [11],
  );

  // C→S 66 = name/session click, nine senders: `str, u8 type [, u8 idx]`
  // (round I). type 0 = user click — room-detail seat
  // (CRoomDetailInfoDialog::sub_49473C L136098), game-id list row
  // (CGameIdListDlg::sub_46F6DF), couple-propose button; type 1 = session
  // click + index (CStage::sub_4DE34D/sub_4DE3F0, which also push C→S 305).
  // Profile answer semantically evidenced (round L, §13.3): S→C 73 drives
  // sub_4DDDCB → CUserPageDialog/CMyPageDialog/NotRegisteredId; the sender
  // still sets no wait state, so the id stays ungated — and the UserPage
  // auto-answers with C→S 292 (registered below).
  // Round S (§13.3): PROFILE_73=auto answers 66 with the full S→C 73 body
  // (protocol/puserinfo73.ts, reader sub_4374A5): target == own playerName →
  // a7=1 MyPage (+ a8 session slot), target == any connected playerName →
  // a7=0 UserPage, unknown → [u32 0] = the client's NotRegisteredId box.
  dispatcher.register(66, "userQuery66", (conn, reader) => {
    try {
      const target = reader.str();
      const type = reader.u8();
      const idx = reader.remaining > 0 ? reader.u8() : undefined;
      if (reader.remaining !== 0) throw new PayloadError(`trailing ${reader.remaining} byte(s)`);
      conn.log.info(
        `${conn.ip} C→S 66 userQuery66: target="${target}" type=${type}` + (idx !== undefined ? ` idx=${idx}` : ""),
      );
      if (profile73 === "auto") {
        if (target === conn.playerName) {
          // Session slot = insertion order among connected peers (TW solo
          // evidence: dword_8D1810 registry index a8 = 0; multi-player slot
          // population is unaudited — §13.3).
          const a8 = Math.max(0, [...peers].findIndex((p) => p === conn));
          conn.sendPacket(73, (w) => writeId73(w, { a7: 1, a8, key: target }));
          conn.log.info(`${conn.ip} → S→C 73 profileAnswer: a7=1 (MyPage) a8=${a8}`);
        } else if ([...peers].some((p) => p.playerName === target)) {
          conn.sendPacket(73, (w) => writeId73(w, { a7: 0, a8: 0, key: target }));
          conn.log.info(`${conn.ip} → S→C 73 profileAnswer: a7=0 (UserPage)`);
        } else {
          conn.sendPacket(73, writeId73Miss);
          conn.log.info(`${conn.ip} → S→C 73 profileMiss: "${target}" unknown → present=0 (NotRegisteredId box)`);
        }
      }
    } catch (e) {
      if (e instanceof PayloadError) {
        conn.log.warn(`${conn.ip} C→S 66 userQuery66: malformed (${e.message})`);
        return;
      }
      throw e;
    }
  });

  // C→S 21 = invite request (round P, §13.4): four senders — CPrepareStage
  // L227619 / CChattingStage L190855 / CExchangeStage L403772 build
  // [u16, u32, str] (the mgr1814 selection triple: sub_62BE5E u16,
  // sub_62A5A9 sessionId, selected name) and CNMPopupDlg's InviteToRoom /
  // InviteToChat menu item (sub_6747FF case, L558625) — chat/prepare/exchange
  // also append a u8 kind (1=chat-stage, 0=exchange; parse by remaining).
  // CantInviteSelf guards self-targeting. Server action = relay S→C 24
  // (mapped §13.4) — round R closes the roster blocker: connections carry
  // minted `playerName`s (LOBBY_ROSTER=page feeds them to clients) and the
  // inviter's room comes from `rooms.findByMember`. ROOM_INVITE=relay does
  // the forward; `none` (default) stays absorb + log.
  // Gate [11,12,16,17,18]: the popup opens over chat-capable stages (the
  // lobby dispatch runs through CChatStage, §13.4) and the direct senders are
  // prepare/chat/exchange (18 inherits prepare's method).
  dispatcher.register(
    21,
    "inviteRequest21",
    (conn, reader) => {
      try {
        const row = reader.u16();
        const sessionId = reader.u32();
        const name = reader.str();
        let kind = "";
        if (reader.remaining === 1) kind = ` kind=${reader.u8()}`;
        else if (reader.remaining !== 0) throw new PayloadError(`trailing ${reader.remaining} byte(s)`);
        conn.log.info(`${conn.ip} C→S 21 inviteRequest21: row=${row} sessionId=${sessionId} name="${name}"${kind}`);
        if (roomInvite === "relay") {
          // Route by name (unique per connection — minted, §7 has no credential
          // packet); the request's u32 echoes whatever u32 the roster entry
          // carried, kept for the log only.
          const target = [...peers].find((p) => p.playerName === name);
          if (!target) {
            conn.log.warn(`${conn.ip} C→S 21 inviteRequest21: target "${name}" not connected — no S→C 24 relayed`);
          } else if (target === conn) {
            conn.log.warn(`${conn.ip} C→S 21 inviteRequest21: self-target "${name}" — no S→C 24 relayed`);
          } else {
            const room = rooms.findByMember(conn);
            if (!room) {
              conn.log.warn(`${conn.ip} C→S 21 inviteRequest21: inviter not in a room — no S→C 24 relayed`);
            } else {
              target.sendPacket(24, (w) => writeId24(w, room.slot, room.sessionId, conn.playerName, room.password));
              conn.log.info(
                `${conn.ip} → S→C 24 invitePush to ${target.playerName}: roomNo=${room.slot} sid=${room.sessionId} inviter="${conn.playerName}"`,
              );
            }
          }
        }
      } catch (e) {
        if (e instanceof PayloadError) {
          conn.log.warn(`${conn.ip} C→S 21 inviteRequest21: malformed (${e.message})`);
          return;
        }
        throw e;
      }
    },
    [11, 12, 16, 17, 18],
  );

  // C→S 71 = selection echo (round P, §13.4): sub_4C6177 stores a1 at
  // stage+84 and sends [u8] — sub_720A40 is the u8 writer (proven by 66's
  // type/idx bytes; the census's [u32] was a mis-derivation). Callers: the
  // S→C 24 invite handler (channel flag128 only, stage-code -1 guard), the
  // chat-processing pair with 70 (same guard), and CSelectUserDlg OK
  // (L212717). None fire against this server yet → absorb, ungated (the
  // guards live in sub_62F67C's code space, not the tracker's).
  dispatcher.register(71, "userSelect71", (conn, reader) => {
    try {
      const v = reader.u8();
      if (reader.remaining !== 0) throw new PayloadError(`trailing ${reader.remaining} byte(s)`);
      conn.log.info(`${conn.ip} C→S 71 userSelect71: v=${v}`);
    } catch (e) {
      if (e instanceof PayloadError) {
        conn.log.warn(`${conn.ip} C→S 71 userSelect71: malformed (${e.message})`);
        return;
      }
      throw e;
    }
  });

  // C→S 9 = login-state ack (round O, §7.4): the client sends it with a u32
  // (sub_65CC09(dword_8D275C), an opaque per-server value) right after a
  // successful S→C 4 login result (sub_5D5042 → sub_5D346B L413563) and after
  // the S→C 78 lobby-state push (sub_4DB48D L194810) — senders span login and
  // lobby → ungated absorb, no response evidenced.
  dispatcher.register(9, "loginState9", (conn, reader) => {
    try {
      const v = reader.u32();
      if (reader.remaining !== 0) throw new PayloadError(`trailing ${reader.remaining} byte(s)`);
      conn.log.info(`${conn.ip} C→S 9 loginState9: v=${v}`);
    } catch (e) {
      if (e instanceof PayloadError) {
        conn.log.warn(`${conn.ip} C→S 9 loginState9: malformed (${e.message})`);
        return;
      }
      throw e;
    }
  });

  // C→S 305 = session-click prelude (round N, §13.4): sub_4DE3F0 (L197557)
  // sends 305 [empty] right before the C→S 66 type-1 click whenever the
  // stage is not 14 (config dword_8D1AD0+428 gates the whole sender).
  // The local row selection (sub_62A6A2) is client-side; no response is
  // evidenced → absorb-only, ungated like66.
  dispatcher.register(305, "sessionClick305", (conn, reader) => {
    if (reader.remaining !== 0) {
      conn.log.warn(`${conn.ip} C→S 305 sessionClick305: unexpected ${reader.remaining} byte(s)`);
      return;
    }
    conn.log.info(`${conn.ip} C→S 305 sessionClick305 (empty)`);
  });

  // C→S 292 = profile-visit follow-up (round L, §13.3/§13.4): opening a
  // CUserPageDialog (S→C 73 present≠0 ∧ a7=0) re-sends the viewed user's
  // a11 id string — the single build site sub_598DF5 (L366991) fires it
  // unconditionally after the fill, no click, no response expected.
  // Absorb-only; ungated because the page can open wherever id73 arrives.
  dispatcher.register(292, "profileVisit292", (conn, reader) => {
    try {
      const target = reader.str();
      if (reader.remaining !== 0) throw new PayloadError(`trailing ${reader.remaining} byte(s)`);
      conn.log.info(`${conn.ip} C→S 292 profileVisit292: target="${target}"`);
    } catch (e) {
      if (e instanceof PayloadError) {
        conn.log.warn(`${conn.ip} C→S 292 profileVisit292: malformed (${e.message})`);
        return;
      }
      throw e;
    }
  });
}


/**
 * Round J — C→S 85–104 slot-stage side-protocol (PROTOCOL.md §13.12).
 *
 * The in-room/prep client builds these through the CSlotStage family
 * (parallel senders: CChattingStage = stage 16, CPrepareStage = stage 12,
 * CPrepareStagePractice = stage 18, CExchangeStage = stage 17, CGameStage =
 * stage 13 — stage factory sub_63394B). All sends are rate-limited by
 * sub_661042 (200 ms) and set optimistic local state — no client-side wait
 * evidences a response, so the server absorbs: parse + validate + log.
 * Shapes come from notes_slotstage_85_104.txt (every build site dumped).
 */
function registerAbsorb(
  dispatcher: Dispatcher,
  id: number,
  stages: readonly number[] | undefined,
  describe: (r: PayloadReader) => string,
  strictTail = true,
  name = `slotStage${id}`,
): void {
  dispatcher.register(id, name, (conn, reader) => {
    try {
      const detail = describe(reader);
      if (strictTail && reader.remaining !== 0) {
        throw new PayloadError(`trailing ${reader.remaining} byte(s)`);
      }
      const tail = reader.remaining > 0 ? ` tail=${reader.remaining} byte(s)` : "";
      conn.log.info(`${conn.ip} C→S ${id} ${name}: ${detail}${tail}`);
    } catch (e) {
      if (e instanceof PayloadError) {
        conn.log.warn(`${conn.ip} C→S ${id} ${name}: malformed (${e.message})`);
        return;
      }
      throw e;
    }
  }, stages);
}

export function registerSlotStageHandlers(
  dispatcher: Dispatcher,
  opts: { prepareClear: PrepareClearMode },
): void {
  // --- parallel family (stages 12/16/18): two shapes per id, the prepare
  // variant appends a u32 (dword_9192AC+136, a global id) ---
  registerAbsorb(dispatcher, 85, [12, 16, 18], (r) => {
    const v = r.u8();
    return r.remaining > 0 ? `v=${v} id=${r.u32()}` : `v=${v}`;
  });
  registerAbsorb(dispatcher, 86, [12, 16, 18], (r) => {
    const v = r.u16();
    return r.remaining > 0 ? `v=${v} extra=${r.u32()}` : `v=${v}`;
  });
  // CSlotStage row-action trio (round BY characterization): rows are
  // control-ids 3400+ over CChattingStage's 3528-byte record list
  // (this+2551, count this+2549); every sender latches this+2550 (state
  // 6/5/2 for 87/88/90, reset by the matching mgr condition) and each
  // row action runs only while the latch is 0.
  // 87 = [u8 (row<<4)|action], action = ((stateHi&0x1F)+10)%9 ∈ 0..8
  // (sub_4D9FBE L193339 via sub_4DA318 L193536; latch → 6, reset when
  // sub_62BEE3(mgr,row)≠0; post-send row map sub_62BECD + sub_62BB8D).
  registerAbsorb(dispatcher, 87, [12, 16, 18], (r) => {
    const v = r.u8();
    return `v=${v} (hi=${v >> 4} lo=${v & 15})`;
  });
  // 88 = [u8 row, u8 value] (sub_4DA048 L193365 — three callers: row
  // record L188497, shared virtual CSlotStage::sub_4DA282 L193482,
  // selected-row L193641; latch → 5; post-send local store
  // sub_676B16(dword_8D1AD0, a, b)).
  registerAbsorb(dispatcher, 88, [12, 16, 18], (r) => `a=${r.u8()} b=${r.u8()}`);
  // 90 = [u8 (row<<4)|flag] (sub_4DA0C5 L193389 — name-less row click
  // via sub_4D79CE L191242, requires sub_62C6C5(mgr)≠0, latch → 2; and
  // CNormalLobbyStrategy's twin sub_4F975D L219979, latch this+2555 → 2,
  // caller L228098; name-present rows open a dialog instead). Pairing
  // with S→C 87/88/90 is plausible (same ids both directions) but the
  // reply rule is capture-blocked — the absorb stays parse-only.
  registerAbsorb(dispatcher, 90, [12, 16, 18], (r) => {
    const v = r.u8();
    return `v=${v} (hi=${v >> 4} lo=${v & 15})`;
  });
  registerAbsorb(dispatcher, 91, [12, 16, 18], (r) => `key=${r.u32()} v=${r.u8()}`);
  registerAbsorb(dispatcher, 92, [12, 16, 18], (r) => `key=${r.u32()} v=${r.u8()}`);

  // --- prepare-family only ---
  // 89: four bytes; senders are CPrepareStrategyAIBattle/Tutorial command
  // handlers (stage 12/18).
  registerAbsorb(dispatcher, 89, [12, 18], (r) => `b=[${r.u8()},${r.u8()},${r.u8()},${r.u8()}]`);
  // 93: start-game request — grade gate sub_6213C4 (else "InvalidGradeToStart"),
  // u32 = dword_9192AC+136; senders in CPrepareStagePractice.
  registerAbsorb(dispatcher, 93, [12, 18], (r) =>
    r.remaining > 0 ? `userId=${r.u32()}` : "(empty)");
  // 96: caller is CPrepareStagePractice::sub_4F7991 (cmds 3600/3700) only.
  registerAbsorb(dispatcher, 96, [18], (r) => `a=${r.u8()} b=${r.u8()}`);

  // 94: [str] — chat/emote text, three stage families (12/16/17).
  registerAbsorb(dispatcher, 94, [12, 16, 17, 18], (r) => `text="${r.str()}"`);
  // 95: item-box action [u8,u8,u8,u16] — CSlotStage pair plus CGameStage (13)
  // and CExchangeStage (17) CItemBoxOwner sites.
  registerAbsorb(dispatcher, 95, [12, 13, 16, 17, 18], (r) => `b=[${r.u8()},${r.u8()},${r.u8()}] v=${r.u16()}`);

  // --- chatting-stage only (stage 16) ---
  registerAbsorb(dispatcher, 97, [16], (r) => `text="${r.str()}"`);
  // 99: [u8 slot, u16 count, count×{u32,u32,u32}] — chatting slot records.
  registerAbsorb(dispatcher, 99, [16], (r) => {
    const slot = r.u8();
    const count = r.u16();
    const triples: string[] = [];
    for (let i = 0; i < count; i++) triples.push(`${r.u32()}/${r.u32()}/${r.u32()}`);
    return `slot=${slot} count=${count} [${triples.join(", ")}]`;
  });

  // 98: shared helper sub_4DAB2E(a1) — callers span lobby (L197788), shop
  // (L350745, L422662) and guild (L340129) → ungated.
  registerAbsorb(dispatcher, 98, undefined, (r) => `v=${r.u8()}`);

  // --- exchange-stage (17): 100 has an unmapped conditional tail when
  // 100: CExchangeStage offer submit (sub_5C37AD L400594, stage 17).
  // Mode triggers (sub_5C40B6 L401076 / sub_5C38E3 L400647): 2 = dialog
  // cancel (or prepare-state 3/4 action), 3 = submit with items, 5 = dialog
  // OK. Only mode 3 appends a tail — sub_5C8912 L404638 via the CSendPacket
  // cursor-vt (vtable @0x818EB4 decoded from CA.exe): vt+40 = u32 price
  // (element[5], dialog-gated ≥10000), vt+32 = u8 record count ((end−begin)/36),
  // then ×count sub_64E4AD records = vt+40 u32 key (record[+8]) + vt+56
  // 16 chunk-masked raw bytes (record[+16..+31]; memory stride is 36 but only
  // 20 bytes hit the wire). Mode 2/5 = bare u8 → byte-exact EOF now.
  registerAbsorb(dispatcher, 100, [17], (r) => {
    const mode = r.u8();
    if (mode !== 3) return `mode=${mode}`;
    const price = r.u32();
    const count = r.u8();
    const items: string[] = [];
    for (let i = 0; i < count; i++) {
      const key = r.u32();
      const blob = r.buf(16);
      items.push(
        `${key}:${[...blob].map((b) => b.toString(16).padStart(2, "0")).join("")}`,
      );
    }
    return `mode=3 price=${price} count=${count} items=[${items.join(", ")}]`;
  });
  registerAbsorb(dispatcher, 101, [17], (r) => `text="${r.str()}"`);

  // 103: CMyPageDialog button [u8,u8] — the singleton dialog opens from an
  // S→C push on many stages → ungated.
  registerAbsorb(dispatcher, 103, undefined, (r) => `a=${r.u8()} b=${r.u8()}`);
  // 104: CAdminPopupDlg row action (lobby room-row admin popup,
  // sub_4E3DBD L202577) [u16 roomNo, u32 sessionId, u8 idx] → lobby only.
  registerAbsorb(dispatcher, 104, [11], (r) => `roomNo=${r.u16()} sessionId=${r.u32()} idx=${r.u8()}`);

  // C→S 83 (opposite-direction id reuse, round N): prepare-stage command
  // 2995 — CPrepareStage::sub_503F26 case 0xBBB (L228071, also
  // CPrepareStagePractice L228236), selection-gated (sub_62C6C5) →
  // sub_502974 picks the builder by channel flag (sub_62132B): flag 43..71
  // → [str, str] (sub_4FDEBA), flag 78 / our flag=0 else-branch →
  // [str, str, u8, u8] (sub_4FDDDB/sub_4FF6D0 — dialog name+pwd fields,
  // first string registry-saved). Pending flag this+2555 matches the
  // slot-stage family; response not evidenced → absorb-only, gate [12,18].
  dispatcher.register(
    83,
    "prepareCmd83",
    (conn, reader) => {
      try {
        const a = reader.str();
        const b = reader.str();
        let extra = "";
        if (reader.remaining === 2) {
          extra = ` u8=${reader.u8()} u8=${reader.u8()}`;
        } else if (reader.remaining !== 0) {
          throw new PayloadError(`trailing ${reader.remaining} byte(s)`);
        }
        conn.log.info(`${conn.ip} C→S 83 prepareCmd83: strA="${a}" strB="${b}"${extra}`);
        if (opts.prepareClear === "280") {
          // Evidenced pending-clear analog (sub_4F8A00: code 0 → this+2555
          // := 0 + VT+412 idle). Whether the TW server answers is
          // capture-open → shipped behind the knob only.
          conn.sendPacket(280, (w) => w.u8(0));
          conn.log.info(`${conn.ip} PREPARE_CLEAR=280 pushed S→C 280 [u8 0] (sendSeed=${conn.sendSeed})`);
        }
      } catch (e) {
        if (e instanceof PayloadError) {
          conn.log.warn(`${conn.ip} C→S 83 prepareCmd83: malformed (${e.message})`);
          return;
        }
        throw e;
      }
    },
    [12, 18],
  );
}
