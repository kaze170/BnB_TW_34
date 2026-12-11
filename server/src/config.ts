/**
 * Server configuration — environment variables with defaults (PROTOCOL.md §10/§11).
 *
 *   HOST                bind address                      (default 0.0.0.0)
 *   PORT                TCP port                           (default 3838 — original list port)
 *   CHANNEL             greeting channel                   (default 34 = TW config bit8; 31 if bit64)
 *   KEY                 greeting key u32                   (default 0 → key8 = 0)
 *   ROW                 S-box row 0..15                    (default 0)
 *   NAME                greeting server-name string        (default "")
 *   SEND_ID67           auto | true | false                (default auto: infer from id0 N; N=5 → false)
 *   SERVER_LIST         noop | self                        (default noop)
 *                        noop  → id1/id67 flag=0 (client keeps its local .ssd cache)
 *                        self  → id1 carries a multisvr.ssd payload advertising this server
 *   POST_LOGIN          none | id13 | id381                (default none — see PROTOCOL.md §12.4)
 *                        none   → nothing after id51 (client stays on the CLoginStage screen)
 *                        id13   → push S→C 13 (empty): client → lobby(11)/square(20) per its config
 *                        id381  → push S→C 381 (empty): client → lobby(11) and replies C→S 389 [u32]
 *   POST_LOBBY          none | id73                        (default none — see PROTOCOL.md §13.2)
 *                        none   → C→S 297 (lobby hello) is only logged
 *                        id73   → answer 297 with S→C 73 PUserInfoResult [u32 present=0]
 *                                 (real client shows "NotRegisteredId" box on present=0 — test knob)
 *   ROOM_JOIN           none | success | fail              (default none — see PROTOCOL.md §13.9)
 *                        none     → C→S 76 (join room) is only logged
 *                        success  → VALIDATED answer: roomNo (=slot) must exist in the
 *                                 registry and a password room must match → 83
 *                                 [u8 0, u16 slot, u8 0, u8 0] → client → stage 12;
 *                                 otherwise 83 [u8 2] CantJoinRoom (stage unchanged)
 *                        fail     → answer 76 with S→C 83 [u8 2] (CantJoinRoom), client stays in lobby
 *   ROOM_CREATE         none | success | fail              (default none — see PROTOCOL.md §13.10)
 *                        none     → C→S 75 (create room, Normal layout) is only logged (raw)
 *                        success  → register the room (lowest free slot 0..559, monotonic
 *                                 sessionId; password = 2nd str) → S→C 82 [u16 slot,
 *                                 u32 sessionId, u8 0×3] → client → stage 12; with
 *                                 ROOM_LIST≠none the new slot is broadcast as id85 to
 *                                 lobby peers; vector full → 82 [u8 2] NoEmptySlot
 *                        fail     → answer 75 with S→C 82 [u8 2] (NoEmptySlot), client stays in lobby
 *   ROOM_LIST           none | single | multi              (default none — see PROTOCOL.md §13.7)
 *                        none   → no room-list pushes at all (rooms still register on create)
 *                        single → seed size1: on the first lobby entry (C→S 11) create a
 *                                 seed room slot 0 named ROOM_NAME (open, pwd flag 0)
 *                        multi  → seed size 3: slots 0..2 named `${ROOM_NAME} ${slot}`
 *                        (both: every entry then pushes S→C 85 for EVERY known room —
 *                         seed order first, +18 pwd flag = 1 for password rooms,
 *                         +33 members / +39 capacity=8 for the joinable check;
 *                         with the knob on, member changes also broadcast id88
 *                         mask 0x004 (+33) and room deletion — solo 77 leave or
 *                         disconnect vacate — broadcasts id89 (sid-guarded clear))
 *   ROOM_NAME           room-name base for ROOM_LIST seeds (default "Room")
 *                        single uses it verbatim; multi appends ` 0`/` 1`/` 2`
 *   ROOM_LEAVE          none | id156                      (default none — see PROTOCOL.md §13.8)
 *                        none   → C→S 77 is only logged; clientStage stays as-is
 *                        id156  → vacate the connection's room membership (room deleted
 *                                 when the last member leaves; disconnects vacate too),
 *                                 answer 77 with S→C 156 [empty] → client returns to lobby
 *                                 (CGameStage table → sub_518501 → sub_62F96A(11)) →
 *                                 tracker sets stage 11. Round-G evidence: the real client's
 *                                 ONLY 77 builder is the quick-join sender (ROOM_QUICKJOIN);
 *                                 its own leave path sends C→S 78 instead — the lobbyArrival78
 *                                 handler below vacates membership on 78.
 *   ROOM_QUICKJOIN      none | success | fail             (default none — §13.11)
 *                        none   → any C→S 77 falls through to ROOM_LEAVE (legacy model)
 *                        success→ ANY mode = quick-join (round M: flag61 off → 8/2,
 *                                 flag61 on → picker enum 0..7 — the only 77 builder
 *                                 sub_4E86E4 is the quick-join family):
 *                                 lowest empty password-less room → member added, stage 12,
 *                                 S→C 84 [u8 0, u16 slot, u32 sessionId, u8 0, u8 0] (+88
 *                                 members broadcast); none open → 84 [u8 2] CantFindEmptyRoom
 *                        fail   → always 84 [u8 2] CantFindEmptyRoom
 *                                 (square's counterpart C→S 391 [u8 mode] is absorb-only)
 *   ROOM_DETAIL         none | success | fail             (default none — PROTOCOL.md §13.7/§13.8)
 *                        none   → C→S 67 (room-detail request) is only logged
 *                        success→ validate u16 roomNo + u32 sessionId against the
 *                                 registry → S→C 86 [u8 1, 8×seat, u32] seat body
 *                                 (member seats present=1 with empty names — player
 *                                  names are game-logic layer, unmapped); invalid →
 *                                 86 [u8 0] NotValidRoomInfo
 *                        fail   → always 86 [u8 0]
 *   LOBBY_ROSTER        none | page | push                (default none — PROTOCOL.md §13.13)
 *                        none   → C→S 64 (page fetch) is only logged
 *                        page   → answer S→C 72 [u16 header, u8 count, count×UserSimpleInfo]
 *                                 (stage-11 peers, capacity 11, minted Player{n} names;
 *                                  byte-exact under client config(30)=off)
 *                        push   → everything `page` does, plus a bare S→C 316 [u16 0] to
 *                                 every stage-11 peer EXCEPT the transitioning connection
 *                                 whenever the stage-11 set changes (arrival / departure /
 *                                 disconnect). 316 is the client's own "refetch" command
 *                                 (sub_59A573 → C→S 64) → the page stays live.
 *   ROSTER_GROUP3        none | push                       (default none — PROTOCOL.md §13.13)
 *                        none   → no group3 push
 *                        push   → on every stage-11 set change push S→C 240
 *                                 [u8 count≤3, count×UserSimpleInfo] to the current
 *                                 stage-11 peers (entry includes the enterer) — the
 *                                 client's reader sub_4C5168 clears exactly 3×380-byte
 *                                 slots at obj+8388 then loops the count with NO clamp;
 *                                 the real server's push event is capture-needed, so
 *                                 this trigger is our evidenced analog of it
 *   CONFIG_30            off | on                          (default off — PROTOCOL.md §13.13)
 *                        off    → UserSimpleInfo omits the config(30) str(+264) after
 *                                 u32(+260) — the absent-key form (S→C 72/69/240/328)
 *                        on     → emit the str (empty; content unevidenced) so a
 *                                 config(30)-on client keeps parse sync
 *   PROFILE_73          none | auto                        (default none — PROTOCOL.md §13.3)
 *                        none   → C→S 66 (name/session click) is only logged
 *                        auto   → answer with S→C 73 PUserInfoResult: target == this
 *                                 connection's playerName → present=1, a7=1 (MyPage
 *                                 dialog), a8 = session slot (peers insertion order);
 *                                 target == any connected playerName → present=1, a7=0
 *                                 (UserPage dialog, no a8 byte); unknown target →
 *                                 [u32 0] present=0 → the client's evidenced
 *                                 NotRegisteredId box (sub_4DDDCB). Body omits the
 *                                 config(4)/config(8)/config(30) blocks (absent-key → 0)
 *                                 — byte-exact under the client's default config(30)=off.
 *                                 The MyPage/UserPage button commands C→S 293/68/296
 *                                 stay unregistered (debug-logged) — PROTOCOL.md §13.3.
 *   ROOM_INVITE         none | relay                      (default none — PROTOCOL.md §13.4/§13.13)
 *                        none   → C→S 21 (invite request) is only absorbed + logged
 *                        relay  → route by minted playerName → S→C 24 to the target with
 *                                 the inviter's room (slot/sessionId/password); unknown /
 *                                 self / roomless → warn, no push
 *   LOBBY_STATE         none | id78                       (default none — PROTOCOL.md §13.14)
 *                        none   → no lobby-state push
 *                        id78   → on every lobby entry (C→S 297) push S→C 78
 *                                 [u32 count, count×(u32 key, str value)] with the
 *                                 connected players as (playerSessionId → playerName)
 *                                 — the client clears + refills its id→string field
 *                                 map (name-carrier for profile/dialog lookups).
 *                                 Client replies: C→S 9 [u32] (first push only —
 *                                 stage+97 latch), C→S 82 [empty] (always), and
 *                                 C→S 365 [empty] when its config flag25 is on —
 *                                 all three absorbed (9 as loginState9).
 *                                 The real server's trigger/content = capture-needed.
 *   CHANNEL_TABLE       none | id79 | id10                (default none — PROTOCOL.md §13.15)
 *                        none   → no channel-table push
 *                        id79   → push S→C 79 [u32 echo=0, u8 1, stream] between the id51
 *                                 recipe and id4 — the only window the client accepts
 *                                 (stage+97 latch set by id4; echo must match the local
 *                                 channel2_???.ssd checksum — 0 on a fresh install)
 *                        id10   → push S→C 10 [u8 1, stream] right after id4 — ungated,
 *                                 same stream body as 79 minus the echo
 *   SQUARE_ENTRY        none | id100                    (default none — PROTOCOL.md §13.16/§13.17)
 *                        none   → no square entry push (368/367 still absorbed)
 *                        id100  → after POST_LOGIN, push S→C 100 [u16 20] (stage
 *                                 directive): the client builds CSquareStage and
 *                                 answers C→S 368 [empty] (absorbed as
 *                                 squareArrival368, tracker → stage 20); the
 *                                 arrival then pulls S→C 328 square player list
 *                                 (stage-20 occupants) and C→S 367 acks it
 *   SQUARE_AUTOJOIN_REPLY none | 375 | 376        (default none — PROTOCOL.md §13.16)
 *                        none   → C→S 391 stays absorb-only (no reply; the client's
 *                                 auto-join flag stays latched until stage re-init)
 *                        375/376 → answer C→S 391 with S→C <id> [u8 0] — the two
 *                                 evidenced auto-join results (round BY: both clear
 *                                 the client's pending flag this+3053; 375 code0 →
 *                                 "NoEmptySlot" box, 376 code0 → "CantFindEmptyRoom"
 *                                 box; code ≠0 → sub_62A854/62A868 + vt+296 enter).
 *                                 The reference server has no square room model, so
 *                                 only the code-0 failure forms apply; which of the
 *                                 two failure boxes the real TW server picks for a
 *                                 given state is capture-blocked.
 *   SQUARE_JOIN          none | push                      (default none — PROTOCOL.md §13.17)
 *   PREPARE_CLEAR        none | 280                        (default none — §13.12 pending-clear)
 *                        none   → no square presence broadcast (368/328 still flow)
 *                        push   → square join-broadcast (round BY, §13.17): stable per-
 *                                 occupant slot idx (first-free, freed on leave); on a
 *                                 stage-20 entry push S→C 330 [u16 idx + one 328-entry]
 *                                 to the existing stage-20 peers (upsert — sub_5EF80B
 *                                 destroys+rebuilds), on a stage-20 leave/disconnect
 *                                 push S→C 331 [u16 idx] (sub_5EAE0D slot destroy).
 *   ID0_TIMEOUT_MS      ms to wait for the first C→S id0 (default 10000,0 = no timeout)
 *   ADVERTISED_HOST     IP/hostname put into the server list when SERVER_LIST=self (default 127.0.0.1)
 *   DB_PATH             SQLite file                        (default data/bnb.sqlite)
 *   LOG_LEVEL           debug | info | warn | error        (default info)
 *   UDP_LISTEN          none | auto                        (default none — PROTOCOL.md §3.4)
 *                        none → no UDP socket (pre-UDP baseline)
 *                        auto → bind tcpPort + 1 (the endpoint the client
 *                               derives: L406547/L247396/L408757/L412398),
 *                               verify datagram crc8, absorb+log the evidenced
 *                               ids (0,1,2,3,4,5,7,8,9,10,11); no replies
 *                               (server→client UDP never captured)
 */

export type SendId67 = "auto" | boolean;
export type ServerListMode = "noop" | "self";
export type PostLoginPush = "none" | "id13" | "id381";
export type PostLobbyPush = "none" | "id73";
export type RoomJoinMode = "none" | "success" | "fail";
export type RoomCreateMode = "none" | "success" | "fail";
/**
 * C→S 83 prepare-command pending-clear (PROTOCOL.md §13.12): the client's
 * send latches `this+2555`; the evidenced clear is S→C 280 `[u8 code]`
 * (code 0 → clear + VT+412 idle, sub_4F8A00). Whether the TW server
 * actually answers is capture-open → default `none` (log-only, the
 * asserted-silent baseline); `280` pushes `[u8 0]` after every parsed
 * prepareCmd83.
 */
export type PrepareClearMode = "none" | "280";
export type RoomListMode = "none" | "single" | "multi";
export type RoomLeaveMode = "none" | "id156";
/**
 * C→S 77 quick-join branch (PROTOCOL.md §13.11): the ONLY77 builder
 * (`sub_4E86E4`, L206437) is called only from autojoin/quick-join senders
 * (lobby commands 2012/2015, the autojoin-type dialog, S→C 239's pending
 * branch) — mode 8 = AutoJoin(NM), 2 = QuickJoin-MM. When this knob is on,
 * mode∈{2,8} answers S→C 84 instead of falling through to the ROOM_LEAVE
 * path; `none` (default) preserves the original 77→156 leave model.
 */
export type RoomQuickJoinMode = "none" | "success" | "fail";
/**
 * C→S 67 → S→C 86 room-detail dialog (PROTOCOL.md §13.7/§13.8): the request
 * is `u16 roomNo, u32 sessionId` (senders: lobby command 2600+i `sub_4E3EEB`
 * L202629 and the row action in `sub_4E70F2` L205302). `success` validates
 * against the registry and answers with the8-row seat body (vt+28
 * `sub_4F319F`); invalid slot/sid or `fail` → `86 [u8 0]` NotValidRoomInfo.
 */
export type RoomDetailMode = "none" | "success" | "fail";
/**
 * Lobby roster page fill (round R, PROTOCOL.md §13.13): the client's C→S 64
 * page fetch (`sub_4C4798` — fired by the lobby entry sequence) is answered
 * with S→C 72 `[u16 header, u8 count, count×UserSimpleInfo]` (name-bearing
 * entries for the connections currently in stage 11). `none` (default) keeps
 * today's log-only behavior; `page` enables the push; `push` (round S) adds
 * the live-refresh signal — a bare S→C 316 to the OTHER stage-11 peers on
 * every stage-11 set change, which the client answers with C→S 64 (second
 * pass, `sub_59A573`) → S→C 72. Entry layout is byte-exact under the
 * client's default config(30)=off (absent config key); a config(30)-on
 * client parses the extra str and shows garbage — no capture settles the
 * TW default.
 */
export type LobbyRosterMode = "none" | "page" | "push";
/**
 * Group3 userid-list push (round BB, PROTOCOL.md §13.13): `none` (default) =
 * no S→C 240 traffic; `push` = on every stage-11 set change (entry /
 * departure / disconnect — the same hooks as the316 refresh) send
 * S→C 240 `[u8 count≤3, count×UserSimpleInfo]` to the current stage-11
 * peers. Consumers are display-only (lobby-enter string rederivation +
 * userid name lookup) and the real server's push event is capture-needed.
 */
export type RosterGroup3Mode = "none" | "push";
/**
 * UserSimpleInfo config(30) form (round BB, PROTOCOL.md §13.13): both
 * readers (`sub_4C4D20` lobby groups / `sub_4C42FB` square rows) gate an
 * extra `str(+264)` after `u32(+260)` on `sub_6550AD(30)` (absent key → 0).
 * `off` (default) = the absent-key form; `on` = emit the str (empty — the
 * field's content is unevidenced) so a config(30)-on client stays in sync.
 */
export type Config30Mode = "off" | "on";
/**
 * Profile answer (round S, PROTOCOL.md §13.3): C→S 66 → S→C 73.
 * `none` (default) = absorb + log; `auto` = answer with the evidenced body
 * (present=1 + a7 MyPage/UserPage discriminator; unknown target → present=0
 * = the client's NotRegisteredId box). Ungated (§13.3: a profile can arrive
 * wherever the client registered the handler).
 */
export type Profile73Mode = "none" | "auto";
/**
 * Lobby-state field map (round T, PROTOCOL.md §13.14): S→C 78 push on
 * every lobby entry (C→S 297). `none` (default) = no push; `id78` = push
 * the connected players as (sessionId → name) pairs. The client answers
 * C→S 9 [u32] (first push only) + C→S 82 [empty] (+365 when its
 * config(25) is on) — all absorbed regardless of this knob.
 */
export type LobbyStateMode = "none" | "id78";
/**
 * C→S 21 invite → S→C 24 relay (round R, PROTOCOL.md §13.4/§13.13): `relay`
 * forwards the request to the connection whose server-minted `playerName`
 * matches (requires `LOBBY_ROSTER=page` for the client to know any names),
 * carrying the inviter's current room (slot/sessionId/password via
 * `RoomRegistry.findByMember`). `none` (default) = absorb + log only.
 */
export type RoomInviteMode = "none" | "relay";
/**
 * Channel-table push (round W, PROTOCOL.md §13.15): `none` (default) = no
 * push; `id79` = S→C 79 between the id51 recipe and id4 (pre-latch window,
 * echo 0); `id10` = S→C 10 after id4 (ungated). Both carry the same
 * one-row stream built by protocol/channelTable.ts.
 */
export type ChannelTableMode = "none" | "id79" | "id10";
/**
 * Square entry (round Y, PROTOCOL.md §13.16): `none` (default) = no push;
 * `id100` = S→C 100 `[u16 20]` after the POST_LOGIN block — sub_4DBE0A
 * builds CSquareStage and the client replies C→S 368 [empty].
 */
export type SquareEntryMode = "none" | "id100";
export type SquareAutoJoinReplyMode = "none" | "375" | "376";
export type SquareJoinMode = "none" | "push";
/** UDP listener (round UDP盤點, PROTOCOL.md §3.4): none = no socket; auto = tcpPort+1. */
export type UdpListenMode = "none" | "auto";

export interface ServerConfig {
  host: string;
  port: number;
  channel: number;
  key: number;
  row: number;
  name: string;
  sendId67: SendId67;
  serverList: ServerListMode;
  postLogin: PostLoginPush;
  postLobby: PostLobbyPush;
  roomJoin: RoomJoinMode;
  roomCreate: RoomCreateMode;
  prepareClear: PrepareClearMode;
  roomList: RoomListMode;
  roomName: string;
  roomLeave: RoomLeaveMode;
  roomQuickJoin: RoomQuickJoinMode;
  roomDetail: RoomDetailMode;
  lobbyRoster: LobbyRosterMode;
  rosterGroup3: RosterGroup3Mode;
  config30: Config30Mode;
  profile73: Profile73Mode;
  lobbyState: LobbyStateMode;
  roomInvite: RoomInviteMode;
  channelTable: ChannelTableMode;
  squareEntry: SquareEntryMode;
  squareAutoJoinReply: SquareAutoJoinReplyMode;
  squareJoin: SquareJoinMode;
  udpListen: UdpListenMode;
  id0TimeoutMs: number;
  advertisedHost: string;
  dbPath: string;
  logLevel: "debug" | "info" | "warn" | "error";
}

function envStr(name: string, def: string): string {
  const v = process.env[name];
  return v === undefined || v === "" ? def : v;
}

function envInt(name: string, def: number): number {
  const v = process.env[name];
  if (v === undefined || v === "") return def;
  const n = Number(v);
  if (!Number.isInteger(n)) throw new Error(`env ${name} must be an integer, got ${v}`);
  return n;
}

function parseSendId67(v: string): SendId67 {
  if (v === "auto") return "auto";
  if (v === "true" || v === "1") return true;
  if (v === "false" || v === "0") return false;
  throw new Error(`SEND_ID67 must be auto|true|false, got ${v}`);
}

export function loadConfig(): ServerConfig {
  const row = envInt("ROW", 0);
  if (row < 0 || row > 15) throw new Error("ROW must be 0..15");
  const serverList = envStr("SERVER_LIST", "noop");
  if (serverList !== "noop" && serverList !== "self") throw new Error("SERVER_LIST must be noop|self");
  const postLogin = envStr("POST_LOGIN", "none");
  if (postLogin !== "none" && postLogin !== "id13" && postLogin !== "id381") {
    throw new Error("POST_LOGIN must be none|id13|id381");
  }
  const postLobby = envStr("POST_LOBBY", "none");
  if (postLobby !== "none" && postLobby !== "id73") {
    throw new Error("POST_LOBBY must be none|id73");
  }
  const roomJoin = envStr("ROOM_JOIN", "none");
  if (roomJoin !== "none" && roomJoin !== "success" && roomJoin !== "fail") {
    throw new Error("ROOM_JOIN must be none|success|fail");
  }
  const roomCreate = envStr("ROOM_CREATE", "none");
  if (roomCreate !== "none" && roomCreate !== "success" && roomCreate !== "fail") {
    throw new Error("ROOM_CREATE must be none|success|fail");
  }
  const roomList = envStr("ROOM_LIST", "none");
  if (roomList !== "none" && roomList !== "single" && roomList !== "multi") {
    throw new Error("ROOM_LIST must be none|single|multi");
  }
  const roomLeave = envStr("ROOM_LEAVE", "none");
  if (roomLeave !== "none" && roomLeave !== "id156") {
    throw new Error("ROOM_LEAVE must be none|id156");
  }
  const roomQuickJoin = envStr("ROOM_QUICKJOIN", "none");
  if (roomQuickJoin !== "none" && roomQuickJoin !== "success" && roomQuickJoin !== "fail") {
    throw new Error("ROOM_QUICKJOIN must be none|success|fail");
  }
  const roomDetail = envStr("ROOM_DETAIL", "none");
  if (roomDetail !== "none" && roomDetail !== "success" && roomDetail !== "fail") {
    throw new Error("ROOM_DETAIL must be none|success|fail");
  }
  const lobbyRoster = envStr("LOBBY_ROSTER", "none");
  if (lobbyRoster !== "none" && lobbyRoster !== "page" && lobbyRoster !== "push") {
    throw new Error("LOBBY_ROSTER must be none|page|push");
  }
  const profile73 = envStr("PROFILE_73", "none");
  if (profile73 !== "none" && profile73 !== "auto") {
    throw new Error("PROFILE_73 must be none|auto");
  }
  const rosterGroup3 = envStr("ROSTER_GROUP3", "none");
  if (rosterGroup3 !== "none" && rosterGroup3 !== "push") {
    throw new Error("ROSTER_GROUP3 must be none|push");
  }
  const config30 = envStr("CONFIG_30", "off");
  if (config30 !== "off" && config30 !== "on") {
    throw new Error("CONFIG_30 must be off|on");
  }
  const lobbyState = envStr("LOBBY_STATE", "none");
  if (lobbyState !== "none" && lobbyState !== "id78") {
    throw new Error("LOBBY_STATE must be none|id78");
  }
  const roomInvite = envStr("ROOM_INVITE", "none");
  if (roomInvite !== "none" && roomInvite !== "relay") {
    throw new Error("ROOM_INVITE must be none|relay");
  }
  const channelTable = envStr("CHANNEL_TABLE", "none");
  if (channelTable !== "none" && channelTable !== "id79" && channelTable !== "id10") {
    throw new Error("CHANNEL_TABLE must be none|id79|id10");
  }
  const squareEntry = envStr("SQUARE_ENTRY", "none");
  if (squareEntry !== "none" && squareEntry !== "id100") {
    throw new Error("SQUARE_ENTRY must be none|id100");
  }
  const squareAutoJoinReply = envStr("SQUARE_AUTOJOIN_REPLY", "none");
  if (squareAutoJoinReply !== "none" && squareAutoJoinReply !== "375" && squareAutoJoinReply !== "376") {
    throw new Error("SQUARE_AUTOJOIN_REPLY must be none|375|376");
  }
  const squareJoin = envStr("SQUARE_JOIN", "none");
  if (squareJoin !== "none" && squareJoin !== "push") {
    throw new Error("SQUARE_JOIN must be none|push");
  }
  const prepareClear = envStr("PREPARE_CLEAR", "none");
  if (prepareClear !== "none" && prepareClear !== "280") {
    throw new Error("PREPARE_CLEAR must be none|280");
  }
  const udpListen = envStr("UDP_LISTEN", "none");
  if (udpListen !== "none" && udpListen !== "auto") {
    throw new Error("UDP_LISTEN must be none|auto");
  }
  const id0TimeoutMs = envInt("ID0_TIMEOUT_MS", 10000);
  if (id0TimeoutMs < 0) throw new Error("ID0_TIMEOUT_MS must be >= 0");
  const logLevel = envStr("LOG_LEVEL", "info");
  if (!["debug", "info", "warn", "error"].includes(logLevel)) throw new Error("bad LOG_LEVEL");
  return {
    host: envStr("HOST", "0.0.0.0"),
    port: envInt("PORT", 3838),
    channel: envInt("CHANNEL", 34),
    key: envInt("KEY", 0) >>> 0,
    row,
    name: envStr("NAME", ""),
    sendId67: parseSendId67(envStr("SEND_ID67", "auto")),
    serverList: serverList as ServerListMode,
    postLogin: postLogin as PostLoginPush,
    postLobby: postLobby as PostLobbyPush,
    roomJoin: roomJoin as RoomJoinMode,
    roomCreate: roomCreate as RoomCreateMode,
    prepareClear: prepareClear as PrepareClearMode,
    roomList: roomList as RoomListMode,
    roomName: envStr("ROOM_NAME", "Room"),
    roomLeave: roomLeave as RoomLeaveMode,
    roomQuickJoin: roomQuickJoin as RoomQuickJoinMode,
    roomDetail: roomDetail as RoomDetailMode,
    lobbyRoster: lobbyRoster as LobbyRosterMode,
    rosterGroup3: rosterGroup3 as RosterGroup3Mode,
    config30: config30 as Config30Mode,
    profile73: profile73 as Profile73Mode,
    lobbyState: lobbyState as LobbyStateMode,
    roomInvite: roomInvite as RoomInviteMode,
    channelTable: channelTable as ChannelTableMode,
    squareEntry: squareEntry as SquareEntryMode,
    squareAutoJoinReply: squareAutoJoinReply as SquareAutoJoinReplyMode,
    squareJoin: squareJoin as SquareJoinMode,
    udpListen: udpListen as UdpListenMode,
    id0TimeoutMs,
    advertisedHost: envStr("ADVERTISED_HOST", "127.0.0.1"),
    dbPath: envStr("DB_PATH", "data/bnb.sqlite"),
    logLevel: logLevel as ServerConfig["logLevel"],
  };
}
