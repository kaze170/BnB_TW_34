# BnB TW server (TypeScript 7.1 + Bun 1.4.5 + SQLite)

Byte-exact server for the BnB TW client (`CA.exe`) handshake, implemented from the
reverse-engineering findings in [`../PROTOCOL.md`](../PROTOCOL.md).

## Requirements

- Node ≥ 22 (for `npm install`; the toolchain itself is vendored in `node_modules`)
- The repo's `CA.exe` at the repository root (only needed to (re)generate `src/crypto/sboxTable.ts`)

## Setup

```bash
cd server
npm install                 # installs typescript@7.1.1-rc, bun@1.4.5, @types/bun
npm run extract-sbox        # regenerates src/crypto/sboxTable.ts from ../CA.exe
npm test                    # bun test — 250 tests (crypto vectors + full TCP handshake + id4 login result + invite21/userSelect71/heartbeat13/crashInfo7/crashDump8 absorbs + POST_LOGIN + POST_LOBBY + ROOM_JOIN (3× 76 shapes + validation) + ROOM_CREATE (registry) + id0 timeout + stage scopes + ROOM_LIST (seed/list/broadcast + 88/89 member/deletion triggers) + ROOM_LEAVE + quick-join 77→84 + lobby-arrival 78 vacate + room-detail 67→86 + state-sync/click absorb 73/80/66 + profile-visit292 + squareAutoJoin391 + sessionClick305 + prepareCmd83 absorbs + slot-stage absorb 85–104 + strategy-shaped room-success 75/82/83/84/86 + lobby roster 64→72 + invite relay 21→24 + profile answer 66→73 + roster-refresh 316 push + lobby-state field map 78 + channel-table push 79/10 + env config validation (33 knobs) + group3 240 push + config(30) form + square entry 100→368 + square player list 328/367 + square C→S family 366/373–380/382 absorbs + auto-join reply knob + square join 330/331 push + group-2 page 79→69 + room registry units + slot-push builders + disconnect cleanup + round BZ-cont quest/profile/dialog/chat absorbs 43/44/65/68/293/295/296/29/32/34/35/36/45/16/39/47 + instance-name 22 + chat-pair 20 + shop upload 37/321 + chat C-group 70/72/74 + shop-stage 81 + single-sites 105/364/291/392/394 + shop/market 298/320/324/327-333 + batch A 287-318/357-363/317 + batch B 335-356 + batch C 325/326/369-372/377/383-387 + batch D 258/272-286/300-303/312/313 + batch E 107-159 + batch F 0/3/4/5/6/10/106 + wave 3 census-sweep 2/31/33 + round 四類再盤點 #2 stage-seam [13] family 288-318 + slotStage101 [17] + lobbyFlag logOnly 264/299/304 + round UDP盤點 udp codec/listener 15 (crc/frame/hello/11-id shapes/UDP_LISTEN=auto live absorb) — send-coverage 230/230, knobs 33)
npm run typecheck           # tsc --noEmit (TypeScript 7.1.1-rc)
```

## Run

```bash
npm start                   # bun src/index.ts  → listens on 0.0.0.0:3838
```

Configuration (environment variables, see `src/config.ts`; the 4-class hardcode inventory — protocol constants / knobs / asserted-silent baselines / test pins — is in `notes_hardcodes.txt`):

| var | default | meaning |
|---|---|---|
| `HOST` | `0.0.0.0` | bind address |
| `PORT` | `3838` | TCP port |
| `CHANNEL` | `34` | greeting channel (31 if the client config has bit64 instead of bit8) |
| `KEY` | `0` | greeting key u32 (key8 feeds every stamp) |
| `ROW` | `0` | S-box row 0–15 for the greeting |
| `NAME` | `""` | greeting server-name string |
| `SEND_ID67` | `auto` | `auto` infers flag37 from id0's u32 count (N=5 → `false`), or force `true`/`false` |
| `SERVER_LIST` | `noop` | `noop` = id1 flag0 (client keeps its local server list); `self` = id1 carries a multisvr.ssd list advertising `ADVERTISED_HOST:PORT` |
| `POST_LOGIN` | `none` | stage push after the id51 reply (PROTOCOL.md §12.4): `none` = stay on the CLoginStage screen; `id13` = empty S→C 13 → client goes lobby(11)/square(20) per its config; `id381` = empty S→C 381 → lobby(11) and the client replies C→S 389 `[u32]` |
| `POST_LOBBY` | `none` | lobby-entry answer (PROTOCOL.md §13.2): `none` = only log the entry sequence; `id73` = answer the client's unconditional C→S 297 with S→C 73 `PUserInfoResult [u32 present=0]` — round-L caveat: a real client shows its **"NotRegisteredId" box** on `present=0`, so this is a push-path test knob, not a UX-correct profile answer |
| `ROOM_JOIN` | `none` | answer the client's C→S 76 join-room (PROTOCOL.md §13.9): `none` = log only; `success` = **validated** — roomNo (=slot) must exist (else 83 `[u8 2]` CantJoinRoom) and a password room must match (else **83 `[u8 1]` WrongPassword**, §13.7), then S→C 83 `[u8 0, u16 slot, u8 0, u8 0]` (client → stage 12), stage unchanged on failure; `fail` = always 83 `[u8 2]`. The parser (`src/protocol/join76.ts`) matches all three §13.8 shapes — dialog, exchange-dialog (`u8 1` + str), exchange-invite (`u8 0`, no str) — and warns+drop on anything else |
| `ROOM_CREATE` | `none` | answer the client's C→S 75 create-room, Normal layout (PROTOCOL.md §13.10): `none` = raw log only; `success` = register in `src/rooms.ts` (lowest free slot 0..559, monotonic sessionId, 2nd str = password) → S→C 82 `[u16 slot, u32 sessionId, u8 0×3]` (client → stage 12) + id85 broadcast to lobby peers when `ROOM_LIST≠none`; `fail` = 82 `[u8 2]` NoEmptySlot (also returned when the vector is full) |
| `ROOM_LIST` | `none` | room-list pushes (PROTOCOL.md §13.7): `none` = no 85/88/89 traffic (creates still register); `single`/`multi` = **seed size** 1/3 — first lobby entry (C→S 11) seeds open rooms (slot 0 / slots 0..2, names `ROOM_NAME` / `` `${ROOM_NAME} ${slot}` ``), and **every** entry then pushes S→C 85 for all known rooms in slot order (+18 pwd flag 1 for password rooms, +33 members / +39 capacity=8 so the join button enables via `sub_4E3AC9`); member changes broadcast 88 mask `0x004` (`+33`) and room deletion (solo leave / disconnect vacate) broadcasts 89 (sid-guarded clear) to lobby peers |
| `ROOM_NAME` | `Room` | room-name base for `ROOM_LIST` seeds: `single` uses it verbatim, `multi` appends ` 0`/` 1`/` 2` |
| `ROOM_LEAVE` | `none` | **legacy 77 path** (PROTOCOL.md §13.8/§13.11): `none` = log only (tracker + membership stay); `id156` = vacate membership (room deleted when the last member leaves — disconnects **and C→S 78 lobby arrivals vacate too**) + S→C 156 `[empty]` → client returns to lobby (CGameStage → `sub_518501` → stage 11) and the tracker sets stage 11. Round G: the real client's own leave sends **C→S 78** instead of 77 (handled by `lobbyArrival78`), and its 77 is the quick-join request — see `ROOM_QUICKJOIN` |
| `ROOM_QUICKJOIN` | `none` | C→S 77 quick-join branch (PROTOCOL.md §13.11 — **any mode**: flag61 off → 8 AutoJoin / 2 QuickJoin, flag61 on → picker enum 0..7 (All/Default/NpcBattle/AIBattle/Rehab/Hedgehog/FlagHunt/TimeBomb); the only 77 builder `sub_4E86E4` is called only from autojoin senders): `none` = fall through to `ROOM_LEAVE` (legacy model); `success` = pick the lowest **empty password-less** room → member added, stage 12, S→C 84 `[u8 0, u16 slot, u32 sessionId, u8 0, u8 0]` + id88 members broadcast (joiner excluded); no open room → 84 `[u8 2]` CantFindEmptyRoom (stage unchanged); `fail` = always 84 `[u8 2]` |
| `ROOM_DETAIL` | `none` | C→S 67 room-detail request `u16 roomNo, u32 sessionId` → S→C 86 (PROTOCOL.md §13.7/§13.8; senders = lobby cmd 2600+i `sub_4E3EEB` + row action `sub_4E70F2`): `none` = log only; `success` = validate slot+sid → `86 [u8 1, 8×seat, u32]` where each occupied seat is `u8 1, u8 0, str name, u16 0, u8 0, u8 0` (member insertion order = seat order; empty seats = `u8 0`; player names empty — game-logic layer) and the trailing u32 = 0 (unnamed); invalid slot/sid → `86 [u8 0]` NotValidRoomInfo; `fail` = always `86 [u8 0]` |
| `LOBBY_ROSTER` | `none` | lobby roster page fill (PROTOCOL.md §13.13): `none` = log the C→S 64 page fetch only; `page` = answer with S→C 72 `[u16 header, u8 count, count×UserSimpleInfo]` — entries are the connections currently in stage 11 (peers insertion order, requester included, page = `index..index+10`, capacity 11), names are server-minted `Player{n}` (no credential packet exists, §7) and every id-bearing u32 carries the connection's player sessionId; `push` (round S) = everything `page` does **plus** a bare S→C 316 `[u16 0]` (the client's own refetch command → C→S 64 → S→C 72) to the other stage-11 peers whenever the stage-11 set changes (entry / departure / disconnect — `Connection.setClientStage` + `ServerCtx.onDisconnected` hooks). Round AA: `page`/`push` also answer the **C→S 79 group-2 fetch with S→C 69** (same body — header echo + stage-11 rows, cap 11; §13.13) though a real TW client never asks (session-list gate, §7.4 id4 count=0). Byte-exact under the client's default config(30)=off — a config(30)-on client desyncs the entry tail (no capture settles the TW default) |
| `ROSTER_GROUP3` | `none` | group3 userid-list push (PROTOCOL.md §13.13, round BB): `none` = no S→C 240 traffic; `push` = on every stage-11 set change (entry / departure / disconnect — the same hooks as the `LOBBY_ROSTER=push` refresh) send **S→C 240** `[u8 count, count×UserSimpleInfo]` to the current stage-11 peers (the enterer is included —240 is a pure push with no client fetch; count capped at **3** because the client's reader `sub_4C5168` clears exactly 3×380-byte slots at obj+8388 and then loops the count **without a clamp**). Consumers are display-only (lobby-enter string rederivation + userid name lookup); the real server's push event is capture-needed, so this trigger is our evidenced analog |
| `CONFIG_30` | `off` | UserSimpleInfo config(30) form (PROTOCOL.md §13.13, round BB): both readers (`sub_4C4D20` lobby groups / `sub_4C42FB` square rows) gate an extra `str(+264)` after `u32(+260)` on the client's `sub_6550AD(30)` (absent key → 0). `off` (default) = the absent-key form (byte-exact for a default client); `on` = emit the str (empty — content unevidenced) in every UserSimpleInfo (S→C 72/69/240/328) so a config(30)-on client keeps parse sync. No capture settles the TW client's config(30) default |
| `PROFILE_73` | `none` | profile answer (PROTOCOL.md §13.3, round S): `none` = absorb + log the C→S 66 name/session click; `auto` = answer with the full S→C 73 `PUserInfoResult` body (reader `sub_4374A5`, builder `src/protocol/puserinfo73.ts`) — target == own minted `playerName` → `present=1, a7=1` (MyPage dialog, arms the `dword_8D89E8` 316 listener) + `a8` = session slot (peers insertion order, TW solo = 0); target == any connected `playerName` → `present=1, a7=0` (UserPage → auto C→S 292, absorbed) with no `a8` byte; unknown target → `[u32 0]` = the client's evidenced **NotRegisteredId box** (real miss semantics). All other fields 0/"" with the config(4)/config(8)/config(30) blocks omitted (absent-key default; config-on client desyncs the tail) |
| `LOBBY_STATE` | `none` | lobby-state field map (PROTOCOL.md §13.14, round T): `none` = no push; `id78` = on every lobby entry (C→S 297) push S→C 78 `[u32 count, count×(u32 key, str value)]` with all connected players as `(playerSessionId → playerName)` — the client clears + refills its id→string map (`sub_649EB8`; display-string / name carrier for profile & dialog lookups) and replies `C→S 9 [u32]` (first push only — stage+97 latch, absorbed as `loginState9`) + `C→S 82 [empty]` (always, absorbed `lobbyState82`) + `C→S 365 [empty]` (client config25, absorbed `lobbyFlag365`) — the reply absorbs stay registered even when the knob is off. Real-server trigger/content = capture-needed |
| `ROOM_INVITE` | `none` | C→S 21 invite relay (PROTOCOL.md §13.4/§13.13): `none` = absorb + log only (round P); `relay` = forward to the connection whose minted `playerName` matches, delivering S→C 24 `[u16 room.slot, u32 room.sessionId, str inviterName, str room.password]` (flag0 shape; inviter's room via `RoomRegistry.findByMember`) to the target — unknown name / self-target / inviter roomless → warn, no push (no evidenced ack either) |
| `CHANNEL_TABLE` | `none` | channel-table push (PROTOCOL.md §13.15, round W): `none` = no push; `id79` = S→C 79 `[u32 echo=0, u8 1, stream]` between the id51 recipe and id4 — the only window the client accepts (stage+97 latch set at id4; echo must equal its local `channel2_???.ssd` checksum, 0 on a fresh install) — applied via `sub_65D2A1` into `CChannelCache` and written back to the local file; `id10` = S→C 10 `[u8 1, stream]` right after id4 — ungated, same stream minus the echo. Stream = one row (`Channel`, twelve fields 0, LE layout in §13.15); content policy is static (row semantics need a capture) |
| `SQUARE_ENTRY` | `none` | square entry (PROTOCOL.md §13.16, round Y): `none` = no push; `id100` = after the POST_LOGIN block push S→C 100 `[u16 20]` (stage directive — `sub_4DBE0A` ignores any other value) → the client builds `CSquareStage` and answers **C→S 368 `[empty]`**, absorbed as `squareArrival368` (ungated, strict; vacates room membership like `lobbyArrival78` and sets `clientStage = 20`). Combine with POST_LOGIN: `none`+`id100` = login → square, `id13`+`id100` = lobby → square. **On the 368 arrival the server answers S→C 328 square player list** (stage-20 occupants, §13.17) and absorbs the **C→S 367** ack (gate `[20]`). The join-broadcast to existing occupants now ships behind `SQUARE_JOIN=push` (round BY, §13.17 — S→C 330/331 with stable slot idxs); square objects/positions and the stage-code 120/121 368 paths stay capture-needed |
| `SQUARE_AUTOJOIN_REPLY` | `none` | C→S 391 auto-join answer (PROTOCOL.md §13.16, round BY): `none` = absorb-only (unchanged); `375`/`376` = reply S→C `<id> [u8 0]`, the two evidenced results (both clear the client's pending flag `this+3053`; code0 → `NoEmptySlot` / `CantFindEmptyRoom` box). The reference server has no square room model, so only the code-0 failure form applies; which box the real TW server picks for a given state is capture-blocked |
| `SQUARE_JOIN` | `none` | square join-broadcast (PROTOCOL.md §13.17, round BY): `none` = silent (the round-Z default); `push` = on a stage-20 entry push **S→C 330** `[u16 idx, 328-entry]` (byte-exact upsert — handler `sub_5F0878` runs the same `sub_5EF80B` the 328 loop uses) to the other stage-20 peers, and on a stage-20 leave/disconnect push **S→C 331** `[u16 idx]` (handler `sub_5EAE0D` destroys the slot) to the remaining ones. Idx = a stable per-occupant square slot (first-free, `Connection.squareIdx`, freed on leave) so cached peer lists stay coherent across churn; the real server's event timing stays capture-blocked, this ships the evidenced analog |
| `PREPARE_CLEAR` | `none` | C→S 83 prepare-command pending-clear (PROTOCOL.md §13.12): `none` = absorb-only (the asserted-silent baseline); `280` = after every parsed prepareCmd83 push **S→C 280 `[u8 0]`** — the evidenced clear (handler `sub_4F8A00`: code 0 → `this+2555 := 0` + VT+412 idle). Whether the TW server actually answers 280 to create-room is capture-open → default `none` |
| `ID0_TIMEOUT_MS` | `10000` | ms the server waits for the first C→S id0 after the greeting (PROTOCOL.md §10 item 2); `0` disables the timeout; must be ≥ 0 |
| `ADVERTISED_HOST` | `127.0.0.1` | IPv4 address put into the server list |
| `DB_PATH` | `data/bnb.sqlite` | SQLite file (accounts scaffold + login attempts) |
| `LOG_LEVEL` | `info` | `debug`/`info`/`warn`/`error` |
| `UDP_LISTEN` | `none` | UDP receive side (PROTOCOL.md §3.4, round UDP盤點): `none` = no UDP socket (the pre-UDP baseline); `auto` = bind **tcpPort + 1** — the endpoint the client itself derives from the TCP connection (`*(dword_8D2760+28)+1`, four derivations L406547/L247396/L408757/L412398) and the only source it accepts datagrams from. Verifies the datagram crc8 (poly 0x07, init 0), splits `[u8 flen][frame][crc]` chunks, parses the degree-0 records (`[b0 b1][BE16 len][BE16 id + fields]`, 3-byte-header fallback, bare `[BE16 5]` hello) and absorb+logs the evidenced ids 0/1/2/3 (CGameMsgCache state sync), 4 (50 ms heartbeat), 5 (hello), 7/8/9/10/11 (builders). **No replies** — server→client UDP was never captured (capture-open → never invent wire behaviour); the client's hello retry gives up after 3 attempts |

## What is verified

`test/` proves byte-exactness against the decompile:

- **crypto vectors** (`vectors.test.ts`): XOR cipher (sub_720F10/720FB0), CRC8/CRC32
  (sub_6F2360..6F2590), chunk masks (sub_6F2900/6F2AB0), S-box inverses (CA.exe 0x4CE480).
- **frames** (`frame.test.ts`): greeting frame bytes, d2/d3 stamp+CRC encode/decode,
  masked payload primitives.
- **config validation** (`config.test.ts`, rounds X/Y): the full 33-knob default
  object, every enum/range/integer rejection path with its exact error message,
  valid edge values (`CHANNEL_TABLE=id79|id10`, `SQUARE_ENTRY=id100`, `SQUARE_AUTOJOIN_REPLY=375|376`, `SQUARE_JOIN=push`, `UDP_LISTEN=auto`,
  `SEND_ID67` variants, `ROW=15`, timeout 0), empty-string fallbacks, and a
  KNOB_KEYS ↔ README-table 1:1 guard.
- **full handshake** (`handshake.test.ts`): a client simulator that parses the greeting the
  way `sub_66163D` does (derive row from B, S-box-decode connect type, check channel),
  sends id0, and verifies every S→C frame (stamp `(key8+231)^(102+seed)`, crc8, decrypt)
  exactly like the client — then asserts the 192/2/[67]/1/51 reply sequence, the N→67
  inference, `SERVER_LIST=self` stream contents, and that bad stamps / wrong first packets
  drop the connection.
- **post-login push** (same file): `POST_LOGIN=id13` / `id381` deliver an empty frame right
  after 51 with correct seeds, `id381` accepts the client's C→S 389 `[u32]` (handler
  registered via `registerPostLoginHandlers`), and `none` sends nothing.
- **lobby entry** (same file): the client's enter sequence `314 → 64 → 297` is accepted and
  logged (`registerLobbyHandlers`), `POST_LOBBY=id73` answers 297 with S→C 73 `[u32 0]`
  (seeds verified: `43 + 6*3` after login + both pushes), `none` stays silent, and a
  `79 [u16]` frame parses correctly (the 2-byte writer `sub_720A60` is u16 — §13.1).
- **room join** (same file): `ROOM_JOIN=success` parses **all three** C→S 76 shapes —
  normal dialog (`u16, u32, str, u8 count, count×u8`), exchange-dialog (`u8 1` flag
  before the str) and exchange-invite (`u8 0`, no str) — each validated by exact
  consumption, then **checks the registry**: roomNo (=slot) must exist (else `83 [u8 2]`
  CantJoinRoom) and a password room must match (open rooms ignore the password; else
  **`83 [u8 1]` WrongPassword**, §13.7 — distinct result codes, round G) → S→C 83
  `[u8 0, u16 slot, u8 0, u8 0]` (§13.9 success layout, seeds verified) with the stage
  unchanged on failure. An unrecognized shape is warned about and dropped with
  the connection kept; `fail` → always `83 [u8 2]`; `none` stays silent.
- **lobby arrival + quick-join** (round G, §13.11): **C→S 78** (bare — the real
  client's only leave signal, sent on every stage→11 arrival) vacates membership and
  broadcasts 88/89 via the notifier (gate `[11,12]`; a lobby no-op just logs).
  **C→S 77** any mode (round M; the sole 77 builder `sub_4E86E4` is called only
  from AutoJoin cmd 2012 / QuickJoin 2015 / the autojoin dialog / S→C 239 —
  flag61-off defaults 8/2, flag61-on picker enum 0..7) with
  `ROOM_QUICKJOIN=success` picks the lowest empty password-less room → member +
  stage 12 + **S→C 84** `[0, u16 slot, u32, u8 0, u8 0]` + members broadcast;
  none open (or `fail`) → `84 [u8 2]`. Knob `none` keeps the legacy
  `ROOM_LEAVE=id156` behavior (binding model), so mode 8 without the knob still
  answers 156.
- **room-detail dialog** (round H, §13.7/§13.8/§13.11): **C→S 67** `[u16 roomNo,
  u32 sessionId]` (lobby cmd 2600+i and the row action — both builders confirmed
  L202648/L205509) → `ROOM_DETAIL=success` validates slot+sid and answers **S→C 86**
  `[u8 1, 8×seat, u32]` (vt+28 `sub_4F319F` body: `u8 present; [present → u8, str,
  u16, u8, u8]` per seat, trailing u32); invalid or `fail` → `86 [u8 0]`
  NotValidRoomInfo; `none` logs only. Seat presence mirrors registry membership;
  the remaining seat fields and the trailing u32 are unnamed in the binary (pushed
  as 0), and player names are game-logic layer (pushed empty).
- **state-sync + click-query absorb** (round I, §13.4): **C→S 73** and **C→S 80**
  `[u8 count, count×u8]` carry the client's per-room 3-bit local states
  (`sub_676E91` = value & 7; 80 uses the `sub_4E865F` 12-substitution and is
  lobby-only → gate `[11]`) — they fire before stage changes (entry, lobby/room
  leave →12, shop, exit-confirm); **C→S 66** `[str, u8 type(, u8 idx)]` is the
  click-query behind the room-detail seat row (type 0 = user, type 1 = session
  + index). All three are **absorb-only** (parse + validate + log; malformed
  shapes warn without dropping the connection). Round L evidenced the profile
  **answer path** (S→C 73 → `CUserPageDialog`/`CMyPageDialog`/NotRegisteredId,
  §13.3) and its follow-up: opening a UserPage auto-sends **C→S 292 `[str]`**
  (viewed user's id, `sub_598DF5` L366991) — now absorbed as `profileVisit292`
  (ungated, no response), so 66 itself stays absorb-only (no client wait). This round also corrected §13.4: the
  leave flow pairs 12 with **73**, not 389 (389's only sender is the S→C 381
  handler `sub_630792`).
- **slot-stage side-protocol** (round J, §13.12): the in-room client builds
  **C→S 85–104** through the CSlotStage family — stage factory `sub_63394B`
  maps 12=`CPrepareStage` (our join/create target), 16=`CChattingStage`
  (Exchange), 17=`CExchangeStage`, 18=`CPrepareStagePractice` (special-create),
  13=`CGameStage`. All 19 ids are absorbed (`slotStageNN`: parse + validate +
  log, no response — the client waits on optimistic local state only), each
  gated to its evidenced stages (e.g. 89/93 `[12,18]`, 97/99 `[16]`,
  100/101 `[17]`, 96 `[18]`, 104 `[11]`; 98/103 ungated because their senders
  span stages). Shapes: 85/86 carry a prepare-only trailing u32, 87/90 are
  nibble-packed bytes, 93 is the start-game request (grade-gated), 99 is a
  `[u8, u16, count×3×u32]` record push. Malformed input warns without dropping
  the connection; 100's mode-3 tail is parsed byte-exact (round U).
- **strategy-shaped room success** (round K, §13.9/§13.10): **framing fix** —
  the S→C 82/83/84/86 handlers all read a leading `u8 code` before the
  strategy body; the server previously omitted it on 82/83 success (84/86 had
  it), so only slot 0 worked — the shifted fields landed on zeros by
  coincidence — and slot ≥ 1 broke. Now every success reply carries the code
  byte. **Per-strategy layouts**: `protocol/create75.ts` detects all five C→S
  75 shapes by exact consumption (normal `u32==1` → mission → tournament →
  ladder → exchange main/else; ladder↔tournament are reply-identical), the
  room stores `strategy`, and the replies follow it — 82 Normal 5-field /
  L·M·T 3-field / Exchange `flag, u16, u32` (flag → stage 16/17), 83 by join
  request shape first (dialogExchange/inviteExchange echo their flag → stage
  16/17) then room strategy (L·T tail-only, no `C` byte), 84 stage mirrors
  the room (exchange → 16), 86 writes 12 seats for exchange rooms
  (sub_4F0EB2 loops 12) vs 8. No new knob — strategy comes from evidence.
- **quick-join mode enum + square auto-join** (round M, §13.11): C→S 77's mode
  byte = flag61-off defaults `8`/`2` (cmd2012/2015) or, with the autojoin-type
  picker enabled, the registry value `dword_8D1ACC+340` ∈ **0..7** (All, Default,
  NpcBattle, AIBattle, Rehab, Hedgehog, FlagHunt, TimeBomb — labels from
  `CSelectAutoJoinTypeDlg::sub_495E96`; written by item-activate L136646). The
  only 77 builder is the quick-join family, so **any mode** now quick-joins when
  `ROOM_QUICKJOIN≠none` (previously only 8/2 — flag61 modes fell into the legacy
  leave). Square's counterpart **C→S 391 `[u8 mode]`** (`sub_5E9A2E`, same
  registry byte, once-flag) is absorbed as `squareAutoJoin391` (ungated,
  settled round M); its reply resolves round BY = **S→C 375/376 `[u8]`**
  behind `SQUARE_AUTOJOIN_REPLY` (default none).
- **census-gap triage + two more absorbs** (round N): diffing
  [`notes_c2s_census.txt`](../notes_c2s_census.txt) (183 C→S ids at round N — 230 after round Q's ids 2–63 backfill + round BY-cont's re-id sweep + round BZ-cont's 317 backfill + wave-3's 2/31/33) against the
  dispatcher found 146 unhandled ids at round N (0 against today's
  230-id census + 230 registered — the9 square-family absorbs of round BY
  + the round BY-cont census re-id fix + the round BZ-cont quest/profile/
  dialog/chat absorbs))
  — characterized in
  [`notes_census_gaps.txt`](../notes_census_gaps.txt). Two fire inside mapped
  flows and are now absorbed: **C→S 305 `[empty]`** (`sessionClick305` — the
  prelude `sub_4DE3F0` sends before every type-1 66 session click) and the
  opposite-direction **C→S 83** `[str,str]`/`[str,str,u8,u8]`
  (`prepareCmd83`, gate `[12,18]` — prepare-stage command 2995, channel flag
  selects the shape). The rest are social/shop/game-object packets whose
  triggers our server never pushes (or in-match `109` GO sync), documented
  in the notes with reasons.
- **login result id4 + C→S 9 absorb** (round O): the login recipe now continues
  past id51 with the real server's **S→C 4 login result** (`[u8 0][u16 1][u8 0]`
  + 5-zero tail — §7.4: status ladder, `authFlag≠0` skips the ForbiddenAuthen
  strings, `count` must match the client's protected session count which TW's
  `CLoginStage` leaves at 0). The client's success-path ack **C→S 9 `[u32]`**
  is absorbed (`loginState9`, ungated — the S→C 78 handler is its other
  sender). Caveats documented in §7.4: bitmask-bit5 clients silently skip the
  body (bit5 = CNewConfig key5 from the exe-dir `init.xml`, absent key → 0 —
  that distribution file ships outside `CA.exe`, so no capture settles it; the
  reference sends the no-prefix default), bit1 clients overrun the omitted
  tail byte to 0.
- **invite pair mapped + two absorbs** (round P): **C→S 21 invite request**
  (`inviteRequest21`, gate `[11,12,16,17,18]` — prepare/chat/exchange senders +
  the CNMPopupDlg InviteToRoom/InviteToChat menu; `[u16,u32,str]` with an
  optional trailing `u8 kind` parsed by remaining) and **C→S 71**
  (`userSelect71`, `[u8]` — the census's `[u32]` was wrong: `sub_720A40` is
  the u8 writer, proven by 66's type/idx bytes). The matching **S→C 24
  invite push** is fully mapped (§13.4): ReceiveInvite dialog → accept →
  joinable+sessionId gates (RoomDestroyed) → dialog-path 76 with the invite
  password, which `join76.ts` already parses. Round R wires the relay behind
  `ROOM_INVITE=relay` (21 → 24 to the minted-name target, §13.13).
- **keepalive absorb + census blind spot** (round Q): **C→S 13 heartbeat** is
  absorbed (`heartbeat13`, ungated) — the client's main loop fires it every
  5 s (`0x1388`, `sub_62F94D` from `CMainSystem::sub_6301DB` + WndProc
  `sub_632FED`) with `[u32 timeGetTime, u32, u32]` + an optional 4th u32 when
  client-config flag53 is set (its only read site); no pong is evidenced, so
  the server answers nothing. The round also closed the census blind spot:
  `notes_c2s_census.txt` skipped ids 2–63 — all 19 TCP ids there are now
  characterized in `notes_census_gaps.txt` (shapes for 6/22/43/45/4, login
  region for 5/10/32, UDP game-transport family 2/4/7/8/9/10/11 on
  `CSendPacketUDP`); only 13 fires in a mapped flow and is absorbed — the rest
  have no evidenced TW-flow trigger (round V then mapped the crash-upload
  pair 7/8, below).
- **crash-upload absorbs** (round V, §12.6): **C→S 7 crash-info** `[str]`
  (two builders: `sub_62D843` reads `CA_Crash_info.nfo` ≤0x6400,
  `sub_6589AD` reads `Crash_CA.dmp.log` ≤0x10000 — both delete the file)
  is absorbed as `crashInfo7` (length + 120-char escaped preview), and
  **C→S 8 dump transfer** as `crashDump8` — flag 0 header `[u8 0, u32]`
  (`sub_65941E`) / flag 1 chunk `[u8 1, u32 len, bytes]` (`sub_65879D`,
  ≤0x3E80, offset-driven by the client's reply to **S→C 9 [u32 offset]**,
  `CStage::sub_4E1393` L199997 — opposite-direction id reuse). Both are
  **ungated** (the crash sequences `sub_5CDF83`/`sub_5D2D3C` fire from any
  stage) with no evidenced reply; chunk bytes are consumed byte-exact but
  not logged. `registerAbsorb` grew a `name` parameter for these two
  (they are not slot-stage ids).
- **lobby roster + invite relay** (round R, §13.13): the `CUserMap` page
  fetch **C→S 64** is answered with **S→C 72** (`LOBBY_ROSTER=page`) —
  `UserSimpleInfo` entries byte-exact to `sub_4C4D20`'s read order with both
  client conditionals off in lobby context (config(30) absent-key → 0,
  stage-code 120/121 predicate false), names minted per connection
  (`Player{n}` — §7 has no credential packet), unnamed fields 0, id-bearing
  u32s uniform. With names on the wire, **`ROOM_INVITE=relay`** forwards
  C→S 21 → **S→C 24** to the named target with the inviter's room
  (slot/sessionId/password from `RoomRegistry.findByMember`); unknown/self/
  roomless paths warn without a push. Tests cover the strict entry walk, the
  two-client page, the full invite round-trip, and the failure paths.
  Round S adds **`PROFILE_73=auto`** (C→S 66 → full S→C 73 body: self
  `a7=1` MyPage / other `a7=0` UserPage / unknown `present=0` miss — strict
  byte-exact walk) and **`LOBBY_ROSTER=push`** (bare S→C 316 to the other
  stage-11 peers on entry/departure/disconnect, ⊃ `page`); tests cover all
  three answer shapes, the knob-off silence, and the arrival/departure/
  disconnect refresh sequence.
  Round T adds **`LOBBY_STATE=id78`** (lobby entry → S→C 78 field map
  `[u32 count, count×(u32 sessionId, str playerName)]`, client clears +
  refills its id→string store) with the reply absorbs `C→S 9`/`82`/`365`
  registered regardless of the knob; tests cover the byte-exact map walk
  (solo → 1 entry, second entrant → 2 entries in insertion order), the
  first-push 9 + always-82 acks, and the knob-off silence.
  Round W adds **`CHANNEL_TABLE=id79|id10`** (channel-table push, §13.15):
  the LE stream builder (`src/protocol/channelTable.ts`) is asserted field-by-
  field against `sub_65CCC7`'s read order, `id79` lands byte-exact between
  id51 and id4 with echo 0 (the pre-latch window — the client's stage+97
  gate rejects anything after id4), `id10` lands right after id4 with no
  echo, and the default knob stays silent.
  Round Y adds **`SQUARE_ENTRY=id100`** (square entry, §13.16): the
  directive `S→C 100 [u16 20]` is asserted byte-exact after id4 (and in
  order after `POST_LOGIN=id13`), the client's **C→S 368** reply absorbs
  as `squareArrival368` with a tracker proof (a `[12,18]`-gated id then
  reports `client stage 20` in its drop warn), the knob-off default stays
  silent while the absorb remains registered, and a malformed 368 warns
  without touching the tracker.
  Round Z completes the square flow (§13.17): on that 368 arrival the
  server pushes the **S→C 328** square player list — every row field is
  asserted against the `sub_5EF80B`/`CSlotAccessoryPacket::possible_ctor_or_dtor` (0x43801F) read order (idx, session
  u32, UserSimpleInfo, zero-filled masks/grid/accessory counts) — the
  client's **C→S 367** ack lands behind gate `[20]`, a second arrival
  lists both stage-20 occupants while the first stays silent under the
  default knobs (the join-broadcast ships separately behind
  `SQUARE_JOIN=push`, round BY), and the knob-off default
  absorbs 368 without any list.
  Round AA answers the **C→S 79 group-2 page** (`LOBBY_ROSTER=page|push`)
  with **S→C 69** — byte-identical body to 72 (header echo + stage-11 rows,
  cap 11) behind gate `clientStage === 11`; tests assert the multi-peer
  byte-exact body, the knob-off silence and the stage-11 gate. A real TW
  client never asks (§7.4 id4 count=0 → session list 0 → the enter-gate
  skips 79), and the old “S→C 3” attribution was a step-number misfile
  corrected in place (§13.13).
  Round BB closes two more §13.13 open items: **`ROSTER_GROUP3=push`**
  ships the S→C 240 group3 userid list (byte-exact `[u8 count≤3,
  count×UserSimpleInfo]`, entry includes the enterer, same stage-11
  set-change hooks as the 316 refresh, knob-off silence) and
  **`CONFIG_30=on`** ships the config(30) `str(+264)` form in every
  UserSimpleInfo (72/69/240/328 — both readers `sub_4C4D20`/`sub_4C42FB`
  gate it on `sub_6550AD(30)`; the str's content stays unevidenced, so it
  is sent empty). The round also resolves two carried doubts: **C→S 2994
  sends nothing** (prepare sibling `case 0xBBA` → vt+404 = inherited
  `CChatStage::sub_4C7378` → local flag/UI stores — zero packet
  construction anywhere in the chain, hence never registered by design)
  and the **square idx nullptr** doubt (the 328 row reader guards
  `sub_50D35D != nullptr` at L436087 — an absent slot skips the stale-row
  removal, so sequential server idx 0..n-1 is always safe).
- **room model** (`src/rooms.ts`): `RoomRegistry` mirrors the client's 560-slot vector —
  lowest-free-slot allocation, monotonic (never-reused) sessionIds, password storage,
  membership sets, `findQuickJoin` (empty + password-less, lowest slot); `vacate` on
  `ROOM_LEAVE=id156`, on **C→S 78 lobby arrival**, and on disconnect deletes a room
  when its last member leaves. Codec + lifecycle covered by `test/rooms.test.ts` and
  the two-connection password/broadcast tests.
- **room create + id0 timeout** (same file): `ROOM_CREATE=success` parses the Normal-layout
  C→S 75 (`str, str, u8, u8 count, count×u8, u8, u32`, §13.10), registers the room and
  answers S→C 82 `[u16 slot, u32 sessionId, u8×3]` (registry-backed; seeds verified);
  `fail` → `82 [u8 2]`; `none` stays raw-logged.
  `ID0_TIMEOUT_MS=60` test proves a peer that never sends id0 is disconnected; a second
  test hangs up before the timeout and proves the socket-close callback cancels the timer
  (no phantom "no id0 within" warn) and marks the connection closed.
- **stage-scoped dispatch** (same file): `Connection.clientStage` follows the evidence
  (entry → 11, room success push → 12, 77+156 → 11, C→S 12 → 10); every C→S handler
  declares its evidenced stage scope — 75/76 `[11]`, 77 `[11,12]`, 388 `[11]`, 389 `[1]`
  (out-of-stage → warn + drop); entry sequence and C→S 12 stay ungated (multi-stage
  senders, documented in §10). Tests cover the 1 → 11 → 12 → 11 → 10 lifecycle, the
  pre-entry gate, and in-room drops of 388/389.
- **room-list push** (same file): `ROOM_LIST=single|multi` seeds open rooms on the first
  entry's C→S 11 (seed size 1/3 — §13.7 semantics from the join builder L205152) and
  pushes S→C 85 for **every** known room on each entry (slot order; password rooms carry
  +18 flag 1; +33 members / +39 capacity feed the client's joinable check
  `sub_4E3AC9`, L202445). Creates broadcast their new slot to lobby peers when the
  knob is on. Membership moves broadcast **88** (mask `0x004` = `+33 members` —
  join after the joiner is stage 12, 77-leave after the leaver is back at 11,
  disconnect-vacate via the server's `onVacated` hook) and a deleted room broadcasts
  **89** (`u16 slot, u32 sid` guard) to every list browser.
  Tests assert the exact bodies, the silent default, re-entry listing, the two-client
  broadcast, the 88/89 triggers (incl. knob-off silence), and the full loop
  **entry → 85 → join 76 → 83 → stage 12 → leave 77+156 → 11 → leave 12 → 10**.
- **slot-push builders** (`src/protocol/roomPushes.ts`): byte-exact writers for S→C
  **85/87/88/89** including 88's mask + code-order emission (b6 before b5, sub_4E4C7C)
  and 89's sessionId-guard layout — codec-tested in `test/frame.test.ts`. 85/88/89 are
  wired to evidenced triggers (list fill/create, member change, room deletion);
  **87 has no distinct evidenced trigger** — 85 covers every full update.

## Not yet implemented (see PROTOCOL.md §12/§13)

- **Roster follow-ups (round R)**: the invite relay itself ships behind
  `LOBBY_ROSTER=page` + `ROOM_INVITE=relay` (§13.13), but three gaps remain —
  (a) group2 ships (S→C 69 behind `LOBBY_ROSTER=page`, round AA — with
  the correction that the old "S→C 3" attribution was a step-number
  misfile) and group3 ships (S→C 240 behind `ROSTER_GROUP3=push`, round BB
  — trigger = the evidenced stage-11 set-change analog; the *real* server's
  push event is still capture-needed); S→C 256 now has its
  fetch pairing (round BZ-cont: C→S 314's once-flag obj+2572 is cleared
  only by the256 fill) — but it stays unpushed: the loop bound is the
  client's own session-list size, unknowable server-side; TW payload no-op
  while that list is 0; (b) the *real* server's
  roster-refresh trigger is still unevidenced — the reference server ships
  its own behind `LOBBY_ROSTER=push` (bare S→C 316 on stage-11 set
  changes, round S); (c) the config(30) tail now has a knob
  (`CONFIG_30=on` ships the empty str, round BB) — what still needs a
  real-client capture is the TW default (which form is correct) and the
  str's content. Round Q's registrar dead-ends
  (`sub_4DC534` no callers, `sub_4DC567` = known S→C 237 state fill) are
  recorded in `notes_census_gaps.txt`.
- **Census blind spot ids 2–63** (round Q): `notes_c2s_census.txt` started at
  id 64 — the 19 TCP ids below 64 are characterized in `notes_census_gaps.txt`
  (6 = session-list upload reply to S→C 7; 22 = `[u8,str]` instance-manager
  family, 9 senders; 43 = CQuestWnd quest action pairing S→C 78; 45 =
  find-password dialog; 4 = login-dialog dual-string submit; 3/5/7/8/10/20/29/
  32/34/35/36/37/44 decoded or region-tagged). Only **13** (heartbeat) and the
  crash-upload pair **7/8** (round V) fire in evidenced flows and are
  absorbed; the rest have no TW-flow trigger.
- **Census blind spot: re-id senders** (round BY-cont): the ctor sweep
  credited an id only at `possible_ctor_or_dtor_3(v, id)`, but packets are
  also re-id'd through `sub_5FDBDA`/`sub_5FDBE8` (both = set-id via
  `sub_721200`) after a default ctor or an earlier send — **20 re-id-only
  ids** (16/39/47/107/108/110/111/112/120/121/135/143/273/295/296/298/312/
  369/370/372) and **9 backfill sites** (68/154/156/345/347) were missing;
  census now = **226 ids / 414 sites**; round BZ-cont then absorbed the 16
  reachable ids of that set (43/44 quest, 65/68/293/295/296 MyPage, 29/32/
  34/35/36/45 login dialogs, 16/39/47 chat/permission — §13.18) → **227
  registered / 0 unhandled — the full census is absorbed** (round
  BZ-cont batches A-F: in-match/CStage, social/guild, square-cache, F
  stragglers, profile/menu 107-159, and the login A-group incl.
  dead-106 registered for completeness; 264/299/304 were already
  logOnly as lobbyFlag*);
  families + sites itemized in
  `notes_census_gaps.txt`.
  UDP-side ids 2/4/7/8/9/10/11 on `CSendPacketUDP` are the separate game
  transport — out of scope.
- **Room feature gaps**: the **87** full-update variant (no distinct evidenced
  trigger — 85 covers full updates), the remaining **88** mask bits (name /
  password / locked — no evidenced server trigger in the mapped flows; only member
  count `0x004` fires; round BX re-check: the client's game-wire room-op set is
  exactly {75,76,77,78,67,21,71} — no rename/password-edit C→S exists, and
  `CNMCRChangeRoomInfoFunc` opcode 45060 is chat-module wire, not the game
  server's),
  the **S→C 100** stage push now ships behind `SQUARE_ENTRY` (round Y, §13.16 —
  S→C 78 ships behind `LOBBY_STATE=id78`, round T, and S→C 79/10 behind
  `CHANNEL_TABLE`, round W); the square *player list* ships behind the
  same knob (round Z, §13.17). Round BY maps and absorbs the **366/373–380/382
  C→S family** (all stage `[20]`, exact builder shapes; 380/382 are the client's
  answers to S→C 350/354, 366 = square-ready, 373 = object-sync counts) and
  resolves the **391 reply** = S→C 375/376 `[u8]` behind `SQUARE_AUTOJOIN_REPLY`
  (which failure box the real server picks is capture-blocked) and the
  **join-broadcast** = S→C 330/331 behind `SQUARE_JOIN=push` (round BY,
  §13.17 — stable square slot idxs; the square runs on its own server per
  the S→C 373 connect directive, so the real event's timing remains
  capture-blocked and the push ships the evidenced analog). What stays
  unmapped is square objects/positions and their S→C 350/354 push triggers, the
  stage-code 120/121 branches of the 368 senders,
  and per-room member kick/owner rules — round BZ-cont
  resolves these to their evidence limit (PROTOCOL.md §13.20): the
  leader bit is wire state (bit0x02 of the3-byte session flags in
  S→C 115/371/328 fills), member ban = C→S 91 `[u32, u8]` (already
  absorbed) and rename = C→S 94 `[str]` (dual with chat), both
  leader-gated client-side; only the server's assignment/handling
  policies remain capture-blocked. Membership stays a plain set
  server-side (no owner field exists in our model). Round M closed the quick-join mode gap: the flag61 picker enum (0..7) is
  mapped and any mode now quick-joins (§13.11); the mode-as-game-type *filter*
  still needs a real-server capture (no room-side type field exists on the wire).
- **Three-table receive pipeline** (§10 item 5 / §12.2): the client's general →
  game table → stage VT+184 chain is the client's S→C path, mapped in
  `notes_dispatch_tables.txt`; the server mirrors it on the C→S side with
  stage-scoped handlers (above) instead of replicating the table structure.
- The full `PUserInfoResult` (id73) body beyond `present=0` — layout **and field
  semantics** are in §13.3 (round L: `a7` page selector, `a35` gender, `a102`
  visible-flag, `a122` stats panel, …); what remains open is the *entry-push*
  (73↔297) pairing itself, which is still inferred from name + timing.
- Account credentials on the wire: **none exist** — §7/§7.4 close the login
  exchange (id0 carries only opaque config u32s; no packet carries a
  username/password), so `verifyAccount()` in `db.ts` stays an unwired scaffold
  and login attempts record `ok=true` only. Revisit only if a real-server
  capture surfaces a credential-bearing packet.
- **Click/profile pairing**: C→S 66 is answered behind **`PROFILE_73=auto`**
  (round S — the full S→C 73 body, §13.3); what stays capture-needed is the
  *timing* (no client-side wait evidences when the real server responds) and
  whether the auto **C→S 292** needs a reply (absorbed either way).
- **Slot-stage responses**: C→S 85–104 are absorbed (§13.12), but no client
  wait evidences what the reference server answers (start-game 93, slot
  setters 85–92, …) — a real-server capture would settle it. (C→S 100's
  mode-3 tail is parsed byte-exact since round U.)
