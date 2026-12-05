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
npm test                    # bun test — 92 tests (crypto vectors + full TCP handshake + POST_LOGIN + POST_LOBBY + ROOM_JOIN (3× 76 shapes) + ROOM_CREATE + id0 timeout + stage scopes + ROOM_LIST + ROOM_LEAVE + slot-push builders + disconnect cleanup)
npm run typecheck           # tsc --noEmit (TypeScript 7.1.1-rc)
```

## Run

```bash
npm start                   # bun src/index.ts  → listens on 0.0.0.0:3838
```

Configuration (environment variables, see `src/config.ts`):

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
| `POST_LOBBY` | `none` | lobby-entry answer (PROTOCOL.md §13.2): `none` = only log the entry sequence; `id73` = answer the client's unconditional C→S 297 with S→C 73 `PUserInfoResult [u32 present=0]` |
| `ROOM_JOIN` | `none` | answer the client's C→S 76 join-room (PROTOCOL.md §13.9): `none` = log only; `success` = S→C 83 `[u8 0, u16 0, u8 0, u8 0]` (client → stage 12); `fail` = 83 `[u8 2]` CantJoinRoom. The parser (`src/protocol/join76.ts`) matches all three §13.8 shapes — dialog, exchange-dialog (`u8 1` + str), exchange-invite (`u8 0`, no str) — and warns+drop on anything else |
| `ROOM_CREATE` | `none` | answer the client's C→S 75 create-room, Normal layout (PROTOCOL.md §13.10): `none` = raw log only; `success` = S→C 82 `[u16 0, u32 1, u8 0, u8 0, u8 0]` (client → stage 12); `fail` = 82 `[u8 2]` NoEmptySlot |
| `ROOM_LIST` | `none` | room-list push (PROTOCOL.md §13.7): `none` = nothing; `single` = after each lobby entry (C→S 11) push one S→C 85 filling slot 0 `[u16 0, u32 1, str ROOM_NAME, 10×0]` (password flag 0 → join needs no dialog); `multi` = three S→C 85 pushes — slots 0..2, sessionIds 1..3, names `` `${ROOM_NAME} ${i}` `` |
| `ROOM_NAME` | `Room` | room-name base for `ROOM_LIST` pushes: `single` uses it verbatim, `multi` appends ` 0`/` 1`/` 2` |
| `ROOM_LEAVE` | `none` | answer the client's C→S 77 leave-room (PROTOCOL.md §13.8): `none` = log only (tracker stays in-room); `id156` = S→C 156 `[empty]` → client returns to lobby (CGameStage → `sub_518501` → stage 11) and the tracker sets stage 11 |
| `ID0_TIMEOUT_MS` | `10000` | ms the server waits for the first C→S id0 after the greeting (PROTOCOL.md §10 item 2); `0` disables the timeout |
| `ADVERTISED_HOST` | `127.0.0.1` | IPv4 address put into the server list |
| `DB_PATH` | `data/bnb.sqlite` | SQLite file (accounts scaffold + login attempts) |
| `LOG_LEVEL` | `info` | `debug`/`info`/`warn`/`error` |

## What is verified

`test/` proves byte-exactness against the decompile:

- **crypto vectors** (`vectors.test.ts`): XOR cipher (sub_720F10/720FB0), CRC8/CRC32
  (sub_6F2360..6F2590), chunk masks (sub_6F2900/6F2AB0), S-box inverses (CA.exe 0x4CE480).
- **frames** (`frame.test.ts`): greeting frame bytes, d2/d3 stamp+CRC encode/decode,
  masked payload primitives.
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
  consumption, and answers S→C 83 `[u8 0, u16 0, u8 0, u8 0]` (§13.9 success layout,
  seeds verified); an unrecognized shape is warned about and dropped with the
  connection kept; `fail` → `83 [u8 2]`; `none` stays silent; C→S 77
  (`u8 count, count×u8, u8 mode`) parses and logs.
- **room create + id0 timeout** (same file): `ROOM_CREATE=success` parses the Normal-layout
  C→S 75 (`str, str, u8, u8 count, count×u8, u8, u32`, §13.10) and answers S→C 82
  `[u16 0, u32 1, u8×3]` (seeds verified); `fail` → `82 [u8 2]`; `none` stays raw-logged.
  `ID0_TIMEOUT_MS=60` test proves a peer that never sends id0 is disconnected; a second
  test hangs up before the timeout and proves the socket-close callback cancels the timer
  (no phantom "no id0 within" warn) and marks the connection closed.
- **stage-scoped dispatch** (same file): `Connection.clientStage` follows the evidence
  (entry → 11, room success push → 12, 77+156 → 11, C→S 12 → 10); every C→S handler
  declares its evidenced stage scope — 75/76 `[11]`, 77 `[11,12]`, 388 `[11]`, 389 `[1]`
  (out-of-stage → warn + drop); entry sequence and C→S 12 stay ungated (multi-stage
  senders, documented in §10). Tests cover the 1 → 11 → 12 → 11 → 10 lifecycle, the
  pre-entry gate, and in-room drops of 388/389.
- **room-list push** (same file): `ROOM_LIST=single|multi` answers the entry's C→S 11 with
  one or three S→C 85 (slots 0..2, sessionIds 1..3, password flag 0 — §13.7 semantics from
  the join builder L205152). Tests assert the exact bodies, the silent default, and the full
  loop **entry → 85 → join 76 → 83 → stage 12 → leave 77+156 → 11 → leave 12 → 10**.
- **slot-push builders** (`src/protocol/roomPushes.ts`): byte-exact writers for S→C
  **85/87/88/89** including 88's mask + code-order emission (b6 before b5, sub_4E4C7C)
  and 89's sessionId-guard layout — codec-tested in `test/frame.test.ts`. Only 85 is
  wired to a trigger (entry); 87/88/89 await an evidenced single-client use.

## Not yet implemented (see PROTOCOL.md §12/§13)

- **Room feature**: join (`ROOM_JOIN`), create (`ROOM_CREATE`, Normal layout), list pushes
  (`ROOM_LIST=single|multi`) and the leave-room response (`ROOM_LEAVE=id156`) are wired;
  still missing are quick-join, live slot-table updates (87/88/89 triggers — builders are
  ready), passwords/result-code logic, and non-Normal strategy layouts (§13.10).
- **Three-table receive pipeline** (§10 item 5 / §12.2): the client's general →
  game table → stage VT+184 chain is the client's S→C path, mapped in
  `notes_dispatch_tables.txt`; the server mirrors it on the C→S side with
  stage-scoped handlers (above) instead of replicating the table structure.
- The full `PUserInfoResult` (id73) body beyond `present=0` — layout is in §13.3; field
  semantics remain unnamed in the binary.
- Account credential packet (the accounts table + `verifyAccount` are ready to be wired).
