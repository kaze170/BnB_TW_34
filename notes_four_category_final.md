# Four-category inventory — final verification (round BZ-cont, batch E+F)

Standing ask: 「仔細再三交叉確認來盤點總共有哪些缺失和有疑慮的部分和硬編碼和未實作的部分
並竭盡所能將它們全部仔細做完」. This report is the triple-cross-verified state AFTER
batches E+F closed the C→S census (suites then **227/0/5924**; wave 2 adds the id4/id107 resolutions +
`PREPARE_CLEAR` → 230/0/5979; wave 3 adds the sweep-v3 ids 2/31/33 →
231/0/5998; round 四類再盤點 #2 adds the stage-seam [13]/[17]/logOnly coverage
tests → **234 pass / 0 fail / 6055 expects**, 32 knobs, tsc 0); round UDP盤點
adds the udp codec/listener suite + `UDP_LISTEN` → **250 pass / 0 fail / 6097
expects**, 33 knobs, tsc 0).
Wipe #4 (fresh clone) destroyed the unpushed `9009068`/`bfff358` commits;
the working tree was recovered via `git fetch` + `git reset --mixed
FETCH_HEAD` and re-committed — origin now carries the full state. Every item below was re-checked against the working
tree in this round; line numbers are from the current `CA.exe.c` / source files.

## Verification method (this round)

1. **Census ↔ registered bijection**: `notes_c2s_census.txt` (230 ids — wave 3 +2/31/33) vs every
   registration form in `server/src/dispatch.ts` — `registerAbsorb(dispatcher, …)`,
   `register(…)`, `logOnly(…)`, multi-line tolerant. Result:
   `census − registered = ∅`, `registered − census = ∅`.
2. **Builder sweep** (all `possible_ctor_or_dtor_2/3` + `sub_5FDBE8/5FDBDA` call sites,
   multiline-safe regex): built∖census = {1, 186} — documented exclusions
   (wave 3 re-opened this: the ctor_2/ctor_3 3-arg `(v, id, 2u)` degree
   form was never swept — the `u` suffix defeats `\d+\)` — and surfaced
   ids 2/31/33, now absorbed; the CSensorTrigger id2 site remains a false
   positive but id2's real builder at L541788 is genuine)
   (below). An earlier sweep's {200, 232} entries were regex artifacts of a `[^,]+`
   pattern that spans newlines; the corrected sweep does not reproduce them.
3. **Knob equality**: `config.test.ts` "full 33-knob object" (33 keys, +PREPARE_CLEAR wave 2, +UDP_LISTEN
   round UDP盤點) == README env table == hard-fail enum validation sites; `notes_hardcodes.txt` 4-class
   inventory re-verified.
4. **Suite**: 234/0/6055, tsc 0 (waves 2–3 + round #2 added 7 tests).

---

## 一、缺失 (Missing)

| # | Item | Evidence | Status |
|---|------|----------|--------|
| M1 | **C→S census absorption** | 230 census ids vs 230 registered (wave 3 +2/31/33) | **CLOSED** — batch E absorbed 49 profile/menu ids (107–159, ungated; unions 120/147/157, count-shapes 114/132/133/134/139/140, lenient 107/157, VT re-id region via the +32/36/40/48/96–100 writer map); batch F absorbed 7 (0 keepalive `[u32×N]` N∈4..7 ungated, 3/4/5 login `[1]`, 6 `[11]`, 10 lenient, dead-106 for completeness). 264/299/304 were already registered as `logOnly lobbyFlag*` — the earlier "3 unhandled" was a counting artifact of a regex that missed `logOnly(`. |
| M2 | **C→S ids outside the census** | builder sweep (method 2) | **NONE** — {1, 2} = `CSensorTrigger`/`moneypunct` object ctors (not packet builders), 186 = `CPacket<PTimebombServer, …, 186>` template-class vtable init (an **S→C** type — `CGameServerPacket` naming); 200/232 = regex artifacts. All documented in PROTOCOL batch-F note. |
| M3 | **S→C push coverage** | PROTOCOL §11/§13 rows | **By design** — every characterized push ships behind a default-`none` knob (POST_LOGIN, POST_LOBBY, ROOM_JOIN/CREATE/LIST/LEAVE/QUICKJOIN/DETAIL/INVITE, LOBBY_ROSTER, ROSTER_GROUP3, CONFIG_30, PROFILE_73, LOBBY_STATE, CHANNEL_TABLE, SQUARE_ENTRY, SQUARE_AUTOJOIN_REPLY, SQUARE_JOIN, SEND_ID67, SERVER_LIST) with asserted-silent tests as the guard. The push *triggers* that remain capture-blocked are itemized in §13 rows (240's server-side event, 87/88/90 replies, S→C 7 channel directive, S→C 12 status fill, square objects/positions + 350/354 triggers, stage-code 120/121 368 branches). |
| M4 | **Capture-needed micro-ids row** | PROTOCOL L458 | **CLOSED** — 2994 local-only (zero-send chain), 105/106/392/394 resolved, 65/70/74/81 registered; "no profile/social/shop single-sites remain open". |

## 二、疑慮 (Doubts / uncertainties)

| # | Item | Evidence | Status |
|---|------|----------|--------|
| D1 | **id4 dual-shape** | variant A `[u8 2, str, str]` (L159101) vs variant B `[str×5, u8]` (L160251), no wire discriminator | **CLOSED (wave 2)** — both variants now parse: the absorb does a speculative A-parse (kind==2 + exact consumption), restores the reader cursor (`PayloadReader.seek`), then tries B (5 strings + u8, exact); neither matching → malformed. No capture needed. |
| D2 | **id107 raw tail** | L242189 VT region ambiguity | **CLOSED (wave 2)** — the full block re-read: per-packet `[u16, u8, u32, u8, u8, u8, u8 flag]` + conditional tail `[u8, u8, u8, u16]` gated by `flag & 0x20` (the `*(v6+32)≠0` branch writes exactly those four after the flag byte; the +40=u32 write is real). Absorb is now strict; truncated tails → malformed. |
| D3 | **id201/202 dual-shape** | S→C 49/50 pair (round W) | documented limitation, settled. |
| D4 | **bit5 / init.xml** | `sub_6550AD(5)` key from exe-directory `init.xml` (external to CA.exe); gates a 2-byte prefix on id4/id5/lobby-enter and an extra u16 in C→S 5 | **Still external** — confirming needs the TW `init.xml` or a capture; default (key absent) = no prefix matches our server. |
| D5 | **73 ↔ 297 entry pairing** | 297 = bare fire-and-forget (L212240, no wait primitive); 76/73 semantics evidenced by the profile dialog chain | inferred, not capture-proven (round BX re-check). |
| D6 | **87/88/90 reply rules** | latch fields mapped (2550/…); which S→C code the real server returns | capture-blocked (round BY). |
| D7 | **SQUARE_AUTOJOIN_REPLY id-selection** | 375 (`NoEmptySlot`) vs 376 (`CantFindEmptyRoom`) both zero `this+3053` | capture-blocked → knob `none|375|376`. |
| D8 | **quick-join mode filter** | C→S 77 carries the registry byte; no room-side type field in the mapped wire model | a real filter needs a capture; the server quick-joins on every mode when enabled. |
| D9 | **id13 destination (lobby vs square)** | `sub_621489/621497` config predicates, client-side | not observable by a server (documented §12) — knob `POST_LOGIN=none|id13|id381`. |
| D10 | **id106 dead builder** | L166569 ctor→send, zero callers (round BX) | registered `[empty]` for census completeness; the handler never fires (characterized, not a defect). |

## 三、硬編碼 (Hardcoded) — `notes_hardcodes.txt`, re-verified this round

1. **Protocol constants (no knob possible)**: TCP send degree = 2 (every ctor; degree-3
   serializer is S→C-only, UDP passes 0); connect consts 102/192/231, seeds 40/40,
   step 3; normal-frame stamping +102/+192; slot stride 560/1049; greeting row derive
   `B = ((row+231)&0xFF)^142`; AES `K=0x63CAACE3`, `K0 = seed^0x53351D9C`; CRC32
   `0x04C11DB7`; stage-dispatcher VT `0x8089D4+184`; greeting frame = 14 B
   (boot-smoke verified).
2. **33 knobs (operator-tunable)**: config.test's 33-key object == README table ==
   hard-fail validation (e.g. `ROOM_JOIN must be none|success|fail` → exit 1); all
   defaults asserted; `ID0_TIMEOUT_MS` default 10000 read in `connection.ts`.
   (33rd = `UDP_LISTEN`, round UDP盤點.)
3. **Behavioral analogs (asserted-silent baselines)**: postLogin/postLobby/roomJoin/
   roomCreate `none` → "logged but nothing is pushed" tests — these pin the no-push
   behavior; changing an absorb to always-push breaks them by design.
4. **Test/client-sim constants**: clientSim seeds 40→43, greeting row vectors,
   the coverage list (README L17).

No new hardcodes were introduced by batches E+F (absorbs are parse+log only).

## 四、未實作 (Not implemented)

| # | Item | Why | Status |
|---|------|-----|--------|
| U1 | **All S→C pushes** (the 20 knob-gated families in M3, incl. the new `PREPARE_CLEAR=none|280` → S→C 280 pending-clear after prepareCmd83, wave 2) | reference-server policy is a capture question; default `none` = absorb-only baseline | **by design** — knobs + silent tests shipped; flipping any knob is an operator decision, not a code gap. |
| U2 | **Post-login game logic** (rooms/combat; PROTOCOL §12) | explicit standing scope decision | out of scope. |
| U3 | **UDP transport** (`CSendPacketUDP`) | once "separate game transport, never in scope" — re-scoped by the user for the UDP 盤點 round | **CLOSED (round UDP盤點)** — receive side fully implemented behind `UDP_LISTEN=none|auto` (default `none`): datagram crc8 + frame parse + the 11 evidenced ids absorbed/logged (0/1/2/3/4/5/7/8/9/10/11 — the old ctor-only sweep had missed 0/1/3/5); wire format + evidence in PROTOCOL.md §3.4. No replies (S→C UDP capture-open → never invented); client-side semantics stay stage-13 content (U2). Residual unknowns: frame bytes0..1 (stamp, vtable-blocked), the 4-vs-3-byte header path choice (both parsed), id4's vt+140 tail (raw), config bit25 (client-side, U6). |
| U4 | **id4 variant B parse** (D1) | no wire discriminator without a capture | **CLOSED (wave 2, same fix as D1)** — both variants parse (speculative A + `seek` + B, exact consumption); no residual. (This row predated wave 2 and wrongly said "variant A parses" only — corrected round 四類再盤點 #3.) |
| U5 | **S→C 7 channel directive, S→C 12 status fill, square objects/positions + 350/354 triggers, stage-code 120/121 368 branches** | capture-verified field values required (PROTOCOL L1124/L1132/L1259) | capture-blocked — characterized, unpushed, documented. |
| U6 | **TW `init.xml` contents** (D4) | ships outside CA.exe | external evidence needed. |

---

## 五、UDP 專項盤點 (round UDP盤點 — user re-scoped U3)

Four categories over the **whole** UDP surface (71 `CSendPacketUDP` sites + the MTUDP receive stack), all refs `CA.exe.c`. Wire format + full evidence: **PROTOCOL.md §3.4**.

### 未知 (unknown)

- **Frame bytes 0..1** — the degree-0 serializer (`sub_721230` case 0) never writes them; the writer is the `CPacketSocket` vtable callback whose data is not in the dump (same class of gap as the §13.22 vt+344). Treated as stamp/unused (d2 analogy), unparsed; the length invariant (`total = len + 4`) is what the parser enforces.
- **Which `CPacketSocket` path the UDP manager takes** — `sub_7252F0` (4-byte header, size = payload+4 per `sub_720A00`) vs `sub_7253C0` (3-byte, `sub_721E00`) — vtable-blocked. Server tries 4-byte then 3-byte; a mismatch logs hex (visible, not silent).
- **id4's tail** — `[u8 key][u16 objId]` is evidenced; the tail is the per-class `vt+140` state writer (variable). Absorbed as raw after the prefix.
- **Any S→C UDP reply format** — never captured. The client's hello retry gives up after 3 attempts (1 s apart, config bit25 gate), so silence is evidenced-compatible → **no replies implemented** (capture-open → never invent).
- **Whether the TW client enables config bit25** — client-side config (ships outside CA.exe, ties into U6/init.xml). The listener handles either case.

### 疑慮 (doubts, adjudicated this round)

- **The old inventory said ids "2/4/7/8/9/10/11"** — a ctor-form-only sweep: ids **0/1/3** go through `sub_5FDC79(v, id)` (the degree-0 setter, L449634) and **5** is a raw `sub_6F2620(v6, 5)` hello. Corrected: **11 ids** (§3.4 table). The TCP 230-row census was never wrong — UDP was always a separate namespace.
- **Hello = `[BE16 5]`** — only 2 bytes are sent (the length expression in `sub_5CADEE` evaluates to 2); it cannot be a length-prefixed body. Parsed as a bare-id record.
- **Datagram crc** — sender computes over `[flen||frame]` and appends; receiver re-checks over the whole buffer. Verified == 0 (append trick) — matches `sub_6F2590`'s `!= 0 → break` exactly.
- **The client only accepts datagrams from `(serverIP, tcpPort+1)`** (L408755/L412396) — our listener binds exactly that port, so replies (if ever evidenced) would source-match by construction.

### 硬編碼 (hardcoded, evidenced)

- **Server UDP port = TCP port + 1** — four independent derivations (L406547, L247396, L408757, L412398). Not configurable on the client → the server must match.
- **CRC-8 poly 0x07, init 0, no xorout** — table built by `sub_6F24F0` (L669982), same poly our `crypto/crc.ts` already ports.
- **Datagram framing** `[u8 flen = frameLen+1][frame][crc8]`, payload ≤ 0xFE; multi-frame per datagram allowed.
- **Degree0 frame** `[b0 b1][BE16 len][BE16 id + fields]`, no xor/crc at frame level; id is part of the payload (ctor `sub_720A60`).
- **Client source port** `rand()%799 + 9200` (9200–9998, `sub_71DE70` L707812); destination = `(dword_8D2760+24, *(u16*)(dword_8D2760+28)+1)`.
- **Hello cadence** — immediate on the `a2==1` event, then ≤3 retries at 1 s from the stage tick, gated by `sub_6550AD(25)`; state toggle at 5 s (`0x1388`).
- **id4 cadence** ≥ 50 ms (`0x32`) while `a1+136 == 0`.

### 缺失未實作 (was missing — implemented this round)

- **A UDP listener in the reference server** → `server/src/net/udpServer.ts` (node:dgram), knob `UDP_LISTEN=none|auto` (default `none` = the pre-UDP baseline; 4-way knob edit: config.ts + config.test.ts + README row + KNOB_KEYS 32→33).
- **Datagram/record parsing + crc** → `server/src/protocol/udp.ts` (encode/parse, 4→3-byte header fallback, hello special-case).
- **Absorb + log for the 11 ids** with per-id shape validators + descriptions (strict size/structure checks; unknown ids log hex at debug; bad crc/malformed at warn).
- **Tests** → `server/test/udp.test.ts` (15: codec round-trips, crc corruption, multi-frame, hello, both header variants, every id shape, knob gating, live listener round-trip).
- **Docs** → PROTOCOL §3.4, README `UDP_LISTEN` row, this section.

**Verification**: suite **250/0/6097** (was 234/0/6055 → +16 tests), tsc 0, config knob guard 33/33 1:1 with the README table.

---

## What "竭盡所能做完" means against this state

- **Everything derivable from the binary is done**: the C→S census is fully absorbed
  (230/230, both directions of the set comparison empty), every registered shape was
  re-walked against its builder site (the wire-fidelity audit corrected 29/32/45/93/
  287/384; batch E/F shapes all derived this round), and the sweep for ids outside the
  census returns only documented non-packet/S→C sites.
- **Everything else is evidence-blocked or scope-blocked**: the residual D/U items
  need either a real-client capture, the TW `init.xml`, or a scope reversal (game
  logic / UDP) — none of which can be manufactured from the dump. Each is recorded
  with its exact site, mechanism, and (where applicable) the knob that lets an
  operator choose without guessing.
- **Process traps closed this round** (for future audits): `logOnly(id, …)` is a
  third registration form (regex must include it — 264/299/304 were false "unhandled");
  multi-line `registerAbsorb(\n dispatcher,\n id` defeats single-line regexes; a
  builder sweep must not use `[^,]+` for the first argument (it spans newlines and
  fabricates ids like 200/232); absorb-thrown errors must be `PayloadError` (plain
  `Error` bypasses the malformed log path).

Reproduce: `cd server && ./node_modules/.bin/tsc --noEmit && ./node_modules/.bin/bun test`
→ 234 pass / 0 fail / 6055 expects. Bijection check: census ids == registered ids
(`registerAbsorb` + `register` + `logOnly`) == 230; send-coverage (ids appearing in
`sendPacket(id)`) == 230/230.

Round 四類再盤點 #2 — two audit angles closed
==============================================
- **Test-coverage angle (B)**: registered(230) − `sendPacket(id)` in the suite
  left 13 ids never sent: [101, 264, 288, 299, 304, 307, 308, 309, 310, 311,
  315, 317, 318] (101=[17]; 288/307-311/315/317/318=[13]; 264/299/304=logOnly).
  The [13] block was unreachable because the server never reaches stage 13.
- **S→C chain angle (A)**: `CPrepareStage::sub_5053AF` (L228897) fully decoded
  (PROTOCOL §13.21): 94–111/112–121/126/168/187/231/261/280/365–368 — and the
  two enter-game paths **115 (`sub_5015A8`) / 368 (`sub_501DF4`)** both end in
  the ONLY `sub_62F96A(…, 13)` call sites (L226279/L226618): all 8 slots ready
  → stage 13. Shipping that push is capture-blocked (the 3B-flags ready
  combination driving vt+408 + trigger timing), so the gap was closed honestly
  via a documented `harness.peers` stage seam + targeted tests → **send-coverage
  230/230**, suite **234/0/6055**.

Round 四類再盤點 #3 — chat-chain decode + citation/doc-consistency audit
=========================================================================
- **Angle A2 (S→C chains)**: `CChatStage::sub_4D27EA` (L186877) fully decoded →
  **PROTOCOL §13.22**: 32 incoming S→C ids across three branches (195–249:
  226–234/249; >249: 264/266/323/324/325/361; ≤194: 17/20/22/23/25/26/27/30/47/
  55/56/74/76/80/122/194) with per-handler reader orders — **none was documented
  before** (only S→C 22 had a receive-side note). Two response pairings surfaced
  (361 → C→S 70 kind0; 324 → C→S 325) — both land on already-absorbed ids; every
  push *trigger* is capture-blocked → no code change, correctly documented.
  Remaining unmapped routers enumerated (game/exchange/shop/login/credit stages +
  the `sub_4D9538` base) as the next angle.
- **疑慮 fixes**: (a) the id70 row's citation was imprecise — L185127 lives in
  `sub_4D036A` (reached via stage VT+280 from `sub_4D025E`), and the chain arm at
  L187058 routes **id 361**, not 70 — row corrected; (b) U4 contradicted D1 (said
  "variant A parses" only) — U4 marked CLOSED (wave 2 implemented both); (c) the
  report's stale 227-ids/227-test numbers in the method + reproduce lines →
  230/234.
- **Citation audit**: the report's 15 line refs (L93/375/414/458/577/730-732/878/
  880/1120/1124/1132/1198/1259) re-read against the current PROTOCOL — all still
  point at the claimed content; no drift.
- **Verification**: suite 234/0/6055 (unchanged — no code edits), tsc 0,
  census 230 == 230 registered (both diffs ∅), send-coverage 230/230, 32 knobs,
  HEAD pushed.

## Round 四類再盤點 #4 — remaining routers, the receive funnel, response pairs

**New angle**: the §13.22 closing note's enumerated unmapped routers
(game/exchange/shop/login/credit stages + the `sub_4D9538` base) — decoded
branch structure, per-arm id catalogs, and every C→S response a handler
provokes. Full write-up in `PROTOCOL.md` §13.23; router tables appended to
`notes_dispatch_tables.txt`.

### 未知 (unknown)
- **`sub_4D91B3` has no body anywhere in `CA.exe.c`** (calls at L192709 base
  id20, L404203 exchange id20; no `(004D91B3)` record) — the decompiler
  emitted calls to an undumped function. Beyond "ids 7/20 route here", its
  behavior stays unknown (capture-blocked class — never invent).
- The five LABEL_152 fan-out targets (`sub_66CD65`/`sub_59A573`/`sub_59407A`/
  `sub_47816F`/`sub_646DB8`) are gated object stores — internals not expanded
  (no pairing or census impact).

### 疑慮 (doubts)
- None new. The earlier "remaining routers" gap is CLOSED at structure level:
  every stage router + base + chat + generic is now catalogued (§13.23), and
  the funnel ends in a gated 5-way global fan-out — **no id is silently
  dropped** (generic `default:` also fans out).

### 硬編碼 (hardcoded)
- No new constants. Spot-check re-verified: AES 0x63CAACE3/0x53351D9C and
  masks 0xA569/0x96CA5395 present in `server/src/crypto/{xor,masks}.ts`;
  greeting row derive `(B^142)−231` in `protocol/greeting.ts`; builder sweep
  exclusions {1,186} unchanged.

### 缺失未實作 (was missing — nothing to implement)
- All 8 response pairs found this round (185→146, 199→272, 200→306+277,
  263→280, 309→348, 311→357, 317→358, 320→359, 352→76, 357/358/359→385/386/
  387) point at **already-absorbed** C→S ids (every build site is in the
  census) — documentation gains only; zero server code changes.

### Verification (this round)
- Builder sweep (7 forms: ctor `_1/_2/_3` 2- and 3-arg, `sub_5FDC79`,
  `sub_5FDBE8`, `sub_5FDBDA`): built 232, built∖census = {1,186} (the
  documented exclusions), census∖built = ∅.
- Census ↔ registered bijection: 230 == 230, both diffs ∅.
- Send-coverage: 230/230 ∅.
- Docs-only round: suite/tsc/knobs unchanged from the UDP round
  (250/0/6097, tsc 0, knobs **33**).
