# Four-category inventory — final verification (round BZ-cont, batch E+F)

Standing ask: 「仔細再三交叉確認來盤點總共有哪些缺失和有疑慮的部分和硬編碼和未實作的部分
並竭盡所能將它們全部仔細做完」. This report is the triple-cross-verified state AFTER
batches E+F closed the C→S census (suites then **227/0/5924**; wave 2 adds the id4/id107 resolutions +
`PREPARE_CLEAR` → 230/0/5979; wave 3 adds the sweep-v3 ids 2/31/33 →
231/0/5998; round 四類再盤點 #2 adds the stage-seam [13]/[17]/logOnly coverage
tests → **234 pass / 0 fail / 6055 expects**, 32 knobs, tsc 0).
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
3. **Knob equality**: `config.test.ts` "full 32-knob object" (32 keys, +PREPARE_CLEAR wave 2) == README env
   table == hard-fail enum validation sites; `notes_hardcodes.txt` 4-class inventory
   re-verified.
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
2. **32 knobs (operator-tunable)**: config.test's 32-key object == README table ==
   hard-fail validation (e.g. `ROOM_JOIN must be none|success|fail` → exit 1); all
   defaults asserted; `ID0_TIMEOUT_MS` default 10000 read in `connection.ts`.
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
| U3 | **UDP transport** (`CSendPacketUDP` ids 2/4/7/8/9/10/11) | separate game transport, never in scope | out of scope. |
| U4 | **id4 variant B parse** (D1) | no wire discriminator without a capture | **CLOSED (wave 2, same fix as D1)** — both variants parse (speculative A + `seek` + B, exact consumption); no residual. (This row predated wave 2 and wrongly said "variant A parses" only — corrected round 四類再盤點 #3.) |
| U5 | **S→C 7 channel directive, S→C 12 status fill, square objects/positions + 350/354 triggers, stage-code 120/121 368 branches** | capture-verified field values required (PROTOCOL L1124/L1132/L1259) | capture-blocked — characterized, unpushed, documented. |
| U6 | **TW `init.xml` contents** (D4) | ships outside CA.exe | external evidence needed. |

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
