# BnB TW (`CA.exe`) Network Protocol — Reverse-Engineering Findings

Source of truth: Hex-Rays decompile `CA.exe.c` (binary `CA.exe`, MSVC, image base `0x400000`).
Companion artifacts in this repo:

| File | Contents |
|---|---|
| `notes_dispatch_tables.txt` | Authoritative S→C id→handler tables for all 7 dispatchers (incl. manual entries, broadcast listeners) |
| `notes_cs_sequences.txt` | 208 C→S ids with compact writer sequences (parse with `notes_send_sites.txt`) |
| `notes_handler_reads.txt` | 129 S→C handler read-call sequences (section `HANDLER READ SEQUENCES`; the dispatcher tables at the top of that file are superseded by `notes_dispatch_tables.txt`) |
| `notes_send_sites.txt` | 385 raw C→S send sites |

Everything below is verified against exact decompile line numbers unless marked *inferred*.

---

## 1. Binary facts

- PE sections (ImageBase `0x400000`; RVA == file offset for `.rdata`/`.data`):
  - `.text` VA `0x401000` (RVA `0x1000`), `.rdata` RVA/raw `0x3f4000` (size `0xc7000`), `.data` RVA/raw `0x4bb000` (raw size `0x17000`, virtual size `0xbc4c0` → RVA/file `0x4d2000` onward is zero-init BSS).
- **S-box tables** (accessors `sub_725560`/`sub_725580`, L714199/L714205):
  - encode base VA `0x8CE480` → file `0x4CE480`
  - decode base VA `0x8CF480` → file `0x4CF480` ( = encode base + 0x1000 = encode row 16 )
  - **The tables support only keys 0…15**: file `0x4CE480…0x4D0480` (8192 bytes) = 32 rows × 256. Rows 0–15 = encode permutations; rows 16–31 = decode = *inverse permutations* of rows 0–15 (verified: `dec[r][enc[r][x]] == x` for all r<16, x<255). File `0x4D0480+` is RTTI data (`?AVCPacketHeaderConverter…`), not table — key ≥16 reads garbage. No runtime initialization (read-only references).
  - Row 0 encode starts `00 01 29 23 be 84 e1 6c d6 ae 52 90 49 f1 bb e9 …`; row 0 decode starts `00 01 55 27 9f 90 1d 92 …`.
- **CRC tables are built at runtime** (no raw dump possible): see §4.3.
- Client packet limits: recv/parse buffer `0x1FFFE` max frame length (error 5 in `sub_7250D0` → error frame, error 13 = recv overflow → disconnect); send buffer grows ×2, max 2 doublings (`sub_7252F0`).

---

## 2. Connection lifecycle

```
client                                          server
  |  TCP connect (host/port from client config / server list)  |
  |----------------------------------------------------------->|
  |  greeting (connect frame, degree 0)      <-- server sends immediately, <10 s
  |<-----------------------------------------------------------|
  |  id0  (d2, N×u32, N∈{4,5,6})            <-- first C→S frame
  |----------------------------------------------------------->|
  |  192 (d3), 2 (d3)  [+67 (d3) iff client flag37]  [1 (d3)] 51 (d3)
  |<-----------------------------------------------------------|
  |  ... normal traffic (S→C d3, C→S d2), dispatch per stage ...
```

- Client socket creation `sub_661453` (L541411): ctor, `vtable+36 → sub_724EB0(102,192,231)` (byte40=102 recv-const, byte44=192 send-const, byte48=231 xor-const), `vtable+40 → sub_724ED0(40,40,3,3)` (byte52=40 recvSeed, byte56=40 sendSeed, byte60/64=3 step), degree=0, key=0, keyset(byte120)=0, then `connect()`.
- Greeting wait `sub_660F73(10000,100)` → **10 s timeout**, 100 ms poll; login packet waits `sub_660FCB(10000,100)` → 10 s per expected packet.
- After greeting: `WSAAsyncSelect(...,33)`, then login caller `sub_626F1D`.
- Client send rate-limit `sub_661042` = 200 ms between sends (client-side only).

---

## 3. TCP frame formats

Notation: `P` = payload length, `T` = total frame length on the wire. Byte 1 of every normal frame is **never read by the client** (write 0).

### 3.1 Connect-phase frames (greeting) — degree 0

```
[0]      stamp byte B           (free choice, see §4.1)
[1..2]   BE16 P                 (plain — NOT masked)
[3 .. T-1] payload, T = P + 3
```

Only `payload[0]` (the connect-type byte) is S-boxed (§4.5); the rest is plain. No CRC. Length parse: `sub_7219D0`/`sub_722560` case 0 → `BE16@1 + 3`.

### 3.2 Normal frames

**Client → server (C→S) = degree 2**, `T = P + 5` (`sub_721230` case 2u, L710607):

```
[0]      stamp byte = (key8 + 231) ^ (192 + sendSeed)     (client-side formula)
[1]      unused / garbage (client never writes it)
[2..3]   BE16 P  ^ 0xA569
[4 .. T-2]   XOR-cipher(payload, seed)          P bytes   (§4.2)
[T-1]    CRC8(payload, init = seed & 0xFF)                 (§4.3)
```

**Server → client (S→C) = degree 3**, `T = P + 7` (case 3u, L710613):

```
[0]      stamp byte = (key8 + 231) ^ (102 + sendSeed)      (what the client verifies)
[1]      unused (write 0)
[2..5]   BE32 P  ^ 0x96CA5395
[6 .. T-2]  XOR-cipher(payload, seed)           P bytes
[T-1]    CRC8(payload, init = seed & 0xFF)
```

The cipher/CRC `seed` is the *sender's current seed for that direction* (§4.1). CRC8 covers the **plaintext** payload (computed before/aside encryption, `sub_721230`: CRC from `*(this+3)` payload buffer).

### 3.3 Degree usage — resolved

- **Send degree is hardcoded 2** for every TCP send ctor: `CSendPacket::possible_ctor_or_dtor_1(v, id, 2u)` (e.g. L408246), `CSendPacketBase::possible_ctor_or_dtor_2(this, id, 2u)` (L449576), `sub_721200(this, id, 2u)` (L449595/449601; UDP passes 0 at L449636). No degree-3 send-ctor call exists in the dump — the generic degree-taking ctor is invoked once (L408246, degree 2), the `possible_ctor_or_dtor_2/_3` wrappers hardcode `2u`, and `CSendPacketConnect` never sets the degree field (connect frames size as degree 0); the degree-3 *serializer case* lives only as `case 3u` inside `sub_721230` (L710613) for S→C-shaped frames — *the client never sends degree-3 frames on TCP*.
- **Recv degree** is the socket's `byte32`, set to 3 by the greeting (`vtable+28 → sub_724E70(3)` inside `sub_66163D`: short form L541562, extended form L541542). All normal S→C parsing (length at offset 2 as BE32) uses it.
- Therefore: d1 (BE16 length + CRC32) frames are **unused on TCP**; d0/d1 send ctors exist but the client never sends them. Server must parse **d2** in and emit **d3** out; the greeting is **d0**.
- (Earlier open question “ctor degree vs socket degree” resolved: packet `+7` (degree) controls *field masking* on both serialize and decode; socket `+8` is stamped into each recv packet by `sub_720EF0`/`sub_720CA0` and controls *frame length parse*.)

---

### 3.4 UDP datagrams (MTUDP — round UDP盤點)

A **separate transport** from TCP (`CSendPacketUDP : CSendPacketBase`, class ~L449605): the in-game state channel, never part of the 230-row C→S TCP census. All line refs below are `CA.exe.c`.

**Datagram** — send `sub_71E510` (L708196), receive loops L498657 (`sub_632893`) and L558894/L558908 (`MTUDPPeer`):

```
[0]      flen = frameLen + 1
[1..]    frame (frameLen bytes)
[last]   crc8([flen || frame]) — receiver checks crc8(whole datagram incl.
         this byte) == 0 (append trick; poly 0x07 init 0 — sub_6F2590(0,·),
         table sub_6F24F0 L669982)
```

Multiple frames may share one datagram (both recv loops advance `off += flen+1`); the client's sender emits one frame per `sendto`. Payload ≤ 0xFE per frame (`sub_71F940` rejects > 0xFF after the flen step).

**Frame (degree-0 packet)** — serializer `sub_721230` case `0u` (L710580) via `CPacketSocket::sub_7252F0` (L714052); size = payload + 4 (`sub_720A00` case 0, L709994):

```
[0..1]  stamp/unused (serializer never writes them — vtable data not dumped,
        byte0 treated as the d2-analogy stamp, unparsed)
[2..3]  BE16 len — frame total = len + 4
[4..]   payload = [BE16 id][fields]  — id written by the ctor itself:
        CSendPacketBase::possible_ctor_or_dtor_2 (L710530) ends in
        sub_720A60(this, id) (u16 writer)
```

No xor, no frame-level crc (the datagram crc covers it). Fallback: the 3-byte-header variant `sub_721E00` case `0u` (L711180, `CPacketSocket::sub_7253C0` L714098 — `[0] stamp, [1..2] BE16 len, [3..] payload`, total = len + 3); which of the two `CPacketSocket` send paths `vt+52`/`sub_5FDD05` (the UDP manager `dword_8D8EA8`) takes is vtable-blocked (data not in the dump) → the server tries 4-byte first, then 3-byte, else logs hex.

**Hello** — `sub_5CADEE` (L406537): a **raw `[BE16 5]`** 2-byte record (no packet-layer header), sent via `sub_71E510` directly to `(serverIP, tcpPort + 1)`.

**Endpoint derivation (hardcoded)**: the server's UDP port = the TCP connection's port **+ 1** — `*(dword_8D2760 + 28) + 1` at **four** sites: L406547 (`sub_5CADEE`), L247396, L408757, L412398; the address = `*(dword_8D2760 + 24)` (the connected server IP). The client **accepts datagrams only from that source** (L408755/L412396 compare `*a3 == addr → return port+1`). Its own source port = `rand() % 799 + 9200` (9200–9998, bind loop `sub_71DE70` L707812).

**Trigger**: on event `a2==1` (`sub_5CAF16` L406575) the manager registers `(serverIP, tcpPort+1)` (`sub_675F79`) and sends the hello immediately; the stage tick `CStage::sub_4DB353` (L194683) retries every 1 s up to 3 times when **config bit25** is set (`sub_6550AD(25)`) and the state machine is in state 2 — after 3 tries it stops, so **silence from the server is safe** (no reply format was ever captured → none is sent).

**Receive path**: `recvfrom` → `sub_71F110` (L708778, chunk loop + crc) → `sub_71F7D0` → `sub_71F940` (reassembly `[u32BE len][record]` buffer, `sub_6F2630` write / `sub_6F2730` read) → record queue per `(srcIP, srcPort)` peer (`sub_71EF60` creates on first sight) → pump `sub_627187` (L488172) pulls via `sub_71E440` and feeds `sub_722830` (the standard inbound parser).

**C→S id inventory** (11 ids — the earlier ctor-only sweep missed 0/1/3/5 because they are written via `sub_5FDC79(v, id)` (L449634, degree-0 serializer setter) or a raw `sub_6F2620`):

| id | builder | shape (fields after the BE16 id) |
|----|---------|-----------------------------------|
| 0 | `sub_511ED3` L242117 | `[u8 key][raw4 packed][u8 seq]` (6B) |
| 1 | `sub_511ED3` L242093 | `[u8 key][u8 slot][u8 flag][u8][u16][u16][u8×3]` (10B) |
| 2 | `sub_512114` L242147 | `[u8 key][u8 slot|flags][u8][u16][u16]` (7B) |
| 3 | `sub_511ED3` L242082 | `[u8 key][raw4 packed][raw16][u8][u8][u8 seq]` (24B) |
| 4 | `sub_5FB97B` L447366 / `sub_5FC085` L447942 | `[u8 key][u16 objId]` + per-class vt+140 tail (variable); fired every ≥50 ms while `a1+136==0` |
| 5 | `sub_5CADEE` L406546 | bare `[BE16 5]` hello (0 fields) |
| 7 | `sub_51AFAE` L250675 | `[u8 n][n×[u8,u8]][u8 cols][u8 rows][rows×u16 row-mask]` |
| 8 | `sub_51B146` L250772 | `[u8][u16][u8][u8]` (5B) |
| 9 | L246801 | `[u8 n][n×[u8 i][u16 v]]` (items 126..249 via `sub_723FC0`/`sub_724010`) |
| 10 | L250803 | greedy list: `[u8 1][u8][u8]` / `[u8 0]` … to end |
| 11 | `sub_51B323` L250863 | `[u8 n][n×[u8 slot][u8 val]]` (8 slots, vals ≤7) |

`key = *(dword_8D18A4 + 10476)` (a per-connection byte, XORed with the leader flag for ids 3/0). id0/1/2/3 are `CGameMsgCache` state sync (10-bit x/y grid packed into the raw4: `slot&0xF | state<<24 | 16*((x&0x3FF)|((y&0x3FF)<<10))`); the semantics beyond the shapes are stage-13 content — absorb+log only.

**Server implementation** (`server/src/protocol/udp.ts`, `server/src/net/udpServer.ts`, knob `UDP_LISTEN=none|auto`): `auto` binds `tcpPort + 1`, verifies crc, splits frames, parses records (4-byte → 3-byte → hex error) and absorb+logs the 11 evidenced ids. **No replies ship** — S→C UDP was never captured (capture-open → never invent wire behaviour).

## 4. Crypto

### 4.1 Frame stamps & seeds

Client socket byte map (from `sub_724EB0`/`sub_724ED0`, dword→byte = +10/11/12/13 ⇒ +40/44/48/52):

| offset | value | role |
|---|---|---|
| byte36 (`keyset` dword low) | key8 = key & 0xFF | XOR of stamp |
| byte40 | 102 | recv-stamp constant |
| byte44 | 192 | send-stamp constant |
| byte48 | 231 | xor-const |
| byte52 | recvSeed (init 40) | cipher/CRC seed on recv, recv-stamp |
| byte56 | sendSeed (init 40) | cipher/CRC seed on send, send-stamp |
| byte60/64 | 3 / 3 | seed step |
| byte120 | 0→1 after greeting | keyset flag |

Client formulas (verified: `sub_724F30` L713856, `sub_724FA0` L713882):

- client SEND stamp (`sub_724FA0`, byte64≠0): `b0 = (key8 + 231) ^ (192 + sendSeed)`
- client RECV expect (`sub_724F30`):
  - byte120 ≠ 0 (normal frames): `b0 == (key8 + 231) ^ (102 + recvSeed)` else `key8 = (u8)((b0 ^ (102 + recvSeed)) - 231)` (re-derive, XOR-decrypts frame with new key — desync)
  - byte120 == 0 (greeting): **no verify** — `b0` is only used to derive `key8` (§6).
- Seeds: **+3 after every frame**, recv and send independently (`sub_7250D0` L714006 normal recv / `sub_7251E0` L714046 connect recv, `sub_7253C0` L714138 send). Greeting consumes one **recv** increment (40→43).

**Server (mirror) rules** — verified against the client's behavior:

| direction | verify (server checks C→S) | stamp (server writes S→C) |
|---|---|---|
| formula | `(key8 + 231) ^ (192 + recvSeed)` | `(key8 + 231) ^ (102 + sendSeed)` |
| seed start | 40 (id0) | 40, greeting send consumes → **43** for first normal frame |
| sequence | 40, 43, 46, 49, … | 43, 46, 49, … |

i.e. the server's recv-const is **192** (client's send-const) and stamp-const is **102** (client's recv-const) — the constants are crossed, not copied.

Concrete seed schedule (key8 = greeting key low byte):

- C→S frame m (0-based): seed `40+3m`, stamp `(key8+231)^(192+40+3m)` — id0 → `(key8+231)^232`.
- S→C frame m: seed `43+3m`, stamp `(key8+231)^(102+43+3m)` — 192→m=0 → `(key8+231)^145`, 2→m=1, [67→m=2], 1→m=3, 51→m=4 (shift by one when 67 absent).

### 4.2 XOR payload cipher (`sub_720F10` write / `sub_720FB0` read)

All dwords little-endian in memory, arithmetic mod 2²⁵⁶, `STEP = 0x63CAACE3` (=1674226915), `K0 = seed ^ 0x53351D9C`.

```
encrypt(plain, seed):
  n = len >> 2 ; tail = len & 3
  k = K0
  if n > 0:
    out[0] = k ^ in[0]
    for i = 1 .. n-1:
      k = (k - STEP) mod 2^32
      out[i] = k ^ in[i] ^ in[i-1]
    tailBase = in[n-1]                # plaintext last full dword
  else:
    tailBase = K0
  for j = 0 .. tail-1:
    out[n*4+j] = in[n*4+j] ^ ((tailBase >>> 8j) & 0xFF)

decrypt: mirror — out[0] = k ^ in[0]; out[i] = k ^ out[i-1] ^ in[i];
         tailBase = out[n-1] (decrypted), else K0.
```

(Verified round-trip for lengths 0…257 and seeds 40/43/46/1000.)

### 4.3 CRC32 / CRC8

Client builds tables at runtime (`sub_6F2360` L669856 → table `dword_967CB0`, `sub_6F2400` L669911 computes; `sub_6F24F0` L669982 → `byte_967BB0`, `sub_6F2590` L670035 computes; lazy-init flags `byte_9680B0`/`byte_9680B1`). Both builders were emulated and **match the standard tables exactly**:

- **CRC32** (d1 only — unused on TCP): MSB-first, poly `0x04C11DB7`, init = seed (u32), no final xor:
  `crc = table[byte ^ (crc >>> 24)] ^ (crc << 8)`.
- **CRC8** (d2/d3 trailer): MSB-first, poly `0x07`, init = `seed & 0xFF`, no final xor:
  `crc = table[crc ^ byte]` over the **plaintext** payload.
  (Builder uses 9-bit `0x107` doublings — equivalent to the standard `0x07` table; verified 256/256.)

### 4.4 Field masks (degree 1–3 readers/writers)

| type | write (deg1–3) | read (deg1–3) | plain (deg0) |
|---|---|---|---|
| u8 | `b ^ 0x5A` (`sub_6F2830`) | `b ^ 0x5A` (`sub_6F29C0`) | as-is |
| u16 | BE `^ 0xA569` (`sub_6F2840`) | `sub_6F29D0` | BE (`sub_6F2620`/`sub_6F2720`) |
| u32 | BE `^ 0x96CA5395` (`sub_6F2860`) | `sub_6F29F0` | BE (`sub_6F2630`/`sub_6F2730`) |
| u64 | low dword `^ 0x71B18589` (`sub_6F2890`) | `sub_6F2A20` | — |

**Chunk mask** (all string/buffer/stream *data*), write `sub_6F2900` / read `sub_6F2AB0`: greedy from the front — 4-byte LE dwords read, `^0x96CA5395`, written big-endian; then remaining 2 bytes as BE u16 `^0xA569`; then final 1 byte `^0x5A`. (Inverses `sub_6F2830/840/860` and reads `sub_6F29C0/9D0/9F0` are the per-type masks above.)

**Packet ID on the wire (both directions)** = first payload field = `BE16(id) ^ 0xA569` (client writer `sub_720A60`→`sub_721480`; reader `sub_722920`). Dispatch peeks the ID then resets the cursor; handlers read fields starting at payload offset **2**.

### 4.5 S-box (connect-type byte only)

`payload[0]` of connect frames: `wire = ENC[256*row + value]`, `value = DEC[256*row + wire]`, `row ∈ 0…15` (see §1 — **key >15 is out of table bounds**).

Used by: greeting encode (server) and greeting decode (client). Normal d0 frames would use the socket key as row but are unused. See §6 for how the row is chosen.

---

## 5. Packet payload layout & IO primitives

Payload = `[u16 masked ID][fields…]`. Field primitives (degree 1–3 unless noted):

| primitive | wire layout | decompile |
|---|---|---|
| u8 / u16 / u32 | masked per §4.4 | `sub_7213F0`/`721480`/`721510`, readers `sub_7228C0`/`722920`/`722990` |
| **string** (`str`) | `BE16 len ^ 0xA569` + chunk-masked bytes | write `sub_720AD0`→`sub_722DC0`, read `sub_723410` (cursor `sub_723740`) — the common S→C handler chain is the parallel `sub_723680`/`sub_7236A0`→`sub_7231A0` (§13.7), also `this+7`; **both** recv chains verified real (round BD) |
| **buffer** (`buf`) | chunk-masked bytes, **no length** (caller writes length first) | write `sub_720B20`→`sub_721620` (raw src+size) or `sub_720B50` (stream src — send-side only: `CSendPacketBase`,3 send-vtable slots, direct callers = UDP id9/id11 builders L246804/L250866), read `sub_722A50`→`sub_721B80` (recv twin of `sub_720B20` — `this+7` cursor, explicit `Size`, bounds+degree switch; the length itself comes from the caller's scalar reader). *Round BC correction: the earlier "read `sub_720B50`" attribution was a direction misfile — `sub_720B50` never appears on a receive path (r19 doubt adjudicated)* |
| **stream** | `BE32 len ^ 0x96CA5395` + chunk-masked bytes, `cursor += len+4` | write `sub_7216B0`, read `sub_722A70`→`sub_721BE0`→`sub_721B00`/`721B80` |
| **keyed string** (`strX`) | `BE16 len ^ 0xA569` + XOR-cipher bytes (§4.2, seed = key arg) | write `sub_720AF0`→`sub_722EE0`, read `sub_723570` (XOR-decode via `sub_720FB0`, key arg; id31 keys: 287454020 / 1144201745) |
| plain u16/u32 (deg0) | BE, unmasked | `sub_6F2620`/`sub_6F2630`, readers `sub_6F2720`/`sub_6F2730` |

Round BD direction note: send-side wrappers live on `CSendPacketBase` (cursor `this+6`, degree `this+7`, data/capacity `this+2`); receive-side wrappers use `CReceivedPacketBase` (cursor `this+7`, degree `this+8`, data `this+3`) — the cursor field alone identifies direction, which is how the r19 buffer-row misfile was caught.

Compact C→S sequences per id: `notes_cs_sequences.txt` (`SEND` = caller flushes). S→C handler field orders: `HANDLER READ SEQUENCES` in `notes_handler_reads.txt`.

---

## 6. Greeting (S→C connect frame) — exact format

Built verbatim by client `sub_66163D` (L541502–541566), parse side of `sub_661AC8`:

```
payload (P bytes, plain except payload[0]):
  off 0 : u8  connectType — must DECODE to 0 (S-boxed on wire, §4.5)
  off 1 : u16 A       — unused on success
  off 3 : u16 B_ch    — channel; 0xFFFF / 0xFFFE = error return
  off 5 : u32 key     — v7; all later stamps use key8 = v7 & 0xFF
  off 9 : u16 len + string bytes   (stored via sub_6636FE; empty allowed)
  [after string: NOTHING — client tries to read u8, bounds→0 → short branch]
```

After parsing (success): `vtable+28(3)` → socket degree 3, `vtable+32(v7)` → key/keyset=1, then WSAAsyncSelect.

**Stamp byte / row choice** — client (byte120=0 branch, `sub_724F30`):

```
row = key8_derived = (u8)((B ^ (102 + 40)) - 231) = (B ^ 142) - 231   (mod 256)
payload[0] must satisfy: DEC[256*row + wire] == 0  →  wire = ENC[256*row + 0]
```

Because the table only has keys 0…15, **choose `row ∈ 0…15` and set `B = ((row + 231) & 0xFF) ^ 142`** (e.g. row 0 → B = 105 → wire byte `ENC[0] = 0x00`). The stamp is *not verified* here — any consistent (B, row) pair works; `B` is free.

Channel semantics (`sub_630F17`, L497452): success iff `B_ch == sub_62EE5B()` **or** caller passed `a2==0`. `sub_630F17`'s `a2` = `sub_627F43`'s `lpCaption` (via `sub_631EA2`, L498096). The **startup path** (`sub_62956C` L490365: `sub_627F43(v81, (LPCSTR)1)`) passes `a2=1` ⇒ **channel must equal `sub_62EE5B()`** (L495398): config-bitmask lookup on `*(u32*)dword_921760` — bit1→197, bit16→1, bit4→48, **bit8→34**, **bit64→31**, bit2→4, else 0. The reconnect path (`sub_632C13` L498895) passes `a2=0` ⇒ accepts any channel except the `0xFFFF`/`0xFFFE` error codes. **Recommended default: 34 (TW, config bit8); make it configurable (31 possible if bit64).** Never send `0xFFFF`/`0xFFFE`.

Extended greeting branch (u8 after string == 1) is optional and flag-gated (`sub_655057(4)` → 3×u8, `sub_6550AD(4)` → u16); the **short form (no trailing byte) works under all client configs** and is recommended. Note: short form leaves the patcher-path out-param uninitialized — only read on channel *mismatch*, which we avoid by sending the correct channel.

### Server greeting recipe

```
row = 0 (or any 0..15) ; B = ((row + 231) & 0xFF) ^ 142      # 105 for row 0
key  = any u32 (e.g. 0) ; key8 = key & 0xFF
channel = config (34 default)
name = "" or short server-name string
payload = [ ENC[256*row + 0] ]                                # connectType 0, S-boxed
        + BE16(0)                                             # A
        + BE16(channel)                                       # B_ch
        + BE32(key)
        + BE16(len(name)) + name bytes
frame = [ B ] + BE16(len(payload)) + payload                  # plain length, no CRC
send immediately on accept; after sending, server sendSeed := 43 (40 + 3)
```

---

## 7. Login exchange — exact recipes

All normal frames: §3.2 (server stamps S→C with `+102`, verifies C→S with `+192`, seeds per §4.1).

### 7.1 C→S id0 — built and sent inside `sub_626F1D` itself (L488104–488115)

```c
CSendPacket::possible_ctor_or_dtor_2(v5, 0);              // L488104 → base ctor (id=0, degree 2), writes masked u16 id (sub_720A60 inside)
sub_720A80(v5, *(dword_8D2A28 + 8));                      // u32 #1
sub_720A80(v5, *(dword_8D1928 + 88));                     // u32 #2
if (sub_6550AD(37) != 0)                                  // L488108  ← flag37 (same flag gates packet 67 at L488127)
    sub_720A80(v5, *(dword_8D89F4 + 88));                 // u32 (conditional)
sub_720A80(v5, *(dword_8D5E64 + 108));                    // u32 #3/#4
sub_720A80(v5, sub_64E8AB(dword_921774));                 // u32 #4/#5
if (sub_655101(4) != 0)                                   // L488113  ← sub_655101 = JMP thunk of sub_655057 (bitmask bit4)
    sub_720A80(v5, *(dword_8D5E64 + 112));                // u32 (conditional)
sub_5FDCA3(v5);                                           // L488115 send → sub_6612CC
```

All `sub_720A80` writes are masked u32s (BE `^0x96CA5395`, degree 2). So payload = `[BE16(0)^0xA569][N × u32]`, `P = 2 + 4N`, **`N = (P-2)/4 ∈ {4,5,6}`** (4 unconditional + up to 2 conditional):

- **N=4** ⇒ flag37 clear **and** bit4 clear → packet 67 must **NOT** be sent
- **N=6** ⇒ flag37 set **and** bit4 set → packet 67 **MUST** be sent
- **N=5** ⇒ exactly one flag set — **ambiguous from id0 alone** → `sendId67` must be a server config knob (see §11)
- N=7 impossible (only two conditional u32s; max = 4 + 2)

(Observation, client-internal, no server impact: between packets 2 and 1 the client calls `vtable+28(*(dword_8D2760+40), 3)` when that member is non-null, L488144–488148.)

id0 arrives with recvSeed=40, stamp `(key8+231)^232`, cipher/CRC seed 40. The u32 values are opaque (config/state echo) — record them, never needed for the response.

### 7.2 S→C responses

Minimal **no-op** form for each (verified safe):

| order | id | payload | notes |
|---|---|---|---|
| 1 | 192 | `[u8 flag=0]` | `sub_4BBE30` L166865: flag≠0 → stream → `sub_4BBD2A` → write `fxdynimginfo.ssd`; **flag=0 → immediate return, keeps local cache; return value ignored by `sub_626F1D`** |
| 2 | 2 | `[u8 flag=0]` | `sub_65814A`: flag≠0 → stream → write `filterstr.ssd`; flag=0 no-op; return ignored |
| 3 | 67 *(only if flag37)* | `[u8 flag=0]` | `sub_657DDC`: flag≠0 → stream → write `multisvr.ssd`; flag=0 no-op; return ignored. **Sending 67 when the client didn't set flag37 (or omitting it when set) fails the login** — client compares next packet id against 1 |
| 4 | 1 | `[u8 flag=0]` | `sub_660D5A` L540969: bit68 off → `[u8]==0 → return 0`; bit68 on → `[u8=0]` (skip stream), then tries second `[u8]` (bounds→0 → skip), returns 0. Return 0 short-circuits the gated extra read in `sub_626F1D` L488151–488152 ⇒ **one zero byte works under both config states** |
| 5 | 51 | `[u8 flag=0]` | `sub_64F1EA`: flag=0 → copy local cache, no-op; return ignored |

Each payload = `BE16(id)^0xA569` + `u8(0)` → P = 3. Seeds/stamps for the sequence (key8 from greeting, no 67): 192→seed43, 2→46, 1→49, 51→52; with 67: 49/52/55 (…see §4.1 table). All d3.

`sub_626F1D` returns 2 on full success (0/1 = fail), waits per packet with `sub_660FCB(10000,100)`.

### 7.3 `.ssd` container format (needed when flag≠0, e.g. real server list)

File written by client `sub_723DD0` from the received stream; read by `sub_724870`:

```
"ssi1"                       4 bytes
u32 LE  adler32(payload)     Adler-32 with INIT (s1=0, s2=0) — NOT the standard init 1!
payload:
  u8   0x18                  (magic 24, checked by sub_724640)
  u32 LE dataLen             (= rawLen+1 if raw, zlen+5 if zlib)
  u8   flag                  0 = raw, 1 = zlib
  flag==1: u32 LE rawLen + zlib(rawLen) bytes
  flag==0: raw bytes (rawLen = dataLen - 1)
```

**The packet stream (id1/id192/id51 content) = the RAW `.ssd` content** (e.g. the multisvr list below — NOT the `0x18` payload). The full file container is assembled **client-side** by `sub_723DD0`: it calls `sub_7239D0`, which builds the `0x18` payload from the raw buffer (zlib-compressing when `compressed+4 < rawLen`, else flag=0 raw copy), then writes `"ssi1"` + adler32 + payload. So the server only ever produces the raw content inside the stream.

**multisvr.ssd payload content** (parser `sub_6606F1`, plain LE readers `sub_724A30/50/70/C30` on the *decompressed* bytes):

```
u8  count1
count1 × { str str u32 }        str = u32 LE len + bytes (sub_724C30)
u16 count2 (LE)
count2 × { u32 ip (4 bytes, network order), u16 port (LE), u8 flag }
u8  trailing byte               (stored to global v17[11])
```

Reference file in repo: `multisvr.ssd` = 16 entries (`00 | 10 00 | ip port flag …`): IPs `210.208.92.71–78`, ports `3838` (`fe 0e`) and `3848` (`08 0f`), all flags 0. `filterstr.ssd`/`fxdynimginfo.ssd` decompressed contents are the filter/notice-image tables (see file dump).

`multisvrn.ssd` (config bit68, parser `sub_660873`): `u8 count` × `{ u8 idx, str, str }` — separate format.

### 7.4 S→C id4 — login result (round O)

The sync recipe (§7.2) ends at id51; the real server's **id4** then lands in the stage dispatcher — `CLoginStage::sub_5D5D83` routes id **4** → `sub_5D5042` (L414727; ids 5/6/11/12/57/59 route to their own handlers) — which reads a **`u8 status`** and ladders on it:

| status | meaning | extra payload reads |
|---|---|---|
| **0** | success → `sub_5D346B` (L413313) | success body, below |
| 1 | `ErrLoginNotRegistered` dialog | none |
| 2 | `ErrLoginAlready` dialog — client also **sends C→S 10 `[empty]`** (`ReqDisconn`, L415070) | none |
| 3 | `ErrLoginUnknown` dialog | none |
| 4 | ban: `ErrLoginConnectionForbidden(…Until)` / `ErrLoginForbiddenNexonID(…Until)` per bitmask bits 64/32 + timestamps | `[u8 (discarded), u16 t1, u16 t2, (u8 if flag32)]` (L414836) |
| 5 | `CNewUserDlgChina` new-user dialog | `[u8 count, count×u8]` (L414808) |

**Success body** (status 0; all reads from `sub_5D5042`/`sub_5D346B`):

```
u16 authFlag        → dword_8D1790+252 (sub_66318F); == 0 stores a
                      "ForbiddenAuthenForOnePlayer/TwoPlayers" string (L413397)
                      → send ≠ 0 (we send 1)
u8  count           → MUST equal the client's protected session count
                      (sub_66249E = obfuscated load at mgr+8; TW's CLoginStage
                      never pre-sizes — the 1/2 resize is CLoginStageChina-only
                      — so 0 at login). count × record:
  record: u32, u32, u16, u16, u32, u32, str, u8, str, u32, u8, u16, u8,
          [u16, u16 if bitmask bit30], u32, u8, u8, u32, u8
          (setters: dword_8D1AD0 per-session fields + dword_8D1810 session
          records incl. the name str; full field meanings unmapped)
u8  tail1  → dword_8D1790+288
u8  tail2  → +356
u8  tail3  → +368
u16 tail4  → +512
u8  tail5  → +680
[u8 tail6  → +684 only if client bitmask bit1 — omitted by the reference
             server: a bit1 client overruns to 0 (harmless, §5)]
```

Then the client **replies C→S 9 `[u32]`** = `sub_65CC09(dword_8D275C)` (opaque per-server value), resets selection (`sub_62A799(mgr,0)`), and sets stage+97=1 if it was 0. **Caveat — bit5** (mechanism settled round BX): a client whose **CNewConfig key5** is set expects a 2-byte prefix (`[u8,u8]` selection setters, gate + stores at L415140–L415145, and the second id4 path `CLoginStageChina::sub_5CFA34` at L410911) before the body — without it the parse desyncs into the `count == sub_66249E` check and the body is **silently skipped** (no reply9). key5 = map lookup (`sub_6550AD(5)` → `sub_654FE8`), loaded from the **exe-directory `init.xml`** (TiXml; default filename when argv omits it; missing/empty file → key absent → **0**), so the reference server's no-prefix form matches the absent-key default. **Still external**: the TW distribution's `init.xml` ships outside `CA.exe` — confirming requires that file or a client capture. key5≠0 also gates an extra u16 in **C→S 5** (builder `sub_4C1124`, L172193), the lobby-enter action `CLobbyStage::sub_4EF2D0` → `sub_4E7E6A` (L212394), and a `sub_663148` store in `sub_630F17` (L497439). The same handler's `stage+97` flag also gates the S→C 78 reply (§13.4).

**Reference-server**: the recipe now always sends **id4 = `[u8 0][u16 1][u8 0][u8 0][u8 0][u8 0][u16 0][u8 0]`** after id51 (`connection.ts`), before the `POST_LOGIN` push; the reply **C→S 9 is absorbed** as `loginState9` (ungated — the other 9-sender is the S→C 78 handler, lobby-side).

---

## 8. Dispatch (S→C) & C→S references

- Recv pipeline: `sub_65719D` (factory) → `sub_630C3B` → `dword_8D189C` VT+160 → `CMainWnd::sub_6341F4` — order: general table `dword_9222A8[65536]` → game table `dword_8D8EC8[73]` → stage virtual (`CStage::sub_4E1393` at **VT+184** — the code's true vptr offset; label `0x8089C0`+204 is the same slot; full chain in §12.2). Registered examples: 73→`sub_4DB0BC`, 186→`sub_542762`.
- **Full id→handler tables: `notes_dispatch_tables.txt`** (CStage / CGameStage / CSquareStage / CSessionStage / CLobbyStage / CExchangeStage / manual entries / broadcast listeners; resolutions annotated inline — 0 unresolved since round BX).
- **C→S field sequences: `notes_cs_sequences.txt`** (e.g. `0: u32 SEND`, `2: u8 u32 buf strX str`, `31: u8 strX`, `50: buf`, `196: u16 buf str str u16 u8 str`).
- Send pipeline: `sub_6612CC` → `sub_724FD0` → `sub_5FB22D` → `sub_7252F0` (200 ms rate-limit `sub_661042`; errors 1/14 → NetworkError).
- Handler reads start at payload offset 2 (dispatcher consumes the ID).

## 9. Typed packets (only 3 RTTI-typed CPacket instantiations)

| class | id | notable fields |
|---|---|---|
| `PUserInfoResult` | 73 | handler `sub_4DB0BC` → `sub_4C6122` → `sub_4DDDCB`; layout **and field semantics** in §13.3 |
| `PTimebombServer` | 186 | handler `sub_542762` |
| `PTimebombClient` | 147 | C→S only |

Everything else is raw id + field sequence (no named enums in the binary; ids live in template args / registration / send-site literals).

---

## 10. Server implementation checklist (TypeScript/Bun/SQLite target)

1. **TCP listener** on configurable host/port; per-connection state: `recvSeed=40`, `sendSeed=40`, `key8`, stage = `greeting|login|game`.
2. **On accept**: send greeting (§6) immediately; `sendSeed=43`; stage=login; expect id0 first within 10 s (client-side spec `sub_660FCB(10000,100)`). The reference server enforces this with `ID0_TIMEOUT_MS` (default 10000, `0` = off) — a silent peer is disconnected; a peer that **hangs up first** triggers the socket-close cleanup (`Connection.close()`), which cancels the timer so no phantom timeout is logged.
3. **Frame codec**:
   - recv (C→S, d2): accumulate; length = `(BE16@2 ^ 0xA569) + 5`; max `0x1FFFE`; verify stamp `(key8+231)^(192+recvSeed)`; decrypt §4.2 seed=`recvSeed`; CRC8 check init `seed&0xFF` over plaintext; `recvSeed += 3`.
   - send (S→C, d3): payload → stamp `(key8+231)^(102+sendSeed)` → `0` → `BE32(P ^ 0x96CA5395)` → cipher seed=`sendSeed` → CRC8; `sendSeed += 3`.
   - (Client-side view, for tests: it parses the greeting as plain `BE16@1 + 3`, and normal S→C frames as `(BE32@2 ^ 0x96CA5395) + 7`.)
4. **Login**: parse id0 (N∈{4,5,6}; N=5 ⇒ config `sendId67`); reply 192, 2, [67], 1, 51 all `[u8 0]` per §7.2, then the **id4 login result** (§7.4, minimal success body) and absorb the client's C→S 9 ack; honor 10 s per-packet pacing loosely (faster is fine — client polls 100 ms).
5. **Dispatch**: ID `BE16^0xA569`; fields per `notes_cs_sequences.txt` (C→S) / `notes_handler_reads.txt` (S→C); route via `notes_dispatch_tables.txt` per current stage.
6. **Crypto helpers**: XOR cipher, CRC8, chunk mask, string/stream/buffer/keyed-string primitives (§4–5). S-box: extract 4096+4096 bytes from `CA.exe` at `0x4CE480`/`0x4CF480` (or rows 0–15 + their inverses).
7. **Persistence** (SQLite): accounts, characters, rooms, inventory — game-logic layer above this protocol; not covered here.

**Status**: items 1–4, 6, 7 and the server half of 5 are implemented in [`server/`](server/README.md) — TypeScript 7.1 (`typescript@7.1.1-rc`), Bun 1.4.5 (`bun:sqlite`), with byte-exact codec tests plus a full TCP handshake integration test (`server/test/`, 234 tests). Item 5 is **stage-scoped**: the server tracks the client's inferred stage from evidence (`Connection.clientStage`: C→S 389 / lobby entry → 11, room success push → 12, C→S 77 + S→C 156 → 11, C→S 12 → 10; id13's 11-vs-20 destination is not guessed — it is chosen client-side by the `sub_621489/621497` config predicates (init.xml keys, same mechanism as bit5 §7.4, round BX), which a server cannot observe) and C→S handlers carry explicit stage scopes where the sender's owning stage is evidenced — **rounds X/Y/Z record the complete split: 28 of 52 gated, 24 ungated; round BY adds 9 stage-[20] square-family absorbs → 37 of 61 gated, 24 ungated; round BZ-cont adds 16 quest/profile/dialog/chat absorbs → 50 of 77 gated, 27 ungated, + instance-name 22, chat-pair 20, shop upload 37 + shopFlag 321 → 54 of 81 gated, 27 ungated; + chat C-group 70 (gated) / 72 / 74 (ungated) → 55 of 84 gated, 29 ungated; + shop-stage 81 (ungated) → 55 of 85 gated, 30 ungated; + single-sites 105/364/291/392/394 (all ungated) → 55 of 90 gated, 35 ungated; + shop/market batch 298/320/324/327-333 (all ungated) → 55 of 100 gated, 45 ungated; + batch A — in-match 288-318 ([13], incl. the census-missed re-id 317) and CStage-base 287/306/357-363 (ungated) → 66 of 117 gated, 51 ungated; + batch B — social/guild 335-356 (all ungated) → 66 of 138 gated, 72 ungated; + batch C — square-cache 369/370/372 ([20]) + stragglers 325/326/371/377/383-387 (ungated) → 69 of 150 gated, 81 ungated; + batch D — final F stragglers 258/272-286/300-303/312/313 (lobby [11] subset + ungated) → 75 of 171 gated, 96 ungated; F group now 0; + batch E — profile/menu 107-159 (49 ids, all ungated) → 75 of 220 gated, 145 ungated; + batch F — A-group 0/3/4/5/6/10 + dead-106 ([1]/[11]/ungated) → **86 of 230 gated, 144 ungated — the full 230-id census is now 230 registered / 0 unhandled** (264/299/304 were already logOnly-registered as lobbyFlag*)**; + wave 2 — `PREPARE_CLEAR` knob (S→C 280 pending-clear after prepareCmd83), id4 dual-variant parse (both wire shapes), id107 strict shape (VT-loop +0x20 flag tail); + wave 3 — census sweep v3 caught the ctor_2/ctor_3 3-arg `(v, id, 2u)` degree form (the `u` suffix defeats `\d+\)` regexes): ids 2/31/33 absorbed ([1] each — session upload with config-bit hypotheses, dead session-list builder, CEKeyDlg confirm) (out-of-stage requests are logged and dropped by `Dispatcher.handle`): + round 四類再盤點 #2 — prepare-stage S→C chain fully decoded (§13.21: 94–111/112–121/126/168/187/231/261/280/365–368; both enter-game paths 115/368 end in the only `sub_62F96A(…, 13)` sites) + coverage: the 13 never-sent ids now positive-tested via the documented `harness.peers` stage seam ([13] family), exchange-create stage 17 (101) and the logOnly lobbyFlag acks (264/299/304) → send-coverage 230/230, 234 tests.

| scope | ids | evidence |
|---|---|---|
| `[1]` | 389, 29, 32, 34, 35, 36, 45 | 389 = sole sender `sub_630792` replies while the tracker is still at 1 (§12.6); 29/32/34/35/36/45 = login-stage dialogs (§13.18) |
| `[11]` | 6, 67, 75, 76, 80, 104, 388, 43, 44, 65, 68, 279, 284, 293, 295, 296, 300-303 | lobby room-detail / create / join / strategy / admin-popup / global button (§13.7, §13.10); 43/44 = CQuestWnd quest action and 65/68/293/295/296 = MyPage/profile family — both UIs open over the lobby (§13.18) |
| `[11, 12]` | 77, 78 | leave/arrival while the tracker may still read the other stage (§13.8/§13.11) |
| `[11, 12, 16, 17, 18]` | 21 | invite popup over chat-capable stages (§13.4) |
| `[12, 18]` | 83, 89, 93 | prepare family (rounds N/J) |
| `[12, 16, 18]` | 85, 86, 87, 88, 90, 91, 92 | slot-stage parallel family (§13.12) |
| `[12, 16, 17, 18]` | 94 | chat/emote text (§13.12) |
| `[12, 13, 16, 17, 18]` | 95 | slot-stage |
| `[11, 12, 16, 17, 18]` | 70 | chat notice `[u8 kind, str]` — responses to chat pushes routed through `CChatStage::sub_4D27EA`'s chain (lobby step documented §13.7) (§13.18) |
| `[16]` | 20, 97, 99 | chatting — 20 = chat-context pair `[str, str]` behind the chat family's VT+184 override (§13.18) |
| `[17]` | 100, 101 | exchange (round U's mode-3 tail sits on 100) |
| `[18]` | 96 | prepare-practice |
| `[20]` | 366, 367, 373, 374, 375, 376, 378, 379, 380, 382 | square family (round BY) — every sender is a CSquareStage method (0x5E8..0x5EF), so the whole set is stage-20 only; 367 = player-list ack (§13.17), 366 = square-ready, 373–382 = object/enter/prompt traffic (§13.16) |
| `[12, 13, 16, 18, 20]` | 22 | instance/notice name `[u8, str]` — nine guarded sender sites across prepare/game/chat/practice/square + the in-game `-` chat command (§13.18) |
| `[10, 11, 12, 16]` | 37, 321 | shop session-list upload + bare companion — triggered only by the S→C 261 shop-connect ok we never push (§13.18) |
| `[20]` | 369, 370, 372 | CSquareMsgCache flush family (batch C, §13.18) |
| `[13]` | 288, 289, 307-311, 315-318 | in-match batch A — CGOBomber/CCtrlMsgView/game-state regions; our flows never set stage 13 (§13.18) |
| *(ungated)* | 0, 7, 8, 9, 10, 11, 12, 13, 16, 39, 47, 72, 74, 81, 105-124, 126-151, 154-159, 258, 272-278, 280-283, 285-287, 291, 298, 306, 312, 313, 320, 324-326, 327-333, 335-350, 352-364, 371, 377, 383-387, 392, 394, 64, 66, 71, 73, 79, 82, 98, 103, 264, 292, 297, 299, 304, 305, 314, 365, 368, 391 | senders span stages we have not fully enumerated — the entry sequence (314/64/79/297/264/304/11) runs from login/select-server/exchange/square, C→S 12 has lobby/square/dialog senders, 66/73 arrive wherever the page opens, 7/8 fire from any stage, 98/103 per §13.12 |

The client's own three-table **receive** pipeline (general `dword_9222A8` → game `dword_8D8EC8` → stage VT+184, §12.2) is mapped in `notes_dispatch_tables.txt` — it is the client's S→C path, not replicated as a server structure; unknown ids are logged. The rest of game logic is left to the game-logic layer.

---

## 11. Open items & runtime configuration

| item | status | notes |
|---|---|---|
| Channel value in greeting | **config** | `sub_62EE5B()` per client config bits: 34 (bit8, default guess for TW) or 31 (bit64). Mismatch → login fails on startup path |
| id67 expectation (flag37) | **config / inferred** | infer from id0 N: 4→no, 6→yes, **5→ambiguous → config knob `sendId67`** (same flag also adds one id0 u32; the other conditional u32 is bitmask bit4) |
| Greeting `row`/`B`/`key` | free | any row 0–15; B derived (§6); key8 = key&0xFF used for all stamps |
| Server port | **config** | client reads it from its own config/server list (`sub_65E301` → `sub_661512`); original list shows 3838/3848 |
| `sub_655101` | resolved | 5-byte thunk `JMP sub_655057` (bitmask check) — same semantics as `sub_655057` |
| Send vs recv degree interplay | resolved | §3.3 |
| Post-login game flow | **resolved → §12** | startup order, dispatch chain, stage machine, and the first S→C pushes after id51 (`13` / `381`) are documented in §12; game logic (rooms/combat) still out of scope |
| Lobby entry (stage 11) | **resolved → §13** | enter sequence `314 → 64 → [79] → [299] → 297` (+gated `264/304/11`) traced in `sub_4EF2D0`; `POST_LOBBY=id73` answers 297 with typed `PUserInfoResult [u32 0]` (73↔297 pairing inferred) |
| Room success layouts (82/83/84/90) | **resolved → §13.10** | all five strategies' vt+16/20/24/52 dumped; Normal = 5-field 82 body, Ladder/Mission/Tournament = 3-field, Exchange = leading-u8 + stage 16/17; vt+52 is a no-op outside Normal |
| C→S 76 invite variant | **parsed (§13.8/§13.9)** | invite-accept path writes `u16,u32,u8 0,u8 count,loop` (no str) — the reference parser (`server/src/protocol/join76.ts`) matches all three 76 shapes adaptively (dialog / exchange-dialog `u8 1` / exchange-invite `u8 0`) by exact consumption; **S→C 24 is mapped (round P, §13.4)** — its accept path builds the dialog-path 76 *with* the invite password; **round R closes the loop**: `LOBBY_ROSTER=page` feeds minted names to the client and `ROOM_INVITE=relay` forwards 21 → 24 (§13.13) |
| C→S 75 create variants | **resolved → §13.10** | senders are per-strategy (Exchange `sub_4F0D01` / Ladder `sub_4F165D` / Mission `sub_4F22C1` / Normal `sub_4F3409` / Tournament `sub_4F3F60`); `ROOM_CREATE` parses the Normal shape |
| Slot vector sizing (id85 target) | **resolved → §13.10** | resized during enter to **560** (1049 in ladder mode); slots 0..559 initialized `roomNo=i, valid=0` — id85 pushes in range pass the bounds check |
| d1 (CRC32) frames | unused on TCP | documented for completeness only |
| Capture-needed micro-ids | **open → notes** (2994 resolved round BB) | C→S 2994 (prepare sibling, `case 0xBBA` → vt+404) — **resolved round BB: local-only, sends nothing** (chain: vt+404 = inherited `CChatStage::sub_4C7378` under `CPrepareStage: …→CChatStage→…` → `sub_4C627A` local flags + `vt+288` = `CStage::sub_4DB40D` local-cursor store `sub_676AC0(dword_8D1AD0)` + `sub_457C65` UI — zero `CSendPacket`/write-helpers in the whole chain; never registered by design). **Resolved round BX** (client-side triggers pinned): 105/106 (105 = `CUserRestrictDlg` confirm [str,u16 period,u8,str,(u8)]; 106 = dead code, zero callers/refs) and 392/394 (square play-map action / UI-selection announces — `notes_census_gaps.txt` B/C). **Closed round BZ-cont**: 65 (round L), 70/74 (chat C-group absorb, §13.18) and 81 (shop-stage absorb, §13.18) are all registered now; no profile/social/shop single-sites remain open — re-check after any new capture |
---

## 12. Post-login game flow (traced in `CA.exe.c`)

Resolves the §11 open item. Line numbers refer to `CA.exe.c`.

### 12.1 Startup order — connect, the one login exchange, then stages

1. `CFxApp::sub_62A364` (app init, L490830) → `sub_62956C` (L490128):
   - **a. Connect**: `sub_627F43(v81, 1)` (L489006) → `sub_631EA2` → `sub_630F17(mgr, 1)` — 5× retry against the multisvr list, greeting wait `sub_661AC8`; channel must equal `sub_62EE5B()` (a2=1 = match required; a2=0 = any).
   - **b. Login** (the **only** login exchange in the binary — `sub_626F1D` has the single call chain `sub_627BE2` ← `sub_62956C`): send id0, then synchronously wait (`sub_660FCB`, 10 s each, GetPacket polled every 100 ms) for **192 → 2 → [67 if flag37] → 1 → 51** in order. Any other id or timeout → `sub_6613C0` (close) + "ErrCannotLogin"/"ErrLoginNoReply". Success → return 2 (`sub_627BE2` maps 0→"ErrCannotLogin", 1→"ErrLoginNoReply").
   - **c.** Local init (resources, display, FX) — no wire traffic.
2. Stage system init `sub_62F7C8` (L496107): requested stage = **1**; factory `sub_63394B(CMainWnd, 1)` constructs **stage 1** — bit4 off → ctor L412084 `CLoginStage` (0x1ACC bytes); bit4 on (`sub_655101(4)`) → ctor L408357 `CLoginStageChina` (0x9B04).
3. Main loop `CFxApp::sub_627214` (L488193): every ~5 ms → stage sync (`sub_63394B` when requested ≠ current) + packet pump (`sub_630E7D` → `sub_630C3B`).

Login replies are consumed directly by `sub_660FCB`/GetPacket and **never reach the stage dispatcher**; anything the server sends after id51 stays buffered until the pump parses it.

### 12.2 Recv → dispatch chain (per frame, after login)

`sub_630C3B` (L497167, called from `sub_630E7D` each tick):

- loops while `stageMgr+16 == *(dword_8D189C+188)` (requested stage == current stage type — a pending stage change pauses dispatch until the factory runs);
- `socket VT+56` = GetPacket → parse next frame; error ≥ 3 → close + "errNetworkError" (`DispatchMainSocket, GetPacket error = %d`);
- `CMainWnd VT+160` = `CMainWnd::sub_6341F4` (L500307), in order:
  1. general table `dword_9222A8[id]` (lookup `sub_633D0E`; id 0 skipped),
  2. game table `dword_8D8EC8[id]` (lookup `sub_633CD2`),
  3. else **stage VT+184** — the stage dispatcher (`CStage::sub_4E1393` base, or the stage's own, e.g. `CLoginStage::sub_5D5D83`, `CLobbyStage::sub_4EC5C2`).

Each stage dispatcher decodes its stage-specific ids first, then **unconditionally falls through to `CStage::sub_4E1393`** (base table). VT offsets in `notes_dispatch_tables.txt` are the code's true vptr offsets (dispatcher = **+184**; the earlier "VT+204" wording was label-relative: label `0x8089C0`+204 == true base `0x8089D4`+184).

A second queue path (`sub_630E7D` tail → `CMainWnd VT+164` = `sub_63368C` → **stage VT+228**) is a per-packet hook, not the main dispatch: `CStage::sub_4DB7C8` (id==5 && flag25), `CLoginStage::sub_5D230F` (id2 + session-token check vs socket+24/+28 → closes `CWaitForLoginDlg`).

### 12.3 Stage machine

- Stage ids: **1 = `CLoginStage`** (initial), **10 = `CSelectServerStage`**, **11 = `CLobbyStage`** (0x7DF8 bytes), **20 = `CSquareStage`** (0x48B0, constructed only when config flag36 is on — otherwise "Close Program" + quit), **21 = transient marker** (never constructed; written directly by `sub_4DB6BE`), plus 3, 12, 13, 14, 16, 17, 18, 19 (factory switch `sub_63394B`, L499739–499871; stage 19 additionally gated by flag23).
- `sub_62F96A(mgr, id)` (L496188) only records the request (and pushes the old id onto a history container); the factory runs on the next main-loop tick when requested ≠ `CMainWnd+188`.
- Transition helpers: `sub_630792(mgr, mode)` (L496898) and `CStage::sub_4DB6BE` (L194940).
- Reconnect paths go back to stage 1 (`sub_632C13` L498878 on socket-event state 10; `CSelectServerStage` failure paths L416249/416294) and call `sub_627F43(..., nullptr)` — connect + greeting with channel match relaxed; **no second id0 send site exists**, so a reconnected session does not re-run the login exchange (whether the original server re-authenticates in-band is not fully traced).

### 12.4 First S→C after login — what advances the client out of `CLoginStage`

`CLoginStage` falls through to `CStage::sub_4E1393` for every id, so these base-table pushes work from stage 1. (The **id4 login result** — §7.4 — arrives *before* them, right after id51; it does not change stage, only sets stage+97 and elicits C→S 9.)

| S→C id | path | effect |
|---|---|---|
| **13** | VT+192 → `CStage::sub_4DB6BE` | reads (zero-safe: `sub_7228C0` returns 0 past end; non-zero u8s are wire-masked `^0x5A`): `[flag17? u8][flag23? u8][u8 v3][u8 v4]` (+ optional flag52 store `dword_8D1814+1516`) → sets stage type **21** → `sub_62F96A(11)` (lobby) or `(20)` (square) per `sub_6214E5()` (= `sub_621489() \|\| sub_621497()`, config predicates). **No client reply.** Empty payload is valid. |
| **381** | direct → `sub_630792(mgr, 2)` | payload unread; resets socket state (`sub_66132A`, `sub_66121D`) → stage **11 (lobby)** + `sub_4DBD68()` → **client then sends C→S id389 `[u32]`** (see §12.6) → mode 2 stored (`sub_62A87C`). |

Other ids evaluated from stage 1 (harmful only if the server sends them at the wrong time):

- **374** → VT+216: **no-op in `CLoginStage`** (stub `0x4DAAC3` = `ret 4`); only effective where VT+216 is overridden — `CLobbyStage::sub_4E2BFF` and `CSelectServerStage::sub_5D736B` (gated `this+5251==2`) → `sub_4DB6BE`. I.e. 374 is a lobby/select-server-side re-transition, **not** the post-login push.
- **21** → VT+212 → `CStage::sub_4E01B6` — notice/message-box handler, not a transition.
- **14/19/31/188/232/260…** → assorted VT handlers (see `notes_dispatch_tables.txt`).
- A **second** id2 on the queue path (VT+228 `sub_5D230F`) closes the wait dialog, but only with matching session fields — the login sequence already consumed its own id2.

**Reference-server recommendation**: `POST_LOGIN=id13` (no client response required; lobby or square per client config) or `POST_LOGIN=id381` (forces lobby and elicits id389 as an observable ack). Default `none` = client stays on the `CLoginStage` screen (no push asserted until a real-server capture settles which one the original server used).

### 12.5 `CLoginStage`-specific S→C ids (handled before the base fall-through)

`CLoginStage::sub_5D5D83` (L415365) handles ids {4, 5, 6, 11, 12, 57, 59}, then unconditionally calls `CStage::sub_4E1393`:

- **4** → `sub_5D5042` — large handler (login-result UI / URLs / message boxes); reads many fields, not fully expanded.
- **5** → `sub_5D2FD8` (gated `dword_8D3390`/`dword_8D338C` — "checking id" mode): u8 flag — 0 → none, 1 → success path, 2 → "ErrInCheckingId" box.
- **6** → `sub_5D4D12` (gated `dword_8D3390` — registration mode): u8 flag — 1 → success path, 2 → "ErrInRegisteringId" box.
- **11** → `sub_5D3AB8`: stream = `str + 3×u16` → `sub_62790D(dword_8D2A1C, str, u16, u16, u16)`; then u8 mode — 1 → two strings → `sub_63D472`/`sub_63D4AA` (dword_8D2070), 2 → (other branch).
- **12** → `sub_5D24FD`: `u16 count` must equal the existing server-list size (`sub_438F32(dword_8D606C+8)`), then `count × u16` → `sub_65CFDB(list, i, v)` — per-entry status update of the list built from id1/multisvr.ssd.
- **57** → `sub_5D2565`: `u8 + str` → notice box via wait dialog (if `this+1712`); else `sub_62F929` (close socket).
- **59** → `sub_5D59B3` (flag11-gated): `u8` flag → branch on its value (flag 7 → error box path); config-gated, not fully expanded.

### 12.6 C→S after login

- **id389 `[u32]`** (field sequence `notes_cs_sequences.txt`: `389: u32 SEND`) — sent only by the `sub_630792(mgr, mode)` lobby-entry paths (mode 2 = packet 381; mode 1 = event path `sub_661231==10`; mode 0 = square→lobby path L430689). Payload = `sub_662547(dword_8D1810, 0)` = size of the session list at obj+388 (`sub_438F32`), i.e. **0 right after login**; the u32 is written with the normal field mask (`^0x96CA5395` on the wire).
- **id13 heartbeat** (round Q): `sub_62F4F7` (L495923) is fired by `sub_62F94D` whenever `timeGetTime() − last > 0x1388` (**5 s**) — call sites `CMainSystem::sub_6301DB` (L496648) and the WndProc `sub_632FED` (L499175), i.e. a standing main-loop keepalive in **any stage** (opposite-direction id reuse: S→C 13 is the POST_LOGIN push, §12.4). Payload = `[u32 timeGetTime, u32 *(92176C+24), u32 *(92176C+28)]` plus a 4th `u32` (`this+58`) when client-config **flag53** is set — `sub_6550AD(53)` has exactly one read site in the whole binary (this packet). **No pong is evidenced**: the post-send stores (`92176C+32=1`, `this+16=1`) have no readers → absorbed as `heartbeat13`, ungated, server answers nothing.
- **id7 crash-info upload `[str]`** (round V): two builders, same wire — `sub_62D843` (L494271) reads `%WINDIR%\CA_Crash_info.nfo` (`fopen "rt"`, ≤0x6400) and `sub_6589AD` (L533838) reads `%WINDIR%\Crash_CA.dmp.log` (≤0x10000), each writing one `sub_720AD0` str and deleting the file. Triggers: crash-report case 3 of `sub_5CDF83` (L409181 — `sub_62F96A(stage,10)` then upload) and `sub_5D2D3C` case 3 → `sub_5D22BF` (L412374 — id8 header → id7 log → … → stage 10). Absorbed as `crashInfo7` (preview capped at 120 chars, `\r`/`\n` escaped), **ungated**, no reply evidenced.
- **id8 crash-dump transfer** (round V): flag 0 header `[u8 0, u32 v]` from `sub_65941E` (L534322; `v` = `sub_658F1C` dump-parse output — size/count semantics unmapped) and flag 1 data chunk `[u8 1, u32 len, len raw bytes]` from `sub_65879D` (L533739, ≤0x3E80 per chunk). Chunks are offset-driven: **S→C 9 `[u32 offset]`** lands in `CStage::sub_4E1393` (L199997 → `sub_4DAA8D` → `sub_65879D`) and the client answers with the id8 chunk — opposite-direction id reuse (C→S 9 is the loginState/78 ack, §12.1/§13.14). Absorbed as `crashDump8` (bytes consumed byte-exact, not logged), **ungated**, no reply evidenced.
- No other C→S is forced by login or by the stage-13/381 transitions; everything else is user/game driven (see `notes_cs_sequences.txt`) — apart from the timer-driven id13 heartbeat above. The one exception is the **lobby-entry sequence fired by `CLobbyStage` enter** — documented in §13.1.
- The `sub_630792` paths also run client-side state resets (`sub_66132A`/`sub_66121D`, `sub_4DBD68`) — no additional server behavior required.

### 12.7 Server wiring

`server/` implements `POST_LOGIN=none|id13|id381` (default `none`): the chosen S→C push is sent right after the id51 reply; id389 is registered as a logged handler. See [`server/README.md`](server/README.md).

---

## 13. Lobby stage (stage 11) — entry flow (traced in `CA.exe.c`)

Reached from §12: `POST_LOGIN=id13` → `sub_4DB6BE` → `sub_62F96A(11)`, or `POST_LOGIN=id381` → `sub_630792(mgr,2)` (client also sends C→S 389 first, §12.6). The factory `sub_63394B` then constructs `CLobbyStage` (0x7DF8 bytes) and calls its enter virtual **VT+160 = `sub_4EF2D0`** (L211639–L212623).

### 13.1 C→S sent during enter — in code order

| # | id | payload | gate | site |
|---|----|---------|------|------|
| 1 | **314** | empty | once-flag on `dword_8D61AC` obj+2572 (`!= 0` → skip) | L212154 → `sub_4C48B5` (L175140) |
| 2 | **64** | `u16` = (obj+1047 + a2) — written with the 2-byte writer `sub_720A60`/`sub_721480`; negative values abort the send (`v3 < 0 → return 0`), so the wire value is always a plain u16 | once-flag obj+1049 == 0 ∧ v3 ≥ 0 | L212155 → `sub_4C4798` (L175081) |
| 3 | **79** | `u16` = (obj+2095 + a2), same 2-byte writer | `sub_662547(dword_8D1810, 0) != 0` — **session-list size > 0** (0 right after login → skipped) | L212157–58 → `sub_4C4815` (L175107) |
| 4 | **299** | empty | `!sub_62138C() ∧ sub_62136D()` (mode predicates) | L212161 → `sub_4C487E` (L175127) |
| 5 | **297** | empty | **none — unconditional** (`sub_4E2C22()`) | L212240 → `sub_4E2C22` (L201487) |
| 6 | 264 | empty | config flag14 ∧ `sub_62132B() == 79` ∧ `sub_62A7BA(session)` | L212243 |
| 7 | 304 | empty | config `sub_655101(1)` ∧ ∃i∈{0,1}: `sub_6769F0(i) ∈ 7..10` | L212387 |
| 8 | 11 | `u8 flag`; flag=1 → `5×str + u32 len + u32 ms` (`CUserSystemInfoCollector`), flag=0 → stop | config flag5 ∧ `sub_62BE8A(session)` | L212395 → `sub_4E7E6A` (L206001) |

- `dword_8D61AC` = the **`CUserMap` singleton** (`TSingleton`, ctor L175424); its once-flags are zeroed with it (`sub_4C496C`, L175179 — reset path), so **314/64 fire on the first lobby entry of each CUserMap lifetime** (every fresh session).
- Fresh login → lobby with default config: the client sends **314, 64, 297** (79 skipped as above; 299/264/304/11 are mode/config dependent).
- Entry sends are fire-and-forget *except the fetch pairings*: **64 ↔ S→C 72** (pending obj+1049, round R), **79 ↔ S→C 69** (pending obj+2096, round AA — session-list gate 0 on TW, never fires), and — round BZ-cont — **314 ↔ S→C 256** (pending obj+2572: set when314 sends, cleared only by the256 fill or the CUserMap reset; the client therefore treats256 as314's answer, the group4 session-presence fill). With the TW session list at 0 a256 answer would consume no payload bytes (§13.13), so the pairing changes no wire behavior our reference server needs.
- **Second 314 trigger (round I)**: the guild-mark push **S→C 353** (broadcast
  listener `sub_59A573` → `sub_596A60`, L365209: `u8 code`; code 0 → `u32 mark,
  u8 idx` → `sub_606E15` mark-store update → the client **re-sends 314**,
  L365330/L365488; nonzero codes → guild boxes) — 314 is not lobby-entry-only,
  which is part of why the entry ids stay ungated (§10 status). The same
  listener's id dispatch (early: 199/200/202/203/212/224/262/353/356;
  second pass: 296/298/299/300/313/**316**) is mapped in §13.13 — 316 is
  the roster-refresh push (→ C→S 64), gated on the MyPage dialog.

### 13.2 What the server should push

No client-side wait pairs any entry packet with a reply; the lobby renders from subsequent **server pushes**. The natural user-data push is the typed **S→C 73 `PUserInfoResult`** (§9):

- registered into the **game table** `dword_8D8EC4/EC8[73]` by the `CServerPacketHandler<PUserInfoResult>` ctors — dispatched for **any stage** (§12.2); the subscriber callback is `sub_4DB0BC` → `CGameServerPacketHandler::sub_4C6122` → `sub_4DDDCB` (round L, §13.3);
- the **73 ↔ 297 entry pairing is inferred** (packet name + enter timing), not proven by a client-side wait (round BX re-check: 297 is a bare fire-and-forget from `CLobbyStage::sub_4EF2D0` L212240 — the lobby-enter refresh loop, which contains no `sub_660FCB/660F73` wait primitive — and the 73 consumer `CGameServerPacketHandler::sub_4DDDCB` L197274 sets no pending/wait flag) — but the **66 ↔ 73 profile pairing is semantically evidenced** (round L): the answer drives `sub_4DDDCB`'s UI (`present=0` → "NotRegisteredId" box, `a7=0` → `CUserPageDialog` + auto C→S 292, `a7=1` → `CMyPageDialog`); a real-server capture would still settle the entry-push question;
- minimal valid body: `u32 present = 0` — `sub_4374A5` stops after that first field (§13.3), so a one-u32 push parses cleanly. **Round-L caveat**: a real client renders `present=0` as its **"NotRegisteredId" message box** (§13.3), so `POST_LOBBY=id73` is a push-path test knob, not a UX-correct profile answer.

Reference-server knob: `POST_LOBBY=none|id73` (default `none`) — answers the unconditional 297 with `id73 [u32 0]` (see caveat above). The **profile-answer** knob is separate: `PROFILE_73=none|auto` (round S, §13.3) answers the click-query `C→S 66` with the full body — that is the path that actually opens a dialog. Two further state pushes are mapped: **S→C 78 field map** (round T, §13.14 — knob `LOBBY_STATE=none|id78`, answered by `C→S 9`/`82`/`365`) and S→C 79/10 channel-table push (round W, §13.15 — knob `CHANNEL_TABLE=none|id79|id10`).

### 13.3 S→C 73 `PUserInfoResult` read layout (`sub_4374A5`, L55956)

Sequential wire order; the reader cursor starts at 2 (past the masked id, §8). Numeric widths are 1/2/4 bytes with the usual field masks (§4.4); `str` = masked `u16` length + chunk-masked bytes (§5, `sub_7231A0`). Slot letters `aN` = packet-object index in the decompiler (`a1[N]`). **Field semantics (round L)** are mapped from the consumers: subscriber `sub_4DB0BC` → `CGameServerPacketHandler::sub_4C6122` → `sub_4DDDCB` (L197274) → dialog fills `sub_5986A0` (`CMyPageDialog`) / `sub_598DF5` (`CUserPageDialog`).

```
u32 present;                          // stop here when 0
u32 a7;  if (a7 == 1) u8 a8;
str a17; u8 a35; str a109; str a103; u8 a102;
[str a78 if config sub_655101(4)]
u32 a36; u32 a37; u32 a38; u32 a41; u32 a42; u32 a43;
u8  byte@345;
u32 a87; str a88; u16 a94; str a95;
u32 a101; u32 a46; u8 a47; u32 a48..a54 (×7 u32);
[if config flag8: ×10 { u32; u8; u32 }]
u32 a39; u32 a40; str a115; u16 a121; str a11; str a23; str a29;
u32 a44; u32 a45; u32 a84; u32 a85; u8 a86;
u32 a122; if (a122 != 0) { u32 a123; u32 a124; u32 a125; u32 a126; }
u32 a10; u32 a127; u8 a128; str a129; u32 a135; str a136; str a142;
[if config flag30: u32 a149; u32 a150]
```

**Consumer & semantics (round L)** — `sub_4DDDCB(a1, a2, a3=packet)` reads the parsed object:

| slot (byte) | type | meaning — consumer evidence |
|---|---|---|
| `present` (36) | u32 | **0 → "NotRegisteredId" message box** (query miss); the parser also stops (above). ≠0 → dispatch on `a7` |
| `a7` (28) | u32 | **page selector**: `1` → `CMyPageDialog` (own page), `0` → `CUserPageDialog` (other player), other value → "NotRegisteredId" box |
| `a8` (32) | u8 | `CMyPageDialog` ctor mode arg + dialog result-4 VT call |
| `a11` (44) | str | **id/name key**: session-list lookup `sub_662852(dword_8D1810, …)`; UserPage name line (+3928); **payload of the auto C→S 292**; shown instead of `a17` when config `sub_655101(4)` is on |
| `a17` (68) | str | **nickname** — validated ≤12 chars with no `-1` chars (`sub_65AD0C(str,12)`); name line when config(4) is off |
| `a23` (92) | str | MyPage display field (+4096, tooltip config(20)) |
| `a29` (116) | str | both pages → +4048 (tooltip config(30)) |
| `a35` (140) | u8 | **gender**: ≠0 → "Female" label/icon, 0 → "Male" |
| `a44` (176) | u32 | number → `"%d"` display (+4024); `a43` (172) stored at +128820 |
| `a45/a47/a53` (180/188/212) | u32/u8/u32 | UserPage numerics (+129540/+129532/+129536) |
| `a84/a85` (336/340) | u32 | UserPage stats; shown as `"%d"` = `a85 + a44` |
| `a102` (408) | u8 (parsed unconditionally — config(30) gates only a149/a150) | **content-visible flag**: ≠0 ∨ `a7==1` → show `a103`/gender; else **"Private"** label |
| `a103` (412) | str | status/message line shown when visible |
| `a122` (488) | u32 | ≠0 → **"WinDrawLose" stats panel** (`sub_5A9B2D`, win-rate `%.2f%%`) |
| `byte@345` (unconditional); `a149/a150` (596/600) | u8; u32×2 (config(30)) | `sub_5BFDD3` side panel (+8528/+8608/+8612) |

**Flow (round L)**: `C→S 66` (click-query) → S→C `73` → `sub_4DDDCB` opens `CUserPageDialog` (`a7=0`), whose fill `sub_598DF5` (L366991) **unconditionally sends `C→S 292 [str = a11]`** — no click, no wait — which the reference server absorbs (§13.4). MyPage/UserPage buttons additionally build `C→S 293/68/296 [str]` (`sub_58D1EB` L357905) and the shop stage sends `291` (`sub_585EFA` L352422) — **not absorbed** (unreachable without a profile/shop push). The 66 sender sets no pending state, so the pairing stays semantic, not timed.

**Server answer policy (round S, knob `PROFILE_73=auto`, default `none`)** — answers the click-query with the full body above (builder `server/src/protocol/puserinfo73.ts`, byte-exact walk-tested against this layout):

- `target ==` the querying connection's minted `playerName` → `present=1, a7=1` (MyPage — arms the `dword_8D89E8` listener, §13.13) + `a8` = the connection's session slot (peers insertion order; **TW solo evidence = 0** — the multi-player slot population of `dword_8D1810` is unaudited);
- `target ==` any connected `playerName` → `present=1, a7=0` (UserPage → auto `C→S 292`, absorbed) with **no `a8` byte** (parse-gated on `a7==1`);
- unknown target → `present=0` = the client's evidenced **NotRegisteredId box** (the real miss semantics);
- every other numeric field `0`, every other `str` `""`, `a122=0` (no stats block), and the `config(4)/config(8)/config(30)` blocks are omitted — byte-exact under the client's default absent-key config (a config-on client desyncs the tail; the TW defaults live in the distribution's exe-dir `init.xml` — absent key → 0, same blockage class as bit5 §7.4, round BX);
- ungated (like 66 itself): the game table dispatches 73 for **any** stage (§12.2), so the answer may land wherever the click happened.

`PROFILE_73=none` keeps the round-I absorb (parse + log only).

### 13.4 Other lobby-stage C→S triggers (after entry)

| id | payload | trigger | site |
|----|---------|---------|------|
| 388 | empty | `CGlobalButtonDlg` command **6003** → stage **VT+248** = `sub_4E4E45` (L203494), gated `sub_62A80A(session)`; sets `this[8061] = 1` | L203542 |
| **73** | `[u8 count, count×u8]` | **state sync** (round I): `sub_4DBD68()` (L195318) pushes the per-room 3-bit local states (`sub_676E91` = value & 7) before stage changes — lobby entry `sub_630792` (then 389), lobby leave `sub_4E325D` and room leave `sub_4CE82E` (each then **12**), shop enter `sub_584313`, exit-confirm (L112652/L112732); skipped while the session list is empty. A second builder `sub_59601C` (L364650) re-pushes the array after `sub_676B16` mutates one entry. **Correction**: an earlier revision of this section attributed 389 to `sub_4DBD68()` — the function sends **73**. S→C 73 is the unrelated POST_LOBBY `PUserInfoResult` (§13.2, opposite-direction id reuse like 67). Absorb-only, no evidenced response | L195318, L364650 |
| **12** | (empty) | leave → **server select (stage 10)**: stage **VT+296** = `sub_4E325D` (L201954) runs `sub_4DBD68()` (→**73**), sends 12, sets `CMainWnd+256 = 1`, `sub_62F96A(mgr, 10)`; the room-leave path `sub_4CE82E` (L183756) does confirm → 73 + 12 → stage 10 (L183934); a third sender `sub_5EA1E7` (L431773) fires 12 after a **MoveToChannel** confirm with **no** 73 pair | L201959–65, L183934, L431890 |
| **389** | `[u32]` | lobby entry: **only sender** `sub_630792` (the S→C 381 handler) — sets stage 11 locally, runs `sub_4DBD68()` (→73 when the list is non-empty), then sends 389 `[u32 = sub_662547(list, 0)]`; the server tracker is still at 1 → gate `[1]` | L496907 |
| **66** | `[str, u8 type(, u8 idx)]` | **click-query** (round I): nine senders — type 0 = user click (room-detail seat `CRoomDetailInfoDialog::sub_49473C` L136098, game-id list `CGameIdListDlg::sub_46F6DF` L107346, couple-propose button L512523, list dialogs L385624/L393412/393426, credit-stage virtual `CCreditStage::sub_4DC8B4` L196184 — no-idx `[str,u8]`), type 1 = session click + index (`CStage::sub_4DE34D` L197512 / `sub_4DE3F0` L197564 — the latter also pushes C→S 305 first). Profile answer **semantically evidenced** (round L, §13.3): S→C 73 drives `CUserPageDialog`/`CMyPageDialog`/NotRegisteredId, and the UserPage auto-sends C→S 292; the 66 sender sets no wait state → **absorb-only by default**, and **round S** adds the knob `PROFILE_73=auto` which answers with the full §13.3 body (self → `a7=1` MyPage, connected other → `a7=0` UserPage, unknown → `present=0` NotRegisteredId miss). Its sibling **C→S 305 `[empty]`** (`sub_4DE3F0` L197557 — sent right before the type-1 66 when stage ≠ 14; config `dword_8D1AD0+428` gates both) is absorbed as `sessionClick305` (round N) | L136098, L197512, L197557 |
| **80** | `[u8 count, count×u8]` | `CNormalLobbyStrategy::sub_4F2D3A` (L214396) — same array as 73 but with `sub_4E865F`'s 12-substitution (record non-empty ∧ `sub_62132B()==128`); strategy vtable → lobby only → gate `[11]` | L214411 |
| **292** | `[str]` | **profile-visit auto-send** (round L): `CUserPageDialog` fill `sub_598DF5` (L366991) sends the viewed user's `a11` string unconditionally right after opening — no click, no wait. Absorb-only, ungated (the page can open wherever id73 arrives). Related **non-absorbed** profile/shop sends: `293/68/296 [str]` (`sub_58D1EB` L357905, MyPage buttons) and `291 [u32, u32 count, count×3×u32]` (`sub_585EFA` L352422, `CShopStageNew`) | L366991, L357905, L352422 |
| **21** | `[u16, u32, str, (u8)]` | **invite request** (round P): four senders — `CPrepareStage` L227619 / `CChattingStage` L190855 / `CExchangeStage` L403772 write the `mgr1814` selection triple (`sub_62BE5E` u16, `sub_62A5A9` sessionId, selected name) and the chat/exchange ones append a **u8 kind** (1 / 0 — parse by `remaining`); `CNMPopupDlg`'s **InviteToRoom / InviteToChat** menu item (`sub_6747FF` case, L558625) writes the 3-field shape. `CantInviteSelf` guards self-targeting. Server action = relay **S→C 24** — **absorbed as `inviteRequest21`** (gate `[11,12,16,17,18]`), and **round R implements the relay** behind `ROOM_INVITE=relay`: route by the minted `playerName`, inviter's room from `RoomRegistry.findByMember` (§13.13) | L190855, L227619, L403772, L558625 |
| **24** | `[u16 roomNo, u32 roomSessionId, str inviterName, str password]` (flag0 channels) | **invite push** (round P): `sub_4EA384` (L207742) shows the `ReceiveInvite` dialog (roomNo + inviter), validates on accept — `u16 < slotCount`, joinable triple (`sub_4E3AC9`), `slot.sessionId == u32` (else **RoomDestroyed**) — then joins via `sub_4E6C69(slot, password)` (the §13.8 dialog-path **76 with the invite's password str** → our `ROOM_JOIN` parser already matches it). Channel flag128 extras (`sub_621479`): a pre-password **u8 v3** (0 → second str goes to a spare slot) and a post-string **u8 v5** that fires **C→S 71** when the stage code is −1 — not sent to flag0 clients. **Pushed by `ROOM_INVITE=relay`** (round R, §13.13): the C→S 21 request is forwarded to the named target with the inviter's room slot/sessionId/name/password; §11's "invite shape unreachable" row resolves to "mapped + relayed" | L207742, L208003 |
| 11 | — | flag5-gated system-info report (§13.1 row 8), also sent outside enter | L206001 |
| **82** | (empty) | **field-map ack** (round T, §13.14): the client's reply to every S→C 78 after `sub_6631B1` parses the map — sole packet builder `sub_4DB48D` L194818; absorbed `lobbyState82`, ungated (general table §12.2) | L194818 |
| **365** | (empty) | config(25) branch of the same handler (`sub_4DB48D` L194823 — sole builder): an extra ack when client config flag25 is on (absent key → 0 → never on the default client); absorbed `lobbyFlag365`, ungated (§13.14) | L194823 |

Lobby tick VT+156 = `sub_4E3780` (39 lines) sends nothing. Full C→S sender census (415 build sites across the binary — 227 ids after round Q's ids 2–63 backfill, round BY-cont's re-id sweep of the `sub_5FDBDA`/`sub_5FDBE8` set-id wrappers, and round BZ-cont's missed re-id **317** backfill at L516130): [`notes_c2s_census.txt`](notes_c2s_census.txt).

### 13.5 Lobby-stage S→C dispatch (for the server)

`CLobbyStage::sub_4EC5C2` handles **15, 24, 28, 31, 64, 70, 82–90, 196, 208, 239, 241, 261, 289, 290, 299, 366, 373** (canonical list: `notes_dispatch_tables.txt`) and — via `CChatStage::sub_4D27EA` — also serves the chat-level and `CStage` base ids (full chain: lobby → CChatStage → `CStage::sub_4E1393`, each re-reading the id from cursor 0). Typed id73 bypasses the stage dispatcher via the game table (§12.2). **Payloads and semantics of every lobby id: §13.7.**

### 13.6 Server wiring

`server/` registers the entry sequence as logged handlers — **314** `lobbyInit`, **64**/**79** `lobbyPage*` (log the `u16`; round R:64 also answers **S→C 72** when `LOBBY_ROSTER=page`, round S: also under `push` + the bare **S→C 316** refresh on stage-11 set changes, §13.13), **299** `lobbyFlag299`, **297** `lobbyHello297` (triggers `POST_LOBBY=id73` → push `id73 [u32 0]`), **66** `userQuery66` (round S: `PROFILE_73=auto` answers with the full §13.3 body), plus log-only **264**/**304**/**11**/**388**/**12** — behind `POST_LOBBY=none|id73` (default `none`). The invite pair **21**/**24** is wired behind `ROOM_INVITE=none|relay` (round R, §13.13). See [`server/README.md`](server/README.md).

### 13.7 Lobby-stage S→C catalog (`sub_4EC5C2`, L209304)

Dispatch chain (each level re-reads the id from cursor 0): **`CLobbyStage::sub_4EC5C2` → `CChatStage::sub_4D27EA` (L186877) → `CStage::sub_4E1393`** — lobby ids that `return` inside the first switch skip the rest; ids not listed there fall through (so the lobby also serves every `CStage` id, e.g. 64 → `sub_4BF108`). Reader helpers: `sub_7228C0`=u8, `sub_722920`=u16, `sub_722990`=u32, `sub_723680/7236A0`=str (masked u16 len + bytes); overrun → 0 (§5).

| id | handler | payload (after id) | semantics |
|----|---------|--------------------|-----------|
| **7** | `sub_4E75E8` | `u8 ok`; ok → `u8 channel, u32 ip, u32 port, u16 key` (port/key ≠ 0) | channel-connect result → stores info (`sub_6611CB`); if session-state allows → **client sends C→S 6** = `u8 count + count×{str, u32}` (session names/values); else "CantConnectChannel" box + VT+252(this,0) |
| **15** | `sub_4E7D9E` | none | **kick**: message box → close socket (`sub_62F929`) → `PostQuitMessage` |
| **24** | `sub_4EA384` | `u16, u32, str, [u8 if sub_621479()], str, [u8]` | invite/notice dialog — strings `ReceiveInvite` / `RoomDestroyed` / `ReceiveInviteExchange` (dispatch gate `sub_676ED8(dword_8D1AD0,7)==0`) |
| **28** | `sub_4EC102` | `u8 count`; ×count: `u8 kind` — kind0: `str, str, u16, u16×8` → `CEventNoticeDlg`; kind1: `str, u8, u8` → `CRecommendMapDlg` | dialog batch (event notice / recommend-map) |
| **31** | `sub_4E7C49` (VT+224) | `u8 mode` — 1 → practice dialog (or flag34 → `sub_6627D7`); 3 → PC-room dialog (flag64+session); else → `CStage::sub_4DD50A` = `u8 0 + str → message box` | practice/PC-room mode push |
| **64** | fall-through → `CStage::sub_4BF108` + lobby tail (UI refresh) | `count×{ u32, 16×u8 }` **until stream end** (no count field; loop `cursor < len`) | list fill (0xCC-byte entries, key + 16 u8s) + `CUserMap` display refresh |
| **70** | `sub_4E3246` | none | close UI (`this+3480`) + session state=0 |
| **78** | CStage fall-through → `sub_4DB48D` (L194799) | payload applied via `sub_6631B1` → `sub_649EB8` = `[u32 count, count×(u32 key, str value)]` (layout mapped round T, §13.14) | **lobby-state push**: the client replies **C→S 9 `[u32]`** (when obj+97==0, after `sub_62F001(mgr,1)`) + **C→S 82 `[empty]`**, and C→S 365 if flag25 (round G) |
| **82** | `sub_4E52D1` | `u8 code`; 0 → `u16 slot, u32 sessionId, u8 A, u8 B, u8 C` via strategy vt+16 (§13.9) | **create-room result**: 1 SameRoomExist, 2 NoEmptySlot, 3 CantCreateRoom, 4 NoAuthority, 5 InvalidGradeCreate, 6 InvalidLucciCreate, 7 InvalidGachaponCreate, 8 DontHaveTMItemCreate, 9 UserRejectCreateSession, 10 InvalidLevelCreate, 11 TournamentAlreadyStarted |
| **83** | `sub_4E5BAD` | `u8 code`; 0 → `u8 C, u16 slot, u8 B, u8 A` via strategy vt+24 + `sub_4E3FD9` (§13.9) | **join-room result**: 1 WrongPassword, 2 CantJoinRoom, 3 InvalidGrade, 4 InvalidLucci, 5 InvalidGachapon, 6 DontHaveTMItemJoin, 7 UserRejectJoinSession, 8 InvalidLevel |
| **84** | `sub_4E62D9` (L204560) | `u8 code`; 0 → `u16 slot, u32` (discarded — sessionId comes from the local slot) `, u8 B, u8 A` (→ `sub_62A785`/`sub_62B5CA`; then strategy vt+20 **only if the slot lookup succeeds** — missing slot → no transition, §13.9) | **quick-join result** — pairs with **C→S 77** any mode (§13.11): 2 CantFindEmptyRoom, 3–8 same join errors as 83 (3 InvalidGrade, 4 InvalidLucci, 5 InvalidGachapon, …) |
| **85** | `sub_4E37F7` (VT+372) → `sub_4E3583` | `u16 slot` + full slot body (below) | **slot full update** |
| **86** | `sub_4E51B3` (L203674) | `u8 code`; 0 → `NotValidRoomInfo` box; ≠0 → strategy **vt+28** = `sub_4F319F` (Normal, L214582): `8×{ u8 present; [present → u8, str, u16, u8, u8] } + u32` → `sub_494C27` per seat, trailing u32 → `sub_49472F`, then show `CRoomDetailInfoDialog` | **room-detail dialog** — pairs with **C→S 67** (`u16 roomNo, u32 sessionId`, §13.8); seat fields beyond presence/name and the trailing u32 are unnamed in the binary (round H; server knob `ROOM_DETAIL`) |
| **87** | `sub_4E3830` (VT+376) → `sub_4E368A` | `u16 slot` + variant body (below) | **slot update** (no u16 field; `+27=0`, `+30:=255` defaults) |
| **88** | `sub_4E5298` (VT+380) → `sub_4E4C7C` | `u16 slot, u32 must == slot.sessionId, u16 mask` + masked fields (below) | **slot incremental update** |
| **89** | `sub_4E3FA0` → `sub_4E3B2F` | `u16 slot, u32 must == slot.sessionId` | **slot clear** (valid flag → 0) |
| **90** | `sub_4E693D` | `u8 code`; 0 → `u16 slot, u32 sessionId` via strategy vt+52 → **stage 18** (§13.9) | create-variant result (UserRejectCreateSession / DontHaveTMItemCreate / CantCreateRoom / NoEmptySlot) |
| **100** | CStage fall-through → `sub_4DBE0A` (L195367) | `u16 stage` — only 11 or 20 | **stage directive**: `sub_62F96A(mgr, stage)` then the client replies **C→S 78** (lobby) or **C→S 368** (square — full sender map §13.16) — round G; **round Y ships the `[20]` branch behind `SQUARE_ENTRY=id100`, reply absorbed `squareArrival368`** |
| **110** | `sub_4F7693` via `CPrepareStagePractice::sub_4F79F4` switch (round BX; siblings `'i'`=105→VT+392, `'l'`=108→VT+376, `'m'`=109→VT+396) | `u8 slot, u16 val` — `sub_62A6DE(mgr, slot)` lookup, then `sub_62A409(mgr, slot, val, 0)` | prepare/practice slot update: if pending `this+2555==8` → cleared to 0, then VT+412(this, `==0`) notify |
| **12** | CStage `sub_65D0EF` / CGameStage `sub_5E9BA6` (round BX) | `u16 n, n×u8` — CStage: n must equal `this+2` else the rest is ignored; CGameStage: requires a non-empty `dword_8D606C+8` cache, resizes it to n, then loops n; each u8 → `sub_65CFDB(list, idx, v)` | **server-list status push**: the CGameStage path then opens `CSelectServerDlg` (id 120/121 per `sub_621489/621497`) — cancel / invalid index / same server / failed validation → **bare C→S 368**; a validated switch → `sub_4C1124` = **C→S 5** server-switch request `[u8 name-derived, u32 serverKey = sub_65D0AB, u16 when key5 (selection ? sub_663157(dword_8D1790) : 0)]` — also sent from `CSelectServerStage::sub_5D6BFE` (pending `this+5251` := 1; **answer = S→C 7** — resolved round BZ-cont, §13.19) |
| **196** | lobby tail | none | refresh session-name display (`sub_66249E` loop) |
| **208** | lobby tail | none (per-session status read from session list) | **guild-join result**: status 3 `UserBannedGuild`, 4 `GuildJoinSuccess2`, 5 `GuildWaitEndFail`, 6 `GuildReq7dayExpired`, 98 `GuildAcceptedButLimitOver` boxes (flag61 gate at end) |
| **239** | `sub_4EA2BC` | none | session-state UI action (`this+30668=1`, panel update `sub_4F3409`) |
| **241** | `sub_4EAF19` | `str, u32×7` | grade notice: `GradeNotice_InformGradeUp/Down` + `GradeNotice_InformLadderRank` boxes |
| **261** | `sub_4E2BDF` → `sub_577CA3` | `u8 ok` | shop-server connect result: 0 → "CannotConnectToShopServer" + VT+252(this,0); ok → state `this+12 := 0` → **sends C→S 37** shop session-list upload (round BZ-cont; §13.18) + `sub_4DAB2E(1)`; companion **C→S 321** fires inside 37's builder when shop-state `this+8 == 2` |
| **280** | CStage `sub_4DE88D` (dt) / CPrepareStage `sub_4F8A00` via `sub_5053AF` chain (`v4 = id−280`) — round BX | `u8 code` (both readers consume only this byte) | **operation result, stage-dependent**: prepare/slot pending answer — code 0 → `this+2555:=0` + VT+412 idle; CStage — code ≠0 → `sub_4DAB2E(1)` + session state **19**, code 0 → UserMarket path (`UMCannotConnectToUserMarket` lookup → `sub_47B181` box). Client also sends **C→S 280 bare** (no fields; `sub_618615`, fxstock/packagemap context) |
| **289** | `sub_4EA99E` | `str, u32 count, count×u32` | item-expired notice (`UMItemExpired1/2`) |
| **290** | `sub_4EAC8B` | `str, u32 count, count×{u32, u32}` | item-sold notice (`UMItemSold1`) |
| **299** | inline tail (flag30) → `sub_4E3128` | none | internal slot-state reset (config-gated) |
| **366** | `sub_4E3305` (lobby) / `sub_4DC046` (base) | none | `session+1516 = 1` flag — sibling of 365 (`:=2`) and 367 (`:= 0/3` via `sub_6214D7`) |
| **373** | `sub_4E789C` | `u8 mode`; mode1 → `u8 channel, u32 ip, u32 port, u16 key` (ip/port ≠ 0) | channel **(re)connect**: `sub_66132A` reset + `sub_6611CB` + `sub_661E9D` connect (sets `this+8061`); round BY: mode0 → `SquareErrCannotConnect` box, mode5 → `SquareErrServerNotActive`, other ≠0/1 → `SquareErrCannotConnect` — the square runs on its own server |

**`CGameSessionSlot` model** (RTTI L202170): 192-byte records in a vector at lobby+6760/6761; `sub_4E352E(this, idx)` = bounds-checked `begin + 192×idx`. Slot fields (dword offsets): `+2` str name, `+8` valid flag, `+17` u32 sessionId, `+18/+21/+24/+27/+33/+36/+39/+42` u8s, `+30` u16, `+45` u32.

- **id85 body** (`sub_4E3583`): `u16 slot` (read first by the wrapper `sub_4E37F7` = VT+372: bounds-check `sub_4E352E` → fill → `VT+392(this,1)` list-refresh notify) then `u32 sessionId(+17), str name(+2), u8(+18), u8(+21), u8(+27), u16(+30), u8(+33), u8(+36), u8(+39), u8(+24), u32(+45), u8(+42)` (valid flag `+8:=1` set implicitly, not on the wire).
  **Semantics from the join path** (C→S 76 builder L205152): join looks the slot up, requires `+8 valid`, reads `roomNo = +11 (byte44)` and `sessionId = +17 (byte68)`, and **opens the password dialog iff `+18 (byte72) ≠ 0`** — so `+18` is the *has-password* flag; a joinable no-password room pushes `0` there. `+30` is never read by join (id87 even resets it to 255), `+11`/`+14` are written at enter (`roomNo = index`), not on the id85 wire.
  **Joinable triple** (round E): `sub_4E3AC9` (L202445) returns true iff `valid(+8) ∧ u8(+33) < u8(+39) ∧ u8(+27)==0` — it drives the per-row join-button state (via `sub_4E41DC`), the list scan (`sub_4E4176`), and id24's RoomDestroyed gate. So `+27` = locked/in-progress, **`+33` = current member count, `+39` = capacity**; the reference server pushes real values (capacity is server policy, `DEFAULT_CAPACITY = 8` — the binary never reveals one).
- **id87 body** (`sub_4E368A`): `u32 sessionId(+17), str name(+2), u8(+18), u8(+21), u8(+33), u8(+36), u8(+39), u8(+24), u32(+45), u8(+42)` — **6 u8s** between str and u32; `+27:=0` and `+30:=255` are fixed locally (not read).
- **id88 body** (`sub_4E4C7C`): after `u32 sessionId` (must match or packet is dropped): `u16 mask`, then in code order for each set bit — b0 `u8(+27)`, b1 `u16(+30)+u32(+45)`, b2 `u8(+33)`, b3 `u8(+36)`, b4 `u8(+39)`, b6 `u8(+18)`, b5 `str` (name), b7 `u8(+42)`, b8 `str + u8(+18) + u8(+24) + u8(+21)`.
- **id89 body**: nothing after the matched `u32` — invalidates the slot.

**Evidenced triggers (round E)** — the reference server fires only what the mapped flows show:
- **85**: full slot refresh — lobby entry (server-driven list fill, one per known room) and create (new slot to peers); now carries `+33 members` / `+39 capacity` so `sub_4E3AC9` enables the join button.
- **88**: partial update — only mask **`0x004`** (`u8 +33` members) has an evidenced trigger: after a successful **76 join** (stage is already 12 → the joiner is excluded), after a **77 leave** (leaver already back at 11 → included), and on **disconnect-vacate** (drop path). The other mask bits have no evidenced server trigger in the mapped flows.
- **89**: `u16 slot, u32 sid` clear — fired when a room is **deleted**: the last member's 77 leave or the last member's connection drop (same `vacate` path). Peers re-list on re-entry (§13.10).
- **87**: no distinct trigger evidenced — 85 covers every full update (round BX re-check: the client's game-wire room-op set is exactly {75 create, 76 join, 77 leave-mode, 78 lobby-arrival, 67 detail, 21 invite, 71 user-select} — there is no rename/password-edit C→S; `CNMCRChangeRoomInfoFunc` (L12080, opcode 45060) is chat-module wire, not the game server's)

All four are gated by `ROOM_LIST≠none` (knob paragraph below).

**Reference-server note**: none of these are required for the client to *render* the lobby (it builds the empty UI in enter); they are progressive pushes. The room/join result codes (82/83/84/90) and slot updates (85/87/88/89) are the core of the room-list feature. Pushing id7/id373 hands the client a channel ip:port — it will **open a second connection** there (and answer with C→S 6), so a single-connection reference server should not send them.

**Reference-server knob**: `ROOM_LIST=none|single|multi` (default `none`) — controls room-list **visibility**: `none` = no id85 traffic at all (creates still register); `single`/`multi` = **seed size** 1/3 — on the first lobby entry (C→S 11, the enter sequence's last step, by which the slot vector is sized) the registry seeds open rooms (slot 0 named `ROOM_NAME` / slots 0..2 named `` `${ROOM_NAME} ${slot}` ``, sessionIds from a monotonic counter), and **every** entry then pushes one S→C 85 per known room in slot order (+18 password flag = 1 for password rooms). A create with the knob on also broadcasts its new slot to lobby peers. Combined with `ROOM_JOIN=success` this closes the loop: list entry → click join (76) → validated 83 → stage 12. Byte-exact builders for **85/87/88/89** (incl. 88's mask and code-order emission b6-before-b5, and 89's sessionId guard) ship in `server/src/protocol/roomPushes.ts` with codec tests. **Triggers wired (round E)**: entry/create → 85 (with `+33 members` / `+39 capacity=8`), member change → 88 mask `0x004` (join / 77-leave / disconnect-vacate, ordered around the stage transition so the actor is excluded or included correctly), room deletion → 89 — all gated by the knob. **87 has no distinct evidenced trigger** (85 covers every full update); the remaining 88 mask bits (name/password/locked) have no evidenced server trigger.

### 13.8 Lobby C→S room operations (request side of §13.7)

| id | payload | sent by | pairs with |
|----|---------|---------|-----------|
| **75** | per-site variants, e.g. L212812: `u8, str, str, u8, u8, u8, u8, u8, str, u8, u8, u8` (write helpers: `A40`=u8/1-byte, `AD0`=str, `A80`=u32/4-byte, `A60`=u16/2-byte — widths confirmed from `sub_7213F0/721480/721510`) | room-manager methods at lobby+10196: `sub_4F0D01` (L212786), `sub_4F165D` (L213254), `sub_4F22C1` (L213873), `sub_4F3409` (L214689 — also invoked by **S→C 239**, i.e. server-triggered create) — none are vtable entries and none carry RTTI comments, so **which sender a given client mode uses is undetermined** (round K: the server no longer needs to know — `create75.ts` detects the strategy from the shape) | S→C **82** / **90** (create results) |
| **76** | dialog path (`sub_4E6C69`, L205152): `u16 (slot+44), u32 sessionId (slot+68), [u8 1 if sub_621479()], str password, u8 sessionCount, then per-session bytes (config-gated loop)` — **invite-accept path (L208003) differs**: `u16, u32, u8 0, u8 sessionCount, loop` — **no password str at all** | `sub_4E6C69(this, slotIdx, password)` (L205078) — password from param or `CSessionPasswdDlg`; invite variant is sent from inside the **S→C 24** handler (accept invite) | S→C **83** / **84** (join results) |
| **77** | `u8 sessionCount, count×u8 (byte run from sub_4E865F), u8 mode` (mode = flag61 ? registry `dword_8D1ACC+340` ∈ **0..7 picker enum** : (a2 ? 2 : 8) → **8 = AutoJoin, 2 = QuickJoin**, rounds G/M) | `sub_4E86E4(this, a2)` (L206437) — the **only** 77 builder in the binary; its four callers are all quick-join: lobby command **2012** AutoJoin (`a2=nullptr`, L210173), command **2015** QuickJoin-MM (`a2=1`, L210199), the `CSelectAutoJoinTypeDlg` item-activate (L136658), and **S→C 239**'s pending-quickjoin branch (L207737); gated `this+7667 != 0 ∧ this+7342 == 0`; ends with VT+252(this,1) | **S→C 84** quick-join result (§13.11, knob `ROOM_QUICKJOIN`); with the knob off the reference server keeps the legacy model — answer **S→C 156** (empty; CGameStage table → `sub_518501` → `sub_62F96A(11)`, tracker → stage 11, knob `ROOM_LEAVE=none\|id156`). **Round G correction**: the client's own room-leave does **not** send 77 — it sends **C→S 78** (below) |
| **78** | *(no fields — bare)* | `sub_62F476()` (L495896): `CSendPacket id=78` + direct `sub_5FDCA3`, called on **every stage→11 arrival** — S→C 156's handler (`sub_518501`, L248434), `CChattingStage::sub_4D35F6` (L187839), `CExchangeStage::sub_5C2F38` (L400143), the S→C 100 directive's lobby branch, and `sub_62D230` (L494025) | **lobby-arrival sync / implicit room-leave**: the server treats 78 as "this connection is back in the lobby" → vacate any membership and broadcast 88/89 (knob-gated) — it is the real client's only leave signal (round G; server handler `lobbyArrival78`, gate [11,12] because the tracker may still read 12) |
| **67** | `u16 roomNo, u32 sessionId` (direct `sub_5FDCA3`) | two senders, same body: lobby command **2600+i** room-detail (`sub_4E3EEB`, L202648 — slot lookup, roomNo in range, name non-empty, `sub_4E3D63` gate) and the row action in **`sub_4E70F2`** (L205509, `EnterValidRoomNo` on a bad row) | **room-detail request** → S→C **86** (invalid slot/sid → `86 [u8 0]` NotValidRoomInfo; knob `ROOM_DETAIL`, round H; server gate `[11]`) |
| **87** | `u8 (row<<4)\|action` — action = `((stateHi&0x1F)+10)%9` ∈ 0..8 | **CSlotStage row action** `sub_4D9FBE` (L193339) via `sub_4DA318` (L193536: selected row `sub_62F67C(dword_8D1AC0)` → `sub_62BECD` map → packed); latch `this+2550==0` → **6** after send (reset when `sub_62BEE3(mgr,row)≠0`) | absorbed `registerAbsorb` gates `[12,16,18]`; reply rule (S→C 87 slot update?) capture-blocked — round BY |
| **88** | `u8 row, u8 value` | `sub_4DA048` (L193365), three callers: 3528-record row action (L188497), shared virtual `CSlotStage::sub_4DA282` (L193482, also virtual on CChattingStage/CExchangeStage), selected-row (L193641 `v6 % v7`); latch → **5**; post-send local store `sub_676B16(dword_8D1AD0, a, b)` | absorbed gates `[12,16,18]`; reply (S→C 88 mask push?) capture-blocked — round BY |
| **90** | `u8 (row<<4)\|flag` | two senders: `sub_4DA0C5` (L193389, name-less row click through `sub_4D79CE` L191242, needs `sub_62C6C5(mgr)≠0`, latch → **2**) and `CNormalLobbyStrategy` twin `sub_4F975D` (L219979, latch `this+2555` → **2** then vt+412(this,0); caller L228098); rows = control-ids **3400+** over `CChattingStage`'s 3528-byte record list (`this+2551`, count `this+2549`); a name-present row opens a dialog instead | absorbed gates `[12,16,18]`; pairs with S→C 90 (vt+52 → stage 18) but which code the real server returns is capture-blocked — round BY |

Full per-site write sequences: `notes_send_sites.txt` (IDs 75/76/77). The room-manager object (lobby+10196) both sends 75 and reads the success continuations of 82/83 — it is the hub of the room feature.

**Reference-server note**: the three 76 senders collapse into three wire shapes — normal dialog (L205152/L433690 with `sub_621479()` false), exchange dialog (same builders with the flag byte `u8 1`), and exchange invite-accept (L208003, `u8 0`, no str). `server/src/protocol/join76.ts` discriminates them by trying each shape and requiring exact consumption (the payload reader throws on overrun), logging which one matched.

### 13.9 Room success payloads & the lobby strategy (closes §13.7/§13.8)

**Lobby strategy object** (member at lobby+10196, built by `sub_4E280E`, L201196): selected by the **mode byte** = `sub_62132B()` = `sub_4C123F(server-list, channel)` — the **`flag` byte of the `.ssd` entry** the channel came from (our `SERVER_LIST=self` writes `flag=0` → normal):

| mode | strategy | size |
|------|----------|------|
| 128 (`sub_621479`) | `CExchangeLobbyStrategy` | 0x1C |
| 43–71 (`sub_62136D`) | `CLadderLobbyStrategy` | 0x90 |
| `sub_6214C9 ∨ sub_6214D7` | `CSpecialTournamentLobbyStrategy` | 0x90 |
| 78 (`sub_621351`) | `CMissionLobbyStrategy` | 0x90 |
| otherwise | **`CNormalLobbyStrategy`** (vftable `0x8099D4`) | 0x90 |

The id82/83/84/90 **success** branches dispatch into the strategy (vtable slots): `vt+16` create, `vt+20` quick-join, `vt+24` join, `vt+52` special-create. `CNormalLobbyStrategy`'s four success methods (each ends with `sub_62F96A(dword_8D1AC0, stage)`):

| result | wire payload (after id, code=0) | strategy method | transition |
|--------|--------------------------------|-----------------|------------|
| **82 create success** | `u16 slot, u32 sessionId, u8 A, u8 B, u8 C` — A→`sub_62B5CA`, B→`sub_62A785` (15 = special), C→`sub_62A5B7` | `sub_4F2EA6` (vt+16, L214489) | **stage 12** |
| **83 join success** | `u8 C, u16 slot, u8 B, u8 A` (vt+24 `sub_4F2C4B` reads C; then `sub_4E3FD9` reads slot/B/A — slot lookup is best-effort: missing slot still transitions) | `sub_4F2C4B` + `sub_4E3FD9` (L214348/L202677) | **stage 12** |
| **84 quick-join success** | `u16 slot, u32, u8, u8` (read in `sub_4E62D9` case0 before dispatch; the u32 is consumed but **discarded** — sessionId comes from the local slot) | `sub_4F2C2E` (vt+20, no reads) — **only called when the slot lookup succeeds**; missing slot → no state setup and **no stage transition** | **stage 12** (slot found only) |
| **90 special-create success** | `u16 slot, u32 sessionId`; hardcodes `A=0, B=15, 62A750=1, 62B5E0=1` | `sub_4F2C80` (vt+52, L214360) | **stage 18** |

Failures (code ≠ 0) only show the message box — no further fields (§13.7 rows 82/83/84/90).

**Other strategies override these methods — the layouts above are `CNormalLobbyStrategy`-specific** (vtables: Exchange `0x80985C`, Ladder `0x8098C4`, Mission `0x80998C`, Tournament `0x809A1C`):

| strategy | vt+16 (82) | vt+20 (84) | vt+24 (83) | vt+52 (90) |
|----------|-----------|-----------|-----------|-----------|
| Normal | `sub_4F2EA6` (table above) | `sub_4F2C2E` | `sub_4F2C4B` (reads u8) | `sub_4F2C80` → stage 18 |
| Ladder | `0x4F15CF` (not dumped) | `0x4F15AF` | `sub_4F15BF` — **reads nothing**, → stage 12 | `0x4F2061` = `ret 4` **no-op** |
| Mission | `0x4F2233` | `0x4F21FB` | `sub_4F220B` — reads u8, → stage 12 | `0x4F2061` **no-op** |
| Tournament | `0x4F3ED2` | `0x4F3EB2` | `sub_4F3EC2` — **reads nothing**, → stage 12 | `0x4F2061` **no-op** |
| Exchange | `0x4F0C5D` | `0x4F0B56` | `sub_4F0B66` — reads u8 → **stage 16 if ≠0 else 17** (not 12!) | `0x4F2061` **no-op** |

Consequences: (a) the leading `u8` of the 83-success body exists only for Normal/Mission/Exchange — Ladder/Tournament clients would misalign on a Normal-shaped body (and vice versa); (b) id90 success only transitions on Normal; (c) `sub_4E3FD9`'s `u16 slot, u8, u8` tail runs for **every** strategy after vt+24.

> **Round-K correction (framing)** — the tables above say "after id, code=0": the `u8 code` byte **is** on the wire, read by the shared handlers before they dispatch to the strategy (`sub_4E52D1` → vt+16, `sub_4E5BAD` → vt+24 + tail, `sub_4E62D9` → body, `sub_4E51B3` → vt+28 — all call `sub_7228C0` first; the83 handler reads it from the *same frame slot as the id reader*). The reference server originally omitted this byte on **82/83 success** (84/86 already had it): a client then read the slot's low byte as the code, so only slot 0 worked — the shifted fields all landed on zeros by coincidence — and slot ≥ 1 raised an error box / stored a wrong slot. Fixed in round K: 82/83 success = `[u8 0][strategy body]`, fail stays `[u8 code≠0]` (evidence: `notes_strategy_75_83.txt` §A; tests updated).

**Round-K strategy resolution (no new knob)** — `SERVER_LIST=self` writes `.ssd` flag 0 → Normal, but a client on a non-normal channel (own `.ssd`, `SERVER_LIST=noop`) parses with the matching strategy. The server now detects it instead of assuming Normal: `server/src/protocol/create75.ts` parses all five75 shapes by exact consumption (order: normal `u32==1` → mission `u8 0 + u32 0` → tournament `u8 1 + u32 0` → ladder → exchangeMain `b0==1` → exchangeElse `b0==0`; ladder↔tournament are value-indistinguishable but byte-identical in reply), stores it on the room (`Room.strategy` + `exchangeFlag`), and the success replies follow it: **82** = Normal5-field / L·M·T 3-field (`u16, u32, u8 A`) / Exchange `u8 flag, u16, u32` (flag → stage 16/17); **83** = request shape first (dialogExchange/inviteExchange are definitive Exchange signals → flag echoed: 1 → 16, 0 → 17), else the room's strategy (L·T tail-only, M/N `u8 C` + tail, exchange room via dialog → create flag); **84** body is shared (handler reads it) but the stage mirrors the room (exchange → 16); **86** writes 12 seats for exchange rooms (Exchange's vt+28 `sub_4F0EB2` loops 12, same per-seat helpers) vs 8 otherwise. Channels segregate strategies in practice, so the joining client's own strategy matches the room's.

**C→S 76 (join) — full payload** (dialog path, normal mode; mode 128 inserts one `u8 1` after the sessionId):

```
u16 roomNo (slot byte+44);  u32 sessionId (slot byte+68);
[str password]   // empty string when the room has none (client opens CSessionPasswdDlg when slot+72 set)
u8  count (= session-list size; 0 right after login)
count × u8       // per-session mode byte: 12 if (sub_4E3974 ∧ mode128) else sub_676E91(...)
```

**Variant — invite-accept join (L208003, no password str)**: `u16 roomNo, u32 sessionId, u8 0, u8 count, count×u8` — a parser that unconditionally reads a `str` after the u32 will desync on this variant (unreachable unless the server itself sends an id24 invite).

Grade-gate failure sends nothing (shows `InvalidGradeJoin` instead). **C→S 77**: `u8 count, count×u8, u8 mode` (mode = flag61 ? registry : (a2 ? 2 : 8)).

**Reference-server knob**: `ROOM_JOIN=none|success|fail` (default `none`) — answers C→S 76 with S→C 83. The request parser (`server/src/protocol/join76.ts`) matches all three §13.8 shapes (dialog / exchange-dialog / exchange-invite) by exact consumption; an unrecognized payload is warned and dropped. Under `success` the answer is **validated against the room registry** (`server/src/rooms.ts`): roomNo = slot must exist and a password-protected room must match the sent password (open rooms ignore it) → `u8 0, u16 slot, u8 0, u8 0` → client transitions to **stage 12**; otherwise `u8 2` = `CantJoinRoom` (stage unchanged). `fail` always answers `u8 2`. C→S 75/77: `ROOM_CREATE=success` registers the room (lowest free slot, monotonic sessionId) and answers 82 with the real slot/sessionId; `ROOM_LEAVE=id156` vacates membership (room deleted when empty).

### 13.10 Slot vector sizing, per-strategy create (75) & non-Normal success bodies

**Slot vector sizing (closes §11 "Slot vector sizing")** — the vector at lobby+6760 is **empty in the ctor** (`sub_4E4457` L211073 = zero-init) and resized **during enter**:

- `*(lobby + 27036) = sub_62136D() ? 1049 : 560` (L212093) — **560 slots normally, 1049 in ladder mode (43–71)**; the count lives at byte27036 (dword6759), separate from the vector.
- `sub_4EDA7D(vector, count, tmpSlot)` (L212096) = `resize(count)` (fill with `CGameSessionSlot` ctor).
- Then for every i ∈ [0, count): `roomNo (byte+44) := i`, `valid (+8) := 0`, `sessionId (+68) := 0` (L212103–212115).

So a fresh lobby has **slots 0..559 (or 0..1048) addressable** — an id85 push for any index in that range passes `sub_4E352E`'s bounds check. (roomNo = the slot's own index at enter.)

**C→S 75 — per-strategy senders & layouts (closes §13.8 "which sender")** — the six senders (five strategy create methods + the square-stage variant; Exchange has two build sites) are **per-strategy create methods**, each called from that strategy's own virtual (RTTI-verified call sites):

| strategy | sender (site) | called from | wire layout (write order) |
|----------|---------------|-------------|---------------------------|
| **Normal** | `sub_4F3409` (L214717) | `CNormalLobbyStrategy::sub_4F3967` (vt+12) and id239 handler `sub_4EA2BC` (L207728) | `str name, str #2 (likely password), u8 a4, u8 count (= session-list size), count×u8 (per-session modes, same rule as 76), u8 a5, u32 (buffer size, = 1)` |
| Ladder | `sub_4F165D` (L213277) | `CLadderLobbyStrategy::sub_4F18D1` | `str, str, u8, u8, u8(=12), u8, u32` |
| Mission | `sub_4F22C1` (L213894) | `CMissionLobbyStrategy::sub_4F250F` | `str, str, u8, u8, u8(=12), u8, u8 0, u32 0` |
| Tournament | `sub_4F3F60` (L215293) | (Tournament block, after ctor L215154) | `str, str, u8 1, u8, u8(=12), u8, u32 0` |
| Exchange | `sub_4F0D01` (L212812/L212834) | `CExchangeLobbyStrategy::sub_4F0FC8` | main: `u8, str, str, u8, u8(=12), u8, u8`; else-branch: `u8 0, str, u8, u8(=12), u8` |
| (square-stage) | `sub_5EE727` (L435194) | other stage | `str, str, u8 1, u8, N×u8, u8 0, u32` (Normal-shaped) |

The count byte of the **Normal** layout equals the loop length (`sub_4F3384` emits exactly one byte per session), so it is self-describing. Our `ROOM_CREATE` parser assumes the **Normal** shape (pairs with `SERVER_LIST=self` flag=0).

**Non-Normal success bodies (closes §11 "Room success layouts")** — all vt+16/vt+20/vt+24 of the five strategies are now dumped:

| result | Normal | Ladder / Mission / Tournament | Exchange |
|--------|--------|-------------------------------|----------|
| **82** (vt+16) | `u16 slot, u32 sessionId, u8, u8, u8` → stage 12 | **`u16 slot, u32 sessionId, u8`** (3 fields; 62A785:=0 locally) → stage 12 | **`u8 flag, u16 slot, u32 sessionId`** (leading u8, different order; 62B5CA:=0, 62A785:=0) → flag≠0 ? **stage 16** : **stage 17** |
| **84** (vt+20) | no reads → stage 12 (slot-found only) | no reads → stage 12 (slot-found only) | no reads → **stage 16** (slot-found only) |
| **83** (vt+24) | reads `u8` → stage 12 (+ `sub_4E3FD9` tail) | Ladder/Tournament: **no reads** → 12; Mission: reads `u8` → 12 (+ tail) | reads `u8` → 16/17 (+ tail) |
| **90** (vt+52) | `u16 slot, u32 sessionId` → stage 18 | `ret 4` **no-op** (no transition) | `ret 4` **no-op** |

The `sub_4E3FD9` tail (`u16 slot, u8, u8` after vt+24) runs for every strategy. vt+20's slot-found condition is in the **id84 handler** (L204626), so it applies to all strategies.

Round K implements these non-Normal layouts server-side: the75 parser detects the strategy (§13.9), the registry stores it per room, and82/83/84/86 replies + stage targets follow it — closing the "non-Normal strategy layouts for 75/82/83" gap from server/README's not-yet list. S→C 90 (vt+52, Normal-only → stage 18) still has no evidenced server trigger and is not sent.

### 13.11 Lobby command map, quick-join & lobby-arrival sync (round G)

**Command dispatcher** — `CLobbyStage::sub_4ED5BF` (L210155, `switch` on the command id):

| cmd | hex | action | wire effect |
|-----|-----|--------|-------------|
| 2010 | 0x7DA | `sub_4E46B8` (show-all list refresh) | none (local) |
| 2011 | 0x7DB | strategy `vt+368(this, 0)` — Create (NM) | **C→S 75** |
| **2012** | 0x7DC | `sub_4E86E4(this, nullptr)` — **AutoJoin** | **C→S 77 mode 8** (flag61 on → registry 0..7) |
| 2013 | 0x7DD | open `CSelectAutoJoinTypeDlg` (autojoin type picker) | none until OK → 77 |
| 2014 | 0x7DE | strategy `vt+368(this, 1)` — Create (MM) | **C→S 75** |
| **2015** | 0x7DF | `sub_4E86E4(this, 1)` — **QuickJoin** | **C→S 77 mode 2** (flag61 on → registry 0..7) |
| 2016/2017 | 0x7E0/1 | list nav (`vt+392`, gated on obj+30668) | none |
| 2018 | 0x7E2 | `sub_4E2AAC` practice | — |
| 2019/2020 | 0x7E3/4 | `sub_4E30D4` / `sub_4E30FE` | — |
| 2025/2026 | 0x7E9/A | `sub_4E2AE0` / `sub_4ECFEC` | — |
| 2500+i (i≤5) | | `sub_4E85E4(this, i)` — **join room row i**: slot lookup → `sub_4E3AC9` joinable gate (or `sub_676ED8(…,1)` override) → `sub_4E6C69(slot, nullptr)` | **C→S 76** (pwd dialog if +18≠0) |
| 2600+i (i≤5) | | `sub_4E3EEB(this, i)` — room-detail: slot lookup + gates | **C→S 67** `[u16 roomNo, u32 sessionId]` (§13.8; pairs S→C 86) |
| 2700+i (i≤1) | | `sub_4E3128(this, i)` (299-family reset) | — |

**Quick-join flow** (evidence: `sub_4E86E4` L206437 is the *only* C→S 77 builder; its four callers are exactly the autojoin paths):

```
lobby cmd 2012 (mode 8) ─┐
lobby cmd 2015 (mode 2) ─┼→ C→S 77 [u8 count, bytes, u8 mode] → server
autojoin dialog OK ──────┘        ├─ ROOM_QUICKJOIN=success → lowest empty pwd-less room
S→C 239 pending branch ───────────┤    → member + stage 12 + S→C 84 [0, u16 slot, u32, u8 0, u8 0]
                                  │    (+ id88 members broadcast, joiner excluded)
                                  ├─ none open / knob=fail → S→C 84 [u8 2] CantFindEmptyRoom
                                  └─ knob=none → legacy ROOM_LEAVE=id156 path (binding model)
```

**Leave flows** (round-G correction — the client never sends 77 to leave):

- **Client-initiated**: in-room command → `CGameStage` → `sub_518501` runs **locally** (stage 11) and its tail sends **C→S 78** (bare). The server's `lobbyArrival78` handler (gate `[11,12]` — the tracker may still read 12) vacates membership and broadcasts 88/89 (gated by `ROOM_LIST≠none`).
- **Server-initiated**: push **S→C 156** (empty) → `sub_518501` → stage 11 + client replies **C→S 78** (vacate is a no-op if already vacated).

**Stage directives & lobby-state replies**:

- **S→C 100** `[u16 stage]` (11|20) → `sub_62F96A(mgr, stage)` then reply **C→S 78** (lobby) or **C→S 368** (square).
- **S→C 78** (payload via `sub_6631B1` → `sub_649EB8`, layout mapped round T §13.14: `[u32 count, count×(u32,str)]`) → client replies **C→S 9 `[u32]`** (obj+97==0 path) + **C→S 82 `[empty]`** (+ C→S 365 if flag25).
- **C→S 78/82/9** are therefore arrival/ack traffic — the reference server logs them (78 additionally vacates) and does not answer 78/82.

**Mode byte (round M)** — `sub_4E86E4`'s `mode = flag61 ? dword_8D1ACC+340 : (a2 ? 2 : 8)`:

| flag61 | values | evidence |
|--------|--------|----------|
| off (default) | `8` = cmd2012 AutoJoin (`a2=nullptr`), `2` = cmd2015 QuickJoin (`a2=1`) | `sub_4E86E4` L206437 |
| on | **0..7** — the autojoin-type picker registry (`dword_8D1ACC+340`), written by `CSelectAutoJoinTypeDlg::sub_4952E4` item-activate (L136646) | range-checked by `CPlayGameDlg::sub_5F318A` switch(0..7) |

Picker enum (labels from `sub_495E96`'s string-table keys): **0** `CreateDlgGameTypeAll`, **1** `…Default`, **2** `…NpcBattle`, **3** `…AIBattle`, **4** `…Rehab`, **5** `…Hedgehog`, **6** `…FlagHunt`, **7** `…TimeBomb`. The picker's item-activate at stage 11 writes the registry then auto-fires `sub_4E86E4` immediately (L136658). **Any mode is the quick-join request** — the only 77 builder is the quick-join family — so the reference server quick-joins on every mode when `ROOM_QUICKJOIN≠none`; the mode byte itself is a game-type filter hint with **no room-side type field in the mapped wire model** (a real filter would need a capture).

**Square counterpart — C→S 391** `[u8 mode]` (round M): `sub_5E9A2E` (L431383) sends the **same registry byte** with a once-flag (`this+3053`); senders = square button 6001 (`sub_5ED03F` L434226) and the type picker at stage 20 (`sub_4952E4` L136669). Reply resolved round BY → **S→C 375/376 `[u8]`** (both handlers `sub_5ECE69`/`sub_5ECF54` clear `this+3053`; code0 → `NoEmptySlot`/`CantFindEmptyRoom` box, code ≠0 → `sub_62A854`/`sub_62A868` + vt+296 enter) — shipped behind `SQUARE_AUTOJOIN_REPLY=none|375|376` (default `none`; the id-selection rule is capture-blocked). Absorb `squareAutoJoin391`, ungated (settled round M — senders are stage-20 UI, but the absorb predates the square-entry mapping).

**Server knobs**: `ROOM_QUICKJOIN=none|success|fail` (any 77 mode → 84), `ROOM_LEAVE=none|id156` (legacy 77 path), `ROOM_LIST` gates the 78-triggered 88/89 broadcasts, `ROOM_DETAIL=none|success|fail` (67 → 86, §13.8).

### 13.12 Slot-stage side-protocol — C→S 85–104 (round J)

The in-room client also builds a rate-limited (`sub_661042`, 200 ms) family of
C→S packets through the **CSlotStage** hierarchy. All build sites were dumped to
[`notes_slotstage_85_104.txt`](notes_slotstage_85_104.txt); every sender sets
optimistic local state (`this+2550/2555` pending flags) and **no client-side wait
evidences a response** — the reference server therefore absorbs them (parse +
validate + log; handler names `slotStageNN`, no knob).

**Stage factory `sub_63394B` (L499699)** — which class serves which stage number
(vftable writes verified):

| stage | class | notes |
|-------|-------|-------|
| 1 | `CLoginStage` (bit4 off, 0x1ACC) / `CLoginStageChina` (bit4 on, 0x9B04) | two ctors: L412084 / L408357 |
| 11 | `CLobbyStage` | 0x7DF8 (§13) |
| **12** | **`CPrepareStage`** | 0x9B30 — Normal create/join/quick-join land here (§13.10) |
| 13 | `CGameStage` | in-match |
| **16** | **`CChattingStage`** | Exchange create/join land here (§13.10) |
| **17** | **`CExchangeStage`** | Exchange flag≠0 variant |
| **18** | **`CPrepareStagePractice`** | `CPrepareStage` subclass — special-create (id90) lands here |
| 20 | `CSquareStage` | gated config bit36 |

**Catalog** (shape = bytes after the id; stages = evidenced sender stages):

| id | shape | stages | senders / notes |
|----|-------|--------|-----------------|
| 85 | `[u8]` **or** `[u8, u32]` | 12, 16, 18 | chatting `sub_4D3A76` (L188103, v = 0/1 state probe, may instead bail to stage 11 + C→S 78) / prepare `sub_4FCF18` (L222902, appends `dword_9192AC+136`) |
| 86 | `[u16]` **or** `[u16, u32]` | 12, 16, 18 | `sub_4D3BA3` (L188130) / `sub_4F9562` (L219892, appends `sub_50B00C(dword_8D18A8)`) |
| 87 | `[u8]` packed `a3&0xF \| 16*a2` | 12, 16, 18 | `sub_4D9FBE` (L193348) / `sub_4F95F2` (L219921) |
| 88 | `[u8, u8]` | 12, 16, 18 | `sub_4DA048` (L193372) / `sub_4F7327` (L217991) / `sub_4F9697` (L219955) |
| 89 | `[u8×4]` | 12, 18 | `CPrepareStrategyAIBattle`/`CPrepareStrategyTutorial` command handlers (L229451/229885/231389/231515, cmds 3400/4000/4008/4100 families) |
| 90 | `[u8]` packed (as 87) | 12, 16, 18 | `sub_4DA0C5` (L193396) / `sub_4F975D` (L219987) |
| 91 | `[u32, u8]` | 12, 16, 18 | `sub_4D69C8` (L190525) / `sub_5031B5` (L227419); u32 = `sub_62A5DF(slot, …)` slot key |
| 92 | `[u32, u8]` | 12, 16, 18 | `sub_4D6180` (L190105) / `sub_502AE6` (L227080) |
| 93 | `[u32]` | 12, 18 | **start-game request** — grade gate `sub_6213C4` (else `InvalidGradeToStart` box), `this+2555:=3` pending; u32 = `dword_9192AC+136`; caller `CPrepareStagePractice::sub_4F7D9B` (L218480) + prepare paths (L227676/L228033) |
| 94 | `[str]` | 12, 16, 17, 18 | `CChattingStage::sub_4D6F47` (L191182) / `CPrepareStage::sub_5034D7` (L227949) / `CExchangeStage::sub_5C779E` (L403940) |
| 95 | `[u8, u8, u8, u16]` | 12, 13, 16, 17, 18 | item-box action (`CItemBoxOwner` mixin): slot-stage pair (L187933/L220676) + `CGameStage` (L249545/L252082/L252586) + `CExchangeStage` (L400352) |
| 96 | `[u8, u8]` | 18 | only caller `CPrepareStagePractice::sub_4F7991` (cmds 3600/3700, L218267/218272) |
| 97 | `[str]` | 16 | `sub_4CF61D` (L184649), chatting family only |
| 98 | `[u8]` | any | shared helper `sub_4DAB2E(a1)` (L193977) — callers: stage-base (L197788), guild (L340129), shop (L350745/L422662); also invoked by S→C 261's ok path (§13.7) |
| 99 | `[u8 slot, u16 count, count×{u32,u32,u32}]` | 16 | `sub_4D4213` (L188504) — chatting slot records (3528-byte rows at `this+2551`) |
| 100 | mode 2/5: `[u8 mode]`; mode 3: `[u8 3, u32 price, u8 count, count×(u32 key, 16B blob)]` | 17 | `CExchangeStage::sub_5C37AD` (L400594): modes — 2 = dialog cancel (also prepare-state 3/4 action), 3 = submit (`sub_5C40B6` L401076: element[5] ≥10000 else client-side box; empty offer → "PleaseAddItems"), 5 = dialog OK (`sub_5C38E3`). Mode-3 tail via `sub_5C8912` L404638 → `sub_64E4AD` L524034 on the CSendPacket cursor-vt (vtable @0x818EB4 decoded from CA.exe): vt+40 = u32 price, vt+32 = u8 record count ((end−begin)/36), per record vt+40 u32 key (record[+8]) + vt+56 16 chunk-masked bytes (record[+16..+31]) — memory stride 36 but only 20 B/record on the wire; byte-exact EOF |
| **83** (C→S) | `[str, str]` or `[str, str, u8, u8]` | 12, 18 | **opposite-direction id reuse** (round N): prepare-stage command **2995** — `CPrepareStage::sub_503F26` case `0xBBB` (L228071; also `CPrepareStagePractice` L228236), selection-gated (`sub_62C6C5`) → `sub_502974` picks the builder by channel flag `sub_62132B()`: **43..71** → `sub_4FDEBA` `[str,str]`, **78** → `sub_4FFC8D` `[str,str,u8,u8]`, **else (incl. our flag 0)** → `sub_4FF6D0` `[str,str,u8,u8]` (CCreateDlg name+pwd fields, first string registry-saved). Pending flag `this+2555` matches the slot-stage family; response not evidenced → absorbed as `prepareCmd83` (L223732, L223777, L224869). **Round BX — pending-clear path identified**: S→C **280** `[u8 code]` (`sub_4F8A00` via `CPrepareStage::sub_5053AF` chain `id−280`, code 0 → `this+2555:=0` + VT+412 idle; §8 table) and S→C **110** `[u8,u16]` for the `==8` state (`sub_4F7693`); local slot-lookup success (`sub_4F749F`, `v7≥0`) also clears. Whether the TW server actually answers 280/110 to create-room remains capture-open → **shipped behind `PREPARE_CLEAR=none|280`** (default none; `280` pushes S→C 280 `[u8 0]` after every parsed prepareCmd83 — round BZ-cont wave 2) |
| 101 | `[str]` | 17 | `sub_5C42F1` (L401140) |
| 103 | `[u8, u8]` | any | `CMyPageDialog::sub_593DFD` button (L363262) — dialog singleton opens from an S→C push on many stages → ungated |
| 104 | `[u16 roomNo, u32 sessionId, u8 idx]` | 11 | `CAdminPopupDlg` row action (`sub_4E1F86` L200716 → `sub_4E1D7C` L200512); the popup is built by the lobby room-row action `sub_4E3DBD` (L202577) → gate `[11]` |

Malformed shapes (overrun / trailing bytes) warn and keep the connection alive
(same policy as the 76 parser — an uncaught `PayloadError` would hit
`Connection.feed`'s catch and drop the socket). All parses are strict,
including 100's mode-3 tail (byte-exact since round U — the row above).
Server knobs: **none** (absorb-only, no response).

### 13.13 CUserMap roster family + invite relay (round R)

`CUserMap` (`dword_8D61AC`, ctor L175424) owns four `UserSimpleInfo` vectors
(0x17C = 380 B per entry; capacities **11 / 11 / 3 / 2**) and drives the page
fetches; every fill is a `CStage` base-dispatcher id (chain §13.7):

| fetch (C→S) | fill (S→C) | vector | cap | evidence |
|---|---|---|---|---|
| **64** `[u16 absIndex]` — `sub_4C4798` (L175081): absIndex = obj+1047 + rel, pending obj+1049 blocks re-fetch | **72** `[u16 header, u8 count, count×UserSimpleInfo]` — `sub_4C5051` (L175495): stores header obj+1047, clears pending, stamp obj+1048 = `timeGetTime()` | +8 | 11 | entry-sequence step 2 (§13.1); the only fetch that fires on TW (session-list = 0 skips 79) |
| **79** `[u16 absIndex]` — `sub_4C4815` (L175107), pending obj+2096 | **69** `[u16, u8 count, count×UserSimpleInfo]` — `sub_4C50F2` (L175538), header obj+2095 — *round AA correction: this cell said "3" (a step-number misfile from §13.1's `#` column; the fill is dispatched only by the base-table id69 branch and is the sole clearer of pending 2096 / storer of header 2095, decision 17)* | +4200 | 11 | same shape; fires only when the session list > 0 (never on TW — §7.4's id4 count must be 0) |
| — (no client fetch — no pending flag; pure push) | **240** `[u8 count, count×UserSimpleInfo]` — `sub_4C5168` (L175571) | +8388 | 3 | no header/pending. **Round AA**: group3 = a 3-slot *userid* list — consumers = the lobby-enter refresh loop (`sub_4EF2D0` L212162–79, mode-predicate `!sub_62138C ∧ sub_62136D` gated, rederives each entry's strings) and the name lookup in `sub_4C8D4C` (L179167–75: `_mbscmp` against entry+8 → match flag + `NotValidUserId` path); none of the four consumer UI paths sends a packet — the server-side push event is capture-needed |
| **314** (once-flag obj+2572 — set at the send `sub_4C48B5` L175150, cleared only by this fill L175642 or the CUserMap reset `sub_4C4BB7`; blocks a re-send while set — round BZ-cont pairing, same set/clear pattern as 64↔72 and 79↔69) | **256** — `sub_4DB778` (L194978) → `sub_4C51BC` (L175599): `sessionListSize×[u8 present, (present → UserSimpleInfo, u32, u8)]` + session-byte sync into `dword_8D1AD0+560` — **payload unread while the TW session list is 0** (the bound gates every read; the pending clear at L175642 runs unconditionally) | +9528 | 2 | loop bound = `sub_66249E(dword_8D1810)`; per-row tail after `sub_4C4D20` = `u32` (L175627) then `u8` (L175629) |

**UserSimpleInfo wire layout** — `sub_4C4D20` (L175353) read order (reader
helpers per §13.7: `sub_723680/7236A0` = str = masked u16 len + bytes):

```
str name(+8) · u8(+32) · u8(+44) · u32(+56) · u16(+68) · u32(+80) ·
u32(+188) · u32(+232) · u32(+236) · u8(+248) · u32(+260) ·
[config(30): str(+264)] · u16(+288) · u16(+292) · u16(+296) ·
[sub_6214E5(): u16(+340)]
```

- **config(30)** = `sub_6550AD(30)` → `CNewConfig` map lookup — **absent key
  returns 0** (`sub_654FE8`, L530839), so default clients omit the str; no
  capture settles the TW default → the reference server defaults to the
  off-form and ships the on-form behind **`CONFIG_30=on`** (round BB; empty
  str, content unevidenced). The gate lives in **both** readers —
  `sub_4C4D20` (L175400, lobby groups 72/69/240) and `sub_4C42FB` (L174899,
  the 328 square-row embedding) — so one knob covers every packet that
  embeds a UserSimpleInfo.
- **`sub_6214E5()`** = `sub_62132B() ∈ {120, 121}` (L483147) — false in the
  lobby, so the trailing u16 is absent.
- Derived client-side only: +92 = table lookup keyed by +80 (`sub_63812B` →
  `sub_61C8CF`; a miss clears the string, so any u32 fill is safe) and +192
  from +188 (`sub_6379DB`) are **not on the wire**; the wire `u32(+236)` **is
  sent** but consumed by `sub_4495CE` (XOR-encoded into the embedded +236
  buffer, never stored raw), so any fill is safe there too.

**Server wiring (round R)**: `LOBBY_ROSTER=none|page` (default `none`) —
`page` answers C→S 64 with S→C 72: entries = connections in stage 11 (peers
insertion order, requester included), page = `index..index+10`, header echoes
the requested index. Names are **server-minted `Player{n}`**
(`Connection.playerName` — no credential packet exists, §7) and every
id-bearing u32 carries the connection's `playerSessionId`: the binary never
names those fields, and **no located client path parses them** (post-R
tracing below) — a uniform fill makes any read correct.
**Round AA**: the same `page` mode now also answers **C→S 79 → S→C 69**
(group-2, byte-identical body: header echo + stage-11 rows, cap 11) —
though a real TW client never asks (§7.4 forces id4 `count = 0` → session
list 0 → the enter-time gate skips 79; S→C 296/298 would prompt the fetch
via the `sub_59A573` listener but still hit that gate).

**Round BB — group3 push + config(30) form**: **S→C 240 now ships behind
`ROSTER_GROUP3=none|push` (default `none`)** — on every stage-11 set change
(entry / departure / disconnect — the same hooks as the `LOBBY_ROSTER=push`
refresh) the server sends `[u8 count, count×UserSimpleInfo]` to the current
stage-11 peers; the enterer is included because 240 is a pure push with no
client fetch. Reader evidence: `sub_4C5168` (L175571) clears exactly
**3×380-byte slots** at obj+8388 (`for (i = 3; …)` stride 95 dwords) and
then loops the count **without a clamp** (L175581–175594) → the builder caps
at **3 rows** (first-3 peers in insertion order), so a larger peer set can
never overrun the client's buffer. The real server's push event remains
capture-needed — this trigger is our evidenced analog. **S→C 256 stays
unpushed**: its fetch is **C→S 314** (round BZ-cont — pending obj+2572,
cleared only by the256 fill), but its loop bound is the *client's* own
session-list size (`sub_66249E(dword_8D1810)`), unknowable server-side,
and with that list 0 (TW, §7.4) a push would consume nothing at best. The **config(30) tail** now has
a knob too: **`CONFIG_30=off|on` (default `off`)** — `on` emits the gated
`str(+264)` after `u32(+260)` in every UserSimpleInfo (72/69/240/328; empty
string, content unevidenced). Both readers gate it identically:
`sub_4C4D20` (lobby groups, L175400) and `sub_4C42FB` (the square-row
embedding, L174899) — `if (sub_6550AD(30) != 0)` → u32+str, else u32 alone.

**Invite relay**: `ROOM_INVITE=none|relay` (default `none`) — `relay`
forwards C→S 21 to the connection whose `playerName` matches the request's
str (unique minted names; the u32 echoes whatever entry field the client
read) and delivers **S→C 24** `[u16 room.slot, u32 room.sessionId, str
inviterName, str room.password]` (flag0 shape) to the target. Failure paths
(unknown name / self-target / inviter roomless) warn without a push — no
evidenced ack to the inviter either. Round P's "relay open until roster"
item closes here; the 24 accept path (dialog76 with the invite password)
already parses via `join76.ts` (§13.8).

**Profile answer + roster refresh (round S)**: `PROFILE_73=none|auto`
(default `none`) answers `C→S 66` with the full §13.3 body — self →
`a7=1` MyPage (arms the `dword_8D89E8` 316 listener), connected other →
`a7=0` UserPage (auto C→S 292, absorbed), unknown → `present=0`
NotRegisteredId miss; config(4/8/30) blocks omitted (absent-key default).
`LOBBY_ROSTER` gains **`push`** (= `page` + live refresh): a bare
`S→C 316 [u16 0]` to the other stage-11 peers on every stage-11 set
change — entry (`setClientStage → 11`), departure (`11 → …`), or
disconnect while stage 11 (after the leaver left `peers`). The client
answers 316 with `C→S 64` → `S→C 72`, so an open roster page (or an
armed MyPage) stays live. `POST_LOBBY=id73 [u32 0]` keeps its
NotRegisteredId caveat — it does not arm the listener; the 66 self-query
does.

**Client-side semantics (post-R tracing)**:

- **Session list ≠ roster.** `dword_8D1810` (element stride 72 B, name at
  `+5 dword` via `sub_662288`, id array at `+95 dword` via `sub_662268`,
  size `sub_66249E` = `sub_438F32(obj+8)`) is the *session-member* list —
  the login flow seeds it with self only (the 1/2-resize paths are
  `CLoginStageChina`-only, §12.5), so it stays 0/1 on TW. It backs the
  **session row-click** (`sub_4DE3F0` → C→S 305 + 66 `[str name from
  sub_662288(row), u8 1, u8 row]`), `CSelectUserDlg` (bounds-checked
  against `sub_66249E`, then `sub_4C6177` → C→S 71) and the id389 / 73 /
  79 guards — **not** the lobby roster, which is the CUserMap display
  above.
- **Invite-target triple.** The `mgr1814` triple written before C→S 21
  (`sub_62B5D5` row / `sub_62A59C` (+104) sessionId / `sub_62C8E2` name)
  is set only from **server-provided** values on every located path:
  S→C 90's strategy vt+52 (`[u16 slot, u32 sessionId]` — Exchange
  `sub_4F0C5D` adds a stage flag; notes_strategy_75_83.txt), the S→C 24
  accept (`sub_4EA384`), room-row clicks (slot dword17) and chat /
  exchange pushes (`CChatStage::sub_4D185E` case 3: `[u16, u32]` → stage
  17). A function-level scan finds **no CUserMap reader that also stores
  the triple** (11 × 25 functions, intersection ∅) — a roster-row-click
  store, if it exists, is unmapped (open); the uniform session-id fill
  sidesteps it either way.
- **Refresh triggers (post-R correction)**. C→S 64's callers split into
  three groups: **page arrows** (`±1`, L201833 / L201849), **local
  arrival** (lobby-enter VT+160 `sub_4EF2D0` L212155; square-local
  `sub_5E89F4/5E8A86/5E8B00` L430610/430638/430676), and **push-driven**
  (the broadcast listener `sub_59A573` at L368238 and the square list
  push S→C 328 at L436882 — an earlier revision misfiled the latter two
  as arrival refetches). The push-driven pair is the evidenced
  presence-refresh mechanism:
  - **S→C 316 (bare `u16`) → C→S 64.** `sub_59A573` re-reads the id from
    cursor 0 and, at `id−296−2−1−13 == 3` (L368236), falls into the
    64-refetch branch (LABEL_33). Its three in-line consumers are
    id-gated (`sub_5A45D7`=248, `sub_58FABA`=74/221/222,
    `sub_5C28D0`=296/306/310 — each reads the u16 id first and no-ops on
    mismatch), so a bare `[u16 316]` parses safely. The same listener's
    second pass also maps **296 → C→S 79**, **298 → 79** (`u8==1 ∧ u8==0`),
    **299 → 64** (only outside the lobby — §13.7's lobby table handles 299
    inline as the slot-state reset), **300** (`u8,u8` gate) and **313**
    (guild CancelJoinWait box); its early-return ids are
    199/200/202/203/212/224/262/353 (guild mark → §13.1)/356.
  - **Listener gate = MyPage dialog.** `sub_59A573` runs only when
    `dword_8D89E8 != 0` (L200294) — that global *is* the `CMyPageDialog`
    instance, constructed at exactly one site: `sub_4DDDCB` (L197345–57)
    when S→C 73 parses `present ≠ 0 ∧ a7 == 1`. **The reference server's
    `POST_LOBBY=id73` body `[u32 0]` hits the present=0 early-return →
    no MyPage → a 316 push today would be a no-op.** A full MyPage-73
    body (§13.3) is the prerequisite for server-pushed roster refresh —
    **round S delivers it**: `PROFILE_73=auto` answers `C→S 66` with the
    full body (self-query → `a7=1` → listener armed), and
    `LOBBY_ROSTER=push` (round S) pushes the refresh itself: a bare
    `S→C 316 [u16 0]` to the **other** stage-11 peers whenever the
    stage-11 set changes — entry (`setClientStage → 11`), departure
    (`11 → …`, e.g. `C→S 12` / create-room / chat), or disconnect while
    stage 11 (`ServerCtx.onDisconnected`, after the leaver left `peers`).
    `push ⊃ page` (the `C→S 64` fetch keeps its `S→C 72` answer), and
    `page`/`none` send no 316 at all.
  - **S→C 328 (square player list) → C→S 64 + bare reply C→S 367.**
    `sub_5F08BF` (CSquareStage table): gated `this+17244 ≠ 0`; reads
    `u16 count` × { `u16 idx`, `u32` (→ CUser+32), **UserSimpleInfo via
    `sub_4C42FB`**, config(13)-gated `str,u32`; `u8,u8,u16,u16,u8,u16`,
    `if (u16 ≠ 0) u32`; the `CSlotAccessoryPacket` block (`CSlotAccessoryPacket::possible_ctor_or_dtor`, 0x43801F:
    `u16`, `u8` count × {`u8`,`u16`}, `u8` count × {`u32`×3}, `u8,u8,u32`,
    `u8` count × {`u32`×3}); config(1)-gated `u8,[if≠0 str]` }, refreshes
    the square UI, refetches 64 (L436882) and sends **C→S 367 (bare)**
    — full structure + the reference-server push: **§13.17 (round Z)**.
    (This bullet's first rendering pre-round Z omitted the leading `u32`
    and the whole accessory block — corrected in place, decision 17.)
  - **Wire-layout cross-check**: `sub_4C42FB` (L174859) and the 72-fill
    writer `sub_4C4D20` (L175375–175418) both read the exact sequence
    above — including config(30) on = `u32+str` / off = `u32` only and the
    `sub_6214E5()`-gated trailing u16 — independently confirming the
    Round R fill.

### 13.14 S→C 78 lobby-state field map (round T)

**Receive** — handled by the general table `CStage::sub_4E1393` (§12.2; the small-id branch L200329–56 maps 78→`sub_4DB48D`, with siblings 79→`sub_4DB449`, 81, 91, 100→`sub_4DBE0A`, 124, 125) for any stage:

- payload = **`[u32 count, count×(u32 key, str value)]`** — `sub_6631B1` → `sub_649EB8` (L519974) **clears** the map at `dword_8D1790+552` first, then inserts each pair (`sub_722990` = u32 key, `sub_7236A0` = str value). The map is a pure id→string store; each push is a full replace.
- **Replies (client → server)**, in send order (`sub_4DB48D` L194799):
  1. `C→S 9 [u32 = sub_65CC09(dword_8D275C)]` — **only on the first push**: the stage+97 latch (`sub_62F001(obj,1)`; resets on disconnect — the China-login paths set it too, TW flow does not). Same shape as the login-flow 9 → absorbed as `loginState9` (§12).
  2. `C→S 82 [empty]` — **always** (the ack; sole packet builder L194818).
  3. `C→S 365 [empty]` — only when client config flag25 (`sub_6550AD(25)` — absent key → 0 → not sent on the default client).
- **Consumers**: keyed lookups `sub_6631BC`/`sub_6631C7` — `sub_5A3745` (L374980, dialog slots with `v5[47]==4`), `sub_5A3ED4` (L375395), `CChatStage` (L187105) — the census's "profile id→name readers": the map is a **server-provided display-string / name carrier** for dialogs that key on opaque ids. TW's real keys and values need a capture.

**Reference-server knob**: `LOBBY_STATE=none|id78` (default `none`) — `id78` pushes the map on **every lobby entry (C→S 297)**, content policy = all connected players as `(playerSessionId → playerName)` (plausible name-provider use; the real server's trigger and content are unmapped). The reply absorbs (`lobbyState82`, `lobbyFlag365`, existing `loginState9`) are registered **regardless of the knob** (no knob for absorb-only ids).

**Still open in this family**: S→C 7 (channel directive `[u8≠0, u8, u32, u32≠0, u16≠0]` → `sub_4E75E8`: stores into `dword_8D2760`, then **C→S 6** `[u8 count, count×(str name, u32 id)]` session-list upload — or `PostQuitMessage` when the local gate `sub_631F28(obj,1)` fails) is characterized but unpushed: the stored channel params feed later channel UI (`sub_4741DF` L110790 indexes `dword_8D275C+64528+4×field3` when stage 11), so a push needs capture-verified field values first. The client's independent **C→S 7 `[str]`** crash-info upload (`sub_62D843` L494271, reads `CA_Crash_info.nfo`; sibling builder `sub_6589AD` reads `Crash_CA.dmp.log`) plus the paired **C→S 8** dump transfer are **absorbed** (round V, §12.6) — never sent without a crash flow.

### 13.15 S→C 79 / S→C 10 channel-table push (round W)

**Routing** — both ids land in the general table `CStage::sub_4E1393` (§12.2), small-id branch L200329–56:

- **79** → `sub_4DB449` (L194776): gated apply (below). The dispatcher has no gate of its own — the test lives inside the handler.
- **10** → `sub_65D2A1(dword_8D606C)` + `sub_661200(dword_8D2760)` (L200016): **ungated** — the same parse body as 79's success path plus the channel-UI notify, callable at any stage.
- Companion **S→C 12** → `sub_65D0EF` (L537758): `[u16 count, count×u8 status]` where `count` must equal the cache's slot count (`sub_438F32(this+2)`) and each byte goes to `sub_65CFDB(slot, i, v)` — a per-entry status fill that presupposes an existing table; not pushed (no captured content). Full round-BX semantics (CGameStage path resizes `dword_8D606C+8`, opens `CSelectServerDlg`, replies bare C→S 368 or C→S 5): §8 row **12**.

**The two 79 gates** (`sub_4DB449`, both silent — mismatch = no parse, no log, no reply):

1. `*(dword_8D1AC0 + 97) == 0` — the **stage+97 latch** (`sub_62F001`), set by the id4 success path (`sub_5D346B` §7.4), the first S→C 78 (`sub_4DB48D`), and the China-login paths (`sub_5CFA34`); reset only on select-server failure (L416245). In the TW flow it flips to 1 at id4 success → **79 is usable only in the pre-id4 window**.
2. payload's first `u32 == sub_65CC09(dword_8D275C)` — the **checksum echo**.

**Checksum** (`sub_65CC09` = `*(cache + 48140)`): written only by `sub_65CB84` (L537436, the filename setter — `channel2_%03d%s.ssd`): file loads (`sub_724870` below) → the verified hash; **no file → 0** (and row count 0). Pushes never update it — a same-session second 79 still echoes the connect-time value. The client reports its value as **C→S 9 `[u32]`** after id4 (§7.4) — after the latch, too late to inform any 79 — so the real server must know the hash from the channel files it distributes; a **fresh TW install has no file → 0**.

**Parse** (`sub_65D2A1` L537858 → `sub_65CE39` L537570 → `sub_65CCC7` L537510): `u8 flag`; 0 → return; else the packet's stream field (§5 `w.stream`) is parsed plain-LE (no field masks) into `dword_8D275C` and `sub_661200(dword_8D2760)` notifies the channel UI:

```
u16 count
count × row:
  str  name      u32 len + bytes   (≤32 kept, stride 33 @cache+12)
  u16 field1     → dword slot @37900
  u8  field2     → @41996
  u8  field3     → @43020    normalizer: field6/5==1 && field3==10
  u16 field4     → @44044              → field6 %= 5, field3 = 18
  u8  field5     → @46092
  u8  field6     → @47116
  u8  field7     → @48144
  u8  field8     → @52240
  u16 field9     → @56336
  u16 field10    → @60432
  u8  field11    → @64528
  u8  field12    → @68624
```

Row semantics are unmapped (no capture); the client's normalizer stays idle on all-zero fields.

**Local file + checksum algorithm**: `sub_65CE39` (flag≠0) writes the stream through `sub_723DD0` = `"ssi1" + u32 LE hash + data` where `hash = sub_6E12D0(0, data, len)` = **Adler-32 with init a=0, b=0** (mod 0xFFF1; standard Adler starts a=1). Load (`sub_724870`): magic `ssi1` → stored hash → recompute over data, mismatch → load fails. Write failure (filename never set — `sub_65CB84` normally runs in the server-select/connect path `sub_5D3E30`/`sub_5D4367`, before id0) **throws `CAppException`** inside the packet dispatch; no SEH handler is visible in the decompile — treat the normal TW connect flow (filename always set) as the supported case. The notify target `dword_8D2760` (both 79 and 10 call `sub_661200` on it) must already be constructed — the real client's own 79/10 pushes depend on the same singleton, so a client that accepts them accepts ours.

**Wire** (packet layer; the echo/flag are degree-2 field masks, the stream is `w.stream`):

```
S→C 79:  [u32 echo ^0x96CA5395 BE][u8 flag=1 ^0x5A][u32 len ^mask, chunk-masked bytes]
S→C 10:  [u8 flag=1 ^0x5A][u32 len ^mask, chunk-masked bytes]
```

Test vector (default one-row table, name `Channel`, twelve fields 0) — raw stream = `0100070000004368616e6e656c` + 16 zero bytes (29 B).

**Opposite-direction ids**: **C→S 79** `[u16 index]` is a lobby page/fetch (§13.1 row 3 — session-list-size-gated at enter, skipped right after login; also the S→C 69 group-2 fetch, §13.13 — round AA correction of an earlier "S→C 3" misfile) — **absorbed as `lobbyPage79`** and answered with S→C 69 under `LOBBY_ROSTER=page` (stage 11 only; a real TW client never asks — session-list gate). **C→S 10** = `ReqDisconn` (`[empty]` L415069; `[str sessionName]` per session in the ErrLoginAlready report loop L410828, China multi-session) — never sent against this server (id4 status is always 0), stays unknown-id → warn (§8).

**Reference-server knob**: `CHANNEL_TABLE=none|id79|id10` (default `none`; `server/src/protocol/channelTable.ts`):

- `id79` — push between the id51 recipe and id4 (the only pre-latch window), echo `0`, flag 1, stream = the default one row.
- `id10` — push right after id4 (ungated), same stream minus the echo.
- Echo-0 matches a **fresh install** (no file → 0). A client that already holds a `channel2_…ssd` with a foreign hash silently keeps its file — with this server's static single-row content the visible result is identical; use `id10` when guaranteed delivery matters. No new absorbs: 79/10 are S→C only and the C→S 9 echo is already `loginState9` (§12).

**Tests** (`handshake.test.ts`, round W): LE stream layout against the field order above, `id79` byte-exact between id51 and id4 (echo 0 + flag + stream), `id10` byte-exact right after id4, and knob-off silence.

### 13.16 S→C 100 square entry + C→S 368 square arrival (round Y)

**S→C 100** `[u16 stage]` — `CStage` fall-through → `sub_4DBE0A` (L195367): **20** → `sub_62F96A(mgr, 20)` (factory builds `CSquareStage`) then `sub_62F4B5()`; **11** → `sub_62F96A(mgr, 11)` then `sub_62F476()` (= the bare C→S 78 builder, §13.14); **any other value → ignored** (no else branch). The directive runs from any stage — CLoginStage falls through to `CStage::sub_4E1393` (§12.2).

**C→S 368** `[empty]` — the square mirror of C→S 78:

- `sub_62F4B5` (L495910) = `sub_62D16E(dword_8D1814)` (selection-state reset) + a bare `368`. Its **five call sites** are stage-transition handlers with an identical skeleton — `if (sub_6214E5()) { sub_62F96A(…, 20); sub_62F4B5(); } else …` where `sub_6214E5()` = stage-code ∈ {120, 121} (square-channel codes, §13.13):
  1. `sub_4DBE0A` (L195375) — the S→C 100 `[20]` branch — **unconditional** (no stage-code test);
  2. `sub_518501` (L248429) — S→C 156 room-leave's square branch;
  3. `sub_4C22B6` (L173061) — select-server/channel dialog accept (from `sub_5E9BA6`);
  4. `sub_584602` (L350912) and 5. `sub_5DEEF0` (L422712) — return handlers (shop-exit family).
- Four further ctor sites sit inside `sub_5E9BA6` (L431499/431507/431526/431536) — **`CSquareStage`'s S→C 12 handler** (`sub_5F0B15` case 12): the per-entry status fill (`u16 count` + count×u8 → `sub_65CFDB`, the §13.15 companion) followed by a `CSelectServerDlg` (stage-code 120/121) whose cancel / bad-index paths emit `368` directly.
- Wire: **`[empty]`** at every site (no field writes).

**TW reachability**: with this server's channel (34) the stage-code predicate is false, so only the **S→C 100 `[20]`** branch is inducible — the other four paths need a 120/121 square channel (capture-needed). Before round Y the tracker never reached stage 20 (documented since round Q).

**Reference-server**: knob `SQUARE_ENTRY=none|id100` (default `none`) pushes `100 [u16 20]` after the POST_LOGIN block (`none`+`id100` = login → square; `id13`+`id100` = lobby → square). The reply is absorbed as **`squareArrival368`** — ungated (senders span stages 10/11/12/20), strict `[empty]` (trailing bytes → warn + skip): vacates room membership (idempotent, mirror of `lobbyArrival78`) and sets `clientStage = 20`, so the slot-stage gates and square absorbs finally see the stage. Round Z answers the arrival with the S→C 328 square player list (§13.17). **Round BY maps and absorbs the C→S 366/373–380/382 family** (all `[20]`, exact builder shapes; none arms a client pending flag, so absorb-with-parse is wire-safe): 366 = bare square-ready (`sub_5EE8B4` sends it at square stage init), 373 = `[u16 state, u8 countA, u16 countB]` object-sync counts, 374 = `[u16, u8]` rate-limited action (1.5 s latch `this+3054/3055`), 375 = `[u16, u8, u8]` enter request, 376 = `[u16, u32, u8, u8]` `CGOSquareBomber` action, 378 = `[u16]` (client-side gated by config bitmask key1), 379 = `[u16, u16]` (shows the `SquareOtherRequesting` box instead while `3053/3930` are latched), 380 = `[u16, u16, u8]` = the client's answer to **S→C 350** (`sub_5EF20B` reads `u16 target`, replies code 1 ok / 2 not-found / 4 busy), 382 = `[u8, u8, u16 n, n×(u8, u8)]` = the object-list answer to **S→C 354** (`sub_5EB200`, bare trigger). The **391 auto-join reply also resolves round BY**: S→C **375** (`sub_5ECE69`, code0 → `NoEmptySlot` box) and S→C **376** (`sub_5ECF54`, code0 → `CantFindEmptyRoom` box) both zero the pending flag `this+3053` before reading their `u8` — they are the auto-join results; which failure the real TW server picks is capture-blocked, so the answer ships behind `SQUARE_AUTOJOIN_REPLY=none|375|376` (default `none` = absorb-only). The **join-broadcast also resolves round BY**: S→C **330** `[u16 idx, one 328-entry]` (handler `sub_5F0878` L436822 — reads the u16 then the SAME `sub_5EF80B` the 328 loop uses: destroy+rebuild upsert, gated `this+17244`) and S→C **331** `[u16 idx]` (handler `sub_5EAE0D` L432408 — slot destroy + mgr-list removal, gated `this+4311`) — they ship behind `SQUARE_JOIN=none|push` (default none) with a stable per-occupant slot idx (`Connection.squareIdx`, first-free, freed on leave) so peer caches stay coherent. The real server's event timing remains capture-blocked — note the square runs on its **own server** (S→C 373 = connect directive with `SquareErrCannotConnect`/`SquareErrServerNotActive` branches, §13 table), which is why a lobby-server capture cannot settle it — and the push ships the evidenced analog. Still unmapped: square objects/positions and their S→C 350/354 push triggers, and the stage-code 120/121 branches of the 368 senders.

**Square-stage S→C receive map (round BY)** — `CSquareStage::sub_5F0B15` handles 327, 328, 330–352, 354, 355 and 374–380 (329, 353, 356–373 absent → default → base fall-through); the ids that pair with the absorbed C→S family:

| S→C id | client handler | shape | reaction |
|---|---|---|---|
| **350** | `sub_5EF20B` (case350) | `u16 target` | prompts `PlayWithYou` for the named player; the client answers **C→S 380** `[u16 state, u16 target, u8 code]` (1 ok / 2 not-found / 4 busy `dword_8D1ACC+3392`) |
| **354** | `sub_5EB200` (case354) | none (trigger; the handler ignores its packet arg) | the client answers **C→S 382** `[u8, u8, u16 n, n×(u8, u8)]` object-list upload |
| **374** | `vt+216` virtual (case374) | body = the stage's override, not resolved from the dump | dispatch is a virtual call (`(*(vt+216))(this, a2)`) — receive shape unresolved; the reference server never sends it |
| **375** | `sub_5ECE69` | `u8 code` | **auto-join / enter result**: code0 → `NoEmptySlot` box; code ≠0 → `sub_62A854(mgr,1)` + vt+296 (enter); both branches clear the pending flag `this+3053` (pairs with C→S 391) |
| **376** | `sub_5ECF54` | `u8 code` | **auto-join / enter result**: code0 → `CantFindEmptyRoom` box; code ≠0 → `sub_62A868(mgr,1)` + vt+296 (enter); both branches clear `this+3053` (pairs with C→S 391) |
| **377** | `sub_5E8838` | none | bare refresh: map lookup `sub_5E7DC1` → `sub_5F97A4` |
| **378** | `sub_5E8855` | `u8` | forwards to the map (`sub_5F99F6`) |
| **379** | `sub_5E8D56` | `u8, u8` | `sub_4C2D54(199)` + `sub_5F9B35(map, v4)` |
| **380** | `sub_5E88AB` | `u16 n, n×(u16 objId, u16 val)` | object position/state update (`sub_5E59C9` + `sub_5E7384`) |
| **382** | *(none — no `case 382` anywhere in the binary)* | — | the client never parses it; the server must not send it |

**Tests** (`handshake.test.ts`, round Y): byte-exact `100 [u16 20]` after id4 and in order after `POST_LOGIN=id13` (`[13, 100]`), 368 absorb with a tracker proof (a `[12,18]`-gated id then reports `client stage 20` in its drop warn), knob-off silence while the absorb stays registered, malformed-368 warn leaves the tracker untouched. **Round BY adds**: all nine family absorbs parse byte-exact at stage 20 (malformed → warn + skip), gate `[20]` drop-warn outside the square, and `SQUARE_AUTOJOIN_REPLY=375|376` answering 391 with the byte-exact `[u8 0]` (default none stays silent).

**Round Z extension**: the arrival also pulls the S→C 328 square player list — §13.17.

### 13.17 S→C 328 square player list + C→S 367 ack (round Z)

**Trigger**: the `squareArrival368` absorb (§13.16) — when `SQUARE_ENTRY=id100` and the client answers the directive with `C→S 368`, the server pushes **S→C 328** to the arrival (the client's `sub_5F08BF` gate `this+17244 ≠ 0` is satisfied: `sub_4DBE0A` runs `sub_62F96A(…,20)` *before* `sub_62F4B5()` sends 368, and our push is a round-trip later). Knob-off: 368 still absorbs, no list (decision: no knob for absorb-only ids).

**Wire** (reference-server `writeId328`, `server/src/protocol/roster.ts`):

```
u16 count                          (sub_5F08BF L436859)
per row:
  u16 idx                          (sub_5F08A0 → sub_50D35D square-slot lookup;
                                    the caller guards `!= nullptr` at L436086–87 —
                                    an absent slot skips the stale-row removal, so
                                    sequential server idx 0..n-1 is always safe;
                                    round BB closed the "idx nullptr" doubt here)
  u32                              (L436085 → CUser+32, sub_4C42FB stores it)
  UserSimpleInfo                   (sub_4C42FB — same 15-field sequence as the
                                    S→C 72 row, sub_4C4D20 cross-check:
                                    str name, u8, u8, u32, u16, u32×4, u8,
                                    [config(30): u32, str], [stage-code 120/121:
                                    u16])
  [config(13): str, u32]           (absent key → 0 — same caveat as config(30))
  u8, u8                           (v46/v43 — 6/5-bit masks)
  u16, u16                         (v40/v41 — square grid x/y ÷40)
  u8                               (facing bits)
  u16 v11                          (=0 → no trailing u32)
  CSlotAccessoryPacket (`possible_ctor_or_dtor`, 0x43801F):
    u16                            (discarded prelude)
    u8 n1 → n1 × { u8, u16 }
    u8 n2 → n2 × { u32, u32, u32 }
    u8, u8, u32
    u8 n3 → n3 × { u32, u32, u32 }
  [config(1): u8 → if ≠0: str]
```

All unnamed fields push 0; the id-bearing u32s (row `u32`, +80, +260) carry the player's `sessionId` (uniform-fill precedent, §13.13). Roster = **stage-20 occupants in `peers` insertion order** (mirror of the lobby roster's stage-11 filter; the arrival client is already at 20 when the absorb runs).

**C→S 367** `[empty]` — the client's bare ack from `sub_5F08BF` (L436885, after consuming 328; it also refetches `C→S 64`, which the lobby-roster knob answers as usual). Absorbed as **`squareList367`**, **gate `[20]`** (sender lives in CSquareStage's table — only runs at stage 20, and our tracker is at 20 whenever a 328 went out), strict `[empty]`.

**Not pushed / capture-needed**: square objects/positions (grid coords 0,0); accessory contents (all counts 0); the stage-code 120/121 368 branches; the *real* timing of the join-broadcast (the pair itself ships behind `SQUARE_JOIN=push`, round BY — S→C 330 upsert / S→C 331 `[u16 idx]`, asserted silent at the default). `S→C 366` (item drop) and 373–380/382 (square-stage family) are server-side pushes our flows never trigger (the C→S halves are absorbed, §13.16).

**Tests** (`handshake.test.ts`, round Z): full flow byte-exact `100 → 368 → 328` with every row field asserted against the `sub_5EF80B`/`CSlotAccessoryPacket::possible_ctor_or_dtor` (0x43801F) read order + `C→S 367` ack; second arrival lists both stage-20 occupants (count=2, distinct sids, first client silent under the default knobs); knob-off absorbs 368 without a list while 367 stays accepted; 367 gate proof (`client stage 1, expected 20`). **Round BY adds** the `SQUARE_JOIN=push` describe: byte-exact 330 upsert to the first occupant on a second arrival (stable idx 1), 331 `[u16 0]` on a leave (C→S 297 → stage 11) and on a disconnect, and default-none silence for both directions.
### 13.18 Round BZ-cont — quest / profile / login-dialog / chat-config absorbs

The census re-id sweep (round BY-cont, `notes_census_gaps.txt`) plus the
shape walk surfaced 139 C→S ids whose builders are reachable in flows our
server already stages. All ship as parse+log absorbs (no pending-flag side
effects — the builders only write local optimistic state):

| id | shape | sender / stage |
|---|---|---|
| 43, 44 | `[u8, u32, u32]` | CQuestWnd quest action (`sub_4B2195` L375246 / `sub_59F41B` L371831) — quest UI over the lobby, `[11]`, pairs with S→C 78 |
| 65 | `[u8, str, str, u8, str, u8, str, str, u8]` | MyPage form submit (`sub_598BB3` L366744-62), `[11]` |
| 295 | `[u8, str]` | 65's conditional follow-up (re-id L366759, guard `sub_595A5F(this+50076)`), `[11]` |
| 68 | `[str]` | MyPage string request — 5 senders (L182085/196565/357938/368766 + re-id L357916), `[11]` |
| 293 | `[str]` | `sub_58D1EB` L357912 first send of the 293→68→296 sequence, `[11]` |
| 296 | `[str]` | same sequence's conditional third send (re-id L357921, gated `*(this+3065)==0`), `[11]` |
| 29 | `[str, str, str]` | CNexonClubDlg (`sub_4BF67A` L113398), `[1]` |
| 32 | `[u8, str, str, u8, u32]` | CEKeyClientHandler key auth (`sub_5EF629` L406809), `[1]` |
| 34 | `[u8, str]` | CNewUserWithPTDlg (L163549), `[1]` |
| 35 | `[str×5, u8, str, str]` | same dialog family (L163790-97), `[1]` |
| 36 | `[str, str, u8]` | same dialog family (L164196-98), `[1]` |
| 45 | `[str, str, str, str]` | CFindPasswordDlg (L158229-32), `[1]` |
| 16 | `[u8 count, count×str]` | chat-config submit — two sites: instance-manager family L173300 (count = v5) and the count=1 DenyAllChatOn save L184831; stage uncertain → ungated |
| 39 | `[u8]` | CPermissionMan ack (L170082-84); stage uncertain → ungated |
| 47 | `[u32, u8, str]` | chat-config save's `dword_8D1928` variant (L184825-34, `v14[2540]==1` path; shared tail with 16 writes nothing more — send via `sub_661042` rate limiter); stage uncertain → ungated |
| 22 | `[u8, str]` | instance/notice name — nine send sites, every one guarded by a non-empty `sub_618F3D(dword_8D1934, …)` lookup: square 373-companions L431968/432042, CChatStage L188684/189535, CPrepareStage L221750, CPrepareStagePractice L225859, CGameStage L252104/252603, in-game `-` chat command (`sub_609172` → `sub_453F3B`, L81421); `[12,13,16,18,20]`. Receive side is a different shape (S→C 22 `sub_521F98` parses a `" : "`/`", "` delimited notice string) — id reuse |
| 20 | `[str, str]` | chat-context pair — single site `sub_4CF61D` L184627 (`AD0` ×2: stored field-string at chat+10068, then the input `Src`), called only from `CChatStage::sub_4D0121` L185025/185044 — the chat family's VT+184 override (CChattingStage/CSessionStage +9 inherit; lobby/game/square/prepare/exchange each define their own). Send runs behind receive guard `a2 == 256 && a3 == 13` (a server push we never send) + local `sub_4986EC`/`sub_4CEF0A` checks; no pending flag written; `[16]` |
| 37 | `[u8 state, u8 n, n×(str, u32), u8 b, u32 c]` | shop session-list upload — single site `sub_577B7D` L340061 (`CShopConnectionMan`): state = shop-object `this+8`, rows = lobby session names/ids (`sub_662288`/`sub_662268`), `b = this+28`, tail `u32 = dword_8D2A24+8`; triggered only by the **S→C 261** ok path (§13.7) we never push; `[10,11,12,16]` (the four `sub_4DBF05` wrapper stages: select `sub_5DEC5A`, lobby `sub_4E2BDF`, prepare `sub_4F898F`, chatting L191897) |
| 321 | `[empty]` | bare companion sent inside 37's builder when shop-state `this+8 == 2` (L340085-92, no payload writes); same trigger/gate as 37 |
| 70 | `[u8 kind, str]` | chat notice — three sites (kind 0 L185127 inside `CChatStage::sub_4D036A`, reached via the stage VT+280 call from `sub_4D025E` — i.e. the response to the **S→C 361** push, §13.22; `sub_4D025E` itself is the chain arm at L187058/59, **id 361**, not 70 — round 四類再盤點 #3 corrects the earlier attribution; kind 2 L186326 and kind 1 L186416 inside the chat-family virtual `sub_4D185E` — its wire id sits in an unmapped VT slot). Both triggers are pushes we never send; no pending written; `[11,12,16,17,18]` (the CChatStage dispatch chain, §13.22) |
| 72 | `[u8, u8, u8, count×str]` | chat-instance report — single site `sub_4C2765` L173288; sends through the connection's +13/+14 channel-socket dispatchers (never our main socket), then re-ids the buffer to 16 via `sub_5FDBDA` → `sub_721200` which **resets the payload cursor** (`*(this+6)=0`) — the rewind is why the 16 absorb's `[u8 count, count×str]` shape is correct; ungated |
| 74 | `[u8, u8]` | type/record state report — global helper `sub_67698A` L560413 (dword_91D134 game-type table), four callers across shop/profile/misc regions (L355867/L362967/L471361/L476653); ungated |
| 81 | `[u16, u32]` | shop/market-stage state announce — twin sites `sub_584602` L350898 (CShopStageNew) + `sub_5DEEF0` L422698 (CUserMarketStage), both **id==100 handlers inside those stages' own tables** (L356836/L424493): read the incoming u16 stage code, guard `sub_4DAC0B`, build from `dword_8D1814` state, transition `sub_62F96A(...,v1)`. The CStage fall-through's id100 handler (`sub_4DBE0A`, §13.16) is the one our SQUARE_ENTRY push reaches; the shop/market handlers run only inside stages we never enter; ungated |
| 105 | `[str, u16 period, u8, str, (u8 iff init.xml key32)]` | CUserRestrictDlg confirm — builder `sub_488713` L127223 (round-BX pinned: period ∈ {1021..1025}, Enter/control-id-1 trigger); optional trailing u8 is client-config-gated → absorb reads it **leniently**; follow-up 364 fires when period ≠ 1021; dialog opens only on a push we never send; ungated |
| 364 | `[str, str]` | slash-command packet — three sites, all str+str: L127239 (`"/kickoff"` + reason, the 105 follow-up), L187440 (chat region), L352466 (`"/sc"` + `"UpdateFxItem"`, after the 291 sync); mixed dialog/chat/shop stages; ungated |
| 291 | `[u32, u32 count, count×(u32, u32, u32)]` | fx-item sync — single site `sub_585EFA` L352438 (dword_8D2A20 fx table; census `[u32×5]` = the count=1 rendering), sent via `sub_62F011` then followed by 364; shop-region, never entered; ungated |
| 392 | `[u16 objectId, u8 mode]` | square play-map object announce — single site `sub_5FA01B` L445721 (`CSquarePlayMap::sub_5FAB8C` tick, round-BX pinned), routed through the connection's +14 dispatcher (alternate transport — never our TCP stream); ungated |
| 394 | `[u16]` | UI-selection announce — two builders: `sub_473B9D` L110250 (0xFFFF clear; CGlobalButtonDlg cmd 6012, config map key52) + `sub_482D39` L122677 (selected row; tournament-table cmds 0x443-0x449); ungated. **106** (builder `sub_4BB968` L166564) = bare with zero callers — dead code, stays unregistered |
| 298 | `[u8]` | shop state byte (this+69484) — default ctor + re-id `sub_5FDBE8(298)` L350853, send `sub_62F011` |
| 320 | `[u8]` | shop command byte — L339792 |
| 324 | `[u8, u8]` | market flag — CUserMarketStage L422656 (guard `this+17372==0`): kind + shop state |
| 327 | `[u8]` | market state — CUserMarketStage L422599 (guard `this+2549≠0` after cmd 6202) |
| 328 | `[u8, u8, u16, u8]` | market row — CUserMarketStage L421575 (row identity `sub_5DB6CD`/`sub_5DB6DE`, u16 this+23292, u8 this+23296) |
| 329 | `[u32, u32]` | market purchase — CUserMarketStage L425490 (UMErrNotEnoughLucci is the failure path) |
| 330 | `[u32]` | market request — CUserMarketStage L420108 |
| 331 | `[str, u16, u8]` | market name — CUserMarketStage L420132 (same tail as 328) |
| 332 | `[u8, u32]` | market amount — CUserMarketStage L422964 (state + atol) |
| 333 | `[u32]` | market lucci check — CUserMarketStage L427097 (balance guard `this+563 <= this+554`) |

All ten shop/market rows are single-site, pending-free, and fire only inside the never-entered `CShopStageNew`/`CUserMarketStage` stages → ungated (like 81/291).

**Batch A (round BZ-cont, in-match + CStage-base):**

| id | shape | evidence |
|----|-------|----------|
| 288 | `[empty]` | `sub_63AFFB` L507075 (game state words) |
| 289 | `[u32]` | L506249 (string-checked arg) |
| 307 | `[u8, str, str]` | L509549 |
| 308 | `[u8, u8]` | L509435 |
| 309 | `[u8]` | L510179 |
| 310 | `[u32]` | L518243 |
| 311 | `[empty]` | twin sites L514170 (game-state guards `sub_6426E4` 5/7) + L517556 |
| 315 | `[u8, u32×4]` | CCtrlMsgView L516785 (in-match score math) |
| 316 | `[empty]` | L516127 sends bare, then re-ids the same buffer to **317** |
| **317** | `[u8]` | re-id target L516130 (`sub_5FDBE8(317)`) — **the re-id sweep missed it; census → 227 ids / 415 sites**; receive side routes 317 → `sub_4DBF28` (§12.2 table) |
| 318 | `[u32, u8]` | L514150 |
| 287 | `[u8, str]` ×3 | L198263/L198386/L198431 (`sub_4DF000`, CStage region) |
| 306 | `[u8]` ×3 | L196473 (CStage virtual) + L354141/L375138 (config-map-key1-gated) |
| 357 | `[u8 kind, str, str]` ×4 | L199228 (kind2) / L199290+L199304 (kind1) / L199317 (kind0), `sub_4E0571` |
| 358 | `[u32]` | `sub_4DBF28` L195462 (also the S→C 317 receive target — dual-direction id) |
| 359 | `[u32]` | L196248 |
| 363 | `[u32]` | CStage virtual L200171 (config-map-key25 tail) |

The eleven in-match ids are gated `[13]` (CGOBomber/CCtrlMsgView/game-state regions — our flows never set `clientStage` 13); the six CStage-base ids are ungated (the fall-through serves every stage).

**Batch B (round BZ-cont, social/guild region sub_5AA..sub_5BC — all ungated):**

| id | shape | evidence |
|----|-------|----------|
| 335 | `[u8, u32]` | `sub_5BCCD0` L395650 |
| 336 | `[str, u32, u8, u8]` | `sub_5AA269` L381216 (session name from dword_8D1810) |
| 337 | `[u32, u16]` | `sub_5B5B42` L390149 |
| 338 | union by first `u8`: 0=`[u32,str]`, 1=`[u32,u32]`, 2=`[u32,str,str]`, 3=`[u32,u32]`, 4=`[u32,u32,str,str]` | L390631/L390754/L392538/L392655 |
| 339 | union: 0/1=`[u32, u16 count, count×str]`, 2=`[u32,str,u16]`, 3=`[u32,str]` | `sub_5B24D4` L387513/L387550/L389102/L389175 |
| 340 | `[str, u32]` ×2 | L392452/L399730 |
| 341 | `[str, u32]` | L393628 |
| 342 | `[str, str]` | L384356 |
| 343 | `[str]` / `[str, str]` → lenient 2nd str | L395294 (≥4 guard, single) vs L381287 (pair) |
| 344 | `[u32, str]` | L393465 |
| 345 | `[u32×3]` ×2 (const 10) | L393358/L393806 |
| 346 | `[u32×3]` ×2 (const 12) | L385316/L387681 |
| 347 | `[str, u32, (u32)]` → lenient 2nd u32 | the 356→347 re-id sequence (L386733-49, L387467-82 — `sub_5FDBE8` cursor reset) vs standalone L386480 |
| 348 | `[str, u32]` ×2 | L395401/L395578 |
| 349 | `[str, str]` | L383313 |
| 350 | `[str, u32]` ×3 | L391555/L399549/L399821 |
| 352 | `[u32, u8, str]` | L386348 |
| 353 | `[str, str]` | L399525 |
| 354 | `[str, str, u32, u32]` | L399116 — guild invite (`InviteUserToGuild` box L399136) |
| 355 | `[str]` | L397994 |
| 356 | `[u32]` ×2 | sequence heads L386733/L387467 (each followed by the re-id to 347) |

Several batch-B builders are receive-driven (the dispatcher reads a branch `u8` from an incoming packet we never push) — wire-safe absorbs, ungated for lack of stage attribution.

**Batch C (round BZ-cont):**

| id | shape | evidence |
|----|-------|----------|
| 369 | `[u16, u32, u8, u8, u8, u8]` | `CSquareMsgCache::sub_5E8199` L430145 (re-id; VT writers +36/+40/+32×4/+100) — **[20]** |
| 370 | `[u16, u8, u8, u8, u8]` | `CSquareMsgCache::sub_5E825D` L430189 (re-id) — **[20]** |
| 371 | `[u8, str]` | L428535 (market region) |
| 372 | `[u16 ×4]` | `CSquareMsgCache::sub_5E80FB` L430111 (re-id; `sub_720B20` raw 8 bytes = four packed u16s) — **[20]** |
| 377 | `[u32]` ×2 | L454071/L454281 (announce pair with 383) |
| 383 | `[u32]` ×2 | L454064/L454274 |
| 384 | `[u8 kind, u32, u32]` ×3 | L55561/L55631/L55690 (early-region counter announces) |
| 385 | `[u8, u8, u8]` | `CECardDlg` L410169 (three validated u8s, range [0,100)) |
| 386 | `[u8, u8]` | `CECardDlg` L410215 → lenient |
| 387 | `2×[u8 flag, flag→str]` | `CECardNumberDlg` L411381 (two slots) |
| 325 | `[str, str]` | `sub_4D27EA` block L187036 (CNexonClubDlg branch) |
| 326 | `[u8, u8]` | L197756 (dword_8D1930 table byte) |

**Batch D (round BZ-cont — the final F-group stragglers):**

| id | shape | evidence |
|----|-------|----------|
| 258/280/281/282 | `[empty]` | flush-only builders (`sub_62F011`) at L474697/L474667/L464840/L474727 |
| 272 | `[u8 kind]` ×3 | L464855/L350836/L352724 (kinds 0/1) |
| 273 | `[u32, u32]` | re-id L470071, writes via `sub_60E293` (VT+40 ×2) — shop-buy pair with 312 |
| 274 | `[u32, str, u32]` | L453891 |
| 275 | `[u8, u16, greedy (u32,u32) pairs]` | L477382 (linked-list loop, no count) |
| 277 | union: kind0/2 = `[u8,u8]`, kind1/3 = `[u8×4]` | L111024/L350672/L350704/L350733/L356878/L363271 |
| 278 | `[u8, u8, u32, str]` ×4 | L360466/L475411/L510231/L510330 |
| 279 | `[u8, u8, greedy (u32,str) pairs]` | L151457 — **[11]** (lobby-dialog region) |
| 283 | `[u32, str, str]` ×2 | L342727/L470646 |
| 284 | `[str, str]` ×2 | L153618/L156909 — **[11]** |
| 285 | `[empty]` | L232279 |
| 286 | `[u32, u32]` | L468604 |
| 300 | `[str, str, str]` | L140519 — **[11]** |
| 301 | `[str, u8]` ×3 | L138773/L552683/L552701 — **[11]** |
| 302 | `[str, u32]` | L139287 — **[11]** |
| 303 | `[str]` | L138788 — **[11]** |
| 312 | `[str, u32, u32]` | re-id L470060, writes via `sub_60E9D4` (VT+48, VT+40 ×2) — Nexon-pass shop-buy |
| 313 | `[u8]` | L471701 |

**Batch E (round BZ-cont — profile/menu E-group, all ungated):** 107 `[u16]+raw tail`, 108 `[u8,u16,u8×4,u16]`, 109 `[u16,u8,u8,u16]`, 110 `[u8×6]`, 111 `[u8×5,u32×3,str]`, 112 `[u8×3]`, 113 `[u8,u16,u16]`, 114 `[u16,u16,u16 n,n×(u8,u8)]`, 115/116 `[u16,u16]`, 117 `[u16,u16,str]`, 118 `[u16,u8×5]`, **120 union** (kind u16: 1/4=`[u16,u32,u16,u16]`, 2=`[u16,u16]`, 3=`[u16,u16,u32,u16,u16]`), 121 `[u8,u16,u16,u8,u16]`, 122/126 `[u8×4]`, 123 `[u8,str]`, 124/129/142 `[u8×3]`, 127/128/130/131/141/145/146/150 `[u8]`, 132 `[u16,u16,u8 n,n×(u8×3)]`, 133 `[u8 n,u16,u16,u8,u16,n×(u8,u8)]`, 134 `[u8 n,u32,u32,n×(u8,u8)]`, 135 `[u8×6,u16]`, 136 `[u32×5]`, 137 `[u16]`, 138 `[u16,u32]`, 139 `[u8,u8 n,n×(u8,u8)]`, 140 `[u8,u8 n1,n1×(u8,u8),u8 n2,n2×(u8×3)]`, 143 `[u8×4]`, 144 `[str,u8,u8]`, **147 union** (3=`[u8,u8]`, 6=`[u8,str]`), 148 `[u8,u32,u8]`, 149 `[u8,u32,u8,u32]`, 151/158 `[empty]`, 154 `[u16×4]`, 155 `[u16,u8×8,u32]`, 156 `[u16×3]`, **157 union** (kind0=`[u16×3]`, else=`[u16×4,greedy(u16,u16) pairs]`), 159 `[u8,u16,u16]` — VT re-id sites (107/108/110/111/112/121/135/143) resolved via +32=u8/+36=u16/+40=u32/+48=str/+96-100=finalize.

**Batch F (round BZ-cont — census close):** 0 `[u32×N]` N∈4..7 (keepalive; the first frame is consumed by connection.ts → ungated), 3 `[str,(u8)]` lenient [1], **4 dual-shape** — variant A `[u8 2,str,str]` absorbed, variant B `[str×5,u8]` (L160251) fails-safe to malformed (residual 疑慮), 5 `[u8,u32,u16]` [1], 6 `[u8,str]` [11], 10 `[str]/[empty]` lenient ungated, 106 `[empty]` (dead builder, registered for completeness) [1]. **Census sweep exclusions (not packets):** id1/id2 (`CSensorTrigger`/`moneypunct` object ctors), id186 (`CPacket<PTimebombServer>` template class init — an S→C type), id200/id232 (multiline-regex artifacts — no ctor sites).

**Wire-fidelity audit (round BZ-cont)**: a full census-site re-walk of every registered absorb corrected six shapes that earlier line-attribution errors had drifted — **29** → `[str,str]`, **32** → `[u8 count, count×(str,u8,u32)]`, **45** → `[str,str,str]`, **93** → lenient u32, **287** → `[u8,str,str]`, **384** → `[u8,u32,u32,str]` (all re-verified against their census sites; the batch-B/C/D shapes were re-confirmed in the same pass — VT-indirect writers `sub_5C8912`/`sub_60E293`/`sub_60E9D4`/`sub_62F011`-family reads resolved via the vtable map +32=u8/+36=u16/+40=u32/+48=str/+96-100=finalize).

Tests: `round BZ-cont: quest/profile/dialog/chat absorbs` in
`server/test/handshake.test.ts` (19 tests — parse at the gated stages,
the login-stage negative, strict-tail malformed cases, the stage-12
instance-name 22 pair, the stage-16 chat-pair 20 pair, the shop-upload
37/321 pair, the chat C-group 70/72/74 trio, shop-stage 81, the
single-site batch 105/364/291/392/394, the shop/market batch
298/320/324/327-333, batch A's in-match/CStage split, batch B's
social/guild unions, batch C's square-cache/straggler set, and batch
D's final F stragglers with the lobby [11] subset).

### 13.19 Round BZ-cont — C→S 5 server-switch pending (`this+5251`) answered by S→C 7

`CSelectServerStage::sub_5D6BFE` (L416020) sets the pending dword
`this+5251 := 1` and fires **C→S 5** (`sub_4C1124`). The answer is **S→C 7**
delivered to the stage's general dispatch `sub_5DAE29` (L419246 — re-reads
the u16 wire id: 7 → `sub_5D7652`, 12 → `sub_5D7499`, 15 → `sub_5D81AD`,
48 → `sub_4BF108`+`sub_5DAA22`, 50 → `sub_4DBDE4`, default →
`CStage::sub_4E1393` general table):

- pre-gate: `this+5251 != 1` → `ErrDisconnect` box + `sub_5D6FA0()`
  (close socket + `PostQuitMessage`);
- payload `[u8 code, u8 b, u32 c, u32 d, u16 e]` — error codes read only the
  code byte; any other code reads all five (the same five fields as the
  lobby's channel directive `sub_4E75E8`):
  - error codes → message box + `pending := 0` (`LABEL_150` L416736; case 14
    clears inline at L416945): 0 `ErrCannotConnect`, 2 `PremiumRecommend`,
    4 `ErrVersionMisMatch`, 5 `ErrServerNotActive`, 11 `ErrCheckingServer`,
    12 `AdultOnlyCh`, 13 `NexClubRegNotice`, 14 dynamic, 15
    `TournamentAlreadyStarted`, 16 `2PCannotEnterTournament`, 17
    `TournamentChannelChecking`;
  - default code with `d == 0 || e == 0` → `ErrCannotConnect` +
    `pending := 0` (goto L417070);
  - default code with `d != 0 && e != 0` → close current socket,
    `sub_6611CB(dword_8D2760, b, c, d, e)` channel connect, then the local
    gate `sub_631F28(obj, 0)`: pass → **`pending := 2`** (L417085) +
    `sub_5DAFF6` reconnect machinery; fail → `ErrDisconnectByServer` box.
- `pending == 2` arms the VT+216 override `sub_5D736B` (L416443) →
  `CStage::sub_4DB6BE` re-transition (the §8 id374 select-server branch).

This resolves the "answer id not yet evidenced" note on the id12 row (§8).
Our reference server never pushes the server-list (S→C 12), so the client
never enters `CSelectServerStage` and never sends C→S 5 — documented, not
absorbed (id stays in the unhandled A-group).

**Tests**: none needed (no flow reaches it); the id7 lobby-side channel
directive remains unpushed (capture-verified field values still required —
§13 family note above).

### 13.20 Room leader bit, member ban, rename (kick/owner)

Round BZ-cont resolves the "per-room member kick/owner rules" gap to its
evidence limit — the wire contract is complete; only the reference
server's policies stay capture-blocked.

- **Leader/owner is on the wire** as **bit `0x02` of a 3-byte session-flags
  record**: `[u8 flags (bit0x02 = leader), u8 low6 (value & 0x3F), u8 low5
  (value & 0x1F)]`. The record is written per session by
  `sub_62C449` (L493310 → `sub_62AECD` → `sub_62A945`, stored in the
  492-byte session record at `obj+118` via the `record+8` blob) and read
  back by `sub_62AF5A` (L493443, 3-byte decode) / `sub_62C4FF` (L493339).
  The **leader check** is `sub_62C6C5` (L493472): iterate the session
  list (`sub_66249E(dword_8D1810)`), true iff any record's flags byte has
  `bit0x02`. The bit is cleared on vacate (`flags &= ~0x02`, L494044).
- **Wire carriers of the flags** (all fill the same record):
  - **S→C 115** — prepare-stage session list, handler `sub_5015A8`
    (L226069; routed by `CPrepareStage::sub_5053AF`'s `u16 id − 113`
    chain). Mode-gated (`sub_62136D() ∨ sub_6214C9() ∨ sub_6214D7()`),
    clears then fills **exactly 10 slots**: each slot starts with a `u8`
    branch — `≠0` → `[3B flags]` only; `==0` → `[u32 sessionId,
    UserSimpleInfo (sub_4C42FB), 3B flags, u8]` + a **config-key-13
    tail** (`str, u32` → `CUser+66/+72`, `sub_6550AD(13)` gate,
    L226157-64) + per-entry `VT+380` / `sub_4DA3F1(this, i, flags1&0x3F,
    flags2&0x1F, …)` UI notify. Trailer (always): `u32, u16, str, u32`
    → `sub_62A67A` / `sub_62B5F6` / `sub_62C8AD` + a name-prefix check.
    **The reference server never sends 115** (absorb-only; the client's
    session list stays empty → every leader check fails closed).
  - **S→C 371** — game-stage fill, handler `sub_51C680` (L251766),
    read order `u8, u8≠0, 3B, u32, 3B, u8, u32, u16` (notes table row);
    also `sub_501DF4` (L226451) and `sub_51F7AE` (L254192) siblings with
    the same `3B` pattern, plus the square row parser `sub_5EF80B`
    (L436132 — the S→C 328 entry calls `sub_62C449` with its own flags).
- **Member ban/kick = C→S 91** `[u32 slotKey, u8]` (§13.12; already
  absorbed `slotStage91 [12,16,18]`). Client action path:
  `CChattingStage::sub_4D6F47` (L190723) action `case 26` — local
  **leader gate** `sub_62C6C5 == 0` → `RoomLeaderOnly` box; member-list
  name match (`_mbsicmp`) → `NotSameRoom` / `CantBanSelf` checks →
  `SureToBan` confirm → `sub_4D69C8` (L190441) sends `91`
  (`u32 = sub_62A5DF(slotKey)`, `u8 = sub_62B409()`); second sender
  `sub_5031B5` (L227419). The `BannedByLeader` strings (L189923,
  L221963) are the corresponding receive-side boxes.
- **Room rename = C→S 94** `[str]` (dual-purpose with chat/emote text —
  the absorb `[str]` covers both): action `case 27` in the same router —
  leader gate, `InvalidRoomName` (empty), `CurseWarnMsg` ×2 (curse
  filters `sub_64F450`/`sub_64F487`), 22-char limit (`> 0x16`), then
  `ctor 94 → sub_720AD0(str) → sub_661042` (L191182-85).
- **Still capture-blocked** (server policy, invisible in the client
  binary): how the reference server assigns `bit0x02` (room creator on
  create? first join?), how it handles C→S 91 (member removal + which
  broadcast — the `88 mask 0x004` member-change push already covers the
  membership delta), and whether it answers a rename 94 with any echo.
  Note S→C 15 (§13 table) is a *different* kick — server→client
  disconnect, not a member removal.

### 13.21 Round 四類再盤點 #2 — prepare-stage S→C chain (`sub_5053AF`) + enter-game stage 13

**The dispatch**: `CPrepareStage::sub_5053AF` (L228897, PyClassInformer = CPrepareStage
virtual) = the prepare stage's incoming S→C router. It reads the id as u16 via
`sub_722920` (L228920) into `v4` — **`v4` IS the raw id** (an earlier description of
this chain as "v4 = id−280" named only the first arm `v20 = v4−280`); every arm is a
cumulative subtraction, so an id = base + Σ offsets after the enclosing `== 0` tests.
Full table (this round's decode — handlers characterized only where noted):

| id | arm (after enclosing `== 0` tests) | handler |
|---|---|---|
| 94 | `v5==0` | `sub_501DBA` |
| 105 | `v6==0` | vtable[98] |
| 107 | `v7==0` | `sub_4FBE7D` |
| 108 | `v8==0` | vtable[94] |
| 109 | `v9==0` | vtable[99] |
| 110 | (`v9==1` — no arm) | falls through → `CSessionStage::sub_4D9538` default |
| 111 | `v9==2` | `sub_4FA2E6` |
| 112 | direct | `sub_502AE6` |
| 113 | `v10==0` | `sub_504DBE` |
| 114 | `v11==0` | `sub_50151A` |
| **115** | `v12==0` | **`sub_5015A8` — enter-game path A** |
| 116 | `v13==0` | `sub_4FCE8B` |
| 117 | `v14==0` | `sub_4F9BD3` |
| 118 | `v14==1` | `sub_502D04` |
| 119 | direct | `sub_4FD63F` |
| 120 | `v15==0` | `sub_4FD893` |
| 121 | `v16==0` | `sub_4FD94B` |
| 126 | `v17==0` | `sub_4FDA0B` |
| 168 | `v18==0` | `sub_4F9807` |
| 187 | `v19==0` | `sub_4FE475` |
| 231 | `v19==44` | `sub_4FBA15` |
| 261 | direct | `sub_4F898F` |
| 280 | `v20==0` | `sub_4F8A00` (pending-clear — the `PREPARE_CLEAR` knob, §13.9) |
| 365 | `v21==0` | `sub_4F99C4` |
| 366 | `v22==0` | `sub_4F99A6` (item drop — §13.17 "never trigger" list) |
| 367 | `v23==0` | `sub_4F99D6` |
| **368** | `v23==1` (⇒ `v4=368`, not 367) | **`sub_501DF4` — enter-game path B** |

(94–111 arm chain: `v5=id−94; v6=v5−11; v7=v6−2; v8=v7−1; v9=v8−1; if(v9==2)…`.)

**The enter-game request (stage 13)** — both twins end identically: after applying the
payload's per-slot state, an 8-slot readiness loop (`(*(vt+408))(this, k)` over the
just-applied slot states) — any slot not ready → `sub_62F96A(mgr, *(this+39724))`
(re-request the STORED stage, i.e. stay); all ready → `sub_4C34FF(dword_8D1818, 21,
1, 0)` + **`sub_62F96A(dword_8D1AC0, 13)`** (L226279 for 115, L226618 for 368) = the
**stage-13 (game) request — the only two `sub_62F96A(…, 13)` sites in the binary**
(this answers why the server's tracker never reaches 13: our flows have no enter-game
push). Payload difference between the twins: the trailer state entries — **115 reads
`count × [u8×5, u32]`** (L226244-53), **368 reads `count × [u8×3, u32]`**
(L226590-97). Shared body (both): the config(56)-gated 10-slot structure
(`u8 ≠0 → [3B]` / `==0 → [u32 sessionId, UserSimpleInfo (sub_4C42FB), 3B, u8]` +
config(13) `str,u32` tail + `CSlotAccessoryPacket` block) + the trailer
`u32, u16, str, u32, u8, u8, u8(count)` with the name-prefix + session-id match
check (mismatch → `InvalidMapReturnToLobby` box). The 3B flags feed
`sub_4DA3F1(this, i, flags1&0x3F, flags2&0x1F, …)` — the same packed session-flags
record as §13.20.

**Shipping an enter-game push is capture-blocked** (the ready combination inside the
3B flags that drives `vt+408`, plus the real trigger timing — server policy, absent
from the client binary); the reference server therefore never requests stage 13 and
the `[13]` family has no production path. **This round closes the coverage gap
honestly instead**: a documented **peers seam** (`harness.peers` →
`conn.setClientStage(13, "test seam")` — the same seam family as the `rooms`
pre-seed) lets the suite exercise the parses of all **13 previously-never-sent
registered ids**: the `[13]` family 288/307/308/309/310/311/315/317/318 (positive;
316/289 were already sent — negative in batch A, positive here) + 101 (positive at
`[17]` via exchange create → stage 17) + the logOnly lobbyFlag 264/299/304 —
bringing send-coverage of the 230-id census to **230/230** (217 direct before this
round). The seam changes no wire behavior; the gate itself stays proven by batch A's
negative asserts (`expected 13`).

### 13.22 Round 四類再盤點 #3 — CChatStage incoming chain (`sub_4D27EA`)

**The dispatch**: `CChatStage::sub_4D27EA` (L186877) = the chat-stage incoming
S→C router; inherited by `CSessionStage`/`CSlotStage`/`CChattingStage`, so it
covers the lobby/prepare/chat/exchange stage set (`[11,12,16,17,18]` — the same
gates the id70 absorb carries). Like the prepare router (§13.21) it reads the raw
u16 id first (`sub_722920`, L186942) and routes by cumulative subtraction; the tail
for unhandled ids is `CStage::sub_4E1393` (LABEL_107, L187297). Full decode
(this round — none of these arms was documented before unless noted):

**Branch `195 ≤ id ≤ 249`:**

| id | handler | payload (reader order) |
|---|---|---|
| 226 | `sub_4C801D` | `[u8, u32]` |
| 227 | `sub_4C7909` | `[u8]` |
| 228 | `sub_4C7A0A` | `[u8]` |
| 229 | `sub_4C7BDC` | `[u8]` |
| 230 | `sub_4C7DAE` | `[u8]` |
| 233 | `sub_4CA8CA` | `[u8, u8]` |
| 234 | `sub_4C811E` | no direct reads (delegating/bare) |
| 249 | `sub_4CC866` | `[str, u32, u32, u8]` |

**Branch `id > 249`** (`v23 = id − 264`):

| id | handler | payload (reader order) |
|---|---|---|
| 264 | in-chain + `sub_4CB8F4` | `[u8, u8]` pre-read → `sub_676B8C(dword_8D1AD0, …)` flag store, then `sub_4CB8F4` reads `[u8]` — the **lobby-flag fill** (the S→C side of the `lobbyFlag*` pair; our C→S 264/299/304 acks are registered logOnly) |
| 266 | *(no arm)* | falls through to `CStage::sub_4E1393` |
| 323 | in-chain | `[u8 flag]`; flag ≠ 0 → `[u32 count, count × game-id entries (sub_46F88D → CGameIdListDlg)]` → the game-id **search-results** push (count 0 → `NoSearchResult`); flag == 0 → `DbErrOrNotExistId` box. Its request pairing is **unidentified** (capture-blocked) |
| 324 | in-chain | bare (no reads) → `CNexonClubDlg` confirm → client sends **C→S 325 `[str, str]`** (absorbed, batch C) |
| 325 | in-chain | bare (no reads) → `ToggleItemUnlimited` UI notice |
| 361 | `sub_4D025E` | `[u8, u8, str]` → `TimeGiftWinningMsg` box → stage VT+280 (signature matches `sub_4D036A`, the kind-0 sender) → client sends **C→S 70 `[u8 0, str]`** (absorbed) |

**Branch `id ≤ 194`:**

| id | handler | payload (reader order) |
|---|---|---|
| 17 | `sub_4D146C` | `[u32, u8]` |
| 20 | `sub_4D1115` | `[u8]` |
| 22 | `sub_4C81EB` (gated: `dword_8D1ACC+36/+172` both empty) | no direct reads |
| 23 | `sub_4CFFF6` | `[u8]` |
| 25 | `sub_4CB8F4` (via LABEL_106 — no pre-read, unlike 264) | `[u8]` |
| 26 | `sub_4CD76B` | `[u8]` |
| 27 | `sub_4C819D` | no direct reads |
| 30 | `sub_4CBCAD` | `[u16, str]` |
| 47 | `sub_4CC803` | no direct reads |
| 55 | `sub_4C89B0` | `[u32 × 14]` (fixed record) |
| 56 | `sub_4CD513` | `[u32, u32]` |
| 74 | gated `sub_4DAC74(this)≠0` → `sub_4CE82E`, else `dword_8D89E8/EC==0` → `sub_4CDD43` | both: `[u8, u8, u32, str, u16, str, u8]` |
| 76 | stage VT+344 | virtual target not decompiled |
| 80 | `sub_4CAE54` | `[u8, u8]` |
| 122 | `sub_4CD97D` | `[u8, u16, u16, u8]` |
| 194 | `sub_4CED17` | `[u16, u8]` |

Same-id-opposite-direction applies throughout (lesson 57): e.g. **C→S 74/76/80/122
are absorbed census ids** while the table rows are their **S→C** twins.

**Status**: every push *trigger* for this family is capture-blocked (server events:
time-gift win, NexonClub prompt, search results, flag fills, UI notices) — so the
reference server ships none of them and no absorb/test changed this round; the two
response pairings it does surface (**361 → C→S 70**, **324 → C→S 325**) both land
on already-absorbed ids. **Remaining unmapped incoming routers** (the next audit
angle): `CGameStage::sub_524A9A` (L258126, stage 13), `CExchangeStage::sub_5C80FF`
(L404096), `CShopStageNew::sub_58BD9E` (L356803), `CLoginStage(China)
::sub_5D5D83/5D0E7A` (L415365/L411452), `CCreditStage::sub_4D8632` (L191936 —
routes only S→C 7), plus the `CSessionStage::sub_4D9538` base (L192693).

### 13.23 Round 四類再盤點 #4 — remaining stage routers + the receive funnel + response pairs

All remaining unmapped routers from the §13.22 closing note are now decoded
(structure + per-arm ids; reader orders only where a pairing or catalog entry
needs them). Line refs `CA.exe.c`. The bare `id → handler` maps were already
extracted in `notes_dispatch_tables.txt`; this adds the branch structure, the
fall-through semantics, and the **C→S responses each router provokes**.

#### The receive funnel (nothing is ever silently dropped)

```
stage router (stage special ids, most arms `return`)
  └─ no-match / after-arm rewind `a2[7]=0`
       → CSessionStage::sub_4D9538   (base: 7/20/103/104/135/136/190)
            └─ no-match → CChatStage::sub_4D27EA  (§13.22: 195–249/>249/≤194)
                 └─ no-match → CStage::sub_4E1393 (generic switch, notes map)
                      └─ LABEL_152 global fan-out (each with cursor rewind):
                         dword_8D2768+8 → sub_66CD65
                         dword_8D89E8    → sub_59A573   (config30 object)
                         dword_8D89EC    → sub_59407A
                         dword_8D29F8    → sub_47816F
                         config bit17 ∧ dword_8D8EB0 → sub_646DB8
```

`CStage::sub_4E1393`'s `default:` is `goto LABEL_152` — the fan-out runs for
unmatched ids too (L200470, label at L200287).

#### Router catalogs

| Router | Line | S→C ids (specials before the funnel) | Notes |
|--------|------|--------------------------------------|-------|
| `CSessionStage::sub_4D9538` (base) | L192693 | **7** → `sub_4D9281` (then falls on), **20** → `sub_4D91B3`, **103** → `vt+364`, **104** → `vt+372`, **135** → `sub_4D921F`, **136** → `[u8]` → `sub_62A5B7(dword_8D1814, v)` store, **190** → `sub_4D9264` | **`sub_4D91B3` has no body in the dump** (called at L192709 + L404203 only) — unknown, recorded below |
| `CGameStage::sub_524A9A` | L258126 | **>275**: 276/277/278/367/369; **184<·≤275**: 275/185/187/193/194/270; **160<·≤184**: 184 + switch {161,167,168,169,170,171,172,173,174,176,177,183}; **≤160**: 160/142/137/138/139/140/127(`[u8]`)/16(bare)/20/22/105/122 + switch {143,144,145,147,148,149,151,152,154,156,157,159} | LABEL_81 = `sub_5FD97C(dword_9195CC)` + `CSessionStage::sub_4D9538` (funnel entry). **47 handlers scanned: only `sub_5167AB` (185) builds a packet → C→S 146** |
| `CExchangeStage::sub_5C80FF` | L404096 | **>116**: 117/118/128/129/130/131/132; **=116**; **104<·<116**: 105(`vt+388`)/107/108(`vt+376`); **≤104**: 104(`vt+372`), switch {7, 20, 33, 103(`vt+364`)} | no handler builds a packet (13 scanned); 20 → `sub_4D91B3` (same missing body) |
| `CShopStageNew::sub_58BD9E` | L356803 | **≤214**: 214/100/104/118/199(+funnel)/200/202/205; **>214**: 215(`[u32]` → `sub_60529D(*(this+51752))`)/238/255/289/290/366/372 | **id200's arm itself builds C→S 277** `[u8 2, u8 (this+69484)]` (L356878, gate `dword_8D89E8==0 ∧ (bit17 off ∨ …)`); 199 + the 200-gate-else fall to LABEL_31 (funnel) |
| `CLoginStage::sub_5D5D83` | L415365 | {4,5,6,11,12,57,59} | already §12.5 |
| `CLoginStageChina::sub_5D0E7A` | L411452 | **>43**: 44/45/357/358/359; **=43**; **≤43**: 4/5/6/11/12/39 | tail: two conditional re-feeds — `*(this+39680)` → `sub_5CCEAC`, `dword_8D3384` → `sub_4B0339`. 5/6/11 mirror the §12.5 non-China semantics (ErrInCheckingId/ErrInRegisteringId boxes; `str+3×u16+u8` stream). **39** → stream→`str` → "Client_NoticeMsg" dialog. 44/45 = register-result dialogs (gate `dword_8D3394`). **357** builds **C→S 385**, **358** → **386**, **359** → **387** |
| `CCreditStage::sub_4D8632` | L191936 | **7** → `sub_4D861A` = `PostQuitMessage(0)` (client quits) | else rewind → base funnel |
| `CSquareStage::sub_5F0B15` | (map) | 41 handlers | **352** → `sub_5EC6B5` builds **C→S 76**; 367/368/380/382 builders as §13.17 |
| `sub_5BE9D6` (config-30-gated layer) | L397050 | 13 handlers, entered only when `sub_6550AD(30)` (L368158) | **309** → `sub_5BC7C1` builds **C→S 348** |
| generic `CStage::sub_4E1393` | L199889 | big switch (notes map L2) + LABEL_152 fan-out | **78** → `sub_4DB48D` builds **82 + 365** (§13.15); **263** → `sub_618615` builds **280**; **311** → `sub_4E0571` builds **357** `[u8 2, str, str]` (gate `sub_6214E5()`); **317** → `sub_4DBF28` builds **358** `[u32]`; **320** → `sub_4DC9E8` builds **359**; **381** → `sub_630792` builds **389** (§12.4) |

#### Response-pair catalog (S→C trigger → the C→S the client answers)

All C→S sides are already absorbed (census rows exist for every build site);
these links tell the server **what to expect after a push**:

| S→C | → C→S | built at | condition |
|-----|-------|----------|-----------|
| 78 | 82 `[empty]` + 365 `[empty]` | L194818/194823 | always / config25 (§13.15) |
| 100 | 368 `[empty]` | (§13.16) | SQUARE_ENTRY flow |
| 185 | 146 `[u8 1]` | L246388 | game `sub_5167AB` |
| 199 | 272 | L352724 | shop `sub_586535` (def L352692) |
| 200 | 306 + 277 `[u8 2, u8 slot]` | L354141 / L356878 | shop; 277 gated (bit17/dword_8D89E8) |
| 263 | 280 | L474667 | `sub_618615` else-branch (param mismatch → reset+flush) |
| 309 | 348 | L395401 | config30 layer |
| 311 | 357 `[u8 2, str, str]` | L199228 | gate `sub_6214E5()` |
| 317 | 358 `[u32]` | L195462 | always in handler |
| 320 | 359 | L196248 | handler |
| 350 | 380 | (§13.16) | square |
| 352 | 76 `[u16, u32, (u8 1), str]` | L433690 | `sub_5EC6B5`: reads `[u16, u32]`, stores u32 via `sub_62A59C(dword_8D1814)` |
| 354 | 382 | (§13.16) | square |
| 357 | 385 | L410140+ | China login ecard |
| 358 | 386 | L410196+ | China login ecard |
| 359 | 387 | L411101+ | China login ecard |
| 368 | 367 (§13.16) / 328 push | — | square arrival |
| 381 | 389 `[u32]` | (§12.4) | lobby enter |

#### New unknowns recorded this round

- **`sub_4D91B3` (base id7/id20 handler) has no body in the dump** — two call
  sites (L192709, L404203), no `(004D91B3)` function record anywhere in
  `CA.exe.c`. The decompiler emitted calls to an undumped function; anything
  beyond "the base/exchange router routes S→C 7/20 here" stays unknown
  (capture-blocked class — do not invent).
- Shop id205's handler `sub_58A45C` is 834 lines of UI with no packet builds
  (characterized terminal).
- The generic router's five LABEL_152 fan-out targets are config/object-gated
  stores (no packets) — their internal readers were not expanded (no pairing
  or census impact).

**Verification (this round)**: builder sweep (7 ctor/rewriter forms) →
built 232, built∖census = {1, 186} (documented exclusions), census∖built = ∅;
census ↔ registered bijection 230 == 230 (both diffs ∅); send-coverage
230/230; hardcode spot-checks (AES 0x63CAACE3/0x53351D9C, masks 0xA569/
0x96CA5395, row derive `(B^142)−231`) present in `server/src/crypto/*` +
`protocol/greeting.ts`; suite + tsc unchanged (docs-only round).
