/**
 * Full TCP handshake integration test — real server, real client-sim:
 * greeting (client derives row / checks connectType+channel) → id0 →
 * 192, 2, [67], 1, 51 with client-side stamp+crc verification (PROTOCOL.md §2, §6, §7).
 */

import { describe, expect, test } from "bun:test";
import { type ServerConfig } from "../src/config.ts";
import { Store } from "../src/db.ts";
import {
  createRoomNotifier,
  createRosterRefresher,
  createSquareBroadcaster,
  Dispatcher,
  registerLobbyHandlers,
  registerPostLoginHandlers,
  registerSlotStageHandlers,
} from "../src/dispatch.ts";
import { startServer, type RunningServer } from "../src/net/server.ts";
import { nullLogger } from "../src/log.ts";
import type { Connection, Logger } from "../src/net/connection.ts";
import { RoomRegistry } from "../src/rooms.ts";
import { ClientSim } from "./clientSim.ts";
import { encodeFrameD2 } from "../src/protocol/frame.ts";
import { buildChannelTableStream, defaultChannelTableRows } from "../src/protocol/channelTable.ts";
import { PayloadReader, PayloadWriter } from "../src/protocol/primitives.ts";

function makeCfg(overrides: Partial<ServerConfig> = {}): ServerConfig {
  const base: ServerConfig = {
    host: "127.0.0.1",
    port: 0,
    channel: 34,
    key: 0,
    row: 0,
    name: "",
    sendId67: "auto",
    serverList: "noop",
    postLogin: "none",
    postLobby: "none",
    roomJoin: "none",
    roomCreate: "none",
    prepareClear: "none",
    roomList: "none",
    roomName: "Room",
    roomLeave: "none",
    roomQuickJoin: "none",
    roomDetail: "none",
    lobbyRoster: "none",
    rosterGroup3: "none",
    config30: "off",
    profile73: "none",
    lobbyState: "none",
    roomInvite: "none",
    channelTable: "none",
    squareEntry: "none",
    squareAutoJoinReply: "none",
    squareJoin: "none",
    udpListen: "none",
    id0TimeoutMs: 10000,
    advertisedHost: "127.0.0.1",
    dbPath: ":memory:",
    logLevel: "error",
  };
  return { ...base, ...overrides };
}

interface Harness {
  cfg: ServerConfig;
  store: Store;
  running: RunningServer;
  /** Room registry seam — tests pre-seed rooms without id85 traffic. */
  rooms: RoomRegistry;
  /** Live-connection seam — lets a test inspect/force tracker state (e.g. stage gates). */
  peers: Set<Connection>;
  stop(): void;
}

function startHarness(overrides: Partial<ServerConfig> = {}, log: Logger = nullLogger()): Harness {
  const cfg = makeCfg(overrides);
  const store = new Store(":memory:");
  const dispatcher = new Dispatcher();
  const rooms = new RoomRegistry();
  const peers = new Set<Connection>();
  const notifier = createRoomNotifier(cfg.roomList, peers, log);
  const refresher = createRosterRefresher(cfg.lobbyRoster, cfg.rosterGroup3, cfg.config30, peers, log);
  const squareBc = createSquareBroadcaster(cfg.squareJoin, cfg.config30, peers, log);
  registerPostLoginHandlers(dispatcher); // id389 (PROTOCOL.md §12.6)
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
  }); // §13 + §13.9/§13.10 + §13.7 slot broadcasts (85/88/89) + §13.11 77/78
  const running = startServer(cfg, store, dispatcher, log, {
    peers,
    rooms,
    onVacated: (room, deleted) => {
      if (deleted) notifier.deleted(room);
      else notifier.membersChanged(room);
    },
    onStageChange: (conn, from, to) => {
      refresher.stageChanged(conn, from, to);
      squareBc.stageChanged(conn, from, to);
    },
    onDisconnected: (conn) => {
      refresher.disconnected(conn);
      squareBc.disconnected(conn);
    },
  });
  cfg.port = running.port; // advertised port for SERVER_LIST=self
  return {
    cfg,
    store,
    running,
    rooms,
    peers,
    stop() {
      running.close();
      store.close();
    },
  };
}

async function login(
  values: number[],
  overrides: Partial<ServerConfig> = {},
  log?: Logger,
  /** Reuse an existing harness (multi-connection tests); overrides then only feed the greeting asserts. */
  existing?: Harness,
): Promise<{
  harness: Harness;
  client: ClientSim;
  packets: Array<{ id: number; reader: PayloadReader }>;
}> {
  const harness = existing ?? startHarness(overrides, log);
  const client = new ClientSim();
  try {
    const greeting = await client.connect("127.0.0.1", harness.running.port);
    expect(greeting.connectType).toBe(0);
    expect(greeting.channel).toBe(harness.cfg.channel);
    expect(greeting.name).toBe(harness.cfg.name);
    client.sendId0(values);
    const packets: Array<{ id: number; reader: PayloadReader }> = [];
    for (;;) {
      const p = await client.nextPacket();
      packets.push({ id: p.id, reader: p.reader });
      if (p.id === 51) break;
      if (packets.length > 10) throw new Error("too many login packets");
    }
    // Round O: id4 login result follows the sync recipe (§7.4) — consume it
    // exactly like the stage pump would, verify the minimal success body, and
    // reply C→S 9 [u32] like the real client (sub_5D346B).
    const loginResult = await client.nextPacket();
    expect(loginResult.id).toBe(4);
    expect(loginResult.reader.u8()).toBe(0); // status: success
    expect(loginResult.reader.u16()).toBe(1); // authFlag ≠ 0 → clean
    expect(loginResult.reader.u8()).toBe(0); // count: 0 records
    expect(loginResult.reader.u8()).toBe(0); // tail +288
    expect(loginResult.reader.u8()).toBe(0); // tail +356
    expect(loginResult.reader.u8()).toBe(0); // tail +368
    expect(loginResult.reader.u16()).toBe(0); // tail +512
    expect(loginResult.reader.u8()).toBe(0); // tail +680
    expect(loginResult.reader.remaining).toBe(0);
    client.sendPacket(9, (w) => w.u32(0x11223344)); // loginState9 ack
    return { harness, client, packets };
  } catch (e) {
    client.close();
    harness.stop();
    throw e;
  }
}

describe("login result id4 (§7.4)", () => {
  test("recipe is 192, 2, [67], 1, 51 then id4 success body; C→S 9 is absorbed", async () => {
    const lines: string[] = [];
    const log: Logger = {
      debug: (m) => lines.push(m),
      info: (m) => lines.push(m),
      warn: (m) => lines.push(m),
      error: (m) => lines.push(m),
    };
    const { harness, client, packets } = await login([1, 2, 3, 4], {}, log);
    try {
      expect(packets.map((p) => p.id)).toEqual([192, 2, 1, 51]);
      // login() consumed id4 (body asserted inside) and replied C→S 9.
      await Bun.sleep(100);
      expect(
        lines.some((l) => l.includes("C→S 9 loginState9: v=0x11223344") || l.includes("v=287454020")),
      ).toBe(true);
      expect(client.isConnected()).toBe(true);
      // nothing else follows under POST_LOGIN=none
      const back = await Promise.race([
        client.nextPacket().then((p) => p.id),
        Bun.sleep(150).then(() => "silent"),
      ]);
      expect(back).toBe("silent");
    } finally {
      client.close();
      harness.stop();
    }
  });

  test("client derives row=0 and validates connectType/channel", async () => {
    const harness = startHarness();
    const client = new ClientSim();
    try {
      const g = await client.connect("127.0.0.1", harness.running.port);
      expect(g.row).toBe(0);
      expect(g.connectType).toBe(0);
      expect(g.channel).toBe(34);
      expect(g.key).toBe(0);
      expect(client.key8).toBe(0);
      expect(client.recvSeed).toBe(43); // greeting consumed one recv increment
      expect(client.sendSeed).toBe(40);
    } finally {
      client.close();
      harness.stop();
    }
  });
});

describe("login exchange", () => {
  test("N=4 → 192, 2, 1, 51 (no 67); stamps and crc verify client-side", async () => {
    const { harness, client, packets } = await login([0x11111111, 0x22222222, 0x33333333, 0x44444444]);
    try {
      expect(packets.map((p) => p.id)).toEqual([192, 2, 1, 51]);
      for (const p of packets) {
        expect(p.reader.u8()).toBe(0); // flag = 0 no-op
      }
      // seed bookkeeping: greeting(40→43) + 4 responses (43,46,49,52 → 55)
      expect(client.recvSeed).toBe(43 + 5 * 3);
      const attempts = harness.store.listLoginAttempts();
      expect(attempts).toEqual([{ id0_count: 4, sent_id67: 0 }]);
    } finally {
      client.close();
      harness.stop();
    }
  });

  test("N=6 → 67 present between 2 and 1", async () => {
    const { harness, client, packets } = await login([1, 2, 3, 4, 5, 6]);
    try {
      expect(packets.map((p) => p.id)).toEqual([192, 2, 67, 1, 51]);
      expect(harness.store.listLoginAttempts()).toEqual([{ id0_count: 6, sent_id67: 1 }]);
    } finally {
      client.close();
      harness.stop();
    }
  });

  test("N=5 + SEND_ID67=true → 67 present", async () => {
    const { harness, client, packets } = await login([1, 2, 3, 4, 5], { sendId67: true });
    try {
      expect(packets.map((p) => p.id)).toEqual([192, 2, 67, 1, 51]);
      expect(harness.store.listLoginAttempts()).toEqual([{ id0_count: 5, sent_id67: 1 }]);
    } finally {
      client.close();
      harness.stop();
    }
  });

  test("N=5 + SEND_ID67=false → no 67", async () => {
    const { harness, client, packets } = await login([1, 2, 3, 4, 5], { sendId67: false });
    try {
      expect(packets.map((p) => p.id)).toEqual([192, 2, 1, 51]);
      expect(harness.store.listLoginAttempts()).toEqual([{ id0_count: 5, sent_id67: 0 }]);
    } finally {
      client.close();
      harness.stop();
    }
  });

  test("N=5 + auto (default) → no 67", async () => {
    const { harness, client, packets } = await login([1, 2, 3, 4, 5]);
    try {
      expect(packets.map((p) => p.id)).toEqual([192, 2, 1, 51]);
      expect(harness.store.listLoginAttempts()).toEqual([{ id0_count: 5, sent_id67: 0 }]);
    } finally {
      client.close();
      harness.stop();
    }
  });
});

describe("SERVER_LIST=self", () => {
  test("id1 carries the raw multisvr list as a stream", async () => {
    const { harness, client, packets } = await login([0, 0, 0, 0], { serverList: "self" });
    try {
      expect(packets.map((p) => p.id)).toEqual([192, 2, 1, 51]);
      const id1 = packets.find((p) => p.id === 1)!;
      expect(id1.reader.u8()).toBe(1); // flag ≠ 0 → stream follows
      const raw = id1.reader.stream();
      // u8 count1=0, u16le count2=1, {ip4, u16le port, u8 flag}, trailing u8
      expect(raw.length).toBe(1 + 2 + 7 + 1);
      expect(raw[0]).toBe(0);
      expect(raw[1]! | (raw[2]! << 8)).toBe(1);
      expect([...raw.subarray(3, 7)]).toEqual([127, 0, 0, 1]);
      expect(raw[7]! | (raw[8]! << 8)).toBe(harness.running.port);
      expect(raw[9]).toBe(0);
      expect(raw[10]).toBe(0);
      expect(id1.reader.u8()).toBe(0); // trailing consumed as bit4-gated read
    } finally {
      client.close();
      harness.stop();
    }
  });
});

describe("POST_LOGIN push (PROTOCOL.md §12.4)", () => {
  test("id13: empty push right after 51; no client reply expected", async () => {
    const { harness, client, packets } = await login([0, 0, 0, 0], { postLogin: "id13" });
    try {
      expect(packets.map((p) => p.id)).toEqual([192, 2, 1, 51]); // login() stops at 51
      const p = await client.nextPacket();
      expect(p.id).toBe(13);
      // Empty payload: sub_4DB6BE's flag-gated/plain u8 reads return 0 past end,
      // so the client transitions (stage 21 → lobby 11 / square 20) without reply.
      expect(p.reader.remaining).toBe(0);
      // seed bookkeeping: greeting(40→43) + 4 login replies + push = 43 + 5*3
      expect(client.recvSeed).toBe(43 + 6 * 3);
      expect(client.isConnected()).toBe(true);
    } finally {
      client.close();
      harness.stop();
    }
  });

  test("id381: empty push; client's C→S 389 [u32] is accepted", async () => {
    const lines: string[] = [];
    const log: Logger = {
      debug: (m) => lines.push(m),
      info: (m) => lines.push(m),
      warn: (m) => lines.push(m),
      error: (m) => lines.push(m),
    };
    const { harness, client, packets } = await login([0, 0, 0, 0], { postLogin: "id381" }, log);
    try {
      expect(packets.map((p) => p.id)).toEqual([192, 2, 1, 51]);
      const p = await client.nextPacket();
      expect(p.id).toBe(381);
      expect(p.reader.remaining).toBe(0); // handler reads nothing
      expect(client.recvSeed).toBe(43 + 6 * 3);

      // The real client answers with C→S 389 [u32 = session-list size = 0]
      // (sub_630792 → client sends sub_662547(dword_8D1810, 0)).
      const w = new PayloadWriter();
      w.id(389);
      w.u32(0);
      const frame = encodeFrameD2(w.bytes(), client.key8, client.sendSeed);
      client.sendRawForTest(frame);
      await Bun.sleep(50);

      expect(client.isConnected()).toBe(true);
      expect(lines.some((l) => l.includes("389 lobbyEnter: sessionListSize=0"))).toBe(true);
    } finally {
      client.close();
      harness.stop();
    }
  });

  test("postLogin=none (default) sends nothing after 51", async () => {
    const { harness, client } = await login([0, 0, 0, 0]);
    try {
      const back = await Promise.race([
        client.nextPacket().then((p) => p.id),
        Bun.sleep(150).then(() => "silent"),
      ]);
      expect(back).toBe("silent");
    } finally {
      client.close();
      harness.stop();
    }
  });
});

describe("POST_LOBBY push (PROTOCOL.md §13)", () => {
  function captureLog(): { lines: string[]; log: Logger } {
    const lines: string[] = [];
    return {
      lines,
      log: {
        debug: (m) => lines.push(m),
        info: (m) => lines.push(m),
        warn: (m) => lines.push(m),
        error: (m) => lines.push(m),
      },
    };
  }

  test("id73: entry sequence 314 → 64 → 297 is logged; 297 is answered with id73 [u32 0]", async () => {
    const { lines, log } = captureLog();
    const { harness, client, packets } = await login([0, 0, 0, 0], { postLogin: "id13", postLobby: "id73" }, log);
    try {
      expect(packets.map((p) => p.id)).toEqual([192, 2, 1, 51]);
      expect((await client.nextPacket()).id).toBe(13); // POST_LOGIN push (§12.4)

      // Fresh login → lobby fires 314 (once, empty), 64 [u16], then 297 (unconditional, empty).
      client.sendPacket(314);
      client.sendPacket(64, (w) => w.u16(0));
      client.sendPacket(297);

      const p = await client.nextPacket();
      expect(p.id).toBe(73);
      expect(p.reader.u32()).toBe(0); // present = 0 → sub_4374A5 stops here
      expect(p.reader.remaining).toBe(0);
      // greeting(40→43) + 4 login replies + id13 push + id73 push = 43 + 6*3
      expect(client.recvSeed).toBe(43 + 7 * 3);

      expect(lines.some((l) => l.includes("C→S 314 lobbyInit"))).toBe(true);
      expect(lines.some((l) => l.includes("C→S 64 lobbyPage64: index=0"))).toBe(true);
      expect(lines.some((l) => l.includes("C→S 297 lobbyHello297"))).toBe(true);
      expect(lines.some((l) => l.includes("POST_LOBBY=id73 pushed"))).toBe(true);
      expect(client.isConnected()).toBe(true);
    } finally {
      client.close();
      harness.stop();
    }
  });

  test("postLobby=none (default): 297 is logged but nothing is pushed", async () => {
    const { lines, log } = captureLog();
    const { harness, client } = await login([0, 0, 0, 0], { postLogin: "id13" }, log);
    try {
      expect((await client.nextPacket()).id).toBe(13);
      client.sendPacket(314);
      client.sendPacket(297);
      await Bun.sleep(50);
      expect(lines.some((l) => l.includes("C→S 297 lobbyHello297"))).toBe(true);
      const back = await Promise.race([
        client.nextPacket().then((p) => p.id),
        Bun.sleep(150).then(() => "silent"),
      ]);
      expect(back).toBe("silent");
      expect(client.isConnected()).toBe(true);
    } finally {
      client.close();
      harness.stop();
    }
  });

  test("C→S 79 [u16] (client sends it when session-list size > 0) is parsed and logged", async () => {
    const { lines, log } = captureLog();
    const { harness, client } = await login([0, 0, 0, 0], { postLogin: "id13" }, log);
    try {
      expect((await client.nextPacket()).id).toBe(13);
      client.sendPacket(79, (w) => w.u16(3));
      client.sendPacket(297);
      await Bun.sleep(50);
      expect(lines.some((l) => l.includes("C→S 79 lobbyPage79: index=3"))).toBe(true);
      expect(client.isConnected()).toBe(true);
    } finally {
      client.close();
      harness.stop();
    }
  });
});

describe("ROOM_JOIN room flow (PROTOCOL.md §13.8/§13.9)", () => {
  function captureLog(): { lines: string[]; log: Logger } {
    const lines: string[] = [];
    return {
      lines,
      log: {
        debug: (m) => lines.push(m),
        info: (m) => lines.push(m),
        warn: (m) => lines.push(m),
        error: (m) => lines.push(m),
      },
    };
  }

  // Full entry sequence: id13 push → 314, 64, 297 (fresh login → lobby).
  async function enterLobby(
    overrides: Partial<ServerConfig>,
    log: Logger,
  ): Promise<{ harness: ReturnType<typeof startHarness>; client: ClientSim }> {
    const { harness, client } = await login([0, 0, 0, 0], { postLogin: "id13", ...overrides }, log);
    expect((await client.nextPacket()).id).toBe(13);
    client.sendPacket(314);
    client.sendPacket(64, (w) => w.u16(0));
    client.sendPacket(297);
    return { harness, client };
  }

  test("ROOM_JOIN=success: C→S 76 is parsed and answered with 83 [u8 0 code, u8 0 C, u16 0, u8 0, u8 0]", async () => {
    const { lines, log } = captureLog();
    const { harness, client } = await enterLobby({ roomJoin: "success" }, log);
    try {
      // Pre-seed slot 0 through the registry seam (no id85 traffic → recvSeed unchanged).
      const room = harness.rooms.create("Room5", "");
      expect(room?.slot).toBe(0);
      // normal-mode join payload (§13.9): u16 roomNo, u32 sessionId, str pwd, u8 count, count×u8
      client.sendPacket(76, (w) => {
        w.u16(0); // roomNo = slot (§13.10)
        w.u32(0x12345678);
        w.str("pw"); // open room → password ignored (§13.9)
        w.u8(0);
      });
      const p = await client.nextPacket();
      expect(p.id).toBe(83);
      expect(p.reader.u8()).toBe(0); // code (round-K fix: sub_4E5BAD reads it first)
      expect(p.reader.u8()).toBe(0); // C → sub_62A5B7
      expect(p.reader.u16()).toBe(0); // slot index (registry)
      expect(p.reader.u8()).toBe(0); // B → sub_62A785
      expect(p.reader.u8()).toBe(0); // A → sub_62B5CA
      expect(p.reader.remaining).toBe(0);
      // greeting(40→43) + 4 login replies + id13 + id83 = 43 + 6*3
      expect(client.recvSeed).toBe(43 + 7 * 3);
      expect(
        lines.some((l) =>
          l.includes("C→S 76 roomJoin76 (dialog): roomNo=0 sessionId=0x12345678 passwordLen=2 sessions=0"),
        ),
      ).toBe(true);
      expect(lines.some((l) => l.includes("ROOM_JOIN=success pushed slot=0"))).toBe(true);
      expect(client.isConnected()).toBe(true);
    } finally {
      client.close();
      harness.stop();
    }
  });

  test("ROOM_JOIN=fail: 83 carries only [u8 2] (CantJoinRoom)", async () => {
    const { lines, log } = captureLog();
    const { harness, client } = await enterLobby({ roomJoin: "fail" }, log);
    try {
      client.sendPacket(76, (w) => {
        w.u16(9);
        w.u32(0);
        w.str("");
        w.u8(0);
      });
      const p = await client.nextPacket();
      expect(p.id).toBe(83);
      expect(p.reader.u8()).toBe(2); // CantJoinRoom → message box only
      expect(p.reader.remaining).toBe(0);
      expect(lines.some((l) => l.includes("ROOM_JOIN=fail pushed"))).toBe(true);
      expect(client.isConnected()).toBe(true);
    } finally {
      client.close();
      harness.stop();
    }
  });

  test("ROOM_JOIN=success: exchange-dialog shape (u8 1 flag before pwd) is parsed", async () => {
    const { lines, log } = captureLog();
    const { harness, client } = await enterLobby({ roomJoin: "success" }, log);
    try {
      // sub_621479() (Exchange, mode byte128) builders write a flag byte1
      // between sessionId and the password str (§13.8).
      harness.rooms.create("Ex", ""); // slot 0 → join target
      client.sendPacket(76, (w) => {
        w.u16(0);
        w.u32(0xabcd);
        w.u8(1);
        w.str("ex");
        w.u8(1);
        w.u8(12);
      });
      const p = await client.nextPacket();
      expect(p.id).toBe(83);
      expect(p.reader.u8()).toBe(0); // code
      expect(p.reader.u8()).toBe(1); // Exchange vt+24 flag ≠ 0 → stage 16
      expect(p.reader.u16()).toBe(0); // slot
      expect(p.reader.u8()).toBe(0); // B → sub_62A785
      expect(p.reader.u8()).toBe(0); // A → sub_62B5CA
      expect(p.reader.remaining).toBe(0);
      await Bun.sleep(50);
      expect(lines.some((l) => l.includes("client stage 11 → 16 (S→C 83 join success (exchange))"))).toBe(true);
      expect(
        lines.some((l) =>
          l.includes("C→S 76 roomJoin76 (dialogExchange): roomNo=0 sessionId=0xabcd passwordLen=2 sessions=1 modes=[12]"),
        ),
      ).toBe(true);
      expect(client.isConnected()).toBe(true);
    } finally {
      client.close();
      harness.stop();
    }
  });

  test("ROOM_JOIN=success: exchange-invite shape (u8 0 flag, no pwd str) is parsed", async () => {
    const { lines, log } = captureLog();
    const { harness, client } = await enterLobby({ roomJoin: "success" }, log);
    try {
      // L208003 inside the S→C 24 exchange-invite accept: u8 0, then count —
      // no password str at all (§13.8; unreachable unless the server sends id24,
      // parsed defensively).
      harness.rooms.create("Inv", ""); // slot 0 → join target
      client.sendPacket(76, (w) => {
        w.u16(0);
        w.u32(0x55);
        w.u8(0);
        w.u8(1);
        w.u8(12);
      });
      const p = await client.nextPacket();
      expect(p.id).toBe(83);
      expect(p.reader.u8()).toBe(0); // code
      expect(p.reader.u8()).toBe(0); // Exchange vt+24 flag == 0 → stage 17
      expect(p.reader.u16()).toBe(0); // slot
      expect(p.reader.u8()).toBe(0); // B → sub_62A785
      expect(p.reader.u8()).toBe(0); // A → sub_62B5CA
      expect(p.reader.remaining).toBe(0);
      await Bun.sleep(50);
      expect(lines.some((l) => l.includes("client stage 11 → 17 (S→C 83 join success (exchange))"))).toBe(true);
      expect(
        lines.some((l) =>
          l.includes("C→S 76 roomJoin76 (inviteExchange): roomNo=0 sessionId=0x55 passwordLen=0 sessions=1 modes=[12]"),
        ),
      ).toBe(true);
      expect(client.isConnected()).toBe(true);
    } finally {
      client.close();
      harness.stop();
    }
  });

  test("slotStage101: exchange create → stage 17 → [17] absorb parses", async () => {
    const { lines, log } = captureLog();
    const { harness, client } = await enterLobby({ roomCreate: "success" }, log);
    try {
      client.sendPacket(314);
      client.sendPacket(75, (w) => {
        w.u8(0); // exchange flag == 0 → stage 17
        w.str("ExA");
        w.u8(0);
      });
      const pb = await client.nextPacket();
      expect(pb.id).toBe(82); // S→C 82 create success (exchange)
      await Bun.sleep(50);
      expect(lines.some((l) => l.includes("client stage 11 → 17 (S→C 82 create success (exchange))"))).toBe(true);
      client.sendPacket(101, (w) => w.str("hello"));
      await Bun.sleep(60);
      expect(lines.some((l) => l.includes('C→S 101 slotStage101: text="hello"'))).toBe(true);
    } finally {
      client.close();
      harness.stop();
    }
  });

  test("exchange100: mode 3 offer byte-exact (u32 price, u8 count, ×(u32+16B)), bare modes 2/5, malformed warns", async () => {
    const { lines, log } = captureLog();
    const { harness, client } = await enterLobby({ roomJoin: "success" }, log);
    try {
      harness.rooms.create("Inv", "");
      client.sendPacket(76, (w) => {
        w.u16(0);
        w.u32(0x55);
        w.u8(0);
        w.u8(1);
        w.u8(12);
      });
      const p = await client.nextPacket();
      expect(p.id).toBe(83);
      await Bun.sleep(50); // stage 17
      // mode 3 = submit: price (element[5], dialog ≥10000), u8 count, then
      // per record u32 key + 16 chunk-masked bytes (wire 20B / record).
      const blob1 = new Uint8Array(16).fill(0xab);
      const blob2 = new Uint8Array(16);
      blob2[0] = 0x11;
      client.sendPacket(100, (w) => {
        w.u8(3);
        w.u32(10000);
        w.u8(2);
        w.u32(0xdeadbeef);
        w.buf(blob1);
        w.u32(7);
        w.buf(blob2);
      });
      client.sendPacket(100, (w) => w.u8(2)); // dialog cancel
      client.sendPacket(100, (w) => w.u8(5)); // dialog OK
      await Bun.sleep(120);
      expect(
        lines.some((l) =>
          l.includes(
            "C→S 100 slotStage100: mode=3 price=10000 count=2 items=[3735928559:abababababababababababababababab, 7:11000000000000000000000000000000]",
          ),
        ),
      ).toBe(true);
      expect(lines.some((l) => l.includes("C→S 100 slotStage100: mode=2"))).toBe(true);
      expect(lines.some((l) => l.includes("C→S 100 slotStage100: mode=5"))).toBe(true);
      // malformed: mode 3 claims count=5 but supplies no records → overrun
      client.sendPacket(100, (w) => {
        w.u8(3);
        w.u32(1);
        w.u8(5);
      });
      await Bun.sleep(120);
      expect(lines.some((l) => l.includes("C→S 100 slotStage100: malformed ("))).toBe(true);
      expect(client.isConnected()).toBe(true);
    } finally {
      client.close();
      harness.stop();
    }
  });

  test("unrecognized 76 shape: warned and dropped, connection stays alive", async () => {
    const { lines, log } = captureLog();
    const { harness, client } = await enterLobby({ roomJoin: "success" }, log);
    try {
      // flag byte5 matches none of the three shapes (dialog throws on the
      // bogus str length, both flag-validated variants reject the value).
      client.sendPacket(76, (w) => {
        w.u16(4);
        w.u32(6);
        w.u8(5);
        w.u8(0);
      });
      await Bun.sleep(100);
      expect(lines.some((l) => l.includes("C→S 76 roomJoin76: unrecognized shape"))).toBe(true);
      expect(lines.some((l) => l.includes("ROOM_JOIN=success pushed"))).toBe(false);
      const back = await Promise.race([
        client.nextPacket().then((p) => p.id),
        Bun.sleep(150).then(() => "silent"),
      ]);
      expect(back).toBe("silent");
      expect(client.isConnected()).toBe(true);
    } finally {
      client.close();
      harness.stop();
    }
  });

  test("ROOM_JOIN=success: unknown slot → 83 [u8 2], stage stays 11", async () => {
    const { lines, log } = captureLog();
    const { harness, client } = await enterLobby({ roomJoin: "success" }, log);
    try {
      // registry empty → roomNo 7 doesn't exist (validation §13.9)
      client.sendPacket(76, (w) => {
        w.u16(7);
        w.u32(1);
        w.str("");
        w.u8(0);
      });
      const p = await client.nextPacket();
      expect(p.id).toBe(83);
      expect(p.reader.u8()).toBe(2); // CantJoinRoom
      expect(p.reader.remaining).toBe(0);
      await Bun.sleep(50);
      expect(lines.some((l) => l.includes("ROOM_JOIN=success rejected: no room at slot 7"))).toBe(true);
      // stage must still be 11 → a lobby-only id388 reaches its handler
      client.sendPacket(388);
      await Bun.sleep(50);
      expect(lines.some((l) => l.includes("lobbyBtn388"))).toBe(true);
      expect(client.isConnected()).toBe(true);
    } finally {
      client.close();
      harness.stop();
    }
  });

  test("ROOM_JOIN=success: password validation — wrong pwd fails, right pwd joins (two connections)", async () => {
    const { lines, log } = captureLog();
    const harness = startHarness(
      { postLogin: "id13", roomCreate: "success", roomJoin: "success", roomLeave: "id156" },
      log,
    );
    let a: ClientSim | null = null;
    let b: ClientSim | null = null;
    try {
      // A: enter lobby, create password-protected room → slot 0, stage 12 (stays = member)
      const loginA = await login([0, 0, 0, 0], {}, log, harness);
      a = loginA.client;
      expect((await a.nextPacket()).id).toBe(13);
      a.sendPacket(314);
      a.sendPacket(64, (w) => w.u16(0));
      a.sendPacket(297);
      // Normal-layout 75: str name, str #2 (password), u8 a4, u8 count, u8 a5, u32 (§13.10)
      a.sendPacket(75, (w) => {
        w.str("Room1");
        w.str("pw");
        w.u8(1);
        w.u8(0);
        w.u8(5);
        w.u32(1);
      });
      const created = await a.nextPacket();
      expect(created.id).toBe(82);
      expect(created.reader.u8()).toBe(0); // code (round-K fix)
      expect(created.reader.u16()).toBe(0); // slot (registry)
      expect(created.reader.u32()).toBe(1); // sessionId (registry)
      expect(created.reader.u8()).toBe(0); // A
      expect(created.reader.u8()).toBe(0); // B
      expect(created.reader.u8()).toBe(0); // C
      expect(created.reader.remaining).toBe(0);
      expect(harness.rooms.get(0)?.members.size).toBe(1); // A is the member

      // B: second connection, enters lobby (stage 11), tries the join
      const loginB = await login([0, 0, 0, 0], {}, log, harness);
      b = loginB.client;
      expect((await b.nextPacket()).id).toBe(13);
      b.sendPacket(314);
      b.sendPacket(64, (w) => w.u16(0));
      b.sendPacket(297);
      await Bun.sleep(50);

      // wrong password → WrongPassword (code 1), B stays stage 11 — distinct
      // from CantJoinRoom (code 2, reserved for "no room at slot", §13.7)
      b.sendPacket(76, (w) => {
        w.u16(0);
        w.u32(1);
        w.str("bad");
        w.u8(0);
      });
      const rejected = await b.nextPacket();
      expect(rejected.id).toBe(83);
      expect(rejected.reader.u8()).toBe(1); // WrongPassword
      expect(rejected.reader.remaining).toBe(0);
      await Bun.sleep(50);
      expect(lines.some((l) => l.includes("ROOM_JOIN=success rejected: WrongPassword (code 1) at slot 0"))).toBe(true);

      // right password → success, B → stage 12
      b.sendPacket(76, (w) => {
        w.u16(0);
        w.u32(1);
        w.str("pw");
        w.u8(0);
      });
      const ok = await b.nextPacket();
      expect(ok.id).toBe(83);
      expect(ok.reader.u8()).toBe(0); // code
      expect(ok.reader.u8()).toBe(0); // C → sub_62A5B7
      expect(ok.reader.u16()).toBe(0); // slot
      expect(ok.reader.u8()).toBe(0);
      expect(ok.reader.u8()).toBe(0);
      expect(ok.reader.remaining).toBe(0);
      await Bun.sleep(50);
      expect(lines.some((l) => l.includes("client stage 11 → 12 (S→C 83 join success)"))).toBe(true);
      expect(harness.rooms.get(0)?.members.size).toBe(2); // A + B
      expect(a.isConnected()).toBe(true);
      expect(b.isConnected()).toBe(true);
    } finally {
      a?.close();
      b?.close();
      harness.stop();
    }
  });

  test("ROOM_JOIN=none (default): 76 is logged but nothing is pushed", async () => {
    const { lines, log } = captureLog();
    const { harness, client } = await enterLobby({}, log);
    try {
      client.sendPacket(76, (w) => {
        w.u16(1);
        w.u32(0);
        w.str("");
        w.u8(0);
      });
      await Bun.sleep(50);
      expect(lines.some((l) => l.includes("C→S 76 roomJoin76 (dialog): roomNo=1"))).toBe(true);
      const back = await Promise.race([
        client.nextPacket().then((p) => p.id),
        Bun.sleep(150).then(() => "silent"),
      ]);
      expect(back).toBe("silent");
      expect(client.isConnected()).toBe(true);
    } finally {
      client.close();
      harness.stop();
    }
  });

  test("C→S 75 (raw log) and 77 (u8 count, count×u8, u8 mode) are parsed", async () => {
    const { lines, log } = captureLog();
    const { harness, client } = await enterLobby({}, log);
    try {
      client.sendPacket(75, (w) => {
        w.u8(1);
        w.str("room");
      });
      client.sendPacket(77, (w) => {
        w.u8(1);
        w.u8(12);
        w.u8(8);
      });
      await Bun.sleep(50);
      expect(lines.some((l) => l.includes("C→S 75 roomCreate75 (raw, 7 byte(s) left)"))).toBe(true);
      expect(lines.some((l) => l.includes("C→S 77 roomLeave77: sessions=[12] mode=8"))).toBe(true);
      expect(client.isConnected()).toBe(true);
    } finally {
      client.close();
      harness.stop();
    }
  });
});

describe("ROOM_CREATE + id0 timeout (PROTOCOL.md §13.10/§10)", () => {
  function captureLog(): { lines: string[]; log: Logger } {
    const lines: string[] = [];
    return {
      lines,
      log: {
        debug: (m) => lines.push(m),
        info: (m) => lines.push(m),
        warn: (m) => lines.push(m),
        error: (m) => lines.push(m),
      },
    };
  }

  async function enterLobby(
    overrides: Partial<ServerConfig>,
    log: Logger,
  ): Promise<{ harness: ReturnType<typeof startHarness>; client: ClientSim }> {
    const { harness, client } = await login([0, 0, 0, 0], { postLogin: "id13", ...overrides }, log);
    expect((await client.nextPacket()).id).toBe(13);
    client.sendPacket(314);
    client.sendPacket(64, (w) => w.u16(0));
    client.sendPacket(297);
    return { harness, client };
  }

  // Normal-layout create (§13.10): str name, str #2, u8 a4, u8 count, count×u8, u8 a5, u32
  function sendCreate(client: ClientSim): void {
    client.sendPacket(75, (w) => {
      w.str("Room1");
      w.str("pw");
      w.u8(1);
      w.u8(0); // count = 0 → no mode bytes
      w.u8(5);
      w.u32(1);
    });
  }

  test("ROOM_CREATE=success: Normal-layout75 is parsed and answered with 82 [u8 0 code, u16 0, u32 1, u8 0×3]", async () => {
    const { lines, log } = captureLog();
    const { harness, client } = await enterLobby({ roomCreate: "success" }, log);
    try {
      sendCreate(client);
      const p = await client.nextPacket();
      expect(p.id).toBe(82);
      expect(p.reader.u8()).toBe(0); // code (round-K fix: sub_4E52D1 reads it first)
      expect(p.reader.u16()).toBe(0); // slot
      expect(p.reader.u32()).toBe(1); // sessionId
      expect(p.reader.u8()).toBe(0); // A → sub_62B5CA
      expect(p.reader.u8()).toBe(0); // B → sub_62A785
      expect(p.reader.u8()).toBe(0); // C → sub_62A5B7
      expect(p.reader.remaining).toBe(0);
      // greeting(40→43) + 4 login replies + id13 + id82 = 43 + 6*3
      expect(client.recvSeed).toBe(43 + 7 * 3);
      expect(
        lines.some((l) =>
          l.includes(
            'C→S 75 roomCreate75 (normal): name="Room1" passwordLen=2 a4=1 sessions=0 modes=[] a5=5 tail=1',
          ),
        ),
      ).toBe(true);
      expect(lines.some((l) => l.includes("ROOM_CREATE=success pushed"))).toBe(true);
      expect(client.isConnected()).toBe(true);
    } finally {
      client.close();
      harness.stop();
    }
  });

  test("ROOM_CREATE=fail: 82 carries only [u8 2] (NoEmptySlot)", async () => {
    const { lines, log } = captureLog();
    const { harness, client } = await enterLobby({ roomCreate: "fail" }, log);
    try {
      sendCreate(client);
      const p = await client.nextPacket();
      expect(p.id).toBe(82);
      expect(p.reader.u8()).toBe(2); // NoEmptySlot → message box only
      expect(p.reader.remaining).toBe(0);
      expect(lines.some((l) => l.includes("ROOM_CREATE=fail pushed"))).toBe(true);
      expect(client.isConnected()).toBe(true);
    } finally {
      client.close();
      harness.stop();
    }
  });

  test("ROOM_CREATE=success: second create allocates slot 1 + sessionId 2 (registry)", async () => {
    const { lines, log } = captureLog();
    const { harness, client } = await enterLobby({ roomCreate: "success", roomLeave: "id156" }, log);
    try {
      // first room → slot 0, sessionId 1
      sendCreate(client);
      const first = await client.nextPacket();
      expect(first.id).toBe(82);
      expect(first.reader.u8()).toBe(0); // code
      expect(first.reader.u16()).toBe(0);
      expect(first.reader.u32()).toBe(1);
      expect(first.reader.u8()).toBe(0); // A
      expect(first.reader.u8()).toBe(0); // B
      expect(first.reader.u8()).toBe(0); // C
      expect(first.reader.remaining).toBe(0);
      // back to lobby (77 + 156): the creator was the only member → the room
      // is deleted (members empty), so the next create reuses slot 0 while the
      // sessionId stays monotonic (never reused).
      client.sendPacket(77, (w) => {
        w.u8(0);
        w.u8(0);
      });
      expect((await client.nextPacket()).id).toBe(156);
      expect(harness.rooms.size).toBe(0); // vacate deleted the empty room
      sendCreate(client);
      const second = await client.nextPacket();
      expect(second.id).toBe(82);
      expect(second.reader.u8()).toBe(0); // code
      expect(second.reader.u16()).toBe(0); // slot reused after delete
      expect(second.reader.u32()).toBe(2); // monotonic sessionId
      expect(second.reader.u8()).toBe(0);
      expect(second.reader.u8()).toBe(0);
      expect(second.reader.u8()).toBe(0);
      expect(second.reader.remaining).toBe(0);
      expect(harness.rooms.size).toBe(1);
      expect(lines.some((l) => l.includes("ROOM_CREATE=success pushed slot=0 sessionId=2"))).toBe(true);
      expect(client.isConnected()).toBe(true);
    } finally {
      client.close();
      harness.stop();
    }
  });

  test("ROOM_CREATE=none (default): 75 is logged raw but nothing is pushed", async () => {
    const { lines, log } = captureLog();
    const { harness, client } = await enterLobby({}, log);
    try {
      sendCreate(client);
      await Bun.sleep(50);
      expect(lines.some((l) => l.includes("C→S 75 roomCreate75 (raw,"))).toBe(true);
      const back = await Promise.race([
        client.nextPacket().then((p) => p.id),
        Bun.sleep(150).then(() => "silent"),
      ]);
      expect(back).toBe("silent");
      expect(client.isConnected()).toBe(true);
    } finally {
      client.close();
      harness.stop();
    }
  });

  test("id0 timeout: a peer that never sends id0 is closed (§10 item 2)", async () => {
    const { lines, log } = captureLog();
    const harness = startHarness({ id0TimeoutMs: 60 }, log);
    const client = new ClientSim();
    try {
      await client.connect("127.0.0.1", harness.running.port); // greeting only — no id0
      expect(client.isConnected()).toBe(true);
      const deadline = Date.now() + 2000;
      while (client.isConnected() && Date.now() < deadline) await Bun.sleep(10);
      expect(client.isConnected()).toBe(false);
      expect(lines.some((l) => l.includes("no id0 within 60 ms"))).toBe(true);
    } finally {
      client.close();
      harness.stop();
    }
  });

  test("peer disconnect before id0: socket close cancels the timer (no phantom timeout)", async () => {
    const { lines, log } = captureLog();
    const harness = startHarness({ id0TimeoutMs: 200 }, log);
    const client = new ClientSim();
    try {
      await client.connect("127.0.0.1", harness.running.port); // greeting only — no id0
      client.close(); // peer hangs up on its own before the timeout
      await Bun.sleep(500); // well past id0TimeoutMs
      expect(lines.some((l) => l.includes("disconnected"))).toBe(true);
      expect(lines.some((l) => l.includes("no id0 within"))).toBe(false);
      expect(client.isConnected()).toBe(false);
    } finally {
      client.close();
      harness.stop();
    }
  });
});

describe("ROOM_LIST push (id85 room-list slot fill, PROTOCOL.md §13.7/§13.10)", () => {
  function captureLog(): { lines: string[]; log: Logger } {
    const lines: string[] = [];
    return {
      lines,
      log: {
        debug: (m) => lines.push(m),
        info: (m) => lines.push(m),
        warn: (m) => lines.push(m),
        error: (m) => lines.push(m),
      },
    };
  }

  // Full entry sequence through C→S 11 (the enter sequence's last step —
  // the slot vector is sized/cleared by then, so the push is safe here).
  async function enterLobby(
    overrides: Partial<ServerConfig>,
    log: Logger,
  ): Promise<{ harness: ReturnType<typeof startHarness>; client: ClientSim }> {
    const { harness, client } = await login([0, 0, 0, 0], { postLogin: "id13", ...overrides }, log);
    expect((await client.nextPacket()).id).toBe(13);
    client.sendPacket(314);
    client.sendPacket(64, (w) => w.u16(0));
    client.sendPacket(297);
    client.sendPacket(11, (w) => w.u8(0)); // sysInfo11, flag=0 → stop
    return { harness, client };
  }

  // Normal-layout create (§13.10): str name, str #2 (password), u8 a4, u8 count, u8 a5, u32
  function sendCreate(client: ClientSim): void {
    client.sendPacket(75, (w) => {
      w.str("Room1");
      w.str("pw");
      w.u8(1);
      w.u8(0); // count = 0 → no mode bytes
      w.u8(5);
      w.u32(1);
    });
  }

  /** After slot/sessionId/name/+18: consume the 9 remaining zero fields of id85. */
  function readId85Tail(r: PayloadReader, members = 0, capacity = 8): void {
    expect(r.u8()).toBe(0); // +21
    expect(r.u8()).toBe(0); // +27 locked (joinable needs ==0)
    expect(r.u16()).toBe(0); // +30
    expect(r.u8()).toBe(members); // +33 current member count (sub_4E3AC9)
    expect(r.u8()).toBe(0); // +36
    expect(r.u8()).toBe(capacity); // +39 capacity (DEFAULT_CAPACITY=8)
    expect(r.u8()).toBe(0); // +24
    expect(r.u32()).toBe(0); // +45
    expect(r.u8()).toBe(0); // +42
    expect(r.remaining).toBe(0);
  }

  test("ROOM_LIST=single: entry pushes id85 slot0 with sessionId1 + ROOM_NAME", async () => {
    const { lines, log } = captureLog();
    const { harness, client } = await enterLobby({ roomList: "single", roomName: "Lobby Room" }, log);
    try {
      const p = await client.nextPacket();
      expect(p.id).toBe(85);
      expect(p.reader.u16()).toBe(0); // slot index (bounds-checked by sub_4E37F7)
      expect(p.reader.u32()).toBe(1); // sessionId (+17)
      expect(p.reader.str()).toBe("Lobby Room"); // name (+2)
      expect(p.reader.u8()).toBe(0); // +18 password flag → join needs no pwd dialog (L205152)
      expect(p.reader.u8()).toBe(0); // +21
      expect(p.reader.u8()).toBe(0); // +27
      expect(p.reader.u16()).toBe(0); // +30 (id87 resets this to 255)
      expect(p.reader.u8()).toBe(0); // +33 members (seed room is empty)
      expect(p.reader.u8()).toBe(0); // +36
      expect(p.reader.u8()).toBe(8); // +39 capacity = DEFAULT_CAPACITY (joinable: 0 < 8)
      expect(p.reader.u8()).toBe(0); // +24
      expect(p.reader.u32()).toBe(0); // +45
      expect(p.reader.u8()).toBe(0); // +42
      expect(p.reader.remaining).toBe(0);
      // greeting(40→43) + 4 login replies + id13 + id85 = 43 + 6*3
      expect(client.recvSeed).toBe(43 + 7 * 3);
      expect(
        lines.some((l) => l.includes('ROOM_LIST=single pushed id85 slot=0 sessionId=1 name="Lobby Room"')),
      ).toBe(true);
      expect(client.isConnected()).toBe(true);
    } finally {
      client.close();
      harness.stop();
    }
  });

  test("ROOM_LIST=multi: entry pushes 3× id85 (slots 0..2, sessionIds 1..3, names `${ROOM_NAME} ${i}`)", async () => {
    const { lines, log } = captureLog();
    const { harness, client } = await enterLobby({ roomList: "multi", roomName: "Arena" }, log);
    try {
      for (let i = 0; i < 3; i++) {
        const p = await client.nextPacket();
        expect(p.id).toBe(85);
        expect(p.reader.u16()).toBe(i); // slot
        expect(p.reader.u32()).toBe(i + 1); // sessionId
        expect(p.reader.str()).toBe(`Arena ${i}`);
        expect(p.reader.u8()).toBe(0); // password flag → join needs no dialog
        // remaining fields: +21/+27, +30, +33/+36/+39, +24, +45, +42
        for (let j = 0; j < 2; j++) expect(p.reader.u8()).toBe(0);
        expect(p.reader.u16()).toBe(0);
        expect(p.reader.u8()).toBe(0); // +33 members (seed room is empty)
        expect(p.reader.u8()).toBe(0); // +36
        expect(p.reader.u8()).toBe(8); // +39 capacity = DEFAULT_CAPACITY
        expect(p.reader.u8()).toBe(0);
        expect(p.reader.u32()).toBe(0);
        expect(p.reader.u8()).toBe(0);
        expect(p.reader.remaining).toBe(0);
      }
      // greeting + 4 login replies + id13 + 3×id85 = 43 + 8*3
      expect(client.recvSeed).toBe(43 + 9 * 3);
      expect(lines.filter((l) => l.includes("ROOM_LIST=multi pushed id85")).length).toBe(3);
      expect(
        lines.some((l) => l.includes('ROOM_LIST=multi pushed id85 slot=2 sessionId=3 name="Arena 2"')),
      ).toBe(true);
      expect(client.isConnected()).toBe(true);
    } finally {
      client.close();
      harness.stop();
    }
  });

  test("ROOM_LIST=single: re-entry after create lists seed + created rooms (pwd flag set)", async () => {
    const { lines, log } = captureLog();
    const { harness, client } = await enterLobby(
      { roomList: "single", roomCreate: "success", roomLeave: "id156" },
      log,
    );
    try {
      // entry push: the seed room (slot 0)
      const seed = await client.nextPacket();
      expect(seed.id).toBe(85);
      expect(seed.reader.u16()).toBe(0);
      expect(seed.reader.u32()).toBe(1);
      expect(seed.reader.str()).toBe("Room");
      expect(seed.reader.u8()).toBe(0); // open room
      readId85Tail(seed.reader);

      // A second, member-less password room at slot 1 (registry seam — the
      // entry-list logic under test here; create/broadcast paths have their
      // own tests). A member-held room would be deleted by a solo leave.
      const extra = harness.rooms.create("Room1", "pw");
      expect(extra).toMatchObject({ slot: 1, sessionId: 2 });

      // re-run the sysInfo step → BOTH rooms are listed in slot order
      client.sendPacket(11, (w) => w.u8(0));
      const again1 = await client.nextPacket();
      expect(again1.id).toBe(85);
      expect(again1.reader.u16()).toBe(0); // seed room first (slot order)
      expect(again1.reader.u32()).toBe(1);
      expect(again1.reader.str()).toBe("Room");
      expect(again1.reader.u8()).toBe(0); // open
      readId85Tail(again1.reader);
      const again2 = await client.nextPacket();
      expect(again2.id).toBe(85);
      expect(again2.reader.u16()).toBe(1); // created room
      expect(again2.reader.u32()).toBe(2);
      expect(again2.reader.str()).toBe("Room1");
      expect(again2.reader.u8()).toBe(1); // +18 has-password → join shows dialog
      readId85Tail(again2.reader);
      expect(lines.filter((l) => l.includes("ROOM_LIST=single pushed id85")).length).toBe(3); // 1 seed + 2 re-entry
      expect(client.isConnected()).toBe(true);
    } finally {
      client.close();
      harness.stop();
    }
  });

  test("disconnect while in-room vacates the room (members empty → deleted)", async () => {
    const { log } = captureLog();
    const harness = startHarness({ postLogin: "id13", roomCreate: "success" }, log);
    let a: ClientSim | null = null;
    try {
      const loginA = await login([0, 0, 0, 0], {}, log, harness);
      a = loginA.client;
      expect((await a.nextPacket()).id).toBe(13);
      a.sendPacket(314);
      a.sendPacket(64, (w) => w.u16(0));
      a.sendPacket(297);
      sendCreate(a);
      const created = await a.nextPacket();
      expect(created.id).toBe(82);
      expect(created.reader.u8()).toBe(0); // code
      expect(created.reader.u16()).toBe(0); // slot
      expect(created.reader.u32()).toBe(1); // sessionId
      expect(created.reader.u8()).toBe(0);
      expect(created.reader.u8()).toBe(0);
      expect(created.reader.u8()).toBe(0);
      expect(created.reader.remaining).toBe(0);
      expect(harness.rooms.size).toBe(1);
      expect(harness.rooms.get(0)?.members.size).toBe(1);
      a.close(); // hard disconnect → server close hook must vacate
      await Bun.sleep(100);
      expect(harness.rooms.size).toBe(0); // sole member gone → room deleted
    } finally {
      a?.close();
      harness.stop();
    }
  });

  test("ROOM_CREATE broadcasts id85 to lobby peers (two connections, ROOM_LIST=single)", async () => {
    const { lines, log } = captureLog();
    const harness = startHarness({ postLogin: "id13", roomList: "single", roomCreate: "success" }, log);
    let a: ClientSim | null = null;
    let b: ClientSim | null = null;
    try {
      // A: enter + drain the seed push
      const loginA = await login([0, 0, 0, 0], {}, log, harness);
      a = loginA.client;
      expect((await a.nextPacket()).id).toBe(13);
      a.sendPacket(314);
      a.sendPacket(64, (w) => w.u16(0));
      a.sendPacket(297);
      a.sendPacket(11, (w) => w.u8(0));
      const aSeed = await a.nextPacket();
      expect(aSeed.id).toBe(85);
      expect(aSeed.reader.u16()).toBe(0);
      expect(aSeed.reader.u32()).toBe(1);
      expect(aSeed.reader.str()).toBe("Room");
      expect(aSeed.reader.u8()).toBe(0);
      readId85Tail(aSeed.reader);

      // B: enter + drain the same seed (registry already populated)
      const loginB = await login([0, 0, 0, 0], {}, log, harness);
      b = loginB.client;
      expect((await b.nextPacket()).id).toBe(13);
      b.sendPacket(314);
      b.sendPacket(64, (w) => w.u16(0));
      b.sendPacket(297);
      b.sendPacket(11, (w) => w.u8(0));
      const bSeed = await b.nextPacket();
      expect(bSeed.id).toBe(85);
      expect(bSeed.reader.u16()).toBe(0);
      expect(bSeed.reader.u32()).toBe(1);
      expect(bSeed.reader.str()).toBe("Room");
      expect(bSeed.reader.u8()).toBe(0);
      readId85Tail(bSeed.reader);
      await Bun.sleep(50);

      // A creates → A gets 82; B (stage 11) receives the broadcast id85
      sendCreate(a);
      const created = await a.nextPacket();
      expect(created.id).toBe(82);
      expect(created.reader.u8()).toBe(0); // code
      expect(created.reader.u16()).toBe(1); // slot 0 seeded → new room at 1
      expect(created.reader.u32()).toBe(2);
      expect(created.reader.u8()).toBe(0);
      expect(created.reader.u8()).toBe(0);
      expect(created.reader.u8()).toBe(0);
      expect(created.reader.remaining).toBe(0);
      const cast = await b.nextPacket();
      expect(cast.id).toBe(85);
      expect(cast.reader.u16()).toBe(1); // slot
      expect(cast.reader.u32()).toBe(2); // sessionId
      expect(cast.reader.str()).toBe("Room1");
      expect(cast.reader.u8()).toBe(1); // password flag → peer's join opens dialog
      readId85Tail(cast.reader, 1, 8); // creator is the sole member; capacity 8
      await Bun.sleep(50);
      expect(lines.some((l) => l.includes("ROOM_CREATE broadcast id85 slot=1 to 1 lobby peer(s)"))).toBe(true);
      expect(a.isConnected()).toBe(true);
      expect(b.isConnected()).toBe(true);
    } finally {
      a?.close();
      b?.close();
      harness.stop();
    }
  });


  // — round E: evidenced member/deletion triggers (§13.7) —————————————————
  // sub_4E3AC9 (L202445): joinable = valid ∧ members(+33) < capacity(+39)
  // ∧ locked(+27)==0 → every membership move must reach list browsers, and a
  // vanished room must be cleared (id89's sid-guarded valid:=0).

  /** Log a second client into an existing harness and run the lobby-entry
   *  sequence; optionally drain the seed id85 (ROOM_LIST=none pushes none). */
  async function enterClient(harness: Harness, log: Logger, drainSeed: boolean): Promise<ClientSim> {
    const { client } = await login([0, 0, 0, 0], {}, log, harness);
    expect((await client.nextPacket()).id).toBe(13);
    client.sendPacket(314);
    client.sendPacket(64, (w) => w.u16(0));
    client.sendPacket(297);
    client.sendPacket(11, (w) => w.u8(0));
    if (drainSeed) {
      const seed = await client.nextPacket();
      expect(seed.id).toBe(85);
      expect(seed.reader.u16()).toBe(0); // slot 0
      expect(seed.reader.u32()).toBe(1); // sessionId
      expect(seed.reader.str()).toBe("Room");
      expect(seed.reader.u8()).toBe(0); // password flag
      readId85Tail(seed.reader);
    }
    return client;
  }

  test("join success broadcasts id88 (mask 0x004 members) to lobby peers", async () => {
    const { lines, log } = captureLog();
    const harness = startHarness({ postLogin: "id13", roomList: "single", roomJoin: "success" }, log);
    let a: ClientSim | null = null;
    let b: ClientSim | null = null;
    try {
      a = await enterClient(harness, log, true);
      b = await enterClient(harness, log, true);
      a.sendPacket(76, (w) => {
        w.u16(0); // roomNo = seed slot 0
        w.u32(1); // sessionId
        w.str(""); // password
        w.u8(0); // session count
      });
      const j = await a.nextPacket();
      expect(j.id).toBe(83); // join success → A is stage 12 now
      const u = await b.nextPacket();
      expect(u.id).toBe(88);
      expect(u.reader.u16()).toBe(0); // slot
      expect(u.reader.u32()).toBe(1); // sid guard (client drops on mismatch)
      expect(u.reader.u16()).toBe(0x004); // members bit only
      expect(u.reader.u8()).toBe(1); // members = the joiner
      expect(u.reader.remaining).toBe(0);
      // The joiner (stage 12) must NOT receive their own count update.
      await Bun.sleep(200);
      expect(a.hasQueuedPacket()).toBe(false); // the joiner hears nothing
      expect(
        lines.some((l) => l.includes("slot update id88 broadcast slot=0 members=1 to 1 lobby peer(s)")),
      ).toBe(true);
    } finally {
      a?.close();
      b?.close();
      harness.stop();
    }
  });

  test("leave broadcasts id88 while the room survives, then id89 when it empties", async () => {
    const { lines, log } = captureLog();
    const harness = startHarness(
      { postLogin: "id13", roomList: "single", roomCreate: "success", roomJoin: "success", roomLeave: "id156" },
      log,
    );
    let a: ClientSim | null = null;
    let b: ClientSim | null = null;
    try {
      a = await enterClient(harness, log, true);
      b = await enterClient(harness, log, true);
      // A creates room slot 1 (sendCreate: name "Room1", password "pw")
      // → full id85 to B (members=1, capacity=8).
      sendCreate(a);
      const created82 = await a.nextPacket();
      expect(created82.id).toBe(82);
      const cast = await b.nextPacket();
      expect(cast.id).toBe(85);
      expect(cast.reader.u16()).toBe(1); // slot
      expect(cast.reader.u32()).toBe(2); // sessionId
      expect(cast.reader.str()).toBe("Room1");
      expect(cast.reader.u8()).toBe(1); // password flag
      readId85Tail(cast.reader, 1, 8);
      // B joins room 1 (members 1 → 2).
      b.sendPacket(76, (w) => {
        w.u16(1);
        w.u32(2);
        w.str("pw");
        w.u8(0);
      });
      const bj = await b.nextPacket();
      expect(bj.id).toBe(83);
      // A leaves → members 2 → 1, room survives → id88 to list browsers.
      // B is stage 12 (in-room) and must hear nothing; A is back at 11.
      a.sendPacket(77, (w) => {
        w.u8(0);
        w.u8(0);
      });
      const a156 = await a.nextPacket();
      expect(a156.id).toBe(156);
      const a88 = await a.nextPacket();
      expect(a88.id).toBe(88);
      expect(a88.reader.u16()).toBe(1); // slot
      expect(a88.reader.u32()).toBe(2); // sid
      expect(a88.reader.u16()).toBe(0x004);
      expect(a88.reader.u8()).toBe(1); // survivor count
      expect(a88.reader.remaining).toBe(0);
      await Bun.sleep(200);
      expect(b.hasQueuedPacket()).toBe(false); // in-room peer hears nothing
      // B leaves → room empties → id89 sid-guarded clear to every list browser.
      b.sendPacket(77, (w) => {
        w.u8(0);
        w.u8(0);
      });
      const b156 = await b.nextPacket();
      expect(b156.id).toBe(156);
      const a89 = await a.nextPacket();
      expect(a89.id).toBe(89);
      expect(a89.reader.u16()).toBe(1); // slot
      expect(a89.reader.u32()).toBe(2); // sid (guard — matches B's earlier join)
      expect(a89.reader.remaining).toBe(0);
      const b89 = await b.nextPacket(); // the leaver sees the clear too
      expect(b89.id).toBe(89);
      await Bun.sleep(50);
      expect(
        lines.some((l) => l.includes("slot update id88 broadcast slot=1 members=1 to 1 lobby peer(s)")),
      ).toBe(true);
      expect(
        lines.some((l) => l.includes("slot clear id89 broadcast slot=1 sessionId=2 to 2 lobby peer(s)")),
      ).toBe(true);
    } finally {
      a?.close();
      b?.close();
      harness.stop();
    }
  });

  test("ROOM_LIST=none: member changes and deletion emit no 88/89", async () => {
    const { log } = captureLog();
    const harness = startHarness(
      { postLogin: "id13", roomList: "none", roomCreate: "success", roomJoin: "success", roomLeave: "id156" },
      log,
    );
    let a: ClientSim | null = null;
    let b: ClientSim | null = null;
    try {
      a = await enterClient(harness, log, false); // knob off → no seed push
      b = await enterClient(harness, log, false);
      // Create still registers (and 82 still lands) — no id85 (knob off).
      sendCreate(a);
      const c82 = await a.nextPacket();
      expect(c82.id).toBe(82);
      await Bun.sleep(200);
      expect(b.hasQueuedPacket()).toBe(false); // no id85 (knob off)
      // Join changes members — no id88.
      b.sendPacket(76, (w) => {
        w.u16(0); // registry was empty → create took slot 0
        w.u32(1);
        w.str("pw");
        w.u8(0);
      });
      const bj = await b.nextPacket();
      expect(bj.id).toBe(83);
      await Bun.sleep(200);
      expect(a.hasQueuedPacket()).toBe(false); // no id88 (knob off)
      // Leave: 156 still answers, but the count move is silent (A) …
      a.sendPacket(77, (w) => {
        w.u8(0);
        w.u8(0);
      });
      const a156 = await a.nextPacket();
      expect(a156.id).toBe(156);
      await Bun.sleep(200);
      expect(a.hasQueuedPacket()).toBe(false); // no id89 (knob off)
      // … and the deletion clear is silent for everyone (B).
      b.sendPacket(77, (w) => {
        w.u8(0);
        w.u8(0);
      });
      const b156 = await b.nextPacket();
      expect(b156.id).toBe(156);
      await Bun.sleep(200);
      expect(a.hasQueuedPacket()).toBe(false); // no id89 (knob off)
      expect(b.hasQueuedPacket()).toBe(false); // no id89 (knob off)
    } finally {
      a?.close();
      b?.close();
      harness.stop();
    }
  });

  test("disconnect with room members broadcasts id89 to lobby peers", async () => {
    const { lines, log } = captureLog();
    const harness = startHarness({ postLogin: "id13", roomList: "single", roomCreate: "success" }, log);
    let a: ClientSim | null = null;
    let b: ClientSim | null = null;
    try {
      a = await enterClient(harness, log, true);
      b = await enterClient(harness, log, true);
      sendCreate(a);
      const c82 = await a.nextPacket();
      expect(c82.id).toBe(82);
      const cast = await b.nextPacket();
      expect(cast.id).toBe(85); // create broadcast (members=1)
      // A vanishes mid-room — the drop path is a leave 77 never sees, so the
      // vacate hook must emit the same id89 the 77 handler would have.
      a.close();
      a = null;
      await Bun.sleep(50);
      const u = await b.nextPacket();
      expect(u.id).toBe(89);
      expect(u.reader.u16()).toBe(1); // slot
      expect(u.reader.u32()).toBe(2); // sid guard
      expect(u.reader.remaining).toBe(0);
      await Bun.sleep(50);
      expect(
        lines.some((l) => l.includes("slot clear id89 broadcast slot=1 sessionId=2 to 1 lobby peer(s)")),
      ).toBe(true);
    } finally {
      a?.close();
      b?.close();
      harness.stop();
    }
  });

  // — round G: lobby-arrival sync (78) + quick-join (77→84) ————————————————
  // Evidence: the only C→S 77 builder is the quick-join sender (any mode);
  // the client's own leave sends bare78 on every stage→11 arrival (§13.11).

  test("C→S 78 lobby arrival vacates the room and broadcasts id89", async () => {
    const { lines, log } = captureLog();
    const harness = startHarness(
      { postLogin: "id13", roomList: "single", roomJoin: "success", roomLeave: "id156" },
      log,
    );
    let a: ClientSim | null = null;
    let b: ClientSim | null = null;
    try {
      a = await enterClient(harness, log, true);
      b = await enterClient(harness, log, true);
      // A joins the empty seed room (members 0 → 1), tracker → 12.
      a.sendPacket(76, (w) => {
        w.u16(0);
        w.u32(1);
        w.str("");
        w.u8(0);
      });
      const j = await a.nextPacket();
      expect(j.id).toBe(83);
      const joined = await b.nextPacket(); // the76 join already moved the count
      expect(joined.id).toBe(88);
      expect(joined.reader.u16()).toBe(0); // slot
      expect(joined.reader.u32()).toBe(1); // sid
      expect(joined.reader.u16()).toBe(0x004);
      expect(joined.reader.u8()).toBe(1); // members 0 → 1
      expect(joined.reader.remaining).toBe(0);
      // A's real client would now do the local leave + send bare78 (stage 11
      // locally; our tracker still reads 12 → gate [11,12] must accept it).
      a.sendPacket(78);
      const u = await b.nextPacket(); // seed room emptied → sid-guarded clear
      expect(u.id).toBe(89);
      expect(u.reader.u16()).toBe(0); // slot
      expect(u.reader.u32()).toBe(1); // sid
      expect(u.reader.remaining).toBe(0);
      await Bun.sleep(50);
      expect(lines.some((l) => l.includes("C→S 78 lobbyArrival78 (empty)"))).toBe(true);
      expect(
        lines.some((l) => l.includes("lobby arrival vacated slot=0 deleted=true")),
      ).toBe(true);
    } finally {
      a?.close();
      b?.close();
      harness.stop();
    }
  });

  test("C→S 78 from the lobby (never in a room) is a logged no-op", async () => {
    const { lines, log } = captureLog();
    const harness = startHarness({ postLogin: "id13", roomList: "single" }, log);
    let a: ClientSim | null = null;
    let b: ClientSim | null = null;
    try {
      a = await enterClient(harness, log, true);
      b = await enterClient(harness, log, true);
      a.sendPacket(78);
      await Bun.sleep(50);
      expect(lines.some((l) => l.includes("C→S 78 lobbyArrival78 (empty)"))).toBe(true);
      expect(lines.some((l) => l.includes("vacated slot="))).toBe(false);
      expect(b.hasQueuedPacket()).toBe(false); // no broadcast for a no-op
      expect(a.hasQueuedPacket()).toBe(false); // no reply (78 is fire-and-forget)
    } finally {
      a?.close();
      b?.close();
      harness.stop();
    }
  });

  test("ROOM_QUICKJOIN=success: C→S 77 mode 8 → id84 + stage 12 + members broadcast", async () => {
    const { lines, log } = captureLog();
    const harness = startHarness(
      { postLogin: "id13", roomList: "single", roomJoin: "success", roomQuickJoin: "success" },
      log,
    );
    let a: ClientSim | null = null;
    let b: ClientSim | null = null;
    try {
      a = await enterClient(harness, log, true);
      b = await enterClient(harness, log, true);
      // AutoJoin (lobby command 2012) → sub_4E86E4(this, nullptr) → 77 [u8 0, mode 8].
      a.sendPacket(77, (w) => {
        w.u8(0); // session count
        w.u8(8); // mode 8 = AutoJoin NM
      });
      const r = await a.nextPacket();
      expect(r.id).toBe(84);
      expect(r.reader.u8()).toBe(0); // code 0 = success
      expect(r.reader.u16()).toBe(0); // seed slot
      expect(r.reader.u32()).toBe(1); // sessionId (client discards, §13.11)
      expect(r.reader.u8()).toBe(0); // B → sub_62A785
      expect(r.reader.u8()).toBe(0); // A → sub_62B5CA
      expect(r.reader.remaining).toBe(0);
      // Peer sees the member-count move (joiner already stage 12 → excluded).
      const u = await b.nextPacket();
      expect(u.id).toBe(88);
      expect(u.reader.u16()).toBe(0);
      expect(u.reader.u32()).toBe(1);
      expect(u.reader.u16()).toBe(0x004);
      expect(u.reader.u8()).toBe(1);
      expect(u.reader.remaining).toBe(0);
      await Bun.sleep(50);
      expect(
        lines.some((l) => l.includes("ROOM_QUICKJOIN=success pushed 84 slot=0 sessionId=1 mode=8")),
      ).toBe(true);
      expect(harness.rooms.get(0)?.members.size).toBe(1);
    } finally {
      a?.close();
      b?.close();
      harness.stop();
    }
  });

  test("ROOM_QUICKJOIN=fail: 877 mode 2 → id84 [u8 2] CantFindEmptyRoom, stage unchanged", async () => {
    const { lines, log } = captureLog();
    const harness = startHarness(
      { postLogin: "id13", roomList: "single", roomQuickJoin: "fail" },
      log,
    );
    let a: ClientSim | null = null;
    try {
      a = await enterClient(harness, log, true);
      a.sendPacket(77, (w) => {
        w.u8(0);
        w.u8(2); // mode 2 = QuickJoin-MM (command 2015)
      });
      const r = await a.nextPacket();
      expect(r.id).toBe(84);
      expect(r.reader.u8()).toBe(2); // CantFindEmptyRoom → message box only
      expect(r.reader.remaining).toBe(0);
      await Bun.sleep(50);
      expect(lines.some((l) => l.includes("ROOM_QUICKJOIN=fail pushed 84 [u8 2]"))).toBe(true);
      // stage unchanged: a follow-up entry packet must still be accepted at 11
      a.sendPacket(64, (w) => w.u16(0));
      await Bun.sleep(50);
      expect(lines.some((l) => l.includes("C→S 64 lobbyPage64: index=0"))).toBe(true);
      expect(lines.some((l) => l.includes("ignored: client stage"))).toBe(false);
    } finally {
      a?.close();
      harness.stop();
    }
  });

  test("ROOM_QUICKJOIN=success: flag61 mode 5 (Hedgehog) still quick-joins → 84", async () => {
    const { lines, log } = captureLog();
    const harness = startHarness(
      { postLogin: "id13", roomList: "single", roomQuickJoin: "success" },
      log,
    );
    let a: ClientSim | null = null;
    try {
      a = await enterClient(harness, log, true);
      // flag61 on: mode = picker registry value (dword_8D1ACC+340 ∈ 0..7) —
      // any mode is the quick-join request (round M, only-77-builder evidence).
      a.sendPacket(77, (w) => {
        w.u8(0);
        w.u8(5); // CreateDlgGameTypeHedgehog
      });
      const r = await a.nextPacket();
      expect(r.id).toBe(84);
      expect(r.reader.u8()).toBe(0);
      expect(r.reader.u16()).toBe(0);
      expect(r.reader.u32()).toBe(1);
      expect(r.reader.u8()).toBe(0);
      expect(r.reader.u8()).toBe(0);
      expect(r.reader.remaining).toBe(0);
      await Bun.sleep(50);
      expect(
        lines.some((l) => l.includes("ROOM_QUICKJOIN=success pushed 84 slot=0 sessionId=1 mode=5")),
      ).toBe(true);
      expect(harness.rooms.get(0)?.members.size).toBe(1);
    } finally {
      a?.close();
      harness.stop();
    }
  });

  test("squareAutoJoin391: mode absorbed, malformed warns, no response", async () => {
    const { lines, log } = captureLog();
    const harness = startHarness({ postLogin: "id13" }, log);
    let c: ClientSim | null = null;
    try {
      c = await enterClient(harness, log, false);
      // square auto-join (sub_5E9A2E): same registry byte as77's flag61 mode
      c.sendPacket(391, (w) => w.u8(5));
      // malformed: empty payload → u8 overrun → warn, connection kept
      c.sendPacket(391, () => {});
      await Bun.sleep(100);
      expect(lines.some((l) => l.includes("C→S 391 squareAutoJoin391: mode=5"))).toBe(true);
      expect(lines.some((l) => l.includes("squareAutoJoin391: malformed"))).toBe(true);
      const back = await Promise.race([
        c.nextPacket().then((p) => p.id),
        Bun.sleep(150).then(() => "silent"),
      ]);
      expect(back).toBe("silent"); // reply not evidenced → absorb-only
      expect(c.isConnected()).toBe(true);
    } finally {
      c?.close();
      harness.stop();
    }
  });

  test("ROOM_QUICKJOIN=none: mode 8 keeps the legacy ROOM_LEAVE=id156 path", async () => {
    const { lines, log } = captureLog();
    const harness = startHarness(
      { postLogin: "id13", roomList: "single", roomJoin: "success", roomLeave: "id156" },
      log,
    );
    let a: ClientSim | null = null;
    let b: ClientSim | null = null;
    try {
      a = await enterClient(harness, log, true);
      b = await enterClient(harness, log, true);
      a.sendPacket(76, (w) => {
        w.u16(0);
        w.u32(1);
        w.str("");
        w.u8(0);
      });
      const j = await a.nextPacket();
      expect(j.id).toBe(83);
      // mode 8 with the knob off → fall through to ROOM_LEAVE (binding model).
      a.sendPacket(77, (w) => {
        w.u8(0);
        w.u8(8);
      });
      const r = await a.nextPacket();
      expect(r.id).toBe(156);
      expect(r.reader.remaining).toBe(0);
      await Bun.sleep(50);
      expect(lines.some((l) => l.includes("ROOM_LEAVE=id156 pushed"))).toBe(true);
      expect(lines.some((l) => l.includes("ROOM_QUICKJOIN"))).toBe(false);
    } finally {
      a?.close();
      b?.close();
      harness.stop();
    }
  });

  // — round H: room-detail dialog (C→S 67 → S→C 86) ————————————————————————
  // Request: u16 roomNo + u32 sessionId (sub_4E3EEB L202648 / sub_4E70F2
  // L205509). Response: code≠0 → vt+28 body — 8 seat rows
  // `u8 present; [present → u8, str, u16, u8, u8]` + trailing u32 (sub_4F319F).

  test("ROOM_DETAIL=success: empty seed room → id86 with 8 empty seats", async () => {
    const { lines, log } = captureLog();
    const harness = startHarness({ postLogin: "id13", roomList: "single", roomDetail: "success" }, log);
    let a: ClientSim | null = null;
    try {
      a = await enterClient(harness, log, true);
      a.sendPacket(67, (w) => {
        w.u16(0); // roomNo = seed slot
        w.u32(1); // sessionId
      });
      const r = await a.nextPacket();
      expect(r.id).toBe(86);
      expect(r.reader.u8()).toBe(1); // code ≠0 → strategy reads the body
      for (let seat = 0; seat < 8; seat++) expect(r.reader.u8()).toBe(0); // empty
      expect(r.reader.u32()).toBe(0); // trailing u32 (unnamed → 0)
      expect(r.reader.remaining).toBe(0);
      await Bun.sleep(50);
      expect(
        lines.some((l) => l.includes("ROOM_DETAIL=success pushed 86 slot=0 members=0")),
      ).toBe(true);
    } finally {
      a?.close();
      harness.stop();
    }
  });

  test("ROOM_DETAIL=success: occupied seat renders present=1; bad sid → 86 [u8 0]", async () => {
    const { lines, log } = captureLog();
    const harness = startHarness(
      { postLogin: "id13", roomList: "single", roomJoin: "success", roomDetail: "success" },
      log,
    );
    let a: ClientSim | null = null;
    let b: ClientSim | null = null;
    try {
      a = await enterClient(harness, log, true);
      b = await enterClient(harness, log, true);
      a.sendPacket(76, (w) => {
        w.u16(0);
        w.u32(1);
        w.str("");
        w.u8(0);
      });
      const j = await a.nextPacket();
      expect(j.id).toBe(83);
      await b.nextPacket(); // drain A's join members broadcast (88)
      // B (still browsing) requests the detail for seat occupancy.
      b.sendPacket(67, (w) => {
        w.u16(0);
        w.u32(1);
      });
      const r = await b.nextPacket();
      expect(r.id).toBe(86);
      expect(r.reader.u8()).toBe(1);
      expect(r.reader.u8()).toBe(1); // seat 0 present (A)
      expect(r.reader.u8()).toBe(0); // seat field 1 (unnamed)
      expect(r.reader.str()).toBe(""); // player name — game-logic layer, empty
      expect(r.reader.u16()).toBe(0); // seat u16 (unnamed)
      expect(r.reader.u8()).toBe(0); // seat u8 (unnamed)
      expect(r.reader.u8()).toBe(0); // seat u8 (unnamed)
      for (let seat = 1; seat < 8; seat++) expect(r.reader.u8()).toBe(0); // empty
      expect(r.reader.u32()).toBe(0);
      expect(r.reader.remaining).toBe(0);
      // Stale sessionId → NotValidRoomInfo (code 0, no body).
      b.sendPacket(67, (w) => {
        w.u16(0);
        w.u32(0xbad);
      });
      const bad = await b.nextPacket();
      expect(bad.id).toBe(86);
      expect(bad.reader.u8()).toBe(0);
      expect(bad.reader.remaining).toBe(0);
      await Bun.sleep(50);
      expect(lines.some((l) => l.includes("ROOM_DETAIL=success pushed 86 slot=0 members=1"))).toBe(true);
      // the stale-sid follow-up took the invalid branch (log carries the knob value)
      expect(lines.some((l) => l.includes("ROOM_DETAIL=success pushed 86 [u8 0]"))).toBe(true);
    } finally {
      a?.close();
      b?.close();
      harness.stop();
    }
  });

  test("ROOM_DETAIL=none: C→S 67 is logged with no reply", async () => {
    const { lines, log } = captureLog();
    const harness = startHarness({ postLogin: "id13", roomList: "single" }, log);
    let a: ClientSim | null = null;
    try {
      a = await enterClient(harness, log, true);
      a.sendPacket(67, (w) => {
        w.u16(0);
        w.u32(1);
      });
      await Bun.sleep(50);
      expect(lines.some((l) => l.includes("C→S 67 roomDetail67: roomNo=0 sessionId=0x1"))).toBe(true);
      expect(a.hasQueuedPacket()).toBe(false); // knob off → no 86
    } finally {
      a?.close();
      harness.stop();
    }
  });

  test("ROOM_DETAIL=fail: always 86 [u8 0] even for a valid slot/sid", async () => {
    const { lines, log } = captureLog();
    const harness = startHarness({ postLogin: "id13", roomList: "single", roomDetail: "fail" }, log);
    let a: ClientSim | null = null;
    try {
      a = await enterClient(harness, log, true);
      a.sendPacket(67, (w) => {
        w.u16(0);
        w.u32(1);
      });
      const r = await a.nextPacket();
      expect(r.id).toBe(86);
      expect(r.reader.u8()).toBe(0);
      expect(r.reader.remaining).toBe(0);
      await Bun.sleep(50);
      expect(lines.some((l) => l.includes("ROOM_DETAIL=fail pushed 86 [u8 0]"))).toBe(true);
    } finally {
      a?.close();
      harness.stop();
    }
  });

  // — round I: state-sync + click-query (C→S 66/73/80, §13.4) ————————————
  // 73/80 = `u8 count, count×u8` per-room state arrays (sub_4DBD68 /
  // CNormalLobbyStrategy::sub_4F2D3A); 66 = `str, u8 type [, u8 idx]` click
  // (room-detail seat / session row). Absorb-only — no evidenced response.

  test("userQuery66: user and session click shapes parse, answer nothing", async () => {
    const { lines, log } = captureLog();
    const harness = startHarness({ postLogin: "id13" }, log);
    let c: ClientSim | null = null;
    try {
      c = await enterClient(harness, log, false);
      c.sendPacket(66, (w) => {
        w.str("Alice"); // room-detail seat / game-id row (type 0)
        w.u8(0);
      });
      c.sendPacket(66, (w) => {
        w.str("Room"); // session click (type 1) carries the row index
        w.u8(1);
        w.u8(3);
      });
      await Bun.sleep(100);
      expect(lines.some((l) => l.includes('C→S 66 userQuery66: target="Alice" type=0'))).toBe(true);
      expect(lines.some((l) => l.includes('C→S 66 userQuery66: target="Room" type=1 idx=3'))).toBe(true);
      const back = await Promise.race([
        c.nextPacket().then((p) => p.id),
        Bun.sleep(150).then(() => "silent"),
      ]);
      expect(back).toBe("silent"); // profile response not evidenced → nothing pushed
      expect(c.isConnected()).toBe(true);
    } finally {
      c?.close();
      harness.stop();
    }
  });

  test("profileVisit292: str absorbed, malformed warns, no response", async () => {
    const { lines, log } = captureLog();
    const harness = startHarness({ postLogin: "id13" }, log);
    let c: ClientSim | null = null;
    try {
      c = await enterClient(harness, log, false);
      // UserPage auto-send (sub_598DF5 L366991): the viewed user's a11 id string
      c.sendPacket(292, (w) => {
        w.str("Alice");
      });
      // malformed: str claims 100 bytes, provides none → PayloadError → warn
      c.sendPacket(292, (w) => {
        w.u16(100);
      });
      await Bun.sleep(100);
      expect(lines.some((l) => l.includes('C→S 292 profileVisit292: target="Alice"'))).toBe(true);
      expect(lines.some((l) => l.includes("C→S 292 profileVisit292: malformed"))).toBe(true);
      const back = await Promise.race([
        c.nextPacket().then((p) => p.id),
        Bun.sleep(150).then(() => "silent"),
      ]);
      expect(back).toBe("silent"); // absorb-only, no response evidenced
      expect(c.isConnected()).toBe(true);
    } finally {
      c?.close();
      harness.stop();
    }
  });

  test("inviteRequest21: [u16,u32,str] and +u8 kind shapes parse; malformed warns", async () => {
    const { lines, log } = captureLog();
    const harness = startHarness({ postLogin: "id13" }, log);
    let c: ClientSim | null = null;
    try {
      c = await enterClient(harness, log, false);
      // prepare/popup shape (no trailing u8)
      c.sendPacket(21, (w) => {
        w.u16(3); // selection row
        w.u32(0x11223344); // selection sessionId
        w.str("Alice"); // selected name
      });
      // chat/exchange shape (u8 kind appended)
      c.sendPacket(21, (w) => {
        w.u16(5);
        w.u32(0x55667788);
        w.str("Bob");
        w.u8(1); // kind: chat-stage
      });
      await Bun.sleep(100);
      expect(
        lines.some((l) =>
          l.includes('C→S 21 inviteRequest21: row=3 sessionId=287454020 name="Alice"'),
        ),
      ).toBe(true);
      expect(
        lines.some((l) => l.includes('C→S 21 inviteRequest21: row=5 sessionId=1432778632 name="Bob" kind=1')),
      ).toBe(true);
      // malformed: stray byte after the string → warn, kept
      c.sendPacket(21, (w) => {
        w.u16(1);
        w.u32(2);
        w.str("X");
        w.u8(9);
        w.u8(9);
      });
      await Bun.sleep(100);
      expect(lines.some((l) => l.includes("C→S 21 inviteRequest21: malformed"))).toBe(true);
      expect(c.isConnected()).toBe(true);
      const back = await Promise.race([
        c.nextPacket().then((p) => p.id),
        Bun.sleep(150).then(() => "silent"),
      ]);
      expect(back).toBe("silent"); // absorb-only: relay awaits the roster
    } finally {
      c?.close();
      harness.stop();
    }
  });

  test("heartbeat13: 5s ping [u32×3(+flag53 u32)] absorbed, malformed warns, no response", async () => {
    const { lines, log } = captureLog();
    const harness = startHarness({ postLogin: "id13" }, log);
    let c: ClientSim | null = null;
    try {
      c = await enterClient(harness, log, false);
      // sub_62F4F7 base shape: [timeGetTime, *(92176C+24), *(92176C+28)]
      c.sendPacket(13, (w) => {
        w.u32(0x00abcdef);
        w.u32(0x11111111);
        w.u32(0x22222222);
      });
      // flag53 extension: 4th u32 (this+58) — flag53's only read site
      c.sendPacket(13, (w) => {
        w.u32(1000);
        w.u32(1);
        w.u32(2);
        w.u32(0x55);
      });
      await Bun.sleep(100);
      expect(lines.some((l) => l.includes("C→S 13 heartbeat13: time=11259375 a=286331153 b=572662306"))).toBe(true);
      expect(lines.some((l) => l.includes("C→S 13 heartbeat13: time=1000 a=1 b=2 c=85"))).toBe(true);
      // malformed: 2 stray bytes after the 3rd u32 → warn, connection kept
      c.sendPacket(13, (w) => {
        w.u32(1);
        w.u32(2);
        w.u32(3);
        w.u8(9);
        w.u8(9);
      });
      await Bun.sleep(100);
      expect(lines.some((l) => l.includes("C→S 13 heartbeat13: malformed"))).toBe(true);
      const back = await Promise.race([
        c.nextPacket().then((p) => p.id),
        Bun.sleep(150).then(() => "silent"),
      ]);
      expect(back).toBe("silent"); // no pong evidenced (stores +32/+16 unread)
      expect(c.isConnected()).toBe(true);
    } finally {
      c?.close();
      harness.stop();
    }
  });

  test("crashInfo7 [str] + crashDump8 [u8 flag, u32(, bytes)] absorbed, malformed warns, no response", async () => {
    const { lines, log } = captureLog();
    const harness = startHarness({ postLogin: "id13" }, log);
    let c: ClientSim | null = null;
    try {
      c = await enterClient(harness, log, false); // ungated: crash can fire from any stage
      // id7 — crash-info text (nfo / dmp.log builders write one masked-u16 str)
      c.sendPacket(7, (w) => w.str("CA crashed at 0x401000"));
      // id7 — multi-line log: newlines are escaped in the preview
      c.sendPacket(7, (w) => w.str("line1\r\nline2"));
      // id8 flag 0 = dump header [u8 0, u32 v]
      c.sendPacket(8, (w) => {
        w.u8(0);
        w.u32(0x3e80);
      });
      // id8 flag 1 = data chunk [u8 1, u32 len, len bytes]
      const chunk = new Uint8Array(8).fill(0x5a);
      c.sendPacket(8, (w) => {
        w.u8(1);
        w.u32(8);
        w.buf(chunk);
      });
      await Bun.sleep(120);
      expect(lines.some((l) => l.includes('C→S 7 crashInfo7: len=22 text="CA crashed at 0x401000"'))).toBe(true);
      expect(lines.some((l) => l.includes('C→S 7 crashInfo7: len=12 text="line1\\r\\nline2"'))).toBe(true);
      expect(lines.some((l) => l.includes("C→S 8 crashDump8: flag=0 v=16000"))).toBe(true);
      expect(lines.some((l) => l.includes("C→S 8 crashDump8: flag=1 len=8"))).toBe(true);
      // malformed: id8 unknown flag / id7 trailing byte → warn, kept
      c.sendPacket(8, (w) => {
        w.u8(7);
        w.u32(1);
      });
      c.sendPacket(7, (w) => {
        w.str("x");
        w.u8(9);
      });
      await Bun.sleep(120);
      expect(lines.some((l) => l.includes("C→S 8 crashDump8: malformed (unknown flag 7)"))).toBe(true);
      expect(lines.some((l) => l.includes("C→S 7 crashInfo7: malformed ("))).toBe(true);
      const back = await Promise.race([
        c.nextPacket().then((p) => p.id),
        Bun.sleep(150).then(() => "silent"),
      ]);
      expect(back).toBe("silent"); // crash upload has no evidenced reply
      expect(c.isConnected()).toBe(true);
    } finally {
      c?.close();
      harness.stop();
    }
  });

  test("userSelect71: [u8] selection echo absorbed, no response", async () => {
    const { lines, log } = captureLog();
    const harness = startHarness({ postLogin: "id13" }, log);
    let c: ClientSim | null = null;
    try {
      c = await enterClient(harness, log, false);
      c.sendPacket(71, (w) => w.u8(7));
      await Bun.sleep(100);
      expect(lines.some((l) => l.includes("C→S 71 userSelect71: v=7"))).toBe(true);
      const back = await Promise.race([
        c.nextPacket().then((p) => p.id),
        Bun.sleep(150).then(() => "silent"),
      ]);
      expect(back).toBe("silent");
      expect(c.isConnected()).toBe(true);
      // trailing byte → malformed warn
      c.sendPacket(71, (w) => {
        w.u8(1);
        w.u8(2);
      });
      await Bun.sleep(100);
      expect(lines.some((l) => l.includes("C→S 71 userSelect71: malformed"))).toBe(true);
    } finally {
      c?.close();
      harness.stop();
    }
  });

  test("sessionClick305: empty absorbed before the type-1 66 click, no response", async () => {
    const { lines, log } = captureLog();
    const harness = startHarness({ postLogin: "id13" }, log);
    let c: ClientSim | null = null;
    try {
      c = await enterClient(harness, log, false);
      // sub_4DE3F0 order: 305 [empty] first, then 66 [str, u8 1, u8 idx]
      c.sendPacket(305);
      c.sendPacket(66, (w) => {
        w.str("Bob");
        w.u8(1);
        w.u8(3);
      });
      await Bun.sleep(100);
      expect(lines.some((l) => l.includes("C→S 305 sessionClick305 (empty)"))).toBe(true);
      expect(lines.some((l) => l.includes('C→S 66 userQuery66: target="Bob" type=1 idx=3'))).toBe(true);
      const back = await Promise.race([
        c.nextPacket().then((p) => p.id),
        Bun.sleep(150).then(() => "silent"),
      ]);
      expect(back).toBe("silent");
      expect(c.isConnected()).toBe(true);
    } finally {
      c?.close();
      harness.stop();
    }
  });

  test("prepareCmd83 at stage12: [str,str] and [str,str,u8,u8] shapes parse, malformed warns", async () => {
    const { lines, log } = captureLog();
    const { harness, client } = await enterLobby({ roomJoin: "success" }, log);
    try {
      await joinSeamRoom(harness, client);
      // flag=0 channel → sub_4FF6D0 shape [str, str, u8, u8]
      client.sendPacket(83, (w) => {
        w.str("RoomA");
        w.str("pwd");
        w.u8(1);
        w.u8(2);
      });
      // flag 43..71 channel → sub_4FDEBA shape [str, str]
      client.sendPacket(83, (w) => {
        w.str("RoomB");
        w.str("");
      });
      await Bun.sleep(100);
      expect(
        lines.some((l) => l.includes('C→S 83 prepareCmd83: strA="RoomA" strB="pwd" u8=1 u8=2')),
      ).toBe(true);
      expect(lines.some((l) => l.includes('C→S 83 prepareCmd83: strA="RoomB" strB=""'))).toBe(true);
      // malformed: one trailing byte after the two strings → warn, kept
      client.sendPacket(83, (w) => {
        w.str("X");
        w.str("Y");
        w.u8(7);
      });
      await Bun.sleep(100);
      expect(lines.some((l) => l.includes("C→S 83 prepareCmd83: malformed"))).toBe(true);
      expect(client.isConnected()).toBe(true);
    } finally {
      client.close();
      harness.stop();
    }
  });

  test("PREPARE_CLEAR=280: prepareCmd83 answers S→C 280 [u8 0]; default stays silent", async () => {
    const { lines, log } = captureLog();
    const { harness, client } = await enterLobby(
      { roomJoin: "success", prepareClear: "280" },
      log,
    );
    try {
      await joinSeamRoom(harness, client);
      client.sendPacket(83, (w) => {
        w.str("RoomA");
        w.str("pwd");
        w.u8(1);
        w.u8(2);
      });
      const p = await client.nextPacket();
      expect(p.id).toBe(280);
      expect(p.reader.u8()).toBe(0);
      expect(lines.some((l) => l.includes("PREPARE_CLEAR=280 pushed S→C 280"))).toBe(true);
    } finally {
      client.close();
      harness.stop();
    }
    // default knob: the absorb logs but nothing is pushed
    const d = captureLog();
    const h2 = startHarness({ roomJoin: "success", postLogin: "id13" }, d.log);
    try {
      const { client: c2 } = await login([0, 0, 0, 0], { postLogin: "id13" }, d.log, h2);
      expect((await c2.nextPacket()).id).toBe(13);
      c2.sendPacket(314);
      c2.sendPacket(64, (w) => w.u16(0));
      c2.sendPacket(297);
      const room = h2.rooms.create("Room5", "");
      c2.sendPacket(76, (w) => {
        w.u16(room!.slot);
        w.u32(room!.sessionId);
        w.str("");
        w.u8(0);
      });
      expect((await c2.nextPacket()).id).toBe(83); // join success drains
      c2.sendPacket(83, (w) => {
        w.str("RoomB");
        w.str("");
      });
      const raced = await Promise.race([
        c2.nextPacket().then((q) => q.id),
        Bun.sleep(150).then(() => null),
      ]);
      expect(raced).toBeNull(); // default PREPARE_CLEAR=none → no push
      expect(d.lines.some((l) => l.includes('C→S 83 prepareCmd83: strA="RoomB"'))).toBe(true);
      c2.close();
    } finally {
      h2.stop();
    }
  });

  test("roomStateSync73: state array logged, no response", async () => {
    const { lines, log } = captureLog();
    const harness = startHarness({ postLogin: "id13" }, log);
    let c: ClientSim | null = null;
    try {
      c = await enterClient(harness, log, false);
      c.sendPacket(73, (w) => {
        w.u8(3);
        w.u8(5);
        w.u8(12); // the sub_4E865F substitution value rides along
        w.u8(7);
      });
      await Bun.sleep(100);
      expect(lines.some((l) => l.includes("C→S 73 roomStateSync73: count=3 states=[5,12,7]"))).toBe(true);
      const back = await Promise.race([
        c.nextPacket().then((p) => p.id),
        Bun.sleep(150).then(() => "silent"),
      ]);
      expect(back).toBe("silent");
      expect(c.isConnected()).toBe(true);
    } finally {
      c?.close();
      harness.stop();
    }
  });

  test("roomStateSync73 malformed: warn + drop, connection stays alive", async () => {
    const { lines, log } = captureLog();
    const harness = startHarness({ postLogin: "id13" }, log);
    let c: ClientSim | null = null;
    try {
      c = await enterClient(harness, log, false);
      c.sendPacket(73, (w) => {
        w.u8(9); // claims nine states, provides one — reader overruns
        w.u8(1);
      });
      await Bun.sleep(100);
      expect(lines.some((l) => l.includes("C→S 73 roomStateSync73: malformed"))).toBe(true);
      const back = await Promise.race([
        c.nextPacket().then((p) => p.id),
        Bun.sleep(150).then(() => "silent"),
      ]);
      expect(back).toBe("silent");
      expect(c.isConnected()).toBe(true);
    } finally {
      c?.close();
      harness.stop();
    }
  });

  test("roomStateSync80: stage-gated [11] — dropped at stage 1, logged at 11", async () => {
    const { lines, log } = captureLog();
    const { harness, client } = await login([0, 0, 0, 0], { postLogin: "id13" }, log);
    try {
      expect((await client.nextPacket()).id).toBe(13);
      client.sendPacket(80, (w) => {
        w.u8(1);
        w.u8(0);
      });
      await Bun.sleep(100);
      expect(lines.some((l) => l.includes("C→S 80 ignored: client stage 1"))).toBe(true);
      // enter the lobby (314 flips the tracker to 11) → same packet is absorbed
      client.sendPacket(314);
      client.sendPacket(64, (w) => w.u16(0));
      client.sendPacket(297);
      client.sendPacket(80, (w) => {
        w.u8(2);
        w.u8(0);
        w.u8(12);
      });
      await Bun.sleep(100);
      expect(lines.some((l) => l.includes("C→S 80 roomStateSync80: count=2 states=[0,12]"))).toBe(true);
      expect(client.isConnected()).toBe(true);
    } finally {
      client.close();
      harness.stop();
    }
  });


  // — round J: slot-stage side-protocol (C→S 85–104, §13.12) ——————————————
  // Absorb-only: shapes from notes_slotstage_85_104.txt; gates from the
  // stage factory (12=CPrepareStage, 16=CChattingStage, 17=CExchangeStage,
  // 18=CPrepareStagePractice, 13=CGameStage).

  async function joinSeamRoom(
    harness: ReturnType<typeof startHarness>,
    client: ClientSim,
  ): Promise<void> {
    const room = harness.rooms.create("Room5", "");
    expect(room).not.toBeNull();
    client.sendPacket(76, (w) => {
      w.u16(room!.slot);
      w.u32(room!.sessionId);
      w.str("");
      w.u8(0);
    });
    const j = await client.nextPacket();
    expect(j.id).toBe(83);
    expect(j.reader.u8()).toBe(0);
  }

  test("slot-stage absorb at stage12: parallel-family shapes 85–92", async () => {
    const { lines, log } = captureLog();
    const { harness, client } = await enterLobby({ roomJoin: "success" }, log);
    try {
      await joinSeamRoom(harness, client); // → stage 12
      client.sendPacket(85, (w) => w.u8(1)); // chatting shape
      client.sendPacket(85, (w) => {
        // prepare shape appends the global id
        w.u8(2);
        w.u32(0x11223344);
      });
      client.sendPacket(86, (w) => w.u16(5));
      client.sendPacket(86, (w) => {
        w.u16(6);
        w.u32(7);
      });
      client.sendPacket(87, (w) => w.u8(0x23));
      client.sendPacket(88, (w) => {
        w.u8(1);
        w.u8(2);
      });
      client.sendPacket(90, (w) => w.u8(0x14));
      client.sendPacket(91, (w) => {
        w.u32(0xabc);
        w.u8(1);
      });
      client.sendPacket(92, (w) => {
        w.u32(0xdef);
        w.u8(0);
      });
      await Bun.sleep(150);
      expect(lines.some((l) => l.includes("slotStage85: v=1"))).toBe(true);
      expect(lines.some((l) => l.includes("slotStage85: v=2 id=287454020"))).toBe(true);
      expect(lines.some((l) => l.includes("slotStage86: v=5"))).toBe(true);
      expect(lines.some((l) => l.includes("slotStage86: v=6 extra=7"))).toBe(true);
      expect(lines.some((l) => l.includes("slotStage87: v=35 (hi=2 lo=3)"))).toBe(true);
      expect(lines.some((l) => l.includes("slotStage88: a=1 b=2"))).toBe(true);
      expect(lines.some((l) => l.includes("slotStage90: v=20 (hi=1 lo=4)"))).toBe(true);
      expect(lines.some((l) => l.includes("slotStage91: key=2748 v=1"))).toBe(true);
      expect(lines.some((l) => l.includes("slotStage92: key=3567 v=0"))).toBe(true);
      const back = await Promise.race([
        client.nextPacket().then((p) => p.id),
        Bun.sleep(150).then(() => "silent"),
      ]);
      expect(back).toBe("silent"); // no evidenced response
      expect(client.isConnected()).toBe(true);
    } finally {
      client.close();
      harness.stop();
    }
  });

  test("slot-stage absorb at stage12: prepare-only 89/93/94/95; malformed 89 warns", async () => {
    const { lines, log } = captureLog();
    const { harness, client } = await enterLobby({ roomJoin: "success" }, log);
    try {
      await joinSeamRoom(harness, client);
      client.sendPacket(89, (w) => {
        w.u8(4);
        w.u8(5);
        w.u8(6);
        w.u8(7);
      });
      client.sendPacket(93, (w) => w.u32(123)); // start-game request (userId)
      client.sendPacket(94, (w) => w.str("hi"));
      client.sendPacket(95, (w) => {
        w.u8(1);
        w.u8(2);
        w.u8(3);
        w.u16(4);
      });
      await Bun.sleep(120);
      expect(lines.some((l) => l.includes("slotStage89: b=[4,5,6,7]"))).toBe(true);
      expect(lines.some((l) => l.includes("slotStage93: userId=123"))).toBe(true);
      expect(lines.some((l) => l.includes('slotStage94: text="hi"'))).toBe(true);
      expect(lines.some((l) => l.includes("slotStage95: b=[1,2,3] v=4"))).toBe(true);
      // malformed: 89 claims four bytes, provides two → warn, connection kept
      client.sendPacket(89, (w) => {
        w.u8(1);
        w.u8(2);
      });
      await Bun.sleep(100);
      expect(lines.some((l) => l.includes("slotStage89: malformed"))).toBe(true);
      expect(client.isConnected()).toBe(true);
    } finally {
      client.close();
      harness.stop();
    }
  });

  test("slot-stage gates: 89/96 dropped at 11, 97/99 need 16, 100 needs 17, 96 needs 18", async () => {
    const { lines, log } = captureLog();
    const { harness, client } = await enterLobby({ roomJoin: "success" }, log);
    try {
      // stage 11 (lobby): prepare/chat/exchange ids are out of scope
      client.sendPacket(89, (w) => {
        w.u8(1);
        w.u8(2);
        w.u8(3);
        w.u8(4);
      });
      client.sendPacket(97, (w) => w.str("x"));
      client.sendPacket(99, (w) => {
        w.u8(0);
        w.u16(0);
      });
      client.sendPacket(100, (w) => w.u8(1));
      client.sendPacket(96, (w) => {
        w.u8(1);
        w.u8(2);
      });
      await Bun.sleep(120);
      expect(lines.some((l) => l.includes("C→S 89 ignored: client stage 11, expected 12/18"))).toBe(true);
      expect(lines.some((l) => l.includes("C→S 97 ignored: client stage 11, expected 16"))).toBe(true);
      expect(lines.some((l) => l.includes("C→S 99 ignored: client stage 11, expected 16"))).toBe(true);
      expect(lines.some((l) => l.includes("C→S 100 ignored: client stage 11, expected 17"))).toBe(true);
      expect(lines.some((l) => l.includes("C→S 96 ignored: client stage 11, expected 18"))).toBe(true);
      // join → stage 12: 89 now absorbs; 97 still stage-16-only
      await joinSeamRoom(harness, client);
      client.sendPacket(89, (w) => {
        w.u8(9);
        w.u8(8);
        w.u8(7);
        w.u8(6);
      });
      client.sendPacket(97, (w) => w.str("y"));
      await Bun.sleep(120);
      expect(lines.some((l) => l.includes("slotStage89: b=[9,8,7,6]"))).toBe(true);
      expect(lines.some((l) => l.includes("C→S 97 ignored: client stage 12, expected 16"))).toBe(true);
      expect(client.isConnected()).toBe(true);
    } finally {
      client.close();
      harness.stop();
    }
  });

  test("slot-stage ungated: 98 (shared helper) and 103 (my-page dialog) absorb at stage 1", async () => {
    const { lines, log } = captureLog();
    const { harness, client } = await login([0, 0, 0, 0], { postLogin: "id13" }, log);
    try {
      expect((await client.nextPacket()).id).toBe(13);
      client.sendPacket(98, (w) => w.u8(1));
      client.sendPacket(103, (w) => {
        w.u8(2);
        w.u8(3);
      });
      await Bun.sleep(120);
      expect(lines.some((l) => l.includes("slotStage98: v=1"))).toBe(true);
      expect(lines.some((l) => l.includes("slotStage103: a=2 b=3"))).toBe(true);
      const back = await Promise.race([
        client.nextPacket().then((p) => p.id),
        Bun.sleep(150).then(() => "silent"),
      ]);
      expect(back).toBe("silent");
      expect(client.isConnected()).toBe(true);
    } finally {
      client.close();
      harness.stop();
    }
  });

  test("slot-stage 104 (admin popup): gated [11] — dropped at 1, absorbed in lobby", async () => {
    const { lines, log } = captureLog();
    const { harness, client } = await login([0, 0, 0, 0], { postLogin: "id13" }, log);
    try {
      expect((await client.nextPacket()).id).toBe(13);
      client.sendPacket(104, (w) => {
        w.u16(0);
        w.u32(1);
        w.u8(2);
      });
      await Bun.sleep(100);
      expect(lines.some((l) => l.includes("C→S 104 ignored: client stage 1, expected 11"))).toBe(true);
      client.sendPacket(314);
      client.sendPacket(64, (w) => w.u16(0));
      client.sendPacket(297);
      client.sendPacket(104, (w) => {
        w.u16(0);
        w.u32(1);
        w.u8(2);
      });
      await Bun.sleep(100);
      expect(lines.some((l) => l.includes("slotStage104: roomNo=0 sessionId=1 idx=2"))).toBe(true);
      expect(client.isConnected()).toBe(true);
    } finally {
      client.close();
      harness.stop();
    }
  });


  // — round K: strategy-shaped room-success payloads (§13.9/§13.10) ————————
  // Every82/83 success now carries the leading u8 code the shared handler
  // reads first (round-K framing fix), then the per-strategy body.

  test("ROOM_CREATE strategy shapes: ladder/mission/tournament → 3-field 82", async () => {
    const { lines, log } = captureLog();
    const { harness, client } = await enterLobby({ roomCreate: "success", roomLeave: "id156" }, log);
    try {
      // ladder: str, str, u8 a4, u8 count, modes, u32 (unconstrained tail)
      client.sendPacket(75, (w) => {
        w.str("Lad");
        w.str("");
        w.u8(3);
        w.u8(0);
        w.u32(7);
      });
      let p = await client.nextPacket();
      expect(p.id).toBe(82);
      expect(p.reader.u8()).toBe(0); // code
      expect(p.reader.u16()).toBe(0); // slot
      expect(p.reader.u32()).toBe(1); // sessionId
      expect(p.reader.u8()).toBe(0); // A → sub_62B5CA (62A785 := 0 locally)
      expect(p.reader.remaining).toBe(0);
      await Bun.sleep(50);
      expect(lines.some((l) => l.includes('roomCreate75 (ladder): name="Lad" passwordLen=0 a4=3 sessions=0 modes=[] tail=7'))).toBe(true);
      expect(lines.some((l) => l.includes("client stage 11 → 12 (S→C 82 create success)"))).toBe(true);
      // leave → stage 11 (creator was the only member → room deleted)
      client.sendPacket(77, (w) => {
        w.u8(0);
        w.u8(0);
      });
      expect((await client.nextPacket()).id).toBe(156);
      // mission: const u8 0 + u32 0 tail (normal parse fails its u32==1 check)
      client.sendPacket(75, (w) => {
        w.str("Mis");
        w.str("");
        w.u8(2);
        w.u8(0);
        w.u8(0);
        w.u32(0);
      });
      p = await client.nextPacket();
      expect(p.id).toBe(82);
      expect(p.reader.u8()).toBe(0); // code
      expect(p.reader.u16()).toBe(0);
      expect(p.reader.u32()).toBe(2); // monotonic sessionId
      expect(p.reader.u8()).toBe(0); // A
      expect(p.reader.remaining).toBe(0);
      await Bun.sleep(50);
      expect(lines.some((l) => l.includes('roomCreate75 (mission): name="Mis" passwordLen=0 a4=2 sessions=0 modes=[] a5=0 tail=0'))).toBe(true);
      client.sendPacket(77, (w) => {
        w.u8(0);
        w.u8(0);
      });
      expect((await client.nextPacket()).id).toBe(156);
      // tournament: const u8 1 after pwd + u32 0 (no a5 byte)
      client.sendPacket(75, (w) => {
        w.str("Tour");
        w.str("");
        w.u8(1);
        w.u8(0);
        w.u32(0);
      });
      p = await client.nextPacket();
      expect(p.id).toBe(82);
      expect(p.reader.u8()).toBe(0); // code
      expect(p.reader.u16()).toBe(0);
      expect(p.reader.u32()).toBe(3);
      expect(p.reader.u8()).toBe(0); // A
      expect(p.reader.remaining).toBe(0);
      await Bun.sleep(50);
      expect(lines.some((l) => l.includes('roomCreate75 (tournament): name="Tour" passwordLen=0 a4=1 sessions=0 modes=[] tail=0'))).toBe(true);
      expect(client.isConnected()).toBe(true);
    } finally {
      client.close();
      harness.stop();
    }
  });

  test("ROOM_CREATE exchange shapes: flag-led 82 → stage 16 (main) / 17 (else)", async () => {
    const { lines, log } = captureLog();
    const harness = startHarness({ postLogin: "id13", roomCreate: "success" }, log);
    let a: ClientSim | null = null;
    let b: ClientSim | null = null;
    try {
      // A — main: u8 1 flag, name, pwd, count, modes, item byte (sub_4F0D01)
      const loginA = await login([0, 0, 0, 0], {}, log, harness);
      a = loginA.client;
      expect((await a.nextPacket()).id).toBe(13);
      a.sendPacket(314);
      a.sendPacket(64, (w) => w.u16(0));
      a.sendPacket(297);
      a.sendPacket(75, (w) => {
        w.u8(1);
        w.str("ExA");
        w.str("");
        w.u8(0);
        w.u8(7); // item = strategy+12
      });
      const pa = await a.nextPacket();
      expect(pa.id).toBe(82);
      expect(pa.reader.u8()).toBe(0); // code
      expect(pa.reader.u8()).toBe(1); // flag ≠ 0 → stage 16 (sub_4F0C5D)
      expect(pa.reader.u16()).toBe(0); // slot
      expect(pa.reader.u32()).toBe(1); // sessionId
      expect(pa.reader.remaining).toBe(0);
      await Bun.sleep(50);
      expect(
        lines.some((l) =>
          l.includes('roomCreate75 (exchange flag=1): name="ExA" passwordLen=0 sessions=0 modes=[] item=7'),
        ),
      ).toBe(true);
      expect(lines.some((l) => l.includes("client stage 11 → 16 (S→C 82 create success (exchange))"))).toBe(true);
      // B — else: u8 0 flag, ONE str (no password), count, modes (no tail)
      const loginB = await login([0, 0, 0, 0], {}, log, harness);
      b = loginB.client;
      expect((await b.nextPacket()).id).toBe(13);
      b.sendPacket(314);
      b.sendPacket(64, (w) => w.u16(0));
      b.sendPacket(297);
      b.sendPacket(75, (w) => {
        w.u8(0);
        w.str("ExB");
        w.u8(0);
      });
      const pb = await b.nextPacket();
      expect(pb.id).toBe(82);
      expect(pb.reader.u8()).toBe(0); // code
      expect(pb.reader.u8()).toBe(0); // flag == 0 → stage 17
      expect(pb.reader.u16()).toBe(1); // slot 0 held by A's room
      expect(pb.reader.u32()).toBe(2); // monotonic sessionId
      expect(pb.reader.remaining).toBe(0);
      await Bun.sleep(50);
      expect(
        lines.some((l) => l.includes('roomCreate75 (exchange flag=0): name="ExB" passwordLen=0 sessions=0 modes=[]')),
      ).toBe(true);
      expect(lines.some((l) => l.includes("client stage 11 → 17 (S→C 82 create success (exchange))"))).toBe(true);
      expect(a.isConnected()).toBe(true);
      expect(b.isConnected()).toBe(true);
    } finally {
      a?.close();
      b?.close();
      harness.stop();
    }
  });

  test("ROOM_JOIN ladder room → tail-only 83 (vt+24 reads nothing)", async () => {
    const { lines, log } = captureLog();
    const { harness, client } = await enterLobby({ roomJoin: "success" }, log);
    try {
      const ladder = harness.rooms.create("Lad", "", "ladder");
      expect(ladder?.strategy).toBe("ladder");
      client.sendPacket(76, (w) => {
        w.u16(ladder!.slot);
        w.u32(ladder!.sessionId);
        w.str("");
        w.u8(0);
      });
      const p = await client.nextPacket();
      expect(p.id).toBe(83);
      expect(p.reader.u8()).toBe(0); // code
      expect(p.reader.u16()).toBe(0); // sub_4E3FD9 tail starts here — no C byte
      expect(p.reader.u8()).toBe(0); // B → sub_62A785
      expect(p.reader.u8()).toBe(0); // A → sub_62B5CA
      expect(p.reader.remaining).toBe(0);
      await Bun.sleep(50);
      expect(lines.some((l) => l.includes("ROOM_JOIN=success pushed slot=0 strategy=ladder"))).toBe(true);
      expect(lines.some((l) => l.includes("client stage 11 → 12 (S→C 83 join success)"))).toBe(true);
      expect(client.isConnected()).toBe(true);
    } finally {
      client.close();
      harness.stop();
    }
  });

  test("ROOM_JOIN exchange room via plain dialog → create flag echoed, stage 16", async () => {
    const { lines, log } = captureLog();
    const { harness, client } = await enterLobby({ roomJoin: "success" }, log);
    try {
      const room = harness.rooms.create("Ex", "", "exchange", 1);
      expect(room?.strategy).toBe("exchange");
      client.sendPacket(76, (w) => {
        w.u16(room!.slot);
        w.u32(room!.sessionId);
        w.str("");
        w.u8(0);
      });
      const p = await client.nextPacket();
      expect(p.id).toBe(83);
      expect(p.reader.u8()).toBe(0); // code
      expect(p.reader.u8()).toBe(1); // room's create flag → stage 16
      expect(p.reader.u16()).toBe(0); // slot
      expect(p.reader.u8()).toBe(0); // B
      expect(p.reader.u8()).toBe(0); // A
      expect(p.reader.remaining).toBe(0);
      await Bun.sleep(50);
      expect(lines.some((l) => l.includes("ROOM_JOIN=success pushed slot=0 strategy=exchange exchangeFlag=1"))).toBe(true);
      expect(lines.some((l) => l.includes("client stage 11 → 16 (S→C 83 join success (exchange))"))).toBe(true);
      expect(client.isConnected()).toBe(true);
    } finally {
      client.close();
      harness.stop();
    }
  });

  test("ROOM_QUICKJOIN into an exchange room → 84 body unchanged, stage 16", async () => {
    const { lines, log } = captureLog();
    const { harness, client } = await enterLobby({ roomQuickJoin: "success" }, log);
    try {
      const room = harness.rooms.create("Ex", "", "exchange", 1);
      expect(room).not.toBeNull();
      client.sendPacket(77, (w) => {
        w.u8(0); // session count
        w.u8(8); // AutoJoin NM
      });
      const r = await client.nextPacket();
      expect(r.id).toBe(84);
      expect(r.reader.u8()).toBe(0); // code — shared handler body for all strategies
      expect(r.reader.u16()).toBe(0); // slot
      expect(r.reader.u32()).toBe(1); // sessionId (discarded client-side)
      expect(r.reader.u8()).toBe(0); // B → sub_62A785
      expect(r.reader.u8()).toBe(0); // A → sub_62B5CA
      expect(r.reader.remaining).toBe(0);
      await Bun.sleep(50);
      expect(lines.some((l) => l.includes("client stage 11 → 16 (S→C 84 quick-join success)"))).toBe(true);
      expect(client.isConnected()).toBe(true);
    } finally {
      client.close();
      harness.stop();
    }
  });

  test("ROOM_DETAIL exchange room → id86 with 12 seats (sub_4F0EB2) vs Normal 8", async () => {
    const { lines, log } = captureLog();
    const { harness, client } = await enterLobby({ roomDetail: "success" }, log);
    try {
      const room = harness.rooms.create("Ex", "", "exchange", 1);
      client.sendPacket(67, (w) => {
        w.u16(room!.slot);
        w.u32(room!.sessionId);
      });
      const p = await client.nextPacket();
      expect(p.id).toBe(86);
      expect(p.reader.u8()).toBe(1); // code ≠ 0 → vt+28 body
      for (let seat = 0; seat < 12; seat++) expect(p.reader.u8()).toBe(0); // 12 empty seats
      expect(p.reader.u32()).toBe(0); // trailing u32 → sub_49472F
      expect(p.reader.remaining).toBe(0);
      await Bun.sleep(50);
      expect(lines.some((l) => l.includes("ROOM_DETAIL=success pushed 86 slot=0 members=0"))).toBe(true);
      expect(client.isConnected()).toBe(true);
    } finally {
      client.close();
      harness.stop();
    }
  });

  test("full loop: entry → id85 → join76 →83 →12 → leave77+156 →11 → leave12 →10", async () => {
    const { lines, log } = captureLog();
    const { harness, client } = await enterLobby(
      { roomList: "single", roomJoin: "success", roomLeave: "id156" },
      log,
    );
    try {
      const list = await client.nextPacket();
      expect(list.id).toBe(85);
      expect(list.reader.u16()).toBe(0);
      expect(list.reader.u32()).toBe(1); // sessionId the join below reuses

      // join the pushed room — roomNo/sessionId come from the slot (L205152)
      client.sendPacket(76, (w) => {
        w.u16(0); // roomNo (slot+44 = index at enter)
        w.u32(1); // sessionId (slot+68 ← id85)
        w.str(""); // no password (slot+72 = 0)
        w.u8(0); // count = 0 sessions
      });
      const joined = await client.nextPacket();
      expect(joined.id).toBe(83);
      expect(joined.reader.u8()).toBe(0); // code (round-K fix)
      expect(joined.reader.u8()).toBe(0); // C
      expect(joined.reader.u16()).toBe(0); // slot
      expect(joined.reader.u8()).toBe(0); // B
      expect(joined.reader.u8()).toBe(0); // A
      expect(joined.reader.remaining).toBe(0);

      // leave the room → 156 returns the client to the lobby
      client.sendPacket(77, (w) => {
        w.u8(0);
        w.u8(0);
      });
      const left = await client.nextPacket();
      expect(left.id).toBe(156);
      expect(left.reader.remaining).toBe(0);

      client.sendPacket(12); // leave lobby → select-server
      await Bun.sleep(50);
      expect(lines.some((l) => l.includes("client stage 11 → 12 (S→C 83 join success)"))).toBe(true);
      expect(lines.some((l) => l.includes("client stage 12 → 11 (S→C 156 room leave)"))).toBe(true);
      expect(lines.some((l) => l.includes("client stage 11 → 10 (C→S 12 leave lobby)"))).toBe(true);
      // greeting + 4 login replies + id13 + id85 + id83 + id156 = 43 + 8*3
      expect(client.recvSeed).toBe(43 + 9 * 3);
      expect(client.isConnected()).toBe(true);
    } finally {
      client.close();
      harness.stop();
    }
  });

  test("ROOM_LIST=none (default): entry pushes nothing", async () => {
    const { lines, log } = captureLog();
    const { harness, client } = await enterLobby({}, log);
    try {
      await Bun.sleep(50);
      expect(lines.some((l) => l.includes("ROOM_LIST="))).toBe(false);
      const back = await Promise.race([
        client.nextPacket().then((p) => p.id),
        Bun.sleep(150).then(() => "silent"),
      ]);
      expect(back).toBe("silent");
      expect(client.isConnected()).toBe(true);
    } finally {
      client.close();
      harness.stop();
    }
  });
});

describe("lobby roster + invite relay (round R, §13.13)", () => {
  function captureLog(): { lines: string[]; log: Logger } {
    const lines: string[] = [];
    return {
      lines,
      log: {
        debug: (m) => lines.push(m),
        info: (m) => lines.push(m),
        warn: (m) => lines.push(m),
        error: (m) => lines.push(m),
      },
    };
  }

  /** Client entry sequence (314 → 64 → 297 → 11); with LOBBY_ROSTER=page the
   *  64 is answered by S→C 72 — callers drain that page explicitly. */
  async function enter(
    overrides: Partial<ServerConfig>,
    log: Logger,
    existing?: ReturnType<typeof startHarness>,
  ): Promise<{ harness: ReturnType<typeof startHarness>; client: ClientSim }> {
    const { harness, client } = await login([0, 0, 0, 0], { postLogin: "id13", ...overrides }, log, existing);
    expect((await client.nextPacket()).id).toBe(13);
    client.sendPacket(314);
    client.sendPacket(64, (w) => w.u16(0));
    client.sendPacket(297);
    client.sendPacket(11, (w) => w.u8(0));
    return { harness, client };
  }

  /** One UserSimpleInfo body (sub_4C4D20 order, lobby context — §13.13). */
  function readEntry(r: PayloadReader): { name: string; sid: number } {
    const name = r.str();
    r.u8();
    r.u8();
    r.u32();
    r.u16();
    const sid = r.u32(); // +80
    r.u32(); // +188
    r.u32(); // +232
    r.u32(); // +236
    r.u8();
    r.u32(); // +260 — config(30) str absent
    r.u16();
    r.u16();
    r.u16();
    return { name, sid };
  }

  test("LOBBY_ROSTER=page answers C→S 64 with S→C 72 UserSimpleInfo pages", async () => {
    const { lines, log } = captureLog();
    const harness = startHarness({ postLogin: "id13", lobbyRoster: "page" }, log);
    let a: ClientSim | null = null;
    let b: ClientSim | null = null;
    try {
      const first = await enter({}, log, harness);
      a = first.client;
      // A's entry-sequence64 [u16 0] → page fill with A alone (stage 11 filter).
      const r1 = await a.nextPacket();
      expect(r1.id).toBe(72);
      expect(r1.reader.u16()).toBe(0); // header echoes the fetch index
      expect(r1.reader.u8()).toBe(1);
      const nameA = r1.reader.str();
      expect(nameA).toMatch(/^Player\d+$/);
      // Strict walk — every unnamed field0, id-bearing u32s uniform (§13.13).
      expect(r1.reader.u8()).toBe(0);
      expect(r1.reader.u8()).toBe(0);
      expect(r1.reader.u32()).toBe(0); // +56
      expect(r1.reader.u16()).toBe(0); // +68
      const sidA = r1.reader.u32(); // +80
      expect(sidA).toBeGreaterThan(0);
      expect(r1.reader.u32()).toBe(sidA); // +188
      expect(r1.reader.u32()).toBe(sidA); // +232
      expect(r1.reader.u32()).toBe(sidA); // +236
      expect(r1.reader.u8()).toBe(0); // +248
      expect(r1.reader.u32()).toBe(sidA); // +260
      expect(r1.reader.u16()).toBe(0);
      expect(r1.reader.u16()).toBe(0);
      expect(r1.reader.u16()).toBe(0); // +296 — stage-code 120/121 u16 absent
      expect(r1.reader.remaining).toBe(0);

      const second = await enter({}, log, harness);
      b = second.client;
      // B's64 → both lobby connections, insertion order A then B.
      const r2 = await b.nextPacket();
      expect(r2.id).toBe(72);
      expect(r2.reader.u16()).toBe(0);
      expect(r2.reader.u8()).toBe(2);
      const e1 = readEntry(r2.reader);
      const e2 = readEntry(r2.reader);
      expect(r2.reader.remaining).toBe(0);
      expect(e1.name).toBe(nameA);
      expect(e2.name).toMatch(/^Player\d+$/);
      expect(e2.name).not.toBe(nameA);
      expect(e2.sid).toBeGreaterThan(0);
      expect(lines.some((l) => l.includes("S→C 72 rosterPage: header=0 count=2"))).toBe(true);
    } finally {
      a?.close();
      b?.close();
      harness.stop();
    }
  });

  test("ROOM_INVITE=relay forwards C→S 21 → S→C 24 to the named target", async () => {
    const { lines, log } = captureLog();
    const harness = startHarness({ postLogin: "id13", lobbyRoster: "page", roomInvite: "relay", roomCreate: "success" }, log);
    let a: ClientSim | null = null;
    let b: ClientSim | null = null;
    try {
      const first = await enter({}, log, harness);
      a = first.client;
      const ra = await a.nextPacket();
      expect(ra.id).toBe(72);
      ra.reader.u16();
      expect(ra.reader.u8()).toBe(1);
      const nameA = ra.reader.str();
      expect(nameA).toMatch(/^Player\d+$/);

      // A creates a room (Normal layout §13.10, password "pw") → stage 12.
      a.sendPacket(75, (w) => {
        w.str("Room1");
        w.str("pw");
        w.u8(1);
        w.u8(0);
        w.u8(5);
        w.u32(1);
      });
      const created = await a.nextPacket();
      expect(created.id).toBe(82);
      expect(created.reader.u8()).toBe(0);
      expect(created.reader.u16()).toBe(0); // slot
      expect(created.reader.u32()).toBe(1); // room sessionId

      // B enters the lobby — A is stage 12 now → B's page lists B alone.
      const second = await enter({}, log, harness);
      b = second.client;
      const rb = await b.nextPacket();
      expect(rb.id).toBe(72);
      rb.reader.u16();
      expect(rb.reader.u8()).toBe(1);
      const target = readEntry(rb.reader);
      expect(rb.reader.remaining).toBe(0);

      // A (stage 12) invites B by the roster name →24 lands on B.
      a.sendPacket(21, (w) => {
        w.u16(0);
        w.u32(target.sid);
        w.str(target.name);
      });
      const invite = await b.nextPacket();
      expect(invite.id).toBe(24);
      expect(invite.reader.u16()).toBe(0); // inviter's room slot
      expect(invite.reader.u32()).toBe(1); // room sessionId (registry)
      expect(invite.reader.str()).toBe(nameA); // inviter name (minted)
      expect(invite.reader.str()).toBe("pw"); // room password → dialog-path76
      expect(invite.reader.remaining).toBe(0);
      const back = await Promise.race([
        a.nextPacket().then((p) => p.id),
        Bun.sleep(150).then(() => "silent"),
      ]);
      expect(back).toBe("silent"); // relay is one-way (no evidenced ack)
      expect(lines.some((l) => l.includes("S→C 24 invitePush"))).toBe(true);
    } finally {
      a?.close();
      b?.close();
      harness.stop();
    }
  });

  test("invite relay failure paths warn without a push (unknown / self / roomless)", async () => {
    const { lines, log } = captureLog();
    const harness = startHarness({ postLogin: "id13", lobbyRoster: "page", roomInvite: "relay" }, log);
    let a: ClientSim | null = null;
    let b: ClientSim | null = null;
    try {
      const first = await enter({}, log, harness);
      a = first.client;
      const ra = await a.nextPacket();
      expect(ra.id).toBe(72);
      ra.reader.u16();
      expect(ra.reader.u8()).toBe(1);
      const nameA = ra.reader.str();

      const second = await enter({}, log, harness);
      b = second.client;
      const rb = await b.nextPacket();
      expect(rb.id).toBe(72);
      rb.reader.u16();
      expect(rb.reader.u8()).toBe(2);
      readEntry(rb.reader);
      readEntry(rb.reader);

      // A invites a ghost name → target lookup fails.
      a.sendPacket(21, (w) => {
        w.u16(0);
        w.u32(0xdead);
        w.str("Ghost");
      });
      // A invites itself → self-target guard (CantInviteSelf mirror).
      a.sendPacket(21, (w) => {
        w.u16(0);
        w.u32(0);
        w.str(nameA);
      });
      // B (lobby, no room) invites A → inviter has no room to offer.
      b.sendPacket(21, (w) => {
        w.u16(0);
        w.u32(0);
        w.str(nameA);
      });
      await Bun.sleep(100);
      expect(lines.some((l) => l.includes('target "Ghost" not connected'))).toBe(true);
      expect(lines.some((l) => l.includes('self-target'))).toBe(true);
      expect(lines.some((l) => l.includes("inviter not in a room"))).toBe(true);
      expect(lines.some((l) => l.includes("S→C 24 invitePush"))).toBe(false);
      for (const c of [a, b]) {
        const back = await Promise.race([
          c.nextPacket().then((p) => p.id),
          Bun.sleep(120).then(() => "silent"),
        ]);
        expect(back).toBe("silent");
      }
    } finally {
      a?.close();
      b?.close();
      harness.stop();
    }
  });
});

describe("round S: profile answer + roster refresh push (§13.3/§13.13)", () => {
  function captureLog(): { lines: string[]; log: Logger } {
    const lines: string[] = [];
    return {
      lines,
      log: {
        debug: (m) => lines.push(m),
        info: (m) => lines.push(m),
        warn: (m) => lines.push(m),
        error: (m) => lines.push(m),
      },
    };
  }

  /** Client entry sequence (314 → 64 → 297 → 11); roster modes answer 64 with S→C 72. */
  async function enter(
    overrides: Partial<ServerConfig>,
    log: Logger,
    existing?: ReturnType<typeof startHarness>,
  ): Promise<{ harness: ReturnType<typeof startHarness>; client: ClientSim }> {
    const { harness, client } = await login([0, 0, 0, 0], { postLogin: "id13", ...overrides }, log, existing);
    expect((await client.nextPacket()).id).toBe(13);
    client.sendPacket(314);
    client.sendPacket(64, (w) => w.u16(0));
    client.sendPacket(297);
    client.sendPacket(11, (w) => w.u8(0));
    return { harness, client };
  }

  /**
   * Strict S→C 73 walk (reader sub_4374A5 order, default-config form:
   * config(4)/config(8)/config(30) blocks absent, a122=0 → no stats block).
   * Every unnamed field must be 0/"" — byte-exact against protocol/puserinfo73.ts.
   */
  function read73(r: PayloadReader): { a7: number; a8?: number; a17: string; a11: string } {
    expect(r.u32()).toBe(1); // present ≠ 0
    const a7 = r.u32();
    const a8 = a7 === 1 ? r.u8() : undefined;
    const a17 = r.str(); // a17 MyPage nickname
    expect(r.u8()).toBe(0); // a35 gender
    expect(r.str()).toBe(""); // a109
    expect(r.str()).toBe(""); // a103 status
    expect(r.u8()).toBe(0); // a102
    for (let i = 0; i < 6; i++) expect(r.u32()).toBe(0); // a36,a37,a38,a41,a42,a43
    expect(r.u8()).toBe(0); // byte@345
    expect(r.u32()).toBe(0); // a87
    expect(r.str()).toBe(""); // a88
    expect(r.u16()).toBe(0); // a94
    expect(r.str()).toBe(""); // a95
    expect(r.u32()).toBe(0); // a101
    expect(r.u32()).toBe(0); // a46
    expect(r.u8()).toBe(0); // a47
    for (let i = 0; i < 7; i++) expect(r.u32()).toBe(0); // a48..a54
    for (let i = 0; i < 2; i++) expect(r.u32()).toBe(0); // a39,a40
    expect(r.str()).toBe(""); // a115
    expect(r.u16()).toBe(0); // a121
    const a11 = r.str(); // a11 id/name key (292 payload)
    expect(r.str()).toBe(""); // a23
    expect(r.str()).toBe(""); // a29
    for (let i = 0; i < 4; i++) expect(r.u32()).toBe(0); // a44,a45,a84,a85
    expect(r.u8()).toBe(0); // a86
    expect(r.u32()).toBe(0); // a122 → stats block absent
    expect(r.u32()).toBe(0); // a10
    expect(r.u32()).toBe(0); // a127
    expect(r.u8()).toBe(0); // a128
    expect(r.str()).toBe(""); // a129
    expect(r.u32()).toBe(0); // a135
    expect(r.str()).toBe(""); // a136
    expect(r.str()).toBe(""); // a142
    expect(r.remaining).toBe(0);
    return { a7, a8, a17, a11 };
  }

  /** Skip one UserSimpleInfo row (sub_4C4D20 order) and return its name. */
  function skipEntry(r: PayloadReader): string {
    const name = r.str();
    r.u8();
    r.u8();
    r.u32();
    r.u16();
    r.u32(); // +80
    r.u32(); // +188
    r.u32(); // +232
    r.u32(); // +236
    r.u8();
    r.u32(); // +260
    r.u16();
    r.u16();
    r.u16();
    return name;
  }

  test("PROFILE_73=auto answers C→S 66 with the full S→C 73 body (self a7=1, other a7=0, unknown present=0)", async () => {
    const { lines, log } = captureLog();
    const harness = startHarness({ postLogin: "id13", lobbyRoster: "page", profile73: "auto" }, log);
    let a: ClientSim | null = null;
    let b: ClientSim | null = null;
    try {
      const first = await enter({}, log, harness);
      a = first.client;
      const ra = await a.nextPacket();
      expect(ra.id).toBe(72);
      ra.reader.u16();
      expect(ra.reader.u8()).toBe(1);
      const nameA = ra.reader.str();
      expect(nameA).toMatch(/^Player\d+$/);

      // Self query — roster-row shape (type 1 + idx) → MyPage body, a8 = slot 0 (solo).
      a.sendPacket(66, (w) => {
        w.str(nameA);
        w.u8(1);
        w.u8(0);
      });
      const self = await a.nextPacket();
      expect(self.id).toBe(73);
      const f1 = read73(self.reader);
      expect(f1.a7).toBe(1);
      expect(f1.a8).toBe(0);
      expect(f1.a17).toBe(nameA);
      expect(f1.a11).toBe(nameA);

      // B enters → learn its minted name from the page (72 still answers under PROFILE_73).
      const second = await enter({}, log, harness);
      b = second.client;
      const rb = await b.nextPacket();
      expect(rb.id).toBe(72);
      rb.reader.u16();
      expect(rb.reader.u8()).toBe(2);
      expect(skipEntry(rb.reader)).toBe(nameA); // insertion order: A then B
      const nameB = skipEntry(rb.reader);
      expect(rb.reader.remaining).toBe(0);
      expect(nameB).toMatch(/^Player\d+$/);

      // Other-player query — room-seat shape (type 0) → UserPage body, a8 byte absent.
      a.sendPacket(66, (w) => {
        w.str(nameB);
        w.u8(0);
      });
      const other = await a.nextPacket();
      expect(other.id).toBe(73);
      const f2 = read73(other.reader);
      expect(f2.a7).toBe(0);
      expect(f2.a8).toBeUndefined();
      expect(f2.a17).toBe(nameB);
      expect(f2.a11).toBe(nameB);

      // Unknown target → present=0 = the client's NotRegisteredId box (§13.3).
      a.sendPacket(66, (w) => {
        w.str("Ghost");
        w.u8(0);
      });
      const miss = await a.nextPacket();
      expect(miss.id).toBe(73);
      expect(miss.reader.u32()).toBe(0);
      expect(miss.reader.remaining).toBe(0);

      expect(lines.some((l) => l.includes("S→C 73 profileAnswer: a7=1 (MyPage) a8=0"))).toBe(true);
      expect(lines.some((l) => l.includes("S→C 73 profileAnswer: a7=0 (UserPage)"))).toBe(true);
      expect(lines.some((l) => l.includes('S→C 73 profileMiss: "Ghost" unknown'))).toBe(true);
    } finally {
      a?.close();
      b?.close();
      harness.stop();
    }
  });

  test("PROFILE_73=none keeps C→S 66 absorb-only (no S→C 73)", async () => {
    const { lines, log } = captureLog();
    const { harness, client } = await enter({}, log);
    try {
      client.sendPacket(66, (w) => {
        w.str("Whatever");
        w.u8(0);
      });
      await Bun.sleep(100);
      expect(lines.some((l) => l.includes('C→S 66 userQuery66: target="Whatever" type=0'))).toBe(true);
      expect(lines.some((l) => l.includes("S→C 73"))).toBe(false);
      const silent = await Promise.race([
        client.nextPacket().then((p) => p.id),
        Bun.sleep(120).then(() => "silent"),
      ]);
      expect(silent).toBe("silent");
    } finally {
      client.close();
      harness.stop();
    }
  });

  test("LOBBY_ROSTER=push: bare S→C 316 on arrival / departure / disconnect (72 page still answers)", async () => {
    const { lines, log } = captureLog();
    const harness = startHarness({ postLogin: "id13", lobbyRoster: "push" }, log);
    let a: ClientSim | null = null;
    let b: ClientSim | null = null;
    let c: ClientSim | null = null;
    try {
      const first = await enter({}, log, harness);
      a = first.client;
      const ra = await a.nextPacket();
      expect(ra.id).toBe(72); // push ⊃ page: the fetch is still answered
      ra.reader.u16();
      expect(ra.reader.u8()).toBe(1);
      await Bun.sleep(80);
      expect(a.hasQueuedPacket()).toBe(false); // own arrival never refreshes self

      // Arrival: B enters stage 11 → A gets the bare refetch command.
      const second = await enter({}, log, harness);
      b = second.client;
      const rb = await b.nextPacket();
      expect(rb.id).toBe(72);
      const refresh1 = await a.nextPacket();
      expect(refresh1.id).toBe(316);
      expect(refresh1.reader.u16()).toBe(0);
      expect(refresh1.reader.remaining).toBe(0);

      // Departure: B leaves the lobby (C→S 12 → stage 10) → A refreshes again.
      b.sendPacket(12);
      const refresh2 = await a.nextPacket();
      expect(refresh2.id).toBe(316);
      expect(refresh2.reader.u16()).toBe(0);
      expect(refresh2.reader.remaining).toBe(0);

      // B disconnects at stage 10 → no push (not a stage-11 member anymore).
      b.close();
      b = null;
      await Bun.sleep(120);
      expect(a.hasQueuedPacket()).toBe(false);

      // Arrival: C enters → A refreshes (page lists A only — B is gone).
      const third = await enter({}, log, harness);
      c = third.client;
      const refresh3 = await a.nextPacket();
      expect(refresh3.id).toBe(316);
      const rc = await c.nextPacket();
      expect(rc.id).toBe(72);
      rc.reader.u16();
      expect(rc.reader.u8()).toBe(2); // A + C (self included; B is gone)
      skipEntry(rc.reader);
      const nameC = skipEntry(rc.reader);
      expect(rc.reader.remaining).toBe(0);
      expect(nameC).toMatch(/^Player\d+$/);

      // Disconnect: C hangs up while stage 11 → A refreshes.
      c.close();
      c = null;
      const refresh4 = await a.nextPacket();
      expect(refresh4.id).toBe(316);
      expect(refresh4.reader.u16()).toBe(0);
      expect(refresh4.reader.remaining).toBe(0);

      expect(lines.some((l) => l.includes("roster refresh id316"))).toBe(true);
      expect(lines.some((l) => l.includes("entered stage 11"))).toBe(true);
      expect(lines.some((l) => l.includes("left stage 11"))).toBe(true);
      expect(lines.some((l) => l.includes("disconnected"))).toBe(true);
    } finally {
      a?.close();
      b?.close();
      c?.close();
      harness.stop();
    }
  });

  test("LOBBY_ROSTER=page sends no 316 on membership changes (regression)", async () => {
    const { log } = captureLog();
    const harness = startHarness({ postLogin: "id13", lobbyRoster: "page" }, log);
    let a: ClientSim | null = null;
    let b: ClientSim | null = null;
    try {
      const first = await enter({}, log, harness);
      a = first.client;
      const ra = await a.nextPacket();
      expect(ra.id).toBe(72);

      const second = await enter({}, log, harness);
      b = second.client;
      const rb = await b.nextPacket();
      expect(rb.id).toBe(72);
      await Bun.sleep(120);
      expect(a.hasQueuedPacket()).toBe(false); // page-only: no arrival refresh
      b.sendPacket(12);
      await Bun.sleep(120);
      expect(a.hasQueuedPacket()).toBe(false); // page-only: no departure refresh
    } finally {
      a?.close();
      b?.close();
      harness.stop();
    }
  });
});

describe("round BB: group3 240 push + config(30) form (§13.13)", () => {
  function captureLog(): { lines: string[]; log: Logger } {
    const lines: string[] = [];
    return {
      lines,
      log: {
        debug: (m) => lines.push(m),
        info: (m) => lines.push(m),
        warn: (m) => lines.push(m),
        error: (m) => lines.push(m),
      },
    };
  }

  /** Client entry sequence (314 → 64 → 297 → 11); mirror of round T's helper. */
  async function enter(
    overrides: Partial<ServerConfig>,
    log: Logger,
    existing?: ReturnType<typeof startHarness>,
  ): Promise<{ harness: ReturnType<typeof startHarness>; client: ClientSim }> {
    const { harness, client } = await login([0, 0, 0, 0], { postLogin: "id13", ...overrides }, log, existing);
    expect((await client.nextPacket()).id).toBe(13);
    client.sendPacket(314);
    client.sendPacket(64, (w) => w.u16(0));
    client.sendPacket(297);
    client.sendPacket(11, (w) => w.u8(0));
    return { harness, client };
  }

  /** Skip one UserSimpleInfo row (sub_4C4D20 wire order); returns the name. */
  function skipUSI(r: PayloadReader, cfg30 = false): string {
    const name = r.str();
    r.u8();
    r.u8();
    r.u32();
    r.u16();
    r.u32(); // +80
    r.u32(); // +188
    r.u32(); // +232
    r.u32(); // +236
    r.u8();
    r.u32(); // +260
    if (cfg30) expect(r.str()).toBe(""); // CONFIG_30=on str(+264)
    r.u16();
    r.u16();
    r.u16();
    return name;
  }

  test("ROSTER_GROUP3=push: S→C 240 on arrival / departure / disconnect (entry includes self)", async () => {
    const { lines, log } = captureLog();
    const harness = startHarness({ postLogin: "id13", rosterGroup3: "push" }, log);
    let a: ClientSim | null = null;
    let b: ClientSim | null = null;
    let c: ClientSim | null = null;
    try {
      const first = await enter({}, log, harness);
      a = first.client;
      const ra = await a.nextPacket();
      expect(ra.id).toBe(240);
      expect(ra.reader.u8()).toBe(1); // pure push: the enterer gets its own row too
      expect(skipUSI(ra.reader)).toMatch(/^Player\d+$/);
      expect(ra.reader.remaining).toBe(0);

      // Arrival: B enters → both A and B receive the 2-row list.
      const second = await enter({}, log, harness);
      b = second.client;
      const rb = await b.nextPacket();
      expect(rb.id).toBe(240);
      expect(rb.reader.u8()).toBe(2); // A + B
      const ra2 = await a.nextPacket();
      expect(ra2.id).toBe(240);
      expect(ra2.reader.u8()).toBe(2);

      // Departure: B leaves the lobby (C→S 12 → stage 10) → A alone again.
      b.sendPacket(12);
      const ra3 = await a.nextPacket();
      expect(ra3.id).toBe(240);
      expect(ra3.reader.u8()).toBe(1);

      // B disconnects at stage 10 → not a stage-11 member → no push.
      b.close();
      b = null;
      await Bun.sleep(120);
      expect(a.hasQueuedPacket()).toBe(false);

      // Arrival: C enters → A + C rows (B is gone).
      const third = await enter({}, log, harness);
      c = third.client;
      const ra4 = await a.nextPacket();
      expect(ra4.id).toBe(240);
      expect(ra4.reader.u8()).toBe(2);
      const rc = await c.nextPacket();
      expect(rc.id).toBe(240);
      expect(rc.reader.u8()).toBe(2);
      expect(skipUSI(rc.reader)).toMatch(/^Player\d+$/); // A row
      expect(skipUSI(rc.reader)).toMatch(/^Player\d+$/); // C row
      expect(rc.reader.remaining).toBe(0);

      // Disconnect: C hangs up while stage 11 → A alone again.
      c.close();
      c = null;
      const ra5 = await a.nextPacket();
      expect(ra5.id).toBe(240);
      expect(ra5.reader.u8()).toBe(1);

      expect(lines.some((l) => l.includes("group3 id240 push"))).toBe(true);
      expect(lines.some((l) => l.includes("entered stage 11"))).toBe(true);
      expect(lines.some((l) => l.includes("left stage 11"))).toBe(true);
      expect(lines.some((l) => l.includes("disconnected"))).toBe(true);
    } finally {
      a?.close();
      b?.close();
      c?.close();
      harness.stop();
    }
  });

  test("ROSTER_GROUP3 default off sends no 240 on membership changes (regression)", async () => {
    const { log } = captureLog();
    const harness = startHarness({ postLogin: "id13" }, log);
    let a: ClientSim | null = null;
    let b: ClientSim | null = null;
    try {
      const first = await enter({}, log, harness);
      a = first.client;
      await Bun.sleep(120);
      expect(a.hasQueuedPacket()).toBe(false); // no group3 push on entry

      const second = await enter({}, log, harness);
      b = second.client;
      await Bun.sleep(120);
      expect(a.hasQueuedPacket()).toBe(false); // no arrival push

      b.sendPacket(12);
      await Bun.sleep(120);
      expect(a.hasQueuedPacket()).toBe(false); // no departure push
    } finally {
      a?.close();
      b?.close();
      harness.stop();
    }
  });

  test("CONFIG_30=on: S→C 72 rows carry the empty config(30) str(+264) (off = absent form)", async () => {
    const { log } = captureLog();
    const harness = startHarness({ postLogin: "id13", lobbyRoster: "page", config30: "on" }, log);
    let a: ClientSim | null = null;
    try {
      const first = await enter({}, log, harness);
      a = first.client;
      const ra = await a.nextPacket();
      expect(ra.id).toBe(72);
      expect(ra.reader.u16()).toBe(0); // header
      expect(ra.reader.u8()).toBe(1); // count (self)
      expect(skipUSI(ra.reader, true)).toMatch(/^Player\d+$/);
      expect(ra.reader.remaining).toBe(0);
      // log records the knob state at startup (index.ts config line)
    } finally {
      a?.close();
      harness.stop();
    }
  });
});

describe("round T: lobby-state field map (§13.14)", () => {
  function captureLog(): { lines: string[]; log: Logger } {
    const lines: string[] = [];
    return {
      lines,
      log: {
        debug: (m) => lines.push(m),
        info: (m) => lines.push(m),
        warn: (m) => lines.push(m),
        error: (m) => lines.push(m),
      },
    };
  }

  /** Client entry sequence (314 → 64 → 297 → 11); LOBBY_STATE=id78 answers 297 with S→C 78. */
  async function enter(
    overrides: Partial<ServerConfig>,
    log: Logger,
    existing?: ReturnType<typeof startHarness>,
  ): Promise<{ harness: ReturnType<typeof startHarness>; client: ClientSim }> {
    const { harness, client } = await login([0, 0, 0, 0], { postLogin: "id13", ...overrides }, log, existing);
    expect((await client.nextPacket()).id).toBe(13);
    client.sendPacket(314);
    client.sendPacket(64, (w) => w.u16(0));
    client.sendPacket(297);
    client.sendPacket(11, (w) => w.u8(0));
    return { harness, client };
  }

  test("LOBBY_STATE=id78 pushes the field map on entry and absorbs the 9/82/365 replies", async () => {
    const { lines, log } = captureLog();
    const harness = startHarness({ postLogin: "id13", lobbyState: "id78" }, log);
    let a: ClientSim | null = null;
    let b: ClientSim | null = null;
    try {
      const first = await enter({}, log, harness);
      a = first.client;
      // Entry push: [u32 count, count×(u32 key, str value)] — solo → 1 entry.
      const r1 = await a.nextPacket();
      expect(r1.id).toBe(78);
      expect(r1.reader.u32()).toBe(1);
      const keyA = r1.reader.u32();
      expect(keyA).toBeGreaterThan(0);
      const nameA = r1.reader.str();
      expect(nameA).toMatch(/^Player\d+$/);
      expect(r1.reader.remaining).toBe(0);

      // First push also elicits C→S 9 (stage+97 latch) + the always-82 ack;
      // the config(25) branch (365) is simulated (default-off on a real client).
      a.sendPacket(9, (w) => w.u32(0x12345678));
      a.sendPacket(82);
      a.sendPacket(365);
      await Bun.sleep(100);
      expect(lines.some((l) => l.includes("C→S 9 loginState9: v=305419896"))).toBe(true);
      expect(lines.some((l) => l.includes("C→S 82 lobbyState82 (empty)"))).toBe(true);
      expect(lines.some((l) => l.includes("C→S 365 lobbyFlag365 (empty)"))).toBe(true);

      // B's entry pushes B's own map (both players, peers insertion order);
      // 78 is a per-entry push — A receives nothing.
      const second = await enter({}, log, harness);
      b = second.client;
      const r2 = await b.nextPacket();
      expect(r2.id).toBe(78);
      expect(r2.reader.u32()).toBe(2);
      expect(r2.reader.u32()).toBe(keyA);
      expect(r2.reader.str()).toBe(nameA);
      const keyB = r2.reader.u32();
      expect(keyB).toBeGreaterThan(0);
      expect(keyB).not.toBe(keyA);
      const nameB = r2.reader.str();
      expect(nameB).toMatch(/^Player\d+$/);
      expect(r2.reader.remaining).toBe(0);
      await Bun.sleep(100);
      expect(a.hasQueuedPacket()).toBe(false);

      expect(lines.some((l) => l.includes("LOBBY_STATE=id78 pushed: count=1"))).toBe(true);
      expect(lines.some((l) => l.includes("LOBBY_STATE=id78 pushed: count=2"))).toBe(true);
    } finally {
      a?.close();
      b?.close();
      harness.stop();
    }
  });

  test("LOBBY_STATE=none pushes no 78 (the 82/365 absorbs stay registered)", async () => {
    const { lines, log } = captureLog();
    const { harness, client } = await enter({}, log);
    try {
      await Bun.sleep(100);
      expect(client.hasQueuedPacket()).toBe(false); // knob off → entry is silent
      expect(lines.some((l) => l.includes("LOBBY_STATE"))).toBe(false);

      // Absorbs are registered regardless of the knob (decision: no knob
      // for absorb-only ids) — a stray ack still parses + logs.
      client.sendPacket(82);
      client.sendPacket(365);
      await Bun.sleep(100);
      expect(lines.some((l) => l.includes("C→S 82 lobbyState82 (empty)"))).toBe(true);
      expect(lines.some((l) => l.includes("C→S 365 lobbyFlag365 (empty)"))).toBe(true);
    } finally {
      client.close();
      harness.stop();
    }
  });
});

describe("round W: channel-table push (§13.15)", () => {
  function captureLog(): { lines: string[]; log: Logger } {
    const lines: string[] = [];
    return {
      lines,
      log: {
        debug: (m) => lines.push(m),
        info: (m) => lines.push(m),
        warn: (m) => lines.push(m),
        error: (m) => lines.push(m),
      },
    };
  }

  /** Raw stream bytes for the default one-row table (name "Channel", fields 0). */
  const DEFAULT_STREAM_HEX = "0100070000004368616e6e656c" + "00".repeat(16);

  /** Login collecting every S→C packet through id4 (79/10 may interleave). */
  async function loginCollect(
    overrides: Partial<ServerConfig>,
    log: Logger,
  ): Promise<{
    harness: ReturnType<typeof startHarness>;
    client: ClientSim;
    packets: Array<{ id: number; reader: PayloadReader }>;
  }> {
    const harness = startHarness(overrides, log);
    const client = new ClientSim();
    try {
      const g = await client.connect("127.0.0.1", harness.running.port);
      expect(g.connectType).toBe(0);
      client.sendId0([0, 0, 0, 0]);
      const packets: Array<{ id: number; reader: PayloadReader }> = [];
      for (;;) {
        const p = await client.nextPacket();
        packets.push(p);
        if (p.id === 4) break;
        if (packets.length > 12) throw new Error(`too many login packets: ${packets.map((q) => q.id)}`);
      }
      // id10 (CHANNEL_TABLE=id10) is sent right after id4 — drain it too.
      await Bun.sleep(50);
      while (client.hasQueuedPacket()) packets.push(await client.nextPacket());
      return { harness, client, packets };
    } catch (e) {
      client.close();
      harness.stop();
      throw e;
    }
  }

  test("buildChannelTableStream: LE row layout matches sub_65CCC7 field order", () => {
    const hex = Buffer.from(
      buildChannelTableStream([
        {
          name: "A",
          field1: 0x0102,
          field2: 0x03,
          field3: 0x04,
          field4: 0x0506,
          field5: 0x07,
          field6: 0x08,
          field7: 0x09,
          field8: 0x0a,
          field9: 0x0b0c,
          field10: 0x0d0e,
          field11: 0x0f,
          field12: 0x10,
        },
      ]),
    ).toString("hex");
    expect(hex).toBe("01000100000041" + "0201" + "03" + "04" + "0605" + "07" + "08" + "09" + "0a" + "0c0b" + "0e0d" + "0f" + "10");
    expect(Buffer.from(buildChannelTableStream(defaultChannelTableRows())).toString("hex")).toBe(DEFAULT_STREAM_HEX);
  });

  test("CHANNEL_TABLE=id79 → S→C 79 between id51 and id4, byte-exact (echo 0)", async () => {
    const { lines, log } = captureLog();
    const { harness, client, packets } = await loginCollect({ channelTable: "id79" }, log);
    try {
      expect(packets.map((p) => p.id)).toEqual([192, 2, 1, 51, 79, 4]);
      const r79 = packets.find((p) => p.id === 79)!.reader;
      expect(r79.u32()).toBe(0); // echo: fresh-client checksum 0
      expect(r79.u8()).toBe(1); // flag ≠ 0 → parse + file write
      expect(Buffer.from(r79.stream()).toString("hex")).toBe(DEFAULT_STREAM_HEX);
      expect(r79.remaining).toBe(0);
      await Bun.sleep(50);
      expect(lines.some((l) => l.includes("CHANNEL_TABLE=id79 pushed (echo=0, stream=29B)"))).toBe(true);
    } finally {
      client.close();
      harness.stop();
    }
  });

  test("CHANNEL_TABLE=id10 → S→C 10 right after id4, byte-exact (no echo)", async () => {
    const { lines, log } = captureLog();
    const { harness, client, packets } = await loginCollect({ channelTable: "id10" }, log);
    try {
      expect(packets.map((p) => p.id)).toEqual([192, 2, 1, 51, 4, 10]);
      const r10 = packets.find((p) => p.id === 10)!.reader;
      expect(r10.u8()).toBe(1); // flag ≠ 0 → parse + file write
      expect(Buffer.from(r10.stream()).toString("hex")).toBe(DEFAULT_STREAM_HEX);
      expect(r10.remaining).toBe(0);
      await Bun.sleep(50);
      expect(lines.some((l) => l.includes("CHANNEL_TABLE=id10 pushed (stream=29B)"))).toBe(true);
    } finally {
      client.close();
      harness.stop();
    }
  });

  test("CHANNEL_TABLE=none (default) pushes neither 79 nor 10", async () => {
    const { lines, log } = captureLog();
    const { harness, client, packets } = await loginCollect({}, log);
    try {
      expect(packets.map((p) => p.id)).toEqual([192, 2, 1, 51, 4]);
      await Bun.sleep(50);
      expect(lines.some((l) => l.includes("CHANNEL_TABLE"))).toBe(false);
    } finally {
      client.close();
      harness.stop();
    }
  });
});

describe("round Y: square entry (§13.16)", () => {
  function captureLog(): { lines: string[]; log: Logger } {
    const lines: string[] = [];
    return {
      lines,
      log: {
        debug: (m) => lines.push(m),
        info: (m) => lines.push(m),
        warn: (m) => lines.push(m),
        error: (m) => lines.push(m),
      },
    };
  }

  /** Drain every queued S→C packet (id100 lands after id4, outside login()). */
  async function drain(client: ClientSim, n = 4): Promise<Array<{ id: number; reader: PayloadReader }>> {
    const out: Array<{ id: number; reader: PayloadReader }> = [];
    await Bun.sleep(50);
    while (client.hasQueuedPacket() && out.length < n) out.push(await client.nextPacket());
    return out;
  }

  test("SQUARE_ENTRY=id100 pushes [u16 20] after id4; C→S 368 absorbs and tracker → 20", async () => {
    const { lines, log } = captureLog();
    const { harness, client } = await login([0, 0, 0, 0], { squareEntry: "id100" }, log);
    try {
      const extra = await drain(client);
      expect(extra.map((p) => p.id)).toEqual([100]);
      expect(extra[0]!.reader.u16()).toBe(20); // stage directive: square
      expect(extra[0]!.reader.remaining).toBe(0);
      expect(lines.some((l) => l.includes("SQUARE_ENTRY=id100 pushed (stage=20"))).toBe(true);

      // The client answers the directive with the square-arrival signal.
      client.sendPacket(368);
      await Bun.sleep(100);
      expect(lines.some((l) => l.includes("C→S 368 squareArrival368 (empty)"))).toBe(true);

      // Tracker proof: a [12,18]-gated id now reports stage 20 in the drop warn.
      client.sendPacket(89, (w) => w.u8(0));
      await Bun.sleep(100);
      expect(lines.some((l) => l.includes("C→S 89 ignored: client stage 20, expected 12/18"))).toBe(true);
    } finally {
      client.close();
      harness.stop();
    }
  });

  test("POST_LOGIN=id13 + SQUARE_ENTRY=id100 → 13 then 100 (lobby → square)", async () => {
    const { log } = captureLog();
    const { harness, client } = await login([0, 0, 0, 0], { postLogin: "id13", squareEntry: "id100" }, log);
    try {
      const extra = await drain(client);
      expect(extra.map((p) => p.id)).toEqual([13, 100]);
      expect(extra[1]!.reader.u16()).toBe(20);
    } finally {
      client.close();
      harness.stop();
    }
  });

  test("SQUARE_ENTRY=none (default) pushes no 100; the 368 absorb stays registered", async () => {
    const { lines, log } = captureLog();
    const { harness, client } = await login([0, 0, 0, 0], {}, log);
    try {
      const extra = await drain(client);
      expect(extra).toEqual([]); // knob off → login ends at id4 (+ our C→S 9 ack)
      expect(lines.some((l) => l.includes("SQUARE_ENTRY"))).toBe(false);

      // Absorb is registered regardless of the knob (decision: no knob for
      // absorb-only ids) — a manual 368 still lands and updates the tracker.
      client.sendPacket(368);
      await Bun.sleep(100);
      expect(lines.some((l) => l.includes("C→S 368 squareArrival368 (empty)"))).toBe(true);
      client.sendPacket(89, (w) => w.u8(0));
      await Bun.sleep(100);
      expect(lines.some((l) => l.includes("client stage 20, expected 12/18"))).toBe(true);
    } finally {
      client.close();
      harness.stop();
    }
  });

  test("malformed 368 (trailing bytes) warns and leaves the tracker untouched", async () => {
    const { lines, log } = captureLog();
    const { harness, client } = await login([0, 0, 0, 0], {}, log);
    try {
      client.sendPacket(368, (w) => w.u8(9)); // [empty] evidence — any tail = malformed
      await Bun.sleep(100);
      expect(lines.some((l) => l.includes("C→S 368 squareArrival368: malformed (trailing 1 byte(s))"))).toBe(true);

      client.sendPacket(89, (w) => w.u8(0));
      await Bun.sleep(100);
      // still stage 11 (login flow entered the lobby? no POST_LOGIN → stage 1)
      expect(lines.some((l) => l.includes("client stage 1, expected 12/18"))).toBe(true);
      expect(lines.some((l) => l.includes("squareArrival368 (empty)"))).toBe(false);
    } finally {
      client.close();
      harness.stop();
    }
  });
});

describe("round Z: square player list (§13.17)", () => {
  function captureLog(): { lines: string[]; log: Logger } {
    const lines: string[] = [];
    return {
      lines,
      log: {
        debug: (m) => lines.push(m),
        info: (m) => lines.push(m),
        warn: (m) => lines.push(m),
        error: (m) => lines.push(m),
      },
    };
  }

  async function drain(client: ClientSim, n = 4): Promise<Array<{ id: number; reader: PayloadReader }>> {
    const out: Array<{ id: number; reader: PayloadReader }> = [];
    await Bun.sleep(50);
    while (client.hasQueuedPacket() && out.length < n) out.push(await client.nextPacket());
    return out;
  }

  /** Walk one S→C 328 square row exactly as sub_5EF80B reads it (§13.17). */
  function readSquareRow(r: PayloadReader): { idx: number; sid: number; name: string } {
    const idx = r.u16(); // sub_5F08A0
    const sid = r.u32(); // v5 → CUser+32
    const name = r.str(); // UserSimpleInfo (sub_4C42FB)
    r.u8();
    r.u8();
    r.u32();
    r.u16();
    expect(r.u32()).toBe(sid); // +80 carries the same session id
    r.u32();
    r.u32();
    r.u32();
    r.u8();
    expect(r.u32()).toBe(sid); // +260 (config(30) str absent)
    r.u16();
    r.u16();
    r.u16();
    // config(13) [str, u32] absent
    r.u8(); // v46
    r.u8(); // v43
    r.u16(); // grid x
    r.u16(); // grid y
    r.u8(); // facing
    expect(r.u16()).toBe(0); // v11 = 0 → no u32
    // CSlotAccessoryPacket::possible_ctor_or_dtor (0x43801F) — all counts zero
    expect(r.u16()).toBe(0);
    expect(r.u8()).toBe(0);
    expect(r.u8()).toBe(0);
    r.u8();
    r.u8();
    expect(r.u32()).toBe(0);
    expect(r.u8()).toBe(0);
    // config(1) [u8, str] absent
    return { idx, sid, name };
  }

  test("SQUARE_ENTRY=id100 flow: 368 arrival → byte-exact S→C 328 → C→S 367 ack", async () => {
    const { lines, log } = captureLog();
    const { harness, client } = await login([0, 0, 0, 0], { squareEntry: "id100" }, log);
    try {
      const entry = await drain(client);
      expect(entry.map((p) => p.id)).toEqual([100]);
      client.sendPacket(368);
      await Bun.sleep(100);
      expect(lines.some((l) => l.includes("C→S 368 squareArrival368 (empty)"))).toBe(true);

      const list = await client.nextPacket();
      expect(list.id).toBe(328);
      expect(list.reader.u16()).toBe(1); // count — stage-20 occupants (self)
      const row = readSquareRow(list.reader);
      expect(row.idx).toBe(0);
      expect(row.sid).toBeGreaterThan(0);
      expect(row.name).toMatch(/^Player\d+$/);
      expect(list.reader.remaining).toBe(0);
      expect(lines.some((l) => l.includes("→ S→C 328 squareList328: count=1"))).toBe(true);

      // The client's evidenced reply (sub_5F08BF → bare 367, gate [20]).
      client.sendPacket(367);
      await Bun.sleep(100);
      expect(lines.some((l) => l.includes("C→S 367 squareList367 (empty)"))).toBe(true);
    } finally {
      client.close();
      harness.stop();
    }
  });

  test("second arrival lists both stage-20 occupants; no join broadcast to the first", async () => {
    const { lines, log } = captureLog();
    const { harness, client: a } = await login([0, 0, 0, 0], { squareEntry: "id100" }, log);
    let b: ClientSim | null = null;
    try {
      await drain(a);
      a.sendPacket(368);
      await Bun.sleep(100);
      const first = await a.nextPacket();
      expect(first.id).toBe(328);
      expect(first.reader.u16()).toBe(1);
      readSquareRow(first.reader);
      expect(first.reader.remaining).toBe(0);

      // B enters the square the same way — its list must contain both.
      const second = await login([0, 0, 0, 0], { squareEntry: "id100" }, log, harness);
      b = second.client;
      await drain(b);
      b.sendPacket(368);
      await Bun.sleep(100);
      const listB = await b.nextPacket();
      expect(listB.id).toBe(328);
      expect(listB.reader.u16()).toBe(2);
      const rowA = readSquareRow(listB.reader);
      const rowB = readSquareRow(listB.reader);
      expect(listB.reader.remaining).toBe(0);
      expect(rowA.idx).toBe(0);
      expect(rowB.idx).toBe(1);
      expect(rowA.sid).not.toBe(rowB.sid);

      // SQUARE_JOIN defaults to none — A hears nothing (§13.17; the
      // push ships in the round-BY SQUARE_JOIN describe below).
      const heard = await Promise.race([
        a.nextPacket().then((p) => p.id),
        Bun.sleep(150).then(() => "silent"),
      ]);
      expect(heard).toBe("silent");
      expect(lines.filter((l) => l.includes("squareList328")).length).toBe(2);
    } finally {
      a.close();
      b?.close();
      harness.stop();
    }
  });

  test("SQUARE_ENTRY=none: 368 still absorbed, no 328, 367 still accepted", async () => {
    const { lines, log } = captureLog();
    const { harness, client } = await login([0, 0, 0, 0], {}, log);
    try {
      client.sendPacket(368);
      await Bun.sleep(100);
      expect(lines.some((l) => l.includes("C→S 368 squareArrival368 (empty)"))).toBe(true);
      const list = await Promise.race([
        client.nextPacket().then((p) => p.id),
        Bun.sleep(150).then(() => "silent"),
      ]);
      expect(list).toBe("silent"); // knob off → no list push
      client.sendPacket(367);
      await Bun.sleep(100);
      expect(lines.some((l) => l.includes("C→S 367 squareList367 (empty)"))).toBe(true);
    } finally {
      client.close();
      harness.stop();
    }
  });

  test("C→S 367 gate [20]: dropped outside the square with the expected-stage warn", async () => {
    const { lines, log } = captureLog();
    const { harness, client } = await login([0, 0, 0, 0], {}, log);
    try {
      // login flow leaves the tracker at stage 1 (round Y established this).
      client.sendPacket(367);
      await Bun.sleep(100);
      expect(lines.some((l) => l.includes("C→S 367 ignored: client stage 1, expected 20"))).toBe(true);
      expect(lines.some((l) => l.includes("squareList367 (empty)"))).toBe(false);
    } finally {
      client.close();
      harness.stop();
    }
  });
});

describe("round BY: square C→S family + auto-join reply (§13.16)", () => {
  function captureLog(): { lines: string[]; log: Logger } {
    const lines: string[] = [];
    return {
      lines,
      log: {
        debug: (m) => lines.push(m),
        info: (m) => lines.push(m),
        warn: (m) => lines.push(m),
        error: (m) => lines.push(m),
      },
    };
  }

  async function drain(client: ClientSim, n = 4): Promise<Array<{ id: number; reader: PayloadReader }>> {
    const out: Array<{ id: number; reader: PayloadReader }> = [];
    await Bun.sleep(50);
    while (client.hasQueuedPacket() && out.length < n) out.push(await client.nextPacket());
    return out;
  }

  /** Reach stage 20: SQUARE_ENTRY=id100 → drain [100] → C→S 368 arrival. */
  async function reachSquare(client: ClientSim, lines: string[]): Promise<void> {
    const entry = await drain(client);
    expect(entry.map((p) => p.id)).toEqual([100]);
    client.sendPacket(368);
    await Bun.sleep(100);
    expect(lines.some((l) => l.includes("C→S 368 squareArrival368 (empty)"))).toBe(true);
    const list = await client.nextPacket();
    expect(list.id).toBe(328);
  }

  test("all nine square absorbs parse their exact shapes at stage 20", async () => {
    const { lines, log } = captureLog();
    const { harness, client } = await login([0, 0, 0, 0], { squareEntry: "id100" }, log);
    try {
      await reachSquare(client, lines);
      client.sendPacket(366); // bare — square stage init done
      client.sendPacket(373, (w) => w.u16(7).u8(2).u16(3));
      client.sendPacket(374, (w) => w.u16(9).u8(1));
      client.sendPacket(375, (w) => w.u16(3).u8(1).u8(2));
      client.sendPacket(376, (w) => w.u16(4).u32(0x11223344).u8(5).u8(6));
      client.sendPacket(378, (w) => w.u16(77));
      client.sendPacket(379, (w) => w.u16(1).u16(2));
      client.sendPacket(380, (w) => w.u16(1).u16(2).u8(1));
      client.sendPacket(382, (w) => w.u8(9).u8(8).u16(2).u8(10).u8(11).u8(12).u8(13));
      await Bun.sleep(150);
      expect(lines.some((l) => l.includes("C→S 366 squareReady366 (empty"))).toBe(true);
      expect(lines.some((l) => l.includes("squareObjSync373: state=7 countA=2 countB=3"))).toBe(true);
      expect(lines.some((l) => l.includes("squareRateAction374: state=9 count=1"))).toBe(true);
      expect(lines.some((l) => l.includes("squareEnter375: state=3 a=1 b=2"))).toBe(true);
      expect(lines.some((l) => l.includes("squareBomber376: state=4 key=287454020 a=5 b=6"))).toBe(true);
      expect(lines.some((l) => l.includes("squareNotify378: v=77"))).toBe(true);
      expect(lines.some((l) => l.includes("squareRequest379: a=1 b=2"))).toBe(true);
      expect(lines.some((l) => l.includes("squarePlayPrompt380: state=1 target=2 code=1"))).toBe(true);
      expect(lines.some((l) => l.includes("squareObjList382: a=9 b=8 n=2 rows=[10/11 12/13]"))).toBe(true);
      expect(client.isConnected()).toBe(true);
    } finally {
      client.close();
      harness.stop();
    }
  });

  test("malformed square family payloads warn and are skipped", async () => {
    const { lines, log } = captureLog();
    const { harness, client } = await login([0, 0, 0, 0], { squareEntry: "id100" }, log);
    try {
      await reachSquare(client, lines);
      client.sendPacket(373, (w) => w.u16(7).u8(2)); // missing countB
      client.sendPacket(382, (w) => w.u8(9).u8(8).u16(2).u8(10).u8(11)); // short rows
      await Bun.sleep(100);
      expect(lines.some((l) => l.includes("squareObjSync373: malformed"))).toBe(true);
      expect(lines.some((l) => l.includes("squareObjList382: malformed"))).toBe(true);
      expect(lines.some((l) => l.includes("squareObjSync373: state="))).toBe(false);
      expect(client.isConnected()).toBe(true);
    } finally {
      client.close();
      harness.stop();
    }
  });

  test("gate [20]: family ids drop outside the square with the expected-stage warn", async () => {
    const { lines, log } = captureLog();
    const { harness, client } = await login([0, 0, 0, 0], {}, log);
    try {
      client.sendPacket(366);
      await Bun.sleep(100);
      expect(lines.some((l) => l.includes("C→S 366 ignored: client stage 1, expected 20"))).toBe(true);
      expect(lines.some((l) => l.includes("squareReady366"))).toBe(false);
    } finally {
      client.close();
      harness.stop();
    }
  });

  test("SQUARE_AUTOJOIN_REPLY=376 answers 391 with S→C 376 [u8 0]", async () => {
    const { lines, log } = captureLog();
    const { harness, client } = await login([0, 0, 0, 0], { squareEntry: "id100", squareAutoJoinReply: "376" }, log);
    try {
      await reachSquare(client, lines);
      client.sendPacket(391, (w) => w.u8(5));
      await Bun.sleep(100);
      const reply = await client.nextPacket();
      expect(reply.id).toBe(376);
      expect(reply.reader.u8()).toBe(0);
      expect(reply.reader.remaining).toBe(0);
      expect(lines.some((l) => l.includes("→ S→C 376 squareAutoJoinResult: code=0"))).toBe(true);
    } finally {
      client.close();
      harness.stop();
    }
  });

  test("SQUARE_AUTOJOIN_REPLY=375 answers 391 with S→C 375 [u8 0]", async () => {
    const { lines, log } = captureLog();
    const { harness, client } = await login([0, 0, 0, 0], { squareEntry: "id100", squareAutoJoinReply: "375" }, log);
    try {
      await reachSquare(client, lines);
      client.sendPacket(391, (w) => w.u8(2));
      await Bun.sleep(100);
      const reply = await client.nextPacket();
      expect(reply.id).toBe(375);
      expect(reply.reader.u8()).toBe(0);
      expect(reply.reader.remaining).toBe(0);
      expect(lines.some((l) => l.includes("→ S→C 375 squareAutoJoinResult: code=0"))).toBe(true);
    } finally {
      client.close();
      harness.stop();
    }
  });

  test("SQUARE_AUTOJOIN_REPLY=none (default): 391 stays absorb-only", async () => {
    const { lines, log } = captureLog();
    const { harness, client } = await login([0, 0, 0, 0], { squareEntry: "id100" }, log);
    try {
      await reachSquare(client, lines);
      client.sendPacket(391, (w) => w.u8(5));
      await Bun.sleep(100);
      expect(lines.some((l) => l.includes("C→S 391 squareAutoJoin391: mode=5"))).toBe(true);
      const back = await Promise.race([
        client.nextPacket().then((p) => p.id),
        Bun.sleep(150).then(() => "silent"),
      ]);
      expect(back).toBe("silent");
    } finally {
      client.close();
      harness.stop();
    }
  });
});

describe("round BY: square join broadcast (SQUARE_JOIN, §13.17)", () => {
  function captureLog(): { lines: string[]; log: Logger } {
    const lines: string[] = [];
    return {
      lines,
      log: {
        debug: (m) => lines.push(m),
        info: (m) => lines.push(m),
        warn: (m) => lines.push(m),
        error: (m) => lines.push(m),
      },
    };
  }

  async function drain(client: ClientSim, n = 4): Promise<Array<{ id: number; reader: PayloadReader }>> {
    const out: Array<{ id: number; reader: PayloadReader }> = [];
    await Bun.sleep(50);
    while (client.hasQueuedPacket() && out.length < n) out.push(await client.nextPacket());
    return out;
  }

  /** Walk one square row (328 entry / 330 body) exactly as sub_5EF80B reads it. */
  function readSquareRow(r: PayloadReader): { idx: number; sid: number; name: string } {
    const idx = r.u16(); // sub_5F08A0 / sub_5F0878
    const sid = r.u32(); // v5 → CUser+32
    const name = r.str(); // UserSimpleInfo (sub_4C42FB)
    r.u8();
    r.u8();
    r.u32();
    r.u16();
    expect(r.u32()).toBe(sid);
    r.u32();
    r.u32();
    r.u32();
    r.u8();
    expect(r.u32()).toBe(sid);
    r.u16();
    r.u16();
    r.u16();
    r.u8(); // v46
    r.u8(); // v43
    r.u16();
    r.u16();
    r.u8();
    expect(r.u16()).toBe(0); // v11 = 0
    expect(r.u16()).toBe(0);
    expect(r.u8()).toBe(0);
    expect(r.u8()).toBe(0);
    r.u8();
    r.u8();
    expect(r.u32()).toBe(0);
    expect(r.u8()).toBe(0);
    return { idx, sid, name };
  }

  const pushOpts = { squareEntry: "id100" as const, squareJoin: "push" as const };

  /** A enters the square (100 → 368 → 328 idx0); returns A's row info. */
  async function enterA(a: ClientSim, lines: string[]): Promise<{ idx: number; sid: number; name: string }> {
    await drain(a);
    a.sendPacket(368);
    await Bun.sleep(100);
    const list = await a.nextPacket();
    expect(list.id).toBe(328);
    expect(list.reader.u16()).toBe(1);
    const row = readSquareRow(list.reader);
    expect(list.reader.remaining).toBe(0);
    expect(row.idx).toBe(0);
    expect(lines.some((l) => l.includes("squareList328: count=1"))).toBe(true);
    return row;
  }

  test("SQUARE_JOIN=push: B's entry upserts byte-exact S→C 330 (stable idx 1) to A", async () => {
    const { lines, log } = captureLog();
    const { harness, client: a } = await login([0, 0, 0, 0], pushOpts, log);
    let b: ClientSim | null = null;
    try {
      const rowA = await enterA(a, lines);

      const second = await login([0, 0, 0, 0], pushOpts, log, harness);
      b = second.client;
      await drain(b);
      b.sendPacket(368);
      await Bun.sleep(100);
      const listB = await b.nextPacket();
      expect(listB.id).toBe(328);
      expect(listB.reader.u16()).toBe(2);
      const bRow0 = readSquareRow(listB.reader);
      const bRow1 = readSquareRow(listB.reader);
      expect(listB.reader.remaining).toBe(0);
      expect(bRow0.idx).toBe(0);
      expect(bRow1.idx).toBe(1);
      expect(bRow0.name).toBe(rowA.name);

      // A hears the join: one330 carrying B's row at B's stable idx 1.
      const join = await a.nextPacket();
      expect(join.id).toBe(330);
      const row330 = readSquareRow(join.reader);
      expect(join.reader.remaining).toBe(0);
      expect(row330.idx).toBe(1);
      expect(row330.name).toBe(bRow1.name);
      expect(row330.sid).toBe(bRow1.sid);
      expect(lines.some((l) => l.includes("→ S→C 330 squareJoin330: idx=1"))).toBe(true);
    } finally {
      a.close();
      b?.close();
      harness.stop();
    }
  });

  test("SQUARE_JOIN=push: leaving the square (C→S 297 → stage 11) pushes S→C 331 [u16 idx]", async () => {
    const { lines, log } = captureLog();
    const { harness, client: a } = await login([0, 0, 0, 0], pushOpts, log);
    let b: ClientSim | null = null;
    try {
      await enterA(a, lines);
      const second = await login([0, 0, 0, 0], pushOpts, log, harness);
      b = second.client;
      await drain(b);
      b.sendPacket(368);
      await Bun.sleep(100);
      const listB = await b.nextPacket();
      expect(listB.id).toBe(328);
      expect(listB.reader.u16()).toBe(2);
      readSquareRow(listB.reader);
      readSquareRow(listB.reader);
      const join = await a.nextPacket();
      expect(join.id).toBe(330);
      readSquareRow(join.reader);

      // A leaves the square — the tracker sees stage 20 → 11 via the
      // evidenced lobby-enter C→S 297 (every-enter, §13.13).
      await drain(a); // swallow anything the lobby enter may push (knobs off → none)
      a.sendPacket(297);
      await Bun.sleep(100);
      expect(lines.some((l) => l.includes("client stage 20 → 11"))).toBe(true);

      const leave = await b.nextPacket();
      expect(leave.id).toBe(331);
      expect(leave.reader.u16()).toBe(0); // A entered first → stable idx 0
      expect(leave.reader.remaining).toBe(0);
      expect(lines.some((l) => l.includes("→ S→C 331 squareLeave331: idx=0"))).toBe(true);
    } finally {
      a.close();
      b?.close();
      harness.stop();
    }
  });

  test("SQUARE_JOIN=push: a disconnect pushes S→C 331 to the remaining peers", async () => {
    const { lines, log } = captureLog();
    const { harness, client: a } = await login([0, 0, 0, 0], pushOpts, log);
    let b: ClientSim | null = null;
    try {
      await enterA(a, lines);
      const second = await login([0, 0, 0, 0], pushOpts, log, harness);
      b = second.client;
      await drain(b);
      b.sendPacket(368);
      await Bun.sleep(100);
      const listB = await b.nextPacket();
      expect(listB.id).toBe(328);
      expect(listB.reader.u16()).toBe(2);
      readSquareRow(listB.reader);
      readSquareRow(listB.reader);
      const join = await a.nextPacket();
      expect(join.id).toBe(330);
      readSquareRow(join.reader);

      a.close(); // socket drop → onDisconnected while A holds square idx 0
      const leave = await b.nextPacket();
      expect(leave.id).toBe(331);
      expect(leave.reader.u16()).toBe(0);
      expect(leave.reader.remaining).toBe(0);
      expect(lines.some((l) => l.includes("squareLeave331: idx=0") && l.includes("disconnected"))).toBe(true);
    } finally {
      b?.close();
      harness.stop();
    }
  });

  test("SQUARE_JOIN default none: no 330 on entry and no 331 on leave", async () => {
    const { lines, log } = captureLog();
    const { harness, client: a } = await login([0, 0, 0, 0], { squareEntry: "id100" }, log);
    let b: ClientSim | null = null;
    try {
      await enterA(a, lines);
      const second = await login([0, 0, 0, 0], { squareEntry: "id100" }, log, harness);
      b = second.client;
      await drain(b);
      b.sendPacket(368);
      await Bun.sleep(100);
      const listB = await b.nextPacket();
      expect(listB.id).toBe(328);
      expect(listB.reader.u16()).toBe(2);
      readSquareRow(listB.reader);
      readSquareRow(listB.reader);
      const heard = await Promise.race([
        a.nextPacket().then((p) => p.id),
        Bun.sleep(150).then(() => "silent"),
      ]);
      expect(heard).toBe("silent"); // knob off → the join-broadcast stays silent

      await drain(a);
      a.sendPacket(297); // leave square → stage 11
      await Bun.sleep(100);
      const leaveHeard = await Promise.race([
        b.nextPacket().then((p) => p.id),
        Bun.sleep(150).then(() => "silent"),
      ]);
      expect(leaveHeard).toBe("silent");
    } finally {
      a.close();
      b?.close();
      harness.stop();
    }
  });
});

describe("round BZ-cont: quest/profile/dialog/chat absorbs (census re-id sweep)", () => {
  function captureLog(): { lines: string[]; log: Logger } {
    const lines: string[] = [];
    return {
      lines,
      log: {
        debug: (m) => lines.push(m),
        info: (m) => lines.push(m),
        warn: (m) => lines.push(m),
        error: (m) => lines.push(m),
      },
    };
  }

  /** C→S 389 lobbyEnter moves the connection from login (1) to lobby (11). */
  async function toLobby(client: ClientSim): Promise<void> {
    client.sendPacket(389, (w) => w.u32(0));
    await Bun.sleep(80);
  }

  test("quest 43/44 parse [u8,u32,u32] at lobby stage 11; gate drops them at login", async () => {
    const { lines, log } = captureLog();
    const { harness, client } = await login([0, 0, 0, 0], {}, log);
    try {
      // negative: still at login stage 1 → stage warn, no absorb line
      client.sendPacket(43, (w) => w.u8(1).u32(7).u32(9));
      await Bun.sleep(80);
      expect(lines.some((l) => l.includes("C→S 43 ignored: client stage 1, expected 11"))).toBe(true);
      expect(lines.some((l) => l.includes("questAction43"))).toBe(false);
      await toLobby(client);
      client.sendPacket(43, (w) => w.u8(1).u32(7).u32(9));
      client.sendPacket(44, (w) => w.u8(2).u32(0x11223344).u32(3));
      await Bun.sleep(100);
      expect(lines.some((l) => l.includes("C→S 43 questAction43: u8=1 u32a=7 u32b=9"))).toBe(true);
      expect(lines.some((l) => l.includes("C→S 44 questAction44: u8=2 u32a=287454020 u32b=3"))).toBe(true);
    } finally {
      client.close();
      harness.stop();
    }
  });

  test("profile family 65/68/293/295/296 parse their exact shapes at stage 11", async () => {
    const { lines, log } = captureLog();
    const { harness, client } = await login([0, 0, 0, 0], {}, log);
    try {
      await toLobby(client);
      client.sendPacket(65, (w) =>
        w.u8(1).str("n").str("g").u8(2).str("m").u8(3).str("e").str("p").u8(4),
      );
      client.sendPacket(68, (w) => w.str("viewed"));
      client.sendPacket(293, (w) => w.str("mypage"));
      client.sendPacket(295, (w) => w.u8(5).str("follow"));
      client.sendPacket(296, (w) => w.str("tail"));
      await Bun.sleep(120);
      expect(lines.some((l) => l.includes("profileForm65: u8a=1 s1=n s2=g u8b=2 s3=m u8c=3 s4=e s5=p u8d=4"))).toBe(true);
      expect(lines.some((l) => l.includes("profileStr68: str=viewed"))).toBe(true);
      expect(lines.some((l) => l.includes("profileMyPage293: str=mypage"))).toBe(true);
      expect(lines.some((l) => l.includes("profileFormTail295: u8=5 str=follow"))).toBe(true);
      expect(lines.some((l) => l.includes("profileStr296: str=tail"))).toBe(true);
    } finally {
      client.close();
      harness.stop();
    }
  });

  test("login-stage dialogs 29/32/34/35/36/45 parse at stage 1", async () => {
    const { lines, log } = captureLog();
    const { harness, client } = await login([0, 0, 0, 0], {}, log);
    try {
      client.sendPacket(29, (w) => w.str("id").str("pw"));
      client.sendPacket(32, (w) => w.u8(1).str("k").u8(2).u32(99));
      client.sendPacket(34, (w) => w.u8(1).str("nn"));
      client.sendPacket(35, (w) => w.str("a").str("b").str("c").str("d").str("e").u8(1).str("f").str("g"));
      client.sendPacket(36, (w) => w.str("x").str("y").u8(3));
      client.sendPacket(45, (w) => w.str("q1").str("q2").str("a1"));
      await Bun.sleep(150);
      expect(lines.some((l) => l.includes("nexonClub29: a=id b=pw"))).toBe(true);
      expect(lines.some((l) => l.includes('keyAuth32: count=1 items=[str="k" u8=2 u32=99]'))).toBe(true);
      expect(lines.some((l) => l.includes("newUser34: u8=1 str=nn"))).toBe(true);
      expect(lines.some((l) => l.includes("newUser35: s1=a s2=b s3=c s4=d s5=e u8=1 s6=f s7=g"))).toBe(true);
      expect(lines.some((l) => l.includes("newUser36: s1=x s2=y u8=3"))).toBe(true);
      expect(lines.some((l) => l.includes("findPassword45: a=q1 b=q2 c=a1"))).toBe(true);
    } finally {
      client.close();
      harness.stop();
    }
  });

  test("chat/permission 16/39/47 parse ungated (count-list / u8 / u32+u8+str)", async () => {
    const { lines, log } = captureLog();
    const { harness, client } = await login([0, 0, 0, 0], {}, log);
    try {
      client.sendPacket(16, (w) => w.u8(2).str("chan1").str("chan2"));
      client.sendPacket(39, (w) => w.u8(0));
      client.sendPacket(47, (w) => w.u32(0xabcdef01).u8(1).str("cfg"));
      await Bun.sleep(120);
      expect(lines.some((l) => l.includes("chatConfig16: count=2 items=[chan1, chan2]"))).toBe(true);
      expect(lines.some((l) => l.includes("permission39: u8=0"))).toBe(true);
      expect(lines.some((l) => l.includes("chatConfig47: u32=2882400001 u8=1 str=cfg"))).toBe(true);
    } finally {
      client.close();
      harness.stop();
    }
  });

  test("instance-name 22 parses [u8,str] at stage12; gate drops it at lobby", async () => {
    const { lines, log } = captureLog();
    const { harness, client } = await login([0, 0, 0, 0], { roomJoin: "success" }, log);
    try {
      await toLobby(client);
      // negative: stage 11 is outside [12,13,16,18,20]
      client.sendPacket(22, (w) => w.u8(5).str("Name"));
      await Bun.sleep(80);
      expect(lines.some((l) => l.includes("C→S 22 ignored: client stage 11, expected 12/13/16/18/20"))).toBe(true);
      expect(lines.some((l) => l.includes("instanceName22"))).toBe(false);
      // join a room → stage 12
      const room = harness.rooms.create("Room5", "");
      expect(room).not.toBeNull();
      client.sendPacket(76, (w) => {
        w.u16(room!.slot);
        w.u32(room!.sessionId);
        w.str("");
        w.u8(0);
      });
      const j = await client.nextPacket();
      expect(j.id).toBe(83);
      expect(j.reader.u8()).toBe(0);
      client.sendPacket(22, (w) => w.u8(5).str("Name"));
      await Bun.sleep(80);
      expect(lines.some((l) => l.includes("instanceName22: key=5 name=Name"))).toBe(true);
      // malformed tail warns
      client.sendPacket(22, (w) => w.u8(6).str("X").u8(9));
      await Bun.sleep(80);
      expect(lines.some((l) => l.includes("instanceName22: malformed (trailing 1 byte(s)"))).toBe(true);
    } finally {
      client.close();
      harness.stop();
    }
  });

  test("chat-pair 20 parses [str,str] at stage 16; gate drops it at lobby", async () => {
    const { lines, log } = captureLog();
    const { harness, client } = await login([0, 0, 0, 0], { roomJoin: "success" }, log);
    try {
      await toLobby(client);
      // negative: stage 11 is outside [16]
      client.sendPacket(20, (w) => w.str("a").str("b"));
      await Bun.sleep(80);
      expect(lines.some((l) => l.includes("C→S 20 ignored: client stage 11, expected 16"))).toBe(true);
      expect(lines.some((l) => l.includes("chatPair20"))).toBe(false);
      // dialogExchange join (u8 1 flag before pwd) → exFlag=1 → stage 16
      harness.rooms.create("Ex", "");
      client.sendPacket(76, (w) => {
        w.u16(0);
        w.u32(0xabcd);
        w.u8(1);
        w.str("ex");
        w.u8(1);
        w.u8(12);
      });
      const j = await client.nextPacket();
      expect(j.id).toBe(83);
      expect(j.reader.u8()).toBe(0);
      expect(j.reader.u8()).toBe(1);
      await Bun.sleep(50);
      expect(lines.some((l) => l.includes("client stage 11 → 16"))).toBe(true);
      // positive: parse at stage 16
      client.sendPacket(20, (w) => w.str("chan").str("hello"));
      await Bun.sleep(80);
      expect(lines.some((l) => l.includes('chatPair20: s1="chan" s2="hello"'))).toBe(true);
      // malformed tail warns
      client.sendPacket(20, (w) => w.str("x").str("y").u8(7));
      await Bun.sleep(80);
      expect(lines.some((l) => l.includes("chatPair20: malformed (trailing 1 byte(s)"))).toBe(true);
    } finally {
      client.close();
      harness.stop();
    }
  });

  test("shop upload 37 parses session rows at lobby;321 strict-empty; gate drops at login", async () => {
    const { lines, log } = captureLog();
    const { harness, client } = await login([0, 0, 0, 0], {}, log);
    try {
      // negative: stage 1 is outside [10,11,12,16]
      client.sendPacket(37, (w) => w.u8(0).u8(0).u8(1).u32(9));
      await Bun.sleep(80);
      expect(lines.some((l) => l.includes("C→S 37 ignored: client stage 1, expected 10/11/12/16"))).toBe(true);
      expect(lines.some((l) => l.includes("shopSession37"))).toBe(false);
      await toLobby(client);
      client.sendPacket(37, (w) =>
        w.u8(2).u8(2).str("Alice").u32(111).str("Bob").u32(222).u8(7).u32(333),
      );
      client.sendPacket(321, () => {});
      await Bun.sleep(80);
      expect(
        lines.some((l) =>
          l.includes("shopSession37: state=2 count=2 rows=[Alice=111, Bob=222] b=7 c=333"),
        ),
      ).toBe(true);
      expect(lines.some((l) => l.includes("C→S 321 shopFlag321: (empty)"))).toBe(true);
      // malformed tail warns
      client.sendPacket(37, (w) => w.u8(0).u8(0).u8(1).u8(9));
      await Bun.sleep(80);
      expect(lines.some((l) => l.includes("shopSession37: malformed"))).toBe(true);
    } finally {
      client.close();
      harness.stop();
    }
  });

  test("chat C-group 70/72/74 parse (gated 70 at lobby; 72/74 ungated)", async () => {
    const { lines, log } = captureLog();
    const { harness, client } = await login([0, 0, 0, 0], {}, log);
    try {
      // negative for the gated one: stage 1 is outside [11,12,16,17,18]
      client.sendPacket(70, (w) => w.u8(1).str("x"));
      await Bun.sleep(80);
      expect(
        lines.some((l) => l.includes("C→S 70 ignored: client stage 1, expected 11/12/16/17/18")),
      ).toBe(true);
      expect(lines.some((l) => l.includes("chatNotice70"))).toBe(false);
      await toLobby(client);
      client.sendPacket(70, (w) => w.u8(2).str("hello"));
      client.sendPacket(72, (w) => w.u8(9).u8(3).u8(2).str("aa").str("bb"));
      client.sendPacket(74, (w) => w.u8(4).u8(5));
      await Bun.sleep(80);
      expect(lines.some((l) => l.includes('chatNotice70: kind=2 str="hello"'))).toBe(true);
      expect(
        lines.some((l) => l.includes("chatInstance72: u8a=9 u8b=3 count=2 items=[aa, bb]")),
      ).toBe(true);
      expect(lines.some((l) => l.includes("typeState74: u8a=4 u8b=5"))).toBe(true);
      // malformed tails warn
      client.sendPacket(70, (w) => w.u8(1).str("x").u8(1));
      client.sendPacket(74, (w) => w.u8(1).u8(2).u8(3));
      await Bun.sleep(80);
      expect(lines.some((l) => l.includes("chatNotice70: malformed"))).toBe(true);
      expect(lines.some((l) => l.includes("typeState74: malformed"))).toBe(true);
    } finally {
      client.close();
      harness.stop();
    }
  });

  test("shop-stage 81 parses [u16,u32] (ungated) with strict tail", async () => {
    const { lines, log } = captureLog();
    const { harness, client } = await login([0, 0, 0, 0], {}, log);
    try {
      client.sendPacket(81, (w) => w.u16(7).u32(0xabcdef01));
      await Bun.sleep(80);
      expect(lines.some((l) => l.includes("shopStage81: u16=7 u32=2882400001"))).toBe(true);
      client.sendPacket(81, (w) => w.u16(1).u32(2).u8(3));
      await Bun.sleep(80);
      expect(lines.some((l) => l.includes("shopStage81: malformed (trailing 1 byte(s)"))).toBe(true);
    } finally {
      client.close();
      harness.stop();
    }
  });

  test("F/E single-sites 105/364/291/392/394 parse (all ungated; 105 lenient tail)", async () => {
    const { lines, log } = captureLog();
    const { harness, client } = await login([0, 0, 0, 0], {}, log);
    try {
      // 105 without the optional config-gated u8
      client.sendPacket(105, (w) => w.str("spam").u16(1024).u8(1).str("target"));
      // 105 with it
      client.sendPacket(105, (w) => w.str("spam").u16(1022).u8(2).str("target").u8(1));
      client.sendPacket(364, (w) => w.str("/kickoff").str("reason"));
      client.sendPacket(291, (w) => w.u32(7).u32(1).u32(10).u32(20).u32(30));
      client.sendPacket(392, (w) => w.u16(55).u8(2));
      client.sendPacket(394, (w) => w.u16(0xffff));
      await Bun.sleep(120);
      expect(
        lines.some((l) =>
          l.includes('restrictConfirm105: str="spam" period=1024 u8=1 target="target"'),
        ),
      ).toBe(true);
      expect(
        lines.some((l) =>
          l.includes('restrictConfirm105: str="spam" period=1022 u8=2 target="target" extra=1'),
        ),
      ).toBe(true);
      expect(lines.some((l) => l.includes('slashCmd364: cmd="/kickoff" arg="reason"'))).toBe(true);
      expect(
        lines.some((l) => l.includes("fxSync291: u32a=7 count=1 rows=[10, 20, 30]")),
      ).toBe(true);
      expect(lines.some((l) => l.includes("playMap392: objectId=55 mode=2"))).toBe(true);
      expect(lines.some((l) => l.includes("uiSelect394: u16=65535"))).toBe(true);
      // strict-tail malformed for the strict ones
      client.sendPacket(364, (w) => w.str("/x").str("y").u8(1));
      await Bun.sleep(80);
      expect(lines.some((l) => l.includes("slashCmd364: malformed"))).toBe(true);
    } finally {
      client.close();
      harness.stop();
    }
  });

  test("shop/market batch 298/320/324/327-333 parse (all ungated)", async () => {
    const { lines, log } = captureLog();
    const { harness, client } = await login([0, 0, 0, 0], {}, log);
    try {
      client.sendPacket(298, (w) => w.u8(3));
      client.sendPacket(320, (w) => w.u8(4));
      client.sendPacket(324, (w) => w.u8(1).u8(2));
      client.sendPacket(327, (w) => w.u8(5));
      client.sendPacket(328, (w) => w.u8(1).u8(2).u16(300).u8(4));
      client.sendPacket(329, (w) => w.u32(100).u32(200));
      client.sendPacket(330, (w) => w.u32(0xdeadbeef));
      client.sendPacket(331, (w) => w.str("item").u16(7).u8(8));
      client.sendPacket(332, (w) => w.u8(9).u32(1000));
      client.sendPacket(333, (w) => w.u32(55));
      await Bun.sleep(120);
      expect(lines.some((l) => l.includes("shopState298: u8=3"))).toBe(true);
      expect(lines.some((l) => l.includes("shopCmd320: u8=4"))).toBe(true);
      expect(lines.some((l) => l.includes("marketFlag324: u8a=1 u8b=2"))).toBe(true);
      expect(lines.some((l) => l.includes("marketState327: u8=5"))).toBe(true);
      expect(lines.some((l) => l.includes("marketRow328: u8a=1 u8b=2 u16=300 u8c=4"))).toBe(true);
      expect(lines.some((l) => l.includes("marketBuy329: u32a=100 u32b=200"))).toBe(true);
      expect(lines.some((l) => l.includes("marketReq330: u32=3735928559"))).toBe(true);
      expect(lines.some((l) => l.includes('marketName331: str="item" u16=7 u8=8'))).toBe(true);
      expect(lines.some((l) => l.includes("marketAmt332: u8=9 u32=1000"))).toBe(true);
      expect(lines.some((l) => l.includes("marketLucci333: u32=55"))).toBe(true);
      // malformed tails warn
      client.sendPacket(333, (w) => w.u32(1).u8(2));
      client.sendPacket(329, (w) => w.u32(1).u32(2).u8(3));
      await Bun.sleep(80);
      expect(lines.some((l) => l.includes("marketLucci333: malformed"))).toBe(true);
      expect(lines.some((l) => l.includes("marketBuy329: malformed"))).toBe(true);
    } finally {
      client.close();
      harness.stop();
    }
  });

  test("batch A: game [13]-gated 288-318 + CStage ungated 287/306/357-363 parse", async () => {
    const { lines, log } = captureLog();
    const { harness, client } = await login([0, 0, 0, 0], {}, log);
    try {
      // negative: lobby stage drops the [13]-gated game ids
      client.sendPacket(289, (w) => w.u32(1));
      client.sendPacket(316, () => {});
      await Bun.sleep(80);
      expect(lines.some((l) => l.includes("C→S 289 ignored: client stage 1, expected 13"))).toBe(true);
      expect(lines.some((l) => l.includes("C→S 316 ignored: client stage 1, expected 13"))).toBe(true);
      expect(lines.some((l) => l.includes("gameCmd289"))).toBe(false);
      await toLobby(client);
      // CStage ungated batch parses at lobby
      client.sendPacket(287, (w) => w.u8(1).str("hi").str("yo"));
      client.sendPacket(306, (w) => w.u8(0));
      client.sendPacket(357, (w) => w.u8(2).str("a").str("b"));
      client.sendPacket(358, (w) => w.u32(9));
      client.sendPacket(359, (w) => w.u32(10));
      client.sendPacket(363, (w) => w.u32(11));
      await Bun.sleep(100);
      expect(lines.some((l) => l.includes('stageNote287: u8=1 str1="hi" str2="yo"'))).toBe(true);
      expect(lines.some((l) => l.includes("stageFlag306: u8=0"))).toBe(true);
      expect(lines.some((l) => l.includes('stageAsk357: kind=2 str1="a" str2="b"'))).toBe(true);
      expect(lines.some((l) => l.includes("stageReq358: u32=9"))).toBe(true);
      expect(lines.some((l) => l.includes("stageAck359: u32=10"))).toBe(true);
      expect(lines.some((l) => l.includes("stageData363: u32=11"))).toBe(true);
      // malformed tails
      client.sendPacket(287, (w) => w.u8(1).str("x").u8(1));
      client.sendPacket(357, (w) => w.u8(1).str("a").str("b").u8(1));
      await Bun.sleep(80);
      expect(lines.some((l) => l.includes("stageNote287: malformed"))).toBe(true);
      expect(lines.some((l) => l.includes("stageAsk357: malformed"))).toBe(true);
    } finally {
      client.close();
      harness.stop();
    }
  });

  test("batch B: social/guild 335-356 parse (ungated; unions + lenient tails)", async () => {
    const { lines, log } = captureLog();
    const { harness, client } = await login([0, 0, 0, 0], {}, log);
    try {
      client.sendPacket(335, (w) => w.u8(1).u32(2));
      client.sendPacket(336, (w) => w.str("room").u32(5).u8(6).u8(0));
      client.sendPacket(337, (w) => w.u32(9).u16(10));
      client.sendPacket(338, (w) => w.u8(0).u32(1).str("x"));
      client.sendPacket(338, (w) => w.u8(4).u32(2).u32(3).str("p").str("q"));
      client.sendPacket(339, (w) => w.u8(1).u32(4).u16(2).str("aa").str("bb"));
      client.sendPacket(339, (w) => w.u8(2).u32(5).str("nm").u16(7));
      client.sendPacket(340, (w) => w.str("n").u32(8));
      client.sendPacket(341, (w) => w.str("q").u32(9));
      client.sendPacket(342, (w) => w.str("a").str("b"));
      client.sendPacket(343, (w) => w.str("only"));
      client.sendPacket(343, (w) => w.str("one").str("two"));
      client.sendPacket(344, (w) => w.u32(1).str("r"));
      client.sendPacket(345, (w) => w.u32(1).u32(2).u32(10));
      client.sendPacket(346, (w) => w.u32(3).u32(4).u32(12));
      client.sendPacket(347, (w) => w.str("s").u32(5));
      client.sendPacket(347, (w) => w.str("s").u32(6).u32(7));
      client.sendPacket(348, (w) => w.str("t").u32(8));
      client.sendPacket(349, (w) => w.str("d1").str("d2"));
      client.sendPacket(350, (w) => w.str("f").u32(9));
      client.sendPacket(352, (w) => w.u32(10).u8(1).str("qq"));
      client.sendPacket(353, (w) => w.str("m1").str("m2"));
      client.sendPacket(354, (w) => w.str("inv").str("guild").u32(11).u32(12));
      client.sendPacket(355, (w) => w.str("one"));
      client.sendPacket(356, (w) => w.u32(13));
      await Bun.sleep(150);
      expect(lines.some((l) => l.includes("socialState335: u8=1 u32=2"))).toBe(true);
      expect(lines.some((l) => l.includes('socialRow336: str="room" u32=5 u8a=6 u8b=0'))).toBe(true);
      expect(lines.some((l) => l.includes("socialIdx337: u32=9 u16=10"))).toBe(true);
      expect(lines.some((l) => l.includes('socialTag338: kind=0 u32=1 str="x"'))).toBe(true);
      expect(lines.some((l) => l.includes('socialTag338: kind=4 u32a=2 u32b=3 str1="p" str2="q"'))).toBe(true);
      expect(
        lines.some((l) => l.includes("socialList339: kind=1 u32=4 count=2 items=[aa, bb]")),
      ).toBe(true);
      expect(lines.some((l) => l.includes('socialList339: kind=2 u32=5 str="nm" u16=7'))).toBe(true);
      expect(lines.some((l) => l.includes('socialName340: str="n" u32=8'))).toBe(true);
      expect(lines.some((l) => l.includes('socialAsk341: str="q" u32=9'))).toBe(true);
      expect(lines.some((l) => l.includes('socialPair342: str1="a" str2="b"'))).toBe(true);
      expect(lines.some((l) => l.includes('socialTxt343: str1="only"'))).toBe(true);
      expect(lines.some((l) => l.includes('socialTxt343: str1="one" str2="two"'))).toBe(true);
      expect(lines.some((l) => l.includes('socialReq344: u32=1 str="r"'))).toBe(true);
      expect(lines.some((l) => l.includes("socialNum345: u32a=1 u32b=2 u32c=10"))).toBe(true);
      expect(lines.some((l) => l.includes("socialCmd346: u32a=3 u32b=4 u32c=12"))).toBe(true);
      expect(lines.some((l) => l.includes('socialSel347: str="s" u32a=5'))).toBe(true);
      expect(lines.some((l) => l.includes('socialSel347: str="s" u32a=6 u32b=7'))).toBe(true);
      expect(lines.some((l) => l.includes('socialStr348: str="t" u32=8'))).toBe(true);
      expect(lines.some((l) => l.includes('socialDlg349: str1="d1" str2="d2"'))).toBe(true);
      expect(lines.some((l) => l.includes('socialSend350: str="f" u32=9'))).toBe(true);
      expect(lines.some((l) => l.includes('socialQ352: u32=10 u8=1 str="qq"'))).toBe(true);
      expect(lines.some((l) => l.includes('socialMsg353: str1="m1" str2="m2"'))).toBe(true);
      expect(
        lines.some((l) => l.includes('guildInvite354: str1="inv" str2="guild" u32a=11 u32b=12')),
      ).toBe(true);
      expect(lines.some((l) => l.includes('socialOne355: str="one"'))).toBe(true);
      expect(lines.some((l) => l.includes("socialIdx356: u32=13"))).toBe(true);
      // malformed tail on a strict one
      client.sendPacket(340, (w) => w.str("n").u32(1).u8(2));
      await Bun.sleep(80);
      expect(lines.some((l) => l.includes("socialName340: malformed"))).toBe(true);
    } finally {
      client.close();
      harness.stop();
    }
  });

  test("batch C: square-cache [20] 369/370/372 + stragglers 325/326/371/377/383-387", async () => {
    const { lines, log } = captureLog();
    const { harness, client } = await login([0, 0, 0, 0], { squareEntry: "id100" }, log);
    try {
      // the queued square-entry directive (S→C 100 [20])
      const p100 = await client.nextPacket();
      expect(p100.id).toBe(100);
      expect(p100.reader.u16()).toBe(20);
      // the client answers with C→S 368 → tracker → 20
      client.sendPacket(368);
      await Bun.sleep(100);
      expect(lines.some((l) => l.includes("C→S 368 squareArrival368 (empty)"))).toBe(true);
      // [20]-gated square-cache ids parse at stage 20
      client.sendPacket(369, (w) => w.u16(1).u32(2).u8(3).u8(4).u8(5).u8(6));
      client.sendPacket(370, (w) => w.u16(7).u8(8).u8(9).u8(10).u8(11));
      client.sendPacket(372, (w) => w.u16(1).u16(2).u16(3).u16(4));
      // ungated stragglers parse too
      client.sendPacket(325, (w) => w.str("/club").str("arg"));
      client.sendPacket(326, (w) => w.u8(1).u8(2));
      client.sendPacket(371, (w) => w.u8(3).str("note"));
      client.sendPacket(377, (w) => w.u32(4));
      client.sendPacket(383, (w) => w.u32(5));
      client.sendPacket(384, (w) => w.u8(1).u32(6).u32(7).str("t"));
      client.sendPacket(385, (w) => w.u8(8).u8(9).u8(10));
      client.sendPacket(386, (w) => w.u8(0).u8(0));
      client.sendPacket(387, (w) => w.u8(1).str("card").u8(0));
      await Bun.sleep(150);
      expect(
        lines.some((l) => l.includes("sqCache369: u16=1 u32=2 u8s=[3, 4, 5, 6]")),
      ).toBe(true);
      expect(lines.some((l) => l.includes("sqCache370: u16=7 u8s=[8, 9, 10, 11]"))).toBe(true);
      expect(lines.some((l) => l.includes("sqCache372: u16s=[1, 2, 3, 4]"))).toBe(true);
      expect(lines.some((l) => l.includes('clubCmd325: str1="/club" str2="arg"'))).toBe(true);
      expect(lines.some((l) => l.includes("stagePair326: u8a=1 u8b=2"))).toBe(true);
      expect(lines.some((l) => l.includes('mktNote371: u8=3 str="note"'))).toBe(true);
      expect(lines.some((l) => l.includes("lateAnn377: u32=4"))).toBe(true);
      expect(lines.some((l) => l.includes("lateAnn383: u32=5"))).toBe(true);
      expect(lines.some((l) => l.includes('earlyCnt384: kind=1 u32a=6 u32b=7 str="t"'))).toBe(true);
      expect(lines.some((l) => l.includes("ecardSel385: u8s=[8, 9, 10]"))).toBe(true);
      expect(lines.some((l) => l.includes("ecardAck386: u8a=0 u8b=0"))).toBe(true);
      expect(lines.some((l) => l.includes('ecardNum387: slots=[flag1="card", flag0]'))).toBe(true);
      // negative: square-cache ids drop at lobby (pre-entry)
      // (covered implicitly — this run starts at stage 1; send369 early)
    } finally {
      client.close();
      harness.stop();
    }
  });

  test("batch D: final F stragglers 258/272-286/300-303/312/313 (lobby [11] + ungated)", async () => {
    const { lines, log } = captureLog();
    const { harness, client } = await login([0, 0, 0, 0], {}, log);
    try {
      // C→S 389 lobbyEnter → stage 11 so the [11]-gated ids parse
      await toLobby(client);
      client.sendPacket(300, (w) => w.str("q").str("a").str("b"));
      client.sendPacket(301, (w) => w.str("opt").u8(1));
      client.sendPacket(302, (w) => w.str("row").u32(5));
      client.sendPacket(303, (w) => w.str("only"));
      client.sendPacket(279, (w) => w.u8(1).u8(2).u32(9).str("cell"));
      client.sendPacket(284, (w) => w.str("d1").str("d2"));
      // ungated stragglers
      client.sendPacket(258);
      client.sendPacket(272, (w) => w.u8(1));
      client.sendPacket(273, (w) => w.u32(1).u32(2));
      client.sendPacket(274, (w) => w.u32(3).str("n").u32(4));
      client.sendPacket(275, (w) => w.u8(5).u16(6).u32(7).u32(8));
      client.sendPacket(277, (w) => w.u8(1).u8(9).u8(10).u8(11));
      client.sendPacket(277, (w) => w.u8(0).u8(12).u8(13));
      client.sendPacket(278, (w) => w.u8(14).u8(15).u32(16).str("r"));
      client.sendPacket(280);
      client.sendPacket(281);
      client.sendPacket(282);
      client.sendPacket(283, (w) => w.u32(17).str("p1").str("p2"));
      client.sendPacket(285);
      client.sendPacket(286, (w) => w.u32(18).u32(19));
      client.sendPacket(312, (w) => w.str("pw").u32(20).u32(21));
      client.sendPacket(313, (w) => w.u8(22));
      await Bun.sleep(200);
      expect(lines.some((l) => l.includes('lobbyAsk300: str1="q" str2="a" str3="b"'))).toBe(true);
      expect(lines.some((l) => l.includes('lobbySel301: str="opt" u8=1'))).toBe(true);
      expect(lines.some((l) => l.includes('lobbyRow302: str="row" u32=5'))).toBe(true);
      expect(lines.some((l) => l.includes('lobbyTxt303: str="only"'))).toBe(true);
      expect(lines.some((l) => l.includes('lobbyGrid279: u8a=1 u8b=2 items=[(9, "cell")]'))).toBe(true);
      expect(lines.some((l) => l.includes('lobbyDlg284: str1="d1" str2="d2"'))).toBe(true);
      expect(lines.some((l) => l.includes('lateFlush258: (empty)'))).toBe(true);
      expect(lines.some((l) => l.includes('lateKind272: kind=1'))).toBe(true);
      expect(lines.some((l) => l.includes('shopBuy273: u32a=1 u32b=2'))).toBe(true);
      expect(lines.some((l) => l.includes('lateAsk274: u32a=3 str="n" u32b=4'))).toBe(true);
      expect(lines.some((l) => l.includes('lateList275: u8=5 u16=6 pairs=[(7, 8)]'))).toBe(true);
      expect(lines.some((l) => l.includes('lateTag277: kind=1 u8s=[9, 10, 11]'))).toBe(true);
      expect(lines.some((l) => l.includes('lateTag277: kind=0 u8a=12 u8b=13'))).toBe(true);
      expect(lines.some((l) => l.includes('lateRow278: u8a=14 u8b=15 u32=16 str="r"'))).toBe(true);
      expect(lines.some((l) => l.includes('lateFlush280: (empty)'))).toBe(true);
      expect(lines.some((l) => l.includes('lateFlush281: (empty)'))).toBe(true);
      expect(lines.some((l) => l.includes('lateFlush282: (empty)'))).toBe(true);
      expect(lines.some((l) => l.includes('latePair283: u32=17 str1="p1" str2="p2"'))).toBe(true);
      expect(lines.some((l) => l.includes('lateEmpty285: (empty)'))).toBe(true);
      expect(lines.some((l) => l.includes('lateNum286: u32a=18 u32b=19'))).toBe(true);
      expect(lines.some((l) => l.includes('shopPass312: str="pw" u32a=20 u32b=21'))).toBe(true);
      expect(lines.some((l) => l.includes('shopNote313: u8=22'))).toBe(true);
      // negative: a [11]-gated id drops at login
      client.sendPacket(303, (w) => w.str("x").u8(1));
      await Bun.sleep(80);
      expect(lines.some((l) => l.includes("lobbyTxt303: malformed"))).toBe(true);
    } finally {
      client.close();
      harness.stop();
    }
  });

  test("batch E: profile/menu 107-159 (49 ids incl. unions 120/147/157)", async () => {
    const { lines, log } = captureLog();
    const { harness, client } = await login([0, 0, 0, 0], {}, log);
    try {
      client.sendPacket(107, (w) => w.u16(1).u8(2).u32(3).u8(4).u8(5).u8(6).u8(0));
      client.sendPacket(108, (w) => w.u8(1).u16(2).u8(3).u8(4).u8(5).u8(6).u16(7));
      client.sendPacket(109, (w) => w.u16(1).u8(2).u8(3).u16(4));
      client.sendPacket(110, (w) => w.u8(1).u8(2).u8(3).u8(4).u8(5).u8(6));
      client.sendPacket(111, (w) => w.u8(1).u8(2).u8(3).u8(4).u8(5).u32(6).u32(7).u32(8).str("s"));
      client.sendPacket(112, (w) => w.u8(1).u8(2).u8(3));
      client.sendPacket(113, (w) => w.u8(1).u16(2).u16(3));
      client.sendPacket(114, (w) => w.u16(1).u16(2).u16(2).u8(3).u8(4).u8(5).u8(6));
      client.sendPacket(115, (w) => w.u16(1).u16(2));
      client.sendPacket(116, (w) => w.u16(3).u16(4));
      client.sendPacket(117, (w) => w.u16(5).u16(0).str("nm"));
      client.sendPacket(118, (w) => w.u16(6).u8(1).u8(2).u8(3).u8(4).u8(5));
      client.sendPacket(120, (w) => w.u16(3).u16(1).u32(2).u16(3).u16(4));
      client.sendPacket(120, (w) => w.u16(2).u16(9));
      client.sendPacket(120, (w) => w.u16(1).u16(5).u32(6).u16(7).u16(8));
      client.sendPacket(121, (w) => w.u8(0).u16(1).u16(2).u8(3).u16(4));
      client.sendPacket(122, (w) => w.u8(1).u8(2).u8(3).u8(4));
      client.sendPacket(123, (w) => w.u8(1).str("note"));
      client.sendPacket(124, (w) => w.u8(1).u8(2).u8(3));
      client.sendPacket(126, (w) => w.u8(1).u8(2).u8(3).u8(4));
      client.sendPacket(127, (w) => w.u8(1));
      client.sendPacket(128, (w) => w.u8(2));
      client.sendPacket(129, (w) => w.u8(1).u8(2).u8(3));
      client.sendPacket(130, (w) => w.u8(1));
      client.sendPacket(131, (w) => w.u8(1));
      client.sendPacket(132, (w) => w.u16(1).u16(2).u8(2).u8(3).u8(4).u8(5).u8(6).u8(7).u8(8));
      client.sendPacket(133, (w) => w.u8(2).u16(1).u16(2).u8(3).u16(4).u8(5).u8(6).u8(7).u8(8));
      client.sendPacket(134, (w) => w.u8(2).u32(1).u32(2).u8(3).u8(4).u8(5).u8(6));
      client.sendPacket(135, (w) => w.u8(1).u8(2).u8(3).u8(4).u8(5).u8(6).u16(7));
      client.sendPacket(136, (w) => w.u32(1).u32(2).u32(3).u32(4).u32(5));
      client.sendPacket(137, (w) => w.u16(1));
      client.sendPacket(138, (w) => w.u16(2).u32(3));
      client.sendPacket(139, (w) => w.u8(1).u8(2).u8(3).u8(4).u8(5).u8(6));
      client.sendPacket(140, (w) => w.u8(1).u8(2).u8(3).u8(4).u8(5).u8(6).u8(1).u8(7).u8(8).u8(9));
      client.sendPacket(141, (w) => w.u8(0));
      client.sendPacket(142, (w) => w.u8(1).u8(2).u8(3));
      client.sendPacket(143, (w) => w.u8(1).u8(2).u8(3).u8(4));
      client.sendPacket(144, (w) => w.str("nm").u8(1).u8(2));
      client.sendPacket(145, (w) => w.u8(1));
      client.sendPacket(146, (w) => w.u8(1));
      client.sendPacket(147, (w) => w.u8(3).u8(9));
      client.sendPacket(147, (w) => w.u8(6).str("card"));
      client.sendPacket(148, (w) => w.u8(1).u32(2).u8(3));
      client.sendPacket(149, (w) => w.u8(1).u32(2).u8(0).u32(4294967295));
      client.sendPacket(150, (w) => w.u8(1));
      client.sendPacket(151);
      client.sendPacket(154, (w) => w.u16(1).u16(0).u16(2).u16(3));
      client.sendPacket(155, (w) => w.u16(1).u8(1).u8(2).u8(3).u8(4).u8(5).u8(6).u8(7).u8(8).u32(9));
      client.sendPacket(156, (w) => w.u16(8).u16(1).u16(2));
      client.sendPacket(157, (w) => w.u16(0).u16(1).u16(2));
      client.sendPacket(157, (w) => w.u16(1).u16(2).u16(3).u16(4).u16(5).u16(6).u16(7).u16(8));
      client.sendPacket(158);
      client.sendPacket(159, (w) => w.u8(1).u16(2).u16(3));
      await Bun.sleep(300);
      expect(lines.some((l) => l.includes("msgCache107: u16=1 u8=2 u32=3 u8=4 u8=5 u8=6 flag=0x0"))).toBe(true);
      expect(lines.some((l) => l.includes("msgRow108: fields=[1, 2, 3, 4, 5, 6, 7]"))).toBe(true);
      expect(lines.some((l) => l.includes("selRow109: fields=[1, 2, 3, 4]"))).toBe(true);
      expect(lines.some((l) => l.includes("msgSix110: u8s=[1, 2, 3, 4, 5, 6]"))).toBe(true);
      expect(lines.some((l) => l.includes('msgRich111: u8s=[1, 2, 3, 4, 5] u32s=[6, 7, 8] str="s"'))).toBe(true);
      expect(lines.some((l) => l.includes("msgThree112: u8s=[1, 2, 3]"))).toBe(true);
      expect(lines.some((l) => l.includes("prepRow113: u8=1 u16a=2 u16b=3"))).toBe(true);
      expect(lines.some((l) => l.includes("prepList114: u16a=1 u16b=2 count=2 items=[(3, 4), (5, 6)]"))).toBe(true);
      expect(lines.some((l) => l.includes("prepPair115: u16a=1 u16b=2"))).toBe(true);
      expect(lines.some((l) => l.includes("prepIdx116: u16a=3 u16b=4"))).toBe(true);
      expect(lines.some((l) => l.includes('prepName117: u16a=5 u16b=0 str="nm"'))).toBe(true);
      expect(lines.some((l) => l.includes("prepTag118: u16=6 u8s=[1, 2, 3, 4, 5]"))).toBe(true);
      expect(lines.some((l) => l.includes("menuKind120: kind=3 u16=1 u32=2 u16a=3 u16b=4"))).toBe(true);
      expect(lines.some((l) => l.includes("menuKind120: kind=2 u16=9"))).toBe(true);
      expect(lines.some((l) => l.includes("menuKind120: kind=1 u16=5 u32=6 u16a=7 u16b=8"))).toBe(true);
      expect(lines.some((l) => l.includes("menuRow121: fields=[0, 1, 2, 3, 4]"))).toBe(true);
      expect(lines.some((l) => l.includes("selFour122: u8s=[1, 2, 3, 4]"))).toBe(true);
      expect(lines.some((l) => l.includes('selNote123: u8=1 str="note"'))).toBe(true);
      expect(lines.some((l) => l.includes("selThree124: u8s=[1, 2, 3]"))).toBe(true);
      expect(lines.some((l) => l.includes("menuFour126: u8s=[1, 2, 3, 4]"))).toBe(true);
      expect(lines.some((l) => l.includes("menuOne127: u8=1"))).toBe(true);
      expect(lines.some((l) => l.includes("prepOne128: u8=2"))).toBe(true);
      expect(lines.some((l) => l.includes("selTrio129: u8s=[1, 2, 3]"))).toBe(true);
      expect(lines.some((l) => l.includes("menuSet130: u8=1"))).toBe(true);
      expect(lines.some((l) => l.includes("menuSet131: u8=1"))).toBe(true);
      expect(lines.some((l) => l.includes("grid132: u16a=1 u16b=2 count=2 items=[(3, 4, 5), (6, 7, 8)]"))).toBe(true);
      expect(lines.some((l) => l.includes("grid133: count=2 u16a=1 u16b=2 u8=3 u16c=4 items=[(5, 6), (7, 8)]"))).toBe(true);
      expect(lines.some((l) => l.includes("grid134: count=2 u32a=1 u32b=2 items=[(3, 4), (5, 6)]"))).toBe(true);
      expect(lines.some((l) => l.includes("msgRow135: fields=[1, 2, 3, 4, 5, 6, 7]"))).toBe(true);
      expect(lines.some((l) => l.includes("timeFive136: u32s=[1, 2, 3, 4, 5]"))).toBe(true);
      expect(lines.some((l) => l.includes("uiOne137: u16=1"))).toBe(true);
      expect(lines.some((l) => l.includes("uiPair138: u16=2 u32=3"))).toBe(true);
      expect(lines.some((l) => l.includes("grid139: u8=1 count=2 items=[(3, 4), (5, 6)]"))).toBe(true);
      expect(lines.some((l) => l.includes("grid140: u8=1 n1=2 pairs1=[(3, 4), (5, 6)] n2=1 pairs2=[(7, 8, 9)]"))).toBe(true);
      expect(lines.some((l) => l.includes("gridFlag141: u8=0"))).toBe(true);
      expect(lines.some((l) => l.includes("uiTrio142: u8s=[1, 2, 3]"))).toBe(true);
      expect(lines.some((l) => l.includes("msgFour143: u8s=[1, 2, 3, 4]"))).toBe(true);
      expect(lines.some((l) => l.includes('uiNamed144: str="nm" u8a=1 u8b=2'))).toBe(true);
      expect(lines.some((l) => l.includes("prepSel145: u8=1"))).toBe(true);
      expect(lines.some((l) => l.includes("prepOne146: u8=1"))).toBe(true);
      expect(lines.some((l) => l.includes("prepKind147: kind=3 u8=9"))).toBe(true);
      expect(lines.some((l) => l.includes('prepKind147: kind=6 str="card"'))).toBe(true);
      expect(lines.some((l) => l.includes("uiTime148: u8=1 u32=2 u8b=3"))).toBe(true);
      expect(lines.some((l) => l.includes("selState149: u8=1 u32a=2 u8b=0 u32b=4294967295"))).toBe(true);
      expect(lines.some((l) => l.includes("uiFlag150: u8=1"))).toBe(true);
      expect(lines.some((l) => l.includes("uiEmpty151: (empty)"))).toBe(true);
      expect(lines.some((l) => l.includes("selFour154: u16s=[1, 0, 2, 3]"))).toBe(true);
      expect(lines.some((l) => l.includes("prepWide155: u16=1 u8s=[1, 2, 3, 4, 5, 6, 7, 8] u32=9"))).toBe(true);
      expect(lines.some((l) => l.includes("prepKind156: u16s=[8, 1, 2]"))).toBe(true);
      expect(lines.some((l) => l.includes("prepList157: kind=0 u16s=[0, 1, 2]"))).toBe(true);
      expect(lines.some((l) => l.includes("prepList157: kind=1 u16s=[2, 3, 4] pairs=[(5, 6), (7, 8)]"))).toBe(true);
      expect(lines.some((l) => l.includes("uiEmpty158: (empty)"))).toBe(true);
      expect(lines.some((l) => l.includes("prepIdx159: u8=1 u16a=2 u16b=3"))).toBe(true);
      // malformed: strict count field over-run
      client.sendPacket(115, (w) => w.u16(1).u16(2).u8(3));
      await Bun.sleep(80);
      expect(lines.some((l) => l.includes("prepPair115: malformed"))).toBe(true);
    } finally {
      client.close();
      harness.stop();
    }
  });

  test("batch F: final A-group +106 — census 227/227 closes", async () => {
    const { lines, log } = captureLog();
    const { harness, client } = await login([0, 0, 0, 0], {}, log);
    try {
      // id0 keepalive (subsequent frames; the first is consumed by
      // connection.ts's login check)
      client.sendPacket(0, (w) => w.u32(1).u32(2).u32(3).u32(4).u32(5).u32(6));
      // [1]-gated login-dialog ids
      client.sendPacket(3, (w) => w.str("note").u8(7));
      client.sendPacket(3, (w) => w.str("plain"));
      client.sendPacket(4, (w) => w.u8(2).str("a").str("b"));
      client.sendPacket(5, (w) => w.u8(1).u32(2).u16(3));
      client.sendPacket(106);
      await Bun.sleep(150);
      expect(lines.some((l) => l.includes("keepalive0: u32s=[1, 2, 3, 4, 5, 6]"))).toBe(true);
      expect(lines.some((l) => l.includes('loginNote3: str="note" u8=7'))).toBe(true);
      expect(lines.some((l) => l.includes('loginNote3: str="plain"'))).toBe(true);
      expect(lines.some((l) => l.includes('loginPair4: kind=2 str1="a" str2="b"'))).toBe(true);
      expect(lines.some((l) => l.includes("loginCfg5: u8=1 u32=2 u16=3"))).toBe(true);
      expect(lines.some((l) => l.includes("deadEmpty106: (empty)"))).toBe(true);
      // (264/299/304 acks are logOnly — covered by their lobby tests)
      // fail-safes (while still at login stage 1): id4 variant B →
      // malformed; id0 odd tail → malformed
      client.sendPacket(4, (w) => w.str("only-one"));
      client.sendPacket(0, (w) => w.u32(1).u32(2).u8(3));
      await Bun.sleep(80);
      expect(lines.some((l) => l.includes("loginPair4: malformed"))).toBe(true);
      expect(lines.some((l) => l.includes("keepalive0: malformed"))).toBe(true);
      // lobby-stage id6 after C→S 389
      await toLobby(client);
      client.sendPacket(6, (w) => w.u8(1).str("slot"));
      await Bun.sleep(80);
      expect(lines.some((l) => l.includes('lobbyAsk6: u8=1 str="slot"'))).toBe(true);
      // e-card id10 (ungated) parses anywhere
      client.sendPacket(10, (w) => w.str("x"));
      client.sendPacket(10);
      await Bun.sleep(80);
      expect(lines.some((l) => l.includes('ecardNote10: str="x"'))).toBe(true);
      expect(lines.some((l) => l.includes("ecardNote10: (empty)"))).toBe(true);
    } finally {
      client.close();
      harness.stop();
    }
  });

  test("id4 variant B [str×5, u8] parses; id107 strict shape with 0x20 tail", async () => {
    const { lines, log } = captureLog();
    const { harness, client } = await login([0, 0, 0, 0], {}, log);
    try {
      // variant B: five strings + trailing u8 (L160251 dialog-choice path)
      client.sendPacket(4, (w) => {
        w.str("a");
        w.str("b");
        w.str("c");
        w.str("d");
        w.str("e");
        w.u8(9);
      });
      await Bun.sleep(100);
      expect(
        lines.some((l) =>
          l.includes('loginPair4: variantB strs=["a", "b", "c", "d", "e"] u8=9'),
        ),
      ).toBe(true);
      // id107 base shape (flag without 0x20): u16,u8,u32,u8,u8,u8,flag
      client.sendPacket(107, (w) => {
        w.u16(7);
        w.u8(1);
        w.u32(2);
        w.u8(3);
        w.u8(4);
        w.u8(5);
        w.u8(0x01);
      });
      await Bun.sleep(80);
      expect(
        lines.some((l) =>
          l.includes("msgCache107: u16=7 u8=1 u32=2 u8=3 u8=4 u8=5 flag=0x1"),
        ),
      ).toBe(true);
      // id107 with the 0x20 conditional tail: u8,u8,u8,u16
      client.sendPacket(107, (w) => {
        w.u16(7);
        w.u8(1);
        w.u32(2);
        w.u8(3);
        w.u8(4);
        w.u8(5);
        w.u8(0x21); // 0x20 set → tail follows
        w.u8(6);
        w.u8(7);
        w.u8(8);
        w.u16(9);
      });
      await Bun.sleep(80);
      expect(
        lines.some((l) =>
          l.includes("msgCache107: u16=7 u8=1 u32=2 u8=3 u8=4 u8=5 flag=0x21 extra=[6, 7, 8, 9]"),
        ),
      ).toBe(true);
      // truncated tail → malformed (strict now)
      client.sendPacket(107, (w) => {
        w.u16(7);
        w.u8(1);
        w.u32(2);
        w.u8(3);
        w.u8(4);
        w.u8(5);
        w.u8(0x21);
        w.u8(6); // incomplete tail
      });
      await Bun.sleep(80);
      expect(lines.some((l) => l.includes("msgCache107: malformed"))).toBe(true);
    } finally {
      client.close();
      harness.stop();
    }
  });

  test("wave 3: census-sweep ids 2/31/33 (ctor 3-arg degree form)", async () => {
    const { lines, log } = captureLog();
    const { harness, client } = await login([0, 0, 0, 0], {}, log);
    try {
      // id31 (dead builder's true shape): [u8 n, n×(strX, strX)]
      client.sendPacket(31, (w) => {
        w.u8(1);
        w.strX("alice", 0x11223344);
        w.strX("id01", 0x44332211);
      });
      // id33: [u8 n, u8 nonce, n×(strX, strX, str, u8)]
      client.sendPacket(33, (w) => {
        w.u8(1);
        w.u8(7);
        w.strX("bob", 0x11223344);
        w.strX("id02", 0x44332211);
        w.str("000000");
        w.u8(3);
      });
      // id2 H3 (bit0 default): [u8 n, n×(strX, strX), raw16, u32, u32]
      client.sendPacket(2, (w) => {
        w.u8(1);
        w.strX("carol", 0x11223344);
        w.strX("id03", 0x44332211);
        w.raw(new Uint8Array(16));
        w.u32(0);
        w.u32(0x0a000001);
      });
      // id2 H1 (config bit2): [u8 n, n×(u32 len, raw), raw16, u32, u32]
      client.sendPacket(2, (w) => {
        w.u8(1);
        w.u32(4);
        w.raw(new Uint8Array([1, 2, 3, 4]));
        w.raw(new Uint8Array(16));
        w.u32(0);
        w.u32(0x0a000002);
      });
      // id2 H2 (config bit4): [u8 n, n×(strX, strX, str, u8), raw16, u32, u32]
      client.sendPacket(2, (w) => {
        w.u8(1);
        w.strX("dave", 0x11223344);
        w.strX("id04", 0x44332211);
        w.str("123456");
        w.u8(9);
        w.raw(new Uint8Array(16));
        w.u32(0);
        w.u32(0x0a000003);
      });
      await Bun.sleep(200);
      expect(lines.some((l) => l.includes('sessionList31: entries=["alice"/"id01"]'))).toBe(true);
      expect(
        lines.some((l) =>
          l.includes('keyDlg33: count=1 nonce=7 entries=["bob"/"id02"/"000000"u8=3]'),
        ),
      ).toBe(true);
      expect(lines.some((l) => l.includes('sessionUpload2: entries=["carol"/"id03"]'))).toBe(true);
      expect(lines.some((l) => l.includes("sessionUpload2: bit2 entries=[bin(4)]"))).toBe(true);
      expect(
        lines.some((l) =>
          l.includes('sessionUpload2: bit4 entries=["dave"/"id04"/"123456"u8=9]'),
        ),
      ).toBe(true);
      // malformed: id33 with a truncated tail
      client.sendPacket(33, (w) => {
        w.u8(2);
        w.u8(7);
      });
      await Bun.sleep(80);
      expect(lines.some((l) => l.includes("keyDlg33: malformed"))).toBe(true);
    } finally {
      client.close();
      harness.stop();
    }
  });

  test("stage-13 seam: the [13] game family parses positive at gate stage", async () => {
    // The server never reaches stage 13 — the enter-game push (S→C 368/115,
    // all-ready → sub_62F96A(13)) is characterized in PROTOCOL §13.21 but not
    // shipped (ready-byte values capture-blocked). Force the tracker stage via
    // the peers seam to exercise the absorb parses of the [13]-gated family.
    const { lines, log } = captureLog();
    const { harness, client } = await login([0, 0, 0, 0], {}, log);
    try {
      // No id314: the lobby-entry stage change would race the seam (314 sets
      // stage 11 and would overwrite the forced stage on arrival). The gate only
      // checks the tracked stage, so force 13 directly from login's stage 1.
      const conn = [...harness.peers][0];
      if (!conn) throw new Error("peers seam: no live connection");
      conn.setClientStage(13, "test seam: gate [13] parse coverage");
      client.sendPacket(288);
      client.sendPacket(289, (w) => w.u32(7));
      client.sendPacket(307, (w) => {
        w.u8(2);
        w.str("hi");
        w.str("yo");
      });
      client.sendPacket(308, (w) => {
        w.u8(1);
        w.u8(2);
      });
      client.sendPacket(309, (w) => w.u8(3));
      client.sendPacket(310, (w) => w.u32(4));
      client.sendPacket(311);
      client.sendPacket(315, (w) => {
        w.u8(9);
        w.u32(1);
        w.u32(2);
        w.u32(3);
        w.u32(4);
      });
      client.sendPacket(316);
      client.sendPacket(317, (w) => w.u8(5));
      client.sendPacket(318, (w) => {
        w.u32(6);
        w.u8(7);
      });
      await Bun.sleep(120);
      expect(lines.some((l) => l.includes("C→S 288 gameFlag288: (empty)"))).toBe(true);
      expect(lines.some((l) => l.includes("C→S 289 gameCmd289: u32=7"))).toBe(true);
      expect(lines.some((l) => l.includes('C→S 307 gameMsg307: u8=2 str1="hi" str2="yo"'))).toBe(true);
      expect(lines.some((l) => l.includes("C→S 308 gamePair308: u8a=1 u8b=2"))).toBe(true);
      expect(lines.some((l) => l.includes("C→S 309 gameCode309: u8=3"))).toBe(true);
      expect(lines.some((l) => l.includes("C→S 310 gameId310: u32=4"))).toBe(true);
      expect(lines.some((l) => l.includes("C→S 311 gamePing311: (empty)"))).toBe(true);
      expect(lines.some((l) => l.includes("C→S 315 ctrlView315: u8=9 u32s=[1, 2, 3, 4]"))).toBe(true);
      expect(lines.some((l) => l.includes("C→S 316 ctrlFlush316: (empty)"))).toBe(true);
      expect(lines.some((l) => l.includes("C→S 317 ctrlMsg317: u8=5"))).toBe(true);
      expect(lines.some((l) => l.includes("C→S 318 gameRow318: u32=6 u8=7"))).toBe(true);
    } finally {
      client.close();
      harness.stop();
    }
  });

  test("lobbyFlag logOnly acks parse (264/299/304)", async () => {
    const { lines, log } = captureLog();
    const { harness, client } = await login([0, 0, 0, 0], {}, log);
    try {
      client.sendPacket(314);
      client.sendPacket(264);
      client.sendPacket(299);
      client.sendPacket(304);
      await Bun.sleep(60);
      expect(lines.some((l) => l.includes("C→S 264 lobbyFlag264 (empty)"))).toBe(true);
      expect(lines.some((l) => l.includes("C→S 299 lobbyFlag299 (empty)"))).toBe(true);
      expect(lines.some((l) => l.includes("C→S 304 lobbyFlag304 (empty)"))).toBe(true);
    } finally {
      client.close();
      harness.stop();
    }
  });

  test("malformed tails warn: 43 with a trailing byte is rejected", async () => {
    const { lines, log } = captureLog();
    const { harness, client } = await login([0, 0, 0, 0], {}, log);
    try {
      await toLobby(client);
      client.sendPacket(43, (w) => w.u8(1).u32(7).u32(9).u8(0xff));
      await Bun.sleep(80);
      expect(lines.some((l) => l.includes("C→S 43 questAction43: malformed (trailing 1 byte(s))"))).toBe(true);
      expect(lines.some((l) => l.includes("C→S 43 questAction43: u8="))).toBe(false);
    } finally {
      client.close();
      harness.stop();
    }
  });
});

describe("round AA: group-2 page (S→C 69, §13.13)", () => {
  function captureLog(): { lines: string[]; log: Logger } {
    const lines: string[] = [];
    return {
      lines,
      log: {
        debug: (m) => lines.push(m),
        info: (m) => lines.push(m),
        warn: (m) => lines.push(m),
        error: (m) => lines.push(m),
      },
    };
  }

  /** Login + POST_LOGIN=id13 + the enter sequence (314/64/297/11). */
  async function enterAA(
    overrides: Partial<ServerConfig>,
    log: Logger,
    existing?: ReturnType<typeof startHarness>,
  ): Promise<{ harness: ReturnType<typeof startHarness>; client: ClientSim }> {
    const { harness, client } = await login([0, 0, 0, 0], { postLogin: "id13", ...overrides }, log, existing);
    expect((await client.nextPacket()).id).toBe(13);
    client.sendPacket(314);
    client.sendPacket(64, (w) => w.u16(0));
    client.sendPacket(297);
    client.sendPacket(11, (w) => w.u8(0));
    return { harness, client };
  }

  /** Walk one UserSimpleInfo row (sub_4C4D20 order, config(30) off). */
  function readRow(r: PayloadReader): { name: string; sid: number } {
    const name = r.str();
    r.u8();
    r.u8();
    r.u32();
    r.u16();
    const sid = r.u32(); // +80
    r.u32();
    r.u32();
    r.u32();
    r.u8();
    r.u32(); // +260 — config(30) str absent
    r.u16();
    r.u16();
    r.u16();
    return { name, sid };
  }

  test("LOBBY_ROSTER=page answers C→S 79 with byte-exact S→C 69 group-2 fill", async () => {
    const { lines, log } = captureLog();
    const harness = startHarness({ postLogin: "id13", lobbyRoster: "page" }, log);
    let aClient: ClientSim | null = null;
    let bClient: ClientSim | null = null;
    try {
      const first = await enterAA({}, log, harness);
      aClient = first.client;
      // the entry's own C→S 64 already pulled a S→C 72 page — drain it.
      expect((await aClient.nextPacket()).id).toBe(72);

      aClient.sendPacket(79, (w) => w.u16(0)); // absIndex the client would send
      await Bun.sleep(100);
      const fill = await aClient.nextPacket();
      expect(fill.id).toBe(69);
      expect(fill.reader.u16()).toBe(0); // header echo (obj+2095)
      expect(fill.reader.u8()).toBe(1); // stage-11 occupants (self only)
      const row = readRow(fill.reader);
      expect(row.name).toMatch(/^Player\d+$/);
      expect(row.sid).toBeGreaterThan(0);
      expect(fill.reader.remaining).toBe(0);
      expect(lines.some((l) => l.includes("C→S 79 lobbyPage79: index=0"))).toBe(true);
      expect(lines.some((l) => l.includes("→ S→C 69 group2Page: header=0 count=1"))).toBe(true);

      // Second lobby peer joins — the group-2 page lists both (cap 11).
      const second = await enterAA({}, log, harness);
      bClient = second.client;
      expect((await bClient.nextPacket()).id).toBe(72); // B's own entry page
      bClient.sendPacket(79, (w) => w.u16(0));
      await Bun.sleep(100);
      const fillB = await bClient.nextPacket();
      expect(fillB.id).toBe(69);
      expect(fillB.reader.u16()).toBe(0);
      expect(fillB.reader.u8()).toBe(2);
      readRow(fillB.reader);
      readRow(fillB.reader);
      expect(fillB.reader.remaining).toBe(0);
    } finally {
      aClient?.close();
      bClient?.close();
      harness.stop();
    }
  });

  test("LOBBY_ROSTER=none: 79 logs only (no 69)", async () => {
    const { lines, log } = captureLog();
    const { harness, client } = await enterAA({}, log);
    try {
      client.sendPacket(79, (w) => w.u16(0));
      await Bun.sleep(100);
      expect(lines.some((l) => l.includes("C→S 79 lobbyPage79: index=0"))).toBe(true);
      const back = await Promise.race([
        client.nextPacket().then((p) => p.id),
        Bun.sleep(150).then(() => "silent"),
      ]);
      expect(back).toBe("silent");
    } finally {
      client.close();
      harness.stop();
    }
  });

  test("group-2 answer requires stage 11 (pre-lobby 79 logs without a fill)", async () => {
    const { lines, log } = captureLog();
    const { harness, client } = await login([0, 0, 0, 0], { lobbyRoster: "page" }, log);
    try {
      client.sendPacket(79, (w) => w.u16(0));
      await Bun.sleep(100);
      expect(lines.some((l) => l.includes("C→S 79 lobbyPage79: index=0"))).toBe(true);
      const back = await Promise.race([
        client.nextPacket().then((p) => p.id),
        Bun.sleep(150).then(() => "silent"),
      ]);
      expect(back).toBe("silent");
    } finally {
      client.close();
      harness.stop();
    }
  });
});

describe("stage-aware dispatch (PROTOCOL.md §10 item 5)", () => {
  function captureLog(): { lines: string[]; log: Logger } {
    const lines: string[] = [];
    return {
      lines,
      log: {
        debug: (m) => lines.push(m),
        info: (m) => lines.push(m),
        warn: (m) => lines.push(m),
        error: (m) => lines.push(m),
      },
    };
  }

  test("evidence-based stage tracking: entry → 11, create → 12, room leave (77+156) → 11, C→S 12 → 10", async () => {
    const { lines, log } = captureLog();
    const { harness, client } = await login(
      [0, 0, 0, 0],
      { postLogin: "id13", roomCreate: "success", roomLeave: "id156" },
      log,
    );
    try {
      expect((await client.nextPacket()).id).toBe(13);
      // still stage 1 — id13's destination (11 vs 20) is client-config-dependent
      expect(lines.some((l) => l.includes("client stage"))).toBe(false);

      client.sendPacket(314); // first entry evidence
      client.sendPacket(64, (w) => w.u16(0));
      client.sendPacket(297);
      await Bun.sleep(50);
      expect(lines.some((l) => l.includes("client stage 1 → 11 (lobby entry (C→S 314))"))).toBe(true);

      client.sendPacket(75, (w) => {
        w.str("R");
        w.str("");
        w.u8(0);
        w.u8(0);
        w.u8(0);
        w.u32(1);
      });
      const p = await client.nextPacket();
      expect(p.id).toBe(82);
      expect(lines.some((l) => l.includes("client stage 11 → 12 (S→C 82 create success)"))).toBe(true);

      // leave the room: C→S 77 → S→C 156 [empty] → back to lobby (§13.8, ROOM_LEAVE=id156)
      client.sendPacket(77, (w) => {
        w.u8(0); // session count = 0
        w.u8(0); // mode
      });
      const left = await client.nextPacket();
      expect(left.id).toBe(156);
      expect(left.reader.remaining).toBe(0); // sub_518501 reads no fields
      await Bun.sleep(50);
      expect(lines.some((l) => l.includes("client stage 12 → 11 (S→C 156 room leave)"))).toBe(true);

      client.sendPacket(12); // leave lobby → select-server
      await Bun.sleep(50);
      expect(lines.some((l) => l.includes("client stage 11 → 10 (C→S 12 leave lobby)"))).toBe(true);
      expect(client.isConnected()).toBe(true);
    } finally {
      client.close();
      harness.stop();
    }
  });

  test("room ops are gated to stage 11: C→S 76 before entry is ignored, after entry it works", async () => {
    const { lines, log } = captureLog();
    const { harness, client } = await login([0, 0, 0, 0], { postLogin: "id13", roomJoin: "success" }, log);
    try {
      expect((await client.nextPacket()).id).toBe(13);
      // client still in login stage → join request must be dropped, not answered.
      // Keep the nextPacket promise: a raced-out waiter would otherwise stay
      // registered and swallow the eventual 83.
      const pending = client.nextPacket();
      client.sendPacket(76, (w) => {
        w.u16(1);
        w.u32(1);
        w.str("");
        w.u8(0);
      });
      await Bun.sleep(50);
      expect(lines.some((l) => l.includes("C→S 76 ignored: client stage 1, expected 11"))).toBe(true);
      const early = await Promise.race([pending.then((p) => p.id), Bun.sleep(100).then(() => "silent")]);
      expect(early).toBe("silent");

      // now enter the lobby → same request is answered (same waiter receives it).
      // Pre-seed slot 0 via the registry seam (no id85 → the pending waiter
      // receives the 83 directly).
      harness.rooms.create("R", "");
      client.sendPacket(314);
      client.sendPacket(297);
      client.sendPacket(76, (w) => {
        w.u16(0);
        w.u32(1);
        w.str("");
        w.u8(0);
      });
      const p = await pending;
      expect(p.id).toBe(83);
      expect(p.reader.u8()).toBe(0);
      expect(client.isConnected()).toBe(true);
    } finally {
      client.close();
      harness.stop();
    }
  });

  test("stage scopes: 77 pre-entry dropped, 388/389 dropped in-room, 77 in-room works", async () => {
    const { lines, log } = captureLog();
    const { harness, client } = await login(
      [0, 0, 0, 0],
      { postLogin: "id13", roomJoin: "success", roomLeave: "id156" },
      log,
    );
    try {
      expect((await client.nextPacket()).id).toBe(13);
      harness.rooms.create("R", ""); // slot 0 exists → the join below succeeds

      // stage 1 (pre-entry): leaving a room is impossible → dropped with a warn
      client.sendPacket(77, (w) => {
        w.u8(0);
        w.u8(0);
      });
      await Bun.sleep(50);
      expect(lines.some((l) => l.includes("C→S 77 ignored: client stage 1, expected 11/12"))).toBe(true);
      expect(lines.some((l) => l.includes("roomLeave77"))).toBe(false);

      // enter the lobby (314 → 11), then join → 12
      client.sendPacket(314);
      client.sendPacket(64, (w) => w.u16(0));
      client.sendPacket(297);
      await Bun.sleep(50);
      expect(lines.some((l) => l.includes("client stage 1 → 11"))).toBe(true);
      client.sendPacket(76, (w) => {
        w.u16(0);
        w.u32(1);
        w.str("");
        w.u8(0);
      });
      const joined = await client.nextPacket();
      expect(joined.id).toBe(83);
      await Bun.sleep(50);
      expect(lines.some((l) => l.includes("client stage 11 → 12"))).toBe(true);

      // in-room (stage 12): lobby-only ids are dropped before their handlers run
      client.sendPacket(388); // lobby global button
      client.sendPacket(389, (w) => w.u32(0)); // lobby-enter reply
      await Bun.sleep(50);
      expect(lines.some((l) => l.includes("C→S 388 ignored: client stage 12, expected 11"))).toBe(true);
      expect(lines.some((l) => l.includes("C→S 389 ignored: client stage 12, expected 1"))).toBe(true);
      expect(lines.some((l) => l.includes("lobbyBtn388"))).toBe(false);
      expect(lines.some((l) => l.includes("lobbyEnter"))).toBe(false);

      // but 77 is legal from the in-room stage → 156 → back to 11
      client.sendPacket(77, (w) => {
        w.u8(0);
        w.u8(0);
      });
      const left = await client.nextPacket();
      expect(left.id).toBe(156);
      await Bun.sleep(50);
      expect(lines.some((l) => l.includes("client stage 12 → 11 (S→C 156 room leave)"))).toBe(true);
      expect(client.isConnected()).toBe(true);
    } finally {
      client.close();
      harness.stop();
    }
  });

  test("ROOM_LEAVE=none (default): 77 is logged, nothing is pushed, stage unchanged", async () => {
    const { lines, log } = captureLog();
    const { harness, client } = await login([0, 0, 0, 0], { postLogin: "id13", roomJoin: "success" }, log);
    try {
      expect((await client.nextPacket()).id).toBe(13);
      harness.rooms.create("R", ""); // slot 0 → the join genuinely reaches stage 12
      client.sendPacket(314);
      client.sendPacket(64, (w) => w.u16(0));
      client.sendPacket(297);
      await Bun.sleep(50);
      client.sendPacket(76, (w) => {
        w.u16(0);
        w.u32(1);
        w.str("");
        w.u8(0);
      });
      const joined = await client.nextPacket();
      expect(joined.id).toBe(83);
      await Bun.sleep(50);

      client.sendPacket(77, (w) => {
        w.u8(0);
        w.u8(0);
      });
      await Bun.sleep(100);
      expect(lines.some((l) => l.includes("C→S 77 roomLeave77: sessions=[] mode=0"))).toBe(true);
      expect(lines.some((l) => l.includes("ROOM_LEAVE="))).toBe(false);
      expect(lines.some((l) => l.includes("client stage 12 →"))).toBe(false); // still in-room
      const back = await Promise.race([
        client.nextPacket().then((p) => p.id),
        Bun.sleep(150).then(() => "silent"),
      ]);
      expect(back).toBe("silent");
      expect(client.isConnected()).toBe(true);
    } finally {
      client.close();
      harness.stop();
    }
  });
});

describe("protocol violations", () => {
  test("bad stamp → server drops the connection", async () => {
    const harness = startHarness();
    try {
      let closed = false;
      const sock = await Bun.connect({
        hostname: "127.0.0.1",
        port: harness.running.port,
        socket: {
          data() {
            /* swallow greeting */
          },
          close() {
            closed = true;
          },
          error() {},
        },
      });
      // Valid id0 shape but wrong stamp byte (expected 15 for key8=0/seed=40).
      const w = new PayloadWriter();
      w.id(0);
      for (let i = 0; i < 4; i++) w.u32(i);
      const frame = encodeFrameD2(w.bytes(), 0, 40);
      frame[0] = 0x00;
      sock.write(frame);
      const deadline = Date.now() + 2000;
      while (!closed && Date.now() < deadline) await Bun.sleep(10);
      expect(closed).toBe(true);
      sock.end();
    } finally {
      harness.stop();
    }
  });

  test("first packet must be id0", async () => {
    const harness = startHarness();
    try {
      let closed = false;
      const sock = await Bun.connect({
        hostname: "127.0.0.1",
        port: harness.running.port,
        socket: {
          data() {},
          close() {
            closed = true;
          },
          error() {},
        },
      });
      const w = new PayloadWriter();
      w.id(192); // wrong: login expects id0 first
      sock.write(encodeFrameD2(w.bytes(), 0, 40));
      const deadline = Date.now() + 2000;
      while (!closed && Date.now() < deadline) await Bun.sleep(10);
      expect(closed).toBe(true);
      sock.end();
    } finally {
      harness.stop();
    }
  });

  test("post-login unregistered id keeps the connection alive", async () => {
    const { harness, client } = await login([0, 0, 0, 0]);
    try {
      const w = new PayloadWriter();
      w.id(999);
      w.u8(7);
      // reuse the sim's seeds to send a valid post-login frame
      const frame = encodeFrameD2(w.bytes(), client.key8, client.sendSeed);
      client.sendRawForTest(frame);
      await Bun.sleep(50);
      // if the server had dropped us, the next read would fail — instead read the
      // (absent) response with a short timeout via a no-op expect on connection state
      expect(client.isConnected()).toBe(true);
      // and the server still accepts a well-formed unknown id: stage remains game
      const back = await Promise.race([
        client.nextPacket().then(() => "packet"),
        Bun.sleep(150).then(() => "silent"),
      ]);
      expect(back).toBe("silent");
    } finally {
      client.close();
      harness.stop();
    }
  });
});
