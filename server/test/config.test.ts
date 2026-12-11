/**
 * Env-config validation (round X — closes the audit's "env rejection paths
 * untested" gap; PROTOCOL.md §10 / server/README knob table).
 *
 * `loadConfig()` reads `process.env` directly, so every test saves and
 * restores the 29 knob keys it touches — order-independent and safe for the
 * shared bun-test process.
 */
import { describe, expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { loadConfig } from "../src/config.ts";

/** Every env key loadConfig reads (must stay 1:1 with the README knob table). */
const KNOB_KEYS = [
  "HOST",
  "PORT",
  "CHANNEL",
  "KEY",
  "ROW",
  "NAME",
  "SEND_ID67",
  "SERVER_LIST",
  "PREPARE_CLEAR",
  "POST_LOGIN",
  "POST_LOBBY",
  "ROOM_JOIN",
  "ROOM_CREATE",
  "ROOM_LIST",
  "ROOM_NAME",
  "ROOM_LEAVE",
  "ROOM_QUICKJOIN",
  "ROOM_DETAIL",
  "LOBBY_ROSTER",
  "ROSTER_GROUP3",
  "CONFIG_30",
  "PROFILE_73",
  "LOBBY_STATE",
  "ROOM_INVITE",
  "CHANNEL_TABLE",
  "SQUARE_ENTRY",
  "SQUARE_AUTOJOIN_REPLY",
  "SQUARE_JOIN",
  "UDP_LISTEN",
  "ID0_TIMEOUT_MS",
  "ADVERTISED_HOST",
  "DB_PATH",
  "LOG_LEVEL",
] as const;

function saveEnv(keys: readonly string[]): () => void {
  const saved = new Map<string, string | undefined>();
  for (const k of keys) saved.set(k, process.env[k]);
  return () => {
    for (const [k, v] of saved) {
      if (v === undefined) delete process.env[k];
      else process.env[k] = v;
    }
  };
}

/** Clear every knob key, apply the given overrides, run fn, restore. */
function withEnv(overrides: Record<string, string>, fn: () => void): void {
  const restore = saveEnv(KNOB_KEYS);
  try {
    for (const k of KNOB_KEYS) delete process.env[k];
    for (const [k, v] of Object.entries(overrides)) process.env[k] = v;
    fn();
  } finally {
    restore();
  }
}

describe("config validation (round X)", () => {
  test("defaults: the full 33-knob object with no env set", () => {
    withEnv({}, () => {
      expect(loadConfig()).toEqual({
        host: "0.0.0.0",
        port: 3838,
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
        dbPath: "data/bnb.sqlite",
        logLevel: "info",
      });
    });
  });

  // Every enum knob's exact rejection message (config.ts throw sites).
  const ENUMS: Array<[string, string, string]> = [
    ["SEND_ID67", "sometimes", "SEND_ID67 must be auto|true|false, got sometimes"],
    ["SERVER_LIST", "both", "SERVER_LIST must be noop|self"],
    ["POST_LOGIN", "id999", "POST_LOGIN must be none|id13|id381"],
    ["POST_LOBBY", "id73x", "POST_LOBBY must be none|id73"],
    ["ROOM_JOIN", "maybe", "ROOM_JOIN must be none|success|fail"],
    ["ROOM_CREATE", "maybe", "ROOM_CREATE must be none|success|fail"],
    ["PREPARE_CLEAR", "280x", "PREPARE_CLEAR must be none|280"],
    ["ROOM_LIST", "double", "ROOM_LIST must be none|single|multi"],
    ["ROOM_LEAVE", "id77", "ROOM_LEAVE must be none|id156"],
    ["ROOM_QUICKJOIN", "maybe", "ROOM_QUICKJOIN must be none|success|fail"],
    ["ROOM_DETAIL", "maybe", "ROOM_DETAIL must be none|success|fail"],
    ["LOBBY_ROSTER", "push2", "LOBBY_ROSTER must be none|page|push"],
    ["ROSTER_GROUP3", "push2", "ROSTER_GROUP3 must be none|push"],
    ["CONFIG_30", "maybe", "CONFIG_30 must be off|on"],
    ["PROFILE_73", "full", "PROFILE_73 must be none|auto"],
    ["LOBBY_STATE", "id79", "LOBBY_STATE must be none|id78"],
    ["ROOM_INVITE", "broadcast", "ROOM_INVITE must be none|relay"],
    ["CHANNEL_TABLE", "id80", "CHANNEL_TABLE must be none|id79|id10"],
    ["SQUARE_ENTRY", "id101", "SQUARE_ENTRY must be none|id100"],
    ["SQUARE_AUTOJOIN_REPLY", "always", "SQUARE_AUTOJOIN_REPLY must be none|375|376"],
    ["SQUARE_JOIN", "always", "SQUARE_JOIN must be none|push"],
    ["UDP_LISTEN", "maybe", "UDP_LISTEN must be none|auto"],
    ["LOG_LEVEL", "verbose", "bad LOG_LEVEL"],
  ];
  for (const [key, bad, message] of ENUMS) {
    test(`${key}="${bad}" throws with the documented message`, () => {
      withEnv({ [key]: bad }, () => {
        expect(() => loadConfig()).toThrow(message);
      });
    });
  }

  test("integer and range knobs reject bad input", () => {
    withEnv({ ROW: "16" }, () => expect(() => loadConfig()).toThrow("ROW must be 0..15"));
    withEnv({ ROW: "-1" }, () => expect(() => loadConfig()).toThrow("ROW must be 0..15"));
    withEnv({ ROW: "abc" }, () => expect(() => loadConfig()).toThrow("env ROW must be an integer, got abc"));
    withEnv({ PORT: "abc" }, () => expect(() => loadConfig()).toThrow("env PORT must be an integer, got abc"));
    withEnv({ CHANNEL: "3.5" }, () => expect(() => loadConfig()).toThrow("env CHANNEL must be an integer, got 3.5"));
    withEnv({ KEY: "abc" }, () => expect(() => loadConfig()).toThrow("env KEY must be an integer, got abc"));
    withEnv({ ID0_TIMEOUT_MS: "-1" }, () => expect(() => loadConfig()).toThrow("ID0_TIMEOUT_MS must be >= 0"));
    withEnv({ ID0_TIMEOUT_MS: "abc" }, () => expect(() => loadConfig()).toThrow("env ID0_TIMEOUT_MS must be an integer, got abc"));
  });

  test("valid edge values parse", () => {
    withEnv({ CHANNEL_TABLE: "id79" }, () => expect(loadConfig().channelTable).toBe("id79"));
    withEnv({ CHANNEL_TABLE: "id10" }, () => expect(loadConfig().channelTable).toBe("id10"));
    withEnv({ SQUARE_ENTRY: "id100" }, () => expect(loadConfig().squareEntry).toBe("id100"));
    withEnv({ SQUARE_AUTOJOIN_REPLY: "376" }, () => expect(loadConfig().squareAutoJoinReply).toBe("376"));
    withEnv({ SQUARE_AUTOJOIN_REPLY: "375" }, () => expect(loadConfig().squareAutoJoinReply).toBe("375"));
    withEnv({ SQUARE_JOIN: "push" }, () => expect(loadConfig().squareJoin).toBe("push"));
    withEnv({ UDP_LISTEN: "auto" }, () => expect(loadConfig().udpListen).toBe("auto"));
    withEnv({ LOBBY_ROSTER: "push" }, () => expect(loadConfig().lobbyRoster).toBe("push"));
    withEnv({ ROSTER_GROUP3: "push" }, () => expect(loadConfig().rosterGroup3).toBe("push"));
    withEnv({ CONFIG_30: "on" }, () => expect(loadConfig().config30).toBe("on"));
    withEnv({ SEND_ID67: "true" }, () => expect(loadConfig().sendId67).toBe(true));
    withEnv({ SEND_ID67: "false" }, () => expect(loadConfig().sendId67).toBe(false));
    withEnv({ SEND_ID67: "1" }, () => expect(loadConfig().sendId67).toBe(true));
    withEnv({ SEND_ID67: "0" }, () => expect(loadConfig().sendId67).toBe(false));
    withEnv({ ROW: "15" }, () => expect(loadConfig().row).toBe(15));
    withEnv({ ID0_TIMEOUT_MS: "0" }, () => expect(loadConfig().id0TimeoutMs).toBe(0));
    withEnv({ LOG_LEVEL: "debug" }, () => expect(loadConfig().logLevel).toBe("debug"));
    withEnv({ KEY: "4294967295" }, () => expect(loadConfig().key).toBe(4294967295 >>> 0));
  });

  test("empty string falls back to the default (envStr semantics)", () => {
    withEnv({ CHANNEL_TABLE: "", ROOM_LIST: "", PORT: "" }, () => {
      const c = loadConfig();
      expect(c.channelTable).toBe("none");
      expect(c.roomList).toBe("none");
      expect(c.port).toBe(3838);
    });
  });

  test("KNOB_KEYS stays 1:1 with the README knob table (33)", () => {
    expect(KNOB_KEYS).toHaveLength(33);
    const rows = readFileSync(new URL("../README.md", import.meta.url), "utf8")
      .split("\n")
      .filter((l: string) => l.startsWith("| `"));
    const tableKeys = rows.map((l: string) => l.split("`")[1]);
    expect(tableKeys.sort()).toEqual([...KNOB_KEYS].sort());
  });
});
