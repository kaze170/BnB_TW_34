/** RoomRegistry unit tests — allocation, seeding, membership (PROTOCOL.md §13.7/§13.10). */
import { describe, expect, test } from "bun:test";
import { RoomRegistry } from "../src/rooms.ts";
import type { Connection } from "../src/net/connection.ts";

/** Minimal stand-in — vacate only touches inRoomSlot + Set membership. */
function fakeConn(slot: number | null): Connection {
  return { inRoomSlot: slot } as Connection;
}

describe("RoomRegistry", () => {
  test("create allocates the lowest free slot with monotonic sessionIds", () => {
    const r = new RoomRegistry();
    const a = r.create("A", "");
    const b = r.create("B", "pw");
    expect(a).toMatchObject({ slot: 0, sessionId: 1, name: "A", password: "" });
    expect(b).toMatchObject({ slot: 1, sessionId: 2, name: "B", password: "pw" });
    expect(r.size).toBe(2);
    expect(r.list().map((x) => x.slot)).toEqual([0, 1]);
  });

  test("vacate deletes an empty room; sessionId is never reused", () => {
    const r = new RoomRegistry();
    const room = r.create("A", "")!;
    const conn = fakeConn(0);
    room.members.add(conn);
    r.vacate(conn);
    expect(r.get(0)).toBeUndefined();
    expect(r.size).toBe(0);
    // next create reuses slot 0 but keeps the sessionId monotonic
    const again = r.create("C", "");
    expect(again).toMatchObject({ slot: 0, sessionId: 2 });
    // vacating a connection that is in no room is a no-op
    r.vacate(fakeConn(null));
    expect(r.size).toBe(1);
  });

  test("vacate keeps a room while other members remain", () => {
    const r = new RoomRegistry();
    const room = r.create("A", "")!;
    const a = fakeConn(0);
    const b = fakeConn(0);
    room.members.add(a);
    room.members.add(b);
    r.vacate(a);
    expect(r.get(0)).toBeDefined();
    expect(r.get(0)!.members.size).toBe(1);
    r.vacate(b);
    expect(r.get(0)).toBeUndefined();
  });

  test("seed: single = 1 room named base; multi = 3 rooms named `${base} ${slot}`; idempotent", () => {
    const r = new RoomRegistry();
    r.seed("single", "Lobby");
    expect(r.list()).toMatchObject([{ slot: 0, name: "Lobby", password: "" }]);
    // second seed is a no-op for existing slots
    r.seed("single", "Other");
    expect(r.list()).toHaveLength(1);
    expect(r.list()[0]!.name).toBe("Lobby");

    const m = new RoomRegistry();
    m.seed("multi", "Arena");
    expect(m.list().map((x) => [x.slot, x.sessionId, x.name])).toEqual([
      [0, 1, "Arena 0"],
      [1, 2, "Arena 1"],
      [2, 3, "Arena 2"],
    ]);
    // a created room at slot 0 keeps its name when multi seeds around it
    const mixed = new RoomRegistry();
    mixed.create("Mine", "x");
    mixed.seed("multi", "Arena");
    expect(mixed.list().map((x) => x.name)).toEqual(["Mine", "Arena 1", "Arena 2"]);
  });

  test("capacity: create returns null once the vector is full", () => {
    const r = new RoomRegistry(2);
    expect(r.create("A", "")).not.toBeNull();
    expect(r.create("B", "")).not.toBeNull();
    expect(r.create("C", "")).toBeNull();
    expect(r.size).toBe(2);
  });
});
