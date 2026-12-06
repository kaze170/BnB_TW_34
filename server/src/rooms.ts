/**
 * Room registry — minimal server-side room state (PROTOCOL.md §13.7/§13.10).
 *
 * The client's lobby keeps a slot vector of 560 entries (0..559; 1049 in
 * ladder mode) where slot index ≡ roomNo (§13.10: entries are initialized
 * `roomNo=i`, and id85 fills slot i — the join request echoes roomNo = the
 * slot the client clicked). This registry mirrors that vector server-side:
 *
 *   - `create`  allocates the lowest free slot + a monotonic sessionId
 *               (C→S 75 / ROOM_CREATE=success)
 *   - `seed`    fills the first slots for ROOM_LIST=single|multi on the
 *               first lobby entry (C→S 11, when the vector has been sized)
 *   - `vacate`  drops a connection's membership; the room is deleted when
 *               its last member leaves (C→S 77 with ROOM_LEAVE=id156, or a
 *               disconnect) and returns `{ room, deleted }` so callers can
 *               broadcast the evidenced slot updates — id88 mask 0x004 on a
 *               surviving count move, id89 (sid-guarded clear) on deletion
 *               (round E, all gated by ROOM_LIST≠none)
 *
 * Deliberate limits (documented in server/README.md "Not yet implemented"):
 * no id87 full-update trigger (none evidenced — 85 covers full updates); no
 * id88 mask bits beyond member count (name/password/locked lack an evidenced
 * server trigger). Round K: rooms carry the create strategy (shape-detected
 * from C→S 75, protocol/create75.ts) — it selects the82/83/84/86 layouts.
 */

import type { Connection } from "./net/connection.ts";

/**
 * Lobby strategy that created a room — detected from the C→S 75 shape
 * (protocol/create75.ts) and stored per room (round K, §13.10).
 */
export type RoomStrategy = "normal" | "ladder" | "mission" | "tournament" | "exchange";

export interface Room {
  /** Wire slot index — also the roomNo clients join with (§13.10). */
  slot: number;
  /** Monotonic per-registry session id (never reused). */
  sessionId: number;
  name: string;
  /** "" = open room (id85 has-password flag 0 → client shows no dialog). */
  password: string;
  /** Connections currently in the room (creator on create, joiners on join). */
  members: Set<Connection>;
  /**
   * Member capacity (id85 +39 / id88 bit0x10) — the joinable predicate is
   * members(+33) < capacity(+39) ∧ locked(+27)==0 (sub_4E3AC9, L202445).
   * Server-side policy: the client binary never sets or reveals a value.
   */
  capacity: number;
  /**
   * Lobby strategy that created the room (C→S 75 shape detection, round K,
   * §13.10) — selects the82/83/84/86 reply layouts: exchange → flag-led 82
   * (stage 16/17), ladder/tournament → 3-field 82 / tail-only 83, mission →
   * Normal-shaped. Default "normal" (SERVER_LIST=self writes .ssd flag 0).
   */
  strategy: RoomStrategy;
  /** Exchange rooms only: the create flag (0/1) echoed into join replies. */
  exchangeFlag: number;
}

/** Client slot-vector size for normal mode (§13.10). */
export const MAX_ROOMS = 560;

/** Reference-server room capacity (server policy — not client-evidenced). */
export const DEFAULT_CAPACITY = 8;

export class RoomRegistry {
  private readonly rooms = new Map<number, Room>();
  private nextSessionId = 1;
  private readonly max: number;

  constructor(max: number = MAX_ROOMS) {
    this.max = max;
  }

  get size(): number {
    return this.rooms.size;
  }

  get(slot: number): Room | undefined {
    return this.rooms.get(slot);
  }

  /** All rooms sorted by slot (entry-push order). */
  list(): Room[] {
    return [...this.rooms.values()].sort((a, b) => a.slot - b.slot);
  }

  /**
   * Quick-join target (C→S 77 any mode → S→C 84, §13.11): the lowest **empty,
   * password-less** room — empty matches the client's CantFindEmptyRoom error
   * semantics; password-less because quick-join carries no password (server
   * policy, not client-evidenced). null → 84 [u8 2].
   */
  findQuickJoin(): Room | null {
    return this.list().find((r) => r.members.size === 0 && r.password === "") ?? null;
  }

  /**
   * The room this connection is a member of (round R): source of the
   * inviter's `roomNo`/`sessionId`/`password` for the C→S 21 → S→C 24
   * invite relay (PROTOCOL.md §13.4/§13.13). null → no relay.
   */
  findByMember(conn: Connection): Room | null {
    return this.list().find((r) => r.members.has(conn)) ?? null;
  }

  /** Allocate the lowest free slot; null when the vector is full (→ 82/83 [u8 2]). */
  create(name: string, password: string, strategy: RoomStrategy = "normal", exchangeFlag = 0): Room | null {
    let slot = -1;
    for (let i = 0; i < this.max; i++) {
      if (!this.rooms.has(i)) {
        slot = i;
        break;
      }
    }
    if (slot < 0) return null;
    return this.createAt(slot, name, password, strategy, exchangeFlag);
  }

  /**
   * ROOM_LIST seeding on lobby entry: fill missing slots below the mode's
   * target count — single = 1 room named `${base}`, multi = 3 rooms named
   * `${base} ${slot}` (fresh registry → "base 0/1/2", matching §13.7).
   * Idempotent: existing (created) rooms keep their own names.
   */
  seed(mode: "single" | "multi", base: string): void {
    const target = mode === "single" ? 1 : 3;
    for (let slot = 0; slot < target; slot++) {
      if (this.rooms.has(slot)) continue;
      const name = mode === "multi" ? `${base} ${slot}` : base;
      this.createAt(slot, name, "");
    }
  }

  /**
   * Remove a connection from its room; delete the room when empty.
   * Called on ROOM_LEAVE=id156 and on disconnect (server close hook).
   */
  /**
   * Remove a connection from its room. Returns what changed so callers can
   * broadcast the evidenced slot updates (§13.7): `{ room, deleted: false }`
   * → member count moved (id88 bit0x004); `{ room, deleted: true }` → the
   * room is gone (id89 sid-guarded clear). null = connection was in no room.
   */
  vacate(conn: Connection): { room: Room; deleted: boolean } | null {
    const slot = conn.inRoomSlot;
    if (slot === null) return null;
    conn.inRoomSlot = null;
    const room = this.rooms.get(slot);
    if (!room) return null;
    room.members.delete(conn);
    if (room.members.size === 0) {
      this.rooms.delete(slot);
      return { room, deleted: true };
    }
    return { room, deleted: false };
  }

  private createAt(
    slot: number,
    name: string,
    password: string,
    strategy: RoomStrategy = "normal",
    exchangeFlag = 0,
  ): Room {
    const room: Room = {
      slot,
      sessionId: this.nextSessionId++,
      name,
      password,
      members: new Set(),
      capacity: DEFAULT_CAPACITY,
      strategy,
      exchangeFlag,
    };
    this.rooms.set(slot, room);
    return room;
  }
}
