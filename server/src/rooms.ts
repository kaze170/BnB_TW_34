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
 *               disconnect)
 *
 * Deliberate limits (documented in server/README.md "Not yet implemented"):
 * no 87/89 slot-update push on delete (builders await an evidenced trigger,
 * scope decision) — peer room lists go stale until their next entry; no
 * quick-join / non-Normal strategy layouts.
 */

import type { Connection } from "./net/connection.ts";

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
}

/** Client slot-vector size for normal mode (§13.10). */
export const MAX_ROOMS = 560;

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

  /** Allocate the lowest free slot; null when the vector is full (→ 82/83 [u8 2]). */
  create(name: string, password: string): Room | null {
    let slot = -1;
    for (let i = 0; i < this.max; i++) {
      if (!this.rooms.has(i)) {
        slot = i;
        break;
      }
    }
    if (slot < 0) return null;
    return this.createAt(slot, name, password);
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
  vacate(conn: Connection): void {
    const slot = conn.inRoomSlot;
    if (slot === null) return;
    conn.inRoomSlot = null;
    const room = this.rooms.get(slot);
    if (!room) return;
    room.members.delete(conn);
    if (room.members.size === 0) this.rooms.delete(slot);
  }

  private createAt(slot: number, name: string, password: string): Room {
    const room: Room = {
      slot,
      sessionId: this.nextSessionId++,
      name,
      password,
      members: new Set(),
    };
    this.rooms.set(slot, room);
    return room;
  }
}
