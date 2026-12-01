import {
  type ActorSequence,
  bytesEqual,
  type ControlRecordId,
  type DataEpoch,
  type DataUnitId,
  type Hash32,
  LfcpError,
  type PrincipalId,
  type ResourceId,
  toHex,
} from "@openlfcp/core";
import { type ActorSequenceReservation, InMemoryActorSequenceReservation } from "./sequence.js";
import {
  InMemorySnapshotSequenceReservation,
  type SnapshotSequenceReservation,
} from "./snapshot-sequence.js";
import {
  type CommitResult,
  type ControlConflictRow,
  type ControlHeadRow,
  type ControlRecordRow,
  type DataUnitRow,
  type DataUnitStatus,
  type EpochRow,
  type KeyPackageRow,
  type LfcpStorage,
  type OutboundItem,
  type ProfileCheckpoint,
  type ResourceRow,
  type RouteRow,
  resourceSent,
  type SeenRecord,
  type SnapshotRow,
  type StorageWrite,
  type StoredDataUnit,
  type SyncStateRow,
} from "./store.js";

/** A deep copy: every Uint8Array copied, everything frozen. Nothing stored aliases a caller's buffer. */
function own<T>(value: T): T {
  if (value instanceof Uint8Array) return Uint8Array.from(value) as T;
  if (Array.isArray(value)) return Object.freeze(value.map(own)) as T;
  if (value !== null && typeof value === "object")
    return Object.freeze(
      Object.fromEntries(Object.entries(value).map(([k, v]) => [k, own(v)])),
    ) as T;
  return value;
}

const hex = toHex;
const byBytes = (a: Uint8Array, b: Uint8Array): number => {
  const [x, y] = [hex(a), hex(b)];
  return x < y ? -1 : x > y ? 1 : 0;
};
const tuple = (resource: Uint8Array, actor: Uint8Array, seq: bigint): string =>
  `${hex(resource)}:${hex(actor)}:${seq}`;

interface State {
  readonly records: Map<string, ControlRecordRow>;
  readonly heads: Map<string, ControlHeadRow>;
  readonly conflicts: Map<string, ControlConflictRow>;
  /** resource hex -> epoch -> row */
  readonly epochs: Map<string, Map<bigint, EpochRow>>;
  readonly units: UnitTable;
  readonly keyPackages: Map<string, KeyPackageRow>;
  readonly snapshots: Map<string, SnapshotRow>;
  readonly resources: Map<string, ResourceRow>;
  readonly routes: Map<string, RouteRow>;
  readonly outbound: Map<string, OutboundItem>;
  /** enqueue ordinal per outbound item; list() order. Monotonic, never reused, so rollback cannot reorder. */
  readonly outboundOrder: Map<string, number>;
  readonly checkpoints: Map<string, ProfileCheckpoint>;
  readonly syncStates: Map<string, SyncStateRow>;
  readonly marks: Map<string, string>;
}

/** Undo log of the batch in flight; null outside commit(). */
interface Journal {
  log: (() => void)[] | null;
}

/**
 * A Map that records an inverse of every mutation while a batch is open, so a
 * failed batch is rolled back by replaying the inverses instead of staging a
 * copy of the whole state. Cost per write is O(1).
 */
class TrackedMap<K, V> extends Map<K, V> {
  constructor(protected readonly journal: Journal) {
    super();
  }
  override set(key: K, value: V): this {
    const log = this.journal.log;
    if (log !== null) {
      const had = Map.prototype.has.call(this, key);
      const old = Map.prototype.get.call(this, key) as V;
      log.push(() => {
        if (had) Map.prototype.set.call(this, key, old);
        else Map.prototype.delete.call(this, key);
      });
    }
    return super.set(key, value);
  }
  override delete(key: K): boolean {
    const log = this.journal.log;
    if (log !== null && Map.prototype.has.call(this, key)) {
      const old = Map.prototype.get.call(this, key) as V;
      log.push(() => {
        Map.prototype.set.call(this, key, old);
      });
    }
    return super.delete(key);
  }
}

interface ActorIndex {
  readonly ids: Set<string>;
  /** highest stored actorSeq; undefined = not computed */
  maxSeq: bigint | undefined;
  /** unit id of the accepted unit with the highest actorSeq; null = none; undefined = not computed */
  latest: string | null | undefined;
}

/** Data Units with secondary indexes by (resource, actor, seq) and (resource, actor). */
class UnitTable extends TrackedMap<string, StoredDataUnit> {
  readonly #slots = new Map<string, string[]>();
  readonly #actors = new Map<string, ActorIndex>();

  #actorOf(u: DataUnitRow): ActorIndex {
    const key = `${hex(u.resourceId)}:${hex(u.actor)}`;
    let idx = this.#actors.get(key);
    if (idx === undefined) {
      idx = { ids: new Set(), maxSeq: undefined, latest: undefined };
      this.#actors.set(key, idx);
    }
    return idx;
  }

  #index(id: string, u: StoredDataUnit): void {
    const slot = tuple(u.resourceId, u.actor, u.actorSeq);
    const ids = this.#slots.get(slot);
    if (ids === undefined) this.#slots.set(slot, [id]);
    else ids.push(id);
    const a = this.#actorOf(u);
    a.ids.add(id);
    // keep cached aggregates warm: inserts only ever raise them
    if (a.maxSeq !== undefined && BigInt(u.actorSeq) > a.maxSeq) a.maxSeq = BigInt(u.actorSeq);
    this.#noteAccepted(a, id, u);
  }

  /** Folds one stored row into the cached latest-accepted pointer; falls back to a rescan on ties. */
  #noteAccepted(a: ActorIndex, id: string, u: StoredDataUnit): void {
    if (a.latest === undefined) return;
    const cur =
      a.latest === null ? undefined : (Map.prototype.get.call(this, a.latest) as StoredDataUnit);
    if (a.latest === id) {
      if (!u.accepted) a.latest = undefined;
    } else if (u.accepted) {
      if (cur === undefined || u.actorSeq > cur.actorSeq) a.latest = id;
      else if (u.actorSeq === cur.actorSeq) a.latest = undefined;
    }
  }

  #unindex(id: string, u: StoredDataUnit): void {
    const slot = tuple(u.resourceId, u.actor, u.actorSeq);
    const ids = this.#slots.get(slot);
    if (ids !== undefined) {
      const rest = ids.filter((x) => x !== id);
      if (rest.length === 0) this.#slots.delete(slot);
      else this.#slots.set(slot, rest);
    }
    const a = this.#actorOf(u);
    a.ids.delete(id);
    a.maxSeq = undefined;
    a.latest = undefined;
  }

  override set(id: string, u: StoredDataUnit): this {
    const old = Map.prototype.get.call(this, id) as StoredDataUnit | undefined;
    super.set(id, u);
    const log = this.journal.log;
    if (old === undefined) {
      this.#index(id, u);
      if (log !== null) log.push(() => this.#unindex(id, u));
    } else {
      this.#noteAccepted(this.#actorOf(u), id, u);
      if (log !== null)
        log.push(() => {
          this.#actorOf(u).latest = undefined;
        });
    }
    return this;
  }

  override delete(id: string): boolean {
    const old = Map.prototype.get.call(this, id) as StoredDataUnit | undefined;
    const had = super.delete(id);
    if (old !== undefined) {
      this.#unindex(id, old);
      this.journal.log?.push(() => this.#index(id, old));
    }
    return had;
  }

  /** Units of one slot, ordered by unit ID. */
  at(resource: Uint8Array, actor: Uint8Array, seq: bigint): StoredDataUnit[] {
    return (this.#slots.get(tuple(resource, actor, seq)) ?? [])
      .map((id) => Map.prototype.get.call(this, id) as StoredDataUnit)
      .sort((a, b) => byBytes(a.unitId, b.unitId));
  }

  ofActor(resource: Uint8Array, actor: Uint8Array): StoredDataUnit[] {
    const a = this.#actors.get(`${hex(resource)}:${hex(actor)}`);
    return a === undefined
      ? []
      : [...a.ids].map((id) => Map.prototype.get.call(this, id) as StoredDataUnit);
  }

  /** Highest stored actorSeq of this actor in this resource (0 when none). */
  maxSeq(resource: Uint8Array, actor: Uint8Array): bigint {
    const a = this.#actors.get(`${hex(resource)}:${hex(actor)}`);
    if (a === undefined) return 0n;
    if (a.maxSeq === undefined) {
      let m = 0n;
      for (const u of this.ofActor(resource, actor))
        if (BigInt(u.actorSeq) > m) m = BigInt(u.actorSeq);
      a.maxSeq = m;
    }
    return a.maxSeq;
  }

  /** The accepted unit with the highest actorSeq. */
  latestAccepted(resource: Uint8Array, actor: Uint8Array): StoredDataUnit | undefined {
    const a = this.#actors.get(`${hex(resource)}:${hex(actor)}`);
    if (a === undefined) return undefined;
    if (a.latest === undefined) {
      let latest: StoredDataUnit | undefined;
      for (const u of this.ofActor(resource, actor))
        if (u.accepted && (latest === undefined || u.actorSeq > latest.actorSeq)) latest = u;
      a.latest = latest === undefined ? null : hex(latest.unitId);
    }
    return a.latest === null
      ? undefined
      : (Map.prototype.get.call(this, a.latest) as StoredDataUnit);
  }
}

const emptyState = (j: Journal): State => ({
  records: new TrackedMap(j),
  heads: new TrackedMap(j),
  conflicts: new TrackedMap(j),
  epochs: new TrackedMap(j),
  units: new UnitTable(j),
  keyPackages: new TrackedMap(j),
  snapshots: new TrackedMap(j),
  resources: new TrackedMap(j),
  routes: new TrackedMap(j),
  outbound: new TrackedMap(j),
  outboundOrder: new TrackedMap(j),
  checkpoints: new TrackedMap(j),
  syncStates: new TrackedMap(j),
  marks: new TrackedMap(j),
});

let outboundOrdinal = 0;

/** Stores an immutable object under its ID; the same ID with other bytes is refused. */
function putImmutable<T extends { readonly bytes: Uint8Array }>(
  map: Map<string, T>,
  id: Uint8Array,
  row: T,
  what: string,
): void {
  const old = map.get(hex(id));
  if (old !== undefined) {
    if (!bytesEqual(old.bytes, row.bytes))
      throw new LfcpError("INVALID_STRUCTURE", `${what} ${hex(id)} is stored with other bytes`);
    return;
  }
  map.set(hex(id), own(row));
}

function apply(s: State, w: StorageWrite): void {
  switch (w.op) {
    case "put-control-records":
      for (const r of w.records) putImmutable(s.records, r.recordId, r, "Control Record");
      return;
    case "set-control-head":
      s.heads.set(hex(w.resourceId), own(w.head));
      return;
    case "set-control-conflict":
      if (w.conflict === null) s.conflicts.delete(hex(w.resourceId));
      else s.conflicts.set(hex(w.resourceId), own(w.conflict));
      return;
    case "put-epoch": {
      const key = hex(w.resourceId);
      const epochs = new Map<bigint, EpochRow>(s.epochs.get(key));
      const stored = epochs.get(BigInt(w.epoch.epoch));
      epochs.set(
        BigInt(w.epoch.epoch),
        own({
          ...w.epoch,
          closedBy: w.epoch.closedBy ?? stored?.closedBy ?? null,
          dekRef: w.epoch.dekRef ?? stored?.dekRef ?? null,
        }),
      );
      s.epochs.set(key, epochs);
      return;
    }
    case "expect-previous-unit":
      return; // a precondition, checked by commit()
    case "put-data-unit": {
      const old = s.units.get(hex(w.unit.unitId));
      if (old !== undefined && !bytesEqual(old.bytes, w.unit.bytes))
        throw new LfcpError(
          "INVALID_STRUCTURE",
          `Data Unit ${hex(w.unit.unitId)} is stored with other bytes`,
        );
      const base: DataUnitRow = old ?? w.unit;
      s.units.set(
        hex(w.unit.unitId),
        own({
          ...pickUnit(base),
          status: w.status,
          detail: w.detail ?? null,
          accepted: w.accepted ?? old?.accepted ?? false,
        }),
      );
      return;
    }
    case "set-data-unit-status": {
      const old = known(s, w.unitId);
      s.units.set(hex(w.unitId), own({ ...old, status: w.status, detail: w.detail ?? null }));
      return;
    }
    case "set-accepted": {
      const old = known(s, w.unitId);
      s.units.set(hex(w.unitId), own({ ...old, accepted: w.accepted }));
      return;
    }
    case "put-key-package":
      putImmutable(s.keyPackages, w.row.packageId, w.row, "Key Package");
      return;
    case "delete-snapshot":
      s.snapshots.delete(hex(w.snapshotId));
      return;
    case "put-snapshot":
      putImmutable(s.snapshots, w.row.snapshotId, w.row, "Snapshot");
      return;
    case "put-resource":
      s.resources.set(hex(w.row.resourceId), own(w.row));
      return;
    case "put-route":
      s.routes.set(hex(w.resourceId), own(w.route));
      return;
    case "enqueue":
      if (!s.outbound.has(hex(w.item.itemId)))
        s.outboundOrder.set(hex(w.item.itemId), ++outboundOrdinal);
      putImmutable(s.outbound, w.item.itemId, w.item, "outbound item");
      return;
    case "update-outbound": {
      const old = s.outbound.get(hex(w.itemId));
      if (old === undefined)
        throw new LfcpError("INVALID_STRUCTURE", `no outbound item ${hex(w.itemId)}`);
      s.outbound.set(
        hex(w.itemId),
        own({
          ...old,
          ...(w.attempts === undefined ? {} : { attempts: w.attempts }),
          ...(w.lastAttempt === undefined ? {} : { lastAttempt: w.lastAttempt }),
          ...(w.nextAttempt === undefined ? {} : { nextAttempt: w.nextAttempt }),
          ...(w.blocked === undefined ? {} : { blocked: w.blocked }),
        }),
      );
      return;
    }
    case "dequeue":
      s.outbound.delete(hex(w.itemId));
      s.outboundOrder.delete(hex(w.itemId));
      return;
    case "put-profile-checkpoint":
      s.checkpoints.set(hex(w.checkpoint.resourceId), own(w.checkpoint));
      return;
    case "put-sync-state":
      s.syncStates.set(hex(w.row.resourceId), own(w.row));
      return;
    case "put-local-mark":
      if (w.value === null) s.marks.delete(w.key);
      else s.marks.set(w.key, w.value);
      return;
    case "delete-resource": {
      const r = hex(w.resourceId);
      const of = (row: { readonly resourceId: Uint8Array }) => hex(row.resourceId) === r;
      for (const map of [s.records, s.units, s.keyPackages, s.snapshots, s.outbound] as Map<
        string,
        { readonly resourceId: Uint8Array }
      >[])
        for (const [k, v] of [...map]) {
          if (!of(v)) continue;
          map.delete(k);
          if (map === (s.outbound as unknown)) s.outboundOrder.delete(k);
        }
      for (const map of [
        s.heads,
        s.conflicts,
        s.epochs,
        s.resources,
        s.routes,
        s.checkpoints,
        s.syncStates,
      ])
        map.delete(r);
      return;
    }
  }
}

const pickUnit = (u: DataUnitRow): DataUnitRow => ({
  unitId: u.unitId,
  resourceId: u.resourceId,
  dataEpoch: u.dataEpoch,
  actor: u.actor,
  actorSeq: u.actorSeq,
  prevDataUnitId: u.prevDataUnitId,
  controlHead: u.controlHead,
  bytes: u.bytes,
});

function known(s: State, unitId: DataUnitId): StoredDataUnit {
  const u = s.units.get(hex(unitId));
  if (u === undefined) throw new LfcpError("INVALID_STRUCTURE", `no Data Unit ${hex(unitId)}`);
  return u;
}

const ACCEPTED_ORDER = (a: StoredDataUnit, b: StoredDataUnit): number =>
  byBytes(a.actor, b.actor) ||
  (a.actorSeq < b.actorSeq ? -1 : a.actorSeq > b.actorSeq ? 1 : 0) ||
  byBytes(a.unitId, b.unitId);

/**
 * FOR TESTS AND DEVELOPMENT ONLY: an LfcpStorage in process memory, lost on
 * restart, with the same semantic contracts as a durable adapter (exact
 * bytes copied in and out, immutable objects, all-or-nothing batches with
 * their preconditions). Deterministic: no clock, no randomness, ordered
 * results.
 */
export class InMemoryLfcpStorage implements LfcpStorage {
  readonly #journal: Journal = { log: null };
  #state: State = emptyState(this.#journal);
  readonly #actorCounter = new InMemoryActorSequenceReservation();
  readonly #snapshotCounter = new InMemorySnapshotSequenceReservation();

  /** Reservations fail closed when the counter is behind this Principal's own stored objects (§9, §29). */
  readonly actorSequences: ActorSequenceReservation = {
    reserveNext: async (resource, principal) => {
      const next = await this.#actorCounter.reserveNext(resource, principal);
      const max = this.#state.units.maxSeq(resource, principal);
      if (next <= max)
        throw new LfcpError(
          "SEQUENCE_REUSE",
          `the actor sequence state is behind the stored units of this Principal (${max}); refusing to reserve (§9)`,
        );
      return next;
    },
  };

  readonly snapshotSequences: SnapshotSequenceReservation = {
    reserveNext: async (resource, epoch, publisher) => {
      const next = await this.#snapshotCounter.reserveNext(resource, epoch, publisher);
      const max = [...this.#state.snapshots.values()]
        .filter(
          (x) =>
            bytesEqual(x.resourceId, resource) &&
            x.dataEpoch === epoch &&
            bytesEqual(x.publisher, publisher),
        )
        .reduce((m, x) => (x.snapshotSeq > m ? x.snapshotSeq : m), 0n);
      if (next <= max)
        throw new LfcpError(
          "SEQUENCE_REUSE",
          `the Snapshot Sequence state is behind the stored Snapshots of this publisher (${max}); refusing to reserve (§29)`,
        );
      return next;
    },
  };

  commit(writes: readonly StorageWrite[]): Promise<CommitResult> {
    const next = this.#state;
    for (const w of writes) {
      if (w.op !== "set-control-head") continue;
      const current = next.heads.get(hex(w.resourceId))?.head ?? null;
      const matches =
        current === null
          ? w.expected === null
          : w.expected !== null && bytesEqual(current, w.expected);
      if (!matches)
        return Promise.resolve(
          Object.freeze({
            ok: false,
            reason: "CONTROL_HEAD_MISMATCH",
            resourceId: own(w.resourceId),
            current: current === null ? null : own(current),
          }),
        );
    }
    for (const w of writes) {
      if (w.op !== "delete-resource") continue;
      const r = hex(w.resourceId);
      const detail = resourceSent({
        local: next.resources.get(r)?.localPrincipal?.principalId ?? null,
        outbound: [...next.outbound.values()].filter((o) => hex(o.resourceId) === r),
        syncState: next.syncStates.get(r),
        actors: [
          ...[...next.units.values()].filter((u) => hex(u.resourceId) === r).map((u) => u.actor),
          ...[...next.keyPackages.values()]
            .filter((k) => hex(k.resourceId) === r)
            .map((k) => k.sender),
          ...[...next.snapshots.values()]
            .filter((x) => hex(x.resourceId) === r)
            .map((x) => x.publisher),
        ],
      });
      if (detail !== null)
        return Promise.resolve(
          Object.freeze({
            ok: false,
            reason: "RESOURCE_SENT",
            resourceId: own(w.resourceId),
            detail,
          }),
        );
    }
    for (const w of writes) {
      if (w.op !== "expect-previous-unit") continue;
      const latest = next.units.latestAccepted(w.resourceId, w.actor);
      const current = latest?.unitId ?? null;
      const matches =
        current === null
          ? w.previous === null
          : w.previous !== null && bytesEqual(current, w.previous);
      if (!matches)
        return Promise.resolve(
          Object.freeze({
            ok: false,
            reason: "PREVIOUS_UNIT_MISMATCH",
            resourceId: own(w.resourceId),
            actor: own(w.actor),
            current: current === null ? null : own(current),
          }),
        );
    }
    const log: (() => void)[] = [];
    this.#journal.log = log;
    try {
      for (const w of writes) apply(next, w);
    } catch (e) {
      for (let i = log.length - 1; i >= 0; i--) (log[i] as () => void)();
      return Promise.reject(e);
    } finally {
      this.#journal.log = null;
    }
    return Promise.resolve(Object.freeze({ ok: true }));
  }

  readonly control = {
    record: (id: ControlRecordId) => Promise.resolve(copyOf(this.#state.records.get(hex(id)))),
    records: (resource: ResourceId) =>
      Promise.resolve(
        [...this.#state.records.values()]
          .filter((r) => bytesEqual(r.resourceId, resource))
          .sort((a, b) =>
            a.controlSeq < b.controlSeq
              ? -1
              : a.controlSeq > b.controlSeq
                ? 1
                : byBytes(a.recordId, b.recordId),
          )
          .map(own),
      ),
    head: (resource: ResourceId) => Promise.resolve(copyOf(this.#state.heads.get(hex(resource)))),
    conflict: (resource: ResourceId) =>
      Promise.resolve(copyOf(this.#state.conflicts.get(hex(resource)))),
    epochs: (resource: ResourceId) =>
      Promise.resolve(
        [...(this.#state.epochs.get(hex(resource))?.values() ?? [])]
          .sort((a, b) => (a.epoch < b.epoch ? -1 : a.epoch > b.epoch ? 1 : 0))
          .map(own),
      ),
  };

  readonly dataUnits = {
    get: (id: DataUnitId) => Promise.resolve(copyOf(this.#state.units.get(hex(id)))),
    at: (resource: ResourceId, actor: PrincipalId, seq: ActorSequence) =>
      Promise.resolve(this.#at(resource, actor, seq).map(own)),
    range: (resource: ResourceId, actor: PrincipalId, from: ActorSequence, to: ActorSequence) =>
      Promise.resolve(
        this.#sorted(
          this.#state.units
            .ofActor(resource, actor)
            .filter((u) => u.actorSeq >= from && u.actorSeq <= to),
        ),
      ),
    withStatus: (resource: ResourceId, status: DataUnitStatus) =>
      Promise.resolve(
        this.#units((u) => bytesEqual(u.resourceId, resource) && u.status === status),
      ),
    acceptedAt: (resource: ResourceId, actor: PrincipalId, seq: ActorSequence) =>
      Promise.resolve(copyOf(this.#at(resource, actor, seq).find((u) => u.accepted)?.unitId)),
    recordSeen: (unit: DataUnitRow): Promise<SeenRecord> => {
      const firstSeen = !this.#state.units.has(hex(unit.unitId));
      if (firstSeen) {
        apply(this.#state, { op: "put-data-unit", unit, status: "seen" });
      } else if (
        !bytesEqual((this.#state.units.get(hex(unit.unitId)) as StoredDataUnit).bytes, unit.bytes)
      ) {
        return Promise.reject(
          new LfcpError(
            "INVALID_STRUCTURE",
            `Data Unit ${hex(unit.unitId)} is stored with other bytes`,
          ),
        );
      }
      const unitIds = this.#at(unit.resourceId, unit.actor, unit.actorSeq)
        .map((u) => own(u.unitId))
        .sort(byBytes);
      return Promise.resolve(Object.freeze({ unitIds: Object.freeze(unitIds), firstSeen }));
    },
  };

  #at(resource: ResourceId, actor: PrincipalId, seq: ActorSequence): StoredDataUnit[] {
    return this.#state.units.at(resource, actor, BigInt(seq));
  }

  #sorted(units: StoredDataUnit[]): StoredDataUnit[] {
    return units.sort(ACCEPTED_ORDER).map(own);
  }

  #units(keep: (u: StoredDataUnit) => boolean): StoredDataUnit[] {
    return this.#sorted([...this.#state.units.values()].filter(keep));
  }

  readonly keyPackages = {
    get: (id: Hash32) => Promise.resolve(copyOf(this.#state.keyPackages.get(hex(id)))),
    list: (
      resource: ResourceId,
      filter: { readonly epoch?: DataEpoch; readonly recipient?: PrincipalId } = {},
    ) =>
      Promise.resolve(
        [...this.#state.keyPackages.values()]
          .filter(
            (k) =>
              bytesEqual(k.resourceId, resource) &&
              (filter.epoch === undefined || k.dataEpoch === filter.epoch) &&
              (filter.recipient === undefined || bytesEqual(k.recipient, filter.recipient)),
          )
          .sort((a, b) =>
            a.dataEpoch < b.dataEpoch
              ? -1
              : a.dataEpoch > b.dataEpoch
                ? 1
                : byBytes(a.packageId, b.packageId),
          )
          .map(own),
      ),
  };

  readonly snapshots = {
    get: (id: Hash32) => Promise.resolve(copyOf(this.#state.snapshots.get(hex(id)))),
    list: (resource: ResourceId, filter: { readonly epoch?: DataEpoch } = {}) =>
      Promise.resolve(
        [...this.#state.snapshots.values()]
          .filter(
            (s) =>
              bytesEqual(s.resourceId, resource) &&
              (filter.epoch === undefined || s.dataEpoch === filter.epoch),
          )
          .sort(
            (a, b) =>
              (a.dataEpoch < b.dataEpoch ? -1 : a.dataEpoch > b.dataEpoch ? 1 : 0) ||
              byBytes(a.publisher, b.publisher) ||
              (a.snapshotSeq < b.snapshotSeq ? -1 : a.snapshotSeq > b.snapshotSeq ? 1 : 0),
          )
          .map(own),
      ),
  };

  readonly resources = {
    get: (resource: ResourceId) =>
      Promise.resolve(copyOf(this.#state.resources.get(hex(resource)))),
    list: () =>
      Promise.resolve(
        [...this.#state.resources.values()]
          .sort((a, b) => byBytes(a.resourceId, b.resourceId))
          .map(own),
      ),
    route: (resource: ResourceId) => Promise.resolve(copyOf(this.#state.routes.get(hex(resource)))),
  };

  readonly outbound = {
    list: (resource?: ResourceId) =>
      Promise.resolve(
        [...this.#state.outbound]
          .filter(([, o]) => resource === undefined || bytesEqual(o.resourceId, resource))
          .sort(
            ([a], [b]) =>
              (this.#state.outboundOrder.get(a) as number) -
              (this.#state.outboundOrder.get(b) as number),
          )
          .map(([, o]) => own(o)),
      ),
    get: (id: Hash32) => Promise.resolve(copyOf(this.#state.outbound.get(hex(id)))),
  };

  readonly profileState = {
    checkpoint: (resource: ResourceId) =>
      Promise.resolve(copyOf(this.#state.checkpoints.get(hex(resource)))),
  };

  readonly syncState = {
    get: (resource: ResourceId) =>
      Promise.resolve(copyOf(this.#state.syncStates.get(hex(resource)))),
  };

  readonly localMarks = {
    get: (key: string) => Promise.resolve(this.#state.marks.get(key)),
    list: (prefix: string) =>
      Promise.resolve(
        [...this.#state.marks]
          .filter(([key]) => key.startsWith(prefix))
          .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
          .map(([key, value]) => ({ key, value })),
      ),
  };
}

const copyOf = <T>(value: T | undefined): T | undefined =>
  value === undefined ? undefined : own(value);
