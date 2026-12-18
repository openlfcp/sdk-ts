import {
  type DataUnitId,
  LfcpError,
  type PrincipalId,
  type ResourceId,
  toHex,
} from "@openlfcp/core";
import type { CheckedChange } from "../admission/framing.js";
import { refusedChangeHash } from "../admission/framing.js";
import type { SnapshotLimits } from "../admission/limits.js";
import { GuardedListeners } from "../listeners.js";
import type { ServiceControlOptions, ServiceControlSignerClass } from "./admission.js";
import {
  type ServiceControlReceiveResult,
  ServiceControlReplica,
  type ServiceControlUnit,
  serviceControlCodecFor,
  serviceControlSnapshotCodec,
} from "./replica.js";
import type { ServiceControlValidation } from "./schema.js";
import { SERVICE_CONTROL_PROFILE_ID } from "./values.js";
import type { ServiceControlIntent } from "./write.js";

/**
 * The Data Profile handler of the control Resource C
 * (SERVICE-CONTROL-PROFILE-01): what the profile-agnostic Data Unit applier
 * of @openlfcp/client calls once LFCP has accepted a unit of C, the commit
 * binding through which a client writes its records, the Snapshot it
 * publishes, and subscriptions to the state readers see (§5). It matches the
 * client's DataProfileHandler, CommitBinding and SnapshotBinding
 * structurally; this package depends on neither client nor wire.
 *
 * Admission needs the signer's class at the unit's control_ref (§2.3): the
 * applier passes C's Control state there as `unit.control`, and
 * `signerClassOf` turns it into the class (the client's
 * serviceControlSignerFacts with serviceControlSignerClass).
 *
 * A received Snapshot of C is loaded only with the admission of its changes
 * (§2.5, SOP §13): `snapshotBinding().load` exists when the host gives
 * `coveredUnits`, the verified units that carry the Snapshot's changes, and
 * it admits every change against them (ServiceControlReplica.fromSave)
 * before it uses the Snapshot's state; the applier then replays only the
 * units beyond the frontier. Without `coveredUnits`, or when admission
 * fails, the Snapshot is not loaded and the units are replayed in full. The
 * profile publishes Snapshots (§9: by the human's clients).
 */

/** An accepted unit as the applier passes it (structurally the client's ProfileUnit). */
export interface ServiceControlProfileUnit {
  readonly unitId: DataUnitId;
  readonly actor: PrincipalId;
  readonly seq: bigint | number;
  /** C's Control state at the unit's control_ref, as the applier gives it. */
  readonly control?: unknown;
}

/**
 * A verified unit carrying a change of a Snapshot: its bytes, and the change checkChange returned
 * for them when the caller has it (the decode of the unit's value, which is such a change), so
 * that admission does not walk the same bytes again (A§3.5, svc-7).
 */
export type ServiceControlCoveredUnit = ServiceControlProfileUnit & {
  readonly bytes: Uint8Array;
  readonly change?: CheckedChange;
};

export interface ServiceControlDataProfileOptions extends ServiceControlOptions {
  /** §2.3 at the unit's control_ref; a unit without it is of class `other`. */
  readonly signerClassOf: (unit: ServiceControlProfileUnit) => ServiceControlSignerClass;
  /**
   * §2.5: the verified, decrypted units that carry the changes of `save`, a
   * received Snapshot's document (the units the host holds; a unit the
   * Snapshot does not cover is ignored). Absent: a Snapshot of C is not
   * loaded and the units are replayed.
   */
  readonly coveredUnits?: (save: Uint8Array) => readonly ServiceControlCoveredUnit[];
  /**
   * §2.5, svc-7: `coveredUnits` in batches. The profile admits each batch against the
   * Snapshot's changes and lets it go before the next is read, so a cold client holds one batch,
   * not the history the Snapshot covers. Preferred over `coveredUnits` when both are given; every
   * change is still admitted against the unit that carries it. Batches must come in causal order
   * (a unit after the units its change depends on, as each actor's units and C's history are
   * fetched): a load that finds more than a bounded few units still waiting for a dependency
   * between batches fails with MISSING_DEPENDENCY and the units are replayed instead.
   */
  readonly coveredUnitBatches?: (
    save: Uint8Array,
  ) => Iterable<readonly ServiceControlCoveredUnit[]>;
  /** Snapshot expansion limits (SOP §13.1) for a loaded Snapshot; the floor by default. */
  readonly snapshotLimits?: SnapshotLimits;
}

/** What a merge, a local write or a rebuild changed in the state readers see. */
export interface ServiceControlChanged {
  /**
   * The entries whose read state changed, as `service`, `status`,
   * `lifecycle` or `<container>/<key>` (e.g. `events/<rid>`), sorted.
   */
  readonly keys: readonly string[];
  readonly origin: "local" | "remote" | "rebuild";
  /** The state after the change (§5). */
  readonly state: ServiceControlValidation;
}

export interface ServiceControlListenerFailure {
  readonly error: unknown;
  readonly event: ServiceControlChanged;
}

export interface ServiceControlBatchResult {
  readonly merged: readonly DataUnitId[];
  readonly pending: readonly DataUnitId[];
  readonly held: readonly DataUnitId[];
  readonly rejected: readonly {
    readonly unitId: DataUnitId;
    readonly code: string;
    readonly diagnostic: string;
    readonly message: string;
  }[];
  readonly objects: readonly string[];
  readonly diagnostics: readonly never[];
}

/** A local write staged for commit (structurally the client's StagedOperation). */
export interface ServiceControlStagedOperation {
  readonly values: readonly CheckedChange[];
  readonly affectedNodeIds: readonly string[];
  readonly modelRevision: string;
  apply(): void;
  revert(): void;
  writes(units: readonly { readonly unitId: DataUnitId }[]): readonly never[];
  committed(unitIds: readonly DataUnitId[]): void;
}

interface Waiting {
  readonly unitId: DataUnitId;
  readonly hash: string;
  /** Merged as a duplicate of a change already held: not checked against its own class at control_ref. */
  readonly unchecked?: true;
}

/** Each entry's read state, to tell which ones changed. */
function fingerprints(v: ServiceControlValidation): Map<string, string> {
  const json = (x: unknown) =>
    JSON.stringify(x, (_, value) => (typeof value === "bigint" ? `${value}n` : value));
  const out = new Map<string, string>();
  for (const top of ["service", "status", "lifecycle"] as const)
    if (v[top] !== undefined) out.set(top, json(v[top]));
  for (const top of [
    "approvals",
    "bindings",
    "pairing",
    "questions",
    "requests",
    "answers",
    "cancels",
    "events",
  ] as const)
    for (const [key, entry] of Object.entries(v[top])) out.set(`${top}/${key}`, json(entry));
  return out;
}

function changedKeys(before: Map<string, string>, after: Map<string, string>): string[] {
  const keys = new Set([...before.keys(), ...after.keys()]);
  return [...keys].filter((k) => before.get(k) !== after.get(k)).sort();
}

export class ServiceControlDataProfile {
  readonly dataProfile = SERVICE_CONTROL_PROFILE_ID;
  readonly #options: ServiceControlDataProfileOptions;
  #replica: ServiceControlReplica;
  #state: ServiceControlValidation;
  #prints: Map<string, string>;
  /** Merged units: unit ID hex → change hash. */
  /** The unit the replica checked each change under (the first one offered or loaded). */
  readonly #carrier = new Map<string, string>();
  readonly #merged = new Map<string, Waiting>();
  /** Units waiting for their dependencies, by unit ID hex. */
  readonly #pending = new Map<string, Waiting>();
  /** Units whose actor sequence a different change has (SOP §14.1), by unit ID hex. */
  readonly #held = new Map<string, Waiting>();
  readonly #listeners = new GuardedListeners<ServiceControlChanged, ServiceControlListenerFailure>(
    (error, event) => Object.freeze({ error, event }),
  );

  constructor(options: ServiceControlDataProfileOptions) {
    this.#options = options;
    this.#replica = ServiceControlReplica.empty(options);
    this.#state = this.#replica.validate();
    this.#prints = fingerprints(this.#state);
  }

  /** The current replica (a rebuild replaces it). */
  get replica(): ServiceControlReplica {
    return this.#replica;
  }

  /** The state readers see (§5): invalid entries left out. */
  state(): ServiceControlValidation {
    return this.#state;
  }

  /**
   * Subscribes to changes of the state readers see: received units, this
   * client's committed writes, rebuilds. A listener that throws never turns
   * the merge or the write into a failure (onListenerError).
   */
  onChanged(listener: (event: ServiceControlChanged) => void): () => void {
    return this.#listeners.add(listener);
  }

  onListenerError(handler: (failure: ServiceControlListenerFailure) => void): () => void {
    return this.#listeners.onError(handler);
  }

  /** Re-reads the state; emits the entries that changed. Returns them. */
  #refresh(origin: ServiceControlChanged["origin"]): string[] {
    this.#state = this.#replica.validate();
    const prints = fingerprints(this.#state);
    const keys = changedKeys(this.#prints, prints);
    this.#prints = prints;
    if (keys.length > 0)
      this.#listeners.emit([
        Object.freeze({ keys: Object.freeze(keys), origin, state: this.#state }),
      ]);
    return keys;
  }

  /** The codec of one unit, bound to its signer's actor (§2). */
  codecFor(unit: { readonly resourceId: ResourceId; readonly actor: PrincipalId }) {
    return serviceControlCodecFor(unit);
  }

  /** Merges one accepted unit's change; throws when §4 refuses it. */
  apply(unit: ServiceControlProfileUnit, change: CheckedChange) {
    const key = toHex(unit.unitId);
    const r = this.applyBatch([{ unit, value: change }]);
    const own = r.rejected.find((x) => toHex(x.unitId) === key);
    if (own !== undefined)
      throw Object.assign(new LfcpError("PROFILE_INVALID", own.message), {
        diagnostic: own.diagnostic,
      });
    const base = { objects: r.objects, diagnostics: r.diagnostics };
    if (this.#held.has(key))
      return Object.freeze({
        merged: r.merged,
        ...base,
        held: `held: a different change has actor ${change.actor} sequence ${change.seq} (SOP §14.1)`,
      });
    if (!r.merged.some((id) => toHex(id) === key))
      return Object.freeze({
        merged: r.merged,
        ...base,
        pending: "waiting for the changes it depends on",
      });
    return Object.freeze({
      merged: [unit.unitId, ...r.merged.filter((id) => toHex(id) !== key)],
      ...base,
    });
  }

  /**
   * Merges many accepted units at once, each with its signer's class at its
   * control_ref; units still waiting are retried. A refused change rejects
   * only its unit; the units that depend on it wait.
   */
  applyBatch(
    units: readonly { readonly unit: ServiceControlProfileUnit; readonly value: CheckedChange }[],
  ): ServiceControlBatchResult {
    const offered: ServiceControlUnit[] = [];
    for (const { unit, value } of units) {
      const k = toHex(unit.unitId);
      if (!this.#carrier.has(value.hash)) this.#carrier.set(value.hash, k);
      // Only the carrier the replica checks the change under has its writer class checked; the
      // mark stays with the unit through exclusion and rebuilds.
      this.#pending.set(
        k,
        this.#carrier.get(value.hash) === k
          ? { unitId: unit.unitId, hash: value.hash }
          : { unitId: unit.unitId, hash: value.hash, unchecked: true },
      );
      offered.push({
        signer: unit.actor,
        actorSeq: unit.seq,
        signerClass: this.#options.signerClassOf(unit),
        bytes: value.bytes,
        change: value,
      });
    }
    return this.#settle(this.#replica.receiveChanges(offered), "remote");
  }

  #settle(
    r: ServiceControlReceiveResult,
    origin: ServiceControlChanged["origin"],
    rebuilt = false,
  ): ServiceControlBatchResult {
    const byHash = new Map<string, Waiting[]>();
    for (const w of [...this.#pending.values(), ...this.#held.values()])
      byHash.set(w.hash, [...(byHash.get(w.hash) ?? []), w]);
    const merged: DataUnitId[] = [];
    for (const hash of [...r.admitted, ...r.duplicates])
      (byHash.get(hash) ?? []).forEach((w) => {
        const k = toHex(w.unitId);
        this.#pending.delete(k);
        this.#held.delete(k);
        this.#merged.set(k, w);
        merged.push(w.unitId);
      });
    const rejected: ServiceControlBatchResult["rejected"][number][] = [];
    for (const x of r.refused)
      for (const w of x.hash === undefined ? [] : (byHash.get(x.hash) ?? [])) {
        const k = toHex(w.unitId);
        this.#pending.delete(k);
        if (!x.held) this.#carrier.delete(w.hash);
        if (x.held) this.#held.set(k, w);
        else {
          this.#held.delete(k);
          rejected.push({
            unitId: w.unitId,
            code: x.code,
            diagnostic: x.diagnostic,
            message: x.message,
          });
        }
      }
    const objects = merged.length > 0 || rebuilt ? this.#refresh(origin) : [];
    return Object.freeze({
      merged: Object.freeze(merged),
      pending: Object.freeze([...this.#pending.values()].map((w) => w.unitId)),
      held: Object.freeze([...this.#held.values()].map((w) => w.unitId)),
      rejected: Object.freeze(rejected),
      objects: Object.freeze(objects),
      diagnostics: Object.freeze([]),
    });
  }

  /**
   * W §19.1 (G-EP7): the state without `unitIds`, rebuilt from the other
   * changes; merged units that build on an excluded one wait again, held
   * ones are retried. An excluded unit that was waiting or held is dropped
   * from the replica too: it is never admitted later.
   */
  exclude(unitIds: readonly DataUnitId[]) {
    // Merged, waiting and held units alike: the replica keeps waiting and held
    // changes itself and would admit them once their dependencies arrive.
    const excluded = new Set<string>();
    for (const id of unitIds) {
      const k = toHex(id);
      for (const index of [this.#merged, this.#pending, this.#held]) {
        const w = index.get(k);
        if (w !== undefined) excluded.add(w.hash);
        index.delete(k);
      }
    }
    // A change another remaining checked merged unit still carries stays; an unchecked duplicate
    // carrier never rescues it.
    for (const w of this.#merged.values()) if (w.unchecked !== true) excluded.delete(w.hash);
    const hashes = [...excluded];
    for (const h of hashes) this.#carrier.delete(h);
    if (hashes.length === 0) return Object.freeze({ objects: [], pending: [], released: [] });
    const heldBefore = new Set(this.#held.keys());
    const { replica, result } = this.#replica.rebuildWithout(hashes);
    this.#replica = replica;
    const pending: DataUnitId[] = [];
    for (const [k, m] of [...this.#merged])
      if (!replica.hasChange(m.hash)) {
        this.#merged.delete(k);
        this.#pending.set(k, m);
        pending.push(m.unitId);
      }
    const settled = this.#settle(result, "rebuild", true);
    return Object.freeze({
      objects: settled.objects,
      pending: Object.freeze(pending),
      released: Object.freeze(settled.merged.filter((id) => heldBefore.has(toHex(id)))),
    });
  }

  /**
   * The Data Units that carry the change `hash` here (a unit received, or
   * this writer's own once its commit stored it): what a batch's receipt
   * names, so a client can tell whether the server accepted the change.
   * Empty for a change no unit carries yet (staged, not committed).
   */
  unitsOf(hash: string): readonly DataUnitId[] {
    const out: DataUnitId[] = [];
    for (const index of [this.#merged, this.#pending, this.#held])
      for (const w of index.values()) if (w.hash === hash) out.push(w.unitId);
    return Object.freeze(out);
  }

  has(unitId: DataUnitId): boolean {
    const k = toHex(unitId);
    return this.#merged.has(k) || this.#pending.has(k) || this.#held.has(k);
  }

  /** Forgets the whole state, to rebuild it from accepted units (SNAP-EP). */
  reset(): void {
    this.#replica = ServiceControlReplica.empty(this.#options);
    this.#merged.clear();
    this.#pending.clear();
    this.#held.clear();
    this.#carrier.clear();
    this.#refresh("rebuild");
  }

  /**
   * How a sync client commits this writer's records (structurally the
   * client's CommitBinding): `stage` writes the intents as one change and
   * admits it here (ServiceControlReplica.write), so a change §4 refuses
   * throws before any unit exists ("Couldn't send", §11). `signerClass` is
   * the writer's class at the head it writes on: `root` or `personal` for a
   * managing client, `service-device` for the base installation.
   */
  commitBinding(principal: PrincipalId, signerClass: ServiceControlSignerClass) {
    const codec = serviceControlCodecFor({ resourceId: this.#options.resource, actor: principal });
    return {
      codec,
      stage: (intents: readonly unknown[]): ServiceControlStagedOperation | null => {
        const list = intents as readonly ServiceControlIntent[];
        if (list.length === 0) return null;
        // SC0 holds the initial change to unit 1 (§2.2); no other change depends on it.
        const actorSeq = list.some((i) => i.intent === "initialize") ? 1 : 2;
        const change = this.#replica.write({ signer: principal, actorSeq, signerClass }, list);
        if (change === null) return null;
        const before = this.#prints;
        const after = fingerprints(this.#replica.validate());
        const keys = changedKeys(before, after);
        return {
          values: [change],
          affectedNodeIds: keys,
          modelRevision: this.#replica.heads().join(","),
          apply: () => {},
          revert: () => {
            this.#replica = this.#replica.rebuildWithout([change.hash]).replica;
          },
          writes: () => [],
          committed: (unitIds) => {
            const unitId = unitIds[0];
            if (unitId !== undefined) {
              this.#merged.set(toHex(unitId), { unitId, hash: change.hash });
              // The writer's own commit is the checked carrier: a later unit offering the same
              // change is a duplicate that is never checked.
              if (!this.#carrier.has(change.hash)) this.#carrier.set(change.hash, toHex(unitId));
            }
            this.#refresh("local");
          },
        };
      },
    };
  }

  /**
   * The Snapshot binding of a sync client: publishes the full save (SOP
   * §13). With `coveredUnits` it also loads a received Snapshot (§2.5): every
   * change is admitted against the unit that carries it, and only then does
   * the state replace this one, the covered units counting as merged. A
   * Snapshot that fails admission throws (PROFILE_INVALID, with the
   * diagnostic of the failed check) and leaves the state as it was, so the
   * client replays the units instead; the failure is local and excludes no unit.
   */
  snapshotBinding() {
    const covered = this.#options.coveredUnitBatches ?? this.#options.coveredUnits;
    return {
      codec: serviceControlSnapshotCodec,
      current: (): Uint8Array => this.#replica.save(),
      ...(covered === undefined ? {} : { load: (save: Uint8Array): void => this.#load(save) }),
    };
  }

  #load(save: Uint8Array): void {
    const { coveredUnitBatches, coveredUnits } = this.#options;
    // Each unit the Snapshot carries, kept as its id and change hash only: the bytes are released
    // with their batch (the replica holds its own admitted copy).
    // Every unit that carries a change counts as merged, as #settle counts them (a change's hash
    // names its bytes, so a twin carrier is byte for byte the admitted change).
    // Only a carrier the replica verified (its own actor, sequence and class) is recorded.
    const carried: { unitId: DataUnitId; hash: string }[] = [];
    const ids = new WeakMap<ServiceControlUnit, DataUnitId>();
    const record = (unit: ServiceControlUnit) => {
      const unitId = ids.get(unit);
      const hash = refusedChangeHash(unit.bytes);
      if (unitId !== undefined && hash !== undefined) carried.push({ unitId, hash });
    };
    const batches = function* (
      source: Iterable<readonly ServiceControlCoveredUnit[]>,
      offer: (unit: ServiceControlCoveredUnit) => ServiceControlUnit,
    ) {
      for (const batch of source)
        yield batch.map((u) => {
          const unit = offer(u);
          ids.set(unit, u.unitId);
          return unit;
        });
    };
    const offer = (unit: ServiceControlCoveredUnit) => ({
      signer: unit.actor,
      actorSeq: unit.seq,
      signerClass: this.#options.signerClassOf(unit),
      bytes: unit.bytes,
      ...(unit.change === undefined ? {} : { change: unit.change }),
    });
    const source =
      coveredUnitBatches !== undefined
        ? coveredUnitBatches(save)
        : [(coveredUnits as NonNullable<typeof coveredUnits>)(save)];
    const replica = ServiceControlReplica.fromSaveBatches(
      save,
      this.#options,
      batches(source, offer),
      this.#options.snapshotLimits,
      record,
    );
    // Changes held outside the Snapshot survive: they are admitted again on top of it.
    const outside = this.#replica.unitsMissingFrom(replica);
    this.#replica = replica;
    const verified = new Set(carried.map(({ unitId }) => toHex(unitId)));
    for (const { unitId, hash } of carried) {
      if (replica.hasChange(hash)) {
        const k = toHex(unitId);
        this.#pending.delete(k);
        this.#held.delete(k);
        this.#merged.set(k, { unitId, hash });
        if (!this.#carrier.has(hash)) this.#carrier.set(hash, k);
      }
    }
    // Merged units this load did not offer as carriers: one the receive path checked stays merged
    // while its change is in the replica. An unchecked duplicate carrier never keeps a change (its
    // class at its control_ref is unknown), and nothing offers its hash again, so it is dropped
    // rather than left pending for good. A unit whose change the replica lacks waits again.
    for (const [k, m] of [...this.#merged]) {
      if (verified.has(k)) continue;
      if (!replica.hasChange(m.hash)) {
        this.#merged.delete(k);
        this.#pending.set(k, m);
      } else if (m.unchecked === true) {
        this.#merged.delete(k);
      }
    }
    this.#settle(replica.receiveChanges(outside), "rebuild", true);
  }
}
