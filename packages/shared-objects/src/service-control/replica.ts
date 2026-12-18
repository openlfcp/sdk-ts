import * as A from "@automerge/automerge";
import {
  bytesEqual,
  LfcpError,
  type PrincipalId,
  type ResourceId,
  toBase64url,
  toHex,
} from "@openlfcp/core";
import { sha256 } from "@openlfcp/crypto";
import { checkChangeActor } from "../admission/actor.js";
import {
  type CheckedChange,
  changeDependencyCount,
  checkChange,
  checkedChange,
  checkSaveHeader,
  frameChange,
  frameSnapshot,
  parsedOf,
  refusedChangeHash,
  unframeChange,
  unframeSnapshot,
} from "../admission/framing.js";
import {
  checkSnapshotExpansion,
  SNAPSHOT_LIMITS_FLOOR,
  type SnapshotLimits,
} from "../admission/limits.js";
import { ReferenceHistory } from "../admission/references.js";
import { admitBatch, type DocumentSequences } from "../admission/sequence.js";
import { isWasmTrap } from "../replica.js";
import {
  checkServiceControlUnit,
  detached,
  refuseServiceControl,
  ServiceControlAdmission,
  type ServiceControlAdmissionDiagnostic,
  ServiceControlAdmissionError,
  ServiceControlBatchError,
  type ServiceControlOptions,
  type ServiceControlWriter,
  type ServiceControlWriterClass,
  serviceControlActorHex,
} from "./admission.js";
import { isObject, ScReader } from "./reader.js";
import {
  type ServiceControlValidation,
  validateServiceControl,
  validateServiceControlOn,
} from "./schema.js";
import { ShadowUnsupported } from "./shadow.js";
import {
  deriveServiceControlActorId,
  SERVICE_CONTROL_PROFILE_ID,
  type ServiceControlContainer,
  type ServiceControlRequest,
} from "./values.js";
import { applyServiceControlIntent, type ServiceControlIntent } from "./write.js";

/** Wire authorization, decryption and the signer's class at control_ref happen before this boundary. */
export interface ServiceControlUnit extends ServiceControlWriter {
  readonly bytes: Uint8Array;
  /**
   * A§3.5 (E-030): the change checkChange returned for `bytes`, when the
   * caller has it (the unit's decode): admission takes it without checking
   * the bytes again. Not kept with the unit.
   */
  readonly change?: CheckedChange;
}

/** One value `requests[rid]` held in C's admitted history (ServiceControlReplica.requestHistory). */
export interface ServiceControlRequestRecord {
  readonly rid: string;
  readonly request: ServiceControlRequest;
  /** Whether the entry is in the state readers see now (false: deleted since). */
  readonly present: boolean;
  /** §2.4: the change that created the value. */
  readonly creators: readonly {
    readonly hash: string;
    readonly signer: PrincipalId;
    readonly writerClass: ServiceControlWriterClass;
  }[];
}

interface CheckedUnit {
  readonly unit: ServiceControlUnit;
  readonly change: CheckedChange;
}

export interface ServiceControlRefusal {
  readonly hash: string | undefined;
  readonly diagnostic: string;
  readonly code: string;
  readonly held: boolean;
  readonly message: string;
}

export interface ServiceControlReceiveResult {
  readonly admitted: readonly string[];
  readonly duplicates: readonly string[];
  readonly waiting: readonly string[];
  readonly refused: readonly ServiceControlRefusal[];
}

const refusal = (
  hash: string | undefined,
  error: unknown,
  held = false,
): ServiceControlRefusal => ({
  hash,
  held,
  code: error instanceof LfcpError ? error.code : "PROFILE_INVALID",
  diagnostic:
    error !== null && typeof error === "object" && "diagnostic" in error
      ? String(error.diagnostic)
      : held
        ? "ACTOR_EQUIVOCATION"
        : "INVALID_AUTOMERGE_BYTES",
  message: error instanceof Error ? error.message : String(error),
});

/**
 * A§3.5 (E-030): how many units of a Snapshot's history admission takes at once. The decodes of a
 * slice and the engine's batch for it are what a cold client holds beyond the replica, so its
 * peak memory does not grow with the length of C's history.
 */
const SNAPSHOT_SLICE = 64;
/**
 * Units a Snapshot load may still hold waiting for a dependency when a batch ends (causal
 * delivery): units waiting at that point depend on a later batch, as the batch itself is admitted
 * whole. One more fails the load with MISSING_DEPENDENCY.
 */
const SNAPSHOT_WAITING_MAX = 1024;
/**
 * The shadow's undo log while a Snapshot's history is admitted: each entry keeps a change's
 * decode, and the default window (256) of them was promoted to V8's old generation and cost
 * ~70 MiB of peak RSS at 365 days. A change forked deeper than this is judged on the engine.
 */
const SNAPSHOT_SHADOW_WINDOW = 32;

const copyOptions = (o: ServiceControlOptions): ServiceControlOptions => ({
  resource: o.resource.slice() as ResourceId,
  root: o.root.slice() as PrincipalId,
  genesisSigner: o.genesisSigner.slice() as PrincipalId,
});

/**
 * The control Resource C (SERVICE-CONTROL-PROFILE-01): causal admission of
 * every change (§4) in both delivery orders, missing dependencies and held
 * units retained, and the state readers see (§5). Nothing here confers
 * authority: the classes of §2.3 only restrict who changes what.
 */
export class ServiceControlReplica {
  #admission: ServiceControlAdmission;
  readonly #options: ServiceControlOptions;
  readonly #accepted = new Map<string, ServiceControlUnit>();
  readonly #classes = new Map<string, ServiceControlWriterClass>();
  readonly #waiting = new Map<string, CheckedUnit>();
  readonly #sequences = new Map<string, number>();
  /**
   * A§3.5 (E-030): the operation IDs each admitted change made, by actor in
   * sequence order (an actor's later change starts after its earlier ones):
   * the change that made a value, found without walking the history.
   */
  readonly #made = new Map<
    string,
    {
      readonly start: number;
      readonly end: number;
      readonly hash: string;
      readonly order: number;
    }[]
  >();
  #references = new ReferenceHistory();

  get #doc(): A.Doc<unknown> {
    return this.#admission.document;
  }

  /** `engine`: ServiceControlAdmissionMode.engine (fromSave). */
  private constructor(options: ServiceControlOptions, engine?: A.Doc<unknown>, window?: number) {
    this.#options = copyOptions(options);
    // Validate raw ID lengths.
    deriveServiceControlActorId(options.resource, options.root);
    deriveServiceControlActorId(options.resource, options.genesisSigner);
    this.#admission = new ServiceControlAdmission(
      this.#options,
      engine === undefined ? {} : { engine, ...(window === undefined ? {} : { window }) },
    );
  }

  #history(): DocumentSequences {
    return {
      hasChange: (hash) => this.#accepted.has(hash),
      latestSeq: (actor) => this.#sequences.get(actor) ?? 0,
      references: this.#references,
    };
  }

  static empty(options: ServiceControlOptions): ServiceControlReplica {
    return new ServiceControlReplica(options);
  }

  static fromChanges(
    units: readonly ServiceControlUnit[],
    options: ServiceControlOptions,
  ): { readonly replica: ServiceControlReplica; readonly result: ServiceControlReceiveResult } {
    const replica = ServiceControlReplica.empty(options);
    return { replica, result: replica.receiveChanges(units) };
  }

  /**
   * §2.2, SOP §13: a Snapshot is replayed against the verified units that
   * carry EVERY change, so the writer classes of the history are checked
   * again without trusting the Snapshot's author. Callers fetch and decrypt
   * missing units before retrying.
   */
  static fromSave(
    save: Uint8Array,
    options: ServiceControlOptions,
    verifiedUnits: readonly ServiceControlUnit[],
    limits: SnapshotLimits = SNAPSHOT_LIMITS_FLOOR,
  ): ServiceControlReplica {
    return ServiceControlReplica.fromSaveBatches(save, options, [verifiedUnits], limits);
  }

  /**
   * fromSave with the verified carrying units given in batches, each released after its
   * writer-class admission (A§3.5, svc-7): a cold client never holds the units of a long history
   * at once, only one batch beyond the replica. Every change of the Snapshot is still admitted
   * against the unit that carries it, byte for byte; a unit the Snapshot does not carry is
   * ignored. Causal order is required across batches: a unit whose dependency is in a later
   * batch waits (as in any receive), and once more than SNAPSHOT_WAITING_MAX (1024) units are
   * still waiting when a batch ends the load fails with MISSING_DEPENDENCY instead of holding
   * the history. Within a batch, and across batches within that bound, order does not matter.
   */
  static fromSaveBatches(
    save: Uint8Array,
    options: ServiceControlOptions,
    batches: Iterable<readonly ServiceControlUnit[]>,
    limits: SnapshotLimits = SNAPSHOT_LIMITS_FLOOR,
    onCarrier?: (unit: ServiceControlUnit) => void,
  ): ServiceControlReplica {
    checkSaveHeader(save);
    checkSnapshotExpansion(save, limits);
    let loaded: A.Doc<unknown> | undefined;
    // The Snapshot's changes by hash, each as a digest of its bytes (32 B, not the change).
    const expected = new Map<string, Uint8Array>();
    let initial = 0;
    try {
      loaded = A.load(save);
      for (const bytes of A.getAllChanges(loaded)) {
        const hash = refusedChangeHash(bytes) ?? checkChange(bytes).hash;
        expected.set(hash, sha256(bytes));
        if (changeDependencyCount(bytes) === 0) initial++;
      }
    } catch (e) {
      if (loaded !== undefined) A.free(loaded);
      if (isWasmTrap(e)) throw e;
      refuseServiceControl("INVALID_AUTOMERGE_BYTES", `invalid snapshot: ${String(e)}`);
    }
    // The loaded document is the engine's from the start, not built again from the admitted
    // changes; admission reads it at each change's heads. Admitted in full, it holds exactly the
    // admitted history.
    const replica = new ServiceControlReplica(options, loaded, SNAPSHOT_SHADOW_WINDOW);
    const fail = (error?: ServiceControlRefusal, message?: string): never => {
      A.free(replica.#doc);
      throw Object.assign(
        new LfcpError(
          "PROFILE_INVALID",
          error?.message ?? message ?? "snapshot has missing changes",
        ),
        { diagnostic: error?.diagnostic ?? "INVALID_AUTOMERGE_BYTES" },
      );
    };
    if (initial !== 1) {
      A.free(replica.#doc);
      refuseServiceControl("INVALID_ROOT", "a snapshot contains one initial change");
    }
    const seen = new Set<string>();
    let waiting = 0;
    // Each twin carrier is checked as its own unit (actor, sequence, signer class) and against the
    // class its change was admitted under; one that disagrees fails the load. A twin whose change
    // still waits for a dependency is checked once the batches are done (false: not yet known).
    let late: ServiceControlUnit[] = [];
    const checkTwin = (unit: ServiceControlUnit): boolean => {
      try {
        const change = checkedChange(unit.bytes, unit.change);
        checkServiceControlUnit(change, unit, options);
        const admitted = replica.#classes.get(change.hash);
        if (admitted === undefined) return false;
        // SC5 does not apply to the Genesis signer's initial change (profile §4): any valid
        // carrier of it counts, whatever its class.
        if (
          change.deps.length > 0 &&
          replica.#admission.writerClassAt(change.deps, unit) !== admitted
        )
          refuseServiceControl("UNAUTHORIZED_WRITER", "a carrier's writer class differs");
      } catch (e) {
        if (isWasmTrap(e)) throw e;
        return fail(refusal(refusedChangeHash(unit.bytes), e));
      }
      onCarrier?.(unit);
      return true;
    };
    for (const batch of batches) {
      const carried: ServiceControlUnit[] = [];
      const twins: ServiceControlUnit[] = [];
      for (const unit of batch) {
        // The unit is named by its current bytes, as replay names it.
        const hash = refusedChangeHash(unit.bytes);
        const digest = hash === undefined ? undefined : expected.get(hash);
        if (hash === undefined || digest === undefined) continue;
        if (!bytesEqual(sha256(unit.bytes), digest)) continue;
        // Another carrier of a change: admitted once, but checked against its own unit below.
        if (seen.has(hash)) {
          twins.push(unit);
          continue;
        }
        seen.add(hash);
        carried.push(unit);
      }
      // Admitted in slices: the decodes of one slice are all a batch holds beyond the replica.
      for (let i = 0; i < carried.length; i += SNAPSHOT_SLICE) {
        const slice = carried.slice(i, i + SNAPSHOT_SLICE);
        const result = replica.receiveChanges(slice);
        if (result.refused[0] !== undefined) return fail(result.refused[0]);
        waiting = result.waiting.length;
        if (onCarrier !== undefined) for (const unit of slice) onCarrier(unit);
      }
      for (const unit of twins) if (!checkTwin(unit)) late.push(unit);
      // A deferred carrier is released once its change is admitted.
      late = late.filter((unit) => {
        const hash = refusedChangeHash(unit.bytes);
        return hash === undefined || !replica.#classes.has(hash) || !checkTwin(unit);
      });
      // Covered units come in causal order: only a bounded few may wait across batches, every
      // carrier held for a dependency (deferred twins included) counting.
      if (waiting + late.length > SNAPSHOT_WAITING_MAX) {
        A.free(replica.#doc);
        throw new LfcpError(
          "MISSING_DEPENDENCY",
          "snapshot covered units must be supplied in causal order",
        );
      }
    }
    for (const unit of late) if (!checkTwin(unit)) return fail();
    if (seen.size !== expected.size) {
      const missing = [...expected.keys()].find((h) => !seen.has(h)) as string;
      A.free(replica.#doc);
      throw new LfcpError(
        "MISSING_DEPENDENCY",
        `snapshot change ${missing} needs its verified carrying unit`,
      );
    }
    if (waiting === 0 && replica.#accepted.size === expected.size) {
      replica.#admission.caughtUp();
      return replica;
    }
    return fail();
  }

  static fromSnapshot(
    plaintext: Uint8Array,
    options: ServiceControlOptions,
    verifiedUnits: readonly ServiceControlUnit[],
    limits: SnapshotLimits = SNAPSHOT_LIMITS_FLOOR,
  ): ServiceControlReplica {
    return ServiceControlReplica.fromSave(
      unframeSnapshot(plaintext),
      options,
      verifiedUnits,
      limits,
    );
  }

  receive(plaintext: Uint8Array, writer: ServiceControlWriter): ServiceControlReceiveResult {
    const change = unframeChange(plaintext);
    return this.receiveChanges([{ ...writer, bytes: change.bytes, change }]);
  }

  /**
   * Admits `units` with the units held before. Admission judges them on its
   * shadow model and applies the admitted ones to the engine in one batch;
   * when the engine refuses that batch, the history before it is admitted
   * again and the batch is judged on the engine path, change by change.
   */
  receiveChanges(units: readonly ServiceControlUnit[]): ServiceControlReceiveResult {
    const held = [...this.#waiting.values()].map((p) => p.unit);
    let result: ServiceControlReceiveResult | undefined;
    try {
      result = this.#receive(units);
      this.#admission.flush();
      return result;
    } catch (e) {
      if (!(e instanceof ServiceControlBatchError)) throw e;
    }
    // A batch flushed inside #receive failed before it recorded any admission.
    const batch = new Set(result?.admitted ?? []);
    const before = [...this.#accepted].filter(([hash]) => !batch.has(hash)).map(([, u]) => u);
    this.#admission = new ServiceControlAdmission(this.#options);
    this.#references = new ReferenceHistory();
    this.#accepted.clear();
    this.#classes.clear();
    this.#waiting.clear();
    this.#sequences.clear();
    this.#made.clear();
    this.#receive(before);
    this.#admission.flush();
    this.#admission.incremental = false;
    try {
      return this.#receive([...held, ...units]);
    } finally {
      this.#admission.incremental = true;
    }
  }

  #receive(units: readonly ServiceControlUnit[]): ServiceControlReceiveResult {
    const refused: ServiceControlRefusal[] = [];
    const pending = new Map(this.#waiting);
    for (const unit of units) {
      let change: CheckedChange | undefined;
      try {
        // A§3.5 (E-030): the change the unit's decode checked is taken as it is, not walked again.
        const { change: checked, ...writer } = unit;
        change = checkedChange(unit.bytes, checked);
        checkServiceControlUnit(change, unit, this.#options);
        if (!pending.has(change.hash))
          pending.set(change.hash, {
            change,
            unit: { ...writer, signer: unit.signer.slice() as PrincipalId, bytes: change.bytes },
          });
      } catch (e) {
        if (isWasmTrap(e)) throw e;
        refused.push(refusal(change?.hash ?? refusedChangeHash(unit.bytes), e));
      }
    }
    const unitOf = (c: CheckedChange) => (pending.get(c.hash) as CheckedUnit).unit;
    const result = admitBatch(
      [...pending.values()].map((p) => p.change),
      this.#history(),
      (c) => {
        this.#classes.set(c.hash, this.#admission.accept(c, unitOf(c)));
      },
    );
    // The engine refused a batch flushed before the engine path: not a refusal of this change.
    for (const r of result.refused)
      if (isWasmTrap(r.error) || r.error instanceof ServiceControlBatchError) throw r.error;
    this.#waiting.clear();
    for (const c of result.admitted) {
      this.#accepted.set(c.hash, unitOf(c));
      this.#sequences.set(c.actor, c.seq);
      const { startOp, ops } = parsedOf(c);
      const made = this.#made.get(c.actor) ?? [];
      made.push({
        start: startOp,
        end: startOp + ops.length,
        hash: c.hash,
        order: this.#accepted.size,
      });
      this.#made.set(c.actor, made);
    }
    for (const c of result.waiting) this.#waiting.set(c.hash, pending.get(c.hash) as CheckedUnit);
    for (const r of result.refused) {
      refused.push(refusal(r.change.hash, r.error, r.held));
      if (r.held) this.#waiting.set(r.change.hash, pending.get(r.change.hash) as CheckedUnit);
    }
    const hashes = (changes: readonly CheckedChange[]) => Object.freeze(changes.map((c) => c.hash));
    return Object.freeze({
      admitted: hashes(result.admitted),
      duplicates: hashes(result.duplicates),
      waiting: hashes(result.waiting),
      refused: Object.freeze(refused),
    });
  }

  /** SOP §14: excluded units and their dependants disappear; held alternatives are retried. */
  rebuildWithout(exclude: Iterable<string>): {
    readonly replica: ServiceControlReplica;
    readonly result: ServiceControlReceiveResult;
  } {
    const removed = new Set(exclude);
    return ServiceControlReplica.fromChanges(
      [...this.#accepted, ...[...this.#waiting].map(([hash, p]) => [hash, p.unit] as const)]
        .filter(([hash]) => !removed.has(hash))
        .map(([, unit]) => unit),
      this.#options,
    );
  }

  /**
   * The writer's own change (§3): `intents` in one change on the local
   * heads, admitted here exactly as a received change is (§4, with the
   * class `writer` has at the control_ref of the unit that will carry it).
   * A change admission refuses throws ServiceControlAdmissionError with its
   * diagnostic, LIMIT_EXCEEDED for an entry over its size, and leaves the
   * replica as it was: the client does not send it ("Couldn't send", §4,
   * §11). Null when the intents change nothing (every value written is
   * the current one). The LFCP actor sequence of `writer` matters only to
   * the initial change (SC0: unit 1).
   */
  write(
    writer: ServiceControlWriter,
    intents: readonly ServiceControlIntent[],
  ): CheckedChange | null {
    if (intents.length === 0) throw new LfcpError("PROFILE_INVALID", "no intent to write");
    const actor = toHex(deriveServiceControlActorId(this.#options.resource, writer.signer));
    const fork = A.clone(this.#doc, { actor });
    const before = A.getHeads(fork).sort().join();
    let bytes: Uint8Array | undefined;
    try {
      const doc = A.change(fork, { time: 0 }, (d) => {
        for (const i of intents) applyServiceControlIntent(d as Record<string, unknown>, i);
      });
      // Values equal to the current ones make no change (getLastLocalChange would
      // then return this actor's previous change).
      if (A.getHeads(doc).sort().join() !== before) bytes = A.getLastLocalChange(doc) ?? undefined;
    } finally {
      A.free(fork);
    }
    if (bytes === undefined) return null;
    const change = checkChange(bytes);
    const r = this.receiveChanges([{ ...writer, bytes: change.bytes, change }]);
    // Admission keeps its own copy of the bytes: `change` is the caller's.
    if (r.admitted.includes(change.hash)) return change;
    const refused = r.refused.find((x) => x.hash === change.hash);
    if (refused !== undefined && !refused.held)
      throw new ServiceControlAdmissionError(
        refused.diagnostic as ServiceControlAdmissionDiagnostic,
        refused.message,
      );
    this.#waiting.delete(change.hash);
    throw new LfcpError(
      "PROFILE_INVALID",
      refused?.message ?? "the change was not admitted on the local heads",
    );
  }

  heads(): string[] {
    return A.getHeads(this.#doc).sort();
  }
  /** The units of every change held here, admitted or waiting, that `other` has not admitted. */
  unitsMissingFrom(other: ServiceControlReplica): ServiceControlUnit[] {
    return [...this.#accepted, ...[...this.#waiting].map(([hash, p]) => [hash, p.unit] as const)]
      .filter(([hash]) => !other.hasChange(hash))
      .map(([, unit]) => unit);
  }
  hasChange(hash: string): boolean {
    return this.#accepted.has(hash);
  }
  changes(): Uint8Array[] {
    return A.getAllChanges(this.#doc);
  }
  save(): Uint8Array {
    return A.save(this.#doc);
  }
  snapshot(): Uint8Array {
    return frameSnapshot(this.save());
  }

  /** §5: the state readers see (now, or at `heads`); invalid entries are left out. */
  validate(heads?: readonly string[]): ServiceControlValidation {
    const resource = toBase64url(this.#options.resource);
    // A§3.5 (E-030): the current state is read on the shadow model, which equals the engine's
    // there, so a write or a receive validates what it changed: on the engine, every read walks
    // the history of its key, which grows with each heartbeat.
    const current = heads === undefined ? this.#admission.current : undefined;
    if (current !== undefined)
      try {
        return validateServiceControlOn(current, resource);
      } catch (e) {
        if (!(e instanceof ShadowUnsupported)) throw e;
      }
    return validateServiceControl(this.#doc, resource, heads);
  }

  /**
   * §2.4: the author of an admitted change is its unit's signer, with the
   * class admission judged it by; never a field of the document. The
   * service checks this before it executes a request (§10).
   */
  authorOf(
    hash: string,
  ): { readonly signer: PrincipalId; readonly writerClass: ServiceControlWriterClass } | undefined {
    const unit = this.#accepted.get(hash);
    const writerClass = this.#classes.get(hash);
    if (unit === undefined || writerClass === undefined) return undefined;
    return Object.freeze({ signer: unit.signer.slice() as PrincipalId, writerClass });
  }

  /**
   * §2.4 for an entry: the admitted changes that created the value
   * `container[key]` holds now (each value of a conflict), with the signer
   * of the unit that carried each and the class admission judged it by. An
   * earlier value since deleted is not its provenance. This is what a client
   * checks before it trusts an entry: `pairing[rid]` admitted from `service`
   * (IDENTITY-PROFILE-01 §5.3 step 4), `requests[rid]` written by itself, an
   * approval created by `root` or `personal` (§7.2).
   */
  creatorsOf(
    container: ServiceControlContainer,
    key: string,
  ): readonly {
    readonly hash: string;
    readonly signer: PrincipalId;
    readonly writerClass: ServiceControlWriterClass;
  }[] {
    const reader = new ScReader(A.getBackend(this.#doc));
    const map = reader.map("_root", container);
    if (map === undefined) return Object.freeze([]);
    // Each value is named by the op that made it, `<counter>@<actor>`.
    const made = reader
      .all(map, key)
      .filter(isObject)
      .map((v) => {
        const [counter, actor] = String(v[1]).split("@");
        return { counter: Number(counter), actor };
      });
    // The changes that made them, in the order they were admitted.
    const creators = new Map<string, number>();
    for (const m of made) {
      const c = this.#madeBy(m.actor ?? "", m.counter);
      if (c !== undefined) creators.set(c.hash, c.order);
    }
    const out: { hash: string; signer: PrincipalId; writerClass: ServiceControlWriterClass }[] = [];
    for (const [hash] of [...creators].sort(([, a], [, b]) => a - b)) {
      const unit = this.#accepted.get(hash);
      const writerClass = this.#classes.get(hash);
      if (unit === undefined || writerClass === undefined) continue;
      out.push({ hash, signer: unit.signer.slice() as PrincipalId, writerClass });
    }
    return Object.freeze(out.map((o) => Object.freeze(o)));
  }

  /** The admitted change of `actor` whose operations include the counter `counter`. */
  #madeBy(actor: string, counter: number) {
    const made = this.#made.get(actor) ?? [];
    if (!Number.isSafeInteger(counter)) return undefined;
    let [lo, hi] = [0, made.length - 1];
    while (lo <= hi) {
      const mid = (lo + hi) >> 1;
      const c = made[mid] as (typeof made)[number];
      if (counter < c.start) hi = mid - 1;
      else if (counter >= c.end) lo = mid + 1;
      else return c;
    }
    return undefined;
  }

  /**
   * Every value `requests[rid]` has held in the admitted history, deleted
   * ones included (SERVICE-CONTROL-PROFILE-01 §7.4 Section rule, condition
   * 1: "present or in `C`'s history"), each with the change that created it
   * (§2.4: its unit's signer and the class admission judged it by). A
   * request is created whole by one change and never written afterwards
   * (§3), so its value is the entry as that change's causal history reads
   * it (§5). A `rid` created by two concurrent changes is a conflicted
   * entry (§5 rule 3: invalid, before and after any deletion) and is left
   * out, as is a value §5 finds invalid. `present`: the entry is in the
   * state readers see now.
   */
  requestHistory(): readonly ServiceControlRequestRecord[] {
    // A§3.5 (E-030): each value as admission read it on the change that made it.
    const now = this.validate().requests;
    const out: ServiceControlRequestRecord[] = [];
    const made = [...this.#admission.requestCreations].sort(([a], [b]) => (a < b ? -1 : 1));
    for (const [rid, creations] of made) {
      const [creation] = creations;
      if (creations.length !== 1 || creation?.request === undefined) continue;
      const author = this.authorOf(creation.hash);
      if (author === undefined) continue;
      out.push(
        Object.freeze({
          rid,
          request: detached(creation.request),
          present: Object.hasOwn(now, rid),
          creators: Object.freeze([Object.freeze({ hash: creation.hash, ...author })]),
        }),
      );
    }
    return Object.freeze(out);
  }

  /**
   * Every value held at `path` (container, key, field…), concurrent values
   * included (SOP §45), as plain JavaScript: what §5 rule 3 reads before it
   * picks one, e.g. two equal maps of one approval or both question markers.
   * Each step but the last follows the engine's projection.
   */
  valuesAt(path: readonly string[]): readonly unknown[] {
    const reader = new ScReader(A.getBackend(this.#doc));
    let obj = "_root";
    for (const key of path.slice(0, -1)) {
      const next = reader.map(obj, key);
      if (next === undefined) return Object.freeze([]);
      obj = next;
    }
    const last = path[path.length - 1];
    if (last === undefined) return Object.freeze([]);
    return Object.freeze(reader.all(obj, last).map((v) => reader.plain(v)));
  }

  /** §2.3: the class a writer would have for a change made on `heads` (the local heads by default). */
  writerClassAt(
    writer: ServiceControlWriter,
    heads: readonly string[] = this.heads(),
  ): ServiceControlWriterClass {
    return this.#admission.writerClassAt(heads, writer);
  }
}

export const serviceControlCodec = Object.freeze({
  dataProfile: SERVICE_CONTROL_PROFILE_ID,
  encode: (change: CheckedChange): Uint8Array => frameChange(change.bytes),
  decode: unframeChange,
});

/**
 * The codec of one unit of C, bound to its Resource and signer (§2: a
 * change in another actor's sequence is CHANGE_ACTOR_MISMATCH). The class
 * rules need C's Control state at control_ref and the document, and stay
 * with ServiceControlReplica.receive.
 */
export function serviceControlCodecFor(unit: {
  readonly resourceId: ResourceId;
  readonly actor: PrincipalId;
}) {
  const actor = serviceControlActorHex(unit.resourceId, unit.actor);
  const bound = (change: CheckedChange): CheckedChange => checkChangeActor(change, actor);
  return Object.freeze({
    dataProfile: SERVICE_CONTROL_PROFILE_ID,
    encode: (change: CheckedChange): Uint8Array => frameChange(bound(change).bytes),
    decode: (plaintext: Uint8Array): CheckedChange => bound(unframeChange(plaintext)),
  });
}

/** The per-unit check of C without a replica (structurally the client's UnitProfile). */
export const serviceControlUnitProfile = Object.freeze({
  dataProfile: SERVICE_CONTROL_PROFILE_ID,
  codecFor: serviceControlCodecFor,
});

export const serviceControlSnapshotCodec = Object.freeze({
  dataProfile: SERVICE_CONTROL_PROFILE_ID,
  encode: frameSnapshot,
  decode: unframeSnapshot,
});
