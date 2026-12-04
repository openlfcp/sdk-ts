// A§3.5 (E-030): a cold client of C decodes each change once. Building the replica from a
// Snapshot and the units that carry its changes, admitting the tail and making a client's reads
// walk each change's bytes once (the canonical walk of §11.3); admission reads the operations
// from that walk, in the form the engine's decode gives them, without decoding the bytes again.

import * as A from "@automerge/automerge";
import { describe, expect, it } from "vitest";
import {
  type CheckedChange,
  changeDecodeCount,
  checkChange,
  decodedView,
  frameChange,
} from "../src/admission/framing.js";
import { ServiceControlReplica, serviceControlCodecFor } from "../src/service-control/index.js";
import {
  edit,
  initial,
  last,
  put,
  request,
  resource,
  root,
  uid,
} from "./support/service-control.js";
import { syntheticYear } from "./support/service-control-year.js";

describe("A§3.5 decode once on a cold client of C", () => {
  const year = syntheticYear({ days: 4 });
  const at = year.snapshots.at(-2) ?? year.units.length;
  const [prefix, tail] = [year.units.slice(0, at), year.units.slice(at)];

  it("decodes each change of the Snapshot and the tail exactly once", () => {
    const snapshot = ServiceControlReplica.fromChanges(prefix, year.options).replica.snapshot();
    expect(tail.length).toBeGreaterThan(0);
    const before = changeDecodeCount();
    const cold = ServiceControlReplica.fromSnapshot(snapshot, year.options, prefix);
    expect(cold.receiveChanges(tail).refused).toEqual([]);
    const state = cold.validate();
    cold.creatorsOf("bindings", Object.keys(state.bindings)[0] ?? "");
    cold.requestHistory();
    expect(changeDecodeCount() - before).toBe(year.units.length);
  });

  it("admits the changes a unit's decode checked without walking them again", () => {
    const received = year.units.map((u) => {
      const codec = serviceControlCodecFor({ resourceId: year.options.resource, actor: u.signer });
      const change = codec.decode(frameChange(u.bytes));
      return { ...u, bytes: change.bytes, change };
    });
    const before = changeDecodeCount();
    const { replica, result } = ServiceControlReplica.fromChanges(received, year.options);
    expect(changeDecodeCount() - before).toBe(0);
    // The same outcome as bytes no decode checked: those are walked, once each.
    const raw = ServiceControlReplica.fromChanges(
      year.units.map((u) => ({ ...u, bytes: u.bytes.slice() })),
      year.options,
    );
    expect(changeDecodeCount() - before).toBe(year.units.length);
    expect(result).toEqual(raw.result);
    expect(replica.heads()).toEqual(raw.replica.heads());
    // The checked change is not kept with the unit (its parsed operations would live on).
    const kept = replica.unitsMissingFrom(ServiceControlReplica.empty(year.options));
    expect(kept.some((u) => "change" in u)).toBe(false);
  });

  it("checks the bytes when the change handed with them is not checkChange's own", () => {
    const [unit] = year.units;
    if (unit === undefined) throw new Error("a unit");
    const change = checkChange(unit.bytes);
    for (const [bytes, handed] of [
      [unit.bytes, change],
      [change.bytes, { ...change }],
    ] as const) {
      const before = changeDecodeCount();
      const { result } = ServiceControlReplica.fromChanges(
        [{ ...unit, bytes, change: handed }],
        year.options,
      );
      expect(changeDecodeCount() - before).toBe(1);
      expect(result.admitted).toEqual([change.hash]);
    }
  });

  it("loads a Snapshot when a unit's handed decode is stale, as it does from the bytes alone", () => {
    const snapshot = ServiceControlReplica.fromChanges(prefix, year.options).replica.snapshot();
    // A decode of other valid bytes, tied to a buffer that now holds this unit's change.
    const [first, other] = [prefix[0], prefix[1]];
    if (first === undefined || other === undefined) throw new Error("units");
    const stale = checkChange(other.bytes);
    const units = prefix.map((u, i) =>
      i === 0 ? { ...first, change: { ...stale, bytes: first.bytes } } : u,
    );
    const fromBytes = ServiceControlReplica.fromSnapshot(snapshot, year.options, prefix);
    const fromStale = ServiceControlReplica.fromSnapshot(snapshot, year.options, units);
    expect(fromStale.heads()).toEqual(fromBytes.heads());
  });

  it("keeps its own bytes of a checked change: the caller's buffer may change", () => {
    const [unit] = year.units;
    if (unit === undefined) throw new Error("a unit");
    const after = checkChange(unit.bytes);
    const before = checkChange(unit.bytes);
    // Cleared after admission: the history rebuilds from the bytes it kept.
    const { replica } = ServiceControlReplica.fromChanges(
      [{ ...unit, bytes: after.bytes, change: after }],
      year.options,
    );
    after.bytes.fill(0);
    const rebuilt = replica.rebuildWithout([]).result;
    expect(rebuilt.refused).toEqual([]);
    expect(rebuilt.admitted).toEqual([after.hash]);
    // Cleared before admission: no longer the bytes checked, so they are checked again.
    before.bytes.fill(0);
    const { result } = ServiceControlReplica.fromChanges(
      [{ ...unit, bytes: before.bytes, change: before }],
      year.options,
    );
    expect(result.admitted).toEqual([]);
    expect(result.refused.map((r) => r.diagnostic)).toEqual(["INVALID_AUTOMERGE_BYTES"]);
  });

  it("checks a received or written change once", () => {
    const [unit] = year.units;
    if (unit === undefined) throw new Error("a unit");
    let before = changeDecodeCount();
    const replica = ServiceControlReplica.empty(year.options);
    expect(replica.receive(frameChange(unit.bytes), unit).admitted.length).toBe(1);
    // frameChange checks the bytes it frames; receive checks them once more.
    expect(changeDecodeCount() - before).toBe(2);
    const root = { signer: year.options.root, signerClass: "root" as const, actorSeq: 1 };
    before = changeDecodeCount();
    const written = ServiceControlReplica.empty(year.options).write(root, [
      { intent: "initialize", attemptId: "once", createdAt: "2026-01-05T00:00:00Z" },
    ]);
    expect(written).not.toBeNull();
    expect(changeDecodeCount() - before).toBe(1);
  });

  it("refuses a unit bound to another signer as before, its actor derived once", () => {
    const root = year.options.root;
    const other = year.units.find((u) => u.signer.some((b, k) => b !== root[k]));
    if (other === undefined) throw new Error("a unit of another signer");
    const replica = ServiceControlReplica.fromChanges(year.units.slice(0, 1), year.options).replica;
    // Twice: the root's actor derived, then taken from the cache. A change of another actor
    // carried by the root's unit is CHANGE_ACTOR_MISMATCH either way.
    for (let i = 0; i < 2; i++) {
      const r = replica.receiveChanges([{ ...other, signer: root, signerClass: "root" }]);
      expect(r.refused.map((x) => x.diagnostic)).toEqual(["CHANGE_ACTOR_MISMATCH"]);
    }
  });

  it("reads each change as the engine's decode gives it", () => {
    for (const { bytes } of year.units) {
      const view = decodedView(checkChange(bytes));
      const engine = A.decodeChange(bytes);
      for (const field of ["hash", "actor", "seq", "startOp", "time", "deps", "ops"] as const)
        expect(view[field]).toEqual(engine[field]);
    }
  });

  describe("a request created after the initial change", () => {
    const options = { resource, root, genesisSigner: root };
    const author = { signer: root, signerClass: "root" as const };
    const genesis = initial();
    const requestBytes = (key: string): Uint8Array =>
      last(
        edit(genesis, root, (d) => {
          put(d.requests, key, request("check"));
          d.requests[key].args.payload = new Uint8Array([1, 2, 3]);
        }),
      );
    const receive = (unit: { bytes: Uint8Array } | { bytes: Uint8Array; change: CheckedChange }) =>
      ServiceControlReplica.fromChanges(
        [
          { ...author, actorSeq: 1, bytes: last(genesis) },
          { ...author, actorSeq: 2, ...unit },
        ],
        options,
      ).replica;

    it("keeps a request whose key is invalid out of the history", () => {
      const replica = receive({ bytes: requestBytes(`${uid(1)}/suffix`) });
      const state = replica.validate();
      expect(state.problems.map((p) => p.diagnostic)).toContain("INVALID_KEY");
      expect(Object.keys(state.requests)).toEqual([]);
      expect(replica.requestHistory()).toEqual([]);
    });

    it("reads a byte value apart from the caller's buffer it was checked in", () => {
      // Node's Buffer: its slice shares the buffer's storage.
      class SharedSlice extends Uint8Array {
        override slice(start?: number, end?: number): Uint8Array<ArrayBuffer> {
          return this.subarray(start, end) as Uint8Array<ArrayBuffer>;
        }
      }
      const bytes = requestBytes(uid(1));
      const input = new SharedSlice(bytes.length);
      input.set(bytes);
      const checked = checkChange(input);
      input.fill(0);
      const payload = (replica: ServiceControlReplica) =>
        Array.from(
          (replica.requestHistory()[0]?.request.args as { payload?: Uint8Array } | undefined)
            ?.payload ?? [],
        );
      const prechecked = receive({ bytes: checked.bytes, change: checked });
      expect(payload(receive({ bytes: checked.bytes }))).toEqual([1, 2, 3]);
      expect(payload(prechecked)).toEqual([1, 2, 3]);
      expect(payload(prechecked.rebuildWithout([]).replica)).toEqual([1, 2, 3]);
    });
  });
});
