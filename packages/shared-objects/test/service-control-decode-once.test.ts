// A§3.5 (E-030): a cold client of C decodes each change once. Building the replica from a
// Snapshot and the units that carry its changes, admitting the tail and making a client's reads
// walk each change's bytes once (the canonical walk of §11.3); admission reads the operations
// from that walk, in the form the engine's decode gives them, without decoding the bytes again.

import * as A from "@automerge/automerge";
import { describe, expect, it } from "vitest";
import {
  changeDecodeCount,
  checkChange,
  decodedView,
  frameChange,
} from "../src/admission/framing.js";
import { ServiceControlReplica, serviceControlCodecFor } from "../src/service-control/index.js";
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
    const received = year.units.map((u) => ({
      ...u,
      bytes: serviceControlCodecFor({ resourceId: year.options.resource, actor: u.signer }).decode(
        frameChange(u.bytes),
      ).bytes,
    }));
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
});
