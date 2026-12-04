// A§3.5 (E-030, svc-4f): the cost of admitting a unit of C on a cold client. Each unit's bytes are
// walked once (checkChange, §11.3) however it arrives: as bytes, or already decoded
// (ServiceControlUnit.change, which a caller that decoded the Data Unit hands on). The per-unit
// cost of both is measured and reported; the counts are asserted, the times are not (they depend on the host).

import { describe, expect, it } from "vitest";
import { changeDecodeCount, checkChange } from "../src/admission/framing.js";
import { ServiceControlReplica } from "../src/service-control/index.js";
import { syntheticYear } from "./support/service-control-year.js";

describe("A§3.5 per-unit admission cost of a Snapshot of C", () => {
  const year = syntheticYear({ days: 28, snapshotEveryDays: 7 });
  const at = year.snapshots.at(-1) ?? year.units.length;
  const prefix = year.units.slice(0, at);
  const snapshot = ServiceControlReplica.fromChanges(prefix, year.options).replica.snapshot();

  // One timing boundary for every input: the decode of the units (when they come decoded) and
  // the admission of the Snapshot, from the same raw units.
  const cold = (decode: boolean) => {
    const before = changeDecodeCount();
    const t = performance.now();
    const units = decode
      ? prefix.map((u) => {
          const change = checkChange(u.bytes);
          return { ...u, bytes: change.bytes, change };
        })
      : prefix;
    const replica = ServiceControlReplica.fromSnapshot(snapshot, year.options, units);
    return { replica, ms: performance.now() - t, decodes: changeDecodeCount() - before };
  };

  it("reports the per-unit cost from bytes and from a decode done first, end to end", () => {
    const bytes = cold(false);
    expect(bytes.decodes).toBe(prefix.length);
    // The decode of the Data Unit is inside the timing, so the two are the same work end to end.
    const handed = cold(true);
    // The handed decode is not walked again: the decodes counted are the ones made in the timing.
    expect(handed.decodes).toBe(prefix.length);
    expect(handed.replica.heads()).toEqual(bytes.replica.heads());
    expect(handed.replica.validate()).toEqual(bytes.replica.validate());
    const us = (ms: number) => ((ms * 1000) / prefix.length).toFixed(1);
    console.log(
      `per-unit admission, ${prefix.length} units: ${us(bytes.ms)} us from bytes, ${us(handed.ms)} us decoded first (both include the decode)`,
    );
  });
});
