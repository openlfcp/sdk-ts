// A§3.5 (E-030, svc-4f): the cost of admitting a unit of C on a cold client, before and after the
// single check of each change. A receiver decodes the Data Unit (unframeChange, which checks the
// change, §11.3) and hands the decode to admission (ServiceControlUnit.change). Before, admission
// walked the same bytes again; after, it takes the decode. Both run the same fixture and the same
// timing boundary (the decode of every unit plus the admission of the Snapshot); "before" is the
// unit handed without its decode, which is what admission did with it. The counts are asserted, the
// times are reported (they depend on the host). Measured at 7e63d9e (before #53) and at this
// head, 1,493 units, same host: about 145 us per unit before and about 117 us after (warm, median
// of 8), about 210 us and about 155 us on the first, cold run.

import { describe, expect, it } from "vitest";
import { changeDecodeCount, frameChange, unframeChange } from "../src/admission/framing.js";
import { ServiceControlReplica } from "../src/service-control/index.js";
import { syntheticYear } from "./support/service-control-year.js";

describe("A§3.5 per-unit admission cost of a Snapshot of C", () => {
  const year = syntheticYear({ days: 28, snapshotEveryDays: 7 });
  const at = year.snapshots.at(-1) ?? year.units.length;
  const prefix = year.units.slice(0, at);
  const snapshot = ServiceControlReplica.fromChanges(prefix, year.options).replica.snapshot();
  const framed = prefix.map(({ bytes, ...writer }) => ({ writer, plaintext: frameChange(bytes) }));

  const run = (handDecodeOn: boolean) => {
    const before = changeDecodeCount();
    const t = performance.now();
    const units = framed.map(({ writer, plaintext }) => {
      const change = unframeChange(plaintext);
      return handDecodeOn
        ? { ...writer, bytes: change.bytes, change }
        : { ...writer, bytes: change.bytes };
    });
    const replica = ServiceControlReplica.fromSnapshot(snapshot, year.options, units);
    return { replica, ms: performance.now() - t, decodes: changeDecodeCount() - before };
  };

  it("reports the per-unit cost before and after the decode is handed on, same boundary", () => {
    const median = (handDecodeOn: boolean) => {
      const runs = Array.from({ length: 3 }, () => run(handDecodeOn));
      return runs.sort((a, b) => a.ms - b.ms)[1] as ReturnType<typeof run>;
    };
    const old = median(false);
    const now = median(true);
    // Before, the Snapshot's units were walked twice each (decode, then admission); now once.
    expect(old.decodes).toBe(2 * prefix.length);
    expect(now.decodes).toBe(prefix.length);
    expect(now.replica.heads()).toEqual(old.replica.heads());
    expect(now.replica.validate()).toEqual(old.replica.validate());
    const us = (ms: number) => ((ms * 1000) / prefix.length).toFixed(1);
    console.log(
      `per-unit admission, ${prefix.length} units: ${us(old.ms)} us before (decode not handed on), ${us(now.ms)} us after`,
    );
  }, 60_000);
});
