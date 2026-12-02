import {
  actorSequence,
  controlRecordId,
  dataEpoch,
  dataUnitId,
  principalId,
  resourceId,
} from "@openlfcp/core";
import { describe, expect, it } from "vitest";
import { InMemoryLfcpStorage } from "../src/index.js";
import type { DataUnitRow } from "../src/store.js";

const bytes32 = (n: number): Uint8Array => {
  const b = new Uint8Array(32);
  new DataView(b.buffer).setUint32(0, n);
  b[31] = 7;
  return b;
};
const resource = resourceId(bytes32(1));
const actor = principalId(bytes32(2));
const row = (seq: number): DataUnitRow => ({
  unitId: dataUnitId(bytes32(1000 + seq)),
  resourceId: resource,
  dataEpoch: dataEpoch(1n),
  actor,
  actorSeq: actorSequence(BigInt(seq)),
  prevDataUnitId: null,
  controlHead: controlRecordId(bytes32(3)),
  bytes: Uint8Array.of(seq & 0xff, (seq >> 8) & 0xff, 1),
});

describe("InMemoryLfcpStorage scaling", () => {
  it("recordSeen and commit cost per op stays flat from 5k to 40k units", async () => {
    const storage = new InMemoryLfcpStorage();
    let seq = 1;
    const fill = async (to: number) => {
      for (; seq <= to; seq++) await storage.dataUnits.recordSeen(row(seq));
    };
    const measure = async (): Promise<number> => {
      const ops = 2000;
      const t0 = performance.now();
      for (let i = 0; i < ops; i++, seq++) {
        await storage.dataUnits.recordSeen(row(seq));
        await storage.commit([
          { op: "put-data-unit", unit: row(seq), status: "seen" },
          { op: "set-accepted", unitId: row(seq).unitId, accepted: true },
        ]);
      }
      return (performance.now() - t0) / ops;
    };
    await fill(5000);
    const at5k = await measure();
    await fill(40000);
    const at40k = await measure();
    // 8x the units; a linear scan per op would be ~8x slower.
    expect(at40k).toBeLessThan(Math.max(at5k * 3, 0.05));
  }, 120_000);

  it("expect-previous-unit and reserveNext stay flat on the write path", async () => {
    const storage = new InMemoryLfcpStorage();
    let seq = 1;
    const fill = async (to: number) => {
      for (; seq <= to; seq++)
        await storage.commit([
          { op: "put-data-unit", unit: row(seq), status: "seen" },
          { op: "set-accepted", unitId: row(seq).unitId, accepted: true },
        ]);
    };
    const measure = async (): Promise<number> => {
      const ops = 500;
      const t0 = performance.now();
      for (let i = 0; i < ops; i++, seq++) {
        await storage.commit([
          {
            op: "expect-previous-unit",
            resourceId: resource,
            actor,
            previous: row(seq - 1).unitId,
          },
          { op: "put-data-unit", unit: row(seq), status: "seen" },
          { op: "set-accepted", unitId: row(seq).unitId, accepted: true },
        ]);
        await storage.actorSequences.reserveNext(resource, actor).catch(() => undefined);
      }
      return (performance.now() - t0) / ops;
    };
    await fill(5000);
    const at5k = await measure();
    await fill(40000);
    const at40k = await measure();
    expect(at40k).toBeLessThan(Math.max(at5k * 3, 0.05));
  }, 120_000);

  it("a failed batch rolls back every write, indexes included", async () => {
    const storage = new InMemoryLfcpStorage();
    await storage.dataUnits.recordSeen(row(1));
    const result = storage.commit([
      { op: "put-data-unit", unit: row(2), status: "seen", accepted: true },
      { op: "set-accepted", unitId: row(1).unitId, accepted: true },
      { op: "put-data-unit", unit: { ...row(2), bytes: Uint8Array.of(9) }, status: "seen" },
    ]);
    await expect(result).rejects.toMatchObject({ code: "INVALID_STRUCTURE" });
    expect(await storage.dataUnits.get(row(2).unitId)).toBeUndefined();
    expect((await storage.dataUnits.get(row(1).unitId))?.accepted).toBe(false);
    expect(await storage.dataUnits.at(resource, actor, actorSequence(2n))).toEqual([]);
    expect(await storage.dataUnits.acceptedAt(resource, actor, actorSequence(1n))).toBeUndefined();
    // the stored max is still unit 1's (the rolled-back unit 2 is gone from the index)
    await expect(storage.actorSequences.reserveNext(resource, actor)).rejects.toThrow(/\(1\)/);
  });

  it("a commit after a rolled-back batch applies cleanly", async () => {
    const storage = new InMemoryLfcpStorage();
    await expect(
      storage.commit([
        { op: "put-data-unit", unit: row(1), status: "seen" },
        { op: "put-data-unit", unit: { ...row(1), bytes: Uint8Array.of(9) }, status: "seen" },
      ]),
    ).rejects.toMatchObject({ code: "INVALID_STRUCTURE" });
    await storage.commit([
      { op: "put-data-unit", unit: row(1), status: "seen" },
      { op: "set-accepted", unitId: row(1).unitId, accepted: true },
    ]);
    expect((await storage.dataUnits.get(row(1).unitId))?.accepted).toBe(true);
    expect(await storage.dataUnits.at(resource, actor, actorSequence(1n))).toHaveLength(1);
  });

  it("recordSeen dedups across a commit boundary", async () => {
    const storage = new InMemoryLfcpStorage();
    await storage.dataUnits.recordSeen(row(1));
    await storage.commit([{ op: "put-data-unit", unit: row(2), status: "seen" }]);
    await storage.dataUnits.recordSeen(row(2));
    await storage.dataUnits.recordSeen(row(1));
    expect(await storage.dataUnits.at(resource, actor, actorSequence(1n))).toHaveLength(1);
    expect(await storage.dataUnits.at(resource, actor, actorSequence(2n))).toHaveLength(1);
  });
});
