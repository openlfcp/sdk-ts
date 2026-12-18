// A§3.5 (svc-7h): the cold client on its real path, not on decoded inputs: the synthetic year is
// sealed as signed, encrypted Data Units and a signed Snapshot, and a process of its own with the
// capped V8 heap (--max-old-space-size=200 --max-semi-space-size=4) validates the chain, decodes
// and verifies every stored unit and resolves its writer class at control_ref, receives the latest
// Snapshot and loads it with the admission of its changes, then admits the tail. Phase timings
// (chain, deks, units, start, replay) and the peak RSS are printed and held to the budgets of
// A§3.5: cold <= 10 s, peak RSS <= 350 MiB. A year takes minutes: LFCP_RSS_BENCH=1 runs 365 days
// (LFCP_RSS_DAYS sets another length; 28 days by default).

import { ServiceControlReplica } from "@openlfcp/shared-objects/service-control";
import { describe, expect, it } from "vitest";
import { measureSealedColdClient } from "./cold-client-sealed.mjs";
import { sealedYear } from "./sealed-year.js";

declare const process: { env: Record<string, string | undefined> };
declare const console: { info(...a: unknown[]): void };

const full = process.env.LFCP_RSS_BENCH === "1";
const days = Number(process.env.LFCP_RSS_DAYS ?? (full ? 365 : 28));
const COLD_LIMIT_MS = 10_000;
const RSS_LIMIT_BYTES = 367_001_600;
/** sealed-year.ts's DEK0: bytes32(90). */
const DEK = Uint8Array.from({ length: 32 }, (_, i) => (90 + i) & 0xff);

describe("A§3.5 cold client, real path", () => {
  it(`loads the latest Snapshot and its tail within 10 s and 350 MiB on ${days} days`, async () => {
    const y = await sealedYear(days, 7);
    const at = y.year.snapshots.at(-1) ?? y.year.units.length;
    const { replica, result } = ServiceControlReplica.fromChanges(
      y.year.units.slice(0, at),
      y.year.options,
    );
    expect(result.refused).toEqual([]);
    const snapshot = await y.snapshot(replica.save(), at);
    const tail = y.sealed.length - at;
    const figures = measureSealedColdClient({
      chainRecords: y.chainRecords,
      snapshot,
      units: y.sealed,
      tail,
      dek: DEK,
      options: y.year.options,
    });
    console.info(
      `svc-7h cold client, real path: ${JSON.stringify({ days, units: y.sealed.length, ...figures })}`,
    );
    expect(figures.coveredUnits).toBe(at);
    expect(figures.coldMs).toBeLessThanOrEqual(COLD_LIMIT_MS);
    expect(figures.peakRssBytes).toBeLessThanOrEqual(RSS_LIMIT_BYTES);
  }, 3_600_000);
});
