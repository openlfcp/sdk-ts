// A§3.5 (svc-7): a bench of the cold client's load time and peak RSS on a synthetic 365-day history, in a
// process of its own with the capped V8 heap (V8_CAPS: --max-old-space-size=200
// --max-semi-space-size=4). The covered units reach the profile in batches and are released after
// their writer-class check; the Snapshot's changes are all still admitted against them. Runs with
// LFCP_RSS_BENCH=1 (a year takes about a minute to generate); LFCP_RSS_DAYS sets another length.
//   LFCP_RSS_BENCH=1 pnpm exec vitest run --project sdk-ts conformance/service-control/cold-client-rss.test.ts

import { ServiceControlReplica } from "@openlfcp/shared-objects/service-control";
import { describe, expect, it } from "vitest";
import { syntheticYear } from "../../packages/shared-objects/test/support/service-control-year.js";
import { measureColdClient, V8_CAPS } from "./cold-client.mjs";

declare const process: { env: Record<string, string | undefined> };
declare const console: { info(...a: unknown[]): void };

const full = process.env.LFCP_RSS_BENCH === "1";
const days = Number(process.env.LFCP_RSS_DAYS ?? (full ? 365 : 28));
/** A§3.5: the cold connect (latest Snapshot and the tail) takes at most 10 s. */
const COLD_LIMIT_MS = 10_000;
/** The owner's 350 MiB budget (Q-16 (B), Q-17 (A); DECISIONS E27), in bytes. */
const RSS_LIMIT_BYTES = 367_001_600;

describe("A§3.5 cold client load time and peak RSS", () => {
  // The year is built once. The latest Snapshot (and the tail after it) is what a client connects
  // to; the worst case is a client connecting just before the next Snapshot, the tail a whole period.
  const year = syntheticYear({ days, snapshotEveryDays: 7 });
  const cases = [
    { name: "the latest Snapshot and its tail", at: year.snapshots.at(-1) ?? year.units.length },
    {
      name: "the penultimate Snapshot and a whole period of tail",
      at: year.snapshots.at(-2) ?? year.units.length,
    },
  ];
  for (const { name, at } of cases) {
    it(`loads ${name} within 10 s and 350 MiB on ${days} days of history`, () => {
      const prefix = year.units.slice(0, at);
      const { replica, result } = ServiceControlReplica.fromChanges(prefix, year.options);
      expect(result.refused).toEqual([]);
      const tail = year.units.length - at;
      const figures = measureColdClient(replica.snapshot(), year.units, tail, year.options);
      console.info(
        `svc-7 cold client RSS (${name}): ${JSON.stringify({ days, flags: V8_CAPS, units: year.units.length, coveredUnits: at, tail, figures })}`,
      );
      expect(figures.coldConnectMs).toBeLessThanOrEqual(COLD_LIMIT_MS);
      // maxRSS is in KiB, converted to bytes without rounding.
      expect(figures.peakRssBytes).toBeLessThanOrEqual(RSS_LIMIT_BYTES);
    }, 3_600_000);
  }
});
