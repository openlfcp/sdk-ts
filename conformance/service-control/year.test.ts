// A§3.5 (E-030): history, admission and cold connect of C on a bridge-style synthetic history,
// held to the budget: history (every stored Data Unit and the plugin's latest Snapshot, E27) ≤ 32 MiB,
// admission ≤ 5 s, cold connect ≤ 15 s by the median of 3 runs on one year, peak RSS ≤ 350 MiB. LFCP_SC_YEAR=14,365 runs those lengths
// in days and prints the figures (cold-sync.test.ts holds the cold receive of the units). Cold connect here is the SDK's part: the replica from the plugin's latest
// Snapshot (weekly) and the units it carries, the tail after it, then the reads a client makes of C (validate, creatorsOf, requestHistory), here and
// again in a process of its own for its peak RSS (budget ≤ 350 MiB, enforced; cold-client.mjs). The 350 MiB budget: owner-queue Q-16 (B) and Q-17 (A), 2026-11-27, overrides the 200 MiB in ARCHITECTURE §3.5; measured with V8 heap caps; the redesign to 200 MiB is deferred until after 0.6.
// The V8 caps are (--max-old-space-size=200 --max-semi-space-size=4, V8_CAPS in cold-client.mjs); hosts are
// recommended to run their cold client with similar caps.

import { checkChange } from "@openlfcp/shared-objects/admission";
import {
  ServiceControlAdmission,
  ServiceControlReplica,
} from "@openlfcp/shared-objects/service-control";
import { describe, expect, it } from "vitest";
import { syntheticYear } from "../../packages/shared-objects/test/support/service-control-year.js";
import { measureColdClient } from "./cold-client.mjs";
import { sealedYear } from "./sealed-year.js";

const DAYS = (process.env.LFCP_SC_YEAR ?? "")
  .split(",")
  .filter((d) => d !== "")
  .map(Number);

const MIB = 2 ** 20;
/** History of C ≤ 32 MiB: the owner's A§3.5 budget for 0.6 (all units and the latest Snapshot, E27). */
const HISTORY_LIMIT_BYTES = 32 * MIB;
/**
 * Cold connect ≤ 15 s by the median of 3 runs in one job, each a cold client of its own on the
 * same generated year: the owner's 0.6 gate (owner-queue Q-32, 2026-12-04; E27). The runner's
 * speed varies about 1.6x between runs. 10 s is the post-0.6 target.
 */
const COLD_CONNECT_RUNS = 3;
const MEDIAN_COLD_CONNECT_LIMIT_MS = 15_000;

const median = (xs: readonly number[]) => {
  const s = [...xs].sort((a, b) => a - b);
  const m = s.length >> 1;
  return s.length % 2 === 1
    ? (s[m] as number)
    : Math.round(((s[m - 1] as number) + (s[m] as number)) / 2);
};

/**
 * The bytes the server retains for C (E27, A§3.5): every Data Unit, signed and encrypted as
 * stored, and the plugin's latest Snapshot as stored (earlier Snapshots are dropped, not history).
 */
async function retainedHistory(days: number): Promise<{ units: number; snapshot: number }> {
  const { year, sealed, snapshot } = await sealedYear(days);
  const latest = year.snapshots.at(-1) ?? 0;
  const { replica, result } = ServiceControlReplica.fromChanges(
    year.units.slice(0, latest),
    year.options,
  );
  expect(result.refused).toEqual([]);
  return {
    units: sealed.reduce((n, u) => n + u.length, 0),
    snapshot: (await snapshot(replica.save(), latest)).length,
  };
}

const timed = <T>(f: () => T): [T, number] => {
  const t = performance.now();
  const r = f();
  return [r, Math.round(performance.now() - t)];
};

describe.skipIf(DAYS.length === 0)("A§3.5 admission and cold connect of C", () => {
  for (const days of DAYS)
    it(`${days} days of bridge-style history`, async () => {
      const [year, generate] = timed(() => syntheticYear({ days, snapshotEveryDays: 7 }));
      // The worst case: a client connecting just before the plugin's next Snapshot, the tail a
      // whole period (the last Snapshot is taken at the end of the history).
      const at = year.snapshots.at(-2) ?? year.units.length;
      const [prefix, tail] = [year.units.slice(0, at), year.units.slice(at)];
      const [admitted, before] = timed(() =>
        ServiceControlReplica.fromChanges(prefix, year.options),
      );
      expect(admitted.result.refused).toEqual([]);
      const replica = admitted.replica;
      const snapshot = replica.snapshot();
      const [rest, after] = timed(() => replica.receiveChanges(tail));
      expect(rest.refused).toEqual([]);
      const admission = before + after;
      const [, engine] =
        days <= 31
          ? timed(() => {
              const full = new ServiceControlAdmission(year.options, { incremental: false });
              // The engine path alone, as before E-030 (admission only, no sequence checks).
              for (const u of year.units) full.accept(checkChange(u.bytes), u);
            })
          : [undefined, Number.NaN];
      const [cold, fromSnapshot] = timed(() =>
        ServiceControlReplica.fromSnapshot(snapshot, year.options, prefix),
      );
      const [, tailMs] = timed(() => cold.receiveChanges(tail));
      const [state, validate] = timed(() => cold.validate());
      const [, creatorsOf] = timed(() => {
        cold.creatorsOf("bindings", Object.keys(state.bindings)[0] ?? "");
        cold.creatorsOf("approvals", Object.keys(state.approvals)[0] ?? "");
      });
      const [, requestHistory] = timed(() => cold.requestHistory());
      const retained = await retainedHistory(days);
      const historyBytes = retained.units + retained.snapshot;
      // The same year each time: Q-32 measures cold connect 3 times, the year is not regenerated.
      const coldClients = Array.from({ length: COLD_CONNECT_RUNS }, () =>
        measureColdClient(snapshot, year.units, tail.length, year.options),
      );
      const coldClientConnectMs = coldClients.map((c) => c.coldConnectMs);
      const figures = {
        days,
        units: year.units.length,
        unitMiB: +(retained.units / MIB).toFixed(2),
        snapshots: year.snapshots.length,
        latestSnapshotMiB: +(retained.snapshot / MIB).toFixed(2),
        historyBytes,
        historyMiB: +(historyBytes / MIB).toFixed(2),
        generateMs: generate,
        admissionMs: admission,
        engineAdmissionMs: engine,
        tailUnits: tail.length,
        coldConnectMs: fromSnapshot + tailMs + validate + creatorsOf + requestHistory,
        cold: { fromSnapshot, tail: tailMs, validate, creatorsOf, requestHistory },
        heapMiB: Math.round(process.memoryUsage().heapUsed / 2 ** 20),
        rssMiB: Math.round(process.memoryUsage().rss / 2 ** 20),
        coldClientConnectMs,
        coldClientConnectMedianMs: median(coldClientConnectMs),
        coldClientConnectLimitMs: MEDIAN_COLD_CONNECT_LIMIT_MS,
        coldClientPeakRssMiB: Math.max(...coldClients.map((c) => c.peakRssMiB)),
        coldClients,
      };
      console.info(`E-030 C admission: ${JSON.stringify(figures)}`);
      expect(historyBytes).toBeLessThanOrEqual(HISTORY_LIMIT_BYTES);
      // A§3.5: admission ≤ 5 s; cold connect ≤ 15 s by the median of the 3 cold clients (Q-32,
      // 2026-12-04, and E27; 10 s is the post-0.6 target). The cold client loads the Snapshot
      // through ServiceControlDataProfile.snapshotBinding().load, §2.5.
      expect(figures.admissionMs).toBeLessThanOrEqual(5_000);
      expect(figures.coldClientConnectMedianMs).toBeLessThanOrEqual(MEDIAN_COLD_CONNECT_LIMIT_MS);
      // Peak RSS ≤ 350 MiB is the third budget (owner-queue Q-16 (B) and Q-17 (A), 2026-11-27, overrides the 200 MiB in ARCHITECTURE §3.5; measured with V8 heap caps; the redesign to 200 MiB is deferred until after 0.6): the JS client's
      // cold-connect peak at 365 days of C, the highest of the 3 cold clients; 200 MiB is not
      // required. Always enforced.
      expect(figures.coldClientPeakRssMiB).toBeLessThanOrEqual(350);
    }, 3_600_000);
});
