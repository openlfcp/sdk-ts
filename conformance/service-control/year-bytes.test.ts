// A§3.5 (svc-7): where the bytes of the synthetic year of C go. The year of T§3 (8 sections, a
// heartbeat every 30 minutes, 20 transitions a day per binding, 2 questions a week per binding,
// the plugin's Snapshot once a week) is written as real signed, encrypted Data Units and
// Snapshots, and the history is counted as the server stores it, per component: every Data
// Unit plus only the latest Snapshot per (resource, publisher), since a Snapshot is a derived
// accelerator and the server keeps one (spec decision). The total must fit the 20 MiB budget
// of the bridge's nightly c-year.yml. The bytes of all weekly Snapshots are still reported
// (`allSnapshotBytes`) as the evidence of what the retention saves. A year takes a minute or
// two, so it runs with LFCP_YEAR_BYTES=1; a shorter year (LFCP_YEAR_DAYS) always runs.

import { dataEpoch, toHex } from "@openlfcp/core";
import { frameSnapshot } from "@openlfcp/shared-objects/admission";
import { ServiceControlReplica } from "@openlfcp/shared-objects/service-control";
import { normalizeLiveHaves, sealSnapshot } from "@openlfcp/wire";
import { describe, expect, it } from "vitest";
import { sealedYear } from "./sealed-year.js";

declare const process: { env: Record<string, string | undefined> };
declare const console: { info(...a: unknown[]): void };

const full = process.env.LFCP_YEAR_BYTES === "1";
const days = Number(process.env.LFCP_YEAR_DAYS ?? (full ? 365 : 14));
const sum = (a: readonly { length: number }[]) => a.reduce((n, x) => n + x.length, 0);

describe("A§3.5 bytes of the synthetic year of C", () => {
  it(`counts the history of ${days} days per component`, async () => {
    const y = await sealedYear(days, 7);
    const changes = y.year.units.map((u) => u.bytes);
    const units = sum(y.sealed);
    let saves = 0;
    let allSnapshots = 0;
    let latestSnapshot = 0;
    for (const [n, at] of y.year.snapshots.entries()) {
      const prefix = y.year.units.slice(0, at);
      // The canonical frontier of the same prefix: per signer, the highest actor sequence held.
      const top = new Map<string, { principalId: (typeof prefix)[number]["signer"]; n: bigint }>();
      for (const u of prefix) {
        const key = toHex(u.signer);
        const n = BigInt(u.actorSeq);
        if (n > (top.get(key)?.n ?? 0n)) top.set(key, { principalId: u.signer, n });
      }
      const save = ServiceControlReplica.fromChanges(prefix, y.year.options).replica.save();
      saves += save.length;
      latestSnapshot = sealSnapshot(
        {
          resourceId: y.resourceId,
          dataEpoch: dataEpoch(0n),
          snapshotSeq: BigInt(n + 1),
          controlHead: y.view.state.head,
          frontier: normalizeLiveHaves(
            [...top.values()].map((t) => ({ principalId: t.principalId, contiguous: t.n })),
          ),
        },
        frameSnapshot(save),
        y.dek,
        y.root,
      ).bytes.length;
      allSnapshots += latestSnapshot;
    }
    const figures = {
      days,
      units: y.sealed.length,
      unitBytes: units,
      automergeChangeBytes: sum(changes),
      envelopeBytes: units - sum(changes),
      envelopeBytesPerUnit: Math.round((units - sum(changes)) / y.sealed.length),
      snapshots: y.year.snapshots.length,
      automergeSaveBytes: saves,
      allSnapshotBytes: allSnapshots,
      latestSnapshotBytes: latestSnapshot,
      historyBytes: units + latestSnapshot,
      budget: 20 * 1024 * 1024,
    };
    console.info(`A§3.5 year bytes: ${JSON.stringify(figures)}`);
    expect(y.sealed.length).toBe(y.year.units.length);
    // A Snapshot carries every change (SOP §13), so the latest one is non-empty.
    expect(latestSnapshot).toBeGreaterThan(0);
    expect(figures.historyBytes).toBeLessThanOrEqual(figures.budget);
  }, 3_600_000);
});
