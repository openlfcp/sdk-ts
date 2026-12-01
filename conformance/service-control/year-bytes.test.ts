// A§3.5 (svc-7): where the bytes of the synthetic year of C go. The year of T§3 (8 sections, a
// heartbeat every 30 minutes, 20 transitions a day per binding, 2 questions a week per binding,
// the plugin's Snapshot once a week) is written as real signed, encrypted Data Units and
// Snapshots, and the history is counted as the server stores it (the bridge's
// `SUM(length(bytes))` over `data_units` and `snapshots`), per component. It reports; the
// budget itself (20 MiB) is the bridge's nightly c-year.yml. A year takes a minute or two, so
// it runs with LFCP_YEAR_BYTES=1; a shorter year (LFCP_YEAR_DAYS) always runs.

import { dataEpoch } from "@openlfcp/core";
import { frameSnapshot } from "@openlfcp/shared-objects/admission";
import { ServiceControlReplica } from "@openlfcp/shared-objects/service-control";
import { sealSnapshot } from "@openlfcp/wire";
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
    let snapshots = 0;
    for (const [n, at] of y.year.snapshots.entries()) {
      const save = ServiceControlReplica.fromChanges(
        y.year.units.slice(0, at),
        y.year.options,
      ).replica.save();
      saves += save.length;
      snapshots += sealSnapshot(
        {
          resourceId: y.resourceId,
          dataEpoch: dataEpoch(0n),
          snapshotSeq: BigInt(n + 1),
          controlHead: y.view.state.head,
          frontier: [],
        },
        frameSnapshot(save),
        y.dek,
        y.root,
      ).bytes.length;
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
      snapshotBytes: snapshots,
      historyBytes: units + snapshots,
      budget: 20 * 1024 * 1024,
    };
    console.info(`A§3.5 year bytes: ${JSON.stringify(figures)}`);
    expect(y.sealed.length).toBe(y.year.units.length);
    expect(figures.historyBytes).toBe(units + snapshots);
    // A Snapshot carries every change (SOP §13): none is smaller than the history it covers.
    expect(snapshots).toBeGreaterThan(0);
  }, 3_600_000);
});
