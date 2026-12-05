// svc-4: local micro-benchmark of loading a Snapshot of C whose ~21k covered units are admitted
// (ServiceControlDataProfile.snapshotBinding().load). Not part of the suite: it runs only with
// LFCP_BENCH_DIR set (a scratch directory holding the generated year, so a capped run measures the
// load alone):
//
//   LFCP_BENCH_DIR=$TMPDIR pnpm exec vitest run <this file>
//   LFCP_BENCH_DIR=$TMPDIR pnpm exec vitest run <this file> \
//     --execArgv=--max-old-space-size=200 --execArgv=--max-semi-space-size=4
//
// The first run writes the year; each run prints the median load time of 3 loads and the peak RSS
// of the process.

import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { dataUnitId, type PrincipalId } from "@openlfcp/core";
import { describe, it } from "vitest";
import { ServiceControlDataProfile, ServiceControlReplica } from "../src/service-control/index.js";
import { syntheticYear } from "./support/service-control-year.js";

const dir = process.env.LFCP_BENCH_DIR;
const DAYS = Number(process.env.LFCP_BENCH_DAYS ?? 395);

interface Cached {
  readonly options: { resource: string; root: string; genesisSigner: string };
  readonly units: { signer: string; seq: number; cls: string; bytes: string }[];
  readonly save: string;
}
const b64 = (u: Uint8Array) => Buffer.from(u).toString("base64");
const unb64 = (s: string) => new Uint8Array(Buffer.from(s, "base64"));

function year(path: string): Cached {
  if (!existsSync(path)) {
    const y = syntheticYear({ days: DAYS, snapshotEveryDays: DAYS });
    const save = ServiceControlReplica.fromChanges(y.units, y.options).replica.save();
    const cached: Cached = {
      options: {
        resource: b64(y.options.resource),
        root: b64(y.options.root),
        genesisSigner: b64(y.options.genesisSigner),
      },
      units: y.units.map((u) => ({
        signer: b64(u.signer),
        seq: u.actorSeq,
        cls: u.signerClass,
        bytes: b64(u.bytes),
      })),
      save: b64(save),
    };
    writeFileSync(path, JSON.stringify(cached));
  }
  return JSON.parse(readFileSync(path, "utf8")) as Cached;
}

describe.skipIf(dir === undefined)("C Snapshot load benchmark", () => {
  it("reports load time and peak RSS", () => {
    const c = year(join(dir as string, `c-snapshot-${DAYS}.json`));
    const options = {
      resource: unb64(c.options.resource) as never,
      root: unb64(c.options.root) as PrincipalId,
      genesisSigner: unb64(c.options.genesisSigner) as PrincipalId,
    };
    const save = unb64(c.save);
    const units = c.units.map((u, i) => {
      const id = new Uint8Array(32);
      new DataView(id.buffer).setUint32(0, i);
      return {
        unitId: dataUnitId(id),
        actor: unb64(u.signer) as PrincipalId,
        seq: u.seq,
        bytes: unb64(u.bytes),
        cls: u.cls,
      };
    });
    const classOf = new Map<object, string>(units.map((u) => [u, u.cls]));
    const times: number[] = [];
    for (let i = 0; i < 3; i++) {
      const profile = new ServiceControlDataProfile({
        ...options,
        signerClassOf: (u) => (classOf.get(u) ?? "other") as "root",
        coveredUnits: () => units,
      });
      const t = performance.now();
      profile.snapshotBinding().load?.(save);
      times.push(performance.now() - t);
    }
    const peak = process.resourceUsage().maxRSS / 1024;
    console.log(
      `BENCH units=${units.length} load ms=${times
        .map((t) => t.toFixed(0))
        .join(
          "/",
        )} median=${[...times].sort((a, b) => a - b)[1]?.toFixed(0)} peakRSS=${peak.toFixed(0)} MiB`,
    );
  }, 900_000);
});
