// A§3.5 (E-030): a cold personal client connecting to C, alone in a process so that its peak RSS
// is its own (typed in cold-client.d.mts: sdk-ts has no Node type definitions). measureColdClient
// writes C's Snapshot and every unit to a file, as a client fetches them, and runs this file on it:
// the child builds the replica from the Snapshot and the units it carries, admits the tail (the
// units after the Snapshot), makes a client's reads of C (validate, creatorsOf, requestHistory)
// and prints one JSON line of its figures.

import { spawnSync } from "node:child_process";
import { closeSync, mkdtempSync, openSync, readSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

// The peak-RSS budget is 350 MiB at 365 days of C: owner-queue Q-16 (B) and Q-17 (A), 2026-11-27, overrides the 200 MiB in ARCHITECTURE §3.5; measured with V8 heap caps; the redesign to 200 MiB is deferred until after 0.6.
// The child runs with a capped V8 heap: the child runs with these flags, and hosts are recommended to run their cold
// client with similar caps (Node: --max-old-space-size=200 --max-semi-space-size=4). Without them
// V8 lets garbage pile up to the default limit and RSS overshoots the budget.
export const V8_CAPS = ["--max-old-space-size=200", "--max-semi-space-size=4"];
const SELF = fileURLToPath(import.meta.url);
const MIB = 2 ** 20;
// Keeps the replica reachable across the final GC, so the live set includes it.
let held;
const b64 = (bytes) => Buffer.from(bytes).toString("base64url");

/** [header length][header JSON][snapshot length][snapshot]{[signer 32][actorSeq u32][class u8][length u32][bytes]}* */
function write(file, snapshot, units, tail, options) {
  const classes = [...new Set(units.map((u) => u.signerClass))];
  const head = Buffer.from(
    JSON.stringify({
      classes,
      tail,
      total: units.length,
      resource: b64(options.resource),
      root: b64(options.root),
      genesisSigner: b64(options.genesisSigner),
    }),
  );
  let size = 8 + head.length + snapshot.length;
  for (const u of units) size += 41 + u.bytes.length;
  const out = Buffer.alloc(size);
  let at = out.writeUInt32LE(head.length, 0);
  at += head.copy(out, at);
  at = out.writeUInt32LE(snapshot.length, at);
  at += Buffer.from(snapshot).copy(out, at);
  for (const u of units) {
    at += Buffer.from(u.signer).copy(out, at);
    at = out.writeUInt32LE(u.actorSeq, at);
    at = out.writeUInt8(classes.indexOf(u.signerClass), at);
    at = out.writeUInt32LE(u.bytes.length, at);
    at += Buffer.from(u.bytes).copy(out, at);
  }
  writeFileSync(file, out);
}

const BATCH = 256;

/**
 * Opens the file as a client reads it: the header and the Snapshot at once, the units a batch at
 * a time (`batches(from, to)`), each unit its own copy as a client holds each unit it decrypted.
 */
function open(file) {
  // Read from the file as a client reads from storage, so the file is not held whole.
  const fd = openSync(file, "r");
  let at = 0;
  const take = (n) => {
    const v = new Uint8Array(n);
    readSync(fd, v, 0, n, at);
    at += n;
    return v;
  };
  const u32 = () => new DataView(take(4).buffer).getUint32(0, true);
  const head = JSON.parse(new TextDecoder().decode(take(u32())));
  const raw = (s) => new Uint8Array(Buffer.from(s, "base64url"));
  const options = {
    resource: raw(head.resource),
    root: raw(head.root),
    genesisSigner: raw(head.genesisSigner),
  };
  const snapshot = take(u32());
  const next = () => {
    const signer = take(32);
    const actorSeq = u32();
    const signerClass = head.classes[take(1)[0]];
    return { signer, actorSeq, signerClass, bytes: take(u32()) };
  };
  return {
    options,
    snapshot,
    tail: head.tail,
    total: head.total,
    close: () => closeSync(fd),
    /** `count` units from the cursor, `BATCH` at a time. */
    *batches(count) {
      for (let done = 0; done < count; ) {
        const n = Math.min(BATCH, count - done);
        yield Array.from({ length: n }, next);
        done += n;
      }
    },
  };
}

async function child(file) {
  const { ServiceControlDataProfile } = await import("@openlfcp/shared-objects/service-control");
  const { checkChange } = await import("@openlfcp/shared-objects/admission");
  const { options, snapshot, tail, total, batches, close } = open(file);
  const base = process.memoryUsage().rss;
  const timed = (f) => {
    const t = performance.now();
    const r = f();
    return [r, Math.round(performance.now() - t)];
  };
  // The client's profile: the Snapshot is loaded through snapshotBinding().load after admission
  // of its changes against the units that carry them (SERVICE-CONTROL-PROFILE-01 §2.5), then the
  // tail is admitted as received units.
  // Covered units reach the profile a batch at a time and are released after their
  // writer-class check (svc-7): the cold client never holds the history the Snapshot covers.
  let n = 0;
  const profile = new ServiceControlDataProfile({
    ...options,
    signerClassOf: (u) => u.signerClass,
    coveredUnitBatches: function* () {
      for (const batch of batches(total - tail))
        yield batch.map((u) => ({
          unitId: Uint8Array.of(n & 255, (n++ >> 8) & 255, 0),
          actor: u.signer,
          seq: u.actorSeq,
          signerClass: u.signerClass,
          bytes: u.bytes,
        }));
    },
  });
  const binding = profile.snapshotBinding();
  const [, fromSnapshot] = timed(() => binding.load(binding.codec.decode(snapshot)));
  const cold = profile.replica;
  const [received, tailMs] = timed(() =>
    profile.applyBatch(
      batches(tail)
        .flatMap((x) => x)
        .map((u, i) => ({
          unit: {
            unitId: Uint8Array.of(i & 255, (i >> 8) & 255, 255),
            actor: u.signer,
            seq: u.actorSeq,
            signerClass: u.signerClass,
          },
          value: checkChange(u.bytes),
        }))
        .toArray(),
    ),
  );
  close();
  if (received.rejected.length > 0) throw new Error("the tail was refused");
  const [state, validate] = timed(() => cold.validate());
  const [, creatorsOf] = timed(() => {
    cold.creatorsOf("bindings", Object.keys(state.bindings)[0] ?? "");
    cold.creatorsOf("approvals", Object.keys(state.approvals)[0] ?? "");
  });
  const [, requestHistory] = timed(() => cold.requestHistory());
  const figures = {
    coldConnectMs: fromSnapshot + tailMs + validate + creatorsOf + requestHistory,
    cold: { fromSnapshot, tail: tailMs, validate, creatorsOf, requestHistory },
    tailUnits: tail,
    // The process with the Snapshot in hand, before the replica is built.
    baseRssMiB: Math.round(base / MIB),
    // maxRSS is in KiB.
    peakRssBytes: process.resourceUsage().maxRSS * 1024,
    peakRssMiB: Math.round((process.resourceUsage().maxRSS * 1024) / MIB),
    heapMiB: Math.round(process.memoryUsage().heapUsed / MIB),
  };
  // The live set: what a full GC keeps with the replica still held (the child runs with --expose-gc).
  held = cold;
  globalThis.gc();
  const after = process.memoryUsage();
  figures.liveHeapMiB = Math.round(after.heapUsed / MIB);
  // Off-heap buffers, Automerge's wasm memory among them.
  figures.arrayBuffersMiB = Math.round(after.arrayBuffers / MIB);
  process.stdout.write(`${JSON.stringify(figures)}\n`);
}

/**
 * From --trace-gc lines ("Scavenge|Mark-Compact <used> (<committed>) -> <used> (<committed>) MB"):
 * the largest heap a GC found (live set plus the garbage V8 let accumulate before collecting) and
 * the largest committed heap. Garbage at the peak is that heap less the live set.
 */
function heapPeak(lines, liveHeapMiB) {
  let peakHeapMiB = 0;
  let peakCommittedMiB = 0;
  for (const l of lines) {
    const m = / ms: \S+ ([\d.]+) \(([\d.]+)\) -> ([\d.]+) \(([\d.]+)\) MB/.exec(l);
    if (m === null) continue;
    peakHeapMiB = Math.max(peakHeapMiB, Number(m[1]));
    peakCommittedMiB = Math.max(peakCommittedMiB, Number(m[2]), Number(m[4]));
  }
  return {
    peakHeapMiB: Math.round(peakHeapMiB),
    peakCommittedHeapMiB: Math.round(peakCommittedMiB),
    garbageAtPeakMiB: Math.round(peakHeapMiB - liveHeapMiB),
  };
}

/** `units`: the history, its last `tail` units after the Snapshot. */
export function measureColdClient(snapshot, units, tail, options) {
  const dir = mkdtempSync(join(tmpdir(), "lfcp-cold-c-"));
  try {
    const file = join(dir, "c.bin");
    write(file, snapshot, units, tail, options);
    const run = spawnSync(
      process.execPath,
      [
        ...V8_CAPS,
        "--expose-gc",
        "--trace-gc",
        ...(process.env.LFCP_COLD_PROF === undefined
          ? []
          : ["--cpu-prof", `--cpu-prof-dir=${process.env.LFCP_COLD_PROF}`]),
        SELF,
        file,
      ],
      {
        encoding: "utf8",
        maxBuffer: 256 * MIB,
      },
    );
    if (run.status !== 0) throw new Error(`cold client exited ${run.status}: ${run.stderr}`);
    const lines = run.stdout.trim().split("\n");
    const figures = JSON.parse(lines.findLast((l) => l.startsWith("{")));
    return { ...figures, ...heapPeak(lines, figures.liveHeapMiB) };
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

if (process.argv[1] === SELF) await child(process.argv[2]);
