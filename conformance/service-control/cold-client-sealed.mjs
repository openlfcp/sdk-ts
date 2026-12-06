// A§3.5 (svc-7h): the cold personal client of C on its real path, in a process of its own under the
// capped V8 heap. measureSealedColdClient writes C's control chain, its latest sealed Snapshot and
// every sealed Data Unit to a file, as a client holds them in storage, and runs this file on it. The
// child does what a host does after the sync of the chain: validates the chain, resolves the DEK,
// decodes and verifies every stored unit (receiveDataUnit: signature, chain, actor chain, DEK) and
// resolves its writer class at its control_ref, receives the Snapshot (receiveSnapshot) and loads
// it through the profile's snapshotBinding().load with the units that carry it, then admits the
// tail through the applier. It prints one JSON line of phase timings and the peak RSS:
//   chainMs, deksMs, unitsMs, startMs, replayMs (each the time of the phase), coldMs (their sum).
// The wire, the server and storage I/O are not part of it; the units are read from the file.

import { spawnSync } from "node:child_process";
import { closeSync, mkdtempSync, openSync, readSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const V8_CAPS = ["--max-old-space-size=200", "--max-semi-space-size=4"];
const SELF = fileURLToPath(import.meta.url);
const MIB = 2 ** 20;
const b64 = (bytes) => Buffer.from(bytes).toString("base64url");
const BATCH = 256;

/** [head length][head JSON][{length u32, bytes}: chain records][snapshot length][snapshot]{[length][unit]}* */
function write(file, input) {
  const head = Buffer.from(
    JSON.stringify({
      resource: b64(input.options.resource),
      dek: b64(input.dek),
      records: input.chainRecords.length,
      units: input.units.length,
      tail: input.tail,
    }),
  );
  const parts = [Buffer.alloc(4), head];
  parts[0].writeUInt32LE(head.length);
  const framed = (bytes) => {
    const n = Buffer.alloc(4);
    n.writeUInt32LE(bytes.length);
    parts.push(n, Buffer.from(bytes));
  };
  for (const r of input.chainRecords) framed(r);
  framed(input.snapshot);
  for (const u of input.units) framed(u);
  writeFileSync(file, Buffer.concat(parts));
}

async function child(file) {
  const started = performance.now();
  const { DataUnitApplier } = await import("@openlfcp/client");
  const { serviceControlSignerFacts } = await import("@openlfcp/client");
  const { SqliteLfcpStorage } = await import("@openlfcp/storage-node");
  const { importResourceDEK, holdPreparedEd25519 } = await import("@openlfcp/crypto");
  const { toHex, fromHex } = await import("@openlfcp/core");
  const { ServiceControlDataProfile, serviceControlSignerClass, serviceControlSnapshotCodec } =
    await import("@openlfcp/shared-objects/service-control");
  const wire = await import("@openlfcp/wire");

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
  const next = () => take(u32());
  const records = Array.from({ length: head.records }, next);
  const snapshotBytes = next();
  const resource = raw(head.resource);
  const phases = {};
  const rss = {};
  const mark = (name, t0) => {
    phases[name] = Math.round(performance.now() - t0);
    // The peak resident set at the end of the phase, in MiB.
    rss[name.replace("Ms", "")] = Math.round((process.resourceUsage().maxRSS * 1024) / MIB);
  };

  let t = performance.now();
  const view = wire.validateControlChain(records);
  if (view.kind !== "linear") throw new Error(`chain ${view.kind}`);
  mark("chainMs", t);
  const genesis = wire.decodeControlRecord(records[0]);
  const options = {
    resource,
    root: genesis.body.owner.principalId,
    genesisSigner: wire.controlRecordSigner(genesis),
  };

  t = performance.now();
  const dek = importResourceDEK(raw(head.dek));
  mark("deksMs", t);

  // The SeenUnits of the fetch, indexed by actor (the wire package's InMemorySeenUnits scans every
  // accepted unit on each acceptedIn).
  const accepted = new Map();
  const seenIds = new Map();
  const seen = {
    recordSignatureValid: (r, actor, seq, unitId) => {
      const k = `${toHex(actor)}:${seq}`;
      let ids = seenIds.get(k);
      if (ids === undefined) {
        ids = new Map();
        seenIds.set(k, ids);
      }
      const firstSeen = !ids.has(toHex(unitId));
      ids.set(toHex(unitId), unitId);
      const unitIds = [...ids.entries()].sort(([a], [b]) => (a < b ? -1 : 1)).map(([, id]) => id);
      return Promise.resolve({ unitIds, firstSeen });
    },
    acceptedAt: (r, actor, seq) => Promise.resolve(accepted.get(toHex(actor))?.get(BigInt(seq))),
    // Looked up by sequence, bounded by what is accepted: a scan of the actor's whole map per call
    // is quadratic over a year.
    acceptedIn: (r, actor, from, to) => {
      const bySeq = accepted.get(toHex(actor));
      const out = [];
      if (bySeq !== undefined)
        for (let q = BigInt(from); q <= BigInt(to) && q <= bySeq.max; q++) {
          const unitId = bySeq.get(q);
          if (unitId !== undefined) out.push({ seq: q, unitId });
        }
      return Promise.resolve(out);
    },
    markAccepted: (r, actor, seq, unitId) => {
      let m = accepted.get(toHex(actor));
      if (m === undefined) {
        m = new Map();
        m.max = 0n;
        accepted.set(toHex(actor), m);
      }
      m.set(BigInt(seq), unitId);
      if (BigInt(seq) > m.max) m.max = BigInt(seq);
      return Promise.resolve();
    },
  };
  const signerClassOf = (u) =>
    u.control === undefined
      ? "other"
      : serviceControlSignerClass(serviceControlSignerFacts(u.control, u.actor));
  const shape = new ServiceControlDataProfile({ ...options, signerClassOf });

  // Units: every stored unit before the tail is decoded and verified, its writer class resolved at
  // its control_ref, as the bridge host does before the Snapshot's load.
  t = performance.now();
  const covered = [];
  // Where the units start: the sync client reads them again after the Snapshot's load.
  const unitsAt = at;
  // LFCP_COLD_HOST=bridge: the loop as the bridge host writes it (a unit at a time, parsed twice,
  // each signature checked in line, the change handed over as bytes). Default: the same public
  // entry points used as they are documented for a batch: each batch parsed once and its
  // signatures pre-verified together (prepareDataUnits, on the crypto thread pool), the parsed unit
  // given to receiveDataUnit, the decoded change given to the profile with the bytes.
  const asBridge = process.env.LFCP_COLD_HOST === "bridge";
  const one = async (bytes, parsed) => {
    const { payload } = parsed ?? wire.parseDataUnit(bytes);
    const r = await wire.receiveDataUnit(view, bytes, {
      seen,
      dek: () => dek,
      profile: shape.codecFor({ resourceId: resource, actor: payload.actor }),
      ...(asBridge ? {} : { parsed }),
    });
    if (r.kind !== "accepted") throw new Error(`a unit of C was not received: ${r.kind}`);
    covered.push({
      unitId: r.unitId,
      actor: r.actor,
      seq: r.seq,
      control: view.stateAt(payload.controlHead),
      bytes: r.value.bytes,
      ...(asBridge ? {} : { change: r.value }),
    });
  };
  const coveredCount = head.units - head.tail;
  for (let i = 0; i < coveredCount; i += BATCH) {
    const bytes = Array.from({ length: Math.min(BATCH, coveredCount - i) }, next);
    if (asBridge) {
      for (const b of bytes) await one(b);
      continue;
    }
    const parsed = bytes.map((b) => wire.parseDataUnit(b));
    const hold = holdPreparedEd25519();
    try {
      await wire.prepareDataUnits(view, parsed, hold);
      for (const [k, b] of bytes.entries()) await one(b, parsed[k]);
    } finally {
      hold.release();
    }
  }
  mark("unitsMs", t);

  // Start: the Snapshot received and loaded with the admission of its changes.
  t = performance.now();
  let coveredNow = covered;
  const profile = new ServiceControlDataProfile({
    ...options,
    signerClassOf,
    ...(process.env.LFCP_COLD_BATCHES === "1"
      ? {
          coveredUnitBatches: function* () {
            for (let i = 0; i < coveredNow.length; i += BATCH) yield coveredNow.slice(i, i + BATCH);
            coveredNow = [];
          },
        }
      : { coveredUnits: () => coveredNow }),
  });
  const received = await wire.receiveSnapshot(view, snapshotBytes, {
    dek: () => dek,
    profile: serviceControlSnapshotCodec,
  });
  if (received.kind !== "accepted") throw new Error(`snapshot ${received.kind}`);
  profile.snapshotBinding().load(received.value);
  coveredNow = [];
  mark("startMs", t);

  // Replay: the sync client fetches the history again after the Snapshot's load: the units the
  // Snapshot covers are accepted as covered (signature and chain checks, no DEK, never merged
  // again), the units after it are received and merged.
  t = performance.now();
  at = unitsAt;
  const storage = SqliteLfcpStorage.open(`${file}.sqlite`);
  const applier = new DataUnitApplier({
    storage,
    dek: () => dek,
    handlers: [profile],
  });
  for (let i = 0; i < head.units; i += BATCH) {
    const units = Array.from({ length: Math.min(BATCH, head.units - i) }, next);
    const outcomes = [];
    await applier.transaction(async () => {
      // As the sync client does: every signature of the batch is pre-verified in one pass.
      await applier.prepare(view, units);
      const split = Math.max(0, Math.min(units.length, coveredCount - i));
      for (const bytes of units.slice(0, split))
        outcomes.push(await applier.acceptCovered(view, bytes));
      if (split < units.length)
        outcomes.push(...(await applier.receiveBatch(view, units.slice(split))));
    });
    for (const o of outcomes)
      if (o.kind !== "applied" && o.kind !== "covered")
        throw new Error(
          `tail: ${JSON.stringify(o, (_, v) => (typeof v === "bigint" ? String(v) : v instanceof Uint8Array ? undefined : v))}`,
        );
  }
  mark("replayMs", t);
  closeSync(fd);
  storage.close();
  const state = profile.replica.validate();
  void state;
  void fromHex;

  const peak = process.resourceUsage().maxRSS * 1024;
  process.stdout.write(
    `${JSON.stringify({
      coldMs: Math.round(performance.now() - started),
      phases,
      peakRssMiBAfter: rss,
      coveredUnits: head.units - head.tail,
      tailUnits: head.tail,
      peakRssBytes: peak,
      peakRssMiB: Math.round(peak / MIB),
    })}\n`,
  );
}

/**
 * `input`: { chainRecords, snapshot (sealed bytes), units (sealed bytes, the history in causal
 * order, its last `tail` after the Snapshot), tail, dek, options }.
 */
export function measureSealedColdClient(input) {
  const dir = mkdtempSync(join(tmpdir(), "lfcp-cold-sealed-"));
  try {
    const file = join(dir, "c.bin");
    write(file, input);
    const prof =
      process.env.LFCP_COLD_PROF === undefined
        ? []
        : ["--cpu-prof", `--cpu-prof-dir=${process.env.LFCP_COLD_PROF}`];
    const run = spawnSync(process.execPath, [...V8_CAPS, ...prof, SELF, file], {
      encoding: "utf8",
      maxBuffer: 256 * MIB,
    });
    if (run.status !== 0) throw new Error(`cold client exited ${run.status}: ${run.stderr}`);
    return JSON.parse(
      run.stdout
        .trim()
        .split("\n")
        .findLast((l) => l.startsWith("{")),
    );
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

if (process.argv[1] === SELF) await child(process.argv[2]);
