import {
  type ControlRecordId,
  type DataUnitId,
  dataEpoch,
  resourceId,
  toHex,
} from "@openlfcp/core";
import {
  dekCommitment,
  importAgreementKey,
  importResourceDEK,
  importSigningKey,
} from "@openlfcp/crypto";
import { InMemoryActorSequenceReservation, InMemoryLfcpStorage } from "@openlfcp/storage";
import {
  type ChainResult,
  type ControlBody,
  type DataProfileCodec,
  principalDescriptorFromKeys,
  rotateEpoch,
  type Signer,
  signControlRecord,
  validateControlChain,
} from "@openlfcp/wire";
import { describe, expect, it, vi } from "vitest";
import { createDataUnit, type DataProfileHandler, DataUnitApplier } from "../src/index.js";

// The profile-agnostic applier with an opaque text profile. The Shared
// Objects profile end to end is conformance/shared-objects/data-unit-apply.test.ts.

const bytes32 = (from: number) => Uint8Array.from({ length: 32 }, (_, i) => (from + i) & 0xff);
const signer = (seed: number): Signer => {
  const key = importSigningKey(bytes32(seed));
  return {
    key,
    descriptor: principalDescriptorFromKeys(key, importAgreementKey(bytes32(seed + 100))),
  };
};
const OWNER = signer(1);
const R = resourceId(bytes32(200));
const PROFILE = "org.example.text.v1";
const DEK0 = importResourceDEK(bytes32(90));

const records: Uint8Array[] = [];
let head: ControlRecordId | null = null;
function add(body: ControlBody) {
  const s = signControlRecord(
    { resourceId: R, controlSeq: BigInt(records.length), prevControlId: head },
    body,
    OWNER,
  );
  records.push(s.bytes);
  head = s.recordId;
}
add({
  type: "GENESIS",
  dataProfile: PROFILE,
  owner: OWNER.descriptor,
  dekCommitment: dekCommitment(R, dataEpoch(0n), DEK0),
  endpoints: [{ url: "wss://a.example.test", priority: 0n }],
  coordinatorUrl: "wss://a.example.test",
});
const chain = validateControlChain(records);
if (chain.kind !== "linear") throw new Error(chain.kind);
const VIEW: Extract<ChainResult, { kind: "linear" }> = chain;

const ascii = (s: string) => Uint8Array.from(s, (c) => c.charCodeAt(0));
const TEXT: DataProfileCodec<string> = {
  dataProfile: PROFILE,
  encode: ascii,
  decode: (plaintext) => String.fromCharCode(...plaintext),
};

/** A text profile that keeps merged values and refuses "boom". */
function textHandler(merged: string[]): DataProfileHandler<string> {
  return {
    dataProfile: PROFILE,
    codecFor: () => TEXT,
    apply: (unit, value) => {
      if (value === "boom") throw Object.assign(new Error("refused"), { code: "TEXT_REFUSED" });
      merged.push(value);
      return { merged: [unit.unitId], objects: [], diagnostics: [] };
    },
    exclude: () => ({ objects: [], pending: [] }),
  };
}

async function units(...values: string[]) {
  const sequences = new InMemoryActorSequenceReservation();
  const out: { bytes: Uint8Array; unitId: DataUnitId }[] = [];
  for (const value of values)
    out.push(
      await createDataUnit({
        view: VIEW,
        controlHead: VIEW.state.head,
        actor: OWNER,
        dek: DEK0,
        sequences,
        previousUnitId: out.at(-1)?.unitId ?? null,
        profile: TEXT,
        value,
      }),
    );
  return out;
}

describe("DataUnitApplier: stale work re-applied after a cutoff (§19.1, §26.2, G-EP5, G-DP1-GAP)", () => {
  // OWNER writes 1, 2, 3 in epoch 0; a Key Epoch closes epoch 0 at OWNER 2,
  // so 3 is stale; the re-applied work is 4 in epoch 1, naming 2.
  const DEK1 = importResourceDEK(bytes32(91));
  const rotation = rotateEpoch(VIEW.state, OWNER, {
    reason: 0n,
    finalFrontier: [{ principalId: OWNER.descriptor.principalId, contiguous: 2n, extras: [] }],
    dek: DEK1,
  });
  const rotated = validateControlChain([...records, rotation.bytes]);
  if (rotated.kind !== "linear") throw new Error(rotated.kind);
  const ROTATED = rotated;
  const deks = (e: bigint) => (e === 0n ? DEK0 : DEK1);
  const build = async () => {
    const [u1, u2, u3] = (await units("one", "two", "three")) as {
      bytes: Uint8Array;
      unitId: DataUnitId;
    }[];
    const sequences = new InMemoryActorSequenceReservation();
    for (let i = 0; i < 3; i++)
      await sequences.reserveNext(VIEW.state.resourceId, OWNER.descriptor.principalId);
    const u4 = await createDataUnit({
      view: ROTATED,
      controlHead: ROTATED.state.head,
      actor: OWNER,
      dek: DEK1,
      sequences,
      previousUnitId: (u2 as { unitId: DataUnitId }).unitId,
      profile: TEXT,
      value: "four",
    });
    expect(u4.seq).toBe(4n);
    return { u1, u2, u3, u4 } as Record<"u1" | "u2" | "u3" | "u4", { bytes: Uint8Array }>;
  };
  const applier = (merged: string[]) =>
    new DataUnitApplier({
      storage: new InMemoryLfcpStorage(),
      dek: deks,
      handlers: [textHandler(merged) as DataProfileHandler<unknown>],
    });

  it("a receiver that knows the cutoff quarantines 3 and links the re-applied 4 across it", async () => {
    const merged: string[] = [];
    const a = applier(merged);
    const { u1, u2, u3, u4 } = await build();
    for (const u of [u1, u2]) await a.receive(ROTATED, u.bytes);
    expect(await a.receive(ROTATED, u3.bytes)).toMatchObject({ kind: "quarantined" });
    expect(await a.receive(ROTATED, u4.bytes)).toMatchObject({ kind: "applied" });
    expect(merged).toEqual(["one", "two", "four"]);
  });

  it("a receiver that merged 3 before the cutoff holds 4 until reconciling excludes 3", async () => {
    const merged: string[] = [];
    const a = applier(merged);
    const { u1, u2, u3, u4 } = await build();
    for (const u of [u1, u2, u3]) await a.receive(VIEW, u.bytes);
    expect(await a.receive(ROTATED, u4.bytes)).toMatchObject({
      kind: "held",
      reason: "PREV_MISMATCH",
    });
    const r = await a.reconcileEpochs(ROTATED);
    expect(r.excluded).toHaveLength(1);
    expect(r.released.map((x) => x.kind)).toEqual(["applied"]);
    expect(merged).toEqual(["one", "two", "three", "four"]);
  });
});

describe("DataUnitApplier (profile-agnostic)", () => {
  it("releases a unit held across an abandoned sequence once its previous unit is accepted (§26.2, G-DP1-GAP)", async () => {
    const merged: string[] = [];
    const storage = new InMemoryLfcpStorage();
    const applier = new DataUnitApplier({
      storage,
      dek: () => DEK0,
      handlers: [textHandler(merged) as DataProfileHandler<unknown>],
    });
    // The writer abandons sequence 3, so sequence 4 links to 2.
    const sequences = new InMemoryActorSequenceReservation();
    const make = (value: string, previousUnitId: DataUnitId | null) =>
      createDataUnit({
        view: VIEW,
        controlHead: VIEW.state.head,
        actor: OWNER,
        dek: DEK0,
        sequences,
        previousUnitId,
        profile: TEXT,
        value,
      });
    const u1 = await make("one", null);
    const u2 = await make("two", u1.unitId);
    await sequences.reserveNext(VIEW.state.resourceId, OWNER.descriptor.principalId); // 3
    const u4 = await make("four", u2.unitId);
    expect(u4.seq).toBe(4n);
    await applier.receive(VIEW, u1.bytes);
    expect(await applier.receive(VIEW, u4.bytes)).toMatchObject({ kind: "held", reason: "GAP" });
    const second = await applier.receive(VIEW, u2.bytes);
    expect(second.kind === "applied" && second.released.map((r) => r.kind)).toEqual(["applied"]);
    expect(merged).toEqual(["one", "two", "four"]);
  });

  it("dispatches accepted units to the Resource's profile once, and replays are duplicates", async () => {
    const merged: string[] = [];
    const storage = new InMemoryLfcpStorage();
    const applier = new DataUnitApplier({
      storage,
      dek: () => DEK0,
      handlers: [textHandler(merged) as DataProfileHandler<unknown>],
    });
    const [u1, u2] = await units("one", "two");
    expect(await applier.receive(VIEW, (u1 as { bytes: Uint8Array }).bytes)).toMatchObject({
      kind: "applied",
      dataProfile: PROFILE,
      haveEligible: false,
    });
    expect(await applier.receive(VIEW, (u2 as { bytes: Uint8Array }).bytes)).toMatchObject({
      kind: "applied",
    });
    expect(await applier.receive(VIEW, (u1 as { bytes: Uint8Array }).bytes)).toMatchObject({
      kind: "duplicate",
    });
    expect(merged).toEqual(["one", "two"]);
  });

  it("reports a profile refusal as profile-rejected and keeps the exact unit", async () => {
    const merged: string[] = [];
    const storage = new InMemoryLfcpStorage();
    const applier = new DataUnitApplier({
      storage,
      dek: () => DEK0,
      handlers: [textHandler(merged) as DataProfileHandler<unknown>],
    });
    const [u] = await units("boom");
    const unit = u as { bytes: Uint8Array; unitId: DataUnitId };
    expect(await applier.receive(VIEW, unit.bytes)).toMatchObject({
      kind: "profile-rejected",
      code: "TEXT_REFUSED",
    });
    const kept = await storage.dataUnits.get(unit.unitId);
    expect([kept?.status, toHex(kept?.bytes ?? new Uint8Array())]).toEqual([
      "profile-rejected",
      toHex(unit.bytes),
    ]);
    expect(merged).toEqual([]);
  });

  it("verifies a unit of an unsupported profile without a DEK", async () => {
    let deks = 0;
    const storage = new InMemoryLfcpStorage();
    const applier = new DataUnitApplier({
      storage,
      dek: () => {
        deks++;
        return DEK0;
      },
      handlers: [],
    });
    const [u] = await units("opaque");
    expect(await applier.receive(VIEW, (u as { bytes: Uint8Array }).bytes)).toMatchObject({
      kind: "profile-unsupported",
      code: "PROFILE_UNSUPPORTED",
    });
    expect(deks).toBe(0);
  });

  it("accepts a unit a loaded Snapshot covers without merging it, so the next unit links (§29, §26.2)", async () => {
    const merged: string[] = [];
    const storage = new InMemoryLfcpStorage();
    const applier = new DataUnitApplier({
      storage,
      dek: () => DEK0,
      handlers: [textHandler(merged) as DataProfileHandler<unknown>],
    });
    const [, u2, u3, u4] = (await units("one", "two", "three", "four")) as {
      bytes: Uint8Array;
      unitId: DataUnitId;
    }[];
    // A Snapshot covered 1..2; 4 arrives first and is held, then 2 (covered), then 3.
    expect(await applier.receive(VIEW, (u4 as { bytes: Uint8Array }).bytes)).toMatchObject({
      kind: "held",
    });
    const covered = await applier.acceptCovered(VIEW, (u2 as { bytes: Uint8Array }).bytes);
    expect(covered).toMatchObject({ kind: "covered", released: [] });
    expect(await storage.dataUnits.get((u2 as { unitId: DataUnitId }).unitId)).toMatchObject({
      status: "merged",
      accepted: true,
      detail: "covered by a Snapshot",
    });
    const third = await applier.receive(VIEW, (u3 as { bytes: Uint8Array }).bytes);
    expect(third.kind === "applied" && third.released.map((r) => r.kind)).toEqual(["applied"]);
    expect(merged).toEqual(["three", "four"]); // "two" was never decrypted or merged
    expect(await applier.acceptCovered(VIEW, (u2 as { bytes: Uint8Array }).bytes)).toMatchObject({
      kind: "duplicate",
    });
  });
});

describe("DataUnitApplier.receiveBatch", () => {
  /** A text profile with applyBatch, counting its calls; "boom" is refused, "wait" buffered. */
  function batchHandler(log: { calls: number; merged: string[] }): DataProfileHandler<string> {
    return {
      ...textHandler(log.merged),
      applyBatch: (batch) => {
        log.calls += 1;
        const merged: DataUnitId[] = [];
        const pending: DataUnitId[] = [];
        const rejected: { unitId: DataUnitId; code: string; message: string }[] = [];
        for (const { unit, value } of batch) {
          if (value === "boom")
            rejected.push({ unitId: unit.unitId, code: "TEXT_REFUSED", message: "refused" });
          else if (value === "wait") pending.push(unit.unitId);
          else {
            log.merged.push(value);
            merged.push(unit.unitId);
          }
        }
        return { merged, pending, rejected, objects: ["o"], diagnostics: [] };
      },
    };
  }
  const applier = (handler: DataProfileHandler<string>) =>
    new DataUnitApplier({
      storage: new InMemoryLfcpStorage(),
      dek: () => DEK0,
      handlers: [handler],
    });

  it("checks every unit and hands the accepted ones to the profile in one call, in order", async () => {
    const log = { calls: 0, merged: [] as string[] };
    const a = applier(batchHandler(log));
    const u = await units("a", "b", "boom", "wait", "c");
    const outcomes = await a.receiveBatch(
      VIEW,
      u.map((x) => x.bytes),
    );
    expect(log.calls).toBe(1);
    expect(log.merged).toEqual(["a", "b", "c"]);
    expect(outcomes.map((o) => o.kind)).toEqual([
      "applied",
      "applied",
      "profile-rejected",
      "profile-pending",
      "applied",
    ]);
    // The batch's objects are reported once, on the last unit merged.
    expect(outcomes.map((o) => ("objects" in o ? o.objects : null))).toEqual([
      [],
      [],
      null,
      null,
      ["o"],
    ]);
    // Receiving them again: duplicates, nothing reaches the profile.
    const again = await a.receiveBatch(
      VIEW,
      u.map((x) => x.bytes),
    );
    expect(again.every((o) => o.kind === "duplicate")).toBe(true);
    expect(log.calls).toBe(1);
  });

  it("releases held units once, after the batch, on the unit they link to (§26.2)", async () => {
    const log = { calls: 0, merged: [] as string[] };
    const a = applier(batchHandler(log));
    const [u1, u2, u3] = (await units("a", "b", "c")).map((u) => u.bytes);
    if (u1 === undefined || u2 === undefined || u3 === undefined) throw new Error("units");
    expect((await a.receive(VIEW, u3)).kind).toBe("held");
    const outcomes = await a.receiveBatch(VIEW, [u1, u2]);
    expect(outcomes.map((o) => o.kind)).toEqual(["applied", "applied"]);
    const second = outcomes[1];
    const released = second !== undefined && "released" in second ? second.released : [];
    expect(released.map((o) => o.kind)).toEqual(["applied"]);
    expect(log.merged).toEqual(["a", "b", "c"]);
  });

  it("rejects a bad signature in a batch exactly as one unit at a time does (pre-verified in parallel)", async () => {
    const u = (await units("a", "b", "c", "d")).map((x) => Uint8Array.from(x.bytes));
    const bad = u[1] as Uint8Array;
    bad[bad.length - 40] = (bad[bad.length - 40] as number) ^ 1; // inside S: still S < L
    const batched = await applier(batchHandler({ calls: 0, merged: [] })).receiveBatch(VIEW, u);
    const single = applier(textHandler([]));
    const alone = [];
    for (const bytes of u) alone.push(await single.receive(VIEW, bytes));
    expect(batched.map((o) => o.kind)).toEqual(["applied", "rejected", "held", "held"]);
    expect(alone.map((o) => o.kind)).toEqual(batched.map((o) => o.kind));
    expect(batched[1]).toEqual(alone[1]);
    expect(batched[1]).toMatchObject({ wireCode: "INVALID_SIGNATURE" });
  });

  it("queues the signature checks on the thread pool in every receive path", async () => {
    const host = "process"; // not named directly: the packages run outside Node too
    const getBuiltin = (globalThis as Record<string, unknown>)[host] as {
      getBuiltinModule: (id: string) => { verify: (...args: unknown[]) => unknown };
    };
    const nodeCrypto = getBuiltin.getBuiltinModule("node:crypto");
    const u = (await units("a", "b")).map((x) => x.bytes);
    await applier(batchHandler({ calls: 0, merged: [] })).receiveBatch(VIEW, u); // detection
    const spy = vi.spyOn(nodeCrypto, "verify");
    const count = async (run: () => Promise<unknown>) => {
      spy.mockClear();
      await run();
      const pool = spy.mock.calls.filter((c) => typeof c[4] === "function").length;
      return { pool, sync: spy.mock.calls.length - pool };
    };
    const want = { pool: 2, sync: 0 };
    expect(
      await count(() => applier(batchHandler({ calls: 0, merged: [] })).receiveBatch(VIEW, u)),
    ).toEqual(want);
    expect(await count(() => applier(textHandler([])).receiveBatch(VIEW, u))).toEqual(want);
    const covered = applier(textHandler([]));
    expect(
      await count(async () => {
        await covered.prepare(VIEW, u);
        for (const bytes of u) await covered.acceptCovered(VIEW, bytes);
      }),
    ).toEqual(want);
    // A mixed DATA_BATCH: one prepare for all; receiveBatch queues nothing more.
    const mixed = applier(textHandler([]));
    expect(
      await count(async () => {
        await mixed.prepare(VIEW, u);
        await mixed.acceptCovered(VIEW, u[0] as Uint8Array);
        await mixed.receiveBatch(VIEW, u.slice(1));
      }),
    ).toEqual(want);
  });

  it("releases held units above a Snapshot-covered unit with no synchronous signature check", async () => {
    const host = "process"; // not named directly: the packages run outside Node too
    const getBuiltin = (globalThis as Record<string, unknown>)[host] as {
      getBuiltinModule: (id: string) => { verify: (...args: unknown[]) => unknown };
    };
    const nodeCrypto = getBuiltin.getBuiltinModule("node:crypto");
    const [u1, u2, u3] = (await units("a", "b", "c")).map((x) => x.bytes);
    if (u1 === undefined || u2 === undefined || u3 === undefined) throw new Error("units");
    await applier(textHandler([])).receiveBatch(VIEW, [u1]); // detection
    const spy = vi.spyOn(nodeCrypto, "verify");
    spy.mockClear();
    try {
      // A DATA_BATCH [u3, u2, u1] with u1 covered, as SyncClient.#onUnits runs it.
      const a = applier(textHandler([]));
      const { held, covered } = await a.transaction(async () => {
        await a.prepare(VIEW, [u3, u2, u1]);
        return {
          held: await a.receiveBatch(VIEW, [u3, u2]),
          covered: await a.acceptCovered(VIEW, u1),
        };
      });
      expect(held.map((o) => o.kind)).toEqual(["held", "held"]);
      expect(covered).toMatchObject({ kind: "covered", released: [{ kind: "applied" }] });
      const pool = spy.mock.calls.filter((c) => typeof c[4] === "function").length;
      expect(spy.mock.calls.length - pool).toBe(0);
    } finally {
      spy.mockRestore();
    }
  });

  it("keeps a wire-size mixed DATA_BATCH's pre-verified answers past a noncanonical signature", async () => {
    const host = "process"; // not named directly: the packages run outside Node too
    const getBuiltin = (globalThis as Record<string, unknown>)[host] as {
      getBuiltinModule: (id: string) => { verify: (...args: unknown[]) => unknown };
    };
    const nodeCrypto = getBuiltin.getBuiltinModule("node:crypto");
    const [a, b] = (await units("a", "b")).map((x) => x.bytes);
    if (a === undefined || b === undefined) throw new Error("units");
    await applier(textHandler([])).receiveBatch(VIEW, [a]); // detection
    // 4,096 distinct pool-eligible signatures (S < L), one covered unit, and one
    // signature with S = 2^256 - 1 that Ed25519 rule 1 rejects: 4,098 objects.
    const uncovered = Array.from({ length: 4096 }, (_, index) => {
      const bytes = Uint8Array.from(b);
      bytes[bytes.length - 32] = index & 0xff;
      bytes[bytes.length - 31] = index >> 8;
      return bytes;
    });
    const noncanonical = Uint8Array.from(b);
    noncanonical.fill(0xff, noncanonical.length - 32);
    const batch = [uncovered[0] as Uint8Array, noncanonical, a, ...uncovered.slice(1)];
    const hex = (bytes: Uint8Array) =>
      Array.from(bytes, (x) => x.toString(16).padStart(2, "0")).join("");
    const spy = vi.spyOn(nodeCrypto, "verify");
    spy.mockClear(); // an earlier spy on verify may still be in place, with its calls
    try {
      const mixed = applier(textHandler([]));
      let head: Awaited<ReturnType<typeof mixed.receiveBatch>> = [];
      // The full-batch prepare, then the ordered checks, as SyncClient.#onUnits runs them.
      await mixed.transaction(async () => {
        await mixed.prepare(VIEW, batch);
        head = await mixed.receiveBatch(VIEW, batch.slice(0, 2));
        await mixed.acceptCovered(VIEW, a);
        await mixed.receiveBatch(VIEW, batch.slice(3));
      });
      const pool = spy.mock.calls.filter((c) => typeof c[4] === "function");
      const sync = spy.mock.calls.length - pool.length;
      expect({ pool: pool.length, sync }).toEqual({ pool: 4097, sync: 0 });
      // Each pool-eligible signature is checked once; the rule-1 failure never is.
      const checked = new Set(pool.map((c) => hex(c[3] as Uint8Array)));
      expect(checked.size).toBe(4097);
      expect(checked.has(hex(noncanonical.subarray(noncanonical.length - 64)))).toBe(false);
      expect(head[1]).toMatchObject({ kind: "rejected", wireCode: "INVALID_SIGNATURE" });
    } finally {
      spy.mockRestore();
    }
  }, 30_000);

  it("keeps a wire-size mixed DATA_BATCH's pre-verified answers through a release inside it", async () => {
    const host = "process"; // not named directly: the packages run outside Node too
    const getBuiltin = (globalThis as Record<string, unknown>)[host] as {
      getBuiltinModule: (id: string) => { verify: (...args: unknown[]) => unknown };
    };
    const nodeCrypto = getBuiltin.getBuiltinModule("node:crypto");
    const [a, b, c] = (await units("a", "b", "c")).map((x) => x.bytes);
    if (a === undefined || b === undefined || c === undefined) throw new Error("units");
    await applier(textHandler([])).receiveBatch(VIEW, [a]); // detection
    const mixed = applier(textHandler([]));
    expect((await mixed.receive(VIEW, b)).kind).toBe("held");
    // a releases the held b (a nested pre-verification); c is covered; then
    // 4,096 distinct pool-eligible signatures: 4,098 objects.
    const tail = Array.from({ length: 4096 }, (_, index) => {
      const bytes = Uint8Array.from(b);
      bytes[bytes.length - 32] = index & 0xff;
      bytes[bytes.length - 31] = index >> 8;
      bytes[bytes.length - 30] = (b[b.length - 30] as number) ^ 1; // never b itself
      return bytes;
    });
    const batch = [a, c, ...tail];
    const hex = (bytes: Uint8Array) =>
      Array.from(bytes, (x) => x.toString(16).padStart(2, "0")).join("");
    const spy = vi.spyOn(nodeCrypto, "verify");
    spy.mockClear();
    try {
      await mixed.transaction(async () => {
        await mixed.prepare(VIEW, batch);
        const [first] = await mixed.receiveBatch(VIEW, [a]);
        expect(first).toMatchObject({ kind: "applied", released: [{ kind: "applied" }] });
        await mixed.acceptCovered(VIEW, c);
        await mixed.receiveBatch(VIEW, tail);
      });
      const pool = spy.mock.calls.filter((call) => typeof call[4] === "function");
      expect(spy.mock.calls.length - pool.length).toBe(0);
      // Each signature (the batch's 4,098 and the released b) goes to the pool once.
      const checked = new Set(pool.map((call) => hex(call[3] as Uint8Array)));
      expect({ pool: pool.length, distinct: checked.size }).toEqual({ pool: 4099, distinct: 4099 });
    } finally {
      spy.mockRestore();
    }
  }, 30_000);

  it("lets an aborted batch's answers go while an unrelated applier's batch is open", async () => {
    const host = "process"; // not named directly: the packages run outside Node too
    const getBuiltin = (globalThis as Record<string, unknown>)[host] as {
      getBuiltinModule: (id: string) => { verify: (...args: unknown[]) => unknown };
    };
    const nodeCrypto = getBuiltin.getBuiltinModule("node:crypto");
    const [a, b] = (await units("a", "b")).map((x) => x.bytes);
    if (a === undefined || b === undefined) throw new Error("units");
    await applier(textHandler([])).receiveBatch(VIEW, [a]); // detection
    // 4,097 distinct pool-eligible signatures, none of them an earlier test's.
    const forged = Array.from({ length: 4097 }, (_, index) => {
      const bytes = Uint8Array.from(b);
      bytes[bytes.length - 32] = index & 0xff;
      bytes[bytes.length - 31] = index >> 8;
      bytes[bytes.length - 29] = (b[b.length - 29] as number) ^ 1;
      return bytes;
    });
    const unrelated = applier(textHandler([]));
    let resume = () => {};
    const wait = new Promise<void>((resolve) => {
      resume = resolve;
    });
    let start = () => {};
    const started = new Promise<void>((resolve) => {
      start = resolve;
    });
    const open = unrelated.transaction(async () => {
      start();
      await wait;
    });
    await started;
    const other = applier(textHandler([]));
    const aborted = (units: readonly Uint8Array[]) =>
      other
        .transaction(async () => {
          await other.prepare(VIEW, units);
          throw new Error("storage failure");
        })
        .catch(() => undefined);
    const spy = vi.spyOn(nodeCrypto, "verify");
    try {
      await aborted(forged.slice(0, 4096)); // fills the cache
      await aborted(forged.slice(4096)); // needs room: one of the first batch's answers is evictable
      spy.mockClear();
      // Answers enter the cache as the pool completes them, so which of the
      // first batch's answers went is not fixed; exactly one of them did.
      await other.prepare(VIEW, forged.slice(0, 4096));
      const pool = spy.mock.calls.filter((call) => typeof call[4] === "function").length;
      expect(pool).toBe(1);
    } finally {
      spy.mockRestore();
      resume();
      await open;
    }
  }, 30_000);

  it("keeps an overlapping call's answers pinned after the call it joined ends", async () => {
    const host = "process"; // not named directly: the packages run outside Node too
    const getBuiltin = (globalThis as Record<string, unknown>)[host] as {
      getBuiltinModule: (id: string) => { verify: (...args: unknown[]) => unknown };
    };
    const nodeCrypto = getBuiltin.getBuiltinModule("node:crypto");
    const [a, b] = (await units("a", "b")).map((x) => x.bytes);
    if (a === undefined || b === undefined) throw new Error("units");
    await applier(textHandler([])).receiveBatch(VIEW, [a]); // detection
    // 4,098 distinct pool-eligible signatures, none of them an earlier test's.
    const forged = Array.from({ length: 4098 }, (_, index) => {
      const bytes = Uint8Array.from(b);
      bytes[bytes.length - 32] = index & 0xff;
      bytes[bytes.length - 31] = (index >> 8) | 0x40;
      bytes[bytes.length - 29] = (b[b.length - 29] as number) ^ 1;
      return bytes;
    });
    const [mine, ...others] = forged as [Uint8Array, ...Uint8Array[]];
    const shared = applier(textHandler([]));
    let finishFirst = () => {};
    const firstMayEnd = new Promise<void>((resolve) => {
      finishFirst = resolve;
    });
    let startFirst = () => {};
    const firstStarted = new Promise<void>((resolve) => {
      startFirst = resolve;
    });
    const first = shared.transaction(async () => {
      startFirst();
      await firstMayEnd;
    });
    await firstStarted;
    const spy = vi.spyOn(nodeCrypto, "verify");
    try {
      const second = shared.transaction(async () => {
        finishFirst();
        await first; // the call it joined has ended; this one is still open
        await shared.prepare(VIEW, [mine]);
        await applier(textHandler([])).prepare(VIEW, others); // needs every unpinned slot
        spy.mockClear();
        await shared.prepare(VIEW, [mine]);
        return spy.mock.calls.filter((call) => typeof call[4] === "function").length;
      });
      expect(await second).toBe(0);
    } finally {
      spy.mockRestore();
      finishFirst();
      await first;
    }
  }, 30_000);

  it.each([
    ["one unit at a time", () => textHandler([])],
    ["applyBatch", () => batchHandler({ calls: 0, merged: [] })],
  ])(
    "releases a reverse-ordered chain with no synchronous signature check (%s)",
    async (_, handler) => {
      const host = "process"; // not named directly: the packages run outside Node too
      const getBuiltin = (globalThis as Record<string, unknown>)[host] as {
        getBuiltinModule: (id: string) => { verify: (...args: unknown[]) => unknown };
      };
      const nodeCrypto = getBuiltin.getBuiltinModule("node:crypto");
      const chain = await units(...Array.from({ length: 16 }, (_, i) => `v${i}`));
      await applier(handler()).receiveBatch(
        VIEW,
        chain.slice(0, 1).map((x) => x.bytes),
      ); // detection
      const spy = vi.spyOn(nodeCrypto, "verify");
      spy.mockClear();
      try {
        const outcomes = await applier(handler()).receiveBatch(
          VIEW,
          chain.map((x) => x.bytes).reverse(),
        );
        const pool = spy.mock.calls.filter((c) => typeof c[4] === "function").length;
        expect(spy.mock.calls.length - pool).toBe(0);
        expect(outcomes.map((o) => o.kind)).toEqual([...Array(15).fill("held"), "applied"]);
        // The first unit releases the next, which releases the one above it, and so on.
        let released = outcomes[15] as {
          released?: readonly { kind: string; released?: unknown }[];
        };
        for (let depth = 0; depth < 15; depth += 1) {
          expect(released.released).toHaveLength(1);
          released = released.released?.[0] as typeof released;
          expect(released).toMatchObject({ kind: "applied" });
        }
      } finally {
        spy.mockRestore();
      }
    },
  );

  it("falls back to one unit at a time without applyBatch, or when it throws", async () => {
    const plain: string[] = [];
    const u = await units("a", "boom", "b");
    const outcomes = await applier(textHandler(plain)).receiveBatch(
      VIEW,
      u.map((x) => x.bytes),
    );
    expect(outcomes.map((o) => o.kind)).toEqual(["applied", "profile-rejected", "applied"]);
    expect(plain).toEqual(["a", "b"]);
    const throwing: string[] = [];
    const failing = applier({
      ...textHandler(throwing),
      applyBatch: () => {
        throw new Error("the profile failed as a whole");
      },
    });
    const isolated = await failing.receiveBatch(
      VIEW,
      u.map((x) => x.bytes),
    );
    expect(isolated.map((o) => o.kind)).toEqual(["applied", "profile-rejected", "applied"]);
    expect(throwing).toEqual(["a", "b"]);
  });
});

describe("DataUnitApplier: the Control state at a unit's control_ref (SERVICE-CONTROL-PROFILE-01 §2.3)", () => {
  it("gives the profile C's state at the unit's head, on receipt and on replay", async () => {
    const seen: (bigint | undefined)[] = [];
    const handler: DataProfileHandler<string> = {
      ...textHandler([]),
      apply: (unit) => {
        seen.push(unit.control?.seq);
        return { merged: [unit.unitId], objects: [], diagnostics: [] };
      },
      has: () => false,
    };
    const storage = new InMemoryLfcpStorage();
    const applier = new DataUnitApplier({
      storage,
      dek: () => DEK0,
      handlers: [handler as DataProfileHandler<unknown>],
    });
    const [u] = await units("one");
    await applier.receive(VIEW, (u as { bytes: Uint8Array }).bytes);
    await applier.replayStored(VIEW);
    expect(seen).toEqual([VIEW.state.seq, VIEW.state.seq]);
  });
});
