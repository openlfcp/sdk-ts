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
import {
  InMemoryActorSequenceReservation,
  InMemoryLfcpStorage,
  type StorageWrite,
} from "@openlfcp/storage";
import {
  type ChainResult,
  type DataProfileCodec,
  principalDescriptorFromKeys,
  type Signer,
  signControlRecord,
  validateControlChain,
} from "@openlfcp/wire";
import { describe, expect, it } from "vitest";
import {
  createDataUnit,
  type DataProfileHandler,
  DataUnitApplier,
  EngineGuard,
  isEngineTrap,
  unitItem,
} from "../src/index.js";

// The crash-loop breaker (EngineGuard): a trap is injected through the
// profile handler (a WebAssembly.RuntimeError, as a trapped wasm engine
// throws), and a "restart" is a new applier on the same storage.

const bytes32 = (from: number) => Uint8Array.from({ length: 32 }, (_, i) => (from + i) & 0xff);
const key = importSigningKey(bytes32(1));
const OWNER: Signer = {
  key,
  descriptor: principalDescriptorFromKeys(key, importAgreementKey(bytes32(101))),
};
const R = resourceId(bytes32(200));
const PROFILE = "org.example.text.v1";
const DEK0 = importResourceDEK(bytes32(90));
const genesis = signControlRecord(
  { resourceId: R, controlSeq: 0n, prevControlId: null as ControlRecordId | null },
  {
    type: "GENESIS",
    dataProfile: PROFILE,
    owner: OWNER.descriptor,
    dekCommitment: dekCommitment(R, dataEpoch(0n), DEK0),
    endpoints: [{ url: "wss://a.example.test", priority: 0n }],
    coordinatorUrl: "wss://a.example.test",
  },
  OWNER,
);
const chain = validateControlChain([genesis.bytes]);
if (chain.kind !== "linear") throw new Error(chain.kind);
const VIEW: Extract<ChainResult, { kind: "linear" }> = chain;

const ascii = (s: string) => Uint8Array.from(s, (c) => c.charCodeAt(0));
const text = (p: Uint8Array) => String.fromCharCode(...p);

/** The engine hook: values that trap, how often (Infinity: always). */
interface Engine {
  traps: Map<string, number>;
  /** A decode of these values traps too (always). */
  decodeTraps: Set<string>;
  merged: string[];
  calls: number;
}
const trap = () => new WebAssembly.RuntimeError("unreachable executed");

function engine(traps: Record<string, number> = {}, decodeTraps: string[] = []): Engine {
  return {
    traps: new Map(Object.entries(traps)),
    decodeTraps: new Set(decodeTraps),
    merged: [],
    calls: 0,
  };
}

/** A text profile with applyBatch and has(); a trap kills the batch, like a wasm trap. */
function handler(e: Engine): DataProfileHandler<string> {
  const ids = new Set<string>();
  const codec: DataProfileCodec<string> = {
    dataProfile: PROFILE,
    encode: ascii,
    decode: (p) => {
      if (e.decodeTraps.has(text(p))) throw trap();
      return text(p);
    },
  };
  const one = (unitId: DataUnitId, value: string) => {
    e.calls++;
    const left = e.traps.get(value) ?? 0;
    if (left > 0) {
      e.traps.set(value, left - 1);
      throw trap();
    }
    if (value === "refused") throw Object.assign(new Error("refused"), { code: "TEXT_REFUSED" });
    e.merged.push(value);
    ids.add(toHex(unitId));
  };
  return {
    dataProfile: PROFILE,
    codecFor: () => codec,
    has: (id) => ids.has(toHex(id)),
    apply: (unit, value) => {
      one(unit.unitId, value);
      return { merged: [unit.unitId], objects: [], diagnostics: [] };
    },
    applyBatch: (batch) => {
      for (const { unit, value } of batch) one(unit.unitId, value);
      return {
        merged: batch.map((b) => b.unit.unitId),
        pending: [],
        rejected: [],
        objects: [],
        diagnostics: [],
      };
    },
    exclude: () => ({ objects: [], pending: [] }),
  };
}

const applier = (storage: InMemoryLfcpStorage, e: Engine) =>
  new DataUnitApplier({
    storage,
    dek: () => DEK0,
    handlers: [handler(e) as DataProfileHandler<unknown>],
  });

type U = { bytes: Uint8Array; unitId: DataUnitId };

async function units(...values: string[]): Promise<U[]> {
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
        profile: { dataProfile: PROFILE, encode: ascii, decode: text },
        value,
      }),
    );
  return out;
}

const status = async (s: InMemoryLfcpStorage, id: DataUnitId) =>
  (await s.dataUnits.get(id))?.status;

describe("crash-loop breaker (EngineGuard)", () => {
  it("recognizes engine traps", () => {
    expect(isEngineTrap(trap())).toBe(true);
    expect(isEngineTrap(new Error("Automerge: the module was terminated"))).toBe(true);
    expect(isEngineTrap(new Error("refused"))).toBe(false);
    expect(isEngineTrap("unreachable")).toBe(false);
  });

  it("quarantines a poison unit after it crashed twice alone; its batch neighbours merge", async () => {
    const storage = new InMemoryLfcpStorage();
    const [a, poison, c] = (await units("a", "poison", "c")) as [U, U, U];
    const always = { poison: Number.POSITIVE_INFINITY };
    // Run 1: the batch traps; the process dies (the record stays).
    await expect(
      applier(storage, engine(always)).receiveBatch(
        VIEW,
        [a, poison, c].map((u) => u.bytes),
      ),
    ).rejects.toSatisfy(isEngineTrap);
    expect(await storage.localMarks.get(`applying:units:${toHex(R)}`)).toBeDefined();
    // Run 2 (restart): all three are suspects, replayed alone; "a" merges, the poison traps again.
    // The batch's record was held (its removal waits for the rows), so that crash counted for none.
    const e2 = engine(always);
    await expect(applier(storage, e2).replayStored(VIEW)).rejects.toSatisfy(isEngineTrap);
    expect(e2.merged).toEqual(["a"]);
    // Run 3: the poison traps alone a second time.
    await expect(applier(storage, engine(always)).replayStored(VIEW)).rejects.toSatisfy(
      isEngineTrap,
    );
    // Run 4: the poison crashed twice alone: quarantined, never given to the engine.
    const e3 = engine(always);
    const third = applier(storage, e3);
    const r = await third.replayStored(VIEW);
    expect(r.crashed.map(toHex)).toEqual([toHex(poison.unitId)]);
    expect([...e3.merged].sort()).toEqual(["a", "c"]); // a fresh profile state replays both good units
    expect(await status(storage, poison.unitId)).toBe("local-failure");
    expect((await storage.dataUnits.get(poison.unitId))?.detail).toMatch(
      /^INVALID_AUTOMERGE_BYTES/,
    );
    expect(await status(storage, c.unitId)).toBe("merged");
    // A re-delivered copy never reaches the engine either.
    const calls = e3.calls;
    expect(await third.receive(VIEW, poison.bytes)).toMatchObject({
      kind: "engine-crash",
      code: "INVALID_AUTOMERGE_BYTES",
    });
    expect(e3.calls).toBe(calls);
    // Reported once; the innocent units are no longer suspects.
    expect((await applier(storage, engine()).replayStored(VIEW)).crashed).toEqual([]);
    expect((await storage.localMarks.list(`suspect:${toHex(R)}:`)).map((m) => m.key)).toEqual([
      `suspect:${toHex(R)}:${unitItem(poison.unitId)}`,
    ]);
  });

  it("does not blame a unit for a single crash (the normal crash-restart path)", async () => {
    const storage = new InMemoryLfcpStorage();
    const [a, b] = (await units("a", "b")) as [U, U];
    // The process dies once inside the apply (here a trap; a kill looks the same).
    await expect(
      applier(storage, engine({ b: 1 })).receiveBatch(VIEW, [a.bytes, b.bytes]),
    ).rejects.toSatisfy(isEngineTrap);
    const e = engine();
    const r = await applier(storage, e).replayStored(VIEW);
    expect(r.crashed).toEqual([]);
    expect(e.merged).toEqual(["a", "b"]);
    expect(await status(storage, b.unitId)).toBe("merged");
    expect(await storage.localMarks.list("")).toEqual([]);
  });

  it("an ordinary profile refusal leaves no crash record", async () => {
    const storage = new InMemoryLfcpStorage();
    const [u] = (await units("refused")) as [U];
    const out = await applier(storage, engine()).receive(VIEW, u.bytes);
    expect(out.kind).toBe("profile-rejected");
    expect(await storage.localMarks.list("")).toEqual([]);
  });

  it("a trap in decode is rethrown, not recorded as the unit's local failure", async () => {
    const storage = new InMemoryLfcpStorage();
    const [u] = (await units("bad")) as [U];
    await expect(applier(storage, engine({}, ["bad"])).receive(VIEW, u.bytes)).rejects.toSatisfy(
      isEngineTrap,
    );
    expect(await storage.localMarks.get(`applying:units:${toHex(R)}`)).toBe(
      JSON.stringify({ held: [unitItem(u.unitId)] }),
    );
  });

  it("keeps separate records per scope, and counts a crash once per restart", async () => {
    const storage = new InMemoryLfcpStorage();
    const units = new EngineGuard(storage, "units");
    const snapshots = new EngineGuard(storage, "snapshots");
    await units.recover(R);
    await snapshots.recover(R);
    const s = "snapshot:aa" as const;
    await expect(
      snapshots.run(R, [s], () => {
        throw trap();
      }),
    ).rejects.toSatisfy(isEngineTrap);
    await units.run(R, ["unit:bb"], () => undefined); // a unit apply meanwhile does not clear it
    const after = new EngineGuard(storage, "snapshots");
    expect(await after.recover(R)).toEqual([]);
    expect(after.suspicion(R, s)).toBe(1);
    expect(await after.recover(R)).toEqual([]); // once per guard: no double count
    expect(after.suspicion(R, s)).toBe(1);
  });
});

/** The process dies at a commit: that commit and every later one never reach storage. */
class Crash extends Error {}

/** `inner` seen through a process that dies at its commit number `at` (0-based; Infinity: never). */
function crashing(inner: InMemoryLfcpStorage, at: number) {
  const commits: StorageWrite[][] = [];
  let dead = false;
  const storage = new Proxy(inner, {
    get(target, p) {
      if (p === "commit")
        return async (writes: readonly StorageWrite[]) => {
          if (dead || commits.length === at) {
            dead = true;
            throw new Crash(`crashed at commit ${at}`);
          }
          commits.push([...writes]);
          return target.commit(writes);
        };
      const v = Reflect.get(target, p, target);
      return typeof v === "function" ? v.bind(target) : v;
    },
  });
  return { storage, commits };
}

/**
 * Restarts on `storage` after a crash, replays what is stored and receives
 * all `us` again (delivery is at-least-once): every unit not `blamed` is
 * merged exactly once, the blamed ones are quarantined, and no record is left.
 */
async function restartsClean(
  storage: InMemoryLfcpStorage,
  us: readonly (U & { value: string })[],
  detail: string,
  blamed: readonly U[] = [],
) {
  const e = engine();
  const next = applier(storage, e);
  const replay = await next.replayStored(VIEW);
  expect(replay.crashed.map(toHex), detail).toEqual(blamed.map((u) => toHex(u.unitId)));
  await next.receiveBatch(
    VIEW,
    us.map((u) => u.bytes),
  );
  const isBlamed = (u: U) => blamed.some((b) => toHex(b.unitId) === toHex(u.unitId));
  const good = us.filter((u) => !isBlamed(u));
  expect([...e.merged].sort(), detail).toEqual(good.map((u) => u.value).sort());
  for (const u of good) expect(await status(storage, u.unitId), detail).toBe("merged");
  for (const u of us.filter(isBlamed))
    expect(await status(storage, u.unitId), detail).toBe("local-failure");
  expect(await storage.localMarks.get(`applying:units:${toHex(R)}`), detail).toBeUndefined();
}

const swallowCrash = (e: unknown) => {
  if (!(e instanceof Crash)) throw e;
};

describe("the crash record's removal in the batch's commit", () => {
  it("costs one commit fewer: the record, then the rows with its removal", async () => {
    const { storage, commits } = crashing(new InMemoryLfcpStorage(), Number.POSITIVE_INFINITY);
    const us = await units("a", "b", "c");
    await applier(storage, engine()).receiveBatch(
      VIEW,
      us.map((u) => u.bytes),
    );
    const ops = commits.map((c) => c.map((w) => w.op));
    expect(ops).toEqual([["put-local-mark"], [...us.map(() => "put-data-unit"), "put-local-mark"]]);
    expect(commits[1]?.at(-1)).toEqual({
      op: "put-local-mark",
      key: `applying:units:${toHex(R)}`,
      value: null,
    });
    expect(await storage.localMarks.list("")).toEqual([]);
  });

  it("a crash at any commit of a batch neither loses nor duplicates a unit", async () => {
    const us = (await units("a", "b", "c")).map((u, i) => ({ ...u, value: "abc"[i] as string }));
    const clean = crashing(new InMemoryLfcpStorage(), Number.POSITIVE_INFINITY);
    await applier(clean.storage, engine()).receiveBatch(
      VIEW,
      us.map((u) => u.bytes),
    );
    for (let at = 0; at <= clean.commits.length; at++) {
      const inner = new InMemoryLfcpStorage();
      const { storage } = crashing(inner, at);
      await applier(storage, engine())
        .receiveBatch(
          VIEW,
          us.map((u) => u.bytes),
        )
        .catch(swallowCrash);
      await restartsClean(inner, us, `crash at commit ${at}`);
    }
  });

  it("a suspect's record is removed at once: no crash after that blames it", async () => {
    const us = (await units("a", "b", "c")).map((u, i) => ({ ...u, value: "abc"[i] as string }));
    // One crash on "b" in a batch, counted on a and b (the record made
    // one not held for a batch): both are suspects, received alone next time.
    const before = async () => {
      const inner = new InMemoryLfcpStorage();
      await expect(
        applier(inner, engine({ b: 1 })).receiveBatch(
          VIEW,
          us.slice(0, 2).map((u) => u.bytes),
        ),
      ).rejects.toSatisfy(isEngineTrap);
      const record = `applying:units:${toHex(R)}`;
      const { held } = JSON.parse((await inner.localMarks.get(record)) ?? "") as { held: string[] };
      await inner.commit([{ op: "put-local-mark", key: record, value: JSON.stringify(held) }]);
      return inner;
    };
    const clean = crashing(await before(), Number.POSITIVE_INFINITY);
    await applier(clean.storage, engine()).receiveBatch(
      VIEW,
      us.map((u) => u.bytes),
    );
    const record = `applying:units:${toHex(R)}`;
    for (let at = 0; at <= clean.commits.length; at++) {
      const inner = await before();
      const { storage } = crashing(inner, at);
      await applier(storage, engine())
        .receiveBatch(
          VIEW,
          us.map((u) => u.bytes),
        )
        .catch(swallowCrash);
      // Blamed only by a crash at the suspect's own removal: a direct
      // commit of local marks only, never one holding the batch's rows.
      const removal = clean.commits[at] ?? [];
      const own =
        removal.length > 0 &&
        removal.every((w) => w.op === "put-local-mark") &&
        removal.some((w) => w.op === "put-local-mark" && w.key === record && w.value === null);
      const blamed = own
        ? us.filter((u) =>
            removal.some(
              (w) =>
                w.op === "put-local-mark" &&
                w.key === `suspect:${toHex(R)}:${unitItem(u.unitId)}` &&
                w.value === null,
            ),
          )
        : [];
      await restartsClean(inner, us, `crash at commit ${at}`, blamed);
    }
  });

  it("a unit delivered twice in a batch is one suspect after a crash before the flush", async () => {
    const [a] = (await units("a")) as [U];
    const inner = new InMemoryLfcpStorage();
    // Commit 0 is the record; the process dies at the rows' commit (1).
    const first = engine();
    await applier(crashing(inner, 1).storage, first)
      .receiveBatch(VIEW, [a.bytes, a.bytes])
      .catch(swallowCrash);
    expect(first.merged).toEqual(["a"]);
    expect(await inner.localMarks.get(`applying:units:${toHex(R)}`)).toBe(
      JSON.stringify({ held: [unitItem(a.unitId)] }),
    );
    await restartsClean(inner, [{ ...a, value: "a" }], "duplicate, crash before flush");
  });

  it("a crash after the call, before the rows' commit, counts no crash: a second interruption blames none", async () => {
    const us = (await units("a", "b", "c")).map((u, i) => ({ ...u, value: "abc"[i] as string }));
    // The engine merged all three; the process dies at the rows' commit (1).
    const first = async () => {
      const inner = new InMemoryLfcpStorage();
      const e = engine();
      await applier(crashing(inner, 1).storage, e)
        .receiveBatch(
          VIEW,
          us.map((u) => u.bytes),
        )
        .catch(swallowCrash);
      expect(e.merged).toEqual(["a", "b", "c"]);
      return inner;
    };
    // The retry (suspects, alone) dies at each of its commits in turn, the
    // suspects' own removals after the engine merged included.
    const retry = async (storage: InMemoryLfcpStorage) => {
      const next = applier(storage, engine());
      await next.replayStored(VIEW);
      await next.receiveBatch(
        VIEW,
        us.map((u) => u.bytes),
      );
    };
    const clean = crashing(await first(), Number.POSITIVE_INFINITY);
    await retry(clean.storage as InMemoryLfcpStorage);
    expect(clean.commits.length).toBeGreaterThan(0);
    for (let at = 0; at <= clean.commits.length; at++) {
      const inner = await first();
      await retry(crashing(inner, at).storage as InMemoryLfcpStorage).catch(swallowCrash);
      await restartsClean(inner, us, `second crash at commit ${at}`);
      expect(await inner.localMarks.list(""), `second crash at commit ${at}`).toEqual([]);
    }
  });

  it("an existing record that lists an item twice counts one crash", async () => {
    const storage = new InMemoryLfcpStorage();
    const item = "unit:cc" as const;
    await storage.commit([
      {
        op: "put-local-mark",
        key: `applying:units:${toHex(R)}`,
        value: JSON.stringify([item, item]),
      },
    ]);
    const guard = new EngineGuard(storage, "units");
    expect(await guard.recover(R)).toEqual([]);
    expect(guard.suspicion(R, item)).toBe(1);
  });

  it("a held removal never erases a later unit's crash record", async () => {
    const inner = new InMemoryLfcpStorage();
    const [a, b] = (await units("a", "b")) as [U, U];
    // a goes in (record, then rows with its removal: commits 0-1); b traps
    // the engine after its record (commit 2) and the process dies before
    // its rows are stored (commit 3).
    const { storage } = crashing(inner, 3);
    const first = applier(storage, engine({ b: 1 }));
    await first.receive(VIEW, a.bytes);
    await expect(first.receive(VIEW, b.bytes)).rejects.toSatisfy(isEngineTrap);
    expect(await inner.dataUnits.get(b.unitId)).toBeUndefined();
    // One batch: a again (unsuspected: its removal is held), then b alone, which traps again.
    const second = applier(inner, engine({ b: Number.POSITIVE_INFINITY }));
    await expect(
      second.transaction(async () => {
        await second.receiveBatch(VIEW, [a.bytes]);
        await second.receiveBatch(VIEW, [b.bytes]);
      }),
    ).rejects.toSatisfy(isEngineTrap);
    expect(await inner.localMarks.get(`applying:units:${toHex(R)}`)).toBe(
      JSON.stringify([unitItem(b.unitId)]),
    );
    // b's first record was held: that crash counted none. It traps alone once more.
    await expect(
      applier(inner, engine({ b: Number.POSITIVE_INFINITY })).replayStored(VIEW),
    ).rejects.toSatisfy(isEngineTrap);
    // b crashed twice alone: quarantined at the next start.
    const r = await applier(inner, engine()).replayStored(VIEW);
    expect(r.crashed.map(toHex)).toEqual([toHex(b.unitId)]);
  });
});
