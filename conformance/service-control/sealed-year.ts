// A bridge-style synthetic history of C (syntheticYear) sealed as real signed, encrypted Data
// Units, and the C profile a receiving client runs: shared by the receive-path tests of C.

import {
  createDataUnit,
  createSnapshot,
  type DataProfileHandler,
  DataUnitApplier,
  type DataUnitApplierOptions,
  leafPayload,
  signChain,
} from "@openlfcp/client";
import {
  type ControlRecordId,
  type DataUnitId,
  dataEpoch,
  type PrincipalId,
  toHex,
} from "@openlfcp/core";
import {
  dekCommitment,
  importAgreementKey,
  importResourceDEK,
  importSigningKey,
} from "@openlfcp/crypto";
import { checkChange } from "@openlfcp/shared-objects/admission";
import {
  SERVICE_CONTROL_PROFILE_ID,
  ServiceControlDataProfile,
  type ServiceControlSignerClass,
  serviceControlCodecFor,
  serviceControlSnapshotCodec,
} from "@openlfcp/shared-objects/service-control";
import {
  InMemoryActorSequenceReservation,
  InMemorySnapshotSequenceReservation,
} from "@openlfcp/storage";
import {
  type ChainResult,
  type ControlBody,
  principalDescriptorFromKeys,
  type Signer,
  signControlRecord,
  validateControlChain,
} from "@openlfcp/wire";
import { syntheticYear } from "../../packages/shared-objects/test/support/service-control-year.js";

const bytes32 = (from: number) => Uint8Array.from({ length: 32 }, (_, i) => (from + i) & 0xff);
const signer = (seed: number): Signer => {
  const key = importSigningKey(bytes32(seed));
  return {
    key,
    descriptor: principalDescriptorFromKeys(key, importAgreementKey(bytes32(seed + 100))),
  };
};
const ROOT = signer(11);
const BRIDGE = signer(12);
const DEK0 = importResourceDEK(bytes32(90));

/** C's Control chain: the root's Genesis, then data/read and data/write for the bridge. */
function chainOf(resource: Uint8Array): {
  chain: Extract<ChainResult, { kind: "linear" }>;
  records: Uint8Array[];
} {
  const records: Uint8Array[] = [];
  let head: ControlRecordId | null = null;
  const add = (body: ControlBody) => {
    const s = signControlRecord(
      { resourceId: resource as never, controlSeq: BigInt(records.length), prevControlId: head },
      body,
      ROOT,
    );
    records.push(s.bytes);
    head = s.recordId;
  };
  add({
    type: "GENESIS",
    dataProfile: SERVICE_CONTROL_PROFILE_ID,
    owner: ROOT.descriptor,
    dekCommitment: dekCommitment(resource as never, dataEpoch(0n), DEK0),
    endpoints: [{ url: "wss://a.example.test", priority: 0n }],
    coordinatorUrl: "wss://a.example.test",
  });
  // The bridge is also bound as a kind-1 device of the root, so that a writer's class resolves
  // from the chain at control_ref (serviceControlSignerClass) as a host resolves it.
  const so_far = validateControlChain(records);
  if (so_far.kind !== "linear") throw new Error(so_far.kind);
  add({
    type: "DEVICE_GRANT",
    root: ROOT.descriptor.principalId,
    chain: signChain(
      so_far.state,
      ROOT,
      leafPayload(ROOT.descriptor.principalId, BRIDGE.descriptor, 1, [1n, 2n], [resource as never]),
    ),
  });
  const chain = validateControlChain(records);
  if (chain.kind !== "linear")
    throw new Error(
      JSON.stringify(chain, (_, v) =>
        typeof v === "bigint" ? String(v) : v instanceof Uint8Array ? undefined : v,
      ).slice(0, 400),
    );
  return { chain, records };
}

/** `days` of history of C, each change a Data Unit chained to its actor's previous one. */
export async function sealedYear(days: number, snapshotEveryDays = 1) {
  const ids = new Map<string, { signer: Signer; cls: ServiceControlSignerClass }>([
    [toHex(ROOT.descriptor.principalId), { signer: ROOT, cls: "root" }],
    [toHex(BRIDGE.descriptor.principalId), { signer: BRIDGE, cls: "service-device" }],
  ]);
  const year = syntheticYear({
    days,
    snapshotEveryDays,
    root: ROOT.descriptor.principalId,
    bridge: BRIDGE.descriptor.principalId,
  });
  const { chain: view, records: chainRecords } = chainOf(year.options.resource);
  const resourceId = year.options.resource;
  const sequences = new InMemoryActorSequenceReservation();
  const previous = new Map<string, DataUnitId>();
  const sealed: Uint8Array[] = [];
  for (const u of year.units) {
    const who = ids.get(toHex(u.signer));
    if (who === undefined) throw new Error("unknown signer");
    const created = await createDataUnit({
      view,
      controlHead: view.state.head,
      actor: who.signer,
      dek: DEK0,
      sequences,
      previousUnitId: previous.get(toHex(u.signer)) ?? null,
      profile: serviceControlCodecFor({ resourceId, actor: u.signer }),
      value: checkChange(u.bytes),
    });
    if (Number(created.seq) !== u.actorSeq) throw new Error("unexpected actor sequence");
    previous.set(toHex(u.signer), created.unitId);
    sealed.push(created.bytes);
  }
  /** A cold client's C profile and applier on `storage`. */
  const client = (storage: DataUnitApplierOptions["storage"]) => {
    const profile = new ServiceControlDataProfile({
      ...year.options,
      signerClassOf: (unit) => ids.get(toHex(unit.actor as PrincipalId))?.cls ?? "other",
    });
    const applier = new DataUnitApplier({
      storage,
      dek: () => DEK0,
      handlers: [profile as unknown as DataProfileHandler<unknown>],
    });
    return { profile, applier };
  };
  /**
   * The root's (the plugin's) signed, encrypted Snapshot of `save` (a saved
   * replica of C), covering the first `units` of the history.
   */
  const snapshot = async (save: Uint8Array, units: number) => {
    const top = new Map<string, { principalId: PrincipalId; contiguous: bigint }>();
    for (const u of year.units.slice(0, units))
      top.set(toHex(u.signer), { principalId: u.signer, contiguous: BigInt(u.actorSeq) });
    const created = await createSnapshot({
      view,
      controlHead: view.state.head,
      publisher: ROOT,
      dek: DEK0,
      sequences: new InMemorySnapshotSequenceReservation(),
      frontier: [...top.values()],
      profile: serviceControlSnapshotCodec,
      value: save,
    });
    return created.bytes;
  };
  return { view, chainRecords, resourceId, sealed, client, year, snapshot, root: ROOT, dek: DEK0 };
}
