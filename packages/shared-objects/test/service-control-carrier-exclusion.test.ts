import { type DataUnitId, dataUnitId, type PrincipalId, toHex } from "@openlfcp/core";
import { describe, expect, it } from "vitest";
import { checkChange } from "../src/admission/framing.js";
import {
  type ServiceControlChanged,
  ServiceControlDataProfile,
  type ServiceControlIntent,
  ServiceControlReplica,
  type ServiceControlSignerClass,
} from "../src/service-control/index.js";
import {
  approval,
  B,
  personal,
  principalRef,
  request,
  resource,
  root,
  SERVICE,
  STATUS,
  T0,
  uid,
} from "./support/service-control.js";

const options = { resource, root, genesisSigner: root };
const classes = new Map<string, ServiceControlSignerClass>([
  [toHex(root), "root"],
  [toHex(personal), "personal"],
  [toHex(B), "service-device"],
]);
/** The class the applier's Control state would give (here: a fixed table by signer). */
const signerClassOf = (u: { actor: PrincipalId; control?: unknown }) =>
  u.control === "at-control-ref" ? (classes.get(toHex(u.actor)) ?? "other") : "other";

let n = 0;
const unitId = (): DataUnitId => dataUnitId(new Uint8Array(32).fill(++n));

/** A writer's units: its own replica writes the changes another client receives. */
function history() {
  const source = ServiceControlReplica.empty(options);
  const units: {
    unit: { unitId: DataUnitId; actor: PrincipalId; seq: number; control: string };
    value: ReturnType<typeof checkChange>;
  }[] = [];
  const write = (signer: PrincipalId, intents: ServiceControlIntent[], seq = 2) => {
    const cls = classes.get(toHex(signer)) as ServiceControlSignerClass;
    const change = source.write({ signer, signerClass: cls, actorSeq: seq }, intents);
    if (change === null) throw new Error("no change");
    units.push({
      unit: { unitId: unitId(), actor: signer, seq, control: "at-control-ref" },
      value: checkChange(change.bytes),
    });
  };
  write(root, [{ intent: "initialize", attemptId: "attempt-1", createdAt: T0 }], 1);
  write(root, [{ intent: "approval.create", approval: approval(B) as never }]);
  write(B, [
    { intent: "service.put", fields: SERVICE },
    { intent: "status.put", fields: STATUS },
  ]);
  write(personal, [{ intent: "request.create", rid: uid(1), request: request("check") as never }]);
  return units;
}

it("excludes a checked local carrier despite an unchecked duplicate after Snapshot load", () => {
  const units = history();
  const publisher = new ServiceControlDataProfile({ ...options, signerClassOf });
  publisher.applyBatch(units.slice(0, 2));
  const held = units.slice(0, 2).map(({ unit, value }) => ({ ...unit, bytes: value.bytes }));
  const profile = new ServiceControlDataProfile({
    ...options,
    signerClassOf,
    coveredUnits: () => held,
  });
  profile.snapshotBinding().load?.(publisher.snapshotBinding().current());

  const staged = profile
    .commitBinding(B, "service-device")
    .stage([{ intent: "status.put", fields: STATUS }])!;
  const checked = unitId();
  staged.committed([checked]);
  const unchecked = unitId();
  profile.applyBatch([
    {
      unit: { unitId: unchecked, actor: B, seq: 3, control: "other-control-ref" },
      value: staged.values[0]!,
    },
  ]);
  profile.exclude([checked]);
  expect(profile.state().status).toBeUndefined();
});

it("retains a verified Snapshot twin when dependencies return and the other carrier is excluded", () => {
  const units = history();
  const publisher = new ServiceControlDataProfile({ ...options, signerClassOf });
  publisher.applyBatch(units.slice(0, 3));
  const held = units.slice(0, 3).map(({ unit, value }) => ({ ...unit, bytes: value.bytes }));
  const twin = { ...held[2]!, unitId: unitId() };
  const profile = new ServiceControlDataProfile({
    ...options,
    signerClassOf,
    coveredUnits: () => [...held, twin],
  });
  profile.snapshotBinding().load?.(publisher.snapshotBinding().current());
  profile.exclude([held[1]!.unitId]);
  expect(profile.state().status).toBeUndefined();
  const approval = units[1]!;
  profile.applyBatch([{ ...approval, unit: { ...approval.unit, unitId: unitId() } }]);
  expect(profile.state().status?.state).toBe("running");
  profile.exclude([held[2]!.unitId]);
  expect(profile.state().status?.state).toBe("running");
});
