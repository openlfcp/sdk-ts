// Dropping a terminally rejected local change (svc-17): the optimistic
// replica rolls back to the server state, and a change authored afterwards
// does not depend on the rejected one.

import { dataUnitId, principalId, resourceId } from "@openlfcp/core";
import { describe, expect, it } from "vitest";
import { checkChange } from "../src/admission/index.js";
import { createTask } from "../src/index.js";
import { SectionReplica, SharedSectionsDataProfile } from "../src/sections/index.js";

const resource = resourceId(new Uint8Array(32).fill(7));
const author = principalId(new Uint8Array(32).fill(1));
const peer = principalId(new Uint8Array(32).fill(2));
const SECTION = "0192e4a0-0000-7000-8000-000000000001";
const T = "0192e4a0-0000-7000-8000-000000000002";
const unit = (n: number) => ({ unitId: dataUnitId(new Uint8Array(32).fill(n)) });

describe("rolling back a rejected local change", () => {
  it("after the rejected unit is excluded, a fresh creation applies on a replica that never saw it", () => {
    const local = new SharedSectionsDataProfile(
      SectionReplica.empty({ resource, principal: author }),
    );
    const remote = new SharedSectionsDataProfile(
      SectionReplica.empty({ resource, principal: peer }),
    );
    const stageRecord = (n: number, intents: Parameters<SectionReplica["stage"]>[0]) => {
      const staged = local.replica.stage(intents);
      if (staged === null) throw new Error("nothing staged");
      staged.apply();
      const part = staged.change.parts[0] as { hash: string; change: Uint8Array };
      local.recordLocal(unit(n).unitId, part);
      return checkChange(part.change);
    };
    // The replica is replaced by exclude(), so always go through local.replica.
    const section = stageRecord(1, [
      { intent: "section.create", sectionId: SECTION, title: "S", createdBy: author },
    ]);
    remote.apply(unit(1), section);
    const creation = stageRecord(2, [
      {
        intent: "task.create_in_section",
        task: createTask({ id: T as never, title: "x", createdBy: author }).task,
        parent: SECTION,
        after: null,
      },
    ]);
    local.exclude([unit(2).unitId]);
    expect(local.replica.task(T)).toBeUndefined();
    const again = stageRecord(3, [
      {
        intent: "task.create_in_section",
        task: createTask({ id: T as never, title: "x", createdBy: author }).task,
        parent: SECTION,
        after: null,
      },
    ]);
    expect(again.deps).not.toContain(creation.hash);
    expect(remote.apply(unit(3), again).pending).toBeUndefined();
    expect(remote.replica.task(T)).toBeDefined();
  });
});
