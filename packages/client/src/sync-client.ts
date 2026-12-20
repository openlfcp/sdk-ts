import {
  actorSequence,
  bytesEqual,
  type ControlRecordId,
  controlRecordId,
  type DataEpoch,
  type DataUnitId,
  dataEpoch,
  dataUnitId,
  fromHex,
  type Hash32,
  hash32,
  LfcpError,
  type PrincipalId,
  type ResourceId,
  toHex,
} from "@openlfcp/core";
import {
  type AgreementKeyPair,
  exportSecretKeyBytes,
  type ResourceDEK,
  sha256,
} from "@openlfcp/crypto";
import {
  type DataUnitStatus,
  dekSecretRef,
  type EpochRow,
  type LfcpStorage,
  type SecretStore,
  type StorageWrite,
  type StoredDataUnit,
} from "@openlfcp/storage";
import {
  type ActorRange,
  type AnyMessage,
  addRange,
  addSequence,
  batchDataRanges,
  type ChainResult,
  type ClientConnectionState,
  type ControlHeadRef,
  canonicalFrontierToCbor,
  createMessage,
  type DataProfileCodec,
  decodeControlRecord,
  ERROR_CODE,
  type HaveVector,
  hasSequence,
  haveDifference,
  type LfcpMessage,
  type LiveActorHave,
  localControlOf,
  MESSAGE_TYPE,
  missingFrom,
  normalizeLiveHaves,
  parseControlRecord,
  parseDataUnit,
  parseKeyPackage,
  planControlSync,
  type ReadySession,
  receiveKeyPackage,
  receiveSnapshot,
  type Signer,
  type SnapshotSummary,
  validateControlChain,
} from "@openlfcp/wire";
import { encode } from "@openlfcp/wire/cbor";
import {
  afterAccepted,
  afterMismatch,
  RECOVERY_TRANSIENT_ATTEMPTS,
  RECOVERY_TRANSIENT_CODES,
  type RecoveryStep,
  startRecovery,
} from "./access-recovery.js";
import type {
  ApplyOutcome,
  DataUnitApplier,
  EpochReconciliation,
  ProfileExcludeResult,
} from "./apply.js";
import { DROPPED_DEPENDENT_DETAIL, DROPPED_UNIT_DETAIL } from "./apply.js";
import {
  ACCEPTANCE_DURABILITY,
  type BatchStatus,
  batchStatus,
  batchStatuses,
  recordEvidence,
  type UnitEvidence,
  unitAcknowledged,
} from "./batch-status.js";
import type { ProfileCheckpointer } from "./checkpoint.js";
import { readClaimJournal } from "./claim-journal.js";
import {
  ConnectionNotReady,
  LfcpConnection,
  type UpgradeProbe,
  type UpgradeRefusal,
  type WebSocketFactory,
} from "./connection.js";
import { EngineGuard, isEngineTrap, snapshotItem } from "./engine-guard.js";
import type { AckOutcome, NackOutcome, OutboundQueue, StaleOutboundUnit } from "./outbound.js";
import { resourceSyncState, snapshotFrontier } from "./outbound.js";
import { controlRecordWrites, createQueuedSnapshot, keyPackageWrites } from "./queue.js";
import { intentsHash, OperationIdReusedError, type Receipt, receiptOf } from "./receipts.js";
import { type ReproposeOutcome, reproposeControlRecords } from "./repropose.js";
import {
  type ResourcePhase,
  type ResourcePhaseEvent,
  resourcePhaseTransition,
} from "./resource-state.js";
import {
  planRevocation,
  type RemainingPath,
  type RevocationRefusal,
  RevocationRefused,
} from "./revoke.js";
import {
  type CatchUp,
  type ReofferReason,
  receivedState,
  type SectionState,
  type StatusEvent,
  type StatusEventBody,
  type StatusSnapshot,
} from "./section-status.js";
import {
  adoptStoredDeks,
  commitOperation,
  dekResolver,
  loadControlChain,
  saveControlChain,
  saveControlConflict,
  writeBarrier,
} from "./storage.js";
import {
  type AccessState,
  accessState,
  NotWritableError,
  type PendingControl,
  type ServerRefusal,
  type WriteAccess,
  writeAccess,
} from "./write-access.js";

/** LFCP-02-060: what revokeAccess did. */
export type RevokeAccessResult =
  | {
      readonly kind: "queued";
      /** The grants revoked, and those delegated from them that this deactivates (§17.2). */
      readonly revoked: readonly ControlRecordId[];
      readonly deactivated: readonly ControlRecordId[];
      /** The queued Control Records: the revocations, then the Key Epoch if any. */
      readonly recordIds: readonly ControlRecordId[];
      /** The new Data Epoch, or null when it was not rotated. */
      readonly epoch: DataEpoch | null;
      /** The remaining readers who get the new DEK in Key Packages. */
      readonly recipients: readonly PrincipalId[];
      /** Grants this revoker may not revoke: the member keeps access through them. */
      readonly remainingPaths: readonly RemainingPath[];
      /** The member lost read access but this client is not the rotator (IDENTITY-PROFILE-01 §8.1). */
      readonly awaitingRotation: boolean;
    }
  | {
      readonly kind: "refused";
      /**
       * offline: the Resource is not live in this session; stale: the
       * validated chain is behind what the server reported; control-pending:
       * Control Records of this client are not committed yet. Nothing is
       * queued: a removal never waits in an offline queue.
       */
      readonly reason: RevocationRefusal | "offline" | "stale" | "control-pending";
      readonly message: string;
    };

/** Every status of a stored unit: any of them means the Resource has content. */
const STORED_STATUSES: readonly DataUnitStatus[] = [
  "seen",
  "merged",
  "profile-pending",
  "held",
  "quarantined",
  "equivocation",
  "local-failure",
  "profile-held",
  "profile-rejected",
  "profile-unsupported",
];

/**
 * SDK-SECTIONS-INTEGRATION-01 §3.6: a batch the SDK refuses before the
 * profile sees it, with the same codes and fields as the profile's
 * refusals. Nothing is written.
 */
export class CommitRefusedError extends Error {
  constructor(
    readonly code: string,
    message: string,
    readonly intentIndex: number,
  ) {
    super(message);
    this.name = "CommitRefusedError";
  }
}

/** Access as a comparable key, to report it only when it changed (verifiedAt aside). */
const accessKey = (a: AccessState): string =>
  JSON.stringify({ ...a, verifiedAt: null }, (_, v) =>
    typeof v === "bigint" ? `${v}` : v instanceof Uint8Array ? toHex(v) : v,
  );

/**
 * The client sync session (LFCP-039a): one LFCP connection to a server and
 * the §65 machine of every Resource opened on it, orchestrating the parts
 * built before it. It adds no protocol rule of its own:
 *
 * - connection, handshake, heartbeat, size limits: LfcpConnection;
 * - Control catch-up: planControlSync, then validateControlChain over the
 *   stored records and the fetched ones; a fork is stored and surfaced
 *   (CONTROL_CONFLICT), never resolved;
 * - keys: KEY_PACKAGE_GET for epochs without a DEK, receiveKeyPackage, the
 *   DEK into the SecretStore before its reference into storage;
 * - data: Have Vectors (missingFrom, ≤256 ranges per DATA_GET), every unit
 *   through the DataUnitApplier; periodic DATA_HAVE (§69: anti-entropy);
 * - outbound: OutboundQueue, flushed once keys are in place (§88 step 6),
 *   ACK and NACK routed back to it;
 * - on every newly validated Control state: DataUnitApplier.reconcileEpochs
 *   AND OutboundQueue.reconcileEpochs (G-EP7, §88 step 7).
 *
 * Time and timers belong to the caller: tick(now) does the periodic work
 * (heartbeat, anti-entropy, retries, checkpoints, reconnect), and a thin
 * driver may call it from a timer (startSyncDriver). Events tell the
 * application what happened; nothing is logged, plaintext never.
 */

/** A Resource to synchronize: its Data Profile applier (and optional checkpoints). */
/**
 * How a Data Profile reads and writes Snapshots (§29, §66 step 3): its §13
 * codec, loading a received Snapshot's state, and the state to publish
 * (for Shared Objects: snapshotCodec(), loadSnapshot(), snapshotState()).
 */
export interface SnapshotBinding<T> {
  readonly codec: DataProfileCodec<T>;
  /**
   * Absent for a profile that publishes Snapshots but never loads one: an
   * offered Snapshot is then not fetched and the units are replayed (the
   * control Resource of SERVICE-CONTROL-PROFILE-01, whose admission needs
   * every change's unit, §2.2).
   */
  load?(value: T): void;
  current(): T;
}

/**
 * SDK-SECTIONS-INTEGRATION-01 §3.1: a batch of intents a Data Profile has
 * validated and changed on a copy of its state (for Shared Sections:
 * SharedSectionsDataProfile.commitBinding().stage).
 */
export interface StagedOperation<T> {
  /** The batch's changes in order: one Data Unit each. */
  readonly values: readonly T[];
  readonly affectedNodeIds: readonly string[];
  /** The profile state's revision after the batch. */
  readonly modelRevision: string;
  /** Adopts the batch in the profile state, before the commit is stored. */
  apply(): void;
  /** Undoes apply(): the commit did not happen, or had happened before. */
  revert(): void;
  /** Writes stored with the units: the profile checkpoint that includes them. */
  writes(units: readonly { readonly unitId: DataUnitId }[]): readonly StorageWrite[];
  /** Called once the commit is durable, with the units in order; revert() is never called after it. */
  committed(unitIds: readonly DataUnitId[]): void;
}

/** How a Resource's Data Profile commits local batches (§3.1). */
export interface CommitBinding<T> {
  /** The codec of this client's own units. */
  readonly codec: DataProfileCodec<T>;
  /** Validates and changes the batch on a copy; null when it writes nothing. Throws to refuse it. */
  stage(intents: readonly unknown[]): StagedOperation<T> | null;
  /** The section's state (SDK-SECTIONS-INTEGRATION-01 §4.3); undefined before there is a section. */
  section?(): SectionState | undefined;
  /** The checkpoint of the current state, persisted after a rollback (dropRejected). */
  checkpointWrite?(): StorageWrite;
}

/** A Resource to synchronize: its Data Profile applier (and optional checkpoints and Snapshots). */
export interface ResourceBinding {
  readonly resourceId: ResourceId;
  readonly applier: DataUnitApplier;
  readonly checkpointer?: ProfileCheckpointer;
  /** Load an offered Snapshot instead of replaying every unit, and allow publishing. */
  readonly snapshot?: SnapshotBinding<unknown>;
  /** Commit local batches with receipts (commit, receiptOf). */
  readonly commit?: CommitBinding<unknown>;
}

/** When to try connecting again after the `attempt`-th failure (1, 2, …): a delay in ms, or null to stop. */
export type ReconnectPolicy = (attempt: number) => number | null;

/** 1 s, doubling, at most 60 s, forever. */
export const defaultReconnect: ReconnectPolicy = (attempt) =>
  Math.min(60_000, 1000 * 2 ** (attempt - 1));

export interface SyncClientOptions {
  readonly url: string;
  /** The session and writing Principal. */
  readonly signer: Signer;
  /** Its X25519 key pair, to open Key Packages addressed to it. */
  readonly agreement: AgreementKeyPair;
  readonly storage: LfcpStorage;
  readonly secrets: SecretStore;
  readonly outbound: OutboundQueue;
  /** The caller's clock, in milliseconds. */
  readonly now: () => number;
  readonly webSocket?: WebSocketFactory;
  readonly reconnect?: ReconnectPolicy;
  /** How often a LIVE Resource exchanges DATA_HAVE (§69); default 30 s. */
  readonly antiEntropyMs?: number;
  /**
   * How long a request waits for its answer on a live connection before
   * the step it belongs to is issued again (a lost request or reply, §70
   * at-least-once): RESOURCE_OPEN, the Control round, KEY_PACKAGE_GET, the
   * data round. A lost SNAPSHOT_GET falls back to the data round. Default 15 s.
   */
  readonly requestTimeoutMs?: number;
  /** An opaque hosting credential for AUTH (§36): server policy only. */
  readonly credential?: Uint8Array;
  readonly dataProfiles?: readonly string[];
  /**
   * Learns a refused upgrade's HTTP 429 (decision I18), which the platform
   * WebSocket does not report: the connection event then carries
   * `rateLimited`, and the next attempt waits at least its Retry-After.
   */
  readonly upgradeProbe?: UpgradeProbe;
  /**
   * Whether to publish a Snapshot of a LIVE Resource now, asked on every
   * tick with the number of units merged since the last one, received or
   * committed here (a section's only writer reaches it too); no automatic
   * schedule otherwise (publishSnapshot can also be called directly).
   */
  readonly snapshotPolicy?: (resourceId: ResourceId, unitsSinceLast: number) => boolean;
}

/** What the session reports to the application. */
export type SyncEvent =
  | {
      readonly type: "connection";
      readonly state: ClientConnectionState;
      readonly reason?: string;
      /** The server refused the upgrade for its rate limit (HTTP 429, I18): learned by the upgradeProbe. */
      readonly rateLimited?: UpgradeRefusal;
    }
  | {
      readonly type: "resource-state";
      readonly resourceId: ResourceId;
      readonly state: ResourcePhase;
    }
  /** A received unit's outcome (merged, held, quarantined, equivocation, …). */
  | { readonly type: "unit"; readonly resourceId: ResourceId; readonly outcome: ApplyOutcome }
  /** Merged units a new Key Epoch excluded, and the objects that changed (G-EP7). */
  | {
      readonly type: "epoch-reconciled";
      readonly resourceId: ResourceId;
      readonly applied: EpochReconciliation;
      readonly outbound: readonly StaleOutboundUnit[];
    }
  | {
      readonly type: "control-conflict";
      readonly resourceId: ResourceId;
      readonly heads: readonly ControlRecordId[];
    }
  | {
      readonly type: "key-blocked";
      readonly resourceId: ResourceId;
      readonly epochs: readonly DataEpoch[];
    }
  /** A Snapshot was loaded (§66 step 3); only units beyond its frontier are fetched. */
  | {
      readonly type: "snapshot-loaded";
      readonly resourceId: ResourceId;
      readonly snapshotId: Hash32;
      readonly frontier: HaveVector;
    }
  | {
      readonly type: "snapshot-published";
      readonly resourceId: ResourceId;
      readonly snapshotId: Hash32;
    }
  /** Stored accepted units applied again to a profile state that lacked them (restart). */
  | {
      readonly type: "replayed";
      readonly resourceId: ResourceId;
      readonly replayed: readonly DataUnitId[];
      readonly skipped: readonly { readonly unitId: DataUnitId; readonly reason: string }[];
      /** Units quarantined because they crashed the profile engine twice by themselves. */
      readonly crashed: readonly DataUnitId[];
    }
  | { readonly type: "ack"; readonly outcome: AckOutcome }
  /** SDK-SECTIONS-INTEGRATION-01 §5: the Resource's status stream (statusSnapshot after a gap). */
  | { readonly type: "status"; readonly resourceId: ResourceId; readonly event: StatusEvent }
  /** A NACK of an outbound object: stale, equivocation alarm, rejected, repropose, … */
  | { readonly type: "nack"; readonly outcome: NackOutcome }
  /** A refusal or failure that concerns a Resource or the session (codes and reasons, never payloads). */
  | {
      readonly type: "error";
      readonly resourceId?: ResourceId;
      readonly code: string;
      readonly message: string;
    }
  /**
   * The server answered RESOURCE_OPEN with RESOURCE_NOT_HOSTED although it
   * hosted the Resource before (it lost it, e.g. restored from an older
   * store): the client hosted it again from its Genesis (§41.1), or the
   * server refused that ("refused", with the §62 code; the Resource is then
   * refused for good, see resource-refused).
   */
  | {
      readonly type: "rehost";
      readonly resourceId: ResourceId;
      readonly url: string;
      readonly outcome: "hosted" | "refused";
      readonly code?: string;
    }
  /**
   * RESOURCE_OPEN was refused with AUTHORIZATION_FAILED although this
   * client's validated chain grants it data/read: the server may have lost
   * Control Records in a restore (LFCP-02-106). "started": the client
   * re-supplies its chain with CONTROL_PUT; "recovered": the server opened
   * the Resource again after it; "ended": no recovery, with the reason (see
   * RecoveryEnd, or "still-refused" when the server holds our chain and
   * still refuses), and the refusal stands.
   */
  | {
      readonly type: "access-recovery";
      readonly resourceId: ResourceId;
      readonly url: string;
      readonly outcome: "started" | "recovered" | "ended";
      readonly reason?: string;
    }
  /**
   * This client's own Control Records that a moved head refused
   * (CONTROL_HEAD_MISMATCH) were re-proposed on the current head, or dropped
   * when no longer authorized or meaningful (repropose.ts). One outcome per
   * record; a copied invitation link keeps working, as a re-proposed grant
   * keeps the same Invitation Principal and claim parameters.
   */
  | {
      readonly type: "repropose";
      readonly resourceId: ResourceId;
      readonly outcomes: readonly ReproposeOutcome[];
    }
  /**
   * The server refused the Resource for good (see ResourceRefusal): it is
   * CLOSED and is not opened again until open() is called for it.
   */
  | {
      readonly type: "resource-refused";
      readonly resourceId: ResourceId;
      readonly refusal: ResourceRefusal;
    };

/**
 * Why a server will not sync a Resource with this session, from a NACK
 * whose code no retry can change (TERMINAL_RESOURCE_CODES): the server does
 * not host it (§41: purged, never hosted, a restored server), it was
 * tombstoned (§24), the session Principal may not read it (§41, §84: never
 * granted or revoked), or the request itself is not acceptable to it. The
 * Resource stays CLOSED; open() asks again.
 */
export interface ResourceRefusal {
  /** The §62 name, e.g. RESOURCE_NOT_HOSTED. */
  readonly code: string;
  /** The server's diagnostic, if any (never key material, §60). */
  readonly diagnostic?: string;
  /** The server that refused (the session URL). */
  readonly url: string;
  /** Which request was refused: "open", "control", "keys", "data-get", "data-have" or "snapshot". */
  readonly request: string;
}

/**
 * §62 codes that end syncing a Resource on this server when they refuse
 * RESOURCE_OPEN or one of its reads (CONTROL_GET, KEY_PACKAGE_GET, DATA_GET,
 * DATA_HAVE, SNAPSHOT_GET). Repeating the same request cannot change them:
 * the server's hosting or the Resource's Control state must change first,
 * and the application decides when to ask again. Every other code is
 * transient for these requests (RATE_LIMITED, INTERNAL_ERROR, QUOTA_EXCEEDED,
 * unknown codes) and is retried with the ReconnectPolicy's backoff, except
 * where the request has its own fallback: KEY_PACKAGE_GET → KEY_BLOCKED,
 * SNAPSHOT_GET → replaying the units (§29.2).
 */
export const TERMINAL_RESOURCE_CODES: ReadonlySet<string> = new Set([
  "RESOURCE_NOT_HOSTED",
  "RESOURCE_NOT_FOUND",
  "RESOURCE_TOMBSTONED",
  "AUTHORIZATION_FAILED",
  "PROTOCOL_UNSUPPORTED",
  "MALFORMED_MESSAGE",
  "PROFILE_UNSUPPORTED",
]);

const NACK_NAME = new Map<bigint, string>(Object.entries(ERROR_CODE).map(([k, v]) => [v, k]));

type Request =
  | { readonly kind: "open"; readonly resource: string }
  | { readonly kind: "close"; readonly resource: string }
  | { readonly kind: "control"; readonly resource: string }
  | { readonly kind: "keys"; readonly resource: string }
  | { readonly kind: "data-get"; readonly resource: string }
  | { readonly kind: "data-have"; readonly resource: string }
  | { readonly kind: "snapshot"; readonly resource: string }
  | {
      readonly kind: "host";
      readonly genesis: Uint8Array;
      readonly resolve: (durability: bigint) => void;
      readonly reject: (error: Error) => void;
    }
  /** RESOURCE_HOST of a Resource the server lost (§41.1). */
  | { readonly kind: "rehost"; readonly resource: string }
  /** CONTROL_PUT of record `index` of our chain, re-supplying access (LFCP-02-106). */
  | { readonly kind: "recover-control"; readonly resource: string; readonly index: number }
  /** Objects the server lacks, uploaded again (§68.1): their answers concern no queued item. */
  | { readonly kind: "offer-control"; readonly resource: string }
  | {
      readonly kind: "offer-data";
      readonly resource: string;
      readonly units: readonly { readonly id: string; readonly bytes: Uint8Array }[];
    }
  | { readonly kind: "offer-keys"; readonly resource: string };

interface ResourceContext {
  readonly binding: ResourceBinding;
  state: ResourcePhase;
  /** The application wants it open (reopened after a reconnect). */
  wanted: boolean;
  /** The validated linear chain, once Control sync completed. */
  view: Extract<ChainResult, { kind: "linear" }> | null;
  /** The head and local time of the last Control sync's validation; kept across reconnects. */
  verified: { readonly head: Uint8Array; readonly at: number } | null;
  /** The highest Control sequence the server reported in this session (LFCP-02-027). */
  serverControlSeq: bigint | null;
  /** The first signal of a server's loss not yet followed by an offer (§4.2). */
  lossReason: ReofferReason | null;
  /** The local time the Resource was last LIVE in this session (LFCP-02-028). */
  liveAt: number | null;
  /** What the status stream last reported, to report changes only. */
  reported: {
    catchUp: CatchUp | null;
    access: string | null;
    section: SectionState | null;
    readonly batches: Map<string, BatchStatus["status"]>;
  };
  /** Records fetched in the current Control round. */
  fetched: Uint8Array[];
  /** The Control sequence the current round must reach. */
  controlTarget: bigint | null;
  /** What the server holds, from RESOURCE_OPENED or its DATA_HAVE. */
  remoteHave: HaveVector;
  /** The sequences requested in this data round, and those received. */
  expected: HaveVector;
  received: HaveVector;
  /**
   * DATA_BATCHes pushed before the keys and chain were ready, applied in
   * DATA_SYNC one batch at a time, so each batch's pre-verified signatures
   * stay within the verifier's bounded answer cache.
   */
  early: (readonly Uint8Array[])[];
  lastHave: number;
  lastKeyRequest: number;
  missingEpochs: DataEpoch[];
  /** The newest Snapshot the server offered in RESOURCE_OPENED. */
  offered: SnapshotSummary | null;
  /** A SNAPSHOT_GET is outstanding: units wait in `early`. */
  snapshotPending: boolean;
  /** Units inside a stored Snapshot's frontier: accepted as covered, not merged again. */
  covered: HaveVector;
  unitsSinceSnapshot: number;
  /** The ranges the last data round requested (to detect a round without progress). */
  lastRound: string;
  /** The server heads the current Control round works towards (to issue it again). */
  lastHeads: readonly ControlHeadRef[];
  /**
   * One of our Control Records was committed while the Resource was not
   * LIVE (e.g. mid Control sync, which may have read the heads before
   * it): the Control state is refreshed once it is LIVE again, since the
   * server never pushes our own records back to us.
   */
  controlStale: boolean;
  /** Refused for good by the server (TERMINAL_RESOURCE_CODES); cleared by open(). */
  refusal: ResourceRefusal | null;
  /** Transient refusals in a row, for the reopen backoff; reset on LIVE. */
  refusedAttempt: number;
  /** When to open again after a transient refusal (caller's clock), or null. */
  reopenAt: number | null;
  /** Units offered to the server and not yet answered (§68.1), by unit ID hex. */
  offering: Set<string>;
  /** Key Packages were offered again since the Resource was opened (§68.1). */
  keysOffered: boolean;
  /** Re-hosted since it was last LIVE (§41.1): a second RESOURCE_NOT_HOSTED is final. */
  rehosted: boolean;
  /**
   * Access recovery ran in this session (LFCP-02-106): a second
   * AUTHORIZATION_FAILED on open is final. Reset on LIVE and on a new
   * connection.
   */
  recoveryTried: boolean;
  /** Transient refusals of the current access recovery. */
  recoveryAttempts: number;
  /** A recovery pushed our chain and opened again: the next open answer ends it. */
  recoveryReopened: boolean;
  /** How the last access recovery ended (LFCP-02-106), for the refusal's status (LFCP-02-115). */
  recoveryEnd: string | null;
}

/**
 * Data Unit statuses whose units this client has accepted and may offer to
 * a server that lacks them (§68.1): never a unit held for its `previous`
 * link, a quarantined or equivocating one, or one that failed locally.
 */
const OFFERABLE = [
  "merged",
  "profile-pending",
  "profile-held",
  "profile-rejected",
  "profile-unsupported",
  "seen",
] as const;

/** At most this many objects per offered DATA_PUT or KEY_PACKAGE_PUT. */
const OFFER_BATCH = 64;

/** The local mark that a route hosted (or opened) a Resource for this client (§41.1). */
const hostedMark = (resource: Uint8Array, url: string) => `hosted-route:${toHex(resource)}:${url}`;

const SUBSCRIBE_DATA_AND_CONTROL = 0b11n;
const iso = (ms: number): string => new Date(ms).toISOString();
const haveToLive = (vector: HaveVector): LiveActorHave[] =>
  vector.map((h) => ({
    principalId: h.principalId,
    contiguous: h.contiguous,
    ...(h.extras.length > 0 ? { ranges: h.extras } : {}),
  }));

export class SyncClient {
  readonly #o: SyncClientOptions;
  readonly #connection: LfcpConnection;
  readonly #resources = new Map<string, ResourceContext>();
  readonly #requests = new Map<string, Request>();
  /** When each request was sent (caller's clock), for the request timeout. */
  readonly #sentAt = new Map<string, number>();
  readonly #requestTimeoutMs: number;
  readonly #listeners = new Set<(event: SyncEvent) => void>();
  /** #emit is reporting a listener's failure: a failure in that report is dropped. */
  #reportingListenerError = false;
  /** Re-proposal attempts per Control Record (item ID hex), bounded; cleared on ACK (repropose.ts). */
  readonly #reproposeAttempts = new Map<string, number>();
  readonly #antiEntropyMs: number;
  /** The crash-loop breaker for Snapshot loads (EngineGuard). */
  readonly #snapshots: EngineGuard;
  #stopped = true;
  /** The profile engine trapped: nothing more is processed (ENGINE_TRAP). */
  #trapped = false;
  #attempt = 0;
  #reconnectAt: number | null = null;
  /** READY's maximum message size, for offered batches (§31). */
  #maxMessageBytes = 8 * 1024 * 1024;
  /** Serializes message handling: each message is handled after the previous one finished. */
  #queue: Promise<void> = Promise.resolve();
  /** READY's durability in this session; null without one (§37). */
  #readyDurability: bigint | null = null;
  /** The status stream's revision per Resource (hex), in this session (§5). */
  readonly #statusRevision = new Map<string, number>();

  constructor(options: SyncClientOptions) {
    this.#o = options;
    this.#snapshots = new EngineGuard(options.storage, "snapshots");
    this.#antiEntropyMs = options.antiEntropyMs ?? 30_000;
    this.#requestTimeoutMs = options.requestTimeoutMs ?? 15_000;
    this.#connection = new LfcpConnection(
      {
        url: options.url,
        signer: options.signer,
        now: options.now,
        ...(options.webSocket === undefined ? {} : { webSocket: options.webSocket }),
        ...(options.credential === undefined ? {} : { credential: options.credential }),
        ...(options.dataProfiles === undefined ? {} : { dataProfiles: options.dataProfiles }),
        ...(options.upgradeProbe === undefined ? {} : { upgradeProbe: options.upgradeProbe }),
      },
      {
        state: (state) => this.#emit({ type: "connection", state }),
        ready: (ready) => this.#serial(() => this.#onReady(ready)),
        message: (m) => this.#serial(() => this.#onMessage(m)),
        closed: (reason, refusal) => this.#serial(() => this.#onClosed(reason, refusal)),
      },
    );
  }

  /** Subscribes to session events; returns the unsubscribe function. */
  on(listener: (event: SyncEvent) => void): () => void {
    this.#listeners.add(listener);
    return () => this.#listeners.delete(listener);
  }

  /**
   * LFCP-03-034: every listener gets the event, and a listener that throws
   * never interrupts the SDK's own work (a commit, an ACK, received units,
   * a loaded Snapshot): its failure is reported as an INTERNAL error event,
   * and a failure while reporting one is dropped (no recursion). An engine
   * trap is the exception and is thrown on, as before: reached from message
   * handling (#serial) it stops the session; a call such as commit,
   * publishSnapshot or revokeAccess rejects with it, and the session is not
   * stopped.
   */
  #emit(event: SyncEvent): void {
    let failed: { readonly error: unknown } | undefined;
    let trap: { readonly error: unknown } | undefined;
    for (const l of this.#listeners)
      try {
        l(event);
      } catch (error) {
        if (isEngineTrap(error)) trap ??= { error };
        else failed ??= { error };
      }
    if (trap !== undefined) throw trap.error;
    if (failed === undefined || this.#reportingListenerError) return;
    this.#reportingListenerError = true;
    try {
      const e = failed.error;
      const resourceId = "resourceId" in event ? event.resourceId : undefined;
      this.#error(
        "INTERNAL",
        `a listener of a ${event.type} event failed: ${e instanceof Error ? e.message : String(e)}`,
        resourceId,
      );
    } finally {
      this.#reportingListenerError = false;
    }
  }

  // -------------------------------------------------------------------------
  // Status (SDK-SECTIONS-INTEGRATION-01 §4, §5; LFCP-02-026)

  #emitStatus(resource: ResourceId, body: StatusEventBody): void {
    const key = toHex(resource);
    const revision = (this.#statusRevision.get(key) ?? 0) + 1;
    this.#statusRevision.set(key, revision);
    this.#emit({
      type: "status",
      resourceId: resource,
      event: Object.freeze({ ...body, revision }) as StatusEvent,
    });
  }

  /**
   * §5: the complete status of `resource` at the stream's current revision:
   * every unreleased batch, the received units that wait or were refused,
   * the section state and write access. Events at or below its revision
   * are already in it.
   */
  async statusSnapshot(resource: ResourceId): Promise<StatusSnapshot> {
    const ctx = this.#resources.get(toHex(resource));
    const batches = await batchStatuses(
      this.#o.storage,
      resource,
      this.#readyDurability,
      (ctx?.refusal ?? null) !== null,
    );
    const received = await receivedState(this.#o.storage, resource);
    const access = await this.accessState(resource);
    const section = ctx?.binding.commit?.section?.() ?? "unknown";
    if (ctx !== undefined) {
      for (const b of batches) ctx.reported.batches.set(b.operationId, b.status);
      ctx.reported.access = accessKey(access);
      ctx.reported.section = section === "unknown" ? null : section;
      ctx.reported.catchUp = this.#catchUp(ctx);
    }
    return Object.freeze({
      revision: this.#statusRevision.get(toHex(resource)) ?? 0,
      batches: Object.freeze(batches),
      received,
      section,
      access,
      catchUp: Object.freeze({
        state: ctx === undefined ? "not-started" : this.#catchUp(ctx),
        checkedAt: ctx?.liveAt ?? null,
      }),
    });
  }

  /** The batches of `operations`, reported as they are now. */
  async #reportBatches(
    resource: ResourceId,
    operations: Iterable<string>,
    finals: ReadonlyMap<string, BatchStatus> = new Map(),
  ): Promise<void> {
    const ctx = this.#resources.get(toHex(resource));
    for (const op of operations) {
      // A released batch forgotten at its final status: reported with that status.
      const b =
        finals.get(op) ??
        (await batchStatus(
          this.#o.storage,
          resource,
          op,
          this.#readyDurability,
          (ctx?.refusal ?? null) !== null,
        ));
      if (b === undefined) continue;
      ctx?.reported.batches.set(op, b.status);
      this.#emitStatus(resource, { kind: "batch", ...b });
    }
  }

  /** §4.3: a received unit that is held, waits for a dependency, or was refused. */
  #reportReceived(resource: ResourceId, outcome: ApplyOutcome): void {
    switch (outcome.kind) {
      case "profile-held":
        this.#emitStatus(resource, { kind: "received", fact: "held", unitIds: [outcome.unitId] });
        return;
      case "profile-pending":
      case "held":
        this.#emitStatus(resource, {
          kind: "received",
          fact: "waiting",
          unitIds: [outcome.unitId],
        });
        return;
      case "profile-rejected":
        this.#emitStatus(resource, {
          kind: "received",
          fact: "refused",
          unitIds: [outcome.unitId],
          diagnostic: outcome.message,
        });
        return;
    }
  }

  /** Batches already reported whose status the session's durability changed (§4.1). */
  async #refreshBatches(): Promise<void> {
    for (const ctx of this.#resources.values()) {
      if (ctx.reported.batches.size === 0) continue;
      const R = ctx.binding.resourceId;
      const changed: string[] = [];
      for (const b of await batchStatuses(
        this.#o.storage,
        R,
        this.#readyDurability,
        ctx.refusal !== null,
      )) {
        const old = ctx.reported.batches.get(b.operationId);
        if (old !== undefined && old !== b.status) changed.push(b.operationId);
      }
      await this.#reportBatches(R, changed);
    }
  }

  /**
   * LFCP-02-115: the server refuses this client the Resource in this
   * session (AUTHORIZATION_FAILED on RESOURCE_OPEN, the recovery of 106
   * not run or not enough). Null otherwise.
   */
  #serverRefusal(ctx: ResourceContext | undefined): ServerRefusal | null {
    if (ctx?.refusal?.code !== "AUTHORIZATION_FAILED") return null;
    return Object.freeze({ code: ctx.refusal.code, recovery: ctx.recoveryEnd });
  }

  /**
   * After a refusal of the Resource, or an open that clears one: reports
   * access, catch-up, and every batch whose status that changes (blocked
   * while refused, pending again after).
   */
  async #reportRefusal(ctx: ResourceContext): Promise<void> {
    const R = ctx.binding.resourceId;
    await this.#refreshAccess(ctx);
    this.#reportCatchUp(ctx);
    const changed: string[] = [];
    for (const b of await batchStatuses(
      this.#o.storage,
      R,
      this.#readyDurability,
      ctx.refusal !== null,
    )) {
      const old = ctx.reported.batches.get(b.operationId);
      if (old !== b.status && (old !== undefined || b.status === "blocked"))
        changed.push(b.operationId);
    }
    await this.#reportBatches(R, changed);
  }

  /** Reports write access when it changed (§5 `access`). */
  async #refreshAccess(ctx: ResourceContext): Promise<void> {
    const R = ctx.binding.resourceId;
    const access = await this.accessState(R);
    const key = accessKey(access);
    if (key === ctx.reported.access) return;
    ctx.reported.access = key;
    this.#emitStatus(R, { kind: "access", access });
  }

  /** LFCP-02-028: the catch-up fact of a Resource from its phase. */
  #catchUp(ctx: ResourceContext): CatchUp {
    // Refused by the server in this session: how current we are is unknown.
    if (ctx.refusal !== null) return "unknown";
    switch (ctx.state) {
      case "LIVE":
        return "current-at-checkpoint";
      case "OPENING":
      case "CONTROL_SYNC":
      case "KEY_SYNC":
      case "DATA_SYNC":
        return "receiving";
      case "KEY_BLOCKED":
      case "CONTROL_CONFLICT":
        return "unknown";
      case "CLOSED":
        return ctx.liveAt === null ? "not-started" : "current-at-checkpoint";
    }
  }

  /** Reports the catch-up fact when it changed. */
  #reportCatchUp(ctx: ResourceContext): void {
    const state = this.#catchUp(ctx);
    if (state === ctx.reported.catchUp) return;
    ctx.reported.catchUp = state;
    this.#emitStatus(ctx.binding.resourceId, {
      kind: "catch-up",
      state,
      checkedAt: ctx.liveAt,
    });
  }

  /** Reports the section state when it changed (§5 `section-state`). */
  #refreshSection(ctx: ResourceContext): void {
    const state = ctx.binding.commit?.section?.();
    if (state === undefined || state === ctx.reported.section) return;
    ctx.reported.section = state;
    this.#emitStatus(ctx.binding.resourceId, { kind: "section-state", state });
  }

  /**
   * §4.1: what an ACK establishes for units of `resource`: acceptance when
   * it answers our message (correlated), says durable at a READY level of
   * 2 or more, and comes from a route of the Resource's current route set.
   */
  #ackEvidence(resource: ResourceId, durability: bigint, correlated: boolean): UnitEvidence {
    const route = this.#resources.get(toHex(resource))?.view?.state.route;
    const onRoute =
      route !== undefined &&
      (route.endpoints.some((e) => e.url === this.#o.url) || route.coordinatorUrl === this.#o.url);
    return correlated && onRoute && durability >= ACCEPTANCE_DURABILITY
      ? { kind: "accepted" }
      : { kind: "unconfirmed" };
  }

  /**
   * Whether the coordinator acknowledged Data Unit `unitId` of `resource`:
   * a unit of another actor this client stored was accepted by LFCP before
   * it reached it; one of this client's own units needs an ACK that named
   * it (durable acceptance evidence or not), recorded with its evidence
   * and kept after its receipt is released. A batch's `evidence-unavailable`
   * alone (a server below durability 2) is not an ACK; a terminal NACK or a
   * re-offer after a loss takes it back. False for a unit not stored here.
   */
  async unitAcknowledged(resource: ResourceId, unitId: DataUnitId): Promise<boolean> {
    const unit = await this.#o.storage.dataUnits.get(unitId);
    if (unit === undefined || !bytesEqual(unit.resourceId, resource)) return false;
    if (!bytesEqual(unit.actor, this.#o.signer.descriptor.principalId)) return unit.accepted;
    return unitAcknowledged(this.#o.storage, resource, toHex(unitId));
  }

  /** Records `evidence` for units (hex) of `resource` and reports the batches it changed. */
  async #evidence(
    resource: ResourceId,
    units: readonly string[],
    evidence: UnitEvidence,
  ): Promise<ReadonlyMap<string, readonly string[]>> {
    const { writes, changed, finals } = await recordEvidence(
      this.#o.storage,
      resource,
      units,
      evidence,
    );
    if (writes.length === 0) return changed;
    const r = await this.#o.storage.commit(writes);
    if (!r.ok) throw new Error(`the batch status was not stored: ${r.reason}`);
    await this.#reportBatches(resource, changed.keys(), finals);
    return changed;
  }

  #serial(fn: () => Promise<void> | void): void {
    this.#queue = this.#queue
      .then(() => (this.#trapped ? undefined : fn()))
      .catch((e: unknown) => {
        // The connection closed while a handler worked: nothing was sent, and
        // its closing (queued here) starts over at the next READY. An
        // ordinary outcome, not an INTERNAL error.
        if (e instanceof ConnectionNotReady) return;
        if (!isEngineTrap(e)) {
          this.#emit({
            type: "error",
            code: "INTERNAL",
            message: e instanceof Error ? e.message : String(e),
          });
          return;
        }
        // The profile engine trapped: in this process it is gone for good.
        // Stop once, loudly; the crash-loop breaker takes over at the next start.
        if (this.#trapped) return;
        this.#trapped = true;
        this.#stopped = true;
        this.#reconnectAt = null;
        this.#connection.close("the profile engine trapped");
        this.#emit({
          type: "error",
          code: "ENGINE_TRAP",
          message: `the profile engine trapped (${e instanceof Error ? e.message : String(e)}); this process must restart`,
        });
      });
  }

  /** Resolves once every message received so far has been handled (tests and shutdown). */
  idle(): Promise<void> {
    return this.#queue;
  }

  get connectionState(): ClientConnectionState {
    return this.#connection.state;
  }

  resourceState(resource: ResourceId): ResourcePhase {
    return this.#resources.get(toHex(resource))?.state ?? "CLOSED";
  }

  /** Why the server refused the Resource for good, or null (see ResourceRefusal). */
  resourceRefusal(resource: ResourceId): ResourceRefusal | null {
    return this.#resources.get(toHex(resource))?.refusal ?? null;
  }

  /** Connects, and reconnects after losses (per the ReconnectPolicy) until stop(). */
  start(): void {
    if (this.#trapped) return;
    this.#stopped = false;
    this.#reconnectAt = null;
    this.#connection.connect();
  }

  /** Closes the connection and stops reconnecting. Local state stays usable. */
  async stop(): Promise<void> {
    this.#stopped = true;
    this.#reconnectAt = null;
    this.#connection.close("stopped by the application");
    await this.idle();
  }

  /** Registers a Resource and opens it now (or when the session is READY). */
  open(binding: ResourceBinding): void {
    const key = toHex(binding.resourceId);
    let ctx = this.#resources.get(key);
    if (ctx === undefined) {
      ctx = {
        binding,
        state: "CLOSED",
        wanted: true,
        view: null,
        verified: null,
        serverControlSeq: null,
        liveAt: null,
        lossReason: null,
        reported: { catchUp: null, access: null, section: null, batches: new Map() },
        fetched: [],
        controlTarget: null,
        remoteHave: [],
        expected: [],
        received: [],
        early: [],
        lastHave: 0,
        lastKeyRequest: 0,
        lastHeads: [],
        controlStale: false,
        missingEpochs: [],
        offered: null,
        snapshotPending: false,
        covered: [],
        unitsSinceSnapshot: 0,
        lastRound: "",
        refusal: null,
        refusedAttempt: 0,
        reopenAt: null,
        offering: new Set(),
        keysOffered: false,
        rehosted: false,
        recoveryTried: false,
        recoveryAttempts: 0,
        recoveryReopened: false,
        recoveryEnd: null,
      };
      this.#resources.set(key, ctx);
    }
    ctx.wanted = true;
    // An explicit open asks the server again after a refusal.
    const wasRefused = ctx.refusal !== null;
    ctx.refusal = null;
    if (wasRefused) this.#serial(() => this.#reportRefusal(ctx as ResourceContext));
    ctx.refusedAttempt = 0;
    ctx.reopenAt = null;
    if (this.#connection.state === "READY")
      this.#serial(() => this.#sendOpen(ctx as ResourceContext));
  }

  /** RESOURCE_CLOSE (§43): no more pushes; local state stays usable. */
  close(resource: ResourceId): void {
    const ctx = this.#resources.get(toHex(resource));
    if (ctx === undefined) return;
    ctx.wanted = false;
    if (ctx.state !== "CLOSED" && this.#connection.state === "READY") {
      this.#request(
        { kind: "close", resource: toHex(resource) },
        createMessage("RESOURCE_CLOSE", { resourceId: resource }),
      );
    }
    this.#move(ctx, "CLOSE");
  }

  /** RESOURCE_HOST (§39): asks the server to host a Resource from its exact Genesis bytes; resolves with the durability applied. */
  host(genesis: Uint8Array, credential?: Uint8Array): Promise<bigint> {
    return new Promise((resolve, reject) => {
      try {
        this.#request(
          { kind: "host", genesis, resolve, reject },
          createMessage("RESOURCE_HOST", {
            genesis,
            ...(credential === undefined ? {} : { credential }),
          }),
        );
      } catch (e) {
        reject(e as Error);
      }
    });
  }

  /** Sends what the outbound queue has due for every Resource past KEY_SYNC (e.g. after a local write). */
  flush(): void {
    this.#serial(async () => {
      for (const ctx of this.#resources.values()) await this.#flush(ctx);
    });
  }

  /**
   * The periodic work, on the caller's clock: heartbeat (§38), reconnect,
   * anti-entropy DATA_HAVE for LIVE Resources (§69), Key Package retries,
   * due outbound retries and debounced checkpoints.
   */
  tick(now: number): void {
    if (this.#connection.state === "DISCONNECTED") {
      if (!this.#stopped && this.#reconnectAt !== null && now >= this.#reconnectAt) {
        this.#reconnectAt = null;
        this.#connection.connect();
      }
      return;
    }
    if (!this.#connection.tick(now)) return;
    if (this.#connection.state === "READY") this.#expireRequests(now);
    this.#serial(async () => {
      for (const ctx of this.#resources.values()) {
        if (
          ctx.reopenAt !== null &&
          now >= ctx.reopenAt &&
          ctx.state === "CLOSED" &&
          ctx.wanted &&
          this.#connection.state === "READY"
        )
          await this.#sendOpen(ctx);
        // Periodic anti-entropy (§68.1), both planes: the server's answer
        // to CONTROL_HAVE also re-offers Control Records it still lacks,
        // e.g. after a refused or lost re-supply.
        if (ctx.state === "LIVE" && now - ctx.lastHave >= this.#antiEntropyMs) {
          this.#sendHave(ctx, now);
          this.#refreshControl(ctx);
        }
        if (ctx.state === "KEY_BLOCKED" && now - ctx.lastKeyRequest >= this.#antiEntropyMs)
          this.#requestKeys(ctx, now);
        await this.#flush(ctx);
        await ctx.binding.checkpointer?.maybeFlush(now);
        if (
          ctx.state === "LIVE" &&
          ctx.binding.snapshot !== undefined &&
          this.#o.snapshotPolicy?.(ctx.binding.resourceId, ctx.unitsSinceSnapshot) === true
        )
          await this.#publish(ctx);
      }
    });
  }

  // -------------------------------------------------------------------------
  // plumbing

  #request(request: Request, message: LfcpMessage): void {
    try {
      this.#connection.send(message);
    } catch (e) {
      // Never waiting for an answer to what was not sent (the connection's
      // closing already failed the requests it saw).
      if (e instanceof ConnectionNotReady && request.kind === "host")
        request.reject(new Error("the connection closed before RESOURCE_HOSTED: not READY"));
      throw e;
    }
    const key = toHex(message.messageId);
    this.#requests.set(key, request);
    this.#sentAt.set(key, this.#o.now());
  }

  /**
   * Requests unanswered for requestTimeoutMs on a live connection (§70: a
   * lost request or reply): forgotten, and the step they belong to is
   * issued again while its Resource is still in that phase. A late reply
   * is harmless: units and records are idempotent.
   */
  #expireRequests(now: number): void {
    for (const key of this.#sentAt.keys()) if (!this.#requests.has(key)) this.#sentAt.delete(key);
    const resend = new Map<string, Request>();
    for (const [key, request] of this.#requests) {
      const sent = this.#sentAt.get(key);
      if (sent === undefined || now - sent < this.#requestTimeoutMs) continue;
      this.#requests.delete(key);
      this.#sentAt.delete(key);
      if (request.kind === "host") {
        request.reject(new Error("RESOURCE_HOST got no answer within the request timeout"));
        continue;
      }
      if (request.kind === "offer-data") {
        // Offered again on the next DATA_HAVE (§68.1).
        const ctx = this.#resources.get(request.resource);
        for (const u of request.units) ctx?.offering.delete(u.id);
        continue;
      }
      if (
        request.kind === "offer-control" ||
        request.kind === "offer-keys" ||
        request.kind === "recover-control"
      )
        continue;
      if ("resource" in request) resend.set(`${request.kind}:${request.resource}`, request);
    }
    for (const request of resend.values()) {
      if (!("resource" in request)) continue;
      const ctx = this.#resources.get(request.resource);
      if (ctx === undefined) continue;
      if (request.kind === "open" && ctx.state === "OPENING") {
        this.#move(ctx, "CLOSE");
        this.#serial(() => this.#sendOpen(ctx));
      } else if (request.kind === "rehost" && ctx.state === "CLOSED") {
        ctx.rehosted = false; // a lost answer: open again, which re-hosts again if needed
        this.#serial(() => this.#sendOpen(ctx));
      } else if (request.kind === "control" && ctx.state === "CONTROL_SYNC") {
        this.#serial(() => this.#controlRound(ctx, ctx.lastHeads));
      } else if (request.kind === "keys" && ctx.state === "KEY_SYNC") {
        this.#requestKeys(ctx, now);
      } else if (request.kind === "snapshot" && ctx.snapshotPending) {
        // A Snapshot is an optimization (§29.2): without it, replay the units.
        this.#error(
          "TIMEOUT",
          "the offered Snapshot did not arrive; replaying units instead",
          ctx.binding.resourceId,
        );
        this.#serial(() => this.#afterSnapshot(ctx));
      } else if (request.kind === "data-get" && ctx.state === "DATA_SYNC") {
        ctx.lastRound = ""; // a lost reply is not a round without progress
        ctx.expected = [];
        this.#serial(() => this.#dataRound(ctx));
      }
    }
  }

  #move(ctx: ResourceContext, event: ResourcePhaseEvent): boolean {
    const next = resourcePhaseTransition(ctx.state, event);
    if (next === undefined) return false;
    ctx.state = next;
    if (next === "LIVE") {
      ctx.refusedAttempt = 0;
      ctx.rehosted = false;
      ctx.recoveryTried = false;
      ctx.recoveryAttempts = 0;
    }
    this.#emit({ type: "resource-state", resourceId: ctx.binding.resourceId, state: next });
    if (next === "LIVE") ctx.liveAt = this.#o.now();
    this.#reportCatchUp(ctx);
    if (next === "LIVE" && ctx.controlStale) {
      ctx.controlStale = false;
      this.#refreshControl(ctx);
    } else if (next === "CLOSED") ctx.controlStale = false; // reopening syncs Control anyway
    return true;
  }

  #ctx(resource: Uint8Array): ResourceContext | undefined {
    return this.#resources.get(toHex(resource));
  }

  #error(code: string, message: string, resourceId?: ResourceId): void {
    this.#emit({
      type: "error",
      code,
      message,
      ...(resourceId === undefined ? {} : { resourceId }),
    });
  }

  async #onReady(ready: ReadySession): Promise<void> {
    this.#attempt = 0;
    this.#maxMessageBytes = Number(ready.maxMessageBytes);
    this.#o.outbound.session({
      durability: ready.durability,
      maxMessageBytes: ready.maxMessageBytes,
    });
    this.#readyDurability = ready.durability;
    await this.#refreshBatches();
    for (const ctx of this.#resources.values()) if (ctx.wanted) await this.#sendOpen(ctx);
  }

  async #onClosed(reason: string, refusal?: UpgradeRefusal): Promise<void> {
    this.#emit({
      type: "connection",
      state: "DISCONNECTED",
      reason,
      ...(refusal === undefined ? {} : { rateLimited: refusal }),
    });
    this.#readyDurability = null;
    await this.#refreshBatches();
    for (const r of this.#requests.values())
      if (r.kind === "host")
        r.reject(new Error(`the connection closed before RESOURCE_HOSTED: ${reason}`));
    this.#requests.clear();
    this.#sentAt.clear();
    for (const ctx of this.#resources.values()) {
      this.#move(ctx, "CLOSE"); // §65, G-SM1: every Resource closes with the connection
      ctx.view = null;
      ctx.offering.clear();
      ctx.recoveryTried = false; // a new session may recover again (LFCP-02-106)
    }
    await this.#o.outbound.connectionLost(iso(this.#o.now()));
    if (this.#stopped) return;
    this.#attempt += 1;
    const policy = (this.#o.reconnect ?? defaultReconnect)(this.#attempt);
    // I18: never sooner than the server's Retry-After (another refused upgrade would be wasted).
    const delay = policy === null ? null : Math.max(policy, refusal?.retryAfterMs ?? 0);
    this.#reconnectAt = delay === null ? null : this.#o.now() + delay;
  }

  async #sendOpen(ctx: ResourceContext): Promise<void> {
    if (ctx.state !== "CLOSED") return;
    const R = ctx.binding.resourceId;
    const chain = await loadControlChain(this.#o.storage, R);
    const heads: ControlHeadRef[] =
      chain?.kind === "linear" ? [{ seq: chain.state.seq, recordId: chain.state.head }] : [];
    const have = (await resourceSyncState(this.#o.storage, R)).have;
    ctx.fetched = [];
    ctx.controlTarget = null;
    ctx.early = [];
    ctx.reopenAt = null;
    ctx.keysOffered = false;
    this.#request(
      { kind: "open", resource: toHex(R) },
      createMessage("RESOURCE_OPEN", {
        resourceId: R,
        heads,
        haves: haveToLive(have),
        flags: SUBSCRIBE_DATA_AND_CONTROL,
      }),
    );
    this.#move(ctx, "OPEN");
  }

  // -------------------------------------------------------------------------
  // inbound

  async #onMessage(m: AnyMessage): Promise<void> {
    const request =
      m.correlationId === undefined ? undefined : this.#requests.get(toHex(m.correlationId));
    switch (m.type) {
      case "RESOURCE_HOSTED":
        if (request?.kind === "host") {
          this.#requests.delete(toHex(m.correlationId as Uint8Array));
          await this.#markHosted(parseControlRecord(request.genesis).payload.resourceId);
          request.resolve(m.body.durability);
        } else if (request?.kind === "rehost") {
          this.#requests.delete(toHex(m.correlationId as Uint8Array));
          const ctx = this.#resources.get(request.resource);
          if (ctx === undefined) return;
          this.#emit({
            type: "rehost",
            resourceId: ctx.binding.resourceId,
            url: this.#o.url,
            outcome: "hosted",
          });
          ctx.lossReason ??= "rehost";
          this.#emitStatus(ctx.binding.resourceId, { kind: "rehost", route: this.#o.url });
          if (ctx.wanted) await this.#sendOpen(ctx);
        }
        return;
      case "RESOURCE_OPENED": {
        const ctx = this.#ctx(m.body.resourceId);
        if (ctx === undefined || ctx.state !== "OPENING") return;
        this.#done(m);
        ctx.remoteHave = normalizeLiveHaves(m.body.haves);
        ctx.offered = m.body.snapshot ?? null;
        await this.#markHosted(ctx.binding.resourceId);
        if (ctx.recoveryReopened) {
          ctx.recoveryReopened = false;
          this.#recoveryEvent(ctx, "recovered");
        }
        this.#move(ctx, "OPENED");
        await this.#noteServerHeads(ctx, m.body.heads);
        // §68.1, §88 step 6: what the server lacks goes first, Control Records before units.
        await this.#offerControl(ctx, m.body.heads);
        await this.#offerData(ctx);
        await this.#controlRound(ctx, m.body.heads);
        return;
      }
      case "CONTROL_HAVE": {
        const ctx = this.#ctx(m.body.resourceId);
        this.#done(m);
        if (ctx !== undefined) await this.#noteServerHeads(ctx, m.body.heads);
        if (ctx !== undefined && ctx.state === "LIVE")
          await this.#onControlHeads(ctx, m.body.heads);
        return;
      }
      case "CONTROL_BATCH": {
        const ctx = this.#ctx(m.body.resourceId);
        if (ctx === undefined) return;
        const solicited = request?.kind === "control";
        if (!solicited && ctx.state === "LIVE") this.#move(ctx, "CONTROL_RECORD"); // a live push (§65)
        if (ctx.state !== "CONTROL_SYNC") {
          // A push during key or data sync: validated in place.
          if (ctx.view !== null && !solicited)
            await this.#onControlRecords(ctx, m.body.objects, true);
          return;
        }
        await this.#onControlRecords(ctx, m.body.objects, solicited);
        return;
      }
      case "KEY_PACKAGE_BATCH": {
        const ctx = this.#ctx(m.body.resourceId);
        this.#done(m);
        if (ctx !== undefined) await this.#onKeyPackages(ctx, m.body.objects);
        return;
      }
      case "DATA_BATCH": {
        const ctx = this.#ctx(m.body.resourceId);
        if (ctx !== undefined) await this.#onUnits(ctx, m.body.objects);
        return;
      }
      case "SNAPSHOT": {
        const ctx = this.#ctx(m.body.resourceId);
        this.#done(m);
        if (ctx?.snapshotPending) await this.#onSnapshot(ctx, m.body.snapshot);
        return;
      }
      case "DATA_HAVE": {
        const ctx = this.#ctx(m.body.resourceId);
        this.#done(m);
        if (ctx === undefined) return;
        ctx.remoteHave = normalizeLiveHaves(m.body.haves);
        await this.#offerData(ctx); // §68.1: both directions
        if (ctx.state === "LIVE") await this.#dataRound(ctx);
        return;
      }
      case "ACK":
        if (request?.kind === "recover-control") {
          this.#done(m);
          await this.#recoveryAccepted(request);
          return;
        }
        if (request !== undefined) {
          this.#done(m);
          if (request.kind === "offer-data") {
            const ctx = this.#resources.get(request.resource);
            for (const u of request.units) ctx?.offering.delete(u.id);
            if (ctx !== undefined) {
              // §4.2: a re-offered unit of ours is accepted again by this ACK.
              const named = new Set((m.body.objectIds ?? []).map((id) => toHex(id)));
              const durability = m.body.durable === true ? (this.#readyDurability ?? 0n) : 0n;
              const R = ctx.binding.resourceId;
              await this.#evidence(
                R,
                request.units.map((u) => u.id).filter((id) => named.has(id)),
                this.#ackEvidence(R, durability, true),
              );
            }
          }
          return;
        }
        await this.#onAck(m);
        return;
      case "NACK":
        if (request !== undefined) {
          this.#done(m);
          await this.#onRequestNack(request, m);
          return;
        }
        await this.#onNack(m);
        return;
      case "ERROR":
        this.#error(`ERROR ${m.body.code}`, m.body.diagnostic ?? "the server reported an error");
        return;
      default:
        return; // PONG and anything this client does not use
    }
  }

  /** Forgets the request a reply answers (multi-batch replies keep it until the round ends). */
  #done(m: AnyMessage): void {
    if (m.correlationId !== undefined && m.type !== "CONTROL_BATCH" && m.type !== "DATA_BATCH")
      this.#requests.delete(toHex(m.correlationId));
  }

  async #onRequestNack(request: Request, m: LfcpMessage<"NACK">): Promise<void> {
    // The §62 name (e.g. AUTHORIZATION_FAILED), so applications can explain it; unknown codes keep their number.
    const code = NACK_NAME.get(m.body.code) ?? `NACK ${m.body.code}`;
    if (
      request.kind === "offer-control" ||
      request.kind === "offer-data" ||
      request.kind === "offer-keys"
    ) {
      this.#onOfferNack(request, code, m.body.diagnostic);
      return;
    }
    if (request.kind === "open" && code === "RESOURCE_NOT_HOSTED") {
      const ctx = this.#resources.get(request.resource);
      if (ctx !== undefined && (await this.#rehost(ctx))) return;
    }
    if (request.kind === "open" && code === "AUTHORIZATION_FAILED") {
      const ctx = this.#resources.get(request.resource);
      if (ctx?.recoveryReopened) {
        // The server holds our chain and still refuses: not a loss.
        ctx.recoveryReopened = false;
        this.#recoveryEvent(ctx, "ended", "still-refused");
      } else if (ctx !== undefined && (await this.#recoverAccess(ctx))) return;
    }
    if (request.kind === "recover-control") {
      await this.#recoveryRefused(request, code, m.body.details);
      return;
    }
    if (request.kind === "rehost") {
      const ctx = this.#resources.get(request.resource);
      if (ctx === undefined) return;
      this.#emit({
        type: "rehost",
        resourceId: ctx.binding.resourceId,
        url: this.#o.url,
        outcome: "refused",
        code,
      });
      this.#error(
        code,
        `re-hosting refused${m.body.diagnostic ? `: ${m.body.diagnostic}` : ""}`,
        ctx.binding.resourceId,
      );
      // §41.1: stop re-hosting on this route and tell the user; never retried by itself.
      this.#refuse(ctx, {
        code,
        url: this.#o.url,
        request: "rehost",
        ...(m.body.diagnostic === undefined ? {} : { diagnostic: m.body.diagnostic }),
      });
      return;
    }
    if (request.kind === "host") {
      request.reject(
        new Error(
          `RESOURCE_HOST refused: NACK ${code}${m.body.diagnostic ? ` (${m.body.diagnostic})` : ""}`,
        ),
      );
      return;
    }
    const ctx = this.#resources.get(request.resource);
    this.#error(
      code,
      `${request.kind} refused${m.body.diagnostic ? `: ${m.body.diagnostic}` : ""}`,
      ctx?.binding.resourceId,
    );
    if (ctx === undefined || request.kind === "close") return;
    if (TERMINAL_RESOURCE_CODES.has(code)) {
      this.#refuse(ctx, {
        code,
        url: this.#o.url,
        request: request.kind,
        ...(m.body.diagnostic === undefined ? {} : { diagnostic: m.body.diagnostic }),
      });
      return;
    }
    if (request.kind === "keys") this.#keyBlocked(ctx);
    // A Snapshot is an optimization (§29.2): without it, replay the units.
    else if (request.kind === "snapshot") {
      if (ctx.snapshotPending) this.#serial(() => this.#afterSnapshot(ctx));
    }
    // A transient refusal of the open or of a sync round: the Resource
    // would otherwise sit there until the next reconnect. Start over after
    // a backoff. A refused DATA_HAVE is simply sent again (§69).
    else if (request.kind !== "data-have") this.#retryLater(ctx);
  }

  /** The server refused the Resource for good: CLOSED, not reopened until open() asks again. */
  #refuse(ctx: ResourceContext, refusal: ResourceRefusal): void {
    const subscribed = ctx.state !== "CLOSED" && ctx.state !== "OPENING";
    ctx.wanted = false;
    ctx.reopenAt = null;
    ctx.refusal = Object.freeze(refusal);
    // Stop any pushes the server may still send for it (§43).
    if (subscribed && this.#connection.state === "READY")
      this.#request(
        { kind: "close", resource: toHex(ctx.binding.resourceId) },
        createMessage("RESOURCE_CLOSE", { resourceId: ctx.binding.resourceId }),
      );
    this.#move(ctx, "CLOSE");
    this.#emit({ type: "resource-refused", resourceId: ctx.binding.resourceId, refusal });
    // LFCP-02-115: the status stream says so too.
    this.#serial(() => this.#reportRefusal(ctx));
  }

  /** CLOSED now, opened again after the ReconnectPolicy's delay for this Resource's attempt. */
  #retryLater(ctx: ResourceContext): void {
    if (ctx.state !== "CLOSED" && ctx.state !== "OPENING" && this.#connection.state === "READY")
      this.#request(
        { kind: "close", resource: toHex(ctx.binding.resourceId) },
        createMessage("RESOURCE_CLOSE", { resourceId: ctx.binding.resourceId }),
      );
    this.#move(ctx, "CLOSE");
    ctx.refusedAttempt += 1;
    const delay = (this.#o.reconnect ?? defaultReconnect)(ctx.refusedAttempt);
    ctx.reopenAt = delay === null ? null : this.#o.now() + delay;
  }

  // -------------------------------------------------------------------------
  // Control (§44-§47, §67)

  async #onControlHeads(ctx: ResourceContext, heads: readonly ControlHeadRef[]): Promise<void> {
    const chain = await loadControlChain(this.#o.storage, ctx.binding.resourceId);
    const local = chain?.kind === "linear" ? localControlOf(chain) : null;
    const plan = planControlSync(local, heads);
    if (plan.kind === "peer-behind") await this.#offerControl(ctx, heads); // §68.1
    if (plan.kind === "in-sync" || plan.kind === "peer-behind" || plan.kind === "peer-empty")
      return;
    this.#move(ctx, "CONTROL_RECORD");
    await this.#controlRound(ctx, heads);
  }

  async #controlRound(ctx: ResourceContext, heads: readonly ControlHeadRef[]): Promise<void> {
    const R = ctx.binding.resourceId;
    const chain = await loadControlChain(this.#o.storage, R);
    const local = chain?.kind === "linear" ? localControlOf(chain) : null;
    const plan = planControlSync(local, heads);
    ctx.fetched = [];
    ctx.lastHeads = heads;
    if (plan.kind === "fetch" || plan.kind === "fork") {
      const range = plan.kind === "fetch" ? plan : plan.fetch;
      ctx.controlTarget = range.end;
      this.#request(
        { kind: "control", resource: toHex(R) },
        createMessage("CONTROL_GET", { resourceId: R, start: range.start, end: range.end }),
      );
      return;
    }
    if (chain?.kind !== "linear") {
      this.#error("INVALID_CONTROL_CHAIN", "no valid local Control Chain and nothing to fetch", R);
      return;
    }
    await this.#controlComplete(ctx, chain);
  }

  async #onControlRecords(
    ctx: ResourceContext,
    records: readonly Uint8Array[],
    solicited: boolean,
  ): Promise<void> {
    const R = ctx.binding.resourceId;
    const stored = await loadControlChain(this.#o.storage, R);
    const storedRecords =
      stored?.kind === "linear" ? stored.records.map((r) => r.signed.bytes) : [];
    const localSeq = stored?.kind === "linear" ? stored.state.seq : -1n;
    if (!solicited) {
      // A pushed record that does not continue our chain: fetch the gap first.
      const seqs = records.map((r) => parseControlRecord(r).payload.controlSeq);
      const min = seqs.reduce((a, b) => (b < a ? b : a), seqs[0] ?? 0n);
      const max = seqs.reduce((a, b) => (b > a ? b : a), seqs[0] ?? 0n);
      ctx.controlTarget = max;
      if (min > localSeq + 1n) {
        ctx.fetched = [...records];
        this.#request(
          { kind: "control", resource: toHex(R) },
          createMessage("CONTROL_GET", { resourceId: R, start: localSeq + 1n, end: max }),
        );
        return;
      }
    }
    ctx.fetched.push(...records);
    const byId = new Map<string, Uint8Array>();
    for (const b of [...storedRecords, ...ctx.fetched])
      byId.set(toHex(parseControlRecord(b).signed.id), b);
    const ordered = [...byId.values()]
      .map((b) => ({ b, p: parseControlRecord(b) }))
      .sort((x, y) =>
        x.p.payload.controlSeq < y.p.payload.controlSeq
          ? -1
          : x.p.payload.controlSeq > y.p.payload.controlSeq
            ? 1
            : toHex(x.p.signed.id) < toHex(y.p.signed.id)
              ? -1
              : 1,
      )
      .map((x) => x.b);
    const result = validateControlChain(ordered);
    if (result.kind === "conflict") {
      await saveControlConflict(this.#o.storage, R, result);
      if (ctx.state === "CONTROL_SYNC") this.#move(ctx, "FORK");
      this.#emit({ type: "control-conflict", resourceId: R, heads: result.competing });
      return;
    }
    if (result.kind === "invalid") {
      // Several replies may still be on their way; an incomplete chain is not yet invalid.
      if (
        result.problem === "MALFORMED" ||
        result.problem === "UNSUPPORTED_TYPE" ||
        ctx.controlTarget === null
      ) {
        this.#error(
          result.wireCode,
          `the server's Control Records do not validate (${result.problem})`,
          R,
        );
      }
      return;
    }
    if (ctx.controlTarget !== null && result.state.seq < ctx.controlTarget) return; // more batches to come
    const saved = await saveControlChain(
      this.#o.storage,
      result,
      stored?.kind === "linear" ? stored.state.head : null,
    );
    if (!saved.ok) {
      this.#error("CONTROL_HEAD_MISMATCH", "the stored Control Head moved during sync", R);
      return;
    }
    for (const [k, r] of this.#requests)
      if (r.kind === "control" && r.resource === toHex(R)) this.#requests.delete(k);
    ctx.fetched = [];
    ctx.controlTarget = null;
    await this.#controlComplete(ctx, result, stored?.kind === "linear" ? stored : null);
  }

  /** A newly validated Control state: reconcile epochs (G-EP7, §88 step 7), release queued puts, then keys. */
  async #controlComplete(
    ctx: ResourceContext,
    chain: Extract<ChainResult, { kind: "linear" }>,
    previous: Extract<ChainResult, { kind: "linear" }> | null = null,
  ): Promise<void> {
    const R = ctx.binding.resourceId;
    const before = previous ?? ctx.view;
    ctx.view = chain;
    ctx.verified = { head: chain.state.head, at: this.#o.now() };
    // DEKs we already hold for epochs the saved chain now has (our own
    // rotation, or a package that came before the row): no request needed.
    await adoptStoredDeks(this.#o.storage, this.#o.secrets, chain);
    await this.#refreshAccess(ctx);
    const epochsChanged =
      before === null ||
      [...chain.state.epochs.values()].some((e) => {
        const old = before.state.epochs.get(String(e.epoch));
        return old === undefined || (old.closedBy === null) !== (e.closedBy === null);
      });
    if (epochsChanged) {
      const applied = await ctx.binding.applier.reconcileEpochs(chain);
      const outbound = await this.#o.outbound.reconcileEpochs(chain);
      if (applied.snapshotDropped) ctx.covered = []; // SNAP-EP: covered units are fetched again
      if (applied.excluded.length > 0 || outbound.length > 0 || applied.snapshotDropped) {
        ctx.binding.checkpointer?.noteChange();
        this.#emit({ type: "epoch-reconciled", resourceId: R, applied, outbound });
      }
    }
    await this.#o.outbound.controlSynced(R);
    // §47, §21: on the fresh head, re-propose our own Control Records that a
    // moved head refused (CONTROL_HEAD_MISMATCH) and recover any persisted
    // "repropose" items (a restart, or an older SDK). Runs here, under the
    // serial lock, on every control sync — so it covers both the start of an
    // open and a sync triggered by a repropose NACK; it is idempotent.
    await this.#reproposeControl(ctx);
    if (ctx.state === "CONTROL_SYNC") {
      this.#move(ctx, "CONTROL_COMPLETE");
      this.#requestKeys(ctx, this.#o.now());
    } else if (ctx.state === "KEY_BLOCKED" && epochsChanged) {
      this.#requestKeys(ctx, this.#o.now());
    }
  }

  /**
   * Re-proposes this client's blocked "repropose" Control Records of `ctx`'s
   * Resource on the current local head, re-sealing their dependent Key
   * Packages, and flushes the re-authored objects. Bounded and idempotent
   * (repropose.ts); a dropped record (no longer authorized, or a dependent's
   * key is not held) is surfaced so the application can act.
   */
  async #reproposeControl(ctx: ResourceContext): Promise<void> {
    const R = ctx.binding.resourceId;
    const { outcomes } = await reproposeControlRecords({
      storage: this.#o.storage,
      secrets: this.#o.secrets,
      signer: this.#o.signer,
      resource: R,
      queue: this.#o.outbound,
      attempts: this.#reproposeAttempts,
    });
    if (outcomes.length === 0) return;
    this.#emit({ type: "repropose", resourceId: R, outcomes });
    if (outcomes.some((o) => o.kind === "reproposed")) await this.#flush(ctx);
  }

  // -------------------------------------------------------------------------
  // Keys (§52, §53, §66 step 2)

  async #epochsWithoutDek(ctx: ResourceContext): Promise<DataEpoch[]> {
    if (ctx.view !== null) await adoptStoredDeks(this.#o.storage, this.#o.secrets, ctx.view);
    const rows = await this.#o.storage.control.epochs(ctx.binding.resourceId);
    const out: DataEpoch[] = [];
    for (const e of ctx.view?.state.epochs.values() ?? []) {
      const row = rows.find((r) => r.epoch === e.epoch);
      if (row?.dekRef == null || (await this.#o.secrets.get(row.dekRef)) === undefined)
        out.push(dataEpoch(e.epoch));
    }
    return out;
  }

  #requestKeys(ctx: ResourceContext, now: number): void {
    this.#serial(async () => {
      if (ctx.view === null || (ctx.state !== "KEY_SYNC" && ctx.state !== "KEY_BLOCKED")) return;
      const missing = await this.#epochsWithoutDek(ctx);
      if (missing.length === 0) {
        if (ctx.state === "KEY_BLOCKED") this.#move(ctx, "PACKAGE_ARRIVED");
        this.#move(ctx, "DEK_AVAILABLE");
        await this.#startData(ctx);
        return;
      }
      ctx.missingEpochs = missing;
      ctx.lastKeyRequest = now;
      const R = ctx.binding.resourceId;
      this.#request(
        { kind: "keys", resource: toHex(R) },
        createMessage("KEY_PACKAGE_GET", {
          resourceId: R,
          recipient: this.#o.signer.descriptor.principalId,
          // §52: at most 256 epochs per request, the newest first: the
          // current epoch's DEK unblocks the Resource; older ones only let
          // their units apply, and a later round asks for them.
          epochs: missing.slice(-256),
        }),
      );
    });
  }

  async #onKeyPackages(ctx: ResourceContext, packages: readonly Uint8Array[]): Promise<void> {
    const view = ctx.view;
    if (view === null) return;
    const R = ctx.binding.resourceId;
    const recipient = { descriptor: this.#o.signer.descriptor, agreement: this.#o.agreement };
    for (const bytes of packages) {
      const r = await receiveKeyPackage(view, bytes, recipient);
      if (r.kind !== "opened") {
        this.#error(
          r.kind === "rejected" ? r.wireCode : r.code,
          `a Key Package was not used (${r.kind})`,
          R,
        );
        continue;
      }
      // Secret first, then the row that references it (LFCP-034). The
      // package itself is kept while we keep the Resource (§86), to
      // re-supply a server that lost it (§68.1).
      const ref = dekSecretRef(R, r.epoch);
      await this.#o.secrets.put(ref, exportSecretKeyBytes(r.dek));
      const parsed = parseKeyPackage(bytes);
      const writes: StorageWrite[] = [
        {
          op: "put-key-package",
          row: {
            packageId: hash32(parsed.signed.id),
            resourceId: R,
            dataEpoch: parsed.payload.dataEpoch,
            recipient: parsed.payload.recipient,
            sender: parsed.payload.sender,
            bytes: parsed.signed.bytes,
          },
        },
      ];
      const row = (await this.#o.storage.control.epochs(R)).find((e) => e.epoch === r.epoch);
      if (row !== undefined) {
        const next: EpochRow = { ...row, dekRef: ref };
        writes.push({ op: "put-epoch", resourceId: R, epoch: next });
      }
      await this.#o.storage.commit(writes);
    }
    await this.#refreshAccess(ctx);
    const missing = await this.#epochsWithoutDek(ctx);
    const current = view.state.epoch.epoch;
    if (missing.some((e) => e === current)) {
      this.#keyBlocked(ctx);
      return;
    }
    if (missing.length > 0) this.#emit({ type: "key-blocked", resourceId: R, epochs: missing }); // older epochs: their units wait
    if (ctx.state === "KEY_BLOCKED") this.#move(ctx, "PACKAGE_ARRIVED");
    if (ctx.state === "KEY_SYNC") {
      this.#move(ctx, "DEK_AVAILABLE");
      await this.#startData(ctx);
    }
  }

  #keyBlocked(ctx: ResourceContext): void {
    if (ctx.state === "KEY_SYNC") this.#move(ctx, "KEY_UNAVAILABLE");
    this.#emit({
      type: "key-blocked",
      resourceId: ctx.binding.resourceId,
      epochs: ctx.missingEpochs,
    });
  }

  // -------------------------------------------------------------------------
  // Data (§48-§51, §68, §69)

  async #startData(ctx: ResourceContext): Promise<void> {
    // Accepted units on disk that the profile state lacks (a crash before
    // the checkpoint caught up) are applied again before any new unit.
    if (ctx.view !== null) {
      const R = ctx.binding.resourceId;
      // Snapshots that crashed the engine twice are never loaded again.
      for (const item of await this.#snapshots.recover(R))
        this.#error(
          "INVALID_AUTOMERGE_BYTES",
          `Snapshot ${item.slice("snapshot:".length)} crashed the profile engine twice; it is not loaded again on this device`,
          R,
        );
      const r = await ctx.binding.applier.replayStored(ctx.view);
      if (r.replayed.length > 0 || r.skipped.length > 0 || r.crashed.length > 0) {
        ctx.binding.checkpointer?.noteChange();
        this.#emit({ type: "replayed", resourceId: R, ...r });
      }
      for (const unitId of r.crashed)
        this.#error(
          "INVALID_AUTOMERGE_BYTES",
          `Data Unit ${toHex(unitId)} crashed the profile engine twice; it is quarantined on this device`,
          R,
        );
    }
    await this.#flush(ctx); // §88 step 6: upload locally queued valid units
    if (await this.#snapshotUseful(ctx)) {
      // §66 step 3: the preferred Snapshot first, then the units beyond it.
      const R = ctx.binding.resourceId;
      ctx.snapshotPending = true;
      this.#request(
        { kind: "snapshot", resource: toHex(R) },
        createMessage("SNAPSHOT_GET", {
          resourceId: R,
          snapshotId: (ctx.offered as SnapshotSummary).snapshotId,
        }),
      );
      return;
    }
    await this.#afterSnapshot(ctx);
  }

  async #afterSnapshot(ctx: ResourceContext): Promise<void> {
    ctx.snapshotPending = false;
    const early = ctx.early;
    ctx.early = [];
    await this.#dataRound(ctx);
    // Each queued DATA_BATCH on its own (one transaction and one pre-verify
    // pass each), but the round is judged once, after all of them: a batch
    // that completes the round may leave a unit held for a later queued one.
    // Likewise, Control is refreshed once for the whole drain.
    let needControl = false;
    for (const batch of early) if (await this.#onUnits(ctx, batch, true)) needControl = true;
    if (needControl) this.#refreshControl(ctx);
    await this.#roundCheck(ctx);
  }

  /** The offered Snapshot holds units we lack, we can load it, and we did not load it before. */
  async #snapshotUseful(ctx: ResourceContext): Promise<boolean> {
    const offered = ctx.offered;
    if (offered === null || ctx.binding.snapshot?.load === undefined) return false;
    if ((await this.#o.storage.snapshots.get(offered.snapshotId)) !== undefined) return false;
    const R = ctx.binding.resourceId;
    await this.#snapshots.recover(R);
    if (this.#snapshots.suspicion(R, snapshotItem(offered.snapshotId)) === 2) return false;
    const local = (await resourceSyncState(this.#o.storage, ctx.binding.resourceId)).have;
    return missingFrom(local, normalizeLiveHaves(offered.frontier)).length > 0;
  }

  async #onSnapshot(ctx: ResourceContext, bytes: Uint8Array): Promise<void> {
    const R = ctx.binding.resourceId;
    const view = ctx.view;
    const binding = ctx.binding.snapshot;
    if (view !== null && binding !== undefined) {
      // Decode and load under the crash-loop breaker; a trap in decode is
      // rethrown, not reported as the Snapshot's local failure.
      let trap: unknown;
      const codec = binding.codec;
      const guarded = {
        dataProfile: codec.dataProfile,
        encode: (v: unknown) => codec.encode(v as never),
        decode: (plaintext: Uint8Array) => {
          try {
            return codec.decode(plaintext);
          } catch (e) {
            if (isEngineTrap(e)) trap = e;
            throw e;
          }
        },
      };
      const r = await this.#snapshots.run(R, [snapshotItem(sha256(bytes))], async () => {
        const received = await receiveSnapshot(view, bytes, {
          dek: dekResolver(this.#o.storage, this.#o.secrets, R),
          profile: guarded,
        });
        if (trap !== undefined) throw trap;
        if (received.kind === "accepted") {
          try {
            binding.load?.(received.value);
          } catch (e) {
            // An engine trap goes to the crash-loop breaker; any other failure
            // (e.g. failed admission) is local, and the units are replayed.
            if (isEngineTrap(e)) throw e;
            return {
              kind: "local-failure",
              reason: "PROFILE_REJECTED",
              snapshotId: received.snapshotId,
              message: e instanceof Error ? e.message : String(e),
            } as const;
          }
        }
        return received;
      });
      if (r.kind === "accepted") {
        const frontier = encode(canonicalFrontierToCbor(r.frontier));
        await this.#o.storage.commit([
          {
            op: "put-snapshot",
            row: {
              snapshotId: r.snapshotId,
              resourceId: R,
              dataEpoch: r.epoch,
              publisher: r.publisher,
              snapshotSeq: r.seq,
              frontier,
              bytes,
            },
          },
        ]);
        ctx.binding.checkpointer?.noteChange();
        this.#emit({
          type: "snapshot-loaded",
          resourceId: R,
          snapshotId: r.snapshotId,
          frontier: r.frontier,
        });
      } else {
        const code = r.kind === "local-failure" ? r.reason : r.wireCode;
        this.#error(
          code,
          `the offered Snapshot was not loaded (${r.kind}); replaying units instead`,
          R,
        );
      }
    }
    await this.#afterSnapshot(ctx);
  }

  /**
   * Publishes a Snapshot of the Resource's current state (§29): its frontier
   * is every merged unit and every stored Snapshot's frontier, so a client
   * that loads it never skips content the state does not hold. Queued and
   * sent like any object; returns its ID.
   */
  /**
   * LFCP-02-060: removes `subject`'s access to `resource`. Every active
   * grant naming it that this client may revoke is revoked (§17.3); when it
   * has no read access left, the Data Epoch is rotated with a fresh DEK
   * (§19, member revoked) and the DEK goes in Key Packages to every other
   * remaining reader (§25), so it cannot read new data. Built on the
   * validated head and checked before anything is queued; the records, the
   * Key Packages and (first) the new DEK are written at once, then sent.
   * Refused, with nothing queued, unless the Resource is live and current
   * here and no Control Record of this client is pending.
   */
  revokeAccess(
    resource: ResourceId,
    subject: PrincipalId,
    options: { readonly rotate?: boolean } = {},
  ): Promise<RevokeAccessResult> {
    return new Promise((resolve, reject) =>
      this.#serial(async () => {
        try {
          resolve(await this.#revoke(resource, subject, options));
        } catch (e) {
          reject(e);
        }
      }),
    );
  }

  async #revoke(
    resource: ResourceId,
    subject: PrincipalId,
    options: { readonly rotate?: boolean },
  ): Promise<RevokeAccessResult> {
    const refused = (
      reason: Extract<RevokeAccessResult, { kind: "refused" }>["reason"],
      message: string,
    ) => Object.freeze({ kind: "refused" as const, reason, message });
    const ctx = this.#resources.get(toHex(resource));
    const view = ctx?.view ?? null;
    if (ctx === undefined || ctx.state !== "LIVE" || view === null)
      return refused("offline", "the Resource is not live in this session");
    if (ctx.serverControlSeq !== null && view.state.seq < ctx.serverControlSeq)
      return refused("stale", "the validated Control Chain is behind the server's");
    const storage = this.#o.storage;
    if ((await storage.outbound.list(resource)).some((i) => i.kind === "control-record"))
      return refused("control-pending", "Control Records of this client are not committed yet");
    let plan: Awaited<ReturnType<typeof planRevocation>>;
    try {
      plan = await planRevocation({
        view,
        revoker: this.#o.signer,
        subject,
        frontier: (await resourceSyncState(storage, resource)).have,
        ...(options.rotate === undefined ? {} : { rotate: options.rotate }),
      });
    } catch (e) {
      if (e instanceof RevocationRefused) return refused(e.reason, e.message);
      throw e;
    }
    // The new DEK first (LFCP-034), then everything that names it, at once.
    if (plan.rotation !== null)
      await this.#o.secrets.put(
        dekSecretRef(resource, plan.rotation.epoch),
        exportSecretKeyBytes(plan.rotation.dek),
      );
    const r = await storage.commit([
      ...plan.records.flatMap((rec) => controlRecordWrites(rec.bytes)),
      ...plan.keyPackages.flatMap(keyPackageWrites),
    ]);
    if (!r.ok) throw new Error(`the revocation was not queued: ${r.reason}`);
    // Queued: the revocation stands whatever the report or the send does.
    await this.#afterStored(resource, () => this.#refreshAccess(ctx));
    await this.#afterStored(resource, () => this.#flush(ctx));
    return Object.freeze({
      kind: "queued" as const,
      revoked: plan.revoked,
      deactivated: plan.deactivated,
      recordIds: Object.freeze(plan.records.map((rec) => rec.recordId)),
      epoch: plan.rotation?.epoch ?? null,
      recipients: plan.recipients,
      remainingPaths: plan.remainingPaths,
      awaitingRotation: plan.awaitingRotation,
    });
  }

  /**
   * SDK-SECTIONS-INTEGRATION-01 §3.1: commits a batch of intents on an open
   * Resource and returns its receipt once the batch is durable: its Data
   * Units, outbound entries, the profile checkpoint and the receipt are
   * stored in one transaction, then the batch is sent. Once it is stored
   * the batch stands: a send that fails leaves it queued for the next
   * connection, and a throwing listener is reported as an error event;
   * neither reverts it or fails the commit (LFCP-03-034). An operation that
   * has a receipt returns it for the same intents and writes nothing, and
   * throws OperationIdReusedError for different ones (§3.3). Runs between
   * received units, never during their merge.
   */
  commit(
    resource: ResourceId,
    intents: readonly unknown[],
    options: { readonly operationId: string },
  ): Promise<Receipt> {
    const ctx = this.#resources.get(toHex(resource));
    if (ctx === undefined)
      return Promise.reject(new LfcpError("UNSUPPORTED_VALUE", "the Resource is not open here"));
    const binding = ctx.binding.commit;
    if (binding === undefined)
      return Promise.reject(
        new LfcpError("UNSUPPORTED_VALUE", "the Resource has no commit binding"),
      );
    return new Promise<Receipt>((resolve, reject) =>
      this.#serial(async () => {
        try {
          resolve(await this.#commit(ctx, binding, intents, options.operationId));
        } catch (e) {
          reject(e);
        }
      }),
    );
  }

  /**
   * SDK-SECTIONS-INTEGRATION-01 §6: whether this client may commit to
   * `resource`, from the validated Control state only: the chain of the
   * last Control sync, or the stored chain validated now. `verifiedAt` is
   * the local time of that validation (the last sync's when the stored
   * chain is still at its head). Unknown without a validated chain.
   */
  async canWrite(resource: ResourceId): Promise<WriteAccess> {
    const ctx = this.#resources.get(toHex(resource));
    const view = ctx?.view ?? (await loadControlChain(this.#o.storage, resource));
    return this.#access(resource, view, ctx?.verified ?? null, this.#serverRefusal(ctx));
  }

  /**
   * LFCP-02-027: write access with its evidence: the Control sequence it
   * was validated at against the highest one a server reported in this
   * session (a stale view is not current), the effective abilities and
   * the active grant paths giving them, and apart from them the
   * invitations we issued, our Control Records not yet committed (SI14)
   * and an unsettled invitation claim of ours.
   */
  async accessState(resource: ResourceId): Promise<AccessState> {
    const ctx = this.#resources.get(toHex(resource));
    const view = ctx?.view ?? (await loadControlChain(this.#o.storage, resource));
    const refusal = this.#serverRefusal(ctx);
    const write = await this.#access(resource, view, ctx?.verified ?? null, refusal);
    const pendingControl: PendingControl[] = [];
    for (const item of await this.#o.storage.outbound.list(resource)) {
      if (item.kind !== "control-record") continue;
      const record = decodeControlRecord(item.bytes);
      pendingControl.push(
        Object.freeze({ recordId: controlRecordId(record.signed.id), type: record.body.type }),
      );
    }
    const dek =
      view?.kind === "linear" &&
      (await this.#currentDek(resource, view.state.epoch.epoch)) !== undefined;
    return accessState(view, this.#o.signer.descriptor.principalId, dek, write.verifiedAt ?? 0, {
      serverControlSeq: ctx?.serverControlSeq ?? null,
      pendingControl,
      pendingClaim: (await readClaimJournal(this.#o.storage, resource)) !== undefined,
      serverRefusal: refusal,
    });
  }

  /** Records the highest Control sequence a server reported, and reports access if it changed. */
  async #noteServerHeads(
    ctx: ResourceContext,
    heads: readonly { readonly seq: bigint }[],
  ): Promise<void> {
    const seq = heads.reduce<bigint | null>((m, h) => (m === null || h.seq > m ? h.seq : m), null);
    if (seq === null || (ctx.serverControlSeq !== null && seq <= ctx.serverControlSeq)) return;
    ctx.serverControlSeq = seq;
    await this.#refreshAccess(ctx);
  }

  /**
   * The DEK of `epoch`, or undefined when it is not held or the key store
   * cannot be read now (LFCP-02-030): an unreadable key store is
   * key-unavailable, never a reason to write without it or to reset state.
   */
  async #currentDek(resource: ResourceId, epoch: DataEpoch): Promise<ResourceDEK | undefined> {
    try {
      return await dekResolver(this.#o.storage, this.#o.secrets, resource)(epoch);
    } catch {
      return undefined;
    }
  }

  async #access(
    resource: ResourceId,
    view: ChainResult | undefined | null,
    verified: ResourceContext["verified"],
    refusal: ServerRefusal | null = null,
  ): Promise<WriteAccess> {
    if (view?.kind !== "linear")
      return writeAccess(view, this.#o.signer.descriptor.principalId, false, 0);
    const dek = await this.#currentDek(resource, view.state.epoch.epoch);
    const at =
      verified !== null && bytesEqual(verified.head, view.state.head) ? verified.at : this.#o.now();
    const access = writeAccess(view, this.#o.signer.descriptor.principalId, dek !== undefined, at);
    // IDENTITY-PROFILE-01 §8.6: this device's revocation was proven here (revocationStatus).
    // It is permanent (N5) and the device's own chain may never show it: the
    // server stops its pushes before pushing the record.
    if ((await writeBarrier(this.#o.storage, resource))?.state === "revocation-proven")
      return Object.freeze({ ...access, allowed: false, reason: "revoked" as const });
    // LFCP-02-115: the server refuses us the Resource; the local chain is not the last word.
    return refusal === null
      ? access
      : Object.freeze({ ...access, allowed: false, reason: "server-refused" as const });
  }

  /**
   * SHARED-SECTIONS-PROFILE-01 §13, in depth behind the adapter's own
   * check: an incomplete load never becomes a new, empty section. A batch
   * that creates a section is refused (SECTION_EXISTS) when units of the
   * Resource are stored (content exists that the model may not hold yet),
   * or when this client is not the Resource's owner and the Resource was
   * not live in this session (it has not caught up). The owner creates its
   * new Resource's section offline.
   */
  async #guardCreate(
    ctx: ResourceContext,
    view: Extract<ChainResult, { kind: "linear" }>,
    intents: readonly unknown[],
  ): Promise<void> {
    const index = intents.findIndex(
      (i) =>
        typeof i === "object" &&
        i !== null &&
        (i as { intent?: unknown }).intent === "section.create",
    );
    if (index < 0) return;
    const R = ctx.binding.resourceId;
    // A unit dropRejected took out, and an own unit that waits on it, is a
    // confirmed local drop, not content.
    const stored = (
      await Promise.all(STORED_STATUSES.map((st) => this.#o.storage.dataUnits.withStatus(R, st)))
    ).some((units) =>
      units.some((u) => u.detail !== DROPPED_UNIT_DETAIL && u.detail !== DROPPED_DEPENDENT_DETAIL),
    );
    if (stored)
      throw new CommitRefusedError(
        "SECTION_EXISTS",
        "units of this Resource are stored: it is not a new section (§13)",
        index,
      );
    const owner = bytesEqual(view.state.owner.principalId, this.#o.signer.descriptor.principalId);
    if (!owner && ctx.liveAt === null)
      throw new CommitRefusedError(
        "SECTION_EXISTS",
        "the Resource has not caught up in this session: its section may exist (§13)",
        index,
      );
  }

  async #commit(
    ctx: ResourceContext,
    binding: CommitBinding<unknown>,
    intents: readonly unknown[],
    operationId: string,
  ): Promise<Receipt> {
    const R = ctx.binding.resourceId;
    const storage = this.#o.storage;
    // §3.3: a committed operation answers first; its intents may no longer apply.
    const known = await receiptOf(storage, R, operationId);
    if (known !== undefined) {
      if (known.intentsHash !== intentsHash(intents)) throw new OperationIdReusedError(operationId);
      return known;
    }
    const view = ctx.view ?? (await loadControlChain(storage, R));
    // §3.6, §6: a batch submitted while writing is not allowed writes nothing.
    const access = await this.#access(R, view, ctx.verified, this.#serverRefusal(ctx));
    if (!access.allowed || view?.kind !== "linear") throw new NotWritableError(access);
    const dek = await this.#currentDek(R, view.state.epoch.epoch);
    if (dek === undefined)
      throw new NotWritableError({ ...access, allowed: false, reason: "key-unavailable" });
    await this.#guardCreate(ctx, view, intents);
    const staged = binding.stage(intents);
    staged?.apply();
    let stored: Awaited<ReturnType<typeof commitOperation>>;
    try {
      stored = await commitOperation(
        storage,
        {
          view,
          controlHead: view.state.head,
          actor: this.#o.signer,
          dek,
          profile: binding.codec,
          operationId,
          intents,
          values: staged?.values ?? [],
          affectedNodeIds: staged?.affectedNodeIds ?? [],
          modelRevision: staged?.modelRevision ?? "",
        },
        (units) => staged?.writes(units) ?? [],
      );
    } catch (e) {
      // Not stored: the batch did not happen.
      staged?.revert();
      throw e;
    }
    const { receipt, committed } = stored;
    // The operation had a receipt already (a concurrent commit of it): this
    // staging did not happen.
    if (!committed) staged?.revert();
    // LFCP-03-034: from here the batch is durable and will be sent; nothing
    // below may undo it in the profile state or fail the commit. A failed
    // step is reported, and a failed send means the queue sends it later.
    else {
      await this.#afterStored(R, () => staged?.committed(receipt.unitIds));
      // Our own units grow the history a Snapshot covers, as received ones do.
      ctx.unitsSinceSnapshot += receipt.unitIds.length;
      await this.#afterStored(R, () => this.#reportBatches(R, [receipt.operationId]));
      await this.#afterStored(R, () => this.#refreshSection(ctx));
    }
    await this.#afterStored(R, () => this.#flush(ctx));
    return receipt;
  }

  /**
   * LFCP-03-034: a step after a local write is durable (the profile's
   * bookkeeping, status reports, the send). Its failure never undoes the
   * write or fails the call that made it: a lost connection leaves the
   * write in the outbound queue for the next one, and anything else (the
   * profile's committed() throwing, say) is reported as an error event, as
   * #emit reports a throwing listener. An engine trap is thrown on: the
   * call rejects with it.
   */
  async #afterStored(resource: ResourceId, step: () => unknown): Promise<void> {
    try {
      await step();
    } catch (e) {
      if (isEngineTrap(e)) throw e;
      if (e instanceof ConnectionNotReady) return;
      // #emit does not throw a listener's failure: the report cannot undo the write.
      this.#error(
        "INTERNAL",
        `a step after a durable local write failed; the write stands (${e instanceof Error ? e.message : String(e)})`,
        resource,
      );
    }
  }

  /**
   * Drops this client's own Data Units that the server refused for good (a
   * terminal NACK: their outbound items are blocked "rejected"), and rolls
   * the optimistic replica back to the state without them. Units that built
   * on a dropped unit wait again (`pending`). A change authored afterwards
   * no longer lists a dropped change in its dependencies, so a peer or
   * server that never received the refused change applies it. The dropped
   * units stay stored, un-accepted, as evidence; their outbound items are
   * removed. The application then re-authors the user's intent as a new
   * batch (a refused import as a creation, an update or completion on the
   * server's state). A local replica and outbox operation: nothing is sent,
   * and the wire protocol is unchanged. Throws when a unit has no blocked
   * "rejected" or "too-large" outbound item, and then changes nothing.
   */
  async dropRejected(
    resource: ResourceId,
    unitIds: readonly DataUnitId[],
  ): Promise<ProfileExcludeResult> {
    const ctx = this.#resources.get(toHex(resource));
    if (ctx === undefined)
      throw new LfcpError("UNSUPPORTED_VALUE", "the Resource is not open here");
    let result: ProfileExcludeResult | undefined;
    await new Promise<void>((resolve, reject) =>
      this.#serial(async () => {
        try {
          const view = ctx.view ?? (await loadControlChain(this.#o.storage, resource));
          if (view?.kind !== "linear")
            throw new LfcpError("UNSUPPORTED_VALUE", "the Control Chain is not synchronized");
          for (const unitId of unitIds) {
            const item = await this.#o.storage.outbound.get(unitId as unknown as Hash32);
            if (
              item?.kind !== "data-unit" ||
              !bytesEqual(item.resourceId, resource) ||
              (item.blocked?.reason !== "rejected" && item.blocked?.reason !== "too-large")
            )
              throw new LfcpError(
                "UNSUPPORTED_VALUE",
                `Data Unit ${toHex(unitId)} is not a refused outbound unit of this Resource`,
              );
          }
          result = await ctx.binding.applier.dropLocal(view, unitIds);
          // An own unit that built on a dropped one is still queued but no longer a
          // usable predecessor: a fresh unit links to the last one the server has.
          const queued: DataUnitId[] = [];
          // A retry after a failed first call finds the profile already excluded
          // (empty pending): the stored profile-pending units are the dependents.
          const dependents = new Map<string, DataUnitId>();
          for (const id of result.pending) dependents.set(toHex(id), id);
          for (const u of await this.#o.storage.dataUnits.withStatus(resource, "profile-pending"))
            if (bytesEqual(u.actor, this.#o.signer.descriptor.principalId))
              dependents.set(toHex(u.unitId), u.unitId);
          for (const id of dependents.values())
            if ((await this.#o.storage.outbound.get(id as unknown as Hash32)) !== undefined)
              queued.push(id);
          if (queued.length > 0)
            await this.#o.storage.commit(
              queued.flatMap((unitId) => [
                { op: "set-accepted" as const, unitId, accepted: false },
                // Their bytes still name a dropped predecessor, so a server that never
                // had it cannot validate them: keep them out of outgoing batches. The
                // bytes stay queued, blocked, as the pending intent.
                {
                  op: "update-outbound" as const,
                  itemId: unitId as unknown as Hash32,
                  blocked: {
                    reason: "rejected" as const,
                    detail: "its predecessor was dropped (dropRejected)",
                  },
                },
              ]),
            );
          // The rollback survives a restart: persist the profile state before the
          // refused items leave the queue.
          if (ctx.binding.checkpointer !== undefined) {
            ctx.binding.checkpointer.noteChange();
            await ctx.binding.checkpointer.flush(Date.now());
          } else if (ctx.binding.commit?.checkpointWrite !== undefined) {
            const stored = await this.#o.storage.commit([ctx.binding.commit.checkpointWrite()]);
            if (!stored.ok) throw new Error(`the checkpoint was not stored: ${stored.reason}`);
          }
          for (const unitId of unitIds) await this.#o.outbound.discard(unitId as unknown as Hash32);
          resolve();
        } catch (e) {
          reject(e);
        }
      }),
    );
    return result as ProfileExcludeResult;
  }

  async publishSnapshot(resource: ResourceId): Promise<Hash32> {
    const ctx = this.#resources.get(toHex(resource));
    if (ctx === undefined)
      throw new LfcpError("UNSUPPORTED_VALUE", "the Resource is not open here");
    let id: Hash32 | undefined;
    await new Promise<void>((resolve, reject) =>
      this.#serial(async () => {
        try {
          id = await this.#publish(ctx);
          resolve();
        } catch (e) {
          reject(e);
        }
      }),
    );
    return id as Hash32;
  }

  async #publish(ctx: ResourceContext): Promise<Hash32> {
    const R = ctx.binding.resourceId;
    const binding = ctx.binding.snapshot;
    const view = ctx.view;
    if (binding === undefined || view === null)
      throw new LfcpError(
        "UNSUPPORTED_VALUE",
        "no Snapshot binding, or the Control Chain is not synchronized",
      );
    const dek = await dekResolver(this.#o.storage, this.#o.secrets, R)(view.state.epoch.epoch);
    if (dek === undefined) throw new LfcpError("UNSUPPORTED_VALUE", "no DEK for the current epoch");
    let frontier = await snapshotFrontier(this.#o.storage, R);
    for (const u of await this.#o.storage.dataUnits.withStatus(R, "merged"))
      if (u.accepted) frontier = addSequence(frontier, u.actor, u.actorSeq);
    const created = await createQueuedSnapshot(this.#o.storage, {
      view,
      controlHead: view.state.head,
      publisher: this.#o.signer,
      dek,
      frontier: haveToLive(frontier),
      profile: binding.codec,
      value: binding.current(),
    });
    ctx.unitsSinceSnapshot = 0;
    // Queued: the Snapshot stands whatever a listener or the send does.
    await this.#afterStored(R, () =>
      this.#emit({ type: "snapshot-published", resourceId: R, snapshotId: created.snapshotId }),
    );
    await this.#afterStored(R, () => this.#flush(ctx));
    return created.snapshotId;
  }

  async #dataRound(ctx: ResourceContext): Promise<void> {
    const R = ctx.binding.resourceId;
    ctx.covered = await snapshotFrontier(this.#o.storage, R);
    const local = (await resourceSyncState(this.#o.storage, R)).have;
    // Beyond a loaded Snapshot's frontier (missingAfter: `local` includes it),
    // plus each actor's last covered unit, so the next one links (§26.2).
    const missing = [...(await this.#boundary(ctx)), ...missingFrom(local, ctx.remoteHave)];
    if (missing.length === 0) {
      ctx.lastRound = "";
      if (ctx.state === "DATA_SYNC") this.#move(ctx, "FRONTIER_REACHED");
      ctx.expected = [];
      ctx.received = [];
      return;
    }
    // A round that asks again for exactly what the last one asked for made no
    // progress (e.g. the server lacks units it announced): stop instead of
    // looping; periodic anti-entropy tries again.
    const key = missing.map((r) => `${toHex(r.actor)}:${r.start}-${r.end}`).join(",");
    if (key === ctx.lastRound) {
      ctx.lastRound = "";
      this.#error(
        "NO_PROGRESS",
        "a data round fetched nothing new; will retry on the next DATA_HAVE",
        R,
      );
      if (ctx.state === "DATA_SYNC") this.#move(ctx, "FRONTIER_REACHED");
      ctx.expected = [];
      ctx.received = [];
      return;
    }
    ctx.lastRound = key;
    if (ctx.state === "LIVE") this.#move(ctx, "MISSING_RANGES");
    // Ranges stay intervals: the work is bounded by their number, never by
    // their span (a Have may announce up to 2^64 - 1 sequences).
    let expected: HaveVector = [];
    for (const r of missing) expected = addRange(expected, r.actor, r.start, r.end);
    ctx.expected = expected;
    ctx.received = [];
    for (const batch of batchDataRanges(missing))
      this.#request(
        { kind: "data-get", resource: toHex(R) },
        createMessage("DATA_GET", {
          resourceId: R,
          ranges: batch.map((r) => ({ actor: r.actor, start: r.start, end: r.end })),
        }),
      );
  }

  /** The last unit of each actor run a stored Snapshot covers, when we do not hold it yet. */
  async #boundary(ctx: ResourceContext): Promise<ActorRange[]> {
    const R = ctx.binding.resourceId;
    const out: ActorRange[] = [];
    for (const h of ctx.covered)
      for (const seq of [
        ...(h.contiguous > 0n ? [h.contiguous] : []),
        ...h.extras.map(([, end]) => end),
      ]) {
        if (!hasSequence(ctx.remoteHave, h.principalId, seq)) continue;
        if (
          (await this.#o.storage.dataUnits.acceptedAt(R, h.principalId, actorSequence(seq))) !==
          undefined
        )
          continue;
        out.push({ actor: h.principalId, start: seq, end: seq });
      }
    return out;
  }

  /**
   * Applies one DATA_BATCH. `drained`: one of the queued batches a drain
   * applies; the caller then refreshes Control and judges the round once,
   * and this returns whether the batch needs a Control refresh.
   */
  async #onUnits(
    ctx: ResourceContext,
    units: readonly Uint8Array[],
    drained = false,
  ): Promise<boolean> {
    const view = ctx.view;
    if (
      view === null ||
      ctx.state === "KEY_SYNC" ||
      ctx.state === "KEY_BLOCKED" ||
      ctx.state === "CONTROL_SYNC" ||
      ctx.snapshotPending
    ) {
      ctx.early.push(units);
      return false;
    }
    const R = ctx.binding.resourceId;
    let changed = false;
    let needControl = false;
    // Units a loaded Snapshot covers are accepted as covered, one by one;
    // runs of the others go to the applier together (receiveBatch), so the
    // profile merges a catch-up at once.
    const outcomes: ApplyOutcome[] = [];
    let run: Uint8Array[] = [];
    const flushRun = async () => {
      if (run.length > 0) outcomes.push(...(await ctx.binding.applier.receiveBatch(view, run)));
      run = [];
    };
    // One storage transaction for the whole DATA_BATCH (E-030l): nothing below
    // reports or advertises its units before it is durable.
    await ctx.binding.applier.transaction(async () => {
      const seqs = units.map((bytes) => {
        try {
          const p = parseDataUnit(bytes).payload;
          return { actor: p.actor, seq: p.actorSeq };
        } catch {
          return null; // malformed: the applier reports it
        }
      });
      // Every signature of the DATA_BATCH, covered (acceptCovered) or not
      // (receiveBatch), is pre-verified in one pass; the ordered checks below
      // use these answers, and receiveBatch finds its own already there.
      await ctx.binding.applier.prepare(view, units);
      for (const [i, bytes] of units.entries()) {
        // A unit counts toward the round only once the ordered pass reaches
        // it: a failure earlier in the batch leaves the rest unreceived.
        const s = seqs[i];
        if (s) ctx.received = addSequence(ctx.received, s.actor, s.seq);
        if (!s || !hasSequence(ctx.covered, s.actor, s.seq)) {
          run.push(bytes);
          continue;
        }
        await flushRun();
        outcomes.push(await ctx.binding.applier.acceptCovered(view, bytes));
      }
      await flushRun();
    });
    for (const outcome of outcomes) {
      if (outcome.kind === "applied" || outcome.kind === "profile-pending") {
        changed = true;
        ctx.unitsSinceSnapshot += 1;
      }
      if (outcome.kind === "rejected" && outcome.wireCode === "MISSING_DEPENDENCY")
        needControl = true;
      this.#emit({ type: "unit", resourceId: R, outcome });
      this.#reportReceived(R, outcome);
      // Held units this one released (§26.2): their outcomes too.
      const released = "released" in outcome ? outcome.released : [];
      for (const r of released) {
        if (r.kind === "applied" || r.kind === "profile-pending") changed = true;
        this.#emit({ type: "unit", resourceId: R, outcome: r });
        this.#reportReceived(R, r);
      }
    }
    if (changed) {
      ctx.binding.checkpointer?.noteChange();
      this.#refreshSection(ctx);
    }
    if (drained) return needControl;
    if (needControl) this.#refreshControl(ctx);
    await this.#roundCheck(ctx);
    return false;
  }

  /** The data round got every unit it asked for: start the next one. */
  async #roundCheck(ctx: ResourceContext): Promise<void> {
    if (
      ctx.state === "DATA_SYNC" &&
      ctx.expected.length > 0 &&
      missingFrom(ctx.received, ctx.expected).length === 0
    ) {
      ctx.expected = [];
      await this.#dataRound(ctx);
    }
  }

  #sendHave(ctx: ResourceContext, now: number): void {
    ctx.lastHave = now;
    this.#serial(async () => {
      const R = ctx.binding.resourceId;
      const have = (await resourceSyncState(this.#o.storage, R)).have;
      this.#request(
        { kind: "data-have", resource: toHex(R) },
        createMessage("DATA_HAVE", { resourceId: R, haves: haveToLive(have) }),
      );
    });
  }

  #refreshControl(ctx: ResourceContext): void {
    this.#serial(async () => {
      const R = ctx.binding.resourceId;
      const chain = await loadControlChain(this.#o.storage, R);
      const heads: ControlHeadRef[] =
        chain?.kind === "linear" ? [{ seq: chain.state.seq, recordId: chain.state.head }] : [];
      this.#request(
        { kind: "control", resource: toHex(R) },
        createMessage("CONTROL_HAVE", { resourceId: R, heads }),
      );
    });
  }

  // -------------------------------------------------------------------------
  // Outbound (§51, §54, §57, §59, §60, §88)

  async #flush(ctx: ResourceContext): Promise<void> {
    if (this.#connection.state !== "READY") return;
    if (ctx.state !== "DATA_SYNC" && ctx.state !== "LIVE") return;
    const messages = await this.#o.outbound.next(ctx.binding.resourceId, iso(this.#o.now()));
    for (const m of messages) this.#connection.sendEncoded(m.bytes);
  }

  async #onAck(m: LfcpMessage<"ACK">): Promise<void> {
    if (m.body.requestType === MESSAGE_TYPE.CONTROL_PUT) await this.#adoptAcked(m);
    // §4.1: acceptance is recorded in the dequeue's transaction.
    const changed: [
      ResourceId,
      ReadonlyMap<string, readonly string[]>,
      ReadonlyMap<string, BatchStatus>,
    ][] = [];
    const outcome = await this.#o.outbound.onAck(m, iso(this.#o.now()), async (items, ack) => {
      const byResource = new Map<string, { R: ResourceId; units: string[] }>();
      for (const item of items) {
        if (item.kind !== "data-unit") continue;
        const key = toHex(item.resourceId);
        const entry = byResource.get(key) ?? { R: item.resourceId, units: [] };
        entry.units.push(toHex(item.itemId));
        byResource.set(key, entry);
      }
      const writes: StorageWrite[] = [];
      for (const { R, units } of byResource.values()) {
        const evidence = this.#ackEvidence(R, ack.durability, ack.correlated);
        const r = await recordEvidence(this.#o.storage, R, units, evidence);
        writes.push(...r.writes);
        if (r.changed.size > 0) changed.push([R, r.changed, r.finals]);
      }
      return writes;
    });
    for (const [R, ops, finals] of changed) await this.#reportBatches(R, ops.keys(), finals);
    this.#emit({ type: "ack", outcome });
    // Our own Control Record was committed: catch up, since the server does not push it back to us.
    if (m.body.requestType === MESSAGE_TYPE.CONTROL_PUT && outcome.acked.length > 0) {
      // A committed record is settled: clear its bounded re-proposal count.
      for (const id of outcome.acked) this.#reproposeAttempts.delete(toHex(id));
      for (const ctx of this.#resources.values())
        if (ctx.state === "LIVE") this.#refreshControl(ctx);
        else ctx.controlStale = true;
    }
  }

  /**
   * An ACK of our CONTROL_PUT (§47) means the server committed the record
   * on the head it expected: our own previous record. The record joins the
   * stored chain the way a fetched one does, BEFORE it leaves the queue, so
   * it is never held by the server alone: a stop between the ACK and the
   * catch-up fetch, then a server restored from an older copy, would
   * otherwise lose it (LFCP-02-106). A crash before the dequeue only sends
   * it again, and a repeated ACK is idempotent. A record that does not
   * continue the stored chain is left to the catch-up fetch.
   */
  async #adoptAcked(m: LfcpMessage<"ACK">): Promise<void> {
    for (const id of m.body.objectIds ?? []) {
      const item = await this.#o.storage.outbound.get(id);
      if (item?.kind !== "control-record") continue;
      const ctx = this.#ctx(item.resourceId);
      if (ctx === undefined) continue;
      await this.#onControlRecords(ctx, [item.bytes], false);
    }
  }

  async #onNack(m: LfcpMessage<"NACK">): Promise<void> {
    const outcome = await this.#o.outbound.onNack(m, iso(this.#o.now()));
    // §4.1: a terminal NACK rejects the batch of the unit.
    if (
      outcome.kind === "rejected" ||
      outcome.kind === "stale" ||
      outcome.kind === "equivocation-alarm"
    ) {
      const code =
        outcome.kind === "rejected"
          ? outcome.code
          : outcome.kind === "stale"
            ? "STALE_DATA_EPOCH"
            : "ACTOR_EQUIVOCATION";
      const byResource = new Map<string, { R: ResourceId; units: string[] }>();
      for (const item of outcome.items) {
        if (item.kind !== "data-unit") continue;
        const R = (await this.#o.storage.outbound.get(item.itemId))?.resourceId;
        if (R === undefined) continue;
        const entry = byResource.get(toHex(R)) ?? { R, units: [] };
        entry.units.push(toHex(item.itemId));
        byResource.set(toHex(R), entry);
      }
      for (const { R, units } of byResource.values())
        await this.#evidence(R, units, { kind: "rejected", code });
    }
    if (outcome.kind === "needs-offer") {
      const ctx = this.#ctx(outcome.resourceId);
      if (ctx !== undefined) ctx.lossReason ??= "unknown-previous";
    }
    this.#emit({ type: "nack", outcome });
    // MISSING_DEPENDENCY: the server lacks our Control records; a sync releases the held puts.
    if (outcome.kind === "needs-control-sync")
      for (const ctx of this.#resources.values())
        if (ctx.state === "LIVE") this.#refreshControl(ctx);
    // CONTROL_HEAD_MISMATCH: re-author the refused record on the current head
    // (§47, §21). When we already hold that head (e.g. the winning record was
    // pushed to us live, §65), a CONTROL_GET would return nothing and never
    // reach #controlComplete, so re-propose here directly; otherwise sync
    // first and #controlComplete drives it.
    if (outcome.kind === "repropose")
      for (const ctx of this.#resources.values()) {
        if (ctx.state !== "LIVE") continue;
        const head = await this.#o.storage.control.head(ctx.binding.resourceId);
        if (
          outcome.currentHead !== null &&
          head !== undefined &&
          bytesEqual(head.head, outcome.currentHead)
        )
          await this.#reproposeControl(ctx);
        else this.#refreshControl(ctx);
      }
    // §51.1: the server lost what our unit names. Its DATA_HAVE answer
    // starts the offer (§68.1), which releases the held items.
    if (outcome.kind === "needs-offer") {
      const ctx = this.#ctx(outcome.resourceId);
      if (ctx !== undefined && (ctx.state === "LIVE" || ctx.state === "DATA_SYNC"))
        this.#sendHave(ctx, this.#o.now());
    }
  }

  // -------------------------------------------------------------------------
  // Offering what the server lacks (§68.1) and re-hosting (§41.1)

  async #markHosted(resource: ResourceId): Promise<void> {
    const key = hostedMark(resource, this.#o.url);
    if ((await this.#o.storage.localMarks.get(key)) !== undefined) return;
    await this.#o.storage.commit([{ op: "put-local-mark", key, value: "1" }]);
  }

  /**
   * §41.1: RESOURCE_NOT_HOSTED from a route in the Resource's route set that
   * hosted or opened it for us before: host it again from the exact Genesis
   * bytes, then open it. False when re-hosting is not allowed here.
   */
  async #rehost(ctx: ResourceContext): Promise<boolean> {
    if (ctx.rehosted || this.#connection.state !== "READY") return false;
    const R = ctx.binding.resourceId;
    const chain = await loadControlChain(this.#o.storage, R);
    if (chain?.kind !== "linear") return false;
    const route = chain.state.route;
    const url = this.#o.url;
    if (!route.endpoints.some((e) => e.url === url) && route.coordinatorUrl !== url) return false;
    if ((await this.#o.storage.localMarks.get(hostedMark(R, url))) === undefined) return false;
    const genesis = chain.records[0];
    if (genesis === undefined || genesis.payload.controlSeq !== 0n) return false;
    ctx.rehosted = true;
    this.#move(ctx, "CLOSE");
    this.#request(
      { kind: "rehost", resource: toHex(R) },
      createMessage("RESOURCE_HOST", { genesis: genesis.signed.bytes }),
    );
    return true;
  }

  /**
   * LFCP-02-106: RESOURCE_OPEN was refused with AUTHORIZATION_FAILED. When
   * our validated chain grants us data/read, the server may have lost the
   * records that do (a restore): push our head, and follow the server's
   * answer (see access-recovery.ts). False when no recovery runs; the
   * refusal then stands as before.
   */
  async #recoverAccess(ctx: ResourceContext): Promise<boolean> {
    if (ctx.recoveryTried || this.#connection.state !== "READY") return false;
    const chain = await loadControlChain(this.#o.storage, ctx.binding.resourceId);
    if (chain?.kind !== "linear") return false;
    const step = startRecovery(chain.state, chain.records, this.#o.signer.descriptor.principalId);
    ctx.recoveryTried = true;
    if (step.kind !== "push") {
      this.#recoveryEvent(ctx, "ended", step.kind === "final" ? step.reason : undefined);
      return false;
    }
    this.#recoveryEvent(ctx, "started");
    this.#move(ctx, "CLOSE");
    await this.#recoveryStep(ctx, step);
    return true;
  }

  async #recoveryStep(ctx: ResourceContext, step: RecoveryStep): Promise<void> {
    const R = ctx.binding.resourceId;
    if (step.kind === "reopen") {
      ctx.recoveryReopened = true;
      if (ctx.wanted) await this.#sendOpen(ctx);
      return;
    }
    if (step.kind === "final") {
      this.#recoveryEvent(ctx, "ended", step.reason);
      this.#refuse(ctx, { code: "AUTHORIZATION_FAILED", url: this.#o.url, request: "open" });
      return;
    }
    if (this.#connection.state !== "READY") return; // the next session opens and may recover again
    const chain = await loadControlChain(this.#o.storage, R);
    const record = chain?.kind === "linear" ? chain.records[step.index] : undefined;
    const previous = record?.payload.prevControlId ?? null;
    if (record === undefined || previous === null) {
      await this.#recoveryStep(ctx, { kind: "final", reason: "refused" });
      return;
    }
    this.#request(
      { kind: "recover-control", resource: toHex(R), index: step.index },
      createMessage("CONTROL_PUT", {
        resourceId: R,
        expectedHead: previous,
        record: record.signed.bytes,
      }),
    );
  }

  async #recoveryAccepted(request: Extract<Request, { kind: "recover-control" }>): Promise<void> {
    const ctx = this.#resources.get(request.resource);
    if (ctx === undefined) return;
    const chain = await loadControlChain(this.#o.storage, ctx.binding.resourceId);
    if (chain?.kind !== "linear") return;
    await this.#recoveryStep(ctx, afterAccepted(chain.records, request.index));
  }

  async #recoveryRefused(
    request: Extract<Request, { kind: "recover-control" }>,
    code: string,
    details: unknown,
  ): Promise<void> {
    const ctx = this.#resources.get(request.resource);
    if (ctx === undefined) return;
    if (RECOVERY_TRANSIENT_CODES.has(code) && ctx.recoveryAttempts < RECOVERY_TRANSIENT_ATTEMPTS) {
      // Open again after a backoff; the refused open recovers again.
      ctx.recoveryAttempts += 1;
      ctx.recoveryTried = false;
      this.#retryLater(ctx);
      return;
    }
    const chain = await loadControlChain(this.#o.storage, ctx.binding.resourceId);
    const step: RecoveryStep =
      code === "CONTROL_HEAD_MISMATCH" && chain?.kind === "linear"
        ? afterMismatch(chain.records, details)
        : { kind: "final", reason: "refused" };
    await this.#recoveryStep(ctx, step);
  }

  #recoveryEvent(
    ctx: ResourceContext,
    outcome: "started" | "recovered" | "ended",
    reason?: string,
  ): void {
    ctx.recoveryEnd = outcome === "ended" ? (reason ?? null) : null;
    this.#emit({
      type: "access-recovery",
      resourceId: ctx.binding.resourceId,
      url: this.#o.url,
      outcome,
      ...(reason === undefined ? {} : { reason }),
    });
  }

  /**
   * §68.1: the server's Control Head is a record we hold below our own head:
   * upload the records above it, one CONTROL_PUT each, in order, each
   * expecting the record before it.
   */
  async #offerControl(ctx: ResourceContext, heads: readonly ControlHeadRef[]): Promise<void> {
    if (this.#connection.state !== "READY") return;
    const R = ctx.binding.resourceId;
    const chain = await loadControlChain(this.#o.storage, R);
    if (chain?.kind !== "linear") return;
    const plan = planControlSync(localControlOf(chain), heads);
    if (plan.kind !== "peer-behind") return;
    for (const record of chain.records) {
      if (record.payload.controlSeq <= plan.peerSeq) continue;
      const previous = record.payload.prevControlId;
      if (previous === null) continue;
      this.#request(
        { kind: "offer-control", resource: toHex(R) },
        createMessage("CONTROL_PUT", {
          resourceId: R,
          expectedHead: previous,
          record: record.signed.bytes,
        }),
      );
    }
    await this.#offerKeys(ctx);
  }

  /**
   * §68.1: the accepted units the server's Have Vector lacks, ours and
   * other actors' (relay), per actor in ascending sequence. Units still in
   * our outbound queue go through it instead. Then the queued items held
   * for UNKNOWN_PREVIOUS are released behind them.
   */
  async #offerData(ctx: ResourceContext): Promise<void> {
    if (this.#connection.state !== "READY") return;
    const R = ctx.binding.resourceId;
    const queued = new Set((await this.#o.storage.outbound.list(R)).map((o) => toHex(o.itemId)));
    let local: HaveVector = [];
    for (const status of OFFERABLE)
      for (const u of await this.#o.storage.dataUnits.withStatus(R, status))
        if (u.accepted) local = addSequence(local, u.actor, u.actorSeq);
    const { offer } = haveDifference(local, ctx.remoteHave);
    const offerable: ReadonlySet<string> = new Set(OFFERABLE);
    let sent = 0;
    for (const range of offer) {
      const units = (
        await this.#o.storage.dataUnits.range(
          R,
          range.actor,
          actorSequence(range.start),
          actorSequence(range.end),
        )
      ).filter(
        (u: StoredDataUnit) =>
          u.accepted &&
          offerable.has(u.status) &&
          !queued.has(toHex(u.unitId)) &&
          !ctx.offering.has(toHex(u.unitId)),
      );
      sent += units.length;
      // §4.2: units of our batches the server lost are pending again.
      const lost = await this.#evidence(
        R,
        units.map((u) => toHex(u.unitId)),
        { kind: "reoffered" },
      );
      const again = [...lost.values()].flat();
      if (again.length > 0)
        this.#emitStatus(R, {
          kind: "reoffered",
          unitIds: Object.freeze(again.map((u) => dataUnitId(fromHex(u)))),
          reason: ctx.lossReason ?? "have-gap",
        });
      this.#offerUnits(
        ctx,
        units.map((u) => ({ id: toHex(u.unitId), bytes: u.bytes })),
      );
    }
    await this.#o.outbound.offered(R);
    ctx.lossReason = null;
    if (sent > 0) await this.#offerKeys(ctx);
    await this.#flush(ctx);
  }

  /** DATA_PUTs of one actor's units in order, within the message size and object limits. */
  #offerUnits(
    ctx: ResourceContext,
    units: readonly { readonly id: string; readonly bytes: Uint8Array }[],
  ): void {
    const R = ctx.binding.resourceId;
    const limit = this.#maxMessageBytes - 1024;
    let batch: { id: string; bytes: Uint8Array }[] = [];
    let size = 0;
    const send = () => {
      if (batch.length === 0) return;
      for (const u of batch) ctx.offering.add(u.id);
      this.#request(
        { kind: "offer-data", resource: toHex(R), units: batch },
        createMessage("DATA_PUT", { resourceId: R, objects: batch.map((u) => u.bytes) }),
      );
      batch = [];
      size = 0;
    };
    for (const u of units) {
      if (batch.length >= OFFER_BATCH || size + u.bytes.length > limit) send();
      batch.push(u);
      size += u.bytes.length;
    }
    send();
  }

  /**
   * §68.1, §86: a server that lacked Control Records or units may have lost
   * Key Packages too: the ones we sent or that are addressed to us are
   * uploaded again, once per open. A package the server stores is answered
   * as the first time (§70).
   */
  async #offerKeys(ctx: ResourceContext): Promise<void> {
    if (ctx.keysOffered || this.#connection.state !== "READY") return;
    ctx.keysOffered = true;
    const R = ctx.binding.resourceId;
    const me = toHex(this.#o.signer.descriptor.principalId);
    const packages = (await this.#o.storage.keyPackages.list(R)).filter(
      (k) => toHex(k.sender) === me || toHex(k.recipient) === me,
    );
    const limit = this.#maxMessageBytes - 1024;
    for (let i = 0; i < packages.length; ) {
      const batch: Uint8Array[] = [];
      let size = 0;
      while (i < packages.length && batch.length < OFFER_BATCH) {
        const bytes = (packages[i] as { bytes: Uint8Array }).bytes;
        if (batch.length > 0 && size + bytes.length > limit) break;
        batch.push(bytes);
        size += bytes.length;
        i++;
      }
      this.#request(
        { kind: "offer-keys", resource: toHex(R) },
        createMessage("KEY_PACKAGE_PUT", { resourceId: R, objects: batch }),
      );
    }
  }

  /**
   * A refused offer. A DATA_PUT is all-or-nothing (§51): each unit of a
   * refused batch is offered again alone. ACTOR_EQUIVOCATION for a relayed
   * unit is expected when the server holds the other unit of a pair, and
   * UNKNOWN_PREVIOUS when it lacks an earlier unit we do not hold either:
   * neither is an alarm. A refused Control Record (the server's head moved)
   * is caught up by the next Control round.
   */
  #onOfferNack(
    request: Extract<Request, { kind: "offer-control" | "offer-data" | "offer-keys" }>,
    code: string,
    diagnostic: string | undefined,
  ): void {
    const ctx = this.#resources.get(request.resource);
    if (ctx === undefined) return;
    if (request.kind === "offer-data") {
      for (const u of request.units) ctx.offering.delete(u.id);
      if (request.units.length > 1) {
        for (const u of request.units) this.#offerUnits(ctx, [u]);
        return;
      }
      if (code === "ACTOR_EQUIVOCATION" || code === "UNKNOWN_PREVIOUS") return;
    }
    if (request.kind === "offer-control" && code === "CONTROL_HEAD_MISMATCH") return;
    this.#error(
      code,
      `an object offered to the server was refused (§68.1)${diagnostic ? `: ${diagnostic}` : ""}`,
      ctx.binding.resourceId,
    );
  }
}

/**
 * A thin timer driver for SyncClient: calls tick(now) every `intervalMs`
 * with the given clock and timer functions (setInterval/clearInterval in
 * production). Returns the stop function. The core never sets timers
 * itself; this is the one explicit place that does.
 */
export function startSyncDriver(
  client: SyncClient,
  timers: {
    readonly setInterval: (fn: () => void, ms: number) => unknown;
    readonly clearInterval: (handle: unknown) => void;
    readonly now: () => number;
  },
  intervalMs = 1000,
): () => void {
  const handle = timers.setInterval(() => client.tick(timers.now()), intervalMs);
  return () => timers.clearInterval(handle);
}
