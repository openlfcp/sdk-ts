// Types for cold-client.mjs (written by hand: sdk-ts has no Node type definitions).

export interface ColdClientFigures {
  readonly coldConnectMs: number;
  readonly cold: {
    readonly fromSnapshot: number;
    readonly tail: number;
    readonly validate: number;
    readonly creatorsOf: number;
    readonly requestHistory: number;
  };
  /** The child with the Snapshot in hand, before it builds the replica. */
  readonly baseRssMiB: number;
  /** The child's peak resident set size over its whole run. */
  readonly peakRssBytes: number;
  readonly peakRssMiB: number;
  readonly heapMiB: number;
  /** Heap after a full GC at the end, the replica still held: the live set. */
  readonly liveHeapMiB: number;
  /** Off-heap ArrayBuffers after that GC (Automerge's wasm memory among them). */
  readonly arrayBuffersMiB: number;
  /** The largest heap a GC found over the run (--trace-gc): live set plus garbage. */
  readonly peakHeapMiB: number;
  /** The largest committed V8 heap over the run. */
  readonly peakCommittedHeapMiB: number;
  /** peakHeapMiB less liveHeapMiB. */
  readonly garbageAtPeakMiB: number;
  readonly tailUnits: number;
}

/**
 * Runs a cold client on `snapshot` and `units` (the history, its last `tail` units after the
 * Snapshot) in a process of its own and returns its figures.
 */
export function measureColdClient(
  snapshot: Uint8Array,
  units: readonly {
    readonly signer: Uint8Array;
    readonly actorSeq: number;
    readonly signerClass: string;
    readonly bytes: Uint8Array;
  }[],
  tail: number,
  options: {
    readonly resource: Uint8Array;
    readonly root: Uint8Array;
    readonly genesisSigner: Uint8Array;
  },
): ColdClientFigures;

/** The V8 flags the cold client runs with (heap caps). */
export const V8_CAPS: readonly string[];
