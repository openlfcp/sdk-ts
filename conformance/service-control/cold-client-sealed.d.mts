// Types for cold-client-sealed.mjs (written by hand: sdk-ts has no Node type definitions).

export interface SealedColdClientFigures {
  /** The five phases summed with the process start-up: chain, DEK, units, start, replay. */
  readonly coldMs: number;
  readonly phases: {
    readonly chainMs: number;
    readonly deksMs: number;
    readonly unitsMs: number;
    readonly startMs: number;
    readonly replayMs: number;
  };
  readonly coveredUnits: number;
  readonly tailUnits: number;
  readonly peakRssBytes: number;
  readonly peakRssMiB: number;
}

export function measureSealedColdClient(input: {
  readonly chainRecords: readonly Uint8Array[];
  readonly snapshot: Uint8Array;
  readonly units: readonly Uint8Array[];
  readonly tail: number;
  readonly dek: Uint8Array;
  readonly options: { readonly resource: Uint8Array };
}): SealedColdClientFigures;
