import * as A from "@automerge/automerge";
import { LfcpError, toHex } from "@openlfcp/core";
import { sha256 } from "@openlfcp/crypto";
import { ProfileInvalidError } from "../profile-invalid.js";
import { checkCanonicalChange, type ParsedChange } from "./canonical.js";
import { checkChangeExpansion } from "./limits.js";

/**
 * Automerge byte checks of the SHARED-OBJECTS-PROFILE-01 payloads (LFCP-031):
 * a Data Unit plaintext carries exactly one Automerge change (§11, §12), a
 * Snapshot plaintext one Automerge full save (§13). The framing itself is
 * frameProfilePayload / unframeProfilePayload (LFCP-030); this adds the
 * check that the framed bytes are what they claim to be.
 *
 * Automerge storage chunks start with the magic bytes 85 6f 4a 83, a 4-byte
 * checksum (the first 4 bytes of the chunk hash) and a chunk type: 0 for a
 * document (a full save), 1 for a change, 2 for a compressed change.
 */

const MAGIC = [0x85, 0x6f, 0x4a, 0x83];
const CHUNK_DOCUMENT = 0;
const CHUNK_CHANGE = 1;
const CHUNK_COMPRESSED_CHANGE = 2;
const HEADER = 9; // magic, checksum, chunk type

/** §11, §13, §74.1: PROFILE_INVALID / INVALID_AUTOMERGE_BYTES. */
const reject = (why: string): never => {
  throw new ProfileInvalidError("INVALID_AUTOMERGE_BYTES", why);
};

function chunkType(bytes: Uint8Array, what: string): number {
  if (bytes.length < HEADER || MAGIC.some((b, i) => bytes[i] !== b))
    return reject(`${what} is not an Automerge chunk`);
  return bytes[8] as number;
}

/** A checked Automerge change: its bytes and decoded header. */
export interface CheckedChange {
  readonly bytes: Uint8Array;
  /** Hex SHA-256 change hash (the Automerge change identity). */
  readonly hash: string;
  /** Hex actor ID. */
  readonly actor: string;
  readonly seq: number;
  /** Hex hashes of the changes this one depends on. */
  readonly deps: readonly string[];
  /** Hex IDs of the other actors the change refers to (§11.1: each must be known to the document). */
  readonly otherActors: readonly string[];
  /**
   * §14.1: the change's extra bytes begin with an Automerge author, allowed
   * only in an actor's first change (finding D5). See
   * {@link ParsedChange.beginsWithAuthor}.
   */
  readonly beginsWithAuthor: boolean;
}

/**
 * Checks that `bytes` is exactly one valid Automerge change (§11, §12) and
 * returns it decoded. Rejects with PROFILE_INVALID / INVALID_AUTOMERGE_BYTES: a chunk that is not a
 * change (a document chunk is a full save, §13), bytes Automerge cannot
 * parse, trailing bytes such as a second concatenated change, and a
 * checksum that does not match the change hash. Automerge JS 3.5.0 parses
 * a change without verifying its checksum, so the check is done here.
 *
 * A§3.5 (E-030): the bytes are decoded once, by the canonical walk of §11.3,
 * which reads everything the engine's decode gives; the engine's own decode
 * (decodedOf) runs only for a caller that asks for it.
 */
export function checkChange(bytes: Uint8Array): CheckedChange {
  const type = chunkType(bytes, "the change");
  if (type === CHUNK_COMPRESSED_CHANGE)
    reject("a compressed Automerge change (chunk type 2): a change is uncompressed (§11)");
  if (type !== CHUNK_CHANGE) reject(`chunk type ${type} is not an Automerge change (§11)`);
  // §11.1: what the change expands to and its structure, before Automerge decodes it.
  const expansion = checkChangeExpansion(bytes);
  // §11.3: the canonical encoding, by the format's properties, still before the engine.
  decodes++;
  const parsed = checkCanonicalChange(bytes);
  // The canonical walk has checked that the chunk length covers the bytes exactly.
  const hash = refusedChangeHash(bytes);
  if (hash === undefined)
    return reject("the Automerge change checksum does not match its hash (§11)");
  const checked: CheckedChange = Object.freeze({
    bytes: Uint8Array.from(bytes),
    hash,
    actor: parsed.actor,
    seq: parsed.seq,
    deps: parsed.deps,
    otherActors: expansion.otherActors,
    beginsWithAuthor: parsed.beginsWithAuthor,
  });
  PARSED.set(checked, parsed);
  CHECKED.add(checked);
  return checked;
}

/**
 * A§3.5 (E-030): checkChange of `bytes`, done once. When `checked` is the
 * change checkChange returned for these very bytes (CheckedChange.bytes), a
 * receiver that decoded a Data Unit (unframeChange) hands it on to admission
 * and the bytes are not walked again. The change returned holds its own copy
 * of the bytes, which the caller cannot write to, tied to the checked
 * metadata by its hash; bytes changed since they were checked, and any other
 * bytes, are checked anew.
 */
export function checkedChange(bytes: Uint8Array, checked?: CheckedChange): CheckedChange {
  if (checked === undefined || checked.bytes !== bytes || !CHECKED.has(checked))
    return checkChange(bytes);
  const own = Uint8Array.from(bytes);
  if (refusedChangeHash(own) !== checked.hash) return checkChange(own);
  const copy: CheckedChange = Object.freeze({ ...checked, bytes: own });
  PARSED.set(copy, PARSED.get(checked) as ParsedChange);
  CHECKED.add(copy);
  return copy;
}

/**
 * The change in the form A.decodeChange gives it, built from the canonical walk
 * (no decode of its own) for the operations, which the walk reads losslessly:
 * an integer beyond 2^53 is a bigint where the engine's decode refuses it. The
 * header's message is the bytes' (an empty one is ""), a mark operation's
 * action is "mark" and there is no author. A§3.5 (E-030): admission of C
 * reads a change through this; it is not kept.
 */
export function decodedView(change: CheckedChange): A.DecodedChange {
  const parsed = parsedOf(change);
  return {
    actor: parsed.actor,
    seq: parsed.seq,
    startOp: parsed.startOp,
    time: parsed.time,
    message: parsed.message,
    author: null,
    hash: change.hash,
    deps: [...parsed.deps],
    ops: parsed.ops.map((op) => ({
      action: ACTIONS[op.action],
      obj: op.obj,
      pred: [...op.pred],
      ...(op.key.kind === "prop"
        ? { key: op.key.name }
        : { elemId: op.key.kind === "head" ? "_head" : op.key.id }),
      ...(op.insert ? { insert: true } : {}),
      ...(op.action === 1 || op.action === 5 || op.action === 7 ? { value: op.value } : {}),
      ...(DATATYPES[op.valueType] === undefined ? {} : { datatype: DATATYPES[op.valueType] }),
      ...(op.name === null ? {} : { name: op.name }),
      ...(op.expand ? { expand: true } : {}),
    })),
  } as A.DecodedChange;
}

const ACTIONS = ["makeMap", "set", "makeList", "del", "makeText", "inc", "makeTable", "mark"];
const DATATYPES: Readonly<Record<number, string>> = {
  3: "uint",
  4: "int",
  5: "float64",
  8: "counter",
  9: "timestamp",
};

/**
 * The change hash of bytes checkChange refused, read without decoding them:
 * the SHA-256 of the chunk from its type byte on (the Automerge change hash).
 * §14.1 names a refused change by this hash whenever the bytes are one change
 * chunk of type 1 whose length field covers them exactly and whose checksum
 * matches — the inner header is never read, so a change above a §11.1 limit
 * (named without being expanded) and one whose header holds a length running
 * past its end (finding C3) are both named. Undefined when the bytes are not
 * such a chunk: no magic bytes, another chunk type (a compressed chunk
 * included), a length that does not cover them exactly, or a wrong checksum
 * (whose name would be its intact copy's, finding C1).
 */
export function refusedChangeHash(bytes: Uint8Array): string | undefined {
  if (bytes.length < HEADER || MAGIC.some((b, i) => bytes[i] !== b)) return undefined;
  if (bytes[8] !== CHUNK_CHANGE) return undefined;
  // The ULEB128 chunk length after the type byte must cover the rest exactly.
  let length = 0;
  let scale = 1;
  let pos = HEADER;
  for (;;) {
    if (pos >= bytes.length || pos - HEADER >= 8) return undefined;
    const b = bytes[pos++] as number;
    length += (b & 0x7f) * scale;
    scale *= 128;
    if ((b & 0x80) === 0) break;
  }
  if (pos + length !== bytes.length) return undefined;
  // §14.1 (baseline.7, finding C1): name the bytes only when their checksum
  // matches. The name is the SHA-256 of the chunk from its type byte on, and
  // the checksum (bytes 4 to 8) is the first four bytes of that same hash; a
  // chunk with a wrong checksum would be named by its intact copy's hash, so
  // it is left unnamed and the intact copy is checked as any change is.
  const hash = sha256(bytes.subarray(8));
  for (let i = 0; i < 4; i++) if (bytes[4 + i] !== hash[i]) return undefined;
  return toHex(hash);
}

/**
 * How many dependencies a change chunk's header names (the first field after the chunk length),
 * read without decoding the change; undefined when the bytes are not such a chunk. For bytes
 * checkChange admits it is the length of CheckedChange.deps.
 */
export function changeDependencyCount(bytes: Uint8Array): number | undefined {
  if (refusedChangeHash(bytes) === undefined) return undefined;
  let pos = HEADER;
  while (((bytes[pos++] as number) & 0x80) !== 0);
  let count = 0;
  let scale = 1;
  for (let i = 0; pos < bytes.length && i < 8; i++) {
    const b = bytes[pos++] as number;
    count += (b & 0x7f) * scale;
    scale *= 128;
    if ((b & 0x80) === 0) return count;
  }
  return undefined;
}

/**
 * The changes checkChange returned. Only marked: a change's parsed operations
 * live no longer than the change, though its bytes are kept (an admitted history).
 */
const CHECKED = new WeakSet<CheckedChange>();

/** The operations checkChange read from the bytes (§11.3), for the references of §11.4. */
const PARSED = new WeakMap<CheckedChange, ParsedChange>();

/** The change as its canonical bytes give it (§11.3), reusing the walk of checkChange. */
export function parsedOf(change: CheckedChange): ParsedChange {
  let p = PARSED.get(change);
  if (p === undefined) {
    decodes++;
    p = checkCanonicalChange(change.bytes);
    PARSED.set(change, p);
  }
  return p;
}

/** The engine's decode of a change, made on first use and kept for the change's lifetime. */
const DECODED = new WeakMap<CheckedChange, A.DecodedChange>();

/** The change as A.decodeChange gives it, decoded once per change on first use. */
export function decodedOf(change: CheckedChange): A.DecodedChange {
  let decoded = DECODED.get(change);
  if (decoded === undefined) {
    decodes++;
    try {
      decoded = A.decodeChange(change.bytes);
    } catch (e) {
      // Canonical uint64 values are legal (SOP §11.3 rule 6), but the JS
      // engine's JSON decoder refuses integers it cannot represent as number.
      // The canonical walk has already checked and decoded them losslessly.
      if (
        !(e instanceof RangeError) ||
        !/^Error: -?\d+ can't be represented as a JavaScript number$/.test(e.message) ||
        !parsedOf(change).ops.some((op) => typeof op.value === "bigint")
      )
        return reject(`invalid Automerge change bytes (§11): ${(e as Error).message}`);
      decoded = decodedView(change);
    }
    DECODED.set(change, decoded);
  }
  return decoded;
}

/** How many times the bytes of a change were decoded (walked in full, or by the engine). */
let decodes = 0;

/**
 * A§3.5 (E-030) instrumentation: the number of full decodes of a change's
 * bytes since the module loaded, the canonical walk and the engine's decode
 * alike; the difference over a run is what it decoded.
 */
export function changeDecodeCount(): number {
  return decodes;
}

/**
 * Checks that `bytes` starts as an Automerge full save (a document chunk,
 * §13). Whether the whole image loads, checksums included, is decided by
 * Automerge's load.
 */
export function checkSaveHeader(bytes: Uint8Array): void {
  const type = chunkType(bytes, "the Snapshot image");
  if (type !== CHUNK_DOCUMENT)
    reject(`chunk type ${type} is not an Automerge document (full save, §13)`);
}

/** §11: the Data Unit plaintext [1, change] of one checked Automerge change. */
export function frameChange(change: Uint8Array): Uint8Array {
  checkChange(change);
  return frameProfilePayload(change);
}

/** §11: the one Automerge change a Data Unit plaintext carries, checked. Throws PROFILE_INVALID / INVALID_AUTOMERGE_BYTES. */
export function unframeChange(plaintext: Uint8Array): CheckedChange {
  return checkChange(unframeProfilePayload(plaintext));
}

/** §13: the Snapshot plaintext [1, save] of an Automerge full save. */
export function frameSnapshot(save: Uint8Array): Uint8Array {
  checkSaveHeader(save);
  return frameProfilePayload(save);
}

/** §13: the Automerge full save a Snapshot plaintext carries (header checked). Throws PROFILE_INVALID / INVALID_AUTOMERGE_BYTES. */
export function unframeSnapshot(plaintext: Uint8Array): Uint8Array {
  const save = unframeProfilePayload(plaintext);
  checkSaveHeader(save);
  return save;
}

/** §11, §13: the only framing version. */
export const FRAMING_VERSION = 1;

/** The deterministic CBOR head of a byte string of `length` bytes (major type 2, shortest form). */
function bstrHead(length: number): number[] {
  if (length < 24) return [0x40 | length];
  if (length < 0x100) return [0x58, length];
  if (length < 0x10000) return [0x59, length >> 8, length & 0xff];
  if (length <= 0xffffffff)
    return [
      0x5a,
      (length >>> 24) & 0xff,
      (length >>> 16) & 0xff,
      (length >>> 8) & 0xff,
      length & 0xff,
    ];
  throw new LfcpError("OUT_OF_RANGE", "the framed bytes are too long");
}

/**
 * Deterministic CBOR of [1, bstr] (§11 shared-objects-change, §13
 * shared-objects-snapshot): the profile plaintext of a Data Unit (one
 * Automerge change) or a Snapshot (one Automerge full save). The bytes are
 * framed as given; checking that they are a valid Automerge change or save
 * is the Automerge binding (LFCP-031).
 */
export function frameProfilePayload(bytes: Uint8Array): Uint8Array {
  if (!(bytes instanceof Uint8Array)) throw new LfcpError("INVALID_LENGTH", "framing takes bytes");
  const head = bstrHead(bytes.length);
  const out = new Uint8Array(2 + head.length + bytes.length);
  out.set([0x82, FRAMING_VERSION, ...head], 0);
  out.set(bytes, 2 + head.length);
  return out;
}

/**
 * The inner bytes of a framed profile plaintext. §11: a receiver MUST
 * reject plaintext that is not valid CBOR, not a two-element array, or
 * uses an unsupported framing version; this also requires the
 * deterministic encoding and no trailing bytes. Throws PROFILE_INVALID /
 * INVALID_AUTOMERGE_BYTES (§74.1).
 */
export function unframeProfilePayload(framed: Uint8Array): Uint8Array {
  const fail = (why: string): never => {
    throw new ProfileInvalidError("INVALID_AUTOMERGE_BYTES", `invalid profile framing: ${why}`);
  };
  if (!(framed instanceof Uint8Array) || framed.length < 3) return fail("too short");
  if (framed[0] !== 0x82) return fail("not a two-element array");
  if (framed[1] !== FRAMING_VERSION) return fail("unsupported framing version");
  const first = framed[2] as number;
  if (first >> 5 !== 2) return fail("the second element is not a byte string");
  const info = first & 0x1f;
  let length: number;
  let offset: number;
  const at = (i: number) => framed[i] as number;
  if (info < 24) [length, offset] = [info, 3];
  else if (info === 24) [length, offset] = [at(3), 4];
  else if (info === 25) [length, offset] = [(at(3) << 8) | at(4), 5];
  else if (info === 26)
    [length, offset] = [((at(3) << 24) >>> 0) + (at(4) << 16) + (at(5) << 8) + at(6), 7];
  else return fail("unsupported byte string length");
  if (offset > framed.length) return fail("truncated");
  const bytes = framed.subarray(offset);
  if (bytes.length !== length) return fail(bytes.length < length ? "truncated" : "trailing bytes");
  const canonical = bstrHead(length);
  if (canonical.length !== offset - 2) return fail("non-shortest byte string length");
  return Uint8Array.from(bytes);
}
