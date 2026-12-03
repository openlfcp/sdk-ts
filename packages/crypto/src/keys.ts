import { ed25519, x25519 } from "@noble/curves/ed25519.js";
import { bytesToNumberLE, concatBytes } from "@noble/curves/utils.js";
import { sha512 } from "@noble/hashes/sha2.js";
import { bytesEqual, fromHex, LfcpError } from "@openlfcp/core";
import {
  type AsyncEd25519Verify,
  detectNativeEd25519,
  detectNativeEd25519Async,
  detectWebCryptoEd25519,
  type NativeEd25519Verify,
} from "./ed25519-native.js";
import {
  type ActorDataKey,
  isSymmetricSecret,
  type ResourceDEK,
  type SnapshotKey,
  symmetricSecretBytes,
} from "./epoch.js";

/**
 * Key material for an LFCP Principal (LFCP-WIRE-01 §7): an Ed25519 signing
 * key and an independent X25519 key-agreement key. Neither is derived from
 * the other.
 *
 * Private bytes live only in a private class field. `toJSON`, `toString`
 * and Node's inspect hook all print "[redacted]", no enumerable property
 * holds secret bytes, and errors never include key bytes. The only way to
 * read the bytes is `exportSecretKeyBytes`.
 */

const REDACTED = "[redacted]";
const INSPECT = Symbol.for("nodejs.util.inspect.custom");
const KEY_LENGTH = 32;

function requireKeyBytes(kind: string, bytes: Uint8Array): Uint8Array {
  if (!(bytes instanceof Uint8Array) || bytes.length !== KEY_LENGTH) {
    throw new LfcpError("INVALID_LENGTH", `${kind} must be exactly ${KEY_LENGTH} bytes`);
  }
  return Uint8Array.from(bytes);
}

/** Runs a primitive and replaces any error with one that cannot carry key material. */
function guarded<T>(what: string, fn: () => T): T {
  try {
    return fn();
  } catch {
    throw new LfcpError("CRYPTO_FAILURE", `${what} failed`);
  }
}

// Module-private access, assigned in the class static blocks, so the only
// public ways in and out are the import/export functions below.
let makeSigningKeyPair: (secret: Uint8Array) => SigningKeyPair;
let readSigningSecret: (key: SigningKeyPair) => Uint8Array;
let makeAgreementKeyPair: (secret: Uint8Array) => AgreementKeyPair;
let readAgreementSecret: (key: AgreementKeyPair) => Uint8Array;

/** An Ed25519 key pair. The secret is the 32-byte RFC 8032 seed. */
export class SigningKeyPair {
  readonly #secret: Uint8Array;
  /** The 32-byte Ed25519 public key. */
  readonly publicKey: Uint8Array;

  static {
    makeSigningKeyPair = (secret) =>
      new SigningKeyPair(requireKeyBytes("an Ed25519 secret key", secret));
    readSigningSecret = (key) => key.#secret;
  }

  private constructor(secret: Uint8Array) {
    this.#secret = secret;
    this.publicKey = guarded("Ed25519 public key derivation", () => ed25519.getPublicKey(secret));
  }

  /** Ed25519 signature (64 bytes) over `message`. */
  sign(message: Uint8Array): Uint8Array {
    return guarded("Ed25519 signing", () => ed25519.sign(message, this.#secret));
  }

  toJSON(): string {
    return REDACTED;
  }

  toString(): string {
    return REDACTED;
  }

  [INSPECT](): string {
    return REDACTED;
  }
}

/** An X25519 key pair. The secret is the 32-byte RFC 7748 scalar. */
export class AgreementKeyPair {
  readonly #secret: Uint8Array;
  /** The 32-byte X25519 public key. */
  readonly publicKey: Uint8Array;

  static {
    makeAgreementKeyPair = (secret) =>
      new AgreementKeyPair(requireKeyBytes("an X25519 secret key", secret));
    readAgreementSecret = (key) => key.#secret;
  }

  private constructor(secret: Uint8Array) {
    this.#secret = secret;
    this.publicKey = guarded("X25519 public key derivation", () => x25519.getPublicKey(secret));
  }

  /**
   * X25519 shared secret with `peerPublicKey` (RFC 7748). The result is
   * secret material: treat it like a private key.
   */
  sharedSecret(peerPublicKey: Uint8Array): Uint8Array {
    if (!(peerPublicKey instanceof Uint8Array) || peerPublicKey.length !== KEY_LENGTH) {
      throw new LfcpError(
        "INVALID_LENGTH",
        `an X25519 public key must be exactly ${KEY_LENGTH} bytes`,
      );
    }
    return guarded("X25519 agreement", () => x25519.getSharedSecret(this.#secret, peerPublicKey));
  }

  toJSON(): string {
    return REDACTED;
  }

  toString(): string {
    return REDACTED;
  }

  [INSPECT](): string {
    return REDACTED;
  }
}

/** A fresh Ed25519 key pair from the platform CSPRNG. */
export function generateSigningKeyPair(): SigningKeyPair {
  return makeSigningKeyPair(
    guarded("Ed25519 key generation", () => ed25519.utils.randomSecretKey()),
  );
}

/** A fresh X25519 key pair from the platform CSPRNG, independent of any signing key. */
export function generateAgreementKeyPair(): AgreementKeyPair {
  return makeAgreementKeyPair(
    guarded("X25519 key generation", () => x25519.utils.randomSecretKey()),
  );
}

/** Restores an Ed25519 key pair from its 32-byte seed. The input is copied. */
export function importSigningKey(secret: Uint8Array): SigningKeyPair {
  return makeSigningKeyPair(secret);
}

/** Restores an X25519 key pair from its 32-byte secret scalar. The input is copied. */
export function importAgreementKey(secret: Uint8Array): AgreementKeyPair {
  return makeAgreementKeyPair(secret);
}

/**
 * Returns a copy of the secret bytes of a key pair or a Data Epoch key, for
 * persistence (or, for a DEK, HPKE delivery to a recipient) only.
 *
 * WARNING: the result is secret. Never log it, put it in errors or
 * diagnostics, or send it anywhere except an encrypted local secret store.
 */
export function exportSecretKeyBytes(
  key: SigningKeyPair | AgreementKeyPair | ResourceDEK | ActorDataKey | SnapshotKey,
): Uint8Array {
  if (key instanceof SigningKeyPair) return Uint8Array.from(readSigningSecret(key));
  if (key instanceof AgreementKeyPair) return Uint8Array.from(readAgreementSecret(key));
  if (isSymmetricSecret(key)) return Uint8Array.from(symmetricSecretBytes(key));
  throw new LfcpError("CRYPTO_FAILURE", "not a secret key of this package");
}

/**
 * The X25519 secret of a key pair, for this package's HPKE module only. It
 * is not re-exported from the package index.
 */
export const agreementSecretBytes = (key: AgreementKeyPair): Uint8Array => readAgreementSecret(key);

const POINT = ed25519.Point;
/** The Ed25519 group order L. */
const L = POINT.Fn.ORDER;

/**
 * Decodes an Ed25519 point under §10.5.1 rule 2: y < p, and x = 0 with the
 * sign bit set is refused. Returns undefined for a non-canonical or
 * off-curve encoding.
 */
function decodePoint(bytes: Uint8Array): InstanceType<typeof POINT> | undefined {
  try {
    return POINT.fromBytes(bytes, false);
  } catch {
    return undefined;
  }
}

/**
 * Whether `publicKey` is a canonical Ed25519 point encoding that is not of
 * small order (LFCP-WIRE-01 §7, §10.5.1 rules 2 and 3), as required of every
 * descriptor's Ed25519 key at receipt.
 */
export function isValidEd25519PublicKey(publicKey: Uint8Array): boolean {
  if (!(publicKey instanceof Uint8Array) || publicKey.length !== KEY_LENGTH) return false;
  const a = decodePoint(publicKey);
  return a !== undefined && !a.isSmallOrder();
}

/** p = 2^255 − 19, the field modulus. */
const P_FIELD = POINT.Fp.ORDER;
const Y_MASK = (1n << 255n) - 1n;
/**
 * The y-coordinates of the eight small-order points (orders 1, 2, 4, 8).
 * A canonical encoding is of small order iff its y (sign bit cleared) is
 * one of these; x = 0 occurs only for y = ±1, which are in the set.
 */
const SMALL_ORDER_Y: ReadonlySet<bigint> = (() => {
  /** A point of order 8. */
  const t8 = POINT.fromBytes(
    fromHex("c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a"),
    false,
  );
  const ys = new Set<bigint>();
  for (let i = 0n, q = POINT.ZERO; i < 8n; i++, q = q.add(t8)) {
    ys.add(bytesToNumberLE(q.toBytes()) & Y_MASK);
  }
  return ys;
})();

/**
 * Rules 2 and 3 on the encoding alone, without decompressing the point:
 * y < p, and y is not that of a small-order point (which also covers x = 0
 * with the sign bit set). An off-curve encoding passes here; the native
 * equation check refuses it (A does not decode; R cannot match [S]B − [k]A).
 */
function passesEncodingRules(bytes: Uint8Array): boolean {
  const y = bytesToNumberLE(bytes) & Y_MASK;
  return y < P_FIELD && !SMALL_ORDER_Y.has(y);
}

/** Rules 1–3 on the bytes of A and of the signature (R ‖ S). */
function passesRules1to3(publicKey: Uint8Array, signature: Uint8Array): boolean {
  return (
    passesEncodingRules(publicKey) &&
    passesEncodingRules(signature.subarray(0, KEY_LENGTH)) &&
    bytesToNumberLE(signature.subarray(KEY_LENGTH)) < L
  );
}

/** undefined: not detected yet; null: no trustworthy native backend. */
let nativeVerify: NativeEd25519Verify | null | undefined;

function nativeBackend(): NativeEd25519Verify | null {
  if (nativeVerify === undefined) nativeVerify = detectNativeEd25519();
  return nativeVerify;
}

/** The WebCrypto backend: undefined until detection starts, then its result. */
let webVerify: Promise<AsyncEd25519Verify | null> | undefined;
/** Whether WebCrypto detection found a trustworthy backend; undefined until it settles. */
let webDetected: boolean | undefined;

function webBackend(): Promise<AsyncEd25519Verify | null> {
  if (webVerify === undefined) {
    webVerify = detectWebCryptoEd25519().then((verify) => {
      webDetected = verify !== null;
      return verify;
    });
  }
  return webVerify;
}

/** The native backend on Node's thread pool: undefined until detection starts. */
let nativeAsyncVerify: Promise<AsyncEd25519Verify | null> | undefined;

/**
 * The backend that pre-verifies: the thread-pool one where there is a
 * synchronous native backend, WebCrypto where there is none.
 */
function preparingBackend(): Promise<AsyncEd25519Verify | null> {
  if (nativeBackend() === null) return webBackend();
  nativeAsyncVerify ??= detectNativeEd25519Async();
  return nativeAsyncVerify;
}

/**
 * Bound on pre-verified answers. A single pre-verification drops the oldest
 * answer when the map is full; a batch drops the oldest answers that are not
 * its own if it would not fit and then keeps every one of its answers,
 * however many, so none is dropped before ordered verification uses it.
 * Neither drops an answer an open hold pins (holdPreparedEd25519).
 */
const PREPARED_LIMIT = 4096;
/**
 * Pre-verified answers by A ‖ R ‖ S, with the message they were given for
 * and how many ordered verifications may still use them (a batch can carry
 * the same signed bytes more than once).
 */
// Keyed by A and the signature; each entry holds the answers for the distinct
// messages seen with those bytes, so equal signature bytes over different
// messages never share (or crowd out) an answer.
type PreparedAnswer = { readonly message: Uint8Array; readonly valid: boolean; uses: number };
const prepared = new Map<string, PreparedAnswer[]>();
const answerFor = (id: string, message: Uint8Array) =>
  prepared.get(id)?.find((x) => bytesEqual(x.message, message));
const preparedId = (publicKey: Uint8Array, signature: Uint8Array) =>
  String.fromCharCode(...publicKey, ...signature);
/**
 * How many open holds (holdPreparedEd25519) pin each answer: a pinned
 * answer is never dropped to make room.
 */
const pinCounts = new Map<string, number>();

/**
 * One receive batch's hold on the answers pre-verified for it (a
 * DATA_BATCH, with every release of held units it causes): passed to
 * `prepareEd25519VerifyMany`, it pins that call's answers until `release`.
 */
export interface PreparedEd25519Hold {
  /** Unpins this hold's answers; they become ordinary, evictable answers. Idempotent. */
  release(): void;
}

/** The answers each open hold pins. */
const holdIds = new WeakMap<PreparedEd25519Hold, Set<string>>();

function pin(hold: PreparedEd25519Hold | undefined, id: string): void {
  const ids = hold === undefined ? undefined : holdIds.get(hold);
  if (ids === undefined || ids.has(id)) return;
  ids.add(id);
  pinCounts.set(id, (pinCounts.get(id) ?? 0) + 1);
}

/**
 * Opens a hold for one receive batch: answers pre-verified with it are kept
 * until the returned hold is released (the batch commits or aborts), so a
 * nested pre-verification of the same batch cannot drop one its ordered
 * checks have not used yet. Holds of other, unrelated batches pin only
 * their own answers.
 */
export function holdPreparedEd25519(): PreparedEd25519Hold {
  const hold: PreparedEd25519Hold = {
    release() {
      const ids = holdIds.get(hold);
      if (ids === undefined) return;
      holdIds.delete(hold);
      for (const id of ids) {
        const n = (pinCounts.get(id) ?? 1) - 1;
        if (n === 0) pinCounts.delete(id);
        else pinCounts.set(id, n);
      }
    },
  };
  holdIds.set(hold, new Set());
  return hold;
}

/**
 * Test hook (not exported from the package index): replaces the native
 * backend. null forces the noble path; undefined re-runs detection.
 */
export function setNativeEd25519ForTesting(verify: NativeEd25519Verify | null | undefined): void {
  nativeVerify = verify;
  prepared.clear();
}

/**
 * Test hook (not exported from the package index): replaces the native
 * backend on the thread pool. null disables it; undefined re-runs
 * detection. Clears the pre-verified answers.
 */
export function setNativeEd25519AsyncForTesting(
  verify: AsyncEd25519Verify | null | undefined,
): void {
  nativeAsyncVerify = verify === undefined ? undefined : Promise.resolve(verify);
  prepared.clear();
}

/**
 * Test hook (not exported from the package index): replaces the WebCrypto
 * backend. null disables it; undefined re-runs detection. Clears the
 * pre-verified answers.
 */
export function setWebCryptoEd25519ForTesting(verify: AsyncEd25519Verify | null | undefined): void {
  webVerify = verify === undefined ? undefined : Promise.resolve(verify);
  webDetected = verify === undefined ? undefined : verify !== null;
  prepared.clear();
}

/**
 * Which backend `verifyEd25519` currently uses (detecting the synchronous
 * native one if needed): "webcrypto" once WebCrypto detection has found one
 * (see `detectEd25519Backend`) and there is no synchronous native backend.
 */
export function ed25519Backend(): "native" | "webcrypto" | "noble" {
  if (nativeBackend() !== null) return "native";
  return webDetected === true ? "webcrypto" : "noble";
}

/** Like `ed25519Backend`, after running WebCrypto detection if it is needed. */
export async function detectEd25519Backend(): Promise<"native" | "webcrypto" | "noble"> {
  if (nativeBackend() === null) await webBackend();
  return ed25519Backend();
}

/** A signature to pre-verify: the inputs of `verifyEd25519`. */
export interface Ed25519VerifyInput {
  readonly publicKey: Uint8Array;
  readonly message: Uint8Array;
  readonly signature: Uint8Array;
}

/** Whether A and the signature have the right type and length and pass rules 1–3. */
function preparable(publicKey: unknown, signature: unknown): boolean {
  return (
    publicKey instanceof Uint8Array &&
    signature instanceof Uint8Array &&
    publicKey.length === KEY_LENGTH &&
    signature.length === 2 * KEY_LENGTH &&
    passesRules1to3(publicKey, signature)
  );
}

/**
 * Records `verify`'s answer for one input that passes rules 1–3; never
 * throws. `evict`: drop the oldest answer when the map is full (single
 * pre-verifications); a batch makes room before it starts instead.
 */
async function prepareOne(
  verify: AsyncEd25519Verify,
  input: Ed25519VerifyInput,
  evict: boolean,
  uses = 1,
): Promise<void> {
  try {
    const { publicKey, message, signature } = input;
    if (!(message instanceof Uint8Array) || !preparable(publicKey, signature)) return;
    const a = Uint8Array.from(publicKey);
    const sig = Uint8Array.from(signature);
    const id = preparedId(a, sig);
    const known = answerFor(id, message);
    if (known !== undefined) {
      known.uses = Math.max(known.uses, uses);
      return;
    }
    const m = Uint8Array.from(message);
    const valid = (await verify(a, m, sig)) === true;
    if (evict && prepared.size >= PREPARED_LIMIT)
      for (const old of prepared.keys())
        if (!pinCounts.has(old)) {
          prepared.delete(old);
          break;
        }
    const again = answerFor(id, m); // a concurrent check of the same input
    if (again !== undefined) again.uses = Math.max(again.uses, uses);
    else prepared.set(id, [...(prepared.get(id) ?? []), { message: m, valid, uses }]);
  } catch {
    // e.g. an "unsupported" rejection: nothing recorded, the synchronous path decides.
  }
}

/**
 * Pre-verifies a signature with WebCrypto's Ed25519, for runtimes without a
 * synchronous native backend (browsers, mobile WebViews). WebCrypto is
 * asynchronous only, so the async receive steps call this before the
 * synchronous `verifyEd25519`, which then uses the answer once instead of
 * the noble equation. Rules 1–3 are checked here first, exactly as on the
 * native path, and WebCrypto is trusted only after it reproduced the
 * known-answer probes (detected once). Never throws; when there is a
 * synchronous native backend, no trustworthy WebCrypto, or WebCrypto
 * rejects (e.g. "unsupported"), it records nothing and noble decides.
 */
export async function prepareEd25519Verify(
  publicKey: Uint8Array,
  message: Uint8Array,
  signature: Uint8Array,
): Promise<void> {
  try {
    if (nativeBackend() !== null) return;
    const web = await webBackend();
    if (web !== null) await prepareOne(web, { publicKey, message, signature }, true);
  } catch {
    // nothing recorded, noble decides.
  }
}

/**
 * Pre-verifies many signatures in parallel, for a receive step that holds
 * a whole batch (a DATA_BATCH): on Node's crypto thread pool where there
 * is a synchronous native backend, with WebCrypto where there is none.
 * Each answer is used by the synchronous `verifyEd25519` for those exact
 * bytes as many times as they occur in `inputs` (repeating a call over
 * part of the same batch adds no uses), so the callers keep verifying in
 * their own order and every answer, including the first invalid signature, is the same as without
 * this call. With `hold`, the answers stay pinned until it is released.
 * Never throws; whatever it cannot pre-verify is left to the synchronous
 * path.
 */
export async function prepareEd25519VerifyMany(
  inputs: readonly Ed25519VerifyInput[],
  hold?: PreparedEd25519Hold,
): Promise<void> {
  try {
    if (inputs.length === 0) return;
    const verify = await preparingBackend();
    if (verify === null) return;
    // How often each exact input (A, message, signature) occurs here: one
    // answer serves every occurrence. One that fails rules 1–3 gets no
    // answer, so it takes no room either.
    const occurrences = new Map<string, { message: Uint8Array; count: number }[]>();
    const groups = inputs.map(({ publicKey, message, signature }) => {
      if (!(message instanceof Uint8Array) || !preparable(publicKey, signature)) return undefined;
      const id = preparedId(publicKey, signature);
      const same = occurrences.get(id) ?? [];
      occurrences.set(id, same);
      let group = same.find((x) => bytesEqual(x.message, message));
      if (group === undefined) {
        group = { message, count: 0 };
        same.push(group);
      }
      group.count += 1;
      return group;
    });
    // Make room by dropping the oldest answers that are not this batch's own
    // nor held for an enclosing batch, so a second pass over part of a batch
    // keeps the answers of the rest.
    let fresh = 0;
    for (const id of occurrences.keys()) if (!prepared.has(id)) fresh += 1;
    for (const id of fresh === 0 ? [] : prepared.keys()) {
      if (prepared.size + fresh <= PREPARED_LIMIT) break;
      if (!occurrences.has(id) && !pinCounts.has(id)) prepared.delete(id);
    }
    for (const id of occurrences.keys()) pin(hold, id);
    // One check per distinct input: a repeat waits for no second answer.
    const first = new Set<object>();
    await Promise.all(
      inputs.map((input, i) => {
        const group = groups[i];
        if (group === undefined) return undefined;
        if (first.has(group)) return undefined;
        first.add(group);
        return prepareOne(verify, input, false, group.count);
      }),
    );
  } catch {
    // nothing more recorded, the synchronous path decides.
  }
}

/**
 * Strict Ed25519 verification, LFCP-WIRE-01 §10.5.1. Returns false (never
 * throws) for any malformed or invalid input. The checks run in this order:
 *
 * 1. decode: A and R are canonical point encodings (y < p; x = 0 with the
 *    sign bit set is refused) — rule 2;
 * 2. S < L — rule 1;
 * 3. neither A nor R is of small order — rule 3;
 * 4. the cofactorless equation [S]B = R + [k]A, where k = SHA-512 of the
 *    exact received R bytes, the exact A bytes and M, reduced mod L — rule 4.
 *
 * Where the platform has a native Ed25519 that passes the known-answer
 * probes of ed25519-native.ts (Node's crypto), rules 1–3 are checked here
 * on the encodings and rule 4 is delegated to it; if it throws, the noble
 * path decides. An answer `prepareEd25519Verify` or
 * `prepareEd25519VerifyMany` obtained (thread pool, WebCrypto) for these
 * exact bytes is used instead, as many times as it was prepared for. All
 * paths give the same answer for every input.
 */
export function verifyEd25519(
  publicKey: Uint8Array,
  message: Uint8Array,
  signature: Uint8Array,
): boolean {
  try {
    if (
      !(publicKey instanceof Uint8Array) ||
      !(message instanceof Uint8Array) ||
      !(signature instanceof Uint8Array) ||
      publicKey.length !== KEY_LENGTH ||
      signature.length !== 2 * KEY_LENGTH
    )
      return false;
    const native = nativeBackend();
    if (native !== null && !passesRules1to3(publicKey, signature)) return false;
    if (prepared.size > 0) {
      const id = preparedId(publicKey, signature);
      const answers = prepared.get(id);
      const answer = answers?.find((x) => bytesEqual(x.message, message));
      if (answers !== undefined && answer !== undefined) {
        answer.uses -= 1;
        if (answer.uses <= 0) {
          const rest = answers.filter((x) => x !== answer);
          if (rest.length === 0) prepared.delete(id);
          else prepared.set(id, rest);
        }
        return answer.valid;
      }
    }
    if (native !== null) {
      try {
        return native(publicKey, message, signature) === true;
      } catch {
        // e.g. an "unsupported" error from the platform: let noble decide.
      }
    }
    return verifyEd25519Noble(publicKey, message, signature);
  } catch {
    return false;
  }
}

/**
 * The strict verification on @noble/curves alone (inputs already of the
 * right type and length).
 *
 * noble's `ed25519.verify` is not used: it checks the cofactored equation
 * ([8][S]B = [8]R + [8][k]A) and does not refuse a small-order R, so it
 * accepts signatures §10.5.1 rejects (a mixed-order A or R, a small-order
 * R). The rules are composed here from noble's point decoding and
 * arithmetic, and R and A are never re-encoded.
 */
export function verifyEd25519Noble(
  publicKey: Uint8Array,
  message: Uint8Array,
  signature: Uint8Array,
): boolean {
  try {
    const rBytes = signature.subarray(0, KEY_LENGTH);
    const a = decodePoint(publicKey);
    const r = decodePoint(rBytes);
    if (a === undefined || r === undefined) return false;
    const s = bytesToNumberLE(signature.subarray(KEY_LENGTH));
    if (s >= L) return false;
    if (a.isSmallOrder() || r.isSmallOrder()) return false;
    const k = bytesToNumberLE(sha512(concatBytes(rBytes, publicKey, message))) % L;
    return POINT.BASE.multiplyUnsafe(s).equals(r.add(a.multiplyUnsafe(k)));
  } catch {
    return false;
  }
}
