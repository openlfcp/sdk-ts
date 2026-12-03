/**
 * Cryptographic primitives for LFCP, as a thin wrapper over the audited
 * @noble libraries. No other package imports @noble directly.
 */
export const PACKAGE = "@openlfcp/crypto";

export { decryptDataUnit, decryptSnapshot, encryptDataUnit, encryptSnapshot } from "./aead.js";
export {
  ActorDataKey,
  dataUnitNonce,
  dekCommitment,
  deriveActorDataKey,
  deriveSnapshotKey,
  generateResourceDEK,
  importResourceDEK,
  ResourceDEK,
  SnapshotKey,
  snapshotNonce,
} from "./epoch.js";
export { sha256 } from "./hash.js";
export { hkdfExpand, hkdfExtract } from "./hkdf.js";
export { openDek, type SealedDek, sealDek } from "./hpke.js";
export { InvitationSecret } from "./invitation.js";
export {
  AgreementKeyPair,
  type Ed25519VerifyInput,
  exportSecretKeyBytes,
  generateAgreementKeyPair,
  generateSigningKeyPair,
  holdPreparedEd25519,
  importAgreementKey,
  importSigningKey,
  isValidEd25519PublicKey,
  type PreparedEd25519Hold,
  prepareEd25519Verify,
  prepareEd25519VerifyMany,
  SigningKeyPair,
  verifyEd25519,
} from "./keys.js";
export {
  exportLocalStateKey,
  isSealedLocal,
  LocalStateKey,
  localEnvelopeGeneration,
  localStateCipher,
  openLocal,
  sealLocal,
} from "./local-state.js";
