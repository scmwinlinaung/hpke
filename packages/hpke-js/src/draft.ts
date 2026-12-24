// Draft post-quantum HPKE (draft-ietf-hpke-pq-05) — ML-KEM and PQ/T hybrid
// KEMs plus the SHA-3 KDF family, on the REVISED single-stage HPKE interface
// (draft-ietf-hpke-hpke-03). A line-for-line twin of the Dart package's
// lib/src/draft.dart.
//
// This module is ADDITIVE: the RFC 9180 API in hpke.ts is untouched and
// byte-pinned by its own vectors. The draft suites are NOT RFCs yet — they
// are pinned byte-exact by the draft authors' official vector set
// (vectors/hpke-pq/test-vectors.json, hpkewg/hpke-pq), which is the
// canonical arbiter for every construction below (the draft text alone is
// ambiguous in places: suite_id inclusion in DeriveKeyPair, the two-stage
// path for the HKDF rows).
//
// Constructions, disambiguated against the reference implementation:
//   - LabeledDerive (one-stage KDFs): ikm FIRST —
//     Derive(ikm || "HPKE-v1" || suite_id || len(label) || label ||
//     I2OSP(L, 2) || context, L). Two-stage KDFs keep RFC 9180's
//     LabeledExtract/LabeledExpand verbatim ("HPKE-v1" first).
//   - One-stage base-mode key schedule: derive Nk + Nn + Nh in ONE call from
//     lp(psk) || lp(shared_secret) with context = mode || lp(psk_id) ||
//     lp(info), then slice. Two-stage: the RFC 9180 triple.
//   - ML-KEM DeriveKeyPair: SHAKE256.LabeledDerive(ikm, "DeriveKeyPair", "",
//     64) → d||z seed; the decapsulation key STAYS IN SEED FORM; Decap
//     re-expands the seed on every call. Encap randomness = the 32-byte
//     ML-KEM message, so the vectors' ikmE IS the deterministic randomness.
//   - Hybrid KEMs (MLKEM768-P256 / MLKEM1024-P384 / MLKEM768-X25519):
//     SHAKE256.LabeledDerive(ikm, "DeriveKeyPair", "", 32) → the 32-byte
//     root seed; Encap randomness = the hybrid's full randomness length.
//   - DHKEM rows: RFC 9180 DHKEMs (two-stage internally) with the revised
//     interface; DeriveKeyPair via the curve's candidate loop (P-256/P-384)
//     or dkp_prk/sk expansion (X25519).
//   - Modes 0x02/0x03 (auth) are REMOVED in the revised interface and the
//     draft KEMs define no AuthEncap — only base and PSK exist here.

import {
  bytesToNumberBE,
  ml_kem1024,
  ml_kem512,
  ml_kem768,
  ml_kem1024_p384,
  ml_kem768_p256,
  ml_kem768_x25519,
  p256,
  p384,
  sha384,
  sha512,
  sha256,
  shake128,
  shake256,
  turboShake128,
  turboShake256,
  x25519,
  type Sha2HashFn,
} from '@winlinaung/post-quantum';
import { AEADS, type AeadDef } from './hpke.js';
import { hkdfExpand, hkdfExtract } from './hkdf.js';
import { asciiBytes, concatBytes, i2osp, randomBytes, xorBytes } from './utils.js';

// ---------------------------------------------------------------- registry --

export const DRAFT_SPEC = 'draft-ietf-hpke-pq-05';

export const DRAFT_KEM_ML_KEM_512 = 0x0040;
export const DRAFT_KEM_ML_KEM_768 = 0x0041;
export const DRAFT_KEM_ML_KEM_1024 = 0x0042;
export const DRAFT_KEM_MLKEM768_P256 = 0x0050;
export const DRAFT_KEM_MLKEM1024_P384 = 0x0051;
export const DRAFT_KEM_MLKEM768_X25519 = 0x647a;
export const DRAFT_KEM_DH_P256 = 0x0010;
export const DRAFT_KEM_DH_P384 = 0x0011;
export const DRAFT_KEM_DH_X25519 = 0x0020;

export const DRAFT_KDF_HKDF_SHA256 = 0x0001;
export const DRAFT_KDF_HKDF_SHA384 = 0x0002;
export const DRAFT_KDF_HKDF_SHA512 = 0x0003;
export const DRAFT_KDF_SHAKE128 = 0x0010;
export const DRAFT_KDF_SHAKE256 = 0x0011;
export const DRAFT_KDF_TURBOSHAKE128 = 0x0012;
export const DRAFT_KDF_TURBOSHAKE256 = 0x0013;

export const DRAFT_MODE_BASE = 0;
export const DRAFT_MODE_PSK = 1;

// ------------------------------------------------------------------- KDFs --
// The reference implementation models each KDF as either OneStage or
// TwoStage; the five shared functions (extractAndExpand, combineSecrets,
// exportSecret, deriveCandidate, deriveSk) are defined once per stage. This
// mirrors that shape instead of parameterizing a single template, so each
// stage's byte layout stays independently readable.

export interface DraftKdfCore {
  /** Nh: the KDF's output width for exporter secrets. */
  nh: number;
  extractAndExpand(suiteId: Uint8Array, dh: Uint8Array, kemContext: Uint8Array, len: number): Uint8Array;
  combineSecrets(
    suiteId: Uint8Array,
    mode: number,
    sharedSecret: Uint8Array,
    info: Uint8Array,
    psk: Uint8Array,
    pskId: Uint8Array,
    keySize: number,
    nonceSize: number
  ): { key: Uint8Array; baseNonce: Uint8Array; exporterSecret: Uint8Array };
  exportSecret(suiteId: Uint8Array, exporterSecret: Uint8Array, exporterContext: Uint8Array, len: number): Uint8Array;
  deriveCandidate(suiteId: Uint8Array, ikm: Uint8Array, counter: number, nsk: number): Uint8Array;
  deriveSk(suiteId: Uint8Array, ikm: Uint8Array, nsk: number): Uint8Array;
  /** ML-KEM/hybrid DeriveKeyPair seed: label "DeriveKeyPair" (NOT "sk" —
   * the DHKEM convention; the draft reference uses the KEM's own label). */
  deriveKeyPairSeed(suiteId: Uint8Array, ikm: Uint8Array, len: number): Uint8Array;
}

const HPKE_V1 = asciiBytes('HPKE-v1');

/** RFC 9180 two-stage core: LabeledExtract/LabeledExpand verbatim. */
function twoStageCore(hashFn: Sha2HashFn, nh: number): DraftKdfCore {
  const labeledExtract = (suiteId: Uint8Array, salt: Uint8Array, label: string, ikm: Uint8Array) =>
    hkdfExtract(hashFn, salt, concatBytes(HPKE_V1, suiteId, asciiBytes(label), ikm));
  const labeledExpand = (
    suiteId: Uint8Array,
    prk: Uint8Array,
    label: string,
    info: Uint8Array,
    length: number
  ) => hkdfExpand(hashFn, prk, concatBytes(i2osp(length, 2), HPKE_V1, suiteId, asciiBytes(label), info), length);
  return {
    nh,
    extractAndExpand(suiteId, dh, kemContext, len) {
      const eaePrk = labeledExtract(suiteId, new Uint8Array(0), 'eae_prk', dh);
      return labeledExpand(suiteId, eaePrk, 'shared_secret', kemContext, len);
    },
    combineSecrets(suiteId, mode, sharedSecret, info, psk, pskId, keySize, nonceSize) {
      const pskIdHash = labeledExtract(suiteId, new Uint8Array(0), 'psk_id_hash', pskId);
      const infoHash = labeledExtract(suiteId, new Uint8Array(0), 'info_hash', info);
      const keyScheduleContext = concatBytes(new Uint8Array([mode]), pskIdHash, infoHash);
      const secret = labeledExtract(suiteId, sharedSecret, 'secret', psk);
      return {
        key: labeledExpand(suiteId, secret, 'key', keyScheduleContext, keySize),
        baseNonce: labeledExpand(suiteId, secret, 'base_nonce', keyScheduleContext, nonceSize),
        exporterSecret: labeledExpand(suiteId, secret, 'exp', keyScheduleContext, nh),
      };
    },
    exportSecret(suiteId, exporterSecret, exporterContext, len) {
      return labeledExpand(suiteId, exporterSecret, 'sec', exporterContext, len);
    },
    deriveCandidate(suiteId, ikm, counter, nsk) {
      const dkpPrk = labeledExtract(suiteId, new Uint8Array(0), 'dkp_prk', ikm);
      return labeledExpand(suiteId, dkpPrk, 'candidate', Uint8Array.of(counter), nsk);
    },
    deriveSk(suiteId, ikm, nsk) {
      const dkpPrk = labeledExtract(suiteId, new Uint8Array(0), 'dkp_prk', ikm);
      return labeledExpand(suiteId, dkpPrk, 'sk', new Uint8Array(0), nsk);
    },
    deriveKeyPairSeed(suiteId, ikm, len) {
      // Unused by ML-KEM/hybrids (one-stage); two-stage DHKEMs use
      // deriveCandidate/deriveSk per RFC 9180 §7.2.1.
      const dkpPrk = labeledExtract(suiteId, new Uint8Array(0), 'dkp_prk', ikm);
      return labeledExpand(suiteId, dkpPrk, 'DeriveKeyPair', new Uint8Array(0), len);
    },
  };
}

/** Revised-draft one-stage core: LabeledDerive with ikm FIRST. */
function oneStageCore(derive: (ikm: Uint8Array, len: number) => Uint8Array, nh: number): DraftKdfCore {
  const labeledDerive = (
    suiteId: Uint8Array,
    ikm: Uint8Array,
    label: string,
    context: Uint8Array,
    length: number
  ): Uint8Array =>
    derive(
      concatBytes(ikm, HPKE_V1, suiteId, i2osp(label.length, 2), asciiBytes(label), i2osp(length, 2), context),
      length
    );
  return {
    nh,
    extractAndExpand(suiteId, dh, kemContext, len) {
      return labeledDerive(suiteId, dh, 'shared_secret', kemContext, len);
    },
    combineSecrets(suiteId, mode, sharedSecret, info, psk, pskId, keySize, nonceSize) {
      const secrets = concatBytes(i2osp(psk.length, 2), psk, i2osp(sharedSecret.length, 2), sharedSecret);
      const context = concatBytes(
        new Uint8Array([mode]),
        i2osp(pskId.length, 2),
        pskId,
        i2osp(info.length, 2),
        info
      );
      const secret = labeledDerive(suiteId, secrets, 'secret', context, keySize + nonceSize + nh);
      return {
        key: secret.subarray(0, keySize),
        baseNonce: secret.subarray(keySize, keySize + nonceSize),
        exporterSecret: secret.subarray(keySize + nonceSize),
      };
    },
    exportSecret(suiteId, exporterSecret, exporterContext, len) {
      return labeledDerive(suiteId, exporterSecret, 'sec', exporterContext, len);
    },
    deriveCandidate(suiteId, ikm, counter, nsk) {
      return labeledDerive(suiteId, ikm, 'candidate', Uint8Array.of(counter), nsk);
    },
    deriveSk(suiteId, ikm, nsk) {
      return labeledDerive(suiteId, ikm, 'sk', new Uint8Array(0), nsk);
    },
    deriveKeyPairSeed(suiteId, ikm, len) {
      return labeledDerive(suiteId, ikm, 'DeriveKeyPair', new Uint8Array(0), len);
    },
  };
}

const DRAFT_KDFS: Record<number, DraftKdfCore> = {
  [DRAFT_KDF_HKDF_SHA256]: twoStageCore(sha256, 32),
  [DRAFT_KDF_HKDF_SHA384]: twoStageCore(sha384, 48),
  [DRAFT_KDF_HKDF_SHA512]: twoStageCore(sha512, 64),
  [DRAFT_KDF_SHAKE128]: oneStageCore((ikm, len) => shake128(ikm, { dkLen: len }), 32),
  [DRAFT_KDF_SHAKE256]: oneStageCore((ikm, len) => shake256(ikm, { dkLen: len }), 64),
  [DRAFT_KDF_TURBOSHAKE128]: oneStageCore((ikm, len) => turboShake128(ikm, { dkLen: len }), 32),
  [DRAFT_KDF_TURBOSHAKE256]: oneStageCore((ikm, len) => turboShake256(ikm, { dkLen: len }), 64),
};

// ------------------------------------------------------------------- KEMs --

export interface DraftKemDef {
  readonly nSecret: number;
  readonly nEnc: number;
  readonly nPk: number;
  readonly nSk: number;
  /** Length of the deterministic encapsulation randomness (the vectors' ikmE). */
  readonly nRandom: number;
  /** Serialized decapsulation key (ML-KEM: 64-byte seed; hybrids: 32-byte
   * root seed; DHKEMs: big-endian scalar). */
  deriveKeyPair(ikm: Uint8Array): { secretKey: Uint8Array; publicKey: Uint8Array };
  encapDerand(pkRm: Uint8Array, randomness: Uint8Array): { sharedSecret: Uint8Array; enc: Uint8Array };
  decap(enc: Uint8Array, skRm: Uint8Array): Uint8Array;
}

function suiteIdKem(kemId: number): Uint8Array {
  return concatBytes(asciiBytes('KEM'), i2osp(kemId, 2));
}

/** ML-KEM: Nrandom = 32 (the FIPS 203 encapsulation message), sk = seed. */
function mlKemDef(
  kemId: number,
  kem: { keygen(seed: Uint8Array): { publicKey: Uint8Array; secretKey: Uint8Array }; encapsulate(pk: Uint8Array, msg?: Uint8Array): { cipherText: Uint8Array; sharedSecret: Uint8Array }; decapsulate(ct: Uint8Array, sk: Uint8Array): Uint8Array },
  ekLen: number,
  ctLen: number
): DraftKemDef {
  const core = oneStageCore((ikm, len) => shake256(ikm, { dkLen: len }), 64);
  const suite = suiteIdKem(kemId);
  return {
    nSecret: 32,
    nEnc: ctLen,
    nPk: ekLen,
    nSk: 64,
    nRandom: 32,
    deriveKeyPair(ikm) {
      const seed = core.deriveKeyPairSeed(suite, ikm, 64);
      return { secretKey: seed, publicKey: kem.keygen(seed).publicKey };
    },
    encapDerand(pkRm, randomness) {
      const enc = kem.encapsulate(pkRm, randomness);
      return { sharedSecret: enc.sharedSecret, enc: enc.cipherText };
    },
    decap(enc, skRm) {
      // The decapsulation key is the SEED: expand it, then decapsulate.
      return kem.decapsulate(enc, kem.keygen(skRm).secretKey);
    },
  };
}

/** CG hybrid: Nrandom = 32 + Nseed (the hybrid's full encapsulate
 * randomness), sk = the 32-byte root seed. */
function hybridDef(
  kemId: number,
  kem: {
    lengths: { msgRand?: number; publicKey: number; cipherText: number };
    keygen(seed?: Uint8Array): { publicKey: Uint8Array; secretKey: Uint8Array };
    encapsulate(pk: Uint8Array, randomness?: Uint8Array): { cipherText: Uint8Array; sharedSecret: Uint8Array };
    decapsulate(ct: Uint8Array, sk: Uint8Array): Uint8Array;
  }
): DraftKemDef {
  const core = oneStageCore((ikm, len) => shake256(ikm, { dkLen: len }), 64);
  const suite = suiteIdKem(kemId);
  return {
    nSecret: 32,
    nEnc: kem.lengths.cipherText,
    nPk: kem.lengths.publicKey,
    nSk: 32,
    nRandom: kem.lengths.msgRand ?? (() => { throw new Error('draft: hybrid lengths.msgRand undefined'); })(),
    deriveKeyPair(ikm) {
      const seed = core.deriveKeyPairSeed(suite, ikm, 32);
      return { secretKey: seed, publicKey: kem.keygen(seed).publicKey };
    },
    encapDerand(pkRm, randomness) {
      const enc = kem.encapsulate(pkRm, randomness);
      return { sharedSecret: enc.sharedSecret, enc: enc.cipherText };
    },
    decap(enc, skRm) {
      return kem.decapsulate(enc, skRm);
    },
  };
}

/** Curve-like shape of the exported NIST-curve ECDH objects. */
interface CurveLike {
  fieldBytes: number;
  pointBytes: number;
  order: bigint;
  getPublicKey(secretKey: Uint8Array): Uint8Array;
  getSharedSecret(secretKey: Uint8Array, publicKey: Uint8Array): Uint8Array;
}

/** RFC 9180 §7.2.1 candidate-loop DeriveKeyPair for the NIST curves (the
 * LabeledExpand stage runs in the curve's fixed two-stage KDF; candidates
 * are masked, range-checked against the order as big-endian integers, and
 * rejected up to 255 times). */
function nistDeriveKeyPair(
  curve: CurveLike,
  kdf: DraftKdfCore,
  suite: Uint8Array,
  ikm: Uint8Array
): { secretKey: Uint8Array; publicKey: Uint8Array } {
  for (let counter = 0; counter < 255; counter++) {
    const sk = kdf.deriveCandidate(suite, ikm, counter, curve.fieldBytes);
    if (bytesToNumberBE(sk) >= curve.order) continue;
    return { secretKey: sk, publicKey: curve.getPublicKey(sk) };
  }
  throw new Error('draft: DeriveKeyPair candidate loop exhausted');
}

function nistDhkemDef(kemId: number, curve: CurveLike, hashFn: Sha2HashFn, nh: number): DraftKemDef {
  const kdf = twoStageCore(hashFn, nh);
  const suite = suiteIdKem(kemId);
  return {
    nSecret: curve.fieldBytes,
    nEnc: curve.pointBytes,
    nPk: curve.pointBytes,
    nSk: curve.fieldBytes,
    nRandom: curve.fieldBytes,
    deriveKeyPair(ikm) {
      return nistDeriveKeyPair(curve, kdf, suite, ikm);
    },
    encapDerand(pkRm, randomness) {
      const skE = nistDeriveKeyPair(curve, kdf, suite, randomness).secretKey;
      const dh = curve.getSharedSecret(skE, pkRm);
      const enc = curve.getPublicKey(skE);
      const kemContext = concatBytes(enc, pkRm);
      return { sharedSecret: kdf.extractAndExpand(suite, dh, kemContext, curve.fieldBytes), enc };
    },
    decap(enc, skRm) {
      const dh = curve.getSharedSecret(skRm, enc);
      const pkRm = curve.getPublicKey(skRm);
      const kemContext = concatBytes(enc, pkRm);
      return kdf.extractAndExpand(suite, dh, kemContext, curve.fieldBytes);
    },
  };
}

export const DRAFT_KEMS: Record<number, DraftKemDef> = {
  [DRAFT_KEM_ML_KEM_512]: mlKemDef(DRAFT_KEM_ML_KEM_512, ml_kem512, 800, 768),
  [DRAFT_KEM_ML_KEM_768]: mlKemDef(DRAFT_KEM_ML_KEM_768, ml_kem768, 1184, 1088),
  [DRAFT_KEM_ML_KEM_1024]: mlKemDef(DRAFT_KEM_ML_KEM_1024, ml_kem1024, 1568, 1568),
  [DRAFT_KEM_MLKEM768_P256]: hybridDef(DRAFT_KEM_MLKEM768_P256, ml_kem768_p256),
  [DRAFT_KEM_MLKEM1024_P384]: hybridDef(DRAFT_KEM_MLKEM1024_P384, ml_kem1024_p384),
  [DRAFT_KEM_MLKEM768_X25519]: hybridDef(DRAFT_KEM_MLKEM768_X25519, ml_kem768_x25519),
  [DRAFT_KEM_DH_P256]: nistDhkemDef(DRAFT_KEM_DH_P256, p256, sha256, 32),
  [DRAFT_KEM_DH_P384]: nistDhkemDef(DRAFT_KEM_DH_P384, p384, sha384, 48),
  [DRAFT_KEM_DH_X25519]: x25519DhkemDef(),
};

// DHKEM(X25519, HKDF-SHA256): the two-stage KDF, X25519's dkp_prk/sk
// DeriveKeyPair, and the existing DH plumbing.
function x25519DhkemDef(): DraftKemDef {
  const kdf = twoStageCore(sha256, 32);
  const suite = suiteIdKem(DRAFT_KEM_DH_X25519);
  return {
    nSecret: 32,
    nEnc: 32,
    nPk: 32,
    nSk: 32,
    nRandom: 32,
    deriveKeyPair(ikm) {
      const secretKey = kdf.deriveSk(suite, ikm, 32);
      return { secretKey, publicKey: x25519.getPublicKey(secretKey) };
    },
    encapDerand(pkRm, randomness) {
      const skE = kdf.deriveSk(suite, randomness, 32);
      const dh = x25519.scalarMult(skE, pkRm);
      const enc = x25519.getPublicKey(skE);
      const kemContext = concatBytes(enc, pkRm);
      return { sharedSecret: kdf.extractAndExpand(suite, dh, kemContext, 32), enc };
    },
    decap(enc, skRm) {
      const dh = x25519.scalarMult(skRm, enc);
      const pkRm = x25519.getPublicKey(skRm);
      const kemContext = concatBytes(enc, pkRm);
      return kdf.extractAndExpand(suite, dh, kemContext, 32);
    },
  };
}

// ------------------------------------------------------------------ params --

export interface DraftHpkeParams {
  kemId: number;
  kdfId: number;
  aeadId: number;
  /** DRAFT_MODE_BASE (default) or DRAFT_MODE_PSK — the revised interface has
   * no auth modes and the draft KEMs define no AuthEncap. */
  mode?: number | undefined;
  info?: Uint8Array | undefined;
  psk?: Uint8Array | undefined;
  pskId?: Uint8Array | undefined;
}

interface DraftResolved {
  kem: DraftKemDef;
  kdf: DraftKdfCore;
  aead: AeadDef | null;
  mode: number;
  info: Uint8Array;
  psk: Uint8Array;
  pskId: Uint8Array;
}

function resolveDraftParams(params: DraftHpkeParams): DraftResolved {
  const kem = DRAFT_KEMS[params.kemId];
  if (kem === undefined) throw new Error(`draft: unsupported kem_id ${params.kemId}`);
  const kdf = DRAFT_KDFS[params.kdfId];
  if (kdf === undefined) throw new Error(`draft: unsupported kdf_id ${params.kdfId}`);
  if (AEADS[params.aeadId] === undefined) throw new Error(`draft: unsupported aead_id ${params.aeadId}`);
  const mode = params.mode ?? DRAFT_MODE_BASE;
  if (mode !== DRAFT_MODE_BASE && mode !== DRAFT_MODE_PSK) {
    throw new Error(`draft: mode ${mode} is removed in the revised interface`);
  }
  const hasPsk = params.psk !== undefined && params.psk.length > 0;
  const hasPskId = params.pskId !== undefined && params.pskId.length > 0;
  if (mode === DRAFT_MODE_PSK) {
    if (!hasPsk || !hasPskId) throw new Error('draft: PSK mode requires both psk and psk_id');
  } else if (hasPsk || hasPskId) {
    throw new Error('draft: base mode must not carry a PSK');
  }
  return {
    kem,
    kdf,
    aead: AEADS[params.aeadId]!,
    mode,
    info: params.info ?? new Uint8Array(0),
    psk: params.psk ?? new Uint8Array(0),
    pskId: params.pskId ?? new Uint8Array(0),
  };
}

// ------------------------------------------------------------ AEAD plumbing --

function draftAeadSeal(aead: AeadDef | null, key: Uint8Array, nonce: Uint8Array, pt: Uint8Array, aad: Uint8Array): { ciphertext: Uint8Array; tag: Uint8Array } {
  if (aead === null) throw new Error('draft: the Export-Only AEAD cannot seal or open');
  return aead.seal(key, nonce, pt, aad);
}

function draftAeadOpen(aead: AeadDef | null, key: Uint8Array, nonce: Uint8Array, ct: Uint8Array, tag: Uint8Array, aad: Uint8Array): Uint8Array {
  if (aead === null) throw new Error('draft: the Export-Only AEAD cannot seal or open');
  return aead.open(key, nonce, ct, tag, aad);
}

/** Per-sequence nonce: base_nonce ⊕ I2OSP(seq, Nn). */
function draftSequenceNonce(baseNonce: Uint8Array, seq: bigint, nonceLen: number): Uint8Array {
  if (seq < 0n || seq >= 2n ** BigInt(8 * nonceLen)) {
    throw new Error(`draft: sequence number ${seq} exhausted the nonce space`);
  }
  const seqBytes = new Uint8Array(nonceLen);
  let v = seq;
  for (let i = nonceLen - 1; i >= 0; i--) {
    seqBytes[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  return xorBytes(baseNonce, seqBytes);
}

// ---------------------------------------------------------------- contexts --

export interface DraftSenderContext {
  seal(plaintext: Uint8Array, aad?: Uint8Array): { ciphertext: Uint8Array; tag: Uint8Array };
  exportSecret(exporterContext: Uint8Array, length: number): Uint8Array;
}

export interface DraftReceiverContext {
  open(ciphertext: Uint8Array, tag: Uint8Array, aad?: Uint8Array): Uint8Array;
  exportSecret(exporterContext: Uint8Array, length: number): Uint8Array;
}

// --------------------------------------------------------------------- API --

export interface DraftHpkeSealed {
  enc: Uint8Array;
  ciphertext: Uint8Array;
  tag: Uint8Array;
}

/** One-shot draft encryption. `randomness` (kem.nRandom bytes) reproduces the
 * vectors' deterministic encapsulation; omit it for fresh randomness. */
export function draftHpkeSeal(
  params: DraftHpkeParams,
  pkRm: Uint8Array,
  plaintext: Uint8Array,
  aad: Uint8Array = new Uint8Array(0),
  randomness?: Uint8Array
): DraftHpkeSealed {
  const session = draftNewSenderContext(params, pkRm, randomness);
  const sealed = session.context.seal(plaintext, aad);
  return { enc: session.enc, ciphertext: sealed.ciphertext, tag: sealed.tag };
}

/** One-shot draft decryption. `skRm` is the KEM's SERIALIZED decapsulation
 * key (ML-KEM: the 64-byte seed; hybrids: the 32-byte root seed; DHKEMs: the
 * big-endian scalar). */
export function draftHpkeOpen(
  params: DraftHpkeParams,
  enc: Uint8Array,
  skRm: Uint8Array,
  ciphertext: Uint8Array,
  tag: Uint8Array,
  aad: Uint8Array = new Uint8Array(0)
): Uint8Array {
  return draftNewReceiverContext(params, enc, skRm).open(ciphertext, tag, aad);
}

export interface DraftSenderSession {
  enc: Uint8Array;
  context: DraftSenderContext;
}

/** Draft SetupS (base/PSK). `randomness` overrides the encapsulation
 * randomness for deterministic vector reproduction. */
export function draftNewSenderContext(
  params: DraftHpkeParams,
  pkRm: Uint8Array,
  randomness?: Uint8Array
): DraftSenderSession {
  const resolved = resolveDraftParams(params);
  if (pkRm.length !== resolved.kem.nPk) {
    throw new Error(`draft: pkRm must be ${resolved.kem.nPk} bytes, got ${pkRm.length}`);
  }
  const rand = randomness ?? randomBytes(resolved.kem.nRandom);
  if (rand.length !== resolved.kem.nRandom) {
    throw new Error(`draft: encapsulation randomness must be ${resolved.kem.nRandom} bytes, got ${rand.length}`);
  }
  const { sharedSecret, enc } = resolved.kem.encapDerand(pkRm, rand);
  const suite = suiteIdFull(params.kemId, params.kdfId, params.aeadId);
  const schedule = resolved.kdf.combineSecrets(
    suite,
    resolved.mode,
    sharedSecret,
    resolved.info,
    resolved.psk,
    resolved.pskId,
    resolved.aead?.keyLen ?? 0,
    resolved.aead?.nonceLen ?? 0
  );
  let seq = 0n;
  const nonceLen = schedule.baseNonce.length;
  return {
    enc,
    context: {
      seal(plaintext: Uint8Array, aad: Uint8Array = new Uint8Array(0)) {
        const nonce = draftSequenceNonce(schedule.baseNonce, seq, nonceLen);
        seq += 1n;
        return draftAeadSeal(resolved.aead, schedule.key, nonce, plaintext, aad);
      },
      exportSecret(exporterContext: Uint8Array, length: number) {
        return resolved.kdf.exportSecret(suite, schedule.exporterSecret, exporterContext, length);
      },
    },
  };
}

/** Draft SetupR (base/PSK), matching a sender session. */
export function draftNewReceiverContext(
  params: DraftHpkeParams,
  enc: Uint8Array,
  skRm: Uint8Array
): DraftReceiverContext {
  const resolved = resolveDraftParams(params);
  if (enc.length !== resolved.kem.nEnc) {
    throw new Error(`draft: enc must be ${resolved.kem.nEnc} bytes, got ${enc.length}`);
  }
  if (skRm.length !== resolved.kem.nSk) {
    throw new Error(`draft: skRm must be ${resolved.kem.nSk} bytes, got ${skRm.length}`);
  }
  const sharedSecret = resolved.kem.decap(enc, skRm);
  const suite = suiteIdFull(params.kemId, params.kdfId, params.aeadId);
  const schedule = resolved.kdf.combineSecrets(
    suite,
    resolved.mode,
    sharedSecret,
    resolved.info,
    resolved.psk,
    resolved.pskId,
    resolved.aead?.keyLen ?? 0,
    resolved.aead?.nonceLen ?? 0
  );
  let seq = 0n;
  const nonceLen = schedule.baseNonce.length;
  return {
    open(ciphertext: Uint8Array, tag: Uint8Array, aad: Uint8Array = new Uint8Array(0)) {
      const nonce = draftSequenceNonce(schedule.baseNonce, seq, nonceLen);
      seq += 1n;
      return draftAeadOpen(resolved.aead, schedule.key, nonce, ciphertext, tag, aad);
    },
    exportSecret(exporterContext: Uint8Array, length: number) {
      return resolved.kdf.exportSecret(suite, schedule.exporterSecret, exporterContext, length);
    },
  };
}

function suiteIdFull(kemId: number, kdfId: number, aeadId: number): Uint8Array {
  return concatBytes(asciiBytes('HPKE'), i2osp(kemId, 2), i2osp(kdfId, 2), i2osp(aeadId, 2));
}

/** Draft DeriveKeyPair: `ikm` → serialized (secretKey, publicKey). */
export function draftDeriveKeyPair(kemId: number, ikm: Uint8Array): { secretKey: Uint8Array; publicKey: Uint8Array } {
  const kem = DRAFT_KEMS[kemId];
  if (kem === undefined) throw new Error(`draft: unsupported kem_id ${kemId}`);
  return kem.deriveKeyPair(ikm);
}
