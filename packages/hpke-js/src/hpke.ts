// HPKE (RFC 9180) core: DHKEM(X25519, HKDF-SHA256), the HKDF-SHA256 KDF,
// AES-GCM / ChaCha20-Poly1305 / Export-Only AEADs, base/PSK/auth/authPSK
// modes, one-shot seal/open, multi-message contexts with sequence numbers,
// and the Secret Export API. A line-for-line twin of the Dart package's
// lib/src/hpke.dart.
//
// Pinned end-to-end by vectors/rfc9180/ (RFC 9180 A.1, A.2, A.7 — every
// setup mode, all 48 encryptions, all 36 exports) in both language twins.

import { x25519 } from '@winlinaung/post-quantum';
import { type Sha2HashFn, sha256 } from '@winlinaung/post-quantum';
import { chacha20poly1305Open, chacha20poly1305Seal } from './chacha20poly1305.js';
import { aesGcmOpen, aesGcmSeal } from './gcm.js';
import { hkdfExpand, hkdfExtract } from './hkdf.js';
import { asciiBytes, concatBytes, i2osp, randomBytes, xorBytes } from './utils.js';

// ---------------------------------------------------------------- registry --

export const KEM_DH_X25519 = 32;
export const KDF_HKDF_SHA256 = 1;
export const AEAD_AES_128_GCM = 1;
export const AEAD_AES_256_GCM = 2;
export const AEAD_CHACHA20_POLY1305 = 3;
export const AEAD_EXPORT_ONLY = 0xffff;

export const MODE_BASE = 0;
export const MODE_PSK = 1;
export const MODE_AUTH = 2;
export const MODE_AUTH_PSK = 3;

const X25519_SECRET_LEN = 32; // Nsk; seeds are one secret's worth of entropy
const DHKEM_NSECRET = 32; // Nsecret = Nh of the KEM's KDF (RFC 9180 Table 2)

interface KdfDef {
  hashFn: Sha2HashFn;
}
const KDFS: Record<number, KdfDef> = {
  [KDF_HKDF_SHA256]: { hashFn: sha256 },
};

/** Exported for the draft PQ module (draft-ietf-hpke-pq), which reuses the
 * same AEAD registry. */
export interface AeadDef {
  keyLen: number; // Nk
  nonceLen: number; // Nn
  tagLen: number; // Nt
  seal(key: Uint8Array, nonce: Uint8Array, pt: Uint8Array, aad: Uint8Array): { ciphertext: Uint8Array; tag: Uint8Array };
  open(key: Uint8Array, nonce: Uint8Array, ct: Uint8Array, tag: Uint8Array, aad: Uint8Array): Uint8Array;
}
export const AEADS: Record<number, AeadDef | null> = {
  [AEAD_AES_128_GCM]: {
    keyLen: 16,
    nonceLen: 12,
    tagLen: 16,
    seal: (k, n, pt, aad) => aesGcmSeal(k, n, pt, aad),
    open: (k, n, ct, t, aad) => aesGcmOpen(k, n, ct, t, aad),
  },
  [AEAD_AES_256_GCM]: {
    keyLen: 32,
    nonceLen: 12,
    tagLen: 16,
    seal: (k, n, pt, aad) => aesGcmSeal(k, n, pt, aad),
    open: (k, n, ct, t, aad) => aesGcmOpen(k, n, ct, t, aad),
  },
  [AEAD_CHACHA20_POLY1305]: {
    keyLen: 32,
    nonceLen: 12,
    tagLen: 16,
    seal: (k, n, pt, aad) => chacha20poly1305Seal(k, n, pt, aad),
    open: (k, n, ct, t, aad) => chacha20poly1305Open(k, n, ct, t, aad),
  },
  [AEAD_EXPORT_ONLY]: null, // schedules empty key/nonce; export() works
};

// ------------------------------------------------------------------ params --

export interface HpkeParams {
  kemId: number;
  kdfId: number;
  aeadId: number;
  mode?: number | undefined; // MODE_BASE by default
  /** RFC 9180 `info`: binds the session to an application context; both
   * sides must supply the same value or decryption fails. */
  info?: Uint8Array | undefined;
  psk?: Uint8Array | undefined;
  pskId?: Uint8Array | undefined;
  /** auth/authPSK sender side: the sender's secret key. */
  skSm?: Uint8Array | undefined;
  /** auth/authPSK receiver side: the sender's public key. */
  pkSm?: Uint8Array | undefined;
}

interface ResolvedParams {
  kemId: number;
  kdfId: KdfDef;
  aead: AeadDef | null;
  mode: number;
  info: Uint8Array;
  psk: Uint8Array;
  pskId: Uint8Array;
  skSm?: Uint8Array | undefined;
  pkSm?: Uint8Array | undefined;
}

/** RFC 9180 §5.1.4 mode/PSK checks plus registry lookups. */
function resolveParams(params: HpkeParams): ResolvedParams {
  const kdf = KDFS[params.kdfId];
  if (kdf === undefined) throw new Error(`hpke: unsupported kdf_id ${params.kdfId}`);
  if (params.kemId !== KEM_DH_X25519) throw new Error(`hpke: unsupported kem_id ${params.kemId}`);
  if (AEADS[params.aeadId] === undefined) throw new Error(`hpke: unsupported aead_id ${params.aeadId}`);
  const mode = params.mode ?? MODE_BASE;
  const hasPsk = params.psk !== undefined && params.psk.length > 0;
  const hasPskId = params.pskId !== undefined && params.pskId.length > 0;
  if (mode === MODE_PSK || mode === MODE_AUTH_PSK) {
    if (!hasPsk || !hasPskId) throw new Error('hpke: PSK modes require both psk and psk_id');
  } else if (hasPsk || hasPskId) {
    throw new Error('hpke: base and auth modes must not carry a PSK');
  }
  const wantsAuth = mode === MODE_AUTH || mode === MODE_AUTH_PSK;
  return {
    kemId: params.kemId,
    kdfId: kdf,
    aead: AEADS[params.aeadId]!,
    mode,
    info: params.info ?? new Uint8Array(0),
    psk: params.psk ?? new Uint8Array(0),
    pskId: params.pskId ?? new Uint8Array(0),
    skSm: wantsAuth ? params.skSm : undefined,
    pkSm: wantsAuth ? params.pkSm : undefined,
  };
}

// -------------------------------------------------------------- KDF labels --

function suiteIdKem(kemId: number): Uint8Array {
  return concatBytes(asciiBytes('KEM'), i2osp(kemId, 2));
}

function suiteIdFull(kemId: number, kdfId: number, aeadId: number): Uint8Array {
  return concatBytes(asciiBytes('HPKE'), i2osp(kemId, 2), i2osp(kdfId, 2), i2osp(aeadId, 2));
}

const HPKE_V1 = asciiBytes('HPKE-v1');

function labeledExtract(suiteId: Uint8Array, kdf: KdfDef, salt: Uint8Array, label: string, ikm: Uint8Array): Uint8Array {
  return hkdfExtract(kdf.hashFn, salt, concatBytes(HPKE_V1, suiteId, asciiBytes(label), ikm));
}

function labeledExpand(suiteId: Uint8Array, kdf: KdfDef, prk: Uint8Array, label: string, info: Uint8Array, length: number): Uint8Array {
  return hkdfExpand(kdf.hashFn, prk, concatBytes(i2osp(length, 2), HPKE_V1, suiteId, asciiBytes(label), info), length);
}

// ------------------------------------------------------------------- DHKEM --

function extractAndExpand(suiteId: Uint8Array, kdf: KdfDef, dh: Uint8Array, kemContext: Uint8Array): Uint8Array {
  const eaePrk = labeledExtract(suiteId, kdf, new Uint8Array(0), 'eae_prk', dh);
  return labeledExpand(suiteId, kdf, eaePrk, 'shared_secret', kemContext, DHKEM_NSECRET);
}

export interface EncapResult {
  sharedSecret: Uint8Array;
  enc: Uint8Array;
}

/** RFC 9180 §4.1 Encap. `skEm`/`skSm` override the fresh ephemeral and
 * supply the auth sender key (deterministic path for the RFC vectors). */
function encap(kdf: KdfDef, pkRm: Uint8Array, skEm?: Uint8Array, skSm?: Uint8Array): EncapResult {
  if (pkRm.length !== 32) throw new Error(`hpke: pkRm must be 32 bytes, got ${pkRm.length}`);
  const skE = skEm ?? randomBytes(X25519_SECRET_LEN);
  if (skE.length !== 32) throw new Error(`hpke: ephemeral seed must be 32 bytes, got ${skE.length}`);
  const enc = x25519.getPublicKey(skE);
  // AuthEncap binds the sender's identity with a second DH: the DH input is
  // DH(skE, pkR) || DH(skS, pkR). scalarMult throws on low-order points and
  // all-zero DH output (§7.1.4).
  const dh =
    skSm === undefined
      ? x25519.scalarMult(skE, pkRm)
      : concatBytes(x25519.scalarMult(skE, pkRm), x25519.scalarMult(skSm, pkRm));
  const kemContext =
    skSm === undefined
      ? concatBytes(enc, pkRm)
      : concatBytes(enc, pkRm, x25519.getPublicKey(skSm));
  return {
    sharedSecret: extractAndExpand(suiteIdKem(KEM_DH_X25519), kdf, dh, kemContext),
    enc,
  };
}

/** RFC 9180 §4.1 Decap. `pkSm` is required in auth/authPSK modes. */
function decap(kdf: KdfDef, enc: Uint8Array, skRm: Uint8Array, pkSm?: Uint8Array): Uint8Array {
  if (enc.length !== 32) throw new Error(`hpke: enc must be 32 bytes, got ${enc.length}`);
  if (skRm.length !== 32) throw new Error(`hpke: skRm must be 32 bytes, got ${skRm.length}`);
  // AuthDecap mirrors AuthEncap: DH(skR, pkE) || DH(skR, pkS).
  const dh =
    pkSm === undefined
      ? x25519.scalarMult(skRm, enc)
      : concatBytes(x25519.scalarMult(skRm, enc), x25519.scalarMult(skRm, pkSm));
  const pkRm = x25519.getPublicKey(skRm);
  const kemContext = pkSm === undefined ? concatBytes(enc, pkRm) : concatBytes(enc, pkRm, pkSm);
  return extractAndExpand(suiteIdKem(KEM_DH_X25519), kdf, dh, kemContext);
}

/** RFC 9180 §7.1.3 DeriveKeyPair for X25519: expand a seed of at least Nsk
 * bytes of entropy into a key pair through the KEM's KDF. The RFC vectors'
 * ikmE/ikmR/ikmS fields produce their vector secret/public keys through
 * this. */
export function deriveKeyPair(ikm: Uint8Array): { secretKey: Uint8Array; publicKey: Uint8Array } {
  const kdf = KDFS[KDF_HKDF_SHA256]!; // DHKEM(X25519, HKDF-SHA256)'s KDF
  const suite = suiteIdKem(KEM_DH_X25519);
  const dkpPrk = labeledExtract(suite, kdf, new Uint8Array(0), 'dkp_prk', ikm);
  const secretKey = labeledExpand(suite, kdf, dkpPrk, 'sk', new Uint8Array(0), X25519_SECRET_LEN);
  return { secretKey, publicKey: x25519.getPublicKey(secretKey) };
}

// ------------------------------------------------------------ key schedule --

export interface KeySchedule {
  key: Uint8Array;
  baseNonce: Uint8Array;
  exporterSecret: Uint8Array;
}

/** RFC 9180 §5.1 KeySchedule. Export-Only AEADs schedule an empty key and
 * nonce (Nk = Nn = 0), matching the A.7 vectors. */
function keySchedule(suite: Uint8Array, resolved: ResolvedParams, sharedSecret: Uint8Array, info: Uint8Array): KeySchedule {
  const kdf = resolved.kdfId;
  const pskIdHash = labeledExtract(suite, kdf, new Uint8Array(0), 'psk_id_hash', resolved.pskId);
  const infoHash = labeledExtract(suite, kdf, new Uint8Array(0), 'info_hash', info);
  const keyScheduleContext = concatBytes(new Uint8Array([resolved.mode]), pskIdHash, infoHash);
  const secret = labeledExtract(suite, kdf, sharedSecret, 'secret', resolved.psk);
  return {
    key: labeledExpand(suite, kdf, secret, 'key', keyScheduleContext, resolved.aead?.keyLen ?? 0),
    baseNonce: labeledExpand(suite, kdf, secret, 'base_nonce', keyScheduleContext, resolved.aead?.nonceLen ?? 0),
    exporterSecret: labeledExpand(suite, kdf, secret, 'exp', keyScheduleContext, kdf.hashFn.outputLen),
  };
}

// ------------------------------------------------------------ AEAD plumbing --

function aeadSeal(aead: AeadDef | null, key: Uint8Array, nonce: Uint8Array, pt: Uint8Array, aad: Uint8Array): { ciphertext: Uint8Array; tag: Uint8Array } {
  if (aead === null) throw new Error('hpke: the Export-Only AEAD cannot seal or open');
  return aead.seal(key, nonce, pt, aad);
}

function aeadOpen(aead: AeadDef | null, key: Uint8Array, nonce: Uint8Array, ct: Uint8Array, tag: Uint8Array, aad: Uint8Array): Uint8Array {
  if (aead === null) throw new Error('hpke: the Export-Only AEAD cannot seal or open');
  return aead.open(key, nonce, ct, tag, aad);
}

// ---------------------------------------------------------------- contexts --

/** Compute the per-sequence nonce: base_nonce ⊕ I2OSP(seq, Nn). */
function sequenceNonce(baseNonce: Uint8Array, seq: bigint, nonceLen: number): Uint8Array {
  if (seq < 0n || seq >= 2n ** BigInt(8 * nonceLen)) {
    throw new Error(`hpke: sequence number ${seq} exhausted the nonce space`);
  }
  const seqBytes = new Uint8Array(nonceLen);
  let v = seq;
  for (let i = nonceLen - 1; i >= 0; i--) {
    seqBytes[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  return xorBytes(baseNonce, seqBytes);
}

export interface SenderContext {
  /** Encrypt the next message under the running sequence number. */
  seal(plaintext: Uint8Array, aad?: Uint8Array): { ciphertext: Uint8Array; tag: Uint8Array };
  /** RFC 9180 §5.3 Secret Export. */
  export(exporterContext: Uint8Array, length: number): Uint8Array;
}

export interface ReceiverContext {
  /** Verify and decrypt the next message under the running sequence number. */
  open(ciphertext: Uint8Array, tag: Uint8Array, aad?: Uint8Array): Uint8Array;
  /** RFC 9180 §5.3 Secret Export. */
  export(exporterContext: Uint8Array, length: number): Uint8Array;
}

// --------------------------------------------------------------------- API --

export interface HpkeSealed {
  enc: Uint8Array;
  ciphertext: Uint8Array;
  tag: Uint8Array;
}

/** One-shot encryption (RFC 9180 §5.1.1): fresh ephemeral unless `skEm` is
 * supplied for deterministic vector reproduction. */
export function hpkeSeal(
  params: HpkeParams,
  pkRm: Uint8Array,
  plaintext: Uint8Array,
  aad: Uint8Array = new Uint8Array(0),
  skEm?: Uint8Array,
  skSm?: Uint8Array,
): HpkeSealed {
  const session = newSenderContext(params, pkRm, skEm, skSm);
  const sealed = session.context.seal(plaintext, aad);
  return { enc: session.enc, ciphertext: sealed.ciphertext, tag: sealed.tag };
}

/** One-shot decryption (RFC 9180 §5.1.1). */
export function hpkeOpen(
  params: HpkeParams,
  enc: Uint8Array,
  skRm: Uint8Array,
  ciphertext: Uint8Array,
  tag: Uint8Array,
  aad: Uint8Array = new Uint8Array(0),
  pkSm?: Uint8Array,
): Uint8Array {
  return newReceiverContext(params, enc, skRm, pkSm).open(ciphertext, tag, aad);
}

export interface SenderSession {
  enc: Uint8Array;
  context: SenderContext;
}

/** RFC 9180 §5.1.2 SetupS: a sender context that seals multiple messages
 * under running sequence numbers. The auth sender key comes from
 * `params.skSm` (or the `skSm` override, used for deterministic vectors). */
export function newSenderContext(params: HpkeParams, pkRm: Uint8Array, skEm?: Uint8Array, skSm?: Uint8Array): SenderSession {
  const resolved = resolveParams(params);
  const auth = resolved.mode === MODE_AUTH || resolved.mode === MODE_AUTH_PSK;
  const senderSk = skSm ?? params.skSm;
  if (auth && senderSk === undefined) {
    throw new Error('hpke: auth modes require the sender secret key skSm on the sender side');
  }
  const { sharedSecret, enc } = encap(resolved.kdfId, pkRm, skEm, auth ? senderSk : undefined);
  const suite = suiteIdFull(resolved.kemId, params.kdfId, params.aeadId);
  const schedule = keySchedule(suite, resolved, sharedSecret, resolved.info);
  let seq = 0n;
  const nonceLen = schedule.baseNonce.length;
  return {
    enc,
    context: {
      seal(plaintext: Uint8Array, aad: Uint8Array = new Uint8Array(0)) {
        const nonce = sequenceNonce(schedule.baseNonce, seq, nonceLen);
        seq += 1n;
        return aeadSeal(resolved.aead, schedule.key, nonce, plaintext, aad);
      },
      export(exporterContext: Uint8Array, length: number) {
        return labeledExpand(suite, resolved.kdfId, schedule.exporterSecret, 'sec', exporterContext, length);
      },
    },
  };
}

/** RFC 9180 §5.1.3 SetupR: a receiver context matching a sender session.
 * The auth sender identity comes from `params.pkSm` (or the `pkSm`
 * override). */
export function newReceiverContext(params: HpkeParams, enc: Uint8Array, skRm: Uint8Array, pkSm?: Uint8Array): ReceiverContext {
  const resolved = resolveParams(params);
  const auth = resolved.mode === MODE_AUTH || resolved.mode === MODE_AUTH_PSK;
  const senderPk = pkSm ?? params.pkSm;
  if (auth && senderPk === undefined) {
    throw new Error('hpke: auth modes require the sender public key pkSm on the receiver side');
  }
  const sharedSecret = decap(resolved.kdfId, enc, skRm, auth ? senderPk : undefined);
  const suite = suiteIdFull(resolved.kemId, params.kdfId, params.aeadId);
  const schedule = keySchedule(suite, resolved, sharedSecret, resolved.info);
  let seq = 0n;
  const nonceLen = schedule.baseNonce.length;
  return {
    open(ciphertext: Uint8Array, tag: Uint8Array, aad: Uint8Array = new Uint8Array(0)) {
      const nonce = sequenceNonce(schedule.baseNonce, seq, nonceLen);
      seq += 1n;
      return aeadOpen(resolved.aead, schedule.key, nonce, ciphertext, tag, aad);
    },
    export(exporterContext: Uint8Array, length: number) {
      return labeledExpand(suite, resolved.kdfId, schedule.exporterSecret, 'sec', exporterContext, length);
    },
  };
}
