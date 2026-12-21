// HKDF (RFC 5869) — the extract-then-expand key derivation that RFC 9180's
// KDFs (§4) are defined over. HPKE v0.1.0 covers the X25519 suites, all of
// which use HKDF-SHA256.
//
// Pinned by vectors/hkdf/rfc5869.json (RFC 5869 Appendix A) in both language
// twins, and end-to-end by the RFC 9180 suite vectors once the HPKE core
// builds on it.

import { hmac, type Sha2HashFn, sha256 } from '@winlinaung/post-quantum';

/** HKDF-Extract (RFC 5869 §2.2): PRK = HMAC-Hash(salt, IKM). An empty salt
 * is replaced by HashLen zero bytes — the RFC's "not provided" rule. */
export function hkdfExtract(
  hashFn: Sha2HashFn = sha256,
  salt: Uint8Array,
  ikm: Uint8Array,
): Uint8Array {
  const effectiveSalt = salt.length === 0 ? new Uint8Array(hashFn.outputLen) : salt;
  return hmac(hashFn, effectiveSalt, ikm);
}

/** HKDF-Expand (RFC 5869 §2.3): the first `length` bytes of the HMAC chain
 * T(i) = HMAC-Hash(PRK, T(i-1) || info || byte(i)). Throws when `length`
 * exceeds the RFC's 255 * HashLen cap. */
export function hkdfExpand(
  hashFn: Sha2HashFn,
  prk: Uint8Array,
  info: Uint8Array,
  length: number,
): Uint8Array {
  const hashLen = hashFn.outputLen;
  if (length < 0) throw new Error(`hkdf: negative output length ${length}`);
  if (length > 255 * hashLen) {
    throw new Error(`hkdf: output length ${length} exceeds 255 * ${hashLen}`);
  }
  const okm = new Uint8Array(length);
  let t: Uint8Array<ArrayBufferLike> = new Uint8Array(0);
  let filled = 0;
  for (let i = 1; filled < length; i++) {
    t = hmac(hashFn, prk, t, info, new Uint8Array([i]));
    const remaining = length - filled;
    const take = Math.min(remaining, hashLen);
    okm.set(t.subarray(0, take), filled);
    filled += take;
  }
  return okm;
}
