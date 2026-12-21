// AES-GCM (NIST SP 800-38D, as registered by RFC 9180 for aead_id 1 and 2)
// — owned implementation, a line-for-line twin of the Dart package's
// lib/src/gcm.dart. 96-bit IVs only (HPKE, RFC 5116) and 128-bit tags only;
// the strict lengths are part of the API contract, matching RFC 9180 §8.3's
// single-size guarantees. Tag verification is constant-time and always runs
// before any decryption.
//
// Pinned by vectors/aes-gcm/aes_ecb_blocks.json (raw cipher differential)
// and the Wycheproof AES-GCM suite in both language twins.

import { aesEncryptBlock } from './aes.js';
import { bytesEqual, concatBytes } from './utils.js';

const BLOCK_LEN = 16;
const NONCE_LEN = 12;
const TAG_LEN = 16;

function checkKey(key: Uint8Array): void {
  if (key.length !== 16 && key.length !== 24 && key.length !== 32) {
    throw new Error(`aes-gcm: key must be 16, 24, or 32 bytes, got ${key.length}`);
  }
}

function xorBlock(a: Uint8Array, b: Uint8Array): Uint8Array {
  const out = new Uint8Array(a.length);
  for (let i = 0; i < a.length; i++) {
    out[i] = a[i]! ^ b[i]!;
  }
  return out;
}

/** GF(2^128) multiplication, NIST SP 800-38D algorithm 1: reduce X·Y where
 * X's bits are consumed MSB-first and Y doubles (shifting right toward the
 * implicit x^127 term, folding into R = 0xe1 || 0^120). */
function gf128Mul(x: Uint8Array, y: Uint8Array): Uint8Array {
  const z = new Uint8Array(BLOCK_LEN);
  const v = Uint8Array.from(y);
  for (let i = 0; i < 128; i++) {
    if ((x[i >> 3]! >> (7 - (i & 7))) & 1) {
      for (let j = 0; j < BLOCK_LEN; j++) z[j] = z[j]! ^ v[j]!;
    }
    const lsb = v[15]! & 1;
    for (let j = BLOCK_LEN - 1; j > 0; j--) {
      v[j] = ((v[j]! >>> 1) | (v[j - 1]! << 7)) & 0xff;
    }
    v[0] = v[0]! >>> 1;
    if (lsb) v[0] ^= 0xe1;
  }
  return z;
}

function writeBe64(out: Uint8Array, offset: number, value: number): void {
  for (let i = 7; i >= 0; i--) {
    out[offset + i] = value & 0xff;
    value = Math.floor(value / 256);
  }
}

/** GHASH over the padded AAD/ciphertext plus the SP 800-38D length block. */
function ghash(h: Uint8Array, aad: Uint8Array, ciphertext: Uint8Array): Uint8Array {
  let y: Uint8Array<ArrayBufferLike> = new Uint8Array(BLOCK_LEN);
  const absorb = (data: Uint8Array): void => {
    for (let offset = 0; offset < data.length; offset += BLOCK_LEN) {
      const block = new Uint8Array(BLOCK_LEN);
      const take = Math.min(BLOCK_LEN, data.length - offset);
      block.set(data.subarray(offset, offset + take));
      y = gf128Mul(xorBlock(y, block), h);
    }
  };
  absorb(aad);
  absorb(ciphertext);
  const lenBlock = new Uint8Array(BLOCK_LEN);
  writeBe64(lenBlock, 0, aad.length * 8);
  writeBe64(lenBlock, 8, ciphertext.length * 8);
  return gf128Mul(xorBlock(y, lenBlock), h);
}

/** inc32 (SP 800-38D §6.5): increment the last 32 bits, big-endian, wrapping
 * without carry into the IV part. */
function inc32(counterBlock: Uint8Array): void {
  for (let i = 15; i >= 12; i--) {
    if (counterBlock[i]! !== 0xff) {
      counterBlock[i] = counterBlock[i]! + 1;
      return;
    }
    counterBlock[i] = 0;
  }
}

function counterBlock0(nonce: Uint8Array): Uint8Array {
  return concatBytes(nonce, new Uint8Array([0, 0, 0, 1]));
}

/** CTR keystream application starting at inc32(J0). */
function gctr(key: Uint8Array, j0: Uint8Array, data: Uint8Array): Uint8Array {
  const out = new Uint8Array(data.length);
  const cb = Uint8Array.from(j0);
  for (let offset = 0; offset < data.length; offset += BLOCK_LEN) {
    inc32(cb);
    const keystream = aesEncryptBlock(key, cb);
    const take = Math.min(BLOCK_LEN, data.length - offset);
    for (let i = 0; i < take; i++) {
      out[offset + i] = data[offset + i]! ^ keystream[i]!;
    }
  }
  return out;
}

function computeTag(key: Uint8Array, j0: Uint8Array, h: Uint8Array, aad: Uint8Array, ciphertext: Uint8Array): Uint8Array {
  return xorBlock(aesEncryptBlock(key, j0), ghash(h, aad, ciphertext));
}

export interface AesGcmSealed {
  ciphertext: Uint8Array;
  tag: Uint8Array;
}

/** Encrypt and authenticate (SP 800-38D §7.1). 96-bit nonce, 16-byte tag. */
export function aesGcmSeal(
  key: Uint8Array,
  nonce: Uint8Array,
  plaintext: Uint8Array,
  aad: Uint8Array = new Uint8Array(0),
): AesGcmSealed {
  checkKey(key);
  if (nonce.length !== NONCE_LEN) {
    throw new Error(`aes-gcm: nonce must be ${NONCE_LEN} bytes (96 bits), got ${nonce.length}`);
  }
  const h = aesEncryptBlock(key, new Uint8Array(BLOCK_LEN));
  const j0 = counterBlock0(nonce);
  const ciphertext = gctr(key, j0, plaintext);
  const tag = computeTag(key, j0, h, aad, ciphertext);
  return { ciphertext, tag };
}

/** Verify the tag and decrypt (SP 800-38D §7.1). Verification is the gate:
 * nothing decrypts until the tag matches. */
export function aesGcmOpen(
  key: Uint8Array,
  nonce: Uint8Array,
  ciphertext: Uint8Array,
  tag: Uint8Array,
  aad: Uint8Array = new Uint8Array(0),
): Uint8Array {
  checkKey(key);
  if (nonce.length !== NONCE_LEN) {
    throw new Error(`aes-gcm: nonce must be ${NONCE_LEN} bytes (96 bits), got ${nonce.length}`);
  }
  if (tag.length !== TAG_LEN) {
    throw new Error(`aes-gcm: tag must be ${TAG_LEN} bytes, got ${tag.length}`);
  }
  const h = aesEncryptBlock(key, new Uint8Array(BLOCK_LEN));
  const j0 = counterBlock0(nonce);
  const expected = computeTag(key, j0, h, aad, ciphertext);
  if (!bytesEqual(expected, tag)) {
    throw new Error('aes-gcm: tag verification failed');
  }
  return gctr(key, j0, ciphertext);
}
