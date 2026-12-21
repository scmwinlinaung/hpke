// AEAD_CHACHA20_POLY1305 (RFC 8439 §2.8, as registered by RFC 9180) —
// owned implementation, a line-for-line twin of the Dart package's
// lib/src/chacha20poly1305.dart. Encryption uses ChaCha20 with block
// counter starting at 1 (counter 0 derives the Poly1305 one-time key);
// the MAC input is the RFC 8439 construction: aad || pad16 || ct || pad16
// || LE64(len(aad)) || LE64(len(ct)).
//
// Pinned by vectors/chacha20poly1305/rfc8439.json (§2.8.2 AEAD vector) and
// the Wycheproof ChaCha20-Poly1305 suite in both language twins.

import { abytes } from '@winlinaung/post-quantum';
import { chacha20, chacha20Block } from './chacha20.js';
import { poly1305 } from './poly1305.js';
import { bytesEqual, concatBytes } from './utils.js';

const NONCE_LEN = 12;
const TAG_LEN = 16;

function pad16(length: number): Uint8Array {
  const rem = length % 16;
  return rem === 0 ? new Uint8Array(0) : new Uint8Array(16 - rem);
}

function le64(n: number): Uint8Array {
  const out = new Uint8Array(8);
  let v = n;
  for (let i = 0; i < 8; i++) {
    out[i] = v & 0xff;
    v = Math.floor(v / 256);
  }
  return out;
}

function macData(aad: Uint8Array, ciphertext: Uint8Array): Uint8Array {
  return concatBytes(aad, pad16(aad.length), ciphertext, pad16(ciphertext.length), le64(aad.length), le64(ciphertext.length));
}

/** One-time Poly1305 key: the first 32 keystream bytes at counter 0. */
function oneTimeKey(key: Uint8Array, nonce: Uint8Array): Uint8Array {
  return chacha20Block(key, 0, nonce).subarray(0, 32);
}

export interface ChaCha20Poly1305Sealed {
  ciphertext: Uint8Array;
  tag: Uint8Array;
}

/** Encrypt and authenticate (RFC 8439 §2.8). Returns the ciphertext and the
 * 16-byte Poly1305 tag. */
export function chacha20poly1305Seal(
  key: Uint8Array,
  nonce: Uint8Array,
  plaintext: Uint8Array,
  aad: Uint8Array = new Uint8Array(0),
): ChaCha20Poly1305Sealed {
  abytes(key, 32, 'key');
  abytes(nonce, NONCE_LEN, 'nonce');
  const ciphertext = chacha20(key, 1, nonce, plaintext);
  const tag = poly1305(oneTimeKey(key, nonce), macData(aad, ciphertext));
  return { ciphertext, tag };
}

/** Verify the tag and decrypt. Throws on any tag/nonce/key mismatch —
 * verification is the gate: nothing decrypts until the tag matches. */
export function chacha20poly1305Open(
  key: Uint8Array,
  nonce: Uint8Array,
  ciphertext: Uint8Array,
  tag: Uint8Array,
  aad: Uint8Array = new Uint8Array(0),
): Uint8Array {
  abytes(key, 32, 'key');
  abytes(nonce, NONCE_LEN, 'nonce');
  abytes(tag, TAG_LEN, 'tag');
  const expected = poly1305(oneTimeKey(key, nonce), macData(aad, ciphertext));
  if (!bytesEqual(expected, tag)) {
    throw new Error('chacha20poly1305: tag verification failed');
  }
  return chacha20(key, 1, nonce, ciphertext);
}
