// ChaCha20 stream cipher (RFC 8439 §2.3–2.4) — owned implementation, a
// line-for-line twin of the Dart package's lib/src/chacha20.dart. State
// words are kept unsigned throughout (>>>0 after every add), rotation is
// the standard 32-bit barrel shift.
//
// Pinned by vectors/chacha20poly1305/rfc8439.json (§2.3.2 block function,
// §2.4.2 cipher) in both language twins.

import { abytes } from '@winlinaung/post-quantum';

const MASK32 = 0xffffffff;

function rotl(v: number, n: number): number {
  return ((v << n) | (v >>> (32 - n))) >>> 0;
}

function add32(a: number, b: number): number {
  return (a + b) >>> 0;
}

/** Little-endian 32-bit word read. */
function readLe32(bytes: Uint8Array, offset: number): number {
  return (
    (bytes[offset]! |
      (bytes[offset + 1]! << 8) |
      (bytes[offset + 2]! << 16) |
      (bytes[offset + 3]! << 24)) >>>
    0
  );
}

function quarterRound(s: number[], a: number, b: number, c: number, d: number): void {
  s[a] = add32(s[a]!, s[b]!);
  s[d] = rotl(s[d]! ^ s[a]!, 16);
  s[c] = add32(s[c]!, s[d]!);
  s[b] = rotl(s[b]! ^ s[c]!, 12);
  s[a] = add32(s[a]!, s[b]!);
  s[d] = rotl(s[d]! ^ s[a]!, 8);
  s[c] = add32(s[c]!, s[d]!);
  s[b] = rotl(s[b]! ^ s[c]!, 7);
}

/** The ChaCha20 block function (RFC 8439 §2.3): 64 keystream bytes for a
 * 32-byte key, 32-bit block counter, and 12-byte nonce. */
export function chacha20Block(key: Uint8Array, counter: number, nonce: Uint8Array): Uint8Array {
  abytes(key, 32, 'key');
  abytes(nonce, 12, 'nonce');
  if (!Number.isInteger(counter) || counter < 0 || counter > MASK32) {
    throw new Error(`chacha20: counter ${counter} outside 32-bit range`);
  }
  const state = [
    0x61707865, 0x3320646e, 0x79622d32, 0x6b206574,
    readLe32(key, 0), readLe32(key, 4), readLe32(key, 8), readLe32(key, 12),
    readLe32(key, 16), readLe32(key, 20), readLe32(key, 24), readLe32(key, 28),
    counter,
    readLe32(nonce, 0), readLe32(nonce, 4), readLe32(nonce, 8),
  ];
  const working = state.slice();
  for (let i = 0; i < 10; i++) {
    // Column rounds.
    quarterRound(working, 0, 4, 8, 12);
    quarterRound(working, 1, 5, 9, 13);
    quarterRound(working, 2, 6, 10, 14);
    quarterRound(working, 3, 7, 11, 15);
    // Diagonal rounds.
    quarterRound(working, 0, 5, 10, 15);
    quarterRound(working, 1, 6, 11, 12);
    quarterRound(working, 2, 7, 8, 13);
    quarterRound(working, 3, 4, 9, 14);
  }
  const out = new Uint8Array(64);
  for (let i = 0; i < 16; i++) {
    const word = add32(working[i]!, state[i]!);
    out[4 * i] = word & 0xff;
    out[4 * i + 1] = (word >>> 8) & 0xff;
    out[4 * i + 2] = (word >>> 16) & 0xff;
    out[4 * i + 3] = (word >>> 24) & 0xff;
  }
  return out;
}

/** ChaCha20 XOR of `data` (RFC 8439 §2.4): the keystream built from
 * successive block-function outputs, starting at `initialCounter`. */
export function chacha20(
  key: Uint8Array,
  initialCounter: number,
  nonce: Uint8Array,
  data: Uint8Array,
): Uint8Array {
  abytes(key, 32, 'key');
  abytes(nonce, 12, 'nonce');
  // 32-bit counter with room for the RFC's initial counter: reject data that
  // would run the counter past 2^32-1 instead of silently wrapping.
  const maxLen = (MASK32 - initialCounter + 1) * 64;
  if (data.length > maxLen) {
    throw new Error(`chacha20: ${data.length} bytes exceed the 32-bit counter capacity`);
  }
  const out = new Uint8Array(data.length);
  let counter = initialCounter;
  for (let offset = 0; offset < data.length; offset += 64, counter++) {
    const block = chacha20Block(key, counter, nonce);
    const take = Math.min(64, data.length - offset);
    for (let i = 0; i < take; i++) {
      out[offset + i] = data[offset + i]! ^ block[i]!;
    }
  }
  return out;
}
