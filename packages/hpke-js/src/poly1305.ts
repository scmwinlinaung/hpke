// Poly1305 one-time authenticator (RFC 8439 §2.5) — owned implementation,
// a line-for-line twin of the Dart package's lib/src/poly1305.dart. The
// arithmetic is written over BigInt in the natural 130-bit field instead of
// packed limbs: every step maps 1:1 onto the RFC's "Acc + Block, times r,
// modulo p" description, which is the property we want to audit for a
// security primitive.
//
// Pinned by vectors/chacha20poly1305/rfc8439.json (§2.5.2) and the
// Wycheproof ChaCha20-Poly1305 suite in both language twins.

import { abytes } from '@winlinaung/post-quantum';

const P = (1n << 130n) - 5n;
const CLAMP = 0x0ffffffc0ffffffc0ffffffc0fffffffn;

/** Little-endian BigInt read of bytes[from, to). */
function readLe(bytes: Uint8Array, from: number, to: number): bigint {
  let n = 0n;
  for (let i = to - 1; i >= from; i--) {
    n = (n << 8n) | BigInt(bytes[i]!);
  }
  return n;
}

/** Little-endian BigInt write into a fresh array of `length` bytes. */
function writeLe(n: bigint, length: number): Uint8Array {
  const out = new Uint8Array(length);
  let v = n;
  for (let i = 0; i < length; i++) {
    out[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  return out;
}

/** Poly1305 tag (16 bytes) of `msg` under a 32-byte one-time key. */
export function poly1305(key: Uint8Array, msg: Uint8Array): Uint8Array {
  abytes(key, 32, 'key');
  const r = readLe(key, 0, 16) & CLAMP;
  const s = readLe(key, 16, 32);
  let acc = 0n;
  for (let offset = 0; offset < msg.length; offset += 16) {
    const take = Math.min(16, msg.length - offset);
    // Each block is the little-endian message chunk with a 1 byte appended
    // (the RFC's "Block with 0x01 byte").
    const n = readLe(msg, offset, offset + take) | (1n << BigInt(8 * take));
    acc = ((acc + n) * r) % P;
  }
  return writeLe((acc + s) & ((1n << 128n) - 1n), 16);
}
