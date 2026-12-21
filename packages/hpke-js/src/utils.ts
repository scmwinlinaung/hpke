// Byte-level helpers shared by every algorithm. `randomBytes` is the single
// source of cryptographic randomness (WebCrypto's globalThis.crypto — Node ≥
// 19 exposes it natively, as do all browsers).

/** Cryptographically secure random bytes (randomized encapsulation, tests). */
export function randomBytes(length: number): Uint8Array {
  const out = new Uint8Array(length);
  globalThis.crypto.getRandomValues(out);
  return out;
}

/** Concatenates byte arrays into one array. */
export function concatBytes(...parts: Uint8Array[]): Uint8Array {
  const total = parts.reduce((n, p) => n + p.length, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
}

/** XORs two equally sized byte arrays into a new array. */
export function xorBytes(a: Uint8Array, b: Uint8Array): Uint8Array {
  if (a.length !== b.length) {
    throw new Error(`xorBytes: lengths differ (${a.length} != ${b.length})`);
  }
  const out = new Uint8Array(a.length);
  for (let i = 0; i < a.length; i++) {
    out[i] = a[i]! ^ b[i]!;
  }
  return out;
}

/** Best-effort secret wiping. JS cannot pin GC-managed arrays, so copies
 * made by the runtime may survive — see SECURITY.md for the honest limits. */
export function wipe(bytes: Uint8Array): void {
  bytes.fill(0);
}

/** Constant-time equality (no early exit on first differing byte). */
export function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a[i]! ^ b[i]!;
  }
  return diff === 0;
}

/** Big-endian fixed-width encoding (RFC 9180's I2OSP). */
export function i2osp(value: number, length: number): Uint8Array {
  if (!Number.isInteger(value) || value < 0) {
    throw new Error(`i2osp: invalid value ${value}`);
  }
  if (value >= 2 ** (8 * length)) {
    throw new Error(`i2osp: ${value} does not fit in ${length} byte(s)`);
  }
  const out = new Uint8Array(length);
  let v = value;
  for (let i = length - 1; i >= 0; i--) {
    out[i] = v & 0xff;
    v >>>= 8;
  }
  return out;
}

/** ASCII bytes of `s`. HPKE labels and suite-ID prefixes ("HPKE-v1", "KEM",
 * "AEAD", …) are ASCII by definition, so a non-ASCII label is a caller bug
 * and this throws loudly on it. */
export function asciiBytes(s: string): Uint8Array {
  const out = new Uint8Array(s.length);
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c > 0x7f) throw new Error(`asciiBytes: non-ASCII char at ${i}`);
    out[i] = c;
  }
  return out;
}

const HEX = '0123456789abcdef';

/** Hex encoding for tests, cross-check output, and debugging. */
export function bytesToHex(bytes: Uint8Array): string {
  let out = '';
  for (const b of bytes) {
    out += HEX[b >> 4]! + HEX[b & 15]!;
  }
  return out;
}

/** Hex decoding for tests and vector fixtures. */
export function hexToBytes(hex: string): Uint8Array {
  const clean = hex.replace(/[\s_]/g, '').toLowerCase();
  if (clean.length % 2 !== 0) throw new Error('hex string has odd length');
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    const hi = parseInt(clean[2 * i]!, 16);
    const lo = parseInt(clean[2 * i + 1]!, 16);
    if (Number.isNaN(hi) || Number.isNaN(lo)) {
      throw new Error(`hex string has non-hex char at index ${2 * i}`);
    }
    out[i] = (hi << 4) | lo;
  }
  return out;
}
