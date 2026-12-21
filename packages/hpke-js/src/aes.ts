// AES-128/192/256 block encryption (FIPS 197) — owned implementation, a
// line-for-line twin of the Dart package's lib/src/aes.dart. Only the
// forward cipher exists because GCM needs nothing else (CTR mode and the
// E(K, J0) tag mask are both encryptions).
//
// The S-box is generated at load time from the GF(2^8) inversion + affine
// transform definition instead of being transcribed as a 256-entry table:
// the derivation is checkable against FIPS 197 §3.3.1 line by line, and a
// transcription typo can never hide. Pinned by
// vectors/aes-gcm/aes_ecb_blocks.json (FIPS 197 C.1–C.3 + OpenSSL
// differentials) and the Wycheproof AES-GCM suite in both language twins.

const SBOX = buildSbox();

/** Multiplication in GF(2^8) modulo x^8 + x^4 + x^3 + x + 1 (0x11b). */
function gfMul(a: number, b: number): number {
  let p = 0;
  let aa = a;
  let bb = b;
  while (bb !== 0) {
    if (bb & 1) p ^= aa;
    const hi = aa & 0x80;
    aa = (aa << 1) & 0xff;
    if (hi) aa ^= 0x1b;
    bb >>= 1;
  }
  return p;
}

function rotl8(v: number, n: number): number {
  return ((v << n) | (v >> (8 - n))) & 0xff;
}

function buildSbox(): Uint8Array {
  // Multiplicative inverses by exhaustive search over the field: 65k GF
  // multiplications at load, in exchange for zero transcription risk.
  const inverse = new Uint8Array(256);
  for (let a = 1; a < 256; a++) {
    for (let b = 1; b < 256; b++) {
      if (gfMul(a, b) === 1) {
        inverse[a] = b;
        break;
      }
    }
  }
  const sbox = new Uint8Array(256);
  for (let i = 0; i < 256; i++) {
    const b = inverse[i]!;
    // FIPS 197 §3.3.1 affine transform over the inverse.
    sbox[i] = b ^ rotl8(b, 1) ^ rotl8(b, 2) ^ rotl8(b, 3) ^ rotl8(b, 4) ^ 0x63;
  }
  return sbox;
}

function xtime(a: number): number {
  return ((a << 1) ^ (a & 0x80 ? 0x1b : 0)) & 0xff;
}

/** Round constants by doubling in GF(2^8): rcon(n) = x^(n-1). */
function rcon(n: number): number {
  let v = 1;
  for (let i = 1; i < n; i++) v = xtime(v);
  return v;
}

/** FIPS 197 §5.2 key expansion: (Nr+1) 16-byte round keys. */
function expandKey(key: Uint8Array): Uint8Array {
  const nk = key.length / 4;
  if (nk !== 4 && nk !== 6 && nk !== 8) {
    throw new Error(`aes: key must be 16, 24, or 32 bytes, got ${key.length}`);
  }
  const nr = nk + 6;
  const words: number[][] = [];
  for (let i = 0; i < nk; i++) {
    words.push([key[4 * i]!, key[4 * i + 1]!, key[4 * i + 2]!, key[4 * i + 3]!]);
  }
  for (let i = nk; i < 4 * (nr + 1); i++) {
    let temp = words[i - 1]!.slice();
    if (i % nk === 0) {
      // RotWord then SubWord, then XOR the round constant into the leading byte.
      temp = [temp[1]!, temp[2]!, temp[3]!, temp[0]!].map((b) => SBOX[b]!);
      temp[0] = temp[0]! ^ rcon(i / nk);
    } else if (nk === 8 && i % 8 === 4) {
      temp = temp.map((b) => SBOX[b]!);
    }
    const prev = words[i - nk]!;
    words.push([0, 1, 2, 3].map((j) => temp[j]! ^ prev[j]!));
  }
  const out = new Uint8Array(16 * (nr + 1));
  words.forEach((word, i) => out.set(word, 4 * i));
  return out;
}

function addRoundKey(s: Uint8Array, roundKeys: Uint8Array, round: number): void {
  for (let i = 0; i < 16; i++) {
    s[i] = s[i]! ^ roundKeys[16 * round + i]!;
  }
}

function subBytes(s: Uint8Array): void {
  for (let i = 0; i < 16; i++) {
    s[i] = SBOX[s[i]!]!;
  }
}

// The state is column-major (FIPS 197 §3.4): row r is s[r], s[r+4], s[r+8],
// s[r+12]. ShiftRows cycles row r left by r.
function shiftRows(s: Uint8Array): void {
  let t = s[1]!;
  s[1] = s[5]!;
  s[5] = s[9]!;
  s[9] = s[13]!;
  s[13] = t;
  t = s[2]!;
  s[2] = s[10]!;
  s[10] = t;
  t = s[6]!;
  s[6] = s[14]!;
  s[14] = t;
  t = s[15]!;
  s[15] = s[11]!;
  s[11] = s[7]!;
  s[7] = s[3]!;
  s[3] = t;
}

function mixColumns(s: Uint8Array): void {
  for (let c = 0; c < 4; c++) {
    const o = 4 * c;
    const a0 = s[o]!;
    const a1 = s[o + 1]!;
    const a2 = s[o + 2]!;
    const a3 = s[o + 3]!;
    s[o] = xtime(a0) ^ xtime(a1) ^ a1 ^ a2 ^ a3;
    s[o + 1] = a0 ^ xtime(a1) ^ xtime(a2) ^ a2 ^ a3;
    s[o + 2] = a0 ^ a1 ^ xtime(a2) ^ xtime(a3) ^ a3;
    s[o + 3] = xtime(a0) ^ a0 ^ a1 ^ a2 ^ xtime(a3);
  }
}

/** The forward cipher (FIPS 197 §5.1): one 16-byte block under a 16/24/32
 * byte key. */
export function aesEncryptBlock(key: Uint8Array, block: Uint8Array): Uint8Array {
  if (key.length !== 16 && key.length !== 24 && key.length !== 32) {
    throw new Error(`aes: key must be 16, 24, or 32 bytes, got ${key.length}`);
  }
  if (block.length !== 16) {
    throw new Error(`aes: block must be 16 bytes, got ${block.length}`);
  }
  const roundKeys = expandKey(key);
  const nr = roundKeys.length / 16 - 1;
  const s = Uint8Array.from(block);
  addRoundKey(s, roundKeys, 0);
  for (let round = 1; round < nr; round++) {
    subBytes(s);
    shiftRows(s);
    mixColumns(s);
    addRoundKey(s, roundKeys, round);
  }
  subBytes(s);
  shiftRows(s);
  addRoundKey(s, roundKeys, nr);
  return s;
}
