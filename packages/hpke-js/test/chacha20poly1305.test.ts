// ChaCha20-Poly1305 gate: the owned RFC 8439 implementation against
//  - vectors/chacha20poly1305/rfc8439.json — the RFC's own vectors for all
//    four layers (§2.3.2 block function, §2.4.2 cipher + keystream, §2.5.2
//    Poly1305, §2.8.2 AEAD with OTK derivation), parsed from the RFC text
//    and self-checked at fetch time (keystream ⊕ pt = ct);
//  - Wycheproof chacha20_poly1305_test.json — 325 cases: 256 valid
//    (re-encrypt must round-trip byte-exact), 69 invalid (must throw; the
//    9 odd-IV cases throw on the strict 12-byte nonce check, the 60 tag
//    corruptions throw on verification, per-group ivSize/tagSize).
// The same files drive the Dart twin's suite, so a green run on both sides
// proves the fixtures agree with both implementations.

import { readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import { chacha20, chacha20Block } from '../src/chacha20.js';
import { poly1305 } from '../src/poly1305.js';
import { chacha20poly1305Open, chacha20poly1305Seal } from '../src/chacha20poly1305.js';
import { bytesToHex, hexToBytes, randomBytes } from '../src/utils.js';

const VECTORS = resolve(import.meta.dirname, '../../../vectors/chacha20poly1305');
const rfc = JSON.parse(readFileSync(join(VECTORS, 'rfc8439.json'), 'utf8'));

interface WycheCase {
  tcId: number;
  comment: string;
  key: string;
  iv: string;
  aad: string;
  msg: string;
  ct: string;
  tag: string;
  result: 'valid' | 'invalid';
}
const wyche = JSON.parse(readFileSync(join(VECTORS, 'chacha20_poly1305_test.json'), 'utf8')) as {
  testGroups: { ivSize: number; tests: WycheCase[] }[];
};

describe('RFC 8439 §2.3.2 block function', () => {
  it('matches the serialized block', () => {
    const v = rfc.chacha20Block;
    const out = chacha20Block(hexToBytes(v.key), v.counter, hexToBytes(v.nonce));
    expect(bytesToHex(out)).toBe(v.block);
  });
});

describe('RFC 8439 §2.4.2 cipher', () => {
  const v = rfc.chacha20;
  it('encrypts the Sunscreen plaintext', () => {
    const ct = chacha20(hexToBytes(v.key), v.counter, hexToBytes(v.nonce), hexToBytes(v.pt));
    expect(bytesToHex(ct)).toBe(v.ct);
  });

  it('keystream (all-zero input) matches the RFC keystream', () => {
    const ks = chacha20(hexToBytes(v.key), v.counter, hexToBytes(v.nonce), new Uint8Array(v.pt.length / 2));
    expect(bytesToHex(ks)).toBe(v.keystream);
  });

  it('decrypts back to the plaintext (symmetry of the stream XOR)', () => {
    const pt = chacha20(hexToBytes(v.key), v.counter, hexToBytes(v.nonce), hexToBytes(v.ct));
    expect(bytesToHex(pt)).toBe(v.pt);
  });
});

describe('RFC 8439 §2.5.2 Poly1305', () => {
  it('matches the tag for the 34-byte message', () => {
    const v = rfc.poly1305;
    const tag = poly1305(hexToBytes(v.key), hexToBytes(v.msg));
    expect(bytesToHex(tag)).toBe(v.tag);
  });
});

describe('RFC 8439 §2.8.2 AEAD', () => {
  const v = rfc.aead;
  it('derives the one-time key at counter 0', () => {
    const otk = chacha20Block(hexToBytes(v.key), 0, hexToBytes(v.nonce)).subarray(0, 32);
    expect(bytesToHex(otk)).toBe(v.otk);
  });

  it('seals to the RFC ciphertext and tag', () => {
    const { ciphertext, tag } = chacha20poly1305Seal(
      hexToBytes(v.key),
      hexToBytes(v.nonce),
      hexToBytes(v.pt),
      hexToBytes(v.aad),
    );
    expect(bytesToHex(ciphertext)).toBe(v.ct);
    expect(bytesToHex(tag)).toBe(v.tag);
  });

  it('opens the RFC ciphertext back to the plaintext', () => {
    const pt = chacha20poly1305Open(
      hexToBytes(v.key),
      hexToBytes(v.nonce),
      hexToBytes(v.ct),
      hexToBytes(v.tag),
      hexToBytes(v.aad),
    );
    expect(bytesToHex(pt)).toBe(v.pt);
  });
});

describe('Wycheproof chacha20_poly1305_test.json', () => {
  const groups = wyche.testGroups;
  const cases = groups.flatMap((g) => g.tests);
  const ivOk = cases.filter((t) => hexToBytes(t.iv).length === 12);
  const ivBad = cases.filter((t) => hexToBytes(t.iv).length !== 12);

  it('covers 325 cases: 256 valid, 60 bad tags, 9 bad IV lengths', () => {
    expect(cases).toHaveLength(325);
    expect(ivOk.filter((t) => t.result === 'valid')).toHaveLength(256);
    expect(ivOk.filter((t) => t.result === 'invalid')).toHaveLength(60);
    expect(ivBad).toHaveLength(9);
  });

  for (const t of ivOk) {
    if (t.result === 'valid') {
      it(`tcId ${t.tcId} (${t.comment}): valid decrypt + re-encrypt`, () => {
        const key = hexToBytes(t.key);
        const iv = hexToBytes(t.iv);
        const pt = chacha20poly1305Open(key, iv, hexToBytes(t.ct), hexToBytes(t.tag), hexToBytes(t.aad));
        expect(bytesToHex(pt), 'decryption').toBe(t.msg);
        // Re-encryption must reproduce the exact ciphertext and tag.
        const sealed = chacha20poly1305Seal(key, iv, hexToBytes(t.msg), hexToBytes(t.aad));
        expect(bytesToHex(sealed.ciphertext), 'ciphertext').toBe(t.ct);
        expect(bytesToHex(sealed.tag), 'tag').toBe(t.tag);
      });
    } else {
      it(`tcId ${t.tcId} (${t.comment}): corrupted input must be rejected`, () => {
        expect(() =>
          chacha20poly1305Open(hexToBytes(t.key), hexToBytes(t.iv), hexToBytes(t.ct), hexToBytes(t.tag), hexToBytes(t.aad)),
        ).toThrow();
      });
    }
  }

  for (const t of ivBad) {
    it(`tcId ${t.tcId} (${t.comment}): ${t.iv.length * 4}-bit IV rejected by the 12-byte-nonce AEAD`, () => {
      expect(() =>
        chacha20poly1305Seal(hexToBytes(t.key), hexToBytes(t.iv), new Uint8Array(0), hexToBytes(t.aad)),
      ).toThrow();
    });
  }
});

describe('adversarial', () => {
  const key = hexToBytes(rfc.aead.key);
  const nonce = hexToBytes(rfc.aead.nonce);
  const aad = hexToBytes(rfc.aead.aad);
  const { ciphertext, tag } = chacha20poly1305Seal(key, nonce, hexToBytes(rfc.aead.pt), aad);

  it('every single flipped tag bit is rejected (16 bytes × 8 bits)', () => {
    let flips = 0;
    for (let i = 0; i < tag.length; i++) {
      for (let bit = 0; bit < 8; bit++) {
        const corrupted = tag.slice();
        corrupted[i] = corrupted[i]! ^ (1 << bit);
        expect(() => chacha20poly1305Open(key, nonce, ciphertext, corrupted, aad), `byte ${i} bit ${bit}`).toThrow();
        flips++;
      }
    }
    expect(flips).toBe(128);
  });

  it('wrong key is rejected', () => {
    expect(() => chacha20poly1305Open(randomBytes(32), nonce, ciphertext, tag, aad)).toThrow();
  });

  it('wrong nonce is rejected', () => {
    expect(() => chacha20poly1305Open(key, randomBytes(12), ciphertext, tag, aad)).toThrow();
  });

  it('wrong AAD is rejected', () => {
    expect(() => chacha20poly1305Open(key, nonce, ciphertext, tag, randomBytes(aad.length || 1))).toThrow();
  });

  it('missing AAD is rejected when AAD was present', () => {
    expect(() => chacha20poly1305Open(key, nonce, ciphertext, tag)).toThrow();
  });

  it('flipped ciphertext bit is rejected', () => {
    const corruptedCt = ciphertext.slice();
    corruptedCt[0] = corruptedCt[0]! ^ 0x80;
    expect(() => chacha20poly1305Open(key, nonce, corruptedCt, tag, aad)).toThrow();
  });

  it('truncated (15-byte) tag is rejected by length, not silently accepted', () => {
    expect(() => chacha20poly1305Open(key, nonce, ciphertext, tag.subarray(0, 15), aad)).toThrow();
  });
});

describe('fresh-entropy roundtrips', () => {
  it('seal/open round-trips at block-edge lengths', () => {
    const ptSizes = [0, 1, 15, 16, 17, 63, 64, 65, 127, 128, 129, 255, 256, 257];
    const aadSizes = [0, 1, 15, 16, 17, 32];
    for (const ptSize of ptSizes) {
      for (const aadSize of aadSizes) {
        const key = randomBytes(32);
        const nonce = randomBytes(12);
        const pt = randomBytes(ptSize);
        const aad = randomBytes(aadSize);
        const { ciphertext, tag } = chacha20poly1305Seal(key, nonce, pt, aad);
        expect(ciphertext).toHaveLength(ptSize);
        expect(tag).toHaveLength(16);
        expect(bytesToHex(chacha20poly1305Open(key, nonce, ciphertext, tag, aad)), `pt ${ptSize} aad ${aadSize}`).toBe(
          bytesToHex(pt),
        );
      }
    }
  });

  it('the same key+nonce never reuses the Poly1305 OTK across counters', () => {
    // Encryption starts at counter 1, OTK at 0 — the RFC split. Sanity-check
    // that the OTK differs from the first keystream block's first 32 bytes.
    const key = randomBytes(32);
    const nonce = randomBytes(12);
    const otk = chacha20Block(key, 0, nonce).subarray(0, 32);
    const firstEncryptBlock = chacha20Block(key, 1, nonce);
    expect(bytesToHex(otk)).not.toBe(bytesToHex(firstEncryptBlock.subarray(0, 32)));
  });
});
