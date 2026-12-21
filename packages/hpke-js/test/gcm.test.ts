// AES-GCM gate: the owned FIPS 197 / SP 800-38D implementation against
//  - vectors/aes-gcm/aes_ecb_blocks.json — the raw forward cipher, pinned by
//    the FIPS 197 C.1–C.3 worked examples (verified against OpenSSL at
//    fixture-generation time) plus 192 OpenSSL-backed random blocks across
//    all three key sizes. This isolates cipher-core bugs from GHASH bugs.
//  - Wycheproof aes_gcm_test.json — 316 cases: 116 valid 96-bit-IV/128-bit
//    tag cases (decrypt + re-encrypt byte-exact), 81 corrupted 96-bit cases
//    (must throw), 119 odd-IV cases (rejected by the strict 96-bit IV
//    contract HPKE/RFC 5116 requires).
// The same files drive the Dart twin's suite.

import { readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import { aesEncryptBlock } from '../src/aes.js';
import { aesGcmOpen, aesGcmSeal } from '../src/gcm.js';
import { bytesToHex, hexToBytes, randomBytes } from '../src/utils.js';

const VECTORS = resolve(import.meta.dirname, '../../../vectors/aes-gcm');

interface EcbCase {
  name: string;
  keySize: number;
  key: string;
  pt: string;
  ct: string;
}
const ecbCases: EcbCase[] = JSON.parse(readFileSync(join(VECTORS, 'aes_ecb_blocks.json'), 'utf8'));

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
const wyche = JSON.parse(readFileSync(join(VECTORS, 'aes_gcm_test.json'), 'utf8')) as {
  testGroups: { tests: WycheCase[] }[];
};

describe('FIPS 197 forward cipher (aes_ecb_blocks.json)', () => {
  it('covers C.1–C.3 plus 192 OpenSSL differentials', () => {
    expect(ecbCases).toHaveLength(195);
    expect(ecbCases.filter((c) => c.keySize === 128)).toHaveLength(65);
    expect(ecbCases.filter((c) => c.keySize === 192)).toHaveLength(65);
    expect(ecbCases.filter((c) => c.keySize === 256)).toHaveLength(65);
  });

  for (const c of ecbCases) {
    it(`${c.name}: block`, () => {
      const out = aesEncryptBlock(hexToBytes(c.key), hexToBytes(c.pt));
      expect(bytesToHex(out), c.name).toBe(c.ct);
    });
  }
});

describe('Wycheproof aes_gcm_test.json', () => {
  const cases = wyche.testGroups.flatMap((g) => g.tests);
  const iv12 = cases.filter((t) => hexToBytes(t.iv).length === 12);
  const ivOther = cases.filter((t) => hexToBytes(t.iv).length !== 12);

  it('covers 316 cases: 116 valid, 81 bad 96-bit, 119 odd-IV', () => {
    expect(cases).toHaveLength(316);
    expect(iv12.filter((t) => t.result === 'valid')).toHaveLength(116);
    expect(iv12.filter((t) => t.result === 'invalid')).toHaveLength(81);
    expect(ivOther).toHaveLength(119);
  });

  for (const t of iv12) {
    const key = hexToBytes(t.key);
    const iv = hexToBytes(t.iv);
    const aad = hexToBytes(t.aad);
    const ct = hexToBytes(t.ct);
    const tag = hexToBytes(t.tag);
    if (t.result === 'valid') {
      it(`tcId ${t.tcId} (${t.comment}): valid decrypt + re-encrypt`, () => {
        const pt = aesGcmOpen(key, iv, ct, tag, aad);
        expect(bytesToHex(pt), `tcId ${t.tcId} decryption`).toBe(t.msg);
        const sealed = aesGcmSeal(key, iv, hexToBytes(t.msg), aad);
        expect(bytesToHex(sealed.ciphertext), `tcId ${t.tcId} ciphertext`).toBe(t.ct);
        expect(bytesToHex(sealed.tag), `tcId ${t.tcId} tag`).toBe(t.tag);
      });
    } else {
      it(`tcId ${t.tcId} (${t.comment}): corrupted input must be rejected`, () => {
        expect(() => aesGcmOpen(key, iv, ct, tag, aad), `tcId ${t.tcId}`).toThrow();
      });
    }
  }

  for (const t of ivOther) {
    it(`tcId ${t.tcId} (${t.comment}): ${t.iv.length * 4}-bit IV rejected by the 96-bit contract`, () => {
      expect(() => aesGcmSeal(hexToBytes(t.key), hexToBytes(t.iv), new Uint8Array(0), hexToBytes(t.aad))).toThrow();
    });
  }
});

describe('adversarial', () => {
  const key = randomBytes(32); // HPKE aead_id 2 = AES-256-GCM
  const nonce = randomBytes(12);
  const aad = randomBytes(21);
  const pt = randomBytes(64);
  const { ciphertext, tag } = aesGcmSeal(key, nonce, pt, aad);

  it('every single flipped tag bit is rejected (16 bytes × 8 bits)', () => {
    let flips = 0;
    for (let i = 0; i < tag.length; i++) {
      for (let bit = 0; bit < 8; bit++) {
        const corrupted = tag.slice();
        corrupted[i] = corrupted[i]! ^ (1 << bit);
        expect(() => aesGcmOpen(key, nonce, ciphertext, corrupted, aad), `byte ${i} bit ${bit}`).toThrow();
        flips++;
      }
    }
    expect(flips).toBe(128);
  });

  it('wrong key is rejected', () => {
    expect(() => aesGcmOpen(randomBytes(32), nonce, ciphertext, tag, aad)).toThrow();
  });

  it('wrong nonce is rejected', () => {
    expect(() => aesGcmOpen(key, randomBytes(12), ciphertext, tag, aad)).toThrow();
  });

  it('wrong AAD is rejected', () => {
    expect(() => aesGcmOpen(key, nonce, ciphertext, tag, randomBytes(aad.length))).toThrow();
  });

  it('missing AAD is rejected when AAD was present', () => {
    expect(() => aesGcmOpen(key, nonce, ciphertext, tag)).toThrow();
  });

  it('flipped ciphertext bit is rejected', () => {
    const corruptedCt = ciphertext.slice();
    corruptedCt[0] = corruptedCt[0]! ^ 0x80;
    expect(() => aesGcmOpen(key, nonce, corruptedCt, tag, aad)).toThrow();
  });

  it('truncated (15-byte) tag is rejected by length', () => {
    expect(() => aesGcmOpen(key, nonce, ciphertext, tag.subarray(0, 15), aad)).toThrow();
  });

  it('AES-128 and AES-256 seal the same input differently (aead 1 vs 2)', () => {
    const k128 = randomBytes(16);
    const a = aesGcmSeal(k128, nonce, pt, aad);
    const b = aesGcmSeal(randomBytes(16), nonce, pt, aad);
    expect(bytesToHex(a.tag)).not.toBe(bytesToHex(b.tag));
    expect(bytesToHex(aesGcmOpen(k128, nonce, a.ciphertext, a.tag, aad))).toBe(bytesToHex(pt));
  });
});

describe('fresh-entropy roundtrips', () => {
  it('seal/open round-trips at block-edge lengths for all key sizes', () => {
    const keySizes = [16, 24, 32];
    const ptSizes = [0, 1, 15, 16, 17, 63, 64, 65, 127, 128, 129, 255, 256, 257];
    const aadSizes = [0, 1, 15, 16, 17, 32, 64];
    for (const keySize of keySizes) {
      for (const ptSize of ptSizes) {
        for (const aadSize of aadSizes) {
          const key = randomBytes(keySize);
          const nonce = randomBytes(12);
          const pt = randomBytes(ptSize);
          const aad = randomBytes(aadSize);
          const { ciphertext, tag } = aesGcmSeal(key, nonce, pt, aad);
          expect(ciphertext, `k${keySize} pt${ptSize} aad${aadSize}`).toHaveLength(ptSize);
          expect(tag).toHaveLength(16);
          expect(
            bytesToHex(aesGcmOpen(key, nonce, ciphertext, tag, aad)),
            `k${keySize} pt${ptSize} aad${aadSize}`,
          ).toBe(bytesToHex(pt));
        }
      }
    }
  });
});
