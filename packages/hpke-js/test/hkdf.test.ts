// RFC 5869 Appendix A test cases for HKDF-SHA256 (A.1–A.3; the RFC's SHA-1
// cases A.4–A.7 don't apply — HPKE registers no SHA-1 KDF). The RFC 9180
// suite vectors additionally pin the labeled wrappers end-to-end once the
// HPKE core builds on this rung.
//
// Belt-and-braces: the A.1–A.3 cases are additionally asserted against
// node:crypto's independent HKDF so the implementation is pinned to a second
// implementation, not just to the vectors.

import { readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { hkdfSync as nodeHkdfSync, createHmac } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { hkdfExtract, hkdfExpand } from '../src/hkdf.js';
import { bytesToHex, hexToBytes } from '../src/utils.js';
import { sha256 } from '@winlinaung/post-quantum';

const VECTORS = resolve(import.meta.dirname, '../../../vectors/hkdf');
const file = join(VECTORS, 'rfc5869.json');
const all: Record<string, unknown>[] = JSON.parse(readFileSync(file, 'utf8'));
const sha256Cases = all.filter((c) => c.Hash === 'SHA-256');

describe('RFC 5869 vector file', () => {
  it('contains the three SHA-256 cases', () => {
    expect(all).not.toHaveLength(0);
    expect(sha256Cases.map((c) => c.name)).toEqual([
      'Test Case 1',
      'Test Case 2',
      'Test Case 3',
    ]);
  });
});

describe('RFC 5869 SHA-256 cases', () => {
  for (const c of sha256Cases) {
    it(`${c.name}: PRK and OKM`, () => {
      const ikm = hexToBytes(c.IKM as string);
      const salt = hexToBytes(c.salt as string);
      const info = hexToBytes(c.info as string);
      const l = c.L as number;

      const prk = hkdfExtract(sha256, salt, ikm);
      expect(bytesToHex(prk), `${c.name} PRK`).toBe(c.PRK as string);

      const okm = hkdfExpand(sha256, prk, info, l);
      expect(bytesToHex(okm), `${c.name} OKM`).toBe(c.OKM as string);

      // Differential vs node:crypto on the same input.
      const nodeOut = new Uint8Array(
        nodeHkdfSync('sha256', ikm, salt, info, l),
      );
      expect(bytesToHex(nodeOut), `${c.name} OKM vs node:crypto`).toBe(
        c.OKM as string,
      );
    });
  }
});

describe('RFC 5869 rules', () => {
  it('TC3: empty salt behaves exactly as the RFC zero-filled salt', () => {
    const ikm = hexToBytes(sha256Cases[2]!.IKM as string);
    expect(bytesToHex(hkdfExtract(sha256, new Uint8Array(0), ikm))).toBe(
      sha256Cases[2]!.PRK as string,
    );
    expect(bytesToHex(hkdfExtract(sha256, new Uint8Array(32), ikm))).toBe(
      sha256Cases[2]!.PRK as string,
    );
  });

  it('TC3: empty info is equivalent to absent info', () => {
    const c = sha256Cases[2]!;
    const prk = hkdfExtract(sha256, hexToBytes(c.salt as string), hexToBytes(c.IKM as string));
    expect(bytesToHex(hkdfExpand(sha256, prk, new Uint8Array(0), 42))).toBe(
      c.OKM as string,
    );
  });

  it('expansion across many blocks matches the HMAC chain', () => {
    // Deterministic chain check with its own PRK: T(i) must feed T(i+1),
    // and the first 4080 bytes must not depend on the requested length.
    const prk = hkdfExtract(sha256, new Uint8Array(0), new Uint8Array([1, 2, 3]));
    const okm = hkdfExpand(sha256, prk, new Uint8Array([9, 9]), 8160);
    const expected = hkdfExpand(sha256, prk, new Uint8Array([9, 9]), 4080);
    expect(bytesToHex(okm.subarray(0, 4080))).toBe(bytesToHex(expected));
    expect(okm).toHaveLength(8160);
    // Differential vs node:crypto across 255 blocks.
    expect(
      bytesToHex(
        new Uint8Array(
          nodeHkdfSync('sha256', new Uint8Array([1, 2, 3]), new Uint8Array(0), new Uint8Array([9, 9]), 8160),
        ),
      ),
    ).toBe(bytesToHex(okm));
  });
});

describe('argument checks', () => {
  const prk = hkdfExtract(sha256, new Uint8Array([1]), new Uint8Array([2]));

  it('expand at exactly 255 * HashLen is allowed', () => {
    expect(hkdfExpand(sha256, prk, new Uint8Array(0), 255 * 32)).toHaveLength(255 * 32);
  });

  it('expand beyond 255 * HashLen throws', () => {
    expect(() => hkdfExpand(sha256, prk, new Uint8Array(0), 255 * 32 + 1)).toThrow();
  });

  it('negative length throws', () => {
    expect(() => hkdfExpand(sha256, prk, new Uint8Array(0), -1)).toThrow();
  });

  it('zero length yields empty OKM', () => {
    expect(hkdfExpand(sha256, prk, new Uint8Array(0), 0)).toHaveLength(0);
  });

  it('extract is exactly HMAC over the empty-salt zero fill', () => {
    // Cross-pin the zero-fill rule against node:crypto's HMAC directly.
    const prk = hkdfExtract(sha256, new Uint8Array(0), new Uint8Array([7]));
    const expected = createHmac('sha256', Buffer.alloc(32)).update(new Uint8Array([7])).digest();
    expect(bytesToHex(prk)).toBe(expected.toString('hex'));
  });
});
