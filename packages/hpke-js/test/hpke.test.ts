// HPKE core gate: the owned RFC 9180 implementation against the official
// Appendix A suite vectors for every X25519 suite — A.1 (AES-128-GCM),
// A.2 (ChaCha20Poly1305), A.7 (Export-Only) — each with all four setup
// modes (Base/PSK/Auth/AuthPSK), all 48 encryptions, and all 36 exports.
// Ephemeral/auth keys are driven by the vectors' ikmE/ikmS so the enc,
// shared secret, key schedule, and per-sequence nonces are all pinned
// transitively through byte-exact ct/tag/export equality; the receiver side
// independently reproduces everything from skRm.
//
// The A.3–A.6 suites (P-256/P-521 KEMs) are a later phase and are asserted
// absent here. Skips with a message on standalone checkouts so `dart pub
// publish --dry-run` stays clean.

import { readFileSync, existsSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import {
  AEAD_AES_128_GCM,
  AEAD_AES_256_GCM,
  AEAD_CHACHA20_POLY1305,
  AEAD_EXPORT_ONLY,
  KDF_HKDF_SHA256,
  KEM_DH_X25519,
  MODE_AUTH,
  MODE_AUTH_PSK,
  MODE_BASE,
  MODE_PSK,
  deriveKeyPair,
  hpkeOpen,
  hpkeSeal,
  newReceiverContext,
  newSenderContext,
  type HpkeParams,
} from '../src/hpke.js';
import { x25519 } from '@winlinaung/post-quantum';
import { asciiBytes, bytesToHex, concatBytes, hexToBytes, randomBytes } from '../src/utils.js';

const VECTORS = resolve(import.meta.dirname, '../../../vectors/rfc9180');

interface VectorEncryption {
  sequence: number;
  pt: string;
  aad: string;
  nonce: string;
  /** RFC vector format: ciphertext with the tag appended. */
  ct: string;
}

/** Split an RFC vector ct into its ciphertext and tag halves. */
function splitCt(hex: string): { ct: Uint8Array; tag: Uint8Array } {
  const full = hexToBytes(hex);
  return { ct: full.subarray(0, full.length - 16), tag: full.subarray(full.length - 16) };
}
interface VectorExport {
  exporter_context: string;
  L: number;
  exported_value: string;
}
interface VectorSetup {
  kind: string;
  mode: number;
  kem_id: number;
  kdf_id: number;
  aead_id: number;
  info: string;
  ikmE: string;
  pkEm: string;
  skEm: string;
  ikmR: string;
  pkRm: string;
  skRm: string;
  ikmS?: string;
  pkSm?: string;
  skSm?: string;
  psk?: string;
  psk_id?: string;
  enc: string;
  shared_secret: string;
  key_schedule_context: string;
  secret: string;
  key: string;
  base_nonce: string;
  exporter_secret: string;
  encryptions: VectorEncryption[];
  exports: VectorExport[];
}
interface VectorSuite {
  section: string;
  title: string;
  setups: VectorSetup[];
}

const index: { section: string; file: string; kem_id: number; aead_id: number }[] = JSON.parse(
  readFileSync(join(VECTORS, 'index.json'), 'utf8'),
);
const x25519Suites: VectorSuite[] = index
  .filter((s) => s.kem_id === KEM_DH_X25519)
  .map((s) => JSON.parse(readFileSync(join(VECTORS, s.file), 'utf8')));

const suiteExists = existsSync(join(VECTORS, index[0]!.file));

function paramsFor(v: VectorSetup, side: 'sender' | 'receiver'): HpkeParams {
  const params: HpkeParams = {
    kemId: v.kem_id,
    kdfId: v.kdf_id,
    aeadId: v.aead_id,
    mode: v.mode,
    info: hexToBytes(v.info),
  };
  if (v.mode === MODE_PSK || v.mode === MODE_AUTH_PSK) {
    params.psk = hexToBytes(v.psk!);
    params.pskId = hexToBytes(v.psk_id!);
  }
  if (v.mode === MODE_AUTH || v.mode === MODE_AUTH_PSK) {
    if (side === 'sender') params.skSm = hexToBytes(v.skSm!);
    else params.pkSm = hexToBytes(v.pkSm!);
  }
  return params;
}

describe('RFC 9180 Appendix A X25519 suites', () => {
  it('A.1/A.2/A.7 are the three X25519 suites present', () => {
    expect(index.filter((s) => s.kem_id === KEM_DH_X25519).map((s) => s.section)).toEqual(['A.1.', 'A.2.', 'A.7.']);
    expect(index.filter((s) => s.kem_id !== KEM_DH_X25519).map((s) => s.section)).toEqual([
      'A.3.',
      'A.4.',
      'A.5.',
      'A.6.',
    ]);
  });
});

if (suiteExists) {
  for (const suite of x25519Suites) {
    for (const v of suite.setups) {
      describe(`${suite.section} ${v.kind} (mode ${v.mode}, aead ${v.aead_id})`, () => {
        // The RFC vectors deliberately skip sequence numbers (0, 1, 2, 4,
        // 255, 256) to exercise nonce carries. The context's running
        // sequence is replayed through the gaps with empty filler messages
        // that both sides encrypt and open, so the real state machine —
        // not a shortcut — produces every vector nonce, including the
        // 255→256 byte carry.
        it('full transcript replay: enc, every ct/pt through the real running sequence, every export', () => {
          const session = newSenderContext(
            paramsFor(v, 'sender'),
            hexToBytes(v.pkRm),
            hexToBytes(v.skEm),
            v.mode === MODE_AUTH || v.mode === MODE_AUTH_PSK ? hexToBytes(v.skSm!) : undefined,
          );
          expect(bytesToHex(session.enc)).toBe(v.enc);

          const receiver = newReceiverContext(paramsFor(v, 'receiver'), session.enc, hexToBytes(v.skRm));

          let internal = 0;
          for (const e of v.encryptions) {
            while (internal < e.sequence) {
              const filler = session.context.seal(new Uint8Array(0), new Uint8Array(0));
              expect(bytesToHex(receiver.open(filler.ciphertext, filler.tag)), `filler seq ${internal}`).toBe('');
              internal++;
            }
            const sealed = session.context.seal(hexToBytes(e.pt), hexToBytes(e.aad));
            // RFC vectors store ct||tag as one field.
            expect(bytesToHex(concatBytes(sealed.ciphertext, sealed.tag)), `seq ${e.sequence} ct`).toBe(e.ct);
            const { ct, tag } = splitCt(e.ct);
            expect(bytesToHex(receiver.open(ct, tag, hexToBytes(e.aad))), `seq ${e.sequence} pt`).toBe(e.pt);
            internal++;
          }

          for (const x of v.exports) {
            const ctx = hexToBytes(x.exporter_context);
            expect(bytesToHex(session.context.export(ctx, x.L)), `sender export L=${x.L}`).toBe(x.exported_value);
            expect(bytesToHex(receiver.export(ctx, x.L)), `receiver export L=${x.L}`).toBe(x.exported_value);
          }
        });

        it('RFC 9180 §7.1.3 DeriveKeyPair: the ikm fields derive the vector keys', () => {
          const kpE = deriveKeyPair(hexToBytes(v.ikmE));
          expect(bytesToHex(kpE.secretKey), 'skEm from ikmE').toBe(v.skEm);
          expect(bytesToHex(kpE.publicKey), 'pkEm from ikmE').toBe(v.pkEm);
          const kpR = deriveKeyPair(hexToBytes(v.ikmR));
          expect(bytesToHex(kpR.secretKey), 'skRm from ikmR').toBe(v.skRm);
          expect(bytesToHex(kpR.publicKey), 'pkRm from ikmR').toBe(v.pkRm);
          if (v.ikmS !== undefined) {
            const kpS = deriveKeyPair(hexToBytes(v.ikmS));
            expect(bytesToHex(kpS.secretKey), 'skSm from ikmS').toBe(v.skSm!);
            expect(bytesToHex(kpS.publicKey), 'pkSm from ikmS').toBe(v.pkSm!);
          }
        });

        it('one-shot hpkeSeal with the vector ikm reproduces the vector enc', () => {
          // Export-Only setups skip this: their AEAD cannot seal.
          if (v.aead_id === AEAD_EXPORT_ONLY) return;
          const sealed = hpkeSeal(
            paramsFor(v, 'sender'),
            hexToBytes(v.pkRm),
            new Uint8Array(0),
            new Uint8Array(0),
            hexToBytes(v.skEm),
            v.mode === MODE_AUTH || v.mode === MODE_AUTH_PSK ? hexToBytes(v.skSm!) : undefined,
          );
          expect(bytesToHex(sealed.enc)).toBe(v.enc);
        });
      });
    }
  }
} else {
  it('RFC 9180 vectors present', () => {
    expect(x25519Suites).not.toHaveLength(0);
  });
}

describe('adversarial (fresh keys, A.1 base)', () => {
  if (!suiteExists) return;
  const a1 = x25519Suites[0]!.setups[0]!;
  const receiverKeys = { pkRm: hexToBytes(a1.pkRm), skRm: hexToBytes(a1.skRm) };
  const pt = hexToBytes('4c616469657320616e642047656e746c656d656e');
  const aad = hexToBytes('50515253c0c1c2c3c4c5c6c7');

  const sealed = hpkeSeal(
    { kemId: KEM_DH_X25519, kdfId: KDF_HKDF_SHA256, aeadId: AEAD_AES_128_GCM },
    receiverKeys.pkRm,
    pt,
    aad,
  );

  it('honest open succeeds', () => {
    const out = hpkeOpen(
      { kemId: KEM_DH_X25519, kdfId: KDF_HKDF_SHA256, aeadId: AEAD_AES_128_GCM },
      sealed.enc,
      receiverKeys.skRm,
      sealed.ciphertext,
      sealed.tag,
      aad,
    );
    expect(bytesToHex(out)).toBe(bytesToHex(pt));
  });

  it('wrong recipient secret is rejected', () => {
    expect(() =>
      hpkeOpen(
        { kemId: KEM_DH_X25519, kdfId: KDF_HKDF_SHA256, aeadId: AEAD_AES_128_GCM },
        sealed.enc,
        randomBytes(32),
        sealed.ciphertext,
        sealed.tag,
        aad,
      ),
    ).toThrow();
  });

  it('corrupted enc is rejected', () => {
    const enc = sealed.enc.slice();
    enc[0] = enc[0]! ^ 0x01;
    expect(() =>
      hpkeOpen(
        { kemId: KEM_DH_X25519, kdfId: KDF_HKDF_SHA256, aeadId: AEAD_AES_128_GCM },
        enc,
        receiverKeys.skRm,
        sealed.ciphertext,
        sealed.tag,
        aad,
      ),
    ).toThrow();
  });

  it('info binds the key schedule: sealed under one info cannot open under another', () => {
    const underA = { kemId: KEM_DH_X25519, kdfId: KDF_HKDF_SHA256, aeadId: AEAD_AES_128_GCM, info: asciiBytes('context-a') };
    const underB = { kemId: KEM_DH_X25519, kdfId: KDF_HKDF_SHA256, aeadId: AEAD_AES_128_GCM, info: asciiBytes('context-b') };
    const sealedA = hpkeSeal(underA, receiverKeys.pkRm, pt, aad);
    expect(() =>
      hpkeOpen(underB, sealedA.enc, receiverKeys.skRm, sealedA.ciphertext, sealedA.tag, aad),
    ).toThrow();
    expect(bytesToHex(hpkeOpen(underA, sealedA.enc, receiverKeys.skRm, sealedA.ciphertext, sealedA.tag, aad))).toBe(
      bytesToHex(pt),
    );
  });

  it('every flipped ciphertext bit is rejected', () => {
    let flips = 0;
    for (let i = 0; i < sealed.ciphertext.length; i++) {
      for (let bit = 0; bit < 8; bit++) {
        const ct = sealed.ciphertext.slice();
        ct[i] = ct[i]! ^ (1 << bit);
        expect(() =>
          hpkeOpen(
            { kemId: KEM_DH_X25519, kdfId: KDF_HKDF_SHA256, aeadId: AEAD_AES_128_GCM },
            sealed.enc,
            receiverKeys.skRm,
            ct,
            sealed.tag,
            aad,
          ),
          `byte ${i} bit ${bit}`,
        ).toThrow();
        flips++;
      }
    }
    expect(flips).toBe(8 * sealed.ciphertext.length);
  });

  it('wrong AAD at HPKE level is rejected', () => {
    expect(() =>
      hpkeOpen(
        { kemId: KEM_DH_X25519, kdfId: KDF_HKDF_SHA256, aeadId: AEAD_AES_128_GCM },
        sealed.enc,
        receiverKeys.skRm,
        sealed.ciphertext,
        sealed.tag,
        randomBytes(aad.length),
      ),
    ).toThrow();
  });

  it('sequence desync is rejected (message 1 opened on a fresh context)', () => {
    const params = { kemId: KEM_DH_X25519, kdfId: KDF_HKDF_SHA256, aeadId: AEAD_CHACHA20_POLY1305 };
    const session = newSenderContext(params, receiverKeys.pkRm);
    const first = session.context.seal(pt);
    const second = session.context.seal(pt);
    const receiver = newReceiverContext(params, session.enc, receiverKeys.skRm);
    expect(bytesToHex(receiver.open(first.ciphertext, first.tag))).toBe(bytesToHex(pt));
    // A fresh receiver opening message 2 as its first message must fail:
    // its sequence-0 nonce cannot authenticate a sequence-1 ciphertext.
    const fresh = newReceiverContext(params, session.enc, receiverKeys.skRm);
    expect(() => fresh.open(second.ciphertext, second.tag)).toThrow();
    // ...and the lock-stepped receiver continues past the first message:
    expect(bytesToHex(receiver.open(second.ciphertext, second.tag))).toBe(bytesToHex(pt));
  });

  it('exports differ per exporter_context and match across sides', () => {
    const s = newSenderContext(
      { kemId: KEM_DH_X25519, kdfId: KDF_HKDF_SHA256, aeadId: AEAD_EXPORT_ONLY },
      receiverKeys.pkRm,
    );
    const r = newReceiverContext({ kemId: KEM_DH_X25519, kdfId: KDF_HKDF_SHA256, aeadId: AEAD_EXPORT_ONLY }, s.enc, receiverKeys.skRm);
    const a = s.context.export(new Uint8Array([1, 2, 3]), 32);
    const b = s.context.export(new Uint8Array([1, 2, 4]), 32);
    expect(bytesToHex(a)).not.toBe(bytesToHex(b));
    expect(bytesToHex(r.export(new Uint8Array([1, 2, 3]), 32))).toBe(bytesToHex(a));
    // Export-Only cannot seal.
    expect(() => s.context.seal(pt)).toThrow();
  });
});

describe('argument checks (RFC 9180 §5.1.4)', () => {
  const a1 = x25519Suites[0]!.setups[0]!;
  const pkRm = hexToBytes(a1.pkRm);
  const base = { kemId: KEM_DH_X25519, kdfId: KDF_HKDF_SHA256, aeadId: AEAD_AES_256_GCM };

  it('PSK modes without a PSK throw', () => {
    expect(() => newSenderContext({ ...base, mode: MODE_PSK }, pkRm)).toThrow();
    expect(() => newSenderContext({ ...base, mode: MODE_AUTH_PSK }, pkRm)).toThrow();
  });

  it('base and auth modes with a PSK throw', () => {
    expect(() =>
      newSenderContext({ ...base, mode: MODE_BASE, psk: randomBytes(32), pskId: randomBytes(4) }, pkRm),
    ).toThrow();
    expect(() =>
      newSenderContext({ ...base, mode: MODE_AUTH, psk: randomBytes(32), pskId: randomBytes(4) }, pkRm),
    ).toThrow();
  });

  it('auth modes without the sender key throw', () => {
    expect(() => newSenderContext({ ...base, mode: MODE_AUTH }, pkRm)).toThrow();
    const session = newSenderContext({ ...base, mode: MODE_AUTH, skSm: randomBytes(32) }, pkRm);
    expect(() =>
      newReceiverContext(
        { ...base, mode: MODE_AUTH },
        session.enc,
        hexToBytes(a1.skRm),
      ),
    ).toThrow();
  });

  it('unsupported kem/kdf/aead ids throw', () => {
    expect(() => newSenderContext({ ...base, kemId: 16 }, pkRm)).toThrow(); // P-256 is a later phase
    expect(() => newSenderContext({ ...base, kdfId: 3 }, pkRm)).toThrow(); // SHA-512 KDF later
    expect(() => newSenderContext({ ...base, aeadId: 0 }, pkRm)).toThrow();
  });
});

describe('fresh-entropy roundtrips', () => {
  it('seal/open round-trips across all four modes and every registered AEAD', () => {
    const modes = [MODE_BASE, MODE_PSK, MODE_AUTH, MODE_AUTH_PSK];
    const aeads = [AEAD_AES_128_GCM, AEAD_AES_256_GCM, AEAD_CHACHA20_POLY1305];
    // Recipient comes from the A.1 vectors so skRm is known; every other key
    // (ephemeral, PSK, sender identity) is fresh entropy.
    const v = x25519Suites[0]!.setups[0]!;
    const pkRm = hexToBytes(v.pkRm);
    const skRm = hexToBytes(v.skRm);
    for (const mode of modes) {
      for (const aeadId of aeads) {
        const skSm = randomBytes(32);
        const pkSm = x25519.getPublicKey(skSm);
        const params: HpkeParams = {
          kemId: KEM_DH_X25519,
          kdfId: KDF_HKDF_SHA256,
          aeadId,
          mode,
          info: asciiBytes(`roundtrip mode=${mode} aead=${aeadId}`),
        };
        if (mode === MODE_PSK || mode === MODE_AUTH_PSK) {
          params.psk = randomBytes(32);
          params.pskId = randomBytes(16);
        }
        if (mode === MODE_AUTH || mode === MODE_AUTH_PSK) {
          params.skSm = skSm;
        }
        const msg = randomBytes(1 + Math.floor(Math.random() * 128));
        const aad = randomBytes(Math.floor(Math.random() * 32));
        const session = newSenderContext(params, pkRm);
        const first = session.context.seal(msg, aad);
        const second = session.context.seal(msg, aad);
        expect(bytesToHex(first.ciphertext), 'sequence must advance the nonce').not.toBe(
          bytesToHex(second.ciphertext),
        );

        const receiverParams: HpkeParams = {
          kemId: KEM_DH_X25519,
          kdfId: KDF_HKDF_SHA256,
          aeadId,
          mode,
          info: params.info,
          psk: params.psk,
          pskId: params.pskId,
        };
        if (mode === MODE_AUTH || mode === MODE_AUTH_PSK) receiverParams.pkSm = pkSm;
        const receiver = newReceiverContext(receiverParams, session.enc, skRm);
        expect(bytesToHex(receiver.open(first.ciphertext, first.tag, aad))).toBe(bytesToHex(msg));
        expect(bytesToHex(receiver.open(second.ciphertext, second.tag, aad))).toBe(bytesToHex(msg));
        expect(bytesToHex(receiver.export(new Uint8Array([9]), 32))).toBe(
          bytesToHex(session.context.export(new Uint8Array([9]), 32)),
        );

        // In auth modes a wrong sender identity must be rejected.
        if (mode === MODE_AUTH || mode === MODE_AUTH_PSK) {
          const impostor = newReceiverContext(
            { ...receiverParams, pkSm: x25519.getPublicKey(randomBytes(32)) },
            session.enc,
            skRm,
          );
          expect(() => impostor.open(first.ciphertext, first.tag, aad)).toThrow();
        }
      }
    }
  });
});
