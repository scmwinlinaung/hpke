// Cross-language golden pins: both twins assert byte equality against the
// SAME committed fixture (vectors/cross-language/golden-v0.2.0.json), so
// they stay pinned together even if a toolchain breaks. The canary proves
// the comparison detects a corrupted value (the harness can fail).
//
// Every input in the fixture is a fixed hex literal traceable to the
// committed RFC 9180 A.1 vectors — see scripts/gen-golden.mjs.

import { existsSync, readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import {
  aesGcmSeal,
  chacha20poly1305Seal,
  concatBytes,
  deriveKeyPair,
  hexToBytes,
  hkdfExpand,
  hkdfExtract,
  newReceiverContext,
  newSenderContext,
  poly1305,
  KDF_HKDF_SHA256,
  KEM_DH_X25519,
} from '../src/index.js';
import { bytesToHex } from '../src/utils.js';
import { x25519, sha256 } from '@winlinaung/post-quantum';
import {
  draftDeriveKeyPair,
  draftNewReceiverContext,
  draftNewSenderContext,
} from '../src/draft.js';

const GOLDEN = resolve(import.meta.dirname, '../../../vectors/cross-language/golden-v0.2.0.json');
const goldenExists = existsSync(GOLDEN);

type GoldenCase = {
  name: string;
  algo: string;
  in: Record<string, string | number | boolean | { pt: string; aad: string }[] | { ctx: string; L: number }[]>;
  out: Record<string, string>;
};
const load = (): GoldenCase[] => (JSON.parse(readFileSync(GOLDEN, 'utf8')) as { cases: GoldenCase[] }).cases;

/** Recompute one case through the owned src implementation. */
function recompute(c: GoldenCase): Record<string, string> {
  const i = c.in;
  switch (c.algo) {
    case 'hkdf': {
      const prk = hkdfExtract(sha256, hexToBytes(i.salt as string), hexToBytes(i.ikm as string));
      const okm = hkdfExpand(sha256, prk, hexToBytes(i.info as string), i.len as number);
      return { prk: bytesToHex(prk), okm: bytesToHex(okm) };
    }
    case 'aead-seal': {
      const seal = i.aead === 'aes128gcm' ? aesGcmSeal : chacha20poly1305Seal;
      const r = seal(hexToBytes(i.key as string), hexToBytes(i.nonce as string), hexToBytes(i.pt as string), hexToBytes(i.aad as string));
      return { ct: bytesToHex(r.ciphertext), tag: bytesToHex(r.tag) };
    }
    case 'poly1305':
      return { tag: bytesToHex(poly1305(hexToBytes(i.key as string), hexToBytes(i.msg as string))) };
    case 'derive-keypair': {
      const kp = deriveKeyPair(hexToBytes(i.ikm as string));
      return { sk: bytesToHex(kp.secretKey), pk: bytesToHex(kp.publicKey) };
    }
    case 'hpke-session': {
      const msgs = i.msgs as { pt: string; aad: string }[];
      const exportSpecs = i.exports as { ctx: string; L: number }[];
      const mode = i.mode as number;
      const senderParams = {
        kemId: KEM_DH_X25519,
        kdfId: KDF_HKDF_SHA256,
        aeadId: i.aead as number,
        mode,
        info: hexToBytes(i.info as string),
        psk: i.psk === undefined || i.psk === null ? undefined : hexToBytes(i.psk as string),
        pskId: i.pskId === undefined || i.pskId === null ? undefined : hexToBytes(i.pskId as string),
        skSm: i.skSm === undefined || i.skSm === null ? undefined : hexToBytes(i.skSm as string),
      };
      const skRm = hexToBytes(i.skRm as string);
      const session = newSenderContext(
        senderParams,
        deriveKeyPair(skRm).publicKey,
        hexToBytes(i.skEm as string),
        i.skSm === undefined || i.skSm === null ? undefined : hexToBytes(i.skSm as string),
      );
      const out: Record<string, string> = { enc: bytesToHex(session.enc) };
      const cts: Uint8Array[] = [];
      const tags: Uint8Array[] = [];
      msgs.forEach((m, idx) => {
        const sealed = session.context.seal(hexToBytes(m.pt), hexToBytes(m.aad));
        out[`msg${idx}`] = bytesToHex(concatBytes(sealed.ciphertext, sealed.tag));
        cts.push(sealed.ciphertext);
        tags.push(sealed.tag);
      });
      const receiver = newReceiverContext(
        {
          ...senderParams,
          skSm: undefined,
          pkSm: i.skSm === undefined || i.skSm === null ? undefined : x25519.getPublicKey(hexToBytes(i.skSm as string)),
        },
        session.enc,
        deriveKeyPair(skRm).secretKey,
      );
      msgs.forEach((m, idx) => {
        let ct = cts[idx]!;
        let tag = tags[idx]!;
        let corrupted = false;
        if (i.flip !== undefined && i.flip === idx) {
          tag = tag.slice();
          tag[0] = tag[0]! ^ 0x01;
          corrupted = true;
        }
        try {
          receiver.open(ct, tag, hexToBytes(m.aad));
          if (corrupted) throw new Error('corrupted message opened');
          out[`open${idx}`] = 'ok';
        } catch (err) {
          if (!corrupted) throw err;
          out[`open${idx}`] = 'throws';
        }
      });
      exportSpecs.forEach((x, idx) => {
        out[`exp${idx}`] = bytesToHex(session.context.export(hexToBytes(x.ctx), x.L));
        out[`rexp${idx}`] = bytesToHex(receiver.export(hexToBytes(x.ctx), x.L));
      });
      return out;
    }
    case 'draft-session': {
      const msgs = i.msgs as { pt: string; aad: string }[];
      const exportSpecs = i.exports as { ctx: string; L: number }[];
      const params = {
        kemId: i.kemId as number,
        kdfId: i.kdfId as number,
        aeadId: i.aeadId as number,
        info: hexToBytes(i.info as string),
      };
      const kp = draftDeriveKeyPair(i.kemId as number, hexToBytes(i.ikmR as string));
      const sender = draftNewSenderContext(params, hexToBytes(i.pkRm as string), hexToBytes(i.ikmE as string));
      const receiver = draftNewReceiverContext(params, sender.enc, kp.secretKey);
      const out: Record<string, string> = {
        pk: bytesToHex(kp.publicKey),
        sk: bytesToHex(kp.secretKey),
        enc: bytesToHex(sender.enc),
      };
      msgs.forEach((m, idx) => {
        const sealed = sender.context.seal(hexToBytes(m.pt), hexToBytes(m.aad));
        out[`msg${idx}`] = bytesToHex(concatBytes(sealed.ciphertext, sealed.tag));
        let tag = sealed.tag;
        let corrupted = false;
        if (i.flip !== undefined && i.flip === idx) {
          tag = tag.slice();
          tag[0] = tag[0]! ^ 0x01;
          corrupted = true;
        }
        try {
          const opened = receiver.open(sealed.ciphertext, tag, hexToBytes(m.aad));
          if (corrupted) throw new Error('corrupted message opened');
          out[`open${idx}`] = bytesToHex(opened);
        } catch {
          out[`open${idx}`] = corrupted ? 'throws' : 'FAILED-uncorrupted-open';
        }
      });
      exportSpecs.forEach((x, idx) => {
        out[`exp${idx}`] = bytesToHex(sender.context.exportSecret(hexToBytes(x.ctx), x.L));
        out[`rexp${idx}`] = bytesToHex(receiver.exportSecret(hexToBytes(x.ctx), x.L));
      });
      return out;
    }
    default:

      throw new Error(`golden: unknown algo ${c.algo}`);
  }
}

describe('golden fixture', () => {
  if (!goldenExists) {
    it.skip('golden fixture present', () => {});
    return;
  }

  it('fixture version matches the package', () => {
    const meta = JSON.parse(readFileSync(GOLDEN, 'utf8')) as { version: string; cases: GoldenCase[] };
    expect(meta.version).toBe('0.2.0');
    expect(meta.cases.length).toBeGreaterThanOrEqual(11);
  });

  for (const c of load()) {
    it(`${c.name}: recompute matches`, () => {
      const ours = recompute(c);
      expect(Object.keys(ours).sort(), `${c.name} field set`).toEqual(Object.keys(c.out).sort());
      for (const [field, value] of Object.entries(ours)) {
        expect(value, `${c.name}.${field}`).toBe(c.out[field]);
      }
    });
  }

  it('canary: a corrupted fixture value is detected', () => {
    const cases = load();
    const target = cases[0]!;
    const ours = recompute(target);
    const field = Object.keys(ours)[0]!;
    expect(ours[field] === target.out[field], 'canary baseline').toBe(true);
    const flipped = `${target.out[field]!.slice(0, -1)}${target.out[field]!.slice(-1) === '0' ? '1' : '0'}`;
    expect(ours[field] === flipped, 'canary detects corruption').toBe(false);
  });
});
