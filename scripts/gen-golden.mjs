// Generates the committed cross-language golden fixture:
//   vectors/cross-language/golden-v<version>.json
//
// Inputs are FIXED hex literals (key material taken from the committed RFC
// 9180 A.1/A.2/A.7 setup vectors, so every input is traceable to an official
// vector) and outputs are computed by the TypeScript twin. Both suites
// (test/golden.test.ts, packages/hpke/test/golden_test.dart) assert byte
// equality against this file independently, pinning the twins together even
// if a toolchain breaks.
//
//   node scripts/gen-golden.mjs            # regenerate after a release bump
//   node scripts/gen-golden.mjs --check    # verify without writing

import { execSync } from 'node:child_process';
import { readFileSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const ROOT = dirname(dirname(fileURLToPath(import.meta.url)));
const CHECK = process.argv.includes('--check');
const VERSION = '0.2.0';
const OUT = join(ROOT, 'vectors', 'cross-language', `golden-v${VERSION}.json`);

execSync('npm run build', { cwd: join(ROOT, 'packages', 'hpke-js'), stdio: 'inherit' });
const ts = await import(pathToFileURL(join(ROOT, 'packages', 'hpke-js', 'dist', 'index.js')).href);
const twin = await import('@winlinaung/post-quantum');

const hex = (u8) => Buffer.from(u8).toString('hex');
const h2b = (s) => Uint8Array.from(Buffer.from(s, 'hex'));

// --- Fixed input literals ----------------------------------------------------
// All key material below is copied from vectors/rfc9180/ (parsed from RFC
// 9180 Appendix A) — see the comments for the exact setup each field comes
// from.

// RFC 9180 A.1.1 base: ikmE/skEm (ephemeral seed)
const IKM_E_A1 = '7268600d403fce431561aef583ee1613527cff655c1343f29812e66706df3234';
// RFC 9180 A.1.1 base: ikmR/skRm (recipient seed)
const IKM_R_A1 = '6db9df30aa07dd42ee5e8181afdb977e538f5e1fec8a06223f33f7013e525037';
// RFC 9180 A.1.3 auth: ikmS/skSm (sender identity seed)
const IKM_S_A1 = '94b020ce91d73fca4649006c7e7329a67b40c55e9e93cc907d282bbbff386f58';
// RFC 9180 A.1.2 psk: psk and psk_id (Ennyne Durine arane Moria)
const PSK_A1 = '0247fd33b913760fa1fa51e1892d9f307fbe65eb171e8132c2af18555a738b82';
const PSK_ID_A1 = '456e6e796e20447572696e206172616e204d6f726961';
// RFC 9180 A.1.* info: "Ode on a Grecian Urn"
const INFO_A1 = '4f6465206f6e2061204772656369616e2055726e';

const cases = [];
const add = (name, algo, input, out) => cases.push({ name, algo, in: input, out });

// --- HKDF (RFC 5869 shape) ---------------------------------------------------
{
  const prk = ts.hkdfExtract(twin.sha256, new Uint8Array(0), h2b(IKM_E_A1));
  const okm = ts.hkdfExpand(twin.sha256, prk, h2b(INFO_A1), 32);
  add('hkdf-sha256', 'hkdf', { hash: 'sha256', salt: '', ikm: IKM_E_A1, info: INFO_A1, len: 32 }, {
    prk: hex(prk),
    okm: hex(okm),
  });
}

// --- AEAD primitives ----------------------------------------------------------
{
  const key = ts.deriveKeyPair(h2b(IKM_R_A1)).secretKey.subarray(0, 16);
  const nonce = h2b('56d890e5accaaf011cff4b7d'); // A.1 seq-0 nonce (fixed literal)
  const pt = h2b('4265617574792069732074727574682c20747275746820626561757479'); // "Beauty is truth..."
  const aad = h2b('436f756e742d30'); // "Count-0"
  const sealed = ts.aesGcmSeal(key, nonce, pt, aad);
  add('gcm-128', 'aead-seal', { aead: 'aes128gcm', key: hex(key), nonce: hex(nonce), pt: hex(pt), aad: hex(aad) }, {
    ct: hex(sealed.ciphertext),
    tag: hex(sealed.tag),
  });
  const key32 = ts.deriveKeyPair(h2b(IKM_S_A1)).secretKey;
  const sealedChacha = ts.chacha20poly1305Seal(key32, nonce, pt, aad);
  add('chacha', 'aead-seal', { aead: 'chacha20poly1305', key: hex(key32), nonce: hex(nonce), pt: hex(pt), aad: hex(aad) }, {
    ct: hex(sealedChacha.ciphertext),
    tag: hex(sealedChacha.tag),
  });
  const poly = ts.poly1305(key32, pt);
  add('poly1305', 'poly1305', { key: hex(key32), msg: hex(pt) }, { tag: hex(poly) });
}

// --- DeriveKeyPair (RFC 9180 §7.1.3) -----------------------------------------
for (const [name, ikm] of [['a1-ikmE', IKM_E_A1], ['a1-ikmR', IKM_R_A1], ['a1-auth-ikmS', IKM_S_A1]]) {
  const kp = ts.deriveKeyPair(h2b(ikm));
  add(`derive-${name}`, 'derive-keypair', { ikm }, { sk: hex(kp.secretKey), pk: hex(kp.publicKey) });
}

// --- HPKE session chains ------------------------------------------------------
function sessionCase(name, { mode, aead, skRm, skEm, skSm, psk, pskId }, msgs, exportSpecs, flip) {
  const senderParams = {
    kemId: ts.KEM_DH_X25519,
    kdfId: ts.KDF_HKDF_SHA256,
    aeadId: aead,
    mode,
    info: h2b(INFO_A1),
    psk: psk === undefined ? undefined : h2b(psk),
    pskId: pskId === undefined ? undefined : h2b(pskId),
    skSm: skSm === undefined ? undefined : h2b(skSm),
  };
  const session = ts.newSenderContext(senderParams, ts.deriveKeyPair(h2b(skRm)).publicKey, h2b(skEm), skSm === undefined ? undefined : h2b(skSm));
  const out = { enc: hex(session.enc) };
  const cts = [];
  const tags = [];
  msgs.forEach((m, i) => {
    const sealed = session.context.seal(h2b(m.pt), h2b(m.aad));
    out[`msg${i}`] = hex(ts.concatBytes(sealed.ciphertext, sealed.tag));
    cts.push(sealed.ciphertext);
    tags.push(sealed.tag);
  });
  const receiverParams = {
    kemId: ts.KEM_DH_X25519,
    kdfId: ts.KDF_HKDF_SHA256,
    aeadId: aead,
    mode,
    info: h2b(INFO_A1),
    psk: psk === undefined ? undefined : h2b(psk),
    pskId: pskId === undefined ? undefined : h2b(pskId),
    pkSm: skSm === undefined ? undefined : twin.x25519.getPublicKey(h2b(skSm)),
  };
  const receiver = ts.newReceiverContext(receiverParams, session.enc, ts.deriveKeyPair(h2b(skRm)).secretKey);
  msgs.forEach((m, i) => {
    let ct = cts[i];
    let tag = tags[i];
    let corrupted = false;
    if (flip === i) {
      tag = tag.slice();
      tag[0] = tag[0] ^ 0x01;
      corrupted = true;
    }
    try {
      receiver.open(ct, tag, h2b(m.aad));
      if (corrupted) throw new Error('corrupted message opened');
      out[`open${i}`] = 'ok';
    } catch {
      out[`open${i}`] = corrupted ? 'throws' : 'FAILED-uncorrupted-open';
    }
  });
  exportSpecs.forEach((x, i) => {
    out[`exp${i}`] = hex(session.context.export(h2b(x.ctx), x.L));
    out[`rexp${i}`] = hex(receiver.export(h2b(x.ctx), x.L));
  });
  add(
    name,
    'hpke-session',
    {
      mode,
      aead,
      info: INFO_A1,
      skRm,
      skEm,
      skSm,
      psk,
      pskId,
      msgs,
      exports: exportSpecs,
      ...(flip === undefined ? {} : { flip }),
    },
    out,
  );
}

const MSGS = [
  { pt: '4265617574792069732074727574682c20747275746820626561757479', aad: '436f756e742d30' },
  { pt: '', aad: '436f756e742d31' },
  { pt: '4265617574792069732074727574682c20747275746820626561757479', aad: '436f756e742d32' },
];
const EXPORTS = [
  { ctx: '', L: 32 },
  { ctx: '00', L: 64 },
  { ctx: '54657374436f6e74657874', L: 16 },
];

// A.1 base keys over AES-128-GCM.
sessionCase('hpke-base-a1', { mode: 0, aead: 1, skRm: IKM_R_A1, skEm: IKM_E_A1 }, MSGS, EXPORTS, undefined);
// A.1 auth keys over ChaCha20Poly1305, with a corrupted-tag open on msg 1.
sessionCase('hpke-auth-a1', { mode: 2, aead: 3, skRm: IKM_R_A1, skEm: IKM_E_A1, skSm: IKM_S_A1 }, MSGS, EXPORTS, 1);
// A.1 psk keys over AES-256-GCM.
sessionCase('hpke-psk-a1-256', { mode: 1, aead: 2, skRm: IKM_R_A1, skEm: IKM_E_A1, psk: PSK_A1, pskId: PSK_ID_A1 }, MSGS, EXPORTS, undefined);
// Export-Only session: exports without any AEAD traffic.
sessionCase('hpke-exportonly-a1', { mode: 0, aead: 0xffff, skRm: IKM_R_A1, skEm: IKM_E_A1 }, [], EXPORTS, undefined);

// --- Draft PQ sessions (draft-ietf-hpke-pq) -------------------------------------
// Deterministic vector-literal sessions (ikmR -> receiver key via draft
// DeriveKeyPair, ikmE -> encapsulation randomness) pinned by the TS twin,
// asserted byte-exact by the Dart twin. Three shapes: an ML-KEM-768/HKDF/
// AES-128-GCM suite, an MLKEM768-X25519/SHAKE256/ChaCha20 suite, and a
// DHKEM(P-256)/SHAKE128/AES-128-GCM suite — covering the PQ KEM class, the
// hybrid class, and the classical-DHKEM + SHA-3-KDF class.
function draftSessionCase(name, { kemId, kdfId, aeadId, ikmR, ikmE, pkRm }, msgs, exportSpecs, flip) {
  const params = { kemId, kdfId, aeadId, info: h2b(INFO_A1) };
  const kp = ts.draftDeriveKeyPair(kemId, h2b(ikmR));
  const sender = ts.draftNewSenderContext(params, h2b(pkRm), h2b(ikmE));
  const receiver = ts.draftNewReceiverContext(params, sender.enc, kp.secretKey);
  const out = {
    pk: hex(kp.publicKey),
    sk: hex(kp.secretKey),
    enc: hex(sender.enc),
  };
  msgs.forEach((m, i) => {
    const sealed = sender.context.seal(h2b(m.pt), h2b(m.aad));
    out[`msg${i}`] = hex(ts.concatBytes(sealed.ciphertext, sealed.tag));
    let tag = sealed.tag;
    let corrupted = false;
    if (flip === i) {
      tag = tag.slice();
      tag[0] = tag[0] ^ 0x01;
      corrupted = true;
    }
    try {
      const opened = receiver.open(sealed.ciphertext, tag, h2b(m.aad));
      if (corrupted) throw new Error('corrupted message opened');
      out[`open${i}`] = hex(opened);
    } catch {
      out[`open${i}`] = corrupted ? 'throws' : 'FAILED-uncorrupted-open';
    }
  });
  exportSpecs.forEach((x, i) => {
    out[`exp${i}`] = hex(sender.context.exportSecret(h2b(x.ctx), x.L));
    out[`rexp${i}`] = hex(receiver.exportSecret(h2b(x.ctx), x.L));
  });
  add(
    name,
    'draft-session',
    { kemId, kdfId, aeadId, info: INFO_A1, ikmR, ikmE, pkRm, msgs, exports: exportSpecs, ...(flip === undefined ? {} : { flip }) },
    out,
  );
}

const DRAFT_MSGS = [
  { pt: '4265617574792069732074727574682c20747275746820626561757479', aad: '436f756e742d30' },
  { pt: '', aad: '436f756e742d31' },
  { pt: '505143207374617475733a206472616674', aad: '436f756e742d32' },
];
const DRAFT_EXPORTS = [
  { ctx: '', L: 32 },
  { ctx: '6472616674', L: 64 },
];
{
  const vectors = JSON.parse(readFileSync(join(ROOT, 'vectors', 'hpke-pq', 'test-vectors.json'), 'utf8'));
  const pick = (kem, kdf, aead) => {
    const v = vectors.find((s) => s.kem_id === kem && s.kdf_id === kdf && s.aead_id === aead);
    if (!v) throw new Error(`gen-golden: missing vector suite ${kem}/${kdf}/${aead}`);
    return v;
  };
  const v768 = pick(0x0041, 0x0001, 1);
  draftSessionCase('draft-mlkem768-hkdf-a128', { kemId: 0x0041, kdfId: 0x0001, aeadId: 1, ikmR: v768.ikmR, ikmE: v768.ikmE, pkRm: v768.pkRm }, DRAFT_MSGS, DRAFT_EXPORTS, undefined);
  const vXw = pick(0x647a, 0x0011, 3);
  draftSessionCase('draft-mlkem768x25519-shake-cc', { kemId: 0x647a, kdfId: 0x0011, aeadId: 3, ikmR: vXw.ikmR, ikmE: vXw.ikmE, pkRm: vXw.pkRm }, DRAFT_MSGS, DRAFT_EXPORTS, 1);
  const vP256 = pick(0x0010, 0x0010, 1);
  draftSessionCase('draft-dh-p256-shake-a128', { kemId: 0x0010, kdfId: 0x0010, aeadId: 1, ikmR: vP256.ikmR, ikmE: vP256.ikmE, pkRm: vP256.pkRm }, DRAFT_MSGS, DRAFT_EXPORTS, undefined);
}

// --- Write ----------------------------------------------------------------------
const fixture = { version: VERSION, cases };
const rendered = `${JSON.stringify(fixture, null, 2)}\n`;

if (CHECK) {
  const existing = readFileSync(OUT, 'utf8');
  if (existing !== rendered) {
    console.error('golden fixture is stale — run: node scripts/gen-golden.mjs');
    process.exitCode = 1;
  } else {
    console.log(`golden fixture up to date (${cases.length} cases)`);
  }
} else {
  writeFileSync(OUT, rendered);
  console.log(`wrote ${OUT} (${cases.length} cases)`);
}
