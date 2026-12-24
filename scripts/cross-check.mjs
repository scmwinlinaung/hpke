// Cross-language differential check: proves the Dart and TypeScript hpke
// packages produce byte-identical results on identical inputs.
//
//   node scripts/cross-check.mjs
//
// Direction 1: JS generates deterministic cases (seeded PRNG), Dart computes,
//              JS verifies Dart's answers against the TS twin.
// Direction 2: JS computes with the TS twin, Dart verifies via
//              tool/cross_check.dart verify (independent recompute + assert).
//
// Coverage: HKDF, ChaCha20 (block + cipher), Poly1305, ChaCha20-Poly1305,
// AES (ECB block + GCM), X25519 key derivation, and full HPKE sessions in
// every mode/AEAD — seal, sequential open with a corrupted-tag rejection,
// and Secret Export from both sides. Every layer here is the twin's OWNED
// implementation; its independent pinning against the RFCs/Wycheproof lives
// in the packages' test suites. Deterministic seeds only — failures are
// reproducible byte-for-byte.

import { execSync, spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const ROOT = dirname(dirname(fileURLToPath(import.meta.url)));
const DART_PKG = join(ROOT, 'packages', 'hpke');
const TS_PKG = join(ROOT, 'packages', 'hpke-js');

// The TS twin is imported from its built dist; rebuild it so the check can
// never validate stale code. X25519 and SHA-256 come from the dependency
// twin package (@winlinaung/post-quantum), resolved from the workspace root.
execSync('npm run build', { cwd: TS_PKG, stdio: 'inherit' });
const ts = await import(pathToFileURL(join(TS_PKG, 'dist', 'index.js')).href);
const twin = await import('@winlinaung/post-quantum');

// Deterministic PRNG so failures are reproducible byte-for-byte.
function mulberry32(seed) {
  let a = seed | 0;
  return () => {
    a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}
const SEED = 0x4850; // fixed, printed on failure
const rand = mulberry32(SEED);
const randomBytes = (n) => {
  const out = new Uint8Array(n);
  for (let i = 0; i < n; i++) out[i] = Math.floor(rand() * 256);
  return out;
};

const hex = (u8) => Buffer.from(u8).toString('hex');
const unhex = (h) => Uint8Array.from(Buffer.from(h, 'hex'));

// --- Case set ----------------------------------------------------------------
const CASES = [];
let n = 0;

// HKDF with empty, short, and long salts (the salt=HashLen-zeros path).
{
  const add = (algo, extra) => CASES.push({ name: `case${n++}-${algo}`, algo, ...extra });
  add('hkdf-extract', { hash: 'sha256', salt: hex(randomBytes(0)), ikm: hex(randomBytes(32)) });
  add('hkdf-extract', { hash: 'sha256', salt: hex(randomBytes(13)), ikm: hex(randomBytes(80)) });
  add('hkdf-extract', { hash: 'sha256', salt: hex(randomBytes(32)), ikm: hex(randomBytes(1)) });
  add('hkdf-expand', { hash: 'sha256', prk: hex(randomBytes(32)), info: hex(randomBytes(0)), len: 32 });
  add('hkdf-expand', { hash: 'sha256', prk: hex(randomBytes(32)), info: hex(randomBytes(70)), len: 82 });
  add('hkdf-expand', { hash: 'sha256', prk: hex(randomBytes(32)), info: hex(randomBytes(10)), len: 255 * 32 });
}

// ChaCha20 block + cipher at counter edges; Poly1305 at padding edges.
{
  const key = hex(randomBytes(32));
  const nonce = hex(randomBytes(12));
  CASES.push({ name: `case${n++}-chacha20-block`, algo: 'chacha20-block', key, counter: 0, nonce });
  CASES.push({ name: `case${n++}-chacha20-block`, algo: 'chacha20-block', key, counter: 1, nonce });
  CASES.push({ name: `case${n++}-chacha20-block`, algo: 'chacha20-block', key, counter: 0xffffffff, nonce });
  CASES.push({
    name: `case${n++}-chacha20`,
    algo: 'chacha20',
    key,
    counter: 2,
    nonce,
    data: hex(randomBytes(200)),
  });
  for (const len of [0, 1, 15, 16, 17, 63, 64, 65, 300]) {
    CASES.push({ name: `case${n++}-poly1305`, algo: 'poly1305', key: hex(randomBytes(32)), msg: hex(randomBytes(len)) });
  }
}

// AEAD seal/open at block/padding edges for every key size.
for (const algo of ['chacha-seal', 'gcm-seal']) {
  for (const keyLen of algo === 'gcm-seal' ? [16, 24, 32] : [32]) {
    for (const [ptLen, aadLen] of [[0, 0], [1, 0], [16, 21], [17, 5], [63, 0], [300, 12]]) {
      const key = hex(randomBytes(keyLen));
      const nonce = hex(randomBytes(12));
      const pt = hex(randomBytes(ptLen));
      const aad = hex(randomBytes(aadLen));
      CASES.push({ name: `case${n++}-${algo}`, algo, key, nonce, pt, aad });
      const ref = ts[algo === 'gcm-seal' ? 'aesGcmSeal' : 'chacha20poly1305Seal'](unhex(key), unhex(nonce), unhex(pt), unhex(aad));
      CASES.push({
        name: `case${n++}-${algo.replace('seal', 'open')}`,
        algo: algo.replace('seal', 'open'),
        key,
        nonce,
        ct: hex(ref.ciphertext),
        aad,
        tag: hex(ref.tag),
      });
    }
  }
}

// AES forward cipher blocks for every key size.
for (const keyLen of [16, 24, 32]) {
  CASES.push({
    name: `case${n++}-aes-ecb`,
    algo: 'aes-ecb',
    key: hex(randomBytes(keyLen)),
    block: hex(randomBytes(16)),
  });
}

// RFC 9180 §7.1.3 DeriveKeyPair.
for (let i = 0; i < 3; i++) {
  CASES.push({ name: `case${n++}-derive-keypair`, algo: 'derive-keypair', ikm: hex(randomBytes(32)) });
}

// Full HPKE sessions: every mode × real AEAD, plus Export-Only per mode.
// Four messages with sequence-relevant sizes, three export contexts, and a
// corrupted-tag open on the last message (both platforms must throw).
{
  const MODES = [0, 1, 2, 3]; // base, psk, auth, authpsk
  const AEADS = [1, 2, 3, 0xffff];
  for (const mode of MODES) {
    for (const aead of AEADS) {
      const psk = mode === 1 || mode === 3 ? hex(randomBytes(32)) : undefined;
      const pskId = mode === 1 || mode === 3 ? hex(randomBytes(8)) : undefined;
      const skSm = mode === 2 || mode === 3 ? hex(randomBytes(32)) : undefined;
      const info = hex(randomBytes(10));
      const skRm = hex(randomBytes(32));
      const skEm = hex(randomBytes(32));
      // Export-Only (0xffff) cannot seal — its sessions carry exports only.
      const msgs = aead === 0xffff ? [] : [0, 1, 16, 255].map((ptLen) => ({
        pt: hex(randomBytes(ptLen)),
        aad: hex(randomBytes(ptLen === 0 ? 0 : 5)),
      }));
      const exports = [
        { ctx: hex(randomBytes(0)), L: 32 },
        { ctx: hex(randomBytes(1)), L: 64 },
        { ctx: hex(randomBytes(8)), L: 16 },
      ];
      CASES.push({
        name: `case${n++}-hpke-m${mode}-a${aead}`,
        algo: 'hpke-session',
        mode,
        aead,
        skRm,
        skEm,
        skSm,
        psk,
        pskId,
        info,
        msgs,
        exports,
        // corrupt the last message's tag; its open must throw on both sides
        ...(msgs.length > 0 ? { flip: msgs.length - 1 } : {}),
      });
    }
  }
}

// Draft PQ sessions (draft-ietf-hpke-pq): one deterministic session per
// replayable vector suite (randomness = the vector's ikmE, receiver key
// derived from ikmR via draft DeriveKeyPair) plus a PSK case and a base
// case with fresh randomness — enough cross-language pinning without
// re-running the (keygen-heavy) ML-KEM decapsulations dozens of times.
{
  const DRAFT_SUITES = [
    [0x0040, 0x0001, 1], [0x0041, 0x0001, 1], [0x0042, 0x0002, 2],
    [0x0050, 0x0001, 1], [0x647a, 0x0001, 3], [0x0051, 0x0002, 2],
    [0x0010, 0x0010, 1], [0x0011, 0x0011, 2], [0x0020, 0x0012, 3],
    [0x0050, 0x0010, 2], [0x647a, 0x0011, 3], [0x0042, 0x0013, 1],
  ];
  const vectors = JSON.parse(readFileSync(join(ROOT, 'vectors', 'hpke-pq', 'test-vectors.json'), 'utf8'));
  for (const [kemId, kdfId, aeadId] of DRAFT_SUITES) {
    const v = vectors.find((s) => s.kem_id === kemId && s.kdf_id === kdfId && s.aead_id === aeadId);
    if (!v) throw new Error(`cross-check: missing vector suite ${kemId}/${kdfId}/${aeadId}`);
    const aead = { 1: 1, 2: 2, 3: 3 }[aeadId];
    const info = hex(randomBytes(10));
    const msgs = [0, 1, 16, 255].map((ptLen) => ({
      pt: hex(randomBytes(ptLen)),
      aad: hex(randomBytes(ptLen === 0 ? 0 : 5)),
    }));
    CASES.push({
      name: `case${n++}-draft-m0-k${kemId}-f${kdfId}-a${aeadId}`,
      algo: 'draft-session',
      kemId,
      kdfId,
      aead,
      mode: 0,
      info,
      // deterministic: vector ikmR -> receiver key, vector ikmE -> encap randomness
      ikmR: v.ikmR,
      randomness: v.ikmE,
      pkRm: v.pkRm,
      encExpected: v.enc,
      ssExpected: v.shared_secret,
      msgs,
      exports: [
        { ctx: hex(randomBytes(0)), L: 32 },
        { ctx: hex(randomBytes(8)), L: 64 },
      ],
      flip: msgs.length - 1,
    });
  }
  // PSK draft session on ML-KEM-768 (self-consistent; the draft set has no
  // official PSK vectors). Deterministic randomness throughout — a
  // "fresh randomness" case cannot be shared through the case file.
  {
    const info = hex(randomBytes(12));
    CASES.push({
      name: `case${n++}-draft-m1-psk`,
      algo: 'draft-session',
      kemId: 0x0041,
      kdfId: 0x0001,
      aead: 1,
      mode: 1,
      info,
      ikmR: hex(randomBytes(32)),
      randomness: hex(randomBytes(32)),
      psk: hex(randomBytes(32)),
      pskId: hex(randomBytes(8)),
      msgs: [0, 5, 64].map((ptLen) => ({
        pt: hex(randomBytes(ptLen)),
        aad: hex(randomBytes(3)),
      })),
      exports: [{ ctx: hex(randomBytes(4)), L: 32 }],
      flip: 2,
    });
  }
}

// --- Compute -----------------------------------------------------------------
// The TS twin computes each case; inputs are shared verbatim with Dart.
function tsCompute(c) {
  switch (c.algo) {
    case 'hkdf-extract':
      return { prk: hex(ts.hkdfExtract(twin.sha256, unhex(c.salt), unhex(c.ikm))) };
    case 'hkdf-expand':
      return { okm: hex(ts.hkdfExpand(twin.sha256, unhex(c.prk), unhex(c.info), c.len)) };
    case 'chacha20-block':
      return { block: hex(ts.chacha20Block(unhex(c.key), c.counter, unhex(c.nonce))) };
    case 'chacha20':
      return { ct: hex(ts.chacha20(unhex(c.key), c.counter, unhex(c.nonce), unhex(c.data))) };
    case 'poly1305':
      return { tag: hex(ts.poly1305(unhex(c.key), unhex(c.msg))) };
    case 'chacha-seal': {
      const r = ts.chacha20poly1305Seal(unhex(c.key), unhex(c.nonce), unhex(c.pt), unhex(c.aad));
      return { ct: hex(r.ciphertext), tag: hex(r.tag) };
    }
    case 'chacha-open': {
      const r = ts.chacha20poly1305Open(unhex(c.key), unhex(c.nonce), unhex(c.ct), unhex(c.tag), unhex(c.aad));
      return { pt: hex(r) };
    }
    case 'gcm-seal': {
      const r = ts.aesGcmSeal(unhex(c.key), unhex(c.nonce), unhex(c.pt), unhex(c.aad));
      return { ct: hex(r.ciphertext), tag: hex(r.tag) };
    }
    case 'gcm-open': {
      const r = ts.aesGcmOpen(unhex(c.key), unhex(c.nonce), unhex(c.ct), unhex(c.tag), unhex(c.aad));
      return { pt: hex(r) };
    }
    case 'aes-ecb':
      return { out: hex(ts.aesEncryptBlock(unhex(c.key), unhex(c.block))) };
    case 'derive-keypair': {
      const kp = ts.deriveKeyPair(unhex(c.ikm));
      return { sk: hex(kp.secretKey), pk: hex(kp.publicKey) };
    }
    case 'hpke-session': {
      const senderParams = {
        kemId: ts.KEM_DH_X25519,
        kdfId: ts.KDF_HKDF_SHA256,
        aeadId: c.aead,
        mode: c.mode,
        info: unhex(c.info ?? ''),
        psk: c.psk !== undefined ? unhex(c.psk) : undefined,
        pskId: c.pskId !== undefined ? unhex(c.pskId) : undefined,
        skSm: c.skSm !== undefined ? unhex(c.skSm) : undefined,
      };
      const session = ts.newSenderContext(senderParams, twin.x25519.getPublicKey(unhex(c.skRm)), unhex(c.skEm), c.skSm !== undefined ? unhex(c.skSm) : undefined);
      const out = { enc: hex(session.enc) };

      const sealedCts = [];
      const sealedTags = [];
      c.msgs.forEach((m, i) => {
        const sealed = session.context.seal(unhex(m.pt), unhex(m.aad));
        out[`msg${i}`] = hex(ts.concatBytes(sealed.ciphertext, sealed.tag));
        sealedCts.push(sealed.ciphertext);
        sealedTags.push(sealed.tag);
      });

      const receiverParams = {
        kemId: ts.KEM_DH_X25519,
        kdfId: ts.KDF_HKDF_SHA256,
        aeadId: c.aead,
        mode: c.mode,
        info: unhex(c.info ?? ''),
        psk: c.psk !== undefined ? unhex(c.psk) : undefined,
        pskId: c.pskId !== undefined ? unhex(c.pskId) : undefined,
        pkSm: c.skSm !== undefined ? twin.x25519.getPublicKey(unhex(c.skSm)) : undefined,
      };
      const receiver = ts.newReceiverContext(receiverParams, session.enc, unhex(c.skRm));
      c.msgs.forEach((m, i) => {
        let ct = sealedCts[i];
        let tag = sealedTags[i];
        let corrupted = false;
        if (c.flip !== undefined && c.flip === i) {
          tag = tag.slice();
          tag[0] = tag[0] ^ 0x01;
          corrupted = true;
        }
        try {
          receiver.open(ct, tag, unhex(m.aad));
          if (corrupted) throw new Error('corrupted message opened on the TS side');
          out[`open${i}`] = 'ok';
        } catch (err) {
          if (!corrupted) throw err;
          out[`open${i}`] = 'throws';
        }
      });

      c.exports.forEach((x, i) => {
        out[`exp${i}`] = hex(session.context.export(unhex(x.ctx), x.L));
        out[`rexp${i}`] = hex(receiver.export(unhex(x.ctx), x.L));
      });
      return out;
    }
    case 'draft-session': {
      const params = {
        kemId: c.kemId,
        kdfId: c.kdfId,
        aeadId: c.aead,
        mode: c.mode,
        info: unhex(c.info ?? ''),
        psk: c.psk !== undefined ? unhex(c.psk) : undefined,
        pskId: c.pskId !== undefined ? unhex(c.pskId) : undefined,
      };
      const { publicKey: pkRm, secretKey: skRm } = ts.draftDeriveKeyPair(c.kemId, unhex(c.ikmR));
      const out = { pk: hex(pkRm), sk: hex(skRm) };
      // One coherent deterministic path for every draft session: vector
      // cases seal to the vector pkRm (the standalone vector replay in the
      // test suites already pins enc/ss against the draft authors' data, so
      // the cross-language pin here is the AEAD/export layer). PSK cases
      // seal to the ikmR-derived key. Randomness always travels in the case.
      const sealPk = c.pkRm !== undefined ? unhex(c.pkRm) : pkRm;
      const sender = ts.draftNewSenderContext(params, sealPk, unhex(c.randomness));
      const receiver = ts.draftNewReceiverContext(params, sender.enc, skRm);
      out.enc = hex(sender.enc);
      c.msgs.forEach((m, i) => {
        const sealed = sender.context.seal(unhex(m.pt), unhex(m.aad));
        out[`msg${i}`] = hex(ts.concatBytes(sealed.ciphertext, sealed.tag));
        let tag = sealed.tag;
        let corrupted = false;
        if (c.flip !== undefined && c.flip === i) {
          tag = tag.slice();
          tag[0] = tag[0] ^ 0x01;
          corrupted = true;
        }
        try {
          const opened = receiver.open(sealed.ciphertext, tag, unhex(m.aad));
          if (corrupted) throw new Error('corrupted message opened on the TS side');
          out[`open${i}`] = hex(opened);
        } catch (err) {
          if (!corrupted) throw err;
          out[`open${i}`] = 'throws';
        }
      });
      c.exports.forEach((x, i) => {
        out[`exp${i}`] = hex(sender.context.exportSecret(unhex(x.ctx), x.L));
        out[`rexp${i}`] = hex(receiver.exportSecret(unhex(x.ctx), x.L));
      });
      return out;
    }
    default:
      throw new Error(`unknown algo ${c.algo}`);
  }
}

// --- Directions --------------------------------------------------------------
const tmp = mkdtempSync(join(tmpdir(), 'hpke-crosscheck-'));
const inputPath = join(tmp, 'input.json');
const dartOutPath = join(tmp, 'dart.json');
const jsOutPath = join(tmp, 'js.json');
writeFileSync(inputPath, JSON.stringify({ cases: CASES }));

function runDart(mode, outPath) {
  const res = spawnSync('dart', ['run', 'tool/cross_check.dart', mode, inputPath, outPath], {
    cwd: DART_PKG,
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  if (res.status !== 0) {
    throw new Error(`dart ${mode} failed:\n${res.stdout}${res.stderr}`);
  }
  return res.stdout;
}

try {
  // Direction 1: Dart computes, JS (TS twin) verifies.
  runDart('compute', dartOutPath);
  const dart = JSON.parse(readFileSync(dartOutPath, 'utf8')).results;

  const jsResults = CASES.map((c) => {
    try {
      return { name: c.name, out: tsCompute(c) };
    } catch (err) {
      console.error(`TS compute failed for case: ${c.name}`);
      console.error(err.stack);
      throw err;
    }
  });
  let mismatches = 0;
  for (let i = 0; i < CASES.length; i++) {
    if (dart[i].name !== CASES[i].name) throw new Error('result order diverged');
    for (const [field, value] of Object.entries(jsResults[i].out)) {
      if (dart[i].out[field] !== value) {
        console.error(`MISMATCH ${CASES[i].name}.${field}:\n  dart: ${dart[i].out[field]}\n  js:   ${value}`);
        mismatches++;
      }
    }
  }
  writeFileSync(jsOutPath, JSON.stringify({ results: jsResults }));

  // Direction 2: JS computes (already done), Dart verifies.
  const out = runDart('verify', jsOutPath);
  process.stdout.write(out);

  if (mismatches > 0) {
    console.error(`cross-check FAILED: ${mismatches} mismatch(es) — PRNG seed ${SEED}`);
    process.exitCode = 1;
  } else {
    console.log(`cross-check: ${CASES.length} cases agree in both directions (HKDF, ChaCha20, Poly1305, AEADs, AES, DeriveKeyPair, HPKE sessions)`);
  }
} finally {
  rmSync(tmp, { recursive: true, force: true });
}
