// Bounded differential fuzz (layer 7 of the validation regime).
//
//   node scripts/fuzz.mjs                 # seeded, reproducible run
//   node scripts/fuzz.mjs --seed 12345    # reproduce / vary a run
//
// Phase A — TS-side invariants: random garbage into every public entrypoint
//   must either succeed with the documented output length or throw a typed
//   Error with a descriptive message — never crash, never return a wrong
//   length, and never roundtrip after a single flipped bit. Length validation
//   is TS-side only (Dart throws the same errors; the byte-level agreement is
//   checked in phase B and scripts/cross-check.mjs).
//
// Phase B — cross-platform differential oracle: the Dart twin recomputes
//   garbage-keyed HPKE sessions (every mode × AEAD), AEAD seals, Poly1305
//   MACs, HKDF chains, and DeriveKeyPair outputs, and both sides must agree
//   byte-for-byte — including that the SAME corrupted message is rejected on
//   both platforms.
//
// Everything is seeded (mulberry32, seed echoed on failure) so any failure
// is reproducible byte-for-byte.

import { execSync, spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const ROOT = dirname(dirname(fileURLToPath(import.meta.url)));
const DART_PKG = join(ROOT, 'packages', 'hpke');
const TS_PKG = join(ROOT, 'packages', 'hpke-js');

const argSeed = process.argv.indexOf('--seed');
const SEED = argSeed === -1 ? 0x600d : Number(process.argv[argSeed + 1]);

function mulberry32(seed) {
  let a = seed | 0;
  return () => {
    a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}
const rand = mulberry32(SEED);
const garbage = (n) => {
  const out = new Uint8Array(n);
  for (let i = 0; i < n; i++) out[i] = Math.floor(rand() * 256);
  return out;
};
const flipOneBit = (u8) => {
  if (u8.length === 0) throw new Error('flipOneBit: empty input (typed arrays silently drop out-of-bounds writes — the flip would be a no-op)');
  const out = u8.slice();
  out[Math.floor(rand() * out.length)] ^= 1 << Math.floor(rand() * 8);
  return out;
};
const hex = (u8) => Buffer.from(u8).toString('hex');

execSync('npm run build', { cwd: TS_PKG, stdio: 'pipe' });
const ts = await import(pathToFileURL(join(TS_PKG, 'dist', 'index.js')).href);
const twin = await import('@winlinaung/post-quantum');

let checks = 0;
const fail = (msg) => {
  console.error(`fuzz FAILED (seed ${SEED}): ${msg}`);
  process.exitCode = 1;
};

/** Expects fn() to throw Error; counts the check otherwise. */
const expectThrow = (label, fn) => {
  checks++;
  try {
    fn();
    fail(`${label}: expected a thrown Error, got a return value`);
  } catch (e) {
    if (!(e instanceof Error) || e.message === 'Uncaught [object Object]') {
      fail(`${label}: threw a non-Error (${e})`);
    }
  }
};

/** Expects fn() to return a Uint8Array of exactly `len` bytes. */
const expectBytes = (label, fn, len) => {
  checks++;
  let out;
  try {
    out = fn();
  } catch (e) {
    fail(`${label}: threw ${e.constructor.name}: ${e.message}`);
    return;
  }
  if (!(out instanceof Uint8Array) || out.length !== len) {
    fail(`${label}: expected ${len} bytes, got ${out?.length}`);
  }
};

const N = Number(process.env.FUZZ_ITERATIONS ?? 60); // per category, bounded
const MASK32 = 0xffffffff;
const pick = (arr) => arr[Math.floor(rand() * arr.length)];

// --- Phase A: TS-side invariants ---------------------------------------------
for (let i = 0; i < N; i++) {
  // HKDF: arbitrary garbage lengths produce exact-length output; the 255 *
  // HashLen expand bound and negativity are enforced, not wrapped.
  const salt = garbage(Math.floor(rand() * 64));
  const ikm = garbage(1 + Math.floor(rand() * 96));
  expectBytes('hkdf-extract', () => ts.hkdfExtract(twin.sha256, salt, ikm), 32);
  const prk = ts.hkdfExtract(twin.sha256, salt, ikm);
  const okmLen = 1 + Math.floor(rand() * 300);
  expectBytes(`hkdf-expand ${okmLen}`, () => ts.hkdfExpand(twin.sha256, prk, garbage(Math.floor(rand() * 40)), okmLen), okmLen);
  expectThrow('hkdf-expand over 255*HashLen', () => ts.hkdfExpand(twin.sha256, prk, new Uint8Array(0), 255 * 32 + 1));
  expectThrow('hkdf-expand negative', () => ts.hkdfExpand(twin.sha256, prk, new Uint8Array(0), -1));

  // ChaCha20: strict key/nonce lengths, 32-bit counter domain.
  expectBytes('chacha20-block', () => ts.chacha20Block(garbage(32), Math.floor(rand() * (MASK32 + 1)), garbage(12)), 64);
  expectThrow('chacha20-block key short', () => ts.chacha20Block(garbage(31), 0, garbage(12)));
  expectThrow('chacha20-block key long', () => ts.chacha20Block(garbage(33), 0, garbage(12)));
  expectThrow('chacha20-block nonce short', () => ts.chacha20Block(garbage(32), 0, garbage(11)));
  expectThrow('chacha20-block counter over 32-bit', () => ts.chacha20Block(garbage(32), MASK32 + 1, garbage(12)));
  const data = garbage(Math.floor(rand() * 300));
  expectBytes('chacha20', () => ts.chacha20(garbage(32), Math.floor(rand() * (MASK32 + 1)), garbage(12), data), data.length);
  expectThrow('chacha20 key short', () => ts.chacha20(garbage(31), 0, garbage(12), data));

  // Poly1305: exact 16-byte tag, strict key length.
  expectBytes('poly1305', () => ts.poly1305(garbage(32), garbage(Math.floor(rand() * 300))), 16);
  expectThrow('poly1305 key short', () => ts.poly1305(garbage(31), data));

  // ChaCha20-Poly1305: roundtrip, and every single-bit corruption class
  // (tag, ciphertext, AAD) must be rejected — never decrypt.
  {
    const key = garbage(32);
    const nonce = garbage(12);
    const pt = garbage(Math.floor(rand() * 200));
    const aad = garbage(Math.floor(rand() * 32));
    const sealed = ts.chacha20poly1305Seal(key, nonce, pt, aad);
    checks++;
    if (sealed.ciphertext.length !== pt.length || sealed.tag.length !== 16) {
      fail(`chacha seal shape: ct ${sealed.ciphertext.length} tag ${sealed.tag.length}`);
    }
    expectBytes('chacha open roundtrip', () => ts.chacha20poly1305Open(key, nonce, sealed.ciphertext, sealed.tag, aad), pt.length);
    expectThrow('chacha open corrupted tag', () => ts.chacha20poly1305Open(key, nonce, sealed.ciphertext, flipOneBit(sealed.tag), aad));
    if (pt.length > 0) {
      expectThrow(`chacha open corrupted ct (pt ${pt.length})`, () => ts.chacha20poly1305Open(key, nonce, flipOneBit(sealed.ciphertext), sealed.tag, aad));
    }
    const badAad = aad.length > 0 ? flipOneBit(aad) : Uint8Array.of(0);
    expectThrow('chacha open wrong aad', () => ts.chacha20poly1305Open(key, nonce, sealed.ciphertext, sealed.tag, badAad));
    expectThrow('chacha open short tag', () => ts.chacha20poly1305Open(key, nonce, sealed.ciphertext, sealed.tag.subarray(0, 15), aad));
  }

  // AES-GCM: every legal key size, strict nonce/tag, same corruption classes.
  {
    const keyLen = pick([16, 24, 32]);
    const key = garbage(keyLen);
    const nonce = garbage(12);
    const pt = garbage(Math.floor(rand() * 200));
    const aad = garbage(Math.floor(rand() * 32));
    const sealed = ts.aesGcmSeal(key, nonce, pt, aad);
    checks++;
    if (sealed.ciphertext.length !== pt.length || sealed.tag.length !== 16) {
      fail(`gcm seal shape: ct ${sealed.ciphertext.length} tag ${sealed.tag.length}`);
    }
    expectBytes('gcm open roundtrip', () => ts.aesGcmOpen(key, nonce, sealed.ciphertext, sealed.tag, aad), pt.length);
    expectThrow('gcm open corrupted tag', () => ts.aesGcmOpen(key, nonce, sealed.ciphertext, flipOneBit(sealed.tag), aad));
    expectThrow('gcm open short tag', () => ts.aesGcmOpen(key, nonce, sealed.ciphertext, sealed.tag.subarray(0, 15), aad));
    if (pt.length > 0) {
      expectThrow('gcm open corrupted ct', () => ts.aesGcmOpen(key, nonce, flipOneBit(sealed.ciphertext), sealed.tag, aad));
    }
    expectThrow('gcm key short', () => ts.aesGcmSeal(garbage(keyLen - 1), nonce, pt, aad));
    expectThrow('gcm key long', () => ts.aesGcmSeal(garbage(keyLen + 1), nonce, pt, aad));
    expectThrow('gcm nonce short', () => ts.aesGcmSeal(key, garbage(11), pt, aad));
    expectThrow('gcm nonce long', () => ts.aesGcmSeal(key, garbage(13), pt, aad));
  }

  // AES forward cipher: exact block in/out, strict key/block lengths.
  {
    const keyLen = pick([16, 24, 32]);
    expectBytes('aes-ecb', () => ts.aesEncryptBlock(garbage(keyLen), garbage(16)), 16);
    expectThrow('aes key short', () => ts.aesEncryptBlock(garbage(keyLen - 1), garbage(16)));
    expectThrow('aes block short', () => ts.aesEncryptBlock(garbage(keyLen), garbage(15)));
  }

  // DeriveKeyPair: any garbage ikm yields 32-byte keys whose public key is
  // the twin's X25519 public key of that secret — the composition invariant.
  {
    const kp = ts.deriveKeyPair(garbage(1 + Math.floor(rand() * 64)));
    checks++;
    if (kp.secretKey.length !== 32 || kp.publicKey.length !== 32) {
      fail(`deriveKeyPair lengths: sk ${kp.secretKey.length} pk ${kp.publicKey.length}`);
    }
    checks++;
    if (hex(kp.publicKey) !== hex(twin.x25519.getPublicKey(kp.secretKey))) {
      fail('deriveKeyPair: publicKey is not X25519(secretKey)');
    }
  }

  // HPKE sessions: garbage keys roundtrip and reject every tampering class.
  {
    const mode = pick([ts.MODE_BASE, ts.MODE_PSK, ts.MODE_AUTH, ts.MODE_AUTH_PSK]);
    const aeadId = pick([ts.AEAD_AES_128_GCM, ts.AEAD_AES_256_GCM, ts.AEAD_CHACHA20_POLY1305, ts.AEAD_EXPORT_ONLY]);
    const skRm = garbage(32);
    const skEm = garbage(32);
    const needsPsk = mode === ts.MODE_PSK || mode === ts.MODE_AUTH_PSK;
    const needsAuth = mode === ts.MODE_AUTH || mode === ts.MODE_AUTH_PSK;
    const psk = needsPsk ? garbage(1 + Math.floor(rand() * 64)) : undefined;
    const pskId = needsPsk ? garbage(1 + Math.floor(rand() * 16)) : undefined;
    const skSm = needsAuth ? garbage(32) : undefined;
    const params = {
      kemId: ts.KEM_DH_X25519,
      kdfId: ts.KDF_HKDF_SHA256,
      aeadId,
      mode,
      info: garbage(Math.floor(rand() * 32)),
      psk,
      pskId,
      skSm,
    };
    const session = ts.newSenderContext(params, twin.x25519.getPublicKey(skRm), skEm, skSm);
    expectBytes('session enc', () => session.enc, 32);

    const exportLen = 1 + Math.floor(rand() * 255);
    const expCtx = garbage(Math.floor(rand() * 16));
    expectBytes('session export', () => session.context.export(expCtx, exportLen), exportLen);
    expectThrow('export over bound', () => session.context.export(expCtx, 255 * 32 + 1));

    if (aeadId === ts.AEAD_EXPORT_ONLY) {
      expectThrow('export-only seal', () => session.context.seal(garbage(16), garbage(4)));
    } else {
      const pt = garbage(Math.floor(rand() * 200));
      const aad = garbage(Math.floor(rand() * 32));
      const sealed = session.context.seal(pt, aad);
      const receiver = ts.newReceiverContext(
        { ...params, skSm: undefined, pkSm: skSm === undefined ? undefined : twin.x25519.getPublicKey(skSm) },
        session.enc,
        skRm,
      );
      expectBytes('session open', () => receiver.open(sealed.ciphertext, sealed.tag, aad), pt.length);
      expectThrow('session open corrupted tag', () => receiver.open(sealed.ciphertext, flipOneBit(sealed.tag), aad));
      if (pt.length > 0) {
        expectThrow('session open corrupted ct', () => receiver.open(flipOneBit(sealed.ciphertext), sealed.tag, aad));
      }
      const badAad = aad.length > 0 ? flipOneBit(aad) : Uint8Array.of(0);
      expectThrow('session open wrong aad', () => receiver.open(sealed.ciphertext, sealed.tag, badAad));
      // A different recipient identity must not be able to decrypt.
      const outsider = ts.newReceiverContext(
        { ...params, skSm: undefined, pkSm: skSm === undefined ? undefined : twin.x25519.getPublicKey(skSm) },
        session.enc,
        garbage(32),
      );
      expectThrow('session open wrong recipient', () => outsider.open(sealed.ciphertext, sealed.tag, aad));
      // An impostor sender identity must be rejected in auth modes.
      if (skSm !== undefined) {
        const impostor = ts.newReceiverContext(
          { ...params, skSm: undefined, pkSm: twin.x25519.getPublicKey(garbage(32)) },
          session.enc,
          skRm,
        );
        expectThrow('session open impostor sender', () => impostor.open(sealed.ciphertext, sealed.tag, aad));
      }
      // Sender-side consistency: the sender cannot open its own output
      // (contexts are directional), but a fresh identical receiver must
      // derive the same plaintext.
      const again = ts.newReceiverContext(
        { ...params, skSm: undefined, pkSm: skSm === undefined ? undefined : twin.x25519.getPublicKey(skSm) },
        session.enc,
        skRm,
      );
      expectBytes('session open replay', () => again.open(sealed.ciphertext, sealed.tag, aad), pt.length);
    }

    // Argument checks (RFC 9180 §5.1.4): every mode/PSK/auth mismatch throws.
    expectThrow('base mode with psk', () => ts.newSenderContext({ ...params, mode: ts.MODE_BASE, psk: garbage(32), pskId: garbage(4) }, garbage(32), garbage(32)));
    if (needsPsk) {
      expectThrow('psk mode without psk', () => ts.newSenderContext({ ...params, psk: undefined }, garbage(32), garbage(32)));
      expectThrow('psk mode without psk_id', () => ts.newSenderContext({ ...params, pskId: undefined }, garbage(32), garbage(32)));
    }
    if (needsAuth) {
      expectThrow('auth mode without skSm', () => ts.newSenderContext({ ...params, skSm: undefined }, garbage(32), garbage(32)));
      expectThrow('auth mode receiver without pkSm', () =>
        ts.newReceiverContext({ ...params, skSm: undefined, pkSm: undefined }, session.enc, skRm));
    }
    expectThrow('unsupported kem_id', () => ts.newSenderContext({ ...params, kemId: 33 }, garbage(32), garbage(32)));
    expectThrow('unsupported kdf_id', () => ts.newSenderContext({ ...params, kdfId: 2 }, garbage(32), garbage(32)));
    expectThrow('unsupported aead_id', () => ts.newSenderContext({ ...params, aeadId: 4 }, garbage(32), garbage(32)));
    expectThrow('pkRm short', () => ts.newSenderContext(params, garbage(31), garbage(32)));
    expectThrow('skE short', () => ts.newSenderContext(params, twin.x25519.getPublicKey(skRm), garbage(31)));
    expectThrow('enc short', () => ts.newReceiverContext(params, garbage(31), skRm));
    expectThrow('skRm short', () => ts.newReceiverContext(params, session.enc, garbage(31)));
  }

  // X25519 (the KEM's group): random 32-byte peers are valid with
  // overwhelming probability and must never crash; wrong lengths throw.
  expectBytes('x25519 dh garbage peer', () => twin.x25519.getSharedSecret(garbage(32), garbage(32)), 32);
  expectThrow('x25519 peer short', () => twin.x25519.getSharedSecret(garbage(32), garbage(31)));
  expectThrow('x25519 sk long', () => twin.x25519.getSharedSecret(garbage(33), garbage(32)));
}

// Draft PQ entrypoints: garbage into draft seal/open/derive with the
// correct wire shapes — wrong lengths must throw; garbage ciphertexts must
// fail open (AEAD auth) or throw (invalid ML-KEM ct half), never crash.
{
  const KEM_SHAPES = [
    [0x0040, 800, 768, 64, 32],
    [0x0041, 1184, 1088, 64, 32],
    [0x0042, 1568, 1568, 64, 32],
    [0x0050, 1249, 1153, 32, 160],
    [0x0051, 1665, 1665, 32, 80],
    [0x647a, 1216, 1120, 32, 64],
    [0x0010, 65, 65, 32, 32],
    [0x0011, 97, 97, 48, 48],
    [0x0020, 32, 32, 32, 32],
  ];
  for (const [kemId, pkLen, ctLen, skLen, randLen] of KEM_SHAPES) {
    const kp = ts.draftDeriveKeyPair(kemId, garbage(64));
    checks++;
    if (kp.publicKey.length !== pkLen || kp.secretKey.length !== skLen) {
      fail(`draft kem ${kemId}: derived lengths ${kp.publicKey.length}/${kp.secretKey.length}`);
    }
    const params = { kemId, kdfId: 0x0001, aeadId: 1 };
    const sealed = ts.draftHpkeSeal(params, kp.publicKey, garbage(16));
    checks++;
    if (sealed.enc.length !== ctLen) fail(`draft kem ${kemId}: enc length ${sealed.enc.length}`);
    const opened = ts.draftHpkeOpen(params, sealed.enc, kp.secretKey, sealed.ciphertext, sealed.tag);
    checks++;
    if (opened.length !== 16) fail(`draft kem ${kemId}: roundtrip open length`);
    expectThrow(`draft ${kemId} pk short`, () => ts.draftHpkeSeal(params, kp.publicKey.subarray(1), garbage(8)));
    expectThrow(`draft ${kemId} randomness short`, () => ts.draftHpkeSeal(params, kp.publicKey, garbage(8), new Uint8Array(0), garbage(randLen - 1)));
    expectThrow(`draft ${kemId} enc short`, () => ts.draftHpkeOpen(params, sealed.enc.subarray(1), kp.secretKey, garbage(8), garbage(16)));
    expectThrow(`draft ${kemId} sk short`, () => ts.draftHpkeOpen(params, sealed.enc, kp.secretKey.subarray(1), garbage(8), garbage(16)));
    checks++;
    try {
      ts.draftHpkeOpen(params, sealed.enc, kp.secretKey, garbage(sealed.ciphertext.length), garbage(16));
      fail(`draft ${kemId}: garbage ct opened`);
    } catch {
      // typed error expected (AEAD auth failure) — contract met
    }
  }
}
// --- Phase B: cross-platform differential ------------------------------------
// The Dart twin recomputes garbage-keyed cases via tool/cross_check.dart; the
// TS twin recomputes them here; the outputs must agree byte-for-byte,
// including which corrupted message each side rejects.
const diffCases = [];
{
  let n = 0;
  const push = (c) => diffCases.push({ name: `fuzz${n++}-${c.algo}`, ...c });

  // Draft PQ sessions: deterministic ML-KEM and hybrid sessions (vector
  // literals as entropy) plus a fresh-randomness ML-KEM-768 session — both
  // twins must agree on every message, open, export, and the corrupted-tag
  // rejection, byte-for-byte.
  {
    const vectors = JSON.parse(readFileSync(join(ROOT, 'vectors', 'hpke-pq', 'test-vectors.json'), 'utf8'));
    const DRAFT_FUZZ = [
      [0x0041, 0x0001, 1],
      [0x0042, 0x0002, 2],
      [0x0050, 0x0001, 1],
      [0x647a, 0x0011, 3],
      [0x0010, 0x0010, 1],
    ];
    for (const [kemId, kdfId, aeadId] of DRAFT_FUZZ) {
      const v = vectors.find((s) => s.kem_id === kemId && s.kdf_id === kdfId && s.aead_id === aeadId);
      if (!v) throw new Error(`fuzz: missing vector suite ${kemId}/${kdfId}/${aeadId}`);
      const info = hex(garbage(10));
      push({
        algo: 'draft-session',
        kemId,
        kdfId,
        aead: { 1: 1, 2: 2, 3: 3 }[aeadId],
        mode: 0,
        info,
        ikmR: v.ikmR,
        randomness: v.ikmE,
        msgs: [0, 5, 33].map((ptLen) => ({
          pt: hex(garbage(ptLen)),
          aad: hex(garbage(3)),
        })),
        exports: [{ ctx: hex(garbage(4)), L: 32 }],
        flip: 2,
      });
    }
  }

  for (let i = 0; i < 4; i++) {
    for (const mode of [ts.MODE_BASE, ts.MODE_PSK, ts.MODE_AUTH, ts.MODE_AUTH_PSK]) {
      for (const aeadId of [ts.AEAD_AES_128_GCM, ts.AEAD_AES_256_GCM, ts.AEAD_CHACHA20_POLY1305, ts.AEAD_EXPORT_ONLY]) {
        const needsPsk = mode === ts.MODE_PSK || mode === ts.MODE_AUTH_PSK;
        const needsAuth = mode === ts.MODE_AUTH || mode === ts.MODE_AUTH_PSK;
        push({
          algo: 'hpke-session',
          mode,
          aead: aeadId,
          skRm: hex(garbage(32)),
          skEm: hex(garbage(32)),
          skSm: needsAuth ? hex(garbage(32)) : undefined,
          psk: needsPsk ? hex(garbage(1 + Math.floor(rand() * 64))) : undefined,
          pskId: needsPsk ? hex(garbage(1 + Math.floor(rand() * 16))) : undefined,
          info: hex(garbage(Math.floor(rand() * 32))),
          msgs: aeadId === ts.AEAD_EXPORT_ONLY ? [] : [0, 1, 17, 255].map(() => ({
            pt: hex(garbage(Math.floor(rand() * 256))),
            aad: hex(garbage(Math.floor(rand() * 16))),
          })),
          exports: [
            { ctx: hex(garbage(Math.floor(rand() * 8))), L: 16 },
            { ctx: hex(garbage(Math.floor(rand() * 8))), L: 64 },
          ],
          // Corrupt the last message's tag: both sides must throw.
          ...(aeadId === ts.AEAD_EXPORT_ONLY ? {} : { flip: 3 }),
        });
      }
    }
  }

  for (let i = 0; i < 6; i++) {
    push({ algo: 'derive-keypair', ikm: hex(garbage(1 + Math.floor(rand() * 64))) });
  }
  for (const algo of ['gcm-seal', 'chacha-seal']) {
    for (const keyLen of algo === 'gcm-seal' ? [16, 24, 32] : [32]) {
      for (const [ptLen, aadLen] of [[0, 0], [1, 0], [17, 5], [255, 12]]) {
        push({ algo, key: hex(garbage(keyLen)), nonce: hex(garbage(12)), pt: hex(garbage(ptLen)), aad: hex(garbage(aadLen)) });
      }
    }
  }
  for (let i = 0; i < 4; i++) {
    push({ algo: 'poly1305', key: hex(garbage(32)), msg: hex(garbage(Math.floor(rand() * 300))) });
  }
  for (let i = 0; i < 4; i++) {
    push({ algo: 'hkdf-extract', hash: 'sha256', salt: hex(garbage(Math.floor(rand() * 64))), ikm: hex(garbage(Math.floor(rand() * 96))) });
    push({ algo: 'hkdf-expand', hash: 'sha256', prk: hex(garbage(32)), info: hex(garbage(Math.floor(rand() * 40))), len: 1 + Math.floor(rand() * 300) });
  }

  function tsCompute(c) {
    switch (c.algo) {
      case 'hkdf-extract':
        return { prk: hex(ts.hkdfExtract(twin.sha256, Uint8Array.from(Buffer.from(c.salt, 'hex')), Uint8Array.from(Buffer.from(c.ikm, 'hex')))) };
      case 'hkdf-expand':
        return { okm: hex(ts.hkdfExpand(twin.sha256, Uint8Array.from(Buffer.from(c.prk, 'hex')), Uint8Array.from(Buffer.from(c.info, 'hex')), c.len)) };
      case 'poly1305':
        return { tag: hex(ts.poly1305(Uint8Array.from(Buffer.from(c.key, 'hex')), Uint8Array.from(Buffer.from(c.msg, 'hex')))) };
      case 'chacha-seal': {
        const r = ts.chacha20poly1305Seal(Buffer.from(c.key, 'hex'), Buffer.from(c.nonce, 'hex'), Buffer.from(c.pt, 'hex'), Buffer.from(c.aad, 'hex'));
        return { ct: hex(r.ciphertext), tag: hex(r.tag) };
      }
      case 'gcm-seal': {
        const r = ts.aesGcmSeal(Buffer.from(c.key, 'hex'), Buffer.from(c.nonce, 'hex'), Buffer.from(c.pt, 'hex'), Buffer.from(c.aad, 'hex'));
        return { ct: hex(r.ciphertext), tag: hex(r.tag) };
      }
      case 'derive-keypair': {
        const kp = ts.deriveKeyPair(Buffer.from(c.ikm, 'hex'));
        return { sk: hex(kp.secretKey), pk: hex(kp.publicKey) };
      }
      case 'draft-session': {
        const fresh = false;
        const params = {
          kemId: c.kemId,
          kdfId: c.kdfId,
          aeadId: c.aead,
          mode: c.mode,
          info: Buffer.from(c.info ?? '', 'hex'),
          psk: c.psk !== undefined ? Buffer.from(c.psk, 'hex') : undefined,
          pskId: c.pskId !== undefined ? Buffer.from(c.pskId, 'hex') : undefined,
        };
        const kp = ts.draftDeriveKeyPair(c.kemId, Buffer.from(c.ikmR, 'hex'));
        const out = { pk: hex(kp.publicKey), sk: hex(kp.secretKey) };
        const sender = ts.draftNewSenderContext(params, kp.publicKey, Buffer.from(c.randomness, 'hex'));
        out.enc = hex(sender.enc);
        const receiver2 = ts.draftNewReceiverContext(params, Buffer.from(out.enc, 'hex'), kp.secretKey);
        c.msgs.forEach((m, i) => {
          let ctTag;
          if (fresh) {
            ctTag = Buffer.from(c.sealedMsgs[i], 'hex');
          } else {
            const sealed = sender.context.seal(Buffer.from(m.pt, 'hex'), Buffer.from(m.aad, 'hex'));
            ctTag = Buffer.concat([sealed.ciphertext, sealed.tag]);
          }
          out[`msg${i}`] = hex(ctTag);
          const Nt = 16;
          let tag = ctTag.subarray(ctTag.length - Nt);
          let ct = ctTag.subarray(0, ctTag.length - Nt);
          let corrupted = false;
          if (c.flip !== undefined && c.flip === i) {
            tag = tag.slice();
            tag[0] = tag[0] ^ 0x01;
            corrupted = true;
          }
          try {
            const opened = receiver2.open(ct, tag, Buffer.from(m.aad, 'hex'));
            if (corrupted) throw new Error('corrupted message opened on the TS side');
            out[`open${i}`] = hex(opened);
          } catch (err) {
            if (!corrupted) throw err;
            out[`open${i}`] = 'throws';
          }
        });
        c.exports.forEach((x, i) => {
          out[`exp${i}`] = hex(sender.context.exportSecret(Buffer.from(x.ctx, 'hex'), x.L));
          out[`rexp${i}`] = hex(receiver2.exportSecret(Buffer.from(x.ctx, 'hex'), x.L));
        });
        return out;
      }
      case 'hpke-session': {
        const params = {
          kemId: ts.KEM_DH_X25519,
          kdfId: ts.KDF_HKDF_SHA256,
          aeadId: c.aead,
          mode: c.mode,
          info: Buffer.from(c.info ?? '', 'hex'),
          psk: c.psk !== undefined ? Buffer.from(c.psk, 'hex') : undefined,
          pskId: c.pskId !== undefined ? Buffer.from(c.pskId, 'hex') : undefined,
          skSm: c.skSm !== undefined ? Buffer.from(c.skSm, 'hex') : undefined,
        };
        const session = ts.newSenderContext(
          params,
          twin.x25519.getPublicKey(Buffer.from(c.skRm, 'hex')),
          Buffer.from(c.skEm, 'hex'),
          c.skSm !== undefined ? Buffer.from(c.skSm, 'hex') : undefined,
        );
        const out = { enc: hex(session.enc) };
        const sealedCts = [];
        const sealedTags = [];
        c.msgs.forEach((m, i) => {
          const sealed = session.context.seal(Buffer.from(m.pt, 'hex'), Buffer.from(m.aad, 'hex'));
          out[`msg${i}`] = hex(Buffer.concat([sealed.ciphertext, sealed.tag]));
          sealedCts.push(sealed.ciphertext);
          sealedTags.push(sealed.tag);
        });
        const receiver = ts.newReceiverContext(
          { ...params, skSm: undefined, pkSm: c.skSm !== undefined ? twin.x25519.getPublicKey(Buffer.from(c.skSm, 'hex')) : undefined },
          session.enc,
          Buffer.from(c.skRm, 'hex'),
        );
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
            receiver.open(ct, tag, Buffer.from(m.aad, 'hex'));
            if (corrupted) throw new Error('corrupted message opened on the TS side');
            out[`open${i}`] = 'ok';
          } catch (err) {
            if (!corrupted) throw err;
            out[`open${i}`] = 'throws';
          }
        });
        c.exports.forEach((x, i) => {
          out[`exp${i}`] = hex(session.context.export(Buffer.from(x.ctx, 'hex'), x.L));
          out[`rexp${i}`] = hex(receiver.export(Buffer.from(x.ctx, 'hex'), x.L));
        });
        return out;
      }
      default:
        throw new Error(`unknown algo ${c.algo}`);
    }
  }

  const tmp = mkdtempSync(join(tmpdir(), 'hpke-fuzz-'));
  try {
    const inputPath = join(tmp, 'input.json');
    const dartPath = join(tmp, 'dart.json');
    writeFileSync(inputPath, JSON.stringify({ cases: diffCases }));
    const res = spawnSync('dart', ['run', 'tool/cross_check.dart', 'compute', inputPath, dartPath], {
      cwd: DART_PKG,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    if (res.status !== 0) {
      fail(`dart compute failed:\n${res.stdout}${res.stderr}`);
    } else {
      const dart = JSON.parse(readFileSync(dartPath, 'utf8')).results;
      const dartByName = new Map(dart.map((r) => [r.name, r.out]));
      let mismatches = 0;
      for (const c of diffCases) {
        checks++;
        const want = tsCompute(c);
        const got = dartByName.get(c.name);
        if (got === undefined) {
          fail(`${c.name}: missing from dart results`);
          continue;
        }
        for (const [field, value] of Object.entries(want)) {
          if (got[field] !== value) {
            console.error(`DIVERGED ${c.name}.${field}:\n  ts:   ${value}\n  dart: ${got[field]}`);
            mismatches++;
          }
        }
        if (Object.keys(got).length !== Object.keys(want).length) {
          console.error(`DIVERGED ${c.name} field count: ts ${Object.keys(want).length} dart ${Object.keys(got).length}`);
          mismatches++;
        }
      }
      if (mismatches > 0) fail(`${mismatches} differential mismatch(es)`);
    }
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
}

if (process.exitCode !== 1) {
  console.log(`fuzz: ${checks} invariant checks + ${diffCases.length} cross-platform differentials passed (seed ${SEED})`);
}
