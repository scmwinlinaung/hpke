// Suite parity: the Dart twin (packages/hpke/lib/src/hpke.dart) and the npm
// twin (packages/hpke-js/src/hpke.ts) must declare the SAME RFC 9180 suite
// registry — KEM, KDF, AEAD, and mode IDs. A divergence means one language
// speaks a suite the other doesn't, so their docs and test coverage would
// drift apart. CI blocks that.
//
//   node scripts/check-suite-parity.mjs

import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = dirname(dirname(fileURLToPath(import.meta.url)));
const DART_HPKE = join(ROOT, 'packages', 'hpke', 'lib', 'src', 'hpke.dart');
const TS_HPKE = join(ROOT, 'packages', 'hpke-js', 'src', 'hpke.ts');

// RFC 9180 §7 suite IDs, with each twin's spelling (Dart lowerCamelCase /
// TypeScript SCREAMING_SNAKE_CASE).
const SUITES = [
  ['kem_dh_x25519', 'kemDhX25519', 'KEM_DH_X25519'],
  ['kdf_hkdf_sha256', 'kdfHkdfSha256', 'KDF_HKDF_SHA256'],
  ['aead_aes_128_gcm', 'aeadAes128Gcm', 'AEAD_AES_128_GCM'],
  ['aead_aes_256_gcm', 'aeadAes256Gcm', 'AEAD_AES_256_GCM'],
  ['aead_chacha20_poly1305', 'aeadChaCha20Poly1305', 'AEAD_CHACHA20_POLY1305'],
  ['aead_export_only', 'aeadExportOnly', 'AEAD_EXPORT_ONLY'],
  ['mode_base', 'modeBase', 'MODE_BASE'],
  ['mode_psk', 'modePsk', 'MODE_PSK'],
  ['mode_auth', 'modeAuth', 'MODE_AUTH'],
  ['mode_auth_psk', 'modeAuthPsk', 'MODE_AUTH_PSK'],
];

const dartSrc = readFileSync(DART_HPKE, 'utf8');
const tsSrc = readFileSync(TS_HPKE, 'utf8');

// Number() (not parseInt) so the hex 0xffff literal parses as 65535.
const readValue = (src, pattern) => {
  const m = src.match(pattern);
  return m ? Number(m[1]) : undefined;
};

const problems = [];
for (const [rfc, dartName, tsName] of SUITES) {
  const d = readValue(dartSrc, new RegExp(`\\bconst int ${dartName} = (\\w+);`));
  const t = readValue(tsSrc, new RegExp(`\\bexport const ${tsName} = (\\w+);`));
  if (d === undefined || t === undefined) {
    const missing = [d === undefined ? 'dart' : null, t === undefined ? 'ts' : null].filter(Boolean).join(' and ');
    problems.push(`${rfc}: missing from ${missing}`);
  } else if (d !== t) {
    problems.push(`${rfc}: dart=${d} ts=${t}`);
  }
}

if (problems.length > 0) {
  console.error(`suite parity FAILED (${problems.length} divergence(s)):`);
  for (const p of problems) console.error(`  - ${p}`);
  process.exit(1);
}
console.log(`suite parity: ${SUITES.length} suite id(s) identical across dart and ts`);
