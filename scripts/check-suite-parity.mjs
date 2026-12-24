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

// draft-ietf-hpke-pq ids (draft module), same parity rule.
const DRAFT_SUITES = [
  ['draft_kem_ml_kem_512', 'draftKemMlKem512', 'DRAFT_KEM_ML_KEM_512'],
  ['draft_kem_ml_kem_768', 'draftKemMlKem768', 'DRAFT_KEM_ML_KEM_768'],
  ['draft_kem_ml_kem_1024', 'draftKemMlKem1024', 'DRAFT_KEM_ML_KEM_1024'],
  ['draft_kem_mlkem768_p256', 'draftKemMlkem768P256', 'DRAFT_KEM_MLKEM768_P256'],
  ['draft_kem_mlkem1024_p384', 'draftKemMlkem1024P384', 'DRAFT_KEM_MLKEM1024_P384'],
  ['draft_kem_mlkem768_x25519', 'draftKemMlkem768X25519', 'DRAFT_KEM_MLKEM768_X25519'],
  ['draft_kem_dh_p256', 'draftKemDhP256', 'DRAFT_KEM_DH_P256'],
  ['draft_kem_dh_p384', 'draftKemDhP384', 'DRAFT_KEM_DH_P384'],
  ['draft_kem_dh_x25519', 'draftKemDhX25519', 'DRAFT_KEM_DH_X25519'],
  ['draft_kdf_hkdf_sha256', 'draftKdfHkdfSha256', 'DRAFT_KDF_HKDF_SHA256'],
  ['draft_kdf_hkdf_sha384', 'draftKdfHkdfSha384', 'DRAFT_KDF_HKDF_SHA384'],
  ['draft_kdf_hkdf_sha512', 'draftKdfHkdfSha512', 'DRAFT_KDF_HKDF_SHA512'],
  ['draft_kdf_shake128', 'draftKdfShake128', 'DRAFT_KDF_SHAKE128'],
  ['draft_kdf_shake256', 'draftKdfShake256', 'DRAFT_KDF_SHAKE256'],
  ['draft_kdf_turboshake128', 'draftKdfTurboShake128', 'DRAFT_KDF_TURBOSHAKE128'],
  ['draft_kdf_turboshake256', 'draftKdfTurboShake256', 'DRAFT_KDF_TURBOSHAKE256'],
  ['draft_mode_base', 'draftModeBase', 'DRAFT_MODE_BASE'],
  ['draft_mode_psk', 'draftModePsk', 'DRAFT_MODE_PSK'],
];

const DART_DRAFT = join(ROOT, 'packages', 'hpke', 'lib', 'src', 'draft.dart');
const TS_DRAFT = join(ROOT, 'packages', 'hpke-js', 'src', 'draft.ts');
const dartDraftSrc = readFileSync(DART_DRAFT, 'utf8');
const tsDraftSrc = readFileSync(TS_DRAFT, 'utf8');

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
// Draft ids: Dart `const int name = ...;` / TS `export const NAME = ...;`
// (Dart draft module declares hex literals without 0x-mangling either way).
let draftProblems = 0;
for (const [rfc, dartName, tsName] of DRAFT_SUITES) {
  const d = readValue(dartDraftSrc, new RegExp(`\\bconst int ${dartName} = (\\w+);`));
  const t = readValue(tsDraftSrc, new RegExp(`\\bexport const ${tsName} = (\\w+);`));
  if (d === undefined || t === undefined) {
    const missing = [d === undefined ? 'dart' : null, t === undefined ? 'ts' : null].filter(Boolean).join(' and ');
    console.error(`draft ${rfc}: missing from ${missing}`);
    draftProblems++;
  } else if (d !== t) {
    console.error(`draft ${rfc}: dart=${d} ts=${t}`);
    draftProblems++;
  }
}
if (draftProblems > 0) {
  console.error(`suite parity FAILED (${draftProblems} draft divergence(s))`);
  process.exit(1);
}
console.log(`suite parity: ${SUITES.length} RFC + ${DRAFT_SUITES.length} draft id(s) identical across dart and ts`);
