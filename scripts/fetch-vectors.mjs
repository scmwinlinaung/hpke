// Vendors official test vectors into vectors/ so both test suites read one
// committed source of truth. Offline after the first run; CI fetches only
// when files are missing (or with --force to refresh).
//
//   node scripts/fetch-vectors.mjs [--force]
//
// Sources, in the order they gate implementation rungs:
//   RFC 9180  — HPKE: Appendix A.1–A.11 suite vectors (setup key schedule,
//               per-sequence encryptions, exported values), parsed from the
//               authoritative RFC text.
//   RFC 5869  — HKDF: Appendix A test cases (PRK/OKM for SHA-256 and SHA-1).
//   RFC 8439  — ChaCha20-Poly1305: §2.8.2 AEAD test vector, parsed from the
//               RFC text.
//   Wycheproof — AES-GCM (normal/edge/btv cases incl. malleability) and
//               ChaCha20-Poly1305 test JSONs, vendored verbatim.
//
// The raw RFC texts and Wycheproof JSONs are committed alongside the parsed
// fixtures so every number in the test suites is traceable to its source.

import { mkdirSync, writeFileSync, existsSync, readFileSync } from 'node:fs';
import { createCipheriv, randomBytes } from 'node:crypto';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = dirname(dirname(fileURLToPath(import.meta.url)));
const RFC_DIR = join(ROOT, 'vectors', 'rfc');
const HPKE_DIR = join(ROOT, 'vectors', 'rfc9180');
const HKDF_DIR = join(ROOT, 'vectors', 'hkdf');
const CHACHA_DIR = join(ROOT, 'vectors', 'chacha20poly1305');
const GCM_DIR = join(ROOT, 'vectors', 'aes-gcm');
const WYCHEPROOF_BASE = 'https://raw.githubusercontent.com/google/wycheproof/master/testvectors_v1';
const RFC_BASE = 'https://www.rfc-editor.org/rfc';

const force = process.argv.includes('--force');

async function fetchRfc(number) {
  const dest = join(RFC_DIR, `rfc${number}.txt`);
  if (!force && existsSync(dest)) return readFileSync(dest, 'utf8');
  const res = await fetch(`${RFC_BASE}/rfc${number}.txt`);
  if (!res.ok) throw new Error(`fetch failed for rfc${number}: HTTP ${res.status}`);
  const text = await res.text();
  if (!text.includes('Abstract')) throw new Error(`rfc${number} does not look like an RFC`);
  mkdirSync(RFC_DIR, { recursive: true });
  writeFileSync(dest, text);
  console.log(`fetched  rfc${number}.txt (${text.split('\n').length} lines)`);
  return text;
}

async function fetchWycheproof(name) {
  const res = await fetch(`${WYCHEPROOF_BASE}/${name}`);
  if (!res.ok) throw new Error(`fetch failed for ${name}: HTTP ${res.status}`);
  const body = await res.text();
  const json = JSON.parse(body);
  if (json.testGroups === undefined) throw new Error(`${name} has no testGroups`);
  console.log(`fetched  ${name} (${json.testGroups.length} groups)`);
  return body;
}

// Field-record parser: RFC vector sections are blank-line-separated records;
// a record is a run of `field: value` entries whose hex may wrap onto more
// indented lines. Continuations append until the next `field:` or the end.
function parseRecords(lines) {
  const records = [];
  let current = null;
  for (const line of lines) {
    const field = line.match(/^\s{2,3}([A-Za-z_][\w ]*?):\s*(.*)$/);
    if (field) {
      if (current === null) records.push((current = {}));
      current[field[1]] = field[2].trim();
    } else if (current !== null && /^\s{2,3}\S/.test(line)) {
      const key = Object.keys(current).at(-1);
      current[key] += line.trim();
    } else if (line.trim() === '') {
      current = null;
    }
  }
  return records;
}

function hex(record, field) {
  const value = record[field];
  if (value === undefined) throw new Error(`missing field ${field} in ${JSON.stringify(record)}`);
  const h = value.replace(/ /g, '');
  if (!/^[0-9a-fA-F]*$/.test(h)) throw new Error(`field ${field} is not hex: ${value}`);
  return h.toLowerCase();
}

// ---------------------------------------------------------------- RFC 9180 --
function parseRfc9180(text) {
  const lines = text.split('\n');
  // Suite sections are top-level headings "A.<n>.  <title>"; sub-sections
  // (A.<n>.<m>.) belong to the enclosing suite.
  const suiteStarts = [];
  for (let i = 0; i < lines.length; i++) {
    const m = lines[i].match(/^A\.(\d+)\.  (\S.*)$/);
    if (m) suiteStarts.push({ n: Number(m[1]), title: m[2].trim(), start: i + 1 });
  }
  const suites = suiteStarts.map((s, idx) => {
    const end = idx + 1 < suiteStarts.length ? suiteStarts[idx + 1].start : lines.length;
    const body = lines.slice(s.start, end);
    const out = { section: `A.${s.n}.`, title: s.title };

    // Setup sections: A.<n>.<m>. headings partition Base/PSK/Auth/AuthPSK.
    const setupHeadings = [];
    for (let i = 0; i < body.length; i++) {
      const m = body[i].match(/^A\.\d+\.(\d+)\.  (\S.*)$/);
      if (m) setupHeadings.push({ sub: Number(m[1]), title: m[2].trim(), rel: i });
    }
    const setups = setupHeadings.map((h, idx) => {
      const endRel = idx + 1 < setupHeadings.length ? setupHeadings[idx + 1].rel : body.length;
      const part = body.slice(h.rel + 1, endRel);
      const records = parseRecords(part);
      const setup = { kind: h.title.replace(/ Setup Information.*/i, '').toLowerCase() };
      const hdr = records[0];
      setup.mode = Number(hdr['mode']);
      setup.kem_id = Number(hdr['kem_id']);
      setup.kdf_id = Number(hdr['kdf_id']);
      setup.aead_id = Number(hdr['aead_id']);
      for (const k of ['info', 'ikmE', 'pkEm', 'skEm', 'ikmR', 'pkRm', 'skRm', 'ikmS', 'pkSm', 'skSm', 'psk', 'psk_id', 'enc', 'shared_secret', 'key_schedule_context', 'secret', 'key', 'base_nonce', 'exporter_secret']) {
        if (hdr[k] !== undefined) setup[k] = hex(hdr, k);
      }
      // Sub-partitions inside a setup: Encryptions / Exported Values,
      // matched by title (numbering shifts in the Export-Only suite, where
      // Exported Values is the first sub-section).
      const partLines = part;
      const encIdx = partLines.findIndex((l) => /^A\.\d+\.\d+\.\d+\.\s+Encryptions$/.test(l.trim()));
      const expIdx = partLines.findIndex((l) => /^A\.\d+\.\d+\.\d+\.\s+Exported Values$/.test(l.trim()));
      const encLines = encIdx !== -1 ? partLines.slice(encIdx, expIdx !== -1 ? expIdx : partLines.length) : [];
      const expLines = expIdx !== -1 ? partLines.slice(expIdx) : [];
      setup.encryptions = [];
      for (const rec of parseRecords(encLines)) {
        if (rec['sequence number'] === undefined) continue;
        setup.encryptions.push({
          sequence: Number(rec['sequence number']),
          pt: hex(rec, 'pt'),
          aad: hex(rec, 'aad'),
          nonce: hex(rec, 'nonce'),
          ct: hex(rec, 'ct'),
        });
      }
      setup.exports = [];
      for (const rec of parseRecords(expLines)) {
        if (rec.L === undefined) continue;
        setup.exports.push({
          exporter_context: rec.exporter_context ?? '',
          L: Number(rec.L),
          exported_value: hex(rec, 'exported_value'),
        });
      }
      return setup;
    });
    return { ...out, setups };
  });
  return suites;
}

// ---------------------------------------------------------------- RFC 5869 --
function parseRfc5869(text) {
  // "A.1.  Test Case 1" headings; `Field = 0x…` entries whose hex may wrap
  // on deeper-indented lines ending with "(N octets)" annotations.
  const cases = [];
  const lines = text.split('\n');
  let current = null;
  const fieldRe = /^\s{3}(Hash|IKM|salt|info|L|PRK|OKM)\s*=\s*(.*)$/;
  for (const line of lines) {
    const heading = line.match(/^A\.\d+\.\s+Test Case \d+$/);
    if (heading) {
      current = { name: heading[0].replace(/^A\.\d+\.\s+/, '').trim() };
      cases.push(current);
      continue;
    }
    if (current === null) continue;
    const field = line.match(fieldRe);
    if (field) {
      current[field[1]] = field[2].trim().replace(/\s*\(\d+ octets\)$/, '');
    } else if (/^\s{6,}\S/.test(line) && Object.keys(current).length > 0) {
      const key = Object.keys(current).at(-1);
      current[key] += ' ' + line.trim().replace(/\s*\(\d+ octets\)$/, '');
    }
  }
  for (const c of cases) {
    for (const k of Object.keys(c)) {
      if (k === 'name' || k === 'Hash') continue;
      if (k === 'L') { c.L = Number(c.L); continue; }
      if (/not provided/i.test(c[k])) { c[k] = ''; continue; }
      c[k] = c[k].replace(/^0x/, '').replace(/ /g, '').toLowerCase();
      if (!/^[0-9a-f]*$/.test(c[k])) throw new Error(`rfc5869: ${c.name} field ${k} is not hex: ${c[k]}`);
    }
  }
  return cases;
}

// ---------------------------------------------------------------- RFC 8439 --
// Four vectors, each from its own section: ChaCha20 block function (§2.3.2),
// ChaCha20 cipher (§2.4.2), Poly1305 MAC (§2.5.2), AEAD construction (§2.8.2).
// Hex appears in three formats, each with its own parser: `xx:` bullets that
// wrap mid-byte onto indented lines, 16-per-row hexdumps with offset and ASCII
// columns, and colon-separated single lines. Section bodies are sliced from
// line-start headings — indexOf would hit the table of contents first.
const RFC8439_HEXDUMP_ROW = /^\s{1,5}\d{1,3}\s{2}((?:[0-9a-f]{2} ){1,16})/;

function grabSection(text, headingRe) {
  const lines = text.split('\n');
  const starts = [];
  for (let i = 0; i < lines.length; i++) {
    if (/^\d+(\.\d+)*\.  \S/.test(lines[i])) starts.push(i);
  }
  const start = starts.find((i) => headingRe.test(lines[i]));
  if (start === undefined) throw new Error(`rfc8439: no section matches ${headingRe}`);
  const end = starts.find((i) => i > start) ?? lines.length;
  return lines.slice(start, end);
}

function hexdumpAfter(lines, labelRe) {
  const i = lines.findIndex((l) => labelRe.test(l));
  if (i === -1) throw new Error(`rfc8439: hexdump label ${labelRe} not found`);
  let h = '';
  for (const line of lines.slice(i + 1)) {
    const m = line.match(RFC8439_HEXDUMP_ROW);
    if (!m) break;
    h += m[1].replace(/ /g, '');
  }
  if (h === '') throw new Error(`rfc8439: no hexdump rows after ${labelRe}`);
  return h;
}

// `o  Key = 00:01:…` bullets whose hex wraps mid-byte onto indented
// continuation lines; the value ends at the first sentence boundary (".  ")
// or the next non-indented line. Stripping colons/spaces glues mid-byte
// wraps back together.
function bulletHexAfter(lines, labelRe) {
  const i = lines.findIndex((l) => labelRe.test(l));
  if (i === -1) throw new Error(`rfc8439: bullet label ${labelRe} not found`);
  let h = '';
  for (let j = i; j < lines.length; j++) {
    const piece = j === i ? lines[j].slice(lines[j].search(/[=:]/) + 1) : lines[j];
    // Value ends at a sentence period (".  " mid-line or "." at line end).
    const cut = piece.search(/\.(?=\s|$)/);
    h += cut !== -1 ? piece.slice(0, cut) : piece;
    if (cut !== -1 || (j > i && !/^\s{5,}/.test(lines[j]))) break;
  }
  h = h.replace(/[:()\s]/g, '').toLowerCase();
  if (!/^[0-9a-f]*$/.test(h)) throw new Error(`rfc8439: bullet ${labelRe} is not hex: ${h}`);
  return h;
}

function tagAfter(lines, labelRe) {
  const i = lines.findIndex((l) => labelRe.test(l));
  if (i === -1) throw new Error(`rfc8439: tag label ${labelRe} not found`);
  let raw = lines[i].slice(lines[i].indexOf(':') + 1).trim();
  if (raw === '') raw = (lines[i + 1] ?? '').trim();
  const h = raw.replace(/:/g, '').toLowerCase();
  if (!/^[0-9a-f]{32}$/.test(h)) throw new Error(`rfc8439: tag is not 16 bytes: ${raw}`);
  return h;
}

function colonLinesAfter(lines, labelRe) {
  const i = lines.findIndex((l) => labelRe.test(l));
  if (i === -1) throw new Error(`rfc8439: label ${labelRe} not found`);
  let h = '';
  for (const line of lines.slice(i + 1)) {
    const t = line.trim();
    if (!/^[0-9a-f]{2}(:[0-9a-f]{2})*:?$/.test(t)) break;
    h += t.replace(/:/g, '');
  }
  if (h === '') throw new Error(`rfc8439: no colon-hex lines after ${labelRe}`);
  return h;
}

function parseRfc8439(text) {
  const block = grabSection(text, /^2\.3\.2\./);
  const cipher = grabSection(text, /^2\.4\.2\./);
  const poly = grabSection(text, /^2\.5\.2\./);
  const aead = grabSection(text, /^2\.8\.2\./);
  const fixedCommon = hexdumpAfter(aead, /^   32-bit fixed-common part:$/);
  const iv = hexdumpAfter(aead, /^   IV:$/);
  return {
    chacha20Block: {
      key: bulletHexAfter(block, / o  Key =/),
      nonce: bulletHexAfter(block, / o  Nonce =/),
      counter: Number(bulletHexAfter(block, / o  Block Count =/)),
      block: hexdumpAfter(block, /^  Serialized Block:$/),
    },
    chacha20: {
      key: bulletHexAfter(cipher, / o  Key =/),
      nonce: bulletHexAfter(cipher, / o  Nonce =/),
      counter: Number(bulletHexAfter(cipher, / o  Initial Counter =/)),
      pt: hexdumpAfter(cipher, /^  Plaintext Sunscreen:$/),
      ct: hexdumpAfter(cipher, /^  Ciphertext Sunscreen:$/),
      keystream: colonLinesAfter(cipher, /^   Keystream:$/),
    },
    poly1305: {
      key: bulletHexAfter(poly, / o  Key Material:/),
      msg: hexdumpAfter(poly, /^  Message to be Authenticated:$/),
      tag: tagAfter(poly, /^   Tag:/),
    },
    aead: {
      key: hexdumpAfter(aead, /^  Key:$/),
      // ChaCha20 AEAD nonce = 4-byte little-endian block counter + IV.
      fixedCommon,
      iv,
      nonce: fixedCommon + iv,
      aad: hexdumpAfter(aead, /^   AAD:$/),
      pt: hexdumpAfter(aead, /^  Plaintext:$/),
      otk: hexdumpAfter(aead, /^  Poly1305 Key:$/),
      ct: hexdumpAfter(aead, /^  Ciphertext:$/),
      keystream: colonLinesAfter(aead, /^   keystream bytes:$/),
      tag: tagAfter(aead, /^   Tag:/),
    },
  };
}

// ---------------------------------------------------------------- AES-ECB --
// Raw AES block-cipher differential. The FIPS 197 Appendix C worked examples
// are committed only after OpenSSL agrees with the official constants (a
// transcription from the standard can never silently survive), and every
// key size gets additional OpenSSL-backed random-block cases. GCM in both
// twins reduces to these blocks, so this pins the cipher core
// independently of the GHASH layer.

function aesEcbBlock(keyHex, ptHex) {
  const cipher = createCipheriv(`aes-${keyHex.length * 4}-ecb`, Buffer.from(keyHex, 'hex'), null);
  cipher.setAutoPadding(false); // raw block cipher, no PKCS#7
  const out = cipher.update(Buffer.from(ptHex, 'hex')).toString('hex') + cipher.final().toString('hex');
  cipher.destroy();
  return out.toLowerCase();
}

function makeAesEcbFixture() {
  const fipsCases = [
    {
      name: 'FIPS 197 C.1 AES-128',
      key: '000102030405060708090a0b0c0d0e0f',
      pt: '00112233445566778899aabbccddeeff',
      ct: '69c4e0d86a7b0430d8cdb78070b4c55a',
    },
    {
      name: 'FIPS 197 C.2 AES-192',
      key: '000102030405060708090a0b0c0d0e0f1011121314151617',
      pt: '00112233445566778899aabbccddeeff',
      ct: 'dda97ca4864cdfe06eaf70a0ec0d7191',
    },
    {
      name: 'FIPS 197 C.3 AES-256',
      key: '000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f',
      pt: '00112233445566778899aabbccddeeff',
      ct: '8ea2b7ca516745bfeafc49904b496089',
    },
  ];
  for (const c of fipsCases) {
    const actual = aesEcbBlock(c.key, c.pt);
    if (actual !== c.ct) {
      throw new Error(`aes-ecb: ${c.name} official constant disagrees with OpenSSL (${actual})`);
    }
    console.log(`checked  ${c.name} — OpenSSL agrees with the FIPS 197 constant`);
  }
  const cases = fipsCases.map((c) => ({ name: c.name, keySize: c.key.length * 4, key: c.key, pt: c.pt, ct: c.ct }));
  for (const keyLen of [16, 24, 32]) {
    for (let i = 0; i < 64; i++) {
      const key = randomBytes(keyLen).toString('hex');
      const pt = randomBytes(16).toString('hex');
      cases.push({
        name: `random AES-${keyLen * 8} #${i}`,
        keySize: keyLen * 8,
        key,
        pt,
        ct: aesEcbBlock(key, pt),
      });
    }
  }
  return cases;
}

// ------------------------------------------------------------------- write --
const rfc9180 = parseRfc9180(await fetchRfc(9180));
if (rfc9180.length < 5 || rfc9180.some((s) => s.setups.length !== 4)) {
  throw new Error(`rfc9180 parse looks wrong: ${rfc9180.length} suites, setups per suite: ${rfc9180.map((s) => s.setups.length).join(',')}`);
}
mkdirSync(HPKE_DIR, { recursive: true });
const index = [];
for (const suite of rfc9180) {
  const file = `${suite.section.replace(/\./g, '-').toLowerCase()}.json`;
  const setups = suite.setups;
  const summary = `${suite.title} — modes ${setups.map((s) => s.mode).join(',')} (kem ${setups[0].kem_id}/kdf ${setups[0].kdf_id}/aead ${setups[0].aead_id}), ${setups.reduce((n, s) => n + s.encryptions.length, 0)} encryptions, ${setups.reduce((n, s) => n + s.exports.length, 0)} exports`;
  console.log(`parsed   ${suite.section} ${summary}`);
  writeFileSync(join(HPKE_DIR, file), JSON.stringify(suite, null, 2) + '\n');
  index.push({ section: suite.section, title: suite.title, file, mode: setups[0].mode, kem_id: setups[0].kem_id, kdf_id: setups[0].kdf_id, aead_id: setups[0].aead_id, setups: setups.map((s) => s.kind) });
}
writeFileSync(join(HPKE_DIR, 'index.json'), JSON.stringify(index, null, 2) + '\n');
console.log(`wrote    ${rfc9180.length} HPKE suites + index.json`);

const hkdf = parseRfc5869(await fetchRfc(5869));
const hkdfSha256 = hkdf.filter((c) => c.Hash === 'SHA-256');
if (hkdfSha256.length < 3) throw new Error(`rfc5869 parse looks wrong: ${hkdf.length} cases`);
mkdirSync(HKDF_DIR, { recursive: true });
writeFileSync(join(HKDF_DIR, 'rfc5869.json'), JSON.stringify(hkdf, null, 2) + '\n');
console.log(`wrote    rfc5869.json (${hkdf.length} cases)`);

const rfc8439 = parseRfc8439(await fetchRfc(8439));
// The RFC's own keystream ⊕ plaintext = ciphertext identity proves the
// hexdump parsing is byte-correct before any implementation exists.
const xorHex = (a, b) =>
  Buffer.from(a, 'hex').map((byte, i) => byte ^ parseInt(b.slice(i * 2, i * 2 + 2), 16)).toString('hex');
if (xorHex(rfc8439.chacha20.keystream, rfc8439.chacha20.pt) !== rfc8439.chacha20.ct) {
  throw new Error('rfc8439 §2.4.2: keystream xor pt != ct — hexdump parse is wrong');
}
if (xorHex(rfc8439.aead.keystream, rfc8439.aead.pt) !== rfc8439.aead.ct) {
  throw new Error('rfc8439 §2.8.2: keystream xor pt != ct — hexdump parse is wrong');
}
if (rfc8439.aead.nonce.length !== 24 || rfc8439.aead.key.length !== 64 || rfc8439.aead.otk.length !== 64) {
  throw new Error('rfc8439 §2.8.2: key/nonce/OTK lengths look wrong');
}
if (rfc8439.chacha20Block.block.length !== 128 || rfc8439.poly1305.key.length !== 64 || rfc8439.poly1305.msg.length !== 68) {
  throw new Error('rfc8439: block/poly1305 lengths look wrong');
}
mkdirSync(CHACHA_DIR, { recursive: true });
writeFileSync(join(CHACHA_DIR, 'rfc8439.json'), JSON.stringify(rfc8439, null, 2) + '\n');
console.log(`wrote    rfc8439.json (block + cipher + poly1305 + AEAD vectors)`);

for (const name of ['aes_gcm_test.json', 'chacha20_poly1305_test.json']) {
  const dest = name.startsWith('aes') ? join(GCM_DIR, name) : join(CHACHA_DIR, name);
  if (!force && existsSync(dest)) {
    console.log(`exists   ${name}`);
    continue;
  }
  const body = await fetchWycheproof(name);
  mkdirSync(dirname(dest), { recursive: true });
  writeFileSync(dest, body);
  console.log(`wrote    ${dest.replace(ROOT + '/', '')}`);
}

// ------------------------------------------------------------ hpke-pq draft --
// draft-ietf-hpke-pq (official test vectors from the draft authors' repo,
// hpkewg/hpke-pq). 13 suites, all mode 0: ML-KEM-512/768/1024 (kem 0x40-42),
// MLKEM768-P256 (0x50), MLKEM1024-P384 (0x51), MLKEM768-X25519 (0x647a),
// plus classical DHKEM rows for SHAKE/TurboSHAKE KDF coverage
// (P-256 0x10, P-384 0x11, X25519 0x20, X448 0x21). Each suite: setup
// fields + 10 encryptions + 5 exports. The X448 row is vendored but marked
// replayable: false (no X448 anywhere in this repo's dependency tree).
const HPKE_PQ_BASE =
  'https://raw.githubusercontent.com/hpkewg/hpke-pq/main/test-vectors.json';
const HPKE_PQ_DIR = join(ROOT, 'vectors', 'hpke-pq');
{
  const dest = join(HPKE_PQ_DIR, 'test-vectors.json');
  let cases;
  if (!force && existsSync(dest)) {
    cases = JSON.parse(readFileSync(dest, 'utf8'));
    console.log(`exists   vectors/hpke-pq/test-vectors.json`);
  } else {
    const res = await fetch(HPKE_PQ_BASE);
    if (!res.ok) throw new Error(`fetch failed for hpke-pq vectors: HTTP ${res.status}`);
    cases = await res.json();
    mkdirSync(HPKE_PQ_DIR, { recursive: true });
    writeFileSync(dest, JSON.stringify(cases, null, 1));
    console.log(`wrote    vectors/hpke-pq/test-vectors.json (${cases.length} suites)`);
  }
  // Structural sanity on every run (committed fixture included): the draft
  // shape is stable, so drift must fail loudly.
  if (!Array.isArray(cases) || cases.length !== 13) {
    throw new Error(`hpke-pq: expected 13 suites, got ${Array.isArray(cases) ? cases.length : typeof cases}`);
  }
  for (const c of cases) {
    if (c.mode !== 0) throw new Error(`hpke-pq: suite kem=${c.kem_id} is not base mode`);
    if (!Array.isArray(c.encryptions) || c.encryptions.length !== 10) {
      throw new Error(`hpke-pq: suite kem=${c.kem_id} kdf=${c.kdf_id} has ${c.encryptions?.length} encryptions, expected 10`);
    }
    if (!Array.isArray(c.exports) || c.exports.length !== 5) {
      throw new Error(`hpke-pq: suite kem=${c.kem_id} kdf=${c.kdf_id} has ${c.exports?.length} exports, expected 5`);
    }
  }
  const expected = [
    [64, 1, 1], [65, 1, 1], [66, 2, 2], [80, 1, 1], [25722, 1, 3], [81, 2, 2],
    [16, 16, 1], [17, 17, 2], [32, 18, 3], [33, 19, 3],
    [80, 16, 2], [25722, 17, 3], [66, 19, 1],
  ];
  for (const [kem, kdf, aead] of expected) {
    if (!cases.some((c) => c.kem_id === kem && c.kdf_id === kdf && c.aead_id === aead)) {
      throw new Error(`hpke-pq: missing expected suite kem=${kem} kdf=${kdf} aead=${aead}`);
    }
  }
  // Index with replayability metadata for the test suites.
  const index = cases.map((c) => ({
    kem_id: c.kem_id,
    kdf_id: c.kdf_id,
    aead_id: c.aead_id,
    mode: c.mode,
    // No X448 in the dependency tree; every other suite replays byte-exact.
    replayable: c.kem_id !== 33,
    skipReason: c.kem_id === 33 ? 'DHKEM(X448) not implemented (no X448 in @winlinaung/post-quantum)' : null,
    encryptions: c.encryptions.length,
    exports: c.exports.length,
  }));
  writeFileSync(join(HPKE_PQ_DIR, 'index.json'), JSON.stringify(index, null, 1));
  console.log(`wrote    vectors/hpke-pq/index.json (${index.filter((i) => i.replayable).length} replayable of ${index.length})`);
}

const ecbDest = join(GCM_DIR, 'aes_ecb_blocks.json');
if (!force || !existsSync(ecbDest)) {
  mkdirSync(GCM_DIR, { recursive: true });
  writeFileSync(ecbDest, JSON.stringify(makeAesEcbFixture(), null, 2) + '\n');
  console.log(`wrote    vectors/aes-gcm/aes_ecb_blocks.json (FIPS 197 C.1-C.3 + OpenSSL differentials)`);
}
console.log('vectors up to date.');
