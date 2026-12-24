# hpke — RFC 9180 + draft post-quantum HPKE in Dart + TypeScript

A monorepo holding **twins**: two independently written implementations of
[HPKE (RFC 9180)](https://www.rfc-editor.org/rfc/rfc9180.html) — hybrid
public-key encryption over DHKEM(X25519, HKDF-SHA256) with all four modes
(base, PSK, auth, authPSK) and every standard AEAD — plus the **draft
post-quantum suites** (`draft-ietf-hpke-pq`: ML-KEM, the PQ/T hybrids
MLKEM768-P256 / MLKEM1024-P384 / MLKEM768-X25519, and the SHA-3 KDF family
on the revised single-stage interface) — that are continuously validated
**against each other** and against the official test vectors (the RFC's
appendix and the draft authors' hpkewg set).

| Package | Registry | Description |
| --- | --- | --- |
| [`packages/hpke`](packages/hpke) | [pub.dev: hpke](https://pub.dev/packages/hpke) | Pure Dart; Flutter + Dart VM, no FFI |
| [`packages/hpke-js`](packages/hpke-js) | [npm: @winlinaung/hpke](https://www.npmjs.com/package/@winlinaung/hpke) | Pure TypeScript ESM; Node + browsers |

Both twins expose the same API shape (one-shot `hpkeSeal`/`hpkeOpen`,
streaming sender/receiver contexts, Secret Export) and produce
**byte-identical** ciphertexts, tags, exports, and derived keys — so a Dart
client and a TypeScript server interoperate without a compatibility layer.

## Why twins?

A single implementation can be consistently wrong; two independent
implementations only agree when both are right. Every release is gated by:

1. **Official vectors** — RFC 9180 Appendix A (X25519 setups replayed
   end-to-end through real sequence numbers, plus the vendored P-256 NIST
   suites), RFC 8439, RFC 5869, AES GCM/ECB, and the draft authors'
   hpkewg/hpke-pq set (12 of 13 suites replayed byte-exact; the X448 row is
   out of scope).
2. **Adversarial tests** — bit flips, truncations, wrong AADs, sequence
   desync, impostor sender keys, mode/PSK misuse: the right thing throws.
3. **Cross-language differential** (`npm run cross-check`) — 89 seeded cases
   computed in both directions, including corrupted-tag rejection symmetry.
4. **Golden fixtures** (`vectors/cross-language/`) — committed byte-level
   pins recomputed by both twins' test suites on every run
   (`npm run golden` / `--check` in CI).
5. **Seeded fuzz** (`npm run fuzz`) — garbage into every public entrypoint:
   documented output length or a typed error, never a crash.
6. **Suite parity** (`npm run parity`) — the suite-ID registries in both
   twins must stay identical.

## Development

```sh
npm install
npm test          # TypeScript twin's suite
cd packages/hpke && dart test   # Dart twin's suite
npm run cross-check
npm run fuzz
npm run parity
```

`scripts/fetch-vectors.mjs` refreshes the vendored RFC/Wycheproof vectors in
`vectors/`; the committed copies are what CI tests against.

## License

Apache-2.0.
