# Changelog

## 0.2.0 (2026-12-24)

**Post-quantum HPKE** — the draft ML-KEM and PQ/T hybrid suites, on the
revised single-stage HPKE interface. The RFC 9180 API from 0.1.0 is
untouched and byte-pinned by its own vectors; everything below is additive.

- **Draft PQ suites** (`draft-ietf-hpke-pq-05` on `draft-ietf-hpke-hpke-03`,
  the revised single-stage interface — these are Internet-Drafts, not RFCs):
  nine KEMs (ML-KEM-512/768/1024, MLKEM768-P256, MLKEM1024-P384,
  MLKEM768-X25519, DHKEM(P-256), DHKEM(P-384), DHKEM(X25519)) and seven
  KDFs (HKDF-SHA2 plus SHAKE128/256, TurboSHAKE128/256) over the existing
  AEADs. Base and PSK modes; auth modes are removed in the revised
  interface and rejected.
- New `draft.ts` module: `draftHpkeSeal` / `draftHpkeOpen`,
  `draftNewSenderContext` / `draftNewReceiverContext` (multi-message
  contexts with sequence numbers + Secret Export), `draftDeriveKeyPair`.
  Wire shapes: ML-KEM decapsulation keys are the 64-byte seed; hybrid keys
  are the 32-byte root seed; encapsulation randomness is the vectors'
  `ikmE` (32/160/80/64/48 bytes by KEM).
- **Validation: byte-exact against the draft authors' official vector set**
  (hpkewg/hpke-pq, vendored at `vectors/hpke-pq/`): 12 of 13 suites
  replayed end-to-end — every setup field, all 10 encryptions per suite
  (nonces recomputed from the sequence numbers; ct||tag split), all 5
  exports. The DHKEM(X448) row is vendored but not replayable (no X448 in
  the dependency tree) and asserted as skipped. Coverage test asserts
  every implemented KEM/KDF id appears in the replayable set.
- Constructions disambiguated against the reference implementation:
  one-stage `LabeledDerive` takes ikm FIRST (unlike the two-stage labels);
  ML-KEM/hybrid DeriveKeyPair includes the KEM suite_id even though the
  draft text omits it; HKDF rows keep the RFC 9180 two-stage schedule
  verbatim; the one-stage base-mode schedule derives Nk+Nn+Nh in one call.
- **Dependency bump**: `@winlinaung/post-quantum` ^0.4.1 (brings SHA-384,
  TurboSHAKE, public P-256/P-384, and the CG hybrid KEMs this module
  composes).
- Integration: draft ids in the suite-parity gate (18 new), draft-session
  cases in the live cross-check (12 deterministic vector sessions + PSK +
  fresh base), three draft golden cases (golden-v0.2.0.json), draft
  invariants in the fuzz, and `scripts/local-ci.mjs` — a local pre-push
  gate replicating every ci.yml step (plus a dart-format gate CI lacks).

## 0.1.0 (2026-12-21) (2026-12-21)

Initial release.

- RFC 9180 HPKE: DHKEM(X25519, HKDF-SHA256) with all four modes (base, PSK,
  auth, authPSK) over AES-128-GCM, AES-256-GCM, ChaCha20-Poly1305, and
  Export-Only AEADs.
- One-shot `hpkeSeal` / `hpkeOpen` and streaming sender/receiver contexts
  with internal sequence numbers.
- Secret Export (RFC 9180 §5.3) on every context, including Export-Only
  sessions.
- RFC DeriveKeyPair (§7.1.3) for deterministic key generation from seeds.
- Byte-exact against all 12 RFC 9180 Appendix A X25519 setups, pinned
  against the RFC 8439 / RFC 5869 / AES vectors, cross-language parity with
  the TypeScript twin (`@winlinaung/hpke`), committed golden fixtures, and a
  seeded differential fuzz.
