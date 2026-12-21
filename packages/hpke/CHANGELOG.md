# Changelog

## 0.1.0 (2026-12-21)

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
