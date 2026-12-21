# @winlinaung/hpke

[![npm version](https://img.shields.io/npm/v/@winlinaung/hpke)](https://www.npmjs.com/package/@winlinaung/hpke)
[![CI](https://github.com/scmwinlinaung/hpke/actions/workflows/ci.yml/badge.svg)](https://github.com/scmwinlinaung/hpke/actions/workflows/ci.yml)
[![License: Apache 2.0](https://img.shields.io/badge/license-Apache%202.0-blue.svg)](https://github.com/scmwinlinaung/hpke/blob/main/LICENSE)

Hybrid public-key encryption (HPKE) in pure TypeScript — a byte-exact
implementation of [RFC 9180](https://www.rfc-editor.org/rfc/rfc9180.html),
validated against the RFC's official Appendix A test vectors and pinned
byte-for-byte against its Dart twin
[`hpke`](https://pub.dev/packages/hpke). Runs in Node.js and browsers, no
native code.

## Why HPKE?

Every protocol used to reinvent public-key encryption: key transport with
RSA-OAEP, hand-rolled DH + KDF + AEAD stacks, each with its own subtle bugs.
**RFC 9180** standardizes one construction — HPKE — that handles public-key
encryption of arbitrary payloads with forward-secret ephemeral keys, sender
authentication, and pre-shared keys. It is the primitive underneath TLS 1.3
Encrypted Client Hello, MLS (Messaging Layer Security), and an increasing
share of end-to-end encrypted systems. This package implements that standard
directly, so your code speaks the exact wire format the rest of the world
already interoperates with.

## Contents

- [Why HPKE?](#why-hpke)
- [Suites](#suites)
- [Installation](#installation)
- [Usage](#usage)
- [API conventions](#api-conventions)
- [Platform support](#platform-support)
- [Validation regime](#validation-regime)
- [Security considerations](#security-considerations)

## Suites

RFC 9180 §7 defines HPKE as a family of cipher suites assembled from a KEM,
a KDF, and an AEAD. This package ships the standard X25519 suite family in
full — every mode × every AEAD combination:

| Role | Algorithm | Suite ID |
| --- | --- | --- |
| KEM | DHKEM(X25519, HKDF-SHA256) | `kem_id = 32` |
| KDF | HKDF-SHA256 | `kdf_id = 1` |
| AEAD | AES-128-GCM | `aead_id = 1` |
| AEAD | AES-256-GCM | `aead_id = 2` |
| AEAD | ChaCha20-Poly1305 | `aead_id = 3` |
| AEAD | Export-Only (no traffic, exports only) | `aead_id = 0xFFFF` |

All four modes: **base** (`MODE_BASE = 0`), **PSK** (`MODE_PSK = 1`),
**sender-auth** (`MODE_AUTH = 2`, X25519 authentication via a second DH),
and **authPSK** (`MODE_AUTH_PSK = 3`).

Planned for later releases: DHKEM(P-256, HKDF-SHA256) / DHKEM(P-521,
HKDF-SHA512) (Appendix A.3–A.6 suites — needs an owned SHA-384 first) and
post-quantum KEMs (ML-KEM, X-Wing) as their HPKE integration drafts settle.

## Installation

```sh
npm install @winlinaung/hpke
```

## Usage

One-shot encryption — seal a payload to someone's public key:

```ts
import {
  hpkeSeal, hpkeOpen, deriveKeyPair,
  KEM_DH_X25519, KDF_HKDF_SHA256, AEAD_AES_256_GCM, MODE_BASE,
} from '@winlinaung/hpke';

// Once per recipient: generate an X25519 key pair (any 32-byte seed works;
// the package derives the real keys from it).
const recipientSeed = crypto.getRandomValues(new Uint8Array(32));
const recipientKeys = deriveKeyPair(recipientSeed);

const params = {
  kemId: KEM_DH_X25519,
  kdfId: KDF_HKDF_SHA256,
  aeadId: AEAD_AES_256_GCM,
  mode: MODE_BASE,
  info: new TextEncoder().encode('my-app v1'),  // binds ciphertexts to your protocol
};

const sealed = hpkeSeal(params, recipientKeys.publicKey, plaintext);
// send sealed.enc, sealed.ciphertext, sealed.tag

// On the recipient's side:
const opened = hpkeOpen(params, sealed.enc, recipientKeys.secretKey,
    sealed.ciphertext, sealed.tag);
// opened == plaintext, or the open throws on any tampering
```

Streaming contexts — many messages under one public-key encapsulation, as
protocols like MLS do. The context maintains the RFC's sequence number
internally, so nonces never repeat:

```ts
import { newSenderContext, newReceiverContext } from '@winlinaung/hpke';

const session = newSenderContext(params, recipientKeys.publicKey);
// send session.enc once, then per message:
const sealedMsg = session.context.seal(message1, aad1);
const sealedMsg2 = session.context.seal(message2, aad2);

// Receiver side — one context, opens messages strictly in order:
const receiver = newReceiverContext(params, session.enc, recipientKeys.secretKey);
const m1 = receiver.open(sealedMsg.ciphertext, sealedMsg.tag, aad1);
const m2 = receiver.open(sealedMsg2.ciphertext, sealedMsg2.tag, aad2);
// Replay, reorder, or tamper with anything and open throws.
```

Sender authentication (`MODE_AUTH` / `MODE_AUTH_PSK`) — the recipient can
prove *who* sent the traffic, because the key schedule mixes in the sender's
identity key:

```ts
const senderSeed = crypto.getRandomValues(new Uint8Array(32));
const senderKeys = deriveKeyPair(senderSeed);

const authParams = { kemId: KEM_DH_X25519, kdfId: KDF_HKDF_SHA256, aeadId: AEAD_CHACHA20_POLY1305, mode: MODE_AUTH };

// Sender side — pass your secret key:
const authSession = newSenderContext(authParams, recipientKeys.publicKey,
    undefined, senderKeys.secretKey);

// Receiver side — pass the sender's public key:
const authReceiver = newReceiverContext(authParams, authSession.enc,
    recipientKeys.secretKey, senderKeys.publicKey);
```

PSK modes (`MODE_PSK` / `MODE_AUTH_PSK`) — for when the parties already
share a secret (RFC 9180 §5.1.4: both `psk` and `pskId` must be non-empty,
and `pskId` is not secret):

```ts
const pskParams = {
  kemId: KEM_DH_X25519, kdfId: KDF_HKDF_SHA256,
  aeadId: AEAD_AES_128_GCM, mode: MODE_PSK,
  psk: sharedSecretBytes,
  pskId: new TextEncoder().encode('psk-id-sent-in-the-clear'),
};
```

Secret Export (RFC 9180 §5.3) — derive a symmetric key instead of
encrypting, with any AEAD including Export-Only:

```ts
import { AEAD_EXPORT_ONLY } from '@winlinaung/hpke';

const exportOnly = { kemId: KEM_DH_X25519, kdfId: KDF_HKDF_SHA256, aeadId: AEAD_EXPORT_ONLY };
const exporterSession = newSenderContext(exportOnly, recipientKeys.publicKey);
const keyMaterial = exporterSession.context.export(new TextEncoder().encode('key-schedule'), 32);
// Both sides derive identical bytes for identical (exporterContext, length).
```

## API conventions

- Suites are referenced through the exported constants: `KEM_DH_X25519`,
  `KDF_HKDF_SHA256`, `AEAD_AES_128_GCM`, `AEAD_AES_256_GCM`,
  `AEAD_CHACHA20_POLY1305`, `AEAD_EXPORT_ONLY`, `MODE_BASE`, `MODE_PSK`,
  `MODE_AUTH`, `MODE_AUTH_PSK`.
- Wrong lengths, unsupported suite IDs, and mode/PSK mismatches throw a
  descriptive `Error` (RFC 9180 §5.1.4 checks included).
- Tampered messages throw on `open` — AEAD verification is the gate, nothing
  decrypts until the tag matches.
- `deriveKeyPair(ikm)` is the RFC's DeriveKeyPair (§7.1.3): deterministic
  key generation from any seed, used for key persistence and every test
  vector in this package.
- Sender and receiver contexts are directional and carry their own sequence
  numbers; never share a context between directions.

## Platform support

Node.js ≥ 20.19 and evergreen browsers (the package is pure ESM — it has no
CommonJS entry point). The only dependency is the author's
[`@winlinaung/post-quantum`](https://www.npmjs.com/package/@winlinaung/post-quantum)
package (for X25519 and SHA-256); hashing and AEADs are owned TypeScript —
no WebCrypto requirement, no WASM, nothing to link.

## Validation regime

1. **Official RFC 9180 Appendix A vectors** — all 12 X25519 setups
   (A.1/A.2/A.7 × base/PSK/auth/authPSK) pass end-to-end: `enc` byte-exact,
   every encryption replayed through the real running sequence (including
   the 255→256 nonce carry), all exports byte-exact on both sides.
2. **Primitive vectors** — RFC 8439 (ChaCha20/Poly1305), RFC 5869 (HKDF),
   AES-ECB/GCM test vectors.
3. **Adversarial tests** — bit flips across ciphertext and tag, wrong AADs,
   sequence desync, impostor sender keys, wrong recipients, mode/PSK misuse:
   the right thing always throws.
4. **Cross-language parity** — 89 seeded cases computed independently in
   TypeScript and Dart agree in both directions (including corrupted-tag
   rejection symmetry), plus committed golden fixtures both twins re-check
   on every test run.
5. **Seeded differential fuzz** — garbage into every public entrypoint:
   documented length or a typed error, never a crash (reproducible seeds).

## Security considerations

- **Not constant-time.** JavaScript engines, JIT tiers, and GC make timing
  side-channel resistance impossible to promise here. Do not use this
  package to protect secrets from an attacker who can measure timings on
  the same machine.
- **Not independently audited.** The implementation is pinned against the
  RFC's official vectors and a twin implementation, but no third-party audit
  exists.
- **HPKE authenticates only what you feed it.** In `MODE_AUTH` the sender
  identity is cryptographic, but the *binding of a message to an
  application identity* is your job: pass meaningful `info` (protocol name +
  version), authenticate `pkRm` out of band, and include context in AADs.
- **PSK mode is a pairing knob, not a password mechanism.** RFC 9180 §5.1.4
  requires the PSK to "have at least 32 bytes of entropy" (MUST) and SHOULD
  be `Nh` bytes or longer; a low-entropy PSK enables dictionary attacks the
  KEM cannot prevent.
- This package implements classical X25519 HPKE. If you need protection
  against harvest-now-decrypt-later adversaries, wait for the planned
  post-quantum KEM suites.

## License

Apache-2.0.
