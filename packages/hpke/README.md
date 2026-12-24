# hpke

[![pub.dev version](https://img.shields.io/pub/v/hpke)](https://pub.dev/packages/hpke)
[![CI](https://github.com/scmwinlinaung/hpke/actions/workflows/ci.yml/badge.svg)](https://github.com/scmwinlinaung/hpke/actions/workflows/ci.yml)
[![License: Apache 2.0](https://img.shields.io/badge/license-Apache%202.0-blue.svg)](https://github.com/scmwinlinaung/hpke/blob/main/LICENSE)

Hybrid public-key encryption (HPKE) in pure Dart — a byte-exact
implementation of [RFC 9180](https://www.rfc-editor.org/rfc/rfc9180.html),
validated against the RFC's official Appendix A test vectors and pinned
byte-for-byte against its TypeScript twin
[`@winlinaung/hpke`](https://www.npmjs.com/package/@winlinaung/hpke).
Pure Dart means Flutter (iOS, Android, macOS, Windows, Linux, Web) and the
Dart VM, with no FFI, no platform channels, and no native libraries.

## Why HPKE?

Every protocol used to reinvent public-key encryption: key transport with
RSA-OAEP, hand-rolled DH + KDF + AEAD stacks, each with its own subtle bugs
— malleable ciphertexts, unbound contexts, nonce reuse. **RFC 9180**
standardizes one construction — HPKE — that handles public-key encryption
of arbitrary payloads with forward-secret ephemeral keys, sender
authentication, and pre-shared keys, and it mitigates the malleability
problems of earlier public-key encryption standards (ECIES-style schemes)
by including all public keys in the key schedule.

It is the primitive underneath TLS 1.3 Encrypted Client Hello, MLS
(Messaging Layer Security), and an increasing share of end-to-end encrypted
systems. Implementing the standard directly means your Dart code speaks the
exact wire format the rest of the world already interoperates with — and
because a TypeScript twin of this package passes the same vectors, a Dart
server and a Node/TypeScript client can encrypt to each other with no
compatibility layer.

## Contents

- [Why HPKE?](#why-hpke)
- [Suites](#suites)
- [Modes](#modes)
- [Draft post-quantum suites (0.2.0)](#draft-post-quantum-suites-020)
- [Key & artifact sizes](#key--artifact-sizes)
- [Installation](#installation)
- [Usage](#usage)
- [Wire format and interoperability](#wire-format-and-interoperability)
- [API conventions](#api-conventions)
- [Error behavior](#error-behavior)
- [Platform support](#platform-support)
- [Performance expectations](#performance-expectations)
- [Validation regime](#validation-regime)
- [Security considerations](#security-considerations)
- [Roadmap](#roadmap)

## Suites

RFC 9180 §7 defines HPKE as a family of cipher suites assembled from a KEM,
a KDF, and an AEAD. This package ships the standard X25519 suite family in
full — every mode × every AEAD combination:

| Role | Algorithm | Suite ID | Standard |
| --- | --- | --- | --- |
| KEM | DHKEM(X25519, HKDF-SHA256) | `kem_id = 32` | RFC 9180 §7.1 / RFC 7748 |
| KDF | HKDF-SHA256 | `kdf_id = 1` | RFC 5869 |
| AEAD | AES-128-GCM | `aead_id = 1` | GCM |
| AEAD | AES-256-GCM | `aead_id = 2` | GCM |
| AEAD | ChaCha20-Poly1305 | `aead_id = 3` | RFC 8439 |
| AEAD | Export-Only (no traffic, exports only) | `aead_id = 0xFFFF` | RFC 9180 §5.3 |

Refer to suites through the exported constants — `kemDhX25519`,
`kdfHkdfSha256`, `aeadAes128Gcm`, `aeadAes256Gcm`, `aeadChaCha20Poly1305`,
`aeadExportOnly` — never raw numbers.

## Modes

All four RFC 9180 modes are implemented. What each one adds, in the RFC's
own security terms (§9.1):

| Mode | Constant | Adds | Caveat (RFC §9.1) |
| --- | --- | --- | --- |
| base | `modeBase` | IND-CCA message secrecy, Secret Export | Secrecy holds only while `skR` is uncompromised |
| PSK | `modePsk` | sender authentication + secrecy that holds unless `skR` **and** the PSK are *both* compromised | Needs a high-entropy PSK (see below) |
| auth | `modeAuth` | proof of sender origin via a second DH (`AuthEncap`) | Sender authentication is not expected to hold if `skR` is compromised (KCI, §9.1.1) |
| authPSK | `modeAuthPsk` | both of the above | Authentication holds unless the PSK **and** `skR` are both compromised |

## Draft post-quantum suites (0.2.0)

**These are Internet-Drafts, not RFCs.** `draft-ietf-hpke-pq-05` defines
the ML-KEM and PQ/T hybrid KEMs and the SHA-3 KDF family on the revised
single-stage HPKE interface (`draft-ietf-hpke-hpke-03`, which will
obsolete RFC 9180 when approved). The construction is pinned byte-exact
against the draft authors' official vector set — every replayable suite
reproduces the setup fields, all 10 encryptions, and all 5 exports — but
codepoints and RFC numbers may still change before publication.

Draft KEMs (`kem_id` / secret key / encapsulation key / `enc` /
randomness lengths in bytes):

| KEM | `kem_id` | `Nsk` | `Npk` | `Nenc` | Encap. randomness | Component |
| --- | --- | ---: | ---: | ---: | ---: | --- |
| ML-KEM-512 | `0x0040` | 64 | 800 | 768 | 32 | FIPS 203 |
| ML-KEM-768 | `0x0041` | 64 | 1,184 | 1,088 | 32 | FIPS 203 |
| ML-KEM-1024 | `0x0042` | 64 | 1,568 | 1,568 | 32 | FIPS 203 |
| MLKEM768-P256 | `0x0050` | 32 | 1,249 | 1,153 | 160 | CG draft (PQ/T hybrid) |
| MLKEM1024-P384 | `0x0051` | 32 | 1,665 | 1,665 | 80 | CG draft (PQ/T hybrid) |
| MLKEM768-X25519 | `0x647A` | 32 | 1,216 | 1,120 | 64 | X-Wing (PQ/T hybrid) |
| DHKEM(P-256, HKDF-SHA256) | `0x0010` | 32 | 65 | 65 | 32 | RFC 9180 §7.1 |
| DHKEM(P-384, HKDF-SHA384) | `0x0011` | 48 | 97 | 97 | 48 | draft (RFC 9180 has no P-384 DHKEM) |
| DHKEM(X25519, HKDF-SHA256) | `0x0020` | 32 | 32 | 32 | 32 | RFC 9180 §7.1 |

Draft KDFs: HKDF-SHA256/384/512 (`kdf_id` 1/2/3, RFC 5869) and
SHAKE128/256 (`0x0010`/`0x0011`) plus TurboSHAKE128/256 (`0x0012`/`0x0013`,
RFC 9861). Two shapes of schedule exist in the revised interface: the
HKDF family keeps RFC 9180's two-stage `LabeledExtract`/`LabeledExpand`
verbatim, while the SHA-3 family uses the new single-stage
`LabeledDerive` — both implemented per the draft reference
implementation, the canonical arbiter where the draft text is ambiguous.

Draft modes: **base and PSK only**. The revised interface removes auth
modes (0x02/0x03 are reserved), and none of the draft KEMs define
`AuthEncap` — passing `mode: 2` or `mode: 3` throws.

Notes worth knowing:

- ML-KEM decapsulation keys are the **64-byte seed** (kept in seed form
  per the draft); decapsulation re-expands the key from the seed on every
  call, so a PQ decapsulation costs one ML-KEM keygen more than a raw
  ML-KEM `decapsulate`.
- PQ/T hybrid decapsulation keys are the 32-byte root seed of the
  underlying CG/X-Wing KEM (from `post_quantum_cryptography`).
- ML-KEM's ciphertext check failure is an error inside HPKE — a tampered
  `enc` therefore makes `draftNewReceiverContext` throw rather than
  implicitly reject. Applications must treat `open` throwing on a
  corrupted `enc` as normal rejection behavior.
- Prefer **AES-256-GCM or ChaCha20-Poly1305** over AES-128-GCM in PQ
  suites (draft §6).

## Key & artifact sizes

All values in bytes, fixed by the suite (RFC 9180 §7.2):

| Artifact | Size | RFC symbol |
| --- | ---: | --- |
| X25519 secret key | 32 | `Nsk` |
| X25519 public key | 32 | `Npk` |
| Encapsulated key (`enc`) | 32 | `Nenc` |
| KEM shared secret | 32 | `Nss` |
| HKDF-SHA256 output / PRK | 32 | `Nh` |
| AEAD nonce | 12 | `Nn` |
| AEAD tag | 16 | `Nt` |
| Ciphertext expansion | +16 | every `seal` adds exactly `Nt` bytes |
| Maximum Secret Export length | 8,160 | `255 × Nh` (RFC §5.3) |

Compared with classical RSA key transport, the public keys and ciphertext
overheads are tiny — HPKE over X25519 is as bandwidth-friendly as
elliptic-curve crypto gets.

## Installation

```yaml
dependencies:
  hpke: ^0.1.0
```

## Usage

One-shot encryption — seal a payload to someone's public key:

```dart
import 'package:hpke/hpke.dart';

// Once per recipient: an X25519 key pair derived from a random seed
// (randomBytes uses Random.secure()).
final recipientSeed = randomBytes(32);
final recipientKeys = deriveKeyPair(recipientSeed);

final params = HpkeParams(
  kemId: kemDhX25519,
  kdfId: kdfHkdfSha256,
  aeadId: aeadAes256Gcm,
  mode: modeBase,
  info: asciiBytes('my-app v1'),   // binds this protocol's traffic together
);

final plaintext = asciiBytes('attack at dawn');
final sealed = hpkeSeal(params, recipientKeys.publicKey, plaintext);
// send sealed.enc, sealed.ciphertext, sealed.tag — 32 bytes + plaintext + 16

// On the recipient's side:
final opened = hpkeOpen(params, sealed.enc, recipientKeys.secretKey,
    sealed.ciphertext, sealed.tag);
// opened == plaintext, or the open throws on any tampering
```

Streaming contexts — many messages under one public-key encapsulation, as
MLS-style protocols do. Each context maintains the RFC's sequence number
internally: the per-message nonce is `base_nonce XOR sequence`, so nonces
can never repeat within a session and messages must be processed in order:

```dart
final session = newSenderContext(params, recipientKeys.publicKey);
// send session.enc ONCE (32 bytes), then per message:
final sealedMsg = session.context.seal(message1, aad1);
final sealedMsg2 = session.context.seal(message2, aad2);

// Receiver side — one context, opens messages strictly in order:
final receiver = newReceiverContext(params, session.enc, recipientKeys.secretKey);
final m1 = receiver.open(sealedMsg.ciphertext, sealedMsg.tag, aad1);
final m2 = receiver.open(sealedMsg2.ciphertext, sealedMsg2.tag, aad2);
// Replay, reorder, or tamper with anything and open throws.
```

Sender authentication (`modeAuth`) — the recipient can prove *who* sent the
traffic, because the key schedule mixes in the sender's identity key via a
second Diffie-Hellman (`DH(skE, pkR) || DH(skS, pkR)`, RFC §4.1):

```dart
final senderKeys = deriveKeyPair(randomBytes(32));
final authParams = HpkeParams(
  kemId: kemDhX25519,
  kdfId: kdfHkdfSha256,
  aeadId: aeadChaCha20Poly1305,
  mode: modeAuth,
);

// Sender side — pass your secret key:
final authSession = newSenderContext(authParams, recipientKeys.publicKey,
    null, senderKeys.secretKey);

// Receiver side — pass the sender's public key:
final authReceiver = newReceiverContext(authParams, authSession.enc,
    recipientKeys.secretKey, senderKeys.publicKey);
```

PSK modes (`modePsk` / `modeAuthPsk`) — for when the parties already share
a secret. RFC 9180 §5.1.4 requires both `psk` and `pskId` to be present and
non-empty in PSK modes (this package enforces it), and the PSK "MUST have
at least 32 bytes of entropy":

```dart
final pskParams = HpkeParams(
  kemId: kemDhX25519,
  kdfId: kdfHkdfSha256,
  aeadId: aeadAes128Gcm,
  mode: modePsk,
  psk: sharedSecretBytes,                        // ≥ 32 bytes of real entropy
  pskId: asciiBytes('which-shared-key-to-use'),  // identifies the PSK
);
```

Secret Export (RFC 9180 §5.3) — derive shared key material instead of
encrypting, with any AEAD including Export-Only. Both sides derive
identical bytes for identical `(exporterContext, length)`; the interface is
a variable-length PRF, like the TLS 1.3 exporter:

```dart
final exportOnly = HpkeParams(
  kemId: kemDhX25519,
  kdfId: kdfHkdfSha256,
  aeadId: aeadExportOnly,
);
final senderExp = newSenderContext(exportOnly, recipientKeys.publicKey);
final receiverExp = newReceiverContext(exportOnly, senderExp.enc,
    recipientKeys.secretKey);
final keyMaterial = senderExp.context.exportSecret(asciiBytes('key schedule'), 32);
// receiverExp.exportSecret(...) is byte-identical
```

Deterministic keys — `deriveKeyPair` is the RFC's DeriveKeyPair (§7.1.3):
key generation from any seed, reproducible across platforms and releases.
It is how every test vector in this package is keyed, and how you can pin
your own integration tests:

```dart
final keys = deriveKeyPair(ikmBytes); // {secretKey, publicKey}
```

### Draft post-quantum suites (0.2.0)

Same API shape, `draft`-prefixed entry points — seal to an ML-KEM hybrid
public key (PQ + classical security). Run the full walk-through with
`dart run example/pq_example.dart`:

```dart
import 'package:hpke/draft.dart';
import 'package:hpke/hpke.dart' show aeadChaCha20Poly1305;

// Once per recipient: the 32-byte seed IS the secret key (re-expanded on
// every decapsulation).
final recipientKeys =
    draftDeriveKeyPair(draftKemMlkem768X25519, randomBytes(32));
// publicKey: 1,216 bytes — secretKey: the same 32 bytes back

final pqParams = DraftHpkeParams(
  kemId: draftKemMlkem768X25519,
  kdfId: draftKdfHkdfSha256,
  aeadId: aeadChaCha20Poly1305,
  info: Uint8List.fromList('pq migration v1'.codeUnits),
);

final sealed = draftHpkeSeal(pqParams, recipientKeys.publicKey, plaintext);
// enc is now 1,120 bytes (1088 ML-KEM || 32 X25519) — bandwidth is the price
// of quantum resistance. Open throws on any tampering (including a corrupted
// ML-KEM encapsulation, which the draft maps to DecapError rather than
// ML-KEM's implicit rejection).

final opened = draftHpkeOpen(
    pqParams, sealed.enc, recipientKeys.secretKey, sealed.ciphertext, sealed.tag);
```

Base and PSK modes work identically (`draftModePsk` + `psk`/`pskId`).
Auth modes don't exist in the revised interface and throw. See the draft
section above for all nine KEMs and seven KDFs and their draft status.

## Wire format and interoperability

For a fixed suite, the bytes on the wire are exactly:

```
enc         32 bytes   (ephemeral public key)
ciphertext  len(pt) bytes
tag         16 bytes   (Poly1305 or GCM tag)
```

`seal` returns the three pieces separately; concatenating
`enc ‖ ciphertext ‖ tag` is the RFC's framing (the RFC's `ct` field is
`ciphertext ‖ tag`). Anything that implements RFC 9180 with suite
`(32, 1, 2)` — TLS libraries, MLS stacks, or this package's TypeScript twin
— consumes the same bytes. The cross-language guarantee is tested, not
hoped for: both twins compute identical `enc`, ciphertexts, tags, exports,
and derived keys over 89 seeded differential cases plus committed golden
fixtures (see below), in both directions.

## API conventions

- Suites and modes are referenced through exported constants
  (`kemDhX25519`, `modeAuth`, …); unsupported IDs throw.
- `HpkeParams` carries the full configuration (`info`, `psk`, `pskId` are
  optional; `mode` defaults to `modeBase`). The same params object is used
  on both sides.
- Tampered messages throw on `open` — AEAD verification is the gate,
  nothing decrypts until the tag matches. HPKE has no "verify → false"
  surface: authentication failure is always an error.
- Sender and receiver contexts are directional and each carries its own
  sequence number; never share a context between directions. Encryption is
  unidirectional from sender to recipient (RFC §5.2).
- Secrets are returned as fresh `Uint8List`s. `randomBytes` is the single
  randomness source (`Random.secure()`).

## Error behavior

| Condition | Behavior |
| --- | --- |
| Wrong key/nonce/tag/seed length | `Error` with exact lengths in the message |
| Unsupported `kem_id` / `kdf_id` / `aead_id` | `Error` |
| PSK mode without `psk` or `pskId` (or empty) | `Error` (RFC §5.1.4) |
| Base/auth mode carrying a PSK | `Error` |
| Auth mode without `skSm`/`pkSm` on the right side | `Error` |
| Any tampered `ciphertext`, `tag`, wrong `aad`, wrong `info`, wrong key, or wrong sequence order | `open` throws; nothing decrypts |
| Export with `length > 8160` | `Error` (RFC §5.3 bound) |
| Sequence number exhausting the 96-bit nonce space | `Error` (RFC §5.2 MUST) |

## Platform support

| Runtime | Status |
| --- | --- |
| Flutter — iOS, Android, macOS, Windows, Linux | ✅ pure Dart, no FFI |
| Flutter — Web | ✅ compiles with dart2js/ddc |
| Dart VM ≥ 3.4 (server, CLI) | ✅ |

The only dependency is the author's
[`post_quantum_cryptography`](https://pub.dev/packages/post_quantum_cryptography)
package (≥ 0.4.1: X25519, P-256/P-384 ECDH, ML-KEM, the CG/X-Wing hybrid
KEMs, SHA-2, SHAKE, and TurboSHAKE — the primitives behind every suite
above); HKDF, ChaCha20, Poly1305, and AES-GCM are owned pure-Dart code —
no platform channels, no native libraries, nothing to link. Zero
third-party dependencies (first-party only, and its zero-dependency
posture is preserved upstream).

## Performance expectations

HPKE over X25519 is cheap: encapsulation plus the key schedule is a
handful of milliseconds in pure Dart, so both one-shot sealing and context
setup are comfortable for interactive use on mobile. AES-GCM and
ChaCha20-Poly1305 record encryption/decryption run in the tens of
microseconds to low milliseconds per message depending on payload size —
orders of magnitude faster than post-quantum KEMs, suitable for
high-throughput streams. The costliest part of a session is X25519
scalar multiplication, and each session does exactly two (three in auth
modes) per side.

## Validation regime

Every release ships only after:

1. **Official RFC 9180 Appendix A vectors** — all 12 X25519 setups
   (A.1/A.2/A.7 × base/PSK/auth/authPSK) pass end-to-end: `enc` byte-exact,
   every encryption replayed through the real running sequence (including
   the deliberately skipped sequence numbers 0, 1, 2, 4, 255, 256, which
   exercise nonce byte-carry), and all Secret Exports byte-exact on both
   sender and receiver sides.
2. **Primitive vectors** — RFC 8439 (ChaCha20, Poly1305, AEAD), RFC 5869
   (HKDF), AES ECB block and GCM test vectors, including bit-level edge
   cases.
3. **Adversarial tests** — bit flips across ciphertext and tag, wrong AADs,
   sequence desync, impostor sender keys, wrong recipients, mode/PSK
   misuse: the right thing always throws, and nothing decrypts.
4. **Cross-language parity** — 89 seeded cases computed independently in
   Dart and TypeScript agree in both directions (including corrupted-tag
   rejection symmetry), asserted live in CI.
5. **Golden fixtures** — committed byte-level pins
   (`vectors/cross-language/`) whose inputs trace to the RFC's vectors;
   both twins' test suites recompute them on every run, and CI verifies
   the fixture regenerates byte-exactly.
6. **Seeded differential fuzz** — garbage into every public entrypoint:
   documented output length or a typed error, never a crash; reproducible
   seeds echoed on failure.

The suite runs with randomized test ordering (security code must not depend
on execution order) and CI re-runs the full regime before any publish.

## Security considerations

- **Security goals (RFC §9.1).** In all modes: message secrecy against
  chosen-ciphertext attacks and indistinguishable exports. In PSK, auth,
  and authPSK: proof of sender origin. All public keys are bound into the
  key schedule (this is what fixes ECIES-era malleability).
- **No forward secrecy against recipient compromise (RFC §9.1).** Secrecy
  holds only while `skR` is uncompromised (base/auth) or while `skR` and
  the PSK are not *both* compromised (PSK/authPSK). If you need FS against
  long-term-key theft, run ephemeral HPKE sessions per connection rather
  than sealing to a long-lived `pkR` once.
- **Key-compromise impersonation (RFC §9.1.1).** The DHKEM's
  `AuthEncap`/`AuthDecap` are vulnerable to KCI: in auth mode, sender
  authentication is not expected to hold if the recipient's `skR` leaks
  (in authPSK, if the PSK *and* `skR` both leak). Applications that need
  KCI resistance SHOULD take extra steps — the RFC's suggested mitigation
  is a digital signature over the `(enc, ct)` tuple.
- **Non-goals (RFC §9.7).** HPKE does not tolerate message reordering or
  loss (contexts enforce strict ordering), does not provide downgrade or
  replay prevention, does not hide plaintext lengths, and cannot rescue bad
  ephemeral randomness. Sequence numbers give nonce uniqueness, not replay
  protection — replay detection belongs to your framing layer.
- **PSK entropy (RFC §5.1.4).** The PSK MUST have at least 32 bytes of
  entropy. A low-entropy PSK enables dictionary attacks the KEM cannot
  prevent. `pskId` merely identifies which PSK to use.
- **Plaintext length is visible** through the ciphertext length; pad at the
  application layer if that matters to you.
- **Not constant-time.** Dart's JIT, GC, and heap layout make timing
  side-channel resistance impossible to promise here. Do not use this
  package to protect secrets from an attacker who can measure timings on
  the same machine.
- **Not independently audited.** The implementation is pinned against the
  RFC's official vectors and a twin implementation, but no third-party
  audit of this package exists.
- **HPKE authenticates only what you feed it.** Pass meaningful `info`
  (protocol name + version), authenticate `pkRm` out of band, and include
  context in AADs — the mode flags alone do not tell the receiver *which*
  application identity sent a message.
- **Classical cryptography.** This package implements X25519 HPKE. Traffic
  recorded today can be stored and decrypted later once large quantum
  computers exist ("harvest now, decrypt later"); if that threat matters to
  you, wait for the post-quantum KEM suites on the roadmap below.

## Roadmap

Delivered in 0.2.0: the draft post-quantum suites (ML-KEM, PQ/T hybrids,
SHAKE/TurboSHAKE KDFs — see the draft section below) and DHKEM(P-256),
DHKEM(P-384) on the revised interface. Still open: DHKEM(X448) and
DHKEM(P-521) (no X448/P-521 in the dependency tree), and promoting the
draft API to RFC status once the IETF drafts publish.

## Buy me a coffee

If this package has been helpful to you, please kindly consider supporting
its development by buying me a coffee — it would truly mean a lot! You can
send $10 via **Binance Pay** by scanning the QR code below with the Binance
app. Thank you very much for your kind support! 🙏

![Binance Pay QR — scan with the Binance app to send $10](https://raw.githubusercontent.com/scmwinlinaung/post-quantum-cryptography/main/assets/binance-coffee-qr.jpg)

## License

Apache-2.0.
