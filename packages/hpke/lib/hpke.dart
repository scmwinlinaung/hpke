/// Pure-Dart HPKE (RFC 9180): hybrid public-key encryption over X25519,
/// HKDF-SHA256, and AES-GCM / ChaCha20-Poly1305 AEADs, with base, PSK,
/// auth, and authPSK modes. A line-for-line twin of the TypeScript package
/// in this repository — every primitive is pinned byte-exact to the
/// official RFC vectors.
///
/// See https://github.com/scmwinlinaung/hpke for the cross-language parity
/// guarantees and the vector-tracing test story.
library;

export 'src/aes.dart';
export 'src/chacha20.dart';
export 'src/chacha20poly1305.dart';
export 'src/gcm.dart';
export 'src/hpke.dart';
export 'src/draft.dart';
export 'src/hkdf.dart';
export 'src/poly1305.dart';
export 'src/utils.dart';
