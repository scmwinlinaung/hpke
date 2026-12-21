// HKDF (RFC 5869) — the extract-then-expand key derivation that RFC 9180's
// KDFs (§4) are defined over. Only the SHA-2 instances the RFC registers are
// reachable here; HPKE v0.1.0 covers the X25519 suites, all of which use
// HKDF-SHA256.
//
// Pinned by vectors/hkdf/rfc5869.json (RFC 5869 Appendix A) in both language
// twins, and end-to-end by the RFC 9180 suite vectors once the HPKE core
// builds on it.

import 'dart:typed_data';

import 'package:post_quantum_cryptography/post_quantum_cryptography.dart';

/// HKDF-Extract (RFC 5869 §2.2): PRK = HMAC-Hash(salt, IKM). An empty salt
/// is replaced by HashLen zero bytes — the RFC's "not provided" rule.
Uint8List hkdfExtract(Sha2HashFn hashFn, Uint8List salt, Uint8List ikm) {
  final effectiveSalt = salt.isEmpty ? Uint8List(hashFn.outputLen) : salt;
  return hmac(hashFn, effectiveSalt, [ikm]);
}

/// HKDF-Expand (RFC 5869 §2.3): the first [length] bytes of the HMAC chain
/// T(i) = HMAC-Hash(PRK, T(i-1) || info || byte(i)). Throws when [length]
/// exceeds the RFC's 255 * HashLen cap.
Uint8List hkdfExpand(
    Sha2HashFn hashFn, Uint8List prk, Uint8List info, int length) {
  final hashLen = hashFn.outputLen;
  if (length < 0) {
    throw ArgumentError('hkdf: negative output length $length');
  }
  if (length > 255 * hashLen) {
    throw ArgumentError('hkdf: output length $length exceeds 255 * $hashLen');
  }
  final okm = Uint8List(length);
  var t = Uint8List(0);
  var filled = 0;
  for (int i = 1; filled < length; i++) {
    t = hmac(hashFn, prk, [
      t,
      info,
      Uint8List.fromList([i])
    ]);
    final remaining = length - filled;
    final take = remaining < hashLen ? remaining : hashLen;
    okm.setRange(filled, filled + take, t);
    filled += take;
  }
  return okm;
}
