// AEAD_CHACHA20_POLY1305 (RFC 8439 §2.8, as registered by RFC 9180) —
// owned implementation, a line-for-line twin of the TypeScript package's
// src/chacha20poly1305.ts. Encryption uses ChaCha20 with block counter
// starting at 1 (counter 0 derives the Poly1305 one-time key); the MAC
// input is the RFC 8439 construction: aad || pad16 || ct || pad16
// || LE64(len(aad)) || LE64(len(ct)).
//
// Pinned by vectors/chacha20poly1305/rfc8439.json (§2.8.2 AEAD vector) and
// the Wycheproof ChaCha20-Poly1305 suite in both language twins.

import 'dart:typed_data';

import 'chacha20.dart';
import 'poly1305.dart';
import 'utils.dart';

const int _nonceLen = 12;
const int _tagLen = 16;

Uint8List _pad16(int length) {
  final rem = length % 16;
  return rem == 0 ? Uint8List(0) : Uint8List(16 - rem);
}

Uint8List _le64(int n) {
  final out = Uint8List(8);
  var v = n;
  for (int i = 0; i < 8; i++) {
    out[i] = v & 0xff;
    v >>= 8;
  }
  return out;
}

Uint8List _macData(Uint8List aad, Uint8List ciphertext) => concatBytes([
      aad,
      _pad16(aad.length),
      ciphertext,
      _pad16(ciphertext.length),
      _le64(aad.length),
      _le64(ciphertext.length),
    ]);

/// One-time Poly1305 key: the first 32 keystream bytes at counter 0.
Uint8List _oneTimeKey(Uint8List key, Uint8List nonce) =>
    chacha20Block(key, 0, nonce).sublist(0, 32);

/// Ciphertext and 16-byte Poly1305 tag produced by [chacha20poly1305Seal].
typedef ChaCha20Poly1305Sealed = ({Uint8List ciphertext, Uint8List tag});

/// Encrypt and authenticate (RFC 8439 §2.8). Returns the ciphertext and the
/// 16-byte Poly1305 tag. [aad] defaults to empty.
ChaCha20Poly1305Sealed chacha20poly1305Seal(
    Uint8List key, Uint8List nonce, Uint8List plaintext,
    [Uint8List? aad]) {
  if (key.length != 32) {
    throw ArgumentError(
        'chacha20poly1305: key must be 32 bytes, got ${key.length}');
  }
  if (nonce.length != _nonceLen) {
    throw ArgumentError(
        'chacha20poly1305: nonce must be $_nonceLen bytes, got ${nonce.length}');
  }
  final effectiveAad = aad ?? Uint8List(0);
  final ciphertext = chacha20(key, 1, nonce, plaintext);
  final tag =
      poly1305(_oneTimeKey(key, nonce), _macData(effectiveAad, ciphertext));
  return (ciphertext: ciphertext, tag: tag);
}

/// Verify the tag and decrypt. Throws on any tag/nonce/key mismatch —
/// verification is the gate: nothing decrypts until the tag matches.
/// [aad] defaults to empty.
Uint8List chacha20poly1305Open(
    Uint8List key, Uint8List nonce, Uint8List ciphertext, Uint8List tag,
    [Uint8List? aad]) {
  if (key.length != 32) {
    throw ArgumentError(
        'chacha20poly1305: key must be 32 bytes, got ${key.length}');
  }
  if (nonce.length != _nonceLen) {
    throw ArgumentError(
        'chacha20poly1305: nonce must be $_nonceLen bytes, got ${nonce.length}');
  }
  if (tag.length != _tagLen) {
    throw ArgumentError(
        'chacha20poly1305: tag must be $_tagLen bytes, got ${tag.length}');
  }
  final effectiveAad = aad ?? Uint8List(0);
  final expected =
      poly1305(_oneTimeKey(key, nonce), _macData(effectiveAad, ciphertext));
  if (!bytesEqual(expected, tag)) {
    throw ArgumentError('chacha20poly1305: tag verification failed');
  }
  return chacha20(key, 1, nonce, ciphertext);
}
