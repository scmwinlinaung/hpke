// AES-GCM (NIST SP 800-38D, as registered by RFC 9180 for aead_id 1 and 2)
// — owned implementation, a line-for-line twin of the TypeScript package's
// src/gcm.ts. 96-bit IVs only (HPKE, RFC 5116) and 128-bit tags only; the
// strict lengths are part of the API contract, matching RFC 9180 §8.3's
// single-size guarantees. Tag verification is constant-time and always runs
// before any decryption.
//
// Pinned by vectors/aes-gcm/aes_ecb_blocks.json (raw cipher differential)
// and the Wycheproof AES-GCM suite in both language twins.

import 'dart:typed_data';

import 'aes.dart';
import 'utils.dart';

const int _blockLen = 16;
const int _nonceLen = 12;
const int _tagLen = 16;

void _checkKey(Uint8List key) {
  if (key.length != 16 && key.length != 24 && key.length != 32) {
    throw ArgumentError(
        'aes-gcm: key must be 16, 24, or 32 bytes, got ${key.length}');
  }
}

Uint8List _xorBlock(Uint8List a, Uint8List b) {
  final out = Uint8List(a.length);
  for (int i = 0; i < a.length; i++) {
    out[i] = a[i] ^ b[i];
  }
  return out;
}

/// GF(2^128) multiplication, NIST SP 800-38D algorithm 1: reduce X·Y where
/// X's bits are consumed MSB-first and Y doubles (shifting right toward the
/// implicit x^127 term, folding into R = 0xe1 || 0^120).
Uint8List _gf128Mul(Uint8List x, Uint8List y) {
  final z = Uint8List(_blockLen);
  final v = Uint8List.fromList(y);
  for (int i = 0; i < 128; i++) {
    if ((x[i >> 3] >> (7 - (i & 7))) & 1 != 0) {
      for (int j = 0; j < _blockLen; j++) {
        z[j] ^= v[j];
      }
    }
    final lsb = v[15] & 1;
    for (int j = _blockLen - 1; j > 0; j--) {
      v[j] = ((v[j] >> 1) | (v[j - 1] << 7)) & 0xff;
    }
    v[0] = v[0] >> 1;
    if (lsb != 0) v[0] ^= 0xe1;
  }
  return z;
}

/// GHASH over the padded AAD/ciphertext plus the SP 800-38D length block.
Uint8List _ghash(Uint8List h, Uint8List aad, Uint8List ciphertext) {
  var y = Uint8List(_blockLen);
  void absorb(Uint8List data) {
    for (int offset = 0; offset < data.length; offset += _blockLen) {
      final block = Uint8List(_blockLen);
      final take =
          data.length - offset < _blockLen ? data.length - offset : _blockLen;
      block.setRange(0, take, data, offset);
      y = _gf128Mul(_xorBlock(y, block), h);
    }
  }

  absorb(aad);
  absorb(ciphertext);
  final lenBlock = Uint8List(_blockLen);
  final aadBits = aad.length * 8;
  final ctBits = ciphertext.length * 8;
  for (int i = 0; i < 8; i++) {
    lenBlock[7 - i] = (aadBits >> (8 * i)) & 0xff;
    lenBlock[15 - i] = (ctBits >> (8 * i)) & 0xff;
  }
  return _gf128Mul(_xorBlock(y, lenBlock), h);
}

/// inc32 (SP 800-38D §6.5): increment the last 32 bits, big-endian, wrapping
/// without carry into the IV part.
void _inc32(Uint8List counterBlock) {
  for (int i = 15; i >= 12; i--) {
    if (counterBlock[i] != 0xff) {
      counterBlock[i]++;
      return;
    }
    counterBlock[i] = 0;
  }
}

Uint8List _counterBlock0(Uint8List nonce) {
  return concatBytes([
    nonce,
    Uint8List.fromList([0, 0, 0, 1])
  ]);
}

/// CTR keystream application starting at inc32(J0).
Uint8List _gctr(Uint8List key, Uint8List j0, Uint8List data) {
  final out = Uint8List(data.length);
  final cb = Uint8List.fromList(j0);
  for (int offset = 0; offset < data.length; offset += _blockLen) {
    _inc32(cb);
    final keystream = aesEncryptBlock(key, cb);
    final take =
        data.length - offset < _blockLen ? data.length - offset : _blockLen;
    for (int i = 0; i < take; i++) {
      out[offset + i] = data[offset + i] ^ keystream[i];
    }
  }
  return out;
}

Uint8List _computeTag(Uint8List key, Uint8List j0, Uint8List h, Uint8List aad,
        Uint8List ciphertext) =>
    _xorBlock(aesEncryptBlock(key, j0), _ghash(h, aad, ciphertext));

/// Ciphertext and 16-byte tag produced by [aesGcmSeal].
typedef AesGcmSealed = ({Uint8List ciphertext, Uint8List tag});

/// Encrypt and authenticate (SP 800-38D §7.1). 96-bit nonce, 16-byte tag.
/// [aad] defaults to empty.
AesGcmSealed aesGcmSeal(Uint8List key, Uint8List nonce, Uint8List plaintext,
    [Uint8List? aad]) {
  _checkKey(key);
  if (nonce.length != _nonceLen) {
    throw ArgumentError(
        'aes-gcm: nonce must be $_nonceLen bytes (96 bits), got ${nonce.length}');
  }
  final effectiveAad = aad ?? Uint8List(0);
  final h = aesEncryptBlock(key, Uint8List(_blockLen));
  final j0 = _counterBlock0(nonce);
  final ciphertext = _gctr(key, j0, plaintext);
  final tag = _computeTag(key, j0, h, effectiveAad, ciphertext);
  return (ciphertext: ciphertext, tag: tag);
}

/// Verify the tag and decrypt (SP 800-38D §7.1). Verification is the gate:
/// nothing decrypts until the tag matches. [aad] defaults to empty.
Uint8List aesGcmOpen(
    Uint8List key, Uint8List nonce, Uint8List ciphertext, Uint8List tag,
    [Uint8List? aad]) {
  _checkKey(key);
  if (nonce.length != _nonceLen) {
    throw ArgumentError(
        'aes-gcm: nonce must be $_nonceLen bytes (96 bits), got ${nonce.length}');
  }
  if (tag.length != _tagLen) {
    throw ArgumentError(
        'aes-gcm: tag must be $_tagLen bytes, got ${tag.length}');
  }
  final effectiveAad = aad ?? Uint8List(0);
  final h = aesEncryptBlock(key, Uint8List(_blockLen));
  final j0 = _counterBlock0(nonce);
  final expected = _computeTag(key, j0, h, effectiveAad, ciphertext);
  if (!bytesEqual(expected, tag)) {
    throw ArgumentError('aes-gcm: tag verification failed');
  }
  return _gctr(key, j0, ciphertext);
}
