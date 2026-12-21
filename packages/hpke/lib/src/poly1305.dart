// Poly1305 one-time authenticator (RFC 8439 §2.5) — owned implementation,
// a line-for-line twin of the TypeScript package's src/poly1305.ts. The
// arithmetic is written over BigInt in the natural 130-bit field instead of
// packed limbs: every step maps 1:1 onto the RFC's "Acc + Block, times r,
// modulo p" description, which is the property we want to audit for a
// security primitive.
//
// Pinned by vectors/chacha20poly1305/rfc8439.json (§2.5.2) and the
// Wycheproof ChaCha20-Poly1305 suite in both language twins.

import 'dart:typed_data';

final BigInt _p = (BigInt.one << 130) - BigInt.from(5);
// The RFC 8439 §2.5 clamp mask, applied to r after the little-endian read.
final BigInt _clamp =
    BigInt.parse('0ffffffc0ffffffc0ffffffc0fffffff', radix: 16);
final BigInt _two128 = BigInt.one << 128;

/// Little-endian BigInt read of bytes[from, to).
BigInt _readLe(Uint8List bytes, int from, int to) {
  var n = BigInt.zero;
  for (int i = to - 1; i >= from; i--) {
    n = (n << 8) | BigInt.from(bytes[i]);
  }
  return n;
}

/// Little-endian BigInt write into a fresh array of [length] bytes.
Uint8List _writeLe(BigInt n, int length) {
  final out = Uint8List(length);
  var v = n;
  for (int i = 0; i < length; i++) {
    out[i] = (v & BigInt.from(0xff)).toUnsigned(8).toInt();
    v >>= 8;
  }
  return out;
}

/// Poly1305 tag (16 bytes) of [msg] under a 32-byte one-time key.
Uint8List poly1305(Uint8List key, Uint8List msg) {
  if (key.length != 32) {
    throw ArgumentError('poly1305: key must be 32 bytes, got ${key.length}');
  }
  final r = _readLe(key, 0, 16) & _clamp;
  final s = _readLe(key, 16, 32);
  var acc = BigInt.zero;
  for (int offset = 0; offset < msg.length; offset += 16) {
    final take = msg.length - offset < 16 ? msg.length - offset : 16;
    // Each block is the little-endian message chunk with a 1 byte appended
    // (the RFC's "Block with 0x01 byte").
    final n = _readLe(msg, offset, offset + take) | (BigInt.one << (8 * take));
    acc = ((acc + n) * r) % _p;
  }
  return _writeLe((acc + s) & (_two128 - BigInt.one), 16);
}
