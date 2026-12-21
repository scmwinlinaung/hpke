// Byte-level helpers shared by every algorithm. `randomBytes` is the single
// source of cryptographic randomness (Random.secure()).

import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

/// Cryptographically secure random bytes. Used by randomized encapsulation
/// and by tests that need fresh keys and nonces.
Uint8List randomBytes(int n) {
  final rng = Random.secure();
  final out = Uint8List(n);
  for (int i = 0; i < n; i++) {
    out[i] = rng.nextInt(256);
  }
  return out;
}

/// Concatenates byte arrays into one array.
Uint8List concatBytes(List<Uint8List> parts) {
  final total = parts.fold<int>(0, (sum, p) => sum + p.length);
  final out = Uint8List(total);
  var offset = 0;
  for (final part in parts) {
    out.setRange(offset, offset + part.length, part);
    offset += part.length;
  }
  return out;
}

/// XORs two equally sized byte arrays into a new array.
Uint8List xorBytes(Uint8List a, Uint8List b) {
  if (a.length != b.length) {
    throw ArgumentError(
        'xorBytes: lengths differ (${a.length} != ${b.length})');
  }
  final out = Uint8List(a.length);
  for (int i = 0; i < a.length; i++) {
    out[i] = a[i] ^ b[i];
  }
  return out;
}

/// Best-effort secret wiping. Overwrites the array contents with zeros.
/// Dart cannot pin GC-managed arrays, so copies made by the runtime may
/// survive — see SECURITY.md for the honest limitations.
void wipe(Uint8List data) {
  data.fillRange(0, data.length, 0);
}

/// Constant-time equality (no early exit on first differing byte).
bool bytesEqual(Uint8List a, Uint8List b) {
  if (a.length != b.length) return false;
  int diff = 0;
  for (int i = 0; i < a.length; i++) {
    diff |= a[i] ^ b[i];
  }
  return diff == 0;
}

/// Big-endian fixed-width encoding (RFC 9180's I2OSP, e.g. I2OSP(n, 2)
/// for suite IDs and expand lengths).
Uint8List i2osp(int value, int length) {
  if (value < 0) {
    throw ArgumentError('i2osp: negative value $value');
  }
  if (value >= 1 << (8 * length)) {
    throw ArgumentError('i2osp: $value does not fit in $length byte(s)');
  }
  final out = Uint8List(length);
  var v = value;
  for (int i = length - 1; i >= 0; i--) {
    out[i] = v & 0xff;
    v >>= 8;
  }
  return out;
}

/// ASCII bytes of [s]. HPKE labels and suite-ID prefixes ("HPKE-v1", "KEM",
/// "AEAD", …) are ASCII by definition, so a non-ASCII label is a caller bug
/// and [AsciiEncoder] fails loudly on it.
Uint8List asciiBytes(String s) => Uint8List.fromList(ascii.encode(s));

/// Hex encoding for tests, cross-check output, and debugging.
String bytesToHex(Uint8List bytes) {
  const digits = '0123456789abcdef';
  final out = StringBuffer();
  for (final b in bytes) {
    out.write(digits[b >> 4]);
    out.write(digits[b & 15]);
  }
  return out.toString();
}

/// Hex decoding for tests and vector fixtures.
Uint8List hexToBytes(String hex) {
  final clean = hex.replaceAll(RegExp(r'[\s_]'), '');
  if (clean.length.isOdd) {
    throw ArgumentError('hex string has odd length');
  }
  final out = Uint8List(clean.length ~/ 2);
  for (int i = 0; i < out.length; i++) {
    out[i] = int.parse(clean.substring(2 * i, 2 * i + 2), radix: 16);
  }
  return out;
}
