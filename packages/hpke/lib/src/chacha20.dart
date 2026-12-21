// ChaCha20 stream cipher (RFC 8439 §2.3–2.4) — owned implementation, a
// line-for-line twin of the TypeScript package's src/chacha20.ts. State
// words are kept masked to 32 bits throughout.
//
// Pinned by vectors/chacha20poly1305/rfc8439.json (§2.3.2 block function,
// §2.4.2 cipher) in both language twins.

import 'dart:typed_data';

const int _mask32 = 0xffffffff;

int _rotl(int v, int n) => ((v << n) | (v >> (32 - n))) & _mask32;

int _add32(int a, int b) => (a + b) & _mask32;

/// Little-endian 32-bit word read.
int _readLe32(Uint8List bytes, int offset) =>
    bytes[offset] |
    (bytes[offset + 1] << 8) |
    (bytes[offset + 2] << 16) |
    (bytes[offset + 3] << 24);

void _quarterRound(List<int> s, int a, int b, int c, int d) {
  s[a] = _add32(s[a], s[b]);
  s[d] = _rotl(s[d] ^ s[a], 16);
  s[c] = _add32(s[c], s[d]);
  s[b] = _rotl(s[b] ^ s[c], 12);
  s[a] = _add32(s[a], s[b]);
  s[d] = _rotl(s[d] ^ s[a], 8);
  s[c] = _add32(s[c], s[d]);
  s[b] = _rotl(s[b] ^ s[c], 7);
}

/// The ChaCha20 block function (RFC 8439 §2.3): 64 keystream bytes for a
/// 32-byte key, 32-bit block counter, and 12-byte nonce.
Uint8List chacha20Block(Uint8List key, int counter, Uint8List nonce) {
  if (key.length != 32) {
    throw ArgumentError('chacha20: key must be 32 bytes, got ${key.length}');
  }
  if (nonce.length != 12) {
    throw ArgumentError(
        'chacha20: nonce must be 12 bytes, got ${nonce.length}');
  }
  if (counter < 0 || counter > _mask32) {
    throw ArgumentError('chacha20: counter $counter outside 32-bit range');
  }
  final state = <int>[
    0x61707865, 0x3320646e, 0x79622d32, 0x6b206574, //
    _readLe32(key, 0), _readLe32(key, 4), _readLe32(key, 8), _readLe32(key, 12),
    _readLe32(key, 16), _readLe32(key, 20), _readLe32(key, 24),
    _readLe32(key, 28),
    counter,
    _readLe32(nonce, 0), _readLe32(nonce, 4), _readLe32(nonce, 8),
  ];
  final working = List<int>.from(state);
  for (int i = 0; i < 10; i++) {
    // Column rounds.
    _quarterRound(working, 0, 4, 8, 12);
    _quarterRound(working, 1, 5, 9, 13);
    _quarterRound(working, 2, 6, 10, 14);
    _quarterRound(working, 3, 7, 11, 15);
    // Diagonal rounds.
    _quarterRound(working, 0, 5, 10, 15);
    _quarterRound(working, 1, 6, 11, 12);
    _quarterRound(working, 2, 7, 8, 13);
    _quarterRound(working, 3, 4, 9, 14);
  }
  final out = Uint8List(64);
  for (int i = 0; i < 16; i++) {
    final word = _add32(working[i], state[i]);
    out[4 * i] = word & 0xff;
    out[4 * i + 1] = (word >> 8) & 0xff;
    out[4 * i + 2] = (word >> 16) & 0xff;
    out[4 * i + 3] = (word >> 24) & 0xff;
  }
  return out;
}

/// ChaCha20 XOR of [data] (RFC 8439 §2.4): the keystream built from
/// successive block-function outputs, starting at [initialCounter].
Uint8List chacha20(
    Uint8List key, int initialCounter, Uint8List nonce, Uint8List data) {
  if (key.length != 32) {
    throw ArgumentError('chacha20: key must be 32 bytes, got ${key.length}');
  }
  if (nonce.length != 12) {
    throw ArgumentError(
        'chacha20: nonce must be 12 bytes, got ${nonce.length}');
  }
  // 32-bit counter with room for the RFC's initial counter: reject data that
  // would run the counter past 2^32-1 instead of silently wrapping.
  final maxLen = (_mask32 - initialCounter + 1) * 64;
  if (data.length > maxLen) {
    throw ArgumentError(
        'chacha20: ${data.length} bytes exceed the 32-bit counter capacity');
  }
  final out = Uint8List(data.length);
  var counter = initialCounter;
  for (int offset = 0; offset < data.length; offset += 64, counter++) {
    final block = chacha20Block(key, counter, nonce);
    final take = data.length - offset < 64 ? data.length - offset : 64;
    for (int i = 0; i < take; i++) {
      out[offset + i] = data[offset + i] ^ block[i];
    }
  }
  return out;
}
