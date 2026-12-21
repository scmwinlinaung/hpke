// AES-128/192/256 block encryption (FIPS 197) — owned implementation, a
// line-for-line twin of the TypeScript package's src/aes.ts. Only the
// forward cipher exists because GCM needs nothing else (CTR mode and the
// E(K, J0) tag mask are both encryptions).
//
// The S-box is generated at first use from the GF(2^8) inversion + affine
// transform definition instead of being transcribed as a 256-entry table:
// the derivation is checkable against FIPS 197 §3.3.1 line by line, and a
// transcription typo can never hide. Pinned by
// vectors/aes-gcm/aes_ecb_blocks.json (FIPS 197 C.1–C.3 + OpenSSL
// differentials) and the Wycheproof AES-GCM suite in both language twins.

import 'dart:typed_data';

final Uint8List _sbox = _buildSbox();

/// Multiplication in GF(2^8) modulo x^8 + x^4 + x^3 + x + 1 (0x11b).
int _gfMul(int a, int b) {
  int p = 0;
  int aa = a;
  int bb = b;
  while (bb != 0) {
    if (bb & 1 != 0) p ^= aa;
    final hi = aa & 0x80;
    aa = (aa << 1) & 0xff;
    if (hi != 0) aa ^= 0x1b;
    bb >>= 1;
  }
  return p;
}

int _rotl8(int v, int n) => ((v << n) | (v >> (8 - n))) & 0xff;

Uint8List _buildSbox() {
  // Multiplicative inverses by exhaustive search over the field: 65k GF
  // multiplications on first use, in exchange for zero transcription risk.
  final inverse = Uint8List(256);
  for (int a = 1; a < 256; a++) {
    for (int b = 1; b < 256; b++) {
      if (_gfMul(a, b) == 1) {
        inverse[a] = b;
        break;
      }
    }
  }
  final sbox = Uint8List(256);
  for (int i = 0; i < 256; i++) {
    final b = inverse[i];
    // FIPS 197 §3.3.1 affine transform over the inverse.
    sbox[i] =
        b ^ _rotl8(b, 1) ^ _rotl8(b, 2) ^ _rotl8(b, 3) ^ _rotl8(b, 4) ^ 0x63;
  }
  return sbox;
}

int _xtime(int a) => ((a << 1) ^ (a & 0x80 != 0 ? 0x1b : 0)) & 0xff;

/// Round constants by doubling in GF(2^8): rcon(n) = x^(n-1).
int _rcon(int n) {
  var v = 1;
  for (int i = 1; i < n; i++) {
    v = _xtime(v);
  }
  return v;
}

/// FIPS 197 §5.2 key expansion: (Nr+1) 16-byte round keys.
Uint8List _expandKey(Uint8List key) {
  final nk = key.length ~/ 4;
  if (nk != 4 && nk != 6 && nk != 8) {
    throw ArgumentError(
        'aes: key must be 16, 24, or 32 bytes, got ${key.length}');
  }
  final nr = nk + 6;
  final words = <List<int>>[];
  for (int i = 0; i < nk; i++) {
    words.add([key[4 * i], key[4 * i + 1], key[4 * i + 2], key[4 * i + 3]]);
  }
  for (int i = nk; i < 4 * (nr + 1); i++) {
    var temp = List<int>.from(words[i - 1]);
    if (i % nk == 0) {
      // RotWord then SubWord, then XOR the round constant into the leading byte.
      temp = [temp[1], temp[2], temp[3], temp[0]].map(_sboxSub).toList();
      temp[0] ^= _rcon(i ~/ nk);
    } else if (nk == 8 && i % 8 == 4) {
      temp = temp.map(_sboxSub).toList();
    }
    final prev = words[i - nk];
    words.add([0, 1, 2, 3].map((j) => temp[j] ^ prev[j]).toList());
  }
  final out = Uint8List(16 * (nr + 1));
  for (int i = 0; i < words.length; i++) {
    out.setRange(4 * i, 4 * i + 4, words[i]);
  }
  return out;
}

int _sboxSub(int b) => _sbox[b];

void _addRoundKey(Uint8List s, Uint8List roundKeys, int round) {
  for (int i = 0; i < 16; i++) {
    s[i] ^= roundKeys[16 * round + i];
  }
}

void _subBytes(Uint8List s) {
  for (int i = 0; i < 16; i++) {
    s[i] = _sbox[s[i]];
  }
}

// The state is column-major (FIPS 197 §3.4): row r is s[r], s[r+4], s[r+8],
// s[r+12]. ShiftRows cycles row r left by r.
void _shiftRows(Uint8List s) {
  int t = s[1];
  s[1] = s[5];
  s[5] = s[9];
  s[9] = s[13];
  s[13] = t;
  t = s[2];
  s[2] = s[10];
  s[10] = t;
  t = s[6];
  s[6] = s[14];
  s[14] = t;
  t = s[15];
  s[15] = s[11];
  s[11] = s[7];
  s[7] = s[3];
  s[3] = t;
}

void _mixColumns(Uint8List s) {
  for (int c = 0; c < 4; c++) {
    final o = 4 * c;
    final a0 = s[o];
    final a1 = s[o + 1];
    final a2 = s[o + 2];
    final a3 = s[o + 3];
    s[o] = _xtime(a0) ^ _xtime(a1) ^ a1 ^ a2 ^ a3;
    s[o + 1] = a0 ^ _xtime(a1) ^ _xtime(a2) ^ a2 ^ a3;
    s[o + 2] = a0 ^ a1 ^ _xtime(a2) ^ _xtime(a3) ^ a3;
    s[o + 3] = _xtime(a0) ^ a0 ^ a1 ^ a2 ^ _xtime(a3);
  }
}

/// The forward cipher (FIPS 197 §5.1): one 16-byte block under a 16/24/32
/// byte key.
Uint8List aesEncryptBlock(Uint8List key, Uint8List block) {
  if (key.length != 16 && key.length != 24 && key.length != 32) {
    throw ArgumentError(
        'aes: key must be 16, 24, or 32 bytes, got ${key.length}');
  }
  if (block.length != 16) {
    throw ArgumentError('aes: block must be 16 bytes, got ${block.length}');
  }
  final roundKeys = _expandKey(key);
  final nr = roundKeys.length ~/ 16 - 1;
  final s = Uint8List.fromList(block);
  _addRoundKey(s, roundKeys, 0);
  for (int round = 1; round < nr; round++) {
    _subBytes(s);
    _shiftRows(s);
    _mixColumns(s);
    _addRoundKey(s, roundKeys, round);
  }
  _subBytes(s);
  _shiftRows(s);
  _addRoundKey(s, roundKeys, nr);
  return s;
}
