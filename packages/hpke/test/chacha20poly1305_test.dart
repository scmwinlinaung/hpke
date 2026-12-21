// ChaCha20-Poly1305 gate: the owned RFC 8439 implementation against
//  - vectors/chacha20poly1305/rfc8439.json — the RFC's own vectors for all
//    four layers (§2.3.2 block function, §2.4.2 cipher + keystream, §2.5.2
//    Poly1305, §2.8.2 AEAD with OTK derivation), parsed from the RFC text
//    and self-checked at fetch time (keystream ⊕ pt = ct);
//  - Wycheproof chacha20_poly1305_test.json — 325 cases: 256 valid
//    (re-encrypt must round-trip byte-exact), 69 invalid (must throw; the
//    9 odd-IV cases throw on the strict 12-byte nonce check, the 60 tag
//    corruptions throw on verification, per-group ivSize/tagSize).
// The same files drive the TypeScript twin's suite, so a green run on both
// sides proves the fixtures agree with both implementations.
//
// Skips with a message on standalone checkouts so `dart pub publish
// --dry-run` stays clean.

import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:hpke/hpke.dart';
import 'package:test/test.dart';

final vectorsDir = Directory('../../vectors/chacha20poly1305');

void main() {
  if (!vectorsDir.existsSync()) {
    stdout.writeln(
        'SKIP: vectors/chacha20poly1305 missing — run scripts/fetch-vectors.mjs');
    return;
  }
  final rfc =
      jsonDecode(File('${vectorsDir.path}/rfc8439.json').readAsStringSync())
          as Map<String, dynamic>;
  final wycheGroups = (jsonDecode(
          File('${vectorsDir.path}/chacha20_poly1305_test.json')
              .readAsStringSync()) as Map<String, dynamic>)['testGroups']
      as List<dynamic>;

  group('RFC 8439 §2.3.2 block function', () {
    test('matches the serialized block', () {
      final v = rfc['chacha20Block'] as Map<String, dynamic>;
      final out = chacha20Block(hexToBytes(v['key'] as String),
          v['counter'] as int, hexToBytes(v['nonce'] as String));
      expect(bytesToHex(out), v['block']);
    });
  });

  group('RFC 8439 §2.4.2 cipher', () {
    final v = rfc['chacha20'] as Map<String, dynamic>;
    final key = hexToBytes(v['key'] as String);
    final nonce = hexToBytes(v['nonce'] as String);
    final pt = hexToBytes(v['pt'] as String);

    test('encrypts the Sunscreen plaintext', () {
      expect(
          bytesToHex(chacha20(key, v['counter'] as int, nonce, pt)), v['ct']);
    });

    test('keystream (all-zero input) matches the RFC keystream', () {
      final ks =
          chacha20(key, v['counter'] as int, nonce, Uint8List(pt.length));
      expect(bytesToHex(ks), v['keystream']);
    });

    test('decrypts back to the plaintext (symmetry of the stream XOR)', () {
      expect(
          bytesToHex(chacha20(
              key, v['counter'] as int, nonce, hexToBytes(v['ct'] as String))),
          v['pt']);
    });
  });

  group('RFC 8439 §2.5.2 Poly1305', () {
    test('matches the tag for the 34-byte message', () {
      final v = rfc['poly1305'] as Map<String, dynamic>;
      final tag = poly1305(
          hexToBytes(v['key'] as String), hexToBytes(v['msg'] as String));
      expect(bytesToHex(tag), v['tag']);
    });
  });

  group('RFC 8439 §2.8.2 AEAD', () {
    final v = rfc['aead'] as Map<String, dynamic>;
    final key = hexToBytes(v['key'] as String);
    final nonce = hexToBytes(v['nonce'] as String);
    final aad = hexToBytes(v['aad'] as String);

    test('derives the one-time key at counter 0', () {
      final otk = chacha20Block(key, 0, nonce).sublist(0, 32);
      expect(bytesToHex(otk), v['otk']);
    });

    test('seals to the RFC ciphertext and tag', () {
      final sealed =
          chacha20poly1305Seal(key, nonce, hexToBytes(v['pt'] as String), aad);
      expect(bytesToHex(sealed.ciphertext), v['ct']);
      expect(bytesToHex(sealed.tag), v['tag']);
    });

    test('opens the RFC ciphertext back to the plaintext', () {
      final pt = chacha20poly1305Open(key, nonce, hexToBytes(v['ct'] as String),
          hexToBytes(v['tag'] as String), aad);
      expect(bytesToHex(pt), v['pt']);
    });
  });

  group('Wycheproof chacha20_poly1305_test.json', () {
    final cases = <Map<String, dynamic>>[];
    for (final g in wycheGroups) {
      for (final t in (g as Map<String, dynamic>)['tests'] as List<dynamic>) {
        cases.add(t as Map<String, dynamic>);
      }
    }
    final ivOk = cases
        .where((t) => hexToBytes(t['iv'] as String).length == 12)
        .toList(growable: false);
    final ivBad = cases
        .where((t) => hexToBytes(t['iv'] as String).length != 12)
        .toList(growable: false);

    test('covers 325 cases: 256 valid, 60 bad tags, 9 bad IV lengths', () {
      expect(cases, hasLength(325));
      expect(ivOk.where((t) => t['result'] == 'valid'), hasLength(256));
      expect(ivOk.where((t) => t['result'] == 'invalid'), hasLength(60));
      expect(ivBad, hasLength(9));
    });

    for (final t in ivOk) {
      final key = hexToBytes(t['key'] as String);
      final iv = hexToBytes(t['iv'] as String);
      final aad = hexToBytes(t['aad'] as String);
      final ct = hexToBytes(t['ct'] as String);
      final tag = hexToBytes(t['tag'] as String);
      if (t['result'] == 'valid') {
        test('tcId ${t['tcId']} (${t['comment']}): valid decrypt + re-encrypt',
            () {
          final pt = chacha20poly1305Open(key, iv, ct, tag, aad);
          expect(bytesToHex(pt), t['msg'],
              reason: 'tcId ${t['tcId']} decryption');
          // Re-encryption must reproduce the exact ciphertext and tag.
          final sealed = chacha20poly1305Seal(
              key, iv, hexToBytes(t['msg'] as String), aad);
          expect(bytesToHex(sealed.ciphertext), t['ct'],
              reason: 'tcId ${t['tcId']} ciphertext');
          expect(bytesToHex(sealed.tag), t['tag'],
              reason: 'tcId ${t['tcId']} tag');
        });
      } else {
        test(
            'tcId ${t['tcId']} (${t['comment']}): corrupted input must be rejected',
            () {
          expect(() => chacha20poly1305Open(key, iv, ct, tag, aad),
              throwsA(anything),
              reason: 'tcId ${t['tcId']}');
        });
      }
    }

    for (final t in ivBad) {
      test('tcId ${t['tcId']} (${t['comment']}): wrong-size IV rejected', () {
        expect(
          () => chacha20poly1305Seal(
              hexToBytes(t['key'] as String),
              hexToBytes(t['iv'] as String),
              Uint8List(0),
              hexToBytes(t['aad'] as String)),
          throwsArgumentError,
        );
      });
    }
  });

  group('adversarial', () {
    final aead = rfc['aead'] as Map<String, dynamic>;
    final key = hexToBytes(aead['key'] as String);
    final nonce = hexToBytes(aead['nonce'] as String);
    final aad = hexToBytes(aead['aad'] as String);
    final sealed =
        chacha20poly1305Seal(key, nonce, hexToBytes(aead['pt'] as String), aad);
    final ciphertext = sealed.ciphertext;
    final tag = sealed.tag;

    test('every single flipped tag bit is rejected (16 bytes x 8 bits)', () {
      var flips = 0;
      for (int i = 0; i < tag.length; i++) {
        for (int bit = 0; bit < 8; bit++) {
          final corrupted = Uint8List.fromList(tag);
          corrupted[i] ^= 1 << bit;
          expect(
            () => chacha20poly1305Open(key, nonce, ciphertext, corrupted, aad),
            throwsArgumentError,
            reason: 'byte $i bit $bit',
          );
          flips++;
        }
      }
      expect(flips, 128);
    });

    test('wrong key is rejected', () {
      expect(
          () => chacha20poly1305Open(
              randomBytes(32), nonce, ciphertext, tag, aad),
          throwsArgumentError);
    });

    test('wrong nonce is rejected', () {
      expect(
          () =>
              chacha20poly1305Open(key, randomBytes(12), ciphertext, tag, aad),
          throwsArgumentError);
    });

    test('wrong AAD is rejected', () {
      expect(
          () =>
              chacha20poly1305Open(key, nonce, ciphertext, tag, randomBytes(4)),
          throwsArgumentError);
    });

    test('missing AAD is rejected when AAD was present', () {
      expect(() => chacha20poly1305Open(key, nonce, ciphertext, tag),
          throwsArgumentError);
    });

    test('flipped ciphertext bit is rejected', () {
      final corruptedCt = Uint8List.fromList(ciphertext);
      corruptedCt[0] ^= 0x80;
      expect(() => chacha20poly1305Open(key, nonce, corruptedCt, tag, aad),
          throwsArgumentError);
    });

    test('truncated (15-byte) tag is rejected by length, not silently accepted',
        () {
      expect(
          () => chacha20poly1305Open(
              key, nonce, ciphertext, tag.sublist(0, 15), aad),
          throwsArgumentError);
    });
  });

  group('fresh-entropy roundtrips', () {
    test('seal/open round-trips at block-edge lengths', () {
      const ptSizes = [
        0,
        1,
        15,
        16,
        17,
        63,
        64,
        65,
        127,
        128,
        129,
        255,
        256,
        257
      ];
      const aadSizes = [0, 1, 15, 16, 17, 32];
      for (final ptSize in ptSizes) {
        for (final aadSize in aadSizes) {
          final key = randomBytes(32);
          final nonce = randomBytes(12);
          final pt = randomBytes(ptSize);
          final aad = randomBytes(aadSize);
          final sealed = chacha20poly1305Seal(key, nonce, pt, aad);
          expect(sealed.ciphertext, hasLength(ptSize),
              reason: 'pt $ptSize aad $aadSize');
          expect(sealed.tag, hasLength(16));
          expect(
            bytesToHex(chacha20poly1305Open(
                key, nonce, sealed.ciphertext, sealed.tag, aad)),
            bytesToHex(pt),
            reason: 'pt $ptSize aad $aadSize',
          );
        }
      }
    });

    test('the same key+nonce never reuses the Poly1305 OTK across counters',
        () {
      // Encryption starts at counter 1, OTK at 0 — the RFC split. Sanity-check
      // that the OTK differs from the first keystream block's first 32 bytes.
      final key = randomBytes(32);
      final nonce = randomBytes(12);
      final otk = chacha20Block(key, 0, nonce).sublist(0, 32);
      final firstEncryptBlock = chacha20Block(key, 1, nonce);
      expect(
          bytesToHex(otk), isNot(bytesToHex(firstEncryptBlock.sublist(0, 32))));
    });
  });
}
