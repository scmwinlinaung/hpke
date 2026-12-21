// AES-GCM gate: the owned FIPS 197 / SP 800-38D implementation against
//  - vectors/aes-gcm/aes_ecb_blocks.json — the raw forward cipher, pinned by
//    the FIPS 197 C.1–C.3 worked examples (verified against OpenSSL at
//    fixture-generation time) plus 192 OpenSSL-backed random blocks across
//    all three key sizes. This isolates cipher-core bugs from GHASH bugs.
//  - Wycheproof aes_gcm_test.json — 316 cases: 116 valid 96-bit-IV/128-bit
//    tag cases (decrypt + re-encrypt byte-exact), 81 corrupted 96-bit cases
//    (must throw), 119 odd-IV cases (rejected by the strict 96-bit IV
//    contract HPKE/RFC 5116 requires).
// The same files drive the TypeScript twin's suite.
//
// Skips with a message on standalone checkouts so `dart pub publish
// --dry-run` stays clean.

import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:hpke/hpke.dart';
import 'package:test/test.dart';

final vectorsDir = Directory('../../vectors/aes-gcm');

void main() {
  if (!vectorsDir.existsSync()) {
    stdout.writeln(
        'SKIP: vectors/aes-gcm missing — run scripts/fetch-vectors.mjs');
    return;
  }
  final ecbCases = (jsonDecode(
              File('${vectorsDir.path}/aes_ecb_blocks.json').readAsStringSync())
          as List<dynamic>)
      .cast<Map<String, dynamic>>();
  final wycheGroups = (jsonDecode(
          File('${vectorsDir.path}/aes_gcm_test.json').readAsStringSync())
      as Map<String, dynamic>)['testGroups'] as List<dynamic>;

  group('FIPS 197 forward cipher (aes_ecb_blocks.json)', () {
    test('covers C.1–C.3 plus 192 OpenSSL differentials', () {
      expect(ecbCases, hasLength(195));
      expect(ecbCases.where((c) => c['keySize'] == 128), hasLength(65));
      expect(ecbCases.where((c) => c['keySize'] == 192), hasLength(65));
      expect(ecbCases.where((c) => c['keySize'] == 256), hasLength(65));
    });

    for (final c in ecbCases) {
      test('${c['name']}: block', () {
        final out = aesEncryptBlock(
            hexToBytes(c['key'] as String), hexToBytes(c['pt'] as String));
        expect(bytesToHex(out), c['ct'], reason: c['name'] as String);
      });
    }
  });

  group('Wycheproof aes_gcm_test.json', () {
    final cases = <Map<String, dynamic>>[];
    for (final g in wycheGroups) {
      for (final t in (g as Map<String, dynamic>)['tests'] as List<dynamic>) {
        cases.add(t as Map<String, dynamic>);
      }
    }
    final iv12 = cases
        .where((t) => hexToBytes(t['iv'] as String).length == 12)
        .toList(growable: false);
    final ivOther = cases
        .where((t) => hexToBytes(t['iv'] as String).length != 12)
        .toList(growable: false);

    test('covers 316 cases: 116 valid, 81 bad 96-bit, 119 odd-IV', () {
      expect(cases, hasLength(316));
      expect(iv12.where((t) => t['result'] == 'valid'), hasLength(116));
      expect(iv12.where((t) => t['result'] == 'invalid'), hasLength(81));
      expect(ivOther, hasLength(119));
    });

    for (final t in iv12) {
      final key = hexToBytes(t['key'] as String);
      final iv = hexToBytes(t['iv'] as String);
      final aad = hexToBytes(t['aad'] as String);
      final ct = hexToBytes(t['ct'] as String);
      final tag = hexToBytes(t['tag'] as String);
      final tcId = t['tcId'] as int;
      final comment = t['comment'] as String;
      if (t['result'] == 'valid') {
        test('tcId $tcId ($comment): valid decrypt + re-encrypt', () {
          final pt = aesGcmOpen(key, iv, ct, tag, aad);
          expect(bytesToHex(pt), t['msg'], reason: 'tcId $tcId decryption');
          final sealed =
              aesGcmSeal(key, iv, hexToBytes(t['msg'] as String), aad);
          expect(bytesToHex(sealed.ciphertext), t['ct'],
              reason: 'tcId $tcId ciphertext');
          expect(bytesToHex(sealed.tag), t['tag'], reason: 'tcId $tcId tag');
        });
      } else {
        test('tcId $tcId ($comment): corrupted input must be rejected', () {
          expect(
            () => aesGcmOpen(key, iv, ct, tag, aad),
            throwsArgumentError,
            reason: 'tcId $tcId',
          );
        });
      }
    }

    for (final t in ivOther) {
      test(
          'tcId ${t['tcId']} (${t['comment']}): odd-size IV rejected by the 96-bit contract',
          () {
        expect(
          () => aesGcmSeal(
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
    final key = randomBytes(32); // HPKE aead_id 2 = AES-256-GCM
    final nonce = randomBytes(12);
    final aad = randomBytes(21);
    final pt = randomBytes(64);
    final sealed = aesGcmSeal(key, nonce, pt, aad);
    final ciphertext = sealed.ciphertext;
    final tag = sealed.tag;

    test('every single flipped tag bit is rejected (16 bytes x 8 bits)', () {
      var flips = 0;
      for (int i = 0; i < tag.length; i++) {
        for (int bit = 0; bit < 8; bit++) {
          final corrupted = Uint8List.fromList(tag);
          corrupted[i] ^= 1 << bit;
          expect(
            () => aesGcmOpen(key, nonce, ciphertext, corrupted, aad),
            throwsArgumentError,
            reason: 'byte $i bit $bit',
          );
          flips++;
        }
      }
      expect(flips, 128);
    });

    test('wrong key is rejected', () {
      expect(() => aesGcmOpen(randomBytes(32), nonce, ciphertext, tag, aad),
          throwsArgumentError);
    });

    test('wrong nonce is rejected', () {
      expect(() => aesGcmOpen(key, randomBytes(12), ciphertext, tag, aad),
          throwsArgumentError);
    });

    test('wrong AAD is rejected', () {
      expect(
          () =>
              aesGcmOpen(key, nonce, ciphertext, tag, randomBytes(aad.length)),
          throwsArgumentError);
    });

    test('missing AAD is rejected when AAD was present', () {
      expect(
          () => aesGcmOpen(key, nonce, ciphertext, tag), throwsArgumentError);
    });

    test('flipped ciphertext bit is rejected', () {
      final corruptedCt = Uint8List.fromList(ciphertext);
      corruptedCt[0] ^= 0x80;
      expect(() => aesGcmOpen(key, nonce, corruptedCt, tag, aad),
          throwsArgumentError);
    });

    test('truncated (15-byte) tag is rejected by length', () {
      expect(() => aesGcmOpen(key, nonce, ciphertext, tag.sublist(0, 15), aad),
          throwsArgumentError);
    });

    test('AES-128 and AES-256 seal the same input differently (aead 1 vs 2)',
        () {
      final k128 = randomBytes(16);
      final a = aesGcmSeal(k128, nonce, pt, aad);
      final b = aesGcmSeal(randomBytes(16), nonce, pt, aad);
      expect(bytesToHex(a.tag), isNot(bytesToHex(b.tag)));
      expect(bytesToHex(aesGcmOpen(k128, nonce, a.ciphertext, a.tag, aad)),
          bytesToHex(pt));
    });
  });

  group('fresh-entropy roundtrips', () {
    test('seal/open round-trips at block-edge lengths for all key sizes', () {
      const keySizes = [16, 24, 32];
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
      const aadSizes = [0, 1, 15, 16, 17, 32, 64];
      for (final keySize in keySizes) {
        for (final ptSize in ptSizes) {
          for (final aadSize in aadSizes) {
            final key = randomBytes(keySize);
            final nonce = randomBytes(12);
            final pt = randomBytes(ptSize);
            final aad = randomBytes(aadSize);
            final sealed = aesGcmSeal(key, nonce, pt, aad);
            expect(sealed.ciphertext, hasLength(ptSize),
                reason: 'k$keySize pt$ptSize aad$aadSize');
            expect(sealed.tag, hasLength(16));
            expect(
              bytesToHex(
                  aesGcmOpen(key, nonce, sealed.ciphertext, sealed.tag, aad)),
              bytesToHex(pt),
              reason: 'k$keySize pt$ptSize aad$aadSize',
            );
          }
        }
      }
    });
  });
}
