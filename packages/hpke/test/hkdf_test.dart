// RFC 5869 Appendix A test cases for HKDF-SHA256 (A.1–A.3; the RFC's SHA-1
// cases A.4–A.7 don't apply — HPKE registers no SHA-1 KDF). The RFC 9180
// suite vectors additionally pin the labeled wrappers end-to-end once the
// HPKE core builds on this rung.
//
// Skips with a message on standalone checkouts so `dart pub publish
// --dry-run` stays clean.

import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:hpke/hpke.dart';
import 'package:post_quantum_cryptography/post_quantum_cryptography.dart'
    show sha256Hash;
import 'package:test/test.dart';

final vectorsFile = File('../../vectors/hkdf/rfc5869.json');

void main() {
  final cases = <Map<String, dynamic>>[];
  if (vectorsFile.existsSync()) {
    final decoded = jsonDecode(vectorsFile.readAsStringSync()) as List<dynamic>;
    for (final entry in decoded) {
      cases.add(entry as Map<String, dynamic>);
    }
  }
  final sha256Cases =
      cases.where((c) => c['Hash'] == 'SHA-256').toList(growable: false);

  test('RFC 5869 vector file contains the three SHA-256 cases', () {
    expect(cases, isNotEmpty,
        reason:
            'vectors/hkdf/rfc5869.json missing — run scripts/fetch-vectors.mjs');
    expect(sha256Cases.map((c) => c['name']).toList(),
        ['Test Case 1', 'Test Case 2', 'Test Case 3']);
  });

  if (sha256Cases.isEmpty) {
    stdout
        .writeln('SKIP: vectors/hkdf missing — run scripts/fetch-vectors.mjs');
    return;
  }

  group('RFC 5869 SHA-256 cases', () {
    for (final c in sha256Cases) {
      test('${c['name']}: PRK and OKM', () {
        final ikm = hexToBytes(c['IKM'] as String);
        final salt = hexToBytes(c['salt'] as String);
        final info = hexToBytes(c['info'] as String);
        final l = c['L'] as int;

        final prk = hkdfExtract(sha256Hash, salt, ikm);
        expect(bytesToHex(prk), c['PRK'], reason: '${c['name']} PRK');

        final okm = hkdfExpand(sha256Hash, prk, info, l);
        expect(bytesToHex(okm), c['OKM'], reason: '${c['name']} OKM');
      });
    }
  });

  group('RFC 5869 rules', () {
    test('TC3: empty salt behaves exactly as the RFC\'s zero-filled salt', () {
      final ikm = hexToBytes(sha256Cases[2]['IKM'] as String);
      expect(
        bytesToHex(hkdfExtract(sha256Hash, Uint8List(0), ikm)),
        sha256Cases[2]['PRK'],
      );
      expect(
        bytesToHex(hkdfExtract(sha256Hash, Uint8List(32), ikm)),
        sha256Cases[2]['PRK'],
      );
    });

    test('TC3: empty info is equivalent to absent info', () {
      final prk = hkdfExtract(
          sha256Hash,
          hexToBytes(sha256Cases[2]['salt'] as String),
          hexToBytes(sha256Cases[2]['IKM'] as String));
      expect(
        bytesToHex(hkdfExpand(sha256Hash, prk, Uint8List(0), 42)),
        sha256Cases[2]['OKM'],
      );
    });

    test('expansion across many blocks (long L) matches the chain', () {
      // Deterministic chain check with its own PRK: T(i) must feed T(i+1).
      final prk =
          hkdfExtract(sha256Hash, Uint8List(0), Uint8List.fromList([1, 2, 3]));
      final okm = hkdfExpand(sha256Hash, prk, Uint8List.fromList([9, 9]), 8160);
      final expected =
          hkdfExpand(sha256Hash, prk, Uint8List.fromList([9, 9]), 4080);
      expect(okm.sublist(0, 4080), expected);
      expect(okm.length, 8160);
    });
  });

  group('argument checks', () {
    final prk = hkdfExtract(
        sha256Hash, Uint8List.fromList([1]), Uint8List.fromList([2]));

    test('expand at exactly 255 * HashLen is allowed', () {
      expect(
          hkdfExpand(sha256Hash, prk, Uint8List(0), 255 * 32).length, 255 * 32);
    });

    test('expand beyond 255 * HashLen throws', () {
      expect(
        () => hkdfExpand(sha256Hash, prk, Uint8List(0), 255 * 32 + 1),
        throwsArgumentError,
      );
    });

    test('negative length throws', () {
      expect(() => hkdfExpand(sha256Hash, prk, Uint8List(0), -1),
          throwsArgumentError);
    });

    test('zero length yields empty OKM', () {
      expect(hkdfExpand(sha256Hash, prk, Uint8List(0), 0), isEmpty);
    });
  });
}
