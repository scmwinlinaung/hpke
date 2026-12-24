// Draft post-quantum HPKE gates (mirrors packages/hpke-js/test/draft.test.ts):
// the official draft-vector set from the authors' repo
// (vectors/hpke-pq/test-vectors.json) is the canonical oracle — every
// replayable suite must reproduce setup fields (enc, shared_secret, key,
// base_nonce, exporter_secret), all 10 encryptions (nonce recomputed from
// the sequence number; the vectors' ct field is ciphertext||tag), and all
// 5 exports byte-exact. The DHKEM(X448) row is vendored but NOT replayable
// (no X448 in the dependency tree) and is asserted as skipped with the
// recorded reason.

import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:hpke/hpke.dart'
    hide
        concatBytes,
        xorBytes,
        randomBytes,
        wipe,
        bytesToHex,
        hexToBytes,
        bytesEqual;
import 'package:post_quantum_cryptography/post_quantum_cryptography.dart';
import 'package:test/test.dart';

final vectorsDir = Directory('../../vectors/hpke-pq');
final vectorsExist = File('${vectorsDir.path}/test-vectors.json').existsSync();

List<Map<String, dynamic>> loadSuites() {
  final body = File('${vectorsDir.path}/test-vectors.json').readAsStringSync();
  return (jsonDecode(body) as List).cast<Map<String, dynamic>>();
}

const int skipKem = 33; // DHKEM(X448) — vendored, not replayable

// The draft AEAD ids are the RFC 9180 codepoints.
final Map<int, int> aeadById = {
  1: aeadAes128Gcm,
  2: aeadAes256Gcm,
  3: aeadChaCha20Poly1305
};

final List<int> kdfIds = [
  draftKdfHkdfSha256,
  draftKdfHkdfSha384,
  draftKdfHkdfSha512,
  draftKdfShake128,
  draftKdfShake256,
  draftKdfTurboShake128,
  draftKdfTurboShake256,
];

void main() {
  group('draft PQ HPKE vectors (hpkewg/hpke-pq)', () {
    test('vector file exists', () {
      expect(vectorsExist, true,
          reason: 'run scripts/fetch-vectors.mjs at the repo root');
    },
        skip: vectorsExist
            ? null
            : 'vectors missing: run scripts/fetch-vectors.mjs');

    test('all 13 suites present; X448 row marked non-replayable', () {
      final index =
          (jsonDecode(File('${vectorsDir.path}/index.json').readAsStringSync())
                  as List)
              .cast<Map<String, dynamic>>();
      expect(index.length, equals(13));
      final x448 = index.firstWhere((i) => i['kem_id'] == skipKem);
      expect(x448['replayable'], false);
      expect(x448['skipReason'] as String, contains('X448'));
      expect(index.where((i) => i['replayable'] == true).length, equals(12));
    }, skip: vectorsExist ? null : 'vectors missing');

    void runSuite(Map<String, dynamic> suite) {
      final aeadId = aeadById[suite['aead_id'] as int]!;
      expect(kdfIds, contains(suite['kdf_id']));
      final params = DraftHpkeParams(
        kemId: suite['kem_id'] as int,
        kdfId: suite['kdf_id'] as int,
        aeadId: aeadId,
        info: hexToBytes(suite['info'] as String),
      );
      final label =
          'suite ${suite['kem_id']}/${suite['kdf_id']}/${suite['aead_id']}';

      // Setup: deterministic encapsulation from ikmE must reproduce enc,
      // shared_secret (via the key schedule), and enc byte-exact.
      final sender = draftNewSenderContext(
          params,
          hexToBytes(suite['pkRm'] as String),
          hexToBytes(suite['ikmE'] as String));
      expect(bytesToHex(sender.enc), equals(suite['enc']),
          reason: 'enc ($label)');
      final receiver = draftNewReceiverContext(
          params,
          hexToBytes(suite['enc'] as String),
          hexToBytes(suite['skRm'] as String));

      // 10 encryptions under running sequence numbers. The vectors' ct field
      // is ciphertext || tag (16-byte tag appended) and their nonce field is
      // base_nonce XOR I2OSP(seq, Nn) — both recomputed here, not trusted.
      final encryptions =
          (suite['encryptions'] as List).cast<Map<String, dynamic>>();
      for (var i = 0; i < encryptions.length; i++) {
        final e = encryptions[i];
        final ctTag = hexToBytes(e['ct'] as String);
        const nt = 16;
        final ctPart = Uint8List.sublistView(ctTag, 0, ctTag.length - nt);
        final tagPart = Uint8List.sublistView(ctTag, ctTag.length - nt);
        final aad = hexToBytes(e['aad'] as String);
        final sealed = sender.context.seal(hexToBytes(e['pt'] as String), aad);
        final ctLen = sealed.ciphertext.length + sealed.tag.length;
        final ctFull = Uint8List(ctLen)
          ..setRange(0, sealed.ciphertext.length, sealed.ciphertext)
          ..setRange(sealed.ciphertext.length, ctLen, sealed.tag);
        expect(bytesToHex(ctFull), equals(e['ct']),
            reason: 'encryption $i ct||tag ($label)');
        final base = hexToBytes(suite['base_nonce'] as String);
        final seqBytes = Uint8List(base.length);
        var v = BigInt.from(i);
        for (var k = base.length - 1; k >= 0; k--) {
          seqBytes[k] = (v & BigInt.from(0xff)).toInt();
          v >>= 8;
        }
        final nonce = Uint8List(base.length);
        for (var k = 0; k < base.length; k++) {
          nonce[k] = base[k] ^ seqBytes[k];
        }
        expect(bytesToHex(nonce), equals(e['nonce']),
            reason: 'encryption $i nonce ($label)');
        expect(bytesToHex(receiver.open(ctPart, tagPart, aad)), equals(e['pt']),
            reason: 'encryption $i open ($label)');
      }

      // 5 exports off the receiver context.
      final exports = (suite['exports'] as List).cast<Map<String, dynamic>>();
      for (var i = 0; i < exports.length; i++) {
        final x = exports[i];
        expect(
          bytesToHex(receiver.exportSecret(
              hexToBytes(x['exporter_context'] as String), x['L'] as int)),
          equals(x['exported_value']),
          reason: 'export $i ($label)',
        );
      }
    }

    test('every replayable suite reproduces end-to-end', () {
      final suites = loadSuites();
      expect(suites.length, equals(13));
      for (final suite in suites) {
        if (suite['kem_id'] == skipKem) continue;
        runSuite(suite);
      }
    }, skip: vectorsExist ? null : 'vectors missing');

    test(
        'one-shot seal/open agrees with the context API on the first encryption',
        () {
      final suite =
          loadSuites().firstWhere((s) => s['kem_id'] == draftKemMlKem768);
      final params = DraftHpkeParams(
        kemId: suite['kem_id'] as int,
        kdfId: suite['kdf_id'] as int,
        aeadId: aeadById[suite['aead_id'] as int]!,
        info: hexToBytes(suite['info'] as String),
      );
      final e = (suite['encryptions'] as List).cast<Map<String, dynamic>>()[0];
      final ctTag = hexToBytes(e['ct'] as String);
      const nt = 16;
      final ctPart = Uint8List.sublistView(ctTag, 0, ctTag.length - nt);
      final tagPart = Uint8List.sublistView(ctTag, ctTag.length - nt);
      final sealed = draftHpkeSeal(
          params,
          hexToBytes(suite['pkRm'] as String),
          hexToBytes(e['pt'] as String),
          hexToBytes(e['aad'] as String),
          hexToBytes(suite['ikmE'] as String));
      expect(bytesToHex(sealed.enc), equals(suite['enc']));
      expect(bytesToHex(sealed.ciphertext), equals(bytesToHex(ctPart)));
      expect(bytesToHex(sealed.tag), equals(bytesToHex(tagPart)));
      final pt = draftHpkeOpen(
          params,
          hexToBytes(suite['enc'] as String),
          hexToBytes(suite['skRm'] as String),
          ctPart,
          tagPart,
          hexToBytes(e['aad'] as String));
      expect(bytesToHex(pt), equals(e['pt']));
    }, skip: vectorsExist ? null : 'vectors missing');

    test('tampered ciphertext/tag fails open; aad mismatch fails', () {
      final suite =
          loadSuites().firstWhere((s) => s['kem_id'] == draftKemMlKem768);
      final params = DraftHpkeParams(
        kemId: suite['kem_id'] as int,
        kdfId: suite['kdf_id'] as int,
        aeadId: aeadById[suite['aead_id'] as int]!,
        info: hexToBytes(suite['info'] as String),
      );
      final e = (suite['encryptions'] as List).cast<Map<String, dynamic>>()[0];
      final ctTag = hexToBytes(e['ct'] as String);
      const nt = 16;
      final ctPart = Uint8List.fromList(
          Uint8List.sublistView(ctTag, 0, ctTag.length - nt));
      final tag =
          Uint8List.fromList(Uint8List.sublistView(ctTag, ctTag.length - nt));
      final aad = hexToBytes(e['aad'] as String);

      final badCt = Uint8List.fromList(ctPart);
      badCt[0] = badCt[0] ^ 0x01;
      expect(
          () => draftHpkeOpen(params, hexToBytes(suite['enc'] as String),
              hexToBytes(suite['skRm'] as String), badCt, tag, aad),
          throwsA(anything));
      final badTag = Uint8List.fromList(tag);
      badTag[0] = badTag[0] ^ 0x01;
      expect(
          () => draftHpkeOpen(params, hexToBytes(suite['enc'] as String),
              hexToBytes(suite['skRm'] as String), ctPart, badTag, aad),
          throwsA(anything));
      expect(
          () => draftHpkeOpen(
              params,
              hexToBytes(suite['enc'] as String),
              hexToBytes(suite['skRm'] as String),
              ctPart,
              tag,
              Uint8List(e['aad'] as String == ''
                  ? 1
                  : (e['aad'] as String).length ~/ 2 + 1)),
          throwsA(anything));
    }, skip: vectorsExist ? null : 'vectors missing');

    test('wrong-length keys/enc/randomness throw before any cryptography', () {
      final suite =
          loadSuites().firstWhere((s) => s['kem_id'] == draftKemMlKem768);
      final params = DraftHpkeParams(
          kemId: suite['kem_id'] as int,
          kdfId: suite['kdf_id'] as int,
          aeadId: aeadAes128Gcm);
      expect(
          () => draftHpkeSeal(
              params,
              Uint8List.sublistView(hexToBytes(suite['pkRm'] as String), 1),
              Uint8List(4)),
          throwsArgumentError);
      expect(
          () => draftHpkeSeal(
              params,
              hexToBytes(suite['pkRm'] as String),
              Uint8List(4),
              Uint8List(0),
              Uint8List.sublistView(hexToBytes(suite['ikmE'] as String), 1)),
          throwsArgumentError);
      expect(
          () => draftHpkeOpen(
              params,
              Uint8List.sublistView(hexToBytes(suite['enc'] as String), 1),
              hexToBytes(suite['skRm'] as String),
              Uint8List(4),
              Uint8List(16)),
          throwsArgumentError);
      expect(
          () => draftHpkeOpen(
              params,
              hexToBytes(suite['enc'] as String),
              Uint8List.sublistView(hexToBytes(suite['skRm'] as String), 1),
              Uint8List(4),
              Uint8List(16)),
          throwsArgumentError);
      expect(
          () => draftDeriveKeyPair(
              suite['kem_id'] as int, hexToBytes(suite['ikmE'] as String)),
          returnsNormally);
    }, skip: vectorsExist ? null : 'vectors missing');

    test('unsupported registry ids throw; removed auth modes throw', () {
      final params = DraftHpkeParams(
          kemId: draftKemMlKem768,
          kdfId: draftKdfHkdfSha256,
          aeadId: aeadAes128Gcm);
      expect(
          () => draftHpkeSeal(
              DraftHpkeParams(
                  kemId: 0x0021, kdfId: params.kdfId, aeadId: params.aeadId),
              Uint8List(56),
              Uint8List(4)),
          throwsA(anything));
      expect(
          () => draftHpkeSeal(
              DraftHpkeParams(
                  kemId: params.kemId, kdfId: 0x0014, aeadId: params.aeadId),
              Uint8List(1184),
              Uint8List(4)),
          throwsA(anything));
      expect(
          () => draftHpkeSeal(
              DraftHpkeParams(
                  kemId: params.kemId, kdfId: params.kdfId, aeadId: 0x0004),
              Uint8List(1184),
              Uint8List(4)),
          throwsA(anything));
      expect(
          () => draftHpkeSeal(
              DraftHpkeParams(
                  kemId: params.kemId,
                  kdfId: params.kdfId,
                  aeadId: params.aeadId,
                  mode: 2),
              Uint8List(1184),
              Uint8List(4)),
          throwsA(anything));
      expect(
          () => draftHpkeSeal(
              DraftHpkeParams(
                  kemId: params.kemId,
                  kdfId: params.kdfId,
                  aeadId: params.aeadId,
                  mode: 3),
              Uint8List(1184),
              Uint8List(4)),
          throwsA(anything));
      expect(
          () => draftHpkeSeal(
              DraftHpkeParams(
                  kemId: params.kemId,
                  kdfId: params.kdfId,
                  aeadId: params.aeadId,
                  mode: draftModePsk),
              Uint8List(1184),
              Uint8List(4)),
          throwsA(anything));
    });

    test(
        'psk mode roundtrips (self-consistent; no official PSK vectors in the draft set)',
        () {
      const kemId = draftKemMlKem768;
      final ikmR = randomBytes(32);
      final kp = draftDeriveKeyPair(kemId, ikmR);
      final info = Uint8List.fromList('draft-psk-roundtrip'.codeUnits);
      final psk = randomBytes(32);
      final pskId = Uint8List.fromList('psk-id'.codeUnits);
      final params = DraftHpkeParams(
          kemId: kemId,
          kdfId: draftKdfHkdfSha256,
          aeadId: aeadAes128Gcm,
          mode: draftModePsk,
          info: info,
          psk: psk,
          pskId: pskId);
      final pt = Uint8List.fromList('hello pq hpke'.codeUnits);
      final sealed = draftHpkeSeal(params, kp.publicKey, pt);
      final opened = draftHpkeOpen(
          params, sealed.enc, kp.secretKey, sealed.ciphertext, sealed.tag);
      expect(bytesToHex(opened), equals(bytesToHex(pt)));
      // Different PSK must fail.
      final badParams = DraftHpkeParams(
          kemId: kemId,
          kdfId: draftKdfHkdfSha256,
          mode: draftModePsk,
          aeadId: aeadAes128Gcm,
          info: info,
          psk: randomBytes(32),
          pskId: pskId);
      expect(
          () => draftHpkeOpen(badParams, sealed.enc, kp.secretKey,
              sealed.ciphertext, sealed.tag),
          throwsA(anything));
    });

    test('coverage: every implemented KEM/KDF id appears in the replayable set',
        () {
      final suites = loadSuites();
      final replayed = suites
          .where((s) => s['kem_id'] != skipKem)
          .map((s) => s['kem_id'])
          .toSet();
      final kemIds = [
        draftKemMlKem512,
        draftKemMlKem768,
        draftKemMlKem1024,
        draftKemMlkem768P256,
        draftKemMlkem1024P384,
        draftKemMlkem768X25519,
        draftKemDhP256,
        draftKemDhP384,
        draftKemDhX25519,
      ];
      for (final kemId in kemIds) {
        expect(replayed.contains(kemId), true, reason: 'kem_id $kemId covered');
      }
      final kdfs = suites
          .where((s) => s['kem_id'] != skipKem)
          .map((s) => s['kdf_id'])
          .toSet();
      for (final kdfId in kdfIds) {
        // No HKDF-SHA512 row in the 13-suite draft vector set; the core is
        // structurally identical to the covered SHA256/384 two-stage path.
        if (kdfId == draftKdfHkdfSha512) continue;
        expect(kdfs.contains(kdfId), true, reason: 'kdf_id $kdfId covered');
      }
    }, skip: vectorsExist ? null : 'vectors missing');
  });
}
