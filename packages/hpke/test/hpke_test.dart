// HPKE core gate: the owned RFC 9180 implementation against the official
// Appendix A suite vectors for every X25519 suite — A.1 (AES-128-GCM),
// A.2 (ChaCha20Poly1305), A.7 (Export-Only) — each with all four setup
// modes (Base/PSK/Auth/AuthPSK), all 48 encryptions, and all 36 exports.
// The vectors deliberately skip sequence numbers (0, 1, 2, 4, 255, 256) to
// exercise nonce carries, so the tests replay the context's real running
// sequence through the gaps rather than shortcutting it. The A.3–A.6 suites
// (P-256/P-521 KEMs) are a later phase and are asserted absent here.
//
// The same files drive the TypeScript twin's suite.
//
// Skips with a message on standalone checkouts so `dart pub publish
// --dry-run` stays clean.

import 'dart:convert';
import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

import 'package:hpke/hpke.dart';
import 'package:post_quantum_cryptography/post_quantum_cryptography.dart'
    show X25519;
import 'package:test/test.dart';

final vectorsDir = Directory('../../vectors/rfc9180');
final rng = Random();

void main() {
  if (!vectorsDir.existsSync()) {
    stdout.writeln(
        'SKIP: vectors/rfc9180 missing — run scripts/fetch-vectors.mjs');
    return;
  }

  final index =
      (jsonDecode(File('${vectorsDir.path}/index.json').readAsStringSync())
              as List<dynamic>)
          .cast<Map<String, dynamic>>();
  final x25519Suites = index
      .where((s) => s['kem_id'] == kemDhX25519)
      .map((s) =>
          jsonDecode(File('${vectorsDir.path}/${s['file']}').readAsStringSync())
              as Map<String, dynamic>)
      .toList();

  /// Build [HpkeParams] from a vector setup for one side.
  HpkeParams paramsFor(Map<String, dynamic> v, bool sender) {
    final mode = v['mode'] as int;
    return HpkeParams(
      kemId: v['kem_id'] as int,
      kdfId: v['kdf_id'] as int,
      aeadId: v['aead_id'] as int,
      mode: mode,
      info: hexToBytes(v['info'] as String),
      psk: mode == modePsk || mode == modeAuthPsk
          ? hexToBytes(v['psk'] as String)
          : null,
      pskId: mode == modePsk || mode == modeAuthPsk
          ? hexToBytes(v['psk_id'] as String)
          : null,
      skSm: sender && (mode == modeAuth || mode == modeAuthPsk)
          ? hexToBytes(v['skSm'] as String)
          : null,
      pkSm: !sender && (mode == modeAuth || mode == modeAuthPsk)
          ? hexToBytes(v['pkSm'] as String)
          : null,
    );
  }

  Uint8List vectorPt(String hex) => hexToBytes(hex);

  /// Split an RFC vector ct into its ciphertext and tag halves (the vector
  /// stores ct||tag as one field).
  (Uint8List, Uint8List) splitCt(String hex) {
    final full = hexToBytes(hex);
    return (full.sublist(0, full.length - 16), full.sublist(full.length - 16));
  }

  group('RFC 9180 Appendix A X25519 suites', () {
    test('A.1/A.2/A.7 are the three X25519 suites present', () {
      expect(
          index
              .where((s) => s['kem_id'] == kemDhX25519)
              .map((s) => s['section'])
              .toList(),
          ['A.1.', 'A.2.', 'A.7.']);
      expect(
          index
              .where((s) => s['kem_id'] != kemDhX25519)
              .map((s) => s['section'])
              .toList(),
          ['A.3.', 'A.4.', 'A.5.', 'A.6.']);
    });
  });

  for (final suite in x25519Suites) {
    for (final v
        in (suite['setups'] as List<dynamic>).cast<Map<String, dynamic>>()) {
      final kind = v['kind'] as String;
      group(
          '${suite['section']} $kind (mode ${v['mode']}, aead ${v['aead_id']})',
          () {
        // The RFC vectors deliberately skip sequence numbers (0, 1, 2, 4,
        // 255, 256) to exercise nonce carries. The context's running
        // sequence is replayed through the gaps with empty filler messages
        // that both sides encrypt and open, so the real state machine —
        // not a shortcut — produces every vector nonce, including the
        // 255→256 byte carry.
        test(
            'full transcript replay: enc, every ct/pt through the real running sequence, every export',
            () {
          final session = newSenderContext(
            paramsFor(v, true),
            vectorPt(v['pkRm'] as String),
            vectorPt(v['skEm'] as String),
            v['skSm'] != null ? vectorPt(v['skSm'] as String) : null,
          );
          expect(bytesToHex(session.enc), v['enc']);

          final receiver = newReceiverContext(
              paramsFor(v, false), session.enc, vectorPt(v['skRm'] as String));

          var internal = 0;
          for (final e in (v['encryptions'] as List<dynamic>)
              .cast<Map<String, dynamic>>()) {
            while (internal < (e['sequence'] as int)) {
              final filler = session.context.seal(Uint8List(0));
              expect(
                  bytesToHex(receiver.open(filler.ciphertext, filler.tag)), '',
                  reason: 'filler seq $internal');
              internal++;
            }
            final sealed = session.context.seal(
                vectorPt(e['pt'] as String), vectorPt(e['aad'] as String));
            final fullCt = bytesToHex(
                Uint8List.fromList([...sealed.ciphertext, ...sealed.tag]));
            expect(fullCt, e['ct'], reason: 'seq ${e['sequence']} ct');
            final (ct, tag) = splitCt(e['ct'] as String);
            expect(
              bytesToHex(receiver.open(ct, tag, vectorPt(e['aad'] as String))),
              e['pt'],
              reason: 'seq ${e['sequence']} pt',
            );
            internal++;
          }

          for (final x
              in (v['exports'] as List<dynamic>).cast<Map<String, dynamic>>()) {
            final ctx = vectorPt(x['exporter_context'] as String);
            expect(bytesToHex(session.context.exportSecret(ctx, x['L'] as int)),
                x['exported_value'],
                reason: 'sender export L=${x['L']}');
            expect(bytesToHex(receiver.exportSecret(ctx, x['L'] as int)),
                x['exported_value'],
                reason: 'receiver export L=${x['L']}');
          }
        });

        test(
            'RFC 9180 §7.1.3 DeriveKeyPair: the ikm fields derive the vector keys',
            () {
          final kpE = deriveKeyPair(vectorPt(v['ikmE'] as String));
          expect(bytesToHex(kpE.secretKey), v['skEm'],
              reason: 'skEm from ikmE');
          expect(bytesToHex(kpE.publicKey), v['pkEm'],
              reason: 'pkEm from ikmE');
          final kpR = deriveKeyPair(vectorPt(v['ikmR'] as String));
          expect(bytesToHex(kpR.secretKey), v['skRm'],
              reason: 'skRm from ikmR');
          expect(bytesToHex(kpR.publicKey), v['pkRm'],
              reason: 'pkRm from ikmR');
          if (v['ikmS'] != null) {
            final kpS = deriveKeyPair(vectorPt(v['ikmS'] as String));
            expect(bytesToHex(kpS.secretKey), v['skSm'],
                reason: 'skSm from ikmS');
            expect(bytesToHex(kpS.publicKey), v['pkSm'],
                reason: 'pkSm from ikmS');
          }
        });

        test('one-shot hpkeSeal with the vector ikm reproduces the vector enc',
            () {
          // Export-Only setups skip this: their AEAD cannot seal.
          if (v['aead_id'] == aeadExportOnly) return;
          final sealed = hpkeSeal(
            paramsFor(v, true),
            vectorPt(v['pkRm'] as String),
            Uint8List(0),
            Uint8List(0),
            vectorPt(v['skEm'] as String),
            v['skSm'] != null ? vectorPt(v['skSm'] as String) : null,
          );
          expect(bytesToHex(sealed.enc), v['enc']);
        });
      });
    }
  }

  group('adversarial (fresh keys, A.1 base)', () {
    final a1 = (x25519Suites[0]['setups'] as List<dynamic>)
        .cast<Map<String, dynamic>>()[0];
    final receiverKeys = (
      pkRm: hexToBytes(a1['pkRm'] as String),
      skRm: hexToBytes(a1['skRm'] as String),
    );
    final pt = hexToBytes('4c616469657320616e642047656e746c656d656e');
    final aad = hexToBytes('50515253c0c1c2c3c4c5c6c7');

    final sealed = hpkeSeal(
      const HpkeParams(
          kemId: kemDhX25519, kdfId: kdfHkdfSha256, aeadId: aeadAes128Gcm),
      receiverKeys.pkRm,
      pt,
      aad,
    );

    test('honest open succeeds', () {
      final out = hpkeOpen(
        const HpkeParams(
            kemId: kemDhX25519, kdfId: kdfHkdfSha256, aeadId: aeadAes128Gcm),
        sealed.enc,
        receiverKeys.skRm,
        sealed.ciphertext,
        sealed.tag,
        aad,
      );
      expect(bytesToHex(out), bytesToHex(pt));
    });

    test('wrong recipient secret is rejected', () {
      expect(
        () => hpkeOpen(
          const HpkeParams(
              kemId: kemDhX25519, kdfId: kdfHkdfSha256, aeadId: aeadAes128Gcm),
          sealed.enc,
          randomBytes(32),
          sealed.ciphertext,
          sealed.tag,
          aad,
        ),
        throwsArgumentError,
      );
    });

    test('corrupted enc is rejected', () {
      final enc = Uint8List.fromList(sealed.enc);
      enc[0] ^= 0x01;
      expect(
        () => hpkeOpen(
          const HpkeParams(
              kemId: kemDhX25519, kdfId: kdfHkdfSha256, aeadId: aeadAes128Gcm),
          enc,
          receiverKeys.skRm,
          sealed.ciphertext,
          sealed.tag,
          aad,
        ),
        throwsArgumentError,
      );
    });

    test(
        'info binds the key schedule: sealed under one info cannot open under another',
        () {
      final underA = HpkeParams(
          kemId: kemDhX25519,
          kdfId: kdfHkdfSha256,
          aeadId: aeadAes128Gcm,
          info: asciiBytes('context-a'));
      final underB = HpkeParams(
          kemId: kemDhX25519,
          kdfId: kdfHkdfSha256,
          aeadId: aeadAes128Gcm,
          info: asciiBytes('context-b'));
      final sealedA = hpkeSeal(underA, receiverKeys.pkRm, pt, aad);
      expect(
        () => hpkeOpen(underB, sealedA.enc, receiverKeys.skRm,
            sealedA.ciphertext, sealedA.tag, aad),
        throwsArgumentError,
      );
      expect(
        bytesToHex(hpkeOpen(underA, sealedA.enc, receiverKeys.skRm,
            sealedA.ciphertext, sealedA.tag, aad)),
        bytesToHex(pt),
      );
    });

    test('every flipped ciphertext bit is rejected', () {
      var flips = 0;
      for (var i = 0; i < sealed.ciphertext.length; i++) {
        for (var bit = 0; bit < 8; bit++) {
          final ct = Uint8List.fromList(sealed.ciphertext);
          ct[i] ^= 1 << bit;
          expect(
            () => hpkeOpen(
              const HpkeParams(
                  kemId: kemDhX25519,
                  kdfId: kdfHkdfSha256,
                  aeadId: aeadAes128Gcm),
              sealed.enc,
              receiverKeys.skRm,
              ct,
              sealed.tag,
              aad,
            ),
            throwsArgumentError,
            reason: 'byte $i bit $bit',
          );
          flips++;
        }
      }
      expect(flips, 8 * sealed.ciphertext.length);
    });

    test('wrong AAD at HPKE level is rejected', () {
      expect(
        () => hpkeOpen(
          const HpkeParams(
              kemId: kemDhX25519, kdfId: kdfHkdfSha256, aeadId: aeadAes128Gcm),
          sealed.enc,
          receiverKeys.skRm,
          sealed.ciphertext,
          sealed.tag,
          randomBytes(aad.length),
        ),
        throwsArgumentError,
      );
    });

    test('sequence desync is rejected (message 1 opened on a fresh context)',
        () {
      const params = HpkeParams(
          kemId: kemDhX25519,
          kdfId: kdfHkdfSha256,
          aeadId: aeadChaCha20Poly1305);
      final session = newSenderContext(params, receiverKeys.pkRm);
      final first = session.context.seal(pt);
      final second = session.context.seal(pt);
      final receiver =
          newReceiverContext(params, session.enc, receiverKeys.skRm);
      expect(bytesToHex(receiver.open(first.ciphertext, first.tag)),
          bytesToHex(pt));
      // A fresh receiver opening message 2 as its first message must fail:
      // its sequence-0 nonce cannot authenticate a sequence-1 ciphertext.
      final fresh = newReceiverContext(params, session.enc, receiverKeys.skRm);
      expect(
          () => fresh.open(second.ciphertext, second.tag), throwsArgumentError);
      // ...and the lock-stepped receiver continues past the first message:
      expect(bytesToHex(receiver.open(second.ciphertext, second.tag)),
          bytesToHex(pt));
    });

    test('exports differ per exporter_context and match across sides', () {
      const params = HpkeParams(
          kemId: kemDhX25519, kdfId: kdfHkdfSha256, aeadId: aeadExportOnly);
      final s = newSenderContext(params, receiverKeys.pkRm);
      final r = newReceiverContext(params, s.enc, receiverKeys.skRm);
      final a = s.context.exportSecret(Uint8List.fromList([1, 2, 3]), 32);
      final b = s.context.exportSecret(Uint8List.fromList([1, 2, 4]), 32);
      expect(bytesToHex(a), isNot(bytesToHex(b)));
      expect(bytesToHex(r.exportSecret(Uint8List.fromList([1, 2, 3]), 32)),
          bytesToHex(a));
      // Export-Only cannot seal.
      expect(() => s.context.seal(pt), throwsArgumentError);
    });
  });

  group('argument checks (RFC 9180 §5.1.4)', () {
    final a1 = (x25519Suites[0]['setups'] as List<dynamic>)
        .cast<Map<String, dynamic>>()[0];
    final pkRm = hexToBytes(a1['pkRm'] as String);
    const base = HpkeParams(
        kemId: kemDhX25519, kdfId: kdfHkdfSha256, aeadId: aeadAes256Gcm);

    test('PSK modes without a PSK throw', () {
      expect(
          () => newSenderContext(
              HpkeParams(
                  kemId: base.kemId,
                  kdfId: base.kdfId,
                  aeadId: base.aeadId,
                  mode: modePsk),
              pkRm),
          throwsArgumentError);
      expect(
          () => newSenderContext(
              HpkeParams(
                  kemId: base.kemId,
                  kdfId: base.kdfId,
                  aeadId: base.aeadId,
                  mode: modeAuthPsk),
              pkRm),
          throwsArgumentError);
    });

    test('base and auth modes with a PSK throw', () {
      expect(
        () => newSenderContext(
          HpkeParams(
              kemId: base.kemId,
              kdfId: base.kdfId,
              aeadId: base.aeadId,
              psk: randomBytes(32),
              pskId: randomBytes(4)),
          pkRm,
        ),
        throwsArgumentError,
      );
      expect(
        () => newSenderContext(
          HpkeParams(
              kemId: base.kemId,
              kdfId: base.kdfId,
              aeadId: base.aeadId,
              mode: modeAuth,
              psk: randomBytes(32),
              pskId: randomBytes(4)),
          pkRm,
        ),
        throwsArgumentError,
      );
    });

    test('auth modes without the sender key throw', () {
      expect(
          () => newSenderContext(
              HpkeParams(
                  kemId: base.kemId,
                  kdfId: base.kdfId,
                  aeadId: base.aeadId,
                  mode: modeAuth),
              pkRm),
          throwsArgumentError);
      final session = newSenderContext(
        HpkeParams(
            kemId: base.kemId,
            kdfId: base.kdfId,
            aeadId: base.aeadId,
            mode: modeAuth,
            skSm: randomBytes(32)),
        pkRm,
      );
      expect(
        () => newReceiverContext(
          HpkeParams(
              kemId: base.kemId,
              kdfId: base.kdfId,
              aeadId: base.aeadId,
              mode: modeAuth),
          session.enc,
          hexToBytes(a1['skRm'] as String),
        ),
        throwsArgumentError,
      );
    });

    test('unsupported kem/kdf/aead ids throw', () {
      expect(
        () => newSenderContext(
            const HpkeParams(
                kemId: 16, kdfId: kdfHkdfSha256, aeadId: aeadAes256Gcm),
            pkRm), // P-256 later phase
        throwsArgumentError,
      );
      expect(
        () => newSenderContext(
            const HpkeParams(
                kemId: kemDhX25519, kdfId: 3, aeadId: aeadAes256Gcm),
            pkRm), // SHA-512 KDF later
        throwsArgumentError,
      );
      expect(
        () => newSenderContext(
            const HpkeParams(
                kemId: kemDhX25519, kdfId: kdfHkdfSha256, aeadId: 0),
            pkRm),
        throwsArgumentError,
      );
    });
  });

  group('fresh-entropy roundtrips', () {
    test(
        'seal/open round-trips across all four modes and every registered AEAD',
        () {
      const modes = [modeBase, modePsk, modeAuth, modeAuthPsk];
      const aeads = [aeadAes128Gcm, aeadAes256Gcm, aeadChaCha20Poly1305];
      // Recipient comes from the A.1 vectors so skRm is known; every other key
      // (ephemeral, PSK, sender identity) is fresh entropy.
      final v = (x25519Suites[0]['setups'] as List<dynamic>)
          .cast<Map<String, dynamic>>()[0];
      final pkRm = hexToBytes(v['pkRm'] as String);
      final skRm = hexToBytes(v['skRm'] as String);
      for (final mode in modes) {
        for (final aeadId in aeads) {
          final skSm = randomBytes(32);
          final pkSm = X25519.getPublicKey(skSm);
          final params = HpkeParams(
            kemId: kemDhX25519,
            kdfId: kdfHkdfSha256,
            aeadId: aeadId,
            mode: mode,
            info: asciiBytes('roundtrip mode=$mode aead=$aeadId'),
            psk:
                mode == modePsk || mode == modeAuthPsk ? randomBytes(32) : null,
            pskId:
                mode == modePsk || mode == modeAuthPsk ? randomBytes(16) : null,
            skSm: mode == modeAuth || mode == modeAuthPsk ? skSm : null,
          );
          final msg = randomBytes(1 + rng.nextInt(128));
          final aad = randomBytes(rng.nextInt(32));
          final session = newSenderContext(params, pkRm);
          final first = session.context.seal(msg, aad);
          final second = session.context.seal(msg, aad);
          expect(bytesToHex(first.ciphertext),
              isNot(bytesToHex(second.ciphertext)),
              reason: 'sequence must advance the nonce');

          final receiverParams = HpkeParams(
            kemId: kemDhX25519,
            kdfId: kdfHkdfSha256,
            aeadId: aeadId,
            mode: mode,
            info: params.info,
            psk: params.psk,
            pskId: params.pskId,
            pkSm: mode == modeAuth || mode == modeAuthPsk ? pkSm : null,
          );
          final receiver =
              newReceiverContext(receiverParams, session.enc, skRm);
          expect(bytesToHex(receiver.open(first.ciphertext, first.tag, aad)),
              bytesToHex(msg));
          expect(bytesToHex(receiver.open(second.ciphertext, second.tag, aad)),
              bytesToHex(msg));
          expect(
              bytesToHex(receiver.exportSecret(Uint8List.fromList([9]), 32)),
              bytesToHex(
                  session.context.exportSecret(Uint8List.fromList([9]), 32)));

          // In auth modes a wrong sender identity must be rejected.
          if (mode == modeAuth || mode == modeAuthPsk) {
            final impostor = newReceiverContext(
              HpkeParams(
                kemId: receiverParams.kemId,
                kdfId: receiverParams.kdfId,
                aeadId: receiverParams.aeadId,
                mode: receiverParams.mode,
                info: receiverParams.info,
                psk: receiverParams.psk,
                pskId: receiverParams.pskId,
                pkSm: X25519.getPublicKey(randomBytes(32)),
              ),
              session.enc,
              skRm,
            );
            expect(() => impostor.open(first.ciphertext, first.tag, aad),
                throwsArgumentError);
          }
        }
      }
    });
  });
}
