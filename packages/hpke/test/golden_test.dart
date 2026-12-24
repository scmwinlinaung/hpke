// Cross-language golden pins (mirrors packages/hpke-js/test/golden.test.ts):
// both twins assert byte equality against the SAME committed fixture
// (vectors/cross-language/golden-v0.2.0.json), so they stay pinned together
// even if a toolchain breaks. The canary proves the comparison detects a
// corrupted value (the harness can fail).
//
// Every input in the fixture is a fixed hex literal traceable to the
// committed RFC 9180 A.1 vectors — see scripts/gen-golden.mjs.

import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:hpke/hpke.dart';
import 'package:post_quantum_cryptography/post_quantum_cryptography.dart'
    show X25519, sha256Hash;
import 'package:test/test.dart';

final goldenFile = File('../../vectors/cross-language/golden-v0.2.0.json');
final goldenExists = goldenFile.existsSync();

List<Map<String, dynamic>> loadCases() {
  final doc = jsonDecode(goldenFile.readAsStringSync()) as Map<String, dynamic>;
  return (doc['cases'] as List).cast<Map<String, dynamic>>();
}

Uint8List _hex(String s) => hexToBytes(s);

/// Recomputes one golden case's outputs with the Dart twin; the returned
/// field names must match the fixture exactly.
Map<String, String> computeCase(Map<String, dynamic> c) {
  final i = c['in'] as Map<String, dynamic>;
  switch (c['algo'] as String) {
    case 'hkdf':
      final prk = hkdfExtract(
          sha256Hash, _hex(i['salt'] as String), _hex(i['ikm'] as String));
      final okm = hkdfExpand(
          sha256Hash, prk, _hex(i['info'] as String), i['len'] as int);
      return {'prk': bytesToHex(prk), 'okm': bytesToHex(okm)};
    case 'aead-seal':
      final r = i['aead'] == 'aes128gcm'
          ? aesGcmSeal(_hex(i['key'] as String), _hex(i['nonce'] as String),
              _hex(i['pt'] as String), _hex(i['aad'] as String))
          : chacha20poly1305Seal(
              _hex(i['key'] as String),
              _hex(i['nonce'] as String),
              _hex(i['pt'] as String),
              _hex(i['aad'] as String));
      return {'ct': bytesToHex(r.ciphertext), 'tag': bytesToHex(r.tag)};
    case 'poly1305':
      return {
        'tag': bytesToHex(
            poly1305(_hex(i['key'] as String), _hex(i['msg'] as String)))
      };
    case 'derive-keypair':
      final kp = deriveKeyPair(_hex(i['ikm'] as String));
      return {'sk': bytesToHex(kp.secretKey), 'pk': bytesToHex(kp.publicKey)};
    case 'draft-session':
      final dmsgs = (i['msgs'] as List).cast<Map<String, dynamic>>();
      final dexp = (i['exports'] as List).cast<Map<String, dynamic>>();
      final dParams = DraftHpkeParams(
        kemId: i['kemId'] as int,
        kdfId: i['kdfId'] as int,
        aeadId: i['aeadId'] as int,
        info: _hex(i['info'] as String),
      );
      final dkp =
          draftDeriveKeyPair(i['kemId'] as int, _hex(i['ikmR'] as String));
      final dSender = draftNewSenderContext(
          dParams, _hex(i['pkRm'] as String), _hex(i['ikmE'] as String));
      final dReceiver =
          draftNewReceiverContext(dParams, dSender.enc, dkp.secretKey);
      final dOut = <String, String>{
        'pk': bytesToHex(dkp.publicKey),
        'sk': bytesToHex(dkp.secretKey),
        'enc': bytesToHex(dSender.enc),
      };
      final dFlip = i['flip'] as int?;
      for (var idx = 0; idx < dmsgs.length; idx++) {
        final sealed = dSender.context.seal(_hex(dmsgs[idx]['pt'] as String),
            _hex(dmsgs[idx]['aad'] as String));
        final ctTag = Uint8List.fromList([...sealed.ciphertext, ...sealed.tag]);
        dOut['msg$idx'] = bytesToHex(ctTag);
        var tag = sealed.tag;
        var corrupted = false;
        if (dFlip != null && dFlip == idx) {
          tag = Uint8List.fromList(tag);
          tag[0] = tag[0] ^ 0x01;
          corrupted = true;
        }
        try {
          final opened = dReceiver.open(
              sealed.ciphertext, tag, _hex(dmsgs[idx]['aad'] as String));
          if (corrupted) {
            throw StateError('corrupted message opened');
          }
          dOut['open$idx'] = bytesToHex(opened);
        } catch (_) {
          dOut['open$idx'] = corrupted ? 'throws' : 'FAILED-uncorrupted-open';
        }
      }
      for (var idx = 0; idx < dexp.length; idx++) {
        final x = dexp[idx];
        dOut['exp$idx'] = bytesToHex(dSender.context
            .exportSecret(_hex(x['ctx'] as String), x['L'] as int));
        dOut['rexp$idx'] = bytesToHex(
            dReceiver.exportSecret(_hex(x['ctx'] as String), x['L'] as int));
      }
      return dOut;
    case 'hpke-session':
      final mode = i['mode'] as int;
      final aeadId = i['aead'] as int;
      final skRm = _hex(i['skRm'] as String);
      final skEm = _hex(i['skEm'] as String);
      final skSm = i['skSm'] == null ? null : _hex(i['skSm'] as String);
      final psk = i['psk'] == null ? null : _hex(i['psk'] as String);
      final pskId = i['pskId'] == null ? null : _hex(i['pskId'] as String);
      final info = _hex(i['info'] as String);
      final flip = i['flip'] as int?;

      final senderParams = HpkeParams(
        kemId: kemDhX25519,
        kdfId: kdfHkdfSha256,
        aeadId: aeadId,
        mode: mode,
        info: info,
        psk: psk,
        pskId: pskId,
        skSm: skSm,
      );
      final kpR = deriveKeyPair(skRm);
      final session = newSenderContext(senderParams, kpR.publicKey, skEm, skSm);
      final out = <String, String>{'enc': bytesToHex(session.enc)};

      final msgs = (i['msgs'] as List).cast<Map<String, dynamic>>();
      final cts = <Uint8List>[];
      final tags = <Uint8List>[];
      for (var idx = 0; idx < msgs.length; idx++) {
        final sealed = session.context.seal(
            _hex(msgs[idx]['pt'] as String), _hex(msgs[idx]['aad'] as String));
        out['msg$idx'] = bytesToHex(
            Uint8List.fromList([...sealed.ciphertext, ...sealed.tag]));
        cts.add(sealed.ciphertext);
        tags.add(sealed.tag);
      }

      final receiverParams = HpkeParams(
        kemId: kemDhX25519,
        kdfId: kdfHkdfSha256,
        aeadId: aeadId,
        mode: mode,
        info: info,
        psk: psk,
        pskId: pskId,
        pkSm: skSm == null ? null : X25519.getPublicKey(skSm),
      );
      final receiver =
          newReceiverContext(receiverParams, session.enc, kpR.secretKey);
      for (var idx = 0; idx < msgs.length; idx++) {
        final ct = cts[idx];
        var tag = tags[idx];
        var corrupted = false;
        if (flip != null && flip == idx) {
          tag = Uint8List.fromList(tag);
          tag[0] ^= 0x01;
          corrupted = true;
        }
        try {
          receiver.open(ct, tag, _hex(msgs[idx]['aad'] as String));
          if (corrupted) throw StateError('corrupted message opened');
          out['open$idx'] = 'ok';
        } on ArgumentError {
          if (!corrupted) rethrow;
          out['open$idx'] = 'throws';
        }
      }

      final exports = (i['exports'] as List).cast<Map<String, dynamic>>();
      for (var idx = 0; idx < exports.length; idx++) {
        final ctx = _hex(exports[idx]['ctx'] as String);
        final l = exports[idx]['L'] as int;
        out['exp$idx'] = bytesToHex(session.context.exportSecret(ctx, l));
        out['rexp$idx'] = bytesToHex(receiver.exportSecret(ctx, l));
      }
      return out;
    default:
      throw StateError('unknown algo ${c['algo']}');
  }
}

void main() {
  group(
    'cross-language golden pins (Dart side)',
    () {
      test('golden fixture exists', () {
        expect(
          goldenExists,
          isTrue,
          reason: 'commit vectors/cross-language/golden-v0.2.0.json '
              '(scripts/gen-golden.mjs)',
        );
      });

      test('fixture version matches the package', () {
        final doc =
            jsonDecode(goldenFile.readAsStringSync()) as Map<String, dynamic>;
        expect(doc['version'], '0.2.0');
        expect((doc['cases'] as List).length, greaterThanOrEqualTo(11));
      });

      for (final c in loadCases()) {
        test('${c['name']}: recompute matches', () {
          final got = computeCase(c);
          final want = c['out'] as Map<String, dynamic>;
          expect(got.length, want.length, reason: '${c['name']} field count');
          for (final field in got.keys) {
            expect(got[field], want[field], reason: '${c['name']}.$field');
          }
        });
      }

      test('canary: a corrupted fixture value is detected', () {
        final c = loadCases().first;
        final got = computeCase(c);
        final field = got.keys.first;
        final want = (c['out'] as Map<String, dynamic>)[field] as String;
        expect(got[field] == want, isTrue, reason: 'canary baseline');
        // Flip one bit of the expected value: the comparison must diverge.
        final corruptedBytes = hexToBytes(want);
        corruptedBytes[corruptedBytes.length - 1] ^= 0x01;
        expect(
          got[field] == bytesToHex(corruptedBytes),
          isFalse,
          reason: 'canary: comparison detects corruption',
        );
      });
    },
    skip: goldenExists ? null : 'golden fixture missing',
  );
}
