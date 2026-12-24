// Cross-language check: Dart side of scripts/cross-check.mjs.
//
//   dart run tool/cross_check.dart compute <input.json> <output.json>
//     Reads cases and writes the Dart results as JSON.
//
//   dart run tool/cross_check.dart verify <input.json> <js_results.json>
//     Recomputes independently and asserts the JS results match, exiting
//     non-zero on any mismatch — the inverse direction of the check.
//
// Case shape: { name, algo, ...inputs } where every input is a hex string.
// Results: { name, out: { field: hex-or-'ok'/'throws' } }.
//
// Algos:
//   hkdf-extract  (+ hash, salt, ikm)              -> prk
//   hkdf-expand   (+ hash, prk, info, len)         -> okm
//   chacha20-block (+ key, counter, nonce)         -> block
//   chacha20      (+ key, counter, nonce, data)    -> ct
//   poly1305      (+ key, msg)                     -> tag
//   chacha-seal   (+ key, nonce, pt, aad)          -> ct, tag
//   chacha-open   (+ key, nonce, ct, tag, aad)     -> pt
//   gcm-seal      (+ key, nonce, pt, aad)          -> ct, tag
//   gcm-open      (+ key, nonce, ct, tag, aad)     -> pt
//   aes-ecb       (+ key, block)                   -> out
//   derive-keypair (+ ikm)                         -> sk, pk
//   hpke-session  (+ mode, aead, skRm, skEm, skSm?, psk?, pskId?, info,
//                    msgs: [{pt, aad}], exports: [{ctx, L}], flip?)
//                 -> enc, msg{i} (ct||tag), open{i} ('ok'/'throws'),
//                    exp{i} (sender), rexp{i} (receiver).
//                    `flip` names the message index whose TAG byte 0 is
//                    corrupted before opening — both platforms must throw
//                    identically (and advance the sequence identically).
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:hpke/hpke.dart';
import 'package:post_quantum_cryptography/post_quantum_cryptography.dart'
    show Sha2HashFn, X25519, sha256Hash;

Sha2HashFn _hash(String name) {
  if (name == 'sha256') return sha256Hash;
  throw ArgumentError('unknown hash $name');
}

Uint8List _hex(String s) => hexToBytes(s);

Map<String, String> _compute(Map<String, dynamic> c) {
  switch (c['algo'] as String) {
    case 'hkdf-extract':
      return {
        'prk': bytesToHex(hkdfExtract(_hash(c['hash'] as String),
            _hex(c['salt'] as String), _hex(c['ikm'] as String))),
      };
    case 'hkdf-expand':
      return {
        'okm': bytesToHex(hkdfExpand(
            _hash(c['hash'] as String),
            _hex(c['prk'] as String),
            _hex(c['info'] as String),
            c['len'] as int)),
      };
    case 'chacha20-block':
      return {
        'block': bytesToHex(chacha20Block(_hex(c['key'] as String),
            c['counter'] as int, _hex(c['nonce'] as String))),
      };
    case 'chacha20':
      return {
        'ct': bytesToHex(chacha20(_hex(c['key'] as String), c['counter'] as int,
            _hex(c['nonce'] as String), _hex(c['data'] as String))),
      };
    case 'poly1305':
      return {
        'tag': bytesToHex(
            poly1305(_hex(c['key'] as String), _hex(c['msg'] as String)))
      };
    case 'chacha-seal':
      {
        final r = chacha20poly1305Seal(
            _hex(c['key'] as String),
            _hex(c['nonce'] as String),
            _hex(c['pt'] as String),
            c['aad'] == null ? null : _hex(c['aad'] as String));
        return {'ct': bytesToHex(r.ciphertext), 'tag': bytesToHex(r.tag)};
      }
    case 'chacha-open':
      return {
        'pt': bytesToHex(chacha20poly1305Open(
            _hex(c['key'] as String),
            _hex(c['nonce'] as String),
            _hex(c['ct'] as String),
            _hex(c['tag'] as String),
            c['aad'] == null ? null : _hex(c['aad'] as String))),
      };
    case 'gcm-seal':
      {
        final r = aesGcmSeal(
            _hex(c['key'] as String),
            _hex(c['nonce'] as String),
            _hex(c['pt'] as String),
            c['aad'] == null ? null : _hex(c['aad'] as String));
        return {'ct': bytesToHex(r.ciphertext), 'tag': bytesToHex(r.tag)};
      }
    case 'gcm-open':
      return {
        'pt': bytesToHex(aesGcmOpen(
            _hex(c['key'] as String),
            _hex(c['nonce'] as String),
            _hex(c['ct'] as String),
            _hex(c['tag'] as String),
            c['aad'] == null ? null : _hex(c['aad'] as String))),
      };
    case 'aes-ecb':
      return {
        'out': bytesToHex(aesEncryptBlock(
            _hex(c['key'] as String), _hex(c['block'] as String)))
      };
    case 'derive-keypair':
      {
        final kp = deriveKeyPair(_hex(c['ikm'] as String));
        return {'sk': bytesToHex(kp.secretKey), 'pk': bytesToHex(kp.publicKey)};
      }
    case 'draft-session':
      return _draftSessionOp(c);
    case 'hpke-session':
      {
        final mode = c['mode'] as int;
        final aeadId = c['aead'] as int;
        final skRm = _hex(c['skRm'] as String);
        final skEm = _hex(c['skEm'] as String);
        final skSm = c['skSm'] == null ? null : _hex(c['skSm'] as String);
        final psk = c['psk'] == null ? null : _hex(c['psk'] as String);
        final pskId = c['pskId'] == null ? null : _hex(c['pskId'] as String);
        final info =
            c['info'] == null ? Uint8List(0) : _hex(c['info'] as String);
        final flip = c['flip'] as int?;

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
        final session = newSenderContext(
            senderParams, X25519.getPublicKey(skRm), skEm, skSm);
        final out = <String, String>{'enc': bytesToHex(session.enc)};

        final msgs = (c['msgs'] as List).cast<Map<String, dynamic>>();
        final sealedTags = <Uint8List>[];
        final sealedCts = <Uint8List>[];
        for (var i = 0; i < msgs.length; i++) {
          final sealed = session.context.seal(_hex(msgs[i]['pt'] as String),
              msgs[i]['aad'] == null ? null : _hex(msgs[i]['aad'] as String));
          out['msg$i'] = bytesToHex(
              Uint8List.fromList([...sealed.ciphertext, ...sealed.tag]));
          sealedCts.add(sealed.ciphertext);
          sealedTags.add(sealed.tag);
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
        final receiver = newReceiverContext(receiverParams, session.enc, skRm);
        for (var i = 0; i < msgs.length; i++) {
          final ct = sealedCts[i];
          var tag = sealedTags[i];
          var corrupted = false;
          if (flip != null && flip == i) {
            tag = Uint8List.fromList(tag);
            tag[0] ^= 0x01;
            corrupted = true;
          }
          try {
            receiver.open(ct, tag,
                msgs[i]['aad'] == null ? null : _hex(msgs[i]['aad'] as String));
            if (corrupted) {
              throw StateError('corrupted message opened on the Dart side');
            }
            out['open$i'] = 'ok';
          } on ArgumentError {
            if (!corrupted) rethrow;
            out['open$i'] = 'throws';
          }
        }

        final exports = (c['exports'] as List).cast<Map<String, dynamic>>();
        for (var i = 0; i < exports.length; i++) {
          final ctx = _hex(exports[i]['ctx'] as String);
          final l = exports[i]['L'] as int;
          out['exp$i'] = bytesToHex(session.context.exportSecret(ctx, l));
          out['rexp$i'] = bytesToHex(receiver.exportSecret(ctx, l));
        }
        return out;
      }
    default:
      throw ArgumentError('unknown algo ${c['algo']}');
  }
}

void main(List<String> args) {
  if (args.length != 3 || !['compute', 'verify'].contains(args[0])) {
    stderr.writeln(
        'usage: dart run tool/cross_check.dart <compute|verify> <input.json> <out.json>');
    exitCode = 2;
    return;
  }
  final mode = args[0];
  final input =
      jsonDecode(File(args[1]).readAsStringSync()) as Map<String, dynamic>;
  final cases = (input['cases'] as List).cast<Map<String, dynamic>>();

  final results = <Map<String, dynamic>>[];
  for (final case_ in cases) {
    try {
      results.add({'name': case_['name'] as String, 'out': _compute(case_)});
    } catch (e) {
      stderr.writeln('DART compute failed for case: ${case_['name']}');
      rethrow;
    }
  }

  if (mode == 'compute') {
    File(args[2]).writeAsStringSync(
        const JsonEncoder.withIndent('  ').convert({'results': results}));
    stdout.writeln('dart: computed ${results.length} cases');
    return;
  }
  // verify
  final jsResults =
      jsonDecode(File(args[2]).readAsStringSync()) as Map<String, dynamic>;
  final jsByName = {
    for (final r in (jsResults['results'] as List).cast<Map<String, dynamic>>())
      r['name'] as String: r['out'] as Map<String, dynamic>,
  };
  var mismatches = 0;
  for (final r in results) {
    final js = jsByName[r['name']];
    if (js == null) {
      stderr.writeln('MISSING ${r['name']} in JS results');
      mismatches++;
      continue;
    }
    final out = r['out'] as Map<String, dynamic>;
    for (final field in out.keys) {
      if (js[field] != out[field]) {
        stderr.writeln(
            'MISMATCH ${r['name']}.$field:\n  dart: ${out[field]}\n  js:   ${js[field]}');
        mismatches++;
      }
    }
    if (js.length != out.length) {
      stderr.writeln(
          'MISMATCH ${r['name']} field count: dart ${out.length} js ${js.length}');
      mismatches++;
    }
  }
  if (mismatches > 0) {
    exitCode = 1;
  } else {
    stdout.writeln('dart: verified ${results.length} cases against JS');
  }
}

/// Draft PQ session (draft-ietf-hpke-pq on the revised single-stage
/// interface). Deterministic path: the vector's ikmR derives the receiver
/// key and ikmE is the encapsulation randomness; the AEAD messages and
/// exports must match the TS byte-for-byte, with a corrupted tag throwing.
Map<String, String> _draftSessionOp(Map<String, dynamic> c) {
  final params = DraftHpkeParams(
    kemId: c['kemId'] as int,
    kdfId: c['kdfId'] as int,
    aeadId: c['aead'] as int,
    mode: c['mode'] as int,
    info: _hex(c['info'] as String),
    psk: c['psk'] == null ? null : _hex(c['psk'] as String),
    pskId: c['pskId'] == null ? null : _hex(c['pskId'] as String),
  );
  final kp = draftDeriveKeyPair(c['kemId'] as int, _hex(c['ikmR'] as String));
  final pkRm = kp.publicKey;
  final skRm = kp.secretKey;
  final out = <String, String>{'pk': bytesToHex(pkRm), 'sk': bytesToHex(skRm)};

  final msgs = (c['msgs'] as List).cast<Map<String, dynamic>>();
  final exports = (c['exports'] as List).cast<Map<String, dynamic>>();
  // Deterministic path: randomness is always provided for the draft
  // sessions, so both twins seal identical encapsulations. Vector cases
  // seal to the vector pkRm; PSK cases seal to the ikmR-derived key.
  final sealPk = c['pkRm'] == null ? pkRm : _hex(c['pkRm'] as String);
  late final DraftSenderSession senderSession;
  late final DraftReceiverContext receiver;
  senderSession =
      draftNewSenderContext(params, sealPk, _hex(c['randomness'] as String));
  receiver = draftNewReceiverContext(params, senderSession.enc, skRm);
  out['enc'] = bytesToHex(senderSession.enc);

  for (var i = 0; i < msgs.length; i++) {
    final m = msgs[i];
    final sealed = senderSession.context
        .seal(_hex(m['pt'] as String), _hex(m['aad'] as String));
    final ctLen = sealed.ciphertext.length + sealed.tag.length;
    final ctTag = Uint8List(ctLen)
      ..setRange(0, sealed.ciphertext.length, sealed.ciphertext)
      ..setRange(sealed.ciphertext.length, ctLen, sealed.tag);
    out['msg$i'] = bytesToHex(ctTag);
    var tag = sealed.tag;
    final corrupted = c['flip'] != null && c['flip'] == i;
    if (corrupted) {
      tag = Uint8List.fromList(tag);
      tag[0] = tag[0] ^ 0x01;
    }
    try {
      final opened =
          receiver.open(sealed.ciphertext, tag, _hex(m['aad'] as String));
      if (corrupted) {
        throw StateError('corrupted message opened on the Dart side');
      }
      out['open$i'] = bytesToHex(opened);
    } catch (_) {
      if (!corrupted) rethrow;
      out['open$i'] = 'throws';
    }
  }

  for (var i = 0; i < exports.length; i++) {
    final x = exports[i];
    out['exp$i'] = bytesToHex(senderSession.context
        .exportSecret(_hex(x['ctx'] as String), x['L'] as int));
    out['rexp$i'] = bytesToHex(
        receiver.exportSecret(_hex(x['ctx'] as String), x['L'] as int));
  }
  return out;
}
