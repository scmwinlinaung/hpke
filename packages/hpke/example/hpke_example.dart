// End-to-end HPKE demo: one-shot seal to a recipient's public key, a
// streaming session with sender authentication, and Secret Export.
//
//   dart run example/hpke_example.dart

import 'package:hpke/hpke.dart';

void main() {
  // Key generation: RFC DeriveKeyPair from a random 32-byte seed.
  final recipientKeys = deriveKeyPair(randomBytes(32));
  final senderKeys = deriveKeyPair(randomBytes(32));

  // 1. One-shot: seal a payload to the recipient's public key.
  final params = HpkeParams(
    kemId: kemDhX25519,
    kdfId: kdfHkdfSha256,
    aeadId: aeadAes256Gcm,
    info: asciiBytes('example v1'),
  );
  final plaintext = asciiBytes('attack at dawn');
  final sealed = hpkeSeal(params, recipientKeys.publicKey, plaintext);
  final opened = hpkeOpen(
    params,
    sealed.enc,
    recipientKeys.secretKey,
    sealed.ciphertext,
    sealed.tag,
  );
  print(
      'one-shot: ${bytesToHex(opened) == bytesToHex(plaintext) ? 'roundtrip OK' : 'MISMATCH'}');

  // 2. Streaming with sender authentication: many messages, one
  //    encapsulation, provable sender identity on the receiving side.
  final session = newSenderContext(
    HpkeParams(
      kemId: kemDhX25519,
      kdfId: kdfHkdfSha256,
      aeadId: aeadChaCha20Poly1305,
      mode: modeAuth,
    ),
    recipientKeys.publicKey,
    null,
    senderKeys.secretKey,
  );
  final receiver = newReceiverContext(
    HpkeParams(
      kemId: kemDhX25519,
      kdfId: kdfHkdfSha256,
      aeadId: aeadChaCha20Poly1305,
      mode: modeAuth,
    ),
    session.enc,
    recipientKeys.secretKey,
    senderKeys.publicKey,
  );
  for (var i = 0; i < 3; i++) {
    final aad = asciiBytes('msg-$i');
    final sealedMsg = session.context.seal(plaintext, aad);
    final m = receiver.open(sealedMsg.ciphertext, sealedMsg.tag, aad);
    print(
        'stream msg$i: ${bytesToHex(m) == bytesToHex(plaintext) ? 'OK' : 'MISMATCH'}');
  }

  // 3. Secret Export: derive shared key material without encrypting.
  final exportOnly = HpkeParams(
    kemId: kemDhX25519,
    kdfId: kdfHkdfSha256,
    aeadId: aeadExportOnly,
  );
  final senderExp = newSenderContext(exportOnly, recipientKeys.publicKey);
  final receiverExp =
      newReceiverContext(exportOnly, senderExp.enc, recipientKeys.secretKey);
  final ctx = asciiBytes('demo key schedule');
  final senderKey = senderExp.context.exportSecret(ctx, 32);
  final receiverKey = receiverExp.exportSecret(ctx, 32);
  print(
      'export: ${bytesToHex(senderKey) == bytesToHex(receiverKey) ? 'both sides agree' : 'MISMATCH'}');
}
