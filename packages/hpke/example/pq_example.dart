// Draft post-quantum HPKE example (draft-ietf-hpke-pq on the revised
// single-stage interface) — the PQ/T hybrid MLKEM768-X25519, which keeps
// classical security even if ML-KEM is later weakened.
//
//   dart run example/pq_example.dart
//
// These suites are DRAFT-stage (Internet-Drafts, not RFCs) — pinned
// byte-exact against the draft authors' official vectors, but expect the
// RFC numbers and possibly codepoints to change.

import 'dart:typed_data';

import 'package:hpke/hpke.dart';

void main() {
  // Receiver key generation: 32-byte seed -> the seed IS the decapsulation
  // key (re-expanded on every decapsulation).
  final receiver = draftDeriveKeyPair(draftKemMlkem768X25519, randomBytes(32));
  print('recipient public key: ${receiver.publicKey.length} bytes');
  print(
      'recipient secret key: ${receiver.secretKey.length} bytes (the root seed)');

  // Sender side: base mode over ChaCha20-Poly1305. Encapsulation randomness
  // defaults to fresh CSPRNG bytes (64 for this hybrid = 32 ML-KEM coins ||
  // 32 X25519 seed); pass it explicitly to make the encapsulation
  // reproducible.
  const info = 'pq-hpke-example';
  final params = DraftHpkeParams(
    kemId: draftKemMlkem768X25519,
    kdfId: draftKdfHkdfSha256,
    aeadId: aeadChaCha20Poly1305,
    info: Uint8List.fromList(info.codeUnits),
  );
  final plaintext =
      Uint8List.fromList('harvest now, decrypt later: not today'.codeUnits);
  final sealed = draftHpkeSeal(params, receiver.publicKey, plaintext);
  print('enc:              ${sealed.enc.length} bytes');
  print(
      'ciphertext + tag: ${sealed.ciphertext.length} + ${sealed.tag.length} bytes');

  // Receiver side: multi-message contexts run sequence numbers internally.
  final receiverCtx =
      draftNewReceiverContext(params, sealed.enc, receiver.secretKey);
  final opened = receiverCtx.open(sealed.ciphertext, sealed.tag);
  print('opened: ${String.fromCharCodes(opened)}');

  // Secret Export works the same as RFC 9180.
  final exported =
      receiverCtx.exportSecret(Uint8List.fromList('app-context'.codeUnits), 32);
  print('exported secret: ${exported.length} bytes');
}
