// HPKE (RFC 9180) core: DHKEM(X25519, HKDF-SHA256), the HKDF-SHA256 KDF,
// AES-GCM / ChaCha20-Poly1305 / Export-Only AEADs, base/PSK/auth/authPSK
// modes, one-shot seal/open, multi-message contexts with sequence numbers,
// and the Secret Export API. A line-for-line twin of the TypeScript
// package's src/hpke.ts.
//
// Pinned end-to-end by vectors/rfc9180/ (RFC 9180 A.1, A.2, A.7 — every
// setup mode, all 48 encryptions, all 36 exports) in both language twins.

import 'dart:typed_data';

import 'package:post_quantum_cryptography/post_quantum_cryptography.dart'
    show Sha2HashFn, X25519, sha256Hash;

import 'chacha20poly1305.dart';
import 'gcm.dart';
import 'hkdf.dart';
import 'utils.dart';

// ---------------------------------------------------------------- registry --

const int kemDhX25519 = 32;
const int kdfHkdfSha256 = 1;
const int aeadAes128Gcm = 1;
const int aeadAes256Gcm = 2;
const int aeadChaCha20Poly1305 = 3;
const int aeadExportOnly = 0xffff;

const int modeBase = 0;
const int modePsk = 1;
const int modeAuth = 2;
const int modeAuthPsk = 3;

const int _x25519SecretLen = 32; // Nsk; seeds are one secret's worth of entropy
const int _dhkemNsecret =
    32; // Nsecret = Nh of the KEM's KDF (RFC 9180 Table 2)

/// The seal/open result shared by every AEAD in this package: the encrypted
/// payload plus the authentication tag (RFC 9180 vectors store the two as
/// one field, ct||tag).
typedef HpkeCiphertext = ({Uint8List ciphertext, Uint8List tag});

class _KdfDef {
  const _KdfDef(this.hashFn);
  final Sha2HashFn hashFn;
}

const Map<int, _KdfDef> _kdfs = {
  kdfHkdfSha256: _KdfDef(sha256Hash),
};

class _AeadDef {
  const _AeadDef({
    required this.keyLen, // Nk
    required this.nonceLen, // Nn
    required this.tagLen, // Nt
    required this.seal,
    required this.open,
  });

  final int keyLen;
  final int nonceLen;
  final int tagLen;
  final HpkeCiphertext Function(
      Uint8List key, Uint8List nonce, Uint8List plaintext, Uint8List aad) seal;
  final Uint8List Function(Uint8List key, Uint8List nonce, Uint8List ciphertext,
      Uint8List tag, Uint8List aad) open;
}

// A final map (not const) because the AEAD entries hold function tearoffs.
final Map<int, _AeadDef?> _aeads = {
  aeadAes128Gcm: _AeadDef(
    keyLen: 16,
    nonceLen: 12,
    tagLen: 16,
    seal: aesGcmSeal,
    open: aesGcmOpen,
  ),
  aeadAes256Gcm: _AeadDef(
    keyLen: 32,
    nonceLen: 12,
    tagLen: 16,
    seal: aesGcmSeal,
    open: aesGcmOpen,
  ),
  aeadChaCha20Poly1305: _AeadDef(
    keyLen: 32,
    nonceLen: 12,
    tagLen: 16,
    seal: chacha20poly1305Seal,
    open: chacha20poly1305Open,
  ),
  aeadExportOnly: null, // schedules empty key/nonce; exportSecret() works
};

// ------------------------------------------------------------------ params --

/// Ciphersuite and mode selection, plus the PSK / sender-identity material
/// the chosen mode requires. Both sides construct their contexts from one
/// [HpkeParams] so sender and receiver spell the session identically
/// (RFC 9180 §5.1.4's matching-check list).
class HpkeParams {
  const HpkeParams({
    required this.kemId,
    required this.kdfId,
    required this.aeadId,
    this.mode = modeBase,
    this.info,
    this.psk,
    this.pskId,
    this.skSm,
    this.pkSm,
  });

  final int kemId;
  final int kdfId;
  final int aeadId;
  final int mode;
  final Uint8List? info;
  final Uint8List? psk;
  final Uint8List? pskId;
  final Uint8List? skSm;
  final Uint8List? pkSm;
}

class _ResolvedParams {
  const _ResolvedParams({
    required this.kemId,
    required this.kdf,
    required this.aead,
    required this.mode,
    required this.info,
    required this.psk,
    required this.pskId,
    required this.skSm,
    required this.pkSm,
  });

  final int kemId;
  final _KdfDef kdf;
  final _AeadDef? aead;
  final int mode;
  final Uint8List info;
  final Uint8List psk;
  final Uint8List pskId;
  final Uint8List? skSm;
  final Uint8List? pkSm;
}

/// RFC 9180 §5.1.4 mode/PSK checks plus registry lookups.
_ResolvedParams _resolveParams(HpkeParams params) {
  final kdf = _kdfs[params.kdfId];
  if (kdf == null) {
    throw ArgumentError('hpke: unsupported kdf_id ${params.kdfId}');
  }
  if (params.kemId != kemDhX25519) {
    throw ArgumentError('hpke: unsupported kem_id ${params.kemId}');
  }
  if (!_aeads.containsKey(params.aeadId)) {
    throw ArgumentError('hpke: unsupported aead_id ${params.aeadId}');
  }
  final hasPsk = params.psk != null && params.psk!.isNotEmpty;
  final hasPskId = params.pskId != null && params.pskId!.isNotEmpty;
  if (params.mode == modePsk || params.mode == modeAuthPsk) {
    if (!hasPsk || !hasPskId) {
      throw ArgumentError('hpke: PSK modes require both psk and psk_id');
    }
  } else if (hasPsk || hasPskId) {
    throw ArgumentError('hpke: base and auth modes must not carry a PSK');
  }
  final wantsAuth = params.mode == modeAuth || params.mode == modeAuthPsk;
  return _ResolvedParams(
    kemId: params.kemId,
    kdf: kdf,
    aead: _aeads[params.aeadId],
    mode: params.mode,
    info: params.info ?? Uint8List(0),
    psk: params.psk ?? Uint8List(0),
    pskId: params.pskId ?? Uint8List(0),
    skSm: wantsAuth ? params.skSm : null,
    pkSm: wantsAuth ? params.pkSm : null,
  );
}

// -------------------------------------------------------------- KDF labels --

Uint8List _suiteIdKem(int kemId) =>
    concatBytes([asciiBytes('KEM'), i2osp(kemId, 2)]);

Uint8List _suiteIdFull(int kemId, int kdfId, int aeadId) => concatBytes(
    [asciiBytes('HPKE'), i2osp(kemId, 2), i2osp(kdfId, 2), i2osp(aeadId, 2)]);

final Uint8List _hpkeV1 = asciiBytes('HPKE-v1');

Uint8List _labeledExtract(Uint8List suiteId, _KdfDef kdf, Uint8List salt,
    String label, Uint8List ikm) {
  return hkdfExtract(kdf.hashFn, salt,
      concatBytes([_hpkeV1, suiteId, asciiBytes(label), ikm]));
}

Uint8List _labeledExpand(Uint8List suiteId, _KdfDef kdf, Uint8List prk,
    String label, Uint8List info, int length) {
  return hkdfExpand(
    kdf.hashFn,
    prk,
    concatBytes([i2osp(length, 2), _hpkeV1, suiteId, asciiBytes(label), info]),
    length,
  );
}

// ------------------------------------------------------------------- DHKEM --

Uint8List _extractAndExpand(
    Uint8List suiteId, _KdfDef kdf, Uint8List dh, Uint8List kemContext) {
  final eaePrk = _labeledExtract(suiteId, kdf, Uint8List(0), 'eae_prk', dh);
  return _labeledExpand(
      suiteId, kdf, eaePrk, 'shared_secret', kemContext, _dhkemNsecret);
}

class _EncapResult {
  const _EncapResult(this.sharedSecret, this.enc);
  final Uint8List sharedSecret;
  final Uint8List enc;
}

/// RFC 9180 §4.1 Encap. [skEm]/[skSm] override the fresh ephemeral and
/// supply the auth sender key (deterministic path for the RFC vectors).
_EncapResult _encap(
    _KdfDef kdf, Uint8List pkRm, Uint8List? skEm, Uint8List? skSm) {
  if (pkRm.length != 32) {
    throw ArgumentError('hpke: pkRm must be 32 bytes, got ${pkRm.length}');
  }
  final skE = skEm ?? randomBytes(_x25519SecretLen);
  if (skE.length != 32) {
    throw ArgumentError(
        'hpke: ephemeral seed must be 32 bytes, got ${skE.length}');
  }
  final enc = X25519.getPublicKey(skE);
  // AuthEncap binds the sender's identity with a second DH: the DH input is
  // DH(skE, pkR) || DH(skS, pkR). scalarMult throws on low-order points and
  // all-zero DH output (§7.1.4).
  final dh = skSm == null
      ? X25519.scalarMult(skE, pkRm)
      : concatBytes(
          [X25519.scalarMult(skE, pkRm), X25519.scalarMult(skSm, pkRm)]);
  final kemContext = skSm == null
      ? concatBytes([enc, pkRm])
      : concatBytes([enc, pkRm, X25519.getPublicKey(skSm)]);
  return _EncapResult(
      _extractAndExpand(_suiteIdKem(kemDhX25519), kdf, dh, kemContext), enc);
}

/// RFC 9180 §4.1 Decap. [pkSm] is required in auth/authPSK modes.
Uint8List _decap(_KdfDef kdf, Uint8List enc, Uint8List skRm, Uint8List? pkSm) {
  if (enc.length != 32) {
    throw ArgumentError('hpke: enc must be 32 bytes, got ${enc.length}');
  }
  if (skRm.length != 32) {
    throw ArgumentError('hpke: skRm must be 32 bytes, got ${skRm.length}');
  }
  // AuthDecap mirrors AuthEncap: DH(skR, pkE) || DH(skR, pkS).
  final dh = pkSm == null
      ? X25519.scalarMult(skRm, enc)
      : concatBytes(
          [X25519.scalarMult(skRm, enc), X25519.scalarMult(skRm, pkSm)]);
  final pkRm = X25519.getPublicKey(skRm);
  final kemContext =
      pkSm == null ? concatBytes([enc, pkRm]) : concatBytes([enc, pkRm, pkSm]);
  return _extractAndExpand(_suiteIdKem(kemDhX25519), kdf, dh, kemContext);
}

/// RFC 9180 §7.1.3 DeriveKeyPair for X25519: expand a seed of at least Nsk
/// bytes of entropy into a key pair through the KEM's KDF. The RFC vectors'
/// ikmE/ikmR/ikmS fields produce their vector secret/public keys through
/// this.
typedef KeyPair = ({Uint8List secretKey, Uint8List publicKey});

KeyPair deriveKeyPair(Uint8List ikm) {
  final kdf = _kdfs[kdfHkdfSha256]!; // DHKEM(X25519, HKDF-SHA256)'s KDF
  final suite = _suiteIdKem(kemDhX25519);
  final dkpPrk = _labeledExtract(suite, kdf, Uint8List(0), 'dkp_prk', ikm);
  final secretKey =
      _labeledExpand(suite, kdf, dkpPrk, 'sk', Uint8List(0), _x25519SecretLen);
  return (secretKey: secretKey, publicKey: X25519.getPublicKey(secretKey));
}

// ------------------------------------------------------------ key schedule --

class KeySchedule {
  const KeySchedule(this.key, this.baseNonce, this.exporterSecret);
  final Uint8List key;
  final Uint8List baseNonce;
  final Uint8List exporterSecret;
}

/// RFC 9180 §5.1 KeySchedule. Export-Only AEADs schedule an empty key and
/// nonce (Nk = Nn = 0), matching the A.7 vectors.
KeySchedule _keySchedule(Uint8List suite, _ResolvedParams resolved,
    Uint8List sharedSecret, Uint8List info) {
  final kdf = resolved.kdf;
  final pskIdHash =
      _labeledExtract(suite, kdf, Uint8List(0), 'psk_id_hash', resolved.pskId);
  final infoHash = _labeledExtract(suite, kdf, Uint8List(0), 'info_hash', info);
  final keyScheduleContext = concatBytes([
    Uint8List.fromList([resolved.mode]),
    pskIdHash,
    infoHash
  ]);
  final secret =
      _labeledExtract(suite, kdf, sharedSecret, 'secret', resolved.psk);
  return KeySchedule(
    _labeledExpand(suite, kdf, secret, 'key', keyScheduleContext,
        resolved.aead?.keyLen ?? 0),
    _labeledExpand(suite, kdf, secret, 'base_nonce', keyScheduleContext,
        resolved.aead?.nonceLen ?? 0),
    _labeledExpand(
        suite, kdf, secret, 'exp', keyScheduleContext, kdf.hashFn.outputLen),
  );
}

// ------------------------------------------------------------ AEAD plumbing --

HpkeCiphertext _aeadSeal(_AeadDef? aead, Uint8List key, Uint8List nonce,
    Uint8List plaintext, Uint8List aad) {
  if (aead == null) {
    throw ArgumentError('hpke: the Export-Only AEAD cannot seal or open');
  }
  return aead.seal(key, nonce, plaintext, aad);
}

Uint8List _aeadOpen(
  _AeadDef? aead,
  Uint8List key,
  Uint8List nonce,
  Uint8List ciphertext,
  Uint8List tag,
  Uint8List aad,
) {
  if (aead == null) {
    throw ArgumentError('hpke: the Export-Only AEAD cannot seal or open');
  }
  return aead.open(key, nonce, ciphertext, tag, aad);
}

// ---------------------------------------------------------------- contexts --

/// Compute the per-sequence nonce: base_nonce ⊕ I2OSP(seq, Nn).
Uint8List _sequenceNonce(Uint8List baseNonce, BigInt seq, int nonceLen) {
  if (seq < BigInt.zero || seq >= BigInt.one << (8 * nonceLen)) {
    throw ArgumentError('hpke: sequence number $seq exhausted the nonce space');
  }
  final seqBytes = Uint8List(nonceLen);
  var v = seq;
  for (var i = nonceLen - 1; i >= 0; i--) {
    seqBytes[i] = (v & BigInt.from(0xff)).toInt();
    v >>= 8;
  }
  return xorBytes(baseNonce, seqBytes);
}

/// A sender context: seals messages under running sequence numbers and
/// serves the §5.3 Secret Export. `export` is a Dart directive word, so the
/// TS twin's `export()` appears here as [exportSecret].
abstract class SenderContext {
  /// Encrypt the next message under the running sequence number.
  HpkeCiphertext seal(Uint8List plaintext, [Uint8List? aad]);

  /// RFC 9180 §5.3 Secret Export.
  Uint8List exportSecret(Uint8List exporterContext, int length);
}

/// A receiver context: opens messages under running sequence numbers and
/// serves the §5.3 Secret Export.
abstract class ReceiverContext {
  /// Verify and decrypt the next message under the running sequence number.
  Uint8List open(Uint8List ciphertext, Uint8List tag, [Uint8List? aad]);

  /// RFC 9180 §5.3 Secret Export.
  Uint8List exportSecret(Uint8List exporterContext, int length);
}

// --------------------------------------------------------------------- API --

/// The one-shot result: the encapsulated key plus the AEAD ciphertext and
/// tag (the RFC vectors' ct||tag split apart).
typedef HpkeSealed = ({Uint8List enc, Uint8List ciphertext, Uint8List tag});

/// One-shot encryption (RFC 9180 §5.1.1): fresh ephemeral unless [skEm] is
/// supplied for deterministic vector reproduction.
HpkeSealed hpkeSeal(
  HpkeParams params,
  Uint8List pkRm,
  Uint8List plaintext, [
  Uint8List? aad,
  Uint8List? skEm,
  Uint8List? skSm,
]) {
  final session = newSenderContext(params, pkRm, skEm, skSm);
  final sealed = session.context.seal(plaintext, aad);
  return (enc: session.enc, ciphertext: sealed.ciphertext, tag: sealed.tag);
}

/// One-shot decryption (RFC 9180 §5.1.1).
Uint8List hpkeOpen(
  HpkeParams params,
  Uint8List enc,
  Uint8List skRm,
  Uint8List ciphertext,
  Uint8List tag, [
  Uint8List? aad,
  Uint8List? pkSm,
]) {
  return newReceiverContext(params, enc, skRm, pkSm).open(ciphertext, tag, aad);
}

/// RFC 9180 §5.1.2 SetupS: a sender session whose [SenderContext] seals
/// multiple messages under running sequence numbers.
class SenderSession {
  const SenderSession(this.enc, this.context);

  final Uint8List enc;
  final SenderContext context;
}

/// RFC 9180 §5.1.2 SetupS: a sender context that seals multiple messages
/// under running sequence numbers. The auth sender key comes from
/// `params.skSm` (or the [skSm] override, used for deterministic vectors).
SenderSession newSenderContext(HpkeParams params, Uint8List pkRm,
    [Uint8List? skEm, Uint8List? skSm]) {
  final resolved = _resolveParams(params);
  final auth = resolved.mode == modeAuth || resolved.mode == modeAuthPsk;
  final senderSk = skSm ?? params.skSm;
  if (auth && senderSk == null) {
    throw ArgumentError(
        'hpke: auth modes require the sender secret key skSm on the sender side');
  }
  final encap = _encap(resolved.kdf, pkRm, skEm, auth ? senderSk : null);
  final suite = _suiteIdFull(resolved.kemId, params.kdfId, params.aeadId);
  final schedule =
      _keySchedule(suite, resolved, encap.sharedSecret, resolved.info);
  var seq = BigInt.zero;
  final nonceLen = schedule.baseNonce.length;
  return SenderSession(
    encap.enc,
    _SenderContextImpl(resolved, schedule, suite, () {
      final nonce = _sequenceNonce(schedule.baseNonce, seq, nonceLen);
      seq += BigInt.one;
      return nonce;
    }),
  );
}

/// RFC 9180 §5.1.3 SetupR: a receiver context matching a sender session.
/// The auth sender identity comes from `params.pkSm` (or the [pkSm]
/// override).
ReceiverContext newReceiverContext(
    HpkeParams params, Uint8List enc, Uint8List skRm,
    [Uint8List? pkSm]) {
  final resolved = _resolveParams(params);
  final auth = resolved.mode == modeAuth || resolved.mode == modeAuthPsk;
  final senderPk = pkSm ?? params.pkSm;
  if (auth && senderPk == null) {
    throw ArgumentError(
        'hpke: auth modes require the sender public key pkSm on the receiver side');
  }
  final sharedSecret = _decap(resolved.kdf, enc, skRm, auth ? senderPk : null);
  final suite = _suiteIdFull(resolved.kemId, params.kdfId, params.aeadId);
  final schedule = _keySchedule(suite, resolved, sharedSecret, resolved.info);
  var seq = BigInt.zero;
  final nonceLen = schedule.baseNonce.length;
  return _ReceiverContextImpl(resolved, schedule, suite, () {
    final nonce = _sequenceNonce(schedule.baseNonce, seq, nonceLen);
    seq += BigInt.one;
    return nonce;
  });
}

class _SenderContextImpl implements SenderContext {
  _SenderContextImpl(
      this._resolved, this._schedule, this._suite, this._nextNonce);

  final _ResolvedParams _resolved;
  final KeySchedule _schedule;
  final Uint8List _suite;
  final Uint8List Function() _nextNonce;

  @override
  HpkeCiphertext seal(Uint8List plaintext, [Uint8List? aad]) {
    return _aeadSeal(_resolved.aead, _schedule.key, _nextNonce(), plaintext,
        aad ?? Uint8List(0));
  }

  @override
  Uint8List exportSecret(Uint8List exporterContext, int length) {
    return _labeledExpand(_suite, _resolved.kdf, _schedule.exporterSecret,
        'sec', exporterContext, length);
  }
}

class _ReceiverContextImpl implements ReceiverContext {
  _ReceiverContextImpl(
      this._resolved, this._schedule, this._suite, this._nextNonce);

  final _ResolvedParams _resolved;
  final KeySchedule _schedule;
  final Uint8List _suite;
  final Uint8List Function() _nextNonce;

  @override
  Uint8List open(Uint8List ciphertext, Uint8List tag, [Uint8List? aad]) {
    return _aeadOpen(_resolved.aead, _schedule.key, _nextNonce(), ciphertext,
        tag, aad ?? Uint8List(0));
  }

  @override
  Uint8List exportSecret(Uint8List exporterContext, int length) {
    return _labeledExpand(_suite, _resolved.kdf, _schedule.exporterSecret,
        'sec', exporterContext, length);
  }
}
