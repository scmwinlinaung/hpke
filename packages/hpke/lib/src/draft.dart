// Draft post-quantum HPKE (draft-ietf-hpke-pq-05) — ML-KEM and PQ/T hybrid
// KEMs plus the SHA-3 KDF family, on the REVISED single-stage HPKE interface
// (draft-ietf-hpke-hpke-03). A line-for-line twin of the TS package's
// src/draft.ts.
//
// This module is ADDITIVE: the RFC 9180 API in hpke.dart is untouched and
// byte-pinned by its own vectors. The draft suites are NOT RFCs yet — they
// are pinned byte-exact by the draft authors' official vector set
// (vectors/hpke-pq/test-vectors.json, hpkewg/hpke-pq), which is the
// canonical arbiter for every construction below (the draft text alone is
// ambiguous in places: suite_id inclusion in DeriveKeyPair, the two-stage
// path for the HKDF rows).
//
// Constructions, disambiguated against the reference implementation:
//   - LabeledDerive (one-stage KDFs): ikm FIRST —
//     Derive(ikm || "HPKE-v1" || suite_id || len(label) || label ||
//     I2OSP(L, 2) || context, L). Two-stage KDFs keep RFC 9180's
//     LabeledExtract/LabeledExpand verbatim ("HPKE-v1" first).
//   - One-stage base-mode key schedule: derive Nk + Nn + Nh in ONE call from
//     lp(psk) || lp(shared_secret) with context = mode || lp(psk_id) ||
//     lp(info), then slice. Two-stage: the RFC 9180 triple.
//   - ML-KEM DeriveKeyPair: SHAKE256.LabeledDerive(ikm, "DeriveKeyPair", "",
//     64) → d||z seed; the decapsulation key STAYS IN SEED FORM; Decap
//     re-expands the seed on every call. Encap randomness = the 32-byte
//     ML-KEM message, so the vectors' ikmE IS the deterministic randomness.
//   - Hybrid KEMs (MLKEM768-P256 / MLKEM1024-P384 / MLKEM768-X25519):
//     SHAKE256.LabeledDerive(ikm, "DeriveKeyPair", "", 32) → the 32-byte
//     root seed; Encap randomness = the hybrid's full randomness length.
//   - DHKEM rows: RFC 9180 DHKEMs (two-stage internally) with the revised
//     interface; DeriveKeyPair via the curve's candidate loop (P-256/P-384)
//     or dkp_prk/sk expansion (X25519).
//   - Modes 0x02/0x03 (auth) are REMOVED in the revised interface and the
//     draft KEMs define no AuthEncap — only base and PSK exist here.

import 'dart:typed_data';

import 'package:post_quantum_cryptography/post_quantum_cryptography.dart'
    hide concatBytes, xorBytes, randomBytes, wipe, bytesToHex, hexToBytes;

import 'chacha20poly1305.dart';
import 'gcm.dart';
import 'hkdf.dart';
import 'utils.dart';

// ---------------------------------------------------------------- registry --

const String draftSpec = 'draft-ietf-hpke-pq-05';

const int draftKemMlKem512 = 0x0040;
const int draftKemMlKem768 = 0x0041;
const int draftKemMlKem1024 = 0x0042;
const int draftKemMlkem768P256 = 0x0050;
const int draftKemMlkem1024P384 = 0x0051;
const int draftKemMlkem768X25519 = 0x647a;
const int draftKemDhP256 = 0x0010;
const int draftKemDhP384 = 0x0011;
const int draftKemDhX25519 = 0x0020;

const int draftKdfHkdfSha256 = 0x0001;
const int draftKdfHkdfSha384 = 0x0002;
const int draftKdfHkdfSha512 = 0x0003;
const int draftKdfShake128 = 0x0010;
const int draftKdfShake256 = 0x0011;
const int draftKdfTurboShake128 = 0x0012;
const int draftKdfTurboShake256 = 0x0013;

const int draftModeBase = 0;
const int draftModePsk = 1;

// ------------------------------------------------------------------- KDFs --
// The reference implementation models each KDF as either OneStage or
// TwoStage; the five shared functions (extractAndExpand, combineSecrets,
// exportSecret, deriveCandidate, deriveSk) are defined once per stage. This
// mirrors that shape instead of parameterizing a single template, so each
// stage's byte layout stays independently readable.

abstract class DraftKdfCore {
  /// Nh: the KDF's output width for exporter secrets.
  int get nh;

  Uint8List extractAndExpand(
      Uint8List suiteId, Uint8List dh, Uint8List kemContext, int len);
  DraftKeySchedule combineSecrets(
      Uint8List suiteId,
      int mode,
      Uint8List sharedSecret,
      Uint8List info,
      Uint8List psk,
      Uint8List pskId,
      int keySize,
      int nonceSize);
  Uint8List exportSecret(Uint8List suiteId, Uint8List exporterSecret,
      Uint8List exporterContext, int len);
  Uint8List deriveCandidate(
      Uint8List suiteId, Uint8List ikm, int counter, int nsk);
  Uint8List deriveSk(Uint8List suiteId, Uint8List ikm, int nsk);

  /// ML-KEM/hybrid DeriveKeyPair seed: label "DeriveKeyPair" (NOT "sk" —
  /// the DHKEM convention; the draft reference uses the KEM's own label).
  Uint8List deriveKeyPairSeed(Uint8List suiteId, Uint8List ikm, int len);
}

class DraftKeySchedule {
  final Uint8List key;
  final Uint8List baseNonce;
  final Uint8List exporterSecret;
  const DraftKeySchedule(this.key, this.baseNonce, this.exporterSecret);
}

final Uint8List _hpkeV1 = Uint8List.fromList('HPKE-v1'.codeUnits);

Uint8List _i2osp(int n, int w) {
  final out = Uint8List(w);
  var v = n;
  for (var i = w - 1; i >= 0; i--) {
    out[i] = v & 0xff;
    v >>= 8;
  }
  return out;
}

Uint8List _concat(List<Uint8List> parts) => concatBytes(parts);

/// RFC 9180 two-stage core: LabeledExtract/LabeledExpand verbatim.
class _TwoStageCore implements DraftKdfCore {
  final Sha2HashFn hashFn;
  @override
  final int nh;
  const _TwoStageCore(this.hashFn, this.nh);

  Uint8List _labeledExtract(
      Uint8List suiteId, Uint8List salt, String label, Uint8List ikm) {
    final labeledIkm = _concat([
      _hpkeV1,
      suiteId,
      Uint8List.fromList(label.codeUnits),
      ikm,
    ]);
    return hkdfExtract(hashFn, salt, labeledIkm);
  }

  Uint8List _labeledExpand(Uint8List suiteId, Uint8List prk, String label,
      Uint8List info, int length) {
    final labeledInfo = _concat([
      _i2osp(length, 2),
      _hpkeV1,
      suiteId,
      Uint8List.fromList(label.codeUnits),
      info,
    ]);
    return hkdfExpand(hashFn, prk, labeledInfo, length);
  }

  @override
  Uint8List extractAndExpand(
      Uint8List suiteId, Uint8List dh, Uint8List kemContext, int len) {
    final eaePrk = _labeledExtract(suiteId, Uint8List(0), 'eae_prk', dh);
    return _labeledExpand(suiteId, eaePrk, 'shared_secret', kemContext, len);
  }

  @override
  DraftKeySchedule combineSecrets(
      Uint8List suiteId,
      int mode,
      Uint8List sharedSecret,
      Uint8List info,
      Uint8List psk,
      Uint8List pskId,
      int keySize,
      int nonceSize) {
    final pskIdHash =
        _labeledExtract(suiteId, Uint8List(0), 'psk_id_hash', pskId);
    final infoHash = _labeledExtract(suiteId, Uint8List(0), 'info_hash', info);
    final keyScheduleContext = _concat([
      Uint8List.fromList([mode]),
      pskIdHash,
      infoHash,
    ]);
    final secret = _labeledExtract(suiteId, sharedSecret, 'secret', psk);
    return DraftKeySchedule(
      _labeledExpand(suiteId, secret, 'key', keyScheduleContext, keySize),
      _labeledExpand(
          suiteId, secret, 'base_nonce', keyScheduleContext, nonceSize),
      _labeledExpand(suiteId, secret, 'exp', keyScheduleContext, nh),
    );
  }

  @override
  Uint8List exportSecret(Uint8List suiteId, Uint8List exporterSecret,
      Uint8List exporterContext, int len) {
    return _labeledExpand(suiteId, exporterSecret, 'sec', exporterContext, len);
  }

  @override
  Uint8List deriveCandidate(
      Uint8List suiteId, Uint8List ikm, int counter, int nsk) {
    final dkpPrk = _labeledExtract(suiteId, Uint8List(0), 'dkp_prk', ikm);
    return _labeledExpand(
        suiteId, dkpPrk, 'candidate', Uint8List.fromList([counter]), nsk);
  }

  @override
  Uint8List deriveSk(Uint8List suiteId, Uint8List ikm, int nsk) {
    final dkpPrk = _labeledExtract(suiteId, Uint8List(0), 'dkp_prk', ikm);
    return _labeledExpand(suiteId, dkpPrk, 'sk', Uint8List(0), nsk);
  }

  @override
  Uint8List deriveKeyPairSeed(Uint8List suiteId, Uint8List ikm, int len) {
    // Unused by ML-KEM/hybrids (one-stage); two-stage DHKEMs use
    // deriveCandidate/deriveSk per RFC 9180 §7.2.1.
    final dkpPrk = _labeledExtract(suiteId, Uint8List(0), 'dkp_prk', ikm);
    return _labeledExpand(suiteId, dkpPrk, 'DeriveKeyPair', Uint8List(0), len);
  }
}

/// Revised-draft one-stage core: LabeledDerive with ikm FIRST.
class _OneStageCore implements DraftKdfCore {
  final Uint8List Function(Uint8List ikm, int len) _derive;
  @override
  final int nh;
  const _OneStageCore(this._derive, this.nh);

  Uint8List _labeledDerive(Uint8List suiteId, Uint8List ikm, String label,
      Uint8List context, int length) {
    final labeledIkm = _concat([
      ikm,
      _hpkeV1,
      suiteId,
      _i2osp(label.length, 2),
      Uint8List.fromList(label.codeUnits),
      _i2osp(length, 2),
      context,
    ]);
    return _derive(labeledIkm, length);
  }

  @override
  Uint8List extractAndExpand(
      Uint8List suiteId, Uint8List dh, Uint8List kemContext, int len) {
    return _labeledDerive(suiteId, dh, 'shared_secret', kemContext, len);
  }

  @override
  DraftKeySchedule combineSecrets(
      Uint8List suiteId,
      int mode,
      Uint8List sharedSecret,
      Uint8List info,
      Uint8List psk,
      Uint8List pskId,
      int keySize,
      int nonceSize) {
    final secrets = _concat([
      _i2osp(psk.length, 2),
      psk,
      _i2osp(sharedSecret.length, 2),
      sharedSecret,
    ]);
    final context = _concat([
      Uint8List.fromList([mode]),
      _i2osp(pskId.length, 2),
      pskId,
      _i2osp(info.length, 2),
      info,
    ]);
    final secret = _labeledDerive(
        suiteId, secrets, 'secret', context, keySize + nonceSize + nh);
    return DraftKeySchedule(
      Uint8List.sublistView(secret, 0, keySize),
      Uint8List.sublistView(secret, keySize, keySize + nonceSize),
      Uint8List.sublistView(secret, keySize + nonceSize),
    );
  }

  @override
  Uint8List exportSecret(Uint8List suiteId, Uint8List exporterSecret,
      Uint8List exporterContext, int len) {
    return _labeledDerive(suiteId, exporterSecret, 'sec', exporterContext, len);
  }

  @override
  Uint8List deriveCandidate(
      Uint8List suiteId, Uint8List ikm, int counter, int nsk) {
    return _labeledDerive(
        suiteId, ikm, 'candidate', Uint8List.fromList([counter]), nsk);
  }

  @override
  Uint8List deriveSk(Uint8List suiteId, Uint8List ikm, int nsk) {
    return _labeledDerive(suiteId, ikm, 'sk', Uint8List(0), nsk);
  }

  @override
  Uint8List deriveKeyPairSeed(Uint8List suiteId, Uint8List ikm, int len) {
    return _labeledDerive(suiteId, ikm, 'DeriveKeyPair', Uint8List(0), len);
  }
}

Uint8List _shake256Derive(Uint8List ikm, int len) => shake256([ikm], len);
Uint8List _shake128Derive(Uint8List ikm, int len) => shake128([ikm], len);
Uint8List _turboShake128Derive(Uint8List ikm, int len) =>
    turboShake128(ikm, dkLen: len);
Uint8List _turboShake256Derive(Uint8List ikm, int len) =>
    turboShake256(ikm, dkLen: len);

final DraftKdfCore _hkdfSha256Core = _TwoStageCore(sha256Hash, 32);
final DraftKdfCore _hkdfSha384Core = _TwoStageCore(sha384Hash, 48);
final DraftKdfCore _hkdfSha512Core = _TwoStageCore(sha512Hash, 64);

final Map<int, DraftKdfCore> _draftKdfs = {
  draftKdfHkdfSha256: _hkdfSha256Core,
  draftKdfHkdfSha384: _hkdfSha384Core,
  draftKdfHkdfSha512: _hkdfSha512Core,
  draftKdfShake128: _OneStageCore(_shake128Derive, 32),
  draftKdfShake256: _OneStageCore(_shake256Derive, 64),
  draftKdfTurboShake128: _OneStageCore(_turboShake128Derive, 32),
  draftKdfTurboShake256: _OneStageCore(_turboShake256Derive, 64),
};

// ------------------------------------------------------------------- KEMs --

abstract class DraftKemDef {
  int get nSecret;
  int get nEnc;
  int get nPk;
  int get nSk;

  /// Length of the deterministic encapsulation randomness (the vectors' ikmE).
  int get nRandom;

  /// Serialized decapsulation key (ML-KEM: 64-byte seed; hybrids: 32-byte
  /// root seed; DHKEMs: big-endian scalar).
  ({Uint8List secretKey, Uint8List publicKey}) deriveKeyPair(Uint8List ikm);
  ({Uint8List sharedSecret, Uint8List enc}) encapDerand(
      Uint8List pkRm, Uint8List randomness);
  Uint8List decap(Uint8List enc, Uint8List skRm);
}

Uint8List _suiteIdKem(int kemId) =>
    _concat([Uint8List.fromList('KEM'.codeUnits), _i2osp(kemId, 2)]);

Uint8List _suiteIdFull(int kemId, int kdfId, int aeadId) => _concat([
      Uint8List.fromList('HPKE'.codeUnits),
      _i2osp(kemId, 2),
      _i2osp(kdfId, 2),
      _i2osp(aeadId, 2),
    ]);

/// ML-KEM: Nrandom = 32 (the FIPS 203 encapsulation message), sk = seed.
class _MlKemDef implements DraftKemDef {
  final MlKem _kem;
  final int _ekLen;
  final int _ctLen;
  final int kemId;
  _MlKemDef(this.kemId, this._kem, this._ekLen, this._ctLen);

  late final DraftKdfCore _core = _OneStageCore(_shake256Derive, 64);
  late final Uint8List _suite = _suiteIdKem(kemId);

  @override
  int get nSecret => 32;
  @override
  int get nEnc => _ctLen;
  @override
  int get nPk => _ekLen;
  @override
  int get nSk => 64;
  @override
  int get nRandom => 32;

  @override
  ({Uint8List secretKey, Uint8List publicKey}) deriveKeyPair(Uint8List ikm) {
    final seed = _core.deriveKeyPairSeed(_suite, ikm, 64);
    return (secretKey: seed, publicKey: _kem.keygen(seed).publicKey);
  }

  @override
  ({Uint8List sharedSecret, Uint8List enc}) encapDerand(
      Uint8List pkRm, Uint8List randomness) {
    final enc = _kem.encapsulate(pkRm, randomness);
    return (sharedSecret: enc.sharedSecret, enc: enc.cipherText);
  }

  @override
  Uint8List decap(Uint8List enc, Uint8List skRm) {
    // The decapsulation key is the SEED: expand it, then decapsulate.
    return _kem.decapsulate(enc, _kem.keygen(skRm).secretKey);
  }
}

/// CG hybrid: Nrandom = 32 + Nseed (the hybrid's full encapsulate
/// randomness), sk = the 32-byte root seed. Takes closures + explicit
/// lengths because the X-Wing twin is `HybridKem` while the CG twins are
/// `CgHybridKem` — same surface, different classes.
class _HybridDef implements DraftKemDef {
  final Uint8List Function(Uint8List seed) _keygenPk;
  final ({Uint8List sharedSecret, Uint8List cipherText}) Function(
      Uint8List pkRm, Uint8List randomness) _encapsulate;
  final Uint8List Function(Uint8List ct, Uint8List sk) _decapsulate;
  final int _pkLen;
  final int _ctLen;
  final int _randLen;
  final int kemId;
  _HybridDef(this.kemId, this._keygenPk, this._encapsulate, this._decapsulate,
      this._pkLen, this._ctLen, this._randLen);

  late final DraftKdfCore _core = _OneStageCore(_shake256Derive, 64);
  late final Uint8List _suite = _suiteIdKem(kemId);

  @override
  int get nSecret => 32;
  @override
  int get nEnc => _ctLen;
  @override
  int get nPk => _pkLen;
  @override
  int get nSk => 32;
  @override
  int get nRandom => _randLen;

  @override
  ({Uint8List secretKey, Uint8List publicKey}) deriveKeyPair(Uint8List ikm) {
    final seed = _core.deriveKeyPairSeed(_suite, ikm, 32);
    return (secretKey: seed, publicKey: _keygenPk(seed));
  }

  @override
  ({Uint8List sharedSecret, Uint8List enc}) encapDerand(
      Uint8List pkRm, Uint8List randomness) {
    final enc = _encapsulate(pkRm, randomness);
    return (sharedSecret: enc.sharedSecret, enc: enc.cipherText);
  }

  @override
  Uint8List decap(Uint8List enc, Uint8List skRm) {
    return _decapsulate(enc, skRm);
  }
}

/// DHKEM over a NIST curve or X25519 with its RFC 9180-fixed two-stage KDF.
/// The draft interface changes only DeriveKeyPair's entry points.
class _X25519DhkemDef implements DraftKemDef {
  late final DraftKdfCore _kdf = _TwoStageCore(sha256Hash, 32);
  late final Uint8List _suite = _suiteIdKem(draftKemDhX25519);

  @override
  int get nSecret => 32;
  @override
  int get nEnc => 32;
  @override
  int get nPk => 32;
  @override
  int get nSk => 32;
  @override
  int get nRandom => 32;

  @override
  ({Uint8List secretKey, Uint8List publicKey}) deriveKeyPair(Uint8List ikm) {
    final secretKey = _kdf.deriveSk(_suite, ikm, 32);
    return (secretKey: secretKey, publicKey: X25519.getPublicKey(secretKey));
  }

  @override
  ({Uint8List sharedSecret, Uint8List enc}) encapDerand(
      Uint8List pkRm, Uint8List randomness) {
    final skE = _kdf.deriveSk(_suite, randomness, 32);
    final dh = X25519.scalarMult(skE, pkRm);
    final enc = X25519.getPublicKey(skE);
    final kemContext = _concat([enc, pkRm]);
    return (
      sharedSecret: _kdf.extractAndExpand(_suite, dh, kemContext, 32),
      enc: enc,
    );
  }

  @override
  Uint8List decap(Uint8List enc, Uint8List skRm) {
    final dh = X25519.scalarMult(skRm, enc);
    final pkRm = X25519.getPublicKey(skRm);
    final kemContext = _concat([enc, pkRm]);
    return _kdf.extractAndExpand(_suite, dh, kemContext, 32);
  }
}

/// RFC 9180 §7.2.1 candidate-loop DeriveKeyPair for the NIST curves (the
/// LabeledExpand stage runs in the curve's fixed two-stage KDF; candidates
/// are range-checked against the order as big-endian integers and rejected
/// up to 255 times).
({Uint8List secretKey, Uint8List publicKey}) _nistDeriveKeyPair(
    NistCurve curve, DraftKdfCore kdf, Uint8List suite, Uint8List ikm) {
  for (var counter = 0; counter < 255; counter++) {
    final sk = kdf.deriveCandidate(suite, ikm, counter, curve.fieldBytes);
    if (bytesToNumberBE(Uint8List.fromList(sk)) >= curve.order) continue;
    return (
      secretKey: Uint8List.fromList(sk),
      publicKey: curve.getPublicKey(Uint8List.fromList(sk)),
    );
  }
  throw ArgumentError('draft: DeriveKeyPair candidate loop exhausted');
}

class _NistDhkemDef implements DraftKemDef {
  final NistCurve curve;
  final Sha2HashFn hashFn;
  final int nh;
  final int kemId;
  _NistDhkemDef(this.kemId, this.curve, this.hashFn, this.nh);

  late final DraftKdfCore _kdf = _TwoStageCore(hashFn, nh);
  late final Uint8List _suite = _suiteIdKem(kemId);

  @override
  int get nSecret => curve.fieldBytes;
  @override
  int get nEnc => curve.pointBytes;
  @override
  int get nPk => curve.pointBytes;
  @override
  int get nSk => curve.fieldBytes;
  @override
  int get nRandom => curve.fieldBytes;

  @override
  ({Uint8List secretKey, Uint8List publicKey}) deriveKeyPair(Uint8List ikm) {
    return _nistDeriveKeyPair(curve, _kdf, _suite, ikm);
  }

  @override
  ({Uint8List sharedSecret, Uint8List enc}) encapDerand(
      Uint8List pkRm, Uint8List randomness) {
    final skE = _nistDeriveKeyPair(curve, _kdf, _suite, randomness).secretKey;
    final dh = curve.getSharedSecret(skE, pkRm);
    final enc = curve.getPublicKey(skE);
    final kemContext = _concat([enc, pkRm]);
    return (
      sharedSecret: _kdf.extractAndExpand(_suite, dh, kemContext, nSecret),
      enc: enc,
    );
  }

  @override
  Uint8List decap(Uint8List enc, Uint8List skRm) {
    final dh = curve.getSharedSecret(skRm, enc);
    final pkRm = curve.getPublicKey(skRm);
    final kemContext = _concat([enc, pkRm]);
    return _kdf.extractAndExpand(_suite, dh, kemContext, curve.fieldBytes);
  }
}

/// Public registry (the TS twin exports `DRAFT_KEMS`) — used by the
/// cross-check tool to reach the raw KEM layer for vector replay.
final Map<int, DraftKemDef> draftKems = {
  draftKemMlKem512: _MlKemDef(draftKemMlKem512, mlKem512, 800, 768),
  draftKemMlKem768: _MlKemDef(draftKemMlKem768, mlKem768, 1184, 1088),
  draftKemMlKem1024: _MlKemDef(draftKemMlKem1024, mlKem1024, 1568, 1568),
  draftKemMlkem768P256: _HybridDef(
      draftKemMlkem768P256, (seed) => mlKem768P256.keygen(seed).publicKey,
      (pkRm, rand) {
    final r = mlKem768P256.encapsulate(pkRm, rand);
    return (sharedSecret: r.sharedSecret, cipherText: r.cipherText);
  }, mlKem768P256.decapsulate, mlKem768P256.publicKeyLength,
      mlKem768P256.cipherTextLength, mlKem768P256.randomnessLength),
  draftKemMlkem1024P384: _HybridDef(
      draftKemMlkem1024P384, (seed) => mlKem1024P384.keygen(seed).publicKey,
      (pkRm, rand) {
    final r = mlKem1024P384.encapsulate(pkRm, rand);
    return (sharedSecret: r.sharedSecret, cipherText: r.cipherText);
  }, mlKem1024P384.decapsulate, mlKem1024P384.publicKeyLength,
      mlKem1024P384.cipherTextLength, mlKem1024P384.randomnessLength),
  draftKemMlkem768X25519: _HybridDef(
      draftKemMlkem768X25519, (seed) => mlKem768X25519.keygen(seed).publicKey,
      (pkRm, rand) {
    final r = mlKem768X25519.encapsulate(pkRm, rand);
    return (sharedSecret: r.sharedSecret, cipherText: r.cipherText);
  }, mlKem768X25519.decapsulate, HybridKem.publicKeyLength,
      HybridKem.cipherTextLength, HybridKem.randomnessLength),
  draftKemDhP256: _NistDhkemDef(draftKemDhP256, p256, sha256Hash, 32),
  draftKemDhP384: _NistDhkemDef(draftKemDhP384, p384, sha384Hash, 48),
  draftKemDhX25519: _X25519DhkemDef(),
};

// ------------------------------------------------------------------ params --

class DraftHpkeParams {
  final int kemId;
  final int kdfId;
  final int aeadId;

  /// draftModeBase (default) or draftModePsk — the revised interface has no
  /// auth modes and the draft KEMs define no AuthEncap.
  final int mode;
  final Uint8List? info;
  final Uint8List? psk;
  final Uint8List? pskId;

  const DraftHpkeParams({
    required this.kemId,
    required this.kdfId,
    required this.aeadId,
    this.mode = draftModeBase,
    this.info,
    this.psk,
    this.pskId,
  });
}

class _DraftResolved {
  final DraftKemDef kem;
  final DraftKdfCore kdf;
  final _DraftAeadDef? aead;
  final int mode;
  final Uint8List info;
  final Uint8List psk;
  final Uint8List pskId;
  const _DraftResolved(this.kem, this.kdf, this.aead, this.mode, this.info,
      this.psk, this.pskId);
}

// The draft AEAD ids equal the RFC 9180 codepoints — a local table so the
// RFC 9180 module's private registry stays untouched.
class _DraftAeadDef {
  final int keyLen; // Nk
  final int nonceLen; // Nn
  final int tagLen; // Nt
  final DraftHpkeCiphertext Function(
      Uint8List key, Uint8List nonce, Uint8List pt, Uint8List aad) seal;
  final Uint8List Function(Uint8List key, Uint8List nonce, Uint8List ct,
      Uint8List tag, Uint8List aad) open;
  const _DraftAeadDef(
      this.keyLen, this.nonceLen, this.tagLen, this.seal, this.open);
}

final Map<int, _DraftAeadDef?> _draftAeads = {
  1: _DraftAeadDef(16, 12, 16, aesGcmSeal, aesGcmOpen),
  2: _DraftAeadDef(32, 12, 16, aesGcmSeal, aesGcmOpen),
  3: _DraftAeadDef(32, 12, 16, chacha20poly1305Seal, chacha20poly1305Open),
  0xffff: null, // Export-Only: schedules empty key/nonce; export works
};

_DraftResolved _resolveDraftParams(DraftHpkeParams params) {
  final kem = draftKems[params.kemId];
  if (kem == null) {
    throw ArgumentError('draft: unsupported kem_id ${params.kemId}');
  }
  final kdf = _draftKdfs[params.kdfId];
  if (kdf == null) {
    throw ArgumentError('draft: unsupported kdf_id ${params.kdfId}');
  }
  if (!_draftAeads.containsKey(params.aeadId)) {
    throw ArgumentError('draft: unsupported aead_id ${params.aeadId}');
  }
  final mode = params.mode;
  if (mode != draftModeBase && mode != draftModePsk) {
    throw ArgumentError(
        'draft: mode $mode is removed in the revised interface');
  }
  final hasPsk = params.psk != null && params.psk!.isNotEmpty;
  final hasPskId = params.pskId != null && params.pskId!.isNotEmpty;
  if (mode == draftModePsk) {
    if (!hasPsk || !hasPskId) {
      throw ArgumentError('draft: PSK mode requires both psk and psk_id');
    }
  } else if (hasPsk || hasPskId) {
    throw ArgumentError('draft: base mode must not carry a PSK');
  }
  return _DraftResolved(
    kem,
    kdf,
    _draftAeads[params.aeadId],
    mode,
    params.info ?? Uint8List(0),
    params.psk ?? Uint8List(0),
    params.pskId ?? Uint8List(0),
  );
}

// ------------------------------------------------------------ AEAD plumbing --

DraftHpkeCiphertext _draftAeadSeal(_DraftAeadDef? aead, Uint8List key,
    Uint8List nonce, Uint8List pt, Uint8List aad) {
  if (aead == null) {
    throw StateError('draft: the Export-Only AEAD cannot seal or open');
  }
  return aead.seal(key, nonce, pt, aad);
}

Uint8List _draftAeadOpen(_DraftAeadDef? aead, Uint8List key, Uint8List nonce,
    Uint8List ct, Uint8List tag, Uint8List aad) {
  if (aead == null) {
    throw StateError('draft: the Export-Only AEAD cannot seal or open');
  }
  return aead.open(key, nonce, ct, tag, aad);
}

/// Per-sequence nonce: base_nonce ⊕ I2OSP(seq, Nn).
Uint8List _draftSequenceNonce(Uint8List baseNonce, BigInt seq, int nonceLen) {
  if (seq < BigInt.zero || seq >= (BigInt.one << (8 * nonceLen))) {
    throw ArgumentError(
        'draft: sequence number $seq exhausted the nonce space');
  }
  final seqBytes = Uint8List(nonceLen);
  var v = seq;
  for (var i = nonceLen - 1; i >= 0; i--) {
    seqBytes[i] = (v & BigInt.from(0xff)).toInt();
    v >>= 8;
  }
  return xorBytes(baseNonce, seqBytes);
}

// ---------------------------------------------------------------- contexts --

abstract class DraftSenderContext {
  DraftHpkeCiphertext seal(Uint8List plaintext, [Uint8List? aad]);
  Uint8List exportSecret(Uint8List exporterContext, int length);
}

abstract class DraftReceiverContext {
  Uint8List open(Uint8List ciphertext, Uint8List tag, [Uint8List? aad]);
  Uint8List exportSecret(Uint8List exporterContext, int length);
}

// --------------------------------------------------------------------- API --

typedef DraftHpkeCiphertext = ({Uint8List ciphertext, Uint8List tag});

typedef DraftHpkeSealed = ({
  Uint8List enc,
  Uint8List ciphertext,
  Uint8List tag
});

/// One-shot draft encryption. `randomness` (kem.nRandom bytes) reproduces the
/// vectors' deterministic encapsulation; omit it for fresh randomness.
DraftHpkeSealed draftHpkeSeal(
    DraftHpkeParams params, Uint8List pkRm, Uint8List plaintext,
    [Uint8List? aad, Uint8List? randomness]) {
  final session = draftNewSenderContext(params, pkRm, randomness);
  final sealed = session.context.seal(plaintext, aad);
  return (
    enc: session.enc,
    ciphertext: sealed.ciphertext,
    tag: sealed.tag,
  );
}

/// One-shot draft decryption. `skRm` is the KEM's SERIALIZED decapsulation
/// key (ML-KEM: the 64-byte seed; hybrids: the 32-byte root seed; DHKEMs:
/// the big-endian scalar).
Uint8List draftHpkeOpen(DraftHpkeParams params, Uint8List enc, Uint8List skRm,
    Uint8List ciphertext, Uint8List tag,
    [Uint8List? aad]) {
  return draftNewReceiverContext(params, enc, skRm).open(ciphertext, tag, aad);
}

class DraftSenderSession {
  final Uint8List enc;
  final DraftSenderContext context;
  const DraftSenderSession(this.enc, this.context);
}

class _DraftSenderSessionImpl extends DraftSenderContext {
  final _DraftResolved resolved;
  final DraftKeySchedule schedule;
  final Uint8List suite;
  BigInt _seq = BigInt.zero;
  _DraftSenderSessionImpl(this.resolved, this.schedule, this.suite);

  @override
  DraftHpkeCiphertext seal(Uint8List plaintext, [Uint8List? aad]) {
    final nonce = _draftSequenceNonce(
        schedule.baseNonce, _seq, schedule.baseNonce.length);
    _seq += BigInt.one;
    final ct = _draftAeadSeal(
        resolved.aead, schedule.key, nonce, plaintext, aad ?? Uint8List(0));
    return ct;
  }

  @override
  Uint8List exportSecret(Uint8List exporterContext, int length) {
    return resolved.kdf
        .exportSecret(suite, schedule.exporterSecret, exporterContext, length);
  }
}

/// Draft SetupS (base/PSK). `randomness` overrides the encapsulation
/// randomness for deterministic vector reproduction.
DraftSenderSession draftNewSenderContext(DraftHpkeParams params, Uint8List pkRm,
    [Uint8List? randomness]) {
  final resolved = _resolveDraftParams(params);
  if (pkRm.length != resolved.kem.nPk) {
    throw ArgumentError(
        'draft: pkRm must be ${resolved.kem.nPk} bytes, got ${pkRm.length}');
  }
  final rand = randomness ?? randomBytes(resolved.kem.nRandom);
  if (rand.length != resolved.kem.nRandom) {
    throw ArgumentError(
        'draft: encapsulation randomness must be ${resolved.kem.nRandom} bytes, got ${rand.length}');
  }
  final encap = resolved.kem.encapDerand(pkRm, rand);
  final suite = _suiteIdFull(params.kemId, params.kdfId, params.aeadId);
  final schedule = resolved.kdf.combineSecrets(
    suite,
    resolved.mode,
    encap.sharedSecret,
    resolved.info,
    resolved.psk,
    resolved.pskId,
    resolved.aead?.keyLen ?? 0,
    resolved.aead?.nonceLen ?? 0,
  );
  return DraftSenderSession(
    encap.enc,
    _DraftSenderSessionImpl(resolved, schedule, suite),
  );
}

class _DraftReceiverSessionImpl extends DraftReceiverContext {
  final _DraftResolved resolved;
  final DraftKeySchedule schedule;
  final Uint8List suite;
  BigInt _seq = BigInt.zero;
  _DraftReceiverSessionImpl(this.resolved, this.schedule, this.suite);

  @override
  Uint8List open(Uint8List ciphertext, Uint8List tag, [Uint8List? aad]) {
    final nonce = _draftSequenceNonce(
        schedule.baseNonce, _seq, schedule.baseNonce.length);
    _seq += BigInt.one;
    return _draftAeadOpen(resolved.aead, schedule.key, nonce, ciphertext, tag,
        aad ?? Uint8List(0));
  }

  @override
  Uint8List exportSecret(Uint8List exporterContext, int length) {
    return resolved.kdf
        .exportSecret(suite, schedule.exporterSecret, exporterContext, length);
  }
}

/// Draft SetupR (base/PSK), matching a sender session.
DraftReceiverContext draftNewReceiverContext(
    DraftHpkeParams params, Uint8List enc, Uint8List skRm) {
  final resolved = _resolveDraftParams(params);
  if (enc.length != resolved.kem.nEnc) {
    throw ArgumentError(
        'draft: enc must be ${resolved.kem.nEnc} bytes, got ${enc.length}');
  }
  if (skRm.length != resolved.kem.nSk) {
    throw ArgumentError(
        'draft: skRm must be ${resolved.kem.nSk} bytes, got ${skRm.length}');
  }
  final sharedSecret = resolved.kem.decap(enc, skRm);
  final suite = _suiteIdFull(params.kemId, params.kdfId, params.aeadId);
  final schedule = resolved.kdf.combineSecrets(
    suite,
    resolved.mode,
    sharedSecret,
    resolved.info,
    resolved.psk,
    resolved.pskId,
    resolved.aead?.keyLen ?? 0,
    resolved.aead?.nonceLen ?? 0,
  );
  return _DraftReceiverSessionImpl(resolved, schedule, suite);
}

/// Draft DeriveKeyPair: `ikm` → serialized (secretKey, publicKey).
({Uint8List secretKey, Uint8List publicKey}) draftDeriveKeyPair(
    int kemId, Uint8List ikm) {
  final kem = draftKems[kemId];
  if (kem == null) {
    throw ArgumentError('draft: unsupported kem_id $kemId');
  }
  return kem.deriveKeyPair(ikm);
}
