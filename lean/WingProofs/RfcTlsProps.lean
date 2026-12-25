-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

-- Formal proofs over `WingProofs.Gen.RfcTls` (translated from goose-wing/rfc/tls.goose).
import WingProofs.Gen.RfcTls

namespace WingProofs.RfcTlsProps

open Hiss
open WingProofs.Gen.RfcTls

-- Concrete RFC 8446 / 8879 / 8701 / 10024 ground-truth checks.
#guard is_valid_ccs_payload #[0x01] == .ok true
#guard is_valid_ccs_payload #[0x02] == .ok false
#guard is_valid_ccs_payload #[] == .ok false
#guard is_valid_ccs_payload #[0x01, 0x01] == .ok false
#guard is_supported_tls13_cipher_suite 0x1301 == true
#guard is_supported_tls13_cipher_suite 0x1302 == true
#guard is_supported_tls13_cipher_suite 0x1303 == true
#guard is_supported_tls13_cipher_suite 0x1304 == false
#guard is_supported_tls13_cipher_suite 0x1305 == false
#guard tls13_cipher_suite_key_len 0x1301 == 16
#guard tls13_cipher_suite_key_len 0x1302 == 32
#guard tls13_cipher_suite_key_len 0x1303 == 32
#guard tls13_cipher_suite_key_len 0x1304 == 0
#guard tls13_cipher_suite_hash_len 0x1301 == 32
#guard tls13_cipher_suite_hash_len 0x1302 == 48
#guard tls13_cipher_suite_hash_len 0x1303 == 32
#guard tls13_cipher_suite_hash_len 0x1304 == 0
#guard is_within_decompression_ratio 1024 1 == true
#guard is_within_decompression_ratio 1025 1 == false
#guard is_within_decompression_ratio 65536 64 == true
#guard is_within_decompression_ratio 65537 65 == false
#guard is_within_decompression_ratio 1 0 == false
#guard is_within_decompression_ratio 0 1 == false
#guard is_grease_u16 0x0A0A == true
#guard is_grease_u16 0xFAFA == true
#guard is_grease_u16 0x0A1A == false
#guard is_forbidden_tls13_sig_scheme 0x0401 == true
#guard is_forbidden_tls13_sig_scheme 0x0403 == false
#guard is_forbidden_tls13_sig_scheme 0x0804 == false
#guard is_forbidden_tls13_sig_scheme 0x0807 == false
#guard is_forbidden_tls13_sig_scheme 0x0201 == true
#guard is_forbidden_cert_signature_algorithm OID_SIG_MD5_RSA == .ok true
#guard is_forbidden_cert_signature_algorithm OID_SIG_SHA1_ECDSA == .ok true
#guard is_forbidden_cert_signature_algorithm #[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B] == .ok false

/-- RFC 8446 Appendix D.4: dummy CCS payload is valid iff it is the single byte `#[0x01]`. -/
theorem is_valid_ccs_payload_iff (payload : Array UInt8) (hsz : payload.size < 2 ^ 63) :
    is_valid_ccs_payload payload = .ok true ↔ payload = #[0x01] := by
  have hl : (Hiss.len payload).toInt = (payload.size : Int) := int64_len_toInt payload hsz
  constructor
  · intro h
    unfold is_valid_ccs_payload at h
    by_cases h1 : (Hiss.len payload == 1) = true
    · have hsz1 : payload.size = 1 := by
        have := congrArg Int64.toInt (eq_of_beq h1)
        rw [hl, show (1 : Int64).toInt = 1 by decide] at this
        omega
      rw [ite_eq_left h1] at h
      have h0 : (0 : Int64).toInt = 0 := by decide
      rw [Hiss.get_of_bounds payload 0 (by omega) (by omega)] at h
      simp only [bind, Except.bind, pure, Except.pure, Except.ok.injEq, beq_iff_eq] at h
      have hb0 : payload[0]'(by omega) = 0x01 := by simpa [TLS_CCS_DUMMY_PAYLOAD_BYTE] using h
      exact Array.ext (by simp [hsz1]) (fun i hi1 hi2 => by
        have hi0 : i = 0 := by omega
        subst hi0; simpa using hb0)
    · simp only [h1, Bool.false_eq_true, ↓reduceIte, bind, Except.bind, pure, Except.pure,
        Except.ok.injEq] at h
  · rintro rfl
    decide

/-- Permitted and forbidden CertificateRequest extensions are strictly disjoint. -/
theorem cert_req_permitted_forbidden_disjoint (ext : UInt16) :
    ¬ (is_permitted_cert_req_extension ext = true ∧ is_forbidden_cert_req_extension ext = true) := by
  simp only [is_forbidden_cert_req_extension, Id.run, pure, Pure.pure]
  intro ⟨hp, hf⟩
  simp [hp] at hf

/-- Permitted and forbidden EncryptedExtensions extensions are strictly disjoint. -/
theorem ee_permitted_forbidden_disjoint (ext : UInt16) :
    ¬ (is_permitted_ee_extension ext = true ∧ is_forbidden_ee_extension ext = true) := by
  simp only [is_forbidden_ee_extension, Id.run, pure, Pure.pure]
  intro ⟨hp, hf⟩
  simp [hp] at hf

/-- `is_forbidden_cert_req_extension` equals known ∧ ¬ permitted. -/
theorem cert_req_forbidden_iff (ext : UInt16) :
    is_forbidden_cert_req_extension ext =
      (is_known_tls_extension ext && !is_permitted_cert_req_extension ext) := by
  simp only [is_forbidden_cert_req_extension, Id.run, pure, Pure.pure]
  cases is_permitted_cert_req_extension ext <;> simp

/-- `is_forbidden_ee_extension` equals known ∧ ¬ permitted. -/
theorem ee_forbidden_iff (ext : UInt16) :
    is_forbidden_ee_extension ext =
      (is_known_tls_extension ext && !is_permitted_ee_extension ext) := by
  simp only [is_forbidden_ee_extension, Id.run, pure, Pure.pure]
  cases is_permitted_ee_extension ext <;> simp

/-- `is_forbidden_nst_extension` forbids every known extension except `early_data`. -/
theorem nst_forbidden_iff (ext : UInt16) :
    is_forbidden_nst_extension ext =
      (is_known_tls_extension ext && !(ext == TLS_EXT_EARLY_DATA)) := by
  simp only [is_forbidden_nst_extension, Id.run, pure, Pure.pure]
  cases ext == TLS_EXT_EARLY_DATA <;> simp

/-- `early_data` is never forbidden in `NewSessionTicket`. -/
theorem nst_early_data_not_forbidden :
    is_forbidden_nst_extension TLS_EXT_EARLY_DATA = false := by
  decide

/-- ClientHello forbids exactly `oid_filters` and `ech_outer_extensions`. -/
theorem ch_forbidden_iff (ext : UInt16) :
    is_forbidden_ch_extension ext = true ↔
      (ext = TLS_EXT_OID_FILTERS ∨ ext = TLS_EXT_ECH_OUTER_EXTENSIONS) := by
  simp only [is_forbidden_ch_extension, Id.run, pure, Pure.pure, Bool.or_eq_true, beq_iff_eq]

private theorem is_known_tls_extension_eq (ext : UInt16) :
    is_known_tls_extension ext =
      (ext == 0 || ext == 1 || ext == 5 || ext == 10 || ext == 11 || ext == 13 ||
       ext == 14 || ext == 15 || ext == 16 || ext == 18 || ext == 19 || ext == 20 ||
       ext == 21 || ext == 23 || ext == 27 || ext == 35 || ext == 41 || ext == 42 ||
       ext == 43 || ext == 44 || ext == 45 || ext == 47 || ext == 48 || ext == 49 ||
       ext == 50 || ext == 51 || ext == 0x39 || ext == 0xFD00 || ext == 0xFE0D ||
       ext == 0xFF01) := by
  have h_step : ∀ (p : Prop) (inst : Decidable p) (r : Bool),
      (@ite Bool p inst true r) = (@decide p inst || r) := by
    intro p inst r; cases inst <;> rfl
  have h_dec : ∀ (c : Bool) (inst : Decidable (c = true)),
      @decide (c = true) inst = c := by
    intro c inst; cases inst with
    | isTrue h => exact h.symm
    | isFalse h => exact (Bool.eq_false_iff.mpr h).symm
  dsimp only [is_known_tls_extension, Id.run, bind, pure, Pure.pure]
  simp only [h_step]
  simp only [h_dec, Bool.or_false]
  dsimp only [TLS_EXT_SERVER_NAME, TLS_EXT_MAX_FRAGMENT_LENGTH, TLS_EXT_STATUS_REQUEST,
    TLS_EXT_SUPPORTED_GROUPS, TLS_EXT_EC_POINT_FORMATS, TLS_EXT_SIGNATURE_ALGORITHMS,
    TLS_EXT_USE_SRTP, TLS_EXT_HEARTBEAT, TLS_EXT_ALPN, TLS_EXT_SIGNED_CERTIFICATE_TIMESTAMP,
    TLS_EXT_CLIENT_CERTIFICATE_TYPE, TLS_EXT_SERVER_CERTIFICATE_TYPE, TLS_EXT_PADDING,
    TLS_EXT_EXTENDED_MASTER_SECRET, TLS_EXT_COMPRESS_CERTIFICATE, TLS_EXT_SESSION_TICKET,
    TLS_EXT_PRE_SHARED_KEY, TLS_EXT_EARLY_DATA, TLS_EXT_SUPPORTED_VERSIONS,
    TLS_EXT_COOKIE, TLS_EXT_PSK_KEY_EXCHANGE_MODES, TLS_EXT_CERTIFICATE_AUTHORITIES,
    TLS_EXT_OID_FILTERS, TLS_EXT_POST_HANDSHAKE_AUTH, TLS_EXT_SIGNATURE_ALGORITHMS_CERT,
    TLS_EXT_KEY_SHARE, TLS_EXT_QUIC_TRANSPORT_PARAMETERS, TLS_EXT_ECH_OUTER_EXTENSIONS,
    EXT_ENCRYPTED_CLIENT_HELLO, TLS_EXT_RENEGOTIATION_INFO]
  simp only [Bool.or_assoc]

private theorem ite_true_bool (p : Prop) [Decidable p] (r : Bool) :
    (if p then true else r) = true ↔ p ∨ r = true := by
  by_cases hp : p <;> simp [hp]

/-- Every permitted extension across CertReq, SH, HRR, EE, and forbidden CH is a known TLS extension. -/
theorem permitted_extensions_are_known (ext : UInt16) :
    (is_permitted_cert_req_extension ext = true → is_known_tls_extension ext = true) ∧
    (is_permitted_sh_extension ext = true → is_known_tls_extension ext = true) ∧
    (is_permitted_hrr_extension ext = true → is_known_tls_extension ext = true) ∧
    (is_permitted_ee_extension ext = true → is_known_tls_extension ext = true) ∧
    (is_forbidden_ch_extension ext = true → is_known_tls_extension ext = true) := by
  simp only [is_known_tls_extension_eq]
  refine ⟨?_, ?_, ?_, ?_, ?_⟩
  · intro h
    simp only [is_permitted_cert_req_extension, TLS_EXT_STATUS_REQUEST,
      TLS_EXT_SIGNATURE_ALGORITHMS, TLS_EXT_SIGNED_CERTIFICATE_TIMESTAMP,
      TLS_EXT_COMPRESS_CERTIFICATE, TLS_EXT_CERTIFICATE_AUTHORITIES,
      TLS_EXT_OID_FILTERS, TLS_EXT_SIGNATURE_ALGORITHMS_CERT, Id.run, pure, Pure.pure,
      ite_true_bool, beq_iff_eq, Bool.false_eq_true, or_false] at h
    rcases h with rfl | rfl | rfl | rfl | rfl | rfl | rfl <;> decide
  · intro h
    simp only [is_permitted_sh_extension, TLS_EXT_KEY_SHARE,
      TLS_EXT_PRE_SHARED_KEY, TLS_EXT_SUPPORTED_VERSIONS, Id.run, pure, Pure.pure,
      ite_true_bool, beq_iff_eq, Bool.false_eq_true, or_false] at h
    rcases h with rfl | rfl | rfl <;> decide
  · intro h
    simp only [is_permitted_hrr_extension, TLS_EXT_KEY_SHARE,
      TLS_EXT_COOKIE, TLS_EXT_SUPPORTED_VERSIONS, EXT_ENCRYPTED_CLIENT_HELLO,
      Id.run, pure, Pure.pure, ite_true_bool, beq_iff_eq, Bool.false_eq_true, or_false] at h
    rcases h with rfl | rfl | rfl | rfl <;> decide
  · intro h
    simp only [is_permitted_ee_extension, TLS_EXT_SERVER_NAME, TLS_EXT_MAX_FRAGMENT_LENGTH,
      TLS_EXT_SUPPORTED_GROUPS, TLS_EXT_USE_SRTP, TLS_EXT_HEARTBEAT, TLS_EXT_ALPN,
      TLS_EXT_CLIENT_CERTIFICATE_TYPE, TLS_EXT_SERVER_CERTIFICATE_TYPE, TLS_EXT_EARLY_DATA,
      TLS_EXT_QUIC_TRANSPORT_PARAMETERS, EXT_ENCRYPTED_CLIENT_HELLO,
      Id.run, pure, Pure.pure, ite_true_bool, beq_iff_eq, Bool.false_eq_true, or_false] at h
    rcases h with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl <;> decide
  · intro h
    simp only [is_forbidden_ch_extension, TLS_EXT_OID_FILTERS,
      TLS_EXT_ECH_OUTER_EXTENSIONS, Id.run, pure, Pure.pure, Bool.or_eq_true, beq_iff_eq] at h
    rcases h with rfl | rfl <;> decide

/-- No extension is simultaneously permitted in `ServerHello` and `CertificateRequest`. -/
theorem sh_cert_req_disjoint (ext : UInt16) :
    ¬ (is_permitted_sh_extension ext = true ∧ is_permitted_cert_req_extension ext = true) := by
  intro ⟨hsh, hcr⟩
  simp only [is_permitted_sh_extension, TLS_EXT_KEY_SHARE, TLS_EXT_PRE_SHARED_KEY,
    TLS_EXT_SUPPORTED_VERSIONS, Id.run, pure, Pure.pure,
    ite_true_bool, beq_iff_eq, Bool.false_eq_true, or_false] at hsh
  rcases hsh with rfl | rfl | rfl <;> exact absurd hcr (by decide)

/-- RFC 8446 Appendix B.4: exact characterization of supported TLS 1.3 cipher suites. -/
theorem supported_cipher_suite_iff (cs : UInt16) :
    is_supported_tls13_cipher_suite cs = true ↔
      (cs = 0x1301 ∨ cs = 0x1302 ∨ cs = 0x1303) := by
  have c1 : (0x1301 : UInt16).toNat = 0x1301 := rfl
  have c2 : (0x1302 : UInt16).toNat = 0x1302 := rfl
  have c3 : (0x1303 : UInt16).toNat = 0x1303 := rfl
  simp only [is_supported_tls13_cipher_suite, TLS_CIPHER_AES_128_GCM_SHA256,
    TLS_CIPHER_CHACHA20_POLY1305_SHA256, Id.run, pure, Pure.pure,
    Bool.and_eq_true, decide_eq_true_eq, UInt16.le_iff_toNat_le, ← UInt16.toNat_inj, c1, c2, c3]
  omega

/-- Cipher suite key length is nonzero iff the suite is supported, and always in `{0, 16, 32}`. -/
theorem cipher_suite_key_len_spec (cs : UInt16) :
    (tls13_cipher_suite_key_len cs ≠ 0 ↔ is_supported_tls13_cipher_suite cs = true) ∧
    (tls13_cipher_suite_key_len cs = 0 ∨
     tls13_cipher_suite_key_len cs = 16 ∨
     tls13_cipher_suite_key_len cs = 32) := by
  rw [supported_cipher_suite_iff]
  by_cases h1 : cs = 0x1301
  · subst h1; decide
  by_cases h2 : cs = 0x1302
  · subst h2; decide
  by_cases h3 : cs = 0x1303
  · subst h3; decide
  have hkl : tls13_cipher_suite_key_len cs = 0 := by
    simp only [tls13_cipher_suite_key_len, TLS_CIPHER_AES_128_GCM_SHA256,
      TLS_CIPHER_AES_256_GCM_SHA384, TLS_CIPHER_CHACHA20_POLY1305_SHA256,
      Id.run, pure, Pure.pure, beq_false_of_ne h1, beq_false_of_ne h2, beq_false_of_ne h3,
      Bool.false_eq_true, ↓reduceIte]
  simp [hkl, h1, h2, h3]

/-- Cipher suite HKDF hash length is nonzero iff the suite is supported, and always in `{0, 32, 48}`. -/
theorem cipher_suite_hash_len_spec (cs : UInt16) :
    (tls13_cipher_suite_hash_len cs ≠ 0 ↔ is_supported_tls13_cipher_suite cs = true) ∧
    (tls13_cipher_suite_hash_len cs = 0 ∨
     tls13_cipher_suite_hash_len cs = 32 ∨
     tls13_cipher_suite_hash_len cs = 48) := by
  rw [supported_cipher_suite_iff]
  by_cases h1 : cs = 0x1301
  · subst h1; decide
  by_cases h2 : cs = 0x1302
  · subst h2; decide
  by_cases h3 : cs = 0x1303
  · subst h3; decide
  have hhl : tls13_cipher_suite_hash_len cs = 0 := by
    simp only [tls13_cipher_suite_hash_len, TLS_CIPHER_AES_128_GCM_SHA256,
      TLS_CIPHER_AES_256_GCM_SHA384, TLS_CIPHER_CHACHA20_POLY1305_SHA256,
      Id.run, pure, Pure.pure, beq_false_of_ne h1, beq_false_of_ne h2, beq_false_of_ne h3,
      Bool.false_eq_true, ↓reduceIte]
  simp [hhl, h1, h2, h3]

/-- RFC 8879 §3: valid certificate compression algorithms are exactly zlib(1), brotli(2), zstd(3). -/
theorem valid_compression_algorithm_iff (algo : UInt16) :
    is_valid_compression_algorithm algo = true ↔ (algo = 1 ∨ algo = 2 ∨ algo = 3) := by
  simp only [is_valid_compression_algorithm, CERT_COMPRESSION_BROTLI,
    CERT_COMPRESSION_ZSTD, CERT_COMPRESSION_ZLIB, Id.run, pure, Pure.pure,
    Bool.or_eq_true, beq_iff_eq]
  constructor
  · rintro ((h | h) | h)
    · exact Or.inr (Or.inl h)
    · exact Or.inr (Or.inr h)
    · exact Or.inl h
  · rintro (h | h | h)
    · exact Or.inr h
    · exact Or.inl (Or.inl h)
    · exact Or.inl (Or.inr h)

/-- RFC 8446 §4: exact `Nat` characterization of `is_within_decompression_ratio`. -/
theorem decompression_ratio_spec (u c : UInt32) :
    is_within_decompression_ratio u c = true ↔
      (0 < c.toNat ∧ 0 < u.toNat ∧ u.toNat ≤ 65536 ∧ u.toNat ≤ c.toNat * 1024) := by
  have hbv : ∀ (ub cb : BitVec 32),
      ((cb > 0#32 && ub > 0#32 && ub ≤ 65536#32) = true ∧
        ((ub >>> 10) < cb ∨ ((ub >>> 10) = cb ∧ (ub &&& 0x3FF#32) = 0#32))) ↔
      (0 < cb.toNat ∧ 0 < ub.toNat ∧ ub.toNat ≤ 65536 ∧ ub.toNat ≤ cb.toNat * 1024) := by
    intro ub cb
    have hq : (ub >>> 10).toNat = ub.toNat / 1024 := by
      rw [BitVec.toNat_ushiftRight, Nat.shiftRight_eq_div_pow]
    have hr : (ub &&& 0x3FF#32).toNat = ub.toNat % 1024 := by
      rw [BitVec.toNat_and]; change ub.toNat &&& (2 ^ 10 - 1) = ub.toNat % 1024
      rw [Nat.and_two_pow_sub_one_eq_mod]
    simp only [Bool.and_eq_true, decide_eq_true_eq, BitVec.lt_def, BitVec.le_def,
      BitVec.toNat_ofNat, ← BitVec.toNat_inj]
    rw [hq, hr]
    constructor
    · rintro ⟨⟨⟨hc, hu⟩, hle⟩, hcmp⟩
      refine ⟨by omega, by omega, by omega, ?_⟩
      rcases hcmp with hlt | ⟨heq, hz⟩ <;> omega
    · rintro ⟨hc, hu, hle, hmul⟩
      refine ⟨⟨⟨by omega, by omega⟩, by omega⟩, ?_⟩
      by_cases hlt : ub.toNat / 1024 < cb.toNat
      · exact Or.inl hlt
      · exact Or.inr ⟨by omega, by omega⟩
  unfold is_within_decompression_ratio
  dsimp only [MAX_UNCOMPRESSED_CERT_SIZE, Id.run, pure, Pure.pure]
  simp only [shr_u32_nat_eq, show UInt32.ofNat (10 % 32) = 10 from rfl]
  by_cases hcond : ((c > 0 && u > 0) && u ≤ 65536) = true
  · have hcond_p : (c > 0 ∧ u > 0) ∧ u ≤ 65536 := by
      simp only [Bool.and_eq_true, decide_eq_true_eq] at hcond; exact hcond
    rw [if_neg (by
      intro hneg
      rw [Bool.not_eq_true', Bool.and_eq_false_iff, Bool.and_eq_false_iff] at hneg
      rcases hneg with (hc | hu) | hle
      · exact of_decide_eq_false hc hcond_p.1.1
      · exact of_decide_eq_false hu hcond_p.1.2
      · exact of_decide_eq_false hle hcond_p.2)]
    have hc' : (c.toBitVec > 0#32 && u.toBitVec > 0#32 && u.toBitVec ≤ 65536#32) = true := by
      simp only [Bool.and_eq_true, decide_eq_true_eq] at hcond ⊢
      exact ⟨⟨UInt32.lt_iff_toBitVec_lt.mp hcond.1.1, UInt32.lt_iff_toBitVec_lt.mp hcond.1.2⟩,
        UInt32.le_iff_toBitVec_le.mp hcond.2⟩
    by_cases hlt : u >>> (10 : UInt32) < c
    · rw [if_pos hlt]
      exact ⟨fun _ => (hbv u.toBitVec c.toBitVec).mp ⟨hc', Or.inl hlt⟩, fun _ => rfl⟩
    · rw [if_neg hlt]
      have hcmp := hbv u.toBitVec c.toBitVec
      constructor
      · intro heq
        simp only [Bool.and_eq_true, beq_iff_eq] at heq
        exact hcmp.mp ⟨hc', Or.inr ⟨congrArg UInt32.toBitVec heq.1, congrArg UInt32.toBitVec heq.2⟩⟩
      · intro hr
        rcases (hcmp.mpr hr).2 with hlt' | ⟨heq, hz⟩
        · exact absurd hlt' hlt
        · simp only [Bool.and_eq_true, beq_iff_eq]
          exact ⟨UInt32.toBitVec_inj.mp heq, UInt32.toBitVec_inj.mp hz⟩
  · rw [if_pos (by
      rw [Bool.not_eq_true', Bool.and_eq_false_iff, Bool.and_eq_false_iff]
      simp only [Bool.and_eq_true, decide_eq_true_eq, not_and] at hcond
      by_cases hc0 : c > 0
      · by_cases hu0 : u > 0
        · exact Or.inr (decide_eq_false (hcond ⟨hc0, hu0⟩))
        · exact Or.inl (Or.inr (decide_eq_false hu0))
      · exact Or.inl (Or.inl (decide_eq_false hc0)))]
    simp only [Bool.false_eq_true, false_iff]
    intro hr
    have hc' := ((hbv u.toBitVec c.toBitVec).mpr hr).1
    apply hcond
    simp only [Bool.and_eq_true, decide_eq_true_eq] at hc' ⊢
    exact ⟨⟨UInt32.lt_iff_toBitVec_lt.mpr hc'.1.1, UInt32.lt_iff_toBitVec_lt.mpr hc'.1.2⟩,
      UInt32.le_iff_toBitVec_le.mpr hc'.2⟩

/-- Bomb defense: `is_within_decompression_ratio` rejects zero sizes and outputs above 64 KiB. -/
theorem decompression_ratio_rejects_bomb (u c : UInt32)
    (h : c = 0 ∨ u = 0 ∨ 65536 < u) :
    is_within_decompression_ratio u c = false := by
  cases h_eval : is_within_decompression_ratio u c
  · rfl
  · rw [decompression_ratio_spec] at h_eval
    rcases h with rfl | rfl | hgt
    · exact absurd h_eval.1 (by decide)
    · exact absurd h_eval.2.1 (by decide)
    · have : 65536 < u.toNat := hgt
      omega

/-- Every X25519 hybrid PQ group is classified as a post-quantum group. -/
theorem x25519_pq_subset_pq (g : UInt16) (h : is_x25519_pq_group g = true) :
    is_post_quantum_group g = true := by
  simp only [is_x25519_pq_group, Id.run, pure, Pure.pure, Bool.or_eq_true, beq_iff_eq] at h
  rcases h with rfl | rfl <;> decide

/-- RFC 8446 §4.4.3: legacy schemes (`hi ≤ 0x03`) and PKCS#1/anon/DSA below `0x0800` are forbidden. -/
theorem forbidden_tls13_sig_scheme_spec (s : UInt16) :
    is_forbidden_tls13_sig_scheme s = true ↔
      ((s >>> 8) ≤ 0x03 ∨ ((s >>> 8) < 0x08 ∧
        ((s &&& 0xFF) = 0x00 ∨ (s &&& 0xFF) = 0x01 ∨ (s &&& 0xFF) = 0x02))) := by
  have hs : s.toNat < 65536 := s.toBitVec.isLt
  have hhi16 : (s >>> (8 : UInt16)).toNat = s.toNat / 256 := by
    rw [UInt16.toNat_shiftRight, show (8 : UInt16).toNat % 16 = 8 from rfl,
      Nat.shiftRight_eq_div_pow]
  have hlo16 : (s &&& (0xFF : UInt16)).toNat = s.toNat % 256 := by
    rw [UInt16.toNat_and, show (0xFF : UInt16).toNat = 2 ^ 8 - 1 from rfl,
      Nat.and_two_pow_sub_one_eq_mod]
  have hhi8 : (UInt8.ofBitVec ((s >>> (8 : UInt16)).toBitVec.setWidth 8)).toNat = s.toNat / 256 := by
    change ((s >>> (8 : UInt16)).toBitVec.setWidth 8).toNat = s.toNat / 256
    rw [BitVec.toNat_setWidth]
    change (s >>> (8 : UInt16)).toNat % 256 = s.toNat / 256
    rw [hhi16, Nat.mod_eq_of_lt (by omega)]
  have hlo8 : (UInt8.ofBitVec ((s &&& (0xFF : UInt16)).toBitVec.setWidth 8)).toNat = s.toNat % 256 := by
    change ((s &&& (0xFF : UInt16)).toBitVec.setWidth 8).toNat = s.toNat % 256
    rw [BitVec.toNat_setWidth]
    change (s &&& (0xFF : UInt16)).toNat % 256 = s.toNat % 256
    rw [hlo16, Nat.mod_eq_of_lt (Nat.mod_lt _ (by decide))]
  have c0_8 : (0x00 : UInt8).toNat = 0 := rfl
  have c1_8 : (0x01 : UInt8).toNat = 1 := rfl
  have c2_8 : (0x02 : UInt8).toNat = 2 := rfl
  have c3_8 : (0x03 : UInt8).toNat = 3 := rfl
  have c8_8 : (0x08 : UInt8).toNat = 8 := rfl
  have c0_16 : (0x00 : UInt16).toNat = 0 := rfl
  have c1_16 : (0x01 : UInt16).toNat = 1 := rfl
  have c2_16 : (0x02 : UInt16).toNat = 2 := rfl
  have c3_16 : (0x03 : UInt16).toNat = 3 := rfl
  have c8_16 : (0x08 : UInt16).toNat = 8 := rfl
  unfold is_forbidden_tls13_sig_scheme
  simp only [shr_u16_nat_eq, cast_u16_u8_eq, show UInt16.ofNat (8 % 16) = 8 from rfl,
    Id.run, pure, Pure.pure]
  repeat' split
  all_goals
    simp only [Bool.false_eq_true, false_iff, true_iff, Bool.and_eq_true, Bool.or_eq_true,
      decide_eq_true_eq, beq_iff_eq, UInt8.le_iff_toNat_le, UInt8.lt_iff_toNat_lt,
      UInt16.le_iff_toNat_le, UInt16.lt_iff_toNat_lt, ← UInt8.toNat_inj, ← UInt16.toNat_inj,
      hhi16, hlo16, hhi8, hlo8, c0_8, c1_8, c2_8, c3_8, c8_8, c0_16, c1_16, c2_16, c3_16, c8_16] at *
    omega

private theorem slice_oid_self (a : Array UInt8) (h : a.size < 2 ^ 63) :
    Hiss.slice a 0 (Hiss.len a) = .ok a := by
  exact slice_zero_len a h

/-- RFC 8446 §4.4.2.4: `is_forbidden_cert_signature_algorithm` never aborts and matches exactly the 7 weak OIDs. -/
theorem forbidden_cert_sig_alg_iff (oid : Array UInt8) :
    is_forbidden_cert_signature_algorithm oid =
      .ok (oid == OID_SIG_MD5_RSA || oid == OID_SIG_MD5_RSA_OIW || oid == OID_SIG_MD2_RSA ||
           oid == OID_SIG_MD4_RSA || oid == OID_SIG_SHA1_RSA || oid == OID_SIG_SHA1_ECDSA ||
           oid == OID_SIG_SHA1_DSA) := by
  unfold is_forbidden_cert_signature_algorithm
  rw [slice_oid_self OID_SIG_MD5_RSA (by decide),
      slice_oid_self OID_SIG_MD5_RSA_OIW (by decide),
      slice_oid_self OID_SIG_MD2_RSA (by decide),
      slice_oid_self OID_SIG_MD4_RSA (by decide),
      slice_oid_self OID_SIG_SHA1_RSA (by decide),
      slice_oid_self OID_SIG_SHA1_ECDSA (by decide),
      slice_oid_self OID_SIG_SHA1_DSA (by decide)]
  dsimp only [bind, Except.bind, pure, Except.pure, Res]
  cases h1 : (oid == OID_SIG_MD5_RSA)
  · simp only [↓reduceIte, Bool.false_or, Bool.false_eq_true]
    cases h2 : (oid == OID_SIG_MD5_RSA_OIW)
    · simp only [↓reduceIte, Bool.false_or, Bool.false_eq_true]
      cases h3 : (oid == OID_SIG_MD2_RSA)
      · simp only [↓reduceIte, Bool.false_or, Bool.false_eq_true]
        cases h4 : (oid == OID_SIG_MD4_RSA)
        · simp only [↓reduceIte, Bool.false_or, Bool.false_eq_true]
          cases h5 : (oid == OID_SIG_SHA1_RSA)
          · simp only [↓reduceIte, Bool.false_or, Bool.false_eq_true]
            cases h6 : (oid == OID_SIG_SHA1_ECDSA)
            · simp only [↓reduceIte, Bool.false_or, Bool.false_eq_true]
            · simp only [↓reduceIte, Bool.true_or, Bool.false_eq_true]
          · simp only [↓reduceIte, Bool.true_or, Bool.false_eq_true]
        · simp only [↓reduceIte, Bool.true_or, Bool.false_eq_true]
      · simp only [↓reduceIte, Bool.true_or, Bool.false_eq_true]
    · simp only [↓reduceIte, Bool.true_or, Bool.false_eq_true]
  · simp only [↓reduceIte, Bool.true_or, Bool.false_eq_true]

/-- RFC 8701 §2: GREASE values are exactly `0x?A?A` with matching upper and lower bytes (`16` values). -/
theorem is_grease_u16_spec (val : UInt16) :
    is_grease_u16 val = true ↔
      (val &&& 0x0F0F = 0x0A0A ∧ (val >>> 8) = (val &&& 0x00FF)) := by
  simp only [is_grease_u16, shr_u16_nat_eq, show UInt16.ofNat (8 % 16) = 8 from rfl,
    Id.run, pure, Pure.pure, Bool.and_eq_true, beq_iff_eq]

/-- RFC 8701 §2: no GREASE value collides with any known TLS extension, supported cipher suite, or PQ group. -/
theorem grease_disjoint_from_protocol_ids (val : UInt16) (h : is_grease_u16 val = true) :
    is_known_tls_extension val = false ∧
    is_supported_tls13_cipher_suite val = false ∧
    is_post_quantum_group val = false := by
  obtain ⟨hmask, heq⟩ := (is_grease_u16_spec val).mp h
  have hv_lt : val.toNat < 65536 := val.toBitVec.isLt
  have hhi_lo : val.toNat / 256 = val.toNat % 256 := by
    have h1 := congrArg UInt16.toNat heq
    rw [UInt16.toNat_shiftRight, show (8 : UInt16).toNat % 16 = 8 from rfl,
      Nat.shiftRight_eq_div_pow, UInt16.toNat_and,
      show (0x00FF : UInt16).toNat = 2 ^ 8 - 1 from rfl, Nat.and_two_pow_sub_one_eq_mod] at h1
    exact h1
  have hmod16 : (val.toNat % 256) % 16 = 10 := by
    have h1 := congrArg (fun x : UInt16 => x.toNat % 16) hmask
    have hand16 : (val &&& 0x0F0F).toNat % 16 = val.toNat % 16 := by
      rw [UInt16.toNat_and]
      apply Nat.eq_of_testBit_eq; intro i
      rw [show (16 : Nat) = 2 ^ 4 from rfl, Nat.testBit_mod_two_pow, Nat.testBit_mod_two_pow,
        Nat.testBit_and]
      by_cases hi : i < 4
      · have hm : (0x0F0F : Nat).testBit i = true := by
          have : ∀ k : Fin 4, (0x0F0F : Nat).testBit k.val = true := by decide
          exact this ⟨i, hi⟩
        rw [show (0x0F0F : UInt16).toNat = 0x0F0F from rfl]
        simp [hi, hm]
      · simp [hi]
    rw [hand16] at h1
    have hc : (0x0A0A : UInt16).toNat % 16 = 10 := by decide
    rw [hc] at h1; omega
  have hval_eq : val = UInt16.ofNat (257 * ((val.toNat % 256 / 16) * 16 + 10)) := by
    apply UInt16.eq_of_toBitVec_eq; apply BitVec.eq_of_toNat_eq
    change val.toNat = (257 * ((val.toNat % 256 / 16) * 16 + 10)) % 65536
    have hb : val.toNat % 256 < 256 := Nat.mod_lt _ (by decide)
    rw [Nat.mod_eq_of_lt (by omega)]
    omega
  have hall : ∀ k : Fin 16,
      let v := UInt16.ofNat (257 * (k.val * 16 + 10))
      (is_known_tls_extension v == false &&
       is_supported_tls13_cipher_suite v == false &&
       is_post_quantum_group v == false) = true := by decide
  have hk := hall ⟨(val.toNat % 256) / 16, by have := Nat.mod_lt val.toNat (by decide : 0 < 256); omega⟩
  rw [← hval_eq] at hk
  simp only [Bool.and_eq_true, beq_iff_eq] at hk
  exact ⟨hk.1.1, hk.1.2, hk.2⟩

end WingProofs.RfcTlsProps
