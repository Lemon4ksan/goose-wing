-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

-- Formal proofs over `WingModels.RfcH3Quic`, `WingModels.RfcH2`,
-- `WingModels.RfcTls`, `WingModels.WireBudget`, `WingModels.WireH1`,
-- and `WingModels.WireHpack`. Pure kernel proofs.
import WingModels.RfcH3Quic
import WingModels.RfcH2
import WingModels.RfcTls
import WingModels.WireBudget
import WingModels.WireH1
import WingModels.WireHpack

namespace WingVerify.RfcWire

open Hiss
open WingModels.RfcH3Quic
open WingModels.RfcH2
open WingModels.RfcTls
open WingModels.WireBudget

-- ---- RFC 9000 / 9114: QUIC varint & HTTP/3 frame filters -------------------

-- RFC 9000 Appendix A.1 sample variable-length integer vectors
#guard decode_varint #[0xC2, 0x19, 0x7C, 0x5E, 0xFF, 0x14, 0xE8, 0x8C] 0 == .ok (151288809941952652, 8, true)
#guard decode_varint #[0x9D, 0x7F, 0x3E, 0x7D] 0 == .ok (494878333, 4, true)
#guard decode_varint #[0x7B, 0xBD] 0 == .ok (15293, 2, true)
#guard decode_varint #[0x25] 0 == .ok (37, 1, true)
#guard decode_varint #[0x40] 0 == .ok (0, 0, false)

theorem quic_varint_len_valid_values (b : UInt8) :
    quic_varint_len b = 1 ∨ quic_varint_len b = 2 ∨
    quic_varint_len b = 4 ∨ quic_varint_len b = 8 := by
  have hsh : ∀ x : UInt8, Hiss.shr x 6 = x >>> 6 := by
    intro x
    apply UInt8.eq_of_toBitVec_eq
    change BitVec.ofInt 8 (Int.fdiv (x.toNat : Int) ((64 : Nat) : Int)) = x.toBitVec >>> 6
    have hf : Int.fdiv (x.toNat : Int) ((64 : Nat) : Int) = ((x.toNat / 64 : Nat) : Int) := by
      cases hx : x.toNat <;> simp [Int.fdiv]
    rw [hf, BitVec.ofInt_natCast]
    apply BitVec.eq_of_toNat_eq
    have hx : x.toNat < 2 ^ 8 := x.toBitVec.isLt
    simp [BitVec.toNat_ofNat, BitVec.toNat_ushiftRight, Nat.shiftRight_eq_div_pow,
      Nat.mod_eq_of_lt (by omega : x.toNat / 64 < 256)]
  have hshl : ∀ t : UInt8, t.toNat < 4 → Hiss.shl (1 : UInt8) t = (1 : UInt8) <<< t := by
    intro t ht
    apply UInt8.eq_of_toBitVec_eq
    have hpow_lt : 2 ^ t.toNat < 256 := by
      have : 2 ^ t.toNat < 2 ^ 8 := Nat.pow_lt_pow_right (by omega) (by omega)
      omega
    have hval : (Hiss.shl (1 : UInt8) t).toNat = 2 ^ t.toNat := by
      change (BitVec.ofInt 8 ((1 : Int) * ((2 ^ (Int.emod (t.toNat : Int) (8 : Int)).toNat : Nat) : Int))).toNat = _
      have he : (Int.emod (t.toNat : Int) (8 : Int)).toNat = t.toNat := by
        rw [show (t.toNat : Int).emod (8 : Int) = ((t.toNat % 8 : Nat) : Int) from rfl,
          Nat.mod_eq_of_lt (by omega)]; rfl
      rw [he, Int.one_mul, BitVec.ofInt_natCast, BitVec.toNat_ofNat, Nat.mod_eq_of_lt hpow_lt]
    apply BitVec.eq_of_toNat_eq
    change (Hiss.shl (1 : UInt8) t).toNat = ((1 : UInt8) <<< t).toNat
    rw [hval, UInt8.toNat_shiftLeft, show (1 : UInt8).toNat = 1 from rfl,
      Nat.mod_eq_of_lt (by omega : t.toNat < 8), Nat.shiftLeft_eq, Nat.one_mul,
      Nat.mod_eq_of_lt hpow_lt]
  unfold quic_varint_len
  dsimp only [Id.run, pure, Pure.pure]
  rw [hsh]
  have ht : ((b >>> 6) &&& 0x03).toNat < 4 := by
    change (b >>> 6).toNat &&& 3 < 4
    rw [Nat.and_two_pow_sub_one_eq_mod _ 2]
    exact Nat.mod_lt _ (by omega)
  rw [hshl _ ht]
  have hcases : (b >>> 6) &&& 0x03 = 0 ∨ (b >>> 6) &&& 0x03 = 1 ∨
      (b >>> 6) &&& 0x03 = 2 ∨ (b >>> 6) &&& 0x03 = 3 := by
    have : ∀ x : UInt8, x.toNat < 4 → x = 0 ∨ x = 1 ∨ x = 2 ∨ x = 3 := by
      intro x hx
      have h03 : x.toNat = 0 ∨ x.toNat = 1 ∨ x.toNat = 2 ∨ x.toNat = 3 := by omega
      rcases h03 with h | h | h | h
      · exact Or.inl (UInt8.eq_of_toBitVec_eq (BitVec.eq_of_toNat_eq h))
      · exact Or.inr (Or.inl (UInt8.eq_of_toBitVec_eq (BitVec.eq_of_toNat_eq h)))
      · exact Or.inr (Or.inr (Or.inl (UInt8.eq_of_toBitVec_eq (BitVec.eq_of_toNat_eq h))))
      · exact Or.inr (Or.inr (Or.inr (UInt8.eq_of_toBitVec_eq (BitVec.eq_of_toNat_eq h))))
    exact this _ ht
  rcases hcases with h | h | h | h <;> rw [h] <;> decide

theorem is_h3_grease_frame_total_and_bounds (ft : UInt64) :
    (ft < 0x21 ∨ ft > QUIC_VARINT_MAX → is_h3_grease_frame ft = .ok false) ∧
    (0x21 ≤ ft ∧ ft ≤ QUIC_VARINT_MAX →
      is_h3_grease_frame ft = .ok (decide ((ft.toNat - 0x21) % 0x1F = 0))) := by
  constructor
  · intro h
    unfold is_h3_grease_frame
    have hcond : ¬((ft >= 0x21) && (ft <= QUIC_VARINT_MAX)) = true := by
      simp only [Bool.and_eq_true, decide_eq_true_eq]
      intro ⟨h1, h2⟩
      rcases h with hlt | hgt
      · exact absurd hlt (UInt64.not_lt.mpr h1)
      · exact absurd hgt (UInt64.not_lt.mpr h2)
    simp [hcond, pure, Except.pure]
  · intro ⟨h1, h2⟩
    have hcond : ((ft >= 0x21) && (ft <= QUIC_VARINT_MAX)) = true := by
      simp only [Bool.and_eq_true, decide_eq_true_eq]; exact ⟨h1, h2⟩
    have hsub : (ft - 0x21).toNat = ft.toNat - 0x21 := by
      rw [UInt64.toNat_sub_of_le ft 0x21 h1]; rfl
    have hmod : Hiss.emod (ft - 0x21) 0x1F =
        .ok (UInt64.ofNat ((ft.toNat - 0x21) % 0x1F)) := by
      unfold Hiss.emod
      simp only [goose_int_toInt_u64]
      change Except.ok (UInt64.ofBitVec (BitVec.ofInt 64
        (((ft - 0x21).toNat : Int).emod (0x1F : Nat)))) = _
      rw [hsub]
      apply congrArg Except.ok
      apply UInt64.eq_of_toBitVec_eq
      change BitVec.ofInt 64 (((ft.toNat - 0x21) % 0x1F : Nat) : Int) =
        BitVec.ofNat 64 ((ft.toNat - 0x21) % 0x1F)
      rw [BitVec.ofInt_natCast]
    unfold is_h3_grease_frame
    simp only [hcond, Bool.not_true, Bool.false_eq_true, ↓reduceIte, hmod,
      bind, Except.bind, pure, Except.pure]
    congr 1
    have hlt_pow : (ft.toNat - 0x21) % 0x1F < 2 ^ 64 := by
      have : (ft.toNat - 0x21) % 0x1F < 0x1F := Nat.mod_lt _ (by omega)
      omega
    by_cases hz : (ft.toNat - 0x21) % 0x1F = 0
    · simp [hz]
    · have hne0 : UInt64.ofNat ((ft.toNat - 0x21) % 0x1F) ≠ 0 := by
        intro heq
        have ht := congrArg UInt64.toNat heq
        change ((ft.toNat - 0x21) % 0x1F) % 2 ^ 64 = 0 at ht
        rw [Nat.mod_eq_of_lt hlt_pow] at ht
        exact hz ht
      simp [hz, hne0]

theorem h3_streams_reject_h2_reserved (ft : UInt64)
    (h : is_h2_reserved_frame_in_h3 ft = true) :
    is_allowed_on_control_stream ft = false ∧
    is_allowed_on_request_stream ft = false ∧
    is_h3_grease_frame ft = .ok false := by
  have hlt : ft < 0x21 := by
    unfold is_h2_reserved_frame_in_h3 at h
    dsimp only [Id.run, pure, Pure.pure] at h
    simp only [Bool.or_eq_true, beq_iff_eq] at h
    rcases h with ((rfl | rfl) | rfl) | rfl <;> decide
  refine ⟨?_, ?_, (is_h3_grease_frame_total_and_bounds ft).1 (Or.inl hlt)⟩
  · simp [is_allowed_on_control_stream, h, Id.run, pure, Pure.pure]
  · simp [is_allowed_on_request_stream, h, Id.run, pure, Pure.pure]

theorem h3_control_rejects_request_only_frames :
    is_allowed_on_control_stream H3_FRAME_DATA = false ∧
    is_allowed_on_control_stream H3_FRAME_HEADERS = false ∧
    is_allowed_on_control_stream H3_FRAME_PUSH_PROMISE = false := by
  decide

theorem h3_request_rejects_control_only_frames :
    is_allowed_on_request_stream H3_FRAME_SETTINGS = false ∧
    is_allowed_on_request_stream H3_FRAME_GOAWAY = false ∧
    is_allowed_on_request_stream H3_FRAME_CANCEL_PUSH = false ∧
    is_allowed_on_request_stream H3_FRAME_MAX_PUSH_ID = false ∧
    is_allowed_on_request_stream H3_FRAME_ORIGIN = false ∧
    is_allowed_on_request_stream H3_FRAME_PRIORITY_UPDATE_REQUEST = false ∧
    is_allowed_on_request_stream H3_FRAME_PRIORITY_UPDATE_PUSH = false := by
  decide

theorem h3_reserved_settings_exact (id : UInt64) :
    is_h2_reserved_setting_in_h3 id = true ↔
      id = 0x00 ∨ id = 0x02 ∨ id = 0x03 ∨ id = 0x04 ∨ id = 0x05 := by
  unfold is_h2_reserved_setting_in_h3
  dsimp only [Id.run, pure, Pure.pure]
  simp only [Bool.or_eq_true, beq_iff_eq, or_assoc]

theorem decode_varint_oob (src : Array UInt8) (off : UInt64)
    (h : off ≥ Hiss.cast (Hiss.len src)) :
    decode_varint src off = .ok (0, off, false) := by
  unfold decode_varint
  have hle : (Hiss.len src).toUInt64 ≤ off := by
    have h1 : Hiss.cast (Hiss.len src) ≤ off := h
    rw [cast_i64_u64_eq] at h1
    exact h1
  simp only [cast_i64_u64_eq, pure, Except.pure]
  rw [ite_eq_left (by simpa [UInt64.not_lt] using hle)]

-- ---- RFC 9113: HTTP/2 stream association and GOAWAY ------------------------

theorem validate_stream_id_ignores_reserved_bit (sid : UInt32) (ft : UInt8) :
    validate_stream_id_association (sid ||| 0x80000000) ft =
      validate_stream_id_association sid ft := by
  unfold validate_stream_id_association H2_MAX_STREAM_ID
  dsimp only [Id.run, pure, Pure.pure]
  have hm : ((sid ||| 0x80000000) &&& 0x7FFFFFFF) = (sid &&& 0x7FFFFFFF) := by
    apply UInt32.eq_of_toBitVec_eq; apply BitVec.eq_of_getLsbD_eq; intro i hi
    simp only [UInt32.toBitVec_and, UInt32.toBitVec_or, BitVec.getLsbD_and, BitVec.getLsbD_or]
    have hbit : (UInt32.toBitVec 2147483648).getLsbD i = false ∨
        (UInt32.toBitVec 2147483647).getLsbD i = false := by
      by_cases h31 : i = 31
      · subst h31; right; decide
      · left
        have hlt : i < 31 := by omega
        change (2 ^ 31 : Nat).testBit i = false
        rw [Nat.testBit_two_pow]; exact decide_eq_false (by omega)
    rcases hbit with hb | hb <;> rw [hb] <;> simp
  rw [hm]

theorem validate_stream_id_zero_rejects_stream_frames (ft : UInt8)
    (h : ft = H2_FRAME_DATA ∨ ft = H2_FRAME_HEADERS ∨ ft = H2_FRAME_PRIORITY ∨
         ft = H2_FRAME_RST_STREAM ∨ ft = H2_FRAME_CONTINUATION ∨ ft = H2_FRAME_PUSH_PROMISE) :
    validate_stream_id_association 0 ft = H2_ERR_PROTOCOL_ERROR := by
  rcases h with rfl | rfl | rfl | rfl | rfl | rfl <;> decide

theorem validate_stream_id_nonzero_rejects_conn_frames (sid : UInt32) (ft : UInt8)
    (hsid : (sid &&& H2_MAX_STREAM_ID) ≠ 0)
    (h : ft = H2_FRAME_SETTINGS ∨ ft = H2_FRAME_PING ∨
         ft = H2_FRAME_GOAWAY ∨ ft = H2_FRAME_PRIORITY_UPDATE) :
    validate_stream_id_association sid ft = H2_ERR_PROTOCOL_ERROR := by
  unfold validate_stream_id_association
  dsimp only [Id.run, pure, Pure.pure]
  simp only [beq_iff_eq, hsid, ↓reduceIte]
  rcases h with rfl | rfl | rfl | rfl <;> simp

theorem validate_goaway_ignores_reserved_bit (sid : UInt32) (client : Bool) :
    validate_goaway_last_stream_id (sid ||| 0x80000000) client =
      validate_goaway_last_stream_id sid client := by
  unfold validate_goaway_last_stream_id H2_MAX_STREAM_ID
  dsimp only [Id.run, pure, Pure.pure]
  have hm : ((sid ||| 0x80000000) &&& 0x7FFFFFFF) = (sid &&& 0x7FFFFFFF) := by
    apply UInt32.eq_of_toBitVec_eq; apply BitVec.eq_of_getLsbD_eq; intro i hi
    simp only [UInt32.toBitVec_and, UInt32.toBitVec_or, BitVec.getLsbD_and, BitVec.getLsbD_or]
    have hbit : (UInt32.toBitVec 2147483648).getLsbD i = false ∨
        (UInt32.toBitVec 2147483647).getLsbD i = false := by
      by_cases h31 : i = 31
      · subst h31; right; decide
      · left
        have hlt : i < 31 := by omega
        change (2 ^ 31 : Nat).testBit i = false
        rw [Nat.testBit_two_pow]; exact decide_eq_false (by omega)
    rcases hbit with hb | hb <;> rw [hb] <;> simp
  rw [hm]

theorem validate_goaway_zero_and_max (client : Bool) :
    validate_goaway_last_stream_id 0 client = true ∧
    validate_goaway_last_stream_id H2_MAX_STREAM_ID client = true := by
  cases client <;> decide

theorem validate_goaway_parity (sid : UInt32)
    (h0 : (sid &&& H2_MAX_STREAM_ID) ≠ 0)
    (hmax : (sid &&& H2_MAX_STREAM_ID) ≠ H2_MAX_STREAM_ID) :
    validate_goaway_last_stream_id sid true = ((sid &&& 1) == 0) ∧
    validate_goaway_last_stream_id sid false = ((sid &&& 1) != 0) := by
  have hb : ((sid &&& H2_MAX_STREAM_ID) &&& 1) = (sid &&& 1) := by
    unfold H2_MAX_STREAM_ID
    apply UInt32.eq_of_toBitVec_eq; apply BitVec.eq_of_getLsbD_eq; intro i hi
    simp only [UInt32.toBitVec_and, BitVec.getLsbD_and]
    by_cases h0i : i = 0
    · subst h0i; simp
    · simp [h0i]
  simp [validate_goaway_last_stream_id, h0, hmax, hb, Id.run, pure, Pure.pure]

-- ---- RFC 8446 / 8701 / 8879 / 10024: TLS wire validators -------------------

theorem tls_forbidden_cert_req_disjoint (e : UInt16)
    (h : is_permitted_cert_req_extension e = true) :
    is_forbidden_cert_req_extension e = false := by
  simp [is_forbidden_cert_req_extension, h, Id.run, pure, Pure.pure]

theorem tls_forbidden_ee_disjoint (e : UInt16)
    (h : is_permitted_ee_extension e = true) :
    is_forbidden_ee_extension e = false := by
  simp [is_forbidden_ee_extension, h, Id.run, pure, Pure.pure]

theorem tls_forbidden_nst_allows_early_data :
    is_forbidden_nst_extension TLS_EXT_EARLY_DATA = false := by
  decide

theorem tls_supported_cipher_matches_key_len (cs : UInt16) :
    is_supported_tls13_cipher_suite cs = true ↔ tls13_cipher_suite_key_len cs ≠ 0 := by
  unfold is_supported_tls13_cipher_suite tls13_cipher_suite_key_len
    TLS_CIPHER_AES_128_GCM_SHA256 TLS_CIPHER_AES_256_GCM_SHA384
    TLS_CIPHER_CHACHA20_POLY1305_SHA256
  dsimp only [Id.run, pure, Pure.pure]
  by_cases h1 : cs = 0x1301
  · subst h1; decide
  · by_cases h2 : cs = 0x1302
    · subst h2; decide
    · by_cases h3 : cs = 0x1303
      · subst h3; decide
      · simp only [Bool.and_eq_true, decide_eq_true_eq, h1, h2, h3, beq_iff_eq, ↓reduceIte,
          ne_eq, not_true_eq_false, iff_false, not_and]
        intro hge hle
        have hge' : 0x1301 ≤ cs.toNat := UInt16.le_iff_toNat_le.mp hge
        have hle' : cs.toNat ≤ 0x1303 := UInt16.le_iff_toNat_le.mp hle
        have h1' : cs.toNat ≠ 0x1301 := fun h => h1 (UInt16.eq_of_toBitVec_eq (BitVec.eq_of_toNat_eq h))
        have h2' : cs.toNat ≠ 0x1302 := fun h => h2 (UInt16.eq_of_toBitVec_eq (BitVec.eq_of_toNat_eq h))
        have h3' : cs.toNat ≠ 0x1303 := fun h => h3 (UInt16.eq_of_toBitVec_eq (BitVec.eq_of_toNat_eq h))
        omega

theorem tls_supported_cipher_matches_hash_len (cs : UInt16) :
    is_supported_tls13_cipher_suite cs = true ↔ tls13_cipher_suite_hash_len cs ≠ 0 := by
  unfold is_supported_tls13_cipher_suite tls13_cipher_suite_hash_len
    TLS_CIPHER_AES_128_GCM_SHA256 TLS_CIPHER_AES_256_GCM_SHA384
    TLS_CIPHER_CHACHA20_POLY1305_SHA256
  dsimp only [Id.run, pure, Pure.pure]
  by_cases h1 : cs = 0x1301
  · subst h1; decide
  · by_cases h2 : cs = 0x1302
    · subst h2; decide
    · by_cases h3 : cs = 0x1303
      · subst h3; decide
      · simp only [Bool.and_eq_true, decide_eq_true_eq, h1, h2, h3, beq_iff_eq, ↓reduceIte,
          ne_eq, not_true_eq_false, iff_false, not_and]
        intro hge hle
        have hge' : 0x1301 ≤ cs.toNat := UInt16.le_iff_toNat_le.mp hge
        have hle' : cs.toNat ≤ 0x1303 := UInt16.le_iff_toNat_le.mp hle
        have h1' : cs.toNat ≠ 0x1301 := fun h => h1 (UInt16.eq_of_toBitVec_eq (BitVec.eq_of_toNat_eq h))
        have h2' : cs.toNat ≠ 0x1302 := fun h => h2 (UInt16.eq_of_toBitVec_eq (BitVec.eq_of_toNat_eq h))
        have h3' : cs.toNat ≠ 0x1303 := fun h => h3 (UInt16.eq_of_toBitVec_eq (BitVec.eq_of_toNat_eq h))
        omega

theorem tls_x25519_pq_subset (g : UInt16)
    (h : is_x25519_pq_group g = true) :
    is_post_quantum_group g = true := by
  unfold is_x25519_pq_group is_post_quantum_group at *
  dsimp only [Id.run, pure, Pure.pure] at *
  simp only [Bool.or_eq_true, beq_iff_eq] at *
  rcases h with h1 | h2
  · exact Or.inl (Or.inl (Or.inr h1))
  · exact Or.inr h2

theorem tls_decompression_ratio_bounds (u c : UInt32)
    (h : is_within_decompression_ratio u c = true) :
    c > 0 ∧ u > 0 ∧ u ≤ MAX_UNCOMPRESSED_CERT_SIZE ∧ u.toNat ≤ 1024 * c.toNat := by
  have hc10 : UInt32.ofNat (10 % 32) = 10 := rfl
  unfold is_within_decompression_ratio at h
  dsimp only [Id.run, pure, Pure.pure] at h
  simp only [shr_u32_nat_eq, hc10] at h
  have hcheck : c > 0 ∧ u > 0 ∧ u ≤ MAX_UNCOMPRESSED_CERT_SIZE := by
    by_cases hpre : (((c > 0) && (u > 0)) && (u <= MAX_UNCOMPRESSED_CERT_SIZE)) = true
    · simp only [Bool.and_eq_true, decide_eq_true_eq] at hpre
      exact ⟨hpre.1.1, hpre.1.2, hpre.2⟩
    · simp [hpre] at h
  refine ⟨hcheck.1, hcheck.2.1, hcheck.2.2, ?_⟩
  have hpre : (((c > 0) && (u > 0)) && (u <= MAX_UNCOMPRESSED_CERT_SIZE)) = true := by
    simp only [Bool.and_eq_true, decide_eq_true_eq]; exact ⟨⟨hcheck.1, hcheck.2.1⟩, hcheck.2.2⟩
  simp only [hpre, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at h
  have hdiv : (u >>> (10 : UInt32)).toNat = u.toNat / 1024 := by
    rw [UInt32.toNat_shiftRight]
    simp [Nat.shiftRight_eq_div_pow]
  have hrem : (u &&& 0x3FF).toNat = u.toNat % 1024 := by
    change u.toNat &&& 1023 = u.toNat % 1024
    exact Nat.and_two_pow_sub_one_eq_mod u.toNat 10
  split at h
  · rename_i hlt
    have hlt_n := UInt32.lt_iff_toNat_lt.mp hlt
    rw [hdiv] at hlt_n
    omega
  · simp only [Bool.and_eq_true, beq_iff_eq] at h
    have heq_n := congrArg UInt32.toNat h.1
    have hrem_n := congrArg UInt32.toNat h.2
    rw [hdiv] at heq_n
    rw [hrem, show (0 : UInt32).toNat = 0 from rfl] at hrem_n
    omega

theorem tls_sig_scheme_rejects_legacy (sig : UInt16)
    (h : sig = 0x0101 ∨ sig = 0x0201 ∨ sig = 0x0203 ∨
         sig = 0x0401 ∨ sig = 0x0501 ∨ sig = 0x0601) :
    is_forbidden_tls13_sig_scheme sig = true := by
  rcases h with rfl | rfl | rfl | rfl | rfl | rfl <;> decide

theorem tls_grease_u16_pattern (v : UInt16)
    (h : is_grease_u16 v = true) :
    (v &&& 0x0F0F) = 0x0A0A := by
  unfold is_grease_u16 at h
  dsimp only [Id.run, pure, Pure.pure] at h
  simp only [Bool.and_eq_true, beq_iff_eq] at h
  exact h.1

-- ---- wire/budget.goose: ingress RAM envelope invariants --------------------

theorem all_protocol_budgets_within_envelope :
    is_budget_within_envelope h1_connection_ram_budget 262144 = true ∧
    is_budget_within_envelope h2_connection_ram_budget 2097152 = true ∧
    is_budget_within_envelope h3_connection_ram_budget 4194304 = true ∧
    is_budget_within_envelope tls_connection_ram_budget 131072 = true ∧
    is_budget_within_envelope dns_packet_ram_budget 16384 = true := by
  decide

theorem budget_within_envelope_implies_bounds (b : IngressRamBudget) (cap : UInt64)
    (h : is_budget_within_envelope b cap = true) :
    b.per_request_bytes > 0 ∧
    b.per_request_bytes ≤ b.per_connection_bytes ∧
    b.per_connection_bytes ≤ cap ∧
    b.max_frame_or_record_len > 0 ∧
    b.max_payload_bytes > 0 ∧
    b.max_concurrent_streams ≥ 1 := by
  unfold is_budget_within_envelope at h
  dsimp only [Id.run, pure, Pure.pure] at h
  by_cases h1 : b.per_request_bytes > 0
  · by_cases h2 : b.per_connection_bytes ≥ b.per_request_bytes
    · by_cases h3 : b.per_connection_bytes ≤ cap
      · simp only [h1, h2, h3, decide_true, Bool.and_self, Bool.not_true,
          Bool.false_eq_true, ↓reduceIte, Bool.and_eq_true, decide_eq_true_eq] at h
        exact ⟨h1, h2, h3, h.1.1, h.1.2, h.2⟩
      · simp [h1, h2, h3] at h
    · simp [h1, h2] at h
  · simp [h1] at h

theorem budget_envelope_monotone (b : IngressRamBudget) (cap1 cap2 : UInt64)
    (hle : cap1 ≤ cap2) (h : is_budget_within_envelope b cap1 = true) :
    is_budget_within_envelope b cap2 = true := by
  obtain ⟨h1, h2, h3, h4, h5, h6⟩ := budget_within_envelope_implies_bounds b cap1 h
  have hc2 : b.per_connection_bytes ≤ cap2 := UInt64.le_trans h3 hle
  simp [is_budget_within_envelope, h1, h2, hc2, h4, h5, h6, Id.run, pure, Pure.pure]

theorem budget_envelope_iff (b : IngressRamBudget) (cap : UInt64) :
    is_budget_within_envelope b cap = true ↔
      b.per_request_bytes > 0 ∧
      b.per_request_bytes ≤ b.per_connection_bytes ∧
      b.per_connection_bytes ≤ cap ∧
      b.max_frame_or_record_len > 0 ∧
      b.max_payload_bytes > 0 ∧
      b.max_concurrent_streams ≥ 1 := by
  constructor
  · exact budget_within_envelope_implies_bounds b cap
  · intro ⟨h1, h2, h3, h4, h5, h6⟩
    simp [is_budget_within_envelope, h1, h2, h3, h4, h5, h6, Id.run, pure, Pure.pure]

private theorem array_getElem_eq {α : Type} (a : Array α) {i j : Nat}
    (hi : i < a.size) (hj : j < a.size) (he : i = j) :
    a[i]'hi = a[j]'hj := by
  subst he; rfl

theorem budget_envelope_strict_cap_reject (b : IngressRamBudget) (cap : UInt64)
    (hlt : cap < b.per_connection_bytes) :
    is_budget_within_envelope b cap = false := by
  cases hb : is_budget_within_envelope b cap
  · rfl
  · have hle := (budget_within_envelope_implies_bounds b cap hb).2.2.1
    exact absurd hlt (UInt64.not_lt.mpr hle)

theorem budget_per_protocol_ordering :
    h1_connection_ram_budget.per_connection_bytes < h2_connection_ram_budget.per_connection_bytes ∧
    h2_connection_ram_budget.per_connection_bytes < h3_connection_ram_budget.per_connection_bytes ∧
    tls_connection_ram_budget.max_payload_bytes ≤ h2_connection_ram_budget.max_frame_or_record_len ∧
    h1_connection_ram_budget.max_concurrent_streams = 1 ∧
    h2_connection_ram_budget.max_concurrent_streams = 100 ∧
    h3_connection_ram_budget.max_concurrent_streams = 100 ∧
    dns_packet_ram_budget.max_concurrent_streams = 1 := by
  decide

-- ---- RFC 8446 / 8701 / 8879 / 10024: additional TLS validators -------------

theorem tls_valid_ccs_payload_iff (payload : Array UInt8) (hsz : payload.size < 2 ^ 63) :
    is_valid_ccs_payload payload = .ok (decide (payload = #[0x01])) := by
  unfold is_valid_ccs_payload
  by_cases hlen : payload.size = 1
  · have hlen_i : (Hiss.len payload) = 1 := by simp [Hiss.len, hlen]
    have h0 : 0 < payload.size := by omega
    rw [hlen_i]
    simp only [beq_self_eq_true, ↓reduceIte, get_of_bounds payload 0 (by decide) h0,
      bind, Except.bind, pure, Except.pure, TLS_CCS_DUMMY_PAYLOAD_BYTE]
    congr 1
    apply Bool.eq_iff_iff.mpr
    simp only [beq_iff_eq, decide_eq_true_eq]
    constructor
    · intro hb
      apply Array.ext_getElem?
      intro i
      cases i with
      | zero => simpa [h0] using hb
      | succ k => simp [show ¬(k + 1 < payload.size) by omega]
    · intro hp
      subst hp; rfl
  · have hlen_ne : (Hiss.len payload) ≠ 1 := by
      intro heq
      have hti : (Hiss.len payload).toInt = (1 : Int) := by rw [heq]; rfl
      rw [Hiss.len, int64_toInt_ofNat_lt hsz] at hti; omega
    have hne_arr : payload ≠ #[0x01] := fun hp => by subst hp; exact hlen rfl
    simp [hlen_ne, hne_arr, bind, Except.bind, pure, Except.pure]

private theorem tls_or_chain7 (b0 b1 b2 b3 b4 b5 b6 : Bool) :
    (do
      let _h1 ← if b0 then (pure true : Res Bool) else pure b1
      let _h3 ← if _h1 then pure true else pure b2
      let _h5 ← if _h3 then pure true else pure b3
      let _h7 ← if _h5 then pure true else pure b4
      let _h9 ← if _h7 then pure true else pure b5
      let _h11 ← if _h9 then pure true else pure b6
      pure _h11) =
    Except.ok (b0 || b1 || b2 || b3 || b4 || b5 || b6) := by
  cases b0
  · cases b1
    · cases b2
      · cases b3
        · cases b4
          · cases b5
            · cases b6 <;> rfl
            · rfl
          · rfl
        · rfl
      · rfl
    · rfl
  · rfl

private theorem tls_slice_self_ok (a : Array UInt8) (ha : a.size < 2 ^ 63) :
    Hiss.slice a 0 (Hiss.len a) = .ok a := by
  have hli : (Hiss.len a).toInt = (a.size : Int) := int64_toInt_ofNat_lt ha
  rw [slice_of_bounds a 0 (Hiss.len a) (by decide)
    (by change (0 : Int) ≤ _; omega) (by omega)]
  rw [hli]; simp [Array.extract_eq_self_of_le]

theorem tls_forbidden_cert_sig_alg_total_and_iff (oid : Array UInt8) :
    is_forbidden_cert_signature_algorithm oid =
      .ok (decide (oid = OID_SIG_MD5_RSA ∨ oid = OID_SIG_MD5_RSA_OIW ∨
        oid = OID_SIG_MD2_RSA ∨ oid = OID_SIG_MD4_RSA ∨
        oid = OID_SIG_SHA1_RSA ∨ oid = OID_SIG_SHA1_ECDSA ∨
        oid = OID_SIG_SHA1_DSA)) := by
  have hs0 : Hiss.slice OID_SIG_MD5_RSA 0 (Hiss.len OID_SIG_MD5_RSA) = .ok OID_SIG_MD5_RSA :=
    tls_slice_self_ok OID_SIG_MD5_RSA (by simp [OID_SIG_MD5_RSA])
  have hs1 : Hiss.slice OID_SIG_MD5_RSA_OIW 0 (Hiss.len OID_SIG_MD5_RSA_OIW) =
      .ok OID_SIG_MD5_RSA_OIW :=
    tls_slice_self_ok OID_SIG_MD5_RSA_OIW (by simp [OID_SIG_MD5_RSA_OIW])
  have hs2 : Hiss.slice OID_SIG_MD2_RSA 0 (Hiss.len OID_SIG_MD2_RSA) = .ok OID_SIG_MD2_RSA :=
    tls_slice_self_ok OID_SIG_MD2_RSA (by simp [OID_SIG_MD2_RSA])
  have hs3 : Hiss.slice OID_SIG_MD4_RSA 0 (Hiss.len OID_SIG_MD4_RSA) = .ok OID_SIG_MD4_RSA :=
    tls_slice_self_ok OID_SIG_MD4_RSA (by simp [OID_SIG_MD4_RSA])
  have hs4 : Hiss.slice OID_SIG_SHA1_RSA 0 (Hiss.len OID_SIG_SHA1_RSA) = .ok OID_SIG_SHA1_RSA :=
    tls_slice_self_ok OID_SIG_SHA1_RSA (by simp [OID_SIG_SHA1_RSA])
  have hs5 : Hiss.slice OID_SIG_SHA1_ECDSA 0 (Hiss.len OID_SIG_SHA1_ECDSA) =
      .ok OID_SIG_SHA1_ECDSA :=
    tls_slice_self_ok OID_SIG_SHA1_ECDSA (by simp [OID_SIG_SHA1_ECDSA])
  have hs6 : Hiss.slice OID_SIG_SHA1_DSA 0 (Hiss.len OID_SIG_SHA1_DSA) = .ok OID_SIG_SHA1_DSA :=
    tls_slice_self_ok OID_SIG_SHA1_DSA (by simp [OID_SIG_SHA1_DSA])
  have hrun := tls_or_chain7 (oid == OID_SIG_MD5_RSA) (oid == OID_SIG_MD5_RSA_OIW)
    (oid == OID_SIG_MD2_RSA) (oid == OID_SIG_MD4_RSA) (oid == OID_SIG_SHA1_RSA)
    (oid == OID_SIG_SHA1_ECDSA) (oid == OID_SIG_SHA1_DSA)
  have hres :
      (oid == OID_SIG_MD5_RSA || oid == OID_SIG_MD5_RSA_OIW || oid == OID_SIG_MD2_RSA ||
        oid == OID_SIG_MD4_RSA || oid == OID_SIG_SHA1_RSA || oid == OID_SIG_SHA1_ECDSA ||
        oid == OID_SIG_SHA1_DSA) =
      decide (oid = OID_SIG_MD5_RSA ∨ oid = OID_SIG_MD5_RSA_OIW ∨
        oid = OID_SIG_MD2_RSA ∨ oid = OID_SIG_MD4_RSA ∨
        oid = OID_SIG_SHA1_RSA ∨ oid = OID_SIG_SHA1_ECDSA ∨
        oid = OID_SIG_SHA1_DSA) := by
    apply Bool.eq_iff_iff.mpr
    simp only [Bool.or_eq_true, beq_iff_eq, decide_eq_true_eq, or_assoc]
  rw [hres] at hrun
  unfold is_forbidden_cert_signature_algorithm
  simp only [hs0, hs1, hs2, hs3, hs4, hs5, hs6]
  exact hrun

theorem tls_forbidden_cert_sig_alg_rejects_weak :
    is_forbidden_cert_signature_algorithm OID_SIG_MD5_RSA = .ok true ∧
    is_forbidden_cert_signature_algorithm OID_SIG_MD5_RSA_OIW = .ok true ∧
    is_forbidden_cert_signature_algorithm OID_SIG_MD2_RSA = .ok true ∧
    is_forbidden_cert_signature_algorithm OID_SIG_MD4_RSA = .ok true ∧
    is_forbidden_cert_signature_algorithm OID_SIG_SHA1_RSA = .ok true ∧
    is_forbidden_cert_signature_algorithm OID_SIG_SHA1_ECDSA = .ok true ∧
    is_forbidden_cert_signature_algorithm OID_SIG_SHA1_DSA = .ok true := by
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_, ?_⟩ <;>
    simp [tls_forbidden_cert_sig_alg_total_and_iff]

theorem tls_forbidden_ch_extension_iff (e : UInt16) :
    is_forbidden_ch_extension e = true ↔
      e = TLS_EXT_OID_FILTERS ∨ e = TLS_EXT_ECH_OUTER_EXTENSIONS := by
  unfold is_forbidden_ch_extension
  dsimp only [Id.run, pure, Pure.pure]
  simp only [Bool.or_eq_true, beq_iff_eq]

theorem tls_supported_cipher_iff_range (cs : UInt16) :
    is_supported_tls13_cipher_suite cs = true ↔
      TLS_CIPHER_AES_128_GCM_SHA256 ≤ cs ∧ cs ≤ TLS_CIPHER_CHACHA20_POLY1305_SHA256 := by
  unfold is_supported_tls13_cipher_suite
  dsimp only [Id.run, pure, Pure.pure]
  simp only [Bool.and_eq_true, decide_eq_true_eq]

theorem tls_valid_compression_algo_iff (algo : UInt16) :
    is_valid_compression_algorithm algo = true ↔
      algo = CERT_COMPRESSION_BROTLI ∨ algo = CERT_COMPRESSION_ZSTD ∨
      algo = CERT_COMPRESSION_ZLIB := by
  unfold is_valid_compression_algorithm
  dsimp only [Id.run, pure, Pure.pure]
  simp only [Bool.or_eq_true, beq_iff_eq, or_assoc]

theorem tls_post_quantum_group_iff (g : UInt16) :
    is_post_quantum_group g = true ↔
      g = GROUP_SECP256R1_MLKEM768 ∨ g = GROUP_X25519_MLKEM768 ∨
      g = GROUP_SECP384R1_MLKEM1024 ∨ g = GROUP_X25519_KYBER768_DRAFT00 := by
  unfold is_post_quantum_group
  dsimp only [Id.run, pure, Pure.pure]
  simp only [Bool.or_eq_true, beq_iff_eq, or_assoc]

theorem tls_sig_scheme_allows_standard_tls13 :
    is_forbidden_tls13_sig_scheme 0x0403 = false ∧
    is_forbidden_tls13_sig_scheme 0x0503 = false ∧
    is_forbidden_tls13_sig_scheme 0x0804 = false ∧
    is_forbidden_tls13_sig_scheme 0x0805 = false ∧
    is_forbidden_tls13_sig_scheme 0x0807 = false := by
  decide

theorem tls_grease_not_supported_cipher (v : UInt16) (h : is_grease_u16 v = true) :
    is_supported_tls13_cipher_suite v = false := by
  have hp := tls_grease_u16_pattern v h
  cases hb : is_supported_tls13_cipher_suite v
  · rfl
  · obtain ⟨hlo, hhi⟩ := (tls_supported_cipher_iff_range v).mp hb
    have hlo' : 0x1301 ≤ v.toNat := UInt16.le_iff_toNat_le.mp hlo
    have hhi' : v.toNat ≤ 0x1303 := UInt16.le_iff_toNat_le.mp hhi
    have hv1 : v = 0x1301 ∨ v = 0x1302 ∨ v = 0x1303 := by
      have : v.toNat = 0x1301 ∨ v.toNat = 0x1302 ∨ v.toNat = 0x1303 := by omega
      rcases this with hn | hn | hn
      · exact Or.inl (UInt16.eq_of_toBitVec_eq (BitVec.eq_of_toNat_eq hn))
      · exact Or.inr (Or.inl (UInt16.eq_of_toBitVec_eq (BitVec.eq_of_toNat_eq hn)))
      · exact Or.inr (Or.inr (UInt16.eq_of_toBitVec_eq (BitVec.eq_of_toNat_eq hn)))
    rcases hv1 with rfl | rfl | rfl <;> exact absurd hp (by decide)

theorem tls_grease_not_pq_group (v : UInt16) (h : is_grease_u16 v = true) :
    is_post_quantum_group v = false := by
  have hp := tls_grease_u16_pattern v h
  cases hb : is_post_quantum_group v
  · rfl
  · rcases (tls_post_quantum_group_iff v).mp hb with rfl | rfl | rfl | rfl <;>
      exact absurd hp (by decide)

theorem tls_permitted_sh_subset_known (e : UInt16) (h : is_permitted_sh_extension e = true) :
    is_known_tls_extension e = true := by
  unfold is_permitted_sh_extension at h
  dsimp only [Id.run, pure, Pure.pure] at h
  split at h
  · rename_i h1; rw [beq_iff_eq.mp h1]; decide
  · split at h
    · rename_i h2; rw [beq_iff_eq.mp h2]; decide
    · split at h
      · rename_i h3; rw [beq_iff_eq.mp h3]; decide
      · cases h

theorem tls_permitted_hrr_subset_known (e : UInt16) (h : is_permitted_hrr_extension e = true) :
    is_known_tls_extension e = true := by
  unfold is_permitted_hrr_extension at h
  dsimp only [Id.run, pure, Pure.pure] at h
  split at h
  · rename_i h1; rw [beq_iff_eq.mp h1]; decide
  · split at h
    · rename_i h2; rw [beq_iff_eq.mp h2]; decide
    · split at h
      · rename_i h3; rw [beq_iff_eq.mp h3]; decide
      · split at h
        · rename_i h4; rw [beq_iff_eq.mp h4]; decide
        · cases h

-- ---- RFC 9000 Section 16: QUIC varint cursor bounds ------------------------

theorem decode_varint_cursor_oob (src : Array UInt8) (pos : Int64)
    (h : pos < 0 ∨ pos ≥ Hiss.len src) :
    decode_varint_cursor src pos = .ok (0, false, pos) := by
  unfold decode_varint_cursor
  have hcond : ¬((pos >= 0) && (pos < Hiss.len src)) = true := by
    simp only [Bool.and_eq_true, decide_eq_true_eq]
    intro ⟨h0, h1⟩
    rcases h with hn | hg
    · exact absurd hn (Int64.not_lt.mpr h0)
    · exact absurd h1 (Int64.not_lt.mpr hg)
  simp [hcond, pure, Except.pure]

theorem varint_read_2_bound (src : Array UInt8) (idx : Int64) (first : UInt8)
    (h0 : 0 ≤ idx.toInt) (hhi : idx.toInt ≤ (src.size : Int)) (hsz : src.size < 2 ^ 63) :
    ∃ v, varint_read_2 src idx first = .ok v ∧ v.toNat < 2 ^ 14 := by
  have hli : (Hiss.len src).toInt = (src.size : Int) := int64_toInt_ofNat_lt hsz
  have hpre : ((idx < 0) || (idx > Hiss.len src)) = false := by
    simp only [Bool.or_eq_false_iff, decide_eq_false_iff_not]
    exact ⟨fun h => absurd (Int64.lt_iff_toInt_lt.mp h) (by change ¬(idx.toInt < 0); omega),
      fun h => absurd (Int64.lt_iff_toInt_lt.mp h) (by omega)⟩
  have hclamp : idx.toNatClampNeg = idx.toInt.toNat := by
    rw [Int64.toNatClampNeg]
  have hsl : Hiss.slice src idx (Hiss.len src) = .ok (src.extract idx.toInt.toNat src.size) := by
    rw [slice_of_bounds src idx (Hiss.len src) h0 (by omega) (by omega)]
    simp [hli]
  let tail := src.extract idx.toInt.toNat src.size
  have htail_eq : src.extract idx.toNatClampNeg src.size = tail := by
    change src.extract idx.toNatClampNeg src.size = src.extract idx.toInt.toNat src.size
    rw [hclamp]
  unfold varint_read_2
  simp only [hpre, Bool.false_eq_true, ↓reduceIte, hsl, bind, Except.bind, pure, Except.pure]
  by_cases ht : tail.size < 2
  · have ht_lt : Hiss.len tail < 2 := by
      apply Int64.lt_iff_toInt_lt.mpr
      show (Int64.ofNat tail.size).toInt < (2 : Int)
      have : tail.size ≤ src.size := by simp [tail]
      rw [int64_toInt_ofNat_lt (by omega)]; omega
    refine ⟨0, ?_, by decide⟩
    change (if Hiss.len (src.extract idx.toNatClampNeg src.size) < 2 then Except.ok 0 else _) = _
    rw [htail_eq, ite_eq_left ht_lt]
  · have hge2 : 2 ≤ tail.size := by omega
    have hts : tail.size ≤ src.size := by simp [tail]
    have ht_nlt : ¬(Hiss.len tail < 2) := by
      intro hlt
      have := Int64.lt_iff_toInt_lt.mp hlt
      rw [Hiss.len, int64_toInt_ofNat_lt (by omega)] at this
      have h2i : (2 : Int64).toInt = 2 := rfl
      change (tail.size : Int) < 2 at this; omega
    have hg1 : Hiss.get tail 1 = .ok (tail[1]'(by omega)) :=
      get_of_bounds tail 1 (by decide) (by change 1 < tail.size; omega)
    let hi : UInt64 := Hiss.cast (first &&& 0x3F)
    let b1 : UInt64 := Hiss.cast (tail[1]'(by omega))
    refine ⟨(Hiss.shl hi 8) ||| b1, ?_, ?_⟩
    · change (if Hiss.len (src.extract idx.toNatClampNeg src.size) < 2 then Except.ok 0 else _) = _
      rw [htail_eq, ite_eq_right ht_nlt, hg1]
    · have hhi_n : hi.toNat < 64 := by
        show (Hiss.cast (first &&& 0x3F) : UInt64).toNat < 64
        rw [cast_u8_u64_eq]
        change ((first &&& 0x3F).toBitVec.setWidth 64).toNat < 64
        rw [BitVec.toNat_setWidth, Nat.mod_eq_of_lt (by have := (first &&& 0x3F).toBitVec.isLt; omega)]
        change first.toNat &&& 63 < 64
        rw [Nat.and_two_pow_sub_one_eq_mod _ 6]; exact Nat.mod_lt _ (by omega)
      have hb1_n : b1.toNat < 256 := by
        show (Hiss.cast (tail[1]'(by omega)) : UInt64).toNat < 256
        rw [cast_u8_u64_eq]
        change ((tail[1]'(by omega)).toBitVec.setWidth 64).toNat < 256
        rw [BitVec.toNat_setWidth, Nat.mod_eq_of_lt (by have := (tail[1]'(by omega)).toBitVec.isLt; omega)]
        exact (tail[1]'(by omega)).toBitVec.isLt
      have hsh_lt : (Hiss.shl hi 8).toNat < 2 ^ 14 := by
        rw [shl_u64_nat_eq, show UInt64.ofNat (8 % 64) = 8 from rfl,
          UInt64.toNat_shiftLeft, show (8 : UInt64).toNat = 8 from rfl,
          Nat.mod_eq_of_lt (by omega : 8 < 64), Nat.shiftLeft_eq,
          Nat.mod_eq_of_lt (by omega)]
        omega
      rw [UInt64.toNat_or]
      exact Nat.or_lt_two_pow hsh_lt (by omega)

-- ---- WireH1: RFC 9112 request-target, Host, reason-phrase & bare CR/LF -----

theorem h1_request_target_empty : WingModels.WireH1.is_valid_h1_request_target #[] = false := by
  decide

private theorem bool_forIn_all_iff {α : Type} (xs : List α) (p : α → Bool) :
    (Id.run do
      for x in xs do
        if !(p x) then return false
      return true) = true ↔ ∀ x ∈ xs, p x = true := by
  induction xs with
  | nil => simp [Id.run, List.forIn_nil, bind, pure, Pure.pure]
  | cons x xs ih =>
    cases hp : p x
    · simp only [Id.run, List.forIn_cons, hp, Bool.not_false, ↓reduceIte,
        bind, pure, Pure.pure, Bool.false_eq_true, false_iff]
      intro hall
      have := hall x List.mem_cons_self
      rw [hp] at this; cases this
    · have hlhs :
          (Id.run do
            for y in x :: xs do
              if !(p y) then return false
            return true) =
          (Id.run do
            for y in xs do
              if !(p y) then return false
            return true) := by
        simp only [Id.run, List.forIn_cons, hp, Bool.not_true, Bool.false_eq_true, ↓reduceIte,
          bind, pure, Pure.pure]
      rw [hlhs, ih]
      constructor
      · intro h a ha
        rcases List.mem_cons.mp ha with rfl | ha'
        · exact hp
        · exact h a ha'
      · intro h a ha; exact h a (List.mem_cons_of_mem _ ha)

theorem h1_request_target_iff (target : Array UInt8) (hsz : target.size < 2 ^ 63) :
    WingModels.WireH1.is_valid_h1_request_target target = true ↔
      target.size > 0 ∧ ∀ b ∈ target, 0x20 < b ∧ b ≠ 0x7F := by
  unfold WingModels.WireH1.is_valid_h1_request_target
  by_cases hne : Hiss.len target > 0
  · have hpos : target.size > 0 := by
      have := Int64.lt_iff_toInt_lt.mp hne
      rw [Hiss.len, int64_toInt_ofNat_lt hsz] at this
      change (0 : Int) < (target.size : Int) at this; omega
    have hcond : (!(decide (Hiss.len target > 0))) = false := by simp [hne]
    simp only [Id.run, hne, decide_true, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
    rw [← Array.forIn_toList (m := Id)]
    have hiff := bool_forIn_all_iff target.toList (fun b => (b > 0x20) && (b != 0x7F))
    change (Id.run do
      for b in target.toList do
        if !((b > 0x20) && (b != 0x7F)) then return false
      return true) = true ↔ _
    rw [hiff]
    constructor
    · intro hall; refine ⟨hpos, fun b hb => ?_⟩
      have := hall b (by simpa using hb)
      simp only [Bool.and_eq_true, decide_eq_true_eq, bne_iff_ne] at this; exact this
    · intro ⟨_, hall⟩ b hb
      simp only [Bool.and_eq_true, decide_eq_true_eq, bne_iff_ne]
      exact hall b (by simpa using hb)
  · have h0 : ¬(target.size > 0) := by
      intro hpos
      have hlen_gt : Hiss.len target > 0 := by
        apply Int64.lt_iff_toInt_lt.mpr
        rw [Hiss.len, int64_toInt_ofNat_lt hsz]
        change (0 : Int) < (target.size : Int); omega
      exact hne hlen_gt
    simp [Id.run, hne, h0, pure, Pure.pure]

theorem h1_host_value_iff (host : Array UInt8) :
    WingModels.WireH1.is_valid_h1_host_value host = true ↔
      ∀ b ∈ host,
        0x20 < b ∧ b < 0x7F ∧
        b ≠ 47 ∧ b ≠ 63 ∧ b ≠ 35 ∧ b ≠ 92 ∧ b ≠ 64 ∧ b ≠ 44 ∧ b ≠ 59 ∧
        b ≠ 61 ∧ b ≠ 34 ∧ b ≠ 60 ∧ b ≠ 62 ∧ b ≠ 123 ∧ b ≠ 125 ∧ b ≠ 124 ∧
        b ≠ 94 ∧ b ≠ 96 := by
  let pred : UInt8 → Bool := fun b =>
    (((((((((((((((((b > 0x20) && (b < 0x7F)) && (b != 47)) && (b != 63)) && (b != 35)) &&
      (b != 92)) && (b != 64)) && (b != 44)) && (b != 59)) && (b != 61)) && (b != 34)) &&
      (b != 60)) && (b != 62)) && (b != 123)) && (b != 125)) && (b != 124)) && (b != 94)) && (b != 96)
  unfold WingModels.WireH1.is_valid_h1_host_value
  simp only [Id.run]
  rw [← Array.forIn_toList (m := Id)]
  have hiff := bool_forIn_all_iff host.toList pred
  change (Id.run do
    for b in host.toList do
      if !(pred b) then return false
    return true) = true ↔ _
  rw [hiff]
  constructor
  · intro hall b hb
    have h := hall b (by simpa using hb)
    simp only [pred, Bool.and_eq_true, decide_eq_true_eq, bne_iff_ne] at h
    exact ⟨h.1.1.1.1.1.1.1.1.1.1.1.1.1.1.1.1.1, h.1.1.1.1.1.1.1.1.1.1.1.1.1.1.1.1.2,
      h.1.1.1.1.1.1.1.1.1.1.1.1.1.1.1.2, h.1.1.1.1.1.1.1.1.1.1.1.1.1.1.2,
      h.1.1.1.1.1.1.1.1.1.1.1.1.1.2, h.1.1.1.1.1.1.1.1.1.1.1.1.2,
      h.1.1.1.1.1.1.1.1.1.1.1.2, h.1.1.1.1.1.1.1.1.1.1.2,
      h.1.1.1.1.1.1.1.1.1.2, h.1.1.1.1.1.1.1.1.2,
      h.1.1.1.1.1.1.1.2, h.1.1.1.1.1.1.2,
      h.1.1.1.1.1.2, h.1.1.1.1.2,
      h.1.1.1.2, h.1.1.2, h.1.2, h.2⟩
  · intro hall b hb
    have h := hall b (by simpa using hb)
    simp only [pred, Bool.and_eq_true, decide_eq_true_eq, bne_iff_ne]
    exact ⟨⟨⟨⟨⟨⟨⟨⟨⟨⟨⟨⟨⟨⟨⟨⟨⟨h.1, h.2.1⟩, h.2.2.1⟩, h.2.2.2.1⟩, h.2.2.2.2.1⟩, h.2.2.2.2.2.1⟩,
      h.2.2.2.2.2.2.1⟩, h.2.2.2.2.2.2.2.1⟩, h.2.2.2.2.2.2.2.2.1⟩, h.2.2.2.2.2.2.2.2.2.1⟩,
      h.2.2.2.2.2.2.2.2.2.2.1⟩, h.2.2.2.2.2.2.2.2.2.2.2.1⟩, h.2.2.2.2.2.2.2.2.2.2.2.2.1⟩,
      h.2.2.2.2.2.2.2.2.2.2.2.2.2.1⟩, h.2.2.2.2.2.2.2.2.2.2.2.2.2.2.1⟩,
      h.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.1⟩, h.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.1⟩,
      h.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2⟩

theorem h1_reason_phrase_iff (reason : Array UInt8) :
    WingModels.WireH1.is_valid_h1_reason_phrase reason = true ↔
      ∀ b ∈ reason, (0x20 ≤ b ∧ b ≤ 0x7E) ∨ 0x80 ≤ b ∨ b = 9 := by
  let pred : UInt8 → Bool := fun b => ((b >= 0x20) && (b <= 0x7E)) || (b >= 0x80) || (b == 9)
  unfold WingModels.WireH1.is_valid_h1_reason_phrase
  simp only [Id.run]
  rw [← Array.forIn_toList (m := Id)]
  have hiff := bool_forIn_all_iff reason.toList pred
  change (Id.run do
    for b in reason.toList do
      if !(pred b) then return false
    return true) = true ↔ _
  rw [hiff]
  constructor
  · intro hall b hb
    have h := hall b (by simpa using hb)
    simp only [pred, Bool.or_eq_true, Bool.and_eq_true, decide_eq_true_eq, beq_iff_eq] at h
    rcases h with (h1 | h2) | h3
    · exact Or.inl h1
    · exact Or.inr (Or.inl h2)
    · exact Or.inr (Or.inr h3)
  · intro hall b hb
    have h := hall b (by simpa using hb)
    simp only [pred, Bool.or_eq_true, Bool.and_eq_true, decide_eq_true_eq, beq_iff_eq]
    rcases h with h1 | h2 | h3
    · exact Or.inl (Or.inl h1)
    · exact Or.inl (Or.inr h2)
    · exact Or.inr h3

private def bareCrLfGo (s : Array UInt8) : List Nat → Res Bool
  | [] => .ok false
  | k :: ks => do
    let i : Int64 := Int64.ofNat k
    let b ← Hiss.get s i
    let c1 ← if b == 13 then do
      if (i + 1) >= (Hiss.len s) then pure true
      else pure ((← Hiss.get s (i + 1)) != 10)
    else pure false
    if c1 then return true
    let c2 ← if b == 10 then do
      if i == 0 then pure true
      else pure ((← Hiss.get s (i - 1)) != 13)
    else pure false
    if c2 then return true
    bareCrLfGo s ks

private theorem bareCrLfGo_spec (s : Array UInt8) (hsz : s.size < 2 ^ 63) (ks : List Nat)
    (hks : ∀ k ∈ ks, k < s.size) :
    ∃ r : Bool, bareCrLfGo s ks = .ok r ∧
      (r = true ↔ ∃ k, ∃ hk : k ∈ ks,
        let hi : k < s.size := hks k hk
        (s[k]'hi = 13 ∧ (k + 1 ≥ s.size ∨ ∃ h1 : k + 1 < s.size, s[k + 1]'h1 ≠ 10)) ∨
        (s[k]'hi = 10 ∧ (k = 0 ∨ ∃ h1 : k - 1 < s.size, s[k - 1]'h1 ≠ 13))) := by
  induction ks with
  | nil =>
    exact ⟨false, rfl, by simp⟩
  | cons k ks ih =>
    have hk : k < s.size := hks k (List.mem_cons_self ..)
    have hrest : ∀ j ∈ ks, j < s.size := fun j hj => hks j (List.mem_cons_of_mem _ hj)
    have hli : (Hiss.len s).toInt = (s.size : Int) := int64_toInt_ofNat_lt hsz
    have hki : (Int64.ofNat k).toInt = (k : Int) := int64_toInt_ofNat_lt (by omega)
    have hp64 : ((2 ^ 64 : Nat) : Int) = 18446744073709551616 := rfl
    have hk1_ti : (Int64.ofNat k + 1).toInt = ((k + 1 : Nat) : Int) := by
      rw [Int64.toInt_add, hki, show (1 : Int64).toInt = 1 from rfl]
      unfold Int.bmod; dsimp only; rw [hp64]
      rw [Int.emod_eq_of_lt (by omega) (by omega), ite_eq_left (by omega)]
      omega
    have hgk : Hiss.get s (Int64.ofNat k) = .ok (s[k]'hk) := by
      rw [get_of_bounds s _ (by omega) (by omega)]
      congr 1; exact array_getElem_eq s (by omega) hk (by omega)
    unfold bareCrLfGo
    dsimp only
    rw [hgk]
    dsimp only [bind, Except.bind, pure, Except.pure]
    by_cases h13 : s[k]'hk = 13
    · simp only [h13, beq_self_eq_true, ↓reduceIte]
      by_cases hlast : k + 1 ≥ s.size
      · have hge : Int64.ofNat k + 1 >= Hiss.len s :=
          Int64.le_iff_toInt_le.mpr (by omega)
        simp only [hge, ↓reduceIte]
        exact ⟨true, rfl,
          ⟨fun _ => ⟨k, List.mem_cons_self, Or.inl ⟨h13, Or.inl hlast⟩⟩, fun _ => rfl⟩⟩
      · have hlt1 : k + 1 < s.size := by omega
        have hge : ¬(Int64.ofNat k + 1 >= Hiss.len s) := fun h => by
          have h' : (Hiss.len s).toInt ≤ (Int64.ofNat k + 1).toInt := Int64.le_iff_toInt_le.mp h
          omega
        have hg1 : Hiss.get s (Int64.ofNat k + 1) = .ok (s[k + 1]'hlt1) := by
          rw [get_of_bounds s _ (by omega) (by omega)]
          congr 1; exact array_getElem_eq s (by omega) hlt1 (by omega)
        simp only [hge, ↓reduceIte, hg1]
        cases hne10 : (s[k + 1]'hlt1 != 10)
        · have heq10 : s[k + 1]'hlt1 = 10 := by
            have := Bool.eq_false_iff.mp hne10; simpa [bne_iff_ne] using this
          have hnot10 : ((13 : UInt8) == 10) = false := by decide
          simp only [Bool.false_eq_true, ↓reduceIte, hnot10]
          obtain ⟨r, hr_eq, hr_iff⟩ := ih hrest
          refine ⟨r, hr_eq, ?_⟩
          rw [hr_iff]
          constructor
          · intro ⟨j, hj, hp⟩; exact ⟨j, List.mem_cons_of_mem _ hj, hp⟩
          · intro ⟨j, hj, hp⟩
            rcases List.mem_cons.mp hj with rfl | hj'
            · rcases hp with ⟨_, hbad⟩ | ⟨hbad, _⟩
              · rcases hbad with hbad | ⟨_, hne⟩
                · omega
                · exact absurd heq10 hne
              · rw [h13] at hbad; cases hbad
            · exact ⟨j, hj', hp⟩
        · have hne10' : s[k + 1]'hlt1 ≠ 10 := bne_iff_ne.mp hne10
          simp only [↓reduceIte]
          exact ⟨true, rfl,
            ⟨fun _ => ⟨k, List.mem_cons_self, Or.inl ⟨h13, Or.inr ⟨hlt1, hne10'⟩⟩⟩, fun _ => rfl⟩⟩
    · simp only [beq_false_of_ne h13, Bool.false_eq_true, ↓reduceIte]
      by_cases h10 : s[k]'hk = 10
      · simp only [h10, beq_self_eq_true, ↓reduceIte]
        by_cases h0 : k = 0
        · have hz : (Int64.ofNat k == 0) = true := by simp [h0]
          simp only [hz, ↓reduceIte]
          exact ⟨true, rfl,
            ⟨fun _ => ⟨k, List.mem_cons_self, Or.inr ⟨h10, Or.inl h0⟩⟩, fun _ => rfl⟩⟩
        · have hz : (Int64.ofNat k == 0) = false := by
            rw [beq_eq_false_iff_ne]; intro h
            have := congrArg Int64.toInt h; rw [hki] at this; change (k : Int) = 0 at this; omega
          have hkm1_ti : (Int64.ofNat k - 1).toInt = ((k - 1 : Nat) : Int) := by
            rw [Int64.toInt_sub, hki, show (1 : Int64).toInt = 1 from rfl]
            unfold Int.bmod; dsimp only; rw [hp64]
            rw [Int.emod_eq_of_lt (by omega) (by omega), ite_eq_left (by omega)]
            omega
          have hltm : k - 1 < s.size := by omega
          have hgm : Hiss.get s (Int64.ofNat k - 1) = .ok (s[k - 1]'hltm) := by
            rw [get_of_bounds s _ (by omega) (by omega)]
            congr 1; exact array_getElem_eq s (by omega) hltm (by omega)
          simp only [hz, Bool.false_eq_true, ↓reduceIte, hgm]
          cases hne13 : (s[k - 1]'hltm != 13)
          · have heq13 : s[k - 1]'hltm = 13 := by
              have := Bool.eq_false_iff.mp hne13; simpa [bne_iff_ne] using this
            simp only [Bool.false_eq_true, ↓reduceIte]
            obtain ⟨r, hr_eq, hr_iff⟩ := ih hrest
            refine ⟨r, hr_eq, ?_⟩
            rw [hr_iff]
            constructor
            · intro ⟨j, hj, hp⟩; exact ⟨j, List.mem_cons_of_mem _ hj, hp⟩
            · intro ⟨j, hj, hp⟩
              rcases List.mem_cons.mp hj with rfl | hj'
              · rcases hp with ⟨hbad, _⟩ | ⟨_, hbad⟩
                · exact absurd hbad h13
                · rcases hbad with hbad | ⟨_, hne⟩
                  · exact absurd hbad h0
                  · exact absurd heq13 hne
              · exact ⟨j, hj', hp⟩
          · have hne13' : s[k - 1]'hltm ≠ 13 := bne_iff_ne.mp hne13
            simp only [↓reduceIte]
            exact ⟨true, rfl,
              ⟨fun _ => ⟨k, List.mem_cons_self, Or.inr ⟨h10, Or.inr ⟨hltm, hne13'⟩⟩⟩, fun _ => rfl⟩⟩
      · simp only [beq_false_of_ne h10, Bool.false_eq_true, ↓reduceIte]
        obtain ⟨r, hr_eq, hr_iff⟩ := ih hrest
        refine ⟨r, hr_eq, ?_⟩
        rw [hr_iff]
        constructor
        · intro ⟨j, hj, hp⟩; exact ⟨j, List.mem_cons_of_mem _ hj, hp⟩
        · intro ⟨j, hj, hp⟩
          rcases List.mem_cons.mp hj with rfl | hj'
          · rcases hp with ⟨hbad, _⟩ | ⟨hbad, _⟩
            · exact absurd hbad h13
            · exact absurd hbad h10
          · exact ⟨j, hj', hp⟩

theorem h1_has_bare_cr_or_lf_total_and_iff (s : Array UInt8) (hsz : s.size < 2 ^ 63) :
    ∃ r : Bool, WingModels.WireH1.has_bare_cr_or_lf s = .ok r ∧
      (r = true ↔ ∃ i : Nat, ∃ hi : i < s.size,
        (s[i]'hi = 13 ∧ (i + 1 ≥ s.size ∨ ∃ h1 : i + 1 < s.size, s[i + 1]'h1 ≠ 10)) ∨
        (s[i]'hi = 10 ∧ (i = 0 ∨ ∃ h1 : i - 1 < s.size, s[i - 1]'h1 ≠ 13))) := by
  have hrc : Hiss.rangeCount 0 (Hiss.len s) = s.size := by
    unfold Hiss.rangeCount Hiss.len
    rw [int64_toInt_ofNat_lt hsz]
    change (if (s.size : Int) ≤ 0 then 0 else ((s.size : Int) - 0).toNat) = s.size
    split <;> omega
  have hbridge : ∀ ks : List Nat,
      (do
        let __r ← forIn (m := Res) ks ((none : Option Bool), ()) fun k _ => do
          let i : Int64 := Int64.ofNat k
          let b ← Hiss.get s i
          let c1 ← if b == 13 then do
            if (i + 1) >= (Hiss.len s) then pure true
            else pure ((← Hiss.get s (i + 1)) != 10)
          else pure false
          if c1 then pure (ForInStep.done (some true, ()))
          else do
            let c2 ← if b == 10 then do
              if i == 0 then pure true
              else pure ((← Hiss.get s (i - 1)) != 13)
            else pure false
            if c2 then pure (ForInStep.done (some true, ()))
            else pure (ForInStep.yield (none, ()))
        match __r.fst with
        | some v => pure v
        | none => pure false) = bareCrLfGo s ks := by
    intro ks
    induction ks with
    | nil => rfl
    | cons k ks ih =>
      unfold bareCrLfGo
      dsimp only
      rw [List.forIn_cons]
      cases hget : Hiss.get s (Int64.ofNat k) with
      | error e => rfl
      | ok b =>
        dsimp only [bind, Except.bind, pure, Except.pure]
        cases h13 : (b == 13)
        · cases h10 : (b == 10)
          · exact ih
          · cases h0 : (Int64.ofNat k == 0)
            · cases hm : Hiss.get s (Int64.ofNat k - 1) with
              | error e => rfl
              | ok x =>
                dsimp only [bind, Except.bind, pure, Except.pure]
                cases hx : (x != 13)
                · exact ih
                · rfl
            · rfl
        · by_cases hg : Int64.ofNat k + 1 >= Hiss.len s
          · simp only [hg, ↓reduceIte]
          · simp only [hg, ↓reduceIte]
            cases hp : Hiss.get s (Int64.ofNat k + 1) with
            | error e => rfl
            | ok x =>
              dsimp only [bind, Except.bind, pure, Except.pure]
              cases hx : (x != 10)
              · cases h10 : (b == 10)
                · exact ih
                · cases h0 : (Int64.ofNat k == 0)
                  · cases hm : Hiss.get s (Int64.ofNat k - 1) with
                    | error e => rfl
                    | ok y =>
                      dsimp only [bind, Except.bind, pure, Except.pure]
                      cases hy : (y != 13)
                      · exact ih
                      · rfl
                  · rfl
              · rfl
  obtain ⟨r, hr_eq, hr_iff⟩ := bareCrLfGo_spec s hsz (List.range s.size) (fun k hk => List.mem_range.mp hk)
  refine ⟨r, ?_, ?_⟩
  · unfold WingModels.WireH1.has_bare_cr_or_lf
    rw [hrc, Std.Legacy.Range.forIn_eq_forIn_range', ← List.range_eq_range',
      show [:s.size].size = s.size by simp [Std.Legacy.Range.size], ← hr_eq, ← hbridge]
    congr 1
    · congr 1; funext k __r
      rw [Int64.zero_add]
      cases Hiss.get s (Int64.ofNat k) with
      | error e => rfl
      | ok b =>
        cases (b == 13)
        · cases (b == 10)
          · rfl
          · cases (Int64.ofNat k == 0)
            · cases Hiss.get s (Int64.ofNat k - 1) with
              | error e => rfl
              | ok x => cases (x == 13) <;> rfl
            · rfl
        · by_cases hg : Int64.ofNat k + 1 >= Hiss.len s
          · simp only [hg, ↓reduceIte]
            cases (b == 10) <;> rfl
          · simp only [hg, ↓reduceIte]
            cases Hiss.get s (Int64.ofNat k + 1) with
            | error e => rfl
            | ok x =>
              cases (x == 10)
              · rfl
              · cases (b == 10)
                · rfl
                · cases (Int64.ofNat k == 0)
                  · cases Hiss.get s (Int64.ofNat k - 1) with
                    | error e => rfl
                    | ok y => cases (y == 13) <;> rfl
                  · rfl
    · funext __s; dsimp only; cases __s.fst <;> rfl
  · rw [hr_iff]
    constructor
    · intro ⟨i, hi, hp⟩; exact ⟨i, List.mem_range.mp hi, hp⟩
    · intro ⟨i, hi, hp⟩; exact ⟨i, List.mem_range.mpr hi, hp⟩

theorem h1_has_bare_cr_or_lf_vectors :
    WingModels.WireH1.has_bare_cr_or_lf #[] = .ok false ∧
    WingModels.WireH1.has_bare_cr_or_lf #[13, 10] = .ok false ∧
    WingModels.WireH1.has_bare_cr_or_lf #[13] = .ok true ∧
    WingModels.WireH1.has_bare_cr_or_lf #[10] = .ok true ∧
    WingModels.WireH1.has_bare_cr_or_lf #[65, 13, 66] = .ok true ∧
    WingModels.WireH1.has_bare_cr_or_lf #[65, 10, 66] = .ok true ∧
    WingModels.WireH1.has_bare_cr_or_lf #[65, 13, 10, 66] = .ok false := by
  have hvec : ∀ (s : Array UInt8), s.size < 2 ^ 63 →
      WingModels.WireH1.has_bare_cr_or_lf s = bareCrLfGo s (List.range s.size) := by
    intro s hs
    have hrc : Hiss.rangeCount 0 (Hiss.len s) = s.size := by
      unfold Hiss.rangeCount; rw [Hiss.len, int64_toInt_ofNat_lt hs]
      change (if (s.size : Int) ≤ 0 then 0 else ((s.size : Int) - 0).toNat) = s.size
      split <;> omega
    have h := h1_has_bare_cr_or_lf_total_and_iff s hs
    have := bareCrLfGo_spec s hs (List.range s.size) (fun k hk => List.mem_range.mp hk)
    obtain ⟨r1, hr1, hiff1⟩ := h
    obtain ⟨r2, hr2, hiff2⟩ := this
    rw [hr1, hr2]; congr 1
    apply Bool.eq_iff_iff.mpr
    rw [hiff1, hiff2]
    exact ⟨fun ⟨i, hi, hp⟩ => ⟨i, List.mem_range.mpr hi, hp⟩,
      fun ⟨i, hi, hp⟩ => ⟨i, List.mem_range.mp hi, hp⟩⟩
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_, ?_⟩
  · rw [hvec #[] (by decide)]; decide
  · rw [hvec #[13, 10] (by decide)]; decide
  · rw [hvec #[13] (by decide)]; decide
  · rw [hvec #[10] (by decide)]; decide
  · rw [hvec #[65, 13, 66] (by decide)]; decide
  · rw [hvec #[65, 10, 66] (by decide)]; decide
  · rw [hvec #[65, 13, 10, 66] (by decide)]; decide

-- ---- WireHpack: RFC 7541 prefix masks, decode rollback & H2 trailer/status -

#guard WingModels.WireHpack.hpack_decode_int #[0x0A] 0 5 == .ok (10, true, 1)
#guard WingModels.WireHpack.hpack_decode_int #[0x1F, 0x9A, 0x0A] 0 5 == .ok (1337, true, 3)
#guard WingModels.WireHpack.hpack_decode_int #[0x2A] 0 8 == .ok (42, true, 1)
#guard WingModels.WireHpack.hpack_decode_int #[0x1F, 0x9A] 0 5 == .ok (0, false, 0)

set_option maxRecDepth 2048 in
private theorem wire_hpack_prefix_masks_toList :
    WingModels.WireHpack.HPACK_PREFIX_MASKS.toList =
      (List.range 256).map (fun n => if 1 ≤ n ∧ n ≤ 8 then UInt64.ofNat (2 ^ n - 1) else 0) := by
  let f : Nat → UInt64 := fun n => if 1 ≤ n ∧ n ≤ 8 then UInt64.ofNat (2 ^ n - 1) else 0
  let z : List UInt64 := [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
  let c0 : List UInt64 := [0, 1, 3, 7, 15, 31, 63, 127, 255, 0, 0, 0, 0, 0, 0, 0]
  have hlit : WingModels.WireHpack.HPACK_PREFIX_MASKS.toList =
      c0 ++ (z ++ (z ++ (z ++ (z ++ (z ++ (z ++ (z ++ (z ++ (z ++ (z ++ (z ++ (z ++ (z ++ (z ++ z)))))))))))))) := rfl
  have hr : (List.range 256).map f =
      (List.range' 0 16).map f ++ ((List.range' 16 16).map f ++ ((List.range' 32 16).map f ++
      ((List.range' 48 16).map f ++ ((List.range' 64 16).map f ++ ((List.range' 80 16).map f ++
      ((List.range' 96 16).map f ++ ((List.range' 112 16).map f ++ ((List.range' 128 16).map f ++
      ((List.range' 144 16).map f ++ ((List.range' 160 16).map f ++ ((List.range' 176 16).map f ++
      ((List.range' 192 16).map f ++ ((List.range' 208 16).map f ++ ((List.range' 224 16).map f ++
      (List.range' 240 16).map f)))))))))))))) := by
    simp only [← List.map_append]; rfl
  rw [hlit, hr]
  have hc0 : c0 = (List.range' 0 16).map f := by decide
  have hc1 : z = (List.range' 16 16).map f := by decide
  have hc2 : z = (List.range' 32 16).map f := by decide
  have hc3 : z = (List.range' 48 16).map f := by decide
  have hc4 : z = (List.range' 64 16).map f := by decide
  have hc5 : z = (List.range' 80 16).map f := by decide
  have hc6 : z = (List.range' 96 16).map f := by decide
  have hc7 : z = (List.range' 112 16).map f := by decide
  have hc8 : z = (List.range' 128 16).map f := by decide
  have hc9 : z = (List.range' 144 16).map f := by decide
  have hc10 : z = (List.range' 160 16).map f := by decide
  have hc11 : z = (List.range' 176 16).map f := by decide
  have hc12 : z = (List.range' 192 16).map f := by decide
  have hc13 : z = (List.range' 208 16).map f := by decide
  have hc14 : z = (List.range' 224 16).map f := by decide
  have hc15 : z = (List.range' 240 16).map f := by decide
  rw [← hc0, ← hc1, ← hc2, ← hc3, ← hc4, ← hc5, ← hc6, ← hc7,
    ← hc8, ← hc9, ← hc10, ← hc11, ← hc12, ← hc13, ← hc14, ← hc15]

theorem wire_hpack_prefix_mask_spec (p : UInt8) :
    WingModels.WireHpack.hpack_prefix_mask p =
      .ok (if 1 ≤ p.toNat ∧ p.toNat ≤ 8 then UInt64.ofNat (2 ^ p.toNat - 1) else 0) := by
  have hp_lt : p.toNat < 256 := p.toBitVec.isLt
  have hcast : (Hiss.cast p : Int64).toInt = (p.toNat : Int) := by
    change (BitVec.ofInt 64 (p.toNat : Int)).toInt = (p.toNat : Int)
    rw [BitVec.ofInt_natCast]; exact int64_toInt_ofNat_lt (by omega)
  have hsz : WingModels.WireHpack.HPACK_PREFIX_MASKS.size = 256 := by
    have := congrArg List.length wire_hpack_prefix_masks_toList; simpa using this
  have hidx : (Hiss.cast p : Int64).toInt.toNat = p.toNat := by
    rw [hcast]; exact Int.toNat_natCast _
  unfold WingModels.WireHpack.hpack_prefix_mask
  rw [get_of_bounds WingModels.WireHpack.HPACK_PREFIX_MASKS _ (by omega) (by omega)]
  congr 1
  have he : WingModels.WireHpack.HPACK_PREFIX_MASKS[(Hiss.cast p : Int64).toInt.toNat]'(by omega) =
      WingModels.WireHpack.HPACK_PREFIX_MASKS.toList[p.toNat]'(by rw [wire_hpack_prefix_masks_toList]; simp [hp_lt]) := by
    have hlt_p : p.toNat < WingModels.WireHpack.HPACK_PREFIX_MASKS.size := by omega
    exact (array_getElem_eq _ (by omega) hlt_p hidx).trans (Array.getElem_toList (h := hlt_p)).symm
  rw [he]
  simp only [wire_hpack_prefix_masks_toList, List.getElem_map, List.getElem_range]

theorem wire_hpack_decode_int_bad_prefix (src : Array UInt8) (off : UInt64) (p : UInt8)
    (h : p < 1 ∨ p > 8) :
    WingModels.WireHpack.hpack_decode_int src off p = .ok (0, false, off) := by
  unfold WingModels.WireHpack.hpack_decode_int
  have hcond : ¬((p >= 1) && (p <= 8)) = true := by
    simp only [Bool.and_eq_true, decide_eq_true_eq]
    intro ⟨h1, h2⟩
    rcases h with hlt | hgt
    · exact absurd hlt (UInt8.not_lt.mpr h1)
    · exact absurd hgt (UInt8.not_lt.mpr h2)
  simp [hcond, pure, Except.pure]

theorem wire_hpack_decode_int_high_offset (src : Array UInt8) (off : UInt64) (p : UInt8)
    (h : off > 0x7FFFFFFFFFFFFFFF) :
    WingModels.WireHpack.hpack_decode_int src off p = .ok (0, false, off) := by
  unfold WingModels.WireHpack.hpack_decode_int
  by_cases hp : ((p >= 1) && (p <= 8)) = true
  · have hno : ¬(off <= 0x7FFFFFFFFFFFFFFF) := fun hle => absurd h (UInt64.not_lt.mpr hle)
    simp [hp, hno, pure, Except.pure]
  · simp [hp, pure, Except.pure]

theorem wire_hpack_decode_int_oob (src : Array UInt8) (off : UInt64) (p : UInt8)
    (hsz : src.size < 2 ^ 63) (h1 : off ≤ 0x7FFFFFFFFFFFFFFF) (h2 : off.toNat ≥ src.size) :
    WingModels.WireHpack.hpack_decode_int src off p = .ok (0, false, off) := by
  unfold WingModels.WireHpack.hpack_decode_int
  have hti : (Hiss.cast off : Int64).toInt = (off.toNat : Int) := by
    rw [cast_u64_i64_eq]
    change off.toBitVec.toInt = (off.toNat : Int)
    have hlt63 : off.toBitVec.toNat < 2 ^ 63 := by
      have := UInt64.le_iff_toNat_le.mp h1
      change off.toBitVec.toNat ≤ 9223372036854775807 at this; omega
    rw [BitVec.toInt_eq_toNat_bmod]; unfold Int.bmod; dsimp only
    rw [Int.emod_eq_of_lt (by omega) (by omega), ite_eq_left (by omega)]
    rfl
  have hli : (Hiss.len src).toInt = (src.size : Int) := int64_toInt_ofNat_lt hsz
  have hno : ¬(((Hiss.cast off : Int64) >= 0) && ((Hiss.cast off : Int64) < Hiss.len src)) = true := by
    simp only [Bool.and_eq_true, decide_eq_true_eq]
    intro ⟨_, hlt⟩
    have := Int64.lt_iff_toInt_lt.mp hlt; omega
  have hno' : (((Hiss.cast off : Int64) >= 0) && ((Hiss.cast off : Int64) < Hiss.len src)) = false :=
    Bool.eq_false_iff.mpr hno
  by_cases hp : ((p >= 1) && (p <= 8)) = true
  · have hno_b : (!(decide ((Hiss.cast off : Int64) >= 0) &&
        decide ((Hiss.cast off : Int64) < Hiss.len src))) = true := by
      rw [Bool.eq_false_iff.mpr hno]; rfl
    simp only [hp, h1, decide_true, Bool.not_true, Bool.false_eq_true, ↓reduceIte,
      hno_b, pure, Except.pure]
  · simp [hp, pure, Except.pure]

private def multibyteGo (src : Array UInt8) (cur : Int64) (init_off : UInt64) :
    List Nat → UInt64 → Int64 → Res (UInt64 × Bool × UInt64)
  | [], _, _ => .ok (0, false, init_off)
  | k :: ks, val, m => do
    let i : Int64 := cur + Int64.ofNat k
    if !((i >= 0) && (i < Hiss.len src)) then
      return (0, false, init_off)
    let nb ← Hiss.get src i
    let term := Hiss.shl (Hiss.cast (nb &&& 0x7F) : UInt64) (Hiss.cast m : UInt64)
    if !(val <= 0xFFFFFFFFFFFFFFFF - term) then
      return (0, false, init_off)
    let val' := val + term
    let m' := m + 7
    if (nb &&& 0x80) == 0 then
      return (val', true, (Hiss.cast (i + 1) : UInt64))
    if !(m' <= 56) then
      return (0, false, init_off)
    multibyteGo src cur init_off ks val' m'

private theorem multibyteGo_spec (src : Array UInt8) (hsz : src.size < 2 ^ 63)
    (cur : Int64) (hcur0 : 0 ≤ cur.toInt) (init_off : UInt64)
    (ks : List Nat) (hks : ∀ k ∈ ks, cur.toInt + (k : Int) < (src.size : Int))
    (val : UInt64) (m : Int64) (hm0 : 0 ≤ m.toInt) (hm56 : m.toInt ≤ 56) :
    ∃ v ok off',
      multibyteGo src cur init_off ks val m = .ok (v, ok, off') ∧
      (ok = false → v = 0 ∧ off' = init_off) ∧
      (ok = true → val ≤ v ∧ cur.toInt.toNat < off'.toNat ∧ off'.toNat ≤ src.size) := by
  induction ks generalizing val m with
  | nil =>
    exact ⟨0, false, init_off, rfl, fun _ => ⟨rfl, rfl⟩, fun h => by cases h⟩
  | cons k ks ih =>
    have hk : cur.toInt + (k : Int) < (src.size : Int) := hks k List.mem_cons_self
    have hrest : ∀ j ∈ ks, cur.toInt + (j : Int) < (src.size : Int) :=
      fun j hj => hks j (List.mem_cons_of_mem _ hj)
    have hp64 : ((2 ^ 64 : Nat) : Int) = 18446744073709551616 := rfl
    have hli : (Hiss.len src).toInt = (src.size : Int) := int64_toInt_ofNat_lt hsz
    have hki : (Int64.ofNat k).toInt = (k : Int) := int64_toInt_ofNat_lt (by omega)
    have hi_ti : (cur + Int64.ofNat k).toInt = cur.toInt + (k : Int) := by
      rw [Int64.toInt_add, hki]; unfold Int.bmod; dsimp only; rw [hp64]
      rw [Int.emod_eq_of_lt (by omega) (by omega), ite_eq_left (by omega)]
    have hcond : ((cur + Int64.ofNat k >= 0) && (cur + Int64.ofNat k < Hiss.len src)) = true := by
      simp only [Bool.and_eq_true, decide_eq_true_eq]
      exact ⟨Int64.le_iff_toInt_le.mpr (by change (0 : Int) ≤ _; omega),
        Int64.lt_iff_toInt_lt.mpr (by omega)⟩
    have hgi : Hiss.get src (cur + Int64.ofNat k) =
        .ok (src[(cur + Int64.ofNat k).toInt.toNat]'(by omega)) :=
      get_of_bounds src _ (by omega) (by omega)
    unfold multibyteGo
    simp only [hcond, Bool.not_true, Bool.false_eq_true, ↓reduceIte, hgi,
      bind, Except.bind, pure, Except.pure]
    let nb := src[(cur + Int64.ofNat k).toInt.toNat]'(by omega)
    let term := Hiss.shl (Hiss.cast (nb &&& 0x7F) : UInt64) (Hiss.cast m : UInt64)
    by_cases hfit : val <= 0xFFFFFFFFFFFFFFFF - term
    · have hfit_n : val.toNat + term.toNat < 2 ^ 64 := by
        have hle := UInt64.le_iff_toNat_le.mp hfit
        have ht_lt : term.toNat < 2 ^ 64 := term.toBitVec.isLt
        have hsub : (0xFFFFFFFFFFFFFFFF - term).toNat = 0xFFFFFFFFFFFFFFFF - term.toNat := by
          rw [UInt64.toNat_sub_of_le 0xFFFFFFFFFFFFFFFF term (by
            apply UInt64.le_iff_toNat_le.mpr
            change term.toNat ≤ 18446744073709551615; omega)]
          rfl
        rw [hsub] at hle; omega
      have hadd_le : val ≤ val + term := by
        apply UInt64.le_iff_toNat_le.mpr
        rw [UInt64.toNat_add, Nat.mod_eq_of_lt hfit_n]; omega
      rw [ite_eq_right (by
        intro hlt
        exact absurd (decide_eq_true hfit) (by
          cases hd : decide (val ≤ 0xFFFFFFFFFFFFFFFF - term)
          · simp
          · exfalso; rw [hd] at hlt; cases hlt))]
      by_cases hdone : (nb &&& 0x80) == 0
      · have hi1_ti : (cur + Int64.ofNat k + 1).toInt = cur.toInt + (k : Int) + 1 := by
          rw [Int64.toInt_add, hi_ti, show (1 : Int64).toInt = 1 from rfl]
          unfold Int.bmod; dsimp only; rw [hp64]
          rw [Int.emod_eq_of_lt (by omega) (by omega), ite_eq_left (by omega)]
        have hcu_n : (Hiss.cast (cur + Int64.ofNat k + 1) : UInt64).toNat =
            (cur.toInt + (k : Int) + 1).toNat := by
          rw [cast_i64_u64_eq]
          change (cur + Int64.ofNat k + 1).toBitVec.toNat = _
          have hbv := (cur + Int64.ofNat k + 1).toBitVec.isLt
          have : (cur + Int64.ofNat k + 1).toBitVec.toInt = cur.toInt + (k : Int) + 1 := hi1_ti
          rw [BitVec.toInt_eq_toNat_bmod] at this; unfold Int.bmod at this; dsimp only at this
          split at this <;> omega
        rw [ite_eq_left hdone]
        exact ⟨val + term, true, (Hiss.cast (cur + Int64.ofNat k + 1) : UInt64),
          rfl, (fun h => by cases h), (fun _ => ⟨hadd_le, by omega, by omega⟩)⟩
      · rw [ite_eq_right hdone]
        have hm1_ti : (m + 7).toInt = m.toInt + 7 := by
          rw [Int64.toInt_add, show (7 : Int64).toInt = 7 from rfl]
          unfold Int.bmod; dsimp only; rw [hp64]
          rw [Int.emod_eq_of_lt (by omega) (by omega), ite_eq_left (by omega)]
        by_cases hm_ok : m + 7 <= 56
        · have hm1_le : (m + 7).toInt ≤ 56 := by
            have := Int64.le_iff_toInt_le.mp hm_ok
            have h56 : (56 : Int64).toInt = 56 := rfl; omega
          rw [ite_eq_right (by simp [hm_ok])]
          obtain ⟨v, ok, off', hrun, hfalse, htrue⟩ :=
            ih hrest (val + term) (m + 7) (by omega) hm1_le
          refine ⟨v, ok, off', hrun, hfalse, ?_⟩
          intro hok
          obtain ⟨hle_v, hgt_o, hle_o⟩ := htrue hok
          exact ⟨UInt64.le_trans hadd_le hle_v, hgt_o, hle_o⟩
        · rw [ite_eq_left (by simp [hm_ok])]
          exact ⟨0, false, init_off, rfl, fun _ => ⟨rfl, rfl⟩, fun h => by cases h⟩
    · rw [ite_eq_left (by
        have h' : decide (val ≤ 0xFFFFFFFFFFFFFFFF - term) = false := decide_eq_false hfit
        change (!(decide (val ≤ 0xFFFFFFFFFFFFFFFF - term))) = true
        rw [h']; rfl)]
      exact ⟨0, false, init_off, rfl, fun _ => ⟨rfl, rfl⟩, fun h => by cases h⟩

theorem wire_hpack_decode_multibyte_total_and_rollback
    (src : Array UInt8) (off init_off max_p : UInt64) (hsz : src.size < 2 ^ 63) :
    ∃ v ok off',
      WingModels.WireHpack.decode_hpack_int_multibyte src off init_off max_p = .ok (v, ok, off') ∧
      (ok = false → v = 0 ∧ off' = init_off) ∧
      (ok = true → max_p ≤ v ∧ off.toNat < off'.toNat ∧ off'.toNat ≤ src.size) := by
  unfold WingModels.WireHpack.decode_hpack_int_multibyte
  by_cases hhi : off <= 0x7FFFFFFFFFFFFFFF
  · have hlt63 : off.toBitVec.toNat < 2 ^ 63 := by
      have := UInt64.le_iff_toNat_le.mp hhi
      change off.toBitVec.toNat ≤ 9223372036854775807 at this; omega
    have hcur_ti : (Hiss.cast off : Int64).toInt = (off.toNat : Int) := by
      rw [cast_u64_i64_eq]
      change off.toBitVec.toInt = _
      rw [BitVec.toInt_eq_toNat_bmod]; unfold Int.bmod; dsimp only
      rw [Int.emod_eq_of_lt (by omega) (by omega), ite_eq_left (by omega)]
      rfl
    have hli : (Hiss.len src).toInt = (src.size : Int) := int64_toInt_ofNat_lt hsz
    by_cases hcur_ok : ((Hiss.cast off : Int64) >= 0) && ((Hiss.cast off : Int64) <= Hiss.len src)
    · have hle_sz : off.toNat ≤ src.size := by
        simp only [Bool.and_eq_true, decide_eq_true_eq] at hcur_ok
        have := Int64.le_iff_toInt_le.mp hcur_ok.2; omega
      have hrc : Hiss.rangeCount (Hiss.cast off : Int64) (Hiss.len src) = src.size - off.toNat := by
        unfold Hiss.rangeCount; rw [hcur_ti, hli]
        split <;> omega
      have hbridge : ∀ ks : List Nat, ∀ cur_off : UInt64, ∀ val : UInt64, ∀ m : Int64,
          (∀ k ∈ ks, (Hiss.cast off : Int64).toInt + (k : Int) < (src.size : Int)) →
          (do
            let __s ← forIn (m := Res) ks
                ((none : Option (UInt64 × Bool × UInt64)), cur_off, false, val, m)
                fun k __s => do
                  let i : Int64 := (Hiss.cast off : Int64) + Int64.ofNat k
                  if !((i >= 0) && (i < Hiss.len src)) then
                    pure (ForInStep.done (none, __s.snd.fst, __s.snd.snd.fst,
                      __s.snd.snd.snd.fst, __s.snd.snd.snd.snd))
                  else do
                    let nb ← Hiss.get src i
                    let next_off := (Hiss.cast (i + 1) : UInt64)
                    let term := Hiss.shl (Hiss.cast (nb &&& 0x7F) : UInt64)
                      (Hiss.cast __s.snd.snd.snd.snd : UInt64)
                    if !(__s.snd.snd.snd.fst <= 0xFFFFFFFFFFFFFFFF - term) then
                      pure (ForInStep.done (some (0, false, if !__s.snd.snd.fst then init_off else next_off),
                        if !__s.snd.snd.fst then init_off else next_off, __s.snd.snd.fst,
                        __s.snd.snd.snd.fst, __s.snd.snd.snd.snd))
                    else
                      let val' := __s.snd.snd.snd.fst + term
                      let m' := __s.snd.snd.snd.snd + 7
                      if (nb &&& 0x80) == 0 then
                        pure (ForInStep.done (some (val', true, next_off), next_off, true, val', m'))
                      else if !(m' <= 56) then
                        pure (ForInStep.done (some (0, false, if !__s.snd.snd.fst then init_off else next_off),
                          if !__s.snd.snd.fst then init_off else next_off, __s.snd.snd.fst, val', m'))
                      else
                        pure (ForInStep.yield (none, next_off, __s.snd.snd.fst, val', m'))
            match __s.fst with
            | some r => pure r
            | none => pure (0, false, if !__s.snd.snd.fst then init_off else __s.snd.fst)) =
          multibyteGo src (Hiss.cast off : Int64) init_off ks val m := by
        intro ks
        induction ks with
        | nil => intro _ _ _ _; rfl
        | cons k ks ih =>
          intro cur_off val m hks
          have hk := hks k List.mem_cons_self
          have hrest : ∀ j ∈ ks, (Hiss.cast off : Int64).toInt + (j : Int) < (src.size : Int) :=
            fun j hj => hks j (List.mem_cons_of_mem _ hj)
          have hp64 : ((2 ^ 64 : Nat) : Int) = 18446744073709551616 := rfl
          have hki : (Int64.ofNat k).toInt = (k : Int) := int64_toInt_ofNat_lt (by omega)
          have hi_ti : ((Hiss.cast off : Int64) + Int64.ofNat k).toInt =
              (Hiss.cast off : Int64).toInt + (k : Int) := by
            rw [Int64.toInt_add, hki]; unfold Int.bmod; dsimp only; rw [hp64]
            rw [Int.emod_eq_of_lt (by omega) (by omega), ite_eq_left (by omega)]
          have hb : (((Hiss.cast off : Int64) + Int64.ofNat k >= 0) &&
              ((Hiss.cast off : Int64) + Int64.ofNat k < Hiss.len src)) = true := by
            simp only [Bool.and_eq_true, decide_eq_true_eq]
            exact ⟨Int64.le_iff_toInt_le.mpr (by change (0 : Int) ≤ _; omega),
              Int64.lt_iff_toInt_lt.mpr (by omega)⟩
          unfold multibyteGo
          dsimp only
          rw [List.forIn_cons]
          have hnb_if : (!(((Hiss.cast off : Int64) + Int64.ofNat k >= 0) &&
              ((Hiss.cast off : Int64) + Int64.ofNat k < Hiss.len src))) = false := by
            rw [hb]; rfl
          rw [hnb_if]
          cases hget : Hiss.get src ((Hiss.cast off : Int64) + Int64.ofNat k) with
          | error e => rfl
          | ok nb =>
            dsimp only [bind, Except.bind, pure, Except.pure]
            by_cases hf : val <= 0xFFFFFFFFFFFFFFFF -
                Hiss.shl (Hiss.cast (nb &&& 0x7F) : UInt64) (Hiss.cast m : UInt64)
            · simp only [hf, decide_true, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
              cases hd : ((nb &&& 0x80) == 0)
              · simp only [Bool.false_eq_true, ↓reduceIte]
                by_cases hm : m + 7 <= 56
                · simp only [hm, decide_true, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
                  exact ih (Hiss.cast ((Hiss.cast off : Int64) + Int64.ofNat k + 1) : UInt64)
                    (val + Hiss.shl (Hiss.cast (nb &&& 0x7F) : UInt64) (Hiss.cast m : UInt64))
                    (m + 7) hrest
                · simp only [hm, decide_false, Bool.not_false, ↓reduceIte]
              · simp only [↓reduceIte]
            · simp only [hf, decide_false, Bool.not_false, Bool.false_eq_true, ↓reduceIte]
      have hks_all : ∀ k ∈ List.range (src.size - off.toNat),
          (Hiss.cast off : Int64).toInt + (k : Int) < (src.size : Int) :=
        fun k hk => by have := List.mem_range.mp hk; omega
      obtain ⟨v, ok, off', hrun, hfalse, htrue⟩ :=
        multibyteGo_spec src hsz (Hiss.cast off : Int64) (by omega) init_off
          (List.range (src.size - off.toNat)) hks_all max_p 0 (by decide) (by decide)
      refine ⟨v, ok, off', ?_, hfalse, ?_⟩
      · simp only [hhi, hcur_ok, decide_true, Bool.not_true, Bool.false_eq_true, ↓reduceIte, hrc]
        rw [Std.Legacy.Range.forIn_eq_forIn_range', ← List.range_eq_range',
          show [:src.size - off.toNat].size = src.size - off.toNat by simp [Std.Legacy.Range.size],
          ← hrun, ← hbridge (List.range (src.size - off.toNat)) off max_p 0 hks_all]
        have hcont : ∀ (x : Option (UInt64 × Bool × UInt64) × UInt64 × Bool × UInt64 × Int64),
            (match x.fst with
              | some r => (Except.ok r : Res (UInt64 × Bool × UInt64))
              | none => if (!x.snd.snd.fst) = true then Except.ok (0, false, init_off)
                        else Except.ok (0, false, x.snd.fst)) =
            (match x.fst with
              | some r => Except.ok r
              | none => Except.ok (0, false, if (!x.snd.snd.fst) = true then init_off else x.snd.fst)) := by
          intro x; cases x.fst <;> cases x.snd.snd.fst <;> rfl
        have hfe : ∀ {l : List Nat}
            {init : Option (UInt64 × Bool × UInt64) × UInt64 × Bool × UInt64 × Int64}
            {f g : Nat → (Option (UInt64 × Bool × UInt64) × UInt64 × Bool × UInt64 × Int64) →
              Res (ForInStep (Option (UInt64 × Bool × UInt64) × UInt64 × Bool × UInt64 × Int64))},
            (∀ k s, f k s = g k s) →
            forIn (m := Res) l init f = forIn (m := Res) l init g := by
          intro l init f g h
          rw [show f = g from funext fun k => funext fun s => h k s]
        dsimp only [bind, Except.bind, pure, Except.pure]
        split
        · rename_i e1 h1
          symm; split
          · rename_i e2 h2
            have h12 : (Except.error e1 : Res (Option (UInt64 × Bool × UInt64) × UInt64 × Bool × UInt64 × Int64)) = Except.error e2 := by
              rw [← h1, ← h2]; apply hfe; intro k __s
              by_cases hb : ((Hiss.cast off : Int64) + Int64.ofNat k >= 0) &&
                  ((Hiss.cast off : Int64) + Int64.ofNat k < Hiss.len src)
              · simp only [hb, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
                cases Hiss.get src ((Hiss.cast off : Int64) + Int64.ofNat k) with
                | error _ => rfl
                | ok nb =>
                  dsimp only [bind, Except.bind, pure, Except.pure]
                  by_cases hf : __s.snd.snd.snd.fst ≤ 18446744073709551615 -
                      Hiss.shl (Hiss.cast (nb &&& 0x7F) : UInt64)
                        (Hiss.cast __s.snd.snd.snd.snd : UInt64)
                  · simp only [hf, decide_true, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
                    cases ((nb &&& 0x80) == 0)
                    · simp only [Bool.false_eq_true, ↓reduceIte]
                      by_cases hm : __s.snd.snd.snd.snd + 7 ≤ 56
                      · simp only [hm, decide_true, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
                      · simp only [hm, decide_false, Bool.not_false, ↓reduceIte]
                        cases __s.snd.snd.fst <;> rfl
                    · simp only [↓reduceIte]
                  · simp only [hf, decide_false, Bool.not_false, ↓reduceIte]
                    cases __s.snd.snd.fst <;> rfl
              · have hbf := Bool.eq_false_iff.mpr hb
                simp only [hbf, Bool.not_false, ↓reduceIte]
            cases h12; rfl
          · rename_i x2 h2
            have h12 : (Except.error e1 : Res (Option (UInt64 × Bool × UInt64) × UInt64 × Bool × UInt64 × Int64)) = Except.ok x2 := by
              rw [← h1, ← h2]; apply hfe; intro k __s
              by_cases hb : ((Hiss.cast off : Int64) + Int64.ofNat k >= 0) &&
                  ((Hiss.cast off : Int64) + Int64.ofNat k < Hiss.len src)
              · simp only [hb, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
                cases Hiss.get src ((Hiss.cast off : Int64) + Int64.ofNat k) with
                | error _ => rfl
                | ok nb =>
                  dsimp only [bind, Except.bind, pure, Except.pure]
                  by_cases hf : __s.snd.snd.snd.fst ≤ 18446744073709551615 -
                      Hiss.shl (Hiss.cast (nb &&& 0x7F) : UInt64)
                        (Hiss.cast __s.snd.snd.snd.snd : UInt64)
                  · simp only [hf, decide_true, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
                    cases ((nb &&& 0x80) == 0)
                    · simp only [Bool.false_eq_true, ↓reduceIte]
                      by_cases hm : __s.snd.snd.snd.snd + 7 ≤ 56
                      · simp only [hm, decide_true, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
                      · simp only [hm, decide_false, Bool.not_false, ↓reduceIte]
                        cases __s.snd.snd.fst <;> rfl
                    · simp only [↓reduceIte]
                  · simp only [hf, decide_false, Bool.not_false, ↓reduceIte]
                    cases __s.snd.snd.fst <;> rfl
              · have hbf := Bool.eq_false_iff.mpr hb
                simp only [hbf, Bool.not_false, ↓reduceIte]
            cases h12
        · rename_i x1 h1
          symm; split
          · rename_i e2 h2
            have h12 : (Except.ok x1 : Res (Option (UInt64 × Bool × UInt64) × UInt64 × Bool × UInt64 × Int64)) = Except.error e2 := by
              rw [← h1, ← h2]; apply hfe; intro k __s
              by_cases hb : ((Hiss.cast off : Int64) + Int64.ofNat k >= 0) &&
                  ((Hiss.cast off : Int64) + Int64.ofNat k < Hiss.len src)
              · simp only [hb, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
                cases Hiss.get src ((Hiss.cast off : Int64) + Int64.ofNat k) with
                | error _ => rfl
                | ok nb =>
                  dsimp only [bind, Except.bind, pure, Except.pure]
                  by_cases hf : __s.snd.snd.snd.fst ≤ 18446744073709551615 -
                      Hiss.shl (Hiss.cast (nb &&& 0x7F) : UInt64)
                        (Hiss.cast __s.snd.snd.snd.snd : UInt64)
                  · simp only [hf, decide_true, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
                    cases ((nb &&& 0x80) == 0)
                    · simp only [Bool.false_eq_true, ↓reduceIte]
                      by_cases hm : __s.snd.snd.snd.snd + 7 ≤ 56
                      · simp only [hm, decide_true, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
                      · simp only [hm, decide_false, Bool.not_false, ↓reduceIte]
                        cases __s.snd.snd.fst <;> rfl
                    · simp only [↓reduceIte]
                  · simp only [hf, decide_false, Bool.not_false, ↓reduceIte]
                    cases __s.snd.snd.fst <;> rfl
              · have hbf := Bool.eq_false_iff.mpr hb
                simp only [hbf, Bool.not_false, ↓reduceIte]
            cases h12
          · rename_i x2 h2
            have h12 : (Except.ok x1 : Res (Option (UInt64 × Bool × UInt64) × UInt64 × Bool × UInt64 × Int64)) = Except.ok x2 := by
              rw [← h1, ← h2]; apply hfe; intro k __s
              by_cases hb : ((Hiss.cast off : Int64) + Int64.ofNat k >= 0) &&
                  ((Hiss.cast off : Int64) + Int64.ofNat k < Hiss.len src)
              · simp only [hb, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
                cases Hiss.get src ((Hiss.cast off : Int64) + Int64.ofNat k) with
                | error _ => rfl
                | ok nb =>
                  dsimp only [bind, Except.bind, pure, Except.pure]
                  by_cases hf : __s.snd.snd.snd.fst ≤ 18446744073709551615 -
                      Hiss.shl (Hiss.cast (nb &&& 0x7F) : UInt64)
                        (Hiss.cast __s.snd.snd.snd.snd : UInt64)
                  · simp only [hf, decide_true, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
                    cases ((nb &&& 0x80) == 0)
                    · simp only [Bool.false_eq_true, ↓reduceIte]
                      by_cases hm : __s.snd.snd.snd.snd + 7 ≤ 56
                      · simp only [hm, decide_true, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
                      · simp only [hm, decide_false, Bool.not_false, ↓reduceIte]
                        cases __s.snd.snd.fst <;> rfl
                    · simp only [↓reduceIte]
                  · simp only [hf, decide_false, Bool.not_false, ↓reduceIte]
                    cases __s.snd.snd.fst <;> rfl
              · have hbf := Bool.eq_false_iff.mpr hb
                simp only [hbf, Bool.not_false, ↓reduceIte]
            cases h12; cases x1.fst <;> cases x1.snd.snd.fst <;> rfl
      · intro hok
        obtain ⟨h1, h2, h3⟩ := htrue hok
        exact ⟨h1, by omega, h3⟩
    · have hcur_f : (((Hiss.cast off : Int64) >= 0) && ((Hiss.cast off : Int64) <= Hiss.len src)) = false :=
        Bool.eq_false_iff.mpr hcur_ok
      simp only [hhi, hcur_f, Bool.not_false, ↓reduceIte, pure, Except.pure]
      exact ⟨0, false, init_off, rfl, fun _ => ⟨rfl, rfl⟩, fun h => by cases h⟩
  · simp only [hhi, Bool.not_false, ↓reduceIte, pure, Except.pure]
    exact ⟨0, false, init_off, rfl, fun _ => ⟨rfl, rfl⟩, fun h => by cases h⟩

theorem wire_hpack_forbidden_trailer_iff (name : Array UInt8) :
    WingModels.WireHpack.is_forbidden_h2_trailer_field name = true ↔
      name = #[99, 111, 110, 116, 101, 110, 116, 45, 108, 101, 110, 103, 116, 104] ∨
      name = #[104, 111, 115, 116] ∨
      name = #[116, 114, 97, 105, 108, 101, 114] ∨
      name = #[116, 101] := by
  unfold WingModels.WireHpack.is_forbidden_h2_trailer_field
  dsimp only [Id.run, pure, Pure.pure]
  simp only [Bool.or_eq_true, beq_iff_eq, or_assoc]

theorem wire_hpack_make_response_pseudo_iff (status : Int32) :
    ((WingModels.WireHpack.make_h2_response_pseudo status).2 = true ↔
      100 ≤ status.toInt ∧ status.toInt ≤ 599 ∧ status.toInt ≠ 101) ∧
    ((WingModels.WireHpack.make_h2_response_pseudo status).2 = true →
      (WingModels.WireHpack.make_h2_response_pseudo status).1.status = status ∧
      (WingModels.WireHpack.make_h2_response_pseudo status).1.has_status = true) ∧
    ((WingModels.WireHpack.make_h2_response_pseudo status).2 = false →
      (WingModels.WireHpack.make_h2_response_pseudo status).1 = {}) := by
  have h100 : (100 : Int32).toInt = 100 := by decide
  have h599 : (599 : Int32).toInt = 599 := by decide
  have h101 : (101 : Int32).toInt = 101 := by decide
  unfold WingModels.WireHpack.make_h2_response_pseudo
  dsimp only [Id.run, pure, Pure.pure]
  by_cases h : (((status >= 100) && (status <= 599)) && (status != 101)) = true
  · simp only [h, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
    simp only [Bool.and_eq_true, decide_eq_true_eq, bne_iff_ne] at h
    refine ⟨⟨fun _ => ⟨?_, ?_, ?_⟩, fun _ => trivial⟩, fun _ => ⟨trivial, trivial⟩,
      fun hf => by cases hf⟩
    · have := Int32.le_iff_toInt_le.mp h.1.1; rw [h100] at this; exact this
    · have := Int32.le_iff_toInt_le.mp h.1.2; rw [h599] at this; exact this
    · intro heq
      exact h.2 (Int32.toBitVec_inj.mp (BitVec.eq_of_toInt_eq (by
        change status.toInt = (101 : Int32).toInt; rw [heq, h101])))
  · simp only [h, Bool.not_false, ↓reduceIte, Bool.false_eq_true, false_implies,
      true_implies, and_self, and_true, false_iff]
    intro ⟨hlo, hhi, hne⟩
    apply h
    simp only [Bool.and_eq_true, decide_eq_true_eq, bne_iff_ne]
    refine ⟨⟨Int32.le_iff_toInt_le.mpr (by omega), Int32.le_iff_toInt_le.mpr (by omega)⟩, ?_⟩
    intro heq; exact hne (by rw [heq, h101])

-- ---- RFC 9114 / 9000: stream filters, 4/8-byte varints & cursor rollback ---

theorem h3_control_stream_allowed_iff (ft : UInt64) :
    is_allowed_on_control_stream ft = true ↔
      ft ≤ QUIC_VARINT_MAX ∧ is_h2_reserved_frame_in_h3 ft = false ∧
      ft ≠ H3_FRAME_DATA ∧ ft ≠ H3_FRAME_HEADERS ∧ ft ≠ H3_FRAME_PUSH_PROMISE := by
  unfold is_allowed_on_control_stream
  dsimp only [Id.run, pure, Pure.pure]
  by_cases hpre : ((ft <= QUIC_VARINT_MAX) && !(is_h2_reserved_frame_in_h3 ft)) = true
  · have hpre' : ft ≤ QUIC_VARINT_MAX ∧ is_h2_reserved_frame_in_h3 ft = false := by
      simp only [Bool.and_eq_true, decide_eq_true_eq] at hpre
      exact ⟨hpre.1, by cases hb : is_h2_reserved_frame_in_h3 ft <;> simp_all⟩
    simp only [hpre, Bool.not_true, Bool.false_eq_true, ↓reduceIte,
      Bool.and_eq_true, bne_iff_ne]
    exact ⟨fun ⟨⟨h1, h2⟩, h3⟩ => ⟨hpre'.1, hpre'.2, h1, h2, h3⟩,
      fun ⟨_, _, h1, h2, h3⟩ => ⟨⟨h1, h2⟩, h3⟩⟩
  · have hpre_f : ((ft <= QUIC_VARINT_MAX) && !(is_h2_reserved_frame_in_h3 ft)) = false :=
      Bool.eq_false_iff.mpr hpre
    simp only [hpre_f, Bool.not_false, ↓reduceIte, Bool.false_eq_true, false_iff]
    intro ⟨hle, hnr, _⟩
    exact hpre (by simp [hle, hnr])

theorem h3_request_stream_allowed_iff (ft : UInt64) :
    is_allowed_on_request_stream ft = true ↔
      ft ≤ QUIC_VARINT_MAX ∧ is_h2_reserved_frame_in_h3 ft = false ∧
      ft ≠ H3_FRAME_SETTINGS ∧ ft ≠ H3_FRAME_GOAWAY ∧
      ft ≠ H3_FRAME_CANCEL_PUSH ∧ ft ≠ H3_FRAME_MAX_PUSH_ID ∧
      ft ≠ H3_FRAME_ORIGIN ∧ ft ≠ H3_FRAME_PRIORITY_UPDATE_REQUEST ∧
      ft ≠ H3_FRAME_PRIORITY_UPDATE_PUSH := by
  unfold is_allowed_on_request_stream
  dsimp only [Id.run, pure, Pure.pure]
  by_cases hpre : ((ft <= QUIC_VARINT_MAX) && !(is_h2_reserved_frame_in_h3 ft)) = true
  · have hpre' : ft ≤ QUIC_VARINT_MAX ∧ is_h2_reserved_frame_in_h3 ft = false := by
      simp only [Bool.and_eq_true, decide_eq_true_eq] at hpre
      exact ⟨hpre.1, by cases hb : is_h2_reserved_frame_in_h3 ft <;> simp_all⟩
    simp only [hpre, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
    split
    · rename_i hbad
      simp only [Bool.or_eq_true, beq_iff_eq] at hbad
      simp only [Bool.false_eq_true, false_iff]
      intro ⟨_, _, h1, h2, h3, h4, h5, h6, h7⟩
      rcases hbad with (((((rfl | rfl) | rfl) | rfl) | rfl) | rfl) | rfl
      · exact h1 rfl
      · exact h2 rfl
      · exact h3 rfl
      · exact h4 rfl
      · exact h5 rfl
      · exact h6 rfl
      · exact h7 rfl
    · rename_i hok
      simp only [true_iff]
      refine ⟨hpre'.1, hpre'.2, ?_, ?_, ?_, ?_, ?_, ?_, ?_⟩ <;>
        (intro heq; apply hok; simp [heq])
  · have hpre_f : ((ft <= QUIC_VARINT_MAX) && !(is_h2_reserved_frame_in_h3 ft)) = false :=
      Bool.eq_false_iff.mpr hpre
    simp only [hpre_f, Bool.not_false, ↓reduceIte, Bool.false_eq_true, false_iff]
    intro ⟨hle, hnr, _⟩
    exact hpre (by simp [hle, hnr])

private theorem shl8_or_u8_lt (v : UInt64) (b : UInt8) (k : Nat)
    (hk : k + 8 ≤ 64) (hv : v.toNat < 2 ^ k) :
    ((Hiss.shl v 8) ||| (Hiss.cast b : UInt64)).toNat < 2 ^ (k + 8) := by
  have hb_lt : (Hiss.cast b : UInt64).toNat < 2 ^ 8 := by
    rw [cast_u8_u64_eq]
    change (b.toBitVec.setWidth 64).toNat < 2 ^ 8
    rw [BitVec.toNat_setWidth, Nat.mod_eq_of_lt (by have := b.toBitVec.isLt; omega)]
    exact b.toBitVec.isLt
  have hmul : v.toNat * 2 ^ 8 < 2 ^ (k + 8) := by
    rw [Nat.pow_add]
    exact Nat.mul_lt_mul_of_pos_right hv (by decide)
  have hlt64 : 2 ^ (k + 8) ≤ 2 ^ 64 := Nat.pow_le_pow_right (by omega) hk
  have hsh_lt : (Hiss.shl v 8).toNat < 2 ^ (k + 8) := by
    rw [shl_u64_nat_eq, show UInt64.ofNat (8 % 64) = 8 from rfl,
      UInt64.toNat_shiftLeft, show (8 : UInt64).toNat = 8 from rfl,
      Nat.mod_eq_of_lt (by omega : 8 < 64), Nat.shiftLeft_eq,
      Nat.mod_eq_of_lt (by omega)]
    exact hmul
  have hb_le : (Hiss.cast b : UInt64).toNat < 2 ^ (k + 8) :=
    Nat.lt_of_lt_of_le hb_lt (Nat.pow_le_pow_right (by omega) (by omega))
  rw [UInt64.toNat_or]
  exact Nat.or_lt_two_pow hsh_lt hb_le

theorem varint_read_4_bound (src : Array UInt8) (idx : Int64) (first : UInt8)
    (h0 : 0 ≤ idx.toInt) (hhi : idx.toInt ≤ (src.size : Int)) (hsz : src.size < 2 ^ 63) :
    ∃ v, varint_read_4 src idx first = .ok v ∧ v.toNat < 2 ^ 30 := by
  have hli : (Hiss.len src).toInt = (src.size : Int) := int64_toInt_ofNat_lt hsz
  have hpre : ((idx < 0) || (idx > Hiss.len src)) = false := by
    simp only [Bool.or_eq_false_iff, decide_eq_false_iff_not]
    exact ⟨fun h => absurd (Int64.lt_iff_toInt_lt.mp h) (by change ¬(idx.toInt < 0); omega),
      fun h => absurd (Int64.lt_iff_toInt_lt.mp h) (by omega)⟩
  have hsl : Hiss.slice src idx (Hiss.len src) = .ok (src.extract idx.toInt.toNat src.size) := by
    rw [slice_of_bounds src idx (Hiss.len src) h0 (by omega) (by omega)]
    simp [hli]
  let tail := src.extract idx.toInt.toNat src.size
  have hts : tail.size ≤ src.size := by simp [tail]
  have htl : (Hiss.len tail).toInt = (tail.size : Int) := int64_toInt_ofNat_lt (by omega)
  unfold varint_read_4
  simp only [hpre, Bool.false_eq_true, ↓reduceIte, hsl, bind, Except.bind, pure, Except.pure]
  by_cases ht : tail.size < 4
  · have ht_lt : Hiss.len tail < 4 :=
      Int64.lt_iff_toInt_lt.mpr (by rw [htl]; change (tail.size : Int) < 4; omega)
    refine ⟨0, ?_, by decide⟩
    change (if Hiss.len tail < 4 then Except.ok 0 else _) = _
    rw [ite_eq_left ht_lt]
  · have hge4 : 4 ≤ tail.size := by omega
    have ht_nlt : ¬(Hiss.len tail < 4) := fun h => by
      have := Int64.lt_iff_toInt_lt.mp h
      rw [htl] at this; change (tail.size : Int) < 4 at this; omega
    obtain ⟨v1, hv1_eq, hv1_lt⟩ :=
      varint_read_2_bound tail 0 first (by decide) (by change (0 : Int) ≤ _; omega) (by omega)
    have hg2 : Hiss.get tail 2 = .ok (tail[2]'(by omega)) :=
      get_of_bounds tail 2 (by decide) (by change 2 < tail.size; omega)
    have hg3 : Hiss.get tail 3 = .ok (tail[3]'(by omega)) :=
      get_of_bounds tail 3 (by decide) (by change 3 < tail.size; omega)
    let v2 := (Hiss.shl v1 8) ||| (Hiss.cast (tail[2]'(by omega)) : UInt64)
    let v3 := (Hiss.shl v2 8) ||| (Hiss.cast (tail[3]'(by omega)) : UInt64)
    refine ⟨v3, ?_, ?_⟩
    · change (if Hiss.len tail < 4 then Except.ok 0 else _) = _
      rw [ite_eq_right ht_nlt, hv1_eq]
      dsimp only [bind, Except.bind]
      rw [hg2]
      dsimp only [bind, Except.bind]
      rw [hg3]
    · have hv2_lt : v2.toNat < 2 ^ 22 := shl8_or_u8_lt v1 _ 14 (by omega) hv1_lt
      exact shl8_or_u8_lt v2 _ 22 (by omega) hv2_lt

theorem varint_read_8_bound (src : Array UInt8) (idx : Int64) (first : UInt8)
    (h0 : 0 ≤ idx.toInt) (hhi : idx.toInt ≤ (src.size : Int)) (hsz : src.size < 2 ^ 63) :
    ∃ v, varint_read_8 src idx first = .ok v ∧ v.toNat < 2 ^ 62 := by
  have hli : (Hiss.len src).toInt = (src.size : Int) := int64_toInt_ofNat_lt hsz
  have hpre : ((idx < 0) || (idx > Hiss.len src)) = false := by
    simp only [Bool.or_eq_false_iff, decide_eq_false_iff_not]
    exact ⟨fun h => absurd (Int64.lt_iff_toInt_lt.mp h) (by change ¬(idx.toInt < 0); omega),
      fun h => absurd (Int64.lt_iff_toInt_lt.mp h) (by omega)⟩
  have hsl : Hiss.slice src idx (Hiss.len src) = .ok (src.extract idx.toInt.toNat src.size) := by
    rw [slice_of_bounds src idx (Hiss.len src) h0 (by omega) (by omega)]
    simp [hli]
  let tail := src.extract idx.toInt.toNat src.size
  have hts : tail.size ≤ src.size := by simp [tail]
  have htl : (Hiss.len tail).toInt = (tail.size : Int) := int64_toInt_ofNat_lt (by omega)
  unfold varint_read_8
  simp only [hpre, Bool.false_eq_true, ↓reduceIte, hsl, bind, Except.bind, pure, Except.pure]
  by_cases ht : tail.size < 8
  · have ht_lt : Hiss.len tail < 8 :=
      Int64.lt_iff_toInt_lt.mpr (by rw [htl]; change (tail.size : Int) < 8; omega)
    refine ⟨0, ?_, by decide⟩
    change (if Hiss.len tail < 8 then Except.ok 0 else _) = _
    rw [ite_eq_left ht_lt]
  · have hge8 : 8 ≤ tail.size := by omega
    have ht_nlt : ¬(Hiss.len tail < 8) := fun h => by
      have := Int64.lt_iff_toInt_lt.mp h
      rw [htl] at this; change (tail.size : Int) < 8 at this; omega
    obtain ⟨v3, hv3_eq, hv3_lt⟩ :=
      varint_read_4_bound tail 0 first (by decide) (by change (0 : Int) ≤ _; omega) (by omega)
    have hg4 : Hiss.get tail 4 = .ok (tail[4]'(by omega)) :=
      get_of_bounds tail 4 (by decide) (by change 4 < tail.size; omega)
    have hg5 : Hiss.get tail 5 = .ok (tail[5]'(by omega)) :=
      get_of_bounds tail 5 (by decide) (by change 5 < tail.size; omega)
    have hg6 : Hiss.get tail 6 = .ok (tail[6]'(by omega)) :=
      get_of_bounds tail 6 (by decide) (by change 6 < tail.size; omega)
    have hg7 : Hiss.get tail 7 = .ok (tail[7]'(by omega)) :=
      get_of_bounds tail 7 (by decide) (by change 7 < tail.size; omega)
    let v4 := (Hiss.shl v3 8) ||| (Hiss.cast (tail[4]'(by omega)) : UInt64)
    let v5 := (Hiss.shl v4 8) ||| (Hiss.cast (tail[5]'(by omega)) : UInt64)
    let v6 := (Hiss.shl v5 8) ||| (Hiss.cast (tail[6]'(by omega)) : UInt64)
    let v7 := (Hiss.shl v6 8) ||| (Hiss.cast (tail[7]'(by omega)) : UInt64)
    refine ⟨v7, ?_, ?_⟩
    · change (if Hiss.len tail < 8 then Except.ok 0 else _) = _
      rw [ite_eq_right ht_nlt, hv3_eq]
      dsimp only [bind, Except.bind]
      rw [hg4]
      dsimp only [bind, Except.bind]
      rw [hg5]
      dsimp only [bind, Except.bind]
      rw [hg6]
      dsimp only [bind, Except.bind]
      rw [hg7]
    · have hv4_lt : v4.toNat < 2 ^ 38 := shl8_or_u8_lt v3 _ 30 (by omega) hv3_lt
      have hv5_lt : v5.toNat < 2 ^ 46 := shl8_or_u8_lt v4 _ 38 (by omega) hv4_lt
      have hv6_lt : v6.toNat < 2 ^ 54 := shl8_or_u8_lt v5 _ 46 (by omega) hv5_lt
      exact shl8_or_u8_lt v6 _ 54 (by omega) hv6_lt

theorem decode_varint_cursor_total_and_bounds (src : Array UInt8) (pos : Int64)
    (hsz : src.size + 8 < 2 ^ 63) :
    ∃ val ok next_idx,
      decode_varint_cursor src pos = .ok (val, ok, next_idx) ∧
      (ok = false → val = 0 ∧ next_idx = pos) ∧
      (ok = true →
        0 ≤ pos.toInt ∧ pos.toInt < (src.size : Int) ∧
        next_idx.toInt ≤ (src.size : Int) ∧
        pos.toInt < next_idx.toInt ∧
        ∃ hp : pos.toInt.toNat < src.size,
          next_idx.toInt = pos.toInt + (quic_varint_len (src[pos.toInt.toNat]'hp)).toNat ∧
          val ≤ QUIC_VARINT_MAX) := by
  have hli : (Hiss.len src).toInt = (src.size : Int) := int64_toInt_ofNat_lt (by omega)
  by_cases hpos : ((pos >= 0) && (pos < Hiss.len src)) = true
  · have hbounds : 0 ≤ pos.toInt ∧ pos.toInt < (src.size : Int) := by
      simp only [Bool.and_eq_true, decide_eq_true_eq] at hpos
      have h0 : (0 : Int) ≤ pos.toInt := Int64.le_iff_toInt_le.mp hpos.1
      have h1 : pos.toInt < (Hiss.len src).toInt := Int64.lt_iff_toInt_lt.mp hpos.2
      exact ⟨h0, by omega⟩
    have hp : pos.toInt.toNat < src.size := by omega
    let first := src[pos.toInt.toNat]'hp
    have hget : Hiss.get src pos = .ok first := get_of_bounds src pos hbounds.1 hp
    have hqmax : QUIC_VARINT_MAX.toNat = 2 ^ 62 - 1 := by decide
    have hp64 : ((2 ^ 64 : Nat) : Int) = 18446744073709551616 := rfl
    unfold decode_varint_cursor
    simp only [hpos, Bool.not_true, Bool.false_eq_true, ↓reduceIte, hget,
      bind, Except.bind, pure, Except.pure]
    rcases quic_varint_len_valid_values first with hv | hv | hv | hv
    · have hcast1 : (Hiss.cast (1 : UInt8) : Int64) = 1 := by decide
      have hnext_ti : (pos + 1).toInt = pos.toInt + 1 := by
        rw [Int64.toInt_add, show (1 : Int64).toInt = 1 from rfl]
        unfold Int.bmod; dsimp only; rw [hp64]
        rw [Int.emod_eq_of_lt (by omega) (by omega), ite_eq_left (by omega)]
      rw [hv, hcast1]
      have hle_ok : (pos + 1) <= Hiss.len src := Int64.le_iff_toInt_le.mpr (by omega)
      have hv1_lt : (Hiss.cast (first &&& 0x3F) : UInt64) ≤ QUIC_VARINT_MAX := by
        apply UInt64.le_iff_toNat_le.mpr
        rw [cast_u8_u64_eq, hqmax]
        change ((first &&& 0x3F).toBitVec.setWidth 64).toNat ≤ 2 ^ 62 - 1
        rw [BitVec.toNat_setWidth, Nat.mod_eq_of_lt (by have := (first &&& 0x3F).toBitVec.isLt; omega)]
        change first.toNat &&& 63 ≤ 2 ^ 62 - 1
        rw [Nat.and_two_pow_sub_one_eq_mod _ 6]
        have := Nat.mod_lt first.toNat (by omega : 0 < 64)
        omega
      refine ⟨Hiss.cast (first &&& 0x3F), true, pos + 1, ?_,
        (fun h => by cases h), (fun _ => ⟨hbounds.1, hbounds.2, by omega, by omega, hp, ?_, hv1_lt⟩)⟩
      · simp only [hle_ok, decide_true, Bool.not_true, Bool.false_eq_true, ↓reduceIte,
          beq_self_eq_true]
      · rw [show quic_varint_len (src[pos.toInt.toNat]'hp) = 1 from hv]; simpa using hnext_ti
    · have hcast2 : (Hiss.cast (2 : UInt8) : Int64) = 2 := by decide
      have hnext_ti : (pos + 2).toInt = pos.toInt + 2 := by
        rw [Int64.toInt_add, show (2 : Int64).toInt = 2 from rfl]
        unfold Int.bmod; dsimp only; rw [hp64]
        rw [Int.emod_eq_of_lt (by omega) (by omega), ite_eq_left (by omega)]
      rw [hv, hcast2]
      by_cases hle_ok : (pos + 2) <= Hiss.len src
      · have hle_n : (pos + 2).toInt ≤ (src.size : Int) := by
          have := Int64.le_iff_toInt_le.mp hle_ok; omega
        obtain ⟨v, hv_eq, hv_lt⟩ := varint_read_2_bound src pos first hbounds.1 (by omega) (by omega)
        have hv_le : v ≤ QUIC_VARINT_MAX := UInt64.le_iff_toNat_le.mpr (by omega)
        refine ⟨v, true, pos + 2, ?_, (fun h => by cases h),
          (fun _ => ⟨hbounds.1, hbounds.2, hle_n, by omega, hp, ?_, hv_le⟩)⟩
        · simp only [hle_ok, decide_true, Bool.not_true, Bool.false_eq_true, ↓reduceIte,
            show ((2 : Int64) == 1) = false by decide, beq_self_eq_true, hv_eq]
        · rw [show quic_varint_len (src[pos.toInt.toNat]'hp) = 2 from hv]; simpa using hnext_ti
      · refine ⟨0, false, pos, ?_, (fun _ => ⟨rfl, rfl⟩), (fun h => by cases h)⟩
        simp only [hle_ok, decide_false, Bool.not_false, ↓reduceIte]
    · have hcast4 : (Hiss.cast (4 : UInt8) : Int64) = 4 := by decide
      have hnext_ti : (pos + 4).toInt = pos.toInt + 4 := by
        rw [Int64.toInt_add, show (4 : Int64).toInt = 4 from rfl]
        unfold Int.bmod; dsimp only; rw [hp64]
        rw [Int.emod_eq_of_lt (by omega) (by omega), ite_eq_left (by omega)]
      rw [hv, hcast4]
      by_cases hle_ok : (pos + 4) <= Hiss.len src
      · have hle_n : (pos + 4).toInt ≤ (src.size : Int) := by
          have := Int64.le_iff_toInt_le.mp hle_ok; omega
        obtain ⟨v, hv_eq, hv_lt⟩ := varint_read_4_bound src pos first hbounds.1 (by omega) (by omega)
        have hv_le : v ≤ QUIC_VARINT_MAX := UInt64.le_iff_toNat_le.mpr (by omega)
        refine ⟨v, true, pos + 4, ?_, (fun h => by cases h),
          (fun _ => ⟨hbounds.1, hbounds.2, hle_n, by omega, hp, ?_, hv_le⟩)⟩
        · simp only [hle_ok, decide_true, Bool.not_true, Bool.false_eq_true, ↓reduceIte,
            show ((4 : Int64) == 1) = false by decide,
            show ((4 : Int64) == 2) = false by decide, beq_self_eq_true, hv_eq]
        · rw [show quic_varint_len (src[pos.toInt.toNat]'hp) = 4 from hv]; simpa using hnext_ti
      · refine ⟨0, false, pos, ?_, (fun _ => ⟨rfl, rfl⟩), (fun h => by cases h)⟩
        simp only [hle_ok, decide_false, Bool.not_false, ↓reduceIte]
    · have hcast8 : (Hiss.cast (8 : UInt8) : Int64) = 8 := by decide
      have hnext_ti : (pos + 8).toInt = pos.toInt + 8 := by
        rw [Int64.toInt_add, show (8 : Int64).toInt = 8 from rfl]
        unfold Int.bmod; dsimp only; rw [hp64]
        rw [Int.emod_eq_of_lt (by omega) (by omega), ite_eq_left (by omega)]
      rw [hv, hcast8]
      by_cases hle_ok : (pos + 8) <= Hiss.len src
      · have hle_n : (pos + 8).toInt ≤ (src.size : Int) := by
          have := Int64.le_iff_toInt_le.mp hle_ok; omega
        obtain ⟨v, hv_eq, hv_lt⟩ := varint_read_8_bound src pos first hbounds.1 (by omega) (by omega)
        have hv_le : v ≤ QUIC_VARINT_MAX := UInt64.le_iff_toNat_le.mpr (by omega)
        refine ⟨v, true, pos + 8, ?_, (fun h => by cases h),
          (fun _ => ⟨hbounds.1, hbounds.2, hle_n, by omega, hp, ?_, hv_le⟩)⟩
        · simp only [hle_ok, decide_true, Bool.not_true, Bool.false_eq_true, ↓reduceIte,
            show ((8 : Int64) == 1) = false by decide,
            show ((8 : Int64) == 2) = false by decide,
            show ((8 : Int64) == 4) = false by decide, hv_eq]
        · rw [show quic_varint_len (src[pos.toInt.toNat]'hp) = 8 from hv]; simpa using hnext_ti
      · refine ⟨0, false, pos, ?_, (fun _ => ⟨rfl, rfl⟩), (fun h => by cases h)⟩
        simp only [hle_ok, decide_false, Bool.not_false, ↓reduceIte]
  · have hpos_f : ((pos >= 0) && (pos < Hiss.len src)) = false := Bool.eq_false_iff.mpr hpos
    refine ⟨0, false, pos, ?_, (fun _ => ⟨rfl, rfl⟩), (fun h => by cases h)⟩
    unfold decode_varint_cursor
    simp only [hpos_f, Bool.not_false, ↓reduceIte, pure, Except.pure]

theorem decode_varint_cursor_truncated_rollback (src : Array UInt8) (pos : Int64)
    (hsz : src.size + 8 < 2 ^ 63) (h0 : 0 ≤ pos.toInt) (hlt : pos.toInt < (src.size : Int))
    (htrunc : src.size < pos.toInt.toNat +
      (quic_varint_len (src[pos.toInt.toNat]'(by omega))).toNat) :
    decode_varint_cursor src pos = .ok (0, false, pos) := by
  obtain ⟨val, ok, next_idx, heq, hfalse, htrue⟩ :=
    decode_varint_cursor_total_and_bounds src pos hsz
  cases ok with
  | false => obtain ⟨rfl, rfl⟩ := hfalse rfl; exact heq
  | true =>
    obtain ⟨_, _, hle, _, hp, hnx, _⟩ := htrue rfl
    omega

-- ---- WireHpack: RFC 7541 multibyte overflow, 9-byte cap & exact decode -----

theorem wire_hpack_decode_multibyte_high_offset
    (src : Array UInt8) (off init_off max_p : UInt64)
    (h : off > 0x7FFFFFFFFFFFFFFF) :
    WingModels.WireHpack.decode_hpack_int_multibyte src off init_off max_p =
      .ok (0, false, init_off) := by
  have hno : ¬(off <= 0x7FFFFFFFFFFFFFFF) := fun hle => absurd h (UInt64.not_lt.mpr hle)
  unfold WingModels.WireHpack.decode_hpack_int_multibyte
  simp [hno, pure, Except.pure]

theorem wire_hpack_decode_multibyte_oob
    (src : Array UInt8) (off init_off max_p : UInt64)
    (hsz : src.size < 2 ^ 63) (h1 : off ≤ 0x7FFFFFFFFFFFFFFF) (h2 : off.toNat > src.size) :
    WingModels.WireHpack.decode_hpack_int_multibyte src off init_off max_p =
      .ok (0, false, init_off) := by
  have hlt63 : off.toBitVec.toNat < 2 ^ 63 := by
    have := UInt64.le_iff_toNat_le.mp h1
    change off.toBitVec.toNat ≤ 9223372036854775807 at this; omega
  have hti : (Hiss.cast off : Int64).toInt = (off.toNat : Int) := by
    rw [cast_u64_i64_eq]
    change off.toBitVec.toInt = (off.toNat : Int)
    rw [BitVec.toInt_eq_toNat_bmod]; unfold Int.bmod; dsimp only
    rw [Int.emod_eq_of_lt (by omega) (by omega), ite_eq_left (by omega)]
    rfl
  have hli : (Hiss.len src).toInt = (src.size : Int) := int64_toInt_ofNat_lt hsz
  have hno : ¬(((Hiss.cast off : Int64) >= 0) && ((Hiss.cast off : Int64) <= Hiss.len src)) = true := by
    simp only [Bool.and_eq_true, decide_eq_true_eq]
    intro ⟨_, hle⟩
    have := Int64.le_iff_toInt_le.mp hle; omega
  have hno_f : (((Hiss.cast off : Int64) >= 0) && ((Hiss.cast off : Int64) <= Hiss.len src)) = false :=
    Bool.eq_false_iff.mpr hno
  unfold WingModels.WireHpack.decode_hpack_int_multibyte
  simp only [h1, decide_true, Bool.not_true, Bool.false_eq_true, ↓reduceIte,
    hno_f, Bool.not_false, pure, Except.pure]

private def hpackContSumAt (src : Array UInt8) (pos m : Nat) : Nat → Nat
  | 0 => 0
  | k + 1 =>
    (src[pos]! &&& 0x7F).toNat * 2 ^ m + hpackContSumAt src (pos + 1) (m + 7) k

private theorem hpack_term_toNat (nb : UInt8) (m : Int64) (hm0 : 0 ≤ m.toInt) (hm56 : m.toInt ≤ 56) :
    (Hiss.shl (Hiss.cast (nb &&& 0x7F) : UInt64) (Hiss.cast m : UInt64)).toNat =
      (nb &&& 0x7F).toNat * 2 ^ m.toInt.toNat := by
  have hlow : (nb &&& 0x7F).toNat < 128 := by
    change nb.toNat &&& 127 < 128
    rw [Nat.and_two_pow_sub_one_eq_mod _ 7]; exact Nat.mod_lt _ (by omega)
  have hcast_nb : (Hiss.cast (nb &&& 0x7F) : UInt64).toNat = (nb &&& 0x7F).toNat := by
    rw [cast_u8_u64_eq]
    change ((nb &&& 0x7F).toBitVec.setWidth 64).toNat = _
    rw [BitVec.toNat_setWidth, Nat.mod_eq_of_lt (by omega)]
    rfl
  have hcast_m : (Hiss.cast m : UInt64).toNat = m.toInt.toNat := by
    rw [cast_i64_u64_eq]
    change m.toBitVec.toNat = _
    have hlt := m.toBitVec.isLt
    have hti : m.toBitVec.toInt = m.toInt := rfl
    rw [BitVec.toInt_eq_toNat_bmod] at hti; unfold Int.bmod at hti; dsimp only at hti
    split at hti <;> omega
  have hpow_le : 2 ^ m.toInt.toNat ≤ 2 ^ 56 := Nat.pow_le_pow_right (by omega) (by omega)
  have hprod_lt : (nb &&& 0x7F).toNat * 2 ^ m.toInt.toNat < 2 ^ 64 := by
    have h128 : 128 * 2 ^ 56 = 2 ^ 63 := by rw [show (128 : Nat) = 2 ^ 7 from rfl, ← Nat.pow_add]
    have h64 : 2 ^ 63 < 2 ^ 64 := Nat.pow_lt_pow_right (by omega) (by omega)
    have h1 : (nb &&& 0x7F).toNat * 2 ^ m.toInt.toNat < 128 * 2 ^ m.toInt.toNat :=
      Nat.mul_lt_mul_of_pos_right hlow (Nat.pow_pos (by omega))
    have h2 : 128 * 2 ^ m.toInt.toNat ≤ 128 * 2 ^ 56 := Nat.mul_le_mul_left 128 hpow_le
    omega
  change (UInt64.ofBitVec (BitVec.ofInt 64
    (((Hiss.cast (nb &&& 0x7F) : UInt64).toNat : Int) *
      ((2 ^ (Int.emod ((Hiss.cast m : UInt64).toNat : Int) (64 : Int)).toNat : Nat) : Int)))).toNat = _
  have he : (Int.emod ((Hiss.cast m : UInt64).toNat : Int) (64 : Int)).toNat = m.toInt.toNat := by
    rw [hcast_m, show (m.toInt.toNat : Int).emod (64 : Int) = ((m.toInt.toNat % 64 : Nat) : Int) from rfl,
      Nat.mod_eq_of_lt (by omega)]; rfl
  rw [he, hcast_nb, ← Int.natCast_mul, BitVec.ofInt_natCast]
  change (((nb &&& 0x7F).toNat * 2 ^ m.toInt.toNat) % 2 ^ 64) = _
  exact Nat.mod_eq_of_lt hprod_lt

private theorem multibyteGo_exact_spec (src : Array UInt8) (hsz : src.size < 2 ^ 63)
    (cur : Int64) (hcur0 : 0 ≤ cur.toInt) (init_off : UInt64)
    (n start : Nat) (hbound : cur.toInt + (start : Int) + (n : Int) ≤ (src.size : Int))
    (val : UInt64) (m : Int64) (hm0 : 0 ≤ m.toInt) (hm56 : m.toInt ≤ 56) :
    ∃ v ok off',
      multibyteGo src cur init_off (List.range' start n) val m = .ok (v, ok, off') ∧
      (ok = false → v = 0 ∧ off' = init_off) ∧
      (ok = true →
        ∃ k, 1 ≤ k ∧
          m.toInt.toNat + 7 * (k - 1) ≤ 56 ∧
          off'.toNat = cur.toInt.toNat + start + k ∧
          off'.toNat ≤ src.size ∧
          v.toNat = val.toNat + hpackContSumAt src (cur.toInt.toNat + start) m.toInt.toNat k ∧
          (src[cur.toInt.toNat + start + k - 1]! &&& 0x80) = 0 ∧
          (∀ j, j < k - 1 → (src[cur.toInt.toNat + start + j]! &&& 0x80) ≠ 0)) := by
  induction n generalizing start val m with
  | zero =>
    exact ⟨0, false, init_off, rfl, fun _ => ⟨rfl, rfl⟩, fun h => by cases h⟩
  | succ n' ih =>
    have hk : cur.toInt + (start : Int) < (src.size : Int) := by omega
    have hp64 : ((2 ^ 64 : Nat) : Int) = 18446744073709551616 := rfl
    have hli : (Hiss.len src).toInt = (src.size : Int) := int64_toInt_ofNat_lt hsz
    have hki : (Int64.ofNat start).toInt = (start : Int) := int64_toInt_ofNat_lt (by omega)
    have hi_ti : (cur + Int64.ofNat start).toInt = cur.toInt + (start : Int) := by
      rw [Int64.toInt_add, hki]; unfold Int.bmod; dsimp only; rw [hp64]
      rw [Int.emod_eq_of_lt (by omega) (by omega), ite_eq_left (by omega)]
    have hpos_eq : (cur + Int64.ofNat start).toInt.toNat = cur.toInt.toNat + start := by omega
    have hpos_lt : cur.toInt.toNat + start < src.size := by omega
    have hcond : ((cur + Int64.ofNat start >= 0) && (cur + Int64.ofNat start < Hiss.len src)) = true := by
      simp only [Bool.and_eq_true, decide_eq_true_eq]
      exact ⟨Int64.le_iff_toInt_le.mpr (by change (0 : Int) ≤ _; omega),
        Int64.lt_iff_toInt_lt.mpr (by omega)⟩
    have hgi : Hiss.get src (cur + Int64.ofNat start) = .ok (src[cur.toInt.toNat + start]!) := by
      rw [get_of_bounds src _ (by omega) (by omega), getElem!_pos src _ hpos_lt]
      congr 1; exact array_getElem_eq src (by omega) hpos_lt hpos_eq
    rw [List.range'_succ]
    unfold multibyteGo
    simp only [hcond, Bool.not_true, Bool.false_eq_true, ↓reduceIte, hgi,
      bind, Except.bind, pure, Except.pure]
    let nb := src[cur.toInt.toNat + start]!
    let term := Hiss.shl (Hiss.cast (nb &&& 0x7F) : UInt64) (Hiss.cast m : UInt64)
    have hterm_n : term.toNat = (nb &&& 0x7F).toNat * 2 ^ m.toInt.toNat :=
      hpack_term_toNat nb m hm0 hm56
    by_cases hfit : val <= 0xFFFFFFFFFFFFFFFF - term
    · have hfit_n : val.toNat + term.toNat < 2 ^ 64 := by
        have hle := UInt64.le_iff_toNat_le.mp hfit
        have ht_lt : term.toNat < 2 ^ 64 := term.toBitVec.isLt
        have hsub : (0xFFFFFFFFFFFFFFFF - term).toNat = 0xFFFFFFFFFFFFFFFF - term.toNat := by
          rw [UInt64.toNat_sub_of_le 0xFFFFFFFFFFFFFFFF term (by
            apply UInt64.le_iff_toNat_le.mpr
            change term.toNat ≤ 18446744073709551615; omega)]
          rfl
        rw [hsub] at hle; omega
      have hadd_n : (val + term).toNat = val.toNat + (nb &&& 0x7F).toNat * 2 ^ m.toInt.toNat := by
        rw [UInt64.toNat_add, Nat.mod_eq_of_lt hfit_n, hterm_n]
      rw [ite_eq_right (by
        intro hlt
        exact absurd (decide_eq_true hfit) (by
          cases hd : decide (val ≤ 0xFFFFFFFFFFFFFFFF - term)
          · simp
          · exfalso; rw [hd] at hlt; cases hlt))]
      by_cases hdone : (nb &&& 0x80) == 0
      · have hi1_ti : (cur + Int64.ofNat start + 1).toInt = cur.toInt + (start : Int) + 1 := by
          rw [Int64.toInt_add, hi_ti, show (1 : Int64).toInt = 1 from rfl]
          unfold Int.bmod; dsimp only; rw [hp64]
          rw [Int.emod_eq_of_lt (by omega) (by omega), ite_eq_left (by omega)]
        have hcu_n : (Hiss.cast (cur + Int64.ofNat start + 1) : UInt64).toNat =
            cur.toInt.toNat + start + 1 := by
          rw [cast_i64_u64_eq]
          change (cur + Int64.ofNat start + 1).toBitVec.toNat = _
          have hbv := (cur + Int64.ofNat start + 1).toBitVec.isLt
          have hti : (cur + Int64.ofNat start + 1).toBitVec.toInt = cur.toInt + (start : Int) + 1 := hi1_ti
          rw [BitVec.toInt_eq_toNat_bmod] at hti; unfold Int.bmod at hti; dsimp only at hti
          split at hti <;> omega
        rw [ite_eq_left hdone]
        refine ⟨val + term, true, (Hiss.cast (cur + Int64.ofNat start + 1) : UInt64),
          rfl, (fun h => by cases h), fun _ => ⟨1, by omega, by omega, hcu_n, by omega, ?_, ?_, ?_⟩⟩
        · simp [hpackContSumAt, hadd_n, nb]
        · simpa [nb] using beq_iff_eq.mp hdone
        · intro j hj; omega
      · have hcont : (nb &&& 0x80) ≠ 0 := fun h => hdone (beq_iff_eq.mpr h)
        rw [ite_eq_right hdone]
        have hm1_ti : (m + 7).toInt = m.toInt + 7 := by
          rw [Int64.toInt_add, show (7 : Int64).toInt = 7 from rfl]
          unfold Int.bmod; dsimp only; rw [hp64]
          rw [Int.emod_eq_of_lt (by omega) (by omega), ite_eq_left (by omega)]
        by_cases hm_ok : m + 7 <= 56
        · have hm1_le : (m + 7).toInt ≤ 56 := by
            have := Int64.le_iff_toInt_le.mp hm_ok
            have h56 : (56 : Int64).toInt = 56 := rfl; omega
          rw [ite_eq_right (by simp [hm_ok])]
          obtain ⟨v, ok, off', hrun, hfalse, htrue⟩ :=
            ih (start + 1) (by omega) (val + term) (m + 7) (by omega) hm1_le
          refine ⟨v, ok, off', hrun, hfalse, ?_⟩
          intro hok
          obtain ⟨k', hk'1, hk'm, hk'off, hk'sz, hk'sum, hk'last, hk'prev⟩ := htrue hok
          refine ⟨k' + 1, by omega, by omega, by omega, hk'sz, ?_, ?_, ?_⟩
          · rw [hk'sum, hadd_n]
            have hm1_n : (m + 7).toInt.toNat = m.toInt.toNat + 7 := by omega
            have hidx_eq : cur.toInt.toNat + (start + 1) = cur.toInt.toNat + start + 1 := by omega
            rw [hm1_n, hidx_eq]
            simp only [hpackContSumAt, nb]
            omega
          · have hidx_eq : cur.toInt.toNat + (start + 1) + k' - 1 =
                cur.toInt.toNat + start + (k' + 1) - 1 := by omega
            rw [← hidx_eq]; exact hk'last
          · intro j hj
            cases j with
            | zero => simpa [nb] using hcont
            | succ j' =>
              have hidx_eq : cur.toInt.toNat + start + (j' + 1) =
                  cur.toInt.toNat + (start + 1) + j' := by omega
              rw [hidx_eq]; exact hk'prev j' (by omega)
        · rw [ite_eq_left (by simp [hm_ok])]
          exact ⟨0, false, init_off, rfl, fun _ => ⟨rfl, rfl⟩, fun h => by cases h⟩
    · rw [ite_eq_left (by
        have h' : decide (val ≤ 0xFFFFFFFFFFFFFFFF - term) = false := decide_eq_false hfit
        change (!(decide (val ≤ 0xFFFFFFFFFFFFFFFF - term))) = true
        rw [h']; rfl)]
      exact ⟨0, false, init_off, rfl, fun _ => ⟨rfl, rfl⟩, fun h => by cases h⟩

private theorem except_bind_congr {α β : Type} {x y : Res α} {f g : α → Res β}
    (hx : x = y) (hf : ∀ a, f a = g a) : (x >>= f) = (y >>= g) := by
  subst hx; rw [show f = g from funext hf]

private theorem decode_hpack_int_multibyte_eq_go
    (src : Array UInt8) (off init_off max_p : UInt64)
    (hsz : src.size < 2 ^ 63) (hhi : off ≤ 0x7FFFFFFFFFFFFFFF) (hle_sz : off.toNat ≤ src.size) :
    WingModels.WireHpack.decode_hpack_int_multibyte src off init_off max_p =
      multibyteGo src (Hiss.cast off : Int64) init_off (List.range (src.size - off.toNat)) max_p 0 := by
  have hlt63 : off.toBitVec.toNat < 2 ^ 63 := by
    have := UInt64.le_iff_toNat_le.mp hhi
    change off.toBitVec.toNat ≤ 9223372036854775807 at this; omega
  have hcur_ti : (Hiss.cast off : Int64).toInt = (off.toNat : Int) := by
    rw [cast_u64_i64_eq]
    change off.toBitVec.toInt = _
    rw [BitVec.toInt_eq_toNat_bmod]; unfold Int.bmod; dsimp only
    rw [Int.emod_eq_of_lt (by omega) (by omega), ite_eq_left (by omega)]
    rfl
  have hli : (Hiss.len src).toInt = (src.size : Int) := int64_toInt_ofNat_lt hsz
  have hcur_ok : (((Hiss.cast off : Int64) >= 0) &&
      ((Hiss.cast off : Int64) <= Hiss.len src)) = true := by
    simp only [Bool.and_eq_true, decide_eq_true_eq]
    exact ⟨Int64.le_iff_toInt_le.mpr (by change (0 : Int) ≤ _; omega),
      Int64.le_iff_toInt_le.mpr (by omega)⟩
  have hrc : Hiss.rangeCount (Hiss.cast off : Int64) (Hiss.len src) = src.size - off.toNat := by
    unfold Hiss.rangeCount; rw [hcur_ti, hli]
    split <;> omega
  have hbridge : ∀ ks : List Nat, ∀ cur_off val : UInt64, ∀ m : Int64,
      (∀ k ∈ ks, (Hiss.cast off : Int64).toInt + (k : Int) < (src.size : Int)) →
      (do
        let __s ← forIn (m := Res) ks
            ((none : Option (UInt64 × Bool × UInt64)), cur_off, false, val, m)
            fun k __s => do
              let i : Int64 := (Hiss.cast off : Int64) + Int64.ofNat k
              if !((i >= 0) && (i < Hiss.len src)) then
                pure (ForInStep.done (none, __s.snd.fst, __s.snd.snd.fst,
                  __s.snd.snd.snd.fst, __s.snd.snd.snd.snd))
              else do
                let nb ← Hiss.get src i
                let next_off := (Hiss.cast (i + 1) : UInt64)
                let term := Hiss.shl (Hiss.cast (nb &&& 0x7F) : UInt64)
                  (Hiss.cast __s.snd.snd.snd.snd : UInt64)
                if !(__s.snd.snd.snd.fst <= 0xFFFFFFFFFFFFFFFF - term) then
                  pure (ForInStep.done (some (0, false, if !__s.snd.snd.fst then init_off else next_off),
                    if !__s.snd.snd.fst then init_off else next_off, __s.snd.snd.fst,
                    __s.snd.snd.snd.fst, __s.snd.snd.snd.snd))
                else
                  let val' := __s.snd.snd.snd.fst + term
                  let m' := __s.snd.snd.snd.snd + 7
                  if (nb &&& 0x80) == 0 then
                    pure (ForInStep.done (some (val', true, next_off), next_off, true, val', m'))
                  else if !(m' <= 56) then
                    pure (ForInStep.done (some (0, false, if !__s.snd.snd.fst then init_off else next_off),
                      if !__s.snd.snd.fst then init_off else next_off, __s.snd.snd.fst, val', m'))
                  else
                    pure (ForInStep.yield (none, next_off, __s.snd.snd.fst, val', m'))
        match __s.fst with
        | some r => pure r
        | none => pure (0, false, if !__s.snd.snd.fst then init_off else __s.snd.fst)) =
      multibyteGo src (Hiss.cast off : Int64) init_off ks val m := by
    intro ks
    induction ks with
    | nil => intro _ _ _ _; rfl
    | cons k ks ih =>
      intro cur_off val m hks
      have hk := hks k List.mem_cons_self
      have hrest : ∀ j ∈ ks, (Hiss.cast off : Int64).toInt + (j : Int) < (src.size : Int) :=
        fun j hj => hks j (List.mem_cons_of_mem _ hj)
      have hp64 : ((2 ^ 64 : Nat) : Int) = 18446744073709551616 := rfl
      have hki : (Int64.ofNat k).toInt = (k : Int) := int64_toInt_ofNat_lt (by omega)
      have hi_ti : ((Hiss.cast off : Int64) + Int64.ofNat k).toInt =
          (Hiss.cast off : Int64).toInt + (k : Int) := by
        rw [Int64.toInt_add, hki]; unfold Int.bmod; dsimp only; rw [hp64]
        rw [Int.emod_eq_of_lt (by omega) (by omega), ite_eq_left (by omega)]
      have hb : (((Hiss.cast off : Int64) + Int64.ofNat k >= 0) &&
          ((Hiss.cast off : Int64) + Int64.ofNat k < Hiss.len src)) = true := by
        simp only [Bool.and_eq_true, decide_eq_true_eq]
        exact ⟨Int64.le_iff_toInt_le.mpr (by change (0 : Int) ≤ _; omega),
          Int64.lt_iff_toInt_lt.mpr (by omega)⟩
      unfold multibyteGo
      dsimp only
      rw [List.forIn_cons]
      have hnb_if : (!(((Hiss.cast off : Int64) + Int64.ofNat k >= 0) &&
          ((Hiss.cast off : Int64) + Int64.ofNat k < Hiss.len src))) = false := by rw [hb]; rfl
      rw [hnb_if]
      cases hget : Hiss.get src ((Hiss.cast off : Int64) + Int64.ofNat k) with
      | error e => rfl
      | ok nb =>
        dsimp only [bind, Except.bind, pure, Except.pure]
        by_cases hf : val <= 0xFFFFFFFFFFFFFFFF -
            Hiss.shl (Hiss.cast (nb &&& 0x7F) : UInt64) (Hiss.cast m : UInt64)
        · simp only [hf, decide_true, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
          cases hd : ((nb &&& 0x80) == 0)
          · simp only [Bool.false_eq_true, ↓reduceIte]
            by_cases hm : m + 7 <= 56
            · simp only [hm, decide_true, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
              exact ih (Hiss.cast ((Hiss.cast off : Int64) + Int64.ofNat k + 1) : UInt64)
                (val + Hiss.shl (Hiss.cast (nb &&& 0x7F) : UInt64) (Hiss.cast m : UInt64))
                (m + 7) hrest
            · simp only [hm, decide_false, Bool.not_false, ↓reduceIte]
          · simp only [↓reduceIte]
        · simp only [hf, decide_false, Bool.not_false, Bool.false_eq_true, ↓reduceIte]
  have hks_all : ∀ k ∈ List.range (src.size - off.toNat),
      (Hiss.cast off : Int64).toInt + (k : Int) < (src.size : Int) :=
    fun k hk => by have := List.mem_range.mp hk; omega
  unfold WingModels.WireHpack.decode_hpack_int_multibyte
  simp only [hhi, hcur_ok, decide_true, Bool.not_true, Bool.false_eq_true, ↓reduceIte, hrc]
  rw [Std.Legacy.Range.forIn_eq_forIn_range', ← List.range_eq_range',
    show [:src.size - off.toNat].size = src.size - off.toNat by simp [Std.Legacy.Range.size],
    ← hbridge (List.range (src.size - off.toNat)) off max_p 0 hks_all]
  apply except_bind_congr
  · congr 1; funext k __s
    by_cases hb : ((Hiss.cast off : Int64) + Int64.ofNat k >= 0) &&
        ((Hiss.cast off : Int64) + Int64.ofNat k < Hiss.len src)
    · simp only [hb, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
      cases Hiss.get src ((Hiss.cast off : Int64) + Int64.ofNat k) with
      | error _ => rfl
      | ok nb =>
        dsimp only [bind, Except.bind, pure, Except.pure]
        by_cases hf : __s.snd.snd.snd.fst ≤ 0xFFFFFFFFFFFFFFFF -
            Hiss.shl (Hiss.cast (nb &&& 0x7F) : UInt64)
              (Hiss.cast __s.snd.snd.snd.snd : UInt64)
        · simp only [hf, decide_true, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
          cases ((nb &&& 0x80) == 0)
          · simp only [Bool.false_eq_true, ↓reduceIte]
            by_cases hm : __s.snd.snd.snd.snd + 7 ≤ 56
            · simp only [hm, decide_true, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
            · simp only [hm, decide_false, Bool.not_false, ↓reduceIte]
              cases __s.snd.snd.fst <;> rfl
          · simp only [↓reduceIte]
        · simp only [hf, decide_false, Bool.not_false, ↓reduceIte]
          cases __s.snd.snd.fst <;> rfl
    · have hbf := Bool.eq_false_iff.mpr hb
      simp only [hbf, Bool.not_false, ↓reduceIte]
  · intro x; cases x.fst <;> cases x.snd.snd.fst <;> rfl

theorem wire_hpack_decode_multibyte_exact_spec
    (src : Array UInt8) (off init_off max_p : UInt64) (hsz : src.size < 2 ^ 63) :
    ∃ v ok off',
      WingModels.WireHpack.decode_hpack_int_multibyte src off init_off max_p =
        .ok (v, ok, off') ∧
      (ok = false → v = 0 ∧ off' = init_off) ∧
      (ok = true →
        ∃ k, 1 ≤ k ∧ k ≤ 9 ∧
          off'.toNat = off.toNat + k ∧
          off'.toNat ≤ src.size ∧
          v.toNat = max_p.toNat + hpackContSumAt src off.toNat 0 k ∧
          (src[off.toNat + k - 1]! &&& 0x80) = 0 ∧
          (∀ j, j < k - 1 → (src[off.toNat + j]! &&& 0x80) ≠ 0)) := by
  by_cases hhi : off <= 0x7FFFFFFFFFFFFFFF
  · by_cases hle_sz : off.toNat ≤ src.size
    · have hlt63 : off.toBitVec.toNat < 2 ^ 63 := by
        have := UInt64.le_iff_toNat_le.mp hhi
        change off.toBitVec.toNat ≤ 9223372036854775807 at this; omega
      have hcur_ti : (Hiss.cast off : Int64).toInt = (off.toNat : Int) := by
        rw [cast_u64_i64_eq]
        change off.toBitVec.toInt = _
        rw [BitVec.toInt_eq_toNat_bmod]; unfold Int.bmod; dsimp only
        rw [Int.emod_eq_of_lt (by omega) (by omega), ite_eq_left (by omega)]
        rfl
      have hcur_n : (Hiss.cast off : Int64).toInt.toNat = off.toNat := by omega
      have hrun := decode_hpack_int_multibyte_eq_go src off init_off max_p hsz hhi hle_sz
      rw [List.range_eq_range'] at hrun
      obtain ⟨v, ok, off', hgo, hfalse, htrue⟩ :=
        multibyteGo_exact_spec src hsz (Hiss.cast off : Int64) (by omega) init_off
          (src.size - off.toNat) 0 (by omega) max_p 0 (by decide) (by decide)
      refine ⟨v, ok, off', hrun.trans hgo, hfalse, ?_⟩
      intro hok
      obtain ⟨k, hk1, hkm, hkoff, hksz, hksum, hklast, hkprev⟩ := htrue hok
      have hm0 : (0 : Int64).toInt.toNat = 0 := by decide
      simp only [hm0, hcur_n, Nat.add_zero] at hkm hkoff hksum hklast hkprev
      exact ⟨k, hk1, by omega, hkoff, hksz, hksum, hklast, hkprev⟩
    · exact ⟨0, false, init_off,
        wire_hpack_decode_multibyte_oob src off init_off max_p hsz hhi (by omega),
        fun _ => ⟨rfl, rfl⟩, fun h => by cases h⟩
  · exact ⟨0, false, init_off,
      wire_hpack_decode_multibyte_high_offset src off init_off max_p
        (UInt64.lt_iff_toNat_lt.mpr (Nat.lt_of_not_ge fun hle => hhi (UInt64.le_iff_toNat_le.mpr hle))),
      fun _ => ⟨rfl, rfl⟩, fun h => by cases h⟩

theorem wire_hpack_decode_multibyte_too_long_reject
    (src : Array UInt8) (off init_off max_p : UInt64)
    (hsz : src.size < 2 ^ 63)
    (hcont : ∀ j, j < 9 → (src[off.toNat + j]! &&& 0x80) ≠ 0) :
    WingModels.WireHpack.decode_hpack_int_multibyte src off init_off max_p =
      .ok (0, false, init_off) := by
  obtain ⟨v, ok, off', heq, hfalse, htrue⟩ :=
    wire_hpack_decode_multibyte_exact_spec src off init_off max_p hsz
  cases ok with
  | false => obtain ⟨rfl, rfl⟩ := hfalse rfl; exact heq
  | true =>
    obtain ⟨k, hk1, hk9, _, _, _, hklast, _⟩ := htrue rfl
    have hidx : off.toNat + k - 1 = off.toNat + (k - 1) := by omega
    rw [hidx] at hklast
    exact absurd hklast (hcont (k - 1) (by omega))

theorem wire_hpack_decode_int_total_and_spec
    (src : Array UInt8) (off : UInt64) (p : UInt8) (hsz : src.size < 2 ^ 63) :
    ∃ v ok off',
      WingModels.WireHpack.hpack_decode_int src off p = .ok (v, ok, off') ∧
      (ok = false → v = 0 ∧ off' = off) ∧
      (ok = true →
        1 ≤ p.toNat ∧ p.toNat ≤ 8 ∧
        off.toNat < off'.toNat ∧ off'.toNat ≤ src.size ∧
        off'.toNat - off.toNat ≤ 10 ∧
        ∃ hp : off.toNat < src.size,
          let max_p : Nat := 2 ^ p.toNat - 1
          let first_v : Nat := (src[off.toNat]'hp).toNat &&& max_p
          (first_v < max_p → v.toNat = first_v ∧ off'.toNat = off.toNat + 1) ∧
          (first_v = max_p →
            ∃ k, 1 ≤ k ∧ k ≤ 9 ∧ off'.toNat = off.toNat + 1 + k ∧
              v.toNat = max_p + hpackContSumAt src (off.toNat + 1) 0 k)) := by
  by_cases hp_ok : ((p >= 1) && (p <= 8)) = true
  · have hp_range : 1 ≤ p.toNat ∧ p.toNat ≤ 8 := by
      simp only [Bool.and_eq_true, decide_eq_true_eq] at hp_ok
      exact ⟨UInt8.le_iff_toNat_le.mp hp_ok.1, UInt8.le_iff_toNat_le.mp hp_ok.2⟩
    by_cases hhi : off ≤ 0x7FFFFFFFFFFFFFFF
    · have hlt63 : off.toBitVec.toNat < 2 ^ 63 := by
        have := UInt64.le_iff_toNat_le.mp hhi
        change off.toBitVec.toNat ≤ 9223372036854775807 at this; omega
      have hti : (Hiss.cast off : Int64).toInt = (off.toNat : Int) := by
        rw [cast_u64_i64_eq]
        change off.toBitVec.toInt = _
        rw [BitVec.toInt_eq_toNat_bmod]; unfold Int.bmod; dsimp only
        rw [Int.emod_eq_of_lt (by omega) (by omega), ite_eq_left (by omega)]
        rfl
      have hli : (Hiss.len src).toInt = (src.size : Int) := int64_toInt_ofNat_lt hsz
      by_cases hp_in : off.toNat < src.size
      · have hbounds_ok : (((Hiss.cast off : Int64) >= 0) &&
            ((Hiss.cast off : Int64) < Hiss.len src)) = true := by
          simp only [Bool.and_eq_true, decide_eq_true_eq]
          exact ⟨Int64.le_iff_toInt_le.mpr (by change (0 : Int) ≤ _; omega),
            Int64.lt_iff_toInt_lt.mpr (by omega)⟩
        have hmask := wire_hpack_prefix_mask_spec p
        rw [if_pos hp_range] at hmask
        let max_prefix : UInt64 := UInt64.ofNat (2 ^ p.toNat - 1)
        let mask : UInt8 := Hiss.cast max_prefix
        let b : UInt8 := src[off.toNat]'hp_in
        let val : UInt64 := Hiss.cast (b &&& mask)
        have hpow_le : 2 ^ p.toNat ≤ 256 := by
          have := Nat.pow_le_pow_right (by omega : 0 < 2) hp_range.2; exact this
        have hmax_n : max_prefix.toNat = 2 ^ p.toNat - 1 := by
          change (2 ^ p.toNat - 1) % 2 ^ 64 = 2 ^ p.toNat - 1
          exact Nat.mod_eq_of_lt (by omega)
        have hmask_n : mask.toNat = 2 ^ p.toNat - 1 := by
          change (Hiss.cast max_prefix : UInt8).toNat = _
          rw [cast_u64_u8_eq]
          change (max_prefix.toBitVec.setWidth 8).toNat = _
          rw [BitVec.toNat_setWidth, show max_prefix.toBitVec.toNat = max_prefix.toNat from rfl,
            hmax_n, Nat.mod_eq_of_lt (by omega)]
        have hval_n : val.toNat = b.toNat &&& (2 ^ p.toNat - 1) := by
          change (Hiss.cast (b &&& mask) : UInt64).toNat = _
          rw [cast_u8_u64_eq]
          change ((b &&& mask).toBitVec.setWidth 64).toNat = _
          rw [BitVec.toNat_setWidth, Nat.mod_eq_of_lt (by have := (b &&& mask).toBitVec.isLt; omega)]
          change b.toNat &&& mask.toNat = _
          rw [hmask_n]
        have hval_le : val.toNat ≤ 2 ^ p.toNat - 1 := by
          rw [hval_n, Nat.and_two_pow_sub_one_eq_mod]
          have := Nat.mod_lt b.toNat (Nat.pow_pos (n := p.toNat) (by omega : 0 < 2))
          omega
        have hget : Hiss.get src (Hiss.cast off : Int64) = .ok b := by
          rw [get_of_bounds src _ (by omega) (by omega)]
          congr 1; exact array_getElem_eq src (by omega) hp_in (by omega)
        have hoff1_n : (off + 1).toNat = off.toNat + 1 := by
          rw [UInt64.toNat_add, show (1 : UInt64).toNat = 1 from rfl, Nat.mod_eq_of_lt (by omega)]
        have hhead : WingModels.WireHpack.hpack_decode_int src off p =
            (if !(val == max_prefix) then .ok (val, true, off + 1)
             else WingModels.WireHpack.decode_hpack_int_multibyte src (off + 1) off max_prefix) := by
          unfold WingModels.WireHpack.hpack_decode_int
          simp only [hp_ok, hhi, hbounds_ok, decide_true, Bool.not_true, Bool.false_eq_true,
            ↓reduceIte, hmask, hget, bind, Except.bind, pure, Except.pure]
          split
          · rfl
          · cases hmb : WingModels.WireHpack.decode_hpack_int_multibyte src (off + 1) off max_prefix with
            | error e => rfl
            | ok t => rcases t with ⟨_, _, _⟩; rfl
        by_cases hvm : val = max_prefix
        · have hfeq : b.toNat &&& (2 ^ p.toNat - 1) = 2 ^ p.toNat - 1 := by
            rw [← hval_n, hvm, hmax_n]
          simp only [hvm, beq_self_eq_true, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hhead
          obtain ⟨v, ok, off', hmb, hfalse, htrue⟩ :=
            wire_hpack_decode_multibyte_exact_spec src (off + 1) off max_prefix hsz
          refine ⟨v, ok, off', hhead.trans hmb, hfalse, ?_⟩
          intro hok
          obtain ⟨k, hk1, hk9, hkoff, hksz, hksum, _, _⟩ := htrue hok
          refine ⟨hp_range.1, hp_range.2, by omega, hksz, by omega, hp_in, ?_, ?_⟩
          · intro hlt
            change b.toNat &&& (2 ^ p.toNat - 1) < 2 ^ p.toNat - 1 at hlt
            omega
          · intro _
            exact ⟨k, hk1, hk9, by omega, by rw [hksum, hmax_n, hoff1_n]⟩
        · have hne : b.toNat &&& (2 ^ p.toNat - 1) ≠ 2 ^ p.toNat - 1 := fun he =>
            hvm (UInt64.eq_of_toBitVec_eq (BitVec.eq_of_toNat_eq (by
              change val.toNat = max_prefix.toNat
              rw [hval_n, hmax_n, he])))
          simp only [beq_false_of_ne hvm, Bool.not_false, ↓reduceIte] at hhead
          refine ⟨val, true, off + 1, hhead, (fun h => by cases h), fun _ =>
            ⟨hp_range.1, hp_range.2, by omega, by omega, by omega, hp_in, ?_, ?_⟩⟩
          · intro _; exact ⟨hval_n, hoff1_n⟩
          · intro heq; exact absurd heq hne
      · exact ⟨0, false, off, wire_hpack_decode_int_oob src off p hsz hhi (by omega),
          fun _ => ⟨rfl, rfl⟩, fun h => by cases h⟩
    · exact ⟨0, false, off,
        wire_hpack_decode_int_high_offset src off p
          (UInt64.lt_iff_toNat_lt.mpr (Nat.lt_of_not_ge fun hle => hhi (UInt64.le_iff_toNat_le.mpr hle))),
        fun _ => ⟨rfl, rfl⟩, fun h => by cases h⟩
  · have hbad : p < 1 ∨ p > 8 := by
      simp only [Bool.and_eq_true, decide_eq_true_eq, not_and] at hp_ok
      by_cases h1 : p ≥ 1
      · exact Or.inr (UInt8.lt_iff_toNat_lt.mpr
          (Nat.lt_of_not_ge fun hle => hp_ok h1 (UInt8.le_iff_toNat_le.mpr hle)))
      · exact Or.inl (UInt8.lt_iff_toNat_lt.mpr
          (Nat.lt_of_not_ge fun hle => h1 (UInt8.le_iff_toNat_le.mpr hle)))
    exact ⟨0, false, off, wire_hpack_decode_int_bad_prefix src off p hbad,
      fun _ => ⟨rfl, rfl⟩, fun h => by cases h⟩

end WingVerify.RfcWire
