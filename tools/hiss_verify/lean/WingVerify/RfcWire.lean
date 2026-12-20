-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

-- Formal proofs over `WingModels.RfcH3Quic`, `WingModels.RfcH2`,
-- `WingModels.RfcTls`, and `WingModels.WireBudget`. Pure kernel proofs.
import WingModels.RfcH3Quic
import WingModels.RfcH2
import WingModels.RfcTls
import WingModels.WireBudget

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

end WingVerify.RfcWire
