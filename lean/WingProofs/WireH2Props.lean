-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

import Hiss
import WingProofs.Gen.WireH2

namespace WingProofs.WireH2Props

open Hiss
open WingProofs.Gen.WireH2

private theorem u32_msb_iff (x : UInt32) :
    x.toBitVec.getLsbD 31 = decide (2 ^ 31 ≤ x.toNat) := by
  rw [BitVec.getLsbD_eq_getElem?_getD]
  have hlt : x.toNat < 2 ^ 32 := x.toBitVec.isLt
  simp only [BitVec.getElem?_eq_getElem (by omega : 31 < 32), Option.getD_some,
    BitVec.getElem_eq_testBit_toNat, Nat.testBit, Nat.shiftRight_eq_div_pow]
  have hnat : x.toBitVec.toNat = x.toNat := rfl
  rw [hnat]
  by_cases h : 2 ^ 31 ≤ x.toNat
  · have hd : x.toNat / 2 ^ 31 = 1 := by omega
    simp [h, hd]
  · have hd : x.toNat / 2 ^ 31 = 0 := by omega
    simp [h, hd]

private theorem u32_shr31_and1 (x : UInt32) :
    (Hiss.shr x 31) &&& 1 = if x.toBitVec.getLsbD 31 then 1 else 0 := by
  rw [Hiss.shr_u32_nat_eq]
  apply UInt32.toNat_inj.mp
  have hlt : x.toNat < 2 ^ 32 := x.toBitVec.isLt
  have hsh : (x >>> (UInt32.ofNat (31 % 32))).toNat = x.toNat / 2 ^ 31 := by
    rw [UInt32.toNat_shiftRight]
    have h31 : (UInt32.ofNat (31 % 32)).toNat % 32 = 31 := by decide
    rw [h31, Nat.shiftRight_eq_div_pow]
  rw [UInt32.toNat_and, hsh, show (1 : UInt32).toNat = 1 by decide, Nat.and_one_is_mod, u32_msb_iff]
  by_cases h : 2 ^ 31 ≤ x.toNat
  · have hd : x.toNat / 2 ^ 31 = 1 := by omega
    simp [h, hd]
  · have hd : x.toNat / 2 ^ 31 = 0 := by omega
    simp [h, hd]

private theorem u32_sub_toNat_cases (a b : UInt32) :
    (a - b).toNat = if b.toNat ≤ a.toNat then a.toNat - b.toNat else a.toNat + 2 ^ 32 - b.toNat := by
  have ha : a.toNat < 2 ^ 32 := a.toBitVec.isLt
  have hb : b.toNat < 2 ^ 32 := b.toBitVec.isLt
  change (a.toBitVec - b.toBitVec).toNat = _
  rw [BitVec.toNat_sub]
  have ha' : a.toBitVec.toNat = a.toNat := rfl
  have hb' : b.toBitVec.toNat = b.toNat := rfl
  rw [ha', hb']
  by_cases h : b.toNat ≤ a.toNat
  · simp only [h, ite_true]
    by_cases hb0 : b.toNat = 0
    · rw [hb0]; omega
    · omega
  · simp only [h, ite_false]; omega

private theorem ct_lt_u32_spec (a b : UInt32) :
    ct_lt_u32 a b = if a.toNat < b.toNat then 1 else 0 := by
  unfold ct_lt_u32
  simp only [Id.run, pure, Pure.pure]
  rw [u32_shr31_and1]
  have hget : (((~~~a) &&& b) ||| (((~~~a) ^^^ b) &&& (a - b))).toBitVec.getLsbD 31 =
      ((!(a.toBitVec.getLsbD 31) && b.toBitVec.getLsbD 31) ||
       ((xor (!(a.toBitVec.getLsbD 31)) (b.toBitVec.getLsbD 31)) && (a - b).toBitVec.getLsbD 31)) := by
    simp [UInt32.toBitVec_or, UInt32.toBitVec_and, UInt32.toBitVec_xor, UInt32.toBitVec_not]
  rw [hget, u32_msb_iff a, u32_msb_iff b, u32_msb_iff (a - b)]
  have ha : a.toNat < 2 ^ 32 := a.toBitVec.isLt
  have hb : b.toNat < 2 ^ 32 := b.toBitVec.isLt
  have hsub := u32_sub_toNat_cases a b
  by_cases h1 : 2 ^ 31 ≤ a.toNat <;> by_cases h2 : 2 ^ 31 ≤ b.toNat <;> by_cases hab : a.toNat < b.toNat
  · have hns : ¬ (b.toNat ≤ a.toNat) := by omega
    rw [hsub]; simp only [hns, ite_false]
    have hge : 2 ^ 31 ≤ a.toNat + 2 ^ 32 - b.toNat := by omega
    simp [h1, h2, hab, hge]
  · have hs : b.toNat ≤ a.toNat := by omega
    rw [hsub]; simp only [hs, ite_true]
    have hlt : ¬ (2 ^ 31 ≤ a.toNat - b.toNat) := by omega
    simp [h1, h2, hab, hlt]
  · omega
  · simp [h1, h2, hab]
  · simp [h1, h2, hab]
  · omega
  · have hns : ¬ (b.toNat ≤ a.toNat) := by omega
    rw [hsub]; simp only [hns, ite_false]
    have hge : 2 ^ 31 ≤ a.toNat + 2 ^ 32 - b.toNat := by omega
    simp [h1, h2, hab, hge]
  · have hs : b.toNat ≤ a.toNat := by omega
    rw [hsub]; simp only [hs, ite_true]
    have hlt : ¬ (2 ^ 31 ≤ a.toNat - b.toNat) := by omega
    simp [h1, h2, hab, hlt]

private theorem add_sat_u32_no_ovf (a b : UInt32) (h : a.toNat + b.toNat < 2 ^ 32) :
    (add_sat_u32 a b).toNat = a.toNat + b.toNat := by
  unfold add_sat_u32 sat_mask_u32
  simp only [Id.run, pure, Pure.pure]
  have hsum : (a + b).toNat = a.toNat + b.toNat := by
    rw [UInt32.toNat_add]; omega
  have hlt : ¬((a + b).toNat < a.toNat) := by omega
  rw [ct_lt_u32_spec]
  simp only [hlt, ite_false]
  have hzero : ((0 : UInt32) - ((0 : UInt32) &&& 1)) = 0 := rfl
  rw [hzero, UInt32.or_zero]
  exact hsum

private theorem u32_and_mask_toNat (x : UInt32) (k : Nat) (hk : k ≤ 16) :
    (x &&& UInt32.ofNat (2 ^ k - 1)).toNat = x.toNat % 2 ^ k := by
  have hx : x.toNat < 2 ^ 32 := x.toBitVec.isLt
  have hm : (UInt32.ofNat (2 ^ k - 1)).toNat = 2 ^ k - 1 := by
    have : 2 ^ k ≤ 2 ^ 16 := Nat.pow_le_pow_right (by decide) hk
    change (2 ^ k - 1) % 2 ^ 32 = 2 ^ k - 1; omega
  rw [UInt32.toNat_and, hm]
  exact Nat.and_two_pow_sub_one_eq_mod x.toNat k

private theorem u32_shr_toNat (x : UInt32) (k : Nat) (hk : k < 32) :
    (Hiss.shr x k).toNat = x.toNat / 2 ^ k := by
  rw [Hiss.shr_u32_nat_eq, UInt32.toNat_shiftRight]
  have hkm : (UInt32.ofNat (k % 32)).toNat % 32 = k := by
    change ((k % 32) % 2 ^ 32) % 32 = k; omega
  rw [hkm, Nat.shiftRight_eq_div_pow]

private theorem fold_step_u32 (x : UInt32) (k : Nat)
    (hk : k = 16 ∨ k = 8 ∨ k = 4 ∨ k = 2)
    (hbound : x.toNat < 2 ^ 31) :
    let y := add_sat_u32 (x &&& UInt32.ofNat (2 ^ k - 1)) (Hiss.shr x k)
    y.toNat = x.toNat % 2 ^ k + x.toNat / 2 ^ k ∧
    y.toNat % 3 = x.toNat % 3 := by
  have hk16 : k ≤ 16 := by rcases hk with rfl | rfl | rfl | rfl <;> omega
  have hk32 : k < 32 := by omega
  have h1 := u32_and_mask_toNat x k hk16
  have h2 := u32_shr_toNat x k hk32
  have hsum_lt : (x &&& UInt32.ofNat (2 ^ k - 1)).toNat + (Hiss.shr x k).toNat < 2 ^ 32 := by
    rw [h1, h2]
    have : 2 ^ k ≤ 2 ^ 16 := Nat.pow_le_pow_right (by decide) hk16
    have : x.toNat % 2 ^ k < 2 ^ k := Nat.mod_lt _ (Nat.two_pow_pos k)
    have : x.toNat / 2 ^ k ≤ x.toNat := Nat.div_le_self _ _
    omega
  have hy := add_sat_u32_no_ovf _ _ hsum_lt
  rw [h1, h2] at hy
  refine ⟨hy, ?_⟩
  rw [hy]
  rcases hk with rfl | rfl | rfl | rfl <;> omega

theorem is_multiple_of_six_iff (len : UInt32) :
    is_multiple_of_six len = true ↔ len.toNat % 6 = 0 := by
  unfold is_multiple_of_six
  simp only [Id.run, pure, Pure.pure]
  have hbit0 : (len &&& 1).toNat = len.toNat % 2 := u32_and_mask_toNat len 1 (by decide)
  by_cases heven : len.toNat % 2 = 0
  · have hbe0 : ((len &&& 1) == 0) = true := by
      rw [beq_iff_eq]
      apply UInt32.eq_of_toBitVec_eq; apply BitVec.eq_of_toNat_eq
      change (len &&& 1).toNat = 0; omega
    simp only [hbe0, Bool.not_true, Bool.false_eq_true, ite_false]
    have hx0_nat : (Hiss.shr len 1).toNat = len.toNat / 2 := u32_shr_toNat len 1 (by decide)
    have hlen_lt : len.toNat < 2 ^ 32 := len.toBitVec.isLt
    have hx0_lt : (Hiss.shr len 1).toNat < 2 ^ 31 := by omega
    have hf1 := fold_step_u32 (Hiss.shr len 1) 16 (Or.inl rfl) hx0_lt
    let x1 := add_sat_u32 (Hiss.shr len 1 &&& 0xFFFF) (Hiss.shr (Hiss.shr len 1) 16)
    have hx1_eq : x1.toNat = (Hiss.shr len 1).toNat % 2 ^ 16 + (Hiss.shr len 1).toNat / 2 ^ 16 := hf1.1
    have hx1_mod : x1.toNat % 3 = (Hiss.shr len 1).toNat % 3 := hf1.2
    have hx1_le : x1.toNat ≤ 98302 := by omega
    have hf2 := fold_step_u32 x1 8 (Or.inr (Or.inl rfl)) (by omega)
    let x2 := add_sat_u32 (x1 &&& 0xFF) (Hiss.shr x1 8)
    have hx2_eq : x2.toNat = x1.toNat % 2 ^ 8 + x1.toNat / 2 ^ 8 := hf2.1
    have hx2_mod : x2.toNat % 3 = x1.toNat % 3 := hf2.2
    have hx2_le : x2.toNat ≤ 638 := by omega
    have hf3 := fold_step_u32 x2 4 (Or.inr (Or.inr (Or.inl rfl))) (by omega)
    let x3 := add_sat_u32 (x2 &&& 0xF) (Hiss.shr x2 4)
    have hx3_eq : x3.toNat = x2.toNat % 2 ^ 4 + x2.toNat / 2 ^ 4 := hf3.1
    have hx3_mod : x3.toNat % 3 = x2.toNat % 3 := hf3.2
    have hx3_le : x3.toNat ≤ 54 := by omega
    have hf4 := fold_step_u32 x3 2 (Or.inr (Or.inr (Or.inr rfl))) (by omega)
    let x4 := add_sat_u32 (x3 &&& 0x3) (Hiss.shr x3 2)
    have hx4_eq : x4.toNat = x3.toNat % 2 ^ 2 + x3.toNat / 2 ^ 2 := hf4.1
    have hx4_mod : x4.toNat % 3 = x3.toNat % 3 := hf4.2
    have hx4_le : x4.toNat ≤ 16 := by omega
    have hf5 := fold_step_u32 x4 2 (Or.inr (Or.inr (Or.inr rfl))) (by omega)
    let x5 := add_sat_u32 (x4 &&& 0x3) (Hiss.shr x4 2)
    have hx5_eq : x5.toNat = x4.toNat % 2 ^ 2 + x4.toNat / 2 ^ 2 := hf5.1
    have hx5_mod : x5.toNat % 3 = x4.toNat % 3 := hf5.2
    have hx5_le : x5.toNat ≤ 6 := by omega
    change (((x5 == 0) || (x5 == 3)) || (x5 == 6)) = true ↔ len.toNat % 6 = 0
    simp only [Bool.or_eq_true, beq_iff_eq]
    constructor
    · intro h
      have hx5_3 : x5.toNat % 3 = 0 := by
        rcases h with (h0 | h3) | h6
        · rw [h0]; decide
        · rw [h3]; decide
        · rw [h6]; decide
      omega
    · intro h6
      have hx5_3 : x5.toNat % 3 = 0 := by omega
      have hcases : x5.toNat = 0 ∨ x5.toNat = 3 ∨ x5.toNat = 6 := by omega
      rcases hcases with h0 | h3 | h6'
      · left; left; apply UInt32.eq_of_toBitVec_eq; apply BitVec.eq_of_toNat_eq; exact h0
      · left; right; apply UInt32.eq_of_toBitVec_eq; apply BitVec.eq_of_toNat_eq; exact h3
      · right; apply UInt32.eq_of_toBitVec_eq; apply BitVec.eq_of_toNat_eq; exact h6'
  · have hbe0 : ((len &&& 1) == 0) = false := by
      apply beq_false_of_ne
      intro heq
      have := congrArg UInt32.toNat heq
      change (len &&& 1).toNat = 0 at this; omega
    simp only [hbe0, Bool.not_false, ite_true, Bool.false_eq_true, false_iff]
    omega

theorem is_valid_wire_setting_rfc9113 (s : WireSetting) :
    (s.id = H2_SETTING_ENABLE_PUSH → (is_valid_wire_setting s = true ↔ s.val ≤ 1)) ∧
    (s.id = H2_SETTING_INITIAL_WINDOW_SIZE → (is_valid_wire_setting s = true ↔ s.val ≤ H2_MAX_WINDOW_SIZE)) ∧
    (s.id = H2_SETTING_MAX_FRAME_SIZE →
      (is_valid_wire_setting s = true ↔ H2_DEFAULT_MAX_FRAME_SIZE ≤ s.val ∧ s.val ≤ H2_MAX_FRAME_SIZE_LIMIT)) := by
  refine ⟨?_, ?_, ?_⟩
  · intro hid; unfold is_valid_wire_setting; simp [hid, H2_SETTING_ENABLE_PUSH, Id.run, pure, Pure.pure]
  · intro hid; unfold is_valid_wire_setting
    simp [hid, H2_SETTING_INITIAL_WINDOW_SIZE, H2_SETTING_ENABLE_PUSH,
      H2_SETTING_ENABLE_CONNECT_PROTO, H2_SETTING_NO_RFC7540_PRIORITIES, Id.run, pure, Pure.pure]
  · intro hid; unfold is_valid_wire_setting
    simp [hid, H2_SETTING_MAX_FRAME_SIZE, H2_SETTING_INITIAL_WINDOW_SIZE,
      H2_SETTING_ENABLE_PUSH, H2_SETTING_ENABLE_CONNECT_PROTO,
      H2_SETTING_NO_RFC7540_PRIORITIES, Id.run, pure, Pure.pure]

theorem validate_stream_id_association_stream0_rejects_stream_frames (ft : UInt8)
    (hft : ft = H2_FRAME_DATA ∨ ft = H2_FRAME_HEADERS ∨ ft = H2_FRAME_PRIORITY ∨
           ft = H2_FRAME_RST_STREAM ∨ ft = H2_FRAME_CONTINUATION ∨ ft = H2_FRAME_PUSH_PROMISE) :
    validate_stream_id_association 0 ft = H2_ERR_PROTOCOL_ERROR := by
  rcases hft with rfl | rfl | rfl | rfl | rfl | rfl <;> decide

theorem validate_stream_id_association_nonzero_rejects_conn_frames (sid : UInt32) (ft : UInt8)
    (hnz : (sid &&& H2_MAX_STREAM_ID) ≠ 0)
    (hft : ft = H2_FRAME_SETTINGS ∨ ft = H2_FRAME_PING ∨ ft = H2_FRAME_GOAWAY ∨ ft = H2_FRAME_PRIORITY_UPDATE) :
    validate_stream_id_association sid ft = H2_ERR_PROTOCOL_ERROR := by
  unfold validate_stream_id_association
  have hb : ((sid &&& H2_MAX_STREAM_ID) == 0) = false := beq_false_of_ne hnz
  rcases hft with rfl | rfl | rfl | rfl <;> simp [hb, Id.run, pure, Pure.pure]

theorem validate_fixed_frame_length_settings_ack (hdr : FrameHeader)
    (hft : hdr.frame_type = H2_FRAME_SETTINGS) (hack : (hdr.flags &&& H2_FLAG_ACK) ≠ 0) :
    validate_fixed_frame_length hdr = H2_ERR_NO_ERROR ↔ hdr.length = 0 := by
  unfold validate_fixed_frame_length
  have hb : ((hdr.flags &&& H2_FLAG_ACK) != 0) = true := bne_iff_ne.mpr hack
  simp only [Id.run, pure, Pure.pure, hft, beq_self_eq_true, ite_true, hb]
  by_cases hl : hdr.length = 0
  · simp [hl]
  · simp [hl, beq_false_of_ne hl, H2_ERR_FRAME_SIZE_ERROR, H2_ERR_NO_ERROR]

theorem validate_fixed_frame_length_settings_no_ack (hdr : FrameHeader)
    (hft : hdr.frame_type = H2_FRAME_SETTINGS) (hnack : (hdr.flags &&& H2_FLAG_ACK) = 0) :
    validate_fixed_frame_length hdr = H2_ERR_NO_ERROR ↔ hdr.length.toNat % 6 = 0 := by
  unfold validate_fixed_frame_length
  have hb : ((hdr.flags &&& H2_FLAG_ACK) != 0) = false := by rw [hnack]; rfl
  simp only [Id.run, pure, Pure.pure, hft, beq_self_eq_true, ite_true, hb]
  cases hm : is_multiple_of_six hdr.length
  · simp only [Bool.false_eq_true, ite_false]
    constructor
    · intro h; exact absurd h (by decide)
    · intro h6; exact absurd ((is_multiple_of_six_iff hdr.length).mpr h6) (by rw [hm]; decide)
  · simp [H2_ERR_NO_ERROR]
    exact (is_multiple_of_six_iff hdr.length).mp hm

theorem calc_h2_headers_chunk_flags_continuation_never_end_stream (end_stream : Bool) (rem : Int64) :
    (calc_h2_headers_chunk_flags H2_FRAME_CONTINUATION end_stream rem &&& H2_FLAG_END_STREAM) = 0 := by
  unfold calc_h2_headers_chunk_flags
  simp only [Id.run, pure, Pure.pure]
  by_cases hr : rem ≤ 0 <;> simp [hr, H2_FRAME_CONTINUATION, H2_FRAME_HEADERS, H2_FLAG_END_HEADERS,
    H2_FLAG_END_STREAM]

theorem decode_h2_frame_header_short_fails (raw : Array UInt8) (max_frame : UInt32)
    (hshort : raw.size < 9) :
    (decode_h2_frame_header raw max_frame).map Prod.snd = .ok H2_ERR_FRAME_SIZE_ERROR := by
  unfold decode_h2_frame_header
  have hnotge : ¬(Hiss.len raw ≥ 9) := by
    rw [ge_iff_le, Int64.le_iff_toInt_le, Hiss.int64_len_toInt raw (by omega)]
    have h9 : (9 : Int64).toInt = 9 := rfl; rw [h9]; omega
  have hpf : parse_frame_header raw = .ok ({}, 0, false) := by
    unfold parse_frame_header; simp [hnotge, pure, Except.pure]
  simp [hpf, Hiss.bind_ok, pure, Except.pure, Except.map]

theorem validate_frame_header_rules_oversize_rejected (hdr : FrameHeader) (max_frame : UInt32)
    (hov : max_frame < hdr.length) :
    validate_frame_header_rules hdr max_frame = H2_ERR_FRAME_SIZE_ERROR := by
  unfold validate_frame_header_rules
  have hnotle : ¬(hdr.length ≤ max_frame) := by
    rw [UInt32.le_iff_toNat_le]
    have := UInt32.lt_iff_toNat_lt.mp hov; omega
  simp [hnotle, Id.run, pure, Pure.pure]

theorem parse_frame_header_clears_reserved_bit (buf : Array UInt8) (hdr : WireFrameHeader) (err : UInt32)
    (hok : parse_frame_header buf = .ok (hdr, err, true)) :
    (hdr.stream_id &&& 0x80000000) = 0 ∧ hdr.stream_id ≤ 0x7FFFFFFF := by
  unfold parse_frame_header at hok
  cases hge : !(Hiss.len buf ≥ 9)
  · simp only [hge, Bool.false_eq_true, ite_false] at hok
    cases hr24 : read_be_u24 buf 0 with
    | error e => rw [hr24] at hok; simp only [Bind.bind, Except.bind] at hok; cases hok
    | ok len =>
      rw [hr24] at hok; simp only [Hiss.bind_ok] at hok
      cases hg3 : Hiss.get buf 3 with
      | error e => rw [hg3] at hok; simp only [Bind.bind, Except.bind] at hok; cases hok
      | ok ft =>
        rw [hg3] at hok; simp only [Hiss.bind_ok] at hok
        cases hg4 : Hiss.get buf 4 with
        | error e => rw [hg4] at hok; simp only [Bind.bind, Except.bind] at hok; cases hok
        | ok fl =>
          rw [hg4] at hok; simp only [Hiss.bind_ok] at hok
          cases hr32 : read_be_u32 buf 5 with
          | error e => rw [hr32] at hok; simp only [Bind.bind, Except.bind] at hok; cases hok
          | ok rs =>
            rw [hr32] at hok
            simp only [Hiss.bind_ok, pure, Except.pure, Except.ok.injEq, Prod.mk.injEq] at hok
            rcases hok with ⟨rfl, _, _⟩
            constructor
            · apply UInt32.eq_of_toBitVec_eq
              simp only [UInt32.toBitVec_and, BitVec.and_assoc]
              have hm : ((0x7FFFFFFF : UInt32).toBitVec &&& (0x80000000 : UInt32).toBitVec) =
                  (0 : UInt32).toBitVec := by decide
              rw [hm]; exact BitVec.and_zero
            · rw [UInt32.le_iff_toNat_le, UInt32.toNat_and]
              exact Nat.and_le_right
  · simp only [hge, ite_true, pure, Except.pure, Except.ok.injEq, Prod.mk.injEq] at hok
    exact Bool.noConfusion hok.2.2

end WingProofs.WireH2Props
