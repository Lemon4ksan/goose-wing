-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

import Hiss
import WingProofs.Gen.RealtimeInternal

namespace WingProofs.RealtimeInternalProps

open WingProofs.Gen.RealtimeInternal

theorem pack_ws_frame_b0_bitfield_spec (hdr : WsFrameHeader) (eff_fin : Bool) :
    let b0 := pack_ws_frame_b0 hdr eff_fin
    (b0 &&& WS_OPCODE_MASK) = (hdr.opcode &&& WS_OPCODE_MASK) ∧
    ((b0 &&& WS_FIN_BIT) != 0) = eff_fin ∧
    ((b0 &&& WS_RSV1_BIT) != 0) = hdr.rsv1 ∧
    ((b0 &&& WS_RSV2_BIT) != 0) = hdr.rsv2 ∧
    ((b0 &&& WS_RSV3_BIT) != 0) = hdr.rsv3 := by
  have hall : ∀ (op : UInt8) (fin r1 r2 r3 : Bool),
      let b0 := pack_ws_frame_b0 { opcode := op, rsv1 := r1, rsv2 := r2, rsv3 := r3 } fin
      (b0 &&& WS_OPCODE_MASK) = (op &&& WS_OPCODE_MASK) ∧
      ((b0 &&& WS_FIN_BIT) != 0) = fin ∧
      ((b0 &&& WS_RSV1_BIT) != 0) = r1 ∧
      ((b0 &&& WS_RSV2_BIT) != 0) = r2 ∧
      ((b0 &&& WS_RSV3_BIT) != 0) = r3 := by
    decide
  exact hall hdr.opcode eff_fin hdr.rsv1 hdr.rsv2 hdr.rsv3

private def isWsCtl (b : UInt8) : Bool := (b < 0x20) || (b == 0x7F)

private theorem forIn_list_ws_ctl (xs : List UInt8) :
    ForIn.forIn (m := Id) xs ((none : Option Bool), ()) (fun b _ =>
      if (b < 0x20) || (b == 0x7F) then pure (ForInStep.done (some true, ()))
      else pure (ForInStep.yield (none, ()))) =
    pure (if xs.any isWsCtl then some true else none, ()) := by
  induction xs with
  | nil => rfl
  | cons x xs ih =>
    unfold isWsCtl
    cases h : ((x < 0x20) || (x == 0x7F))
    · simp only [List.forIn_cons, List.any_cons, h, Bool.false_eq_true, ite_false, Bool.false_or]
      exact ih
    · simp only [List.forIn_cons, List.any_cons, h, ite_true, Bool.true_or]; rfl

theorem has_ws_header_ctl_iff (s : Array UInt8) :
    has_ws_header_ctl s = true ↔ s.toList.any isWsCtl = true := by
  unfold has_ws_header_ctl
  rw [← Array.forIn_toList, forIn_list_ws_ctl]
  cases s.toList.any isWsCtl <;> simp [Id.run, pure, Pure.pure, Bind.bind]

private theorem ws_op_valid_0 : is_valid_ws_opcode 0 = .ok true := by
  set_option maxRecDepth 4096 in decide

private theorem ws_op_valid_1 : is_valid_ws_opcode 1 = .ok true := by
  set_option maxRecDepth 4096 in decide

private theorem ws_op_valid_9 : is_valid_ws_opcode 9 = .ok true := by
  set_option maxRecDepth 4096 in decide

theorem check_ws_opcode_and_frag_error_rfc6455_rules (ws : WebSocketSession) :
    (ws.frag_opcode = 0 → check_ws_opcode_and_frag_error ws 0x81 0x05 = .ok #[]) ∧
    (ws.frag_opcode ≠ 0 → check_ws_opcode_and_frag_error ws 0x81 0x05 ≠ .ok #[]) ∧
    (ws.frag_opcode = 0 → check_ws_opcode_and_frag_error ws 0x80 0x05 ≠ .ok #[]) ∧
    check_ws_opcode_and_frag_error ws 0x09 0x00 ≠ .ok #[] ∧
    check_ws_opcode_and_frag_error ws 0x89 0x7E ≠ .ok #[] := by
  refine ⟨?_, ?_, ?_, ?_, ?_⟩
  · intro hf; unfold check_ws_opcode_and_frag_error
    simp [hf, show (0x81 &&& 0x0F : UInt8) = 1 from rfl, ws_op_valid_1,
      is_ws_control_opcode, WS_OPCODE_TEXT, WS_OPCODE_BINARY, WS_OPCODE_CONTINUATION,
      Hiss.bind_ok, pure, Except.pure]
  · intro hf; unfold check_ws_opcode_and_frag_error
    have hb : (ws.frag_opcode != 0) = true := bne_iff_ne.mpr hf
    simp [hb, show (0x81 &&& 0x0F : UInt8) = 1 from rfl, ws_op_valid_1,
      is_ws_control_opcode, WS_OPCODE_TEXT, Hiss.bind_ok, pure, Except.pure]
  · intro hf; unfold check_ws_opcode_and_frag_error
    simp [hf, show (0x80 &&& 0x0F : UInt8) = 0 from rfl, ws_op_valid_0,
      is_ws_control_opcode, WS_OPCODE_TEXT, WS_OPCODE_BINARY, WS_OPCODE_CONTINUATION,
      Hiss.bind_ok, pure, Except.pure]
  · unfold check_ws_opcode_and_frag_error
    simp [show (0x09 &&& 0x0F : UInt8) = 9 from rfl, ws_op_valid_9,
      is_ws_control_opcode, Id.run, Hiss.bind_ok, pure, Except.pure]
  · unfold check_ws_opcode_and_frag_error
    simp [show (0x89 &&& 0x0F : UInt8) = 9 from rfl, ws_op_valid_9,
      is_ws_control_opcode, Id.run, Hiss.bind_ok, pure, Except.pure]

theorem check_ws_mask_and_rsv_error_rsv23_rejected (ws : WebSocketSession) (b0 b1 : UInt8)
    (hrsv : (b0 &&& 0x30) ≠ 0) :
    check_ws_mask_and_rsv_error ws b0 b1 ≠ #[] := by
  unfold check_ws_mask_and_rsv_error
  have hb : ((b0 &&& 0x30) != 0) = true := bne_iff_ne.mpr hrsv
  simp only [Id.run, pure, Pure.pure, hb, Bool.or_true, ite_true]
  split <;> split <;> (intro h; injection h with hl; cases hl)

theorem check_ws_mask_and_rsv_error_masking_direction (ws : WebSocketSession) (b0 b1 : UInt8)
    (hmismatch : (ws.is_client = true ∧ (b1 &&& 0x80) ≠ 0) ∨
                 (ws.is_client = false ∧ (b1 &&& 0x80) = 0)) :
    check_ws_mask_and_rsv_error ws b0 b1 ≠ #[] := by
  unfold check_ws_mask_and_rsv_error is_ws_masking_valid
  rcases hmismatch with ⟨hc, hm⟩ | ⟨hs, hu⟩
  · have hbm : ((b1 &&& 0x80) != 0) = true := bne_iff_ne.mpr hm
    simp [hc, hbm, Id.run, pure, Pure.pure]
  · have hbu : ((b1 &&& 0x80) != 0) = false := by rw [hu]; rfl
    simp [hs, hbu, Id.run, pure, Pure.pure]

theorem check_ws_ext_len_error_vectors :
    check_ws_ext_len_error #[0x81, 0x7E, 0x00, 0x7D] 126 ≠ .ok #[] ∧
    check_ws_ext_len_error #[0x81, 0x7E, 0x00, 0x7E] 126 = .ok #[] ∧
    check_ws_ext_len_error #[0x81, 0x7F, 0x80, 0, 0, 0, 0, 1, 0, 0] 127 ≠ .ok #[] ∧
    check_ws_ext_len_error #[0x81, 0x7F, 0x00, 0, 0, 0, 0, 0, 0xFF, 0xFF] 127 ≠ .ok #[] ∧
    check_ws_ext_len_error #[0x81, 0x7F, 0x00, 0, 0, 0, 0, 0x01, 0x00, 0x00] 127 = .ok #[] := by
  decide

theorem is_ws_data_message_iff (view : WsMessageView) :
    is_ws_data_message view = true ↔
      view.is_valid = true ∧ (view.opcode = WS_OPCODE_TEXT ∨ view.opcode = WS_OPCODE_BINARY) := by
  unfold is_ws_data_message
  simp [Id.run, pure, Pure.pure]

private theorem u64_msb_iff (x : UInt64) :
    x.toBitVec.getLsbD 63 = decide (2 ^ 63 ≤ x.toNat) := by
  rw [BitVec.getLsbD_eq_getElem?_getD]
  have hlt : x.toNat < 2 ^ 64 := x.toBitVec.isLt
  simp only [BitVec.getElem?_eq_getElem (by omega : 63 < 64), Option.getD_some,
    BitVec.getElem_eq_testBit_toNat, Nat.testBit, Nat.shiftRight_eq_div_pow]
  have hnat : x.toBitVec.toNat = x.toNat := rfl
  rw [hnat]
  by_cases h : 2 ^ 63 ≤ x.toNat
  · have hd : x.toNat / 2 ^ 63 = 1 := by omega
    simp [h, hd]
  · have hd : x.toNat / 2 ^ 63 = 0 := by omega
    simp [h, hd]

private theorem u64_shr63_and1 (x : UInt64) :
    (Hiss.shr x 63) &&& 1 = if x.toBitVec.getLsbD 63 then 1 else 0 := by
  rw [Hiss.shr_u64_nat_eq]
  apply UInt64.toNat_inj.mp
  have hlt : x.toNat < 2 ^ 64 := x.toBitVec.isLt
  have hsh : (x >>> (UInt64.ofNat (63 % 64))).toNat = x.toNat / 2 ^ 63 := by
    rw [UInt64.toNat_shiftRight]
    have h63 : (UInt64.ofNat (63 % 64)).toNat % 64 = 63 := by decide
    rw [h63, Nat.shiftRight_eq_div_pow]
  rw [UInt64.toNat_and, hsh, show (1 : UInt64).toNat = 1 by decide, Nat.and_one_is_mod, u64_msb_iff]
  by_cases h : 2 ^ 63 ≤ x.toNat
  · have hd : x.toNat / 2 ^ 63 = 1 := by omega
    simp [h, hd]
  · have hd : x.toNat / 2 ^ 63 = 0 := by omega
    simp [h, hd]

private theorem u64_sub_toNat_cases (a b : UInt64) :
    (a - b).toNat = if b.toNat ≤ a.toNat then a.toNat - b.toNat else a.toNat + 2 ^ 64 - b.toNat := by
  have ha : a.toNat < 2 ^ 64 := a.toBitVec.isLt
  have hb : b.toNat < 2 ^ 64 := b.toBitVec.isLt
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

private theorem ct_lt_u64_spec (a b : UInt64) :
    ct_lt_u64 a b = if a.toNat < b.toNat then 1 else 0 := by
  unfold ct_lt_u64
  simp only [Id.run, pure, Pure.pure]
  rw [u64_shr63_and1]
  have hget : (((~~~a) &&& b) ||| (((~~~a) ^^^ b) &&& (a - b))).toBitVec.getLsbD 63 =
      ((!(a.toBitVec.getLsbD 63) && b.toBitVec.getLsbD 63) ||
       ((xor (!(a.toBitVec.getLsbD 63)) (b.toBitVec.getLsbD 63)) && (a - b).toBitVec.getLsbD 63)) := by
    simp [UInt64.toBitVec_or, UInt64.toBitVec_and, UInt64.toBitVec_xor, UInt64.toBitVec_not]
  rw [hget, u64_msb_iff a, u64_msb_iff b, u64_msb_iff (a - b)]
  have ha : a.toNat < 2 ^ 64 := a.toBitVec.isLt
  have hb : b.toNat < 2 ^ 64 := b.toBitVec.isLt
  have hsub := u64_sub_toNat_cases a b
  by_cases h1 : 2 ^ 63 ≤ a.toNat <;> by_cases h2 : 2 ^ 63 ≤ b.toNat <;> by_cases hab : a.toNat < b.toNat
  · have hns : ¬ (b.toNat ≤ a.toNat) := by omega
    rw [hsub]; simp only [hns, ite_false]
    have hge : 2 ^ 63 ≤ a.toNat + 2 ^ 64 - b.toNat := by omega
    simp [h1, h2, hab, hge]
  · have hs : b.toNat ≤ a.toNat := by omega
    rw [hsub]; simp only [hs, ite_true]
    have hlt : ¬ (2 ^ 63 ≤ a.toNat - b.toNat) := by omega
    simp [h1, h2, hab, hlt]
  · omega
  · simp [h1, h2, hab]
  · simp [h1, h2, hab]
  · omega
  · have hns : ¬ (b.toNat ≤ a.toNat) := by omega
    rw [hsub]; simp only [hns, ite_false]
    have hge : 2 ^ 63 ≤ a.toNat + 2 ^ 64 - b.toNat := by omega
    simp [h1, h2, hab, hge]
  · have hs : b.toNat ≤ a.toNat := by omega
    rw [hsub]; simp only [hs, ite_true]
    have hlt : ¬ (2 ^ 63 ≤ a.toNat - b.toNat) := by omega
    simp [h1, h2, hab, hlt]

private theorem add_sat_u64_toNat (a b : UInt64) :
    (add_sat_u64 a b).toNat = min (a.toNat + b.toNat) (2 ^ 64 - 1) := by
  unfold add_sat_u64 sat_mask_u64
  simp only [Id.run, pure, Pure.pure]
  have ha : a.toNat < 2 ^ 64 := a.toBitVec.isLt
  have hb : b.toNat < 2 ^ 64 := b.toBitVec.isLt
  rw [ct_lt_u64_spec]
  by_cases hovf : a.toNat + b.toNat ≥ 2 ^ 64
  · have hsum : (a + b).toNat = a.toNat + b.toNat - 2 ^ 64 := by
      rw [UInt64.toNat_add]; omega
    have hlt : (a + b).toNat < a.toNat := by omega
    simp only [hlt, ite_true]
    have hm : ((0 : UInt64) - ((1 : UInt64) &&& 1)) = 0xFFFFFFFFFFFFFFFF := rfl
    rw [hm]
    have hor : ((a + b) ||| 0xFFFFFFFFFFFFFFFF) = 0xFFFFFFFFFFFFFFFF := by
      apply UInt64.eq_of_toBitVec_eq; rw [UInt64.toBitVec_or]; exact BitVec.or_allOnes
    rw [hor]
    change 2 ^ 64 - 1 = min (a.toNat + b.toNat) (2 ^ 64 - 1); omega
  · have hsum : (a + b).toNat = a.toNat + b.toNat := by
      rw [UInt64.toNat_add]; omega
    have hlt : ¬((a + b).toNat < a.toNat) := by omega
    simp only [hlt, ite_false]
    have hm : ((0 : UInt64) - ((0 : UInt64) &&& 1)) = 0 := rfl
    rw [hm, UInt64.or_zero, hsum]; omega

theorem calc_ws_frame_len_exact_rfc6455 (payload_len : UInt64) (is_client : Bool) :
    (calc_ws_frame_len payload_len is_client).toNat =
      min (payload_len.toNat +
           (if payload_len.toNat > 65535 then 10 else if payload_len.toNat > 125 then 4 else 2) +
           (if is_client then 4 else 0)) (2 ^ 64 - 1) := by
  unfold calc_ws_frame_len
  simp only [Id.run, pure, Pure.pure, add_sat_u64_toNat]
  have hlt : payload_len.toNat < 2 ^ 64 := payload_len.toBitVec.isLt
  have h2 : (2 : UInt64).toNat = 2 := rfl
  have h4 : (4 : UInt64).toNat = 4 := rfl
  have h8 : (8 : UInt64).toNat = 8 := rfl
  have h0 : (0 : UInt64).toNat = 0 := rfl
  have h65535 : (65535 : UInt64).toNat = 65535 := rfl
  have h125 : (125 : UInt64).toNat = 125 := rfl
  by_cases h64 : payload_len > 65535
  · have h64' : payload_len.toNat > 65535 := by
      have := UInt64.lt_iff_toNat_lt.mp h64; rw [h65535] at this; exact this
    cases is_client
    · simp only [h64, h64', Bool.false_eq_true, ite_true, ite_false, h2, h8, h0]; omega
    · simp only [h64, h64', ite_true, h2, h4, h8]; omega
  · have h64' : ¬(payload_len.toNat > 65535) := by
      have := mt UInt64.lt_iff_toNat_lt.mpr h64; rw [h65535] at this; exact this
    by_cases h16 : payload_len > 125
    · have h16' : payload_len.toNat > 125 := by
        have := UInt64.lt_iff_toNat_lt.mp h16; rw [h125] at this; exact this
      cases is_client
      · simp only [h64, h64', h16, h16', Bool.false_eq_true, ite_true, ite_false, h2, h0]; omega
      · simp only [h64, h64', h16, h16', ite_true, ite_false, h2, h4]; omega
    · have h16' : ¬(payload_len.toNat > 125) := by
        have := mt UInt64.lt_iff_toNat_lt.mpr h16; rw [h125] at this; exact this
      cases is_client
      · simp only [h64, h64', h16, h16', Bool.false_eq_true, ite_false, h2, h0]; omega
      · simp only [h64, h64', h16, h16', ite_true, ite_false, h2, h4]; omega

end WingProofs.RealtimeInternalProps
