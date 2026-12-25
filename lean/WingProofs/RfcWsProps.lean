-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

-- Formal proofs over `WingProofs.Gen.RfcWs` (translated from goose-wing/rfc/ws.goose).
import WingProofs.Gen.RfcWs

namespace WingProofs.RfcWsProps

open Hiss
open WingProofs.Gen.RfcWs

-- Concrete RFC 6455 §5.2 opcode checks.
#guard is_ws_control_opcode 0x0 == false
#guard is_ws_control_opcode 0x1 == false
#guard is_ws_control_opcode 0x2 == false
#guard is_ws_control_opcode 0x7 == false
#guard is_ws_control_opcode 0x8 == true
#guard is_ws_control_opcode 0x9 == true
#guard is_ws_control_opcode 0xA == true
#guard is_ws_control_opcode 0xF == true
#guard is_ws_control_opcode 0x18 == false

#guard is_valid_ws_opcode 0x0 == .ok true
#guard is_valid_ws_opcode 0x1 == .ok true
#guard is_valid_ws_opcode 0x2 == .ok true
#guard is_valid_ws_opcode 0x3 == .ok false
#guard is_valid_ws_opcode 0x7 == .ok false
#guard is_valid_ws_opcode 0x8 == .ok true
#guard is_valid_ws_opcode 0x9 == .ok true
#guard is_valid_ws_opcode 0xA == .ok true
#guard is_valid_ws_opcode 0xB == .ok false
#guard is_valid_ws_opcode 0xF == .ok false
#guard is_valid_ws_opcode 0x10 == .ok false

-- Concrete RFC 6455 §7.4 close code checks.
#guard is_valid_ws_close_code 999 == false
#guard is_valid_ws_close_code 1000 == true
#guard is_valid_ws_close_code 1003 == true
#guard is_valid_ws_close_code 1004 == false
#guard is_valid_ws_close_code 1005 == false
#guard is_valid_ws_close_code 1006 == false
#guard is_valid_ws_close_code 1007 == true
#guard is_valid_ws_close_code 1011 == true
#guard is_valid_ws_close_code 1014 == true
#guard is_valid_ws_close_code 1015 == false
#guard is_valid_ws_close_code 1016 == false
#guard is_valid_ws_close_code 2999 == false
#guard is_valid_ws_close_code 3000 == true
#guard is_valid_ws_close_code 4999 == true
#guard is_valid_ws_close_code 5000 == false

private theorem u8_forall (p : UInt8 → Bool)
    (h : ∀ hi : Fin 16, ∀ lo : Fin 16, p (UInt8.ofNat (hi.val * 16 + lo.val)) = true)
    (b : UInt8) : p b = true := by
  have hlt : b.toNat < 256 := b.toBitVec.isLt
  have hb : UInt8.ofNat ((b.toNat / 16) * 16 + b.toNat % 16) = b := by
    apply UInt8.eq_of_toBitVec_eq; apply BitVec.eq_of_toNat_eq
    change ((b.toNat / 16) * 16 + b.toNat % 16) % 256 = b.toNat
    rw [show (b.toNat / 16) * 16 + b.toNat % 16 = b.toNat by omega, Nat.mod_eq_of_lt hlt]
  rw [← hb]; exact h ⟨b.toNat / 16, by omega⟩ ⟨b.toNat % 16, by omega⟩

/-- RFC 6455 §5.2: `is_ws_control_opcode` matches exactly the 4-bit control range `0x08..0x0F`. -/
theorem is_ws_control_opcode_spec (opcode : UInt8) :
    is_ws_control_opcode opcode = true ↔ (0x08 ≤ opcode ∧ opcode ≤ 0x0F) := by
  have h := u8_forall (fun x => is_ws_control_opcode x == (decide (0x08 ≤ x) && decide (x ≤ 0x0F)))
    (by decide) opcode
  simp only [beq_iff_eq] at h
  rw [h, Bool.and_eq_true, decide_eq_true_eq, decide_eq_true_eq]

/-- No data opcode (`0x0..0x7`) is classified as a control opcode. -/
theorem data_opcodes_not_control (opcode : UInt8) (h : opcode ≤ 0x07) :
    is_ws_control_opcode opcode = false := by
  cases hval : is_ws_control_opcode opcode
  · rfl
  · rw [is_ws_control_opcode_spec] at hval
    have h1 : 8 ≤ opcode.toNat := UInt8.le_iff_toNat_le.mp hval.1
    have h2 : opcode.toNat ≤ 7 := UInt8.le_iff_toNat_le.mp h
    omega

/-- Any opcode with reserved upper bits (`≥ 0x10`) is rejected by `is_ws_control_opcode`. -/
theorem upper_bits_not_control (opcode : UInt8) (h : 0x10 ≤ opcode) :
    is_ws_control_opcode opcode = false := by
  cases hval : is_ws_control_opcode opcode
  · rfl
  · rw [is_ws_control_opcode_spec] at hval
    have h1 : opcode.toNat ≤ 15 := UInt8.le_iff_toNat_le.mp hval.2
    have h2 : 16 ≤ opcode.toNat := UInt8.le_iff_toNat_le.mp h
    omega

set_option maxRecDepth 2048 in
private theorem ws_opcode_lut_size : WS_OPCODE_LUT.size = 256 := rfl

set_option maxRecDepth 2048 in
private theorem ws_opcode_lut_low16 (k : Fin 16) :
    (WS_OPCODE_LUT[k.val]'(by rw [ws_opcode_lut_size]; omega)) =
      (k.val == 0x0 || k.val == 0x1 || k.val == 0x2 ||
       k.val == 0x8 || k.val == 0x9 || k.val == 0xA) := by
  have h : WS_OPCODE_LUT.getD k.val false =
      (k.val == 0x0 || k.val == 0x1 || k.val == 0x2 ||
       k.val == 0x8 || k.val == 0x9 || k.val == 0xA) := by
    cases k with
    | mk v hv =>
        match v, hv with
        | 0, _ => rfl | 1, _ => rfl | 2, _ => rfl | 3, _ => rfl
        | 4, _ => rfl | 5, _ => rfl | 6, _ => rfl | 7, _ => rfl
        | 8, _ => rfl | 9, _ => rfl | 10, _ => rfl | 11, _ => rfl
        | 12, _ => rfl | 13, _ => rfl | 14, _ => rfl | 15, _ => rfl
        | _ + 16, hh => omega
  have hlt : k.val < WS_OPCODE_LUT.size := by rw [ws_opcode_lut_size]; omega
  simpa [Array.getD, dif_pos hlt] using h

set_option maxRecDepth 4096 in
private theorem ws_opcode_lut_hi_false (k : Nat) (hlo : 16 ≤ k) (hhi : k < 256) :
    (WS_OPCODE_LUT[k]'(by rw [ws_opcode_lut_size]; exact hhi)) = false := by
  have hblk : ∀ (b : Fin 15) (r : Fin 16),
      WS_OPCODE_LUT.getD (16 + b.val * 16 + r.val) true = false := by
    decide
  have h := hblk ⟨(k - 16) / 16, by omega⟩ ⟨(k - 16) % 16, by omega⟩
  have hk : 16 + (k - 16) / 16 * 16 + (k - 16) % 16 = k := by omega
  have hlt : k < WS_OPCODE_LUT.size := by rw [ws_opcode_lut_size]; exact hhi
  rw [hk] at h
  simpa [Array.getD, dif_pos hlt] using h

/-- `is_valid_ws_opcode` never aborts for any `UInt8`, because `WS_OPCODE_LUT.size = 256`. -/
theorem is_valid_ws_opcode_total (opcode : UInt8) :
    is_valid_ws_opcode opcode = .ok (WS_OPCODE_LUT[opcode.toNat]'(by
      rw [ws_opcode_lut_size]; exact opcode.toBitVec.isLt)) := by
  unfold is_valid_ws_opcode
  have hcast : (Hiss.cast opcode : Int64).toInt = (opcode.toNat : Int) :=
    cast_u8_i64_toInt opcode
  have hlt : opcode.toNat < 256 := opcode.toBitVec.isLt
  rw [Hiss.get_of_bounds WS_OPCODE_LUT (Hiss.cast opcode : Int64) (by omega)
    (by rw [ws_opcode_lut_size]; omega)]
  have hidx : (Hiss.cast opcode : Int64).toInt.toNat = opcode.toNat := by omega
  simp [hidx, pure, Except.pure]

/-- RFC 6455 §5.2: the only valid defined opcodes are `0x0, 0x1, 0x2, 0x8, 0x9, 0xA`. -/
theorem is_valid_ws_opcode_spec (opcode : UInt8) :
    is_valid_ws_opcode opcode = .ok true ↔
      (opcode = 0x0 ∨ opcode = 0x1 ∨ opcode = 0x2 ∨
       opcode = 0x8 ∨ opcode = 0x9 ∨ opcode = 0xA) := by
  rw [is_valid_ws_opcode_total]
  simp only [Except.ok.injEq]
  by_cases h16 : opcode.toNat < 16
  · rw [ws_opcode_lut_low16 ⟨opcode.toNat, h16⟩]
    simp only [Bool.or_eq_true, beq_iff_eq]
    constructor
    · intro h
      rcases h with ((((h | h) | h) | h) | h) | h
      · exact Or.inl (UInt8.toNat_inj.mp h)
      · exact Or.inr (Or.inl (UInt8.toNat_inj.mp h))
      · exact Or.inr (Or.inr (Or.inl (UInt8.toNat_inj.mp h)))
      · exact Or.inr (Or.inr (Or.inr (Or.inl (UInt8.toNat_inj.mp h))))
      · exact Or.inr (Or.inr (Or.inr (Or.inr (Or.inl (UInt8.toNat_inj.mp h)))))
      · exact Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (UInt8.toNat_inj.mp h)))))
    · rintro (rfl | rfl | rfl | rfl | rfl | rfl) <;> simp
  · rw [ws_opcode_lut_hi_false opcode.toNat (by omega) opcode.toBitVec.isLt]
    simp only [Bool.false_eq_true, false_iff]
    rintro (rfl | rfl | rfl | rfl | rfl | rfl) <;> simp at h16

/-- Every valid WebSocket opcode fits in 4 bits (`≤ 0x0F`). -/
theorem valid_ws_opcode_lt_16 (opcode : UInt8) (h : is_valid_ws_opcode opcode = .ok true) :
    opcode ≤ 0x0F := by
  rw [is_valid_ws_opcode_spec] at h
  rcases h with rfl | rfl | rfl | rfl | rfl | rfl <;> decide

/-- RFC 6455 §7.4: exact specification of permitted wire close status codes. -/
theorem is_valid_ws_close_code_spec (code : UInt16) :
    is_valid_ws_close_code code = true ↔
      ((1000 ≤ code ∧ code ≤ 1003) ∨
       (1007 ≤ code ∧ code ≤ 1014) ∨
       (3000 ≤ code ∧ code ≤ 4999)) := by
  have c1000 : (1000 : UInt16).toNat = 1000 := rfl
  have c1003 : (1003 : UInt16).toNat = 1003 := rfl
  have c1004 : (1004 : UInt16).toNat = 1004 := rfl
  have c1005 : (1005 : UInt16).toNat = 1005 := rfl
  have c1006 : (1006 : UInt16).toNat = 1006 := rfl
  have c1007 : (1007 : UInt16).toNat = 1007 := rfl
  have c1014 : (1014 : UInt16).toNat = 1014 := rfl
  have c1015 : (1015 : UInt16).toNat = 1015 := rfl
  have c1016 : (1016 : UInt16).toNat = 1016 := rfl
  have c3000 : (3000 : UInt16).toNat = 3000 := rfl
  have c4999 : (4999 : UInt16).toNat = 4999 := rfl
  have c5000 : (5000 : UInt16).toNat = 5000 := rfl
  unfold is_valid_ws_close_code
  simp only [Id.run, pure, Pure.pure]
  repeat' split
  all_goals
    simp only [Bool.false_eq_true, false_iff, true_iff, Bool.or_eq_true, Bool.and_eq_true,
      decide_eq_true_eq, beq_iff_eq, UInt16.le_iff_toNat_le, UInt16.lt_iff_toNat_lt,
      ← UInt16.toNat_inj, c1000, c1003, c1004, c1005, c1006, c1007, c1014, c1015, c1016,
      c3000, c4999, c5000] at *
    omega

/-- RFC 6455 §7.4.1: forbidden close codes `1004, 1005, 1006, 1015` are rejected. -/
theorem forbidden_ws_close_codes_rejected (code : UInt16)
    (h : code = 1004 ∨ code = 1005 ∨ code = 1006 ∨ code = 1015) :
    is_valid_ws_close_code code = false := by
  rcases h with rfl | rfl | rfl | rfl <;> decide

/-- RFC 6455 §7.4.2: reserved unassigned close codes `1016..2999` are rejected. -/
theorem reserved_ws_close_codes_rejected (code : UInt16) (hlo : 1016 ≤ code) (hhi : code < 3000) :
    is_valid_ws_close_code code = false := by
  cases hval : is_valid_ws_close_code code
  · rfl
  · rw [is_valid_ws_close_code_spec] at hval
    have hlo' : 1016 ≤ code.toNat := UInt16.le_iff_toNat_le.mp hlo
    have hhi' : code.toNat < 3000 := UInt16.lt_iff_toNat_lt.mp hhi
    simp only [UInt16.le_iff_toNat_le] at hval
    change (1000 ≤ code.toNat ∧ code.toNat ≤ 1003) ∨
      (1007 ≤ code.toNat ∧ code.toNat ≤ 1014) ∨ (3000 ≤ code.toNat ∧ code.toNat ≤ 4999) at hval
    omega

/-- RFC 6455 §7.4.2: out-of-range close codes (`< 1000` or `≥ 5000`) are rejected. -/
theorem out_of_range_ws_close_codes_rejected (code : UInt16) (h : code < 1000 ∨ code ≥ 5000) :
    is_valid_ws_close_code code = false := by
  cases hval : is_valid_ws_close_code code
  · rfl
  · rw [is_valid_ws_close_code_spec] at hval
    have h' : code.toNat < 1000 ∨ 5000 ≤ code.toNat := by
      rcases h with h1 | h2
      · left; exact UInt16.lt_iff_toNat_lt.mp h1
      · right; exact UInt16.le_iff_toNat_le.mp h2
    simp only [UInt16.le_iff_toNat_le] at hval
    change (1000 ≤ code.toNat ∧ code.toNat ≤ 1003) ∨
      (1007 ≤ code.toNat ∧ code.toNat ≤ 1014) ∨ (3000 ≤ code.toNat ∧ code.toNat ≤ 4999) at hval
    omega

/-- Private-use / registered close codes `3000..4999` are always valid on the wire. -/
theorem app_ws_close_codes_valid (code : UInt16) (hlo : 3000 ≤ code) (hhi : code ≤ 4999) :
    is_valid_ws_close_code code = true := by
  rw [is_valid_ws_close_code_spec]
  exact Or.inr (Or.inr ⟨hlo, hhi⟩)

end WingProofs.RfcWsProps
