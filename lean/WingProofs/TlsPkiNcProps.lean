-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

-- Formal proofs over `WingProofs.Gen.TlsPkiNc` (generated from tls/pki_nc_san_internal.goose).
-- Covers RFC 5280 §4.2.1.10 contiguous CIDR mask validation and DN string tag checks.
-- Pure kernel proofs (zero bv_decide / native axioms).
import WingProofs.Gen.TlsPkiNc

namespace WingProofs.TlsPkiNcProps

open Hiss
open WingProofs.Gen.TlsPkiNc

#guard x509_check_mask_byte 0xFF false == (true, false)
#guard x509_check_mask_byte 0xF0 false == (true, true)
#guard x509_check_mask_byte 0x00 true == (true, true)
#guard x509_check_mask_byte 0x01 true == (false, true)
#guard x509_check_mask_byte 0xA0 false == (false, true)
#guard x509_is_ipv4_literal #[49, 50, 55, 46, 48, 46, 48, 46, 49] == true
#guard x509_is_ipv4_literal #[] == false

private theorem u8_forall_fin (p : UInt8 → Bool)
    (h : ∀ hi : Fin 16, ∀ lo : Fin 16, p (UInt8.ofNat (hi.val * 16 + lo.val)) = true)
    (b : UInt8) : p b = true := by
  have hlt : b.toNat < 256 := b.toBitVec.isLt
  have hb : UInt8.ofNat ((b.toNat / 16) * 16 + b.toNat % 16) = b := by
    apply UInt8.eq_of_toBitVec_eq; apply BitVec.eq_of_toNat_eq
    change ((b.toNat / 16) * 16 + b.toNat % 16) % 256 = b.toNat
    rw [show (b.toNat / 16) * 16 + b.toNat % 16 = b.toNat by omega, Nat.mod_eq_of_lt hlt]
  rw [← hb]; exact h ⟨b.toNat / 16, by omega⟩ ⟨b.toNat % 16, by omega⟩

private def x509_check_mask_byte_list (b : UInt8) (seen_zero_bit : Bool) : Bool × Bool := Id.run do
  let mut seen_zero_bit := seen_zero_bit
  for _h0 in List.range' 0 8 1 do
    let bit_idx : Int64 := (0) + Int64.ofNat _h0
    let bit := (Hiss.shr (Hiss.cast b : UInt32) (Hiss.cast (7 - bit_idx) : UInt32)) &&& 1
    if bit == 0 then
      seen_zero_bit := true
    else
      if seen_zero_bit then
        return (false, seen_zero_bit)
  return (true, seen_zero_bit)

private theorem x509_check_mask_byte_eq_list (b : UInt8) (seen : Bool) :
    x509_check_mask_byte b seen = x509_check_mask_byte_list b seen := by
  unfold x509_check_mask_byte x509_check_mask_byte_list
  have hrc : Hiss.rangeCount 0 8 = 8 := by decide
  rw [hrc]
  simp only [Id.run, Std.Legacy.Range.forIn_eq_forIn_range', Std.Legacy.Range.size,
    Nat.sub_zero, Nat.add_sub_cancel, Nat.div_one]

-- After a zero bit has been seen in a CIDR mask, ONLY 0x00 is accepted.
theorem x509_check_mask_byte_after_zero_iff (b : UInt8) :
    (x509_check_mask_byte b true).1 = true ↔ b = 0 := by
  rw [x509_check_mask_byte_eq_list]
  have h := u8_forall_fin (fun x => (x509_check_mask_byte_list x true).1 == (x == 0)) (by decide) b
  rw [beq_iff_eq.mp h, beq_iff_eq]

-- Before a zero bit has been seen, ONLY the 9 contiguous prefix-mask bytes are accepted.
theorem x509_check_mask_byte_fresh_iff (b : UInt8) :
    (x509_check_mask_byte b false).1 = true ↔
      b = 0x00 ∨ b = 0x80 ∨ b = 0xC0 ∨ b = 0xE0 ∨ b = 0xF0 ∨
      b = 0xF8 ∨ b = 0xFC ∨ b = 0xFE ∨ b = 0xFF := by
  rw [x509_check_mask_byte_eq_list]
  have h := u8_forall_fin (fun x =>
    (x509_check_mask_byte_list x false).1 ==
      (x == 0x00 || x == 0x80 || x == 0xC0 || x == 0xE0 || x == 0xF0 ||
       x == 0xF8 || x == 0xFC || x == 0xFE || x == 0xFF)) (by decide) b
  rw [beq_iff_eq.mp h]
  simp only [Bool.or_eq_true, beq_iff_eq, or_assoc]

-- `seen_zero_bit` is monotone: once true, it stays true; and from false it becomes true iff b ≠ 0xFF.
theorem x509_check_mask_byte_seen_zero_spec (b : UInt8) :
    (x509_check_mask_byte b true).2 = true ∧
    (x509_check_mask_byte b false).2 = (b != 0xFF) := by
  rw [x509_check_mask_byte_eq_list, x509_check_mask_byte_eq_list]
  constructor
  · exact u8_forall_fin (fun x => (x509_check_mask_byte_list x true).2) (by decide) b
  · exact beq_iff_eq.mp
      (u8_forall_fin (fun x => (x509_check_mask_byte_list x false).2 == (x != 0xFF)) (by decide) b)

theorem x509_is_ipv4_literal_empty : x509_is_ipv4_literal #[] = false := rfl

theorem x509_is_dn_unsupported_string_tag_iff (tag : UInt8) :
    x509_is_dn_unsupported_string_tag tag = true ↔ tag = 0x1E ∨ tag = 0x1C := by
  unfold x509_is_dn_unsupported_string_tag
  dsimp only [Id.run, pure, Pure.pure]
  simp only [Bool.or_eq_true, beq_iff_eq]

end WingProofs.TlsPkiNcProps
