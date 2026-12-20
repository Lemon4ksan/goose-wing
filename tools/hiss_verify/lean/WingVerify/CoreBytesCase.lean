-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

-- Formal proofs over `WingModels.CoreBytesCase` (generated from core/bytes/case.goose).
-- Pure kernel proofs (zero bv_decide / native axioms).
import WingModels.CoreBytesCase
import Std.Do

namespace WingVerify.CoreBytesCase

open Hiss
open WingModels.CoreBytesCase

private theorem hc2_64 : UInt64.ofNat (2 % 64) = 2 := rfl

#guard to_lower_ascii_byte 65 == 97
#guard to_lower_ascii_byte 90 == 122
#guard to_lower_ascii_byte 97 == 97
#guard swar_to_lower_64 0x414243444546475A == 0x616263646566677A
#guard swar_to_upper_64 0x616263646566677A == 0x414243444546475A

private def to_upper_ascii_byte (b : UInt8) : UInt8 :=
  if b >= 97 && b <= 122 then b - 32 else b

private def swar_lower_byte (b : UInt8) : UInt8 :=
  let ascii := b &&& 0x7F
  let not_high := (~~~b) &&& 0x80
  let is_upper := (ascii + 0x3F) &&& (~~~(ascii + 0x25)) &&& not_high
  b ||| (is_upper >>> 2)

private def swar_upper_byte (b : UInt8) : UInt8 :=
  let ascii := b &&& 0x7F
  let not_high := (~~~b) &&& 0x80
  let is_lower := (ascii + 0x1F) &&& (~~~(ascii + 0x05)) &&& not_high
  b ^^^ (is_lower >>> 2)

private def pack8 (b0 b1 b2 b3 b4 b5 b6 b7 : UInt8) : UInt64 :=
  (Hiss.cast b0 : UInt64) |||
  (Hiss.shl (Hiss.cast b1 : UInt64) 8) |||
  (Hiss.shl (Hiss.cast b2 : UInt64) 16) |||
  (Hiss.shl (Hiss.cast b3 : UInt64) 24) |||
  (Hiss.shl (Hiss.cast b4 : UInt64) 32) |||
  (Hiss.shl (Hiss.cast b5 : UInt64) 40) |||
  (Hiss.shl (Hiss.cast b6 : UInt64) 48) |||
  (Hiss.shl (Hiss.cast b7 : UInt64) 56)

private theorem u8_forall_fin (p : UInt8 → Bool)
    (h : ∀ hi : Fin 16, ∀ lo : Fin 16, p (UInt8.ofNat (hi.val * 16 + lo.val)) = true)
    (b : UInt8) : p b = true := by
  have hlt : b.toNat < 256 := b.toBitVec.isLt
  have hb : UInt8.ofNat ((b.toNat / 16) * 16 + b.toNat % 16) = b := by
    apply UInt8.eq_of_toBitVec_eq; apply BitVec.eq_of_toNat_eq
    change ((b.toNat / 16) * 16 + b.toNat % 16) % 256 = b.toNat
    rw [show (b.toNat / 16) * 16 + b.toNat % 16 = b.toNat by omega, Nat.mod_eq_of_lt hlt]
  rw [← hb]; exact h ⟨b.toNat / 16, by omega⟩ ⟨b.toNat % 16, by omega⟩

private theorem swar_lower_byte_eq (b : UInt8) :
    swar_lower_byte b = to_lower_ascii_byte b := by
  have := u8_forall_fin (fun x => swar_lower_byte x == to_lower_ascii_byte x) (by decide) b
  exact beq_iff_eq.mp this

private theorem swar_upper_byte_eq (b : UInt8) :
    swar_upper_byte b = to_upper_ascii_byte b := by
  have := u8_forall_fin (fun x => swar_upper_byte x == to_upper_ascii_byte x) (by decide) b
  exact beq_iff_eq.mp this

private theorem nat_testBit_pack8 (b0 b1 b2 b3 b4 b5 b6 b7 : UInt8) (i : Nat) (hi : i < 64) :
    (pack8 b0 b1 b2 b3 b4 b5 b6 b7).toNat.testBit i =
      if i < 8 then b0.toNat.testBit i
      else if i < 16 then b1.toNat.testBit (i - 8)
      else if i < 24 then b2.toNat.testBit (i - 16)
      else if i < 32 then b3.toNat.testBit (i - 24)
      else if i < 40 then b4.toNat.testBit (i - 32)
      else if i < 48 then b5.toNat.testBit (i - 40)
      else if i < 56 then b6.toNat.testBit (i - 48)
      else b7.toNat.testBit (i - 56) := by
  have hb0 : b0.toNat < 256 := b0.toBitVec.isLt
  have hb1 : b1.toNat < 256 := b1.toBitVec.isLt
  have hb2 : b2.toNat < 256 := b2.toBitVec.isLt
  have hb3 : b3.toNat < 256 := b3.toBitVec.isLt
  have hb4 : b4.toNat < 256 := b4.toBitVec.isLt
  have hb5 : b5.toNat < 256 := b5.toBitVec.isLt
  have hb6 : b6.toNat < 256 := b6.toBitVec.isLt
  have hb7 : b7.toNat < 256 := b7.toBitVec.isLt
  have hlt_tb : ∀ (x : Nat) (j : Nat), x < 256 → 8 ≤ j → x.testBit j = false := by
    intro x j hx hj
    have hpow : 256 ≤ 2 ^ j := Nat.le_trans (by decide : 256 ≤ 2 ^ 8) (Nat.pow_le_pow_right (by omega) hj)
    exact Nat.testBit_lt_two_pow (Nat.lt_of_lt_of_le hx hpow)
  unfold pack8
  simp only [shl_u64_nat_eq, cast_u8_u64_eq, UInt64.toNat_or, UInt64.toNat_shiftLeft,
    Nat.testBit_or, Nat.shiftLeft_eq]
  have hcast : ∀ b : UInt8, (UInt64.ofBitVec (b.toBitVec.setWidth 64)).toNat = b.toNat := by
    intro b; have h := b.toBitVec.isLt
    change (b.toBitVec.setWidth 64).toNat = b.toNat
    rw [BitVec.toNat_setWidth, Nat.mod_eq_of_lt (by omega)]; rfl
  simp only [hcast]
  have hmod : ∀ (b : UInt8) (s : Nat), s ≤ 56 →
      (b.toNat * 2 ^ s) % 2 ^ 64 = b.toNat * 2 ^ s := by
    intro b s hs
    have hb : b.toNat < 2 ^ 8 := b.toBitVec.isLt
    have : b.toNat * 2 ^ s < 2 ^ 8 * 2 ^ 56 := by
      have h1 : 2 ^ s ≤ 2 ^ 56 := Nat.pow_le_pow_right (by omega) hs
      exact Nat.lt_of_lt_of_le (Nat.mul_lt_mul_of_pos_right hb (Nat.pow_pos (by omega)))
        (Nat.mul_le_mul_left _ h1)
    exact Nat.mod_eq_of_lt (by simpa [← Nat.pow_add] using this)
  have hshl_tb : ∀ (b : UInt8) (s : Nat), s ≤ 56 →
      ((b.toNat * 2 ^ s) % 2 ^ 64).testBit i = if i ≥ s then b.toNat.testBit (i - s) else false := by
    intro b s hs
    rw [hmod b s hs, Nat.testBit_mul_two_pow]
    by_cases hge : s ≤ i <;> simp [hge]
  change (b0.toNat.testBit i ||
    ((b1.toNat * 2 ^ 8) % 2 ^ 64).testBit i ||
    ((b2.toNat * 2 ^ 16) % 2 ^ 64).testBit i ||
    ((b3.toNat * 2 ^ 24) % 2 ^ 64).testBit i ||
    ((b4.toNat * 2 ^ 32) % 2 ^ 64).testBit i ||
    ((b5.toNat * 2 ^ 40) % 2 ^ 64).testBit i ||
    ((b6.toNat * 2 ^ 48) % 2 ^ 64).testBit i ||
    ((b7.toNat * 2 ^ 56) % 2 ^ 64).testBit i) = _
  rw [hshl_tb b1 8 (by omega), hshl_tb b2 16 (by omega), hshl_tb b3 24 (by omega),
    hshl_tb b4 32 (by omega), hshl_tb b5 40 (by omega), hshl_tb b6 48 (by omega),
    hshl_tb b7 56 (by omega)]
  by_cases c0 : i < 8
  · simp [c0, show ¬(i ≥ 8) by omega, show ¬(i ≥ 16) by omega, show ¬(i ≥ 24) by omega,
      show ¬(i ≥ 32) by omega, show ¬(i ≥ 40) by omega, show ¬(i ≥ 48) by omega, show ¬(i ≥ 56) by omega]
  · by_cases c1 : i < 16
    · simp [c0, c1, show i ≥ 8 by omega, show ¬(i ≥ 16) by omega, show ¬(i ≥ 24) by omega,
        show ¬(i ≥ 32) by omega, show ¬(i ≥ 40) by omega, show ¬(i ≥ 48) by omega,
        show ¬(i ≥ 56) by omega, hlt_tb b0.toNat i hb0 (by omega)]
    · by_cases c2 : i < 24
      · simp [c0, c1, c2, show i ≥ 8 by omega, show i ≥ 16 by omega, show ¬(i ≥ 24) by omega,
          show ¬(i ≥ 32) by omega, show ¬(i ≥ 40) by omega, show ¬(i ≥ 48) by omega,
          show ¬(i ≥ 56) by omega, hlt_tb b0.toNat i hb0 (by omega),
          hlt_tb b1.toNat (i - 8) hb1 (by omega)]
      · by_cases c3 : i < 32
        · simp [c0, c1, c2, c3, show i ≥ 8 by omega, show i ≥ 16 by omega, show i ≥ 24 by omega,
            show ¬(i ≥ 32) by omega, show ¬(i ≥ 40) by omega, show ¬(i ≥ 48) by omega,
            show ¬(i ≥ 56) by omega, hlt_tb b0.toNat i hb0 (by omega),
            hlt_tb b1.toNat (i - 8) hb1 (by omega), hlt_tb b2.toNat (i - 16) hb2 (by omega)]
        · by_cases c4 : i < 40
          · simp [c0, c1, c2, c3, c4, show i ≥ 8 by omega, show i ≥ 16 by omega, show i ≥ 24 by omega,
              show i ≥ 32 by omega, show ¬(i ≥ 40) by omega, show ¬(i ≥ 48) by omega,
              show ¬(i ≥ 56) by omega, hlt_tb b0.toNat i hb0 (by omega),
              hlt_tb b1.toNat (i - 8) hb1 (by omega), hlt_tb b2.toNat (i - 16) hb2 (by omega),
              hlt_tb b3.toNat (i - 24) hb3 (by omega)]
          · by_cases c5 : i < 48
            · simp [c0, c1, c2, c3, c4, c5, show i ≥ 8 by omega, show i ≥ 16 by omega,
                show i ≥ 24 by omega, show i ≥ 32 by omega, show i ≥ 40 by omega,
                show ¬(i ≥ 48) by omega, show ¬(i ≥ 56) by omega,
                hlt_tb b0.toNat i hb0 (by omega), hlt_tb b1.toNat (i - 8) hb1 (by omega),
                hlt_tb b2.toNat (i - 16) hb2 (by omega), hlt_tb b3.toNat (i - 24) hb3 (by omega),
                hlt_tb b4.toNat (i - 32) hb4 (by omega)]
            · by_cases c6 : i < 56
              · simp [c0, c1, c2, c3, c4, c5, c6, show i ≥ 8 by omega, show i ≥ 16 by omega,
                  show i ≥ 24 by omega, show i ≥ 32 by omega, show i ≥ 40 by omega,
                  show i ≥ 48 by omega, show ¬(i ≥ 56) by omega,
                  hlt_tb b0.toNat i hb0 (by omega), hlt_tb b1.toNat (i - 8) hb1 (by omega),
                  hlt_tb b2.toNat (i - 16) hb2 (by omega), hlt_tb b3.toNat (i - 24) hb3 (by omega),
                  hlt_tb b4.toNat (i - 32) hb4 (by omega), hlt_tb b5.toNat (i - 40) hb5 (by omega)]
              · simp [c0, c1, c2, c3, c4, c5, c6, show i ≥ 8 by omega, show i ≥ 16 by omega,
                  show i ≥ 24 by omega, show i ≥ 32 by omega, show i ≥ 40 by omega,
                  show i ≥ 48 by omega, show i ≥ 56 by omega,
                  hlt_tb b0.toNat i hb0 (by omega), hlt_tb b1.toNat (i - 8) hb1 (by omega),
                  hlt_tb b2.toNat (i - 16) hb2 (by omega), hlt_tb b3.toNat (i - 24) hb3 (by omega),
                  hlt_tb b4.toNat (i - 32) hb4 (by omega), hlt_tb b5.toNat (i - 40) hb5 (by omega),
                  hlt_tb b6.toNat (i - 48) hb6 (by omega)]

private theorem pack8_eq_sum (b0 b1 b2 b3 b4 b5 b6 b7 : UInt8) :
    (pack8 b0 b1 b2 b3 b4 b5 b6 b7).toNat =
      b0.toNat + b1.toNat * 2 ^ 8 + b2.toNat * 2 ^ 16 + b3.toNat * 2 ^ 24 +
      b4.toNat * 2 ^ 32 + b5.toNat * 2 ^ 40 + b6.toNat * 2 ^ 48 + b7.toNat * 2 ^ 56 := by
  have hb : ∀ b : UInt8, b.toNat < 256 := fun b => b.toBitVec.isLt
  have h0 := hb b0; have h1 := hb b1; have h2 := hb b2; have h3 := hb b3
  have h4 := hb b4; have h5 := hb b5; have h6 := hb b6; have h7 := hb b7
  apply Nat.eq_of_testBit_eq
  intro i
  by_cases hi : i < 64
  · rw [nat_testBit_pack8 b0 b1 b2 b3 b4 b5 b6 b7 i hi]
    have hsplit : ∀ (q r k j : Nat), r < 2 ^ k →
        (r + q * 2 ^ k).testBit j = if j < k then r.testBit j else q.testBit (j - k) := by
      intro q r k j hr
      have hdiv : (r + q * 2 ^ k) / 2 ^ k = q := by
        rw [Nat.add_mul_div_right _ _ (Nat.pow_pos (by omega)), Nat.div_eq_of_lt hr, Nat.zero_add]
      have hmod : (r + q * 2 ^ k) % 2 ^ k = r := by
        rw [Nat.add_mul_mod_self_right, Nat.mod_eq_of_lt hr]
      by_cases hik : j < k
      · rw [ite_eq_left hik]
        have hm := Nat.testBit_mod_two_pow (r + q * 2 ^ k) k j
        rw [hmod, decide_eq_true hik, Bool.true_and] at hm
        exact hm.symm
      · rw [ite_eq_right hik, Nat.testBit_eq_decide_div_mod_eq, Nat.testBit_eq_decide_div_mod_eq]
        rw [show 2 ^ j = 2 ^ k * 2 ^ (j - k) by rw [← Nat.pow_add]; congr 1; omega,
          ← Nat.div_div_eq_div_mul, hdiv]
    rw [show b0.toNat + b1.toNat * 2 ^ 8 + b2.toNat * 2 ^ 16 + b3.toNat * 2 ^ 24 +
          b4.toNat * 2 ^ 32 + b5.toNat * 2 ^ 40 + b6.toNat * 2 ^ 48 + b7.toNat * 2 ^ 56 =
        b0.toNat + (b1.toNat + (b2.toNat + (b3.toNat + (b4.toNat + (b5.toNat +
          (b6.toNat + b7.toNat * 2 ^ 8) * 2 ^ 8) * 2 ^ 8) * 2 ^ 8) * 2 ^ 8) * 2 ^ 8) * 2 ^ 8 by omega]
    by_cases c0 : i < 8
    · rw [ite_eq_left c0, hsplit _ _ 8 i (by omega), ite_eq_left c0]
    · by_cases c1 : i < 16
      · rw [ite_eq_right c0, ite_eq_left c1, hsplit _ _ 8 i (by omega), ite_eq_right c0,
          hsplit _ _ 8 (i - 8) (by omega), ite_eq_left (by omega)]
      · by_cases c2 : i < 24
        · rw [ite_eq_right c0, ite_eq_right c1, ite_eq_left c2, hsplit _ _ 8 i (by omega),
            ite_eq_right c0, hsplit _ _ 8 (i - 8) (by omega), ite_eq_right (by omega),
            hsplit _ _ 8 (i - 8 - 8) (by omega), ite_eq_left (by omega)]
          simp [show i - 8 - 8 = i - 16 by omega]
        · by_cases c3 : i < 32
          · rw [ite_eq_right c0, ite_eq_right c1, ite_eq_right c2, ite_eq_left c3,
              hsplit _ _ 8 i (by omega), ite_eq_right c0, hsplit _ _ 8 (i - 8) (by omega),
              ite_eq_right (by omega), hsplit _ _ 8 (i - 8 - 8) (by omega),
              ite_eq_right (by omega), hsplit _ _ 8 (i - 8 - 8 - 8) (by omega),
              ite_eq_left (by omega)]
            simp [show i - 8 - 8 - 8 = i - 24 by omega]
          · by_cases c4 : i < 40
            · rw [ite_eq_right c0, ite_eq_right c1, ite_eq_right c2, ite_eq_right c3,
                ite_eq_left c4, hsplit _ _ 8 i (by omega), ite_eq_right c0,
                hsplit _ _ 8 (i - 8) (by omega), ite_eq_right (by omega),
                hsplit _ _ 8 (i - 8 - 8) (by omega), ite_eq_right (by omega),
                hsplit _ _ 8 (i - 8 - 8 - 8) (by omega), ite_eq_right (by omega),
                hsplit _ _ 8 (i - 8 - 8 - 8 - 8) (by omega), ite_eq_left (by omega)]
              simp [show i - 8 - 8 - 8 - 8 = i - 32 by omega]
            · by_cases c5 : i < 48
              · rw [ite_eq_right c0, ite_eq_right c1, ite_eq_right c2, ite_eq_right c3,
                  ite_eq_right c4, ite_eq_left c5, hsplit _ _ 8 i (by omega), ite_eq_right c0,
                  hsplit _ _ 8 (i - 8) (by omega), ite_eq_right (by omega),
                  hsplit _ _ 8 (i - 8 - 8) (by omega), ite_eq_right (by omega),
                  hsplit _ _ 8 (i - 8 - 8 - 8) (by omega), ite_eq_right (by omega),
                  hsplit _ _ 8 (i - 8 - 8 - 8 - 8) (by omega), ite_eq_right (by omega),
                  hsplit _ _ 8 (i - 8 - 8 - 8 - 8 - 8) (by omega), ite_eq_left (by omega)]
                simp [show i - 8 - 8 - 8 - 8 - 8 = i - 40 by omega]
              · by_cases c6 : i < 56
                · rw [ite_eq_right c0, ite_eq_right c1, ite_eq_right c2, ite_eq_right c3,
                    ite_eq_right c4, ite_eq_right c5, ite_eq_left c6, hsplit _ _ 8 i (by omega),
                    ite_eq_right c0, hsplit _ _ 8 (i - 8) (by omega), ite_eq_right (by omega),
                    hsplit _ _ 8 (i - 8 - 8) (by omega), ite_eq_right (by omega),
                    hsplit _ _ 8 (i - 8 - 8 - 8) (by omega), ite_eq_right (by omega),
                    hsplit _ _ 8 (i - 8 - 8 - 8 - 8) (by omega), ite_eq_right (by omega),
                    hsplit _ _ 8 (i - 8 - 8 - 8 - 8 - 8) (by omega), ite_eq_right (by omega),
                    hsplit _ _ 8 (i - 8 - 8 - 8 - 8 - 8 - 8) (by omega), ite_eq_left (by omega)]
                  simp [show i - 8 - 8 - 8 - 8 - 8 - 8 = i - 48 by omega]
                · rw [ite_eq_right c0, ite_eq_right c1, ite_eq_right c2, ite_eq_right c3,
                    ite_eq_right c4, ite_eq_right c5, ite_eq_right c6, hsplit _ _ 8 i (by omega),
                    ite_eq_right c0, hsplit _ _ 8 (i - 8) (by omega), ite_eq_right (by omega),
                    hsplit _ _ 8 (i - 8 - 8) (by omega), ite_eq_right (by omega),
                    hsplit _ _ 8 (i - 8 - 8 - 8) (by omega), ite_eq_right (by omega),
                    hsplit _ _ 8 (i - 8 - 8 - 8 - 8) (by omega), ite_eq_right (by omega),
                    hsplit _ _ 8 (i - 8 - 8 - 8 - 8 - 8) (by omega), ite_eq_right (by omega),
                    hsplit _ _ 8 (i - 8 - 8 - 8 - 8 - 8 - 8) (by omega), ite_eq_right (by omega)]
                  simp [show i - 8 - 8 - 8 - 8 - 8 - 8 - 8 = i - 56 by omega]
  · have hlt1 : (pack8 b0 b1 b2 b3 b4 b5 b6 b7).toNat < 2 ^ i :=
      Nat.lt_of_lt_of_le (pack8 b0 b1 b2 b3 b4 b5 b6 b7).toBitVec.isLt
        (Nat.pow_le_pow_right (by omega) (by omega))
    have h64 : b0.toNat + b1.toNat * 2 ^ 8 + b2.toNat * 2 ^ 16 + b3.toNat * 2 ^ 24 +
        b4.toNat * 2 ^ 32 + b5.toNat * 2 ^ 40 + b6.toNat * 2 ^ 48 + b7.toNat * 2 ^ 56 < 2 ^ 64 := by
      omega
    have hlt2 : b0.toNat + b1.toNat * 2 ^ 8 + b2.toNat * 2 ^ 16 + b3.toNat * 2 ^ 24 +
        b4.toNat * 2 ^ 32 + b5.toNat * 2 ^ 40 + b6.toNat * 2 ^ 48 + b7.toNat * 2 ^ 56 < 2 ^ i :=
      Nat.lt_of_lt_of_le h64 (Nat.pow_le_pow_right (by omega) (by omega))
    rw [Nat.testBit_lt_two_pow hlt1, Nat.testBit_lt_two_pow hlt2]

private theorem pack8_unpack (w : UInt64) :
    pack8 (UInt8.ofNat (w.toNat % 256))
          (UInt8.ofNat ((w.toNat / 2 ^ 8) % 256))
          (UInt8.ofNat ((w.toNat / 2 ^ 16) % 256))
          (UInt8.ofNat ((w.toNat / 2 ^ 24) % 256))
          (UInt8.ofNat ((w.toNat / 2 ^ 32) % 256))
          (UInt8.ofNat ((w.toNat / 2 ^ 40) % 256))
          (UInt8.ofNat ((w.toNat / 2 ^ 48) % 256))
          (UInt8.ofNat ((w.toNat / 2 ^ 56) % 256)) = w := by
  apply UInt64.eq_of_toBitVec_eq; apply BitVec.eq_of_toNat_eq
  change (pack8 _ _ _ _ _ _ _ _).toNat = w.toNat
  rw [pack8_eq_sum]
  have hn : ∀ m : Nat, (UInt8.ofNat (m % 256)).toNat = m % 256 := by
    intro m; change (m % 256) % 256 = m % 256; exact Nat.mod_mod _ _
  simp only [hn, show (2 ^ 8 : Nat) = 256 from rfl, show (2 ^ 16 : Nat) = 65536 from rfl,
    show (2 ^ 24 : Nat) = 16777216 from rfl, show (2 ^ 32 : Nat) = 4294967296 from rfl,
    show (2 ^ 40 : Nat) = 1099511627776 from rfl, show (2 ^ 48 : Nat) = 281474976710656 from rfl,
    show (2 ^ 56 : Nat) = 72057594037927936 from rfl]
  have hw : w.toNat < 2 ^ 64 := w.toBitVec.isLt
  omega

private theorem pack8_and (a0 a1 a2 a3 a4 a5 a6 a7 b0 b1 b2 b3 b4 b5 b6 b7 : UInt8) :
    pack8 a0 a1 a2 a3 a4 a5 a6 a7 &&& pack8 b0 b1 b2 b3 b4 b5 b6 b7 =
      pack8 (a0 &&& b0) (a1 &&& b1) (a2 &&& b2) (a3 &&& b3)
            (a4 &&& b4) (a5 &&& b5) (a6 &&& b6) (a7 &&& b7) := by
  apply UInt64.eq_of_toBitVec_eq; apply BitVec.eq_of_getLsbD_eq; intro i hi
  change ((pack8 _ _ _ _ _ _ _ _).toNat &&& (pack8 _ _ _ _ _ _ _ _).toNat).testBit i =
    (pack8 _ _ _ _ _ _ _ _).toNat.testBit i
  rw [Nat.testBit_and, nat_testBit_pack8 _ _ _ _ _ _ _ _ i hi,
    nat_testBit_pack8 _ _ _ _ _ _ _ _ i hi, nat_testBit_pack8 _ _ _ _ _ _ _ _ i hi]
  repeat (first | split | simp [UInt8.toNat_and, Nat.testBit_and])

private theorem pack8_or (a0 a1 a2 a3 a4 a5 a6 a7 b0 b1 b2 b3 b4 b5 b6 b7 : UInt8) :
    pack8 a0 a1 a2 a3 a4 a5 a6 a7 ||| pack8 b0 b1 b2 b3 b4 b5 b6 b7 =
      pack8 (a0 ||| b0) (a1 ||| b1) (a2 ||| b2) (a3 ||| b3)
            (a4 ||| b4) (a5 ||| b5) (a6 ||| b6) (a7 ||| b7) := by
  apply UInt64.eq_of_toBitVec_eq; apply BitVec.eq_of_getLsbD_eq; intro i hi
  change ((pack8 _ _ _ _ _ _ _ _).toNat ||| (pack8 _ _ _ _ _ _ _ _).toNat).testBit i =
    (pack8 _ _ _ _ _ _ _ _).toNat.testBit i
  rw [Nat.testBit_or, nat_testBit_pack8 _ _ _ _ _ _ _ _ i hi,
    nat_testBit_pack8 _ _ _ _ _ _ _ _ i hi, nat_testBit_pack8 _ _ _ _ _ _ _ _ i hi]
  repeat (first | split | simp [UInt8.toNat_or, Nat.testBit_or])

private theorem pack8_xor (a0 a1 a2 a3 a4 a5 a6 a7 b0 b1 b2 b3 b4 b5 b6 b7 : UInt8) :
    pack8 a0 a1 a2 a3 a4 a5 a6 a7 ^^^ pack8 b0 b1 b2 b3 b4 b5 b6 b7 =
      pack8 (a0 ^^^ b0) (a1 ^^^ b1) (a2 ^^^ b2) (a3 ^^^ b3)
            (a4 ^^^ b4) (a5 ^^^ b5) (a6 ^^^ b6) (a7 ^^^ b7) := by
  apply UInt64.eq_of_toBitVec_eq; apply BitVec.eq_of_getLsbD_eq; intro i hi
  change ((pack8 _ _ _ _ _ _ _ _).toNat ^^^ (pack8 _ _ _ _ _ _ _ _).toNat).testBit i =
    (pack8 _ _ _ _ _ _ _ _).toNat.testBit i
  rw [Nat.testBit_xor, nat_testBit_pack8 _ _ _ _ _ _ _ _ i hi,
    nat_testBit_pack8 _ _ _ _ _ _ _ _ i hi, nat_testBit_pack8 _ _ _ _ _ _ _ _ i hi]
  repeat (first | split | simp [UInt8.toNat_xor, Nat.testBit_xor])

private theorem pack8_not (b0 b1 b2 b3 b4 b5 b6 b7 : UInt8) :
    ~~~(pack8 b0 b1 b2 b3 b4 b5 b6 b7) =
      pack8 (~~~b0) (~~~b1) (~~~b2) (~~~b3) (~~~b4) (~~~b5) (~~~b6) (~~~b7) := by
  apply UInt64.eq_of_toBitVec_eq; apply BitVec.eq_of_getLsbD_eq; intro i hi
  simp only [UInt64.toBitVec_not, BitVec.getLsbD_not, hi, decide_true, Bool.true_and]
  change (!((pack8 b0 b1 b2 b3 b4 b5 b6 b7).toNat.testBit i)) =
    (pack8 (~~~b0) (~~~b1) (~~~b2) (~~~b3) (~~~b4) (~~~b5) (~~~b6) (~~~b7)).toNat.testBit i
  rw [nat_testBit_pack8 _ _ _ _ _ _ _ _ i hi, nat_testBit_pack8 _ _ _ _ _ _ _ _ i hi]
  have hnb : ∀ (b : UInt8) (j : Nat), j < 8 → (~~~b).toNat.testBit j = !b.toNat.testBit j := by
    intro b j hj
    change (~~~b.toBitVec).getLsbD j = !b.toBitVec.getLsbD j
    rw [BitVec.getLsbD_not, show decide (j < 8) = true from decide_eq_true hj, Bool.true_and]
  by_cases c0 : i < 8
  · simp only [c0, ↓reduceIte, hnb b0 i c0]
  · by_cases c1 : i < 16
    · simp only [c0, c1, ↓reduceIte, hnb b1 (i - 8) (by omega)]
    · by_cases c2 : i < 24
      · simp only [c0, c1, c2, ↓reduceIte, hnb b2 (i - 16) (by omega)]
      · by_cases c3 : i < 32
        · simp only [c0, c1, c2, c3, ↓reduceIte, hnb b3 (i - 24) (by omega)]
        · by_cases c4 : i < 40
          · simp only [c0, c1, c2, c3, c4, ↓reduceIte, hnb b4 (i - 32) (by omega)]
          · by_cases c5 : i < 48
            · simp only [c0, c1, c2, c3, c4, c5, ↓reduceIte, hnb b5 (i - 40) (by omega)]
            · by_cases c6 : i < 56
              · simp only [c0, c1, c2, c3, c4, c5, c6, ↓reduceIte, hnb b6 (i - 48) (by omega)]
              · simp only [c0, c1, c2, c3, c4, c5, c6, ↓reduceIte, hnb b7 (i - 56) (by omega)]

private theorem pack8_add_nocarry (a0 a1 a2 a3 a4 a5 a6 a7 b0 b1 b2 b3 b4 b5 b6 b7 : UInt8)
    (h0 : a0.toNat + b0.toNat < 256) (h1 : a1.toNat + b1.toNat < 256)
    (h2 : a2.toNat + b2.toNat < 256) (h3 : a3.toNat + b3.toNat < 256)
    (h4 : a4.toNat + b4.toNat < 256) (h5 : a5.toNat + b5.toNat < 256)
    (h6 : a6.toNat + b6.toNat < 256) (h7 : a7.toNat + b7.toNat < 256) :
    pack8 a0 a1 a2 a3 a4 a5 a6 a7 + pack8 b0 b1 b2 b3 b4 b5 b6 b7 =
      pack8 (a0 + b0) (a1 + b1) (a2 + b2) (a3 + b3)
            (a4 + b4) (a5 + b5) (a6 + b6) (a7 + b7) := by
  apply UInt64.eq_of_toBitVec_eq; apply BitVec.eq_of_toNat_eq
  change (pack8 _ _ _ _ _ _ _ _ + pack8 _ _ _ _ _ _ _ _).toNat =
    (pack8 _ _ _ _ _ _ _ _).toNat
  rw [UInt64.toNat_add, pack8_eq_sum, pack8_eq_sum, pack8_eq_sum]
  simp only [UInt8.toNat_add, Nat.mod_eq_of_lt h0, Nat.mod_eq_of_lt h1,
    Nat.mod_eq_of_lt h2, Nat.mod_eq_of_lt h3, Nat.mod_eq_of_lt h4,
    Nat.mod_eq_of_lt h5, Nat.mod_eq_of_lt h6, Nat.mod_eq_of_lt h7]
  rw [Nat.mod_eq_of_lt (by omega)]
  omega

private theorem pack8_shr2_high_mask (b0 b1 b2 b3 b4 b5 b6 b7 : UInt8) :
    pack8 (b0 &&& 0x80) (b1 &&& 0x80) (b2 &&& 0x80) (b3 &&& 0x80)
          (b4 &&& 0x80) (b5 &&& 0x80) (b6 &&& 0x80) (b7 &&& 0x80) >>> (2 : UInt64) =
      pack8 ((b0 &&& 0x80) >>> 2) ((b1 &&& 0x80) >>> 2)
            ((b2 &&& 0x80) >>> 2) ((b3 &&& 0x80) >>> 2)
            ((b4 &&& 0x80) >>> 2) ((b5 &&& 0x80) >>> 2)
            ((b6 &&& 0x80) >>> 2) ((b7 &&& 0x80) >>> 2) := by
  have hm : ∀ b : UInt8, (b &&& 0x80).toNat = 0 ∨ (b &&& 0x80).toNat = 128 := by
    intro b
    have h := u8_forall_fin (fun x => ((x &&& 0x80) == 0) || ((x &&& 0x80) == 128)) (by decide) b
    simp only [Bool.or_eq_true, beq_iff_eq] at h
    rcases h with h0 | h128
    · left; rw [h0]; rfl
    · right; rw [h128]; rfl
  have hsh : ∀ b : UInt8, ((b &&& 0x80) >>> 2).toNat = (b &&& 0x80).toNat / 4 := by
    intro b; rw [UInt8.toNat_shiftRight]; simp [Nat.shiftRight_eq_div_pow]
  apply UInt64.eq_of_toBitVec_eq; apply BitVec.eq_of_toNat_eq
  change (pack8 _ _ _ _ _ _ _ _ >>> (2 : UInt64)).toNat = (pack8 _ _ _ _ _ _ _ _).toNat
  rw [UInt64.toNat_shiftRight, show (2 : UInt64).toNat % 64 = 2 from rfl,
    Nat.shiftRight_eq_div_pow, pack8_eq_sum, pack8_eq_sum]
  simp only [hsh]
  have m0 := hm b0; have m1 := hm b1; have m2 := hm b2; have m3 := hm b3
  have m4 := hm b4; have m5 := hm b5; have m6 := hm b6; have m7 := hm b7
  omega

private theorem u8_and7f_le (b : UInt8) : (b &&& 0x7F).toNat ≤ 127 := by
  change b.toNat &&& 127 ≤ 127
  rw [Nat.and_two_pow_sub_one_eq_mod _ 7]
  have := Nat.mod_lt b.toNat (by omega : 0 < 2 ^ 7)
  omega

private theorem pack8_7f : pack8 0x7F 0x7F 0x7F 0x7F 0x7F 0x7F 0x7F 0x7F = 0x7F7F7F7F7F7F7F7F := by decide
private theorem pack8_80 : pack8 0x80 0x80 0x80 0x80 0x80 0x80 0x80 0x80 = 0x8080808080808080 := by decide
private theorem pack8_3f : pack8 0x3F 0x3F 0x3F 0x3F 0x3F 0x3F 0x3F 0x3F = 0x3F3F3F3F3F3F3F3F := by decide
private theorem pack8_25 : pack8 0x25 0x25 0x25 0x25 0x25 0x25 0x25 0x25 = 0x2525252525252525 := by decide
private theorem pack8_1f : pack8 0x1F 0x1F 0x1F 0x1F 0x1F 0x1F 0x1F 0x1F = 0x1F1F1F1F1F1F1F1F := by decide
private theorem pack8_05 : pack8 0x05 0x05 0x05 0x05 0x05 0x05 0x05 0x05 = 0x0505050505050505 := by decide

private theorem swar_lower_pack8 (b0 b1 b2 b3 b4 b5 b6 b7 : UInt8) :
    swar_to_lower_64 (pack8 b0 b1 b2 b3 b4 b5 b6 b7) =
      pack8 (swar_lower_byte b0) (swar_lower_byte b1) (swar_lower_byte b2) (swar_lower_byte b3)
            (swar_lower_byte b4) (swar_lower_byte b5) (swar_lower_byte b6) (swar_lower_byte b7) := by
  have hle0 := u8_and7f_le b0; have hle1 := u8_and7f_le b1
  have hle2 := u8_and7f_le b2; have hle3 := u8_and7f_le b3
  have hle4 := u8_and7f_le b4; have hle5 := u8_and7f_le b5
  have hle6 := u8_and7f_le b6; have hle7 := u8_and7f_le b7
  unfold swar_to_lower_64 swar_lower_byte
  dsimp only [Id.run, pure, Pure.pure]
  have c3f : (0x3F : UInt8).toNat = 63 := rfl
  have c25 : (0x25 : UInt8).toNat = 37 := rfl
  rw [shr_u64_nat_eq, hc2_64, ← pack8_7f, ← pack8_80, ← pack8_3f, ← pack8_25,
    pack8_and, pack8_not, pack8_and,
    pack8_add_nocarry _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _
      (by omega) (by omega) (by omega) (by omega) (by omega) (by omega) (by omega) (by omega),
    pack8_add_nocarry _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _
      (by omega) (by omega) (by omega) (by omega) (by omega) (by omega) (by omega) (by omega),
    pack8_not, pack8_and, pack8_and]
  have hmask : ∀ x : UInt8,
      ((x &&& 0x7F) + 0x3F) &&& ~~~((x &&& 0x7F) + 0x25) &&& (~~~x &&& 0x80) =
        (((x &&& 0x7F) + 0x3F) &&& ~~~((x &&& 0x7F) + 0x25) &&& (~~~x &&& 0x80)) &&& 0x80 := by
    intro x
    apply UInt8.eq_of_toBitVec_eq; apply BitVec.eq_of_getLsbD_eq; intro i hi
    simp only [UInt8.toBitVec_and, UInt8.toBitVec_not, BitVec.getLsbD_and, BitVec.getLsbD_not]
    cases ((0x80 : UInt8).toBitVec.getLsbD i) <;> simp
  rw [hmask b0, hmask b1, hmask b2, hmask b3, hmask b4, hmask b5, hmask b6, hmask b7,
    pack8_shr2_high_mask, pack8_or]

private theorem swar_upper_pack8 (b0 b1 b2 b3 b4 b5 b6 b7 : UInt8) :
    swar_to_upper_64 (pack8 b0 b1 b2 b3 b4 b5 b6 b7) =
      pack8 (swar_upper_byte b0) (swar_upper_byte b1) (swar_upper_byte b2) (swar_upper_byte b3)
            (swar_upper_byte b4) (swar_upper_byte b5) (swar_upper_byte b6) (swar_upper_byte b7) := by
  have hle0 := u8_and7f_le b0; have hle1 := u8_and7f_le b1
  have hle2 := u8_and7f_le b2; have hle3 := u8_and7f_le b3
  have hle4 := u8_and7f_le b4; have hle5 := u8_and7f_le b5
  have hle6 := u8_and7f_le b6; have hle7 := u8_and7f_le b7
  unfold swar_to_upper_64 swar_upper_byte
  dsimp only [Id.run, pure, Pure.pure]
  have c1f : (0x1F : UInt8).toNat = 31 := rfl
  have c05 : (0x05 : UInt8).toNat = 5 := rfl
  rw [shr_u64_nat_eq, hc2_64, ← pack8_7f, ← pack8_80, ← pack8_1f, ← pack8_05,
    pack8_and, pack8_not, pack8_and,
    pack8_add_nocarry _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _
      (by omega) (by omega) (by omega) (by omega) (by omega) (by omega) (by omega) (by omega),
    pack8_add_nocarry _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _
      (by omega) (by omega) (by omega) (by omega) (by omega) (by omega) (by omega) (by omega),
    pack8_not, pack8_and, pack8_and]
  have hmask : ∀ x : UInt8,
      ((x &&& 0x7F) + 0x1F) &&& ~~~((x &&& 0x7F) + 0x05) &&& (~~~x &&& 0x80) =
        (((x &&& 0x7F) + 0x1F) &&& ~~~((x &&& 0x7F) + 0x05) &&& (~~~x &&& 0x80)) &&& 0x80 := by
    intro x
    apply UInt8.eq_of_toBitVec_eq; apply BitVec.eq_of_getLsbD_eq; intro i hi
    simp only [UInt8.toBitVec_and, UInt8.toBitVec_not, BitVec.getLsbD_and, BitVec.getLsbD_not]
    cases ((0x80 : UInt8).toBitVec.getLsbD i) <;> simp
  rw [hmask b0, hmask b1, hmask b2, hmask b3, hmask b4, hmask b5, hmask b6, hmask b7,
    pack8_shr2_high_mask, pack8_xor]

theorem to_lower_ascii_byte_idempotent (b : UInt8) :
    to_lower_ascii_byte (to_lower_ascii_byte b) = to_lower_ascii_byte b := by
  exact beq_iff_eq.mp (u8_forall_fin (fun x =>
    to_lower_ascii_byte (to_lower_ascii_byte x) == to_lower_ascii_byte x) (by decide) b)

theorem to_lower_ascii_byte_non_upper (b : UInt8) (h : b < 65 ∨ b > 90) :
    to_lower_ascii_byte b = b := by
  unfold to_lower_ascii_byte
  dsimp only [Id.run, pure, Pure.pure]
  rcases h with h1 | h2
  · simp [UInt8.not_le.mpr h1]
  · simp [UInt8.not_le.mpr h2]

theorem is_ascii_lower_implies_alpha (b : UInt8) :
    is_ascii_lower b = true → is_ascii_alpha b = true := by
  intro h; unfold is_ascii_alpha; dsimp only [Id.run, pure, Pure.pure]
  unfold is_ascii_lower at h; dsimp only [Id.run, pure, Pure.pure] at h
  simp [h]

theorem is_ascii_digit_implies_hexdigit (b : UInt8) :
    is_ascii_digit b = true → is_ascii_hexdigit b = true := by
  intro h; unfold is_ascii_hexdigit; dsimp only [Id.run, pure, Pure.pure]
  unfold is_ascii_digit at h; dsimp only [Id.run, pure, Pure.pure] at h
  simp [h]

theorem is_ascii_vchar_implies_printable (b : UInt8) :
    is_ascii_vchar b = true → is_ascii_printable b = true := by
  intro h; unfold is_ascii_printable; dsimp only [Id.run, pure, Pure.pure]
  unfold is_ascii_vchar at h; dsimp only [Id.run, pure, Pure.pure] at h
  simp only [Bool.and_eq_true, decide_eq_true_eq] at h ⊢
  exact ⟨UInt8.le_trans (by decide : (0x20 : UInt8) ≤ 0x21) h.1, h.2⟩

theorem is_ascii_alphanumeric_spec (b : UInt8) :
    is_ascii_alphanumeric b = (is_ascii_alpha b || is_ascii_digit b) := by
  rfl

theorem swar_to_lower_64_all_lanes (b0 b1 b2 b3 b4 b5 b6 b7 : UInt8) :
    let w : UInt64 :=
      (Hiss.cast b0 : UInt64) |||
      (Hiss.shl (Hiss.cast b1 : UInt64) 8) |||
      (Hiss.shl (Hiss.cast b2 : UInt64) 16) |||
      (Hiss.shl (Hiss.cast b3 : UInt64) 24) |||
      (Hiss.shl (Hiss.cast b4 : UInt64) 32) |||
      (Hiss.shl (Hiss.cast b5 : UInt64) 40) |||
      (Hiss.shl (Hiss.cast b6 : UInt64) 48) |||
      (Hiss.shl (Hiss.cast b7 : UInt64) 56)
    swar_to_lower_64 w =
      (Hiss.cast (to_lower_ascii_byte b0) : UInt64) |||
      (Hiss.shl (Hiss.cast (to_lower_ascii_byte b1) : UInt64) 8) |||
      (Hiss.shl (Hiss.cast (to_lower_ascii_byte b2) : UInt64) 16) |||
      (Hiss.shl (Hiss.cast (to_lower_ascii_byte b3) : UInt64) 24) |||
      (Hiss.shl (Hiss.cast (to_lower_ascii_byte b4) : UInt64) 32) |||
      (Hiss.shl (Hiss.cast (to_lower_ascii_byte b5) : UInt64) 40) |||
      (Hiss.shl (Hiss.cast (to_lower_ascii_byte b6) : UInt64) 48) |||
      (Hiss.shl (Hiss.cast (to_lower_ascii_byte b7) : UInt64) 56) := by
  change swar_to_lower_64 (pack8 b0 b1 b2 b3 b4 b5 b6 b7) =
    pack8 (to_lower_ascii_byte b0) (to_lower_ascii_byte b1) (to_lower_ascii_byte b2)
      (to_lower_ascii_byte b3) (to_lower_ascii_byte b4) (to_lower_ascii_byte b5)
      (to_lower_ascii_byte b6) (to_lower_ascii_byte b7)
  rw [swar_lower_pack8]
  simp only [swar_lower_byte_eq]

theorem swar_to_upper_64_all_lanes (b0 b1 b2 b3 b4 b5 b6 b7 : UInt8) :
    let w : UInt64 :=
      (Hiss.cast b0 : UInt64) |||
      (Hiss.shl (Hiss.cast b1 : UInt64) 8) |||
      (Hiss.shl (Hiss.cast b2 : UInt64) 16) |||
      (Hiss.shl (Hiss.cast b3 : UInt64) 24) |||
      (Hiss.shl (Hiss.cast b4 : UInt64) 32) |||
      (Hiss.shl (Hiss.cast b5 : UInt64) 40) |||
      (Hiss.shl (Hiss.cast b6 : UInt64) 48) |||
      (Hiss.shl (Hiss.cast b7 : UInt64) 56)
    let to_upper (b : UInt8) : UInt8 := if b >= 97 && b <= 122 then b - 32 else b
    swar_to_upper_64 w =
      (Hiss.cast (to_upper b0) : UInt64) |||
      (Hiss.shl (Hiss.cast (to_upper b1) : UInt64) 8) |||
      (Hiss.shl (Hiss.cast (to_upper b2) : UInt64) 16) |||
      (Hiss.shl (Hiss.cast (to_upper b3) : UInt64) 24) |||
      (Hiss.shl (Hiss.cast (to_upper b4) : UInt64) 32) |||
      (Hiss.shl (Hiss.cast (to_upper b5) : UInt64) 40) |||
      (Hiss.shl (Hiss.cast (to_upper b6) : UInt64) 48) |||
      (Hiss.shl (Hiss.cast (to_upper b7) : UInt64) 56) := by
  change swar_to_upper_64 (pack8 b0 b1 b2 b3 b4 b5 b6 b7) =
    pack8 (to_upper_ascii_byte b0) (to_upper_ascii_byte b1) (to_upper_ascii_byte b2)
      (to_upper_ascii_byte b3) (to_upper_ascii_byte b4) (to_upper_ascii_byte b5)
      (to_upper_ascii_byte b6) (to_upper_ascii_byte b7)
  rw [swar_upper_pack8]
  simp only [swar_upper_byte_eq]

theorem swar_to_lower_64_preserves_high_bits (v : UInt64) :
    (swar_to_lower_64 v) &&& 0x8080808080808080 = v &&& 0x8080808080808080 := by
  have hp : ∀ b : UInt8, to_lower_ascii_byte b &&& 0x80 = b &&& 0x80 := fun b =>
    beq_iff_eq.mp (u8_forall_fin (fun x => (to_lower_ascii_byte x &&& 0x80) == (x &&& 0x80)) (by decide) b)
  rw [← pack8_unpack v, swar_lower_pack8, ← pack8_80, pack8_and, pack8_and]
  simp only [swar_lower_byte_eq, hp]

theorem swar_to_upper_64_preserves_high_bits (v : UInt64) :
    (swar_to_upper_64 v) &&& 0x8080808080808080 = v &&& 0x8080808080808080 := by
  have hp : ∀ b : UInt8, to_upper_ascii_byte b &&& 0x80 = b &&& 0x80 := fun b =>
    beq_iff_eq.mp (u8_forall_fin (fun x => (to_upper_ascii_byte x &&& 0x80) == (x &&& 0x80)) (by decide) b)
  rw [← pack8_unpack v, swar_upper_pack8, ← pack8_80, pack8_and, pack8_and]
  simp only [swar_upper_byte_eq, hp]

theorem swar_to_lower_64_idempotent (v : UInt64) :
    swar_to_lower_64 (swar_to_lower_64 v) = swar_to_lower_64 v := by
  rw [← pack8_unpack v, swar_lower_pack8, swar_lower_pack8]
  simp only [swar_lower_byte_eq, to_lower_ascii_byte_idempotent]

theorem swar_to_upper_64_idempotent (v : UInt64) :
    swar_to_upper_64 (swar_to_upper_64 v) = swar_to_upper_64 v := by
  have hi : ∀ b : UInt8, to_upper_ascii_byte (to_upper_ascii_byte b) = to_upper_ascii_byte b := fun b =>
    beq_iff_eq.mp (u8_forall_fin (fun x =>
      to_upper_ascii_byte (to_upper_ascii_byte x) == to_upper_ascii_byte x) (by decide) b)
  rw [← pack8_unpack v, swar_upper_pack8, swar_upper_pack8]
  simp only [swar_upper_byte_eq, hi]

theorem swar_to_lower_64_lane0 (v : UInt64) :
    (Hiss.cast (swar_to_lower_64 v) : UInt8) = to_lower_ascii_byte (Hiss.cast v : UInt8) := by
  have hcast_pack : ∀ b0 b1 b2 b3 b4 b5 b6 b7 : UInt8,
      (Hiss.cast (pack8 b0 b1 b2 b3 b4 b5 b6 b7) : UInt8) = b0 := by
    intro b0 b1 b2 b3 b4 b5 b6 b7
    rw [cast_u64_u8_eq]
    apply UInt8.eq_of_toBitVec_eq; apply BitVec.eq_of_toNat_eq
    change ((pack8 b0 b1 b2 b3 b4 b5 b6 b7).toBitVec.setWidth 8).toNat = b0.toNat
    rw [BitVec.toNat_setWidth]
    change (pack8 b0 b1 b2 b3 b4 b5 b6 b7).toNat % 2 ^ 8 = b0.toNat
    rw [pack8_eq_sum]
    have h0 : b0.toNat < 256 := b0.toBitVec.isLt
    omega
  rw [← pack8_unpack v, swar_lower_pack8, hcast_pack, hcast_pack, swar_lower_byte_eq]

#guard is_tchar 65 == .ok true
#guard is_tchar 33 == .ok true
#guard is_tchar 126 == .ok true
#guard is_tchar 32 == .ok false
#guard is_tchar 127 == .ok false
#guard is_tchar 58 == .ok false
#guard is_uri_unreserved 45 == .ok true
#guard is_uri_unreserved 46 == .ok true
#guard is_uri_unreserved 95 == .ok true
#guard is_uri_unreserved 126 == .ok true
#guard is_uri_unreserved 33 == .ok false
#guard is_uri_unreserved 47 == .ok false
#guard to_lower_ascii #[65, 90, 97, 48] #[] == #[97, 122, 97, 48]

/-- RFC 9110 Section 5.6.2 token character grammar. -/
private def rfc9110_tchar (b : UInt8) : Bool :=
  is_ascii_alphanumeric b ||
  b == 33 || b == 35 || b == 36 || b == 37 || b == 38 || b == 39 ||
  b == 42 || b == 43 || b == 45 || b == 46 || b == 94 || b == 95 ||
  b == 96 || b == 124 || b == 126

/-- RFC 3986 Section 2.3 unreserved URI character grammar. -/
private def rfc3986_unreserved (b : UInt8) : Bool :=
  is_ascii_alphanumeric b || b == 45 || b == 46 || b == 95 || b == 126

private theorem lut_eq_map_range (lut : Array Bool) (f : UInt8 → Bool)
    (hsz : lut.size = 256)
    (hchunk : ∀ k : Fin 16, ∀ j : Fin 16,
      lut.toList[k.val * 16 + j.val]? = some (f (UInt8.ofNat (k.val * 16 + j.val)))) :
    lut.toList = (List.range 256).map (fun n => f (UInt8.ofNat n)) := by
  apply List.ext_getElem?
  intro i
  by_cases hi : i < 256
  · rw [show i = (i / 16) * 16 + i % 16 by omega,
      hchunk ⟨i / 16, by omega⟩ ⟨i % 16, by omega⟩,
      List.getElem?_map, List.getElem?_range (by omega)]
    rfl
  · have hlen : lut.toList.length = 256 := by simpa using hsz
    rw [List.getElem?_eq_none (by omega), List.getElem?_eq_none (by simp; omega)]

private theorem list_eq_map_range_of_chunks16 {α : Type} (l : List α) (f : Nat → α)
    (h0 : (l.drop 0).take 16 = (List.range' 0 16).map f)
    (h1 : (l.drop 16).take 16 = (List.range' 16 16).map f)
    (h2 : (l.drop 32).take 16 = (List.range' 32 16).map f)
    (h3 : (l.drop 48).take 16 = (List.range' 48 16).map f)
    (h4 : (l.drop 64).take 16 = (List.range' 64 16).map f)
    (h5 : (l.drop 80).take 16 = (List.range' 80 16).map f)
    (h6 : (l.drop 96).take 16 = (List.range' 96 16).map f)
    (h7 : (l.drop 112).take 16 = (List.range' 112 16).map f)
    (h8 : (l.drop 128).take 16 = (List.range' 128 16).map f)
    (h9 : (l.drop 144).take 16 = (List.range' 144 16).map f)
    (h10 : (l.drop 160).take 16 = (List.range' 160 16).map f)
    (h11 : (l.drop 176).take 16 = (List.range' 176 16).map f)
    (h12 : (l.drop 192).take 16 = (List.range' 192 16).map f)
    (h13 : (l.drop 208).take 16 = (List.range' 208 16).map f)
    (h14 : (l.drop 224).take 16 = (List.range' 224 16).map f)
    (h15 : (l.drop 240).take 16 = (List.range' 240 16).map f)
    (hlen : l.length = 256) :
    l = (List.range 256).map f := by
  have htake_drop : ∀ (k : Nat), k < 16 →
      (l.drop (k * 16)).take 16 = (List.range' (k * 16) 16).map f := by
    intro k hk
    have hc : k = 0 ∨ k = 1 ∨ k = 2 ∨ k = 3 ∨ k = 4 ∨ k = 5 ∨ k = 6 ∨ k = 7 ∨
        k = 8 ∨ k = 9 ∨ k = 10 ∨ k = 11 ∨ k = 12 ∨ k = 13 ∨ k = 14 ∨ k = 15 := by omega
    rcases hc with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl |
      rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl <;> assumption
  apply List.ext_getElem?
  intro i
  by_cases hi : i < 256
  · have htd := congrArg (fun xs => xs[i % 16]?) (htake_drop (i / 16) (by omega))
    rw [List.getElem?_take_of_lt (by omega), List.getElem?_drop,
      show (i / 16) * 16 + i % 16 = i by omega,
      List.getElem?_map, List.getElem?_range' (by omega)] at htd
    rw [htd, List.getElem?_map, List.getElem?_range hi]
    simp only [Option.map_some, Nat.one_mul]
    rw [show (i / 16) * 16 + i % 16 = i by omega]
  · rw [List.getElem?_eq_none (by omega), List.getElem?_eq_none (by simp; omega)]

set_option maxRecDepth 2048 in
private theorem tchar_lut_toList :
    TCHAR_LUT.toList = (List.range 256).map (fun n => rfc9110_tchar (UInt8.ofNat n)) := by
  let f := fun n => rfc9110_tchar (UInt8.ofNat n)
  let c0 := [false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false]
  let c1 := [false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false]
  let c2 := [false, true, false, true, true, true, true, true, false, false, true, true, false, true, true, false]
  let c3 := [true, true, true, true, true, true, true, true, true, true, false, false, false, false, false, false]
  let c4 := [false, true, true, true, true, true, true, true, true, true, true, true, true, true, true, true]
  let c5 := [true, true, true, true, true, true, true, true, true, true, true, false, false, false, true, true]
  let c6 := [true, true, true, true, true, true, true, true, true, true, true, true, true, true, true, true]
  let c7 := [true, true, true, true, true, true, true, true, true, true, true, false, true, false, true, false]
  let z := [false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false]
  have hlit : TCHAR_LUT.toList =
      c0 ++ (c1 ++ (c2 ++ (c3 ++ (c4 ++ (c5 ++ (c6 ++ (c7 ++ (z ++ (z ++ (z ++ (z ++ (z ++ (z ++ (z ++ z)))))))))))))) := rfl
  have hr : (List.range 256).map f =
      (List.range' 0 16).map f ++ ((List.range' 16 16).map f ++ ((List.range' 32 16).map f ++
      ((List.range' 48 16).map f ++ ((List.range' 64 16).map f ++ ((List.range' 80 16).map f ++
      ((List.range' 96 16).map f ++ ((List.range' 112 16).map f ++ ((List.range' 128 16).map f ++
      ((List.range' 144 16).map f ++ ((List.range' 160 16).map f ++ ((List.range' 176 16).map f ++
      ((List.range' 192 16).map f ++ ((List.range' 208 16).map f ++ ((List.range' 224 16).map f ++
      (List.range' 240 16).map f)))))))))))))) := by
    simp only [← List.map_append, ← List.range'_append]
    rfl
  rw [hlit, hr]
  have hc0 : c0 = (List.range' 0 16).map f := by decide
  have hc1 : c1 = (List.range' 16 16).map f := by decide
  have hc2 : c2 = (List.range' 32 16).map f := by decide
  have hc3 : c3 = (List.range' 48 16).map f := by decide
  have hc4 : c4 = (List.range' 64 16).map f := by decide
  have hc5 : c5 = (List.range' 80 16).map f := by decide
  have hc6 : c6 = (List.range' 96 16).map f := by decide
  have hc7 : c7 = (List.range' 112 16).map f := by decide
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

set_option maxRecDepth 2048 in
private theorem uri_lut_toList :
    URI_UNRESERVED_LUT.toList = (List.range 256).map (fun n => rfc3986_unreserved (UInt8.ofNat n)) := by
  let f := fun n => rfc3986_unreserved (UInt8.ofNat n)
  let c0 := [false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false]
  let c1 := [false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false]
  let c2 := [false, false, false, false, false, false, false, false, false, false, false, false, false, true, true, false]
  let c3 := [true, true, true, true, true, true, true, true, true, true, false, false, false, false, false, false]
  let c4 := [false, true, true, true, true, true, true, true, true, true, true, true, true, true, true, true]
  let c5 := [true, true, true, true, true, true, true, true, true, true, true, false, false, false, false, true]
  let c6 := [false, true, true, true, true, true, true, true, true, true, true, true, true, true, true, true]
  let c7 := [true, true, true, true, true, true, true, true, true, true, true, false, false, false, true, false]
  let z := [false, false, false, false, false, false, false, false, false, false, false, false, false, false, false, false]
  have hlit : URI_UNRESERVED_LUT.toList =
      c0 ++ (c1 ++ (c2 ++ (c3 ++ (c4 ++ (c5 ++ (c6 ++ (c7 ++ (z ++ (z ++ (z ++ (z ++ (z ++ (z ++ (z ++ z)))))))))))))) := rfl
  have hr : (List.range 256).map f =
      (List.range' 0 16).map f ++ ((List.range' 16 16).map f ++ ((List.range' 32 16).map f ++
      ((List.range' 48 16).map f ++ ((List.range' 64 16).map f ++ ((List.range' 80 16).map f ++
      ((List.range' 96 16).map f ++ ((List.range' 112 16).map f ++ ((List.range' 128 16).map f ++
      ((List.range' 144 16).map f ++ ((List.range' 160 16).map f ++ ((List.range' 176 16).map f ++
      ((List.range' 192 16).map f ++ ((List.range' 208 16).map f ++ ((List.range' 224 16).map f ++
      (List.range' 240 16).map f)))))))))))))) := by
    simp only [← List.map_append, ← List.range'_append]
    rfl
  rw [hlit, hr]
  have hc0 : c0 = (List.range' 0 16).map f := by decide
  have hc1 : c1 = (List.range' 16 16).map f := by decide
  have hc2 : c2 = (List.range' 32 16).map f := by decide
  have hc3 : c3 = (List.range' 48 16).map f := by decide
  have hc4 : c4 = (List.range' 64 16).map f := by decide
  have hc5 : c5 = (List.range' 80 16).map f := by decide
  have hc6 : c6 = (List.range' 96 16).map f := by decide
  have hc7 : c7 = (List.range' 112 16).map f := by decide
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

private theorem get_lut_eq (lut : Array Bool) (f : UInt8 → Bool)
    (hlut : lut.toList = (List.range 256).map (fun n => f (UInt8.ofNat n)))
    (b : UInt8) :
    Hiss.get lut (Hiss.cast b : Int64) = .ok (f b) := by
  have hb : b.toNat < 256 := b.toBitVec.isLt
  have hcast : (Hiss.cast b : Int64).toInt = (b.toNat : Int) := by
    change (BitVec.ofInt 64 (b.toNat : Int)).toInt = (b.toNat : Int)
    rw [BitVec.ofInt_natCast]
    exact int64_toInt_ofNat_lt (by omega)
  have hsz : lut.size = 256 := by
    have := congrArg List.length hlut; simpa using this
  have hidx : (Hiss.cast b : Int64).toInt.toNat = b.toNat := by omega
  rw [get_of_bounds lut (Hiss.cast b : Int64) (by omega) (by omega)]
  congr 1
  have he : lut[(Hiss.cast b : Int64).toInt.toNat]'(by omega) =
      lut.toList[b.toNat]'(by rw [hlut]; simp [hb]) := by
    have := Array.getElem_toList (xs := lut) (i := b.toNat) (h := by rw [Array.length_toList]; omega)
    rw [this]; congr 1
  rw [he]
  simp only [hlut, List.getElem_map, List.getElem_range]
  congr 1
  apply UInt8.eq_of_toBitVec_eq; apply BitVec.eq_of_toNat_eq
  exact Nat.mod_eq_of_lt hb

theorem is_tchar_spec (b : UInt8) :
    is_tchar b = .ok (rfc9110_tchar b) := by
  unfold is_tchar
  have h := get_lut_eq TCHAR_LUT rfc9110_tchar tchar_lut_toList b
  simp only [h]

theorem is_tchar_total (b : UInt8) : ∃ r, is_tchar b = .ok r :=
  ⟨rfc9110_tchar b, is_tchar_spec b⟩

theorem is_tchar_rejects_ctl_sp_del (b : UInt8) (h : b ≤ 0x20 ∨ b ≥ 0x7F) :
    is_tchar b = .ok false := by
  rw [is_tchar_spec]
  have hp := u8_forall_fin
    (fun x => !((x ≤ 0x20) || (x ≥ 0x7F)) || (rfc9110_tchar x == false)) (by decide) b
  simp only [Bool.or_eq_true, Bool.not_eq_true', beq_iff_eq] at hp
  rcases hp with hok | hf
  · rcases h with h1 | h2
    · simp [h1] at hok
    · simp [h2] at hok
  · rw [hf]

theorem is_tchar_rejects_separators (b : UInt8)
    (h : b = 34 ∨ b = 40 ∨ b = 41 ∨ b = 44 ∨ b = 47 ∨ b = 58 ∨ b = 59 ∨
         b = 60 ∨ b = 61 ∨ b = 62 ∨ b = 63 ∨ b = 64 ∨ b = 91 ∨ b = 92 ∨
         b = 93 ∨ b = 123 ∨ b = 125) :
    is_tchar b = .ok false := by
  rw [is_tchar_spec]
  rcases h with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl |
    rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl <;> decide

theorem is_uri_unreserved_spec (b : UInt8) :
    is_uri_unreserved b = .ok (rfc3986_unreserved b) := by
  unfold is_uri_unreserved
  have h := get_lut_eq URI_UNRESERVED_LUT rfc3986_unreserved uri_lut_toList b
  simp only [h]

theorem is_uri_unreserved_total (b : UInt8) : ∃ r, is_uri_unreserved b = .ok r :=
  ⟨rfc3986_unreserved b, is_uri_unreserved_spec b⟩

theorem is_uri_unreserved_implies_tchar (b : UInt8) (h : is_uri_unreserved b = .ok true) :
    is_tchar b = .ok true := by
  rw [is_uri_unreserved_spec] at h
  rw [is_tchar_spec]
  injection h with htrue
  have hp := u8_forall_fin
    (fun x => !rfc3986_unreserved x || rfc9110_tchar x) (by decide) b
  simp only [htrue, Bool.not_true, Bool.false_or] at hp
  rw [hp]

theorem is_uri_unreserved_rejects_ctl_sp_del (b : UInt8) (h : b ≤ 0x20 ∨ b ≥ 0x7F) :
    is_uri_unreserved b = .ok false := by
  have ht := is_tchar_rejects_ctl_sp_del b h
  obtain ⟨r, hr⟩ := is_uri_unreserved_total b
  cases r
  · exact hr
  · have := is_uri_unreserved_implies_tchar b hr
    rw [ht] at this
    cases this

private theorem foldl_push_lower (bs : List UInt8) (out : Array UInt8) :
    bs.foldl (fun acc b => acc.push (to_lower_ascii_byte b)) out =
      out ++ (bs.map to_lower_ascii_byte).toArray := by
  induction bs generalizing out with
  | nil => simp
  | cons b bs ih =>
    simp only [List.foldl_cons, List.map_cons, ih]
    apply Array.ext'
    simp

theorem to_lower_ascii_eq_append_map (src out : Array UInt8) :
    to_lower_ascii src out = out ++ src.map to_lower_ascii_byte := by
  unfold to_lower_ascii
  have hrun : ∀ (l : List UInt8) (acc : Array UInt8),
      (forIn (m := Id) l acc fun b a => pure (ForInStep.yield (a.push (to_lower_ascii_byte b)))) =
        l.foldl (fun a b => a.push (to_lower_ascii_byte b)) acc := by
    intro l acc
    induction l generalizing acc with
    | nil => rfl
    | cons b bs ih =>
      simp only [List.forIn_cons, List.foldl_cons, bind, pure, Pure.pure]
      exact ih (acc.push (to_lower_ascii_byte b))
  simp only [Id.run]
  rw [← Array.forIn_toList (m := Id), hrun src.toList out, foldl_push_lower]
  apply Array.ext'
  simp

theorem to_lower_ascii_size (src out : Array UInt8) :
    (to_lower_ascii src out).size = out.size + src.size := by
  rw [to_lower_ascii_eq_append_map, Array.size_append, Array.size_map]

theorem to_lower_ascii_idempotent (src : Array UInt8) :
    to_lower_ascii (to_lower_ascii src #[]) #[] = to_lower_ascii src #[] := by
  rw [to_lower_ascii_eq_append_map, to_lower_ascii_eq_append_map, Array.empty_append,
    Array.empty_append, Array.map_map]
  have hfn : to_lower_ascii_byte ∘ to_lower_ascii_byte = to_lower_ascii_byte := by
    funext b; exact to_lower_ascii_byte_idempotent b
  rw [hfn]

theorem to_lower_ascii_preserves_non_upper (src out : Array UInt8)
    (h : ∀ b ∈ src, b < 65 ∨ b > 90) :
    to_lower_ascii src out = out ++ src := by
  rw [to_lower_ascii_eq_append_map]
  congr 1
  apply Array.ext'
  simp only [Array.toList_map]
  have hmap : ∀ (l : List UInt8), (∀ b ∈ l, b < 65 ∨ b > 90) →
      l.map to_lower_ascii_byte = l := by
    intro l hl
    induction l with
    | nil => rfl
    | cons x xs ih =>
      simp only [List.map_cons, to_lower_ascii_byte_non_upper x (hl x (by simp)),
        ih (fun y hy => hl y (by simp [hy]))]
  exact hmap src.toList (fun b hb => h b (by simpa using hb))

theorem to_lower_ascii_preserves_ascii (src : Array UInt8)
    (h : ∀ b ∈ src, b < 128) :
    ∀ b ∈ to_lower_ascii src #[], b < 128 := by
  intro b hb
  rw [to_lower_ascii_eq_append_map, Array.empty_append] at hb
  have hmem := Array.mem_map.mp hb
  rcases hmem with ⟨x, hx, rfl⟩
  have hlt := h x hx
  have hkeep := u8_forall_fin
    (fun c => !(c < 128) || (to_lower_ascii_byte c < 128)) (by decide) x
  simp only [Bool.or_eq_true, Bool.not_eq_true', decide_eq_true_eq, decide_eq_false_iff_not] at hkeep
  rcases hkeep with hge | hok
  · exact absurd hlt hge
  · exact hok

theorem to_lower_ascii_prefix_preserved (src out : Array UInt8) (i : Nat) (hi : i < out.size) :
    (to_lower_ascii src out)[i]? = out[i]? := by
  rw [to_lower_ascii_eq_append_map]
  exact Array.getElem?_append_left hi

theorem is_ascii_alpha_spec (b : UInt8) :
    is_ascii_alpha b = true ↔ (97 ≤ b.toNat ∧ b.toNat ≤ 122) ∨ (65 ≤ b.toNat ∧ b.toNat ≤ 90) := by
  unfold is_ascii_alpha; dsimp only [Id.run, pure, Pure.pure]
  simp only [Bool.or_eq_true, Bool.and_eq_true, decide_eq_true_eq, ge_iff_le, UInt8.le_iff_toNat_le]
  exact Iff.rfl

theorem is_ascii_alpha_implies_tchar (b : UInt8) (h : is_ascii_alpha b = true) :
    is_tchar b = .ok true := by
  rw [is_tchar_spec]
  have hp := u8_forall_fin (fun x => !is_ascii_alpha x || rfc9110_tchar x) (by decide) b
  simp only [h, Bool.not_true, Bool.false_or] at hp
  rw [hp]

theorem is_ascii_hexdigit_spec (b : UInt8) :
    is_ascii_hexdigit b = true ↔
      (48 ≤ b.toNat ∧ b.toNat ≤ 57) ∨
      (97 ≤ b.toNat ∧ b.toNat ≤ 102) ∨
      (65 ≤ b.toNat ∧ b.toNat ≤ 70) := by
  unfold is_ascii_hexdigit; dsimp only [Id.run, pure, Pure.pure]
  simp only [Bool.or_eq_true, Bool.and_eq_true, decide_eq_true_eq, ge_iff_le, UInt8.le_iff_toNat_le]
  exact or_assoc

theorem is_ascii_hexdigit_implies_alphanumeric (b : UInt8) (h : is_ascii_hexdigit b = true) :
    is_ascii_alphanumeric b = true := by
  have hp := u8_forall_fin (fun x => !is_ascii_hexdigit x || is_ascii_alphanumeric x) (by decide) b
  simp only [h, Bool.not_true, Bool.false_or] at hp
  exact hp

theorem is_ascii_printable_spec (b : UInt8) :
    is_ascii_printable b = true ↔ 0x20 ≤ b.toNat ∧ b.toNat ≤ 0x7E := by
  unfold is_ascii_printable; dsimp only [Id.run, pure, Pure.pure]
  simp only [Bool.and_eq_true, decide_eq_true_eq, ge_iff_le, UInt8.le_iff_toNat_le]
  exact Iff.rfl

theorem is_ascii_printable_rejects_ctl_del (b : UInt8)
    (h : b.toNat < 0x20 ∨ b.toNat = 0x7F ∨ b.toNat ≥ 0x80) :
    is_ascii_printable b = false := by
  cases hp : is_ascii_printable b
  · rfl
  · have hb := (is_ascii_printable_spec b).mp hp
    omega

private theorem int_bmod_64_self (x : Int) (h1 : -(2 ^ 63 : Int) ≤ x) (h2 : x < (2 ^ 63 : Int)) :
    Int.bmod x (2 ^ 64 : Nat) = x := by
  have hp : ((2 ^ 64 : Nat) : Int) = 18446744073709551616 := rfl
  have hh : (2 ^ 63 : Int) = 9223372036854775808 := rfl
  unfold Int.bmod; dsimp only; rw [hp]
  by_cases hn : x < 0
  · have hm : x % 18446744073709551616 = x + 18446744073709551616 := by
      rw [← Int.add_emod_right x 18446744073709551616, Int.emod_eq_of_lt (by omega) (by omega)]
    rw [hm, ite_eq_right (by omega)]; omega
  · rw [Int.emod_eq_of_lt (by omega) (by omega), ite_eq_left (by omega)]

private theorem len_eq_iff_size_eq (a b : Array UInt8)
    (ha : a.size < 2 ^ 63) (hb : b.size < 2 ^ 63) :
    (Hiss.len a == Hiss.len b) = true ↔ a.size = b.size := by
  rw [beq_iff_eq]
  constructor
  · intro heq
    have ht := congrArg Int64.toInt heq
    change (Int64.ofNat a.size).toInt = (Int64.ofNat b.size).toInt at ht
    rw [int64_toInt_ofNat_lt ha, int64_toInt_ofNat_lt hb] at ht
    omega
  · intro heq; rw [Hiss.len, Hiss.len, heq]

theorem eq_ascii_fold_len_mismatch (str_a str_b : Array UInt8)
    (ha : str_a.size < 2 ^ 63) (hb : str_b.size < 2 ^ 63) (hne : str_a.size ≠ str_b.size) :
    eq_ascii_fold str_a str_b = .ok false := by
  unfold eq_ascii_fold
  have hf : (Hiss.len str_a == Hiss.len str_b) = false :=
    Bool.eq_false_iff.mpr (fun h => hne ((len_eq_iff_size_eq str_a str_b ha hb).mp h))
  simp only [hf, Bool.not_false, ↓reduceIte, pure, Except.pure]

theorem eq_ascii_fold_refl (s : Array UInt8) : eq_ascii_fold s s = .ok true := by
  unfold eq_ascii_fold
  simp only [beq_self_eq_true, Bool.not_true, Bool.false_eq_true, Bool.or_true, ↓reduceIte,
    pure, Except.pure]

theorem starts_with_fold_too_short (s pfx : Array UInt8)
    (hs : s.size < 2 ^ 63) (hp : pfx.size < 2 ^ 63) (hlt : s.size < pfx.size) :
    starts_with_fold s pfx = .ok false := by
  unfold starts_with_fold
  have hnot : ¬(Hiss.len s >= Hiss.len pfx) := by
    intro hge
    have ht := Int64.le_iff_toInt_le.mp hge
    change (Int64.ofNat pfx.size).toInt ≤ (Int64.ofNat s.size).toInt at ht
    rw [int64_toInt_ofNat_lt hp, int64_toInt_ofNat_lt hs] at ht
    omega
  simp only [show decide (Hiss.len s >= Hiss.len pfx) = false from decide_eq_false hnot,
    Bool.not_false, ↓reduceIte, pure, Except.pure]

theorem starts_with_fold_eq_slice (s pfx : Array UInt8)
    (hs : s.size < 2 ^ 63) (hp : pfx.size < 2 ^ 63) (hle : pfx.size ≤ s.size) :
    starts_with_fold s pfx = eq_ascii_fold (s.extract 0 pfx.size) pfx := by
  unfold starts_with_fold
  have hge : Hiss.len s >= Hiss.len pfx :=
    Int64.le_iff_toInt_le.mpr (by
      change (Int64.ofNat pfx.size).toInt ≤ (Int64.ofNat s.size).toInt
      rw [int64_toInt_ofNat_lt hp, int64_toInt_ofNat_lt hs]; omega)
  have hsl : Hiss.slice s 0 (Hiss.len pfx) = .ok (s.extract 0 pfx.size) := by
    have hpt : (Hiss.len pfx).toInt = (pfx.size : Int) := int64_toInt_ofNat_lt hp
    rw [slice_of_bounds s 0 (Hiss.len pfx) (by decide)
      (by change (0 : Int) ≤ (Hiss.len pfx).toInt; omega)
      (by change (Hiss.len pfx).toInt.toNat ≤ s.size; omega)]
    simp [hpt]
  simp only [hge, decide_true, Bool.not_true, Bool.false_eq_true, ↓reduceIte, hsl,
    bind, Except.bind, pure, Except.pure]

theorem starts_with_fold_self (s : Array UInt8) (hs : s.size < 2 ^ 63) :
    starts_with_fold s s = .ok true := by
  rw [starts_with_fold_eq_slice s s hs hs (Nat.le_refl _)]
  have he : s.extract 0 s.size = s := by apply Array.ext'; simp
  rw [he, eq_ascii_fold_refl]

theorem starts_with_fold_empty (s : Array UInt8) (hs : s.size < 2 ^ 63) :
    starts_with_fold s #[] = .ok true := by
  rw [starts_with_fold_eq_slice s #[] hs
    (by show (#[] : Array UInt8).size < 2 ^ 63; decide)
    (by show (#[] : Array UInt8).size ≤ s.size; exact Nat.zero_le _)]
  have he : s.extract 0 (#[] : Array UInt8).size = #[] := by apply Array.ext'; simp
  rw [he, eq_ascii_fold_refl]

theorem ends_with_fold_too_short (s sfx : Array UInt8)
    (hs : s.size < 2 ^ 63) (hf : sfx.size < 2 ^ 63) (hlt : s.size < sfx.size) :
    ends_with_fold s sfx = .ok false := by
  unfold ends_with_fold
  have hnot : ¬(Hiss.len s >= Hiss.len sfx) := by
    intro hge
    have ht := Int64.le_iff_toInt_le.mp hge
    change (Int64.ofNat sfx.size).toInt ≤ (Int64.ofNat s.size).toInt at ht
    rw [int64_toInt_ofNat_lt hf, int64_toInt_ofNat_lt hs] at ht
    omega
  simp only [show decide (Hiss.len s >= Hiss.len sfx) = false from decide_eq_false hnot,
    Bool.not_false, ↓reduceIte, pure, Except.pure]

theorem ends_with_fold_eq_slice (s sfx : Array UInt8)
    (hs : s.size < 2 ^ 63) (hf : sfx.size < 2 ^ 63) (hle : sfx.size ≤ s.size) :
    ends_with_fold s sfx = eq_ascii_fold (s.extract (s.size - sfx.size) s.size) sfx := by
  unfold ends_with_fold
  have hst : (Hiss.len s).toInt = (s.size : Int) := int64_toInt_ofNat_lt hs
  have hft : (Hiss.len sfx).toInt = (sfx.size : Int) := int64_toInt_ofNat_lt hf
  have hge : Hiss.len s >= Hiss.len sfx := Int64.le_iff_toInt_le.mpr (by omega)
  have hdiff : (Hiss.len s - Hiss.len sfx).toInt = (s.size : Int) - (sfx.size : Int) := by
    rw [Int64.toInt_sub, hst, hft, int_bmod_64_self _ (by omega) (by omega)]
  have hg1 : Hiss.len s - Hiss.len sfx >= 0 :=
    Int64.le_iff_toInt_le.mpr (by change (0 : Int) ≤ _; omega)
  have hg2 : Hiss.len s - Hiss.len sfx <= Hiss.len s :=
    Int64.le_iff_toInt_le.mpr (by omega)
  have hsl : Hiss.slice s (Hiss.len s - Hiss.len sfx) (Hiss.len s) =
      .ok (s.extract (s.size - sfx.size) s.size) := by
    rw [slice_of_bounds s (Hiss.len s - Hiss.len sfx) (Hiss.len s) (by omega) (by omega) (by omega)]
    have ha_eq : (Hiss.len s - Hiss.len sfx).toInt.toNat = s.size - sfx.size := by omega
    have hb_eq : (Hiss.len s).toInt.toNat = s.size := by omega
    rw [ha_eq, hb_eq]
  simp only [hge, hg1, hg2, decide_true, Bool.and_true, Bool.not_true, Bool.false_eq_true,
    ↓reduceIte, hsl, bind, Except.bind, pure, Except.pure]

theorem ends_with_fold_self (s : Array UInt8) (hs : s.size < 2 ^ 63) :
    ends_with_fold s s = .ok true := by
  rw [ends_with_fold_eq_slice s s hs hs (Nat.le_refl _), Nat.sub_self]
  have he : s.extract 0 s.size = s := by apply Array.ext'; simp
  rw [he, eq_ascii_fold_refl]

theorem ends_with_fold_empty (s : Array UInt8) (hs : s.size < 2 ^ 63) :
    ends_with_fold s #[] = .ok true := by
  rw [ends_with_fold_eq_slice s #[] hs
    (by show (#[] : Array UInt8).size < 2 ^ 63; decide)
    (by show (#[] : Array UInt8).size ≤ s.size; exact Nat.zero_le _),
    show (#[] : Array UInt8).size = 0 from rfl, Nat.sub_zero]
  have he : s.extract s.size s.size = #[] := by apply Array.ext'; simp
  rw [he, eq_ascii_fold_refl]

theorem index_of_fold_needle_too_long (haystack needle : Array UInt8)
    (hh : haystack.size < 2 ^ 63) (hn : needle.size < 2 ^ 63) (hgt : haystack.size < needle.size) :
    index_of_fold haystack needle = .ok (-1) := by
  unfold index_of_fold
  have hnot : ¬(Hiss.len needle <= Hiss.len haystack) := by
    intro hle
    have ht := Int64.le_iff_toInt_le.mp hle
    change (Int64.ofNat needle.size).toInt ≤ (Int64.ofNat haystack.size).toInt at ht
    rw [int64_toInt_ofNat_lt hn, int64_toInt_ofNat_lt hh] at ht
    omega
  simp only [show decide (Hiss.len needle <= Hiss.len haystack) = false from decide_eq_false hnot,
    Bool.not_false, ↓reduceIte, pure, Except.pure]

theorem index_of_fold_empty_needle (haystack : Array UInt8) (hh : haystack.size < 2 ^ 63) :
    index_of_fold haystack #[] = .ok 0 := by
  unfold index_of_fold
  have hle : Hiss.len (#[] : Array UInt8) <= Hiss.len haystack :=
    Int64.le_iff_toInt_le.mpr (by
      change (0 : Int) ≤ (Int64.ofNat haystack.size).toInt
      rw [int64_toInt_ofNat_lt hh]; omega)
  have hng : ¬(Hiss.len (#[] : Array UInt8) > 0) := by decide
  simp only [hle, decide_true, Bool.not_true, Bool.false_eq_true, ↓reduceIte,
    show decide (Hiss.len (#[] : Array UInt8) > 0) = false from decide_eq_false hng,
    Bool.not_false, pure, Except.pure]

theorem index_of_fold_self (s : Array UInt8) (hs : s.size < 2 ^ 63) :
    index_of_fold s s = .ok 0 := by
  by_cases h0 : s.size = 0
  · have he : s = #[] := Array.ext' (List.eq_nil_of_length_eq_zero (by simpa using h0))
    rw [he]; exact index_of_fold_empty_needle #[] (by decide)
  · unfold index_of_fold
    have hst : (Hiss.len s).toInt = (s.size : Int) := int64_toInt_ofNat_lt hs
    have hle : Hiss.len s <= Hiss.len s := Int64.le_iff_toInt_le.mpr (by omega)
    have hpos : Hiss.len s > 0 := Int64.lt_iff_toInt_lt.mpr (by change (0 : Int) < _; omega)
    have hsub0 : Hiss.len s - Hiss.len s = 0 := by
      apply Int64.toBitVec_inj.mp; apply BitVec.eq_of_toInt_eq
      change (Hiss.len s - Hiss.len s).toInt = 0
      rw [Int64.toInt_sub, hst, int_bmod_64_self _ (by omega) (by omega)]; omega
    have hzadd : (0 : Int64) + Hiss.len s = Hiss.len s := by
      apply Int64.toBitVec_inj.mp; apply BitVec.eq_of_toInt_eq
      change ((0 : Int64) + Hiss.len s).toInt = (Hiss.len s).toInt
      rw [Int64.toInt_add, show (0 : Int64).toInt = 0 from rfl, hst,
        int_bmod_64_self _ (by omega) (by omega)]; omega
    have hrc : Hiss.rangeCount 0 (0 + 1) = 1 := by decide
    have hge0 : Hiss.len s >= 0 := Int64.le_iff_toInt_le.mpr (by change (0 : Int) ≤ _; omega)
    have hsl : Hiss.slice s 0 (Hiss.len s) = .ok s := by
      rw [slice_of_bounds s 0 (Hiss.len s) (by decide) (by change (0 : Int) ≤ _; omega) (by omega)]
      congr 1; apply Array.ext'; simp [hst]
    simp only [hle, hpos, decide_true, Bool.not_true, Bool.false_eq_true, ↓reduceIte, hsub0, hrc]
    rw [Std.Legacy.Range.forIn_eq_forIn_range', ← List.range_eq_range',
      show [:1].size = 1 by decide]
    simp only [show List.range 1 = [0] from rfl, List.forIn_cons, List.forIn_nil,
      show (0 : Int64) + Int64.ofNat 0 = 0 from by decide,
      show (0 : Int64) >= 0 from by decide,
      hzadd, hge0, hle, decide_true, Bool.and_true, Bool.not_true, Bool.false_eq_true,
      ↓reduceIte, hsl, eq_ascii_fold_refl, bind, Except.bind, pure, Except.pure]

-- ---- eq_ascii_fold (while loop + tail zipIdx loop) ------------------------

private theorem res_forIn_loop_ind {β : Type}
    (init : β) (f : Unit → β → Res (ForInStep β))
    (inv : β → Prop) (post : β → Prop) (var : β → Nat)
    (hinit : inv init)
    (hstep : ∀ b, inv b →
      ∃ r, f () b = Except.ok r ∧
        match r with
        | ForInStep.yield b' => inv b' ∧ var b' < var b
        | ForInStep.done b' => post b') :
    ∃ b, forIn Lean.Loop.mk init f = Except.ok b ∧ post b := by
  let linv : Std.Do.WhileInvariant β β
      (Std.Do.PostShape.except Hiss.Abort Std.Do.PostShape.pure) :=
    Std.Do.PostCond.noThrow fun
      | Sum.inl b => Std.Do.SPred.pure (inv b)
      | Sum.inr b => Std.Do.SPred.pure (post b)
  let meas : Std.Do.WhileVariant β
      (Std.Do.PostShape.except Hiss.Abort Std.Do.PostShape.pure) :=
    fun b => ⟨var b⟩
  have htriple : Std.Do.Triple (forIn Lean.Loop.mk init f)
      (linv.fst (Sum.inl init))
      (Std.Do.PostCond.noThrow fun b => Std.Do.SPred.pure (post b)) := by
    apply Std.Do.Spec.forIn_loop (inv := linv) (measure := meas)
    intro b mb
    dsimp only [Std.Do.Triple, linv, meas, Std.Do.WhileInvariant, Std.Do.WhileVariant,
      Std.Do.PostCond.noThrow, Std.Do.SPred.pure, Std.Do.wp, Std.Do.WP.wp]
    rintro ⟨hmb, hinv⟩
    obtain ⟨r, hr, hrm⟩ := hstep b hinv
    rw [hr]
    cases r with
    | yield b' =>
      have hmb' : var b = mb := by simpa [meas] using hmb.symm
      exact ⟨var b', rfl, hmb' ▸ hrm.2, hrm.1⟩
    | done b' =>
      exact hrm
  dsimp only [Std.Do.Triple, linv, Std.Do.PostCond.noThrow, Std.Do.SPred.pure,
    Std.Do.wp, Std.Do.WP.wp] at htriple
  have hrun := htriple hinit
  cases hres : forIn Lean.Loop.mk init f with
  | error e =>
    rw [hres] at hrun
    exact False.elim hrun
  | ok b =>
    rw [hres] at hrun
    exact ⟨b, rfl, hrun⟩

private theorem res_forIn_loop_bind_prop {β γ : Type}
    {init : β} {f : Unit → β → Res (ForInStep β)}
    {k : β → Res γ} {P : Res γ → Prop}
    (inv : β → Prop) (post : β → Prop) (var : β → Nat)
    (hinit : inv init)
    (hstep : ∀ b, inv b →
      ∃ r, f () b = Except.ok r ∧
        match r with
        | ForInStep.yield b' => inv b' ∧ var b' < var b
        | ForInStep.done b' => post b')
    (hcont : ∀ b, post b → P (k b)) :
    P (forIn Lean.Loop.mk init f >>= k) := by
  obtain ⟨b, hb, hpost⟩ := res_forIn_loop_ind init f inv post var hinit hstep
  rw [hb]
  dsimp only [bind, Bind.bind, Except.bind]
  exact hcont b hpost

private theorem add_mul_256_inj {r1 r2 q1 q2 : Nat} (hr1 : r1 < 256) (hr2 : r2 < 256)
    (h : r1 + q1 * 256 = r2 + q2 * 256) : r1 = r2 ∧ q1 = q2 := by
  omega

private theorem pack8_inj (a0 a1 a2 a3 a4 a5 a6 a7 b0 b1 b2 b3 b4 b5 b6 b7 : UInt8)
    (h : pack8 a0 a1 a2 a3 a4 a5 a6 a7 = pack8 b0 b1 b2 b3 b4 b5 b6 b7) :
    a0 = b0 ∧ a1 = b1 ∧ a2 = b2 ∧ a3 = b3 ∧ a4 = b4 ∧ a5 = b5 ∧ a6 = b6 ∧ a7 = b7 := by
  have hn := congrArg UInt64.toNat h
  rw [pack8_eq_sum, pack8_eq_sum] at hn
  have ha0 := a0.toBitVec.isLt; have ha1 := a1.toBitVec.isLt
  have ha2 := a2.toBitVec.isLt; have ha3 := a3.toBitVec.isLt
  have ha4 := a4.toBitVec.isLt; have ha5 := a5.toBitVec.isLt
  have ha6 := a6.toBitVec.isLt; have ha7 := a7.toBitVec.isLt
  have hb0 := b0.toBitVec.isLt; have hb1 := b1.toBitVec.isLt
  have hb2 := b2.toBitVec.isLt; have hb3 := b3.toBitVec.isLt
  have hb4 := b4.toBitVec.isLt; have hb5 := b5.toBitVec.isLt
  have hb6 := b6.toBitVec.isLt; have hb7 := b7.toBitVec.isLt
  have hn' :
      a0.toNat + (a1.toNat + (a2.toNat + (a3.toNat + (a4.toNat + (a5.toNat +
        (a6.toNat + a7.toNat * 256) * 256) * 256) * 256) * 256) * 256) * 256 =
      b0.toNat + (b1.toNat + (b2.toNat + (b3.toNat + (b4.toNat + (b5.toNat +
        (b6.toNat + b7.toNat * 256) * 256) * 256) * 256) * 256) * 256) * 256 := by
    have : ∀ (x0 x1 x2 x3 x4 x5 x6 x7 : Nat),
        x0 + x1 * 2 ^ 8 + x2 * 2 ^ 16 + x3 * 2 ^ 24 +
        x4 * 2 ^ 32 + x5 * 2 ^ 40 + x6 * 2 ^ 48 + x7 * 2 ^ 56 =
        x0 + (x1 + (x2 + (x3 + (x4 + (x5 + (x6 + x7 * 256) * 256) * 256) * 256) *
          256) * 256) * 256 := fun _ _ _ _ _ _ _ _ => by omega
    rw [← this, ← this]; exact hn
  obtain ⟨e0, q0⟩ := add_mul_256_inj ha0 hb0 hn'
  obtain ⟨e1, q1⟩ := add_mul_256_inj ha1 hb1 q0
  obtain ⟨e2, q2⟩ := add_mul_256_inj ha2 hb2 q1
  obtain ⟨e3, q3⟩ := add_mul_256_inj ha3 hb3 q2
  obtain ⟨e4, q4⟩ := add_mul_256_inj ha4 hb4 q3
  obtain ⟨e5, q5⟩ := add_mul_256_inj ha5 hb5 q4
  obtain ⟨e6, e7⟩ := add_mul_256_inj ha6 hb6 q5
  have eqU : ∀ x y : UInt8, x.toNat = y.toNat → x = y := fun x y hxy =>
    UInt8.eq_of_toBitVec_eq (BitVec.eq_of_toNat_eq hxy)
  exact ⟨eqU _ _ e0, eqU _ _ e1, eqU _ _ e2, eqU _ _ e3,
    eqU _ _ e4, eqU _ _ e5, eqU _ _ e6, eqU _ _ e7⟩

private theorem read_le_u64_of_bounds (data : Array UInt8) (offset : Int64)
    (hd : data.size < 2 ^ 63) (h0 : 0 ≤ offset.toInt)
    (h8 : offset.toInt.toNat + 8 ≤ data.size) :
    read_le_u64 data offset =
      Except.ok (pack8
        (data[offset.toInt.toNat]'(by omega))
        (data[offset.toInt.toNat + 1]'(by omega))
        (data[offset.toInt.toNat + 2]'(by omega))
        (data[offset.toInt.toNat + 3]'(by omega))
        (data[offset.toInt.toNat + 4]'(by omega))
        (data[offset.toInt.toNat + 5]'(by omega))
        (data[offset.toInt.toNat + 6]'(by omega))
        (data[offset.toInt.toNat + 7]'(by omega))) := by
  unfold read_le_u64
  have hlen : (Hiss.len data).toInt = (data.size : Int) := int64_toInt_ofNat_lt hd
  have hsub : (Hiss.len data - (8 : Int64)).toInt = (data.size : Int) - 8 := by
    rw [Int64.toInt_sub, hlen, show (8 : Int64).toInt = 8 from rfl,
      int_bmod_64_self _ (by omega) (by omega)]
  have hadd : (offset + (8 : Int64)).toInt = offset.toInt + 8 := by
    rw [Int64.toInt_add, show (8 : Int64).toInt = 8 from rfl,
      int_bmod_64_self _ (by omega) (by omega)]
  have hg1 : offset >= 0 := Int64.le_iff_toInt_le.mpr (by change (0 : Int) ≤ _; omega)
  have hg2 : offset <= Hiss.len data - (8 : Int64) := Int64.le_iff_toInt_le.mpr (by omega)
  let p := offset.toInt.toNat
  have hsl : Hiss.slice data offset (offset + (8 : Int64)) =
      Except.ok (data.extract p (p + 8)) := by
    rw [slice_of_bounds data offset (offset + (8 : Int64)) h0 (by omega) (by omega)]
    have he : (offset + (8 : Int64)).toInt.toNat = p + 8 := by omega
    rw [he]
  let s := data.extract p (p + 8)
  have hssz : s.size = 8 := by dsimp [s]; simp [Array.size_extract]; omega
  have hget : ∀ (k : Nat) (hk : k < 8),
      Hiss.get s (Int64.ofNat k) = Except.ok (data[p + k]'(by omega)) := by
    intro k hk
    have hkt : (Int64.ofNat k).toInt = (k : Int) := int64_toInt_ofNat_lt (by omega)
    rw [get_of_bounds s (Int64.ofNat k) (by omega) (by omega)]
    congr 1
    dsimp [s]
    have hkn : (Int64.ofNat k).toInt.toNat = k := by omega
    simp only [hkn, Array.getElem_extract]
  simp only [hg1, hg2, decide_true, Bool.and_true, Bool.not_true, Bool.false_eq_true,
    ↓reduceIte, hsl, bind, Bind.bind, Except.bind, pure, Pure.pure, Except.pure]
  have h0g := hget 0 (by omega); have h1g := hget 1 (by omega)
  have h2g := hget 2 (by omega); have h3g := hget 3 (by omega)
  have h4g := hget 4 (by omega); have h5g := hget 5 (by omega)
  have h6g := hget 6 (by omega); have h7g := hget 7 (by omega)
  change (do
    pure ((((((((Hiss.cast (← Hiss.get s 0) : UInt64) |||
      (Hiss.shl (Hiss.cast (← Hiss.get s 1) : UInt64) 8)) |||
      (Hiss.shl (Hiss.cast (← Hiss.get s 2) : UInt64) 16)) |||
      (Hiss.shl (Hiss.cast (← Hiss.get s 3) : UInt64) 24)) |||
      (Hiss.shl (Hiss.cast (← Hiss.get s 4) : UInt64) 32)) |||
      (Hiss.shl (Hiss.cast (← Hiss.get s 5) : UInt64) 40)) |||
      (Hiss.shl (Hiss.cast (← Hiss.get s 6) : UInt64) 48)) |||
      (Hiss.shl (Hiss.cast (← Hiss.get s 7) : UInt64) 56))) = _
  rw [show (0 : Int64) = Int64.ofNat 0 from rfl, h0g,
    show (1 : Int64) = Int64.ofNat 1 from rfl, h1g,
    show (2 : Int64) = Int64.ofNat 2 from rfl, h2g,
    show (3 : Int64) = Int64.ofNat 3 from rfl, h3g,
    show (4 : Int64) = Int64.ofNat 4 from rfl, h4g,
    show (5 : Int64) = Int64.ofNat 5 from rfl, h5g,
    show (6 : Int64) = Int64.ofNat 6 from rfl, h6g,
    show (7 : Int64) = Int64.ofNat 7 from rfl, h7g]
  dsimp only [p] at *
  simp only [bind, Bind.bind, Except.bind, pure, Pure.pure, Except.pure, pack8, Nat.add_zero]

private def asciiFoldEq (a b : Array UInt8) : Prop :=
  a.size = b.size ∧
  ∀ (j : Nat) (hja : j < a.size) (hjb : j < b.size),
    to_lower_ascii_byte (a[j]'hja) = to_lower_ascii_byte (b[j]'hjb)

private def prefixFoldEq (a b : Array UInt8) (n : Nat) : Prop :=
  ∀ (j : Nat), j < n → (hja : j < a.size) → (hjb : j < b.size) →
    to_lower_ascii_byte (a[j]'hja) = to_lower_ascii_byte (b[j]'hjb)

private theorem tail_forIn_eq (rb : Array UInt8) (hb : rb.size < 2 ^ 63) :
    ∀ (l : List (UInt8 × Nat)),
      (∀ p ∈ l, p.2 < rb.size) →
      (do
        let __r ← forIn (m := Res) l ((none : Option Bool), ()) fun _h0 _ => do
          let b : UInt8 := _h0.1
          let k : Int64 := Int64.ofNat _h0.2
          if (to_lower_ascii_byte b) != (to_lower_ascii_byte (← Hiss.get rb k)) then
            pure (ForInStep.done (some false, ()))
          else
            pure (ForInStep.yield (none, ()))
        match __r.fst with
        | some v => pure v
        | none => pure true) =
      Except.ok (l.all fun p =>
        if h : p.2 < rb.size then
          to_lower_ascii_byte p.1 == to_lower_ascii_byte (rb[p.2]'h)
        else
          false) := by
  intro l
  induction l with
  | nil =>
    intro _
    rfl
  | cons p ps ih =>
    intro hidx
    have hp : p.2 < rb.size := hidx p List.mem_cons_self
    have hps : ∀ q ∈ ps, q.2 < rb.size := fun q hq => hidx q (List.mem_cons_of_mem _ hq)
    have hkt : (Int64.ofNat p.2).toInt = (p.2 : Int) := int64_toInt_ofNat_lt (by omega)
    have hkn : (Int64.ofNat p.2).toInt.toNat = p.2 := by omega
    have hget : Hiss.get rb (Int64.ofNat p.2) = Except.ok (rb[p.2]'hp) := by
      rw [get_of_bounds rb (Int64.ofNat p.2) (by omega) (by omega)]
      simp only [hkn]
    rw [List.forIn_cons]
    dsimp only [bind, Bind.bind, Except.bind]
    rw [hget]
    dsimp only [bind, Bind.bind, Except.bind, pure, Pure.pure, Except.pure, List.all_cons]
    rw [dif_pos hp]
    cases heq : (to_lower_ascii_byte p.1 == to_lower_ascii_byte (rb[p.2]'hp))
    · simp only [bne, heq, Bool.not_false, ↓reduceIte, Bool.false_and,
        bind, Except.bind, pure, Except.pure]
    · simp only [bne, heq, Bool.not_true, Bool.false_eq_true, ↓reduceIte, Bool.true_and,
        bind, Except.bind, pure, Except.pure]
      exact ih hps

theorem eq_ascii_fold_iff (str_a str_b : Array UInt8)
    (ha : str_a.size + 8 < 2 ^ 63) (hb : str_b.size + 8 < 2 ^ 63) :
    eq_ascii_fold str_a str_b = Except.ok true ↔
      str_a.size = str_b.size ∧
      ∀ (j : Nat) (hja : j < str_a.size) (hjb : j < str_b.size),
        to_lower_ascii_byte (str_a[j]'hja) = to_lower_ascii_byte (str_b[j]'hjb) := by
  by_cases hsz : str_a.size = str_b.size
  · by_cases heq_raw : (Hiss.len str_a == 0) || (str_a == str_b)
    · unfold eq_ascii_fold
      have hlen_eq : (Hiss.len str_a == Hiss.len str_b) = true :=
        (len_eq_iff_size_eq str_a str_b (by omega) (by omega)).mpr hsz
      simp only [hlen_eq, Bool.not_true, Bool.false_eq_true, ↓reduceIte, heq_raw,
        pure, Except.pure, true_iff]
      refine ⟨hsz, ?_⟩
      intro j hja hjb
      rw [Bool.or_eq_true, beq_iff_eq, beq_iff_eq] at heq_raw
      cases heq_raw with
      | inl h0 =>
        have ht := congrArg Int64.toInt h0
        change (Int64.ofNat str_a.size).toInt = 0 at ht
        rw [int64_toInt_ofNat_lt (by omega)] at ht
        omega
      | inr hab =>
        subst hab; rfl
    · unfold eq_ascii_fold
      have hlen_eq : (Hiss.len str_a == Hiss.len str_b) = true :=
        (len_eq_iff_size_eq str_a str_b (by omega) (by omega)).mpr hsz
      have hlen_a : (Hiss.len str_a).toInt = (str_a.size : Int) := int64_toInt_ofNat_lt (by omega)
      have hlen_b : (Hiss.len str_b).toInt = (str_b.size : Int) := int64_toInt_ofNat_lt (by omega)
      let inv : Option Bool × Int64 → Prop := fun st =>
        st.1 = none ∧
        0 ≤ st.2.toInt ∧
        st.2.toInt.toNat ≤ str_a.size ∧
        prefixFoldEq str_a str_b st.2.toInt.toNat
      let post : Option Bool × Int64 → Prop := fun st =>
        match st.1 with
        | some false => ¬ asciiFoldEq str_a str_b
        | some true => False
        | none =>
            0 ≤ st.2.toInt ∧
            st.2.toInt.toNat ≤ str_a.size ∧
            str_a.size < st.2.toInt.toNat + 8 ∧
            prefixFoldEq str_a str_b st.2.toInt.toNat
      let var : Option Bool × Int64 → Nat := fun st =>
        str_a.size - st.2.toInt.toNat
      have hinit : inv (none, (0 : Int64)) :=
        ⟨rfl, by decide, by show (0 : Nat) ≤ str_a.size; exact Nat.zero_le _,
          fun j hj _ _ => absurd hj (by change ¬ j < 0; omega)⟩
      simp only [hlen_eq, Bool.not_true, Bool.false_eq_true, ↓reduceIte, heq_raw]
      apply res_forIn_loop_bind_prop (inv := inv) (post := post) (var := var)
        (P := fun res => res = Except.ok true ↔
          str_a.size = str_b.size ∧
          ∀ (j : Nat) (hja : j < str_a.size) (hjb : j < str_b.size),
            to_lower_ascii_byte (str_a[j]'hja) = to_lower_ascii_byte (str_b[j]'hjb))
        hinit
      · intro st hst
        rcases hst with ⟨hret, hi0, hi_le, hpfx⟩
        let i : Int64 := st.2
        let p : Nat := i.toInt.toNat
        have hi0' : 0 ≤ i.toInt := hi0
        have hi_le' : p ≤ str_a.size := hi_le
        have hp_eq : i.toInt = (p : Int) := by dsimp [p]; omega
        have hi8 : (i + (8 : Int64)).toInt = (p : Int) + 8 := by
          rw [Int64.toInt_add, hp_eq, show (8 : Int64).toInt = 8 from rfl,
            int_bmod_64_self _ (by omega) (by omega)]
        by_cases hloop : (i + (8 : Int64)) <= Hiss.len str_a
        · have hp8 : p + 8 ≤ str_a.size := by
            have ht := Int64.le_iff_toInt_le.mp hloop; omega
          have hread_a := read_le_u64_of_bounds str_a i (by omega) hi0' (by omega)
          have hread_b := read_le_u64_of_bounds str_b i (by omega) hi0' (by omega)
          let wa := swar_to_lower_64 (pack8
            (str_a[p]'(by omega)) (str_a[p + 1]'(by omega))
            (str_a[p + 2]'(by omega)) (str_a[p + 3]'(by omega))
            (str_a[p + 4]'(by omega)) (str_a[p + 5]'(by omega))
            (str_a[p + 6]'(by omega)) (str_a[p + 7]'(by omega)))
          let wb := swar_to_lower_64 (pack8
            (str_b[p]'(by omega)) (str_b[p + 1]'(by omega))
            (str_b[p + 2]'(by omega)) (str_b[p + 3]'(by omega))
            (str_b[p + 4]'(by omega)) (str_b[p + 5]'(by omega))
            (str_b[p + 6]'(by omega)) (str_b[p + 7]'(by omega)))
          have hwa_eq : wa = pack8
              (to_lower_ascii_byte (str_a[p]'(by omega)))
              (to_lower_ascii_byte (str_a[p + 1]'(by omega)))
              (to_lower_ascii_byte (str_a[p + 2]'(by omega)))
              (to_lower_ascii_byte (str_a[p + 3]'(by omega)))
              (to_lower_ascii_byte (str_a[p + 4]'(by omega)))
              (to_lower_ascii_byte (str_a[p + 5]'(by omega)))
              (to_lower_ascii_byte (str_a[p + 6]'(by omega)))
              (to_lower_ascii_byte (str_a[p + 7]'(by omega))) :=
            swar_to_lower_64_all_lanes _ _ _ _ _ _ _ _
          have hwb_eq : wb = pack8
              (to_lower_ascii_byte (str_b[p]'(by omega)))
              (to_lower_ascii_byte (str_b[p + 1]'(by omega)))
              (to_lower_ascii_byte (str_b[p + 2]'(by omega)))
              (to_lower_ascii_byte (str_b[p + 3]'(by omega)))
              (to_lower_ascii_byte (str_b[p + 4]'(by omega)))
              (to_lower_ascii_byte (str_b[p + 5]'(by omega)))
              (to_lower_ascii_byte (str_b[p + 6]'(by omega)))
              (to_lower_ascii_byte (str_b[p + 7]'(by omega))) :=
            swar_to_lower_64_all_lanes _ _ _ _ _ _ _ _
          have hloop_st : (st.2 + (8 : Int64)) <= Hiss.len str_a := hloop
          by_cases hw : wa = wb
          · have hw_pack :
                pack8
                  (to_lower_ascii_byte (str_a[p]'(by omega)))
                  (to_lower_ascii_byte (str_a[p + 1]'(by omega)))
                  (to_lower_ascii_byte (str_a[p + 2]'(by omega)))
                  (to_lower_ascii_byte (str_a[p + 3]'(by omega)))
                  (to_lower_ascii_byte (str_a[p + 4]'(by omega)))
                  (to_lower_ascii_byte (str_a[p + 5]'(by omega)))
                  (to_lower_ascii_byte (str_a[p + 6]'(by omega)))
                  (to_lower_ascii_byte (str_a[p + 7]'(by omega))) =
                pack8
                  (to_lower_ascii_byte (str_b[p]'(by omega)))
                  (to_lower_ascii_byte (str_b[p + 1]'(by omega)))
                  (to_lower_ascii_byte (str_b[p + 2]'(by omega)))
                  (to_lower_ascii_byte (str_b[p + 3]'(by omega)))
                  (to_lower_ascii_byte (str_b[p + 4]'(by omega)))
                  (to_lower_ascii_byte (str_b[p + 5]'(by omega)))
                  (to_lower_ascii_byte (str_b[p + 6]'(by omega)))
                  (to_lower_ascii_byte (str_b[p + 7]'(by omega))) := by
              rw [← hwa_eq, ← hwb_eq, hw]
            have heqs := pack8_inj _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ hw_pack
            rcases heqs with ⟨e0, e1, e2, e3, e4, e5, e6, e7⟩
            have hne_false : (wa != wb) = false := by simp [hw]
            refine ⟨ForInStep.yield (none, i + (8 : Int64)), ?_, ?_⟩
            · dsimp only [i, p, wa, wb] at hread_a hread_b hne_false
              simp only [hloop_st, ↓reduceIte, bind, Bind.bind, Except.bind, pure, Pure.pure, Except.pure]
              rw [hread_a, hread_b]
              simp only [hne_false, Bool.false_eq_true, ↓reduceIte,
                bind, Bind.bind, Except.bind, pure, Pure.pure, Except.pure]
              rfl
            · refine ⟨⟨rfl, by change 0 ≤ (i + (8 : Int64)).toInt; omega,
                by change (i + (8 : Int64)).toInt.toNat ≤ str_a.size; omega, ?_⟩,
                by dsimp [var]; change str_a.size - (i + (8 : Int64)).toInt.toNat <
                    str_a.size - p; omega⟩
              intro j hj hja hjb
              change j < (i + (8 : Int64)).toInt.toNat at hj
              have hj8 : j < p + 8 := by omega
              by_cases hlt : j < p
              · exact hpfx j hlt hja hjb
              · have hd : j = p ∨ j = p + 1 ∨ j = p + 2 ∨ j = p + 3 ∨
                    j = p + 4 ∨ j = p + 5 ∨ j = p + 6 ∨ j = p + 7 := by omega
                rcases hd with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl
                · exact e0
                · exact e1
                · exact e2
                · exact e3
                · exact e4
                · exact e5
                · exact e6
                · exact e7
          · have hne_true : (wa != wb) = true := by simp [hw]
            refine ⟨ForInStep.done (some false, i), ?_, ?_⟩
            · dsimp only [i, p, wa, wb] at hread_a hread_b hne_true
              simp only [hloop_st, ↓reduceIte, bind, Bind.bind, Except.bind, pure, Pure.pure, Except.pure]
              rw [hread_a, hread_b]
              simp only [hne_true, ↓reduceIte,
                bind, Bind.bind, Except.bind, pure, Pure.pure, Except.pure]
              rfl
            · dsimp [post]
              intro hfold
              apply hw
              rw [hwa_eq, hwb_eq]
              have f0 := hfold.2 p (by omega) (by omega)
              have f1 := hfold.2 (p + 1) (by omega) (by omega)
              have f2 := hfold.2 (p + 2) (by omega) (by omega)
              have f3 := hfold.2 (p + 3) (by omega) (by omega)
              have f4 := hfold.2 (p + 4) (by omega) (by omega)
              have f5 := hfold.2 (p + 5) (by omega) (by omega)
              have f6 := hfold.2 (p + 6) (by omega) (by omega)
              have f7 := hfold.2 (p + 7) (by omega) (by omega)
              simp only [f0, f1, f2, f3, f4, f5, f6, f7]
        · have hnot8 : str_a.size < p + 8 :=
            Nat.lt_of_not_ge fun hge => hloop (Int64.le_iff_toInt_le.mpr (by omega))
          have hnot_loop_st : ¬((st.2 + (8 : Int64)) <= Hiss.len str_a) := hloop
          refine ⟨ForInStep.done (none, i), ?_, ?_⟩
          · simp only [hnot_loop_st, ↓reduceIte, bind, Bind.bind, Except.bind,
              pure, Pure.pure, Except.pure]
            rfl
          · exact ⟨hi0', hi_le', hnot8, hpfx⟩
      · intro r hpost
        rcases r with ⟨rv, ri⟩
        cases rv with
        | some v =>
          cases v with
          | false =>
            dsimp [post] at hpost
            constructor
            · intro h; injection h with hf; exact Bool.noConfusion hf
            · intro h; exact False.elim (hpost h)
          | true =>
            dsimp [post] at hpost
        | none =>
          dsimp [post] at hpost
          rcases hpost with ⟨hi0, hi_le, _hnot8, hpfx⟩
          let p := ri.toInt.toNat
          have hg_i0 : ri >= 0 := Int64.le_iff_toInt_le.mpr (by change (0 : Int) ≤ _; omega)
          have hg_ile : ri <= Hiss.len str_a := Int64.le_iff_toInt_le.mpr (by omega)
          have hsl_a : Hiss.slice str_a ri (Hiss.len str_a) =
              Except.ok (str_a.extract p str_a.size) := by
            rw [slice_of_bounds str_a ri (Hiss.len str_a) hi0 (by omega) (by omega)]
            have hb_eq : (Hiss.len str_a).toInt.toNat = str_a.size := by omega
            rw [hb_eq]
          have hsl_b : Hiss.slice str_b ri (Hiss.len str_b) =
              Except.ok (str_b.extract p str_b.size) := by
            rw [slice_of_bounds str_b ri (Hiss.len str_b) hi0 (by omega) (by omega)]
            have hb_eq : (Hiss.len str_b).toInt.toNat = str_b.size := by omega
            rw [hb_eq]
          let ra := str_a.extract p str_a.size
          let rb := str_b.extract p str_b.size
          have hrasz : ra.size = str_a.size - p := by dsimp [ra]; simp [Array.size_extract]
          have hrbsz : rb.size = str_b.size - p := by dsimp [rb]; simp [Array.size_extract]
          have hr_eq : (Hiss.len ra == Hiss.len rb) = true :=
            (len_eq_iff_size_eq ra rb (by omega) (by omega)).mpr (by omega)
          have hzip_idx : ∀ q ∈ ra.zipIdx.toList, q.2 < rb.size := by
            intro q hq
            obtain ⟨k, hk, hqk⟩ := List.getElem_of_mem hq
            have hk' : k < ra.zipIdx.size := by simpa using hk
            have heq_q : ra.zipIdx[k]'hk' = q := by
              simpa [Array.getElem_toList] using hqk
            rw [← heq_q]
            have hgz := Array.getElem_zipIdx (xs := ra) (i := k) (h := hk')
            have hksz : k < ra.size := by simpa [Array.size_zipIdx] using hk'
            have hq2 : (ra.zipIdx[k]'hk').2 = k := by
              simpa using congrArg Prod.snd hgz
            omega
          have htail := tail_forIn_eq rb (by omega) ra.zipIdx.toList hzip_idx
          simp only [hg_i0, hg_ile, decide_true, Bool.and_true, Bool.not_true, Bool.false_eq_true,
            ↓reduceIte, hsl_a, hsl_b, hr_eq, bind, Bind.bind, Except.bind,
            pure, Pure.pure, Except.pure]
          rw [if_neg (by
            simp only [show str_a.extract p str_a.size = ra from rfl,
              show str_b.extract p str_b.size = rb from rfl,
              hr_eq, Bool.not_true, Bool.false_eq_true, not_false_eq_true])]
          rw [show str_a.extract p str_a.size = ra from rfl,
            show str_b.extract p str_b.size = rb from rfl,
            ← Array.forIn_toList (m := Res)]
          refine Iff.trans (b := (Except.ok (ra.zipIdx.toList.all fun q =>
            if h : q.2 < rb.size then
              to_lower_ascii_byte q.1 == to_lower_ascii_byte (rb[q.2]'h)
            else
              false) : Res Bool) = (Except.ok true : Res Bool)) ?_ ?_
          · apply Iff.of_eq; congr 1
            rw [← htail]
            dsimp only [bind, Bind.bind, Except.bind, pure, Pure.pure, Except.pure]
            refine congrArg
              (fun (fn : (UInt8 × Nat) → Option Bool × Unit → Res (ForInStep (Option Bool × Unit))) =>
                match forIn (m := Res) ra.zipIdx.toList ((none : Option Bool), ()) fn with
                | Except.ok __r =>
                  match __r.fst with
                  | some v => Except.ok v
                  | none => Except.ok true
                | Except.error e => Except.error e) ?_
            funext _h0 __r
            cases Hiss.get rb (Int64.ofNat _h0.2) with
            | error e => rfl
            | ok v => cases (to_lower_ascii_byte _h0.1 != to_lower_ascii_byte v) <;> rfl
          constructor
          · intro hok
            injection hok with hall
            refine ⟨hsz, ?_⟩
            intro j hja hjb
            by_cases hlt : j < p
            · exact hpfx j hlt hja hjb
            · let k := j - p
              have hk_ra : k < ra.size := by omega
              have hk_rb : k < rb.size := by omega
              have hk_z : k < ra.zipIdx.size := by simpa [Array.size_zipIdx] using hk_ra
              have hmem : ra.zipIdx[k]'hk_z ∈ ra.zipIdx.toList := by
                rw [← Array.getElem_toList (h := by simpa using hk_z)]
                exact List.getElem_mem _
              have hitem := (List.all_eq_true.mp hall) _ hmem
              have hgz := Array.getElem_zipIdx (xs := ra) (i := k) (h := hk_z)
              have hq1 : (ra.zipIdx[k]'hk_z).1 = ra[k]'hk_ra := by
                simpa using congrArg Prod.fst hgz
              have hq2 : (ra.zipIdx[k]'hk_z).2 = k := by
                simpa using congrArg Prod.snd hgz
              rw [hq1, hq2, dif_pos hk_rb, beq_iff_eq] at hitem
              have hra_el : ra[k]'hk_ra = str_a[j]'hja := by
                dsimp [ra]; rw [Array.getElem_extract]; congr 1; omega
              have hrb_el : rb[k]'hk_rb = str_b[j]'hjb := by
                dsimp [rb]; rw [Array.getElem_extract]; congr 1; omega
              rw [hra_el, hrb_el] at hitem
              exact hitem
          · intro hpair
            congr 1
            rw [List.all_eq_true]
            intro q hq
            obtain ⟨k, hk, hqk⟩ := List.getElem_of_mem hq
            have hk_z : k < ra.zipIdx.size := by simpa using hk
            have heq_q : ra.zipIdx[k]'hk_z = q := by
              simpa [Array.getElem_toList] using hqk
            rw [← heq_q]
            have hgz := Array.getElem_zipIdx (xs := ra) (i := k) (h := hk_z)
            have hk_ra : k < ra.size := by simpa [Array.size_zipIdx] using hk_z
            have hk_rb : k < rb.size := by omega
            have hq1 : (ra.zipIdx[k]'hk_z).1 = ra[k]'hk_ra := by
              simpa using congrArg Prod.fst hgz
            have hq2 : (ra.zipIdx[k]'hk_z).2 = k := by
              simpa using congrArg Prod.snd hgz
            rw [hq1, hq2, dif_pos hk_rb, beq_iff_eq]
            have hra_el : ra[k]'hk_ra = str_a[p + k]'(by omega) := by
              dsimp [ra]; rw [Array.getElem_extract]
            have hrb_el : rb[k]'hk_rb = str_b[p + k]'(by omega) := by
              dsimp [rb]; rw [Array.getElem_extract]
            rw [hra_el, hrb_el]
            exact hpair.2 (p + k) (by omega) (by omega)
  · rw [eq_ascii_fold_len_mismatch str_a str_b (by omega) (by omega) hsz]
    constructor
    · intro h; injection h with hf; exact Bool.noConfusion hf
    · intro h; exact False.elim (hsz h.1)

theorem eq_ascii_fold_symm (str_a str_b : Array UInt8)
    (ha : str_a.size + 8 < 2 ^ 63) (hb : str_b.size + 8 < 2 ^ 63)
    (h : eq_ascii_fold str_a str_b = Except.ok true) :
    eq_ascii_fold str_b str_a = Except.ok true := by
  have ⟨hsz, hall⟩ := (eq_ascii_fold_iff str_a str_b ha hb).mp h
  exact (eq_ascii_fold_iff str_b str_a hb ha).mpr
    ⟨hsz.symm, fun j hjb hja => (hall j hja hjb).symm⟩

theorem eq_ascii_fold_trans (a b c : Array UInt8)
    (ha : a.size + 8 < 2 ^ 63) (hb : b.size + 8 < 2 ^ 63) (hc : c.size + 8 < 2 ^ 63)
    (hab : eq_ascii_fold a b = Except.ok true) (hbc : eq_ascii_fold b c = Except.ok true) :
    eq_ascii_fold a c = Except.ok true := by
  have ⟨hsz1, h1⟩ := (eq_ascii_fold_iff a b ha hb).mp hab
  have ⟨hsz2, h2⟩ := (eq_ascii_fold_iff b c hb hc).mp hbc
  exact (eq_ascii_fold_iff a c ha hc).mpr
    ⟨hsz1.trans hsz2, fun j hja hjc => (h1 j hja (by omega)).trans (h2 j (by omega) hjc)⟩

end WingVerify.CoreBytesCase
