-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

-- Formal proofs over `WingProofs.Gen.CoreBytesCase` (generated from core/bytes/case.goose).
-- Covers RFC 9110 §5.6.2 `TCHAR_LUT`, RFC 3986 §2.3 `URI_UNRESERVED_LUT`, ASCII predicates,
-- 8-lane SWAR `swar_to_lower_64` / `swar_to_upper_64` bytewise soundness, and `to_lower_ascii`.
-- Pure kernel proofs (zero bv_decide / native axioms).
import WingProofs.Gen.CoreBytesCase

namespace WingProofs.CoreBytesCaseProps

open Hiss
open WingProofs.Gen.CoreBytesCase

#guard to_lower_ascii_byte 65 == 97
#guard to_lower_ascii_byte 90 == 122
#guard to_lower_ascii_byte 97 == 97
#guard swar_to_lower_64 0x414243444546475A == 0x616263646566677A
#guard swar_to_upper_64 0x616263646566677A == 0x414243444546475A

private theorem hc2_64 : UInt64.ofNat (2 % 64) = 2 := rfl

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

-- ---- RFC 9110 §5.6.2 `tchar` and RFC 3986 §2.3 `unreserved` LUT exactness --

def rfc_is_tchar (b : UInt8) : Bool :=
  is_ascii_alphanumeric b ||
  b == 33 || b == 35 || b == 36 || b == 37 || b == 38 || b == 39 || b == 42 ||
  b == 43 || b == 45 || b == 46 || b == 94 || b == 95 || b == 96 || b == 124 || b == 126

def rfc_is_uri_unreserved (b : UInt8) : Bool :=
  is_ascii_alphanumeric b || b == 45 || b == 46 || b == 95 || b == 126

set_option maxRecDepth 4096 in
theorem is_tchar_matches_rfc9110 (b : UInt8) :
    is_tchar b = .ok (rfc_is_tchar b) := by
  have h := u8_forall_fin (fun x => decide (is_tchar x = .ok (rfc_is_tchar x))) (by decide) b
  exact decide_eq_true_eq.mp h

set_option maxRecDepth 4096 in
theorem is_uri_unreserved_matches_rfc3986 (b : UInt8) :
    is_uri_unreserved b = .ok (rfc_is_uri_unreserved b) := by
  have h := u8_forall_fin (fun x => decide (is_uri_unreserved x = .ok (rfc_is_uri_unreserved x))) (by decide) b
  exact decide_eq_true_eq.mp h

theorem uri_unreserved_implies_tchar (b : UInt8) (h : is_uri_unreserved b = .ok true) :
    is_tchar b = .ok true := by
  rw [is_uri_unreserved_matches_rfc3986] at h
  rw [is_tchar_matches_rfc9110]
  have hp := u8_forall_fin (fun x => !rfc_is_uri_unreserved x || rfc_is_tchar x) (by decide) b
  injection h with hr
  rw [hr] at hp
  simpa using hp

theorem ascii_class_hierarchy (b : UInt8) :
    (is_ascii_lower b = true → is_ascii_alpha b = true) ∧
    (is_ascii_alpha b = true → is_ascii_alphanumeric b = true) ∧
    (is_ascii_digit b = true → is_ascii_hexdigit b = true) ∧
    (is_ascii_alphanumeric b = true → is_ascii_vchar b = true) ∧
    (is_ascii_vchar b = true → is_ascii_printable b = true) := by
  have hp := u8_forall_fin (fun x =>
    (!is_ascii_lower x || is_ascii_alpha x) &&
    (!is_ascii_alpha x || is_ascii_alphanumeric x) &&
    (!is_ascii_digit x || is_ascii_hexdigit x) &&
    (!is_ascii_alphanumeric x || is_ascii_vchar x) &&
    (!is_ascii_vchar x || is_ascii_printable x)) (by decide) b
  simp only [Bool.and_eq_true, Bool.or_eq_true, Bool.not_eq_true'] at hp
  refine ⟨fun h => by rcases hp.1.1.1.1 with hf | ht; rw [h] at hf; cases hf; exact ht,
    fun h => by rcases hp.1.1.1.2 with hf | ht; rw [h] at hf; cases hf; exact ht,
    fun h => by rcases hp.1.1.2 with hf | ht; rw [h] at hf; cases hf; exact ht,
    fun h => by rcases hp.1.2 with hf | ht; rw [h] at hf; cases hf; exact ht,
    fun h => by rcases hp.2 with hf | ht; rw [h] at hf; cases hf; exact ht⟩

theorem to_lower_ascii_byte_idempotent (b : UInt8) :
    to_lower_ascii_byte (to_lower_ascii_byte b) = to_lower_ascii_byte b := by
  exact beq_iff_eq.mp
    (u8_forall_fin (fun x => to_lower_ascii_byte (to_lower_ascii_byte x) == to_lower_ascii_byte x)
      (by decide) b)

-- ---- 8-Lane SWAR ASCII Case Conversion Exactness ---------------------------

private theorem swar_lower_byte_eq (b : UInt8) :
    swar_lower_byte b = to_lower_ascii_byte b := by
  exact beq_iff_eq.mp (u8_forall_fin (fun x => swar_lower_byte x == to_lower_ascii_byte x) (by decide) b)

private theorem swar_upper_byte_eq (b : UInt8) :
    swar_upper_byte b = to_upper_ascii_byte b := by
  exact beq_iff_eq.mp (u8_forall_fin (fun x => swar_upper_byte x == to_upper_ascii_byte x) (by decide) b)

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
          show ¬(i ≥ 56) by omega, hlt_tb b0.toNat i hb0 (by omega), hlt_tb b1.toNat (i - 8) hb1 (by omega)]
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
        rw [hmod, decide_eq_true hik, Bool.true_and] at hm; exact hm.symm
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
            hsplit _ _ 8 (i - 8 - 8) (by omega), ite_eq_left (by omega),
            show i - 8 - 8 = i - 16 by omega]
        · by_cases c3 : i < 32
          · rw [ite_eq_right c0, ite_eq_right c1, ite_eq_right c2, ite_eq_left c3,
              hsplit _ _ 8 i (by omega), ite_eq_right c0, hsplit _ _ 8 (i - 8) (by omega),
              ite_eq_right (by omega), hsplit _ _ 8 (i - 8 - 8) (by omega), ite_eq_right (by omega),
              hsplit _ _ 8 (i - 8 - 8 - 8) (by omega), ite_eq_left (by omega),
              show i - 8 - 8 - 8 = i - 24 by omega]
          · by_cases c4 : i < 40
            · rw [ite_eq_right c0, ite_eq_right c1, ite_eq_right c2, ite_eq_right c3, ite_eq_left c4,
                hsplit _ _ 8 i (by omega), ite_eq_right c0, hsplit _ _ 8 (i - 8) (by omega),
                ite_eq_right (by omega), hsplit _ _ 8 (i - 8 - 8) (by omega), ite_eq_right (by omega),
                hsplit _ _ 8 (i - 8 - 8 - 8) (by omega), ite_eq_right (by omega),
                hsplit _ _ 8 (i - 8 - 8 - 8 - 8) (by omega), ite_eq_left (by omega),
                show i - 8 - 8 - 8 - 8 = i - 32 by omega]
            · by_cases c5 : i < 48
              · rw [ite_eq_right c0, ite_eq_right c1, ite_eq_right c2, ite_eq_right c3,
                  ite_eq_right c4, ite_eq_left c5, hsplit _ _ 8 i (by omega), ite_eq_right c0,
                  hsplit _ _ 8 (i - 8) (by omega), ite_eq_right (by omega),
                  hsplit _ _ 8 (i - 8 - 8) (by omega), ite_eq_right (by omega),
                  hsplit _ _ 8 (i - 8 - 8 - 8) (by omega), ite_eq_right (by omega),
                  hsplit _ _ 8 (i - 8 - 8 - 8 - 8) (by omega), ite_eq_right (by omega),
                  hsplit _ _ 8 (i - 8 - 8 - 8 - 8 - 8) (by omega), ite_eq_left (by omega),
                  show i - 8 - 8 - 8 - 8 - 8 = i - 40 by omega]
              · by_cases c6 : i < 56
                · rw [ite_eq_right c0, ite_eq_right c1, ite_eq_right c2, ite_eq_right c3,
                    ite_eq_right c4, ite_eq_right c5, ite_eq_left c6, hsplit _ _ 8 i (by omega),
                    ite_eq_right c0, hsplit _ _ 8 (i - 8) (by omega), ite_eq_right (by omega),
                    hsplit _ _ 8 (i - 8 - 8) (by omega), ite_eq_right (by omega),
                    hsplit _ _ 8 (i - 8 - 8 - 8) (by omega), ite_eq_right (by omega),
                    hsplit _ _ 8 (i - 8 - 8 - 8 - 8) (by omega), ite_eq_right (by omega),
                    hsplit _ _ 8 (i - 8 - 8 - 8 - 8 - 8) (by omega), ite_eq_right (by omega),
                    hsplit _ _ 8 (i - 8 - 8 - 8 - 8 - 8 - 8) (by omega), ite_eq_left (by omega),
                    show i - 8 - 8 - 8 - 8 - 8 - 8 = i - 48 by omega]
                · rw [ite_eq_right c0, ite_eq_right c1, ite_eq_right c2, ite_eq_right c3,
                    ite_eq_right c4, ite_eq_right c5, ite_eq_right c6, hsplit _ _ 8 i (by omega),
                    ite_eq_right c0, hsplit _ _ 8 (i - 8) (by omega), ite_eq_right (by omega),
                    hsplit _ _ 8 (i - 8 - 8) (by omega), ite_eq_right (by omega),
                    hsplit _ _ 8 (i - 8 - 8 - 8) (by omega), ite_eq_right (by omega),
                    hsplit _ _ 8 (i - 8 - 8 - 8 - 8) (by omega), ite_eq_right (by omega),
                    hsplit _ _ 8 (i - 8 - 8 - 8 - 8 - 8) (by omega), ite_eq_right (by omega),
                    hsplit _ _ 8 (i - 8 - 8 - 8 - 8 - 8 - 8) (by omega), ite_eq_right (by omega),
                    show i - 8 - 8 - 8 - 8 - 8 - 8 - 8 = i - 56 by omega]
  · have hge : 64 ≤ i := by omega
    have hpow : 2 ^ 64 ≤ 2 ^ i := Nat.pow_le_pow_right (by omega) hge
    have hl : (pack8 b0 b1 b2 b3 b4 b5 b6 b7).toNat < 2 ^ 64 := (pack8 b0 b1 b2 b3 b4 b5 b6 b7).toBitVec.isLt
    rw [Nat.testBit_lt_two_pow (Nat.lt_of_lt_of_le hl hpow),
      Nat.testBit_lt_two_pow (Nat.lt_of_lt_of_le (by omega) hpow)]

private theorem pack8_and (a0 a1 a2 a3 a4 a5 a6 a7 b0 b1 b2 b3 b4 b5 b6 b7 : UInt8) :
    pack8 a0 a1 a2 a3 a4 a5 a6 a7 &&& pack8 b0 b1 b2 b3 b4 b5 b6 b7 =
      pack8 (a0 &&& b0) (a1 &&& b1) (a2 &&& b2) (a3 &&& b3)
            (a4 &&& b4) (a5 &&& b5) (a6 &&& b6) (a7 &&& b7) := by
  apply UInt64.eq_of_toBitVec_eq; apply BitVec.eq_of_getLsbD_eq
  intro i hi
  have h1 : ∀ (x : UInt64), x.toBitVec.getLsbD i = x.toNat.testBit i := fun _ => rfl
  rw [UInt64.toBitVec_and, BitVec.getLsbD_and, h1, h1, h1,
    nat_testBit_pack8 _ _ _ _ _ _ _ _ i hi,
    nat_testBit_pack8 _ _ _ _ _ _ _ _ i hi,
    nat_testBit_pack8 _ _ _ _ _ _ _ _ i hi]
  by_cases c0 : i < 8
  · simp only [c0, ↓reduceIte, UInt8.toNat_and, Nat.testBit_and]
  · by_cases c1 : i < 16
    · simp only [c0, c1, ↓reduceIte, UInt8.toNat_and, Nat.testBit_and]
    · by_cases c2 : i < 24
      · simp only [c0, c1, c2, ↓reduceIte, UInt8.toNat_and, Nat.testBit_and]
      · by_cases c3 : i < 32
        · simp only [c0, c1, c2, c3, ↓reduceIte, UInt8.toNat_and, Nat.testBit_and]
        · by_cases c4 : i < 40
          · simp only [c0, c1, c2, c3, c4, ↓reduceIte, UInt8.toNat_and, Nat.testBit_and]
          · by_cases c5 : i < 48
            · simp only [c0, c1, c2, c3, c4, c5, ↓reduceIte, UInt8.toNat_and, Nat.testBit_and]
            · by_cases c6 : i < 56
              · simp only [c0, c1, c2, c3, c4, c5, c6, ↓reduceIte, UInt8.toNat_and, Nat.testBit_and]
              · simp only [c0, c1, c2, c3, c4, c5, c6, ↓reduceIte, UInt8.toNat_and, Nat.testBit_and]

private theorem pack8_or (a0 a1 a2 a3 a4 a5 a6 a7 b0 b1 b2 b3 b4 b5 b6 b7 : UInt8) :
    pack8 a0 a1 a2 a3 a4 a5 a6 a7 ||| pack8 b0 b1 b2 b3 b4 b5 b6 b7 =
      pack8 (a0 ||| b0) (a1 ||| b1) (a2 ||| b2) (a3 ||| b3)
            (a4 ||| b4) (a5 ||| b5) (a6 ||| b6) (a7 ||| b7) := by
  apply UInt64.eq_of_toBitVec_eq; apply BitVec.eq_of_getLsbD_eq
  intro i hi
  have h1 : ∀ (x : UInt64), x.toBitVec.getLsbD i = x.toNat.testBit i := fun _ => rfl
  rw [UInt64.toBitVec_or, BitVec.getLsbD_or, h1, h1, h1,
    nat_testBit_pack8 _ _ _ _ _ _ _ _ i hi,
    nat_testBit_pack8 _ _ _ _ _ _ _ _ i hi,
    nat_testBit_pack8 _ _ _ _ _ _ _ _ i hi]
  by_cases c0 : i < 8
  · simp only [c0, ↓reduceIte, UInt8.toNat_or, Nat.testBit_or]
  · by_cases c1 : i < 16
    · simp only [c0, c1, ↓reduceIte, UInt8.toNat_or, Nat.testBit_or]
    · by_cases c2 : i < 24
      · simp only [c0, c1, c2, ↓reduceIte, UInt8.toNat_or, Nat.testBit_or]
      · by_cases c3 : i < 32
        · simp only [c0, c1, c2, c3, ↓reduceIte, UInt8.toNat_or, Nat.testBit_or]
        · by_cases c4 : i < 40
          · simp only [c0, c1, c2, c3, c4, ↓reduceIte, UInt8.toNat_or, Nat.testBit_or]
          · by_cases c5 : i < 48
            · simp only [c0, c1, c2, c3, c4, c5, ↓reduceIte, UInt8.toNat_or, Nat.testBit_or]
            · by_cases c6 : i < 56
              · simp only [c0, c1, c2, c3, c4, c5, c6, ↓reduceIte, UInt8.toNat_or, Nat.testBit_or]
              · simp only [c0, c1, c2, c3, c4, c5, c6, ↓reduceIte, UInt8.toNat_or, Nat.testBit_or]

private theorem pack8_xor (a0 a1 a2 a3 a4 a5 a6 a7 b0 b1 b2 b3 b4 b5 b6 b7 : UInt8) :
    pack8 a0 a1 a2 a3 a4 a5 a6 a7 ^^^ pack8 b0 b1 b2 b3 b4 b5 b6 b7 =
      pack8 (a0 ^^^ b0) (a1 ^^^ b1) (a2 ^^^ b2) (a3 ^^^ b3)
            (a4 ^^^ b4) (a5 ^^^ b5) (a6 ^^^ b6) (a7 ^^^ b7) := by
  apply UInt64.eq_of_toBitVec_eq; apply BitVec.eq_of_getLsbD_eq
  intro i hi
  have h1 : ∀ (x : UInt64), x.toBitVec.getLsbD i = x.toNat.testBit i := fun _ => rfl
  rw [UInt64.toBitVec_xor, BitVec.getLsbD_xor, h1, h1, h1,
    nat_testBit_pack8 _ _ _ _ _ _ _ _ i hi,
    nat_testBit_pack8 _ _ _ _ _ _ _ _ i hi,
    nat_testBit_pack8 _ _ _ _ _ _ _ _ i hi]
  by_cases c0 : i < 8
  · simp only [c0, ↓reduceIte, UInt8.toNat_xor, Nat.testBit_xor]
  · by_cases c1 : i < 16
    · simp only [c0, c1, ↓reduceIte, UInt8.toNat_xor, Nat.testBit_xor]
    · by_cases c2 : i < 24
      · simp only [c0, c1, c2, ↓reduceIte, UInt8.toNat_xor, Nat.testBit_xor]
      · by_cases c3 : i < 32
        · simp only [c0, c1, c2, c3, ↓reduceIte, UInt8.toNat_xor, Nat.testBit_xor]
        · by_cases c4 : i < 40
          · simp only [c0, c1, c2, c3, c4, ↓reduceIte, UInt8.toNat_xor, Nat.testBit_xor]
          · by_cases c5 : i < 48
            · simp only [c0, c1, c2, c3, c4, c5, ↓reduceIte, UInt8.toNat_xor, Nat.testBit_xor]
            · by_cases c6 : i < 56
              · simp only [c0, c1, c2, c3, c4, c5, c6, ↓reduceIte, UInt8.toNat_xor, Nat.testBit_xor]
              · simp only [c0, c1, c2, c3, c4, c5, c6, ↓reduceIte, UInt8.toNat_xor, Nat.testBit_xor]

private theorem pack8_not (b0 b1 b2 b3 b4 b5 b6 b7 : UInt8) :
    ~~~pack8 b0 b1 b2 b3 b4 b5 b6 b7 =
      pack8 (~~~b0) (~~~b1) (~~~b2) (~~~b3) (~~~b4) (~~~b5) (~~~b6) (~~~b7) := by
  apply UInt64.eq_of_toBitVec_eq; apply BitVec.eq_of_getLsbD_eq
  intro i hi
  have h1 : ∀ (x : UInt64), x.toBitVec.getLsbD i = x.toNat.testBit i := fun _ => rfl
  have hnot8 : ∀ (x : UInt8) (j : Nat), j < 8 → (~~~x).toNat.testBit j = !(x.toNat.testBit j) := by
    intro x j hj
    change (~~~x).toBitVec.getLsbD j = !(x.toBitVec.getLsbD j)
    rw [UInt8.toBitVec_not, BitVec.getLsbD_not, decide_eq_true hj, Bool.true_and]
  rw [UInt64.toBitVec_not, BitVec.getLsbD_not, h1, h1,
    nat_testBit_pack8 _ _ _ _ _ _ _ _ i hi, nat_testBit_pack8 _ _ _ _ _ _ _ _ i hi,
    decide_eq_true hi, Bool.true_and]
  by_cases c0 : i < 8
  · rw [ite_eq_left c0, ite_eq_left c0, hnot8 _ _ c0]
  · by_cases c1 : i < 16
    · rw [ite_eq_right c0, ite_eq_right c0, ite_eq_left c1, ite_eq_left c1, hnot8 _ _ (by omega)]
    · by_cases c2 : i < 24
      · rw [ite_eq_right c0, ite_eq_right c0, ite_eq_right c1, ite_eq_right c1,
          ite_eq_left c2, ite_eq_left c2, hnot8 _ _ (by omega)]
      · by_cases c3 : i < 32
        · rw [ite_eq_right c0, ite_eq_right c0, ite_eq_right c1, ite_eq_right c1,
            ite_eq_right c2, ite_eq_right c2, ite_eq_left c3, ite_eq_left c3, hnot8 _ _ (by omega)]
        · by_cases c4 : i < 40
          · rw [ite_eq_right c0, ite_eq_right c0, ite_eq_right c1, ite_eq_right c1,
              ite_eq_right c2, ite_eq_right c2, ite_eq_right c3, ite_eq_right c3,
              ite_eq_left c4, ite_eq_left c4, hnot8 _ _ (by omega)]
          · by_cases c5 : i < 48
            · rw [ite_eq_right c0, ite_eq_right c0, ite_eq_right c1, ite_eq_right c1,
                ite_eq_right c2, ite_eq_right c2, ite_eq_right c3, ite_eq_right c3,
                ite_eq_right c4, ite_eq_right c4, ite_eq_left c5, ite_eq_left c5, hnot8 _ _ (by omega)]
            · by_cases c6 : i < 56
              · rw [ite_eq_right c0, ite_eq_right c0, ite_eq_right c1, ite_eq_right c1,
                  ite_eq_right c2, ite_eq_right c2, ite_eq_right c3, ite_eq_right c3,
                  ite_eq_right c4, ite_eq_right c4, ite_eq_right c5, ite_eq_right c5,
                  ite_eq_left c6, ite_eq_left c6, hnot8 _ _ (by omega)]
              · rw [ite_eq_right c0, ite_eq_right c0, ite_eq_right c1, ite_eq_right c1,
                  ite_eq_right c2, ite_eq_right c2, ite_eq_right c3, ite_eq_right c3,
                  ite_eq_right c4, ite_eq_right c4, ite_eq_right c5, ite_eq_right c5,
                  ite_eq_right c6, ite_eq_right c6, hnot8 _ _ (by omega)]

private theorem pack8_add_no_carry (a0 a1 a2 a3 a4 a5 a6 a7 c : UInt8)
    (h0 : a0.toNat + c.toNat < 256) (h1 : a1.toNat + c.toNat < 256)
    (h2 : a2.toNat + c.toNat < 256) (h3 : a3.toNat + c.toNat < 256)
    (h4 : a4.toNat + c.toNat < 256) (h5 : a5.toNat + c.toNat < 256)
    (h6 : a6.toNat + c.toNat < 256) (h7 : a7.toNat + c.toNat < 256) :
    pack8 a0 a1 a2 a3 a4 a5 a6 a7 + pack8 c c c c c c c c =
      pack8 (a0 + c) (a1 + c) (a2 + c) (a3 + c) (a4 + c) (a5 + c) (a6 + c) (a7 + c) := by
  apply UInt64.eq_of_toBitVec_eq; apply BitVec.eq_of_toNat_eq
  change (pack8 a0 a1 a2 a3 a4 a5 a6 a7 + pack8 c c c c c c c c).toNat =
    (pack8 (a0 + c) (a1 + c) (a2 + c) (a3 + c) (a4 + c) (a5 + c) (a6 + c) (a7 + c)).toNat
  rw [UInt64.toNat_add, pack8_eq_sum, pack8_eq_sum, pack8_eq_sum]
  have hu : ∀ x : UInt8, x.toNat + c.toNat < 256 → (x + c).toNat = x.toNat + c.toNat := by
    intro x hx; rw [UInt8.toNat_add, Nat.mod_eq_of_lt (by change x.toNat + c.toNat < 2 ^ 8; omega)]
  rw [hu a0 h0, hu a1 h1, hu a2 h2, hu a3 h3, hu a4 h4, hu a5 h5, hu a6 h6, hu a7 h7]
  rw [Nat.mod_eq_of_lt (by change _ < 2 ^ 64; omega)]
  omega

private theorem pack8_shr2_high_mask (m0 m1 m2 m3 m4 m5 m6 m7 : UInt8)
    (h0 : m0 = 0 ∨ m0 = 0x80) (h1 : m1 = 0 ∨ m1 = 0x80)
    (h2 : m2 = 0 ∨ m2 = 0x80) (h3 : m3 = 0 ∨ m3 = 0x80)
    (h4 : m4 = 0 ∨ m4 = 0x80) (h5 : m5 = 0 ∨ m5 = 0x80)
    (h6 : m6 = 0 ∨ m6 = 0x80) (h7 : m7 = 0 ∨ m7 = 0x80) :
    Hiss.shr (pack8 m0 m1 m2 m3 m4 m5 m6 m7) 2 =
      pack8 (m0 >>> 2) (m1 >>> 2) (m2 >>> 2) (m3 >>> 2)
            (m4 >>> 2) (m5 >>> 2) (m6 >>> 2) (m7 >>> 2) := by
  have hdiv4 : ∀ m : UInt8, (m = 0 ∨ m = 0x80) → m.toNat = 4 * (m >>> 2).toNat := by
    intro m hm; rcases hm with rfl | rfl <;> decide
  apply UInt64.eq_of_toBitVec_eq; apply BitVec.eq_of_toNat_eq
  rw [shr_u64_nat_eq, hc2_64]
  change ((pack8 m0 m1 m2 m3 m4 m5 m6 m7) >>> (2 : UInt64)).toNat =
    (pack8 (m0 >>> 2) (m1 >>> 2) (m2 >>> 2) (m3 >>> 2)
           (m4 >>> 2) (m5 >>> 2) (m6 >>> 2) (m7 >>> 2)).toNat
  rw [UInt64.toNat_shiftRight, show (2 : UInt64).toNat % 64 = 2 from rfl,
    Nat.shiftRight_eq_div_pow, pack8_eq_sum, pack8_eq_sum,
    hdiv4 m0 h0, hdiv4 m1 h1, hdiv4 m2 h2, hdiv4 m3 h3,
    hdiv4 m4 h4, hdiv4 m5 h5, hdiv4 m6 h6, hdiv4 m7 h7]
  omega

private theorem u8_and7f_le (b : UInt8) : (b &&& 0x7F).toNat ≤ 127 := by
  rw [UInt8.toNat_and, show (0x7F : UInt8).toNat = 2 ^ 7 - 1 from rfl,
    Nat.and_two_pow_sub_one_eq_mod b.toNat 7]
  have := Nat.mod_lt b.toNat (by decide : 0 < 2 ^ 7); omega

private theorem u8_high_mask_0_or_80 (x y : UInt8) :
    (x &&& ((~~~y) &&& 0x80)) = 0 ∨ (x &&& ((~~~y) &&& 0x80)) = 0x80 := by
  have h1 : ∀ z : UInt8, (z &&& 0x80) = 0 ∨ (z &&& 0x80) = 0x80 := fun z => by
    have hp := u8_forall_fin (fun c => ((c &&& 0x80) == 0) || ((c &&& 0x80) == 0x80)) (by decide) z
    simp only [Bool.or_eq_true, beq_iff_eq] at hp; exact hp
  have hassoc : x &&& ((~~~y) &&& 0x80) = (x &&& ~~~y) &&& 0x80 := by
    apply UInt8.eq_of_toBitVec_eq; apply BitVec.eq_of_getLsbD_eq; intro i _
    simp [UInt8.toBitVec_and, BitVec.getLsbD_and, Bool.and_assoc]
  rw [hassoc]; exact h1 (x &&& ~~~y)

-- Exact 8-lane SWAR correctness: `swar_to_lower_64` applies `to_lower_ascii_byte` independently to all 8 lanes.
theorem swar_to_lower_64_all_lanes (b0 b1 b2 b3 b4 b5 b6 b7 : UInt8) :
    swar_to_lower_64 (pack8 b0 b1 b2 b3 b4 b5 b6 b7) =
      pack8 (to_lower_ascii_byte b0) (to_lower_ascii_byte b1)
            (to_lower_ascii_byte b2) (to_lower_ascii_byte b3)
            (to_lower_ascii_byte b4) (to_lower_ascii_byte b5)
            (to_lower_ascii_byte b6) (to_lower_ascii_byte b7) := by
  have k7f : (0x7F7F7F7F7F7F7F7F : UInt64) = pack8 0x7F 0x7F 0x7F 0x7F 0x7F 0x7F 0x7F 0x7F := by decide
  have k80 : (0x8080808080808080 : UInt64) = pack8 0x80 0x80 0x80 0x80 0x80 0x80 0x80 0x80 := by decide
  have k3f : (0x3F3F3F3F3F3F3F3F : UInt64) = pack8 0x3F 0x3F 0x3F 0x3F 0x3F 0x3F 0x3F 0x3F := by decide
  have k25 : (0x2525252525252525 : UInt64) = pack8 0x25 0x25 0x25 0x25 0x25 0x25 0x25 0x25 := by decide
  unfold swar_to_lower_64
  dsimp only [Id.run, pure, Pure.pure]
  rw [k7f, k80, k3f, k25, pack8_and, pack8_not, pack8_and]
  rw [pack8_add_no_carry _ _ _ _ _ _ _ _ 0x3F
        (by have := u8_and7f_le b0; change _ + 63 < 256; omega)
        (by have := u8_and7f_le b1; change _ + 63 < 256; omega)
        (by have := u8_and7f_le b2; change _ + 63 < 256; omega)
        (by have := u8_and7f_le b3; change _ + 63 < 256; omega)
        (by have := u8_and7f_le b4; change _ + 63 < 256; omega)
        (by have := u8_and7f_le b5; change _ + 63 < 256; omega)
        (by have := u8_and7f_le b6; change _ + 63 < 256; omega)
        (by have := u8_and7f_le b7; change _ + 63 < 256; omega)]
  rw [pack8_add_no_carry _ _ _ _ _ _ _ _ 0x25
        (by have := u8_and7f_le b0; change _ + 37 < 256; omega)
        (by have := u8_and7f_le b1; change _ + 37 < 256; omega)
        (by have := u8_and7f_le b2; change _ + 37 < 256; omega)
        (by have := u8_and7f_le b3; change _ + 37 < 256; omega)
        (by have := u8_and7f_le b4; change _ + 37 < 256; omega)
        (by have := u8_and7f_le b5; change _ + 37 < 256; omega)
        (by have := u8_and7f_le b6; change _ + 37 < 256; omega)
        (by have := u8_and7f_le b7; change _ + 37 < 256; omega)]
  rw [pack8_not, pack8_and, pack8_and]
  rw [pack8_shr2_high_mask _ _ _ _ _ _ _ _
        (u8_high_mask_0_or_80 _ b0) (u8_high_mask_0_or_80 _ b1)
        (u8_high_mask_0_or_80 _ b2) (u8_high_mask_0_or_80 _ b3)
        (u8_high_mask_0_or_80 _ b4) (u8_high_mask_0_or_80 _ b5)
        (u8_high_mask_0_or_80 _ b6) (u8_high_mask_0_or_80 _ b7)]
  rw [pack8_or]
  change pack8 (swar_lower_byte b0) (swar_lower_byte b1) (swar_lower_byte b2) (swar_lower_byte b3)
    (swar_lower_byte b4) (swar_lower_byte b5) (swar_lower_byte b6) (swar_lower_byte b7) = _
  simp only [swar_lower_byte_eq]

-- Exact 8-lane SWAR correctness: `swar_to_upper_64` applies `to_upper_ascii_byte` independently to all 8 lanes.
theorem swar_to_upper_64_all_lanes (b0 b1 b2 b3 b4 b5 b6 b7 : UInt8) :
    swar_to_upper_64 (pack8 b0 b1 b2 b3 b4 b5 b6 b7) =
      pack8 (to_upper_ascii_byte b0) (to_upper_ascii_byte b1)
            (to_upper_ascii_byte b2) (to_upper_ascii_byte b3)
            (to_upper_ascii_byte b4) (to_upper_ascii_byte b5)
            (to_upper_ascii_byte b6) (to_upper_ascii_byte b7) := by
  have k7f : (0x7F7F7F7F7F7F7F7F : UInt64) = pack8 0x7F 0x7F 0x7F 0x7F 0x7F 0x7F 0x7F 0x7F := by decide
  have k80 : (0x8080808080808080 : UInt64) = pack8 0x80 0x80 0x80 0x80 0x80 0x80 0x80 0x80 := by decide
  have k1f : (0x1F1F1F1F1F1F1F1F : UInt64) = pack8 0x1F 0x1F 0x1F 0x1F 0x1F 0x1F 0x1F 0x1F := by decide
  have k05 : (0x0505050505050505 : UInt64) = pack8 0x05 0x05 0x05 0x05 0x05 0x05 0x05 0x05 := by decide
  unfold swar_to_upper_64
  dsimp only [Id.run, pure, Pure.pure]
  rw [k7f, k80, k1f, k05, pack8_and, pack8_not, pack8_and]
  rw [pack8_add_no_carry _ _ _ _ _ _ _ _ 0x1F
        (by have := u8_and7f_le b0; change _ + 31 < 256; omega)
        (by have := u8_and7f_le b1; change _ + 31 < 256; omega)
        (by have := u8_and7f_le b2; change _ + 31 < 256; omega)
        (by have := u8_and7f_le b3; change _ + 31 < 256; omega)
        (by have := u8_and7f_le b4; change _ + 31 < 256; omega)
        (by have := u8_and7f_le b5; change _ + 31 < 256; omega)
        (by have := u8_and7f_le b6; change _ + 31 < 256; omega)
        (by have := u8_and7f_le b7; change _ + 31 < 256; omega)]
  rw [pack8_add_no_carry _ _ _ _ _ _ _ _ 0x05
        (by have := u8_and7f_le b0; change _ + 5 < 256; omega)
        (by have := u8_and7f_le b1; change _ + 5 < 256; omega)
        (by have := u8_and7f_le b2; change _ + 5 < 256; omega)
        (by have := u8_and7f_le b3; change _ + 5 < 256; omega)
        (by have := u8_and7f_le b4; change _ + 5 < 256; omega)
        (by have := u8_and7f_le b5; change _ + 5 < 256; omega)
        (by have := u8_and7f_le b6; change _ + 5 < 256; omega)
        (by have := u8_and7f_le b7; change _ + 5 < 256; omega)]
  rw [pack8_not, pack8_and, pack8_and]
  rw [pack8_shr2_high_mask _ _ _ _ _ _ _ _
        (u8_high_mask_0_or_80 _ b0) (u8_high_mask_0_or_80 _ b1)
        (u8_high_mask_0_or_80 _ b2) (u8_high_mask_0_or_80 _ b3)
        (u8_high_mask_0_or_80 _ b4) (u8_high_mask_0_or_80 _ b5)
        (u8_high_mask_0_or_80 _ b6) (u8_high_mask_0_or_80 _ b7)]
  rw [pack8_xor]
  change pack8 (swar_upper_byte b0) (swar_upper_byte b1) (swar_upper_byte b2) (swar_upper_byte b3)
    (swar_upper_byte b4) (swar_upper_byte b5) (swar_upper_byte b6) (swar_upper_byte b7) = _
  simp only [swar_upper_byte_eq]

private theorem u64_eq_pack8 (v : UInt64) :
    v = pack8 (UInt8.ofNat (v.toNat % 256))
              (UInt8.ofNat ((v.toNat / 2 ^ 8) % 256))
              (UInt8.ofNat ((v.toNat / 2 ^ 16) % 256))
              (UInt8.ofNat ((v.toNat / 2 ^ 24) % 256))
              (UInt8.ofNat ((v.toNat / 2 ^ 32) % 256))
              (UInt8.ofNat ((v.toNat / 2 ^ 40) % 256))
              (UInt8.ofNat ((v.toNat / 2 ^ 48) % 256))
              (UInt8.ofNat ((v.toNat / 2 ^ 56) % 256)) := by
  have hv : v.toNat < 2 ^ 64 := v.toBitVec.isLt
  apply UInt64.eq_of_toBitVec_eq; apply BitVec.eq_of_toNat_eq
  change v.toNat = (pack8 _ _ _ _ _ _ _ _).toNat
  rw [pack8_eq_sum]
  simp only [UInt8.toNat_ofNat', Nat.mod_mod]
  omega

theorem swar_to_lower_64_idempotent (v : UInt64) :
    swar_to_lower_64 (swar_to_lower_64 v) = swar_to_lower_64 v := by
  conv => lhs; rw [u64_eq_pack8 v]
  conv => rhs; rw [u64_eq_pack8 v]
  rw [swar_to_lower_64_all_lanes, swar_to_lower_64_all_lanes]
  simp only [to_lower_ascii_byte_idempotent]

theorem to_lower_ascii_size (src out : Array UInt8) :
    (to_lower_ascii src out).size = out.size + src.size := by
  have hrun : ∀ (l : List UInt8) (acc : Array UInt8),
      (forIn (m := Id) l acc fun b r => pure (ForInStep.yield (r.push (to_lower_ascii_byte b)))).run.size =
        acc.size + l.length := by
    intro l acc
    induction l generalizing acc with
    | nil => simp [List.forIn_nil, Id.run, pure, Pure.pure]
    | cons x xs ih =>
      have hstep : (forIn (m := Id) (x :: xs) acc fun b r =>
          pure (ForInStep.yield (r.push (to_lower_ascii_byte b)))).run =
          (forIn (m := Id) xs (acc.push (to_lower_ascii_byte x)) fun b r =>
            pure (ForInStep.yield (r.push (to_lower_ascii_byte b)))).run := by
        simp [List.forIn_cons, bind, pure, Pure.pure, Id.run]
      rw [hstep, ih (acc.push (to_lower_ascii_byte x)), Array.size_push, List.length_cons]
      omega
  unfold to_lower_ascii
  change (forIn (m := Id) src out fun b r => pure (ForInStep.yield (r.push (to_lower_ascii_byte b)))).run.size = _
  rw [← Array.forIn_toList (m := Id)]
  exact hrun src.toList out

end WingProofs.CoreBytesCaseProps
