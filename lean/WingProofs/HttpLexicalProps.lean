-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

-- Formal proofs over `WingProofs.Gen.HttpLexical`
-- (translated from goose-wing/http/headers/lexical.goose).
-- Covers RFC 9110 §5.5/§5.6.2 & RFC 9112 SWAR invariants: `swar_to_lower_64` equivalence
-- to bytewise ASCII lowercase over all `u64`, `swar_has_zero_byte` / `swar_has_byte` /
-- `swar_has_ctl_or_del` exactness, `hash_header_name`, `advance_crlf`, and `read_le_u64`.
import WingProofs.Gen.HttpLexical

namespace WingProofs.HttpLexicalProps

open Hiss
open WingProofs.Gen.HttpLexical

-- Ground-truth checks (RFC 9110 §5.5, §5.6.2, RFC 9112).
#guard swar_to_lower_64 0x4142435A405B61C1 == 0x6162637A405B61C1 -- "ABCZ@[a\xC1" -> "abcz@[a\xC1"
#guard swar_to_lower_64 0x485454502F312E31 == 0x687474702F312E31 -- "HTTP/1.1" -> "http/1.1"
#guard swar_has_zero_byte 0x0102030405060708 == false
#guard swar_has_zero_byte 0x0102030005060708 == true
#guard swar_has_ctl_or_del 0x4142434445464748 == false
#guard swar_has_ctl_or_del 0x414243444546477F == true
#guard swar_has_ctl_or_del 0x4142434445464709 == true -- HTAB (< 0x20) triggers SWAR slow path
#guard hash_header_name #[72, 111, 115, 116] == hash_header_name #[104, 111, 115, 116] -- "Host" == "host"
#guard advance_crlf #[0x0D, 0x0A] 0 0 false == .ok (true, 2)
#guard advance_crlf #[0x0A] 0 0 false == .ok (false, 0)
#guard advance_crlf #[0x0A] 0 0 true == .ok (true, 1)
#guard advance_crlf #[0x0D] 0 0 true == .ok (false, 0)
#guard advance_crlf #[0x0D, 0x58] 0 0 true == .ok (false, 0)
#guard read_le_u64 #[1, 2, 3, 4, 5, 6, 7, 8] 0 == .ok 0x0807060504030201
#guard read_le_u64 #[1, 2, 3] 0 == .ok 0

/-- Bytewise ASCII lowercase reference specification. -/
def asciiLowerByte (b : UInt8) : UInt8 :=
  if b >= 65 && b <= 90 then b ||| 0x20 else b

/-- Reference 8-byte lane-wise ASCII lowercase on `UInt64`. -/
def refLower64 (v : UInt64) : UInt64 :=
  let lane (s : UInt64) : UInt64 :=
    let b : UInt64 := (v >>> s) &&& 0xFF
    let lo : UInt64 := if b >= 65 && b <= 90 then b ||| 0x20 else b
    lo <<< s
  lane 0 ||| lane 8 ||| lane 16 ||| lane 24 ||| lane 32 ||| lane 40 ||| lane 48 ||| lane 56

private def swarLowerByte (b : UInt8) : UInt8 :=
  let ascii := b &&& 0x7F
  let not_high := (~~~b) &&& 0x80
  let is_upper := (ascii + 0x3F) &&& (~~~(ascii + 0x25)) &&& not_high
  b ||| (is_upper >>> 2)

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

private theorem swarLowerByte_eq (b : UInt8) : swarLowerByte b = asciiLowerByte b :=
  beq_iff_eq.mp (u8_forall_fin (fun x => swarLowerByte x == asciiLowerByte x) (by decide) b)

private theorem asciiLowerByte_idem (b : UInt8) :
    asciiLowerByte (asciiLowerByte b) = asciiLowerByte b :=
  beq_iff_eq.mp (u8_forall_fin (fun x => asciiLowerByte (asciiLowerByte x) == asciiLowerByte x) (by decide) b)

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
  apply Nat.eq_of_testBit_eq; intro i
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
        b4.toNat * 2 ^ 32 + b5.toNat * 2 ^ 40 + b6.toNat * 2 ^ 48 + b7.toNat * 2 ^ 56 < 2 ^ 64 := by omega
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
  rw [Nat.mod_eq_of_lt (by omega)]; omega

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
  have := Nat.mod_lt b.toNat (by omega : 0 < 2 ^ 7); omega

private theorem pack8_7f : pack8 0x7F 0x7F 0x7F 0x7F 0x7F 0x7F 0x7F 0x7F = 0x7F7F7F7F7F7F7F7F := by decide
private theorem pack8_80 : pack8 0x80 0x80 0x80 0x80 0x80 0x80 0x80 0x80 = 0x8080808080808080 := by decide
private theorem pack8_3f : pack8 0x3F 0x3F 0x3F 0x3F 0x3F 0x3F 0x3F 0x3F = 0x3F3F3F3F3F3F3F3F := by decide
private theorem pack8_25 : pack8 0x25 0x25 0x25 0x25 0x25 0x25 0x25 0x25 = 0x2525252525252525 := by decide

private theorem swar_lower_pack8 (b0 b1 b2 b3 b4 b5 b6 b7 : UInt8) :
    swar_to_lower_64 (pack8 b0 b1 b2 b3 b4 b5 b6 b7) =
      pack8 (swarLowerByte b0) (swarLowerByte b1) (swarLowerByte b2) (swarLowerByte b3)
            (swarLowerByte b4) (swarLowerByte b5) (swarLowerByte b6) (swarLowerByte b7) := by
  have hle0 := u8_and7f_le b0; have hle1 := u8_and7f_le b1
  have hle2 := u8_and7f_le b2; have hle3 := u8_and7f_le b3
  have hle4 := u8_and7f_le b4; have hle5 := u8_and7f_le b5
  have hle6 := u8_and7f_le b6; have hle7 := u8_and7f_le b7
  unfold swar_to_lower_64 swarLowerByte
  dsimp only [Id.run, pure, Pure.pure]
  have c3f : (0x3F : UInt8).toNat = 63 := rfl
  have c25 : (0x25 : UInt8).toNat = 37 := rfl
  rw [shr_u64_nat_eq, show UInt64.ofNat (2 % 64) = 2 from rfl,
    ← pack8_7f, ← pack8_80, ← pack8_3f, ← pack8_25,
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

private theorem refLower64_pack8 (b0 b1 b2 b3 b4 b5 b6 b7 : UInt8) :
    refLower64 (pack8 b0 b1 b2 b3 b4 b5 b6 b7) =
      pack8 (asciiLowerByte b0) (asciiLowerByte b1) (asciiLowerByte b2) (asciiLowerByte b3)
            (asciiLowerByte b4) (asciiLowerByte b5) (asciiLowerByte b6) (asciiLowerByte b7) := by
  have hb : ∀ b : UInt8, b.toNat < 256 := fun b => b.toBitVec.isLt
  have h0 := hb b0; have h1 := hb b1; have h2 := hb b2; have h3 := hb b3
  have h4 := hb b4; have h5 := hb b5; have h6 := hb b6; have h7 := hb b7
  have hlane_ex : ∀ (s : UInt64) (bk : UInt8),
      ((pack8 b0 b1 b2 b3 b4 b5 b6 b7 >>> s) &&& 0xFF).toNat = bk.toNat →
      ((pack8 b0 b1 b2 b3 b4 b5 b6 b7 >>> s) &&& 0xFF) = (Hiss.cast bk : UInt64) := by
    intro s bk heq
    apply UInt64.eq_of_toBitVec_eq; apply BitVec.eq_of_toNat_eq
    rw [cast_u8_u64_eq]
    change ((pack8 b0 b1 b2 b3 b4 b5 b6 b7 >>> s) &&& 0xFF).toNat = (bk.toBitVec.setWidth 64).toNat
    rw [BitVec.toNat_setWidth, Nat.mod_eq_of_lt (Nat.lt_trans bk.toBitVec.isLt (by omega))]; exact heq
  have hl_toNat : ∀ (k : Nat), k < 8 →
      ((pack8 b0 b1 b2 b3 b4 b5 b6 b7 >>> UInt64.ofNat (8 * k)) &&& 0xFF).toNat =
        ((b0.toNat + b1.toNat * 2 ^ 8 + b2.toNat * 2 ^ 16 + b3.toNat * 2 ^ 24 +
          b4.toNat * 2 ^ 32 + b5.toNat * 2 ^ 40 + b6.toNat * 2 ^ 48 + b7.toNat * 2 ^ 56) / 2 ^ (8 * k)) % 256 := by
    intro k hk
    rw [UInt64.toNat_and, UInt64.toNat_shiftRight, UInt64.toNat_ofNat',
      Nat.mod_eq_of_lt (by omega : 8 * k < 2 ^ 64), Nat.mod_eq_of_lt (by omega : 8 * k < 64),
      Nat.shiftRight_eq_div_pow, show (0xFF : UInt64).toNat = 2 ^ 8 - 1 from rfl,
      Nat.and_two_pow_sub_one_eq_mod, pack8_eq_sum]
  have he0 : ((pack8 b0 b1 b2 b3 b4 b5 b6 b7 >>> (0 : UInt64)) &&& 0xFF) = (Hiss.cast b0 : UInt64) :=
    hlane_ex 0 b0 (by rw [show (0 : UInt64) = UInt64.ofNat (8 * 0) from rfl, hl_toNat 0 (by decide)]; omega)
  have he1 : ((pack8 b0 b1 b2 b3 b4 b5 b6 b7 >>> (8 : UInt64)) &&& 0xFF) = (Hiss.cast b1 : UInt64) :=
    hlane_ex 8 b1 (by rw [show (8 : UInt64) = UInt64.ofNat (8 * 1) from rfl, hl_toNat 1 (by decide)]; omega)
  have he2 : ((pack8 b0 b1 b2 b3 b4 b5 b6 b7 >>> (16 : UInt64)) &&& 0xFF) = (Hiss.cast b2 : UInt64) :=
    hlane_ex 16 b2 (by rw [show (16 : UInt64) = UInt64.ofNat (8 * 2) from rfl, hl_toNat 2 (by decide)]; omega)
  have he3 : ((pack8 b0 b1 b2 b3 b4 b5 b6 b7 >>> (24 : UInt64)) &&& 0xFF) = (Hiss.cast b3 : UInt64) :=
    hlane_ex 24 b3 (by rw [show (24 : UInt64) = UInt64.ofNat (8 * 3) from rfl, hl_toNat 3 (by decide)]; omega)
  have he4 : ((pack8 b0 b1 b2 b3 b4 b5 b6 b7 >>> (32 : UInt64)) &&& 0xFF) = (Hiss.cast b4 : UInt64) :=
    hlane_ex 32 b4 (by rw [show (32 : UInt64) = UInt64.ofNat (8 * 4) from rfl, hl_toNat 4 (by decide)]; omega)
  have he5 : ((pack8 b0 b1 b2 b3 b4 b5 b6 b7 >>> (40 : UInt64)) &&& 0xFF) = (Hiss.cast b5 : UInt64) :=
    hlane_ex 40 b5 (by rw [show (40 : UInt64) = UInt64.ofNat (8 * 5) from rfl, hl_toNat 5 (by decide)]; omega)
  have he6 : ((pack8 b0 b1 b2 b3 b4 b5 b6 b7 >>> (48 : UInt64)) &&& 0xFF) = (Hiss.cast b6 : UInt64) :=
    hlane_ex 48 b6 (by rw [show (48 : UInt64) = UInt64.ofNat (8 * 6) from rfl, hl_toNat 6 (by decide)]; omega)
  have he7 : ((pack8 b0 b1 b2 b3 b4 b5 b6 b7 >>> (56 : UInt64)) &&& 0xFF) = (Hiss.cast b7 : UInt64) :=
    hlane_ex 56 b7 (by rw [show (56 : UInt64) = UInt64.ofNat (8 * 7) from rfl, hl_toNat 7 (by decide)]; omega)
  have hlow_u64 : ∀ x : UInt8,
      (if (Hiss.cast x : UInt64) >= 65 && (Hiss.cast x : UInt64) <= 90 then
        (Hiss.cast x : UInt64) ||| 0x20 else (Hiss.cast x : UInt64)) =
      (Hiss.cast (asciiLowerByte x) : UInt64) := fun x =>
    beq_iff_eq.mp (u8_forall_fin (fun b =>
      (if (Hiss.cast b : UInt64) >= 65 && (Hiss.cast b : UInt64) <= 90 then
        (Hiss.cast b : UInt64) ||| 0x20 else (Hiss.cast b : UInt64)) ==
      (Hiss.cast (asciiLowerByte b) : UInt64)) (by decide) x)
  have hsh0 : ∀ x : UInt64, x <<< (0 : UInt64) = x := fun x => by apply UInt64.eq_of_toBitVec_eq; simp
  have hshk : ∀ (x : UInt64) (s : Nat), s < 64 → x <<< UInt64.ofNat s = Hiss.shl x s := by
    intro x s hs; rw [shl_u64_nat_eq, Nat.mod_eq_of_lt hs]
  dsimp only [refLower64]
  rw [he0, he1, he2, he3, he4, he5, he6, he7]
  simp only [hlow_u64, hsh0,
    show ∀ x : UInt64, x <<< (8 : UInt64) = Hiss.shl x 8 from fun x => hshk x 8 (by decide),
    show ∀ x : UInt64, x <<< (16 : UInt64) = Hiss.shl x 16 from fun x => hshk x 16 (by decide),
    show ∀ x : UInt64, x <<< (24 : UInt64) = Hiss.shl x 24 from fun x => hshk x 24 (by decide),
    show ∀ x : UInt64, x <<< (32 : UInt64) = Hiss.shl x 32 from fun x => hshk x 32 (by decide),
    show ∀ x : UInt64, x <<< (40 : UInt64) = Hiss.shl x 40 from fun x => hshk x 40 (by decide),
    show ∀ x : UInt64, x <<< (48 : UInt64) = Hiss.shl x 48 from fun x => hshk x 48 (by decide),
    show ∀ x : UInt64, x <<< (56 : UInt64) = Hiss.shl x 56 from fun x => hshk x 56 (by decide)]
  rfl

/-- `swar_to_lower_64` matches bytewise ASCII lowercase across all 8 lanes for every `UInt64`
(including high-bit bytes `0x80..0xFF`, `'@' = 0x40`, and `'[' = 0x5B`). -/
theorem swar_to_lower_64_spec (v : UInt64) :
    swar_to_lower_64 v = refLower64 v := by
  rw [← pack8_unpack v, swar_lower_pack8, refLower64_pack8]
  simp only [swarLowerByte_eq]

theorem swar_to_lower_64_idempotent (v : UInt64) :
    swar_to_lower_64 (swar_to_lower_64 v) = swar_to_lower_64 v := by
  rw [← pack8_unpack v, swar_lower_pack8, swar_lower_pack8]
  simp only [swarLowerByte_eq, asciiLowerByte_idem]

/-- Predicate: at least one of the 8 bytes of `w` satisfies `p`. -/
def anyByte (w : UInt64) (p : UInt64 → Bool) : Bool :=
  p ((w >>> 0) &&& 0xFF) || p ((w >>> 8) &&& 0xFF) || p ((w >>> 16) &&& 0xFF) || p ((w >>> 24) &&& 0xFF) ||
  p ((w >>> 32) &&& 0xFF) || p ((w >>> 40) &&& 0xFF) || p ((w >>> 48) &&& 0xFF) || p ((w >>> 56) &&& 0xFF)

private def mask8 : Nat → Nat
  | 0 => 0
  | n + 1 => 1 + 256 * mask8 n

private theorem testBit_128_ne_7 (i : Nat) (hi : i ≠ 7) : (128 : Nat).testBit i = false := by
  rw [Nat.testBit_eq_decide_div_mod_eq]
  by_cases hlt7 : i < 7
  · have hd : 128 = 2 ^ (7 - i) * 2 ^ i := by
      rw [← Nat.pow_add, show 7 - i + i = 7 by omega]
    rw [hd, Nat.mul_div_cancel _ (Nat.two_pow_pos i)]
    have : 2 ^ (7 - i) = 2 * 2 ^ (7 - i - 1) := by
      rw [← Nat.pow_succ']; congr 1; omega
    simp; omega
  · have : 128 < 2 ^ i :=
      Nat.lt_of_le_of_lt (show 128 ≤ 2 ^ 7 by decide)
        (Nat.pow_lt_pow_right (by decide) (by omega))
    simp [Nat.div_eq_of_lt this]

private theorem mod_256_and (a b : Nat) : (a &&& b) % 256 = (a % 256) &&& (b % 256) := by
  apply Nat.eq_of_testBit_eq; intro i
  rw [show (256 : Nat) = 2 ^ 8 from rfl]
  by_cases hi : i < 8
  · simp only [Nat.testBit_mod_two_pow, Nat.testBit_and, hi, decide_true, Bool.true_and]
  · simp only [Nat.testBit_mod_two_pow, Nat.testBit_and, hi, decide_false, Bool.false_and]

private theorem div_256_and (a b : Nat) : (a &&& b) / 256 = (a / 256) &&& (b / 256) := by
  apply Nat.eq_of_testBit_eq; intro i
  have h1 : ∀ x : Nat, (x / 256).testBit i = x.testBit (i + 8) := by
    intro x
    rw [show 256 = 2 ^ 8 from rfl, ← Nat.shiftRight_eq_div_pow, Nat.testBit_shiftRight,
      Nat.add_comm]
  rw [h1, Nat.testBit_and, Nat.testBit_and, h1, h1]

private theorem low_byte_under_k_false (b k : Nat) (hb : b < 256) (hk : 1 ≤ k) (hkl : k ≤ 128) (hge : k ≤ b) :
    ((b - k) &&& (255 - b)) &&& 128 = 0 := by
  have ht : (((b - k) &&& (255 - b)) &&& 128).testBit 7 = false := by
    rw [Nat.testBit_and, Nat.testBit_and]
    by_cases h128 : b < 128
    · have h0 : (b - k).testBit 7 = false := by
        rw [Nat.testBit_eq_decide_div_mod_eq]; simp; omega
      simp [h0]
    · have h0 : (255 - b).testBit 7 = false := by
        rw [Nat.testBit_eq_decide_div_mod_eq]; simp; omega
      simp [h0]
  apply Nat.eq_of_testBit_eq; intro i
  simp only [Nat.zero_testBit]
  by_cases hi : i = 7
  · subst hi; exact ht
  · rw [Nat.testBit_and, testBit_128_ne_7 i hi, Bool.and_false]

private theorem low_byte_under_k_true (b k : Nat) (hk : 1 ≤ k) (hkl : k ≤ 128) (hlt : b < k) :
    ((b + 256 - k) &&& (255 - b)) &&& 128 = 128 := by
  have h1 : (b + 256 - k).testBit 7 = true := by
    rw [Nat.testBit_eq_decide_div_mod_eq]; simp; omega
  have h2 : (255 - b).testBit 7 = true := by
    rw [Nat.testBit_eq_decide_div_mod_eq]; simp; omega
  apply Nat.eq_of_testBit_eq; intro i
  rw [Nat.testBit_and, Nat.testBit_and]
  by_cases hi : i = 7
  · subst hi; simp [h1, h2]
  · simp [testBit_128_ne_7 i hi]

private theorem swar_under_k_nat (n k w : Nat) (hk : 1 ≤ k) (hkl : k ≤ 128) (hw : w < 2 ^ (8 * n)) :
    ((((w + 2 ^ (8 * n) - k * mask8 n) % 2 ^ (8 * n)) &&& (2 ^ (8 * n) - 1 - w)) &&& (128 * mask8 n) ≠ 0) ↔
    ∃ i, i < n ∧ (w / 2 ^ (8 * i)) % 256 < k := by
  induction n generalizing w with
  | zero => simp [mask8]
  | succ n ih =>
    let b := w % 256
    let w' := w / 256
    have hb : b < 256 := Nat.mod_lt w (by decide)
    have hpow : 2 ^ (8 * (n + 1)) = 256 * 2 ^ (8 * n) := by
      rw [show 8 * (n + 1) = 8 + 8 * n by omega, Nat.pow_add]
    have hw' : w' < 2 ^ (8 * n) := by rw [hpow] at hw; omega
    have hw_eq : w = b + 256 * w' := by have := Nat.div_add_mod w 256; omega
    have hc_eq : k * mask8 (n + 1) = k + 256 * (k * mask8 n) := by
      simp only [mask8]
      rw [Nat.mul_add, Nat.mul_one, ← Nat.mul_assoc, Nat.mul_comm k 256, Nat.mul_assoc]
    have hhi_eq : 128 * mask8 (n + 1) = 128 + 256 * (128 * mask8 n) := by
      simp only [mask8]
      rw [Nat.mul_add, Nat.mul_one, ← Nat.mul_assoc, Nat.mul_comm 128 256, Nat.mul_assoc]
    have hc_le : k * mask8 n ≤ 2 ^ (8 * n) - 1 := by
      have : ∀ m, 128 * mask8 m ≤ 2 ^ (8 * m) - 1 := by
        intro m; induction m with
        | zero => simp [mask8]
        | succ m ih =>
          have hp : 2 ^ (8 * (m + 1)) = 256 * 2 ^ (8 * m) := by
            rw [show 8 * (m + 1) = 8 + 8 * m by omega, Nat.pow_add]
          have hm : 128 * mask8 (m + 1) = 128 + 256 * (128 * mask8 m) := by
            simp only [mask8]
            rw [Nat.mul_add, Nat.mul_one, ← Nat.mul_assoc, Nat.mul_comm 128 256, Nat.mul_assoc]
          have hpos : 1 ≤ 2 ^ (8 * m) := Nat.two_pow_pos (8 * m)
          omega
      have h1 : k * mask8 n ≤ 128 * mask8 n := Nat.mul_le_mul_right _ hkl
      exact Nat.le_trans h1 (this n)
    have hnot_eq : 2 ^ (8 * (n + 1)) - 1 - w = (255 - b) + 256 * (2 ^ (8 * n) - 1 - w') := by
      rw [hpow, hw_eq]; omega
    by_cases hbk : b < k
    · constructor
      · intro _; exact ⟨0, by omega, by simpa [b] using hbk⟩
      · intro _
        have hsub_eq : w + 2 ^ (8 * (n + 1)) - k * mask8 (n + 1) =
            (b + 256 - k) + 256 * (w' + 2 ^ (8 * n) - 1 - k * mask8 n) := by
          rw [hpow, hw_eq, hc_eq]; omega
        have hlo_sub : ((w + 2 ^ (8 * (n + 1)) - k * mask8 (n + 1)) % 2 ^ (8 * (n + 1))) % 256 = b + 256 - k := by
          rw [hsub_eq, hpow, Nat.mod_mod_of_dvd _ (Nat.dvd_mul_right 256 _)]; omega
        have hlo_not : (2 ^ (8 * (n + 1)) - 1 - w) % 256 = 255 - b := by rw [hnot_eq]; omega
        have hlo_hi : (128 * mask8 (n + 1)) % 256 = 128 := by rw [hhi_eq]; omega
        have hlo_res : (((w + 2 ^ (8 * (n + 1)) - k * mask8 (n + 1)) % 2 ^ (8 * (n + 1)) &&&
            (2 ^ (8 * (n + 1)) - 1 - w)) &&& (128 * mask8 (n + 1))) % 256 = 128 := by
          rw [mod_256_and, mod_256_and, hlo_sub, hlo_not, hlo_hi]
          exact low_byte_under_k_true b k hk hkl hbk
        intro hz; rw [hz] at hlo_res; simp at hlo_res
    · have hsub_eq : w + 2 ^ (8 * (n + 1)) - k * mask8 (n + 1) =
          (b - k) + 256 * (w' + 2 ^ (8 * n) - k * mask8 n) := by
        rw [hpow, hw_eq, hc_eq]; omega
      have hmod_split : (w + 2 ^ (8 * (n + 1)) - k * mask8 (n + 1)) % 2 ^ (8 * (n + 1)) =
          (b - k) + 256 * ((w' + 2 ^ (8 * n) - k * mask8 n) % 2 ^ (8 * n)) := by
        rw [hsub_eq, hpow]
        let x := w' + 2 ^ (8 * n) - k * mask8 n
        let P := 2 ^ (8 * n)
        have hq : ((b - k) + 256 * x) / (256 * P) = x / P := by
          rw [← Nat.div_div_eq_div_mul, Nat.add_comm, Nat.mul_add_div (by decide)]
          have hb0 : (b - k) / 256 = 0 := Nat.div_eq_of_lt (by omega)
          rw [hb0, Nat.add_zero]
        have hd1 : P * (x / P) + x % P = x := Nat.div_add_mod x P
        have hd2 : (256 * P) * (((b - k) + 256 * x) / (256 * P)) + ((b - k) + 256 * x) % (256 * P) =
            (b - k) + 256 * x := Nat.div_add_mod _ _
        rw [hq, Nat.mul_assoc] at hd2
        have hcancel : 256 * (P * (x / P)) + ((b - k) + 256 * x) % (256 * P) =
            256 * (P * (x / P)) + ((b - k) + 256 * (x % P)) := by
          have h1 : 256 * (P * (x / P)) + ((b - k) + 256 * x) % (256 * P) = (b - k) + 256 * x := by
            simpa [Nat.mul_assoc] using hd2
          have h2 : 256 * (P * (x / P)) + ((b - k) + 256 * (x % P)) = (b - k) + 256 * x := by
            rw [Nat.add_comm (256 * (P * (x / P))) _, Nat.add_assoc, Nat.add_comm (256 * (x % P)) _,
              ← Nat.mul_add, hd1]
          rw [h1, h2]
        exact Nat.add_left_cancel hcancel
      have hlo_res : (((w + 2 ^ (8 * (n + 1)) - k * mask8 (n + 1)) % 2 ^ (8 * (n + 1)) &&&
          (2 ^ (8 * (n + 1)) - 1 - w)) &&& (128 * mask8 (n + 1))) % 256 = 0 := by
        rw [mod_256_and, mod_256_and, hmod_split, hnot_eq, hhi_eq]
        have h1' : ((b - k) + 256 * ((w' + 2 ^ (8 * n) - k * mask8 n) % 2 ^ (8 * n))) % 256 = b - k := by
          rw [Nat.add_mul_mod_self_left, Nat.mod_eq_of_lt (by omega)]
        have h2' : ((255 - b) + 256 * (2 ^ (8 * n) - 1 - w')) % 256 = 255 - b := by
          rw [Nat.add_mul_mod_self_left, Nat.mod_eq_of_lt (by omega)]
        have h3' : (128 + 256 * (128 * mask8 n)) % 256 = 128 := by
          rw [Nat.add_mul_mod_self_left]
        rw [h1', h2', h3']
        exact low_byte_under_k_false b k hb hk hkl (by omega)
      have hhi_res : (((w + 2 ^ (8 * (n + 1)) - k * mask8 (n + 1)) % 2 ^ (8 * (n + 1)) &&&
          (2 ^ (8 * (n + 1)) - 1 - w)) &&& (128 * mask8 (n + 1))) / 256 =
          (((w' + 2 ^ (8 * n) - k * mask8 n) % 2 ^ (8 * n) &&&
            (2 ^ (8 * n) - 1 - w')) &&& (128 * mask8 n)) := by
        rw [div_256_and, div_256_and, hmod_split, hnot_eq, hhi_eq]
        have h1 : ((b - k) + 256 * ((w' + 2 ^ (8 * n) - k * mask8 n) % 2 ^ (8 * n))) / 256 =
            (w' + 2 ^ (8 * n) - k * mask8 n) % 2 ^ (8 * n) := by omega
        have h2 : ((255 - b) + 256 * (2 ^ (8 * n) - 1 - w')) / 256 = 2 ^ (8 * n) - 1 - w' := by omega
        have h3 : (128 + 256 * (128 * mask8 n)) / 256 = 128 * mask8 n := by omega
        rw [h1, h2, h3]
      have hne_iff :
          ((((w + 2 ^ (8 * (n + 1)) - k * mask8 (n + 1)) % 2 ^ (8 * (n + 1)) &&&
            (2 ^ (8 * (n + 1)) - 1 - w)) &&& (128 * mask8 (n + 1))) ≠ 0) ↔
          ((((w' + 2 ^ (8 * n) - k * mask8 n) % 2 ^ (8 * n) &&&
            (2 ^ (8 * n) - 1 - w')) &&& (128 * mask8 n)) ≠ 0) := by
        rw [← hhi_res]
        let z := (((w + 2 ^ (8 * (n + 1)) - k * mask8 (n + 1)) % 2 ^ (8 * (n + 1)) &&&
          (2 ^ (8 * (n + 1)) - 1 - w)) &&& (128 * mask8 (n + 1)))
        have hzd : 256 * (z / 256) + z % 256 = z := Nat.div_add_mod z 256
        constructor
        · intro hne hz; apply hne
          change z = 0; change z / 256 = 0 at hz; change z % 256 = 0 at hlo_res; omega
        · intro hne hz; apply hne; change z = 0 at hz; change z / 256 = 0; simp [hz]
      rw [hne_iff, ih w' hw']
      constructor
      · rintro ⟨i, hi, hlt⟩
        refine ⟨i + 1, by omega, ?_⟩
        rw [show 8 * (i + 1) = 8 + 8 * i by omega, Nat.pow_add, ← Nat.div_div_eq_div_mul]
        exact hlt
      · rintro ⟨i, hi, hlt⟩
        cases i with
        | zero => simp at hlt; omega
        | succ i =>
          refine ⟨i, by omega, ?_⟩
          rw [show 8 * (i + 1) = 8 + 8 * i by omega, Nat.pow_add, ← Nat.div_div_eq_div_mul] at hlt
          exact hlt

private theorem exists_lt8_iff (p : Nat → Prop) :
    (∃ i, i < 8 ∧ p i) ↔ p 0 ∨ p 1 ∨ p 2 ∨ p 3 ∨ p 4 ∨ p 5 ∨ p 6 ∨ p 7 := by
  constructor
  · rintro ⟨i, hi, hp⟩
    match i with
    | 0 => exact Or.inl hp
    | 1 => exact Or.inr (Or.inl hp)
    | 2 => exact Or.inr (Or.inr (Or.inl hp))
    | 3 => exact Or.inr (Or.inr (Or.inr (Or.inl hp)))
    | 4 => exact Or.inr (Or.inr (Or.inr (Or.inr (Or.inl hp))))
    | 5 => exact Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inl hp)))))
    | 6 => exact Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inl hp))))))
    | 7 => exact Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr hp))))))
    | n + 8 => omega
  · rintro (h | h | h | h | h | h | h | h)
    · exact ⟨0, by decide, h⟩
    · exact ⟨1, by decide, h⟩
    · exact ⟨2, by decide, h⟩
    · exact ⟨3, by decide, h⟩
    · exact ⟨4, by decide, h⟩
    · exact ⟨5, by decide, h⟩
    · exact ⟨6, by decide, h⟩
    · exact ⟨7, by decide, h⟩

private theorem u64_byte_toNat (w : UInt64) (i : Nat) (hi : i < 8) :
    ((w >>> UInt64.ofNat (8 * i)) &&& 0xFF).toNat = (w.toNat / 2 ^ (8 * i)) % 256 := by
  have hi64 : (UInt64.ofNat (8 * i)).toNat = 8 * i := by
    rw [UInt64.toNat_ofNat', Nat.mod_eq_of_lt (by omega)]
  change (w.toNat >>> ((UInt64.ofNat (8 * i)).toNat % 64)) &&& 255 = (w.toNat / 2 ^ (8 * i)) % 256
  rw [hi64, Nat.mod_eq_of_lt (by omega), Nat.shiftRight_eq_div_pow, Nat.and_two_pow_sub_one_eq_mod _ 8]

private theorem u64_swar_under_k (w : UInt64) (k : Nat) (hk : 1 ≤ k) (hkl : k ≤ 128) :
    ((((w - UInt64.ofNat (k * mask8 8)) &&& (~~~w)) &&& 0x8080808080808080) != 0) =
    decide (∃ i, i < 8 ∧ (w.toNat / 2 ^ (8 * i)) % 256 < k) := by
  apply Bool.eq_iff_iff.mpr
  simp only [bne_iff_ne, decide_eq_true_eq]
  have hw : w.toNat < 2 ^ (8 * 8) := w.toBitVec.isLt
  have hsub : (w - UInt64.ofNat (k * mask8 8)).toNat = (w.toNat + 2 ^ 64 - k * mask8 8) % 2 ^ 64 := by
    have hck : k * mask8 8 < 2 ^ 64 := by
      have h1 : k * mask8 8 ≤ 128 * mask8 8 := Nat.mul_le_mul_right _ hkl
      have h2 : 128 * mask8 8 < 2 ^ 64 := by decide
      omega
    have hof : (UInt64.ofNat (k * mask8 8)).toNat = k * mask8 8 := by
      rw [UInt64.toNat_ofNat', Nat.mod_eq_of_lt hck]
    have hs := BitVec.toNat_sub w.toBitVec (UInt64.ofNat (k * mask8 8)).toBitVec
    change (w.toBitVec - (UInt64.ofNat (k * mask8 8)).toBitVec).toNat = _
    rw [hs]
    change (2 ^ 64 - (UInt64.ofNat (k * mask8 8)).toNat + w.toNat) % 2 ^ 64 = _
    rw [hof]
    congr 1; omega
  have hnot : (~~~w).toNat = 2 ^ 64 - 1 - w.toNat := by
    change (~~~w.toBitVec).toNat = _; rw [BitVec.toNat_not]; rfl
  have hne : ((((w - UInt64.ofNat (k * mask8 8)) &&& (~~~w)) &&& 0x8080808080808080) ≠ 0) ↔
      ((((w - UInt64.ofNat (k * mask8 8)) &&& (~~~w)) &&& 0x8080808080808080).toNat ≠ 0) := by
    constructor
    · intro h hz; apply h; apply UInt64.eq_of_toBitVec_eq; exact BitVec.eq_of_toNat_eq hz
    · intro h hz; exact h (congrArg UInt64.toNat hz)
  rw [hne]
  change ((((w - UInt64.ofNat (k * mask8 8)).toNat &&& (~~~w).toNat) &&& 0x8080808080808080) ≠ 0) ↔ _
  rw [hsub, hnot]
  exact swar_under_k_nat 8 k w.toNat hk hkl hw

/-- Exactness of branchless `swar_has_zero_byte` over all `2^64` words. -/
theorem swar_has_zero_byte_spec (w : UInt64) :
    swar_has_zero_byte w = anyByte w (fun b => b == 0) := by
  dsimp only [swar_has_zero_byte, anyByte, Id.run, pure, Pure.pure]
  rw [show (0x0101010101010101 : UInt64) = UInt64.ofNat (1 * mask8 8) from rfl,
    u64_swar_under_k w 1 (by decide) (by decide)]
  apply Bool.eq_iff_iff.mpr
  simp only [decide_eq_true_eq, exists_lt8_iff, Bool.or_eq_true, beq_iff_eq]
  have hlane : ∀ i, i < 8 → ((w.toNat / 2 ^ (8 * i)) % 256 < 1 ↔ ((w >>> UInt64.ofNat (8 * i)) &&& 0xFF) = 0) := by
    intro i hi
    have hb := u64_byte_toNat w i hi
    constructor
    · intro hlt; apply UInt64.eq_of_toBitVec_eq; apply BitVec.eq_of_toNat_eq
      change ((w >>> UInt64.ofNat (8 * i)) &&& 0xFF).toNat = 0
      omega
    · intro heq
      have h0 : ((w >>> UInt64.ofNat (8 * i)) &&& 0xFF).toNat = 0 := congrArg UInt64.toNat heq
      omega
  simp only [hlane 0 (by decide), hlane 1 (by decide), hlane 2 (by decide), hlane 3 (by decide),
    hlane 4 (by decide), hlane 5 (by decide), hlane 6 (by decide), hlane 7 (by decide)]
  change (_ ∨ _ ∨ _ ∨ _ ∨ _ ∨ _ ∨ _ ∨ _) ↔ ((((((_ ∨ _) ∨ _) ∨ _) ∨ _) ∨ _) ∨ _) ∨ _
  constructor
  · rintro (h | h | h | h | h | h | h | h)
    · exact Or.inl (Or.inl (Or.inl (Or.inl (Or.inl (Or.inl (Or.inl h))))))
    · exact Or.inl (Or.inl (Or.inl (Or.inl (Or.inl (Or.inl (Or.inr h))))))
    · exact Or.inl (Or.inl (Or.inl (Or.inl (Or.inl (Or.inr h)))))
    · exact Or.inl (Or.inl (Or.inl (Or.inl (Or.inr h))))
    · exact Or.inl (Or.inl (Or.inl (Or.inr h)))
    · exact Or.inl (Or.inl (Or.inr h))
    · exact Or.inl (Or.inr h)
    · exact Or.inr h
  · rintro (((((((h | h) | h) | h) | h) | h) | h) | h)
    · exact Or.inl h
    · exact Or.inr (Or.inl h)
    · exact Or.inr (Or.inr (Or.inl h))
    · exact Or.inr (Or.inr (Or.inr (Or.inl h)))
    · exact Or.inr (Or.inr (Or.inr (Or.inr (Or.inl h))))
    · exact Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inl h)))))
    · exact Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inl h))))))
    · exact Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr h))))))

private theorem mask8_byte (b i : Nat) (hb : b < 256) (hi : i < 8) :
    ((b * mask8 8) / 2 ^ (8 * i)) % 256 = b := by
  have : ∀ n j, j < n → ((b * mask8 n) / 2 ^ (8 * j)) % 256 = b := by
    intro n; induction n with
    | zero => intro j hj; omega
    | succ n ih =>
      intro j hj
      have hm : b * mask8 (n + 1) = b + 256 * (b * mask8 n) := by
        simp only [mask8]
        rw [Nat.mul_add, Nat.mul_one, ← Nat.mul_assoc, Nat.mul_comm b 256, Nat.mul_assoc]
      cases j with
      | zero => simp [hm]; omega
      | succ j =>
        rw [show 8 * (j + 1) = 8 + 8 * j by omega, Nat.pow_add, ← Nat.div_div_eq_div_mul, hm]
        have hd : (b + 256 * (b * mask8 n)) / 2 ^ 8 = b * mask8 n := by
          change (b + 256 * (b * mask8 n)) / 256 = b * mask8 n; omega
        rw [hd]; exact ih j (by omega)
  exact this 8 i hi

private theorem u64_xor_byte_zero_iff (w : UInt64) (b : UInt8) (i : Nat) (hi : i < 8) :
    (((w ^^^ (0x0101010101010101 * b.toUInt64)) >>> UInt64.ofNat (8 * i)) &&& 0xFF == 0) =
    (((w >>> UInt64.ofNat (8 * i)) &&& 0xFF) == b.toUInt64) := by
  have hb : b.toNat < 256 := b.toBitVec.isLt
  have hmul : (0x0101010101010101 * b.toUInt64).toNat = b.toNat * mask8 8 := by
    have hlt : mask8 8 * b.toNat < 2 ^ 64 := by
      have : mask8 8 * 255 < 2 ^ 64 := by decide
      have : mask8 8 * b.toNat ≤ mask8 8 * 255 := Nat.mul_le_mul_left _ (by omega)
      omega
    rw [UInt64.toNat_mul, show (0x0101010101010101 : UInt64).toNat = mask8 8 from rfl,
      show b.toUInt64.toNat = b.toNat from rfl, Nat.mod_eq_of_lt hlt, Nat.mul_comm]
  apply Bool.eq_iff_iff.mpr
  simp only [beq_iff_eq]
  have hx : (((w ^^^ (0x0101010101010101 * b.toUInt64)) >>> UInt64.ofNat (8 * i)) &&& 0xFF).toNat =
      (((w >>> UInt64.ofNat (8 * i)) &&& 0xFF).toNat) ^^^ b.toNat := by
    rw [u64_byte_toNat _ i hi, u64_byte_toNat w i hi]
    change ((w.toNat ^^^ (0x0101010101010101 * b.toUInt64).toNat) / 2 ^ (8 * i)) % 256 = _
    rw [hmul]
    apply Nat.eq_of_testBit_eq; intro k
    have htb : ∀ x : Nat, ((x / 2 ^ (8 * i)) % 256).testBit k =
        if k < 8 then x.testBit (8 * i + k) else false := by
      intro x
      rw [show (256 : Nat) = 2 ^ 8 from rfl]
      by_cases hk : k < 8
      · simp only [hk, ↓reduceIte, Nat.testBit_mod_two_pow, decide_true, Bool.true_and,
          ← Nat.shiftRight_eq_div_pow, Nat.testBit_shiftRight]
      · simp only [hk, ↓reduceIte, Nat.testBit_mod_two_pow, decide_false, Bool.false_and]
    rw [htb, Nat.testBit_xor, Nat.testBit_xor, htb]
    have hmb : ((b.toNat * mask8 8) / 2 ^ (8 * i) % 256).testBit k = b.toNat.testBit k :=
      congrArg (fun x => Nat.testBit x k) (mask8_byte b.toNat i hb hi)
    have hmb' : (if k < 8 then (b.toNat * mask8 8).testBit (8 * i + k) else false) = b.toNat.testBit k := by
      rw [← htb (b.toNat * mask8 8)]
      exact hmb
    by_cases hk : k < 8
    · simp only [hk, ↓reduceIte] at hmb' ⊢
      rw [hmb']
    · simp only [hk, ↓reduceIte, Bool.false_xor]
      have hb_lt : b.toNat < 2 ^ k :=
        Nat.lt_of_lt_of_le (show b.toNat < 2 ^ 8 from hb)
          (Nat.pow_le_pow_right (by decide) (show 8 ≤ k by omega))
      exact (Nat.testBit_lt_two_pow hb_lt).symm
  constructor
  · intro hz
    have hzn := congrArg UInt64.toNat hz; change _ = 0 at hzn; rw [hx] at hzn
    apply UInt64.eq_of_toBitVec_eq; apply BitVec.eq_of_toNat_eq
    apply Nat.eq_of_testBit_eq; intro k
    have := congrArg (fun x => Nat.testBit x k) hzn
    simp only [Nat.testBit_xor, Nat.zero_testBit] at this
    cases h1 : ((w >>> UInt64.ofNat (8 * i)) &&& 0xFF).toNat.testBit k <;>
      cases h2 : b.toNat.testBit k <;> simp_all
  · intro heq
    have heqn : ((w >>> UInt64.ofNat (8 * i)) &&& 0xFF).toNat = b.toNat := congrArg UInt64.toNat heq
    apply UInt64.eq_of_toBitVec_eq; apply BitVec.eq_of_toNat_eq
    change (((w ^^^ (0x0101010101010101 * b.toUInt64)) >>> UInt64.ofNat (8 * i)) &&& 0xFF).toNat = 0
    rw [hx, heqn, Nat.xor_self]

/-- Exactness of branchless `swar_has_byte` over all `w : UInt64` and `b : UInt8`. -/
theorem swar_has_byte_spec (w : UInt64) (b : UInt8) :
    swar_has_byte w b = anyByte w (fun x => x == b.toUInt64) := by
  have hcu : (Hiss.cast b : UInt64) = b.toUInt64 := by
    rw [cast_u8_u64_eq]; rfl
  unfold swar_has_byte
  dsimp only [Id.run, pure, Pure.pure]
  rw [hcu, swar_has_zero_byte_spec]
  dsimp only [anyByte]
  simp only [
    show (((w ^^^ (0x0101010101010101 * b.toUInt64)) >>> 0) &&& 0xFF == 0) = (((w >>> 0) &&& 0xFF) == b.toUInt64) from
      u64_xor_byte_zero_iff w b 0 (by decide),
    show (((w ^^^ (0x0101010101010101 * b.toUInt64)) >>> 8) &&& 0xFF == 0) = (((w >>> 8) &&& 0xFF) == b.toUInt64) from
      u64_xor_byte_zero_iff w b 1 (by decide),
    show (((w ^^^ (0x0101010101010101 * b.toUInt64)) >>> 16) &&& 0xFF == 0) = (((w >>> 16) &&& 0xFF) == b.toUInt64) from
      u64_xor_byte_zero_iff w b 2 (by decide),
    show (((w ^^^ (0x0101010101010101 * b.toUInt64)) >>> 24) &&& 0xFF == 0) = (((w >>> 24) &&& 0xFF) == b.toUInt64) from
      u64_xor_byte_zero_iff w b 3 (by decide),
    show (((w ^^^ (0x0101010101010101 * b.toUInt64)) >>> 32) &&& 0xFF == 0) = (((w >>> 32) &&& 0xFF) == b.toUInt64) from
      u64_xor_byte_zero_iff w b 4 (by decide),
    show (((w ^^^ (0x0101010101010101 * b.toUInt64)) >>> 40) &&& 0xFF == 0) = (((w >>> 40) &&& 0xFF) == b.toUInt64) from
      u64_xor_byte_zero_iff w b 5 (by decide),
    show (((w ^^^ (0x0101010101010101 * b.toUInt64)) >>> 48) &&& 0xFF == 0) = (((w >>> 48) &&& 0xFF) == b.toUInt64) from
      u64_xor_byte_zero_iff w b 6 (by decide),
    show (((w ^^^ (0x0101010101010101 * b.toUInt64)) >>> 56) &&& 0xFF == 0) = (((w >>> 56) &&& 0xFF) == b.toUInt64) from
      u64_xor_byte_zero_iff w b 7 (by decide)]

/-- RFC 9110 §5.5/§5.6.2: `swar_has_ctl_or_del` flags a word iff any byte is `< 0x20` or `0x7F`. -/
theorem swar_has_ctl_or_del_spec (w : UInt64) :
    swar_has_ctl_or_del w = anyByte w (fun x => x < 0x20 || x == 0x7F) := by
  have hdel : swar_has_byte w 0x7F = anyByte w (fun x => x == 0x7F) := by
    simpa using swar_has_byte_spec w 0x7F
  dsimp only [swar_has_ctl_or_del, Id.run, pure, Pure.pure]
  rw [hdel, show (0x2020202020202020 : UInt64) = UInt64.ofNat (32 * mask8 8) from rfl,
    u64_swar_under_k w 32 (by decide) (by decide)]
  apply Bool.eq_iff_iff.mpr
  dsimp only [anyByte]
  simp only [Bool.or_eq_true, decide_eq_true_eq, exists_lt8_iff, beq_iff_eq]
  have hlane : ∀ i, i < 8 → ((w.toNat / 2 ^ (8 * i)) % 256 < 32 ↔ ((w >>> UInt64.ofNat (8 * i)) &&& 0xFF) < 0x20) := by
    intro i hi
    rw [← u64_byte_toNat w i hi, UInt64.lt_iff_toNat_lt]; rfl
  simp only [hlane 0 (by decide), hlane 1 (by decide), hlane 2 (by decide), hlane 3 (by decide),
    hlane 4 (by decide), hlane 5 (by decide), hlane 6 (by decide), hlane 7 (by decide)]
  constructor
  · rintro ((h | h | h | h | h | h | h | h) | (((((((h | h) | h) | h) | h) | h) | h) | h)) <;>
      simp_all [or_assoc]
  · intro h
    rcases h with (((((((h | h) | h) | h) | h) | h) | h) | h)
    · rcases h with h | h <;> simp_all
    · rcases h with h | h <;> simp_all
    · rcases h with h | h <;> simp_all
    · rcases h with h | h <;> simp_all
    · rcases h with h | h <;> simp_all
    · rcases h with h | h <;> simp_all
    · rcases h with h | h <;> simp_all
    · rcases h with h | h <;> simp_all

theorem hash_header_name_empty :
    hash_header_name #[] = FNV1A_32_OFFSET := by
  decide

theorem hash_header_name_case_single (b : UInt8) :
    hash_header_name #[b] = hash_header_name #[asciiLowerByte b] := by
  have hl : asciiLowerByte (asciiLowerByte b) = asciiLowerByte b := asciiLowerByte_idem b
  have heq :
      (if b >= 65 && b <= 90 then b ||| 0x20 else b) =
      (if asciiLowerByte b >= 65 && asciiLowerByte b <= 90 then asciiLowerByte b ||| 0x20 else asciiLowerByte b) :=
    hl.symm
  simp only [hash_header_name, Id.run, pure, Pure.pure]
  change (FNV1A_32_OFFSET ^^^ (Hiss.cast (if b >= 65 && b <= 90 then b ||| 0x20 else b) : UInt32)) * FNV1A_32_PRIME =
    (FNV1A_32_OFFSET ^^^ (Hiss.cast (if asciiLowerByte b >= 65 && asciiLowerByte b <= 90 then asciiLowerByte b ||| 0x20 else asciiLowerByte b) : UInt32)) * FNV1A_32_PRIME
  rw [heq]

theorem advance_crlf_oob (buf : Array UInt8) (cur le : Int64) (allow : Bool)
    (h : le.toInt < 0 ∨ buf.size < le.toInt) (hsz : buf.size < 2 ^ 63) :
    advance_crlf buf cur le allow = .ok (false, le) := by
  have hlen : (Hiss.len buf).toInt = (buf.size : Int) := int64_toInt_ofNat_lt hsz
  have hnot : ¬ ((le >= 0 && le <= Hiss.len buf) = true) := by
    simp only [Bool.and_eq_true, decide_eq_true_eq]
    intro ⟨h0, h1⟩
    have h0' : (0 : Int) ≤ le.toInt := by
      have := Int64.le_iff_toInt_le.mp h0
      have hz : (0 : Int64).toInt = 0 := by decide
      omega
    have h1' : le.toInt ≤ (buf.size : Int) := by
      have := Int64.le_iff_toInt_le.mp h1; omega
    omega
  simp [advance_crlf, hnot, pure, Except.pure]

theorem advance_crlf_eof (buf : Array UInt8) (cur : Int64) (allow : Bool)
    (hsz : buf.size < 2 ^ 63) :
    advance_crlf buf cur (Hiss.len buf) allow = .ok (true, Hiss.len buf) := by
  have hlen : (Hiss.len buf).toInt = (buf.size : Int) := int64_toInt_ofNat_lt hsz
  have hge0 : decide (Hiss.len buf >= 0) = true := by
    rw [decide_eq_true_eq]
    have hz : (0 : Int64).toInt = 0 := by decide
    exact Int64.le_iff_toInt_le.mpr (by omega)
  have hle : decide (Hiss.len buf <= Hiss.len buf) = true := by
    rw [decide_eq_true_eq]
    exact Int64.le_iff_toInt_le.mpr (Int.le_refl _)
  have hsl : Hiss.slice buf (Hiss.len buf) (Hiss.len buf) = .ok #[] := by
    have h0 : 0 ≤ (Hiss.len buf).toInt := by omega
    have hs := Hiss.slice_of_bounds buf (Hiss.len buf) (Hiss.len buf) h0 (Int.le_refl _) (by omega)
    have he : buf.extract (Hiss.len buf).toInt.toNat (Hiss.len buf).toInt.toNat = #[] := by
      apply Array.eq_empty_of_size_eq_zero
      have heq : (Hiss.len buf).toInt.toNat = buf.size := by rw [hlen]; exact Int.toNat_natCast buf.size
      rw [heq, Array.size_extract, Nat.min_self, Nat.sub_self]
    rw [hs, he]
  have hlen0 : (Hiss.len (#[] : Array UInt8) == 0) = true := by decide
  have heof_cond : (Hiss.len buf >= 0 && Hiss.len buf <= Hiss.len buf) = true := by
    simp [hge0]
  unfold advance_crlf
  dsimp only [bind, Except.bind]
  rw [ite_eq_right (by rw [heof_cond]; decide), hsl]
  simp only [hlen0, ↓reduceIte, pure, Except.pure]

theorem advance_crlf_bare_lf_rejected (buf : Array UInt8) (cur le : Int64)
    (hlo : 0 ≤ le.toInt) (hhi : le.toInt.toNat < buf.size) (hsz : buf.size < 2 ^ 63)
    (hlf : buf[le.toInt.toNat] = 10) :
    advance_crlf buf cur le false = .ok (false, le) := by
  have hlen : (Hiss.len buf).toInt = (buf.size : Int) := int64_toInt_ofNat_lt hsz
  have hhi_i : le.toInt < (buf.size : Int) := by
    have := Int.toNat_of_nonneg hlo; omega
  have hge0 : decide (le >= 0) = true := by
    rw [decide_eq_true_eq]
    have hz : (0 : Int64).toInt = 0 := by decide
    exact Int64.le_iff_toInt_le.mpr (by omega)
  have hle : decide (le <= Hiss.len buf) = true := by
    rw [decide_eq_true_eq]
    exact Int64.le_iff_toInt_le.mpr (by omega)
  have hsl : Hiss.slice buf le (Hiss.len buf) = .ok (buf.extract le.toInt.toNat buf.size) := by
    have := Hiss.slice_of_bounds buf le (Hiss.len buf) hlo (by omega) (by omega)
    simpa [hlen] using this
  have hsz_e : (buf.extract le.toInt.toNat buf.size).size = buf.size - le.toInt.toNat := by
    rw [Array.size_extract, Nat.min_self]
  have hnz : (Hiss.len (buf.extract le.toInt.toNat buf.size) == 0) = false := by
    apply beq_false_of_ne; intro heq
    have := congrArg Int64.toInt heq
    rw [Hiss.len, int64_toInt_ofNat_lt (by omega)] at this
    have hz : (0 : Int64).toInt = 0 := by decide
    omega
  have hg0 : Hiss.get (buf.extract le.toInt.toNat buf.size) 0 = .ok 10 := by
    have h0 : (0 : Int64).toInt = 0 := by decide
    have h := Hiss.get_of_bounds (buf.extract le.toInt.toNat buf.size) 0 (by omega) (by omega)
    rw [h]
    congr 1
    simp only [Array.getElem_extract, h0]
    exact hlf
  have hok_b : (le >= 0 && le <= Hiss.len buf) = true := by simp only [hge0, hle, Bool.and_self]
  unfold advance_crlf
  dsimp only [bind, Except.bind]
  rw [ite_eq_right (by rw [hok_b]; decide), hsl]
  dsimp only
  rw [ite_eq_right (by rw [hnz]; decide), hg0]
  dsimp only
  rw [ite_eq_right (by decide : ¬ ((10 : UInt8) == 13) = true), ite_eq_left (by decide : ((10 : UInt8) == 10) = true)]
  rfl

theorem read_le_u64_short (data : Array UInt8) (off : Int64)
    (h : off.toInt < 0 ∨ data.size - 8 < off.toInt) (hsz : data.size < 2 ^ 63) :
    read_le_u64 data off = .ok 0 := by
  have hlen : (Hiss.len data).toInt = (data.size : Int) := int64_toInt_ofNat_lt hsz
  have hs64 : (Int64.size : Int) = 2 ^ 64 := rfl
  have hsub : (Hiss.len data - 8).toInt = (data.size : Int) - 8 := by
    rw [Int64.toInt_sub, hlen]
    have h8 : (8 : Int64).toInt = 8 := by decide
    rw [h8]; unfold Int.bmod
    dsimp only
    rw [hs64]
    split <;> omega
  have hnot : ¬ ((off >= 0 && off <= Hiss.len data - 8) = true) := by
    simp only [Bool.and_eq_true, decide_eq_true_eq]
    intro ⟨h0, h1⟩
    have h0' : (0 : Int) ≤ off.toInt := by
      have := Int64.le_iff_toInt_le.mp h0
      have hz : (0 : Int64).toInt = 0 := by decide
      omega
    have h1' : off.toInt ≤ (data.size : Int) - 8 := by
      have := Int64.le_iff_toInt_le.mp h1; omega
    omega
  simp [read_le_u64, hnot, pure, Except.pure]

end WingProofs.HttpLexicalProps
