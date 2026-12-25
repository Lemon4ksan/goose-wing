-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

-- Formal proofs over `WingProofs.Gen.WingUtf8` (translated from goose-wing/core/bytes/utf8.goose).
import WingProofs.Gen.WingUtf8

namespace WingProofs.WingUtf8Props

open Hiss
open WingProofs.Gen.WingUtf8

-- Concrete RFC 3629 ground-truth checks.
-- Note: `is_pure_ascii`, `find_crlf`, `validate_utf8`, `skip_utf8_dfa_ascii_run`, and `decode_last_utf8`
-- contain `while`/`repeat` loops (opaque `Lean.Loop.forIn` in Lean kernel), so full loops are checked
-- via `#guard`, while `decode_utf8`, `decode_utf8_lossy`, `read_{le,be}_u64`, and `swar_eq_mask` have kernel proofs.
#guard decode_utf8 #[] == .ok (0xFFFD, 0, false)
#guard decode_utf8 #[0x41] == .ok (0x41, 1, true)
#guard decode_utf8 #[0xC0, 0xAF] == .ok (0xFFFD, 1, false)                      -- overlong 2B
#guard decode_utf8 #[0xC1, 0xBF] == .ok (0xFFFD, 1, false)                      -- overlong 2B
#guard decode_utf8 #[0xC2, 0x80] == .ok (0x80, 2, true)
#guard decode_utf8 #[0xE0, 0x9F, 0xBF] == .ok (0xFFFD, 1, false)                -- overlong 3B
#guard decode_utf8 #[0xE0, 0xA0, 0x80] == .ok (0x800, 3, true)
#guard decode_utf8 #[0xE2, 0x82, 0xAC] == .ok (0x20AC, 3, true)                 -- '€'
#guard decode_utf8 #[0xE2, 0x82] == .ok (0xFFFD, 2, false)                      -- truncated 3B
#guard decode_utf8 #[0xED, 0xA0, 0x80] == .ok (0xFFFD, 1, false)                -- U+D800 surrogate
#guard decode_utf8 #[0xED, 0x9F, 0xBF] == .ok (0xD7FF, 3, true)
#guard decode_utf8 #[0xF0, 0x8F, 0xBF, 0xBF] == .ok (0xFFFD, 1, false)          -- overlong 4B
#guard decode_utf8 #[0xF0, 0x9F, 0x98, 0x80] == .ok (0x1F600, 4, true)          -- '😀'
#guard decode_utf8 #[0xF4, 0x8F, 0xBF, 0xBF] == .ok (0x10FFFF, 4, true)
#guard decode_utf8 #[0xF4, 0x90, 0x80, 0x80] == .ok (0xFFFD, 1, false)          -- > U+10FFFF
#guard decode_utf8 #[0xF5, 0x80, 0x80, 0x80] == .ok (0xFFFD, 1, false)          -- > U+10FFFF
#guard decode_utf8_lossy #[] == .ok (0xFFFD, 0)
#guard decode_utf8_lossy #[0xE2, 0x82, 0x21] == .ok (0xFFFD, 2)
#guard decode_last_utf8 #[] == .ok (0xFFFD, 0, false)
#guard decode_last_utf8 #[0x21, 0xC3, 0xA9] == .ok (0xE9, 2, true)
#guard decode_last_utf8_lossy #[0x21, 0xE2, 0x82] == .ok (0xFFFD, 2)
#guard is_pure_ascii #[] == .ok true
#guard is_pure_ascii #[0x00, 0x41, 0x7F] == .ok true
#guard is_pure_ascii #[0x41, 0x80, 0x42] == .ok false
#guard is_pure_ascii (Array.replicate 32 0x41) == .ok true
#guard is_pure_ascii (Array.replicate 31 0x41 ++ #[0x80]) == .ok false
#guard validate_utf8 #[0x41, 0xC3, 0xA9, 0xE2, 0x82, 0xAC, 0xF0, 0x9F, 0x98, 0x80] == .ok true
#guard validate_utf8 #[0xED, 0xA0, 0x80] == .ok false
#guard validate_utf8 #[0xC0, 0xAF] == .ok false
#guard find_crlf #[0x41, 0x0D, 0x0A, 0x42] == .ok 1
#guard find_crlf #[0x0D, 0x0D, 0x0A] == .ok 1
#guard find_crlf #[0x41, 0x0D, 0x42] == .ok (-1)

private theorem cast_u8_i64_toInt (b : UInt8) :
    (Hiss.cast b : Int64).toInt = (b.toNat : Int) := by
  have h1 : (Hiss.cast b : Int64).toBitVec = BitVec.ofInt 64 (b.toNat : Int) := rfl
  rw [Int64.toInt, h1, BitVec.toInt_ofInt]
  have hx : b.toNat < 2 ^ 8 := b.toBitVec.isLt
  unfold Int.bmod
  have hmod : (b.toNat : Int) % (2 ^ 64 : Nat) = (b.toNat : Int) := by
    rw [show (b.toNat : Int) % (2 ^ 64 : Nat) = ((b.toNat % 2 ^ 64 : Nat) : Int) by rfl,
      Nat.mod_eq_of_lt (by omega)]
  dsimp only; split <;> omega

private theorem cast_u8_i64_eq_bv (b : UInt8) :
    (Hiss.cast b : Int64) = Int64.ofBitVec (b.toBitVec.setWidth 64) := by
  apply Int64.toBitVec_inj.mp
  change BitVec.ofInt 64 (b.toNat : Int) = b.toBitVec.setWidth 64
  rw [BitVec.ofInt_natCast]
  apply BitVec.eq_of_toNat_eq
  simp [BitVec.toNat_ofNat, BitVec.toNat_setWidth]

private theorem cast_u8_u64_eq_bv (b : UInt8) :
    (Hiss.cast b : UInt64) = UInt64.ofBitVec (b.toBitVec.setWidth 64) := by
  apply UInt64.toBitVec_inj.mp
  change BitVec.ofInt 64 (b.toNat : Int) = b.toBitVec.setWidth 64
  rw [BitVec.ofInt_natCast]
  apply BitVec.eq_of_toNat_eq
  simp [BitVec.toNat_ofNat, BitVec.toNat_setWidth]

private theorem shr_7f_2 : Hiss.shr (0x7F : Int64) (2 : Int64) = 0x1F := by decide
private theorem shr_7f_3 : Hiss.shr (0x7F : Int64) (3 : Int64) = 0x0F := by decide
private theorem shr_7f_4 : Hiss.shr (0x7F : Int64) (4 : Int64) = 0x07 := by decide

private theorem nat_or_add_disjoint_shift6 (a b : Nat) (hb : b < 64) :
    (a * 64) ||| b = a * 64 + b := by
  have hdisj : (a * 64) &&& b = 0 := by
    apply Nat.eq_of_testBit_eq; intro i
    rw [Nat.testBit_and, Nat.zero_testBit, show (64 : Nat) = 2 ^ 6 from rfl, Nat.testBit_mul_two_pow]
    by_cases hi : i < 6
    · simp [show ¬(6 ≤ i) by omega]
    · rw [Nat.testBit_lt_two_pow (Nat.lt_of_lt_of_le (show b < 2 ^ 6 from hb)
        (Nat.pow_le_pow_right (by decide) (show 6 ≤ i by omega))), Bool.and_false]
  have hor_add : ∀ x y : Nat, x &&& y = 0 → x ||| y = x + y := by
    intro x
    induction x using Nat.strongRecOn with
    | ind x ih =>
      intro y h
      by_cases hx : x = 0
      · subst hx; simp
      · have hhalf : (x / 2) &&& (y / 2) = 0 := by
          apply Nat.eq_of_testBit_eq; intro j
          have := congrArg (fun z => z.testBit (j + 1)) h
          rw [Nat.testBit_and, Nat.testBit_succ, Nat.testBit_succ, Nat.zero_testBit] at this
          rw [Nat.testBit_and, Nat.zero_testBit]; exact this
        have hbit0 : ¬(x % 2 = 1 ∧ y % 2 = 1) := by
          intro ⟨hx1, hy1⟩
          have := congrArg (fun z => z.testBit 0) h
          rw [Nat.testBit_and, Nat.testBit_zero, Nat.testBit_zero, Nat.zero_testBit, hx1, hy1] at this
          exact Bool.noConfusion this
        have hrec := ih (x / 2) (by omega) (y / 2) hhalf
        apply Nat.eq_of_testBit_eq; intro i
        cases i with
        | zero =>
          rw [Nat.testBit_or, Nat.testBit_zero, Nat.testBit_zero, Nat.testBit_zero]
          have : x % 2 = 0 ∨ x % 2 = 1 := by omega
          have : y % 2 = 0 ∨ y % 2 = 1 := by omega
          rcases ‹x % 2 = 0 ∨ x % 2 = 1› with hA | hA <;>
            rcases ‹y % 2 = 0 ∨ y % 2 = 1› with hB | hB <;>
            simp_all [Nat.add_mod]
        | succ k =>
          rw [Nat.testBit_or, Nat.testBit_succ, Nat.testBit_succ, Nat.testBit_succ]
          have hdiv : (x + y) / 2 = x / 2 + y / 2 := by omega
          rw [hdiv, ← hrec, Nat.testBit_or]
  exact hor_add (a * 64) b hdisj

private theorem bv64_shl6_or_cont_toNat (a : BitVec 64) (b : BitVec 8)
    (ha : a.toNat < 2 ^ 50) :
    ((a <<< 6) ||| (b.setWidth 64 &&& 0x3F#64)).toNat = a.toNat * 64 + b.toNat % 64 := by
  have hb8 : b.toNat < 256 := b.isLt
  have hsh : (a <<< 6).toNat = a.toNat * 64 := by
    rw [BitVec.toNat_shiftLeft, Nat.shiftLeft_eq, show (2 ^ 6 : Nat) = 64 from rfl,
      Nat.mod_eq_of_lt (by omega)]
  have hcont : (b.setWidth 64 &&& 0x3F#64).toNat = b.toNat % 64 := by
    rw [BitVec.toNat_and, BitVec.toNat_setWidth, Nat.mod_eq_of_lt (by omega : b.toNat < 2 ^ 64),
      show (0x3F#64 : BitVec 64).toNat = 2 ^ 6 - 1 from rfl, Nat.and_two_pow_sub_one_eq_mod]
  rw [BitVec.toNat_or, hsh, hcont]
  exact nat_or_add_disjoint_shift6 a.toNat (b.toNat % 64) (Nat.mod_lt _ (by decide))

private theorem bv64_toInt_of_small (x : BitVec 64) (hx : x.toNat < 2 ^ 63) :
    x.toInt = (x.toNat : Int) := by
  rw [BitVec.toInt_eq_toNat_cond, ite_eq_left (by omega)]

private theorem cp2_bv (b0 b1 : BitVec 8)
    (h0lo : 0xC2#8 ≤ b0) (h0hi : b0 < 0xE0#8)
    (h1lo : 0x80#8 ≤ b1) (h1hi : b1 ≤ 0xBF#8) :
    let cp : BitVec 64 := ((b0.setWidth 64 &&& 0x1F#64) <<< 6) ||| (b1.setWidth 64 &&& 0x3F#64)
    (0x80#64).sle cp = true ∧ cp.sle 0x7FF#64 = true := by
  have h0lo' : 0xC2 ≤ b0.toNat := h0lo
  have h0hi' : b0.toNat < 0xE0 := h0hi
  have h1lo' : 0x80 ≤ b1.toNat := h1lo
  have h1hi' : b1.toNat ≤ 0xBF := h1hi
  have ha : (b0.setWidth 64 &&& 0x1F#64).toNat = b0.toNat % 32 := by
    rw [BitVec.toNat_and, BitVec.toNat_setWidth, Nat.mod_eq_of_lt (by omega : b0.toNat < 2 ^ 64),
      show (0x1F#64 : BitVec 64).toNat = 2 ^ 5 - 1 from rfl, Nat.and_two_pow_sub_one_eq_mod]
  have hcp_nat : (((b0.setWidth 64 &&& 0x1F#64) <<< 6) ||| (b1.setWidth 64 &&& 0x3F#64)).toNat =
      (b0.toNat % 32) * 64 + b1.toNat % 64 := by
    rw [bv64_shl6_or_cont_toNat _ b1 (by rw [ha]; omega), ha]
  have hcp_int : (((b0.setWidth 64 &&& 0x1F#64) <<< 6) ||| (b1.setWidth 64 &&& 0x3F#64)).toInt =
      (((b0.toNat % 32) * 64 + b1.toNat % 64 : Nat) : Int) := by
    rw [bv64_toInt_of_small _ (by rw [hcp_nat]; omega), hcp_nat]
  dsimp only
  rw [BitVec.sle_eq_decide, BitVec.sle_eq_decide, decide_eq_true_eq, decide_eq_true_eq, hcp_int,
    show (0x80#64 : BitVec 64).toInt = 0x80 by decide,
    show (0x7FF#64 : BitVec 64).toInt = 0x7FF by decide]
  constructor <;> omega

private theorem cp2_bounds (b0 b1 : UInt8)
    (h0lo : 0xC2 ≤ b0.toNat) (h0hi : b0.toNat < 0xE0)
    (h1lo : 0x80 ≤ b1.toNat) (h1hi : b1.toNat ≤ 0xBF) :
    let cp : Int64 := Hiss.shl ((Hiss.cast b0 : Int64) &&& 0x1F) 6 ||| ((Hiss.cast b1 : Int64) &&& 0x3F)
    0x80 ≤ cp.toInt ∧ cp.toInt ≤ 0x7FF := by
  dsimp only
  simp only [cast_u8_i64_eq_bv, shl_i64_nat_eq, show Int64.ofNat (6 % 64) = 6 from rfl]
  have h := cp2_bv b0.toBitVec b1.toBitVec h0lo h0hi h1lo h1hi
  have h1 := h.1; have h2 := h.2
  rw [BitVec.sle_eq_decide, decide_eq_true_eq] at h1 h2
  exact ⟨by exact h1, by exact h2⟩

private theorem cp3_bv (b0 b1 b2 : BitVec 8)
    (h0lo : 0xE0#8 ≤ b0) (h0hi : b0 < 0xF0#8)
    (h1lo : 0x80#8 ≤ b1) (h1hi : b1 ≤ 0xBF#8)
    (h2lo : 0x80#8 ≤ b2) (h2hi : b2 ≤ 0xBF#8)
    (hno_ol : ¬ (b0 = 0xE0#8 ∧ b1 < 0xA0#8))
    (hno_sur : ¬ (b0 = 0xED#8 ∧ 0x9F#8 < b1)) :
    let c1 : BitVec 64 := ((b0.setWidth 64 &&& 0x0F#64) <<< 6) ||| (b1.setWidth 64 &&& 0x3F#64)
    let cp : BitVec 64 := (c1 <<< 6) ||| (b2.setWidth 64 &&& 0x3F#64)
    (0x800#64).sle cp = true ∧ cp.sle 0xFFFF#64 = true ∧
    (cp.slt 0xD800#64 = true ∨ (0xDFFF#64).slt cp = true) := by
  have h0lo' : 0xE0 ≤ b0.toNat := h0lo
  have h0hi' : b0.toNat < 0xF0 := h0hi
  have h1lo' : 0x80 ≤ b1.toNat := h1lo
  have h1hi' : b1.toNat ≤ 0xBF := h1hi
  have h2lo' : 0x80 ≤ b2.toNat := h2lo
  have h2hi' : b2.toNat ≤ 0xBF := h2hi
  have hol' : ¬ (b0.toNat = 0xE0 ∧ b1.toNat < 0xA0) := fun ⟨a, b⟩ =>
    hno_ol ⟨BitVec.eq_of_toNat_eq a, b⟩
  have hsur' : ¬ (b0.toNat = 0xED ∧ 0x9F < b1.toNat) := fun ⟨a, b⟩ =>
    hno_sur ⟨BitVec.eq_of_toNat_eq a, b⟩
  have ha : (b0.setWidth 64 &&& 0x0F#64).toNat = b0.toNat % 16 := by
    rw [BitVec.toNat_and, BitVec.toNat_setWidth, Nat.mod_eq_of_lt (by omega : b0.toNat < 2 ^ 64),
      show (0x0F#64 : BitVec 64).toNat = 2 ^ 4 - 1 from rfl, Nat.and_two_pow_sub_one_eq_mod]
  let c1 : BitVec 64 := ((b0.setWidth 64 &&& 0x0F#64) <<< 6) ||| (b1.setWidth 64 &&& 0x3F#64)
  have hc1 : c1.toNat = (b0.toNat % 16) * 64 + b1.toNat % 64 := by
    dsimp only [c1]; rw [bv64_shl6_or_cont_toNat _ b1 (by rw [ha]; omega), ha]
  let cp : BitVec 64 := (c1 <<< 6) ||| (b2.setWidth 64 &&& 0x3F#64)
  have hcp_nat : cp.toNat = ((b0.toNat % 16) * 64 + b1.toNat % 64) * 64 + b2.toNat % 64 := by
    dsimp only [cp]; rw [bv64_shl6_or_cont_toNat c1 b2 (by rw [hc1]; omega), hc1]
  have hcp_int : cp.toInt = ((((b0.toNat % 16) * 64 + b1.toNat % 64) * 64 + b2.toNat % 64 : Nat) : Int) := by
    rw [bv64_toInt_of_small cp (by rw [hcp_nat]; omega), hcp_nat]
  change (0x800#64).sle cp = true ∧ cp.sle 0xFFFF#64 = true ∧
    (cp.slt 0xD800#64 = true ∨ (0xDFFF#64).slt cp = true)
  rw [BitVec.sle_eq_decide, BitVec.sle_eq_decide, BitVec.slt_eq_decide, BitVec.slt_eq_decide,
    decide_eq_true_eq, decide_eq_true_eq, decide_eq_true_eq, decide_eq_true_eq, hcp_int,
    show (0x800#64 : BitVec 64).toInt = 0x800 by decide,
    show (0xFFFF#64 : BitVec 64).toInt = 0xFFFF by decide,
    show (0xD800#64 : BitVec 64).toInt = 0xD800 by decide,
    show (0xDFFF#64 : BitVec 64).toInt = 0xDFFF by decide]
  exact ⟨by omega, by omega, by omega⟩

private theorem cp3_bounds (b0 b1 b2 : UInt8)
    (h0lo : 0xE0 ≤ b0.toNat) (h0hi : b0.toNat < 0xF0)
    (h1lo : 0x80 ≤ b1.toNat) (h1hi : b1.toNat ≤ 0xBF)
    (h2lo : 0x80 ≤ b2.toNat) (h2hi : b2.toNat ≤ 0xBF)
    (hno_ol : ¬ (b0.toNat = 0xE0 ∧ b1.toNat < 0xA0))
    (hno_sur : ¬ (b0.toNat = 0xED ∧ 0x9F < b1.toNat)) :
    let c1 : Int64 := Hiss.shl ((Hiss.cast b0 : Int64) &&& 0x0F) 6 ||| ((Hiss.cast b1 : Int64) &&& 0x3F)
    let cp : Int64 := Hiss.shl c1 6 ||| ((Hiss.cast b2 : Int64) &&& 0x3F)
    0x800 ≤ cp.toInt ∧ cp.toInt ≤ 0xFFFF ∧ ¬ (0xD800 ≤ cp.toInt ∧ cp.toInt ≤ 0xDFFF) := by
  dsimp only
  simp only [cast_u8_i64_eq_bv, shl_i64_nat_eq, show Int64.ofNat (6 % 64) = 6 from rfl]
  have hol' : ¬ (b0.toBitVec = 0xE0#8 ∧ b1.toBitVec < 0xA0#8) := fun ⟨a, b⟩ =>
    hno_ol ⟨congrArg BitVec.toNat a, b⟩
  have hsur' : ¬ (b0.toBitVec = 0xED#8 ∧ 0x9F#8 < b1.toBitVec) := fun ⟨a, b⟩ =>
    hno_sur ⟨congrArg BitVec.toNat a, b⟩
  have h := cp3_bv b0.toBitVec b1.toBitVec b2.toBitVec h0lo h0hi h1lo h1hi h2lo h2hi hol' hsur'
  have h1 := h.1; have h2 := h.2.1; have h3 := h.2.2
  rw [BitVec.sle_eq_decide, decide_eq_true_eq] at h1 h2
  refine ⟨by exact h1, by exact h2, ?_⟩
  rcases h3 with hl | hg
  · rw [BitVec.slt_eq_decide, decide_eq_true_eq] at hl
    intro ⟨hge, _⟩
    have hl' : (((b0.toBitVec.setWidth 64 &&& 0x0F#64) <<< 6 ||| b1.toBitVec.setWidth 64 &&& 0x3F#64) <<< 6 |||
        b2.toBitVec.setWidth 64 &&& 0x3F#64).toInt < 0xD800 := hl
    change (0xD800 : Int) ≤ (((b0.toBitVec.setWidth 64 &&& 0x0F#64) <<< 6 ||| b1.toBitVec.setWidth 64 &&& 0x3F#64) <<< 6 |||
        b2.toBitVec.setWidth 64 &&& 0x3F#64).toInt at hge
    omega
  · rw [BitVec.slt_eq_decide, decide_eq_true_eq] at hg
    intro ⟨_, hle⟩
    have hg' : 0xDFFF < (((b0.toBitVec.setWidth 64 &&& 0x0F#64) <<< 6 ||| b1.toBitVec.setWidth 64 &&& 0x3F#64) <<< 6 |||
        b2.toBitVec.setWidth 64 &&& 0x3F#64).toInt := hg
    change (((b0.toBitVec.setWidth 64 &&& 0x0F#64) <<< 6 ||| b1.toBitVec.setWidth 64 &&& 0x3F#64) <<< 6 |||
        b2.toBitVec.setWidth 64 &&& 0x3F#64).toInt ≤ (0xDFFF : Int) at hle
    omega

private theorem cp4_bv (b0 b1 b2 b3 : BitVec 8)
    (h0lo : 0xF0#8 ≤ b0) (h0hi : b0 ≤ 0xF4#8)
    (h1lo : 0x80#8 ≤ b1) (h1hi : b1 ≤ 0xBF#8)
    (h2lo : 0x80#8 ≤ b2) (h2hi : b2 ≤ 0xBF#8)
    (h3lo : 0x80#8 ≤ b3) (h3hi : b3 ≤ 0xBF#8)
    (hno_ol : ¬ (b0 = 0xF0#8 ∧ b1 < 0x90#8))
    (hno_hi : ¬ (b0 = 0xF4#8 ∧ 0x8F#8 < b1)) :
    let c1 : BitVec 64 := ((b0.setWidth 64 &&& 0x07#64) <<< 6) ||| (b1.setWidth 64 &&& 0x3F#64)
    let c2 : BitVec 64 := (c1 <<< 6) ||| (b2.setWidth 64 &&& 0x3F#64)
    let cp : BitVec 64 := (c2 <<< 6) ||| (b3.setWidth 64 &&& 0x3F#64)
    (0x10000#64).sle cp = true ∧ cp.sle 0x10FFFF#64 = true := by
  have h0lo' : 0xF0 ≤ b0.toNat := h0lo
  have h0hi' : b0.toNat ≤ 0xF4 := h0hi
  have h1lo' : 0x80 ≤ b1.toNat := h1lo
  have h1hi' : b1.toNat ≤ 0xBF := h1hi
  have h2lo' : 0x80 ≤ b2.toNat := h2lo
  have h2hi' : b2.toNat ≤ 0xBF := h2hi
  have h3lo' : 0x80 ≤ b3.toNat := h3lo
  have h3hi' : b3.toNat ≤ 0xBF := h3hi
  have hol' : ¬ (b0.toNat = 0xF0 ∧ b1.toNat < 0x90) := fun ⟨a, b⟩ =>
    hno_ol ⟨BitVec.eq_of_toNat_eq a, b⟩
  have hhi' : ¬ (b0.toNat = 0xF4 ∧ 0x8F < b1.toNat) := fun ⟨a, b⟩ =>
    hno_hi ⟨BitVec.eq_of_toNat_eq a, b⟩
  have ha : (b0.setWidth 64 &&& 0x07#64).toNat = b0.toNat % 8 := by
    rw [BitVec.toNat_and, BitVec.toNat_setWidth, Nat.mod_eq_of_lt (by omega : b0.toNat < 2 ^ 64),
      show (0x07#64 : BitVec 64).toNat = 2 ^ 3 - 1 from rfl, Nat.and_two_pow_sub_one_eq_mod]
  let c1 : BitVec 64 := ((b0.setWidth 64 &&& 0x07#64) <<< 6) ||| (b1.setWidth 64 &&& 0x3F#64)
  have hc1 : c1.toNat = (b0.toNat % 8) * 64 + b1.toNat % 64 := by
    dsimp only [c1]; rw [bv64_shl6_or_cont_toNat _ b1 (by rw [ha]; omega), ha]
  let c2 : BitVec 64 := (c1 <<< 6) ||| (b2.setWidth 64 &&& 0x3F#64)
  have hc2 : c2.toNat = ((b0.toNat % 8) * 64 + b1.toNat % 64) * 64 + b2.toNat % 64 := by
    dsimp only [c2]; rw [bv64_shl6_or_cont_toNat c1 b2 (by rw [hc1]; omega), hc1]
  let cp : BitVec 64 := (c2 <<< 6) ||| (b3.setWidth 64 &&& 0x3F#64)
  have hcp_nat : cp.toNat = (((b0.toNat % 8) * 64 + b1.toNat % 64) * 64 + b2.toNat % 64) * 64 + b3.toNat % 64 := by
    dsimp only [cp]; rw [bv64_shl6_or_cont_toNat c2 b3 (by rw [hc2]; omega), hc2]
  have hcp_int : cp.toInt = (((((b0.toNat % 8) * 64 + b1.toNat % 64) * 64 + b2.toNat % 64) * 64 + b3.toNat % 64 : Nat) : Int) := by
    rw [bv64_toInt_of_small cp (by rw [hcp_nat]; omega), hcp_nat]
  change (0x10000#64).sle cp = true ∧ cp.sle 0x10FFFF#64 = true
  rw [BitVec.sle_eq_decide, BitVec.sle_eq_decide, decide_eq_true_eq, decide_eq_true_eq, hcp_int,
    show (0x10000#64 : BitVec 64).toInt = 0x10000 by decide,
    show (0x10FFFF#64 : BitVec 64).toInt = 0x10FFFF by decide]
  constructor <;> omega

private theorem cp4_bounds (b0 b1 b2 b3 : UInt8)
    (h0lo : 0xF0 ≤ b0.toNat) (h0hi : b0.toNat ≤ 0xF4)
    (h1lo : 0x80 ≤ b1.toNat) (h1hi : b1.toNat ≤ 0xBF)
    (h2lo : 0x80 ≤ b2.toNat) (h2hi : b2.toNat ≤ 0xBF)
    (h3lo : 0x80 ≤ b3.toNat) (h3hi : b3.toNat ≤ 0xBF)
    (hno_ol : ¬ (b0.toNat = 0xF0 ∧ b1.toNat < 0x90))
    (hno_hi : ¬ (b0.toNat = 0xF4 ∧ 0x8F < b1.toNat)) :
    let c1 : Int64 := Hiss.shl ((Hiss.cast b0 : Int64) &&& 0x07) 6 ||| ((Hiss.cast b1 : Int64) &&& 0x3F)
    let c2 : Int64 := Hiss.shl c1 6 ||| ((Hiss.cast b2 : Int64) &&& 0x3F)
    let cp : Int64 := Hiss.shl c2 6 ||| ((Hiss.cast b3 : Int64) &&& 0x3F)
    0x10000 ≤ cp.toInt ∧ cp.toInt ≤ 0x10FFFF := by
  dsimp only
  simp only [cast_u8_i64_eq_bv, shl_i64_nat_eq, show Int64.ofNat (6 % 64) = 6 from rfl]
  have hol' : ¬ (b0.toBitVec = 0xF0#8 ∧ b1.toBitVec < 0x90#8) := fun ⟨a, b⟩ =>
    hno_ol ⟨congrArg BitVec.toNat a, b⟩
  have hhi_b' : ¬ (b0.toBitVec = 0xF4#8 ∧ 0x8F#8 < b1.toBitVec) := fun ⟨a, b⟩ =>
    hno_hi ⟨congrArg BitVec.toNat a, b⟩
  have h := cp4_bv b0.toBitVec b1.toBitVec b2.toBitVec b3.toBitVec
    h0lo h0hi h1lo h1hi h2lo h2hi h3lo h3hi hol' hhi_b'
  have h1 := h.1; have h2 := h.2
  rw [BitVec.sle_eq_decide, decide_eq_true_eq] at h1 h2
  exact ⟨by exact h1, by exact h2⟩

/-- `decode_utf8` returns `(0xFFFD, 0, false)` on empty input. -/
theorem decode_utf8_empty : decode_utf8 #[] = .ok (0xFFFD, 0, false) := by
  decide

/-- RFC 3629 full soundness theorem for `decode_utf8`:
- Never aborts (total on all `Array UInt8` with `s.size < 2^63`).
- `size = 0 ↔ s.size = 0`.
- Non-empty inputs always advance by `1..4` bytes and never past `s.size`.
- Valid outputs are always Unicode scalar values (`≤ U+10FFFF`, never UTF-16 surrogates `U+D800..U+DFFF`)
  with minimal RFC 3629 encoding width (no overlongs).
- Invalid outputs always return replacement character `U+FFFD`. -/
theorem decode_utf8_spec (s : Array UInt8) (hsz : s.size < 2 ^ 63) :
    ∃ cp size valid,
      decode_utf8 s = .ok (cp, size, valid) ∧
      (size = 0 ↔ s.size = 0) ∧
      (0 < s.size → 1 ≤ size.toInt ∧ size.toInt ≤ 4 ∧ size.toInt ≤ (s.size : Int)) ∧
      (valid = true →
        0 ≤ cp.toInt ∧ cp.toInt ≤ 0x10FFFF ∧
        ¬ (0xD800 ≤ cp.toInt ∧ cp.toInt ≤ 0xDFFF) ∧
        (size = 1 → cp.toInt < 0x80) ∧
        (size = 2 → 0x80 ≤ cp.toInt ∧ cp.toInt ≤ 0x7FF) ∧
        (size = 3 → 0x800 ≤ cp.toInt ∧ cp.toInt ≤ 0xFFFF) ∧
        (size = 4 → 0x10000 ≤ cp.toInt ∧ cp.toInt ≤ 0x10FFFF)) ∧
      (valid = false → cp = 0xFFFD) := by
  have hlen : (Hiss.len s).toInt = (s.size : Int) := int64_len_toInt s hsz
  by_cases hemp : s.size = 0
  · have hcond : ¬ (Hiss.len s > 0) := by
      intro hgt; have := Int64.lt_iff_toInt_lt.mp hgt
      rw [hlen, show (0 : Int64).toInt = 0 by decide] at this; omega
    refine ⟨0xFFFD, 0, false, ?_, by simp [hemp], by omega, by simp, fun _ => rfl⟩
    unfold decode_utf8; simp [hcond, pure, Except.pure]
  have hpos : 0 < s.size := by omega
  have hcond : Hiss.len s > 0 :=
    Int64.lt_iff_toInt_lt.mpr (by rw [show (0 : Int64).toInt = 0 by decide]; omega)
  unfold decode_utf8
  rw [ite_eq_right (by simp [hcond])]
  simp only [Hiss.get_of_bounds s 0 (by decide) (by rw [show (0 : Int64).toInt.toNat = 0 by decide]; exact hpos),
    bind, Except.bind, pure, Except.pure, show (0 : Int64).toInt.toNat = 0 by decide]
  generalize s[0]'hpos = b0
  have hb0 : (Hiss.cast b0 : Int64).toInt = (b0.toNat : Int) := cast_u8_i64_toInt b0
  have hb0_lt : b0.toNat < 256 := b0.toBitVec.isLt
  by_cases h_asc : (Hiss.cast b0 : Int64) < 0x80
  · have hlt80 : (b0.toNat : Int) < 0x80 := by
      have := Int64.lt_iff_toInt_lt.mp h_asc
      rwa [hb0, show (0x80 : Int64).toInt = 0x80 by decide] at this
    have h10 : (1 : Int64) ≠ 0 := by decide
    have h0_lt : (b0.toNat : Int) < 0x80 := hlt80
    have h0_ge : (0 : Int) ≤ (b0.toNat : Int) := by omega
    refine ⟨Hiss.cast b0, 1, true, by rw [if_pos h_asc],
      ⟨fun h => absurd h h10, fun h => absurd h (Nat.ne_of_gt hpos)⟩,
      fun _ => ⟨by decide, by decide, by rw [show (1 : Int64).toInt = 1 by decide]; omega⟩,
      fun _ => ⟨by rw [hb0]; exact h0_ge, by rw [hb0]; omega, by rw [hb0]; omega,
        fun _ => by rw [hb0]; exact h0_lt,
        ⟨fun h => absurd h (by decide), fun h => absurd h (by decide), fun h => absurd h (by decide)⟩⟩,
      fun h => absurd h (by decide)⟩
  rw [ite_eq_right h_asc]
  have hb0_ge80 : 0x80 ≤ b0.toNat := by
    have : ¬ ((Hiss.cast b0 : Int64).toInt < (0x80 : Int64).toInt) :=
      fun h => h_asc (Int64.lt_iff_toInt_lt.mpr h)
    rw [hb0, show (0x80 : Int64).toInt = 0x80 by decide] at this; omega
  by_cases hbad_lead : (((Hiss.cast b0 : Int64) < 0xC2) || ((Hiss.cast b0 : Int64) > 0xF4)) = true
  · refine ⟨0xFFFD, 1, false, by simp only [hbad_lead, ↓reduceIte],
      by simp [show (1 : Int64) ≠ 0 by decide, hemp],
      fun _ => ⟨by decide, by decide, by rw [show (1 : Int64).toInt = 1 by decide]; omega⟩,
      by simp, fun _ => rfl⟩
  rw [ite_eq_right hbad_lead]
  have hb0_range : 0xC2 ≤ b0.toNat ∧ b0.toNat ≤ 0xF4 := by
    simp only [Bool.or_eq_true, decide_eq_true_eq, not_or] at hbad_lead
    have hge : 0xC2 ≤ (b0.toNat : Int) := by
      have : ¬ ((Hiss.cast b0 : Int64).toInt < (0xC2 : Int64).toInt) :=
        fun h => hbad_lead.1 (Int64.lt_iff_toInt_lt.mpr h)
      rw [hb0, show (0xC2 : Int64).toInt = 0xC2 by decide] at this; omega
    have hle : (b0.toNat : Int) ≤ 0xF4 := by
      have : ¬ ((0xF4 : Int64).toInt < (Hiss.cast b0 : Int64).toInt) :=
        fun h => hbad_lead.2 (Int64.lt_iff_toInt_lt.mpr h)
      rw [hb0, show (0xF4 : Int64).toInt = 0xF4 by decide] at this; omega
    omega
  by_cases hw2 : (Hiss.cast b0 : Int64) < 0xE0
  · -- 2-byte sequence
    have h0hi : b0.toNat < 0xE0 := by
      have := Int64.lt_iff_toInt_lt.mp hw2
      rw [hb0, show (0xE0 : Int64).toInt = 0xE0 by decide] at this; omega
    have hrc : Hiss.rangeCount (1 : Int64) 2 = 1 := by decide
    have hrng1 : ([:1] : Std.Legacy.Range).size = 1 := by decide
    rw [if_pos hw2, shr_7f_2, hrc]
    simp only [Std.Legacy.Range.forIn_eq_forIn_range', hrng1, List.range'_succ, List.range'_zero,
      List.forIn_cons, List.forIn_nil, bind, Except.bind, pure, Except.pure,
      show ((1 : Int64) + Int64.ofNat 0) = 1 by decide,
      show ((1 : Int64) == 1) = true by decide, Bool.true_and]
    by_cases hlen1 : (1 : Int64) ≥ Hiss.len s
    · refine ⟨0xFFFD, 1, false, by simp [hlen1, bind, Except.bind, pure, Except.pure],
        ⟨fun h => absurd h (by decide), fun h => by omega⟩,
        fun _ => ⟨by decide, by decide, by rw [show (1 : Int64).toInt = 1 by decide]; omega⟩,
        by simp, fun _ => rfl⟩
    have h1lt : 1 < s.size := by
      have : ¬ ((Hiss.len s).toInt ≤ (1 : Int64).toInt) :=
        fun h => hlen1 (Int64.le_iff_toInt_le.mpr h)
      rw [hlen, show (1 : Int64).toInt = 1 by decide] at this; omega
    simp only [hlen1, ge_iff_le, ↓reduceIte, bind, Bind.bind, Except.bind, pure, Pure.pure, Except.pure,
      Hiss.get_of_bounds s 1 (by decide) (by rw [show (1 : Int64).toInt.toNat = 1 by decide]; exact h1lt),
      show (1 : Int64).toInt.toNat = 1 by decide]
    generalize s[1]'h1lt = b1
    have hb1 : (Hiss.cast b1 : Int64).toInt = (b1.toNat : Int) := cast_u8_i64_toInt b1
    by_cases hc1 : (((Hiss.cast b1 : Int64) < 0x80) || ((Hiss.cast b1 : Int64) > 0xBF)) = true
    · refine ⟨0xFFFD, 1, false,
        by simp only [bind, Bind.bind, Except.bind, pure, Pure.pure, Except.pure, hc1, ↓reduceIte],
        by simp [show (1 : Int64) ≠ 0 by decide, hemp],
        fun _ => ⟨by decide, by decide, by rw [show (1 : Int64).toInt = 1 by decide]; omega⟩,
        by simp, fun _ => rfl⟩
    have hb1_r : 0x80 ≤ b1.toNat ∧ b1.toNat ≤ 0xBF := by
      simp only [Bool.or_eq_true, decide_eq_true_eq, not_or] at hc1
      have hlo' : ¬ ((Hiss.cast b1 : Int64).toInt < (0x80 : Int64).toInt) :=
        fun h => hc1.1 (Int64.lt_iff_toInt_lt.mpr h)
      have hhi' : ¬ ((0xBF : Int64).toInt < (Hiss.cast b1 : Int64).toInt) :=
        fun h => hc1.2 (Int64.lt_iff_toInt_lt.mpr h)
      rw [hb1, show (0x80 : Int64).toInt = 0x80 by decide] at hlo'
      rw [hb1, show (0xBF : Int64).toInt = 0xBF by decide] at hhi'; omega
    have hno_sp : ((((Hiss.cast b0 : Int64) == 0xE0) && ((Hiss.cast b1 : Int64) < 0xA0)) ||
        (((Hiss.cast b0 : Int64) == 0xED) && ((Hiss.cast b1 : Int64) > 0x9F)) ||
        (((Hiss.cast b0 : Int64) == 0xF0) && ((Hiss.cast b1 : Int64) < 0x90)) ||
        (((Hiss.cast b0 : Int64) == 0xF4) && ((Hiss.cast b1 : Int64) > 0x8F))) = false := by
      simp only [Bool.or_eq_false_iff, Bool.and_eq_false_iff, beq_eq_false_iff_ne]
      refine ⟨⟨⟨Or.inl ?_, Or.inl ?_⟩, Or.inl ?_⟩, Or.inl ?_⟩ <;>
        (intro heq; have := congrArg Int64.toInt heq; rw [hb0] at this;
         simp only [show (0xE0 : Int64).toInt = 0xE0 by decide,
           show (0xED : Int64).toInt = 0xED by decide,
           show (0xF0 : Int64).toInt = 0xF0 by decide,
           show (0xF4 : Int64).toInt = 0xF4 by decide] at this; omega)
    have hcp := cp2_bounds b0 b1 hb0_range.1 h0hi hb1_r.1 hb1_r.2
    refine ⟨_, 2, true,
      by simp only [hc1, hno_sp, Bool.false_eq_true, Bool.and_false, ↓reduceIte,
        bind, Bind.bind, Except.bind, pure, Pure.pure, Except.pure],
      by simp [show (2 : Int64) ≠ 0 by decide, hemp],
      fun _ => ⟨by decide, by decide, by rw [show (2 : Int64).toInt = 2 by decide]; omega⟩,
      fun _ => ⟨by omega, by omega, by omega, fun h => absurd h (by decide),
        fun _ => ⟨hcp.1, hcp.2⟩, fun h => absurd h (by decide), fun h => absurd h (by decide)⟩,
      fun h => absurd h (by decide)⟩
  rw [ite_eq_right hw2]
  have hb0_ge_e0 : 0xE0 ≤ b0.toNat := by
    have : ¬ ((Hiss.cast b0 : Int64).toInt < (0xE0 : Int64).toInt) :=
      fun h => hw2 (Int64.lt_iff_toInt_lt.mpr h)
    rw [hb0, show (0xE0 : Int64).toInt = 0xE0 by decide] at this; omega
  by_cases hw3 : (Hiss.cast b0 : Int64) < 0xF0
  · -- 3-byte sequence
    have h0hi : b0.toNat < 0xF0 := by
      have := Int64.lt_iff_toInt_lt.mp hw3
      rw [hb0, show (0xF0 : Int64).toInt = 0xF0 by decide] at this; omega
    have hrc : Hiss.rangeCount (1 : Int64) 3 = 2 := by decide
    have hrng2 : ([:2] : Std.Legacy.Range).size = 2 := by decide
    rw [if_pos hw3, shr_7f_3, hrc]
    simp only [Std.Legacy.Range.forIn_eq_forIn_range', hrng2, List.range'_succ, List.range'_zero,
      List.forIn_cons, List.forIn_nil, bind, Except.bind, pure, Except.pure,
      show ((1 : Int64) + Int64.ofNat 0) = 1 by decide,
      show ((1 : Int64) + Int64.ofNat 1) = 2 by decide,
      show ((1 : Int64) == 1) = true by decide,
      show ((2 : Int64) == 1) = false by decide,
      Bool.true_and, Bool.false_and, Bool.false_eq_true, ↓reduceIte]
    by_cases hlen1 : (1 : Int64) ≥ Hiss.len s
    · refine ⟨0xFFFD, 1, false,
        by
          have h1 : (1 : Int64) ≥ Hiss.len s := hlen1
          simp only [h1, ge_iff_le, ↓reduceIte, bind, Bind.bind, Except.bind, pure, Pure.pure, Except.pure],
        by simp [show (1 : Int64) ≠ 0 by decide, hemp],
        fun _ => ⟨by decide, by decide, by rw [show (1 : Int64).toInt = 1 by decide]; omega⟩,
        by simp, fun _ => rfl⟩
    have h1lt : 1 < s.size := by
      have : ¬ ((Hiss.len s).toInt ≤ (1 : Int64).toInt) :=
        fun h => hlen1 (Int64.le_iff_toInt_le.mpr h)
      rw [hlen, show (1 : Int64).toInt = 1 by decide] at this; omega
    simp only [hlen1, ge_iff_le, ↓reduceIte, bind, Bind.bind, Except.bind, pure, Pure.pure, Except.pure,
      Hiss.get_of_bounds s 1 (by decide) (by simpa [show (1 : Int64).toInt.toNat = 1 by decide] using h1lt),
      show (1 : Int64).toInt.toNat = 1 by decide]
    generalize s[1]'h1lt = b1
    have hb1 : (Hiss.cast b1 : Int64).toInt = (b1.toNat : Int) := cast_u8_i64_toInt b1
    by_cases hc1 : (((Hiss.cast b1 : Int64) < 0x80) || ((Hiss.cast b1 : Int64) > 0xBF)) = true
    · refine ⟨0xFFFD, 1, false,
        by simp only [bind, Bind.bind, Except.bind, pure, Pure.pure, Except.pure, hc1, ↓reduceIte],
        by simp [show (1 : Int64) ≠ 0 by decide, hemp],
        fun _ => ⟨by decide, by decide, by rw [show (1 : Int64).toInt = 1 by decide]; omega⟩,
        by simp, fun _ => rfl⟩
    have hb1_r : 0x80 ≤ b1.toNat ∧ b1.toNat ≤ 0xBF := by
      simp only [Bool.or_eq_true, decide_eq_true_eq, not_or] at hc1
      have hlo' : ¬ ((Hiss.cast b1 : Int64).toInt < (0x80 : Int64).toInt) :=
        fun h => hc1.1 (Int64.lt_iff_toInt_lt.mpr h)
      have hhi' : ¬ ((0xBF : Int64).toInt < (Hiss.cast b1 : Int64).toInt) :=
        fun h => hc1.2 (Int64.lt_iff_toInt_lt.mpr h)
      rw [hb1, show (0x80 : Int64).toInt = 0x80 by decide] at hlo'
      rw [hb1, show (0xBF : Int64).toInt = 0xBF by decide] at hhi'; omega
    by_cases hsp : (((((Hiss.cast b0 : Int64) == 0xE0) && ((Hiss.cast b1 : Int64) < 0xA0)) ||
        (((Hiss.cast b0 : Int64) == 0xED) && ((Hiss.cast b1 : Int64) > 0x9F))) ||
        (((Hiss.cast b0 : Int64) == 0xF0) && ((Hiss.cast b1 : Int64) < 0x90)) ||
        (((Hiss.cast b0 : Int64) == 0xF4) && ((Hiss.cast b1 : Int64) > 0x8F))) = true
    · refine ⟨0xFFFD, 1, false,
        by simp only [hc1, hsp, Bool.true_and, Bool.false_eq_true, ↓reduceIte,
          bind, Bind.bind, Except.bind, pure, Pure.pure, Except.pure],
        by simp [show (1 : Int64) ≠ 0 by decide, hemp],
        fun _ => ⟨by decide, by decide, by rw [show (1 : Int64).toInt = 1 by decide]; omega⟩,
        by simp, fun _ => rfl⟩
    have hno_ol : ¬ (b0.toNat = 0xE0 ∧ b1.toNat < 0xA0) := by
      intro ⟨h0e, h1l⟩; apply hsp
      have he : (Hiss.cast b0 : Int64) == 0xE0 :=
        beq_iff_eq.mpr (Int64.toInt_inj.mp (by rw [hb0, h0e]; decide))
      have hl' : (Hiss.cast b1 : Int64) < 0xA0 :=
        Int64.lt_iff_toInt_lt.mpr (by rw [hb1, show (0xA0 : Int64).toInt = 0xA0 by decide]; omega)
      simp [he, hl']
    have hno_sur : ¬ (b0.toNat = 0xED ∧ 0x9F < b1.toNat) := by
      intro ⟨h0e, h1g⟩; apply hsp
      have he : (Hiss.cast b0 : Int64) == 0xED :=
        beq_iff_eq.mpr (Int64.toInt_inj.mp (by rw [hb0, h0e]; decide))
      have hg' : (Hiss.cast b1 : Int64) > 0x9F :=
        Int64.lt_iff_toInt_lt.mpr (by rw [hb1, show (0x9F : Int64).toInt = 0x9F by decide]; omega)
      simp [he, hg']
    rw [if_neg hc1, if_neg (by rw [Bool.eq_false_iff.mpr hsp]; decide)]
    by_cases hlen2 : (2 : Int64) ≥ Hiss.len s
    · refine ⟨0xFFFD, 2, false, by simp [hlen2, bind, Except.bind, pure, Except.pure],
        by simp [show (2 : Int64) ≠ 0 by decide, hemp],
        fun _ => ⟨by decide, by decide, by rw [show (2 : Int64).toInt = 2 by decide]; omega⟩,
        by simp, fun _ => rfl⟩
    have h2lt : 2 < s.size := by
      have : ¬ ((Hiss.len s).toInt ≤ (2 : Int64).toInt) :=
        fun h => hlen2 (Int64.le_iff_toInt_le.mpr h)
      rw [hlen, show (2 : Int64).toInt = 2 by decide] at this; omega
    have hlen2_le : ¬ (Hiss.len s ≤ 2) := fun h => hlen2 h
    simp only [hlen2_le, hlen2, ge_iff_le, ↓reduceIte]
    rw [Hiss.get_of_bounds s 2 (by decide) (by simpa [show (2 : Int64).toInt.toNat = 2 by decide] using h2lt)]
    dsimp only [bind, Except.bind, pure, Except.pure]
    simp only [show (2 : Int64).toInt.toNat = 2 by decide]
    generalize s[2]'h2lt = b2
    have hb2 : (Hiss.cast b2 : Int64).toInt = (b2.toNat : Int) := cast_u8_i64_toInt b2
    by_cases hc2 : (((Hiss.cast b2 : Int64) < 0x80) || ((Hiss.cast b2 : Int64) > 0xBF)) = true
    · refine ⟨0xFFFD, 2, false, by simp [hc2, bind, Except.bind, pure, Except.pure],
        by simp [show (2 : Int64) ≠ 0 by decide, hemp],
        fun _ => ⟨by decide, by decide, by rw [show (2 : Int64).toInt = 2 by decide]; omega⟩,
        by simp, fun _ => rfl⟩
    have hb2_r : 0x80 ≤ b2.toNat ∧ b2.toNat ≤ 0xBF := by
      simp only [Bool.or_eq_true, decide_eq_true_eq, not_or] at hc2
      have hlo' : ¬ ((Hiss.cast b2 : Int64).toInt < (0x80 : Int64).toInt) :=
        fun h => hc2.1 (Int64.lt_iff_toInt_lt.mpr h)
      have hhi' : ¬ ((0xBF : Int64).toInt < (Hiss.cast b2 : Int64).toInt) :=
        fun h => hc2.2 (Int64.lt_iff_toInt_lt.mpr h)
      rw [hb2, show (0x80 : Int64).toInt = 0x80 by decide] at hlo'
      rw [hb2, show (0xBF : Int64).toInt = 0xBF by decide] at hhi'; omega
    have hcp := cp3_bounds b0 b1 b2 hb0_ge_e0 h0hi hb1_r.1 hb1_r.2 hb2_r.1 hb2_r.2 hno_ol hno_sur
    refine ⟨_, 3, true, by simp [hc2, bind, Except.bind, pure, Except.pure],
      by simp [show (3 : Int64) ≠ 0 by decide, hemp],
      fun _ => ⟨by decide, by decide, by rw [show (3 : Int64).toInt = 3 by decide]; omega⟩,
      fun _ => ⟨by omega, by omega, hcp.2.2, fun h => absurd h (by decide),
        fun h => absurd h (by decide), fun _ => ⟨hcp.1, hcp.2.1⟩, fun h => absurd h (by decide)⟩,
      fun h => absurd h (by decide)⟩
  · -- 4-byte sequence
    have hb0_ge_f0 : 0xF0 ≤ b0.toNat := by
      have : ¬ ((Hiss.cast b0 : Int64).toInt < (0xF0 : Int64).toInt) :=
        fun h => hw3 (Int64.lt_iff_toInt_lt.mpr h)
      rw [hb0, show (0xF0 : Int64).toInt = 0xF0 by decide] at this; omega
    have hrc : Hiss.rangeCount (1 : Int64) 4 = 3 := by decide
    have hrng3 : ([:3] : Std.Legacy.Range).size = 3 := by decide
    rw [if_neg hw3, shr_7f_4, hrc]
    simp only [Std.Legacy.Range.forIn_eq_forIn_range', hrng3, List.range'_succ, List.range'_zero,
      List.forIn_cons, List.forIn_nil, bind, Except.bind, pure, Except.pure,
      show ((1 : Int64) + Int64.ofNat 0) = 1 by decide,
      show ((1 : Int64) + Int64.ofNat 1) = 2 by decide,
      show ((1 : Int64) + Int64.ofNat 2) = 3 by decide,
      show ((1 : Int64) == 1) = true by decide,
      show ((2 : Int64) == 1) = false by decide,
      show ((3 : Int64) == 1) = false by decide,
      Bool.true_and, Bool.false_and, Bool.false_eq_true, ↓reduceIte]
    by_cases hlen1 : (1 : Int64) ≥ Hiss.len s
    · refine ⟨0xFFFD, 1, false,
        by
          have h1 : (1 : Int64) ≥ Hiss.len s := hlen1
          simp only [h1, ge_iff_le, ↓reduceIte, bind, Bind.bind, Except.bind, pure, Pure.pure, Except.pure],
        by simp [show (1 : Int64) ≠ 0 by decide, hemp],
        fun _ => ⟨by decide, by decide, by rw [show (1 : Int64).toInt = 1 by decide]; omega⟩,
        by simp, fun _ => rfl⟩
    have h1lt : 1 < s.size := by
      have : ¬ ((Hiss.len s).toInt ≤ (1 : Int64).toInt) :=
        fun h => hlen1 (Int64.le_iff_toInt_le.mpr h)
      rw [hlen, show (1 : Int64).toInt = 1 by decide] at this; omega
    simp only [hlen1, ge_iff_le, ↓reduceIte, bind, Bind.bind, Except.bind, pure, Pure.pure, Except.pure,
      Hiss.get_of_bounds s 1 (by decide) (by simpa [show (1 : Int64).toInt.toNat = 1 by decide] using h1lt),
      show (1 : Int64).toInt.toNat = 1 by decide]
    generalize s[1]'h1lt = b1
    have hb1 : (Hiss.cast b1 : Int64).toInt = (b1.toNat : Int) := cast_u8_i64_toInt b1
    by_cases hc1 : (((Hiss.cast b1 : Int64) < 0x80) || ((Hiss.cast b1 : Int64) > 0xBF)) = true
    · refine ⟨0xFFFD, 1, false,
        by simp only [bind, Bind.bind, Except.bind, pure, Pure.pure, Except.pure, hc1, ↓reduceIte],
        by simp [show (1 : Int64) ≠ 0 by decide, hemp],
        fun _ => ⟨by decide, by decide, by rw [show (1 : Int64).toInt = 1 by decide]; omega⟩,
        by simp, fun _ => rfl⟩
    have hb1_r : 0x80 ≤ b1.toNat ∧ b1.toNat ≤ 0xBF := by
      simp only [Bool.or_eq_true, decide_eq_true_eq, not_or] at hc1
      have hlo' : ¬ ((Hiss.cast b1 : Int64).toInt < (0x80 : Int64).toInt) :=
        fun h => hc1.1 (Int64.lt_iff_toInt_lt.mpr h)
      have hhi' : ¬ ((0xBF : Int64).toInt < (Hiss.cast b1 : Int64).toInt) :=
        fun h => hc1.2 (Int64.lt_iff_toInt_lt.mpr h)
      rw [hb1, show (0x80 : Int64).toInt = 0x80 by decide] at hlo'
      rw [hb1, show (0xBF : Int64).toInt = 0xBF by decide] at hhi'; omega
    by_cases hsp : (((((Hiss.cast b0 : Int64) == 0xE0) && ((Hiss.cast b1 : Int64) < 0xA0)) ||
        (((Hiss.cast b0 : Int64) == 0xED) && ((Hiss.cast b1 : Int64) > 0x9F))) ||
        (((Hiss.cast b0 : Int64) == 0xF0) && ((Hiss.cast b1 : Int64) < 0x90)) ||
        (((Hiss.cast b0 : Int64) == 0xF4) && ((Hiss.cast b1 : Int64) > 0x8F))) = true
    · refine ⟨0xFFFD, 1, false,
        by simp only [hc1, hsp, Bool.true_and, Bool.false_eq_true, ↓reduceIte,
          bind, Bind.bind, Except.bind, pure, Pure.pure, Except.pure],
        by simp [show (1 : Int64) ≠ 0 by decide, hemp],
        fun _ => ⟨by decide, by decide, by rw [show (1 : Int64).toInt = 1 by decide]; omega⟩,
        by simp, fun _ => rfl⟩
    have hno_ol : ¬ (b0.toNat = 0xF0 ∧ b1.toNat < 0x90) := by
      intro ⟨h0e, h1l⟩; apply hsp
      have he : (Hiss.cast b0 : Int64) == 0xF0 :=
        beq_iff_eq.mpr (Int64.toInt_inj.mp (by rw [hb0, h0e]; decide))
      have hl' : (Hiss.cast b1 : Int64) < 0x90 :=
        Int64.lt_iff_toInt_lt.mpr (by rw [hb1, show (0x90 : Int64).toInt = 0x90 by decide]; omega)
      simp [he, hl']
    have hno_hi : ¬ (b0.toNat = 0xF4 ∧ 0x8F < b1.toNat) := by
      intro ⟨h0e, h1g⟩; apply hsp
      have he : (Hiss.cast b0 : Int64) == 0xF4 :=
        beq_iff_eq.mpr (Int64.toInt_inj.mp (by rw [hb0, h0e]; decide))
      have hg' : (Hiss.cast b1 : Int64) > 0x8F :=
        Int64.lt_iff_toInt_lt.mpr (by rw [hb1, show (0x8F : Int64).toInt = 0x8F by decide]; omega)
      simp [he, hg']
    rw [if_neg hc1, if_neg (by rw [Bool.eq_false_iff.mpr hsp]; decide)]
    by_cases hlen2 : (2 : Int64) ≥ Hiss.len s
    · refine ⟨0xFFFD, 2, false, by simp [hlen2, bind, Except.bind, pure, Except.pure],
        by simp [show (2 : Int64) ≠ 0 by decide, hemp],
        fun _ => ⟨by decide, by decide, by rw [show (2 : Int64).toInt = 2 by decide]; omega⟩,
        by simp, fun _ => rfl⟩
    have h2lt : 2 < s.size := by
      have : ¬ ((Hiss.len s).toInt ≤ (2 : Int64).toInt) :=
        fun h => hlen2 (Int64.le_iff_toInt_le.mpr h)
      rw [hlen, show (2 : Int64).toInt = 2 by decide] at this; omega
    have hlen2_le : ¬ (Hiss.len s ≤ 2) := fun h => hlen2 h
    simp only [hlen2_le, hlen2, ge_iff_le, ↓reduceIte]
    rw [Hiss.get_of_bounds s 2 (by decide) (by simpa [show (2 : Int64).toInt.toNat = 2 by decide] using h2lt)]
    dsimp only [bind, Except.bind, pure, Except.pure]
    simp only [show (2 : Int64).toInt.toNat = 2 by decide]
    generalize s[2]'h2lt = b2
    have hb2 : (Hiss.cast b2 : Int64).toInt = (b2.toNat : Int) := cast_u8_i64_toInt b2
    by_cases hc2 : (((Hiss.cast b2 : Int64) < 0x80) || ((Hiss.cast b2 : Int64) > 0xBF)) = true
    · refine ⟨0xFFFD, 2, false, by simp [hc2, bind, Except.bind, pure, Except.pure],
        by simp [show (2 : Int64) ≠ 0 by decide, hemp],
        fun _ => ⟨by decide, by decide, by rw [show (2 : Int64).toInt = 2 by decide]; omega⟩,
        by simp, fun _ => rfl⟩
    have hb2_r : 0x80 ≤ b2.toNat ∧ b2.toNat ≤ 0xBF := by
      simp only [Bool.or_eq_true, decide_eq_true_eq, not_or] at hc2
      have hlo' : ¬ ((Hiss.cast b2 : Int64).toInt < (0x80 : Int64).toInt) :=
        fun h => hc2.1 (Int64.lt_iff_toInt_lt.mpr h)
      have hhi' : ¬ ((0xBF : Int64).toInt < (Hiss.cast b2 : Int64).toInt) :=
        fun h => hc2.2 (Int64.lt_iff_toInt_lt.mpr h)
      rw [hb2, show (0x80 : Int64).toInt = 0x80 by decide] at hlo'
      rw [hb2, show (0xBF : Int64).toInt = 0xBF by decide] at hhi'; omega
    rw [ite_eq_right hc2]
    by_cases hlen3 : (3 : Int64) ≥ Hiss.len s
    · refine ⟨0xFFFD, 3, false, by simp [hlen3, bind, Except.bind, pure, Except.pure],
        by simp [show (3 : Int64) ≠ 0 by decide, hemp],
        fun _ => ⟨by decide, by decide, by rw [show (3 : Int64).toInt = 3 by decide]; omega⟩,
        by simp, fun _ => rfl⟩
    have h3lt : 3 < s.size := by
      have : ¬ ((Hiss.len s).toInt ≤ (3 : Int64).toInt) :=
        fun h => hlen3 (Int64.le_iff_toInt_le.mpr h)
      rw [hlen, show (3 : Int64).toInt = 3 by decide] at this; omega
    have hlen3_le : ¬ (Hiss.len s ≤ 3) := fun h => hlen3 h
    simp only [hlen3_le, hlen3, ge_iff_le, ↓reduceIte]
    rw [Hiss.get_of_bounds s 3 (by decide) (by simpa [show (3 : Int64).toInt.toNat = 3 by decide] using h3lt)]
    dsimp only [bind, Except.bind, pure, Except.pure]
    simp only [show (3 : Int64).toInt.toNat = 3 by decide]
    generalize s[3]'h3lt = b3
    have hb3 : (Hiss.cast b3 : Int64).toInt = (b3.toNat : Int) := cast_u8_i64_toInt b3
    by_cases hc3 : (((Hiss.cast b3 : Int64) < 0x80) || ((Hiss.cast b3 : Int64) > 0xBF)) = true
    · refine ⟨0xFFFD, 3, false, by simp [hc3, bind, Except.bind, pure, Except.pure],
        by simp [show (3 : Int64) ≠ 0 by decide, hemp],
        fun _ => ⟨by decide, by decide, by rw [show (3 : Int64).toInt = 3 by decide]; omega⟩,
        by simp, fun _ => rfl⟩
    have hb3_r : 0x80 ≤ b3.toNat ∧ b3.toNat ≤ 0xBF := by
      simp only [Bool.or_eq_true, decide_eq_true_eq, not_or] at hc3
      have hlo' : ¬ ((Hiss.cast b3 : Int64).toInt < (0x80 : Int64).toInt) :=
        fun h => hc3.1 (Int64.lt_iff_toInt_lt.mpr h)
      have hhi' : ¬ ((0xBF : Int64).toInt < (Hiss.cast b3 : Int64).toInt) :=
        fun h => hc3.2 (Int64.lt_iff_toInt_lt.mpr h)
      rw [hb3, show (0x80 : Int64).toInt = 0x80 by decide] at hlo'
      rw [hb3, show (0xBF : Int64).toInt = 0xBF by decide] at hhi'; omega
    have hcp := cp4_bounds b0 b1 b2 b3 hb0_ge_f0 hb0_range.2 hb1_r.1 hb1_r.2 hb2_r.1 hb2_r.2
      hb3_r.1 hb3_r.2 hno_ol hno_hi
    refine ⟨_, 4, true, by simp [hc3, bind, Except.bind, pure, Except.pure],
      by simp [show (4 : Int64) ≠ 0 by decide, hemp],
      fun _ => ⟨by decide, by decide, by rw [show (4 : Int64).toInt = 4 by decide]; omega⟩,
      fun _ => ⟨by omega, hcp.2, by omega, fun h => absurd h (by decide),
        fun h => absurd h (by decide), fun h => absurd h (by decide), fun _ => ⟨hcp.1, hcp.2⟩⟩,
      fun h => absurd h (by decide)⟩

/-- Explicit RFC 3629 rejection of overlong `0xC0`/`0xC1` leads and `> U+10FFFF` (`≥ 0xF5`) leads. -/
theorem decode_utf8_rejects_bad_leads (s : Array UInt8) (hsz : s.size < 2 ^ 63)
    (hpos : 0 < s.size)
    (hbad : s[0]'hpos = 0xC0 ∨ s[0]'hpos = 0xC1 ∨ (0xF5 : UInt8) ≤ s[0]'hpos) :
    decode_utf8 s = .ok (0xFFFD, 1, false) := by
  have hlen : (Hiss.len s).toInt = (s.size : Int) := int64_len_toInt s hsz
  have hcond : Hiss.len s > 0 :=
    Int64.lt_iff_toInt_lt.mpr (by rw [show (0 : Int64).toInt = 0 by decide]; omega)
  unfold decode_utf8
  rw [ite_eq_right (by simp [hcond])]
  simp only [Hiss.get_of_bounds s 0 (by decide) (by rw [show (0 : Int64).toInt.toNat = 0 by decide]; exact hpos),
    bind, Except.bind, pure, Except.pure, show (0 : Int64).toInt.toNat = 0 by decide]
  have hb0 := cast_u8_i64_toInt (s[0]'hpos)
  have hno_asc : ¬ ((Hiss.cast (s[0]'hpos) : Int64) < 0x80) := by
    intro hlt; have := Int64.lt_iff_toInt_lt.mp hlt
    rw [hb0, show (0x80 : Int64).toInt = 0x80 by decide] at this
    rcases hbad with heq | heq | hge
    · rw [heq] at this; exact absurd this (by decide)
    · rw [heq] at this; exact absurd this (by decide)
    · have : 0xF5 ≤ (s[0]'hpos).toNat := hge; omega
  have hyes_bad : (((Hiss.cast (s[0]'hpos) : Int64) < 0xC2) ||
      ((Hiss.cast (s[0]'hpos) : Int64) > 0xF4)) = true := by
    simp only [Bool.or_eq_true, decide_eq_true_eq]
    rcases hbad with heq | heq | hge
    · left; exact Int64.lt_iff_toInt_lt.mpr (by rw [hb0, heq]; decide)
    · left; exact Int64.lt_iff_toInt_lt.mpr (by rw [hb0, heq]; decide)
    · right; exact Int64.lt_iff_toInt_lt.mpr (by
        rw [hb0, show (0xF4 : Int64).toInt = 0xF4 by decide]
        have : 0xF5 ≤ (s[0]'hpos).toNat := hge; omega)
  simp [hno_asc, hyes_bad]

/-- `decode_utf8_lossy` agrees with `decode_utf8` on `(cp, size)`, hence also consumes `1..4` bytes
(`0` iff empty) and never emits a lone surrogate. -/
theorem decode_utf8_lossy_spec (s : Array UInt8) (hsz : s.size < 2 ^ 63) :
    ∃ cp size,
      decode_utf8_lossy s = .ok (cp, size) ∧
      (size = 0 ↔ s.size = 0) ∧
      (0 < s.size → 1 ≤ size.toInt ∧ size.toInt ≤ 4 ∧ size.toInt ≤ (s.size : Int)) ∧
      ¬ (0xD800 ≤ cp.toInt ∧ cp.toInt ≤ 0xDFFF) ∧
      0 ≤ cp.toInt ∧ cp.toInt ≤ 0x10FFFF := by
  obtain ⟨cp, size, valid, heq, hz, hstep, hval, hinv⟩ := decode_utf8_spec s hsz
  refine ⟨cp, size, by simp [decode_utf8_lossy, heq, bind, Except.bind, pure, Except.pure],
    hz, hstep, ?_, ?_, ?_⟩
  · cases valid
    · rw [hinv rfl]; decide
    · exact (hval rfl).2.2.1
  · cases valid
    · rw [hinv rfl]; decide
    · exact (hval rfl).1
  · cases valid
    · rw [hinv rfl]; decide
    · exact (hval rfl).2.1

private theorem u8_lt_80_iff_bit7 (b : UInt8) : b < 0x80 ↔ b.toBitVec.getLsbD 7 = false := by
  have hb : b.toNat < 256 := b.toBitVec.isLt
  rw [UInt8.lt_iff_toNat_lt, show (0x80 : UInt8).toNat = 128 from rfl]
  change b.toNat < 128 ↔ b.toNat.testBit 7 = false
  rw [Nat.testBit_eq_decide_div_mod_eq, show (2 ^ 7 : Nat) = 128 from rfl]
  by_cases h : b.toNat < 128
  · simp [h, show b.toNat / 128 = 0 by omega]
  · simp [h, show b.toNat / 128 = 1 by omega]

private theorem u64_ascii_mask_getLsbD (i : Nat) (hi : i < 64) :
    (0x8080808080808080 : UInt64).toBitVec.getLsbD i = decide (i % 8 = 7) := by
  have hall : ∀ k : Fin 64,
      (0x8080808080808080 : UInt64).toBitVec.getLsbD k.val = decide (k.val % 8 = 7) := by decide
  exact hall ⟨i, hi⟩

private theorem u64_pack_lane_bit7 (b0 b1 b2 b3 b4 b5 b6 b7 : UInt8) (k : Nat) (hk : k < 8) :
    let w : UInt64 :=
      (((((((UInt64.ofBitVec (b0.toBitVec.setWidth 64) |||
        UInt64.ofBitVec (b1.toBitVec.setWidth 64) <<< 8) |||
        UInt64.ofBitVec (b2.toBitVec.setWidth 64) <<< 16) |||
        UInt64.ofBitVec (b3.toBitVec.setWidth 64) <<< 24) |||
        UInt64.ofBitVec (b4.toBitVec.setWidth 64) <<< 32) |||
        UInt64.ofBitVec (b5.toBitVec.setWidth 64) <<< 40) |||
        UInt64.ofBitVec (b6.toBitVec.setWidth 64) <<< 48) |||
        UInt64.ofBitVec (b7.toBitVec.setWidth 64) <<< 56)
    w.toBitVec.getLsbD (8 * k + 7) =
      match k with
      | 0 => b0.toBitVec.getLsbD 7 | 1 => b1.toBitVec.getLsbD 7
      | 2 => b2.toBitVec.getLsbD 7 | 3 => b3.toBitVec.getLsbD 7
      | 4 => b4.toBitVec.getLsbD 7 | 5 => b5.toBitVec.getLsbD 7
      | 6 => b6.toBitVec.getLsbD 7 | _ => b7.toBitVec.getLsbD 7 := by
  have hsh : ∀ (b : UInt8) (s : Nat) (i : Nat), s < 64 → i < 64 →
      (UInt64.ofBitVec (b.toBitVec.setWidth 64) <<< UInt64.ofNat s).toBitVec.getLsbD i =
        if s ≤ i ∧ i < s + 8 then b.toBitVec.getLsbD (i - s) else false := by
    intro b s i hs hi
    rw [UInt64.toBitVec_shiftLeft, UInt64.toBitVec_ofBitVec, BitVec.shiftLeft_eq',
      show ((UInt64.ofNat s).toBitVec % 64).toNat = s by
        rw [BitVec.toNat_umod]; simp [UInt64.toBitVec_ofNat, BitVec.toNat_ofNat]; omega,
      BitVec.getLsbD_shiftLeft, BitVec.getLsbD_setWidth]
    by_cases hge : s ≤ i
    · by_cases hlt8 : i < s + 8
      · simp [hge, hlt8, show ¬(i < s) by omega, show i - s < 64 by omega, hi]
      · have hge8 : 8 ≤ i - s := by omega
        simp [hge, hlt8, show ¬(i < s) by omega, BitVec.getLsbD_of_ge b.toBitVec _ hge8]
    · simp [hge, show i < s by omega]
  have h0 : ∀ (b : UInt8) (i : Nat), i < 64 →
      (UInt64.ofBitVec (b.toBitVec.setWidth 64)).toBitVec.getLsbD i =
        if i < 8 then b.toBitVec.getLsbD i else false := by
    intro b i hi
    rw [UInt64.toBitVec_ofBitVec, BitVec.getLsbD_setWidth]
    by_cases h8 : i < 8
    · simp [h8, hi]
    · simp [h8, BitVec.getLsbD_of_ge b.toBitVec i (by omega)]
  dsimp only
  simp only [UInt64.toBitVec_or, BitVec.getLsbD_or,
    h0 b0 (8 * k + 7) (by omega),
    show (8 : UInt64) = UInt64.ofNat 8 from rfl, hsh b1 8 (8 * k + 7) (by decide) (by omega),
    show (16 : UInt64) = UInt64.ofNat 16 from rfl, hsh b2 16 (8 * k + 7) (by decide) (by omega),
    show (24 : UInt64) = UInt64.ofNat 24 from rfl, hsh b3 24 (8 * k + 7) (by decide) (by omega),
    show (32 : UInt64) = UInt64.ofNat 32 from rfl, hsh b4 32 (8 * k + 7) (by decide) (by omega),
    show (40 : UInt64) = UInt64.ofNat 40 from rfl, hsh b5 40 (8 * k + 7) (by decide) (by omega),
    show (48 : UInt64) = UInt64.ofNat 48 from rfl, hsh b6 48 (8 * k + 7) (by decide) (by omega),
    show (56 : UInt64) = UInt64.ofNat 56 from rfl, hsh b7 56 (8 * k + 7) (by decide) (by omega)]
  match k with
  | 0 | 1 | 2 | 3 | 4 | 5 | 6 | 7 => simp

private theorem swar_ascii_pack_eq (b0 b1 b2 b3 b4 b5 b6 b7 : UInt8) :
    let w : UInt64 :=
      (((((((UInt64.ofBitVec (b0.toBitVec.setWidth 64) |||
        UInt64.ofBitVec (b1.toBitVec.setWidth 64) <<< 8) |||
        UInt64.ofBitVec (b2.toBitVec.setWidth 64) <<< 16) |||
        UInt64.ofBitVec (b3.toBitVec.setWidth 64) <<< 24) |||
        UInt64.ofBitVec (b4.toBitVec.setWidth 64) <<< 32) |||
        UInt64.ofBitVec (b5.toBitVec.setWidth 64) <<< 40) |||
        UInt64.ofBitVec (b6.toBitVec.setWidth 64) <<< 48) |||
        UInt64.ofBitVec (b7.toBitVec.setWidth 64) <<< 56)
    ((w &&& 0x8080808080808080) == 0) =
      (b0 < 0x80 && b1 < 0x80 && b2 < 0x80 && b3 < 0x80 &&
       b4 < 0x80 && b5 < 0x80 && b6 < 0x80 && b7 < 0x80) := by
  intro w
  apply Bool.eq_iff_iff.mpr
  simp only [beq_iff_eq, Bool.and_eq_true, decide_eq_true_eq, u8_lt_80_iff_bit7]
  rw [← UInt64.toBitVec_inj, UInt64.toBitVec_and]
  constructor
  · intro hz
    have hbit : ∀ k, k < 8 → w.toBitVec.getLsbD (8 * k + 7) = false := by
      intro k hk
      have h := congrArg (fun v => v.getLsbD (8 * k + 7)) hz
      rw [BitVec.getLsbD_and, u64_ascii_mask_getLsbD (8 * k + 7) (by omega),
        show (8 * k + 7) % 8 = 7 by omega, show decide (7 = 7) = true from rfl,
        Bool.and_true, show (0 : UInt64).toBitVec.getLsbD (8 * k + 7) = false from BitVec.getLsbD_zero] at h
      exact h
    exact ⟨⟨⟨⟨⟨⟨⟨(u64_pack_lane_bit7 b0 b1 b2 b3 b4 b5 b6 b7 0 (by decide)).symm.trans (hbit 0 (by decide)),
      (u64_pack_lane_bit7 b0 b1 b2 b3 b4 b5 b6 b7 1 (by decide)).symm.trans (hbit 1 (by decide))⟩,
      (u64_pack_lane_bit7 b0 b1 b2 b3 b4 b5 b6 b7 2 (by decide)).symm.trans (hbit 2 (by decide))⟩,
      (u64_pack_lane_bit7 b0 b1 b2 b3 b4 b5 b6 b7 3 (by decide)).symm.trans (hbit 3 (by decide))⟩,
      (u64_pack_lane_bit7 b0 b1 b2 b3 b4 b5 b6 b7 4 (by decide)).symm.trans (hbit 4 (by decide))⟩,
      (u64_pack_lane_bit7 b0 b1 b2 b3 b4 b5 b6 b7 5 (by decide)).symm.trans (hbit 5 (by decide))⟩,
      (u64_pack_lane_bit7 b0 b1 b2 b3 b4 b5 b6 b7 6 (by decide)).symm.trans (hbit 6 (by decide))⟩,
      (u64_pack_lane_bit7 b0 b1 b2 b3 b4 b5 b6 b7 7 (by decide)).symm.trans (hbit 7 (by decide))⟩
  · rintro ⟨⟨⟨⟨⟨⟨⟨h0, h1⟩, h2⟩, h3⟩, h4⟩, h5⟩, h6⟩, h7⟩
    apply BitVec.eq_of_getLsbD_eq; intro i hi
    rw [BitVec.getLsbD_and, u64_ascii_mask_getLsbD i hi, show (0 : UInt64).toBitVec.getLsbD i = false from BitVec.getLsbD_zero]
    by_cases hm : i % 8 = 7
    · have hk : i / 8 < 8 := by omega
      have hi_eq : i = 8 * (i / 8) + 7 := by omega
      rw [decide_eq_true hm, Bool.and_true, hi_eq, u64_pack_lane_bit7 b0 b1 b2 b3 b4 b5 b6 b7 (i / 8) hk]
      match i / 8, hk with
      | 0, _ => exact h0 | 1, _ => exact h1 | 2, _ => exact h2 | 3, _ => exact h3
      | 4, _ => exact h4 | 5, _ => exact h5 | 6, _ => exact h6 | 7, _ => exact h7
    · rw [decide_eq_false hm, Bool.and_false]

/-- SWAR ASCII check equivalence: the 8-byte high-bit test in `is_pure_ascii` (`read_le_u64`)
matches checking every individual byte `< 0x80` over ALL 8-byte sequences. -/
theorem swar_ascii_le_u64_iff_bytewise (b0 b1 b2 b3 b4 b5 b6 b7 : UInt8) :
    (((read_le_u64 #[b0, b1, b2, b3, b4, b5, b6, b7] 0) >>= fun w =>
        pure ((w &&& 0x8080808080808080) == 0)) =
      .ok (b0 < 0x80 && b1 < 0x80 && b2 < 0x80 && b3 < 0x80 &&
           b4 < 0x80 && b5 < 0x80 && b6 < 0x80 && b7 < 0x80)) := by
  have hsz : #[b0, b1, b2, b3, b4, b5, b6, b7].size = 8 := rfl
  have hg0 : ∀ (a0 a1 a2 a3 a4 a5 a6 a7 : UInt8), (#[a0, a1, a2, a3, a4, a5, a6, a7][0]'(by show 0 < 8; decide)) = a0 := fun _ _ _ _ _ _ _ _ => rfl
  have hg1 : ∀ (a0 a1 a2 a3 a4 a5 a6 a7 : UInt8), (#[a0, a1, a2, a3, a4, a5, a6, a7][1]'(by show 1 < 8; decide)) = a1 := fun _ _ _ _ _ _ _ _ => rfl
  have hg2 : ∀ (a0 a1 a2 a3 a4 a5 a6 a7 : UInt8), (#[a0, a1, a2, a3, a4, a5, a6, a7][2]'(by show 2 < 8; decide)) = a2 := fun _ _ _ _ _ _ _ _ => rfl
  have hg3 : ∀ (a0 a1 a2 a3 a4 a5 a6 a7 : UInt8), (#[a0, a1, a2, a3, a4, a5, a6, a7][3]'(by show 3 < 8; decide)) = a3 := fun _ _ _ _ _ _ _ _ => rfl
  have hg4 : ∀ (a0 a1 a2 a3 a4 a5 a6 a7 : UInt8), (#[a0, a1, a2, a3, a4, a5, a6, a7][4]'(by show 4 < 8; decide)) = a4 := fun _ _ _ _ _ _ _ _ => rfl
  have hg5 : ∀ (a0 a1 a2 a3 a4 a5 a6 a7 : UInt8), (#[a0, a1, a2, a3, a4, a5, a6, a7][5]'(by show 5 < 8; decide)) = a5 := fun _ _ _ _ _ _ _ _ => rfl
  have hg6 : ∀ (a0 a1 a2 a3 a4 a5 a6 a7 : UInt8), (#[a0, a1, a2, a3, a4, a5, a6, a7][6]'(by show 6 < 8; decide)) = a6 := fun _ _ _ _ _ _ _ _ => rfl
  have hg7 : ∀ (a0 a1 a2 a3 a4 a5 a6 a7 : UInt8), (#[a0, a1, a2, a3, a4, a5, a6, a7][7]'(by show 7 < 8; decide)) = a7 := fun _ _ _ _ _ _ _ _ => rfl
  unfold read_le_u64
  rw [show Hiss.len #[b0, b1, b2, b3, b4, b5, b6, b7] = 8 from rfl,
      if_neg (by decide),
      show (0 : Int64) + 8 = 8 from rfl,
      Hiss.slice_of_bounds #[b0, b1, b2, b3, b4, b5, b6, b7] 0 8 (by decide) (by decide) (by rw [hsz]; decide),
      show (0 : Int64).toInt.toNat = 0 from rfl, show (8 : Int64).toInt.toNat = 8 from rfl,
      show (#[b0, b1, b2, b3, b4, b5, b6, b7].extract 0 8) = #[b0, b1, b2, b3, b4, b5, b6, b7] from rfl]
  dsimp only [bind, Except.bind]
  rw [Hiss.get_of_bounds #[b0, b1, b2, b3, b4, b5, b6, b7] 0 (by decide) (by rw [hsz]; decide),
      Hiss.get_of_bounds #[b0, b1, b2, b3, b4, b5, b6, b7] 1 (by decide) (by rw [hsz]; decide),
      Hiss.get_of_bounds #[b0, b1, b2, b3, b4, b5, b6, b7] 2 (by decide) (by rw [hsz]; decide),
      Hiss.get_of_bounds #[b0, b1, b2, b3, b4, b5, b6, b7] 3 (by decide) (by rw [hsz]; decide),
      Hiss.get_of_bounds #[b0, b1, b2, b3, b4, b5, b6, b7] 4 (by decide) (by rw [hsz]; decide),
      Hiss.get_of_bounds #[b0, b1, b2, b3, b4, b5, b6, b7] 5 (by decide) (by rw [hsz]; decide),
      Hiss.get_of_bounds #[b0, b1, b2, b3, b4, b5, b6, b7] 6 (by decide) (by rw [hsz]; decide),
      Hiss.get_of_bounds #[b0, b1, b2, b3, b4, b5, b6, b7] 7 (by decide) (by rw [hsz]; decide)]
  dsimp only [bind, Except.bind, pure, Except.pure]
  congr 1
  simp only [show (0 : Int64).toInt.toNat = 0 by decide, show (1 : Int64).toInt.toNat = 1 by decide,
    show (2 : Int64).toInt.toNat = 2 by decide, show (3 : Int64).toInt.toNat = 3 by decide,
    show (4 : Int64).toInt.toNat = 4 by decide, show (5 : Int64).toInt.toNat = 5 by decide,
    show (6 : Int64).toInt.toNat = 6 by decide, show (7 : Int64).toInt.toNat = 7 by decide,
    hg0, hg1, hg2, hg3, hg4, hg5, hg6, hg7, cast_u8_u64_eq_bv, shl_u64_nat_eq,
    show UInt64.ofNat (8 % 64) = 8 from rfl,
    show UInt64.ofNat (16 % 64) = 16 from rfl,
    show UInt64.ofNat (24 % 64) = 24 from rfl,
    show UInt64.ofNat (32 % 64) = 32 from rfl,
    show UInt64.ofNat (40 % 64) = 40 from rfl,
    show UInt64.ofNat (48 % 64) = 48 from rfl,
    show UInt64.ofNat (56 % 64) = 56 from rfl]
  exact swar_ascii_pack_eq b0 b1 b2 b3 b4 b5 b6 b7

/-- SWAR ASCII check equivalence for `read_be_u64` (used by `skip_utf8_dfa_ascii_run`). -/
theorem swar_ascii_be_u64_iff_bytewise (b0 b1 b2 b3 b4 b5 b6 b7 : UInt8) :
    (((read_be_u64 #[b0, b1, b2, b3, b4, b5, b6, b7] 0) >>= fun w =>
        pure ((w &&& 0x8080808080808080) == 0)) =
      .ok (b0 < 0x80 && b1 < 0x80 && b2 < 0x80 && b3 < 0x80 &&
           b4 < 0x80 && b5 < 0x80 && b6 < 0x80 && b7 < 0x80)) := by
  have hsz : #[b0, b1, b2, b3, b4, b5, b6, b7].size = 8 := rfl
  have hg0 : ∀ (a0 a1 a2 a3 a4 a5 a6 a7 : UInt8), (#[a0, a1, a2, a3, a4, a5, a6, a7][0]'(by show 0 < 8; decide)) = a0 := fun _ _ _ _ _ _ _ _ => rfl
  have hg1 : ∀ (a0 a1 a2 a3 a4 a5 a6 a7 : UInt8), (#[a0, a1, a2, a3, a4, a5, a6, a7][1]'(by show 1 < 8; decide)) = a1 := fun _ _ _ _ _ _ _ _ => rfl
  have hg2 : ∀ (a0 a1 a2 a3 a4 a5 a6 a7 : UInt8), (#[a0, a1, a2, a3, a4, a5, a6, a7][2]'(by show 2 < 8; decide)) = a2 := fun _ _ _ _ _ _ _ _ => rfl
  have hg3 : ∀ (a0 a1 a2 a3 a4 a5 a6 a7 : UInt8), (#[a0, a1, a2, a3, a4, a5, a6, a7][3]'(by show 3 < 8; decide)) = a3 := fun _ _ _ _ _ _ _ _ => rfl
  have hg4 : ∀ (a0 a1 a2 a3 a4 a5 a6 a7 : UInt8), (#[a0, a1, a2, a3, a4, a5, a6, a7][4]'(by show 4 < 8; decide)) = a4 := fun _ _ _ _ _ _ _ _ => rfl
  have hg5 : ∀ (a0 a1 a2 a3 a4 a5 a6 a7 : UInt8), (#[a0, a1, a2, a3, a4, a5, a6, a7][5]'(by show 5 < 8; decide)) = a5 := fun _ _ _ _ _ _ _ _ => rfl
  have hg6 : ∀ (a0 a1 a2 a3 a4 a5 a6 a7 : UInt8), (#[a0, a1, a2, a3, a4, a5, a6, a7][6]'(by show 6 < 8; decide)) = a6 := fun _ _ _ _ _ _ _ _ => rfl
  have hg7 : ∀ (a0 a1 a2 a3 a4 a5 a6 a7 : UInt8), (#[a0, a1, a2, a3, a4, a5, a6, a7][7]'(by show 7 < 8; decide)) = a7 := fun _ _ _ _ _ _ _ _ => rfl
  unfold read_be_u64
  rw [show Hiss.len #[b0, b1, b2, b3, b4, b5, b6, b7] = 8 from rfl,
      if_neg (by decide),
      show (0 : Int64) + 8 = 8 from rfl,
      Hiss.slice_of_bounds #[b0, b1, b2, b3, b4, b5, b6, b7] 0 8 (by decide) (by decide) (by rw [hsz]; decide),
      show (0 : Int64).toInt.toNat = 0 from rfl, show (8 : Int64).toInt.toNat = 8 from rfl,
      show (#[b0, b1, b2, b3, b4, b5, b6, b7].extract 0 8) = #[b0, b1, b2, b3, b4, b5, b6, b7] from rfl]
  dsimp only [bind, Except.bind]
  rw [Hiss.get_of_bounds #[b0, b1, b2, b3, b4, b5, b6, b7] 0 (by decide) (by rw [hsz]; decide),
      Hiss.get_of_bounds #[b0, b1, b2, b3, b4, b5, b6, b7] 1 (by decide) (by rw [hsz]; decide),
      Hiss.get_of_bounds #[b0, b1, b2, b3, b4, b5, b6, b7] 2 (by decide) (by rw [hsz]; decide),
      Hiss.get_of_bounds #[b0, b1, b2, b3, b4, b5, b6, b7] 3 (by decide) (by rw [hsz]; decide),
      Hiss.get_of_bounds #[b0, b1, b2, b3, b4, b5, b6, b7] 4 (by decide) (by rw [hsz]; decide),
      Hiss.get_of_bounds #[b0, b1, b2, b3, b4, b5, b6, b7] 5 (by decide) (by rw [hsz]; decide),
      Hiss.get_of_bounds #[b0, b1, b2, b3, b4, b5, b6, b7] 6 (by decide) (by rw [hsz]; decide),
      Hiss.get_of_bounds #[b0, b1, b2, b3, b4, b5, b6, b7] 7 (by decide) (by rw [hsz]; decide)]
  dsimp only [bind, Except.bind, pure, Except.pure]
  congr 1
  simp only [show (0 : Int64).toInt.toNat = 0 by decide, show (1 : Int64).toInt.toNat = 1 by decide,
    show (2 : Int64).toInt.toNat = 2 by decide, show (3 : Int64).toInt.toNat = 3 by decide,
    show (4 : Int64).toInt.toNat = 4 by decide, show (5 : Int64).toInt.toNat = 5 by decide,
    show (6 : Int64).toInt.toNat = 6 by decide, show (7 : Int64).toInt.toNat = 7 by decide,
    hg0, hg1, hg2, hg3, hg4, hg5, hg6, hg7, cast_u8_u64_eq_bv, shl_u64_nat_eq,
    show UInt64.ofNat (8 % 64) = 8 from rfl,
    show UInt64.ofNat (16 % 64) = 16 from rfl,
    show UInt64.ofNat (24 % 64) = 24 from rfl,
    show UInt64.ofNat (32 % 64) = 32 from rfl,
    show UInt64.ofNat (40 % 64) = 40 from rfl,
    show UInt64.ofNat (48 % 64) = 48 from rfl,
    show UInt64.ofNat (56 % 64) = 56 from rfl]
  have hrev :
      (((((((UInt64.ofBitVec (b0.toBitVec.setWidth 64) <<< 56 |||
        UInt64.ofBitVec (b1.toBitVec.setWidth 64) <<< 48) |||
        UInt64.ofBitVec (b2.toBitVec.setWidth 64) <<< 40) |||
        UInt64.ofBitVec (b3.toBitVec.setWidth 64) <<< 32) |||
        UInt64.ofBitVec (b4.toBitVec.setWidth 64) <<< 24) |||
        UInt64.ofBitVec (b5.toBitVec.setWidth 64) <<< 16) |||
        UInt64.ofBitVec (b6.toBitVec.setWidth 64) <<< 8) |||
        UInt64.ofBitVec (b7.toBitVec.setWidth 64)) =
      (((((((UInt64.ofBitVec (b7.toBitVec.setWidth 64) |||
        UInt64.ofBitVec (b6.toBitVec.setWidth 64) <<< 8) |||
        UInt64.ofBitVec (b5.toBitVec.setWidth 64) <<< 16) |||
        UInt64.ofBitVec (b4.toBitVec.setWidth 64) <<< 24) |||
        UInt64.ofBitVec (b3.toBitVec.setWidth 64) <<< 32) |||
        UInt64.ofBitVec (b2.toBitVec.setWidth 64) <<< 40) |||
        UInt64.ofBitVec (b1.toBitVec.setWidth 64) <<< 48) |||
        UInt64.ofBitVec (b0.toBitVec.setWidth 64) <<< 56) := by
    apply UInt64.eq_of_toBitVec_eq; apply BitVec.eq_of_getLsbD_eq; intro i _
    simp only [UInt64.toBitVec_or, BitVec.getLsbD_or]; ac_rfl
  rw [hrev, swar_ascii_pack_eq b7 b6 b5 b4 b3 b2 b1 b0]
  ac_rfl

/-- Exact 16-byte SWAR ASCII fast-path equivalence (`((w1 ||| w2) &&& 0x8080808080808080) == 0`). -/
theorem swar_ascii_pair_iff_bytewise (w1 w2 : UInt64) :
    (((w1 ||| w2) &&& 0x8080808080808080) == 0) =
      (((w1 &&& 0x8080808080808080) == 0) && ((w2 &&& 0x8080808080808080) == 0)) := by
  apply Bool.eq_iff_iff.mpr
  simp only [Bool.and_eq_true, beq_iff_eq, ← UInt64.toBitVec_inj,
    UInt64.toBitVec_and, UInt64.toBitVec_or]
  constructor
  · intro h
    constructor <;> (
      apply BitVec.eq_of_getLsbD_eq; intro i hi
      have hb := congrArg (fun v => v.getLsbD i) h
      simp only [BitVec.getLsbD_and, BitVec.getLsbD_or,
        show (0 : UInt64).toBitVec.getLsbD i = false from BitVec.getLsbD_zero,
        show (0x8080808080808080 : UInt64).toBitVec = 0x8080808080808080#64 from rfl] at hb ⊢
      cases hw1 : w1.toBitVec.getLsbD i <;> cases hw2 : w2.toBitVec.getLsbD i <;>
        cases hm : (0x8080808080808080#64).getLsbD i <;>
        simp [hw1, hw2, hm] at hb ⊢)
  · rintro ⟨h1, h2⟩
    apply BitVec.eq_of_getLsbD_eq; intro i hi
    have hb1 := congrArg (fun v => v.getLsbD i) h1
    have hb2 := congrArg (fun v => v.getLsbD i) h2
    simp only [BitVec.getLsbD_and, BitVec.getLsbD_or,
      show (0 : UInt64).toBitVec.getLsbD i = false from BitVec.getLsbD_zero,
      show (0x8080808080808080 : UInt64).toBitVec = 0x8080808080808080#64 from rfl] at hb1 hb2 ⊢
    cases hw1 : w1.toBitVec.getLsbD i <;> cases hw2 : w2.toBitVec.getLsbD i <;>
      cases hm : (0x8080808080808080#64).getLsbD i <;>
      simp [hw1, hw2, hm] at hb1 hb2 ⊢

end WingProofs.WingUtf8Props
