-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

-- Formal proofs over `WingProofs.Gen.HttpLexical`
-- (translated from goose-wing/http/headers/lexical.goose).
-- Covers RFC 9110 §5.5/§5.6.2 & RFC 9112 SWAR invariants: `swar_to_lower_64` equivalence
-- to bytewise ASCII lowercase over all `u64`, `swar_has_zero_byte` / `swar_has_byte` /
-- `swar_has_ctl_or_del` exactness, `hash_header_name`, `advance_crlf`, and `read_le_u64`.
import Std.Tactic.BVDecide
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

/-- `swar_to_lower_64` matches bytewise ASCII lowercase across all 8 lanes for every `UInt64`
(including high-bit bytes `0x80..0xFF`, `'@' = 0x40`, and `'[' = 0x5B`). -/
theorem swar_to_lower_64_spec (v : UInt64) :
    swar_to_lower_64 v = refLower64 v := by
  have hsh : ∀ x : UInt64, Hiss.shr x 2 = x >>> 2 := by
    intro x; rw [shr_u64_nat_eq]; rfl
  simp only [swar_to_lower_64, refLower64, hsh, Id.run, pure, Pure.pure]
  bv_decide

theorem swar_to_lower_64_idempotent (v : UInt64) :
    swar_to_lower_64 (swar_to_lower_64 v) = swar_to_lower_64 v := by
  have hsh : ∀ x : UInt64, Hiss.shr x 2 = x >>> 2 := by
    intro x; rw [shr_u64_nat_eq]; rfl
  simp only [swar_to_lower_64, hsh, Id.run, pure, Pure.pure]
  bv_decide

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
        | zero => simp [b] at hlt; omega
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
  have hl : asciiLowerByte (asciiLowerByte b) = asciiLowerByte b := by
    unfold asciiLowerByte
    split
    · bv_decide
    · bv_decide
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
    simp [hge0, hle]
  unfold advance_crlf
  dsimp only [bind, Except.bind]
  rw [if_neg (by rw [heof_cond]; decide), hsl]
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
    simp only [Array.getElem_extract, h0, Nat.add_zero]
    exact hlf
  have hok_b : (le >= 0 && le <= Hiss.len buf) = true := by simp only [hge0, hle, Bool.and_self]
  unfold advance_crlf
  dsimp only [bind, Except.bind]
  rw [if_neg (by rw [hok_b]; decide), hsl]
  dsimp only
  rw [if_neg (by rw [hnz]; decide), hg0]
  dsimp only
  rw [if_neg (by decide : ¬ ((10 : UInt8) == 13) = true), if_pos (by decide : ((10 : UInt8) == 10) = true)]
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
