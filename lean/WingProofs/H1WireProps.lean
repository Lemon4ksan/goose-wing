-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

-- Formal proofs over `WingProofs.Gen.H1Wire` (translated from goose-wing/h1/wire.goose).
import WingProofs.Gen.H1Wire

namespace WingProofs.H1WireProps

open Hiss
open WingProofs.Gen.H1Wire

-- Concrete ground-truth checks.
#guard is_valid_token "Content-Type".toUTF8.data == .ok true
#guard is_valid_token #[] == .ok false
#guard is_valid_token "Bad Name".toUTF8.data == .ok false
#guard is_valid_token "Bad:Name".toUTF8.data == .ok false

#guard is_valid_field_value "text/plain; charset=utf-8".toUTF8.data == .ok true
#guard is_valid_field_value "a\tb".toUTF8.data == .ok true
#guard is_valid_field_value "a\rb".toUTF8.data == .ok false
#guard is_valid_field_value "a\nb".toUTF8.data == .ok false
#guard is_valid_field_value #[0x7F] == .ok false
#guard is_valid_field_value #[0x80] == .ok true

#guard swar_has_zero_byte 0x0001020304050607 == true
#guard swar_has_zero_byte 0x0102030405060708 == false
#guard swar_has_byte 0x4142434445464748 0x44 == true
#guard swar_has_byte 0x4142434445464748 0x49 == false
#guard swar_has_ctl_or_del 0x4142434445464748 == false
#guard swar_has_ctl_or_del 0x41420D4445464748 == true
#guard swar_has_ctl_or_del 0x41427F4445464748 == true

#guard has_bare_cr_or_lf "".toUTF8.data == .ok false
#guard has_bare_cr_or_lf "a: b\r\n".toUTF8.data == .ok false
#guard has_bare_cr_or_lf "a\rb".toUTF8.data == .ok true
#guard has_bare_cr_or_lf "a\nb".toUTF8.data == .ok true
#guard has_bare_cr_or_lf "\n\r".toUTF8.data == .ok true

#guard is_lws 32 == true
#guard is_lws 9 == true
#guard is_lws 13 == false
#guard is_lws 10 == false

#guard advance_h1_lws " \t x".toUTF8.data 0 == .ok 3
#guard h1_scan_tchars "name=val".toUTF8.data 0 8 == .ok 4
#guard scan_chunk_ext_val "name=\"v\\n1\"".toUTF8.data 5 == .ok (true, 11)
#guard scan_chunk_ext_val "name=\"unterminated".toUTF8.data 5 == .ok (false, 5)
#guard is_valid_chunk_ext "".toUTF8.data == .ok false
#guard is_valid_chunk_ext "foo=bar;baz".toUTF8.data == .ok true
#guard is_valid_chunk_ext "foo=\"a;b\"".toUTF8.data == .ok true
#guard is_valid_chunk_ext "foo=bar;".toUTF8.data == .ok false

#guard is_empty_body_status 100 == true
#guard is_empty_body_status 199 == true
#guard is_empty_body_status 200 == false
#guard is_empty_body_status 204 == true
#guard is_empty_body_status 304 == true

#guard active_response_body { body := #[1, 2], body_buf := #[3] } == .ok #[1, 2]
#guard active_response_body { body := #[], body_buf := #[3, 4] } == .ok #[3, 4]

def is_h1_field_val_byte (b : UInt8) : Bool :=
  ((b == 9) || ((b >= 0x20) && (b <= 0x7E))) || (b >= 0x80)

set_option maxRecDepth 2000 in
private theorem h1_byte_cls_size : H1_BYTE_CLS.size = 256 := rfl

set_option maxRecDepth 4000 in
-- Exact specification of `H1_BYTE_CLS` field-value bit `0x04` across all 256 bytes (RFC 9110 §5.5).
theorem h1_byte_cls_fval_iff (b : UInt8) :
    ((H1_BYTE_CLS[b.toNat]'(by rw [h1_byte_cls_size]; exact b.toBitVec.isLt) &&& 0x04) != 0) =
      is_h1_field_val_byte b := by
  have hall : ∀ k : Fin 256,
      ((H1_BYTE_CLS[k.val]'(by rw [h1_byte_cls_size]; exact k.isLt) &&& 0x04) != 0) =
        is_h1_field_val_byte (UInt8.ofNat k.val) := by
    decide
  have h := hall ⟨b.toNat, b.toBitVec.isLt⟩
  simpa [UInt8.ofNat_toNat] using h

-- No valid field value contains CR, LF, NUL, or DEL.
theorem valid_field_value_no_ctl_or_crlf (b : UInt8) (h : is_h1_field_val_byte b = true) :
    b ≠ 0 ∧ b ≠ 10 ∧ b ≠ 13 ∧ b ≠ 0x7F := by
  refine ⟨?_, ?_, ?_, ?_⟩ <;> (intro he; subst he; simp [is_h1_field_val_byte] at h)

-- Exact specification of `is_lws`.
theorem is_lws_iff (b : UInt8) : is_lws b = true ↔ b = 32 ∨ b = 9 := by
  unfold is_lws
  simp only [Id.run, pure, Pure.pure, Bool.or_eq_true, beq_iff_eq]

theorem is_valid_token_empty_false : is_valid_token #[] = .ok false := by
  unfold is_valid_token
  have h0 : ¬(Hiss.len (#[] : Array UInt8) > 0) := by decide
  simp [h0, pure, Except.pure]

theorem h1_tchar8_oob_false (s : Array UInt8) (p : Int64)
    (hoob : ¬(p ≥ 0 ∧ p ≤ Hiss.len s - 8)) :
    h1_tchar8 s p = .ok false := by
  unfold h1_tchar8
  have hc : ((p >= 0) && (p <= Hiss.len s - 8)) = false := by
    cases h : ((p >= 0) && (p <= Hiss.len s - 8))
    · rfl
    · exfalso; simp only [Bool.and_eq_true, decide_eq_true_eq] at h; exact hoob h
  simp [hc, pure, Except.pure]

theorem read_le_u64_oob_zero (data : Array UInt8) (offset : Int64)
    (hoob : ¬(offset ≥ 0 ∧ offset ≤ Hiss.len data - 8)) :
    read_le_u64 data offset = .ok 0 := by
  unfold read_le_u64
  have hc : ((offset >= 0) && (offset <= Hiss.len data - 8)) = false := by
    cases h : ((offset >= 0) && (offset <= Hiss.len data - 8))
    · rfl
    · exfalso; simp only [Bool.and_eq_true, decide_eq_true_eq] at h; exact hoob h
  simp [hc, pure, Except.pure]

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
      exact Nat.le_trans (Nat.mul_le_mul_right _ hkl) (this n)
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

-- SWAR zero-byte detector is exact for all 64-bit words.
theorem swar_has_zero_byte_iff (w : UInt64) :
    swar_has_zero_byte w = true ↔
      ((w &&& 0xFF) == 0 || ((w >>> 8) &&& 0xFF) == 0 ||
       ((w >>> 16) &&& 0xFF) == 0 || ((w >>> 24) &&& 0xFF) == 0 ||
       ((w >>> 32) &&& 0xFF) == 0 || ((w >>> 40) &&& 0xFF) == 0 ||
       ((w >>> 48) &&& 0xFF) == 0 || ((w >>> 56) &&& 0xFF) == 0) = true := by
  dsimp only [swar_has_zero_byte, Id.run, pure, Pure.pure]
  rw [show (0x0101010101010101 : UInt64) = UInt64.ofNat (1 * mask8 8) from rfl,
    u64_swar_under_k w 1 (by decide) (by decide)]
  simp only [decide_eq_true_eq, exists_lt8_iff, Bool.or_eq_true, beq_iff_eq]
  have hlane : ∀ i, i < 8 → ((w.toNat / 2 ^ (8 * i)) % 256 < 1 ↔ ((w >>> UInt64.ofNat (8 * i)) &&& 0xFF) = 0) := by
    intro i hi
    have hb := u64_byte_toNat w i hi
    constructor
    · intro hlt; apply UInt64.eq_of_toBitVec_eq; apply BitVec.eq_of_toNat_eq
      change ((w >>> UInt64.ofNat (8 * i)) &&& 0xFF).toNat = 0; omega
    · intro heq
      have h0 : ((w >>> UInt64.ofNat (8 * i)) &&& 0xFF).toNat = 0 := congrArg UInt64.toNat heq
      omega
  have h0 : w >>> UInt64.ofNat (8 * 0) = w := by
    apply UInt64.eq_of_toBitVec_eq; simp
  simp only [hlane 0 (by decide), hlane 1 (by decide), hlane 2 (by decide), hlane 3 (by decide),
    hlane 4 (by decide), hlane 5 (by decide), hlane 6 (by decide), hlane 7 (by decide), h0]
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

-- SWAR arbitrary-byte detector is exact for all `(w, b)`.
theorem swar_has_byte_iff (w : UInt64) (b : UInt8) :
    swar_has_byte w b = true ↔
      let bu : UInt64 := Hiss.cast b
      ((w &&& 0xFF) == bu || ((w >>> 8) &&& 0xFF) == bu ||
       ((w >>> 16) &&& 0xFF) == bu || ((w >>> 24) &&& 0xFF) == bu ||
       ((w >>> 32) &&& 0xFF) == bu || ((w >>> 40) &&& 0xFF) == bu ||
       ((w >>> 48) &&& 0xFF) == bu || ((w >>> 56) &&& 0xFF) == bu) = true := by
  have hcu : (Hiss.cast b : UInt64) = b.toUInt64 := by rw [cast_u8_u64_eq]; rfl
  have h0 : ∀ x : UInt64, x >>> (0 : UInt64) = x := fun x => by apply UInt64.eq_of_toBitVec_eq; simp
  dsimp only [swar_has_byte, Id.run, pure, Pure.pure]
  rw [hcu, swar_has_zero_byte_iff]
  have e0 := u64_xor_byte_zero_iff w b 0 (by decide)
  rw [show UInt64.ofNat (8 * 0) = 0 from rfl, h0, h0] at e0
  rw [e0,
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

-- SWAR CTL-or-DEL detector matches bytewise check across all 8 lanes for every `UInt64`.
theorem swar_has_ctl_or_del_iff (w : UInt64) :
    swar_has_ctl_or_del w = true ↔
      let bad (x : UInt64) : Bool := (x < 0x20) || (x == 0x7F)
      (bad (w &&& 0xFF) || bad ((w >>> 8) &&& 0xFF) ||
       bad ((w >>> 16) &&& 0xFF) || bad ((w >>> 24) &&& 0xFF) ||
       bad ((w >>> 32) &&& 0xFF) || bad ((w >>> 40) &&& 0xFF) ||
       bad ((w >>> 48) &&& 0xFF) || bad ((w >>> 56) &&& 0xFF)) = true := by
  dsimp only [swar_has_ctl_or_del, Id.run, pure, Pure.pure]
  rw [Bool.or_eq_true, swar_has_byte_iff,
    show (Hiss.cast (0x7F : UInt8) : UInt64) = 0x7F from by decide,
    show (0x2020202020202020 : UInt64) = UInt64.ofNat (32 * mask8 8) from rfl,
    u64_swar_under_k w 32 (by decide) (by decide)]
  simp only [Bool.or_eq_true, decide_eq_true_eq, exists_lt8_iff, beq_iff_eq]
  have h0 : w >>> UInt64.ofNat (8 * 0) = w := by apply UInt64.eq_of_toBitVec_eq; simp
  have hlane : ∀ i, i < 8 → ((w.toNat / 2 ^ (8 * i)) % 256 < 32 ↔ ((w >>> UInt64.ofNat (8 * i)) &&& 0xFF) < 0x20) := by
    intro i hi
    rw [← u64_byte_toNat w i hi, UInt64.lt_iff_toNat_lt]; rfl
  simp only [hlane 0 (by decide), hlane 1 (by decide), hlane 2 (by decide), hlane 3 (by decide),
    hlane 4 (by decide), hlane 5 (by decide), hlane 6 (by decide), hlane 7 (by decide), h0]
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

-- `reset_response` unconditionally yields the default `ResponseView`.
theorem reset_response_eq_default (res : ResponseView) :
    reset_response res = ({ } : ResponseView) := rfl

-- Exact specification of `is_empty_body_status` (RFC 9112 §6.3).
theorem is_empty_body_status_iff (code : UInt16) :
    is_empty_body_status code = true ↔
      (100 ≤ code.toNat ∧ code.toNat < 200) ∨ code = 204 ∨ code = 304 := by
  unfold is_empty_body_status
  simp only [Id.run, pure, Pure.pure, Bool.or_eq_true, Bool.and_eq_true,
    decide_eq_true_eq, beq_iff_eq, ge_iff_le, UInt16.le_iff_toNat_le,
    UInt16.lt_iff_toNat_lt, show (100 : UInt16).toNat = 100 by decide,
    show (200 : UInt16).toNat = 200 by decide, or_assoc]

-- `active_response_body` selects zero-copy `res.body` when non-empty, else `res.body_buf`.
theorem active_response_body_prefers_view (res : ResponseView)
    (hsz_b : res.body.size < 2 ^ 63) (hsz_buf : res.body_buf.size < 2 ^ 63) :
    active_response_body res = .ok (if 0 < res.body.size then res.body else res.body_buf) := by
  unfold active_response_body
  have hlb : (Hiss.len res.body).toInt = (res.body.size : Int) := int64_toInt_ofNat_lt hsz_b
  have hlbuf : (Hiss.len res.body_buf).toInt = (res.body_buf.size : Int) := int64_toInt_ofNat_lt hsz_buf
  by_cases hpos : 0 < res.body.size
  · have hgt : Hiss.len res.body > 0 := Int64.lt_iff_toInt_lt.mpr (by rw [show (0 : Int64).toInt = 0 by decide]; omega)
    simp [hgt, hpos, pure, Except.pure]
  · have hng : ¬ (Hiss.len res.body > 0) := by
      intro hgt
      have := Int64.lt_iff_toInt_lt.mp hgt
      rw [show (0 : Int64).toInt = 0 by decide] at this
      omega
    simp only [hng, hpos, ↓reduceIte, pure, Except.pure]
    rw [Hiss.slice_of_bounds res.body_buf 0 (Hiss.len res.body_buf)
      (by decide) (by rw [show (0 : Int64).toInt = 0 by decide]; omega) (by omega)]
    simp [hlbuf, Array.extract_eq_self_of_le]

-- Spec-level divergence theorem (`h1/wire.goose:507` vs `wire/h1.goose:127`):
-- `h1/wire.goose:507` `apply_transfer_encoding_header` (skipped in `Gen/H1Wire.lean` because it
-- calls `split_once_unquoted_byte`) checks `(flags & H1_FLAG_TE_CHUNKED) == 0` instead of
-- `(flags & H1_FLAG_HAS_TE) == 0`. Thus after a non-chunked `Transfer-Encoding: gzip` header
-- (sets `H1_FLAG_HAS_TE = 0x0008` without `H1_FLAG_TE_CHUNKED = 0x0040`), `h1/wire.goose:507`
-- does not reject a second `Transfer-Encoding: chunked` header on header count alone, whereas
-- `wire/h1.goose:127` rejects any second `Transfer-Encoding` header (`!flags.has_te`).
def H1_FLAG_HAS_CL_SPEC : UInt16 := 0x0004
def H1_FLAG_HAS_TE_SPEC : UInt16 := 0x0008
def H1_FLAG_TE_CHUNKED_SPEC : UInt16 := 0x0040

def h1_wire_allows_te_header_spec (flags : UInt16) : Bool :=
  ((flags &&& H1_FLAG_HAS_CL_SPEC) == 0) && ((flags &&& H1_FLAG_TE_CHUNKED_SPEC) == 0)

def wire_h1_allows_te_header_spec (flags : UInt16) : Bool :=
  ((flags &&& H1_FLAG_HAS_CL_SPEC) == 0) && ((flags &&& H1_FLAG_HAS_TE_SPEC) == 0)

theorem te_duplicate_header_divergence :
    h1_wire_allows_te_header_spec H1_FLAG_HAS_TE_SPEC = true ∧
    wire_h1_allows_te_header_spec H1_FLAG_HAS_TE_SPEC = false := by
  decide

end WingProofs.H1WireProps
