-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

-- Formal proofs over `WingModels.CoreBytesParse` (generated from core/bytes/parse.goose).
-- Pure kernel proofs (zero decision-procedure tactics or extra axioms).
import WingModels.CoreBytesParse

namespace WingVerify.CoreBytesParse

open Hiss
open WingModels.CoreBytesParse

#guard hex_digit_to_val 48 == .ok 0
#guard hex_digit_to_val 57 == .ok 9
#guard hex_digit_to_val 65 == .ok 10
#guard hex_digit_to_val 70 == .ok 15
#guard hex_digit_to_val 97 == .ok 10
#guard hex_digit_to_val 102 == .ok 15
#guard hex_digit_to_val 103 == .ok (-1)
#guard parse_u64_dec #[] == (0, false)
#guard parse_u64_dec #[48, 48, 48, 48] == (0, true)
#guard parse_u64_dec #[48, 48, 52, 50] == (42, true)
#guard parse_u64_dec #[49, 56, 52, 52, 54, 55, 52, 52, 48, 55, 51, 55, 48, 57, 53, 53, 49, 54, 49, 53] == (18446744073709551615, true)
#guard parse_u64_dec #[49, 56, 52, 52, 54, 55, 52, 52, 48, 55, 51, 55, 48, 57, 53, 53, 49, 54, 49, 54] == (0, false)
#guard parse_u64_dec #[49, 50, 97, 51] == (0, false)
#guard parse_u32_dec #[52, 50, 57, 52, 57, 54, 55, 50, 57, 53] == (4294967295, true)
#guard parse_u32_dec #[52, 50, 57, 52, 57, 54, 55, 50, 57, 54] == (0, false)
#guard parse_i64_dec #[45, 57, 50, 50, 51, 51, 55, 50, 48, 51, 54, 56, 53, 52, 55, 55, 53, 56, 48, 56] == .ok (-9223372036854775808, true)
#guard parse_i64_dec #[45, 57, 50, 50, 51, 51, 55, 50, 48, 51, 54, 56, 53, 52, 55, 55, 53, 56, 48, 57] == .ok (0, false)
#guard parse_i64_dec #[57, 50, 50, 51, 51, 55, 50, 48, 51, 54, 56, 53, 52, 55, 55, 53, 56, 48, 55] == .ok (9223372036854775807, true)
#guard parse_i64_dec #[57, 50, 50, 51, 51, 55, 50, 48, 51, 54, 56, 53, 52, 55, 55, 53, 56, 48, 56] == .ok (0, false)
#guard parse_i64_dec #[43] == .ok (0, false)
#guard parse_i64_dec #[45] == .ok (0, false)
#guard parse_i32_dec #[45, 50, 49, 52, 55, 52, 56, 51, 54, 52, 56] == .ok (-2147483648, true)
#guard parse_i32_dec #[45, 50, 49, 52, 55, 52, 56, 51, 54, 52, 57] == .ok (0, false)
#guard parse_i32_dec #[50, 49, 52, 55, 52, 56, 51, 54, 52, 55] == .ok (2147483647, true)
#guard parse_i32_dec #[50, 49, 52, 55, 52, 56, 51, 54, 52, 56] == .ok (0, false)

private theorem u8_forall_fin (p : UInt8 → Bool)
    (h : ∀ hi : Fin 16, ∀ lo : Fin 16, p (UInt8.ofNat (hi.val * 16 + lo.val)) = true)
    (b : UInt8) : p b = true := by
  have hlt : b.toNat < 256 := b.toBitVec.isLt
  have hb : UInt8.ofNat ((b.toNat / 16) * 16 + b.toNat % 16) = b := by
    apply UInt8.eq_of_toBitVec_eq; apply BitVec.eq_of_toNat_eq
    change ((b.toNat / 16) * 16 + b.toNat % 16) % 256 = b.toNat
    rw [show (b.toNat / 16) * 16 + b.toNat % 16 = b.toNat by omega, Nat.mod_eq_of_lt hlt]
  rw [← hb]; exact h ⟨b.toNat / 16, by omega⟩ ⟨b.toNat % 16, by omega⟩

private def ref_hex_val (b : UInt8) : Int32 :=
  if b >= 48 && b <= 57 then (Hiss.cast (b - 48) : Int32)
  else if b >= 65 && b <= 70 then (Hiss.cast (b - 55) : Int32)
  else if b >= 97 && b <= 102 then (Hiss.cast (b - 87) : Int32)
  else -1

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
private theorem hex_lut_toList :
    HEX_VAL_LUT.toList = (List.range 256).map (fun n => (ref_hex_val (UInt8.ofNat n)).toInt8) := by
  let f := fun n => (ref_hex_val (UInt8.ofNat n)).toInt8
  let z : List Int8 := [-1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1]
  let c3 : List Int8 := [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, -1, -1, -1, -1, -1, -1]
  let c4 : List Int8 := [-1, 10, 11, 12, 13, 14, 15, -1, -1, -1, -1, -1, -1, -1, -1, -1]
  have hlit : HEX_VAL_LUT.toList =
      z ++ (z ++ (z ++ (c3 ++ (c4 ++ (z ++ (c4 ++ (z ++ (z ++ (z ++ (z ++ (z ++ (z ++ (z ++ (z ++ z)))))))))))))) := rfl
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
  have hc0 : z = (List.range' 0 16).map f := by decide
  have hc1 : z = (List.range' 16 16).map f := by decide
  have hc2 : z = (List.range' 32 16).map f := by decide
  have hc3 : c3 = (List.range' 48 16).map f := by decide
  have hc4 : c4 = (List.range' 64 16).map f := by decide
  have hc5 : z = (List.range' 80 16).map f := by decide
  have hc6 : c4 = (List.range' 96 16).map f := by decide
  have hc7 : z = (List.range' 112 16).map f := by decide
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

theorem hex_digit_to_val_spec (b : UInt8) :
    hex_digit_to_val b = .ok (ref_hex_val b) := by
  have hb : b.toNat < 256 := b.toBitVec.isLt
  have hcast : (Hiss.cast b : Int64).toInt = (b.toNat : Int) := by
    change (BitVec.ofInt 64 (b.toNat : Int)).toInt = (b.toNat : Int)
    rw [BitVec.ofInt_natCast]
    exact int64_toInt_ofNat_lt (by omega)
  have hsz : HEX_VAL_LUT.size = 256 := by
    have := congrArg List.length hex_lut_toList; simpa using this
  have hidx : (Hiss.cast b : Int64).toInt.toNat = b.toNat := by omega
  unfold hex_digit_to_val
  rw [get_of_bounds HEX_VAL_LUT (Hiss.cast b : Int64) (by omega) (by omega)]
  simp only [bind, Except.bind, pure, Except.pure]
  have he : HEX_VAL_LUT[(Hiss.cast b : Int64).toInt.toNat]'(by omega) =
      HEX_VAL_LUT.toList[b.toNat]'(by rw [hex_lut_toList]; simp [hb]) := by
    have := Array.getElem_toList (xs := HEX_VAL_LUT) (i := b.toNat) (h := by rw [Array.length_toList]; omega)
    rw [this]; congr 1
  rw [he]
  simp only [hex_lut_toList, List.getElem_map, List.getElem_range]
  have hbu : UInt8.ofNat b.toNat = b := by
    apply UInt8.eq_of_toBitVec_eq; apply BitVec.eq_of_toNat_eq
    exact Nat.mod_eq_of_lt hb
  rw [hbu]
  congr 1
  have hr := u8_forall_fin (fun x => (Hiss.cast (ref_hex_val x).toInt8 : Int32) == ref_hex_val x) (by decide) b
  exact beq_iff_eq.mp hr

theorem hex_digit_to_val_range (b : UInt8) :
    ∃ v, hex_digit_to_val b = .ok v ∧ -1 ≤ v.toInt ∧ v.toInt ≤ 15 := by
  refine ⟨ref_hex_val b, hex_digit_to_val_spec b, ?_, ?_⟩
  · have h := u8_forall_fin (fun x => decide (-1 ≤ (ref_hex_val x).toInt)) (by decide) b
    exact decide_eq_true_eq.mp h
  · have h := u8_forall_fin (fun x => decide ((ref_hex_val x).toInt ≤ 15)) (by decide) b
    exact decide_eq_true_eq.mp h

/-- Reference base-10 value of a list of ASCII digit bytes. -/
def decVal (bs : List UInt8) : Nat :=
  bs.foldl (fun acc b => acc * 10 + (b.toNat - 48)) 0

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

private def decStep (max_digits : Int64) (max_div10 max_last : UInt64)
    (state : UInt64 × Int64) (b : UInt8) :
    ForInStep (PProd (Option (UInt64 × Bool)) (PProd UInt64 Int64)) :=
  let (num, digits) := state
  if !((b >= 48) && (b <= 57)) then
    .done ⟨some (0, false), ⟨num, digits⟩⟩
  else
    let d := (Hiss.cast (b - 48) : UInt64)
    if (digits == 0) && (d == 0) then
      .yield ⟨none, ⟨num, digits⟩⟩
    else
      let digits' := digits + 1
      if !(digits' <= max_digits) then
        .done ⟨some (0, false), ⟨num, digits'⟩⟩
      else if (digits' == max_digits) && ((num > max_div10) || ((num == max_div10) && (d > max_last))) then
        .done ⟨some (0, false), ⟨num, digits'⟩⟩
      else
        .yield ⟨none, ⟨num * 10 + d, digits'⟩⟩

private theorem cast_digit_toNat (b : UInt8) (h1 : 48 ≤ b.toNat) (h2 : b.toNat ≤ 57) :
    (Hiss.cast (b - 48) : UInt64).toNat = b.toNat - 48 := by
  rw [cast_u8_u64_eq]
  change ((b - 48).toBitVec.setWidth 64).toNat = b.toNat - 48
  have hsub : (b - 48).toNat = b.toNat - 48 := by
    have hb := b.toBitVec.isLt
    change (256 - 48 + b.toNat) % 256 = b.toNat - 48
    rw [show 256 - 48 + b.toNat = (b.toNat - 48) + 256 by omega,
      Nat.add_mod_right, Nat.mod_eq_of_lt (by omega)]
  rw [BitVec.toNat_setWidth, Nat.mod_eq_of_lt (by change (b - 48).toNat < 2 ^ 64; omega)]
  exact hsub

private def decGo (max_digits : Int64) (max_div10 max_last : UInt64) :
    List UInt8 → UInt64 → Int64 → UInt64 × Bool
  | [], num, _ => (num, true)
  | b :: bs, num, digits =>
    if !((b >= 48) && (b <= 57)) then (0, false)
    else
      let d := (Hiss.cast (b - 48) : UInt64)
      if (digits == 0) && (d == 0) then decGo max_digits max_div10 max_last bs num digits
      else
        let digits' := digits + 1
        if !(digits' <= max_digits) then (0, false)
        else if (digits' == max_digits) && ((num > max_div10) || ((num == max_div10) && (d > max_last))) then
          (0, false)
        else
          decGo max_digits max_div10 max_last bs ((num * 10) + d) digits'

private theorem dec_go_inv (bs : List UInt8) (max_digits : Int64) (max_div10 max_last : UInt64)
    (num : UInt64) (digits : Int64)
    (hmd_pos : 1 ≤ max_digits.toInt)
    (hmd_hi : max_digits.toInt < 2 ^ 63 - 1)
    (hlast_lt : max_last.toNat < 10)
    (hmax_fit : max_div10.toNat * 10 + max_last.toNat < 2 ^ 64)
    (hpow_fit : 10 ^ (max_digits.toInt.toNat - 1) < 2 ^ 64)
    (hpow_le_max : 10 ^ (max_digits.toInt.toNat - 1) ≤ max_div10.toNat * 10 + max_last.toNat)
    (hdig_lo : 0 ≤ digits.toInt)
    (hdig_hi : digits.toInt ≤ max_digits.toInt)
    (hnum_bound : if digits.toInt < max_digits.toInt then num.toNat < 10 ^ digits.toInt.toNat
      else num.toNat ≤ max_div10.toNat * 10 + max_last.toNat)
    (hzero_iff : digits.toInt = 0 → num.toNat = 0) :
    let r := decGo max_digits max_div10 max_last bs num digits
    if r.2 then
      (∀ b ∈ bs, 48 ≤ b.toNat ∧ b.toNat ≤ 57) ∧
      r.1.toNat = bs.foldl (fun acc b => acc * 10 + (b.toNat - 48)) num.toNat ∧
      r.1.toNat ≤ max_div10.toNat * 10 + max_last.toNat
    else
      r.1 = 0 := by
  induction bs generalizing num digits with
  | nil =>
    simp only [decGo, ↓reduceIte, List.not_mem_nil, false_implies, forall_const, List.foldl_nil, true_and]
    by_cases hlt : digits.toInt < max_digits.toInt
    · rw [ite_eq_left hlt] at hnum_bound
      have hp : 10 ^ digits.toInt.toNat ≤ 10 ^ (max_digits.toInt.toNat - 1) :=
        Nat.pow_le_pow_right (by omega) (by omega)
      omega
    · rw [ite_eq_right hlt] at hnum_bound
      exact hnum_bound
  | cons b bs ih =>
    unfold decGo
    by_cases hdig_b : b >= 48 && b <= 57
    · have hb_bounds : 48 ≤ b.toNat ∧ b.toNat ≤ 57 := by
        simp only [Bool.and_eq_true, decide_eq_true_eq] at hdig_b
        exact ⟨UInt8.le_iff_toNat_le.mp hdig_b.1, UInt8.le_iff_toNat_le.mp hdig_b.2⟩
      have hd_nat : (Hiss.cast (b - 48) : UInt64).toNat = b.toNat - 48 :=
        cast_digit_toNat b hb_bounds.1 hb_bounds.2
      simp only [hdig_b, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
      by_cases hlead : (digits == 0) && ((Hiss.cast (b - 48) : UInt64) == 0)
      · have hdig0 : digits.toInt = 0 := by
          simp only [Bool.and_eq_true, beq_iff_eq] at hlead
          rw [hlead.1]; rfl
        have hb48 : b.toNat = 48 := by
          simp only [Bool.and_eq_true, beq_iff_eq] at hlead
          have hz : (Hiss.cast (b - 48) : UInt64).toNat = (0 : UInt64).toNat :=
            congrArg UInt64.toNat hlead.2
          rw [hd_nat] at hz; change b.toNat - 48 = 0 at hz; omega
        have hn0 : num.toNat = 0 := hzero_iff hdig0
        simp only [hlead, ↓reduceIte]
        have hrec := ih num digits hdig_lo hdig_hi hnum_bound hzero_iff
        dsimp only at hrec ⊢
        split
        · rename_i hok
          rw [ite_eq_left hok] at hrec
          refine ⟨?_, ?_, hrec.2.2⟩
          · intro c hc; rcases List.mem_cons.mp hc with rfl | hc'
            · exact hb_bounds
            · exact hrec.1 c hc'
          · simpa [List.foldl_cons, hn0, hb48] using hrec.2.1
        · rename_i hno
          rw [ite_eq_right hno] at hrec
          exact hrec
      · simp only [hlead, Bool.false_eq_true, ↓reduceIte]
        have hdg1_ti : (digits + 1).toInt = digits.toInt + 1 := by
          rw [Int64.toInt_add, show (1 : Int64).toInt = 1 from rfl,
            int_bmod_64_self _ (by omega) (by omega)]
        by_cases hle : digits + 1 <= max_digits
        · have hdg1_le : digits.toInt + 1 ≤ max_digits.toInt := by
            rw [← hdg1_ti]; exact Int64.le_iff_toInt_le.mp hle
          simp only [hle, Bool.false_eq_true, ↓reduceIte]
          have hnum_lt_prev : num.toNat < 10 ^ digits.toInt.toNat := by
            have hdl : digits.toInt < max_digits.toInt := by omega
            rw [ite_eq_left hdl] at hnum_bound; exact hnum_bound
          by_cases hov_cond :
              (digits + 1 == max_digits) &&
                ((num > max_div10) || ((num == max_div10) && ((Hiss.cast (b - 48) : UInt64) > max_last)))
          · simp only [hov_cond, ↓reduceIte]
            exact rfl
          · simp only [hov_cond, Bool.false_eq_true, ↓reduceIte]
            have hpow_succ : 10 ^ (digits.toInt.toNat + 1) = 10 ^ digits.toInt.toNat * 10 :=
              Nat.pow_succ _ _
            have hmul_no_ovf : num.toNat * 10 + (b.toNat - 48) ≤ max_div10.toNat * 10 + max_last.toNat := by
              by_cases heq : digits.toInt + 1 = max_digits.toInt
              · have hbeq : (digits + 1 == max_digits) = true := by
                  rw [beq_iff_eq]; apply Int64.toBitVec_inj.mp; apply BitVec.eq_of_toInt_eq
                  change (digits + 1).toInt = max_digits.toInt; omega
                rw [hbeq, Bool.true_and] at hov_cond
                have hov_f : ((num > max_div10) || ((num == max_div10) && ((Hiss.cast (b - 48) : UInt64) > max_last))) = false :=
                  Bool.eq_false_iff.mpr hov_cond
                simp only [Bool.or_eq_false_iff, Bool.and_eq_false_iff,
                  decide_eq_false_iff_not, beq_eq_false_iff_ne] at hov_f
                have hnum_le : num.toNat ≤ max_div10.toNat :=
                  Nat.le_of_not_lt (fun hgt => hov_f.1 (UInt64.lt_iff_toNat_lt.mpr hgt))
                by_cases hneq : num.toNat = max_div10.toNat
                · have hu : num = max_div10 :=
                    UInt64.eq_of_toBitVec_eq (BitVec.eq_of_toNat_eq hneq)
                  rcases hov_f.2 with h1 | h2
                  · exact absurd hu h1
                  · have hd_le : b.toNat - 48 ≤ max_last.toNat := by
                      rw [← hd_nat]
                      exact Nat.le_of_not_lt (fun hgt => h2 (UInt64.lt_iff_toNat_lt.mpr hgt))
                    omega
                · omega
              · have hlt_m : digits.toInt.toNat + 1 ≤ max_digits.toInt.toNat - 1 := by omega
                have hpow_m : 10 ^ (digits.toInt.toNat + 1) ≤ 10 ^ (max_digits.toInt.toNat - 1) :=
                  Nat.pow_le_pow_right (by omega) hlt_m
                omega
            have hnext_nat : (num * 10 + (Hiss.cast (b - 48) : UInt64)).toNat =
                num.toNat * 10 + (b.toNat - 48) := by
              rw [UInt64.toNat_add, UInt64.toNat_mul, show (10 : UInt64).toNat = 10 from rfl,
                hd_nat, Nat.mod_eq_of_lt (by omega), Nat.mod_eq_of_lt (by omega)]
            have hnext_bd :
                if (digits + 1).toInt < max_digits.toInt then
                  (num * 10 + (Hiss.cast (b - 48) : UInt64)).toNat < 10 ^ (digits + 1).toInt.toNat
                else
                  (num * 10 + (Hiss.cast (b - 48) : UInt64)).toNat ≤
                    max_div10.toNat * 10 + max_last.toNat := by
              rw [hnext_nat, hdg1_ti]
              split
              · rw [show (digits.toInt + 1).toNat = digits.toInt.toNat + 1 by omega, hpow_succ]
                omega
              · exact hmul_no_ovf
            have hrec := ih (num * 10 + (Hiss.cast (b - 48) : UInt64)) (digits + 1)
              (by omega) (by omega) hnext_bd (by intro hz; omega)
            dsimp only at hrec ⊢
            simp only [decide_true, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hrec ⊢
            cases hok : (decGo max_digits max_div10 max_last bs (num * 10 + (Hiss.cast (b - 48) : UInt64)) (digits + 1)).snd
            · simp only [hok, Bool.false_eq_true, ↓reduceIte] at hrec ⊢
              exact hrec
            · simp only [hok, ↓reduceIte] at hrec ⊢
              refine ⟨?_, ?_, hrec.2.2⟩
              · intro c hc; rcases List.mem_cons.mp hc with rfl | hc'
                · exact hb_bounds
                · exact hrec.1 c hc'
              · rw [hnext_nat] at hrec; simpa [List.foldl_cons] using hrec.2.1
        · simp [hle]
    · simp [hdig_b]

private theorem dec_forIn_eq_decGo (bs : List UInt8) (max_digits : Int64) (max_div10 max_last : UInt64)
    (num : UInt64) (digits : Int64) :
    (Id.run do
      let mut n := num
      let mut dg := digits
      for b in bs do
        if !((b >= 48) && (b <= 57)) then
          return (0, false)
        let d := (Hiss.cast (b - 48) : UInt64)
        if (dg == 0) && (d == 0) then
          continue
        dg := dg + (1)
        if !(dg <= max_digits) then
          return (0, false)
        if (dg == max_digits) && ((n > max_div10) || ((n == max_div10) && (d > max_last))) then
          return (0, false)
        n := (n * 10) + d
      return (n, true)) = decGo max_digits max_div10 max_last bs num digits := by
  induction bs generalizing num digits with
  | nil => rfl
  | cons b bs ih =>
    unfold decGo
    cases h1 : ((b >= 48) && (b <= 57))
    · simp only [Id.run, List.forIn_cons, bind, pure, Pure.pure,
        h1, Bool.not_false, ↓reduceIte]
    · cases h2 : ((digits == 0) && ((Hiss.cast (b - 48) : UInt64) == 0))
      · cases h3 : (decide ((digits + 1) <= max_digits))
        · simp only [Id.run, List.forIn_cons, bind, pure, Pure.pure,
            h1, h2, h3, Bool.not_true, Bool.not_false, Bool.false_eq_true, ↓reduceIte]
        · cases h4 : ((digits + 1 == max_digits) &&
              ((num > max_div10) || ((num == max_div10) && ((Hiss.cast (b - 48) : UInt64) > max_last))))
          · simp only [Id.run, List.forIn_cons, bind, pure, Pure.pure,
              h1, h2, h3, h4, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
            exact ih ((num * 10) + (Hiss.cast (b - 48) : UInt64)) (digits + 1)
          · simp only [Id.run, List.forIn_cons, bind, pure, Pure.pure,
              h1, h2, h3, h4, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
      · simp only [Id.run, List.forIn_cons, bind, pure, Pure.pure,
          h1, h2, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
        exact ih num digits

theorem parse_dec_bounded_sound (s : Array UInt8) (max_digits : Int64) (max_div10 max_last : UInt64)
    (hmd_pos : 1 ≤ max_digits.toInt)
    (hmd_hi : max_digits.toInt < 2 ^ 63 - 1)
    (hlast_lt : max_last.toNat < 10)
    (hmax_fit : max_div10.toNat * 10 + max_last.toNat < 2 ^ 64)
    (hpow_fit : 10 ^ (max_digits.toInt.toNat - 1) < 2 ^ 64)
    (hpow_le_max : 10 ^ (max_digits.toInt.toNat - 1) ≤ max_div10.toNat * 10 + max_last.toNat) :
    let r := parse_dec_bounded s max_digits max_div10 max_last
    if r.2 then
      0 < s.size ∧
      (∀ b ∈ s, 48 ≤ b.toNat ∧ b.toNat ≤ 57) ∧
      r.1.toNat = decVal s.toList ∧
      r.1.toNat ≤ max_div10.toNat * 10 + max_last.toNat
    else
      r.1 = 0 := by
  unfold parse_dec_bounded
  by_cases hne : (Hiss.len s) > 0
  · simp only [Id.run, hne, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
    have hpos : 0 < s.size := by
      cases hs : s.size with
      | zero =>
        have : (Hiss.len s) = 0 := by simp [Hiss.len, hs]
        rw [this] at hne; exact absurd hne (by decide)
      | succ n => exact Nat.succ_pos n
    have hinv := dec_go_inv s.toList max_digits max_div10 max_last 0 0
      hmd_pos hmd_hi hlast_lt hmax_fit hpow_fit hpow_le_max
      (by decide) (by change (0 : Int) ≤ max_digits.toInt; omega)
      (by
        rw [ite_eq_left (by change (0 : Int) < max_digits.toInt; omega)]
        change 0 < 10 ^ 0; omega)
      (fun _ => rfl)
    have hbridge := dec_forIn_eq_decGo s.toList max_digits max_div10 max_last 0 0
    have heq : (Id.run do
        let mut num := (0 : UInt64)
        let mut digits : Int64 := 0
        for b in s do
          if !((b >= 48) && (b <= 57)) then
            return (0, false)
          let d := (Hiss.cast (b - 48) : UInt64)
          if (digits == 0) && (d == 0) then
            continue
          digits := digits + (1)
          if !(digits <= max_digits) then
            return (0, false)
          if (digits == max_digits) && ((num > max_div10) || ((num == max_div10) && (d > max_last))) then
            return (0, false)
          num := (num * 10) + d
        return (num, true)) = decGo max_digits max_div10 max_last s.toList 0 0 := by
      rw [← hbridge]
      simp only [Id.run]
      rw [← Array.forIn_toList (m := Id)]
    dsimp only [Id.run] at heq ⊢
    rw [heq]
    dsimp only at hinv
    simp only [decide_true, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hinv ⊢
    cases hok : (decGo max_digits max_div10 max_last s.toList 0 0).snd
    · simp only [hok, Bool.false_eq_true, ↓reduceIte] at hinv ⊢
      exact hinv
    · simp only [hok, ↓reduceIte] at hinv ⊢
      exact ⟨hpos, fun b hb => hinv.1 b (by simpa using hb), hinv.2.1, hinv.2.2⟩
  · simp only [Id.run, show decide ((Hiss.len s) > 0) = false from decide_eq_false hne,
      Bool.not_false, ↓reduceIte, pure, Pure.pure]
    simp only [Bool.false_eq_true, ↓reduceIte]

theorem parse_dec_bounded_empty (max_digits : Int64) (max_div10 max_last : UInt64) :
    parse_dec_bounded #[] max_digits max_div10 max_last = (0, false) := by
  rfl

theorem parse_u64_dec_sound (s : Array UInt8) :
    let r := parse_u64_dec s
    if r.2 then
      0 < s.size ∧
      (∀ b ∈ s, 48 ≤ b.toNat ∧ b.toNat ≤ 57) ∧
      r.1.toNat = decVal s.toList ∧
      r.1.toNat ≤ 18446744073709551615
    else
      r.1 = 0 := by
  unfold parse_u64_dec
  dsimp only [Id.run, pure, Pure.pure]
  exact parse_dec_bounded_sound s 20 1844674407370955161 5
    (by decide) (by decide) (by decide) (by decide) (by decide) (by decide)

theorem parse_u32_dec_sound (s : Array UInt8) :
    let r := parse_u32_dec s
    if r.2 then
      0 < s.size ∧
      (∀ b ∈ s, 48 ≤ b.toNat ∧ b.toNat ≤ 57) ∧
      r.1.toNat = decVal s.toList ∧
      r.1.toNat ≤ 4294967295
    else
      r.1 = 0 := by
  have hu := parse_u64_dec_sound s
  unfold parse_u32_dec
  dsimp only [Id.run, pure, Pure.pure]
  by_cases h : (parse_u64_dec s).2 && ((parse_u64_dec s).1 <= 4294967295)
  · simp only [h, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
    simp only [Bool.and_eq_true, decide_eq_true_eq] at h
    rw [ite_eq_left h.1] at hu
    have hle : (parse_u64_dec s).1.toNat ≤ 4294967295 := UInt64.le_iff_toNat_le.mp h.2
    have hcast : (Hiss.cast (parse_u64_dec s).1 : UInt32).toNat = (parse_u64_dec s).1.toNat := by
      rw [cast_u64_u32_eq]
      change ((parse_u64_dec s).1.toBitVec.setWidth 32).toNat = _
      have hlt32 : (parse_u64_dec s).1.toNat < 2 ^ 32 := by omega
      rw [BitVec.toNat_setWidth]
      exact Nat.mod_eq_of_lt hlt32
    exact ⟨hu.1, hu.2.1, hcast.trans hu.2.2.1, by rw [hcast]; exact hle⟩
  · simp [h]

theorem parse_i64_dec_empty : parse_i64_dec #[] = .ok (0, false) := by
  rfl

theorem parse_i64_dec_sound (s : Array UInt8) (hsz : s.size < 2 ^ 63) :
    ∃ v ok, parse_i64_dec s = .ok (v, ok) ∧
      if ok then
        0 < s.size ∧ -(2 ^ 63 : Int) ≤ v.toInt ∧ v.toInt < (2 ^ 63 : Int)
      else
        v = 0 := by
  unfold parse_i64_dec
  by_cases hpos : 0 < s.size
  · have hlen_gt : (Hiss.len s) > 0 := by
      apply Int64.lt_iff_toInt_lt.mpr
      show (0 : Int) < (Int64.ofNat s.size).toInt
      rw [int64_toInt_ofNat_lt hsz]; omega
    have hg0 : Hiss.get s 0 = .ok (s[0]'hpos) :=
      get_of_bounds s 0 (by decide) hpos
    have hsl : Hiss.slice s 1 (Hiss.len s) = .ok (s.extract 1 s.size) := by
      have hlt : (Hiss.len s).toInt = (s.size : Int) := int64_toInt_ofNat_lt hsz
      rw [slice_of_bounds s 1 (Hiss.len s) (by decide) (by change (1 : Int) ≤ _; omega)
        (by change (Hiss.len s).toInt.toNat ≤ s.size; omega)]
      simp [hlt]
    simp only [hlen_gt, Bool.not_true, Bool.false_eq_true, ↓reduceIte, hg0,
      bind, Except.bind, pure, Except.pure]
    by_cases hminus : s[0]'hpos = 45
    · simp only [hminus, beq_self_eq_true, ↓reduceIte, hsl]
      have hd := parse_dec_bounded_sound (s.extract 1 s.size) 19 922337203685477580 8
        (by decide) (by decide) (by decide) (by decide) (by decide) (by decide)
      let res := parse_dec_bounded (s.extract 1 s.size) 19 922337203685477580 8
      dsimp only at hd ⊢
      by_cases hok : res.2
      · rw [ite_eq_left hok] at hd
        by_cases hmin : res.1 = 9223372036854775808
        · refine ⟨(-9223372036854775807) - 1, true, by simp [res, hok, hmin], ?_⟩
          exact ⟨hpos, by decide, by decide⟩
        · refine ⟨-(Hiss.cast res.1 : Int64), true, by simp [res, hok, hmin], ?_⟩
          have hle : res.1.toNat ≤ 9223372036854775807 := by
            have hne : res.1.toNat ≠ 9223372036854775808 := fun e =>
              hmin (UInt64.eq_of_toBitVec_eq (BitVec.eq_of_toNat_eq e))
            have hbd : res.1.toNat ≤ 9223372036854775808 := by
              have h := hd.2.2.2
              rw [show (922337203685477580 : UInt64).toNat = 922337203685477580 from rfl,
                show (8 : UInt64).toNat = 8 from rfl] at h; omega
            omega
          have hti : (-(Hiss.cast res.1 : Int64)).toInt = -(res.1.toNat : Int) := by
            rw [cast_u64_i64_eq, Int64.toInt_neg,
              show (Int64.ofBitVec res.1.toBitVec).toInt = res.1.toBitVec.toInt from rfl]
            have hres_bv : res.1.toBitVec.toNat = res.1.toNat := rfl
            have : res.1.toBitVec.toInt = (res.1.toNat : Int) := by
              rw [BitVec.toInt_eq_toNat_bmod]; unfold Int.bmod; dsimp only
              rw [Int.emod_eq_of_lt (by omega) (by omega), ite_eq_left (by omega)]
              rfl
            rw [this, int_bmod_64_self _ (by omega) (by omega)]
          exact ⟨hpos, by rw [hti]; omega, by rw [hti]; omega⟩
      · exact ⟨0, false, by simp [res, hok], rfl⟩
    · simp only [hminus, beq_false_of_ne hminus, ↓reduceIte]
      by_cases hplus : s[0]'hpos = 43
      · simp only [hplus, beq_self_eq_true, ↓reduceIte, hsl]
        have hd := parse_dec_bounded_sound (s.extract 1 s.size) 19 922337203685477580 7
          (by decide) (by decide) (by decide) (by decide) (by decide) (by decide)
        let res := parse_dec_bounded (s.extract 1 s.size) 19 922337203685477580 7
        by_cases hok : res.2
        · rw [ite_eq_left hok] at hd
          refine ⟨(Hiss.cast res.1 : Int64), true, by simp [res, hok], ?_⟩
          have hle' : res.1.toNat ≤ 9223372036854775807 := by
            have h : res.1.toNat ≤ (922337203685477580 : UInt64).toNat * 10 + (7 : UInt64).toNat := hd.2.2.2
            have h9 : (922337203685477580 : UInt64).toNat = 922337203685477580 := rfl
            have h7 : (7 : UInt64).toNat = 7 := rfl
            omega
          have hti : (Hiss.cast res.1 : Int64).toInt = (res.1.toNat : Int) := by
            rw [cast_u64_i64_eq]
            change res.1.toBitVec.toInt = _
            have hres_bv : res.1.toBitVec.toNat = res.1.toNat := rfl
            rw [BitVec.toInt_eq_toNat_bmod]; unfold Int.bmod; dsimp only
            rw [Int.emod_eq_of_lt (by omega) (by omega), ite_eq_left (by omega)]
            rfl
          exact ⟨hpos, by rw [hti]; omega, by rw [hti]; omega⟩
        · exact ⟨0, false, by simp [res, hok], rfl⟩
      · simp only [hplus, beq_false_of_ne hplus, ↓reduceIte]
        have hd := parse_dec_bounded_sound s 19 922337203685477580 7
          (by decide) (by decide) (by decide) (by decide) (by decide) (by decide)
        let res := parse_dec_bounded s 19 922337203685477580 7
        by_cases hok : res.2
        · rw [ite_eq_left hok] at hd
          refine ⟨(Hiss.cast res.1 : Int64), true, by simp [res, hok], ?_⟩
          have hle' : res.1.toNat ≤ 9223372036854775807 := by
            have h : res.1.toNat ≤ (922337203685477580 : UInt64).toNat * 10 + (7 : UInt64).toNat := hd.2.2.2
            have h9 : (922337203685477580 : UInt64).toNat = 922337203685477580 := rfl
            have h7 : (7 : UInt64).toNat = 7 := rfl
            omega
          have hti : (Hiss.cast res.1 : Int64).toInt = (res.1.toNat : Int) := by
            rw [cast_u64_i64_eq]
            change res.1.toBitVec.toInt = _
            have hres_bv : res.1.toBitVec.toNat = res.1.toNat := rfl
            rw [BitVec.toInt_eq_toNat_bmod]; unfold Int.bmod; dsimp only
            rw [Int.emod_eq_of_lt (by omega) (by omega), ite_eq_left (by omega)]
            rfl
          exact ⟨hpos, by rw [hti]; omega, by rw [hti]; omega⟩
        · exact ⟨0, false, by simp [res, hok], rfl⟩
  · have hs0 : s.size = 0 := by omega
    have hlen0 : (Hiss.len s) = 0 := by simp [Hiss.len, hs0]
    refine ⟨0, false, ?_, rfl⟩
    rw [show decide ((Hiss.len s) > 0) = false by rw [hlen0]; decide]
    rfl

theorem parse_i32_dec_sound (s : Array UInt8) (hsz : s.size < 2 ^ 63) :
    ∃ v ok, parse_i32_dec s = .ok (v, ok) ∧
      if ok then
        0 < s.size ∧ -2147483648 ≤ v.toInt ∧ v.toInt ≤ 2147483647
      else
        v = 0 := by
  obtain ⟨val, ok, hok_eq, hspec⟩ := parse_i64_dec_sound s hsz
  unfold parse_i32_dec
  rw [hok_eq]
  simp only [bind, Except.bind, pure, Except.pure]
  by_cases h : (ok && (val >= -2147483648)) && (val <= 2147483647)
  · simp only [h, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
    simp only [Bool.and_eq_true, decide_eq_true_eq] at h
    rcases h with ⟨⟨hok_t, hlo⟩, hhi⟩
    rw [ite_eq_left hok_t] at hspec
    refine ⟨(Hiss.cast val : Int32), true, rfl, ?_⟩
    have hv_lo : -2147483648 ≤ val.toInt := Int64.le_iff_toInt_le.mp hlo
    have hv_hi : val.toInt ≤ 2147483647 := Int64.le_iff_toInt_le.mp hhi
    have hti : (Hiss.cast val : Int32).toInt = val.toInt := by
      rw [cast_i64_i32_eq]
      change (val.toBitVec.setWidth 32).toInt = val.toInt
      have hp32 : ((2 ^ 32 : Nat) : Int) = 4294967296 := rfl
      have hp64 : ((2 ^ 64 : Nat) : Int) = 18446744073709551616 := rfl
      have hv_lt : val.toBitVec.toNat < 18446744073709551616 := val.toBitVec.isLt
      rw [BitVec.toInt_eq_toNat_bmod, BitVec.toNat_setWidth]
      have hvn : val.toBitVec.toNat =
          if val.toInt < 0 then (val.toInt + 18446744073709551616).toNat else val.toInt.toNat := by
        have hti' : val.toBitVec.toInt = Int.bmod (val.toBitVec.toNat : Int) (2 ^ 64 : Nat) :=
          BitVec.toInt_eq_toNat_bmod val.toBitVec
        change val.toInt = _ at hti'
        unfold Int.bmod at hti'; dsimp only at hti'; rw [hp64] at hti'
        rw [Int.emod_eq_of_lt (by omega) (by omega)] at hti'
        by_cases hneg : val.toInt < 0
        · rw [if_pos hneg]
          by_cases hge : (val.toBitVec.toNat : Int) < (18446744073709551616 + 1) / 2
          · rw [if_pos hge] at hti'; omega
          · rw [if_neg hge] at hti'; omega
        · rw [if_neg hneg]
          by_cases hge : (val.toBitVec.toNat : Int) < (18446744073709551616 + 1) / 2
          · rw [if_pos hge] at hti'; omega
          · rw [if_neg hge] at hti'; omega
      unfold Int.bmod; dsimp only; rw [hp32]
      rw [hvn]
      by_cases hneg : val.toInt < 0
      · rw [ite_eq_left hneg]
        have hmod : (val.toInt + 18446744073709551616).toNat % 4294967296 =
            (val.toInt + 4294967296).toNat := by omega
        rw [hmod]
        have hlt_m : (val.toInt + 4294967296) % 4294967296 = val.toInt + 4294967296 :=
          Int.emod_eq_of_lt (by omega) (by omega)
        rw [show (((val.toInt + 4294967296).toNat : Int)) = val.toInt + 4294967296 by omega, hlt_m,
          ite_eq_right (by omega)]
        omega
      · rw [ite_eq_right hneg]
        have hmod : val.toInt.toNat % 4294967296 = val.toInt.toNat := Nat.mod_eq_of_lt (by omega)
        rw [hmod, show ((val.toInt.toNat : Int)) = val.toInt by omega,
          Int.emod_eq_of_lt (by omega) (by omega), ite_eq_left (by omega)]
    exact ⟨hspec.1, by rw [hti]; exact hv_lo, by rw [hti]; exact hv_hi⟩
  · simp only [h, Bool.not_false, ↓reduceIte]
    exact ⟨0, false, rfl, rfl⟩

private theorem dec_go_guards_and_sig_digits (bs : List UInt8) (max_digits : Int64)
    (max_div10 max_last : UInt64) (num : UInt64) (digits : Int64)
    (hmd_hi : max_digits.toInt < 2 ^ 63 - 1)
    (hdig_lo : 0 ≤ digits.toInt)
    (hdig_hi : digits.toInt ≤ max_digits.toInt)
    (hok : (decGo max_digits max_div10 max_last bs num digits).2 = true) :
    (∀ b ∈ bs, 48 ≤ b.toNat ∧ b.toNat ≤ 57) ∧
    (if digits.toInt = 0 then (bs.dropWhile (fun b => b == 48)).length else bs.length) ≤
      (max_digits.toInt - digits.toInt).toNat := by
  induction bs generalizing num digits with
  | nil => simp
  | cons b bs ih =>
    unfold decGo at hok
    by_cases hdig_b : b >= 48 && b <= 57
    · have hb_bounds : 48 ≤ b.toNat ∧ b.toNat ≤ 57 := by
        simp only [Bool.and_eq_true, decide_eq_true_eq] at hdig_b
        exact ⟨UInt8.le_iff_toNat_le.mp hdig_b.1, UInt8.le_iff_toNat_le.mp hdig_b.2⟩
      have hd_nat : (Hiss.cast (b - 48) : UInt64).toNat = b.toNat - 48 :=
        cast_digit_toNat b hb_bounds.1 hb_bounds.2
      simp only [hdig_b, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hok
      by_cases hlead : (digits == 0) && ((Hiss.cast (b - 48) : UInt64) == 0)
      · simp only [hlead, ↓reduceIte] at hok
        simp only [Bool.and_eq_true, beq_iff_eq] at hlead
        have hdig0 : digits.toInt = 0 := by rw [hlead.1]; rfl
        have hb48 : b = 48 := by
          have hz : (Hiss.cast (b - 48) : UInt64).toNat = (0 : UInt64).toNat :=
            congrArg UInt64.toNat hlead.2
          rw [hd_nat] at hz; change b.toNat - 48 = 0 at hz
          apply UInt8.eq_of_toBitVec_eq; apply BitVec.eq_of_toNat_eq
          change b.toNat = 48; omega
        obtain ⟨hmem, hsig⟩ := ih num digits hdig_lo hdig_hi hok
        refine ⟨?_, ?_⟩
        · intro c hc; rcases List.mem_cons.mp hc with rfl | hc'
          · exact hb_bounds
          · exact hmem c hc'
        · rw [ite_eq_left hdig0] at hsig ⊢
          rw [hb48, List.dropWhile_cons]
          simpa using hsig
      · simp only [hlead, Bool.false_eq_true, ↓reduceIte] at hok
        have hdg1_ti : (digits + 1).toInt = digits.toInt + 1 := by
          rw [Int64.toInt_add, show (1 : Int64).toInt = 1 from rfl,
            int_bmod_64_self _ (by omega) (by omega)]
        by_cases hle : digits + 1 <= max_digits
        · simp only [hle, decide_true, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hok
          have hdg1_le : digits.toInt + 1 ≤ max_digits.toInt := by
            rw [← hdg1_ti]; exact Int64.le_iff_toInt_le.mp hle
          by_cases hov_cond :
              (digits + 1 == max_digits) &&
                ((num > max_div10) || ((num == max_div10) && ((Hiss.cast (b - 48) : UInt64) > max_last)))
          · simp only [hov_cond, ↓reduceIte] at hok
            cases hok
          · simp only [hov_cond, Bool.false_eq_true, ↓reduceIte] at hok
            obtain ⟨hmem, hsig⟩ := ih ((num * 10) + (Hiss.cast (b - 48) : UInt64)) (digits + 1)
              (by omega) (by omega) hok
            refine ⟨?_, ?_⟩
            · intro c hc; rcases List.mem_cons.mp hc with rfl | hc'
              · exact hb_bounds
              · exact hmem c hc'
            · have hdg1_ne : (digits + 1).toInt ≠ 0 := by omega
              rw [ite_eq_right hdg1_ne, hdg1_ti] at hsig
              by_cases hdig0 : digits.toInt = 0
              · have hb_ne : b ≠ 48 := by
                  intro hb48
                  apply hlead
                  have hd0 : digits = 0 := by
                    apply Int64.toBitVec_inj.mp; apply BitVec.eq_of_toInt_eq; exact hdig0
                  have hcz : (Hiss.cast (b - 48) : UInt64) = 0 := by rw [hb48]; decide
                  simp [hd0, hcz]
                rw [ite_eq_left hdig0, List.dropWhile_cons,
                  show (b == 48) = false from beq_false_of_ne hb_ne]
                simp only [Bool.false_eq_true, ↓reduceIte, List.length_cons]
                omega
              · rw [ite_eq_right hdig0, List.length_cons]
                omega
        · simp [hle] at hok
    · simp [hdig_b] at hok

theorem parse_dec_bounded_sig_digits_le (s : Array UInt8) (max_digits : Int64)
    (max_div10 max_last : UInt64)
    (hmd_lo : 0 ≤ max_digits.toInt)
    (hmd_hi : max_digits.toInt < 2 ^ 63 - 1) :
    (parse_dec_bounded s max_digits max_div10 max_last).2 = true →
      0 < s.size ∧
      (∀ b ∈ s, 48 ≤ b.toNat ∧ b.toNat ≤ 57) ∧
      (s.toList.dropWhile (fun b => b == 48)).length ≤ max_digits.toInt.toNat := by
  unfold parse_dec_bounded
  by_cases hne : (Hiss.len s) > 0
  · simp only [Id.run, hne, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
    have hpos : 0 < s.size := by
      cases hs : s.size with
      | zero =>
        have : (Hiss.len s) = 0 := by simp [Hiss.len, hs]
        rw [this] at hne; exact absurd hne (by decide)
      | succ n => exact Nat.succ_pos n
    have hbridge := dec_forIn_eq_decGo s.toList max_digits max_div10 max_last 0 0
    have heq : (Id.run do
        let mut num := (0 : UInt64)
        let mut digits : Int64 := 0
        for b in s do
          if !((b >= 48) && (b <= 57)) then
            return (0, false)
          let d := (Hiss.cast (b - 48) : UInt64)
          if (digits == 0) && (d == 0) then
            continue
          digits := digits + (1)
          if !(digits <= max_digits) then
            return (0, false)
          if (digits == max_digits) && ((num > max_div10) || ((num == max_div10) && (d > max_last))) then
            return (0, false)
          num := (num * 10) + d
        return (num, true)) = decGo max_digits max_div10 max_last s.toList 0 0 := by
      rw [← hbridge]
      simp only [Id.run]
      rw [← Array.forIn_toList (m := Id)]
    dsimp only [Id.run] at heq ⊢
    rw [heq]
    intro hok
    obtain ⟨hmem, hsig⟩ := dec_go_guards_and_sig_digits s.toList max_digits max_div10 max_last 0 0
      hmd_hi (by decide) (by change (0 : Int) ≤ max_digits.toInt; omega) hok
    have h0 : (0 : Int64).toInt = 0 := rfl
    rw [ite_eq_left h0, h0, Int.sub_zero] at hsig
    exact ⟨hpos, fun b hb => hmem b (by simpa using hb), hsig⟩
  · simp only [Id.run, show decide ((Hiss.len s) > 0) = false from decide_eq_false hne,
      Bool.not_false, ↓reduceIte, pure, Pure.pure]
    intro hc; cases hc

theorem parse_i64_dec_rejects_bare_sign :
    parse_i64_dec #[43] = .ok (0, false) ∧ parse_i64_dec #[45] = .ok (0, false) :=
  ⟨by decide, by decide⟩

end WingVerify.CoreBytesParse
