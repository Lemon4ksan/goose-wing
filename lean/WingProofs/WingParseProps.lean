-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

-- Formal proofs over `WingProofs.Gen.WingParse` (translated from goose-wing/core/bytes/parse.goose).
import WingProofs.Gen.WingParse

namespace WingProofs.WingParseProps

open Hiss
open WingProofs.Gen.WingParse

-- Concrete ground-truth checks for hex and decimal parsing, including exact min/max boundaries.
#guard hex_digit_to_val 48 == .ok 0     -- '0'
#guard hex_digit_to_val 57 == .ok 9     -- '9'
#guard hex_digit_to_val 65 == .ok 10    -- 'A'
#guard hex_digit_to_val 70 == .ok 15    -- 'F'
#guard hex_digit_to_val 97 == .ok 10    -- 'a'
#guard hex_digit_to_val 102 == .ok 15   -- 'f'
#guard hex_digit_to_val 47 == .ok (-1)
#guard hex_digit_to_val 71 == .ok (-1)
#guard hex_digit_to_val 103 == .ok (-1)
#guard parse_u64_dec #[] == (0, false)
#guard parse_u64_dec #[48] == (0, true)                                       -- "0"
#guard parse_u64_dec #[48, 48, 48, 48, 52, 50] == (42, true)                  -- "000042"
#guard parse_u64_dec #[49, 56, 52, 52, 54, 55, 52, 52, 48, 55, 51, 55, 48, 57, 53, 53, 49, 54, 49, 53] ==
  (18446744073709551615, true)                                                -- u64::MAX
#guard parse_u64_dec #[49, 56, 52, 52, 54, 55, 52, 52, 48, 55, 51, 55, 48, 57, 53, 53, 49, 54, 49, 54] ==
  (0, false)                                                                  -- u64::MAX + 1
#guard parse_i64_dec #[] == .ok (0, false)
#guard parse_i64_dec #[45] == .ok (0, false)                                  -- "-"
#guard parse_i64_dec #[43] == .ok (0, false)                                  -- "+"
#guard parse_i64_dec #[57, 50, 50, 51, 51, 55, 50, 48, 51, 54, 56, 53, 52, 55, 55, 53, 56, 48, 55] ==
  .ok (9223372036854775807, true)                                             -- i64::MAX
#guard parse_i64_dec #[57, 50, 50, 51, 51, 55, 50, 48, 51, 54, 56, 53, 52, 55, 55, 53, 56, 48, 56] ==
  .ok (0, false)                                                              -- i64::MAX + 1
#guard parse_i64_dec #[45, 57, 50, 50, 51, 51, 55, 50, 48, 51, 54, 56, 53, 52, 55, 55, 53, 56, 48, 56] ==
  .ok (-9223372036854775808, true)                                            -- i64::MIN
#guard parse_i64_dec #[45, 57, 50, 50, 51, 51, 55, 50, 48, 51, 54, 56, 53, 52, 55, 55, 53, 56, 48, 57] ==
  .ok (0, false)                                                              -- i64::MIN - 1
#guard parse_u32_dec #[52, 50, 57, 52, 57, 54, 55, 50, 57, 53] == (4294967295, true)
#guard parse_u32_dec #[52, 50, 57, 52, 57, 54, 55, 50, 57, 54] == (0, false)
#guard parse_i32_dec #[50, 49, 52, 55, 52, 56, 51, 54, 52, 55] == .ok (2147483647, true)
#guard parse_i32_dec #[50, 49, 52, 55, 52, 56, 51, 54, 52, 56] == .ok (0, false)
#guard parse_i32_dec #[45, 50, 49, 52, 55, 52, 56, 51, 54, 52, 56] == .ok (-2147483648, true)
#guard parse_i32_dec #[45, 50, 49, 52, 55, 52, 56, 51, 54, 52, 57] == .ok (0, false)

-- ---------------------------------------------------------------------------
-- `hex_digit_to_val`
-- ---------------------------------------------------------------------------

set_option maxRecDepth 2048 in
private theorem hex_val_lut_size : HEX_VAL_LUT.size = 256 := rfl

set_option maxRecDepth 4096 in
private theorem hex_val_lut_b0 : ∀ r : Fin 32, HEX_VAL_LUT.getD r.val 0 = -1 := by decide
set_option maxRecDepth 4096 in
private theorem hex_val_lut_b1 : ∀ r : Fin 32,
    HEX_VAL_LUT.getD (32 + r.val) 0 =
      (if 16 ≤ r.val ∧ r.val ≤ 25 then Int8.ofNat (r.val - 16) else -1) := by decide
set_option maxRecDepth 4096 in
private theorem hex_val_lut_b2 : ∀ r : Fin 32,
    HEX_VAL_LUT.getD (64 + r.val) 0 =
      (if 1 ≤ r.val ∧ r.val ≤ 6 then Int8.ofNat (r.val + 9) else -1) := by decide
set_option maxRecDepth 4096 in
private theorem hex_val_lut_b3 : ∀ r : Fin 32,
    HEX_VAL_LUT.getD (96 + r.val) 0 =
      (if 1 ≤ r.val ∧ r.val ≤ 6 then Int8.ofNat (r.val + 9) else -1) := by decide
set_option maxRecDepth 4096 in
private theorem hex_val_lut_hi (b : Nat) (hlo : 128 ≤ b) (hhi : b < 256) :
    HEX_VAL_LUT.getD b 0 = -1 := by
  have h1 : ∀ r : Fin 32, HEX_VAL_LUT.getD (128 + r.val) 0 = -1 := by decide
  have h2 : ∀ r : Fin 32, HEX_VAL_LUT.getD (160 + r.val) 0 = -1 := by decide
  have h3 : ∀ r : Fin 32, HEX_VAL_LUT.getD (192 + r.val) 0 = -1 := by decide
  have h4 : ∀ r : Fin 32, HEX_VAL_LUT.getD (224 + r.val) 0 = -1 := by decide
  by_cases c1 : b < 160
  · simpa [show 128 + (b - 128) = b by omega] using h1 ⟨b - 128, by omega⟩
  by_cases c2 : b < 192
  · simpa [show 160 + (b - 160) = b by omega] using h2 ⟨b - 160, by omega⟩
  by_cases c3 : b < 224
  · simpa [show 192 + (b - 192) = b by omega] using h3 ⟨b - 192, by omega⟩
  · simpa [show 224 + (b - 224) = b by omega] using h4 ⟨b - 224, by omega⟩

private theorem hex_val_lut_spec_aux (b : Nat) (hb : b < 256) :
    (HEX_VAL_LUT[b]'(by rw [hex_val_lut_size]; exact hb)) =
      (if 48 ≤ b ∧ b ≤ 57 then Int8.ofNat (b - 48)
       else if 65 ≤ b ∧ b ≤ 70 then Int8.ofNat (b - 55)
       else if 97 ≤ b ∧ b ≤ 102 then Int8.ofNat (b - 87)
       else -1) := by
  have hlt : b < HEX_VAL_LUT.size := by rw [hex_val_lut_size]; exact hb
  have hd : HEX_VAL_LUT.getD b 0 =
      (if 48 ≤ b ∧ b ≤ 57 then Int8.ofNat (b - 48)
       else if 65 ≤ b ∧ b ≤ 70 then Int8.ofNat (b - 55)
       else if 97 ≤ b ∧ b ≤ 102 then Int8.ofNat (b - 87)
       else -1) := by
    by_cases c0 : b < 32
    · rw [hex_val_lut_b0 ⟨b, c0⟩]
      simp [show ¬ (48 ≤ b ∧ b ≤ 57) by omega, show ¬ (65 ≤ b ∧ b ≤ 70) by omega,
        show ¬ (97 ≤ b ∧ b ≤ 102) by omega]
    by_cases c1 : b < 64
    · have h := hex_val_lut_b1 ⟨b - 32, by omega⟩
      dsimp only at h
      rw [show 32 + (b - 32) = b by omega] at h; rw [h]
      by_cases d : 48 ≤ b ∧ b ≤ 57
      · rw [if_pos (show 16 ≤ b - 32 ∧ b - 32 ≤ 25 by omega), if_pos d,
            show b - 32 - 16 = b - 48 by omega]
      · rw [if_neg (show ¬ (16 ≤ b - 32 ∧ b - 32 ≤ 25) by omega), if_neg d,
            if_neg (show ¬ (65 ≤ b ∧ b ≤ 70) by omega),
            if_neg (show ¬ (97 ≤ b ∧ b ≤ 102) by omega)]
    by_cases c2 : b < 96
    · have h := hex_val_lut_b2 ⟨b - 64, by omega⟩
      dsimp only at h
      rw [show 64 + (b - 64) = b by omega] at h; rw [h]
      by_cases d : 65 ≤ b ∧ b ≤ 70
      · rw [if_pos (show 1 ≤ b - 64 ∧ b - 64 ≤ 6 by omega),
            if_neg (show ¬ (48 ≤ b ∧ b ≤ 57) by omega), if_pos d,
            show b - 64 + 9 = b - 55 by omega]
      · rw [if_neg (show ¬ (1 ≤ b - 64 ∧ b - 64 ≤ 6) by omega),
            if_neg (show ¬ (48 ≤ b ∧ b ≤ 57) by omega), if_neg d,
            if_neg (show ¬ (97 ≤ b ∧ b ≤ 102) by omega)]
    by_cases c3 : b < 128
    · have h := hex_val_lut_b3 ⟨b - 96, by omega⟩
      dsimp only at h
      rw [show 96 + (b - 96) = b by omega] at h; rw [h]
      by_cases d : 97 ≤ b ∧ b ≤ 102
      · rw [if_pos (show 1 ≤ b - 96 ∧ b - 96 ≤ 6 by omega),
            if_neg (show ¬ (48 ≤ b ∧ b ≤ 57) by omega),
            if_neg (show ¬ (65 ≤ b ∧ b ≤ 70) by omega), if_pos d,
            show b - 96 + 9 = b - 87 by omega]
      · rw [if_neg (show ¬ (1 ≤ b - 96 ∧ b - 96 ≤ 6) by omega),
            if_neg (show ¬ (48 ≤ b ∧ b ≤ 57) by omega),
            if_neg (show ¬ (65 ≤ b ∧ b ≤ 70) by omega), if_neg d]
    · rw [hex_val_lut_hi b (by omega) hb]
      simp [show ¬ (48 ≤ b ∧ b ≤ 57) by omega, show ¬ (65 ≤ b ∧ b ≤ 70) by omega,
        show ¬ (97 ≤ b ∧ b ≤ 102) by omega]
  simpa [Array.getD, dif_pos hlt] using hd

/-- `hex_digit_to_val` never aborts for any `UInt8`, because `HEX_VAL_LUT.size = 256`. -/
theorem hex_digit_to_val_total (b : UInt8) :
    hex_digit_to_val b =
      .ok (Hiss.cast (HEX_VAL_LUT[b.toNat]'(by
        rw [hex_val_lut_size]; exact b.toBitVec.isLt)) : Int32) := by
  unfold hex_digit_to_val
  have hcast : (Hiss.cast b : Int64).toInt = (b.toNat : Int) :=
    cast_u8_i64_toInt b
  have hlt : b.toNat < 256 := b.toBitVec.isLt
  rw [Hiss.get_of_bounds HEX_VAL_LUT (Hiss.cast b : Int64) (by omega)
    (by rw [hex_val_lut_size]; omega)]
  have hidx : (Hiss.cast b : Int64).toInt.toNat = b.toNat := by omega
  simp [hidx, pure, Except.pure]

/-- Exact specification of `hex_digit_to_val` over all 256 byte values. -/
theorem hex_digit_to_val_spec (b : UInt8) :
    hex_digit_to_val b = .ok (
      if 48 ≤ b ∧ b ≤ 57 then (Hiss.cast (b - 48) : Int32)
      else if 65 ≤ b ∧ b ≤ 70 then (Hiss.cast (b - 55) : Int32)
      else if 97 ≤ b ∧ b ≤ 102 then (Hiss.cast (b - 87) : Int32)
      else -1) := by
  rw [hex_digit_to_val_total]
  simp only [Except.ok.injEq]
  rw [hex_val_lut_spec_aux b.toNat b.toBitVec.isLt]
  have hc : ∀ (x : UInt8), (Hiss.cast x : Int32) = Int32.ofNat x.toNat := by
    intro x
    apply Int32.toBitVec_inj.mp
    change BitVec.ofInt 32 (x.toNat : Int) = BitVec.ofNat 32 x.toNat
    rw [BitVec.ofInt_natCast]
  have hci : ∀ (k : Nat), k < 16 → (Hiss.cast (Int8.ofNat k) : Int32) = Int32.ofNat k := by
    have hfin : ∀ (k : Fin 16), (Hiss.cast (Int8.ofNat k.val) : Int32) = Int32.ofNat k.val := by
      decide
    intro k hk; exact hfin ⟨k, hk⟩
  by_cases h1 : 48 ≤ b ∧ b ≤ 57
  · have h1' : 48 ≤ b.toNat ∧ b.toNat ≤ 57 :=
      ⟨UInt8.le_iff_toNat_le.mp h1.1, UInt8.le_iff_toNat_le.mp h1.2⟩
    have hsub : (b - 48).toNat = b.toNat - 48 := by
      rw [UInt8.toNat_sub]; change (256 - 48 + b.toNat) % 256 = _; omega
    simp only [h1, h1', ↓reduceIte, hc, hsub]
    exact hci (b.toNat - 48) (by omega)
  · have h1' : ¬ (48 ≤ b.toNat ∧ b.toNat ≤ 57) := fun ⟨a, c⟩ =>
      h1 ⟨UInt8.le_iff_toNat_le.mpr (by rw [show (48 : UInt8).toNat = 48 by decide]; exact a),
          UInt8.le_iff_toNat_le.mpr (by rw [show (57 : UInt8).toNat = 57 by decide]; exact c)⟩
    by_cases h2 : 65 ≤ b ∧ b ≤ 70
    · have h2' : 65 ≤ b.toNat ∧ b.toNat ≤ 70 :=
        ⟨UInt8.le_iff_toNat_le.mp h2.1, UInt8.le_iff_toNat_le.mp h2.2⟩
      have hsub : (b - 55).toNat = b.toNat - 55 := by
        rw [UInt8.toNat_sub]; change (256 - 55 + b.toNat) % 256 = _; omega
      simp only [h1, h1', h2, h2', ↓reduceIte, hc, hsub]
      exact hci (b.toNat - 55) (by omega)
    · have h2' : ¬ (65 ≤ b.toNat ∧ b.toNat ≤ 70) := fun ⟨a, c⟩ =>
        h2 ⟨UInt8.le_iff_toNat_le.mpr (by rw [show (65 : UInt8).toNat = 65 by decide]; exact a),
            UInt8.le_iff_toNat_le.mpr (by rw [show (70 : UInt8).toNat = 70 by decide]; exact c)⟩
      by_cases h3 : 97 ≤ b ∧ b ≤ 102
      · have h3' : 97 ≤ b.toNat ∧ b.toNat ≤ 102 :=
          ⟨UInt8.le_iff_toNat_le.mp h3.1, UInt8.le_iff_toNat_le.mp h3.2⟩
        have hsub : (b - 87).toNat = b.toNat - 87 := by
          rw [UInt8.toNat_sub]; change (256 - 87 + b.toNat) % 256 = _; omega
        simp only [h1, h1', h2, h2', h3, h3', ↓reduceIte, hc, hsub]
        exact hci (b.toNat - 87) (by omega)
      · have h3' : ¬ (97 ≤ b.toNat ∧ b.toNat ≤ 102) := fun ⟨a, c⟩ =>
          h3 ⟨UInt8.le_iff_toNat_le.mpr (by rw [show (97 : UInt8).toNat = 97 by decide]; exact a),
              UInt8.le_iff_toNat_le.mpr (by rw [show (102 : UInt8).toNat = 102 by decide]; exact c)⟩
        simp only [h1, h1', h2, h2', h3, h3', ↓reduceIte]
        decide

/-- `hex_digit_to_val` is ASCII case-insensitive on `'A'..'F'` / `'a'..'f'`. -/
theorem hex_digit_to_val_case_insensitive (b : UInt8) (hlo : 65 ≤ b) (hhi : b ≤ 70) :
    hex_digit_to_val (b + 32) = hex_digit_to_val b := by
  have hlo' : 65 ≤ b.toNat := by
    have := UInt8.le_iff_toNat_le.mp hlo
    rwa [show (65 : UInt8).toNat = 65 by decide] at this
  have hhi' : b.toNat ≤ 70 := by
    have := UInt8.le_iff_toNat_le.mp hhi
    rwa [show (70 : UInt8).toNat = 70 by decide] at this
  have h6 : b = 65 ∨ b = 66 ∨ b = 67 ∨ b = 68 ∨ b = 69 ∨ b = 70 := by
    have hn : b.toNat = 65 ∨ b.toNat = 66 ∨ b.toNat = 67 ∨
        b.toNat = 68 ∨ b.toNat = 69 ∨ b.toNat = 70 := by omega
    rcases hn with h | h | h | h | h | h
    · exact Or.inl (UInt8.toNat_inj.mp h)
    · exact Or.inr (Or.inl (UInt8.toNat_inj.mp h))
    · exact Or.inr (Or.inr (Or.inl (UInt8.toNat_inj.mp h)))
    · exact Or.inr (Or.inr (Or.inr (Or.inl (UInt8.toNat_inj.mp h))))
    · exact Or.inr (Or.inr (Or.inr (Or.inr (Or.inl (UInt8.toNat_inj.mp h)))))
    · exact Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (UInt8.toNat_inj.mp h)))))
  rw [hex_digit_to_val_spec, hex_digit_to_val_spec]
  rcases h6 with rfl | rfl | rfl | rfl | rfl | rfl <;> decide

-- ---------------------------------------------------------------------------
-- Pure recursive decimal model and full soundness/exactness proofs
-- ---------------------------------------------------------------------------

def isAsciiDigit (b : UInt8) : Bool := 48 ≤ b && b ≤ 57

def parseDecNatAux (acc : Nat) (l : List UInt8) : Nat :=
  l.foldl (fun a b => a * 10 + (b.toNat - 48)) acc

def parseDecNat (bs : List UInt8) : Nat := parseDecNatAux 0 bs

-- Recursive step function mirroring the exact `for b in s do` body of `parse_dec_bounded`.
private def decStep (max_digits : Int64) (max_div10 max_last : UInt64)
    (b : UInt8) (st : Option (UInt64 × Bool) × UInt64 × Int64) :
    ForInStep (Option (UInt64 × Bool) × UInt64 × Int64) :=
  let (_, num, digits) := st
  if !((b >= 48) && (b <= 57)) then
    .done (some (0, false), num, digits)
  else
    let d : UInt64 := Hiss.cast (b - 48)
    if (digits == 0) && (d == 0) then
      .yield (none, num, digits)
    else
      let digits' := digits + 1
      if !(digits' <= max_digits) then
        .done (some (0, false), num, digits')
      else if (digits' == max_digits) && ((num > max_div10) || ((num == max_div10) && (d > max_last))) then
        .done (some (0, false), num, digits')
      else
        .yield (none, num * 10 + d, digits')

private theorem cast_digit_toNat (b : UInt8) (hlo : 48 ≤ b) (hhi : b ≤ 57) :
    (Hiss.cast (b - 48) : UInt64).toNat = b.toNat - 48 := by
  have hlo' : 48 ≤ b.toNat := UInt8.le_iff_toNat_le.mp hlo
  have hhi' : b.toNat ≤ 57 := UInt8.le_iff_toNat_le.mp hhi
  have hsub : (b - 48).toNat = b.toNat - 48 := by
    rw [UInt8.toNat_sub]; change (256 - 48 + b.toNat) % 256 = _; omega
  rw [cast_u8_u64_eq]
  change ((b - 48).toBitVec.setWidth 64).toNat = b.toNat - 48
  rw [BitVec.toNat_setWidth]
  change (b - 48).toNat % 2 ^ 64 = b.toNat - 48
  rw [hsub, Nat.mod_eq_of_lt (by omega)]

private theorem parseDecNatAux_mono (m : Nat) : ∀ (xs : List UInt8),
    m * 10 ^ xs.length ≤ parseDecNatAux m xs
  | [] => by change m * 1 ≤ m; exact Nat.le_of_eq (Nat.mul_one m)
  | x :: xs =>
      Nat.le_trans
        (by
          change m * (10 ^ xs.length * 10) ≤ (m * 10 + (x.toNat - 48)) * 10 ^ xs.length
          rw [Nat.mul_comm (10 ^ xs.length) 10, ← Nat.mul_assoc]
          exact Nat.mul_le_mul_right _ (Nat.le_add_right _ _))
        (by
          rw [parseDecNatAux, List.foldl_cons]
          exact parseDecNatAux_mono (m * 10 + (x.toNat - 48)) xs)

private theorem forIn_list_yield {α β : Type} (b : α) (bs : List α) (s s' : β)
    (f : α → β → ForInStep β) (hf : f b s = .yield s') :
    (forIn (m := Id) (b :: bs) s (fun a st => pure (f a st))).run =
    (forIn (m := Id) bs s' (fun a st => pure (f a st))).run := by
  simp only [List.forIn_cons, bind, Id.run, pure, Pure.pure]
  change (match f b s with | .done r => r | .yield r => (forIn (m := Id) bs r (fun a st => pure (f a st))).run) = _
  rw [hf]; rfl

private theorem forIn_list_done {α β : Type} (b : α) (bs : List α) (s s' : β)
    (f : α → β → ForInStep β) (hf : f b s = .done s') :
    (forIn (m := Id) (b :: bs) s (fun a st => pure (f a st))).run = s' := by
  simp only [List.forIn_cons, bind, Id.run, pure, Pure.pure]
  change (match f b s with | .done r => r | .yield r => (forIn (m := Id) bs r (fun a st => pure (f a st))).run) = _
  rw [hf]

private def decOut (max_digits : Int64) (max_div10 max_last : UInt64)
    (num : UInt64) (digits : Int64) (l : List UInt8) : UInt64 × Bool :=
  let res := (forIn (m := Id) l ((none : Option (UInt64 × Bool)), num, digits)
    (fun b st => pure (decStep max_digits max_div10 max_last b st))).run
  match res.1 with | some v => v | none => (res.2.1, true)

private theorem decOut_nil (max_digits : Int64) (max_div10 max_last : UInt64)
    (num : UInt64) (digits : Int64) :
    decOut max_digits max_div10 max_last num digits [] = (num, true) := rfl

private theorem decOut_cons_yield (max_digits : Int64) (max_div10 max_last : UInt64)
    (num num' : UInt64) (digits digits' : Int64) (b : UInt8) (bs : List UInt8)
    (hf : decStep max_digits max_div10 max_last b (none, num, digits) =
      .yield (none, num', digits')) :
    decOut max_digits max_div10 max_last num digits (b :: bs) =
    decOut max_digits max_div10 max_last num' digits' bs := by
  unfold decOut
  rw [forIn_list_yield b bs (none, num, digits) (none, num', digits')
      (decStep max_digits max_div10 max_last) hf]

private theorem decOut_cons_done (max_digits : Int64) (max_div10 max_last : UInt64)
    (num num' : UInt64) (digits digits' : Int64) (v : UInt64 × Bool)
    (b : UInt8) (bs : List UInt8)
    (hf : decStep max_digits max_div10 max_last b (none, num, digits) =
      .done (some v, num', digits')) :
    decOut max_digits max_div10 max_last num digits (b :: bs) = v := by
  unfold decOut
  rw [forIn_list_done b bs (none, num, digits) (some v, num', digits')
      (decStep max_digits max_div10 max_last) hf]

private theorem decStep_of_non_digit (max_digits : Int64) (max_div10 max_last : UInt64)
    (b : UInt8) (num : UInt64) (digits : Int64)
    (hdig : ((b >= 48) && (b <= 57)) = false) :
    decStep max_digits max_div10 max_last b (none, num, digits) =
      .done (some (0, false), num, digits) := by
  unfold decStep; dsimp only; rw [hdig]; rfl

private theorem decStep_of_lead0 (max_digits : Int64) (max_div10 max_last : UInt64)
    (b : UInt8) (num : UInt64) (digits : Int64)
    (hdig : ((b >= 48) && (b <= 57)) = true)
    (hlead0 : ((digits == 0) && ((Hiss.cast (b - 48) : UInt64) == 0)) = true) :
    decStep max_digits max_div10 max_last b (none, num, digits) =
      .yield (none, num, digits) := by
  unfold decStep; dsimp only; rw [hdig, hlead0]; rfl

private theorem decStep_of_too_many (max_digits : Int64) (max_div10 max_last : UInt64)
    (b : UInt8) (num : UInt64) (digits : Int64)
    (hdig : ((b >= 48) && (b <= 57)) = true)
    (hlead0 : ((digits == 0) && ((Hiss.cast (b - 48) : UInt64) == 0)) = false)
    (hle : ¬ (digits + 1 ≤ max_digits)) :
    decStep max_digits max_div10 max_last b (none, num, digits) =
      .done (some (0, false), num, digits + 1) := by
  unfold decStep; dsimp only; rw [hdig, hlead0, decide_eq_false hle]; rfl

private theorem decStep_of_ovf (max_digits : Int64) (max_div10 max_last : UInt64)
    (b : UInt8) (num : UInt64) (digits : Int64)
    (hdig : ((b >= 48) && (b <= 57)) = true)
    (hlead0 : ((digits == 0) && ((Hiss.cast (b - 48) : UInt64) == 0)) = false)
    (hle : digits + 1 ≤ max_digits)
    (hovf : (((digits + 1) == max_digits) &&
      ((num > max_div10) || ((num == max_div10) && ((Hiss.cast (b - 48) : UInt64) > max_last)))) = true) :
    decStep max_digits max_div10 max_last b (none, num, digits) =
      .done (some (0, false), num, digits + 1) := by
  unfold decStep; dsimp only; rw [hdig, hlead0, decide_eq_true hle, hovf]; rfl

private theorem decStep_of_ok (max_digits : Int64) (max_div10 max_last : UInt64)
    (b : UInt8) (num : UInt64) (digits : Int64)
    (hdig : ((b >= 48) && (b <= 57)) = true)
    (hlead0 : ((digits == 0) && ((Hiss.cast (b - 48) : UInt64) == 0)) = false)
    (hle : digits + 1 ≤ max_digits)
    (hovf : (((digits + 1) == max_digits) &&
      ((num > max_div10) || ((num == max_div10) && ((Hiss.cast (b - 48) : UInt64) > max_last)))) = false) :
    decStep max_digits max_div10 max_last b (none, num, digits) =
      .yield (none, num * 10 + (Hiss.cast (b - 48) : UInt64), digits + 1) := by
  unfold decStep; dsimp only; rw [hdig, hlead0, decide_eq_true hle, hovf]; rfl

private def decModel (max_digits : Int64) (max_div10 max_last : UInt64)
    (num : UInt64) (digits : Int64) : List UInt8 → UInt64 × Bool
  | [] => (num, true)
  | b :: bs =>
    match decStep max_digits max_div10 max_last b (none, num, digits) with
    | .yield (none, num', digits') => decModel max_digits max_div10 max_last num' digits' bs
    | .done (some v, _, _) => v
    | .done (none, num', _) => (num', true)
    | .yield (some v, _, _) => v

private theorem decModel_cons_yield (max_digits : Int64) (max_div10 max_last : UInt64)
    (num num' : UInt64) (digits digits' : Int64) (b : UInt8) (bs : List UInt8)
    (hf : decStep max_digits max_div10 max_last b (none, num, digits) =
      .yield (none, num', digits')) :
    decModel max_digits max_div10 max_last num digits (b :: bs) =
    decModel max_digits max_div10 max_last num' digits' bs := by
  rw [decModel, hf]

private theorem decModel_cons_done (max_digits : Int64) (max_div10 max_last : UInt64)
    (num num' : UInt64) (digits digits' : Int64) (v : UInt64 × Bool)
    (b : UInt8) (bs : List UInt8)
    (hf : decStep max_digits max_div10 max_last b (none, num, digits) =
      .done (some v, num', digits')) :
    decModel max_digits max_div10 max_last num digits (b :: bs) = v := by
  rw [decModel, hf]

private theorem decOut_eq_decModel (max_digits : Int64) (max_div10 max_last : UInt64)
    (l : List UInt8) : ∀ (num : UInt64) (digits : Int64),
    decOut max_digits max_div10 max_last num digits l =
    decModel max_digits max_div10 max_last num digits l := by
  induction l with
  | nil => intro num digits; rfl
  | cons b bs ih =>
      intro num digits
      by_cases hdig : ((b >= 48) && (b <= 57)) = true
      · by_cases hlead0 : ((digits == 0) && ((Hiss.cast (b - 48) : UInt64) == 0)) = true
        · have hs := decStep_of_lead0 max_digits max_div10 max_last b num digits hdig hlead0
          rw [decOut_cons_yield max_digits max_div10 max_last num num digits digits b bs hs,
              decModel, hs]
          exact ih num digits
        · have hlead0_f := Bool.eq_false_iff.mpr hlead0
          by_cases hle : digits + 1 ≤ max_digits
          · by_cases hovf : (((digits + 1) == max_digits) &&
                ((num > max_div10) || ((num == max_div10) && ((Hiss.cast (b - 48) : UInt64) > max_last)))) = true
            · have hs := decStep_of_ovf max_digits max_div10 max_last b num digits hdig hlead0_f hle hovf
              rw [decOut_cons_done max_digits max_div10 max_last num num digits (digits + 1) (0, false) b bs hs,
                  decModel, hs]
            · have hovf_f := Bool.eq_false_iff.mpr hovf
              have hs := decStep_of_ok max_digits max_div10 max_last b num digits hdig hlead0_f hle hovf_f
              rw [decOut_cons_yield max_digits max_div10 max_last num
                  (num * 10 + (Hiss.cast (b - 48) : UInt64)) digits (digits + 1) b bs hs,
                  decModel, hs]
              exact ih (num * 10 + (Hiss.cast (b - 48) : UInt64)) (digits + 1)
          · have hs := decStep_of_too_many max_digits max_div10 max_last b num digits hdig hlead0_f hle
            rw [decOut_cons_done max_digits max_div10 max_last num num digits (digits + 1) (0, false) b bs hs,
                decModel, hs]
      · have hdig_f := Bool.eq_false_iff.mpr hdig
        have hs := decStep_of_non_digit max_digits max_div10 max_last b num digits hdig_f
        rw [decOut_cons_done max_digits max_div10 max_last num num digits digits (0, false) b bs hs,
            decModel, hs]

private def DecSpec (max_digits : Int64) (max_div10 max_last : UInt64)
    (num : UInt64) (digits : Int64) (l : List UInt8) : Prop :=
  ((decModel max_digits max_div10 max_last num digits l).2 = true ↔
    (∀ b ∈ l, isAsciiDigit b = true) ∧
    parseDecNatAux num.toNat l ≤ max_div10.toNat * 10 + max_last.toNat) ∧
  ((decModel max_digits max_div10 max_last num digits l).2 = true →
    (decModel max_digits max_div10 max_last num digits l).1.toNat = parseDecNatAux num.toNat l) ∧
  ((decModel max_digits max_div10 max_last num digits l).2 = false →
    (decModel max_digits max_div10 max_last num digits l).1 = 0)

private theorem dec_overflow_fail (max_digits : Int64) (max_div10 max_last : UInt64)
    (num : UInt64) (digits digits' : Int64) (b : UInt8) (bs : List UInt8)
    (hstep : decStep max_digits max_div10 max_last b (none, num, digits) =
      .done (some (0, false), num, digits'))
    (htoo_big : max_div10.toNat * 10 + max_last.toNat < num.toNat * 10 + (b.toNat - 48)) :
    DecSpec max_digits max_div10 max_last num digits (b :: bs) := by
  have hfinal_big : max_div10.toNat * 10 + max_last.toNat <
      parseDecNatAux (num.toNat * 10 + (b.toNat - 48)) bs := by
    have hm := parseDecNatAux_mono (num.toNat * 10 + (b.toNat - 48)) bs
    have hpos : 1 ≤ 10 ^ bs.length := Nat.one_le_pow _ _ (by decide)
    calc max_div10.toNat * 10 + max_last.toNat
        < num.toNat * 10 + (b.toNat - 48) := htoo_big
      _ = (num.toNat * 10 + (b.toNat - 48)) * 1 := (Nat.mul_one _).symm
      _ ≤ (num.toNat * 10 + (b.toNat - 48)) * 10 ^ bs.length := Nat.mul_le_mul_left _ hpos
      _ ≤ parseDecNatAux (num.toNat * 10 + (b.toNat - 48)) bs := hm
  unfold DecSpec
  rw [decModel_cons_done max_digits max_div10 max_last num num digits digits' (0, false) b bs hstep]
  have hbad : (∀ x ∈ b :: bs, isAsciiDigit x = true) ∧
      parseDecNatAux num.toNat (b :: bs) ≤ max_div10.toNat * 10 + max_last.toNat → False := by
    intro ⟨_, hle⟩
    have hle' : parseDecNatAux (num.toNat * 10 + (b.toNat - 48)) bs ≤
        max_div10.toNat * 10 + max_last.toNat := by
      rw [parseDecNatAux, List.foldl_cons] at hle
      exact hle
    exact Nat.lt_irrefl _ (Nat.lt_of_lt_of_le hfinal_big hle')
  exact ⟨⟨fun h => False.elim (Bool.false_ne_true h), fun h => False.elim (hbad h)⟩,
         fun h => False.elim (Bool.false_ne_true h),
         fun _ => rfl⟩

private theorem dec_lead0_case (max_digits : Int64) (max_div10 max_last : UInt64)
    (num : UInt64) (digits : Int64) (b : UInt8) (bs : List UInt8)
    (hdig : ((b >= 48) && (b <= 57)) = true)
    (hdig_b : isAsciiDigit b = true)
    (hd_nat0 : (Hiss.cast (b - 48) : UInt64).toNat = b.toNat - 48)
    (hdz : digits.toInt = 0) (hb48 : b.toNat = 48)
    (hnum_zero : digits.toInt = 0 → num.toNat = 0)
    (hih : DecSpec max_digits max_div10 max_last num digits bs) :
    DecSpec max_digits max_div10 max_last num digits (b :: bs) := by
  have hbd : b.toNat - 48 = 0 := by omega
  have hdeq : digits = 0 := Int64.toInt_inj.mp (by rw [hdz]; simp)
  have hceq : (Hiss.cast (b - 48) : UInt64) = 0 :=
    UInt64.toNat_inj.mp (by rw [hd_nat0, hbd]; simp)
  have hlead0 : ((digits == 0) && ((Hiss.cast (b - 48) : UInt64) == 0)) = true := by
    rw [hdeq, hceq, beq_self_eq_true, beq_self_eq_true, Bool.and_self]
  have hstep := decStep_of_lead0 max_digits max_div10 max_last b num digits hdig hlead0
  have hnext : num.toNat * 10 + (b.toNat - 48) = num.toNat := by
    have := hnum_zero hdz; omega
  unfold DecSpec at hih ⊢
  rw [decModel_cons_yield max_digits max_div10 max_last num num digits digits b bs hstep]
  simp only [parseDecNatAux, List.foldl_cons, hnext, List.forall_mem_cons, hdig_b, true_and] at hih ⊢
  exact hih

private theorem dec_ovf_case (max_digits : Int64) (max_div10 max_last : UInt64)
    (num : UInt64) (digits : Int64) (b : UInt8) (bs : List UInt8)
    (hmax_last_lt : max_last.toNat < 10)
    (hd_lt : b.toNat - 48 < 10)
    (hdig : ((b >= 48) && (b <= 57)) = true)
    (hlead0_f : ((digits == 0) && ((Hiss.cast (b - 48) : UInt64) == 0)) = false)
    (hd_nat0 : (Hiss.cast (b - 48) : UInt64).toNat = b.toNat - 48)
    (hadd1 : (digits + 1).toInt = digits.toInt + 1)
    (hle_d : digits + 1 ≤ max_digits)
    (heq_d : digits.toInt + 1 = max_digits.toInt)
    (hbig : max_div10.toNat < num.toNat ∨ (num.toNat = max_div10.toNat ∧ max_last.toNat < b.toNat - 48)) :
    DecSpec max_digits max_div10 max_last num digits (b :: bs) := by
  have hdeq : ((digits + 1) == max_digits) = true :=
    beq_iff_eq.mpr (Int64.toInt_inj.mp (by rw [hadd1]; exact heq_d))
  have hovf : (((digits + 1) == max_digits) &&
      ((num > max_div10) || ((num == max_div10) && ((Hiss.cast (b - 48) : UInt64) > max_last)))) = true := by
    rw [hdeq, Bool.true_and]
    rcases hbig with hgt | ⟨hnm, hdl⟩
    · have hgt_lt : max_div10 < num := UInt64.lt_iff_toNat_lt.mpr hgt
      have hgt' : decide (num > max_div10) = true := decide_eq_true hgt_lt
      rw [hgt', Bool.true_or]
    · have hnm' : (num == max_div10) = true := beq_iff_eq.mpr (UInt64.toNat_inj.mp hnm)
      have hdl_lt : max_last < (Hiss.cast (b - 48) : UInt64) :=
        UInt64.lt_iff_toNat_lt.mpr (by rw [hd_nat0]; exact hdl)
      have hdl' : decide ((Hiss.cast (b - 48) : UInt64) > max_last) = true :=
        decide_eq_true hdl_lt
      rw [hnm', hdl', Bool.and_self, Bool.or_true]
  have hstep := decStep_of_ovf max_digits max_div10 max_last b num digits hdig hlead0_f hle_d hovf
  have htoo_big : max_div10.toNat * 10 + max_last.toNat < num.toNat * 10 + (b.toNat - 48) := by
    rcases hbig with hgt | ⟨hnm, hdl⟩ <;> omega
  exact dec_overflow_fail max_digits max_div10 max_last num digits (digits + 1) b bs hstep htoo_big

private theorem dec_ok_case (max_digits : Int64) (max_div10 max_last : UInt64)
    (num : UInt64) (digits : Int64) (b : UInt8) (bs : List UInt8)
    (hmax_cap : max_div10.toNat * 10 + max_last.toNat < 2 ^ 64 ∧ max_last.toNat < 10)
    (hmax_lo : 10 ^ (max_digits.toInt.toNat - 1) ≤ max_div10.toNat * 10 + max_last.toNat)
    (hd_bounds : 0 ≤ digits.toInt ∧ digits.toInt ≤ max_digits.toInt)
    (hdig : ((b >= 48) && (b <= 57)) = true)
    (hdig_b : isAsciiDigit b = true)
    (hlead0_f : ((digits == 0) && ((Hiss.cast (b - 48) : UInt64) == 0)) = false)
    (hd_nat0 : (Hiss.cast (b - 48) : UInt64).toNat = b.toNat - 48)
    (hd_lt : b.toNat - 48 < 10)
    (hadd1 : (digits + 1).toInt = digits.toInt + 1)
    (hle_d' : digits.toInt + 1 ≤ max_digits.toInt)
    (hle_d : digits + 1 ≤ max_digits)
    (hovf_p : ¬ (digits.toInt + 1 = max_digits.toInt ∧
        (max_div10.toNat < num.toNat ∨ (num.toNat = max_div10.toNat ∧ max_last.toNat < b.toNat - 48))))
    (hnum_fit : digits.toInt < max_digits.toInt → num.toNat < 10 ^ digits.toInt.toNat)
    (hpow_ge : 10 ^ digits.toInt.toNat ≤ num.toNat * 10 + (b.toNat - 48))
    (ih : ∀ (num' : UInt64) (digits' : Int64),
      0 ≤ digits'.toInt ∧ digits'.toInt ≤ max_digits.toInt →
      num'.toNat ≤ max_div10.toNat * 10 + max_last.toNat →
      (digits'.toInt < max_digits.toInt → num'.toNat < 10 ^ digits'.toInt.toNat) →
      (0 < digits'.toInt → 10 ^ (digits'.toInt.toNat - 1) ≤ num'.toNat) →
      (digits'.toInt = 0 → num'.toNat = 0) →
      DecSpec max_digits max_div10 max_last num' digits' bs) :
    DecSpec max_digits max_div10 max_last num digits (b :: bs) := by
  have hovf_f : (((digits + 1) == max_digits) &&
      ((num > max_div10) || ((num == max_div10) && ((Hiss.cast (b - 48) : UInt64) > max_last)))) = false := by
    by_cases heq_d : digits.toInt + 1 = max_digits.toInt
    · have hno : ¬ (max_div10.toNat < num.toNat ∨ (num.toNat = max_div10.toNat ∧ max_last.toNat < b.toNat - 48)) :=
        fun h => hovf_p ⟨heq_d, h⟩
      have hng : decide (num > max_div10) = false :=
        decide_eq_false (fun h => hno (Or.inl (UInt64.lt_iff_toNat_lt.mp h)))
      rw [hng, Bool.false_or]
      by_cases hnm : num.toNat = max_div10.toNat
      · have hndl : decide ((Hiss.cast (b - 48) : UInt64) > max_last) = false :=
          decide_eq_false (fun h => by
            have hlt' := UInt64.lt_iff_toNat_lt.mp h
            rw [hd_nat0] at hlt'
            exact hno (Or.inr ⟨hnm, hlt'⟩))
        rw [hndl, Bool.and_false, Bool.and_false]
      · have hnne : num ≠ max_div10 := fun h => hnm (congrArg UInt64.toNat h)
        rw [beq_false_of_ne hnne, Bool.false_and, Bool.and_false]
    · have hdne : digits + 1 ≠ max_digits := fun h => heq_d (by rw [← hadd1, h])
      rw [beq_false_of_ne hdne, Bool.false_and]
  have hstep := decStep_of_ok max_digits max_div10 max_last b num digits hdig hlead0_f hle_d hovf_f
  have hnew_bound : num.toNat * 10 + (b.toNat - 48) ≤ max_div10.toNat * 10 + max_last.toNat := by
    by_cases heq_d : digits.toInt + 1 = max_digits.toInt
    · have hno : ¬ (max_div10.toNat < num.toNat ∨ (num.toNat = max_div10.toNat ∧ max_last.toNat < b.toNat - 48)) :=
        fun h => hovf_p ⟨heq_d, h⟩
      omega
    · have hnf := hnum_fit (by omega)
      have hstep_lt : num.toNat * 10 + (b.toNat - 48) < 10 ^ (digits.toInt.toNat + 1) := by
        rw [Nat.pow_succ]; omega
      have hle_pow : 10 ^ (digits.toInt.toNat + 1) ≤ 10 ^ (max_digits.toInt.toNat - 1) :=
        Nat.pow_le_pow_right (by decide) (by omega)
      omega
  have hnew_toNat : (num * 10 + (Hiss.cast (b - 48) : UInt64)).toNat =
      num.toNat * 10 + (b.toNat - 48) := by
    rw [UInt64.toNat_add, UInt64.toNat_mul, show (10 : UInt64).toNat = 10 by decide,
        hd_nat0, Nat.mod_eq_of_lt (by omega), Nat.mod_eq_of_lt (by omega)]
  have hih := ih (num * 10 + (Hiss.cast (b - 48) : UInt64)) (digits + 1)
    ⟨by omega, by omega⟩
    (by rw [hnew_toNat]; exact hnew_bound)
    (by intro hlt
        have hnf := hnum_fit (by omega)
        rw [hnew_toNat, show (digits + 1).toInt.toNat = digits.toInt.toNat + 1 by omega,
            Nat.pow_succ]; omega)
    (by intro _
        rw [hnew_toNat, show (digits + 1).toInt.toNat - 1 = digits.toInt.toNat by omega]
        exact hpow_ge)
    (by omega)
  unfold DecSpec at hih ⊢
  rw [decModel_cons_yield max_digits max_div10 max_last num
      (num * 10 + (Hiss.cast (b - 48) : UInt64)) digits (digits + 1) b bs hstep]
  simp only [parseDecNatAux, List.foldl_cons, hnew_toNat, List.forall_mem_cons, hdig_b, true_and] at hih ⊢
  exact hih

private theorem dec_list_sound_and_complete (l : List UInt8)
    (max_digits : Int64) (max_div10 max_last : UInt64)
    (num : UInt64) (digits : Int64)
    (hmax_d : 0 < max_digits.toInt ∧ max_digits.toInt ≤ 20)
    (hmax_cap : max_div10.toNat * 10 + max_last.toNat < 2 ^ 64 ∧ max_last.toNat < 10)
    (hmax_lo : 10 ^ (max_digits.toInt.toNat - 1) ≤ max_div10.toNat * 10 + max_last.toNat)
    (hmax_hi : max_div10.toNat * 10 + max_last.toNat < 10 ^ max_digits.toInt.toNat)
    (hd_bounds : 0 ≤ digits.toInt ∧ digits.toInt ≤ max_digits.toInt)
    (hnum_bound : num.toNat ≤ max_div10.toNat * 10 + max_last.toNat)
    (hnum_fit : digits.toInt < max_digits.toInt → num.toNat < 10 ^ digits.toInt.toNat)
    (hnum_ge : 0 < digits.toInt → 10 ^ (digits.toInt.toNat - 1) ≤ num.toNat)
    (hnum_zero : digits.toInt = 0 → num.toNat = 0) :
    DecSpec max_digits max_div10 max_last num digits l := by
  induction l generalizing num digits with
  | nil =>
      unfold DecSpec; rw [decModel]
      refine ⟨⟨?_, ?_⟩, ?_, ?_⟩
      · intro _; exact ⟨fun _ h => False.elim (List.not_mem_nil h), hnum_bound⟩
      · intro _; rfl
      · intro _; rfl
      · intro h; cases h
  | cons b bs ih =>
      by_cases hdig : ((b >= 48) && (b <= 57)) = true
      · have hdig_p := (Bool.and_eq_true _ _).mp hdig
        have hblo : 48 ≤ b := of_decide_eq_true hdig_p.1
        have hbhi : b ≤ 57 := of_decide_eq_true hdig_p.2
        have hblo' : 48 ≤ b.toNat := by
          have := UInt8.le_iff_toNat_le.mp hblo
          rwa [show (48 : UInt8).toNat = 48 by decide] at this
        have hbhi' : b.toNat ≤ 57 := by
          have := UInt8.le_iff_toNat_le.mp hbhi
          rwa [show (57 : UInt8).toNat = 57 by decide] at this
        have hdig_b : isAsciiDigit b = true := by simp [isAsciiDigit, hblo, hbhi]
        have hd_nat0 : (Hiss.cast (b - 48) : UInt64).toNat = b.toNat - 48 :=
          cast_digit_toNat b hblo hbhi
        have hd_lt : b.toNat - 48 < 10 := by omega
        by_cases hlead0_p : digits.toInt = 0 ∧ b.toNat = 48
        · exact dec_lead0_case max_digits max_div10 max_last num digits b bs hdig hdig_b
            hd_nat0 hlead0_p.1 hlead0_p.2 hnum_zero
            (ih num digits hd_bounds hnum_bound hnum_fit hnum_ge hnum_zero)
        · have hlead0_f : ((digits == 0) && ((Hiss.cast (b - 48) : UInt64) == 0)) = false := by
            by_cases hdz : digits.toInt = 0
            · have hbne : b.toNat ≠ 48 := fun h => hlead0_p ⟨hdz, h⟩
              have hcne : (Hiss.cast (b - 48) : UInt64) ≠ 0 := fun heq => hbne (by
                have h0 := congrArg UInt64.toNat heq
                rw [hd_nat0, show (0 : UInt64).toNat = 0 from rfl] at h0; omega)
              rw [beq_false_of_ne hcne, Bool.and_false]
            · have hdne : digits ≠ 0 := fun heq => hdz (by rw [heq]; simp)
              rw [beq_false_of_ne hdne, Bool.false_and]
          have hadd1 : (digits + 1).toInt = digits.toInt + 1 := by
            have h1 : (1 : Int64).toInt = 1 := by decide
            rw [Int64.toInt_add, h1]
            unfold Int.bmod
            have hsz_i : (Int64.size : Int) = 2 ^ 64 := by decide
            have hsz_h : ((Int64.size + 1) / 2 : Nat) = 2 ^ 63 := by decide
            have hm : (digits.toInt + 1) % (Int64.size : Int) = digits.toInt + 1 := by
              rw [hsz_i]; exact Int.emod_eq_of_lt (by omega) (by omega)
            dsimp only
            first
              | (rw [hm]; split <;> omega)
              | (rw [Int.emod_eq_of_lt (by omega) (by omega)]; split <;> omega)
          have hpow_ge : 10 ^ digits.toInt.toNat ≤ num.toNat * 10 + (b.toNat - 48) := by
            by_cases hdz : digits.toInt = 0
            · have hbne : b.toNat ≠ 48 := fun h => hlead0_p ⟨hdz, h⟩
              rw [hdz]; simp; omega
            · have := hnum_ge (by omega)
              have heq : digits.toInt.toNat = (digits.toInt.toNat - 1) + 1 := by omega
              rw [heq, Nat.pow_succ]; omega
          by_cases hle_d' : digits.toInt + 1 ≤ max_digits.toInt
          · have hle_d : digits + 1 ≤ max_digits :=
              Int64.le_iff_toInt_le.mpr (by rw [hadd1]; exact hle_d')
            by_cases hovf_p : digits.toInt + 1 = max_digits.toInt ∧
                (max_div10.toNat < num.toNat ∨ (num.toNat = max_div10.toNat ∧ max_last.toNat < b.toNat - 48))
            · exact dec_ovf_case max_digits max_div10 max_last num digits b bs
                hmax_cap.2 hd_lt hdig hlead0_f hd_nat0 hadd1 hle_d hovf_p.1 hovf_p.2
            · exact dec_ok_case max_digits max_div10 max_last num digits b bs
                hmax_cap hmax_lo hd_bounds hdig hdig_b hlead0_f hd_nat0 hd_lt
                hadd1 hle_d' hle_d hovf_p hnum_fit hpow_ge ih
          · have hle_d : ¬ (digits + 1 ≤ max_digits) :=
              fun h => hle_d' (by have := Int64.le_iff_toInt_le.mp h; omega)
            have hstep := decStep_of_too_many max_digits max_div10 max_last b num digits hdig hlead0_f hle_d
            have hpow_max : 10 ^ max_digits.toInt.toNat ≤ 10 ^ digits.toInt.toNat :=
              Nat.pow_le_pow_right (by decide) (by omega)
            exact dec_overflow_fail max_digits max_div10 max_last num digits (digits + 1) b bs hstep (by omega)
      · have hdig_f : ((b >= 48) && (b <= 57)) = false := Bool.eq_false_iff.mpr hdig
        have hstep := decStep_of_non_digit max_digits max_div10 max_last b num digits hdig_f
        unfold DecSpec
        rw [decModel_cons_done max_digits max_div10 max_last num num digits digits (0, false) b bs hstep]
        have hndig : isAsciiDigit b = false := by
          simp only [isAsciiDigit, Bool.and_eq_false_iff, decide_eq_false_iff_not]
          have : ¬ (48 ≤ b ∧ b ≤ 57) := fun ⟨a, c⟩ =>
            hdig ((Bool.and_eq_true _ _).mpr ⟨decide_eq_true a, decide_eq_true c⟩)
          exact Classical.not_and_iff_not_or_not.mp this
        simp [hndig]

/-- General exactness & overflow-freedom theorem for `parse_dec_bounded`. -/
theorem parse_dec_bounded_iff (s : Array UInt8) (hsz_lt : s.size < 2 ^ 63)
    (max_digits : Int64) (max_div10 max_last : UInt64)
    (hmax_d : 0 < max_digits.toInt ∧ max_digits.toInt ≤ 20)
    (hmax_cap : max_div10.toNat * 10 + max_last.toNat < 2 ^ 64 ∧ max_last.toNat < 10)
    (hmax_lo : 10 ^ (max_digits.toInt.toNat - 1) ≤ max_div10.toNat * 10 + max_last.toNat)
    (hmax_hi : max_div10.toNat * 10 + max_last.toNat < 10 ^ max_digits.toInt.toNat) :
    ((parse_dec_bounded s max_digits max_div10 max_last).2 = true ↔
      (0 < s.size ∧ (∀ b ∈ s.toList, isAsciiDigit b = true) ∧
       parseDecNat s.toList ≤ max_div10.toNat * 10 + max_last.toNat)) ∧
    ((parse_dec_bounded s max_digits max_div10 max_last).2 = true →
      (parse_dec_bounded s max_digits max_div10 max_last).1.toNat = parseDecNat s.toList) ∧
    ((parse_dec_bounded s max_digits max_div10 max_last).2 = false →
      (parse_dec_bounded s max_digits max_div10 max_last).1 = 0) := by
  by_cases hemp : s.size = 0
  · have hsz : parse_dec_bounded s max_digits max_div10 max_last = (0, false) := by
      unfold parse_dec_bounded
      have hlen : Hiss.len s = 0 := by simp [Hiss.len, hemp]
      simp [hlen, Id.run, pure, Pure.pure]
    simp [hsz, hemp]
  · have hgt : Hiss.len s > 0 :=
      Int64.lt_iff_toInt_lt.mpr (by
        have hlen_s : (Hiss.len s).toInt = (s.size : Int) := int64_len_toInt s hsz_lt
        have h0 : (0 : Int64).toInt = 0 := by decide
        change (0 : Int64).toInt < (Hiss.len s).toInt
        rw [h0, hlen_s]
        exact Int.natCast_pos.mpr (Nat.pos_of_ne_zero hemp))
    have hmain := dec_list_sound_and_complete s.toList max_digits max_div10 max_last 0 0
      hmax_d hmax_cap hmax_lo hmax_hi
      ⟨by decide, by have := hmax_d.1; change (0 : Int64).toInt ≤ max_digits.toInt; rw [show (0 : Int64).toInt = 0 by decide]; omega⟩
      (by simp)
      (by intro _; simp) (by intro h; simp at h) (by intro _; simp)
    have hpos : 0 < s.size := by omega
    have heq : parse_dec_bounded s max_digits max_div10 max_last =
        decOut max_digits max_div10 max_last 0 0 s.toList := by
      unfold parse_dec_bounded decOut
      simp only [hgt, decide_true, Bool.not_true, Bool.false_eq_true, ↓reduceIte,
        Id.run, bind, Bind.bind, pure, Pure.pure]
      have hfor : ∀ (f : UInt8 → (Option (UInt64 × Bool) × UInt64 × Int64) → Id (ForInStep (Option (UInt64 × Bool) × UInt64 × Int64))),
          forIn (m := Id) s ((none : Option (UInt64 × Bool)), (0 : UInt64), (0 : Int64)) f =
          forIn (m := Id) s.toList ((none : Option (UInt64 × Bool)), (0 : UInt64), (0 : Int64)) f :=
        fun _ => (Array.forIn_toList).symm
      rw [hfor]
      have hbody : (fun (b : UInt8) (st : Option (UInt64 × Bool) × UInt64 × Int64) =>
          (if (!(decide (b ≥ 48) && decide (b ≤ 57))) = true then
            ForInStep.done (some (0, false), st.2.1, st.2.2)
          else if (st.2.2 == 0 && (Hiss.cast (b - 48) : UInt64) == 0) = true then
            ForInStep.yield (none, st.2.1, st.2.2)
          else if (!decide (st.2.2 + 1 ≤ max_digits)) = true then
            ForInStep.done (some (0, false), st.2.1, st.2.2 + 1)
          else if (st.2.2 + 1 == max_digits &&
              (decide (st.2.1 > max_div10) ||
                st.2.1 == max_div10 && decide ((Hiss.cast (b - 48) : UInt64) > max_last))) = true then
            ForInStep.done (some (0, false), st.2.1, st.2.2 + 1)
          else
            ForInStep.yield (none, st.2.1 * 10 + (Hiss.cast (b - 48) : UInt64), st.2.2 + 1) :
            Id (ForInStep (Option (UInt64 × Bool) × UInt64 × Int64)))) =
          fun b st => decStep max_digits max_div10 max_last b st := by
        funext b ⟨o, n, d⟩
        unfold decStep
        dsimp only
      rw [hbody]
      generalize (forIn (m := Id) s.toList ((none : Option (UInt64 × Bool)), (0 : UInt64), (0 : Int64))
        fun b st => decStep max_digits max_div10 max_last b st) = r
      cases r.1 <;> rfl
    rw [heq, decOut_eq_decModel]
    unfold DecSpec at hmain
    simpa only [parseDecNat, hpos, show (0 : UInt64).toNat = 0 from rfl, true_and] using hmain

/-- `parse_u64_dec` succeeds iff `s` is non-empty ASCII digits representing a `Nat < 2^64`. -/
theorem parse_u64_dec_iff (s : Array UInt8) (hsz_lt : s.size < 2 ^ 63) :
    ((parse_u64_dec s).2 = true ↔
      (0 < s.size ∧ (∀ b ∈ s.toList, isAsciiDigit b = true) ∧
       parseDecNat s.toList ≤ 18446744073709551615)) ∧
    ((parse_u64_dec s).2 = true → (parse_u64_dec s).1.toNat = parseDecNat s.toList) ∧
    ((parse_u64_dec s).2 = false → (parse_u64_dec s).1 = 0) := by
  unfold parse_u64_dec
  simp only [Id.run, pure, Pure.pure]
  exact parse_dec_bounded_iff s hsz_lt 20 1844674407370955161 5
    (by decide) (by decide) (by decide) (by decide)

/-- `parse_u32_dec` succeeds iff `s` is non-empty ASCII digits representing a `Nat ≤ 2^32 - 1`. -/
theorem parse_u32_dec_iff (s : Array UInt8) (hsz_lt : s.size < 2 ^ 63) :
    ((parse_u32_dec s).2 = true ↔
      (0 < s.size ∧ (∀ b ∈ s.toList, isAsciiDigit b = true) ∧
       parseDecNat s.toList ≤ 4294967295)) ∧
    ((parse_u32_dec s).2 = true → (parse_u32_dec s).1.toNat = parseDecNat s.toList) ∧
    ((parse_u32_dec s).2 = false → (parse_u32_dec s).1 = 0) := by
  obtain ⟨hiff, hval, hfail⟩ := parse_u64_dec_iff s hsz_lt
  unfold parse_u32_dec
  simp only [Id.run, pure, Pure.pure]
  cases hres : parse_u64_dec s with
  | mk v ok =>
      rw [hres] at hiff hval hfail
      cases ok
      · simp only [Bool.false_and, Bool.not_false, ↓reduceIte, Bool.false_eq_true, false_iff]
        exact ⟨fun ⟨hpos, hall, hle⟩ => absurd (hiff.mpr ⟨hpos, hall, by omega⟩) Bool.false_ne_true,
               by simp, by simp⟩
      · by_cases hle32 : v ≤ 4294967295
        · have hv : v.toNat = parseDecNat s.toList := hval rfl
          have hvle : v.toNat ≤ 4294967295 := hle32
          have ⟨hpos, hall, _⟩ := hiff.mp rfl
          have hcast : (Hiss.cast v : UInt32).toNat = v.toNat := by
            change (BitVec.ofInt 32 (v.toNat : Int)).toNat = v.toNat
            rw [BitVec.toNat_ofInt]; omega
          rw [if_neg (by simp [hle32])]
          refine ⟨⟨fun _ => ⟨hpos, hall, by omega⟩, fun _ => rfl⟩,
                  fun _ => by rw [hcast, hv],
                  fun h => by cases h⟩
        · have hv : v.toNat = parseDecNat s.toList := hval rfl
          have hvgt : 4294967295 < v.toNat := by
            have : ¬ (v.toNat ≤ 4294967295) := fun h => hle32 (UInt64.le_iff_toNat_le.mpr h)
            omega
          simp [hle32]; omega

/-- Empty input and bare sign inputs are always rejected by `parse_i64_dec` and `parse_i32_dec`. -/
theorem parse_signed_rejects_empty_and_bare_signs :
    parse_i64_dec #[] = .ok (0, false) ∧
    parse_i64_dec #[45] = .ok (0, false) ∧
    parse_i64_dec #[43] = .ok (0, false) ∧
    parse_i32_dec #[] = .ok (0, false) ∧
    parse_i32_dec #[45] = .ok (0, false) ∧
    parse_i32_dec #[43] = .ok (0, false) := by
  decide

/-- Exact `i64` boundary checks: `i64::MAX`, `i64::MIN` accepted; `MAX+1`, `MIN-1` rejected. -/
theorem parse_i64_dec_boundaries :
    parse_i64_dec #[57, 50, 50, 51, 51, 55, 50, 48, 51, 54, 56, 53, 52, 55, 55, 53, 56, 48, 55] =
      .ok (9223372036854775807, true) ∧
    parse_i64_dec #[57, 50, 50, 51, 51, 55, 50, 48, 51, 54, 56, 53, 52, 55, 55, 53, 56, 48, 56] =
      .ok (0, false) ∧
    parse_i64_dec #[45, 57, 50, 50, 51, 51, 55, 50, 48, 51, 54, 56, 53, 52, 55, 55, 53, 56, 48, 56] =
      .ok (-9223372036854775808, true) ∧
    parse_i64_dec #[45, 57, 50, 50, 51, 51, 55, 50, 48, 51, 54, 56, 53, 52, 55, 55, 53, 56, 48, 57] =
      .ok (0, false) := by
  decide

/-- `parse_i32_dec` succeeds with `(v, true)` iff `parse_i64_dec` succeeds with `w ∈ [-2^31, 2^31 - 1]`
and `v.toInt = w.toInt`. -/
theorem parse_i32_dec_iff_i64 (s : Array UInt8) (w : Int64) (hw : parse_i64_dec s = .ok (w, true)) :
    ((-2147483648 ≤ w.toInt ∧ w.toInt ≤ 2147483647) →
      ∃ v : Int32, parse_i32_dec s = .ok (v, true) ∧ v.toInt = w.toInt) ∧
    ((w.toInt < -2147483648 ∨ 2147483647 < w.toInt) →
      parse_i32_dec s = .ok (0, false)) := by
  unfold parse_i32_dec
  rw [hw]
  dsimp only [bind, Except.bind, pure, Except.pure]
  constructor
  · intro ⟨hlo, hhi⟩
    have hcond : (true && decide (w ≥ -2147483648) && decide (w ≤ 2147483647)) = true := by
      simp only [Bool.true_and, Bool.and_eq_true, decide_eq_true_eq]
      exact ⟨Int64.le_iff_toInt_le.mpr (by rw [show (-2147483648 : Int64).toInt = -2147483648 by decide]; exact hlo),
             Int64.le_iff_toInt_le.mpr (by rw [show (2147483647 : Int64).toInt = 2147483647 by decide]; exact hhi)⟩
    refine ⟨Hiss.cast w, by rw [hcond]; rfl, ?_⟩
    change (BitVec.ofInt 32 w.toInt).toInt = w.toInt
    rw [BitVec.toInt_ofInt]
    unfold Int.bmod
    have hm : w.toInt % (2 ^ 32 : Nat) =
        if 0 ≤ w.toInt then w.toInt else w.toInt + 2 ^ 32 := by
      split
      · exact Int.emod_eq_of_lt (by omega) (by omega)
      · have : (w.toInt + 2 ^ 32) % (2 ^ 32 : Nat) = w.toInt % (2 ^ 32 : Nat) :=
          Int.add_emod_right _ _
        rw [← this]; exact Int.emod_eq_of_lt (by omega) (by omega)
    dsimp only; rw [hm]
    by_cases hw0 : 0 ≤ w.toInt
    · rw [if_pos hw0, if_pos (by omega)]
    · rw [if_neg hw0, if_neg (by omega)]; omega
  · intro hout
    have hcond : (true && decide (w ≥ -2147483648) && decide (w ≤ 2147483647)) = false := by
      simp only [Bool.true_and, Bool.and_eq_false_iff, decide_eq_false_iff_not]
      rcases hout with hlt | hgt
      · left; intro hge
        have := Int64.le_iff_toInt_le.mp hge
        rw [show (-2147483648 : Int64).toInt = -2147483648 by decide] at this; omega
      · right; intro hle
        have := Int64.le_iff_toInt_le.mp hle
        rw [show (2147483647 : Int64).toInt = 2147483647 by decide] at this; omega
    rw [hcond]; rfl

end WingProofs.WingParseProps
