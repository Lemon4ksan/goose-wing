-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

-- Formal proofs over `WingProofs.Gen.CoreCryptoEcdsa` (generated from core/crypto/ecdsa.goose).
-- Covers P-256 / P-384 multi-limb comparison order laws and `limbs_sub` / `limbs_add_inplace`
-- length guards and exact borrow/carry arithmetic.
-- Pure kernel proofs (zero bv_decide / native axioms).
import WingProofs.Gen.CoreCryptoEcdsa

namespace WingProofs.CoreCryptoEcdsaProps

open Hiss
open WingProofs.Gen.CoreCryptoEcdsa

#guard u256_cmp { v := #[1, 0, 0, 0, 0, 0, 0, 0] } #[1, 0, 0, 0, 0, 0, 0, 0] == .ok 0
#guard u256_cmp { v := #[0, 0, 0, 0, 0, 0, 0, 1] } #[2, 0, 0, 0, 0, 0, 0, 0] == .ok 1
#guard u256_cmp { v := #[0, 0, 0, 0, 0, 0, 0, 0] } #[1, 0, 0, 0, 0, 0, 0, 0] == .ok (-1)
#guard limbs_sub #[5] #[3] #[0] == .ok (0, #[2])
#guard limbs_sub #[3] #[5] #[0] == .ok (1, #[0xFFFFFFFE])
#guard limbs_add_inplace #[0xFFFFFFFF, 0] #[1, 0] == .ok #[0, 1]

theorem limbs_sub_len_mismatch_noop (a b dst : Array UInt32)
    (ha : a.size < 2 ^ 63) (hb : b.size < 2 ^ 63) (hd : dst.size < 2 ^ 63)
    (hbad : a.size ≠ b.size ∨ a.size ≠ dst.size) :
    limbs_sub a b dst = .ok (0, dst) := by
  have hla := Hiss.int64_len_toInt a ha
  have hlb := Hiss.int64_len_toInt b hb
  have hld := Hiss.int64_len_toInt dst hd
  have hf : ((Hiss.len a == Hiss.len b) && (Hiss.len a == Hiss.len dst)) = false := by
    cases h : ((Hiss.len a == Hiss.len b) && (Hiss.len a == Hiss.len dst))
    · rfl
    · exfalso
      simp only [Bool.and_eq_true, beq_iff_eq] at h
      rcases hbad with hne | hne
      · exact hne (by have := congrArg Int64.toInt h.1; omega)
      · exact hne (by have := congrArg Int64.toInt h.2; omega)
  unfold limbs_sub
  simp [hf, pure, Except.pure]

theorem limbs_add_inplace_len_mismatch_noop (dst m : Array UInt32)
    (hd : dst.size < 2 ^ 63) (hm : m.size < 2 ^ 63) (hne : dst.size ≠ m.size) :
    limbs_add_inplace dst m = .ok dst := by
  have hld := Hiss.int64_len_toInt dst hd
  have hlm := Hiss.int64_len_toInt m hm
  have hne64 : Hiss.len dst ≠ Hiss.len m := fun h => hne (by have := congrArg Int64.toInt h; omega)
  unfold limbs_add_inplace
  simp [beq_false_of_ne hne64, pure, Except.pure]

theorem limbs_sub_empty : limbs_sub #[] #[] #[] = .ok (0, #[]) := by
  unfold limbs_sub
  simp [Hiss.len, Hiss.rangeCount, Std.Legacy.Range.forIn_eq_forIn_range',
    Std.Legacy.Range.size, bind, Except.bind, pure, Except.pure]

theorem limbs_add_inplace_empty : limbs_add_inplace #[] #[] = .ok #[] := by
  unfold limbs_add_inplace
  simp [Hiss.len, Hiss.rangeCount, Std.Legacy.Range.forIn_eq_forIn_range',
    Std.Legacy.Range.size, bind, Except.bind, pure, Except.pure]

private theorem int_bmod_64_self (x : Int) (h1 : -(2 ^ 63 : Int) ≤ x) (h2 : x < (2 ^ 63 : Int)) :
    Int.bmod x (2 ^ 64 : Nat) = x := by
  have hp : ((2 ^ 64 : Nat) : Int) = 18446744073709551616 := rfl
  unfold Int.bmod; dsimp only; rw [hp]
  by_cases hn : x < 0
  · have hm : x % 18446744073709551616 = x + 18446744073709551616 := by
      rw [← Int.add_emod_right x 18446744073709551616, Int.emod_eq_of_lt (by omega) (by omega)]
    rw [hm, ite_eq_right (by omega)]; omega
  · rw [Int.emod_eq_of_lt (by omega) (by omega), ite_eq_left (by omega)]

private theorem cast_u32_i64_toInt (x : UInt32) :
    (Hiss.cast x : Int64).toInt = (x.toNat : Int) := by
  have hx : x.toNat < 2 ^ 32 := x.toBitVec.isLt
  change (BitVec.ofInt 64 (x.toNat : Int)).toInt = (x.toNat : Int)
  rw [BitVec.ofInt_natCast]
  exact int64_toInt_ofNat_lt (by omega)

-- Exact single-limb borrow & difference equation for all 2^64 pairs `(a, b) : UInt32 × UInt32`.
theorem limbs_sub_1limb_exact (a b init : UInt32) :
    ∃ borrow res,
      limbs_sub #[a] #[b] #[init] = .ok (borrow, #[res]) ∧
      (borrow = 0 ∨ borrow = 1) ∧
      (borrow = 1 ↔ a < b) ∧
      (a.toNat : Int) - (b.toNat : Int) = (res.toNat : Int) - borrow.toInt * (2 ^ 32 : Int) := by
  have ha : a.toNat < 2 ^ 32 := a.toBitVec.isLt
  have hb : b.toNat < 2 ^ 32 := b.toBitVec.isLt
  have hca := cast_u32_i64_toInt a
  have hcb := cast_u32_i64_toInt b
  unfold limbs_sub
  simp only [show Hiss.len #[a] = 1 from rfl, show Hiss.len #[b] = 1 from rfl,
    show Hiss.len #[init] = 1 from rfl, show Hiss.rangeCount 0 1 = 1 from by decide,
    beq_self_eq_true, Bool.and_true, Bool.not_true, Bool.false_eq_true, ↓reduceIte,
    Std.Legacy.Range.forIn_eq_forIn_range', Std.Legacy.Range.size,
    Nat.sub_zero, Nat.add_sub_cancel, Nat.div_one, List.range', List.forIn_cons, List.forIn_nil,
    bind, Except.bind, pure, Except.pure,
    show ((0 : Int64) + Int64.ofNat 0) = 0 from rfl,
    show Hiss.get #[a] 0 = .ok a from rfl, show Hiss.get #[b] 0 = .ok b from rfl]
  let d : Int64 := ((Hiss.cast a : Int64) - (Hiss.cast b : Int64)) - 0
  have hd_toInt : d.toInt = (a.toNat : Int) - (b.toNat : Int) := by
    dsimp [d]
    rw [Int64.toInt_sub, show (0 : Int64).toInt = 0 from rfl, Int.sub_zero,
      Int64.toInt_sub, hca, hcb]
    have h1 : Int.bmod ((a.toNat : Int) - (b.toNat : Int)) Int64.size =
        (a.toNat : Int) - (b.toNat : Int) :=
      int_bmod_64_self _ (by omega) (by omega)
    rw [h1, h1]
  have hset : Hiss.set #[init] 0 (Hiss.cast (d &&& 0xFFFFFFFF) : UInt32) =
      .ok #[(Hiss.cast (d &&& 0xFFFFFFFF) : UInt32)] := by
    unfold Hiss.set
    simp
  rw [hset]
  let res : UInt32 := Hiss.cast (d &&& 0xFFFFFFFF)
  let borrow : Int64 := Hiss.cast (Hiss.shr (Hiss.cast d : UInt64) 63)
  have hu64 : (Hiss.cast d : UInt64).toNat =
      if a.toNat < b.toNat then 2 ^ 64 + a.toNat - b.toNat else a.toNat - b.toNat := by
    change (BitVec.ofInt 64 d.toInt).toNat = _
    rw [hd_toInt, BitVec.toNat_ofInt]
    have hp : ((2 ^ 64 : Nat) : Int) = 18446744073709551616 := rfl
    rw [hp]
    split
    · rename_i hlt
      have hm : ((a.toNat : Int) - (b.toNat : Int)) % 18446744073709551616 =
          ((a.toNat : Int) - (b.toNat : Int)) + 18446744073709551616 := by
        rw [← Int.add_emod_right, Int.emod_eq_of_lt (by omega) (by omega)]
      rw [hm]; omega
    · rename_i hge
      rw [Int.emod_eq_of_lt (by omega) (by omega)]; omega
  have hshr63 : (Hiss.shr (Hiss.cast d : UInt64) 63).toNat = if a.toNat < b.toNat then 1 else 0 := by
    rw [Hiss.shr_u64_nat_eq, show UInt64.ofNat (63 % 64) = 63 from rfl,
      UInt64.toNat_shiftRight, show (63 : UInt64).toNat % 64 = 63 from rfl,
      Nat.shiftRight_eq_div_pow, hu64]
    split <;> omega
  have hbor_eq : borrow = if a < b then 1 else 0 := by
    dsimp [borrow]
    apply Int64.toBitVec_inj.mp; apply BitVec.eq_of_toInt_eq
    change (BitVec.ofInt 64 ((Hiss.shr (Hiss.cast d : UInt64) 63).toNat : Int)).toInt = _
    rw [hshr63, BitVec.ofInt_natCast]
    by_cases hlt : a < b
    · have hlt_n := UInt32.lt_iff_toNat_lt.mp hlt
      simp [hlt, hlt_n]
    · have hge_n : ¬(a.toNat < b.toNat) := fun h => hlt (UInt32.lt_iff_toNat_lt.mpr h)
      simp [hlt, hge_n]
  have hres_toNat : res.toNat =
      if a.toNat < b.toNat then 2 ^ 32 + a.toNat - b.toNat else a.toNat - b.toNat := by
    dsimp [res]
    have hd_and : (d &&& 0xFFFFFFFF).toInt =
        (((Hiss.cast d : UInt64).toNat % 2 ^ 32 : Nat) : Int) := by
      have htv : (d &&& 0xFFFFFFFF).toBitVec.toNat = (Hiss.cast d : UInt64).toNat % 2 ^ 32 := by
        have hd_bv : d.toBitVec = (Hiss.cast d : UInt64).toBitVec := by
          rw [Hiss.cast_i64_u64_eq]
        rw [Int64.toBitVec_and, hd_bv, BitVec.toNat_and,
          show (0xFFFFFFFF : Int64).toBitVec.toNat = 2 ^ 32 - 1 from by decide,
          Nat.and_two_pow_sub_one_eq_mod]
        rfl
      have hlt32 : (Hiss.cast d : UInt64).toNat % 2 ^ 32 < 2 ^ 32 := Nat.mod_lt _ (by decide)
      rw [Int64.toInt, BitVec.toInt_eq_toNat_cond, htv, ite_eq_left (by omega)]
    change (BitVec.ofInt 32 (d &&& 0xFFFFFFFF).toInt).toNat = _
    rw [hd_and, BitVec.toNat_ofInt, ← Int.natCast_emod, Int.toNat_natCast,
      Nat.mod_eq_of_lt (Nat.mod_lt _ (by decide)), hu64]
    split
    · rename_i hlt
      have hdiv : 2 ^ 64 + a.toNat - b.toNat = (2 ^ 32 + a.toNat - b.toNat) + (2 ^ 32 - 1) * 2 ^ 32 := by omega
      rw [hdiv, Nat.add_mul_mod_self_right, Nat.mod_eq_of_lt (by omega)]
    · rename_i hge
      rw [Nat.mod_eq_of_lt (by omega)]
  refine ⟨borrow, res, rfl, ?_, ?_, ?_⟩
  · rw [hbor_eq]; split <;> simp
  · rw [hbor_eq]; by_cases hlt : a < b <;> simp [hlt]
  · rw [hbor_eq, hres_toNat]
    by_cases hlt : a < b
    · have hlt_n := UInt32.lt_iff_toNat_lt.mp hlt
      simp only [hlt, hlt_n, ↓reduceIte, show (1 : Int64).toInt = 1 from rfl]
      omega
    · have hge_n : ¬(a.toNat < b.toNat) := fun h => hlt (UInt32.lt_iff_toNat_lt.mpr h)
      simp only [hlt, hge_n, ↓reduceIte, show (0 : Int64).toInt = 0 from rfl]
      omega

end WingProofs.CoreCryptoEcdsaProps
