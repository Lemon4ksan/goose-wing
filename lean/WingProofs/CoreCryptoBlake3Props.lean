-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

import WingProofs.Gen.CoreCryptoBlake3

/-!
Pure-kernel formal proofs for `core/crypto/blake3.goose` (`WingProofs.Gen.CoreCryptoBlake3`).

Proves BLAKE3 specification invariants:
- `BLAKE3_IV` equals the exact 8 SHA-256 initial vector words.
- `blake3_permute` is total on any 16-word message block and produces the exact BLAKE3 permutation
  `[2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8]`.
- `blake3_permute` has algebraic order 8 (two disjoint 8-cycles): iterating `blake3_permute` 8
  times recovers the exact original 16-word message block.
- `blake3_first_8` extracts the first 8 words of any `≥ 8`-word compression output.
- `blake3_parent_output` concatenates `left_cv[0..7] ++ right_cv[0..7]` with `counter = 0`,
  `block_len = 64`, and the `BLAKE3_PARENT` flag set.
- `blake3_chunk_start_flag` returns `BLAKE3_CHUNK_START` iff `blocks_compressed = 0`.
- `blake3_hasher_new` initializes `BLAKE3_IV`, zero flags, zero stack depth, and zero chunk length.
-/

namespace WingProofs.CoreCryptoBlake3Props

open Hiss
open WingProofs.Gen.CoreCryptoBlake3

private theorem except_bind_ok {ε α β : Type} (a : α) (f : α → Except ε β) :
    Except.bind (Except.ok a) f = f a := rfl

private theorem forIn_range_eq (n : Nat) (init : Array UInt32)
    (f : Nat → Array UInt32 → Res (ForInStep (Array UInt32))) :
    forIn (m := Res) [0 : n] init f = forIn (m := Res) (List.range' 0 n) init f := by
  simp

private theorem set_of_bounds_u32 (a : Array UInt32) (i : Int64) (v : UInt32)
    (h1 : 0 ≤ i.toInt) (h2 : i.toInt.toNat < a.size) :
    Hiss.set a i v = .ok (a.set i.toInt.toNat v) := by
  unfold Hiss.set
  rw [dite_eq_left h1, dite_eq_left h2]

private theorem i64_zero_add_ofNat_small (n : Nat) (hn : n < 2 ^ 63) :
    ((0 : Int64) + Int64.ofNat n).toInt = (n : Int) := by
  rw [Int64.zero_add]
  change (BitVec.ofNat 64 n).toInt = (n : Int)
  rw [BitVec.toInt_eq_toNat_cond]
  simp only [BitVec.toNat_ofNat, Nat.mod_eq_of_lt (by omega : n < 2 ^ 64)]
  split <;> omega

private theorem i64_eight_add_ofNat_small (n : Nat) (hn : n < 8) :
    ((8 : Int64) + ((0 : Int64) + Int64.ofNat n)).toInt = ((8 + n : Nat) : Int) := by
  rw [Int64.zero_add, Int64.toInt_add]
  have h8 : (8 : Int64).toInt = 8 := rfl
  have hn_i : (Int64.ofNat n).toInt = (n : Int) := by
    have := i64_zero_add_ofNat_small n (by omega); rwa [Int64.zero_add] at this
  change ((8 : Int64).toInt + (Int64.ofNat n).toInt).bmod (2 ^ 64) = _
  rw [h8, hn_i, Int.bmod_eq_of_le (by omega) (by omega)]; omega

private theorem forIn_copy_range (src dst : Array UInt32) (k : Nat)
    (hk_src : k ≤ src.size) (hk_dst : k ≤ dst.size) (hk63 : k < 2 ^ 63) :
    ∀ n : Nat, n ≤ k →
      (forIn (m := Res) (List.range' n (k - n)) dst fun _h0 m =>
        Except.bind (Hiss.get src ((0 : Int64) + Int64.ofNat _h0)) fun v =>
          Except.bind (Hiss.set m ((0 : Int64) + Int64.ofNat _h0) v) fun m' =>
            Except.ok (ForInStep.yield m')) =
      .ok (Array.ofFn (n := dst.size) fun j =>
        if hj : n ≤ j.val ∧ j.val < k then src[j.val]'(by omega) else dst[j.val]) := by
  intro n hn
  induction hrem : k - n generalizing n dst with
  | zero =>
    have hnk : n = k := by omega
    subst hnk
    simp only [List.range', List.forIn_nil, pure, Except.pure]
    congr 1
    apply Array.ext
    · simp
    · intro j hj1 hj2
      simp only [Array.getElem_ofFn]
      have hno : ¬(n ≤ j ∧ j < n) := by omega
      simp [hno]
  | succ rem ih =>
    have hlt : n < k := by omega
    rw [List.range'_succ, List.forIn_cons]
    have hi : ((0 : Int64) + Int64.ofNat n).toInt = (n : Int) := i64_zero_add_ofNat_small n (by omega)
    have hnat : ((0 : Int64) + Int64.ofNat n).toInt.toNat = n := by omega
    have hget : Hiss.get src ((0 : Int64) + Int64.ofNat n) = .ok (src[n]'(by omega)) := by
      rw [Hiss.get_of_bounds src _ (by omega) (by omega)]
      exact congrArg Except.ok (by simp only [hnat])
    have hset : Hiss.set dst ((0 : Int64) + Int64.ofNat n) (src[n]'(by omega)) =
        .ok (dst.set n (src[n]'(by omega)) (by omega)) := by
      rw [set_of_bounds_u32 dst _ _ (by omega) (by omega)]
      congr 1; simp only [hnat]
    dsimp only [bind]
    rw [hget, except_bind_ok, hset, except_bind_ok, except_bind_ok]
    dsimp only
    have hdst' : k ≤ (dst.set n (src[n]'(by omega)) (by omega)).size := by simp [hk_dst]
    rw [ih (dst.set n (src[n]'(by omega)) (by omega)) hdst' (n + 1) (by omega) (by omega)]
    apply congrArg Except.ok
    apply Array.ext
    · simp
    · intro j hj1 hj2
      simp only [Array.getElem_ofFn] at hj1 ⊢
      by_cases hjn : j = n
      · subst hjn
        have h2 : j ≤ j ∧ j < k := ⟨Nat.le_refl _, hlt⟩
        simp [h2]
      · by_cases hrange : n + 1 ≤ j ∧ j < k
        · have h2 : n ≤ j ∧ j < k := ⟨by omega, hrange.2⟩
          simp [hrange, h2]
        · have h2 : ¬(n ≤ j ∧ j < k) := by omega
          have hj_dst : j < dst.size := by simp at hj2; exact hj2
          simp only [hrange, h2, ↓reduceDIte]
          exact Array.getElem_set_ne (by omega) hj_dst (Ne.symm hjn)

private theorem forIn_copy_pair_8 (lcv rcv dst : Array UInt32)
    (hl : 8 ≤ lcv.size) (hr : 8 ≤ rcv.size) (hd : dst.size = 16) :
    ∀ n : Nat, n ≤ 8 →
      (forIn (m := Res) (List.range' n (8 - n)) dst fun _h0 w =>
        Except.bind (Hiss.get lcv ((0 : Int64) + Int64.ofNat _h0)) fun vl =>
          Except.bind (Hiss.set w ((0 : Int64) + Int64.ofNat _h0) vl) fun w1 =>
            Except.bind (Hiss.get rcv ((0 : Int64) + Int64.ofNat _h0)) fun vr =>
              Except.bind (Hiss.set w1 ((8 : Int64) + ((0 : Int64) + Int64.ofNat _h0)) vr) fun w2 =>
                Except.ok (ForInStep.yield w2)) =
      .ok (Array.ofFn (n := 16) fun j =>
        if h1 : n ≤ j.val ∧ j.val < 8 then lcv[j.val]'(by omega)
        else if h2 : 8 + n ≤ j.val ∧ j.val < 16 then rcv[j.val - 8]'(by omega)
        else dst[j.val]'(by omega)) := by
  intro n hn
  induction hrem : 8 - n generalizing n dst with
  | zero =>
    have hnk : n = 8 := by omega
    subst hnk
    simp only [List.range', List.forIn_nil, pure, Except.pure]
    congr 1
    apply Array.ext
    · simp [hd]
    · intro j hj1 hj2
      simp only [Array.getElem_ofFn]
      have h1 : ¬(8 ≤ j ∧ j < 8) := by omega
      have h2 : ¬(8 + 8 ≤ j ∧ j < 16) := by omega
      simp [h1, h2]
  | succ rem ih =>
    have hlt : n < 8 := by omega
    rw [List.range'_succ, List.forIn_cons]
    have hi : ((0 : Int64) + Int64.ofNat n).toInt = (n : Int) := i64_zero_add_ofNat_small n (by omega)
    have hnat : ((0 : Int64) + Int64.ofNat n).toInt.toNat = n := by omega
    have hi8 : ((8 : Int64) + ((0 : Int64) + Int64.ofNat n)).toInt = ((8 + n : Nat) : Int) :=
      i64_eight_add_ofNat_small n hlt
    have hnat8 : ((8 : Int64) + ((0 : Int64) + Int64.ofNat n)).toInt.toNat = 8 + n := by omega
    have hgl : Hiss.get lcv ((0 : Int64) + Int64.ofNat n) = .ok (lcv[n]'(by omega)) := by
      rw [Hiss.get_of_bounds lcv _ (by omega) (by omega)]
      exact congrArg Except.ok (by simp only [hnat])
    have hs1 : Hiss.set dst ((0 : Int64) + Int64.ofNat n) (lcv[n]'(by omega)) =
        .ok (dst.set n (lcv[n]'(by omega)) (by omega)) := by
      rw [set_of_bounds_u32 dst _ _ (by omega) (by omega)]
      congr 1; simp only [hnat]
    have hw1_sz : (dst.set n (lcv[n]'(by omega)) (by omega)).size = 16 := by simp [hd]
    have hgr : Hiss.get rcv ((0 : Int64) + Int64.ofNat n) = .ok (rcv[n]'(by omega)) := by
      rw [Hiss.get_of_bounds rcv _ (by omega) (by omega)]
      exact congrArg Except.ok (by simp only [hnat])
    have hs2 : Hiss.set (dst.set n (lcv[n]'(by omega)) (by omega))
        ((8 : Int64) + ((0 : Int64) + Int64.ofNat n)) (rcv[n]'(by omega)) =
        .ok ((dst.set n (lcv[n]'(by omega)) (by omega)).set (8 + n) (rcv[n]'(by omega)) (by omega)) := by
      rw [set_of_bounds_u32 _ _ _ (by omega) (by omega)]
      congr 1; simp only [hnat8]
    dsimp only [bind]
    rw [hgl, except_bind_ok, hs1, except_bind_ok, hgr, except_bind_ok, hs2, except_bind_ok, except_bind_ok]
    dsimp only
    have hw2_sz : ((dst.set n (lcv[n]'(by omega)) (by omega)).set (8 + n) (rcv[n]'(by omega)) (by omega)).size = 16 := by
      simp [hw1_sz]
    rw [ih _ hw2_sz (n + 1) (by omega) (by omega)]
    apply congrArg Except.ok
    apply Array.ext
    · simp
    · intro j hj1 hj2
      simp only [Array.getElem_ofFn] at hj1 ⊢
      have hj16 : j < 16 := by simp at hj2; exact hj2
      by_cases hjn : j = n
      · subst hjn
        have ha : ¬(j + 1 ≤ j ∧ j < 8) := by omega
        have hb : ¬(8 + (j + 1) ≤ j ∧ j < 16) := by omega
        have hc : j ≤ j ∧ j < 8 := ⟨Nat.le_refl _, hlt⟩
        rw [dite_eq_right ha, dite_eq_right hb, dite_eq_left hc,
            Array.getElem_set_ne (by omega) (by omega) (by omega), Array.getElem_set_self]
      · by_cases hjn8 : j = 8 + n
        · subst hjn8
          have ha : ¬(n + 1 ≤ 8 + n ∧ 8 + n < 8) := by omega
          have hb : ¬(8 + (n + 1) ≤ 8 + n ∧ 8 + n < 16) := by omega
          have hc : ¬(n ≤ 8 + n ∧ 8 + n < 8) := by omega
          have hd' : 8 + n ≤ 8 + n ∧ 8 + n < 16 := ⟨Nat.le_refl _, by omega⟩
          rw [dite_eq_right ha, dite_eq_right hb, dite_eq_right hc, dite_eq_left hd', Array.getElem_set_self]
          simp only [Nat.add_sub_cancel_left]
        · by_cases hr1 : n + 1 ≤ j ∧ j < 8
          · rw [dite_eq_left hr1, dite_eq_left ⟨by omega, hr1.2⟩]
          · by_cases hr2 : 8 + (n + 1) ≤ j ∧ j < 16
            · have hc : ¬(n ≤ j ∧ j < 8) := by omega
              have hd' : 8 + n ≤ j ∧ j < 16 := ⟨by omega, hr2.2⟩
              rw [dite_eq_right hr1, dite_eq_left hr2, dite_eq_right hc, dite_eq_left hd']
            · have hc : ¬(n ≤ j ∧ j < 8) := by omega
              have hd' : ¬(8 + n ≤ j ∧ j < 16) := by omega
              rw [dite_eq_right hr1, dite_eq_right hr2, dite_eq_right hc, dite_eq_right hd',
                  Array.getElem_set_ne (by omega) (by omega) (Ne.symm hjn8),
                  Array.getElem_set_ne (by omega) (by omega) (Ne.symm hjn)]

-- `BLAKE3_IV` has length 8 and matches the BLAKE3 / SHA-256 specification constants.
theorem blake3_iv_spec :
    BLAKE3_IV.size = 8 ∧
    BLAKE3_IV = #[0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
                  0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19] :=
  ⟨rfl, rfl⟩

-- Exact closed-form action of `blake3_permute` on any 16-word message schedule block.
theorem blake3_permute_exact (m : Array UInt32) (hsz : m.size = 16) :
    blake3_permute m =
      .ok #[m[2], m[6], m[3], m[10], m[7], m[0], m[4], m[13],
            m[1], m[11], m[12], m[5], m[9], m[14], m[15], m[8]] := by
  unfold blake3_permute
  have hg : ∀ (i : Int64) (k : Nat) (h1 : 0 ≤ i.toInt) (hk : k < 16) (heq : i.toInt.toNat = k),
      Hiss.get m i = .ok (m[k]'(by omega)) := by
    intro i k h1 hk heq
    rw [Hiss.get_of_bounds m i h1 (by omega)]
    exact congrArg Except.ok (by simp only [heq])
  dsimp only [bind, pure, Except.pure]
  rw [hg 2 2 (by decide) (by decide) (by decide), except_bind_ok,
      hg 6 6 (by decide) (by decide) (by decide), except_bind_ok,
      hg 3 3 (by decide) (by decide) (by decide), except_bind_ok,
      hg 10 10 (by decide) (by decide) (by decide), except_bind_ok,
      hg 7 7 (by decide) (by decide) (by decide), except_bind_ok,
      hg 0 0 (by decide) (by decide) (by decide), except_bind_ok,
      hg 4 4 (by decide) (by decide) (by decide), except_bind_ok,
      hg 13 13 (by decide) (by decide) (by decide), except_bind_ok,
      hg 1 1 (by decide) (by decide) (by decide), except_bind_ok,
      hg 11 11 (by decide) (by decide) (by decide), except_bind_ok,
      hg 12 12 (by decide) (by decide) (by decide), except_bind_ok,
      hg 5 5 (by decide) (by decide) (by decide), except_bind_ok,
      hg 9 9 (by decide) (by decide) (by decide), except_bind_ok,
      hg 14 14 (by decide) (by decide) (by decide), except_bind_ok,
      hg 15 15 (by decide) (by decide) (by decide), except_bind_ok,
      hg 8 8 (by decide) (by decide) (by decide), except_bind_ok]
  have hrc : Hiss.rangeCount 0 16 = 16 := by decide
  rw [hrc, forIn_range_eq]
  let p : Array UInt32 := #[m[2], m[6], m[3], m[10], m[7], m[0], m[4], m[13],
                            m[1], m[11], m[12], m[5], m[9], m[14], m[15], m[8]]
  have hcopy := forIn_copy_range p m 16 (by simp [p]) (by omega) (by decide) 0 (Nat.zero_le _)
  simp only [Nat.sub_zero] at hcopy
  rw [hcopy, except_bind_ok]
  apply congrArg Except.ok
  apply Array.ext
  · simp [p, hsz]
  · intro j hj1 hj2
    simp only [Array.getElem_ofFn, Nat.zero_le, true_and]
    have hj16 : j < 16 := by simp at hj2; exact hj2
    simp [hj16, p]

-- Corollary for explicit 16-word literal message schedules.
theorem blake3_permute_exact_16 (m0 m1 m2 m3 m4 m5 m6 m7 m8 m9 m10 m11 m12 m13 m14 m15 : UInt32) :
    blake3_permute #[m0, m1, m2, m3, m4, m5, m6, m7, m8, m9, m10, m11, m12, m13, m14, m15] =
      .ok #[m2, m6, m3, m10, m7, m0, m4, m13, m1, m11, m12, m5, m9, m14, m15, m8] :=
  blake3_permute_exact #[m0, m1, m2, m3, m4, m5, m6, m7, m8, m9, m10, m11, m12, m13, m14, m15] rfl

-- Algebraic order-8 theorem: `blake3_permute` decomposes into two disjoint 8-cycles
-- `(0 2 3 10 12 9 11 5)` and `(1 6 4 7 13 14 15 8)`, so 8 applications equal the identity.
theorem blake3_permute_order_8 (m0 m1 m2 m3 m4 m5 m6 m7 m8 m9 m10 m11 m12 m13 m14 m15 : UInt32) :
    (do
      let a1 ← blake3_permute #[m0, m1, m2, m3, m4, m5, m6, m7, m8, m9, m10, m11, m12, m13, m14, m15]
      let a2 ← blake3_permute a1
      let a3 ← blake3_permute a2
      let a4 ← blake3_permute a3
      let a5 ← blake3_permute a4
      let a6 ← blake3_permute a5
      let a7 ← blake3_permute a6
      blake3_permute a7) =
    .ok #[m0, m1, m2, m3, m4, m5, m6, m7, m8, m9, m10, m11, m12, m13, m14, m15] := by
  dsimp only [bind]
  rw [blake3_permute_exact_16, except_bind_ok]
  rw [blake3_permute_exact_16, except_bind_ok]
  rw [blake3_permute_exact_16, except_bind_ok]
  rw [blake3_permute_exact_16, except_bind_ok]
  rw [blake3_permute_exact_16, except_bind_ok]
  rw [blake3_permute_exact_16, except_bind_ok]
  rw [blake3_permute_exact_16, except_bind_ok]
  exact blake3_permute_exact_16 _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _

-- `blake3_first_8` extracts the first 8 words of any `≥ 8`-word compression output.
theorem blake3_first_8_exact (out : Array UInt32) (hge : 8 ≤ out.size) :
    blake3_first_8 out =
      .ok #[out[0], out[1], out[2], out[3], out[4], out[5], out[6], out[7]] := by
  unfold blake3_first_8
  dsimp only [bind, pure, Except.pure]
  have hrc : Hiss.rangeCount 0 8 = 8 := by decide
  rw [hrc, forIn_range_eq]
  have hcopy := forIn_copy_range out (Array.replicate 8 (0 : UInt32)) 8 hge (by simp) (by decide) 0 (by decide)
  simp only [Nat.sub_zero] at hcopy
  rw [hcopy, except_bind_ok]
  apply congrArg Except.ok
  apply Array.ext
  · simp
  · intro j hj1 hj2
    simp only [Array.getElem_ofFn, Nat.zero_le, true_and]
    have hj8 : j < 8 := by simp at hj2; exact hj2
    simp only [hj8, ↓reduceDIte]
    match j, hj8 with
    | 0, _ => rfl
    | 1, _ => rfl
    | 2, _ => rfl
    | 3, _ => rfl
    | 4, _ => rfl
    | 5, _ => rfl
    | 6, _ => rfl
    | 7, _ => rfl

-- `blake3_parent_output` concatenates `left_cv[0..7] ++ right_cv[0..7]` with `counter = 0`,
-- `block_len = 64`, and `flags = BLAKE3_PARENT ||| flags`.
theorem blake3_parent_output_exact (left_cv right_cv key_words : Array UInt32) (flags : UInt32)
    (hl : 8 ≤ left_cv.size) (hr : 8 ≤ right_cv.size) :
    blake3_parent_output left_cv right_cv key_words flags = .ok {
      input_cv := key_words
      block_words := #[left_cv[0], left_cv[1], left_cv[2], left_cv[3],
                       left_cv[4], left_cv[5], left_cv[6], left_cv[7],
                       right_cv[0], right_cv[1], right_cv[2], right_cv[3],
                       right_cv[4], right_cv[5], right_cv[6], right_cv[7]]
      counter := 0
      block_len := 64
      flags := BLAKE3_PARENT ||| flags
    } := by
  unfold blake3_parent_output
  dsimp only [bind, pure, Except.pure]
  have hrc : Hiss.rangeCount 0 8 = 8 := by decide
  rw [hrc, forIn_range_eq]
  have hcopy := forIn_copy_pair_8 left_cv right_cv (Array.replicate 16 (0 : UInt32)) hl hr (by simp) 0 (by decide)
  simp only [Nat.sub_zero] at hcopy
  rw [hcopy, except_bind_ok]
  have hbl : (Hiss.cast BLAKE3_BLOCK_LEN : UInt32) = 64 := by decide
  rw [hbl]
  apply congrArg Except.ok
  apply congrArg (fun bw =>
    ({ input_cv := key_words, block_words := bw, counter := 0,
       block_len := 64, flags := BLAKE3_PARENT ||| flags } : Blake3Output))
  apply Array.ext
  · simp
  · intro j hj1 hj2
    simp only [Array.getElem_ofFn]
    have hj16 : j < 16 := by simp at hj2; exact hj2
    rcases (show j = 0 ∨ j = 1 ∨ j = 2 ∨ j = 3 ∨ j = 4 ∨ j = 5 ∨ j = 6 ∨ j = 7 ∨
                 j = 8 ∨ j = 9 ∨ j = 10 ∨ j = 11 ∨ j = 12 ∨ j = 13 ∨ j = 14 ∨ j = 15 by omega) with
      rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl |
      rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl
    · rw [dite_eq_left (by decide)]; rfl
    · rw [dite_eq_left (by decide)]; rfl
    · rw [dite_eq_left (by decide)]; rfl
    · rw [dite_eq_left (by decide)]; rfl
    · rw [dite_eq_left (by decide)]; rfl
    · rw [dite_eq_left (by decide)]; rfl
    · rw [dite_eq_left (by decide)]; rfl
    · rw [dite_eq_left (by decide)]; rfl
    · rw [dite_eq_right (by decide), dite_eq_left (by decide)]; rfl
    · rw [dite_eq_right (by decide), dite_eq_left (by decide)]; rfl
    · rw [dite_eq_right (by decide), dite_eq_left (by decide)]; rfl
    · rw [dite_eq_right (by decide), dite_eq_left (by decide)]; rfl
    · rw [dite_eq_right (by decide), dite_eq_left (by decide)]; rfl
    · rw [dite_eq_right (by decide), dite_eq_left (by decide)]; rfl
    · rw [dite_eq_right (by decide), dite_eq_left (by decide)]; rfl
    · rw [dite_eq_right (by decide), dite_eq_left (by decide)]; rfl

-- `BLAKE3_PARENT` bit is always preserved in `blake3_parent_output` flags.
theorem blake3_parent_flag_always_set (flags : UInt32) :
    ((BLAKE3_PARENT ||| flags) &&& BLAKE3_PARENT) = BLAKE3_PARENT := by
  apply UInt32.eq_of_toBitVec_eq; apply BitVec.eq_of_getLsbD_eq; intro i _
  simp only [UInt32.toBitVec_and, UInt32.toBitVec_or, BitVec.getLsbD_and, BitVec.getLsbD_or]
  cases BLAKE3_PARENT.toBitVec.getLsbD i <;> simp

-- `blake3_chunk_start_flag` returns `BLAKE3_CHUNK_START` iff `blocks_compressed = 0`.
theorem blake3_chunk_start_flag_iff (blocks : Int64) :
    (blake3_chunk_start_flag blocks = BLAKE3_CHUNK_START ↔ blocks = 0) ∧
    (blake3_chunk_start_flag blocks = 0 ↔ blocks ≠ 0) := by
  unfold blake3_chunk_start_flag BLAKE3_CHUNK_START
  dsimp only [Id.run, pure, Pure.pure]
  by_cases h0 : blocks = 0
  · subst h0; decide
  · simp only [beq_false_of_ne h0, Bool.false_eq_true, ↓reduceIte]
    exact ⟨⟨(fun h => nomatch h), fun h => absurd h h0⟩, ⟨fun _ => h0, fun _ => trivial⟩⟩

-- Fresh `blake3_hasher_new` starts at IV, zero flags, zero stack depth, and zero chunk length.
theorem blake3_hasher_new_initial_state :
    blake3_hasher_new.key_words = BLAKE3_IV ∧
    blake3_hasher_new.chunk.cv = BLAKE3_IV ∧
    blake3_hasher_new.flags = 0 ∧
    blake3_hasher_new.cv_stack_len = 0 ∧
    blake3_chunk_len blake3_hasher_new.chunk = 0 :=
  ⟨rfl, rfl, rfl, rfl, rfl⟩

#guard blake3_chunk_start_flag 0 == 1
#guard blake3_chunk_start_flag 1 == 0
#guard blake3_chunk_len (blake3_new_chunk_state BLAKE3_IV 0 0) == 0

end WingProofs.CoreCryptoBlake3Props
