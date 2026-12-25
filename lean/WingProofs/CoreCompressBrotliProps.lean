-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

-- Formal proofs over `WingProofs.Gen.CoreCompressBrotli` (generated from core/compress/brotli.goose).
-- Covers RFC 7932 bit-reversal involution, insert/copy command decoding bounds, literal context
-- range [0, 63], and 4-slot distance ring shifting.
-- Pure kernel proofs (zero bv_decide / native axioms).
import WingProofs.Gen.CoreCompressBrotli

namespace WingProofs.CoreCompressBrotliProps

open Hiss
open WingProofs.Gen.CoreCompressBrotli

#guard bit_reverse_8 0xB4 8 == .ok 0x2D
#guard bit_reverse_8 0x2D 8 == .ok 0xB4
#guard decode_cmd_code 0 == .ok (0, 0, true)
#guard decode_cmd_code 703 == .ok (23, 23, false)
#guard decode_cmd_code 704 == .ok (0, 0, false)
#guard push_brotli_dist_ring #[4, 11, 15, 16] 42 == .ok #[42, 4, 11, 15]

private theorem u8_forall_fin (p : UInt8 → Bool)
    (h : ∀ hi : Fin 16, ∀ lo : Fin 16, p (UInt8.ofNat (hi.val * 16 + lo.val)) = true)
    (b : UInt8) : p b = true := by
  have hlt : b.toNat < 256 := b.toBitVec.isLt
  have hb : UInt8.ofNat ((b.toNat / 16) * 16 + b.toNat % 16) = b := by
    apply UInt8.eq_of_toBitVec_eq; apply BitVec.eq_of_toNat_eq
    change ((b.toNat / 16) * 16 + b.toNat % 16) % 256 = b.toNat
    rw [show (b.toNat / 16) * 16 + b.toNat % 16 = b.toNat by omega, Nat.mod_eq_of_lt hlt]
  rw [← hb]; exact h ⟨b.toNat / 16, by omega⟩ ⟨b.toNat % 16, by omega⟩

-- `BROTLI_REV8` is a true 8-bit bit-reversal involution across all 256 bytes.
set_option maxRecDepth 4096 in
theorem brotli_rev8_involution (b : UInt8) :
    (do
      let r1 ← bit_reverse_8 (Hiss.cast b : UInt32) 8
      bit_reverse_8 r1 8) = .ok (Hiss.cast b : UInt32) := by
  have h := u8_forall_fin (fun x =>
    decide ((do
      let r1 ← bit_reverse_8 (Hiss.cast x : UInt32) 8
      bit_reverse_8 r1 8) = .ok (Hiss.cast x : UInt32))) (by decide) b
  exact decide_eq_true_eq.mp h

-- For every code width `len ∈ 1..8` and every `len`-bit symbol `v < 2^len`, `bit_reverse_8` is an involution.
set_option maxRecDepth 4096 in
theorem bit_reverse_8_small_involution :
    ∀ (len : Fin 8) (v : Fin 256),
      let w : Int32 := Int32.ofNat (len.val + 1)
      let masked : UInt32 := UInt32.ofNat (v.val % (2 ^ (len.val + 1)))
      (do
        let r1 ← bit_reverse_8 masked w
        bit_reverse_8 r1 w) = .ok masked := by
  have h2d : ∀ (len : Fin 8) (hi : Fin 16) (lo : Fin 16),
      let w : Int32 := Int32.ofNat (len.val + 1)
      let k := hi.val * 16 + lo.val
      (if k < 2 ^ (len.val + 1) then
        let masked : UInt32 := UInt32.ofNat k
        decide ((do
          let r1 ← bit_reverse_8 masked w
          bit_reverse_8 r1 w) = .ok masked)
       else true) = true := by
    decide
  intro len v
  let m := v.val % (2 ^ (len.val + 1))
  have hm_lt : m < 2 ^ (len.val + 1) := Nat.mod_lt _ (Nat.pow_pos (by decide))
  have hm_256 : m < 256 :=
    Nat.lt_of_lt_of_le hm_lt (show 2 ^ (len.val + 1) ≤ 2 ^ 8 from Nat.pow_le_pow_right (by decide) (by omega))
  have hk := h2d len ⟨m / 16, by omega⟩ ⟨m % 16, by omega⟩
  have heq : (m / 16) * 16 + m % 16 = m := by omega
  simp only [heq, hm_lt, ↓reduceIte] at hk
  exact decide_eq_true_eq.mp hk

-- RFC 7932 §5: All 704 valid insert-and-copy command codes decode to ins ∈ [0,23], copy ∈ [0,23],
-- with `dist_zero = (code < 128)`.
set_option maxRecDepth 4096 in
theorem decode_cmd_code_all_704_bounds :
    ∀ c : Fin 704,
      match decode_cmd_code (UInt32.ofNat c.val) with
      | .ok (ins, cpy, dz) => ins < 24 ∧ cpy < 24 ∧ dz = decide (c.val < 128)
      | .error _ => False := by
  have h2d : ∀ (hi : Fin 44) (lo : Fin 16),
      let k := hi.val * 16 + lo.val
      (match decode_cmd_code (UInt32.ofNat k) with
       | .ok (ins, cpy, dz) => decide (ins < 24) && decide (cpy < 24) && (dz == decide (k < 128))
       | .error _ => false) = true := by
    decide
  intro c
  have hk := h2d ⟨c.val / 16, by omega⟩ ⟨c.val % 16, by omega⟩
  have heq : (c.val / 16) * 16 + c.val % 16 = c.val := by omega
  simp only [heq] at hk
  cases hr : decode_cmd_code (UInt32.ofNat c.val) with
  | error e => rw [hr] at hk; cases hk
  | ok p =>
    rcases p with ⟨ins, cpy, dz⟩
    rw [hr] at hk
    simpa [Bool.and_eq_true, decide_eq_true_eq, beq_iff_eq, and_assoc] using hk

-- Context LUT tables strictly bound every literal context id into [0, 63] for all (p1, p2, mode).
set_option maxRecDepth 4096 in
private theorem context_lut_bounds (b : UInt8) :
    (match Hiss.get BROTLI_CONTEXT_LUT_0 (Hiss.cast b : Int64) with
     | .ok v => v ≤ 60 ∧ (v &&& 3) ≤ 3
     | .error _ => False) ∧
    (match Hiss.get BROTLI_CONTEXT_LUT_1 (Hiss.cast b : Int64) with
     | .ok v => v ≤ 3
     | .error _ => False) ∧
    (match Hiss.get BROTLI_CONTEXT_LUT_2 (Hiss.cast b : Int64) with
     | .ok v => v ≤ 7
     | .error _ => False) := by
  have h := u8_forall_fin (fun x =>
    (match Hiss.get BROTLI_CONTEXT_LUT_0 (Hiss.cast x : Int64) with
     | .ok v => decide (v ≤ 60) && decide ((v &&& 3) ≤ 3)
     | .error _ => false) &&
    (match Hiss.get BROTLI_CONTEXT_LUT_1 (Hiss.cast x : Int64) with
     | .ok v => decide (v ≤ 3)
     | .error _ => false) &&
    (match Hiss.get BROTLI_CONTEXT_LUT_2 (Hiss.cast x : Int64) with
     | .ok v => decide (v ≤ 7)
     | .error _ => false)) (by decide) b
  simp only [Bool.and_eq_true] at h
  refine ⟨?_, ?_, ?_⟩
  · cases hg : Hiss.get BROTLI_CONTEXT_LUT_0 (Hiss.cast b : Int64)
    · rw [hg] at h; cases h.1.1
    · rw [hg] at h; simpa [Bool.and_eq_true, decide_eq_true_eq] using h.1.1
  · cases hg : Hiss.get BROTLI_CONTEXT_LUT_1 (Hiss.cast b : Int64)
    · rw [hg] at h; cases h.1.2
    · rw [hg] at h; simpa [decide_eq_true_eq] using h.1.2
  · cases hg : Hiss.get BROTLI_CONTEXT_LUT_2 (Hiss.cast b : Int64)
    · rw [hg] at h; cases h.2
    · rw [hg] at h; simpa [decide_eq_true_eq] using h.2

private theorem cast_u8_i64_lt64 (v : UInt8) (hv : v < 64) :
    0 ≤ (Hiss.cast v : Int64) ∧ (Hiss.cast v : Int64) < 64 := by
  have hlt : v.toNat < 64 := UInt8.lt_iff_toNat_lt.mp hv
  have hto : (Hiss.cast v : Int64).toInt = (v.toNat : Int) := by
    change (BitVec.ofInt 64 (v.toNat : Int)).toInt = (v.toNat : Int)
    rw [BitVec.ofInt_natCast]
    exact int64_toInt_ofNat_lt (by omega)
  exact ⟨Int64.le_iff_toInt_le.mpr (by change (0 : Int) ≤ _; omega),
    Int64.lt_iff_toInt_lt.mpr (by change _ < (64 : Int); omega)⟩

-- RFC 7932 §7.1: `compute_brotli_literal_context` is total and always returns a context id in [0, 63].
theorem compute_brotli_literal_context_bounds (p1 p2 mode : UInt8) :
    ∃ ctx, compute_brotli_literal_context p1 p2 mode = .ok ctx ∧ 0 ≤ ctx ∧ ctx < 64 := by
  unfold compute_brotli_literal_context
  by_cases hm0 : mode = 0
  · simp only [hm0, beq_self_eq_true, ↓reduceIte, pure, Except.pure]
    have hlt : p1 &&& 0x3F < 64 :=
      UInt8.lt_iff_toNat_lt.mpr (by
        rw [UInt8.toNat_and, show (0x3F : UInt8).toNat = 2 ^ 6 - 1 from rfl,
          Nat.and_two_pow_sub_one_eq_mod p1.toNat 6]
        exact Nat.mod_lt _ (by decide))
    exact ⟨_, rfl, cast_u8_i64_lt64 _ hlt⟩
  · simp only [beq_false_of_ne hm0, Bool.false_eq_true, ↓reduceIte]
    by_cases hm1 : mode = 1
    · simp only [hm1, beq_self_eq_true, ↓reduceIte, pure, Except.pure]
      have hlt : Hiss.shr p1 2 < 64 := by
        have hp := u8_forall_fin (fun x => decide (Hiss.shr x 2 < 64)) (by decide) p1
        exact decide_eq_true_eq.mp hp
      exact ⟨_, rfl, cast_u8_i64_lt64 _ hlt⟩
    · simp only [beq_false_of_ne hm1, Bool.false_eq_true, ↓reduceIte]
      by_cases hm2 : mode = 2
      · simp only [hm2, beq_self_eq_true, ↓reduceIte]
        have h1 := (context_lut_bounds p1).1
        have h2 := (context_lut_bounds p2).2.1
        cases g1 : Hiss.get BROTLI_CONTEXT_LUT_0 (Hiss.cast p1 : Int64) with
        | error e => rw [g1] at h1; exact False.elim h1
        | ok v1 =>
          cases g2 : Hiss.get BROTLI_CONTEXT_LUT_1 (Hiss.cast p2 : Int64) with
          | error e => rw [g2] at h2; exact False.elim h2
          | ok v2 =>
            rw [g1] at h1; rw [g2] at h2
            simp only [bind, Except.bind, pure, Except.pure]
            have hor : v1 ||| v2 < 64 := by
              have h1n : v1.toNat < 64 := by
                have := UInt8.le_iff_toNat_le.mp h1.1
                change v1.toNat ≤ 60 at this; omega
              have h2n : v2.toNat < 64 := by
                have := UInt8.le_iff_toNat_le.mp h2
                change v2.toNat ≤ 3 at this; omega
              apply UInt8.lt_iff_toNat_lt.mpr
              rw [UInt8.toNat_or]
              exact Nat.or_lt_two_pow (n := 6) h1n h2n
            exact ⟨_, rfl, cast_u8_i64_lt64 _ hor⟩
      · simp only [beq_false_of_ne hm2, Bool.false_eq_true, ↓reduceIte]
        have h1 := (context_lut_bounds p1).2.2
        have h2 := (context_lut_bounds p2).2.2
        cases g1 : Hiss.get BROTLI_CONTEXT_LUT_2 (Hiss.cast p1 : Int64) with
        | error e => rw [g1] at h1; exact False.elim h1
        | ok v1 =>
          cases g2 : Hiss.get BROTLI_CONTEXT_LUT_2 (Hiss.cast p2 : Int64) with
          | error e => rw [g2] at h2; exact False.elim h2
          | ok v2 =>
            rw [g1] at h1; rw [g2] at h2
            simp only [bind, Except.bind, pure, Except.pure]
            have hsh : (Hiss.shl v1 3).toNat < 64 := by
              have hv1 : v1 ≤ 7 := h1
              have hp := u8_forall_fin (fun x => !decide (x ≤ 7) || decide ((Hiss.shl x 3).toNat < 64))
                (by decide) v1
              simp only [Bool.or_eq_true, Bool.not_eq_true', decide_eq_false_iff_not,
                decide_eq_true_eq] at hp
              exact hp.resolve_left (Classical.not_not.mpr hv1)
            have h2n : v2.toNat < 64 := by
              have := UInt8.le_iff_toNat_le.mp h2
              change v2.toNat ≤ 7 at this; omega
            have hor : Hiss.shl v1 3 ||| v2 < 64 := by
              apply UInt8.lt_iff_toNat_lt.mpr
              rw [UInt8.toNat_or]
              exact Nat.or_lt_two_pow (n := 6) hsh h2n
            exact ⟨_, rfl, cast_u8_i64_lt64 _ hor⟩

theorem push_brotli_dist_ring_spec (r0 r1 r2 r3 d : UInt32) :
    push_brotli_dist_ring #[r0, r1, r2, r3] d = .ok #[d, r0, r1, r2] := by
  unfold push_brotli_dist_ring
  simp [Hiss.get_of_bounds, Hiss.set_of_bounds, bind, Except.bind, pure, Except.pure]

end WingProofs.CoreCompressBrotliProps
