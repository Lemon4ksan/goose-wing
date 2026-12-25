-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

-- Formal proofs over `WingProofs.Gen.CoreCompressZstd` (generated from core/compress/zstd.goose).
-- Covers RFC 8878 §3.1.1.1.2 window descriptor monotonicity/bounds, literal/match code tables,
-- and sliding-window match bounds.
-- Pure kernel proofs (zero bv_decide / native axioms).
import WingProofs.Gen.CoreCompressZstd

namespace WingProofs.CoreCompressZstdProps

open Hiss
open WingProofs.Gen.CoreCompressZstd

#guard decode_zstd_window_descriptor 0 == 1024
#guard decode_zstd_window_descriptor 255 == 4123168604160
#guard is_valid_windowed_match 10 20 5 10 == true
#guard is_valid_windowed_match 10 20 5 9 == false
#guard is_valid_windowed_match (-1) 20 5 100 == false
#guard is_valid_windowed_match 20 20 5 100 == false

private theorem u8_forall_fin (p : UInt8 → Bool)
    (h : ∀ hi : Fin 16, ∀ lo : Fin 16, p (UInt8.ofNat (hi.val * 16 + lo.val)) = true)
    (b : UInt8) : p b = true := by
  have hlt : b.toNat < 256 := b.toBitVec.isLt
  have hb : UInt8.ofNat ((b.toNat / 16) * 16 + b.toNat % 16) = b := by
    apply UInt8.eq_of_toBitVec_eq; apply BitVec.eq_of_toNat_eq
    change ((b.toNat / 16) * 16 + b.toNat % 16) % 256 = b.toNat
    rw [show (b.toNat / 16) * 16 + b.toNat % 16 = b.toNat by omega, Nat.mod_eq_of_lt hlt]
  rw [← hb]; exact h ⟨b.toNat / 16, by omega⟩ ⟨b.toNat % 16, by omega⟩

-- RFC 8878 §3.1.1.1.2: Window descriptor decodes strictly into [1024, 4123168604160] (never negative/overflow).
theorem decode_zstd_window_descriptor_bounds (wd : UInt8) :
    1024 ≤ decode_zstd_window_descriptor wd ∧
    decode_zstd_window_descriptor wd ≤ 4123168604160 := by
  have h := u8_forall_fin (fun x =>
    decide (1024 ≤ decode_zstd_window_descriptor x) &&
    decide (decode_zstd_window_descriptor x ≤ 4123168604160)) (by decide) wd
  simp only [Bool.and_eq_true, decide_eq_true_eq] at h
  exact h

-- Adjacent monotonicity of `decode_zstd_window_descriptor` across all 255 steps.
private theorem decode_zstd_window_descriptor_step_lt :
    ∀ k : Fin 255,
      decode_zstd_window_descriptor (UInt8.ofNat k.val) <
      decode_zstd_window_descriptor (UInt8.ofNat (k.val + 1)) := by
  have h2d : ∀ hi : Fin 16, ∀ lo : Fin 16,
      let k := hi.val * 16 + lo.val
      (if k < 255 then
        decide (decode_zstd_window_descriptor (UInt8.ofNat k) <
                decode_zstd_window_descriptor (UInt8.ofNat (k + 1)))
       else true) = true := by
    decide
  intro k
  have hk := h2d ⟨k.val / 16, by omega⟩ ⟨k.val % 16, by omega⟩
  have heq : (k.val / 16) * 16 + k.val % 16 = k.val := by omega
  simp only [heq, k.isLt, ↓reduceIte] at hk
  exact decide_eq_true_eq.mp hk

private theorem decode_zstd_window_descriptor_strict_mono_nat :
    ∀ (d : Nat) (a : Nat), a + d + 1 < 256 →
      decode_zstd_window_descriptor (UInt8.ofNat a) <
      decode_zstd_window_descriptor (UInt8.ofNat (a + d + 1)) := by
  intro d
  induction d with
  | zero =>
    intro a ha
    exact decode_zstd_window_descriptor_step_lt ⟨a, by omega⟩
  | succ d ih =>
    intro a ha
    have h1 := ih a (by omega)
    have h2 := decode_zstd_window_descriptor_step_lt ⟨a + d + 1, by omega⟩
    exact Int64.lt_trans h1 (by simpa [Nat.add_assoc] using h2)

-- RFC 8878 §3.1.1.1.2: `decode_zstd_window_descriptor` is strictly increasing (hence injective) on all UInt8.
theorem decode_zstd_window_descriptor_strict_mono (a b : UInt8) (hlt : a < b) :
    decode_zstd_window_descriptor a < decode_zstd_window_descriptor b := by
  have ha : a.toNat < b.toNat := UInt8.lt_iff_toNat_lt.mp hlt
  have hb : b.toNat < 256 := b.toBitVec.isLt
  have ea : UInt8.ofNat a.toNat = a := by
    apply UInt8.eq_of_toBitVec_eq; apply BitVec.eq_of_toNat_eq
    change a.toNat % 256 = a.toNat; exact Nat.mod_eq_of_lt (by omega)
  have eb : UInt8.ofNat b.toNat = b := by
    apply UInt8.eq_of_toBitVec_eq; apply BitVec.eq_of_toNat_eq
    change b.toNat % 256 = b.toNat; exact Nat.mod_eq_of_lt hb
  rw [← ea, ← eb, show b.toNat = a.toNat + (b.toNat - a.toNat - 1) + 1 by omega]
  exact decode_zstd_window_descriptor_strict_mono_nat (b.toNat - a.toNat - 1) a.toNat (by omega)

-- RFC 8878 §3.1.1.3.2.1.1: Literal length codes 0..63 decode back to exact `lit_len` with `code ≤ 35`.
set_option maxRecDepth 2048 in
theorem lit_len_to_code_small_roundtrip :
    ∀ n : Fin 64,
      match lit_len_to_code (UInt32.ofNat n.val) 0 0 0 with
      | .ok (c, extra, eb) =>
          c ≤ 35 ∧
          (match Hiss.get LL_BASE (Hiss.cast c : Int64) with
           | .ok base => base + extra = UInt32.ofNat n.val ∧ extra < Hiss.shl 1 eb
           | .error _ => False)
      | .error _ => False := by
  have hb : ∀ hi : Fin 8, ∀ lo : Fin 8,
      let k := hi.val * 8 + lo.val
      (match lit_len_to_code (UInt32.ofNat k) 0 0 0 with
       | .ok (c, extra, eb) =>
           decide (c ≤ 35) &&
           (match Hiss.get LL_BASE (Hiss.cast c : Int64) with
            | .ok base => (base + extra == UInt32.ofNat k) && decide (extra < Hiss.shl 1 eb)
            | .error _ => false)
       | .error _ => false) = true := by
    decide
  intro n
  have hk := hb ⟨n.val / 8, by omega⟩ ⟨n.val % 8, by omega⟩
  have heq : (n.val / 8) * 8 + n.val % 8 = n.val := by omega
  simp only [heq] at hk
  cases hr : lit_len_to_code (UInt32.ofNat n.val) 0 0 0 with
  | error e => rw [hr] at hk; cases hk
  | ok p =>
    rcases p with ⟨c, extra, eb⟩
    rw [hr] at hk
    simp only [Bool.and_eq_true, decide_eq_true_eq] at hk
    refine ⟨hk.1, ?_⟩
    cases hg : Hiss.get LL_BASE (Hiss.cast c : Int64) with
    | error e => rw [hg] at hk; cases hk.2
    | ok base =>
      rw [hg] at hk
      simpa [Bool.and_eq_true, beq_iff_eq, decide_eq_true_eq] using hk.2

-- RFC 8878 §3.1.1.3.2.1.2: Match length codes for match_len ∈ [3, 130] decode back to exact `match_len` with `code ≤ 52`.
set_option maxRecDepth 4096 in
theorem match_len_to_code_small_roundtrip :
    ∀ n : Fin 128,
      let ml := UInt32.ofNat (n.val + 3)
      match match_len_to_code ml 0 0 0 with
      | .ok (c, extra, eb) =>
          c ≤ 52 ∧
          (match Hiss.get ML_BASE (Hiss.cast c : Int64) with
           | .ok base => base + extra = ml ∧ extra < Hiss.shl 1 eb
           | .error _ => False)
      | .error _ => False := by
  have hb : ∀ hi : Fin 16, ∀ lo : Fin 8,
      let ml := UInt32.ofNat (hi.val * 8 + lo.val + 3)
      (match match_len_to_code ml 0 0 0 with
       | .ok (c, extra, eb) =>
           decide (c ≤ 52) &&
           (match Hiss.get ML_BASE (Hiss.cast c : Int64) with
            | .ok base => (base + extra == ml) && decide (extra < Hiss.shl 1 eb)
            | .error _ => false)
       | .error _ => false) = true := by
    decide
  intro n
  have hk := hb ⟨n.val / 8, by omega⟩ ⟨n.val % 8, by omega⟩
  have heq : (n.val / 8) * 8 + n.val % 8 = n.val := by omega
  simp only [heq] at hk
  dsimp only
  cases hr : match_len_to_code (UInt32.ofNat (n.val + 3)) 0 0 0 with
  | error e => rw [hr] at hk; cases hk
  | ok p =>
    rcases p with ⟨c, extra, eb⟩
    rw [hr] at hk
    simp only [Bool.and_eq_true, decide_eq_true_eq] at hk
    refine ⟨hk.1, ?_⟩
    cases hg : Hiss.get ML_BASE (Hiss.cast c : Int64) with
    | error e => rw [hg] at hk; cases hk.2
    | ok base =>
      rw [hg] at hk
      simpa [Bool.and_eq_true, beq_iff_eq, decide_eq_true_eq] using hk.2

theorem is_valid_windowed_match_iff (p curr src_base window_size : Int64) :
    is_valid_windowed_match p curr src_base window_size = true ↔
      p ≥ 0 ∧ p < curr ∧
      ((p ≥ src_base ∧ curr - p ≤ window_size) ∨
       (p < src_base ∧ curr - src_base ≤ window_size)) := by
  unfold is_valid_windowed_match
  dsimp only [Id.run, pure, Pure.pure]
  by_cases h1 : (p >= 0) && (p < curr)
  · simp only [h1, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
    simp only [Bool.and_eq_true, decide_eq_true_eq] at h1
    by_cases h2 : p >= src_base
    · have hnotlt : ¬(p < src_base) := Int64.not_lt.mpr h2
      simp [h1.1, h1.2, h2, hnotlt]
    · have hlt : p < src_base := Int64.not_le.mp h2
      simp [h1.1, h1.2, h2, hlt]
  · simp only [Bool.eq_false_iff.mpr h1, Bool.not_false, ↓reduceIte, Bool.false_eq_true, false_iff]
    rintro ⟨hp0, hpc, _⟩
    exact h1 (by simp [hp0, hpc])

end WingProofs.CoreCompressZstdProps
