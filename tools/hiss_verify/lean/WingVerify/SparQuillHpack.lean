-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

-- Formal proofs over `WingModels.SparQuill`, `WingModels.SparHpack`, and
-- `WingModels.SparEffect` (generated from spar/quill.goose, spar/hpack.goose,
-- and spar/effect.goose). Pure kernel proofs.
-- Note: `hpack_dyn_clear` is excluded due to hiss v0.4.0 emitting raw Goose
-- array-repeat literals (`#[x; N]`) inside `struct HpackDynTable`.
import WingModels.SparQuill
import WingModels.SparHpack
import WingModels.SparEffect

namespace WingVerify.SparQuillHpack

open Hiss
open WingModels.SparQuill
open WingModels.SparHpack

-- ---- SparQuill: authority validation (RFC 9113 Section 8.3.1) --------------

theorem is_forbidden_authority_byte_ctl_sp_del (b : UInt8)
    (h : b ≤ 0x20 ∨ b ≥ 0x7F) :
    is_forbidden_authority_byte b = true := by
  unfold is_forbidden_authority_byte
  dsimp only [Id.run, pure, Pure.pure]
  rcases h with h1 | h2
  · simp [h1]
  · simp [h2]

theorem is_forbidden_authority_byte_delims (b : UInt8)
    (h : b = 47 ∨ b = 63 ∨ b = 35 ∨ b = 64 ∨ b = 44 ∨ b = 92 ∨
         b = 34 ∨ b = 60 ∨ b = 62 ∨ b = 94 ∨ b = 96 ∨ b = 123 ∨ b = 124 ∨ b = 125) :
    is_forbidden_authority_byte b = true := by
  rcases h with rfl | rfl | rfl | rfl | rfl | rfl | rfl |
    rfl | rfl | rfl | rfl | rfl | rfl | rfl <;> decide

theorem is_valid_authority_empty : is_valid_authority #[] = false := by
  decide

#guard is_valid_authority #[101, 120, 97, 109, 112, 108, 101, 46, 99, 111, 109] == true
#guard is_valid_authority #[117, 64, 101, 120] == false -- "u@ex"
#guard is_valid_authority #[101, 120, 47, 97] == false -- "ex/a"

-- ---- SparQuill: quill_scratch_append overflow & rollback -------------------

#guard quill_scratch_append #[1, 2] #[3, 4] == .ok (2, 2, true, #[1, 2, 3, 4])
#guard quill_scratch_append #[] #[] == .ok (0, 0, true, #[])

private theorem int64_len_toInt (a : Array UInt8) (h : a.size < 2 ^ 63) :
    (Hiss.len a).toInt = (a.size : Int) :=
  int64_toInt_ofNat_lt h

private theorem int64_sub_toInt_safe (a b : Int64)
    (h1 : -(2 ^ 63 : Int) ≤ a.toInt - b.toInt) (h2 : a.toInt - b.toInt < (2 ^ 63 : Int)) :
    (a - b).toInt = a.toInt - b.toInt := by
  have hp : ((2 ^ 64 : Nat) : Int) = 18446744073709551616 := rfl
  have hh : (2 ^ 63 : Int) = 9223372036854775808 := rfl
  rw [Int64.toInt_sub]
  unfold Int.bmod; dsimp only; rw [hp]
  by_cases hn : a.toInt - b.toInt < 0
  · have hm : (a.toInt - b.toInt) % 18446744073709551616 =
        a.toInt - b.toInt + 18446744073709551616 := by
      rw [← Int.add_emod_right (a.toInt - b.toInt) 18446744073709551616,
        Int.emod_eq_of_lt (by omega) (by omega)]
    rw [hm, ite_eq_right (by omega)]; omega
  · rw [Int.emod_eq_of_lt (by omega) (by omega), ite_eq_left (by omega)]

private theorem cast_i64_u16_toNat (x : Int64) (h0 : 0 ≤ x.toInt) (h1 : x.toInt < 65536) :
    (Hiss.cast x : UInt16).toNat = x.toInt.toNat := by
  change (BitVec.ofInt 16 x.toInt).toNat = x.toInt.toNat
  rw [BitVec.toNat_ofInt]
  have hx : x.toInt = (x.toInt.toNat : Int) := by omega
  rw [hx, show ((2 ^ 16 : Nat) : Int) = ((65536 : Nat) : Int) from rfl,
    ← Int.natCast_emod, Int.toNat_natCast, Int.toNat_natCast]
  exact Nat.mod_eq_of_lt (by omega)

theorem quill_scratch_append_total (scratch s : Array UInt8) :
    ∃ off len ok scratch', quill_scratch_append scratch s = .ok (off, len, ok, scratch') := by
  unfold quill_scratch_append
  by_cases h :
      ((((Hiss.len s) >= 0) && ((Hiss.len s) <= MAX_QUILL_SCRATCH_BYTES)) &&
        ((Hiss.len scratch) <= (MAX_QUILL_SCRATCH_BYTES - (Hiss.len s)))) = true
  · refine ⟨(Hiss.cast (Hiss.len scratch) : UInt16), (Hiss.cast (Hiss.len s) : UInt16),
      true, scratch ++ s, ?_⟩
    simp [h, pure, Except.pure]
  · refine ⟨0, 0, false, scratch, ?_⟩
    simp [h, pure, Except.pure]

theorem quill_scratch_append_rollback (scratch s : Array UInt8)
    (off len : UInt16) (scratch' : Array UInt8)
    (h : quill_scratch_append scratch s = .ok (off, len, false, scratch')) :
    off = 0 ∧ len = 0 ∧ scratch' = scratch := by
  unfold quill_scratch_append at h
  by_cases hc :
      ((((Hiss.len s) >= 0) && ((Hiss.len s) <= MAX_QUILL_SCRATCH_BYTES)) &&
        ((Hiss.len scratch) <= (MAX_QUILL_SCRATCH_BYTES - (Hiss.len s)))) = true
  · simp [hc, pure, Except.pure] at h
  · simp [hc, pure, Except.pure] at h
    exact ⟨h.1.symm, h.2.1.symm, h.2.2.symm⟩

theorem quill_scratch_append_rejects_oversize (scratch s : Array UInt8)
    (hsz : scratch.size < 2 ^ 63) (hl : s.size < 2 ^ 63)
    (hov : s.size > 16384 ∨ scratch.size + s.size > 16384) :
    quill_scratch_append scratch s = .ok (0, 0, false, scratch) := by
  unfold quill_scratch_append
  have hsc : (Hiss.len scratch).toInt = (scratch.size : Int) := int64_len_toInt scratch hsz
  have hss : (Hiss.len s).toInt = (s.size : Int) := int64_len_toInt s hl
  have hcond :
      ¬((((Hiss.len s) >= 0) && ((Hiss.len s) <= MAX_QUILL_SCRATCH_BYTES)) &&
        ((Hiss.len scratch) <= (MAX_QUILL_SCRATCH_BYTES - (Hiss.len s)))) = true := by
    simp only [Bool.and_eq_true, decide_eq_true_eq]
    intro ⟨⟨_, hsmax⟩, hfit⟩
    have hsm : s.size ≤ 16384 := by
      have := Int64.le_iff_toInt_le.mp hsmax
      have hm : MAX_QUILL_SCRATCH_BYTES.toInt = 16384 := by decide
      omega
    have hsub : (MAX_QUILL_SCRATCH_BYTES - Hiss.len s).toInt = 16384 - (s.size : Int) := by
      have hm : MAX_QUILL_SCRATCH_BYTES.toInt = 16384 := by decide
      rw [int64_sub_toInt_safe _ _ (by omega) (by omega), hm, hss]
    have hft : scratch.size + s.size ≤ 16384 := by
      have := Int64.le_iff_toInt_le.mp hfit
      omega
    rcases hov with h1 | h2 <;> omega
  simp [hcond, pure, Except.pure]

theorem quill_scratch_append_success (scratch s : Array UInt8)
    (hfit : scratch.size + s.size ≤ 16384) :
    quill_scratch_append scratch s =
      .ok (UInt16.ofNat scratch.size, UInt16.ofNat s.size, true, scratch ++ s) := by
  have hsz : scratch.size < 2 ^ 63 := by omega
  have hl : s.size < 2 ^ 63 := by omega
  have hsc : (Hiss.len scratch).toInt = (scratch.size : Int) := int64_len_toInt scratch hsz
  have hss : (Hiss.len s).toInt = (s.size : Int) := int64_len_toInt s hl
  have hm : MAX_QUILL_SCRATCH_BYTES.toInt = 16384 := by decide
  have hsub : (MAX_QUILL_SCRATCH_BYTES - Hiss.len s).toInt = 16384 - (s.size : Int) := by
    rw [int64_sub_toInt_safe _ _ (by omega) (by omega), hm, hss]
  have hcond :
      ((((Hiss.len s) >= 0) && ((Hiss.len s) <= MAX_QUILL_SCRATCH_BYTES)) &&
        ((Hiss.len scratch) <= (MAX_QUILL_SCRATCH_BYTES - (Hiss.len s)))) = true := by
    simp only [Bool.and_eq_true, decide_eq_true_eq]
    refine ⟨⟨Int64.le_iff_toInt_le.mpr (by rw [hss]; change (0 : Int) ≤ _; omega),
      Int64.le_iff_toInt_le.mpr (by omega)⟩,
      Int64.le_iff_toInt_le.mpr (by omega)⟩
  have hco : (Hiss.cast (Hiss.len scratch) : UInt16) = UInt16.ofNat scratch.size := by
    apply UInt16.eq_of_toBitVec_eq; apply BitVec.eq_of_toNat_eq
    change (Hiss.cast (Hiss.len scratch) : UInt16).toNat = scratch.size % 65536
    rw [cast_i64_u16_toNat _ (by omega) (by omega), hsc, Nat.mod_eq_of_lt (by omega)]
    omega
  have hcl : (Hiss.cast (Hiss.len s) : UInt16) = UInt16.ofNat s.size := by
    apply UInt16.eq_of_toBitVec_eq; apply BitVec.eq_of_toNat_eq
    change (Hiss.cast (Hiss.len s) : UInt16).toNat = s.size % 65536
    rw [cast_i64_u16_toNat _ (by omega) (by omega), hss, Nat.mod_eq_of_lt (by omega)]
    omega
  unfold quill_scratch_append
  simp [hcond, hco, hcl, pure, Except.pure]

private theorem array_getElem_eq {α : Type} (a : Array α) {i j : Nat}
    (hi : i < a.size) (hj : j < a.size) (he : i = j) :
    a[i]'hi = a[j]'hj := by
  subst he; rfl

theorem quill_scratch_append_success_no_overflow (scratch s : Array UInt8)
    (hsz : scratch.size < 2 ^ 63) (hl : s.size < 2 ^ 63)
    (off len : UInt16) (scratch' : Array UInt8)
    (h : quill_scratch_append scratch s = .ok (off, len, true, scratch')) :
    off.toNat = scratch.size ∧ len.toNat = s.size ∧
    off.toNat + len.toNat ≤ 16384 ∧ scratch' = scratch ++ s := by
  have hfit : scratch.size + s.size ≤ 16384 := by
    cases hle : decide (scratch.size + s.size ≤ 16384)
    · have hgt : scratch.size + s.size > 16384 := by
        have := of_decide_eq_false hle; omega
      have hfail := quill_scratch_append_rejects_oversize scratch s hsz hl (Or.inr hgt)
      rw [hfail] at h; cases h
    · exact of_decide_eq_true hle
  have hok := quill_scratch_append_success scratch s hfit
  rw [hok] at h; cases h
  have h1 : (UInt16.ofNat scratch.size).toNat = scratch.size := by
    change scratch.size % 65536 = scratch.size; exact Nat.mod_eq_of_lt (by omega)
  have h2 : (UInt16.ofNat s.size).toNat = s.size := by
    change s.size % 65536 = s.size; exact Nat.mod_eq_of_lt (by omega)
  rw [h1, h2]
  exact ⟨rfl, rfl, hfit, rfl⟩

-- ---- SparHpack: RFC 7541 Section 5.1 integer encoding ----------------------

#guard hpack_encode_int #[0] 0 10 5 0x00 == .ok (true, #[0x0A], 1)
#guard hpack_encode_int #[0, 0, 0] 0 1337 5 0x00 == .ok (true, #[0x1F, 0x9A, 0x0A], 3)
#guard hpack_encode_int #[0] 0 42 8 0x00 == .ok (true, #[0x2A], 1)
#guard hpack_encode_int #[0, 0] 0 1337 5 0x00 == .ok (false, #[0x1F, 0x9A], 0)
#guard hpack_encode_int #[0, 0, 0, 0, 0, 0] 0 0x7FFFFFFF 5 0x20 ==
  .ok (true, #[0x3F, 0xE0, 0xFF, 0xFF, 0xFF, 0x07], 6)
#guard hpack_decode_int #[0x3F, 0xE0, 0xFF, 0xFF, 0xFF, 0x07] 0 5 == .ok (0x7FFFFFFF, true, 6)
#guard hpack_decode_int #[0x3F, 0xE1, 0xFF, 0xFF, 0xFF, 0x07] 0 5 == .ok (0, false, 0)

theorem hpack_encode_int_bad_prefix (out : Array UInt8) (pos : Int64) (val : UInt64)
    (p mask : UInt8) (h : p < 1 ∨ p > 8) :
    hpack_encode_int out pos val p mask = .ok (false, out, pos) := by
  unfold hpack_encode_int
  have hcond :
      ¬((((pos >= 0) && (pos < Hiss.len out)) && (p >= 1)) && (p <= 8)) = true := by
    simp only [Bool.and_eq_true, decide_eq_true_eq]
    intro ⟨⟨_, h1⟩, h2⟩
    rcases h with hlt | hgt
    · exact absurd hlt (UInt8.not_lt.mpr h1)
    · exact absurd hgt (UInt8.not_lt.mpr h2)
  simp [hcond, pure, Except.pure]

theorem hpack_encode_int_oob (out : Array UInt8) (pos : Int64) (val : UInt64)
    (p mask : UInt8) (h : pos < 0 ∨ pos ≥ Hiss.len out) :
    hpack_encode_int out pos val p mask = .ok (false, out, pos) := by
  unfold hpack_encode_int
  have hcond :
      ¬((((pos >= 0) && (pos < Hiss.len out)) && (p >= 1)) && (p <= 8)) = true := by
    simp only [Bool.and_eq_true, decide_eq_true_eq]
    intro ⟨⟨⟨h0, h1⟩, _⟩, _⟩
    rcases h with hneg | hge
    · exact absurd hneg (Int64.not_lt.mpr h0)
    · exact absurd h1 (Int64.not_lt.mpr hge)
  simp [hcond, pure, Except.pure]

private theorem u8_prefix_mask_eq (p : UInt8) (h1 : 1 ≤ p.toNat) (h2 : p.toNat ≤ 8) :
    (Hiss.cast ((Hiss.shl (1 : UInt32) p) - 1) : UInt8) =
      UInt8.ofNat (2 ^ p.toNat - 1) ∧
    ((Hiss.shl (1 : UInt64) p) - 1) = UInt64.ofNat (2 ^ p.toNat - 1) := by
  have hp_cases : p.toNat = 1 ∨ p.toNat = 2 ∨ p.toNat = 3 ∨ p.toNat = 4 ∨
      p.toNat = 5 ∨ p.toNat = 6 ∨ p.toNat = 7 ∨ p.toNat = 8 := by omega
  have hp_eq : p = UInt8.ofNat p.toNat := by
    apply UInt8.eq_of_toBitVec_eq; apply BitVec.eq_of_toNat_eq
    change p.toNat = p.toNat % 256; exact (Nat.mod_eq_of_lt p.toBitVec.isLt).symm
  rw [hp_eq]
  rcases hp_cases with h | h | h | h | h | h | h | h <;> rw [h] <;> decide

theorem hpack_encode_int_short_exact (out : Array UInt8) (pos : Int64)
    (val : UInt64) (p mask : UInt8)
    (h0 : 0 ≤ pos.toInt) (hlt : pos.toInt.toNat < out.size)
    (hsz : out.size < 2 ^ 63)
    (hp1 : 1 ≤ p.toNat) (hp2 : p.toNat ≤ 8)
    (hval : val.toNat < 2 ^ p.toNat - 1) :
    hpack_encode_int out pos val p mask =
      .ok (true, out.set pos.toInt.toNat (mask ||| (Hiss.cast val : UInt8)) hlt, pos + 1) := by
  have hlen : (Hiss.len out).toInt = (out.size : Int) := int64_len_toInt out hsz
  have hcond :
      ((((pos >= 0) && (pos < Hiss.len out)) && (p >= 1)) && (p <= 8)) = true := by
    simp only [Bool.and_eq_true, decide_eq_true_eq]
    refine ⟨⟨⟨Int64.le_iff_toInt_le.mpr (by change (0 : Int) ≤ _; omega),
      Int64.lt_iff_toInt_lt.mpr (by omega)⟩,
      UInt8.le_iff_toNat_le.mpr hp1⟩, UInt8.le_iff_toNat_le.mpr hp2⟩
  have hmax := (u8_prefix_mask_eq p hp1 hp2).2
  have hvlt : val < UInt64.ofNat (2 ^ p.toNat - 1) := by
    apply UInt64.lt_iff_toNat_lt.mpr
    have hpow : 2 ^ p.toNat - 1 < 2 ^ 64 := by
      have : 2 ^ p.toNat ≤ 2 ^ 8 := Nat.pow_le_pow_right (by omega) hp2
      omega
    change val.toNat < (2 ^ p.toNat - 1) % 2 ^ 64
    rw [Nat.mod_eq_of_lt hpow]; exact hval
  unfold hpack_encode_int
  simp only [hcond, Bool.not_true, Bool.false_eq_true, ↓reduceIte, hmax, hvlt,
    set_of_bounds out pos _ h0 hlt, bind, Except.bind, pure, Except.pure]

theorem hpack_encode_decode_int_short_roundtrip (out out' : Array UInt8) (pos pos' : Int64)
    (val : UInt64) (p mask : UInt8)
    (h0 : 0 ≤ pos.toInt) (hlt : pos.toInt.toNat < out.size)
    (hsz : out.size < 2 ^ 63)
    (hp1 : 1 ≤ p.toNat) (hp2 : p.toNat ≤ 8)
    (hmask : (mask &&& UInt8.ofNat (2 ^ p.toNat - 1)) = 0)
    (hval : val.toNat < 2 ^ p.toNat - 1)
    (henc : hpack_encode_int out pos val p mask = .ok (true, out', pos')) :
    hpack_decode_int out' pos p = .ok (val, true, pos') := by
  have he := hpack_encode_int_short_exact out pos val p mask h0 hlt hsz hp1 hp2 hval
  rw [he] at henc; cases henc
  let buf := out.set pos.toInt.toNat (mask ||| (Hiss.cast val : UInt8)) hlt
  have hlen' : buf.size = out.size := by simp [buf]
  have hpos'_sz : pos.toInt.toNat < buf.size := by rw [hlen']; exact hlt
  have hlen_i : (Hiss.len buf).toInt = (buf.size : Int) := int64_len_toInt buf (by omega)
  have hcond :
      ((((pos >= 0) && (pos < Hiss.len buf)) && (p >= 1)) && (p <= 8)) = true := by
    simp only [Bool.and_eq_true, decide_eq_true_eq]
    refine ⟨⟨⟨Int64.le_iff_toInt_le.mpr (by change (0 : Int) ≤ _; omega),
      Int64.lt_iff_toInt_lt.mpr (by omega)⟩,
      UInt8.le_iff_toNat_le.mpr hp1⟩, UInt8.le_iff_toNat_le.mpr hp2⟩
  have hpm := (u8_prefix_mask_eq p hp1 hp2).1
  have hpow_le : 2 ^ p.toNat ≤ 256 := Nat.pow_le_pow_right (by omega) hp2
  have hv_lt256 : val.toNat < 256 := by omega
  have hval_u8 : (Hiss.cast val : UInt8).toNat = val.toNat := by
    rw [cast_u64_u8_eq]
    change (val.toBitVec.setWidth 8).toNat = val.toNat
    rw [BitVec.toNat_setWidth]; exact Nat.mod_eq_of_lt hv_lt256
  have hval_and : ((Hiss.cast val : UInt8) &&& UInt8.ofNat (2 ^ p.toNat - 1)) =
      (Hiss.cast val : UInt8) := by
    apply UInt8.eq_of_toBitVec_eq; apply BitVec.eq_of_toNat_eq
    change (Hiss.cast val : UInt8).toNat &&& (2 ^ p.toNat - 1) % 256 = (Hiss.cast val : UInt8).toNat
    rw [hval_u8, Nat.mod_eq_of_lt (by omega), Nat.and_two_pow_sub_one_eq_mod,
      Nat.mod_eq_of_lt (by omega)]
  have hmasked :
      ((mask ||| (Hiss.cast val : UInt8)) &&& UInt8.ofNat (2 ^ p.toNat - 1)) =
        (Hiss.cast val : UInt8) := by
    calc (mask ||| (Hiss.cast val : UInt8)) &&& UInt8.ofNat (2 ^ p.toNat - 1)
        = (mask &&& UInt8.ofNat (2 ^ p.toNat - 1)) |||
          ((Hiss.cast val : UInt8) &&& UInt8.ofNat (2 ^ p.toNat - 1)) := by
            apply UInt8.eq_of_toBitVec_eq; apply BitVec.eq_of_getLsbD_eq; intro i _
            simp only [UInt8.toBitVec_and, UInt8.toBitVec_or, BitVec.getLsbD_and, BitVec.getLsbD_or]
            cases mask.toBitVec.getLsbD i <;>
              cases (Hiss.cast val : UInt8).toBitVec.getLsbD i <;>
              cases (UInt8.ofNat (2 ^ p.toNat - 1)).toBitVec.getLsbD i <;> simp
      _ = (Hiss.cast val : UInt8) := by
            rw [hmask, hval_and]
            apply UInt8.eq_of_toBitVec_eq; apply BitVec.eq_of_getLsbD_eq; intro i _; simp
  have hcast_back : (Hiss.cast (Hiss.cast val : UInt8) : UInt64) = val := by
    apply UInt64.eq_of_toBitVec_eq; apply BitVec.eq_of_toNat_eq
    rw [cast_u8_u64_eq]
    change ((Hiss.cast val : UInt8).toBitVec.setWidth 64).toNat = val.toNat
    rw [BitVec.toNat_setWidth, Nat.mod_eq_of_lt (by change (Hiss.cast val : UInt8).toNat < 2 ^ 64; omega)]
    exact hval_u8
  have hlt_u64 : val < (Hiss.cast (UInt8.ofNat (2 ^ p.toNat - 1)) : UInt64) := by
    apply UInt64.lt_iff_toNat_lt.mpr
    rw [cast_u8_u64_eq]
    change val.toNat < ((UInt8.ofNat (2 ^ p.toNat - 1)).toBitVec.setWidth 64).toNat
    rw [BitVec.toNat_setWidth,
      Nat.mod_eq_of_lt (by change (2 ^ p.toNat - 1) % 256 < 2 ^ 64; omega)]
    change val.toNat < (2 ^ p.toNat - 1) % 256
    rw [Nat.mod_eq_of_lt (by omega)]; exact hval
  have hget_eq : buf[pos.toInt.toNat]'hpos'_sz = (mask ||| (Hiss.cast val : UInt8)) :=
    Array.getElem_set_self hlt
  unfold hpack_decode_int
  change (if !((((pos >= 0) && (pos < Hiss.len buf)) && (p >= 1)) && (p <= 8)) then _ else _) = _
  simp only [hcond, Bool.not_true, Bool.false_eq_true, ↓reduceIte, hpm]
  rw [get_of_bounds buf pos h0 hpos'_sz]
  dsimp only [bind, Except.bind, pure, Except.pure]
  rw [hget_eq, hmasked, hcast_back]
  simp only [hlt_u64, ↓reduceIte]

-- ---- SparHpack: RFC 7541 Appendix A static table lookup --------------------

private theorem hpack_static_sizes :
    HPACK_STATIC_NAMES.size = 62 ∧ HPACK_STATIC_VALS.size = 62 :=
  ⟨rfl, rfl⟩

private theorem cast_u8_i64_toInt (x : UInt8) : (Hiss.cast x : Int64).toInt = (x.toNat : Int) := by
  change (BitVec.ofInt 64 (x.toNat : Int)).toInt = (x.toNat : Int)
  rw [BitVec.ofInt_natCast]
  have hx : x.toNat < 256 := x.toBitVec.isLt
  exact int64_toInt_ofNat_lt (by omega)

private theorem cast_i64_u64_toNat_lt62 (x : Int64) (h0 : 0 ≤ x.toInt) (h1 : x.toInt < 62) :
    (Hiss.cast x : UInt64).toNat = x.toInt.toNat := by
  rw [cast_i64_u64_eq]
  change x.toBitVec.toNat = x.toBitVec.toInt.toNat
  have hx := x.toBitVec.isLt
  have h0' : 0 ≤ x.toBitVec.toInt := h0
  have h1' : x.toBitVec.toInt < 62 := h1
  rw [BitVec.toInt_eq_toNat_bmod] at h0' h1' ⊢
  unfold Int.bmod at h0' h1' ⊢; dsimp only at h0' h1' ⊢
  split at h0' <;> split at h1' <;> split <;> omega

theorem hpack_find_static_hint_exact (name val : Array UInt8) (hint_idx : UInt8)
    (h1 : 1 ≤ hint_idx.toNat) (h2 : hint_idx.toNat ≤ 61)
    (hn : HPACK_STATIC_NAMES[hint_idx.toNat]'(by rw [hpack_static_sizes.1]; omega) = name)
    (hv : HPACK_STATIC_VALS[hint_idx.toNat]'(by rw [hpack_static_sizes.2]; omega) = val) :
    hpack_find_static name val hint_idx = .ok (UInt64.ofNat hint_idx.toNat, true) := by
  have hcast_c : (Hiss.cast HPACK_STATIC_COUNT : UInt8) = 61 := by decide
  have hh_cond : ((hint_idx >= 1) && (hint_idx <= (Hiss.cast HPACK_STATIC_COUNT : UInt8))) = true := by
    rw [hcast_c]; simp only [Bool.and_eq_true, decide_eq_true_eq]
    exact ⟨UInt8.le_iff_toNat_le.mpr h1, UInt8.le_iff_toNat_le.mpr h2⟩
  have hti : (Hiss.cast hint_idx : Int64).toInt = (hint_idx.toNat : Int) := cast_u8_i64_toInt hint_idx
  have hlt_n : (Hiss.cast hint_idx : Int64).toInt.toNat < HPACK_STATIC_NAMES.size := by
    rw [hpack_static_sizes.1]; omega
  have hlt_v : (Hiss.cast hint_idx : Int64).toInt.toNat < HPACK_STATIC_VALS.size := by
    rw [hpack_static_sizes.2]; omega
  have hg_n : HPACK_STATIC_NAMES[(Hiss.cast hint_idx : Int64).toInt.toNat]'hlt_n = name := by
    have : (Hiss.cast hint_idx : Int64).toInt.toNat = hint_idx.toNat := by omega
    simpa [this] using hn
  have hg_v : HPACK_STATIC_VALS[(Hiss.cast hint_idx : Int64).toInt.toNat]'hlt_v = val := by
    have : (Hiss.cast hint_idx : Int64).toInt.toNat = hint_idx.toNat := by omega
    simpa [this] using hv
  have hcu : (Hiss.cast (Hiss.cast hint_idx : Int64) : UInt64) = UInt64.ofNat hint_idx.toNat := by
    apply UInt64.eq_of_toBitVec_eq; apply BitVec.eq_of_toNat_eq
    have ht : (Hiss.cast (Hiss.cast hint_idx : Int64) : UInt64).toNat =
        (Hiss.cast hint_idx : Int64).toInt.toNat :=
      cast_i64_u64_toNat_lt62 _ (by omega) (by omega)
    change (Hiss.cast (Hiss.cast hint_idx : Int64) : UInt64).toNat = hint_idx.toNat % 2 ^ 64
    rw [ht, Nat.mod_eq_of_lt (by omega)]; omega
  unfold hpack_find_static
  simp only [hh_cond, ↓reduceIte,
    get_of_bounds HPACK_STATIC_NAMES (Hiss.cast hint_idx : Int64) (by omega) hlt_n,
    get_of_bounds HPACK_STATIC_VALS (Hiss.cast hint_idx : Int64) (by omega) hlt_v,
    hg_n, hg_v, beq_self_eq_true, hcu, bind, Except.bind, pure, Except.pure]

private def findStaticGo (name val : Array UInt8) : List Nat → UInt64 → Res (UInt64 × Bool)
  | [], name_hit => .ok (name_hit, false)
  | k :: ks, name_hit => do
    let i : Int64 := 1 + Int64.ofNat k
    if (← Hiss.get HPACK_STATIC_NAMES i) == name then
      if (← Hiss.get HPACK_STATIC_VALS i) == val then
        .ok ((Hiss.cast i : UInt64), true)
      else
        findStaticGo name val ks (if name_hit == 0 then (Hiss.cast i : UInt64) else name_hit)
    else
      findStaticGo name val ks name_hit

private theorem findStaticGo_spec (name val : Array UInt8) (ks : List Nat) (nh : UInt64)
    (hb : ∀ k ∈ ks, k < 61)
    (hnh : nh = 0 ∨
      (∃ (h1 : 1 ≤ nh.toNat) (h2 : nh.toNat ≤ 61),
        HPACK_STATIC_NAMES[nh.toNat]'(by rw [hpack_static_sizes.1]; omega) = name ∧
        HPACK_STATIC_VALS[nh.toNat]'(by rw [hpack_static_sizes.2]; omega) ≠ val)) :
    ∃ idx exact,
      findStaticGo name val ks nh = .ok (idx, exact) ∧
      (exact = true →
        ∃ (h1 : 1 ≤ idx.toNat) (h2 : idx.toNat ≤ 61),
          HPACK_STATIC_NAMES[idx.toNat]'(by rw [hpack_static_sizes.1]; omega) = name ∧
          HPACK_STATIC_VALS[idx.toNat]'(by rw [hpack_static_sizes.2]; omega) = val) ∧
      (exact = false →
        (∀ k, ∀ hk : k ∈ ks,
          ¬(HPACK_STATIC_NAMES[k + 1]'(by have := hb k hk; rw [hpack_static_sizes.1]; omega) = name ∧
            HPACK_STATIC_VALS[k + 1]'(by have := hb k hk; rw [hpack_static_sizes.2]; omega) = val)) ∧
        (idx = 0 → nh = 0 ∧
          ∀ k, ∀ hk : k ∈ ks,
            HPACK_STATIC_NAMES[k + 1]'(by have := hb k hk; rw [hpack_static_sizes.1]; omega) ≠ name) ∧
        (idx ≠ 0 →
          ∃ (h1 : 1 ≤ idx.toNat) (h2 : idx.toNat ≤ 61),
            HPACK_STATIC_NAMES[idx.toNat]'(by rw [hpack_static_sizes.1]; omega) = name ∧
            HPACK_STATIC_VALS[idx.toNat]'(by rw [hpack_static_sizes.2]; omega) ≠ val)) := by
  induction ks generalizing nh with
  | nil =>
    refine ⟨nh, false, rfl, (by intro h; cases h), ?_⟩
    intro _
    refine ⟨(fun _ hk => by cases hk), (fun hz => ⟨hz, fun _ hk => by cases hk⟩), (fun hne => ?_)⟩
    rcases hnh with rfl | h
    · exact absurd rfl hne
    · exact h
  | cons k ks ih =>
    have hk61 : k < 61 := hb k List.mem_cons_self
    have hks : ∀ j ∈ ks, j < 61 := fun j hj => hb j (List.mem_cons_of_mem _ hj)
    have hof : (Int64.ofNat k).toInt = (k : Int) := int64_toInt_ofNat_lt (by omega)
    have hi_ti : ((1 : Int64) + Int64.ofNat k).toInt = ((k + 1 : Nat) : Int) := by
      have hp : ((2 ^ 64 : Nat) : Int) = 18446744073709551616 := rfl
      rw [Int64.toInt_add, show (1 : Int64).toInt = 1 from rfl, hof]
      unfold Int.bmod; dsimp only; rw [hp]
      rw [Int.emod_eq_of_lt (by omega) (by omega), ite_eq_left (by omega)]
      omega
    have hi_nat : ((1 : Int64) + Int64.ofNat k).toInt.toNat = k + 1 := by omega
    have hln : ((1 : Int64) + Int64.ofNat k).toInt.toNat < HPACK_STATIC_NAMES.size := by
      rw [hpack_static_sizes.1]; omega
    have hlv : ((1 : Int64) + Int64.ofNat k).toInt.toNat < HPACK_STATIC_VALS.size := by
      rw [hpack_static_sizes.2]; omega
    have hcu_nat : (Hiss.cast ((1 : Int64) + Int64.ofNat k) : UInt64).toNat = k + 1 := by
      rw [cast_i64_u64_toNat_lt62 _ (by omega) (by omega), hi_nat]
    have hgn : Hiss.get HPACK_STATIC_NAMES ((1 : Int64) + Int64.ofNat k) =
        .ok (HPACK_STATIC_NAMES[k + 1]'(by rw [hpack_static_sizes.1]; omega)) := by
      rw [get_of_bounds HPACK_STATIC_NAMES _ (by omega) hln]
      congr 1; exact array_getElem_eq HPACK_STATIC_NAMES hln _ hi_nat
    have hgv : Hiss.get HPACK_STATIC_VALS ((1 : Int64) + Int64.ofNat k) =
        .ok (HPACK_STATIC_VALS[k + 1]'(by rw [hpack_static_sizes.2]; omega)) := by
      rw [get_of_bounds HPACK_STATIC_VALS _ (by omega) hlv]
      congr 1; exact array_getElem_eq HPACK_STATIC_VALS hlv _ hi_nat
    unfold findStaticGo
    dsimp only
    rw [hgn]
    by_cases hn_eq : HPACK_STATIC_NAMES[k + 1]'(by rw [hpack_static_sizes.1]; omega) = name
    · simp only [hn_eq, beq_self_eq_true, ↓reduceIte, bind, Except.bind, hgv]
      by_cases hv_eq : HPACK_STATIC_VALS[k + 1]'(by rw [hpack_static_sizes.2]; omega) = val
      · simp only [hv_eq, beq_self_eq_true, ↓reduceIte]
        have hci_nat : (Hiss.cast ((1 : Int64) + Int64.ofNat k) : UInt64).toNat = k + 1 := hcu_nat
        refine ⟨(Hiss.cast ((1 : Int64) + Int64.ofNat k) : UInt64), true, rfl, ?_, by intro h; cases h⟩
        intro _
        refine ⟨by omega, by omega, ?_, ?_⟩
        · rw [array_getElem_eq HPACK_STATIC_NAMES (by rw [hpack_static_sizes.1]; omega)
            (by rw [hpack_static_sizes.1]; omega) hci_nat]; exact hn_eq
        · rw [array_getElem_eq HPACK_STATIC_VALS (by rw [hpack_static_sizes.2]; omega)
            (by rw [hpack_static_sizes.2]; omega) hci_nat]; exact hv_eq
      · simp only [beq_false_of_ne hv_eq, Bool.false_eq_true, ↓reduceIte]
        by_cases hz : nh = 0
        · have hnh' : (if (nh == 0) = true then (Hiss.cast ((1 : Int64) + Int64.ofNat k) : UInt64) else nh) =
              (Hiss.cast ((1 : Int64) + Int64.ofNat k) : UInt64) := by simp [hz]
          have hnh_inv : (Hiss.cast ((1 : Int64) + Int64.ofNat k) : UInt64) = 0 ∨
              (∃ (h1 : 1 ≤ (Hiss.cast ((1 : Int64) + Int64.ofNat k) : UInt64).toNat)
                 (h2 : (Hiss.cast ((1 : Int64) + Int64.ofNat k) : UInt64).toNat ≤ 61),
                HPACK_STATIC_NAMES[(Hiss.cast ((1 : Int64) + Int64.ofNat k) : UInt64).toNat]'(by rw [hpack_static_sizes.1]; omega) = name ∧
                HPACK_STATIC_VALS[(Hiss.cast ((1 : Int64) + Int64.ofNat k) : UInt64).toNat]'(by rw [hpack_static_sizes.2]; omega) ≠ val) := by
            right
            refine ⟨by omega, by omega, ?_, ?_⟩
            · rw [array_getElem_eq HPACK_STATIC_NAMES (by rw [hpack_static_sizes.1]; omega)
                (by rw [hpack_static_sizes.1]; omega) hcu_nat]; exact hn_eq
            · rw [array_getElem_eq HPACK_STATIC_VALS (by rw [hpack_static_sizes.2]; omega)
                (by rw [hpack_static_sizes.2]; omega) hcu_nat]; exact hv_eq
          have hne0 : (Hiss.cast ((1 : Int64) + Int64.ofNat k) : UInt64) ≠ 0 := by
            intro h0; have := congrArg UInt64.toNat h0; rw [hcu_nat] at this
            change k + 1 = 0 at this; omega
          obtain ⟨idx, ex, hrun, hex_t, hex_f⟩ := ih _ hks hnh_inv
          refine ⟨idx, ex, by rw [hnh']; exact hrun, hex_t, ?_⟩
          intro hf
          obtain ⟨hnex, hz_imp, hne_imp⟩ := hex_f hf
          refine ⟨?_, ?_, hne_imp⟩
          · intro j hj
            rcases List.mem_cons.mp hj with rfl | hj'
            · exact fun ⟨_, hv⟩ => hv_eq hv
            · exact hnex j hj'
          · intro hidx0; exact absurd (hz_imp hidx0).1 hne0
        · have hnh' : (if (nh == 0) = true then (Hiss.cast ((1 : Int64) + Int64.ofNat k) : UInt64) else nh) = nh := by
            simp [hz]
          obtain ⟨idx, ex, hrun, hex_t, hex_f⟩ := ih nh hks hnh
          refine ⟨idx, ex, by rw [hnh']; exact hrun, hex_t, ?_⟩
          intro hf
          obtain ⟨hnex, hz_imp, hne_imp⟩ := hex_f hf
          refine ⟨?_, ?_, hne_imp⟩
          · intro j hj
            rcases List.mem_cons.mp hj with rfl | hj'
            · exact fun ⟨_, hv⟩ => hv_eq hv
            · exact hnex j hj'
          · intro hidx0; exact absurd (hz_imp hidx0).1 hz
    · simp only [beq_false_of_ne hn_eq, Bool.false_eq_true, ↓reduceIte, bind, Except.bind]
      obtain ⟨idx, ex, hrun, hex_t, hex_f⟩ := ih nh hks hnh
      refine ⟨idx, ex, hrun, hex_t, ?_⟩
      intro hf
      obtain ⟨hnex, hz_imp, hne_imp⟩ := hex_f hf
      refine ⟨?_, ?_, hne_imp⟩
      · intro j hj
        rcases List.mem_cons.mp hj with rfl | hj'
        · exact fun ⟨hn, _⟩ => hn_eq hn
        · exact hnex j hj'
      · intro hidx0
        obtain ⟨hnh0, hnone⟩ := hz_imp hidx0
        refine ⟨hnh0, ?_⟩
        intro j hj
        rcases List.mem_cons.mp hj with rfl | hj'
        · exact hn_eq
        · exact hnone j hj'

private theorem find_static_forIn_eq (name val : Array UInt8) (ks : List Nat) (nh : UInt64) :
    (match
      forIn (m := Res) ks ((none : Option (UInt64 × Bool)), nh) fun _h3 __s =>
        match Hiss.get HPACK_STATIC_NAMES (1 + Int64.ofNat _h3) with
        | Except.error err => Except.error err
        | Except.ok v =>
          if (!(v == name)) = true then Except.ok (ForInStep.yield (none, __s.snd))
          else
            match Hiss.get HPACK_STATIC_VALS (1 + Int64.ofNat _h3) with
            | Except.error err => Except.error err
            | Except.ok v =>
              if (v == val) = true then
                Except.ok (ForInStep.done (some (Hiss.cast (1 + Int64.ofNat _h3), true), __s.snd))
              else
                if (__s.snd == 0) = true then
                  Except.ok (ForInStep.yield (none, Hiss.cast (1 + Int64.ofNat _h3)))
                else
                  Except.ok (ForInStep.yield (none, __s.snd)) with
      | Except.error err => Except.error err
      | Except.ok v =>
        match v.fst with
        | some r => Except.ok r
        | none => Except.ok (v.snd, false)) = findStaticGo name val ks nh := by
  induction ks generalizing nh with
  | nil => rfl
  | cons k ks ih =>
    unfold findStaticGo
    dsimp only
    rw [List.forIn_cons]
    cases h1 : Hiss.get HPACK_STATIC_NAMES (1 + Int64.ofNat k) with
    | error e => rfl
    | ok nm =>
      dsimp only [bind, Except.bind, pure, Except.pure]
      cases hnm : (nm == name)
      · simp only [Bool.not_false, Bool.false_eq_true, ↓reduceIte]
        exact ih nh
      · simp only [Bool.not_true, Bool.false_eq_true, ↓reduceIte]
        cases h2 : Hiss.get HPACK_STATIC_VALS (1 + Int64.ofNat k) with
        | error e => rfl
        | ok vl =>
          dsimp only
          cases hvl : (vl == val)
          · simp only [Bool.false_eq_true, ↓reduceIte]
            cases hz : (nh == 0)
            · simp only [Bool.false_eq_true, ↓reduceIte]
              exact ih nh
            · simp only [↓reduceIte]
              exact ih (Hiss.cast (1 + Int64.ofNat k) : UInt64)
          · simp only [↓reduceIte]

private theorem hpack_find_static_no_hint_eq (name val : Array UInt8) :
    hpack_find_static name val 0 = findStaticGo name val (List.range 61) 0 := by
  unfold hpack_find_static
  have hcast_c : (Hiss.cast HPACK_STATIC_COUNT : UInt8) = 61 := by decide
  have h0 : ((0 : UInt8) >= 1 && (0 : UInt8) <= (61 : UInt8)) = false := by decide
  have hrange : Hiss.rangeCount 1 62 = 61 := by decide
  rw [hcast_c, h0]
  simp only [Bool.false_eq_true, ↓reduceIte]
  rw [hrange, Std.Legacy.Range.forIn_eq_forIn_range', ← List.range_eq_range',
    show [:61].size = 61 by decide]
  rw [← find_static_forIn_eq name val (List.range 61) 0]
  dsimp only [bind, Except.bind, pure, Except.pure]
  have hfe : ∀ {l : List Nat} {init : Option (UInt64 × Bool) × UInt64}
      {f g : Nat → (Option (UInt64 × Bool) × UInt64) → Res (ForInStep (Option (UInt64 × Bool) × UInt64))},
      (∀ k s, f k s = g k s) → forIn (m := Res) l init f = forIn (m := Res) l init g := by
    intro l init f g h; rw [show f = g from funext fun k => funext fun s => h k s]
  split
  · rename_i e1 h1
    symm; split
    · rename_i e2 h2
      have h12 : (Except.error e1 : Res (Option (UInt64 × Bool) × UInt64)) = Except.error e2 := by
        rw [← h1, ← h2]; apply hfe; intro k __s
        cases Hiss.get HPACK_STATIC_NAMES (1 + Int64.ofNat k) with
        | error _ => rfl
        | ok v0 =>
          dsimp only
          cases (v0 == name)
          · rfl
          · cases Hiss.get HPACK_STATIC_VALS (1 + Int64.ofNat k) with
            | error _ => rfl
            | ok v2 => dsimp only
      cases h12; rfl
    · rename_i v2 h2
      have h12 : (Except.error e1 : Res (Option (UInt64 × Bool) × UInt64)) = Except.ok v2 := by
        rw [← h1, ← h2]; apply hfe; intro k __s
        cases Hiss.get HPACK_STATIC_NAMES (1 + Int64.ofNat k) with
        | error _ => rfl
        | ok v0 =>
          dsimp only
          cases (v0 == name)
          · rfl
          · cases Hiss.get HPACK_STATIC_VALS (1 + Int64.ofNat k) with
            | error _ => rfl
            | ok v2 => dsimp only
      cases h12
  · rename_i v1 h1
    symm; split
    · rename_i e2 h2
      have h12 : (Except.ok v1 : Res (Option (UInt64 × Bool) × UInt64)) = Except.error e2 := by
        rw [← h1, ← h2]; apply hfe; intro k __s
        cases Hiss.get HPACK_STATIC_NAMES (1 + Int64.ofNat k) with
        | error _ => rfl
        | ok v0 =>
          dsimp only
          cases (v0 == name)
          · rfl
          · cases Hiss.get HPACK_STATIC_VALS (1 + Int64.ofNat k) with
            | error _ => rfl
            | ok v2 => dsimp only
      cases h12
    · rename_i v2 h2
      have h12 : (Except.ok v1 : Res (Option (UInt64 × Bool) × UInt64)) = Except.ok v2 := by
        rw [← h1, ← h2]; apply hfe; intro k __s
        cases Hiss.get HPACK_STATIC_NAMES (1 + Int64.ofNat k) with
        | error _ => rfl
        | ok v0 =>
          dsimp only
          cases (v0 == name)
          · rfl
          · cases Hiss.get HPACK_STATIC_VALS (1 + Int64.ofNat k) with
            | error _ => rfl
            | ok v2 => dsimp only
      cases h12; cases v1.fst <;> rfl

theorem hpack_find_static_total_and_correct (name val : Array UInt8) (hint_idx : UInt8) :
    ∃ idx exact,
      hpack_find_static name val hint_idx = .ok (idx, exact) ∧
      (idx = 0 ∨ (1 ≤ idx.toNat ∧ idx.toNat ≤ 61)) ∧
      (exact = true →
        ∃ (h1 : 1 ≤ idx.toNat) (h2 : idx.toNat ≤ 61),
          HPACK_STATIC_NAMES[idx.toNat]'(by rw [hpack_static_sizes.1]; omega) = name ∧
          HPACK_STATIC_VALS[idx.toNat]'(by rw [hpack_static_sizes.2]; omega) = val) ∧
      (exact = false →
        (∀ i, ∀ h1 : 1 ≤ i, ∀ h2 : i ≤ 61,
          ¬(HPACK_STATIC_NAMES[i]'(by rw [hpack_static_sizes.1]; omega) = name ∧
            HPACK_STATIC_VALS[i]'(by rw [hpack_static_sizes.2]; omega) = val)) ∧
        (idx = 0 →
          ∀ i, ∀ h1 : 1 ≤ i, ∀ h2 : i ≤ 61,
            HPACK_STATIC_NAMES[i]'(by rw [hpack_static_sizes.1]; omega) ≠ name) ∧
        (idx ≠ 0 →
          ∃ (h1 : 1 ≤ idx.toNat) (h2 : idx.toNat ≤ 61),
            HPACK_STATIC_NAMES[idx.toNat]'(by rw [hpack_static_sizes.1]; omega) = name ∧
            HPACK_STATIC_VALS[idx.toNat]'(by rw [hpack_static_sizes.2]; omega) ≠ val)) := by
  have hscan : ∃ idx exact,
      findStaticGo name val (List.range 61) 0 = .ok (idx, exact) ∧
      (idx = 0 ∨ (1 ≤ idx.toNat ∧ idx.toNat ≤ 61)) ∧
      (exact = true →
        ∃ (h1 : 1 ≤ idx.toNat) (h2 : idx.toNat ≤ 61),
          HPACK_STATIC_NAMES[idx.toNat]'(by rw [hpack_static_sizes.1]; omega) = name ∧
          HPACK_STATIC_VALS[idx.toNat]'(by rw [hpack_static_sizes.2]; omega) = val) ∧
      (exact = false →
        (∀ i, ∀ h1 : 1 ≤ i, ∀ h2 : i ≤ 61,
          ¬(HPACK_STATIC_NAMES[i]'(by rw [hpack_static_sizes.1]; omega) = name ∧
            HPACK_STATIC_VALS[i]'(by rw [hpack_static_sizes.2]; omega) = val)) ∧
        (idx = 0 →
          ∀ i, ∀ h1 : 1 ≤ i, ∀ h2 : i ≤ 61,
            HPACK_STATIC_NAMES[i]'(by rw [hpack_static_sizes.1]; omega) ≠ name) ∧
        (idx ≠ 0 →
          ∃ (h1 : 1 ≤ idx.toNat) (h2 : idx.toNat ≤ 61),
            HPACK_STATIC_NAMES[idx.toNat]'(by rw [hpack_static_sizes.1]; omega) = name ∧
            HPACK_STATIC_VALS[idx.toNat]'(by rw [hpack_static_sizes.2]; omega) ≠ val)) := by
    obtain ⟨idx, ex, hrun, hex_t, hex_f⟩ :=
      findStaticGo_spec name val (List.range 61) 0
        (fun k hk => List.mem_range.mp hk) (Or.inl rfl)
    refine ⟨idx, ex, hrun, ?_, hex_t, ?_⟩
    · cases ex
      · by_cases hz : idx = 0
        · exact Or.inl hz
        · obtain ⟨hb1, hb2, _⟩ := (hex_f rfl).2.2 hz; exact Or.inr ⟨hb1, hb2⟩
      · obtain ⟨hb1, hb2, _⟩ := hex_t rfl; exact Or.inr ⟨hb1, hb2⟩
    · intro hf
      obtain ⟨hnex, hz, hne⟩ := hex_f hf
      refine ⟨?_, ?_, hne⟩
      · intro i h1 h2
        have := hnex (i - 1) (List.mem_range.mpr (by omega))
        simpa [show i - 1 + 1 = i by omega] using this
      · intro hidx0 i h1 h2
        have := (hz hidx0).2 (i - 1) (List.mem_range.mpr (by omega))
        simpa [show i - 1 + 1 = i by omega] using this
  have hzero := hpack_find_static_no_hint_eq name val
  have hcast_c : (Hiss.cast HPACK_STATIC_COUNT : UInt8) = 61 := by decide
  have h0_f : ((0 : UInt8) >= 1 && (0 : UInt8) <= (61 : UInt8)) = false := by decide
  have hfall : hpack_find_static name val hint_idx = hpack_find_static name val 0 ∨
      (1 ≤ hint_idx.toNat ∧ hint_idx.toNat ≤ 61 ∧
        ∃ hlt_n : (Hiss.cast hint_idx : Int64).toInt.toNat < HPACK_STATIC_NAMES.size,
        ∃ hlt_v : (Hiss.cast hint_idx : Int64).toInt.toNat < HPACK_STATIC_VALS.size,
          HPACK_STATIC_NAMES[(Hiss.cast hint_idx : Int64).toInt.toNat]'hlt_n = name ∧
          HPACK_STATIC_VALS[(Hiss.cast hint_idx : Int64).toInt.toNat]'hlt_v = val ∧
          hpack_find_static name val hint_idx =
            .ok ((Hiss.cast (Hiss.cast hint_idx : Int64) : UInt64), true)) := by
    by_cases hh : ((hint_idx >= 1) && (hint_idx <= (61 : UInt8))) = true
    · have hh' : 1 ≤ hint_idx.toNat ∧ hint_idx.toNat ≤ 61 := by
        simp only [Bool.and_eq_true, decide_eq_true_eq] at hh
        exact ⟨UInt8.le_iff_toNat_le.mp hh.1, UInt8.le_iff_toNat_le.mp hh.2⟩
      have hti : (Hiss.cast hint_idx : Int64).toInt = (hint_idx.toNat : Int) :=
        cast_u8_i64_toInt hint_idx
      have hlt_n : (Hiss.cast hint_idx : Int64).toInt.toNat < HPACK_STATIC_NAMES.size := by
        rw [hpack_static_sizes.1]; omega
      have hlt_v : (Hiss.cast hint_idx : Int64).toInt.toNat < HPACK_STATIC_VALS.size := by
        rw [hpack_static_sizes.2]; omega
      by_cases hn_h : HPACK_STATIC_NAMES[(Hiss.cast hint_idx : Int64).toInt.toNat]'hlt_n = name
      · by_cases hv_h : HPACK_STATIC_VALS[(Hiss.cast hint_idx : Int64).toInt.toNat]'hlt_v = val
        · right
          refine ⟨hh'.1, hh'.2, hlt_n, hlt_v, hn_h, hv_h, ?_⟩
          unfold hpack_find_static
          simp only [hcast_c, hh, ↓reduceIte,
            get_of_bounds HPACK_STATIC_NAMES (Hiss.cast hint_idx : Int64) (by omega) hlt_n,
            get_of_bounds HPACK_STATIC_VALS (Hiss.cast hint_idx : Int64) (by omega) hlt_v,
            hn_h, hv_h, beq_self_eq_true, bind, Except.bind, pure, Except.pure]
        · left
          unfold hpack_find_static
          simp only [hcast_c, hh, h0_f, Bool.false_eq_true, ↓reduceIte,
            get_of_bounds HPACK_STATIC_NAMES (Hiss.cast hint_idx : Int64) (by omega) hlt_n,
            get_of_bounds HPACK_STATIC_VALS (Hiss.cast hint_idx : Int64) (by omega) hlt_v,
            hn_h, beq_self_eq_true, beq_false_of_ne hv_h, bind, Except.bind, pure, Except.pure]
      · left
        unfold hpack_find_static
        simp only [hcast_c, hh, h0_f, Bool.false_eq_true, ↓reduceIte,
          get_of_bounds HPACK_STATIC_NAMES (Hiss.cast hint_idx : Int64) (by omega) hlt_n,
          beq_false_of_ne hn_h, bind, Except.bind, pure, Except.pure]
    · left
      unfold hpack_find_static
      simp only [hcast_c, hh, h0_f, Bool.false_eq_true, ↓reduceIte]
  rcases hfall with hf | ⟨h1, h2, hlt_n, hlt_v, hn_h, hv_h, heq⟩
  · rw [hf, hzero]; exact hscan
  · have hti : (Hiss.cast hint_idx : Int64).toInt = (hint_idx.toNat : Int) :=
      cast_u8_i64_toInt hint_idx
    have hcu_nat : (Hiss.cast (Hiss.cast hint_idx : Int64) : UInt64).toNat = hint_idx.toNat := by
      rw [cast_i64_u64_toNat_lt62 _ (by omega) (by omega)]; omega
    rw [heq]
    refine ⟨(Hiss.cast (Hiss.cast hint_idx : Int64) : UInt64), true, rfl,
      Or.inr ⟨by omega, by omega⟩, ?_, by intro h; cases h⟩
    intro _
    refine ⟨by omega, by omega, ?_, ?_⟩
    · have he : (Hiss.cast (Hiss.cast hint_idx : Int64) : UInt64).toNat =
          (Hiss.cast hint_idx : Int64).toNatClampNeg := by
        rw [Int64.toNatClampNeg]; omega
      have := array_getElem_eq HPACK_STATIC_NAMES (by rw [hpack_static_sizes.1]; omega)
        (by rw [Int64.toNatClampNeg]; exact hlt_n) he
      rw [this]; exact hn_h
    · have he : (Hiss.cast (Hiss.cast hint_idx : Int64) : UInt64).toNat =
          (Hiss.cast hint_idx : Int64).toNatClampNeg := by
        rw [Int64.toNatClampNeg]; omega
      have := array_getElem_eq HPACK_STATIC_VALS (by rw [hpack_static_sizes.2]; omega)
        (by rw [Int64.toNatClampNeg]; exact hlt_v) he
      rw [this]; exact hv_h

-- ---- SparEffect: ProtoError fatal/H2/HTTP status mappings ------------------

theorem is_fatal_proto_err_iff (err : WingModels.SparEffect.ProtoError) :
    WingModels.SparEffect.is_fatal_proto_err err = true ↔
      err ≠ WingModels.SparEffect.ProtoError.None ∧
      err ≠ WingModels.SparEffect.ProtoError.Incomplete := by
  cases err <;> decide

theorem proto_err_to_h2_code_rfc9113 (err : WingModels.SparEffect.ProtoError) :
    let c := WingModels.SparEffect.proto_err_to_h2_code err
    c = WingModels.SparEffect.H2_ERR_NO_ERROR ∨
    c = WingModels.SparEffect.H2_ERR_PROTOCOL_ERROR ∨
    c = WingModels.SparEffect.H2_ERR_INTERNAL_ERROR ∨
    c = WingModels.SparEffect.H2_ERR_FLOW_CONTROL_ERROR ∨
    c = WingModels.SparEffect.H2_ERR_SETTINGS_TIMEOUT ∨
    c = WingModels.SparEffect.H2_ERR_FRAME_SIZE_ERROR ∨
    c = WingModels.SparEffect.H2_ERR_COMPRESSION_ERROR ∨
    c = WingModels.SparEffect.H2_ERR_ENHANCE_YOUR_CALM := by
  cases err <;> decide

theorem proto_err_to_h2_code_zero_iff (err : WingModels.SparEffect.ProtoError) :
    WingModels.SparEffect.proto_err_to_h2_code err = WingModels.SparEffect.H2_ERR_NO_ERROR ↔
      err = WingModels.SparEffect.ProtoError.None ∨
      err = WingModels.SparEffect.ProtoError.Incomplete ∨
      err = WingModels.SparEffect.ProtoError.PeerClosed := by
  cases err <;> decide

theorem proto_err_to_http_status_valid (err : WingModels.SparEffect.ProtoError) :
    let s := WingModels.SparEffect.proto_err_to_http_status err
    s = 0 ∨ s = 400 ∨ s = 408 ∨ s = 413 ∨ s = 429 ∨ s = 431 ∨ s = 500 := by
  cases err <;> decide

theorem proto_err_to_http_status_zero_iff (err : WingModels.SparEffect.ProtoError) :
    WingModels.SparEffect.proto_err_to_http_status err = 0 ↔
      err = WingModels.SparEffect.ProtoError.None ∨
      err = WingModels.SparEffect.ProtoError.Incomplete ∨
      err = WingModels.SparEffect.ProtoError.PeerClosed := by
  cases err <;> decide

theorem proto_err_nonfatal_safe (err : WingModels.SparEffect.ProtoError)
    (h : WingModels.SparEffect.is_fatal_proto_err err = false) :
    WingModels.SparEffect.proto_err_to_h2_code err = WingModels.SparEffect.H2_ERR_NO_ERROR ∧
    WingModels.SparEffect.proto_err_to_http_status err = 0 := by
  cases err <;> simp_all [WingModels.SparEffect.is_fatal_proto_err,
    WingModels.SparEffect.proto_err_to_h2_code,
    WingModels.SparEffect.proto_err_to_http_status,
    WingModels.SparEffect.H2_ERR_NO_ERROR, Id.run, pure, Pure.pure]

theorem proto_err_fatal_wire_codes_nonzero (err : WingModels.SparEffect.ProtoError)
    (hf : WingModels.SparEffect.is_fatal_proto_err err = true)
    (hp : err ≠ WingModels.SparEffect.ProtoError.PeerClosed) :
    WingModels.SparEffect.proto_err_to_h2_code err ≠ 0 ∧
    400 ≤ (WingModels.SparEffect.proto_err_to_http_status err).toInt ∧
    (WingModels.SparEffect.proto_err_to_http_status err).toInt ≤ 500 := by
  cases err <;> simp_all [WingModels.SparEffect.is_fatal_proto_err,
    WingModels.SparEffect.proto_err_to_h2_code,
    WingModels.SparEffect.proto_err_to_http_status,
    WingModels.SparEffect.H2_ERR_PROTOCOL_ERROR,
    WingModels.SparEffect.H2_ERR_FRAME_SIZE_ERROR, WingModels.SparEffect.H2_ERR_FLOW_CONTROL_ERROR,
    WingModels.SparEffect.H2_ERR_COMPRESSION_ERROR, WingModels.SparEffect.H2_ERR_ENHANCE_YOUR_CALM,
    WingModels.SparEffect.H2_ERR_SETTINGS_TIMEOUT, WingModels.SparEffect.H2_ERR_INTERNAL_ERROR,
    WingModels.SparEffect.HTTP_STATUS_BAD_REQUEST, WingModels.SparEffect.HTTP_STATUS_HDRS_TOO_LARGE,
    WingModels.SparEffect.HTTP_STATUS_CONTENT_TOO_LARGE,
    WingModels.SparEffect.HTTP_STATUS_TOO_MANY_REQUESTS,
    WingModels.SparEffect.HTTP_STATUS_REQUEST_TIMEOUT,
    WingModels.SparEffect.HTTP_STATUS_INTERNAL_ERROR,
    Id.run, pure, Pure.pure] <;> decide

-- ---- SparHpack: RFC 7541 Section 5.1 integer decoding ----------------------

-- RFC 7541 Appendix C.1.1 / C.1.2 / C.1.3 test vectors
#guard hpack_decode_int #[0x0A] 0 5 == .ok (10, true, 1)
#guard hpack_decode_int #[0x1F, 0x9A, 0x0A] 0 5 == .ok (1337, true, 3)
#guard hpack_decode_int #[0x2A] 0 8 == .ok (42, true, 1)
-- Truncated continuation leaves idx unchanged
#guard hpack_decode_int #[0x1F, 0x9A] 0 5 == .ok (0, false, 0)
-- Shift overflow guard (FIND-401)
#guard hpack_decode_int #[0x1F, 0xFF, 0xFF, 0xFF, 0xFF, 0x10] 0 5 == .ok (0, false, 0)

theorem hpack_decode_int_bad_prefix (src : Array UInt8) (idx : Int64) (p : UInt8)
    (h : p < 1 ∨ p > 8) :
    hpack_decode_int src idx p = .ok (0, false, idx) := by
  unfold hpack_decode_int
  have hcond :
      ¬((((idx >= 0) && (idx < Hiss.len src)) && (p >= 1)) && (p <= 8)) = true := by
    simp only [Bool.and_eq_true, decide_eq_true_eq]
    intro ⟨⟨_, h1⟩, h2⟩
    rcases h with hlt | hgt
    · exact absurd hlt (UInt8.not_lt.mpr h1)
    · exact absurd hgt (UInt8.not_lt.mpr h2)
  simp [hcond, pure, Except.pure]

theorem hpack_decode_int_out_of_bounds (src : Array UInt8) (idx : Int64) (p : UInt8)
    (h : idx < 0 ∨ idx ≥ Hiss.len src) :
    hpack_decode_int src idx p = .ok (0, false, idx) := by
  unfold hpack_decode_int
  have hcond :
      ¬((((idx >= 0) && (idx < Hiss.len src)) && (p >= 1)) && (p <= 8)) = true := by
    simp only [Bool.and_eq_true, decide_eq_true_eq]
    intro ⟨⟨⟨h0, h1⟩, _⟩, _⟩
    rcases h with hneg | hge
    · exact absurd hneg (Int64.not_lt.mpr h0)
    · exact absurd h1 (Int64.not_lt.mpr hge)
  simp [hcond, pure, Except.pure]

-- ---- SparHpack: 128-bit skip bitset ----------------------------------------

private theorem u64_bit_get_set_same (lo : UInt64) (k : UInt64) (hk : k.toNat < 64) :
    ((lo ||| Hiss.shl 1 k) &&& Hiss.shl 1 k) ≠ 0 := by
  have hm : k.toNat % 64 = k.toNat := Nat.mod_eq_of_lt hk
  have hsh : Hiss.shl (1 : UInt64) k = (1 : UInt64) <<< (UInt64.ofNat (k.toNat % 64)) := by
    simpa [Hiss.shl, ShiftCount.toIntCount] using shl_u64_nat_eq (1 : UInt64) k.toNat
  rw [hsh, hm]
  have hne : (1 : UInt64) <<< UInt64.ofNat k.toNat ≠ 0 := by
    intro h0
    have ht := congrArg UInt64.toNat h0
    have hk_nat : (UInt64.ofNat k.toNat).toNat = k.toNat := by
      change (k.toNat % 2 ^ 64) = k.toNat
      exact Nat.mod_eq_of_lt (by omega)
    rw [UInt64.toNat_shiftLeft, show (1 : UInt64).toNat = 1 from rfl,
      hk_nat, Nat.mod_eq_of_lt hk, Nat.shiftLeft_eq, Nat.one_mul,
      Nat.mod_eq_of_lt (Nat.pow_lt_pow_right (by omega) hk)] at ht
    have hpos : 0 < 2 ^ k.toNat := Nat.pow_pos (by omega)
    change 2 ^ k.toNat = 0 at ht
    omega
  intro hzero
  have habs : (lo ||| ((1 : UInt64) <<< UInt64.ofNat k.toNat)) &&&
      ((1 : UInt64) <<< UInt64.ofNat k.toNat) =
      (1 : UInt64) <<< UInt64.ofNat k.toNat := by
    apply UInt64.eq_of_toBitVec_eq; apply BitVec.eq_of_getLsbD_eq; intro i hi
    simp only [UInt64.toBitVec_and, UInt64.toBitVec_or, BitVec.getLsbD_and, BitVec.getLsbD_or]
    cases (((1 : UInt64) <<< UInt64.ofNat k.toNat).toBitVec.getLsbD i) <;> simp
  rw [habs] at hzero
  exact hne hzero

private theorem u64_bit_get_set_other (lo : UInt64) (k j : UInt64)
    (hk : k.toNat < 64) (hj : j.toNat < 64) (hne : k ≠ j) :
    ((lo ||| Hiss.shl 1 k) &&& Hiss.shl 1 j) = (lo &&& Hiss.shl 1 j) := by
  have hk_sh : Hiss.shl (1 : UInt64) k = (1 : UInt64) <<< (UInt64.ofNat k.toNat) := by
    simpa [Hiss.shl, ShiftCount.toIntCount, Nat.mod_eq_of_lt hk] using
      shl_u64_nat_eq (1 : UInt64) k.toNat
  have hj_sh : Hiss.shl (1 : UInt64) j = (1 : UInt64) <<< (UInt64.ofNat j.toNat) := by
    simpa [Hiss.shl, ShiftCount.toIntCount, Nat.mod_eq_of_lt hj] using
      shl_u64_nat_eq (1 : UInt64) j.toNat
  rw [hk_sh, hj_sh]
  have hne_nat : k.toNat ≠ j.toNat := fun h =>
    hne (UInt64.eq_of_toBitVec_eq (BitVec.eq_of_toNat_eq h))
  have hdisj : ((1 : UInt64) <<< UInt64.ofNat k.toNat) &&&
      ((1 : UInt64) <<< UInt64.ofNat j.toNat) = 0 := by
    apply UInt64.eq_of_toBitVec_eq
    apply BitVec.eq_of_toNat_eq
    have hkn : (UInt64.ofNat k.toNat).toNat = k.toNat := by
      change k.toNat % 2 ^ 64 = k.toNat; exact Nat.mod_eq_of_lt (by omega)
    have hjn : (UInt64.ofNat j.toNat).toNat = j.toNat := by
      change j.toNat % 2 ^ 64 = j.toNat; exact Nat.mod_eq_of_lt (by omega)
    change (((1 : UInt64) <<< UInt64.ofNat k.toNat).toNat &&&
      ((1 : UInt64) <<< UInt64.ofNat j.toNat).toNat) = 0
    rw [UInt64.toNat_shiftLeft, UInt64.toNat_shiftLeft,
      show (1 : UInt64).toNat = 1 from rfl, hkn, hjn,
      Nat.mod_eq_of_lt hk, Nat.mod_eq_of_lt hj,
      Nat.shiftLeft_eq, Nat.shiftLeft_eq, Nat.one_mul, Nat.one_mul,
      Nat.mod_eq_of_lt (Nat.pow_lt_pow_right (by omega) hk),
      Nat.mod_eq_of_lt (Nat.pow_lt_pow_right (by omega) hj)]
    apply Nat.eq_of_testBit_eq
    intro i
    simp [Nat.testBit_and, Nat.testBit_two_pow]
    intro hi1 hi2
    exact absurd (hi1.trans hi2.symm) hne_nat
  calc
    (lo ||| ((1 : UInt64) <<< UInt64.ofNat k.toNat)) &&& ((1 : UInt64) <<< UInt64.ofNat j.toNat)
      = (lo &&& ((1 : UInt64) <<< UInt64.ofNat j.toNat)) |||
        (((1 : UInt64) <<< UInt64.ofNat k.toNat) &&& ((1 : UInt64) <<< UInt64.ofNat j.toNat)) := by
          apply UInt64.eq_of_toBitVec_eq; apply BitVec.eq_of_getLsbD_eq; intro i hi
          simp only [UInt64.toBitVec_and, UInt64.toBitVec_or, BitVec.getLsbD_and, BitVec.getLsbD_or]
          cases lo.toBitVec.getLsbD i <;>
            cases ((1 : UInt64) <<< UInt64.ofNat k.toNat).toBitVec.getLsbD i <;>
            cases ((1 : UInt64) <<< UInt64.ofNat j.toNat).toBitVec.getLsbD i <;> simp
    _ = (lo &&& ((1 : UInt64) <<< UInt64.ofNat j.toNat)) := by
          rw [hdisj]; apply UInt64.eq_of_toBitVec_eq; apply BitVec.eq_of_getLsbD_eq; intro i _; simp

private theorem cast_i64_u64_toNat_lt64 (x : Int64) (h0 : 0 ≤ x.toInt) (h1 : x.toInt < 64) :
    (Hiss.cast x : UInt64).toNat = x.toInt.toNat := by
  rw [cast_i64_u64_eq]
  change x.toBitVec.toNat = x.toBitVec.toInt.toNat
  rw [BitVec.toInt_eq_toNat_bmod]
  have hx := x.toBitVec.isLt
  have h0' : 0 ≤ x.toBitVec.toInt := h0
  have h1' : x.toBitVec.toInt < 64 := h1
  rw [BitVec.toInt_eq_toNat_bmod] at h0' h1'
  unfold Int.bmod at h0' h1' ⊢
  dsimp only at h0' h1' ⊢
  split at h0' <;> split at h1' <;> split <;> omega

theorem hpack_bit_set_out_of_range (lo hi : UInt64) (idx : Int64)
    (h : idx < 0 ∨ idx ≥ 128) :
    hpack_bit_set lo hi idx = (lo, hi) ∧ hpack_bit_get lo hi idx = false := by
  have hcond : ¬((idx >= 0) && (idx < 128)) = true := by
    simp only [Bool.and_eq_true, decide_eq_true_eq]
    intro ⟨h0, h1⟩
    rcases h with hn | hg
    · exact absurd hn (Int64.not_lt.mpr h0)
    · exact absurd h1 (Int64.not_lt.mpr hg)
  simp [hpack_bit_set, hpack_bit_get, hcond, Id.run, pure, Pure.pure]

theorem hpack_bit_set_get_same (lo hi : UInt64) (idx : Int64)
    (h0 : idx ≥ 0) (h1 : idx < 128) :
    let (lo', hi') := hpack_bit_set lo hi idx
    hpack_bit_get lo' hi' idx = true := by
  have h0i : 0 ≤ idx.toInt := by
    have := Int64.le_iff_toInt_le.mp h0
    have hz : (0 : Int64).toInt = 0 := by decide
    omega
  have h1i : idx.toInt < 128 := by
    have := Int64.lt_iff_toInt_lt.mp h1
    have h128 : (128 : Int64).toInt = 128 := by decide
    omega
  have hcond : ((idx >= 0) && (idx < 128)) = true := by
    simp only [Bool.and_eq_true, decide_eq_true_eq]; exact ⟨h0, h1⟩
  by_cases hlt : idx < 64
  · have h64i : idx.toInt < 64 := by
      have := Int64.lt_iff_toInt_lt.mp hlt
      have h64 : (64 : Int64).toInt = 64 := by decide
      omega
    have hk : (Hiss.cast idx : UInt64).toNat < 64 := by
      rw [cast_i64_u64_toNat_lt64 idx h0i h64i]; omega
    simp only [hpack_bit_set, hpack_bit_get, hcond, hlt, Id.run, pure, Pure.pure,
      Bool.not_true, Bool.false_eq_true, ↓reduceIte, bne_iff_ne]
    exact u64_bit_get_set_same lo (Hiss.cast idx : UInt64) hk
  · have hge64 : 64 ≤ idx.toInt := by
      have := Int64.not_lt.mp hlt
      have := Int64.le_iff_toInt_le.mp this
      have h64 : (64 : Int64).toInt = 64 := by decide
      omega
    have hsub_toInt : (idx - 64).toInt = idx.toInt - 64 := by
      have hsub_eq : (idx - 64).toBitVec = BitVec.ofInt 64 (idx.toInt - 64) := by
        apply BitVec.eq_of_toInt_eq
        rw [show (idx - 64).toBitVec = idx.toBitVec - (64 : Int64).toBitVec from rfl,
          BitVec.toInt_sub, BitVec.toInt_ofInt]
        have h64 : (64 : Int64).toBitVec.toInt = 64 := by decide
        rw [h64]
        rfl
      change (idx - 64).toBitVec.toInt = idx.toInt - 64
      rw [hsub_eq, BitVec.toInt_ofInt]
      unfold Int.bmod; dsimp only
      rw [Int.emod_eq_of_lt (by omega) (by omega)]
      split <;> omega
    have hk : (Hiss.cast (idx - 64) : UInt64).toNat < 64 := by
      rw [cast_i64_u64_toNat_lt64 (idx - 64) (by omega) (by omega)]; omega
    simp only [hpack_bit_set, hpack_bit_get, hcond, hlt, Id.run, pure, Pure.pure,
      Bool.not_true, Bool.false_eq_true, ↓reduceIte, bne_iff_ne]
    exact u64_bit_get_set_same hi (Hiss.cast (idx - 64) : UInt64) hk

-- ---- SparHpack: RFC 9113 Sections 8.1.3 & 8.3 pseudo-header role isolation -

theorem hpack_record_pseudo_rejects_trailers (st : HpackBlockState) (name val : Array UInt8)
    (hk : st.kind = HpackBlockKind.Trailers) :
    hpack_record_pseudo st name val = .ok (ProtoError.ProtocolError, st) := by
  simp [hpack_record_pseudo, hk, pure, Except.pure]

theorem hpack_record_pseudo_rejects_after_regular (st : HpackBlockState) (name val : Array UInt8)
    (hr : st.seen_regular = true) :
    hpack_record_pseudo st name val = .ok (ProtoError.ProtocolError, st) := by
  simp [hpack_record_pseudo, hr, pure, Except.pure]

theorem hpack_record_pseudo_rejects_empty_val (st : HpackBlockState) (name : Array UInt8) :
    hpack_record_pseudo st name #[] = .ok (ProtoError.ProtocolError, st) := by
  simp [hpack_record_pseudo, Hiss.len, pure, Except.pure]

theorem hpack_check_mandatory_pseudos_trailers (st : HpackBlockState)
    (hk : st.kind = HpackBlockKind.Trailers) :
    hpack_check_mandatory_pseudos st = ProtoError.None ↔ st.pseudo_mask = 0 := by
  simp [hpack_check_mandatory_pseudos, hk, Id.run, pure, Pure.pure]

theorem hpack_check_mandatory_pseudos_response (st : HpackBlockState)
    (hk : st.kind = HpackBlockKind.ResponseHeaders) :
    hpack_check_mandatory_pseudos st = ProtoError.None ↔
      st.pseudo_mask = HPACK_PSEUDO_STATUS := by
  simp [hpack_check_mandatory_pseudos, hk, Id.run, pure, Pure.pure]

theorem hpack_check_mandatory_pseudos_request_rejects_status (st : HpackBlockState)
    (hk : st.kind = HpackBlockKind.RequestHeaders)
    (hs : (st.pseudo_mask &&& HPACK_PSEUDO_STATUS) ≠ 0) :
    hpack_check_mandatory_pseudos st = ProtoError.ProtocolError := by
  simp [hpack_check_mandatory_pseudos, hk, hs, Id.run, pure, Pure.pure]

theorem hpack_check_mandatory_pseudos_request_requires_method (st : HpackBlockState)
    (hk : st.kind = HpackBlockKind.RequestHeaders)
    (hm : (st.pseudo_mask &&& HPACK_PSEUDO_METHOD) = 0) :
    hpack_check_mandatory_pseudos st = ProtoError.ProtocolError := by
  unfold hpack_check_mandatory_pseudos
  dsimp only [Id.run, pure, Pure.pure]
  simp only [hk, reduceCtorEq, beq_iff_eq, ↓reduceIte]
  by_cases hs : (st.pseudo_mask &&& HPACK_PSEUDO_STATUS) = 0 <;> simp [hs, hm]

theorem hpack_check_mandatory_pseudos_request_rejects_path_star_non_options (st : HpackBlockState)
    (hk : st.kind = HpackBlockKind.RequestHeaders)
    (hp : st.seen_path_star = true) (ho : st.seen_options = false) :
    hpack_check_mandatory_pseudos st = ProtoError.ProtocolError := by
  unfold hpack_check_mandatory_pseudos
  dsimp only [Id.run, pure, Pure.pure]
  simp only [hk, reduceCtorEq, beq_iff_eq, ↓reduceIte, hp, ho, Bool.not_false, Bool.and_self]
  by_cases hs : (st.pseudo_mask &&& HPACK_PSEUDO_STATUS) = 0 <;>
    by_cases hm : (st.pseudo_mask &&& HPACK_PSEUDO_METHOD) = 0 <;>
    simp [hs, hm]

#guard hpack_is_volatile #[58, 112, 97, 116, 104] == true -- ":path"
#guard hpack_is_volatile #[115, 101, 116, 45, 99, 111, 111, 107, 105, 101] == true -- "set-cookie"
#guard hpack_is_volatile #[99, 111, 110, 116, 101, 110, 116, 45, 116, 121, 112, 101] == false -- "content-type"

-- ---- SparQuill: full authority predicate characterization ------------------

theorem is_forbidden_authority_byte_iff (b : UInt8) :
    is_forbidden_authority_byte b = true ↔
      b ≤ 0x20 ∨ b ≥ 0x7F ∨ b = 47 ∨ b = 63 ∨ b = 35 ∨ b = 64 ∨ b = 44 ∨ b = 92 ∨
      b = 34 ∨ b = 60 ∨ b = 62 ∨ b = 94 ∨ b = 96 ∨ b = 123 ∨ b = 124 ∨ b = 125 := by
  unfold is_forbidden_authority_byte
  simp only [Id.run, pure, Pure.pure, Bool.or_eq_true, decide_eq_true_eq, beq_iff_eq, or_assoc]

private theorem authority_forIn_all_iff (xs : List UInt8) :
    (Id.run do
      for b in xs do
        if !(!(is_forbidden_authority_byte b)) then return false
      return true) = true ↔ ∀ b ∈ xs, is_forbidden_authority_byte b = false := by
  induction xs with
  | nil => simp [Id.run, List.forIn_nil, bind, pure, Pure.pure]
  | cons b bs ih =>
    cases hf : is_forbidden_authority_byte b
    · have hlhs :
          (Id.run do
            for y in b :: bs do
              if !(!(is_forbidden_authority_byte y)) then return false
            return true) =
          (Id.run do
            for y in bs do
              if !(!(is_forbidden_authority_byte y)) then return false
            return true) := by
        simp only [Id.run, List.forIn_cons, hf, Bool.not_false, Bool.not_true,
          Bool.false_eq_true, ↓reduceIte, bind, pure, Pure.pure]
      rw [hlhs, ih]
      constructor
      · intro h a ha
        rcases List.mem_cons.mp ha with rfl | ha'
        · exact hf
        · exact h a ha'
      · intro h a ha; exact h a (List.mem_cons_of_mem _ ha)
    · simp only [Id.run, List.forIn_cons, hf, Bool.not_true, Bool.not_false, ↓reduceIte,
        bind, pure, Pure.pure, Bool.false_eq_true, false_iff]
      intro hall
      have := hall b List.mem_cons_self
      rw [hf] at this; cases this

theorem is_valid_authority_iff (val : Array UInt8) (hsz : val.size < 2 ^ 63) :
    is_valid_authority val = true ↔
      val.size > 0 ∧ ∀ b ∈ val, is_forbidden_authority_byte b = false := by
  unfold is_valid_authority
  by_cases hne : Hiss.len val > 0
  · have hpos : val.size > 0 := by
      have := Int64.lt_iff_toInt_lt.mp hne
      rw [Hiss.len, int64_toInt_ofNat_lt hsz] at this
      change (0 : Int) < (val.size : Int) at this; omega
    simp only [Id.run, hne, decide_true, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
    rw [← Array.forIn_toList (m := Id)]
    change (Id.run do
      for b in val.toList do
        if !(!(is_forbidden_authority_byte b)) then return false
      return true) = true ↔ _
    rw [authority_forIn_all_iff val.toList]
    constructor
    · intro hall; exact ⟨hpos, fun b hb => hall b (by simpa using hb)⟩
    · intro ⟨_, hall⟩ b hb; exact hall b (by simpa using hb)
  · have h0 : ¬(val.size > 0) := by
      intro hpos
      have hlen_gt : Hiss.len val > 0 := by
        apply Int64.lt_iff_toInt_lt.mpr
        rw [Hiss.len, int64_toInt_ofNat_lt hsz]
        change (0 : Int) < (val.size : Int); omega
      exact hne hlen_gt
    simp [Id.run, hne, h0, pure, Pure.pure]

theorem is_valid_authority_rejects_forbidden_byte (val : Array UInt8) (b : UInt8)
    (hsz : val.size < 2 ^ 63) (hmem : b ∈ val) (hf : is_forbidden_authority_byte b = true) :
    is_valid_authority val = false := by
  cases hv : is_valid_authority val
  · rfl
  · have h := ((is_valid_authority_iff val hsz).mp hv).2 b hmem
    rw [hf] at h; cases h

-- ---- SparHpack: 128-bit bitset high-half read & non-interference -----------

private theorem int64_sub64_toInt (idx : Int64) (h0 : 64 ≤ idx.toInt) (h1 : idx.toInt < 128) :
    (idx - 64).toInt = idx.toInt - 64 := by
  have h64 : (64 : Int64).toInt = 64 := by decide
  exact (int64_sub_toInt_safe idx 64 (by omega) (by omega)).trans (by rw [h64])

theorem hpack_bit_get_hi_iff (lo hi : UInt64) (idx : Int64)
    (h0 : idx ≥ 64) (h1 : idx < 128) :
    hpack_bit_get lo hi idx = true ↔
      (hi &&& (Hiss.shl (1 : UInt64) (Hiss.cast (idx - 64) : UInt64))) ≠ 0 := by
  have h0i : 0 ≤ idx.toInt := by
    have := Int64.le_iff_toInt_le.mp h0
    have h64 : (64 : Int64).toInt = 64 := by decide
    omega
  have hge0 : idx ≥ 0 := Int64.le_iff_toInt_le.mpr (by
    have hz : (0 : Int64).toInt = 0 := by decide
    omega)
  have hcond : ((idx >= 0) && (idx < 128)) = true := by
    simp only [Bool.and_eq_true, decide_eq_true_eq]; exact ⟨hge0, h1⟩
  have hnotlt : ¬(idx < 64) := Int64.not_lt.mpr h0
  simp only [hpack_bit_get, hcond, hnotlt, Id.run, pure, Pure.pure,
    Bool.not_true, Bool.false_eq_true, ↓reduceIte, bne_iff_ne]

theorem hpack_bit_set_get_other (lo hi : UInt64) (i j : Int64)
    (hi0 : i ≥ 0) (hi1 : i < 128) (hne : i ≠ j) :
    let (lo', hi') := hpack_bit_set lo hi i
    hpack_bit_get lo' hi' j = hpack_bit_get lo hi j := by
  have hz : (0 : Int64).toInt = 0 := by decide
  have h64 : (64 : Int64).toInt = 64 := by decide
  have h128 : (128 : Int64).toInt = 128 := by decide
  have hi0i : 0 ≤ i.toInt := by have := Int64.le_iff_toInt_le.mp hi0; omega
  have hi1i : i.toInt < 128 := by have := Int64.lt_iff_toInt_lt.mp hi1; omega
  have hci : ((i >= 0) && (i < 128)) = true := by
    simp only [Bool.and_eq_true, decide_eq_true_eq]; exact ⟨hi0, hi1⟩
  have hne_i : i.toInt ≠ j.toInt := fun h => hne (by
    rw [← Int64.toBitVec_inj]; exact BitVec.eq_of_toInt_eq h)
  by_cases hcj : ((j >= 0) && (j < 128)) = true
  · have ⟨hj0, hj1⟩ : j ≥ 0 ∧ j < 128 := by
      simp only [Bool.and_eq_true, decide_eq_true_eq] at hcj; exact hcj
    have hj0i : 0 ≤ j.toInt := by have := Int64.le_iff_toInt_le.mp hj0; omega
    have hj1i : j.toInt < 128 := by have := Int64.lt_iff_toInt_lt.mp hj1; omega
    by_cases hlt_i : i < 64
    · have hi64 : i.toInt < 64 := by have := Int64.lt_iff_toInt_lt.mp hlt_i; omega
      by_cases hlt_j : j < 64
      · have hj64 : j.toInt < 64 := by have := Int64.lt_iff_toInt_lt.mp hlt_j; omega
        have hki : (Hiss.cast i : UInt64).toNat < 64 := by
          rw [cast_i64_u64_toNat_lt64 i hi0i hi64]; omega
        have hkj : (Hiss.cast j : UInt64).toNat < 64 := by
          rw [cast_i64_u64_toNat_lt64 j hj0i hj64]; omega
        have hkne : (Hiss.cast i : UInt64) ≠ (Hiss.cast j : UInt64) := by
          intro heq
          have := congrArg UInt64.toNat heq
          rw [cast_i64_u64_toNat_lt64 i hi0i hi64, cast_i64_u64_toNat_lt64 j hj0i hj64] at this
          omega
        simp only [hpack_bit_set, hpack_bit_get, hci, hcj, hlt_i, hlt_j,
          Id.run, pure, Pure.pure, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
        rw [u64_bit_get_set_other lo (Hiss.cast i : UInt64) (Hiss.cast j : UInt64) hki hkj hkne]
      · simp only [hpack_bit_set, hpack_bit_get, hci, hcj, hlt_i, hlt_j,
          Id.run, pure, Pure.pure, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
    · have hi64 : 64 ≤ i.toInt := by
        have := Int64.le_iff_toInt_le.mp (Int64.not_lt.mp hlt_i); omega
      by_cases hlt_j : j < 64
      · simp only [hpack_bit_set, hpack_bit_get, hci, hcj, hlt_i, hlt_j,
          Id.run, pure, Pure.pure, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
      · have hj64 : 64 ≤ j.toInt := by
          have := Int64.le_iff_toInt_le.mp (Int64.not_lt.mp hlt_j); omega
        have hsi : (i - 64).toInt = i.toInt - 64 := int64_sub64_toInt i hi64 hi1i
        have hsj : (j - 64).toInt = j.toInt - 64 := int64_sub64_toInt j hj64 hj1i
        have hki : (Hiss.cast (i - 64) : UInt64).toNat < 64 := by
          rw [cast_i64_u64_toNat_lt64 (i - 64) (by omega) (by omega)]; omega
        have hkj : (Hiss.cast (j - 64) : UInt64).toNat < 64 := by
          rw [cast_i64_u64_toNat_lt64 (j - 64) (by omega) (by omega)]; omega
        have hkne : (Hiss.cast (i - 64) : UInt64) ≠ (Hiss.cast (j - 64) : UInt64) := by
          intro heq
          have := congrArg UInt64.toNat heq
          rw [cast_i64_u64_toNat_lt64 (i - 64) (by omega) (by omega),
              cast_i64_u64_toNat_lt64 (j - 64) (by omega) (by omega)] at this
          omega
        simp only [hpack_bit_set, hpack_bit_get, hci, hcj, hlt_i, hlt_j,
          Id.run, pure, Pure.pure, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
        rw [u64_bit_get_set_other hi (Hiss.cast (i - 64) : UInt64) (Hiss.cast (j - 64) : UInt64)
          hki hkj hkne]
  · simp only [hpack_bit_set, hpack_bit_get, hcj, Id.run, pure, Pure.pure,
      Bool.not_false, ↓reduceIte]

-- ---- SparHpack: volatile header classification -----------------------------

theorem hpack_is_volatile_iff (name : Array UInt8) :
    hpack_is_volatile name = true ↔
      name = #[58, 112, 97, 116, 104] ∨
      name = #[97, 103, 101] ∨
      name = #[99, 111, 110, 116, 101, 110, 116, 45, 108, 101, 110, 103, 116, 104] ∨
      name = #[101, 116, 97, 103] ∨
      name = #[105, 102, 45, 109, 111, 100, 105, 102, 105, 101, 100, 45, 115, 105, 110, 99, 101] ∨
      name = #[105, 102, 45, 110, 111, 110, 101, 45, 109, 97, 116, 99, 104] ∨
      name = #[108, 111, 99, 97, 116, 105, 111, 110] ∨
      name = #[115, 101, 116, 45, 99, 111, 111, 107, 105, 101] := by
  unfold hpack_is_volatile
  simp only [Id.run, pure, Pure.pure, Bool.or_eq_true, beq_iff_eq, or_assoc]

-- ---- SparHpack: mandatory pseudo-headers (RFC 9113 Section 8.3 & RFC 8441) -

private theorem u8_req_base_implies_method (m : UInt8)
    (h : (m &&& ((HPACK_PSEUDO_METHOD ||| HPACK_PSEUDO_SCHEME) ||| HPACK_PSEUDO_PATH)) =
      ((HPACK_PSEUDO_METHOD ||| HPACK_PSEUDO_SCHEME) ||| HPACK_PSEUDO_PATH)) :
    (m &&& HPACK_PSEUDO_METHOD) ≠ 0 := by
  have hrb : ((HPACK_PSEUDO_METHOD ||| HPACK_PSEUDO_SCHEME) ||| HPACK_PSEUDO_PATH) = 11 := by
    decide
  have hpm : HPACK_PSEUDO_METHOD = 1 := by decide
  rw [hrb] at h; rw [hpm]
  intro h0
  have h1 := congrArg (fun x => x &&& (1 : UInt8)) h
  have hassoc : (m &&& 11) &&& (1 : UInt8) = m &&& (11 &&& 1) := by
    apply UInt8.eq_of_toBitVec_eq; apply BitVec.eq_of_getLsbD_eq; intro i _
    simp only [UInt8.toBitVec_and, BitVec.getLsbD_and, Bool.and_assoc]
  rw [hassoc, show (11 &&& 1 : UInt8) = 1 from by decide, h0] at h1
  exact absurd h1 (by decide)

theorem hpack_check_mandatory_pseudos_connect_exact (st : HpackBlockState)
    (hk : st.kind = HpackBlockKind.RequestHeaders)
    (hns : (st.pseudo_mask &&& HPACK_PSEUDO_STATUS) = 0)
    (hm : (st.pseudo_mask &&& HPACK_PSEUDO_METHOD) ≠ 0)
    (hp : ¬(st.seen_path_star = true ∧ st.seen_options = false))
    (hc : st.seen_connect = true)
    (hnp : (st.pseudo_mask &&& HPACK_PSEUDO_PROTOCOL) = 0) :
    hpack_check_mandatory_pseudos st =
      if (st.pseudo_mask &&& HPACK_PSEUDO_AUTHORITY) ≠ 0 ∧
         (st.pseudo_mask &&& (HPACK_PSEUDO_SCHEME ||| HPACK_PSEUDO_PATH)) = 0
      then ProtoError.None
      else ProtoError.ProtocolError := by
  have hns_b : ((st.pseudo_mask &&& HPACK_PSEUDO_STATUS) == 0) = true := beq_iff_eq.mpr hns
  have hm_b : ((st.pseudo_mask &&& HPACK_PSEUDO_METHOD) != 0) = true := bne_iff_ne.mpr hm
  have hnp_b : ((st.pseudo_mask &&& HPACK_PSEUDO_PROTOCOL) == 0) = true := beq_iff_eq.mpr hnp
  have hps_b : (st.seen_path_star && !st.seen_options) = false := by
    cases h1 : st.seen_path_star <;> cases h2 : st.seen_options <;> simp_all
  unfold hpack_check_mandatory_pseudos
  dsimp only [Id.run, pure, Pure.pure]
  simp only [hk, reduceCtorEq, beq_iff_eq, ↓reduceIte, hns_b, hm_b, hps_b, hc, hnp_b,
    Bool.not_true, Bool.and_self, Bool.false_eq_true]
  by_cases ha : (st.pseudo_mask &&& HPACK_PSEUDO_AUTHORITY) = 0 <;>
    by_cases hsp : (st.pseudo_mask &&& (HPACK_PSEUDO_SCHEME ||| HPACK_PSEUDO_PATH)) = 0 <;>
    simp [ha, hsp]

theorem hpack_check_mandatory_pseudos_request_requires_base (st : HpackBlockState)
    (hk : st.kind = HpackBlockKind.RequestHeaders)
    (hnc : ¬(st.seen_connect = true ∧ (st.pseudo_mask &&& HPACK_PSEUDO_PROTOCOL) = 0))
    (hbase : (st.pseudo_mask &&&
        ((HPACK_PSEUDO_METHOD ||| HPACK_PSEUDO_SCHEME) ||| HPACK_PSEUDO_PATH)) ≠
      ((HPACK_PSEUDO_METHOD ||| HPACK_PSEUDO_SCHEME) ||| HPACK_PSEUDO_PATH)) :
    hpack_check_mandatory_pseudos st = ProtoError.ProtocolError := by
  have hnc_b : (st.seen_connect && ((st.pseudo_mask &&& HPACK_PSEUDO_PROTOCOL) == 0)) = false := by
    cases hc : st.seen_connect
    · rfl
    · cases hp : ((st.pseudo_mask &&& HPACK_PSEUDO_PROTOCOL) == 0)
      · rfl
      · exact absurd ⟨hc, beq_iff_eq.mp hp⟩ hnc
  have hbase_b : ((st.pseudo_mask &&&
      ((HPACK_PSEUDO_METHOD ||| HPACK_PSEUDO_SCHEME) ||| HPACK_PSEUDO_PATH)) ==
      ((HPACK_PSEUDO_METHOD ||| HPACK_PSEUDO_SCHEME) ||| HPACK_PSEUDO_PATH)) = false :=
    beq_false_of_ne hbase
  unfold hpack_check_mandatory_pseudos
  dsimp only [Id.run, pure, Pure.pure]
  simp only [hk, reduceCtorEq, beq_iff_eq, ↓reduceIte]
  by_cases hns : ((st.pseudo_mask &&& HPACK_PSEUDO_STATUS) == 0) = true
  · simp only [hns, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
    by_cases hm : ((st.pseudo_mask &&& HPACK_PSEUDO_METHOD) != 0) = true
    · simp only [hm, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
      by_cases hps : (st.seen_path_star && !st.seen_options) = true
      · simp only [hps, ↓reduceIte]
      · simp only [hps, ↓reduceIte, hnc_b, Bool.false_eq_true, hbase_b, Bool.not_false]
    · simp only [hm, Bool.not_false, ↓reduceIte]
  · simp only [hns, Bool.not_false, ↓reduceIte]

theorem hpack_check_mandatory_pseudos_protocol_requires_connect_auth (st : HpackBlockState)
    (hk : st.kind = HpackBlockKind.RequestHeaders)
    (hproto : (st.pseudo_mask &&& HPACK_PSEUDO_PROTOCOL) ≠ 0)
    (hbad : st.seen_connect = false ∨ (st.pseudo_mask &&& HPACK_PSEUDO_AUTHORITY) = 0) :
    hpack_check_mandatory_pseudos st = ProtoError.ProtocolError := by
  have hp_zero : ((st.pseudo_mask &&& HPACK_PSEUDO_PROTOCOL) == 0) = false :=
    beq_false_of_ne hproto
  have hp_nz : ((st.pseudo_mask &&& HPACK_PSEUDO_PROTOCOL) != 0) = true := bne_iff_ne.mpr hproto
  have hbad_b : ((!st.seen_connect) || ((st.pseudo_mask &&& HPACK_PSEUDO_AUTHORITY) == 0)) = true := by
    rcases hbad with hc | ha
    · simp [hc]
    · simp [ha]
  unfold hpack_check_mandatory_pseudos
  dsimp only [Id.run, pure, Pure.pure]
  simp only [hk, reduceCtorEq, beq_iff_eq, ↓reduceIte]
  by_cases hns : ((st.pseudo_mask &&& HPACK_PSEUDO_STATUS) == 0) = true
  · simp only [hns, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
    by_cases hm : ((st.pseudo_mask &&& HPACK_PSEUDO_METHOD) != 0) = true
    · simp only [hm, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
      by_cases hps : (st.seen_path_star && !st.seen_options) = true
      · simp only [hps, ↓reduceIte]
      · simp only [hps, ↓reduceIte, hp_zero, Bool.and_false, Bool.false_eq_true]
        by_cases hbase : ((st.pseudo_mask &&&
            ((HPACK_PSEUDO_METHOD ||| HPACK_PSEUDO_SCHEME) ||| HPACK_PSEUDO_PATH)) ==
            ((HPACK_PSEUDO_METHOD ||| HPACK_PSEUDO_SCHEME) ||| HPACK_PSEUDO_PATH)) = true
        · simp only [hbase, Bool.not_true, Bool.false_eq_true, ↓reduceIte, hp_nz, hbad_b,
            Bool.and_self]
        · simp only [hbase, Bool.not_false, ↓reduceIte]
    · simp only [hm, Bool.not_false, ↓reduceIte]
  · simp only [hns, Bool.not_false, ↓reduceIte]

theorem hpack_check_mandatory_pseudos_request_accept (st : HpackBlockState)
    (hk : st.kind = HpackBlockKind.RequestHeaders)
    (hns : (st.pseudo_mask &&& HPACK_PSEUDO_STATUS) = 0)
    (hp : ¬(st.seen_path_star = true ∧ st.seen_options = false))
    (hbase : (st.pseudo_mask &&&
        ((HPACK_PSEUDO_METHOD ||| HPACK_PSEUDO_SCHEME) ||| HPACK_PSEUDO_PATH)) =
      ((HPACK_PSEUDO_METHOD ||| HPACK_PSEUDO_SCHEME) ||| HPACK_PSEUDO_PATH))
    (hproto : (st.pseudo_mask &&& HPACK_PSEUDO_PROTOCOL) = 0 ∨
      (st.seen_connect = true ∧ (st.pseudo_mask &&& HPACK_PSEUDO_AUTHORITY) ≠ 0))
    (hnc : ¬(st.seen_connect = true ∧ (st.pseudo_mask &&& HPACK_PSEUDO_PROTOCOL) = 0)) :
    hpack_check_mandatory_pseudos st = ProtoError.None := by
  have hm := u8_req_base_implies_method st.pseudo_mask hbase
  have hns_b : ((st.pseudo_mask &&& HPACK_PSEUDO_STATUS) == 0) = true := beq_iff_eq.mpr hns
  have hm_b : ((st.pseudo_mask &&& HPACK_PSEUDO_METHOD) != 0) = true := bne_iff_ne.mpr hm
  have hps_b : (st.seen_path_star && !st.seen_options) = false := by
    cases h1 : st.seen_path_star <;> cases h2 : st.seen_options <;> simp_all
  have hnc_b : (st.seen_connect && ((st.pseudo_mask &&& HPACK_PSEUDO_PROTOCOL) == 0)) = false := by
    cases hc : st.seen_connect
    · rfl
    · cases hpp : ((st.pseudo_mask &&& HPACK_PSEUDO_PROTOCOL) == 0)
      · rfl
      · exact absurd ⟨hc, beq_iff_eq.mp hpp⟩ hnc
  have hbase_b : ((st.pseudo_mask &&&
      ((HPACK_PSEUDO_METHOD ||| HPACK_PSEUDO_SCHEME) ||| HPACK_PSEUDO_PATH)) ==
      ((HPACK_PSEUDO_METHOD ||| HPACK_PSEUDO_SCHEME) ||| HPACK_PSEUDO_PATH)) = true :=
    beq_iff_eq.mpr hbase
  have hproto_ok :
      (((st.pseudo_mask &&& HPACK_PSEUDO_PROTOCOL) != 0) &&
       ((!st.seen_connect) || ((st.pseudo_mask &&& HPACK_PSEUDO_AUTHORITY) == 0))) = false := by
    rcases hproto with hz | ⟨hc, ha⟩
    · simp [hz]
    · simp [hc, beq_false_of_ne ha]
  unfold hpack_check_mandatory_pseudos
  dsimp only [Id.run, pure, Pure.pure]
  simp only [hk, reduceCtorEq, beq_iff_eq, ↓reduceIte, hns_b, hm_b, hps_b, hnc_b, hbase_b,
    hproto_ok, Bool.not_true, Bool.false_eq_true]

-- ---- SparHpack: pseudo-header recording (RFC 9113 Sections 8.1 & 8.3) ------

theorem hpack_record_pseudo_rejects_unknown (st : HpackBlockState) (name val : Array UInt8)
    (hunk : name ≠ #[58, 109, 101, 116, 104, 111, 100] ∧
            name ≠ #[58, 115, 99, 104, 101, 109, 101] ∧
            name ≠ #[58, 97, 117, 116, 104, 111, 114, 105, 116, 121] ∧
            name ≠ #[58, 112, 97, 116, 104] ∧
            name ≠ #[58, 115, 116, 97, 116, 117, 115] ∧
            name ≠ #[58, 112, 114, 111, 116, 111, 99, 111, 108]) :
    hpack_record_pseudo st name val = .ok (ProtoError.ProtocolError, st) := by
  rcases hunk with ⟨h1, h2, h3, h4, h5, h6⟩
  unfold hpack_record_pseudo
  by_cases hpre : (((st.kind != HpackBlockKind.Trailers) && (!st.seen_regular)) &&
      (Hiss.len val > 0)) = true
  · simp only [hpre, Bool.not_true, Bool.false_eq_true, ↓reduceIte,
      beq_false_of_ne h1, beq_false_of_ne h2, beq_false_of_ne h3,
      beq_false_of_ne h4, beq_false_of_ne h5, beq_false_of_ne h6,
      show ((0 : UInt8) != 0) = false from rfl, Bool.false_and, Bool.not_false,
      pure, Except.pure]
  · simp only [hpre, Bool.not_false, ↓reduceIte, pure, Except.pure]

theorem hpack_record_pseudo_rejects_duplicate (st : HpackBlockState) (name val : Array UInt8)
    (hdup : (name = #[58, 109, 101, 116, 104, 111, 100] ∧
             (st.pseudo_mask &&& HPACK_PSEUDO_METHOD) ≠ 0) ∨
            (name = #[58, 115, 99, 104, 101, 109, 101] ∧
             (st.pseudo_mask &&& HPACK_PSEUDO_SCHEME) ≠ 0) ∨
            (name = #[58, 97, 117, 116, 104, 111, 114, 105, 116, 121] ∧
             (st.pseudo_mask &&& HPACK_PSEUDO_AUTHORITY) ≠ 0) ∨
            (name = #[58, 112, 97, 116, 104] ∧
             (st.pseudo_mask &&& HPACK_PSEUDO_PATH) ≠ 0) ∨
            (name = #[58, 115, 116, 97, 116, 117, 115] ∧
             (st.pseudo_mask &&& HPACK_PSEUDO_STATUS) ≠ 0) ∨
            (name = #[58, 112, 114, 111, 116, 111, 99, 111, 108] ∧
             (st.pseudo_mask &&& HPACK_PSEUDO_PROTOCOL) ≠ 0)) :
    hpack_record_pseudo st name val = .ok (ProtoError.ProtocolError, st) := by
  unfold hpack_record_pseudo
  by_cases hpre : (((st.kind != HpackBlockKind.Trailers) && (!st.seen_regular)) &&
      (Hiss.len val > 0)) = true
  · simp only [hpre, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
    rcases hdup with ⟨rfl, hd⟩ | ⟨rfl, hd⟩ | ⟨rfl, hd⟩ | ⟨rfl, hd⟩ | ⟨rfl, hd⟩ | ⟨rfl, hd⟩
    · simp only [show ((#[58, 109, 101, 116, 104, 111, 100] : Array UInt8) ==
          #[58, 109, 101, 116, 104, 111, 100]) = true from by decide, ↓reduceIte,
        beq_false_of_ne hd, Bool.and_false, Bool.not_false, pure, Except.pure]
    · simp only [show ((#[58, 115, 99, 104, 101, 109, 101] : Array UInt8) ==
          #[58, 109, 101, 116, 104, 111, 100]) = false from by decide,
        show ((#[58, 115, 99, 104, 101, 109, 101] : Array UInt8) ==
          #[58, 115, 99, 104, 101, 109, 101]) = true from by decide,
        Bool.false_eq_true, ↓reduceIte, beq_false_of_ne hd, Bool.and_false, Bool.not_false,
        pure, Except.pure]
    · simp only [show ((#[58, 97, 117, 116, 104, 111, 114, 105, 116, 121] : Array UInt8) ==
          #[58, 109, 101, 116, 104, 111, 100]) = false from by decide,
        show ((#[58, 97, 117, 116, 104, 111, 114, 105, 116, 121] : Array UInt8) ==
          #[58, 115, 99, 104, 101, 109, 101]) = false from by decide,
        show ((#[58, 97, 117, 116, 104, 111, 114, 105, 116, 121] : Array UInt8) ==
          #[58, 97, 117, 116, 104, 111, 114, 105, 116, 121]) = true from by decide,
        Bool.false_eq_true, ↓reduceIte, beq_false_of_ne hd, Bool.and_false, Bool.not_false,
        pure, Except.pure]
    · simp only [show ((#[58, 112, 97, 116, 104] : Array UInt8) ==
          #[58, 109, 101, 116, 104, 111, 100]) = false from by decide,
        show ((#[58, 112, 97, 116, 104] : Array UInt8) ==
          #[58, 115, 99, 104, 101, 109, 101]) = false from by decide,
        show ((#[58, 112, 97, 116, 104] : Array UInt8) ==
          #[58, 97, 117, 116, 104, 111, 114, 105, 116, 121]) = false from by decide,
        show ((#[58, 112, 97, 116, 104] : Array UInt8) ==
          #[58, 112, 97, 116, 104]) = true from by decide,
        Bool.false_eq_true, ↓reduceIte, beq_false_of_ne hd, Bool.and_false, Bool.not_false,
        pure, Except.pure]
    · simp only [show ((#[58, 115, 116, 97, 116, 117, 115] : Array UInt8) ==
          #[58, 109, 101, 116, 104, 111, 100]) = false from by decide,
        show ((#[58, 115, 116, 97, 116, 117, 115] : Array UInt8) ==
          #[58, 115, 99, 104, 101, 109, 101]) = false from by decide,
        show ((#[58, 115, 116, 97, 116, 117, 115] : Array UInt8) ==
          #[58, 97, 117, 116, 104, 111, 114, 105, 116, 121]) = false from by decide,
        show ((#[58, 115, 116, 97, 116, 117, 115] : Array UInt8) ==
          #[58, 112, 97, 116, 104]) = false from by decide,
        show ((#[58, 115, 116, 97, 116, 117, 115] : Array UInt8) ==
          #[58, 115, 116, 97, 116, 117, 115]) = true from by decide,
        Bool.false_eq_true, ↓reduceIte, beq_false_of_ne hd, Bool.and_false, Bool.not_false,
        pure, Except.pure]
    · simp only [show ((#[58, 112, 114, 111, 116, 111, 99, 111, 108] : Array UInt8) ==
          #[58, 109, 101, 116, 104, 111, 100]) = false from by decide,
        show ((#[58, 112, 114, 111, 116, 111, 99, 111, 108] : Array UInt8) ==
          #[58, 115, 99, 104, 101, 109, 101]) = false from by decide,
        show ((#[58, 112, 114, 111, 116, 111, 99, 111, 108] : Array UInt8) ==
          #[58, 97, 117, 116, 104, 111, 114, 105, 116, 121]) = false from by decide,
        show ((#[58, 112, 114, 111, 116, 111, 99, 111, 108] : Array UInt8) ==
          #[58, 112, 97, 116, 104]) = false from by decide,
        show ((#[58, 112, 114, 111, 116, 111, 99, 111, 108] : Array UInt8) ==
          #[58, 115, 116, 97, 116, 117, 115]) = false from by decide,
        show ((#[58, 112, 114, 111, 116, 111, 99, 111, 108] : Array UInt8) ==
          #[58, 112, 114, 111, 116, 111, 99, 111, 108]) = true from by decide,
        Bool.false_eq_true, ↓reduceIte, beq_false_of_ne hd, Bool.and_false, Bool.not_false,
        pure, Except.pure]
  · simp only [hpre, Bool.not_false, ↓reduceIte, pure, Except.pure]

private theorem u8_digit_cast_i32 (b : UInt8) (h1 : 48 ≤ b.toNat) (h2 : b.toNat ≤ 57) :
    (Hiss.cast (b - 48) : Int32).toInt = ((b.toNat - 48 : Nat) : Int) := by
  have hcases : b.toNat = 48 ∨ b.toNat = 49 ∨ b.toNat = 50 ∨ b.toNat = 51 ∨ b.toNat = 52 ∨
      b.toNat = 53 ∨ b.toNat = 54 ∨ b.toNat = 55 ∨ b.toNat = 56 ∨ b.toNat = 57 := by omega
  have hb_eq : b = UInt8.ofNat b.toNat := by
    apply UInt8.eq_of_toBitVec_eq; apply BitVec.eq_of_toNat_eq
    change b.toNat = b.toNat % 256; exact (Nat.mod_eq_of_lt b.toBitVec.isLt).symm
  rw [hb_eq]
  rcases hcases with h | h | h | h | h | h | h | h | h | h <;> rw [h] <;> decide

private theorem status_code_i32_toInt (b0 b1 b2 : UInt8)
    (h0 : 48 ≤ b0.toNat ∧ b0.toNat ≤ 57)
    (h1 : 48 ≤ b1.toNat ∧ b1.toNat ≤ 57)
    (h2 : 48 ≤ b2.toNat ∧ b2.toNat ≤ 57) :
    (((Hiss.cast (b0 - 48) : Int32) * 100) +
     ((Hiss.cast (b1 - 48) : Int32) * 10) +
     (Hiss.cast (b2 - 48) : Int32)).toInt =
    (((b0.toNat - 48) * 100 + (b1.toNat - 48) * 10 + (b2.toNat - 48) : Nat) : Int) := by
  have hd0 := u8_digit_cast_i32 b0 h0.1 h0.2
  have hd1 := u8_digit_cast_i32 b1 h1.1 h1.2
  have hd2 := u8_digit_cast_i32 b2 h2.1 h2.2
  have hp : ((2 ^ 32 : Nat) : Int) = 4294967296 := rfl
  have h100 : (100 : Int32).toInt = 100 := by decide
  have h10 : (10 : Int32).toInt = 10 := by decide
  have hm0 : ((Hiss.cast (b0 - 48) : Int32) * 100).toInt =
      ((b0.toNat - 48 : Nat) : Int) * 100 := by
    rw [Int32.toInt_mul, hd0, h100]; unfold Int.bmod; dsimp only; rw [hp]
    rw [Int.emod_eq_of_lt (by omega) (by omega), ite_eq_left (by omega)]
  have hm1 : ((Hiss.cast (b1 - 48) : Int32) * 10).toInt =
      ((b1.toNat - 48 : Nat) : Int) * 10 := by
    rw [Int32.toInt_mul, hd1, h10]; unfold Int.bmod; dsimp only; rw [hp]
    rw [Int.emod_eq_of_lt (by omega) (by omega), ite_eq_left (by omega)]
  have ha01 : (((Hiss.cast (b0 - 48) : Int32) * 100) +
      ((Hiss.cast (b1 - 48) : Int32) * 10)).toInt =
      ((b0.toNat - 48 : Nat) : Int) * 100 + ((b1.toNat - 48 : Nat) : Int) * 10 := by
    rw [Int32.toInt_add, hm0, hm1]; unfold Int.bmod; dsimp only; rw [hp]
    rw [Int.emod_eq_of_lt (by omega) (by omega), ite_eq_left (by omega)]
  rw [Int32.toInt_add, ha01, hd2]; unfold Int.bmod; dsimp only; rw [hp]
  rw [Int.emod_eq_of_lt (by omega) (by omega), ite_eq_left (by omega)]
  omega

private theorem hpack_record_pseudo_status_bit :
    (if (#[58, 115, 116, 97, 116, 117, 115] : Array UInt8) ==
        #[58, 109, 101, 116, 104, 111, 100] then HPACK_PSEUDO_METHOD
     else if (#[58, 115, 116, 97, 116, 117, 115] : Array UInt8) ==
        #[58, 115, 99, 104, 101, 109, 101] then HPACK_PSEUDO_SCHEME
     else if (#[58, 115, 116, 97, 116, 117, 115] : Array UInt8) ==
        #[58, 97, 117, 116, 104, 111, 114, 105, 116, 121] then HPACK_PSEUDO_AUTHORITY
     else if (#[58, 115, 116, 97, 116, 117, 115] : Array UInt8) ==
        #[58, 112, 97, 116, 104] then HPACK_PSEUDO_PATH
     else if (#[58, 115, 116, 97, 116, 117, 115] : Array UInt8) ==
        #[58, 115, 116, 97, 116, 117, 115] then HPACK_PSEUDO_STATUS
     else if (#[58, 115, 116, 97, 116, 117, 115] : Array UInt8) ==
        #[58, 112, 114, 111, 116, 111, 99, 111, 108] then HPACK_PSEUDO_PROTOCOL
     else 0) = HPACK_PSEUDO_STATUS := by decide

private theorem hpack_record_pseudo_status_len3_eval (st : HpackBlockState) (val : Array UInt8)
    (hk : st.kind ≠ HpackBlockKind.Trailers)
    (hr : st.seen_regular = false)
    (hnm : (st.pseudo_mask &&& HPACK_PSEUDO_STATUS) = 0)
    (hlen : val.size = 3) :
    let b0 := val[0]'(by omega)
    let b1 := val[1]'(by omega)
    let b2 := val[2]'(by omega)
    let st1 : HpackBlockState := { st with pseudo_mask := st.pseudo_mask ||| HPACK_PSEUDO_STATUS }
    let ok_dig : Bool :=
      decide (b0 >= 48) && decide (b0 <= 57) &&
      decide (b1 >= 48) && decide (b1 <= 57) &&
      decide (b2 >= 48) && decide (b2 <= 57)
    let code : Int32 :=
      (((Hiss.cast (b0 - 48) : Int32) * 100) +
       ((Hiss.cast (b1 - 48) : Int32) * 10)) +
       (Hiss.cast (b2 - 48) : Int32)
    hpack_record_pseudo st #[58, 115, 116, 97, 116, 117, 115] val =
      if ok_dig && (code >= 100) && (code <= 599) && (code != 101)
      then .ok (ProtoError.None, st1)
      else .ok (ProtoError.ProtocolError, st1) := by
  have hlen_i : (Hiss.len val).toInt = 3 := by
    rw [int64_len_toInt val (by omega)]; omega
  have hpos : Hiss.len val > 0 := by
    apply Int64.lt_iff_toInt_lt.mpr
    rw [hlen_i, show (0 : Int64).toInt = 0 from by decide]
    omega
  have hpre : (((st.kind != HpackBlockKind.Trailers) && (!st.seen_regular)) &&
      (Hiss.len val > 0)) = true := by
    simp [bne_iff_ne.mpr hk, hr, hpos]
  have hlen3 : (Hiss.len val == 3) = true := by
    rw [beq_iff_eq, ← Int64.toBitVec_inj]; apply BitVec.eq_of_toInt_eq
    change (Hiss.len val).toInt = (3 : Int64).toInt
    rw [hlen_i]; decide
  have hg0 : Hiss.get val (0 : Int64) = .ok (val[0]'(by omega)) := by
    have h0n : (0 : Int64).toInt.toNat = 0 := by decide
    rw [get_of_bounds val (0 : Int64) (by decide) (by rw [h0n]; omega)]
    congr 1
  have hg1 : Hiss.get val (1 : Int64) = .ok (val[1]'(by omega)) := by
    have h1n : (1 : Int64).toInt.toNat = 1 := by decide
    rw [get_of_bounds val (1 : Int64) (by decide) (by rw [h1n]; omega)]
    congr 1
  have hg2 : Hiss.get val (2 : Int64) = .ok (val[2]'(by omega)) := by
    have h2n : (2 : Int64).toInt.toNat = 2 := by decide
    rw [get_of_bounds val (2 : Int64) (by decide) (by rw [h2n]; omega)]
    congr 1
  have hst_nz : (HPACK_PSEUDO_STATUS != 0) = true := by decide
  have hnm_b : ((st.pseudo_mask &&& HPACK_PSEUDO_STATUS) == 0) = true := beq_iff_eq.mpr hnm
  have hbit_ok : (!((HPACK_PSEUDO_STATUS != 0) &&
      ((st.pseudo_mask &&& HPACK_PSEUDO_STATUS) == 0))) = false := by
    simp [hst_nz, hnm_b]
  unfold hpack_record_pseudo
  simp only [hpre, Bool.not_true, Bool.false_eq_true, ↓reduceIte,
    hpack_record_pseudo_status_bit]
  rw [hbit_ok]
  simp only [Bool.false_eq_true, ↓reduceIte, beq_self_eq_true,
    hlen3, hg0, hg1, hg2, bind, Except.bind, pure, Except.pure]
  cases hd0 : decide (val[0]'(by omega) >= 48)
  · simp
  · cases hd1 : decide (val[0]'(by omega) <= 57)
    · simp
    · cases hd2 : decide (val[1]'(by omega) >= 48)
      · simp
      · cases hd3 : decide (val[1]'(by omega) <= 57)
        · simp
        · cases hd4 : decide (val[2]'(by omega) >= 48)
          · simp
          · cases hd5 : decide (val[2]'(by omega) <= 57)
            · simp
            · simp only [Bool.true_and, Bool.and_true, Bool.not_true, Bool.false_eq_true,
                ↓reduceIte]
              let code : Int32 :=
                (((Hiss.cast (val[0]'(by omega) - (48 : UInt8)) : Int32) * (100 : Int32)) +
                 ((Hiss.cast (val[1]'(by omega) - (48 : UInt8)) : Int32) * (10 : Int32))) +
                 (Hiss.cast (val[2]'(by omega) - (48 : UInt8)) : Int32)
              change (if (!(code >= (100 : Int32) && code <= (599 : Int32) &&
                  code != (101 : Int32))) = true
                then .ok (ProtoError.ProtocolError, st1)
                else .ok (ProtoError.None, st1)) =
                (if (code >= (100 : Int32) && code <= (599 : Int32) &&
                  code != (101 : Int32)) = true
                then .ok (ProtoError.None, st1)
                else .ok (ProtoError.ProtocolError, st1))
              by_cases hc : (code >= (100 : Int32) && code <= (599 : Int32) &&
                  code != (101 : Int32)) = true
              · simp [hc]
              · simp [hc]

theorem hpack_record_pseudo_status_rejects_bad_len (st : HpackBlockState) (val : Array UInt8)
    (hsz : val.size < 2 ^ 63) (hlen : val.size ≠ 3) :
    ∃ st', hpack_record_pseudo st #[58, 115, 116, 97, 116, 117, 115] val =
      .ok (ProtoError.ProtocolError, st') := by
  have hlen_ne : (Hiss.len val == 3) = false := by
    apply beq_false_of_ne; intro heq
    have := congrArg Int64.toInt heq
    rw [int64_len_toInt val hsz, show (3 : Int64).toInt = 3 from by decide] at this
    omega
  unfold hpack_record_pseudo
  by_cases hpre : (((st.kind != HpackBlockKind.Trailers) && (!st.seen_regular)) &&
      (Hiss.len val > 0)) = true
  · simp only [hpre, Bool.not_true, Bool.false_eq_true, ↓reduceIte,
      hpack_record_pseudo_status_bit]
    by_cases hok : ((HPACK_PSEUDO_STATUS != 0) &&
        ((st.pseudo_mask &&& HPACK_PSEUDO_STATUS) == 0)) = true
    · refine ⟨{ st with pseudo_mask := st.pseudo_mask ||| HPACK_PSEUDO_STATUS }, ?_⟩
      simp [hok, hlen_ne, bind, Except.bind, pure, Except.pure]
    · exact ⟨st, by simp [hok, pure, Except.pure]⟩
  · exact ⟨st, by simp [hpre, pure, Except.pure]⟩

theorem hpack_record_pseudo_status_rejects_non_digit (st : HpackBlockState) (val : Array UInt8)
    (hlen : val.size = 3)
    (hbad : val[0]'(by omega) < 48 ∨ val[0]'(by omega) > 57 ∨
            val[1]'(by omega) < 48 ∨ val[1]'(by omega) > 57 ∨
            val[2]'(by omega) < 48 ∨ val[2]'(by omega) > 57) :
    ∃ st', hpack_record_pseudo st #[58, 115, 116, 97, 116, 117, 115] val =
      .ok (ProtoError.ProtocolError, st') := by
  by_cases hk : st.kind = HpackBlockKind.Trailers
  · exact ⟨st, hpack_record_pseudo_rejects_trailers st _ val hk⟩
  · by_cases hr : st.seen_regular = true
    · exact ⟨st, hpack_record_pseudo_rejects_after_regular st _ val hr⟩
    · have hr_f : st.seen_regular = false := by
        cases h : st.seen_regular
        · rfl
        · exact absurd h hr
      by_cases hnm : (st.pseudo_mask &&& HPACK_PSEUDO_STATUS) = 0
      · refine ⟨{ st with pseudo_mask := st.pseudo_mask ||| HPACK_PSEUDO_STATUS }, ?_⟩
        rw [hpack_record_pseudo_status_len3_eval st val hk hr_f hnm hlen]
        have hdig_f : (decide (val[0]'(by omega) >= 48) && decide (val[0]'(by omega) <= 57) &&
            decide (val[1]'(by omega) >= 48) && decide (val[1]'(by omega) <= 57) &&
            decide (val[2]'(by omega) >= 48) && decide (val[2]'(by omega) <= 57)) = false := by
          apply Bool.eq_false_iff.mpr; intro ht
          simp only [Bool.and_eq_true, decide_eq_true_eq] at ht
          rcases hbad with h | h | h | h | h | h
          · exact absurd h (UInt8.not_lt.mpr ht.1.1.1.1.1)
          · exact absurd h (UInt8.not_lt.mpr ht.1.1.1.1.2)
          · exact absurd h (UInt8.not_lt.mpr ht.1.1.1.2)
          · exact absurd h (UInt8.not_lt.mpr ht.1.1.2)
          · exact absurd h (UInt8.not_lt.mpr ht.1.2)
          · exact absurd h (UInt8.not_lt.mpr ht.2)
        simp [hdig_f]
      · exact ⟨st, hpack_record_pseudo_rejects_duplicate st _ val
          (Or.inr (Or.inr (Or.inr (Or.inr (Or.inl ⟨rfl, hnm⟩)))))⟩

theorem hpack_record_pseudo_status_rejects_bad_code (st : HpackBlockState) (val : Array UInt8)
    (hlen : val.size = 3)
    (h0 : 48 ≤ (val[0]'(by omega)).toNat ∧ (val[0]'(by omega)).toNat ≤ 57)
    (h1 : 48 ≤ (val[1]'(by omega)).toNat ∧ (val[1]'(by omega)).toNat ≤ 57)
    (h2 : 48 ≤ (val[2]'(by omega)).toNat ∧ (val[2]'(by omega)).toNat ≤ 57)
    (hbad : let c := ((val[0]'(by omega)).toNat - 48) * 100 +
                     ((val[1]'(by omega)).toNat - 48) * 10 +
                     ((val[2]'(by omega)).toNat - 48)
            c < 100 ∨ c > 599 ∨ c = 101) :
    ∃ st', hpack_record_pseudo st #[58, 115, 116, 97, 116, 117, 115] val =
      .ok (ProtoError.ProtocolError, st') := by
  by_cases hk : st.kind = HpackBlockKind.Trailers
  · exact ⟨st, hpack_record_pseudo_rejects_trailers st _ val hk⟩
  · by_cases hr : st.seen_regular = true
    · exact ⟨st, hpack_record_pseudo_rejects_after_regular st _ val hr⟩
    · have hr_f : st.seen_regular = false := by
        cases h : st.seen_regular
        · rfl
        · exact absurd h hr
      by_cases hnm : (st.pseudo_mask &&& HPACK_PSEUDO_STATUS) = 0
      · refine ⟨{ st with pseudo_mask := st.pseudo_mask ||| HPACK_PSEUDO_STATUS }, ?_⟩
        rw [hpack_record_pseudo_status_len3_eval st val hk hr_f hnm hlen]
        have hci := status_code_i32_toInt (val[0]'(by omega)) (val[1]'(by omega))
          (val[2]'(by omega)) h0 h1 h2
        have hbad_b :
            let code : Int32 :=
              (((Hiss.cast (val[0]'(by omega) - (48 : UInt8)) : Int32) * (100 : Int32)) +
               ((Hiss.cast (val[1]'(by omega) - (48 : UInt8)) : Int32) * (10 : Int32))) +
               (Hiss.cast (val[2]'(by omega) - (48 : UInt8)) : Int32)
            ((code >= (100 : Int32)) && (code <= (599 : Int32)) &&
              (code != (101 : Int32))) = false := by
          dsimp only
          apply Bool.eq_false_iff.mpr; intro ht
          simp only [Bool.and_eq_true, decide_eq_true_eq, bne_iff_ne] at ht
          have hge100 : (100 : Int) ≤ (((val[0]'(by omega)).toNat - 48) * 100 +
              ((val[1]'(by omega)).toNat - 48) * 10 +
              ((val[2]'(by omega)).toNat - 48) : Nat) := by
            have := Int32.le_iff_toInt_le.mp ht.1.1
            have hc100 : (100 : Int32).toInt = 100 := by decide
            omega
          have hle599 : (((val[0]'(by omega)).toNat - 48) * 100 +
              ((val[1]'(by omega)).toNat - 48) * 10 +
              ((val[2]'(by omega)).toNat - 48) : Nat) ≤ (599 : Int) := by
            have := Int32.le_iff_toInt_le.mp ht.1.2
            have hc599 : (599 : Int32).toInt = 599 := by decide
            omega
          have hne101 : (((val[0]'(by omega)).toNat - 48) * 100 +
              ((val[1]'(by omega)).toNat - 48) * 10 +
              ((val[2]'(by omega)).toNat - 48) : Nat) ≠ 101 := by
            intro heq
            apply ht.2; rw [← Int32.toBitVec_inj]; apply BitVec.eq_of_toInt_eq
            change ((((Hiss.cast (val[0]'(by omega) - (48 : UInt8)) : Int32) * (100 : Int32)) +
              ((Hiss.cast (val[1]'(by omega) - (48 : UInt8)) : Int32) * (10 : Int32))) +
              (Hiss.cast (val[2]'(by omega) - (48 : UInt8)) : Int32)).toInt = (101 : Int32).toInt
            rw [hci, show (101 : Int32).toInt = 101 from by decide]; omega
          dsimp only at hbad
          rcases hbad with hlt | hgt | h101 <;> omega
        dsimp only at hbad_b ⊢
        have hd_t : (decide (val[0]'(by omega) >= 48) && decide (val[0]'(by omega) <= 57) &&
            decide (val[1]'(by omega) >= 48) && decide (val[1]'(by omega) <= 57) &&
            decide (val[2]'(by omega) >= 48) && decide (val[2]'(by omega) <= 57)) = true := by
          simp only [Bool.and_eq_true, decide_eq_true_eq]
          exact ⟨⟨⟨⟨⟨UInt8.le_iff_toNat_le.mpr h0.1, UInt8.le_iff_toNat_le.mpr h0.2⟩,
            UInt8.le_iff_toNat_le.mpr h1.1⟩, UInt8.le_iff_toNat_le.mpr h1.2⟩,
            UInt8.le_iff_toNat_le.mpr h2.1⟩, UInt8.le_iff_toNat_le.mpr h2.2⟩
        simp only [hd_t, Bool.true_and, hbad_b, Bool.false_eq_true, ↓reduceIte]
      · exact ⟨st, hpack_record_pseudo_rejects_duplicate st _ val
          (Or.inr (Or.inr (Or.inr (Or.inr (Or.inl ⟨rfl, hnm⟩)))))⟩

theorem hpack_record_pseudo_status_accepts_valid (st : HpackBlockState) (val : Array UInt8)
    (hk : st.kind ≠ HpackBlockKind.Trailers)
    (hr : st.seen_regular = false)
    (hnm : (st.pseudo_mask &&& HPACK_PSEUDO_STATUS) = 0)
    (hlen : val.size = 3)
    (h0 : 48 ≤ (val[0]'(by omega)).toNat ∧ (val[0]'(by omega)).toNat ≤ 57)
    (h1 : 48 ≤ (val[1]'(by omega)).toNat ∧ (val[1]'(by omega)).toNat ≤ 57)
    (h2 : 48 ≤ (val[2]'(by omega)).toNat ∧ (val[2]'(by omega)).toNat ≤ 57)
    (hcode : let c := ((val[0]'(by omega)).toNat - 48) * 100 +
                      ((val[1]'(by omega)).toNat - 48) * 10 +
                      ((val[2]'(by omega)).toNat - 48)
             100 ≤ c ∧ c ≤ 599 ∧ c ≠ 101) :
    hpack_record_pseudo st #[58, 115, 116, 97, 116, 117, 115] val =
      .ok (ProtoError.None, { st with pseudo_mask := st.pseudo_mask ||| HPACK_PSEUDO_STATUS }) := by
  rw [hpack_record_pseudo_status_len3_eval st val hk hr hnm hlen]
  have hci := status_code_i32_toInt (val[0]'(by omega)) (val[1]'(by omega))
    (val[2]'(by omega)) h0 h1 h2
  have hd_t : (decide (val[0]'(by omega) >= 48) && decide (val[0]'(by omega) <= 57) &&
      decide (val[1]'(by omega) >= 48) && decide (val[1]'(by omega) <= 57) &&
      decide (val[2]'(by omega) >= 48) && decide (val[2]'(by omega) <= 57)) = true := by
    simp only [Bool.and_eq_true, decide_eq_true_eq]
    exact ⟨⟨⟨⟨⟨UInt8.le_iff_toNat_le.mpr h0.1, UInt8.le_iff_toNat_le.mpr h0.2⟩,
      UInt8.le_iff_toNat_le.mpr h1.1⟩, UInt8.le_iff_toNat_le.mpr h1.2⟩,
      UInt8.le_iff_toNat_le.mpr h2.1⟩, UInt8.le_iff_toNat_le.mpr h2.2⟩
  dsimp only at hcode ⊢
  let code : Int32 :=
    (((Hiss.cast (val[0]'(by omega) - (48 : UInt8)) : Int32) * (100 : Int32)) +
     ((Hiss.cast (val[1]'(by omega) - (48 : UInt8)) : Int32) * (10 : Int32))) +
     (Hiss.cast (val[2]'(by omega) - (48 : UInt8)) : Int32)
  have hge100 : (code >= (100 : Int32)) = true := by
    simp only [decide_eq_true_eq]
    exact Int32.le_iff_toInt_le.mpr (by
      show (100 : Int32).toInt ≤ code.toInt
      rw [show (100 : Int32).toInt = 100 from by decide]
      change (100 : Int) ≤ ((((Hiss.cast (val[0]'(by omega) - (48 : UInt8)) : Int32) *
        (100 : Int32)) +
        ((Hiss.cast (val[1]'(by omega) - (48 : UInt8)) : Int32) * (10 : Int32))) +
        (Hiss.cast (val[2]'(by omega) - (48 : UInt8)) : Int32)).toInt
      rw [hci]; omega)
  have hle599 : (code <= (599 : Int32)) = true := by
    simp only [decide_eq_true_eq]
    exact Int32.le_iff_toInt_le.mpr (by
      show code.toInt ≤ (599 : Int32).toInt
      rw [show (599 : Int32).toInt = 599 from by decide]
      change ((((Hiss.cast (val[0]'(by omega) - (48 : UInt8)) : Int32) * (100 : Int32)) +
        ((Hiss.cast (val[1]'(by omega) - (48 : UInt8)) : Int32) * (10 : Int32))) +
        (Hiss.cast (val[2]'(by omega) - (48 : UInt8)) : Int32)).toInt ≤ (599 : Int)
      rw [hci]; omega)
  have hne101 : (code != (101 : Int32)) = true := by
    apply bne_iff_ne.mpr; intro heq
    have := congrArg Int32.toInt heq
    rw [show (101 : Int32).toInt = 101 from by decide] at this
    change ((((Hiss.cast (val[0]'(by omega) - (48 : UInt8)) : Int32) * (100 : Int32)) +
      ((Hiss.cast (val[1]'(by omega) - (48 : UInt8)) : Int32) * (10 : Int32))) +
      (Hiss.cast (val[2]'(by omega) - (48 : UInt8)) : Int32)).toInt = 101 at this
    rw [hci] at this; omega
  change (if (decide (val[0]'(by omega) >= 48) && decide (val[0]'(by omega) <= 57) &&
      decide (val[1]'(by omega) >= 48) && decide (val[1]'(by omega) <= 57) &&
      decide (val[2]'(by omega) >= 48) && decide (val[2]'(by omega) <= 57)) &&
      (code >= (100 : Int32)) && (code <= (599 : Int32)) && (code != (101 : Int32))
    then _ else _) = _
  simp only [hd_t, hge100, hle599, hne101, Bool.and_self, ↓reduceIte]

theorem hpack_record_pseudo_other_accept (st : HpackBlockState) (name val : Array UInt8)
    (hk : st.kind ≠ HpackBlockKind.Trailers)
    (hr : st.seen_regular = false)
    (hpos : 0 < val.size) (hsz : val.size < 2 ^ 63)
    (hknown : (name = #[58, 109, 101, 116, 104, 111, 100] ∧
               (st.pseudo_mask &&& HPACK_PSEUDO_METHOD) = 0) ∨
              (name = #[58, 115, 99, 104, 101, 109, 101] ∧
               (st.pseudo_mask &&& HPACK_PSEUDO_SCHEME) = 0) ∨
              (name = #[58, 97, 117, 116, 104, 111, 114, 105, 116, 121] ∧
               (st.pseudo_mask &&& HPACK_PSEUDO_AUTHORITY) = 0) ∨
              (name = #[58, 112, 114, 111, 116, 111, 99, 111, 108] ∧
               (st.pseudo_mask &&& HPACK_PSEUDO_PROTOCOL) = 0)) :
    ∃ st', hpack_record_pseudo st name val = .ok (ProtoError.None, st') ∧
      ((name = #[58, 109, 101, 116, 104, 111, 100] ∧
        st' = { st with
          pseudo_mask := st.pseudo_mask ||| HPACK_PSEUDO_METHOD
          seen_connect := val == #[67, 79, 78, 78, 69, 67, 84]
          seen_options := val == #[79, 80, 84, 73, 79, 78, 83] }) ∨
       (name = #[58, 115, 99, 104, 101, 109, 101] ∧
        st' = { st with pseudo_mask := st.pseudo_mask ||| HPACK_PSEUDO_SCHEME }) ∨
       (name = #[58, 97, 117, 116, 104, 111, 114, 105, 116, 121] ∧
        st' = { st with pseudo_mask := st.pseudo_mask ||| HPACK_PSEUDO_AUTHORITY }) ∨
       (name = #[58, 112, 114, 111, 116, 111, 99, 111, 108] ∧
        st' = { st with pseudo_mask := st.pseudo_mask ||| HPACK_PSEUDO_PROTOCOL })) := by
  have hpos : Hiss.len val > 0 := by
    apply Int64.lt_iff_toInt_lt.mpr
    rw [int64_len_toInt val hsz, show (0 : Int64).toInt = 0 from by decide]
    omega
  have hpre : (((st.kind != HpackBlockKind.Trailers) && (!st.seen_regular)) &&
      (Hiss.len val > 0)) = true := by
    simp [bne_iff_ne.mpr hk, hr, hpos]
  unfold hpack_record_pseudo
  simp only [hpre, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
  rcases hknown with ⟨rfl, hnm⟩ | ⟨rfl, hnm⟩ | ⟨rfl, hnm⟩ | ⟨rfl, hnm⟩
  · refine ⟨_, ?_, Or.inl ⟨rfl, rfl⟩⟩
    simp only [show ((#[58, 109, 101, 116, 104, 111, 100] : Array UInt8) ==
        #[58, 109, 101, 116, 104, 111, 100]) = true from by decide,
      show (HPACK_PSEUDO_METHOD != 0) = true from by decide,
      show (HPACK_PSEUDO_METHOD == HPACK_PSEUDO_STATUS) = false from by decide,
      beq_self_eq_true, beq_iff_eq.mpr hnm, Bool.and_self, Bool.not_true,
      Bool.false_eq_true, ↓reduceIte, pure, Except.pure]
  · refine ⟨_, ?_, Or.inr (Or.inl ⟨rfl, rfl⟩)⟩
    simp only [show ((#[58, 115, 99, 104, 101, 109, 101] : Array UInt8) ==
        #[58, 109, 101, 116, 104, 111, 100]) = false from by decide,
      show ((#[58, 115, 99, 104, 101, 109, 101] : Array UInt8) ==
        #[58, 115, 99, 104, 101, 109, 101]) = true from by decide,
      show (HPACK_PSEUDO_SCHEME != 0) = true from by decide,
      show (HPACK_PSEUDO_SCHEME == HPACK_PSEUDO_STATUS) = false from by decide,
      show (HPACK_PSEUDO_SCHEME == HPACK_PSEUDO_METHOD) = false from by decide,
      show (HPACK_PSEUDO_SCHEME == HPACK_PSEUDO_PATH) = false from by decide,
      beq_iff_eq.mpr hnm, Bool.and_self, Bool.not_true,
      Bool.false_eq_true, ↓reduceIte, pure, Except.pure]
  · refine ⟨_, ?_, Or.inr (Or.inr (Or.inl ⟨rfl, rfl⟩))⟩
    simp only [show ((#[58, 97, 117, 116, 104, 111, 114, 105, 116, 121] : Array UInt8) ==
        #[58, 109, 101, 116, 104, 111, 100]) = false from by decide,
      show ((#[58, 97, 117, 116, 104, 111, 114, 105, 116, 121] : Array UInt8) ==
        #[58, 115, 99, 104, 101, 109, 101]) = false from by decide,
      show ((#[58, 97, 117, 116, 104, 111, 114, 105, 116, 121] : Array UInt8) ==
        #[58, 97, 117, 116, 104, 111, 114, 105, 116, 121]) = true from by decide,
      show (HPACK_PSEUDO_AUTHORITY != 0) = true from by decide,
      show (HPACK_PSEUDO_AUTHORITY == HPACK_PSEUDO_STATUS) = false from by decide,
      show (HPACK_PSEUDO_AUTHORITY == HPACK_PSEUDO_METHOD) = false from by decide,
      show (HPACK_PSEUDO_AUTHORITY == HPACK_PSEUDO_PATH) = false from by decide,
      beq_iff_eq.mpr hnm, Bool.and_self, Bool.not_true,
      Bool.false_eq_true, ↓reduceIte, pure, Except.pure]
  · refine ⟨_, ?_, Or.inr (Or.inr (Or.inr ⟨rfl, rfl⟩))⟩
    simp only [show ((#[58, 112, 114, 111, 116, 111, 99, 111, 108] : Array UInt8) ==
        #[58, 109, 101, 116, 104, 111, 100]) = false from by decide,
      show ((#[58, 112, 114, 111, 116, 111, 99, 111, 108] : Array UInt8) ==
        #[58, 115, 99, 104, 101, 109, 101]) = false from by decide,
      show ((#[58, 112, 114, 111, 116, 111, 99, 111, 108] : Array UInt8) ==
        #[58, 97, 117, 116, 104, 111, 114, 105, 116, 121]) = false from by decide,
      show ((#[58, 112, 114, 111, 116, 111, 99, 111, 108] : Array UInt8) ==
        #[58, 112, 97, 116, 104]) = false from by decide,
      show ((#[58, 112, 114, 111, 116, 111, 99, 111, 108] : Array UInt8) ==
        #[58, 115, 116, 97, 116, 117, 115]) = false from by decide,
      show ((#[58, 112, 114, 111, 116, 111, 99, 111, 108] : Array UInt8) ==
        #[58, 112, 114, 111, 116, 111, 99, 111, 108]) = true from by decide,
      show (HPACK_PSEUDO_PROTOCOL != 0) = true from by decide,
      show (HPACK_PSEUDO_PROTOCOL == HPACK_PSEUDO_STATUS) = false from by decide,
      show (HPACK_PSEUDO_PROTOCOL == HPACK_PSEUDO_METHOD) = false from by decide,
      show (HPACK_PSEUDO_PROTOCOL == HPACK_PSEUDO_PATH) = false from by decide,
      beq_iff_eq.mpr hnm, Bool.and_self, Bool.not_true,
      Bool.false_eq_true, ↓reduceIte, pure, Except.pure]

theorem hpack_record_pseudo_path_accept (st : HpackBlockState) (val : Array UInt8)
    (hk : st.kind ≠ HpackBlockKind.Trailers)
    (hr : st.seen_regular = false)
    (hpos : 0 < val.size) (hsz : val.size < 2 ^ 63)
    (hnm : (st.pseudo_mask &&& HPACK_PSEUDO_PATH) = 0) :
    hpack_record_pseudo st #[58, 112, 97, 116, 104] val =
      .ok (ProtoError.None, { st with
        pseudo_mask := st.pseudo_mask ||| HPACK_PSEUDO_PATH
        seen_path_star := val == #[42] }) := by
  have hpos : Hiss.len val > 0 := by
    apply Int64.lt_iff_toInt_lt.mpr
    rw [int64_len_toInt val hsz, show (0 : Int64).toInt = 0 from by decide]
    omega
  have hpre : (((st.kind != HpackBlockKind.Trailers) && (!st.seen_regular)) &&
      (Hiss.len val > 0)) = true := by
    simp [bne_iff_ne.mpr hk, hr, hpos]
  unfold hpack_record_pseudo
  simp only [hpre, Bool.not_true, Bool.false_eq_true, ↓reduceIte,
    show ((#[58, 112, 97, 116, 104] : Array UInt8) ==
      #[58, 109, 101, 116, 104, 111, 100]) = false from by decide,
    show ((#[58, 112, 97, 116, 104] : Array UInt8) ==
      #[58, 115, 99, 104, 101, 109, 101]) = false from by decide,
    show ((#[58, 112, 97, 116, 104] : Array UInt8) ==
      #[58, 97, 117, 116, 104, 111, 114, 105, 116, 121]) = false from by decide,
    show ((#[58, 112, 97, 116, 104] : Array UInt8) ==
      #[58, 112, 97, 116, 104]) = true from by decide,
    show (HPACK_PSEUDO_PATH != 0) = true from by decide,
    show (HPACK_PSEUDO_PATH == HPACK_PSEUDO_STATUS) = false from by decide,
    show (HPACK_PSEUDO_PATH == HPACK_PSEUDO_METHOD) = false from by decide,
    beq_self_eq_true, beq_iff_eq.mpr hnm, Bool.and_self, Bool.not_true,
    Bool.false_eq_true, ↓reduceIte, pure, Except.pure]

end WingVerify.SparQuillHpack
