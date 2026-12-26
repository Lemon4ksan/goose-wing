-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

import WingProofs.Gen.CoreIoTypes

/-!
Pure-kernel formal proofs for `core/io/types.goose` (`WingProofs.Gen.CoreIoTypes`).

Proves generational I/O handle (`IoLink`) and wakeup token (`WakeToken`) bit-packing invariants:
- `io_link_is_valid link = true ↔ io_link_gen link ≠ 0` (non-zero generation automatically implies
  `link.raw ≠ 0`; zero handle is always invalid).
- `io_link_slot` lies strictly in `[0, 2^32 - 1]`.
- Exact lossless decomposition of all 64 bits:
  `link.raw = owner * 2^48 + gen * 2^32 + slot`, making `(owner, gen, slot)` injective on `IoLink`.
- `wake_token_is_valid tok = true ↔ tok.owner ≠ 0 ∧ tok.gen ≠ 0`.
-/

namespace WingProofs.CoreIoTypesProps

open Hiss
open WingProofs.Gen.CoreIoTypes

-- Exact bitfield extraction values for `io_link_slot`, `io_link_gen`, and `io_link_owner`.
theorem io_link_slot_toInt (link : IoLink) :
    (io_link_slot link).toInt = ((link.raw.toNat % 2 ^ 32 : Nat) : Int) ∧
    0 ≤ (io_link_slot link).toInt ∧
    (io_link_slot link).toInt < 2 ^ 32 := by
  unfold io_link_slot
  dsimp only [Id.run, pure, Pure.pure]
  rw [Hiss.cast_u64_i64_eq]
  have hmask : (link.raw &&& 0xFFFFFFFF).toNat = link.raw.toNat % 2 ^ 32 := by
    rw [UInt64.toNat_and, show (0xFFFFFFFF : UInt64).toNat = 2 ^ 32 - 1 by decide,
      Nat.and_two_pow_sub_one_eq_mod]
  have hlt : (link.raw &&& 0xFFFFFFFF).toNat < 2 ^ 32 := by
    rw [hmask]; exact Nat.mod_lt _ (by decide)
  have hti : (link.raw &&& 0xFFFFFFFF).toBitVec.toInt = ((link.raw &&& 0xFFFFFFFF).toNat : Int) := by
    rw [BitVec.toInt_eq_toNat_cond]
    have htn : (link.raw &&& 0xFFFFFFFF).toBitVec.toNat = (link.raw &&& 0xFFFFFFFF).toNat := rfl
    split <;> omega
  have heq : (Int64.ofBitVec (link.raw &&& 0xFFFFFFFF).toBitVec).toInt =
      ((link.raw.toNat % 2 ^ 32 : Nat) : Int) := by
    change (link.raw &&& 0xFFFFFFFF).toBitVec.toInt = _; rw [hti, hmask]
  have hmlt : link.raw.toNat % 2 ^ 32 < 2 ^ 32 := Nat.mod_lt _ (by decide)
  exact ⟨heq, by omega, by omega⟩

theorem io_link_gen_toNat (link : IoLink) :
    (io_link_gen link).toNat = (link.raw.toNat / 2 ^ 32) % 2 ^ 16 := by
  unfold io_link_gen
  dsimp only [Id.run, pure, Pure.pure]
  rw [Hiss.shr_u64_nat_eq, Hiss.cast_u64_u16_eq]
  change ((((link.raw.toBitVec >>> (32 % 64)) &&& 0xFFFF#64).setWidth 16).toNat) = _
  rw [BitVec.toNat_setWidth, BitVec.toNat_and, BitVec.toNat_ushiftRight,
    show 32 % 64 = 32 by decide, show (0xFFFF#64 : BitVec 64).toNat = 2 ^ 16 - 1 by decide,
    Nat.shiftRight_eq_div_pow, Nat.and_two_pow_sub_one_eq_mod]
  have htn : link.raw.toBitVec.toNat = link.raw.toNat := rfl
  rw [htn, Nat.mod_eq_of_lt (Nat.mod_lt _ (by decide))]

theorem io_link_owner_toNat (link : IoLink) :
    (io_link_owner link).toNat = link.raw.toNat / 2 ^ 48 := by
  unfold io_link_owner
  dsimp only [Id.run, pure, Pure.pure]
  rw [Hiss.shr_u64_nat_eq, Hiss.cast_u64_u16_eq]
  change ((((link.raw.toBitVec >>> (48 % 64)) &&& 0xFFFF#64).setWidth 16).toNat) = _
  rw [BitVec.toNat_setWidth, BitVec.toNat_and, BitVec.toNat_ushiftRight,
    show 48 % 64 = 48 by decide, show (0xFFFF#64 : BitVec 64).toNat = 2 ^ 16 - 1 by decide,
    Nat.shiftRight_eq_div_pow, Nat.and_two_pow_sub_one_eq_mod]
  have htn : link.raw.toBitVec.toNat = link.raw.toNat := rfl
  have h64 : link.raw.toNat < 2 ^ 64 := link.raw.toBitVec.isLt
  have hlt : link.raw.toNat / 2 ^ 48 < 2 ^ 16 := by omega
  rw [htn, Nat.mod_eq_of_lt hlt, Nat.mod_eq_of_lt hlt]

-- Lossless 64-bit reconstruction: `(owner, gen, slot)` determines every bit of `link.raw`.
theorem io_link_reconstruct (link : IoLink) :
    link.raw.toNat =
      (io_link_owner link).toNat * 2 ^ 48 +
      (io_link_gen link).toNat * 2 ^ 32 +
      (io_link_slot link).toInt.toNat := by
  rw [io_link_owner_toNat, io_link_gen_toNat, (io_link_slot_toInt link).1]
  have hto : ((link.raw.toNat % 2 ^ 32 : Nat) : Int).toNat = link.raw.toNat % 2 ^ 32 := rfl
  rw [hto]
  have h64 : link.raw.toNat < 2 ^ 64 := link.raw.toBitVec.isLt
  omega

-- `(io_link_owner, io_link_gen, io_link_slot)` is injective on `IoLink`.
theorem io_link_fields_injective (a b : IoLink)
    (ho : io_link_owner a = io_link_owner b)
    (hg : io_link_gen a = io_link_gen b)
    (hs : io_link_slot a = io_link_slot b) : a = b := by
  cases a with | mk ra =>
  cases b with | mk rb =>
  congr 1
  apply UInt64.eq_of_toBitVec_eq; apply BitVec.eq_of_toNat_eq
  have ha := io_link_reconstruct ⟨ra⟩
  have hb := io_link_reconstruct ⟨rb⟩
  rw [ho, hg, hs] at ha
  exact ha.trans hb.symm

-- `io_link_is_valid link = true` iff `io_link_gen link ≠ 0` (non-zero generation forces `raw ≠ 0`).
theorem io_link_is_valid_iff_gen_nonzero (link : IoLink) :
    io_link_is_valid link = true ↔ io_link_gen link ≠ 0 := by
  unfold io_link_is_valid
  dsimp only [Id.run, pure, Pure.pure]
  rw [Hiss.shr_u64_nat_eq, show UInt64.ofNat (32 % 64) = 32 from rfl]
  have hgen_nat : ((link.raw >>> (32 : UInt64)) &&& 0xFFFF).toNat = (io_link_gen link).toNat := by
    rw [io_link_gen_toNat]
    change ((link.raw.toBitVec >>> (32 % 64)) &&& 0xFFFF#64).toNat = _
    rw [BitVec.toNat_and, BitVec.toNat_ushiftRight, show 32 % 64 = 32 by decide,
      show (0xFFFF#64 : BitVec 64).toNat = 2 ^ 16 - 1 by decide,
      Nat.shiftRight_eq_div_pow, Nat.and_two_pow_sub_one_eq_mod]
    rfl
  simp only [Bool.and_eq_true, bne_iff_ne]
  constructor
  · rintro ⟨_, hne⟩ h0
    apply hne
    apply UInt64.eq_of_toBitVec_eq; apply BitVec.eq_of_toNat_eq
    change ((link.raw >>> (32 : UInt64)) &&& 0xFFFF).toNat = 0
    rw [hgen_nat, h0]; rfl
  · intro hne
    have hgn : (io_link_gen link).toNat ≠ 0 :=
      fun h0 => hne (UInt16.eq_of_toBitVec_eq (BitVec.eq_of_toNat_eq h0))
    constructor
    · intro hraw0
      have hr := io_link_reconstruct link
      rw [hraw0] at hr
      change (0 : Nat) = _ at hr
      omega
    · intro h0
      have := congrArg UInt64.toNat h0
      rw [hgen_nat] at this
      exact hgn this

-- `wake_token_is_valid` requires both non-zero `owner` and non-zero `gen`.
theorem wake_token_is_valid_iff (tok : WakeToken) :
    wake_token_is_valid tok = true ↔ tok.owner ≠ 0 ∧ tok.gen ≠ 0 := by
  unfold wake_token_is_valid
  simp [Id.run, pure, Pure.pure, bne_iff_ne]

#guard io_link_is_valid { raw := 0 } == false
#guard io_link_is_valid { raw := 0x0001_0002_0000_0003 } == true
#guard io_link_owner { raw := 0x0001_0002_0000_0003 } == 1
#guard io_link_gen { raw := 0x0001_0002_0000_0003 } == 2
#guard io_link_slot { raw := 0x0001_0002_0000_0003 } == 3
#guard wake_token_is_valid { owner := 1, gen := 1 } == true
#guard wake_token_is_valid { owner := 1, gen := 0 } == false

end WingProofs.CoreIoTypesProps
