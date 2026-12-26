-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

-- Formal proofs over `WingProofs.Gen.NetGooseIo` (generated from net/goose_io.goose).
-- Covers non-zero 32-bit slot generation wrap, handle validity predicates, and POSIX errno
-- to `ConnectFailure` classification (including IPv4/IPv6 fallback symmetry).
-- Pure kernel proofs (zero bv_decide / native axioms).
import WingProofs.Gen.NetGooseIo

namespace WingProofs.NetGooseIoProps

open Hiss
open WingProofs.Gen.NetGooseIo

#guard is_valid ({ } : Link) == false
#guard is_valid { slot := 0, gen := 1 } == true
#guard is_listener ({ } : Listener) == false
#guard is_listener { id := 1 } == true
#guard is_empty ({ } : Address) == true
#guard failed ({ } : ListenError) == false
#guard next_slot_gen 0 == 1
#guard next_slot_gen 0xFFFFFFFF == 1
#guard next_slot_gen 99 == 100
#guard connect_failure_from_errno 110 false == ConnectFailure.TimedOut
#guard connect_failure_from_errno 110 true == ConnectFailure.TimedOut
#guard connect_failure_from_errno 999 false == ConnectFailure.Refused
#guard connect_failure_from_errno 999 true == ConnectFailure.Other

-- Handle validity predicates match their non-zero/non-empty sentinel invariants.
theorem handle_predicates_spec (l : Link) (ls : Listener) (e : ListenError) :
    (is_valid l = true ↔ l.gen ≠ 0) ∧
    (is_listener ls = true ↔ ls.id ≠ 0) ∧
    (failed e = true ↔ e.kind ≠ ListenErrorKind.None) := by
  unfold is_valid is_listener failed
  dsimp only [Id.run, pure, Pure.pure]
  simp [bne_iff_ne]

-- `next_slot_gen` NEVER returns sentinel 0 across all 2^32 UInt32 generations and wraps `0xFFFFFFFF → 1`.
theorem next_slot_gen_never_zero_and_exact (cur : UInt32) :
    next_slot_gen cur ≠ 0 ∧
    next_slot_gen MAX_GEN_VALUE = 1 ∧
    (cur < MAX_GEN_VALUE → next_slot_gen cur = cur + 1) := by
  have hstep : ∀ c : UInt32, c < MAX_GEN_VALUE → next_slot_gen c = c + 1 := by
    intro c hlt
    have hnot : ¬(c ≥ MAX_GEN_VALUE) := UInt32.not_le.mpr hlt
    have hclt : c.toNat < 2 ^ 32 - 1 := UInt32.lt_iff_toNat_lt.mp hlt
    unfold next_slot_gen add_sat_u64 sat_mask_u64 ct_lt_u64
    dsimp only [Id.run, pure, Pure.pure]
    simp only [hnot, ↓reduceIte]
    have hcast_c : (Hiss.cast c : UInt64).toNat = c.toNat := by
      rw [Hiss.cast_u32_u64_eq]
      change (c.toBitVec.setWidth 64).toNat = c.toNat
      rw [BitVec.toNat_setWidth, Nat.mod_eq_of_lt (by omega)]
      rfl
    have hsum_nat : ((Hiss.cast c : UInt64) + 1).toNat = c.toNat + 1 := by
      rw [UInt64.toNat_add, hcast_c, show (1 : UInt64).toNat = 1 from rfl,
        Nat.mod_eq_of_lt (by omega)]
    have hdiff_nat : ((Hiss.cast c : UInt64) + 1 - (Hiss.cast c : UInt64)).toNat = 1 := by
      rw [UInt64.toNat_sub, hsum_nat, hcast_c]
      omega
    have hlt_zero : (Hiss.shr
        (((~~~((Hiss.cast c : UInt64) + 1)) &&& (Hiss.cast c : UInt64)) |||
         (((~~~((Hiss.cast c : UInt64) + 1)) ^^^ (Hiss.cast c : UInt64)) &&&
          ((Hiss.cast c : UInt64) + 1 - (Hiss.cast c : UInt64)))) 63) &&& 1 = 0 := by
      apply UInt64.eq_of_toBitVec_eq; apply BitVec.eq_of_toNat_eq
      rw [UInt64.toBitVec_and, BitVec.toNat_and, Hiss.shr_u64_nat_eq,
        show UInt64.ofNat (63 % 64) = 63 from rfl]
      change (((((~~~((Hiss.cast c : UInt64) + 1)) &&& (Hiss.cast c : UInt64)) |||
        (((~~~((Hiss.cast c : UInt64) + 1)) ^^^ (Hiss.cast c : UInt64)) &&&
         ((Hiss.cast c : UInt64) + 1 - (Hiss.cast c : UInt64)))) >>> (63 : UInt64)).toNat &&& 1) = 0
      have hlt63 : (((~~~((Hiss.cast c : UInt64) + 1)) &&& (Hiss.cast c : UInt64)) |||
        (((~~~((Hiss.cast c : UInt64) + 1)) ^^^ (Hiss.cast c : UInt64)) &&&
         ((Hiss.cast c : UInt64) + 1 - (Hiss.cast c : UInt64)))).toNat < 2 ^ 63 := by
        have h1 : ((~~~((Hiss.cast c : UInt64) + 1)) &&& (Hiss.cast c : UInt64)).toNat < 2 ^ 63 := by
          rw [UInt64.toNat_and]
          have := Nat.and_le_right (n := (~~~((Hiss.cast c : UInt64) + 1)).toNat) (m := (Hiss.cast c : UInt64).toNat)
          omega
        have h2 : (((~~~((Hiss.cast c : UInt64) + 1)) ^^^ (Hiss.cast c : UInt64)) &&&
            ((Hiss.cast c : UInt64) + 1 - (Hiss.cast c : UInt64))).toNat < 2 ^ 63 := by
          rw [UInt64.toNat_and]
          have := Nat.and_le_right
            (n := ((~~~((Hiss.cast c : UInt64) + 1)) ^^^ (Hiss.cast c : UInt64)).toNat)
            (m := ((Hiss.cast c : UInt64) + 1 - (Hiss.cast c : UInt64)).toNat)
          omega
        rw [UInt64.toNat_or]
        exact Nat.or_lt_two_pow h1 h2
      rw [UInt64.toNat_shiftRight, show (63 : UInt64).toNat % 64 = 63 from rfl,
        Nat.shiftRight_eq_div_pow, Nat.div_eq_of_lt hlt63]
      rfl
    rw [hlt_zero, show (0 : UInt64) - (0 &&& 1) = 0 from rfl,
      show ((Hiss.cast c : UInt64) + 1) ||| 0 = (Hiss.cast c : UInt64) + 1 from
        UInt64.eq_of_toBitVec_eq BitVec.or_zero,
      Hiss.cast_u64_u32_eq]
    apply UInt32.eq_of_toBitVec_eq; apply BitVec.eq_of_toNat_eq
    change (((Hiss.cast c : UInt64) + 1).toBitVec.setWidth 32).toNat = (c + 1).toNat
    rw [BitVec.toNat_setWidth, UInt32.toNat_add, show (1 : UInt32).toNat = 1 from rfl]
    have hsum' : ((Hiss.cast c : UInt64) + 1).toBitVec.toNat = c.toNat + 1 := hsum_nat
    rw [hsum', Nat.mod_eq_of_lt (by omega)]
  refine ⟨?_, rfl, hstep cur⟩
  by_cases hm : cur < MAX_GEN_VALUE
  · rw [hstep cur hm]
    intro hz
    have ht := congrArg UInt32.toNat hz
    have hmax : MAX_GEN_VALUE.toNat = 2 ^ 32 - 1 := by decide
    have hclt : cur.toNat < 2 ^ 32 - 1 := by
      have := UInt32.lt_iff_toNat_lt.mp hm; omega
    rw [UInt32.toNat_add, show (1 : UInt32).toNat = 1 from rfl, Nat.mod_eq_of_lt (by omega)] at ht
    change cur.toNat + 1 = 0 at ht
    omega
  · have hge : cur ≥ MAX_GEN_VALUE := UInt32.not_lt.mp hm
    have hlt_cur : cur.toNat < 2 ^ 32 := cur.toBitVec.isLt
    have heq : cur = MAX_GEN_VALUE := UInt32.le_antisymm (by
      rw [UInt32.le_iff_toNat_le]; change cur.toNat ≤ 2 ^ 32 - 1; omega) hge
    subst heq; decide

-- All 6 known POSIX connect errnos map identically on IPv4 and IPv6; unknown errnos fall back to Other/Refused.
theorem connect_failure_from_errno_spec (e : Int32) (is_ipv6 : Bool) :
    (e ∈ ([111, 110, 101, 13, 12, 22] : List Int32) →
      connect_failure_from_errno e is_ipv6 = connect_failure_from_errno e (!is_ipv6)) ∧
    (e ∉ ([111, 110, 101, 13, 12, 22] : List Int32) →
      connect_failure_from_errno e is_ipv6 =
        if is_ipv6 then ConnectFailure.Other else ConnectFailure.Refused) := by
  unfold connect_failure_from_errno
  dsimp only [Id.run, pure, Pure.pure]
  constructor
  · intro hmem
    rcases List.mem_cons.mp hmem with rfl | hmem
    · cases is_ipv6 <;> decide
    · rcases List.mem_cons.mp hmem with rfl | hmem
      · cases is_ipv6 <;> decide
      · rcases List.mem_cons.mp hmem with rfl | hmem
        · cases is_ipv6 <;> decide
        · rcases List.mem_cons.mp hmem with rfl | hmem
          · cases is_ipv6 <;> decide
          · rcases List.mem_cons.mp hmem with rfl | hmem
            · cases is_ipv6 <;> decide
            · rcases List.mem_cons.mp hmem with rfl | hmem
              · cases is_ipv6 <;> decide
              · cases hmem
  · intro hnmem
    simp only [List.mem_cons, List.not_mem_nil, or_false, not_or] at hnmem
    rcases hnmem with ⟨h111, h110, h101, h13, h12, h22⟩
    simp [beq_false_of_ne h111, beq_false_of_ne h110, beq_false_of_ne h101,
      beq_false_of_ne h13, beq_false_of_ne h12, beq_false_of_ne h22]

end WingProofs.NetGooseIoProps
