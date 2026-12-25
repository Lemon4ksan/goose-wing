-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

-- Formal proofs over `WingProofs.Gen.TlsKeySchedule` (generated from tls/key_schedule.goose).
-- Covers RFC 8446 §4.2.11 PSK binder truncation bounds, identity/binder parity, and 0-RTT strike register.
-- Pure kernel proofs (zero bv_decide / native axioms).
import WingProofs.Gen.TlsKeySchedule

namespace WingProofs.TlsKeyScheduleProps

open Hiss
open WingProofs.Gen.TlsKeySchedule

#guard truncate_client_hello_for_binder #[1, 2, 3, 4, 5] 2 == .ok (#[1], true)
#guard truncate_client_hello_for_binder #[1, 2, 3, 4] 2 == .ok (#[], false)
#guard truncate_client_hello_for_binder #[1, 2, 3, 4] 0 == .ok (#[], false)
#guard validate_psk_identities_and_binders_count 2 2 == true
#guard validate_psk_identities_and_binders_count 0 0 == false
#guard validate_psk_identities_and_binders_count 2 1 == false

theorem validate_psk_identities_and_binders_count_iff (ids binders : Int64) :
    validate_psk_identities_and_binders_count ids binders = true ↔
      ids > 0 ∧ ids = binders := by
  unfold validate_psk_identities_and_binders_count
  dsimp only [Id.run, pure, Pure.pure]
  by_cases h : (ids > 0) && (binders > 0)
  · simp only [h, Bool.not_true, Bool.false_eq_true, ↓reduceIte, beq_iff_eq]
    simp only [Bool.and_eq_true, decide_eq_true_eq] at h
    exact ⟨fun eq => ⟨h.1, eq⟩, fun ⟨_, eq⟩ => eq⟩
  · simp only [Bool.eq_false_iff.mpr h, Bool.not_false, ↓reduceIte, Bool.false_eq_true, false_iff]
    rintro ⟨hpos, rfl⟩
    exact h (by simp [hpos])

theorem truncate_client_hello_zero_binders_fails (ch : Array UInt8) :
    truncate_client_hello_for_binder ch 0 = .ok (#[], false) := by
  unfold truncate_client_hello_for_binder
  simp [Array.extract_empty_of_stop_le_start, bind, Except.bind, pure, Except.pure]

theorem truncate_client_hello_for_binder_spec (ch : Array UInt8) (binders_len : UInt16)
    (hsz : ch.size < 2 ^ 63) :
    let overhead := 2 + binders_len.toNat
    if binders_len.toNat > 0 ∧ overhead < ch.size then
      truncate_client_hello_for_binder ch binders_len = .ok (ch.extract 0 (ch.size - overhead), true)
    else
      truncate_client_hello_for_binder ch binders_len = .ok (#[], false) := by
  have hlen := Hiss.int64_len_toInt ch hsz
  have hbl16 : binders_len.toNat < 2 ^ 16 := binders_len.toBitVec.isLt
  have hcast : (Hiss.cast binders_len : Int64).toInt = (binders_len.toNat : Int) := by
    change (BitVec.ofInt 64 (binders_len.toNat : Int)).toInt = (binders_len.toNat : Int)
    rw [BitVec.ofInt_natCast]
    exact int64_toInt_ofNat_lt (by omega)
  have hov_toInt : (2 + (Hiss.cast binders_len : Int64)).toInt = 2 + (binders_len.toNat : Int) := by
    rw [Int64.toInt_add, show (2 : Int64).toInt = 2 from rfl, hcast]
    unfold Int.bmod; dsimp only
    have hp : ((2 ^ 64 : Nat) : Int) = 18446744073709551616 := rfl
    rw [hp, Int.emod_eq_of_lt (by omega) (by omega), ite_eq_left (by omega)]
  have hsl0 : Hiss.slice ch 0 0 = .ok #[] := by
    rw [Hiss.slice_of_bounds ch 0 0 (by decide) (by decide)
      (by rw [show (0 : Int64).toInt.toNat = 0 from rfl]; omega)]
    simp [Array.extract_empty_of_stop_le_start]
  unfold truncate_client_hello_for_binder
  dsimp only
  split
  · rename_i hcond
    rcases hcond with ⟨hpos, hlt⟩
    have hbpos : binders_len > 0 := UInt16.lt_iff_toNat_lt.mpr hpos
    have hgt : Hiss.len ch > 2 + (Hiss.cast binders_len : Int64) :=
      Int64.lt_iff_toInt_lt.mpr (by omega)
    have hsub : (Hiss.len ch - (2 + (Hiss.cast binders_len : Int64))).toInt =
        (ch.size : Int) - (2 + (binders_len.toNat : Int)) := by
      rw [Int64.toInt_sub, hlen, hov_toInt]
      unfold Int.bmod; dsimp only
      have hp : ((2 ^ 64 : Nat) : Int) = 18446744073709551616 := rfl
      rw [hp, Int.emod_eq_of_lt (by omega) (by omega), ite_eq_left (by omega)]
    have htpos : Hiss.len ch - (2 + (Hiss.cast binders_len : Int64)) > 0 :=
      Int64.lt_iff_toInt_lt.mpr (by change (0 : Int) < _; omega)
    have htlt : Hiss.len ch - (2 + (Hiss.cast binders_len : Int64)) < Hiss.len ch :=
      Int64.lt_iff_toInt_lt.mpr (by omega)
    have hsl : Hiss.slice ch 0 (Hiss.len ch - (2 + (Hiss.cast binders_len : Int64))) =
        .ok (ch.extract 0 (ch.size - (2 + binders_len.toNat))) := by
      rw [Hiss.slice_of_bounds ch 0 (Hiss.len ch - (2 + (Hiss.cast binders_len : Int64)))
        (by decide) (by change (0 : Int) ≤ _; omega) (by omega)]
      have heq : (Hiss.len ch - (2 + (Hiss.cast binders_len : Int64))).toInt.toNat =
          ch.size - (2 + binders_len.toNat) := by omega
      rw [heq]; rfl
    simp only [hbpos, hgt, htpos, htlt, decide_true, Bool.and_true, Bool.not_true,
      Bool.false_eq_true, ↓reduceIte, hsl, bind, Except.bind, pure, Except.pure]
  · rename_i hnot
    by_cases hbpos : binders_len > 0
    · have hp : binders_len.toNat > 0 := UInt16.lt_iff_toNat_lt.mp hbpos
      have hge : ch.size ≤ 2 + binders_len.toNat := by omega
      have hng : ¬(Hiss.len ch > 2 + (Hiss.cast binders_len : Int64)) := by
        intro hh; have := Int64.lt_iff_toInt_lt.mp hh; omega
      simp [hbpos, hng, bind, Except.bind, pure, Except.pure]
    · simp [hbpos, bind, Except.bind, pure, Except.pure]

theorem strike_register_rotate_nonpos_window_noop (reg : ZeroRttStrikeRegister) (now_ms : Int64)
    (h : reg.epoch_window_ms ≤ 0) :
    strike_register_rotate reg now_ms = .ok reg := by
  unfold strike_register_rotate
  have hnot : ¬(reg.epoch_window_ms > 0) := Int64.not_lt.mpr h
  simp [hnot, pure, Except.pure]

end WingProofs.TlsKeyScheduleProps
