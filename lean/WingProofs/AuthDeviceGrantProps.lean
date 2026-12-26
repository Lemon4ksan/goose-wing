-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

import WingProofs.Gen.AuthDeviceGrant

/-!
Pure-kernel formal proofs for `auth/device_grant.goose` (`WingProofs.Gen.AuthDeviceGrant`).

Proves RFC 8628 §3.5 OAuth 2.0 Device Authorization Grant polling and error classification invariants:
- `step_device_poll_interval` stops polling (`continue = false`) and preserves `current_interval_sec`
  for all terminal states (`Granted`, `AccessDenied`, `ExpiredToken`).
- `step_device_poll_interval` continues polling (`continue = true`) for `AuthorizationPending`,
  `SlowDown`, and `TransportError`, always keeping the next interval in `[5, max(max_backoff, 5)]`.
- `parse_device_poll_error` implements the exact 4-string RFC 8628 §3.5 error table and fails closed
  with `(TransportError, false)` for every unrecognized code.
-/

namespace WingProofs.AuthDeviceGrantProps

open Hiss
open WingProofs.Gen.AuthDeviceGrant

-- Terminal statuses (`Granted`, `AccessDenied`, `ExpiredToken`) always terminate polling and
-- preserve `current_interval_sec`.
theorem step_device_poll_terminal (status : DevicePollStatus) (cur max_b : Int64)
    (hterm : status = .Granted ∨ status = .AccessDenied ∨ status = .ExpiredToken) :
    step_device_poll_interval status cur max_b = (cur, false) := by
  unfold step_device_poll_interval
  rcases hterm with rfl | rfl | rfl <;> rfl

private theorem u64_shr63_and1 (x : UInt64) :
    (x >>> (63 : UInt64)) &&& 1 = if x.toBitVec.msb then 1 else 0 := by
  apply UInt64.eq_of_toBitVec_eq; apply BitVec.eq_of_toNat_eq
  have hlt : x.toBitVec.toNat < 2 ^ 64 := x.toBitVec.isLt
  have hmsb := BitVec.msb_eq_decide x.toBitVec
  have hlhs : ((x >>> (63 : UInt64)) &&& 1).toBitVec.toNat = (x.toBitVec.toNat / 2 ^ 63) % 2 := by
    change ((x.toBitVec >>> (63 % 64)) &&& 1#64).toNat = _
    rw [BitVec.toNat_and, BitVec.toNat_ushiftRight, show 63 % 64 = 63 by decide,
      show (1#64 : BitVec 64).toNat = 1 by decide, Nat.shiftRight_eq_div_pow,
      show (1 : Nat) = 2 ^ 1 - 1 by decide, Nat.and_two_pow_sub_one_eq_mod]
  rw [hlhs, hmsb]
  by_cases h : 2 ^ 63 ≤ x.toBitVec.toNat
  · simp only [h, decide_true, ↓reduceIte]
    have : x.toBitVec.toNat / 2 ^ 63 = 1 := by omega
    rw [this]; rfl
  · simp only [h, decide_false, Bool.false_eq_true, ↓reduceIte]
    have : x.toBitVec.toNat / 2 ^ 63 = 0 := by omega
    rw [this]; rfl

-- Helper: `add_sat_i64 a b ≥ 5` whenever `a ≥ 5` and `b ≥ 5`.
private theorem add_sat_i64_ge_5 (a b : Int64) (ha : 5 ≤ a.toInt) (hb : 5 ≤ b.toInt) :
    5 ≤ (add_sat_i64 a b).toInt := by
  unfold add_sat_i64 sat_mask_u64 ct_select_u64 I64_MIN I64_MAX
  dsimp only [Id.run, pure, Pure.pure]
  rw [Hiss.cast_i64_u64_eq, Hiss.cast_i64_u64_eq, Hiss.cast_u64_i64_eq,
    Hiss.shr_u64_nat_eq, Hiss.shr_u64_nat_eq, show UInt64.ofNat (63 % 64) = 63 from rfl]
  have ha_lt : a.toBitVec.toNat < 2 ^ 63 := by
    have hcond := BitVec.toInt_eq_toNat_cond a.toBitVec
    have hti : a.toBitVec.toInt = a.toInt := rfl
    split at hcond <;> omega
  have hb_lt : b.toBitVec.toNat < 2 ^ 63 := by
    have hcond := BitVec.toInt_eq_toNat_cond b.toBitVec
    have hti : b.toBitVec.toInt = b.toInt := rfl
    split at hcond <;> omega
  have hmsb_a : a.toBitVec.msb = false := by
    rw [BitVec.msb_eq_decide, decide_eq_false_iff_not]; omega
  have hmsb_b : b.toBitVec.msb = false := by
    rw [BitVec.msb_eq_decide, decide_eq_false_iff_not]; omega
  have ha_nat : a.toBitVec.toNat = a.toInt.toNat := by
    have := BitVec.toInt_eq_toNat_of_msb hmsb_a
    have hti : a.toBitVec.toInt = a.toInt := rfl
    omega
  have hb_nat : b.toBitVec.toNat = b.toInt.toNat := by
    have := BitVec.toInt_eq_toNat_of_msb hmsb_b
    have hti : b.toBitVec.toInt = b.toInt := rfl
    omega
  let ua : UInt64 := UInt64.ofBitVec a.toBitVec
  let ub : UInt64 := UInt64.ofBitVec b.toBitVec
  have hua_shr : (ua >>> (63 : UInt64)) &&& 1 = 0 := by
    rw [u64_shr63_and1]; change (if a.toBitVec.msb then _ else _) = _; simp [hmsb_a]
  change 5 ≤ (Int64.ofBitVec
    (((ua + ub) &&& ~~~(0 - ((((ua ^^^ (ua + ub)) &&& (ub ^^^ (ua + ub))) >>> (63 : UInt64) &&& 1) &&& 1))) |||
     (((Hiss.cast (9223372036854775807 : Int64) : UInt64) &&& ~~~(0 - ((ua >>> (63 : UInt64) &&& 1) &&& 1))) |||
      ((Hiss.cast (-9223372036854775807 - 1 : Int64) : UInt64) &&& (0 - ((ua >>> (63 : UInt64) &&& 1) &&& 1)))) &&&
     (0 - ((((ua ^^^ (ua + ub)) &&& (ub ^^^ (ua + ub))) >>> (63 : UInt64) &&& 1) &&& 1))).toBitVec).toInt
  rw [hua_shr]
  have hsat_val : ((Hiss.cast (9223372036854775807 : Int64) : UInt64) &&& ~~~(0 - ((0 : UInt64) &&& 1))) |||
      ((Hiss.cast (-9223372036854775807 - 1 : Int64) : UInt64) &&& (0 - ((0 : UInt64) &&& 1))) =
      (0x7FFFFFFFFFFFFFFF : UInt64) := by
    rw [Hiss.cast_i64_u64_eq, Hiss.cast_i64_u64_eq]; decide
  rw [hsat_val]
  have hsum_nat : (ua + ub).toBitVec.toNat = a.toBitVec.toNat + b.toBitVec.toNat := by
    change (a.toBitVec + b.toBitVec).toNat = _
    rw [BitVec.toNat_add]; exact Nat.mod_eq_of_lt (by omega)
  have hovf_bit : (((ua ^^^ (ua + ub)) &&& (ub ^^^ (ua + ub))) >>> (63 : UInt64)) &&& 1 =
      if (ua + ub).toBitVec.msb then 1 else 0 := by
    rw [u64_shr63_and1]
    have hmsb_expr : ((ua ^^^ (ua + ub)) &&& (ub ^^^ (ua + ub))).toBitVec.msb = (ua + ub).toBitVec.msb := by
      simp only [UInt64.toBitVec_and, UInt64.toBitVec_xor, BitVec.msb_and, BitVec.msb_xor]
      change ((a.toBitVec.msb ^^ (ua + ub).toBitVec.msb) && (b.toBitVec.msb ^^ (ua + ub).toBitVec.msb)) = _
      rw [hmsb_a, hmsb_b]
      cases (ua + ub).toBitVec.msb <;> rfl
    rw [hmsb_expr]
  rw [hovf_bit]
  cases hms : (ua + ub).toBitVec.msb
  · simp only [Bool.false_eq_true, ↓reduceIte]
    have hsel : ((ua + ub) &&& ~~~(0 - ((0 : UInt64) &&& 1))) |||
        ((0x7FFFFFFFFFFFFFFF : UInt64) &&& (0 - ((0 : UInt64) &&& 1))) = ua + ub := by
      apply UInt64.eq_of_toBitVec_eq
      change ((ua + ub).toBitVec &&& BitVec.allOnes 64 ||| (0x7FFFFFFFFFFFFFFF#64 &&& 0#64)) = (ua + ub).toBitVec
      simp only [BitVec.and_allOnes, BitVec.and_zero, BitVec.or_zero]
    rw [hsel]
    change 5 ≤ (ua + ub).toBitVec.toInt
    rw [BitVec.toInt_eq_toNat_of_msb hms, hsum_nat]
    omega
  · simp only [↓reduceIte]
    have hsel : ((ua + ub) &&& ~~~(0 - ((1 : UInt64) &&& 1))) |||
        ((0x7FFFFFFFFFFFFFFF : UInt64) &&& (0 - ((1 : UInt64) &&& 1))) = 0x7FFFFFFFFFFFFFFF := by
      apply UInt64.eq_of_toBitVec_eq; apply BitVec.eq_of_toNat_eq
      change ((ua + ub).toBitVec &&& 0#64 ||| (0x7FFFFFFFFFFFFFFF#64 &&& BitVec.allOnes 64)).toNat = _
      simp
    rw [hsel]; decide

-- Continuing statuses (`AuthorizationPending`, `SlowDown`, `TransportError`) ALWAYS return
-- `continue = true` with the next polling interval strictly inside `[5, max(max_backoff, 5)]`.
theorem step_device_poll_continuing_bounds (status : DevicePollStatus) (cur max_b : Int64)
    (hcont : status = .AuthorizationPending ∨ status = .SlowDown ∨ status = .TransportError) :
    let res := step_device_poll_interval status cur max_b
    res.2 = true ∧
    5 ≤ res.1.toInt ∧
    res.1 ≤ Hiss.max max_b DEFAULT_DEVICE_POLL_INTERVAL_SEC := by
  intro res
  have hbase5 : 5 ≤ (Hiss.max cur DEFAULT_DEVICE_POLL_INTERVAL_SEC).toInt := by
    unfold Hiss.max DEFAULT_DEVICE_POLL_INTERVAL_SEC
    split
    · exact Int.le_refl 5
    · next h =>
      have := Int64.le_iff_toInt_le.mp (Int64.not_lt.mp h)
      change (5 : Int) ≤ _ at this; omega
  have hceil5 : 5 ≤ (Hiss.max max_b DEFAULT_DEVICE_POLL_INTERVAL_SEC).toInt := by
    unfold Hiss.max DEFAULT_DEVICE_POLL_INTERVAL_SEC
    split
    · exact Int.le_refl 5
    · next h =>
      have := Int64.le_iff_toInt_le.mp (Int64.not_lt.mp h)
      change (5 : Int) ≤ _ at this; omega
  have hmin_bounds : ∀ x : Int64, 5 ≤ x.toInt →
      5 ≤ (Hiss.min x (Hiss.max max_b DEFAULT_DEVICE_POLL_INTERVAL_SEC)).toInt ∧
      Hiss.min x (Hiss.max max_b DEFAULT_DEVICE_POLL_INTERVAL_SEC) ≤
        Hiss.max max_b DEFAULT_DEVICE_POLL_INTERVAL_SEC := by
    intro x hx
    unfold Hiss.min
    split
    · exact ⟨hceil5, Int64.le_refl _⟩
    · next h => exact ⟨hx, Int64.not_lt.mp h⟩
  unfold res step_device_poll_interval
  dsimp only [Id.run, pure, Pure.pure]
  rcases hcont with rfl | rfl | rfl
  · refine ⟨rfl, hmin_bounds _ hbase5⟩
  · refine ⟨rfl, hmin_bounds _ (add_sat_i64_ge_5 _ _ hbase5 (by decide))⟩
  · refine ⟨rfl, hmin_bounds _ (add_sat_i64_ge_5 _ _ hbase5 hbase5)⟩

-- `parse_device_poll_error` recognizes the exact 4 RFC 8628 §3.5 error codes and fails closed
-- with `(TransportError, false)` on any other input.
theorem parse_device_poll_error_exact (code : Array UInt8) :
    (code = "authorization_pending".toUTF8.data →
      parse_device_poll_error code = (.AuthorizationPending, true)) ∧
    (code = "slow_down".toUTF8.data →
      parse_device_poll_error code = (.SlowDown, true)) ∧
    (code = "access_denied".toUTF8.data →
      parse_device_poll_error code = (.AccessDenied, true)) ∧
    (code = "expired_token".toUTF8.data →
      parse_device_poll_error code = (.ExpiredToken, true)) ∧
    (code ≠ "authorization_pending".toUTF8.data ∧ code ≠ "slow_down".toUTF8.data ∧
      code ≠ "access_denied".toUTF8.data ∧ code ≠ "expired_token".toUTF8.data →
      parse_device_poll_error code = (.TransportError, false)) := by
  refine ⟨fun h => by subst h; rfl, fun h => by subst h; rfl,
    fun h => by subst h; rfl, fun h => by subst h; rfl, ?_⟩
  rintro ⟨h1, h2, h3, h4⟩
  unfold parse_device_poll_error
  dsimp only [Id.run, pure, Pure.pure]
  have e1 : (#[97, 117, 116, 104, 111, 114, 105, 122, 97, 116, 105, 111, 110, 95, 112, 101, 110, 100, 105, 110, 103] : Array UInt8) = "authorization_pending".toUTF8.data := by decide
  have e2 : (#[115, 108, 111, 119, 95, 100, 111, 119, 110] : Array UInt8) = "slow_down".toUTF8.data := by decide
  have e3 : (#[97, 99, 99, 101, 115, 115, 95, 100, 101, 110, 105, 101, 100] : Array UInt8) = "access_denied".toUTF8.data := by decide
  have e4 : (#[101, 120, 112, 105, 114, 101, 100, 95, 116, 111, 107, 101, 110] : Array UInt8) = "expired_token".toUTF8.data := by decide
  rw [e1, e2, e3, e4]
  simp only [beq_false_of_ne h1, beq_false_of_ne h2, beq_false_of_ne h3, beq_false_of_ne h4,
    Bool.false_eq_true, ↓reduceIte]

#guard step_device_poll_interval .AuthorizationPending 5 60 == (5, true)
#guard step_device_poll_interval .SlowDown 5 60 == (10, true)
#guard step_device_poll_interval .SlowDown 58 60 == (60, true)
#guard step_device_poll_interval .TransportError 10 60 == (20, true)
#guard step_device_poll_interval .Granted 10 60 == (10, false)
#guard parse_device_poll_error "slow_down".toUTF8.data == (.SlowDown, true)
#guard parse_device_poll_error "invalid_grant".toUTF8.data == (.TransportError, false)

end WingProofs.AuthDeviceGrantProps
