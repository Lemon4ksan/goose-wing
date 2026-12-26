-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

-- Formal proofs over `WingProofs.Gen.NetPoller` (generated from net/poller_internal.goose).
-- Covers poll interest / epoll / io_uring / kqueue flag translation invariants, non-zero
-- registration generation wrap, injective io_uring user_data packing, and coarse timer wheel guards.
-- Pure kernel proofs (zero bv_decide / native axioms).
import WingProofs.Gen.NetPoller

namespace WingProofs.NetPollerProps

open Hiss
open WingProofs.Gen.NetPoller

#guard poll_flags_to_interest 0 == PollInterest.None
#guard poll_flags_to_interest POLL_READ == PollInterest.Read
#guard poll_flags_to_interest POLL_WRITE == PollInterest.Write
#guard poll_flags_to_interest (POLL_READ ||| POLL_WRITE) == PollInterest.ReadWrite
#guard next_poller_reg_gen 0 == 1
#guard next_poller_reg_gen 0xFFFFFFFF == 1
#guard next_poller_reg_gen 41 == 42
#guard is_coarse_timeout_expired COARSE_TIMEOUT_DISABLED 10 100 == .ok false
#guard is_coarse_timeout_expired COARSE_TIMEOUT_PENDING 10 100 == .ok false
#guard is_coarse_timeout_expired 15 10 5 == .ok true
#guard is_coarse_timeout_expired 15 10 4 == .ok false
#guard map_uring_revents_to_poll_flags (URING_POLLIN_MASK ||| URING_POLLHUP_MASK) == (POLL_READ ||| POLL_HANGUP)

-- Epoll and io_uring poll masks agree identically across all `PollInterest` variants and are injective.
theorem interest_to_epoll_eq_uring_and_injective (a b : PollInterest) :
    interest_to_epoll_flags a = interest_to_uring_poll_mask a ∧
    (interest_to_epoll_flags a = interest_to_epoll_flags b → a = b) := by
  cases a <;> cases b <;> decide

-- `uring_events_to_poll_mask` composed with `interest_to_epoll_flags` equals `interest_to_uring_poll_mask`.
theorem interest_epoll_to_uring_roundtrip (i : PollInterest) :
    uring_events_to_poll_mask (interest_to_epoll_flags i) = interest_to_uring_poll_mask i := by
  cases i <;> decide

-- `next_poller_reg_gen` NEVER produces sentinel 0 across the entire 2^32 UInt32 space.
theorem next_poller_reg_gen_never_zero (gen : UInt32) :
    next_poller_reg_gen gen ≠ 0 ∧
    next_poller_reg_gen 0 = 1 ∧
    next_poller_reg_gen 0xFFFFFFFF = 1 := by
  refine ⟨?_, rfl, rfl⟩
  unfold next_poller_reg_gen
  dsimp only [Id.run, pure, Pure.pure]
  by_cases h0 : gen = 0
  · subst h0; decide
  · by_cases hm : gen = 0xFFFFFFFF
    · subst hm; decide
    · simp only [beq_false_of_ne h0, beq_false_of_ne hm, Bool.or_false, Bool.false_eq_true, ↓reduceIte]
      intro hzero
      have ht := congrArg UInt32.toNat hzero
      have hlt : gen.toNat < 2 ^ 32 - 1 := by
        have h1 : gen.toNat < 2 ^ 32 := gen.toBitVec.isLt
        have hne : gen.toNat ≠ 2 ^ 32 - 1 := fun he => hm (by
          apply UInt32.eq_of_toBitVec_eq; apply BitVec.eq_of_toNat_eq; exact he)
        omega
      rw [UInt32.toNat_add, show (1 : UInt32).toNat = 1 from rfl,
        Nat.mod_eq_of_lt (by omega)] at ht
      change gen.toNat + 1 = 0 at ht
      omega

private theorem or_mul_2p32 (a b : Nat) (hb : b < 2 ^ 32) :
    (a * 2 ^ 32) ||| b = a * 2 ^ 32 + b := by
  apply Nat.eq_of_testBit_eq; intro k
  rw [Nat.testBit_or, show a * 2 ^ 32 = 2 ^ 32 * a by omega, Nat.testBit_two_pow_mul]
  by_cases hk : k < 32
  · have h1 : decide (32 ≤ k) = false := decide_eq_false (by omega)
    rw [h1, Bool.false_and, Bool.false_or, Nat.testBit_eq_decide_div_mod_eq, Nat.testBit_eq_decide_div_mod_eq]
    have hsplit : 2 ^ 32 = 2 ^ k * 2 ^ (32 - k) := by rw [← Nat.pow_add, Nat.add_sub_cancel' (by omega)]
    have hdiv : (2 ^ 32 * a + b) / 2 ^ k = a * 2 ^ (32 - k) + b / 2 ^ k := by
      rw [hsplit, show 2 ^ k * 2 ^ (32 - k) * a + b = b + 2 ^ k * (a * 2 ^ (32 - k)) by
        rw [Nat.add_comm]; congr 1; rw [Nat.mul_assoc, Nat.mul_comm (2 ^ (32 - k)) a]]
      rw [Nat.add_mul_div_left _ _ (Nat.two_pow_pos k), Nat.add_comm]
    have heven : 2 ∣ 2 ^ (32 - k) := by
      rw [show 32 - k = (31 - k) + 1 by omega, Nat.pow_succ]; exact Nat.dvd_mul_left 2 _
    rcases heven with ⟨m, hm⟩
    rw [hdiv, hm, show a * (2 * m) + b / 2 ^ k = b / 2 ^ k + 2 * (a * m) by
      rw [Nat.add_comm]; congr 1; rw [Nat.mul_left_comm]]
    rw [Nat.add_mul_mod_self_left]
  · have hge : 32 ≤ k := by omega
    have hb0 : b.testBit k = false :=
      Nat.testBit_lt_two_pow (Nat.lt_of_lt_of_le hb (Nat.pow_le_pow_right (by decide) hge))
    rw [hb0, Bool.or_false, decide_eq_true hge, Bool.true_and,
      Nat.testBit_eq_decide_div_mod_eq, Nat.testBit_eq_decide_div_mod_eq]
    have hsplit : 2 ^ k = 2 ^ 32 * 2 ^ (k - 32) := by rw [← Nat.pow_add, Nat.add_sub_cancel' hge]
    rw [hsplit, ← Nat.div_div_eq_div_mul,
      show 2 ^ 32 * a + b = b + 2 ^ 32 * a by omega,
      Nat.add_mul_div_left _ _ (by decide : 0 < 2 ^ 32),
      Nat.div_eq_of_lt hb, Nat.zero_add]

-- `poller_uring_user_data` losslessly packs `(gen, reg_idx)` into 64 bits (injective on valid indices).
theorem poller_uring_user_data_injective (idx1 idx2 : Int64) (g1 g2 : UInt32)
    (hi1 : 0 ≤ idx1.toInt ∧ idx1.toInt < 2 ^ 32)
    (hi2 : 0 ≤ idx2.toInt ∧ idx2.toInt < 2 ^ 32)
    (heq : poller_uring_user_data idx1 g1 = poller_uring_user_data idx2 g2) :
    g1 = g2 ∧ idx1 = idx2 := by
  have hpack : ∀ idx : Int64, ∀ g : UInt32, 0 ≤ idx.toInt → idx.toInt < 2 ^ 32 →
      (poller_uring_user_data idx g).toNat = g.toNat * 2 ^ 32 + idx.toInt.toNat := by
    intro idx g hlo hhi
    unfold poller_uring_user_data
    dsimp only [Id.run, pure, Pure.pure]
    have hg : (Hiss.cast g : UInt64).toNat = g.toNat := by
      rw [Hiss.cast_u32_u64_eq]
      change (g.toBitVec.setWidth 64).toNat = g.toNat
      rw [BitVec.toNat_setWidth, Nat.mod_eq_of_lt (by have := g.toBitVec.isLt; omega)]; rfl
    have hshl : (Hiss.shl (Hiss.cast g : UInt64) 32).toNat = g.toNat * 2 ^ 32 := by
      have hglt : g.toNat < 2 ^ 32 := g.toBitVec.isLt
      rw [Hiss.shl_u64_nat_eq, show UInt64.ofNat (32 % 64) = 32 from rfl,
        UInt64.toNat_shiftLeft, show (32 : UInt64).toNat % 64 = 32 from rfl, hg,
        Nat.shiftLeft_eq, Nat.mod_eq_of_lt (by omega)]
    have hidx : ((Hiss.cast idx : UInt64) &&& 0xFFFFFFFF).toNat = idx.toInt.toNat := by
      rw [Hiss.cast_i64_u64_eq, UInt64.toNat_and,
        show (0xFFFFFFFF : UInt64).toNat = 2 ^ 32 - 1 by decide,
        Nat.and_two_pow_sub_one_eq_mod]
      have hti : idx.toBitVec.toInt = idx.toInt := rfl
      have htn : (idx.toInt.toNat : Int) = idx.toInt := Int.toNat_of_nonneg hlo
      have hbv : idx.toBitVec.toNat = idx.toInt.toNat := by
        have hcond := BitVec.toInt_eq_toNat_cond idx.toBitVec
        have hlt : idx.toBitVec.toNat < 2 ^ 63 := by split at hcond <;> omega
        rw [ite_eq_left (by omega)] at hcond
        omega
      change idx.toBitVec.toNat % 2 ^ 32 = idx.toInt.toNat
      rw [hbv, Nat.mod_eq_of_lt (by omega)]
    rw [UInt64.toNat_or, hshl, hidx]
    exact or_mul_2p32 g.toNat idx.toInt.toNat (by omega)
  have ht := congrArg UInt64.toNat heq
  rw [hpack idx1 g1 hi1.1 hi1.2, hpack idx2 g2 hi2.1 hi2.2] at ht
  have hg_eq : g1.toNat = g2.toNat := by omega
  have htn1 : (idx1.toInt.toNat : Int) = idx1.toInt := Int.toNat_of_nonneg hi1.1
  have htn2 : (idx2.toInt.toNat : Int) = idx2.toInt := Int.toNat_of_nonneg hi2.1
  have hi_eq : idx1.toInt = idx2.toInt := by omega
  exact ⟨UInt32.eq_of_toBitVec_eq (BitVec.eq_of_toNat_eq hg_eq),
    Int64.toBitVec_inj.mp (BitVec.eq_of_toInt_eq hi_eq)⟩

-- Coarse timer wheel sentinels (DISABLED=255, PENDING=254) NEVER expire; `elapsed ≥ 240` always expires active timers.
theorem is_coarse_timeout_expired_sentinels (old_tick elapsed : UInt64) :
    is_coarse_timeout_expired COARSE_TIMEOUT_DISABLED old_tick elapsed = .ok false ∧
    is_coarse_timeout_expired COARSE_TIMEOUT_PENDING old_tick elapsed = .ok false := by
  constructor <;> (unfold is_coarse_timeout_expired; simp [COARSE_TIMEOUT_DISABLED, COARSE_TIMEOUT_PENDING, pure, Except.pure])

theorem is_coarse_timeout_expired_full_wrap (t : UInt8) (old_tick elapsed : UInt64)
    (h1 : t ≠ COARSE_TIMEOUT_DISABLED) (h2 : t ≠ COARSE_TIMEOUT_PENDING)
    (hel : elapsed ≥ 240) :
    is_coarse_timeout_expired t old_tick elapsed = .ok true := by
  unfold is_coarse_timeout_expired
  have hnot : ¬(elapsed < 240) := UInt64.not_lt.mpr hel
  simp [bne_iff_ne.mpr h1, bne_iff_ne.mpr h2, hnot, pure, Except.pure]

-- `uring_poll_mask_to_events` and `map_uring_revents_to_poll_flags` agree identically for every `UInt32`.
theorem map_uring_revents_eq_poll_mask_to_events (revents : UInt32) :
    map_uring_revents_to_poll_flags revents = uring_poll_mask_to_events revents := by
  unfold map_uring_revents_to_poll_flags uring_poll_mask_to_events
  have h1 : POLL_NONE = (0 : UInt32) := rfl
  have h2 : POLL_READ = (1 : UInt32) := rfl
  have h3 : POLL_WRITE = (2 : UInt32) := rfl
  have h4 : POLL_ERROR = (4 : UInt32) := rfl
  have h5 : POLL_HANGUP = (8 : UInt32) := rfl
  rw [h1, h2, h3, h4, h5]

-- `map_kevent_to_poll_flags`: `is_eof = true` iff `EV_EOF` bit set; `POLL_ERROR` requires both `is_eof` and `fflags ≠ 0`.
theorem map_kevent_to_poll_flags_eof_spec (kev : Kevent) :
    (map_kevent_to_poll_flags kev).2 = ((kev.flags &&& EV_EOF) != 0) ∧
    ((kev.flags &&& EV_EOF) = 0 → ((map_kevent_to_poll_flags kev).1 &&& (POLL_HANGUP ||| POLL_ERROR)) = 0) := by
  unfold map_kevent_to_poll_flags
  dsimp only [Id.run, pure, Pure.pure]
  constructor
  · repeat (split <;> try rfl)
  · intro heof
    have hne : ((kev.flags &&& EV_EOF) != 0) = false := by simp [heof]
    simp only [hne, Bool.false_and, Bool.false_eq_true, ↓reduceIte]
    by_cases h1 : kev.filter = EVFILT_READ
    · simp [h1]; decide
    · by_cases h2 : kev.filter = EVFILT_WRITE
      · simp [h2]; decide
      · simp [beq_false_of_ne h1, beq_false_of_ne h2]; decide

end WingProofs.NetPollerProps
