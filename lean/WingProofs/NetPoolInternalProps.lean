-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

-- Formal proofs over `WingProofs.Gen.NetPoolInternal` (generated from net/pool_internal.goose).
-- Covers epoll RDHUP/error signaling, fail-closed pool key overflow detection, injective scheme
-- encoding, numeric-dot host validation, group idleness, and saturating Retry-After conversion.
-- Pure kernel proofs (zero bv_decide / native axioms).
import WingProofs.Gen.NetPoolInternal

namespace WingProofs.NetPoolInternalProps

open Hiss
open WingProofs.Gen.NetPoolInternal

#guard is_epoll_rdhup_signaled 0 == false
#guard is_epoll_rdhup_signaled EPOLLRDHUP == true
#guard is_epoll_rdhup_signaled POLL_ERROR == true
#guard is_epoll_rdhup_signaled POLL_HANGUP == true
#guard is_all_numeric_dot_host #[] == false
#guard is_all_numeric_dot_host #[46, 46] == false
#guard is_all_numeric_dot_host #[49, 50, 55, 46, 48, 46, 48, 46, 49] == true
#guard is_all_numeric_dot_host #[101, 120, 97, 109, 112, 108, 101] == false
#guard retry_after_sec_to_ms_sat (-5) == 0
#guard retry_after_sec_to_ms_sat 0 == 0
#guard retry_after_sec_to_ms_sat 60 == 60000
#guard retry_after_sec_to_ms_sat I64_MAX == I64_MAX

-- `is_epoll_rdhup_signaled` triggers iff any error/hangup/RDHUP bit (mask 0x201C) is set.
theorem is_epoll_rdhup_signaled_iff (events : UInt32) :
    is_epoll_rdhup_signaled events = true ↔ (events &&& 0x201C) ≠ 0 := by
  unfold is_epoll_rdhup_signaled
  dsimp only [Id.run, pure, Pure.pure]
  have hm : ((((POLL_ERROR ||| POLL_HANGUP) ||| EPOLLRDHUP) ||| EPOLL_ERR) ||| EPOLL_HUP) = 0x201C := by
    decide
  rw [hm, bne_iff_ne]

-- Distinct pool schemes NEVER collide in `pool_scheme_to_u64` (values strictly in `[1, 5]`).
theorem pool_scheme_to_u64_injective (a b : PoolScheme)
    (h : pool_scheme_to_u64 a = pool_scheme_to_u64 b) : a = b := by
  cases a <;> cases b <;> first | rfl | exact absurd h (by decide)

theorem pool_scheme_to_u64_range (s : PoolScheme) :
    1 ≤ (pool_scheme_to_u64 s).toNat ∧ (pool_scheme_to_u64 s).toNat ≤ 5 := by
  cases s <;> decide

-- Fail-closed key truncation defense: ANY overflowed component marks the entire `PoolKey` overflowed.
theorem is_pool_key_overflowed_iff (key : PoolKey) :
    is_pool_key_overflowed key = true ↔
      key.origin_endpoint.overflowed = true ∨
      key.partition_key.overflowed = true ∨
      ∃ srv ∈ key.proxy_chain.servers, srv.overflowed = true := by
  unfold is_pool_key_overflowed
  dsimp only [Id.run, pure, Pure.pure]
  by_cases ho : key.origin_endpoint.overflowed = true
  · simp [ho]
  · by_cases hp : key.partition_key.overflowed = true
    · simp [hp]
    · have hof : key.origin_endpoint.overflowed = false := Bool.eq_false_iff.mpr ho
      have hpf : key.partition_key.overflowed = false := Bool.eq_false_iff.mpr hp
      simp only [hof, hpf, Bool.or_false, Bool.false_eq_true, ↓reduceIte, false_or]
      have hlist : ∀ (l : List ProxyServer),
          (Id.run (do
            for srv in l do
              if srv.overflowed then return true
            return false) = true) ↔ (∃ srv ∈ l, srv.overflowed = true) := by
        intro l
        induction l with
        | nil => simp [Id.run, List.forIn_nil, bind, pure, Pure.pure]
        | cons x xs ih =>
          cases hx : x.overflowed
          · have hlhs :
                (Id.run do
                  for srv in x :: xs do
                    if srv.overflowed then return true
                  return false) =
                (Id.run do
                  for srv in xs do
                    if srv.overflowed then return true
                  return false) := by
              simp only [Id.run, List.forIn_cons, hx, Bool.false_eq_true, ↓reduceIte,
                bind, pure, Pure.pure]
            rw [hlhs, ih]
            simp [hx]
          · simp [Id.run, List.forIn_cons, hx, bind, pure, Pure.pure]
      rw [← Array.forIn_toList (m := Id)]
      change (Id.run do
        for srv in key.proxy_chain.servers.toList do
          if srv.overflowed then return true
        return false) = true ↔ _
      rw [hlist key.proxy_chain.servers.toList]
      constructor
      · rintro ⟨s, hs, ho⟩; exact ⟨s, by simpa using hs, ho⟩
      · rintro ⟨s, hs, ho⟩; exact ⟨s, by simpa using hs, ho⟩

-- `is_all_numeric_dot_host` returns true iff every byte is `.` or ASCII digit AND at least one digit exists.
theorem is_all_numeric_dot_host_iff (host : Array UInt8) :
    is_all_numeric_dot_host host = true ↔
      (∀ b ∈ host, b = 46 ∨ (48 ≤ b ∧ b ≤ 57)) ∧
      (∃ b ∈ host, 48 ≤ b ∧ b ≤ 57) := by
  have hgen : ∀ (l : List UInt8) (saw : Bool),
      (Id.run do
        let mut saw_digit := saw
        for b in l do
          if b == 46 then continue
          if !(is_ascii_digit b) then return false
          saw_digit := true
        return saw_digit) = true ↔
      ((∀ b ∈ l, b = 46 ∨ (48 ≤ b ∧ b ≤ 57)) ∧
       (saw = true ∨ ∃ b ∈ l, 48 ≤ b ∧ b ≤ 57)) := by
    intro l
    induction l with
    | nil =>
      intro saw
      simp [Id.run, List.forIn_nil, bind, pure, Pure.pure]
    | cons x xs ih =>
      intro saw
      by_cases hdot : x = 46
      · subst hdot
        have hlhs :
            (Id.run do
              let mut saw_digit := saw
              for b in (46 : UInt8) :: xs do
                if b == 46 then continue
                if !(is_ascii_digit b) then return false
                saw_digit := true
              return saw_digit) =
            (Id.run do
              let mut saw_digit := saw
              for b in xs do
                if b == 46 then continue
                if !(is_ascii_digit b) then return false
                saw_digit := true
              return saw_digit) := by
          simp only [Id.run, List.forIn_cons, beq_self_eq_true, ↓reduceIte, bind, pure, Pure.pure]
        rw [hlhs, ih saw]
        constructor
        · rintro ⟨hall, hs⟩
          refine ⟨fun b hb => (List.mem_cons.mp hb).elim (fun h => Or.inl h) (hall b), ?_⟩
          rcases hs with h | ⟨b, hb, hd⟩
          · exact Or.inl h
          · exact Or.inr ⟨b, List.mem_cons_of_mem _ hb, hd⟩
        · rintro ⟨hall, hs⟩
          refine ⟨fun b hb => hall b (List.mem_cons_of_mem _ hb), ?_⟩
          rcases hs with h | ⟨b, hb, hd⟩
          · exact Or.inl h
          · rcases List.mem_cons.mp hb with rfl | hb'
            · exact absurd hd.1 (by decide)
            · exact Or.inr ⟨b, hb', hd⟩
      · have hdotf : (x == 46) = false := beq_false_of_ne hdot
        by_cases hdig : 48 ≤ x ∧ x ≤ 57
        · have hdt : is_ascii_digit x = true := by
            unfold is_ascii_digit; simp [Id.run, pure, Pure.pure, hdig.1, hdig.2]
          have hlhs :
              (Id.run do
                let mut saw_digit := saw
                for b in x :: xs do
                  if b == 46 then continue
                  if !(is_ascii_digit b) then return false
                  saw_digit := true
                return saw_digit) =
              (Id.run do
                let mut saw_digit := true
                for b in xs do
                  if b == 46 then continue
                  if !(is_ascii_digit b) then return false
                  saw_digit := true
                return saw_digit) := by
            simp only [Id.run, List.forIn_cons, hdotf, Bool.false_eq_true, ↓reduceIte, hdt,
              Bool.not_true, bind, pure, Pure.pure]
          rw [hlhs, ih true]
          constructor
          · rintro ⟨hall, _⟩
            exact ⟨fun b hb => (List.mem_cons.mp hb).elim (fun h => by subst h; exact Or.inr hdig) (hall b),
              Or.inr ⟨x, List.mem_cons_self, hdig⟩⟩
          · rintro ⟨hall, _⟩
            exact ⟨fun b hb => hall b (List.mem_cons_of_mem _ hb), Or.inl rfl⟩
        · have hdf : is_ascii_digit x = false := by
            unfold is_ascii_digit; dsimp only [Id.run, pure, Pure.pure]
            cases hb : ((x >= 48) && (x <= 57))
            · rfl
            · exfalso; simp only [Bool.and_eq_true, decide_eq_true_eq] at hb; exact hdig hb
          simp only [Id.run, List.forIn_cons, hdotf, Bool.false_eq_true, ↓reduceIte, hdf,
            Bool.not_false, bind, pure, Pure.pure, false_iff]
          rintro ⟨hall, _⟩
          rcases hall x List.mem_cons_self with hd | hdg
          · exact hdot hd
          · exact hdig hdg
  unfold is_all_numeric_dot_host
  simp only [Id.run]
  rw [← Array.forIn_toList (m := Id)]
  change (Id.run do
    let mut saw_digit := false
    for b in host.toList do
      if b == 46 then continue
      if !(is_ascii_digit b) then return false
      saw_digit := true
    return saw_digit) = true ↔ _
  rw [hgen host.toList false]
  simp only [Bool.false_eq_true, false_or]
  constructor
  · rintro ⟨h1, ⟨b, hb, hd⟩⟩
    exact ⟨fun x hx => h1 x (by simpa using hx), ⟨b, by simpa using hb, hd⟩⟩
  · rintro ⟨h1, ⟨b, hb, hd⟩⟩
    exact ⟨fun x hx => h1 x (by simpa using hx), ⟨b, by simpa using hb, hd⟩⟩

theorem is_origin_group_unused_spec (grp : ConnectionGroup) :
    is_origin_group_unused grp = true ↔
      grp.active_conns ≤ 0 ∧ grp.idle_conns ≤ 0 ∧
      grp.dials_in_progress ≤ 0 ∧ is_queue_empty grp.wait_queue = true := by
  unfold is_origin_group_unused
  dsimp only [Id.run, pure, Pure.pure]
  simp only [Bool.and_eq_true, decide_eq_true_eq, and_assoc]

-- `retry_after_sec_to_ms_sat`: ALWAYS non-negative, maps `≤ 0` to `0`, and saturates to `I64_MAX`.
theorem retry_after_sec_to_ms_sat_nonneg (s : Int64) :
    0 ≤ (retry_after_sec_to_ms_sat s).toInt := by
  unfold retry_after_sec_to_ms_sat
  dsimp only [Id.run, pure, Pure.pure]
  have hmax_val : (Hiss.cast I64_MAX : UInt64).toNat = 2 ^ 63 - 1 := by decide
  generalize hm : mul_sat_u64 (Hiss.cast (Hiss.max s 0) : UInt64) 1000 = m
  have hle : (Hiss.min m (Hiss.cast I64_MAX : UInt64)).toNat < 2 ^ 63 := by
    unfold Hiss.min
    split
    · omega
    · rename_i hnot
      have h1 : m ≤ (Hiss.cast I64_MAX : UInt64) := UInt64.not_lt.mp hnot
      have h2 := UInt64.le_iff_toNat_le.mp h1
      omega
  rw [Hiss.cast_u64_i64_eq]
  change ((Hiss.min m (Hiss.cast I64_MAX : UInt64)).toBitVec).toInt ≥ 0
  rw [BitVec.toInt_eq_toNat_cond, ite_eq_left (by change 2 * (Hiss.min m _).toNat < 2 ^ 64; omega)]
  omega

theorem retry_after_sec_to_ms_sat_nonpos_zero (s : Int64) (h : s ≤ 0) :
    retry_after_sec_to_ms_sat s = 0 := by
  unfold retry_after_sec_to_ms_sat Hiss.max
  dsimp only [Id.run, pure, Pure.pure]
  by_cases hlt : s < 0
  · simp [hlt]; decide
  · have heq : s = 0 := Int64.le_antisymm h (Int64.not_lt.mp hlt)
    subst heq; decide

end WingProofs.NetPoolInternalProps
