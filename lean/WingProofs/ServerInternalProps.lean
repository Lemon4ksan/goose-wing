-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

-- Formal proofs over `WingProofs.Gen.ServerInternal` (generated from server/internal.goose).
-- Covers HTTP route cache freshness partitioning (`HitFresh`/`HitStaleNeedsUpdate`/`Miss`),
-- monotonic high-water-mark advancement, SoA connection slot bounds, L1 bitmap OOB fail-closed
-- decoding, and SoA column alignment invariants.
-- Pure kernel proofs (zero bv_decide / native axioms).
import WingProofs.Gen.ServerInternal

namespace WingProofs.ServerInternalProps

open Hiss
open WingProofs.Gen.ServerInternal

#guard classify_cache_age ({ } : HttpRouteCache) 1000 1500 == CacheLookup.HitFresh
#guard classify_cache_age ({ } : HttpRouteCache) 1000 3000 == CacheLookup.HitStaleNeedsUpdate
#guard classify_cache_age ({ } : HttpRouteCache) 1000 7000 == CacheLookup.Miss
#guard classify_cache_age ({ } : HttpRouteCache) 5000 1000 == CacheLookup.HitFresh
#guard advance_high_water_mark 10 5 == 10
#guard advance_high_water_mark 10 10 == 11
#guard soa_table_columns_aligned ({ } : SoAConnTable) == true

-- `classify_cache_age` partitions time cleanly into Fresh (`age ≤ lower`), Stale (`lower < age ≤ upper`), and Miss.
theorem classify_cache_age_spec (c : HttpRouteCache) (created_ms now_ms : UInt64) :
    (classify_cache_age c created_ms now_ms = CacheLookup.HitFresh ↔
      sub_sat_u64 now_ms created_ms ≤ c.lower_expiry_ms) ∧
    (classify_cache_age c created_ms now_ms = CacheLookup.HitStaleNeedsUpdate ↔
      c.lower_expiry_ms < sub_sat_u64 now_ms created_ms ∧
      sub_sat_u64 now_ms created_ms ≤ c.upper_expiry_ms) ∧
    (classify_cache_age c created_ms now_ms = CacheLookup.Miss ↔
      c.lower_expiry_ms < sub_sat_u64 now_ms created_ms ∧
      c.upper_expiry_ms < sub_sat_u64 now_ms created_ms) := by
  unfold classify_cache_age
  dsimp only [Id.run, pure, Pure.pure]
  by_cases h1 : sub_sat_u64 now_ms created_ms ≤ c.lower_expiry_ms
  · have hn1 : ¬(c.lower_expiry_ms < sub_sat_u64 now_ms created_ms) := UInt64.not_lt.mpr h1
    simp [h1, hn1]
  · have hgt1 : c.lower_expiry_ms < sub_sat_u64 now_ms created_ms := UInt64.not_le.mp h1
    by_cases h2 : sub_sat_u64 now_ms created_ms ≤ c.upper_expiry_ms
    · have hn2 : ¬(c.upper_expiry_ms < sub_sat_u64 now_ms created_ms) := UInt64.not_lt.mpr h2
      simp [h1, hgt1, h2, hn2]
    · have hgt2 : c.upper_expiry_ms < sub_sat_u64 now_ms created_ms := UInt64.not_le.mp h2
      simp [h1, hgt1, h2, hgt2]

-- `advance_high_water_mark` is strictly monotonic: never decreases `current_limit`.
theorem advance_high_water_mark_monotonic (current_limit slot : Int64) :
    current_limit ≤ advance_high_water_mark current_limit slot := by
  unfold advance_high_water_mark Hiss.max
  dsimp only [Id.run, pure, Pure.pure]
  by_cases h : add_sat_i64 slot 1 < current_limit
  · simp [h]
  · simp only [h, ↓reduceIte]; exact Int64.not_lt.mp h

-- `is_valid_slot` iff `0 ≤ slot < table.fds.len` (never accepts negative indices).
theorem is_valid_slot_iff (table : SoAConnTable) (slot : Int64) :
    is_valid_slot table slot = true ↔ 0 ≤ slot ∧ slot < Hiss.len table.fds := by
  unfold is_valid_slot
  dsimp only [Id.run, pure, Pure.pure]
  simp only [Bool.and_eq_true, decide_eq_true_eq, ge_iff_le]

-- `soa_free_decode_l1` fails closed with `-1` on any out-of-range L1 index without aborting.
theorem soa_free_decode_l1_rejects_oob (table : SoAConnTable) (l1_i limit : Int64)
    (hoob : l1_i < 0 ∨ Hiss.len table.free_l1 ≤ l1_i) :
    soa_free_decode_l1 table l1_i limit = .ok (-1) := by
  unfold soa_free_decode_l1
  have hnot : (decide (l1_i ≥ 0) && decide (l1_i < Hiss.len table.free_l1)) = false := by
    cases hc : (decide (l1_i ≥ 0) && decide (l1_i < Hiss.len table.free_l1))
    · rfl
    · exfalso; simp only [Bool.and_eq_true, decide_eq_true_eq] at hc
      rcases hoob with hlt | hge
      · exact Int64.not_le.mpr hlt hc.1
      · exact Int64.not_lt.mpr hge hc.2
  simp [hnot, pure, Except.pure]

-- Default empty `SoAConnTable` satisfies full 35-column length alignment.
theorem soa_table_default_aligned :
    soa_table_columns_aligned ({ } : SoAConnTable) = true := rfl

end WingProofs.ServerInternalProps
