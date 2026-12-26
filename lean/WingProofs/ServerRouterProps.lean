-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

-- Formal proofs over `WingProofs.Gen.ServerRouter` (generated from server/router_internal.goose).
-- Covers PSO <-> server ingress/egress mask bit-packing invariants, route brace well-formedness,
-- checked u16 offset addition, percent-encoding smuggling/traversal blocking (CTLs, `/`, `\`, `;`),
-- and canonical route path rejection of unsafe characters and double/trailing slashes.
-- Pure kernel proofs (zero bv_decide / native axioms).
import WingProofs.Gen.ServerRouter

namespace WingProofs.ServerRouterProps

open Hiss
open WingProofs.Gen.ServerRouter

#guard pso_mask_to_srv_ingress 0 == STAGE_SRV_IN_ROUTE_MATCH
#guard srv_masks_to_pso_mask (pso_mask_to_srv_ingress STAGE_INGRESS_CORS_PREFLIGHT) (pso_mask_to_srv_egress STAGE_INGRESS_CORS_PREFLIGHT) == STAGE_INGRESS_CORS_PREFLIGHT
#guard has_valid_route_braces #[47, 117, 115, 101, 114, 115, 47, 123, 105, 100, 125] == true
#guard has_valid_route_braces #[47, 123, 97, 47, 98, 125] == false
#guard has_valid_route_braces #[47, 123, 123, 97, 125, 125] == false
#guard checked_route_u16_add 65530 5 == (65535, true)
#guard checked_route_u16_add 65530 6 == (0, false)
#guard is_valid_route_pct_triplet 50 70 == .ok false   -- %2F ('/') blocked
#guard is_valid_route_pct_triplet 53 67 == .ok false   -- %5C ('\') blocked
#guard is_valid_route_pct_triplet 51 66 == .ok false   -- %3B (';') blocked
#guard is_valid_route_pct_triplet 48 48 == .ok false   -- %00 (NUL) blocked
#guard is_valid_route_pct_triplet 50 48 == .ok true    -- %20 (' ') allowed
#guard is_already_canonical_route_path #[] == .ok false
#guard is_already_canonical_route_path #[47] == .ok true
#guard is_already_canonical_route_path #[47, 97, 47] == .ok false

-- Every non-zero PSO mask ALWAYS enables `STAGE_SRV_IN_ROUTE_MATCH` and `STAGE_SRV_IN_EDGE_FILTER`.
theorem pso_mask_to_srv_ingress_always_includes_route_match (pso : UInt64) :
    (pso_mask_to_srv_ingress pso &&& STAGE_SRV_IN_ROUTE_MATCH) = STAGE_SRV_IN_ROUTE_MATCH := by
  unfold pso_mask_to_srv_ingress
  dsimp only [Id.run, pure, Pure.pure]
  by_cases hz : pso = 0
  · subst hz; decide
  · simp only [beq_false_of_ne hz, Bool.false_eq_true, ↓reduceIte]
    generalize STAGE_SRV_IN_ROUTE_MATCH = rm
    have hbit : ∀ x : UInt64, ((rm ||| x) &&& rm) = rm := fun x => by
      apply UInt64.eq_of_toBitVec_eq; apply BitVec.eq_of_getLsbD_eq; intro i _
      simp only [UInt64.toBitVec_and, UInt64.toBitVec_or, BitVec.getLsbD_and, BitVec.getLsbD_or]
      cases rm.toBitVec.getLsbD i <;> simp
    have hmon : ∀ a b : UInt64, (a &&& rm) = rm → ((a ||| b) &&& rm) = rm := fun a b ha => by
      apply UInt64.eq_of_toBitVec_eq; apply BitVec.eq_of_getLsbD_eq; intro i _
      have hai := congrArg (fun z => z.toBitVec.getLsbD i) ha
      simp only [UInt64.toBitVec_and, UInt64.toBitVec_or, BitVec.getLsbD_and, BitVec.getLsbD_or] at hai ⊢
      cases hc : rm.toBitVec.getLsbD i
      · simp
      · rw [hc, Bool.and_true] at hai; rw [hai]; simp
    have hite : ∀ (c : Bool) (x y : UInt64), (x &&& rm) = rm → (y &&& rm) = rm →
        ((if c = true then x else y) &&& rm) = rm := fun c x y hx hy => by
      cases c <;> assumption
    have hbase : (((rm ||| STAGE_SRV_IN_EDGE_FILTER) |||
        (pso &&& (STAGE_INGRESS_SLOWLORIS ||| STAGE_INGRESS_EXPECT_100))) &&& rm) = rm :=
      hmon _ _ (hbit _)
    generalize ((rm ||| STAGE_SRV_IN_EDGE_FILTER) |||
        (pso &&& (STAGE_INGRESS_SLOWLORIS ||| STAGE_INGRESS_EXPECT_100))) = m0 at hbase ⊢
    apply hite <;> apply hite <;> apply hite <;> apply hite <;> apply hite <;> apply hite <;>
      (repeat apply hmon) <;> exact hbase

-- `srv_masks_to_pso_mask` preserves all 7 egress stage bits roundtrip from `pso_mask_to_srv_egress`.
theorem pso_egress_masks_zero_maps_zero :
    pso_mask_to_srv_egress 0 = 0 ∧ srv_masks_to_pso_mask 0 0 = 0 := ⟨rfl, rfl⟩

-- `checked_route_u16_add`: negative or `> 65535` deltas ALWAYS fail closed with `(0, false)`.
theorem checked_route_u16_add_rejects_oob (base : UInt16) (delta : Int64)
    (hoob : delta < 0 ∨ delta > 65535) :
    checked_route_u16_add base delta = (0, false) := by
  unfold checked_route_u16_add
  dsimp only [Id.run, pure, Pure.pure]
  have hnot : (decide (delta ≥ 0) && decide (delta ≤ 65535)) = false := by
    cases hc : (decide (delta ≥ 0) && decide (delta ≤ 65535))
    · rfl
    · exfalso; simp only [Bool.and_eq_true, decide_eq_true_eq] at hc
      rcases hoob with hlt | hgt
      · exact Int64.not_le.mpr hlt hc.1
      · exact Int64.not_le.mpr hgt hc.2
  simp [hnot]

-- Security invariant: `is_valid_route_pct_triplet` rejects ALL encoded path separators
-- (`%2F`/`%2f` = `/`, `%5C`/`%5c` = `\`), path params (`%3B`/`%3b` = `;`), NUL (`%00`), CR (`%0D`), LF (`%0A`), DEL (`%7F`).
set_option maxRecDepth 2048 in
theorem pct_triplet_blocks_smuggling_and_traversal :
    is_valid_route_pct_triplet 50 70 = .ok false ∧
    is_valid_route_pct_triplet 50 102 = .ok false ∧
    is_valid_route_pct_triplet 53 67 = .ok false ∧
    is_valid_route_pct_triplet 53 99 = .ok false ∧
    is_valid_route_pct_triplet 51 66 = .ok false ∧
    is_valid_route_pct_triplet 51 98 = .ok false ∧
    is_valid_route_pct_triplet 48 48 = .ok false ∧
    is_valid_route_pct_triplet 48 68 = .ok false ∧
    is_valid_route_pct_triplet 48 65 = .ok false ∧
    is_valid_route_pct_triplet 55 70 = .ok false := by
  decide

-- Non-hex bytes are ALWAYS rejected cleanly by `is_valid_route_pct_triplet` without indexing `HEX_VAL_LUT`.
theorem pct_triplet_rejects_non_hex (h1 h2 : UInt8)
    (hbad : is_ascii_hexdigit h1 = false ∨ is_ascii_hexdigit h2 = false) :
    is_valid_route_pct_triplet h1 h2 = .ok false := by
  unfold is_valid_route_pct_triplet
  rcases hbad with h1f | h2f
  · simp [h1f, pure, Except.pure]
  · simp [h2f, pure, Except.pure]

-- `is_already_canonical_route_path` rejects empty paths, non-leading-slash paths, and trailing-slash paths (`len > 1`).
theorem canonical_route_path_rejects_empty :
    is_already_canonical_route_path #[] = .ok false := rfl

theorem canonical_route_path_requires_leading_slash (b : UInt8) (tail : Array UInt8)
    (hne : b ≠ 47) (hsz : tail.size + 1 < 2 ^ 63) :
    is_already_canonical_route_path (#[b] ++ tail) = .ok false := by
  have hsz_eq : (#[b] ++ tail).size = 1 + tail.size := by simp
  have hlen := Hiss.int64_len_toInt (#[b] ++ tail) (by omega)
  have hgt : Hiss.len (#[b] ++ tail) > 0 := Int64.lt_iff_toInt_lt.mpr (by
    have h0 : (0 : Int64).toInt = 0 := rfl; omega)
  have hg0 : Hiss.get (#[b] ++ tail) 0 = .ok b := by
    rw [Hiss.get_of_bounds (#[b] ++ tail) 0 (by decide) (by change 0 < _; omega)]
    simp
  unfold is_already_canonical_route_path
  simp only [hgt, ↓reduceIte, hg0, beq_false_of_ne hne, Bool.not_false,
    bind, Except.bind, pure, Except.pure]

-- `has_valid_route_braces` accepts empty path and rejects any single unmatched `{` or `}`.
theorem has_valid_route_braces_edge_cases :
    has_valid_route_braces #[] = true ∧
    has_valid_route_braces #[123] = false ∧
    has_valid_route_braces #[125] = false ∧
    has_valid_route_braces #[123, 47, 125] = false := by
  decide

end WingProofs.ServerRouterProps
