-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

-- Pure-kernel formal proofs over `WingProofs.Gen.WirePipeline`
-- (translated from goose-wing/wire/pipeline.goose).
import Hiss
import WingProofs.Gen.WirePipeline

namespace WingProofs.WirePipelineProps

open Hiss
open WingProofs.Gen.WirePipeline

theorem begin_pipeline_can_continue :
    can_continue begin_pipeline = true := by
  decide

theorem can_continue_iff (p : PipelineState) :
    can_continue p = true ↔ p.verdict = StageVerdict.Continue := by
  unfold can_continue
  cases p.verdict <;> simp [Id.run, pure, Pure.pure]

/-- Terminal verdict absorption: once a pipeline enters ShortCircuit, RetryAuth,
FollowRedirect, or Abort, subsequent `step` calls NEVER overwrite the verdict or resume execution. -/
theorem step_terminal_verdict_absorbing (p : PipelineState) (nxt : StageVerdict)
    (hterm : p.verdict ≠ StageVerdict.Continue) :
    step p nxt = (false, p) := by
  unfold step can_continue
  cases hv : p.verdict <;> simp_all [Id.run, pure, Pure.pure]

theorem step_from_continue_sets_verdict (p : PipelineState) (nxt : StageVerdict)
    (hc : p.verdict = StageVerdict.Continue) :
    let (cont, p') := step p nxt
    p'.verdict = nxt ∧ cont = can_continue p' := by
  unfold step
  simp [hc, Id.run, pure, Pure.pure]

theorem is_user_stage_slot_implies_valid (id : UInt8)
    (h : is_user_stage_slot id = true) :
    is_valid_stage_id id = true := by
  unfold is_user_stage_slot STAGE_ID_USER_0 STAGE_ID_USER_3 at h
  unfold is_valid_stage_id
  simp only [Id.run, pure, Pure.pure, Bool.and_eq_true, decide_eq_true_eq, ge_iff_le,
    UInt8.le_iff_toNat_le, UInt8.lt_iff_toNat_lt] at h ⊢
  have h19 : (19 : UInt8).toNat = 19 := rfl
  have h64 : (64 : UInt8).toNat = 64 := rfl
  rw [h19] at h; rw [h64]; omega

theorem clear_stage_bindings_idempotent (pipe : WirePipeline) :
    clear_stage_bindings (clear_stage_bindings pipe) = clear_stage_bindings pipe := by
  unfold clear_stage_bindings
  cases hv : pipe.is_valid <;> simp [Id.run, pure, Pure.pure, hv]

theorem invalid_pipeline_disables_all_stages (pipe : WirePipeline) (id : UInt8)
    (hinv : pipe.is_valid = false) :
    is_ingress_stage_enabled pipe id = false ∧ is_egress_stage_enabled pipe id = false := by
  unfold is_ingress_stage_enabled is_egress_stage_enabled
  simp [hinv, Id.run, pure, Pure.pure]

theorem out_of_range_stage_id_disabled (pipe : WirePipeline) (id : UInt8)
    (hge : 64 ≤ id.toNat) :
    is_ingress_stage_enabled pipe id = false ∧ is_egress_stage_enabled pipe id = false := by
  unfold is_ingress_stage_enabled is_egress_stage_enabled is_valid_stage_id
  have hnot : ¬(id < 64) := fun h => by
    have := UInt8.lt_iff_toNat_lt.mp h
    have h64 : (64 : UInt8).toNat = 64 := rfl
    rw [h64] at this; omega
  simp [hnot, Id.run, pure, Pure.pure]

end WingProofs.WirePipelineProps
