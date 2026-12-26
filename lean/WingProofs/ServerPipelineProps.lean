-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

-- Formal proofs over `WingProofs.Gen.ServerPipeline` (generated from server/pipeline_internal.goose).
-- Covers CSRF target scheme bijection (`tls_enabled ↔ Https`) and CORS short-circuit outcome
-- security classification (`403 ↔ CsrfRejected`, all others → `CorsPreflight`).
-- Pure kernel proofs (zero bv_decide / native axioms).
import WingProofs.Gen.ServerPipeline

namespace WingProofs.ServerPipelineProps

open Hiss
open WingProofs.Gen.ServerPipeline

#guard csrf_target_scheme true == CsrfTargetScheme.Https
#guard csrf_target_scheme false == CsrfTargetScheme.Http
#guard cors_short_circuit_outcome 403 == PipelineOutcome.CsrfRejected
#guard cors_short_circuit_outcome 204 == PipelineOutcome.CorsPreflight

theorem csrf_target_scheme_bijective (a b : Bool) :
    (csrf_target_scheme a = CsrfTargetScheme.Https ↔ a = true) ∧
    (csrf_target_scheme a = CsrfTargetScheme.Http ↔ a = false) ∧
    (csrf_target_scheme a = csrf_target_scheme b → a = b) := by
  cases a <;> cases b <;> decide

theorem cors_short_circuit_outcome_spec (status : UInt16) :
    (cors_short_circuit_outcome status = PipelineOutcome.CsrfRejected ↔ status = 403) ∧
    (cors_short_circuit_outcome status = PipelineOutcome.CorsPreflight ↔ status ≠ 403) ∧
    (cors_short_circuit_outcome status ≠ PipelineOutcome.Handled) := by
  unfold cors_short_circuit_outcome
  dsimp only [Id.run, pure, Pure.pure]
  by_cases h : status = 403
  · subst h; decide
  · simp [beq_false_of_ne h, h]

end WingProofs.ServerPipelineProps
