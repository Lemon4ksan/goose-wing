-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

-- Formal proofs over `WingProofs.Gen.WireBudget` (translated from goose-wing/wire/budget.goose).
import Std.Tactic.BVDecide
import WingProofs.Gen.WireBudget

namespace WingProofs.WireBudgetProps

open Hiss
open WingProofs.Gen.WireBudget

-- Concrete ground-truth checks.
#guard verify_ingress_budget_bounds == true
#guard is_budget_within_envelope h1_connection_ram_budget MAX_H1_CONN_CONTROL_CEILING == true
#guard is_budget_within_envelope h2_connection_ram_budget MAX_H2_CONN_CONTROL_CEILING == true
#guard is_budget_within_envelope h3_connection_ram_budget MAX_H3_CONN_CONTROL_CEILING == true
#guard is_budget_within_envelope tls_connection_ram_budget MAX_TLS_CONN_CONTROL_CEILING == true
#guard is_budget_within_envelope dns_packet_ram_budget MAX_DNS_PACKET_CEILING == true

/-- Exact field-level soundness characterization of `is_budget_within_envelope`. -/
theorem is_budget_within_envelope_iff (b : IngressRamBudget) (cap : UInt64) :
    is_budget_within_envelope b cap = true ↔
      (0 < b.per_request_bytes ∧
       b.per_request_bytes ≤ b.per_connection_bytes ∧
       b.per_connection_bytes ≤ cap ∧
       0 < b.max_frame_or_record_len ∧
       0 < b.max_payload_bytes ∧
       1 ≤ b.max_concurrent_streams) := by
  simp only [is_budget_within_envelope, Id.run, pure, Pure.pure]
  repeat' split
  all_goals simp_all [Bool.and_eq_true, decide_eq_true_eq, ge_iff_le, gt_iff_lt,
    UInt64.lt_iff_toNat_lt, UInt64.le_iff_toNat_le, UInt32.le_iff_toNat_le]
  all_goals omega

/-- Monotonicity: any budget inside `cap₁` stays inside any larger ceiling `cap₂ ≥ cap₁`. -/
theorem is_budget_within_envelope_mono (b : IngressRamBudget) {cap₁ cap₂ : UInt64}
    (h : is_budget_within_envelope b cap₁ = true) (hle : cap₁ ≤ cap₂) :
    is_budget_within_envelope b cap₂ = true := by
  rw [is_budget_within_envelope_iff] at h ⊢
  refine ⟨h.1, h.2.1, ?_, h.2.2.2.1, h.2.2.2.2.1, h.2.2.2.2.2⟩
  exact UInt64.le_trans h.2.2.1 hle

/-- Zero per-request budget or inverted per-request > per-connection budget is always rejected. -/
theorem envelope_rejects_zero_or_inverted (b : IngressRamBudget) (cap : UInt64)
    (h : b.per_request_bytes = 0 ∨ b.per_connection_bytes < b.per_request_bytes) :
    is_budget_within_envelope b cap = false := by
  cases h_eval : is_budget_within_envelope b cap
  · rfl
  · rw [is_budget_within_envelope_iff] at h_eval
    rcases h with hz | hinv
    · rw [hz] at h_eval; exact absurd h_eval.1 (by decide)
    · exact absurd h_eval.2.1 (UInt64.not_le.mpr hinv)

/-- Zero concurrent streams, zero frame length, or zero payload cap is always rejected. -/
theorem envelope_rejects_zero_limits (b : IngressRamBudget) (cap : UInt64)
    (h : b.max_frame_or_record_len = 0 ∨ b.max_payload_bytes = 0 ∨ b.max_concurrent_streams = 0) :
    is_budget_within_envelope b cap = false := by
  cases h_eval : is_budget_within_envelope b cap
  · rfl
  · rw [is_budget_within_envelope_iff] at h_eval
    rcases h with hf | hp | hs
    · rw [hf] at h_eval; exact absurd h_eval.2.2.2.1 (by decide)
    · rw [hp] at h_eval; exact absurd h_eval.2.2.2.2.1 (by decide)
    · rw [hs] at h_eval; exact absurd h_eval.2.2.2.2.2 (by decide)

/-- Kernel proof that all 5 protocol budgets and live constant sync checks pass. -/
theorem verify_ingress_budget_bounds_holds :
    verify_ingress_budget_bounds = true := by
  decide

/-- Each ingress protocol budget fits strictly within its compile-time DoS ceiling. -/
theorem all_protocol_budgets_within_ceilings :
    is_budget_within_envelope h1_connection_ram_budget MAX_H1_CONN_CONTROL_CEILING = true ∧
    is_budget_within_envelope h2_connection_ram_budget MAX_H2_CONN_CONTROL_CEILING = true ∧
    is_budget_within_envelope h3_connection_ram_budget MAX_H3_CONN_CONTROL_CEILING = true ∧
    is_budget_within_envelope tls_connection_ram_budget MAX_TLS_CONN_CONTROL_CEILING = true ∧
    is_budget_within_envelope dns_packet_ram_budget MAX_DNS_PACKET_CEILING = true := by
  decide

/-- Concrete per-connection ceiling inequalities (in bytes). -/
theorem protocol_connection_ceilings_le :
    h1_connection_ram_budget.per_connection_bytes ≤ 262144 ∧
    h2_connection_ram_budget.per_connection_bytes ≤ 2097152 ∧
    h3_connection_ram_budget.per_connection_bytes ≤ 4194304 ∧
    tls_connection_ram_budget.per_connection_bytes ≤ 131072 ∧
    dns_packet_ram_budget.per_connection_bytes ≤ 16384 := by
  decide

/-- All 5 budgets tag their distinct `IngressProtocol` variant. -/
theorem protocol_tags_distinct :
    h1_connection_ram_budget.protocol = .Http1 ∧
    h2_connection_ram_budget.protocol = .Http2 ∧
    h3_connection_ram_budget.protocol = .Http3Quic ∧
    tls_connection_ram_budget.protocol = .Tls13 ∧
    dns_packet_ram_budget.protocol = .Dns := by
  decide

/-- Live parser capacity constants remain synchronized with the budget envelope constants. -/
theorem live_parser_constants_synced :
    (Hiss.cast MAX_OVERFLOW_RAW_BYTES : UInt64) = H1_MAX_OVERFLOW_HEADER_BYTES ∧
    (Hiss.cast MAX_OVERFLOW_URL_BYTES : UInt64) = H1_MAX_OVERFLOW_HEADER_BYTES ∧
    MAX_OVERFLOW_SPILL_ENTRIES = 512 ∧
    (Hiss.cast MAX_CHUNKED_BODY_BYTES : UInt64) = H1_MAX_BODY_PAYLOAD_BYTES ∧
    (Hiss.cast HPACK_MAX_HUFF_OUT_BYTES : UInt64) = H2_MAX_HUFF_DECODE_BYTES ∧
    (Hiss.cast H2_DEFAULT_MAX_FRAME_SIZE : UInt64) = H2_MAX_FRAME_SIZE_BYTES ∧
    (Hiss.cast TLS_MAX_RECORD_CIPHERTEXT_LEN : UInt64) = TLS_MAX_RECORD_CIPHERTEXT_BYTES ∧
    (Hiss.cast TLS_MAX_RECORD_PLAINTEXT_LEN : UInt64) = TLS_MAX_RECORD_PLAINTEXT_BYTES := by
  decide

end WingProofs.WireBudgetProps
