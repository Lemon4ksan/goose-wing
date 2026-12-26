-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

import Hiss
import WingProofs.Gen.GrpcConnect

namespace WingProofs.GrpcConnectProps

open WingProofs.Gen.GrpcConnect

theorem connect_error_http_status_range (code : StatusCode) :
    400 ≤ connect_error_http_status code ∧ connect_error_http_status code ≤ 504 := by
  cases code <;> decide

theorem connect_error_http_status_exact_mapping :
    connect_error_http_status StatusCode.InvalidArgument = 400 ∧
    connect_error_http_status StatusCode.Unauthenticated = 401 ∧
    connect_error_http_status StatusCode.PermissionDenied = 403 ∧
    connect_error_http_status StatusCode.NotFound = 404 ∧
    connect_error_http_status StatusCode.Unimplemented = 404 ∧
    connect_error_http_status StatusCode.AlreadyExists = 409 ∧
    connect_error_http_status StatusCode.Aborted = 409 ∧
    connect_error_http_status StatusCode.ResourceExhausted = 429 ∧
    connect_error_http_status StatusCode.Cancelled = 499 ∧
    connect_error_http_status StatusCode.Internal = 500 ∧
    connect_error_http_status StatusCode.Unavailable = 503 ∧
    connect_error_http_status StatusCode.DeadlineExceeded = 504 := by
  decide

set_option maxRecDepth 4096 in
theorem hex_digit_to_val_bounds (b : UInt8) :
    ∃ v, hex_digit_to_val b = .ok v ∧ -1 ≤ v ∧ v ≤ 15 := by
  have hall : ∀ x : UInt8,
      (match hex_digit_to_val x with
       | .ok v => decide (-1 ≤ v ∧ v ≤ 15)
       | .error _ => false) = true := by
    decide
  have hx := hall b
  cases h : hex_digit_to_val b with
  | error e => rw [h] at hx; cases hx
  | ok v =>
    rw [h] at hx
    exact ⟨v, rfl, of_decide_eq_true hx⟩

set_option maxRecDepth 4096 in
theorem hex_digit_to_val_valid_iff (b : UInt8) :
    (match hex_digit_to_val b with | .ok v => decide (v ≥ 0) | .error _ => false) =
      decide ((48 ≤ b ∧ b ≤ 57) ∨ (65 ≤ b ∧ b ≤ 70) ∨ (97 ≤ b ∧ b ≤ 102)) := by
  have hall : ∀ x : UInt8,
      (match hex_digit_to_val x with | .ok v => decide (v ≥ 0) | .error _ => false) =
        decide ((48 ≤ x ∧ x ≤ 57) ∨ (65 ≤ x ∧ x ≤ 70) ∨ (97 ≤ x ∧ x ≤ 102)) := by
    decide
  exact hall b

#guard is_valid_percent_encoded_component #[] == .ok true
#guard is_valid_percent_encoded_component #[104, 105, 37, 50, 48, 37, 50, 102] == .ok true
#guard is_valid_percent_encoded_component #[37, 50] == .ok false
#guard is_valid_percent_encoded_component #[37, 90, 90] == .ok false
#guard is_valid_percent_encoded_component #[37] == .ok false

end WingProofs.GrpcConnectProps
