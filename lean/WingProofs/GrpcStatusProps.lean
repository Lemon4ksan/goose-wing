-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

-- Pure-kernel formal proofs over `WingProofs.Gen.GrpcStatus`
-- (translated from goose-wing/grpc/constants.goose, gRPC HTTP/2 status code mapping).
import Hiss
import WingProofs.Gen.GrpcStatus

namespace WingProofs.GrpcStatusProps

open Hiss
open WingProofs.Gen.GrpcStatus

theorem status_from_http_never_ok (http_status : Int32) :
    status_from_http http_status ≠ StatusCode.Ok := by
  unfold status_from_http
  simp only [Id.run, pure, Pure.pure]
  repeat' (split; · decide)
  decide

theorem status_from_http_spec :
    status_from_http 200 = StatusCode.Unknown ∧
    status_from_http 400 = StatusCode.Internal ∧
    status_from_http 401 = StatusCode.Unauthenticated ∧
    status_from_http 403 = StatusCode.PermissionDenied ∧
    status_from_http 404 = StatusCode.Unimplemented ∧
    status_from_http 429 = StatusCode.ResourceExhausted ∧
    status_from_http 502 = StatusCode.Unavailable ∧
    status_from_http 503 = StatusCode.Unavailable ∧
    status_from_http 504 = StatusCode.DeadlineExceeded ∧
    status_from_http 500 = StatusCode.Unknown := by
  decide

theorem h2_error_to_status_never_errors_and_never_ok (h2_err : UInt32) :
    ∃ sc, h2_error_to_status h2_err = .ok sc ∧ sc ≠ StatusCode.Ok := by
  by_cases hlt : h2_err < 14
  · have hlt_n : h2_err.toNat < 14 := UInt32.lt_iff_toNat_lt.mp hlt
    have hcases : h2_err = 0 ∨ h2_err = 1 ∨ h2_err = 2 ∨ h2_err = 3 ∨ h2_err = 4 ∨
        h2_err = 5 ∨ h2_err = 6 ∨ h2_err = 7 ∨ h2_err = 8 ∨ h2_err = 9 ∨
        h2_err = 10 ∨ h2_err = 11 ∨ h2_err = 12 ∨ h2_err = 13 := by
      have hval : h2_err = UInt32.ofNat h2_err.toNat := UInt32.ofNat_toNat.symm
      rw [hval]
      match h : h2_err.toNat, hlt_n with
      | 0, _ => exact Or.inl rfl
      | 1, _ => exact Or.inr (Or.inl rfl)
      | 2, _ => exact Or.inr (Or.inr (Or.inl rfl))
      | 3, _ => exact Or.inr (Or.inr (Or.inr (Or.inl rfl)))
      | 4, _ => exact Or.inr (Or.inr (Or.inr (Or.inr (Or.inl rfl))))
      | 5, _ => exact Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inl rfl)))))
      | 6, _ => exact Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inl rfl))))))
      | 7, _ => exact Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inl rfl)))))))
      | 8, _ => exact Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inl rfl))))))))
      | 9, _ => exact Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inl rfl)))))))))
      | 10, _ => exact Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inl rfl))))))))))
      | 11, _ => exact Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inl rfl)))))))))))
      | 12, _ => exact Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inl rfl))))))))))))
      | 13, _ => exact Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr rfl))))))))))))
    rcases hcases with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl
    · exact ⟨StatusCode.Internal, by decide, by decide⟩
    · exact ⟨StatusCode.Internal, by decide, by decide⟩
    · exact ⟨StatusCode.Internal, by decide, by decide⟩
    · exact ⟨StatusCode.Internal, by decide, by decide⟩
    · exact ⟨StatusCode.Internal, by decide, by decide⟩
    · exact ⟨StatusCode.Unknown, by decide, by decide⟩
    · exact ⟨StatusCode.Internal, by decide, by decide⟩
    · exact ⟨StatusCode.Unavailable, by decide, by decide⟩
    · exact ⟨StatusCode.Cancelled, by decide, by decide⟩
    · exact ⟨StatusCode.Internal, by decide, by decide⟩
    · exact ⟨StatusCode.Internal, by decide, by decide⟩
    · exact ⟨StatusCode.ResourceExhausted, by decide, by decide⟩
    · exact ⟨StatusCode.PermissionDenied, by decide, by decide⟩
    · exact ⟨StatusCode.Unknown, by decide, by decide⟩
  · unfold h2_error_to_status
    simp only [hlt, ite_false]
    exact ⟨StatusCode.Unknown, rfl, by decide⟩

theorem h2_error_to_status_key_mappings :
    h2_error_to_status 0x07 = .ok StatusCode.Unavailable ∧
    h2_error_to_status 0x08 = .ok StatusCode.Cancelled ∧
    h2_error_to_status 0x0B = .ok StatusCode.ResourceExhausted ∧
    h2_error_to_status 0x0C = .ok StatusCode.PermissionDenied ∧
    h2_error_to_status 0xFF = .ok StatusCode.Unknown := by
  decide

end WingProofs.GrpcStatusProps
