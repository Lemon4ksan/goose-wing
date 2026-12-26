-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

-- Pure-kernel formal proofs over `WingProofs.Gen.SparEffect`
-- (translated from goose-wing/spar/effect.goose, RFC 9113 §7 & RFC 9110 §15).
import Hiss
import WingProofs.Gen.SparEffect

namespace WingProofs.SparEffectProps

open Hiss
open WingProofs.Gen.SparEffect

theorem is_fatal_proto_err_iff (err : ProtoError) :
    is_fatal_proto_err err = true ↔ err ≠ ProtoError.None ∧ err ≠ ProtoError.Incomplete := by
  unfold is_fatal_proto_err
  cases err <;> decide

/-- Every fatal non-PeerClosed protocol error maps to a nonzero RFC 9113 HTTP/2 error code. -/
theorem fatal_err_has_nonzero_h2_code (err : ProtoError)
    (hf : is_fatal_proto_err err = true) (hnp : err ≠ ProtoError.PeerClosed) :
    proto_err_to_h2_code err ≠ H2_ERR_NO_ERROR := by
  cases err <;> first | decide | exact absurd rfl hnp | (simp [is_fatal_proto_err] at hf)

/-- Every fatal non-PeerClosed protocol error maps to a 4xx or 5xx HTTP status code. -/
theorem fatal_err_has_4xx_or_5xx_status (err : ProtoError)
    (hf : is_fatal_proto_err err = true) (hnp : err ≠ ProtoError.PeerClosed) :
    let st := proto_err_to_http_status err
    400 ≤ st.toInt ∧ st.toInt ≤ 599 := by
  cases err <;> first | decide | exact absurd rfl hnp | (simp [is_fatal_proto_err] at hf)

/-- Non-fatal states (`None`, `Incomplete`) and `PeerClosed` emit `H2_ERR_NO_ERROR` and HTTP status `0`. -/
theorem non_fatal_and_peer_closed_codes :
    proto_err_to_h2_code ProtoError.None = H2_ERR_NO_ERROR ∧
    proto_err_to_h2_code ProtoError.Incomplete = H2_ERR_NO_ERROR ∧
    proto_err_to_h2_code ProtoError.PeerClosed = H2_ERR_NO_ERROR ∧
    proto_err_to_http_status ProtoError.None = 0 ∧
    proto_err_to_http_status ProtoError.Incomplete = 0 ∧
    proto_err_to_http_status ProtoError.PeerClosed = 0 := by
  decide

/-- Anti-DoS errors (`HeadersTooLarge`, `BodyTooLarge`, `RapidReset`, `ContinuationFlood`)
all map to `H2_ERR_ENHANCE_YOUR_CALM` (0x0B, RFC 9113 §7). -/
theorem dos_errors_map_to_enhance_your_calm :
    proto_err_to_h2_code ProtoError.HeadersTooLarge = H2_ERR_ENHANCE_YOUR_CALM ∧
    proto_err_to_h2_code ProtoError.BodyTooLarge = H2_ERR_ENHANCE_YOUR_CALM ∧
    proto_err_to_h2_code ProtoError.RapidReset = H2_ERR_ENHANCE_YOUR_CALM ∧
    proto_err_to_h2_code ProtoError.ContinuationFlood = H2_ERR_ENHANCE_YOUR_CALM := by
  decide

/-- Request-smuggling (`SmuggleClTe`, `DuplicateHost`, `InvalidHeader`) maps to
`H2_ERR_PROTOCOL_ERROR` and `400 Bad Request`. -/
theorem smuggling_errors_map_to_protocol_error_400 :
    proto_err_to_h2_code ProtoError.SmuggleClTe = H2_ERR_PROTOCOL_ERROR ∧
    proto_err_to_h2_code ProtoError.DuplicateHost = H2_ERR_PROTOCOL_ERROR ∧
    proto_err_to_h2_code ProtoError.InvalidHeader = H2_ERR_PROTOCOL_ERROR ∧
    proto_err_to_http_status ProtoError.SmuggleClTe = 400 ∧
    proto_err_to_http_status ProtoError.DuplicateHost = 400 ∧
    proto_err_to_http_status ProtoError.InvalidHeader = 400 := by
  decide

end WingProofs.SparEffectProps
