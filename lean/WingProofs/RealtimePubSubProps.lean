-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

import Hiss
import WingProofs.Gen.RealtimePubSub

namespace WingProofs.RealtimePubSubProps

open WingProofs.Gen.RealtimePubSub

theorem parse_sse_retry_empty_false :
    parse_sse_retry #[] = .ok (0, false) := by
  decide

theorem parse_sse_retry_vectors :
    parse_sse_retry #[49, 48, 48, 48] = .ok (1000, true) ∧
    parse_sse_retry #[48] = .ok (0, true) ∧
    parse_sse_retry #[57, 57, 57, 57, 57, 57, 57, 57, 57, 57, 57, 57] = .ok (0xFFFFFFFF, true) ∧
    parse_sse_retry #[49, 50, 97] = .ok (0, false) := by
  decide

theorem sse_clean_token_len_empty :
    sse_clean_token_len #[] = .ok 0 := by
  unfold sse_clean_token_len
  have hrc : Hiss.rangeCount 0 (Hiss.len (#[] : Array UInt8)) = 0 := by decide
  have hsz0 : ([0 : 0] : Std.Legacy.Range).size = 0 := rfl
  rw [hrc, Std.Legacy.Range.forIn_eq_forIn_range', hsz0]
  simp [Hiss.bind_ok, pure, Except.pure]
  rfl

#guard sse_clean_token_len #[97, 98, 99] == .ok 3
#guard sse_clean_token_len #[97, 13, 98] == .ok 1
#guard sse_clean_token_len #[97, 98, 0x7F] == .ok 2

theorem is_valid_wildcard_char_rejects_nul_or_oob (pat : Array UInt8) (i : Int64) (b : UInt8)
    (hbad : b = 0 ∨ ¬(i ≥ 0 ∧ i < Hiss.len pat)) :
    is_valid_wildcard_char pat i b = .ok false := by
  unfold is_valid_wildcard_char
  have hc : (((b != 0) && (i >= 0)) && (i < Hiss.len pat)) = false := by
    cases h : (((b != 0) && (i >= 0)) && (i < Hiss.len pat))
    · rfl
    · exfalso
      simp only [Bool.and_eq_true, bne_iff_ne, decide_eq_true_eq] at h
      rcases hbad with rfl | hoob
      · exact h.1.1 rfl
      · exact hoob ⟨h.1.2, h.2⟩
  simp [hc, pure, Except.pure]

theorem is_valid_wildcard_char_mqtt_vectors :
    is_valid_wildcard_char #[35] 0 35 = .ok true ∧
    is_valid_wildcard_char #[97, 47, 35] 2 35 = .ok true ∧
    is_valid_wildcard_char #[97, 35] 1 35 = .ok false ∧
    is_valid_wildcard_char #[35, 47, 97] 0 35 = .ok false ∧
    is_valid_wildcard_char #[43, 47, 97] 0 43 = .ok true ∧
    is_valid_wildcard_char #[97, 47, 43, 47, 98] 2 43 = .ok true ∧
    is_valid_wildcard_char #[97, 43, 98] 1 43 = .ok false := by
  decide

theorem hash_fd_bucket_lt_256 (fd : Int64) :
    hash_fd_bucket fd < 256 := by
  unfold hash_fd_bucket
  simp only [Id.run, pure, Pure.pure]
  rw [UInt64.lt_iff_toNat_lt, UInt64.toNat_and]
  have h255 : (255 : UInt64).toNat = 255 := rfl
  have h256 : (256 : UInt64).toNat = 256 := rfl
  have hle : ((Hiss.cast fd : UInt64).toNat ^^^ (Hiss.shr (Hiss.cast fd : UInt64) 8).toNat) &&& 255 ≤ 255 :=
    Nat.and_le_right
  change ((Hiss.cast fd : UInt64) ^^^ Hiss.shr (Hiss.cast fd : UInt64) 8).toNat &&& (255 : UInt64).toNat < (256 : UInt64).toNat
  rw [h255, h256]
  exact Nat.lt_of_le_of_lt Nat.and_le_right (by omega)

theorem write_varint_oversize_noop (out : Array UInt8) (val : UInt64)
    (hov : 0x3FFFFFFFFFFFFFFF < val) :
    write_varint out val = out := by
  unfold write_varint
  have hnot : ¬(val ≤ 0x3FFFFFFFFFFFFFFF) := by
    rw [UInt64.le_iff_toNat_le]
    have := UInt64.lt_iff_toNat_lt.mp hov; omega
  simp [hnot, Id.run, pure, Pure.pure]

theorem write_varint_exact_size (out : Array UInt8) (val : UInt64)
    (hle : val ≤ 0x3FFFFFFFFFFFFFFF) :
    (write_varint out val).size =
      out.size +
        (if val ≤ 63 then 1 else if val ≤ 16383 then 2 else if val ≤ 1073741823 then 4 else 8) := by
  unfold write_varint
  simp only [Id.run, pure, Pure.pure, hle, decide_true, Bool.not_true, Bool.false_eq_true, ite_false]
  by_cases h1 : val ≤ 63
  · simp [h1]
  · by_cases h2 : val ≤ 16383
    · simp [h1, h2]
    · by_cases h4 : val ≤ 1073741823
      · simp [h1, h2, h4]
      · simp [h1, h2, h4]

theorem read_varint_oob_transactional (wire : Array UInt8) (idx : Int64)
    (hoob : ¬(idx ≥ 0 ∧ idx < Hiss.len wire)) :
    read_varint wire idx = .ok (0, false, idx) := by
  unfold read_varint
  have hc : ((idx >= 0) && (idx < Hiss.len wire)) = false := by
    cases h : ((idx >= 0) && (idx < Hiss.len wire))
    · rfl
    · exfalso; simp only [Bool.and_eq_true, decide_eq_true_eq] at h; exact hoob h
  simp [hc, pure, Except.pure]

theorem write_varint_1byte_exact (out : Array UInt8) (val : UInt64) (hle : val ≤ 63) :
    write_varint out val = out.push (Hiss.cast val : UInt8) := by
  unfold write_varint
  have hmax : val ≤ 0x3FFFFFFFFFFFFFFF := by
    rw [UInt64.le_iff_toNat_le]
    have := UInt64.le_iff_toNat_le.mp hle
    have h63 : (63 : UInt64).toNat = 63 := rfl
    have hm : (0x3FFFFFFFFFFFFFFF : UInt64).toNat = 0x3FFFFFFFFFFFFFFF := rfl
    rw [h63] at this; rw [hm]; omega
  simp [hmax, hle, Id.run, pure, Pure.pure]

#guard read_varint (write_varint #[] 0) 0 == .ok (0, true, 1)
#guard read_varint (write_varint #[] 63) 0 == .ok (63, true, 1)
#guard read_varint (write_varint #[] 64) 0 == .ok (64, true, 2)
#guard read_varint (write_varint #[] 16383) 0 == .ok (16383, true, 2)
#guard read_varint (write_varint #[] 16384) 0 == .ok (16384, true, 4)
#guard read_varint (write_varint #[] 1073741823) 0 == .ok (1073741823, true, 4)
#guard read_varint (write_varint #[] 1073741824) 0 == .ok (1073741824, true, 8)
#guard read_varint (write_varint #[] 0x3FFFFFFFFFFFFFFF) 0 == .ok (0x3FFFFFFFFFFFFFFF, true, 8)

theorem is_valid_webtransport_session_id_iff (sid : UInt64) :
    is_valid_webtransport_session_id sid = true ↔
      sid ≤ QUIC_VARINT_MAX ∧ (sid &&& 0x03) = 0 := by
  unfold is_valid_webtransport_session_id
  simp [Id.run, pure, Pure.pure]

theorem is_session_routable_iff (st : WebTransportSessionState) :
    is_session_routable st = true ↔
      st = WebTransportSessionState.Active ∨ st = WebTransportSessionState.Draining := by
  cases st <;> decide

#guard scan_topic_segment_end #[97, 98, 47, 99] 0 == .ok 2
#guard scan_topic_segment_end #[97, 98, 47, 99] 3 == .ok 4

end WingProofs.RealtimePubSubProps
