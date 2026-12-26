-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

import Hiss
import WingProofs.Gen.H3ConnInternal

namespace WingProofs.H3ConnInternalProps

open WingProofs.Gen.H3ConnInternal

private theorem forIn_list_u64_mem (xs : List UInt64) (target : UInt64) :
    ForIn.forIn (m := Id) xs ((none : Option Bool), ()) (fun id _ =>
      if id == target then pure (ForInStep.done (some true, ()))
      else pure (ForInStep.yield (none, ()))) =
    pure (if xs.any (fun id => id == target) then some true else none, ()) := by
  induction xs with
  | nil => rfl
  | cons x xs ih =>
    cases h : (x == target)
    · simp only [List.forIn_cons, List.any_cons, h, Bool.false_eq_true, ite_false, Bool.false_or]
      exact ih
    · simp only [List.forIn_cons, List.any_cons, h, ite_true, Bool.true_or]; rfl

private theorem forIn_list_promised (xs : List PromisedPushRecord) (pid : UInt64) :
    ForIn.forIn (m := Id) xs ((none : Option Bool), ()) (fun r _ =>
      if r.push_id == pid then pure (ForInStep.done (some true, ()))
      else pure (ForInStep.yield (none, ()))) =
    pure (if xs.any (fun r => r.push_id == pid) then some true else none, ()) := by
  induction xs with
  | nil => rfl
  | cons x xs ih =>
    cases h : (x.push_id == pid)
    · simp only [List.forIn_cons, List.any_cons, h, Bool.false_eq_true, ite_false, Bool.false_or]
      exact ih
    · simp only [List.forIn_cons, List.any_cons, h, ite_true, Bool.true_or]; rfl

theorem has_opened_push_id_iff (conn : Connection) (pid : UInt64) :
    has_opened_push_id conn pid = true ↔ conn.opened_push_ids.toList.any (fun id => id == pid) = true := by
  unfold has_opened_push_id
  rw [← Array.forIn_toList, forIn_list_u64_mem]
  cases conn.opened_push_ids.toList.any _ <;> simp [Id.run, pure, Pure.pure, Bind.bind]

theorem has_promised_push_id_iff (conn : Connection) (pid : UInt64) :
    has_promised_push_id conn pid = true ↔
      conn.promised_pushes.toList.any (fun r => r.push_id == pid) = true := by
  unfold has_promised_push_id
  rw [← Array.forIn_toList, forIn_list_promised]
  cases conn.promised_pushes.toList.any _ <;> simp [Id.run, pure, Pure.pure, Bind.bind]

theorem is_push_uni_stream_iff (conn : Connection) (sid : UInt64) :
    is_push_uni_stream conn sid = true ↔
      conn.push_uni_streams.toList.any (fun id => id == sid) = true := by
  unfold is_push_uni_stream
  rw [← Array.forIn_toList, forIn_list_u64_mem]
  cases conn.push_uni_streams.toList.any _ <;> simp [Id.run, pure, Pure.pure, Bind.bind]

theorem h3_varint_wire_len_values (b : UInt8) :
    let n := h3_varint_wire_len b
    n = 1 ∨ n = 2 ∨ n = 4 ∨ n = 8 := by
  have hall : ∀ x : UInt8,
      let n := h3_varint_wire_len x
      n = 1 ∨ n = 2 ∨ n = 4 ∨ n = 8 := by decide
  exact hall b

theorem is_known_h3_control_frame_iff (ft : UInt64) :
    is_known_h3_control_frame ft = true ↔
      ft = H3_FRAME_SETTINGS ∨ ft = H3_FRAME_GOAWAY ∨ ft = H3_FRAME_CANCEL_PUSH ∨
      ft = H3_FRAME_MAX_PUSH_ID ∨ ft = H3_FRAME_PRIORITY_UPDATE_REQUEST ∨
      ft = H3_FRAME_PRIORITY_UPDATE_PUSH ∨ ft = H3_FRAME_ORIGIN := by
  unfold is_known_h3_control_frame
  simp [Id.run, pure, Pure.pure, or_assoc]

theorem is_known_h3_control_frame_rejects_data_headers :
    is_known_h3_control_frame 0x00 = false ∧
    is_known_h3_control_frame 0x01 = false := by
  decide

theorem is_critical_uni_stream_iff (conn : Connection) (sid : UInt64) :
    is_critical_uni_stream conn sid = true ↔
      (conn.peer_control_opened = true ∧ sid = conn.peer_control_stream_id) ∨
      (conn.peer_qpack_enc_opened = true ∧ sid = conn.peer_qpack_enc_stream_id) ∨
      (conn.peer_qpack_dec_opened = true ∧ sid = conn.peer_qpack_dec_stream_id) := by
  unfold is_critical_uni_stream
  simp only [Id.run, pure, Pure.pure]
  by_cases h1 : conn.peer_control_opened = true ∧ sid = conn.peer_control_stream_id
  · simp [h1]
  · have hb1 : (conn.peer_control_opened && (sid == conn.peer_control_stream_id)) = false := by
      cases h : (conn.peer_control_opened && (sid == conn.peer_control_stream_id))
      · rfl
      · exfalso; simp only [Bool.and_eq_true, beq_iff_eq] at h; exact h1 h
    simp only [hb1, Bool.false_eq_true, ite_false]
    by_cases h2 : conn.peer_qpack_enc_opened = true ∧ sid = conn.peer_qpack_enc_stream_id
    · simp [h2]
    · have hb2 : (conn.peer_qpack_enc_opened && (sid == conn.peer_qpack_enc_stream_id)) = false := by
        cases h : (conn.peer_qpack_enc_opened && (sid == conn.peer_qpack_enc_stream_id))
        · rfl
        · exfalso; simp only [Bool.and_eq_true, beq_iff_eq] at h; exact h2 h
      simp only [hb2, Bool.false_eq_true, ite_false]
      by_cases h3 : conn.peer_qpack_dec_opened = true ∧ sid = conn.peer_qpack_dec_stream_id
      · simp [h3]
      · have hb3 : (conn.peer_qpack_dec_opened && (sid == conn.peer_qpack_dec_stream_id)) = false := by
          cases h : (conn.peer_qpack_dec_opened && (sid == conn.peer_qpack_dec_stream_id))
          · rfl
          · exfalso; simp only [Bool.and_eq_true, beq_iff_eq] at h; exact h3 h
        simp [hb3, h1, h2, h3]

theorem is_critical_uni_stream_none_opened_false (conn : Connection) (sid : UInt64)
    (h1 : conn.peer_control_opened = false)
    (h2 : conn.peer_qpack_enc_opened = false)
    (h3 : conn.peer_qpack_dec_opened = false) :
    is_critical_uni_stream conn sid = false := by
  unfold is_critical_uni_stream
  simp [h1, h2, h3, Id.run, pure, Pure.pure]

end WingProofs.H3ConnInternalProps
