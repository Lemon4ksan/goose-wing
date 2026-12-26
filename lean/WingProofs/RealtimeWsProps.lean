-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

import Hiss
import WingProofs.Gen.RealtimeWs

namespace WingProofs.RealtimeWsProps

open WingProofs.Gen.RealtimeWs

set_option maxRecDepth 4096 in
theorem is_valid_ws_opcode_rfc6455 (op : UInt8) :
    is_valid_ws_opcode op =
      .ok (decide (op = 0 ∨ op = 1 ∨ op = 2 ∨ op = 8 ∨ op = 9 ∨ op = 10)) := by
  have hall : ∀ b : UInt8,
      is_valid_ws_opcode b =
        .ok (decide (b = 0 ∨ b = 1 ∨ b = 2 ∨ b = 8 ∨ b = 9 ∨ b = 10)) := by
    decide
  exact hall op

theorem is_ws_control_opcode_rfc6455 (op : UInt8) (h : op ≤ 15) :
    is_ws_control_opcode op = decide (8 ≤ op) := by
  have hall : ∀ b : UInt8, b ≤ 15 → is_ws_control_opcode b = decide (8 ≤ b) := by decide
  exact hall op h

theorem is_valid_ws_close_code_iff (code : UInt16) :
    is_valid_ws_close_code code = true ↔
      1000 ≤ code ∧ code < 5000 ∧
      code ≠ 1004 ∧ code ≠ 1005 ∧ code ≠ 1006 ∧ code ≠ 1015 ∧
      ¬(1016 ≤ code ∧ code < 3000) := by
  unfold is_valid_ws_close_code
  simp only [Id.run, pure, Pure.pure]
  have h1000 : (1000 : UInt16).toNat = 1000 := rfl
  have h5000 : (5000 : UInt16).toNat = 5000 := rfl
  have h1016 : (1016 : UInt16).toNat = 1016 := rfl
  have h3000 : (3000 : UInt16).toNat = 3000 := rfl
  split
  · rename_i h1
    simp only [Bool.or_eq_true, decide_eq_true_eq] at h1
    simp only [Bool.false_eq_true, false_iff]
    intro ⟨hge, hlt, _⟩
    rw [UInt16.le_iff_toNat_le, h1000] at hge
    rw [UInt16.lt_iff_toNat_lt, h5000] at hlt
    rcases h1 with hlt1 | hge5
    · rw [UInt16.lt_iff_toNat_lt, h1000] at hlt1; omega
    · rw [ge_iff_le, UInt16.le_iff_toNat_le, h5000] at hge5; omega
  · rename_i h1
    simp only [Bool.or_eq_true, decide_eq_true_eq, not_or] at h1
    split
    · rename_i h2
      simp only [Bool.or_eq_true, beq_iff_eq] at h2
      simp only [Bool.false_eq_true, false_iff]
      intro ⟨_, _, hn4, hn5, hn6, hn15, _⟩
      rcases h2 with ((ha | hb) | hc) | hd <;> contradiction
    · rename_i h2
      simp only [Bool.or_eq_true, beq_iff_eq, not_or] at h2
      split
      · rename_i h3
        simp only [Bool.and_eq_true, decide_eq_true_eq] at h3
        simp only [Bool.false_eq_true, false_iff]
        intro ⟨_, _, _, _, _, _, hnr⟩; exact hnr h3
      · rename_i h3
        simp only [Bool.and_eq_true, decide_eq_true_eq] at h3
        simp only [true_iff]
        have hge1000 : 1000 ≤ code := by
          rw [UInt16.le_iff_toNat_le, h1000]
          have := mt UInt16.lt_iff_toNat_lt.mpr h1.1; rw [h1000] at this; omega
        have hlt5000 : code < 5000 := by
          rw [UInt16.lt_iff_toNat_lt, h5000]
          have := mt UInt16.le_iff_toNat_le.mpr h1.2; rw [h5000] at this; omega
        exact ⟨hge1000, hlt5000, h2.1.1.1, h2.1.1.2, h2.1.2, h2.2, h3⟩

theorem parse_ws_frame_header_short_false (src : Array UInt8) (hshort : src.size < 2) :
    parse_ws_frame_header src = .ok ({}, false) := by
  unfold parse_ws_frame_header
  have hnot : ¬(Hiss.len src ≥ 2) := by
    rw [ge_iff_le, Int64.le_iff_toInt_le, Hiss.int64_len_toInt src (by omega)]
    have h2 : (2 : Int64).toInt = 2 := rfl; rw [h2]; omega
  simp [hnot, pure, Except.pure]

set_option maxRecDepth 4096 in
theorem parse_ws_frame_header_rfc6455_vectors :
    (parse_ws_frame_header #[0x81, 0x05]).map Prod.snd = .ok true ∧
    (parse_ws_frame_header #[0x81, 0x85, 1, 2, 3, 4]).map (fun r => (r.1.header_len, r.2)) = .ok (6, true) ∧
    (parse_ws_frame_header #[0x09, 0x00]).map Prod.snd = .ok false ∧
    (parse_ws_frame_header #[0x89, 0x7E, 0x00, 0x7E]).map Prod.snd = .ok false ∧
    (parse_ws_frame_header #[0x83, 0x00]).map Prod.snd = .ok false ∧
    (parse_ws_frame_header #[0x81, 0x7E, 0x00, 0x7D]).map Prod.snd = .ok false ∧
    (parse_ws_frame_header #[0x81, 0x7F, 0x80, 0, 0, 0, 0, 1, 0, 0]).map Prod.snd = .ok false ∧
    (parse_ws_frame_header #[0x81, 0x7F, 0x00, 0, 0, 0, 0, 0, 0xFF, 0xFF]).map Prod.snd = .ok false := by
  decide

theorem parse_close_payload_empty_is_1005 :
    parse_close_payload #[] = .ok (WS_STATUS_NO_STATUS, #[], true) := by
  decide

theorem parse_close_payload_len1_false (b : UInt8) :
    parse_close_payload #[b] = .ok (0, #[], false) := by
  unfold parse_close_payload
  have hlen : Hiss.len #[b] = 1 := rfl
  simp [hlen, pure, Except.pure]

theorem parse_close_payload_oversize_false (payload : Array UInt8)
    (hov : 125 < payload.size) (hlen : payload.size < 2 ^ 63) :
    parse_close_payload payload = .ok (0, #[], false) := by
  unfold parse_close_payload
  have hne0 : (Hiss.len payload == 0) = false := by
    apply beq_false_of_ne; intro heq
    have h1 := congrArg Int64.toInt heq
    rw [Hiss.int64_len_toInt payload hlen] at h1
    have h0 : (0 : Int64).toInt = 0 := rfl; rw [h0] at h1; omega
  have hge2 : Hiss.len payload ≥ 2 := by
    rw [ge_iff_le, Int64.le_iff_toInt_le, Hiss.int64_len_toInt payload hlen]
    have h2 : (2 : Int64).toInt = 2 := rfl; rw [h2]; omega
  have hgt125 : ¬(Hiss.len payload ≤ 125) := by
    rw [Int64.le_iff_toInt_le, Hiss.int64_len_toInt payload hlen]
    have h125 : (125 : Int64).toInt = 125 := rfl; rw [h125]; omega
  simp [hne0, hge2, hgt125, pure, Except.pure]

theorem parse_close_payload_nonempty_ok_valid_code (payload : Array UInt8)
    (hne : payload.size > 0) (hlen : payload.size < 2 ^ 63)
    (code : UInt16) (reason : Array UInt8)
    (hok : parse_close_payload payload = .ok (code, reason, true)) :
    is_valid_ws_close_code code = true := by
  unfold parse_close_payload at hok
  have hne0 : (Hiss.len payload == 0) = false := by
    apply beq_false_of_ne; intro heq
    have h1 := congrArg Int64.toInt heq
    rw [Hiss.int64_len_toInt payload hlen] at h1
    have h0 : (0 : Int64).toInt = 0 := rfl; rw [h0] at h1; omega
  simp only [hne0, Bool.false_eq_true, ite_false] at hok
  cases hge2 : !(Hiss.len payload ≥ 2)
  · simp only [hge2, Bool.false_eq_true, ite_false] at hok
    cases hle125 : !(Hiss.len payload ≤ 125)
    · simp only [hle125, Bool.false_eq_true, ite_false] at hok
      cases hr : read_be_u16 payload 0 with
      | error e => rw [hr] at hok; simp only [Bind.bind, Except.bind] at hok; cases hok
      | ok sc =>
        rw [hr] at hok; simp only [Hiss.bind_ok] at hok
        cases hs : Hiss.slice payload 2 (Hiss.len payload) with
        | error e => rw [hs] at hok; simp only [Bind.bind, Except.bind] at hok; cases hok
        | ok rsn =>
          rw [hs] at hok; simp only [Hiss.bind_ok] at hok
          cases hv : is_valid_ws_close_code sc
          · simp only [hv, Bool.not_false, ite_true, pure, Except.pure, Except.ok.injEq,
              Prod.mk.injEq] at hok
            exact Bool.noConfusion hok.2.2
          · simp only [hv, Bool.not_true, Bool.false_eq_true, ite_false, pure, Except.pure,
              Except.ok.injEq, Prod.mk.injEq] at hok
            rcases hok with ⟨rfl, _, _⟩
            exact hv
    · simp only [hle125, ite_true, pure, Except.pure, Except.ok.injEq, Prod.mk.injEq] at hok
      exact Bool.noConfusion hok.2.2
  · simp only [hge2, ite_true, pure, Except.pure, Except.ok.injEq, Prod.mk.injEq] at hok
    exact Bool.noConfusion hok.2.2

theorem is_ws_masking_valid_bijection (masked : Bool) :
    is_ws_masking_valid WsRole.Client masked = !masked ∧
    is_ws_masking_valid WsRole.Server masked = masked := by
  cases masked <;> decide

theorem disarm_heartbeat_spec (ws : WebSocketSession) :
    let ws' := disarm_heartbeat ws
    ws'.timeout_slot = TICK_TIMER_DISARMED ∧ ws'.ping_slot = TICK_TIMER_DISARMED := by
  unfold disarm_heartbeat
  simp [Id.run, pure, Pure.pure]

theorem check_heartbeat_closed_is_none (ws : WebSocketSession) (wheel : TickTimerWheel)
    (hcl : ws.is_closed = true) :
    (check_heartbeat ws wheel).1 = WsHeartbeatAction.None := by
  unfold check_heartbeat
  simp [hcl, Id.run, pure, Pure.pure]

theorem check_heartbeat_max_lifetime_precedence (ws : WebSocketSession) (wheel : TickTimerWheel)
    (hopen : ws.is_closed = false) (hpos : ws.max_lifetime_s > 0)
    (hexp : ws.elapsed_lifetime_s ≥ ws.max_lifetime_s) :
    (check_heartbeat ws wheel).1 = WsHeartbeatAction.CloseMaxLifetime := by
  unfold check_heartbeat
  simp [hopen, hpos, hexp, Id.run, pure, Pure.pure]

theorem notify_drained_full_drain_clears_backpressure (ws : WebSocketSession) (n : UInt64)
    (hge : n ≥ ws.buffered_amount) :
    let (resumed, ws') := notify_drained ws n
    ws'.buffered_amount = 0 ∧ ws'.is_backpressured = false ∧ resumed = ws.is_backpressured := by
  unfold notify_drained
  dsimp only
  cases ws.is_backpressured <;> simp [hge, Id.run, pure, Pure.pure]

theorem is_close_handshake_expired_iff (ws : WebSocketSession) (now_ms : UInt64) :
    is_close_handshake_expired ws now_ms = true ↔
      ws.close_sent = true ∧ ws.close_received = false ∧
      now_ms > ws.close_sent_ms ∧ (now_ms - ws.close_sent_ms) ≥ ws.close_timeout_ms := by
  unfold is_close_handshake_expired
  simp [Id.run, pure, Pure.pure, and_assoc]

theorem enable_permessage_deflate_spec (ws : WebSocketSession) (mode : UInt16)
    (opts : WsContextTakeoverOptions) :
    let ws' := enable_permessage_deflate ws mode opts
    ws'.permessage_deflate = true ∧ ws'.compress_mode = mode ∧
    ws'.server_no_context_takeover = opts.server_no_context ∧
    ws'.client_no_context_takeover = opts.client_no_context := by
  unfold enable_permessage_deflate
  simp [Id.run, pure, Pure.pure]

end WingProofs.RealtimeWsProps
