-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

-- Pure-kernel formal proofs over `WingProofs.Gen.WsDeflate`
-- (translated from goose-wing/realtime/ws_deflate.goose, RFC 7692 permessage-deflate).
import Hiss
import WingProofs.Gen.WsDeflate

namespace WingProofs.WsDeflateProps

open Hiss
open WingProofs.Gen.WsDeflate

theorem new_dedicated_ws_compressor_window_bounds (w : Int64) :
    let c := new_dedicated_ws_compressor w
    1 ≤ c.window_kb.toInt ∧ c.window_kb.toInt ≤ 64 := by
  unfold new_dedicated_ws_compressor Hiss.min
  simp only [Id.run, pure, Pure.pure]
  by_cases hpos : w > 0
  · simp only [hpos, ite_true]
    have hwpos := Int64.lt_iff_toInt_lt.mp hpos
    have h0 : (0 : Int64).toInt = 0 := rfl
    have h64 : (64 : Int64).toInt = 64 := rfl
    by_cases hgt : (64 : Int64) < w
    · simp only [hgt, ite_true]; decide
    · simp only [hgt, ite_false]
      have hle := mt Int64.lt_iff_toInt_lt.mpr hgt
      omega
  · simp only [hpos, ite_false]; decide

theorem set_context_takeover_applies_options (ws : WebSocketSession) (opts : WsContextTakeoverOptions) :
    let ws' := set_context_takeover ws opts
    ws'.server_no_context_takeover = opts.server_no_context ∧
    ws'.client_no_context_takeover = opts.client_no_context ∧
    ws'.is_client = ws.is_client := by
  unfold set_context_takeover
  simp [Id.run, pure, Pure.pure]

/-- RFC 7692 §7.1.1: client compressor reset matches server decompressor reset,
and server compressor reset matches client decompressor reset (exact role duality). -/
theorem ws_context_takeover_role_duality (ws : WebSocketSession) :
    let peer := { ws with is_client := !ws.is_client }
    ws_should_reset_compressor ws = ws_should_reset_decompressor peer ∧
    ws_should_reset_decompressor ws = ws_should_reset_compressor peer := by
  unfold ws_should_reset_compressor ws_should_reset_decompressor
  cases ws.is_client <;> simp [Id.run, pure, Pure.pure]

theorem set_context_takeover_client_spec (ws : WebSocketSession) (opts : WsContextTakeoverOptions)
    (hcli : ws.is_client = true) :
    let ws' := set_context_takeover ws opts
    ws_should_reset_compressor ws' = opts.client_no_context ∧
    ws_should_reset_decompressor ws' = opts.server_no_context := by
  unfold set_context_takeover ws_should_reset_compressor ws_should_reset_decompressor
  simp [hcli, Id.run, pure, Pure.pure]

theorem set_context_takeover_server_spec (ws : WebSocketSession) (opts : WsContextTakeoverOptions)
    (hsrv : ws.is_client = false) :
    let ws' := set_context_takeover ws opts
    ws_should_reset_compressor ws' = opts.server_no_context ∧
    ws_should_reset_decompressor ws' = opts.client_no_context := by
  unfold set_context_takeover ws_should_reset_compressor ws_should_reset_decompressor
  simp [hsrv, Id.run, pure, Pure.pure]

end WingProofs.WsDeflateProps
