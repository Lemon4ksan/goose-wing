-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

import Hiss
import WingProofs.Gen.RealtimeWsPmd

namespace WingProofs.RealtimeWsPmdProps

open WingProofs.Gen.RealtimeWsPmd

theorem pmd_window_bits_to_bytes_bounds (bits : UInt8) :
    256 ≤ pmd_window_bits_to_bytes bits ∧ pmd_window_bits_to_bytes bits ≤ 32768 := by
  have hall : ∀ b : UInt8,
      256 ≤ pmd_window_bits_to_bytes b ∧ pmd_window_bits_to_bytes b ≤ 32768 := by
    decide
  exact hall bits

theorem pmd_window_bits_to_bytes_clamps_endpoints (bits : UInt8) :
    (bits ≤ 8 → pmd_window_bits_to_bytes bits = 256) ∧
    (15 ≤ bits → pmd_window_bits_to_bytes bits = 32768) := by
  have hall : ∀ b : UInt8,
      (b ≤ 8 → pmd_window_bits_to_bytes b = 256) ∧
      (15 ≤ b → pmd_window_bits_to_bytes b = 32768) := by
    decide
  exact hall bits

theorem strip_pmd_sync_flush_tail_short_unchanged (buf : Array UInt8) (hshort : buf.size < 4) :
    strip_pmd_sync_flush_tail buf = .ok (Hiss.len buf) := by
  unfold strip_pmd_sync_flush_tail
  have hnot : ¬(Hiss.len buf ≥ 4) := by
    rw [ge_iff_le, Int64.le_iff_toInt_le, Hiss.int64_len_toInt buf (by omega)]
    have h4 : (4 : Int64).toInt = 4 := rfl; rw [h4]; omega
  simp [hnot, pure, Except.pure]

theorem strip_pmd_sync_flush_tail_vectors :
    strip_pmd_sync_flush_tail #[0x00, 0x00, 0xFF, 0xFF] = .ok 0 ∧
    strip_pmd_sync_flush_tail #[0x41, 0x00, 0x00, 0xFF, 0xFF] = .ok 1 ∧
    strip_pmd_sync_flush_tail #[0x41, 0x00, 0x00, 0xFF, 0xFE] = .ok 5 := by
  decide

theorem is_pmd_response_compatible_refl (cfg : PerMessageDeflateConfig) (mask : UInt8) :
    is_pmd_response_compatible_with_offer cfg mask cfg mask = true := by
  unfold is_pmd_response_compatible_with_offer
  cases (mask &&& PMD_SEEN_CLIENT_MAX_WIN != 0) <;>
  cases (mask &&& PMD_SEEN_CLIENT_MAX_WIN_VAL != 0) <;>
  cases (mask &&& PMD_SEEN_SERVER_MAX_WIN != 0) <;>
  cases (mask &&& PMD_SEEN_SERVER_NO_CTX != 0) <;>
  simp [Id.run, pure, Pure.pure]

theorem is_pmd_response_compatible_rejects_unsolicited_client_win
    (rcfg ocfg : PerMessageDeflateConfig) (rmask omask : UInt8)
    (hr : (rmask &&& PMD_SEEN_CLIENT_MAX_WIN) ≠ 0)
    (ho : (omask &&& PMD_SEEN_CLIENT_MAX_WIN) = 0) :
    is_pmd_response_compatible_with_offer rcfg rmask ocfg omask = false := by
  unfold is_pmd_response_compatible_with_offer
  have hbr : ((rmask &&& PMD_SEEN_CLIENT_MAX_WIN) != 0) = true := bne_iff_ne.mpr hr
  have hbo : ((omask &&& PMD_SEEN_CLIENT_MAX_WIN) != 0) = false := by rw [ho]; rfl
  simp [hbr, hbo, Id.run, pure, Pure.pure]

theorem is_pmd_response_compatible_rejects_missing_server_no_ctx
    (rcfg ocfg : PerMessageDeflateConfig) (rmask omask : UInt8)
    (ho : (omask &&& PMD_SEEN_SERVER_NO_CTX) ≠ 0)
    (hr : (rmask &&& PMD_SEEN_SERVER_NO_CTX) = 0) :
    is_pmd_response_compatible_with_offer rcfg rmask ocfg omask = false := by
  unfold is_pmd_response_compatible_with_offer
  have hbo : ((omask &&& PMD_SEEN_SERVER_NO_CTX) != 0) = true := bne_iff_ne.mpr ho
  have hbr : ((rmask &&& PMD_SEEN_SERVER_NO_CTX) != 0) = false := by rw [hr]; rfl
  simp only [Id.run, pure, Pure.pure, hbo, hbr, Bool.not_false, ite_true]
  repeat (first | rfl | split)

theorem is_valid_ws_token_slice_empty_false :
    is_valid_ws_token_slice #[] = .ok false := by
  decide

set_option maxRecDepth 4096 in
theorem is_valid_ws_token_slice_vectors :
    is_valid_ws_token_slice #[112, 101, 114, 109, 101, 115, 115, 97, 103, 101] = .ok true ∧
    is_valid_ws_token_slice #[97, 32, 98] = .ok false ∧
    is_valid_ws_token_slice #[97, 59, 98] = .ok false := by
  decide

theorem is_forbidden_h2_ws_header_short_false (name : Array UInt8) (hshort : name.size < 7) :
    is_forbidden_h2_ws_header name = .ok false := by
  unfold is_forbidden_h2_ws_header is_connection_specific_header eq_ascii_fold
  have hne : ∀ k : Int64, 7 ≤ k.toInt → (Hiss.len name == k) = false := by
    intro k hk
    apply beq_false_of_ne; intro heq
    have h1 := congrArg Int64.toInt heq
    rw [Hiss.int64_len_toInt name (by omega)] at h1; omega
  have h7 := hne 7 (by decide)
  have h10 := hne 10 (by decide)
  have h16 := hne 16 (by decide)
  have h17 := hne 17 (by decide)
  have hkey := hne (Hiss.len (#[115, 101, 99, 45, 119, 101, 98, 115, 111, 99, 107, 101, 116, 45, 107, 101, 121] : Array UInt8)) (by decide)
  simp only [h7, h10, h16, h17, hkey, Bool.false_eq_true, ite_false, Bool.not_false, ite_true,
    Hiss.bind_ok, pure, Except.pure]

#guard is_forbidden_h2_ws_header #[117, 112, 103, 114, 97, 100, 101] == .ok true
#guard is_forbidden_h2_ws_header #[99, 111, 110, 110, 101, 99, 116, 105, 111, 110] == .ok true
#guard is_forbidden_h2_ws_header #[115, 101, 99, 45, 119, 101, 98, 115, 111, 99, 107, 101, 116, 45, 107, 101, 121] == .ok true
#guard is_forbidden_h2_ws_header #[115, 101, 99, 45, 119, 101, 98, 115, 111, 99, 107, 101, 116, 45, 112, 114, 111, 116, 111, 99, 111, 108] == .ok false

end WingProofs.RealtimeWsPmdProps
