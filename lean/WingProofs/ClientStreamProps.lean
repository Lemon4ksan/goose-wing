-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

-- Formal proofs over `WingProofs.Gen.ClientStream` (generated from client/stream.goose).
-- Covers chunked decoder terminal state disjointness, stream flow-control window safety
-- (bytes_received ≤ advertised_max, atomic rejection on overflow, monotonic consumption,
-- unacked credit reset on window update, totality), and idempotent AbortSignal reset.
-- Pure kernel proofs (zero bv_decide / native axioms).
import WingProofs.Gen.ClientStream

namespace WingProofs.ClientStreamProps

open Hiss
open WingProofs.Gen.ClientStream

#guard is_complete { state := ChunkedStreamState.Complete, trailers := ({ } : HeaderMap) } == true
#guard has_error { state := ChunkedStreamState.Complete, trailers := ({ } : HeaderMap) } == false
#guard (client_window_on_ingress ({ } : ClientStreamWindow) 1000).1 == true
#guard (client_window_on_ingress ({ } : ClientStreamWindow) 65537).1 == false
#guard client_window_can_receive ({ } : ClientStreamWindow) == 65536
#guard (reset_abort { aborted := true, reason := #[1, 2] }) == { aborted := false, reason := #[] }

-- Chunked decoder `Complete` and `Error` states are strictly mutually exclusive.
theorem chunked_complete_and_error_disjoint (dec : ChunkedStreamDecoder) :
    ¬(is_complete dec = true ∧ has_error dec = true) := by
  unfold is_complete has_error
  dsimp only [Id.run, pure, Pure.pure]
  cases dec.state <;> decide

-- Zero-byte ingress ALWAYS succeeds and leaves the flow-control window completely unchanged.
theorem client_window_on_ingress_zero_noop (win : ClientStreamWindow) :
    client_window_on_ingress win 0 = (true, win) := by
  unfold client_window_on_ingress
  simp [Id.run, pure, Pure.pure]

-- Flow-control safety: `client_window_on_ingress` preserves `bytes_received ≤ advertised_max`
-- on acceptance AND leaves `win` atomically untouched on rejection.
theorem client_window_on_ingress_safety (win : ClientStreamWindow) (received : UInt64)
    (hinv : win.bytes_received ≤ win.advertised_max) :
    let res := client_window_on_ingress win received
    res.2.bytes_received ≤ res.2.advertised_max ∧
    (res.1 = false → res.2 = win) ∧
    res.2.advertised_max = win.advertised_max := by
  unfold client_window_on_ingress
  dsimp only [Id.run, pure, Pure.pure]
  by_cases hz : received > 0
  · simp only [hz, decide_true, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
    by_cases hle : add_sat_u64 win.bytes_received received ≤ win.advertised_max
    · simp only [hle, decide_true, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
      exact ⟨trivial, (fun h => nomatch h), trivial⟩
    · simp only [hle, decide_false, Bool.not_false, ↓reduceIte]
      exact ⟨hinv, (fun _ => trivial), trivial⟩
  · simp only [hz, decide_false, Bool.not_false, ↓reduceIte]
    exact ⟨hinv, (fun h => nomatch h), trivial⟩

-- Zero consumption is a total no-op returning `(0, false, win)`.
theorem client_window_on_consume_zero_noop (win : ClientStreamWindow) :
    client_window_on_consume win 0 = .ok (0, false, win) := by
  unfold client_window_on_consume
  simp [pure, Except.pure]

-- `client_window_on_consume` NEVER aborts (total because divisor 100 is non-zero)
-- and resets `unacked_bytes := 0` whenever a window update `(delta, true, win')` is emitted.
theorem client_window_on_consume_total_and_resets_unacked (win : ClientStreamWindow) (consumed : UInt64) :
    ∃ delta emit win',
      client_window_on_consume win consumed = .ok (delta, emit, win') ∧
      (emit = true → win'.unacked_bytes = 0 ∧ 0 < delta.toNat) ∧
      (emit = false → delta = 0 ∧ win'.advertised_max = win.advertised_max) := by
  unfold client_window_on_consume div_rem_u64 Hiss.div Hiss.emod
  simp only [show ((100 : UInt64) > 0) = true from by decide,
    Hiss.goose_int_toInt_u64,
    show GooseInt.signed UInt64 = false from rfl,
    show ((100 : UInt64).toNat : Int) = 100 from rfl,
    show ((100 : Int) == 0) = false from rfl,
    Bool.false_and, Bool.false_eq_true, ↓reduceIte,
    bind, Except.bind, pure, Except.pure]
  by_cases h1 : consumed > 0
  · simp only [h1, decide_true, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
    by_cases h2 : Hiss.min consumed (sub_sat_u64 win.bytes_received win.bytes_consumed) > 0
    · simp only [h2, decide_true, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
      generalize hu : add_sat_u64 win.unacked_bytes
        (Hiss.min consumed (sub_sat_u64 win.bytes_received win.bytes_consumed)) = u
      generalize ht : Hiss.max
        (GooseInt.ofIntWrap (α := UInt64) ((↑(mul_sat_u64 win.window_size (Hiss.cast win.threshold_pct : UInt64)).toNat : Int).tdiv 100))
        1 = thresh
      have hthresh_ge1 : (1 : UInt64) ≤ thresh := by
        rw [← ht]; unfold Hiss.max; split
        · exact UInt64.le_refl 1
        · rename_i hnot; exact UInt64.not_lt.mp hnot
      by_cases h3 : u ≥ thresh
      · simp only [h3, decide_true, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
        refine ⟨u, true, _, rfl, ?_, (fun h => nomatch h)⟩
        intro _
        have hge1 : 1 ≤ u.toNat :=
          Nat.le_trans (UInt64.le_iff_toNat_le.mp hthresh_ge1) (UInt64.le_iff_toNat_le.mp h3)
        exact ⟨rfl, by omega⟩
      · simp only [h3, decide_false, Bool.not_false, ↓reduceIte]
        exact ⟨0, false, _, rfl, (fun h => nomatch h), (fun _ => ⟨rfl, rfl⟩)⟩
    · simp only [h2, decide_false, Bool.not_false, ↓reduceIte]
      exact ⟨0, false, win, rfl, (fun h => nomatch h), (fun _ => ⟨rfl, rfl⟩)⟩
  · simp only [h1, decide_false, Bool.not_false, ↓reduceIte]
    exact ⟨0, false, win, rfl, (fun h => nomatch h), (fun _ => ⟨rfl, rfl⟩)⟩

-- `reset_abort` is idempotent and clears both `aborted` flag and `reason` bytes.
theorem reset_abort_clears_and_idempotent (sig : AbortSignal) :
    (reset_abort sig).aborted = false ∧
    (reset_abort sig).reason = #[] ∧
    reset_abort (reset_abort sig) = reset_abort sig := by
  unfold reset_abort
  simp [Id.run, pure, Pure.pure]

end WingProofs.ClientStreamProps
