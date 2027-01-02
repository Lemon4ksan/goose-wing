-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

import Hiss
import WingProofs.Gen.H3StreamInternal

namespace WingProofs.H3StreamInternalProps

open WingProofs.Gen.H3StreamInternal

theorem validate_h3_pseudo_headers_client_requires_status_only
    (sc mc schc pc ac protc : Int32) (is_conn : Bool) :
    validate_h3_pseudo_headers ConnRole.Client sc mc schc pc ac is_conn protc = true ↔
      sc = 1 ∧ mc = 0 ∧ schc = 0 ∧ pc = 0 ∧ ac = 0 ∧ protc = 0 := by
  unfold validate_h3_pseudo_headers
  simp [Id.run, pure, Pure.pure, and_assoc]

theorem validate_h3_pseudo_headers_server_classic_connect
    (sc mc schc pc ac : Int32) :
    validate_h3_pseudo_headers ConnRole.Server sc mc schc pc ac true 0 = true ↔
      sc = 0 ∧ mc = 1 ∧ schc = 0 ∧ pc = 0 ∧ ac = 1 := by
  unfold validate_h3_pseudo_headers
  have h0ng : ¬((0 : Int32) > 0) := by decide
  simp [h0ng, Id.run, pure, Pure.pure, and_assoc]

theorem validate_h3_pseudo_headers_server_extended_connect
    (sc mc schc pc ac protc : Int32) (hpos : protc > 0) :
    validate_h3_pseudo_headers ConnRole.Server sc mc schc pc ac true protc = true ↔
      sc = 0 ∧ mc = 1 ∧ schc = 1 ∧ pc = 1 ∧ ac = 1 ∧ protc = 1 := by
  unfold validate_h3_pseudo_headers
  simp [hpos, Id.run, pure, Pure.pure, and_assoc]

theorem validate_h3_pseudo_headers_server_regular_request
    (sc mc schc pc ac protc : Int32) :
    validate_h3_pseudo_headers ConnRole.Server sc mc schc pc ac false protc = true ↔
      sc = 0 ∧ mc = 1 ∧ schc = 1 ∧ pc = 1 ∧ protc = 0 := by
  unfold validate_h3_pseudo_headers
  simp [Id.run, pure, Pure.pure, and_assoc]

theorem validate_pseudo_status_duplicate_rejected (f : HeaderField) (c : H3HeaderCounts)
    (hdup : c.pseudo_status ≠ 0) :
    (validate_pseudo_status f c).map (fun r => r.2.1) = .ok false := by
  unfold validate_pseudo_status
  have hne1 : (c.pseudo_status + 1 == 1) = false := by
    apply beq_false_of_ne
    intro heq
    have h0 : c.pseudo_status = 0 := by
      have := congrArg (fun x => x - 1) heq
      simpa using this
    exact hdup h0
  simp [hne1, pure, Except.pure, Except.map]

theorem validate_pseudo_status_ok_in_range_and_not_101 (f : HeaderField) (c : H3HeaderCounts)
    (sc : Int32) (c' : H3HeaderCounts)
    (hok : validate_pseudo_status f c = .ok (sc, true, c')) :
    100 ≤ sc ∧ sc ≤ 599 ∧ sc ≠ 101 := by
  unfold validate_pseudo_status at hok
  cases h1 : !(((c.pseudo_status + 1) == 1) && (Hiss.len f.value == 3))
  · simp only [h1, Bool.false_eq_true, ite_false] at hok
    cases hs : Hiss.slice f.value 0 (Hiss.len f.value) with
    | error e => simp only [hs, Bind.bind, Except.bind] at hok; cases hok
    | ok sl =>
      simp only [hs, Hiss.bind_ok] at hok
      cases hp : parse_i32_dec sl with
      | error e => simp only [hp, Bind.bind, Except.bind] at hok; cases hok
      | ok pr =>
        rcases pr with ⟨sc0, ok0⟩
        simp only [hp, Hiss.bind_ok] at hok
        cases hchk : !(((ok0 && (sc0 >= 100)) && (sc0 <= 599)) && (sc0 != 101))
        · simp only [hchk, Bool.false_eq_true, ite_false, pure, Except.pure] at hok
          injection hok with hpair; injection hpair with hsc _
          subst hsc
          have ht : (((ok0 && (sc0 >= 100)) && (sc0 <= 599)) && (sc0 != 101)) = true := by
            cases h : (((ok0 && (sc0 >= 100)) && (sc0 <= 599)) && (sc0 != 101))
            · rw [h] at hchk; cases hchk
            · rfl
          simp only [Bool.and_eq_true, decide_eq_true_eq, bne_iff_ne] at ht
          exact ⟨ht.1.1.2, ht.1.2, ht.2⟩
        · simp only [hchk, ite_true, pure, Except.pure] at hok
          injection hok with hpair; injection hpair with _ hp2; injection hp2 with hb _; cases hb
  · simp only [h1, ite_true, pure, Except.pure] at hok
    injection hok with hpair; injection hpair with _ hp2; injection hp2 with hb _; cases hb

theorem validate_pseudo_protocol_disabled_fails (f : HeaderField) (c : H3HeaderCounts) :
    validate_pseudo_protocol f c false = .ok (false, c) := by
  unfold validate_pseudo_protocol
  simp [pure, Except.pure]

theorem is_connect_tunnel_success_iff (m : Array UInt8) (sc : Int32) :
    is_connect_tunnel_success m sc = true ↔
      m = #[67, 79, 78, 78, 69, 67, 84] ∧ 200 ≤ sc ∧ sc < 300 := by
  unfold is_connect_tunnel_success
  simp [Id.run, pure, Pure.pure, and_assoc]

theorem is_valid_push_promise_id_iff (conn : Connection) (pid : UInt64) :
    is_valid_push_promise_id conn pid = true ↔
      conn.max_push_id_sent = true ∧ pid ≤ conn.max_push_id_advertised := by
  unfold is_valid_push_promise_id
  simp [Id.run, pure, Pure.pure]

theorem is_h3_data_allowed_no_headers_or_trailers_false (st : StreamEntry)
    (h : st.headers_received = false ∨ st.trailers_received = true) :
    is_h3_data_allowed st = .ok false := by
  unfold is_h3_data_allowed
  rcases h with h1 | h2
  · simp [h1, pure, Except.pure]
  · simp [h2, pure, Except.pure]

theorem is_h3_data_allowed_bodyless_status_false (st : StreamEntry)
    (hct : st.connect_tunnel_open = false)
    (h : st.status_code = 204 ∨ st.status_code = 304 ∨ (100 ≤ st.status_code ∧ st.status_code < 200)) :
    is_h3_data_allowed st = .ok false := by
  unfold is_h3_data_allowed
  cases hh : (!st.headers_received || st.trailers_received)
  · simp only [Bool.false_eq_true, ite_false]
    rcases h with h204 | h304 | ⟨h100, h200⟩
    · simp [hct, h204, pure, Except.pure]
    · simp [hct, h304, pure, Except.pure]
    · simp [hct, h100, h200, pure, Except.pure]
  · simp [pure, Except.pure]

theorem is_better_h3_tx_candidate_irreflexive (s : StreamEntry) :
    is_better_h3_tx_candidate s s = false := by
  unfold is_better_h3_tx_candidate
  have hlt : ¬(s.stream_id < s.stream_id) := by
    rw [UInt64.lt_iff_toNat_lt]; omega
  cases s.priority.incremental <;> simp [hlt, Id.run, pure, Pure.pure]

theorem is_better_h3_tx_candidate_lower_urgency_wins (a b : StreamEntry)
    (hu : a.priority.urgency < b.priority.urgency) :
    is_better_h3_tx_candidate a b = true := by
  unfold is_better_h3_tx_candidate
  have hne : a.priority.urgency ≠ b.priority.urgency := by
    intro heq; rw [heq] at hu
    exact Nat.lt_irrefl _ (UInt8.lt_iff_toNat_lt.mp hu)
  simp [bne_iff_ne.mpr hne, hu, Id.run, pure, Pure.pure]

theorem is_better_h3_tx_candidate_asymmetric (a b : StreamEntry)
    (hinc : a.priority.incremental = b.priority.incremental)
    (hab : is_better_h3_tx_candidate a b = true) :
    is_better_h3_tx_candidate b a = false := by
  unfold is_better_h3_tx_candidate at hab ⊢
  simp only [Id.run, pure, Pure.pure] at hab ⊢
  by_cases hu : a.priority.urgency = b.priority.urgency
  · simp only [hu, bne_self_eq_false, Bool.false_eq_true, ite_false] at hab ⊢
    rw [hinc] at hab
    cases hinc_v : b.priority.incremental
    · simp only [hinc_v, Bool.false_eq_true, ite_false, decide_eq_true_eq] at hab ⊢
      rw [decide_eq_false_iff_not, UInt64.lt_iff_toNat_lt]
      have := UInt64.lt_iff_toNat_lt.mp hab; omega
    · simp only [hinc_v, ite_true] at hab ⊢
      by_cases hc : a.last_scheduled_cycle = b.last_scheduled_cycle
      · simp only [hc, bne_self_eq_false, Bool.false_eq_true, ite_false, decide_eq_true_eq] at hab ⊢
        rw [decide_eq_false_iff_not, UInt64.lt_iff_toNat_lt]
        have := UInt64.lt_iff_toNat_lt.mp hab; omega
      · have hne1 : (a.last_scheduled_cycle != b.last_scheduled_cycle) = true := bne_iff_ne.mpr hc
        have hne2 : (b.last_scheduled_cycle != a.last_scheduled_cycle) = true :=
          bne_iff_ne.mpr (Ne.symm hc)
        simp only [hne1, ite_true, decide_eq_true_eq] at hab
        simp only [hne2, ite_true, decide_eq_false_iff_not]
        rw [UInt64.lt_iff_toNat_lt]
        have := UInt64.lt_iff_toNat_lt.mp hab; omega
  · have hne1 : (a.priority.urgency != b.priority.urgency) = true := bne_iff_ne.mpr hu
    have hne2 : (b.priority.urgency != a.priority.urgency) = true := bne_iff_ne.mpr (Ne.symm hu)
    simp only [hne1, ite_true, decide_eq_true_eq] at hab
    simp only [hne2, ite_true, decide_eq_false_iff_not]
    rw [UInt8.lt_iff_toNat_lt]
    have := UInt8.lt_iff_toNat_lt.mp hab; omega

end WingProofs.H3StreamInternalProps
