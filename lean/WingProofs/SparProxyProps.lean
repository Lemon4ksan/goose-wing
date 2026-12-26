-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

import Hiss
import WingProofs.Gen.SparProxy

namespace WingProofs.SparProxyProps

open WingProofs.Gen.SparProxy

private theorem forIn_list_exists_eq (xs : List UInt32) (sid : UInt32) :
    ForIn.forIn (m := Id) xs ((none : Option Bool), ()) (fun qid _ =>
      if qid == sid then pure (ForInStep.done (some true, ()))
      else pure (ForInStep.yield (none, ()))) =
    pure (if xs.any (fun q => q == sid) then some true else none, ()) := by
  induction xs with
  | nil => rfl
  | cons x xs ih =>
    cases h : (x == sid)
    · simp only [List.forIn_cons, List.any_cons, h, Bool.false_eq_true, ite_false, Bool.false_or]
      exact ih
    · simp only [List.forIn_cons, List.any_cons, h, ite_true, Bool.true_or]; rfl

theorem proxy_queue_contains_iff (p : ProxyBridge) (sid : UInt32) :
    proxy_queue_contains p sid = true ↔ p.queue.toList.any (fun q => q == sid) = true := by
  unfold proxy_queue_contains
  rw [← Array.forIn_toList, forIn_list_exists_eq]
  cases p.queue.toList.any _ <;> simp [Id.run, pure, Pure.pure, Bind.bind]

theorem proxy_queue_contains_empty (p : ProxyBridge) (sid : UInt32) (he : p.queue = #[]) :
    proxy_queue_contains p sid = false := by
  unfold proxy_queue_contains
  simp [he, Id.run, pure, Pure.pure, Bind.bind]

theorem proxy_queue_push_zero_noop (p : ProxyBridge) :
    proxy_queue_push p 0 = (true, p) := by
  unfold proxy_queue_push
  simp [Id.run, pure, Pure.pure]

theorem proxy_queue_push_dup_noop (p : ProxyBridge) (sid : UInt32)
    (hhas : proxy_queue_contains p sid = true) :
    proxy_queue_push p sid = (true, p) := by
  unfold proxy_queue_push
  simp [Id.run, pure, Pure.pure, hhas]

theorem proxy_queue_push_full_fails (p : ProxyBridge) (sid : UInt32)
    (hne : sid ≠ 0) (hnot : proxy_queue_contains p sid = false)
    (hfull : 16 ≤ p.queue.size) (hlen : p.queue.size < 2 ^ 63) :
    proxy_queue_push p sid = (false, p) := by
  unfold proxy_queue_push PROXY_QUEUE_CAP
  have hnotlt : ¬(Hiss.len p.queue < 16) := by
    rw [Int64.lt_iff_toInt_lt, Hiss.int64_len_toInt p.queue hlen]
    have h16 : (16 : Int64).toInt = 16 := rfl
    rw [h16]; omega
  have hbne : (sid != 0) = true := bne_iff_ne.mpr hne
  simp only [Id.run, pure, Pure.pure, hbne, hnot, Bool.not_false, Bool.and_self,
    Bool.not_true, Bool.false_eq_true, ite_false, hnotlt, decide_false, ite_true]

theorem proxy_queue_push_preserves_cap (p : ProxyBridge) (sid : UInt32)
    (hcap : p.queue.size ≤ 16) :
    (proxy_queue_push p sid).2.queue.size ≤ 16 := by
  unfold proxy_queue_push PROXY_QUEUE_CAP
  simp only [Id.run, pure, Pure.pure]
  cases h1 : !((sid != 0) && (!(proxy_queue_contains p sid)))
  · simp only [Bool.false_eq_true, ite_false]
    cases h2 : !(Hiss.len p.queue < 16)
    · simp only [Bool.false_eq_true, ite_false]
      have hlt : Hiss.len p.queue < 16 := by
        cases hc : decide (Hiss.len p.queue < 16)
        · simp [hc] at h2
        · exact of_decide_eq_true hc
      have hlt' : p.queue.size < 16 := by
        have hlen : p.queue.size < 2 ^ 63 := by omega
        have := Int64.lt_iff_toInt_lt.mp hlt
        rw [Hiss.int64_len_toInt p.queue hlen] at this
        have h16 : (16 : Int64).toInt = 16 := rfl
        rw [h16] at this; omega
      rw [Array.size_push]
      omega
    · simp only [ite_true]; exact hcap
  · simp only [ite_true]; exact hcap

theorem proxy_finish_active_spec (p : ProxyBridge) :
    let p' := proxy_finish_active p
    p'.active_h2_stream = 0 ∧ p'.req_end_seen = false ∧ p'.resp_end_seen = false ∧ p'.queue = p.queue := by
  unfold proxy_finish_active
  simp [Id.run, pure, Pure.pure]

theorem proxy_finish_active_idempotent (p : ProxyBridge) :
    proxy_finish_active (proxy_finish_active p) = proxy_finish_active p := by
  unfold proxy_finish_active
  simp [Id.run, pure, Pure.pure]

theorem proxy_queue_pop_empty (p : ProxyBridge) (he : p.queue = #[]) :
    proxy_queue_pop p = .ok (0, p) := by
  unfold proxy_queue_pop
  have h0 : (!(Hiss.len (#[] : Array UInt32) > 0)) = true := by decide
  simp only [he, h0, ite_true, pure, Except.pure]

theorem proxy_queue_pop_nonempty_ok_and_shrinks (p : ProxyBridge)
    (hpos : 0 < p.queue.size) (hlen : p.queue.size < 2 ^ 62) :
    ∃ sid p', proxy_queue_pop p = .ok (sid, p') ∧
      sid = p.queue[0] ∧ p'.queue.size = p.queue.size - 1 := by
  unfold proxy_queue_pop
  have hgt : Hiss.len p.queue > 0 := by
    rw [gt_iff_lt, Int64.lt_iff_toInt_lt, Hiss.int64_len_toInt p.queue (by omega)]
    have h0 : (0 : Int64).toInt = 0 := rfl
    rw [h0]; omega
  have hget0 : Hiss.get p.queue 0 = .ok p.queue[0] :=
    Hiss.get_of_bounds p.queue 0 (by decide) (by simpa using hpos)
  simp only [hgt, decide_true, Bool.not_true, Bool.false_eq_true, ite_false, hget0, Hiss.bind_ok]
  let last : Int64 := Hiss.len p.queue - 1
  have hlast_toInt : last.toInt = (p.queue.size : Int) - 1 := by
    have h1 := Hiss.int64_len_toInt p.queue (by omega)
    have hsub : (Hiss.len p.queue - 1).toInt = (Hiss.len p.queue).toInt - 1 := by
      rw [Int64.toInt_sub]
      have h1v : (1 : Int64).toInt = 1 := rfl
      rw [h1v]
      exact Int.bmod_eq_of_le (by omega) (by omega)
    change (Hiss.len p.queue - 1).toInt = _
    omega
  have hrc : Hiss.rangeCount 0 last = p.queue.size - 1 := by
    unfold Hiss.rangeCount
    have h0 : (0 : Int64).toInt = 0 := rfl
    split
    · rename_i hle
      omega
    · rw [h0, hlast_toInt]; omega
  have hloop := Hiss.forIn_range_res_inv (p.queue.size - 1) p
    (fun _ st => st.queue.size = p.queue.size)
    (fun j st => do
      have i : Int64 := 0 + Int64.ofNat j
      let _h1 ← Hiss.set st.queue i (← Hiss.get st.queue (i + 1))
      pure (ForInStep.yield { st with queue := _h1 }))
    rfl
    (by
      intro j st hj hst
      have hi_toInt : ((0 : Int64) + Int64.ofNat j).toInt = (j : Int) := by
        rw [Int64.zero_add, Int64.toInt, BitVec.toInt_eq_toNat_bmod]
        change Int.bmod ((j % 2 ^ 64 : Nat) : Int) (2 ^ 64) = (j : Int)
        rw [Nat.mod_eq_of_lt (by omega), Int.bmod_eq_of_le (by omega) (by omega)]
      have hi1_toInt : (((0 : Int64) + Int64.ofNat j) + 1).toInt = (j : Int) + 1 := by
        rw [Int64.toInt_add, hi_toInt]
        have h1v : (1 : Int64).toInt = 1 := rfl
        rw [h1v]
        exact Int.bmod_eq_of_le (by omega) (by omega)
      have hgetj : Hiss.get st.queue (((0 : Int64) + Int64.ofNat j) + 1) =
          .ok st.queue[(j + 1)] := by
        rw [Hiss.get_of_bounds st.queue (((0 : Int64) + Int64.ofNat j) + 1) (by omega) (by omega)]
        have hidx : ((((0 : Int64) + Int64.ofNat j) + 1).toInt).toNat = j + 1 := by omega
        congr 1; simp only [hidx]
      have hsetj : ∃ q', Hiss.set st.queue ((0 : Int64) + Int64.ofNat j) st.queue[j + 1] = .ok q' ∧
          q'.size = st.queue.size := by
        refine ⟨_, Hiss.set_of_bounds st.queue ((0 : Int64) + Int64.ofNat j) st.queue[j + 1]
          (by omega) (by omega), ?_⟩
        exact Array.size_set ..
      rcases hsetj with ⟨q', hset_eq, hqsz⟩
      refine ⟨{ st with queue := q' }, ?_, ?_⟩
      · simp only [hgetj, hset_eq, Hiss.bind_ok, pure, Except.pure]
      · exact hqsz.trans hst)
  rcases hloop with ⟨p1, hp1_eq, hp1_sz⟩
  have hrc' : Hiss.rangeCount 0 (Hiss.len p.queue - 1) = p.queue.size - 1 := hrc
  rw [hrc', hp1_eq]
  simp only [Hiss.bind_ok]
  dsimp only [last] at hlast_toInt
  have hshrink : Hiss.resizeShrink p1.queue (Hiss.len p.queue - 1) = .ok (p1.queue.extract 0 (p.queue.size - 1)) := by
    unfold Hiss.resizeShrink
    have h0le : 0 ≤ (Hiss.len p.queue - 1).toInt := by omega
    have hnat : (Hiss.len p.queue - 1).toInt.toNat = p.queue.size - 1 := by omega
    have hle : (Hiss.len p.queue - 1).toInt.toNat ≤ p1.queue.size := by rw [hnat, hp1_sz]; omega
    rw [dite_eq_left h0le, dite_eq_left hle, hnat]
  rw [hshrink]
  refine ⟨p.queue[0], { p1 with queue := p1.queue.extract 0 (p.queue.size - 1) },
    by simp only [Hiss.bind_ok, pure, Except.pure], rfl, ?_⟩
  simp only [Array.size_extract, hp1_sz]
  omega

theorem parse_h2_frame_header_short_fails (src : Array UInt8) (hshort : src.size < 9) :
    parse_h2_frame_header src 0 = .ok ({}, false, 0) := by
  unfold parse_h2_frame_header H2_FRAME_HEADER_LEN
  have hlen_i : (Hiss.len src).toInt = (src.size : Int) :=
    Hiss.int64_len_toInt src (by omega)
  have hsub : (Hiss.len src - 9).toInt = (src.size : Int) - 9 := by
    rw [Int64.toInt_sub, hlen_i]
    have h9 : (9 : Int64).toInt = 9 := rfl
    rw [h9]
    exact Int.bmod_eq_of_le (by omega) (by omega)
  have hnotle : ¬((0 : Int64) ≤ Hiss.len src - 9) := by
    rw [Int64.le_iff_toInt_le, hsub]
    have h0 : (0 : Int64).toInt = 0 := rfl
    rw [h0]; omega
  simp [hnotle, pure, Except.pure]

theorem parse_h2_frame_header_ok_spec (src : Array UInt8) (idx : Int64)
    (hdr : H2FrameHeader) (idx' : Int64)
    (hok : parse_h2_frame_header src idx = .ok (hdr, true, idx')) :
    (hdr.stream_id &&& 0x80000000) = 0 ∧
    hdr.stream_id ≤ H2_MAX_STREAM_ID ∧
    idx' = idx + H2_FRAME_HEADER_LEN := by
  unfold parse_h2_frame_header at hok
  cases h1 : !((idx >= 0) && (idx <= ((Hiss.len src) - H2_FRAME_HEADER_LEN)))
  · simp only [h1, Bool.false_eq_true, ite_false] at hok
    cases hslice : Hiss.slice src idx (idx + H2_FRAME_HEADER_LEN) with
    | error e => simp [hslice, Bind.bind, Except.bind] at hok
    | ok b =>
      simp only [hslice, Hiss.bind_ok] at hok
      cases h2 : !(Hiss.len b == H2_FRAME_HEADER_LEN)
      · simp only [h2, Bool.false_eq_true, ite_false] at hok
        cases hr24 : read_be_u24 b 0 with
        | error e => simp [hr24, Bind.bind, Except.bind] at hok
        | ok len =>
          simp only [hr24, Hiss.bind_ok] at hok
          cases hr32 : read_be_u32 b 5 with
          | error e => simp [hr32, Bind.bind, Except.bind] at hok
          | ok raw_sid =>
            simp only [hr32, Hiss.bind_ok] at hok
            cases hg3 : Hiss.get b 3 with
            | error e => simp [hg3, Bind.bind, Except.bind] at hok
            | ok ft =>
              simp only [hg3, Hiss.bind_ok] at hok
              cases hg4 : Hiss.get b 4 with
              | error e => simp [hg4, Bind.bind, Except.bind] at hok
              | ok fl =>
                simp only [hg4, Hiss.bind_ok, pure, Except.pure, Except.ok.injEq, Prod.mk.injEq] at hok
                rcases hok with ⟨rfl, _, rfl⟩
                refine ⟨?_, ?_, rfl⟩
                · apply UInt32.eq_of_toBitVec_eq
                  simp only [UInt32.toBitVec_and, BitVec.and_assoc]
                  have hmask : (H2_MAX_STREAM_ID &&& (0x80000000 : UInt32)) = 0 := by decide
                  have hmask_bv : H2_MAX_STREAM_ID.toBitVec &&& (0x80000000 : UInt32).toBitVec =
                      (0 : UInt32).toBitVec := congrArg UInt32.toBitVec hmask
                  rw [hmask_bv]
                  exact BitVec.and_zero
                · rw [UInt32.le_iff_toNat_le]
                  have h1 := BitVec.toNat_and raw_sid.toBitVec H2_MAX_STREAM_ID.toBitVec
                  have h2 : (raw_sid &&& H2_MAX_STREAM_ID).toNat =
                      raw_sid.toNat &&& H2_MAX_STREAM_ID.toNat := by
                    change (raw_sid.toBitVec &&& H2_MAX_STREAM_ID.toBitVec).toNat = _
                    exact h1
                  rw [h2]
                  exact Nat.and_le_right
      · simp [h2, pure, Except.pure] at hok
  · simp [h1, pure, Except.pure] at hok

theorem proxy_should_defer_h2_non_ready_false (p : ProxyBridge) (data : Array UInt8)
    (hnr : p.h2.pending_close ≠ ProtoError.None ∨
           p.h2.role ≠ Role.Server ∨
           p.h2.preface ≠ H2PrefaceState.Ready ∨
           p.h2.cont_stream_id ≠ 0) :
    proxy_should_defer_h2 p data = .ok (false, p) := by
  unfold proxy_should_defer_h2
  have hcond : ((((p.h2.pending_close == ProtoError.None) && (p.h2.role == Role.Server)) &&
      (p.h2.preface == H2PrefaceState.Ready)) && (p.h2.cont_stream_id == 0)) = false := by
    rcases hnr with h | h | h | h
    · simp [beq_false_of_ne h]
    · simp [beq_false_of_ne h]
    · simp [beq_false_of_ne h]
    · simp [beq_false_of_ne h]
  simp [hcond, pure, Except.pure]

theorem proxy_should_defer_h2_short_data_false (p : ProxyBridge) (data : Array UInt8)
    (hshort : data.size < 9) :
    proxy_should_defer_h2 p data = .ok (false, p) := by
  unfold proxy_should_defer_h2
  by_cases hready : !((((p.h2.pending_close == ProtoError.None) && (p.h2.role == Role.Server)) &&
      (p.h2.preface == H2PrefaceState.Ready)) && (p.h2.cont_stream_id == 0))
  · simp [hready, pure, Except.pure]
  · simp only [hready, parse_h2_frame_header_short_fails data hshort, Hiss.bind_ok]
    simp [pure, Except.pure]

theorem proxy_should_defer_h2_control_frame_never_deferred (p : ProxyBridge) (data : Array UInt8)
    (hdr : H2FrameHeader) (idx' : Int64)
    (hparse : parse_h2_frame_header data 0 = .ok (hdr, true, idx'))
    (hctrl : hdr.ftype ≠ H2_FRAME_HEADERS ∧ hdr.ftype ≠ H2_FRAME_DATA) :
    proxy_should_defer_h2 p data = .ok (false, p) := by
  unfold proxy_should_defer_h2
  cases hready : !((((p.h2.pending_close == ProtoError.None) && (p.h2.role == Role.Server)) &&
      (p.h2.preface == H2PrefaceState.Ready)) && (p.h2.cont_stream_id == 0))
  · simp only [hready, Bool.false_eq_true, ite_false, hparse, Hiss.bind_ok]
    cases hsid : (hdr.stream_id != 0)
    · simp only [Bool.and_false, Bool.not_false, ite_true, pure, Except.pure]
    · have hb1 : (hdr.ftype != H2_FRAME_HEADERS) = true := bne_iff_ne.mpr hctrl.1
      have hb2 : (hdr.ftype != H2_FRAME_DATA) = true := bne_iff_ne.mpr hctrl.2
      simp only [Bool.and_true, Bool.not_true, Bool.false_eq_true, ite_false,
        hb1, hb2, ite_true, pure, Except.pure]
  · simp only [hready, ite_true, pure, Except.pure]

theorem proxy_should_defer_h2_active_stream_never_deferred (p : ProxyBridge) (data : Array UInt8)
    (hdr : H2FrameHeader) (idx' : Int64)
    (hparse : parse_h2_frame_header data 0 = .ok (hdr, true, idx'))
    (hact : p.active_h2_stream ≠ 0) (heq : hdr.stream_id = p.active_h2_stream) :
    proxy_should_defer_h2 p data = .ok (false, p) := by
  unfold proxy_should_defer_h2
  by_cases hready : !((((p.h2.pending_close == ProtoError.None) && (p.h2.role == Role.Server)) &&
      (p.h2.preface == H2PrefaceState.Ready)) && (p.h2.cont_stream_id == 0))
  · simp [hready, pure, Except.pure]
  · simp only [hready, hparse, Hiss.bind_ok, heq]
    have hact_nz : (p.active_h2_stream != 0) = true := bne_iff_ne.mpr hact
    have hact_eq0 : (p.active_h2_stream == 0) = false := beq_false_of_ne hact
    simp only [hact_nz, Bool.and_self, Bool.not_true, Bool.false_eq_true, ite_false, hact_eq0,
      beq_self_eq_true, pure, Except.pure]
    split <;> simp

theorem proxy_h2_send_cap_short_out_zero (p : ProxyBridge) (sid : UInt32) (out_len : Int64)
    (hshort : out_len.toInt ≤ 9) :
    proxy_h2_send_cap p sid out_len = .ok 0 := by
  unfold proxy_h2_send_cap H2_FRAME_HEADER_LEN
  have hnotgt : ¬(out_len > 9) := by
    rw [gt_iff_lt, Int64.lt_iff_toInt_lt]
    have h9 : (9 : Int64).toInt = 9 := rfl
    rw [h9]; omega
  simp [hnotgt, pure, Except.pure]

theorem proxy_h2_send_cap_stream0_zero (p : ProxyBridge) (out_len : Int64) :
    proxy_h2_send_cap p 0 out_len = .ok 0 := by
  unfold proxy_h2_send_cap h2_find_stream
  by_cases hout : !(out_len > H2_FRAME_HEADER_LEN)
  · simp [hout, pure, Except.pure]
  · simp [hout, Hiss.bind_ok, pure, Except.pure]

theorem proxy_h2_send_cap_ok_bounds (p : ProxyBridge) (sid : UInt32) (out_len cap : Int64)
    (hok : proxy_h2_send_cap p sid out_len = .ok cap) :
    0 ≤ cap.toInt ∧
    (out_len.toInt > 9 → out_len.toInt < 2 ^ 62 → cap.toInt ≤ out_len.toInt - 9) := by
  unfold proxy_h2_send_cap H2_FRAME_HEADER_LEN at hok
  cases hout : !(out_len > 9)
  · simp only [hout, Bool.false_eq_true, ite_false] at hok
    cases hfind : h2_find_stream p.h2 sid with
    | error e => simp [hfind, Bind.bind, Except.bind] at hok
    | ok slot =>
      simp only [hfind, Hiss.bind_ok] at hok
      cases hslot : !((slot >= 0) && (slot < MAX_H2_STREAMS))
      · simp only [hslot, Bool.false_eq_true, ite_false] at hok
        cases hg : Hiss.get p.h2.streams slot with
        | error e => simp [hg, Bind.bind, Except.bind] at hok
        | ok st =>
          simp only [hg, Hiss.bind_ok] at hok
          cases hwin : !(Hiss.min p.h2.conn_send_win st.send_win > 0)
          · simp only [hwin, Bool.false_eq_true, ite_false, pure, Except.pure, Except.ok.injEq] at hok
            subst hok
            have h0le : ∀ a : Int64, 0 ≤ (Hiss.max 0 a).toInt := by
              intro a; unfold Hiss.max
              by_cases h : (0 : Int64) < a
              · simp only [h, ite_true]
                have := Int64.lt_iff_toInt_lt.mp h
                have h0 : (0 : Int64).toInt = 0 := rfl
                rw [h0] at this; omega
              · simp only [h, ite_false]; decide
            have hmin_le_r : ∀ a b : Int64, (Hiss.min a b).toInt ≤ b.toInt := by
              intro a b; unfold Hiss.min
              by_cases h : b < a
              · simp only [h, ite_true]; omega
              · simp only [h, ite_false]
                have := mt Int64.lt_iff_toInt_lt.mpr h; omega
            refine ⟨h0le _, fun hgt hlt62 => ?_⟩
            let peer_max := if p.h2.peer_max_frame > 0 then (Hiss.cast p.h2.peer_max_frame : Int64)
              else (Hiss.cast H2_DEFAULT_MAX_FRAME : Int64)
            let max_f := Hiss.min peer_max (out_len - 9)
            let w := Hiss.min p.h2.conn_send_win st.send_win
            have hsub : (out_len - 9).toInt = out_len.toInt - 9 := by
              rw [Int64.toInt_sub]
              have h9 : (9 : Int64).toInt = 9 := rfl
              rw [h9]
              exact Int.bmod_eq_of_le (by omega) (by omega)
            have hmf : max_f.toInt ≤ out_len.toInt - 9 := by
              have h1 := hmin_le_r peer_max (out_len - 9)
              change (Hiss.min peer_max (out_len - 9)).toInt ≤ out_len.toInt - 9
              omega
            have hwm : (Hiss.min w max_f).toInt ≤ max_f.toInt := hmin_le_r w max_f
            change (Hiss.max 0 (Hiss.min w max_f)).toInt ≤ out_len.toInt - 9
            unfold Hiss.max
            by_cases hpos : (0 : Int64) < Hiss.min w max_f
            · simp only [hpos, ite_true]; omega
            · simp only [hpos, ite_false]; have h0 : (0 : Int64).toInt = 0 := rfl; rw [h0]; omega
          · simp only [hwin, ite_true, pure, Except.pure, Except.ok.injEq] at hok
            subst hok
            exact ⟨by decide, fun hgt _ => by have h0 : (0 : Int64).toInt = 0 := rfl; rw [h0]; omega⟩
      · simp only [hslot, ite_true, pure, Except.pure, Except.ok.injEq] at hok
        subst hok
        exact ⟨by decide, fun hgt _ => by have h0 : (0 : Int64).toInt = 0 := rfl; rw [h0]; omega⟩
  · simp only [hout, ite_true, pure, Except.pure, Except.ok.injEq] at hok
    subst hok
    refine ⟨by decide, fun hgt _ => ?_⟩
    have hpos : decide (out_len > 9) = true := decide_eq_true (Int64.lt_iff_toInt_lt.mpr (by
      have h9 : (9 : Int64).toInt = 9 := rfl; rw [h9]; exact hgt))
    rw [hpos] at hout; cases hout

end WingProofs.SparProxyProps
