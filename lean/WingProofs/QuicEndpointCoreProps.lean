-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

import Hiss
import WingProofs.Gen.QuicEndpointCore

namespace WingProofs.QuicEndpointCoreProps

open WingProofs.Gen.QuicEndpointCore

private theorem u64_msb_iff (x : UInt64) :
    x.toBitVec.getLsbD 63 = decide (2 ^ 63 ≤ x.toNat) := by
  rw [BitVec.getLsbD_eq_getElem?_getD]
  have hlt : x.toNat < 2 ^ 64 := x.toBitVec.isLt
  simp only [BitVec.getElem?_eq_getElem (by omega : 63 < 64), Option.getD_some,
    BitVec.getElem_eq_testBit_toNat, Nat.testBit, Nat.shiftRight_eq_div_pow]
  have hnat : x.toBitVec.toNat = x.toNat := rfl
  rw [hnat]
  by_cases h : 2 ^ 63 ≤ x.toNat
  · have hd : x.toNat / 2 ^ 63 = 1 := by omega
    simp [h, hd]
  · have hd : x.toNat / 2 ^ 63 = 0 := by omega
    simp [h, hd]

private theorem u64_shr63_and1 (x : UInt64) :
    (Hiss.shr x 63) &&& 1 = if x.toBitVec.getLsbD 63 then 1 else 0 := by
  rw [Hiss.shr_u64_nat_eq]
  apply UInt64.toNat_inj.mp
  have hlt : x.toNat < 2 ^ 64 := x.toBitVec.isLt
  have hsh : (x >>> (UInt64.ofNat (63 % 64))).toNat = x.toNat / 2 ^ 63 := by
    rw [UInt64.toNat_shiftRight]
    have h63 : (UInt64.ofNat (63 % 64)).toNat % 64 = 63 := by decide
    rw [h63, Nat.shiftRight_eq_div_pow]
  rw [UInt64.toNat_and, hsh, show (1 : UInt64).toNat = 1 by decide, Nat.and_one_is_mod, u64_msb_iff]
  by_cases h : 2 ^ 63 ≤ x.toNat
  · have hd : x.toNat / 2 ^ 63 = 1 := by omega
    simp [h, hd]
  · have hd : x.toNat / 2 ^ 63 = 0 := by omega
    simp [h, hd]

private theorem u64_sub_toNat_cases (a b : UInt64) :
    (a - b).toNat = if b.toNat ≤ a.toNat then a.toNat - b.toNat else a.toNat + 2 ^ 64 - b.toNat := by
  have ha : a.toNat < 2 ^ 64 := a.toBitVec.isLt
  have hb : b.toNat < 2 ^ 64 := b.toBitVec.isLt
  change (a.toBitVec - b.toBitVec).toNat = _
  rw [BitVec.toNat_sub]
  have ha' : a.toBitVec.toNat = a.toNat := rfl
  have hb' : b.toBitVec.toNat = b.toNat := rfl
  rw [ha', hb']
  by_cases h : b.toNat ≤ a.toNat
  · simp only [h, ite_true]
    by_cases hb0 : b.toNat = 0
    · rw [hb0]; omega
    · omega
  · simp only [h, ite_false]; omega

private theorem ct_lt_u64_spec (a b : UInt64) :
    ct_lt_u64 a b = if a.toNat < b.toNat then 1 else 0 := by
  unfold ct_lt_u64
  simp only [Id.run, pure, Pure.pure]
  rw [u64_shr63_and1]
  have hget : (((~~~a) &&& b) ||| (((~~~a) ^^^ b) &&& (a - b))).toBitVec.getLsbD 63 =
      ((!(a.toBitVec.getLsbD 63) && b.toBitVec.getLsbD 63) ||
       ((xor (!(a.toBitVec.getLsbD 63)) (b.toBitVec.getLsbD 63)) && (a - b).toBitVec.getLsbD 63)) := by
    simp [UInt64.toBitVec_or, UInt64.toBitVec_and, UInt64.toBitVec_xor, UInt64.toBitVec_not]
  rw [hget, u64_msb_iff a, u64_msb_iff b, u64_msb_iff (a - b)]
  have ha : a.toNat < 2 ^ 64 := a.toBitVec.isLt
  have hb : b.toNat < 2 ^ 64 := b.toBitVec.isLt
  have hsub := u64_sub_toNat_cases a b
  by_cases h1 : 2 ^ 63 ≤ a.toNat <;> by_cases h2 : 2 ^ 63 ≤ b.toNat <;> by_cases hab : a.toNat < b.toNat
  · have hns : ¬ (b.toNat ≤ a.toNat) := by omega
    rw [hsub]; simp only [hns, ite_false]
    have hge : 2 ^ 63 ≤ a.toNat + 2 ^ 64 - b.toNat := by omega
    simp [h1, h2, hab, hge]
  · have hs : b.toNat ≤ a.toNat := by omega
    rw [hsub]; simp only [hs, ite_true]
    have hlt : ¬ (2 ^ 63 ≤ a.toNat - b.toNat) := by omega
    simp [h1, h2, hab, hlt]
  · omega
  · simp [h1, h2, hab]
  · simp [h1, h2, hab]
  · omega
  · have hns : ¬ (b.toNat ≤ a.toNat) := by omega
    rw [hsub]; simp only [hns, ite_false]
    have hge : 2 ^ 63 ≤ a.toNat + 2 ^ 64 - b.toNat := by omega
    simp [h1, h2, hab, hge]
  · have hs : b.toNat ≤ a.toNat := by omega
    rw [hsub]; simp only [hs, ite_true]
    have hlt : ¬ (2 ^ 63 ≤ a.toNat - b.toNat) := by omega
    simp [h1, h2, hab, hlt]

private theorem add_sat_u64_toNat (a b : UInt64) :
    (add_sat_u64 a b).toNat = min (a.toNat + b.toNat) (2 ^ 64 - 1) := by
  unfold add_sat_u64 sat_mask_u64
  simp only [Id.run, pure, Pure.pure]
  have ha : a.toNat < 2 ^ 64 := a.toBitVec.isLt
  have hb : b.toNat < 2 ^ 64 := b.toBitVec.isLt
  rw [ct_lt_u64_spec]
  by_cases hovf : a.toNat + b.toNat ≥ 2 ^ 64
  · have hsum : (a + b).toNat = a.toNat + b.toNat - 2 ^ 64 := by
      rw [UInt64.toNat_add]; omega
    have hlt : (a + b).toNat < a.toNat := by omega
    simp only [hlt, ite_true]
    have hm : ((0 : UInt64) - ((1 : UInt64) &&& 1)) = 0xFFFFFFFFFFFFFFFF := rfl
    rw [hm]
    have hor : ((a + b) ||| 0xFFFFFFFFFFFFFFFF) = 0xFFFFFFFFFFFFFFFF := by
      apply UInt64.eq_of_toBitVec_eq; rw [UInt64.toBitVec_or]; exact BitVec.or_allOnes
    rw [hor]
    change 2 ^ 64 - 1 = min (a.toNat + b.toNat) (2 ^ 64 - 1); omega
  · have hsum : (a + b).toNat = a.toNat + b.toNat := by
      rw [UInt64.toNat_add]; omega
    have hlt : ¬((a + b).toNat < a.toNat) := by omega
    simp only [hlt, ite_false]
    have hm : ((0 : UInt64) - ((0 : UInt64) &&& 1)) = 0 := rfl
    rw [hm, UInt64.or_zero, hsum]; omega

private theorem sub_sat_u64_toNat (a b : UInt64) :
    (sub_sat_u64 a b).toNat = a.toNat - b.toNat := by
  unfold sub_sat_u64 sat_mask_u64
  simp only [Id.run, pure, Pure.pure]
  have ha : a.toNat < 2 ^ 64 := a.toBitVec.isLt
  have hb : b.toNat < 2 ^ 64 := b.toBitVec.isLt
  rw [ct_lt_u64_spec]
  by_cases hlt : a.toNat < b.toNat
  · simp only [hlt, ite_true]
    have hm : ~~~((0 : UInt64) - ((1 : UInt64) &&& 1)) = 0 := rfl
    rw [hm, UInt64.and_zero]
    change 0 = a.toNat - b.toNat; omega
  · simp only [hlt, ite_false]
    have hm : ~~~((0 : UInt64) - ((0 : UInt64) &&& 1)) = 0xFFFFFFFFFFFFFFFF := rfl
    rw [hm]
    have hand : ((a - b) &&& 0xFFFFFFFFFFFFFFFF) = a - b := by
      apply UInt64.eq_of_toBitVec_eq; rw [UInt64.toBitVec_and]; exact BitVec.and_allOnes
    rw [hand]
    change (a.toBitVec - b.toBitVec).toNat = a.toNat - b.toNat
    rw [BitVec.toNat_sub]
    have hta : a.toBitVec.toNat = a.toNat := rfl
    have htb : b.toBitVec.toNat = b.toNat := rfl
    rw [hta, htb]; omega

theorem ep_stream_is_tx_stopped_iff (tx : QuicEpStreamTx) :
    ep_stream_is_tx_stopped tx = true ↔
      tx.tx_reset_queued = true ∨ tx.tx_reset_sent = true ∨ tx.tx_reset_acked = true := by
  unfold ep_stream_is_tx_stopped
  simp [Id.run, pure, Pure.pure, or_assoc]

theorem ep_is_rx_slot_aborted_iff (rx : QuicEpStreamRx) :
    ep_is_rx_slot_aborted rx = true ↔
      rx.rx_reset_received = true ∨ rx.rx_stop_queued = true ∨
      rx.rx_stop_sent = true ∨ rx.rx_stop_acked = true := by
  unfold ep_is_rx_slot_aborted
  simp [Id.run, pure, Pure.pure, or_assoc]

theorem ep_is_rx_stream_aborted_iff (qs : QuicStream) (rx : QuicEpStreamRx) :
    ep_is_rx_stream_aborted qs rx = true ↔
      qs.stop_sending_sent = true ∨ ep_is_rx_slot_aborted rx = true := by
  unfold ep_is_rx_stream_aborted
  simp [Id.run, pure, Pure.pure]

theorem ep_calc_peer_stream_limit_spec (tbl : QuicStreamTable) :
    ep_calc_peer_stream_limit tbl true =
      (if tbl.has_remote_max_streams_bidi then tbl.remote_max_streams_bidi else 0) ∧
    ep_calc_peer_stream_limit tbl false =
      (if tbl.has_remote_max_streams_uni then tbl.remote_max_streams_uni else 0) := by
  unfold ep_calc_peer_stream_limit
  simp [Id.run, pure, Pure.pure]

theorem ep_poll_rx_readable_signal_edge_triggered (rx : QuicEpStreamRx) :
    let (_, rx1) := ep_poll_rx_readable_signal rx
    (ep_poll_rx_readable_signal rx1).1 = false := by
  unfold ep_poll_rx_readable_signal
  simp only [Id.run, pure, Pure.pure]
  by_cases hc :
      !(((decide (rx.rx_contiguous_end > rx.rx_base_offset) ||
         ((rx.rx_fin_received && !rx.rx_fin_delivered) && (rx.rx_contiguous_end == rx.rx_final_size))) &&
        !rx.rx_readable_queued))
  · simp [hc]
  · simp [hc]

theorem ep_is_matching_sibling_chunk_inactive_false (sib ref_ch : QuicSentChunk)
    (hin : sib.active = false) :
    ep_is_matching_sibling_chunk sib ref_ch = false := by
  unfold ep_is_matching_sibling_chunk
  simp [hin, Id.run, pure, Pure.pure]

theorem ep_is_matching_sibling_chunk_refl (ch : QuicSentChunk) (hact : ch.active = true) :
    ep_is_matching_sibling_chunk ch ch = true := by
  unfold ep_is_matching_sibling_chunk
  simp only [Id.run, pure, Pure.pure, hact, beq_self_eq_true, Bool.and_self, Bool.not_true,
    Bool.false_eq_true, ite_false]
  have hle : ch.val ≤ ch.val := UInt64.le_refl _
  have hge : ch.offset ≥ ch.offset := UInt64.le_refl _
  have hadd : add_sat_u64 ch.offset ch.length ≤ add_sat_u64 ch.offset ch.length := UInt64.le_refl _
  split
  · simp
  · split
    · simp
    · cases ch.fin <;> simp

theorem ep_calc_remaining_aa_budget_validated (conn : QuicConnection) (max_b : UInt64)
    (hv : conn.validated_address = true) :
    ep_calc_remaining_aa_budget conn max_b = .ok max_b := by
  unfold ep_calc_remaining_aa_budget
  simp [hv, pure, Except.pure]

theorem ep_calc_remaining_aa_budget_unvalidated_bounds (conn : QuicConnection) (max_b : UInt64)
    (hunv : conn.validated_address = false) :
    ∃ rem, ep_calc_remaining_aa_budget conn max_b = .ok rem ∧
      rem ≤ max_b ∧
      rem.toNat ≤ min (3 * conn.bytes_received.toNat) (2 ^ 64 - 1) - conn.bytes_sent.toNat := by
  unfold ep_calc_remaining_aa_budget calc_amplification_limit
  have hdiv : Hiss.div (0xFFFFFFFFFFFFFFFF : UInt64) 3 = .ok 0x5555555555555555 := by decide
  simp only [hunv, Bool.false_eq_true, ite_false, hdiv, Hiss.bind_ok, pure, Except.pure]
  have hrx : conn.bytes_received.toNat < 2 ^ 64 := conn.bytes_received.toBitVec.isLt
  have hmin_le : ∀ x : UInt64, Hiss.min x max_b ≤ max_b ∧ (Hiss.min x max_b).toNat ≤ x.toNat := by
    intro x; unfold Hiss.min
    by_cases hlt : max_b < x
    · simp only [hlt, ite_true]
      exact ⟨UInt64.le_refl _, Nat.le_of_lt (UInt64.lt_iff_toNat_lt.mp hlt)⟩
    · simp only [hlt, ite_false]
      have hle : x.toNat ≤ max_b.toNat := by
        have := mt UInt64.lt_iff_toNat_lt.mpr hlt; omega
      exact ⟨UInt64.le_iff_toNat_le.mpr hle, Nat.le_refl _⟩
  by_cases hgt : conn.bytes_received > 0x5555555555555555
  · simp only [hgt, ite_true, Hiss.bind_ok]
    have hgt' := UInt64.lt_iff_toNat_lt.mp hgt
    have hc : (0x5555555555555555 : UInt64).toNat = 6148914691236517205 := rfl
    have hm : (0xFFFFFFFFFFFFFFFF : UInt64).toNat = 2 ^ 64 - 1 := rfl
    rw [hc] at hgt'
    have hsub := sub_sat_u64_toNat 0xFFFFFFFFFFFFFFFF conn.bytes_sent
    rw [hm] at hsub
    have hmb := hmin_le (sub_sat_u64 0xFFFFFFFFFFFFFFFF conn.bytes_sent)
    refine ⟨Hiss.min (sub_sat_u64 0xFFFFFFFFFFFFFFFF conn.bytes_sent) max_b, rfl, hmb.1, ?_⟩
    have := hmb.2; omega
  · simp only [hgt, ite_false, Hiss.bind_ok]
    have hnot := mt UInt64.lt_iff_toNat_lt.mpr hgt
    have hc : (0x5555555555555555 : UInt64).toNat = 6148914691236517205 := rfl
    rw [hc] at hnot
    have hmul : (conn.bytes_received * 3).toNat = 3 * conn.bytes_received.toNat := by
      rw [UInt64.toNat_mul]; have h3 : (3 : UInt64).toNat = 3 := rfl; rw [h3]; omega
    have hsub := sub_sat_u64_toNat (conn.bytes_received * 3) conn.bytes_sent
    rw [hmul] at hsub
    have hmb := hmin_le (sub_sat_u64 (conn.bytes_received * 3) conn.bytes_sent)
    refine ⟨Hiss.min (sub_sat_u64 (conn.bytes_received * 3) conn.bytes_sent) max_b, rfl, hmb.1, ?_⟩
    have := hmb.2; omega

private theorem pn_len_choose_bounds (u : UInt64) :
    ∃ n : UInt8,
      (if u < 128 then (pure 1 : Hiss.Res UInt8)
       else if u < 32768 then pure 2
       else if u < 8388608 then pure 3
       else pure 4) = .ok n ∧ 1 ≤ n ∧ n ≤ 4 := by
  by_cases h1 : u < 128
  · exact ⟨1, by simp [h1, pure, Except.pure], by decide, by decide⟩
  · by_cases h2 : u < 32768
    · exact ⟨2, by simp [h1, h2, pure, Except.pure], by decide, by decide⟩
    · by_cases h3 : u < 8388608
      · exact ⟨3, by simp [h1, h2, h3, pure, Except.pure], by decide, by decide⟩
      · exact ⟨4, by simp [h1, h2, h3, pure, Except.pure], by decide, by decide⟩

theorem ep_calc_pn_len_in_range_initial_or_hs (conn : QuicConnection) (space_id : PnSpaceId)
    (pn path_id : UInt64)
    (hsp : space_id = PnSpaceId.Initial ∨ space_id = PnSpaceId.Handshake ∨ path_id = 0) :
    ∃ n, ep_calc_pn_len conn space_id pn path_id = .ok n ∧ 1 ≤ n ∧ n ≤ 4 := by
  unfold ep_calc_pn_len
  rcases hsp with rfl | rfl | rfl
  · simp only [beq_self_eq_true, ite_true]; exact pn_len_choose_bounds _
  · simp only [show (PnSpaceId.Handshake == PnSpaceId.Initial) = false from rfl,
      Bool.false_eq_true, ite_false, beq_self_eq_true, ite_true]
    exact pn_len_choose_bounds _
  · have h0 : ¬((0 : UInt64) > 0) := by decide
    cases space_id
    · simp only [beq_self_eq_true, ite_true]; exact pn_len_choose_bounds _
    · simp only [show (PnSpaceId.Handshake == PnSpaceId.Initial) = false from rfl,
        Bool.false_eq_true, ite_false, beq_self_eq_true, ite_true]
      exact pn_len_choose_bounds _
    · simp only [show (PnSpaceId.ApplicationData == PnSpaceId.Initial) = false from rfl,
        show (PnSpaceId.ApplicationData == PnSpaceId.Handshake) = false from rfl,
        Bool.false_eq_true, ite_false, h0]
      exact pn_len_choose_bounds _

theorem ep_calc_idle_deadline_ns_disabled_when_zero (conn : QuicConnection)
    (idle_ms last_ns : UInt64) (h0 : idle_ms = 0 ∨ last_ns = 0) :
    ep_calc_idle_deadline_ns conn idle_ms last_ns = 0 := by
  unfold ep_calc_idle_deadline_ns
  have h0ng : ¬((0 : UInt64) > 0) := by decide
  rcases h0 with rfl | rfl <;> simp [h0ng, Id.run, pure, Pure.pure]

theorem ep_calc_idle_deadline_ns_monotonic (conn : QuicConnection)
    (idle_ms last_ns : UInt64) (hi : idle_ms > 0) (hl : last_ns > 0) :
    last_ns ≤ ep_calc_idle_deadline_ns conn idle_ms last_ns := by
  unfold ep_calc_idle_deadline_ns
  simp only [Id.run, pure, Pure.pure, hi, hl, decide_true, Bool.and_self, Bool.not_true,
    Bool.false_eq_true, ite_false]
  rw [UInt64.le_iff_toNat_le, add_sat_u64_toNat]
  have hlt : last_ns.toNat < 2 ^ 64 := last_ns.toBitVec.isLt
  omega

theorem ep_calc_crypto_chunk_aa_need_lower_bound (conn : QuicConnection) (space_id : PnSpaceId)
    (chunk_len : UInt64) :
    min (35 + chunk_len.toNat) (2 ^ 64 - 1) ≤
      (ep_calc_crypto_chunk_aa_need conn space_id chunk_len).toNat := by
  unfold ep_calc_crypto_chunk_aa_need
  simp only [Id.run, pure, Pure.pure, add_sat_u64_toNat]
  have h8 : (8 : UInt64).toNat = 8 := rfl
  rw [h8]
  cases space_id
  · have h28 : (28 : UInt64).toNat = 28 := rfl
    simp only [beq_self_eq_true, ite_true, h28]; omega
  · have h27 : (27 : UInt64).toNat = 27 := rfl
    simp only [show (PnSpaceId.Handshake == PnSpaceId.Initial) = false from rfl, Bool.false_eq_true,
      ite_false, h27]; omega
  · have h27 : (27 : UInt64).toNat = 27 := rfl
    simp only [show (PnSpaceId.ApplicationData == PnSpaceId.Initial) = false from rfl,
      Bool.false_eq_true, ite_false, h27]; omega

end WingProofs.QuicEndpointCoreProps
