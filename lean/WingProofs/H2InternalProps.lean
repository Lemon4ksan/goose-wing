-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

import Hiss
import WingProofs.Gen.H2Internal

namespace WingProofs.H2InternalProps

open WingProofs.Gen.H2Internal

theorem should_keep_idle_priority_drops_opened (item : IdleStreamPriority) :
    should_keep_idle_priority item item.stream_id = false := by
  unfold should_keep_idle_priority
  simp [Id.run, pure, Pure.pure]

theorem should_keep_idle_priority_evicts_older_client_streams (item : IdleStreamPriority)
    (opened_id : UInt32)
    (hodd_o : (opened_id &&& 1) = 1) (hodd_i : (item.stream_id &&& 1) = 1)
    (hle : item.stream_id ≤ opened_id) :
    should_keep_idle_priority item opened_id = false := by
  unfold should_keep_idle_priority
  by_cases heq : item.stream_id = opened_id
  · simp [heq, Id.run, pure, Pure.pure]
  · have hnotgt : ¬(item.stream_id > opened_id) := by
      rw [gt_iff_lt, UInt32.lt_iff_toNat_lt]
      have := UInt32.le_iff_toNat_le.mp hle; omega
    simp [beq_false_of_ne heq, hodd_o, hodd_i, hnotgt, Id.run, pure, Pure.pure]

theorem should_keep_idle_priority_keeps_newer_client_stream (item : IdleStreamPriority)
    (opened_id : UInt32) (hgt : item.stream_id > opened_id) :
    should_keep_idle_priority item opened_id = true := by
  unfold should_keep_idle_priority
  have hne : item.stream_id ≠ opened_id := by
    intro heq; rw [heq] at hgt
    exact Nat.lt_irrefl _ (UInt32.lt_iff_toNat_lt.mp hgt)
  simp [beq_false_of_ne hne, hgt, Id.run, pure, Pure.pure]

theorem is_empty_frame_payload_end_stream_never_empty (hdr : FrameHeader)
    (hes : (hdr.flags &&& H2_FLAG_END_STREAM) ≠ 0) :
    is_empty_frame_payload hdr = false := by
  unfold is_empty_frame_payload
  have hb : ((hdr.flags &&& H2_FLAG_END_STREAM) == 0) = false := beq_false_of_ne hes
  by_cases h1 : hdr.frame_type = H2_FRAME_DATA
  · simp [h1, hb, Id.run, pure, Pure.pure]
  · by_cases h2 : hdr.frame_type = H2_FRAME_HEADERS
    · simp [h2, hb, Id.run, pure, Pure.pure]
    · simp [beq_false_of_ne h1, beq_false_of_ne h2, Id.run, pure, Pure.pure]

theorem is_empty_frame_payload_headers_end_headers_never_empty (hdr : FrameHeader)
    (hft : hdr.frame_type = H2_FRAME_HEADERS)
    (heh : (hdr.flags &&& H2_FLAG_END_HEADERS) ≠ 0) :
    is_empty_frame_payload hdr = false := by
  unfold is_empty_frame_payload
  have hb : ((hdr.flags &&& H2_FLAG_END_HEADERS) == 0) = false := beq_false_of_ne heh
  simp [hft, hb, H2_FRAME_HEADERS, H2_FRAME_DATA, Id.run, pure, Pure.pure]

theorem calc_headers_hpack_len_le_length (hdr : FrameHeader) :
    calc_headers_hpack_len hdr ≤ hdr.length := by
  unfold calc_headers_hpack_len
  simp only [Id.run, pure, Pure.pure]
  have hsub : ∀ a b : UInt32, b ≤ a → (a - b).toNat = a.toNat - b.toNat := by
    intro a b hle
    have ha : a.toNat < 2 ^ 32 := a.toBitVec.isLt
    have hb : b.toNat < 2 ^ 32 := b.toBitVec.isLt
    have hle' := UInt32.le_iff_toNat_le.mp hle
    change (a.toBitVec - b.toBitVec).toNat = _
    rw [BitVec.toNat_sub]
    have hta : a.toBitVec.toNat = a.toNat := rfl
    have htb : b.toBitVec.toNat = b.toNat := rfl
    rw [hta, htb]; omega
  rw [UInt32.le_iff_toNat_le]
  cases h1 : (((hdr.flags &&& H2_FLAG_PADDED) != 0) && (hdr.length > 0))
  · simp only [Bool.false_eq_true, ite_false]
    cases h2 : (((hdr.flags &&& H2_FLAG_PRIORITY) != 0) && (hdr.length >= 5))
    · simp only [Bool.false_eq_true, ite_false]; omega
    · simp only [ite_true]
      simp only [Bool.and_eq_true, decide_eq_true_eq] at h2
      rw [hsub hdr.length 5 h2.2]; omega
  · simp only [ite_true]
    simp only [Bool.and_eq_true, decide_eq_true_eq] at h1
    have hge1 : (1 : UInt32) ≤ hdr.length := by
      rw [UInt32.le_iff_toNat_le]
      have := UInt32.lt_iff_toNat_lt.mp h1.2
      have h0 : (0 : UInt32).toNat = 0 := rfl
      have h1v : (1 : UInt32).toNat = 1 := rfl
      rw [h0] at this; rw [h1v]; omega
    have hs1 := hsub hdr.length 1 hge1
    cases h2 : (((hdr.flags &&& H2_FLAG_PRIORITY) != 0) && ((hdr.length - 1) >= 5))
    · simp only [Bool.false_eq_true, ite_false]; omega
    · simp only [ite_true]
      simp only [Bool.and_eq_true, decide_eq_true_eq] at h2
      rw [hsub (hdr.length - 1) 5 h2.2, hs1]; omega

theorem calc_push_promise_hpack_len_le_length (hdr : FrameHeader) :
    calc_push_promise_hpack_len hdr ≤ hdr.length := by
  unfold calc_push_promise_hpack_len
  simp only [Id.run, pure, Pure.pure]
  have hsub : ∀ a b : UInt32, b ≤ a → (a - b).toNat = a.toNat - b.toNat := by
    intro a b hle
    have ha : a.toNat < 2 ^ 32 := a.toBitVec.isLt
    have hb : b.toNat < 2 ^ 32 := b.toBitVec.isLt
    have hle' := UInt32.le_iff_toNat_le.mp hle
    change (a.toBitVec - b.toBitVec).toNat = _
    rw [BitVec.toNat_sub]
    have hta : a.toBitVec.toNat = a.toNat := rfl
    have htb : b.toBitVec.toNat = b.toNat := rfl
    rw [hta, htb]; omega
  rw [UInt32.le_iff_toNat_le]
  by_cases h4 : hdr.length ≥ 4
  · simp only [h4, ite_true]
    have hs4 := hsub hdr.length 4 h4
    cases h1 : (((hdr.flags &&& H2_FLAG_PADDED) != 0) && ((hdr.length - 4) > 0))
    · simp only [Bool.false_eq_true, ite_false]; omega
    · simp only [ite_true]
      simp only [Bool.and_eq_true, decide_eq_true_eq] at h1
      have hge1 : (1 : UInt32) ≤ hdr.length - 4 := by
        rw [UInt32.le_iff_toNat_le]
        have := UInt32.lt_iff_toNat_lt.mp h1.2
        have h0 : (0 : UInt32).toNat = 0 := rfl
        have h1v : (1 : UInt32).toNat = 1 := rfl
        rw [h0] at this; rw [h1v]; omega
      rw [hsub (hdr.length - 4) 1 hge1, hs4]; omega
  · simp only [h4, ite_false]
    have h0 : ¬((0 : UInt32) > 0) := by decide
    simp only [h0, decide_false, Bool.and_false, Bool.false_eq_true, ite_false]
    change 0 ≤ hdr.length.toNat; omega

theorem ctz_urgency_mask_range (mask : UInt8) :
    ctz_urgency_mask mask ≤ 7 := by
  unfold ctz_urgency_mask
  simp only [Id.run, pure, Pure.pure]
  repeat (first | decide | split)

theorem ctz_urgency_mask_exact_min_set_bit (mask : UInt8) (hne : mask ≠ 0) :
    let u := ctz_urgency_mask mask
    (mask &&& (1 <<< u)) ≠ 0 ∧ ∀ k : UInt8, k < u → (mask &&& (1 <<< k)) = 0 := by
  have hall : ∀ m : UInt8, m ≠ 0 →
      (m &&& (1 <<< ctz_urgency_mask m)) ≠ 0 ∧
      ∀ k : UInt8, k < ctz_urgency_mask m → (m &&& (1 <<< k)) = 0 := by
    decide
  exact hall mask hne

end WingProofs.H2InternalProps
