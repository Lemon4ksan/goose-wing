-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

-- Pure-kernel formal proofs over `WingProofs.Gen.QuicStream`
-- (translated from goose-wing/quic/stream.goose, RFC 9000 §2.1, §3, §4.5).
import WingProofs.Gen.QuicStream

namespace WingProofs.QuicStreamProps

open Hiss
open WingProofs.Gen.QuicStream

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
  rw [shr_u64_nat_eq]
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
  · simp only [h, ite_false]
    omega

private theorem ct_lt_u64_spec (a b : UInt64) :
    ct_lt_u64 a b = if a < b then 1 else 0 := by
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
  simp only [UInt64.lt_iff_toNat_lt]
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

private theorem ct_max_u64_spec (a b : UInt64) :
    ct_max_u64 a b = if b < a then a else b := by
  unfold ct_max_u64 ct_mask_u64 ct_select_u64
  simp only [ct_lt_u64_spec, id, Id.run, pure, Pure.pure]
  have hand0 : ∀ x : UInt64, x &&& 0 = 0 := fun x => by
    apply UInt64.eq_of_toBitVec_eq; exact BitVec.and_zero
  have hand1 : ∀ x : UInt64, x &&& 0xFFFFFFFFFFFFFFFF = x := fun x => by
    apply UInt64.eq_of_toBitVec_eq
    change x.toBitVec &&& BitVec.allOnes 64 = x.toBitVec
    exact BitVec.and_allOnes
  have hor0l : ∀ x : UInt64, 0 ||| x = x := fun x => by
    apply UInt64.eq_of_toBitVec_eq; exact BitVec.zero_or
  have hor0r : ∀ x : UInt64, x ||| 0 = x := fun x => by
    apply UInt64.eq_of_toBitVec_eq; exact BitVec.or_zero
  by_cases h : b < a
  · simp only [h, ite_true]
    have h1 : (0 - ((1 : UInt64) &&& 1)) = 0xFFFFFFFFFFFFFFFF := by decide
    have h2 : ~~~(0xFFFFFFFFFFFFFFFF : UInt64) = 0 := by decide
    rw [h1, h2, hand0, hand1, hor0l]
  · simp only [h, ite_false]
    have h1 : (0 - ((0 : UInt64) &&& 1)) = 0 := by decide
    have h2 : ~~~(0 : UInt64) = 0xFFFFFFFFFFFFFFFF := by decide
    rw [h1, h2, hand0, hand1, hor0r]

private theorem ct_max_u64_ge_left (a b : UInt64) : a ≤ ct_max_u64 a b := by
  rw [ct_max_u64_spec]
  split
  · exact UInt64.le_refl _
  · rename_i hge
    rw [UInt64.le_iff_toNat_le]
    exact Classical.byContradiction fun hlt => hge (UInt64.lt_iff_toNat_lt.mpr (by omega))

theorem stream_can_send_recv_duality (id : UInt64) :
    quic_stream_can_send id QuicRole.Client = quic_stream_can_recv id QuicRole.Server ∧
    quic_stream_can_send id QuicRole.Server = quic_stream_can_recv id QuicRole.Client := by
  unfold quic_stream_can_send quic_stream_can_recv
  simp only [Id.run, pure, Pure.pure]
  have hmod : (id &&& 0x03).toNat < 4 := by
    rw [UInt64.toNat_and, show (0x03 : UInt64).toNat = 3 by decide]
    have hle : id.toNat &&& 3 ≤ 3 := by
      have := Nat.and_le_right (n := id.toNat) (m := 3); omega
    omega
  have hcases : (id &&& 0x03) = 0 ∨ (id &&& 0x03) = 1 ∨ (id &&& 0x03) = 2 ∨ (id &&& 0x03) = 3 := by
    have hval : (id &&& 0x03) = UInt64.ofNat (id &&& 0x03).toNat := by simp
    rw [hval]
    match h : (id &&& 0x03).toNat, hmod with
    | 0, _ => left; rfl
    | 1, _ => right; left; rfl
    | 2, _ => right; right; left; rfl
    | 3, _ => right; right; right; rfl
  rcases hcases with h | h | h | h <;> simp [h]

theorem stream_bidi_both_directions (id : UInt64) (role : QuicRole)
    (hbidi : (id &&& 0x03) ≤ 1) :
    quic_stream_can_send id role = true ∧ quic_stream_can_recv id role = true := by
  unfold quic_stream_can_send quic_stream_can_recv
  simp [hbidi]

theorem on_send_data_rejects_closed_states (s : QuicStream) (off len : UInt64) (fin : Bool)
    (hnot : s.send_state ≠ QuicSendState.Ready ∧ s.send_state ≠ QuicSendState.Send) :
    on_send_data s off len fin = (QUIC_ERR_STREAM_STATE, false, s) := by
  unfold on_send_data
  cases hs : s.send_state <;> simp_all

theorem on_send_data_bytes_sent_monotone (s : QuicStream) (off len : UInt64) (fin : Bool) :
    s.bytes_sent ≤ (on_send_data s off len fin).2.2.bytes_sent := by
  unfold on_send_data
  simp only [Id.run, pure, Pure.pure]
  split
  · exact UInt64.le_refl _
  · split
    · exact UInt64.le_refl _
    · split
      · exact UInt64.le_refl _
      · split
        · split
          · exact UInt64.le_refl _
          · split
            · split
              · exact UInt64.le_refl _
              · exact ct_max_u64_ge_left _ _
            · exact ct_max_u64_ge_left _ _
        · split <;> exact ct_max_u64_ge_left _ _

theorem on_send_data_fin_transitions_to_data_sent (s : QuicStream) (off len : UInt64)
    (hok : (on_send_data s off len true).2.1 = true) :
    let (err, _, s') := on_send_data s off len true
    err = QUIC_ERR_NO_ERROR ∧
    s'.send_state = QuicSendState.DataSent ∧
    s'.has_send_final_size = true ∧
    s'.send_final_size = off + len ∧
    s'.bytes_sent = off + len := by
  unfold on_send_data at hok ⊢
  simp only [ite_true, Id.run, pure, Pure.pure] at hok ⊢
  split at hok
  · simp at hok
  · split at hok
    · simp at hok
    · split at hok
      · simp at hok
      · split at hok
        · simp at hok
        · rename_i hst hval hlim hge
          have hle : s.bytes_sent ≤ off + len := by simpa using hge
          have hmax : ct_max_u64 s.bytes_sent (off + len) = off + len := by
            rw [ct_max_u64_spec]
            by_cases hlt : off + len < s.bytes_sent
            · exfalso
              exact Nat.not_lt.mpr (UInt64.le_iff_toNat_le.mp hle) (UInt64.lt_iff_toNat_lt.mp hlt)
            · simp [hlt]
          split at hok
          · split at hok
            · simp at hok
            · rename_i hfs heq
              simp only [hst, hval, hlim, hge, hfs, heq, ite_true]
              exact ⟨rfl, rfl, rfl, rfl, hmax⟩
          · rename_i hnfs
            simp only [hst, hval, hlim, hge, hnfs]
            exact ⟨rfl, rfl, rfl, rfl, hmax⟩

theorem on_send_reset_final_size_immutable (s : QuicStream) (err_code fs : UInt64)
    (hact : s.send_state = QuicSendState.Ready ∨ s.send_state = QuicSendState.Send ∨
            s.send_state = QuicSendState.DataSent)
    (hhas : s.has_send_final_size = true) (hne : s.send_final_size ≠ fs) :
    (on_send_reset s err_code fs).2.1 = false ∧
    (on_send_reset s err_code fs).1 = QUIC_ERR_FINAL_SIZE ∧
    (on_send_reset s err_code fs).2.2 = s := by
  unfold on_send_reset
  have hok_st : (((s.send_state == QuicSendState.Ready) || (s.send_state == QuicSendState.Send)) ||
      (s.send_state == QuicSendState.DataSent)) = true := by
    rcases hact with h | h | h <;> simp [h]
  simp only [hok_st, Bool.not_true, Bool.false_eq_true, ite_false, Id.run, pure, Pure.pure]
  split
  · exact ⟨rfl, rfl, rfl⟩
  · split
    · exact ⟨rfl, rfl, rfl⟩
    · simp [hne]

theorem on_send_ack_closes_sent_states (s : QuicStream) :
    (s.send_state = QuicSendState.DataSent →
      let (ok, s') := on_send_ack s true
      ok = true ∧ is_send_closed s' = true) ∧
    (s.send_state = QuicSendState.ResetSent →
      ∀ b, let (ok, s') := on_send_ack s b
      ok = true ∧ is_send_closed s' = true) ∧
    (is_send_closed s = true →
      ∀ b, on_send_ack s b = (false, s)) := by
  refine ⟨?_, ?_, ?_⟩
  · intro h; unfold on_send_ack is_send_closed; simp [h]
  · intro h b; unfold on_send_ack is_send_closed; simp [h]
  · intro h b
    unfold is_send_closed at h
    unfold on_send_ack
    cases hs : s.send_state <;> simp_all

theorem check_recv_stream_frame_exceeds_final_size (s : QuicStream) (off len end_off : UInt64) (fin : Bool)
    (hhas : s.has_recv_final_size = true) (hgt : end_off > s.recv_final_size) :
    check_recv_stream_frame s off len end_off fin = (QUIC_ERR_FINAL_SIZE, -1) := by
  unfold check_recv_stream_frame
  have hle : ¬ (end_off ≤ s.recv_final_size) := fun h =>
    Nat.not_lt.mpr (UInt64.le_iff_toNat_le.mp h) (UInt64.lt_iff_toNat_lt.mp hgt)
  simp [hhas, hle]

theorem check_recv_stream_frame_fin_mismatch (s : QuicStream) (off len end_off : UInt64)
    (hhas : s.has_recv_final_size = true) (hne : end_off ≠ s.recv_final_size) :
    check_recv_stream_frame s off len end_off true = (QUIC_ERR_FINAL_SIZE, -1) := by
  unfold check_recv_stream_frame
  simp only [hhas, ite_true, Bool.not_true, Bool.false_or, Id.run, pure, Pure.pure]
  split
  · rfl
  · simp [hne]

theorem on_recv_reset_bounds (s : QuicStream) (err_code fs : UInt64) :
    (fs > QUIC_VARINT_MAX → on_recv_reset s err_code fs = (QUIC_ERR_FINAL_SIZE, false, s)) ∧
    (fs ≤ QUIC_VARINT_MAX → fs > s.recv_max_data →
      on_recv_reset s err_code fs = (QUIC_ERR_FLOW_CONTROL, false, s)) := by
  refine ⟨?_, ?_⟩
  · intro hgt
    unfold on_recv_reset
    have hle : ¬ (fs ≤ QUIC_VARINT_MAX) := fun h =>
      Nat.not_lt.mpr (UInt64.le_iff_toNat_le.mp h) (UInt64.lt_iff_toNat_lt.mp hgt)
    simp [hle]
  · intro hvar hgt
    unfold on_recv_reset
    have hle : ¬ (fs ≤ s.recv_max_data) := fun h =>
      Nat.not_lt.mpr (UInt64.le_iff_toNat_le.mp h) (UInt64.lt_iff_toNat_lt.mp hgt)
    simp [hvar, hle]

theorem on_recv_stop_sending_rejects_unsendable (s : QuicStream) (err_code : UInt64) (role : QuicRole)
    (hno : quic_stream_can_send s.stream_id role = false) :
    on_recv_stop_sending s err_code role = (QUIC_ERR_STREAM_STATE, false, s) := by
  unfold on_recv_stop_sending
  simp [hno]

theorem on_recv_stop_sending_resets_active_sender (s : QuicStream) (err_code : UInt64) (role : QuicRole)
    (hcan : quic_stream_can_send s.stream_id role = true)
    (hact : s.send_state = QuicSendState.Ready ∨ s.send_state = QuicSendState.Send ∨
            s.send_state = QuicSendState.DataSent) :
    let (err, ok, s') := on_recv_stop_sending s err_code role
    err = QUIC_ERR_NO_ERROR ∧ ok = true ∧ s'.stop_sending_recv = true ∧
    s'.send_state = QuicSendState.ResetSent ∧ s'.has_send_final_size = true ∧
    s'.send_final_size = s.bytes_sent := by
  unfold on_recv_stop_sending
  rcases hact with h | h | h <;> simp [hcan, h]

theorem on_app_read_overflow_and_bounds_safe (s : QuicStream) (bytes : UInt64) :
    s.recv_consumed ≤ (on_app_read s bytes).2.recv_consumed ∧
    (s.recv_consumed ≤ s.contiguous_recv_bytes →
      (on_app_read s bytes).2.recv_consumed ≤ s.contiguous_recv_bytes) := by
  unfold on_app_read
  simp only [Id.run, pure, Pure.pure]
  by_cases h1 : (0xFFFFFFFFFFFFFFFF - s.recv_consumed) ≥ bytes
  · by_cases h2 : (s.recv_consumed + bytes) ≤ s.contiguous_recv_bytes
    · simp only [h1, h2, decide_true, Bool.not_true, Bool.false_eq_true, ite_false]
      have hno_wrap : s.recv_consumed.toNat + bytes.toNat < 2 ^ 64 := by
        have h1' := UInt64.le_iff_toNat_le.mp h1
        have hsub : (0xFFFFFFFFFFFFFFFF - s.recv_consumed).toNat = 2 ^ 64 - 1 - s.recv_consumed.toNat := by
          have hs := u64_sub_toNat_cases 0xFFFFFFFFFFFFFFFF s.recv_consumed
          have hff : (0xFFFFFFFFFFFFFFFF : UInt64).toNat = 2 ^ 64 - 1 := by decide
          have hlt : s.recv_consumed.toNat < 2 ^ 64 := s.recv_consumed.toBitVec.isLt
          rw [hs, hff]
          have hle : s.recv_consumed.toNat ≤ 2 ^ 64 - 1 := by omega
          simp only [hle, ite_true]
        have hblt : bytes.toNat < 2 ^ 64 := bytes.toBitVec.isLt
        have hslt : s.recv_consumed.toNat < 2 ^ 64 := s.recv_consumed.toBitVec.isLt
        omega
      have hle : s.recv_consumed ≤ s.recv_consumed + bytes := by
        rw [UInt64.le_iff_toNat_le]
        have hadd : (s.recv_consumed + bytes).toNat = (s.recv_consumed.toNat + bytes.toNat) % 2 ^ 64 :=
          UInt64.toNat_add _ _
        rw [hadd, Nat.mod_eq_of_lt hno_wrap]
        omega
      split
      · exact ⟨hle, fun _ => h2⟩
      · exact ⟨hle, fun _ => h2⟩
    · simp only [h1, h2, decide_true, decide_false, Bool.not_true, Bool.not_false,
        Bool.false_eq_true, ite_true, ite_false]
      exact ⟨UInt64.le_refl _, id⟩
  · simp only [h1, decide_false, Bool.not_false, ite_true]
    exact ⟨UInt64.le_refl _, id⟩

theorem is_terminal_bidi_iff (s : QuicStream) (role : QuicRole)
    (hbidi : (s.stream_id &&& 0x03) ≤ 1) :
    is_terminal s role = (is_send_closed s && is_recv_closed s) := by
  unfold is_terminal
  have ⟨htx, hrx⟩ := stream_bidi_both_directions s.stream_id role hbidi
  cases hsc : is_send_closed s <;> cases hrc : is_recv_closed s <;> simp [htx, hrx]

end WingProofs.QuicStreamProps
