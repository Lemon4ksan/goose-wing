-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

-- Pure-kernel formal proofs over `WingProofs.Gen.QuicFrames`
-- (translated from goose-wing/quic/frames_internal.goose, RFC 9000 §19 & draft-ietf-quic-ack-frequency).
import WingProofs.Gen.QuicFrames

namespace WingProofs.QuicFramesProps

open Hiss
open WingProofs.Gen.QuicFrames

#guard quic_valid_offset_len 0 QUIC_VARINT_MAX == true
#guard quic_valid_offset_len QUIC_VARINT_MAX 0 == true
#guard quic_valid_offset_len QUIC_VARINT_MAX 1 == false
#guard quic_valid_offset_len 1 QUIC_VARINT_MAX == false
#guard build_stream_frame_type { fin := false, with_len := false, with_offset := false } == 0x08
#guard build_stream_frame_type { fin := true, with_len := true, with_offset := true } == 0x0F
#guard decode_reset_stream_frame #[4, 0x41, 0x0c, 0x44, 0x00] 0 ==
  .ok ({ stream_id := 4, error_code := 0x10c, final_size := 1024 }, true, 5)
#guard decode_stop_sending_frame #[4, 0x41, 0x0c] 0 ==
  .ok ({ stream_id := 4, error_code := 0x10c }, true, 3)
#guard decode_max_data_frame #[0x50, 0x00] 0 == .ok ({ max_data := 4096 }, true, 2)
#guard decode_max_stream_data_frame #[4, 0x50, 0x00] 0 ==
  .ok ({ stream_id := 4, max_stream_data := 4096 }, true, 3)
#guard decode_retire_conn_id_frame #[2] 0 ==
  .ok ({ frame_type := QuicFrameType.RetireConnectionId, raw_type := 0x19, stream_id := 2 }, true, 1)
#guard demux_ack_frequency_frame #[1, 2, 0x40, 0x64, 3] 0 ==
  .ok ({ frame_type := QuicFrameType.AckFrequency, raw_type := 0xAF, stream_id := 1, length := 2, max_data := 100, offset := 3 }, true, 5)
#guard demux_ack_frequency_frame #[1, 0, 0x40, 0x64, 3] 0 == .ok ({ }, false, 0)

theorem quic_valid_offset_len_iff (offset len : UInt64) :
    quic_valid_offset_len offset len = true ↔ offset.toNat + len.toNat ≤ 2 ^ 62 - 1 := by
  unfold quic_valid_offset_len QUIC_VARINT_MAX
  simp only [Id.run, pure, Pure.pure]
  have hmax : (0x3FFFFFFFFFFFFFFF : UInt64).toNat = 2 ^ 62 - 1 := by decide
  by_cases ho : offset > 0x3FFFFFFFFFFFFFFF
  · simp only [ho, ite_true]
    have hgt := UInt64.lt_iff_toNat_lt.mp ho
    simp only [Bool.false_eq_true, false_iff]; omega
  · simp only [ho, ite_false]
    have ho_le : offset.toNat ≤ 2 ^ 62 - 1 := Classical.byContradiction fun hgt =>
      ho (UInt64.lt_iff_toNat_lt.mpr (by omega))
    by_cases hl : len > 0x3FFFFFFFFFFFFFFF
    · simp only [hl, ite_true]
      have hgt := UInt64.lt_iff_toNat_lt.mp hl
      simp only [Bool.false_eq_true, false_iff]; omega
    · simp only [hl, ite_false]
      have hl_le : len.toNat ≤ 2 ^ 62 - 1 := Classical.byContradiction fun hgt =>
        hl (UInt64.lt_iff_toNat_lt.mpr (by omega))
      have hsub : ((0x3FFFFFFFFFFFFFFF : UInt64) - offset).toNat = 2 ^ 62 - 1 - offset.toNat := by
        change ((BitVec.ofNat 64 0x3FFFFFFFFFFFFFFF) - offset.toBitVec).toNat = _
        rw [BitVec.toNat_sub]
        have hlt : offset.toNat < 2 ^ 64 := offset.toBitVec.isLt
        have hbv : (BitVec.ofNat 64 0x3FFFFFFFFFFFFFFF).toNat = 2 ^ 62 - 1 := by decide
        have hon : offset.toBitVec.toNat = offset.toNat := rfl
        rw [hbv, hon]
        omega
      simp only [decide_eq_true_eq, ge_iff_le, UInt64.le_iff_toNat_le, hsub]
      omega

theorem quic_valid_offset_len_symm (a b : UInt64) :
    quic_valid_offset_len a b = quic_valid_offset_len b a := by
  apply Bool.eq_iff_iff.mpr
  rw [quic_valid_offset_len_iff, quic_valid_offset_len_iff]
  omega

theorem build_stream_frame_type_spec (flags : QuicStreamFlags) :
    let t := build_stream_frame_type flags
    0x08 ≤ t ∧ t ≤ 0x0F ∧
    ((t &&& 0x04) != 0) = flags.with_offset ∧
    ((t &&& 0x02) != 0) = flags.with_len ∧
    ((t &&& 0x01) != 0) = flags.fin := by
  rcases flags with ⟨f, l, o⟩
  cases f <;> cases l <;> cases o <;> decide

theorem build_stream_frame_type_injective (f1 f2 : QuicStreamFlags)
    (h : build_stream_frame_type f1 = build_stream_frame_type f2) : f1 = f2 := by
  rcases f1 with ⟨a1, b1, c1⟩
  rcases f2 with ⟨a2, b2, c2⟩
  cases a1 <;> cases b1 <;> cases c1 <;> cases a2 <;> cases b2 <;> cases c2 <;>
    first | rfl | (exfalso; revert h; decide)

private theorem forall_u8_of_16x16 (P : UInt8 → Bool)
    (h : (List.range 16).all (fun hi =>
      (List.range 16).all (fun lo => P (UInt8.ofNat (hi * 16 + lo)))) = true)
    (b : UInt8) : P b = true := by
  have hlt : b.toNat < 256 := b.toBitVec.isLt
  have hhi : b.toNat / 16 ∈ List.range 16 := List.mem_range.mpr (by omega)
  have hlo : b.toNat % 16 ∈ List.range 16 := List.mem_range.mpr (by omega)
  have h1 := List.all_eq_true.mp h (b.toNat / 16) hhi
  have h2 := List.all_eq_true.mp h1 (b.toNat % 16) hlo
  have heq : UInt8.ofNat (b.toNat / 16 * 16 + b.toNat % 16) = b := by
    apply UInt8.eq_of_toBitVec_eq
    apply BitVec.eq_of_toNat_eq
    change (b.toNat / 16 * 16 + b.toNat % 16) % 256 = b.toNat
    omega
  rwa [heq] at h2

theorem quic_varint_len_cases (b : UInt8) :
    quic_varint_len b = 1 ∨ quic_varint_len b = 2 ∨ quic_varint_len b = 4 ∨ quic_varint_len b = 8 := by
  have h := forall_u8_of_16x16
    (fun x => let l := quic_varint_len x; l == 1 || l == 2 || l == 4 || l == 8)
    (by decide) b
  simp only [Bool.or_eq_true, beq_iff_eq] at h
  rcases h with ((h1 | h2) | h4) | h8
  · exact Or.inl h1
  · exact Or.inr (Or.inl h2)
  · exact Or.inr (Or.inr (Or.inl h4))
  · exact Or.inr (Or.inr (Or.inr h8))

theorem varint_read_2_non_abort (src : Array UInt8) (idx : Int64) (first : UInt8)
    (hsz : src.size < 2 ^ 63) :
    ∃ v, varint_read_2 src idx first = .ok v ∧ v ≤ QUIC_VARINT_MAX := by
  unfold varint_read_2 QUIC_VARINT_MAX
  have hlen : (Hiss.len src).toInt = (src.size : Int) := int64_len_toInt src hsz
  by_cases hout : idx.toInt < 0 ∨ (src.size : Int) < idx.toInt
  · have hc : ((idx < 0) || (idx > Hiss.len src)) = true := by
      rcases hout with h1 | h2
      · have : idx < 0 := Int64.lt_iff_toInt_lt.mpr (by
          have hz : (0 : Int64).toInt = 0 := by decide
          omega)
        simp [this]
      · have : idx > Hiss.len src := Int64.lt_iff_toInt_lt.mpr (by omega)
        simp [this]
    exact ⟨0, by simp [hc, pure, Except.pure], by decide⟩
  · have hc : ((idx < 0) || (idx > Hiss.len src)) = false := by
      have h1 : ¬ (idx < 0) := fun h => by
        have := Int64.lt_iff_toInt_lt.mp h
        have hz : (0 : Int64).toInt = 0 := by decide
        omega
      have h2 : ¬ (idx > Hiss.len src) := fun h => by
        have := Int64.lt_iff_toInt_lt.mp h
        omega
      simp [h1, h2]
    have hsl := Hiss.slice_drop_eq src idx (by omega) (by omega) hsz
    let tail := src.extract idx.toInt.toNat src.size
    have ht_sz : tail.size < 2 ^ 63 := by simp only [tail, Array.size_extract]; omega
    have ht_len : (Hiss.len tail).toInt = (tail.size : Int) := int64_len_toInt tail ht_sz
    by_cases hlt2 : tail.size < 2
    · have h2 : Hiss.len tail < 2 := Int64.lt_iff_toInt_lt.mpr (by
        have h2v : (2 : Int64).toInt = 2 := by decide
        omega)
      refine ⟨0, ?_, by decide⟩
      simp only [hc, hsl, Bool.false_eq_true, ite_false, bind_ok]
      simp only [tail] at h2
      simp only [h2, ite_true, pure, Except.pure]
    · have hge2 : ¬ (Hiss.len tail < 2) := fun h => by
        have := Int64.lt_iff_toInt_lt.mp h
        have h2v : (2 : Int64).toInt = 2 := by decide
        omega
      have hg1 : Hiss.get tail 1 = .ok tail[1] := by
        rw [Hiss.get_of_bounds tail 1 (by decide) (by
          have h1v : (1 : Int64).toInt.toNat = 1 := by decide
          omega)]
        have h1v : (1 : Int64).toInt.toNat = 1 := by decide
        simp
      let v := Hiss.shl (Hiss.cast (first &&& 0x3F) : UInt64) 8 ||| (Hiss.cast tail[1] : UInt64)
      refine ⟨v, ?_, ?_⟩
      · simp only [hc, hsl, Bool.false_eq_true, ite_false, bind_ok]
        change (do
          if Hiss.len tail < 2 then return 0
          let hi : UInt64 := (Hiss.cast (first &&& 0x3F) : UInt64)
          return Hiss.shl hi 8 ||| (Hiss.cast (← Hiss.get tail 1) : UInt64)) = .ok v
        simp only [hge2, ite_false, hg1, bind_ok, pure, Except.pure]
        rfl
      · dsimp only [v]
        simp only [cast_u8_u64_eq, shl_u64_nat_eq]
        rw [UInt64.le_iff_toNat_le, UInt64.toNat_or]
        have hf : (first &&& 0x3F).toNat < 64 := by
          rw [UInt8.toNat_and, show (0x3F : UInt8).toNat = 63 by decide]
          have := Nat.and_le_right (n := first.toNat) (m := 63); omega
        have hb1 : tail[1].toNat < 256 := tail[1].toBitVec.isLt
        have hlo : (UInt64.ofBitVec (tail[1].toBitVec.setWidth 64)).toNat = tail[1].toNat := by
          change (tail[1].toBitVec.setWidth 64).toNat = _
          rw [BitVec.toNat_setWidth]
          have h1n : tail[1].toBitVec.toNat = tail[1].toNat := rfl
          rw [h1n, Nat.mod_eq_of_lt (by omega : tail[1].toNat < 2 ^ 64)]
        have hhi : (UInt64.ofBitVec ((first &&& 0x3F).toBitVec.setWidth 64) <<< UInt64.ofNat (8 % 64)).toNat =
            (first &&& 0x3F).toNat * 256 := by
          rw [UInt64.toNat_shiftLeft]
          have h8 : (UInt64.ofNat (8 % 64)).toNat % 64 = 8 := by decide
          have hsw : (UInt64.ofBitVec ((first &&& 0x3F).toBitVec.setWidth 64)).toNat = (first &&& 0x3F).toNat := by
            change ((first &&& 0x3F).toBitVec.setWidth 64).toNat = _
            rw [BitVec.toNat_setWidth]
            have hfn : (first &&& 0x3F).toBitVec.toNat = (first &&& 0x3F).toNat := rfl
            rw [hfn, Nat.mod_eq_of_lt (by omega : (first &&& 0x3F).toNat < 2 ^ 64)]
          rw [h8, hsw, Nat.shiftLeft_eq]
          change ((first &&& 0x3F).toNat * 2 ^ 8) % 2 ^ 64 = _
          rw [Nat.mod_eq_of_lt (by omega)]
        rw [hhi, hlo]
        have hor_le : ((first &&& 0x3F).toNat * 256) ||| tail[1].toNat < 2 ^ 14 :=
          Nat.or_lt_two_pow (by omega) (by omega)
        have hmax : (0x3FFFFFFFFFFFFFFF : UInt64).toNat = 2 ^ 62 - 1 := by decide
        omega

theorem decode_reset_stream_frame_rollback (src : Array UInt8) (idx : Int64)
    (f : QuicResetStreamFrame) (idx' : Int64)
    (hfail : decode_reset_stream_frame src idx = .ok (f, false, idx')) :
    idx' = idx := by
  unfold decode_reset_stream_frame at hfail
  cases h1 : decode_varint_cursor src idx with
  | error e => simp [h1] at hfail
  | ok r1 =>
    rcases r1 with ⟨sid, ok1, i1⟩
    simp only [h1, bind_ok] at hfail
    cases ok1
    · simp only [Bool.not_false, ite_true, pure, Except.pure, Except.ok.injEq, Prod.mk.injEq] at hfail
      exact hfail.2.2.symm
    · simp only [Bool.not_true, Bool.false_eq_true, ite_false] at hfail
      cases h2 : decode_varint_cursor src i1 with
      | error e => simp [h2] at hfail
      | ok r2 =>
        rcases r2 with ⟨ec, ok2, i2⟩
        simp only [h2, bind_ok] at hfail
        cases ok2
        · simp only [Bool.not_false, ite_true, pure, Except.pure, Except.ok.injEq, Prod.mk.injEq] at hfail
          exact hfail.2.2.symm
        · simp only [Bool.not_true, Bool.false_eq_true, ite_false] at hfail
          cases h3 : decode_varint_cursor src i2 with
          | error e => simp [h3] at hfail
          | ok r3 =>
            rcases r3 with ⟨fs, ok3, i3⟩
            simp only [h3, bind_ok] at hfail
            cases ok3
            · simp only [Bool.not_false, ite_true, pure, Except.pure, Except.ok.injEq, Prod.mk.injEq] at hfail
              exact hfail.2.2.symm
            · simp only [Bool.not_true, Bool.false_eq_true, ite_false, pure, Except.pure,
                Except.ok.injEq, Prod.mk.injEq] at hfail
              exact Bool.noConfusion hfail.2.1

theorem decode_stop_sending_frame_rollback (src : Array UInt8) (idx : Int64)
    (f : QuicStopSendingFrame) (idx' : Int64)
    (hfail : decode_stop_sending_frame src idx = .ok (f, false, idx')) :
    idx' = idx := by
  unfold decode_stop_sending_frame at hfail
  cases h1 : decode_varint_cursor src idx with
  | error e => simp [h1] at hfail
  | ok r1 =>
    rcases r1 with ⟨sid, ok1, i1⟩
    simp only [h1, bind_ok] at hfail
    cases ok1
    · simp only [Bool.not_false, ite_true, pure, Except.pure, Except.ok.injEq, Prod.mk.injEq] at hfail
      exact hfail.2.2.symm
    · simp only [Bool.not_true, Bool.false_eq_true, ite_false] at hfail
      cases h2 : decode_varint_cursor src i1 with
      | error e => simp [h2] at hfail
      | ok r2 =>
        rcases r2 with ⟨ec, ok2, i2⟩
        simp only [h2, bind_ok] at hfail
        cases ok2
        · simp only [Bool.not_false, ite_true, pure, Except.pure, Except.ok.injEq, Prod.mk.injEq] at hfail
          exact hfail.2.2.symm
        · simp only [Bool.not_true, Bool.false_eq_true, ite_false, pure, Except.pure,
            Except.ok.injEq, Prod.mk.injEq] at hfail
          exact Bool.noConfusion hfail.2.1

theorem decode_max_data_frame_rollback_and_bound (src : Array UInt8) (idx : Int64)
    (f : QuicMaxDataFrame) (ok : Bool) (idx' : Int64)
    (h : decode_max_data_frame src idx = .ok (f, ok, idx')) :
    (ok = false → idx' = idx) ∧ (ok = true → f.max_data ≤ QUIC_VARINT_MAX) := by
  unfold decode_max_data_frame at h
  cases h1 : decode_varint_cursor src idx with
  | error e => simp [h1] at h
  | ok r1 =>
    rcases r1 with ⟨md, ok1, i1⟩
    simp only [h1, bind_ok] at h
    split at h
    · simp only [pure, Except.pure, Except.ok.injEq, Prod.mk.injEq] at h
      rcases h with ⟨_, rfl, rfl⟩
      exact ⟨fun _ => rfl, fun hc => Bool.noConfusion hc⟩
    · rename_i hok
      simp only [pure, Except.pure, Except.ok.injEq, Prod.mk.injEq] at h
      rcases h with ⟨rfl, rfl, _⟩
      have hb : (ok1 && (md ≤ QUIC_VARINT_MAX)) = true := by simpa using hok
      simp only [Bool.and_eq_true, decide_eq_true_eq] at hb
      exact ⟨fun hc => Bool.noConfusion hc, fun _ => hb.2⟩

theorem decode_max_stream_data_frame_rollback_and_bound (src : Array UInt8) (idx : Int64)
    (f : QuicMaxStreamDataFrame) (ok : Bool) (idx' : Int64)
    (h : decode_max_stream_data_frame src idx = .ok (f, ok, idx')) :
    (ok = false → idx' = idx) ∧ (ok = true → f.max_stream_data ≤ QUIC_VARINT_MAX) := by
  unfold decode_max_stream_data_frame at h
  cases h1 : decode_varint_cursor src idx with
  | error e => simp [h1] at h
  | ok r1 =>
    rcases r1 with ⟨sid, ok1, i1⟩
    simp only [h1, bind_ok] at h
    cases ok1
    · simp only [Bool.not_false, ite_true, pure, Except.pure, Except.ok.injEq, Prod.mk.injEq] at h
      rcases h with ⟨_, rfl, rfl⟩
      exact ⟨fun _ => rfl, fun hc => Bool.noConfusion hc⟩
    · simp only [Bool.not_true, Bool.false_eq_true, ite_false] at h
      cases h2 : decode_varint_cursor src i1 with
      | error e => simp [h2] at h
      | ok r2 =>
        rcases r2 with ⟨msd, ok2, i2⟩
        simp only [h2, bind_ok] at h
        split at h
        · simp only [Bool.not_false, ite_true, pure, Except.pure, Except.ok.injEq, Prod.mk.injEq] at h
          rcases h with ⟨_, rfl, rfl⟩
          exact ⟨fun _ => rfl, fun hc => Bool.noConfusion hc⟩
        · rename_i hok
          simp only [pure, Except.pure,
            Except.ok.injEq, Prod.mk.injEq] at h
          rcases h with ⟨rfl, rfl, _⟩
          have hb : (ok2 && (msd ≤ QUIC_VARINT_MAX)) = true := by simpa using hok
          simp only [Bool.and_eq_true, decide_eq_true_eq] at hb
          exact ⟨fun hc => Bool.noConfusion hc, fun _ => hb.2⟩

theorem decode_retire_conn_id_frame_rollback (src : Array UInt8) (idx : Int64)
    (f : QuicFrame) (ok : Bool) (idx' : Int64)
    (h : decode_retire_conn_id_frame src idx = .ok (f, ok, idx')) :
    (ok = false → idx' = idx) ∧
    (ok = true → f.frame_type = QuicFrameType.RetireConnectionId ∧ f.raw_type = QUIC_FRAME_RETIRE_CONNECTION_ID) := by
  unfold decode_retire_conn_id_frame at h
  cases h1 : decode_varint_cursor src idx with
  | error e => simp [h1] at h
  | ok r1 =>
    rcases r1 with ⟨seq, ok1, i1⟩
    simp only [h1, bind_ok] at h
    cases ok1
    · simp only [Bool.not_false, ite_true, pure, Except.pure, Except.ok.injEq, Prod.mk.injEq] at h
      rcases h with ⟨_, rfl, rfl⟩
      exact ⟨fun _ => rfl, fun hc => Bool.noConfusion hc⟩
    · simp only [Bool.not_true, Bool.false_eq_true, ite_false, pure, Except.pure,
        Except.ok.injEq, Prod.mk.injEq] at h
      rcases h with ⟨rfl, rfl, _⟩
      exact ⟨fun hc => Bool.noConfusion hc, fun _ => ⟨rfl, rfl⟩⟩

theorem demux_ack_frequency_frame_rollback_and_thresh (src : Array UInt8) (idx : Int64)
    (f : QuicFrame) (ok : Bool) (idx' : Int64)
    (h : demux_ack_frequency_frame src idx = .ok (f, ok, idx')) :
    (ok = false → idx' = idx) ∧
    (ok = true → 1 ≤ f.length ∧ f.frame_type = QuicFrameType.AckFrequency ∧ f.raw_type = QUIC_FRAME_ACK_FREQUENCY) := by
  unfold demux_ack_frequency_frame at h
  cases h1 : decode_varint_cursor src idx with
  | error e => simp [h1] at h
  | ok r1 =>
    rcases r1 with ⟨seq, ok1, i1⟩; simp only [h1, bind_ok] at h
    cases h2 : decode_varint_cursor src i1 with
    | error e => simp [h2] at h
    | ok r2 =>
      rcases r2 with ⟨th, ok2, i2⟩; simp only [h2, bind_ok] at h
      cases h3 : decode_varint_cursor src i2 with
      | error e => simp [h3] at h
      | ok r3 =>
        rcases r3 with ⟨md, ok3, i3⟩; simp only [h3, bind_ok] at h
        cases h4 : decode_varint_cursor src i3 with
        | error e => simp [h4] at h
        | ok r4 =>
          rcases r4 with ⟨ro, ok4, i4⟩; simp only [h4, bind_ok] at h
          split at h
          · simp only [Bool.not_false, ite_true, pure, Except.pure, Except.ok.injEq, Prod.mk.injEq] at h
            rcases h with ⟨_, rfl, rfl⟩
            exact ⟨fun _ => rfl, fun hc => Bool.noConfusion hc⟩
          · rename_i hok
            simp only [Bool.not_true, Bool.false_eq_true, ite_false, pure, Except.pure,
              Except.ok.injEq, Prod.mk.injEq] at h
            rcases h with ⟨rfl, rfl, _⟩
            have hne : th ≠ 0 := by
              intro hz
              apply hok
              simp [hz]
            have hge1 : 1 ≤ th := by
              rw [UInt64.le_iff_toNat_le]
              have hne_n : th.toNat ≠ 0 := fun h0 => hne (UInt64.toNat_inj.mp (by simpa using h0))
              change 1 ≤ th.toNat
              omega
            exact ⟨fun hc => Bool.noConfusion hc, fun _ => ⟨hge1, rfl, rfl⟩⟩

theorem decode_path_challenge_frame_non_abort_and_spec (src : Array UInt8) (idx : Int64)
    (hsz : src.size < 2 ^ 63) :
    ∃ f ok idx', decode_path_challenge_frame src idx = .ok (f, ok, idx') ∧
      (ok = false → idx' = idx) ∧
      (ok = true → 0 ≤ idx.toInt ∧ idx.toInt + 8 ≤ (src.size : Int) ∧
        idx' = idx + 8 ∧ f.data.size = 8) := by
  unfold decode_path_challenge_frame
  have hlen : (Hiss.len src).toInt = (src.size : Int) := int64_len_toInt src hsz
  by_cases hin : 0 ≤ idx.toInt ∧ idx.toInt ≤ (src.size : Int)
  · have hcond : ((idx ≥ 0) && (idx ≤ Hiss.len src)) = true := by
      simp only [Bool.and_eq_true, decide_eq_true_eq]
      exact ⟨Int64.le_iff_toInt_le.mpr (by
          have hz : (0 : Int64).toInt = 0 := by decide
          omega),
        Int64.le_iff_toInt_le.mpr (by omega)⟩
    have hsl := Hiss.slice_drop_eq src idx hin.1 hin.2 hsz
    let tail := src.extract idx.toInt.toNat src.size
    have ht_sz : tail.size = src.size - idx.toInt.toNat := by
      simp only [tail, Array.size_extract]; omega
    have ht_len : (Hiss.len tail).toInt = (tail.size : Int) := int64_len_toInt tail (by omega)
    by_cases h8 : 8 ≤ tail.size
    · have hge8 : (Hiss.len tail) ≥ 8 := Int64.le_iff_toInt_le.mpr (by
        have h8v : (8 : Int64).toInt = 8 := by decide
        omega)
      have hstep : ∀ k (st : QuicPathFrame), k < 8 → st.data.size = 8 →
          ∃ st', (do
            let i : Int64 := (0 : Int64) + Int64.ofNat k
            let d ← Hiss.set st.data i (← Hiss.get tail i)
            return ForInStep.yield ({ st with data := d } : QuicPathFrame)) = .ok (.yield st') ∧
            st'.data.size = 8 := by
        intro k st hk hdsz
        have hi_to : ((0 : Int64) + Int64.ofNat k).toInt = (k : Int) := by
          have hz : (0 : Int64).toInt = 0 := by decide
          have := int64_add_ofNat_toInt 0 k (by omega) (by omega)
          omega
        have hgt : Hiss.get tail ((0 : Int64) + Int64.ofNat k) = .ok tail[k] := by
          rw [Hiss.get_of_bounds tail _ (by omega) (by omega)]
          have hidx : ((0 : Int64) + Int64.ofNat k).toInt.toNat = k := by omega
          congr 1; simp only [hidx]
        have hst_set : Hiss.set st.data ((0 : Int64) + Int64.ofNat k) tail[k] =
            .ok (st.data.set k tail[k] (by omega)) := by
          rw [Hiss.set_of_bounds st.data _ _ (by omega) (by omega)]
          have hidx : ((0 : Int64) + Int64.ofNat k).toInt.toNat = k := by omega
          congr 1; simp only [hidx]
        refine ⟨{ st with data := st.data.set k tail[k] (by omega) }, ?_, by simp [Array.size_set, hdsz]⟩
        simp only [hgt, hst_set, bind_ok, pure, Except.pure]
      have hrc : Hiss.rangeCount 0 8 = 8 := by decide
      obtain ⟨out, hout, hout_sz⟩ := Hiss.forIn_range_res_inv 8 ({ } : QuicPathFrame)
        (fun _ st => st.data.size = 8)
        (fun k st => do
          let i : Int64 := (0 : Int64) + Int64.ofNat k
          let d ← Hiss.set st.data i (← Hiss.get tail i)
          return ForInStep.yield ({ st with data := d } : QuicPathFrame))
        (by decide)
        hstep
      refine ⟨out, true, idx + 8, ?_, fun h => Bool.noConfusion h, fun _ => ⟨hin.1, by omega, rfl, hout_sz⟩⟩
      simp only [hcond, hsl, Bool.not_true, Bool.false_eq_true, ite_false, bind_ok]
      change (do
        if !(Hiss.len tail ≥ 8) then return (({ } : QuicPathFrame), false, idx)
        let f ← ForIn.forIn (m := Res) [0 : Hiss.rangeCount 0 8] ({ } : QuicPathFrame) fun k st => do
          let i : Int64 := (0 : Int64) + Int64.ofNat k
          let d ← Hiss.set st.data i (← Hiss.get tail i)
          return ForInStep.yield ({ st with data := d } : QuicPathFrame)
        return (f, true, idx + 8)) = .ok (out, true, idx + 8)
      simp only [hge8, hrc, decide_true, Bool.not_true, Bool.false_eq_true, ite_false, hout, bind_ok]
      rfl
    · have hng8 : ¬ ((Hiss.len tail) ≥ 8) := fun h => by
        have := Int64.le_iff_toInt_le.mp h
        have h8v : (8 : Int64).toInt = 8 := by decide
        omega
      refine ⟨{ }, false, idx, ?_, fun _ => rfl, fun h => Bool.noConfusion h⟩
      simp only [hcond, hsl, Bool.not_true, Bool.false_eq_true, ite_false, bind_ok]
      change (do
        if !(Hiss.len tail ≥ 8) then return (({ } : QuicPathFrame), false, idx)
        let f ← ForIn.forIn (m := Res) [0 : Hiss.rangeCount 0 8] ({ } : QuicPathFrame) fun k st => do
          let i : Int64 := (0 : Int64) + Int64.ofNat k
          let d ← Hiss.set st.data i (← Hiss.get tail i)
          return ForInStep.yield ({ st with data := d } : QuicPathFrame)
        return (f, true, idx + 8)) = .ok (({ } : QuicPathFrame), false, idx)
      simp only [hng8, decide_false, Bool.not_false, ite_true]
      rfl
  · have hcond : ((idx ≥ 0) && (idx ≤ Hiss.len src)) = false := by
      cases hc : ((idx ≥ 0) && (idx ≤ Hiss.len src))
      · rfl
      · exfalso
        simp only [Bool.and_eq_true, decide_eq_true_eq] at hc
        have h1 := Int64.le_iff_toInt_le.mp hc.1
        have h2 := Int64.le_iff_toInt_le.mp hc.2
        have hz : (0 : Int64).toInt = 0 := by decide
        exact hin ⟨by omega, by omega⟩
    exact ⟨{ }, false, idx, by simp [hcond, pure, Except.pure], fun _ => rfl, fun h => Bool.noConfusion h⟩

end WingProofs.QuicFramesProps
