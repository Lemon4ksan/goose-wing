-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

-- Pure-kernel formal proofs over `WingProofs.Gen.H3Framing`
-- (translated from goose-wing/http3/framing.goose, RFC 9114 §7, RFC 9297 §2.1, WebTransport).
import Hiss
import WingProofs.Gen.H3Framing

namespace WingProofs.H3FramingProps

open Hiss
open WingProofs.Gen.H3Framing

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
    apply UInt8.eq_of_toBitVec_eq; apply BitVec.eq_of_toNat_eq
    change (b.toNat / 16 * 16 + b.toNat % 16) % 256 = b.toNat; omega
  rwa [heq] at h2

theorem quic_varint_len_values (b : UInt8) :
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

theorem decode_varint_cursor_rollback_on_fail (src : Array UInt8) (idx : Int64)
    (v : UInt64) (idx' : Int64)
    (hfail : decode_varint_cursor src idx = .ok (v, false, idx')) :
    idx' = idx := by
  unfold decode_varint_cursor at hfail
  cases h1 : !((idx >= 0) && (idx < Hiss.len src))
  · simp only [h1, Bool.false_eq_true, ite_false] at hfail
    cases hg : Hiss.get src idx with
    | error e => simp [hg, Bind.bind, Except.bind] at hfail
    | ok first =>
      simp only [hg, bind_ok] at hfail
      cases h2 : !(idx + (Hiss.cast (quic_varint_len first) : Int64) <= Hiss.len src)
      · simp only [h2, Bool.false_eq_true, ite_false] at hfail
        cases hv1 : ((Hiss.cast (quic_varint_len first) : Int64) == 1)
        · simp only [hv1, Bool.false_eq_true, ite_false] at hfail
          cases hv2 : ((Hiss.cast (quic_varint_len first) : Int64) == 2)
          · simp only [hv2, Bool.false_eq_true, ite_false] at hfail
            cases hv4 : ((Hiss.cast (quic_varint_len first) : Int64) == 4)
            · simp only [hv4, Bool.false_eq_true, ite_false] at hfail
              cases hr : varint_read_8 src idx first with
              | error e => simp [hr, Bind.bind, Except.bind] at hfail
              | ok _ =>
                simp only [hr, bind_ok, pure, Except.pure, Except.ok.injEq, Prod.mk.injEq] at hfail
                exact Bool.noConfusion hfail.2.1
            · simp only [hv4, ite_true] at hfail
              cases hr : varint_read_4 src idx first with
              | error e => simp [hr, Bind.bind, Except.bind] at hfail
              | ok _ =>
                simp only [hr, bind_ok, pure, Except.pure, Except.ok.injEq, Prod.mk.injEq] at hfail
                exact Bool.noConfusion hfail.2.1
          · simp only [hv2, ite_true] at hfail
            cases hr : varint_read_2 src idx first with
            | error e => simp [hr, Bind.bind, Except.bind] at hfail
            | ok _ =>
              simp only [hr, bind_ok, pure, Except.pure, Except.ok.injEq, Prod.mk.injEq] at hfail
              exact Bool.noConfusion hfail.2.1
        · simp only [hv1, ite_true, pure, Except.pure, Except.ok.injEq, Prod.mk.injEq] at hfail
          exact Bool.noConfusion hfail.2.1
      · simp only [h2, ite_true, pure, Except.pure, Except.ok.injEq, Prod.mk.injEq] at hfail
        exact hfail.2.2.symm
  · simp only [h1, ite_true, pure, Except.pure, Except.ok.injEq, Prod.mk.injEq] at hfail
    exact hfail.2.2.symm

theorem parse_goaway_frame_empty_fails :
    parse_goaway_frame #[] = .ok (0, false) := by
  decide

theorem parse_cancel_push_empty_fails :
    parse_cancel_push #[] = .ok (0, false) := by
  decide

theorem parse_max_push_id_empty_fails :
    parse_max_push_id #[] = .ok (0, false) := by
  decide

theorem parse_goaway_frame_rejects_trailing_bytes :
    parse_goaway_frame #[4, 0] = .ok (0, false) ∧
    parse_goaway_frame #[4] = .ok (4, true) := by
  decide

theorem decode_h3_datagram_ok_alignment_and_bound (wire : Array UInt8)
    (sid : UInt64) (payload : Array UInt8)
    (hok : decode_h3_datagram wire = .ok (sid, payload, true)) :
    (sid &&& 3) = 0 ∧ sid ≤ QUIC_VARINT_MAX := by
  unfold decode_h3_datagram at hok
  cases hlen : !(Hiss.len wire > 0)
  · simp only [hlen, Bool.false_eq_true, ite_false] at hok
    cases hd : decode_varint wire 0 with
    | error e => simp [hd, Bind.bind, Except.bind] at hok
    | ok r =>
      rcases r with ⟨qid, off, ok⟩
      simp only [hd, bind_ok] at hok
      cases hq : !(ok && (qid ≤ Hiss.shr QUIC_VARINT_MAX 2))
      · simp only [hq, Bool.false_eq_true, ite_false] at hok
        have hq_le : qid.toNat ≤ 0x0FFFFFFFFFFFFFFF := by
          cases hc : decide (qid ≤ Hiss.shr QUIC_VARINT_MAX 2)
          · simp only [hc, Bool.and_false, Bool.not_false] at hq; cases hq
          · have := UInt64.le_iff_toNat_le.mp (of_decide_eq_true hc)
            have hshr : (Hiss.shr QUIC_VARINT_MAX 2).toNat = 0x0FFFFFFFFFFFFFFF := by decide
            rw [hshr] at this; exact this
        cases hsi : !(((Hiss.cast off : Int64) >= 0) && ((Hiss.cast off : Int64) <= Hiss.len wire))
        · simp only [hsi, Bool.false_eq_true, ite_false] at hok
          cases hs : Hiss.slice wire (Hiss.cast off : Int64) (Hiss.len wire) with
          | error e => simp only [hs, Bind.bind, Except.bind] at hok; cases hok
          | ok _ =>
            simp only [hs, bind_ok, pure, Except.pure, Except.ok.injEq, Prod.mk.injEq] at hok
            rcases hok with ⟨rfl, _, _⟩
            have hshl : (Hiss.shl qid 2).toNat = qid.toNat * 4 := by
              rw [shl_u64_nat_eq, UInt64.toNat_shiftLeft]
              have h2 : (UInt64.ofNat (2 % 64)).toNat % 64 = 2 := by decide
              rw [h2, Nat.shiftLeft_eq]
              change (qid.toNat * 4) % 2 ^ 64 = qid.toNat * 4
              omega
            refine ⟨?_, ?_⟩
            · apply UInt64.toNat_inj.mp
              rw [UInt64.toNat_and, hshl, show (3 : UInt64).toNat = 3 by decide, UInt64.toNat_zero]
              apply Nat.eq_of_testBit_eq
              intro k
              rw [Nat.testBit_and, Nat.zero_testBit]
              by_cases hk : k < 2
              · have h0 : (qid.toNat * 4).testBit k = false := by
                  rw [Nat.testBit, Nat.shiftRight_eq_div_pow]
                  cases k with
                  | zero =>
                    have hmod : (qid.toNat * 4 / 2 ^ 0) % 2 = 0 := by omega
                    rw [Nat.and_comm, Nat.and_one_is_mod, hmod]; rfl
                  | succ k' =>
                    have hk0 : k' = 0 := by omega
                    subst hk0
                    have hmod : (qid.toNat * 4 / 2 ^ 1) % 2 = 0 := by omega
                    rw [Nat.and_comm, Nat.and_one_is_mod, hmod]; rfl
                simp [h0]
              · have h0 : (3 : Nat).testBit k = false := by
                  rw [Nat.testBit, Nat.shiftRight_eq_div_pow]
                  have hpow : 2 ^ 2 ≤ 2 ^ k := Nat.pow_le_pow_right (by omega) (by omega)
                  have hdiv : 3 / 2 ^ k = 0 := Nat.div_eq_of_lt (by omega)
                  rw [hdiv]; rfl
                simp [h0]
            · rw [UInt64.le_iff_toNat_le, hshl]
              have hmax : QUIC_VARINT_MAX.toNat = 0x3FFFFFFFFFFFFFFF := by decide
              rw [hmax]; omega
        · simp only [hsi, ite_true] at hok
          cases hs : Hiss.slice wire 0 0 with
          | error e => simp only [hs, Bind.bind, Except.bind] at hok; cases hok
          | ok _ =>
            simp only [hs, bind_ok, pure, Except.pure, Except.ok.injEq, Prod.mk.injEq] at hok
            exact Bool.noConfusion hok.2.2
      · simp only [hq, ite_true] at hok
        cases hs : Hiss.slice wire 0 0 with
        | error e => simp only [hs, Bind.bind, Except.bind] at hok; cases hok
        | ok _ =>
          simp only [hs, bind_ok, pure, Except.pure, Except.ok.injEq, Prod.mk.injEq] at hok
          exact Bool.noConfusion hok.2.2
  · simp only [hlen, ite_true] at hok
    cases hs : Hiss.slice wire 0 0 with
    | error e => simp only [hs, Bind.bind, Except.bind] at hok; cases hok
    | ok _ =>
      simp only [hs, bind_ok, pure, Except.pure, Except.ok.injEq, Prod.mk.injEq] at hok
      exact Bool.noConfusion hok.2.2

theorem decode_wt_bidi_stream_header_rollback (data : Array UInt8) (idx : Int64)
    (sid : UInt64) (idx' : Int64)
    (hfail : decode_wt_bidi_stream_header data idx = .ok (sid, false, idx')) :
    idx' = idx := by
  unfold decode_wt_bidi_stream_header at hfail
  cases h1 : !((idx >= 0) && (idx < Hiss.len data))
  · simp only [h1, Bool.false_eq_true, ite_false] at hfail
    cases hd1 : decode_varint data (Hiss.cast idx : UInt64) with
    | error e => simp only [hd1, Bind.bind, Except.bind] at hfail; cases hfail
    | ok r1 =>
      rcases r1 with ⟨sig, off1, ok1⟩
      simp only [hd1, bind_ok] at hfail
      cases h2 : !(ok1 && (sig == WEBTRANSPORT_BIDI_SIGNAL))
      · simp only [h2, Bool.false_eq_true, ite_false] at hfail
        cases hd2 : decode_varint data off1 with
        | error e => simp only [hd2, Bind.bind, Except.bind] at hfail; cases hfail
        | ok r2 =>
          rcases r2 with ⟨sid2, off2, ok2⟩
          simp only [hd2, bind_ok] at hfail
          cases h3 : !((ok2 && ((Hiss.cast off2 : Int64) >= 0)) && ((Hiss.cast off2 : Int64) <= Hiss.len data))
          · simp only [h3, Bool.not_true, Bool.false_eq_true, ite_false, pure, Except.pure,
              Except.ok.injEq, Prod.mk.injEq] at hfail
            exact Bool.noConfusion hfail.2.1
          · simp only [h3, Bool.not_false, ite_true, pure, Except.pure, Except.ok.injEq, Prod.mk.injEq] at hfail
            exact hfail.2.2.symm
      · simp only [h2, Bool.not_false, ite_true, pure, Except.pure, Except.ok.injEq, Prod.mk.injEq] at hfail
        exact hfail.2.2.symm
  · simp only [h1, Bool.not_false, ite_true, pure, Except.pure, Except.ok.injEq, Prod.mk.injEq] at hfail
    exact hfail.2.2.symm

end WingProofs.H3FramingProps
