-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

-- Formal proofs over `WingProofs.Gen.QuicPacket` (translated from goose-wing/quic/packet.goose).
-- Covers RFC 9000 §2.1 stream ID parity/direction, §8.1 3x anti-amplification, and Appendix A.3 PN decode.
-- Note: `quic_long_header_type` (RFC 9369 v1/v2 bijection) lives in `quic/packet_internal.goose`
-- and is not emitted into `Gen/QuicPacket.lean` by `hiss 0.4.1` because `parse_header` is skipped
-- and `--fn` only selects root-module functions plus their reachable callees.
import WingProofs.Gen.QuicPacket

namespace WingProofs.QuicPacketProps

open Hiss
open WingProofs.Gen.QuicPacket

-- ---- Concrete RFC 9000 §2.1, §8.1, and Appendix A.3 checks ----

#guard is_client_stream 0 == true
#guard is_server_stream 1 == true
#guard is_bidi_stream 0 == true
#guard is_uni_stream 2 == true
#guard is_client_stream 2 == true
#guard is_uni_stream 3 == true
-- RFC 9000 Appendix A.3 worked example
#guard decode_packet_number_checked 0xa82f30ea 0x9b32 2 == (0xa82f9b32, true)
#guard decode_packet_number 0xa82f30ea 0x9b32 2 == 0xa82f9b32
#guard decode_packet_number_checked 0x00 0x01 0 == (0x01, false)
#guard decode_packet_number_checked 0x00 0x01 5 == (0x01, false)
#guard decode_packet_number_checked 0x00 0x100 1 == (0, false)
#guard decode_packet_number_checked (QUIC_MAX_PN + 1) 0 1 == (0, false)
#guard decode_packet_number_checked QUIC_MAX_PN 0x00 1 == (0x4000000000000000, false)
#guard decode_packet_number_checked (QUIC_MAX_PN - 1) 0xFF 1 == (QUIC_MAX_PN, true)
#guard can_send { bytes_received := 1200, bytes_sent := 0, is_validated := false } 3600 == true
#guard can_send { bytes_received := 1200, bytes_sent := 0, is_validated := false } 3601 == false
#guard can_send { bytes_received := 0, bytes_sent := 0, is_validated := false } 1 == false
#guard can_send { bytes_received := 0, bytes_sent := 0, is_validated := true } 0xFFFFFFFFFFFFFFFF == true
#guard add_sat_u64 0xFFFFFFFFFFFFFFFF 1 == 0xFFFFFFFFFFFFFFFF
#guard add_sat_u64 10 20 == 30

-- ---- Stream ID parity & direction (RFC 9000 §2.1) ----

theorem client_server_partition (id : UInt64) :
    is_client_stream id = !is_server_stream id := by
  simp only [is_client_stream, is_server_stream, Id.run, pure, Pure.pure, bne, Bool.not_not]

theorem bidi_uni_partition (id : UInt64) :
    is_bidi_stream id = !is_uni_stream id := by
  simp only [is_bidi_stream, is_uni_stream, Id.run, pure, Pure.pure, bne, Bool.not_not]

theorem stream_id_low_bits_spec (id : UInt64) :
    (is_client_stream id = true ↔ id &&& 0x03 = 0 ∨ id &&& 0x03 = 2) ∧
    (is_server_stream id = true ↔ id &&& 0x03 = 1 ∨ id &&& 0x03 = 3) ∧
    (is_bidi_stream id = true ↔ id &&& 0x03 = 0 ∨ id &&& 0x03 = 1) ∧
    (is_uni_stream id = true ↔ id &&& 0x03 = 2 ∨ id &&& 0x03 = 3) := by
  have hm1 : (id &&& 0x01).toNat = id.toNat % 2 := by
    change id.toNat &&& 1 = id.toNat % 2
    exact Nat.and_one_is_mod id.toNat
  have hm2 : (id &&& 0x02).toNat = 2 * ((id.toNat / 2) % 2) := by
    change id.toNat &&& 2 = 2 * ((id.toNat / 2) % 2)
    apply Nat.eq_of_testBit_eq
    intro i
    rw [Nat.testBit_and]
    cases i with
    | zero =>
        simp [Nat.testBit_zero]
    | succ i' =>
        cases i' with
        | zero =>
            simp only [Nat.testBit_eq_decide_div_mod_eq, show (2 : Nat) / 2 ^ 1 % 2 = 1 by decide,
                       decide_true, Bool.and_true, Nat.pow_one]
            apply Bool.eq_iff_iff.mpr
            simp only [decide_eq_true_eq]
            omega
        | succ k =>
            have h2lt : (2 : Nat) < 2 ^ (k + 2) := by
              calc (2 : Nat) < 2 ^ 2 := by decide
                _ ≤ 2 ^ (k + 2) := Nat.pow_le_pow_right (by omega) (by omega)
            have hrl : 2 * ((id.toNat / 2) % 2) < 2 ^ (k + 2) := by
              have h4 : 4 ≤ 2 ^ (k + 2) := by
                calc (4 : Nat) = 2 ^ 2 := by decide
                  _ ≤ 2 ^ (k + 2) := Nat.pow_le_pow_right (by omega) (by omega)
              omega
            rw [Nat.testBit_lt_two_pow h2lt, Nat.testBit_lt_two_pow hrl, Bool.and_false]
  have hm3 : (id &&& 0x03).toNat = id.toNat % 4 := by
    change id.toNat &&& 3 = id.toNat % 4
    exact Nat.and_two_pow_sub_one_eq_mod id.toNat 2
  have eq_iff_nat : ∀ a b : UInt64, a = b ↔ a.toNat = b.toNat := fun a b =>
    ⟨congrArg UInt64.toNat, fun h => UInt64.eq_of_toBitVec_eq (BitVec.eq_of_toNat_eq h)⟩
  simp only [is_client_stream, is_server_stream, is_bidi_stream, is_uni_stream,
             Id.run, pure, Pure.pure, bne_iff_ne, beq_iff_eq, eq_iff_nat, hm1, hm2, hm3]
  have hmod4 : id.toNat % 4 = 0 ∨ id.toNat % 4 = 1 ∨ id.toNat % 4 = 2 ∨ id.toNat % 4 = 3 := by omega
  have h1m : id.toNat % 2 = (id.toNat % 4) % 2 := by omega
  have h2m : (id.toNat / 2) % 2 = (id.toNat % 4) / 2 := by omega
  have h0_eq : (0 : UInt64).toNat = 0 := by decide
  have h1_eq : (1 : UInt64).toNat = 1 := by decide
  have h2_eq : (2 : UInt64).toNat = 2 := by decide
  have h3_eq : (3 : UInt64).toNat = 3 := by decide
  refine ⟨?_, ?_, ?_, ?_⟩
  · simp only [h0_eq, h2_eq, h1m]
    rcases hmod4 with h | h | h | h <;> rw [h] <;> decide
  · simp only [ne_eq, eq_iff_nat, hm1, h0_eq, h1_eq, h3_eq, h1m]
    rcases hmod4 with h | h | h | h <;> rw [h] <;> decide
  · simp only [h0_eq, h1_eq, h2m]
    rcases hmod4 with h | h | h | h <;> rw [h] <;> decide
  · simp only [ne_eq, eq_iff_nat, hm2, h0_eq, h2_eq, h3_eq, h2m]
    rcases hmod4 with h | h | h | h <;> rw [h] <;> decide

-- ---- Saturating addition helpers ----

theorem ct_lt_u64_spec (a b : UInt64) :
    ct_lt_u64 a b = if a < b then 1 else 0 := by
  have hshr : ∀ x : UInt64, (Hiss.shr x 63) &&& 1 = if 2 ^ 63 ≤ x.toNat then 1 else 0 := by
    intro x
    have hx : x.toNat < 2 ^ 64 := x.toBitVec.isLt
    have hs : (Hiss.shr x 63).toNat = x.toNat / 2 ^ 63 := by
      unfold Hiss.shr
      simp only [goose_int_toInt_u64, shift_count_nat]
      change (BitVec.ofInt 64 (Int.fdiv (x.toNat : Int) ((2 ^ ((63 : Int).emod (64 : Int)).toNat : Nat) : Int))).toNat = x.toNat / 2 ^ 63
      rw [show ((63 : Int).emod (64 : Int)).toNat = 63 by decide,
          Int.fdiv_eq_ediv_of_nonneg (x.toNat : Int) (Int.natCast_nonneg (2 ^ 63)),
          ← Int.natCast_ediv, BitVec.ofInt_natCast, BitVec.toNat_ofNat]
      exact Nat.mod_eq_of_lt (Nat.lt_of_le_of_lt (Nat.div_le_self _ _) hx)
    have hbit : x.toNat / 2 ^ 63 ≤ 1 := by omega
    apply UInt64.eq_of_toBitVec_eq; apply BitVec.eq_of_toNat_eq
    change ((Hiss.shr x 63).toNat &&& 1) = (if 2 ^ 63 ≤ x.toNat then (1 : UInt64) else 0).toNat
    rw [hs, Nat.and_one_is_mod]
    by_cases hhi : 2 ^ 63 ≤ x.toNat
    · simp only [hhi, ↓reduceIte]
      have : (1 : UInt64).toNat = 1 := by decide
      omega
    · simp only [hhi, ↓reduceIte]
      have : (0 : UInt64).toNat = 0 := by decide
      omega
  have hmsb_bit : ∀ z : UInt64, z.toBitVec.getLsbD 63 = decide (2 ^ 63 ≤ z.toNat) := by
    intro z
    rw [BitVec.getLsbD_eq_getElem (by omega), BitVec.getElem_eq_testBit_toNat,
        Nat.testBit_eq_decide_div_mod_eq]
    have hz : z.toNat < 2 ^ 64 := z.toBitVec.isLt
    apply Bool.eq_iff_iff.mpr
    simp only [decide_eq_true_eq]
    change z.toNat / 2 ^ 63 % 2 = 1 ↔ 2 ^ 63 ≤ z.toNat
    omega
  have hmsb : ∀ (x y : UInt64),
      2 ^ 63 ≤ (((~~~x) &&& y) ||| (((~~~x) ^^^ y) &&& (x - y))).toNat ↔ x.toNat < y.toNat := by
    intro x y
    have hiff : 2 ^ 63 ≤ (((~~~x) &&& y) ||| (((~~~x) ^^^ y) &&& (x - y))).toNat ↔
        (((~~~x) &&& y) ||| (((~~~x) ^^^ y) &&& (x - y))).toBitVec.getLsbD 63 = true := by
      rw [hmsb_bit, decide_eq_true_eq]
    rw [hiff]
    change (((~~~x.toBitVec) &&& y.toBitVec) |||
            (((~~~x.toBitVec) ^^^ y.toBitVec) &&& (x - y).toBitVec)).getLsbD 63 = true ↔ _
    simp only [BitVec.getLsbD_or, BitVec.getLsbD_and, BitVec.getLsbD_xor, BitVec.getLsbD_not,
               show (63 : Nat) < 64 by omega, decide_true, Bool.true_and,
               hmsb_bit x, hmsb_bit y, hmsb_bit (x - y)]
    have hx : x.toNat < 2 ^ 64 := x.toBitVec.isLt
    have hy : y.toNat < 2 ^ 64 := y.toBitVec.isLt
    by_cases hle : y ≤ x
    · have hsub : (x - y).toNat = x.toNat - y.toNat := UInt64.toNat_sub_of_le x y hle
      have hle' := UInt64.le_iff_toNat_le.mp hle
      by_cases hx_hi : 2 ^ 63 ≤ x.toNat <;> by_cases hy_hi : 2 ^ 63 ≤ y.toNat
      · simp [hx_hi, hy_hi, show ¬ (2 ^ 63 ≤ (x - y).toNat) by omega]
        omega
      · simp only [hx_hi, hy_hi, decide_true, decide_false, Bool.not_true, Bool.false_and,
                   Bool.false_or, Bool.false_xor, Bool.false_eq_true, false_iff]
        omega
      · simp only [hx_hi, hy_hi, decide_true, decide_false, Bool.not_false, Bool.true_and,
                   Bool.true_or, true_iff]
        omega
      · simp only [hx_hi, hy_hi, show ¬ (2 ^ 63 ≤ (x - y).toNat) by omega,
                   decide_true, decide_false, Bool.not_false, Bool.false_and, Bool.and_false,
                   Bool.false_or, Bool.false_eq_true, false_iff]
        omega
    · have hlt : x.toNat < y.toNat := by
        have := UInt64.not_le.mp hle; exact UInt64.lt_iff_toNat_lt.mp this
      have hsub : (x - y).toNat = 2 ^ 64 - y.toNat + x.toNat := by
        have h1 : (x - y).toNat = (x.toBitVec - y.toBitVec).toNat := rfl
        rw [h1, BitVec.toNat_sub]
        change (2 ^ 64 - y.toNat + x.toNat) % 2 ^ 64 = 2 ^ 64 - y.toNat + x.toNat
        exact Nat.mod_eq_of_lt (by omega)
      by_cases hx_hi : 2 ^ 63 ≤ x.toNat <;> by_cases hy_hi : 2 ^ 63 ≤ y.toNat
      · simp only [hx_hi, hy_hi, show 2 ^ 63 ≤ (x - y).toNat by omega,
                   decide_true, Bool.not_true, Bool.false_and, Bool.false_or,
                   Bool.false_xor, Bool.true_and, true_iff]
        exact hlt
      · omega
      · simp only [hx_hi, hy_hi, decide_true, decide_false, Bool.not_false, Bool.true_and,
                   Bool.true_or, true_iff]
        exact hlt
      · simp only [hx_hi, hy_hi, show 2 ^ 63 ≤ (x - y).toNat by omega,
                   decide_true, decide_false, Bool.not_false, Bool.false_and, Bool.true_and,
                   Bool.false_or, Bool.true_xor, Bool.not_false, true_iff]
        exact hlt
  unfold ct_lt_u64
  simp only [Id.run, pure, Pure.pure, hshr, hmsb, UInt64.lt_iff_toNat_lt]

theorem add_sat_u64_spec (a b : UInt64) :
    add_sat_u64 a b =
      if a.toNat + b.toNat < 2 ^ 64 then a + b else 0xFFFFFFFFFFFFFFFF := by
  simp only [add_sat_u64, sat_mask_u64, ct_lt_u64_spec, Id.run, pure, Pure.pure]
  have ha : a.toNat < 2 ^ 64 := a.toBitVec.isLt
  have hb : b.toNat < 2 ^ 64 := b.toBitVec.isLt
  by_cases h : a.toNat + b.toNat < 2 ^ 64
  · have hno : ¬ (a + b < a) := by
      intro hh
      have h1 := UInt64.lt_iff_toNat_lt.mp hh
      rw [UInt64.toNat_add, Nat.mod_eq_of_lt h] at h1
      omega
    simp only [h, hno, ↓reduceIte, show (0 : UInt64) - (0 &&& 1) = 0 by decide]
    apply UInt64.eq_of_toBitVec_eq; apply BitVec.eq_of_getLsbD_eq; intro i hi
    simp [BitVec.getLsbD_or, BitVec.getLsbD_zero]
  · have hovf : a + b < a := by
      apply UInt64.lt_iff_toNat_lt.mpr
      rw [UInt64.toNat_add, Nat.mod_eq_sub_mod (by omega), Nat.mod_eq_of_lt (by omega)]
      omega
    simp only [h, hovf, ↓reduceIte, show (0 : UInt64) - (1 &&& 1) = 0xFFFFFFFFFFFFFFFF by decide]
    apply UInt64.eq_of_toBitVec_eq; apply BitVec.eq_of_getLsbD_eq; intro i hi
    have hff : (0xFFFFFFFFFFFFFFFF : UInt64).toBitVec.getLsbD i = true := by
      rw [BitVec.getLsbD_eq_getElem hi, BitVec.getElem_eq_testBit_toNat]
      change (2 ^ 64 - 1).testBit i = true
      rw [Nat.testBit_two_pow_sub_one]
      exact decide_eq_true hi
    change ((a + b).toBitVec ||| (0xFFFFFFFFFFFFFFFF : UInt64).toBitVec).getLsbD i =
      (0xFFFFFFFFFFFFFFFF : UInt64).toBitVec.getLsbD i
    rw [BitVec.getLsbD_or, hff, Bool.or_true]

theorem add_sat_u64_ge_left (a b : UInt64) : a ≤ add_sat_u64 a b := by
  rw [add_sat_u64_spec]
  split
  · rename_i h
    apply UInt64.le_iff_toNat_le.mpr
    rw [UInt64.toNat_add, Nat.mod_eq_of_lt h]; omega
  · apply UInt64.le_iff_toNat_le.mpr
    have ha : a.toNat < 2 ^ 64 := a.toBitVec.isLt
    have hm : (0xFFFFFFFFFFFFFFFF : UInt64).toNat = 2 ^ 64 - 1 := by decide
    omega

-- ---- 3x Anti-amplification (RFC 9000 §8.1) ----

theorem can_send_validated (path : PathState) (n : UInt64)
    (hv : path.is_validated = true) :
    can_send path n = true := by
  simp [can_send, hv, Id.run, pure, Pure.pure]

theorem can_send_unvalidated_bound (path : PathState) (n : UInt64)
    (huv : path.is_validated = false) (hok : can_send path n = true) :
    path.bytes_sent.toNat + n.toNat < 2 ^ 64 ∧
    path.bytes_sent.toNat + n.toNat ≤ 3 * path.bytes_received.toNat := by
  simp only [can_send, PATH_AMPLIFICATION_CAP, huv, Bool.false_eq_true, ↓reduceIte,
             Id.run, pure, Pure.pure] at hok
  have hno_ovf : path.bytes_sent.toNat + n.toNat < 2 ^ 64 := by
    apply Classical.byContradiction
    intro hge
    have hlt : 0xFFFFFFFFFFFFFFFF - path.bytes_sent < n := by
      apply UInt64.lt_iff_toNat_lt.mpr
      have hs : path.bytes_sent.toNat < 2 ^ 64 := path.bytes_sent.toBitVec.isLt
      have hmax : (0xFFFFFFFFFFFFFFFF : UInt64).toNat = 2 ^ 64 - 1 := by decide
      rw [UInt64.toNat_sub_of_le _ _ (UInt64.le_iff_toNat_le.mpr (by omega)), hmax]
      omega
    simp [hlt] at hok
  have hnot_lt : ¬ (0xFFFFFFFFFFFFFFFF - path.bytes_sent < n) := by
    intro hlt
    have h1 := UInt64.lt_iff_toNat_lt.mp hlt
    have hs : path.bytes_sent.toNat < 2 ^ 64 := path.bytes_sent.toBitVec.isLt
    have hmax : (0xFFFFFFFFFFFFFFFF : UInt64).toNat = 2 ^ 64 - 1 := by decide
    rw [UInt64.toNat_sub_of_le _ _ (UInt64.le_iff_toNat_le.mpr (by omega)), hmax] at h1
    omega
  simp only [hnot_lt, ↓reduceIte, decide_eq_true_eq] at hok
  have hsum : (path.bytes_sent + n).toNat = path.bytes_sent.toNat + n.toNat := by
    rw [UInt64.toNat_add, Nat.mod_eq_of_lt hno_ovf]
  refine ⟨hno_ovf, ?_⟩
  by_cases hcap : path.bytes_received > 0x5555555555555555
  · have h1 := UInt64.lt_iff_toNat_lt.mp hcap
    have hc : (0x5555555555555555 : UInt64).toNat = 0x5555555555555555 := by decide
    omega
  · simp only [hcap, ↓reduceIte] at hok
    have hle := UInt64.le_iff_toNat_le.mp (of_decide_eq_true hok)
    have hcap' : path.bytes_received.toNat ≤ 0x5555555555555555 := by
      have hc : (0x5555555555555555 : UInt64).toNat = 0x5555555555555555 := by decide
      have : ¬ (0x5555555555555555 < path.bytes_received.toNat) := by
        intro hh; exact hcap (UInt64.lt_iff_toNat_lt.mpr (by omega))
      omega
    have hmul : (3 * path.bytes_received).toNat = 3 * path.bytes_received.toNat := by
      have h3 : (3 : UInt64).toNat = 3 := by decide
      rw [UInt64.toNat_mul, h3, Nat.mod_eq_of_lt (by omega)]
    rw [hsum, hmul] at hle
    exact hle

theorem on_bytes_sent_preserves_3x (path : PathState) (n : UInt64)
    (huv : path.is_validated = false) (hok : can_send path n = true) :
    (on_bytes_sent path n).bytes_sent.toNat ≤ 3 * (on_bytes_sent path n).bytes_received.toNat := by
  obtain ⟨hno_ovf, h3x⟩ := can_send_unvalidated_bound path n huv hok
  simp only [on_bytes_sent, Id.run, pure, Pure.pure, add_sat_u64_spec, hno_ovf, ↓reduceIte]
  rw [UInt64.toNat_add, Nat.mod_eq_of_lt hno_ovf]
  exact h3x

theorem on_bytes_received_monotone (path : PathState) (rx : UInt64) :
    path.bytes_received ≤ (on_bytes_received path rx).bytes_received ∧
    (on_bytes_received path rx).bytes_sent = path.bytes_sent ∧
    (on_bytes_received path rx).is_validated = path.is_validated := by
  simp only [on_bytes_received, Id.run, pure, Pure.pure, and_true]
  exact add_sat_u64_ge_left _ _

theorem on_bytes_received_preserves_can_send (path : PathState) (rx n : UInt64)
    (hok : can_send path n = true) :
    can_send (on_bytes_received path rx) n = true := by
  cases hv : path.is_validated
  · obtain ⟨hno_ovf, h3x⟩ := can_send_unvalidated_bound path n hv hok
    have ⟨hmono, hsent, hval⟩ := on_bytes_received_monotone path rx
    have hmono' := UInt64.le_iff_toNat_le.mp hmono
    simp only [can_send, PATH_AMPLIFICATION_CAP, hval, hv, hsent, Bool.false_eq_true, ↓reduceIte,
               Id.run, pure, Pure.pure]
    have hnot_lt : ¬ (0xFFFFFFFFFFFFFFFF - path.bytes_sent < n) := by
      intro hlt
      have h1 := UInt64.lt_iff_toNat_lt.mp hlt
      have hs : path.bytes_sent.toNat < 2 ^ 64 := path.bytes_sent.toBitVec.isLt
      have hmax : (0xFFFFFFFFFFFFFFFF : UInt64).toNat = 2 ^ 64 - 1 := by decide
      rw [UInt64.toNat_sub_of_le _ _ (UInt64.le_iff_toNat_le.mpr (by omega)), hmax] at h1
      omega
    simp only [hnot_lt, ↓reduceIte, decide_eq_true_eq]
    have hsum : (path.bytes_sent + n).toNat = path.bytes_sent.toNat + n.toNat := by
      rw [UInt64.toNat_add, Nat.mod_eq_of_lt hno_ovf]
    by_cases hcap : (on_bytes_received path rx).bytes_received > 0x5555555555555555
    · simp only [hcap, ↓reduceIte]
      apply UInt64.le_iff_toNat_le.mpr
      have hmax : (0xFFFFFFFFFFFFFFFF : UInt64).toNat = 2 ^ 64 - 1 := by decide
      omega
    · simp only [hcap, ↓reduceIte]
      apply UInt64.le_iff_toNat_le.mpr
      have hcap' : (on_bytes_received path rx).bytes_received.toNat ≤ 0x5555555555555555 := by
        have hc : (0x5555555555555555 : UInt64).toNat = 0x5555555555555555 := by decide
        have hng : ¬ (0x5555555555555555 < (on_bytes_received path rx).bytes_received.toNat) := by
          intro hh; exact hcap (UInt64.lt_iff_toNat_lt.mpr (by omega))
        omega
      have hmul : (3 * (on_bytes_received path rx).bytes_received).toNat =
          3 * (on_bytes_received path rx).bytes_received.toNat := by
        have h3 : (3 : UInt64).toNat = 3 := by decide
        rw [UInt64.toNat_mul, h3, Nat.mod_eq_of_lt (by omega)]
      rw [hsum, hmul]
      omega
  · simp [can_send, on_bytes_received, hv, Id.run, pure, Pure.pure]

theorem can_send_zero_rx_blocked (path : PathState) (n : UInt64)
    (huv : path.is_validated = false) (hrx : path.bytes_received = 0) (hn : 0 < n) :
    can_send path n = false := by
  apply Classical.byContradiction
  intro hok
  have hok' : can_send path n = true := by cases h : can_send path n <;> simp_all
  have ⟨_, h3x⟩ := can_send_unvalidated_bound path n huv hok'
  rw [hrx] at h3x
  have hpos := UInt64.lt_iff_toNat_lt.mp hn
  have hz : (0 : UInt64).toNat = 0 := by decide
  omega

theorem validate_enables_send (path : PathState) (n : UInt64) :
    (validate path).is_validated = true ∧ can_send (validate path) n = true := by
  simp [validate, can_send, Id.run, pure, Pure.pure]

-- ---- Packet number reconstruction (RFC 9000 Appendix A.3) ----

theorem decode_pn_invalid_len (largest trunc : UInt64) (pn_len : UInt8)
    (h : ¬ (1 ≤ pn_len ∧ pn_len ≤ 4)) :
    decode_packet_number_checked largest trunc pn_len = (trunc, false) := by
  have hc : ((pn_len >= 1) && (pn_len <= 4)) = false := by
    by_cases h1 : (1 : UInt8) ≤ pn_len
    · have h2 : ¬ (pn_len ≤ 4) := fun hle => h ⟨h1, hle⟩
      simp [h1, h2]
    · simp [h1]
  simp [decode_packet_number_checked, hc, Id.run, pure, Pure.pure]

theorem decode_pn_largest_gt_max (largest trunc : UInt64) (pn_len : UInt8)
    (hlen : 1 ≤ pn_len ∧ pn_len ≤ 4) (hgt : QUIC_MAX_PN < largest) :
    decode_packet_number_checked largest trunc pn_len = (0, false) := by
  have hc : ((pn_len >= 1) && (pn_len <= 4)) = true := by simp [hlen.1, hlen.2]
  have hnl : ¬ (largest <= QUIC_MAX_PN) := by
    intro hle; exact Nat.lt_irrefl _ (Nat.lt_of_lt_of_le (UInt64.lt_iff_toNat_lt.mp hgt) (UInt64.le_iff_toNat_le.mp hle))
  simp [decode_packet_number_checked, hc, hnl, Id.run, pure, Pure.pure]

private theorem decode_pn_core_le_max (pn_win expected_pn pnhwin cand win_limit : UInt64)
    (hok : (if expected_pn >= pnhwin then
              if (cand <= expected_pn - pnhwin) && (cand < win_limit) then
                (cand + pn_win, decide (cand + pn_win <= QUIC_MAX_PN))
              else if (0xFFFFFFFFFFFFFFFF - expected_pn) >= pnhwin then
                if (cand > expected_pn + pnhwin) && (cand >= pn_win) then
                  (cand - pn_win, decide (cand - pn_win <= QUIC_MAX_PN))
                else (cand, decide (cand <= QUIC_MAX_PN))
              else (cand, decide (cand <= QUIC_MAX_PN))
            else if (0xFFFFFFFFFFFFFFFF - expected_pn) >= pnhwin then
              if (cand > expected_pn + pnhwin) && (cand >= pn_win) then
                (cand - pn_win, decide (cand - pn_win <= QUIC_MAX_PN))
              else (cand, decide (cand <= QUIC_MAX_PN))
            else (cand, decide (cand <= QUIC_MAX_PN))).2 = true) :
    (if expected_pn >= pnhwin then
       if (cand <= expected_pn - pnhwin) && (cand < win_limit) then
         (cand + pn_win, decide (cand + pn_win <= QUIC_MAX_PN))
       else if (0xFFFFFFFFFFFFFFFF - expected_pn) >= pnhwin then
         if (cand > expected_pn + pnhwin) && (cand >= pn_win) then
           (cand - pn_win, decide (cand - pn_win <= QUIC_MAX_PN))
         else (cand, decide (cand <= QUIC_MAX_PN))
       else (cand, decide (cand <= QUIC_MAX_PN))
     else if (0xFFFFFFFFFFFFFFFF - expected_pn) >= pnhwin then
       if (cand > expected_pn + pnhwin) && (cand >= pn_win) then
         (cand - pn_win, decide (cand - pn_win <= QUIC_MAX_PN))
       else (cand, decide (cand <= QUIC_MAX_PN))
     else (cand, decide (cand <= QUIC_MAX_PN))).1 ≤ QUIC_MAX_PN := by
  by_cases h6 : expected_pn >= pnhwin
  · simp only [h6, ↓reduceIte] at hok ⊢
    by_cases h7 : ((cand <= expected_pn - pnhwin) && (cand < win_limit)) = true
    · simp only [h7, ↓reduceIte] at hok ⊢; exact of_decide_eq_true hok
    · simp only [h7, Bool.false_eq_true, ↓reduceIte] at hok ⊢
      by_cases h8 : (0xFFFFFFFFFFFFFFFF - expected_pn) >= pnhwin
      · simp only [h8, ↓reduceIte] at hok ⊢
        by_cases h9 : ((cand > expected_pn + pnhwin) && (cand >= pn_win)) = true
        · simp only [h9, ↓reduceIte] at hok ⊢; exact of_decide_eq_true hok
        · simp only [h9, Bool.false_eq_true, ↓reduceIte] at hok ⊢; exact of_decide_eq_true hok
      · simp only [h8, ↓reduceIte] at hok ⊢; exact of_decide_eq_true hok
  · simp only [h6, ↓reduceIte] at hok ⊢
    by_cases h8 : (0xFFFFFFFFFFFFFFFF - expected_pn) >= pnhwin
    · simp only [h8, ↓reduceIte] at hok ⊢
      by_cases h9 : ((cand > expected_pn + pnhwin) && (cand >= pn_win)) = true
      · simp only [h9, ↓reduceIte] at hok ⊢; exact of_decide_eq_true hok
      · simp only [h9, Bool.false_eq_true, ↓reduceIte] at hok ⊢; exact of_decide_eq_true hok
    · simp only [h8, ↓reduceIte] at hok ⊢; exact of_decide_eq_true hok

theorem decode_pn_ok_le_max (largest trunc : UInt64) (pn_len : UInt8)
    (hok : (decode_packet_number_checked largest trunc pn_len).2 = true) :
    (decode_packet_number_checked largest trunc pn_len).1 ≤ QUIC_MAX_PN := by
  unfold decode_packet_number_checked at hok ⊢
  simp only [Id.run, pure, Pure.pure] at hok ⊢
  by_cases h1 : (pn_len >= 1 && pn_len <= 4) = true
  · simp only [h1, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hok ⊢
    by_cases h2 : largest <= QUIC_MAX_PN
    · simp only [h2, decide_true, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hok ⊢
      by_cases h3 : trunc <= QUIC_MAX_PN
      · simp only [h3, decide_true, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hok ⊢
        generalize Hiss.shl (1 : UInt64) (Hiss.shl (Hiss.cast pn_len : UInt64) 3) = pn_win at hok ⊢
        by_cases h4 : trunc < pn_win
        · simp only [h4, decide_true, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hok ⊢
          by_cases h5 : (0xFFFFFFFFFFFFFFFF - largest) >= 1
          · simp only [h5, decide_true, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hok ⊢
            exact decode_pn_core_le_max pn_win (largest + 1) (Hiss.shr pn_win 1)
              (((largest + 1) &&& ~~~(pn_win - 1)) ||| trunc) (QUIC_PN_LIMIT - pn_win) hok
          · simp only [h5, decide_false, Bool.not_false, ↓reduceIte] at hok
            cases hok
        · simp only [h4, decide_false, Bool.not_false, ↓reduceIte] at hok
          cases hok
      · simp only [h3, decide_false, Bool.not_false, ↓reduceIte] at hok
        cases hok
    · simp only [h2, decide_false, Bool.not_false, ↓reduceIte] at hok
      cases hok
  · simp only [Bool.eq_false_iff.mpr h1, Bool.not_false, ↓reduceIte] at hok
    cases hok

theorem decode_packet_number_eq_fst (largest trunc : UInt64) (pn_len : UInt8)
    (hlen : 1 ≤ pn_len ∧ pn_len ≤ 4) :
    decode_packet_number largest trunc pn_len = (decode_packet_number_checked largest trunc pn_len).1 := by
  have hc : ((pn_len >= 1) && (pn_len <= 4)) = true := by simp [hlen.1, hlen.2]
  simp [decode_packet_number, hc, Id.run, pure, Pure.pure]

private theorem pn_len_cases (pn_len : UInt8) (h : 1 ≤ pn_len ∧ pn_len ≤ 4) :
    pn_len = 1 ∨ pn_len = 2 ∨ pn_len = 3 ∨ pn_len = 4 := by
  have h1 := UInt8.le_iff_toNat_le.mp h.1
  have h2 := UInt8.le_iff_toNat_le.mp h.2
  have eq_n : ∀ c : UInt8, pn_len.toNat = c.toNat → pn_len = c := fun c hc =>
    UInt8.eq_of_toBitVec_eq (BitVec.eq_of_toNat_eq hc)
  have hval : pn_len.toNat = 1 ∨ pn_len.toNat = 2 ∨ pn_len.toNat = 3 ∨ pn_len.toNat = 4 := by
    change 1 ≤ pn_len.toNat at h1; change pn_len.toNat ≤ 4 at h2; omega
  rcases hval with hv | hv | hv | hv
  · exact Or.inl (eq_n 1 hv)
  · exact Or.inr (Or.inl (eq_n 2 hv))
  · exact Or.inr (Or.inr (Or.inl (eq_n 3 hv)))
  · exact Or.inr (Or.inr (Or.inr (eq_n 4 hv)))

private theorem shl_1_8 : Hiss.shl (1 : UInt64) 8 = 0x100 := by
  rw [shl_u64_nat_eq, show UInt64.ofNat (8 % 64) = 8 by decide]
  apply UInt64.eq_of_toBitVec_eq; apply BitVec.eq_of_toNat_eq
  simp [BitVec.toNat_shiftLeft, Nat.shiftLeft_eq]
private theorem shl_1_16 : Hiss.shl (1 : UInt64) 16 = 0x10000 := by
  rw [shl_u64_nat_eq, show UInt64.ofNat (16 % 64) = 16 by decide]
  apply UInt64.eq_of_toBitVec_eq; apply BitVec.eq_of_toNat_eq
  simp [BitVec.toNat_shiftLeft, Nat.shiftLeft_eq]
private theorem shl_1_24 : Hiss.shl (1 : UInt64) 24 = 0x1000000 := by
  rw [shl_u64_nat_eq, show UInt64.ofNat (24 % 64) = 24 by decide]
  apply UInt64.eq_of_toBitVec_eq; apply BitVec.eq_of_toNat_eq
  simp [BitVec.toNat_shiftLeft, Nat.shiftLeft_eq]
private theorem shl_1_32 : Hiss.shl (1 : UInt64) 32 = 0x100000000 := by
  rw [shl_u64_nat_eq, show UInt64.ofNat (32 % 64) = 32 by decide]
  apply UInt64.eq_of_toBitVec_eq; apply BitVec.eq_of_toNat_eq
  simp [BitVec.toNat_shiftLeft, Nat.shiftLeft_eq]
private theorem shl_cast_1_3 : Hiss.shl (Hiss.cast (1 : UInt8) : UInt64) 3 = 8 := by
  rw [shl_u64_nat_eq, cast_u8_u64_eq, show UInt64.ofNat (3 % 64) = 3 by decide]
  apply UInt64.eq_of_toBitVec_eq; apply BitVec.eq_of_toNat_eq
  simp [BitVec.toNat_shiftLeft, Nat.shiftLeft_eq]
private theorem shl_cast_2_3 : Hiss.shl (Hiss.cast (2 : UInt8) : UInt64) 3 = 16 := by
  rw [shl_u64_nat_eq, cast_u8_u64_eq, show UInt64.ofNat (3 % 64) = 3 by decide]
  apply UInt64.eq_of_toBitVec_eq; apply BitVec.eq_of_toNat_eq
  simp [BitVec.toNat_shiftLeft, Nat.shiftLeft_eq]
private theorem shl_cast_3_3 : Hiss.shl (Hiss.cast (3 : UInt8) : UInt64) 3 = 24 := by
  rw [shl_u64_nat_eq, cast_u8_u64_eq, show UInt64.ofNat (3 % 64) = 3 by decide]
  apply UInt64.eq_of_toBitVec_eq; apply BitVec.eq_of_toNat_eq
  simp [BitVec.toNat_shiftLeft, Nat.shiftLeft_eq]
private theorem shl_cast_4_3 : Hiss.shl (Hiss.cast (4 : UInt8) : UInt64) 3 = 32 := by
  rw [shl_u64_nat_eq, cast_u8_u64_eq, show UInt64.ofNat (3 % 64) = 3 by decide]
  apply UInt64.eq_of_toBitVec_eq; apply BitVec.eq_of_toNat_eq
  simp [BitVec.toNat_shiftLeft, Nat.shiftLeft_eq]

/-- When `decode_packet_number_checked` succeeds, the reconstructed PN keeps the truncated
low `8 * pn_len` bits verbatim (RFC 9000 Appendix A.3). -/
private theorem add_sub_win_mod (x win : UInt64) (hwin_pos : 0 < win.toNat)
    (hpow : ∃ k : Nat, win.toNat = 2 ^ k ∧ k < 64) :
    (x + win) &&& (win - 1) = x &&& (win - 1) ∧
    (win ≤ x → (x - win) &&& (win - 1) = x &&& (win - 1)) := by
  obtain ⟨k, hwk, hk⟩ := hpow
  have hmask : ∀ y : UInt64, (y &&& (win - 1)).toNat = y.toNat % 2 ^ k := by
    intro y
    change (y.toBitVec &&& (win - 1).toBitVec).toNat = y.toNat % 2 ^ k
    have hm_eq : (win - 1).toNat = 2 ^ k - 1 := by
      have h1 : (1 : UInt64).toNat = 1 := by decide
      rw [UInt64.toNat_sub_of_le _ _ (UInt64.le_iff_toNat_le.mpr (by omega)), hwk, h1]
    change y.toBitVec.toNat &&& (win - 1).toBitVec.toNat = y.toNat % 2 ^ k
    rw [show (win - 1).toBitVec.toNat = 2 ^ k - 1 from hm_eq]
    exact Nat.and_two_pow_sub_one_eq_mod y.toNat k
  constructor
  · apply UInt64.eq_of_toBitVec_eq; apply BitVec.eq_of_toNat_eq
    change ((x + win) &&& (win - 1)).toNat = (x &&& (win - 1)).toNat
    rw [hmask, hmask, UInt64.toNat_add, hwk]
    have hdvd : 2 ^ k ∣ 2 ^ 64 := Nat.pow_dvd_pow 2 (Nat.le_of_lt hk)
    change (x.toNat + 2 ^ k) % 2 ^ 64 % 2 ^ k = x.toNat % 2 ^ k
    rw [Nat.mod_mod_of_dvd _ hdvd, Nat.add_mod_right]
  · intro hle
    apply UInt64.eq_of_toBitVec_eq; apply BitVec.eq_of_toNat_eq
    change ((x - win) &&& (win - 1)).toNat = (x &&& (win - 1)).toNat
    rw [hmask, hmask, UInt64.toNat_sub_of_le _ _ hle, hwk]
    have hxn : win.toNat ≤ x.toNat := UInt64.le_iff_toNat_le.mp hle
    rw [← Nat.add_mod_right (x.toNat - 2 ^ k) (2 ^ k), show x.toNat - 2 ^ k + 2 ^ k = x.toNat by omega]

private theorem cand_and_mask (exp trunc win : UInt64) (k : Nat) (hk : k < 64)
    (hwk : win.toNat = 2 ^ k) (ht : trunc < win) :
    ((exp &&& ~~~(win - 1)) ||| trunc) &&& (win - 1) = trunc := by
  have hm_nat : (win - 1).toNat = 2 ^ k - 1 := by
    have h1 : (1 : UInt64).toNat = 1 := by decide
    rw [UInt64.toNat_sub_of_le _ _ (UInt64.le_iff_toNat_le.mpr (by have := Nat.two_pow_pos k; omega)), hwk, h1]
  have hdist : ((exp &&& ~~~(win - 1)) ||| trunc) &&& (win - 1) = trunc &&& (win - 1) := by
    apply UInt64.eq_of_toBitVec_eq; apply BitVec.eq_of_getLsbD_eq; intro i hi
    change (((exp.toBitVec &&& ~~~(win - 1).toBitVec) ||| trunc.toBitVec) &&& (win - 1).toBitVec).getLsbD i =
      (trunc.toBitVec &&& (win - 1).toBitVec).getLsbD i
    simp only [BitVec.getLsbD_and, BitVec.getLsbD_or, BitVec.getLsbD_not, hi, decide_true, Bool.true_and]
    cases (win - 1).toBitVec.getLsbD i <;> simp
  rw [hdist]
  apply UInt64.eq_of_toBitVec_eq; apply BitVec.eq_of_toNat_eq
  change trunc.toNat &&& (win - 1).toNat = trunc.toNat
  rw [hm_nat, Nat.and_two_pow_sub_one_eq_mod]
  exact Nat.mod_eq_of_lt (by have := UInt64.lt_iff_toNat_lt.mp ht; omega)

private theorem decode_pn_core_low_bits (pn_win expected_pn pnhwin cand win_limit trunc : UInt64)
    (hadd : (cand + pn_win) &&& (pn_win - 1) = trunc)
    (hsub : pn_win ≤ cand → (cand - pn_win) &&& (pn_win - 1) = trunc)
    (hcand : cand &&& (pn_win - 1) = trunc) :
    (if expected_pn >= pnhwin then
       if (cand <= expected_pn - pnhwin) && (cand < win_limit) then
         (cand + pn_win, decide (cand + pn_win <= QUIC_MAX_PN))
       else if (0xFFFFFFFFFFFFFFFF - expected_pn) >= pnhwin then
         if (cand > expected_pn + pnhwin) && (cand >= pn_win) then
           (cand - pn_win, decide (cand - pn_win <= QUIC_MAX_PN))
         else (cand, decide (cand <= QUIC_MAX_PN))
       else (cand, decide (cand <= QUIC_MAX_PN))
     else if (0xFFFFFFFFFFFFFFFF - expected_pn) >= pnhwin then
       if (cand > expected_pn + pnhwin) && (cand >= pn_win) then
         (cand - pn_win, decide (cand - pn_win <= QUIC_MAX_PN))
       else (cand, decide (cand <= QUIC_MAX_PN))
     else (cand, decide (cand <= QUIC_MAX_PN))).1 &&& (pn_win - 1) = trunc := by
  by_cases h6 : expected_pn >= pnhwin
  · simp only [h6, ↓reduceIte]
    by_cases h7 : ((cand <= expected_pn - pnhwin) && (cand < win_limit)) = true
    · simp only [h7, ↓reduceIte]; exact hadd
    · simp only [h7, Bool.false_eq_true, ↓reduceIte]
      by_cases h8 : (0xFFFFFFFFFFFFFFFF - expected_pn) >= pnhwin
      · simp only [h8, ↓reduceIte]
        by_cases h9 : ((cand > expected_pn + pnhwin) && (cand >= pn_win)) = true
        · simp only [h9, ↓reduceIte]
          exact hsub (of_decide_eq_true (Bool.and_eq_true _ _ |>.mp h9).2)
        · simp only [h9, Bool.false_eq_true, ↓reduceIte]; exact hcand
      · simp only [h8, ↓reduceIte]; exact hcand
  · simp only [h6, ↓reduceIte]
    by_cases h8 : (0xFFFFFFFFFFFFFFFF - expected_pn) >= pnhwin
    · simp only [h8, ↓reduceIte]
      by_cases h9 : ((cand > expected_pn + pnhwin) && (cand >= pn_win)) = true
      · simp only [h9, ↓reduceIte]
        exact hsub (of_decide_eq_true (Bool.and_eq_true _ _ |>.mp h9).2)
      · simp only [h9, Bool.false_eq_true, ↓reduceIte]; exact hcand
    · simp only [h8, ↓reduceIte]; exact hcand

private theorem pn_len_win_pow (pn_len : UInt8) (hlen : 1 ≤ pn_len ∧ pn_len ≤ 4) :
    ∃ k : Nat, k < 64 ∧ (Hiss.shl (1 : UInt64) (Hiss.shl (Hiss.cast pn_len : UInt64) 3)).toNat = 2 ^ k := by
  rcases pn_len_cases pn_len hlen with rfl | rfl | rfl | rfl
  · refine ⟨8, by omega, ?_⟩
    have hc : Hiss.shl (Hiss.cast (1 : UInt8) : UInt64) 3 = 8 := shl_cast_1_3
    have hv : Hiss.shl (1 : UInt64) (8 : UInt64) = 0x100 := by
      simpa [Hiss.shl, ShiftCount.toIntCount] using shl_1_8
    change (Hiss.shl (1 : UInt64) (Hiss.shl (Hiss.cast (1 : UInt8) : UInt64) 3)).toNat = 2 ^ 8
    rw [hc, hv]; decide
  · refine ⟨16, by omega, ?_⟩
    have hc : Hiss.shl (Hiss.cast (2 : UInt8) : UInt64) 3 = 16 := shl_cast_2_3
    have hv : Hiss.shl (1 : UInt64) (16 : UInt64) = 0x10000 := by
      simpa [Hiss.shl, ShiftCount.toIntCount] using shl_1_16
    change (Hiss.shl (1 : UInt64) (Hiss.shl (Hiss.cast (2 : UInt8) : UInt64) 3)).toNat = 2 ^ 16
    rw [hc, hv]; decide
  · refine ⟨24, by omega, ?_⟩
    have hc : Hiss.shl (Hiss.cast (3 : UInt8) : UInt64) 3 = 24 := shl_cast_3_3
    have hv : Hiss.shl (1 : UInt64) (24 : UInt64) = 0x1000000 := by
      simpa [Hiss.shl, ShiftCount.toIntCount] using shl_1_24
    change (Hiss.shl (1 : UInt64) (Hiss.shl (Hiss.cast (3 : UInt8) : UInt64) 3)).toNat = 2 ^ 24
    rw [hc, hv]; decide
  · refine ⟨32, by omega, ?_⟩
    have hc : Hiss.shl (Hiss.cast (4 : UInt8) : UInt64) 3 = 32 := shl_cast_4_3
    have hv : Hiss.shl (1 : UInt64) (32 : UInt64) = 0x100000000 := by
      simpa [Hiss.shl, ShiftCount.toIntCount] using shl_1_32
    change (Hiss.shl (1 : UInt64) (Hiss.shl (Hiss.cast (4 : UInt8) : UInt64) 3)).toNat = 2 ^ 32
    rw [hc, hv]; decide

theorem decode_pn_ok_low_bits (largest trunc : UInt64) (pn_len : UInt8)
    (hlen : 1 ≤ pn_len ∧ pn_len ≤ 4)
    (hok : (decode_packet_number_checked largest trunc pn_len).2 = true) :
    (decode_packet_number_checked largest trunc pn_len).1 &&&
      (Hiss.shl (1 : UInt64) (Hiss.shl (Hiss.cast pn_len : UInt64) 3) - 1) = trunc := by
  have hpow := pn_len_win_pow pn_len hlen
  have h1 : (pn_len >= 1 && pn_len <= 4) = true := by simp [hlen.1, hlen.2]
  unfold decode_packet_number_checked at hok ⊢
  simp only [Id.run, pure, Pure.pure, h1, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hok ⊢
  generalize Hiss.shl (1 : UInt64) (Hiss.shl (Hiss.cast pn_len : UInt64) 3) = pn_win at hok hpow ⊢
  obtain ⟨k, hk, hwk⟩ := hpow
  by_cases h2 : largest <= QUIC_MAX_PN
  · simp only [h2, decide_true, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hok ⊢
    by_cases h3 : trunc <= QUIC_MAX_PN
    · simp only [h3, decide_true, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hok ⊢
      by_cases h4 : trunc < pn_win
      · simp only [h4, decide_true, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hok ⊢
        by_cases h5 : (0xFFFFFFFFFFFFFFFF - largest) >= 1
        · simp only [h5, decide_true, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
          have hcand := cand_and_mask (largest + 1) trunc pn_win k hk hwk h4
          have ⟨hadd, hsub⟩ := add_sub_win_mod (((largest + 1) &&& ~~~(pn_win - 1)) ||| trunc) pn_win
            (by have := Nat.two_pow_pos k; omega) ⟨k, hwk, hk⟩
          exact decode_pn_core_low_bits pn_win (largest + 1) (Hiss.shr pn_win 1)
            (((largest + 1) &&& ~~~(pn_win - 1)) ||| trunc) (QUIC_PN_LIMIT - pn_win) trunc
            (hadd.trans hcand) (fun hge => (hsub hge).trans hcand) hcand
        · simp only [h5, decide_false, Bool.not_false, ↓reduceIte] at hok
          cases hok
      · simp only [h4, decide_false, Bool.not_false, ↓reduceIte] at hok
        cases hok
    · simp only [h3, decide_false, Bool.not_false, ↓reduceIte] at hok
      cases hok
  · simp only [h2, decide_false, Bool.not_false, ↓reduceIte] at hok
    cases hok

/-- Algebraic RFC 9000 Appendix A.3 half-window round-trip helper (no SAT solver calls). -/
private theorem pn_roundtrip_alg (largest full_pn win : UInt64) (k : Nat)
    (hk1 : 1 ≤ k) (hk32 : k ≤ 32) (hwk : win.toNat = 2 ^ k)
    (hhi_bits : ∀ x : UInt64, (x &&& ~~~(win - 1)).toNat = (x.toNat / 2 ^ k) * 2 ^ k)
    (hor_add : ∀ x y : UInt64,
      ((x &&& ~~~(win - 1)) ||| (y &&& (win - 1))) = (x &&& ~~~(win - 1)) + (y &&& (win - 1)))
    (hl : largest ≤ QUIC_MAX_PN) (hf : full_pn ≤ QUIC_MAX_PN)
    (hlo : largest.toNat + 1 < full_pn.toNat + 2 ^ (k - 1))
    (hhi : full_pn.toNat ≤ largest.toNat + 1 + 2 ^ (k - 1)) :
    let trunc := full_pn &&& (win - 1)
    let expected_pn := largest + 1
    let pnhwin := Hiss.shr win 1
    let candidate_pn := (expected_pn &&& ~~~(win - 1)) ||| trunc
    let win_limit := QUIC_PN_LIMIT - win
    (if !(largest <= QUIC_MAX_PN) then (0, false)
     else if !(trunc <= QUIC_MAX_PN) then (0, false)
     else if !(trunc < win) then (0, false)
     else if !((0xFFFFFFFFFFFFFFFF - largest) >= 1) then (0, false)
     else if expected_pn >= pnhwin then
       if (candidate_pn <= expected_pn - pnhwin) && (candidate_pn < win_limit) then
         (candidate_pn + win, candidate_pn + win <= QUIC_MAX_PN)
       else if (0xFFFFFFFFFFFFFFFF - expected_pn) >= pnhwin then
         if (candidate_pn > expected_pn + pnhwin) && (candidate_pn >= win) then
           (candidate_pn - win, candidate_pn - win <= QUIC_MAX_PN)
         else (candidate_pn, candidate_pn <= QUIC_MAX_PN)
       else (candidate_pn, candidate_pn <= QUIC_MAX_PN)
     else if (0xFFFFFFFFFFFFFFFF - expected_pn) >= pnhwin then
       if (candidate_pn > expected_pn + pnhwin) && (candidate_pn >= win) then
         (candidate_pn - win, candidate_pn - win <= QUIC_MAX_PN)
       else (candidate_pn, candidate_pn <= QUIC_MAX_PN)
     else (candidate_pn, candidate_pn <= QUIC_MAX_PN)) = (full_pn, true) := by
  dsimp only
  have hmax_n : QUIC_MAX_PN.toNat = 2 ^ 62 - 1 := by decide
  have hlim_n : QUIC_PN_LIMIT.toNat = 2 ^ 62 := by
    have : QUIC_PN_LIMIT = 0x4000000000000000 := by
      unfold QUIC_PN_LIMIT
      rw [shl_u64_nat_eq, show UInt64.ofNat (62 % 64) = 62 by decide]
      apply UInt64.eq_of_toBitVec_eq; apply BitVec.eq_of_toNat_eq
      simp [BitVec.toNat_shiftLeft, Nat.shiftLeft_eq]
    rw [this]; decide
  have hwin_eq_2half : 2 ^ k = 2 * 2 ^ (k - 1) := by
    have hk_pow : 2 ^ k = 2 ^ ((k - 1) + 1) := congrArg (2 ^ ·) (by omega)
    rw [hk_pow, Nat.pow_succ]
    omega
  have hwin_le : 2 ^ k ≤ 2 ^ 32 := Nat.pow_le_pow_right (by omega) hk32
  have hwin_pos : 0 < 2 ^ k := Nat.two_pow_pos k
  have hhalf_pos : 0 < 2 ^ (k - 1) := Nat.two_pow_pos (k - 1)
  have hl_n : largest.toNat ≤ 2 ^ 62 - 1 := by
    have := UInt64.le_iff_toNat_le.mp hl; omega
  have hf_n : full_pn.toNat ≤ 2 ^ 62 - 1 := by
    have := UInt64.le_iff_toNat_le.mp hf; omega
  have htrunc_n : (full_pn &&& (win - 1)).toNat = full_pn.toNat % 2 ^ k := by
    have hm_n : (win - 1).toNat = 2 ^ k - 1 := by
      have h1 : (1 : UInt64).toNat = 1 := by decide
      rw [UInt64.toNat_sub_of_le _ _ (UInt64.le_iff_toNat_le.mpr (by omega)), hwk, h1]
    change full_pn.toNat &&& (win - 1).toNat = full_pn.toNat % 2 ^ k
    rw [hm_n, Nat.and_two_pow_sub_one_eq_mod]
  have htrunc_lt : full_pn &&& (win - 1) < win :=
    UInt64.lt_iff_toNat_lt.mpr (by rw [htrunc_n, hwk]; exact Nat.mod_lt _ hwin_pos)
  have htrunc_le_max : full_pn &&& (win - 1) ≤ QUIC_MAX_PN :=
    UInt64.le_iff_toNat_le.mpr (by have := UInt64.lt_iff_toNat_lt.mp htrunc_lt; omega)
  have hroom_1 : (0xFFFFFFFFFFFFFFFF - largest) >= 1 := by
    apply UInt64.le_iff_toNat_le.mpr
    have hm : (0xFFFFFFFFFFFFFFFF : UInt64).toNat = 2 ^ 64 - 1 := by decide
    have h1 : (1 : UInt64).toNat = 1 := by decide
    rw [UInt64.toNat_sub_of_le _ _ (UInt64.le_iff_toNat_le.mpr (by omega)), hm, h1]; omega
  simp only [hl, htrunc_le_max, htrunc_lt, hroom_1, decide_true, Bool.not_true,
             Bool.false_eq_true, ↓reduceIte]
  have hexp_n : (largest + 1).toNat = largest.toNat + 1 := by
    have h1 : (1 : UInt64).toNat = 1 := by decide
    rw [UInt64.toNat_add, h1, Nat.mod_eq_of_lt (by omega)]
  have hpnh_n : (Hiss.shr win 1).toNat = 2 ^ (k - 1) := by
    have hsh : (Hiss.shr win 1).toNat = win.toNat / 2 := by
      unfold Hiss.shr
      simp only [goose_int_toInt_u64, shift_count_nat]
      change (BitVec.ofInt 64 (Int.fdiv (win.toNat : Int) ((2 ^ ((1 : Int).emod (64 : Int)).toNat : Nat) : Int))).toNat = win.toNat / 2
      rw [show ((1 : Int).emod (64 : Int)).toNat = 1 by decide,
          show (2 ^ 1 : Nat) = 2 by rfl,
          Int.fdiv_eq_ediv_of_nonneg (win.toNat : Int) (Int.natCast_nonneg 2),
          ← Int.natCast_ediv, BitVec.ofInt_natCast, BitVec.toNat_ofNat]
      exact Nat.mod_eq_of_lt (Nat.lt_of_le_of_lt (Nat.div_le_self _ _) win.toBitVec.isLt)
    omega
  have hhi_bits_n : ((largest + 1) &&& ~~~(win - 1)).toNat = ((largest + 1).toNat / 2 ^ k) * 2 ^ k :=
    hhi_bits (largest + 1)
  have hcand_n : (((largest + 1) &&& ~~~(win - 1)) ||| (full_pn &&& (win - 1))).toNat =
      ((largest + 1).toNat / 2 ^ k) * 2 ^ k + full_pn.toNat % 2 ^ k := by
    rw [hor_add, UInt64.toNat_add, hhi_bits_n, htrunc_n]
    have hle_div := Nat.div_mul_le_self (largest + 1).toNat (2 ^ k)
    have hmf := Nat.mod_lt full_pn.toNat hwin_pos
    exact Nat.mod_eq_of_lt (by omega)
  have hroom_up : (0xFFFFFFFFFFFFFFFF - (largest + 1)) >= Hiss.shr win 1 := by
    apply UInt64.le_iff_toNat_le.mpr
    have hm : (0xFFFFFFFFFFFFFFFF : UInt64).toNat = 2 ^ 64 - 1 := by decide
    rw [UInt64.toNat_sub_of_le _ _ (UInt64.le_iff_toNat_le.mpr (by omega)), hm, hpnh_n, hexp_n]
    omega
  have hcand_eq_mod : (((largest + 1) &&& ~~~(win - 1)) ||| (full_pn &&& (win - 1))).toNat % 2 ^ k =
      full_pn.toNat % 2 ^ k := by
    rw [hcand_n, Nat.add_comm, Nat.add_mul_mod_self_right, Nat.mod_mod]
  have hcand_bound :
      ((largest + 1).toNat < (((largest + 1) &&& ~~~(win - 1)) ||| (full_pn &&& (win - 1))).toNat + 2 ^ k) ∧
      ((((largest + 1) &&& ~~~(win - 1)) ||| (full_pn &&& (win - 1))).toNat < (largest + 1).toNat + 2 ^ k) := by
    rw [hcand_n]
    have hq := Nat.div_add_mod (largest + 1).toNat (2 ^ k)
    have hmr := Nat.mod_lt (largest + 1).toNat hwin_pos
    have hmf := Nat.mod_lt full_pn.toNat hwin_pos
    have hcomm : ((largest + 1).toNat / 2 ^ k) * 2 ^ k = 2 ^ k * ((largest + 1).toNat / 2 ^ k) :=
      Nat.mul_comm _ _
    omega
  have hdiff_win :
      let cand_n := (((largest + 1) &&& ~~~(win - 1)) ||| (full_pn &&& (win - 1))).toNat
      cand_n = full_pn.toNat ∨ cand_n + 2 ^ k = full_pn.toNat ∨ cand_n = full_pn.toNat + 2 ^ k := by
    dsimp only
    let cn := (((largest + 1) &&& ~~~(win - 1)) ||| (full_pn &&& (win - 1))).toNat
    change cn = full_pn.toNat ∨ cn + 2 ^ k = full_pn.toNat ∨ cn = full_pn.toNat + 2 ^ k
    have hqc := Nat.div_add_mod cn (2 ^ k)
    have hqf := Nat.div_add_mod full_pn.toNat (2 ^ k)
    have hm_eq : cn % 2 ^ k = full_pn.toNat % 2 ^ k := hcand_eq_mod
    have ⟨hb1, hb2⟩ := hcand_bound
    have hlt1 : cn < full_pn.toNat + 2 * 2 ^ k := by omega
    have hlt2 : full_pn.toNat < cn + 2 * 2 ^ k := by omega
    by_cases hqeq : cn / 2 ^ k = full_pn.toNat / 2 ^ k
    · exact Or.inl (by rw [← hqc, ← hqf, hqeq, hm_eq])
    · by_cases hqlt : cn / 2 ^ k < full_pn.toNat / 2 ^ k
      · have hq1 : full_pn.toNat / 2 ^ k = cn / 2 ^ k + 1 := by
          apply Classical.byContradiction
          intro hne
          have hge2 : cn / 2 ^ k + 2 ≤ full_pn.toNat / 2 ^ k := by omega
          have hm2 := Nat.mul_le_mul_left (2 ^ k) hge2
          have : 2 ^ k * (cn / 2 ^ k + 2) = 2 ^ k * (cn / 2 ^ k) + 2 * 2 ^ k := by
            rw [Nat.mul_add, Nat.mul_comm (2 ^ k) 2]
          omega
        exact Or.inr (Or.inl (by
          rw [← hqc, ← hqf, hq1, hm_eq, Nat.mul_add, Nat.mul_one]
          omega))
      · have hqgt : full_pn.toNat / 2 ^ k < cn / 2 ^ k := by omega
        have hq1 : cn / 2 ^ k = full_pn.toNat / 2 ^ k + 1 := by
          apply Classical.byContradiction
          intro hne
          have hge2 : full_pn.toNat / 2 ^ k + 2 ≤ cn / 2 ^ k := by omega
          have hm2 := Nat.mul_le_mul_left (2 ^ k) hge2
          have : 2 ^ k * (full_pn.toNat / 2 ^ k + 2) = 2 ^ k * (full_pn.toNat / 2 ^ k) + 2 * 2 ^ k := by
            rw [Nat.mul_add, Nat.mul_comm (2 ^ k) 2]
          omega
        exact Or.inr (Or.inr (by
          rw [← hqc, ← hqf, hq1, hm_eq, Nat.mul_add, Nat.mul_one]
          omega))
  have hlim_val : (QUIC_PN_LIMIT - win).toNat = 2 ^ 62 - 2 ^ k := by
    rw [UInt64.toNat_sub_of_le _ _ (UInt64.le_iff_toNat_le.mpr (by omega)), hlim_n, hwk]
  let cand := ((largest + 1) &&& ~~~(win - 1)) ||| (full_pn &&& (win - 1))
  change (if largest + 1 >= Hiss.shr win 1 then
      if (cand <= largest + 1 - Hiss.shr win 1) && (cand < QUIC_PN_LIMIT - win) then
        (cand + win, decide (cand + win <= QUIC_MAX_PN))
      else if (0xFFFFFFFFFFFFFFFF - (largest + 1)) >= Hiss.shr win 1 then
        if (cand > largest + 1 + Hiss.shr win 1) && (cand >= win) then
          (cand - win, decide (cand - win <= QUIC_MAX_PN))
        else (cand, decide (cand <= QUIC_MAX_PN))
      else (cand, decide (cand <= QUIC_MAX_PN))
    else if (0xFFFFFFFFFFFFFFFF - (largest + 1)) >= Hiss.shr win 1 then
      if (cand > largest + 1 + Hiss.shr win 1) && (cand >= win) then
        (cand - win, decide (cand - win <= QUIC_MAX_PN))
      else (cand, decide (cand <= QUIC_MAX_PN))
    else (cand, decide (cand <= QUIC_MAX_PN))) = (full_pn, true)
  have hcand_val : cand.toNat = full_pn.toNat ∨ cand.toNat + 2 ^ k = full_pn.toNat ∨ cand.toNat = full_pn.toNat + 2 ^ k :=
    hdiff_win
  have hupper_n : (largest + 1 + Hiss.shr win 1).toNat = largest.toNat + 1 + 2 ^ (k - 1) := by
    rw [UInt64.toNat_add, hexp_n, hpnh_n, Nat.mod_eq_of_lt (by omega)]
  rcases hcand_val with heq | hminus | hplus
  · have hcf : cand = full_pn := UInt64.eq_of_toBitVec_eq (BitVec.eq_of_toNat_eq heq)
    have hnot_hi : ¬ (cand > largest + 1 + Hiss.shr win 1) := by
      intro hh; have := UInt64.lt_iff_toNat_lt.mp hh; omega
    by_cases hge : largest + 1 >= Hiss.shr win 1
    · have hlow_n : (largest + 1 - Hiss.shr win 1).toNat = largest.toNat + 1 - 2 ^ (k - 1) := by
        rw [UInt64.toNat_sub_of_le _ _ hge, hexp_n, hpnh_n]
      have hnot_lo : ¬ (cand <= largest + 1 - Hiss.shr win 1) := by
        intro hh
        have hge' : 2 ^ (k - 1) ≤ largest.toNat + 1 := by
          have := UInt64.le_iff_toNat_le.mp hge
          rw [hexp_n, hpnh_n] at this
          exact this
        have hle' := UInt64.le_iff_toNat_le.mp hh
        rw [hlow_n] at hle'
        omega
      simp only [hge, hnot_lo, hroom_up, hnot_hi, ↓reduceIte,
                 Bool.false_and, Bool.false_eq_true, decide_true, decide_false]
      rw [hcf]
      simp only [hf, decide_true]
    · simp only [hge, hroom_up, hnot_hi, ↓reduceIte,
                 Bool.false_and, Bool.false_eq_true, decide_true, decide_false]
      rw [hcf]
      simp only [hf, decide_true]
  · have hge : largest + 1 >= Hiss.shr win 1 := UInt64.le_iff_toNat_le.mpr (by omega)
    have hlow_n : (largest + 1 - Hiss.shr win 1).toNat = largest.toNat + 1 - 2 ^ (k - 1) := by
      rw [UInt64.toNat_sub_of_le _ _ hge, hexp_n, hpnh_n]
    have hle_lo : cand <= largest + 1 - Hiss.shr win 1 :=
      UInt64.le_iff_toNat_le.mpr (by rw [hlow_n]; omega)
    have hlt_lim : cand < QUIC_PN_LIMIT - win :=
      UInt64.lt_iff_toNat_lt.mpr (by rw [hlim_val]; omega)
    have hres : cand + win = full_pn := UInt64.eq_of_toBitVec_eq (BitVec.eq_of_toNat_eq (by
      change (cand + win).toNat = full_pn.toNat
      rw [UInt64.toNat_add, hwk, Nat.mod_eq_of_lt (by omega)]; exact hminus))
    simp only [hge, hle_lo, hlt_lim, ↓reduceIte, Bool.and_self, decide_true]
    rw [hres]; simp only [hf, decide_true]
  · have hgt_hi : cand > largest + 1 + Hiss.shr win 1 :=
      UInt64.lt_iff_toNat_lt.mpr (by rw [hupper_n]; omega)
    have hge_win : cand >= win := UInt64.le_iff_toNat_le.mpr (by omega)
    have hres : cand - win = full_pn := UInt64.eq_of_toBitVec_eq (BitVec.eq_of_toNat_eq (by
      change (cand - win).toNat = full_pn.toNat
      rw [UInt64.toNat_sub_of_le _ _ hge_win, hwk]; omega))
    by_cases hge : largest + 1 >= Hiss.shr win 1
    · have hlow_n : (largest + 1 - Hiss.shr win 1).toNat = largest.toNat + 1 - 2 ^ (k - 1) := by
        rw [UInt64.toNat_sub_of_le _ _ hge, hexp_n, hpnh_n]
      have hnot_lo : ¬ (cand <= largest + 1 - Hiss.shr win 1) := by
        intro hh
        have hge' : 2 ^ (k - 1) ≤ largest.toNat + 1 := by
          have := UInt64.le_iff_toNat_le.mp hge
          rw [hexp_n, hpnh_n] at this
          exact this
        have hle' := UInt64.le_iff_toNat_le.mp hh
        rw [hlow_n] at hle'
        omega
      simp only [hge, hnot_lo, hroom_up, hgt_hi, hge_win, ↓reduceIte,
                 Bool.and_self, Bool.false_and, Bool.false_eq_true, decide_true, decide_false]
      rw [hres]; simp only [hf, decide_true]
    · simp only [hge, hroom_up, hgt_hi, hge_win, ↓reduceIte,
                 Bool.and_self, decide_true]
      rw [hres]; simp only [hf, decide_true]

private theorem hhi_bits_for (win : UInt64) (k : Nat) (hk : k < 64)
    (hwk : win.toNat = 2 ^ k) :
    ∀ x : UInt64, (x &&& ~~~(win - 1)).toNat = (x.toNat / 2 ^ k) * 2 ^ k := by
  intro x
  have hm_n : (win - 1).toNat = 2 ^ k - 1 := by
    have h1 : (1 : UInt64).toNat = 1 := by decide
    rw [UInt64.toNat_sub_of_le _ _ (UInt64.le_iff_toNat_le.mpr (by have := Nat.two_pow_pos k; omega)), hwk, h1]
  have hx : x.toNat < 2 ^ 64 := x.toBitVec.isLt
  have hle_div := Nat.div_mul_le_self x.toNat (2 ^ k)
  apply Nat.eq_of_testBit_eq
  intro i
  by_cases hi : i < 64
  · rw [show (x &&& ~~~(win - 1)).toNat = (x.toBitVec &&& ~~~(win - 1).toBitVec).toNat from rfl,
        ← BitVec.getElem_eq_testBit_toNat _ i hi, ← BitVec.getLsbD_eq_getElem hi,
        BitVec.getLsbD_and, BitVec.getLsbD_not, decide_eq_true hi, Bool.true_and]
    simp only [BitVec.getLsbD_eq_getElem hi, BitVec.getElem_eq_testBit_toNat,
               show x.toBitVec.toNat = x.toNat from rfl,
               show (win - 1).toBitVec.toNat = (win - 1).toNat from rfl]
    rw [hm_n, Nat.testBit_two_pow_sub_one, ← Nat.shiftLeft_eq, Nat.testBit_shiftLeft]
    by_cases hik : i < k
    · simp [hik, Nat.not_le_of_gt hik]
    · simp only [hik, decide_false, Bool.not_false, Bool.and_true, ge_iff_le,
                 show k ≤ i by omega, decide_true, Bool.true_and, Nat.testBit_eq_decide_div_mod_eq,
                 Nat.div_div_eq_div_mul, ← Nat.pow_add, show k + (i - k) = i by omega]
  · have hlt_l : (x &&& ~~~(win - 1)).toNat < 2 ^ i :=
      Nat.lt_of_lt_of_le (x &&& ~~~(win - 1)).toBitVec.isLt (Nat.pow_le_pow_right (by omega) (by omega))
    have hlt_r : (x.toNat / 2 ^ k) * 2 ^ k < 2 ^ i :=
      Nat.lt_of_le_of_lt hle_div (Nat.lt_of_lt_of_le hx (Nat.pow_le_pow_right (by omega) (by omega)))
    rw [Nat.testBit_lt_two_pow hlt_l, Nat.testBit_lt_two_pow hlt_r]

private theorem hor_add_for (win : UInt64) (k : Nat) (hk : k < 64)
    (hwk : win.toNat = 2 ^ k) :
    ∀ x y : UInt64,
      ((x &&& ~~~(win - 1)) ||| (y &&& (win - 1))) = (x &&& ~~~(win - 1)) + (y &&& (win - 1)) := by
  intro x y
  have hlo : (y &&& (win - 1)).toNat < 2 ^ k := by
    have hm_n : (win - 1).toNat = 2 ^ k - 1 := by
      have h1 : (1 : UInt64).toNat = 1 := by decide
      rw [UInt64.toNat_sub_of_le _ _ (UInt64.le_iff_toNat_le.mpr (by have := Nat.two_pow_pos k; omega)), hwk, h1]
    change y.toNat &&& (win - 1).toNat < 2 ^ k
    rw [hm_n, Nat.and_two_pow_sub_one_eq_mod]
    exact Nat.mod_lt _ (Nat.two_pow_pos k)
  have hhi_div := hhi_bits_for win k hk hwk x
  apply UInt64.eq_of_toBitVec_eq; apply BitVec.eq_of_toNat_eq
  change (x &&& ~~~(win - 1)).toNat ||| (y &&& (win - 1)).toNat =
    ((x &&& ~~~(win - 1)).toNat + (y &&& (win - 1)).toNat) % 2 ^ 64
  have hx : x.toNat < 2 ^ 64 := x.toBitVec.isLt
  have hpow : 2 ^ (64 - k) * 2 ^ k = 2 ^ 64 := by
    rw [← Nat.pow_add, show 64 - k + k = 64 by omega]
  have hq_lt : x.toNat / 2 ^ k < 2 ^ (64 - k) :=
    Nat.div_lt_of_lt_mul (by rw [Nat.mul_comm, hpow]; exact hx)
  have hmul_le : (x.toNat / 2 ^ k + 1) * 2 ^ k ≤ 2 ^ 64 := by
    rw [← hpow]; exact Nat.mul_le_mul_right _ hq_lt
  have hno_ovf : (x &&& ~~~(win - 1)).toNat + (y &&& (win - 1)).toNat < 2 ^ 64 := by
    rw [hhi_div]
    calc (x.toNat / 2 ^ k) * 2 ^ k + (y &&& (win - 1)).toNat
        < (x.toNat / 2 ^ k) * 2 ^ k + 2 ^ k := Nat.add_lt_add_left hlo _
      _ = (x.toNat / 2 ^ k + 1) * 2 ^ k := by rw [Nat.succ_mul]
      _ ≤ 2 ^ 64 := hmul_le
  rw [Nat.mod_eq_of_lt hno_ovf, hhi_div, ← Nat.shiftLeft_eq]
  exact (Nat.shiftLeft_add_eq_or_of_lt hlo (x.toNat / 2 ^ k)).symm

/-- RFC 9000 Appendix A.3 half-window round-trip: any full PN `≤ 2^62 - 1` strictly inside
`(largest + 1 - pn_win/2, largest + 1 + pn_win/2]` is recovered exactly from its truncated bytes. -/
theorem decode_pn_roundtrip (largest full_pn : UInt64) (pn_len : UInt8)
    (hlen : 1 ≤ pn_len ∧ pn_len ≤ 4)
    (hl : largest ≤ QUIC_MAX_PN) (hf : full_pn ≤ QUIC_MAX_PN)
    (hlo : largest.toNat + 1 < full_pn.toNat + 2 ^ (8 * pn_len.toNat - 1))
    (hhi : full_pn.toNat ≤ largest.toNat + 1 + 2 ^ (8 * pn_len.toNat - 1)) :
    let pn_win := Hiss.shl (1 : UInt64) (Hiss.shl (Hiss.cast pn_len : UInt64) 3)
    decode_packet_number_checked largest (full_pn &&& (pn_win - 1)) pn_len = (full_pn, true) := by
  dsimp only
  have h1 : (pn_len >= 1 && pn_len <= 4) = true := by simp [hlen.1, hlen.2]
  have hwin_spec :
      ∃ k : Nat, 1 ≤ k ∧ k ≤ 32 ∧ k = 8 * pn_len.toNat ∧
        (Hiss.shl (1 : UInt64) (Hiss.shl (Hiss.cast pn_len : UInt64) 3)).toNat = 2 ^ k := by
    rcases pn_len_cases pn_len hlen with rfl | rfl | rfl | rfl
    · refine ⟨8, by omega, by omega, by decide, ?_⟩
      have hc : Hiss.shl (Hiss.cast (1 : UInt8) : UInt64) 3 = 8 := shl_cast_1_3
      have hv : Hiss.shl (1 : UInt64) (8 : UInt64) = 0x100 := by
        simpa [Hiss.shl, ShiftCount.toIntCount] using shl_1_8
      change (Hiss.shl (1 : UInt64) (Hiss.shl (Hiss.cast (1 : UInt8) : UInt64) 3)).toNat = 2 ^ 8
      rw [hc, hv]; decide
    · refine ⟨16, by omega, by omega, by decide, ?_⟩
      have hc : Hiss.shl (Hiss.cast (2 : UInt8) : UInt64) 3 = 16 := shl_cast_2_3
      have hv : Hiss.shl (1 : UInt64) (16 : UInt64) = 0x10000 := by
        simpa [Hiss.shl, ShiftCount.toIntCount] using shl_1_16
      change (Hiss.shl (1 : UInt64) (Hiss.shl (Hiss.cast (2 : UInt8) : UInt64) 3)).toNat = 2 ^ 16
      rw [hc, hv]; decide
    · refine ⟨24, by omega, by omega, by decide, ?_⟩
      have hc : Hiss.shl (Hiss.cast (3 : UInt8) : UInt64) 3 = 24 := shl_cast_3_3
      have hv : Hiss.shl (1 : UInt64) (24 : UInt64) = 0x1000000 := by
        simpa [Hiss.shl, ShiftCount.toIntCount] using shl_1_24
      change (Hiss.shl (1 : UInt64) (Hiss.shl (Hiss.cast (3 : UInt8) : UInt64) 3)).toNat = 2 ^ 24
      rw [hc, hv]; decide
    · refine ⟨32, by omega, by omega, by decide, ?_⟩
      have hc : Hiss.shl (Hiss.cast (4 : UInt8) : UInt64) 3 = 32 := shl_cast_4_3
      have hv : Hiss.shl (1 : UInt64) (32 : UInt64) = 0x100000000 := by
        simpa [Hiss.shl, ShiftCount.toIntCount] using shl_1_32
      change (Hiss.shl (1 : UInt64) (Hiss.shl (Hiss.cast (4 : UInt8) : UInt64) 3)).toNat = 2 ^ 32
      rw [hc, hv]; decide
  unfold decode_packet_number_checked
  simp only [Id.run, pure, Pure.pure, h1, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
  generalize Hiss.shl (1 : UInt64) (Hiss.shl (Hiss.cast pn_len : UInt64) 3) = pn_win at hwin_spec ⊢
  obtain ⟨k, hk1, hk32, hkeq, hwk⟩ := hwin_spec
  rw [← hkeq] at hlo hhi
  exact pn_roundtrip_alg largest full_pn pn_win k hk1 hk32 hwk
    (hhi_bits_for pn_win k (by omega) hwk) (hor_add_for pn_win k (by omega) hwk) hl hf hlo hhi

end WingProofs.QuicPacketProps
