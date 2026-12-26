-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

-- Pure-kernel formal proofs over `WingProofs.Gen.QuicPacketInternal`
-- (translated from goose-wing/quic/packet_internal.goose, RFC 9000/9001/9369).
import WingProofs.Gen.QuicPacketInternal

namespace WingProofs.QuicPacketInternalProps

open Hiss
open WingProofs.Gen.QuicPacketInternal

#guard quic_long_header_type QUIC_VERSION_1 0 == (QuicHeaderType.Initial, true)
#guard quic_long_header_type QUIC_VERSION_1 1 == (QuicHeaderType.ZeroRtt, true)
#guard quic_long_header_type QUIC_VERSION_1 2 == (QuicHeaderType.Handshake, true)
#guard quic_long_header_type QUIC_VERSION_1 3 == (QuicHeaderType.Retry, true)
#guard quic_long_header_type QUIC_VERSION_2 1 == (QuicHeaderType.Initial, true)
#guard quic_long_header_type QUIC_VERSION_2 2 == (QuicHeaderType.ZeroRtt, true)
#guard quic_long_header_type QUIC_VERSION_2 3 == (QuicHeaderType.Handshake, true)
#guard quic_long_header_type QUIC_VERSION_2 0 == (QuicHeaderType.Retry, true)
#guard (build_long_header_first_byte QuicHeaderType.Initial 0 QUIC_VERSION_1) == (0xC0, true)
#guard (build_long_header_first_byte QuicHeaderType.Initial 0 QUIC_VERSION_2) == (0xD0, true)
#guard (build_long_header_first_byte QuicHeaderType.Retry 0 QUIC_VERSION_2) == (0xC0, true)
#guard (build_long_header_first_byte QuicHeaderType.OneRtt 0 QUIC_VERSION_1).2 == false
#guard (build_long_header_first_byte QuicHeaderType.Initial 4 QUIC_VERSION_1).2 == false

theorem quic_long_header_type_unknown_version (ver : UInt32) (tb : UInt8)
    (hv1 : ver ≠ QUIC_VERSION_1) (hv2 : ver ≠ QUIC_VERSION_2) :
    (quic_long_header_type ver tb).2 = false := by
  unfold quic_long_header_type
  simp only [Id.run, pure, Pure.pure]
  split
  · rfl
  · simp [hv1, hv2]

theorem quic_long_header_type_out_of_range (ver : UInt32) (tb : UInt8) (h : tb > 3) :
    (quic_long_header_type ver tb).2 = false := by
  unfold quic_long_header_type
  have hle : ¬ (tb ≤ 3) := by
    intro h'
    exact Nat.not_lt.mpr (UInt8.le_iff_toNat_le.mp h') (UInt8.lt_iff_toNat_lt.mp h)
  simp [hle]

theorem build_long_header_first_byte_rejects_bad_pn (ht : QuicHeaderType) (pn : UInt8) (ver : UInt32)
    (h : pn > 3) :
    (build_long_header_first_byte ht pn ver).2 = false := by
  unfold build_long_header_first_byte
  have hle : ¬ (pn ≤ 3) := by
    intro h'
    exact Nat.not_lt.mpr (UInt8.le_iff_toNat_le.mp h') (UInt8.lt_iff_toNat_lt.mp h)
  simp [hle]

theorem build_long_header_first_byte_rejects_unknown_version (ht : QuicHeaderType) (pn : UInt8) (ver : UInt32)
    (hv1 : ver ≠ QUIC_VERSION_1) (hv2 : ver ≠ QUIC_VERSION_2) :
    (build_long_header_first_byte ht pn ver).2 = false := by
  unfold build_long_header_first_byte
  simp only [Id.run, pure, Pure.pure]
  split
  · rfl
  · simp [hv1, hv2]

theorem long_header_first_byte_roundtrip_v1_v2 (ht : QuicHeaderType) (pn : UInt8) (ver : UInt32)
    (hpn : pn ≤ 3)
    (hver : ver = QUIC_VERSION_1 ∨ ver = QUIC_VERSION_2)
    (hht : ht = QuicHeaderType.Initial ∨ ht = QuicHeaderType.ZeroRtt ∨
           ht = QuicHeaderType.Handshake ∨ ht = QuicHeaderType.Retry) :
    let (b, ok) := build_long_header_first_byte ht pn ver
    ok = true ∧
    (b &&& 0xC0) = 0xC0 ∧
    (b &&& 0x0C) = 0 ∧
    (b &&& 0x03) = pn ∧
    quic_long_header_type ver ((b >>> 4) &&& 0x03) = (ht, true) := by
  have hpn_cases : pn = 0 ∨ pn = 1 ∨ pn = 2 ∨ pn = 3 := by
    have hlt : pn.toNat ≤ 3 := UInt8.le_iff_toNat_le.mp hpn
    have hval : pn = UInt8.ofNat pn.toNat := by simp
    rw [hval]
    match h : pn.toNat, hlt with
    | 0, _ => left; rfl
    | 1, _ => right; left; rfl
    | 2, _ => right; right; left; rfl
    | 3, _ => right; right; right; rfl
  rcases hver with rfl | rfl <;>
  rcases hht with rfl | rfl | rfl | rfl <;>
  rcases hpn_cases with rfl | rfl | rfl | rfl <;>
  decide

theorem long_header_type_decode_encode_roundtrip (ver : UInt32) (tb pn : UInt8)
    (hver : ver = QUIC_VERSION_1 ∨ ver = QUIC_VERSION_2)
    (htb : tb ≤ 3) (hpn : pn ≤ 3) :
    let (ht, ok1) := quic_long_header_type ver tb
    let (b, ok2) := build_long_header_first_byte ht pn ver
    ok1 = true ∧ ok2 = true ∧ ((b >>> 4) &&& 0x03) = tb ∧ (b &&& 0x03) = pn := by
  have htb_cases : tb = 0 ∨ tb = 1 ∨ tb = 2 ∨ tb = 3 := by
    have hlt : tb.toNat ≤ 3 := UInt8.le_iff_toNat_le.mp htb
    have hval : tb = UInt8.ofNat tb.toNat := by simp
    rw [hval]
    match h : tb.toNat, hlt with
    | 0, _ => left; rfl
    | 1, _ => right; left; rfl
    | 2, _ => right; right; left; rfl
    | 3, _ => right; right; right; rfl
  have hpn_cases : pn = 0 ∨ pn = 1 ∨ pn = 2 ∨ pn = 3 := by
    have hlt : pn.toNat ≤ 3 := UInt8.le_iff_toNat_le.mp hpn
    have hval : pn = UInt8.ofNat pn.toNat := by simp
    rw [hval]
    match h : pn.toNat, hlt with
    | 0, _ => left; rfl
    | 1, _ => right; left; rfl
    | 2, _ => right; right; left; rfl
    | 3, _ => right; right; right; rfl
  rcases hver with rfl | rfl <;>
  rcases htb_cases with rfl | rfl | rfl | rfl <;>
  rcases hpn_cases with rfl | rfl | rfl | rfl <;>
  decide

theorem toggle_first_byte_protection_non_abort (pkt : Array UInt8) (is_long : Bool) (m0 : UInt8)
    (hsz : pkt.size < 2 ^ 63) :
    ∃ out, toggle_first_byte_protection pkt is_long m0 = .ok out ∧ out.size = pkt.size := by
  unfold toggle_first_byte_protection
  have hlen : (Hiss.len pkt).toInt = (pkt.size : Int) := int64_len_toInt pkt hsz
  by_cases h0 : pkt.size = 0
  · have hng : ¬ ((Hiss.len pkt) > 0) := by
      intro hlt
      have := Int64.lt_iff_toInt_lt.mp hlt
      have hz : (0 : Int64).toInt = 0 := by decide
      omega
    exact ⟨pkt, by simp [hng, pure, Except.pure], rfl⟩
  · have hpos : (Hiss.len pkt) > 0 := by
      apply Int64.lt_iff_toInt_lt.mpr
      have hz : (0 : Int64).toInt = 0 := by decide
      omega
    have h0_ge : 0 ≤ (0 : Int64).toInt := by decide
    have h0_lt : (0 : Int64).toInt.toNat < pkt.size := by
      have hz : (0 : Int64).toInt = 0 := by decide
      omega
    refine ⟨pkt.set 0 (pkt[0] ^^^ (if is_long then m0 &&& 0x0F else m0 &&& 0x1F)) (by omega), ?_, ?_⟩
    · simp only [hpos]
      rw [Hiss.get_of_bounds pkt 0 h0_ge h0_lt]
      simp only [bind_ok]
      rw [Hiss.set_of_bounds pkt 0 _ h0_ge h0_lt]
      simp [bind_ok, pure, Except.pure]
    · simp

theorem toggle_first_byte_protection_involution (pkt : Array UInt8) (is_long : Bool) (m0 : UInt8)
    (hsz : pkt.size < 2 ^ 63) :
    (toggle_first_byte_protection pkt is_long m0 >>= fun p' =>
      toggle_first_byte_protection p' is_long m0) = .ok pkt := by
  unfold toggle_first_byte_protection
  have hlen : (Hiss.len pkt).toInt = (pkt.size : Int) := int64_len_toInt pkt hsz
  by_cases h0 : pkt.size = 0
  · have hng : ¬ ((Hiss.len pkt) > 0) := by
      intro hlt
      have := Int64.lt_iff_toInt_lt.mp hlt
      have hz : (0 : Int64).toInt = 0 := by decide
      omega
    simp [hng, pure, Except.pure, bind_ok]
  · have hpos : (Hiss.len pkt) > 0 := by
      apply Int64.lt_iff_toInt_lt.mpr
      have hz : (0 : Int64).toInt = 0 := by decide
      omega
    have h0_ge : 0 ≤ (0 : Int64).toInt := by decide
    have h0_lt : (0 : Int64).toInt.toNat < pkt.size := by
      have hz : (0 : Int64).toInt = 0 := by decide
      omega
    have hz : (0 : Int64).toInt.toNat = 0 := by decide
    let mask := if is_long then m0 &&& 0x0F else m0 &&& 0x1F
    let p1 := pkt.set 0 (pkt[0] ^^^ mask) (by omega)
    have hp1_sz : p1.size = pkt.size := Array.size_set ..
    have hp1_pos : (Hiss.len p1) > 0 := by
      have hl1 : (Hiss.len p1).toInt = (p1.size : Int) := int64_len_toInt p1 (by omega)
      apply Int64.lt_iff_toInt_lt.mpr
      have hz0 : (0 : Int64).toInt = 0 := by decide
      omega
    have hp1_0_lt : (0 : Int64).toInt.toNat < p1.size := by omega
    simp only [hpos]
    rw [Hiss.get_of_bounds pkt 0 h0_ge h0_lt]
    simp only [bind_ok]
    rw [Hiss.set_of_bounds pkt 0 _ h0_ge h0_lt]
    simp only [hz, bind_ok, pure, Except.pure]
    change (do
      let mut pkt := p1
      if !(Hiss.len pkt > 0) then return pkt
      let mask := if is_long then m0 &&& 0x0F else m0 &&& 0x1F
      pkt := (← Hiss.set pkt 0 ((← Hiss.get pkt 0) ^^^ mask))
      return pkt) = .ok pkt
    simp only [hp1_pos]
    rw [Hiss.get_of_bounds p1 0 h0_ge hp1_0_lt]
    simp only [bind_ok]
    rw [Hiss.set_of_bounds p1 0 _ h0_ge hp1_0_lt]
    simp only [hz, bind_ok, pure, Except.pure]
    apply congrArg Except.ok
    apply Array.ext
    · simp [p1]
    · intro i hi1 hi2
      by_cases hi0 : i = 0
      · subst hi0
        simp only [p1, mask, Array.getElem_set_self]
        apply UInt8.eq_of_toBitVec_eq
        simp only [UInt8.toBitVec_xor, BitVec.xor_assoc, BitVec.xor_self, BitVec.xor_zero]
      · have hne : 0 ≠ i := Ne.symm hi0
        rw [Array.getElem_set_ne (by omega) (by omega) hne]
        simp only [p1]
        rw [Array.getElem_set_ne (by omega) (by omega) hne]

set_option maxRecDepth 2000 in
private theorem or_mul256_eq_add (a b : Nat) (hb : b < 256) :
    (a * 256) ||| b = a * 256 + b := by
  apply Nat.eq_of_testBit_eq
  intro k
  rw [Nat.testBit_or]
  by_cases hk : k < 8
  · have hpow8 : 256 = 2 ^ k * (2 * 2 ^ (7 - k)) := by
      have h1 : 2 ^ k * (2 * 2 ^ (7 - k)) = 2 ^ (k + (1 + (7 - k))) := by
        rw [Nat.pow_add, Nat.pow_add, Nat.pow_one]
      rw [h1, show k + (1 + (7 - k)) = 8 by omega]
    have hfac : a * 256 = 2 ^ k * (2 * (a * 2 ^ (7 - k))) := by
      rw [hpow8]
      rw [Nat.mul_left_comm a (2 ^ k), Nat.mul_left_comm a 2]
    have h1 : (a * 256).testBit k = false := by
      rw [Nat.testBit, Nat.shiftRight_eq_div_pow, hfac, Nat.mul_div_right _ (Nat.two_pow_pos k)]
      have hmod : (2 * (a * 2 ^ (7 - k))) % 2 = 0 := by omega
      rw [Nat.and_comm, Nat.and_one_is_mod, hmod]; rfl
    have h2 : (a * 256 + b).testBit k = b.testBit k := by
      rw [Nat.testBit, Nat.testBit, Nat.shiftRight_eq_div_pow, Nat.shiftRight_eq_div_pow, hfac,
        Nat.mul_add_div (Nat.two_pow_pos k)]
      rw [Nat.and_comm 1, Nat.and_comm 1, Nat.and_one_is_mod, Nat.and_one_is_mod]
      have hmod : (2 * (a * 2 ^ (7 - k)) + b / 2 ^ k) % 2 = (b / 2 ^ k) % 2 := by omega
      rw [hmod]
    rw [h1, Bool.false_or, h2]
  · have hpow256 : 256 ≤ 2 ^ k := by
      have h1 : 2 ^ 8 ≤ 2 ^ k := Nat.pow_le_pow_right (by omega) (by omega)
      exact h1
    have h1 : b.testBit k = false := by
      rw [Nat.testBit, Nat.shiftRight_eq_div_pow]
      have hdiv : b / 2 ^ k = 0 := Nat.div_eq_of_lt (by omega)
      rw [hdiv]; rfl
    have h2 : (a * 256 + b).testBit k = (a * 256).testBit k := by
      rw [Nat.testBit, Nat.testBit, Nat.shiftRight_eq_div_pow, Nat.shiftRight_eq_div_pow]
      have hpow : 2 ^ k = 256 * 2 ^ (k - 8) := by
        rw [show (256 : Nat) = 2 ^ 8 by rfl, ← Nat.pow_add]
        congr 1; omega
      have ha1 : (a * 256 + b) / 256 = a := by omega
      have ha2 : (a * 256) / 256 = a := by omega
      have hd1 : (a * 256 + b) / (256 * 2 ^ (k - 8)) = a / 2 ^ (k - 8) :=
        (Nat.div_div_eq_div_mul (a * 256 + b) 256 (2 ^ (k - 8))).symm.trans (congrArg (· / 2 ^ (k - 8)) ha1)
      have hd2 : (a * 256) / (256 * 2 ^ (k - 8)) = a / 2 ^ (k - 8) :=
        (Nat.div_div_eq_div_mul (a * 256) 256 (2 ^ (k - 8))).symm.trans (congrArg (· / 2 ^ (k - 8)) ha2)
      rw [hpow, hd1, hd2]
    rw [h1, Bool.or_false, h2]

theorem quic_read_be_u16_non_abort (s : Array UInt8) (hsz : s.size < 2 ^ 63) :
    ∃ v, quic_read_be_u16 s = .ok v ∧
      (s.size < 2 → v = 0) ∧
      ((h2 : 2 ≤ s.size) →
        v.toNat = s[0].toNat * 256 + s[1].toNat) := by
  unfold quic_read_be_u16
  have hlen : (Hiss.len s).toInt = (s.size : Int) := int64_len_toInt s hsz
  by_cases hlt : s.size < 2
  · have hcond : Hiss.len s < 2 := Int64.lt_iff_toInt_lt.mpr (by
      have h2 : (2 : Int64).toInt = 2 := by decide
      omega)
    refine ⟨0, by simp [hcond, pure, Except.pure], fun _ => rfl, fun h2 => by omega⟩
  · have hcond : ¬ (Hiss.len s < 2) := by
      intro hl
      have := Int64.lt_iff_toInt_lt.mp hl
      have h2 : (2 : Int64).toInt = 2 := by decide
      omega
    have h0 : 0 ≤ (0 : Int64).toInt := by decide
    have h1 : 0 ≤ (1 : Int64).toInt := by decide
    have h0_lt : (0 : Int64).toInt.toNat < s.size := by
      have hz0 : (0 : Int64).toInt = 0 := by decide
      omega
    have h1_lt : (1 : Int64).toInt.toNat < s.size := by
      have ho1 : (1 : Int64).toInt = 1 := by decide
      omega
    refine ⟨Hiss.shl (Hiss.cast s[0] : UInt16) 8 ||| (Hiss.cast s[1] : UInt16), ?_, fun h => by omega, fun _ => ?_⟩
    · simp only [hcond, ite_false]
      rw [Hiss.get_of_bounds s 0 h0 h0_lt, Hiss.get_of_bounds s 1 h1 h1_lt]
      have hz : (0 : Int64).toInt.toNat = 0 := by decide
      have ho : (1 : Int64).toInt.toNat = 1 := by decide
      simp [bind_ok, pure, Except.pure]
    · simp only [cast_u8_u16_eq, shl_u16_nat_eq]
      have hb0 : s[0].toNat < 256 := s[0].toBitVec.isLt
      have hb1 : s[1].toNat < 256 := s[1].toBitVec.isLt
      have hhi : (UInt16.ofBitVec (s[0].toBitVec.setWidth 16) <<< UInt16.ofNat (8 % 16)).toNat =
          s[0].toNat * 256 := by
        rw [UInt16.toNat_shiftLeft]
        have h8 : (UInt16.ofNat (8 % 16)).toNat % 16 = 8 := by decide
        have hsw : (UInt16.ofBitVec (s[0].toBitVec.setWidth 16)).toNat = s[0].toNat := by
          change (s[0].toBitVec.setWidth 16).toNat = _
          rw [BitVec.toNat_setWidth]
          have h0n : s[0].toBitVec.toNat = s[0].toNat := rfl
          rw [h0n, Nat.mod_eq_of_lt (by omega : s[0].toNat < 2 ^ 16)]
        rw [h8, hsw, Nat.shiftLeft_eq]
        change (s[0].toNat * 2 ^ 8) % 2 ^ 16 = s[0].toNat * 256
        rw [Nat.mod_eq_of_lt (by omega)]
      have hlo : (UInt16.ofBitVec (s[1].toBitVec.setWidth 16)).toNat = s[1].toNat := by
        change (s[1].toBitVec.setWidth 16).toNat = _
        rw [BitVec.toNat_setWidth]
        have h1n : s[1].toBitVec.toNat = s[1].toNat := rfl
        rw [h1n, Nat.mod_eq_of_lt (by omega : s[1].toNat < 2 ^ 16)]
      rw [UInt16.toNat_or, hhi, hlo]
      exact or_mul256_eq_add s[0].toNat s[1].toNat hb1

theorem validate_fin_constraints_immutable (buf : ReassemblyBuffer) (frag_end : UInt64)
    (hfin : buf.fin_received = true) (hne : buf.final_size ≠ frag_end) :
    validate_fin_constraints buf frag_end = false := by
  unfold validate_fin_constraints
  simp [hfin, hne]

theorem validate_fin_constraints_below_consumed (buf : ReassemblyBuffer) (frag_end : UInt64)
    (hlt : frag_end < buf.consumed_offset) :
    validate_fin_constraints buf frag_end = false := by
  unfold validate_fin_constraints
  simp only [Id.run, pure, Pure.pure]
  split
  · rfl
  · simp

end WingProofs.QuicPacketInternalProps
