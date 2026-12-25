-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

-- Formal proofs over `WingProofs.Gen.TlsRecord` (generated from tls/record.goose).
-- Covers RFC 8446 §5.1/§5.3/§5.5 sequence number no-wrap, CCS validation, constant-time 16B tag
-- compare, transactional cursor slicing, and RFC 9001 QUIC HP sample extraction.
-- Pure kernel proofs (zero bv_decide / native axioms).
import WingProofs.Gen.TlsRecord

namespace WingProofs.TlsRecordProps

open Hiss
open WingProofs.Gen.TlsRecord

#guard increment_record_seq_num 0 == (true, 1)
#guard increment_record_seq_num 0xFFFFFFFFFFFFFFFF == (false, 0xFFFFFFFFFFFFFFFF)
#guard validate_change_cipher_spec_record #[0x01] == .ok Alert.CloseNotify
#guard validate_change_cipher_spec_record #[0x02] == .ok Alert.UnexpectedMessage
#guard validate_change_cipher_spec_record #[] == .ok Alert.DecodeError
#guard validate_change_cipher_spec_record #[0x01, 0x01] == .ok Alert.DecodeError
#guard ct_compare_tag16 (Array.replicate 16 0xAA) (Array.replicate 16 0xAA) == .ok true
#guard ct_compare_tag16 (Array.replicate 16 0xAA) ((Array.replicate 15 0xAA).push 0xAB) == .ok false

theorem increment_record_seq_num_no_wrap (seq : UInt64) :
    let (ok, nxt) := increment_record_seq_num seq
    (ok = true ↔ seq < 0xFFFFFFFFFFFFFFFF) ∧
    (ok = true → nxt = seq + 1 ∧ nxt > seq) ∧
    (ok = false → nxt = seq) := by
  unfold increment_record_seq_num
  dsimp only [Id.run, pure, Pure.pure]
  have hm : (0xFFFFFFFFFFFFFFFF : UInt64).toNat = 2 ^ 64 - 1 := by decide
  by_cases hge : seq ≥ 0xFFFFFFFFFFFFFFFF
  · have hmax : seq = 0xFFFFFFFFFFFFFFFF :=
      UInt64.le_antisymm (UInt64.le_iff_toNat_le.mpr (by
        have hs : seq.toNat < 2 ^ 64 := seq.toBitVec.isLt; omega)) hge
    subst hmax
    simp
  · have hlt : seq < 0xFFFFFFFFFFFFFFFF := UInt64.not_le.mp hge
    have hlt_n := UInt64.lt_iff_toNat_lt.mp hlt
    have hadd : (seq + 1).toNat = seq.toNat + 1 := by
      rw [UInt64.toNat_add, show (1 : UInt64).toNat = 1 from rfl,
        Nat.mod_eq_of_lt (by change seq.toNat + 1 < 2 ^ 64; omega)]
    simp only [hge, ↓reduceIte, hlt, true_and, forall_const, Bool.true_eq_false, false_implies,
      and_true]
    exact UInt64.lt_iff_toNat_lt.mpr (by omega)

theorem validate_ccs_accepts_only_one_byte_01 (p : Array UInt8) (hsz_lt : p.size < 2 ^ 63) :
    validate_change_cipher_spec_record p = .ok Alert.CloseNotify ↔ p = #[0x01] := by
  constructor
  · intro h
    unfold validate_change_cipher_spec_record at h
    by_cases hlen : Hiss.len p = 1
    · have hsz : p.size = 1 := by
        have ht := congrArg Int64.toInt hlen
        have h1 : (1 : Int64).toInt = 1 := by decide
        rw [h1, Hiss.len, int64_toInt_ofNat_lt hsz_lt] at ht
        omega
      have hget : Hiss.get p 0 = .ok p[0] :=
        Hiss.get_of_bounds p 0 (by decide) (by change 0 < p.size; omega)
      simp only [hlen, bne_self_eq_false, Bool.false_eq_true, ↓reduceIte, hget,
        bind, Except.bind, pure, Except.pure] at h
      by_cases h0 : p[0] = 0x01
      · apply Array.ext_getElem?
        intro i
        cases i with
        | zero => simp [hsz, h0]
        | succ k => simp [hsz]
      · simp [h0] at h
    · have hne : (Hiss.len p != 1) = true := bne_iff_ne.mpr hlen
      simp [hne, pure, Except.pure] at h
  · rintro rfl; decide

theorem validate_ccs_wrong_len_decode_error (p : Array UInt8)
    (hne : p.size ≠ 1) (hsz_lt : p.size < 2 ^ 63) :
    validate_change_cipher_spec_record p = .ok Alert.DecodeError := by
  unfold validate_change_cipher_spec_record
  have hlen := Hiss.int64_len_toInt p hsz_lt
  have h1 : (1 : Int64).toInt = 1 := by decide
  have hne64 : Hiss.len p ≠ 1 := by
    intro he; have := congrArg Int64.toInt he; omega
  simp [bne_iff_ne.mpr hne64, pure, Except.pure]

theorem slice_get_u8_rollback_on_fail (raw : Array UInt8) (cursor : Int64) (out : UInt8)
    (hfail : ¬(cursor ≥ 0 ∧ cursor < Hiss.len raw)) :
    slice_get_u8 raw cursor out = .ok (false, cursor, out) := by
  unfold slice_get_u8
  have hb : ((cursor >= 0) && (cursor < Hiss.len raw)) = false := by
    cases h : ((cursor >= 0) && (cursor < Hiss.len raw))
    · rfl
    · exfalso; apply hfail
      simp only [Bool.and_eq_true, decide_eq_true_eq] at h; exact h
  simp [hb, pure, Except.pure]

theorem slice_read_u8_spec (raw : Array UInt8) (cursor : Int64)
    (h0 : 0 ≤ cursor.toInt) (hlt : cursor.toInt < (raw.size : Int)) (hsz : raw.size < 2 ^ 63) :
    slice_read_u8 raw cursor = .ok (raw[cursor.toInt.toNat]'(by omega), true, cursor + 1) := by
  have hlen := Hiss.int64_len_toInt raw hsz
  have hge0 : cursor >= 0 := Int64.le_iff_toInt_le.mpr (by change (0 : Int) ≤ _; omega)
  have hltl : cursor < Hiss.len raw := Int64.lt_iff_toInt_lt.mpr (by omega)
  unfold slice_read_u8
  simp only [hge0, hltl, decide_true, Bool.and_true, Bool.not_true, Bool.false_eq_true, ↓reduceIte,
    Hiss.get_of_bounds raw cursor h0 (by omega), bind, Except.bind, pure, Except.pure]

theorem slice_get_bytes_rollback_on_neg (raw : Array UInt8) (cursor count : Int64)
    (hneg : count < 0) :
    slice_get_bytes raw cursor count = .ok (#[], false, cursor) := by
  unfold slice_get_bytes
  have hnot : ¬(count >= 0) := Int64.not_le.mpr hneg
  simp [hnot, Array.extract_empty_of_stop_le_start, bind, Except.bind, pure, Except.pure]

theorem quic_extract_hp_sample_zero_pn_fails (pkt : Array UInt8) :
    quic_extract_hp_sample pkt 0 = .ok (#[], false) := by
  unfold quic_extract_hp_sample
  simp [Array.extract_empty_of_stop_le_start, bind, Except.bind, pure, Except.pure]

theorem quic_extract_hp_sample_len_16 (pkt : Array UInt8) (pn_offset : UInt32)
    (hpn : pn_offset > 0)
    (hfit : pn_offset.toNat + 20 ≤ pkt.size) (hsz : pkt.size < 2 ^ 63) :
    ∃ s, quic_extract_hp_sample pkt pn_offset = .ok (s, true) ∧ s.size = 16 := by
  have hlen := Hiss.int64_len_toInt pkt hsz
  have hpn32 : pn_offset.toNat < 2 ^ 32 := pn_offset.toBitVec.isLt
  have hcast : (Hiss.cast pn_offset : Int64).toInt = (pn_offset.toNat : Int) := by
    change (BitVec.ofInt 64 (pn_offset.toNat : Int)).toInt = (pn_offset.toNat : Int)
    rw [BitVec.ofInt_natCast]
    exact int64_toInt_ofNat_lt (by omega)
  have hso : ((Hiss.cast pn_offset : Int64) + 4).toInt = (pn_offset.toNat : Int) + 4 := by
    rw [Int64.toInt_add, hcast, show (4 : Int64).toInt = 4 from rfl]
    unfold Int.bmod; dsimp only
    have hp : ((2 ^ 64 : Nat) : Int) = 18446744073709551616 := rfl
    rw [hp, Int.emod_eq_of_lt (by omega) (by omega), ite_eq_left (by omega)]
  have hge0 : (Hiss.cast pn_offset : Int64) + 4 >= 0 :=
    Int64.le_iff_toInt_le.mpr (by change (0 : Int) ≤ _; omega)
  have hle : (Hiss.cast pn_offset : Int64) + 4 <= Hiss.len pkt :=
    Int64.le_iff_toInt_le.mpr (by omega)
  have hsl_tail : Hiss.slice pkt ((Hiss.cast pn_offset : Int64) + 4) (Hiss.len pkt) =
      .ok (pkt.extract (pn_offset.toNat + 4) pkt.size) := by
    rw [Hiss.slice_of_bounds pkt ((Hiss.cast pn_offset : Int64) + 4) (Hiss.len pkt)
      (by omega) (by omega) (by omega)]
    have h1 : ((Hiss.cast pn_offset : Int64) + 4).toInt.toNat = pn_offset.toNat + 4 := by omega
    have h2 : (Hiss.len pkt).toInt.toNat = pkt.size := by omega
    rw [h1, h2]
  let tail := pkt.extract (pn_offset.toNat + 4) pkt.size
  have htsz : tail.size = pkt.size - (pn_offset.toNat + 4) := by
    dsimp [tail]; simp
  have htlen := Hiss.int64_len_toInt tail (by omega)
  have ht16 : Hiss.len tail >= 16 :=
    Int64.le_iff_toInt_le.mpr (by change (16 : Int) ≤ _; omega)
  have hsl16 : Hiss.slice tail 0 16 = .ok (tail.extract 0 16) := by
    rw [Hiss.slice_of_bounds tail 0 16 (by decide) (by decide)
      (by rw [show (16 : Int64).toInt.toNat = 16 from rfl]; omega)]
    rfl
  unfold quic_extract_hp_sample
  dsimp only [tail] at ht16 hsl16
  simp only [hpn, decide_true, Bool.not_true, Bool.false_eq_true, ↓reduceIte,
    hge0, hle, Bool.and_true, hsl_tail, ht16, hsl16, bind, Except.bind, pure, Except.pure]
  refine ⟨tail.extract 0 16, rfl, ?_⟩
  simp [Array.size_extract, htsz]
  omega

private theorem u8_xor_eq_zero_iff (a b : UInt8) :
    (a ^^^ b) = 0 ↔ a = b := by
  constructor
  · intro h
    apply UInt8.eq_of_toBitVec_eq; apply BitVec.eq_of_getLsbD_eq; intro i _
    have hbit := congrArg (fun x : UInt8 => x.toBitVec.getLsbD i) h
    simp only [UInt8.toBitVec_xor, BitVec.getLsbD_xor] at hbit
    cases ha : a.toBitVec.getLsbD i <;> cases hb : b.toBitVec.getLsbD i <;> simp_all
  · rintro rfl
    apply UInt8.eq_of_toBitVec_eq; apply BitVec.eq_of_getLsbD_eq; intro i _; simp

private theorem u8_or_eq_zero_iff (a b : UInt8) :
    (a ||| b) = 0 ↔ a = 0 ∧ b = 0 := by
  constructor
  · intro h
    constructor
    · apply UInt8.eq_of_toBitVec_eq; apply BitVec.eq_of_getLsbD_eq; intro i _
      have hbit := congrArg (fun x : UInt8 => x.toBitVec.getLsbD i) h
      simp only [UInt8.toBitVec_or, BitVec.getLsbD_or] at hbit ⊢
      cases ha : a.toBitVec.getLsbD i <;> simp_all
    · apply UInt8.eq_of_toBitVec_eq; apply BitVec.eq_of_getLsbD_eq; intro i _
      have hbit := congrArg (fun x : UInt8 => x.toBitVec.getLsbD i) h
      simp only [UInt8.toBitVec_or, BitVec.getLsbD_or] at hbit ⊢
      cases hb : b.toBitVec.getLsbD i <;> simp_all
  · rintro ⟨rfl, rfl⟩; decide

theorem ct_compare_tag16_iff (a b : Array UInt8) (ha : a.size ≥ 16) (hb : b.size ≥ 16) :
    ct_compare_tag16 a b = .ok true ↔
      ∀ (i : Nat) (hi : i < 16), a[i]'(by omega) = b[i]'(by omega) := by
  have hga : ∀ (k : Nat) (hk : k < 16), Hiss.get a ((0 : Int64) + Int64.ofNat k) = .ok (a[k]'(by omega)) := by
    intro k hk
    rw [show (0 : Int64) + Int64.ofNat k = Int64.ofNat k by simp]
    have ht := int64_toInt_ofNat_lt (n := k) (by omega)
    rw [Hiss.get_of_bounds a (Int64.ofNat k) (by omega) (by omega)]
    have hidx : (Int64.ofNat k).toInt.toNat = k := by omega
    simp only [hidx]
  have hgb : ∀ (k : Nat) (hk : k < 16), Hiss.get b ((0 : Int64) + Int64.ofNat k) = .ok (b[k]'(by omega)) := by
    intro k hk
    rw [show (0 : Int64) + Int64.ofNat k = Int64.ofNat k by simp]
    have ht := int64_toInt_ofNat_lt (n := k) (by omega)
    rw [Hiss.get_of_bounds b (Int64.ofNat k) (by omega) (by omega)]
    have hidx : (Int64.ofNat k).toInt.toNat = k := by omega
    simp only [hidx]
  unfold ct_compare_tag16
  rw [show Hiss.rangeCount 0 16 = 16 from by decide]
  simp only [Std.Legacy.Range.forIn_eq_forIn_range', Std.Legacy.Range.size,
    Nat.sub_zero, Nat.add_sub_cancel, Nat.div_one, List.range', List.forIn_cons, List.forIn_nil,
    bind, Except.bind, pure, Except.pure,
    hga 0 (by omega), hga 1 (by omega), hga 2 (by omega), hga 3 (by omega),
    hga 4 (by omega), hga 5 (by omega), hga 6 (by omega), hga 7 (by omega),
    hga 8 (by omega), hga 9 (by omega), hga 10 (by omega), hga 11 (by omega),
    hga 12 (by omega), hga 13 (by omega), hga 14 (by omega), hga 15 (by omega),
    hgb 0 (by omega), hgb 1 (by omega), hgb 2 (by omega), hgb 3 (by omega),
    hgb 4 (by omega), hgb 5 (by omega), hgb 6 (by omega), hgb 7 (by omega),
    hgb 8 (by omega), hgb 9 (by omega), hgb 10 (by omega), hgb 11 (by omega),
    hgb 12 (by omega), hgb 13 (by omega), hgb 14 (by omega), hgb 15 (by omega),
    Except.ok.injEq, beq_iff_eq]
  simp only [u8_or_eq_zero_iff, u8_xor_eq_zero_iff, true_and]
  constructor
  · intro h i hi
    match i with
    | 0 => exact h.1.1.1.1.1.1.1.1.1.1.1.1.1.1.1
    | 1 => exact h.1.1.1.1.1.1.1.1.1.1.1.1.1.1.2
    | 2 => exact h.1.1.1.1.1.1.1.1.1.1.1.1.1.2
    | 3 => exact h.1.1.1.1.1.1.1.1.1.1.1.1.2
    | 4 => exact h.1.1.1.1.1.1.1.1.1.1.1.2
    | 5 => exact h.1.1.1.1.1.1.1.1.1.1.2
    | 6 => exact h.1.1.1.1.1.1.1.1.1.2
    | 7 => exact h.1.1.1.1.1.1.1.1.2
    | 8 => exact h.1.1.1.1.1.1.1.2
    | 9 => exact h.1.1.1.1.1.1.2
    | 10 => exact h.1.1.1.1.1.2
    | 11 => exact h.1.1.1.1.2
    | 12 => exact h.1.1.1.2
    | 13 => exact h.1.1.2
    | 14 => exact h.1.2
    | 15 => exact h.2
    | n + 16 => omega
  · intro hall
    exact ⟨⟨⟨⟨⟨⟨⟨⟨⟨⟨⟨⟨⟨⟨⟨hall 0 (by omega), hall 1 (by omega)⟩, hall 2 (by omega)⟩,
      hall 3 (by omega)⟩, hall 4 (by omega)⟩, hall 5 (by omega)⟩, hall 6 (by omega)⟩,
      hall 7 (by omega)⟩, hall 8 (by omega)⟩, hall 9 (by omega)⟩, hall 10 (by omega)⟩,
      hall 11 (by omega)⟩, hall 12 (by omega)⟩, hall 13 (by omega)⟩, hall 14 (by omega)⟩,
      hall 15 (by omega)⟩

end WingProofs.TlsRecordProps
