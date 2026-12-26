-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

-- Formal proofs over `WingProofs.Gen.ChunkedFsm`
-- (translated from goose-wing/http/headers/chunked_fsm.goose).
-- Covers RFC 9112 §7.1/§7.1.1 FSM invariants: reset, size mask, sticky Error,
-- bare-LF rejection (CVE-2023-45287), BWS guards, hex/LF overflow guards, and split-CRLF checks.
import WingProofs.Gen.ChunkedFsm

namespace WingProofs.ChunkedFsmProps

open Hiss
open WingProofs.Gen.ChunkedFsm

-- Ground-truth checks (RFC 9112 §7.1, §7.1.1).
#guard new_chunk_fsm_decoder.state == 0
#guard chunk_fsm_size 0xC000000000000007 == 7
#guard chunk_fsm_has_size 0x8000000000000000 == true
#guard chunk_fsm_has_size 0x4000000000000000 == false
#guard (feed_chunk_hex_char new_chunk_fsm_decoder 49).map (fun r => (r.1, chunk_fsm_size r.2.state)) == .ok (true, 1)
#guard (feed_chunk_hex_char new_chunk_fsm_decoder 10).map (fun r => (r.1, r.2.state)) == .ok (false, CHUNK_STATE_IS_ERROR)
#guard (feed_chunk_hex_char new_chunk_fsm_decoder 32).map (fun r => (r.1, r.2.state)) == .ok (false, CHUNK_STATE_IS_ERROR)
#guard (finish_chunk_ext_lf { state := 5 } false).2.2 == true
#guard (finish_chunk_ext_lf { state := CHUNK_STATE_SIZE_MASK - 1 } false).1 == false
#guard (feed_chunk_body_full { state := 7 } #[0x68, 0x69, 0x0D, 0x0A] 0 4).map (fun r => (r.1, r.2.1, r.2.2.2)) ==
  .ok (.YieldChunk, #[0x68, 0x69], 4)
#guard (feed_chunk_body_full { state := 1 } #[0x0D] 0 1).map (fun r => (r.1, r.2.2.1.state)) ==
  .ok (.Error, CHUNK_STATE_IS_ERROR)
#guard (feed_chunk_body_partial { state := 2 } #[0x0A] 0 2 1).map (fun r => (r.1, r.2.2.1.state)) ==
  .ok (.Error, CHUNK_STATE_IS_ERROR)

private theorem int64_cast_u8_toInt (b : UInt8) : (Hiss.cast b : Int64).toInt = (b.toNat : Int) := by
  have hb8 : b.toNat < 256 := b.toBitVec.isLt
  have hblt : b.toNat < 2 ^ 63 := by omega
  have heq : (Hiss.cast b : Int64) = Int64.ofNat b.toNat := by
    apply Int64.toBitVec_inj.mp
    change BitVec.ofInt 64 (b.toNat : Int) = BitVec.ofNat 64 b.toNat
    rw [BitVec.ofInt_natCast]
  rw [heq, int64_toInt_ofNat_lt hblt]

private def isValidHexEntry (v : Int8) : Bool :=
  v == -1 || (v >= 0 && v <= 15)

set_option maxRecDepth 4096 in
private theorem hex_val_lut_size : HEX_VAL_LUT.size = 256 := rfl

set_option maxRecDepth 4096 in
private theorem hex_val_lut_all : HEX_VAL_LUT.toList.all isValidHexEntry = true := by
  decide

theorem chunk_fsm_reset_eq_new (dec : ChunkFsmDecoder) :
    chunk_fsm_reset dec = new_chunk_fsm_decoder := by
  cases dec
  rfl

theorem chunk_fsm_size_le_mask (s : UInt64) :
    chunk_fsm_size s ≤ CHUNK_STATE_SIZE_MASK := by
  simp only [chunk_fsm_size, CHUNK_STATE_SIZE_MASK, Id.run, pure, Pure.pure]
  exact UInt64.le_iff_toNat_le.mpr (by rw [UInt64.toNat_and]; exact Nat.and_le_right)

theorem chunk_fsm_has_size_spec (s : UInt64) :
    chunk_fsm_has_size s = ((s &&& CHUNK_STATE_HAS_SIZE) != 0) := rfl

theorem fail_chunk_trailer_sets_error (dec : ChunkFsmDecoder) :
    fail_chunk_trailer dec = (.Error, { dec with state := CHUNK_STATE_IS_ERROR }) := rfl

/-- Sticky error: `record_chunk_fsm_overhead` leaves `dec` unchanged when `st = .Error`. -/
theorem record_overhead_preserves_error (dec : ChunkFsmDecoder) (c p : Int64) :
    record_chunk_fsm_overhead dec .Error c p = (.Error, dec) := by
  simp [record_chunk_fsm_overhead]

/-- Overhead ratio guard transitions state to `CHUNK_STATE_IS_ERROR` and returns `.Error`. -/
theorem record_overhead_excessive_sets_error (dec : ChunkFsmDecoder) (st : ChunkFsmStatus)
    (c p : Int64) (hst : st ≠ .Error)
    (hex : is_chunk_overhead_excessive
      (add_sat_i64 dec.total_read (Hiss.max 0 c))
      (add_sat_i64 dec.total_overhead (sub_sat_i64 (Hiss.max 0 c) (Hiss.max 0 p))) = true) :
    (record_chunk_fsm_overhead dec st c p).1 = .Error ∧
    (record_chunk_fsm_overhead dec st c p).2.state = CHUNK_STATE_IS_ERROR := by
  have hne : (st != ChunkFsmStatus.Error) = true := bne_iff_ne.mpr hst
  simp [record_chunk_fsm_overhead, hne, hex]

/-- `hex_digit_to_val` never aborts on any byte and always yields `-1..15`. -/
theorem hex_digit_to_val_bounds (b : UInt8) :
    ∃ v, hex_digit_to_val b = .ok v ∧ -1 ≤ v.toInt ∧ v.toInt ≤ 15 := by
  have hblt : b.toNat < 256 := b.toBitVec.isLt
  have hbi : (Hiss.cast b : Int64).toInt = (b.toNat : Int) := int64_cast_u8_toInt b
  have hidx_lt : b.toNat < HEX_VAL_LUT.size := by rw [hex_val_lut_size]; exact hblt
  have hget : Hiss.get HEX_VAL_LUT (Hiss.cast b : Int64) = .ok HEX_VAL_LUT[b.toNat] := by
    have := Hiss.get_of_bounds HEX_VAL_LUT (Hiss.cast b : Int64) (by omega)
      (by rw [hex_val_lut_size]; omega)
    simpa [hbi] using this
  have hmem : HEX_VAL_LUT[b.toNat] ∈ HEX_VAL_LUT.toList := by
    have hlt_l : b.toNat < HEX_VAL_LUT.toList.length := by simpa using hidx_lt
    exact List.mem_of_getElem (i := b.toNat) (h := hlt_l) rfl
  have hok : isValidHexEntry HEX_VAL_LUT[b.toNat] = true :=
    List.all_eq_true.mp hex_val_lut_all _ hmem
  have hbd : -1 ≤ HEX_VAL_LUT[b.toNat].toInt ∧ HEX_VAL_LUT[b.toNat].toInt ≤ 15 := by
    unfold isValidHexEntry at hok
    simp only [Bool.or_eq_true, Bool.and_eq_true, beq_iff_eq, decide_eq_true_eq] at hok
    rcases hok with h1 | ⟨h2, h3⟩
    · rw [h1]; decide
    · have h0 : (0 : Int8).toInt = 0 := by decide
      have h15 : (15 : Int8).toInt = 15 := by decide
      have hle0 := Int8.le_iff_toInt_le.mp h2
      have hle15 := Int8.le_iff_toInt_le.mp h3
      omega
  refine ⟨(Hiss.cast HEX_VAL_LUT[b.toNat] : Int32), ?_, ?_⟩
  · unfold hex_digit_to_val; rw [hget]; rfl
  · have hcast : (Hiss.cast HEX_VAL_LUT[b.toNat] : Int32).toInt = HEX_VAL_LUT[b.toNat].toInt := by
      change (Int32.ofBitVec (BitVec.ofInt 32 HEX_VAL_LUT[b.toNat].toInt)).toInt =
        HEX_VAL_LUT[b.toNat].toInt
      rw [Int32.toInt_ofBitVec, BitVec.toInt_ofInt]
      unfold Int.bmod
      have h1 : -1 ≤ HEX_VAL_LUT[b.toNat].toInt := hbd.1
      have h2 : HEX_VAL_LUT[b.toNat].toInt ≤ 15 := hbd.2
      dsimp only
      split <;> omega
    omega

private theorem u32_add1_gt_1024 (x : UInt32) (hlo : x ≥ 1024) (hhi : x < 0xFFFFFFFF) :
    x + 1 > 1024 := by
  have hlo' : 1024 ≤ x.toNat := UInt32.le_iff_toNat_le.mp hlo
  have hhi' : x.toNat < 0xFFFFFFFF := UInt32.lt_iff_toNat_lt.mp hhi
  apply UInt32.lt_iff_toNat_lt.mpr
  change 1024 < (x.toNat + 1) % 2 ^ 32
  rw [Nat.mod_eq_of_lt (by omega)]
  omega

private theorem u32_add1_le_1024 (x : UInt32) (h : x < 1024) :
    ¬ (x + 1 > 1024) := by
  have h' : x.toNat < 1024 := UInt32.lt_iff_toNat_lt.mp h
  intro hgt
  have hgt' : 1024 < (x + 1).toNat := UInt32.lt_iff_toNat_lt.mp hgt
  change 1024 < (x.toNat + 1) % 2 ^ 32 at hgt'
  rw [Nat.mod_eq_of_lt (by omega)] at hgt'
  omega

/-- Extension byte counter limit rejects any input once `ext_bytes >= 1024` (before `u32` wrap). -/
theorem feed_chunk_hex_char_ext_limit (dec : ChunkFsmDecoder) (c : UInt8)
    (hlo : dec.ext_bytes ≥ 1024) (hhi : dec.ext_bytes < 0xFFFFFFFF) :
    feed_chunk_hex_char dec c =
      .ok (false, { dec with ext_bytes := dec.ext_bytes + 1, state := CHUNK_STATE_IS_ERROR }) := by
  have hgt : dec.ext_bytes + 1 > 1024 := u32_add1_gt_1024 dec.ext_bytes hlo hhi
  simp [feed_chunk_hex_char, hgt, pure, Except.pure]

/-- RFC 9112 §7.1 (CVE-2023-45287): Bare LF (`0x0A`) in chunk size always latches Error. -/
theorem feed_chunk_hex_char_rejects_bare_lf (dec : ChunkFsmDecoder) (h : dec.ext_bytes < 1024) :
    ∃ dec', feed_chunk_hex_char dec 10 = .ok (false, dec') ∧
      dec'.state = CHUNK_STATE_IS_ERROR := by
  have hle : ¬ (dec.ext_bytes + 1 > 1024) := u32_add1_le_1024 dec.ext_bytes h
  exact ⟨{ dec with ext_bytes := dec.ext_bytes + 1, state := CHUNK_STATE_IS_ERROR },
    by simp [feed_chunk_hex_char, hle, pure, Except.pure], rfl⟩

/-- RFC 9112 §7.1.1: Leading BWS before any hex digit is rejected. -/
theorem feed_chunk_hex_char_rejects_bws_before_hex (dec : ChunkFsmDecoder) (c : UInt8)
    (h : dec.ext_bytes < 1024) (hc : c = 32 ∨ c = 9)
    (hns : (dec.state &&& CHUNK_STATE_SEEN_HEX) = 0) :
    ∃ dec', feed_chunk_hex_char dec c = .ok (false, dec') ∧
      dec'.state = CHUNK_STATE_IS_ERROR := by
  have hle : ¬ (dec.ext_bytes + 1 > 1024) := u32_add1_le_1024 dec.ext_bytes h
  rcases hc with rfl | rfl <;>
    exact ⟨{ dec with ext_bytes := dec.ext_bytes + 1, state := CHUNK_STATE_IS_ERROR },
      by simp [feed_chunk_hex_char, hle, hns, pure, Except.pure], rfl⟩

/-- RFC 9112 §7.1.1: CR immediately after BWS without chunk extension is rejected. -/
theorem feed_chunk_hex_char_rejects_cr_after_bws (dec : ChunkFsmDecoder)
    (h : dec.ext_bytes < 1024) (hbws : (dec.state &&& CHUNK_STATE_SEEN_BWS) ≠ 0) :
    ∃ dec', feed_chunk_hex_char dec 13 = .ok (false, dec') ∧
      dec'.state = CHUNK_STATE_IS_ERROR := by
  have hle : ¬ (dec.ext_bytes + 1 > 1024) := u32_add1_le_1024 dec.ext_bytes h
  have hbz : ((dec.state &&& CHUNK_STATE_SEEN_BWS) == 0) = false := beq_false_of_ne hbws
  exact ⟨{ dec with ext_bytes := dec.ext_bytes + 1, state := CHUNK_STATE_IS_ERROR },
    by simp [feed_chunk_hex_char, hle, hbz, pure, Except.pure], rfl⟩

/-- `feed_chunk_hex_char` rejects hex digits once `CHUNK_STATE_SIZE_OVERFLOW` bits are set. -/
theorem feed_chunk_hex_char_overflow_guard (dec : ChunkFsmDecoder) (c : UInt8)
    (h : dec.ext_bytes < 1024)
    (hnbws : (dec.state &&& CHUNK_STATE_SEEN_BWS) = 0)
    (hovf : ((chunk_fsm_size dec.state) &&& CHUNK_STATE_SIZE_OVERFLOW) ≠ 0)
    (hc : c ≠ 32 ∧ c ≠ 9 ∧ c ≠ 59 ∧ c ≠ 13 ∧ c ≠ 10) :
    ∃ dec', feed_chunk_hex_char dec c = .ok (false, dec') ∧
      dec'.state = CHUNK_STATE_IS_ERROR := by
  have hle : ¬ (dec.ext_bytes + 1 > 1024) := u32_add1_le_1024 dec.ext_bytes h
  obtain ⟨v, hv, _, _⟩ := hex_digit_to_val_bounds c
  refine ⟨{ dec with ext_bytes := dec.ext_bytes + 1, state := CHUNK_STATE_IS_ERROR }, ?_, rfl⟩
  have h32 : (c == 32) = false := beq_false_of_ne hc.1
  have h9 : (c == 9) = false := beq_false_of_ne hc.2.1
  have h59 : (c == 59) = false := beq_false_of_ne hc.2.2.1
  have h13 : (c == 13) = false := beq_false_of_ne hc.2.2.2.1
  have h10 : (c == 10) = false := beq_false_of_ne hc.2.2.2.2
  have hon : ((chunk_fsm_size dec.state &&& CHUNK_STATE_SIZE_OVERFLOW) != 0) = true :=
    bne_iff_ne.mpr hovf
  unfold feed_chunk_hex_char
  simp only [hle, h32, h9, h59, h13, h10, hnbws, hv, bind, Except.bind, pure, Except.pure,
    Bool.or_false, Bool.false_eq_true, ↓reduceIte, bne_self_eq_false]
  split
  · rfl
  · simp

/-- `finish_chunk_ext_lf` prevents wrapping past `CHUNK_STATE_SIZE_MASK` when adding 2 for CRLF. -/
theorem finish_chunk_ext_lf_overflow_guard (dec : ChunkFsmDecoder) (done : Bool)
    (h : (dec.state &&& CHUNK_STATE_SIZE_MASK) > CHUNK_STATE_SIZE_MASK - 2) :
    finish_chunk_ext_lf dec done = (false, { dec with state := CHUNK_STATE_IS_ERROR }, done) := by
  have hn : ¬ ((dec.state &&& CHUNK_STATE_SIZE_MASK) <= CHUNK_STATE_SIZE_MASK - 2) := by
    intro hle
    have h1 := UInt64.le_iff_toNat_le.mp hle
    have h2 := UInt64.lt_iff_toNat_lt.mp h
    omega
  simp [finish_chunk_ext_lf, hn]

/-- On success, `finish_chunk_ext_lf` sets `HAS_SIZE`, resets `ext_bytes`, sets `done = true`,
and adds 2 (CRLF overhead) to the masked chunk size. -/
theorem finish_chunk_ext_lf_sets_has_size (dec : ChunkFsmDecoder) (done : Bool)
    (h : (dec.state &&& CHUNK_STATE_SIZE_MASK) ≤ CHUNK_STATE_SIZE_MASK - 2) :
    (finish_chunk_ext_lf dec done).1 = true ∧
    (finish_chunk_ext_lf dec done).2.2 = true ∧
    chunk_fsm_has_size (finish_chunk_ext_lf dec done).2.1.state = true ∧
    (finish_chunk_ext_lf dec done).2.1.ext_bytes = 0 ∧
    chunk_fsm_size (finish_chunk_ext_lf dec done).2.1.state = chunk_fsm_size dec.state + 2 := by
  unfold finish_chunk_ext_lf
  dsimp only [Id.run, pure, Pure.pure]
  have hle_b : decide ((dec.state &&& CHUNK_STATE_SIZE_MASK) ≤ CHUNK_STATE_SIZE_MASK - 2) = true :=
    decide_eq_true h
  rw [ite_eq_right (by simp [hle_b])]
  have hcur_le : (dec.state &&& CHUNK_STATE_SIZE_MASK).toNat ≤ 0x0000FFFFFFFFFFFD := by
    exact UInt64.le_iff_toNat_le.mp h
  have hadd_nat : ((dec.state &&& CHUNK_STATE_SIZE_MASK) + 2).toNat =
      (dec.state &&& CHUNK_STATE_SIZE_MASK).toNat + 2 := by
    rw [UInt64.toNat_add, show (2 : UInt64).toNat = 2 from rfl, Nat.mod_eq_of_lt (by omega)]
  have hadd_lt : ((dec.state &&& CHUNK_STATE_SIZE_MASK) + 2).toNat < 2 ^ 48 := by omega
  refine ⟨rfl, rfl, ?_, rfl, ?_⟩
  · unfold chunk_fsm_has_size
    dsimp only [Id.run, pure, Pure.pure]
    apply bne_iff_ne.mpr
    intro hz
    have h63 := congrArg (fun x : UInt64 => x.toNat.testBit 63) hz
    change (((((dec.state &&& CHUNK_STATE_SIZE_MASK) + 2).toNat ||| 0x8000000000000000) |||
      0x4000000000000000) &&& 0x8000000000000000).testBit 63 = (0 : Nat).testBit 63 at h63
    simp only [Nat.testBit_and, Nat.testBit_or,
      show (0x8000000000000000 : Nat).testBit 63 = true by decide,
      Bool.or_true, Bool.true_or, Bool.and_true, Nat.zero_testBit] at h63
    exact Bool.noConfusion h63
  · unfold chunk_fsm_size
    dsimp only [Id.run, pure, Pure.pure]
    apply UInt64.eq_of_toBitVec_eq; apply BitVec.eq_of_toNat_eq
    apply Nat.eq_of_testBit_eq; intro i
    change (((((dec.state &&& CHUNK_STATE_SIZE_MASK) + 2).toNat ||| 0x8000000000000000) |||
      0x4000000000000000) &&& 0x0000FFFFFFFFFFFF).testBit i =
      ((dec.state &&& CHUNK_STATE_SIZE_MASK) + 2).toNat.testBit i
    rw [Nat.testBit_and, Nat.testBit_or, Nat.testBit_or]
    by_cases hi : i < 48
    · have hm : (0x0000FFFFFFFFFFFF : Nat).testBit i = true := by
        rw [show (0x0000FFFFFFFFFFFF : Nat) = 2 ^ 48 - 1 from rfl,
          Nat.testBit_two_pow_sub_one]; exact decide_eq_true hi
      have h63 : (0x8000000000000000 : Nat).testBit i = false := by
        rw [show (0x8000000000000000 : Nat) = 2 ^ 63 from rfl, Nat.testBit_two_pow]
        exact decide_eq_false (by omega)
      have h62 : (0x4000000000000000 : Nat).testBit i = false := by
        rw [show (0x4000000000000000 : Nat) = 2 ^ 62 from rfl, Nat.testBit_two_pow]
        exact decide_eq_false (by omega)
      simp [hm, h63, h62]
    · have hm : (0x0000FFFFFFFFFFFF : Nat).testBit i = false := by
        rw [show (0x0000FFFFFFFFFFFF : Nat) = 2 ^ 48 - 1 from rfl,
          Nat.testBit_two_pow_sub_one]; exact decide_eq_false hi
      have hzero : ((dec.state &&& CHUNK_STATE_SIZE_MASK) + 2).toNat.testBit i = false := by
        have hpow : 2 ^ 48 ≤ 2 ^ i := Nat.pow_le_pow_right (by decide) (by omega)
        have hlt_i : ((dec.state &&& CHUNK_STATE_SIZE_MASK) + 2).toNat < 2 ^ i :=
          Nat.lt_of_lt_of_le hadd_lt hpow
        exact Nat.testBit_lt_two_pow hlt_i
      have hzero' : ((dec.state.toNat &&& CHUNK_STATE_SIZE_MASK.toNat) + 2) % 2 ^ 64 < 2 ^ i := by
        have h1 : ((dec.state &&& CHUNK_STATE_SIZE_MASK) + 2).toNat =
            ((dec.state.toNat &&& CHUNK_STATE_SIZE_MASK.toNat) + 2) % 2 ^ 64 := by
          rw [UInt64.toNat_add, show (2 : UInt64).toNat = 2 from rfl]; rfl
        rw [← h1]
        exact Nat.lt_of_lt_of_le hadd_lt (Nat.pow_le_pow_right (by decide) (by omega))
      simp [hm, Nat.testBit_lt_two_pow hzero']

/-- Split CRLF invariant: expecting final `\n` (`size = 1`), any byte != `0x0A` latches Error. -/
theorem feed_chunk_body_full_split_crlf_rejects_non_lf (dec : ChunkFsmDecoder)
    (data : Array UInt8) (off : Int64) (hlo : 0 ≤ off.toInt) (hhi : off.toInt.toNat < data.size)
    (hsz : data.size < 2 ^ 63) (hnlf : data[off.toInt.toNat] ≠ 10) :
    ∃ out dec', feed_chunk_body_full dec data off 1 = .ok (.Error, out, dec', off) ∧
      dec'.state = CHUNK_STATE_IS_ERROR := by
  have hlen : (Hiss.len data).toInt = (data.size : Int) := int64_toInt_ofNat_lt hsz
  have hhi_i : off.toInt < (data.size : Int) := by
    have := Int.toNat_of_nonneg hlo; omega
  have hge0 : off >= 0 := by
    change (0 : Int64) ≤ off; have hz : (0 : Int64).toInt = 0 := by decide
    exact Int64.le_iff_toInt_le.mpr (by omega)
  have hle : off <= Hiss.len data := Int64.le_iff_toInt_le.mpr (by omega)
  have hs0 : Hiss.slice data 0 0 = .ok #[] := by
    have h0n : (0 : Int64).toInt.toNat = 0 := by decide
    have h0 : (0 : Int64).toInt = 0 := by decide
    have hs := Hiss.slice_of_bounds data 0 0 (by omega) (by omega) (by omega)
    rw [h0n] at hs
    have he : data.extract 0 0 = #[] := by
      apply Array.eq_empty_of_size_eq_zero; rw [Array.size_extract]; omega
    rw [hs, he]
  have hst : Hiss.slice data off (Hiss.len data) = .ok (data.extract off.toInt.toNat data.size) := by
    have := Hiss.slice_of_bounds data off (Hiss.len data) hlo (by omega) (by omega)
    simpa [hlen] using this
  have htsz : (data.extract off.toInt.toNat data.size).size = data.size - off.toInt.toNat := by
    rw [Array.size_extract, Nat.min_self]
  have htge1 : decide (Hiss.len (data.extract off.toInt.toNat data.size) < 1) = false := by
    apply decide_eq_false
    intro hl
    have hl' : (Hiss.len (data.extract off.toInt.toNat data.size)).toInt < (1 : Int64).toInt :=
      Int64.lt_iff_toInt_lt.mp hl
    have hlsz : (Hiss.len (data.extract off.toInt.toNat data.size)).toInt = ((data.size - off.toInt.toNat : Nat) : Int) := by
      rw [Hiss.len, int64_toInt_ofNat_lt (by omega), htsz]
    have h1 : (1 : Int64).toInt = 1 := by decide
    omega
  have ht0 : Hiss.get (data.extract off.toInt.toNat data.size) 0 = .ok data[off.toInt.toNat] := by
    have h0 : (0 : Int64).toInt = 0 := by decide
    have := Hiss.get_of_bounds (data.extract off.toInt.toNat data.size) 0 (by omega) (by omega)
    simpa [Array.getElem_extract] using this
  have hne : (data[off.toInt.toNat] != 10) = true := bne_iff_ne.mpr hnlf
  have hge0_b : decide (off >= 0) = true := decide_eq_true hge0
  have hle_b : decide (off <= Hiss.len data) = true := decide_eq_true hle
  have hcond_ok : (off >= 0 && off <= Hiss.len data) = true := by
    simp only [hge0_b, hle_b, Bool.and_self]
  refine ⟨#[], { dec with state := CHUNK_STATE_IS_ERROR }, ?_, rfl⟩
  unfold feed_chunk_body_full
  dsimp only [bind, Except.bind]
  rw [ite_eq_right (by rw [hcond_ok]; decide)]
  rw [hst]
  dsimp only
  rw [ite_eq_right (by decide : ¬ ((1 : UInt64) > 2)), ite_eq_right (by decide : ¬ ((1 : UInt64) == 2) = true)]
  rw [ite_eq_right (by intro h; exact absurd (decide_eq_true h) (by rw [htge1]; decide))]
  rw [ht0]
  dsimp only [pure, Except.pure]
  rw [ite_eq_left hne, hs0]

/-- Split CRLF invariant: with `size = 2` (expecting `\r\n`), first byte != `0x0D` latches Error. -/
theorem feed_chunk_body_partial_size2_rejects_non_cr (dec : ChunkFsmDecoder)
    (data : Array UInt8) (off : Int64) (hlo : 0 ≤ off.toInt) (hhi : off.toInt.toNat < data.size)
    (hsz : data.size < 2 ^ 63) (hncr : data[off.toInt.toNat] ≠ 13) :
    ∃ out dec', feed_chunk_body_partial dec data off 2 1 = .ok (.Error, out, dec', off) ∧
      dec'.state = CHUNK_STATE_IS_ERROR := by
  have hlen : (Hiss.len data).toInt = (data.size : Int) := int64_toInt_ofNat_lt hsz
  have hhi_i : off.toInt < (data.size : Int) := by
    have := Int.toNat_of_nonneg hlo; omega
  have hge0 : off >= 0 := by
    change (0 : Int64) ≤ off; have hz : (0 : Int64).toInt = 0 := by decide
    exact Int64.le_iff_toInt_le.mpr (by omega)
  have hle : off <= Hiss.len data := Int64.le_iff_toInt_le.mpr (by omega)
  have hs0 : Hiss.slice data 0 0 = .ok #[] := by
    have h0n : (0 : Int64).toInt.toNat = 0 := by decide
    have h0 : (0 : Int64).toInt = 0 := by decide
    have hs := Hiss.slice_of_bounds data 0 0 (by omega) (by omega) (by omega)
    rw [h0n] at hs
    have he : data.extract 0 0 = #[] := by
      apply Array.eq_empty_of_size_eq_zero; rw [Array.size_extract]; omega
    rw [hs, he]
  have hst : Hiss.slice data off (Hiss.len data) = .ok (data.extract off.toInt.toNat data.size) := by
    have := Hiss.slice_of_bounds data off (Hiss.len data) hlo (by omega) (by omega)
    simpa [hlen] using this
  have htsz : (data.extract off.toInt.toNat data.size).size = data.size - off.toInt.toNat := by
    rw [Array.size_extract, Nat.min_self]
  have htge1 : decide (Hiss.len (data.extract off.toInt.toNat data.size) < 1) = false := by
    apply decide_eq_false
    intro hl
    have hl' : (Hiss.len (data.extract off.toInt.toNat data.size)).toInt < (1 : Int64).toInt :=
      Int64.lt_iff_toInt_lt.mp hl
    have hlsz : (Hiss.len (data.extract off.toInt.toNat data.size)).toInt = ((data.size - off.toInt.toNat : Nat) : Int) := by
      rw [Hiss.len, int64_toInt_ofNat_lt (by omega), htsz]
    have h1 : (1 : Int64).toInt = 1 := by decide
    omega
  have ht0 : Hiss.get (data.extract off.toInt.toNat data.size) 0 = .ok data[off.toInt.toNat] := by
    have h0 : (0 : Int64).toInt = 0 := by decide
    have := Hiss.get_of_bounds (data.extract off.toInt.toNat data.size) 0 (by omega) (by omega)
    simpa [Array.getElem_extract] using this
  have hne : (data[off.toInt.toNat] != 13) = true := bne_iff_ne.mpr hncr
  have h1ge : decide ((1 : Int64) >= 0) = true := by decide
  have h1le2 : decide ((Hiss.cast (1 : Int64) : UInt64) <= 2) = true := by decide
  have hge0_b : decide (off >= 0) = true := decide_eq_true hge0
  have hle_b : decide (off <= Hiss.len data) = true := decide_eq_true hle
  have hcond_ok : ((off >= 0 && off <= Hiss.len data) && ((1 : Int64) >= 0 && (Hiss.cast (1 : Int64) : UInt64) <= 2)) = true := by
    simp only [hge0_b, hle_b, h1ge, h1le2, Bool.and_self]
  refine ⟨#[], { dec with state := CHUNK_STATE_IS_ERROR }, ?_, rfl⟩
  unfold feed_chunk_body_partial
  dsimp only [bind, Except.bind]
  have hnot_cond : ¬ ((!((off >= 0 && off <= Hiss.len data) && (1 : Int64) >= 0 && (Hiss.cast (1 : Int64) : UInt64) <= 2)) = true) := by
    simp only [hge0_b, hle_b, h1ge, h1le2, Bool.and_self, Bool.not_true, Bool.false_eq_true, not_false_eq_true]
  rw [ite_eq_right hnot_cond]
  rw [hst]
  dsimp only
  rw [hs0]
  dsimp only
  rw [ite_eq_right (by decide : ¬ ((2 : UInt64) > 2)), ite_eq_left (by decide : ((2 : UInt64) == 2) = true)]
  rw [ite_eq_right (by intro h; exact absurd (decide_eq_true h) (by rw [htge1]; decide))]
  rw [ht0]
  dsimp only [pure, Except.pure]
  rw [ite_eq_left hne]

end WingProofs.ChunkedFsmProps
