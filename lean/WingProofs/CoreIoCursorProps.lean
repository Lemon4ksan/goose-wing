-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

-- Formal proofs over `WingProofs.Gen.CoreIoCursor` (generated from core/io/cursor.goose).
-- Covers ByteCursor, BitStreamReader transactional rollback & width/state bounds, and
-- ByteBuilder big-endian encoding exactness.
-- Pure kernel proofs (zero bv_decide / native axioms).
import WingProofs.Gen.CoreIoCursor

namespace WingProofs.CoreIoCursorProps

open Hiss
open WingProofs.Gen.CoreIoCursor

#guard (put_u16 builder_init 0x1234).buf == #[0x12, 0x34]
#guard (put_u24 builder_init 0x123456).buf == #[0x12, 0x34, 0x56]
#guard (put_u32 builder_init 0x12345678).buf == #[0x12, 0x34, 0x56, 0x78]
#guard read_bits (make_bit_reader #[0xAB, 0xCD]) 0 == .ok (0, true, make_bit_reader #[0xAB, 0xCD])
#guard read_bits (make_bit_reader #[0xAB, 0xCD]) 57 == .ok (0, false, make_bit_reader #[0xAB, 0xCD])
#guard (read_bits (make_bit_reader #[0xAB, 0xCD]) 12).map (fun r => (r.1, r.2.1)) == .ok (0xABC, true)

theorem cursor_len_nonneg (c : ByteCursor) :
    0 ≤ (cursor_len c).toInt := by
  unfold cursor_len
  dsimp only [Id.run, pure, Pure.pure]
  by_cases h : Hiss.len c.buf >= 0
  · simp only [h, decide_true, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
    exact Int64.le_iff_toInt_le.mp h
  · simp only [decide_eq_false h, Bool.not_false, ↓reduceIte]; decide

theorem make_bit_reader_init (src : Array UInt8) :
    (make_bit_reader src).src = src ∧
    (make_bit_reader src).byte_pos = 0 ∧
    (make_bit_reader src).bit_buf = 0 ∧
    (make_bit_reader src).bit_cnt = 0 := by
  exact ⟨rfl, rfl, rfl, rfl⟩

-- Transactional rollback: `read_bits` leaves `br` unchanged on invalid width or corrupt reader state.
theorem read_bits_invalid_precondition_rollback (br : BitStreamReader) (width : Int64)
    (hbad : width < 0 ∨ width > 56 ∨ br.byte_pos < 0 ∨ br.bit_cnt < 0 ∨ br.bit_cnt > 64) :
    read_bits br width = .ok (0, false, br) := by
  have hf : (((((width >= 0) && (width <= 56)) && (br.byte_pos >= 0)) && (br.bit_cnt >= 0)) &&
             (br.bit_cnt <= 64)) = false := by
    cases h : (((((width >= 0) && (width <= 56)) && (br.byte_pos >= 0)) && (br.bit_cnt >= 0)) &&
               (br.bit_cnt <= 64))
    · rfl
    · exfalso
      simp only [Bool.and_eq_true, decide_eq_true_eq] at h
      rcases hbad with h1 | h2 | h3 | h4 | h5
      · exact Int64.not_le.mpr h1 h.1.1.1.1
      · exact Int64.not_le.mpr h2 h.1.1.1.2
      · exact Int64.not_le.mpr h3 h.1.1.2
      · exact Int64.not_le.mpr h4 h.1.2
      · exact Int64.not_le.mpr h5 h.2
  unfold read_bits
  simp [hf, pure, Except.pure]

-- Zero-width read always succeeds without advancing `br` when state invariants hold.
theorem read_bits_zero_width_noop (br : BitStreamReader)
    (hp : br.byte_pos ≥ 0) (hc0 : br.bit_cnt ≥ 0) (hc64 : br.bit_cnt ≤ 64) :
    read_bits br 0 = .ok (0, true, br) := by
  unfold read_bits
  simp [hp, hc0, hc64, pure, Except.pure]

-- ByteBuilder exact length growth laws.
theorem builder_put_sizes (b : ByteBuilder) (x8 : UInt8) (x16 : UInt16)
    (x24 x32 : UInt32) (data : Array UInt8) :
    builder_init.buf.size = 0 ∧
    (put_u8 b x8).buf.size = b.buf.size + 1 ∧
    (put_u16 b x16).buf.size = b.buf.size + 2 ∧
    (put_u24 b x24).buf.size = b.buf.size + 3 ∧
    (put_u32 b x32).buf.size = b.buf.size + 4 ∧
    (put_bytes b data).buf.size = b.buf.size + data.size := by
  refine ⟨rfl, ?_, ?_, ?_, ?_, ?_⟩
  · simp [put_u8, Id.run, pure, Pure.pure]
  · simp [put_u16, Id.run, pure, Pure.pure, Nat.add_assoc]
  · simp [put_u24, Id.run, pure, Pure.pure, Nat.add_assoc]
  · simp [put_u32, Id.run, pure, Pure.pure, Nat.add_assoc]
  · simp [put_bytes, Id.run, pure, Pure.pure]

-- ByteBuilder preserves offsets array on all value writes.
theorem builder_put_preserves_offsets (b : ByteBuilder) (x8 : UInt8) (x16 : UInt16)
    (x24 x32 : UInt32) (data : Array UInt8) :
    (put_u8 b x8).offsets = b.offsets ∧
    (put_u16 b x16).offsets = b.offsets ∧
    (put_u24 b x24).offsets = b.offsets ∧
    (put_u32 b x32).offsets = b.offsets ∧
    (put_bytes b data).offsets = b.offsets := by
  exact ⟨rfl, rfl, rfl, rfl, rfl⟩

-- Exact big-endian roundtrip of `put_u16`: bytes `[b0, b1]` reconstruct `val`.
theorem put_u16_be_roundtrip (val : UInt16) :
    let out := (put_u16 builder_init val).buf
    out.size = 2 ∧
    (Hiss.shl (Hiss.cast out[0]! : UInt16) 8 ||| (Hiss.cast out[1]! : UInt16)) = val := by
  unfold put_u16 builder_init
  dsimp only [Id.run, pure, Pure.pure]
  refine ⟨rfl, ?_⟩
  have hv : val.toNat < 65536 := val.toBitVec.isLt
  have hhi : ((Hiss.cast ((Hiss.shr val 8) &&& 0xFF) : UInt8)).toNat = val.toNat / 256 := by
    rw [Hiss.shr_u16_nat_eq, show UInt16.ofNat (8 % 16) = 8 from rfl]
    change (BitVec.ofInt 8 (((val >>> (8 : UInt16)) &&& 0xFF).toNat : Int)).toNat = val.toNat / 256
    rw [UInt16.toNat_and, UInt16.toNat_shiftRight, show (8 : UInt16).toNat % 16 = 8 from rfl,
      Nat.shiftRight_eq_div_pow, show (0xFF : UInt16).toNat = 2 ^ 8 - 1 from rfl,
      Nat.and_two_pow_sub_one_eq_mod, Nat.mod_eq_of_lt (by omega),
      BitVec.toNat_ofInt, ← Int.natCast_emod, Int.toNat_natCast,
      Nat.mod_eq_of_lt (by change val.toNat / 2 ^ 8 < 2 ^ 8; omega)]
  have hlo : ((Hiss.cast (val &&& 0xFF) : UInt8)).toNat = val.toNat % 256 := by
    change (BitVec.ofInt 8 ((val &&& 0xFF).toNat : Int)).toNat = val.toNat % 256
    rw [UInt16.toNat_and, show (0xFF : UInt16).toNat = 2 ^ 8 - 1 from rfl,
      Nat.and_two_pow_sub_one_eq_mod, BitVec.toNat_ofInt, ← Int.natCast_emod,
      Int.toNat_natCast, Nat.mod_eq_of_lt (Nat.mod_lt _ (by decide))]
  have hc8_16 : ∀ b : UInt8, (Hiss.cast b : UInt16).toNat = b.toNat := fun b => by
    have hb : b.toNat < 256 := b.toBitVec.isLt
    change (BitVec.ofInt 16 (b.toNat : Int)).toNat = b.toNat
    rw [BitVec.toNat_ofInt, ← Int.natCast_emod, Int.toNat_natCast, Nat.mod_eq_of_lt (by omega)]
  have hsh : (Hiss.shl (Hiss.cast (Hiss.cast ((Hiss.shr val 8) &&& 0xFF) : UInt8) : UInt16) 8).toNat =
      (val.toNat / 256) * 2 ^ 8 := by
    rw [Hiss.shl_u16_nat_eq, show UInt16.ofNat (8 % 16) = 8 from rfl,
      UInt16.toNat_shiftLeft, hc8_16, hhi, show (8 : UInt16).toNat = 8 from rfl,
      show 8 % 16 = 8 from rfl, Nat.shiftLeft_eq,
      Nat.mod_eq_of_lt (by change val.toNat / 256 * 2 ^ 8 < 2 ^ 16; omega)]
  apply UInt16.eq_of_toBitVec_eq; apply BitVec.eq_of_toNat_eq; apply Nat.eq_of_testBit_eq
  intro i
  change (Hiss.shl (Hiss.cast (Hiss.cast ((Hiss.shr val 8) &&& 0xFF) : UInt8) : UInt16) 8 |||
          (Hiss.cast (Hiss.cast (val &&& 0xFF) : UInt8) : UInt16)).toNat.testBit i = val.toNat.testBit i
  rw [UInt16.toNat_or, hsh, hc8_16, hlo, Nat.testBit_or, Nat.testBit_mul_two_pow]
  by_cases hi : i < 8
  · rw [decide_eq_false (by omega), Bool.false_and, Bool.false_or]
    have hm := Nat.testBit_mod_two_pow val.toNat 8 i
    rw [decide_eq_true hi, Bool.true_and] at hm; exact hm
  · have hge : 8 ≤ i := by omega
    have hlo_hi : (val.toNat % 256).testBit i = false :=
      Nat.testBit_lt_two_pow (Nat.lt_of_lt_of_le (show val.toNat % 256 < 2 ^ 8 from Nat.mod_lt _ (by decide))
        (Nat.pow_le_pow_right (by decide) hge))
    rw [decide_eq_true hge, Bool.true_and, hlo_hi, Bool.or_false,
      Nat.testBit_eq_decide_div_mod_eq, Nat.testBit_eq_decide_div_mod_eq,
      Nat.div_div_eq_div_mul, show (256 : Nat) = 2 ^ 8 from rfl,
      ← Nat.pow_add, show 8 + (i - 8) = i by omega]

end WingProofs.CoreIoCursorProps
