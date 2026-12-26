-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

-- Pure-kernel formal proofs over `WingProofs.Gen.HttpHeadersWire`
-- (translated from goose-wing/http/headers/wire_internal.goose, RFC 9110 §5.6.4/§8.6, RFC 9112 §7.1).
import WingProofs.Gen.HttpHeadersWire

namespace WingProofs.HttpHeadersWireProps

open Hiss
open WingProofs.Gen.HttpHeadersWire

#guard parse_cl_digits "0".toUTF8.data 99 == (true, 0)
#guard parse_cl_digits "1024".toUTF8.data 0 == (true, 1024)
#guard parse_cl_digits "9223372036854775807".toUTF8.data 0 == (true, 9223372036854775807)
#guard parse_cl_digits "9223372036854775808".toUTF8.data 42 == (false, 42)
#guard parse_cl_digits "".toUTF8.data 42 == (false, 42)
#guard parse_cl_digits "+10".toUTF8.data 42 == (false, 42)
#guard parse_cl_digits "-1".toUTF8.data 42 == (false, 42)
#guard parse_cl_digits "10 ".toUTF8.data 42 == (false, 42)
#guard validate_chunk_size_line_chars "1a;ext=1".toUTF8.data == .ok ChunkedDecodeError.None
#guard validate_chunk_size_line_chars "".toUTF8.data == .ok ChunkedDecodeError.InvalidChunkSizeHex
#guard validate_chunk_size_line_chars " 1a".toUTF8.data == .ok ChunkedDecodeError.InvalidChunkSizeHex
#guard validate_chunk_size_line_chars "\t1a".toUTF8.data == .ok ChunkedDecodeError.InvalidChunkSizeHex
#guard validate_chunk_size_line_chars "1a\r".toUTF8.data == .ok ChunkedDecodeError.InvalidChunkExtension
#guard validate_chunk_size_line_chars "1a\x00".toUTF8.data == .ok ChunkedDecodeError.InvalidChunkExtension
#guard is_valid_rfc9110_quoted_string "\"hello\"".toUTF8.data == .ok true
#guard is_valid_rfc9110_quoted_string "\"a\\\"b\"".toUTF8.data == .ok true
#guard is_valid_rfc9110_quoted_string "\"a\\\"".toUTF8.data == .ok false
#guard is_valid_rfc9110_quoted_string "\"unclosed".toUTF8.data == .ok false
#guard is_valid_rfc9110_quoted_string "\"".toUTF8.data == .ok false
#guard is_valid_rfc9110_quoted_string "".toUTF8.data == .ok false
#guard parse_hex_chunk_value "1a;ext".toUTF8.data 0 2 0 == .ok (ChunkedDecodeError.None, 26)
#guard parse_hex_chunk_value "ffffffffffffffff".toUTF8.data 0 16 7 == .ok (ChunkedDecodeError.ChunkSizeOverflow, 7)

theorem parse_cl_digits_transactional_and_nonneg (s : Array UInt8) (init : Int64) :
    let (ok, out) := parse_cl_digits s init
    (ok = false → out = init) ∧
    (ok = true → 0 ≤ out.toInt) := by
  unfold parse_cl_digits
  simp only [Id.run, pure, Pure.pure]
  split
  · exact ⟨fun _ => rfl, fun h => Bool.noConfusion h⟩
  · rename_i hok
    have hnum : (parse_u64_dec s).1 ≤ 0x7FFFFFFFFFFFFFFF := by
      have h1 : ((parse_u64_dec s).2 && ((parse_u64_dec s).1 ≤ 0x7FFFFFFFFFFFFFFF)) = true := by
        simpa using hok
      simp only [Bool.and_eq_true, decide_eq_true_eq] at h1
      exact h1.2
    have hle : (parse_u64_dec s).1.toNat ≤ 2 ^ 63 - 1 := by
      have := UInt64.le_iff_toNat_le.mp hnum
      have hmax : (0x7FFFFFFFFFFFFFFF : UInt64).toNat = 2 ^ 63 - 1 := by decide
      omega
    have hnonneg : 0 ≤ (Hiss.cast (parse_u64_dec s).1 : Int64).toInt := by
      rw [cast_u64_i64_eq, Int64.toInt, BitVec.toInt_eq_toNat_bmod]
      change 0 ≤ Int.bmod ((parse_u64_dec s).1.toNat : Int) (2 ^ 64)
      rw [Int.bmod_eq_of_le (by omega) (by omega)]
      omega
    exact ⟨fun h => Bool.noConfusion h, fun _ => hnonneg⟩

theorem parse_cl_digits_rejects_empty (init : Int64) :
    parse_cl_digits #[] init = (false, init) := by
  unfold parse_cl_digits parse_u64_dec parse_dec_bounded
  have h0 : ¬ ((Hiss.len (#[] : Array UInt8)) > 0) := by decide
  simp [h0, Id.run, pure, Pure.pure]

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

set_option maxRecDepth 2000 in
theorem is_tchar_non_abort (b : UInt8) :
    ∃ r, is_tchar b = .ok r ∧ (r = true → 0x21 ≤ b ∧ b ≤ 0x7E) := by
  have hcheck : ∀ x : UInt8,
      (match is_tchar x with
       | .ok r => (!r) || ((0x21 ≤ x) && (x ≤ 0x7E))
       | .error _ => false) = true :=
    forall_u8_of_16x16 _ (by decide)
  have hb := hcheck b
  cases hr : is_tchar b with
  | error e => rw [hr] at hb; cases hb
  | ok r =>
    rw [hr] at hb
    refine ⟨r, rfl, fun hrt => ?_⟩
    rw [hrt] at hb
    simp only [Bool.not_true, Bool.false_or, Bool.and_eq_true, decide_eq_true_eq] at hb
    exact hb

set_option maxRecDepth 2000 in
theorem hex_digit_to_val_non_abort_and_spec (b : UInt8) :
    ∃ v, hex_digit_to_val b = .ok v ∧
      ((0 ≤ v.toInt ∧ v.toInt ≤ 15) ↔ is_ascii_hexdigit b = true) := by
  have hcheck : ∀ x : UInt8,
      (match hex_digit_to_val x with
       | .ok v => ((0 ≤ v) && (v ≤ 15)) == is_ascii_hexdigit x
       | .error _ => false) = true :=
    forall_u8_of_16x16 _ (by decide)
  have hb := hcheck b
  cases hv : hex_digit_to_val b with
  | error e => rw [hv] at hb; cases hb
  | ok v =>
    rw [hv] at hb
    refine ⟨v, rfl, ?_⟩
    have heq := beq_iff_eq.mp hb
    rw [← heq]
    simp only [Bool.and_eq_true, decide_eq_true_eq, Int32.le_iff_toInt_le]
    have h0 : (0 : Int32).toInt = 0 := rfl
    have h15 : (15 : Int32).toInt = 15 := rfl
    rw [h0, h15]

set_option maxRecDepth 2000 in
theorem is_valid_header_value_byte_non_abort_and_spec (b : UInt8) :
    ∃ r, is_valid_header_value_byte b = .ok r ∧
      (r = true ↔ (b = 0x09 ∨ (0x20 ≤ b ∧ b ≠ 0x7F))) := by
  have hcheck : ∀ x : UInt8,
      (match is_valid_header_value_byte x with
       | .ok r => r == ((x == 0x09) || ((0x20 ≤ x) && (x != 0x7F)))
       | .error _ => false) = true :=
    forall_u8_of_16x16 _ (by decide)
  have hb := hcheck b
  cases hr : is_valid_header_value_byte b with
  | error e => rw [hr] at hb; cases hb
  | ok r =>
    rw [hr] at hb
    refine ⟨r, rfl, ?_⟩
    have heq := beq_iff_eq.mp hb
    rw [heq]
    simp only [Bool.or_eq_true, Bool.and_eq_true, beq_iff_eq, bne_iff_ne, decide_eq_true_eq]

theorem validate_chunk_size_line_chars_rejects_empty :
    validate_chunk_size_line_chars #[] = .ok ChunkedDecodeError.InvalidChunkSizeHex := by
  decide

theorem validate_chunk_size_line_chars_rejects_oversize (s : Array UInt8)
    (h1 : 1024 < s.size) (h2 : s.size < 2 ^ 63) :
    validate_chunk_size_line_chars s = .ok ChunkedDecodeError.InvalidChunkExtension := by
  unfold validate_chunk_size_line_chars
  have hlen : (Hiss.len s).toInt = (s.size : Int) := int64_len_toInt s h2
  have hpos : (Hiss.len s) > 0 := Int64.lt_iff_toInt_lt.mpr (by
    have hz : (0 : Int64).toInt = 0 := by decide
    omega)
  have hbig : ¬ ((Hiss.len s) ≤ 1024) := by
    intro hle
    have := Int64.le_iff_toInt_le.mp hle
    have h1024 : (1024 : Int64).toInt = 1024 := by decide
    omega
  simp [hpos, hbig, pure, Except.pure]

private theorem forIn_list_ws_guard (xs : List UInt8) :
    ForIn.forIn (m := Id) xs ((none : Option Bool), ()) (fun b _ =>
      if (b != 32) && (b != 9) then pure (ForInStep.done (some false, ()))
      else pure (ForInStep.yield (none, ()))) =
    pure (if xs.all (fun b => (b == 32) || (b == 9)) then none else some false, ()) := by
  induction xs with
  | nil => rfl
  | cons x xs ih =>
    by_cases hws : x = 32 ∨ x = 9
    · rcases hws with rfl | rfl
      · simp only [List.forIn_cons, List.all_cons]; exact ih
      · simp only [List.forIn_cons, List.all_cons]; exact ih
    · have hc : ((x != 32) && (x != 9)) = true := by
        simp only [Bool.and_eq_true, bne_iff_ne]
        exact ⟨fun h => hws (Or.inl h), fun h => hws (Or.inr h)⟩
      have ha : ((x == 32) || (x == 9)) = false := by
        simp only [Bool.or_eq_false_iff, beq_eq_false_iff_ne]
        exact ⟨fun h => hws (Or.inl h), fun h => hws (Or.inr h)⟩
      simp only [List.forIn_cons, List.all_cons, hc, ha, ite_true, Bool.false_and]
      rfl

theorem is_line_whitespace_only_iff (line : Array UInt8) :
    is_line_whitespace_only line = true ↔ ∀ b ∈ line.toList, b = 32 ∨ b = 9 := by
  unfold is_line_whitespace_only
  rw [← Array.forIn_toList, forIn_list_ws_guard]
  cases hall : line.toList.all (fun b => (b == 32) || (b == 9))
  · simp only [Id.run, pure, Pure.pure, Bind.bind, Bool.false_eq_true, ite_false, false_iff]
    intro h
    have ht : line.toList.all (fun b => (b == 32) || (b == 9)) = true := by
      rw [List.all_eq_true]
      intro b hb
      rcases h b hb with rfl | rfl <;> decide
    rw [ht] at hall; cases hall
  · simp only [Id.run, pure, Pure.pure, Bind.bind, ite_true, true_iff]
    intro b hb
    have h1 := List.all_eq_true.mp hall b hb
    simp only [Bool.or_eq_true, beq_iff_eq] at h1
    exact h1

theorem has_no_comma_fold_iff (e : HeaderEntry) :
    has_no_comma_fold e = ((e.flags &&& 1) != 0) := by
  unfold has_no_comma_fold HEADER_FLAG_NO_COMMA_FOLD
  rfl

theorem parse_hex_chunk_value_invalid_range_noop (line : Array UInt8) (s e : Int64) (init : UInt64)
    (hbad : s < 0 ∨ e < s ∨ Hiss.len line < e) :
    parse_hex_chunk_value line s e init = .ok (ChunkedDecodeError.InvalidChunkSizeHex, init) := by
  unfold parse_hex_chunk_value
  have hcond : (((s ≥ 0) && (s ≤ e)) && (e ≤ Hiss.len line)) = false := by
    rcases hbad with h1 | h2 | h3
    · have : ¬ (s ≥ 0) := fun h => by
        have := Int64.le_iff_toInt_le.mp h
        have := Int64.lt_iff_toInt_lt.mp h1
        omega
      simp [this]
    · have : ¬ (s ≤ e) := fun h => by
        have := Int64.le_iff_toInt_le.mp h
        have := Int64.lt_iff_toInt_lt.mp h2
        omega
      simp [this]
    · have : ¬ (e ≤ Hiss.len line) := fun h => by
        have := Int64.le_iff_toInt_le.mp h
        have := Int64.lt_iff_toInt_lt.mp h3
        omega
      simp [this]
  simp [hcond, pure, Except.pure]

theorem find_significant_hex_start_non_abort_and_bounds (s : Array UInt8) (hex_len : Int64)
    (hsz : s.size < 2 ^ 63) :
    ∃ r, find_significant_hex_start s hex_len = .ok r ∧
      0 ≤ r.toInt ∧ r.toInt ≤ (s.size : Int) := by
  unfold find_significant_hex_start
  have hlen : (Hiss.len s).toInt = (s.size : Int) := int64_len_toInt s hsz
  let limit := if hex_len < Hiss.len s then hex_len else Hiss.len s
  have hlim_le : limit.toInt ≤ (s.size : Int) := by
    dsimp only [limit]
    split
    · rename_i hlt; have := Int64.lt_iff_toInt_lt.mp hlt; omega
    · omega
  by_cases hpos : 0 < limit.toInt
  · have hcond : ((limit > 0) && (limit ≤ Hiss.len s)) = true := by
      simp only [Bool.and_eq_true, decide_eq_true_eq]
      exact ⟨Int64.lt_iff_toInt_lt.mpr (by
          have hz : (0 : Int64).toInt = 0 := by decide
          omega),
        Int64.le_iff_toInt_le.mpr (by omega)⟩
    have hrc : Hiss.rangeCount 0 limit = limit.toInt.toNat := by
      unfold Hiss.rangeCount
      have hz : (0 : Int64).toInt = 0 := rfl
      split
      · rename_i hle0
        omega
      · rw [hz]; omega
    have hloop : ∀ (xs : List Nat),
        (∀ k ∈ xs, k < limit.toInt.toNat) →
        ∃ out,
          (ForIn.forIn (m := Res) xs ((none : Option Int64), ()) fun k _ => do
            have i : Int64 := (0 : Int64) + Int64.ofNat k
            if (← Hiss.get s i) != 48 then
              return ForInStep.done (some i, ())
            else
              return ForInStep.yield (none, ())) = .ok (out, ()) ∧
          (match out with
           | none => True
           | some r => 0 ≤ r.toInt ∧ r.toInt ≤ (s.size : Int)) := by
      intro xs hxs
      induction xs with
      | nil => exact ⟨none, rfl, trivial⟩
      | cons k ks ih =>
        have hk : k < limit.toInt.toNat := hxs k List.mem_cons_self
        have hi_to : ((0 : Int64) + Int64.ofNat k).toInt = (k : Int) := by
          rw [Int64.zero_add, Int64.toInt, BitVec.toInt_eq_toNat_bmod]
          change Int.bmod ((k % 2 ^ 64 : Nat) : Int) (2 ^ 64) = (k : Int)
          rw [Nat.mod_eq_of_lt (by omega), Int.bmod_eq_of_le (by omega) (by omega)]
        have hget : Hiss.get s ((0 : Int64) + Int64.ofNat k) = .ok s[k] := by
          rw [Hiss.get_of_bounds s _ (by omega) (by omega)]
          have hidx : ((0 : Int64) + Int64.ofNat k).toInt.toNat = k := by omega
          congr 1; simp only [hidx]
        cases hne : (s[k] != 48)
        · obtain ⟨out, hout, hinv⟩ := ih (fun m hm => hxs m (List.mem_cons_of_mem k hm))
          refine ⟨out, ?_, hinv⟩
          simp only [List.forIn_cons, hget, hne, Bool.false_eq_true, ite_false, bind_ok]
          exact hout
        · refine ⟨some ((0 : Int64) + Int64.ofNat k), ?_, by omega, by omega⟩
          simp only [List.forIn_cons, hget, hne, ite_true, bind_ok, pure, Except.pure]
    have hrange_mem : ∀ k ∈ List.range' 0 (Hiss.rangeCount 0 limit) 1, k < limit.toInt.toNat := by
      intro k hk
      rw [List.mem_range'] at hk
      omega
    obtain ⟨out, hout, hinv⟩ := hloop (List.range' 0 (Hiss.rangeCount 0 limit) 1) hrange_mem
    have hfor_eq :
        (ForIn.forIn (m := Res) [0 : Hiss.rangeCount 0 limit] ((none : Option Int64), ()) fun k _ => do
          have i : Int64 := (0 : Int64) + Int64.ofNat k
          if (← Hiss.get s i) != 48 then
            return ForInStep.done (some i, ())
          else
            return ForInStep.yield (none, ())) = .ok (out, ()) := by
      rw [Std.Legacy.Range.forIn_eq_forIn_range']
      simpa [Std.Legacy.Range.size] using hout
    dsimp only [limit] at hcond hfor_eq hlim_le hpos
    dsimp only
    simp only [hcond, Bool.not_true, Bool.false_eq_true, ite_false]
    rw [hfor_eq]
    cases hopt : out with
    | none =>
      refine ⟨if hex_len < Hiss.len s then hex_len else Hiss.len s, ?_, by omega, hlim_le⟩
      simp only [bind_ok, pure, Except.pure]
    | some v =>
      rw [hopt] at hinv
      refine ⟨v, ?_, hinv.1, hinv.2⟩
      simp only [bind_ok, pure, Except.pure]
  · have hcond : ((limit > 0) && (limit ≤ Hiss.len s)) = false := by
      have hng : ¬ (limit > 0) := fun h => by
        have := Int64.lt_iff_toInt_lt.mp h
        have hz : (0 : Int64).toInt = 0 := by decide
        omega
      simp [hng]
    refine ⟨0, by simp [limit, hcond, pure, Except.pure], by decide, ?_⟩
    have hz : (0 : Int64).toInt = 0 := rfl
    rw [hz]; omega

end WingProofs.HttpHeadersWireProps
