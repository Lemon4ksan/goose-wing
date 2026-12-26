-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

import WingProofs.Gen.CoreBytesSplit

/-!
Pure-kernel formal proofs for `core/bytes/split.goose` (`WingProofs.Gen.CoreBytesSplit`).

Proves quote-aware byte splitting and tokenizer invariants:
- `make_byte_tokenizer` initializes cursor `0` and `exhausted = false`.
- `token_rest` fails closed to `#[]` when exhausted or out-of-bounds, and returns the exact
  remaining suffix `tok.src.extract tok.cursor tok.src.size` otherwise.
- `find_unquoted_byte` returns `0` on empty slices and respects quoted/escaped delimiters.
- `split_once_unquoted_byte` preserves exact partition size `before.size + 1 + after.size = s.size`
  when a delimiter is found in-bounds, and returns `(s, #[], false)` when no unquoted delimiter exists.
-/

namespace WingProofs.CoreBytesSplitProps

open Hiss
open WingProofs.Gen.CoreBytesSplit

-- `make_byte_tokenizer` sets initial cursor `0` and `exhausted = false`.
theorem make_byte_tokenizer_init (src : Array UInt8) (delim : UInt8) :
    (make_byte_tokenizer src delim).src = src ∧
    (make_byte_tokenizer src delim).cursor = 0 ∧
    (make_byte_tokenizer src delim).delim = delim ∧
    (make_byte_tokenizer src delim).exhausted = false :=
  ⟨rfl, rfl, rfl, rfl⟩

-- `token_rest` returns `#[]` whenever the tokenizer is exhausted.
theorem token_rest_exhausted (tok : ByteTokenizer) (hexh : tok.exhausted = true) :
    token_rest tok = .ok #[] := by
  unfold token_rest
  simp [hexh, pure, Except.pure]

-- `token_rest` returns `#[]` whenever the cursor is negative or at/past end of `src`.
theorem token_rest_oob (tok : ByteTokenizer) (hsz : tok.src.size < 2 ^ 63)
    (hoob : tok.cursor.toInt < 0 ∨ (tok.src.size : Int) ≤ tok.cursor.toInt) :
    token_rest tok = .ok #[] := by
  unfold token_rest
  have hlen : (Hiss.len tok.src).toInt = (tok.src.size : Int) := Hiss.int64_len_toInt tok.src hsz
  have hnot : (((!tok.exhausted) && decide (tok.cursor ≥ 0)) && decide (tok.cursor < Hiss.len tok.src)) = false := by
    cases hc : (((!tok.exhausted) && decide (tok.cursor ≥ 0)) && decide (tok.cursor < Hiss.len tok.src))
    · rfl
    · exfalso; simp only [Bool.and_eq_true, decide_eq_true_eq] at hc
      have h1 := Int64.le_iff_toInt_le.mp hc.1.2
      have h2 := Int64.lt_iff_toInt_lt.mp hc.2
      change (0 : Int) ≤ _ at h1; rw [hlen] at h2
      omega
  simp [hnot, pure, Except.pure]

-- When not exhausted and `0 ≤ cursor < src.size`, `token_rest` returns the exact remaining slice.
theorem token_rest_valid_exact (tok : ByteTokenizer) (hsz : tok.src.size < 2 ^ 63)
    (hnexh : tok.exhausted = false) (hlo : 0 ≤ tok.cursor.toInt)
    (hhi : tok.cursor.toInt < (tok.src.size : Int)) :
    token_rest tok = .ok (tok.src.extract tok.cursor.toInt.toNat tok.src.size) := by
  unfold token_rest
  have hlen : (Hiss.len tok.src).toInt = (tok.src.size : Int) := Hiss.int64_len_toInt tok.src hsz
  have hok : (((!tok.exhausted) && decide (tok.cursor ≥ 0)) && decide (tok.cursor < Hiss.len tok.src)) = true := by
    simp only [hnexh, Bool.not_false, Bool.true_and, Bool.and_eq_true, decide_eq_true_eq]
    exact ⟨Int64.le_iff_toInt_le.mpr (by change (0 : Int) ≤ _; omega),
      Int64.lt_iff_toInt_lt.mpr (by rw [hlen]; omega)⟩
  have hslice : Hiss.slice tok.src tok.cursor (Hiss.len tok.src) =
      .ok (tok.src.extract tok.cursor.toInt.toNat tok.src.size) := by
    rw [Hiss.slice_of_bounds tok.src tok.cursor (Hiss.len tok.src) hlo (by omega) (by omega)]
    simp [hlen]
  simp only [hok, Bool.not_true, Bool.false_eq_true, ↓reduceIte, hslice]

-- `find_unquoted_byte` on an empty buffer returns `0`, and `split_once_unquoted_byte` returns `(#[] , #[], false)`.
theorem split_empty (delim : UInt8) :
    find_unquoted_byte #[] delim = 0 ∧
    split_once_unquoted_byte #[] delim = .ok (#[], #[], false) := by
  have hf : find_unquoted_byte #[] delim = 0 := by
    unfold find_unquoted_byte; rfl
  refine ⟨hf, ?_⟩
  unfold split_once_unquoted_byte
  rw [hf]
  have hlt : ¬((0 : Int64) < Hiss.len (#[] : Array UInt8)) := by decide
  simp [hlt, pure, Except.pure]

-- When `find_unquoted_byte s delim` lies in `[0, s.size)`, `split_once_unquoted_byte` succeeds
-- and splits `s` into `(before, after, true)` with `before.size + 1 + after.size = s.size`.
theorem split_once_unquoted_byte_found_partition (s : Array UInt8) (delim : UInt8)
    (hsz : s.size < 2 ^ 63)
    (hlo : 0 ≤ (find_unquoted_byte s delim).toInt)
    (hhi : (find_unquoted_byte s delim).toInt < (s.size : Int)) :
    let idx := (find_unquoted_byte s delim).toInt.toNat
    split_once_unquoted_byte s delim = .ok (s.extract 0 idx, s.extract (idx + 1) s.size, true) ∧
    (s.extract 0 idx).size + 1 + (s.extract (idx + 1) s.size).size = s.size := by
  intro idx
  have hlen : (Hiss.len s).toInt = (s.size : Int) := Hiss.int64_len_toInt s hsz
  have hok : (decide (find_unquoted_byte s delim ≥ 0) &&
      decide (find_unquoted_byte s delim < Hiss.len s)) = true := by
    simp only [Bool.and_eq_true, decide_eq_true_eq]
    exact ⟨Int64.le_iff_toInt_le.mpr (by change (0 : Int) ≤ _; omega),
      Int64.lt_iff_toInt_lt.mpr (by rw [hlen]; omega)⟩
  have h0i : (0 : Int64).toInt = 0 := rfl
  have h1i : (1 : Int64).toInt = 1 := rfl
  have hidx1_i : (find_unquoted_byte s delim + 1).toInt = (find_unquoted_byte s delim).toInt + 1 := by
    rw [Int64.toInt_add]
    change ((find_unquoted_byte s delim).toInt + (1 : Int64).toInt).bmod (2 ^ 64) = _
    rw [h1i, Int.bmod_eq_of_le (by omega) (by omega)]
  have hs1 : Hiss.slice s 0 (find_unquoted_byte s delim) = .ok (s.extract 0 idx) := by
    rw [Hiss.slice_of_bounds s 0 (find_unquoted_byte s delim) (by omega) (by omega) (by omega)]
    rfl
  have hs2 : Hiss.slice s (find_unquoted_byte s delim + 1) (Hiss.len s) =
      .ok (s.extract (idx + 1) s.size) := by
    rw [Hiss.slice_of_bounds s (find_unquoted_byte s delim + 1) (Hiss.len s)
      (by omega) (by omega) (by omega)]
    have htn1 : (find_unquoted_byte s delim + 1).toInt.toNat = idx + 1 := by omega
    have htn2 : (Hiss.len s).toInt.toNat = s.size := by omega
    rw [htn1, htn2]
  refine ⟨?_, ?_⟩
  · unfold split_once_unquoted_byte
    simp only [hok, Bool.not_true, Bool.false_eq_true, ↓reduceIte, hs1, hs2,
      bind, Except.bind, pure, Except.pure]
  · simp only [Array.size_extract]; omega

-- When no unquoted delimiter exists (`find_unquoted_byte s delim = len s`), `split_once_unquoted_byte`
-- returns the original slice unchanged with `ok = false`.
theorem split_once_unquoted_byte_not_found (s : Array UInt8) (delim : UInt8)
    (hmiss : find_unquoted_byte s delim = Hiss.len s) :
    split_once_unquoted_byte s delim = .ok (s, #[], false) := by
  unfold split_once_unquoted_byte
  rw [hmiss]
  have hnlt : ¬(Hiss.len s < Hiss.len s) := by
    intro h; have := Int64.lt_iff_toInt_lt.mp h; omega
  simp only [hnlt, decide_false, Bool.and_false, Bool.not_false, ↓reduceIte, pure, Except.pure]

#guard split_once_unquoted_byte "a;b".toUTF8.data 59 == .ok ("a".toUTF8.data, "b".toUTF8.data, true)
#guard split_once_unquoted_byte "\"a;b\";c".toUTF8.data 59 == .ok ("\"a;b\"".toUTF8.data, "c".toUTF8.data, true)
#guard split_once_unquoted_byte "\"a\\\";b\";c".toUTF8.data 59 == .ok ("\"a\\\";b\"".toUTF8.data, "c".toUTF8.data, true)
#guard split_once_unquoted_byte "\"a;b\"".toUTF8.data 59 == .ok ("\"a;b\"".toUTF8.data, #[], false)
#guard token_rest (make_byte_tokenizer "abc".toUTF8.data 44) == .ok "abc".toUTF8.data

end WingProofs.CoreBytesSplitProps
