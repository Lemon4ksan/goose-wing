-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

-- Formal proofs over `WingProofs.Gen.H1Wire` (translated from goose-wing/h1/wire.goose).
import WingProofs.Gen.H1Wire

namespace WingProofs.H1WireProps

open Hiss
open WingProofs.Gen.H1Wire

-- Concrete ground-truth checks.
#guard is_valid_token "Content-Type".toUTF8.data == .ok true
#guard is_valid_token #[] == .ok false
#guard is_valid_token "Bad Name".toUTF8.data == .ok false
#guard is_valid_token "Bad:Name".toUTF8.data == .ok false

#guard is_valid_field_value "text/plain; charset=utf-8".toUTF8.data == true
#guard is_valid_field_value "a\tb".toUTF8.data == true
#guard is_valid_field_value "a\rb".toUTF8.data == false
#guard is_valid_field_value "a\nb".toUTF8.data == false
#guard is_valid_field_value #[0x7F] == false
#guard is_valid_field_value #[0x80] == true

#guard has_bare_cr_or_lf "".toUTF8.data == .ok false
#guard has_bare_cr_or_lf "a: b\r\n".toUTF8.data == .ok false
#guard has_bare_cr_or_lf "a\rb".toUTF8.data == .ok true
#guard has_bare_cr_or_lf "a\nb".toUTF8.data == .ok true
#guard has_bare_cr_or_lf "\n\r".toUTF8.data == .ok true

#guard is_lws 32 == true
#guard is_lws 9 == true
#guard is_lws 13 == false
#guard is_lws 10 == false

#guard advance_h1_lws " \t x".toUTF8.data 0 == .ok 3
#guard advance_h1_tchar "name=val".toUTF8.data 0 == .ok 4
#guard scan_chunk_ext_val "name=\"v\\n1\"".toUTF8.data 5 == .ok (true, 11)
#guard scan_chunk_ext_val "name=\"unterminated".toUTF8.data 5 == .ok (false, 5)
#guard is_valid_chunk_ext "".toUTF8.data == .ok false
#guard is_valid_chunk_ext "foo=bar;baz".toUTF8.data == .ok true
#guard is_valid_chunk_ext "foo=\"a;b\"".toUTF8.data == .ok true
#guard is_valid_chunk_ext "foo=bar;".toUTF8.data == .ok false

#guard verify_chunk_trailing_crlf "hello\r\n".toUTF8.data 5 == .ok ParseStatus.Complete
#guard verify_chunk_trailing_crlf "hello\r".toUTF8.data 5 == .ok ParseStatus.Incomplete
#guard verify_chunk_trailing_crlf "hello".toUTF8.data 5 == .ok ParseStatus.Incomplete
#guard verify_chunk_trailing_crlf "helloX\n".toUTF8.data 5 == .ok ParseStatus.BadRequest
#guard verify_chunk_trailing_crlf "hello\rX".toUTF8.data 5 == .ok ParseStatus.BadRequest
#guard verify_chunk_trailing_crlf "hello\r\n".toUTF8.data 0 == .ok ParseStatus.Incomplete

#guard is_empty_body_status 100 == true
#guard is_empty_body_status 199 == true
#guard is_empty_body_status 200 == false
#guard is_empty_body_status 204 == true
#guard is_empty_body_status 304 == true

#guard active_response_body { body := #[1, 2], body_buf := #[3] } == .ok #[1, 2]
#guard active_response_body { body := #[], body_buf := #[3, 4] } == .ok #[3, 4]

private theorem forIn_early_false_list {α : Type} (p : α → Bool) (xs : List α) :
    (Id.run do
      for x in xs do
        if !(p x) then
          return false
      return true) = xs.all p := by
  induction xs with
  | nil => simp [Id.run, List.forIn_nil, pure, Pure.pure, bind, Bind.bind]
  | cons x rest ih =>
    cases hp : p x with
    | false => simp [Id.run, List.forIn_cons, hp, pure, Pure.pure, bind, Bind.bind]
    | true => simpa [Id.run, List.forIn_cons, hp, pure, Pure.pure, bind, Bind.bind] using ih

private theorem forIn_early_false_array {α : Type} (p : α → Bool) (xs : Array α) :
    (Id.run do
      for x in xs do
        if !(p x) then
          return false
      return true) = xs.toList.all p := by
  rw [show (Id.run do
      for x in xs do
        if !(p x) then
          return false
      return true) = (Id.run do
      for x in xs.toList do
        if !(p x) then
          return false
      return true) by simp only [Id.run, ← Array.forIn_toList]]
  exact forIn_early_false_list p xs.toList

def is_h1_field_val_byte (b : UInt8) : Bool :=
  ((b == 9) || ((b >= 0x20) && (b <= 0x7E))) || (b >= 0x80)

-- Exact specification of `is_valid_field_value` (RFC 9110 §5.5).
theorem is_valid_field_value_iff (s : Array UInt8) :
    is_valid_field_value s = true ↔
      ∀ b ∈ s.toList, is_h1_field_val_byte b = true := by
  unfold is_valid_field_value
  have hloop : (Id.run do
    for b in s do
      if !(is_h1_field_val_byte b) then
        return false
    return true) = s.toList.all is_h1_field_val_byte :=
    forIn_early_false_array is_h1_field_val_byte s
  change (Id.run do
    for b in s do
      if !(is_h1_field_val_byte b) then
        return false
    return true) = true ↔ _
  rw [hloop, List.all_eq_true]

-- No valid field value contains CR, LF, NUL, or DEL.
theorem valid_field_value_no_ctl_or_crlf (b : UInt8) (h : is_h1_field_val_byte b = true) :
    b ≠ 0 ∧ b ≠ 10 ∧ b ≠ 13 ∧ b ≠ 0x7F := by
  refine ⟨?_, ?_, ?_, ?_⟩ <;> (intro he; subst he; simp [is_h1_field_val_byte] at h)

-- Exact specification of `is_lws`.
theorem is_lws_iff (b : UInt8) : is_lws b = true ↔ b = 32 ∨ b = 9 := by
  unfold is_lws
  simp only [Id.run, pure, Pure.pure, Bool.or_eq_true, beq_iff_eq]

-- Note: `is_valid_chunk_ext` lowers its `while` loop via `Lean.Loop.forIn` (opaque to the kernel),
-- so empty-input rejection (`is_valid_chunk_ext "".toUTF8.data == .ok false`) is verified by `#guard` above.

-- Exact specification of `verify_chunk_trailing_crlf` (RFC 9112 §7.1).
theorem verify_chunk_trailing_crlf_incomplete_of_bad_sz (after_hdr : Array UInt8) (sz : Int64)
    (hsz_lt : after_hdr.size < 2 ^ 63)
    (hbad : sz.toInt ≤ 0 ∨ after_hdr.size < sz.toInt) :
    verify_chunk_trailing_crlf after_hdr sz = .ok ParseStatus.Incomplete := by
  unfold verify_chunk_trailing_crlf
  have hlen : (Hiss.len after_hdr).toInt = (after_hdr.size : Int) := by
    unfold Hiss.len; exact int64_toInt_ofNat_lt hsz_lt
  have hg : ¬ ((sz > 0) && (sz ≤ Hiss.len after_hdr)) = true := by
    simp only [Bool.and_eq_true, decide_eq_true_eq, gt_iff_lt,
      Int64.lt_iff_toInt_lt, Int64.le_iff_toInt_le, hlen,
      show (0 : Int64).toInt = 0 by decide]
    omega
  rw [if_pos (by simp [hg])]
  rfl

theorem verify_chunk_trailing_crlf_complete_iff (after_hdr : Array UInt8) (sz : Int64)
    (hsz_lt : after_hdr.size < 2 ^ 63) :
    verify_chunk_trailing_crlf after_hdr sz = .ok ParseStatus.Complete ↔
      ∃ h1 : 0 < sz.toInt,
      ∃ h2 : sz.toInt.toNat + 2 ≤ after_hdr.size,
        after_hdr[sz.toInt.toNat]'(by omega) = 13 ∧
        after_hdr[sz.toInt.toNat + 1]'(by omega) = 10 := by
  unfold verify_chunk_trailing_crlf
  have hlen : (Hiss.len after_hdr).toInt = (after_hdr.size : Int) := int64_toInt_ofNat_lt hsz_lt
  have h0_i : (0 : Int64).toInt = 0 := by decide
  have h1_i : (1 : Int64).toInt = 1 := by decide
  have h2_i : (2 : Int64).toInt = 2 := by decide
  by_cases hg : 0 < sz.toInt ∧ sz.toInt ≤ after_hdr.size
  · have hgt : (decide (sz > 0) && decide (sz ≤ Hiss.len after_hdr)) = true := by
      simp only [Bool.and_eq_true, decide_eq_true_eq]
      exact ⟨Int64.lt_iff_toInt_lt.mpr (by omega), Int64.le_iff_toInt_le.mpr (by omega)⟩
    simp only [hgt, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
    rw [Hiss.slice_of_bounds after_hdr sz (Hiss.len after_hdr) (by omega) (by omega) (by omega)]
    dsimp only [bind, Except.bind]
    generalize htr : after_hdr.extract sz.toInt.toNat (Hiss.len after_hdr).toInt.toNat = trail
    have htrail_sz : trail.size = after_hdr.size - sz.toInt.toNat := by
      rw [← htr, Array.size_extract, hlen]
      omega
    have htrail_len : (Hiss.len trail).toInt = (trail.size : Int) := by
      unfold Hiss.len
      exact int64_toInt_ofNat_lt (by omega)
    by_cases hge2 : 2 ≤ trail.size
    · have htpos : (Hiss.len trail) > 0 := Int64.lt_iff_toInt_lt.mpr (by omega)
      have htge2 : (Hiss.len trail) ≥ 2 := Int64.le_iff_toInt_le.mpr (by omega)
      have hidx0 : trail[0]'(by omega) = after_hdr[sz.toInt.toNat]'(by omega) := by
        simp [← htr, Array.getElem_extract]
      have hidx1 : trail[1]'(by omega) = after_hdr[sz.toInt.toNat + 1]'(by omega) := by
        simp [← htr, Array.getElem_extract]
      have hget0 : Hiss.get trail 0 = .ok after_hdr[sz.toInt.toNat] := by
        rw [Hiss.get_of_bounds trail 0 (by omega) (by omega)]
        simp only [show (0 : Int64).toInt.toNat = 0 by decide, hidx0]
      have hget1 : Hiss.get trail 1 = .ok after_hdr[sz.toInt.toNat + 1] := by
        rw [Hiss.get_of_bounds trail 1 (by omega) (by omega)]
        simp only [show (1 : Int64).toInt.toNat = 1 by decide, hidx1]
      have hpos_eq : (Hiss.len trail > 0) = True := eq_true htpos
      have hge2_eq : (Hiss.len trail ≥ 2) = True := eq_true htge2
      by_cases hb0 : after_hdr[sz.toInt.toNat]'(by omega) = 13
      · by_cases hb1 : after_hdr[sz.toInt.toNat + 1]'(by omega) = 10
        · simp only [hpos_eq, hge2_eq, hget0, hget1, hb0, hb1,
            decide_true, bne_self_eq_false, beq_self_eq_true,
            Bool.not_true, Bool.not_false, Bool.false_eq_true,
            ↓reduceIte, bind, Except.bind, pure, Pure.pure, Except.pure,
            Except.ok.injEq, eq_self, true_iff]
          exact ⟨hg.1, by omega, trivial, trivial⟩
        · have hb1f : (after_hdr[sz.toInt.toNat + 1]'(by omega) == 10) = false :=
            beq_eq_false_iff_ne.mpr hb1
          simp only [hpos_eq, hge2_eq, hget0, hget1, hb0, hb1f,
            decide_true, bne_self_eq_false, beq_self_eq_true,
            Bool.not_true, Bool.not_false, Bool.false_eq_true,
            ↓reduceIte, bind, Except.bind, pure, Pure.pure, Except.pure,
            Except.ok.injEq, reduceCtorEq, false_iff]
          rintro ⟨_, _, _, h10⟩; exact hb1 h10
      · have hb0t : (after_hdr[sz.toInt.toNat]'(by omega) != 13) = true := bne_iff_ne.mpr hb0
        simp only [hpos_eq, hge2_eq, hget0, hb0t,
          decide_true, Bool.not_true, Bool.false_eq_true,
          ↓reduceIte, bind, Except.bind, pure, Pure.pure, Except.pure,
          Except.ok.injEq, reduceCtorEq, false_iff]
        rintro ⟨_, _, h13, _⟩; exact hb0 h13
    · have htlt2 : ¬ ((Hiss.len trail) ≥ 2) := by
        intro hge
        have := Int64.le_iff_toInt_le.mp hge
        omega
      have hge2_f : (Hiss.len trail ≥ 2) = False := eq_false htlt2
      constructor
      · intro hok
        by_cases hpos : trail.size > 0
        · have htpos : (Hiss.len trail) > 0 := Int64.lt_iff_toInt_lt.mpr (by omega)
          have hpos_eq : (Hiss.len trail > 0) = True := eq_true htpos
          have hget0 := Hiss.get_of_bounds trail 0 (by omega) (by omega)
          simp only [show (0 : Int64).toInt.toNat = 0 by decide] at hget0
          simp only [hpos_eq, hge2_f, hget0, decide_true, decide_false,
            Bool.not_false, Bool.false_eq_true, ↓reduceIte,
            bind, Except.bind, pure, Pure.pure, Except.pure] at hok
          by_cases hne : trail[0]'(by omega) = 13
          · simp only [hne, bne_self_eq_false, Bool.false_eq_true, ↓reduceIte,
              Except.ok.injEq, reduceCtorEq] at hok
          · have hnet : (trail[0]'(by omega) != 13) = true := bne_iff_ne.mpr hne
            simp only [hnet, ↓reduceIte, Except.ok.injEq, reduceCtorEq] at hok
        · have hnotpos : ¬ ((Hiss.len trail) > 0) := by
            intro hp
            have := Int64.lt_iff_toInt_lt.mp hp
            omega
          have hpos_f : (Hiss.len trail > 0) = False := eq_false hnotpos
          simp only [hpos_f, hge2_f, decide_false, Bool.not_false, Bool.false_eq_true,
            ↓reduceIte, bind, Except.bind, pure, Pure.pure, Except.pure,
            Except.ok.injEq, reduceCtorEq] at hok
      · rintro ⟨_, h2, _, _⟩
        omega
  · have hgf : (decide (sz > 0) && decide (sz ≤ Hiss.len after_hdr)) = false := by
      simp only [Bool.and_eq_false_iff, decide_eq_false_iff_not, gt_iff_lt,
        Int64.lt_iff_toInt_lt, Int64.le_iff_toInt_le, hlen,
        show (0 : Int64).toInt = 0 by decide]
      omega
    simp only [hgf, Bool.not_false, ↓reduceIte, pure, Pure.pure, Except.pure,
      Except.ok.injEq, reduceCtorEq, false_iff]
    rintro ⟨h1, h2, _, _⟩
    exact hg ⟨h1, by omega⟩

-- `reset_response` unconditionally yields the default `ResponseView`.
theorem reset_response_eq_default (res : ResponseView) :
    reset_response res = ({ } : ResponseView) := rfl

-- Exact specification of `is_empty_body_status` (RFC 9112 §6.3).
theorem is_empty_body_status_iff (code : UInt16) :
    is_empty_body_status code = true ↔
      (100 ≤ code.toNat ∧ code.toNat < 200) ∨ code = 204 ∨ code = 304 := by
  unfold is_empty_body_status
  simp only [Id.run, pure, Pure.pure, Bool.or_eq_true, Bool.and_eq_true,
    decide_eq_true_eq, beq_iff_eq, ge_iff_le, UInt16.le_iff_toNat_le,
    UInt16.lt_iff_toNat_lt, show (100 : UInt16).toNat = 100 by decide,
    show (200 : UInt16).toNat = 200 by decide, or_assoc]

-- `active_response_body` selects zero-copy `res.body` when non-empty, else `res.body_buf`.
theorem active_response_body_prefers_view (res : ResponseView)
    (hsz_b : res.body.size < 2 ^ 63) (hsz_buf : res.body_buf.size < 2 ^ 63) :
    active_response_body res = .ok (if 0 < res.body.size then res.body else res.body_buf) := by
  unfold active_response_body
  have hlb : (Hiss.len res.body).toInt = (res.body.size : Int) := int64_toInt_ofNat_lt hsz_b
  have hlbuf : (Hiss.len res.body_buf).toInt = (res.body_buf.size : Int) := int64_toInt_ofNat_lt hsz_buf
  by_cases hpos : 0 < res.body.size
  · have hgt : Hiss.len res.body > 0 := Int64.lt_iff_toInt_lt.mpr (by rw [show (0 : Int64).toInt = 0 by decide]; omega)
    simp [hgt, hpos, pure, Except.pure]
  · have hng : ¬ (Hiss.len res.body > 0) := by
      intro hgt
      have := Int64.lt_iff_toInt_lt.mp hgt
      rw [show (0 : Int64).toInt = 0 by decide] at this
      omega
    simp only [hng, hpos, ↓reduceIte, pure, Except.pure]
    rw [Hiss.slice_of_bounds res.body_buf 0 (Hiss.len res.body_buf)
      (by decide) (by rw [show (0 : Int64).toInt = 0 by decide]; omega) (by omega)]
    simp [hlbuf, Array.extract_eq_self_of_le]

-- Spec-level divergence theorem (`h1/wire.goose:507` vs `wire/h1.goose:127`):
-- `h1/wire.goose:507` `apply_transfer_encoding_header` (skipped in `Gen/H1Wire.lean` because it
-- calls `split_once_unquoted_byte`) checks `(flags & H1_FLAG_TE_CHUNKED) == 0` instead of
-- `(flags & H1_FLAG_HAS_TE) == 0`. Thus after a non-chunked `Transfer-Encoding: gzip` header
-- (sets `H1_FLAG_HAS_TE = 0x0008` without `H1_FLAG_TE_CHUNKED = 0x0040`), `h1/wire.goose:507`
-- does not reject a second `Transfer-Encoding: chunked` header on header count alone, whereas
-- `wire/h1.goose:127` rejects any second `Transfer-Encoding` header (`!flags.has_te`).
def H1_FLAG_HAS_CL_SPEC : UInt16 := 0x0004
def H1_FLAG_HAS_TE_SPEC : UInt16 := 0x0008
def H1_FLAG_TE_CHUNKED_SPEC : UInt16 := 0x0040

def h1_wire_allows_te_header_spec (flags : UInt16) : Bool :=
  ((flags &&& H1_FLAG_HAS_CL_SPEC) == 0) && ((flags &&& H1_FLAG_TE_CHUNKED_SPEC) == 0)

def wire_h1_allows_te_header_spec (flags : UInt16) : Bool :=
  ((flags &&& H1_FLAG_HAS_CL_SPEC) == 0) && ((flags &&& H1_FLAG_HAS_TE_SPEC) == 0)

theorem te_duplicate_header_divergence :
    h1_wire_allows_te_header_spec H1_FLAG_HAS_TE_SPEC = true ∧
    wire_h1_allows_te_header_spec H1_FLAG_HAS_TE_SPEC = false := by
  decide

end WingProofs.H1WireProps
