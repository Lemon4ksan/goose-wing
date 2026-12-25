-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

-- Formal proofs over `WingProofs.Gen.WireH1` (translated from goose-wing/wire/h1.goose).
import Std.Tactic.BVDecide
import WingProofs.Gen.WireH1

namespace WingProofs.WireH1Props

open Hiss
open WingProofs.Gen.WireH1

-- Concrete ground-truth checks.
#guard is_valid_h1_request_target "/index.html".toUTF8.data == true
#guard is_valid_h1_request_target #[] == false
#guard is_valid_h1_request_target "/a b".toUTF8.data == false
#guard is_valid_h1_request_target "/a\r\n".toUTF8.data == false
#guard is_valid_h1_request_target #[0x2F, 0x7F] == false

#guard is_valid_h1_host_value "example.com:8080".toUTF8.data == true
#guard is_valid_h1_host_value "example.com/path".toUTF8.data == false
#guard is_valid_h1_host_value "user@example.com".toUTF8.data == false
#guard is_valid_h1_host_value "example.com#frag".toUTF8.data == false
#guard is_valid_h1_host_value "example.com\\evil".toUTF8.data == false
#guard is_valid_h1_host_value "example.com\r\nX: y".toUTF8.data == false

#guard h1_request_framing_valid "HTTP/1.0".toUTF8.data #[] { has_te := true } == false
#guard h1_request_framing_valid "HTTP/1.1".toUTF8.data #[] { has_te := true } == true
#guard h1_request_framing_valid "HTTP/1.1".toUTF8.data #[1] { has_te := true } == false
#guard h1_request_framing_valid "HTTP/1.1".toUTF8.data #[1, 2] { has_cl := true, cl_val := 2 } == true
#guard h1_request_framing_valid "HTTP/1.1".toUTF8.data #[1, 2] { has_cl := true, cl_val := 3 } == false
#guard h1_response_framing_valid true #[1] { has_te := true } == false
#guard h1_response_framing_valid false #[1] { has_te := true } == true
#guard h1_response_framing_valid true #[1, 2] { has_cl := true, cl_val := 3 } == false

#guard is_valid_h1_reason_phrase "OK".toUTF8.data == true
#guard is_valid_h1_reason_phrase "Not\tFound".toUTF8.data == true
#guard is_valid_h1_reason_phrase "Bad\r\n".toUTF8.data == false
#guard is_valid_h1_reason_phrase #[0x7F] == false
#guard is_valid_h1_reason_phrase #[0x80] == true

#guard swar_has_zero_byte 0x0001020304050607 == true
#guard swar_has_zero_byte 0x0102030405060708 == false
#guard swar_has_byte 0x4142434445464748 0x44 == true
#guard swar_has_byte 0x4142434445464748 0x49 == false
#guard swar_has_ctl_or_del 0x4142434445464748 == false
#guard swar_has_ctl_or_del 0x41420D4445464748 == true
#guard swar_has_ctl_or_del 0x41427F4445464748 == true

#guard has_bare_cr_or_lf "".toUTF8.data == .ok false
#guard has_bare_cr_or_lf "a: b\r\nc: d\r\n".toUTF8.data == .ok false
#guard has_bare_cr_or_lf "a: b\rc: d".toUTF8.data == .ok true
#guard has_bare_cr_or_lf "a: b\nc: d".toUTF8.data == .ok true
#guard has_bare_cr_or_lf "\n\r".toUTF8.data == .ok true

#guard is_tchar 0x41 == .ok true
#guard is_tchar 0x20 == .ok false
#guard is_tchar 0x3A == .ok false -- ':'
#guard scan_h1_wire_field_name "Content-Type: text/plain\r\n".toUTF8.data == .ok (12, true)
#guard scan_h1_wire_field_name ": empty".toUTF8.data == .ok (0, false)
#guard scan_h1_wire_field_name "NoColon".toUTF8.data == .ok (0, false)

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

def is_target_byte_wire_h1 (b : UInt8) : Bool :=
  (b > 0x20) && (b != 0x7F)

-- Exact specification of `is_valid_h1_request_target` (RFC 9112 §3.2).
theorem is_valid_h1_request_target_iff (target : Array UInt8) (hsz_lt : target.size < 2 ^ 63) :
    is_valid_h1_request_target target = true ↔
      1 ≤ target.size ∧ ∀ b ∈ target.toList, is_target_byte_wire_h1 b = true := by
  unfold is_valid_h1_request_target
  have hsz : (Hiss.len target).toInt = (target.size : Int) := by
    unfold Hiss.len; exact int64_toInt_ofNat_lt hsz_lt
  have hpos : decide (Hiss.len target > 0) = true ↔ 1 ≤ target.size := by
    simp only [decide_eq_true_eq, gt_iff_lt, Int64.lt_iff_toInt_lt, hsz,
      show (0 : Int64).toInt = 0 by decide]
    omega
  by_cases h1 : 1 ≤ target.size
  · have hpt : decide (Hiss.len target > 0) = true := hpos.mpr h1
    simp only [Id.run, pure, Pure.pure, hpt, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
    have hloop : (Id.run do
      for b in target do
        if !((b > 0x20) && (b != 0x7F)) then
          return false
      return true) = target.toList.all is_target_byte_wire_h1 := by
      simpa [is_target_byte_wire_h1] using forIn_early_false_array is_target_byte_wire_h1 target
    change (Id.run do
      for b in target do
        if !((b > 0x20) && (b != 0x7F)) then
          return false
      return true) = true ↔ _
    rw [hloop, List.all_eq_true]
    exact ⟨fun hall => ⟨h1, hall⟩, fun ⟨_, hall⟩ => hall⟩
  · have hpf : decide (Hiss.len target > 0) = false := by
      cases hc : decide (Hiss.len target > 0)
      · rfl
      · exact absurd (hpos.mp hc) h1
    simp only [Id.run, pure, Pure.pure, hpf, Bool.not_false, ↓reduceIte, Bool.false_eq_true,
      false_iff]
    intro ⟨hl, _⟩
    exact h1 hl

-- Reference byte-scan predicate mirroring `h1/wire.goose:193` `is_valid_request_target`
-- (skipped in `H1Wire.lean` because it calls skipped `is_valid_authority_target`).
def is_ascii_hex_spec (b : UInt8) : Bool :=
  (b >= 0x30 && b <= 0x39) || (b >= 0x41 && b <= 0x46) || (b >= 0x61 && b <= 0x66)

def h1_wire_target_bytes_go (target : List UInt8) : Bool :=
  match target with
  | [] => true
  | b :: rest =>
    if !(b >= 0x21 && b <= 0x7E && b != 0x23 && b != 0x5C) then false
    else if b == 0x25 then
      match rest with
      | d1 :: d2 :: _ =>
        if is_ascii_hex_spec d1 && is_ascii_hex_spec d2 then h1_wire_target_bytes_go rest
        else false
      | _ => false
    else h1_wire_target_bytes_go rest

def h1_wire_target_bytes_ok_spec (target : Array UInt8) : Bool :=
  match target.toList with
  | [] => false
  | xs => h1_wire_target_bytes_go xs

-- Divergence theorem (`wire/h1.goose:30` vs `h1/wire.goose:193`):
-- `WireH1.is_valid_h1_request_target` permits `#`, `\`, and malformed `%` escapes,
-- whereas `h1/wire.goose:193` rejects all three.
theorem request_target_divergence_allows_hash_backslash_bad_pct :
    (is_valid_h1_request_target #[0x2F, 0x61, 0x23, 0x62] = true ∧
      h1_wire_target_bytes_ok_spec #[0x2F, 0x61, 0x23, 0x62] = false) ∧
    (is_valid_h1_request_target #[0x2F, 0x61, 0x5C, 0x62] = true ∧
      h1_wire_target_bytes_ok_spec #[0x2F, 0x61, 0x5C, 0x62] = false) ∧
    (is_valid_h1_request_target #[0x2F, 0x25, 0x5A, 0x5A] = true ∧
      h1_wire_target_bytes_ok_spec #[0x2F, 0x25, 0x5A, 0x5A] = false) ∧
    (is_valid_h1_request_target #[0x2F, 0x25] = true ∧
      h1_wire_target_bytes_ok_spec #[0x2F, 0x25] = false) := by
  decide

def is_h1_host_byte (b : UInt8) : Bool :=
  (((((((((((((((((b > 0x20) && (b < 0x7F)) && (b != 47)) && (b != 63)) && (b != 35)) &&
    (b != 92)) && (b != 64)) && (b != 44)) && (b != 59)) && (b != 61)) && (b != 34)) &&
    (b != 60)) && (b != 62)) && (b != 123)) && (b != 125)) && (b != 124)) && (b != 94)) && (b != 96)

-- Exact specification of `is_valid_h1_host_value` (Defense `h1-host-chars`).
theorem is_valid_h1_host_value_iff (host : Array UInt8) :
    is_valid_h1_host_value host = true ↔ ∀ b ∈ host.toList, is_h1_host_byte b = true := by
  unfold is_valid_h1_host_value
  have hloop : (Id.run do
    for b in host do
      if !(is_h1_host_byte b) then
        return false
    return true) = host.toList.all is_h1_host_byte :=
    forIn_early_false_array is_h1_host_byte host
  change (Id.run do
    for b in host do
      if !(is_h1_host_byte b) then
        return false
    return true) = true ↔ _
  rw [hloop, List.all_eq_true]

-- RFC 9112 §6.1: `h1_request_framing_valid` rejects Transfer-Encoding on HTTP/1.0.
theorem h1_request_framing_no_http10_te (body : Array UInt8) (flags : H1HeaderScanFlags)
    (hte : flags.has_te = true) :
    h1_request_framing_valid #[72, 84, 84, 80, 47, 49, 46, 48] body flags = false := by
  unfold h1_request_framing_valid
  simp only [Id.run, beq_self_eq_true, hte, Bool.and_true, Bool.not_true, Bool.not_false,
    ↓reduceIte, pure, Pure.pure]

-- RFC 9112 §6.1: `h1_request_framing_valid` rejects Transfer-Encoding when a body is already supplied.
theorem h1_request_framing_te_with_body_rejected (ver body : Array UInt8)
    (flags : H1HeaderScanFlags) (hte : flags.has_te = true) (hbody : 0 < body.size)
    (hsz_lt : body.size < 2 ^ 63) :
    h1_request_framing_valid ver body flags = false := by
  unfold h1_request_framing_valid
  have hlen : Hiss.len body > 0 := by
    apply Int64.lt_iff_toInt_lt.mpr
    unfold Hiss.len
    rw [int64_toInt_ofNat_lt hsz_lt, show (0 : Int64).toInt = 0 by decide]
    omega
  simp only [Id.run, hte, hlen, Bool.true_and, Bool.and_true, Bool.not_true, Bool.not_false,
    ↓reduceIte, decide_true, pure, Pure.pure]
  split <;> rfl

-- RFC 9112 §6.2: `h1_request_framing_valid` rejects Content-Length mismatch against non-empty body.
theorem h1_request_framing_cl_mismatch_rejected (ver body : Array UInt8)
    (flags : H1HeaderScanFlags) (hcl : flags.has_cl = true) (hbody : 0 < body.size)
    (hmis : flags.cl_val ≠ Hiss.len body) (hsz_lt : body.size < 2 ^ 63) :
    h1_request_framing_valid ver body flags = false := by
  unfold h1_request_framing_valid
  have hlen : Hiss.len body > 0 := by
    apply Int64.lt_iff_toInt_lt.mpr
    unfold Hiss.len
    rw [int64_toInt_ofNat_lt hsz_lt, show (0 : Int64).toInt = 0 by decide]
    omega
  have hne : (flags.cl_val != Hiss.len body) = true := bne_iff_ne.mpr hmis
  simp only [Id.run, hcl, hlen, hne, decide_true, Bool.true_and, Bool.and_true,
    Bool.not_true, Bool.not_false, ↓reduceIte, pure, Pure.pure]
  split
  · rfl
  · split <;> rfl

-- RFC 9112 §6.1: `h1_response_framing_valid` rejects Transfer-Encoding when emitting a non-empty body.
theorem h1_response_framing_te_with_body_rejected (body : Array UInt8)
    (flags : H1HeaderScanFlags) (hte : flags.has_te = true) (hbody : 0 < body.size)
    (hsz_lt : body.size < 2 ^ 63) :
    h1_response_framing_valid true body flags = false := by
  unfold h1_response_framing_valid
  have hlen : Hiss.len body > 0 := by
    apply Int64.lt_iff_toInt_lt.mpr
    unfold Hiss.len
    rw [int64_toInt_ofNat_lt hsz_lt, show (0 : Int64).toInt = 0 by decide]
    omega
  simp only [Id.run, hte, hlen, Bool.true_and, Bool.and_true, Bool.not_true, Bool.not_false,
    ↓reduceIte, decide_true, pure, Pure.pure]

-- RFC 9112 §6.2: `h1_response_framing_valid` rejects Content-Length mismatch when emitting body.
theorem h1_response_framing_cl_mismatch_rejected (body : Array UInt8)
    (flags : H1HeaderScanFlags) (hcl : flags.has_cl = true)
    (hmis : flags.cl_val ≠ Hiss.len body) :
    h1_response_framing_valid true body flags = false := by
  unfold h1_response_framing_valid
  have hne : (flags.cl_val != Hiss.len body) = true := bne_iff_ne.mpr hmis
  simp only [Id.run, pure, Pure.pure, hcl, hne, Bool.true_and, Bool.and_true, Bool.not_true,
    Bool.false_eq_true, ↓reduceIte]
  split <;> rfl

def is_h1_reason_byte (b : UInt8) : Bool :=
  (((b >= 0x20) && (b <= 0x7E)) || (b >= 0x80)) || (b == 9)

-- Exact specification of `is_valid_h1_reason_phrase` (RFC 9112 §4).
theorem is_valid_h1_reason_phrase_iff (reason : Array UInt8) :
    is_valid_h1_reason_phrase reason = true ↔
      ∀ b ∈ reason.toList, is_h1_reason_byte b = true := by
  unfold is_valid_h1_reason_phrase
  have hloop : (Id.run do
    for b in reason do
      if !(is_h1_reason_byte b) then
        return false
    return true) = reason.toList.all is_h1_reason_byte :=
    forIn_early_false_array is_h1_reason_byte reason
  change (Id.run do
    for b in reason do
      if !(is_h1_reason_byte b) then
        return false
    return true) = true ↔ _
  rw [hloop, List.all_eq_true]

-- SWAR zero-byte detector is exact for all 64-bit words.
theorem swar_has_zero_byte_iff (w : UInt64) :
    swar_has_zero_byte w = true ↔
      ((w &&& 0xFF) == 0 || ((w >>> 8) &&& 0xFF) == 0 ||
       ((w >>> 16) &&& 0xFF) == 0 || ((w >>> 24) &&& 0xFF) == 0 ||
       ((w >>> 32) &&& 0xFF) == 0 || ((w >>> 40) &&& 0xFF) == 0 ||
       ((w >>> 48) &&& 0xFF) == 0 || ((w >>> 56) &&& 0xFF) == 0) = true := by
  unfold swar_has_zero_byte
  simp only [Id.run, pure, Pure.pure, bne_iff_ne, ne_eq, Bool.or_eq_true, beq_iff_eq,
    ← UInt64.toBitVec_inj, UInt64.toBitVec_and, UInt64.toBitVec_sub, UInt64.toBitVec_not,
    UInt64.toBitVec_shiftRight, UInt64.toBitVec_ofNat]
  generalize w.toBitVec = bv
  bv_decide

-- SWAR arbitrary-byte detector is exact for all `(w, b)`.
theorem swar_has_byte_iff (w : UInt64) (b : UInt8) :
    swar_has_byte w b = true ↔
      let bu : UInt64 := Hiss.cast b
      ((w &&& 0xFF) == bu || ((w >>> 8) &&& 0xFF) == bu ||
       ((w >>> 16) &&& 0xFF) == bu || ((w >>> 24) &&& 0xFF) == bu ||
       ((w >>> 32) &&& 0xFF) == bu || ((w >>> 40) &&& 0xFF) == bu ||
       ((w >>> 48) &&& 0xFF) == bu || ((w >>> 56) &&& 0xFF) == bu) = true := by
  unfold swar_has_byte swar_has_zero_byte
  simp only [Id.run, pure, Pure.pure, cast_u8_u64_eq, bne_iff_ne, ne_eq, Bool.or_eq_true, beq_iff_eq,
    ← UInt64.toBitVec_inj, UInt64.toBitVec_and, UInt64.toBitVec_sub, UInt64.toBitVec_xor,
    UInt64.toBitVec_not, UInt64.toBitVec_shiftRight, UInt64.toBitVec_mul, UInt64.toBitVec_ofNat]
  generalize w.toBitVec = bv
  generalize b.toBitVec = bb
  bv_decide

-- SWAR CTL-or-DEL detector matches bytewise check across all 8 lanes for every `UInt64`.
theorem swar_has_ctl_or_del_iff (w : UInt64) :
    swar_has_ctl_or_del w = true ↔
      let bad (x : UInt64) : Bool := (x < 0x20) || (x == 0x7F)
      (bad (w &&& 0xFF) || bad ((w >>> 8) &&& 0xFF) ||
       bad ((w >>> 16) &&& 0xFF) || bad ((w >>> 24) &&& 0xFF) ||
       bad ((w >>> 32) &&& 0xFF) || bad ((w >>> 40) &&& 0xFF) ||
       bad ((w >>> 48) &&& 0xFF) || bad ((w >>> 56) &&& 0xFF)) = true := by
  unfold swar_has_ctl_or_del swar_has_byte swar_has_zero_byte
  simp only [Id.run, pure, Pure.pure, cast_u8_u64_eq, bne_iff_ne, ne_eq, Bool.or_eq_true, beq_iff_eq,
    UInt64.lt_iff_toBitVec_lt, ← UInt64.toBitVec_inj, UInt64.toBitVec_and, UInt64.toBitVec_sub,
    UInt64.toBitVec_xor, UInt64.toBitVec_not, UInt64.toBitVec_shiftRight, UInt64.toBitVec_mul,
    UInt64.toBitVec_ofNat]
  generalize w.toBitVec = bv
  bv_decide

-- Single-byte `\r` and `\n` are always rejected by `has_bare_cr_or_lf`.
theorem has_bare_cr_or_lf_single_cr : has_bare_cr_or_lf #[13] = .ok true := by
  simp [has_bare_cr_or_lf, Hiss.rangeCount, Hiss.len,
    Std.Legacy.Range.forIn_eq_forIn_range', List.range'_succ,
    Hiss.get_of_bounds, bind, Except.bind, pure, Except.pure,
    show (0 : Int64).toInt = 0 by decide, show (1 : Int64).toInt = 1 by decide]

theorem has_bare_cr_or_lf_single_lf : has_bare_cr_or_lf #[10] = .ok true := by
  simp [has_bare_cr_or_lf, Hiss.rangeCount, Hiss.len,
    Std.Legacy.Range.forIn_eq_forIn_range', List.range'_succ,
    Hiss.get_of_bounds, bind, Except.bind, pure, Except.pure,
    show (0 : Int64).toInt = 0 by decide, show (1 : Int64).toInt = 1 by decide]

theorem has_bare_cr_or_lf_crlf : has_bare_cr_or_lf #[13, 10] = .ok false := by
  simp [has_bare_cr_or_lf, Hiss.rangeCount, Hiss.len,
    Std.Legacy.Range.forIn_eq_forIn_range', List.range'_succ,
    Hiss.get_of_bounds, bind, Except.bind, pure, Except.pure,
    show (0 : Int64).toInt = 0 by decide, show (1 : Int64).toInt = 1 by decide,
    show (2 : Int64).toInt = 2 by decide]

end WingProofs.WireH1Props
