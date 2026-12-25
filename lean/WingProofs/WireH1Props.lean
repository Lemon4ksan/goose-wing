-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

-- Formal proofs over `WingProofs.Gen.WireH1` (translated from goose-wing/wire/h1.goose).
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

private def mask8 : Nat → Nat
  | 0 => 0
  | n + 1 => 1 + 256 * mask8 n

private theorem testBit_128_ne_7 (i : Nat) (hi : i ≠ 7) : (128 : Nat).testBit i = false := by
  rw [Nat.testBit_eq_decide_div_mod_eq]
  by_cases hlt7 : i < 7
  · have hd : 128 = 2 ^ (7 - i) * 2 ^ i := by
      rw [← Nat.pow_add, show 7 - i + i = 7 by omega]
    rw [hd, Nat.mul_div_cancel _ (Nat.two_pow_pos i)]
    have : 2 ^ (7 - i) = 2 * 2 ^ (7 - i - 1) := by
      rw [← Nat.pow_succ']; congr 1; omega
    simp; omega
  · have : 128 < 2 ^ i :=
      Nat.lt_of_le_of_lt (show 128 ≤ 2 ^ 7 by decide)
        (Nat.pow_lt_pow_right (by decide) (by omega))
    simp [Nat.div_eq_of_lt this]

private theorem mod_256_and (a b : Nat) : (a &&& b) % 256 = (a % 256) &&& (b % 256) := by
  apply Nat.eq_of_testBit_eq; intro i
  rw [show (256 : Nat) = 2 ^ 8 from rfl]
  by_cases hi : i < 8
  · simp only [Nat.testBit_mod_two_pow, Nat.testBit_and, hi, decide_true, Bool.true_and]
  · simp only [Nat.testBit_mod_two_pow, Nat.testBit_and, hi, decide_false, Bool.false_and]

private theorem div_256_and (a b : Nat) : (a &&& b) / 256 = (a / 256) &&& (b / 256) := by
  apply Nat.eq_of_testBit_eq; intro i
  have h1 : ∀ x : Nat, (x / 256).testBit i = x.testBit (i + 8) := by
    intro x
    rw [show 256 = 2 ^ 8 from rfl, ← Nat.shiftRight_eq_div_pow, Nat.testBit_shiftRight,
      Nat.add_comm]
  rw [h1, Nat.testBit_and, Nat.testBit_and, h1, h1]

private theorem low_byte_under_k_false (b k : Nat) (hb : b < 256) (hk : 1 ≤ k) (hkl : k ≤ 128) (hge : k ≤ b) :
    ((b - k) &&& (255 - b)) &&& 128 = 0 := by
  have ht : (((b - k) &&& (255 - b)) &&& 128).testBit 7 = false := by
    rw [Nat.testBit_and, Nat.testBit_and]
    by_cases h128 : b < 128
    · have h0 : (b - k).testBit 7 = false := by
        rw [Nat.testBit_eq_decide_div_mod_eq]; simp; omega
      simp [h0]
    · have h0 : (255 - b).testBit 7 = false := by
        rw [Nat.testBit_eq_decide_div_mod_eq]; simp; omega
      simp [h0]
  apply Nat.eq_of_testBit_eq; intro i
  simp only [Nat.zero_testBit]
  by_cases hi : i = 7
  · subst hi; exact ht
  · rw [Nat.testBit_and, testBit_128_ne_7 i hi, Bool.and_false]

private theorem low_byte_under_k_true (b k : Nat) (hk : 1 ≤ k) (hkl : k ≤ 128) (hlt : b < k) :
    ((b + 256 - k) &&& (255 - b)) &&& 128 = 128 := by
  have h1 : (b + 256 - k).testBit 7 = true := by
    rw [Nat.testBit_eq_decide_div_mod_eq]; simp; omega
  have h2 : (255 - b).testBit 7 = true := by
    rw [Nat.testBit_eq_decide_div_mod_eq]; simp; omega
  apply Nat.eq_of_testBit_eq; intro i
  rw [Nat.testBit_and, Nat.testBit_and]
  by_cases hi : i = 7
  · subst hi; simp [h1, h2]
  · simp [testBit_128_ne_7 i hi]

private theorem swar_under_k_nat (n k w : Nat) (hk : 1 ≤ k) (hkl : k ≤ 128) (hw : w < 2 ^ (8 * n)) :
    ((((w + 2 ^ (8 * n) - k * mask8 n) % 2 ^ (8 * n)) &&& (2 ^ (8 * n) - 1 - w)) &&& (128 * mask8 n) ≠ 0) ↔
    ∃ i, i < n ∧ (w / 2 ^ (8 * i)) % 256 < k := by
  induction n generalizing w with
  | zero => simp [mask8]
  | succ n ih =>
    let b := w % 256
    let w' := w / 256
    have hb : b < 256 := Nat.mod_lt w (by decide)
    have hpow : 2 ^ (8 * (n + 1)) = 256 * 2 ^ (8 * n) := by
      rw [show 8 * (n + 1) = 8 + 8 * n by omega, Nat.pow_add]
    have hw' : w' < 2 ^ (8 * n) := by rw [hpow] at hw; omega
    have hw_eq : w = b + 256 * w' := by have := Nat.div_add_mod w 256; omega
    have hc_eq : k * mask8 (n + 1) = k + 256 * (k * mask8 n) := by
      simp only [mask8]
      rw [Nat.mul_add, Nat.mul_one, ← Nat.mul_assoc, Nat.mul_comm k 256, Nat.mul_assoc]
    have hhi_eq : 128 * mask8 (n + 1) = 128 + 256 * (128 * mask8 n) := by
      simp only [mask8]
      rw [Nat.mul_add, Nat.mul_one, ← Nat.mul_assoc, Nat.mul_comm 128 256, Nat.mul_assoc]
    have hc_le : k * mask8 n ≤ 2 ^ (8 * n) - 1 := by
      have : ∀ m, 128 * mask8 m ≤ 2 ^ (8 * m) - 1 := by
        intro m; induction m with
        | zero => simp [mask8]
        | succ m ih =>
          have hp : 2 ^ (8 * (m + 1)) = 256 * 2 ^ (8 * m) := by
            rw [show 8 * (m + 1) = 8 + 8 * m by omega, Nat.pow_add]
          have hm : 128 * mask8 (m + 1) = 128 + 256 * (128 * mask8 m) := by
            simp only [mask8]
            rw [Nat.mul_add, Nat.mul_one, ← Nat.mul_assoc, Nat.mul_comm 128 256, Nat.mul_assoc]
          have hpos : 1 ≤ 2 ^ (8 * m) := Nat.two_pow_pos (8 * m)
          omega
      exact Nat.le_trans (Nat.mul_le_mul_right _ hkl) (this n)
    have hnot_eq : 2 ^ (8 * (n + 1)) - 1 - w = (255 - b) + 256 * (2 ^ (8 * n) - 1 - w') := by
      rw [hpow, hw_eq]; omega
    by_cases hbk : b < k
    · constructor
      · intro _; exact ⟨0, by omega, by simpa [b] using hbk⟩
      · intro _
        have hsub_eq : w + 2 ^ (8 * (n + 1)) - k * mask8 (n + 1) =
            (b + 256 - k) + 256 * (w' + 2 ^ (8 * n) - 1 - k * mask8 n) := by
          rw [hpow, hw_eq, hc_eq]; omega
        have hlo_sub : ((w + 2 ^ (8 * (n + 1)) - k * mask8 (n + 1)) % 2 ^ (8 * (n + 1))) % 256 = b + 256 - k := by
          rw [hsub_eq, hpow, Nat.mod_mod_of_dvd _ (Nat.dvd_mul_right 256 _)]; omega
        have hlo_not : (2 ^ (8 * (n + 1)) - 1 - w) % 256 = 255 - b := by rw [hnot_eq]; omega
        have hlo_hi : (128 * mask8 (n + 1)) % 256 = 128 := by rw [hhi_eq]; omega
        have hlo_res : (((w + 2 ^ (8 * (n + 1)) - k * mask8 (n + 1)) % 2 ^ (8 * (n + 1)) &&&
            (2 ^ (8 * (n + 1)) - 1 - w)) &&& (128 * mask8 (n + 1))) % 256 = 128 := by
          rw [mod_256_and, mod_256_and, hlo_sub, hlo_not, hlo_hi]
          exact low_byte_under_k_true b k hk hkl hbk
        intro hz; rw [hz] at hlo_res; simp at hlo_res
    · have hsub_eq : w + 2 ^ (8 * (n + 1)) - k * mask8 (n + 1) =
          (b - k) + 256 * (w' + 2 ^ (8 * n) - k * mask8 n) := by
        rw [hpow, hw_eq, hc_eq]; omega
      have hmod_split : (w + 2 ^ (8 * (n + 1)) - k * mask8 (n + 1)) % 2 ^ (8 * (n + 1)) =
          (b - k) + 256 * ((w' + 2 ^ (8 * n) - k * mask8 n) % 2 ^ (8 * n)) := by
        rw [hsub_eq, hpow]
        let x := w' + 2 ^ (8 * n) - k * mask8 n
        let P := 2 ^ (8 * n)
        have hq : ((b - k) + 256 * x) / (256 * P) = x / P := by
          rw [← Nat.div_div_eq_div_mul, Nat.add_comm, Nat.mul_add_div (by decide)]
          have hb0 : (b - k) / 256 = 0 := Nat.div_eq_of_lt (by omega)
          rw [hb0, Nat.add_zero]
        have hd1 : P * (x / P) + x % P = x := Nat.div_add_mod x P
        have hd2 : (256 * P) * (((b - k) + 256 * x) / (256 * P)) + ((b - k) + 256 * x) % (256 * P) =
            (b - k) + 256 * x := Nat.div_add_mod _ _
        rw [hq, Nat.mul_assoc] at hd2
        have hcancel : 256 * (P * (x / P)) + ((b - k) + 256 * x) % (256 * P) =
            256 * (P * (x / P)) + ((b - k) + 256 * (x % P)) := by
          have h1 : 256 * (P * (x / P)) + ((b - k) + 256 * x) % (256 * P) = (b - k) + 256 * x := by
            simpa [Nat.mul_assoc] using hd2
          have h2 : 256 * (P * (x / P)) + ((b - k) + 256 * (x % P)) = (b - k) + 256 * x := by
            rw [Nat.add_comm (256 * (P * (x / P))) _, Nat.add_assoc, Nat.add_comm (256 * (x % P)) _,
              ← Nat.mul_add, hd1]
          rw [h1, h2]
        exact Nat.add_left_cancel hcancel
      have hlo_res : (((w + 2 ^ (8 * (n + 1)) - k * mask8 (n + 1)) % 2 ^ (8 * (n + 1)) &&&
          (2 ^ (8 * (n + 1)) - 1 - w)) &&& (128 * mask8 (n + 1))) % 256 = 0 := by
        rw [mod_256_and, mod_256_and, hmod_split, hnot_eq, hhi_eq]
        have h1' : ((b - k) + 256 * ((w' + 2 ^ (8 * n) - k * mask8 n) % 2 ^ (8 * n))) % 256 = b - k := by
          rw [Nat.add_mul_mod_self_left, Nat.mod_eq_of_lt (by omega)]
        have h2' : ((255 - b) + 256 * (2 ^ (8 * n) - 1 - w')) % 256 = 255 - b := by
          rw [Nat.add_mul_mod_self_left, Nat.mod_eq_of_lt (by omega)]
        have h3' : (128 + 256 * (128 * mask8 n)) % 256 = 128 := by
          rw [Nat.add_mul_mod_self_left]
        rw [h1', h2', h3']
        exact low_byte_under_k_false b k hb hk hkl (by omega)
      have hhi_res : (((w + 2 ^ (8 * (n + 1)) - k * mask8 (n + 1)) % 2 ^ (8 * (n + 1)) &&&
          (2 ^ (8 * (n + 1)) - 1 - w)) &&& (128 * mask8 (n + 1))) / 256 =
          (((w' + 2 ^ (8 * n) - k * mask8 n) % 2 ^ (8 * n) &&&
            (2 ^ (8 * n) - 1 - w')) &&& (128 * mask8 n)) := by
        rw [div_256_and, div_256_and, hmod_split, hnot_eq, hhi_eq]
        have h1 : ((b - k) + 256 * ((w' + 2 ^ (8 * n) - k * mask8 n) % 2 ^ (8 * n))) / 256 =
            (w' + 2 ^ (8 * n) - k * mask8 n) % 2 ^ (8 * n) := by omega
        have h2 : ((255 - b) + 256 * (2 ^ (8 * n) - 1 - w')) / 256 = 2 ^ (8 * n) - 1 - w' := by omega
        have h3 : (128 + 256 * (128 * mask8 n)) / 256 = 128 * mask8 n := by omega
        rw [h1, h2, h3]
      have hne_iff :
          ((((w + 2 ^ (8 * (n + 1)) - k * mask8 (n + 1)) % 2 ^ (8 * (n + 1)) &&&
            (2 ^ (8 * (n + 1)) - 1 - w)) &&& (128 * mask8 (n + 1))) ≠ 0) ↔
          ((((w' + 2 ^ (8 * n) - k * mask8 n) % 2 ^ (8 * n) &&&
            (2 ^ (8 * n) - 1 - w')) &&& (128 * mask8 n)) ≠ 0) := by
        rw [← hhi_res]
        let z := (((w + 2 ^ (8 * (n + 1)) - k * mask8 (n + 1)) % 2 ^ (8 * (n + 1)) &&&
          (2 ^ (8 * (n + 1)) - 1 - w)) &&& (128 * mask8 (n + 1)))
        have hzd : 256 * (z / 256) + z % 256 = z := Nat.div_add_mod z 256
        constructor
        · intro hne hz; apply hne
          change z = 0; change z / 256 = 0 at hz; change z % 256 = 0 at hlo_res; omega
        · intro hne hz; apply hne; change z = 0 at hz; change z / 256 = 0; simp [hz]
      rw [hne_iff, ih w' hw']
      constructor
      · rintro ⟨i, hi, hlt⟩
        refine ⟨i + 1, by omega, ?_⟩
        rw [show 8 * (i + 1) = 8 + 8 * i by omega, Nat.pow_add, ← Nat.div_div_eq_div_mul]
        exact hlt
      · rintro ⟨i, hi, hlt⟩
        cases i with
        | zero => simp [b] at hlt; omega
        | succ i =>
          refine ⟨i, by omega, ?_⟩
          rw [show 8 * (i + 1) = 8 + 8 * i by omega, Nat.pow_add, ← Nat.div_div_eq_div_mul] at hlt
          exact hlt

private theorem exists_lt8_iff (p : Nat → Prop) :
    (∃ i, i < 8 ∧ p i) ↔ p 0 ∨ p 1 ∨ p 2 ∨ p 3 ∨ p 4 ∨ p 5 ∨ p 6 ∨ p 7 := by
  constructor
  · rintro ⟨i, hi, hp⟩
    match i with
    | 0 => exact Or.inl hp
    | 1 => exact Or.inr (Or.inl hp)
    | 2 => exact Or.inr (Or.inr (Or.inl hp))
    | 3 => exact Or.inr (Or.inr (Or.inr (Or.inl hp)))
    | 4 => exact Or.inr (Or.inr (Or.inr (Or.inr (Or.inl hp))))
    | 5 => exact Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inl hp)))))
    | 6 => exact Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inl hp))))))
    | 7 => exact Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr hp))))))
    | n + 8 => omega
  · rintro (h | h | h | h | h | h | h | h)
    · exact ⟨0, by decide, h⟩
    · exact ⟨1, by decide, h⟩
    · exact ⟨2, by decide, h⟩
    · exact ⟨3, by decide, h⟩
    · exact ⟨4, by decide, h⟩
    · exact ⟨5, by decide, h⟩
    · exact ⟨6, by decide, h⟩
    · exact ⟨7, by decide, h⟩

private theorem u64_byte_toNat (w : UInt64) (i : Nat) (hi : i < 8) :
    ((w >>> UInt64.ofNat (8 * i)) &&& 0xFF).toNat = (w.toNat / 2 ^ (8 * i)) % 256 := by
  have hi64 : (UInt64.ofNat (8 * i)).toNat = 8 * i := by
    rw [UInt64.toNat_ofNat', Nat.mod_eq_of_lt (by omega)]
  change (w.toNat >>> ((UInt64.ofNat (8 * i)).toNat % 64)) &&& 255 = (w.toNat / 2 ^ (8 * i)) % 256
  rw [hi64, Nat.mod_eq_of_lt (by omega), Nat.shiftRight_eq_div_pow, Nat.and_two_pow_sub_one_eq_mod _ 8]

private theorem u64_swar_under_k (w : UInt64) (k : Nat) (hk : 1 ≤ k) (hkl : k ≤ 128) :
    ((((w - UInt64.ofNat (k * mask8 8)) &&& (~~~w)) &&& 0x8080808080808080) != 0) =
    decide (∃ i, i < 8 ∧ (w.toNat / 2 ^ (8 * i)) % 256 < k) := by
  apply Bool.eq_iff_iff.mpr
  simp only [bne_iff_ne, decide_eq_true_eq]
  have hw : w.toNat < 2 ^ (8 * 8) := w.toBitVec.isLt
  have hsub : (w - UInt64.ofNat (k * mask8 8)).toNat = (w.toNat + 2 ^ 64 - k * mask8 8) % 2 ^ 64 := by
    have hck : k * mask8 8 < 2 ^ 64 := by
      have h1 : k * mask8 8 ≤ 128 * mask8 8 := Nat.mul_le_mul_right _ hkl
      have h2 : 128 * mask8 8 < 2 ^ 64 := by decide
      omega
    have hof : (UInt64.ofNat (k * mask8 8)).toNat = k * mask8 8 := by
      rw [UInt64.toNat_ofNat', Nat.mod_eq_of_lt hck]
    have hs := BitVec.toNat_sub w.toBitVec (UInt64.ofNat (k * mask8 8)).toBitVec
    change (w.toBitVec - (UInt64.ofNat (k * mask8 8)).toBitVec).toNat = _
    rw [hs]
    change (2 ^ 64 - (UInt64.ofNat (k * mask8 8)).toNat + w.toNat) % 2 ^ 64 = _
    rw [hof]
    congr 1; omega
  have hnot : (~~~w).toNat = 2 ^ 64 - 1 - w.toNat := by
    change (~~~w.toBitVec).toNat = _; rw [BitVec.toNat_not]; rfl
  have hne : ((((w - UInt64.ofNat (k * mask8 8)) &&& (~~~w)) &&& 0x8080808080808080) ≠ 0) ↔
      ((((w - UInt64.ofNat (k * mask8 8)) &&& (~~~w)) &&& 0x8080808080808080).toNat ≠ 0) := by
    constructor
    · intro h hz; apply h; apply UInt64.eq_of_toBitVec_eq; exact BitVec.eq_of_toNat_eq hz
    · intro h hz; exact h (congrArg UInt64.toNat hz)
  rw [hne]
  change ((((w - UInt64.ofNat (k * mask8 8)).toNat &&& (~~~w).toNat) &&& 0x8080808080808080) ≠ 0) ↔ _
  rw [hsub, hnot]
  exact swar_under_k_nat 8 k w.toNat hk hkl hw

private theorem mask8_byte (b i : Nat) (hb : b < 256) (hi : i < 8) :
    ((b * mask8 8) / 2 ^ (8 * i)) % 256 = b := by
  have : ∀ n j, j < n → ((b * mask8 n) / 2 ^ (8 * j)) % 256 = b := by
    intro n; induction n with
    | zero => intro j hj; omega
    | succ n ih =>
      intro j hj
      have hm : b * mask8 (n + 1) = b + 256 * (b * mask8 n) := by
        simp only [mask8]
        rw [Nat.mul_add, Nat.mul_one, ← Nat.mul_assoc, Nat.mul_comm b 256, Nat.mul_assoc]
      cases j with
      | zero => simp [hm]; omega
      | succ j =>
        rw [show 8 * (j + 1) = 8 + 8 * j by omega, Nat.pow_add, ← Nat.div_div_eq_div_mul, hm]
        have hd : (b + 256 * (b * mask8 n)) / 2 ^ 8 = b * mask8 n := by
          change (b + 256 * (b * mask8 n)) / 256 = b * mask8 n; omega
        rw [hd]; exact ih j (by omega)
  exact this 8 i hi

private theorem u64_xor_byte_zero_iff (w : UInt64) (b : UInt8) (i : Nat) (hi : i < 8) :
    (((w ^^^ (0x0101010101010101 * b.toUInt64)) >>> UInt64.ofNat (8 * i)) &&& 0xFF == 0) =
    (((w >>> UInt64.ofNat (8 * i)) &&& 0xFF) == b.toUInt64) := by
  have hb : b.toNat < 256 := b.toBitVec.isLt
  have hmul : (0x0101010101010101 * b.toUInt64).toNat = b.toNat * mask8 8 := by
    have hlt : mask8 8 * b.toNat < 2 ^ 64 := by
      have : mask8 8 * 255 < 2 ^ 64 := by decide
      have : mask8 8 * b.toNat ≤ mask8 8 * 255 := Nat.mul_le_mul_left _ (by omega)
      omega
    rw [UInt64.toNat_mul, show (0x0101010101010101 : UInt64).toNat = mask8 8 from rfl,
      show b.toUInt64.toNat = b.toNat from rfl, Nat.mod_eq_of_lt hlt, Nat.mul_comm]
  apply Bool.eq_iff_iff.mpr
  simp only [beq_iff_eq]
  have hx : (((w ^^^ (0x0101010101010101 * b.toUInt64)) >>> UInt64.ofNat (8 * i)) &&& 0xFF).toNat =
      (((w >>> UInt64.ofNat (8 * i)) &&& 0xFF).toNat) ^^^ b.toNat := by
    rw [u64_byte_toNat _ i hi, u64_byte_toNat w i hi]
    change ((w.toNat ^^^ (0x0101010101010101 * b.toUInt64).toNat) / 2 ^ (8 * i)) % 256 = _
    rw [hmul]
    apply Nat.eq_of_testBit_eq; intro k
    have htb : ∀ x : Nat, ((x / 2 ^ (8 * i)) % 256).testBit k =
        if k < 8 then x.testBit (8 * i + k) else false := by
      intro x
      rw [show (256 : Nat) = 2 ^ 8 from rfl]
      by_cases hk : k < 8
      · simp only [hk, ↓reduceIte, Nat.testBit_mod_two_pow, decide_true, Bool.true_and,
          ← Nat.shiftRight_eq_div_pow, Nat.testBit_shiftRight]
      · simp only [hk, ↓reduceIte, Nat.testBit_mod_two_pow, decide_false, Bool.false_and]
    rw [htb, Nat.testBit_xor, Nat.testBit_xor, htb]
    have hmb : ((b.toNat * mask8 8) / 2 ^ (8 * i) % 256).testBit k = b.toNat.testBit k :=
      congrArg (fun x => Nat.testBit x k) (mask8_byte b.toNat i hb hi)
    have hmb' : (if k < 8 then (b.toNat * mask8 8).testBit (8 * i + k) else false) = b.toNat.testBit k := by
      rw [← htb (b.toNat * mask8 8)]
      exact hmb
    by_cases hk : k < 8
    · simp only [hk, ↓reduceIte] at hmb' ⊢
      rw [hmb']
    · simp only [hk, ↓reduceIte, Bool.false_xor]
      have hb_lt : b.toNat < 2 ^ k :=
        Nat.lt_of_lt_of_le (show b.toNat < 2 ^ 8 from hb)
          (Nat.pow_le_pow_right (by decide) (show 8 ≤ k by omega))
      exact (Nat.testBit_lt_two_pow hb_lt).symm
  constructor
  · intro hz
    have hzn := congrArg UInt64.toNat hz; change _ = 0 at hzn; rw [hx] at hzn
    apply UInt64.eq_of_toBitVec_eq; apply BitVec.eq_of_toNat_eq
    apply Nat.eq_of_testBit_eq; intro k
    have := congrArg (fun x => Nat.testBit x k) hzn
    simp only [Nat.testBit_xor, Nat.zero_testBit] at this
    cases h1 : ((w >>> UInt64.ofNat (8 * i)) &&& 0xFF).toNat.testBit k <;>
      cases h2 : b.toNat.testBit k <;> simp_all
  · intro heq
    have heqn : ((w >>> UInt64.ofNat (8 * i)) &&& 0xFF).toNat = b.toNat := congrArg UInt64.toNat heq
    apply UInt64.eq_of_toBitVec_eq; apply BitVec.eq_of_toNat_eq
    change (((w ^^^ (0x0101010101010101 * b.toUInt64)) >>> UInt64.ofNat (8 * i)) &&& 0xFF).toNat = 0
    rw [hx, heqn, Nat.xor_self]

-- SWAR zero-byte detector is exact for all 64-bit words.
theorem swar_has_zero_byte_iff (w : UInt64) :
    swar_has_zero_byte w = true ↔
      ((w &&& 0xFF) == 0 || ((w >>> 8) &&& 0xFF) == 0 ||
       ((w >>> 16) &&& 0xFF) == 0 || ((w >>> 24) &&& 0xFF) == 0 ||
       ((w >>> 32) &&& 0xFF) == 0 || ((w >>> 40) &&& 0xFF) == 0 ||
       ((w >>> 48) &&& 0xFF) == 0 || ((w >>> 56) &&& 0xFF) == 0) = true := by
  dsimp only [swar_has_zero_byte, Id.run, pure, Pure.pure]
  rw [show (0x0101010101010101 : UInt64) = UInt64.ofNat (1 * mask8 8) from rfl,
    u64_swar_under_k w 1 (by decide) (by decide)]
  simp only [decide_eq_true_eq, exists_lt8_iff, Bool.or_eq_true, beq_iff_eq]
  have hlane : ∀ i, i < 8 → ((w.toNat / 2 ^ (8 * i)) % 256 < 1 ↔ ((w >>> UInt64.ofNat (8 * i)) &&& 0xFF) = 0) := by
    intro i hi
    have hb := u64_byte_toNat w i hi
    constructor
    · intro hlt; apply UInt64.eq_of_toBitVec_eq; apply BitVec.eq_of_toNat_eq
      change ((w >>> UInt64.ofNat (8 * i)) &&& 0xFF).toNat = 0; omega
    · intro heq
      have h0 : ((w >>> UInt64.ofNat (8 * i)) &&& 0xFF).toNat = 0 := congrArg UInt64.toNat heq
      omega
  have h0 : w >>> UInt64.ofNat (8 * 0) = w := by
    apply UInt64.eq_of_toBitVec_eq; simp
  simp only [hlane 0 (by decide), hlane 1 (by decide), hlane 2 (by decide), hlane 3 (by decide),
    hlane 4 (by decide), hlane 5 (by decide), hlane 6 (by decide), hlane 7 (by decide), h0]
  change (_ ∨ _ ∨ _ ∨ _ ∨ _ ∨ _ ∨ _ ∨ _) ↔ ((((((_ ∨ _) ∨ _) ∨ _) ∨ _) ∨ _) ∨ _) ∨ _
  constructor
  · rintro (h | h | h | h | h | h | h | h)
    · exact Or.inl (Or.inl (Or.inl (Or.inl (Or.inl (Or.inl (Or.inl h))))))
    · exact Or.inl (Or.inl (Or.inl (Or.inl (Or.inl (Or.inl (Or.inr h))))))
    · exact Or.inl (Or.inl (Or.inl (Or.inl (Or.inl (Or.inr h)))))
    · exact Or.inl (Or.inl (Or.inl (Or.inl (Or.inr h))))
    · exact Or.inl (Or.inl (Or.inl (Or.inr h)))
    · exact Or.inl (Or.inl (Or.inr h))
    · exact Or.inl (Or.inr h)
    · exact Or.inr h
  · rintro (((((((h | h) | h) | h) | h) | h) | h) | h)
    · exact Or.inl h
    · exact Or.inr (Or.inl h)
    · exact Or.inr (Or.inr (Or.inl h))
    · exact Or.inr (Or.inr (Or.inr (Or.inl h)))
    · exact Or.inr (Or.inr (Or.inr (Or.inr (Or.inl h))))
    · exact Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inl h)))))
    · exact Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inl h))))))
    · exact Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr h))))))

-- SWAR arbitrary-byte detector is exact for all `(w, b)`.
theorem swar_has_byte_iff (w : UInt64) (b : UInt8) :
    swar_has_byte w b = true ↔
      let bu : UInt64 := Hiss.cast b
      ((w &&& 0xFF) == bu || ((w >>> 8) &&& 0xFF) == bu ||
       ((w >>> 16) &&& 0xFF) == bu || ((w >>> 24) &&& 0xFF) == bu ||
       ((w >>> 32) &&& 0xFF) == bu || ((w >>> 40) &&& 0xFF) == bu ||
       ((w >>> 48) &&& 0xFF) == bu || ((w >>> 56) &&& 0xFF) == bu) = true := by
  have hcu : (Hiss.cast b : UInt64) = b.toUInt64 := by rw [cast_u8_u64_eq]; rfl
  have h0 : ∀ x : UInt64, x >>> (0 : UInt64) = x := fun x => by apply UInt64.eq_of_toBitVec_eq; simp
  dsimp only [swar_has_byte, Id.run, pure, Pure.pure]
  rw [hcu, swar_has_zero_byte_iff]
  have e0 := u64_xor_byte_zero_iff w b 0 (by decide)
  rw [show UInt64.ofNat (8 * 0) = 0 from rfl, h0, h0] at e0
  rw [e0,
    show (((w ^^^ (0x0101010101010101 * b.toUInt64)) >>> 8) &&& 0xFF == 0) = (((w >>> 8) &&& 0xFF) == b.toUInt64) from
      u64_xor_byte_zero_iff w b 1 (by decide),
    show (((w ^^^ (0x0101010101010101 * b.toUInt64)) >>> 16) &&& 0xFF == 0) = (((w >>> 16) &&& 0xFF) == b.toUInt64) from
      u64_xor_byte_zero_iff w b 2 (by decide),
    show (((w ^^^ (0x0101010101010101 * b.toUInt64)) >>> 24) &&& 0xFF == 0) = (((w >>> 24) &&& 0xFF) == b.toUInt64) from
      u64_xor_byte_zero_iff w b 3 (by decide),
    show (((w ^^^ (0x0101010101010101 * b.toUInt64)) >>> 32) &&& 0xFF == 0) = (((w >>> 32) &&& 0xFF) == b.toUInt64) from
      u64_xor_byte_zero_iff w b 4 (by decide),
    show (((w ^^^ (0x0101010101010101 * b.toUInt64)) >>> 40) &&& 0xFF == 0) = (((w >>> 40) &&& 0xFF) == b.toUInt64) from
      u64_xor_byte_zero_iff w b 5 (by decide),
    show (((w ^^^ (0x0101010101010101 * b.toUInt64)) >>> 48) &&& 0xFF == 0) = (((w >>> 48) &&& 0xFF) == b.toUInt64) from
      u64_xor_byte_zero_iff w b 6 (by decide),
    show (((w ^^^ (0x0101010101010101 * b.toUInt64)) >>> 56) &&& 0xFF == 0) = (((w >>> 56) &&& 0xFF) == b.toUInt64) from
      u64_xor_byte_zero_iff w b 7 (by decide)]

-- SWAR CTL-or-DEL detector matches bytewise check across all 8 lanes for every `UInt64`.
theorem swar_has_ctl_or_del_iff (w : UInt64) :
    swar_has_ctl_or_del w = true ↔
      let bad (x : UInt64) : Bool := (x < 0x20) || (x == 0x7F)
      (bad (w &&& 0xFF) || bad ((w >>> 8) &&& 0xFF) ||
       bad ((w >>> 16) &&& 0xFF) || bad ((w >>> 24) &&& 0xFF) ||
       bad ((w >>> 32) &&& 0xFF) || bad ((w >>> 40) &&& 0xFF) ||
       bad ((w >>> 48) &&& 0xFF) || bad ((w >>> 56) &&& 0xFF)) = true := by
  dsimp only [swar_has_ctl_or_del, Id.run, pure, Pure.pure]
  rw [Bool.or_eq_true, swar_has_byte_iff,
    show (Hiss.cast (0x7F : UInt8) : UInt64) = 0x7F from by decide,
    show (0x2020202020202020 : UInt64) = UInt64.ofNat (32 * mask8 8) from rfl,
    u64_swar_under_k w 32 (by decide) (by decide)]
  simp only [Bool.or_eq_true, decide_eq_true_eq, exists_lt8_iff, beq_iff_eq]
  have h0 : w >>> UInt64.ofNat (8 * 0) = w := by apply UInt64.eq_of_toBitVec_eq; simp
  have hlane : ∀ i, i < 8 → ((w.toNat / 2 ^ (8 * i)) % 256 < 32 ↔ ((w >>> UInt64.ofNat (8 * i)) &&& 0xFF) < 0x20) := by
    intro i hi
    rw [← u64_byte_toNat w i hi, UInt64.lt_iff_toNat_lt]; rfl
  simp only [hlane 0 (by decide), hlane 1 (by decide), hlane 2 (by decide), hlane 3 (by decide),
    hlane 4 (by decide), hlane 5 (by decide), hlane 6 (by decide), hlane 7 (by decide), h0]
  constructor
  · rintro ((h | h | h | h | h | h | h | h) | (((((((h | h) | h) | h) | h) | h) | h) | h)) <;>
      simp_all [or_assoc]
  · intro h
    rcases h with (((((((h | h) | h) | h) | h) | h) | h) | h)
    · rcases h with h | h <;> simp_all
    · rcases h with h | h <;> simp_all
    · rcases h with h | h <;> simp_all
    · rcases h with h | h <;> simp_all
    · rcases h with h | h <;> simp_all
    · rcases h with h | h <;> simp_all
    · rcases h with h | h <;> simp_all
    · rcases h with h | h <;> simp_all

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
