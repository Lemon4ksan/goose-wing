-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

-- Formal proofs over `WingProofs.Gen.SecurityPolicy`
-- (generated from security/policy_internal.goose).
-- Pure kernel proofs (zero bv_decide / native axioms).
import WingProofs.Gen.SecurityPolicy

namespace WingProofs.SecurityPolicyProps

open Hiss
open WingProofs.Gen.SecurityPolicy

-- RFC 9110 tchar token validation vectors
#guard is_valid_cors_token #[] == .ok false
#guard is_valid_cors_token #[99, 111, 110, 116, 101, 110, 116, 45, 116, 121, 112, 101] == .ok true -- "content-type"
#guard is_valid_cors_token #[120, 45, 102, 111, 111, 32, 98, 97, 114] == .ok false -- "x-foo bar"
#guard is_valid_cors_token #[120, 58, 121] == .ok false -- "x:y"

-- RFC 1035 / WHATWG Fetch CORS subdomain label vectors
#guard validate_cors_subdomain #[97, 112, 105] == .ok true -- "api"
#guard validate_cors_subdomain #[115, 116, 97, 103, 101, 46, 97, 112, 112] == .ok true -- "stage.app"
#guard validate_cors_subdomain #[97, 45, 98, 46, 99, 49] == .ok true -- "a-b.c1"
#guard validate_cors_subdomain #[46, 97, 112, 105] == .ok false -- ".api"
#guard validate_cors_subdomain #[97, 112, 105, 46] == .ok false -- "api."
#guard validate_cors_subdomain #[97, 46, 46, 98] == .ok false -- "a..b"
#guard validate_cors_subdomain #[45, 97, 112, 105] == .ok false -- "-api"
#guard validate_cors_subdomain #[97, 112, 105, 45] == .ok false -- "api-"
#guard validate_cors_subdomain #[97, 45, 46, 98] == .ok false -- "a-.b"
#guard validate_cors_subdomain #[97, 46, 45, 98] == .ok false -- "a.-b"
#guard validate_cors_subdomain #[97, 95, 98] == .ok false -- "a_b"

-- CORS wildcard host pattern matching vectors
#guard match_cors_wildcard_host #[97, 46, 98, 46, 99] #[42, 46, 98, 46, 99] == .ok true -- "a.b.c" vs "*.b.c"
#guard match_cors_wildcard_host #[97, 46, 98, 46, 99] #[42, 46, 66, 46, 67] == .ok true -- "a.b.c" vs "*.B.C"
#guard match_cors_wildcard_host #[98, 46, 99] #[42, 46, 98, 46, 99] == .ok false -- "b.c" vs "*.b.c"
#guard match_cors_wildcard_host #[97, 46, 99] #[42, 46, 99] == .ok false -- "a.c" vs "*.c" (no dot in suffix)
#guard match_cors_wildcard_host #[97, 45, 46, 98, 46, 99] #[42, 46, 98, 46, 99] == .ok false -- "a-.b.c" vs "*.b.c"
#guard match_cors_wildcard_host #[97, 46, 98, 46, 99] #[42] == .ok false -- pattern too short

set_option maxRecDepth 2000 in
private theorem tchar_lut_size : TCHAR_LUT.size = 256 := rfl

private def tcharByte (b : UInt8) : Bool :=
  TCHAR_LUT[b.toNat]'(by rw [tchar_lut_size]; exact b.toBitVec.isLt)

private theorem is_tchar_eq_tcharByte (b : UInt8) :
    is_tchar b = .ok (tcharByte b) := by
  unfold is_tchar tcharByte
  have hlt : b.toNat < 256 := b.toBitVec.isLt
  have hcast : (Hiss.cast b : Int64).toInt = (b.toNat : Int) := by
    change (Int64.ofBitVec (BitVec.ofInt 64 (b.toNat : Int))).toInt = _
    rw [Int64.toInt, Int64.toBitVec_ofBitVec, BitVec.toInt_ofInt]
    exact Int.bmod_eq_of_le (by omega) (by omega)
  rw [Hiss.get_of_bounds TCHAR_LUT (Hiss.cast b : Int64) (by omega) (by rw [tchar_lut_size]; omega)]
  congr 1
  simp only [hcast, Int.toNat_natCast]

set_option maxRecDepth 4000 in
theorem is_tchar_rejects_ctl_space_del_and_non_ascii (b : UInt8)
    (h : b ≤ 0x20 ∨ b ≥ 0x7F) :
    is_tchar b = .ok false := by
  rw [is_tchar_eq_tcharByte]
  have hall : ∀ c : UInt8, (c ≤ 0x20 ∨ c ≥ 0x7F) → tcharByte c = false := by decide
  rw [hall b h]

set_option maxRecDepth 4000 in
theorem is_tchar_allows_alphanumeric (b : UInt8)
    (h : is_ascii_alphanumeric b = true) :
    is_tchar b = .ok true := by
  rw [is_tchar_eq_tcharByte]
  have hall : ∀ c : UInt8, is_ascii_alphanumeric c = true → tcharByte c = true := by decide
  rw [hall b h]

set_option maxRecDepth 4000 in
theorem is_tchar_rejects_http_delimiters (b : UInt8)
    (h : b = 34 ∨ b = 40 ∨ b = 41 ∨ b = 44 ∨ b = 47 ∨
         (58 ≤ b ∧ b ≤ 64) ∨ (91 ≤ b ∧ b ≤ 93) ∨ b = 123 ∨ b = 125) :
    is_tchar b = .ok false := by
  rw [is_tchar_eq_tcharByte]
  have hall : ∀ c : UInt8,
      (c = 34 ∨ c = 40 ∨ c = 41 ∨ c = 44 ∨ c = 47 ∨
       (58 ≤ c ∧ c ≤ 64) ∨ (91 ≤ c ∧ c ≤ 93) ∨ c = 123 ∨ c = 125) →
      tcharByte c = false := by decide
  rw [hall b h]

private theorem forIn_list_tchar (xs : List UInt8) :
    ForIn.forIn (m := Res) xs ((none : Option Bool), ()) (fun b _ => do
      if !(← is_tchar b) then return ForInStep.done (some false, ())
      else return ForInStep.yield (none, ())) =
    .ok (if xs.all tcharByte then none else some false, ()) := by
  induction xs with
  | nil => rfl
  | cons c xs ih =>
    simp only [List.forIn_cons, List.all_cons]
    rw [is_tchar_eq_tcharByte]
    simp only [Hiss.bind_ok]
    by_cases htc : tcharByte c = true
    · simp only [htc, Bool.not_true, Bool.false_eq_true, ite_false, Bool.true_and,
        pure, Except.pure, Hiss.bind_ok]
      exact ih
    · have hfc : tcharByte c = false := Bool.eq_false_iff.mpr htc
      simp [hfc, pure, Except.pure]

theorem is_valid_cors_token_iff (tok : Array UInt8) (hlen : tok.size < 2 ^ 63) :
    is_valid_cors_token tok = .ok true ↔
      tok.size > 0 ∧ ∀ b ∈ tok.toList, is_tchar b = .ok true := by
  unfold is_valid_cors_token
  by_cases hpos : 0 < tok.size
  · have hgt : Hiss.len tok > 0 := by
      rw [gt_iff_lt, Int64.lt_iff_toInt_lt, Hiss.int64_len_toInt tok hlen]
      have h0 : (0 : Int64).toInt = 0 := rfl; rw [h0]; omega
    simp only [hgt, decide_true, Bool.not_true, Bool.false_eq_true, ite_false]
    rw [← Array.forIn_toList, forIn_list_tchar]
    cases hall : tok.toList.all tcharByte
    · simp only [Hiss.bind_ok, Bool.false_eq_true, ite_false, pure, Except.pure,
        Except.ok.injEq, false_iff, not_and]
      intro _ hmem
      have htrue : tok.toList.all tcharByte = true := by
        rw [List.all_eq_true]
        intro b hb
        have htb := hmem b hb
        rw [is_tchar_eq_tcharByte, Except.ok.injEq] at htb
        exact htb
      rw [htrue] at hall
      cases hall
    · simp only [Hiss.bind_ok, ite_true, pure, Except.pure, hpos, true_and, true_iff]
      intro b hb
      rw [is_tchar_eq_tcharByte]
      exact congrArg Except.ok (List.all_eq_true.mp hall b hb)
  · have hng : ¬(Hiss.len tok > 0) := by
      rw [gt_iff_lt, Int64.lt_iff_toInt_lt, Hiss.int64_len_toInt tok hlen]
      have h0 : (0 : Int64).toInt = 0 := rfl; rw [h0]; omega
    simp [hng, hpos, pure, Except.pure]

theorem validate_cors_subdomain_rejects_non_alnum_first (sub : Array UInt8)
    (hpos : 0 < sub.size) (hlen : sub.size < 2 ^ 63)
    (hfirst : is_ascii_alphanumeric sub[0] = false) :
    validate_cors_subdomain sub = .ok false := by
  unfold validate_cors_subdomain
  dsimp only
  have hlen_toInt := Hiss.int64_len_toInt sub hlen
  have h0 : (0 : Int64).toInt = 0 := rfl
  have hrc : Hiss.rangeCount 0 (Hiss.len sub) = sub.size := by
    unfold Hiss.rangeCount
    rw [hlen_toInt, h0]
    simp only [show ¬((sub.size : Int) ≤ 0) by omega, ↓reduceIte, Int.sub_zero, Int.toNat_natCast]
  obtain ⟨m, hm⟩ : ∃ m, sub.size = m + 1 := ⟨sub.size - 1, by omega⟩
  have hget0 : Hiss.get sub ((0 : Int64) + Int64.ofNat 0) = .ok sub[0] := by
    have hz : ((0 : Int64) + Int64.ofNat 0) = 0 := rfl
    rw [hz]
    exact Hiss.get_of_bounds sub 0 (by rw [h0]; omega) (by rw [h0]; omega)
  have hsz : ([0 : m + 1] : Std.Legacy.Range).size = m + 1 := by
    unfold Std.Legacy.Range.size
    change (m + 1 - 0 + 1 - 1) / 1 = m + 1
    omega
  rw [hrc, hm, Std.Legacy.Range.forIn_eq_forIn_range', hsz, List.range'_succ, List.forIn_cons]
  simp only [hget0, Hiss.bind_ok]
  by_cases hdot : sub[0] = 46
  · simp [hdot, pure, Except.pure]
  · have hbdot : (sub[0] == 46) = false := beq_false_of_ne hdot
    by_cases hdash : sub[0] = 45
    · simp [hdash, pure, Except.pure]
    · have hbdash : (sub[0] == 45) = false := beq_false_of_ne hdash
      simp [hbdot, hbdash, hfirst, pure, Except.pure]

theorem match_cors_wildcard_host_rejects_short_pattern (cand pat : Array UInt8)
    (hshort : pat.size < 2) (hlen : pat.size < 2 ^ 63) :
    match_cors_wildcard_host cand pat = .ok false := by
  unfold match_cors_wildcard_host
  have hnotge : ¬(Hiss.len pat ≥ 2) := by
    rw [ge_iff_le, Int64.le_iff_toInt_le, Hiss.int64_len_toInt pat hlen]
    have h2 : (2 : Int64).toInt = 2 := rfl; rw [h2]; omega
  simp [hnotge, pure, Except.pure]

end WingProofs.SecurityPolicyProps
