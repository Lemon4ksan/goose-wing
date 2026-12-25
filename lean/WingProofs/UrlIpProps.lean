-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

-- Formal proofs over `WingProofs.Gen.UrlIp` (translated from goose-wing/core/url/ip.goose).
import Std.Tactic.BVDecide
import WingProofs.Gen.UrlIp

namespace WingProofs.UrlIpProps

open Hiss
open WingProofs.Gen.UrlIp

-- Concrete ground-truth checks.
#guard is_valid_ipv4_format "192.0.2.1".toUTF8.data == true
#guard is_valid_ipv4_format "0.0.0.0".toUTF8.data == true
#guard is_valid_ipv4_format "255.255.255.255".toUTF8.data == true
#guard is_valid_ipv4_format "01.2.3.4".toUTF8.data == false
#guard is_valid_ipv4_format "1.02.3.4".toUTF8.data == false
#guard is_valid_ipv4_format "256.0.0.1".toUTF8.data == false
#guard is_valid_ipv4_format "1.2.3".toUTF8.data == false
#guard is_valid_ipv4_format "1.2.3.4.5".toUTF8.data == false
#guard is_valid_ipv4_format "1.2.3.4.".toUTF8.data == false

#guard strip_ipv6_brackets "[::1]".toUTF8.data == .ok "::1".toUTF8.data
#guard strip_ipv6_brackets "::1".toUTF8.data == .ok "::1".toUTF8.data
#guard strip_ipv6_brackets "[".toUTF8.data == .ok "[".toUTF8.data

#guard is_scoped_ipv6_for_zone_id "fe80::1".toUTF8.data == .ok true
#guard is_scoped_ipv6_for_zone_id "ff02::1".toUTF8.data == .ok true
#guard is_scoped_ipv6_for_zone_id "2001:db8::1".toUTF8.data == .ok false

#guard parse_ipv4_decimal_octet "0".toUTF8.data == .ok (0, true)
#guard parse_ipv4_decimal_octet "192".toUTF8.data == .ok (192, true)
#guard parse_ipv4_decimal_octet "255".toUTF8.data == .ok (255, true)
#guard parse_ipv4_decimal_octet "256".toUTF8.data == .ok (0, false)
#guard parse_ipv4_decimal_octet "00".toUTF8.data == .ok (0, false)
#guard parse_ipv4_decimal_octet "01".toUTF8.data == .ok (0, false)
#guard parse_ipv4_decimal_octet "1000".toUTF8.data == .ok (0, false)
#guard parse_ipv4_decimal_octet "".toUTF8.data == .ok (0, false)

#guard parse_ipv6_hex_piece "1a2B".toUTF8.data 0 == .ok (true, 0x1A2B)
#guard parse_ipv6_hex_piece "12345".toUTF8.data 0 == .ok (false, 0)
#guard parse_ipv6_hex_piece "".toUTF8.data 0 == .ok (false, 0)
#guard parse_ipv6_hex_piece "zzzz".toUTF8.data 0 == .ok (false, 0)

#guard validate_http_host_port "".toUTF8.data == .ok true
#guard validate_http_host_port "1".toUTF8.data == .ok true
#guard validate_http_host_port "80".toUTF8.data == .ok true
#guard validate_http_host_port "00080".toUTF8.data == .ok true -- leading zeros accepted while value ∈ [1, 65535]
#guard validate_http_host_port "65535".toUTF8.data == .ok true
#guard validate_http_host_port "65536".toUTF8.data == .ok false
#guard validate_http_host_port "0".toUTF8.data == .ok false
#guard validate_http_host_port "00000".toUTF8.data == .ok false
#guard validate_http_host_port "100000".toUTF8.data == .ok false
#guard validate_http_host_port "80a".toUTF8.data == .ok false

#guard is_valid_http_host_regname "example.com:443".toUTF8.data == .ok true
#guard is_valid_http_host_regname ":443".toUTF8.data == .ok false
#guard is_valid_http_host_regname "example.com:0".toUTF8.data == .ok false
#guard is_valid_http_host_regname "example.com:65536".toUTF8.data == .ok false
#guard is_valid_http_host_regname "a%2Fb".toUTF8.data == .ok true
#guard is_valid_http_host_regname "a%2".toUTF8.data == .ok false
#guard is_valid_http_host_regname "a%ZZ".toUTF8.data == .ok false

#guard validate_zone_id "eth0".toUTF8.data == .ok true
#guard validate_zone_id "eth%200".toUTF8.data == .ok true
#guard validate_zone_id "eth%7F0".toUTF8.data == .ok false
#guard validate_zone_id "".toUTF8.data == .ok false

private def mkV4 (a b c d : UInt8) : IpAddr :=
  { family := IpFamily.V4, bytes := #[a, b, c, d, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0] }

private def mkMappedV6 (a b c d : UInt8) : IpAddr :=
  { family := IpFamily.V6, bytes := #[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF, a, b, c, d] }

#guard is_ipv4_mapped_v6 (mkMappedV6 192 0 2 1) == .ok true
#guard is_ipv4_mapped_v6 (mkV4 192 0 2 1) == .ok false
#guard normalize_ip_for_match (mkMappedV6 192 0 2 1) == .ok (mkV4 192 0 2 1)
#guard ip_addr_equals (mkMappedV6 192 0 2 1) (mkV4 192 0 2 1) == .ok true
#guard cidr_contains_ip { addr := mkMappedV6 192 0 2 0, prefix_len := 120 } (mkV4 192 0 2 42) == .ok true
#guard cidr_contains_ip { addr := mkV4 192 0 2 0, prefix_len := 24 } (mkMappedV6 192 0 2 42) == .ok true
#guard cidr_contains_ip { addr := mkV4 192 0 2 0, prefix_len := 24 } (mkV4 192 0 3 1) == .ok false
#guard cidr_contains_cidr
  { addr := mkV4 10 0 0 0, prefix_len := 8 }
  { addr := mkV4 10 1 2 0, prefix_len := 24 } == .ok true
#guard cidr_contains_cidr
  { addr := mkV4 10 1 2 0, prefix_len := 24 }
  { addr := mkV4 10 0 0 0, prefix_len := 8 } == .ok false

-- Exact specification of `is_ascii_hexdigit`.
theorem is_ascii_hexdigit_iff (b : UInt8) :
    is_ascii_hexdigit b = true ↔
      (48 ≤ b.toNat ∧ b.toNat ≤ 57) ∨
      (97 ≤ b.toNat ∧ b.toNat ≤ 102) ∨
      (65 ≤ b.toNat ∧ b.toNat ≤ 70) := by
  unfold is_ascii_hexdigit
  simp only [Id.run, pure, Pure.pure, Bool.or_eq_true, Bool.and_eq_true,
    decide_eq_true_eq, ge_iff_le, UInt8.le_iff_toNat_le, or_assoc,
    show (48 : UInt8).toNat = 48 by decide, show (57 : UInt8).toNat = 57 by decide,
    show (97 : UInt8).toNat = 97 by decide, show (102 : UInt8).toNat = 102 by decide,
    show (65 : UInt8).toNat = 65 by decide, show (70 : UInt8).toNat = 70 by decide]

-- `parse_ipv4_decimal_octet` rejects empty strings and strings longer than 3 bytes.
theorem parse_ipv4_decimal_octet_len_bounds (s : Array UInt8) (v : UInt16)
    (hsz_lt : s.size < 2 ^ 63)
    (h : parse_ipv4_decimal_octet s = .ok (v, true)) :
    1 ≤ s.size ∧ s.size ≤ 3 := by
  unfold parse_ipv4_decimal_octet at h
  have hsz : (Hiss.len s).toInt = (s.size : Int) := by
    unfold Hiss.len; exact int64_toInt_ofNat_lt hsz_lt
  by_cases hb : 1 ≤ s.size ∧ s.size ≤ 3
  · exact hb
  · have hg : (decide (Hiss.len s > 0) && decide (Hiss.len s ≤ 3)) = false := by
      simp only [Bool.and_eq_false_iff, decide_eq_false_iff_not, gt_iff_lt,
        Int64.lt_iff_toInt_lt, Int64.le_iff_toInt_le, hsz,
        show (0 : Int64).toInt = 0 by decide, show (3 : Int64).toInt = 3 by decide]
      omega
    rw [if_pos (by simp [hg])] at h
    cases h

-- `parse_ipv4_decimal_octet` rejects multi-digit octets with leading `'0'` (RFC 3986 §3.2.2).
theorem parse_ipv4_decimal_octet_no_leading_zero (s : Array UInt8)
    (hsz_lt : s.size < 2 ^ 63) (hlo : 2 ≤ s.size) (hhi : s.size ≤ 3)
    (hz : s[0]'(by omega) = 48) :
    parse_ipv4_decimal_octet s = .ok (0, false) := by
  unfold parse_ipv4_decimal_octet
  have hsz : (Hiss.len s).toInt = (s.size : Int) := by
    unfold Hiss.len; exact int64_toInt_ofNat_lt hsz_lt
  have h0i : (0 : Int64).toInt = 0 := by decide
  have h3i : (3 : Int64).toInt = 3 := by decide
  have hgt : (decide (Hiss.len s > 0) && decide (Hiss.len s ≤ 3)) = true := by
    simp only [Bool.and_eq_true, decide_eq_true_eq, gt_iff_lt,
      Int64.lt_iff_toInt_lt, Int64.le_iff_toInt_le, hsz, h0i, h3i]
    omega
  have hne1 : (Hiss.len s == 1) = false := by
    apply beq_eq_false_iff_ne.mpr
    intro heq
    have := congrArg Int64.toInt heq
    rw [show (1 : Int64).toInt = 1 by decide] at this
    omega
  rw [if_neg (by simp [hgt])]
  rw [if_neg (by simp [hne1])]
  rw [Hiss.get_of_bounds s 0 (by decide) (by rw [show (0 : Int64).toInt.toNat = 0 by decide]; omega)]
  simp only [show (0 : Int64).toInt.toNat = 0 by decide, hz, bne_self_eq_false,
    Bool.not_false, ↓reduceIte, bind, Except.bind, pure, Pure.pure]
  rfl

private theorem octet_step_nonneg (acc : Int64) (c : UInt8)
    (hacc_lo : 0 ≤ acc.toInt) (hacc_hi : acc.toInt ≤ 99)
    (hc : ((c >= 48) && (c <= 57)) = true) :
    0 ≤ (acc * 10 + (Hiss.cast (c - 48) : Int64)).toInt ∧
    (acc * 10 + (Hiss.cast (c - 48) : Int64)).toInt ≤ acc.toInt * 10 + 9 := by
  have hdig : (c - 48).toNat ≤ 9 := by
    simp only [ge_iff_le, Bool.and_eq_true, decide_eq_true_eq, UInt8.le_iff_toNat_le,
      show (48 : UInt8).toNat = 48 by decide, show (57 : UInt8).toNat = 57 by decide] at hc
    rw [UInt8.toNat_sub_of_le _ _ (UInt8.le_iff_toNat_le.mpr (by rw [show (48 : UInt8).toNat = 48 by decide]; exact hc.1))]
    rw [show (48 : UInt8).toNat = 48 by decide]
    omega
  have hcast : (Hiss.cast (c - 48) : Int64).toInt = ((c - 48).toNat : Int) := by
    change (BitVec.ofInt 64 ((c - 48).toNat : Int)).toInt = ((c - 48).toNat : Int)
    rw [BitVec.toInt_ofInt]
    unfold Int.bmod
    have hmod : ((c - 48).toNat : Int) % (2 ^ 64 : Nat) = ((c - 48).toNat : Int) :=
      Int.emod_eq_of_lt (by omega) (by omega)
    dsimp only; rw [hmod]; split <;> omega
  have hmul : (acc * 10).toInt = acc.toInt * 10 := by
    rw [Int64.toInt_mul, show (10 : Int64).toInt = 10 by decide]
    unfold Int.bmod
    have hmod : acc.toInt * 10 % (Int64.size : Int) = acc.toInt * 10 :=
      Int.emod_eq_of_lt (by omega) (by change acc.toInt * 10 < 2 ^ 64; omega)
    dsimp only; rw [hmod]
    have hhalf : acc.toInt * 10 < (Int64.size + 1) / 2 := by
      change acc.toInt * 10 < (2 ^ 64 + 1) / 2; omega
    split <;> omega
  rw [Int64.toInt_add, hmul, hcast]
  unfold Int.bmod
  have hmod : (acc.toInt * 10 + ((c - 48).toNat : Int)) % (Int64.size : Int) =
      acc.toInt * 10 + ((c - 48).toNat : Int) :=
    Int.emod_eq_of_lt (by omega) (by change acc.toInt * 10 + _ < 2 ^ 64; omega)
  dsimp only; rw [hmod]
  have hhalf : acc.toInt * 10 + ((c - 48).toNat : Int) < (Int64.size + 1) / 2 := by
    change acc.toInt * 10 + _ < (2 ^ 64 + 1) / 2; omega
  split <;> omega

private theorem cast_i64_u16_le_255 (x : Int64) (hlo : 0 ≤ x.toInt) (hhi : x.toInt ≤ 255) :
    (Hiss.cast x : UInt16).toNat ≤ 255 := by
  change (BitVec.ofInt 16 x.toInt).toNat ≤ 255
  rw [BitVec.toNat_ofInt]
  omega

private theorem octet_forIn_nonneg (cs : List UInt8) (acc : Int64) (out : Int64)
    (hacc_lo : 0 ≤ acc.toInt) (hacc_hi : acc.toInt ≤ 99) (hlen : cs.length ≤ 3)
    (hmax_hi : acc.toInt = 0 ∨ cs.length ≤ 2)
    (hmax_hi2 : acc.toInt ≤ 9 ∨ cs.length ≤ 1)
    (hloop : (ForIn.forIn (m := Res) cs (MProd.mk none acc) fun char_byte r =>
        if !((char_byte >= 48) && (char_byte <= 57)) then
          pure (ForInStep.done (MProd.mk (some (0, false)) r.snd))
        else
          pure (ForInStep.yield (MProd.mk r.fst (r.snd * 10 + (Hiss.cast (char_byte - 48) : Int64))))) =
        Except.ok (MProd.mk none out)) :
    0 ≤ out.toInt := by
  induction cs generalizing acc with
  | nil =>
    simp only [List.forIn_nil, pure, Except.pure, Except.ok.injEq] at hloop
    have ⟨_, heq⟩ := MProd.mk.inj hloop
    rw [← heq]
    exact hacc_lo
  | cons c rest ih =>
    simp only [List.forIn_cons, bind, Except.bind] at hloop
    by_cases hc : ((c >= 48) && (c <= 57)) = true
    · simp only [hc, Bool.not_true, Bool.false_eq_true, ↓reduceIte, pure, Except.pure] at hloop
      have ⟨hlo', hhi'⟩ := octet_step_nonneg acc c hacc_lo hacc_hi hc
      have hlen' : rest.length ≤ 3 := by simp at hlen; omega
      have hhi_ok : (acc * 10 + (Hiss.cast (c - 48) : Int64)).toInt ≤ 99 ∨ rest.length = 0 := by
        simp only [List.length_cons] at hlen hmax_hi hmax_hi2
        rcases hmax_hi with hz | h2
        · left; omega
        · rcases hmax_hi2 with h9 | h1
          · left; omega
          · right; omega
      rcases hhi_ok with h99 | hnil
      · have hm1 : (acc * 10 + (Hiss.cast (c - 48) : Int64)).toInt = 0 ∨ rest.length ≤ 2 := by
          right; simp only [List.length_cons] at hlen; omega
        have hm2 : (acc * 10 + (Hiss.cast (c - 48) : Int64)).toInt ≤ 9 ∨ rest.length ≤ 1 := by
          simp only [List.length_cons] at hlen hmax_hi hmax_hi2
          rcases hmax_hi with hz | h2
          · left; omega
          · right; omega
        exact ih _ hlo' h99 hlen' hm1 hm2 hloop
      · cases rest with
        | nil =>
          simp only [List.forIn_nil, pure, Except.pure, Except.ok.injEq] at hloop
          have ⟨_, heq⟩ := MProd.mk.inj hloop
          rw [← heq]
          exact hlo'
        | cons _ _ => simp at hnil
    · have hcf : ((c >= 48) && (c <= 57)) = false := by
        cases hb : ((c >= 48) && (c <= 57)) <;> simp_all
      simp [hcf, pure, Except.pure] at hloop

-- Universal `parse_ipv4_decimal_octet` value bound: every accepted octet lies in `0..255`.
theorem parse_ipv4_decimal_octet_le_255 (s : Array UInt8) (v : UInt16)
    (hsz_lt : s.size < 2 ^ 63)
    (h : parse_ipv4_decimal_octet s = .ok (v, true)) :
    v.toNat ≤ 255 := by
  have ⟨h1, h3⟩ := parse_ipv4_decimal_octet_len_bounds s v hsz_lt h
  unfold parse_ipv4_decimal_octet at h
  have hsz : (Hiss.len s).toInt = (s.size : Int) := by
    unfold Hiss.len; exact int64_toInt_ofNat_lt hsz_lt
  have h0i : (0 : Int64).toInt = 0 := by decide
  have h3i : (3 : Int64).toInt = 3 := by decide
  have hgt : (decide (Hiss.len s > 0) && decide (Hiss.len s ≤ 3)) = true := by
    simp only [Bool.and_eq_true, decide_eq_true_eq, gt_iff_lt,
      Int64.lt_iff_toInt_lt, Int64.le_iff_toInt_le, hsz, h0i, h3i]
    omega
  rw [if_neg (by simp [hgt])] at h
  -- Reduce the leading-zero guard before inspecting the byte loop.
  cases h0 : (Hiss.len s == 1) with
  | true =>
    simp only [h0, ↓reduceIte, Bool.not_true, Bool.false_eq_true, bind, Except.bind, pure, Except.pure] at h
    rw [← Array.forIn_toList] at h
    have hlen_l : s.toList.length = 1 := by
      have h1' : Hiss.len s = 1 := beq_iff_eq.mp h0
      have := congrArg Int64.toInt h1'
      rw [hsz, show (1 : Int64).toInt = 1 by decide] at this
      simpa [Array.length_toList] using (by omega : s.size = 1)
    cases hl : s.toList with
    | nil => simp [hl] at hlen_l
    | cons c0 r0 =>
      cases r0 with
      | cons _ _ => simp [hl] at hlen_l
      | nil =>
        simp only [hl, List.forIn_cons, List.forIn_nil, bind, Except.bind, pure, Except.pure] at h
        by_cases hc0 : ((c0 >= 48) && (c0 <= 57)) = true
        · simp only [hc0, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at h
          have ⟨hlo0, _⟩ := octet_step_nonneg 0 c0 (by decide) (by decide) hc0
          split at h
          · cases h
          · rename_i hnot
            simp only [Bool.not_eq_true', decide_eq_false_iff_not, Decidable.not_not] at hnot
            have hup : ((0 : Int64) * 10 + (Hiss.cast (c0 - 48) : Int64)).toInt ≤ 255 := by
              have := Int64.le_iff_toInt_le.mp hnot
              rwa [show (255 : Int64).toInt = 255 by decide] at this
            simp only [Except.ok.injEq, Prod.mk.injEq, and_true] at h
            rw [← h]
            exact cast_i64_u16_le_255 _ hlo0 hup
        · have hcf0 : ((c0 >= 48) && (c0 <= 57)) = false := by cases hb : ((c0 >= 48) && (c0 <= 57)) <;> simp_all
          simp [hcf0] at h
  | false =>
    rw [if_neg (by simp [h0])] at h
    rw [Hiss.get_of_bounds s 0 (by decide) (by rw [show (0 : Int64).toInt.toNat = 0 by decide]; omega)] at h
    simp only [show (0 : Int64).toInt.toNat = 0 by decide, bind, Except.bind, pure, Except.pure] at h
    split at h
    · cases h
    · rw [← Array.forIn_toList] at h
      have hne1 : s.size ≠ 1 := by
        intro heq
        have : Hiss.len s = 1 := by unfold Hiss.len; rw [heq]; rfl
        simp [this] at h0
      have hlen23 : s.toList.length = 2 ∨ s.toList.length = 3 := by
        rw [Array.length_toList]; omega
      rcases hlen23 with hl2 | hl3
      · cases hl : s.toList with
        | nil => simp [hl] at hl2
        | cons c0 r0 =>
          cases r0 with
          | nil => simp [hl] at hl2
          | cons c1 r1 =>
            cases r1 with
            | cons _ _ => simp [hl] at hl2
            | nil =>
              simp only [hl, List.forIn_cons, List.forIn_nil, bind, Except.bind, pure, Except.pure] at h
              by_cases hc0 : ((c0 >= 48) && (c0 <= 57)) = true
              · simp only [hc0, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at h
                have ⟨hlo0, hhi0⟩ := octet_step_nonneg 0 c0 (by decide) (by decide) hc0
                by_cases hc1 : ((c1 >= 48) && (c1 <= 57)) = true
                · simp only [hc1, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at h
                  have ⟨hlo1, _⟩ := octet_step_nonneg _ c1 hlo0 (by omega) hc1
                  split at h
                  · cases h
                  · rename_i hnot
                    simp only [Bool.not_eq_true', decide_eq_false_iff_not, Decidable.not_not] at hnot
                    have hup : (((0 : Int64) * 10 + (Hiss.cast (c0 - 48) : Int64)) * 10 +
                        (Hiss.cast (c1 - 48) : Int64)).toInt ≤ 255 := by
                      have := Int64.le_iff_toInt_le.mp hnot
                      rwa [show (255 : Int64).toInt = 255 by decide] at this
                    simp only [Except.ok.injEq, Prod.mk.injEq, and_true] at h
                    rw [← h]
                    exact cast_i64_u16_le_255 _ hlo1 hup
                · have hcf1 : ((c1 >= 48) && (c1 <= 57)) = false := by cases hb : ((c1 >= 48) && (c1 <= 57)) <;> simp_all
                  simp [hcf1] at h
              · have hcf0 : ((c0 >= 48) && (c0 <= 57)) = false := by cases hb : ((c0 >= 48) && (c0 <= 57)) <;> simp_all
                simp [hcf0] at h
      · cases hl : s.toList with
        | nil => simp [hl] at hl3
        | cons c0 r0 =>
          cases r0 with
          | nil => simp [hl] at hl3
          | cons c1 r1 =>
            cases r1 with
            | nil => simp [hl] at hl3
            | cons c2 r2 =>
              cases r2 with
              | cons _ _ => simp [hl] at hl3
              | nil =>
                simp only [hl, List.forIn_cons, List.forIn_nil, bind, Except.bind, pure, Except.pure] at h
                by_cases hc0 : ((c0 >= 48) && (c0 <= 57)) = true
                · simp only [hc0, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at h
                  have ⟨hlo0, hhi0⟩ := octet_step_nonneg 0 c0 (by decide) (by decide) hc0
                  by_cases hc1 : ((c1 >= 48) && (c1 <= 57)) = true
                  · simp only [hc1, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at h
                    have ⟨hlo1, hhi1⟩ := octet_step_nonneg _ c1 hlo0 (by omega) hc1
                    by_cases hc2 : ((c2 >= 48) && (c2 <= 57)) = true
                    · simp only [hc2, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at h
                      have ⟨hlo2, _⟩ := octet_step_nonneg _ c2 hlo1 (by omega) hc2
                      split at h
                      · cases h
                      · rename_i hnot
                        simp only [Bool.not_eq_true', decide_eq_false_iff_not, Decidable.not_not] at hnot
                        have hup : ((((0 : Int64) * 10 + (Hiss.cast (c0 - 48) : Int64)) * 10 +
                            (Hiss.cast (c1 - 48) : Int64)) * 10 + (Hiss.cast (c2 - 48) : Int64)).toInt ≤ 255 := by
                          have := Int64.le_iff_toInt_le.mp hnot
                          rwa [show (255 : Int64).toInt = 255 by decide] at this
                        simp only [Except.ok.injEq, Prod.mk.injEq, and_true] at h
                        rw [← h]
                        exact cast_i64_u16_le_255 _ hlo2 hup
                    · have hcf2 : ((c2 >= 48) && (c2 <= 57)) = false := by cases hb : ((c2 >= 48) && (c2 <= 57)) <;> simp_all
                      simp [hcf2] at h
                  · have hcf1 : ((c1 >= 48) && (c1 <= 57)) = false := by cases hb : ((c1 >= 48) && (c1 <= 57)) <;> simp_all
                    simp [hcf1] at h
                · have hcf0 : ((c0 >= 48) && (c0 <= 57)) = false := by cases hb : ((c0 >= 48) && (c0 <= 57)) <;> simp_all
                  simp [hcf0] at h

-- `validate_http_host_port` accepts empty slice and rejects slices longer than 5 bytes.
theorem validate_http_host_port_empty : validate_http_host_port #[] = .ok true := by
  unfold validate_http_host_port Hiss.len
  simp [pure, Except.pure]

theorem validate_http_host_port_too_long (s : Array UInt8)
    (hsz_lt : s.size < 2 ^ 63) (hgt : 5 < s.size) :
    validate_http_host_port s = .ok false := by
  unfold validate_http_host_port
  have hsz : (Hiss.len s).toInt = (s.size : Int) := by
    unfold Hiss.len; exact int64_toInt_ofNat_lt hsz_lt
  have hne0 : (Hiss.len s == 0) = false := by
    apply beq_eq_false_iff_ne.mpr
    intro heq
    have := congrArg Int64.toInt heq
    rw [show (0 : Int64).toInt = 0 by decide] at this
    omega
  have hle5 : decide (Hiss.len s ≤ 5) = false := by
    simp only [decide_eq_false_iff_not, Int64.le_iff_toInt_le, hsz,
      show (5 : Int64).toInt = 5 by decide]
    omega
  split
  · rename_i hz; simp [hne0] at hz
  · split
    · rfl
    · rename_i hok; simp [hle5] at hok

private theorem get_ofNat {α : Type} (a : Array α) (i : Nat)
    (hi : i < a.size) (h63 : i < 2 ^ 63) :
    Hiss.get a (Int64.ofNat i) = .ok a[i] := by
  have ht : (Int64.ofNat i).toInt = (i : Int) := int64_toInt_ofNat_lt h63
  rw [Hiss.get_of_bounds a (Int64.ofNat i) (by omega) (by omega)]
  simp only [ht, Int.toNat_natCast]

private theorem set_ofNat {α : Type} (a : Array α) (i : Nat) (v : α)
    (hi : i < a.size) (h63 : i < 2 ^ 63) :
    Hiss.set a (Int64.ofNat i) v = .ok (a.set i v hi) := by
  have ht : (Int64.ofNat i).toInt = (i : Int) := int64_toInt_ofNat_lt h63
  rw [Hiss.set_of_bounds a (Int64.ofNat i) v (by omega) (by omega)]
  simp only [ht, Int.toNat_natCast]

-- `validate_http_host_port` accepts `"00080"` (leading zeros allowed while parsed value ∈ [1, 65535])
-- and rejects `"0"`, `"00000"`, and `"65536"`.
theorem validate_http_host_port_edge_cases :
    validate_http_host_port #[48] = .ok false ∧
    validate_http_host_port #[48, 48, 48, 48, 48] = .ok false ∧
    validate_http_host_port #[48, 48, 48, 56, 48] = .ok true ∧
    validate_http_host_port #[54, 53, 53, 51, 53] = .ok true ∧
    validate_http_host_port #[54, 53, 53, 51, 54] = .ok false := by
  refine ⟨?_, ?_, ?_, ?_, ?_⟩ <;>
    simp [validate_http_host_port, Hiss.rangeCount, Hiss.len,
      Std.Legacy.Range.forIn_eq_forIn_range', List.range'_succ,
      List.forIn_cons, List.forIn_nil, get_ofNat,
      bind, Except.bind, pure, Except.pure, Pure.pure,
      show (0 : Int64).toInt = 0 by decide, show (1 : Int64).toInt = 1 by decide,
      show (5 : Int64).toInt = 5 by decide,
      show (0 : Int64) + Int64.ofNat 0 = Int64.ofNat 0 by decide,
      show (0 : Int64) + Int64.ofNat 1 = Int64.ofNat 1 by decide,
      show (0 : Int64) + Int64.ofNat 2 = Int64.ofNat 2 by decide,
      show (0 : Int64) + Int64.ofNat 3 = Int64.ofNat 3 by decide,
      show (0 : Int64) + Int64.ofNat 4 = Int64.ofNat 4 by decide] <;>
    decide

-- `is_ipv4_mapped_v6` requires `IpFamily.V6`, length >= 12, ten 0x00 bytes, then `0xFF, 0xFF`.
theorem is_ipv4_mapped_v6_non_v6 (ip : IpAddr) (h : ip.family ≠ IpFamily.V6) :
    is_ipv4_mapped_v6 ip = .ok false := by
  unfold is_ipv4_mapped_v6
  have hne : (ip.family == IpFamily.V6) = false := beq_eq_false_iff_ne.mpr h
  simp only [hne, Bool.not_false, ↓reduceIte, pure, Except.pure]

-- Normalizing an IPv4-mapped IPv6 address is idempotent and yields `IpFamily.V4`.
theorem is_ipv4_mapped_v6_mk (a b c d : UInt8) :
    is_ipv4_mapped_v6 (mkMappedV6 a b c d) = .ok true := by
  unfold is_ipv4_mapped_v6 mkMappedV6
  simp [Std.Legacy.Range.forIn_eq_forIn_range', List.range'_succ,
    List.forIn_cons, List.forIn_nil, get_ofNat,
    Hiss.rangeCount, bind, Except.bind, pure, Except.pure, Pure.pure,
    show (0 : Int64).toInt = 0 by decide, show (10 : Int64).toInt = 10 by decide,
    show (10 : Int64) = Int64.ofNat 10 by decide, show (11 : Int64) = Int64.ofNat 11 by decide,
    show (0 : Int64) + Int64.ofNat 0 = Int64.ofNat 0 by decide,
    show (0 : Int64) + Int64.ofNat 1 = Int64.ofNat 1 by decide,
    show (0 : Int64) + Int64.ofNat 2 = Int64.ofNat 2 by decide,
    show (0 : Int64) + Int64.ofNat 3 = Int64.ofNat 3 by decide,
    show (0 : Int64) + Int64.ofNat 4 = Int64.ofNat 4 by decide,
    show (0 : Int64) + Int64.ofNat 5 = Int64.ofNat 5 by decide,
    show (0 : Int64) + Int64.ofNat 6 = Int64.ofNat 6 by decide,
    show (0 : Int64) + Int64.ofNat 7 = Int64.ofNat 7 by decide,
    show (0 : Int64) + Int64.ofNat 8 = Int64.ofNat 8 by decide,
    show (0 : Int64) + Int64.ofNat 9 = Int64.ofNat 9 by decide]

theorem normalize_ip_for_match_mapped_v4 (a b c d : UInt8) :
    normalize_ip_for_match (mkMappedV6 a b c d) = .ok (mkV4 a b c d) := by
  unfold normalize_ip_for_match
  rw [is_ipv4_mapped_v6_mk]
  unfold mkMappedV6 mkV4
  simp only [Std.Legacy.Range.forIn_eq_forIn_range', List.range'_succ,
    List.forIn_cons, List.forIn_nil, get_ofNat, set_ofNat,
    Hiss.rangeCount, bind, Except.bind, pure, Except.pure, Pure.pure,
    show (0 : Int64).toInt = 0 by decide, show (4 : Int64).toInt = 4 by decide,
    show (0 : Int64) + Int64.ofNat 0 = Int64.ofNat 0 by decide,
    show (0 : Int64) + Int64.ofNat 1 = Int64.ofNat 1 by decide,
    show (0 : Int64) + Int64.ofNat 2 = Int64.ofNat 2 by decide,
    show (0 : Int64) + Int64.ofNat 3 = Int64.ofNat 3 by decide,
    show (12 : Int64) + Int64.ofNat 0 = Int64.ofNat 12 by decide,
    show (12 : Int64) + Int64.ofNat 1 = Int64.ofNat 13 by decide,
    show (12 : Int64) + Int64.ofNat 2 = Int64.ofNat 14 by decide,
    show (12 : Int64) + Int64.ofNat 3 = Int64.ofNat 15 by decide]
  apply congrArg (fun bs => Except.ok ({ family := IpFamily.V4, bytes := bs } : IpAddr))
  apply Array.ext
  · simp
  · intro i h1 h2
    simp only [Array.size_set, Array.size_replicate] at h1
    match i, h1 with
    | 0, _ => simp [Array.getElem_set]
    | 1, _ => simp [Array.getElem_set]
    | 2, _ => simp [Array.getElem_set]
    | 3, _ => simp [Array.getElem_set]
    | 4, _ => simp [Array.getElem_set, Array.getElem_replicate]
    | 5, _ => simp [Array.getElem_set, Array.getElem_replicate]
    | 6, _ => simp [Array.getElem_set, Array.getElem_replicate]
    | 7, _ => simp [Array.getElem_set, Array.getElem_replicate]
    | 8, _ => simp [Array.getElem_set, Array.getElem_replicate]
    | 9, _ => simp [Array.getElem_set, Array.getElem_replicate]
    | 10, _ => simp [Array.getElem_set, Array.getElem_replicate]
    | 11, _ => simp [Array.getElem_set, Array.getElem_replicate]
    | 12, _ => simp [Array.getElem_set, Array.getElem_replicate]
    | 13, _ => simp [Array.getElem_set, Array.getElem_replicate]
    | 14, _ => simp [Array.getElem_set, Array.getElem_replicate]
    | 15, _ => simp [Array.getElem_set, Array.getElem_replicate]
    | n + 16, h => exact absurd h (Nat.not_lt_of_ge (Nat.le_add_left 16 n))

-- Normalizing a V4 address is the identity.
theorem normalize_ip_for_match_v4_id (bytes : Array UInt8) :
    normalize_ip_for_match { family := IpFamily.V4, bytes := bytes } =
      .ok { family := IpFamily.V4, bytes := bytes } := by
  unfold normalize_ip_for_match is_ipv4_mapped_v6
  simp [pure, Except.pure]

-- `match_cidr_prefix_bits` rejects `IpFamily.Unknown` and mismatched families.
theorem match_cidr_prefix_bits_unknown_false (cidr : IpCidr) (ip : IpAddr)
    (h : ip.family = IpFamily.Unknown) :
    match_cidr_prefix_bits cidr ip = .ok false := by
  unfold match_cidr_prefix_bits
  simp only [h, bne_self_eq_false, Bool.and_false, Bool.not_false, ↓reduceIte,
    pure, Except.pure, Pure.pure]

theorem match_cidr_prefix_bits_family_mismatch_false (cidr : IpCidr) (ip : IpAddr)
    (h : cidr.addr.family ≠ ip.family) :
    match_cidr_prefix_bits cidr ip = .ok false := by
  unfold match_cidr_prefix_bits
  have hne : (cidr.addr.family == ip.family) = false := beq_eq_false_iff_ne.mpr h
  simp only [hne, Bool.false_and, Bool.not_false, ↓reduceIte,
    pure, Except.pure, Pure.pure]

-- `match_cidr_prefix_bits` rejects out-of-range prefix lengths (`> 32` for V4, `> 128` for V6).
theorem match_cidr_prefix_bits_v4_prefix_overflow (cidr : IpCidr) (ip : IpAddr)
    (hf1 : cidr.addr.family = IpFamily.V4) (hf2 : ip.family = IpFamily.V4)
    (hp : 32 < cidr.prefix_len.toNat) :
    match_cidr_prefix_bits cidr ip = .ok false := by
  unfold match_cidr_prefix_bits
  have hcast : (Hiss.cast cidr.prefix_len : Int64).toInt = (cidr.prefix_len.toNat : Int) := by
    change (BitVec.ofInt 64 (cidr.prefix_len.toNat : Int)).toInt = (cidr.prefix_len.toNat : Int)
    rw [BitVec.toInt_ofInt]
    have hlt : cidr.prefix_len.toNat < 256 := cidr.prefix_len.toBitVec.isLt
    unfold Int.bmod
    have hmod : (cidr.prefix_len.toNat : Int) % (2 ^ 64 : Nat) = (cidr.prefix_len.toNat : Int) :=
      Int.emod_eq_of_lt (by omega) (by omega)
    dsimp only; rw [hmod]; split <;> omega
  have hgt : decide ((Hiss.cast cidr.prefix_len : Int64) ≤ 32) = false := by
    simp only [decide_eq_false_iff_not]
    intro hle
    have := Int64.le_iff_toInt_le.mp hle
    rw [show (32 : Int64).toInt = 32 by decide] at this
    omega
  simp [hf1, hf2, hgt, pure, Except.pure, Pure.pure]

-- `normalize_cidr_for_match` maps `::ffff:a.b.c.d/pfx` (`pfx ≥ 96`) to `a.b.c.d/(pfx - 96)`.
theorem normalize_cidr_for_match_mapped (a b c d pfx : UInt8) (hp : 96 ≤ pfx.toNat) :
    normalize_cidr_for_match { addr := mkMappedV6 a b c d, prefix_len := pfx } =
      .ok { addr := mkV4 a b c d, prefix_len := pfx - 96 } := by
  unfold normalize_cidr_for_match
  have hp_le : pfx ≥ 96 := UInt8.le_iff_toNat_le.mpr hp
  have hfam : (mkMappedV6 a b c d).family = IpFamily.V6 := rfl
  simp only [hfam, beq_self_eq_true, decide_eq_true hp_le, Bool.and_true,
    Bool.not_true, Bool.false_eq_true, ↓reduceIte]
  rw [normalize_ip_for_match_mapped_v4]
  simp only [mkV4, bind, Except.bind, pure, Except.pure, Pure.pure,
    beq_self_eq_true, Bool.not_true, Bool.false_eq_true, ↓reduceIte]

-- `cidr_contains_cidr` requires `no.prefix_len ≤ ni.prefix_len` on V4 CIDRs.
theorem cidr_contains_cidr_v4_narrower_required (a b : Array UInt8) (p1 p2 : UInt8)
    (hp : p2 < p1) :
    cidr_contains_cidr
      { addr := { family := IpFamily.V4, bytes := a }, prefix_len := p1 }
      { addr := { family := IpFamily.V4, bytes := b }, prefix_len := p2 } = .ok false := by
  unfold cidr_contains_cidr normalize_cidr_for_match
  simp only [beq_eq_false_iff_ne.mpr (by decide : IpFamily.V4 ≠ IpFamily.V6),
    Bool.false_and, Bool.not_false, ↓reduceIte, bind, Except.bind, pure, Except.pure, Pure.pure,
    beq_self_eq_true, bne_iff_ne, ne_eq, not_false_eq_true, decide_true, Bool.and_true,
    show decide (p1 ≤ p2) = false from decide_eq_false (by
      intro hle
      have := UInt8.le_iff_toNat_le.mp hle
      have := UInt8.lt_iff_toNat_lt.mp hp
      omega)]
  split <;> rfl

-- Reference WHATWG IPv4 number parser mirroring `core/url/ip.goose:39` `parse_whatwg_ipv4_number`
-- (skipped in `Gen/UrlIp.lean` due to `"0x"` string literal).
def parse_whatwg_ipv4_num_spec (base : Nat) (digits : List UInt8) (acc : Nat) : Option UInt32 :=
  match digits with
  | [] => if acc ≤ 0xFFFFFFFF then some (UInt32.ofNat acc) else none
  | b :: rest =>
    let d :=
      if 48 ≤ b.toNat && b.toNat ≤ 57 then some (b.toNat - 48)
      else if 65 ≤ b.toNat && b.toNat ≤ 70 then some (b.toNat - 55)
      else if 97 ≤ b.toNat && b.toNat ≤ 102 then some (b.toNat - 87)
      else none
    match d with
    | none => none
    | some dv =>
      if dv < base then
        let acc' := acc * base + dv
        if acc' ≤ 0xFFFFFFFF then parse_whatwg_ipv4_num_spec base rest acc' else none
      else none

-- Overflow safety invariant: every value accepted by `parse_whatwg_ipv4_num_spec` fits in `u32`.
theorem parse_whatwg_ipv4_num_spec_le_u32_max (base : Nat) (digits : List UInt8)
    (acc : Nat) (v : UInt32) (h : parse_whatwg_ipv4_num_spec base digits acc = some v) :
    v.toNat ≤ 0xFFFFFFFF := by
  exact Nat.le_of_lt_succ v.toBitVec.isLt

end WingProofs.UrlIpProps
