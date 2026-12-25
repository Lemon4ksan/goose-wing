-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

-- Formal proofs over `WingProofs.Gen.NetTunnel` (generated from net/tunnel_internal.goose).
-- Covers HTTP CONNECT header/host/reason-phrase sanitization, SOCKS5 domain checks,
-- MASQUE CIDR zero-host-bits validation, and IP range bounds.
-- Pure kernel proofs (zero bv_decide / native axioms).
import WingProofs.Gen.NetTunnel

namespace WingProofs.NetTunnelProps

open Hiss
open WingProofs.Gen.NetTunnel

#guard has_zero_host_bits #[192, 168, 0, 0] 16 == true
#guard has_zero_host_bits #[192, 168, 0, 1] 16 == false
#guard has_zero_host_bits #[10, 0, 0, 0] 8 == true
#guard is_valid_ip_range #[10, 0, 0, 1] #[10, 0, 0, 2] == .ok true
#guard is_valid_ip_range #[10, 0, 0, 2] #[10, 0, 0, 1] == .ok false
#guard is_valid_ip_range #[] #[] == .ok false

private theorem u8_forall_fin (p : UInt8 → Bool)
    (h : ∀ hi : Fin 16, ∀ lo : Fin 16, p (UInt8.ofNat (hi.val * 16 + lo.val)) = true)
    (b : UInt8) : p b = true := by
  have hlt : b.toNat < 256 := b.toBitVec.isLt
  have hb : UInt8.ofNat ((b.toNat / 16) * 16 + b.toNat % 16) = b := by
    apply UInt8.eq_of_toBitVec_eq; apply BitVec.eq_of_toNat_eq
    change ((b.toNat / 16) * 16 + b.toNat % 16) % 256 = b.toNat
    rw [show (b.toNat / 16) * 16 + b.toNat % 16 = b.toNat by omega, Nat.mod_eq_of_lt hlt]
  rw [← hb]; exact h ⟨b.toNat / 16, by omega⟩ ⟨b.toNat % 16, by omega⟩

-- RFC 9110 §5.5: reason-phrase byte predicate is the exact boolean negation of invalid header byte.
theorem reason_phrase_byte_negates_invalid_header_byte (b : UInt8) :
    (((b >= 0x20) || (b == 9)) && (b != 0x7F)) = !(((b < 0x20) && (b != 9)) || (b == 0x7F)) := by
  have h := u8_forall_fin (fun x =>
    ((((x >= 0x20) || (x == 9)) && (x != 0x7F)) ==
      !(((x < 0x20) && (x != 9)) || (x == 0x7F)))) (by decide) b
  exact beq_iff_eq.mp h

private theorem forIn_neg_equiv (xs : List UInt8) :
    (Id.run do
      for b in xs do
        let valid := ((b >= 0x20) || (b == 9)) && (b != 0x7F)
        if !valid then return false
      return true) =
    !(Id.run do
      for b in xs do
        if ((b < 0x20) && (b != 9)) || (b == 0x7F) then return true
      return false) := by
  induction xs with
  | nil => rfl
  | cons b bs ih =>
    have hneg := reason_phrase_byte_negates_invalid_header_byte b
    cases hinv : (((b < 0x20) && (b != 9)) || (b == 0x7F))
    · have hval : (((b >= 0x20) || (b == 9)) && (b != 0x7F)) = true := by rw [hneg, hinv]; rfl
      simp only [Id.run, List.forIn_cons, hinv, hval, Bool.not_true, Bool.false_eq_true,
        ↓reduceIte, bind, pure, Pure.pure]
      exact ih
    · have hval : (((b >= 0x20) || (b == 9)) && (b != 0x7F)) = false := by rw [hneg, hinv]; rfl
      simp only [Id.run, List.forIn_cons, hinv, hval, Bool.not_false, ↓reduceIte,
        bind, pure, Pure.pure]
      rfl

theorem is_valid_connect_reason_phrase_eq_not_invalid (s : Array UInt8) :
    is_valid_connect_reason_phrase s = !has_invalid_header_value_byte s := by
  unfold is_valid_connect_reason_phrase has_invalid_header_value_byte
  simp only [Id.run]
  rw [← Array.forIn_toList (m := Id), ← Array.forIn_toList (m := Id)]
  exact forIn_neg_equiv s.toList

theorem is_valid_unbracketed_host_rejects_empty :
    is_valid_unbracketed_host #[] = false := rfl

theorem has_ctrl_or_space_bytes_rejects_empty :
    has_ctrl_or_space_bytes #[] = true := rfl

theorem is_valid_socks_domain_rejects_empty :
    is_valid_socks_domain #[] = false := rfl

theorem is_valid_socks_domain_rejects_oversize (dom : Array UInt8)
    (h : 255 < dom.size) (hsz : dom.size < 2 ^ 63) :
    is_valid_socks_domain dom = false := by
  have hlen := Hiss.int64_len_toInt dom hsz
  have hnot : ¬(Hiss.len dom <= 255) := by
    intro hh; have := Int64.le_iff_toInt_le.mp hh
    have c255 : (255 : Int64).toInt = 255 := by decide
    omega
  unfold is_valid_socks_domain
  dsimp only [Id.run, pure, Pure.pure]
  simp [hnot]

theorem forbidden_connect_udp_host_blocks_delims_and_ctl (b : UInt8)
    (h : b ≤ 0x20 ∨ b = 0x7F ∨ b = 37 ∨ b = 47 ∨ b = 92 ∨ b = 63 ∨ b = 35 ∨ b = 64 ∨ b = 91 ∨ b = 93) :
    is_forbidden_connect_udp_host_byte b = true := by
  unfold is_forbidden_connect_udp_host_byte
  dsimp only [Id.run, pure, Pure.pure]
  simp only [Bool.or_eq_true, decide_eq_true_eq, beq_iff_eq]
  rcases h with h1 | h2 | h3 | h4 | h5 | h6 | h7 | h8 | h9 | h10 <;> simp_all

theorem host_mask_for_rem_bits_ge8 (rem : Int64) (h : rem ≥ 8) :
    host_mask_for_rem_bits rem = 0 := by
  have hge := Int64.le_iff_toInt_le.mp h
  have h8 : (8 : Int64).toInt = 8 := rfl
  have hne : ∀ k : Int64, k.toInt < 8 → rem ≠ k := fun k hk he => by subst he; omega
  unfold host_mask_for_rem_bits
  dsimp only [Id.run, pure, Pure.pure]
  simp [beq_false_of_ne (hne 0 (by decide)), beq_false_of_ne (hne 1 (by decide)),
    beq_false_of_ne (hne 2 (by decide)), beq_false_of_ne (hne 3 (by decide)),
    beq_false_of_ne (hne 4 (by decide)), beq_false_of_ne (hne 5 (by decide)),
    beq_false_of_ne (hne 6 (by decide)), beq_false_of_ne (hne 7 (by decide))]

private def hostBitsOk : List UInt8 → Int64 → Bool
  | [], _ => true
  | b :: bs, rem =>
    if (b &&& host_mask_for_rem_bits rem) == 0 then
      hostBitsOk bs (if rem > 8 then rem - 8 else 0)
    else false

private theorem int_bmod_64_self (x : Int) (h1 : -(2 ^ 63 : Int) ≤ x) (h2 : x < (2 ^ 63 : Int)) :
    Int.bmod x (2 ^ 64 : Nat) = x := by
  have hp : ((2 ^ 64 : Nat) : Int) = 18446744073709551616 := rfl
  unfold Int.bmod; dsimp only; rw [hp]
  by_cases hn : x < 0
  · have hm : x % 18446744073709551616 = x + 18446744073709551616 := by
      rw [← Int.add_emod_right x 18446744073709551616, Int.emod_eq_of_lt (by omega) (by omega)]
    rw [hm, ite_eq_right (by omega)]; omega
  · rw [Int.emod_eq_of_lt (by omega) (by omega), ite_eq_left (by omega)]

private theorem hostBitsOk_iff (bs : List UInt8) (r : Nat) (hr : r < 256) :
    hostBitsOk bs (Int64.ofNat r) = true ↔
      ∀ (i : Nat) (hi : i < bs.length),
        (bs[i]'hi &&& host_mask_for_rem_bits (Int64.ofNat (r - 8 * i))) = 0 := by
  induction bs generalizing r with
  | nil => simp [hostBitsOk]
  | cons b bs ih =>
    unfold hostBitsOk
    have hnext : (if Int64.ofNat r > 8 then Int64.ofNat r - 8 else 0) = Int64.ofNat (r - 8) := by
      have hrt : (Int64.ofNat r).toInt = (r : Int) := int64_toInt_ofNat_lt (by omega)
      by_cases hgt : 8 < r
      · have hgt' : Int64.ofNat r > 8 := Int64.lt_iff_toInt_lt.mpr (by
          change (8 : Int) < (Int64.ofNat r).toInt; omega)
        rw [ite_eq_left hgt']
        apply Int64.toBitVec_inj.mp; apply BitVec.eq_of_toInt_eq
        change (Int64.ofNat r - 8).toInt = (Int64.ofNat (r - 8)).toInt
        rw [Int64.toInt_sub, hrt, show (8 : Int64).toInt = 8 from rfl,
          int_bmod_64_self _ (by omega) (by omega), int64_toInt_ofNat_lt (by omega)]
        omega
      · have hngt' : ¬(Int64.ofNat r > 8) := fun hh => by
          have := Int64.lt_iff_toInt_lt.mp hh
          change (8 : Int) < (Int64.ofNat r).toInt at this; omega
        rw [ite_eq_right hngt', show r - 8 = 0 by omega]; rfl
    rw [hnext]
    by_cases hb : (b &&& host_mask_for_rem_bits (Int64.ofNat r)) = 0
    · simp only [hb, beq_self_eq_true, ↓reduceIte, ih (r - 8) (by omega)]
      constructor
      · intro h i hi
        cases i with
        | zero => simpa using hb
        | succ k =>
          have hk : k < bs.length := by simp at hi; omega
          simpa [show r - 8 - 8 * k = r - 8 * (k + 1) by omega] using h k hk
      · intro h k hk
        have hkp := h (k + 1) (by simp only [List.length_cons]; omega)
        simp only [List.getElem_cons_succ, show r - 8 * (k + 1) = r - 8 - 8 * k by omega] at hkp
        exact hkp
    · simp only [beq_false_of_ne hb, Bool.false_eq_true, ↓reduceIte]
      constructor
      · intro hc; cases hc
      · intro h
        exact absurd (by simpa using h 0 (Nat.zero_lt_succ _)) hb

theorem has_zero_host_bits_iff (ip : Array UInt8) (prefix_len : UInt8) :
    has_zero_host_bits ip prefix_len = true ↔
      ∀ (i : Nat) (hi : i < ip.size),
        (ip[i]'hi &&& host_mask_for_rem_bits (Int64.ofNat (prefix_len.toNat - 8 * i))) = 0 := by
  have hcast : (Hiss.cast prefix_len : Int64) = Int64.ofNat prefix_len.toNat := by
    apply Int64.toBitVec_inj.mp; apply BitVec.eq_of_toInt_eq
    change (BitVec.ofInt 64 (prefix_len.toNat : Int)).toInt = (Int64.ofNat prefix_len.toNat).toInt
    rw [BitVec.ofInt_natCast]; rfl
  have hfor : ∀ (l : List UInt8) (rem : Int64),
      (Id.run do
        let mut r := rem
        for b in l do
          let mask := host_mask_for_rem_bits r
          if !((b &&& mask) == 0) then
            return false
          r := (if r > 8 then r - 8 else 0)
        return true) = hostBitsOk l rem := by
    intro l rem
    induction l generalizing rem with
    | nil => rfl
    | cons b bs ih =>
      unfold hostBitsOk
      cases h : ((b &&& host_mask_for_rem_bits rem) == 0)
      · simp only [Id.run, List.forIn_cons, bind, pure, Pure.pure, h, Bool.not_false,
          Bool.false_eq_true, ↓reduceIte]
      · simp only [Id.run, List.forIn_cons, bind, pure, Pure.pure, h, Bool.not_true,
          Bool.false_eq_true, ↓reduceIte]
        exact ih (if rem > 8 then rem - 8 else 0)
  unfold has_zero_host_bits
  rw [hcast]
  have hbridge : (Id.run do
      let mut rem := Int64.ofNat prefix_len.toNat
      for b in ip do
        let mask := host_mask_for_rem_bits rem
        if !((b &&& mask) == 0) then
          return false
        rem := (if rem > 8 then rem - 8 else 0)
      return true) = hostBitsOk ip.toList (Int64.ofNat prefix_len.toNat) := by
    rw [← hfor ip.toList (Int64.ofNat prefix_len.toNat)]
    simp only [Id.run]
    rw [← Array.forIn_toList (m := Id)]
  change (Id.run do
      let mut rem := Int64.ofNat prefix_len.toNat
      for b in ip do
        let mask := host_mask_for_rem_bits rem
        if !((b &&& mask) == 0) then
          return false
        rem := (if rem > 8 then rem - 8 else 0)
      return true) = true ↔ _
  rw [hbridge, hostBitsOk_iff ip.toList prefix_len.toNat prefix_len.toBitVec.isLt]
  constructor
  · intro h i hi
    have := h i (by simpa using hi)
    simpa [Array.getElem_toList] using this
  · intro h i hi
    have := h i (by simpa using hi)
    simpa [Array.getElem_toList] using this

theorem is_valid_ip_range_rejects_empty (e : Array UInt8) :
    is_valid_ip_range #[] e = .ok false := by
  unfold is_valid_ip_range
  simp [Hiss.len, pure, Except.pure]

theorem is_valid_ip_range_rejects_len_mismatch (s e : Array UInt8)
    (hs : s.size < 2 ^ 63) (he : e.size < 2 ^ 63) (hne : s.size ≠ e.size) :
    is_valid_ip_range s e = .ok false := by
  have hsl := Hiss.int64_len_toInt s hs
  have hel := Hiss.int64_len_toInt e he
  have hne64 : Hiss.len s ≠ Hiss.len e := fun h => hne (by have := congrArg Int64.toInt h; omega)
  unfold is_valid_ip_range
  simp [beq_false_of_ne hne64, pure, Except.pure]

end WingProofs.NetTunnelProps
