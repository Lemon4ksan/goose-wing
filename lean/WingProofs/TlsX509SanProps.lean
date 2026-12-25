-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

-- Formal proofs over `WingProofs.Gen.TlsX509San` (generated from tls/x509_san.goose).
-- Covers RFC 5280 §4.2.1.10 IP Name Constraints and DNS trailing-dot normalization.
-- Pure kernel proofs (zero bv_decide / native axioms).
import WingProofs.Gen.TlsX509San

namespace WingProofs.TlsX509SanProps

open Hiss
open WingProofs.Gen.TlsX509San

#guard x509_strip_trailing_dot #[97, 46] == .ok #[97]
#guard x509_strip_trailing_dot #[46] == .ok #[46]
#guard x509_strip_trailing_dot #[] == .ok #[]
#guard match_ip_name_constraint #[192, 168, 1, 5] #[192, 168, 0, 0, 255, 255, 0, 0] == .ok true
#guard match_ip_name_constraint #[192, 169, 1, 5] #[192, 168, 0, 0, 255, 255, 0, 0] == .ok false
#guard match_ip_name_constraint #[10, 0, 0, 1] #[0, 0, 0, 0, 0, 0, 0, 0] == .ok true

theorem x509_strip_trailing_dot_preserves_short (s : Array UInt8) (h : s.size ≤ 1) :
    x509_strip_trailing_dot s = .ok s := by
  have hlen := Hiss.int64_len_toInt s (by omega)
  have hnot : ¬(Hiss.len s > 1) := by
    intro hh; have := Int64.lt_iff_toInt_lt.mp hh
    have h1 : (1 : Int64).toInt = 1 := rfl; omega
  unfold x509_strip_trailing_dot
  simp [hnot, bind, Except.bind, pure, Except.pure]

theorem x509_strip_trailing_dot_le_size (s : Array UInt8) (hsz : s.size < 2 ^ 63) :
    ∃ r, x509_strip_trailing_dot s = .ok r ∧ r.size ≤ s.size ∧ s.size ≤ r.size + 1 := by
  have hlen := Hiss.int64_len_toInt s hsz
  unfold x509_strip_trailing_dot
  by_cases hgt : Hiss.len s > 1
  · have hsgt : 1 < s.size := by
      have := Int64.lt_iff_toInt_lt.mp hgt
      have h1 : (1 : Int64).toInt = 1 := rfl; omega
    have hsub : (Hiss.len s - 1).toInt = (s.size : Int) - 1 := by
      rw [Int64.toInt_sub, hlen, show (1 : Int64).toInt = 1 from rfl]
      unfold Int.bmod; dsimp only
      have hp : ((2 ^ 64 : Nat) : Int) = 18446744073709551616 := rfl
      rw [hp, Int.emod_eq_of_lt (by omega) (by omega), ite_eq_left (by omega)]
    have hget : Hiss.get s (Hiss.len s - 1) = .ok (s[s.size - 1]'(by omega)) := by
      rw [Hiss.get_of_bounds s (Hiss.len s - 1) (by omega) (by omega)]
      have heq : (Hiss.len s - 1).toInt.toNat = s.size - 1 := by omega
      simp only [heq]
    simp only [hgt, ↓reduceIte, hget, bind, Except.bind, pure, Except.pure]
    by_cases hdot : s[s.size - 1]'(by omega) = 46
    · simp only [hdot, beq_self_eq_true, ↓reduceIte]
      have hsl : Hiss.slice s 0 (Hiss.len s - 1) = .ok (s.extract 0 (s.size - 1)) := by
        rw [Hiss.slice_of_bounds s 0 (Hiss.len s - 1) (by decide) (by change (0 : Int) ≤ _; omega)
          (by omega)]
        have heq : (Hiss.len s - 1).toInt.toNat = s.size - 1 := by omega
        rw [heq]; rfl
      rw [hsl]
      refine ⟨s.extract 0 (s.size - 1), rfl, ?_, ?_⟩
      · simp
      · simp; omega
    · simp only [beq_false_of_ne hdot, Bool.false_eq_true, ↓reduceIte]
      exact ⟨s, rfl, Nat.le_refl _, by omega⟩
  · simp only [hgt, ↓reduceIte, bind, Except.bind, pure, Except.pure]
    exact ⟨s, rfl, Nat.le_refl _, by omega⟩

theorem match_ip_name_constraint_rejects_bad_lengths
    (cand con : Array UInt8) (hc : cand.size < 2 ^ 63) (hcon : con.size < 2 ^ 63)
    (hbad : ¬((cand.size = 4 ∧ con.size = 8) ∨ (cand.size = 16 ∧ con.size = 32))) :
    match_ip_name_constraint cand con = .ok false := by
  have hcl := Hiss.int64_len_toInt cand hc
  have hnl := Hiss.int64_len_toInt con hcon
  have hnf : (((Hiss.len cand == 4) && (Hiss.len con == 8)) ||
              ((Hiss.len cand == 16) && (Hiss.len con == 32))) = false := by
    cases hb : (((Hiss.len cand == 4) && (Hiss.len con == 8)) ||
                ((Hiss.len cand == 16) && (Hiss.len con == 32)))
    · rfl
    · exfalso; apply hbad
      simp only [Bool.or_eq_true, Bool.and_eq_true, beq_iff_eq] at hb
      rcases hb with ⟨h1, h2⟩ | ⟨h1, h2⟩
      · left
        have t1 := congrArg Int64.toInt h1; have t2 := congrArg Int64.toInt h2
        have c4 : (4 : Int64).toInt = 4 := rfl; have c8 : (8 : Int64).toInt = 8 := rfl
        omega
      · right
        have t1 := congrArg Int64.toInt h1; have t2 := congrArg Int64.toInt h2
        have c16 : (16 : Int64).toInt = 16 := rfl; have c32 : (32 : Int64).toInt = 32 := rfl
        omega
  unfold match_ip_name_constraint
  simp [hnf, pure, Except.pure]

theorem match_ip_name_constraint_ipv4_iff
    (c0 c1 c2 c3 s0 s1 s2 s3 m0 m1 m2 m3 : UInt8) :
    match_ip_name_constraint #[c0, c1, c2, c3] #[s0, s1, s2, s3, m0, m1, m2, m3] = .ok true ↔
      (c0 &&& m0) = (s0 &&& m0) ∧
      (c1 &&& m1) = (s1 &&& m1) ∧
      (c2 &&& m2) = (s2 &&& m2) ∧
      (c3 &&& m3) = (s3 &&& m3) := by
  unfold match_ip_name_constraint
  have hlen4 : Hiss.len #[c0, c1, c2, c3] = 4 := rfl
  have hlen8 : Hiss.len #[s0, s1, s2, s3, m0, m1, m2, m3] = 8 := rfl
  have hsl1 : Hiss.slice #[s0, s1, s2, s3, m0, m1, m2, m3] 0 4 = .ok #[s0, s1, s2, s3] := by
    rw [Hiss.slice_of_bounds _ 0 4 (by decide) (by decide) (by change 4 ≤ 8; decide)]; rfl
  have hsl2 : Hiss.slice #[s0, s1, s2, s3, m0, m1, m2, m3] 4 8 = .ok #[m0, m1, m2, m3] := by
    rw [Hiss.slice_of_bounds _ 4 8 (by decide) (by decide) (by change 8 ≤ 8; decide)]; rfl
  rw [hlen4, hlen8]
  dsimp only
  rw [hsl1, hsl2]
  simp only [show Hiss.len #[m0, m1, m2, m3] = 4 from rfl,
    show Hiss.rangeCount 0 4 = 4 from by decide,
    beq_self_eq_true, Bool.and_true, Bool.true_or, Bool.not_true, Bool.false_eq_true,
    ↓reduceIte, show (4 : Int64) <= 8 from by decide, show (4 : Int64) >= 4 from by decide,
    bind, Except.bind, pure, Except.pure,
    Std.Legacy.Range.forIn_eq_forIn_range', Std.Legacy.Range.size,
    Nat.sub_zero, Nat.add_sub_cancel, Nat.div_one,
    List.range', List.forIn_cons, List.forIn_nil]
  have gc0 : Hiss.get #[c0, c1, c2, c3] ((0 : Int64) + Int64.ofNat 0) = .ok c0 := rfl
  have gc1 : Hiss.get #[c0, c1, c2, c3] ((0 : Int64) + Int64.ofNat 1) = .ok c1 := rfl
  have gc2 : Hiss.get #[c0, c1, c2, c3] ((0 : Int64) + Int64.ofNat 2) = .ok c2 := rfl
  have gc3 : Hiss.get #[c0, c1, c2, c3] ((0 : Int64) + Int64.ofNat 3) = .ok c3 := rfl
  have gs0 : Hiss.get #[s0, s1, s2, s3] ((0 : Int64) + Int64.ofNat 0) = .ok s0 := rfl
  have gs1 : Hiss.get #[s0, s1, s2, s3] ((0 : Int64) + Int64.ofNat 1) = .ok s1 := rfl
  have gs2 : Hiss.get #[s0, s1, s2, s3] ((0 : Int64) + Int64.ofNat 2) = .ok s2 := rfl
  have gs3 : Hiss.get #[s0, s1, s2, s3] ((0 : Int64) + Int64.ofNat 3) = .ok s3 := rfl
  have gm0 : Hiss.get #[m0, m1, m2, m3] ((0 : Int64) + Int64.ofNat 0) = .ok m0 := rfl
  have gm1 : Hiss.get #[m0, m1, m2, m3] ((0 : Int64) + Int64.ofNat 1) = .ok m1 := rfl
  have gm2 : Hiss.get #[m0, m1, m2, m3] ((0 : Int64) + Int64.ofNat 2) = .ok m2 := rfl
  have gm3 : Hiss.get #[m0, m1, m2, m3] ((0 : Int64) + Int64.ofNat 3) = .ok m3 := rfl
  simp only [gc0, gc1, gc2, gc3, gs0, gs1, gs2, gs3, gm0, gm1, gm2, gm3]
  by_cases h0 : (c0 &&& m0) = (s0 &&& m0)
  · by_cases h1 : (c1 &&& m1) = (s1 &&& m1)
    · by_cases h2 : (c2 &&& m2) = (s2 &&& m2)
      · by_cases h3 : (c3 &&& m3) = (s3 &&& m3)
        · simp [h0, h1, h2, h3]
        · simp [h0, h1, h2, bne_iff_ne.mpr h3, h3]
      · simp [h0, h1, bne_iff_ne.mpr h2, h2]
    · simp [h0, bne_iff_ne.mpr h1, h1]
  · simp [bne_iff_ne.mpr h0, h0]

theorem match_ip_name_constraint_ipv4_refl (a0 a1 a2 a3 m0 m1 m2 m3 : UInt8) :
    match_ip_name_constraint #[a0, a1, a2, a3] #[a0, a1, a2, a3, m0, m1, m2, m3] = .ok true := by
  exact (match_ip_name_constraint_ipv4_iff a0 a1 a2 a3 a0 a1 a2 a3 m0 m1 m2 m3).mpr
    ⟨rfl, rfl, rfl, rfl⟩

theorem match_ip_name_constraint_ipv4_zero_mask_universal
    (c0 c1 c2 c3 s0 s1 s2 s3 : UInt8) :
    match_ip_name_constraint #[c0, c1, c2, c3] #[s0, s1, s2, s3, 0, 0, 0, 0] = .ok true := by
  rw [match_ip_name_constraint_ipv4_iff]
  have hz : ∀ x : UInt8, x &&& 0 = 0 := fun x => by
    apply UInt8.eq_of_toBitVec_eq; apply BitVec.eq_of_getLsbD_eq; intro i _; simp
  simp [hz]

theorem match_ip_name_constraint_ipv4_full_mask_exact
    (c0 c1 c2 c3 s0 s1 s2 s3 : UInt8) :
    match_ip_name_constraint #[c0, c1, c2, c3] #[s0, s1, s2, s3, 0xFF, 0xFF, 0xFF, 0xFF] = .ok true ↔
      c0 = s0 ∧ c1 = s1 ∧ c2 = s2 ∧ c3 = s3 := by
  rw [match_ip_name_constraint_ipv4_iff]
  have hf : ∀ x : UInt8, x &&& 0xFF = x := fun x => by
    apply UInt8.eq_of_toBitVec_eq
    simpa [UInt8.toBitVec_and, show (0xFF : UInt8).toBitVec = BitVec.allOnes 8 from by decide] using
      (BitVec.and_allOnes (x := x.toBitVec))
  simp [hf]

end WingProofs.TlsX509SanProps
