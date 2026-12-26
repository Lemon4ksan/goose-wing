-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

-- Formal proofs over `WingProofs.Gen.SecurityPolicy`
-- (generated from security/policy_internal.goose).
-- Pure kernel proofs (zero bv_decide / native axioms).
import WingProofs.Gen.SecurityPolicy

namespace WingProofs.SecurityPolicyProps

open Hiss
open WingProofs.Gen.SecurityPolicy

#guard is_cloud_metadata_or_reserved_ipv4_4octets 169 254 169 254 == true
#guard is_cloud_metadata_or_reserved_ipv4_4octets 100 100 100 200 == true
#guard is_private_ipv4_4octets 192 0 2 1 == true
#guard is_private_ipv4_4octets 198 51 100 7 == true
#guard is_private_ipv4_4octets 203 0 113 42 == true
#guard is_private_ipv4_4octets 8 8 8 8 == false
#guard is_aws_ipv6_imds_octs #[0xFD, 0x00, 0x0E, 0xC2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x02, 0x54] == .ok true
#guard pack_flexible_ipv4_octets #[0x7F000001] 1 #[0, 0, 0, 0] == .ok (true, #[127, 0, 0, 1])
#guard pack_flexible_ipv4_octets #[127, 1] 2 #[0, 0, 0, 0] == .ok (true, #[127, 0, 0, 1])
#guard pack_flexible_ipv4_octets #[127, 0, 1] 3 #[0, 0, 0, 0] == .ok (true, #[127, 0, 0, 1])
#guard pack_flexible_ipv4_octets #[127, 0, 0, 1] 4 #[0, 0, 0, 0] == .ok (true, #[127, 0, 0, 1])

theorem private_ipv4_blocks_rfc1918_loopback_linklocal_cgnat (o0 o1 : Int32)
    (h : o0 = 0 ∨ o0 = 10 ∨ o0 = 127 ∨ (o0 = 169 ∧ o1 = 254) ∨
         (o0 = 172 ∧ 16 ≤ o1 ∧ o1 ≤ 31) ∨ (o0 = 192 ∧ o1 = 168) ∨
         (o0 = 198 ∧ (o1 = 18 ∨ o1 = 19)) ∨ (o0 = 100 ∧ 64 ≤ o1 ∧ o1 ≤ 127) ∨
         o0 ≥ 224) :
    is_private_ipv4_octets o0 o1 = true := by
  unfold is_private_ipv4_octets
  dsimp only [Id.run, pure, Pure.pure]
  rcases h with rfl | rfl | rfl | ⟨rfl, rfl⟩ | ⟨rfl, h1, h2⟩ | ⟨rfl, rfl⟩ |
    ⟨rfl, rfl | rfl⟩ | ⟨rfl, h1, h2⟩ | hge <;> simp_all

theorem private_ipv4_octets_iff (o0 o1 : Int32) :
    is_private_ipv4_octets o0 o1 = true ↔
      o0 = 0 ∨ o0 = 10 ∨ o0 = 127 ∨ (o0 = 169 ∧ o1 = 254) ∨
      (o0 = 172 ∧ 16 ≤ o1 ∧ o1 ≤ 31) ∨ (o0 = 192 ∧ o1 = 168) ∨
      (o0 = 198 ∧ (o1 = 18 ∨ o1 = 19)) ∨ (o0 = 100 ∧ 64 ≤ o1 ∧ o1 ≤ 127) ∨
      o0 ≥ 224 := by
  constructor
  · intro h
    unfold is_private_ipv4_octets at h
    dsimp only [Id.run, pure, Pure.pure] at h
    by_cases h0 : o0 = 0
    · exact Or.inl h0
    by_cases h10 : o0 = 10
    · exact Or.inr (Or.inl h10)
    by_cases h127 : o0 = 127
    · exact Or.inr (Or.inr (Or.inl h127))
    by_cases h169 : o0 = 169 ∧ o1 = 254
    · exact Or.inr (Or.inr (Or.inr (Or.inl h169)))
    by_cases h172 : o0 = 172 ∧ 16 ≤ o1 ∧ o1 ≤ 31
    · exact Or.inr (Or.inr (Or.inr (Or.inr (Or.inl h172))))
    by_cases h192 : o0 = 192 ∧ o1 = 168
    · exact Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inl h192)))))
    by_cases h198 : o0 = 198 ∧ (o1 = 18 ∨ o1 = 19)
    · exact Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inl h198))))))
    by_cases h100 : o0 = 100 ∧ 64 ≤ o1 ∧ o1 ≤ 127
    · exact Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inl h100)))))))
    by_cases h224 : o0 ≥ 224
    · exact Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr h224)))))))
    have hb0 : (o0 == 0) = false := beq_false_of_ne h0
    have hb10 : (o0 == 10) = false := beq_false_of_ne h10
    have hb127 : (o0 == 127) = false := beq_false_of_ne h127
    have hb169 : ((o0 == 169) && (o1 == 254)) = false := by
      cases hc : ((o0 == 169) && (o1 == 254))
      · rfl
      · exfalso; apply h169; simpa [Bool.and_eq_true, beq_iff_eq] using hc
    have hb172 : ((o0 == 172) && ((o1 >= 16) && (o1 <= 31))) = false := by
      cases hc : ((o0 == 172) && ((o1 >= 16) && (o1 <= 31)))
      · rfl
      · exfalso; apply h172
        simpa [Bool.and_eq_true, beq_iff_eq, decide_eq_true_eq] using hc
    have hb192 : ((o0 == 192) && (o1 == 168)) = false := by
      cases hc : ((o0 == 192) && (o1 == 168))
      · rfl
      · exfalso; apply h192; simpa [Bool.and_eq_true, beq_iff_eq] using hc
    have hb198 : ((o0 == 198) && ((o1 == 18) || (o1 == 19))) = false := by
      cases hc : ((o0 == 198) && ((o1 == 18) || (o1 == 19)))
      · rfl
      · exfalso; apply h198
        simpa [Bool.and_eq_true, Bool.or_eq_true, beq_iff_eq] using hc
    have hb100 : ((o0 == 100) && ((o1 >= 64) && (o1 <= 127))) = false := by
      cases hc : ((o0 == 100) && ((o1 >= 64) && (o1 <= 127)))
      · rfl
      · exfalso; apply h100
        simpa [Bool.and_eq_true, beq_iff_eq, decide_eq_true_eq] using hc
    simp only [hb0, hb10, hb127, hb169, hb172, hb192, hb198, hb100, h224,
      Bool.false_eq_true, ↓reduceIte] at h
  · exact private_ipv4_blocks_rfc1918_loopback_linklocal_cgnat o0 o1

theorem private_ipv4_4octets_extends_2octets (o0 o1 o2 o3 : Int32)
    (h : is_private_ipv4_octets o0 o1 = true) :
    is_private_ipv4_4octets o0 o1 o2 o3 = true := by
  simp [is_private_ipv4_4octets, h, Id.run, pure, Pure.pure]

theorem private_ipv4_4octets_iff (o0 o1 o2 o3 : Int32) :
    is_private_ipv4_4octets o0 o1 o2 o3 = true ↔
      is_private_ipv4_octets o0 o1 = true ∨
      (o0 = 192 ∧ o1 = 0 ∧ (o2 = 0 ∨ o2 = 2)) ∨
      (o0 = 192 ∧ o1 = 88 ∧ o2 = 99) ∨
      (o0 = 198 ∧ o1 = 51 ∧ o2 = 100) ∨
      (o0 = 203 ∧ o1 = 0 ∧ o2 = 113) := by
  unfold is_private_ipv4_4octets
  dsimp only [Id.run, pure, Pure.pure]
  by_cases hp : is_private_ipv4_octets o0 o1 = true
  · simp [hp]
  · simp only [hp, Bool.false_eq_true, ↓reduceIte, false_or]
    by_cases h1 : o0 = 192 ∧ o1 = 0 ∧ o2 = 0
    · rcases h1 with ⟨rfl, rfl, rfl⟩
      exact ⟨fun _ => Or.inl ⟨rfl, rfl, Or.inl rfl⟩, fun _ => by decide⟩
    by_cases h2 : o0 = 192 ∧ o1 = 0 ∧ o2 = 2
    · rcases h2 with ⟨rfl, rfl, rfl⟩
      exact ⟨fun _ => Or.inl ⟨rfl, rfl, Or.inr rfl⟩, fun _ => by decide⟩
    by_cases h3 : o0 = 192 ∧ o1 = 88 ∧ o2 = 99
    · rcases h3 with ⟨rfl, rfl, rfl⟩
      exact ⟨fun _ => Or.inr (Or.inl ⟨rfl, rfl, rfl⟩), fun _ => by decide⟩
    by_cases h4 : o0 = 198 ∧ o1 = 51 ∧ o2 = 100
    · rcases h4 with ⟨rfl, rfl, rfl⟩
      exact ⟨fun _ => Or.inr (Or.inr (Or.inl ⟨rfl, rfl, rfl⟩)), fun _ => by decide⟩
    by_cases h5 : o0 = 203 ∧ o1 = 0 ∧ o2 = 113
    · rcases h5 with ⟨rfl, rfl, rfl⟩
      exact ⟨fun _ => Or.inr (Or.inr (Or.inr ⟨rfl, rfl, rfl⟩)), fun _ => by decide⟩
    have hb1 : (((o0 == 192) && (o1 == 0)) && (o2 == 0)) = false := by
      cases hc : (((o0 == 192) && (o1 == 0)) && (o2 == 0))
      · rfl
      · exfalso; apply h1
        simp only [Bool.and_eq_true, beq_iff_eq] at hc; exact ⟨hc.1.1, hc.1.2, hc.2⟩
    have hb2 : (((o0 == 192) && (o1 == 0)) && (o2 == 2)) = false := by
      cases hc : (((o0 == 192) && (o1 == 0)) && (o2 == 2))
      · rfl
      · exfalso; apply h2
        simp only [Bool.and_eq_true, beq_iff_eq] at hc; exact ⟨hc.1.1, hc.1.2, hc.2⟩
    have hb3 : (((o0 == 192) && (o1 == 88)) && (o2 == 99)) = false := by
      cases hc : (((o0 == 192) && (o1 == 88)) && (o2 == 99))
      · rfl
      · exfalso; apply h3
        simp only [Bool.and_eq_true, beq_iff_eq] at hc; exact ⟨hc.1.1, hc.1.2, hc.2⟩
    have hb4 : (((o0 == 198) && (o1 == 51)) && (o2 == 100)) = false := by
      cases hc : (((o0 == 198) && (o1 == 51)) && (o2 == 100))
      · rfl
      · exfalso; apply h4
        simp only [Bool.and_eq_true, beq_iff_eq] at hc; exact ⟨hc.1.1, hc.1.2, hc.2⟩
    have hb5 : (((o0 == 203) && (o1 == 0)) && (o2 == 113)) = false := by
      cases hc : (((o0 == 203) && (o1 == 0)) && (o2 == 113))
      · rfl
      · exfalso; apply h5
        simp only [Bool.and_eq_true, beq_iff_eq] at hc; exact ⟨hc.1.1, hc.1.2, hc.2⟩
    simp only [hb1, hb2, hb3, hb4, hb5, Bool.false_eq_true, ↓reduceIte, false_iff]
    rintro (⟨a, b, c | c⟩ | c | c | c)
    · exact h1 ⟨a, b, c⟩
    · exact h2 ⟨a, b, c⟩
    · exact h3 c
    · exact h4 c
    · exact h5 c

-- Cross-module parity with `url/ssrf.goose` lives in `goose-url` (`UrlProofs.SsrfProps`).
theorem cloud_metadata_or_reserved_ipv4_iff (o0 o1 o2 o3 : Int32) :
    is_cloud_metadata_or_reserved_ipv4_4octets o0 o1 o2 o3 = true ↔
      o0 = 0 ∨ (o0 = 169 ∧ o1 = 254) ∨
      (o0 = 100 ∧ o1 = 100 ∧ o2 = 100 ∧ o3 = 200) ∨ o0 ≥ 224 := by
  unfold is_cloud_metadata_or_reserved_ipv4_4octets
  dsimp only [Id.run, pure, Pure.pure]
  simp only [Bool.or_eq_true, Bool.and_eq_true, beq_iff_eq, decide_eq_true_eq,
    and_assoc, or_assoc]

theorem cloud_metadata_ipv4_implies_private (o0 o1 o2 o3 : Int32)
    (h : is_cloud_metadata_or_reserved_ipv4_4octets o0 o1 o2 o3 = true) :
    is_private_ipv4_4octets o0 o1 o2 o3 = true := by
  apply private_ipv4_4octets_extends_2octets
  unfold is_cloud_metadata_or_reserved_ipv4_4octets at h
  dsimp only [Id.run, pure, Pure.pure] at h
  simp only [Bool.or_eq_true, Bool.and_eq_true, beq_iff_eq, decide_eq_true_eq] at h
  apply private_ipv4_blocks_rfc1918_loopback_linklocal_cgnat
  rcases h with ((h0 | ⟨h169, h254⟩) | ⟨⟨⟨h100, h100'⟩, _⟩, _⟩) | hge
  · exact Or.inl h0
  · exact Or.inr (Or.inr (Or.inr (Or.inl ⟨h169, h254⟩)))
  · exact Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inl
      ⟨h100, by rw [h100']; decide, by rw [h100']; decide⟩)))))))
  · exact Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr hge)))))))

theorem invalid_ipv4_octet_state_spec (len : Int64) (fz : Bool) (val : Int64) :
    is_invalid_ipv4_octet_state len fz val = true ↔
      len = 0 ∨ (len > 1 ∧ fz = true) ∨ len > 3 ∨ val > 255 := by
  unfold is_invalid_ipv4_octet_state
  dsimp only [Id.run, pure, Pure.pure]
  simp only [Bool.or_eq_true, Bool.and_eq_true, beq_iff_eq, decide_eq_true_eq, or_assoc]

theorem valid_ipv4_octet_state_bounds (len : Int64) (fz : Bool) (val : Int64)
    (h : is_invalid_ipv4_octet_state len fz val = false) :
    len ≠ 0 ∧ len ≤ 3 ∧ val ≤ 255 ∧ (fz = true → len ≤ 1) := by
  have hn : ¬(len = 0 ∨ (len > 1 ∧ fz = true) ∨ len > 3 ∨ val > 255) := by
    intro hbad
    have ht := (invalid_ipv4_octet_state_spec len fz val).mpr hbad
    rw [h] at ht
    cases ht
  refine ⟨fun e => hn (Or.inl e),
    Int64.not_lt.mp (fun hgt => hn (Or.inr (Or.inr (Or.inl hgt)))),
    Int64.not_lt.mp (fun hgt => hn (Or.inr (Or.inr (Or.inr hgt)))),
    fun hfz => Int64.not_lt.mp (fun hgt => hn (Or.inr (Or.inl ⟨hgt, hfz⟩)))⟩

private theorem forIn_octets_all_zero_iff (xs : List UInt8) :
    (Id.run do
      for b in xs do
        if b != 0 then return false
      return true) = true ↔ ∀ b ∈ xs, b = 0 := by
  induction xs with
  | nil => exact ⟨(fun _ _ h => nomatch h), (fun _ => rfl)⟩
  | cons x rest ih =>
    by_cases hzero : x = 0
    · have hx : (x != 0) = false := by rw [hzero]; rfl
      have hlhs :
          (Id.run do
            for b in x :: rest do
              if b != 0 then return false
            return true) =
          (Id.run do
            for b in rest do
              if b != 0 then return false
            return true) := by
        simp only [Id.run, List.forIn_cons, hx, Bool.false_eq_true, ↓reduceIte,
          bind, pure, Pure.pure]
      rw [hlhs, ih]
      constructor
      · intro h b hb
        rcases List.mem_cons.mp hb with rfl | hb'
        · exact hzero
        · exact h b hb'
      · intro h b hb
        exact h b (List.mem_cons_of_mem _ hb)
    · have hx : (x != 0) = true := bne_iff_ne.mpr hzero
      simp only [Id.run, List.forIn_cons, hx, ↓reduceIte, bind, pure, Pure.pure,
        Bool.false_eq_true, false_iff]
      intro hall
      exact hzero (hall x List.mem_cons_self)

theorem ipv6_octs_all_zero_iff (slice : Array UInt8) :
    ipv6_octs_all_zero slice = true ↔ ∀ b ∈ slice, b = 0 := by
  unfold ipv6_octs_all_zero
  simp only [Id.run]
  rw [← Array.forIn_toList (m := Id)]
  have hiff := forIn_octets_all_zero_iff slice.toList
  change (Id.run do
    for b in slice.toList do
      if b != 0 then return false
    return true) = true ↔ _
  rw [hiff]
  constructor
  · intro h b hb; exact h b (by simpa using hb)
  · intro h b hb; exact h b (by simpa using hb)

theorem pack_flexible_ipv4_rejects_bad_arity (nums : Array UInt64) (n : Int64) (octets : Array UInt8)
    (h1 : n ≠ 1) (h2 : n ≠ 2) (h3 : n ≠ 3) (h4 : n ≠ 4) :
    pack_flexible_ipv4_octets nums n octets = .ok (false, octets) := by
  unfold pack_flexible_ipv4_octets
  simp [beq_false_of_ne h1, beq_false_of_ne h2, beq_false_of_ne h3, beq_false_of_ne h4,
    pure, Except.pure]

theorem pack_flexible_ipv4_1part_overflow (x : UInt64) (octets : Array UInt8)
    (h : x > 0xFFFFFFFF) :
    pack_flexible_ipv4_octets #[x] 1 octets = .ok (false, octets) := by
  unfold pack_flexible_ipv4_octets
  have hnot : ¬(x ≤ 0xFFFFFFFF) := UInt64.not_le.mpr h
  simp [hnot, bind, Except.bind, pure, Except.pure]

end WingProofs.SecurityPolicyProps
