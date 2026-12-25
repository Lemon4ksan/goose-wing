-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

-- Formal proofs over `WingProofs.Gen.SecuritySsrf` (generated from security/ssrf.goose).
-- Pure kernel proofs (zero bv_decide / native axioms).
import WingProofs.Gen.SecuritySsrf

namespace WingProofs.SecuritySsrfProps

open Hiss
open WingProofs.Gen.SecuritySsrf

#guard is_dangerous_service_port 0 == true
#guard is_dangerous_service_port (-1) == true
#guard is_dangerous_service_port 22 == true
#guard is_dangerous_service_port 6379 == true
#guard is_dangerous_service_port 443 == false
#guard is_dangerous_service_port 80 == false
#guard is_reserved_ipv4_octets #[127, 0, 0, 1] == .ok true
#guard is_reserved_ipv4_octets #[169, 254, 169, 254] == .ok true
#guard is_reserved_ipv4_octets #[100, 100, 100, 200] == .ok true
#guard is_reserved_ipv4_octets #[8, 8, 8, 8] == .ok false
#guard is_reserved_ipv6_octets #[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1] == .ok true
#guard is_reserved_ipv6_octets #[0xFE, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1] == .ok true
#guard is_reserved_ipv6_octets #[0x26, 0x06, 0x47, 0x00, 0x47, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0x11, 0x11] == .ok false

theorem new_ssrf_guard_policy_defaults :
    new_ssrf_guard_policy.enabled = true ∧
    new_ssrf_guard_policy.deny_local_network = true ∧
    new_ssrf_guard_policy.https_only = false := by
  exact ⟨rfl, rfl, rfl⟩

theorem is_dangerous_service_port_nonpos (p : Int32) (h : p ≤ 0) :
    is_dangerous_service_port p = true := by
  unfold is_dangerous_service_port
  dsimp only [Id.run, pure, Pure.pure]
  simp [h]

theorem is_dangerous_service_port_blocks_critical_infra :
    is_dangerous_service_port 21 = true ∧
    is_dangerous_service_port 22 = true ∧
    is_dangerous_service_port 25 = true ∧
    is_dangerous_service_port 53 = true ∧
    is_dangerous_service_port 445 = true ∧
    is_dangerous_service_port 2375 = true ∧
    is_dangerous_service_port 2379 = true ∧
    is_dangerous_service_port 3306 = true ∧
    is_dangerous_service_port 5432 = true ∧
    is_dangerous_service_port 6379 = true ∧
    is_dangerous_service_port 6443 = true ∧
    is_dangerous_service_port 10250 = true ∧
    is_dangerous_service_port 11211 = true ∧
    is_dangerous_service_port 27017 = true := by
  decide

theorem is_dangerous_service_port_allows_http_https :
    is_dangerous_service_port 80 = false ∧
    is_dangerous_service_port 443 = false ∧
    is_dangerous_service_port 8080 = false ∧
    is_dangerous_service_port 8443 = false := by
  decide

theorem forbidden_proxy_ports_exact (p : UInt16) :
    is_forbidden_proxy_port p = true ↔ p = 0 ∨ p = 25 ∨ p = 445 ∨ p = 465 ∨ p = 587 := by
  unfold is_forbidden_proxy_port
  dsimp only [Id.run, pure, Pure.pure]
  simp only [Bool.or_eq_true, beq_iff_eq, or_assoc]

theorem udp_amplification_ports_exact (p : UInt16) :
    is_udp_amplification_port p = true ↔
      p = 17 ∨ p = 19 ∨ p = 111 ∨ p = 123 ∨ p = 137 ∨
      p = 161 ∨ p = 389 ∨ p = 1900 ∨ p = 5353 ∨ p = 11211 := by
  unfold is_udp_amplification_port
  dsimp only [Id.run, pure, Pure.pure]
  simp only [Bool.or_eq_true, beq_iff_eq, or_assoc]

theorem forbidden_proxy_ports_disjoint_udp_amp (p : UInt16) :
    ¬(is_forbidden_proxy_port p = true ∧ is_udp_amplification_port p = true) := by
  rintro ⟨hf, hu⟩
  have hf' := (forbidden_proxy_ports_exact p).mp hf
  rcases hf' with rfl | rfl | rfl | rfl | rfl <;>
    exact absurd hu (by decide)

private theorem bool_forIn_all_zero (xs : List UInt8) :
    (Id.run do
      for b in xs do
        if b != 0 then
          return false
      return true) = true ↔ ∀ b ∈ xs, b = 0 := by
  induction xs with
  | nil => simp [Id.run, List.forIn_nil, bind, pure, Pure.pure]
  | cons x xs ih =>
    by_cases hzero : x = 0
    · have hx : (x != 0) = false := by rw [hzero]; rfl
      have hlhs :
          (Id.run do
            for b in x :: xs do
              if b != 0 then
                return false
            return true) =
          (Id.run do
            for b in xs do
              if b != 0 then
                return false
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

theorem octets_all_zero_iff (slice : Array UInt8) :
    octets_all_zero slice = true ↔ ∀ b ∈ slice, b = 0 := by
  unfold octets_all_zero
  simp only [Id.run]
  rw [← Array.forIn_toList (m := Id)]
  have hiff := bool_forIn_all_zero slice.toList
  change (Id.run do
    for b in slice.toList do
      if b != 0 then
        return false
    return true) = true ↔ _
  rw [hiff]
  constructor
  · intro h b hb; exact h b (by simpa using hb)
  · intro h b hb; exact h b (by simpa using hb)

private theorem u8_cgnat_mask_iff (b : UInt8) :
    ((b &&& 0xC0) == 64) = ((b >= 64) && (b <= 127)) := by
  have hlt : b.toNat < 256 := b.toBitVec.isLt
  have hb : UInt8.ofNat ((b.toNat / 16) * 16 + b.toNat % 16) = b := by
    apply UInt8.eq_of_toBitVec_eq; apply BitVec.eq_of_toNat_eq
    change ((b.toNat / 16) * 16 + b.toNat % 16) % 256 = b.toNat
    rw [show (b.toNat / 16) * 16 + b.toNat % 16 = b.toNat by omega, Nat.mod_eq_of_lt hlt]
  have hall : ∀ hi : Fin 16, ∀ lo : Fin 16,
      let x := UInt8.ofNat (hi.val * 16 + lo.val)
      (((x &&& 0xC0) == 64) == ((x >= 64) && (x <= 127))) = true := by decide
  rw [← hb]
  exact beq_iff_eq.mp (hall ⟨b.toNat / 16, by omega⟩ ⟨b.toNat % 16, by omega⟩)

theorem is_reserved_ipv4_octets_iff (b0 b1 b2 b3 : UInt8) :
    is_reserved_ipv4_octets #[b0, b1, b2, b3] = .ok true ↔
      b0 = 0 ∨ b0 = 10 ∨ b0 = 127 ∨
      (b0 = 100 ∧ 64 ≤ b1 ∧ b1 ≤ 127) ∨
      (b0 = 169 ∧ b1 = 254) ∨
      (b0 = 172 ∧ 16 ≤ b1 ∧ b1 ≤ 31) ∨
      (b0 = 192 ∧ b1 = 168) ∨
      (b0 = 192 ∧ b1 = 0 ∧ (b2 = 0 ∨ b2 = 2)) ∨
      (b0 = 192 ∧ b1 = 88 ∧ b2 = 99) ∨
      (b0 = 198 ∧ (b1 = 18 ∨ b1 = 19)) ∨
      (b0 = 198 ∧ b1 = 51 ∧ b2 = 100) ∨
      (b0 = 203 ∧ b1 = 0 ∧ b2 = 113) ∨
      b0 ≥ 224 := by
  have g0 : Hiss.get #[b0, b1, b2, b3] 0 = .ok b0 := rfl
  have g1 : Hiss.get #[b0, b1, b2, b3] 1 = .ok b1 := rfl
  have g2 : Hiss.get #[b0, b1, b2, b3] 2 = .ok b2 := rfl
  unfold is_reserved_ipv4_octets
  rw [g0, g1, g2]
  simp only [bind, Except.bind, pure, Except.pure, u8_cgnat_mask_iff]
  by_cases c0 : ((b0 == 0) || (b0 == 10)) || (b0 == 127)
  · simp only [c0, ↓reduceIte, true_iff]
    simp only [Bool.or_eq_true, beq_iff_eq] at c0
    rcases c0 with (h | h) | h
    · exact Or.inl h
    · exact Or.inr (Or.inl h)
    · exact Or.inr (Or.inr (Or.inl h))
  · simp only [Bool.eq_false_iff.mpr c0, Bool.false_eq_true, ↓reduceIte]
    by_cases c1 : (b0 == 100) && ((b1 >= 64) && (b1 <= 127))
    · simp only [c1, ↓reduceIte, true_iff]
      simp only [Bool.and_eq_true, beq_iff_eq, decide_eq_true_eq] at c1
      exact Or.inr (Or.inr (Or.inr (Or.inl ⟨c1.1, c1.2.1, c1.2.2⟩)))
    · simp only [Bool.eq_false_iff.mpr c1, Bool.false_eq_true, ↓reduceIte]
      by_cases c2 : (b0 == 169) && (b1 == 254)
      · simp only [c2, ↓reduceIte, true_iff]
        simp only [Bool.and_eq_true, beq_iff_eq] at c2
        exact Or.inr (Or.inr (Or.inr (Or.inr (Or.inl c2))))
      · simp only [Bool.eq_false_iff.mpr c2, Bool.false_eq_true, ↓reduceIte]
        by_cases c3 : ((b0 == 172) && (b1 >= 16)) && (b1 <= 31)
        · simp only [c3, ↓reduceIte, true_iff]
          simp only [Bool.and_eq_true, beq_iff_eq, decide_eq_true_eq] at c3
          exact Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inl ⟨c3.1.1, c3.1.2, c3.2⟩)))))
        · simp only [Bool.eq_false_iff.mpr c3, Bool.false_eq_true, ↓reduceIte]
          by_cases c4 : (b0 == 192) && (b1 == 168)
          · simp only [c4, ↓reduceIte, true_iff]
            simp only [Bool.and_eq_true, beq_iff_eq] at c4
            exact Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inl c4))))))
          · simp only [Bool.eq_false_iff.mpr c4, Bool.false_eq_true, ↓reduceIte]
            by_cases c5 : ((b0 == 192) && (b1 == 0)) && ((b2 == 0) || (b2 == 2))
            · simp only [c5, ↓reduceIte, true_iff]
              simp only [Bool.and_eq_true, Bool.or_eq_true, beq_iff_eq] at c5
              exact Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inl ⟨c5.1.1, c5.1.2, c5.2⟩)))))))
            · simp only [Bool.eq_false_iff.mpr c5, Bool.false_eq_true, ↓reduceIte]
              by_cases c6 : ((b0 == 192) && (b1 == 88)) && (b2 == 99)
              · simp only [c6, ↓reduceIte, true_iff]
                simp only [Bool.and_eq_true, beq_iff_eq] at c6
                exact Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inl ⟨c6.1.1, c6.1.2, c6.2⟩))))))))
              · simp only [Bool.eq_false_iff.mpr c6, Bool.false_eq_true, ↓reduceIte]
                by_cases c7 : (b0 == 198) && ((b1 == 18) || (b1 == 19))
                · simp only [c7, ↓reduceIte, true_iff]
                  simp only [Bool.and_eq_true, Bool.or_eq_true, beq_iff_eq] at c7
                  exact Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inl c7)))))))))
                · simp only [Bool.eq_false_iff.mpr c7, Bool.false_eq_true, ↓reduceIte]
                  by_cases c8 : ((b0 == 198) && (b1 == 51)) && (b2 == 100)
                  · simp only [c8, ↓reduceIte, true_iff]
                    simp only [Bool.and_eq_true, beq_iff_eq] at c8
                    exact Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inl ⟨c8.1.1, c8.1.2, c8.2⟩))))))))))
                  · simp only [Bool.eq_false_iff.mpr c8, Bool.false_eq_true, ↓reduceIte]
                    by_cases c9 : ((b0 == 203) && (b1 == 0)) && (b2 == 113)
                    · simp only [c9, ↓reduceIte, true_iff]
                      simp only [Bool.and_eq_true, beq_iff_eq] at c9
                      exact Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inl ⟨c9.1.1, c9.1.2, c9.2⟩)))))))))))
                    · simp only [Bool.eq_false_iff.mpr c9, Bool.false_eq_true, ↓reduceIte,
                        Except.ok.injEq, decide_eq_true_eq]
                      constructor
                      · intro h224
                        exact Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr h224)))))))))))
                      · intro hor
                        rcases hor with rfl | rfl | rfl | ⟨rfl, h1, h2⟩ | ⟨rfl, rfl⟩ | ⟨rfl, h1, h2⟩ |
                          ⟨rfl, rfl⟩ | ⟨rfl, rfl, h2⟩ | ⟨rfl, rfl, rfl⟩ | ⟨rfl, h1⟩ | ⟨rfl, rfl, rfl⟩ |
                          ⟨rfl, rfl, rfl⟩ | h224
                        · exact absurd (by decide) c0
                        · exact absurd (by decide) c0
                        · exact absurd (by decide) c0
                        · exact absurd (by simp [h1, h2]) c1
                        · exact absurd (by decide) c2
                        · exact absurd (by simp [h1, h2]) c3
                        · exact absurd (by decide) c4
                        · rcases h2 with rfl | rfl <;> exact absurd (by decide) c5
                        · exact absurd (by decide) c6
                        · rcases h1 with rfl | rfl <;> exact absurd (by decide) c7
                        · exact absurd (by decide) c8
                        · exact absurd (by decide) c9
                        · exact h224

theorem is_reserved_ipv4_blocks_cloud_imds :
    is_reserved_ipv4_octets #[169, 254, 169, 254] = .ok true ∧
    is_reserved_ipv4_octets #[100, 100, 100, 200] = .ok true ∧
    is_reserved_ipv4_octets #[169, 254, 170, 2] = .ok true ∧
    is_reserved_ipv4_octets #[127, 0, 0, 1] = .ok true ∧
    is_reserved_ipv4_octets #[0, 0, 0, 0] = .ok true := by
  decide

theorem is_reserved_ipv6_blocks_ula_linklocal_multicast (octs : Array UInt8)
    (hsz : octs.size = 16)
    (h : ((octs[0]'(by omega) &&& 0xFE) = 0xFC) ∨
         (octs[0]'(by omega) = 0xFE ∧ octs[1]'(by omega) ≥ 0x80) ∨
         octs[0]'(by omega) = 0xFF) :
    is_reserved_ipv6_octets octs = .ok true := by
  have h16 : (16 : Int64).toInt = 16 := by decide
  have hget : ∀ (k : Nat) (hk : k < 16), Hiss.get octs (Int64.ofNat k) = .ok (octs[k]'(by omega)) := by
    intro k hk
    have ht := int64_toInt_ofNat_lt (n := k) (by omega)
    rw [Hiss.get_of_bounds octs (Int64.ofNat k) (by omega) (by omega)]
    have hidx : (Int64.ofNat k).toInt.toNat = k := by omega
    simp only [hidx]
  have hnot_mapped : is_ipv4_mapped_v6_octets octs = .ok false := by
    have hb0_ne : octs[0]'(by omega) ≠ 0 := by
      rcases h with hfc | ⟨hfe, _⟩ | hff
      · intro hz; rw [hz] at hfc; exact absurd hfc (by decide)
      · rw [hfe]; decide
      · rw [hff]; decide
    unfold is_ipv4_mapped_v6_octets
    have hg0 : Hiss.get octs 0 = .ok (octs[0]'(by omega)) := hget 0 (by omega)
    rw [show Hiss.rangeCount 0 10 = 10 from by decide]
    simp only [Std.Legacy.Range.forIn_eq_forIn_range', Std.Legacy.Range.size,
      Nat.sub_zero, Nat.add_sub_cancel, Nat.div_one, List.range', List.forIn_cons,
      show (0 : Int64) + Int64.ofNat 0 = 0 from rfl, hg0, bne_iff_ne.mpr hb0_ne,
      ↓reduceIte, bind, Except.bind, pure, Except.pure]
  have hnot_zero8 : octets_all_zero (octs.extract 0 8) = false := by
    have hb0_ne : octs[0]'(by omega) ≠ 0 := by
      rcases h with hfc | ⟨hfe, _⟩ | hff
      · intro hz; rw [hz] at hfc; exact absurd hfc (by decide)
      · rw [hfe]; decide
      · rw [hff]; decide
    cases hz : octets_all_zero (octs.extract 0 8)
    · rfl
    · exfalso
      have hall := (octets_all_zero_iff (octs.extract 0 8)).mp hz
      have hmem : octs[0]'(by omega) ∈ octs.extract 0 8 := by
        have hlt : 0 < (octs.extract 0 8).size := by simp [Array.size_extract, hsz]
        have heq : (octs.extract 0 8)[0]'hlt = octs[0]'(by omega) := by simp [Array.getElem_extract]
        rw [← heq]
        exact Array.getElem_mem hlt
      exact hb0_ne (hall _ hmem)
  have hnot_zero12 : octets_all_zero (octs.extract 0 12) = false := by
    have hb0_ne : octs[0]'(by omega) ≠ 0 := by
      rcases h with hfc | ⟨hfe, _⟩ | hff
      · intro hz; rw [hz] at hfc; exact absurd hfc (by decide)
      · rw [hfe]; decide
      · rw [hff]; decide
    cases hz : octets_all_zero (octs.extract 0 12)
    · rfl
    · exfalso
      have hall := (octets_all_zero_iff (octs.extract 0 12)).mp hz
      have hmem : octs[0]'(by omega) ∈ octs.extract 0 12 := by
        have hlt : 0 < (octs.extract 0 12).size := by simp [Array.size_extract, hsz]
        have heq : (octs.extract 0 12)[0]'hlt = octs[0]'(by omega) := by simp [Array.getElem_extract]
        rw [← heq]
        exact Array.getElem_mem hlt
      exact hb0_ne (hall _ hmem)
  have hsl8 : Hiss.slice octs 0 8 = .ok (octs.extract 0 8) := by
    rw [Hiss.slice_of_bounds octs 0 8 (by decide) (by decide)
      (by rw [show (8 : Int64).toInt.toNat = 8 from rfl]; omega)]
    rfl
  have hsl12 : Hiss.slice octs 0 12 = .ok (octs.extract 0 12) := by
    rw [Hiss.slice_of_bounds octs 0 12 (by decide) (by decide)
      (by rw [show (12 : Int64).toInt.toNat = 12 from rfl]; omega)]
    rfl
  have hg0 : Hiss.get octs 0 = .ok (octs[0]'(by omega)) := hget 0 (by omega)
  have hg1 : Hiss.get octs 1 = .ok (octs[1]'(by omega)) := hget 1 (by omega)
  unfold is_reserved_ipv6_octets
  rw [hnot_mapped]
  simp only [bind, Except.bind, pure, Except.pure, Bool.false_eq_true, ↓reduceIte,
    hsl8, hnot_zero8, hsl12, hnot_zero12, hg0, hg1]
  have hcond :
      ((((octs[0]'(by omega) &&& 0xFE) == 0xFC) ||
        ((octs[0]'(by omega) == 0xFE) && (octs[1]'(by omega) >= 0x80))) ||
        (octs[0]'(by omega) == 0xFF)) = true := by
    simp only [Bool.or_eq_true, Bool.and_eq_true, beq_iff_eq, decide_eq_true_eq]
    rcases h with h1 | h2 | h3
    · exact Or.inl (Or.inl h1)
    · exact Or.inl (Or.inr h2)
    · exact Or.inr h3
  simp only [hcond, ↓reduceIte]

end WingProofs.SecuritySsrfProps
