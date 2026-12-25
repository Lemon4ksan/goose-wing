-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

-- Formal proofs over `WingProofs.Gen.FpProfile` (generated from fingerprint/profile.goose).
-- Covers RFC 8701 GREASE generation and TLS cipher suite allowlist disjointness.
-- Pure kernel proofs (zero bv_decide / native axioms).
import WingProofs.Gen.FpProfile
import WingProofs.Gen.RfcTls

namespace WingProofs.FpProfileProps

open Hiss
open WingProofs.Gen.FpProfile

#guard grease_u16_from_nibble 0 == 0x0A0A
#guard grease_u16_from_nibble 15 == 0xFAFA
#guard is_allowed_tls_cipher 0x1301 == true
#guard is_allowed_tls_cipher 0x0A0A == false

theorem grease_u16_from_nibble_mod16 (idx : UInt64) :
    grease_u16_from_nibble idx = grease_u16_from_nibble (idx &&& 0x0F) := by
  unfold grease_u16_from_nibble
  dsimp only [Id.run, pure, Pure.pure]
  have hidem : (idx &&& 0x0F) &&& 0x0F = idx &&& 0x0F := by
    apply UInt64.eq_of_toBitVec_eq; apply BitVec.eq_of_getLsbD_eq; intro i _
    simp only [UInt64.toBitVec_and, BitVec.getLsbD_and]
    cases (0x0F : UInt64).toBitVec.getLsbD i <;> simp
  rw [hidem]

private theorem u64_mask15_cases (idx : UInt64) :
    ∃ k : Fin 16, (idx &&& 0x0F) = UInt64.ofNat k.val := by
  have hm : (idx &&& 0x0F).toNat = idx.toNat % 16 := by
    rw [UInt64.toNat_and, show (0x0F : UInt64).toNat = 2 ^ 4 - 1 from rfl,
      Nat.and_two_pow_sub_one_eq_mod idx.toNat 4]
  refine ⟨⟨idx.toNat % 16, Nat.mod_lt _ (by decide)⟩, ?_⟩
  apply UInt64.eq_of_toBitVec_eq; apply BitVec.eq_of_toNat_eq
  change (idx &&& 0x0F).toNat = (UInt64.ofNat (idx.toNat % 16)).toNat
  rw [hm, UInt64.toNat_ofNat']
  exact (Nat.mod_eq_of_lt (by change idx.toNat % 16 < 2 ^ 64; omega)).symm

-- Every output of `grease_u16_from_nibble` satisfies RFC 8701 `is_grease_u16` and is never an allowed cipher.
theorem grease_u16_from_nibble_is_grease (idx : UInt64) :
    WingProofs.Gen.RfcTls.is_grease_u16 (grease_u16_from_nibble idx) = true := by
  rw [grease_u16_from_nibble_mod16]
  obtain ⟨k, hk⟩ := u64_mask15_cases idx
  rw [hk]
  have hall : ∀ n : Fin 16, WingProofs.Gen.RfcTls.is_grease_u16 (grease_u16_from_nibble (UInt64.ofNat n.val)) = true := by
    decide
  exact hall k

theorem grease_u16_never_allowed_cipher (idx : UInt64) :
    is_allowed_tls_cipher (grease_u16_from_nibble idx) = false := by
  rw [grease_u16_from_nibble_mod16]
  obtain ⟨k, hk⟩ := u64_mask15_cases idx
  rw [hk]
  have hall : ∀ n : Fin 16, is_allowed_tls_cipher (grease_u16_from_nibble (UInt64.ofNat n.val)) = false := by
    decide
  exact hall k

theorem is_allowed_tls_cipher_includes_tls13 (c : UInt16)
    (h : c = 0x1301 ∨ c = 0x1302 ∨ c = 0x1303 ∨ c = 0x1304) :
    is_allowed_tls_cipher c = true := by
  rcases h with rfl | rfl | rfl | rfl <;> decide

theorem is_allowed_tls_cipher_rejects_weak_and_null :
    is_allowed_tls_cipher 0x0000 = false ∧
    is_allowed_tls_cipher 0x002F = false ∧
    is_allowed_tls_cipher 0x0035 = false ∧
    is_allowed_tls_cipher 0x000A = false ∧
    is_allowed_tls_cipher 0x0004 = false := by
  decide

end WingProofs.FpProfileProps
