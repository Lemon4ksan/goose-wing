-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

import WingProofs.Gen.AuthInternal

/-!
Pure-kernel formal proofs for `auth/internal.goose` (`WingProofs.Gen.AuthInternal`).

Proves RFC 7518 / RFC 7616 authentication leaf invariants:
- `jwt_alg_to_string` is injective across all 15 `JwtAlg` variants.
- `hmac_min_key_len` enforces RFC 7518 §3.2 minimum HMAC key sizes (`HS256 ↦ 32`, `HS384 ↦ 48`,
  `HS512 ↦ 64`, all non-HMAC variants `↦ 0`).
- `is_valid_quoted_digest_byte` rejects all C0 control characters (`0x00..0x1F`) and DEL (`0x7F`).
- `is_digest_token_delim` exact delimiter set `{' ', '\t', ',', '\r', '\n'}`.
- `has_nonzero_byte_32` returns `false` iff every byte in the slice is `0`.
-/

namespace WingProofs.AuthInternalProps

open Hiss
open WingProofs.Gen.AuthInternal

private theorem u8_forall_fin (p : UInt8 → Bool)
    (h : ∀ hi : Fin 16, ∀ lo : Fin 16, p (UInt8.ofNat (hi.val * 16 + lo.val)) = true)
    (b : UInt8) : p b = true := by
  have hlt : b.toNat < 256 := b.toBitVec.isLt
  have hb : UInt8.ofNat ((b.toNat / 16) * 16 + b.toNat % 16) = b := by
    apply UInt8.eq_of_toBitVec_eq; apply BitVec.eq_of_toNat_eq
    change ((b.toNat / 16) * 16 + b.toNat % 16) % 256 = b.toNat
    rw [show (b.toNat / 16) * 16 + b.toNat % 16 = b.toNat by omega, Nat.mod_eq_of_lt hlt]
  rw [← hb]; exact h ⟨b.toNat / 16, by omega⟩ ⟨b.toNat % 16, by omega⟩

-- `jwt_alg_to_string` is injective across all 15 `JwtAlg` variants.
theorem jwt_alg_to_string_injective (a1 a2 : JwtAlg)
    (h : jwt_alg_to_string a1 = jwt_alg_to_string a2) : a1 = a2 := by
  cases a1 <;> cases a2 <;> first | rfl | exact absurd h (by decide)

-- Exact RFC 7518 §3.2 HMAC minimum key-length table.
theorem hmac_min_key_len_exact (alg : JwtAlg) :
    (alg = .HS256 → hmac_min_key_len alg = 32) ∧
    (alg = .HS384 → hmac_min_key_len alg = 48) ∧
    (alg = .HS512 → hmac_min_key_len alg = 64) ∧
    (alg ≠ .HS256 ∧ alg ≠ .HS384 ∧ alg ≠ .HS512 → hmac_min_key_len alg = 0) := by
  cases alg <;> refine ⟨fun h => ?_, fun h => ?_, fun h => ?_, fun h => ?_⟩ <;>
    first | rfl | exact nomatch h | exact absurd rfl h.1 | exact absurd rfl h.2.1 | exact absurd rfl h.2.2

-- `hmac_min_key_len alg > 0` iff `alg` is an HMAC-SHA2 family algorithm (`HS256`, `HS384`, `HS512`).
theorem hmac_min_key_len_pos_iff (alg : JwtAlg) :
    hmac_min_key_len alg > 0 ↔ alg = .HS256 ∨ alg = .HS384 ∨ alg = .HS512 := by
  cases alg <;> decide

-- `is_valid_quoted_digest_byte` accepts printable ASCII (`0x20..0x7E`) and obs-text (`0x80..0xFF`),
-- rejecting all C0 control characters (`0x00..0x1F`) and DEL (`0x7F`).
theorem is_valid_quoted_digest_byte_iff (b : UInt8) :
    is_valid_quoted_digest_byte b = true ↔ (0x20 ≤ b.toNat ∧ b.toNat ≤ 0x7E) ∨ 0x80 ≤ b.toNat := by
  have h := u8_forall_fin (fun x =>
    is_valid_quoted_digest_byte x == (((0x20 ≤ x.toNat) && (x.toNat ≤ 0x7E)) || (0x80 ≤ x.toNat)))
    (by decide) b
  rw [beq_iff_eq.mp h]
  simp [Bool.or_eq_true, Bool.and_eq_true]

-- `is_digest_token_delim` matches strictly `{' ', '\t', ',', '\r', '\n'}`.
theorem is_digest_token_delim_iff (b : UInt8) :
    is_digest_token_delim b = true ↔ b = 32 ∨ b = 9 ∨ b = 44 ∨ b = 13 ∨ b = 10 := by
  have h := u8_forall_fin (fun x =>
    is_digest_token_delim x == ((x == 32) || (x == 9) || (x == 44) || (x == 13) || (x == 10)))
    (by decide) b
  rw [beq_iff_eq.mp h]
  simp [Bool.or_eq_true, beq_iff_eq, or_assoc]

private theorem or_zero_iff (a b : UInt8) : (a ||| b) = 0 ↔ a = 0 ∧ b = 0 := by
  constructor
  · intro h
    have h0 : ∀ i : Nat, (a.toBitVec.getLsbD i || b.toBitVec.getLsbD i) = false := by
      intro i
      have hi := congrArg (fun x => x.toBitVec.getLsbD i) h
      rw [UInt8.toBitVec_or, BitVec.getLsbD_or, show (0 : UInt8).toBitVec = 0#8 from rfl,
        BitVec.getLsbD_zero] at hi
      exact hi
    constructor
    · apply UInt8.eq_of_toBitVec_eq; apply BitVec.eq_of_getLsbD_eq; intro i _
      have hi := Bool.or_eq_false_iff.mp (h0 i)
      rw [show (0 : UInt8).toBitVec = 0#8 from rfl, BitVec.getLsbD_zero]; exact hi.1
    · apply UInt8.eq_of_toBitVec_eq; apply BitVec.eq_of_getLsbD_eq; intro i _
      have hi := Bool.or_eq_false_iff.mp (h0 i)
      rw [show (0 : UInt8).toBitVec = 0#8 from rfl, BitVec.getLsbD_zero]; exact hi.2
  · rintro ⟨rfl, rfl⟩; rfl

private theorem fold_or_eq_zero_iff (l : List UInt8) (acc : UInt8) :
    (forIn (m := Id) l acc (fun b __s => pure (ForInStep.yield (__s ||| b)))).run = 0 ↔
      acc = 0 ∧ ∀ b ∈ l, b = 0 := by
  induction l generalizing acc with
  | nil => simp [Id.run, List.forIn_nil, pure, Pure.pure]
  | cons x xs ih =>
    have hlhs : (forIn (m := Id) (x :: xs) acc (fun b __s => pure (ForInStep.yield (__s ||| b)))).run =
        (forIn (m := Id) xs (acc ||| x) (fun b __s => pure (ForInStep.yield (__s ||| b)))).run := by
      simp only [Id.run, List.forIn_cons, bind, pure, Pure.pure]
    rw [hlhs, ih (acc ||| x), or_zero_iff]
    constructor
    · rintro ⟨⟨ha, hx⟩, hxs⟩
      refine ⟨ha, fun b hb => ?_⟩
      rcases List.mem_cons.mp hb with rfl | hmem
      · exact hx
      · exact hxs b hmem
    · rintro ⟨ha, hall⟩
      exact ⟨⟨ha, hall x (List.mem_cons_self ..)⟩, fun b hb => hall b (List.mem_cons_of_mem x hb)⟩

-- `has_nonzero_byte_32` returns `false` iff every byte in `buf` is `0`
-- (equivalently `true` iff at least one byte is non-zero).
theorem has_nonzero_byte_32_iff (buf : Array UInt8) :
    has_nonzero_byte_32 buf = false ↔ ∀ b ∈ buf.toList, b = 0 := by
  unfold has_nonzero_byte_32
  simp only [← Array.forIn_toList (m := Id), Id.run, bind, pure, Pure.pure]
  have h := fold_or_eq_zero_iff buf.toList 0
  change ((forIn (m := Id) buf.toList 0 fun b __s => pure (ForInStep.yield (__s ||| b))).run != 0) = false ↔ _
  constructor
  · intro hf
    have h0 : (forIn (m := Id) buf.toList 0 fun b __s => pure (ForInStep.yield (__s ||| b))).run = 0 := by
      cases hne : ((forIn (m := Id) buf.toList 0 fun b __s => pure (ForInStep.yield (__s ||| b))).run == 0)
      · exfalso; rw [bne, hne] at hf; exact Bool.noConfusion hf
      · exact beq_iff_eq.mp hne
    exact (h.mp h0).2
  · intro hall
    have h0 := h.mpr ⟨rfl, hall⟩
    rw [h0]; rfl

#guard jwt_alg_to_string .HS256 == "HS256".toUTF8.data
#guard jwt_alg_to_string .EdDSA == "EdDSA".toUTF8.data
#guard hmac_min_key_len .HS256 == 32
#guard hmac_min_key_len .HS384 == 48
#guard hmac_min_key_len .HS512 == 64
#guard hmac_min_key_len .RS256 == 0
#guard has_nonzero_byte_32 (Array.replicate 32 0) == false
#guard has_nonzero_byte_32 (#[0, 0, 1, 0]) == true

end WingProofs.AuthInternalProps
