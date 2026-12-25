-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

-- Formal proofs over `WingProofs.Gen.AuthJwe` (generated from auth/jwe.goose).
-- Pure kernel proofs (zero bv_decide / native axioms).
import WingProofs.Gen.AuthJwe

namespace WingProofs.AuthJweProps

open Hiss
open WingProofs.Gen.AuthJwe

#guard jwe_enc_key_len #[65, 49, 50, 56, 71, 67, 77] == 16
#guard jwe_enc_key_len #[65, 50, 53, 54, 71, 67, 77] == 32
#guard jwe_enc_key_len #[] == 0

theorem jwe_enc_key_len_valid_values (enc : Array UInt8) :
    jwe_enc_key_len enc = 0 ∨ jwe_enc_key_len enc = 16 ∨ jwe_enc_key_len enc = 32 := by
  unfold jwe_enc_key_len
  dsimp only [Id.run, pure, Pure.pure]
  by_cases h1 : enc = #[65, 49, 50, 56, 71, 67, 77]
  · simp [h1]
  · by_cases h2 : enc = #[65, 50, 53, 54, 71, 67, 77]
    · simp [h2]
    · simp [h1, h2]

theorem jwe_enc_key_len_nonzero_iff (enc : Array UInt8) :
    jwe_enc_key_len enc ≠ 0 ↔
      enc = #[65, 49, 50, 56, 71, 67, 77] ∨ enc = #[65, 50, 53, 54, 71, 67, 77] := by
  unfold jwe_enc_key_len
  dsimp only [Id.run, pure, Pure.pure]
  by_cases h1 : enc = #[65, 49, 50, 56, 71, 67, 77]
  · simp [h1]
  · by_cases h2 : enc = #[65, 50, 53, 54, 71, 67, 77]
    · simp [h2]
    · simp [h1, h2]

end WingProofs.AuthJweProps
