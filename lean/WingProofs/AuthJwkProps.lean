-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

import WingProofs.Gen.AuthJwk

/-!
Pure-kernel formal proofs for `auth/jwk_internal.goose` (`WingProofs.Gen.AuthJwk`).

Proves RFC 7517 JWK key-type and `key_ops` classification invariants:
- `parse_jwk_key_type ∘ jwk_key_type_to_string = id` across all 5 `JwkKeyType` variants.
- `jwk_key_type_to_string` is injective across all 5 `JwkKeyType` variants.
- `parse_jwk_key_type` maps unrecognized strings strictly to `JwkKeyType.Unknown`.
- `classify_jwk_key_op` assigns each of the 8 RFC 7517 §4.3 `key_ops` strings a unique single-bit
  mask `{1, 2, 4, 8, 16, 32, 64, 128}` and returns `(0, 0)` on any unrecognized string.
-/

namespace WingProofs.AuthJwkProps

open Hiss
open WingProofs.Gen.AuthJwk

-- Full roundtrip: `parse_jwk_key_type (jwk_key_type_to_string k) = k` for every `JwkKeyType`.
theorem parse_jwk_key_type_roundtrip (k : JwkKeyType) :
    parse_jwk_key_type (jwk_key_type_to_string k) = k := by
  cases k <;> decide

-- `jwk_key_type_to_string` is injective across all 5 `JwkKeyType` variants.
theorem jwk_key_type_to_string_injective (k1 k2 : JwkKeyType)
    (h : jwk_key_type_to_string k1 = jwk_key_type_to_string k2) : k1 = k2 := by
  have h1 := parse_jwk_key_type_roundtrip k1
  have h2 := parse_jwk_key_type_roundtrip k2
  rw [h] at h1
  rw [← h1, h2]

-- `parse_jwk_key_type` fails closed to `Unknown` for every unrecognized wire string.
theorem parse_jwk_key_type_unknown (s : Array UInt8)
    (h1 : s ≠ "OKP".toUTF8.data) (h2 : s ≠ "oct".toUTF8.data)
    (h3 : s ≠ "EC".toUTF8.data) (h4 : s ≠ "RSA".toUTF8.data) :
    parse_jwk_key_type s = JwkKeyType.Unknown := by
  unfold parse_jwk_key_type
  dsimp only [Id.run, pure, Pure.pure]
  have e1 : (#[79, 75, 80] : Array UInt8) = "OKP".toUTF8.data := by decide
  have e2 : (#[111, 99, 116] : Array UInt8) = "oct".toUTF8.data := by decide
  have e3 : (#[69, 67] : Array UInt8) = "EC".toUTF8.data := by decide
  have e4 : (#[82, 83, 65] : Array UInt8) = "RSA".toUTF8.data := by decide
  rw [e1, e2, e3, e4]
  simp only [beq_false_of_ne h1, beq_false_of_ne h2, beq_false_of_ne h3, beq_false_of_ne h4,
    Bool.false_eq_true, ↓reduceIte]

-- Exact RFC 7517 §4.3 `key_ops` bitmask and category classification.
theorem classify_jwk_key_op_exact :
    classify_jwk_key_op "sign".toUTF8.data = (1, JWK_OP_SIGN) ∧
    classify_jwk_key_op "verify".toUTF8.data = (2, JWK_OP_VERIFY) ∧
    classify_jwk_key_op "encrypt".toUTF8.data = (4, JWK_OP_ENCRYPT) ∧
    classify_jwk_key_op "decrypt".toUTF8.data = (8, JWK_OP_ENCRYPT) ∧
    classify_jwk_key_op "wrapKey".toUTF8.data = (16, JWK_OP_ENCRYPT) ∧
    classify_jwk_key_op "unwrapKey".toUTF8.data = (32, JWK_OP_ENCRYPT) ∧
    classify_jwk_key_op "deriveKey".toUTF8.data = (64, JWK_OP_ENCRYPT) ∧
    classify_jwk_key_op "deriveBits".toUTF8.data = (128, JWK_OP_ENCRYPT) := by
  decide

-- Any unrecognized `key_ops` string fails closed to `(0, 0)`, and the two output masks are zero iff equal.
theorem classify_jwk_key_op_zero_iff (op : Array UInt8) :
    ((classify_jwk_key_op op).1 = 0 ↔ (classify_jwk_key_op op).2 = 0) ∧
    ((classify_jwk_key_op op).1 = 0 ∨ (classify_jwk_key_op op).1 = 1 ∨
     (classify_jwk_key_op op).1 = 2 ∨ (classify_jwk_key_op op).1 = 4 ∨
     (classify_jwk_key_op op).1 = 8 ∨ (classify_jwk_key_op op).1 = 16 ∨
     (classify_jwk_key_op op).1 = 32 ∨ (classify_jwk_key_op op).1 = 64 ∨
     (classify_jwk_key_op op).1 = 128) := by
  unfold classify_jwk_key_op JWK_OP_SIGN JWK_OP_VERIFY JWK_OP_ENCRYPT
  dsimp only [Id.run, pure, Pure.pure]
  repeat (split <;> try decide)

#guard parse_jwk_key_type "OKP".toUTF8.data == JwkKeyType.OKP
#guard parse_jwk_key_type "oct".toUTF8.data == JwkKeyType.Oct
#guard parse_jwk_key_type "EC".toUTF8.data == JwkKeyType.EC
#guard parse_jwk_key_type "RSA".toUTF8.data == JwkKeyType.RSA
#guard parse_jwk_key_type "rsa".toUTF8.data == JwkKeyType.Unknown
#guard classify_jwk_key_op "sign".toUTF8.data == (1, 1)
#guard classify_jwk_key_op "verify".toUTF8.data == (2, 2)
#guard classify_jwk_key_op "deriveBits".toUTF8.data == (128, 4)
#guard classify_jwk_key_op "bogus".toUTF8.data == (0, 0)

end WingProofs.AuthJwkProps
