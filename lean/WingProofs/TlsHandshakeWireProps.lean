-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

-- Formal proofs over `WingProofs.Gen.TlsHandshakeWire`
-- (generated from tls/handshake_wire_internal.goose). RFC 8446 §4.1.4 & §4.2.10.
-- Pure kernel proofs (zero bv_decide / native axioms).
import WingProofs.Gen.TlsHandshakeWire

namespace WingProofs.TlsHandshakeWireProps

open Hiss
open WingProofs.Gen.TlsHandshakeWire

#guard validate_hrr_count 0 == true
#guard validate_hrr_count 1 == false
#guard validate_hrr_cipher_suite 0x1301 0x1301 == true
#guard validate_hrr_cipher_suite 0 0 == false
#guard validate_hrr_cipher_suite 0x1301 0x1302 == false
#guard validate_server_early_data_cipher 0x1301 0x1301 == true
#guard validate_server_early_data_cipher 0 0 == false

-- RFC 8446 §4.1.4: Client MUST reject a second HelloRetryRequest on the same handshake.
theorem validate_hrr_count_iff (n : UInt8) :
    validate_hrr_count n = true ↔ n = 0 := by
  unfold validate_hrr_count
  dsimp only [Id.run, pure, Pure.pure]
  exact beq_iff_eq

-- RFC 8446 §4.1.4: ServerHello after HRR MUST select the exact nonzero HRR cipher suite.
theorem validate_hrr_cipher_suite_iff (hrr sh : UInt16) :
    validate_hrr_cipher_suite hrr sh = true ↔ hrr ≠ 0 ∧ hrr = sh := by
  unfold validate_hrr_cipher_suite
  dsimp only [Id.run, pure, Pure.pure]
  simp only [Bool.and_eq_true, bne_iff_ne, beq_iff_eq]

theorem validate_hrr_cipher_suite_rejects_zero (sh : UInt16) :
    validate_hrr_cipher_suite 0 sh = false ∧ validate_hrr_cipher_suite sh 0 = false := by
  unfold validate_hrr_cipher_suite
  dsimp only [Id.run, pure, Pure.pure]
  by_cases h : sh = 0 <;> simp [h]

-- RFC 8446 §4.2.10: 0-RTT early data MUST use a nonzero cipher matching the negotiated PSK cipher.
theorem validate_server_early_data_cipher_iff (psk neg : UInt16) :
    validate_server_early_data_cipher psk neg = true ↔ psk ≠ 0 ∧ psk = neg := by
  unfold validate_server_early_data_cipher
  dsimp only [Id.run, pure, Pure.pure]
  simp only [Bool.and_eq_true, bne_iff_ne, beq_iff_eq]
  constructor
  · rintro ⟨⟨hp, _⟩, heq⟩; exact ⟨hp, heq⟩
  · rintro ⟨hp, rfl⟩; exact ⟨⟨hp, hp⟩, rfl⟩

theorem validate_server_early_data_cipher_symm (a b : UInt16) :
    validate_server_early_data_cipher a b = validate_server_early_data_cipher b a := by
  unfold validate_server_early_data_cipher
  dsimp only [Id.run, pure, Pure.pure]
  by_cases hab : a = b
  · subst hab; rfl
  · simp [beq_false_of_ne hab, beq_false_of_ne (Ne.symm hab)]

end WingProofs.TlsHandshakeWireProps
