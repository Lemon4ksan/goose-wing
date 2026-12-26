-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

-- Pure-kernel formal proofs over `WingProofs.Gen.H2HpackInternal`
-- (translated from goose-wing/http2/hpack_internal.goose, RFC 9113 §8.2/§8.3).
import Hiss
import WingProofs.Gen.H2HpackInternal

namespace WingProofs.H2HpackInternalProps

open Hiss
open WingProofs.Gen.H2HpackInternal

theorem validate_h2_field_name_rejects_empty_and_bare_colon :
    validate_h2_field_name #[] = .ok false ∧
    validate_h2_field_name #[58] = .ok false := by
  decide

set_option maxRecDepth 2000 in
theorem validate_h2_field_name_vectors :
    validate_h2_field_name ":method".toUTF8.data = .ok true ∧
    validate_h2_field_name "content-type".toUTF8.data = .ok true ∧
    validate_h2_field_name "Content-Type".toUTF8.data = .ok false ∧
    validate_h2_field_name ":METHOD".toUTF8.data = .ok false ∧
    validate_h2_field_name "bad name".toUTF8.data = .ok false := by
  decide

theorem is_forbidden_authority_byte_rejects_ctl_del_and_delims (b : UInt8)
    (h : b ≤ 0x20 ∨ b ≥ 0x7F ∨ b = 47 ∨ b = 63 ∨ b = 35 ∨ b = 64 ∨ b = 44 ∨ b = 92) :
    is_forbidden_authority_byte b = true := by
  unfold is_forbidden_authority_byte
  simp only [Id.run, pure, Pure.pure]
  rcases h with h1 | h2 | rfl | rfl | rfl | rfl | rfl | rfl <;> simp [*]

theorem is_forbidden_path_byte_rejects_ctl_del_and_fragment (b : UInt8)
    (h : b ≤ 0x20 ∨ b ≥ 0x7F ∨ b = 35 ∨ b = 60 ∨ b = 62 ∨ b = 34 ∨ b = 92) :
    is_forbidden_path_byte b = true := by
  unfold is_forbidden_path_byte
  simp only [Id.run, pure, Pure.pure]
  rcases h with h1 | h2 | rfl | rfl | rfl | rfl | rfl <;> simp [*]

theorem validate_h2_te_header_iff (pseudo : PseudoHeaders) (val : Array UInt8) :
    validate_h2_te_header pseudo val = H2_ERR_NO_ERROR ↔
      pseudo.has_status = false ∧ val = "trailers".toUTF8.data := by
  unfold validate_h2_te_header H2_ERR_NO_ERROR H2_ERR_PROTOCOL_ERROR
  have htr : (#[116, 114, 97, 105, 108, 101, 114, 115] : Array UInt8) = "trailers".toUTF8.data := by decide
  rw [htr]
  simp only [Id.run, pure, Pure.pure]
  cases hs : pseudo.has_status
  · by_cases hv : val = "trailers".toUTF8.data
    · subst hv; simp
    · have hbne : (val != "trailers".toUTF8.data) = true := bne_iff_ne.mpr hv
      simp
  · simp

theorem validate_pseudo_status_code_rejects_101 (pseudo : PseudoHeaders) :
    validate_pseudo_status_code pseudo "101".toUTF8.data = .ok (0, H2_ERR_PROTOCOL_ERROR) := by
  unfold validate_pseudo_status_code
  have hp : parse_i32_dec "101".toUTF8.data = .ok (101, true) := by decide
  have hcond : ((((((Hiss.len "101".toUTF8.data) == 3) && true) && ((101 : Int32) >= 100)) &&
      ((101 : Int32) <= 599)) && ((101 : Int32) != 101)) = false := by decide
  rw [hp]
  simp only [bind_ok, hcond, Bool.not_false, ite_true]
  rfl

theorem validate_pseudo_status_code_rejects_request_pseudos (pseudo : PseudoHeaders) (val : Array UInt8)
    (hreq : pseudo.has_method = true ∨ pseudo.has_scheme = true ∨ pseudo.has_path = true ∨
            pseudo.has_protocol = true ∨ pseudo.has_authority = true)
    (sc : Int32) (err : UInt32)
    (hok : validate_pseudo_status_code pseudo val = .ok (sc, err)) :
    err = H2_ERR_PROTOCOL_ERROR := by
  unfold validate_pseudo_status_code at hok
  cases hp : parse_i32_dec val with
  | error e => simp [hp] at hok
  | ok r =>
    rcases r with ⟨v, okv⟩
    simp only [hp, bind_ok] at hok
    by_cases h1 : (((((Hiss.len val == 3) && okv) && (v >= 100)) && (v <= 599)) && (v != 101))
    · have hbad : (((((!pseudo.has_method) && (!pseudo.has_scheme)) && (!pseudo.has_path)) &&
          (!pseudo.has_protocol)) && (!pseudo.has_authority)) = false := by
        rcases hreq with h | h | h | h | h <;> simp [h]
      simp only [h1, Bool.not_true, Bool.false_eq_true, ite_false, hbad, Bool.not_false, ite_true,
        pure, Except.pure, Except.ok.injEq, Prod.mk.injEq] at hok
      exact hok.2.symm
    · have h1f : (((((Hiss.len val == 3) && okv) && (v >= 100)) && (v <= 599)) && (v != 101)) = false := by
        cases hc : (((((Hiss.len val == 3) && okv) && (v >= 100)) && (v <= 599)) && (v != 101)) <;> simp_all
      simp only [h1f, Bool.not_false, ite_true, pure, Except.pure, Except.ok.injEq, Prod.mk.injEq] at hok
      exact hok.2.symm

theorem is_valid_connect_port_vectors :
    is_valid_connect_port "443".toUTF8.data = true ∧
    is_valid_connect_port "1".toUTF8.data = true ∧
    is_valid_connect_port "65535".toUTF8.data = true ∧
    is_valid_connect_port "0".toUTF8.data = false ∧
    is_valid_connect_port "65536".toUTF8.data = false ∧
    is_valid_connect_port "".toUTF8.data = false ∧
    is_valid_connect_port "00443".toUTF8.data = true ∧
    is_valid_connect_port "000443".toUTF8.data = false := by
  decide

theorem is_valid_connect_port_len_bounds (s : Array UInt8) (hsz : s.size < 2 ^ 63)
    (hbad : s.size = 0 ∨ 5 < s.size) :
    is_valid_connect_port s = false := by
  unfold is_valid_connect_port
  have hlen := int64_len_toInt s hsz
  have hcond : ((Hiss.len s >= 1) && (Hiss.len s <= 5)) = false := by
    rcases hbad with h0 | h5
    · have hng : ¬(Hiss.len s ≥ 1) := fun h => by
        have := Int64.le_iff_toInt_le.mp h
        have h1 : (1 : Int64).toInt = 1 := rfl; omega
      simp [hng]
    · have hnl : ¬(Hiss.len s ≤ 5) := fun h => by
        have := Int64.le_iff_toInt_le.mp h
        have h5v : (5 : Int64).toInt = 5 := rfl; omega
      simp [hnl]
  simp [Id.run, pure, Pure.pure, hcond]

end WingProofs.H2HpackInternalProps
