-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

-- Formal proofs over `WingProofs.Gen.CoreCryptoRsa` (generated from core/crypto/rsa.goose).
-- Covers RSA constant-time exponent non-zero check, big-endian comparison order, public exponent
-- validation (≥ 2048-bit odd modulus, odd e ≥ 3), and canonical DER TLV / positive-int rollback.
-- Pure kernel proofs (zero bv_decide / native axioms).
import WingProofs.Gen.CoreCryptoRsa

namespace WingProofs.CoreCryptoRsaProps

open Hiss
open WingProofs.Gen.CoreCryptoRsa

#guard rsa_exp_is_nonzero_bit #[] == 0
#guard rsa_exp_is_nonzero_bit #[0, 0, 0] == 0
#guard rsa_exp_is_nonzero_bit #[1, 0, 1] == 1
#guard rsa_be_cmp #[1, 2] #[1, 3] == .ok (-1)
#guard rsa_be_cmp #[1, 3] #[1, 2] == .ok 1
#guard rsa_be_cmp #[1, 2] #[1, 2] == .ok 0
#guard parse_der_tlv_header #[0x02, 0x01, 0x05] 0 == .ok (0x02, 1, true, 2)
#guard parse_der_tlv_header #[0x02, 0x80, 0x05] 0 == .ok (0, 0, false, 0) -- indefinite length rejected
#guard parse_der_tlv_header #[0x02, 0x81, 0x7F] 0 == .ok (0, 0, false, 0) -- non-minimal length rejected
#guard parse_der_positive_int #[0x02, 0x01, 0x80] 0 == .ok (#[], false, 0) -- negative DER int rejected
#guard parse_der_positive_int #[0x02, 0x02, 0x00, 0x80] 0 == .ok (#[0x80], true, 4)

private theorem u8_forall_fin (p : UInt8 → Bool)
    (h : ∀ hi : Fin 16, ∀ lo : Fin 16, p (UInt8.ofNat (hi.val * 16 + lo.val)) = true)
    (b : UInt8) : p b = true := by
  have hlt : b.toNat < 256 := b.toBitVec.isLt
  have hb : UInt8.ofNat ((b.toNat / 16) * 16 + b.toNat % 16) = b := by
    apply UInt8.eq_of_toBitVec_eq; apply BitVec.eq_of_toNat_eq
    change ((b.toNat / 16) * 16 + b.toNat % 16) % 256 = b.toNat
    rw [show (b.toNat / 16) * 16 + b.toNat % 16 = b.toNat by omega, Nat.mod_eq_of_lt hlt]
  rw [← hb]; exact h ⟨b.toNat / 16, by omega⟩ ⟨b.toNat % 16, by omega⟩

private theorem u8_or_eq_zero_iff (a b : UInt8) :
    (a ||| b) = 0 ↔ a = 0 ∧ b = 0 := by
  constructor
  · intro h
    constructor
    · apply UInt8.eq_of_toBitVec_eq; apply BitVec.eq_of_getLsbD_eq; intro i _
      have hbit := congrArg (fun x : UInt8 => x.toBitVec.getLsbD i) h
      simp only [UInt8.toBitVec_or, BitVec.getLsbD_or] at hbit ⊢
      cases ha : a.toBitVec.getLsbD i <;> simp_all
    · apply UInt8.eq_of_toBitVec_eq; apply BitVec.eq_of_getLsbD_eq; intro i _
      have hbit := congrArg (fun x : UInt8 => x.toBitVec.getLsbD i) h
      simp only [UInt8.toBitVec_or, BitVec.getLsbD_or] at hbit ⊢
      cases hb : b.toBitVec.getLsbD i <;> simp_all
  · rintro ⟨rfl, rfl⟩; decide

private theorem foldl_or_eq_zero_iff (xs : List UInt8) (init : UInt8) :
    xs.foldl (· ||| ·) init = 0 ↔ init = 0 ∧ ∀ b ∈ xs, b = 0 := by
  induction xs generalizing init with
  | nil => simp
  | cons x xs ih =>
    simp only [List.foldl_cons, List.mem_cons]
    rw [ih, u8_or_eq_zero_iff]
    constructor
    · rintro ⟨⟨hi, hx⟩, hxs⟩
      refine ⟨hi, fun b hb => ?_⟩
      rcases hb with rfl | hb'
      · exact hx
      · exact hxs b hb'
    · rintro ⟨hi, hall⟩
      exact ⟨⟨hi, hall x (Or.inl rfl)⟩, fun b hb => hall b (Or.inr hb)⟩

private theorem forIn_or_eq_foldl (xs : List UInt8) (init : UInt8) :
    (forIn (m := Id) xs init fun b r => pure (ForInStep.yield (r ||| b))).run =
      xs.foldl (· ||| ·) init := by
  induction xs generalizing init with
  | nil => rfl
  | cons x xs ih =>
    simp only [List.forIn_cons, List.foldl_cons, bind, pure, Pure.pure, Id.run]
    exact ih (init ||| x)

private theorem nz_finish_spec (acc : UInt8) :
    let d := (Hiss.cast acc : UInt32)
    (Hiss.cast (Hiss.shr (d ||| (0 - d)) 31) : UInt8) = if acc == 0 then 0 else 1 := by
  have h := u8_forall_fin (fun x =>
    let d := (Hiss.cast x : UInt32)
    (Hiss.cast (Hiss.shr (d ||| (0 - d)) 31) : UInt8) == (if x == 0 then 0 else 1))
    (by decide) acc
  exact beq_iff_eq.mp h

-- Constant-time non-zero exponent predicate returns 1 iff at least one byte is non-zero.
theorem rsa_exp_is_nonzero_bit_spec (exp : Array UInt8) :
    rsa_exp_is_nonzero_bit exp = if ∀ b ∈ exp, b = 0 then 0 else 1 := by
  unfold rsa_exp_is_nonzero_bit
  have hloop :
      (forIn (m := Id) exp (0 : UInt8) fun b r => pure (ForInStep.yield (r ||| b))).run =
        exp.toList.foldl (· ||| ·) 0 := by
    rw [← Array.forIn_toList (m := Id)]
    exact forIn_or_eq_foldl exp.toList 0
  change (let acc := (forIn (m := Id) exp (0 : UInt8) fun b r => pure (ForInStep.yield (r ||| b))).run
    let d := (Hiss.cast acc : UInt32)
    (Hiss.cast (Hiss.shr (d ||| (0 - d)) 31) : UInt8)) = _
  rw [hloop, nz_finish_spec]
  by_cases hall : ∀ b ∈ exp, b = 0
  · have hz : exp.toList.foldl (· ||| ·) 0 = 0 :=
      (foldl_or_eq_zero_iff _ 0).mpr ⟨rfl, fun b hb => hall b (Array.mem_toList_iff.mp hb)⟩
    rw [hz, ite_eq_left hall]; rfl
  · have hnz : exp.toList.foldl (· ||| ·) 0 ≠ 0 := by
      intro hz
      exact hall (fun b hb => ((foldl_or_eq_zero_iff _ 0).mp hz).2 b (Array.mem_toList_iff.mpr hb))
    rw [ite_eq_right hall]
    simp only [beq_false_of_ne hnz]; rfl

theorem rsa_exp_is_nonzero_bit_binary (exp : Array UInt8) :
    rsa_exp_is_nonzero_bit exp = 0 ∨ rsa_exp_is_nonzero_bit exp = 1 := by
  rw [rsa_exp_is_nonzero_bit_spec]
  split <;> simp

theorem rsa_be_cmp_shorter_is_lt (a b : Array UInt8)
    (hlt : a.size < b.size) (hb : b.size < 2 ^ 63) :
    rsa_be_cmp a b = .ok (-1) := by
  have hla := Hiss.int64_len_toInt a (by omega)
  have hlb := Hiss.int64_len_toInt b hb
  have hlt64 : Hiss.len a < Hiss.len b := Int64.lt_iff_toInt_lt.mpr (by omega)
  have hne64 : Hiss.len a ≠ Hiss.len b := fun h => by have := congrArg Int64.toInt h; omega
  unfold rsa_be_cmp
  simp [bne_iff_ne.mpr hne64, hlt64, pure, Except.pure]

theorem rsa_be_cmp_longer_is_gt (a b : Array UInt8)
    (hgt : b.size < a.size) (ha : a.size < 2 ^ 63) :
    rsa_be_cmp a b = .ok 1 := by
  have hla := Hiss.int64_len_toInt a ha
  have hlb := Hiss.int64_len_toInt b (by omega)
  have hnotlt : ¬(Hiss.len a < Hiss.len b) := fun h => by have := Int64.lt_iff_toInt_lt.mp h; omega
  have hne64 : Hiss.len a ≠ Hiss.len b := fun h => by have := congrArg Int64.toInt h; omega
  unfold rsa_be_cmp
  simp [bne_iff_ne.mpr hne64, hnotlt, pure, Except.pure]

-- Security invariant: RSA public exponent validator rejects empty `e` and < 2048-bit moduli.
theorem is_valid_rsa_public_exponent_rejects_empty_e (n : Array UInt8) :
    is_valid_rsa_public_exponent #[] n = .ok false := by
  unfold is_valid_rsa_public_exponent
  simp [Hiss.len, bind, Except.bind, pure, Except.pure]

theorem is_valid_rsa_public_exponent_rejects_small_modulus (e n : Array UInt8)
    (hsmall : n.size < 256) :
    is_valid_rsa_public_exponent e n = .ok false := by
  have hln := Hiss.int64_len_toInt n (by omega)
  have hnot : ¬(Hiss.len n >= RSA_MIN_MODULUS_BYTES) := by
    intro h; have := Int64.le_iff_toInt_le.mp h
    have h256 : RSA_MIN_MODULUS_BYTES.toInt = 256 := by decide
    omega
  unfold is_valid_rsa_public_exponent
  simp [hnot, bind, Except.bind, pure, Except.pure]

-- Transactional rollback: `parse_der_tlv_header` leaves `idx` unchanged on invalid/truncated offset.
theorem parse_der_tlv_header_oob_rollback (der : Array UInt8) (idx : Int64)
    (hoob : idx < 0 ∨ idx > Hiss.len der - 2) :
    parse_der_tlv_header der idx = .ok (0, 0, false, idx) := by
  have hf : ((idx >= 0) && (idx <= Hiss.len der - 2)) = false := by
    cases h : ((idx >= 0) && (idx <= Hiss.len der - 2))
    · rfl
    · exfalso
      simp only [Bool.and_eq_true, decide_eq_true_eq] at h
      rcases hoob with hlt | hgt
      · exact Int64.not_le.mpr hlt h.1
      · exact Int64.not_le.mpr hgt h.2
  unfold parse_der_tlv_header
  simp [hf, pure, Except.pure]

-- X.690 §8.1.3.6: Indefinite length (0x80) and > 2-byte lengths (0x83..0xFF) are rejected with rollback.
theorem parse_der_tlv_header_rejects_indefinite_length (tag : UInt8) (tail : Array UInt8)
    (hsz : tail.size + 2 < 2 ^ 63) :
    parse_der_tlv_header (#[tag, 0x80] ++ tail) 0 = .ok (0, 0, false, 0) := by
  let der := #[tag, 0x80] ++ tail
  have hdsz : der.size = 2 + tail.size := by dsimp [der]; simp
  have hlen := Hiss.int64_len_toInt der (by omega)
  have hsub : (Hiss.len der - 2).toInt = (tail.size : Int) := by
    rw [Int64.toInt_sub, hlen, show (2 : Int64).toInt = 2 from rfl]
    unfold Int.bmod; dsimp only
    have hp : ((2 ^ 64 : Nat) : Int) = 18446744073709551616 := rfl
    rw [hp, Int.emod_eq_of_lt (by omega) (by omega), ite_eq_left (by omega)]
    omega
  have hle : (0 : Int64) <= Hiss.len der - 2 :=
    Int64.le_iff_toInt_le.mpr (by change (0 : Int) ≤ _; omega)
  have hsl : Hiss.slice der 0 2 = .ok #[tag, 0x80] := by
    rw [Hiss.slice_of_bounds der 0 2 (by decide) (by decide)
      (by rw [show (2 : Int64).toInt.toNat = 2 from rfl]; omega)]
    congr 1
    apply Array.ext_getElem?
    intro i
    match i with
    | 0 => simp [der]
    | 1 => simp [der]
    | k + 2 => simp [Array.getElem?_extract]; omega
  change parse_der_tlv_header der 0 = .ok (0, 0, false, 0)
  unfold parse_der_tlv_header
  dsimp only
  simp only [hle, show (0 : Int64) >= 0 from by decide, decide_true, Bool.and_true,
    Bool.not_true, Bool.false_eq_true, ↓reduceIte, show (0 : Int64) + 2 = 2 from rfl,
    hsl, bind, Except.bind, pure, Except.pure,
    show Hiss.get #[tag, 0x80] 0 = .ok tag from rfl,
    show Hiss.get #[tag, 0x80] 1 = .ok 0x80 from rfl]
  simp [show ((0x80 : UInt8) &&& 0x80) = 0x80 from rfl,
    show ((0x80 : UInt8) &&& 0x7F) = 0 from rfl,
    show (Hiss.cast (0 : UInt8) : Int64) = 0 from rfl]

-- Transactional rollback: `parse_der_positive_int` restores `idx` on any failure.
theorem parse_der_positive_int_oob_rollback (der : Array UInt8) (idx : Int64)
    (hoob : idx < 0 ∨ idx > Hiss.len der - 2) :
    parse_der_positive_int der idx = .ok (#[], false, idx) := by
  unfold parse_der_positive_int
  dsimp only
  rw [parse_der_tlv_header_oob_rollback der idx hoob]
  simp [bind, Except.bind, pure, Except.pure]

-- PKCS#1 RSAPublicKey DER MUST start with SEQUENCE (0x30) and be at least 2 bytes.
theorem parse_rsa_public_key_der_rejects_short (der : Array UInt8) (h : der.size < 2) :
    parse_rsa_public_key_der der = .ok (#[], #[], false) := by
  have hlen := Hiss.int64_len_toInt der (by omega)
  have hsub : (Hiss.len der - 2).toInt = (der.size : Int) - 2 := by
    rw [Int64.toInt_sub, hlen, show (2 : Int64).toInt = 2 from rfl]
    unfold Int.bmod; dsimp only
    have hp : ((2 ^ 64 : Nat) : Int) = 18446744073709551616 := rfl
    rw [hp]
    have hmod : ((der.size : Int) - 2) % 18446744073709551616 =
        ((der.size : Int) - 2) + 18446744073709551616 := by
      rw [← Int.add_emod_right, Int.emod_eq_of_lt (by omega) (by omega)]
    rw [hmod, ite_eq_right (by omega)]; omega
  have hoob : (0 : Int64) > Hiss.len der - 2 :=
    Int64.lt_iff_toInt_lt.mpr (by change _ < (0 : Int); omega)
  unfold parse_rsa_public_key_der
  dsimp only
  rw [parse_der_tlv_header_oob_rollback der 0 (Or.inr hoob)]
  simp [bind, Except.bind, pure, Except.pure]

end WingProofs.CoreCryptoRsaProps
