-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

-- Pure-kernel formal proofs over `WingProofs.Gen.SparQuill`
-- (translated from goose-wing/spar/quill.goose, RFC 9110 §5.5/§6.5 & RFC 9113 §8.2).
import Hiss
import WingProofs.Gen.SparQuill

namespace WingProofs.SparQuillProps

open Hiss
open WingProofs.Gen.SparQuill

#guard is_disallowed_trailer "grpc-status".toUTF8.data == .ok false
#guard is_disallowed_trailer "transfer-encoding".toUTF8.data == .ok true
#guard is_disallowed_trailer "content-length".toUTF8.data == .ok true
#guard is_disallowed_trailer "authorization".toUTF8.data == .ok true
#guard is_disallowed_trailer "set-cookie".toUTF8.data == .ok true

theorem quill_bloom_bits_case_insensitive_vectors :
    quill_bloom_bits "Content-Type".toUTF8.data = quill_bloom_bits "content-type".toUTF8.data ∧
    quill_bloom_bits "X-FORWARDED-FOR".toUTF8.data = quill_bloom_bits "x-forwarded-for".toUTF8.data ∧
    quill_bloom_bits "Host".toUTF8.data ≠ 0 := by
  decide

theorem quill_bloom_bits_nonzero (name : Array UInt8) :
    quill_bloom_bits name ≠ 0 := by
  unfold quill_bloom_bits
  simp only [Id.run, pure, Pure.pure]
  have hbit : ∀ h : UInt64,
      ((Hiss.shl (1 : UInt64) (h &&& 63)) ||| (Hiss.shl (1 : UInt64) ((Hiss.shr h 6) &&& 63))) ≠ 0 := by
    intro h hz
    have hk_lt : (h &&& 63).toNat < 64 := by
      rw [UInt64.toNat_and, show (63 : UInt64).toNat = 63 by decide]
      have := Nat.and_le_right (n := h.toNat) (m := 63); omega
    have hshl : (Hiss.shl (1 : UInt64) (h &&& 63)).toNat = 2 ^ (h &&& 63).toNat := by
      rw [shl_u64_u64_eq, UInt64.toNat_shiftLeft]
      have hmod : (UInt64.ofNat ((h &&& 63).toNat % 64)).toNat % 64 = (h &&& 63).toNat := by
        rw [UInt64.toNat_ofNat']; omega
      rw [hmod, Nat.shiftLeft_eq]
      have h1 : (1 : UInt64).toNat = 1 := rfl
      rw [h1, Nat.one_mul]
      exact Nat.mod_eq_of_lt (Nat.pow_lt_pow_right (by omega) hk_lt)
    have hnat := congrArg UInt64.toNat hz
    rw [UInt64.toNat_or, hshl] at hnat
    have htb := congrArg (fun n : Nat => n.testBit (h &&& 63).toNat) hnat
    rw [Nat.testBit_or] at htb
    have hpow_bit : (2 ^ (h &&& 63).toNat).testBit (h &&& 63).toNat = true := by
      rw [Nat.testBit, Nat.shiftRight_eq_div_pow, Nat.div_self (Nat.two_pow_pos _)]; rfl
    have h0_bit : (0 : UInt64).toNat.testBit (h &&& 63).toNat = false := by
      change (0 : Nat).testBit _ = false; simp [Nat.testBit]
    rw [hpow_bit, Bool.true_or, h0_bit] at htb
    cases htb
  exact hbit _

theorem is_disallowed_trailer_empty_pseudo_and_short :
    is_disallowed_trailer "".toUTF8.data = .ok true ∧
    is_disallowed_trailer ":status".toUTF8.data = .ok true ∧
    is_disallowed_trailer "x".toUTF8.data = .ok false := by
  decide

#guard is_disallowed_trailer "te".toUTF8.data == .ok true
#guard is_disallowed_trailer "age".toUTF8.data == .ok true
#guard is_disallowed_trailer "host".toUTF8.data == .ok true
#guard is_disallowed_trailer "range".toUTF8.data == .ok true
#guard is_disallowed_trailer "expect".toUTF8.data == .ok true
#guard is_disallowed_trailer "trailer".toUTF8.data == .ok true
#guard is_disallowed_trailer "location".toUTF8.data == .ok true
#guard is_disallowed_trailer "connection".toUTF8.data == .ok true

set_option maxRecDepth 2000 in
theorem is_valid_quill_name_vectors :
    is_valid_quill_name "".toUTF8.data true = .ok false ∧
    is_valid_quill_name ":".toUTF8.data true = .ok false ∧
    is_valid_quill_name "Content-Type".toUTF8.data true = .ok false ∧
    is_valid_quill_name "Content-Type".toUTF8.data false = .ok true ∧
    is_valid_quill_name "content-type".toUTF8.data true = .ok true ∧
    is_valid_quill_name ":path".toUTF8.data true = .ok true := by
  decide

theorem is_valid_quill_val_h2_rejects_edge_lws :
    is_valid_quill_val " abc".toUTF8.data true = .ok false ∧
    is_valid_quill_val "abc ".toUTF8.data true = .ok false := by
  decide

#guard is_valid_quill_val " abc".toUTF8.data false == .ok true
#guard is_valid_quill_val "a\r\nb".toUTF8.data false == .ok false
#guard is_valid_quill_val "a\x7fb".toUTF8.data false == .ok false

theorem is_valid_authority_empty_false :
    is_valid_authority #[] = .ok false := by
  decide

set_option maxRecDepth 2000 in
private theorem quill_byte_cls_size : QUILL_BYTE_CLS.size = 256 := rfl

set_option maxRecDepth 4000 in
/-- `QUILL_BYTE_CLS` clears `QCLS_AUTH` on all CTL, SP, DEL, `/`, `?`, `#`, `\`, `@`, and non-ASCII bytes. -/
theorem quill_byte_cls_auth_rejects_dangerous_bytes (b : UInt8)
    (hbad : b.toNat ≤ 0x20 ∨ b.toNat ≥ 0x7F ∨ b = 47 ∨ b = 63 ∨ b = 35 ∨ b = 92 ∨ b = 64) :
    ((QUILL_BYTE_CLS[b.toNat]'(by rw [quill_byte_cls_size]; exact b.toBitVec.isLt) &&& QCLS_AUTH) != 0) = false := by
  have hall : ∀ k : Fin 256,
      (k.val ≤ 0x20 ∨ k.val ≥ 0x7F ∨ k.val = 47 ∨ k.val = 63 ∨ k.val = 35 ∨ k.val = 92 ∨ k.val = 64) →
      ((QUILL_BYTE_CLS[k.val]'(by rw [quill_byte_cls_size]; exact k.isLt) &&& QCLS_AUTH) != 0) = false := by
    decide
  apply hall ⟨b.toNat, b.toBitVec.isLt⟩
  rcases hbad with h | h | h | h | h | h | h
  · exact Or.inl h
  · exact Or.inr (Or.inl h)
  · exact Or.inr (Or.inr (Or.inl (congrArg UInt8.toNat h)))
  · exact Or.inr (Or.inr (Or.inr (Or.inl (congrArg UInt8.toNat h))))
  · exact Or.inr (Or.inr (Or.inr (Or.inr (Or.inl (congrArg UInt8.toNat h)))))
  · exact Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inl (congrArg UInt8.toNat h))))))
  · exact Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (congrArg UInt8.toNat h))))))

theorem is_valid_authority_rejects_forbidden_byte (val : Array UInt8)
    (b : UInt8) (hmem : b ∈ val.toList)
    (hforb : ((QUILL_BYTE_CLS[b.toNat]'(by rw [quill_byte_cls_size]; exact b.toBitVec.isLt) &&& QCLS_AUTH) != 0) = false) :
    is_valid_authority val = .ok false := by
  unfold is_valid_authority
  by_cases hpos : Hiss.len val > 0
  · simp only [hpos, decide_true, Bool.not_true, Bool.false_eq_true, ite_false]
    have hstep : ∀ x : UInt8,
        Hiss.get QUILL_BYTE_CLS (Hiss.cast x : Int64) =
          .ok (QUILL_BYTE_CLS[x.toNat]'(by rw [quill_byte_cls_size]; exact x.toBitVec.isLt)) := fun x => by
      have hc := cast_u8_i64_toInt x
      have hx : x.toNat < 256 := x.toBitVec.isLt
      have hg := Hiss.get_of_bounds QUILL_BYTE_CLS (Hiss.cast x : Int64) (by omega)
        (by rw [quill_byte_cls_size]; omega)
      rw [hg]; congr 2; omega
    have hloop : ∀ (xs : List UInt8),
        (∃ x ∈ xs, ((QUILL_BYTE_CLS[x.toNat]'(by rw [quill_byte_cls_size]; exact x.toBitVec.isLt) &&& QCLS_AUTH) != 0) = false) →
        ForIn.forIn (m := Res) xs ((none : Option Bool), ()) (fun x _ => do
          if !(((← Hiss.get QUILL_BYTE_CLS (Hiss.cast x : Int64)) &&& QCLS_AUTH) != 0) then
            return ForInStep.done (some false, ())
          else
            return ForInStep.yield (none, ())) = .ok (some false, ()) := by
      intro xs hex
      induction xs with
      | nil => rcases hex with ⟨_, h, _⟩; cases h
      | cons y ys ih =>
        rw [List.forIn_cons, hstep y]
        dsimp only [bind, Except.bind]
        cases hfy : ((QUILL_BYTE_CLS[y.toNat]'(by rw [quill_byte_cls_size]; exact y.toBitVec.isLt) &&& QCLS_AUTH) != 0)
        · simp only [Bool.not_false, ite_true, pure, Except.pure]
        · simp only [Bool.not_true, Bool.false_eq_true, ite_false, pure, Except.pure]
          apply ih
          rcases hex with ⟨x, hx, hfx⟩
          rcases List.mem_cons.mp hx with rfl | hmem'
          · rw [hfy] at hfx; cases hfx
          · exact ⟨x, hmem', hfx⟩
    rw [← Array.forIn_toList, hloop val.toList ⟨b, hmem, hforb⟩]
    rfl
  · simp [hpos, pure, Except.pure]

end WingProofs.SparQuillProps
