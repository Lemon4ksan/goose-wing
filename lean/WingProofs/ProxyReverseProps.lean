-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

-- Pure-kernel formal proofs over `WingProofs.Gen.ProxyReverse`
-- (translated from goose-wing/proxy/reverse_proxy.goose, RFC 9110 §9.2.2, RFC 9112 §6.3, RFC 9440).
import WingProofs.Gen.ProxyReverse

namespace WingProofs.ProxyReverseProps

open Hiss
open WingProofs.Gen.ProxyReverse

private theorem u64_msb_iff (x : UInt64) :
    x.toBitVec.getLsbD 63 = decide (2 ^ 63 ≤ x.toNat) := by
  rw [BitVec.getLsbD_eq_getElem?_getD]
  have hlt : x.toNat < 2 ^ 64 := x.toBitVec.isLt
  simp only [BitVec.getElem?_eq_getElem (by omega : 63 < 64), Option.getD_some,
    BitVec.getElem_eq_testBit_toNat, Nat.testBit, Nat.shiftRight_eq_div_pow]
  have hnat : x.toBitVec.toNat = x.toNat := rfl
  rw [hnat]
  by_cases h : 2 ^ 63 ≤ x.toNat
  · have hd : x.toNat / 2 ^ 63 = 1 := by omega
    simp [h, hd]
  · have hd : x.toNat / 2 ^ 63 = 0 := by omega
    simp [h, hd]

private theorem u64_shr63_and1 (x : UInt64) :
    (Hiss.shr x 63) &&& 1 = if x.toBitVec.getLsbD 63 then 1 else 0 := by
  rw [shr_u64_nat_eq]
  apply UInt64.toNat_inj.mp
  have hlt : x.toNat < 2 ^ 64 := x.toBitVec.isLt
  have hsh : (x >>> (UInt64.ofNat (63 % 64))).toNat = x.toNat / 2 ^ 63 := by
    rw [UInt64.toNat_shiftRight]
    have h63 : (UInt64.ofNat (63 % 64)).toNat % 64 = 63 := by decide
    rw [h63, Nat.shiftRight_eq_div_pow]
  rw [UInt64.toNat_and, hsh, show (1 : UInt64).toNat = 1 by decide, Nat.and_one_is_mod, u64_msb_iff]
  by_cases h : 2 ^ 63 ≤ x.toNat
  · have hd : x.toNat / 2 ^ 63 = 1 := by omega
    simp [h, hd]
  · have hd : x.toNat / 2 ^ 63 = 0 := by omega
    simp [h, hd]

private theorem u64_sub_toNat_cases (a b : UInt64) :
    (a - b).toNat = if b.toNat ≤ a.toNat then a.toNat - b.toNat else a.toNat + 2 ^ 64 - b.toNat := by
  have ha : a.toNat < 2 ^ 64 := a.toBitVec.isLt
  have hb : b.toNat < 2 ^ 64 := b.toBitVec.isLt
  change (a.toBitVec - b.toBitVec).toNat = _
  rw [BitVec.toNat_sub]
  have ha' : a.toBitVec.toNat = a.toNat := rfl
  have hb' : b.toBitVec.toNat = b.toNat := rfl
  rw [ha', hb']
  by_cases h : b.toNat ≤ a.toNat
  · simp only [h, ite_true]
    by_cases hb0 : b.toNat = 0
    · rw [hb0]; omega
    · omega
  · simp only [h, ite_false]
    omega

private theorem ct_lt_u64_spec (a b : UInt64) :
    ct_lt_u64 a b = if a < b then 1 else 0 := by
  unfold ct_lt_u64
  simp only [Id.run, pure, Pure.pure]
  rw [u64_shr63_and1]
  have hget : (((~~~a) &&& b) ||| (((~~~a) ^^^ b) &&& (a - b))).toBitVec.getLsbD 63 =
      ((!(a.toBitVec.getLsbD 63) && b.toBitVec.getLsbD 63) ||
       ((xor (!(a.toBitVec.getLsbD 63)) (b.toBitVec.getLsbD 63)) && (a - b).toBitVec.getLsbD 63)) := by
    simp [UInt64.toBitVec_or, UInt64.toBitVec_and, UInt64.toBitVec_xor, UInt64.toBitVec_not]
  rw [hget, u64_msb_iff a, u64_msb_iff b, u64_msb_iff (a - b)]
  have ha : a.toNat < 2 ^ 64 := a.toBitVec.isLt
  have hb : b.toNat < 2 ^ 64 := b.toBitVec.isLt
  have hsub := u64_sub_toNat_cases a b
  simp only [UInt64.lt_iff_toNat_lt]
  by_cases h1 : 2 ^ 63 ≤ a.toNat <;> by_cases h2 : 2 ^ 63 ≤ b.toNat <;> by_cases hab : a.toNat < b.toNat
  · have hns : ¬ (b.toNat ≤ a.toNat) := by omega
    rw [hsub]; simp only [hns, ite_false]
    have hge : 2 ^ 63 ≤ a.toNat + 2 ^ 64 - b.toNat := by omega
    simp [h1, h2, hab, hge]
  · have hs : b.toNat ≤ a.toNat := by omega
    rw [hsub]; simp only [hs, ite_true]
    have hlt : ¬ (2 ^ 63 ≤ a.toNat - b.toNat) := by omega
    simp [h1, h2, hab, hlt]
  · omega
  · simp [h1, h2, hab]
  · simp [h1, h2, hab]
  · omega
  · have hns : ¬ (b.toNat ≤ a.toNat) := by omega
    rw [hsub]; simp only [hns, ite_false]
    have hge : 2 ^ 63 ≤ a.toNat + 2 ^ 64 - b.toNat := by omega
    simp [h1, h2, hab, hge]
  · have hs : b.toNat ≤ a.toNat := by omega
    rw [hsub]; simp only [hs, ite_true]
    have hlt : ¬ (2 ^ 63 ≤ a.toNat - b.toNat) := by omega
    simp [h1, h2, hab, hlt]

private theorem add_sat_u64_toNat (a b : UInt64) :
    (add_sat_u64 a b).toNat = Nat.min (a.toNat + b.toNat) (2 ^ 64 - 1) := by
  unfold add_sat_u64 sat_mask_u64
  simp only [ct_lt_u64_spec, Id.run, pure, Pure.pure]
  have ha : a.toNat < 2 ^ 64 := a.toBitVec.isLt
  have hb : b.toNat < 2 ^ 64 := b.toBitVec.isLt
  have hadd : (a + b).toNat = (a.toNat + b.toNat) % 2 ^ 64 := UInt64.toNat_add a b
  by_cases h : (a + b) < a
  · simp only [h, ite_true]
    have hmask : (0 - ((1 : UInt64) &&& 1)) = 0xFFFFFFFFFFFFFFFF := by decide
    rw [hmask]
    have hor : ((a + b) ||| 0xFFFFFFFFFFFFFFFF) = 0xFFFFFFFFFFFFFFFF := by
      apply UInt64.eq_of_toBitVec_eq
      change (a + b).toBitVec ||| BitVec.allOnes 64 = BitVec.allOnes 64
      exact BitVec.or_allOnes
    rw [hor, show (0xFFFFFFFFFFFFFFFF : UInt64).toNat = 2 ^ 64 - 1 by decide]
    have hlt := UInt64.lt_iff_toNat_lt.mp h
    rw [hadd] at hlt
    unfold Nat.min; rw [Nat.min_def]; split <;> omega
  · simp only [h, ite_false]
    have hmask : (0 - ((0 : UInt64) &&& 1)) = 0 := by decide
    rw [hmask]
    have hor : ((a + b) ||| 0) = a + b := by
      apply UInt64.eq_of_toBitVec_eq; exact BitVec.or_zero
    rw [hor, hadd]
    have hge : ¬ ((a + b).toNat < a.toNat) := fun hl => h (UInt64.lt_iff_toNat_lt.mpr hl)
    rw [hadd] at hge
    unfold Nat.min; rw [Nat.min_def]; split <;> omega

#guard is_canonical_forwarded_metadata_header "X-Forwarded-For".toUTF8.data == .ok true
#guard is_canonical_forwarded_metadata_header "X-Forwarded-Proto".toUTF8.data == .ok true
#guard is_canonical_forwarded_metadata_header "Forwarded".toUTF8.data == .ok true
#guard is_canonical_forwarded_metadata_header "Client-Cert".toUTF8.data == .ok true
#guard is_canonical_forwarded_metadata_header "Client-Cert-Chain".toUTF8.data == .ok true
#guard is_canonical_forwarded_metadata_header "Via".toUTF8.data == .ok true
#guard is_canonical_forwarded_metadata_header "X-Real-IP".toUTF8.data == .ok true
#guard is_canonical_forwarded_metadata_header "CF-Connecting-IP".toUTF8.data == .ok true
#guard is_canonical_forwarded_metadata_header "Authorization".toUTF8.data == .ok false
#guard is_idempotent_http_method "GET".toUTF8.data == .ok true
#guard is_idempotent_http_method "HEAD".toUTF8.data == .ok true
#guard is_idempotent_http_method "PUT".toUTF8.data == .ok true
#guard is_idempotent_http_method "DELETE".toUTF8.data == .ok true
#guard is_idempotent_http_method "OPTIONS".toUTF8.data == .ok true
#guard is_idempotent_http_method "TRACE".toUTF8.data == .ok true
#guard is_idempotent_http_method "POST".toUTF8.data == .ok false
#guard is_idempotent_http_method "PATCH".toUTF8.data == .ok false
#guard is_idempotent_http_method "CONNECT".toUTF8.data == .ok false

theorem can_use_kernel_splice_spec (kind : TransportKind) (is_encrypted : Bool) :
    can_use_kernel_splice kind is_encrypted = true ↔
      is_encrypted = false ∧ (kind = TransportKind.PlainTcp ∨ kind = TransportKind.Http1Connect) := by
  unfold can_use_kernel_splice
  cases is_encrypted <;> cases kind <;> decide

theorem incoming_slice_non_abort (ring : StreamRing) (hsz : ring.buf.size < 2 ^ 63) :
    ∃ out, incoming_slice ring = .ok out ∧
      (0 ≤ ring.read_pos.toInt ∧ ring.read_pos.toInt ≤ (ring.buf.size : Int) →
        out = ring.buf.extract ring.read_pos.toInt.toNat ring.buf.size) ∧
      (ring.read_pos.toInt < 0 ∨ (ring.buf.size : Int) < ring.read_pos.toInt →
        out = #[]) := by
  unfold incoming_slice
  have hlen : (Hiss.len ring.buf).toInt = (ring.buf.size : Int) := int64_len_toInt ring.buf hsz
  by_cases hok : 0 ≤ ring.read_pos.toInt ∧ ring.read_pos.toInt ≤ (ring.buf.size : Int)
  · have hcond : ((ring.read_pos ≥ 0) && (ring.read_pos ≤ Hiss.len ring.buf)) = true := by
      simp only [Bool.and_eq_true, decide_eq_true_eq]
      exact ⟨Int64.le_iff_toInt_le.mpr (by
          have hz : (0 : Int64).toInt = 0 := by decide
          omega),
        Int64.le_iff_toInt_le.mpr (by omega)⟩
    refine ⟨ring.buf.extract ring.read_pos.toInt.toNat ring.buf.size, ?_, fun _ => rfl, fun h => by omega⟩
    simp only [hcond, Bool.not_true, Bool.false_eq_true, ite_false]
    rw [Hiss.slice_drop_eq ring.buf ring.read_pos hok.1 hok.2 hsz]
  · have hcond : ((ring.read_pos ≥ 0) && (ring.read_pos ≤ Hiss.len ring.buf)) = false := by
      cases hc : ((ring.read_pos ≥ 0) && (ring.read_pos ≤ Hiss.len ring.buf))
      · rfl
      · exfalso
        simp only [Bool.and_eq_true, decide_eq_true_eq] at hc
        have h1 := Int64.le_iff_toInt_le.mp hc.1
        have h2 := Int64.le_iff_toInt_le.mp hc.2
        have hz : (0 : Int64).toInt = 0 := by decide
        exact hok ⟨by omega, by omega⟩
    exact ⟨#[], by simp [hcond, pure, Except.pure], fun h => absurd h hok, fun _ => rfl⟩

theorem advance_read_preserves_invariant (ring : StreamRing) (consumed : Int64)
    (hsz : ring.buf.size < 2 ^ 63)
    (hinv : 0 ≤ ring.read_pos.toInt ∧ ring.read_pos.toInt ≤ (ring.buf.size : Int)) :
    let (ok, r') := advance_read ring consumed
    0 ≤ r'.read_pos.toInt ∧ r'.read_pos.toInt ≤ (r'.buf.size : Int) ∧
    ring.total_sent ≤ r'.total_sent ∧
    (ok = false → r' = ring) := by
  unfold advance_read
  have hlen : (Hiss.len ring.buf).toInt = (ring.buf.size : Int) := int64_len_toInt ring.buf hsz
  simp only [Id.run, pure, Pure.pure]
  cases hpre : !(((consumed >= 0) && (ring.read_pos >= 0)) && (ring.read_pos <= Hiss.len ring.buf))
  · simp only [Bool.false_eq_true, ite_false]
    cases hfit : !(add_sat_u64 (Hiss.cast ring.read_pos : UInt64) (Hiss.cast consumed : UInt64) ≤
        (Hiss.cast (Hiss.len ring.buf) : UInt64))
    · simp only [Bool.false_eq_true, ite_false]
      have hfit' : add_sat_u64 (Hiss.cast ring.read_pos : UInt64) (Hiss.cast consumed : UInt64) ≤
          (Hiss.cast (Hiss.len ring.buf) : UInt64) := by
        cases hc : decide (add_sat_u64 (Hiss.cast ring.read_pos : UInt64) (Hiss.cast consumed : UInt64) ≤
            (Hiss.cast (Hiss.len ring.buf) : UInt64))
        · rw [hc] at hfit; cases hfit
        · exact of_decide_eq_true hc
      have hsent_mono : ring.total_sent ≤ add_sat_u64 ring.total_sent (Hiss.cast consumed : UInt64) := by
        rw [UInt64.le_iff_toNat_le, add_sat_u64_toNat]
        unfold Nat.min; rw [Nat.min_def]
        have hlt : ring.total_sent.toNat < 2 ^ 64 := ring.total_sent.toBitVec.isLt
        split <;> omega
      cases hdrain : ((Hiss.cast (add_sat_u64 (Hiss.cast ring.read_pos : UInt64) (Hiss.cast consumed : UInt64)) : Int64) == Hiss.len ring.buf)
      · simp only [Bool.false_eq_true, ite_false]
        have hlen_u64 : (Hiss.cast (Hiss.len ring.buf) : UInt64).toNat = ring.buf.size := by
          rw [cast_i64_u64_eq]
          change (Hiss.len ring.buf).toBitVec.toNat = ring.buf.size
          have htoInt := hlen
          rw [Int64.toInt, BitVec.toInt_eq_toNat_bmod] at htoInt
          have hlt := (Hiss.len ring.buf).toBitVec.isLt
          unfold Int.bmod at htoInt; dsimp only at htoInt
          split at htoInt <;> omega
        have hnext_le : (add_sat_u64 (Hiss.cast ring.read_pos : UInt64) (Hiss.cast consumed : UInt64)).toNat ≤
            ring.buf.size := by
          have := UInt64.le_iff_toNat_le.mp hfit'
          omega
        have hcast_i64 : (Hiss.cast (add_sat_u64 (Hiss.cast ring.read_pos : UInt64)
            (Hiss.cast consumed : UInt64)) : Int64).toInt =
            ((add_sat_u64 (Hiss.cast ring.read_pos : UInt64) (Hiss.cast consumed : UInt64)).toNat : Int) := by
          rw [cast_u64_i64_eq, Int64.toInt, BitVec.toInt_eq_toNat_bmod]
          change Int.bmod ((add_sat_u64 _ _).toNat : Int) (2 ^ 64) = _
          exact Int.bmod_eq_of_le (by omega) (by omega)
        refine ⟨by omega, by omega, hsent_mono, fun h => Bool.noConfusion h⟩
      · simp only [ite_true]
        refine ⟨by decide, by decide, hsent_mono, fun h => Bool.noConfusion h⟩
    · simp only [ite_true]
      exact ⟨hinv.1, hinv.2, UInt64.le_refl _, fun _ => trivial⟩
  · simp only [ite_true]
    exact ⟨hinv.1, hinv.2, UInt64.le_refl _, fun _ => trivial⟩

theorem resolve_stream_resp_body_mode_priority (h : UpstreamHeadResult) :
    (h.is_upgrade_101 = true → resolve_stream_resp_body_mode h = (StreamBodyMode.RawTunnel, 0)) ∧
    (h.is_upgrade_101 = false → h.is_chunked = true →
      resolve_stream_resp_body_mode h = (StreamBodyMode.Chunked, 0)) ∧
    (h.is_upgrade_101 = false → h.is_chunked = false → h.content_length ≥ 0 →
      resolve_stream_resp_body_mode h = (StreamBodyMode.FixedLength, h.content_length)) ∧
    (h.is_upgrade_101 = false → h.is_chunked = false → h.content_length < 0 →
      resolve_stream_resp_body_mode h = (StreamBodyMode.UntilEof, 0)) := by
  unfold resolve_stream_resp_body_mode
  refine ⟨?_, ?_, ?_, ?_⟩
  · intro h1; simp [h1]
  · intro h1 h2; simp [h1, h2]
  · intro h1 h2 h3; simp [h1, h2, h3]
  · intro h1 h2 h3
    have hng : ¬ (h.content_length ≥ 0) := fun hge => by
      have hlt := Int64.lt_iff_toInt_lt.mp h3
      have hle := Int64.le_iff_toInt_le.mp hge
      omega
    simp [h1, h2, hng]

end WingProofs.ProxyReverseProps
