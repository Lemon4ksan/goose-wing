-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

-- Pure-kernel formal proofs over `WingProofs.Gen.DnsInternal`
-- (translated from goose-wing/dns/internal.goose, RFC 1035, RFC 5861, RFC 9460).
import Hiss
import WingProofs.Gen.DnsInternal

namespace WingProofs.DnsInternalProps

open Hiss
open WingProofs.Gen.DnsInternal

theorem effective_entry_ttl_positive_spec (e : CacheEntry) (hp : e.is_negative = false) :
    effective_entry_ttl e = e.ttl_sec := by
  unfold effective_entry_ttl
  simp [Id.run, pure, Pure.pure, hp]

theorem effective_entry_ttl_negative_bounded (e : CacheEntry) (hn : e.is_negative = true)
    (ht : e.ttl_sec > 0) (hnt : e.negative_ttl_sec > 0) :
    effective_entry_ttl e ≤ e.ttl_sec ∧ effective_entry_ttl e ≤ e.negative_ttl_sec := by
  unfold effective_entry_ttl Hiss.min
  simp only [Id.run, pure, Pure.pure, hn, Bool.not_true, Bool.false_eq_true, ite_false, ht, hnt,
    decide_true, Bool.and_self, ite_true]
  by_cases h : e.negative_ttl_sec < e.ttl_sec
  · simp only [h, ite_true]
    exact ⟨UInt32.le_of_lt h, UInt32.le_refl _⟩
  · simp only [h, ite_false]
    have hle : e.ttl_sec ≤ e.negative_ttl_sec := by
      rw [UInt32.le_iff_toNat_le]
      have := mt UInt32.lt_iff_toNat_lt.mpr h; omega
    exact ⟨UInt32.le_refl _, hle⟩

theorem eval_cache_entry_status_clock_skew_expired (e : CacheEntry) (now_sec : Int64)
    (hskew : now_sec < e.inserted_at_sec) :
    eval_cache_entry_status e now_sec = CacheStatus.Expired := by
  unfold eval_cache_entry_status
  have hnot : ¬(now_sec ≥ e.inserted_at_sec) := fun h => by
    have := Int64.le_iff_toInt_le.mp h
    have := Int64.lt_iff_toInt_lt.mp hskew; omega
  simp [Id.run, pure, Pure.pure, hnot]

theorem eval_cache_entry_status_zero_ttl_expired (e : CacheEntry) (now_sec : Int64)
    (hz : effective_entry_ttl e = 0) :
    eval_cache_entry_status e now_sec = CacheStatus.Expired := by
  unfold eval_cache_entry_status
  simp [Id.run, pure, Pure.pure, hz]

theorem eval_cache_entry_status_negative_never_stale (e : CacheEntry) (now_sec : Int64)
    (hn : e.is_negative = true) :
    eval_cache_entry_status e now_sec ≠ CacheStatus.Stale := by
  unfold eval_cache_entry_status
  simp only [Id.run, pure, Pure.pure, hn]
  by_cases h1 : !((effective_entry_ttl e > 0) && (now_sec >= e.inserted_at_sec))
  · simp only [h1, ite_true]; decide
  · simp only [h1]
    by_cases h2 : ((Hiss.cast now_sec : UInt64) - (Hiss.cast e.inserted_at_sec : UInt64)) <
        (Hiss.cast (effective_entry_ttl e) : UInt64)
    · simp only [h2, ite_true]; decide
    · simp only [h2, ite_false, ite_true]; decide

theorem eval_cache_entry_status_same_timestamp_fresh (e : CacheEntry)
    (hpos : effective_entry_ttl e > 0) :
    eval_cache_entry_status e e.inserted_at_sec = CacheStatus.Fresh := by
  unfold eval_cache_entry_status
  have hge : e.inserted_at_sec ≥ e.inserted_at_sec := Int64.le_refl _
  have hsub : (Hiss.cast e.inserted_at_sec : UInt64) - (Hiss.cast e.inserted_at_sec : UInt64) = 0 := by
    apply UInt64.eq_of_toBitVec_eq; exact BitVec.sub_self _
  have hlt : (0 : UInt64) < (Hiss.cast (effective_entry_ttl e) : UInt64) := by
    rw [UInt64.lt_iff_toNat_lt, Hiss.cast_u32_u64_eq]
    simp only [UInt64.toNat_ofBitVec, BitVec.toNat_setWidth]
    have hlt32 := UInt32.lt_iff_toNat_lt.mp hpos
    have hlt_max := (effective_entry_ttl e).toBitVec.isLt
    have h0 : (0 : UInt32).toNat = 0 := rfl
    rw [h0] at hlt32
    have h0u : (0 : UInt64).toNat = 0 := rfl
    have hetn : (effective_entry_ttl e).toBitVec.toNat = (effective_entry_ttl e).toNat := rfl
    rw [h0u, hetn]; omega
  simp only [Id.run, pure, Pure.pure, hpos, hge, decide_true, Bool.and_self,
    Bool.not_true, Bool.false_eq_true, ite_false, hsub, hlt, ite_true]

theorem read_dns_u16_never_errors (s : Array UInt8) (off : Int64) (hsz : s.size < 2 ^ 63) :
    ∃ v, read_dns_u16 s off = .ok v := by
  unfold read_dns_u16
  have hlen := int64_len_toInt s hsz
  by_cases hout : (off < 0) || (off > Hiss.len s)
  · simp only [hout, ite_true]; exact ⟨0, rfl⟩
  · simp only [hout]
    have hge0 : 0 ≤ off.toInt := by
      have hnl : ¬(off < 0) := fun h => hout (by simp [h])
      have := mt Int64.lt_iff_toInt_lt.mpr hnl
      have h0 : (0 : Int64).toInt = 0 := rfl; omega
    have hle : off.toInt ≤ (s.size : Int) := by
      have hng : ¬(off > Hiss.len s) := fun h => hout (by simp [h])
      have := mt Int64.lt_iff_toInt_lt.mpr hng; omega
    have hsl := Hiss.slice_drop_eq s off hge0 hle hsz
    rw [hsl]; simp only [bind_ok]
    let tail := s.extract off.toInt.toNat s.size
    have htsz : tail.size < 2 ^ 63 := by simp only [tail, Array.size_extract]; omega
    have htlen := int64_len_toInt tail htsz
    by_cases hlt2 : Hiss.len tail < 2
    · simp only [tail] at hlt2
      simp only [hlt2, ite_true]; exact ⟨0, rfl⟩
    · have hge2 : 2 ≤ tail.size := by
        have := mt Int64.lt_iff_toInt_lt.mpr hlt2
        have h2 : (2 : Int64).toInt = 2 := rfl; omega
      have hg0 := Hiss.get_of_bounds tail 0 (by decide) (by
        have h0 : (0 : Int64).toInt.toNat = 0 := by decide
        omega)
      have hg1 := Hiss.get_of_bounds tail 1 (by decide) (by
        have h1 : (1 : Int64).toInt.toNat = 1 := by decide
        omega)
      simp only [tail] at hlt2 hg0 hg1
      simp only [hlt2, ite_false, hg0, hg1, bind_ok]
      exact ⟨_, rfl⟩

theorem is_valid_wire_label_rejects_dot_and_ctl (label : Array UInt8) (b : UInt8)
    (hmem : b ∈ label.toList) (hbad : b ≤ 0x20 ∨ b ≥ 0x7F ∨ b = 46) :
    is_valid_wire_label label = false := by
  unfold is_valid_wire_label
  have hloop : ∀ (xs : List UInt8), (∃ x ∈ xs, (((x <= 0x20) || (x >= 0x7F)) || (x == 46)) = true) →
      ForIn.forIn (m := Id) xs ((none : Option Bool), ()) (fun x _ =>
        if (((x <= 0x20) || (x >= 0x7F)) || (x == 46)) then pure (ForInStep.done (some false, ()))
        else pure (ForInStep.yield (none, ()))) = pure (some false, ()) := by
    intro xs hex
    induction xs with
    | nil => rcases hex with ⟨_, h, _⟩; cases h
    | cons y ys ih =>
      cases hy : (((y <= 0x20) || (y >= 0x7F)) || (y == 46))
      · simp only [List.forIn_cons, hy, Bool.false_eq_true, ite_false]
        apply ih
        rcases hex with ⟨x, hx, hfx⟩
        rcases List.mem_cons.mp hx with rfl | hm'
        · rw [hy] at hfx; cases hfx
        · exact ⟨x, hm', hfx⟩
      · simp only [List.forIn_cons, hy, ite_true]; rfl
  have hbtrue : (((b <= 0x20) || (b >= 0x7F)) || (b == 46)) = true := by
    rcases hbad with h1 | h2 | rfl <;> simp [*]
  rw [← Array.forIn_toList, hloop label.toList ⟨b, hmem, hbtrue⟩]
  rfl

theorem is_supported_data_rr_type_vectors :
    is_supported_data_rr_type DNS_QTYPE_A = true ∧
    is_supported_data_rr_type DNS_QTYPE_AAAA = true ∧
    is_supported_data_rr_type DNS_QTYPE_SVCB = true ∧
    is_supported_data_rr_type DNS_QTYPE_HTTPS = true ∧
    is_supported_data_rr_type 255 = false ∧
    is_supported_data_rr_type 0 = false := by
  decide

end WingProofs.DnsInternalProps
