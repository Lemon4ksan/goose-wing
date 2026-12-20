-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

-- Formal proofs over `WingModels.QuicInternal`, `WingModels.QuicConnInternal`,
-- `WingModels.QuicPacket`, `WingModels.SecuritySsrf`, `WingModels.SecurityPolicy`,
-- and `WingModels.HttpFreshness`. Pure kernel proofs (zero bv_decide / native axioms).
import WingModels.QuicInternal
import WingModels.QuicConnInternal
import WingModels.QuicPacket
import WingModels.SecuritySsrf
import WingModels.SecurityPolicy
import WingModels.HttpFreshness

namespace WingVerify.QuicHttpSec

open Hiss
open WingModels.QuicInternal
open WingModels.QuicConnInternal
open WingModels.QuicPacket
open WingModels.SecuritySsrf
open WingModels.SecurityPolicy
open WingModels.HttpFreshness

-- ---- QUIC anti-amplification, flow control & stream IDs (RFC 9000) ---------

theorem path_amplification_limit_spec (rx : UInt64) :
    path_amplification_limit rx =
      .ok (if rx > 0xFFFFFFFFFFFFFFFF / 3 then 0xFFFFFFFFFFFFFFFF else rx * 3) := by
  have hd : Hiss.div (0xFFFFFFFFFFFFFFFF : UInt64) 3 =
      .ok ((0xFFFFFFFFFFFFFFFF : UInt64) / 3) := by decide
  unfold path_amplification_limit
  rw [hd]
  simp only [bind, Except.bind, pure, Except.pure]
  split <;> rfl

theorem calc_amplification_limit_matches_internal (rx : UInt64) :
    calc_amplification_limit rx = path_amplification_limit rx := by
  rfl

theorem path_amplification_limit_no_overflow (rx : UInt64)
    (h : rx.toNat ≤ (0xFFFFFFFFFFFFFFFF : UInt64).toNat / 3) :
    ∃ lim, path_amplification_limit rx = .ok lim ∧ lim.toNat = 3 * rx.toNat := by
  rw [path_amplification_limit_spec]
  have hle : rx ≤ 0xFFFFFFFFFFFFFFFF / 3 :=
    UInt64.le_iff_toNat_le.mpr (by simpa [UInt64.toNat_div] using h)
  have hnot : ¬(rx > 0xFFFFFFFFFFFFFFFF / 3) := UInt64.not_lt.mpr hle
  have hmax : (0xFFFFFFFFFFFFFFFF : UInt64).toNat = 2 ^ 64 - 1 := by decide
  have hdiv : (0xFFFFFFFFFFFFFFFF : UInt64).toNat / 3 = 6148914691236517205 := by decide
  refine ⟨rx * 3, by simp only [hnot, ↓reduceIte], ?_⟩
  rw [UInt64.toNat_mul, show (3 : UInt64).toNat = 3 from rfl,
    Nat.mod_eq_of_lt (by omega)]
  omega

theorem is_within_amplification_budget_iff (sent extra lim : UInt64) :
    is_within_amplification_budget sent extra lim = true ↔
      sent.toNat + extra.toNat ≤ lim.toNat := by
  unfold is_within_amplification_budget
  dsimp only [Id.run, pure, Pure.pure]
  have hmax : (0xFFFFFFFFFFFFFFFF : UInt64).toNat = 2 ^ 64 - 1 := by decide
  have hs : sent.toNat < 2 ^ 64 := sent.toBitVec.isLt
  have he : extra.toNat < 2 ^ 64 := extra.toBitVec.isLt
  have hl : lim.toNat < 2 ^ 64 := lim.toBitVec.isLt
  have hsub : (0xFFFFFFFFFFFFFFFF - sent).toNat = 2 ^ 64 - 1 - sent.toNat := by
    rw [UInt64.toNat_sub_of_le _ _ (UInt64.le_iff_toNat_le.mpr (by omega)), hmax]
  by_cases hfit : extra ≤ 0xFFFFFFFFFFFFFFFF - sent
  · have hle_n : extra.toNat ≤ 2 ^ 64 - 1 - sent.toNat := by
      have := UInt64.le_iff_toNat_le.mp hfit; omega
    have hadd : (sent + extra).toNat = sent.toNat + extra.toNat := by
      rw [UInt64.toNat_add, Nat.mod_eq_of_lt (by omega)]
    simp only [hfit, decide_true, Bool.not_true, Bool.false_eq_true, ↓reduceIte,
      decide_eq_true_eq, UInt64.le_iff_toNat_le, hadd]
  · have hgt_n : extra.toNat > 2 ^ 64 - 1 - sent.toNat := by
      have := UInt64.lt_iff_toNat_lt.mp (UInt64.not_le.mp hfit); omega
    simp only [show ¬(0xFFFFFFFFFFFFFFFF - sent ≥ extra) from hfit, decide_false,
      Bool.not_false, ↓reduceIte, Bool.false_eq_true, false_iff]
    omega

theorem calc_unspent_credit_spec (lim consumed : UInt64) :
    (calc_unspent_credit lim consumed).toNat = lim.toNat - consumed.toNat := by
  unfold calc_unspent_credit
  dsimp only [Id.run, pure, Pure.pure]
  split
  · rename_i hnot
    have hle : lim.toNat ≤ consumed.toNat :=
      UInt64.le_iff_toNat_le.mp (UInt64.not_lt.mp (by simpa using hnot))
    change 0 = lim.toNat - consumed.toNat; omega
  · rename_i hgt
    have hlt : consumed.toNat < lim.toNat := UInt64.lt_iff_toNat_lt.mp (by simpa using hgt)
    exact UInt64.toNat_sub_of_le lim consumed (UInt64.le_iff_toNat_le.mpr (by omega))

theorem calc_window_renewal_threshold_zero : calc_window_renewal_threshold 0 = 0 := by
  rfl

theorem calc_window_renewal_threshold_pos (w : UInt64) (hw : w > 0) :
    calc_window_renewal_threshold w ≥ 1 := by
  unfold calc_window_renewal_threshold Hiss.max
  dsimp only [Id.run, pure, Pure.pure]
  have hne : (w == 0) = false := beq_false_of_ne (UInt64.pos_iff_ne_zero.mp hw)
  simp only [hne, Bool.false_eq_true, ↓reduceIte]
  split
  · rename_i hlt; exact UInt64.le_of_lt hlt
  · exact UInt64.le_refl 1

theorem calc_safe_accumulate_bytes_monotone (cur delta : UInt64) :
    cur ≤ calc_safe_accumulate_bytes cur delta := by
  unfold calc_safe_accumulate_bytes
  dsimp only [Id.run, pure, Pure.pure]
  split
  · exact UInt64.le_refl cur
  · rename_i hnot
    exact UInt64.not_lt.mp hnot

theorem is_within_limit_iff (off len lim : UInt64) :
    is_within_limit off len lim = true ↔ off.toNat + len.toNat ≤ lim.toNat := by
  unfold is_within_limit
  dsimp only [Id.run, pure, Pure.pure]
  split
  · rename_i hgt
    have := UInt64.lt_iff_toNat_lt.mp (by simpa using hgt)
    constructor
    · intro h; simp at h
    · intro h; omega
  · rename_i hnot
    have hle : off ≤ lim := UInt64.not_lt.mp (by simpa using hnot)
    have hle_n := UInt64.le_iff_toNat_le.mp hle
    have hsub : (lim - off).toNat = lim.toNat - off.toNat :=
      UInt64.toNat_sub_of_le lim off hle
    simp only [decide_eq_true_eq, UInt64.le_iff_toNat_le, hsub]
    omega

theorem validate_recv_final_size_locked (est new_f bytes_recv consumed : UInt64) :
    validate_recv_final_size true est new_f bytes_recv consumed = true ↔ est = new_f := by
  simp [validate_recv_final_size, Id.run, pure, Pure.pure]

theorem validate_recv_final_size_monotonic (new_f bytes_recv consumed : UInt64) :
    validate_recv_final_size false 0 new_f bytes_recv consumed = true ↔
      new_f ≥ bytes_recv ∧ new_f ≥ consumed := by
  unfold validate_recv_final_size
  dsimp only [Id.run, pure, Pure.pure]
  by_cases h1 : new_f < bytes_recv
  · simp [h1, UInt64.not_le.mpr h1]
  · by_cases h2 : new_f < consumed
    · simp [h1, h2, UInt64.not_le.mpr h2]
    · simp [h1, h2, UInt64.not_lt.mp h1, UInt64.not_lt.mp h2]

theorem int_cbrt_zero : int_cbrt 0 = .ok 0 := by
  rfl

theorem calc_encoded_ack_delay_zero_on_skew (recv now exp : UInt64) (h : now < recv) :
    calc_encoded_ack_delay recv now exp = 0 := by
  unfold calc_encoded_ack_delay
  dsimp only [Id.run, pure, Pure.pure]
  have hnot : ¬(((now > 0) && (recv > 0)) && (now >= recv)) = true := by
    simp only [Bool.and_eq_true, decide_eq_true_eq]
    intro ⟨_, hge⟩
    exact absurd h (UInt64.not_lt.mpr hge)
  simp [hnot]

theorem quic_stream_partitions (id : UInt64) :
    is_client_stream id = !is_server_stream id ∧
    is_bidi_stream id = !is_uni_stream id := by
  unfold is_client_stream is_server_stream is_bidi_stream is_uni_stream
  dsimp only [Id.run, pure, Pure.pure]
  simp only [bne, Bool.not_not]
  exact ⟨trivial, trivial⟩

-- ---- Security: SSRF IPv4, cloud metadata & proxy port classifiers ----------

theorem forbidden_proxy_ports_exact (p : UInt16) :
    is_forbidden_proxy_port p = true ↔ p = 0 ∨ p = 25 ∨ p = 445 ∨ p = 465 ∨ p = 587 := by
  unfold is_forbidden_proxy_port
  dsimp only [Id.run, pure, Pure.pure]
  simp only [Bool.or_eq_true, beq_iff_eq, or_assoc]

theorem udp_amplification_ports_exact (p : UInt16) :
    is_udp_amplification_port p = true ↔
      p = 17 ∨ p = 19 ∨ p = 111 ∨ p = 123 ∨ p = 137 ∨
      p = 161 ∨ p = 389 ∨ p = 1900 ∨ p = 5353 ∨ p = 11211 := by
  unfold is_udp_amplification_port
  dsimp only [Id.run, pure, Pure.pure]
  simp only [Bool.or_eq_true, beq_iff_eq, or_assoc]

theorem private_ipv4_blocks_rfc1918_loopback_linklocal_cgnat (o0 o1 : Int32)
    (h : o0 = 0 ∨ o0 = 10 ∨ o0 = 127 ∨ (o0 = 169 ∧ o1 = 254) ∨
         (o0 = 172 ∧ 16 ≤ o1 ∧ o1 ≤ 31) ∨ (o0 = 192 ∧ o1 = 168) ∨
         (o0 = 198 ∧ (o1 = 18 ∨ o1 = 19)) ∨ (o0 = 100 ∧ 64 ≤ o1 ∧ o1 ≤ 127) ∨
         o0 ≥ 224) :
    is_private_ipv4_octets o0 o1 = true := by
  unfold is_private_ipv4_octets
  dsimp only [Id.run, pure, Pure.pure]
  rcases h with rfl | rfl | rfl | ⟨rfl, rfl⟩ | ⟨rfl, h1, h2⟩ | ⟨rfl, rfl⟩ |
    ⟨rfl, rfl | rfl⟩ | ⟨rfl, h1, h2⟩ | hge <;> simp_all

theorem private_ipv4_4octets_extends_2octets (o0 o1 o2 o3 : Int32)
    (h : is_private_ipv4_octets o0 o1 = true) :
    is_private_ipv4_4octets o0 o1 o2 o3 = true := by
  simp [is_private_ipv4_4octets, h, Id.run, pure, Pure.pure]

theorem cloud_metadata_ipv4_implies_private (o0 o1 o2 o3 : Int32)
    (h : is_cloud_metadata_or_reserved_ipv4_4octets o0 o1 o2 o3 = true) :
    is_private_ipv4_4octets o0 o1 o2 o3 = true := by
  apply private_ipv4_4octets_extends_2octets
  unfold is_cloud_metadata_or_reserved_ipv4_4octets at h
  dsimp only [Id.run, pure, Pure.pure] at h
  simp only [Bool.or_eq_true, Bool.and_eq_true, beq_iff_eq, decide_eq_true_eq] at h
  apply private_ipv4_blocks_rfc1918_loopback_linklocal_cgnat
  rcases h with ((h0 | ⟨h169, h254⟩) | ⟨⟨⟨h100, h100'⟩, _⟩, _⟩) | hge
  · exact Or.inl h0
  · exact Or.inr (Or.inr (Or.inr (Or.inl ⟨h169, h254⟩)))
  · exact Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inl
      ⟨h100, by rw [h100']; decide, by rw [h100']; decide⟩)))))))
  · exact Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr hge)))))))

#guard is_cloud_metadata_or_reserved_ipv4_4octets 169 254 169 254 == true
#guard is_cloud_metadata_or_reserved_ipv4_4octets 100 100 100 200 == true
#guard is_private_ipv4_4octets 192 0 2 1 == true
#guard is_private_ipv4_4octets 198 51 100 7 == true
#guard is_private_ipv4_4octets 203 0 113 42 == true
#guard is_private_ipv4_4octets 8 8 8 8 == false

theorem invalid_ipv4_octet_state_spec (len : Int64) (fz : Bool) (val : Int64) :
    is_invalid_ipv4_octet_state len fz val = true ↔
      len = 0 ∨ (len > 1 ∧ fz = true) ∨ len > 3 ∨ val > 255 := by
  unfold is_invalid_ipv4_octet_state
  dsimp only [Id.run, pure, Pure.pure]
  simp only [Bool.or_eq_true, Bool.and_eq_true, beq_iff_eq, decide_eq_true_eq, or_assoc]

-- ---- HTTP Cache Freshness (RFC 9111 Section 4.2.3) -------------------------

theorem new_cache_timestamps_spec (req resp now : Int64) :
    let ts := new_cache_timestamps req resp now
    ts.request_sec = req ∧ ts.response_sec = resp ∧ ts.now_sec = now ∧
    ts.has_monotonic = false ∧ ts.clock_available = true := by
  simp [new_cache_timestamps, Id.run, pure, Pure.pure]

theorem with_monotonic_sets_flag (ts : CacheTimestamps) (r p n : UInt64) :
    let u := with_monotonic ts r p n
    u.has_monotonic = true ∧ u.request_mono_ns = r ∧ u.response_mono_ns = p ∧
    u.now_mono_ns = n ∧ u.request_sec = ts.request_sec ∧
    u.response_sec = ts.response_sec ∧ u.now_sec = ts.now_sec := by
  simp [with_monotonic, Id.run, pure, Pure.pure]

theorem compute_apparent_age_nonneg (resp date : Int64) :
    compute_apparent_age resp date ≥ 0 := by
  unfold compute_apparent_age Hiss.max
  dsimp only [Id.run, pure, Pure.pure]
  split
  · rename_i hlt; exact Int64.le_of_lt hlt
  · exact Int64.le_refl 0

theorem compute_apparent_age_exact_no_overflow (resp date : Int64)
    (hno : resp.toBitVec.ssubOverflow date.toBitVec = false) :
    (compute_apparent_age resp date).toInt = Max.max 0 (resp.toInt - date.toInt) := by
  unfold compute_apparent_age Hiss.max
  dsimp only [Id.run, pure, Pure.pure]
  have hsub : (resp - date).toInt = resp.toInt - date.toInt := by
    change (resp.toBitVec - date.toBitVec).toInt = resp.toBitVec.toInt - date.toBitVec.toInt
    exact BitVec.toInt_sub_of_not_ssubOverflow (by simp [hno])
  split
  · rename_i hlt
    have hlt_i := Int64.lt_iff_toInt_lt.mp hlt
    rw [hsub] at hlt_i
    have hz : (0 : Int64).toInt = 0 := by decide
    rw [hz] at hlt_i
    rw [hsub]
    omega
  · rename_i hge
    have hge_i := Int64.le_iff_toInt_le.mp (Int64.not_lt.mp hge)
    rw [hsub] at hge_i
    have hz : (0 : Int64).toInt = 0 := by decide
    rw [hz] at hge_i ⊢
    omega

-- REAL BUG WITNESS in http/cache/freshness.goose:100!
-- `compute_apparent_age` uses raw `response_sec - date_sec` instead of `core::sub_sat_i64`
-- (unlike `compute_response_delay` and `compute_resident_time` in the same file).
-- On signed 64-bit overflow, release builds wrap to negative and clamp to 0;
-- debug builds abort.
theorem compute_apparent_age_overflow_bug :
    compute_apparent_age Int64.maxValue (-1) = 0 := by
  decide

end WingVerify.QuicHttpSec
