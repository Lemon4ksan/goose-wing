-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

-- Formal proofs over `WingProofs.Gen.CoreIoPageRing` (generated from core/io/page_ring.goose).
-- Pure kernel proofs (zero bv_decide / native axioms).
import WingProofs.Gen.CoreIoPageRing

namespace WingProofs.CoreIoPageRingProps

open Hiss
open WingProofs.Gen.CoreIoPageRing

#guard ring_advance_cursor 0 100 65536 == .ok 100
#guard ring_advance_cursor 65500 100 65536 == .ok 64
#guard ring_advance_cursor 0xFFFFFFFFFFFFFFFF 0xFFFFFFFFFFFFFFFF 65536 == .ok 65534
#guard ring_advance_cursor 123 456 0 == .ok 0
#guard page_ring_available { capacity := 65536, count := 1000, is_open := true } == 64536
#guard page_ring_available { capacity := 65536, count := 65536, is_open := true } == 0
#guard page_ring_oldest_offset { capacity := 65536, total_written := 100000, is_open := true } == 34464

private theorem cast_u32_u64_toNat (x : UInt32) :
    (Hiss.cast x : UInt64).toNat = x.toNat := by
  have hx : x.toNat < 2 ^ 32 := x.toBitVec.isLt
  change (BitVec.ofInt 64 (x.toNat : Int)).toNat = x.toNat
  rw [BitVec.toNat_ofInt, show ((2 ^ 64 : Nat) : Int) = ((2 ^ 64 : Nat) : Int) from rfl,
    ← Int.natCast_emod, Int.toNat_natCast]
  exact Nat.mod_eq_of_lt (by omega)

private theorem emod_u64_ok (a b : UInt64) (hb : b > 0) :
    Hiss.emod a b = .ok (UInt64.ofNat (a.toNat % b.toNat)) := by
  have hpos : 0 < b.toNat := UInt64.lt_iff_toNat_lt.mp hb
  rw [Hiss.emod_of_ne_zero_uint a b (by simp; omega)]
  apply congrArg Except.ok
  apply UInt64.eq_of_toBitVec_eq; apply BitVec.eq_of_toNat_eq
  change (BitVec.ofInt 64 (Int.emod (a.toNat : Int) (b.toNat : Int))).toNat =
    (a.toNat % b.toNat) % 2 ^ 64
  rw [show Int.emod (a.toNat : Int) (b.toNat : Int) = ((a.toNat % b.toNat : Nat) : Int) from
    (Int.natCast_emod a.toNat b.toNat).symm, BitVec.ofInt_natCast, BitVec.toNat_ofNat]

theorem page_ring_available_closed (pr : PageRingBuffer) (h : pr.is_open = false) :
    page_ring_available pr = 0 := by
  simp [page_ring_available, h, Id.run, pure, Pure.pure]

theorem page_ring_available_full (pr : PageRingBuffer)
    (h : pr.count ≥ (Hiss.cast pr.capacity : UInt64)) :
    page_ring_available pr = 0 := by
  unfold page_ring_available
  dsimp only [Id.run, pure, Pure.pure]
  have hnot : ¬(pr.count < (Hiss.cast pr.capacity : UInt64)) := UInt64.not_lt.mpr h
  simp only [decide_eq_false hnot, Bool.and_false, Bool.not_false, ↓reduceIte]

theorem page_ring_available_bounds (pr : PageRingBuffer) :
    0 ≤ (page_ring_available pr).toInt ∧
    (page_ring_available pr).toInt ≤ (pr.capacity.toNat : Int) := by
  unfold page_ring_available
  dsimp only [Id.run, pure, Pure.pure]
  have hcap : (Hiss.cast pr.capacity : UInt64).toNat = pr.capacity.toNat :=
    cast_u32_u64_toNat pr.capacity
  have hcap32 : pr.capacity.toNat < 2 ^ 32 := pr.capacity.toBitVec.isLt
  by_cases hcond : pr.is_open && (pr.count < (Hiss.cast pr.capacity : UInt64))
  · simp only [hcond, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
    simp only [Bool.and_eq_true, decide_eq_true_eq] at hcond
    have hlt : pr.count.toNat < pr.capacity.toNat := by
      have := UInt64.lt_iff_toNat_lt.mp hcond.2; omega
    have hsub : ((Hiss.cast pr.capacity : UInt64) - pr.count).toNat =
        pr.capacity.toNat - pr.count.toNat := by
      rw [UInt64.toNat_sub_of_le _ _ (UInt64.le_of_lt hcond.2), hcap]
    have hcast : ((Hiss.cast ((Hiss.cast pr.capacity : UInt64) - pr.count) : Int64)).toInt =
        ((pr.capacity.toNat - pr.count.toNat : Nat) : Int) := by
      change (BitVec.ofInt 64 (((Hiss.cast pr.capacity : UInt64) - pr.count).toNat : Int)).toInt = _
      rw [hsub, BitVec.ofInt_natCast]
      exact int64_toInt_ofNat_lt (by omega)
    rw [hcast]
    omega
  · simp only [Bool.eq_false_iff.mpr hcond, Bool.not_false, ↓reduceIte]
    change (0 : Int) ≤ (0 : Int) ∧ (0 : Int) ≤ (pr.capacity.toNat : Int)
    omega

theorem page_ring_oldest_offset_closed (pr : PageRingBuffer) (h : pr.is_open = false) :
    page_ring_oldest_offset pr = 0 := by
  simp [page_ring_oldest_offset, h, Id.run, pure, Pure.pure]

theorem page_ring_oldest_offset_le_total (pr : PageRingBuffer) :
    page_ring_oldest_offset pr ≤ pr.total_written := by
  unfold page_ring_oldest_offset
  dsimp only [Id.run, pure, Pure.pure]
  by_cases hcond : pr.is_open && (pr.capacity > 0)
  · simp only [hcond, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
    by_cases hle : pr.total_written ≤ (Hiss.cast pr.capacity : UInt64)
    · simp only [hle, ↓reduceIte]
      exact UInt64.le_iff_toNat_le.mpr (Nat.zero_le _)
    · simp only [hle, ↓reduceIte]
      have hgt : (Hiss.cast pr.capacity : UInt64) ≤ pr.total_written :=
        UInt64.le_of_lt (UInt64.not_le.mp hle)
      apply UInt64.le_iff_toNat_le.mpr
      rw [UInt64.toNat_sub_of_le pr.total_written _ hgt]
      exact Nat.sub_le _ _
  · simp only [Bool.eq_false_iff.mpr hcond, Bool.not_false, ↓reduceIte]
    exact UInt64.le_iff_toNat_le.mpr (Nat.zero_le _)

theorem page_ring_oldest_offset_window (pr : PageRingBuffer)
    (hopen : pr.is_open = true) (hcap : pr.capacity > 0) :
    pr.total_written.toNat - (page_ring_oldest_offset pr).toNat ≤ pr.capacity.toNat := by
  unfold page_ring_oldest_offset
  dsimp only [Id.run, pure, Pure.pure]
  have hcast := cast_u32_u64_toNat pr.capacity
  simp only [hopen, hcap, decide_true, Bool.and_true, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
  by_cases hle : pr.total_written ≤ (Hiss.cast pr.capacity : UInt64)
  · simp only [hle, ↓reduceIte]
    have hn := UInt64.le_iff_toNat_le.mp hle
    change pr.total_written.toNat - 0 ≤ pr.capacity.toNat
    omega
  · simp only [hle, ↓reduceIte]
    have hgt := UInt64.le_of_lt (UInt64.not_le.mp hle)
    have hgn := UInt64.le_iff_toNat_le.mp hgt
    rw [UInt64.toNat_sub_of_le pr.total_written _ hgt, hcast]
    omega

theorem page_ring_clear_spec (pr : PageRingBuffer) :
    let r := page_ring_clear pr
    r.head = 0 ∧ r.tail = 0 ∧ r.count = 0 ∧ r.total_written = 0 ∧
    r.handle = pr.handle ∧ r.capacity = pr.capacity ∧ r.is_open = pr.is_open := by
  simp [page_ring_clear, Id.run, pure, Pure.pure]

theorem page_ring_clear_idempotent (pr : PageRingBuffer) :
    page_ring_clear (page_ring_clear pr) = page_ring_clear pr := by
  rfl

theorem ring_advance_cursor_zero_cap (pos delta : UInt64) :
    ring_advance_cursor pos delta 0 = .ok 0 := by
  unfold ring_advance_cursor
  simp [pure, Except.pure]

theorem ring_advance_cursor_exact (pos delta : UInt64) (cap : UInt32) (hcap : cap > 0) :
    ring_advance_cursor pos delta cap =
      .ok (UInt64.ofNat ((pos.toNat + delta.toNat) % cap.toNat)) := by
  unfold ring_advance_cursor
  have hcast := cast_u32_u64_toNat cap
  have hcap32 : cap.toNat < 2 ^ 32 := cap.toBitVec.isLt
  have hpos32 : 0 < cap.toNat := UInt32.lt_iff_toNat_lt.mp hcap
  have h0u64 : (0 : UInt64).toNat = 0 := rfl
  have hcap64 : (Hiss.cast cap : UInt64) > 0 := UInt64.lt_iff_toNat_lt.mpr (by omega)
  have hm1 := emod_u64_ok pos (Hiss.cast cap : UInt64) hcap64
  have hm2 := emod_u64_ok delta (Hiss.cast cap : UInt64) hcap64
  simp only [hcap, decide_true, Bool.not_true, Bool.false_eq_true, ↓reduceIte,
    hm1, hm2, bind, Except.bind]
  have h1_lt : pos.toNat % cap.toNat < cap.toNat := Nat.mod_lt _ hpos32
  have h2_lt : delta.toNat % cap.toNat < cap.toNat := Nat.mod_lt _ hpos32
  have hr1 : (UInt64.ofNat (pos.toNat % (Hiss.cast cap : UInt64).toNat)).toNat =
      pos.toNat % cap.toNat := by
    rw [hcast, UInt64.toNat_ofNat']
    exact Nat.mod_eq_of_lt (by change pos.toNat % cap.toNat < 2 ^ 64; omega)
  have hr2 : (UInt64.ofNat (delta.toNat % (Hiss.cast cap : UInt64).toNat)).toNat =
      delta.toNat % cap.toNat := by
    rw [hcast, UInt64.toNat_ofNat']
    exact Nat.mod_eq_of_lt (by change delta.toNat % cap.toNat < 2 ^ 64; omega)
  have hsum_no_ovf :
      (UInt64.ofNat (pos.toNat % (Hiss.cast cap : UInt64).toNat) +
       UInt64.ofNat (delta.toNat % (Hiss.cast cap : UInt64).toNat)).toNat =
      pos.toNat % cap.toNat + delta.toNat % cap.toNat := by
    rw [UInt64.toNat_add, hr1, hr2]
    exact Nat.mod_eq_of_lt (by change pos.toNat % cap.toNat + delta.toNat % cap.toNat < 2 ^ 64; omega)
  rw [emod_u64_ok _ (Hiss.cast cap : UInt64) hcap64, hsum_no_ovf, hcast]
  congr 2
  exact (Nat.add_mod pos.toNat delta.toNat cap.toNat).symm

theorem ring_advance_cursor_in_bounds (pos delta : UInt64) (cap : UInt32) (hcap : cap > 0) :
    ∃ next, ring_advance_cursor pos delta cap = .ok next ∧ next.toNat < cap.toNat := by
  rw [ring_advance_cursor_exact pos delta cap hcap]
  have hcap32 : cap.toNat < 2 ^ 32 := cap.toBitVec.isLt
  have hpos32 : 0 < cap.toNat := UInt32.lt_iff_toNat_lt.mp hcap
  have hmlt : (pos.toNat + delta.toNat) % cap.toNat < cap.toNat := Nat.mod_lt _ hpos32
  refine ⟨_, rfl, ?_⟩
  rw [UInt64.toNat_ofNat', Nat.mod_eq_of_lt (by change (pos.toNat + delta.toNat) % cap.toNat < 2 ^ 64; omega)]
  exact hmlt

theorem ring_advance_cursor_total (pos delta : UInt64) (cap : UInt32) :
    ∃ next, ring_advance_cursor pos delta cap = .ok next := by
  by_cases hcap : cap > 0
  · obtain ⟨n, hn, _⟩ := ring_advance_cursor_in_bounds pos delta cap hcap
    exact ⟨n, hn⟩
  · have hz : cap = 0 := by
      have h0 : (0 : UInt32).toNat = 0 := rfl
      have hle := UInt32.le_iff_toNat_le.mp (UInt32.not_lt.mp hcap)
      exact UInt32.eq_of_toBitVec_eq (BitVec.eq_of_toNat_eq (by change cap.toNat = 0; omega))
    subst hz
    exact ⟨0, ring_advance_cursor_zero_cap pos delta⟩

end WingProofs.CoreIoPageRingProps
