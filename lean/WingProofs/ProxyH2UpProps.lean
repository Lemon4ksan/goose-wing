-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

import Hiss
import WingProofs.Gen.ProxyH2Up

namespace WingProofs.ProxyH2UpProps

open Hiss
open WingProofs.Gen.ProxyH2Up

private theorem forIn_zipIdx_find (xs : List (H2UpstreamPoolEntry × Nat)) (cid : Int32) :
    ForIn.forIn (m := Id) xs ((none : Option Int64), ()) (fun p _ =>
      if p.1.in_use && (p.1.conn_id == cid) then pure (ForInStep.done (some (Int64.ofNat p.2), ()))
      else pure (ForInStep.yield (none, ()))) =
    pure (match xs.find? (fun p => p.1.in_use && (p.1.conn_id == cid)) with
      | some p => some (Int64.ofNat p.2)
      | none => none, ()) := by
  induction xs with
  | nil => rfl
  | cons x xs ih =>
    cases h : (x.1.in_use && (x.1.conn_id == cid))
    · simp only [List.forIn_cons, List.find?_cons, h, Bool.false_eq_true, ite_false]
      exact ih
    · simp only [List.forIn_cons, List.find?_cons, h, ite_true]; rfl

theorem find_h2_pool_entry_empty (cid : Int32) :
    find_h2_pool_entry { entries := #[] } cid = -1 := by
  unfold find_h2_pool_entry
  simp [Id.run, pure, Pure.pure, Bind.bind]

theorem find_h2_pool_entry_iff_find (h2p : H2UpstreamPool) (cid : Int32) :
    find_h2_pool_entry h2p cid =
      match h2p.entries.zipIdx.toList.find? (fun p => p.1.in_use && (p.1.conn_id == cid)) with
      | some p => Int64.ofNat p.2
      | none => -1 := by
  unfold find_h2_pool_entry
  rw [← Array.forIn_toList, forIn_zipIdx_find]
  cases h2p.entries.zipIdx.toList.find? _ <;> simp [Id.run, pure, Pure.pure, Bind.bind]

theorem find_h2_pool_entry_none_if_unused (h2p : H2UpstreamPool) (cid : Int32)
    (hall : ∀ e ∈ h2p.entries.toList, e.in_use = false) :
    find_h2_pool_entry h2p cid = -1 := by
  rw [find_h2_pool_entry_iff_find]
  have hnone : h2p.entries.zipIdx.toList.find? (fun p => p.1.in_use && (p.1.conn_id == cid)) = none := by
    rw [List.find?_eq_none]
    intro p hp
    have hmem : p.1 ∈ h2p.entries.toList := by
      have hp' : p ∈ h2p.entries.toList.zipIdx := by
        simpa [Array.toList_zipIdx] using hp
      rcases List.mem_zipIdx hp' with ⟨_, hlt, heq⟩
      simp only [Nat.sub_zero] at heq
      rw [heq]
      exact List.getElem_mem _
    simp [hall p.1 hmem]
  rw [hnone]

theorem find_h2_pool_entry_bounds (h2p : H2UpstreamPool) (cid : Int32)
    (hlen : h2p.entries.size < 2 ^ 63) :
    find_h2_pool_entry h2p cid = -1 ∨
    (0 ≤ (find_h2_pool_entry h2p cid).toInt ∧
     (find_h2_pool_entry h2p cid).toInt < (h2p.entries.size : Int)) := by
  rw [find_h2_pool_entry_iff_find]
  cases hf : h2p.entries.zipIdx.toList.find? (fun p => p.1.in_use && (p.1.conn_id == cid)) with
  | none => left; rfl
  | some p =>
    right
    dsimp only
    have hmem : p ∈ h2p.entries.toList.zipIdx := by
      simpa [Array.toList_zipIdx] using List.mem_of_find?_eq_some hf
    have hlt : p.2 < h2p.entries.size := by
      rcases List.mem_zipIdx hmem with ⟨_, hlt, _⟩
      simpa using hlt
    have hto : (Int64.ofNat p.2).toInt = (p.2 : Int) := by
      rw [Int64.toInt, BitVec.toInt_eq_toNat_bmod]
      change Int.bmod ((p.2 % 2 ^ 64 : Nat) : Int) (2 ^ 64) = (p.2 : Int)
      rw [Nat.mod_eq_of_lt (by omega), Int.bmod_eq_of_le (by omega) (by omega)]
    omega

end WingProofs.ProxyH2UpProps
