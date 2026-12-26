-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

import WingProofs.Gen.SecurityCryptoJar

/-!
Pure-kernel formal proofs for `security/crypto_jar.goose` (`WingProofs.Gen.SecurityCryptoJar`).

Proves `KeyStore` active-key selection, revocation exclusion, and key-rotation invariants:
- `active_key` fails closed on out-of-bounds `active_idx` or revoked slots, and returns the exact
  active slot when in-bounds and unrevoked.
- `find_key` NEVER returns a revoked key, and succeeds iff an unrevoked key with matching `key_id`
  exists in `store.keys`.
- `needs_rotation` exact predicate across negative timestamps, revoked keys, non-expiring keys,
  expired keys, and the 24-hour (`86400 s`) pre-expiry rotation window.
-/

namespace WingProofs.SecurityCryptoJarProps

open Hiss
open WingProofs.Gen.SecurityCryptoJar

-- `active_key` fails closed whenever `active_idx` is negative or out of bounds.
theorem active_key_oob_fails (store : KeyStore) (hsz : store.keys.size < 2 ^ 63)
    (hoob : store.active_idx.toInt < 0 ∨ (store.keys.size : Int) ≤ store.active_idx.toInt) :
    active_key store = .ok (({ } : KeySlot), false) := by
  unfold active_key
  have hlen : (Hiss.len store.keys).toInt = (store.keys.size : Int) := Hiss.int64_len_toInt store.keys hsz
  have hnot : (decide (store.active_idx ≥ 0) && decide (store.active_idx < Hiss.len store.keys)) = false := by
    cases hc : (decide (store.active_idx ≥ 0) && decide (store.active_idx < Hiss.len store.keys))
    · rfl
    · exfalso; simp only [Bool.and_eq_true, decide_eq_true_eq] at hc
      have h1 := Int64.le_iff_toInt_le.mp hc.1
      have h2 := Int64.lt_iff_toInt_lt.mp hc.2
      change (0 : Int) ≤ _ at h1; rw [hlen] at h2
      omega
  simp [hnot, pure, Except.pure]

-- `active_key` returns `(slot, true)` iff `active_idx` is in bounds and `slot.revoked = false`,
-- and fails closed with `({}, false)` if the active slot is revoked.
theorem active_key_in_bounds_exact (store : KeyStore) (i : Nat)
    (hsz : store.keys.size < 2 ^ 63) (hi : i < store.keys.size)
    (hidx : store.active_idx.toInt = (i : Int)) :
    active_key store =
      if store.keys[i].revoked then .ok (({ } : KeySlot), false)
      else .ok (store.keys[i], true) := by
  unfold active_key
  have hlen : (Hiss.len store.keys).toInt = (store.keys.size : Int) := Hiss.int64_len_toInt store.keys hsz
  have hok : (decide (store.active_idx ≥ 0) && decide (store.active_idx < Hiss.len store.keys)) = true := by
    simp only [Bool.and_eq_true, decide_eq_true_eq]
    exact ⟨Int64.le_iff_toInt_le.mpr (by change (0 : Int) ≤ _; omega),
      Int64.lt_iff_toInt_lt.mpr (by rw [hlen]; omega)⟩
  have hnat : store.active_idx.toInt.toNat = i := by omega
  have hget : Hiss.get store.keys store.active_idx = .ok store.keys[i] := by
    rw [Hiss.get_of_bounds store.keys store.active_idx (by omega) (by omega)]
    congr 1; simp [hnat]
  simp only [hok, Bool.not_true, Bool.false_eq_true, ↓reduceIte, hget, bind, Except.bind,
    pure, Except.pure]
  cases store.keys[i].revoked <;> simp

private theorem find_key_list_spec (l : List KeySlot) (kid : UInt32) :
    let res := Id.run do
      for k in l do
        if (k.key_id == kid) && (!k.revoked) then
          return (k, true)
      return (({ } : KeySlot), false)
    (res.2 = true ↔ ∃ k ∈ l, k.key_id = kid ∧ k.revoked = false) ∧
    (res.2 = true → res.1 ∈ l ∧ res.1.key_id = kid ∧ res.1.revoked = false) := by
  induction l with
  | nil =>
    simp [Id.run, List.forIn_nil, bind, pure, Pure.pure]
  | cons x xs ih =>
    by_cases hmatch : x.key_id = kid ∧ x.revoked = false
    · have hb : ((x.key_id == kid) && (!x.revoked)) = true := by simp [hmatch.1, hmatch.2]
      have hlhs : (Id.run do
        for k in x :: xs do
          if (k.key_id == kid) && (!k.revoked) then
            return (k, true)
        return (({ } : KeySlot), false)) = (x, true) := by
        simp only [Id.run, List.forIn_cons, hb, ↓reduceIte, bind, pure, Pure.pure]
      dsimp only
      rw [hlhs]
      exact ⟨⟨fun _ => ⟨x, List.mem_cons_self .., hmatch⟩, fun _ => rfl⟩,
        fun _ => ⟨List.mem_cons_self .., hmatch⟩⟩
    · have hb : ((x.key_id == kid) && (!x.revoked)) = false := by
        cases hc : ((x.key_id == kid) && (!x.revoked))
        · rfl
        · exfalso; simp only [Bool.and_eq_true, beq_iff_eq, Bool.not_eq_true'] at hc
          exact hmatch hc
      have hlhs : (Id.run do
        for k in x :: xs do
          if (k.key_id == kid) && (!k.revoked) then
            return (k, true)
        return (({ } : KeySlot), false)) = (Id.run do
        for k in xs do
          if (k.key_id == kid) && (!k.revoked) then
            return (k, true)
        return (({ } : KeySlot), false)) := by
        simp only [Id.run, List.forIn_cons, hb, Bool.false_eq_true, ↓reduceIte, bind, pure, Pure.pure]
      dsimp only at ih ⊢
      rw [hlhs]
      refine ⟨?_, ?_⟩
      · rw [ih.1]
        constructor
        · rintro ⟨k, hk, hkm⟩; exact ⟨k, List.mem_cons_of_mem x hk, hkm⟩
        · rintro ⟨k, hk, hkm⟩
          rcases List.mem_cons.mp hk with rfl | htail
          · exact absurd hkm hmatch
          · exact ⟨k, htail, hkm⟩
      · intro ht
        obtain ⟨hmem, hkm⟩ := ih.2 ht
        exact ⟨List.mem_cons_of_mem x hmem, hkm⟩

-- `find_key` never returns a revoked key, and succeeds iff a matching unrevoked key is present.
theorem find_key_spec (store : KeyStore) (kid : UInt32) :
    ((find_key store kid).2 = true ↔ ∃ k ∈ store.keys.toList, k.key_id = kid ∧ k.revoked = false) ∧
    ((find_key store kid).2 = true →
      (find_key store kid).1 ∈ store.keys.toList ∧
      (find_key store kid).1.key_id = kid ∧
      (find_key store kid).1.revoked = false) := by
  unfold find_key
  rw [← Array.forIn_toList (m := Id)]
  exact find_key_list_spec store.keys.toList kid

-- `needs_rotation` exact specification across all timestamp, revocation, and expiry regimes.
theorem needs_rotation_exact (slot : KeySlot) (now_sec : Int64) :
    (now_sec < 0 → needs_rotation slot now_sec = false) ∧
    (0 ≤ now_sec → slot.revoked = true → needs_rotation slot now_sec = true) ∧
    (0 ≤ now_sec → slot.revoked = false → slot.expires_at_sec ≤ 0 →
      needs_rotation slot now_sec = false) ∧
    (0 ≤ now_sec → slot.revoked = false → 0 < slot.expires_at_sec →
      (needs_rotation slot now_sec = true ↔
        slot.expires_at_sec ≤ now_sec ∨ sub_sat_i64 slot.expires_at_sec now_sec ≤ 86400)) := by
  unfold needs_rotation
  dsimp only [Id.run, pure, Pure.pure]
  refine ⟨?_, ?_, ?_, ?_⟩
  · intro hlt
    have hf : decide (now_sec ≥ 0) = false := decide_eq_false (Int64.not_le.mpr hlt)
    simp [hf]
  · intro hge hrev
    simp [hge, hrev]
  · intro hge hnrev hexp
    have hf : decide (slot.expires_at_sec > 0) = false := decide_eq_false (Int64.not_lt.mpr hexp)
    simp [hge, hnrev, hf]
  · intro hge hnrev hexp
    have ht : decide (slot.expires_at_sec > 0) = true := decide_eq_true hexp
    simp only [hge, decide_true, Bool.not_true, Bool.false_eq_true, ↓reduceIte, hnrev, ht]
    by_cases hnow : slot.expires_at_sec ≤ now_sec
    · simp [hnow]
    · simp [hnow]

-- Constructors preserve the store and cipher-mode fields directly.
theorem jar_constructors_preserve_fields (store : KeyStore) (use_hkdf_aes : Bool) :
    (new_private_jar store use_hkdf_aes).store = store ∧
    (new_private_jar store use_hkdf_aes).use_hkdf_aes = use_hkdf_aes ∧
    (new_signed_jar store).store = store :=
  ⟨rfl, rfl, rfl⟩

#guard active_key ({ keys := #[] } : KeyStore) == .ok (({ } : KeySlot), false)
#guard active_key ({ keys := #[{ key_id := 7, revoked := true }], active_idx := 0 } : KeyStore) == .ok (({ } : KeySlot), false)
#guard (active_key ({ keys := #[{ key_id := 7, revoked := false }], active_idx := 0 } : KeyStore) |>.map Prod.snd) == .ok true
#guard (find_key ({ keys := #[{ key_id := 7, revoked := true }, { key_id := 7, revoked := false }] } : KeyStore) 7).2 == true
#guard needs_rotation { revoked := true } 100 == true
#guard needs_rotation { revoked := true } (-1) == false
#guard needs_rotation { revoked := false, expires_at_sec := 0 } 100 == false
#guard needs_rotation { revoked := false, expires_at_sec := 100000 } 100000 == true

end WingProofs.SecurityCryptoJarProps
