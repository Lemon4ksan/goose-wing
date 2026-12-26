-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

-- Pure-kernel formal proofs over `WingProofs.Gen.ProxyHeaders`
-- (translated from goose-wing/proxy/headers_internal.goose, RFC 9110 §5.6.5/§7.6.3/§7.8, RFC 9113 §8.3, RFC 9875).
import WingProofs.Gen.ProxyHeaders

namespace WingProofs.ProxyHeadersProps

open Hiss
open WingProofs.Gen.ProxyHeaders

#guard is_standard_h2_request_pseudo ":method".toUTF8.data == true
#guard is_standard_h2_request_pseudo ":scheme".toUTF8.data == true
#guard is_standard_h2_request_pseudo ":authority".toUTF8.data == true
#guard is_standard_h2_request_pseudo ":path".toUTF8.data == true
#guard is_standard_h2_request_pseudo ":protocol".toUTF8.data == true
#guard is_standard_h2_request_pseudo ":status".toUTF8.data == false
#guard is_standard_h2_request_pseudo "host".toUTF8.data == false
#guard is_standard_h2_request_pseudo ":METHOD".toUTF8.data == false
#guard is_cache_group_header "Cache-Groups".toUTF8.data == .ok true
#guard is_cache_group_header "CACHE-GROUP-INVALIDATION".toUTF8.data == .ok true
#guard is_cache_group_header "Cache-Control".toUTF8.data == .ok false
#guard has_balanced_via_comments "1.1 edge (gw, 1.1 wing), 1.1 backend".toUTF8.data == .ok true
#guard has_balanced_via_comments "1.1 edge (unclosed".toUTF8.data == .ok false
#guard has_balanced_via_comments "1.1 edge )extra".toUTF8.data == .ok false
#guard has_balanced_via_comments "1.1 edge (esc \\) ok)".toUTF8.data == .ok true
#guard has_balanced_via_comments "1.1 edge (dangling \\".toUTF8.data == .ok false
#guard find_next_via_comma "1.1 edge (a, b), 1.1 wing".toUTF8.data == .ok 15
#guard is_valid_accel_redirect_target "/internal/file.bin".toUTF8.data == .ok true
#guard is_valid_accel_redirect_target "//evil.com/path".toUTF8.data == .ok false
#guard is_valid_accel_redirect_target "http://evil.com/path".toUTF8.data == .ok false
#guard is_valid_accel_redirect_target "/bad\r\npath".toUTF8.data == .ok false
#guard should_forward_ws_upgrade_field "Sec-WebSocket-Key".toUTF8.data { upgrade_policy := UpgradePolicy.AllowWebSocket } true == .ok true

theorem is_standard_h2_request_pseudo_iff (name : Array UInt8) :
    is_standard_h2_request_pseudo name = true ↔
      name = ":method".toUTF8.data ∨
      name = ":scheme".toUTF8.data ∨
      name = ":authority".toUTF8.data ∨
      name = ":path".toUTF8.data ∨
      name = ":protocol".toUTF8.data := by
  unfold is_standard_h2_request_pseudo
  simp only [Id.run, pure, Pure.pure, Bool.or_eq_true, beq_iff_eq]
  have h1 : (#[58, 109, 101, 116, 104, 111, 100] : Array UInt8) = ":method".toUTF8.data := by decide
  have h2 : (#[58, 115, 99, 104, 101, 109, 101] : Array UInt8) = ":scheme".toUTF8.data := by decide
  have h3 : (#[58, 97, 117, 116, 104, 111, 114, 105, 116, 121] : Array UInt8) = ":authority".toUTF8.data := by decide
  have h4 : (#[58, 112, 97, 116, 104] : Array UInt8) = ":path".toUTF8.data := by decide
  have h5 : (#[58, 112, 114, 111, 116, 111, 99, 111, 108] : Array UInt8) = ":protocol".toUTF8.data := by decide
  rw [h1, h2, h3, h4, h5]
  simp only [or_assoc]

theorem is_standard_h2_request_pseudo_never_status :
    is_standard_h2_request_pseudo ":status".toUTF8.data = false := by
  decide

theorem should_forward_ws_upgrade_strip_blocks (name : Array UInt8) (cfg : Config) (allow : Bool)
    (h : cfg.upgrade_policy = UpgradePolicy.Strip ∨ allow = false) :
    should_forward_ws_upgrade_field name cfg allow = .ok false := by
  unfold should_forward_ws_upgrade_field
  rcases h with hst | hal
  · simp [hst, pure, Except.pure]
  · simp [hal, pure, Except.pure]

theorem should_forward_ws_upgrade_upgrade_header_stripped (cfg : Config)
    (hpol : cfg.upgrade_policy = UpgradePolicy.AllowWebSocket)
    (hstrip : cfg.strip_hop_by_hop = true) :
    should_forward_ws_upgrade_field "Upgrade".toUTF8.data cfg true = .ok false := by
  unfold should_forward_ws_upgrade_field
  have hnsw : starts_with_fold "Upgrade".toUTF8.data
      (#[115, 101, 99, 45, 119, 101, 98, 115, 111, 99, 107, 101, 116, 45] : Array UInt8) =
      .ok false := by decide
  simp only [hpol, hstrip, hnsw, beq_self_eq_true, Bool.and_self, Bool.not_true,
    Bool.false_eq_true, ite_false, Hiss.bind_ok, pure, Except.pure]

theorem should_forward_ws_upgrade_sec_ws_forwarded (cfg : Config)
    (hpol : cfg.upgrade_policy = UpgradePolicy.AllowWebSocket) :
    should_forward_ws_upgrade_field "sec-websocket-key".toUTF8.data cfg true = .ok true ∧
    should_forward_ws_upgrade_field "sec-websocket-version".toUTF8.data cfg true = .ok true ∧
    should_forward_ws_upgrade_field "sec-websocket-protocol".toUTF8.data cfg true = .ok true ∧
    should_forward_ws_upgrade_field "sec-websocket-extensions".toUTF8.data cfg true = .ok true := by
  unfold should_forward_ws_upgrade_field
  have h1 : starts_with_fold "sec-websocket-key".toUTF8.data
      (#[115, 101, 99, 45, 119, 101, 98, 115, 111, 99, 107, 101, 116, 45] : Array UInt8) = .ok true := by decide
  have h2 : starts_with_fold "sec-websocket-version".toUTF8.data
      (#[115, 101, 99, 45, 119, 101, 98, 115, 111, 99, 107, 101, 116, 45] : Array UInt8) = .ok true := by decide
  have h3 : starts_with_fold "sec-websocket-protocol".toUTF8.data
      (#[115, 101, 99, 45, 119, 101, 98, 115, 111, 99, 107, 101, 116, 45] : Array UInt8) = .ok true := by decide
  have h4 : starts_with_fold "sec-websocket-extensions".toUTF8.data
      (#[115, 101, 99, 45, 119, 101, 98, 115, 111, 99, 107, 101, 116, 45] : Array UInt8) = .ok true := by decide
  simp only [hpol, h1, h2, h3, h4, beq_self_eq_true, Bool.and_self, Bool.not_true,
    Bool.false_eq_true, ite_false, ite_true, Hiss.bind_ok, pure, Except.pure, and_self]

theorem is_valid_h1_request_target_rejects_empty :
    is_valid_h1_request_target #[] = false := by
  decide

private theorem forIn_list_bool_guard {α : Type} (xs : List α) (P : α → Bool) :
    ForIn.forIn (m := Id) xs ((none : Option Bool), ()) (fun b _ =>
      if !P b then pure (ForInStep.done (some false, ()))
      else pure (ForInStep.yield (none, ()))) =
    pure (if xs.all P then none else some false, ()) := by
  induction xs with
  | nil => rfl
  | cons x xs ih =>
    cases hpx : P x
    · simp only [List.forIn_cons, List.all_cons, hpx, Bool.not_false, ite_true, Bool.false_and]
      rfl
    · simp only [List.forIn_cons, List.all_cons, hpx, Bool.not_true, Bool.false_eq_true, ite_false,
        Bool.true_and]
      exact ih

theorem is_valid_h1_request_target_iff (t : Array UInt8) (hsz : t.size < 2 ^ 63) :
    is_valid_h1_request_target t = true ↔
      0 < t.size ∧ ∀ i (hi : i < t.size), 0x20 < t[i] ∧ t[i] ≠ 0x7F := by
  unfold is_valid_h1_request_target
  have hlen : (Hiss.len t).toInt = (t.size : Int) := int64_len_toInt t hsz
  by_cases h0 : t.size = 0
  · have hng : ¬ ((Hiss.len t) > 0) := by
      intro hl
      have := Int64.lt_iff_toInt_lt.mp hl
      have hz : (0 : Int64).toInt = 0 := by decide
      omega
    simp [hng, h0, Id.run, pure, Pure.pure]
  · have hpos : (Hiss.len t) > 0 := Int64.lt_iff_toInt_lt.mpr (by
      have hz : (0 : Int64).toInt = 0 := by decide
      omega)
    simp only [hpos, decide_true, Bool.not_true, Bool.false_eq_true, ite_false]
    rw [← Array.forIn_toList, forIn_list_bool_guard]
    cases hall : t.toList.all (fun b => (b > 0x20) && (b != 0x7F))
    · simp only [Id.run, pure, Pure.pure, Bind.bind, Bool.false_eq_true, ite_false, false_iff]
      intro ⟨_, hall_i⟩
      have htrue : t.toList.all (fun b => (b > 0x20) && (b != 0x7F)) = true := by
        rw [List.all_eq_true]
        intro b hb
        obtain ⟨i, hi, rfl⟩ := Array.mem_iff_getElem.mp (Array.mem_toList_iff.mp hb)
        have ⟨h1, h2⟩ := hall_i i hi
        simp [h1, h2]
      rw [htrue] at hall; cases hall
    · simp only [Id.run, pure, Pure.pure, Bind.bind, ite_true, true_iff]
      refine ⟨by omega, fun i hi => ?_⟩
      have hb := List.all_eq_true.mp hall t[i] (Array.mem_toList_iff.mpr (Array.getElem_mem hi))
      simp only [Bool.and_eq_true, decide_eq_true_eq, bne_iff_ne, gt_iff_lt] at hb
      exact hb

private theorem or_mul256_eq_add_le (u v : Nat) (hu : u < 256) :
    u ||| (v * 256) = u + v * 256 := by
  apply Nat.eq_of_testBit_eq
  intro k
  rw [Nat.testBit_or]
  by_cases hk : k < 8
  · have hpow8 : 256 = 2 ^ k * (2 * 2 ^ (7 - k)) := by
      have h1 : 2 ^ k * (2 * 2 ^ (7 - k)) = 2 ^ (k + (1 + (7 - k))) := by
        rw [Nat.pow_add, Nat.pow_add, Nat.pow_one]
      rw [h1, show k + (1 + (7 - k)) = 8 by omega]
    have hfac : v * 256 = 2 ^ k * (2 * (v * 2 ^ (7 - k))) := by
      rw [hpow8]
      rw [Nat.mul_left_comm v (2 ^ k), Nat.mul_left_comm v 2]
    have h1 : (v * 256).testBit k = false := by
      rw [Nat.testBit, Nat.shiftRight_eq_div_pow, hfac, Nat.mul_div_right _ (Nat.two_pow_pos k)]
      have hmod : (2 * (v * 2 ^ (7 - k))) % 2 = 0 := by omega
      rw [Nat.and_comm, Nat.and_one_is_mod, hmod]; rfl
    have h2 : (u + v * 256).testBit k = u.testBit k := by
      rw [Nat.testBit, Nat.testBit, Nat.shiftRight_eq_div_pow, Nat.shiftRight_eq_div_pow,
        Nat.add_comm u (v * 256), hfac, Nat.mul_add_div (Nat.two_pow_pos k)]
      rw [Nat.and_comm 1, Nat.and_comm 1, Nat.and_one_is_mod, Nat.and_one_is_mod]
      have hmod : (2 * (v * 2 ^ (7 - k)) + u / 2 ^ k) % 2 = (u / 2 ^ k) % 2 := by omega
      rw [hmod]
    rw [h1, Bool.or_false, h2]
  · have hpow256 : 256 ≤ 2 ^ k := by
      have h1 : 2 ^ 8 ≤ 2 ^ k := Nat.pow_le_pow_right (by omega) (by omega)
      exact h1
    have h1 : u.testBit k = false := by
      rw [Nat.testBit, Nat.shiftRight_eq_div_pow]
      have hdiv : u / 2 ^ k = 0 := Nat.div_eq_of_lt (by omega)
      rw [hdiv]; rfl
    have h2 : (u + v * 256).testBit k = (v * 256).testBit k := by
      rw [Nat.testBit, Nat.testBit, Nat.shiftRight_eq_div_pow, Nat.shiftRight_eq_div_pow]
      have hpow : 2 ^ k = 256 * 2 ^ (k - 8) := by
        rw [show (256 : Nat) = 2 ^ 8 by rfl, ← Nat.pow_add]; congr 1; omega
      rw [hpow, ← Nat.div_div_eq_div_mul, ← Nat.div_div_eq_div_mul]
      have hd1 : (u + v * 256) / 256 = v := by omega
      have hd2 : (v * 256) / 256 = v := by omega
      rw [hd1, hd2]
    rw [h1, Bool.false_or, h2]

theorem is_valid_accel_redirect_target_spec (target : Array UInt8) (hsz : target.size < 2 ^ 63) :
    ∃ ok, is_valid_accel_redirect_target target = .ok ok ∧
      (ok = true ↔
        0 < target.size ∧
        (∀ h0 : 0 < target.size, target[0] = 47) ∧
        (∀ h1 : 1 < target.size, target[1] ≠ 47) ∧
        (∀ i (hi : i < target.size), 0x20 < target[i] ∧ target[i] ≠ 0x7F)) := by
  unfold is_valid_accel_redirect_target
  have hlen : (Hiss.len target).toInt = (target.size : Int) := int64_len_toInt target hsz
  have hs1 : starts_with target #[47] =
      .ok (if h0 : 0 < target.size then target[0] == 47 else false) := by
    unfold starts_with equal_short
    have h1_len : (Hiss.len (#[47] : Array UInt8)).toInt = 1 := by decide
    have h0_nat : (0 : Int64).toInt.toNat = 0 := by decide
    have h1_nat : (Hiss.len (#[47] : Array UInt8)).toInt.toNat = 1 := by decide
    by_cases h0 : 0 < target.size
    · have hge : (Hiss.len target) ≥ (Hiss.len (#[47] : Array UInt8)) :=
        Int64.le_iff_toInt_le.mpr (by omega)
      have hle32 : (Hiss.len (#[47] : Array UInt8)) ≤ 32 := by decide
      have h0_ge : 0 ≤ (0 : Int64).toInt := by decide
      have h1_le : (Hiss.len (#[47] : Array UInt8)).toInt.toNat ≤ target.size := by omega
      have h0_le1 : (0 : Int64).toInt ≤ (Hiss.len (#[47] : Array UInt8)).toInt := by decide
      simp only [hge, hle32, decide_true, Bool.not_true, Bool.false_eq_true, ite_false, ite_true, h0, dite_true]
      rw [Hiss.slice_of_bounds target 0 (Hiss.len (#[47] : Array UInt8)) h0_ge h0_le1 h1_le]
      simp only [bind_ok]
      have hex_sz : (target.extract (0 : Int64).toInt.toNat (Hiss.len (#[47] : Array UInt8)).toInt.toNat).size = 1 := by
        simp only [Array.size_extract, h0_nat, h1_nat]; omega
      have hlen_eq : Hiss.len (target.extract (0 : Int64).toInt.toNat (Hiss.len (#[47] : Array UInt8)).toInt.toNat) =
          Hiss.len (#[47] : Array UInt8) := by
        change Int64.ofNat (target.extract (0 : Int64).toInt.toNat (Hiss.len (#[47] : Array UInt8)).toInt.toNat).size =
          Int64.ofNat (#[47] : Array UInt8).size
        rw [hex_sz]
        rfl
      simp only [hlen_eq, beq_self_eq_true, Bool.not_true, Bool.false_eq_true, ite_false]
      have hn1 : Hiss.len (#[47] : Array UInt8) = 1 := by decide
      rw [hn1]
      have hge1 : (1 : Int64) ≥ 1 := by decide
      have hng32 : ¬ ((1 : Int64) > 32) := by decide
      have hng16 : ¬ ((1 : Int64) ≥ 16) := by decide
      have hng8 : ¬ ((1 : Int64) ≥ 8) := by decide
      have hng4 : ¬ ((1 : Int64) ≥ 4) := by decide
      have hng2 : ¬ ((1 : Int64) ≥ 2) := by decide
      simp only [hge1, hng32, hng16, hng8, hng4, hng2, decide_true, 
        Bool.not_true, Bool.false_eq_true, ite_false]
      have hex_sz' : (target.extract (0 : Int64).toInt.toNat (1 : Int64).toInt.toNat).size = 1 := by
        simpa [hn1] using hex_sz
      have hex_lt : (0 : Int64).toInt.toNat <
          (target.extract (0 : Int64).toInt.toNat (1 : Int64).toInt.toNat).size := by
        rw [hex_sz', h0_nat]; omega
      rw [Hiss.get_of_bounds _ 0 h0_ge hex_lt]
      rw [Hiss.get_of_bounds (#[47] : Array UInt8) 0 h0_ge (by decide)]
      simp [Array.getElem_extract, bind_ok, pure, Except.pure]
    · have hnge : ¬ ((Hiss.len target) ≥ (Hiss.len (#[47] : Array UInt8))) := by
        intro h; have := Int64.le_iff_toInt_le.mp h; omega
      simp [hnge, h0, pure, Except.pure]
  have hs2 : starts_with target #[47, 47] =
      .ok (if h1 : 1 < target.size then target[0] == 47 && target[1] == 47 else false) := by
    unfold starts_with equal_short read_le_u16
    have h2_len : (Hiss.len (#[47, 47] : Array UInt8)).toInt = 2 := by decide
    have h0_nat : (0 : Int64).toInt.toNat = 0 := by decide
    have h1_nat : (1 : Int64).toInt.toNat = 1 := by decide
    have h2_nat : (Hiss.len (#[47, 47] : Array UInt8)).toInt.toNat = 2 := by decide
    by_cases h1 : 1 < target.size
    · have hge : (Hiss.len target) ≥ (Hiss.len (#[47, 47] : Array UInt8)) :=
        Int64.le_iff_toInt_le.mpr (by omega)
      have hle32 : (Hiss.len (#[47, 47] : Array UInt8)) ≤ 32 := by decide
      have h0_ge : 0 ≤ (0 : Int64).toInt := by decide
      have h0_le2 : (0 : Int64).toInt ≤ (Hiss.len (#[47, 47] : Array UInt8)).toInt := by decide
      have h2_le : (Hiss.len (#[47, 47] : Array UInt8)).toInt.toNat ≤ target.size := by omega
      simp only [hge, hle32, decide_true, Bool.not_true, Bool.false_eq_true, ite_false, ite_true, h1, dite_true]
      rw [Hiss.slice_of_bounds target 0 (Hiss.len (#[47, 47] : Array UInt8)) h0_ge h0_le2 h2_le]
      simp only [bind_ok]
      let p2 := target.extract (0 : Int64).toInt.toNat (Hiss.len (#[47, 47] : Array UInt8)).toInt.toNat
      have hp2_sz : p2.size = 2 := by
        simp only [p2, Array.size_extract, h0_nat, h2_nat]; omega
      have hlen_p2 : Hiss.len p2 = 2 := by unfold Hiss.len; rw [hp2_sz]; rfl
      have hlen_n2 : Hiss.len (#[47, 47] : Array UInt8) = 2 := by decide
      change (do
        if !(Hiss.len p2 == Hiss.len (#[47, 47] : Array UInt8)) then return false
        let n := Hiss.len (#[47, 47] : Array UInt8)
        if !(n >= 1) then return true
        if n > 32 then return p2 == #[47, 47]
        if n >= 16 then return false
        if n >= 8 then return false
        if n >= 4 then return false
        if n >= 2 then
          let r1 ← (if !((0 : Int64) >= 0 && (0 : Int64) <= Hiss.len p2 - 2) then pure (0 : UInt16)
            else do let s ← Hiss.slice p2 0 (0 + 2); pure ((Hiss.cast (← Hiss.get s 0) : UInt16) ||| Hiss.shl (Hiss.cast (← Hiss.get s 1) : UInt16) 8))
          let r2 ← (if !((0 : Int64) >= 0 && (0 : Int64) <= Hiss.len (#[47, 47] : Array UInt8) - 2) then pure (0 : UInt16)
            else do let s ← Hiss.slice (#[47, 47] : Array UInt8) 0 (0 + 2); pure ((Hiss.cast (← Hiss.get s 0) : UInt16) ||| Hiss.shl (Hiss.cast (← Hiss.get s 1) : UInt16) 8))
          let r3 ← (if !((n - 2 : Int64) >= 0 && (n - 2 : Int64) <= Hiss.len p2 - 2) then pure (0 : UInt16)
            else do let s ← Hiss.slice p2 (n - 2) ((n - 2) + 2); pure ((Hiss.cast (← Hiss.get s 0) : UInt16) ||| Hiss.shl (Hiss.cast (← Hiss.get s 1) : UInt16) 8))
          let r4 ← (if !((n - 2 : Int64) >= 0 && (n - 2 : Int64) <= Hiss.len (#[47, 47] : Array UInt8) - 2) then pure (0 : UInt16)
            else do let s ← Hiss.slice (#[47, 47] : Array UInt8) (n - 2) ((n - 2) + 2); pure ((Hiss.cast (← Hiss.get s 0) : UInt16) ||| Hiss.shl (Hiss.cast (← Hiss.get s 1) : UInt16) 8))
          return ((r1 ^^^ r2) ||| (r3 ^^^ r4)) == 0
        return (← Hiss.get p2 0) == (← Hiss.get (#[47, 47] : Array UInt8) 0)) =
        .ok (target[0] == 47 && target[1] == 47)
      simp only [hlen_p2, hlen_n2]
      have h2ge1 : (2 : Int64) ≥ 1 := by decide
      have h2gt32 : ¬ ((2 : Int64) > 32) := by decide
      have h2ge16 : ¬ ((2 : Int64) ≥ 16) := by decide
      have h2ge8 : ¬ ((2 : Int64) ≥ 8) := by decide
      have h2ge4 : ¬ ((2 : Int64) ≥ 4) := by decide
      have h2ge2 : (2 : Int64) ≥ 2 := by decide
      have hc0 : ((0 : Int64) ≥ 0 && (0 : Int64) ≤ (2 : Int64) - 2) = true := by decide
      have hc2 : ((2 : Int64) - 2 = 0) := by decide
      have h02_nat : ((0 : Int64) + 2).toInt.toNat = 2 := by decide
      have hs_p2 : Hiss.slice p2 0 (0 + 2) = .ok p2 := by
        rw [Hiss.slice_of_bounds p2 0 (0 + 2) h0_ge (by decide) (by omega)]
        simp [hp2_sz]
      have hs_n2 : Hiss.slice (#[47, 47] : Array UInt8) 0 (0 + 2) = .ok #[47, 47] := by decide
      have hg_p0 : Hiss.get p2 0 = .ok target[0] := by
        rw [Hiss.get_of_bounds p2 0 h0_ge (by omega)]
        simp [p2, Array.getElem_extract]
      have hg_p1 : Hiss.get p2 1 = .ok target[1] := by
        rw [Hiss.get_of_bounds p2 1 (by decide) (by rw [h1_nat, hp2_sz]; omega)]
        simp only [p2, h0_nat, h1_nat, Array.getElem_extract, Nat.zero_add]
        rfl
      have hg_n0 : Hiss.get (#[47, 47] : Array UInt8) 0 = .ok 47 := by decide
      have hg_n1 : Hiss.get (#[47, 47] : Array UInt8) 1 = .ok 47 := by decide
      simp only [h2ge1, h2gt32, h2ge16, h2ge8, h2ge4, h2ge2, hc2, hs_p2, hs_n2,
        hg_p0, hg_p1, hg_n0, hg_n1, bind_ok, pure, Except.pure, decide_true, 
        beq_self_eq_true, Bool.not_true, Bool.false_eq_true, ite_false, ite_true]
      apply congrArg Except.ok
      have hpack : ∀ a b : UInt8,
          ((((Hiss.cast a : UInt16) ||| Hiss.shl (Hiss.cast b : UInt16) 8) ^^^
            ((Hiss.cast (47 : UInt8) : UInt16) ||| Hiss.shl (Hiss.cast (47 : UInt8) : UInt16) 8)) |||
           (((Hiss.cast a : UInt16) ||| Hiss.shl (Hiss.cast b : UInt16) 8) ^^^
            ((Hiss.cast (47 : UInt8) : UInt16) ||| Hiss.shl (Hiss.cast (47 : UInt8) : UInt16) 8))) == 0 ↔
          (a == 47 && b == 47) = true := by
        intro a b
        have hor_idem : ∀ x : UInt16, (x ||| x) = x := fun x => by
          apply UInt16.eq_of_toBitVec_eq; exact BitVec.or_self
        rw [hor_idem]
        have hxor_zero : ∀ x y : UInt16, (x ^^^ y == 0) = (x == y) := fun x y => by
          cases hxy : (x == y)
          · have hne : x ≠ y := by intro heq; simp [heq] at hxy
            apply beq_false_of_ne; intro h0
            apply hne; apply UInt16.eq_of_toBitVec_eq
            have h0' : x.toBitVec ^^^ y.toBitVec = 0 := congrArg UInt16.toBitVec h0
            have := congrArg (· ^^^ y.toBitVec) h0'
            simpa [BitVec.xor_assoc, BitVec.xor_self, BitVec.xor_zero, BitVec.zero_xor] using this
          · have heq : x = y := beq_iff_eq.mp hxy
            subst heq
            apply beq_iff_eq.mpr; apply UInt16.eq_of_toBitVec_eq; exact BitVec.xor_self
        rw [hxor_zero]
        have hval : ∀ u v : UInt8,
            ((Hiss.cast u : UInt16) ||| Hiss.shl (Hiss.cast v : UInt16) 8).toNat =
              u.toNat + v.toNat * 256 := by
          intro u v
          simp only [cast_u8_u16_eq, shl_u16_nat_eq]
          have hu : u.toNat < 256 := u.toBitVec.isLt
          have hv : v.toNat < 256 := v.toBitVec.isLt
          have hlo : (UInt16.ofBitVec (u.toBitVec.setWidth 16)).toNat = u.toNat := by
            change (u.toBitVec.setWidth 16).toNat = _
            rw [BitVec.toNat_setWidth]
            have hun : u.toBitVec.toNat = u.toNat := rfl
            rw [hun, Nat.mod_eq_of_lt (by omega : u.toNat < 2 ^ 16)]
          have hhi : (UInt16.ofBitVec (v.toBitVec.setWidth 16) <<< UInt16.ofNat (8 % 16)).toNat = v.toNat * 256 := by
            rw [UInt16.toNat_shiftLeft]
            have h8 : (UInt16.ofNat (8 % 16)).toNat % 16 = 8 := by decide
            have hsw : (UInt16.ofBitVec (v.toBitVec.setWidth 16)).toNat = v.toNat := by
              change (v.toBitVec.setWidth 16).toNat = _
              rw [BitVec.toNat_setWidth]
              have hvn : v.toBitVec.toNat = v.toNat := rfl
              rw [hvn, Nat.mod_eq_of_lt (by omega : v.toNat < 2 ^ 16)]
            rw [h8, hsw, Nat.shiftLeft_eq]
            change (v.toNat * 2 ^ 8) % 2 ^ 16 = v.toNat * 256
            rw [Nat.mod_eq_of_lt (by omega)]
          rw [UInt16.toNat_or, hlo, hhi]
          exact or_mul256_eq_add_le u.toNat v.toNat hu
        simp only [beq_iff_eq, Bool.and_eq_true]
        constructor
        · intro heq
          have hn := congrArg UInt16.toNat heq
          rw [hval a b, hval 47 47] at hn
          have ha : a.toNat < 256 := a.toBitVec.isLt
          have h47 : (47 : UInt8).toNat = 47 := by decide
          exact ⟨UInt8.toNat_inj.mp (by omega), UInt8.toNat_inj.mp (by omega)⟩
        · intro ⟨h1', h2'⟩; subst h1'; subst h2'; rfl
      exact Bool.eq_iff_iff.mpr (hpack target[0] target[1])
    · have hnge : ¬ ((Hiss.len target) ≥ (Hiss.len (#[47, 47] : Array UInt8))) := by
        intro h; have := Int64.le_iff_toInt_le.mp h; omega
      simp [hnge, h1, pure, Except.pure]
  rw [hs1]
  simp only [bind_ok]
  by_cases h0 : 0 < target.size
  · simp only [h0, dite_true]
    cases ht0 : (target[0] == 47)
    · refine ⟨false, by simp [pure, Except.pure], ?_⟩
      simp only [Bool.false_eq_true, false_iff]
      intro ⟨_, h0eq, _, _⟩
      have hbt : (target[0] == 47) = true := beq_iff_eq.mpr (h0eq trivial)
      rw [hbt] at ht0; cases ht0
    · simp only [hs2, bind_ok]
      by_cases h1 : 1 < target.size
      · simp only [h1, dite_true, ht0, Bool.true_and]
        cases ht1 : (target[1] == 47)
        · refine ⟨is_valid_h1_request_target target, by simp [pure, Except.pure], ?_⟩
          rw [is_valid_h1_request_target_iff target hsz]
          have h0eq : target[0] = 47 := beq_iff_eq.mp ht0
          have h1ne : target[1] ≠ 47 := fun h => by
            have := beq_iff_eq.mpr h; rw [this] at ht1; cases ht1
          exact ⟨fun ⟨_, hall⟩ => ⟨trivial, fun _ => h0eq, fun _ => h1ne, hall⟩,
                 fun ⟨_, _, _, hall⟩ => ⟨h0, hall⟩⟩
        · refine ⟨false, by simp [pure, Except.pure], ?_⟩
          simp only [Bool.false_eq_true, false_iff]
          intro ⟨_, _, hne, _⟩
          exact hne trivial (beq_iff_eq.mp ht1)
      · refine ⟨is_valid_h1_request_target target, by simp [h1, pure, Except.pure], ?_⟩
        rw [is_valid_h1_request_target_iff target hsz]
        have h0eq : target[0] = 47 := beq_iff_eq.mp ht0
        exact ⟨fun ⟨_, hall⟩ => ⟨trivial, fun _ => h0eq, fun h => absurd h h1, hall⟩,
               fun ⟨_, _, _, hall⟩ => ⟨h0, hall⟩⟩
  · refine ⟨false, by simp [h0, pure, Except.pure], ?_⟩
    simp only [Bool.false_eq_true, false_iff]
    intro ⟨hpos, _, _, _⟩
    exact h0 hpos

end WingProofs.ProxyHeadersProps
