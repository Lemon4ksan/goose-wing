-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

import WingProofs.Gen.TlsSct

/-!
Pure-kernel formal proofs for `tls/sct.goose` (`WingProofs.Gen.TlsSct`).

Proves RFC 6962 Certificate Transparency (CT) SCT wire-length and quorum-policy invariants:
- `sct_entry_wire_len` rejects empty X.509 certificates and non-32-byte precert `issuer_key_hash`,
  and computes `add_sat_i64 5 len` (X.509) / `add_sat_i64 37 len` (precert) on valid inputs.
- `ct_quorum_satisfied` always succeeds for `Disabled`/`LogValid`, enforces `≥ max 1 min_scts`
  (never accepts `0` valid SCTs even if `ct_min_valid_scts = 0`), and enforces `≥ 2` distinct
  log operators when operator diversity is enabled and `min_scts ≥ 2`.
-/

namespace WingProofs.TlsSctProps

open Hiss
open WingProofs.Gen.TlsSct

-- `sct_entry_wire_len` for an X.509 entry fails iff `cert_der` is empty, and succeeds with
-- `add_sat_i64 5 (len cert_der)` otherwise.
theorem sct_entry_wire_len_x509_iff (cert_der issuer_key_hash : Array UInt8)
    (hsz : cert_der.size < 2 ^ 63) :
    (cert_der.size = 0 → sct_entry_wire_len cert_der false issuer_key_hash = (0, false)) ∧
    (0 < cert_der.size →
      sct_entry_wire_len cert_der false issuer_key_hash = (add_sat_i64 5 (Hiss.len cert_der), true)) := by
  unfold sct_entry_wire_len
  dsimp only [Id.run, pure, Pure.pure]
  have hlen : (Hiss.len cert_der).toInt = (cert_der.size : Int) := Hiss.int64_len_toInt cert_der hsz
  constructor
  · intro h0
    have hf : decide (Hiss.len cert_der > 0) = false := by
      rw [decide_eq_false_iff_not]; intro h
      have := Int64.lt_iff_toInt_lt.mp h; rw [hlen] at this; change (0 : Int) < _ at this; omega
    simp [hf]
  · intro hpos
    have ht : decide (Hiss.len cert_der > 0) = true := by
      rw [decide_eq_true_eq]; exact Int64.lt_iff_toInt_lt.mpr (by rw [hlen]; change (0 : Int) < _; omega)
    simp [ht]

-- `sct_entry_wire_len` for a precert entry succeeds iff `issuer_key_hash.size = 32 ∧ cert_der.size > 0`,
-- returning `(add_sat_i64 37 (len cert_der), true)` on success and `(0, false)` on failure.
theorem sct_entry_wire_len_precert_iff (cert_der issuer_key_hash : Array UInt8)
    (hsz : cert_der.size < 2 ^ 63) (hikh : issuer_key_hash.size < 2 ^ 63) :
    (issuer_key_hash.size = 32 ∧ 0 < cert_der.size →
      sct_entry_wire_len cert_der true issuer_key_hash = (add_sat_i64 37 (Hiss.len cert_der), true)) ∧
    (issuer_key_hash.size ≠ 32 ∨ cert_der.size = 0 →
      sct_entry_wire_len cert_der true issuer_key_hash = (0, false)) := by
  unfold sct_entry_wire_len
  dsimp only [Id.run, pure, Pure.pure]
  have hlen : (Hiss.len cert_der).toInt = (cert_der.size : Int) := Hiss.int64_len_toInt cert_der hsz
  have hil : (Hiss.len issuer_key_hash).toInt = (issuer_key_hash.size : Int) :=
    Hiss.int64_len_toInt issuer_key_hash hikh
  constructor
  · rintro ⟨h32, hpos⟩
    have h1 : (Hiss.len issuer_key_hash == 32) = true := by
      rw [beq_iff_eq]; apply Int64.toBitVec_inj.mp; apply BitVec.eq_of_toInt_eq
      change (Hiss.len issuer_key_hash).toInt = (32 : Int64).toInt
      rw [hil]; change (issuer_key_hash.size : Int) = 32; omega
    have h2 : decide (Hiss.len cert_der > 0) = true := by
      rw [decide_eq_true_eq]; exact Int64.lt_iff_toInt_lt.mpr (by rw [hlen]; change (0 : Int) < _; omega)
    simp [h1, h2]
  · intro hbad
    have hf : ((Hiss.len issuer_key_hash == 32) && decide (Hiss.len cert_der > 0)) = false := by
      cases hc : ((Hiss.len issuer_key_hash == 32) && decide (Hiss.len cert_der > 0))
      · rfl
      · exfalso; simp only [Bool.and_eq_true, beq_iff_eq, decide_eq_true_eq] at hc
        rcases hbad with hne | h0
        · have := congrArg Int64.toInt hc.1; rw [hil] at this; change (issuer_key_hash.size : Int) = 32 at this; omega
        · have := Int64.lt_iff_toInt_lt.mp hc.2; rw [hlen] at this; change (0 : Int) < _ at this; omega
    simp [hf]

-- Non-`RequireQuorum` policies (`Disabled`, `LogValid`) never fail `ct_quorum_satisfied`.
theorem ct_quorum_non_require_true (res : CtVerifyResult) (config : ClientHandshakeConfig)
    (hpol : config.ct_policy ≠ CtPolicy.RequireQuorum) :
    ct_quorum_satisfied res config = true := by
  unfold ct_quorum_satisfied
  dsimp only [Id.run, pure, Pure.pure]
  have hb : (config.ct_policy != CtPolicy.RequireQuorum) = true := bne_iff_ne.mpr hpol
  simp [hb]

-- Exact RFC 6962 quorum & operator-diversity iff under `CtPolicy.RequireQuorum`.
theorem ct_quorum_require_iff (res : CtVerifyResult) (config : ClientHandshakeConfig)
    (hpol : config.ct_policy = CtPolicy.RequireQuorum) :
    ct_quorum_satisfied res config = true ↔
      res.valid_sct_count ≥ Hiss.max 1 config.ct_min_valid_scts ∧
      res.distinct_ops ≥ (if config.ct_require_operator_diversity &&
        decide (Hiss.max 1 config.ct_min_valid_scts ≥ 2) then 2 else 1) := by
  unfold ct_quorum_satisfied
  dsimp only [Id.run, pure, Pure.pure]
  simp [hpol]

-- Defense against misconfigured `ct_min_valid_scts = 0`: `RequireQuorum` NEVER accepts `0` valid SCTs.
theorem ct_quorum_require_never_accepts_zero_scts (res : CtVerifyResult) (config : ClientHandshakeConfig)
    (hpol : config.ct_policy = CtPolicy.RequireQuorum) (hzero : res.valid_sct_count = 0) :
    ct_quorum_satisfied res config = false := by
  cases hc : ct_quorum_satisfied res config
  · rfl
  · exfalso
    have hge := ((ct_quorum_require_iff res config hpol).mp hc).1
    rw [hzero] at hge
    unfold Hiss.max at hge
    split at hge
    · next hlt =>
      have h1 := UInt8.lt_iff_toNat_lt.mp hlt
      have h2 := UInt8.le_iff_toNat_le.mp hge
      change 1 < _ at h1; change _ ≤ 0 at h2; omega
    · have h2 := UInt8.le_iff_toNat_le.mp hge
      change 1 ≤ 0 at h2; omega

-- Operator diversity: when `RequireQuorum`, `ct_require_operator_diversity = true`, and
-- `ct_min_valid_scts ≥ 2`, a single log operator (`distinct_ops ≤ 1`) is ALWAYS rejected.
theorem ct_quorum_enforces_operator_diversity (res : CtVerifyResult) (config : ClientHandshakeConfig)
    (hpol : config.ct_policy = CtPolicy.RequireQuorum)
    (hdiv : config.ct_require_operator_diversity = true)
    (hmin : config.ct_min_valid_scts ≥ 2) (hops : res.distinct_ops ≤ 1) :
    ct_quorum_satisfied res config = false := by
  cases hc : ct_quorum_satisfied res config
  · rfl
  · exfalso
    have hge := ((ct_quorum_require_iff res config hpol).mp hc).2
    have hmax : Hiss.max 1 config.ct_min_valid_scts = config.ct_min_valid_scts := by
      unfold Hiss.max
      have hlt : (1 : UInt8) < config.ct_min_valid_scts := by
        have := UInt8.le_iff_toNat_le.mp hmin
        exact UInt8.lt_iff_toNat_lt.mpr (by change 2 ≤ _ at this; change 1 < _; omega)
      simp [hlt]
    rw [hmax, hdiv] at hge
    simp only [hmin, decide_true, Bool.and_true, ↓reduceIte] at hge
    have h1 := UInt8.le_iff_toNat_le.mp hge
    have h2 := UInt8.le_iff_toNat_le.mp hops
    change 2 ≤ _ at h1; change _ ≤ 1 at h2; omega

#guard sct_entry_wire_len #[] false #[] == (0, false)
#guard sct_entry_wire_len #[1, 2, 3] false #[] == (8, true)
#guard sct_entry_wire_len #[1, 2, 3] true (Array.replicate 31 0) == (0, false)
#guard sct_entry_wire_len #[1, 2, 3] true (Array.replicate 32 0) == (40, true)
#guard ct_quorum_satisfied { valid_sct_count := 2, distinct_ops := 2 } { ct_policy := .RequireQuorum, ct_min_valid_scts := 2, ct_require_operator_diversity := true } == true
#guard ct_quorum_satisfied { valid_sct_count := 2, distinct_ops := 1 } { ct_policy := .RequireQuorum, ct_min_valid_scts := 2, ct_require_operator_diversity := true } == false
#guard ct_quorum_satisfied { valid_sct_count := 0, distinct_ops := 0 } { ct_policy := .RequireQuorum, ct_min_valid_scts := 0 } == false

end WingProofs.TlsSctProps
