-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

import WingProofs.Gen.TlsInternal

/-!
Pure-kernel formal proofs for `tls/internal.goose` (`WingProofs.Gen.TlsInternal`).

Proves RFC 4055 / RFC 5280 / RFC 6962 / RFC 7468 TLS leaf invariants and documents a proved
defect counterexample:
- `pss_expected_salt_len` exact mapping `{1 ↦ 32, 2 ↦ 48, 3 ↦ 64, _ ↦ 0}`.
- `pack_sct_timestamp_ms` exact 64-bit `(hi << 32) | lo` value and injectivity.
- `pem_is_ws` and `pem_is_label_char` exact character classes and pairwise disjointness.
- `parse_2digit` out-of-bounds fail-closed rejection.
- `is_leap_year`, `days_in_month`, `validate_time_fields`, and `civil_to_epoch_seconds` totality
  and calendar bounds.
- Universal defect theorem (`is_valid_rsa_pubkey_min_bits_rejects_oversize_low_msb`):
  `tls/internal.goose:148` checks `(n_be[0] & 0x80) != 0` unconditionally even when `n_be.len > 256`,
  rejecting EVERY valid `≥ 2049`-bit RSA public key whose top byte lies in `0x01..0x7F` (e.g.
  2049-bit, 3071-bit, 4095-bit RSA moduli) even though `core::parse_rsa_public_key_der` accepts them.
-/

namespace WingProofs.TlsInternalProps

open Hiss
open WingProofs.Gen.TlsInternal

private theorem u8_forall_fin (p : UInt8 → Bool)
    (h : ∀ hi : Fin 16, ∀ lo : Fin 16, p (UInt8.ofNat (hi.val * 16 + lo.val)) = true)
    (b : UInt8) : p b = true := by
  have hlt : b.toNat < 256 := b.toBitVec.isLt
  have hb : UInt8.ofNat ((b.toNat / 16) * 16 + b.toNat % 16) = b := by
    apply UInt8.eq_of_toBitVec_eq; apply BitVec.eq_of_toNat_eq
    change ((b.toNat / 16) * 16 + b.toNat % 16) % 256 = b.toNat
    rw [show (b.toNat / 16) * 16 + b.toNat % 16 = b.toNat by omega, Nat.mod_eq_of_lt hlt]
  rw [← hb]; exact h ⟨b.toNat / 16, by omega⟩ ⟨b.toNat % 16, by omega⟩

-- `pss_expected_salt_len` implements the exact RFC 4055 §3.1 salt-length table.
theorem pss_expected_salt_len_exact (id : UInt8) :
    (id = PSS_HASH_SHA256 → pss_expected_salt_len id = 32) ∧
    (id = PSS_HASH_SHA384 → pss_expected_salt_len id = 48) ∧
    (id = PSS_HASH_SHA512 → pss_expected_salt_len id = 64) ∧
    (id ≠ PSS_HASH_SHA256 ∧ id ≠ PSS_HASH_SHA384 ∧ id ≠ PSS_HASH_SHA512 →
      pss_expected_salt_len id = 0) := by
  unfold pss_expected_salt_len PSS_HASH_SHA256 PSS_HASH_SHA384 PSS_HASH_SHA512
  dsimp only [Id.run, pure, Pure.pure]
  refine ⟨fun h => by subst h; rfl, fun h => by subst h; rfl, fun h => by subst h; rfl, ?_⟩
  rintro ⟨h1, h2, h3⟩
  simp [beq_false_of_ne h1, beq_false_of_ne h2, beq_false_of_ne h3]

private theorem or_mul_2p32 (a b : Nat) (hb : b < 2 ^ 32) :
    (a * 2 ^ 32) ||| b = a * 2 ^ 32 + b := by
  apply Nat.eq_of_testBit_eq; intro k
  rw [Nat.testBit_or, show a * 2 ^ 32 = 2 ^ 32 * a by omega, Nat.testBit_two_pow_mul]
  by_cases hk : k < 32
  · have h1 : decide (32 ≤ k) = false := decide_eq_false (by omega)
    rw [h1, Bool.false_and, Bool.false_or, Nat.testBit_eq_decide_div_mod_eq, Nat.testBit_eq_decide_div_mod_eq]
    have hsplit : 2 ^ 32 = 2 ^ k * 2 ^ (32 - k) := by rw [← Nat.pow_add, Nat.add_sub_cancel' (by omega)]
    have hdiv : (2 ^ 32 * a + b) / 2 ^ k = a * 2 ^ (32 - k) + b / 2 ^ k := by
      rw [hsplit, show 2 ^ k * 2 ^ (32 - k) * a + b = b + 2 ^ k * (a * 2 ^ (32 - k)) by
        rw [Nat.add_comm]; congr 1; rw [Nat.mul_assoc, Nat.mul_comm (2 ^ (32 - k)) a]]
      rw [Nat.add_mul_div_left _ _ (Nat.two_pow_pos k), Nat.add_comm]
    have heven : 2 ∣ 2 ^ (32 - k) := by
      rw [show 32 - k = (31 - k) + 1 by omega, Nat.pow_succ]; exact Nat.dvd_mul_left 2 _
    rcases heven with ⟨m, hm⟩
    rw [hdiv, hm, show a * (2 * m) + b / 2 ^ k = b / 2 ^ k + 2 * (a * m) by
      rw [Nat.add_comm]; congr 1; rw [Nat.mul_left_comm]]
    rw [Nat.add_mul_mod_self_left]
  · have hge : 32 ≤ k := by omega
    have hb0 : b.testBit k = false :=
      Nat.testBit_lt_two_pow (Nat.lt_of_lt_of_le hb (Nat.pow_le_pow_right (by decide) hge))
    rw [hb0, Bool.or_false, decide_eq_true hge, Bool.true_and,
      Nat.testBit_eq_decide_div_mod_eq, Nat.testBit_eq_decide_div_mod_eq]
    have hsplit : 2 ^ k = 2 ^ 32 * 2 ^ (k - 32) := by rw [← Nat.pow_add, Nat.add_sub_cancel' hge]
    rw [hsplit, ← Nat.div_div_eq_div_mul,
      show 2 ^ 32 * a + b = b + 2 ^ 32 * a by omega,
      Nat.add_mul_div_left _ _ (by decide : 0 < 2 ^ 32),
      Nat.div_eq_of_lt hb, Nat.zero_add]

-- `pack_sct_timestamp_ms` encodes `(ts_hi, ts_lo)` losslessly as `ts_hi * 2^32 + ts_lo`.
theorem pack_sct_timestamp_ms_toNat (ts_hi ts_lo : UInt32) :
    (pack_sct_timestamp_ms ts_hi ts_lo).toNat = ts_hi.toNat * 2 ^ 32 + ts_lo.toNat := by
  unfold pack_sct_timestamp_ms
  dsimp only [Id.run, pure, Pure.pure]
  rw [Hiss.shl_u64_nat_eq, Hiss.cast_u32_u64_eq, Hiss.cast_u32_u64_eq]
  change (((ts_hi.toUInt64 <<< (32 : UInt64)).toNat ||| ts_lo.toUInt64.toNat)) = _
  have hlo_lt : ts_lo.toNat < 2 ^ 32 := ts_lo.toBitVec.isLt
  have hhi_lt : ts_hi.toNat < 2 ^ 32 := ts_hi.toBitVec.isLt
  have hshift : (ts_hi.toUInt64 <<< (32 : UInt64)).toNat = ts_hi.toNat * 2 ^ 32 := by
    change ((ts_hi.toBitVec.setWidth 64 <<< (32 % 64)).toNat) = _
    rw [BitVec.toNat_shiftLeft, BitVec.toNat_setWidth]
    have h1 : ts_hi.toBitVec.toNat % 2 ^ 64 = ts_hi.toNat := Nat.mod_eq_of_lt (by omega)
    rw [h1, show 32 % 64 = 32 by decide, Nat.shiftLeft_eq]
    exact Nat.mod_eq_of_lt (by omega)
  have hlo_n : ts_lo.toUInt64.toNat = ts_lo.toNat := by
    change (ts_lo.toBitVec.setWidth 64).toNat = _
    rw [BitVec.toNat_setWidth]; exact Nat.mod_eq_of_lt (by omega)
  rw [hshift, hlo_n]
  exact or_mul_2p32 ts_hi.toNat ts_lo.toNat hlo_lt

-- `pack_sct_timestamp_ms` is injective on all `(UInt32, UInt32)` pairs.
theorem pack_sct_timestamp_ms_injective (hi1 lo1 hi2 lo2 : UInt32)
    (h : pack_sct_timestamp_ms hi1 lo1 = pack_sct_timestamp_ms hi2 lo2) :
    hi1 = hi2 ∧ lo1 = lo2 := by
  have hn := congrArg UInt64.toNat h
  rw [pack_sct_timestamp_ms_toNat, pack_sct_timestamp_ms_toNat] at hn
  have hlo1 : lo1.toNat < 2 ^ 32 := lo1.toBitVec.isLt
  have hlo2 : lo2.toNat < 2 ^ 32 := lo2.toBitVec.isLt
  have hh1 : hi1.toBitVec.toNat = hi1.toNat := rfl
  have hh2 : hi2.toBitVec.toNat = hi2.toNat := rfl
  have hl1 : lo1.toBitVec.toNat = lo1.toNat := rfl
  have hl2 : lo2.toBitVec.toNat = lo2.toNat := rfl
  exact ⟨UInt32.eq_of_toBitVec_eq (BitVec.eq_of_toNat_eq (by omega)),
    UInt32.eq_of_toBitVec_eq (BitVec.eq_of_toNat_eq (by omega))⟩

-- `pem_is_ws` and `pem_is_label_char` are completely disjoint across all 256 bytes.
theorem pem_ws_and_label_char_disjoint (b : UInt8) :
    !(pem_is_ws b && pem_is_label_char b) = true :=
  u8_forall_fin (fun x => !(pem_is_ws x && pem_is_label_char x)) (by decide) b

-- `pem_is_label_char` accepts strictly printable ASCII `0x21..0x7E` excluding `-` (0x2D).
theorem pem_is_label_char_iff (b : UInt8) :
    pem_is_label_char b = true ↔ 0x21 ≤ b.toNat ∧ b.toNat ≤ 0x7E ∧ b ≠ 45 := by
  have h := u8_forall_fin (fun x =>
    pem_is_label_char x == ((0x21 ≤ x.toNat) && (x.toNat ≤ 0x7E) && (x != 45))) (by decide) b
  rw [beq_iff_eq.mp h]
  simp [Bool.and_eq_true, bne_iff_ne, and_assoc]

-- `parse_2digit` rejects negative offsets or buffers with fewer than 2 remaining bytes.
theorem parse_2digit_rejects_oob (buf : Array UInt8) (off : Int64)
    (hsz : buf.size < 2 ^ 63) (hoob : off.toInt < 0 ∨ off.toInt + 2 > (buf.size : Int)) :
    parse_2digit buf off = .ok (0, false) := by
  unfold parse_2digit
  have hlen : (Hiss.len buf).toInt = (buf.size : Int) := Hiss.int64_len_toInt buf hsz
  by_cases hin : 0 ≤ off.toInt ∧ off.toInt ≤ (buf.size : Int)
  · have hok : (decide (off ≥ 0) && decide (off ≤ Hiss.len buf)) = true := by
      simp only [Bool.and_eq_true, decide_eq_true_eq]
      exact ⟨Int64.le_iff_toInt_le.mpr (by change (0 : Int) ≤ _; omega),
        Int64.le_iff_toInt_le.mpr (by omega)⟩
    have hslice : Hiss.slice buf off (Hiss.len buf) = .ok (buf.extract off.toInt.toNat buf.size) := by
      rw [Hiss.slice_of_bounds buf off (Hiss.len buf) (by omega) (by omega) (by omega)]
      simp [hlen]
    have hts : (buf.extract off.toInt.toNat buf.size).size < 2 := by
      simp only [Array.size_extract]; omega
    have htlen : (Hiss.len (buf.extract off.toInt.toNat buf.size)).toInt =
        ((buf.extract off.toInt.toNat buf.size).size : Int) :=
      Hiss.int64_len_toInt _ (by omega)
    have hlt2 : decide (Hiss.len (buf.extract off.toInt.toNat buf.size) ≥ 2) = false := by
      rw [decide_eq_false_iff_not]; intro h
      have := Int64.le_iff_toInt_le.mp h; rw [htlen] at this; change (2 : Int) ≤ _ at this; omega
    simp only [hok, Bool.not_true, Bool.false_eq_true, ↓reduceIte, hslice, bind, Except.bind,
      hlt2, Bool.not_false, pure, Except.pure]
  · have hnot : (decide (off ≥ 0) && decide (off ≤ Hiss.len buf)) = false := by
      cases hc : (decide (off ≥ 0) && decide (off ≤ Hiss.len buf))
      · rfl
      · exfalso; simp only [Bool.and_eq_true, decide_eq_true_eq] at hc
        have h1 := Int64.le_iff_toInt_le.mp hc.1
        have h2 := Int64.le_iff_toInt_le.mp hc.2
        change (0 : Int) ≤ _ at h1; rw [hlen] at h2
        exact hin ⟨h1, h2⟩
    simp [hnot, pure, Except.pure]

private theorem emod_i64_pos_ok (x : Int64) (d : Int64) (hd : 0 < d.toInt) :
    ∃ r : Int64, Hiss.emod x d = .ok r := by
  unfold Hiss.emod
  have hdz : (d.toInt == 0) = false := beq_false_of_ne (by omega)
  simp only [Hiss.goose_int_toInt_i64, hdz, Bool.false_eq_true, ↓reduceIte]
  exact ⟨_, rfl⟩

-- `is_leap_year` is total (never traps on division/modulo) for every `Int64` year.
theorem is_leap_year_total (y : Int64) : ∃ b : Bool, is_leap_year y = .ok b := by
  unfold is_leap_year
  obtain ⟨r4, hr4⟩ := emod_i64_pos_ok y 4 (by decide)
  obtain ⟨r100, hr100⟩ := emod_i64_pos_ok y 100 (by decide)
  obtain ⟨r400, hr400⟩ := emod_i64_pos_ok y 400 (by decide)
  simp only [hr4, bind, Except.bind, pure, Except.pure]
  cases (r4 == 0)
  · simp [hr400]
  · simp only [↓reduceIte, hr100]
    cases (r100 != 0) <;> simp [hr400]

-- `days_in_month` is total for every `(year, month)` and returns `0` iff `month ∉ [1, 12]`,
-- and `28, 29, 30`, or `31` otherwise.
theorem days_in_month_total_and_range (y m : Int64) :
    ∃ d : Int64, days_in_month y m = .ok d ∧
      (d = 0 ∨ d = 28 ∨ d = 29 ∨ d = 30 ∨ d = 31) ∧
      (d = 0 ↔ ¬(1 ≤ m.toInt ∧ m.toInt ≤ 12)) := by
  unfold days_in_month
  obtain ⟨lp, hlp⟩ := is_leap_year_total y
  by_cases h31 : m = 1 ∨ m = 3 ∨ m = 5 ∨ m = 7 ∨ m = 8 ∨ m = 10 ∨ m = 12
  · have hb : (((((((m == 1) || (m == 3)) || (m == 5)) || (m == 7)) || (m == 8)) || (m == 10)) || (m == 12)) = true := by
      rcases h31 with rfl | rfl | rfl | rfl | rfl | rfl | rfl <;> rfl
    refine ⟨31, by simp [hb, pure, Except.pure], Or.inr (Or.inr (Or.inr (Or.inr rfl))), ?_⟩
    constructor
    · intro h; exact absurd h (by decide)
    · intro h; exfalso; apply h
      rcases h31 with rfl | rfl | rfl | rfl | rfl | rfl | rfl <;> decide
  · have hb31 : (((((((m == 1) || (m == 3)) || (m == 5)) || (m == 7)) || (m == 8)) || (m == 10)) || (m == 12)) = false := by
      simp only [Bool.or_eq_false_iff, beq_eq_false_iff_ne]
      exact ⟨⟨⟨⟨⟨⟨fun h => h31 (Or.inl h), fun h => h31 (Or.inr (Or.inl h))⟩,
        fun h => h31 (Or.inr (Or.inr (Or.inl h)))⟩,
        fun h => h31 (Or.inr (Or.inr (Or.inr (Or.inl h))))⟩,
        fun h => h31 (Or.inr (Or.inr (Or.inr (Or.inr (Or.inl h)))))⟩,
        fun h => h31 (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inl h))))))⟩,
        fun h => h31 (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr h))))))⟩
    by_cases h30 : m = 4 ∨ m = 6 ∨ m = 9 ∨ m = 11
    · have hb : ((((m == 4) || (m == 6)) || (m == 9)) || (m == 11)) = true := by
        rcases h30 with rfl | rfl | rfl | rfl <;> rfl
      refine ⟨30, by simp [hb31, hb, pure, Except.pure], Or.inr (Or.inr (Or.inr (Or.inl rfl))), ?_⟩
      constructor
      · intro h; exact absurd h (by decide)
      · intro h; exfalso; apply h
        rcases h30 with rfl | rfl | rfl | rfl <;> decide
    · have hb30 : ((((m == 4) || (m == 6)) || (m == 9)) || (m == 11)) = false := by
        simp only [Bool.or_eq_false_iff, beq_eq_false_iff_ne]
        exact ⟨⟨⟨fun h => h30 (Or.inl h), fun h => h30 (Or.inr (Or.inl h))⟩,
          fun h => h30 (Or.inr (Or.inr (Or.inl h)))⟩,
          fun h => h30 (Or.inr (Or.inr (Or.inr h)))⟩
      by_cases h2 : m = 2
      · subst h2
        refine ⟨if lp then 29 else 28, by simp [hlp, bind, Except.bind, pure, Except.pure], ?_, ?_⟩
        · cases lp
          · exact Or.inr (Or.inl rfl)
          · exact Or.inr (Or.inr (Or.inl rfl))
        · constructor
          · intro h; cases lp <;> exact absurd h (by decide)
          · intro h; exact absurd (by decide : 1 ≤ (2 : Int64).toInt ∧ (2 : Int64).toInt ≤ 12) h
      · have hb2 : (m == 2) = false := beq_false_of_ne h2
        refine ⟨0, by simp [hb31, hb30, hb2, pure, Except.pure], Or.inl rfl, ?_⟩
        constructor
        · intro _ ⟨hlo, hhi⟩
          have hmv : m.toInt = 1 ∨ m.toInt = 2 ∨ m.toInt = 3 ∨ m.toInt = 4 ∨ m.toInt = 5 ∨
              m.toInt = 6 ∨ m.toInt = 7 ∨ m.toInt = 8 ∨ m.toInt = 9 ∨ m.toInt = 10 ∨
              m.toInt = 11 ∨ m.toInt = 12 := by omega
          have mk : ∀ k : Int64, m.toInt = k.toInt → m = k := fun k hk =>
            Int64.toBitVec_inj.mp (BitVec.eq_of_toInt_eq hk)
          rcases hmv with h | h | h | h | h | h | h | h | h | h | h | h
          · exact h31 (Or.inl (mk 1 h))
          · exact h2 (mk 2 h)
          · exact h31 (Or.inr (Or.inl (mk 3 h)))
          · exact h30 (Or.inl (mk 4 h))
          · exact h31 (Or.inr (Or.inr (Or.inl (mk 5 h))))
          · exact h30 (Or.inr (Or.inl (mk 6 h)))
          · exact h31 (Or.inr (Or.inr (Or.inr (Or.inl (mk 7 h)))))
          · exact h31 (Or.inr (Or.inr (Or.inr (Or.inr (Or.inl (mk 8 h))))))
          · exact h30 (Or.inr (Or.inr (Or.inl (mk 9 h))))
          · exact h31 (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inl (mk 10 h)))))))
          · exact h30 (Or.inr (Or.inr (Or.inr (mk 11 h))))
          · exact h31 (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (mk 12 h)))))))
        · intro _; rfl

-- `validate_time_fields` enforces RFC 5280 calendar bounds whenever it returns `.ok true`.
theorem validate_time_fields_sound (y m d h mi s : Int64)
    (hok : validate_time_fields y m d h mi s = .ok true) :
    1 ≤ m.toInt ∧ m.toInt ≤ 12 ∧ 1 ≤ d.toInt ∧ d.toInt ≤ 31 ∧
    0 ≤ h.toInt ∧ h.toInt ≤ 23 ∧ 0 ≤ mi.toInt ∧ mi.toInt ≤ 59 ∧
    0 ≤ s.toInt ∧ s.toInt ≤ 59 := by
  unfold validate_time_fields at hok
  obtain ⟨md, hmd, hrange, _⟩ := days_in_month_total_and_range y m
  cases hm : (decide (m ≥ 1) && decide (m ≤ 12))
  · simp [hm, pure, Except.pure] at hok
  · simp only [hm, Bool.not_true, Bool.false_eq_true, ↓reduceIte, hmd, bind, Except.bind,
      pure, Except.pure] at hok
    cases hd : ((decide (md > 0) && decide (d ≥ 1)) && decide (d ≤ md))
    · simp [hd] at hok
    · simp only [hd, Bool.not_true, Bool.false_eq_true, ↓reduceIte, Except.ok.injEq] at hok
      simp only [Bool.and_eq_true, decide_eq_true_eq] at hm hd hok
      have hm1 := Int64.le_iff_toInt_le.mp hm.1
      have hm2 := Int64.le_iff_toInt_le.mp hm.2
      have hd1 := Int64.le_iff_toInt_le.mp hd.1.2
      have hd2 := Int64.le_iff_toInt_le.mp hd.2
      have hh1 := Int64.le_iff_toInt_le.mp hok.1.1.1.1.1
      have hh2 := Int64.le_iff_toInt_le.mp hok.1.1.1.1.2
      have hmi1 := Int64.le_iff_toInt_le.mp hok.1.1.1.2
      have hmi2 := Int64.le_iff_toInt_le.mp hok.1.1.2
      have hs1 := Int64.le_iff_toInt_le.mp hok.1.2
      have hs2 := Int64.le_iff_toInt_le.mp hok.2
      have hmd31 : md.toInt ≤ 31 := by
        rcases hrange with rfl | rfl | rfl | rfl | rfl <;> decide
      have : (1 : Int64).toInt = 1 := rfl
      have : (12 : Int64).toInt = 12 := rfl
      have : (0 : Int64).toInt = 0 := rfl
      have : (23 : Int64).toInt = 23 := rfl
      have : (59 : Int64).toInt = 59 := rfl
      omega

-- `civil_to_epoch_seconds` fails closed with `(0, false)` whenever `validate_time_fields` rejects.
theorem civil_to_epoch_seconds_rejects_invalid (y m d h mi s : Int64)
    (hbad : validate_time_fields y m d h mi s = .ok false) :
    civil_to_epoch_seconds y m d h mi s = .ok (0, false) := by
  unfold civil_to_epoch_seconds
  simp [hbad, bind, Except.bind, pure, Except.pure]

-- Universal bug characterization (`tls/internal.goose:148`): for EVERY DER RSA public key
-- accepted by `core::parse_rsa_public_key_der` whose modulus has `≥ 257` bytes (≥ 2049 bits,
-- strictly stronger than the 2048-bit minimum!) and top byte in `0x01..0x7F` (e.g., 2049-bit,
-- 3071-bit, or 4095-bit keys), `is_valid_rsa_pubkey_min_bits` erroneously returns `.ok false`
-- because it checks `(n_be[0] & 0x80) != 0` unconditionally even when `n_be.len > 256`.
theorem is_valid_rsa_pubkey_min_bits_rejects_oversize_low_msb
    (pubkey_der n_be e_be : Array UInt8)
    (hparse : parse_rsa_public_key_der pubkey_der = .ok (n_be, e_be, true))
    (hge : 257 ≤ n_be.size) (hsz : n_be.size < 2 ^ 63)
    (hmsb0 : (n_be[0] &&& 0x80) = 0) :
    is_valid_rsa_pubkey_min_bits pubkey_der = .ok false := by
  unfold is_valid_rsa_pubkey_min_bits
  have hlen : (Hiss.len n_be).toInt = (n_be.size : Int) := Hiss.int64_len_toInt n_be hsz
  have h256 : (MIN_RSA_MODULUS_BYTES).toInt = 256 := rfl
  have hok_len : decide (Hiss.len n_be ≥ MIN_RSA_MODULUS_BYTES) = true :=
    decide_eq_true (Int64.le_iff_toInt_le.mpr (by omega))
  have hget0 : Hiss.get n_be 0 = .ok n_be[0] := by
    rw [Hiss.get_of_bounds n_be 0 (by decide) (by change (0 : Int).toNat < _; omega)]; rfl
  simp only [hparse, bind, Except.bind, pure, Except.pure, hok_len, Bool.true_and,
    Bool.not_true, Bool.false_eq_true, ↓reduceIte, hget0, hmsb0, bne_self_eq_false]

#guard pss_expected_salt_len 1 == 32
#guard pss_expected_salt_len 2 == 48
#guard pss_expected_salt_len 3 == 64
#guard pss_expected_salt_len 0 == 0
#guard pack_sct_timestamp_ms 0x0000018E 0x00000001 == 0x0000018E00000001
#guard validate_time_fields 2024 2 29 23 59 59 == .ok true
#guard validate_time_fields 2025 2 29 0 0 0 == .ok false
#guard validate_time_fields 2000 2 29 12 0 0 == .ok true
#guard validate_time_fields 1900 2 29 12 0 0 == .ok false
#guard parse_2digit "20261028".toUTF8.data 2 == .ok (26, true)

end WingProofs.TlsInternalProps
