-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

-- Formal proofs over `WingProofs.Gen.CoreBytesJson` (generated from core/bytes/json.goose).
-- Covers RFC 8259 JSON plain-string classification, short-escape roundtrip, UTF-16 surrogate-pair
-- combining range [0x10000, 0x10FFFF], 4-hex packing, and RFC 3629 UTF-8 scalar encoding.
-- Pure kernel proofs (zero bv_decide / native axioms).
import WingProofs.Gen.CoreBytesJson

namespace WingProofs.CoreBytesJsonProps

open Hiss
open WingProofs.Gen.CoreBytesJson

#guard is_json_plain_string #[104, 101, 108, 108, 111] == true
#guard is_json_plain_string #[104, 34, 105] == false
#guard is_json_plain_string #[104, 92, 105] == false
#guard is_json_plain_string #[104, 10, 105] == false
#guard combine_utf16_surrogates 0xD83D 0xDE00 == 0x1F600
#guard combine_utf16_surrogates 0xD800 0xDC00 == 0x10000
#guard combine_utf16_surrogates 0xDBFF 0xDFFF == 0x10FFFF
#guard pack_hex4_u32 0xD 0x8 0x3 0xD == 0xD83D
#guard encode_utf8_scalar_bytes 0x41 == (0x41, 0x81, 0x81, 0x81)
#guard encode_utf8_scalar_bytes 0x00A2 == (0xC2, 0xA2, 0xA2, 0xA2)
#guard encode_utf8_scalar_bytes 0x20AC == (0xE2, 0x82, 0xAC, 0xAC)
#guard encode_utf8_scalar_bytes 0x1F600 == (0xF0, 0x9F, 0x98, 0x80)

private theorem u8_forall_fin (p : UInt8 → Bool)
    (h : ∀ hi : Fin 16, ∀ lo : Fin 16, p (UInt8.ofNat (hi.val * 16 + lo.val)) = true)
    (b : UInt8) : p b = true := by
  have hlt : b.toNat < 256 := b.toBitVec.isLt
  have hb : UInt8.ofNat ((b.toNat / 16) * 16 + b.toNat % 16) = b := by
    apply UInt8.eq_of_toBitVec_eq; apply BitVec.eq_of_toNat_eq
    change ((b.toNat / 16) * 16 + b.toNat % 16) % 256 = b.toNat
    rw [show (b.toNat / 16) * 16 + b.toNat % 16 = b.toNat by omega, Nat.mod_eq_of_lt hlt]
  rw [← hb]; exact h ⟨b.toNat / 16, by omega⟩ ⟨b.toNat % 16, by omega⟩

private theorem forIn_plain_string_iff (xs : List UInt8) :
    (Id.run do
      for c in xs do
        if ((c < 0x20) || (c == 34)) || (c == 92) then
          return false
      return true) = true ↔ ∀ c ∈ xs, c ≥ 0x20 ∧ c ≠ 34 ∧ c ≠ 92 := by
  induction xs with
  | nil => simp [Id.run, bind, pure, Pure.pure]
  | cons x xs ih =>
    by_cases hbad : ((x < 0x20) || (x == 34)) || (x == 92)
    · simp only [Id.run, List.forIn_cons, hbad, ↓reduceIte, bind, pure, Pure.pure,
        Bool.false_eq_true, false_iff]
      intro hall
      have hx := hall x List.mem_cons_self
      simp only [Bool.or_eq_true, decide_eq_true_eq, beq_iff_eq] at hbad
      rcases hbad with (hlt | h34) | h92
      · exact UInt8.not_lt.mpr hx.1 hlt
      · exact hx.2.1 h34
      · exact hx.2.2 h92
    · have hf := Bool.eq_false_iff.mpr hbad
      have hxok : x ≥ 0x20 ∧ x ≠ 34 ∧ x ≠ 92 := by
        simp only [Bool.or_eq_false_iff, decide_eq_false_iff_not, beq_eq_false_iff_ne] at hf
        exact ⟨UInt8.not_lt.mp hf.1.1, hf.1.2, hf.2⟩
      simp only [Id.run, List.forIn_cons, hf, Bool.false_eq_true, ↓reduceIte, bind, pure, Pure.pure]
      change (Id.run do
        for c in xs do
          if ((c < 0x20) || (c == 34)) || (c == 92) then
            return false
        return true) = true ↔ _
      rw [ih]
      constructor
      · intro h c hc
        rcases List.mem_cons.mp hc with rfl | hc'
        · exact hxok
        · exact h c hc'
      · intro h c hc; exact h c (List.mem_cons_of_mem _ hc)

-- RFC 8259 §7: `is_json_plain_string` accepts iff no byte is a control (<0x20), '"' (34), or '\\' (92).
theorem is_json_plain_string_iff (s : Array UInt8) :
    is_json_plain_string s = true ↔ ∀ c ∈ s, c ≥ 0x20 ∧ c ≠ 34 ∧ c ≠ 92 := by
  unfold is_json_plain_string
  simp only [Id.run]
  rw [← Array.forIn_toList (m := Id)]
  have h := forIn_plain_string_iff s.toList
  change (Id.run do
    for c in s.toList do
      if ((c < 0x20) || (c == 34)) || (c == 92) then
        return false
    return true) = true ↔ _
  rw [h]
  simp only [Array.mem_toList_iff]

-- Every emitted JSON short escape sequence decodes back to the exact original byte via `map_json_short_escape`.
theorem json_short_escape_roundtrip (b : UInt8) :
    let seq := json_short_escape_seq b
    seq.size = 0 ∨ (seq.size = 2 ∧ seq[0]! = 92 ∧ map_json_short_escape seq[1]! = (b, true)) := by
  have hp := u8_forall_fin (fun x =>
    let seq := json_short_escape_seq x
    (seq.size == 0) ||
      ((seq.size == 2) && (seq[0]! == 92) && (map_json_short_escape seq[1]! == (x, true))))
    (by decide) b
  simp only [Bool.or_eq_true, Bool.and_eq_true, beq_iff_eq, and_assoc] at hp
  exact hp

-- RFC 8259 §7: `map_json_short_escape` accepts ONLY the 8 standard single-char escape letters.
theorem map_json_short_escape_valid_iff (e : UInt8) :
    (map_json_short_escape e).2 = true ↔
      e = 34 ∨ e = 92 ∨ e = 47 ∨ e = 110 ∨ e = 116 ∨ e = 114 ∨ e = 98 ∨ e = 102 := by
  have hp := u8_forall_fin (fun x =>
    (map_json_short_escape x).2 ==
      (x == 34 || x == 92 || x == 47 || x == 110 || x == 116 || x == 114 || x == 98 || x == 102))
    (by decide) e
  rw [beq_iff_eq.mp hp]
  simp only [Bool.or_eq_true, beq_iff_eq, or_assoc]

-- Unicode / RFC 8259 §7: Combining valid UTF-16 surrogates always lands strictly in [0x10000, 0x10FFFF].
theorem combine_utf16_surrogates_range (hi lo : UInt32)
    (hhi1 : 0xD800 ≤ hi) (hhi2 : hi ≤ 0xDBFF)
    (hlo1 : 0xDC00 ≤ lo) (hlo2 : lo ≤ 0xDFFF) :
    0x10000 ≤ combine_utf16_surrogates hi lo ∧
    combine_utf16_surrogates hi lo ≤ 0x10FFFF ∧
    (combine_utf16_surrogates hi lo).toNat =
      0x10000 + (hi.toNat - 0xD800) * 1024 + (lo.toNat - 0xDC00) := by
  have h1 : 0xD800 ≤ hi.toNat := UInt32.le_iff_toNat_le.mp hhi1
  have h2 : hi.toNat ≤ 0xDBFF := UInt32.le_iff_toNat_le.mp hhi2
  have h3 : 0xDC00 ≤ lo.toNat := UInt32.le_iff_toNat_le.mp hlo1
  have h4 : lo.toNat ≤ 0xDFFF := UInt32.le_iff_toNat_le.mp hlo2
  have hsub1 : (hi - 0xD800).toNat = hi.toNat - 0xD800 :=
    UInt32.toNat_sub_of_le hi 0xD800 hhi1
  have hsub2 : (lo - 0xDC00).toNat = lo.toNat - 0xDC00 :=
    UInt32.toNat_sub_of_le lo 0xDC00 hlo1
  have hsh : (Hiss.shl (hi - 0xD800) 10).toNat = (hi.toNat - 0xD800) * 1024 := by
    rw [Hiss.shl_u32_nat_eq, show UInt32.ofNat (10 % 32) = 10 from rfl,
      UInt32.toNat_shiftLeft, hsub1, show (10 : UInt32).toNat = 10 from rfl,
      show 10 % 32 = 10 from rfl, Nat.shiftLeft_eq,
      Nat.mod_eq_of_lt (by change (hi.toNat - 0xD800) * 2 ^ 10 < 2 ^ 32; omega)]
  have hexact : (combine_utf16_surrogates hi lo).toNat =
      0x10000 + (hi.toNat - 0xD800) * 1024 + (lo.toNat - 0xDC00) := by
    unfold combine_utf16_surrogates
    dsimp only [Id.run, pure, Pure.pure]
    rw [UInt32.toNat_add, UInt32.toNat_add, hsh, hsub2,
      show (0x10000 : UInt32).toNat = 0x10000 from rfl,
      Nat.mod_eq_of_lt (by omega), Nat.mod_eq_of_lt (by omega)]
  refine ⟨UInt32.le_iff_toNat_le.mpr (by rw [hexact]; change 0x10000 ≤ _; omega),
    UInt32.le_iff_toNat_le.mpr (by rw [hexact]; change _ ≤ 0x10FFFF; omega),
    hexact⟩

-- RFC 3629: Continuation bytes of `encode_utf8_scalar_bytes` always have top bits `10xxxxxx` (`[0x80, 0xBF]`).
theorem encode_utf8_scalar_bytes_continuation_ranges (cp : UInt32) :
    let (_, b1, b2, b3) := encode_utf8_scalar_bytes cp
    (0x80 ≤ b1 ∧ b1 ≤ 0xBF) ∧
    (0x80 ≤ b2 ∧ b2 ≤ 0xBF) ∧
    (0x80 ≤ b3 ∧ b3 ≤ 0xBF) := by
  have hcont : ∀ x : UInt32,
      let c := (Hiss.cast (0x80 ||| (x &&& 0x3F)) : UInt8)
      0x80 ≤ c ∧ c ≤ 0xBF := by
    intro x
    have hlow : (x &&& 0x3F).toNat < 64 := by
      rw [UInt32.toNat_and, show (0x3F : UInt32).toNat = 2 ^ 6 - 1 from rfl,
        Nat.and_two_pow_sub_one_eq_mod x.toNat 6]
      exact Nat.mod_lt _ (by decide)
    have heq : x &&& 0x3F = UInt32.ofNat (x &&& 0x3F).toNat := by
      apply UInt32.eq_of_toBitVec_eq; apply BitVec.eq_of_toNat_eq
      change (x &&& 0x3F).toNat = (x &&& 0x3F).toNat % 2 ^ 32
      rw [Nat.mod_eq_of_lt (by omega)]
    dsimp only
    rw [heq]
    have hall : ∀ k : Fin 64,
        let c := (Hiss.cast ((0x80 : UInt32) ||| UInt32.ofNat k.val) : UInt8)
        0x80 ≤ c ∧ c ≤ 0xBF := by decide
    exact hall ⟨(x &&& 0x3F).toNat, hlow⟩
  unfold encode_utf8_scalar_bytes
  dsimp only [Id.run, pure, Pure.pure]
  refine ⟨?_, ?_, hcont cp⟩
  · split
    · exact hcont cp
    · split
      · exact hcont (Hiss.shr cp 6)
      · exact hcont (Hiss.shr cp 12)
  · split
    · exact hcont cp
    · exact hcont (Hiss.shr cp 6)

-- 1-byte ASCII scalars (< 0x80) encode to themselves in lane 0.
theorem encode_utf8_scalar_bytes_ascii (cp : UInt32) (h : cp < 0x80) :
    (encode_utf8_scalar_bytes cp).1 = (Hiss.cast cp : UInt8) := by
  unfold encode_utf8_scalar_bytes
  dsimp only [Id.run, pure, Pure.pure]
  simp [h]

end WingProofs.CoreBytesJsonProps
