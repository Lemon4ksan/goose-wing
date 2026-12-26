-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

-- Formal proofs over `WingProofs.Gen.WingBase64` (translated from goose-wing/core/crypto/base64.goose).
import WingProofs.Gen.WingBase64

namespace WingProofs.WingBase64Props

open Hiss
open WingProofs.Gen.WingBase64

-- Concrete RFC 4648 §4/§5 checks.
#guard base64_encode_common_sextet 0 43 47 == 65    -- 'A'
#guard base64_encode_common_sextet 25 43 47 == 90   -- 'Z'
#guard base64_encode_common_sextet 26 43 47 == 97   -- 'a'
#guard base64_encode_common_sextet 51 43 47 == 122  -- 'z'
#guard base64_encode_common_sextet 52 43 47 == 48   -- '0'
#guard base64_encode_common_sextet 61 43 47 == 57   -- '9'
#guard base64_encode_common_sextet 62 43 47 == 43   -- '+'
#guard base64_encode_common_sextet 63 43 47 == 47   -- '/'
#guard base64_encode_common_sextet 62 45 95 == 45   -- '-'
#guard base64_encode_common_sextet 63 45 95 == 95   -- '_'
#guard base64_val 61 == -1                          -- '='
#guard base64_unpadded_len #[] false == .ok (0, true)
#guard base64_unpadded_len #[65] false == .ok (0, false)
#guard base64_unpadded_len #[89, 81, 61, 61] true == .ok (2, true)   -- "YQ=="
#guard base64_unpadded_len #[89, 87, 73, 61] true == .ok (3, true)   -- "YWI="
#guard base64_unpadded_len #[89, 87, 74, 106] true == .ok (4, true)  -- "YWJj"
#guard base64_unpadded_len #[89, 81] false == .ok (2, true)          -- "YQ"
#guard base64_unpadded_len #[89, 81] true == .ok (0, false)
#guard is_valid_base64 #[89, 81, 61, 61] == .ok true                 -- "YQ=="
#guard is_valid_base64 #[89, 82, 61, 61] == .ok false                -- "YR==" non-zero pad bits
#guard is_valid_base64 #[61, 61, 61, 61] == .ok false                -- "===="
#guard is_valid_base64url #[89, 81] == .ok true                      -- "YQ"
#guard is_valid_base64url #[89, 82] == .ok false                     -- "YR" non-zero pad bits
#guard is_valid_base64url #[65] == .ok false                         -- len % 4 == 1

private theorem cast_u32_u8_eq' (x : UInt32) :
    (Hiss.cast x : UInt8) = UInt8.ofBitVec (x.toBitVec.setWidth 8) := by
  apply UInt8.toBitVec_inj.mp
  change BitVec.ofInt 8 (x.toNat : Int) = x.toBitVec.setWidth 8
  rw [BitVec.ofInt_natCast]
  apply BitVec.eq_of_toNat_eq
  simp [BitVec.toNat_ofNat, BitVec.toNat_setWidth]

private theorem cast_u32_i32_eq' (x : UInt32) :
    (Hiss.cast x : Int32) = Int32.ofBitVec x.toBitVec := by
  apply Int32.toBitVec_inj.mp
  change BitVec.ofInt 32 (x.toNat : Int) = x.toBitVec
  rw [BitVec.ofInt_natCast]
  apply BitVec.eq_of_toNat_eq
  simp

private def b64EncodeBv (x ch62 ch63 : BitVec 32) : BitVec 8 :=
  let x := x &&& 63#32
  let m_up := 0#32 - ((x - 26#32) >>> 31)
  let m_lo := 0#32 - (((25#32 - x) &&& (x - 52#32)) >>> 31)
  let m_num := 0#32 - (((51#32 - x) &&& (x - 62#32)) >>> 31)
  let m_62 := 0#32 - ((~~~((x - 62#32) ||| (62#32 - x))) >>> 31)
  let m_63 := 0#32 - ((~~~((x - 63#32) ||| (63#32 - x))) >>> 31)
  let res := ((((m_up &&& (x + 65#32)) ||| (m_lo &&& (x + 71#32))) |||
    (m_num &&& (x - 4#32))) ||| (m_62 &&& ch62)) ||| (m_63 &&& ch63)
  (res &&& 0xFF#32).setWidth 8

private def b64DecodeBv (ch : BitVec 8) (ch62 ch63 : BitVec 32) : BitVec 32 :=
  let c := ch.setWidth 32
  let m_up := 0#32 - ((~~~((c - 65#32) ||| (90#32 - c))) >>> 31)
  let m_lo := 0#32 - ((~~~((c - 97#32) ||| (122#32 - c))) >>> 31)
  let m_num := 0#32 - ((~~~((c - 48#32) ||| (57#32 - c))) >>> 31)
  let m_62 := 0#32 - ((~~~((c - ch62) ||| (ch62 - c))) >>> 31)
  let m_63 := 0#32 - ((~~~((c - ch63) ||| (ch63 - c))) >>> 31)
  let valid := (((m_up ||| m_lo) ||| m_num) ||| m_62) ||| m_63
  let res := ((((m_up &&& (c - 65#32)) ||| (m_lo &&& (c - 71#32))) |||
    (m_num &&& (c + 4#32))) ||| (m_62 &&& 62#32)) ||| (m_63 &&& 63#32)
  if valid != 0#32 then res else (-1#32)

private theorem b64_encode_eq (v ch62 ch63 : UInt32) :
    base64_encode_common_sextet v ch62 ch63 =
      UInt8.ofBitVec (b64EncodeBv v.toBitVec ch62.toBitVec ch63.toBitVec) := by
  simp only [base64_encode_common_sextet, b64EncodeBv, cast_u32_u8_eq, shr_u32_nat_eq,
    show UInt32.ofNat (31 % 32) = 31 from rfl, Id.run, pure, Pure.pure]
  rfl

private theorem b64_decode_eq (ch : UInt8) (ch62 ch63 : UInt32) :
    base64_decode_sextet ch ch62 ch63 =
      Int32.ofBitVec (b64DecodeBv ch.toBitVec ch62.toBitVec ch63.toBitVec) := by
  simp only [base64_decode_sextet, b64DecodeBv, cast_u8_u32_eq, cast_u32_i32_eq', shr_u32_nat_eq,
    show UInt32.ofNat (31 % 32) = 31 from rfl, Id.run, pure, Pure.pure]
  have hite : ∀ (v r : UInt32),
      (if v != 0 then Int32.ofBitVec r.toBitVec else (-1 : Int32)) =
        Int32.ofBitVec (if v.toBitVec != 0#32 then r.toBitVec else (-1#32)) := by
    intro v r
    cases h : (v != 0)
    · have hv : v = 0 := by simpa [bne_iff_ne] using h
      have hbv : v.toBitVec = 0#32 := by rw [hv]; rfl
      simp [hbv]
    · have hv : v ≠ 0 := by simpa [bne_iff_ne] using h
      have hbv : v.toBitVec ≠ 0#32 := fun e => hv (UInt32.toBitVec_inj.mp e)
      simp [hbv]
  rw [hite]
  apply congrArg Int32.ofBitVec
  simp only [UInt32.toBitVec_sub, UInt32.toBitVec_or,
    UInt32.toBitVec_and, UInt32.toBitVec_not, UInt32.toBitVec_shiftRight, UInt32.toBitVec_add]
  rfl

private theorem bv8_forall_fin (p : BitVec 8 → Bool)
    (h : ∀ hi : Fin 16, ∀ lo : Fin 16, p (BitVec.ofNat 8 (hi.val * 16 + lo.val)) = true)
    (c : BitVec 8) : p c = true := by
  have hc : c.toNat < 256 := c.isLt
  have heq : BitVec.ofNat 8 ((c.toNat / 16) * 16 + c.toNat % 16) = c := by
    apply BitVec.eq_of_toNat_eq
    rw [BitVec.toNat_ofNat, show (c.toNat / 16) * 16 + c.toNat % 16 = c.toNat by omega,
      Nat.mod_eq_of_lt hc]
  rw [← heq]; exact h ⟨c.toNat / 16, by omega⟩ ⟨c.toNat % 16, by omega⟩

private theorem b64EncodeBv_mod64 (v ch62 ch63 : BitVec 32) :
    b64EncodeBv v ch62 ch63 = b64EncodeBv (BitVec.ofNat 32 (v.toNat % 64)) ch62 ch63 := by
  have hm : v &&& 63#32 = BitVec.ofNat 32 (v.toNat % 64) &&& 63#32 := by
    apply BitVec.eq_of_toNat_eq
    rw [BitVec.toNat_and, BitVec.toNat_and, BitVec.toNat_ofNat, BitVec.toNat_ofNat,
      show (63 : Nat) % 2 ^ 32 = 2 ^ 6 - 1 from rfl,
      Nat.and_two_pow_sub_one_eq_mod, Nat.and_two_pow_sub_one_eq_mod]
    omega
  unfold b64EncodeBv
  dsimp only
  rw [hm]

private theorem b64_dec_enc_std_bv (v : BitVec 32) (hv : v < 64#32) :
    b64DecodeBv (b64EncodeBv v 43#32 47#32) 43#32 47#32 = v := by
  have hlt : v.toNat < 64 := hv
  have hv_eq : BitVec.ofNat 32 v.toNat = v :=
    BitVec.eq_of_toNat_eq (by rw [BitVec.toNat_ofNat, Nat.mod_eq_of_lt (by omega)])
  have hall : ∀ k : Fin 64,
      b64DecodeBv (b64EncodeBv (BitVec.ofNat 32 k.val) 43#32 47#32) 43#32 47#32 =
        BitVec.ofNat 32 k.val := by decide
  rw [← hv_eq]; exact hall ⟨v.toNat, hlt⟩

private theorem b64_dec_enc_url_bv (v : BitVec 32) (hv : v < 64#32) :
    b64DecodeBv (b64EncodeBv v 45#32 95#32) 45#32 95#32 = v := by
  have hlt : v.toNat < 64 := hv
  have hv_eq : BitVec.ofNat 32 v.toNat = v :=
    BitVec.eq_of_toNat_eq (by rw [BitVec.toNat_ofNat, Nat.mod_eq_of_lt (by omega)])
  have hall : ∀ k : Fin 64,
      b64DecodeBv (b64EncodeBv (BitVec.ofNat 32 k.val) 45#32 95#32) 45#32 95#32 =
        BitVec.ofNat 32 k.val := by decide
  rw [← hv_eq]; exact hall ⟨v.toNat, hlt⟩

/-- Standard Base64 (RFC 4648 §4) sextet encode -> decode round-trip for all `v ∈ 0..63`. -/
theorem base64_std_decode_encode_sextet (v : UInt32) (hv : v < 64) :
    base64_val (base64_encode_common_sextet v 43 47) = Int32.ofBitVec v.toBitVec := by
  unfold base64_val
  rw [b64_encode_eq, b64_decode_eq]
  apply Int32.toBitVec_inj.mp
  exact b64_dec_enc_std_bv v.toBitVec hv

/-- Base64URL (RFC 4648 §5) sextet encode -> decode round-trip for all `v ∈ 0..63`. -/
theorem base64_url_decode_encode_sextet (v : UInt32) (hv : v < 64) :
    base64url_val (base64_encode_common_sextet v 45 95) = Int32.ofBitVec v.toBitVec := by
  unfold base64url_val
  rw [b64_encode_eq, b64_decode_eq]
  apply Int32.toBitVec_inj.mp
  exact b64_dec_enc_url_bv v.toBitVec hv

private theorem b64_enc_dec_std_bv (c : BitVec 8)
    (h : (0#32 : BitVec 32).sle (b64DecodeBv c 43#32 47#32) = true) :
    b64EncodeBv (b64DecodeBv c 43#32 47#32) 43#32 47#32 = c := by
  have hall := bv8_forall_fin (fun x =>
    !((0#32 : BitVec 32).sle (b64DecodeBv x 43#32 47#32)) ||
    (b64EncodeBv (b64DecodeBv x 43#32 47#32) 43#32 47#32 == x)) (by decide) c
  simp only [h, Bool.not_true, Bool.false_or, beq_iff_eq] at hall
  exact hall

private theorem b64_enc_dec_url_bv (c : BitVec 8)
    (h : (0#32 : BitVec 32).sle (b64DecodeBv c 45#32 95#32) = true) :
    b64EncodeBv (b64DecodeBv c 45#32 95#32) 45#32 95#32 = c := by
  have hall := bv8_forall_fin (fun x =>
    !((0#32 : BitVec 32).sle (b64DecodeBv x 45#32 95#32)) ||
    (b64EncodeBv (b64DecodeBv x 45#32 95#32) 45#32 95#32 == x)) (by decide) c
  simp only [h, Bool.not_true, Bool.false_or, beq_iff_eq] at hall
  exact hall

/-- Standard Base64 decode -> encode round-trip on every accepted ASCII byte. -/
theorem base64_std_encode_decode_sextet (ch : UInt8) (h : 0 ≤ base64_val ch) :
    base64_encode_common_sextet (UInt32.ofBitVec (base64_val ch).toBitVec) 43 47 = ch := by
  unfold base64_val at h ⊢
  rw [b64_decode_eq] at h ⊢
  rw [b64_encode_eq]
  apply UInt8.toBitVec_inj.mp
  have hsle : (0#32 : BitVec 32).sle (b64DecodeBv ch.toBitVec 43#32 47#32) = true := by
    have hto : (0 : Int) ≤ (b64DecodeBv ch.toBitVec 43#32 47#32).toInt := by
      simpa [b64DecodeBv] using Int32.le_iff_toInt_le.mp h
    rw [BitVec.sle_eq_decide, decide_eq_true_eq]
    simpa using hto
  exact b64_enc_dec_std_bv ch.toBitVec hsle

/-- Base64URL decode -> encode round-trip on every accepted ASCII byte. -/
theorem base64_url_encode_decode_sextet (ch : UInt8) (h : 0 ≤ base64url_val ch) :
    base64_encode_common_sextet (UInt32.ofBitVec (base64url_val ch).toBitVec) 45 95 = ch := by
  unfold base64url_val at h ⊢
  rw [b64_decode_eq] at h ⊢
  rw [b64_encode_eq]
  apply UInt8.toBitVec_inj.mp
  have hsle : (0#32 : BitVec 32).sle (b64DecodeBv ch.toBitVec 45#32 95#32) = true := by
    have hto : (0 : Int) ≤ (b64DecodeBv ch.toBitVec 45#32 95#32).toInt := by
      simpa [b64DecodeBv] using Int32.le_iff_toInt_le.mp h
    rw [BitVec.sle_eq_decide, decide_eq_true_eq]
    simpa using hto
  exact b64_enc_dec_url_bv ch.toBitVec hsle

/-- RFC 4648 §4 alphabet compliance: `base64_encode_common_sextet v 43 47` only emits `[A-Za-z0-9+/]`. -/
theorem base64_std_alphabet_spec (v : UInt32) :
    let ch := base64_encode_common_sextet v 43 47
    (65 ≤ ch ∧ ch ≤ 90) ∨ (97 ≤ ch ∧ ch ≤ 122) ∨ (48 ≤ ch ∧ ch ≤ 57) ∨ ch = 43 ∨ ch = 47 := by
  dsimp only
  rw [b64_encode_eq]
  have h : let c := b64EncodeBv v.toBitVec 43#32 47#32
      (65#8 ≤ c ∧ c ≤ 90#8) ∨ (97#8 ≤ c ∧ c ≤ 122#8) ∨ (48#8 ≤ c ∧ c ≤ 57#8) ∨ c = 43#8 ∨ c = 47#8 := by
    rw [b64EncodeBv_mod64]
    have hall : ∀ k : Fin 64,
        let c := b64EncodeBv (BitVec.ofNat 32 k.val) 43#32 47#32
        ((65#8 ≤ c && c ≤ 90#8) || (97#8 ≤ c && c ≤ 122#8) || (48#8 ≤ c && c ≤ 57#8) ||
          c == 43#8 || c == 47#8) = true := by decide
    have hk := hall ⟨v.toBitVec.toNat % 64, Nat.mod_lt _ (by decide)⟩
    simp only [Bool.or_eq_true, Bool.and_eq_true, decide_eq_true_eq, beq_iff_eq] at hk
    rcases hk with ((((h | h) | h) | h) | h)
    · exact Or.inl h
    · exact Or.inr (Or.inl h)
    · exact Or.inr (Or.inr (Or.inl h))
    · exact Or.inr (Or.inr (Or.inr (Or.inl h)))
    · exact Or.inr (Or.inr (Or.inr (Or.inr h)))
  rcases h with ⟨a, b⟩ | ⟨a, b⟩ | ⟨a, b⟩ | h | h
  · exact Or.inl ⟨UInt8.le_iff_toBitVec_le.mpr a, UInt8.le_iff_toBitVec_le.mpr b⟩
  · exact Or.inr (Or.inl ⟨UInt8.le_iff_toBitVec_le.mpr a, UInt8.le_iff_toBitVec_le.mpr b⟩)
  · exact Or.inr (Or.inr (Or.inl ⟨UInt8.le_iff_toBitVec_le.mpr a, UInt8.le_iff_toBitVec_le.mpr b⟩))
  · exact Or.inr (Or.inr (Or.inr (Or.inl (UInt8.toBitVec_inj.mp h))))
  · exact Or.inr (Or.inr (Or.inr (Or.inr (UInt8.toBitVec_inj.mp h))))

/-- RFC 4648 §5 alphabet compliance: `base64_encode_common_sextet v 45 95` only emits `[A-Za-z0-9-_]`. -/
theorem base64_url_alphabet_spec (v : UInt32) :
    let ch := base64_encode_common_sextet v 45 95
    (65 ≤ ch ∧ ch ≤ 90) ∨ (97 ≤ ch ∧ ch ≤ 122) ∨ (48 ≤ ch ∧ ch ≤ 57) ∨ ch = 45 ∨ ch = 95 := by
  dsimp only
  rw [b64_encode_eq]
  have h : let c := b64EncodeBv v.toBitVec 45#32 95#32
      (65#8 ≤ c ∧ c ≤ 90#8) ∨ (97#8 ≤ c ∧ c ≤ 122#8) ∨ (48#8 ≤ c ∧ c ≤ 57#8) ∨ c = 45#8 ∨ c = 95#8 := by
    rw [b64EncodeBv_mod64]
    have hall : ∀ k : Fin 64,
        let c := b64EncodeBv (BitVec.ofNat 32 k.val) 45#32 95#32
        ((65#8 ≤ c && c ≤ 90#8) || (97#8 ≤ c && c ≤ 122#8) || (48#8 ≤ c && c ≤ 57#8) ||
          c == 45#8 || c == 95#8) = true := by decide
    have hk := hall ⟨v.toBitVec.toNat % 64, Nat.mod_lt _ (by decide)⟩
    simp only [Bool.or_eq_true, Bool.and_eq_true, decide_eq_true_eq, beq_iff_eq] at hk
    rcases hk with ((((h | h) | h) | h) | h)
    · exact Or.inl h
    · exact Or.inr (Or.inl h)
    · exact Or.inr (Or.inr (Or.inl h))
    · exact Or.inr (Or.inr (Or.inr (Or.inl h)))
    · exact Or.inr (Or.inr (Or.inr (Or.inr h)))
  rcases h with ⟨a, b⟩ | ⟨a, b⟩ | ⟨a, b⟩ | h | h
  · exact Or.inl ⟨UInt8.le_iff_toBitVec_le.mpr a, UInt8.le_iff_toBitVec_le.mpr b⟩
  · exact Or.inr (Or.inl ⟨UInt8.le_iff_toBitVec_le.mpr a, UInt8.le_iff_toBitVec_le.mpr b⟩)
  · exact Or.inr (Or.inr (Or.inl ⟨UInt8.le_iff_toBitVec_le.mpr a, UInt8.le_iff_toBitVec_le.mpr b⟩))
  · exact Or.inr (Or.inr (Or.inr (Or.inl (UInt8.toBitVec_inj.mp h))))
  · exact Or.inr (Or.inr (Or.inr (Or.inr (UInt8.toBitVec_inj.mp h))))

/-- Decoder always returns a value in `[-1, 63]` for standard and URL alphabets. -/
theorem base64_decode_range (ch : UInt8) :
    (-1 ≤ base64_val ch ∧ base64_val ch ≤ 63) ∧
    (-1 ≤ base64url_val ch ∧ base64url_val ch ≤ 63) := by
  unfold base64_val base64url_val
  rw [b64_decode_eq, b64_decode_eq]
  have h1 : (-1#32 : BitVec 32).sle (b64DecodeBv ch.toBitVec 43#32 47#32) = true ∧
      (b64DecodeBv ch.toBitVec 43#32 47#32).sle 63#32 = true := by
    have hall := bv8_forall_fin (fun x =>
      (-1#32 : BitVec 32).sle (b64DecodeBv x 43#32 47#32) &&
      (b64DecodeBv x 43#32 47#32).sle 63#32) (by decide) ch.toBitVec
    exact (Bool.and_eq_true _ _).mp hall
  have h2 : (-1#32 : BitVec 32).sle (b64DecodeBv ch.toBitVec 45#32 95#32) = true ∧
      (b64DecodeBv ch.toBitVec 45#32 95#32).sle 63#32 = true := by
    have hall := bv8_forall_fin (fun x =>
      (-1#32 : BitVec 32).sle (b64DecodeBv x 45#32 95#32) &&
      (b64DecodeBv x 45#32 95#32).sle 63#32) (by decide) ch.toBitVec
    exact (Bool.and_eq_true _ _).mp hall
  simp only [Int32.le_iff_toInt_le]
  refine ⟨⟨?_, ?_⟩, ⟨?_, ?_⟩⟩
  · simpa [b64DecodeBv, BitVec.sle_eq_decide] using h1.1
  · simpa [b64DecodeBv, BitVec.sle_eq_decide] using h1.2
  · simpa [b64DecodeBv, BitVec.sle_eq_decide] using h2.1
  · simpa [b64DecodeBv, BitVec.sle_eq_decide] using h2.2

/-- `base64_val` and `base64url_val` agree everywhere except on `+ / - _`. -/
theorem base64_std_url_agree (ch : UInt8)
    (h : ch ≠ 43 ∧ ch ≠ 47 ∧ ch ≠ 45 ∧ ch ≠ 95) :
    base64_val ch = base64url_val ch := by
  unfold base64_val base64url_val
  rw [b64_decode_eq, b64_decode_eq]
  apply Int32.toBitVec_inj.mp
  have hne : ch.toBitVec ≠ 43#8 ∧ ch.toBitVec ≠ 47#8 ∧ ch.toBitVec ≠ 45#8 ∧ ch.toBitVec ≠ 95#8 :=
    ⟨fun e => h.1 (UInt8.toBitVec_inj.mp e), fun e => h.2.1 (UInt8.toBitVec_inj.mp e),
     fun e => h.2.2.1 (UInt8.toBitVec_inj.mp e), fun e => h.2.2.2 (UInt8.toBitVec_inj.mp e)⟩
  have hbv : b64DecodeBv ch.toBitVec 43#32 47#32 = b64DecodeBv ch.toBitVec 45#32 95#32 := by
    have hall := bv8_forall_fin (fun x =>
      (x == 43#8) || (x == 47#8) || (x == 45#8) || (x == 95#8) ||
      (b64DecodeBv x 43#32 47#32 == b64DecodeBv x 45#32 95#32)) (by decide) ch.toBitVec
    simp only [Bool.or_eq_true, beq_iff_eq] at hall
    rcases hall with ((((h1 | h2) | h3) | h4) | heq)
    · exact absurd h1 hne.1
    · exact absurd h2 hne.2.1
    · exact absurd h3 hne.2.2.1
    · exact absurd h4 hne.2.2.2
    · exact heq
  simpa [b64DecodeBv] using hbv

/-- `base64_unpadded_len` accepts empty input with length `0`. -/
theorem base64_unpadded_len_empty (padded_only : Bool) :
    base64_unpadded_len #[] padded_only = .ok (0, true) := by
  cases padded_only <;> decide

/-- Unpadded `base64_unpadded_len` rejects any input with `len % 4 = 1`. -/
theorem base64_unpadded_len_mod4_eq_1_rejected (encoded : Array UInt8)
    (hmod : encoded.size % 4 = 1) (hsz : encoded.size < 2 ^ 63) :
    base64_unpadded_len encoded false = .ok (0, false) := by
  have hl : (Hiss.len encoded).toInt = (encoded.size : Int) := int64_len_toInt encoded hsz
  have hgt0 : Hiss.len encoded > 0 :=
    Int64.lt_iff_toInt_lt.mpr (by rw [hl, show (0 : Int64).toInt = 0 by decide]; omega)
  have hsub1 : (Hiss.len encoded - 1).toInt = (encoded.size : Int) - 1 := by
    simpa [hl] using int64_sub_ofNat_toInt (Hiss.len encoded) 1 (by omega) (by omega)
  have hsub_lo : 0 ≤ (Hiss.len encoded - 1).toInt := by omega
  have hsub_hi : (Hiss.len encoded - 1).toInt.toNat < encoded.size := by omega
  have hand3 : ((Hiss.len encoded) &&& 3).toInt = 1 := by
    have hto : (Hiss.len encoded).toBitVec.toNat = encoded.size := by
      have : (Hiss.len encoded).toInt = (encoded.size : Int) := hl
      rw [Int64.toInt, BitVec.toInt_eq_toNat_cond] at this
      have hlt : (Hiss.len encoded).toBitVec.toNat < 2 ^ 64 := (Hiss.len encoded).toBitVec.isLt
      split at this <;> omega
    have hand_nat : ((Hiss.len encoded) &&& 3).toBitVec.toNat = 1 := by
      rw [Int64.toBitVec_and, BitVec.toNat_and, hto]
      change encoded.size &&& (2 ^ 2 - 1) = 1
      rw [Nat.and_two_pow_sub_one_eq_mod]; omega
    rw [Int64.toInt, BitVec.toInt_eq_toNat_cond, hand_nat]; decide
  have hne0 : (((Hiss.len encoded) &&& 3) == 0) = false := by
    apply beq_false_of_ne; intro heq
    have := congrArg Int64.toInt heq
    rw [hand3, show (0 : Int64).toInt = 0 by decide] at this; omega
  have hne1 : ((Hiss.len encoded) &&& 3) = 1 :=
    Int64.toInt_inj.mp (by rw [hand3, show (1 : Int64).toInt = 1 by decide])
  unfold base64_unpadded_len
  rw [ite_eq_right (by rw [decide_eq_true hgt0]; decide)]
  rw [Hiss.get_of_bounds encoded (Hiss.len encoded - 1) hsub_lo hsub_hi]
  dsimp only [bind, Except.bind, pure, Except.pure]
  have hlast_def : ∀ b : UInt8, b = 61 ∨ b ≠ 61 := fun b =>
    if h : b = 61 then Or.inl h else Or.inr h
  rcases hlast_def (encoded[(Hiss.len encoded - 1).toInt.toNat]'hsub_hi) with hlast | hlast
  · have hb : (encoded[(Hiss.len encoded - 1).toInt.toNat]'hsub_hi == 61) = true := beq_iff_eq.mpr hlast
    rw [ite_eq_left (by rw [hb]; decide),
        ite_eq_left (by rw [hne0]; simp)]
  · have hb : (encoded[(Hiss.len encoded - 1).toInt.toNat]'hsub_hi == 61) = false := beq_false_of_ne hlast
    rw [ite_eq_right (by rw [hb]; decide),
        ite_eq_left (by rw [hne1]; decide)]

/-- `base64_unpadded_len` always returns a valid length `0 ≤ n ≤ encoded.size` when `ok = true`. -/
theorem base64_unpadded_len_bounds (encoded : Array UInt8) (padded_only : Bool)
    (n : Int64) (hsz : encoded.size < 2 ^ 63)
    (h : base64_unpadded_len encoded padded_only = .ok (n, true)) :
    0 ≤ n.toInt ∧ n.toInt ≤ (encoded.size : Int) := by
  have hl : (Hiss.len encoded).toInt = (encoded.size : Int) := int64_len_toInt encoded hsz
  unfold base64_unpadded_len at h
  by_cases hpos : Hiss.len encoded > 0
  · have hpos' : 0 < encoded.size := by
      have := Int64.lt_iff_toInt_lt.mp hpos
      rw [hl, show (0 : Int64).toInt = 0 by decide] at this; omega
    have hsub1 : (Hiss.len encoded - 1).toInt = (encoded.size : Int) - 1 := by
      simpa [hl] using int64_sub_ofNat_toInt (Hiss.len encoded) 1 (by omega) (by omega)
    rw [ite_eq_right (by simp [hpos])] at h
    rw [Hiss.get_of_bounds encoded (Hiss.len encoded - 1) (by omega) (by omega)] at h
    dsimp only [bind, Except.bind, pure, Except.pure] at h
    by_cases hpad : (padded_only || (encoded[(Hiss.len encoded - 1).toInt.toNat]'(by omega) == 61)) = true
    · rw [ite_eq_left hpad] at h
      by_cases hmult : ((Hiss.len encoded >= 4) && (((Hiss.len encoded) &&& 3) == 0)) = true
      · have hge4 : 4 ≤ encoded.size := by
          have := Int64.le_iff_toInt_le.mp (of_decide_eq_true (Bool.and_eq_true _ _ |>.mp hmult).1)
          rw [hl, show (4 : Int64).toInt = 4 by decide] at this; omega
        rw [ite_eq_right (by simp [hmult])] at h
        by_cases hne : (encoded[(Hiss.len encoded - 1).toInt.toNat]'(by omega) != 61) = true
        · rw [ite_eq_left hne] at h
          simp only [Except.ok.injEq, Prod.mk.injEq, and_true] at h
          rw [← h, hl]; omega
        · rw [ite_eq_right hne] at h
          have hsub2 : (Hiss.len encoded - 2).toInt = (encoded.size : Int) - 2 := by
            simpa [hl] using int64_sub_ofNat_toInt (Hiss.len encoded) 2 (by omega) (by omega)
          rw [Hiss.get_of_bounds encoded (Hiss.len encoded - 2) (by omega) (by omega)] at h
          dsimp only [bind, Except.bind, pure, Except.pure] at h
          simp only [Except.ok.injEq, Prod.mk.injEq, and_true] at h
          rw [← h]
          split
          · rw [hsub2]; omega
          · rw [hsub1]; omega
      · simp [hmult] at h
    · rw [ite_eq_right hpad] at h
      by_cases hrem : (((Hiss.len encoded) &&& 3) != 1) = true
      · rw [ite_eq_right (by simp [hrem])] at h
        simp only [Except.ok.injEq, Prod.mk.injEq, and_true] at h
        rw [← h, hl]; omega
      · simp [hrem] at h
  · rw [ite_eq_left (by simp [hpos])] at h
    simp only [pure, Except.pure, Except.ok.injEq, Prod.mk.injEq, and_true] at h
    rw [← h]; exact ⟨by decide, by rw [show (0 : Int64).toInt = 0 by decide]; omega⟩

/-- Note: `base64_unpadded_len` only inspects the final two bytes, so `"===="` yields `(2, true)`;
full validation (`is_valid_base64`) rejects it because earlier bytes are not in the Base64 alphabet. -/
theorem base64_unpadded_len_quad_eq_vs_validator :
    base64_unpadded_len #[61, 61, 61, 61] true = .ok (2, true) ∧
    is_valid_base64 #[61, 61, 61, 61] = .ok false := by
  decide

/-- `is_valid_base64` rejects every non-empty input with length `< 4` or `len % 4 ≠ 0`. -/
theorem is_valid_base64_rejects_bad_len (src : Array UInt8)
    (hne : 0 < src.size) (hbad : src.size < 4 ∨ src.size % 4 ≠ 0) (hsz : src.size < 2 ^ 63) :
    is_valid_base64 src = .ok false := by
  have hl : (Hiss.len src).toInt = (src.size : Int) := int64_len_toInt src hsz
  unfold is_valid_base64 is_valid_base64_padded_common
  have hto_len : (Hiss.len src).toBitVec.toNat = src.size := by
    have : (Hiss.len src).toInt = (src.size : Int) := hl
    rw [Int64.toInt, BitVec.toInt_eq_toNat_cond] at this
    have hlt := (Hiss.len src).toBitVec.isLt
    split at this <;> omega
  have hgt0 : Hiss.len src > 0 :=
    Int64.lt_iff_toInt_lt.mpr (by rw [hl, show (0 : Int64).toInt = 0 by decide]; omega)
  have hbad' : ((Hiss.len src >= 4) && (((Hiss.len src) &&& 3) == 0)) = false := by
    simp only [Bool.and_eq_false_iff, decide_eq_false_iff_not, beq_eq_false_iff_ne]
    rcases hbad with hlt | hmod
    · left; intro hge
      have := Int64.le_iff_toInt_le.mp hge
      rw [hl, show (4 : Int64).toInt = 4 by decide] at this; omega
    · right; intro heq
      have hnat := congrArg (fun x : Int64 => x.toBitVec.toNat) heq
      rw [Int64.toBitVec_and, BitVec.toNat_and, hto_len] at hnat
      change src.size &&& (2 ^ 2 - 1) = 0 at hnat
      rw [Nat.and_two_pow_sub_one_eq_mod] at hnat; omega
  rw [ite_eq_right (by simp [hgt0]), ite_eq_left (by simp [hbad'])]
  rfl

/-- `is_valid_base64url` rejects every input with `len % 4 = 1`. -/
theorem is_valid_base64url_rejects_mod4_eq_1 (src : Array UInt8)
    (hmod : src.size % 4 = 1) (hsz : src.size < 2 ^ 63) :
    is_valid_base64url src = .ok false := by
  have hl : (Hiss.len src).toInt = (src.size : Int) := int64_len_toInt src hsz
  have hto_len : (Hiss.len src).toBitVec.toNat = src.size := by
    have : (Hiss.len src).toInt = (src.size : Int) := hl
    rw [Int64.toInt, BitVec.toInt_eq_toNat_cond] at this
    have hlt := (Hiss.len src).toBitVec.isLt
    split at this <;> omega
  have hgt0 : Hiss.len src > 0 :=
    Int64.lt_iff_toInt_lt.mpr (by rw [hl, show (0 : Int64).toInt = 0 by decide]; omega)
  have hsub1 : (Hiss.len src - 1).toInt = (src.size : Int) - 1 := by
    simpa [hl] using int64_sub_ofNat_toInt (Hiss.len src) 1 (by omega) (by omega)
  have hsub_lo : 0 ≤ (Hiss.len src - 1).toInt := by omega
  have hsub_hi : (Hiss.len src - 1).toInt.toNat < src.size := by omega
  have hmod1 : ((Hiss.len src) &&& 3) = 1 := by
    apply Int64.toInt_inj.mp
    have hand_nat : ((Hiss.len src) &&& 3).toBitVec.toNat = 1 := by
      rw [Int64.toBitVec_and, BitVec.toNat_and, hto_len]
      change src.size &&& (2 ^ 2 - 1) = 1
      rw [Nat.and_two_pow_sub_one_eq_mod]; omega
    rw [Int64.toInt, BitVec.toInt_eq_toNat_cond, hand_nat]; decide
  unfold is_valid_base64url
  rw [ite_eq_right (by simp [hgt0])]
  rw [Hiss.get_of_bounds src (Hiss.len src - 1) hsub_lo hsub_hi]
  dsimp only [bind, Except.bind, pure, Except.pure]
  have hlast_def : ∀ b : UInt8, b = 61 ∨ b ≠ 61 := fun b =>
    if h : b = 61 then Or.inl h else Or.inr h
  rcases hlast_def (src[(Hiss.len src - 1).toInt.toNat]'hsub_hi) with hlast | hlast
  · have hb : (src[(Hiss.len src - 1).toInt.toNat]'hsub_hi == 61) = true := beq_iff_eq.mpr hlast
    rw [ite_eq_left hb]
    unfold is_valid_padded_base64url is_valid_base64_padded_common
    have hbad' : ((Hiss.len src >= 4) && (((Hiss.len src) &&& 3) == 0)) = false := by
      simp only [Bool.and_eq_false_iff, beq_eq_false_iff_ne]
      right; rw [hmod1]; decide
    rw [ite_eq_right (by simp [hgt0]), ite_eq_left (by simp only [hbad', Bool.not_false])]
    rfl
  · have hb : (src[(Hiss.len src - 1).toInt.toNat]'hsub_hi == 61) = false := beq_false_of_ne hlast
    rw [ite_eq_right (by simp only [hb, Bool.false_eq_true, not_false_eq_true])]
    rw [ite_eq_left (by simp only [hmod1]; decide)]

end WingProofs.WingBase64Props
