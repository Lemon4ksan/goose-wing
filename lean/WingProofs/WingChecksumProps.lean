-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

-- Formal proofs over `WingProofs.Gen.WingChecksum` (translated from goose-wing/core/compress/checksum.goose).
import WingProofs.Gen.WingChecksum

namespace WingProofs.WingChecksumProps

open Hiss
open WingProofs.Gen.WingChecksum

private def bytesRange (n : Nat) : Array UInt8 :=
  Array.ofFn (fun i : Fin n => UInt8.ofNat i.val)

-- Canonical XXH64 test vectors (verified against RFC 8878 / XXH64 reference formula).
-- Note: `xxh64` uses `while` loops for 32B+ and 8B+ chunks, which emit opaque `Lean.Loop.forIn`,
-- so full end-to-end vectors are checked via `#guard` while all pure building blocks carry kernel proofs.
#guard xxh64 #[] 0 == .ok 0xEF46DB3751D8E999
#guard xxh64 #[] 0x9E3779B185EBCA87 == .ok 0x6EC6D05F61C7E7A7
#guard xxh64 #[0x61] 0 == .ok 0xD24EC4F1A98C6E5B                          -- "a"
#guard xxh64 #[0x61, 0x62, 0x63] 0 == .ok 0x44BC2CF5AD770999              -- "abc"
#guard xxh64 #[0x31, 0x32, 0x33, 0x34] 0 == .ok 0xD8316E61D84F6BA4        -- "1234"
#guard xxh64 #[0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38] 0 == .ok 0xD2D02F08CF7CFD4A
#guard xxh64 #[0x48, 0x65, 0x6C, 0x6C, 0x6F, 0x2C, 0x20, 0x57, 0x6F, 0x72, 0x6C, 0x64, 0x21] 0 ==
  .ok 0xC49AACF8080FE47F                                                  -- "Hello, World!"
#guard xxh64 (bytesRange 32) 0 == .ok 0xCBF59C5116FF32B4
#guard xxh64 (bytesRange 64) 0 == .ok 0xF7C67301DB6713F0
#guard xxh64 (bytesRange 37) 0x123456789ABCDEF0 == .ok 0xA8C570614775E22A
#guard xxh64_digest_32 #[] == .ok 0x51D8E999
#guard xxh64_digest_32 (bytesRange 32) == .ok 0x16FF32B4
#guard xxh64_digest_32 (bytesRange 64) == .ok 0xDB6713F0
#guard xxh64_avalanche 0 == 0
#guard xxh64_avalanche 1 != xxh64_avalanche 0

private theorem cast_u64_u32_eq' (r : UInt64) :
    (Hiss.cast r : UInt32) = UInt32.ofBitVec (r.toBitVec.setWidth 32) := by
  apply UInt32.toBitVec_inj.mp
  change BitVec.ofInt 32 (r.toNat : Int) = r.toBitVec.setWidth 32
  rw [BitVec.ofInt_natCast]
  apply BitVec.eq_of_toNat_eq
  simp [BitVec.toNat_ofNat, BitVec.toNat_setWidth]

private theorem cast_u32_u64_eq' (x : UInt32) :
    (Hiss.cast x : UInt64) = UInt64.ofBitVec (x.toBitVec.setWidth 64) := by
  apply UInt64.toBitVec_inj.mp
  change BitVec.ofInt 64 (x.toNat : Int) = x.toBitVec.setWidth 64
  rw [BitVec.ofInt_natCast]
  apply BitVec.eq_of_toNat_eq
  simp [BitVec.toNat_ofNat, BitVec.toNat_setWidth]

private theorem shl_u64_u64_eq' (x s : UInt64) :
    Hiss.shl x s = x <<< (s &&& 63) := by
  have hs : Hiss.shl x s = x <<< (UInt64.ofNat (s.toNat % 64)) := by
    simpa [Hiss.shl, ShiftCount.toIntCount] using shl_u64_nat_eq x s.toNat
  rw [hs]
  congr 1
  apply UInt64.toBitVec_inj.mp
  apply BitVec.eq_of_toNat_eq
  change (s.toNat % 64) % 2 ^ 64 = (s &&& 63).toNat
  rw [UInt64.toNat_and, show (63 : UInt64).toNat = 63 by decide,
      Nat.mod_eq_of_lt (by omega : s.toNat % 64 < 2 ^ 64)]
  change s.toNat % 64 = s.toNat &&& (2 ^ 6 - 1)
  rw [Nat.and_two_pow_sub_one_eq_mod]

private theorem shr_u64_u64_eq' (x s : UInt64) :
    Hiss.shr x s = x >>> (s &&& 63) := by
  have hs : Hiss.shr x s = x >>> (UInt64.ofNat (s.toNat % 64)) := by
    simpa [Hiss.shr, ShiftCount.toIntCount] using shr_u64_nat_eq x s.toNat
  rw [hs]
  congr 1
  apply UInt64.toBitVec_inj.mp
  apply BitVec.eq_of_toNat_eq
  change (s.toNat % 64) % 2 ^ 64 = (s &&& 63).toNat
  rw [UInt64.toNat_and, show (63 : UInt64).toNat = 63 by decide,
      Nat.mod_eq_of_lt (by omega : s.toNat % 64 < 2 ^ 64)]
  change s.toNat % 64 = s.toNat &&& (2 ^ 6 - 1)
  rw [Nat.and_two_pow_sub_one_eq_mod]

private theorem bv_getLsbD_rotl {w : Nat} (x : BitVec w) (k i : Nat) (hk : k < w) (hi : i < w) :
    ((x <<< k) ||| (x >>> ((w - k) % w))).getLsbD i =
      x.getLsbD ((i + w - k) % w) := by
  rw [BitVec.getLsbD_or, BitVec.getLsbD_shiftLeft, BitVec.getLsbD_ushiftRight]
  by_cases h0 : k = 0
  · subst h0
    simp only [Nat.sub_zero, Nat.mod_self, Nat.add_zero, Nat.mod_eq_of_lt hi,
      Nat.not_lt_zero, decide_false, Bool.false_and, hi, decide_true, Bool.true_and,
      Bool.false_or]
    have hadd_mod : (i + w) % w = i := by rw [Nat.add_mod_right, Nat.mod_eq_of_lt hi]
    simp [hadd_mod, Nat.not_lt.mpr (Nat.zero_le i)]
  · have hinv : (w - k) % w = w - k := Nat.mod_eq_of_lt (by omega)
    rw [hinv]
    by_cases hlt : i < k
    · simp only [show i < k from hlt, decide_true, Bool.not_true, Bool.false_and,
        Bool.false_or, decide_eq_true hi, Bool.true_and]
      rw [show w - k + i = (i + w - k) % w by rw [Nat.mod_eq_of_lt (by omega)]; omega]
    · have hof : x.getLsbD (w - k + i) = false := BitVec.getLsbD_of_ge x _ (by omega)
      simp only [show ¬(i < k) from hlt, decide_false, Bool.not_false, Bool.true_and,
        decide_eq_true hi, hof, Bool.or_false]
      rw [show i - k = (i + w - k) % w by
        rw [show i + w - k = (i - k) + w by omega, Nat.add_mod_right,
          Nat.mod_eq_of_lt (by omega)]]

private theorem xxh64_rotl_getLsbD (x r : UInt64) (i : Nat) (hi : i < 64) :
    (xxh64_rotl x r).toBitVec.getLsbD i = x.toBitVec.getLsbD ((i + 64 - r.toNat % 64) % 64) := by
  simp only [xxh64_rotl, rotl64, cast_u64_u32_eq, cast_u32_u64_eq, shl_u64_u64_eq', shr_u64_u64_eq',
    Id.run, pure, Pure.pure, UInt64.toBitVec_or, UInt64.toBitVec_shiftLeft,
    UInt64.toBitVec_shiftRight, BitVec.shiftLeft_eq', BitVec.ushiftRight_eq']
  have hr32 : (UInt32.ofBitVec (r.toBitVec.setWidth 32)).toNat = r.toNat % 2 ^ 32 := by
    change (r.toBitVec.setWidth 32).toNat = _; rw [BitVec.toNat_setWidth]; rfl
  have h1 : (((UInt64.ofBitVec ((UInt32.ofBitVec (r.toBitVec.setWidth 32) &&& 63).toBitVec.setWidth 64) &&& 63).toBitVec % 64).toNat) =
      r.toNat % 64 := by
    rw [BitVec.toNat_umod, UInt64.toBitVec_and, BitVec.toNat_and,
      show (64 : BitVec 64).toNat = 64 from rfl,
      show (63 : UInt64).toBitVec.toNat = 63 from rfl,
      UInt64.toBitVec_ofBitVec, BitVec.toNat_setWidth,
      show (UInt32.ofBitVec (r.toBitVec.setWidth 32) &&& 63).toBitVec.toNat =
        (UInt32.ofBitVec (r.toBitVec.setWidth 32) &&& 63).toNat from rfl,
      UInt32.toNat_and, show (63 : UInt32).toNat = 63 from rfl, hr32,
      show (63 : Nat) = 2 ^ 6 - 1 from rfl, Nat.and_two_pow_sub_one_eq_mod,
      Nat.and_two_pow_sub_one_eq_mod]
    omega
  have h2 : (((UInt64.ofBitVec (((0 - UInt32.ofBitVec (r.toBitVec.setWidth 32)) &&& 63).toBitVec.setWidth 64) &&& 63).toBitVec % 64).toNat) =
      (64 - r.toNat % 64) % 64 := by
    rw [BitVec.toNat_umod, UInt64.toBitVec_and, BitVec.toNat_and,
      show (64 : BitVec 64).toNat = 64 from rfl,
      show (63 : UInt64).toBitVec.toNat = 63 from rfl,
      UInt64.toBitVec_ofBitVec, BitVec.toNat_setWidth,
      show ((0 - UInt32.ofBitVec (r.toBitVec.setWidth 32)) &&& 63).toBitVec.toNat =
        ((0 - UInt32.ofBitVec (r.toBitVec.setWidth 32)) &&& 63).toNat from rfl,
      UInt32.toNat_and, show (63 : UInt32).toNat = 63 from rfl, UInt32.toNat_sub,
      show (0 : UInt32).toNat = 0 from rfl, hr32,
      show (63 : Nat) = 2 ^ 6 - 1 from rfl, Nat.and_two_pow_sub_one_eq_mod,
      Nat.and_two_pow_sub_one_eq_mod]
    have : r.toNat % 2 ^ 32 < 2 ^ 32 := Nat.mod_lt _ (by decide)
    omega
  rw [h1, h2]
  exact bv_getLsbD_rotl x.toBitVec (r.toNat % 64) i (Nat.mod_lt _ (by decide)) hi

/-- `xxh64_rotl` by 0 is the identity. -/
theorem xxh64_rotl_zero (x : UInt64) : xxh64_rotl x 0 = x := by
  apply UInt64.eq_of_toBitVec_eq; apply BitVec.eq_of_getLsbD_eq; intro i hi
  rw [xxh64_rotl_getLsbD x 0 i hi]; congr 1
  change (i + 64 - 0 % 64) % 64 = i; omega

/-- `xxh64_rotl` by 64 is the identity. -/
theorem xxh64_rotl_64 (x : UInt64) : xxh64_rotl x 64 = x := by
  apply UInt64.eq_of_toBitVec_eq; apply BitVec.eq_of_getLsbD_eq; intro i hi
  rw [xxh64_rotl_getLsbD x 64 i hi]; congr 1
  change (i + 64 - 64 % 64) % 64 = i; omega

/-- `xxh64_rotl` is periodic modulo 64. -/
theorem xxh64_rotl_periodic (x r : UInt64) :
    xxh64_rotl x (r + 64) = xxh64_rotl x r := by
  apply UInt64.eq_of_toBitVec_eq; apply BitVec.eq_of_getLsbD_eq; intro i hi
  rw [xxh64_rotl_getLsbD x (r + 64) i hi, xxh64_rotl_getLsbD x r i hi]
  congr 1
  rw [UInt64.toNat_add, show (64 : UInt64).toNat = 64 from rfl]
  have hr : r.toNat < 2 ^ 64 := r.toBitVec.isLt
  omega

/-- Rotating left by `r` then by `64 - r` recovers the original 64-bit word. -/
theorem xxh64_rotl_inverse (x r : UInt64) :
    xxh64_rotl (xxh64_rotl x r) (0 - r) = x := by
  apply UInt64.eq_of_toBitVec_eq; apply BitVec.eq_of_getLsbD_eq; intro i hi
  rw [xxh64_rotl_getLsbD _ (0 - r) i hi, xxh64_rotl_getLsbD x r _ (Nat.mod_lt _ (by decide))]
  congr 1
  have hr : r.toNat < 2 ^ 64 := r.toBitVec.isLt
  have hneg : (0 - r).toNat % 64 = (64 - r.toNat % 64) % 64 := by
    change (2 ^ 64 - r.toNat + 0) % 2 ^ 64 % 64 = (64 - r.toNat % 64) % 64; omega
  rw [hneg]; omega

private def P1_INV : UInt64 := 0x0887493432BADB37
private def P2_INV : UInt64 := 0x0BA79078168D4BAF
private def P3_INV : UInt64 := 0xE9E9F4C41D6DF849

private theorem p1_mul_inv : XXH64_PRIME1 * P1_INV = 1 := by decide
private theorem p2_mul_inv : XXH64_PRIME2 * P2_INV = 1 := by decide
private theorem p3_mul_inv : XXH64_PRIME3 * P3_INV = 1 := by decide
private theorem inv_mul_p2 : P2_INV * XXH64_PRIME2 = 1 := by decide
private theorem inv_mul_p3 : P3_INV * XXH64_PRIME3 = 1 := by decide

private theorem mul_right_cancel_of_inv {a b p pinv : UInt64} (hinv : p * pinv = 1)
    (h : a * p = b * p) : a = b := by
  have := congrArg (· * pinv) h
  simpa only [UInt64.mul_assoc, hinv, UInt64.mul_one] using this

/-- `xxh64_round` is injective in its accumulator argument `acc` for every `input`. -/
theorem xxh64_round_injective_acc (input a₁ a₂ : UInt64)
    (h : xxh64_round a₁ input = xxh64_round a₂ input) : a₁ = a₂ := by
  unfold xxh64_round at h
  simp only [Id.run, pure, Pure.pure] at h
  have h1 : xxh64_rotl (a₁ + input * XXH64_PRIME2) 31 =
      xxh64_rotl (a₂ + input * XXH64_PRIME2) 31 :=
    mul_right_cancel_of_inv p1_mul_inv h
  have h2 := congrArg (fun x => xxh64_rotl x (0 - 31)) h1
  rw [xxh64_rotl_inverse, xxh64_rotl_inverse] at h2
  have h3 := congrArg (fun x => x - input * XXH64_PRIME2) h2
  simpa only [UInt64.add_sub_cancel] using h3

/-- `xxh64_merge_round` is injective in its accumulator argument `acc` for every `val`. -/
theorem xxh64_merge_round_injective_acc (val a₁ a₂ : UInt64)
    (h : xxh64_merge_round a₁ val = xxh64_merge_round a₂ val) : a₁ = a₂ := by
  unfold xxh64_merge_round at h
  simp only [Id.run, pure, Pure.pure] at h
  have h1 := congrArg (fun x => x - XXH64_PRIME4) h
  simp only [UInt64.add_sub_cancel] at h1
  have h2 : a₁ ^^^ xxh64_round 0 val = a₂ ^^^ xxh64_round 0 val :=
    mul_right_cancel_of_inv p1_mul_inv h1
  have h3 := congrArg (fun x => x ^^^ xxh64_round 0 val) h2
  apply UInt64.eq_of_toBitVec_eq; apply BitVec.eq_of_getLsbD_eq; intro i hi
  have hb := congrArg (fun v => v.toBitVec.getLsbD i) h3
  simp only [UInt64.toBitVec_xor, BitVec.getLsbD_xor] at hb
  cases h1 : a₁.toBitVec.getLsbD i <;> cases h2' : a₂.toBitVec.getLsbD i <;>
    cases h3' : (xxh64_round 0 val).toBitVec.getLsbD i <;> simp_all

/-- `xxh64_avalanche` maps `0` to `0`. -/
theorem xxh64_avalanche_zero : xxh64_avalanche 0 = 0 := by
  decide

private def unxorshift33 (y : UInt64) : UInt64 := y ^^^ (y >>> 33)
private def unxorshift29 (y : UInt64) : UInt64 := y ^^^ (y >>> 29) ^^^ (y >>> 58)
private def unxorshift32 (y : UInt64) : UInt64 := y ^^^ (y >>> 32)

/-- Explicit two-sided inverse of `xxh64_avalanche`. -/
def xxh64_unavalanche (h : UInt64) : UInt64 :=
  let h := unxorshift32 h
  let h := h * P3_INV
  let h := unxorshift29 h
  let h := h * P2_INV
  unxorshift33 h

private theorem u64_shr_getLsbD (x : UInt64) (s i : Nat) (hs : s < 64) :
    (x >>> UInt64.ofNat s).toBitVec.getLsbD i = x.toBitVec.getLsbD (s + i) := by
  rw [UInt64.toBitVec_shiftRight, BitVec.ushiftRight_eq',
    show ((UInt64.ofNat s).toBitVec % 64).toNat = s by
      rw [BitVec.toNat_umod]; simp [UInt64.toBitVec_ofNat, BitVec.toNat_ofNat]; omega,
    BitVec.getLsbD_ushiftRight]

private theorem xorshift_inv_half (s : Nat) (hs_lo : 32 ≤ s) (hs_hi : s < 64) (x : UInt64) :
    (x ^^^ (x >>> UInt64.ofNat s)) ^^^ ((x ^^^ (x >>> UInt64.ofNat s)) >>> UInt64.ofNat s) = x := by
  apply UInt64.eq_of_toBitVec_eq; apply BitVec.eq_of_getLsbD_eq; intro i hi
  simp only [UInt64.toBitVec_xor, BitVec.getLsbD_xor, u64_shr_getLsbD _ s _ hs_hi,
    BitVec.getLsbD_of_ge x.toBitVec (s + (s + i)) (by omega)]
  cases (x.toBitVec.getLsbD i) <;> cases (x.toBitVec.getLsbD (s + i)) <;> rfl

private theorem unxorshift33_inv (x : UInt64) : unxorshift33 (x ^^^ (x >>> 33)) = x :=
  xorshift_inv_half 33 (by decide) (by decide) x

private theorem unxorshift33_rinv (y : UInt64) : unxorshift33 y ^^^ (unxorshift33 y >>> 33) = y :=
  xorshift_inv_half 33 (by decide) (by decide) y

private theorem unxorshift29_inv (x : UInt64) : unxorshift29 (x ^^^ (x >>> 29)) = x := by
  unfold unxorshift29
  apply UInt64.eq_of_toBitVec_eq; apply BitVec.eq_of_getLsbD_eq; intro i hi
  have h29 : (29 : UInt64) = UInt64.ofNat 29 := rfl
  have h58 : (58 : UInt64) = UInt64.ofNat 58 := rfl
  rw [h29, h58]
  simp only [UInt64.toBitVec_xor, BitVec.getLsbD_xor,
    u64_shr_getLsbD _ 29 _ (by decide), u64_shr_getLsbD _ 58 _ (by decide),
    show 29 + (29 + i) = 58 + i by omega,
    BitVec.getLsbD_of_ge x.toBitVec (29 + (58 + i)) (by omega)]
  cases (x.toBitVec.getLsbD i) <;> cases (x.toBitVec.getLsbD (29 + i)) <;>
    cases (x.toBitVec.getLsbD (58 + i)) <;> rfl

private theorem unxorshift29_rinv (y : UInt64) : unxorshift29 y ^^^ (unxorshift29 y >>> 29) = y := by
  unfold unxorshift29
  apply UInt64.eq_of_toBitVec_eq; apply BitVec.eq_of_getLsbD_eq; intro i hi
  have h29 : (29 : UInt64) = UInt64.ofNat 29 := rfl
  have h58 : (58 : UInt64) = UInt64.ofNat 58 := rfl
  rw [h29, h58]
  simp only [UInt64.toBitVec_xor, BitVec.getLsbD_xor,
    u64_shr_getLsbD _ 29 _ (by decide), u64_shr_getLsbD _ 58 _ (by decide),
    show 29 + (29 + i) = 58 + i by omega,
    BitVec.getLsbD_of_ge y.toBitVec (58 + (29 + i)) (by omega)]
  cases (y.toBitVec.getLsbD i) <;> cases (y.toBitVec.getLsbD (29 + i)) <;>
    cases (y.toBitVec.getLsbD (58 + i)) <;> rfl

private theorem unxorshift32_inv (x : UInt64) : unxorshift32 (x ^^^ (x >>> 32)) = x :=
  xorshift_inv_half 32 (by decide) (by decide) x

private theorem unxorshift32_rinv (y : UInt64) : unxorshift32 y ^^^ (unxorshift32 y >>> 32) = y :=
  xorshift_inv_half 32 (by decide) (by decide) y

/-- `xxh64_unavalanche` is a left inverse of `xxh64_avalanche` over all `UInt64`. -/
theorem xxh64_unavalanche_avalanche (x : UInt64) :
    xxh64_unavalanche (xxh64_avalanche x) = x := by
  unfold xxh64_unavalanche xxh64_avalanche
  simp only [shr_u64_nat_eq,
    show UInt64.ofNat (33 % 64) = 33 from rfl,
    show UInt64.ofNat (29 % 64) = 29 from rfl,
    show UInt64.ofNat (32 % 64) = 32 from rfl,
    Id.run, pure, Pure.pure]
  rw [unxorshift32_inv, UInt64.mul_assoc, p3_mul_inv, UInt64.mul_one,
      unxorshift29_inv, UInt64.mul_assoc, p2_mul_inv, UInt64.mul_one,
      unxorshift33_inv]

/-- `xxh64_unavalanche` is a right inverse of `xxh64_avalanche` over all `UInt64`. -/
theorem xxh64_avalanche_unavalanche (y : UInt64) :
    xxh64_avalanche (xxh64_unavalanche y) = y := by
  unfold xxh64_unavalanche xxh64_avalanche
  simp only [shr_u64_nat_eq,
    show UInt64.ofNat (33 % 64) = 33 from rfl,
    show UInt64.ofNat (29 % 64) = 29 from rfl,
    show UInt64.ofNat (32 % 64) = 32 from rfl,
    Id.run, pure, Pure.pure]
  rw [unxorshift33_rinv, UInt64.mul_assoc, inv_mul_p2, UInt64.mul_one,
      unxorshift29_rinv, UInt64.mul_assoc, inv_mul_p3, UInt64.mul_one,
      unxorshift32_rinv]

/-- `xxh64_avalanche` is bijective (hence injective: zero finalizer collisions over `2^64` inputs). -/
theorem xxh64_avalanche_injective {x₁ x₂ : UInt64}
    (h : xxh64_avalanche x₁ = xxh64_avalanche x₂) : x₁ = x₂ := by
  have := congrArg xxh64_unavalanche h
  rwa [xxh64_unavalanche_avalanche, xxh64_unavalanche_avalanche] at this

/-- `xxh64_digest_32` returns exactly the low 32 bits of `xxh64 buf 0`. -/
theorem xxh64_digest_32_eq_low32 (buf : Array UInt8) (h : UInt64)
    (heval : xxh64 buf 0 = .ok h) :
    xxh64_digest_32 buf = .ok (UInt32.ofBitVec (h.toBitVec.setWidth 32)) := by
  unfold xxh64_digest_32
  rw [heval]
  simp only [bind, Except.bind, pure, Except.pure, Except.ok.injEq, cast_u64_u32_eq]
  apply UInt32.toBitVec_inj.mp
  apply BitVec.eq_of_toNat_eq
  simp only [UInt32.toBitVec_ofBitVec, BitVec.toNat_setWidth, UInt64.toBitVec_and, BitVec.toNat_and]
  change (h.toNat &&& (2 ^ 32 - 1)) % 2 ^ 32 = h.toNat % 2 ^ 32
  rw [Nat.and_two_pow_sub_one_eq_mod, Nat.mod_mod]

end WingProofs.WingChecksumProps
