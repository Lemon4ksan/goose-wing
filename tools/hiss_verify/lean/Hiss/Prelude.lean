-- SPDX-License-Identifier: Apache-2.0
-- Copyright (c) 2026 Lemon4ksan

-- Goose release-build scalar semantics for Lean 4 verification models.
-- Every operation cites its corresponding section in docs/goose_spec.md.

namespace Hiss

/-- Runtime abort reasons modeled by `Hiss.Res`.
See `docs/goose_spec.md` §6.2 (integer division/overflow), §6.3 (conversions),
and §10.4 (slice/array bounds checks). -/
inductive Abort where
  | divByZero
  | overflow
  | castRange
  | outOfBounds
  | assertFailed
  | abort
  deriving DecidableEq, Repr, Inhabited

/-- Result type for Goose functions that may abort (`docs/goose_spec.md` §6.2). -/
abbrev Res (α : Type) := Except Abort α

instance {α : Type} [DecidableEq α] : DecidableEq (Res α)
  | .ok a, .ok b =>
      match decEq a b with
      | isTrue h => isTrue (by rw [h])
      | isFalse h => isFalse (by intro e; injection e with h'; exact h h')
  | .error a, .error b =>
      match decEq a b with
      | isTrue h => isTrue (by rw [h])
      | isFalse h => isFalse (by intro e; injection e with h'; exact h h')
  | .ok _, .error _ => isFalse (by intro e; cases e)
  | .error _, .ok _ => isFalse (by intro e; cases e)

instance {α : Type} [BEq α] : BEq (Res α) where
  beq
    | .ok a, .ok b => a == b
    | .error e1, .error e2 => e1 == e2
    | _, _ => false

/-- Typeclass covering the eight fixed-width Goose integer types (`docs/goose_spec.md` §3.1, §6.2). -/
class GooseInt (α : Type) where
  width : Nat
  signed : Bool
  toInt : α → Int
  ofIntWrap : Int → α

instance : GooseInt Int8 where
  width := 8
  signed := true
  toInt := Int8.toInt
  ofIntWrap x := Int8.ofBitVec (BitVec.ofInt 8 x)

instance : GooseInt Int16 where
  width := 16
  signed := true
  toInt := Int16.toInt
  ofIntWrap x := Int16.ofBitVec (BitVec.ofInt 16 x)

instance : GooseInt Int32 where
  width := 32
  signed := true
  toInt := Int32.toInt
  ofIntWrap x := Int32.ofBitVec (BitVec.ofInt 32 x)

instance : GooseInt Int64 where
  width := 64
  signed := true
  toInt := Int64.toInt
  ofIntWrap x := Int64.ofBitVec (BitVec.ofInt 64 x)

instance : GooseInt UInt8 where
  width := 8
  signed := false
  toInt x := (x.toNat : Int)
  ofIntWrap x := UInt8.ofBitVec (BitVec.ofInt 8 x)

instance : GooseInt UInt16 where
  width := 16
  signed := false
  toInt x := (x.toNat : Int)
  ofIntWrap x := UInt16.ofBitVec (BitVec.ofInt 16 x)

instance : GooseInt UInt32 where
  width := 32
  signed := false
  toInt x := (x.toNat : Int)
  ofIntWrap x := UInt32.ofBitVec (BitVec.ofInt 32 x)

instance : GooseInt UInt64 where
  width := 64
  signed := false
  toInt x := (x.toNat : Int)
  ofIntWrap x := UInt64.ofBitVec (BitVec.ofInt 64 x)

/-- Shift-count conversion masked to `0..width-1` (`docs/goose_spec.md` §6.1, §6.2).
Separate from `GooseInt` so untyped numeric literals (defaulting to `Nat`) work directly. -/
class ShiftCount (β : Type) where
  toIntCount : β → Int

instance [GooseInt β] : ShiftCount β where
  toIntCount := GooseInt.toInt

instance : ShiftCount Nat where
  toIntCount n := (n : Int)

instance : ShiftCount Int where
  toIntCount x := x

/-- Truncating integer division (`docs/goose_spec.md` §6.2).
Aborts on division by zero in every build. At signed 64-bit width, `i64.min / -1`
aborts with `.overflow`; at narrower signed widths, `MIN / -1` wraps in release builds. -/
def div {α : Type} [GooseInt α] (a b : α) : Res α :=
  let ai := GooseInt.toInt a
  let bi := GooseInt.toInt b
  if bi == 0 then
    .error .divByZero
  else if GooseInt.signed α && GooseInt.width α == 64 && ai == -(2 ^ 63 : Int) && bi == -1 then
    .error .overflow
  else
    .ok (GooseInt.ofIntWrap (Int.tdiv ai bi))

/-- Euclidean integer remainder (`docs/goose_spec.md` §6.2).
Result lies in `[0, |b|)` for every integer type; aborts on zero divisor;
`i64.min % -1` yields `0`. -/
def emod {α : Type} [GooseInt α] (a b : α) : Res α :=
  let bi := GooseInt.toInt b
  if bi == 0 then
    .error .divByZero
  else
    .ok (GooseInt.ofIntWrap (Int.emod (GooseInt.toInt a) bi))

/-- Left shift with count masked modulo operand bit-width (`docs/goose_spec.md` §6.2). -/
def shl {α β : Type} [GooseInt α] [ShiftCount β] (a : α) (b : β) : α :=
  let w : Int := GooseInt.width α
  let k : Nat := (Int.emod (ShiftCount.toIntCount b) w).toNat
  GooseInt.ofIntWrap (GooseInt.toInt a * (2 ^ k : Nat))

/-- Right shift with count masked modulo operand bit-width (`docs/goose_spec.md` §6.2).
Uses floor division (`Int.fdiv`), giving arithmetic shift on signed types
(`-7 >> 1 == -4`) and logical shift on unsigned types. -/
def shr {α β : Type} [GooseInt α] [ShiftCount β] (a : α) (b : β) : α :=
  let w : Int := GooseInt.width α
  let k : Nat := (Int.emod (ShiftCount.toIntCount b) w).toNat
  GooseInt.ofIntWrap (Int.fdiv (GooseInt.toInt a) (2 ^ k : Nat))

/-- Wrapping integer cast (`docs/goose_spec.md` §6.3).
Models both `x as T` (in release builds) and `x as! T` (in every build). -/
def cast {α β : Type} [GooseInt α] [GooseInt β] (a : α) : β :=
  GooseInt.ofIntWrap (GooseInt.toInt a)

/-- Range-checked integer cast (`docs/goose_spec.md` §6.3).
Models `x as T` in debug builds, returning `.error .castRange` if value changes. -/
def castChecked {α β : Type} [GooseInt α] [GooseInt β] (a : α) : Res β :=
  let out : β := GooseInt.ofIntWrap (GooseInt.toInt a)
  if GooseInt.toInt out == GooseInt.toInt a then
    .ok out
  else
    .error .castRange

/-- Checked integer addition for debug-build semantics (`docs/goose_spec.md` §6.2).
Signed overflow aborts with `.overflow`; unsigned arithmetic wraps in every build. -/
def addChecked {α : Type} [GooseInt α] (a b : α) : Res α :=
  let res := GooseInt.toInt a + GooseInt.toInt b
  let out : α := GooseInt.ofIntWrap res
  if GooseInt.signed α && GooseInt.toInt out != res then
    .error .overflow
  else
    .ok out

/-- Checked integer subtraction for debug-build semantics (`docs/goose_spec.md` §6.2). -/
def subChecked {α : Type} [GooseInt α] (a b : α) : Res α :=
  let res := GooseInt.toInt a - GooseInt.toInt b
  let out : α := GooseInt.ofIntWrap res
  if GooseInt.signed α && GooseInt.toInt out != res then
    .error .overflow
  else
    .ok out

/-- Checked integer multiplication for debug-build semantics (`docs/goose_spec.md` §6.2). -/
def mulChecked {α : Type} [GooseInt α] (a b : α) : Res α :=
  let res := GooseInt.toInt a * GooseInt.toInt b
  let out : α := GooseInt.ofIntWrap res
  if GooseInt.signed α && GooseInt.toInt out != res then
    .error .overflow
  else
    .ok out

/-- Checked integer unary negation for debug-build semantics (`docs/goose_spec.md` §6.2). -/
def negChecked {α : Type} [GooseInt α] (a : α) : Res α :=
  let res := -GooseInt.toInt a
  let out : α := GooseInt.ofIntWrap res
  if GooseInt.signed α && GooseInt.toInt out != res then
    .error .overflow
  else
    .ok out

/-- Checked truncating division for debug-build semantics (`docs/goose_spec.md` §6.2).
Aborts on zero divisor and on signed `MIN / -1` at every signed width. -/
def divChecked {α : Type} [GooseInt α] (a b : α) : Res α :=
  let ai := GooseInt.toInt a
  let bi := GooseInt.toInt b
  if bi == 0 then
    .error .divByZero
  else
    let q := Int.tdiv ai bi
    let out : α := GooseInt.ofIntWrap q
    if GooseInt.signed α && GooseInt.toInt out != q then
      .error .overflow
    else
      .ok out

/-- Length of a slice or array as `Int64` (`docs/goose_spec.md` §10.4). -/
def len {α : Type} (a : Array α) : Int64 :=
  Int64.ofNat a.size

/-- Bounds-checked slice or array indexing (`docs/goose_spec.md` §10.4).
Returns `.error .outOfBounds` if `i < 0` or `i >= a.size`. -/
def get {α : Type} (a : Array α) (i : Int64) : Res α :=
  if h1 : 0 ≤ i.toInt then
    if h2 : i.toInt.toNat < a.size then
      .ok a[i.toInt.toNat]
    else
      .error .outOfBounds
  else
    .error .outOfBounds

/-- Bounds-checked subslice `a[lo..hi]` (`docs/goose_spec.md` §10.4).
Returns `.error .outOfBounds` if `lo < 0`, `hi < lo`, or `hi > a.size`. -/
def slice {α : Type} (a : Array α) (lo hi : Int64) : Res (Array α) :=
  if _ : 0 ≤ lo.toInt then
    if _ : lo.toInt ≤ hi.toInt then
      if _ : hi.toInt.toNat ≤ a.size then
        .ok (a.extract lo.toInt.toNat hi.toInt.toNat)
      else
        .error .outOfBounds
    else
      .error .outOfBounds
  else
    .error .outOfBounds

/-- Minimum of two Goose integers (Goose `std::min`). -/
def min {α : Type} [LT α] [DecidableLT α] (a b : α) : α :=
  if b < a then b else a

/-- Maximum of two Goose integers (Goose `std::max`). -/
def max {α : Type} [LT α] [DecidableLT α] (a b : α) : α :=
  if a < b then b else a

/-- Bounds-checked pop from a byte buffer/array (`docs/goose_spec.md` §10.4).
Returns `.error .outOfBounds` if empty. -/
def pop {α : Type} (a : Array α) : Res (Array α) :=
  if a.size == 0 then
    .error .outOfBounds
  else
    .ok a.pop

def popcountAux (n : Nat) (fuel : Nat) (acc : Nat) : Nat :=
  match fuel with
  | 0 => acc
  | f + 1 => popcountAux (n >>> 1) f (acc + (n &&& 1))

def clzAux (n : Nat) (bit : Nat) (acc : Nat) : Nat :=
  match bit with
  | 0 => acc
  | b + 1 =>
      if (n >>> b) &&& 1 == 0 then clzAux n b (acc + 1) else acc

def ctzAux (n : Nat) (fuel : Nat) (acc : Nat) : Nat :=
  match fuel with
  | 0 => acc
  | f + 1 =>
      if n &&& 1 == 0 then ctzAux (n >>> 1) f (acc + 1) else acc

/-- Count of set bits in a 64-bit unsigned integer (Goose `std::popcount`). -/
def popcount (x : UInt64) : Int64 :=
  Int64.ofNat (popcountAux x.toNat 64 0)

/-- Count of leading zero bits in a 64-bit unsigned integer; `64` for `0` (Goose `std::clz`). -/
def clz (x : UInt64) : Int64 :=
  Int64.ofNat (clzAux x.toNat 64 0)

/-- Count of trailing zero bits in a 64-bit unsigned integer; `64` for `0` (Goose `std::ctz`). -/
def ctz (x : UInt64) : Int64 :=
  Int64.ofNat (ctzAux x.toNat 64 0)

/-- Iteration count for a half-open `Int64` range `lo..hi` (`docs/goose_spec.md` §6.5).
Returns `0` when `hi <= lo`. -/
def rangeCount (lo hi : Int64) : Nat :=
  if hi.toInt ≤ lo.toInt then 0 else (hi.toInt - lo.toInt).toNat

/-- Runtime assertion (`docs/goose_spec.md` §4.3 / §10 / built-in `assert`). -/
def assert (c : Bool) : Res Unit :=
  if c then .ok () else .error .assertFailed

@[simp]
theorem div_zero {α : Type} [GooseInt α] (a b : α) (h : GooseInt.toInt b = 0) :
    Hiss.div a b = .error .divByZero := by
  simp [Hiss.div, h]

@[simp]
theorem emod_zero {α : Type} [GooseInt α] (a b : α) (h : GooseInt.toInt b = 0) :
    Hiss.emod a b = .error .divByZero := by
  simp [Hiss.emod, h]

@[simp]
theorem get_of_bounds {α : Type} (a : Array α) (i : Int64)
    (h1 : 0 ≤ i.toInt) (h2 : i.toInt.toNat < a.size) :
    Hiss.get a i = .ok a[i.toInt.toNat] := by
  unfold Hiss.get
  rw [dite_eq_left h1, dite_eq_left h2]

@[simp]
theorem get_of_neg {α : Type} (a : Array α) (i : Int64) (h : i.toInt < 0) :
    Hiss.get a i = .error .outOfBounds := by
  have h1 : ¬ (0 ≤ i.toInt) := by omega
  unfold Hiss.get
  rw [dite_eq_right h1]

@[simp]
theorem get_of_ge {α : Type} (a : Array α) (i : Int64)
    (h1 : 0 ≤ i.toInt) (h2 : a.size ≤ i.toInt.toNat) :
    Hiss.get a i = .error .outOfBounds := by
  have hn : ¬ (i.toInt.toNat < a.size) := by omega
  unfold Hiss.get
  rw [dite_eq_left h1, dite_eq_right hn]

@[simp]
theorem slice_of_bounds {α : Type} (a : Array α) (lo hi : Int64)
    (h1 : 0 ≤ lo.toInt) (h2 : lo.toInt ≤ hi.toInt) (h3 : hi.toInt.toNat ≤ a.size) :
    Hiss.slice a lo hi = .ok (a.extract lo.toInt.toNat hi.toInt.toNat) := by
  unfold Hiss.slice
  rw [dite_eq_left h1, dite_eq_left h2, dite_eq_left h3]

@[simp]
theorem pop_empty {α : Type} : Hiss.pop (#[] : Array α) = .error .outOfBounds := rfl

@[simp]
theorem pop_of_pos {α : Type} (a : Array α) (h : 0 < a.size) :
    Hiss.pop a = .ok a.pop := by
  have hne : a.size ≠ 0 := by omega
  simp [Hiss.pop, hne]

@[simp]
theorem rangeCount_of_le {lo hi : Int64} (h : hi.toInt ≤ lo.toInt) :
    Hiss.rangeCount lo hi = 0 := by
  simp [Hiss.rangeCount, h]

@[simp] theorem id_run_pure {α : Type} (x : α) : (pure x : Id α).run = x := rfl
@[simp] theorem id_run_cond {α : Type} (c : Bool) (t e : Id α) :
    (bif c then t else e).run = bif c then t.run else e.run := by cases c <;> rfl
@[simp] theorem id_run_ite {α : Type} (c : Prop) [Decidable c] (t e : Id α) :
    (if c then t else e).run = if c then t.run else e.run := by split <;> rfl

@[simp]
theorem assert_true : Hiss.assert true = .ok () := rfl

@[simp]
theorem assert_false : Hiss.assert false = .error .assertFailed := rfl

theorem int64_toInt_ofNat_lt {n : Nat} (h : n < 2 ^ 63) :
    (Int64.ofNat n).toInt = (n : Int) := by
  have h1 : (Int64.ofNat n).toBitVec = BitVec.ofNat 64 n := rfl
  rw [Int64.toInt, h1, BitVec.toInt_eq_toNat_bmod, BitVec.toNat_ofNat]
  rw [Nat.mod_eq_of_lt (by omega)]
  unfold Int.bmod
  have hlt : (n : Int) % (2 ^ 64 : Nat) = (n : Int) := by
    rw [show (n : Int) % (2 ^ 64 : Nat) = ((n % 2 ^ 64 : Nat) : Int) by rfl, Nat.mod_eq_of_lt (by omega)]
  dsimp only
  split <;> omega

@[simp] theorem popcount_zero : Hiss.popcount 0 = 0 := by decide
@[simp] theorem clz_zero : Hiss.clz 0 = 64 := by decide
@[simp] theorem ctz_zero : Hiss.ctz 0 = 64 := by decide

theorem popcountAux_le (n fuel acc : Nat) : popcountAux n fuel acc ≤ acc + fuel := by
  induction fuel generalizing n acc with
  | zero => simp [popcountAux]
  | succ f ih =>
      unfold popcountAux
      have hbit : n &&& 1 ≤ 1 := by
        rw [Nat.and_one_is_mod]
        omega
      have := ih (n >>> 1) (acc + (n &&& 1))
      omega

theorem clzAux_le (n bit acc : Nat) : clzAux n bit acc ≤ acc + bit := by
  induction bit generalizing acc with
  | zero => simp [clzAux]
  | succ b ih =>
      unfold clzAux
      split
      · have := ih (acc + 1); omega
      · omega

theorem ctzAux_le (n fuel acc : Nat) : ctzAux n fuel acc ≤ acc + fuel := by
  induction fuel generalizing n acc with
  | zero => simp [ctzAux]
  | succ f ih =>
      unfold ctzAux
      split
      · have := ih (n >>> 1) (acc + 1); omega
      · omega

theorem popcountAux_ge (n fuel acc : Nat) : acc ≤ popcountAux n fuel acc := by
  induction fuel generalizing n acc with
  | zero => simp [popcountAux]
  | succ f ih =>
      unfold popcountAux
      have := ih (n >>> 1) (acc + (n &&& 1))
      omega

theorem clzAux_ge (n bit acc : Nat) : acc ≤ clzAux n bit acc := by
  induction bit generalizing acc with
  | zero => simp [clzAux]
  | succ b ih =>
      unfold clzAux
      split
      · have := ih (acc + 1); omega
      · omega

theorem ctzAux_ge (n fuel acc : Nat) : acc ≤ ctzAux n fuel acc := by
  induction fuel generalizing n acc with
  | zero => simp [ctzAux]
  | succ f ih =>
      unfold ctzAux
      split
      · have := ih (n >>> 1) (acc + 1); omega
      · omega

theorem popcount_toInt_bounds (x : UInt64) :
    0 ≤ (Hiss.popcount x).toInt ∧ (Hiss.popcount x).toInt ≤ 64 := by
  have hle : popcountAux x.toNat 64 0 ≤ 64 := by simpa using popcountAux_le x.toNat 64 0
  have hval := int64_toInt_ofNat_lt (n := popcountAux x.toNat 64 0) (by omega)
  unfold Hiss.popcount
  rw [hval]
  omega

theorem clz_toInt_bounds (x : UInt64) :
    0 ≤ (Hiss.clz x).toInt ∧ (Hiss.clz x).toInt ≤ 64 := by
  have hle : clzAux x.toNat 64 0 ≤ 64 := by simpa using clzAux_le x.toNat 64 0
  have hval := int64_toInt_ofNat_lt (n := clzAux x.toNat 64 0) (by omega)
  unfold Hiss.clz
  rw [hval]
  omega

theorem ctz_toInt_bounds (x : UInt64) :
    0 ≤ (Hiss.ctz x).toInt ∧ (Hiss.ctz x).toInt ≤ 64 := by
  have hle : ctzAux x.toNat 64 0 ≤ 64 := by simpa using ctzAux_le x.toNat 64 0
  have hval := int64_toInt_ofNat_lt (n := ctzAux x.toNat 64 0) (by omega)
  unfold Hiss.ctz
  rw [hval]
  omega

private theorem clzAux_lt_of_bit (n bit k acc : Nat) (hk : k < bit)
    (hbit : (n >>> k) &&& 1 = 1) : clzAux n bit acc < acc + bit := by
  induction bit generalizing acc with
  | zero => omega
  | succ b ih =>
      unfold clzAux
      split
      · rename_i hzero
        have hne : k ≠ b := by
          intro heq
          subst heq
          simp [hbit] at hzero
        have := ih (acc + 1) (by omega)
        omega
      · omega

private theorem ctzAux_lt_of_bit (n fuel k acc : Nat) (hk : k < fuel)
    (hbit : (n >>> k) &&& 1 = 1) : ctzAux n fuel acc < acc + fuel := by
  induction fuel generalizing n k acc with
  | zero => omega
  | succ f ih =>
      unfold ctzAux
      split
      · rename_i hzero
        cases k with
        | zero =>
            simp at hbit
            simp [hbit] at hzero
        | succ k' =>
            have hsh : ((n >>> 1) >>> k') &&& 1 = 1 := by
              rw [Nat.shiftRight_eq_div_pow, Nat.shiftRight_eq_div_pow, Nat.div_div_eq_div_mul]
              rw [show 2 ^ 1 * 2 ^ k' = 2 ^ (k' + 1) by rw [Nat.pow_succ]; omega]
              simpa [Nat.shiftRight_eq_div_pow] using hbit
            have := ih (n >>> 1) k' (acc + 1) (by omega) hsh
            omega
      · omega

private theorem popcountAux_pos_of_bit (n fuel k acc : Nat) (hk : k < fuel)
    (hbit : (n >>> k) &&& 1 = 1) : acc < popcountAux n fuel acc := by
  induction fuel generalizing n k acc with
  | zero => omega
  | succ f ih =>
      unfold popcountAux
      cases k with
      | zero =>
          simp at hbit
          have hge := popcountAux_ge (n >>> 1) f (acc + (n &&& 1))
          rw [Nat.and_one_is_mod] at hge ⊢
          omega
      | succ k' =>
          have hsh : ((n >>> 1) >>> k') &&& 1 = 1 := by
            rw [Nat.shiftRight_eq_div_pow, Nat.shiftRight_eq_div_pow, Nat.div_div_eq_div_mul]
            rw [show 2 ^ 1 * 2 ^ k' = 2 ^ (k' + 1) by rw [Nat.pow_succ]; omega]
            simpa [Nat.shiftRight_eq_div_pow] using hbit
          have hlt := ih (n >>> 1) k' (acc + (n &&& 1)) (by omega) hsh
          omega

private theorem exists_set_bit_lt (n width : Nat) (hpos : 0 < n) (hlt : n < 2 ^ width) :
    ∃ k, k < width ∧ (n >>> k) &&& 1 = 1 := by
  induction width generalizing n with
  | zero => simp at hlt; omega
  | succ w ih =>
      by_cases h0 : n &&& 1 = 1
      · exact ⟨0, by omega, by simpa using h0⟩
      · have hlt1 : n &&& 1 ≤ 1 := by rw [Nat.and_one_is_mod]; omega
        have hmod : n % 2 = 0 := by rw [← Nat.and_one_is_mod]; omega
        have hpos' : 0 < n / 2 := by omega
        have hlt' : n / 2 < 2 ^ w := by rw [Nat.pow_succ] at hlt; omega
        obtain ⟨k, hk, hkb⟩ := ih (n / 2) hpos' hlt'
        refine ⟨k + 1, by omega, ?_⟩
        rw [Nat.shiftRight_eq_div_pow, show 2 ^ (k + 1) = 2 * 2 ^ k by rw [Nat.pow_succ]; omega,
            ← Nat.div_div_eq_div_mul]
        simpa [Nat.shiftRight_eq_div_pow] using hkb

private theorem uint64_toNat_pos_of_ne_zero (x : UInt64) (h : x ≠ 0) : 0 < x.toNat := by
  cases Nat.eq_zero_or_pos x.toNat with
  | inl hz =>
      apply absurd _ h
      apply UInt64.eq_of_toBitVec_eq
      apply BitVec.eq_of_toNat_eq
      exact hz
  | inr hp => exact hp

theorem clz_lt_64_of_ne_zero (x : UInt64) (h : x ≠ 0) : (Hiss.clz x).toInt < 64 := by
  have hpos := uint64_toNat_pos_of_ne_zero x h
  obtain ⟨k, hk, hkb⟩ := exists_set_bit_lt x.toNat 64 hpos x.toBitVec.isLt
  have hlt : clzAux x.toNat 64 0 < 64 := by simpa using clzAux_lt_of_bit x.toNat 64 k 0 hk hkb
  have hval := int64_toInt_ofNat_lt (n := clzAux x.toNat 64 0) (by omega)
  unfold Hiss.clz
  rw [hval]
  omega

theorem ctz_lt_64_of_ne_zero (x : UInt64) (h : x ≠ 0) : (Hiss.ctz x).toInt < 64 := by
  have hpos := uint64_toNat_pos_of_ne_zero x h
  obtain ⟨k, hk, hkb⟩ := exists_set_bit_lt x.toNat 64 hpos x.toBitVec.isLt
  have hlt : ctzAux x.toNat 64 0 < 64 := by simpa using ctzAux_lt_of_bit x.toNat 64 k 0 hk hkb
  have hval := int64_toInt_ofNat_lt (n := ctzAux x.toNat 64 0) (by omega)
  unfold Hiss.ctz
  rw [hval]
  omega

theorem popcount_pos_of_ne_zero (x : UInt64) (h : x ≠ 0) : 0 < (Hiss.popcount x).toInt := by
  have hpos := uint64_toNat_pos_of_ne_zero x h
  obtain ⟨k, hk, hkb⟩ := exists_set_bit_lt x.toNat 64 hpos x.toBitVec.isLt
  have hlt : 0 < popcountAux x.toNat 64 0 := by
    simpa using popcountAux_pos_of_bit x.toNat 64 k 0 hk hkb
  have hle : popcountAux x.toNat 64 0 ≤ 64 := by simpa using popcountAux_le x.toNat 64 0
  have hval := int64_toInt_ofNat_lt (n := popcountAux x.toNat 64 0) (by omega)
  unfold Hiss.popcount
  rw [hval]
  omega

@[simp] theorem goose_int_toInt_u8 (x : UInt8) : GooseInt.toInt x = (x.toNat : Int) := rfl
@[simp] theorem goose_int_toInt_u16 (x : UInt16) : GooseInt.toInt x = (x.toNat : Int) := rfl
@[simp] theorem goose_int_toInt_u32 (x : UInt32) : GooseInt.toInt x = (x.toNat : Int) := rfl
@[simp] theorem goose_int_toInt_u64 (x : UInt64) : GooseInt.toInt x = (x.toNat : Int) := rfl
@[simp] theorem goose_int_toInt_i8 (x : Int8) : GooseInt.toInt x = x.toInt := rfl
@[simp] theorem goose_int_toInt_i16 (x : Int16) : GooseInt.toInt x = x.toInt := rfl
@[simp] theorem goose_int_toInt_i32 (x : Int32) : GooseInt.toInt x = x.toInt := rfl
@[simp] theorem goose_int_toInt_i64 (x : Int64) : GooseInt.toInt x = x.toInt := rfl

@[simp] theorem shift_count_nat (n : Nat) : ShiftCount.toIntCount n = (n : Int) := rfl
@[simp] theorem shift_count_u32 (x : UInt32) : ShiftCount.toIntCount x = (x.toNat : Int) := rfl
@[simp] theorem shift_count_u64 (x : UInt64) : ShiftCount.toIntCount x = (x.toNat : Int) := rfl
@[simp] theorem shift_count_i32 (x : Int32) : ShiftCount.toIntCount x = x.toInt := rfl
@[simp] theorem shift_count_i64 (x : Int64) : ShiftCount.toIntCount x = x.toInt := rfl

@[simp] theorem cast_u8_u16_eq (x : UInt8) :
    (Hiss.cast x : UInt16) = UInt16.ofBitVec (x.toBitVec.setWidth 16) := by
  apply UInt16.eq_of_toBitVec_eq
  change BitVec.ofInt 16 (x.toBitVec.toNat : Int) = x.toBitVec.setWidth 16
  rw [BitVec.ofInt_natCast]
  apply BitVec.eq_of_toNat_eq
  simp [BitVec.toNat_setWidth]

@[simp] theorem cast_u16_u8_eq (x : UInt16) :
    (Hiss.cast x : UInt8) = UInt8.ofBitVec (x.toBitVec.setWidth 8) := by
  apply UInt8.eq_of_toBitVec_eq
  change BitVec.ofInt 8 (x.toBitVec.toNat : Int) = x.toBitVec.setWidth 8
  rw [BitVec.ofInt_natCast]
  apply BitVec.eq_of_toNat_eq
  simp [BitVec.toNat_setWidth]

@[simp] theorem cast_u8_u32_eq (x : UInt8) :
    (Hiss.cast x : UInt32) = UInt32.ofBitVec (x.toBitVec.setWidth 32) := by
  apply UInt32.eq_of_toBitVec_eq
  change BitVec.ofInt 32 (x.toBitVec.toNat : Int) = x.toBitVec.setWidth 32
  rw [BitVec.ofInt_natCast]
  apply BitVec.eq_of_toNat_eq
  simp [BitVec.toNat_setWidth]

@[simp] theorem cast_u32_u8_eq (x : UInt32) :
    (Hiss.cast x : UInt8) = UInt8.ofBitVec (x.toBitVec.setWidth 8) := by
  apply UInt8.eq_of_toBitVec_eq
  change BitVec.ofInt 8 (x.toBitVec.toNat : Int) = x.toBitVec.setWidth 8
  rw [BitVec.ofInt_natCast]
  apply BitVec.eq_of_toNat_eq
  simp [BitVec.toNat_setWidth]

@[simp] theorem cast_u8_u64_eq (x : UInt8) :
    (Hiss.cast x : UInt64) = UInt64.ofBitVec (x.toBitVec.setWidth 64) := by
  apply UInt64.eq_of_toBitVec_eq
  change BitVec.ofInt 64 (x.toBitVec.toNat : Int) = x.toBitVec.setWidth 64
  rw [BitVec.ofInt_natCast]
  apply BitVec.eq_of_toNat_eq
  simp [BitVec.toNat_setWidth]

@[simp] theorem cast_u64_u8_eq (x : UInt64) :
    (Hiss.cast x : UInt8) = UInt8.ofBitVec (x.toBitVec.setWidth 8) := by
  apply UInt8.eq_of_toBitVec_eq
  change BitVec.ofInt 8 (x.toBitVec.toNat : Int) = x.toBitVec.setWidth 8
  rw [BitVec.ofInt_natCast]
  apply BitVec.eq_of_toNat_eq
  simp [BitVec.toNat_setWidth]

@[simp] theorem cast_u16_u32_eq (x : UInt16) :
    (Hiss.cast x : UInt32) = UInt32.ofBitVec (x.toBitVec.setWidth 32) := by
  apply UInt32.eq_of_toBitVec_eq
  change BitVec.ofInt 32 (x.toBitVec.toNat : Int) = x.toBitVec.setWidth 32
  rw [BitVec.ofInt_natCast]
  apply BitVec.eq_of_toNat_eq
  simp [BitVec.toNat_setWidth]

@[simp] theorem cast_u32_u16_eq (x : UInt32) :
    (Hiss.cast x : UInt16) = UInt16.ofBitVec (x.toBitVec.setWidth 16) := by
  apply UInt16.eq_of_toBitVec_eq
  change BitVec.ofInt 16 (x.toBitVec.toNat : Int) = x.toBitVec.setWidth 16
  rw [BitVec.ofInt_natCast]
  apply BitVec.eq_of_toNat_eq
  simp [BitVec.toNat_setWidth]

@[simp] theorem cast_u16_u64_eq (x : UInt16) :
    (Hiss.cast x : UInt64) = UInt64.ofBitVec (x.toBitVec.setWidth 64) := by
  apply UInt64.eq_of_toBitVec_eq
  change BitVec.ofInt 64 (x.toBitVec.toNat : Int) = x.toBitVec.setWidth 64
  rw [BitVec.ofInt_natCast]
  apply BitVec.eq_of_toNat_eq
  simp [BitVec.toNat_setWidth]

@[simp] theorem cast_u64_u16_eq (x : UInt64) :
    (Hiss.cast x : UInt16) = UInt16.ofBitVec (x.toBitVec.setWidth 16) := by
  apply UInt16.eq_of_toBitVec_eq
  change BitVec.ofInt 16 (x.toBitVec.toNat : Int) = x.toBitVec.setWidth 16
  rw [BitVec.ofInt_natCast]
  apply BitVec.eq_of_toNat_eq
  simp [BitVec.toNat_setWidth]

@[simp] theorem cast_u32_u64_eq (x : UInt32) :
    (Hiss.cast x : UInt64) = UInt64.ofBitVec (x.toBitVec.setWidth 64) := by
  apply UInt64.eq_of_toBitVec_eq
  change BitVec.ofInt 64 (x.toBitVec.toNat : Int) = x.toBitVec.setWidth 64
  rw [BitVec.ofInt_natCast]
  apply BitVec.eq_of_toNat_eq
  simp [BitVec.toNat_setWidth]

@[simp] theorem cast_u64_u32_eq (x : UInt64) :
    (Hiss.cast x : UInt32) = UInt32.ofBitVec (x.toBitVec.setWidth 32) := by
  apply UInt32.eq_of_toBitVec_eq
  change BitVec.ofInt 32 (x.toBitVec.toNat : Int) = x.toBitVec.setWidth 32
  rw [BitVec.ofInt_natCast]
  apply BitVec.eq_of_toNat_eq
  simp [BitVec.toNat_setWidth]

@[simp] theorem cast_i32_u32_eq (x : Int32) : (Hiss.cast x : UInt32) = UInt32.ofBitVec x.toBitVec := by
  change UInt32.ofBitVec (BitVec.ofInt 32 x.toBitVec.toInt) = UInt32.ofBitVec x.toBitVec
  rw [BitVec.ofInt_toInt]

@[simp] theorem cast_u32_i32_eq (x : UInt32) : (Hiss.cast x : Int32) = Int32.ofBitVec x.toBitVec := by
  change Int32.ofBitVec (BitVec.ofInt 32 (x.toNat : Int)) = Int32.ofBitVec x.toBitVec
  rw [BitVec.ofInt_natCast]
  apply congrArg Int32.ofBitVec
  apply BitVec.eq_of_toNat_eq
  simp

@[simp] theorem cast_i32_i64_eq (x : Int32) :
    (Hiss.cast x : Int64) = Int64.ofBitVec (x.toBitVec.signExtend 64) := by
  rw [← Int64.toBitVec_inj]
  change BitVec.ofInt 64 x.toBitVec.toInt = x.toBitVec.signExtend 64
  apply BitVec.eq_of_toInt_eq
  rw [BitVec.toInt_ofInt, BitVec.toInt_signExtend_of_le (by omega)]
  have h1 := x.toBitVec.isLt
  rw [BitVec.toInt_eq_toNat_bmod]
  unfold Int.bmod
  dsimp only
  split <;> (try split) <;> omega

@[simp] theorem cast_i64_i32_eq (x : Int64) :
    (Hiss.cast x : Int32) = Int32.ofBitVec (x.toBitVec.setWidth 32) := by
  rw [← Int32.toBitVec_inj]
  change BitVec.ofInt 32 x.toBitVec.toInt = x.toBitVec.setWidth 32
  apply BitVec.eq_of_toNat_eq
  rw [BitVec.toNat_ofInt, BitVec.toNat_setWidth, BitVec.toInt_eq_toNat_bmod]
  have h1 := x.toBitVec.isLt
  unfold Int.bmod
  dsimp only
  split <;> omega

@[simp] theorem cast_i64_u64_eq (x : Int64) : (Hiss.cast x : UInt64) = UInt64.ofBitVec x.toBitVec := by
  change UInt64.ofBitVec (BitVec.ofInt 64 x.toBitVec.toInt) = UInt64.ofBitVec x.toBitVec
  rw [BitVec.ofInt_toInt]

@[simp] theorem cast_u64_i64_eq (x : UInt64) : (Hiss.cast x : Int64) = Int64.ofBitVec x.toBitVec := by
  change Int64.ofBitVec (BitVec.ofInt 64 (x.toNat : Int)) = Int64.ofBitVec x.toBitVec
  rw [BitVec.ofInt_natCast]
  apply congrArg Int64.ofBitVec
  apply BitVec.eq_of_toNat_eq
  simp

private theorem int_emod_nat_eq (n w : Nat) :
    ((n : Int).emod (w : Int)).toNat = n % w := by
  rw [show (n : Int).emod (w : Int) = (n : Int) % (w : Int) from rfl, ← Int.natCast_emod]
  rfl

private theorem int_fdiv_nat_eq (a b : Nat) :
    Int.fdiv (a : Int) (b : Int) = ((a / b : Nat) : Int) := by
  cases a with
  | zero => cases b <;> simp [Int.fdiv]
  | succ a' => cases b <;> simp [Int.fdiv]

@[simp] theorem shl_u32_nat_eq (x : UInt32) (n : Nat) :
    Hiss.shl x n = x <<< (UInt32.ofNat (n % 32)) := by
  apply UInt32.eq_of_toBitVec_eq
  change BitVec.ofInt 32 ((x.toNat : Int) * ((2 ^ ((n : Int).emod (32 : Nat)).toNat : Nat) : Int)) =
    x.toBitVec <<< ((UInt32.ofNat (n % 32)).toBitVec % 32)
  rw [int_emod_nat_eq, ← Int.natCast_mul, BitVec.ofInt_natCast]
  have hm : ((UInt32.ofNat (n % 32)).toBitVec % 32).toNat = n % 32 := by
    change ((n % 32) % 2 ^ 32) % 32 = n % 32
    omega
  rw [BitVec.shiftLeft_eq', hm]
  apply BitVec.eq_of_toNat_eq
  simp [BitVec.toNat_ofNat, BitVec.toNat_shiftLeft, Nat.shiftLeft_eq]

@[simp] theorem shr_u32_nat_eq (x : UInt32) (n : Nat) :
    Hiss.shr x n = x >>> (UInt32.ofNat (n % 32)) := by
  apply UInt32.eq_of_toBitVec_eq
  change BitVec.ofInt 32 (Int.fdiv (x.toNat : Int) ((2 ^ ((n : Int).emod (32 : Nat)).toNat : Nat) : Int)) =
    x.toBitVec >>> ((UInt32.ofNat (n % 32)).toBitVec % 32)
  rw [int_emod_nat_eq, int_fdiv_nat_eq, BitVec.ofInt_natCast]
  have hm : ((UInt32.ofNat (n % 32)).toBitVec % 32).toNat = n % 32 := by
    change ((n % 32) % 2 ^ 32) % 32 = n % 32
    omega
  rw [BitVec.ushiftRight_eq', hm]
  apply BitVec.eq_of_toNat_eq
  have hlt : x.toNat / 2 ^ (n % 32) < 2 ^ 32 :=
    Nat.lt_of_le_of_lt (Nat.div_le_self _ _) x.toBitVec.isLt
  simp [BitVec.toNat_ofNat, BitVec.toNat_ushiftRight, Nat.shiftRight_eq_div_pow, Nat.mod_eq_of_lt hlt]

@[simp] theorem shl_u64_nat_eq (x : UInt64) (n : Nat) :
    Hiss.shl x n = x <<< (UInt64.ofNat (n % 64)) := by
  apply UInt64.eq_of_toBitVec_eq
  change BitVec.ofInt 64 ((x.toNat : Int) * ((2 ^ ((n : Int).emod (64 : Nat)).toNat : Nat) : Int)) =
    x.toBitVec <<< ((UInt64.ofNat (n % 64)).toBitVec % 64)
  rw [int_emod_nat_eq, ← Int.natCast_mul, BitVec.ofInt_natCast]
  have hm : ((UInt64.ofNat (n % 64)).toBitVec % 64).toNat = n % 64 := by
    change ((n % 64) % 2 ^ 64) % 64 = n % 64
    omega
  rw [BitVec.shiftLeft_eq', hm]
  apply BitVec.eq_of_toNat_eq
  simp [BitVec.toNat_ofNat, BitVec.toNat_shiftLeft, Nat.shiftLeft_eq]

@[simp] theorem shr_u64_nat_eq (x : UInt64) (n : Nat) :
    Hiss.shr x n = x >>> (UInt64.ofNat (n % 64)) := by
  apply UInt64.eq_of_toBitVec_eq
  change BitVec.ofInt 64 (Int.fdiv (x.toNat : Int) ((2 ^ ((n : Int).emod (64 : Nat)).toNat : Nat) : Int)) =
    x.toBitVec >>> ((UInt64.ofNat (n % 64)).toBitVec % 64)
  rw [int_emod_nat_eq, int_fdiv_nat_eq, BitVec.ofInt_natCast]
  have hm : ((UInt64.ofNat (n % 64)).toBitVec % 64).toNat = n % 64 := by
    change ((n % 64) % 2 ^ 64) % 64 = n % 64
    omega
  rw [BitVec.ushiftRight_eq', hm]
  apply BitVec.eq_of_toNat_eq
  have hlt : x.toNat / 2 ^ (n % 64) < 2 ^ 64 :=
    Nat.lt_of_le_of_lt (Nat.div_le_self _ _) x.toBitVec.isLt
  simp [BitVec.toNat_ofNat, BitVec.toNat_ushiftRight, Nat.shiftRight_eq_div_pow, Nat.mod_eq_of_lt hlt]

@[simp] theorem shl_u64_u32_eq (x : UInt64) (b : UInt32) :
    Hiss.shl x b = x <<< (UInt64.ofNat (b.toNat % 64)) := by
  simpa [Hiss.shl, ShiftCount.toIntCount] using shl_u64_nat_eq x b.toNat

@[simp] theorem shr_u32_u32_eq (x : UInt32) (b : UInt32) :
    Hiss.shr x b = x >>> (UInt32.ofNat (b.toNat % 32)) := by
  simpa [Hiss.shr, ShiftCount.toIntCount] using shr_u32_nat_eq x b.toNat

/-- Bounds-checked array element update (`docs/goose_spec.md` §10.4).
Returns `.error .outOfBounds` if `i < 0` or `i >= a.size`. -/
def set {α : Type} (a : Array α) (i : Int64) (v : α) : Res (Array α) :=
  if _ : 0 ≤ i.toInt then
    if h2 : i.toInt.toNat < a.size then
      .ok (a.set i.toInt.toNat v h2)
    else
      .error .outOfBounds
  else
    .error .outOfBounds

@[simp] theorem set_neg {α : Type} (a : Array α) (i : Int64) (v : α) (h : i.toInt < 0) :
    Hiss.set a i v = .error .outOfBounds := by
  unfold Hiss.set
  have hn : ¬ (0 ≤ i.toInt) := by omega
  simp [hn]

@[simp] theorem set_of_bounds {α : Type} (a : Array α) (i : Int64) (v : α)
    (h1 : 0 ≤ i.toInt) (h2 : i.toInt.toNat < a.size) :
    Hiss.set a i v = .ok (a.set i.toInt.toNat v h2) := by
  unfold Hiss.set
  rw [dite_eq_left h1, dite_eq_left h2]

theorem size_of_set {α : Type} {a a' : Array α} {i : Int64} {v : α}
    (h : Hiss.set a i v = .ok a') : a'.size = a.size := by
  unfold Hiss.set at h
  split at h
  · split at h
    · cases h; simp
    · cases h
  · cases h

/-- Resize an array/buffer to `n` elements, truncating or zero-filling (`docs/goose_spec.md` §10.4).
Returns `.error .outOfBounds` if `n < 0`. -/
def resize {α : Type} [Inhabited α] (a : Array α) (n : Int64) : Res (Array α) :=
  if _ : 0 ≤ n.toInt then
    let k := n.toInt.toNat
    if k ≤ a.size then
      .ok (a.extract 0 k)
    else
      .ok (a ++ Array.replicate (k - a.size) default)
  else
    .error .outOfBounds

@[simp] theorem resize_neg {α : Type} [Inhabited α] (a : Array α) (n : Int64) (h : n.toInt < 0) :
    Hiss.resize a n = .error .outOfBounds := by
  unfold Hiss.resize
  have hn : ¬ (0 ≤ n.toInt) := by omega
  simp [hn]

@[simp] theorem resize_le {α : Type} [Inhabited α] (a : Array α) (n : Int64)
    (h1 : 0 ≤ n.toInt) (h2 : n.toInt.toNat ≤ a.size) :
    Hiss.resize a n = .ok (a.extract 0 n.toInt.toNat) := by
  unfold Hiss.resize
  rw [dite_eq_left h1]
  exact ite_eq_left h2

@[simp] theorem resize_gt {α : Type} [Inhabited α] (a : Array α) (n : Int64)
    (h1 : 0 ≤ n.toInt) (h2 : a.size < n.toInt.toNat) :
    Hiss.resize a n = .ok (a ++ Array.replicate (n.toInt.toNat - a.size) default) := by
  unfold Hiss.resize
  rw [dite_eq_left h1]
  exact ite_eq_right (by omega)

/-- Little-endian `u64` read from a byte slice (`std`/`binary::read_u64le`).
Returns `(0, false)` when `pos < 0` or fewer than 8 bytes remain. -/
def read_u64le (src : Array UInt8) (pos : Int64) : UInt64 × Bool :=
  if _ : 0 ≤ pos.toInt then
    let p := pos.toInt.toNat
    if _ : p + 8 ≤ src.size then
      let b (k : Nat) : UInt64 := (src[p + k]!).toUInt64
      let v := b 0 ||| (b 1 <<< 8) ||| (b 2 <<< 16) ||| (b 3 <<< 24)
               ||| (b 4 <<< 32) ||| (b 5 <<< 40) ||| (b 6 <<< 48) ||| (b 7 <<< 56)
      (v, true)
    else
      (0, false)
  else
    (0, false)

/-- High 64 bits of the 128-bit unsigned product `a * b`. -/
def mulhi_u64 (a b : UInt64) : UInt64 :=
  UInt64.ofNat ((a.toNat * b.toNat) / 2 ^ 64)

/-- Full 64x64 -> 128-bit unsigned product returning `(lo, hi)`. -/
def mul_wide_u64 (a b : UInt64) : UInt64 × UInt64 :=
  let prod := a.toNat * b.toNat
  (UInt64.ofNat prod, UInt64.ofNat (prod / 2 ^ 64))

theorem mul_wide_u64_spec (a b : UInt64) :
    (Hiss.mul_wide_u64 a b).1.toNat + (Hiss.mul_wide_u64 a b).2.toNat * 2 ^ 64 = a.toNat * b.toNat := by
  unfold Hiss.mul_wide_u64
  have ha : a.toNat < 2 ^ 64 := a.toBitVec.isLt
  have hb : b.toNat < 2 ^ 64 := b.toBitVec.isLt
  have hprod : a.toNat * b.toNat < 2 ^ 64 * 2 ^ 64 := Nat.mul_lt_mul_of_lt_of_lt ha hb
  have hhi : a.toNat * b.toNat / 2 ^ 64 < 2 ^ 64 :=
    Nat.div_lt_of_lt_mul hprod
  simp only [UInt64.toNat_ofNat', Nat.mod_eq_of_lt hhi]
  omega

end Hiss
