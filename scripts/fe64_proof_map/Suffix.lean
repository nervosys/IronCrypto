import Run

/-! Signed-integer lift of the v0.11.0 ct_fe64_invert epilogue. Blocks
are matched to the listing by listing.py. Inputs are the signed top f
word and the five signed d words on the stack after the last call. -/
namespace Fe64

structure Quad where
  a : ℤ
  b : ℤ
  c : ℤ
  d : ℤ

def Quad.value (x : Quad) := words x.a x.b x.c x.d

-- The first five XOR/SUB pairs negate under the sign mask. The first
-- carry chain masks all four low limbs before the second adjustment.
def firstPass (f : ℤ) (x : Digits) := propagate (flip f (addIfNeg x))

-- The second chain skips three ANDs and uses two 32-bit additions.
-- Its unmasked signed words are still needed by the following SARs.
def pending (x : Digits) : Digits :=
  let a := wrap (x.a + (if x.e < 0 then -19 else 0))
  let e := (x.e + (if x.e < 0 then 128 else 0)) % 2^32
  let b := wrap (x.b + a/R)
  let c := wrap (x.c + b/R)
  let d := wrap (x.d + c/R)
  ⟨a%R,b,c,d,(e + d/R) % 2^32⟩

-- OR joins disjoint slices. SHR followed by AND retains just the
-- unsigned low 62 bits divided by the appropriate power of two.
def joinWords (x : Digits) : Quad :=
  ⟨x.a + (x.b*2^62)%2^64, (x.b%R)/4 + (x.c*2^60)%2^64,
   (x.c%R)/16 + (x.d*2^58)%2^64, (x.d%R)/64 + (x.e*2^56)%2^64⟩

-- Fold the top bit, then conditionally subtract P. SETB/MOVZX copies
-- the carry after the third word without consuming it.
def storeWords (x : Quad) : ℤ :=
  let a := x.a + (if x.d / 2^63 = 1 then 19 else 0)
  let b := x.b + a / 2^64
  let c := x.c + b / 2^64
  let top := x.d % 2^63
  let d := top + c / 2^64
  let e := a%2^64 + 19
  let f := b%2^64 + e/2^64
  let g := c%2^64 + f/2^64
  let h := c/2^64 + top + g/2^64
  if h/2^63 = 1 then words (e%2^64) (f%2^64) (g%2^64) (h%2^63)
  else words (a%2^64) (b%2^64) (c%2^64) (d%2^64)

def suffix (f : ℤ) (x : Digits) :=
  storeWords (joinWords (pending (firstPass f x)))

def Clean (x : Digits) :=
  0 ≤ x.a ∧ x.a < R ∧ 0 ≤ x.b ∧ x.b < R ∧
  0 ≤ x.c ∧ x.c < R ∧ 0 ≤ x.d ∧ x.d < R

theorem cleanSplit {x : Digits} (h : Clean x) : digits x.value = x := by
  cases x
  simp only [Clean,digits,Digits.value,limbs,Digits.mk.injEq,R] at *
  omega

theorem joinBounds {x : Digits} (lo : 0 ≤ x.a) (hi : x.a < R) :
    let q := joinWords x
    Word q.a ∧ Word q.b ∧ Word q.c ∧ Word q.d := by
  simp only [joinWords,Word,R] at *
  omega

set_option maxHeartbeats 1500000 in
theorem storeExact {q : Quad} (a : Word q.a) (b : Word q.b) (c : Word q.c) (d : Word q.d)
    (h : q.value < P) : storeWords q = q.value := by
  unfold Quad.value words P at h
  unfold Word at a b c d
  have top : q.d / 2^63 = 0 := by omega
  simp only [storeWords,top,zero_ne_one,ite_false,add_zero,Quad.value,words]
  split <;> omega

set_option maxHeartbeats 3000000 in
theorem pendingValue {x : Digits} (h : Clean x) (m : -P < x.value ∧ x.value < P) :
    (joinWords (pending x)).value = adjust x.value := by
  have neg : x.value < 0 ↔ x.e < 0 := by
    unfold Clean R at h
    unfold Digits.value limbs
    omega
  simp only [Quad.value,words,pending,joinWords,wrap,adjust,neg,R]
  unfold Clean R at h
  unfold Digits.value limbs P at m ⊢
  by_cases c : x.e < 0 <;> simp only [c,ite_true,ite_false] <;> omega

theorem suffixValue {x : Digits} (h : Clean x) (m : Coeff x.value) (f : ℤ) :
    suffix f x = normalize f x.value := by
  have p : firstPass f x = digits (signed f (adjust x.value)) := by
    have h' := pass m f
    rw [cleanSplit h] at h'
    exact h'
  let y := signed f (adjust x.value)
  have bound : -P < y ∧ y < P := by
    unfold Coeff P at m
    unfold y signed adjust P
    split_ifs <;> omega
  have clean : Clean (digits y) := by simp only [Clean,digits,R]; omega
  have v := pendingValue clean (by rw [splitValue]; exact bound)
  rw [splitValue] at v
  have q := joinBounds (x:=pending (digits y)) (by simp only [pending,R]; omega)
    (by simp only [pending,R]; omega)
  unfold suffix
  rw [p,storeExact q.1 q.2.1 q.2.2.1 q.2.2.2 (by rw [v]; exact (normalized m f).1.2)]
  exact v

-- The exact nine-bit signed decoding used by the caller goal. f and x.e
-- are signed readings of the corresponding register and stack words.
theorem callerOutput {x : Digits} (h : Clean x) (m : Coeff x.value) (f : ℤ) :
    (0 ≤ suffix f x ∧ suffix f x < P) ∧
    suffix f x ≡ (1 - 2*(if f < 0 then 1 else 0)) *
      limbs (x.a%R) (x.b%R) (x.c%R) (x.d%R) ((x.e+256)%512-256) [ZMOD P] := by
  have low : ∀ v ∈ [x.a,x.b,x.c,x.d], 0 ≤ v ∧ v < R := by
    simp
    unfold Clean at h
    tauto
  rw [suffixValue h m, decodeD low m]
  obtain ⟨r,n⟩ := normalized m f
  refine ⟨r,?_⟩
  by_cases e : f < 0 <;> simpa [signed,e,Digits.value] using n

#print axioms callerOutput

end Fe64
