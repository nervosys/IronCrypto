import Mathlib.Tactic.LinearCombination
import Mathlib.Tactic.Ring
import Mathlib.Data.Int.ModEq
import Mathlib.Tactic.Primality
import Mathlib.Data.Int.GCD

/-!
Integer interface to IronProof's fe64 round and caller results. All numbers
here are mathematical integers, including signed readings of machine words.
The bit-vector side supplies the field equations, bounds and exact divisions.
-/
namespace Fe64

abbrev P : ℤ := 2^255 - 19
abbrev B : ℤ := 2^20
abbrev R : ℤ := 2^62

@[ext] structure State where
  z : ℤ
  f : ℤ
  g : ℤ

inductive Mode where
  | halve | add | swap

def choose (s : State) : Mode :=
  if s.g % 2 = 0 then .halve else if s.z < 0 then .swap else .add

def top (m : Mode) (f g : ℤ) := match m with
  | .swap => g
  | _ => f

def bottom (m : Mode) (f g : ℤ) := match m with
  | .halve => g
  | .add => g + f
  | .swap => g - f

def znext (m : Mode) (z : ℤ) := match m with
  | .swap => -2 - z
  | _ => z - 1

def step (s : State) : State :=
  ⟨znext (choose s) s.z, top (choose s) s.f s.g, bottom (choose s) s.f s.g / 2⟩

def Move (m : Mode) (f g a b : ℤ) : Prop :=
  a = top m f g ∧ 2*b = bottom m f g

theorem exactStep {s : State} (h : s.f % 2 = 1) :
    (step s).f % 2 = 1 ∧ Move (choose s) s.f s.g (step s).f (step s).g := by
  simp only [Move, step, choose]
  split_ifs <;> simp only [top, bottom, true_and] <;> constructor <;> omega

-- The high fields are the two columns of the negated transition matrix.
@[ext] structure Matrix where
  u : ℤ
  v : ℤ
  q : ℤ
  r : ℤ

structure Packed where
  low : State
  mat : Matrix

structure Tick (a b : Packed) : Prop where
  z : b.low.z = znext (choose a.low) a.low.z
  low : Move (choose a.low) a.low.f a.low.g b.low.f b.low.g
  left : Move (choose a.low) a.mat.u a.mat.q b.mat.u b.mat.q
  right : Move (choose a.low) a.mat.v a.mat.r b.mat.v b.mat.r

-- IronProof round stages b0step1 through b2step20 use o = bits(g,1)
-- and w = (z >> 63)*o. Adding high fields or wrapping a word preserves o.
def field (w : ℤ) := (w+B) % (2^21) - B
def high (w : ℤ) := (w+B) / (2^21)

theorem lowParity (g : ℤ) : g % 2 = field g % 2 := by
  unfold field B
  omega

def unpack (z f g : ℤ) : Packed :=
  ⟨⟨z, field f, field g⟩,
   ⟨field (high f), high (high f), field (high g), high (high g)⟩⟩

theorem entry (z x y : ℤ) :
    unpack z (x % B - 2^41) (y % B - 2^62) =
      ⟨⟨z, x % B, y % B⟩, ⟨-B, 0, 0, -B⟩⟩ := by
  simp only [unpack, field, high, Packed.mk.injEq, Matrix.mk.injEq, State.mk.injEq, B]
  repeat' first | constructor | omega

def maskEq (o w f g a b : ℤ) : Prop :=
  a = f + w*(g-f) ∧ 2*b = g + o*f - 2*w*f

def Equations (a b : Packed) : Prop :=
  ∃ g : ℤ, a.low.g = field g ∧
  let o := g % 2
  let w := (if a.low.z < 0 then (1:ℤ) else 0)*o
  b.low.z = w*(-2-a.low.z) + (1-w)*(a.low.z-1) ∧
  maskEq o w a.low.f a.low.g b.low.f b.low.g ∧
  maskEq o w a.mat.u a.mat.q b.mat.u b.mat.q ∧
  maskEq o w a.mat.v a.mat.r b.mat.v b.mat.r

theorem decode {a b : Packed} (eqs : Equations a b) : Tick a b := by
  obtain ⟨g, hg, eqs⟩ := eqs
  rw [lowParity g, ← hg] at eqs
  by_cases p : a.low.g % 2 = 0
  · simp [maskEq, p] at eqs
    constructor <;> simp [Move, choose, p, top, bottom, znext, eqs]
  · have odd : a.low.g % 2 = 1 := by omega
    by_cases z : a.low.z < 0
    · simp [maskEq, odd, z] at eqs
      constructor <;> simp [Move, choose, odd, z, top, bottom, znext] <;> omega
    · simp [maskEq, odd, z] at eqs
      constructor <;> simp [Move, choose, odd, z, top, bottom, znext] <;> omega

-- A low field may be negative. Its distance from the full value is
-- divisible by 2^n with n decisions still to make in this batch.
structure Match (n : ℕ) (x y : ℤ) (s : State) (a : Packed) : Prop where
  odd : s.f % 2 = 1
  z : a.low.z = s.z
  f : a.low.f ≡ s.f [ZMOD 2^n]
  g : a.low.g ≡ s.g [ZMOD 2^n]
  first : a.mat.u*x + a.mat.v*y = -B*s.f
  second : a.mat.q*x + a.mat.r*y = -B*s.g
  zero : y = 0 → s.g = 0 ∧ a.mat.v = 0

theorem moveLow {n : ℕ} {m : Mode} {f g a b F G A D : ℤ}
    (hf : f ≡ F [ZMOD 2^(n+1)]) (hg : g ≡ G [ZMOD 2^(n+1)])
    (low : Move m f g a b) (full : Move m F G A D) :
    a ≡ A [ZMOD 2^n] ∧ b ≡ D [ZMOD 2^n] := by
  rw [pow_succ'] at hf hg
  rw [low.1, full.1]
  constructor
  · apply Int.ModEq.of_dvd (dvd_mul_left (2^n : ℤ) 2)
    cases m <;> first | exact hf | exact hg
  · apply Int.ModEq.mul_left_cancel' (c := 2) (by decide)
    rw [low.2, full.2]
    cases m
    · exact hg
    · exact hg.add hf
    · exact hg.sub hf

theorem tick {n : ℕ} {x y : ℤ} {s : State} {a b : Packed}
    (h : Match (n+1) x y s a) (t : Tick a b) : Match n x y (step s) b := by
  have parity : a.low.g % 2 = s.g % 2 :=
    h.g.of_dvd (by rw [pow_succ']; exact dvd_mul_right _ _)
  have same : choose a.low = choose s := by simp only [choose, h.z, parity]
  obtain ⟨odd, full⟩ := exactStep h.odd
  have lo := t.low
  have l := t.left
  have r := t.right
  rw [same] at lo l r
  obtain ⟨hf, hg⟩ := moveLow h.f h.g lo full
  refine ⟨odd, by rw [t.z, same, h.z]; rfl, hf, hg, ?_, ?_, ?_⟩
  · rw [l.1, r.1, full.1]
    cases choose s <;> first | exact h.first | exact h.second
  · apply mul_left_cancel₀ (show (2 : ℤ) ≠ 0 by decide)
    rw [mul_add, ← mul_assoc, ← mul_assoc, l.2, r.2, mul_left_comm 2 (-B), full.2]
    cases choose s
    · exact h.second
    · simp only [bottom]; linear_combination h.second + h.first
    · simp only [bottom]; linear_combination h.second - h.first
  · intro hy
    obtain ⟨g, v⟩ := h.zero hy
    have e : choose s = .halve := by simp [choose, g]
    rw [r.1, e]
    simp [step, top, bottom, v, g, choose]

inductive Steps : ℕ → Packed → Packed → Prop where
  | nil (a) : Steps 0 a a
  | cons {n a b c} : Equations a b → Steps n b c → Steps (n+1) a c

theorem follow {n : ℕ} {x y : ℤ} {s : State} {a b : Packed}
    (run : Steps n a b) (h : Match n x y s a) :
    Match 0 x y (step^[n] s) b := by
  induction run generalizing s with
  | nil => exact h
  | cons t _ ih => exact ih (tick h (decode t))

-- x and y are the low words, including wraps in next_low. The output
-- matrix is the negation of the two high fields in each packed word.
def Batch (z x y z' : ℤ) (m : Matrix) : Prop :=
  ∃ f g : ℤ, Steps 20 (unpack z (x % B - 2^41) (y % B - 2^62))
    ⟨⟨z', f, g⟩, ⟨-m.u, -m.v, -m.q, -m.r⟩⟩

structure Maps (k : ℤ) (m : Matrix) (a b : State) : Prop where
  f : m.u*a.f + m.v*a.g = k*b.f
  g : m.q*a.f + m.r*a.g = k*b.g
  odd : b.f % 2 = 1
  zero : a.g = 0 → b.g = 0 ∧ m.v = 0

theorem batch {a : State} {x y z : ℤ} {m : Matrix}
    (run : Batch a.z x y z m) (odd : a.f % 2 = 1)
    (hx : x ≡ a.f [ZMOD B]) (hy : y ≡ a.g [ZMOD B]) :
    Maps B m a (step^[20] a) ∧ z = (step^[20] a).z := by
  obtain ⟨f,g,t⟩ := run
  rw [entry] at t
  have h := follow (x := a.f) (y := a.g) (s := a) t
    ⟨odd, rfl, by change x % B % B = a.f % B; rw [Int.emod_emod]; exact hx,
      by change y % B % B = a.g % B; rw [Int.emod_emod]; exact hy,
      by simp, by simp, by simp⟩
  refine ⟨⟨?_, ?_, h.odd, ?_⟩, h.z⟩
  · simpa only [neg_mul, ← neg_add, neg_inj] using h.first
  · simpa only [neg_mul, ← neg_add, neg_inj] using h.second
  · intro e
    simpa using h.zero e

-- The glue stages only expose 40 bits of the first shifted result,
-- then 20 of the second. Neither shift needs an exact 64-bit output.
def shifted (k u v x y out : ℤ) : Prop :=
  out ≡ (u*x + v*y) % (2^64) / B [ZMOD k]

theorem nextLow {u v x y f g h out k : ℤ}
    (lim : B*k ∣ (2:ℤ)^64)
    (exactRow : u*f + v*g = B*h)
    (hx : x ≡ f [ZMOD B*k]) (hy : y ≡ g [ZMOD B*k])
    (sh : shifted k u v x y out) : out ≡ h [ZMOD k] := by
  apply Int.ModEq.trans sh
  let w := (u*x + v*y) % (2^64)
  have hw : w ≡ u*x + v*y [ZMOD 2^64] := Int.emod_emod _ _
  have e := (hw.of_dvd lim).trans ((hx.mul_left u).add (hy.mul_left v))
  rw [exactRow] at e
  have d : B ∣ w := (e.of_dvd (dvd_mul_right B k)).dvd_iff.mpr (dvd_mul_right B h)
  apply Int.ModEq.mul_left_cancel' (c := B) (by decide)
  change B*(w/B) ≡ B*h [ZMOD B*k]
  rwa [Int.mul_ediv_cancel' d]

def product (b a : Matrix) : Matrix :=
  ⟨b.u*a.u + b.v*a.q, b.u*a.v + b.v*a.r,
   b.q*a.u + b.r*a.q, b.q*a.v + b.r*a.r⟩

theorem compose {a b c : State} {m n : Matrix} {j k : ℤ}
    (one : Maps j m a b) (two : Maps k n b c) : Maps (j*k) (product n m) a c := by
  constructor
  · simp only [product]
    linear_combination n.u*one.f + n.v*one.g + j*two.f
  · simp only [product]
    linear_combination n.q*one.f + n.r*one.g + j*two.g
  · exact two.odd
  · intro h
    obtain ⟨hb, v⟩ := one.zero h
    obtain ⟨hc, w⟩ := two.zero hb
    exact ⟨hc, by simp [product, v, w]⟩

def scale4 (m : Matrix) : Matrix := ⟨4*m.u, 4*m.v, 4*m.q, 4*m.r⟩

-- Generated from the signed postconditions by mapping.matrix.
def assembled (m1 m2 m3 : Matrix) : Matrix :=
  let u21 := ((m2.u * m1.u) + (m2.v * m1.q))
  let v21 := ((m2.u * m1.v) + ((-m2.v) * (-m1.r)))
  let q21 := ((m2.r * m1.q) + (m2.q * m1.u))
  let qv := (m2.q * m1.v)
  let uu := (4 * ((m3.u * u21) + (m3.v * q21)))
  let vv := (4 * ((m3.u * v21) + (m3.v * (((-m2.r) * (-m1.r)) + qv))))
  let qq := (4 * ((m3.q * u21) + (m3.r * q21)))
  let rr4 := (4 * ((m3.q * v21) + (m3.r * (((-m2.r) * (-m1.r)) + qv))))
  ⟨uu, vv, qq, rr4⟩

theorem assemblyProduct (a b c : Matrix) :
    assembled a b c = scale4 (product c (product b a)) := by
  ext <;> simp only [assembled, scale4, product] <;> ring

-- Glue between batches, including both wrapped low-word transfers.
def Schedule (a : State) (z : ℤ) (m : Matrix) : Prop :=
  ∃ x y z₁ x₁ y₁ z₂ x₂ y₂ m₁ m₂ m₃,
    x ≡ a.f [ZMOD R] ∧ y ≡ a.g [ZMOD R] ∧
    Batch a.z x y z₁ m₁ ∧
    shifted (2^40) m₁.u m₁.v x y x₁ ∧ shifted (2^40) m₁.q m₁.r x y y₁ ∧
    Batch z₁ x₁ y₁ z₂ m₂ ∧
    shifted (2^20) m₂.u m₂.v x₁ y₁ x₂ ∧ shifted (2^20) m₂.q m₂.r x₁ y₁ y₂ ∧
    Batch z₂ x₂ y₂ z m₃ ∧ m = assembled m₁ m₂ m₃

theorem rescale {a b : State} {m : Matrix} (h : Maps (B*B*B) m a b) :
    Maps R (scale4 m) a b := by
  refine ⟨?_, ?_, h.odd, ?_⟩
  · simp only [scale4, show R = 4*(B*B*B) by decide]
    linear_combination 4*h.f
  · simp only [scale4, show R = 4*(B*B*B) by decide]
    linear_combination 4*h.g
  · intro e
    exact ⟨(h.zero e).1, by simp only [scale4, (h.zero e).2, mul_zero]⟩

theorem schedule {a : State} {z : ℤ} {m : Matrix}
    (run : Schedule a z m) (odd : a.f % 2 = 1) :
    Maps R m a (step^[60] a) ∧ z = (step^[60] a).z := by
  obtain ⟨x,y,z₁,x₁,y₁,z₂,x₂,y₂,m₁,m₂,m₃,hx,hy,t₁,l₁,r₁,t₂,l₂,r₂,t₃,rfl⟩ := run
  obtain ⟨one,rfl⟩ := batch t₁ odd (hx.of_dvd (by decide)) (hy.of_dvd (by decide))
  have fx := nextLow (k := 2^40) (by decide) one.f
    (hx.of_dvd (by decide)) (hy.of_dvd (by decide)) l₁
  have fy := nextLow (k := 2^40) (by decide) one.g
    (hx.of_dvd (by decide)) (hy.of_dvd (by decide)) r₁
  obtain ⟨two,secondZ⟩ := batch (a := step^[20] a) t₂ one.odd (fx.of_dvd (by decide)) (fy.of_dvd (by decide))
  have gx := nextLow (k := 2^20) (by decide) two.f fx fy l₂
  have gy := nextLow (k := 2^20) (by decide) two.g fx fy r₂
  rw [secondZ] at t₃
  obtain ⟨three,hz⟩ := batch (a := step^[20] (step^[20] a)) t₃ two.odd gx gy
  have all := compose (compose one two) three
  rw [show 60 = 20 + (20 + 20) from rfl, Function.iterate_add_apply,
    Function.iterate_add_apply]
  rw [assemblyProduct]
  exact ⟨rescale all, hz⟩

-- update_de may adjust both inputs and the output by multiples of P.
-- Cancel only after using the coprimality of 2^62 and P.
theorem cancelR {a b : ℤ} (h : R*a ≡ R*b [ZMOD P]) : a ≡ b [ZMOD P] := by
  have e := Int.ModEq.cancel_left_div_gcd (by decide : 0 < P) h
  rwa [show P / (P.gcd R : ℤ) = P by decide] at e

theorem coefficient {u v d e x f g newF newD : ℤ}
    (hd : d*x ≡ f [ZMOD P]) (he : e*x ≡ g [ZMOD P])
    (fg : u*f + v*g = R*newF)
    (de : R*newD ≡ u*d + v*e [ZMOD P]) : newD*x ≡ newF [ZMOD P] := by
  apply cancelR
  rw [← mul_assoc, ← fg]
  apply (de.mul_right x).trans
  rw [add_mul, mul_assoc, mul_assoc v]
  exact (hd.mul_left u).add (he.mul_left v)

structure Registers where
  s : State
  d : ℤ
  e : ℤ

def initial (x : ℤ) : Registers := ⟨⟨-1,P,x⟩,0,1⟩

-- Integer form of the two update_de range identities. The sign
-- corrections and the 62-bit cancellation term can be arbitrary integers.
def Adjusted (u v d e out : ℤ) : Prop :=
  ∃ sd se k : ℤ, R*out = u*(d+P*sd) + v*(e+P*se) - P*k

theorem reduceRow {u v d e out : ℤ} (h : Adjusted u v d e out) :
    R*out ≡ u*d + v*e [ZMOD P] := by
  obtain ⟨sd,se,k,h⟩ := h
  rw [Int.modEq_iff_dvd,h]
  exact ⟨k-u*sd-v*se, by ring⟩

structure Round (a b : Registers) (m : Matrix) : Prop where
  run : Schedule a.s b.s.z m
  f : m.u*a.s.f + m.v*a.s.g = R*b.s.f
  g : m.q*a.s.f + m.r*a.s.g = R*b.s.g
  d : Adjusted m.u m.v a.d a.e b.d
  e : Adjusted m.q m.r a.d a.e b.e

structure Invariant (x : ℤ) (a : Registers) : Prop where
  odd : a.s.f % 2 = 1
  d : a.d*x ≡ a.s.f [ZMOD P]
  e : a.e*x ≡ a.s.g [ZMOD P]
  zero : x = 0 → a.s.g = 0 ∧ a.d ≡ 0 [ZMOD P]

theorem advance {a b : Registers} {x : ℤ} {m : Matrix}
    (h : Invariant x a) (t : Round a b m) :
    Invariant x b ∧ b.s = step^[60] a.s := by
  obtain ⟨maps,hz⟩ := schedule t.run h.odd
  have hf := mul_left_cancel₀ (show R ≠ 0 by decide) (t.f.symm.trans maps.f)
  have hg := mul_left_cancel₀ (show R ≠ 0 by decide) (t.g.symm.trans maps.g)
  refine ⟨⟨hf.symm ▸ maps.odd, coefficient h.d h.e t.f (reduceRow t.d),
    coefficient h.d h.e t.g (reduceRow t.e), ?_⟩, ?_⟩
  · intro hx
    obtain ⟨g,d⟩ := h.zero hx
    obtain ⟨g',v⟩ := maps.zero g
    refine ⟨hg.trans g', cancelR ?_⟩
    rw [mul_zero]
    apply (reduceRow t.d).trans
    rw [v, zero_mul, add_zero]
    simpa using d.mul_left m.u
  · exact State.ext hz hf hg

inductive Chain (x : ℤ) : ℕ → Registers → Prop where
  | start : Chain x 0 (initial x)
  | more {a b n m} : Chain x n a → Round a b m → Chain x (n+1) b

theorem chain {n : ℕ} {x : ℤ} {a : Registers} (t : Chain x n a) :
    Invariant x a ∧ a.s = step^[60*n] (initial x).s := by
  induction t with
  | start =>
    refine ⟨⟨by change P % 2 = 1; decide, ?_, ?_, ?_⟩, rfl⟩
    · change 0 * x % P = P % P
      simp
    · simp [initial]
    · simp [initial]
  | more _ r ih =>
    obtain ⟨h,e⟩ := advance ih.1 r
    rw [Nat.mul_succ, Nat.add_comm, Function.iterate_add_apply, ← ih.2]
    exact ⟨h,e⟩

-- Any common divisor at the end divides both inputs. No division by
-- two is needed in this direction.
theorem backward {s : State} {k : ℤ} (odd : s.f % 2 = 1)
    (f : k ∣ (step s).f) (g : k ∣ (step s).g) : k ∣ s.f ∧ k ∣ s.g := by
  obtain ⟨_,hf,hg⟩ := exactStep odd
  have d := dvd_mul_of_dvd_right g (2:ℤ)
  rw [hg] at d
  rw [hf] at f
  cases hm : choose s <;> simp only [hm,top,bottom] at f d
  · exact ⟨f,d⟩
  · exact ⟨f, by simpa using Int.dvd_sub d f⟩
  · exact ⟨by simpa using Int.dvd_sub f d, f⟩

theorem common {s : State} {k : ℤ} {n : ℕ} (odd : s.f % 2 = 1)
    (f : k ∣ (step^[n] s).f) (g : k ∣ (step^[n] s).g) : k ∣ s.f ∧ k ∣ s.g := by
  induction n generalizing s with
  | zero => exact ⟨f,g⟩
  | succ n ih =>
    obtain ⟨hf,hg⟩ := ih (exactStep odd).1 f g
    exact backward odd hf hg

-- The low four output limbs are unsigned, the top limb signed.
-- Thus the sign bit in the caller contract is the sign of the full f.
theorem topSign {hi lo : ℤ} (l : 0 ≤ lo) (u : lo < 2^248) :
    (lo + 2^248*hi < 0) ↔ hi < 0 := by omega

def signed (f d : ℤ) := if f < 0 then -d else d

-- Lucas witnesses found by factoring the predecessors with SymPy.
-- Lean rechecks all factorizations, orders and prime factors.
set_option maxRecDepth 8192 in
set_option maxHeartbeats 4000000 in
theorem primeP : Nat.Prime P.natAbs := by
  change Nat.Prime (2^255 - 19)
  primality (cert := .witnesses [
    .lucas { root := 2, primeFactors := [2, 3, 65147, 74058212732561358302231226437062788676166966415465897661863160754340907] },
    .lucas { root := 2, primeFactors := [2, 3, 353, 57467, 132049, 1923133, 31757755568855353, 75445702479781427272750846543864801] },
    .lucas { root := 7, primeFactors := [2, 3, 5, 75707, 72106336199, 1919519569386763] },
    .lucas { root := 2, primeFactors := [2, 3, 7, 19, 47, 127, 8574133] },
    .lucas { root := 2, primeFactors := [2, 3, 7, 103, 991] },
    .lucas { root := 7, primeFactors := [2, 13, 2773320623] },
    .lucas { root := 5, primeFactors := [2, 2437, 569003] },
    .lucas { root := 2, primeFactors := [2, 7, 97, 419] },
    .lucas { root := 2, primeFactors := [2, 3, 7, 29] },
    .lucas { root := 2, primeFactors := [2, 37853] },
    .lucas { root := 2, primeFactors := [2, 9463] },
    .lucas { root := 3, primeFactors := [2, 3, 19, 83] },
    .lucas { root := 10, primeFactors := [2, 3, 31, 107, 223, 4153, 430751] },
    .lucas { root := 17, primeFactors := [2, 5, 1723] },
    .lucas { root := 3, primeFactors := [2, 3, 7, 41] },
    .lucas { root := 5, primeFactors := [2, 3, 173] },
    .lucas { root := 2, primeFactors := [2, 3, 43, 3727] },
    .lucas { root := 3, primeFactors := [2, 3, 23] },
    .lucas { root := 26, primeFactors := [2, 3, 7, 131] },
    .lucas { root := 2, primeFactors := [2, 59, 487] },
    .lucas { root := 2, primeFactors := [2, 32573] },
    .lucas { root := 2, primeFactors := [2, 17, 479] }])

theorem inverseAtZeroG {x w : ℤ} {a : Registers}
    (lo : 0 ≤ x) (hi : x < P)
    (endG : (step^[60*10] (initial x).s).g = 0)
    (run : Chain x 10 a)
    (range : 0 ≤ w ∧ w < P)
    {low topLimb : ℤ} (limbs : a.s.f = low + 2^248*topLimb)
    (digits : 0 ≤ low ∧ low < 2^248)
    (norm : w ≡ signed topLimb a.d [ZMOD P]) :
    (x = 0 → w = 0) ∧ (x ≠ 0 → w*x % P = 1) := by
  have sign : a.s.f < 0 ↔ topLimb < 0 := by rw [limbs]; exact topSign digits.1 digits.2
  have hs : signed topLimb a.d = signed a.s.f a.d := by simp only [signed, sign]
  rw [hs] at norm
  obtain ⟨inv,path⟩ := chain run
  constructor
  · intro hx
    have d := (inv.zero hx).2
    have hw : w ≡ 0 [ZMOD P] := by
      apply norm.trans
      unfold signed
      split
      · simpa using d.neg
      · exact d
    change w % P = 0 % P at hw
    rwa [Int.emod_eq_of_lt range.1 range.2, Int.zero_emod] at hw
  · intro hx
    have cz : P.natAbs.Coprime x.natAbs := by
      apply primeP.coprime_iff_not_dvd.mpr
      intro dvd
      have := Nat.le_of_dvd (by omega : 0 < x.natAbs) dvd
      omega
    have div := common (k := a.s.f) (s := (initial x).s) (n := 60*10)
      (by change P % 2 = 1; decide) (by rw [← path]) (by rw [endG]; exact dvd_zero _)
    have one : a.s.f.natAbs = 1 := by
      have d : a.s.f.natAbs ∣ P.natAbs.gcd x.natAbs :=
        Nat.dvd_gcd (Int.natAbs_dvd_natAbs.mpr div.1) (Int.natAbs_dvd_natAbs.mpr div.2)
      rw [cz.gcd_eq_one] at d
      exact Nat.dvd_one.mp d
    have result : w*x ≡ 1 [ZMOD P] := by
      apply (norm.mul_right x).trans
      have d := inv.d
      unfold signed
      split
      · rw [neg_mul]
        exact d.neg.trans (by rw [show -a.s.f = 1 by omega])
      · exact d.trans (by rw [show a.s.f = 1 by omega])
    exact Eq.trans result (show (1:ℤ) % P = 1 by decide)

end Fe64
