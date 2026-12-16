import Mathlib.Tactic.Linarith
import Mathlib.Tactic.FieldSimp
import Mathlib.Tactic.Ring
import Mathlib.Tactic.NormNum
import Mathlib.Tactic.Positivity
import Mathlib.Data.Rat.Cast.Order

/-!
A rational polygon for returns to zeta = -1. The vertices are a certificate,
not assumptions. Lean checks the bounds and each required image by exact
integer determinants. Any list with the same properties would work.
-/
namespace Fe64

abbrev Q := ℚ
abbrev Point := ℤ × ℤ

def vertices : List Point := [
  (-142506, -30537),
  (-140670, -36574),
  (-127238, -64891),
  (-123789, -70335),
  (-100000, -100000),
  (-60544, -105952),
  (-50202, -104587),
  (-37001, -101753),
  (0, -90451),
  (37150, -77397),
  (44495, -74443),
  (99533, -49766),
  (110040, -41265),
  (121657, -30414),
  (134500, 0),
  (142506, 30537),
  (140670, 36574),
  (127238, 64891),
  (123789, 70335),
  (100000, 100000),
  (60544, 105952),
  (50202, 104587),
  (37001, 101753),
  (0, 90451),
  (-37150, 77397),
  (-44495, 74443),
  (-99533, 49766),
  (-110040, 41265),
  (-121657, 30414),
  (-134500, 0),
  (-142506, -30537)]

def edges := vertices.zip vertices.tail

-- The origin and every listed vertex generate the polygon.
inductive Inside : Q → Q → Prop where
  | vertex (p : Point) (h : p ∈ vertices) : Inside p.1 p.2
  | zero : Inside 0 0
  | mix {x y u v a b : Q} : Inside x y → Inside u v →
      0 ≤ a → 0 ≤ b → a+b ≤ 1 → Inside (a*x + b*u) (a*y + b*v)

def triangle (x y d : ℤ) (edge : Point × Point) : Bool :=
  let (p,q) := edge
  let u := x*q.2 - y*q.1
  let v := p.1*y - p.2*x
  let w := d*(p.1*q.2-p.2*q.1)
  decide (0 < w ∧ 0 ≤ u ∧ 0 ≤ v ∧ u+v ≤ w)

def covered (x y d : ℤ) := edges.any (triangle x y d)

theorem cover {x y d : ℤ} (hd : 0 < d) (h : covered x y d = true) :
    Inside ((x:Q)/d) ((y:Q)/d) := by
  obtain ⟨⟨p,q⟩, he, ok⟩ := List.any_eq_true.mp h
  obtain ⟨hp,hq⟩ := List.of_mem_zip he
  have l := Inside.vertex p hp
  have r := Inside.vertex q (List.mem_of_mem_tail hq)
  simp only [triangle, decide_eq_true_eq] at ok
  let u : Q := (x:Q)*q.2 - (y:Q)*q.1
  let v : Q := (p.1:Q)*y - (p.2:Q)*x
  let w : Q := (d:Q)*(p.1*q.2 - (p.2:Q)*q.1)
  have c : 0 < w ∧ 0 ≤ u ∧ 0 ≤ v ∧ u+v ≤ w := by
    unfold w u v
    exact_mod_cast ok
  have pos := c.1
  have sum : u/w + v/w ≤ 1 := by rw [← add_div, div_le_iff₀ pos, one_mul]; exact c.2.2.2
  have m := Inside.mix l r (div_nonneg c.2.1 pos.le) (div_nonneg c.2.2.1 pos.le) sum
  have nz : (d:Q) ≠ 0 := by positivity
  have a : u/w*p.1 + v/w*q.1 = (x:Q)/d := by
    field_simp
    unfold u v w
    ring
  have b : u/w*p.2 + v/w*q.2 = (y:Q)/d := by
    field_simp
    unfold u v w
    ring
  rwa [a,b] at m

def fits (p : Point) : Bool :=
  decide (-150000 ≤ p.1 ∧ p.1 ≤ 150000 ∧ -150000 ≤ p.2 ∧ p.2 ≤ 150000)

theorem box {x y : Q} (h : Inside x y) :
    -150000 ≤ x ∧ x ≤ 150000 ∧ -150000 ≤ y ∧ y ≤ 150000 := by
  induction h with
  | zero => norm_num
  | vertex p hp =>
    have e : vertices.all fits = true := by decide +kernel
    have f := List.all_eq_true.mp e p hp
    simp only [fits, decide_eq_true_eq] at f
    exact_mod_cast f
  | @mix x y u v a b _ _ ha hb hab l r =>
    obtain ⟨lx,hx,ly,hy⟩ := l
    obtain ⟨lu,hu,lv,hv⟩ := r
    exact ⟨by linarith [mul_le_mul_of_nonneg_left lx ha, mul_le_mul_of_nonneg_left lu hb],
      by linarith [mul_le_mul_of_nonneg_left hx ha, mul_le_mul_of_nonneg_left hu hb],
      by linarith [mul_le_mul_of_nonneg_left ly ha, mul_le_mul_of_nonneg_left lv hb],
      by linarith [mul_le_mul_of_nonneg_left hy ha, mul_le_mul_of_nonneg_left hv hb]⟩

-- After k halvings, one swap and k nonnegative steps, the return map
-- scaled by r^(2*k+1) is (x,y) ↦ c(k) * (y, (t*y-x)/2).
def rate : Q := 43/32
def gain (k : ℕ) : Q := rate * (rate^2/2)^k

def image (k t : ℕ) (p : Point) : Bool :=
  let a : ℤ := 43^(2*k+1)
  let m : ℤ := 2^k
  covered (a*(2*m)*p.2) (a*(t*p.2-m*p.1)) (32^(2*k+1)*m*(2*m))

def pairs : List (ℕ × ℕ) := [(0,1),(1,1),(1,3),(2,1),(2,7),(3,0),(3,16)]

set_option maxRecDepth 4096 in
set_option maxHeartbeats 8000000 in
theorem certificate : pairs.all (fun kt => vertices.all (image kt.1 kt.2)) = true := by
  decide +kernel

def Return (k : ℕ) (t : Q) : Prop :=
  ∀ x y, Inside x y → Inside (gain k*y) (gain k*(t*y-x)/2)

theorem onGrid {k t : ℕ} (mem : (k,t) ∈ pairs) : Return k (t / (2:Q)^k) := by
  intro x y h
  induction h with
  | zero => simp only [mul_zero, sub_zero, zero_div]; exact Inside.zero
  | vertex p hp =>
    have e := List.all_eq_true.mp (List.all_eq_true.mp certificate (k,t) mem) p hp
    unfold image at e
    have v := cover (by positivity) e
    push_cast at v
    convert v using 1 <;> unfold gain rate <;>
      simp only [pow_add, pow_mul, div_pow] <;> field_simp
  | @mix x y u v a b _ _ ha hb hab l r =>
    convert Inside.mix l r ha hb hab using 1 <;> ring

theorem between {k : ℕ} {t a b : Q} (ha : Return k a) (hb : Return k b)
    (at' : a ≤ t) (tb : t ≤ b) : Return k t := by
  rcases (at'.trans tb).eq_or_lt with h | h
  · rwa [show t = a by linarith]
  intro x y p
  have d : 0 < b-a := by linarith
  have w : (b-t)/(b-a) + (t-a)/(b-a) ≤ 1 := by
    rw [← add_div, div_le_iff₀ d]; linarith
  have z := Inside.mix (ha x y p) (hb x y p) (div_nonneg (sub_nonneg.mpr tb) d.le)
    (div_nonneg (sub_nonneg.mpr at') d.le) w
  convert z using 1 <;> field_simp <;> ring

theorem shrink {c x y : Q} (h : Inside x y) (lo : 0 ≤ c) (hi : c ≤ 1) :
    Inside (c*x) (c*y) := by
  simpa using Inside.mix h Inside.zero lo (le_refl 0) (by simpa)

theorem returns (k : ℕ) {t : Q} (lo : 1 ≤ t*2^k) (hi : t*2^k ≤ 2*2^k-1) :
    Return k t := by
  match k with
  | 0 =>
    exact between (t:=t) (onGrid (k:=0) (t:=1) (by decide)) (onGrid (k:=0) (t:=1) (by decide))
      (by norm_num at *; linarith) (by norm_num at *; linarith)
  | 1 =>
    exact between (t:=t) (onGrid (k:=1) (t:=1) (by decide)) (onGrid (k:=1) (t:=3) (by decide))
      (by norm_num at *; linarith) (by norm_num at *; linarith)
  | 2 =>
    exact between (t:=t) (onGrid (k:=2) (t:=1) (by decide)) (onGrid (k:=2) (t:=7) (by decide))
      (by norm_num at *; linarith) (by norm_num at *; linarith)
  | n+3 =>
    have pos : (0:Q) < 2^(n+3) := by positivity
    have a : 0 ≤ t := nonneg_of_mul_nonneg_left (by linarith) pos
    have b : t ≤ 2 := le_of_mul_le_mul_right (by linarith) pos
    have ret : Return 3 t := between (t:=t) (onGrid (k:=3) (t:=0) (by decide)) (onGrid (k:=3) (t:=16) (by decide))
      (by norm_num; exact a) (by norm_num; linarith)
    intro x y p
    have z := shrink (ret x y p) (c := (rate^2/2)^n)
      (by positivity) (pow_le_one₀ (by positivity) (by norm_num [rate]))
    convert z using 1 <;> unfold gain <;> rw [pow_add] <;> ring

theorem startInside {t : Q} (lo : 0 ≤ t) (hi : t ≤ 1) :
    Inside 100000 (100000*t) := by
  have a := cover (x:=100000) (y:=0) (d:=1) (by decide) (by decide +kernel)
  have b := cover (x:=100000) (y:=100000) (d:=1) (by decide) (by decide +kernel)
  norm_num at a b
  convert Inside.mix a b (sub_nonneg.mpr hi) lo (by linarith) using 1 <;> ring

end Fe64
