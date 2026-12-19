import Inverse
import Polygon

/-! The weighted coordinates at step n are (f,g) times 100000 r^n / P.
At zeta = -1 they lie in the polygon. For negative zeta, undo the
halvings since the last return. For nonnegative zeta, account for all
possible completions back to -1. -/
namespace Fe64

def Down (k : ℕ) (x y : Q) :=
  Inside (x/rate^k) (y*2^k/rate^k)

def Up (k : ℕ) (x y : Q) :=
  ∀ b : Q, 0 ≤ b → b ≤ 2^k-1 →
    Inside (rate^k*x) ((rate/2)^k*(y+b*x))

def Region (z : ℤ) (x y : Q) : Prop :=
  (∃ k : ℕ, z = -1-k ∧ Down k x y) ∨
  (∃ h : ℕ, z = h ∧ Up (h+1) x y)

theorem arrive {k : ℕ} {x y : Q} (h : Up k x y) : Region (k-1 : ℤ) x y := by
  cases k with
  | zero =>
    left
    refine ⟨0, by simp, ?_⟩
    simpa [Down] using h 0 (by decide) (by norm_num)
  | succ n => exact Or.inr ⟨n, by omega, h⟩

theorem downhill {k : ℕ} {x y : Q} (h : Down k x y) :
    Down (k+1) (rate*x) (rate*y/2) := by
  unfold Down at *
  have r : 0 < rate := by norm_num [rate]
  convert h using 1 <;> simp only [pow_succ] <;> field_simp

theorem turn {k : ℕ} {x y : Q} (h : Down k x y) :
    Up k (rate*y) (rate*(y-x)/2) := by
  intro b l u
  let t := (2*b+1)/2^k
  have ht : t*2^k = 2*b+1 := div_mul_cancel₀ _ (by positivity)
  have z := returns k (t:=t) (by rw [ht]; linarith) (by rw [ht]; linarith)
    _ _ h
  have r : 0 < rate := by norm_num [rate]
  convert z using 1 <;> simp only [gain, t, div_pow, pow_right_comm rate 2 k] <;>
    field_simp
  ring

theorem uphill {k : ℕ} {x y c : Q} (h : Up (k+1) x y) (l : 0 ≤ c) (u : c ≤ 1) :
    Up k (rate*x) (rate*(y+c*x)/2) := by
  intro b hb ub
  have z := h (c+2*b) (by linarith) (by rw [pow_succ]; linarith)
  convert z using 1 <;> simp only [pow_succ] <;> ring

def weight (n : ℕ) : Q := 100000 * rate^n / P

def Holds (n : ℕ) (s : State) :=
  s.f % 2 = 1 ∧ Region s.z (weight n*s.f) (weight n*s.g)

theorem changeScale {n : ℕ} {s : State} (h : Holds n s) :
    Holds (n+1) (step s) := by
  obtain ⟨odd, hf, hg⟩ := exactStep h.1
  have hz : (step s).z = znext (choose s) s.z := rfl
  have hn : weight (n+1) = rate*weight n := by unfold weight; rw [pow_succ]; ring
  have hg' : ((step s).g:Q) = (bottom (choose s) s.f s.g:Q)/2 := by
    rw [eq_div_iff (by norm_num),mul_comm]
    exact_mod_cast hg
  refine ⟨odd, ?_⟩
  rw [hz,hf,hg',hn]
  rcases h.2 with ⟨k,e,reg⟩ | ⟨k,e,reg⟩
  · have neg : s.z < 0 := by omega
    by_cases even : s.g % 2 = 0
    · simp only [choose, even, ite_true, znext, top, bottom]
      left
      refine ⟨k+1, by omega, ?_⟩
      convert downhill reg using 1 <;> ring
    · simp only [choose, ite_eq_right even, ite_eq_left neg, znext, top, bottom, Int.cast_sub]
      convert arrive (turn reg) using 1 <;> first | omega | ring
  · have pos : ¬s.z < 0 := by omega
    by_cases even : s.g % 2 = 0
    · simp only [choose, even, ite_true, znext, top, bottom]
      convert arrive (uphill reg (c:=0) (by decide) (by decide)) using 1 <;> first | omega | ring
    · simp only [choose, ite_eq_right even, ite_eq_right pos, znext, top, bottom, Int.cast_add]
      convert arrive (uphill reg (c:=1) (by decide) (by decide)) using 1 <;> first | omega | ring

theorem throughout {x : ℤ} (lo : 0 ≤ x) (hi : x < P) (n : ℕ) :
    Holds n (step^[n] (initial x).s) := by
  induction n with
  | zero =>
    have pos : 0 < (P:Q) := by exact_mod_cast (show (0:ℤ) < P by decide)
    have a := startInside (t := (x:Q)/P) (div_nonneg (by exact_mod_cast lo) pos.le)
      (by rw [div_le_iff₀ pos,one_mul]; exact_mod_cast hi.le)
    refine ⟨by change P % 2 = 1; decide, Or.inl ⟨0, by simp [initial], ?_⟩⟩
    simp only [Function.iterate_zero_apply, initial, Down, weight, pow_zero, div_one, mul_one]
    convert a using 1 <;> field_simp
  | succ n ih =>
    rw [Function.iterate_succ_apply']
    exact changeScale ih

-- At the implemented budget a single unit already exceeds the box.
set_option exponentiation.threshold 650 in
theorem tooLarge : 150000 < weight 600 := by
  unfold weight rate
  rw [div_pow]
  have p : 0 < (P:Q) := by exact_mod_cast (show (0:ℤ) < P by decide)
  rw [lt_div_iff₀ p, ← mul_div_assoc, lt_div_iff₀ (by positivity)]
  exact_mod_cast (show (150000:ℤ)*P*32^600 < 100000*43^600 by decide +kernel)

theorem small {a : Q} {v : ℤ} (amp : 150000 < a)
    (l : -150000 ≤ a*v) (u : a*v ≤ 150000) : v = 0 := by
  have pos : 0 < a := by linarith
  by_contra ne
  by_cases h : v < 0
  · have e : (v:Q) ≤ -1 := by exact_mod_cast (show v ≤ -1 by omega)
    linarith [mul_le_mul_of_nonneg_left e pos.le]
  · have e : (1:Q) ≤ v := by exact_mod_cast (show (1:ℤ) ≤ v by omega)
    linarith [mul_le_mul_of_nonneg_left e pos.le]

theorem finish {s : State} (h : Holds 600 s) : s.g = 0 := by
  have pos : 0 < weight 600 := lt_trans (by norm_num) tooLarge
  rcases h.2 with ⟨k,_,reg⟩ | ⟨k,_,reg⟩
  · have a : 150000 < weight 600 * (2/rate)^k :=
      tooLarge.trans_le (le_mul_of_one_le_right pos.le (one_le_pow₀ (by norm_num [rate])))
    have b := box reg
    have e : weight 600 * (2/rate)^k * s.g = weight 600*s.g * 2^k / rate^k := by
      rw [div_pow]; ring
    exact small a (by rw [e]; exact b.2.2.1) (by rw [e]; exact b.2.2.2)
  · have a : 150000 < rate^(k+1) * weight 600 :=
      tooLarge.trans_le (le_mul_of_one_le_left pos.le (one_le_pow₀ (by norm_num [rate])))
    have b := box (reg 0 (by decide) (by linarith [one_le_pow₀ (n:=k+1) (by norm_num : (1:Q) ≤ 2)]))
    have f := small (v:=s.f) a (by rw [mul_assoc]; exact b.1)
      (by rw [mul_assoc]; exact b.2.1)
    have odd := h.1
    omega

theorem terminates {x : ℤ} (lo : 0 ≤ x) (hi : x < P) :
    (step^[600] (initial x).s).g = 0 := finish (throughout lo hi 600)

theorem inverse {x w : ℤ} {a : Registers}
    (lo : 0 ≤ x) (hi : x < P)
    (run : Chain x 10 a)
    (range : 0 ≤ w ∧ w < P)
    {low topLimb : ℤ} (limbs : a.s.f = low + 2^248*topLimb)
    (digits : 0 ≤ low ∧ low < 2^248)
    (norm : w ≡ signed topLimb a.d [ZMOD P]) :
    (x = 0 → w = 0) ∧ (x ≠ 0 → w*x % P = 1) := by
  exact inverseAtZeroG lo hi (terminates lo hi) run range limbs digits norm

#print axioms inverse

end Fe64
