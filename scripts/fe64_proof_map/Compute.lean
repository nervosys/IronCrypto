import Product
import Entry

namespace Fe64

def Coeff (d : ℤ) := -2*P < d ∧ d < P

def correction (u v d e : ℤ) :=
  u*(if d < 0 then 1 else 0) + v*(if e < 0 then 1 else 0)

-- The low multiply-adds may wrap modulo 2^64 before the mask.
def cancelBits (u v d e : ℤ) : ℤ :=
  let cd := (u*(d%R) + v*(e%R)) % (2^64)
  ((4126245384908715493 * cd + correction u v d e) % (2^64)) % R

def numerator (u v d e : ℤ) :=
  u*d + v*e + P*(correction u v d e - cancelBits u v d e)

def update (u v d e : ℤ) := numerator u v d e / R

theorem maskWord (t : ℤ) : t % (2^64) ≡ t [ZMOD R] :=
  Int.ModEq.of_dvd (by decide : R ∣ (2:ℤ)^64) (Int.emod_emod _ _)

theorem cancelled (u v d e : ℤ) : R ∣ numerator u v d e := by
  let inv : ℤ := 4126245384908715493
  let cd := u*(d%R) + v*(e%R)
  have modD : d%R ≡ d [ZMOD R] := Int.emod_emod _ _
  have modE : e%R ≡ e [ZMOD R] := Int.emod_emod _ _
  have low := (maskWord cd).trans ((modD.mul_left u).add (modE.mul_left v))
  have k : cancelBits u v d e ≡ inv * (u*d+v*e) + correction u v d e [ZMOD R] := by
    unfold cancelBits
    exact (show _ % R ≡ _ [ZMOD R] from Int.emod_emod _ _).trans
      ((maskWord _).trans ((low.mul_left inv).add Int.ModEq.rfl))
  have inverse : P*inv ≡ 1 [ZMOD R] := by
    change (P*4126245384908715493)%R = 1%R
    decide
  apply Int.modEq_zero_iff_dvd.mp
  unfold numerator
  have p := (k.mul_left P)
  rw [mul_add, ← mul_assoc] at p
  have t := p.trans ((inverse.mul_right (u*d+v*e)).add Int.ModEq.rfl)
  rw [one_mul] at t
  rw [mul_sub, ← add_sub_assoc]
  exact Int.modEq_zero_iff_dvd.mpr (Int.modEq_iff_dvd.mp t)

theorem updateEq (u v d e : ℤ) :
    R * update u v d e =
      u*(d+P*(if d < 0 then 1 else 0)) + v*(e+P*(if e < 0 then 1 else 0)) -
      P*cancelBits u v d e := by
  rw [update, Int.mul_ediv_cancel' (cancelled u v d e)]
  unfold numerator correction
  ring

theorem updateBound {u v d e : ℤ} (row : Diamond R u v) (hd : Coeff d) (he : Coeff e) :
    Coeff (update u v d e) := by
  have small : ∀ x : ℤ, Coeff x →
      -(P-1) ≤ x+P*(if x < 0 then 1 else 0) ∧ x+P*(if x < 0 then 1 else 0) ≤ P-1 := by
    intro x h
    unfold Coeff P at *
    split <;> omega
  have bound := dotBound row (small d hd) (small e he)
  have k : 0 ≤ cancelBits u v d e ∧ cancelBits u v d e < R := by
    unfold cancelBits
    exact ⟨Int.emod_nonneg _ (by decide), Int.emod_lt_of_pos _ (by decide)⟩
  have eq := updateEq u v d e
  unfold R at bound k eq
  unfold P at bound eq
  unfold Coeff P
  omega

def adjust (d : ℤ) := if d < 0 then d+P else d
def normalize (f d : ℤ) := adjust (signed f (adjust d))

theorem normalized {d : ℤ} (h : Coeff d) (f : ℤ) :
    (0 ≤ normalize f d ∧ normalize f d < P) ∧
      normalize f d ≡ signed f d [ZMOD P] := by
  unfold normalize adjust signed
  unfold Coeff P at h
  unfold Int.ModEq P
  split_ifs <;> omega

-- Assemble the state from the two exact field rows and the two
-- corrected coefficient rows. The witness for every division is derived.
def applyMatrix (a : Registers) (z : ℤ) (m : Matrix) : Registers :=
  ⟨⟨z, (m.u*a.s.f + m.v*a.s.g)/R, (m.q*a.s.f + m.r*a.s.g)/R⟩,
    update m.u m.v a.d a.e, update m.q m.r a.d a.e⟩

def executeRound (a : Registers) : Registers :=
  let t := run60 a.s
  applyMatrix a t.1 t.2

structure Valid (a : Registers) : Prop where
  odd : a.s.f%2 = 1
  d : Coeff a.d
  e : Coeff a.e

theorem apply_spec {a : Registers} {z : ℤ} {m : Matrix}
    (ok : Valid a) (run : Schedule a.s z m) (rows : Rows R m) :
    Round a (applyMatrix a z m) m ∧ Valid (applyMatrix a z m) := by
  have links := (schedule run ok.odd).1
  have f : (applyMatrix a z m).s.f = (step^[60] a.s).f := by
    simp only [applyMatrix,links.f,Int.mul_ediv_cancel_left _ (by decide : R ≠ 0)]
  have g : (applyMatrix a z m).s.g = (step^[60] a.s).g := by
    simp only [applyMatrix,links.g,Int.mul_ediv_cancel_left _ (by decide : R ≠ 0)]
  refine ⟨⟨run, by rw [f,links.f], by rw [g,links.g],?_,?_⟩,
    ⟨by rw [f]; exact links.odd,updateBound rows.first ok.d ok.e,updateBound rows.second ok.d ok.e⟩⟩
  · exact ⟨_,_,_,updateEq m.u m.v a.d a.e⟩
  · exact ⟨_,_,_,updateEq m.q m.r a.d a.e⟩

theorem execute_spec {a : Registers} (ok : Valid a) :
    Round a (executeRound a) (run60 a.s).2 ∧ Valid (executeRound a) := by
  obtain ⟨run,rows⟩ := run60_spec ok.odd
  unfold executeRound
  exact apply_spec ok run rows

theorem execute_chain (x : ℤ) (n : ℕ) :
    let a := executeRound^[n] (initial x)
    Chain x n a ∧ Valid a := by
  induction n with
  | zero =>
    exact ⟨.start,⟨by change P%2 = 1; decide, by change -2*P < 0 ∧ 0 < P; decide,
      by change -2*P < 1 ∧ 1 < P; decide⟩⟩
  | succ n ih =>
    obtain ⟨run,ok⟩ := ih
    obtain ⟨t,h⟩ := execute_spec ok
    rw [Function.iterate_succ_apply']
    exact ⟨.more run t,h⟩

def invert (x : ℤ) : ℤ :=
  let a := executeRound^[10] (initial x)
  normalize (a.s.f / 2^248) a.d

theorem invert_spec {x : ℤ} (lo : 0 ≤ x) (hi : x < P) :
    (0 ≤ invert x ∧ invert x < P) ∧
    (x = 0 → invert x = 0) ∧ (x ≠ 0 → invert x*x % P = 1) := by
  let a := executeRound^[10] (initial x)
  obtain ⟨run,ok⟩ := execute_chain x 10
  obtain ⟨range,norm⟩ := normalized ok.d (a.s.f / 2^248)
  have low : 0 ≤ a.s.f % (2^248) ∧ a.s.f % (2^248) < 2^248 :=
    ⟨Int.emod_nonneg _ (by decide), Int.emod_lt_of_pos _ (by decide)⟩
  unfold invert
  exact ⟨range, inverse lo hi run range (Int.emod_add_mul_ediv a.s.f _).symm low norm⟩

-- Accept arbitrary integers as four unsigned machine words.
def machine (a b c d : ℤ) : ℤ :=
  let st := loaded (a%2^64) (b%2^64) (c%2^64) (d%2^64)
  let out := executeRound^[10] st
  normalize (out.s.f / 2^248) out.d

theorem machine_spec (a b c d : ℤ) :
    let x := reduced (a%2^64) (b%2^64) (c%2^64) (d%2^64)
    let w := machine a b c d
    (0 ≤ w ∧ w < P) ∧ (x = 0 → w = 0) ∧ (x ≠ 0 → w*x % P = 1) := by
  have word : ∀ t : ℤ, Word (t%2^64) :=
    fun _ => ⟨Int.emod_nonneg _ (by decide), Int.emod_lt_of_pos _ (by decide)⟩
  unfold machine
  rw [entryWord (word a) (word b) (word c)]
  exact invert_spec (Int.emod_nonneg _ (by decide : P ≠ 0))
    (Int.emod_lt_of_pos _ (by decide : 0 < P))

#print axioms machine_spec

end Fe64
