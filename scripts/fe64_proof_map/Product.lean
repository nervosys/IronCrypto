import Packed
import Mathlib.Tactic.Linarith

namespace Fe64

theorem dotBound {u v x y k j : ℤ} (row : Diamond k u v)
    (hx : -j ≤ x ∧ x ≤ j) (hy : -j ≤ y ∧ y ≤ j) :
    -(k*j) ≤ u*x + v*y ∧ u*x + v*y ≤ k*j := by
  have sum : |u| + |v| ≤ k := by
    unfold Diamond at row
    rw [abs_eq_max_neg,abs_eq_max_neg]
    omega
  apply abs_le.mp
  calc
    _ ≤ |u*x| + |v*y| := abs_add_le _ _
    _ = |u| * |x| + |v| * |y| := by rw [abs_mul,abs_mul]
    _ ≤ |u| * j + |v| * j := add_le_add
      (mul_le_mul_of_nonneg_left (abs_le.mpr hx) (abs_nonneg _))
      (mul_le_mul_of_nonneg_left (abs_le.mpr hy) (abs_nonneg _))
    _ ≤ _ := by rw [← add_mul]; exact mul_le_mul_of_nonneg_right sum (by omega)

theorem rowProduct {k j u v : ℤ} {m : Matrix} (a : Diamond k u v) (b : Rows j m) :
    Diamond (k*j) (u*m.u + v*m.q) (u*m.v + v*m.r) := by
  have plus := dotBound a (x:=m.u+m.v) (y:=m.q+m.r)
    ⟨b.first.1,b.first.2.1⟩ ⟨b.second.1,b.second.2.1⟩
  have minus := dotBound a (x:=m.u-m.v) (y:=m.q-m.r) b.first.2.2 b.second.2.2
  unfold Diamond
  rw [show u*m.u+v*m.q+(u*m.v+v*m.r) = u*(m.u+m.v)+v*(m.q+m.r) by ring,
      show u*m.u+v*m.q-(u*m.v+v*m.r) = u*(m.u-m.v)+v*(m.q-m.r) by ring]
  exact ⟨plus.1, plus.2, minus⟩

theorem rowCompose {k j : ℤ} {a b : Matrix} (ha : Rows k a) (hb : Rows j b) :
    Rows (k*j) (product a b) := ⟨rowProduct ha.first hb, rowProduct ha.second hb⟩

theorem rows60 {a b c : Matrix} (ha : Rows B a) (hb : Rows B b) (hc : Rows B c) :
    Rows R (assembled a b c) := by
  rw [assemblyProduct]
  obtain ⟨f,g⟩ := rowCompose hc (rowCompose hb ha)
  constructor <;> simp only [Diamond,scale4,B,R] at f g ⊢ <;> omega

-- Signed low word after a wrapping multiply-add and arithmetic shift.
def lowWord (u v x y : ℤ) := wrap (u*x + v*y) / B

theorem lowShift (u v x y : ℤ) (k : ℤ) (d : k ∣ 2^44) :
    shifted k u v x y (lowWord u v x y) := by
  apply Int.ModEq.of_dvd d
  change lowWord u v x y % 2^44 = (u*x+v*y) % (2^64) / B % 2^44
  unfold lowWord wrap B
  omega

structure Block where
  z : ℤ
  x : ℤ
  y : ℤ
  mat : Matrix

def block (z x y : ℤ) : Block :=
  let w := run20 z x y
  let m := negated w.mat
  ⟨w.low.z,lowWord m.u m.v x y,lowWord m.q m.r x y,m⟩

def runFrom (z x y : ℤ) : ℤ × Matrix :=
  let a := block z x y
  let b := block a.z a.x a.y
  let c := block b.z b.x b.y
  (c.z, assembled a.mat b.mat c.mat)

def run60 (s : State) := runFrom s.z (s.f%R) (s.g%R)

theorem blockSpec {s : State} {x y k : ℤ} (odd : s.f%2 = 1)
    (d : k ∣ 2^44)
    (hx : x ≡ s.f [ZMOD B*k]) (hy : y ≡ s.g [ZMOD B*k]) :
    let a := block s.z x y
    Batch s.z x y a.z a.mat ∧ Rows B a.mat ∧
    a.z = (step^[20] s).z ∧ (step^[20] s).f%2 = 1 ∧
    a.x ≡ (step^[20] s).f [ZMOD k] ∧ a.y ≡ (step^[20] s).g [ZMOD k] := by
  have div : B ∣ B*k := dvd_mul_right _ _
  have par : x%2 = s.f%2 := (hx.of_dvd div).of_dvd (by decide : (2:ℤ) ∣ B)
  obtain ⟨run,rows⟩ := run20_spec (z:=s.z) (y:=y) (par.trans odd)
  obtain ⟨links,hz⟩ := batch run odd (hx.of_dvd div) (hy.of_dvd div)
  have lim : B*k ∣ (2:ℤ)^64 := by
    rw [show (2:ℤ)^64 = B*2^44 by decide]
    exact mul_dvd_mul_left B d
  simp only [block]
  generalize run20 s.z x y = w at *
  exact ⟨run,rows,hz,links.odd,
    nextLow lim links.f hx hy (lowShift _ _ _ _ _ d),
    nextLow lim links.g hx hy (lowShift _ _ _ _ _ d)⟩

theorem blockEntry {z x y : ℤ} (odd : x%2 = 1) :
    Batch z x y (block z x y).z (block z x y).mat ∧ Rows B (block z x y).mat := by
  simp only [block]
  exact run20_spec odd

theorem runFrom_spec {s : State} {x y : ℤ} (odd : s.f%2 = 1)
    (hx : x ≡ s.f [ZMOD R]) (hy : y ≡ s.g [ZMOD R]) :
    Schedule s (runFrom s.z x y).1 (runFrom s.z x y).2 ∧ Rows R (runFrom s.z x y).2 := by
  let a := block s.z x y
  let b := block a.z a.x a.y
  let c := block b.z b.x b.y
  obtain ⟨first,fa,za,oa,xa,ya⟩ := blockSpec (k:=2^40) (s:=s) (x:=x) (y:=y)
    odd (by decide) (hx.of_dvd (by decide)) (hy.of_dvd (by decide))
  change a.z = _ at za
  change a.x ≡ _ [ZMOD (2:ℤ)^40] at xa
  change a.y ≡ _ [ZMOD (2:ℤ)^40] at ya
  have second := blockSpec (s:=step^[20] s) (k:=B) (x:=a.x) (y:=a.y) oa (by decide) xa ya
  rw [← za] at second
  obtain ⟨second,fb,_,ob,xb,_⟩ := second
  change b.x ≡ _ [ZMOD B] at xb
  have parity : b.x%2 = 1 := Eq.trans (xb.of_dvd (by decide : (2:ℤ) ∣ B)) ob
  obtain ⟨third,fc⟩ := blockEntry (z:=b.z) (y:=b.y) parity
  simp only [runFrom]
  exact ⟨⟨x,y,a.z,a.x,a.y,b.z,b.x,b.y,a.mat,b.mat,c.mat,hx,hy,first,
    lowShift a.mat.u a.mat.v x y (2^40) (by decide),lowShift a.mat.q a.mat.r x y (2^40) (by decide),
    second,lowShift b.mat.u b.mat.v a.x a.y B (by decide),lowShift b.mat.q b.mat.r a.x a.y B (by decide),
    third,rfl⟩, rows60 fa fb fc⟩

theorem run60_spec {s : State} (odd : s.f%2 = 1) :
    Schedule s (run60 s).1 (run60 s).2 ∧ Rows R (run60 s).2 :=
  runFrom_spec (x:=s.f%R) (y:=s.g%R) odd (Int.emod_emod _ _) (Int.emod_emod _ _)

end Fe64
