import Select

namespace Fe64

structure Digits where
  a : ℤ
  b : ℤ
  c : ℤ
  d : ℤ
  e : ℤ

def Digits.value (x : Digits) := limbs x.a x.b x.c x.d x.e
def Small (x : ℤ) := -R ≤ x ∧ x ≤ R
def Digits.Fits (x : Digits) :=
  Small x.a ∧ Small x.b ∧ Small x.c ∧ Small x.d ∧ Small x.e

def digits (x : ℤ) : Digits :=
  ⟨x%R, x/2^62%R, x/2^124%R, x/2^186%R, x/2^248⟩

theorem splitValue (x : ℤ) : (digits x).value = x := by
  simp only [Digits.value,digits,limbs,R]
  omega

def Bounded (x : ℤ) := -(2*P) ≤ x ∧ x ≤ 2*P

theorem smallDigits {x : ℤ} (h : Bounded x) : (digits x).Fits := by
  simp only [digits,Digits.Fits,Small,R]
  unfold Bounded P at h
  omega

def wide (x : ℤ) := (x + 2^127) % 2^128 - 2^127

-- A carry is a signed 64-bit word. The accumulator may wrap modulo 2^128
-- between additions. Only the final signed sum matters before each shift.
def Acc (c : ℤ) := -2*R ≤ c ∧ c < 2*R

theorem wideSum {u v x y c k p : ℤ} (row : Diamond R u v)
    (hx : Small x) (hy : Small y) (hc : Acc c) (hk : Acc k)
    (hp : -128 ≤ p ∧ p ≤ 128) :
    let a := c + (u*x+v*y) + p*k
    wide a = a ∧ Acc (a/R) := by
  have dot := dotBound row hx hy
  have pk : |p*k| ≤ 128*(2*R) := by
    rw [abs_mul]
    exact mul_le_mul (abs_le.mpr hp) (abs_le.mpr ⟨hk.1,hk.2.le⟩) (abs_nonneg _) (by decide)
  have h := abs_le.mp pk
  simp only [Acc,R,wide] at dot h hc ⊢
  omega

def carryRow (a b c d e : ℤ) : ℤ :=
  let s := wide a
  let t := wide (s/R+b)
  let u := wide (t/R+c)
  let v := wide (u/R+d)
  let w := wide (v/R+e)
  limbs (t%R) (u%R) (v%R) (w%R) (wrap (w/R))

theorem telescope (a b c d e : ℤ) :
    let t := a/R+b
    let u := t/R+c
    let v := u/R+d
    let w := v/R+e
    limbs (t%R) (u%R) (v%R) (w%R) (w/R) = limbs a b c d e / R := by
  simp only [limbs,R]
  omega

def limbRow (u v k : ℤ) (x y : Digits) :=
  carryRow (u*x.a + v*y.a + -19*k) (u*x.b + v*y.b)
    (u*x.c + v*y.c) (u*x.d + v*y.d) (u*x.e + v*y.e + 128*k)

theorem exactCarry {u v k : ℤ} {x y : Digits} (row : Diamond R u v)
    (hx : x.Fits) (hy : y.Fits) (hk : Acc k) :
    limbRow u v k x y = (u*x.value + v*y.value + P*k)/R := by
  obtain ⟨xa,xb,xc,xd,xe⟩ := hx
  obtain ⟨ya,yb,yc,yd,ye⟩ := hy
  have ha := wideSum (p:=-19) row xa ya (by unfold Acc; decide : Acc 0) hk (by decide)
  simp only [zero_add] at ha
  have hb := wideSum (p:=0) row xb yb ha.2 hk (by decide)
  simp only [zero_mul,add_zero] at hb
  have hc := wideSum (p:=0) row xc yc hb.2 hk (by decide)
  simp only [zero_mul,add_zero] at hc
  have hd := wideSum (p:=0) row xd yd hc.2 hk (by decide)
  simp only [zero_mul,add_zero] at hd
  have he := wideSum (p:=128) row xe ye hd.2 hk (by decide)
  rw [add_assoc _ (u*x.e+v*y.e) (128*k)] at he
  have signedWord : ∀ t : ℤ, Acc t → wrap t = t := by
    unfold Acc R wrap
    intro t h
    omega
  unfold limbRow carryRow
  simp only [ha.1,hb.1,hc.1,hd.1,he.1,signedWord _ he.2]
  refine (telescope _ _ _ _ _).trans ?_
  congr 1
  unfold Digits.value limbs P
  ring

def multiple (u v d e : ℤ) :=
  wrap (correction u v d e - cancelBits u v d e)

theorem multiple_spec {u v : ℤ} (row : Diamond R u v) (d e : ℤ) :
    Acc (multiple u v d e) ∧ multiple u v d e = correction u v d e - cancelBits u v d e := by
  have bound : -R ≤ correction u v d e ∧ correction u v d e ≤ R := by
    unfold correction
    unfold Diamond at row
    split_ifs <;> simp only [mul_zero,mul_one] <;> omega
  have k : 0 ≤ cancelBits u v d e ∧ cancelBits u v d e < R := by
    unfold cancelBits
    exact ⟨Int.emod_nonneg _ (by decide), Int.emod_lt_of_pos _ (by decide)⟩
  unfold multiple Acc wrap
  unfold R at bound k ⊢
  omega

theorem coefficientRow {u v d e : ℤ} (row : Diamond R u v) (hd : Coeff d) (he : Coeff e) :
    limbRow u v (multiple u v d e) (digits d) (digits e) = update u v d e := by
  have bd : Bounded d := by unfold Coeff P at hd; unfold Bounded P; omega
  have be : Bounded e := by unfold Coeff P at he; unfold Bounded P; omega
  obtain ⟨hk,h⟩ := multiple_spec row d e
  rw [exactCarry row (smallDigits bd) (smallDigits be) hk, splitValue, splitValue,h]
  rfl

theorem fieldRow {u v f g : ℤ} (row : Diamond R u v) (hf : Bounded f) (hg : Bounded g) :
    limbRow u v 0 (digits f) (digits g) = (u*f+v*g)/R ∧ Bounded ((u*f+v*g)/R) := by
  rw [exactCarry row (smallDigits hf) (smallDigits hg) (by unfold Acc; decide),
    splitValue,splitValue,mul_zero,add_zero]
  have bound := dotBound (j:=2*P) row hf hg
  refine ⟨rfl,?_⟩
  unfold Bounded
  unfold R P at bound ⊢
  omega

end Fe64
