import Carry

namespace Fe64

-- A signed addition or negation of the five limbs, then four carries.
def propagate (x : Digits) : Digits :=
  let b := wrap (x.b+x.a/R)
  let c := wrap (x.c+b/R)
  let d := wrap (x.d+c/R)
  let e := wrap (x.e+d/R)
  ⟨x.a%R,b%R,c%R,d%R,e⟩

theorem propagateExact {x : Digits} (small : x.Fits) :
    propagate x = digits x.value := by
  obtain ⟨a,b,c,d,e⟩ := small
  have noWrap : ∀ t u : ℤ, Small t → -2*R ≤ u → u < 2*R →
      wrap (t+u/R) = t+u/R ∧ -2*R ≤ t+u/R ∧ t+u/R < 2*R := by
    unfold Small wrap R
    intro t u ht hu hv
    omega
  obtain ⟨eb,lb,hb⟩ := noWrap x.b x.a b (by unfold Small R at a; unfold R; omega)
    (by unfold Small R at a; unfold R; omega)
  obtain ⟨ec,lc,hc⟩ := noWrap x.c _ c lb hb
  obtain ⟨ed,ld,hd⟩ := noWrap x.d _ d lc hc
  have ee := (noWrap x.e _ e ld hd).1
  simp only [propagate,eb,ec,ed,ee,digits,Digits.value,limbs,Digits.mk.injEq,R]
  omega

def addIfNeg (x : Digits) : Digits :=
  if x.e < 0 then ⟨wrap (x.a-19),x.b,x.c,x.d,wrap (x.e+128)⟩ else x

def flip (f : ℤ) (x : Digits) : Digits :=
  if f < 0 then ⟨wrap (-x.a),wrap (-x.b),wrap (-x.c),wrap (-x.d),wrap (-x.e)⟩ else x

set_option maxHeartbeats 1400000 in
theorem pass {d : ℤ} (h : Coeff d) (f : ℤ) :
    propagate (flip f (addIfNeg (digits d))) = digits (signed f (adjust d)) := by
  have e : (digits d).e < 0 ↔ d < 0 := by simp only [digits]; omega
  have a := splitValue d
  have lo : 0 ≤ (digits d).a ∧ (digits d).a < R := by simp only [digits,R]; omega
  have top : -256 ≤ (digits d).e ∧ (digits d).e < 128 := by
    unfold Coeff P at h
    simp only [digits]
    omega
  have small := smallDigits (x:=d) (by unfold Coeff P at h; unfold Bounded P; omega)
  rw [propagateExact]
  · apply congrArg digits
    simp only [flip,addIfNeg,e,signed,adjust]
    unfold Digits.value limbs at a
    simp only [Digits.Fits,Small,R] at small
    unfold R at lo
    split_ifs <;> simp only [Digits.value,limbs,wrap,P] <;> omega
  · simp only [flip,addIfNeg,e]
    simp only [Digits.Fits,Small,R] at small
    unfold R at lo
    split_ifs <;> simp only [Digits.Fits,Small,R,wrap] <;> omega

def emitWords (x : Digits) : ℤ :=
  words ((x.a+2^62*x.b)%2^64) ((x.b/4+2^60*x.c)%2^64)
    ((x.c/16+2^58*x.d)%2^64) ((x.d/64+2^56*x.e)%2^64)

theorem repack {x : ℤ} (h : 0 ≤ x ∧ x < P) : emitWords (digits x) = x := by
  simp only [emitWords,digits,words,R]
  unfold P at h
  omega

def outputWords (f d : ℤ) : ℤ :=
  let x := propagate (flip f (addIfNeg (digits d)))
  emitWords (propagate (addIfNeg x))

theorem outputWords_spec {d : ℤ} (h : Coeff d) (f : ℤ) :
    outputWords f d = normalize f d := by
  have mid : Coeff (signed f (adjust d)) := by
    unfold Coeff P at h
    unfold Coeff signed adjust P
    split_ifs <;> omega
  have second := pass mid 0
  simp only [flip,signed,lt_self_iff_false,ite_false] at second
  simp only [outputWords,pass h]
  change propagate (addIfNeg (digits (signed f (adjust d)))) = digits (normalize f d) at second
  rw [second]
  exact repack (normalized h f).1

end Fe64
