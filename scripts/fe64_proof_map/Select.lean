import Compute

namespace Fe64

-- The two TESTs select among the wrapping candidates before SAR.
-- The recording checker matches each instruction and register rotation.
def cmovStep (w : State) : State :=
  let plus := wrap (w.g + w.f)
  let minus := wrap (w.g - w.f)
  let swapZ := wrap (-2 - w.z)
  let nextZ := wrap (w.z - 1)
  let g := if w.z < 0 then minus else plus
  let f := if w.z < 0 then w.g else w.f
  let z := if 0 ≤ w.z then nextZ else swapZ
  let even := w.g % 2 = 0
  ⟨if even then nextZ else z, if even then w.f else f, (if even then wrap w.g else g) / 2⟩

def Control (i z : ℤ) := -1-i ≤ z ∧ z ≤ -1+i

theorem selected {w : State} {i : ℤ} (h : Control i w.z) (limit : i < 600) :
    cmovStep w = wordStep w ∧ Control (i+1) (wordStep w).z := by
  have a : wrap (-2 - w.z) = -2 - w.z := by unfold wrap; unfold Control at h; omega
  have b : wrap (w.z - 1) = w.z - 1 := by unfold wrap; unfold Control at h; omega
  unfold Control at h ⊢
  by_cases e : w.g%2 = 0 <;> by_cases s : w.z < 0 <;>
    simp [cmovStep,wordStep,choose,top,bottom,znext,e,s,a,b,show (0 ≤ w.z) = (¬ w.z < 0) by simp] <;>
    omega

theorem selectedSteps {w : State} {i : ℤ} {n : ℕ} (h : Control i w.z)
    (limit : i + n ≤ 600) :
    cmovStep^[n] w = wordStep^[n] w ∧ Control (i+n) (wordStep^[n] w).z := by
  induction n generalizing w i with
  | zero => simpa
  | succ n ih =>
    obtain ⟨eq,c⟩ := selected h (by omega)
    rw [Function.iterate_succ_apply, Function.iterate_succ_apply, eq]
    rw [show i + ((n+1 : ℕ) : ℤ) = i + 1 + n by omega]
    exact ih c (by omega)

def selectedBlock (z x y : ℤ) : Block :=
  let w := readWords (cmovStep^[20] (encode (seed z x y)))
  let m := negated w.mat
  ⟨w.low.z,lowWord m.u m.v x y,lowWord m.q m.r x y,m⟩

theorem selected20 {i z : ℤ} (x y : ℤ) (h : Control i z) (limit : i + 20 ≤ 600) :
    selectedBlock z x y = block z x y ∧ Control (i+20) (block z x y).z := by
  obtain ⟨eq,c⟩ := selectedSteps (w:=encode (seed z x y)) (n:=20) h limit
  simp only [selectedBlock, block, run20, eq, readWords, unpack, true_and]
  exact c

def selectedFrom (z x y : ℤ) : ℤ × Matrix :=
  let a := selectedBlock z x y
  let b := selectedBlock a.z a.x a.y
  let c := selectedBlock b.z b.x b.y
  (c.z, assembled a.mat b.mat c.mat)

theorem selectedFrom_spec {z i : ℤ} (x y : ℤ) (h : Control i z) (limit : i+60 ≤ 600) :
    selectedFrom z x y = runFrom z x y ∧ Control (i+60) (runFrom z x y).1 := by
  let a := block z x y
  let b := block a.z a.x a.y
  obtain ⟨e1,c1⟩ := selected20 x y h (by omega)
  change Control (i+20) a.z at c1
  obtain ⟨e2,c2⟩ := selected20 a.x a.y c1 (by omega)
  change Control (i+20+20) b.z at c2
  obtain ⟨e3,c3⟩ := selected20 b.x b.y c2 (by omega)
  rw [show i+20+20+20 = i+60 by omega] at c3
  unfold a at e2
  unfold b a at e3 c3
  simp only [selectedFrom,runFrom,e1,e2,e3,true_and]
  exact c3

def selectedMatrix (s : State) := selectedFrom s.z (s.f%R) (s.g%R)

theorem selected60 {s : State} {i : ℤ} (h : Control i s.z) (limit : i+60 ≤ 600) :
    selectedMatrix s = run60 s ∧ Control (i+60) (run60 s).1 :=
  selectedFrom_spec _ _ h limit

end Fe64
