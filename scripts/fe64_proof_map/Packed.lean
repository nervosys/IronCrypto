import Inverse

/-! Executable packed divsteps. The input and output of wordStep are
signed words. A single arithmetic shift halves three fields. -/
namespace Fe64

def wrap (w : ℤ) := (w + 2^63) % 2^64 - 2^63
def pack (x u v : ℤ) := x + 2^21*u + 2^42*v

def encode (p : Packed) : State :=
  ⟨p.low.z, pack p.low.f p.mat.u p.mat.v, pack p.low.g p.mat.q p.mat.r⟩

def readWords (w : State) := unpack w.z w.f w.g

def wordStep (w : State) : State :=
  let m := choose w
  ⟨znext m w.z, top m w.f w.g, wrap (bottom m w.f w.g) / 2⟩

def column (m : Mode) (u q : ℤ) := bottom m u q / 2

def fieldStep (a : Packed) : Packed :=
  let m := choose a.low
  ⟨step a.low,
   ⟨top m a.mat.u a.mat.q, top m a.mat.v a.mat.r,
    column m a.mat.u a.mat.q, column m a.mat.v a.mat.r⟩⟩

-- The diamond gives the absolute row-sum bound without case splits.
def Diamond (k u v : ℤ) :=
  -k ≤ u+v ∧ u+v ≤ k ∧ -k ≤ u-v ∧ u-v ≤ k

def Fits (x u v : ℤ) :=
  -B < x ∧ x < B ∧ u < B ∧ v < B ∧ Diamond B u v

-- Two entries in one column cannot both be -B. This strict bound
-- prevents the selected sum from crossing the signed 64-bit limit.
def Aligned (n : ℕ) (u q : ℤ) :=
  -2*B < u+q ∧ (2:ℤ)^n ∣ u ∧ (2:ℤ)^n ∣ q

structure Ready (n : ℕ) (a : Packed) : Prop where
  odd : a.low.f % 2 = 1
  f : Fits a.low.f a.mat.u a.mat.v
  g : Fits a.low.g a.mat.q a.mat.r
  left : Aligned n a.mat.u a.mat.q
  right : Aligned n a.mat.v a.mat.r

theorem splitWord {x u v : ℤ} (h : Fits x u v) :
    field (pack x u v) = x ∧ field (high (pack x u v)) = u ∧
    high (high (pack x u v)) = v := by
  unfold Fits Diamond B at h
  unfold field high pack B
  refine ⟨?_,?_,?_⟩ <;> omega

theorem readEncode {n : ℕ} {a : Packed} (h : Ready n a) :
    readWords (encode a) = a := by
  obtain ⟨f,u,v⟩ := splitWord h.f
  obtain ⟨g,q,r⟩ := splitWord h.g
  simp only [readWords, unpack, encode, f,g,u,v,q,r]

theorem halves {n : ℕ} {u q : ℤ} (m : Mode) (h : Aligned (n+1) u q) :
    Move m u q (top m u q) (column m u q) ∧
    (2:ℤ)^n ∣ top m u q ∧ (2:ℤ)^n ∣ column m u q := by
  obtain ⟨_, hu, hq⟩ := h
  have bot : (2:ℤ)^(n+1) ∣ bottom m u q := by
    cases m
    · exact hq
    · exact Int.dvd_add hq hu
    · exact Int.dvd_sub hq hu
  have fst : (2:ℤ)^(n+1) ∣ top m u q := by cases m <;> first | exact hu | exact hq
  rw [pow_succ'] at bot fst
  obtain ⟨t, ht⟩ := bot
  have e : column m u q = 2^n*t := by
    rw [column, ht, mul_assoc, Int.mul_ediv_cancel_left _ (by decide)]
  exact ⟨⟨rfl, by rw [e, ← mul_assoc, ← ht]⟩,
    dvd_trans (dvd_mul_left _ _) fst, ⟨t,e⟩⟩

theorem nextReady {n : ℕ} {a : Packed} (h : Ready (n+1) a) :
    Ready n (fieldStep a) ∧ Tick a (fieldStep a) := by
  obtain ⟨o, f⟩ := exactStep h.odd
  obtain ⟨u,du,dq⟩ := halves (choose a.low) h.left
  obtain ⟨v,dv,dr⟩ := halves (choose a.low) h.right
  have tick : Tick a (fieldStep a) := ⟨rfl,f,u,v⟩
  refine ⟨⟨o,?_,?_,⟨?_,du,dq⟩,⟨?_,dv,dr⟩⟩,tick⟩
  all_goals
    have lo := tick.low
    have l := tick.left
    have r := tick.right
    have x := h.f
    have y := h.g
    have c := h.left.1
    have d := h.right.1
    cases e : choose a.low <;>
      simp only [e, Move, top, bottom, Fits, Diamond, B] at lo l r x y c d ⊢ <;>
      omega

theorem wordCorrect {n : ℕ} {a : Packed} (h : Ready (n+1) a) :
    wordStep (encode a) = encode (fieldStep a) := by
  have same : choose (encode a) = choose a.low := by
    have par : (encode a).g % 2 = a.low.g % 2 := by
      simp only [encode,pack]
      omega
    simp only [choose,par]
    rfl
  have x := h.f
  have y := h.g
  have d := h.right.1
  have t := (nextReady h).2
  obtain ⟨z,lo,l,r⟩ := t
  apply State.ext
  · simp only [wordStep, same]; exact z.symm
  · simp only [wordStep, same]
    simp only [encode]
    rw [lo.1, l.1, r.1]
    cases choose a.low <;> rfl
  · simp only [wordStep,same]
    simp only [encode,pack,wrap]
    cases e : choose a.low <;>
      simp only [e, Move, top, bottom, Fits, Diamond, B] at lo l r x y d ⊢ <;> omega

theorem equationsOfTick {n : ℕ} {a b : Packed} (h : Ready n a) (t : Tick a b) :
    Equations a b := by
  refine ⟨pack a.low.g a.mat.q a.mat.r,(splitWord h.g).1.symm, ?_⟩
  rw [lowParity, (splitWord h.g).1]
  obtain ⟨z,lo,l,r⟩ := t
  by_cases o : a.low.g % 2 = 0
  · simp [maskEq, choose, o, Move, top, bottom, znext] at z lo l r ⊢
    exact ⟨z,lo,l,r⟩
  · have odd : a.low.g % 2 = 1 := by omega
    by_cases s : a.low.z < 0 <;>
      simp [maskEq, choose, odd, s, Move, top, bottom, znext] at z lo l r ⊢ <;> omega

theorem executeSteps {n : ℕ} {a : Packed} (h : Ready n a) :
    Steps n a (readWords (wordStep^[n] (encode a))) ∧
    Ready 0 (readWords (wordStep^[n] (encode a))) := by
  induction n generalizing a with
  | zero => rw [Function.iterate_zero_apply,readEncode h]; exact ⟨.nil _,h⟩
  | succ n ih =>
    obtain ⟨ready,t⟩ := nextReady h
    rw [Function.iterate_succ_apply,wordCorrect h]
    obtain ⟨steps,r⟩ := ih ready
    exact ⟨.cons (equationsOfTick h t) steps,r⟩

def seed (z x y : ℤ) : Packed :=
  ⟨⟨z,x%B,y%B⟩,⟨-B,0,0,-B⟩⟩

def run20 (z x y : ℤ) : Packed :=
  readWords (wordStep^[20] (encode (seed z x y)))

def negated (m : Matrix) : Matrix := ⟨-m.u,-m.v,-m.q,-m.r⟩

structure Rows (k : ℤ) (m : Matrix) : Prop where
  first : Diamond k m.u m.v
  second : Diamond k m.q m.r

theorem finishBatch {z x y : ℤ} {a : Packed}
    (steps : Steps 20 (seed z x y) a) (last : Ready 0 a) :
    Batch z x y a.low.z (negated a.mat) ∧ Rows B (negated a.mat) := by
  constructor
  · refine ⟨a.low.f, a.low.g, ?_⟩
    rw [entry]
    simp only [negated, neg_neg]
    exact steps
  · have h := last.f
    have k := last.g
    constructor <;> simp only [negated,Fits,Diamond] at h k ⊢ <;> omega

theorem run20_spec {z x y : ℤ} (odd : x % 2 = 1) :
    Batch z x y (run20 z x y).low.z (negated (run20 z x y).mat) ∧
    Rows B (negated (run20 z x y).mat) := by
  have start : Ready 20 (seed z x y) := by
    constructor
    · simp only [seed,B]; omega
    · simp only [seed,Fits,Diamond,B]; omega
    · simp only [seed,Fits,Diamond,B]; omega
    · simp only [seed,Aligned,B]; norm_num
    · simp only [seed,Aligned,B]; norm_num
  obtain ⟨steps,last⟩ := executeSteps start
  exact finishBatch steps last

end Fe64
