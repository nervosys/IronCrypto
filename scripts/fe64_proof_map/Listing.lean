import Suffix

/-! State at the call boundary in the order used by the stack frame.
The first f has a negative low limb. Every row written back by a round
has four unsigned low limbs and one signed high limb. -/
namespace Fe64

structure Frame where
  d : Digits
  e : Digits
  f : Digits
  g : Digits
  z : ℤ

def Frame.read (s : Frame) : Registers :=
  ⟨⟨s.z,s.f.value,s.g.value⟩,s.d.value,s.e.value⟩

def startFrame (x : ℤ) : Frame :=
  ⟨digits 0,digits 1,⟨-19,0,0,0,128⟩,digits x,-1⟩

theorem readStart (x : ℤ) : (startFrame x).read = initial x := by
  simp only [startFrame,Frame.read,splitValue]
  rfl

-- IMUL/ADD/ADC pairs act on the full 128-bit accumulator. SHRD/SAR
-- discards its low 62 bits. The final SHLD extracts the signed top.
def stored (u v k : ℤ) (x y : Digits) : Digits :=
  let s := wide (u*x.a + v*y.a + -19*k)
  let t := wide (s/R + (u*x.b + v*y.b))
  let p := wide (t/R + (u*x.c + v*y.c))
  let q := wide (p/R + (u*x.d + v*y.d))
  let w := wide (q/R + (u*x.e + v*y.e + 128*k))
  ⟨t%R,p%R,q%R,w%R,wrap (w/R)⟩

theorem storedClean (u v k : ℤ) (x y : Digits) : Clean (stored u v k x y) := by
  have low : ∀ a : ℤ, 0 ≤ a%R ∧ a%R < R :=
    fun _ => ⟨Int.emod_nonneg _ (by decide),Int.emod_lt_of_pos _ (by decide)⟩
  exact ⟨(low _).1,(low _).2,(low _).1,(low _).2,(low _).1,(low _).2,low _⟩

theorem storedValue (u v k : ℤ) (x y : Digits) :
    (stored u v k x y).value = limbRow u v k x y := rfl

theorem cleanDigits (x : ℤ) : Clean (digits x) := by
  simp only [Clean,digits,R]
  omega

def factor (u v : ℤ) (x y : Digits) :=
  let m := u*(if x.e < 0 then 1 else 0) + v*(if y.e < 0 then 1 else 0)
  let lo := (u*x.a + v*y.a) % 2^64
  wrap (m - ((4126245384908715493*lo + m) % 2^64) % R)

theorem parts {x : Digits} (h : Clean x) :
    (x.e < 0 ↔ x.value < 0) ∧ x.value % R = x.a := by
  unfold Clean R at h
  unfold Digits.value limbs R
  omega

theorem factorValue (u v : ℤ) {x y : Digits} (hx : Clean x) (hy : Clean y) :
    factor u v x y = multiple u v x.value y.value := by
  simp only [factor,multiple,correction,cancelBits,(parts hx).1,(parts hy).1,
    (parts hx).2,(parts hy).2]

def save (s : Frame) (z : ℤ) (m : Matrix) : Frame :=
  ⟨stored m.u m.v (factor m.u m.v s.d s.e) s.d s.e,
   stored m.q m.r (factor m.q m.r s.d s.e) s.d s.e,
   stored m.u m.v 0 s.f s.g, stored m.q m.r 0 s.f s.g,z⟩

def callRound (s : Frame) : Frame :=
  let t := selectedFrom s.z s.f.a s.g.a
  save s t.1 t.2

structure FrameOK (i : ℤ) (s : Frame) : Prop where
  ok : Valid s.read
  safe : Safe i s.read
  f : s.f.Fits
  g : s.g.Fits
  d : Clean s.d
  e : Clean s.e

theorem startFrameOK {x : ℤ} (lo : 0 ≤ x) (hi : x < P) : FrameOK 0 (startFrame x) := by
  have b : Bounded x := by unfold Bounded; omega
  constructor
  · rw [readStart]; exact (execute_chain x 0).2
  · rw [readStart]
    constructor <;> simp only [initial,Control,Bounded,P] at * <;> omega
  · simp only [startFrame,Digits.Fits,Small,R]; omega
  · exact smallDigits b
  · exact cleanDigits _
  · exact cleanDigits _

theorem savedCoeff {u v : ℤ} {d e : Digits} (row : Diamond R u v)
    (hd : Clean d) (he : Clean e) (bd : Coeff d.value) (be : Coeff e.value) :
    (stored u v (factor u v d e) d e).value = update u v d.value e.value := by
  rw [storedValue,factorValue u v hd he]
  have eq := coefficientRow row bd be
  rw [cleanSplit hd,cleanSplit he] at eq
  exact eq

theorem savedField {u v : ℤ} {f g : Digits} (row : Diamond R u v)
    (hf : f.Fits) (hg : g.Fits) (bf : Bounded f.value) (bg : Bounded g.value) :
    (stored u v 0 f g).value = (u*f.value+v*g.value)/R ∧
    Bounded (stored u v 0 f g).value ∧ (stored u v 0 f g).Fits := by
  have eq : (stored u v 0 f g).value = (u*f.value+v*g.value)/R := by
    rw [storedValue,exactCarry row hf hg (by unfold Acc; decide),mul_zero,add_zero]
  have b := (fieldRow row bf bg).2
  rw [← eq] at b
  have fit := smallDigits b
  rw [cleanSplit (storedClean ..)] at fit
  exact ⟨eq,b,fit⟩

theorem saveSpec {s : Frame} {i z : ℤ} {m : Matrix} (h : FrameOK i s)
    (run : Schedule s.read.s z m) (rows : Rows R m) (ctl : Control (i+60) z) :
    Round s.read (save s z m).read m ∧ FrameOK (i+60) (save s z m) := by
  obtain ⟨f,bf,ff⟩ := savedField rows.first h.f h.g h.safe.f h.safe.g
  obtain ⟨g,bg,fg⟩ := savedField rows.second h.f h.g h.safe.f h.safe.g
  have d := savedCoeff rows.first h.d h.e h.ok.d h.ok.e
  have e := savedCoeff rows.second h.d h.e h.ok.d h.ok.e
  have eq : (save s z m).read = applyMatrix s.read z m := by
    simp only [save,Frame.read,f,g,d,e,applyMatrix]
  obtain ⟨r,valid⟩ := apply_spec h.ok run rows
  rw [← eq] at r valid
  exact ⟨r,⟨valid,⟨ctl,bf,bg⟩,ff,fg,storedClean ..,storedClean ..⟩⟩

theorem lowLimb (x : Digits) : x.a ≡ x.value [ZMOD R] := by
  unfold Int.ModEq Digits.value limbs R
  omega

theorem callSpec {s : Frame} {i : ℤ} (h : FrameOK i s) (limit : i+60 ≤ 600) :
    (∃ m, Round s.read (callRound s).read m) ∧ FrameOK (i+60) (callRound s) := by
  obtain ⟨eq,ctl⟩ := selectedFrom_spec s.f.a s.g.a (show Control i s.z from h.safe.control) limit
  obtain ⟨run,rows⟩ := runFrom_spec h.ok.odd (lowLimb s.f) (lowLimb s.g)
  obtain ⟨r,ok⟩ := saveSpec h run rows ctl
  simp only [callRound,eq]
  exact ⟨⟨_,r⟩,ok⟩

theorem callChain {x : ℤ} (lo : 0 ≤ x) (hi : x < P) (n : ℕ) (limit : n ≤ 10) :
    let s := callRound^[n] (startFrame x)
    Chain x n s.read ∧ FrameOK (60*n) s := by
  induction n with
  | zero =>
    simp only [Function.iterate_zero_apply,readStart,Nat.cast_zero,mul_zero]
    exact ⟨.start,startFrameOK lo hi⟩
  | succ n ih =>
    obtain ⟨chain,prev⟩ := ih (by omega)
    obtain ⟨⟨_,r⟩,ok⟩ := callSpec prev (by omega)
    simp only [Function.iterate_succ_apply']
    rw [show 60*((n+1 : ℕ) : ℤ) = 60*n+60 by omega]
    exact ⟨.more chain r,ok⟩

theorem finalClean (s : Frame) : Clean (callRound s).f := storedClean ..

theorem finalWords {s : Frame} {x : ℤ} (lo : 0 ≤ x) (hi : x < P)
    (chain : Chain x 10 s.read) (ok : FrameOK 600 s) (clean : Clean s.f) :
    let w := suffix s.f.e s.d
    (0 ≤ w ∧ w < P) ∧ (x = 0 → w = 0) ∧ (x ≠ 0 → w*x % P = 1) := by
  have rep : s.f.value = s.f.value % 2^248 + 2^248*s.f.e := by
    unfold Clean R at clean
    unfold Digits.value limbs
    omega
  have low : 0 ≤ s.f.value % (2^248) ∧ s.f.value % (2^248) < 2^248 :=
    ⟨Int.emod_nonneg _ (by decide), Int.emod_lt_of_pos _ (by decide)⟩
  obtain ⟨range,norm⟩ := normalized (show Coeff s.d.value from ok.ok.d) s.f.e
  rw [suffixValue ok.d ok.ok.d]
  exact ⟨range,inverse lo hi chain range rep low norm⟩

def listing (a b c d : ℤ) : ℤ :=
  let input := loaded (a%2^64) (b%2^64) (c%2^64) (d%2^64)
  let s := callRound^[10] (startFrame input.s.g)
  suffix s.f.e s.d

theorem listing_spec (a b c d : ℤ) :
    let x := reduced (a%2^64) (b%2^64) (c%2^64) (d%2^64)
    let w := listing a b c d
    (0 ≤ w ∧ w < P) ∧ (x = 0 → w = 0) ∧ (x ≠ 0 → w*x % P = 1) := by
  have word : ∀ t : ℤ, Word (t%2^64) :=
    fun _ => ⟨Int.emod_nonneg _ (by decide), Int.emod_lt_of_pos _ (by decide)⟩
  let x := reduced (a%2^64) (b%2^64) (c%2^64) (d%2^64)
  have lo : 0 ≤ x := Int.emod_nonneg _ (by decide : P ≠ 0)
  have hi : x < P := Int.emod_lt_of_pos _ (by decide : 0 < P)
  obtain ⟨run,ok⟩ := callChain lo hi 10 (by decide)
  have clean : Clean (callRound^[10] (startFrame x)).f := by
    rw [show (10:ℕ) = 9+1 by rfl, Function.iterate_succ_apply']
    exact finalClean _
  unfold listing
  rw [entryWord (word a) (word b) (word c)]
  exact finalWords lo hi run ok clean

#print axioms listing_spec

end Fe64
