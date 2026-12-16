import Output

namespace Fe64

def applyLimbs (s : Registers) (z : ℤ) (m : Matrix) : Registers :=
  let f := digits s.s.f
  let g := digits s.s.g
  let d := digits s.d
  let e := digits s.e
  ⟨⟨z,limbRow m.u m.v 0 f g,limbRow m.q m.r 0 f g⟩,
   limbRow m.u m.v (multiple m.u m.v s.d s.e) d e,
   limbRow m.q m.r (multiple m.q m.r s.d s.e) d e⟩

def limbRound (s : Registers) : Registers :=
  let t := selectedMatrix s.s
  applyLimbs s t.1 t.2

structure Safe (i : ℤ) (a : Registers) : Prop where
  control : Control i a.s.z
  f : Bounded a.s.f
  g : Bounded a.s.g

theorem limbMatrix {s : Registers} {z i : ℤ} {m : Matrix} (ok : Valid s) (h : Safe i s)
    (rows : Rows R m) (c : Control (i+60) z) :
    applyLimbs s z m = applyMatrix s z m ∧ Safe (i+60) (applyMatrix s z m) := by
  obtain ⟨f,bf⟩ := fieldRow rows.first h.f h.g
  obtain ⟨g,bg⟩ := fieldRow rows.second h.f h.g
  have d := coefficientRow rows.first ok.d ok.e
  have e := coefficientRow rows.second ok.d ok.e
  refine ⟨?_,⟨c,bf,bg⟩⟩
  simp only [applyLimbs,applyMatrix,f,g,d,e]

theorem limb60 {s : Registers} {i : ℤ} (ok : Valid s) (h : Safe i s) (limit : i+60 ≤ 600) :
    limbRound s = executeRound s ∧ Safe (i+60) (executeRound s) := by
  obtain ⟨eq,c⟩ := selected60 h.control limit
  simp only [limbRound,executeRound,eq]
  exact limbMatrix ok h (run60_spec ok.odd).2 c

theorem limbRounds {x : ℤ} (lo : 0 ≤ x) (hi : x < P) (n : ℕ) (limit : n ≤ 10) :
    let st := initial x
    limbRound^[n] st = executeRound^[n] st ∧ Safe (60*n) (executeRound^[n] st) := by
  induction n with
  | zero =>
    simp only [Function.iterate_zero_apply, true_and]
    constructor <;> simp only [Control,initial,Bounded,P] at * <;> omega
  | succ n ih =>
    obtain ⟨eq,h⟩ := ih (by omega)
    obtain ⟨e,c⟩ := limb60 (execute_chain x n).2 h (by omega)
    simp only [Function.iterate_succ_apply',eq,e]
    rw [show 60*((n+1 : ℕ) : ℤ) = 60*n+60 by omega]
    exact ⟨trivial,c⟩

def run (a b c d : ℤ) : ℤ :=
  let st := loaded (a%2^64) (b%2^64) (c%2^64) (d%2^64)
  let out := limbRound^[10] st
  outputWords (out.s.f / 2^248) out.d

theorem run_spec (a b c d : ℤ) :
    let x := reduced (a%2^64) (b%2^64) (c%2^64) (d%2^64)
    let w := run a b c d
    (0 ≤ w ∧ w < P) ∧ (x = 0 → w = 0) ∧ (x ≠ 0 → w*x % P = 1) := by
  have word : ∀ t : ℤ, Word (t%2^64) :=
    fun _ => ⟨Int.emod_nonneg _ (by decide), Int.emod_lt_of_pos _ (by decide)⟩
  let x := reduced (a%2^64) (b%2^64) (c%2^64) (d%2^64)
  have lo : 0 ≤ x := Int.emod_nonneg _ (by decide : P ≠ 0)
  have hi : x < P := Int.emod_lt_of_pos _ (by decide : 0 < P)
  have eq : run a b c d = machine a b c d := by
    simp only [run,machine,entryWord (word a) (word b) (word c)]
    unfold x at lo hi
    rw [(limbRounds lo hi 10 (le_refl 10)).1, outputWords_spec (execute_chain x 10).2.d]
  rw [eq]
  exact machine_spec a b c d

#print axioms run_spec
end Fe64
