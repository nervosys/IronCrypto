import Bound
/-! Integer semantics of the entry of ct_fe64_invert. Bit masks are
remainders, carries are quotients. SHLD immediately followed by a
62-bit mask needs only the low 62 bits of its unbounded result. -/
namespace Fe64

def words (a b c d : ℤ) := a + 2^64*b + 2^128*c + 2^192*d
def limbs (a b c d e : ℤ) := a + 2^62*b + 2^124*c + 2^186*d + 2^248*e

-- Emitted by recording.translate from the pinned release listing.
def loaded (a b c d : ℤ) : Registers :=
  let v1 : ℤ := d % 2^63
  let v2 : ℤ := a + 19
  let v3 : ℤ := v2 % 2^64
  let v4 : ℤ := b + v2 / 2^64
  let v5 : ℤ := v4 % 2^64
  let v6 : ℤ := c + v4 / 2^64
  let v7 : ℤ := v6 % 2^64
  let v8 : ℤ := v1 + v6 / 2^64
  let v9 : ℤ := v8 % 2^64
  let v10 : ℤ := v9 / 2^63
  let v11 : ℤ := v9 % 2^63
  let v12 : ℤ := if v10 = 1 then v3 else a
  let v13 : ℤ := if v10 = 1 then v5 else b
  let v14 : ℤ := if v10 = 1 then v7 else c
  let v15 : ℤ := if v10 = 1 then v11 else v1
  let v16 : ℤ := (v15*64 + v14/2^58) % 2^64
  let v17 : ℤ := (v14*16 + v13/2^60) % 2^64
  let v18 : ℤ := (v13*4 + v12/2^62) % 2^64
  let v19 : ℤ := v12 % 2^62
  let v20 : ℤ := v18 % 2^62
  let v21 : ℤ := v17 % 2^62
  let v22 : ℤ := v16 % 2^62
  let v23 : ℤ := v15 / 2^56
  ⟨⟨-1, limbs (-19) 0 0 0 128, limbs v19 v20 v21 v22 v23⟩, limbs 0 0 0 0 0, limbs 1 0 0 0 0⟩

def Word (a : ℤ) := 0 ≤ a ∧ a < 2^64

theorem splitLimbs {a b c d : ℤ} (ha : Word a) (hb : Word b) (hc : Word c) :
    limbs (a%R) ((b*4+a/2^62)%2^64%R) ((c*16+b/2^60)%2^64%R)
      ((d*64+c/2^58)%2^64%R) (d/2^56) = words a b c d := by
  unfold limbs words R
  unfold Word at *
  omega

def reduced (a b c d : ℤ) := words a b c (d % 2^63) % P

set_option maxHeartbeats 1500000 in
theorem entryWord {a b c d : ℤ} (ha : Word a) (hb : Word b) (hc : Word c) :
    loaded a b c d = initial (reduced a b c d) := by
  have g : (loaded a b c d).s.g = reduced a b c d := by
    let top := d % 2^63 + (c + (b + (a + 19) / 2^64) / 2^64) / 2^64
    have noWrap : top % 2^64 = top := by
      unfold Word at *
      unfold top
      apply Int.emod_eq_of_lt <;> omega
    unfold top at noWrap
    simp only [loaded, noWrap]
    split <;> rw [splitLimbs] <;> simp only [reduced,words,P,Word] at * <;> omega
  exact congrArg initial g

-- Ten uses of the contract, with the same state passed to the next call.
theorem calls {s : ℕ → Registers} {m : ℕ → Matrix} {x : ℤ}
    (start : s 0 = initial x) (n : ℕ)
    (run : ∀ i < n, Round (s i) (s (i+1)) (m i)) : Chain x n (s n) := by
  induction n with
  | zero => rw [start]; exact .start
  | succ n ih => exact .more (ih (fun i h => run i (by omega))) (run n (by omega))

-- This is the caller's signed decoding of the high limb of d.
theorem decodeD {d0 d1 d2 d3 d4 : ℤ}
    (h : ∀ v ∈ [d0,d1,d2,d3], 0 ≤ v ∧ v < R)
    (bounds : -2*P < limbs d0 d1 d2 d3 d4 ∧ limbs d0 d1 d2 d3 d4 < P) :
    limbs (d0%R) (d1%R) (d2%R) (d3%R) ((d4+256)%512-256) =
      limbs d0 d1 d2 d3 d4 := by
  simp at h
  unfold limbs at *
  unfold R at *
  unfold P at bounds
  omega

theorem recorded {a b c d w topLimb low : ℤ} {s : ℕ → Registers} {m : ℕ → Matrix}
    (ha : Word a) (hb : Word b) (hc : Word c)
    (start : s 0 = loaded a b c d)
    (run : ∀ i < 10, Round (s i) (s (i+1)) (m i))
    (range : 0 ≤ w ∧ w < P)
    (f : (s 10).s.f = low + 2^248*topLimb) (digits : 0 ≤ low ∧ low < 2^248)
    {d0 d1 d2 d3 d4 : ℤ}
    (digitD : ∀ v ∈ [d0,d1,d2,d3], 0 ≤ v ∧ v < R)
    (valueD : (s 10).d = limbs d0 d1 d2 d3 d4)
    (bounds : -2*P < (s 10).d ∧ (s 10).d < P)
    (norm : w ≡ (1 - 2*(if topLimb < 0 then 1 else 0)) *
      limbs (d0%R) (d1%R) (d2%R) (d3%R) ((d4+256)%512-256) [ZMOD P]) :
    (reduced a b c d = 0 → w = 0) ∧
    (reduced a b c d ≠ 0 → w*reduced a b c d % P = 1) := by
  rw [entryWord ha hb hc] at start
  rw [valueD] at bounds
  rw [decodeD digitD bounds, ← valueD] at norm
  have signedD : w ≡ signed topLimb (s 10).d [ZMOD P] := by
    by_cases e : topLimb < 0 <;> simpa [signed, e] using norm
  exact inverse (Int.emod_nonneg _ (by decide : P ≠ 0))
    (Int.emod_lt_of_pos _ (by decide : 0 < P)) (calls start 10 run) range f digits signedD

#print axioms recorded
end Fe64
