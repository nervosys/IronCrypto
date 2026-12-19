import Std

namespace Fe64

-- signed_unit.rs recognizes a true low bit followed by copies of the
-- same literal. In any Boolean assignment the copies have the same
-- value, even if the literal itself is negated or shared with x.
-- Model the emitted carry-in-one adder and the bitwise multiplexers.
def unitProduct {w : Nat} (sign : Bool) (x : BitVec w) : BitVec w :=
  if sign then ~~~x + 1#w else x

theorem signed_unit {w : Nat} (width : 2 ≤ w) (u x : BitVec w)
    (low : u.getLsbD 0 = true)
    (copies : ∀ i : Nat, 0 < i → i < w → u.getLsbD i = u.getLsbD 1) :
    u * x = unitProduct (u.getLsbD 1) x ∧ x * u = unitProduct (u.getLsbD 1) x := by
  rw [BitVec.mul_comm x u, and_self]
  cases s : u.getLsbD 1 with
  | false =>
    have h : u = 1#w := by
      apply BitVec.eq_of_getLsbD_eq
      intro i hi
      cases i with
      | zero => simp [low, show 0 < w from Nat.lt_of_lt_of_le (by decide) width]
      | succ n => simp [copies _ (by omega) hi, s]
    simp only [h, BitVec.one_mul, unitProduct, ite_false, Bool.false_eq_true]
  | true =>
    have h : u = -1#w := by
      rw [BitVec.neg_one_eq_allOnes]
      apply BitVec.eq_of_getLsbD_eq
      intro i hi
      rw [BitVec.getLsbD_allOnes, decide_eq_true hi]
      by_cases z : i = 0
      · exact z ▸ low
      · exact (copies i (by omega) hi).trans s
    rw [h, ← BitVec.neg_eq_neg_one_mul, BitVec.neg_eq_not_add]
    rfl

-- signed_tail in signed_unit.rs recognizes a repeated top literal `u[k..w]`
-- (at least two bits). It accumulates the low `k` partial products `lowBits k u * x`,
-- then at bits `k..w` adds `(s ? ~~~x : 0) <<< k` with carry-in `s` at bit `k`,
-- which equals `lowBits k u * x - (s ? x <<< k : 0)` modulo 2^w.
def lowBits {w : Nat} (k : Nat) (u : BitVec w) : BitVec w :=
  u &&& ~~~(BitVec.allOnes w <<< k)

def tailProduct {w : Nat} (k : Nat) (u x : BitVec w) : BitVec w :=
  lowBits k u * x + if u.getLsbD k then ((~~~x) <<< k) + (1#w <<< k) else 0#w

private theorem shiftLeft_add_distrib {w : Nat} (a b : BitVec w) (k : Nat) :
    (a + b) <<< k = (a <<< k) + (b <<< k) := by
  rw [BitVec.shiftLeft_eq_mul_twoPow, BitVec.shiftLeft_eq_mul_twoPow,
      BitVec.shiftLeft_eq_mul_twoPow, BitVec.add_mul]

theorem signed_tail {w : Nat} (k : Nat) (_hk : k < w) (u x : BitVec w)
    (copies : ∀ i : Nat, k ≤ i → i < w → u.getLsbD i = u.getLsbD k) :
    u * x = tailProduct k u x ∧ x * u = tailProduct k u x := by
  rw [BitVec.mul_comm x u, and_self]
  unfold tailProduct
  cases s : u.getLsbD k with
  | false =>
    have hu : u = lowBits k u := by
      apply BitVec.eq_of_getLsbD_eq
      intro i hi
      simp only [lowBits, BitVec.getLsbD_and, BitVec.getLsbD_not, hi,
        BitVec.getLsbD_shiftLeft, BitVec.getLsbD_allOnes]
      by_cases hlt : i < k
      · simp [hlt]
      · have hge : k ≤ i := by omega
        have hsub : i - k < w := by omega
        simp [hlt, hsub, copies i hge hi, s]
    simp only [Bool.false_eq_true, ite_false, BitVec.add_zero]
    exact congrArg (· * x) hu
  | true =>
    have hdisj : lowBits k u &&& (BitVec.allOnes w <<< k) = 0#w := by
      apply BitVec.eq_of_getLsbD_eq
      intro i hi
      simp only [lowBits, BitVec.getLsbD_and, BitVec.getLsbD_not, hi,
        BitVec.getLsbD_shiftLeft, BitVec.getLsbD_allOnes, BitVec.getLsbD_zero]
      by_cases hlt : i < k
      · simp [hlt]
      · have hsub : i - k < w := by omega
        simp [hlt, hsub]
    have hor : lowBits k u ||| (BitVec.allOnes w <<< k) = u := by
      apply BitVec.eq_of_getLsbD_eq
      intro i hi
      simp only [lowBits, BitVec.getLsbD_or, BitVec.getLsbD_and, BitVec.getLsbD_not, hi,
        BitVec.getLsbD_shiftLeft, BitVec.getLsbD_allOnes]
      by_cases hlt : i < k
      · simp [hlt]
      · have hge : k ≤ i := by omega
        have hsub : i - k < w := by omega
        simp [hlt, hsub, copies i hge hi, s]
    have hu : u = lowBits k u + (BitVec.allOnes w <<< k) := by
      rw [BitVec.add_eq_or_of_and_eq_zero _ _ hdisj, hor]
    have hneg : ((~~~x) <<< k) + (1#w <<< k) = (BitVec.allOnes w <<< k) * x := by
      rw [← shiftLeft_add_distrib, ← BitVec.neg_eq_not_add, ← BitVec.neg_one_eq_allOnes]
      rw [BitVec.shiftLeft_eq_mul_twoPow, BitVec.shiftLeft_eq_mul_twoPow]
      rw [BitVec.neg_eq_neg_one_mul]
      rw [BitVec.mul_assoc, BitVec.mul_comm x (BitVec.twoPow w k), ← BitVec.mul_assoc]
    simp only [ite_true]
    calc
      u * x = (lowBits k u + (BitVec.allOnes w <<< k)) * x := congrArg (· * x) hu
      _ = lowBits k u * x + (BitVec.allOnes w <<< k) * x := BitVec.add_mul ..
      _ = lowBits k u * x + (((~~~x) <<< k) + (1#w <<< k)) := by rw [hneg]

#print axioms signed_unit
#print axioms signed_tail
end Fe64
