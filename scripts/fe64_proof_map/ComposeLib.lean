/-
  Core integer lemmas shared by the Lean 4 composition proofs for IronProof's
  fe64 staged targets (`normalize`, `normalize_range`, and `round`).

  Uses only Lean 4 core (`Int`, `omega`) — zero custom axioms, zero Mathlib
  dependencies required here.
-/

namespace Fe64.Compose

/-- Sanity check: Lean 4 `Int` division and modulo are Euclidean/floor for positive divisors,
    matching SMT-LIB `QF_NIA` `div`/`mod` and IronProof's `spec::eval_concrete`. -/
theorem ediv_neg_one : (-1 : Int) / 2 = -1 := by decide
theorem emod_neg_one : (-1 : Int) % 2 = 1 := by decide

/-- Two's-complement signed decoding of a 64-bit unsigned integer. -/
theorem signed64_of_mod {x a : Int}
    (hx0 : (0 : Int) ≤ x) (hx1 : x < (18446744073709551616 : Int))
    (hmod : x = a % (18446744073709551616 : Int))
    (ha0 : (-9223372036854775808 : Int) ≤ a) (ha1 : a < (9223372036854775808 : Int)) :
    x - x / (9223372036854775808 : Int) * (18446744073709551616 : Int) = a := by
  omega

/-- Biased signed decoding `((x + 2^63) % 2^64) - 2^63` equals `x - (x / 2^63) * 2^64`
    for any 64-bit unsigned `x`. -/
theorem biased64_eq_signed64 {x : Int}
    (hx0 : (0 : Int) ≤ x) (hx1 : x < (18446744073709551616 : Int)) :
    (x + (9223372036854775808 : Int)) % (18446744073709551616 : Int) - (9223372036854775808 : Int) =
    x - x / (9223372036854775808 : Int) * (18446744073709551616 : Int) := by
  omega

/-- Biased signed decoding recovers any in-range `a` after reducing modulo `2^64`. -/
theorem biased64_of_mod {a : Int}
    (ha0 : (-9223372036854775808 : Int) ≤ a) (ha1 : a < (9223372036854775808 : Int)) :
    (a % (18446744073709551616 : Int) + (9223372036854775808 : Int)) %
      (18446744073709551616 : Int) - (9223372036854775808 : Int) = a := by
  omega

/-- Biased 128-bit signed decoding recovers any in-range `a` directly. -/
theorem biased128_eq_self {a : Int}
    (ha0 : (-170141183460469231731687303715884105728 : Int) ≤ a)
    (ha1 : a < (170141183460469231731687303715884105728 : Int)) :
    (a + (170141183460469231731687303715884105728 : Int)) %
      (340282366920938463463374607431768211456 : Int) -
      (170141183460469231731687303715884105728 : Int) = a := by
  omega

/-- Biased 128-bit signed decoding recovers any in-range `a` after reducing modulo `2^128`. -/
theorem biased128_of_mod {a : Int}
    (ha0 : (-170141183460469231731687303715884105728 : Int) ≤ a)
    (ha1 : a < (170141183460469231731687303715884105728 : Int)) :
    (a % (340282366920938463463374607431768211456 : Int) +
      (170141183460469231731687303715884105728 : Int)) %
      (340282366920938463463374607431768211456 : Int) -
      (170141183460469231731687303715884105728 : Int) = a := by
  omega

/-- Reducing modulo `2^64` then modulo `2^62` is identical to reducing modulo `2^62`. -/
theorem mod64_mod62 (a : Int) :
    (a % (18446744073709551616 : Int)) % (4611686018427387904 : Int) =
    a % (4611686018427387904 : Int) := by
  omega

/-- Reducing modulo `2^128` then modulo `2^62` is identical to reducing modulo `2^62`. -/
theorem mod128_mod62 (a : Int) :
    (a % (340282366920938463463374607431768211456 : Int)) % (4611686018427387904 : Int) =
    a % (4611686018427387904 : Int) := by
  omega

/-- Replacing `2^64 - 19` with `-19` preserves residues modulo `2^64`. -/
theorem add_neg19_mod64 (x s : Int) :
    (x + s * (18446744073709551597 : Int)) % (18446744073709551616 : Int) =
    (x - (19 : Int) * s) % (18446744073709551616 : Int) := by
  have h : x + s * (18446744073709551597 : Int) =
      (x - (19 : Int) * s) + (18446744073709551616 : Int) * s := by omega
  rw [h, Int.add_mul_emod_self_left]

/-- Adding a multiple of `2^64` does not change a residue modulo `2^64`. -/
theorem signed64_add_mod64 (x c : Int) :
    (x + c) % (18446744073709551616 : Int) =
    ((x - x / (9223372036854775808 : Int) * (18446744073709551616 : Int)) + c) %
      (18446744073709551616 : Int) := by
  have h : x + c = ((x - x / (9223372036854775808 : Int) * (18446744073709551616 : Int)) + c) +
      (18446744073709551616 : Int) * (x / (9223372036854775808 : Int)) := by omega
  rw [h, Int.add_mul_emod_self_left]

/-- Five-limb 62-bit carry chain preserves the radix-`2^62` integer value. -/
theorem carry5_value (t0 t1 t2 t3 t4 : Int) :
    let c0 := t0 / (4611686018427387904 : Int)
    let u0 := t0 % (4611686018427387904 : Int)
    let s1 := t1 + c0
    let c1 := s1 / (4611686018427387904 : Int)
    let u1 := s1 % (4611686018427387904 : Int)
    let s2 := t2 + c1
    let c2 := s2 / (4611686018427387904 : Int)
    let u2 := s2 % (4611686018427387904 : Int)
    let s3 := t3 + c2
    let c3 := s3 / (4611686018427387904 : Int)
    let u3 := s3 % (4611686018427387904 : Int)
    let u4 := t4 + c3
    u0 + (4611686018427387904 : Int) * u1 +
      (21267647932558653966460912964485513216 : Int) * u2 +
      (98079714615416886934934209737619787751599303819750539264 : Int) * u3 +
      (452312848583266388373324160190187140051835877600158453279131187530910662656 : Int) * u4 =
    t0 + (4611686018427387904 : Int) * t1 +
      (21267647932558653966460912964485513216 : Int) * t2 +
      (98079714615416886934934209737619787751599303819750539264 : Int) * t3 +
      (452312848583266388373324160190187140051835877600158453279131187530910662656 : Int) * t4 := by
  omega

/-- Repacking 5 radix-`2^62` limbs (`0 ≤ w0..w3 < 2^62`, `0 ≤ w4 < 256`) into four
    64-bit words preserves the integer value. -/
theorem repack_4x64 (w0 w1 w2 w3 w4 : Int)
    (h4a : 0 ≤ w4) (h4b : w4 < (256 : Int)) :
    let o0 := (w1 * (4611686018427387904 : Int)) % (18446744073709551616 : Int) + w0
    let o1 := (w2 * (1152921504606846976 : Int)) % (18446744073709551616 : Int) + w1 / (4 : Int)
    let o2 := (w3 * (288230376151711744 : Int)) % (18446744073709551616 : Int) + w2 / (16 : Int)
    let o3 := (w4 * (72057594037927936 : Int)) % (18446744073709551616 : Int) + w3 / (64 : Int)
    o0 + (18446744073709551616 : Int) * o1 +
      (340282366920938463463374607431768211456 : Int) * o2 +
      (6277101735386680763835789423207666416102355444464034512896 : Int) * o3 =
    w0 + (4611686018427387904 : Int) * w1 +
      (21267647932558653966460912964485513216 : Int) * w2 +
      (98079714615416886934934209737619787751599303819750539264 : Int) * w3 +
      (452312848583266388373324160190187140051835877600158453279131187530910662656 : Int) * w4 := by
  have hm1 : (w1 * (4611686018427387904 : Int)) % (18446744073709551616 : Int) = (w1 % 4) * (4611686018427387904 : Int) := by omega
  have hm2 : (w2 * (1152921504606846976 : Int)) % (18446744073709551616 : Int) = (w2 % 16) * (1152921504606846976 : Int) := by omega
  have hm3 : (w3 * (288230376151711744 : Int)) % (18446744073709551616 : Int) = (w3 % 64) * (288230376151711744 : Int) := by omega
  have hm4 : (w4 * (72057594037927936 : Int)) % (18446744073709551616 : Int) = w4 * (72057594037927936 : Int) := by omega
  omega

/-- Packed divstep invariant for `f'`: preserved across every packed step in all 3 batches. -/
theorem step_inv_f {loF midF hiF loG midG hiG loF' midF' hiF' F G s : Int}
    (hf : (1048576 : Int) * loF + midF * F + hiF * G = 0)
    (hg : (1048576 : Int) * loG + midG * F + hiG * G = 0)
    (hlo : loF' = loF + s * (loG - loF))
    (hmid : midF' = midF + s * (midG - midF))
    (hhi : hiF' = hiF + s * (hiG - hiF)) :
    (1048576 : Int) * loF' + midF' * F + hiF' * G = 0 := by
  rw [hlo, hmid, hhi]
  have h : (1048576 : Int) * (loF + s * (loG - loF)) +
      (midF + s * (midG - midF)) * F + (hiF + s * (hiG - hiF)) * G =
      ((1048576 : Int) * loF + midF * F + hiF * G) +
      s * (((1048576 : Int) * loG + midG * F + hiG * G) -
           ((1048576 : Int) * loF + midF * F + hiF * G)) := by
    simp only [Int.mul_add, Int.add_mul, Int.mul_sub, Int.sub_mul, Int.mul_assoc]
    have h5 : (1048576 : Int) * (s * loG) = s * ((1048576 : Int) * loG) := by
      rw [← Int.mul_assoc, Int.mul_comm 1048576 s, Int.mul_assoc]
    have h6 : (1048576 : Int) * (s * loF) = s * ((1048576 : Int) * loF) := by
      rw [← Int.mul_assoc, Int.mul_comm 1048576 s, Int.mul_assoc]
    omega
  rw [h, hf, hg]; simp

/-- Packed divstep invariant for `g'`: preserved across every packed step in all 3 batches. -/
theorem step_inv_g {loF midF hiF loG midG hiG loG' midG' hiG' F G c s : Int}
    (hf : (1048576 : Int) * loF + midF * F + hiF * G = 0)
    (hg : (1048576 : Int) * loG + midG * F + hiG * G = 0)
    (hlo : (2 : Int) * loG' = loG + c * loF - (2 : Int) * s * loF)
    (hmid : (2 : Int) * midG' = midG + c * midF - (2 : Int) * s * midF)
    (hhi : (2 : Int) * hiG' = hiG + c * hiF - (2 : Int) * s * hiF) :
    (1048576 : Int) * loG' + midG' * F + hiG' * G = 0 := by
  have h2 : (2 : Int) * ((1048576 : Int) * loG' + midG' * F + hiG' * G) = 0 := by
    have hmul : (2 : Int) * ((1048576 : Int) * loG' + midG' * F + hiG' * G) =
        (1048576 : Int) * ((2 : Int) * loG') + ((2 : Int) * midG') * F + ((2 : Int) * hiG') * G := by
      simp only [Int.mul_add, Int.mul_assoc]
      have : (2 : Int) * ((1048576 : Int) * loG') = (1048576 : Int) * ((2 : Int) * loG') := by
        rw [← Int.mul_assoc, Int.mul_comm 2 1048576, Int.mul_assoc]
      omega
    rw [hmul, hlo, hmid, hhi]
    have hlin : (1048576 : Int) * (loG + c * loF - 2 * s * loF) +
        (midG + c * midF - 2 * s * midF) * F + (hiG + c * hiF - 2 * s * hiF) * G =
        ((1048576 : Int) * loG + midG * F + hiG * G) +
        c * ((1048576 : Int) * loF + midF * F + hiF * G) -
        (2 * s) * ((1048576 : Int) * loF + midF * F + hiF * G) := by
      simp only [Int.mul_add, Int.add_mul, Int.mul_sub, Int.sub_mul, Int.mul_assoc]
      have a1 : (1048576 : Int) * (c * loF) = c * ((1048576 : Int) * loF) := by
        rw [← Int.mul_assoc, Int.mul_comm 1048576 c, Int.mul_assoc]
      have a2 : (1048576 : Int) * (2 * (s * loF)) = 2 * (s * ((1048576 : Int) * loF)) := by
        rw [← Int.mul_assoc, Int.mul_comm 1048576 2, Int.mul_assoc, ← Int.mul_assoc 1048576 s,
            Int.mul_comm 1048576 s, Int.mul_assoc]
      omega
    rw [hlin, hf, hg]; simp
  omega

/-- Entry packed-word bounds for `F0p = bits(f0, 20) + 2^64 - 2^41`. -/
theorem entry_f0p_facts {f0 F0p : Int}
    (hf0_odd : f0 % 2 = 1)
    (hF0p_b : 0 ≤ F0p ∧ F0p < 18446744073709551616)
    (hF0p_eq : F0p = f0 % 1048576 + 18446744073709551616 - 2199023255552) :
    0 ≤ F0p - F0p / 9223372036854775808 * 18446744073709551616 + 2199023255552 ∧
    F0p - F0p / 9223372036854775808 * 18446744073709551616 + 2199023255552 < 1048576 ∧
    F0p % 2 = 1 := by
  omega

/-- Entry packed-word bounds for `G0p = bits(g0, 20) + 2^64 - 2^62`. -/
theorem entry_g0p_facts {g0 G0p : Int}
    (hG0p_b : 0 ≤ G0p ∧ G0p < 18446744073709551616)
    (hG0p_eq : G0p = g0 % 1048576 + 18446744073709551616 - 4611686018427387904) :
    0 ≤ G0p - G0p / 9223372036854775808 * 18446744073709551616 + 4611686018427387904 ∧
    G0p - G0p / 9223372036854775808 * 18446744073709551616 + 4611686018427387904 < 1048576 := by
  omega

/-- Parity preservation across a glue boundary (`b1step1` `F1p % 2 = 1` and `b2step1` `F2p % 2 = 1`). -/
theorem glue_fp_odd {U V f g Fp lo mid hi b : Int}
    (hb_odd : b % 2 = 1)
    (hlo : lo = ((b - b / 9223372036854775808 * 18446744073709551616) + 1048576) % 2097152 - 1048576)
    (hmid_even : mid % 2 = 0)
    (hhi_even : hi % 2 = 0)
    (hU : U = -mid) (hV : V = -hi)
    (hinv : 1048576 * lo + mid * (f % 1048576) + hi * (g % 1048576) = 0)
    (hf21 : f % 2097152 = f % 1048576 + 1048576 * ((f / 1048576) % 2))
    (hg21 : g % 2097152 = g % 1048576 + 1048576 * ((g / 1048576) % 2))
    (hFp : Fp % 2 = ((U * (f % 2097152) + V * (g % 2097152)) / 1048576) % 2) :
    Fp % 2 = 1 := by
  have hlo_odd : lo % 2 = 1 := by omega
  have hsum : U * (f % 2097152) + V * (g % 2097152) =
      1048576 * (lo + U * ((f / 1048576) % 2) + V * ((g / 1048576) % 2)) := by
    rw [hf21, hg21, hU, hV]
    have hmul1 : (-mid) * (f % 1048576 + 1048576 * (f / 1048576 % 2)) =
        -(mid * (f % 1048576)) + 1048576 * ((-mid) * (f / 1048576 % 2)) := by
      rw [Int.mul_add, Int.neg_mul, ← Int.mul_assoc, Int.mul_comm (-mid) 1048576, Int.mul_assoc]
    have hmul2 : (-hi) * (g % 1048576 + 1048576 * (g / 1048576 % 2)) =
        -(hi * (g % 1048576)) + 1048576 * ((-hi) * (g / 1048576 % 2)) := by
      rw [Int.mul_add, Int.neg_mul, ← Int.mul_assoc, Int.mul_comm (-hi) 1048576, Int.mul_assoc]
    rw [hmul1, hmul2]
    omega
  rw [hFp, hsum]
  have hdiv : (1048576 * (lo + U * (f / 1048576 % 2) + V * (g / 1048576 % 2))) / 1048576 =
      lo + U * (f / 1048576 % 2) + V * (g / 1048576 % 2) := by omega
  rw [hdiv]
  have hU_ev : U = 2 * (U / 2) := by omega
  have hV_ev : V = 2 * (V / 2) := by omega
  have hU_m : (U * (f / 1048576 % 2)) % 2 = 0 := by
    rw [hU_ev, Int.mul_assoc]; omega
  have hV_m : (V * (g / 1048576 % 2)) % 2 = 0 := by
    rw [hV_ev, Int.mul_assoc]; omega
  omega

/-- `F1p % 2 = FL1 % 2` from `F1p = FL1 % 2^20 + 2^64 - 2^41`. -/
theorem mod2_of_pack_f1p {Fp FL : Int}
    (h : Fp = FL % 1048576 + 18446744073709551616 - 2199023255552) :
    Fp % 2 = FL % 2 := by
  omega

/-- L1 diamond bound: `|a| + |b| ≤ K` expressed as the four linear inequalities. -/
def Diamond (K a b : Int) : Prop :=
  a + b ≤ K ∧ a - b ≤ K ∧ b - a ≤ K ∧ -K ≤ a + b

private theorem mul_le_natAbs_mul {a x B : Int} (hx0 : -B ≤ x) (hx1 : x ≤ B) :
    a * x ≤ (a.natAbs : Int) * B := by
  by_cases ha : 0 ≤ a
  · have h1 : (a.natAbs : Int) = a := by omega
    rw [h1]; exact Int.mul_le_mul_of_nonneg_left hx1 ha
  · have h1 : (a.natAbs : Int) = -a := by omega
    rw [h1]
    have h2 : (-a) * (-x) ≤ (-a) * B := Int.mul_le_mul_of_nonneg_left (by omega) (by omega)
    rw [Int.neg_mul_neg] at h2
    exact h2

/-- Dot product bound under `Diamond K u v` and `|x|, |y| ≤ M`. -/
theorem dot_bound {K M u v x y : Int} (hM : 0 ≤ M)
    (huv : Diamond K u v) (hx0 : -M ≤ x) (hx1 : x ≤ M) (hy0 : -M ≤ y) (hy1 : y ≤ M) :
    -(K * M) ≤ u * x + v * y ∧ u * x + v * y ≤ K * M := by
  unfold Diamond at huv
  have hstep : ∀ p q : Int, -M ≤ p → p ≤ M → -M ≤ q → q ≤ M → u * p + v * q ≤ K * M := by
    intro p q hp0 hp1 hq0 hq1
    have hup := mul_le_natAbs_mul (a := u) hp0 hp1
    have hvq := mul_le_natAbs_mul (a := v) hq0 hq1
    have hsum : (u.natAbs : Int) * M + (v.natAbs : Int) * M ≤ K * M := by
      rw [← Int.add_mul]
      exact Int.mul_le_mul_of_nonneg_right (by omega) hM
    omega
  refine ⟨?_, hstep x y hx0 hx1 hy0 hy1⟩
  have hneg := hstep (-x) (-y) (by omega) (by omega) (by omega) (by omega)
  rw [Int.mul_neg, Int.mul_neg] at hneg
  omega

/-- Strict dot product bound under `Diamond K u v` (`K > 0`) and `|x|, |y| < M`. -/
theorem dot_bound_strict {K M u v x y : Int} (hK : 0 < K) (hM : 0 < M)
    (huv : Diamond K u v) (hx0 : -M < x) (hx1 : x < M) (hy0 : -M < y) (hy1 : y < M) :
    -(K * M) < u * x + v * y ∧ u * x + v * y < K * M := by
  have h := dot_bound (K := K) (M := M - 1) (x := x) (y := y)
    (by omega) huv (by omega) (by omega) (by omega) (by omega)
  have hKM : K * (M - 1) = K * M - K := by rw [Int.mul_sub, Int.mul_one]
  omega

/-- Matrix product preserves L1 diamond bounds: `|M1|_1 ≤ A`, `|M2|_1 ≤ B` => `|M1*M2|_1 ≤ A*B`. -/
theorem diamond_mul {A B a b c d e f : Int} (hB : 0 ≤ B)
    (hab : Diamond A a b) (hcd : Diamond B c d) (hef : Diamond B e f) :
    Diamond (A * B) (a * c + b * e) (a * d + b * f) := by
  unfold Diamond at hcd hef ⊢
  refine ⟨?_, ?_, ?_, ?_⟩
  · have h := (dot_bound hB hab (x := c + d) (y := e + f) (by omega) (by omega) (by omega) (by omega)).2
    simp only [Int.mul_add] at h; omega
  · have h := (dot_bound hB hab (x := c - d) (y := e - f) (by omega) (by omega) (by omega) (by omega)).2
    simp only [Int.mul_sub] at h; omega
  · have h := (dot_bound hB hab (x := d - c) (y := f - e) (by omega) (by omega) (by omega) (by omega)).2
    simp only [Int.mul_sub] at h; omega
  · have h := (dot_bound hB hab (x := c + d) (y := e + f) (by omega) (by omega) (by omega) (by omega)).1
    simp only [Int.mul_add] at h; omega

/-- Helper: `((2^20 * X) % 2^64) / 2^20 % 2^40 = X % 2^40`. -/
theorem bits_shr20_40 (X : Int) :
    (((1048576 : Int) * X) % (18446744073709551616 : Int) / (1048576 : Int)) % (1099511627776 : Int) =
    X % (1099511627776 : Int) := by
  omega

/-- Helper: `((2^20 * Y + 2^40 * Z) % 2^64) / 2^20 % 2^20 = Y % 2^20`. -/
theorem bits_shr20_20 (Y Z : Int) :
    (((1048576 : Int) * Y + (1099511627776 : Int) * Z) % (18446744073709551616 : Int) / (1048576 : Int)) %
      (1048576 : Int) =
    Y % (1048576 : Int) := by
  omega

/-- Unsigned vs signed 64-bit product sum agrees modulo `2^64`. -/
theorem mod64_signed_lin (u v x y : Int) :
    (u * x + v * y) % (18446744073709551616 : Int) =
    ((u - u / 9223372036854775808 * 18446744073709551616) * x +
     (v - v / 9223372036854775808 * 18446744073709551616) * y) % (18446744073709551616 : Int) := by
  have h : u * x + v * y =
      ((u - u / 9223372036854775808 * 18446744073709551616) * x +
       (v - v / 9223372036854775808 * 18446744073709551616) * y) +
      18446744073709551616 * ((u / 9223372036854775808) * x + (v / 9223372036854775808) * y) := by
    simp only [Int.sub_mul, Int.mul_add, Int.mul_assoc]
    have h1 : u / 9223372036854775808 * (18446744073709551616 * x) =
        18446744073709551616 * (u / 9223372036854775808 * x) := by
      rw [← Int.mul_assoc, Int.mul_comm (u / 9223372036854775808) 18446744073709551616, Int.mul_assoc]
    have h2 : v / 9223372036854775808 * (18446744073709551616 * y) =
        18446744073709551616 * (v / 9223372036854775808 * y) := by
      rw [← Int.mul_assoc, Int.mul_comm (v / 9223372036854775808) 18446744073709551616, Int.mul_assoc]
    omega
  rw [h, Int.add_mul_emod_self_left]

/-- Unsigned vs signed 64-bit product difference agrees modulo `2^64`. -/
theorem mod64_signed_sub (u v x y : Int) :
    (u * x - v * y) % (18446744073709551616 : Int) =
    ((u - u / 9223372036854775808 * 18446744073709551616) * x -
     (v - v / 9223372036854775808 * 18446744073709551616) * y) % (18446744073709551616 : Int) := by
  have h : u * x - v * y =
      ((u - u / 9223372036854775808 * 18446744073709551616) * x -
       (v - v / 9223372036854775808 * 18446744073709551616) * y) +
      18446744073709551616 * ((u / 9223372036854775808) * x - (v / 9223372036854775808) * y) := by
    simp only [Int.sub_mul, Int.mul_sub, Int.mul_assoc]
    have h1 : u / 9223372036854775808 * (18446744073709551616 * x) =
        18446744073709551616 * (u / 9223372036854775808 * x) := by
      rw [← Int.mul_assoc, Int.mul_comm (u / 9223372036854775808) 18446744073709551616, Int.mul_assoc]
    have h2 : v / 9223372036854775808 * (18446744073709551616 * y) =
        18446744073709551616 * (v / 9223372036854775808 * y) := by
      rw [← Int.mul_assoc, Int.mul_comm (v / 9223372036854775808) 18446744073709551616, Int.mul_assoc]
    omega
  rw [h, Int.add_mul_emod_self_left]

/-- Replacing unsigned 128-bit `p` by signed `p - (p / 2^127) * 2^128` preserves `mod 2^128` and `mod 2^62`. -/
theorem mod128_eq_of_signed128 {p a : Int}
    (hp : 0 ≤ p ∧ p < 340282366920938463463374607431768211456)
    (heq : p - p / 170141183460469231731687303715884105728 * 340282366920938463463374607431768211456 = a) :
    p = a % 340282366920938463463374607431768211456 := by
  omega

theorem biased128_add_signed128 (c p q : Int) :
    ((c + p + q) + 170141183460469231731687303715884105728) % 340282366920938463463374607431768211456 -
      170141183460469231731687303715884105728 =
    ((c + (p - p / 170141183460469231731687303715884105728 * 340282366920938463463374607431768211456) +
         (q - q / 170141183460469231731687303715884105728 * 340282366920938463463374607431768211456)) +
      170141183460469231731687303715884105728) % 340282366920938463463374607431768211456 -
      170141183460469231731687303715884105728 := by
  omega

theorem mod62_add_signed128 (c p q : Int) :
    (c + p + q) % 4611686018427387904 =
    (c + (p - p / 170141183460469231731687303715884105728 * 340282366920938463463374607431768211456) +
         (q - q / 170141183460469231731687303715884105728 * 340282366920938463463374607431768211456)) %
      4611686018427387904 := by
  omega

/-- Cancellation identity for `MD` / `ME`: `19 * 4126245384908715493 ≡ -1 (mod 2^62)`. -/
theorem cancel_mod62 {cd k md : Int}
    (hmd_mod : md % 4611686018427387904 =
      (k % 18446744073709551616 -
        (4126245384908715493 * (cd % 18446744073709551616) +
         k % 18446744073709551616) % 4611686018427387904) % 4611686018427387904) :
    (cd + (-19 : Int) * md) % 4611686018427387904 = 0 := by
  have hinv : (19 : Int) * (4126245384908715493 : Int) =
      (17 : Int) * (4611686018427387904 : Int) - 1 := by decide
  have hmd_c : (md + (4126245384908715493 : Int) * cd) % (4611686018427387904 : Int) = 0 := by
    have h1 : ((4126245384908715493 : Int) * (cd % 18446744073709551616)) % 4611686018427387904 =
        ((4126245384908715493 : Int) * cd) % 4611686018427387904 := by
      have hcd : cd = cd % 18446744073709551616 + 18446744073709551616 * (cd / 18446744073709551616) := by omega
      have hmul : (4126245384908715493 : Int) * cd =
          (4126245384908715493 : Int) * (cd % 18446744073709551616) +
          (4611686018427387904 : Int) * ((4 : Int) * 4126245384908715493 * (cd / 18446744073709551616)) := by
        omega
      rw [hmul, Int.add_mul_emod_self_left]
    omega
  have hq : md + (4126245384908715493 : Int) * cd =
      (4611686018427387904 : Int) * ((md + (4126245384908715493 : Int) * cd) / 4611686018427387904) := by
    omega
  have hmul : cd + (-19 : Int) * md =
      (4611686018427387904 : Int) *
        (17 * cd - 19 * ((md + (4126245384908715493 : Int) * cd) / 4611686018427387904)) := by
    omega
  rw [hmul, Int.mul_emod_right]

end Fe64.Compose
