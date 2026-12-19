/-
  Lean 4 kernel proofs of IronProof's integer composition obligations for:
    - ironcrypto.ic-ec.fe64.inv.normalize       (15 composition postconditions)
    - ironcrypto.ic-ec.fe64.inv.normalize_range (42 composition postconditions)

  The exact target statements live in NormalizeSpec.lean, which compose_spec.py
  checks byte-for-byte against the pinned IronProof 6d4ccc2 target JSONs.
-/
import ComposeLib
import NormalizeSpec

namespace Fe64

open Fe64.Spec
open Fe64.Compose

private theorem subst_carry1 (hs : NormStagePosts s) :
    NormalizeGoals s := by
  have hg5 := hs.carry1_0; rw [hs.negate_0] at hg5
  have hg6 := hs.carry1_1; rw [hs.negate_0, hs.negate_1] at hg6
  have hg7 := hs.carry1_2; rw [hs.negate_0, hs.negate_1, hs.negate_2] at hg7
  have hg8 := hs.carry1_3; rw [hs.negate_0, hs.negate_1, hs.negate_2, hs.negate_3] at hg8
  have hg9 := hs.carry1_4; rw [hs.negate_0, hs.negate_1, hs.negate_2, hs.negate_3, hs.negate_4] at hg9
  have hg10 := hs.carry2_0; rw [hg5, hg6, hg9] at hg10
  have hg11 := hs.carry2_1; rw [hg5, hg6, hg7, hg9] at hg11
  have hg12 := hs.carry2_2; rw [hg5, hg6, hg7, hg8, hg9] at hg12
  have hg13 := hs.carry2_3; rw [hg5, hg6, hg7, hg8, hg9] at hg13
  have hg14 := hs.carry2_4; rw [hg5, hg6, hg7, hg8, hg9] at hg14
  exact
    { g_0 := hs.negate_0, g_1 := hs.negate_1, g_2 := hs.negate_2, g_3 := hs.negate_3, g_4 := hs.negate_4
      g_5 := hg5, g_6 := hg6, g_7 := hg7, g_8 := hg8, g_9 := hg9
      g_10 := hg10, g_11 := hg11, g_12 := hg12, g_13 := hg13, g_14 := hg14 }

theorem normalize_composition (s : NormVars)
    (_hb : NormBounds s) (_hp : NormalizePre s) (hs : NormStagePosts s) :
    NormalizeGoals s :=
  subst_carry1 hs

private theorem d4_range_and_shift {d0 d1 d2 d3 d4 : Int}
    (h0 : 0 ≤ d0 ∧ d0 < 4611686018427387904)
    (h1 : 0 ≤ d1 ∧ d1 < 4611686018427387904)
    (h2 : 0 ≤ d2 ∧ d2 < 4611686018427387904)
    (h3 : 0 ≤ d3 ∧ d3 < 4611686018427387904)
    (h4 : 0 ≤ d4 ∧ d4 < 18446744073709551616)
    (hlo : (-2 : Int) * ((57896044618658097711785492504343953926634992332820282019728792003956564819968 : Int) - 19) <
      d0 + 4611686018427387904 * d1 + 21267647932558653966460912964485513216 * d2 +
      98079714615416886934934209737619787751599303819750539264 * d3 +
      452312848583266388373324160190187140051835877600158453279131187530910662656 *
        (d4 - d4 / 9223372036854775808 * 18446744073709551616))
    (hhi : d0 + 4611686018427387904 * d1 + 21267647932558653966460912964485513216 * d2 +
      98079714615416886934934209737619787751599303819750539264 * d3 +
      452312848583266388373324160190187140051835877600158453279131187530910662656 *
        (d4 - d4 / 9223372036854775808 * 18446744073709551616) <
      (57896044618658097711785492504343953926634992332820282019728792003956564819968 : Int) - 19) :
    let sd4 := d4 - d4 / 9223372036854775808 * 18446744073709551616
    let D := d0 + 4611686018427387904 * d1 + 21267647932558653966460912964485513216 * d2 +
      98079714615416886934934209737619787751599303819750539264 * d3 +
      452312848583266388373324160190187140051835877600158453279131187530910662656 * sd4
    let P := (57896044618658097711785492504343953926634992332820282019728792003956564819968 : Int) - 19
    (-256 : Int) ≤ sd4 ∧ sd4 ≤ 127 ∧ -P < D + (d4 / 9223372036854775808) * P ∧
      D + (d4 / 9223372036854775808) * P < P := by
  omega

private theorem neg_limb0 {d0 d4 f4 t0 : Int}
    (hd0 : 0 ≤ d0 ∧ d0 < 4611686018427387904)
    (hd4 : 0 ≤ d4 ∧ d4 < 18446744073709551616)
    (hf4 : 0 ≤ f4 ∧ f4 < 18446744073709551616)
    (_ht0 : 0 ≤ t0 ∧ t0 < 18446744073709551616)
    (heq : t0 = ((d0 + (d4 / 9223372036854775808) * 18446744073709551597) *
      (1 - 2 * (f4 / 9223372036854775808))) % 18446744073709551616) :
    t0 - t0 / 9223372036854775808 * 18446744073709551616 =
      (1 - 2 * (f4 / 9223372036854775808)) * (d0 - 19 * (d4 / 9223372036854775808)) ∧
    -4611686018427387923 ≤ t0 - t0 / 9223372036854775808 * 18446744073709551616 ∧
    t0 - t0 / 9223372036854775808 * 18446744073709551616 ≤ 4611686018427387923 := by
  have hd : d4 / 9223372036854775808 = 0 ∨ d4 / 9223372036854775808 = 1 := by omega
  have hf : f4 / 9223372036854775808 = 0 ∨ f4 / 9223372036854775808 = 1 := by omega
  rcases hd with hd | hd <;> rcases hf with hf | hf <;> simp only [hd, hf] at heq ⊢ <;> omega

private theorem neg_limb_mid {di f4 ti : Int}
    (hdi : 0 ≤ di ∧ di < 4611686018427387904)
    (hf4 : 0 ≤ f4 ∧ f4 < 18446744073709551616)
    (_hti : 0 ≤ ti ∧ ti < 18446744073709551616)
    (heq : ti = (di * (1 - 2 * (f4 / 9223372036854775808))) % 18446744073709551616) :
    ti - ti / 9223372036854775808 * 18446744073709551616 =
      (1 - 2 * (f4 / 9223372036854775808)) * di ∧
    -4611686018427387904 ≤ ti - ti / 9223372036854775808 * 18446744073709551616 ∧
    ti - ti / 9223372036854775808 * 18446744073709551616 ≤ 4611686018427387904 := by
  have hf : f4 / 9223372036854775808 = 0 ∨ f4 / 9223372036854775808 = 1 := by omega
  rcases hf with hf | hf <;> simp only [hf] at heq ⊢ <;> omega

private theorem neg_limb4 {d4 f4 t4 : Int}
    (_hd4 : 0 ≤ d4 ∧ d4 < 18446744073709551616)
    (hf4 : 0 ≤ f4 ∧ f4 < 18446744073709551616)
    (_ht4 : 0 ≤ t4 ∧ t4 < 18446744073709551616)
    (hr0 : -256 ≤ d4 - d4 / 9223372036854775808 * 18446744073709551616)
    (hr1 : d4 - d4 / 9223372036854775808 * 18446744073709551616 ≤ 127)
    (heq : t4 = ((d4 + (d4 / 9223372036854775808) * 128) *
      (1 - 2 * (f4 / 9223372036854775808))) % 18446744073709551616) :
    t4 - t4 / 9223372036854775808 * 18446744073709551616 =
      (1 - 2 * (f4 / 9223372036854775808)) *
        ((d4 - d4 / 9223372036854775808 * 18446744073709551616) + 128 * (d4 / 9223372036854775808)) ∧
    -128 ≤ t4 - t4 / 9223372036854775808 * 18446744073709551616 ∧
    t4 - t4 / 9223372036854775808 * 18446744073709551616 ≤ 128 := by
  have hd : d4 / 9223372036854775808 = 0 ∨ d4 / 9223372036854775808 = 1 := by omega
  have hf : f4 / 9223372036854775808 = 0 ∨ f4 / 9223372036854775808 = 1 := by omega
  rcases hd with hd | hd <;> rcases hf with hf | hf <;> simp only [hd, hf] at heq hr0 hr1 ⊢ <;> omega

private theorem t_val_and_bounds {d0 d1 d2 d3 sd4 sa f4 : Int}
    (hsa : sa = 0 ∨ sa = 1) (hf4 : 0 ≤ f4 ∧ f4 < 18446744073709551616)
    (hlo : -((57896044618658097711785492504343953926634992332820282019728792003956564819968 : Int) - 19) <
      d0 + 4611686018427387904 * d1 + 21267647932558653966460912964485513216 * d2 +
      98079714615416886934934209737619787751599303819750539264 * d3 +
      452312848583266388373324160190187140051835877600158453279131187530910662656 * sd4 +
      sa * ((57896044618658097711785492504343953926634992332820282019728792003956564819968 : Int) - 19))
    (hhi : d0 + 4611686018427387904 * d1 + 21267647932558653966460912964485513216 * d2 +
      98079714615416886934934209737619787751599303819750539264 * d3 +
      452312848583266388373324160190187140051835877600158453279131187530910662656 * sd4 +
      sa * ((57896044618658097711785492504343953926634992332820282019728792003956564819968 : Int) - 19) <
      (57896044618658097711785492504343953926634992332820282019728792003956564819968 : Int) - 19) :
    let k := 1 - 2 * (f4 / 9223372036854775808)
    let P := (57896044618658097711785492504343953926634992332820282019728792003956564819968 : Int) - 19
    let T := k * (d0 - 19 * sa) + 4611686018427387904 * (k * d1) +
      21267647932558653966460912964485513216 * (k * d2) +
      98079714615416886934934209737619787751599303819750539264 * (k * d3) +
      452312848583266388373324160190187140051835877600158453279131187530910662656 * (k * (sd4 + 128 * sa))
    let Dp := d0 + 4611686018427387904 * d1 + 21267647932558653966460912964485513216 * d2 +
      98079714615416886934934209737619787751599303819750539264 * d3 +
      452312848583266388373324160190187140051835877600158453279131187530910662656 * sd4 + sa * P
    T = k * Dp ∧ -P < T ∧ T < P := by
  have hf : f4 / 9223372036854775808 = 0 ∨ f4 / 9223372036854775808 = 1 := by omega
  rcases hsa with rfl | rfl <;> rcases hf with hf | hf <;> simp only [hf] at hlo hhi ⊢ <;> omega

private theorem carry1_step_bounds {a b : Int}
    (ha : -4611686018427388000 ≤ a ∧ a ≤ 4611686018427388000)
    (hb : -4611686018427387904 ≤ b ∧ b ≤ 4611686018427387904) :
    -4611686018427388000 ≤ b + a / 4611686018427387904 ∧
    b + a / 4611686018427387904 ≤ 4611686018427388000 ∧
    (-9223372036854775808 : Int) ≤ b + a / 4611686018427387904 ∧
    b + a / 4611686018427387904 < (9223372036854775808 : Int) := by
  omega

private theorem carry1_top_bounds {a t4 : Int}
    (ha : -4611686018427388000 ≤ a ∧ a ≤ 4611686018427388000)
    (ht4 : -128 ≤ t4 ∧ t4 ≤ 128) :
    (-9223372036854775808 : Int) ≤ t4 + a / 4611686018427387904 ∧
    t4 + a / 4611686018427387904 < (9223372036854775808 : Int) := by
  omega

private theorem mod62_of_signed64 {x : Int}
    (_hx : 0 ≤ x ∧ x < 18446744073709551616) :
    x % 4611686018427387904 =
      (x - x / 9223372036854775808 * 18446744073709551616) % 4611686018427387904 := by
  omega

private theorem emod62_bounds (a : Int) :
    0 ≤ a % 4611686018427387904 ∧ a % 4611686018427387904 < 4611686018427387904 := by
  omega

private theorem u_shift_bounds {u0 u1 u2 u3 u4 : Int}
    (h0 : 0 ≤ u0 ∧ u0 < 4611686018427387904)
    (h1 : 0 ≤ u1 ∧ u1 < 4611686018427387904)
    (h2 : 0 ≤ u2 ∧ u2 < 4611686018427387904)
    (h3 : 0 ≤ u3 ∧ u3 < 4611686018427387904)
    (h4 : 0 ≤ u4 ∧ u4 < 18446744073709551616)
    (hlo : -((57896044618658097711785492504343953926634992332820282019728792003956564819968 : Int) - 19) <
      u0 + 4611686018427387904 * u1 + 21267647932558653966460912964485513216 * u2 +
      98079714615416886934934209737619787751599303819750539264 * u3 +
      452312848583266388373324160190187140051835877600158453279131187530910662656 *
        (u4 - u4 / 9223372036854775808 * 18446744073709551616))
    (hhi : u0 + 4611686018427387904 * u1 + 21267647932558653966460912964485513216 * u2 +
      98079714615416886934934209737619787751599303819750539264 * u3 +
      452312848583266388373324160190187140051835877600158453279131187530910662656 *
        (u4 - u4 / 9223372036854775808 * 18446744073709551616) <
      (57896044618658097711785492504343953926634992332820282019728792003956564819968 : Int) - 19) :
    let sb := u4 / 9223372036854775808
    let us4 := u4 - sb * 18446744073709551616
    let P := (57896044618658097711785492504343953926634992332820282019728792003956564819968 : Int) - 19
    let U := u0 + 4611686018427387904 * u1 + 21267647932558653966460912964485513216 * u2 +
      98079714615416886934934209737619787751599303819750539264 * u3 +
      452312848583266388373324160190187140051835877600158453279131187530910662656 * us4
    0 ≤ U + sb * P ∧ U + sb * P < P := by
  omega

private theorem carry2_value (u0 u1 u2 u3 us4 sb : Int) :
    let r0 := u0 - 19 * sb
    let r1 := u1 + r0 / 4611686018427387904
    let r2 := u2 + r1 / 4611686018427387904
    let r3 := u3 + r2 / 4611686018427387904
    let w0 := r0 % 4611686018427387904
    let w1 := r1 % 4611686018427387904
    let w2 := r2 % 4611686018427387904
    let w3 := r3 % 4611686018427387904
    let w4 := us4 + 128 * sb + r3 / 4611686018427387904
    w0 + 4611686018427387904 * w1 + 21267647932558653966460912964485513216 * w2 +
      98079714615416886934934209737619787751599303819750539264 * w3 +
      452312848583266388373324160190187140051835877600158453279131187530910662656 * w4 =
    u0 + 4611686018427387904 * u1 + 21267647932558653966460912964485513216 * u2 +
      98079714615416886934934209737619787751599303819750539264 * u3 +
      452312848583266388373324160190187140051835877600158453279131187530910662656 * us4 +
      sb * ((57896044618658097711785492504343953926634992332820282019728792003956564819968 : Int) - 19) := by
  have hc := carry5_value (u0 - 19 * sb) u1 u2 u3 (us4 + 128 * sb)
  omega

private theorem w4_range {w0 w1 w2 w3 w4 : Int}
    (h0 : 0 ≤ w0 ∧ w0 < 4611686018427387904)
    (h1 : 0 ≤ w1 ∧ w1 < 4611686018427387904)
    (h2 : 0 ≤ w2 ∧ w2 < 4611686018427387904)
    (h3 : 0 ≤ w3 ∧ w3 < 4611686018427387904)
    (hlo : 0 ≤ w0 + 4611686018427387904 * w1 + 21267647932558653966460912964485513216 * w2 +
      98079714615416886934934209737619787751599303819750539264 * w3 +
      452312848583266388373324160190187140051835877600158453279131187530910662656 * w4)
    (hhi : w0 + 4611686018427387904 * w1 + 21267647932558653966460912964485513216 * w2 +
      98079714615416886934934209737619787751599303819750539264 * w3 +
      452312848583266388373324160190187140051835877600158453279131187530910662656 * w4 <
      (57896044618658097711785492504343953926634992332820282019728792003956564819968 : Int) - 19) :
    0 ≤ w4 ∧ w4 ≤ 127 := by
  omega

private theorem carry2_step_bounds {u0 u1 u2 u3 sb : Int}
    (h0 : 0 ≤ u0 ∧ u0 < 4611686018427387904)
    (h1 : 0 ≤ u1 ∧ u1 < 4611686018427387904)
    (h2 : 0 ≤ u2 ∧ u2 < 4611686018427387904)
    (h3 : 0 ≤ u3 ∧ u3 < 4611686018427387904)
    (hsb : 0 ≤ sb ∧ sb ≤ 1) :
    let r0 := u0 - 19 * sb
    let r1 := u1 + r0 / 4611686018427387904
    let r2 := u2 + r1 / 4611686018427387904
    let r3 := u3 + r2 / 4611686018427387904
    ((-9223372036854775808 : Int) ≤ r0 ∧ r0 < 9223372036854775808) ∧
    ((-9223372036854775808 : Int) ≤ r1 ∧ r1 < 9223372036854775808) ∧
    ((-9223372036854775808 : Int) ≤ r2 ∧ r2 < 9223372036854775808) ∧
    ((-9223372036854775808 : Int) ≤ r3 ∧ r3 < 9223372036854775808) := by
  omega

private theorem mod64_of_mod64_add_small {a b : Int}
    (hlo : 0 ≤ a + b) (hhi : a + b ≤ 127) :
    (a % 18446744073709551616 + b) % 18446744073709551616 = a + b := by
  omega

private theorem bit63_cases {x : Int} (hx : 0 ≤ x ∧ x < 18446744073709551616) :
    x / 9223372036854775808 = 0 ∨ x / 9223372036854775808 = 1 := by
  omega

private theorem bit63_bounds {x : Int} (hx : 0 ≤ x ∧ x < 18446744073709551616) :
    0 ≤ x / 9223372036854775808 ∧ x / 9223372036854775808 ≤ 1 := by
  omega

theorem normalize_range_composition (s : NormVars)
    (hb : NormBounds s) (hp : NormalizeRangePre s) (hs : NormStagePosts s) :
    NormalizeRangeGoals s := by
  have hnorm : NormalizeGoals s := subst_carry1 hs

  -- Part 1: D4 signed range and first conditional +P.
  have ⟨hg15, hg16, hg17, hg18⟩ := d4_range_and_shift
    ⟨hb.b_D0.1, hp.pre_1⟩ ⟨hb.b_D1.1, hp.pre_2⟩ ⟨hb.b_D2.1, hp.pre_3⟩ ⟨hb.b_D3.1, hp.pre_4⟩
    hb.b_D4 hp.pre_5 hp.pre_6

  -- Part 2: Signed values and bounds of T0..T4.
  have ⟨hg19, hT0_lo, hT0_hi⟩ := neg_limb0 ⟨hb.b_D0.1, hp.pre_1⟩ hb.b_D4 hb.b_F4 hb.b_T0 hs.negate_0
  have ⟨hg20, hT1_lo, hT1_hi⟩ := neg_limb_mid ⟨hb.b_D1.1, hp.pre_2⟩ hb.b_F4 hb.b_T1 hs.negate_1
  have ⟨hg21, hT2_lo, hT2_hi⟩ := neg_limb_mid ⟨hb.b_D2.1, hp.pre_3⟩ hb.b_F4 hb.b_T2 hs.negate_2
  have ⟨hg22, hT3_lo, hT3_hi⟩ := neg_limb_mid ⟨hb.b_D3.1, hp.pre_4⟩ hb.b_F4 hb.b_T3 hs.negate_3
  have ⟨hg23, hT4_lo, hT4_hi⟩ := neg_limb4 hb.b_D4 hb.b_F4 hb.b_T4 hg15 hg16 hs.negate_4

  -- Part 3: Value and bounds of T.
  have ⟨hg24, hg25, hg26⟩ := t_val_and_bounds (bit63_cases hb.b_D4) hb.b_F4 hg17 hg18
  rw [← hg19, ← hg20, ← hg21, ← hg22, ← hg23] at hg24 hg25 hg26

  -- Part 4: Carry1 without 64-bit wrap.
  let ts0 := s.v_T0 - ((s.v_T0 / (9223372036854775808 : Int)) * (18446744073709551616 : Int))
  let ts1 := s.v_T1 - ((s.v_T1 / (9223372036854775808 : Int)) * (18446744073709551616 : Int))
  let ts2 := s.v_T2 - ((s.v_T2 / (9223372036854775808 : Int)) * (18446744073709551616 : Int))
  let ts3 := s.v_T3 - ((s.v_T3 / (9223372036854775808 : Int)) * (18446744073709551616 : Int))
  let ts4 := s.v_T4 - ((s.v_T4 / (9223372036854775808 : Int)) * (18446744073709551616 : Int))
  let q1 := ts1 + (ts0 / (4611686018427387904 : Int))
  let q2 := ts2 + (q1 / (4611686018427387904 : Int))
  let q3 := ts3 + (q2 / (4611686018427387904 : Int))

  have hT0_w : -4611686018427388000 ≤ ts0 ∧ ts0 ≤ 4611686018427388000 :=
    ⟨Int.le_trans (by decide) hT0_lo, Int.le_trans hT0_hi (by decide)⟩
  have ⟨hq1_lo, hq1_hi, hq1_s0, hq1_s1⟩ := carry1_step_bounds hT0_w ⟨hT1_lo, hT1_hi⟩
  have ⟨hq2_lo, hq2_hi, hq2_s0, hq2_s1⟩ := carry1_step_bounds ⟨hq1_lo, hq1_hi⟩ ⟨hT2_lo, hT2_hi⟩
  have ⟨hq3_lo, hq3_hi, hq3_s0, hq3_s1⟩ := carry1_step_bounds ⟨hq2_lo, hq2_hi⟩ ⟨hT3_lo, hT3_hi⟩
  have ⟨hq4_s0, hq4_s1⟩ := carry1_top_bounds ⟨hq3_lo, hq3_hi⟩ ⟨hT4_lo, hT4_hi⟩

  have hbT0 := biased64_eq_signed64 hb.b_T0.1 hb.b_T0.2
  have h1a := signed64_add_mod64 s.v_T1 (ts0 / (4611686018427387904 : Int))
  have h1b := biased64_of_mod hq1_s0 hq1_s1
  have h2a := signed64_add_mod64 s.v_T2 (q1 / (4611686018427387904 : Int))
  have h2b := biased64_of_mod hq2_s0 hq2_s1
  have h3a := signed64_add_mod64 s.v_T3 (q2 / (4611686018427387904 : Int))
  have h3b := biased64_of_mod hq3_s0 hq3_s1
  have h4a := signed64_add_mod64 s.v_T4 (q3 / (4611686018427387904 : Int))

  have hg27 : s.v_U0 = ts0 % (4611686018427387904 : Int) :=
    Eq.trans hs.carry1_0 (mod62_of_signed64 hb.b_T0)
  have hg28 : s.v_U1 = q1 % (4611686018427387904 : Int) := by
    have h := hs.carry1_1; rw [hbT0, h1a, mod64_mod62] at h; exact h
  have hg29 : s.v_U2 = q2 % (4611686018427387904 : Int) := by
    have h := hs.carry1_2; rw [hbT0, h1a, h1b, h2a, mod64_mod62] at h; exact h
  have hg30 : s.v_U3 = q3 % (4611686018427387904 : Int) := by
    have h := hs.carry1_3; rw [hbT0, h1a, h1b, h2a, h2b, h3a, mod64_mod62] at h; exact h
  have hg31 :
      (s.v_U4 - ((s.v_U4 / (9223372036854775808 : Int)) * (18446744073709551616 : Int))) =
      ts4 + (q3 / (4611686018427387904 : Int)) := by
    have h := hs.carry1_4
    rw [hbT0, h1a, h1b, h2a, h2b, h3a, h3b, h4a] at h
    exact signed64_of_mod hb.b_U4.1 hb.b_U4.2 h hq4_s0 hq4_s1

  -- Part 5: U value equals T value, and conditional +P brings U into [0, P).
  have hg32 := carry5_value ts0 ts1 ts2 ts3 ts4
  dsimp only at hg32
  rw [← hg27, ← hg28, ← hg29, ← hg30, ← hg31] at hg32

  have hU0_bnd : 0 ≤ s.v_U0 ∧ s.v_U0 < 4611686018427387904 := by rw [hg27]; exact emod62_bounds _
  have hU1_bnd : 0 ≤ s.v_U1 ∧ s.v_U1 < 4611686018427387904 := by rw [hg28]; exact emod62_bounds _
  have hU2_bnd : 0 ≤ s.v_U2 ∧ s.v_U2 < 4611686018427387904 := by rw [hg29]; exact emod62_bounds _
  have hU3_bnd : 0 ≤ s.v_U3 ∧ s.v_U3 < 4611686018427387904 := by rw [hg30]; exact emod62_bounds _

  have ⟨hg33, hg34⟩ := u_shift_bounds hU0_bnd hU1_bnd hU2_bnd hU3_bnd hb.b_U4
    (by rw [hg32]; exact hg25) (by rw [hg32]; exact hg26)

  -- Part 6: Second carry chain (carry2) and four-word packing.
  let sb := s.v_U4 / (9223372036854775808 : Int)
  let us4 := s.v_U4 - (sb * (18446744073709551616 : Int))
  let r0 := s.v_U0 - ((19 : Int) * sb)
  let r1 := s.v_U1 + (r0 / (4611686018427387904 : Int))
  let r2 := s.v_U2 + (r1 / (4611686018427387904 : Int))
  let r3 := s.v_U3 + (r2 / (4611686018427387904 : Int))
  let w0 := r0 % (4611686018427387904 : Int)
  let w1 := r1 % (4611686018427387904 : Int)
  let w2 := r2 % (4611686018427387904 : Int)
  let w3 := r3 % (4611686018427387904 : Int)
  let w4 := (us4 + ((128 : Int) * sb)) + (r3 / (4611686018427387904 : Int))

  have hg35 := carry2_value s.v_U0 s.v_U1 s.v_U2 s.v_U3 us4 sb
  dsimp only at hg35
  have ⟨hg36, hg37⟩ := @w4_range w0 w1 w2 w3 w4 (emod62_bounds r0) (emod62_bounds r1)
    (emod62_bounds r2) (emod62_bounds r3)
    (by rw [hg35]; exact hg33) (by rw [hg35]; exact hg34)

  -- Simplify carry2 stage postconditions down to w0..w4.
  have ⟨hr0_b, hr1_b, hr2_b, hr3_b⟩ :=
    carry2_step_bounds hU0_bnd hU1_bnd hU2_bnd hU3_bnd (bit63_bounds hb.b_U4)
  have hc2_0 := add_neg19_mod64 s.v_U0 sb
  have hc2_0s := biased64_of_mod hr0_b.1 hr0_b.2
  have hc2_1s := biased64_of_mod hr1_b.1 hr1_b.2
  have hc2_2s := biased64_of_mod hr2_b.1 hr2_b.2
  have hc2_3s := biased64_of_mod hr3_b.1 hr3_b.2
  have hc2_4m : (((s.v_U4 + (sb * (128 : Int))) % (18446744073709551616 : Int)) +
      (r3 / (4611686018427387904 : Int))) % (18446744073709551616 : Int) = w4 := by
    have h1 := signed64_add_mod64 s.v_U4 (sb * (128 : Int))
    have hmul : sb * (128 : Int) = (128 : Int) * sb := Int.mul_comm sb 128
    rw [h1, hmul]
    exact mod64_of_mod64_add_small hg36 hg37

  have hO0_w : s.v_O0 = (w1 * (4611686018427387904 : Int)) % (18446744073709551616 : Int) + w0 := by
    have h := hs.carry2_0
    rw [hc2_0, hc2_0s, mod64_mod62, mod64_mod62] at h; exact h
  have hO1_w : s.v_O1 = (w2 * (1152921504606846976 : Int)) % (18446744073709551616 : Int) + w1 / (4 : Int) := by
    have h := hs.carry2_1
    rw [hc2_0, hc2_0s, hc2_1s, mod64_mod62, mod64_mod62] at h; exact h
  have hO2_w : s.v_O2 = (w3 * (288230376151711744 : Int)) % (18446744073709551616 : Int) + w2 / (16 : Int) := by
    have h := hs.carry2_2
    rw [hc2_0, hc2_0s, hc2_1s, hc2_2s, mod64_mod62, mod64_mod62] at h; exact h
  have hO3_w : s.v_O3L + (s.v_A / (9223372036854775808 : Int)) * (9223372036854775808 : Int) =
      (w4 * (72057594037927936 : Int)) % (18446744073709551616 : Int) + w3 / (64 : Int) := by
    have h := hs.carry2_4
    rw [hc2_0, hc2_0s, hc2_1s, hc2_2s, hc2_3s, hc2_4m, mod64_mod62] at h; exact h

  have hg38 := repack_4x64 w0 w1 w2 w3 w4 hg36 (Int.lt_of_le_of_lt hg37 (by decide))
  dsimp only at hg38
  rw [← hO0_w, ← hO1_w, ← hO2_w, ← hO3_w] at hg38
  have hg39 := hg38.trans (hg35.trans (congrArg (· + sb * _) (hg32.trans hg24)))
  have hg40 := hg33; rw [← hg35, ← hg38] at hg40
  have hg41 := hg34; rw [← hg35, ← hg38] at hg41

  exact
    { part_0 :=
        { g_0 := hnorm.g_0, g_1 := hnorm.g_1, g_2 := hnorm.g_2, g_3 := hnorm.g_3
          g_4 := hnorm.g_4, g_5 := hnorm.g_5, g_6 := hnorm.g_6, g_7 := hnorm.g_7
          g_8 := hnorm.g_8, g_9 := hnorm.g_9, g_10 := hnorm.g_10, g_11 := hnorm.g_11
          g_12 := hnorm.g_12, g_13 := hnorm.g_13, g_14 := hnorm.g_14
          g_15 := hg15, g_16 := hg16, g_17 := hg17, g_18 := hg18
          g_19 := hg19, g_20 := hg20, g_21 := hg21, g_22 := hg22, g_23 := hg23 }
      part_1 :=
        { g_24 := hg24, g_25 := hg25, g_26 := hg26
          g_27 := hg27, g_28 := hg28, g_29 := hg29, g_30 := hg30, g_31 := hg31
          g_32 := hg32, g_33 := hg33, g_34 := hg34
          g_35 := hg35, g_36 := hg36, g_37 := hg37
          g_38 := hg38, g_39 := hg39, g_40 := hg40, g_41 := hg41 } }

#print axioms Fe64.normalize_composition
#print axioms Fe64.normalize_range_composition

end Fe64
