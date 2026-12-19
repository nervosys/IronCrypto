/-
  Lean 4 kernel proofs of the matrix-composition, 3-batch low-word divisibility,
  L1 matrix bounds, alias equalities, parity setup, and zeta bounds of
  ironcrypto.ic-ec.fe64.inv.round.json (goals g_0..g_112, g_278..g_285,
  g_293..g_295, g_456..g_460).
-/
import ComposeLib
import RoundSpec
import RoundPre

namespace Fe64.RoundProof

open Fe64.Spec
open Fe64.Compose

local notation "s64(" x ")" =>
  (x - ((x / (9223372036854775808 : Int)) * (18446744073709551616 : Int)))

local notation "lo20(" x ")" =>
  (((s64(x) + (1048576 : Int)) % (2097152 : Int)) - (1048576 : Int))

/-- Unpacked view of the stage postconditions, products, and batch invariants
    needed for the 461 final composition postconditions. -/
structure FullStages (s : RoundVars) : Prop where
  bounds : RoundBounds s
  entry  : RoundEntryPre s
  s21    : Stage21Post s
  s42    : Stage42Post s
  s62    : Stage62Post s
  s63    : Stage63Post s
  s64    : Stage64Post s
  s65    : Stage65Post s
  s66    : Stage66Post s
  s67    : Stage67Post s
  s68    : Stage68Post s
  s69    : Stage69Post s
  s70    : Stage70Post s
  s71    : Stage71Post s
  s72    : Stage72Post s
  s73    : Stage73Post s
  s74    : Stage74Post s
  p65    : Stage65Prods s
  p66    : Stage66Prods s
  p67    : Stage67Prods s
  p68    : Stage68Prods s
  p69    : Stage69Prods s
  p70    : Stage70Prods s
  p71    : Stage71Prods s
  p72    : Stage72Prods s
  p73    : Stage73Prods s
  p74    : Stage74Prods s
  pre21  : Stage21Pre s
  pre42  : Stage42Pre s
  pre63  : Stage63Pre s

theorem unpackFull (s : RoundVars) (h : RoundFullScope s) : FullStages s := by
  have hpres := Fe64.round_stage_preconditions s
  have sc74 := h.prev
  have sc73 := sc74.prev
  have sc72 := sc73.prev
  have sc71 := sc72.prev
  have sc70 := sc71.prev
  have sc69 := sc70.prev
  have sc68 := sc69.prev
  have sc67 := sc68.prev
  have sc66 := sc67.prev
  have sc65 := sc66.prev
  have sc64 := sc65.prev
  have sc63 := sc64.prev
  have sc42 := sc63.prev.prev.prev.prev.prev.prev.prev.prev.prev.prev.prev.prev.prev.prev.prev.prev.prev.prev.prev.prev.prev
  have sc21 := sc42.prev.prev.prev.prev.prev.prev.prev.prev.prev.prev.prev.prev.prev.prev.prev.prev.prev.prev.prev.prev.prev
  have sc0  := sc21.prev.prev.prev.prev.prev.prev.prev.prev.prev.prev.prev.prev.prev.prev.prev.prev.prev.prev.prev.prev.prev
  exact
    { bounds := sc0.bounds
      entry  := sc0.entry
      s21    := sc42.prev.prev.prev.prev.prev.prev.prev.prev.prev.prev.prev.prev.prev.prev.prev.prev.prev.prev.prev.prev.post
      s42    := sc63.prev.prev.prev.prev.prev.prev.prev.prev.prev.prev.prev.prev.prev.prev.prev.prev.prev.prev.prev.prev.post
      s62    := sc63.post
      s63    := sc64.post
      s64    := sc65.post
      s65    := sc66.post
      s66    := sc67.post
      s67    := sc68.post
      s68    := sc69.post
      s69    := sc70.post
      s70    := sc71.post
      s71    := sc72.post
      s72    := sc73.post
      s73    := sc74.post
      s74    := h.post
      p65    := sc65.prods
      p66    := sc66.prods
      p67    := sc67.prods
      p68    := sc68.prods
      p69    := sc69.prods
      p70    := sc70.prods
      p71    := sc71.prods
      p72    := sc72.prods
      p73    := sc73.prods
      p74    := sc74.prods
      pre21  := hpres.part_0.s_21 sc21
      pre42  := hpres.part_1.s_42 sc42
      pre63  := hpres.part_2.s_63 sc63 }

private theorem diamond_neg_right {K a b : Int} (h : Diamond K a b) : Diamond K a (-b) := by
  unfold Diamond at h ⊢; omega

private theorem diamond_left {K a b : Int} (h : Diamond K a b) : -K ≤ a ∧ a ≤ K := by
  unfold Diamond at h; omega

private theorem diamond_right {K a b : Int} (h : Diamond K a b) : -K ≤ b ∧ b ≤ K := by
  unfold Diamond at h; omega

private theorem mul_bound_20 {a b : Int}
    (ha : -1048576 ≤ a ∧ a ≤ 1048576) (hb : -1048576 ≤ b ∧ b ≤ 1048576) :
    -1099511627776 ≤ a * b ∧ a * b ≤ 1099511627776 := by
  have hd : Diamond (1048576 : Int) a 0 := by unfold Diamond; omega
  have h := dot_bound (K := 1048576) (M := 1048576) (x := b) (y := 0)
    (by decide) hd hb.1 hb.2 (by decide) (by decide)
  simp only [Int.mul_zero, Int.add_zero] at h
  exact h

private theorem s64_of_mod_40 {x a : Int}
    (h0 : 0 ≤ x) (h1 : x < 18446744073709551616)
    (hm : x = a % 18446744073709551616)
    (ha : -1099511627776 ≤ a ∧ a ≤ 1099511627776) :
    s64(x) = a :=
  signed64_of_mod h0 h1 hm (by omega) (by omega)

private theorem s64_of_mod_mul4_60 {x a : Int}
    (h0 : 0 ≤ x) (h1 : x < 18446744073709551616)
    (hm : x = (4 * a) % 18446744073709551616)
    (ha : -1152921504606846976 ≤ a ∧ a ≤ 1152921504606846976) :
    s64(x) = 4 * a :=
  signed64_of_mod h0 h1 hm (by omega) (by omega)

private theorem alg_v21 {u2 v2 nv2 v1 nr1 : Int} (h : nv2 = -v2) :
    u2 * v1 + v2 * -nr1 = u2 * v1 + nv2 * nr1 := by grind

private theorem alg_r21 {q2 r2 nr2 v1 nr1 : Int} (h : nr2 = -r2) :
    q2 * v1 + r2 * -nr1 = nr2 * nr1 + q2 * v1 := by grind

private theorem alg_g43 {u2 v2 u1 v1 q1 nr1 nv2 u21 v21 f0 g0 : Int}
    (h0 : u21 = u2 * u1 + v2 * q1) (h1 : v21 = u2 * v1 + nv2 * nr1) (hn : nv2 = -v2) :
    u21 * f0 + v21 * g0 = u2 * (u1 * f0 + v1 * g0) + v2 * (q1 * f0 - nr1 * g0) := by
  grind

private theorem alg_g44 {q2 r2 u1 v1 q1 nr1 nr1r nr2 q21 qv f0 g0 : Int}
    (h0 : q21 = r2 * q1 + q2 * u1) (h1 : qv = q2 * v1) (hn : nr2 = -r2) (hr : nr1r = nr1) :
    q21 * f0 + (nr2 * nr1r + qv) * g0 = q2 * (u1 * f0 + v1 * g0) + r2 * (q1 * f0 - nr1 * g0) := by
  grind

private theorem alg_scale20_mul20 {lhs u v a b xf xg yf : Int}
    (h0 : lhs = u * a + v * b)
    (ha : a = 1048576 * xf) (hb : b = 1048576 * xg)
    (h1 : u * xf + v * xg = 1048576 * yf) :
    lhs = 1099511627776 * yf := by
  grind

private theorem alg_shift40 {u v fl gl xf xg yf qf qg : Int}
    (hfl : fl = xf + 1099511627776 * qf)
    (hgl : gl = xg + 1099511627776 * qg)
    (hxy : u * xf + v * xg = 1048576 * yf) :
    u * fl + v * gl = 1048576 * yf + 1099511627776 * (u * qf + v * qg) := by
  grind

private theorem alg_g67 {uu vv u3 v3 u21 v21 q21 r21 f0 g0 : Int}
    (h0 : uu = 4 * (u3 * u21 + v3 * q21)) (h1 : vv = 4 * (u3 * v21 + v3 * r21)) :
    uu * f0 + vv * g0 = 4 * (u3 * (u21 * f0 + v21 * g0) + v3 * (q21 * f0 + r21 * g0)) := by
  grind

private theorem alg_g69 {u3 v3 a b yf yg : Int}
    (ha : a = 1099511627776 * yf) (hb : b = 1099511627776 * yg) :
    4 * (u3 * a + v3 * b) = 4398046511104 * (u3 * yf + v3 * yg) := by
  grind

private theorem alg_g73 {lhs a w : Int}
    (h0 : lhs = 4398046511104 * a) (h1 : a = 1048576 * w) :
    lhs = 4611686018427387904 * w := by
  grind

private theorem b0_low_div {U V f0 g0 lo mU mV : Int}
    (hU : U = -mU) (hV : V = -mV)
    (hinv : 1048576 * lo + mU * (f0 % 1048576) + mV * (g0 % 1048576) = 0) :
    U * f0 + V * g0 = 1048576 * (lo + U * (f0 / 1048576) + V * (g0 / 1048576)) := by
  have hf : f0 = 1048576 * (f0 / 1048576) + f0 % 1048576 := by omega
  have hg : g0 = 1048576 * (g0 / 1048576) + g0 % 1048576 := by omega
  grind

private theorem b0_low_div_sub {Q NR f0 g0 lo mQ mR : Int}
    (hQ : Q = -mQ) (hR : NR = mR)
    (hinv : 1048576 * lo + mQ * (f0 % 1048576) + mR * (g0 % 1048576) = 0) :
    Q * f0 - NR * g0 = 1048576 * (lo + Q * (f0 / 1048576) + (-NR) * (g0 / 1048576)) := by
  have hf : f0 = 1048576 * (f0 / 1048576) + f0 % 1048576 := by omega
  have hg : g0 = 1048576 * (g0 / 1048576) + g0 % 1048576 := by omega
  grind

private theorem mod40_split {A B : Int}
    (h : A % (1099511627776 : Int) = B % (1099511627776 : Int)) :
    A = B + (1099511627776 : Int) * (A / (1099511627776 : Int) - B / (1099511627776 : Int)) ∧
    B / (1048576 : Int) = A / (1048576 : Int) - (1048576 : Int) * (A / (1099511627776 : Int) - B / (1099511627776 : Int)) ∧
    B % (1048576 : Int) = A % (1048576 : Int) := by
  omega

private theorem inv_to_eq {U V mU mV A B lo : Int}
    (hU : U = -mU) (hV : V = -mV)
    (hinv : 1048576 * lo + mU * A + mV * B = 0) :
    U * A + V * B = 1048576 * lo := by
  grind

private theorem step20_split (X : Int) :
    X = (1048576 : Int) * (X / (1048576 : Int)) + X % (1048576 : Int) := by
  omega

private theorem combine_step20 {U V A B lo : Int}
    (hlo : U * (A % 1048576) + V * (B % 1048576) = 1048576 * lo) :
    U * A + V * B = 1048576 * (lo + U * (A / 1048576) + V * (B / 1048576)) := by
  have hA := step20_split A
  have hB := step20_split B
  grind

private theorem mod64_mul4_eq {x a : Int}
    (hx : x = a % (18446744073709551616 : Int)) :
    (x * (4 : Int)) % (18446744073709551616 : Int) = ((4 : Int) * a) % (18446744073709551616 : Int) := by
  rw [hx]; omega

private theorem mul4_diamond {K a b : Int} (h : Diamond K a b) :
    Diamond (4 * K) (4 * a) (4 * b) := by
  unfold Diamond at h ⊢; omega

private theorem f2p_unpack {F2p Y : Int}
    (h : F2p = Y + (18446744073709551616 : Int) - (2199023255552 : Int)) :
    F2p + (2199023255552 : Int) - (18446744073709551616 : Int) = Y := by
  omega

private theorem g2p_unpack {G2p Y : Int}
    (h : G2p = Y + (18446744073709551616 : Int) - (4611686018427387904 : Int)) :
    G2p + (4611686018427387904 : Int) - (18446744073709551616 : Int) = Y := by
  omega

private theorem signed_shift62 {U V f0 g0 W : Int}
    (h : U * f0 + V * g0 = (4611686018427387904 : Int) * W) :
    U * s64(f0) + V * s64(g0) =
      (4611686018427387904 : Int) *
        (W - (4 : Int) * (U * (f0 / 9223372036854775808) + V * (g0 / 9223372036854775808))) ∧
    (U * s64(f0) + V * s64(g0)) % (4611686018427387904 : Int) = 0 := by
  have heq : U * s64(f0) + V * s64(g0) =
      (4611686018427387904 : Int) *
        (W - (4 : Int) * (U * (f0 / 9223372036854775808) + V * (g0 / 9223372036854775808))) := by
    grind
  exact ⟨heq, by rw [heq, Int.mul_emod_right]⟩

private theorem odd_lo20_of_odd {b : Int} (h : b % 2 = 1) : lo20(b) % 2 = 1 := by
  omega

private theorem even_of_neg_even {u m : Int} (hu : u = -m) (hm : m % 2 = 0) :
    u = (2 : Int) * (u / (2 : Int)) := by
  omega

private theorem mod4_of_signed_mul4 {x a : Int}
    (hx : s64(x) = (4 : Int) * a) :
    x % (4 : Int) = (0 : Int) := by
  omega

/-- Bundle of matrix, divisibility, alias, parity-setup, and zeta goals proved in this file. -/
structure MatrixBundle (s : RoundVars) : Prop where
  part_0 : RoundFinalGoals_Part0 s
  part_1 : RoundFinalGoals_Part1 s
  part_2 : RoundFinalGoals_Part2 s
  g_96  : s64(s.v_UU) - s64(s.v_VV) ≤ (4611686018427387904 : Int)
  g_97  : s64(s.v_VV) - s64(s.v_UU) ≤ (4611686018427387904 : Int)
  g_98  : (-(4611686018427387904 : Int)) ≤ s64(s.v_UU) + s64(s.v_VV)
  g_99  : s64(s.v_QQ) + s64(s.v_RR4) ≤ (4611686018427387904 : Int)
  g_100 : s64(s.v_QQ) - s64(s.v_RR4) ≤ (4611686018427387904 : Int)
  g_101 : s64(s.v_RR4) - s64(s.v_QQ) ≤ (4611686018427387904 : Int)
  g_102 : (-(4611686018427387904 : Int)) ≤ s64(s.v_QQ) + s64(s.v_RR4)
  g_103 : s.v_U4s = s.v_U4a
  g_104 : s.v_UU = s.v_U4a
  g_105 : s.v_V4s = s.v_VV
  g_106 : s.v_V4r = s.v_VV
  g_107 : s.v_V4p = s.v_VV
  g_108 : s.v_Q4s = s.v_QQ
  g_109 : s.v_R4s = s.v_RR4
  g_110 : s.v_R4r = s.v_RR4
  g_111 : s.v_F1a = s.v_f1
  g_112 : s.v_F1b = s.v_f1
  g_278 : lo20(s.v_b2f20) % (2 : Int) = (1 : Int)
  g_279 : s64(s.v_U3) = (2 : Int) * (s64(s.v_U3) / (2 : Int))
  g_280 : s64(s.v_V3) = (2 : Int) * (s64(s.v_V3) / (2 : Int))
  g_283 : s.v_UU % (4 : Int) = (0 : Int)
  g_284 : s.v_VV % (4 : Int) = (0 : Int)
  g_293 : s.v_V4p = s.v_V4s
  g_294 : s.v_Q4r = s.v_Q4s
  g_295 : s.v_R4r = s.v_R4s
  g_456 : s.v_Zst = s.v_ZO
  g_457 : s.v_zeta_out = s.v_ZO
  g_458 : s64(s.v_zeta) - (60 : Int) ≤ s64(s.v_zeta_out)
  g_459 : s64(s.v_zeta_out) ≤ s64(s.v_zeta) + (60 : Int) + (4611686018427387904 : Int) * (s.v_zeta / (9223372036854775808 : Int))
  g_460 : s64(s.v_zeta_out) ≤ (60 : Int) - s64(s.v_zeta) + (4611686018427387904 : Int) - (4611686018427387904 : Int) * (s.v_zeta / (9223372036854775808 : Int))

theorem proveMatrix (s : RoundVars) (fs : FullStages s) : MatrixBundle s := by
  have hb := fs.bounds
  have s21 := fs.s21; have s42 := fs.s42; have s62 := fs.s62
  have s63 := fs.s63; have s64p := fs.s64; have s65 := fs.s65

  -- Diamonds for M1, M2, M3 (each row L1 norm ≤ 2^20).
  have dM1_0 : Diamond (1048576 : Int) s64(s.v_U1) s64(s.v_V1) :=
    ⟨s21.q_4, s21.q_5, s21.q_6, s21.q_7⟩
  have dM1_1 : Diamond (1048576 : Int) s64(s.v_Q1) (-s64(s.v_NR1)) :=
    diamond_neg_right ⟨s21.q_8, s21.q_9, s21.q_10, s21.q_11⟩
  have dM2_0 : Diamond (1048576 : Int) s64(s.v_U2) s64(s.v_V2) :=
    ⟨s42.q_6, s42.q_7, s42.q_8, s42.q_9⟩
  have dM2_1 : Diamond (1048576 : Int) s64(s.v_Q2) s64(s.v_R2) :=
    ⟨s42.q_10, s42.q_11, s42.q_12, s42.q_13⟩
  have dM3_0 : Diamond (1048576 : Int) s64(s.v_U3) s64(s.v_V3) :=
    ⟨s63.q_4, s63.q_5, s63.q_6, s63.q_7⟩
  have dM3_1 : Diamond (1048576 : Int) s64(s.v_Q3) s64(s.v_R3) :=
    ⟨s63.q_8, s63.q_9, s63.q_10, s63.q_11⟩

  -- M21 = M2 * M1 diamonds (L1 norm ≤ 2^40).
  have dM21_0_raw := diamond_mul (by decide) dM2_0 dM1_0 dM1_1
  have dM21_1_raw := diamond_mul (by decide) dM2_1 dM1_0 dM1_1
  have hNV2 := s42.q_14; have hNR2 := s42.q_15; have hNR1r := s63.q_16
  have hV21_eq : s64(s.v_U2) * s64(s.v_V1) + s64(s.v_V2) * (-s64(s.v_NR1)) =
      s64(s.v_U2) * s64(s.v_V1) + s64(s.v_NV2) * s64(s.v_NR1) := alg_v21 hNV2
  have hQ21_eq : s64(s.v_Q2) * s64(s.v_U1) + s64(s.v_R2) * s64(s.v_Q1) =
      s64(s.v_R2) * s64(s.v_Q1) + s64(s.v_Q2) * s64(s.v_U1) := Int.add_comm _ _
  have hR21_eq : s64(s.v_Q2) * s64(s.v_V1) + s64(s.v_R2) * (-s64(s.v_NR1)) =
      s64(s.v_NR2) * s64(s.v_NR1r) + s64(s.v_Q2) * s64(s.v_V1) := by
    rw [hNR1r]; exact alg_r21 hNR2

  -- Individual M21 entry bounds ≤ 2^40, giving exact 64-bit signed decoding g_0..g_3.
  have hU21_b := diamond_left dM21_0_raw
  have hV21_b := diamond_right dM21_0_raw; rw [hV21_eq] at hV21_b
  have hQ21_b := diamond_left dM21_1_raw; rw [hQ21_eq] at hQ21_b
  have hQV_b := mul_bound_20 (diamond_left dM2_1) (diamond_right dM1_0)

  have g0 := s64_of_mod_40 hb.part_7.b_U21.1 hb.part_7.b_U21.2 s63.q_12 hU21_b
  have g1 := s64_of_mod_40 hb.part_7.b_V21.1 hb.part_7.b_V21.2 s63.q_13 hV21_b
  have g2 := s64_of_mod_40 hb.part_7.b_Q21.1 hb.part_7.b_Q21.2 s63.q_14 hQ21_b
  have g3 := s64_of_mod_40 hb.part_7.b_QV.1 hb.part_7.b_QV.2 s63.q_15 hQV_b

  have g4 : (-(1099511627776 : Int)) ≤ s64(s.v_U21) := by rw [g0]; exact hU21_b.1
  have g5 : s64(s.v_U21) ≤ (1099511627776 : Int) := by rw [g0]; exact hU21_b.2
  have g6 : (-(1099511627776 : Int)) ≤ s64(s.v_V21) := by rw [g1]; exact hV21_b.1
  have g7 : s64(s.v_V21) ≤ (1099511627776 : Int) := by rw [g1]; exact hV21_b.2
  have g8 : (-(1099511627776 : Int)) ≤ s64(s.v_Q21) := by rw [g2]; exact hQ21_b.1
  have g9 : s64(s.v_Q21) ≤ (1099511627776 : Int) := by rw [g2]; exact hQ21_b.2

  -- Diamonds for M21 in named variables (g_79..g_86).
  have dM21_0 : Diamond (1099511627776 : Int) s64(s.v_U21) s64(s.v_V21) := by
    rw [g0, g1, ← hV21_eq]; exact dM21_0_raw
  have dM21_1 : Diamond (1099511627776 : Int) s64(s.v_Q21) (s64(s.v_NR2) * s64(s.v_NR1r) + s64(s.v_QV)) := by
    rw [g2, g3, ← hQ21_eq, ← hR21_eq]; exact dM21_1_raw
  have hR21_b := diamond_right dM21_1
  have g10 := hR21_b.1
  have g11 := hR21_b.2

  -- Diamonds for M3 * M21 (g_87..g_94, L1 norm ≤ 2^60).
  have dM321_0 := diamond_mul (by decide) dM3_0 dM21_0 dM21_1
  have dM321_1 := diamond_mul (by decide) dM3_1 dM21_0 dM21_1

  -- g_12..g_16: UU, VV, QQ, RR4 exact signed values (each |·| ≤ 4 * 2^60 = 2^62 < 2^63).
  have g12 : s.v_RR4 = (4 * (s64(s.v_Q3) * s64(s.v_V21) + s64(s.v_R3) * (s64(s.v_NR2) * s64(s.v_NR1r) + s64(s.v_QV)))) %
      (18446744073709551616 : Int) := by
    rw [s65.q_0]; exact mod64_mul4_eq s64p.q_3
  have hUU_mod : s.v_UU = (4 * (s64(s.v_U3) * s64(s.v_U21) + s64(s.v_V3) * s64(s.v_Q21))) % 18446744073709551616 := by
    rw [s64p.q_0, Int.mul_comm]
  have hVV_mod : s.v_VV = (4 * (s64(s.v_U3) * s64(s.v_V21) + s64(s.v_V3) * (s64(s.v_NR2) * s64(s.v_NR1r) + s64(s.v_QV)))) % 18446744073709551616 := by
    rw [s64p.q_1, Int.mul_comm]
  have hQQ_mod : s.v_QQ = (4 * (s64(s.v_Q3) * s64(s.v_U21) + s64(s.v_R3) * s64(s.v_Q21))) % 18446744073709551616 := by
    rw [s64p.q_2, Int.mul_comm]
  have g13 := s64_of_mod_mul4_60 hb.part_7.b_UU.1 hb.part_7.b_UU.2 hUU_mod (diamond_left dM321_0)
  have g14 := s64_of_mod_mul4_60 hb.part_7.b_VV.1 hb.part_7.b_VV.2 hVV_mod (diamond_right dM321_0)
  have g15 := s64_of_mod_mul4_60 hb.part_7.b_QQ.1 hb.part_7.b_QQ.2 hQQ_mod (diamond_left dM321_1)
  have g16 := s64_of_mod_mul4_60 hb.part_8.b_RR4.1 hb.part_8.b_RR4.2 g12 (diamond_right dM321_1)

  -- Diamonds for M = 4 * M3 * M21 (g_95..g_102).
  have dM_0 : Diamond (4611686018427387904 : Int) s64(s.v_UU) s64(s.v_VV) := by
    rw [g13, g14]; exact mul4_diamond dM321_0
  have dM_1 : Diamond (4611686018427387904 : Int) s64(s.v_QQ) s64(s.v_RR4) := by
    rw [g15, g16]; exact mul4_diamond dM321_1

  -- Batch 0 low-word divisibility (g_17..g_34).
  have g17 := b0_low_div s21.q_0 s21.q_1 fs.pre21.p_17
  have g18 := b0_low_div_sub s21.q_2 s21.q_3 fs.pre21.p_18
  have g19 := mod64_signed_lin s.v_U1 s.v_V1 s.v_f0 s.v_g0
  have g20 := mod64_signed_sub s.v_Q1 s.v_NR1 s.v_f0 s.v_g0
  have g21 := congrArg (· % (18446744073709551616 : Int)) g17
  have g22 := congrArg (· % (18446744073709551616 : Int)) g18
  have g23 := g19.trans g21
  have g24 := g20.trans g22
  have g25 : ((s.v_U1 * s.v_f0 + s.v_V1 * s.v_g0) % 18446744073709551616 / 1048576) % 1099511627776 =
      (lo20(s.v_b0f20) + s64(s.v_U1) * (s.v_f0 / 1048576) + s64(s.v_V1) * (s.v_g0 / 1048576)) % 1099511627776 := by
    rw [g23]; exact bits_shr20_40 _
  have g26 : ((s.v_Q1 * s.v_f0 - s.v_NR1 * s.v_g0) % 18446744073709551616 / 1048576) % 1099511627776 =
      (lo20(s.v_b0g20) + s64(s.v_Q1) * (s.v_f0 / 1048576) + (-s64(s.v_NR1)) * (s.v_g0 / 1048576)) % 1099511627776 := by
    rw [g24]; exact bits_shr20_40 _
  have g27 := s21.q_12.trans g25
  have g28 := s21.q_13.trans g26
  have ⟨g29, g31, g33⟩ := mod40_split g27
  have ⟨g30, g32, g34⟩ := mod40_split g28

  -- Batch 1 low-word divisibility (g_35..g_58).
  have g35 := inv_to_eq s42.q_0 s42.q_1 fs.pre42.p_17
  have g36 := g35; rw [← g33, ← g34] at g36
  have g37 := inv_to_eq s42.q_2 s42.q_3 fs.pre42.p_18
  have g38 := g37; rw [← g33, ← g34] at g38
  let Xf := lo20(s.v_b0f20) + s64(s.v_U1) * (s.v_f0 / 1048576) + s64(s.v_V1) * (s.v_g0 / 1048576)
  let Xg := lo20(s.v_b0g20) + s64(s.v_Q1) * (s.v_f0 / 1048576) + (-s64(s.v_NR1)) * (s.v_g0 / 1048576)
  have g39 := step20_split Xf
  have g40 := step20_split Xg
  have g41 := combine_step20 g36
  have g42 := combine_step20 g38
  have g43 := alg_g43 g0 g1 hNV2 (f0 := s.v_f0) (g0 := s.v_g0)
  have g44 := alg_g44 g2 g3 hNR2 (congrArg (fun x => s64(x)) hNR1r) (f0 := s.v_f0) (g0 := s.v_g0)
  let Yf := lo20(s.v_b1f20) + s64(s.v_U2) * (Xf / 1048576) + s64(s.v_V2) * (Xg / 1048576)
  let Yg := lo20(s.v_b1g20) + s64(s.v_Q2) * (Xf / 1048576) + s64(s.v_R2) * (Xg / 1048576)
  have g45 := alg_scale20_mul20 g43 g17 g18 g41
  have g46 := alg_scale20_mul20 g44 g17 g18 g42
  let Zf := s64(s.v_U2) * (s.v_FL1 / 1099511627776 - Xf / 1099511627776) +
            s64(s.v_V2) * (s.v_GL1 / 1099511627776 - Xg / 1099511627776)
  let Zg := s64(s.v_Q2) * (s.v_FL1 / 1099511627776 - Xf / 1099511627776) +
            s64(s.v_R2) * (s.v_GL1 / 1099511627776 - Xg / 1099511627776)
  have g47 := alg_shift40 g29 g30 g41
  have g48 := alg_shift40 g29 g30 g42
  have g49 := mod64_signed_lin s.v_U2 s.v_V2 s.v_FL1 s.v_GL1
  have g50 := congrArg (· % (18446744073709551616 : Int)) g47
  have g51 := congrArg (fun t => (t / (1048576 : Int)) % (1048576 : Int)) (g49.trans g50)
  have g52 := bits_shr20_20 Yf Zf
  have g53 := mod64_signed_lin s.v_Q2 s.v_R2 s.v_FL1 s.v_GL1
  have g54 := congrArg (· % (18446744073709551616 : Int)) g48
  have g55 := congrArg (fun t => (t / (1048576 : Int)) % (1048576 : Int)) (g53.trans g54)
  have g56 := bits_shr20_20 Yg Zg
  have g57 : s.v_F2p + 2199023255552 - 18446744073709551616 = Yf % 1048576 :=
    (f2p_unpack s42.q_16).trans (g51.trans g52)
  have g58 : s.v_G2p + 4611686018427387904 - 18446744073709551616 = Yg % 1048576 :=
    (g2p_unpack s42.q_17).trans (g55.trans g56)

  -- Batch 2 low-word divisibility & exact 2^62 divisibility (g_59..g_78).
  have g59 := inv_to_eq s63.q_0 s63.q_1 fs.pre63.p_17
  have g60 := g59; rw [g57, g58] at g60
  have g61 := inv_to_eq s63.q_2 s63.q_3 fs.pre63.p_18
  have g62 := g61; rw [g57, g58] at g62
  have g63 := step20_split Yf
  have g64 := step20_split Yg
  have g65 := combine_step20 g60
  have g66 := combine_step20 g62
  have g67 := alg_g67 g13 g14 (f0 := s.v_f0) (g0 := s.v_g0)
  have g68 := alg_g67 g15 g16 (f0 := s.v_f0) (g0 := s.v_g0)
  have g69 := alg_g69 (u3 := s64(s.v_U3)) (v3 := s64(s.v_V3)) g45 g46
  have g70 := g67.trans g69
  have g71 := alg_g69 (u3 := s64(s.v_Q3)) (v3 := s64(s.v_R3)) g45 g46
  have g72 := g68.trans g71
  have g73 := alg_g73 g70 g65
  have g74 := alg_g73 g72 g66
  have ⟨g75, g76⟩ := signed_shift62 g73
  have ⟨g77, g78⟩ := signed_shift62 g74

  -- Aliases (g_103..g_112, g_293..g_295) and zeta (g_456..g_460).
  have h104 : s.v_UU = s.v_U4a := s64p.q_4.symm
  have h103 : s.v_U4s = s.v_U4a := fs.s66.q_2.trans (s64p.q_6.trans h104)
  have h105 : s.v_V4s = s.v_VV := s65.q_1
  have h106 : s.v_V4r = s.v_VV := fs.s67.q_2.trans h105
  have h107 : s.v_V4p = s.v_VV := fs.s68.q_2.trans h106
  have h108 : s.v_Q4s = s.v_QQ := fs.s66.q_4
  have h109 : s.v_R4s = s.v_RR4 := s65.q_3
  have h110 : s.v_R4r = s.v_RR4 := fs.s68.q_4.trans h109
  have h111 : s.v_F1a = s.v_f1 := s65.q_5.trans s64p.q_10
  have h112 : s.v_F1b = s.v_f1 := s65.q_6.trans s64p.q_10
  have h293 : s.v_V4p = s.v_V4s := fs.s68.q_2.trans fs.s67.q_2
  have h294 : s.v_Q4r = s.v_Q4s := fs.s69.q_4
  have h295 : s.v_R4r = s.v_R4s := fs.s68.q_4

  have h456 : s.v_Zst = s.v_ZO := s65.q_9
  have h457 : s.v_zeta_out = s.v_ZO := fs.s74.q_30.trans h456
  have h458 := s63.q_18; rw [← h457] at h458
  have h459 := s63.q_19; rw [← h457] at h459
  have h460 := s63.q_20; rw [← h457] at h460

  exact
    { part_0 :=
        { g_0 := g0, g_1 := g1, g_2 := g2, g_3 := g3, g_4 := g4, g_5 := g5, g_6 := g6, g_7 := g7
          g_8 := g8, g_9 := g9, g_10 := g10, g_11 := g11, g_12 := g12, g_13 := g13, g_14 := g14, g_15 := g15
          g_16 := g16, g_17 := g17, g_18 := g18, g_19 := g19, g_20 := g20, g_21 := g21, g_22 := g22, g_23 := g23
          g_24 := g24, g_25 := g25, g_26 := g26, g_27 := g27, g_28 := g28, g_29 := g29, g_30 := g30, g_31 := g31 }
      part_1 :=
        { g_32 := g32, g_33 := g33, g_34 := g34, g_35 := g35, g_36 := g36, g_37 := g37, g_38 := g38, g_39 := g39
          g_40 := g40, g_41 := g41, g_42 := g42, g_43 := g43, g_44 := g44, g_45 := g45, g_46 := g46, g_47 := g47
          g_48 := g48, g_49 := g49, g_50 := g50, g_51 := g51, g_52 := g52, g_53 := g53, g_54 := g54, g_55 := g55
          g_56 := g56, g_57 := g57, g_58 := g58, g_59 := g59, g_60 := g60, g_61 := g61, g_62 := g62, g_63 := g63 }
      part_2 :=
        { g_64 := g64, g_65 := g65, g_66 := g66, g_67 := g67, g_68 := g68, g_69 := g69, g_70 := g70, g_71 := g71
          g_72 := g72, g_73 := g73, g_74 := g74, g_75 := g75, g_76 := g76, g_77 := g77, g_78 := g78
          g_79 := dM21_0.1, g_80 := dM21_0.2.1, g_81 := dM21_0.2.2.1, g_82 := dM21_0.2.2.2
          g_83 := dM21_1.1, g_84 := dM21_1.2.1, g_85 := dM21_1.2.2.1, g_86 := dM21_1.2.2.2
          g_87 := dM321_0.1, g_88 := dM321_0.2.1, g_89 := dM321_0.2.2.1, g_90 := dM321_0.2.2.2
          g_91 := dM321_1.1, g_92 := dM321_1.2.1, g_93 := dM321_1.2.2.1, g_94 := dM321_1.2.2.2
          g_95 := dM_0.1 }
      g_96 := dM_0.2.1, g_97 := dM_0.2.2.1, g_98 := dM_0.2.2.2
      g_99 := dM_1.1, g_100 := dM_1.2.1, g_101 := dM_1.2.2.1, g_102 := dM_1.2.2.2
      g_103 := h103, g_104 := h104, g_105 := h105, g_106 := h106, g_107 := h107
      g_108 := h108, g_109 := h109, g_110 := h110, g_111 := h111, g_112 := h112
      g_278 := odd_lo20_of_odd s62.q_21
      g_279 := even_of_neg_even s63.q_0 s62.q_11
      g_280 := even_of_neg_even s63.q_1 s62.q_12
      g_283 := mod4_of_signed_mul4 g13
      g_284 := mod4_of_signed_mul4 g14
      g_293 := h293, g_294 := h294, g_295 := h295
      g_456 := h456, g_457 := h457, g_458 := h458, g_459 := h459, g_460 := h460 }

end Fe64.RoundProof
