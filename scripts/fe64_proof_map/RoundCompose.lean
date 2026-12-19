/-
  Lean 4 kernel proof of IronProof's integer composition obligations for
  ironcrypto.ic-ec.fe64.inv.round (all 461 composition postconditions, and
  the precondition of each of its 75 stages).

  The exact target statements live in RoundSpec.lean, which compose_spec.py
  checks byte-for-byte against the pinned IronProof 6d4ccc2 target JSON.
  RoundMatrix, RoundFg and RoundDe prove the goals, each assembling its parts
  of RoundFinalGoals (their headers say which goals), and RoundPre proves
  every stage's precondition from its scope. This file only puts them
  together.
-/
import ComposeLib
import RoundSpec
import RoundPre
import RoundMatrix
import RoundFg
import RoundDe

namespace Fe64

open Fe64.Spec
open Fe64.RoundProof

/-- Every stage's precondition follows from the stages before it. -/
theorem round_stage_obligations (s : RoundVars) : RoundStagePres s :=
  round_stage_preconditions s

/-- The round's composition postconditions follow from the scope of its
    last stage: its own postcondition and those of every stage before it. -/
theorem round_composition (s : RoundVars) (h : RoundFullScope s) :
    RoundFinalGoals s := by
  have fs := unpackFull s h
  have m := proveMatrix s fs
  have fg := proveFg s fs m
  have de := proveDe s fs m fg
  exact
    { part_0 := m.part_0, part_1 := m.part_1, part_2 := m.part_2
      part_3 := fg.part_3, part_4 := fg.part_4, part_5 := fg.part_5
      part_6 := fg.part_6, part_7 := fg.part_7, part_8 := fg.part_8
      part_9 := de.part_9, part_10 := de.part_10, part_11 := de.part_11
      part_12 := de.part_12, part_13 := de.part_13, part_14 := de.part_14 }

end Fe64

#print axioms Fe64.round_stage_obligations
#print axioms Fe64.round_composition
