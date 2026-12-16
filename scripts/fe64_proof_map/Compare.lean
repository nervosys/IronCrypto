import Run

-- Public inputs only. Use exactly the entry and round from run_spec.
def main : IO Unit := do
  let input ← (← IO.getStdin).readToEnd
  for line in input.splitOn "\n" do
    let s := line.trimAscii.toString
    if s.isEmpty then continue
    let some n := s.toNat? | throw (IO.userError "expected unsigned decimal")
    let x := Int.ofNat n
    let word := fun (i : ℕ) => (x / 2^i) % 2^64
    let mut a := Fe64.loaded (word 0) (word 64) (word 128) (word 192)
    for _ in [:10] do
      a := Fe64.limbRound a
      IO.println s!"{a.s.z} {a.s.f} {a.s.g} {a.d} {a.e}"
    IO.println (Fe64.outputWords (a.s.f / 2^248) a.d)
