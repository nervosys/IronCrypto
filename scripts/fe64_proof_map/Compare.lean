import Listing

-- Public inputs only. Check both the arithmetic and stack-frame models.
def main : IO Unit := do
  let input ← (← IO.getStdin).readToEnd
  for line in input.splitOn "\n" do
    let s := line.trimAscii.toString
    if s.isEmpty then continue
    let some n := s.toNat? | throw (IO.userError "expected unsigned decimal")
    let x := Int.ofNat n
    let word := fun (i : ℕ) => (x / 2^i) % 2^64
    let mut a := Fe64.loaded (word 0) (word 64) (word 128) (word 192)
    let mut frame := Fe64.startFrame a.s.g
    for i in [:10] do
      a := Fe64.limbRound a
      frame := Fe64.callRound frame
      let b := frame.read
      unless a.s.z == b.s.z && a.s.f == b.s.f && a.s.g == b.s.g && a.d == b.d && a.e == b.e do
        throw (IO.userError s!"round {i+1} differs on input {n}")
      IO.println s!"{b.s.z} {b.s.f} {b.s.g} {b.d} {b.e}"
    let w := Fe64.suffix frame.f.e frame.d
    unless w == Fe64.outputWords (a.s.f / 2^248) a.d do
      throw (IO.userError s!"outputs differ on input {n}")
    IO.println w
