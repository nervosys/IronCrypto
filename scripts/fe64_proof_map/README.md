# Curve25519 inversion in ten rounds

[Fe64.run_spec](Run.lean) proves inversion for the executable arithmetic
model in this directory. It treats the inputs as four unsigned 64-bit
words, clears bit 255 and reduces modulo `P = 2^255 - 19`. For every
input, the output w lies in `[0, P)`. If the reduced input x is zero,
w is zero. Otherwise `w*x % P = 1`.

The theorem takes **only the four inputs**. Lean checks the packed steps,
the limb updates, termination, primality and final normalization. No solver
result, round contract or outside termination estimate is a premise.

There is a separate path from the [Rust implementation](../../crates/ic-ec/src/fe64/inv.rs)
to the [recorded contracts](Entry.lean). It uses the archived x86-64
listing, a translation and IronProof's uncertified solver results. The
Lean theorem about the arithmetic model does not certify a binary, other
builds, side channels or the difficulty of the discrete logarithm problem.

## Reproduce

Use an x86-64 host with Rust supporting edition 2024, Python 3.10 or newer,
Lean 4.36.0 and a built [mathlib checkout](https://github.com/leanprover-community/mathlib4/tree/fc4f59e577feb1a4956671bc04ac18aaaf8cd842).
From the IronCrypto root, adjust the paths as needed.

```console
python scripts/fe64_proof_map/check.py --mathlib ../mathlib4
python scripts/fe64_proof_map/test_check.py
```

The first command runs the Rust differential tests, compiles the proofs in
a temporary directory, checks the axiom reports and compares the Lean
and Rust executions round by round.
Use `--lean PATH` to choose the executable. Omit `--mathlib` if
`LEAN_PATH` already includes mathlib and its dependencies. Use
`--rust-only` for the differential tests alone.

To check the external evidence, use a trusted [IronProof checkout](https://github.com/nervosys/IronProof/tree/6d4ccc2498863ba12db45fb35077ff7e365eb850).
The optional recording directory is the archived [v0.11.0 run](https://github.com/nervosys/IronProof/blob/6d4ccc2498863ba12db45fb35077ff7e365eb850/docs/RESULTS.md#L17915-L17945).
It holds the Intel assembly listing, the round and caller plans, the
`check-cache` results for those plans and the logs and traces for
`invert`, `normalize` and `normalize_range`. Those artifacts are outside
this repository. Omit `--recording` to check the target equations and
independent 588-step calculation without the archive.

```powershell
$env:IRONPROOF_ROOT = '../IronProof'
$env:FE64_RECORDING = 'E:/build/ip-fe64-af39363'
python scripts/fe64_proof_map/check.py --mathlib ../mathlib4 --ironproof $env:IRONPROOF_ROOT --recording $env:FE64_RECORDING
python scripts/fe64_proof_map/test_check.py
```

The environment variables enable the two external mutation tests. Only
use trusted checkouts. The harness compiles a temporary Rust program, and
`--ironproof` also executes Python from the sibling repository.

## Verification checklist

- [x] [Entry](Entry.lean) checks reduction, the carry chain, five-limb
  packing, the initial values of d, e, f and zeta, and the signed decoding
  of the final coefficient. The ten uses of the round contract share a
  single sequence of states.
- [x] [Select](Select.lean) proves that the conditional moves and signed
  shifts give the selected transition. The signed control value stays
  between −1−i and −1+i after i steps. [Packed](Packed.lean) checks that
  packed additions and shifts preserve field separation, alignment and
  row bounds. [Product](Product.lean) composes three batches, including
  the wrapped transfers between them.
- [x] [Packed arithmetic](Inverse.lean) turns the seven mask equations per
  step into three integer transitions. With n decisions remaining, the
  low fields agree with f and g modulo `2^n`. Each exact halving costs
  one bit. The proof uses 40 and then 20 bits of the two wrapped shifts.
  The matrix equations extracted from the target give `4 M3 M2 M1`.
- [x] Each round of 60 steps preserves `d*x ≡ f` and `e*x ≡ g` modulo P.
  The two corrected rows can include arbitrary multiples of P. Cancelling
  `2^62` is justified by coprimality. For zero input the proof separately
  tracks the upper-right matrix entry and d.
- [x] Lean checks the Lucas witnesses for P, including their prime factors.
  Every common divisor after the steps divides both inputs. At termination,
  nonzero x therefore gives `|f| = 1`. The final top limb selects the sign
  of d.
- [x] [Compute](Compute.lean) derives the cancellation term, exact
  divisibility and coefficient bounds. [Carry](Carry.lean) checks each
  signed 128-bit accumulator at the shift, the signed 64-bit carries
  and the five-limb result. [Output](Output.lean) checks the two carry
  passes, sign adjustment, canonical output range and four-word packing.
- [x] [Run](Run.lean) connects the executable rounds and output to the
  integer theorem. The equivalence holds over the entire input range.
- [x] [Polygon](Polygon.lean) and [Bound](Bound.lean) prove that g is
  zero at step 600 for every canonical input. The checker requires the four
  axiom reports to list only `propext`, `Classical.choice` and `Quot.sound`.

### Why 600 steps suffice

Scale f and g after n steps by `100000 r^n / P` where `r = 43/32`.
At every return to zeta = −1 the scaled pair lies in a fixed convex
polygon. After k halvings from −1, a swap and k steps back to −1, the
scaled return map sends `(x,y)` to

```text
r (r²/2)^k (y, (t*y - x)/2),    1/2^k ≤ t ≤ 2 - 1/2^k.
```

For k = 0, 1 and 2 the checker tests both endpoints of t on each vertex.
For k ≥ 3 the larger interval [0,2] at k = 3 suffices since `r²/2 < 1`
and the origin belongs to the polygon. Lean checks the finite certificate
by integer determinants. Convexity extends the result to every point and
intermediate t. The vertices were found by iterating the convex hull of
the initial segment, its reflection and their return images at rate 1.345,
then rounding at scale 100000. Only the checked rational inequalities at
rate 43/32 enter the theorem.

Between returns, `Down` undoes the halvings and `Up` bounds all possible
completions of the current return. At step 600 one scaled integer unit
exceeds the polygon's coordinate bound of 150000. The negative-zeta
case therefore forces g to vanish. The other case would force f to vanish,
contradicting its odd parity. This proves sufficiency without claiming a
minimum. IronProof's [588-step enclosure](https://github.com/nervosys/IronProof/blob/6d4ccc2498863ba12db45fb35077ff7e365eb850/docs/RESULTS.md#L17854-L17913)
is an independent, tighter calculation.

### What the recording checks establish

[`mapping.py`](mapping.py) matches every packed transition and batch
boundary, emits the signed matrix expressions checked by Lean, and checks
the full-width row equalities against the very same top-limb carries,
stores, register aliases and caller postconditions. The targets and Rust
source are pinned by SHA-256 after newline normalization.

[`recording.py`](recording.py) checks the published assembly digest and
translates the entry instructions and constant data into the `loaded`
definition in Lean. It matches the 16 instructions of each of the 60
packed steps to a fixed template for `cmovStep`, including the register
rotation and flag consumers. It checks the call sequence, proof plan keys, 75 stage
summaries and all 461 round conclusions. The 296 Z3 confirmations cover
266 caller queries and 15 each for the two normalization targets. They
exclude the reused round proof and integer composition. Two composition
timeouts succeeded on retries of the same formula.

The model works over signed integers at round boundaries. It splits those
values back into radix-2^62 digits, so equivalent encodings such as the
initial modulus with low limb −19 represent the same value. Matrix
products use integer arithmetic with proved bounds. The model abstracts
register allocation, memory and instruction scheduling.

The Python translators and the interpretation of the IronProof targets
are trusted. The archive checker checks consistency of the evidence.
It does not rerun the solvers, verify a proof object for each answer, or
establish that an arbitrary binary satisfies the contracts. A different
listing requires fresh evidence.

### Regression checks

The temporary harness prints intermediate registers after each call in a
copy of `inv.rs`. Use public fixtures only. No tracing code enters the
library. The 398 canonical inputs cover zero, both final signs, bit and
limb boundaries and deterministic dense values. Every round is compared
with a full-width integer recurrence and the result with Python's modular
inverse. [Compare](Compare.lean) executes the Lean model on the same
inputs plus all 19 remaining 255-bit values and five inputs with bit 255
set. The latter use the Rust trace for the corresponding reduced input
because the private Rust function expects canonical inputs. The checker
requires exact agreement on zeta, f, g, d and e at every round and on the
final result.

The negative controls cover a wrong shift, swapped coefficients, missing
sign correction, nine calls, missing or altered solver answers, corrupted
target equations, changed assembly and a coefficient off by P. Separate
Lean mutations of a matrix entry, a polygon vertex, the cancellation
constant, a carry and an output shift failed their respective proofs.
