# Curve25519 inversion in ten rounds

[Fe64.listing_spec](Listing.lean) proves inversion for a model of the
x86-64 stack frame and [Fe64.run_spec](Run.lean) proves it for the
arithmetic model. Both treat the inputs as four unsigned 64-bit
words, clear bit 255 and reduce modulo `P = 2^255 - 19`. For every
input, the output w lies in `[0, P)`. If the reduced input x is zero,
w is zero. Otherwise `w*x % P = 1`.

Both theorems take **only the four inputs**. Lean checks the packed steps,
the limb updates, termination, primality and final normalization. No solver
result, round contract or outside termination estimate is a premise.

The listing check maps the archived v0.11.0 assembly to these operations.
It trusts the Python translation and its interpretation of x86-64 and the
System V ABI. An optional independent check uses [IronProof contracts](Entry.lean)
and their solver evidence. Neither path certifies arbitrary binaries, side
channels or the difficulty of the discrete logarithm problem.

## IronProof's composition obligations

IronProof checks the round as 75 stages of bit-vector queries. Joining the
stages, and the `normalize` and `normalize_range` targets, are integer
(`QF_NIA`) obligations it discharges with a solver. Lean proves them
instead, in Lean core without mathlib:

- [`Fe64.round_composition`](RoundCompose.lean): from the scope of the last
  stage, all 461 composition postconditions of `round`. Its parts are in
  [RoundMatrix](RoundMatrix.lean), [RoundFg](RoundFg.lean) and
  [RoundDe](RoundDe.lean).
- [`Fe64.round_stage_obligations`](RoundCompose.lean): each of the 1,466
  preconditions of the 75 stages, from the stages before it
  ([RoundPre](RoundPre.lean)).
- [`Fe64.normalize_composition`](NormalizeCompose.lean) and
  `Fe64.normalize_range_composition`: the 15 and 42 composition
  postconditions of `normalize` and `normalize_range`.

The statements are in [RoundSpec.lean](RoundSpec.lean) and
[NormalizeSpec.lean](NormalizeSpec.lean). [compose_spec.py](compose_spec.py)
regenerates them from the pinned `6d4ccc2` target JSON and compares them byte
for byte (`check.py --ironproof`), and `check.py` refuses any Lean file here
that contains `sorry`, `admit`, `native_decide`, `bv_decide`, `axiom`,
`implemented_by`, `extern` or `unsafe`. Making a goal false (reversing
`g_200`'s inequality, changing a coefficient of `g_400`, doubling a factor of
normalize's `g_10`) fails the build in the file that proves it.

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

With the raw v0.11.0 Intel assembly, check the listing without an IronProof
checkout or solver logs. The second command is optional and requires Linux
x86-64 and GCC. It assembles and runs the two pinned functions in a
temporary shared library. Both commands check the SHA-256 of the listing.

```console
python scripts/fe64_proof_map/check.py --mathlib ../mathlib4 --listing /path/to/ct-audit.x86_64.intel.s
python scripts/fe64_proof_map/replay.py /path/to/ct-audit.x86_64.intel.s
```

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

To independently replay and LRAT-check the archived v0.11.0 bit-vector queries
using a temporary export of the pinned IronProof commit (`6d4ccc2`) and a local
CaDiCaL solver (WSL Debian `/usr/bin/cadical` on Windows, or `cadical` on Linux):

```powershell
python scripts/fe64_proof_map/certify.py --ironproof $env:IRONPROOF_ROOT --recording $env:FE64_RECORDING
python scripts/fe64_proof_map/certify.py --ironproof $env:IRONPROOF_ROOT --recording $env:FE64_RECORDING --round-queries E:/build/fe64round-work/run3/cache/49f8d7e1fa5f9f5de7175cda2d12440abf4b137f6c80b10a550c506b0179c580.smt2
```

The first command rechecks all 266 caller queries (`a971204e…`). Passing
`--round-queries` (or placing the matching `49f8d7e1….smt2` archive under
`check-cache/`) also rechecks all 1,863 QF_BV stage queries across the 75 round
stages (`9af83c21…`). Both runs enforce the original 256 MiB proof cap and
require no modification to the IronProof checkout.

The environment variables enable the external mutation tests. Only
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
  zero at step 600 for every canonical input. [SignedUnit](SignedUnit.lean)
  proves the `±1` (`Fe64.signed_unit`) and repeated-sign-tail
  (`Fe64.signed_tail`) bit-vector multiplication identities used by the
  private LRAT replay. The checker requires all eight axiom reports to list
  only `propext`, `Classical.choice` and `Quot.sound`.
- [x] [Pairs](Pairs.lean) checks the arithmetic identities for ADD/ADC,
  split shifts, signed multiplication by 128 and unpacking. [Listing](Listing.lean)
  keeps all 21 frame words, including f's initial −19 low limb. It proves
  that each round meets the next call's arithmetic requirements.
- [x] [Suffix](Suffix.lean) proves the caller's range and congruence goals
  for every final d with four reduced low limbs and value in `(-2P, P)`,
  for either sign of f. It accounts for the two 32-bit additions, omitted
  masks, top-bit fold and final conditional subtraction.
- [x] [Native replay](replay.py) matched 3,980 round states and 834 caller
  outputs against the [Rust implementation](../../crates/ic-ec/src/fe64/inv.rs).
- [x] [LRAT replay](certify.py) rechecked all 266/266 archived caller QF_BV
  queries (`71,958,694` clauses, `211,340,871` proof bytes, `4,151,843` steps;
  last proof `151,047,142` bytes, ~144 MiB) and all 1,863/1,863 archived round
  QF_BV stage queries across the 74 non-empty of 75 stages (`16,052,771`
  clauses, `4,525,971,747` proof bytes, `40,331,963` steps; max proof
  `45,550,763` bytes, ~43 MiB), all under the original 256 MiB proof cap
  (`2,129/2,129` QF_BV queries total). Unpatched IronProof `6d4ccc2` had
  stopped at 265/266 caller queries because query 266 exceeded 6,144 MiB.
  Round replay uses sound hypothesis subsetting (`1,840/1,863` queries,
  strictly keeping verbatim hypotheses whose free variables are already in the
  goal and falling back to full hypotheses otherwise).
- [ ] On the IronProof contract path, the `QF_NIA` integer composition queries
  connecting the 75 round stages (426 Z3-proved conclusions and 124 stage
  preconditions, plus 29 `polynorm` normalizations and 6 direct hypotheses)
  and the standalone `normalize`/`normalize_range` archives remain outside
  LRAT certification. Nonlinear integer arithmetic has no clause form to
  replay, so these are not pending work on this path: they are out of its
  reach. They are instead discharged by proof rather than by a solver, in
  Lean: [`Fe64.round_composition`](RoundCompose.lean) and
  `Fe64.round_stage_obligations` for the round, and
  [`Fe64.normalize_composition`](NormalizeCompose.lean) and
  `Fe64.normalize_range_composition` for the other two targets ("IronProof's
  composition obligations", above). What is left unchecked here is a single
  mechanism covering both kinds of query, not the obligations themselves.
  Independently, `Fe64.listing_spec` and `Fe64.callerOutput` prove the full
  21-word stack-frame inversion and caller epilogue directly in Lean without
  solver premises.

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

[`listing.py`](listing.py) checks the remainder of the 212 caller and
1,520 round instructions. It tracks register and stack aliases, connects
the three packed blocks, and checks the scaled matrix product, cancellation
terms and every state store. It pairs low and high halves through ADD/ADC
and the double shifts. The caller epilogue matches four fixed blocks in
`Suffix.lean`. The arithmetic identities in `Pairs.lean` are checked
separately. The Python checker and its correspondence to the Lean model
are outside Lean's kernel. This is a check of one assembly listing, with
the usual calling convention, valid buffers and stack. It does not decode
an executable or formally verify the assembler.

The optional archive check (`check.py --recording`) trusts IronProof's machine
semantics and solver results without rerunning solvers. The separate
[`certify.py`](certify.py) replay independently rechecks all 2,129 archived
QF_BV queries (266 caller + 1,863 round) with CaDiCaL and IronProof's LRAT
checker, trusting IronProof's SMT-LIB reader, bit-blaster (including the
Lean-proved `signed_unit` and `signed_tail` circuits) and LRAT checker, while
leaving the `QF_NIA` integer composition outside LRAT. A different listing
requires fresh evidence.

### Regression checks

The temporary harness prints intermediate registers after each call in a
copy of `inv.rs`. Use public fixtures only. No tracing code enters the
library. The 398 canonical inputs cover zero, both final signs, bit and
limb boundaries and deterministic dense values. Every round is compared
with a full-width integer recurrence and the result with Python's modular
inverse. [Compare](Compare.lean) compares the two Lean models on these
inputs and the 19 remaining 255-bit values, each with bit 255 both clear
and set. For each of the 834 cases, the checker uses the Rust trace for
the reduced input because the private Rust routine expects canonical inputs.
It requires exact agreement on zeta, f, g, d and e at every round and on the
final result.

The negative controls cover a wrong shift, swapped coefficients, missing
sign correction, nine calls, missing or altered solver answers, corrupted
target equations, changed registers, carries and shifts in the assembly,
a coefficient off by P, corrupted query archive digests, invalid certificate
rows and stage-order mismatches, plus a subsetting self-test confirming invalid
goals are still rejected. Separate Lean mutations of a matrix entry,
a polygon vertex, the cancellation constant, a carry, the initial f,
a double shift, output packing and `signed_tail` (dropped carry-in and wrong
shift), plus a Rust mutation dropping `signed_tail`'s carry-in, all failed
their respective proofs or tests.
