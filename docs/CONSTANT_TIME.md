# Compiled-code regression checks

Run `python scripts/check-ct.py` from any directory. It builds with a pinned
compiler (see "The pinned compiler", below): install it first with
`rustup toolchain install` run in `scripts/ct-audit`, which adds the nine
targets, x86_64-unknown-linux-gnu, thumbv6m-none-eabi, thumbv7em-none-eabihf,
riscv32imac-unknown-none-elf, aarch64-unknown-linux-gnu, aarch64-linux-android,
x86_64-linux-android, aarch64-apple-ios and aarch64-apple-ios-sim; the last
four are the phones (see "The phones", below). A missing target is an
error. `--target <target>` checks one target. Python uses only its standard
library; the isolated harness depends only on this repository's crates.

The full local gate (`scripts/check.sh`) and the `constant-time` CI job run
the same checker. `--quick` skips these cross-target builds. Compiler upgrades
are checked against these rules rather than a snapshot of instruction counts.
The latest assembly remains in `target/ct-audit/probes/<target>.s` for review.
Each run requests a fresh explicit compiler output, so old dependency-version
artifacts cannot be mistaken for the current build or require a manual clean.
Regression tests place multiple stale passing artifacts beside a current
branching output, and require the branch to be detected. They also reject a
missing current output despite a previous passing result, and propagate
compiler failure. Deliberately replacing the fresh output name with the
previous result's name failed two tests; restoring it passed all eight.

## The pinned compiler

The probe build uses one exact compiler, pinned in
`scripts/ct-audit/rust-toolchain.toml`: rustc 1.100.0 (0ef1bc386 2026-11-09,
LLVM 23.1.5), with the nine targets and `llvm-tools`. The pin is the one the
recordings since 2026-12-03 were read with ("rustc 1.100.0" throughout this
file). The workspace is not pinned and builds with stable; only this harness
is.

What `check-ct.py` reads is what IronProof records, as `.s` and `.ll`, and
proves things about. With a floating toolchain those recordings could not be
reproduced once stable moved: the same commit of this repository would emit
different code. That was the probe-build gap, and the pin closes it for the
compiler; the source is the commit's.

rustup takes a `rust-toolchain.toml` from the current directory, never from a
`--manifest-path`, so `check-ct.py` runs every `cargo` and `rustc` it starts
with `scripts/ct-audit` as the working directory, whichever directory it was
run from. It prints the compiler's `rustc -V` first, so that a recording of
its output names the compiler, and it fails if that is not the pinned release:
`RUSTUP_TOOLCHAIN`, `cargo +toolchain` and a rustc not managed by rustup all
bypass the file, and the check catches them. Install the toolchain with
`rustup toolchain install` run inside `scripts/ct-audit`, which reads the file
and adds its targets and components. Without it, rustup either installs it on
first use or, with `RUSTUP_AUTO_INSTALL=0`, fails naming it.

Checked on 2026-12-05: with `channel` set to 1.97.3, which is not installed,
`check-ct.py` run from the repository root and from outside the repository
both stopped with rustup's "toolchain '1.97.3-x86_64-pc-windows-msvc' is not
installed", and `RUSTUP_TOOLCHAIN=1.98.1` was refused with the pinned version
named. `scripts/test-check-ct.py` holds `check-ct.py` to running its compilers
in `scripts/ct-audit` and to accepting only the pinned version; moving the
build's working directory back to the root, or the sysroot query's, failed
it.

To move the pin:

1. Change `channel` in `scripts/ct-audit/rust-toolchain.toml` and run
   `rustup toolchain install` in `scripts/ct-audit`.
2. Run `python scripts/check-ct.py` on all nine targets. A new compiler can
   change the code, and so the findings, the excused counts and the ceilings.
3. Re-read what changed and record it here with the new version, as the
   sections below record theirs.
4. Tell IronProof: its recordings were taken with the old compiler, and each
   target it proves has to be re-recorded and re-checked against the new
   assembly.

## The object code

What ships is the object the compiler writes, and the text it prints is not
always that object. With the pinned rustc 1.100.0, the probe harness built once
with `--emit=obj` and `--emit=asm` together prints, for 8 of the 329 x86-64
probes, assembly whose instructions are not the object's. IronProof counts the
same build by function rather than by probe and reports 14 of 617, which is not
a disagreement: the six it adds are the `ic_rsa::uint::ifma` `pow_fixed` and
`pow2_fixed` instances, functions in the object that no probe here calls out.
The 8 are the six ML-DSA bit packers (`ct_mldsa_bit_pack_eta2`, `_t0`,
`ct_mldsa_bit_unpack_eta2`, `_t0`, `_y18`, `_y20`) and the zeroing loops of
`ct_p521_adx_mul_scalar` and `ct_p521_adx_table_mul`. In each a loop's counter
is laid out differently: the text counts from 0 and the object from the loop's
first offset, with every displacement rebased to match. The difference is
between what rustc prints and what it writes, not between two builds; the
mechanism is below. IronProof found the same divergence in its own recordings
(its `TRUST.md`, section 19), which is why this check exists.

The cause is in rustc, and IronProof found it: asked for assembly as well as
object code, `rustc_codegen_llvm`'s `back/write.rs` prints the assembly from a
clone of the LLVM module and builds the object from the original, with the
comment "we must clone the module to produce the asm output if we are also
producing object code". `LLVMCloneModule` does not preserve use-list order,
and Loop Strength Reduction reads it, so the two codegen runs agree on the IR
up to LSR and diverge from there. That accounts for the shape of every
difference seen here: a loop's induction variable, and nothing else.

Checked here, not taken on report: in IronProof's reduction of the post-LTO
module for `ct_p521_adx_mul_scalar`, one added `uselistorder` line is the whole
difference between the two inputs, and the assembly `llc` then produces differs
on eight lines -- `mov eax, 16` becomes `xor eax, eax`, `cmp rax, 1240` becomes
`cmp rax, 1224`, and two stores move by 24 bytes. The loop writes the same
memory either way, which is why the constant-time verdicts on these eight
probes carry over. Nothing bounds what the same mechanism does to another
function in another build, which is the reason to keep reading the object
rather than to stop here.

Isolated away from cargo and from LTO, on one function at `-C opt-level=3 -C
codegen-units=1` (rust-lang/rust#168026, which IronProof filed with a
standalone repro): `--emit=asm` alone prints what `--emit=obj` alone writes,
`--emit=obj` alone is identical to the object of `--emit=asm,obj`, and only
`--emit=asm,obj`'s text differs from both. So the object never changes; the
clone only ever affects what is printed, and only when an object is wanted too.

That is also why this audit cannot sidestep the problem by asking for one
output at a time. Cargo requests an object on every build, and `--emit=asm`
without `link` silently skips the fat LTO these probes are built with, so
neither single-output build is the code that ships. An earlier note here
claimed that emitting one at a time gave the same bytes as emitting both, and
read that as evidence the difference was not between builds. The conclusion
was right but the evidence was empty: those builds went through cargo, so the
assembly-only case was really assembly-and-object and agreed with itself.

So on the two x86-64 targets, `x86_64-unknown-linux-gnu` and
`x86_64-linux-android` (`OBJECT_TARGETS`), rustc is not asked for assembly.
The method is IronProof's. The probe build writes the object and, from the same
compile, its bitcode, with `-C llvm-args=-preserve-bc-uselistorder` so that the
order LSR reads is kept; the pinned toolchain's own `llc` prints the text from
that bitcode (`llc_command`). An `llc` whose LLVM version and Rust release are
not the pinned rustc's is refused (`check_llc`). `llc` must be told what rustc
sets on its target machine and does not write in the bitcode: the CPU, the
relocation model, a feature build's features. Those are written down in
`check-ct.py`, not read back from rustc, so the object is what checks them:
`check-ct.py` reads it again, and a probe whose object is not its text fails.

1. `llvm-objdump -dr` from the pinned toolchain's `llvm-tools` disassembles it,
   with its relocations, and `object_assembly` writes that back in the shape of
   the compiler's text: a `.type` and `.size` round each function, a `.Lobj`
   label stands at each branch target, a call or a RIP-relative operand names
   the symbol it is relocated against, and immediates are printed in decimal. A
   branch to an address that is not the start of an instruction is refused.
   An indirect call keeps its operand: the text writes
   `callq *memset@GOTPCREL(%rip)` and the object a `callq *(%rip)` carrying
   that relocation, and rewriting the second to the bare symbol would make a
   direct call of it, which `called` and `forbidden` read differently. Writing
   this check found that mistake in its own converter: three probes
   (`ct_rsa_cios_2048`, `ct_rsa_cios_8192`, `ct_x448_adx_ladder`) were
   reported as differing on that one instruction alone, and did not.
2. The branch, division, call and loop rules (`inspect`), the excuse ceilings
   and the stack-residue rule are read on that text exactly as on the
   compiler's. A finding is reported as `<target> object: ...`.
3. Every probe's instructions in the object must be the text's
   (`code_differs`, which makes equal only what prints differently for the same
   code: labels, number bases, relocated operands, padding). One that differs
   fails, whatever the rules found in it. The vector-register wipe rules depend
   on this most: they read the `#APP` markers round inline assembly, which an
   object does not keep, so they stand for the object only through the text.

The feature builds (`+avx512f`, `+bmi2+adx`) are read the same way for their
probes.

Checked on 2026-12-22, rustc 1.100.0. Probes whose object is not the text read,
with rustc's printed text and with `llc`'s, and 0 failures in every build:

| Build | Probes | rustc's text | `llc`'s text |
|---|---|---|---|
| `x86_64-unknown-linux-gnu` | 329 | 8 | 0 |
| `x86_64-unknown-linux-gnu+avx512f` | 1 | 0 | 0 |
| `x86_64-unknown-linux-gnu+bmi2+adx` | 4 | 2 | 0 |
| `x86_64-linux-android` | 329 | 8 | 0 |

The two under `+bmi2+adx` were `ct_p256_ifma_mul_scalar` and
`ct_p384_ifma_mul_scalar`. The rules excused the same findings, with the same
counts, as they did on rustc's text, in all four builds. On the default
`x86_64-unknown-linux-gnu` build, rustc's text from before the change still
differs from the new object on the same 8 probes, so the comparison has not
gone blind; and the objects from before and after it have the same
instructions in all 329, so asking for bitcode did not change what is compiled.
That comparison was across two worktrees and ignores the crate hashes in symbol
names, which depend on the path.

`scripts/test-check-ct.py` holds the conversion to its shape, refuses a branch
into an instruction, fails any probe whose object differs, requires the object
and the bitcode to have been written, holds `llc` to its options and to the
pinned release, and refuses a build that asks rustc for assembly here; breaking
each of the checks this method added, one at a time, failed it. On 2026-12-21,
planting a `divq` or a `jne` in the rebuilt object text failed the probe it was
planted in.

Not covered: the thumbv6m, thumbv7em, riscv32 and AArch64 targets are still
read as text only. Their objects need converters of their own, for their
syntax and relocations, and have not been compared.

## What it checks

Fifty-one exported probes call the actual implementations on every target,
224 more on x86-64, seven more on aarch64, and 49 more on both 64-bit
architectures (Ed448's thirteen, P-521's six 58-bit field and recoding probes,
the twelve 64-bit NIST probes, `ct_fe51_add`, the eight portable P-256 and
P-384 field probes, and nine 64-bit ML-KEM/ML-DSA encoding probes). That is
324 on each x86-64 target (linux-gnu and Android), 107 on each aarch64 target
(linux-gnu, Android, iOS and the iOS simulator), and 51 on each of the three
32-bit targets: 1,229 gating probe/target checks over nine targets.
Their public sizes and algorithm parameters are fixed; secret inputs remain
runtime arguments.
Release optimization with fat LTO exposes the called implementation inside
each probe. Integer overflow checks are off, as in an ordinary consumer's
release profile; this is not the workspace binary's overflow-checked profile.

- ML-DSA reduction modulo q, power2round, and decompose for both gamma2 values.
- ML-KEM compression at all five widths used by its parameter sets: 1, 4, 5,
  10 and 11 bits.
- ML-KEM's other scalar helpers that see secrets: centered binomial
  sampling a word at a time for eta 2 and 3, the twelve-bit field
  reduction modulo q, packing and unpacking eight twelve-bit fields, and
  Barrett and Montgomery reduction.
- FrodoKEM's helpers that see secrets: the CDT sampler, which compares
  against every bound of the table every time (six for FrodoKEM-1344, ten
  for -976, twelve for -640: `ct_frodo_sample`, `_976`, `_640`) and applies
  the sign with arithmetic; the decoding of one entry of M = C - B'S into
  four, three or two message bits (`ct_frodo_decode`, `_976`, `_640`); and
  decapsulation's comparison of the ciphertext with its re-encryption,
  folded into the choice between k' and the rejection value s, on eight
  entries (sixteen packed bytes, or fifteen for FrodoKEM-640's 15-bit
  entries: `ct_frodo_verify_select`, `_640`). eFrodoKEM shares every one of
  these with the salted set of its size. The matrix products themselves are not
  probed: their loops run over public dimensions and index only by them. The probes call the real `kem::verify`, `select_key`, `sample` and
  `decode_coeff`, but on small instances (`verify` on eight entries). The
  copy compiled inside decapsulation, on 10,752 entries and possibly
  vectorized, and the sampler inlined into `NoiseStream` are different
  compiled copies of the same source, which the audit does not read directly.
- ML-KEM-1024 + FrodoKEM-1344-SHAKE + ECDH P-384
  (`ic_hpke::mlkem1024_frodokem1344_p384`) adds no probe. Its own code handles
  secrets only by copying them between fixed offsets and feeding them, whole
  and in a fixed order, to SHA-512, whose compression is probed above; every
  operation that computes on a secret is a component's, audited as that
  component: ML-KEM-1024's, FrodoKEM-1344's helpers, and P-384's scalar
  multiplication and point validation. Nothing in the module branches on or
  indexes by a secret; the one branch on its inputs, refusing a P-384 point
  that is not uncompressed or not on the curve, depends on public bytes.
- Core 8-, 32- and 64-bit selection; four-byte equality, zero checking,
  big-endian ordering, conditional copy and swap; one-byte hex encoding,
  three-byte Base64 encoding, and padded and unpadded Base64url encoding and
  decoding (`ct_base64url_encode`, `ct_base64url_decode`,
  `ct_base64url_encode_nopad`, `ct_base64url_decode_nopad`).
- P-256 field and scalar operations: reduction from bytes, addition,
  subtraction, multiplication, negation, conditional move, equality and
  parity, each from and back to bytes. Hashing to the curve, the OPRF,
  ECDH and ECDSA are built from these. All five targets gate; on the
  32-bit ones a few findings are excused by rule, as described below.
- Ed25519 scalar arithmetic modulo L: the reduction of a 512-bit value, which
  makes the secret nonce from a hash and finishes `S`, and `a * b + c`, which
  is `S`. Straight-line on all five targets; see "Ed25519 scalar reduction"
  below. On x86-64 these are the 64-bit Barrett form, elsewhere the portable
  21-bit fold; see "Ed25519 signing on AVX2".
- Ed448 signing on x86-64 and aarch64 only: the field's multiplication,
  squaring, inversion (`ct_ed448_fe_invert`, plus the underlying 64-bit
  Bernstein-Yang divsteps kernel `ct_safegcd_invert_448`) and encoding, the
  table read and the recoding of the secret nonce, the mixed addition and the
  doubling, the windowed multiplication, and the scalar arithmetic modulo L.
  See "Ed448 on the 64-bit targets" and "Wave 2/3 remaining kernel probes"
  below, which says why the 32-bit targets are not covered.
- On x86-64 only, the Curve25519 backends that exist only there: the
  MULX/ADX field's multiplication, squaring, addition, subtraction,
  multiplication by 121666 and divstep inversion, each from and back to
  bytes; X25519's ladder step and its doubling alone on it; signing's
  table read and group operations on it; and
  the AVX-512 IFMA four-lane ladder step, table selection, mixed addition,
  doubling, negation, and eight-lane dual-accumulator basepoint kernel
  (`ct_f51x4_mul_base_dual`). See "Curve25519 on x86-64" and "Wave 3 EC/IFMA
  kernels and compiled-code probes" below. (Negation serves
  only verification, on public data; its probe exists so that IronProof can
  read the compiled kernel.)
- On x86-64 only: P-256's field multiplication and squaring on
  MULX/ADCX/ADOX, and the doubling, addition and mixed addition that are
  each one block of that assembly (`ct_p256_fp_mul_adx`,
  `ct_p256_fp_square_adx`, `ct_p256_point_double_adx`,
  `ct_p256_point_add_adx`, `ct_p256_point_add_affine_adx`), and the
  field's addition, subtraction, and multiplication and squaring without
  ADX, on words (`ct_p256_fp_add_words`, `ct_p256_fp_sub_words`,
  `ct_p256_fp_mul_plain_words`, `ct_p256_fp_square_plain_words`): the
  same assembly the byte-level probes reach,
  without the Montgomery conversions around it, so that IronProof can
  state the kernel alone. The common
  P-256 probes are built without `std`, so there is no run-time detection
  and they compile to the baseline `mul`/`adc` assembly; these name the
  other sequences directly. Likewise P-384's: the field's multiplication
  and squaring specialised to its prime, the scalar ring's multiplication,
  and the same three point formulas (`ct_p384_fp_mul_adx`,
  `ct_p384_fp_sqr_adx`, `ct_p384_fn_mul_adx`, `ct_p384_point_double_adx`,
  `ct_p384_point_add_adx`, `ct_p384_point_add_affine_adx`). And P-521's
  field multiplication and squaring, reduced by its Mersenne prime, on
  words (`ct_p521_fp_mul_words`, `ct_p521_fp_square_words`); they are
  64-bit only, so they are read here with the rest. P-521's 58-bit field,
  ECDH's multiplication on it, and its canonical 87-digit 6-bit recoding
  (`ct_p521_58_mul`, `ct_p521_58_square`, `ct_p521_58_double`,
  `ct_p521_58_add_affine`, `ct_p521_58_mul_scalar`, `ct_p521_digits6`) are read
  on both 64-bit targets, and on x86-64 its AVX2 affine generator-table scan
  (`ct_p521_adx_scan_affine`, also `STACK_CLEAN`), full 87-window fixed-base
  MULX/ADX table multiplication (`ct_p521_adx_table_mul`), and four-lane
  AVX-512 IFMA field multiplication, window selection and variable-base scalar
  multiplication (`ct_p521_ifma_mul4`, `ct_p521_ifma_select`,
  `ct_p521_ifma_mul_scalar`); see "P-521 on a 58-bit field", "Wave 3
  EC/IFMA kernels and compiled-code probes", and "Wave 2/3 remaining kernel
  probes" below.
- On both 64-bit targets, the divsteps inversions of P-384's field and
  scalar ring (`ct_p384_fp_invert`, `ct_p384_fn_invert`, the last the ECDSA
  nonce's since 2026-12-07) and P-256's field and scalar ring
  (`ct_p256_fp_invert`, `ct_p256_fn_invert`, the last the ECDSA nonce's),
  on the integer as the field or ring gives it to them: on x86-64 the steps
  are assembly (`safegcd_x86`), on aarch64 `safegcd`'s Rust `divstep` and
  `hdstep`. On x86-64 only, P-521's (`ct_p521_fp_invert`,
  `ct_p521_fn_invert`); on aarch64 its portable steps are read inside
  `ct_p521_58_mul_scalar`. They exist on 64-bit targets only. See "P-384
  specialised to its prime" and "NIST probe gaps and the scan masks" below.
- On both 64-bit targets, the generic curves' incomplete additions on
  P-256, each selecting its result by two identity masks behind register
  barriers: `Point::add_unequal` (`ct_p256_add_unequal`), the generic
  multiplication's, and `Point::add_affine_unequal_or_keep`
  (`ct_p256_add_affine_or_keep`), the generator table's and a prepared
  key's. See "NIST probe gaps and the scan masks" below.
- On x86-64 only, ChaCha20's sixteen-block AVX-512 keystream over one
  group and over two (`ct_chacha20_zmm_group`, `ct_chacha20_zmm_groups2`),
  Poly1305's four-lane AVX2 step and the
  lanes' final multiplication and folding (`ct_poly1305_avx2_step`,
  `ct_poly1305_avx2_finish`), and its eight-lane AVX-512 IFMA run
  (`ct_poly1305_ifma`). See "ChaCha20 and Poly1305 on x86-64" and
  "Poly1305 on AVX-512 IFMA" below.
- On x86-64 only, RSA at 2048 bits: the windowed exponentiation's table
  read (`ct_rsa_select_2048`, and from 32 entries `ct_rsa_select32_2048`),
  and the three Montgomery products -- on MULX/ADCX/ADOX by one level of
  Karatsuba (`ct_rsa_adx_mont_mul_2048`, and its square
  `ct_rsa_adx_mont_sqr_2048`), on AVX-512 IFMA (`ct_rsa_ifma_amm_2048`) and
  the portable CIOS (`ct_rsa_cios_2048`); at 1536 bits the MULX/ADCX/ADOX
  eight-word blocks (`ct_rsa_adx_mont_mul_1536`, `ct_rsa_adx_mont_sqr_1536`);
  at 1024 bits the straight-line product and square
  (`ct_rsa_adx_mont_mul_1024`, `ct_rsa_adx_mont_sqr_1024`); and the AVX2
  table read from 32 entries at each prime width
  (`ct_rsa_select32_avx2_1024`, `_1536`, `_2048`); and at 8192 bits, the
  128-word capacity, the portable table read (`ct_rsa_select_8192`) and
  CIOS product (`ct_rsa_cios_8192`). The loops over the width are excused by
  the x86-64 counter-loop rule, per probe, up to a ceiling. See "RSA from
  4097 to 8192 bits" below.
  See "Loops on x86-64", "RSA on MULX/ADX in eight-word blocks" and
  "RSA-4096's primes by Karatsuba" below.
- On x86-64 only, RSA's whole exponentiation on AVX-512 IFMA, from the
  modulus, base and secret exponent to the reduced result, at 1024 bits
  (`ct_rsa_ifma_pow_1024`, each of RSA-2048's two CRT exponentiations), 1536
  bits (`ct_rsa_ifma_pow_1536`, each of RSA-3072's) and 2048 bits
  (`ct_rsa_ifma_pow_2048`, RSA-2048's modulus), and both of RSA-2048's
  CRT exponentiations at once on the dual kernel (`ct_rsa_ifma_pow2_1024`):
  under the same rule, with no branch but a loop's own counter. See "The
  IFMA exponentiation" and "The dual IFMA exponentiation" below.

- On both 64-bit targets, a secret digit's read of a window into the
  caller's entry: a prepared P-384 public key's in ECDH
  (`ct_p384_comb_select`, x86-64 only until 2026-12-05), the P-256
  generator table's (`ct_p256_table_select`) and the Jacobian windows of
  P-256 and P-384 (`ct_p256_window_select`, `ct_p384_window_select`), each
  a masked read of every entry and the negation in place. These four must
  also leave their frames clean (`STACK_CLEAN`). See "Prepared ECDH public
  keys" and "The selects' entry and sign, into the caller's memory" below.

- On x86-64 only, the multiplications on MULX/ADX without IFMA: the
  doublings in place (`ct_p256_point_double_in_place_adx`,
  `ct_p384_point_double_in_place_adx`) and one digit's addition in each --
  the entry's read, the formula and the masks after it
  (`ct_p384_ladder_add`, `ct_p256_ladder_add`, and the generator table's
  `ct_p256_table_add`), and the start of P-384's, the top digit's read and
  its zero-digit select (`ct_p384_mul_scalar_start`). See "P-256 and P-384
  without IFMA, on one buffer" below.

- On x86-64 only, on AVX2, P-256's generator table scan
  (`ct_p256_scan_avx2`), SHA-512's compression (`ct_sha512_avx2_compress`,
  and the same source compiled with BMI1 and BMI2,
  `ct_sha512_avx2_bmi2_compress`; two blocks at once, both schedules in
  `ymm` registers and `W + K` stored and wiped,
  `ct_sha512_avx2_bmi2_compress2`; and the AVX2+BMI2 one-shot SHA-512 and
  secret-key HMAC-SHA-512 kernels `ct_sha512_digest_bmi2`,
  `ct_hmac_sha512_one_shot_bmi2`, `ct_hmac_sha512_finish_bmi2`) and
  ML-KEM's routines that see secrets (`ct_mlkem_avx2_*`, eleven; generated
  assembly since 2026-12-03). See "ML-KEM, P-256's table scan and SHA-512 on
  AVX2", "ML-KEM's AVX2 kernels as generated assembly", and "Wave 2/3
  remaining kernel probes" below.
- On x86-64 only, on AVX2, ML-DSA's NTT, inverse NTT and pointwise products
  (`ct_mldsa_avx2_*`, four), and signing's rounding and bound checks
  (`ct_mldsa_avx2_reduce`, `_w1_32`, `_w1_88`, `_z`, `_r0_32`, `_r0_88`,
  `_hint_32`, `_hint_88`). See "ML-DSA on AVX2" below.
- On x86-64 only, Argon2's compression function on AVX2, writing and XORing
  (`ct_argon2_avx2_compress`, `ct_argon2_avx2_compress_xor`). See "Argon2 on
  AVX2" below.
- On x86-64 only, the AES-NI backend at AES-256, one block each way, a batch
  of eight and counter mode over one (`ct_aes256_aesni_encrypt`, `_decrypt`,
  `_encrypt8`, `_ctr8`), and AES-GCM's short path: a 31-byte message with 13
  bytes of AAD, sealed and opened (`ct_gcm_short_seal`, `ct_gcm_short_open`).
  See "AES-NI and AES-GCM's short path" below.
- On x86-64 only, AES-NI key expansion at each key length, the encryption
  round keys and the inverse cipher's through `AESIMC`, written into the
  round-key storage (`ct_aes128_aesni_expand`, `ct_aes192_aesni_expand`,
  `ct_aes256_aesni_expand`): one straight-line assembly block each
  (`aes/x86_keyexp.rs`), with `AESKEYGENASSIST`'s round constant an
  immediate. Each must also end by zeroing the vector registers it named
  (`X86_WIPED`).
- On x86-64 only, AES-GCM's eight-block (AES-NI, `PCLMULQDQ`) and
  sixteen-block (VAES, `VPCLMULQDQ` on `ymm`) loops at AES-256: sealing and
  opening a fixed three groups (`ct_gcm_clmul8_seal`, `ct_gcm_clmul8_open`,
  `ct_gcm_vaes256_seal`, `ct_gcm_vaes256_open`), a one-group message
  (`ct_gcm_clmul8_group`, `ct_gcm_vaes256_group`), and the twist of a power
  of `H` at key setup (`ct_gcm_twist`). See "AES-GCM on x86-64" below.
- On x86-64 only, the 512-bit VAES and `VPCLMULQDQ` mode kernels
  (`ic-cipher/src/modes_x86_asm.rs`) at AES-256, two 512-byte groups each:
  counter mode on SP 800-38A's counter and on AES-GCM-SIV's
  (`ct_aes256_vaes512_ctr`, `_ctr_le32`), XTS each way (`_xts_encrypt`,
  `_xts_decrypt`), CBC decryption (`_cbc_decrypt`), and POLYVAL over two
  256-byte groups (`ct_polyval_vpclmul512`). Each loop's only branch is the
  `dec`/`jnz` back edge over the public group count, excused once
  (`X86_EXCUSE_CEILINGS`), and each ends in `vzeroall` (`X86_WIPED`). A
  `_g1` form of each (`ct_aes256_vaes512_ctr_g1` .. `ct_polyval_vpclmul512_g1`)
  runs the same asm block over one group, the count the constant 1, so the
  loop has a fixed trip count for IronProof before it has a loop invariant
  for the all-count form; registered under the same rules.

- On x86-64 only, P-256's and P-384's point formulas on AVX-512 IFMA, each
  one generated block of assembly -- doubling, addition, mixed addition,
  the four-lane mixed addition, and the conversions into and out of the
  lane form (`ct_p256_ifma_double` .. `ct_p256_ifma_to_fp4`, and the same
  seven for P-384) -- the secret digit's read of a window of lane vectors
  (`ct_p256_ifma_select`, `ct_p384_ifma_select`), and the reduction of a
  converted coordinate below p (`ct_p256_ifma_from_limbs`,
  `ct_p384_ifma_from_limbs`). See "P-256 and P-384 on AVX-512 IFMA" below.
  `X86_ONLY` in the checker requires all of these on that target and no other.

- On aarch64 only, the ARMv8 backends behind `aarch64-crypto`: AES-256 one
  block each way and a batch of four, each after the key load
  (`ct_aes256_armv8_encrypt`, `ct_aes256_armv8_decrypt`,
  `ct_aes256_armv8_encrypt4`), the `PMULL` GHASH multiply and its
  eight-block absorb (`ct_ghash_pmull_mul`, `ct_ghash_pmull_absorb8`), and
  SHA-256 and SHA-512 compression (`ct_sha256_armv8_compress`,
  `ct_sha512_armv8_compress`). Their loops over blocks are excused by the
  AArch64 counter-loop rule, per probe, up to a ceiling. `AARCH64_ONLY`
  requires them on that target and no other. See "The ARMv8 backends"
  below.

Every expected symbol must have a complete, nonempty ELF assembly body.
Branches and integer division/remainder instructions are rejected, and on
x86-64 the vector sign-mask moves (`movmskps`, `movmskpd`, `pmovmskb` and
their VEX forms), with no excuse ("Vector sign-mask moves, rejected"). A call or
tail call into a function whose body is in the same assembly is followed,
and that body is held to the same rules, recursively; a finding there is
reported against the probe. A call to anything else -- a runtime-library
routine, a register -- is rejected, so an uninlined function cannot pass by
hiding its instructions outside what the checker reads. Unsupported targets, missing
symbols and missing requested assembly output fail rather than silently reducing
coverage. If a compiler merges symbols, review the output and adapt the parser;
do not remove a probe merely to make it pass.

## What it does not establish

This is a regression check on these compiled probes, not a proof of constant
time for entire algorithms. Other optimization profiles, callers, compiler
versions and CPUs can generate different code. ARM predicated instructions are
not branches and are permitted. The checker does not establish their timing,
track secret-dependent memory addresses, or measure instruction latency.
Encoding probes do not automatically detect a return to lookup tables.
The four-byte helper probes do not cover all buffer lengths or loop forms.
On x86-64 the rules are read on the object code as well as on the text the
compiler prints ("The object code"); on the other targets, on the text alone.

Decoding, KWP authentication, coefficient sampling, signing rejection loops,
curve arithmetic and other functions are outside this gate, and so is RSA's
exponentiation as a whole on the portable and MULX/ADX paths; their products and
table read are probed (see "Loops on x86-64"). On AVX-512 IFMA the whole
exponentiation is probed, at 1024 and 2048 bits ("The IFMA exponentiation"). Some of their
branches are permitted because the inputs are public or because the standard
allows the rejection to be observable. Extending coverage needs explicit rules
for each such case rather than a blanket branch-count allowance.

Assembly review and statistical timing measurements remain necessary. No M0,
M4 or RISC-V hardware timing measurements were performed for this change.

Subsequent [host diagnostics](timing/2026-09-29-host/README.md) exercised the
existing timing suite and added batched ML-DSA rounding and ML-KEM compression
targets. Their positive controls worked and the kernel targets stayed below
the suspicious threshold in two runs. CPU load was 79–100%, so these results
do not close the quiet-hardware or embedded-timing gaps.

## The first regression found

On 2026-09-29, rustc 1.98.1 with LTO emitted seventeen conditional branches
across the Cortex-M0 probes for ML-KEM compression and ML-DSA reduction and
decomposition. Their source masks were turned back into conditional choices.
The gate rejected that output before the fixes were made.

The affected operations now hide the operand's range before sign extraction
and the mask's range afterwards with `core::hint::black_box` (ML-DSA's, since
2026-12-05, with the register-only `ic_core::ct::value_barrier`; see
"Register-only value barrier"). An output-only
barrier was tried and still branched while constructing the mask. The final
original thirteen probes have no forbidden instructions on any of the four targets.
Numerical correctness is checked independently by the existing exhaustive
comparisons and published vectors. This is evidence for the tested build,
not a guarantee about future compilers or all call contexts.

Both fixes were deliberately broken by removing the input barrier while
keeping the output barrier. The gate failed on the ML-DSA decomposition probes
and the ML-KEM compression probes, respectively. Both files were restored and
all four targets passed again. Parser tests independently check conditional
branches, division, calls, missing symbols and incomplete function bodies.

## Core mask regression

On 2026-09-30 six additional probes exercised core helpers. The Cortex-M0
build branched on the flag while constructing `Choice::mask` in byte
selection, four-byte conditional copy and four-byte conditional swap. The
existing barrier followed negation, so it could not prevent the optimizer
from branching before the barrier. An input barrier before negation fixes
these tested paths; the output barrier remains.

Removing the input barrier deliberately reproduced all three forbidden
branches. Restoring it passed all nineteen probes on all four targets.

## ML-KEM decode regression

On 2026-10-13 seven probes were added for the ML-KEM helpers the AVX2 work
rewrote or newly relied on. The first run failed on Cortex-M0: the twelve-bit
reduction `reduce_12`, which a decapsulation key's secret vector passes
through, compiled its sign mask into a comparison and `blo`. It replaced a
`% q` that had no probe at all. The same input and output barriers as
`compress` fixed it, and all twenty-six probes then passed on all four
targets.

The AVX2 forms of these routines (`ic-mlkem/src/avx2.rs`) were outside this
gate until 2026-11-04; see "ML-KEM, P-256's table scan and SHA-512 on AVX2".
Each is compared exactly against the scalar form on every input the tests reach.
The functional test checks masks, byte selection and four-byte copy/swap for
all 256 flag inputs, including noncanonical nonzero values. This adds
compiler regression coverage, not hardware timing evidence or a guarantee
for all buffer sizes and callers.

## P-256 field and scalar, 2026-10-12

Sixteen probes were added for the P-256 field and scalar operations, which
hashing to the curve (RFC 9380) and the OPRF (RFC 9497) apply to values
derived from a password or a server key. The checker learned to follow calls
into bodies in the same file, since LLVM left `from_bytes_reduced` and
`from_mont` uninlined and the old rule rejected every call outright.

On x86-64 the one remaining finding was a branch in `from_be_bytes`: a byte
loop, its count fixed at 32. It was rewritten to read whole 8-byte words, as
`to_be_bytes` now writes them, and every P-256 probe has no forbidden
instruction on x86-64, where they gate. The byte form of `to_be_bytes` also
shifted a u64 by a variable amount, which 32-bit RISC-V compiles to a branch
on whether it reaches 32: an index, not a secret, but now gone.

On the three 32-bit targets the P-256 probes leave findings the checker
would reject. Each was read on 2026-10-12, with rustc 1.99.0:

- Cortex-M4: one `bne.w` per function, after `subs r1, #1` on a counter
  spilled to the stack: the Montgomery multiplication's word loop.
- RISC-V: one `bne` per function, comparing a pointer with a fixed stack
  address, the same loop; and a `memset` of a constant 40 bytes.
- Cortex-M0: `beq`/`b` after `cmp r1, #32` on a counter stepping by 8, the
  same loop; and `__aeabi_lmul`, the runtime library's 64-bit multiply,
  which M0 needs for every 32x32 product.

None branches on a field element.

### How they gate, 2026-10-12

They were first left ungated, because a text check cannot tell a loop
counter from a secret and allowing a branch count would be the blanket
allowance this gate exists to refuse. They gate now, on all three targets,
without one:

- **`__aeabi_lmul` is read, not trusted.** The checker disassembles it from
  the toolchain's own `compiler_builtins` for Cortex-M0, with `llvm-objdump`
  from `rustup component add llvm-tools`, and holds that body to the same
  rules as a probe. In rustc 1.99.0 it is straight-line `muls`, `adds` and
  `adcs`. A routine is followed this way only where `VERIFIED_EXTERNAL`
  names it for that target, and without the tools the check fails rather
  than skips. Its timing is then the multiplier's, which on Cortex-M0 is fixed
  per implementation, not per operand; that last step is a statement about
  the core, not something the gate checked.
- **The rest is excused by rule, not by text.** Each rule is about the
  instructions around the finding: a conditional branch whose flags come from
  `subs rN, #imm`, or from `cmp rN, #imm` directly after `adds rN, #imm` on
  the same register (a counter stepped by a constant); an unconditional jump
  to a local label; on RISC-V, a branch against a bound computed as `sp` plus
  a constant, and a `memset` whose length is loaded as a constant into a
  destination on the stack. `cmp r0, #0; bne`, `subs r0, r0, r1; bne`, a
  branch between two registers, or a `memset` of a computed length matches
  none of them. Rules apply only to the P-256 probes, only on the target
  each was reviewed for.
- **Each rule has a ceiling**, the number of findings it excused when they
  were read (`EXCUSE_CEILINGS`, counted per probe, so a loop in a shared
  `from_mont` counts once for each probe that reaches it). A rule that excuses
  more fails the gate: a new loop that resembles the old ones is read before
  it is accepted, not after.

Turning `select_ct` into a branch on its mask failed every target: 32
findings on x86-64, 303 on Cortex-M0, which also exceeded its jump ceiling,
48 on Cortex-M4 and 52 on RISC-V. It was restored and all four pass.

A counter rule is a pattern, not a proof that the register is a counter:
`subs rN, #1; bne` on a secret-derived `rN` would match it. What closes that
is the ceiling, which means any such branch has to arrive as part of a change
that someone then reads, and the review recorded above.

Not probed: BLAKE2s and BLAKE3's portable compression, whose round loops
stay rolled on some targets; BLAKE3's AVX2 kernel is probed, below
("BLAKE3 on eight chunks"). Both are additions, rotations and XORs with no table and no
secret-dependent branch, by construction. Not probed because they are not
constant time by design: bcrypt, scrypt and yescrypt read memory at
password-derived indices, as the ontology records.

## Ed25519 scalar reduction, 2026-10-13

Valgrind (docs/CTGRIND.md) found that `scalar::conditional_subtract_l`, in
source a borrow turned into a mask, compiled under LTO on x86-64 to `js` on
the sign of the top limb's difference: a jump on whether the secret nonce or
S was at least L, nine of them per signature. No probe covered it.

`ct_ed25519_reduce_wide` and `ct_ed25519_mul_add` do now. On the unchanged
source the first run failed x86-64 with those `js` and with the loops LLVM had
left rolled -- public counts, but a rolled loop is a jump this checker cannot
tell from a secret one. The fix has two parts:

- **Barriers.** The borrow passes through `black_box` before it becomes a
  mask, and the mask through another after, as `Choice::mask` does. Removing
  just those two, with everything else below kept, fails every target: 10
  findings on x86-64, 14 on each Cortex-M, 10 on RISC-V.
- **Straight-line code.** The fold rounds, the folding positions, the carry
  passes and the unpacking are written out with literal indices; `c` enters
  `mul_add` as the product's initial value instead of through a byte-wise
  carry loop; and the result is packed into words directly instead of
  through a zeroed buffer, which on the 32-bit targets was a `memset` call.

What remains is one shape on Cortex-M0: an unconditional `b` over a literal
pool -- Thumb-1 loads 32-bit constants from memory beside the code, and the
compiler parks a pool mid-function and jumps over it to the next instruction.
The rule `literal-pool jump` excuses exactly that: a `b` to a local label
reached from the jump through nothing but `.LCPI` labels, alignment and data
directives. It applies to these two probes only, on Cortex-M0, with a ceiling
of 12, the count read on 2026-10-13 with rustc 1.99.0. `test-check-ct.py`
holds it to excusing that shape and not a jump over code, a conditional jump
over a pool, a jump to another label, or the same jump in another probe.

Valgrind on Ed25519 signing reports 9 secret-dependent branches before and 0
after. It sees the portable field only: Valgrind does not report ADX in
CPUID, so the x86-64 MULX/ADX field is not selected under it.

## Curve25519 on x86-64, 2026-10-13

X25519 and Ed25519 now run, where the CPU has the instructions, on a field
of four 64-bit limbs whose multiplication is `MULX`/`ADCX`/`ADOX` assembly
(`ic-ec/src/fe64.rs`), and where it also has AVX-512 IFMA on four field
elements at once (`ic-ec/src/f51x4.rs`). Thirteen probes cover them, on
x86-64 only because that is the only target they compile for;
`check-ct.py` requires them there (`X86_ONLY`) and nowhere else, and its
tests check both halves of that.

They are constant time by construction rather than by barrier: the field
operations and X25519's ladder step are assembly with no branch in them, the
carry folds are `sbb`/`and` masks inside it, the ladder's selection is
`CMOV`, the divstep inversion's steps are `.rept` blocks of masks and
`CMOV` in ten calls written out (590 then; 600 in packed batches since, see
"Curve25519 without AVX-512"), and the IFMA code is vector instructions
selected by blends under masks. Where Rust computes a mask from a secret
bit, it goes through `fe64::mask`, a one-instruction `neg` in an assembly
block the optimiser cannot see into -- `nomem`, unlike `black_box`, whose
memory clobber cost the ladder a spill of every live value.

All thirteen pass. Replacing the masked final subtraction in the four-limb
field's reduction to bytes with an `if` on the same comparison fails every
probe that reaches it with `js` on x86-64; restored, they pass. The probes
read compiled code; whether the CPU's `MULX`, `ADCX`, `ADOX`, `CMOV` and
`VPMADD52` take the same time for all operands is a statement about the
hardware, not something the gate checked.

Not probed: the full scalar multiplications, whose loops over public counts
stay rolled; and verification, which is variable time by design on public
data. (Signing's table read on the MULX/ADX field was not probed either,
being Rust over the `std` tables; it is now an assembly block, probed below.) Valgrind (docs/CTGRIND.md) cannot see these backends either: it does
not report ADX or AVX-512 in CPUID, so under it the portable field runs.

The `ic timing` targets `hash-to-curve` (a fixed versus a random password),
`oprf-evaluate` (two server keys), `blake2s-keyed` and `blake3-keyed` (a
fixed versus a random key) were added and run on 2026-10-12 on a development
machine that was not quiet: |t| was 1.79, 0.91, 3.11 and 3.19, against 1686
for the positive control in the same session. That is no evidence of
leakage on that machine, not a proof of its absence.

## Curve25519 without AVX-512, 2026-10-13

The MULX/ADX field's signing table read, X25519's doubling step and the
field inversion changed (CHANGELOG.md, 0.3.1). Two probes are new:

- `ct_ed25519_fe64_select`: `fe64::edwards::select`, the scan of a window's
  eight entries by the secret digit. Every entry is read, the one wanted kept
  by `CMOV` on a comparison of the magnitude with its index, and the sign
  applied by `CMOV` too. It replaces `Window::select` in Rust on this field,
  which the gate could not read.
- `ct_x25519_fe64_double`: `fe64::ladder_double`, the ladder's doubling
  alone, which the clamped ladder runs at bit 254 and at bits 2 to 0.

`ct_fe64_invert` reads the new inversion: 600 divsteps in thirty `.rept`
blocks of twenty, on words packing `f` or `g` with their row of the
transition matrix, every choice a `CMOV`; the unpacking and the products
of the three batches' matrices are arithmetic.

Breaking them: a `test rcx, rcx; jz 2f; nop; 2:` inserted at the top of the
select's assembly fails `ct_ed25519_fe64_select` with `je`; the same in the
doubling's fails `ct_x25519_fe64_double`; in the divsteps' `.rept` body it
fails `ct_fe64_invert`. Restored, all pass.

Probe count: thirty-six on x86-64 alone, where there were thirty-four. All
eighty pass on x86-64, and the forty-four on each 32-bit target are
unchanged: 80 + 3 x 44 = 212 gating probe/target checks. Valgrind
(docs/CTGRIND.md) runs none of this: it reports no ADX, so the portable
field runs under it.

## Ed25519 signing on AVX2, 2026-10-14

Signing without AVX-512 IFMA changed twice (CHANGELOG.md, 0.3.1): the
basepoint multiplication on the MULX/ADX field now takes signed radix-32
digits against sixteen-entry windows, read in vector registers inside the
additions, where the CPU has AVX2; and on x86-64 the scalar arithmetic
modulo L runs on four 64-bit limbs, by Barrett's method. Three probes are
new, on x86-64 only:

- `ct_ed25519_fe64_scan`: `fe64::edwards::scan`, the read of two secret
  digits' entries from one window. Every entry is loaded, each half's kept by
  `VPBLENDVB` under a mask from comparing its magnitude with the entry's
  index; a negative digit swaps two elements by masked `XOR`s and negates the
  third by subtraction and `CMOV`.
- `ct_ed25519_fe64_madd_ext2_scan`: `fe64::edwards::madd_ext2_scan`, the
  same read placed inside the two interleaved mixed additions of a step.
- `ct_ed25519_digits32`: the secret scalar's radix-32 recoding. As loops,
  the field extraction and the carries stayed rolled and failed this probe
  with `jne`/`je`/`jmp` on the loop counters; they are written out with
  literal indices, as the portable reduction's steps are, and pass.

`ct_ed25519_reduce_wide` and `ct_ed25519_mul_add` keep their names and read
the 64-bit code on x86-64 and the portable code on the other four targets.
The 64-bit form's final choice is a mask through `fe64::mask`; replacing it
with an early `return` on the borrow fails both probes with `jb`/`jmp`. A
`test rax, rax; jz 2f; 2:` inserted into the table read's setup fails
`ct_ed25519_fe64_scan` and `ct_ed25519_fe64_madd_ext2_scan`. Restored, all
pass.

Valgrind (docs/CTGRIND.md) runs the 64-bit scalar arithmetic, which is Rust
on baseline x86-64 instructions, but not the table read: it reports no ADX,
so signing takes the portable field under it. Rerun on this change
(`scripts/ctgrind.sh`, WSL Debian), `ic-ed25519-sign` reports 0 branches and
0 addresses depending on the seed, with both positive controls caught.

Probe count: seventy on x86-64 alone, where there were sixty-seven: 114 on
x86-64, and 297 gating probe/target checks with the other four targets
unchanged.

## P-256 on x86-64 in assembly, 2026-10-13

P-256's coordinate field now runs on x86-64 in inline assembly
(`crates/ic-ec/src/nist/p256_x86.rs`): `mul`/`adc`/`cmovc` on every CPU, and
`mulx`/`adcx`/`adox` where the CPU has BMI2 and ADX, chosen once per process.
Doubling, addition and mixed addition are each one `asm!` block of those
operations, generated by `scripts/gen_p256_x86_point.py` into
`p256_x86_point.rs`. P-384 has the same on MULX/ADX only, with field
operations generic in the modulus (`scripts/gen_mont_x86.py` into
`mont_x86.rs`, `scripts/gen_p384_x86_point.py` into `p384_x86_point.rs`,
dispatched from `p384_x86.rs`). `ic-ec` therefore denies `unsafe` rather than
forbidding it, and allows it in those modules only.

What the gate reads: the common `ct_p256_fp_*` probes compile, on x86-64
without `std`, to the baseline sequences; the ten x86-64-only probes name the
MULX/ADX field operations and the point formulas of both curves. All
forty-five pass with no finding, rustc 1.99.0. In assembly the final reduction is a `cmovc` on the
borrow, which the compiler emits as written and cannot turn into a branch, so
the barrier `select_ct` needs in Rust has no counterpart to lose there.

What it does not read, and why: everything with a loop, since the gate
rejects every branch and these loops' counts are public constants.

- Table scans: the generator table (32 affine entries per window on P-256)
  and the variable-base window (16 Jacobian entries) are read in full every
  time, OR-ing each entry under a mask that is all ones for the wanted entry
  and zero otherwise. The masks are computed for the whole scan and put
  behind one `black_box`; on x86-64 the P-256 scans are SSE2, and AVX2 for
  the generator table where the CPU has it.
- Inversion: on 64-bit targets P-256's two residue rings invert by
  Bernstein-Yang divsteps (`nist/safegcd.rs`, libsecp256k1's `modinv64`
  transcribed): 590 divsteps for every input, each branch-free, its two
  decisions as masks behind `black_box`, as libsecp256k1 puts them behind
  `volatile`. (Since then P-384's field inverts by divsteps too, and these
  inversions are probed; see "P-384 specialised to its prime" below.)
  Elsewhere, and for P-384 and P-521, inversion and square roots
  are a fixed four-bit-window exponentiation whose table is read by masked
  scan: no branch on the exponent at all, where square-and-multiply branched
  on each of its bits, which Valgrind reported in the nonce inversion (see
  `docs/CTGRIND.md`).

Those are covered dynamically instead: `scripts/ctgrind.sh` on P-256 ECDH,
P-256 and P-384 signing reports 3, 7 and 7, against 3, 8 and 7 before, and
every report left is one of the allowed declassifications: the private key's
and the RFC 6979 candidate's range and zero checks, the identity check on
`kG` and on the shared point, and `r = 0` and `s = 0`. Valgrind does not
report ADX in CPUID, so under it the baseline field sequence runs; the
MULX/ADX sequences are the ones the probes above read.

Two additions in the scalar multiplications are no longer complete, by
argument rather than by formula: in the variable-base loop every addition but
the last, and in the generator table every addition below the top of the
order. The arguments are in `Point::mul_scalar` and `gentable::mul`; the
tests run the scalars at both edges of the range, `1..40` and `n-40..n-1`,
where the last, complete addition is the one that matters.

## P-384 specialised to its prime, 2026-10-13

P-384's field operations on x86-64 with BMI2 and ADX are now specialised to
p = 2^384 - 2^128 - 2^96 + 2^32 - 1 (`scripts/gen_p384_x86_point.py`):
Montgomery reduction by two `mulx` per word by constants, a squaring of its
own, final corrections by masked addition in registers, and three fused
`c*a - d*b` operations in the doubling. Each is branch-free by construction:
every correction is a mask from a carry or borrow, never a `cmov` choice of
address and never a jump. `ct_p384_fp_mul_adx` now names the specialised
multiplication, and `ct_p384_fp_sqr_adx` the squaring; the point formula
probes read the regenerated blocks.

P-384's field now inverts by divsteps on 64-bit targets
(`nist/safegcd.rs`): Bernstein and Yang's own divstep, 62 to a batch,
eighteen batches, for the 1111 their Theorem 11.2 requires at 384 bits.
32-bit targets keep an addition chain of squarings and multiplications, a
fixed sequence. The steps are written out and the batches are calls rather
than loops, so the compiled inversion has no branch for the gate to excuse;
P-256's inversion was restructured the same way, and is now probed too.

The first run of `ct_p384_fp_invert` failed, and the finding was real, in
the new code: in the final normalisation, generic over the limb count, LLVM
compiled `x += m & mask` -- `m` the constant modulus, `mask` the sign of the
secret result -- into a `js`/`jns` around the addition. The masks now pass
through `black_box`, as the divsteps' own decisions already did; with the
barriers removed again, all three inversion probes fail on exactly those
branches. P-256's inversion as shipped before this change was compiled into
a scratch probe to see whether it had the same branch: it did not (its two
loop branches were the only ones), so this is not a fix to a released leak.
Making each modulus a type (`safegcd::Modulus`) gives each its own copy of
the inversion with its limbs as constants, so no limb test survives as a
branch either.

Probe count: twenty-seven on x86-64 alone, where there were twenty-three.
All seventy-one pass on x86-64, and the forty-four on each 32-bit target
are unchanged.

RSA, 2026-10-13: one probe was added for RSA's windowed-exponentiation table
read at 2048 bits, `ct_rsa_select_2048` (`ic-rsa/src/uint.rs`, `select`, called
through `ic_rsa::ct_probes::select_2048`). The masked scan is unrolled on
x86-64, so the gate reads it there, and it is listed in `X86_ONLY`. On the
32-bit targets and RISC-V LLVM keeps the entry loop rolled, a loop over a
public count, so the probe is not required there, and no rule excuses it.
Probe count: twenty-eight on x86-64 alone, where there were twenty-seven. All
seventy-two pass on x86-64, and the forty-four on each 32-bit target are
unchanged.

Three RSA probes were tried and dropped from the gate. Each contains loops
over the public width, which the gate rejected on every target, and the rule
for this gate is not to reshape library code to pass it. They are back on
x86-64, under the counter-loop rule; see "Loops on x86-64" below.

- `ct_rsa_adx_mont_mul_2048`: the MULX/ADCX/ADOX product. Its row and pass
  loops end on `jrcxz`, `jmp` and `jne` on the width.
- `ct_rsa_ifma_amm_2048`: the IFMA product. Its row loop is `jnz` on the
  word count, and `Ctx::amm`'s carry loop adds `je`, `jne` and `ja`.
- `ct_rsa_cios_2048`: the portable CIOS product. Its i and j loops end on
  `b`, `bne` and `beq` on every target.

The MULX/ADX path is also covered by `ic-rsa-2048-sign-adx` in ctgrind,
which forces that backend under Valgrind (docs/CTGRIND.md). The IFMA product
is now covered by this gate alone; Valgrind cannot run AVX-512.

## ChaCha20 and Poly1305 on x86-64, 2026-10-13

Two kernels handle the key, the keystream and Poly1305's `r` on x86-64, and
both are probed.

`ct_chacha20_zmm_group` is one sixteen-block group of the AVX-512 keystream
(`ic-cipher/src/chacha/zmm.rs`): a single `asm!` block with the twenty rounds
written out, so the compiled body is the text as written -- 320 `vprold`,
the two transposes, the xor into the data, `vzeroall`, and the wipe of its
scratch buffer -- with no branch. The probe calls the kernel through the
real constructor of its starting state; the state's wipe on drop, a loop
over a fixed sixteen words, is left out of the probe by `ManuallyDrop`.

`ct_poly1305_avx2_step` is one step of the four-lane Poly1305
(`ic-cipher/src/chacha/poly_avx2.rs`): load and split four blocks, 25
`vpmuludq`, and the two interleaved carry chains, which are shifts, masks
and adds with no comparison. `ct_poly1305_avx2_finish` is the last
multiplication, by a different power of `r` in each lane, and the sum of the
lanes. The loop over groups between them runs once per 64 bytes of message,
which is public, and is not probed.

All three pass. Inserting a `test`/`jz` on a byte of the starting state
into the keystream's assembly fails `ct_chacha20_zmm_group` on that `je`, reported
through the call into the kernel's body; restoring it passes.

The AVX2 eight-block keystream that predates these is not probed: its round
loop is not unrolled in the source.

Probe count: thirty-one on x86-64 alone, with the RSA probe above, where
there were twenty-seven. All seventy-five pass on x86-64, and the forty-four on each 32-bit target are
unchanged.

## Keccak on eight states, x86-64, 2026-10-17

`ct_keccak_x8_permute` is the AVX-512 Keccak-f[1600] over eight interleaved
states (`ic-hash/src/sha3/zmm.rs`, generated by `scripts/gen_keccak_x86.py`):
one `asm!` block that holds the 25 lanes in `zmm0`-24 for 24 rounds, with
`zmm25`-30 as temporaries. Its input is what ML-KEM's lane scheduler
runs: the secret noise seed `sigma` or `r` under each noise PRF, and
`J(z || c)` under the secret `z`, beside public matrix streams and hashes. The instructions are `vprolq`,
`vpternlogq`, `vpxorq`, register moves and fixed-offset loads and stores. The
only branch is the back edge of a loop of twelve passes over two rounds:
`dec`/`jnz` on a counter written nowhere else, excused as a "counter loop"
(ceiling 1 in `X86_EXCUSE_CEILINGS`).

The block ends by zeroing `zmm0`-30 and `vzeroupper`, and the probe is in
`X86_WIPED`, so the wipe check requires every vector register the block
names to be zeroed: it names registers 16-30, which the other kernels do not
use (they use 0-15). Those registers are not declared clobbered in the
`asm!` unless the build enables AVX-512F (Rust 1.87 cannot name them): the
compiler cannot hold a value in `zmm16`-31 otherwise, within a function
compiled without the feature, which is why the kernel is never inlined (see
"AVX-512 writes the compiler was not told about", 2026-12-06). The kernel has no stack
frame, which the intrinsics form it sits beside (`permute_avx512vl`, 968
bytes of spill slots) does; the eight-way path therefore leaves nothing of
the state on the stack. The scheduler around it (`ic-mlkem/src/lanes.rs`)
reads the states into a `KeccakX8`, which is wiped on drop, and `Lane`'s
buffer, wiped on drop, as before. The ML-KEM stack scrub sizes were not
changed: `ic-bench stack` reads the same peak for every ML-KEM operation
before and after (keygen 36559 bytes, encapsulate 17647, decapsulate 16559).

## Short messages on x86-64, 2026-10-14

Three new pieces of code handle keys on x86-64's short-message paths, and
five probes read them, all x86-64 only.

- `ct_chacha20_avx2_pair` and `ct_chacha20_avx2_two_pairs`: ChaCha20's
  two-block AVX2 kernel (`ic-cipher/src/chacha/avx2.rs`, `pair` and
  `two_pairs`), which gives an AEAD of up to 192 bytes its Poly1305 key and
  its keystream in one call, and the keystream's tail of under eight
  blocks. Two blocks side by side in each register, one per 128-bit lane;
  the diagonal rounds rotate rows with `vpshufd`. The ten double rounds are
  written out by a macro, so the compiled body is straight-line: adds,
  xors, shifts, byte shuffles, the feed-forward and the stores. The choice
  between one pair and two is made by the caller on the message length.
- `ct_poly1305_short`: the AEAD's tag in radix 2^64
  (`ic-cipher/src/chacha/poly64.rs`) over thirteen bytes of associated data
  and sixty-four of ciphertext, so that a zero-padded partial block and
  whole blocks are both in the code read. `MUL`, `ADD`/`ADC`, shifts and
  masks; the final subtraction of `p` selects by mask. Its loops are over
  the lengths, which are fixed in the probe and unrolled by LLVM; in the
  library they are public.
- `ct_hmac_sha256_pads` and `ct_hmac_sha256_tail`: HMAC-SHA256's SHA-NI
  compositions (`ic-hash/src/sha2/x86.rs`): the inner and outer key-pad
  blocks compressed together, the outer pad made from the inner in
  registers; and the inner hash's last blocks followed by the outer block
  built from the inner digest in registers, here over one block of message
  and one of padding. The SHA-NI compression itself was not probed before;
  these read it, the gate following the call where it is not inlined.

All five pass with nothing excused. Two mutations, each restored after:
adding `s1 / (h0 | 1) >> 1` to the radix-2^64 fold fails
`ct_poly1305_short` on `divq` and `divl` and on the `je` LLVM puts around
them; an early `return` when the inner state's first word is `0x1234`,
inserted at the top of `hmac_tail`, fails `ct_hmac_sha256_tail` on `je`,
reported through the call into the kernel's body.

Not covered: the dispatch around them (`seal_detached`'s choice of the short
path, `xor_keystream`'s loop over the tail, `hmac_sha256_one_shot`'s XOR of
the key into the pad, over the key's public length) branches on lengths and
is not probed. The wipes are not part of these probes either; they are
checked by the tests instead. Each short path's scratch (the SHA-256
one-shot's padded tail, the one-pass HMAC's pads and states, the finish's
tail and outer copy, and the ChaCha20-Poly1305 keystream and Poly1305 key)
is a `Scratch` guard whose `Drop` is the wipe, and a test observes each guard
at its drop. Deleting that wipe makes the test fail; it used to pass the
whole suite. The gate above is unchanged: the touched probes pass with no new
excuses.

Probe count: seventy-five on x86-64 alone, where there were seventy: 119 on
x86-64, and 302 gating probe/target checks with the other four targets
unchanged.

## Loops on x86-64, 2026-10-13

RSA's three Montgomery products were dropped from the gate (above) because
each loops over the public width, and on x86-64 the gate excused nothing. A
rule now excuses loop control on x86-64, in the probes it names and no
others, each up to a ceiling; it brought the three back. Valgrind cannot run
AVX-512, so for the IFMA product this gate is the only tool that reads it.

### The rule

`X86Body` in `check-ct.py` builds each function body's control-flow graph,
finds its natural loops by dominators (a back edge `u -> h` where `h`
dominates `u`; the loop is `h` and every block that reaches `u` without
passing through `h`, so every instruction executed between two visits to
the header is in it), and excuses three shapes:

- **counter loop**: a conditional branch that is a back edge to a loop's
  header or an exit from the loop, and whose condition is that loop's
  counter. Either `jrcxz`/`jecxz`, on rcx; or a `jcc` whose flags come from
  an instruction in the branch's own basic block, reached backwards over
  only instructions that write no flags (moves, `lea`, `mulx`, `setcc`,
  `cmov`, vector operations other than comparisons), that is one of: `inc`,
  `dec`, `add $imm` or `sub $imm` of a register; `cmp $imm` or `test $imm`
  of a register; `test r, r`; or `cmp r1, r2`. The register is a counter of
  the loop if every instruction in the loop that writes it, under any of its
  names (`%ecx` is `%rcx`), is `inc`, `dec`, `add $imm`, `sub $imm` or
  `lea imm(r), r` on it, and at least one does. For `cmp r1, r2` one must
  be a counter and the other written nowhere in the loop. A loop that
  contains a call, a string instruction, or an instruction without operands
  that the checker does not know, excuses nothing: it cannot list what those
  write. The one exception, from 2026-11-03 ("Ed448 on the 64-bit
  targets"): a direct `call` to a function whose body is in the same file
  and whose name is Rust-mangled (`_R...`, `_ZN...`). The gate follows that
  call and holds the callee to the same checks, and the compiler built the
  callee under the System V ABI, which preserves rbx, rbp, r12 to r15 and
  rsp; such a call is taken to write every other general-purpose register.
  A counter in a preserved register survives it. A name written by hand, as
  `global_asm!` or `#[no_mangle]` defines one, gets no such trust: nothing
  checks that its code keeps the ABI (an independent review raised this;
  the repository has no `global_asm!` today, and the rule does not rely on
  that). A call through a register, through the GOT (`memcpy`), or to a
  symbol not in the file still voids the loop, and the call ends the search
  backwards for the instruction that set the branch's flags.
- **unconditional jump**: `jmp` to a label in the same function. It has no
  condition; the branches that decide whether it is reached are checked.
- **constant memset**: a call to `memset` whose length was loaded into rdx
  as an immediate, whose value is rsi zeroed by `xor`, and whose destination
  is rdi set by `lea imm(%rsp)`, or by `mov %rsp` for a buffer at the stack
  pointer itself (since 2026-12-05: `ct_rsa_cios_2048`'s accumulator moved
  there when `finish`'s barrier stopped using a stack slot below it), all in
  the call's basic block: the zeroing
  of a fixed-size buffer on the stack. Its timing depends on the length and
  the address, both fixed.

It refuses, and the tests in `test-check-ct.py` hold it to refusing: a
branch whose flags come from a load, from `adc` or `sbb`, or from anything
else between the counter and the branch; a counter also written from data
in the loop (an `add` of a loaded value, a `cmov`, the high half of a
`mul`); `cmp` against a register written in the loop or against memory; a
register the loop never steps; a counter branch inside the loop that is
neither an exit nor the back edge; a counter branch outside any loop;
`jrcxz` with rcx loaded in the loop; an indirect jump; a `memset` of a
computed length or to a pointer that is not the stack; a loop in a probe not
listed; any loop at all in a body that switches to Intel syntax; and one
excused finding more than a probe's ceiling, or any finding under a rule
the probe was not reviewed for. Breaking the checker nine ways -- accepting
any write to the counter, dropping the step requirement, ignoring the fixed
operand of `cmp`, excusing any branch in a loop, reading flags past an `adc`,
allowing calls in a loop, excusing unlisted probes, dropping the ceiling,
accepting any `memset` length -- fails the tests each time.

Where a counter starts, since 2026-12-07: the rule proves the branch is
decided by the number of iterations given the counter's value on entry, and
it now also requires that value, and the register a `cmp r1, r2` compares
the counter with, to be public on every edge into the loop: made in
registers from constants, or from a probe parameter named in
`X86_PUBLIC_ARGUMENTS`, or, in a function the probe calls, from what every
call reaching it passes. A load from memory, a vector register, a call's
result, a register the caller left, or flags set from any of these, is not
public. "The counter's start and bound, for reviewers" below gives the
dataflow. The ceilings remain: the rule does not establish that a constant
count is the one the algorithm needs, and a new loop still has to arrive as
a change that someone reads.

### The ceilings, read on 2026-10-13, rustc 1.99.0

`X86_EXCUSE_CEILINGS`, per probe, counted following calls:

| Probe | counter loop | unconditional jump | constant memset |
| --- | --- | --- | --- |
| `ct_rsa_adx_mont_mul_2048` | 4 | 2 | 1 |
| `ct_rsa_ifma_amm_2048` | 1 | 0 | 0 |
| `ct_rsa_cios_2048` | 4 | 2 | 1 |
| `ct_p384_comb_select` | 1 | 0 | 0 |

Each excused finding, read in `target/ct-audit/probes/x86_64-unknown-linux-gnu.s`:

- `ct_rsa_adx_mont_mul_2048` (`ic-rsa/src/uint/x86.rs`, `mont_mul_adx` at
  `L = 32`, then `finish`): in the kernel, `jrcxz` ending each of the two
  passes over the 32 words, rcx running from -32 to 0 by `lea 4(%rcx)`,
  each pass closed by a `jmp` back to its top; `decq %r14; jne` ending the
  row loop, r14 set to 32 before the kernel and written nowhere else; in
  `finish`, `addq $2, %rcx; cmpq $32, %rcx; jne` over the words of the
  masked subtraction; and `memset` of 528 bytes at `8(%rsp)`, the zeroed
  66-word accumulator.
- `ct_rsa_ifma_amm_2048` (`ic-rsa/src/uint/ifma.rs`, `Ctx<40>::mul_inline`,
  the `amm5` kernel inlined as the exponentiation's window loop has it):
  `decq %r9; jne` ending the row loop, r9 set to 40, the number of 52-bit
  words, by `movl $40` before the kernel. Everything else in the product,
  the carry of the columns into limbs included, is straight-line. Re-read
  after "The IFMA exponentiation" below changed the code: the same one
  branch.
- `ct_rsa_cios_2048` (`ic-rsa/src/uint.rs`, `cios` at 32 words): the outer
  loop's exit, `incq %rbp; cmpq $32, %rbp; je`; the multiply pass,
  `addq $2, %rsi; cmpq $33, %rsi; jne`; the reduction pass's exit,
  `cmpq $32, %r8; je`, r8 stepped by `addq $2`, and its back edge `jmp`;
  the `jmp` into the outer loop from the prologue; `finish`'s word loop,
  `addq $2, %rcx; cmpq $33, %rcx; jne`; and `memset` of 272 bytes at
  `16(%rsp)`, the 34-word accumulator.

None of the three has a bounds check, an indirect call or a branch on a
value. When these were read, the IFMA probe set the context's geometry to
2048 bits before the product (`Ctx::set_width_for_probe`), so the kernel
was selected at compile time; the context is now built for one width, a
const parameter, and the probe takes a `Ctx<40>`. Then, `Ctx::amm` now reads the width once, before the kernel, which is
handed a pointer into the context and so forced every later read of the
field to be a reload, and with it a bounds check on `out[words..]` that
could not be folded. That change is a refactor: the same value, read
earlier. The ADX and IFMA kernels and their probe hooks compile without
`std` under `ct-probes`, where nothing selects them, for the probe build to
read.

### Mutations

Each was applied to the library, the gate run as `check.sh` runs it
(`python scripts/check-ct.py --target x86_64-unknown-linux-gnu`), and
restored:

- `if a[0] & 1 != 0 { black_box(a[1]) }` in `Ctx::amm`: fails
  `ct_rsa_ifma_amm_2048: jne .LBB69_2` and
  `ct_rsa_ifma_amm_2048: jmp .LBB69_3` (a jump this probe was not reviewed
  for).
- `test {x3}, 1; jz 7f; nop; 7:` inside the IFMA kernel's row loop, on a
  column sum: fails `ct_rsa_ifma_amm_2048 -> ...ifma4amm5: je .Ltmp1`.
- `if b[i] & 1 != 0 { black_box(a[0]) }` at the top of CIOS's row: fails
  `ct_rsa_cios_2048: je .LBB68_3`.
- `test rax, 1; jz 7f; nop; 7:` inside pass A of the MULX/ADX kernel: fails
  `ct_rsa_adx_mont_mul_2048 -> ...x8612mont_mul_adx: je .Ltmp3`.
- A second loop over the output words in `Ctx::amm`: fails
  `ct_rsa_ifma_amm_2048: 2 findings excused as counter loop, more than the 1
  reviewed`.
- The reduction pass run twice in each CIOS row: fails
  `ct_rsa_cios_2048: 5 findings excused as counter loop, more than the 4
  reviewed`. (A second pass over the fixed 34-word accumulator did not:
  LLVM unrolled it, so it added no loop.)

Restored, all 78 pass. These ran against `Ctx::amm` as it then was; the
next section's mutations ran against the code that replaced it.

### Not covered

- **The IFMA exponentiation as a whole** was not covered when this was
  written; "The IFMA exponentiation" below covers it.
- **The MULX/ADX product's entry checks** (`x86::mont_mul`: the CPU
  feature, the slice lengths) are not in the probe, which calls the kernel
  at a fixed width. They are on public lengths, and Valgrind runs that path
  (`ic-rsa-2048-sign-adx`, docs/CTGRIND.md).
- **CIOS on the 32-bit targets.** It clears its accumulator through
  `__aeabi_memclr8` on Cortex-M, a runtime routine the gate does not read,
  and its loop tests (`cmp r1, #32` after an `adc`, `cmp.w r2, #256`) do not
  fit the 32-bit counter shapes, which apply to the P-256 probes only. It
  is required on x86-64 only (`X86_ONLY`), and no 32-bit rule was widened.
- **The squaring** (`uint::sqr`), the other product the 64-bit
  exponentiation uses, is not probed.

Probe count: thirty-four on x86-64 alone, where there were thirty-one. All
seventy-eight pass on x86-64, and the forty-four on each 32-bit target are
unchanged: 78 + 3 x 44 = 210 gating probe/target checks.

## The ARMv8 backends, 2026-10-14

AES (`ic-cipher::aes::aarch64`), GHASH on `PMULL` (`ic-cipher::pmull`),
SHA-256 and SHA-512 (`ic-hash::sha2::aarch64`), the AArch64 backends behind
the off-by-default `aarch64-crypto` feature, are in the gate:
`aarch64-unknown-linux-gnu` is its fifth target. The harness is a static
library, so the target needs no linker and no C toolchain, only the standard
library for `aarch64-unknown-linux-gnu`, which the pinned toolchain's file
lists; like every other target, a missing one is an error.

`scripts/ct-audit` turns on `aarch64-crypto` and `ct-probes` for `ic-cipher`
and `ic-hash`. Under `ct-probes` the backends compile without `std`, so
without the run-time detection that selects them in the library (which
stays under `std`); on every other target the two features select nothing.
The wrappers are in `ic_cipher::ct_probes` and `ic_hash::ct_probes`,
hidden, not API, and compiled only with the feature.

This gates the compiled code. It does not establish anything about the
instructions' timing on a core, which is the next point's subject, and none
of this has run on ARM hardware.

### What fails on AArch64

Every control transfer but a bare `ret`: `b.<cond>`, `cbz`/`cbnz`,
`tbz`/`tbnz`, `b` to a label, `bl`, `br`, `blr`, their
pointer-authenticated forms (`braa`, `blraa`, `retaa`, ...), `ret` to a
named register, `svc`/`hvc`/`smc`/`eret`; and `sdiv`/`udiv`. A `b` or `bl`
to a function whose body is in the same assembly is followed, and that
body is held to the same rules, as on every target; a `bl` to anything
else (`memcpy`) fails.

### The rule

One rule, "counter loop", in `A64Body`, the x86-64 rule's shape and no
wider, applied only in the probes `AARCH64_EXCUSE_CEILINGS` names:

- The branch is the last instruction of its basic block, targets a label
  in the same function, and is the back edge or an exit of a natural loop,
  found from the control-flow graph by dominators.
- Its condition is a counter's: `cbz`/`cbnz` on a register, or a
  `b.<cond>` whose flags come, within its own basic block, from
  `subs`/`adds Xn, Xn, #imm`, `cmp`/`cmn Xn, #imm`, or `cmp Xn, Xm` of two
  distinct registers. Every instruction between that one and the branch
  must be one the checker knows does not set the flags.
- The register is a counter of that loop: every instruction in the loop
  that writes it is `add`, `sub`, `adds` or `subs` of an immediate to
  itself, and at least one is. For `cmp Xn, Xm` the other register is
  written nowhere in the loop.
- Every instruction in the loop is one whose register writes the checker
  can list (`A64_KNOWN`: integer and SIMD data processing, the crypto
  instructions, loads and stores with their writeback). A call, an
  indirect branch or any instruction not in the list voids the excuse for
  that loop. Since 2026-11-03 a `bl` to a Rust-mangled function in the
  same file is the exception, as on x86-64: it is taken to write x0 to x18 and the link
  register, which AAPCS64 lets a callee change, so a counter in x19 to x28
  survives it. `blr`, and `bl` to anything not in the file, still void it.

Never excused: `tbz`/`tbnz` (a branch on one bit, data or counter),
`ccmp`/`ccmn` chains, `tst`, `ands`, flags from carries (`adcs`, `sbcs`),
flags from a register a load or data arithmetic wrote, `cmp` against a
register written in the loop, a counter stepped by a load's writeback or
selected by `csel`, and `b` to a label: there is no unconditional-jump
rule on AArch64, because none of these probes needed one.

### Probes

Seven, in `AARCH64_ONLY`, required on aarch64 and nowhere else:

- `ct_aes256_armv8_encrypt`, `ct_aes256_armv8_decrypt`: one block each way
  at AES-256, after `Keys::load` from a fourteen-round schedule
  (`Schedule::from_aes256_round_keys`, behind `ct-probes`). The round count
  is a field the library branches on by key length; the probes fix it, so
  the code read is AES-256's. The decryption probe reads the key load's
  derivation of the inverse cipher's keys through `AESIMC`, which touches
  every round key.
- `ct_aes256_armv8_encrypt4`: one batch of four blocks through
  `encrypt_blocks`, the path counter mode takes.
- `ct_ghash_pmull_mul`: one GHASH multiplication on `PMULL`.
- `ct_ghash_pmull_absorb8`: three groups of eight blocks absorbed against
  eight powers of `H`.
- `ct_sha256_armv8_compress`: SHA-256 compression over four blocks.
- `ct_sha512_armv8_compress`: SHA-512 compression over two blocks.

A separate probe of the key load alone was written and dropped: returning
the loaded keys copied them out with `bl memcpy`, which fails, correctly.
The encryption and decryption probes read the load inlined instead.

aarch64 also runs the forty-four probes every target runs. All pass with
nothing excused: the P-256 probes follow `bl` into `from_bytes_reduced` and
`from_mont`, straight-line, and nothing else branches. The x86-64-only
probes are not required there; `ct_rsa_cios_2048` compiles for aarch64 and
has four loop branches there that nobody has read, so it stays out.

### The ceilings, read on 2026-10-14, rustc 1.99.0

`AARCH64_EXCUSE_CEILINGS`, per probe, counted following calls; every other
probe excuses nothing.

| Probe | counter loop |
| --- | --- |
| `ct_ghash_pmull_absorb8` | 1 |
| `ct_sha256_armv8_compress` | 1 |
| `ct_sha512_armv8_compress` | 2 |

Each excused branch, read in `<CARGO_TARGET_DIR or target>/ct-audit/probes/aarch64-unknown-linux-gnu.s`:

- `ct_ghash_pmull_absorb8`: `subs x11, x11, #128` at the top of the group
  loop, `b.ne` at its end, x11 set to 384 by `mov w11, #384` before it.
  Between them only loads (one post-indexed on the block pointer x10),
  `rbit`, `pmull`/`pmull2`, `ext`, `eor` and `dup`.
- `ct_sha256_armv8_compress`: `add x8, x8, #64; cmp x8, #256; b.ne`, x8 the
  block offset, from `mov x8, xzr`. The sixteen four-round groups are
  unrolled inside it.
- `ct_sha512_armv8_compress`: the block loop, `subs x8, x8, #128` and
  `b.ne` after `add x1, x1, #128`, x8 from `mov w8, #256`; and inside it
  the loop over four of the five eight-round groups (the first, which has
  no schedule update, is peeled), `subs x11, x11, #1; b.ne`, x11 set to 4
  at the top of each block.

The rest is straight-line. The AES encryption probe is fourteen `aese` and
thirteen `aesmc`, unrolled; decryption is fourteen `aesd` and twenty-six
`aesimc`, thirteen of them the key load's; the batch is fifty-six `aese`.
The `PMULL` multiply is thirty instructions with no branch. Neither AES
probe has a bounds check: the fixed round count folds them.

### Mutations

Each applied to the library, the gate run as `python scripts/check-ct.py
--target aarch64-unknown-linux-gnu`, and restored:

- `if state[0] & 1 != 0 { black_box(state[1]) }` at the top of
  `compress256`: fails `ct_sha256_armv8_compress -> ...sha256_armv8_compress:
  tbz w8, #0, .LBB63_2`.
- `if h[0] & 1 != 0 { black_box(x[1]) }` at the top of `pmull::mul`: fails
  `ct_ghash_pmull_mul -> ...ghash_pmull_mul: tbz w8, #0, .LBB53_2`.
- `if block[0] == 0x80 { black_box(block[1]) }` inside the SHA-256 block
  loop (`armv8_sha256_blocks`): fails `b.ne .LBB63_1`, whose flags are
  `cmp w11, #128` on the loaded byte, and the two `b` the branch brought
  with it; the loop's own exit, now `b.eq` on the counter, is still the one
  excused.
- The SHA-512 round-group loop written out twice in `armv8_sha512_blocks`:
  fails `ct_sha512_armv8_compress: 3 findings excused as counter loop, more
  than the 2 reviewed`.

Two attempts to add a loop that did not: the absorb run twice in the probe
(LLVM merged the two loops), and `compress512` called twice (one
out-of-line copy, and a body is counted once per probe). Neither changed
what is read; the duplicated round-group loop above is the over-ceiling
check.

`scripts/test-check-ct.py` has the rule's own cases: the shapes the
compiler emitted pass (`subs`/`b.ne`, `add`/`cmp #imm`/`b.ne`, a `cbnz`
countdown, `cmp` against a fixed end pointer, SHA-512's nesting), and
nineteen that only resemble them fail (`b.eq` on a loaded value, `subs` of a
loaded register, `tbz` on a
data bit, `tbnz` on the counter, a counter also written from data, loaded,
stepped by writeback or selected by `csel`, `cmp` against a register
written in the loop, a `ccmp` chain, `tst`, flags from `adcs`, a register
never stepped, a branch outside any loop, a call in the loop, an unknown
instruction in the loop or between the flags and the branch, `br`, `blr`),
as do one loop over a ceiling and the same loops in an unlisted probe.
Making `_counter` accept every register, and the flag search skip unknown
instructions, failed nine of those.

### Not covered

- **The key expansion.** `Schedule::expand` is portable code shared by
  every backend, and is a probe on no target. The ARM-specific half of key
  setup, the load and the `AESIMC` derivation, is read.
- **AES-128 and AES-192.** The round count is public; their code is the
  same loop at ten and twelve rounds, not read.
- **The composition.** Run-time detection, the dispatch in `aes.rs`,
  `encrypt_blocks`'s remainder path, and AES-GCM on ARM (`gcm.rs`, which
  runs the AES backend and the `PMULL` GHASH one after the other) need
  `std` or a message length, and are not probed. Their branches are on
  lengths and on the CPU's features.
- **Execution.** The probes are compiled to be read. `scripts/test-aarch64.sh`
  runs the kernels' differential tests under QEMU; it was not run for this
  change, which had no QEMU to hand, and none of it has run on ARM
  hardware.
- **The instructions' timing.** `AESE`/`AESD`/`AESMC`/`AESIMC`,
  `PMULL`/`PMULL2`, `SHA256H`/`SHA256H2`/`SHA256SU0`/`SHA256SU1`,
  `SHA512H`/`SHA512H2`/`SHA512SU0`/`SHA512SU1`, `RBIT`, `REV32`/`REV64` and
  `EXT` are vector operations with no data-dependent behaviour in the
  architecture; Arm lists the crypto instructions among those covered by
  FEAT_DIT (data-independent timing). This library does not set
  `PSTATE.DIT`, and the gate does not look at timing. (Since 2026-11-24 it
  does; what Arm's text says the mode covers, and what was not checked, is
  under "Arm's data-independent timing mode" below.)

Probe count: seven on aarch64 alone, and the forty-four shared, fifty-one
there, all passing. With 114 on x86-64 and 44 on each 32-bit target:
114 + 3 x 44 + 51 = 297 gating probe/target checks.

## The IFMA exponentiation, 2026-10-13

RSA's exponentiation on AVX-512 IFMA (`ic-rsa/src/uint/ifma.rs`) is in the
gate as a whole: `ct_rsa_ifma_pow_1024` and `ct_rsa_ifma_pow_2048` call
`ifma::pow_fixed` with the modulus, base, secret exponent and exponent
length as arguments, and read everything from the conversion into radix
2^52 to the reduced result. No rule was added or widened; both pass under
the counter-loop rule above, with ceilings.

### What changed

A trial probe of the old code showed every product re-reading the
context's register count and width after the kernel call and dispatching
on them (`cmpq $3, %rax; je` to `amm3`), bounds checks on the width
(`cmpq $84, %rsi; ja` to `slice_index_fail`), an indirect `callq *%rbp`
`memset`, and a `memset` of `512 - 8 * words` bytes. Now:

- **One copy per width.** `ifma::pow` matches the modulus's width once,
  16, 24 or 32 words, to `pow_fixed::<24>`, `<32>` or `<40>`, and inside
  that every bound, offset and kernel choice is a constant; values are
  `[u64; N]`. The match and the CPU check (`available`) are outside the
  probe, as are the copy of the result into a `Uint`.
- **No call but to code the gate reads.** A call to anything outside the
  assembly fails; a call inside a loop voids that loop's excuse. So the
  window loop's squaring and multiplication are the kernel inlined
  (`Ctx::square_inline`, `mul_assign_inline`), and every other product
  calls one out-of-line copy per width (`Ctx::mul_raw`). Nothing is copied
  between arrays, which would be `memcpy`: one is made in the table and
  again in the accumulator by two products, and the base is converted
  straight into its table entry. The scratch is one `repr(C)` work area,
  zeroed by one `memset` of a constant length on the stack and wiped as one
  run of words.
- **`R'^2` by two products** rather than 32 to 64 modular doublings, whose
  loop held sixteen to thirty-two words and spilled its counter: with
  `A = R^2 mod m` and `P = 2^(208W - 256L)` (64, 96 or 128 bits),
  `A * (A * P / R') / R' = 2^(104W) = R'^2`.
- **The top window like the others.** The window loop is entered
  unconditionally, `max(1, ceil(exp_bits / 4))` times; the bits above
  `exp_bits` are cleared in a masked copy of the exponent first, so the
  loop has no test but its counter's. The first four squarings square one.
- **The loop counters keep their registers.** The kernel holds twelve
  general registers. Each of these was a finding of the gate, a counter
  reloaded from the stack inside its loop, which the rule refuses, and is
  answered by giving the compiler less to hold across the kernel: `MASK`
  is read from the context rather than held in a register; the kernel
  writes `a[0..3] << 12` itself, so no word of the accumulator is cached
  across it; the table read's sixteen masks are made two at a time in
  SSE2 registers, where the compiler had made all sixteen in ten general
  registers at once; `take` no longer stores zeros above `W`, which every
  value already has; and the work area's barrier names a field other than
  its first, so the `memset` destination is a `lea` from the stack rather
  than a register kept for later. The conversions into radix 2^52 are split
  where a limb stops taking bits from the word above, rather than masking a
  loaded word, which the compiler had turned into `cmpq $20; jae` around
  the load.

### The ceilings, read on 2026-10-13, rustc 1.99.0

| Probe | counter loop | constant memset |
| --- | --- | --- |
| `ct_rsa_ifma_pow_1024` | 9 | 1 |
| `ct_rsa_ifma_pow_1536` | 11 | 1 |
| `ct_rsa_ifma_pow_2048` | 12 | 1 |

`ct_rsa_ifma_pow_1024` (`pow_fixed::<24>`, 20 limbs of 52 bits, 16
64-bit words), each read in the assembly with where its counter starts:

- the kernel's row loop three times, `decq; jne` with the counter set by
  `movl $20` just before the kernel: inlined for the squaring and the
  multiplication in the window loop, and in `Ctx<24>::mul_raw`;
- the four squarings, `decl %ecx; jne`, `movl $4, %ecx`;
- the table read's word loop, `addq $2, %rcx; cmpq $20, %rcx; jne`, from
  `xorl %ecx, %ecx`;
- the window loop, `testq %rax, %rax; jne`, rax stepped only by `dec`,
  and set before the loop from the `exp_bits` argument by `cmpq $4096;
  cmovb` (the clamp), `addq $3; shrq $2` and `cmpq $1; adcq $0` (the
  floor of one window): public, and no branch in computing it;
- the masking of the exponent, `addq $2, %r15; cmpq $64, %r15; jne`, from
  `xorl %r15d, %r15d` before the work area's `memset`, r15 being preserved
  across the calls between;
- the conversion out of radix 2^52 in `leave::<24>`,
  `addq $64, %rsi; cmpq $1024, %rsi; jne`, from `xorl %esi, %esi`;
- the wipe of the work area, eight volatile stores a pass,
  `addq $64, %rax; cmpq $4600, %rax; jne`, from `movl $56, %eax`: 71
  passes, 4544 bytes;
- and `memset` of 4544 bytes at `904(%rsp)`, the work area.

`Ctx<24>::rr` and `to_radix52::<64, 24>` are straight-line.

`ct_rsa_ifma_pow_2048` (`pow_fixed::<40>`, 40 limbs, 32 words): the same
nine, with 40 rows, a 40-word table read, the conversion out to 2048 bits
and a wipe of 7232 bytes from 56 to 7288; and three loops the 1024-bit copy
unrolls: the conversion of the modulus into the context and
`to_radix52::<64, 40>`, each `addq $52; cmpq $2028; jne` from zero (39
limbs taking bits from the word above; the fortieth is straight-line), and
the masked subtraction in `leave::<40>`, `addq $2, %rax; cmpq $33, %rax;
jne` from `movl $1, %eax`. And `memset` of 7232 bytes on the stack.

`ct_rsa_ifma_pow_1536` (`pow_fixed::<32>`, 30 limbs, 24 words) was added on
2026-11-03: `amm4`, the kernel only this width uses, had reached no probe,
although it is what RSA-3072's two CRT exponentiations run on these CPUs. The
kernel macro is shared, but `amm4` has its own register tables, so the other
two widths said nothing about its instructions. It has the same nine, with 30
rows, a 30-word table read, the conversion out to 1536 bits (`addq $64;
cmpq $1536`) and a wipe of 5888 bytes from 56 to 5944; and two loops the
1024-bit copy unrolls: the conversion of the modulus into the context and
`to_radix52::<64, 32>`, each `addq $52; cmpq $1508; jne` from zero (29 limbs).
The masked subtraction in `leave::<32>` is unrolled, 24 `sbbq` with no branch,
which is the one loop fewer than 2048 bits. And `memset` of 5888 bytes on the
stack.

The exponent length is an argument to all three probes, as it is to
`Modulus::pow`; the window loop's count is computed from it, without a
branch, and the rule's limit -- it does not establish where a counter
starts -- is answered for it by the reading above.

### Mutations

Each applied to `pow_fixed`, the gate run as `check.sh` runs it, and
restored:

- On `ct_rsa_ifma_pow_1536`, on the x86-64 gate, 2026-11-03: a test of a
  column sum and `jz` in the kernel macro's row loop fails it with `je` in the
  body and in `mul_raw`; the wipe done twice fails it with 12 findings against
  11; and a branch on the window's digit before the table read fails it with
  `jae`. The first shows `amm4` itself is what the probe reads. Those below
  predate it.
- `if digit & 1 != 0 { black_box(digit) }` on the window's digit before the
  table read: fails `ct_rsa_ifma_pow_1024: jae .LBB70_7` and
  `ct_rsa_ifma_pow_2048: jae .LBB71_9` (the test is a `bt`).
- The work area wiped twice: fails `ct_rsa_ifma_pow_1024: 10 findings
  excused as counter loop, more than the 9 reviewed` and the same for
  `ct_rsa_ifma_pow_2048`, 13 against 12.
- The table read run twice in the window loop: fails both probes on the
  window loop's own branch (`jne .LBB70_3`, `jne .LBB71_5`). The extra
  masks took the counter's register, and its reload from the stack is not
  a counter. Not the ceiling mutation it was meant to be, but it shows the
  rule refusing a spilled counter in this code.

`R'^2` computed with one bit too many fails `one_ifma_product_is_right`
and `the_exponentiation_backends_agree`, so the tests reach the IFMA path
on this CPU.

### Not covered

- **The entry.** `ifma::pow` asks the CPU (`available`, a cached atomic)
  and matches the width; both are public. The result is then copied into a
  `Uint`. These are outside the probes.
- **`pow_public`.** The public-exponent path branches on the exponent's
  bits by design; it shares the conversions, `R'^2` and the out-of-line
  product, which the probes read.
- **1536 bits.** `pow_fixed::<32>`, RSA-3072's primes, is the same generic
  code and is not probed.
- **The rule's own limit**, above: a counter is shown to be stepped only by
  constants, not to start from a public value; the starts above were read.

### Cost

Measured on Zen 5 under load, release builds.

- **Code size.** `ic-rsa`'s `.text`, built for x86-64 Linux with LTO off so
  the library's own code can be counted: 79,365 bytes before, 97,666
  after (+18,301, 23 percent). Three widths each carry the kernel inlined
  twice in the window loop and once out of line. Inlining every product
  instead, the first version of this, was +77 KB; most of the difference
  was the kernel's copies outside the window loop and unrolled wipes.
- **Speed.** RSA-2048 PKCS#1 v1.5 against Graviola 0.4.1 in the same
  process, fifteen rounds alternating which runs first, the ratio
  IronCrypto/Graviola per round; the old and new builds alternated five
  times each, minutes apart. Signing: median ratio 0.71 to 0.83 per run
  before, 0.61 to 0.70 after. Verification: 0.68 to 0.81 before, 0.47 to
  0.60 after. Faster in every pair; the cause was not isolated. Removed
  from each exponentiation: the 32 to 64 modular doublings for `R'^2`,
  and the copies of operands between arrays. Added: the four squarings of
  one in the top window, and two products where a copy was.

Probe count: thirty-six on x86-64 alone, where there were thirty-four. All
eighty pass on x86-64, and the forty-four on each 32-bit target are
unchanged: 80 + 3 x 44 = 212 gating probe/target checks.

## Prepared ECDH public keys, 2026-10-13

`p256::PreparedPublicKey`, `p384::PreparedPublicKey` and
`p521::PreparedPublicKey` hold sixteen affine multiples of the peer's point
at each of four spacings (`nist::gentable::Comb`), and an agreement through
one is `Comb::mul`: the private scalar recoded into signed five-bit digits as
for `Point::mul_scalar`, then, for each position, five doublings and one
mixed addition per window. Every loop in it runs over a count fixed by the
curve, and the one test on the position (`i < n`, past the top digit) is on
the loop index. What sees the secret is each digit's read of its window and
the addition that follows.

`ct_p384_comb_select` is that read, on x86-64: `AffineWindow::select` on a
prepared P-384 window, the digit a runtime argument. It reads all sixteen
entries under masks made from the digit's magnitude, through the SSE2 scan
P-384 already uses for its generator table, and negates `y` by a
conditional move for a negative digit. One finding, excused as a counter
loop (ceiling 1): `incq %rax; cmpq $16, %rax; jne`, the scan's loop over the
sixteen entries, rax set to zero before it and written nowhere else in it.
The masks are read from the stack at that counter; nothing is indexed by the
digit.

Two mutations, each restored afterwards:

- `if magnitude & 1 != 0 { black_box(&masks) }` in `select`: fails
  `ct_p384_comb_select: je .LBB54_2`.
- A second masked pass over the entries in `select`: fails
  `ct_p384_comb_select: 2 findings excused as counter loop, more than the 1
  reviewed`. (A pass that only touched each entry was unrolled and added no
  loop.)

### Not covered

- **The multiplication as a whole, and the addition after the read.** A
  probe of one step -- the read and `AffineWindow::add_to`'s mixed
  addition -- was built and read, and is not in the gate. The probe build
  has no `std` and no BMI2/ADX target feature, so it selects P-384's generic
  field, whose multiplication and squaring keep their six-row word loop
  rolled; the row counter is spilled to the stack and the register reused
  inside the loop, then reloaded before `cmpq $6`, and the rule rightly
  cannot prove a counter it does not see stepped. Those loops are on a
  constant count. On a CPU with BMI2 and ADX, which is where P-384 runs in
  practice, the additions and doublings are the assembly blocks probed as
  `ct_p384_point_add_affine_adx`, `ct_p384_point_add_adx` and
  `ct_p384_point_double_adx`, and the complete addition at the last position
  is made of those. The scalar's recoding (`signed_digits_w`), shared with
  `Point::mul_scalar` and the generator table, is not probed either.
- **P-256 and P-521's prepared keys** are the same generic code over other
  fields, and are not probed separately.

Probe count: thirty-five on x86-64 alone, where there were thirty-four. All
seventy-nine pass on x86-64, and the forty-four on each 32-bit target are
unchanged: 79 + 3 x 44 = 211 gating probe/target checks.

## Argon2 on AVX2

Added 2026-11-03. `G` on AVX2 (`ic-kdf/src/argon2/avx2.rs`) had no probe. Each
mode is its own instance, `compress_as`, so that the probes read it without a
test of the flag; `compress` chooses between them on the public mode. The only
branches are the two loops, `subq $-128; cmpq $1120` from 96, and `addq $16;
cmpq $1024` from zero, eight passes each. Nothing was known to be wrong, and
nothing was found.

This is the compression function and nothing around it. Which block `G` reads
is Argon2's indexing, which is data-dependent by design in Argon2d and in
Argon2id after its first half-pass: that is the algorithm's own trade-off, and
no probe of this function speaks to it. Neither do these cover the memory
filling, BLAKE2b, or `H'`.

Each mutation applied, the gate run and restored. A branch on BlaMka's first
output in `g`: fails both probes. A branch on a word in the writing mode's
final loop: fails `ct_argon2_avx2_compress` alone, with the third loop and the
`memset` and `memcpy` the changed code brings. A third loop before the columns:
fails both, 3 findings against the 2 reviewed.

`ic-kdf` needs `alloc`, so `scripts/ct-audit` links an allocator that only
refuses, and takes the crate on x86-64 alone. Nothing the probes read calls it.

## AES-NI and AES-GCM's short path

Added 2026-11-03. Until then the gate read AES-GCM's bulk loops
(`gcm_x86_asm`) and the ARMv8 AES backend, but not `aes/x86.rs`, nor the
intrinsics of `gcm_x86.rs` that every message runs outside those loops: the
AAD's GHASH, the tail's counter blocks and keystream, the partial block, the
length block and the tag. Only `docs/CTGRIND.md`'s run covered them, on the
paths it took. No leak was known, and none was found.

Both modules need `std` for their detection, so they now also compile under
`ct-probes`, as `gcm_x86_asm` does, with detection reporting false there; the
probes run nothing. What ships with `std` is unchanged.

All six are straight-line after compilation, with no finding to excuse: each
loads its keys from fixed AES-256 round keys, and the round count and lengths
fold away. Counted in the listing: 14 AES rounds a block, 112 for eight, 42
for the short path's three blocks (`J0` and two of tail), and 16 `PCLMULQDQ`
for its four GHASH blocks (AAD, two of tail, the length).

`gcm_x86::probe_short` writes out what `run_narrow` does with no bulk part,
because `run_narrow` itself does not inline. Read in that form, it keeps
branches on the round count (its bounds and its loop) and on `encrypting`,
which the gate properly refuses to take on trust. Those are public, by reading
the listing on the day, and are not gated in that form. A test compares the
probes with FIPS 197 C.3, the portable backend and `seal_or_open`, so that what
the gate reads is the code that does the job.

Each mutation below is a branch on a value's low bit, applied, the gate run
and restored. On the state after AES's first round key, in `Keys::encrypt`:
fails `ct_aes256_aesni_encrypt` alone, as the batches have their own round
loops. On GHASH's input, in `Pending::flush`: fails both short probes, with
`flush` no longer inlined. On the partial block's output, in `finish`: fails
both short probes with `je`. The round loops of `encrypt8`, `ctr8` and
`decrypt` were not mutated.

Not probed: AES-128 and AES-192, which the same source compiles with other
round counts; other message lengths, which change only which blocks exist; and
the powers of `H` at key setup (`compute_powers`, since 2026-12-07 `compute_eager`
and the lazy `double`), whose use of `H` is read only in `ct_gcm_twist`.

## ML-KEM, P-256's table scan and SHA-512 on AVX2

Added 2026-11-04. Three things every AVX2 CPU runs on secrets had no probe,
because each exists only under `std`, or only where detection finds AVX2, and
the gate builds without `std`:

- `p256_x86::scan_avx2::<8>`, the generator table's window read, indexed by a
  digit of the secret scalar in signing. `ct_p256_table_add` reads the scan, but
  with detection reporting no AVX2 it reads `scan_sse2`.
- `avx2_512::compress`, SHA-512's compression, which HMAC-SHA512, HKDF and
  Ed25519's nonce hash put secrets through.
- `ic-mlkem/src/avx2.rs`: the NTT and its inverse, base multiplication,
  compression (to one bit and to eleven), twelve-bit decoding, `cbd2`,
  `normalize`, `to_mont`, `add_assign` and `reduce`. This section replaces what
  "ML-KEM decode regression" used to say, that they were outside the gate.

`ic-mlkem` gains a `ct-probes` feature for it, and these modules also compile
under `ct-probes`, as `gcm_x86_asm` does. What ships with `std` is unchanged but
for the one fix below.

The first run found one thing. `ntt` copied the polynomial into its sixteen
registers' array in a loop, and the compiler made the loop a call to `memcpy`,
on `s` during key generation and encapsulation's `y`. The length is fixed, so
this is not known to leak: it ran a libc routine the gate cannot read, on secret
data, inside a function documented as vector instructions. The loads are now
written out. Key generation, which runs the NTT most, measured as parity: 7.73
against 7.80 microseconds at ML-KEM-768, sixteen alternated runs a side, medians,
with a spread of 6.6 to 11.4.

What is left after that is loops over counters, excused by rule and held to the
counts in `X86_EXCUSE_CEILINGS` (for ML-KEM, until the generated assembly
below removed them); `cbd2`, `normalize`, `add_assign` and `reduce`
compile to none. A test compares both scans with the masked entry, including a
zero digit's no entry at all, and the existing tests compare each ML-KEM routine
with its scalar form. The probes forward to the routines and run nothing else.

### Mutations

Each applied alone, the gate run on x86-64 as `check.sh` runs it, and reverted:

- A `continue` on a zero mask in `scan_avx2`: four findings in
  `ct_p256_scan_avx2`.
- An early return on `w[0]` in SHA-512's `compress`: one finding in
  `ct_sha512_avx2_compress`.
- An early return on secret input in `cbd2`, `decode12`, `ntt` and
  `basemul_add`: one finding in each one's probe.
- The loop put back in `ntt`: `callq *memcpy` in `ct_mlkem_avx2_ntt`.
- A table index on data in SHA-512 (`K512[(a & 63) as usize]`): one finding, but
  on the loop's back edge, not on the load. The gate looks at branches and calls
  and has no rule for an index, so this kill is incidental, and an index that
  left the loop's shape alone would pass it. The "no data-dependent index" above
  rests on reading these listings, and on the prover where IronProof has a target.

Not probed: `rej_uniform` and `all_below_q_12`, which read the public matrix and
the public encapsulation key; compression to the widths between one and eleven,
which change a shift count and a mask; and whether `ntt` and `inv_ntt` leave the
polynomial in their stack arrays, which the gate does not look at. They do not
wipe them.

### ML-KEM's AVX2 kernels as generated assembly, 2026-12-03

The eleven routines behind the `ct_mlkem_avx2_*` probes are now generated
`asm!` blocks (`ic-mlkem/src/avx2_kernels.rs`, from
`scripts/gen_mlkem_avx2.py`), as ML-DSA's are: sixteen straight-line blocks
of integer-domain AVX2 (`vpaddw`, `vpsubw`, `vpmulhw`, `vpmullw`, `vpsraw`,
`vpsrlw`, `vpblendw`, `vpand`, `vpslld`, `vpsrld`, `vpaddd`,
`vpsubd`, `vpmulld`, `vpmovsxwd`, `vpackusdw`, `vpermq`, `vpshufb`,
`vinserti128`, `vpaddb`, `vpsubb`, `vpunpck*`, `vpsllq`, `vpsrlq`,
`vpblendd`, `vperm2i128`, `vmovdqu`), no `vmovaps` or `vxorps`, nothing
spilled, values crossing between blocks only through the polynomial, so the
stack arrays the paragraph above says `ntt` and `inv_ntt` left unwiped are gone.
`ic-mlkem/src/avx2.rs` calls them: `ntt_top` on each of the two register
groups, then `ntt_bottom` on the whole polynomial; the inverse in reverse;
every other routine one call, compression one kernel per width ML-KEM uses
(1, 4, 5, 10, 11) and the scalar function for any other. The intrinsics stay,
test-only, as a second oracle beside the portable code (`avx2_oracle.rs`).
`rej_uniform` and `all_below_q_12`, which see only public data, stay
intrinsics. `vpmullw`, `vpmulhw` and `vpmulld` are on Intel's MCDT list; the
guard and the register wipe stay where they were, per operation in
`scheme::mcdt_and_wipe`, outside the blocks.

The probes now compile to calls into those blocks and nothing else; LLVM
writes the transforms' two-trip loops out. Counter loops excused, before and
after: `ct_mlkem_avx2_ntt` 1 and 0, `ct_mlkem_avx2_inv_ntt` 2 and 0,
`ct_mlkem_avx2_basemul_add`, `_compress_1`, `_compress_11`, `_decode12` and
`_to_mont` 1 and 0 each; `_cbd2`, `_normalize`, `_add_assign` and `_reduce` 0
and 0. Their `X86_EXCUSE_CEILINGS` entries are gone. IronProof has no result
for these kernels yet; every probe's code changed.

#### Bounds, and the chain through the callers

The generator proves each kernel for stated input bounds, its preconditions,
and writes the output bounds it proved, its postconditions, per lane into the
kernel's proof map (`scripts/mlkem_avx2_proof_map/<kernel>.json`, `inputs`,
`outputs` and `preconditions`); a Barrett or Montgomery step's functional claim
holds only inside them. Barrett reduction, `normalize`'s masked addition and
`decode12`'s reduction are bounded by running every value of the lane's input
interval through the exact operation; the rest by interval arithmetic, which
refuses any 16-bit sum the scalar code makes that could overflow.

| Kernel | Precondition | Postcondition |
|---|---|---|
| `ntt_top` | `[-q, q]` | `[-8845, 8845]` |
| `ntt_bottom` | `[-8845, 8845]` (`ntt_top`'s output) | `[-1665, 1665]` |
| `inv_ntt_bottom` | `[-16384, 16383]` | `[-1832, 1832]` |
| `inv_ntt_top` | `[-1832, 1832]` (`inv_ntt_bottom`'s output) | `[-1704, 1704]` |
| `basemul_add` | `a`, `b` in `[-q, q]`, accumulator in `[-8q, 8q]` | accumulator in `[-30300, 30300]`; the product alone is within `[-3668, 3668]` |
| `compress_d` | `[0, q - 1]` | `[0, 2^d - 1]` |
| `decode12` | any bytes | `[0, q - 1]` |
| `cbd2` | any bytes | `[-3, 3]` (the true range is `[-2, 2]`; intervals over two-bit fields do not see it) |
| `normalize` | any `i16` | `[0, q - 1]` |
| `to_mont` | any `i16` | `[-2341, 2341]` |
| `reduce` | any `i16` | `[-1665, 1665]` |
| `add_assign` | both in `[-16384, 16383]` | the sum, in `[-32768, 32766]` |

The two transforms' halves chain by construction: the generator takes each
second block's precondition from the first's postcondition. The callers, in
`scheme.rs` (streaming, held-matrix and prepared-key paths alike):

- `ntt` takes sampled noise (`cbd2` or `cbd3`, within `[-3, 3]`) in key
  generation and encryption, and `Decompress_du` of the ciphertext (`[0,
  q - 1]`) in decryption: inside `[-q, q]`.
- `basemul_add`'s first operand is a matrix entry from `SampleNTT` (`[0,
  q - 1]`) or an element of `t` or `s` decoded by `decode12` (`[0, q - 1]`),
  or a prepared copy of one; its second is a transform output (`[-1665,
  1665]`). The accumulator starts at zero and takes `k <= 4` products, so
  before the `j`th it is within `(j - 1) 3668 <= 11004 <= 8q`.
- `reduce` follows every accumulation (any input), and `inv_ntt` always
  follows a `reduce` (`[-1665, 1665]`, inside `[-16384, 16383]`).
- `to_mont` takes a reduced row; `add_assign` adds a transform output to
  `to_mont`'s (within `[-4006, 4006]`), noise to an inverse transform's output,
  and `Decompress_1` of the message (`0` or `1665`) to that: within
  `[-1707, 3372]`, inside `[-16384, 16383]`.
- `normalize` follows a `reduce`; every compression takes `normalize`'s output
  (`[0, q - 1]`).
- `decode12` and `cbd2` take any bytes.

Checked as well as argued: a one-off run, not committed, with a panicking
bound check at the entry of each AVX2 call in `avx2.rs`, through the whole
workspace's tests (ACVP, Wycheproof, the KATs and self-tests, HPKE, X-Wing,
the TLS handshakes and every unit test), found no call outside its kernel's
precondition. Test code that calls a kernel outside them does so on purpose:
the past-the-bounds inputs of `avx2::tests` (values anywhere in `i16`, and the
forward transform at `2^14`), compared with the intrinsics only, which wrap
as the assembly does. `compress_encode` is public: a caller passing
coefficients outside `[0, q)` gets the intrinsics' wrapped integers, as
before, not the proved range.

#### Equivalence and mutations

The generator simulates the emitted instructions against the portable
integers bit for bit and against the arithmetic modulo q (FIPS 203's rounding
for compression), then runs every routine whole as `avx2.rs` calls it against
an independent transcription of the portable loops, including the reductions
at all 65536 values, compression at every `x` below q for each width, and
decoding at every twelve-bit value. In Rust, `avx2::tests` compares assembly,
intrinsics and portable code three ways at and inside every precondition and
the assembly with the intrinsics past them; the existing tests compare it with
the portable code; the ACVP and Wycheproof ML-KEM vectors pass through it.
Each of these, applied alone and reverted, is caught by the generator's
simulation and, injected into the generated file, by the Rust tests: a
`vperm2i128` immediate flipped (0x20 to 0x31) in `ntt_bottom`; a Barrett
reduction's `t q` subtraction dropped in `inv_ntt_bottom`; the first inverse
butterfly's subtraction operands swapped. The dropped subtraction leaves the
result correct modulo q, so the KEM tests and vectors pass it; only the
bit-exact comparison catches it.
Three more, on base multiplication's simplifications below, are caught the
same way: the `vpshufb` swap's control, the pair sum's shift direction, and
the shared quotient taken from the wrong operand.

Base multiplication takes the three simplifications LLVM made to the
intrinsics: `a q^-1` computed once for both of `a`'s products (`mullw` is a
product modulo `2^16`, so `(a q^-1) b = (a b) q^-1` there), the swap of each
pair's words one `vpshufb`, and the odd sum `cross + (cross << 16)`, whose
even lanes the blend drops; the generator's simulation is what shows them
equal. In formula order without them it measured 30 percent slower than the
intrinsics in one process; with them, and four registers interleaved, it is
at parity. Whole operations are at parity too (bench `vg-pq`, ten alternating
rounds, 2026-12-03; the figures are in the commit).

## ML-DSA on AVX2

Added 2026-12-03. `ic-mldsa/src/avx2.rs` runs the NTT, its inverse and the
pointwise products eight coefficients to a register wherever detection finds
AVX2 under `std`. In signing all four see secrets: the NTT takes `s1`, `s2`,
`t0` and `y`, the inverse `c * s1`, `c * s2`, `c * t0` and `w`, and the
products pair `c` and `A` with them. They are the scalar routines' integers,
coefficient for coefficient; a test compares the two forms on 308 inputs at
the edges of and inside each routine's input bound.

`ic-mldsa` gains a `ct-probes` feature, as `ic-mlkem` has, and the module also
compiles under it. The probes forward to the routines and run nothing else.

The first run found bounds checks, and their panic path, in both transforms:
the zetas of the 16-apart and 8-apart layers were indexed by the block number
inside the block loop, and the butterfly loops over register indices were left
rolled, so each register index was checked. Neither depends on a secret, but a
bounds check is a branch the gate rejects and a panic path in a routine that
must have none. Each block's zetas are now its own constant table entry and the
butterflies are written out. What is left is loops over counters, excused by
rule and held to `X86_EXCUSE_CEILINGS`: the NTT's four register groups and four
blocks, the same in the inverse plus its scaling over eight registers, and the
products' thirty-two registers.

### Mutations

Applied alone, the gate run on x86-64, and reverted: an early return on
`c[0] == 0` at the top of `ntt` gives one finding in `ct_mldsa_avx2_ntt`.

Not probed: whether the transforms leave coefficients in their stack arrays,
which the gate does not look at; signing's stack scrub covers them in `std`
builds, the only builds that run them.

### Generated assembly, 2026-12-03

The four routines are now generated `asm!` blocks
(`ic-mldsa/src/avx2_kernels.rs`, from `scripts/gen_mldsa_avx2.py`), as the
f51x4 and NIST IFMA kernels are: six straight-line blocks of integer-domain
AVX2 (`vpaddd`, `vpsubd`, `vpmuldq`, `vpsubq`, `vpsrlq`, `vpblendd`,
`vpunpck*`, `vperm2i128`, `vmovdqu`), no `vmovaps`, `vxorps` or `vpmulld`,
nothing spilled, values crossing between blocks only through the
polynomial. `ic-mldsa/src/avx2.rs` calls them: `ntt_top` on each of the
four register groups and `ntt_bottom` on each of the four blocks with that
block's zeta table, the inverse likewise, each product one call over the
whole polynomial. The intrinsics stay, test-only, as a second oracle
beside the portable code (`avx2_oracle.rs`): they wrap where the portable
code panics in a debug build, so the assembly is compared with them past
the input bounds as well as inside them.

The probes now compile to calls into those blocks and nothing else: LLVM
writes the transforms' four-trip loops out. Counter loops excused, before
and after: `ct_mldsa_avx2_ntt` 2 and 0, `ct_mldsa_avx2_inv_ntt` 3 and 0,
`ct_mldsa_avx2_pointwise` 1 and 0, `ct_mldsa_avx2_pointwise_acc` 1 and 0;
their `X86_EXCUSE_CEILINGS` entries are gone. The generator also writes a
proof map per block (`scripts/mldsa_avx2_proof_map/`: the scheduled graph,
the meaning of every node, every `vpmuldq` with its operands, each lane's
coefficient and the bounds the generator proved) for IronProof's
functional targets.

IronProof has since proved all six blocks (`ntt_top`, `ntt_bottom`,
`inv_ntt_top`, `inv_ntt_bottom`, `pointwise`, `pointwise_acc`), as built from
IronCrypto 054f2c2, at IronProof f16b27e (its `docs/RESULTS.md`, "ML-DSA AVX2
blocks at IronCrypto 054f2c2"). `avx2_kernels.rs` and the six blocks' maps are
unchanged on this branch. Each block is functional (every output lane is the
map's exact integer expression through the Montgomery product, and every
output register is inside its stated bound, for every input inside the
preconditions), constant time, register-clean and memory safe. The results
are uncertified: the bound compositions treat each product as an
uninterpreted function bounded by a proved interval lemma (IronProof's
`abstraction` flag, where a sat answer is `unknown`, never `refuted`), the
inverse transforms are proved in stages joined at cuts, and no run used
`--certify`.

One step is argued, not proved: chaining `pointwise_acc` along a row.
IronProof proves one call for an accumulator inside `+-8q` (`+-67043336`),
and reports that the output, up to `+-72558059`, is not inside that bound
again. The library never relies on that. Both callers in `scheme.rs`
(`row_sum`, under `row_times`, and signing's `w = A*y`) start each accumulator at
`Poly::ZERO` and make exactly `l` calls, at most 7 (ML-DSA-87's `l`). Each
call adds one Montgomery product, which IronProof bounds by `5514723` (the
`pointwise` output). So before call `j` the accumulator is within
`(j - 1) * 5514723 <= 6 * 5514723 = 33088338`, inside the precondition. After
the last call it is within `7 * 5514723 = 38603061 < 8q`, which is what
`reduce` takes. The generator checks the same inequality (`7 products ->
pointwise_acc accumulator` in `scripts/gen_mldsa_avx2.py`). The induction
over the calls is this argument; no tool checked it. Verification
(`w1_encoded`, 2026-12-07) then subtracts one more product, `c * t1`, from
a row's reduced sum and reduces again: within `6283009 + 5514723 = 11797732`,
inside the same `reduce` precondition, so each row takes one inverse
transform rather than two.

### Signing's rounding and bound checks, 2026-12-03

A signing attempt spent about as long in scalar rounding and checks as in
everything else (about 12 microseconds of 22 for ML-DSA-65, plus 7.7 in
the final `MakeHint`). Those steps are now generated too, from the same
generator into a second file (`ic-mldsa/src/avx2_round.rs`), eight blocks,
each one whole polynomial, straight-line, nothing spilled:

- `reduce`: `reduce32` of a sum of up to seven products, before each
  inverse transform.
- `w1_32`, `w1_88`: `w = caddq(reduce32(w))` and `HighBits(w)`, for each
  `gamma2`.
- `z`: `z = reduce32(y + c s1)` and the check `|z| < gamma1 - beta`.
- `r0_32`, `r0_88`: `w = w - c s2` and the check on `LowBits(w)`.
- `hint_32`, `hint_88`: the check `|c t0| < gamma2` and
  `MakeHint(-c t0, w - c s2 + c t0)`.

`Decompose` is the constant-time multiply-and-shift form the portable
code uses, so these add `vpmulld` to the integer-domain instructions
(with `vpsrad`, `vpsrld`, `vpslld`, `vpand`, `vpandn`, `vpor`, `vpxor`).
Every block runs inside the existing MCDT guard and register clear; the
residue test's guard counts (key generation 2, signing 1) are unchanged,
and it passes in the default build and at `x86-64-v4`.

The checks no longer branch per polynomial. Each marks a flags vector, a
lane below zero once any coefficient failed, and signing reads it once
after every `z` and `r0` check of the attempt, then once after the hints,
so the time says whether an attempt was rejected (which the retry makes
public) and not which polynomial or which check. The portable path keeps
the same flags in one lane. With `std`, the `[-eta, eta]` check on `s1`
and `s2` is made on the coefficients `SignHeap::new` decodes anyway, OR-ing
their offsets with no branch on any one, instead of decoding them a second
time; `secrets_in_range` remains for builds without `std`.

The generator proves each block's bounds by interval arithmetic, with an
exact case split where an interval loses the correlation (a value and
its conditional correction), refuses any overflow, simulates the emitted
instructions against the portable code's integers and against an
independent transcription of FIPS 204's `Decompose`, and checks the input
bounds chain: an NTT's output into a product, seven products into
`reduce`, `reduce`'s output into the inverse transform, its output into
`w1`, `z`, `r0` and `hint`. A test compares each block with the portable
code over every value of `[0, q)` for `w1` and `r0` and over random inputs
at and inside every bound, with the flags compared too. A proof map per
block is in `scripts/mldsa_avx2_proof_map/`; IronProof has no result for
them.

The eight probes (`ct_mldsa_avx2_reduce`, `_w1_32`, `_w1_88`, `_z`,
`_r0_32`, `_r0_88`, `_hint_32`, `_hint_88`) compile to one call into
their block each, with no counter loop to excuse. The first run found a
branch in three of them: one probe function took `gamma2` as a flag and
chose the block, a public choice but a branch the gate rejects. Each
`gamma2` now has its own probe function.

## AES-GCM on x86-64, 2026-10-13

The 128- and 256-bit fused AES-GCM kernels became assembly
(`ic-cipher/src/gcm_x86_asm.rs`), and with that a body the gate can read as
written. Seven probes, in `ic_cipher::ct_probes`, all at AES-256 (the round
count is a const parameter; `.if` assembles the extra rounds in or out, so
there is no branch on the key size either):

- `ct_gcm_clmul8_seal`, `ct_gcm_clmul8_open`: the eight-block loop over three
  groups, sealing (the first group encrypted alone, two stitched iterations,
  the last group hashed alone) and opening (three stitched iterations).
- `ct_gcm_vaes256_seal`, `ct_gcm_vaes256_open`: the same on the sixteen-block
  `ymm` loop.
- `ct_gcm_clmul8_group`, `ct_gcm_vaes256_group`: a one-group message,
  counter mode then GHASH, two straight-line blocks.
- `ct_gcm_twist`: a power of `H` multiplied by `x^-1` at key setup, which
  reads `H`'s top bit as a mask (`psrad`), not a branch.

The loops' only branch is their back edge. Each excused finding, read in
`target/ct-audit/probes/x86_64-unknown-linux-gnu.s` (rustc 1.99.0):

| Probe | counter loop | where |
| --- | --- | --- |
| `ct_gcm_clmul8_seal` | 1 | `movl $2, %r9d` before the loop; `decq %r9; jne` closes it; nothing else in the loop writes r9 |
| `ct_gcm_clmul8_open` | 1 | the same with `movl $3, %r9d` |
| `ct_gcm_vaes256_seal` | 1 | `movl $2, %r9d`; `decq %r9; jne` |
| `ct_gcm_vaes256_open` | 1 | `movl $3, %r9d`; `decq %r9; jne` |

The counter is the group count, a length. The data pointer is stepped by
`addq $256, %rdi` (or 128) beside it. `X86_EXCUSE_CEILINGS` holds each at 1.

Mutation: `ptest xmm10, xmm10; jz 7f; nop; 7:` inserted into the eight-block
reduction, on the unreduced GHASH sum, fails `ct_gcm_clmul8_seal` (twice:
in the loop and in the last group's hash), `ct_gcm_clmul8_open` and
`ct_gcm_clmul8_group`, each on the `je`; restored, all pass. The branch
inside the loop is not excused: it is in the loop but is neither its exit
nor its back edge.

The 512-bit kernels, `zmm_groups` and `zmm32_groups` in `gcm_x86_asm.rs`, are
probes at AES-256: `ct_gcm_vaes512_seal`, `ct_gcm_vaes512_open` (three groups)
and `ct_gcm_vaes512x32_seal`, `ct_gcm_vaes512x32_open` (two groups of
thirty-two blocks). Each takes the round count at run time and dispatches on
it inside its AES rounds (`cmp $10` and `cmp $12`, then `je`). That dispatch
is excused by the round-count dispatch rule in `scripts/check-ct.py`, and
only in those four probes, each up to its count (2, 2, 4, 2). The round count
is the key length's, which is public. The probes fix it at 14, so the dispatch
never takes the 10- or 12-round branches, and the gate does not read those
paths; the 128- and 256-bit kernels take it as a constant instead. Their loop
back edges are the counter loop, excused as before.

The sealing body of `zmm32_groups` also has a loop-count guard before its loop:
`decq %r10; je`, which skips the loop when the group count is one. The
"loop-count guard" rule in `scripts/check-ct.py` excuses it, and only in
`ct_gcm_vaes512x32_seal`, once (ceiling 1). The rule needs the `dec` to be on
the loop's own counter, the branch to sit outside the loop, and its target to
begin after the back edge. The group count is the message length's, so it is
public; the probe fixes it at two, so the skip is never taken and the gate
never reads that path. A branch within a loop, or on a register that is not the
loop's counter, is not excused.

Not covered: the AAD, tail, length-block and tag code (`Pending`,
`finish`), intrinsics that branch on lengths; and the choice of kernel,
which branches on the CPU's features. Valgrind (docs/CTGRIND.md) runs the
AES-GCM path the CPU it runs on selects.

x86-64 probes: 137, up from 135, the ChaCha20 eight-block AVX2 probe
(`ct_chacha20_avx2_eight_blocks`, its keystream scratch passed in) and the
Keccak four-way AVX2 probe (`ct_keccak_x4_permute`, the `ic-hash` AVX2
permutation, now compiled under `ct-probes` without `std`).

Probe count: forty-one on x86-64 alone, where there were thirty-four. All
eighty-five pass on x86-64, and the forty-four on each 32-bit target are
unchanged: 85 + 3 x 44 = 217 gating probe/target checks.

## RSA on MULX/ADX in eight-word blocks, 2026-10-13

The MULX/ADCX/ADOX backend (`ic-rsa/src/uint/x86.rs`) was rewritten for
speed: a straight-line product and square at 16 words, the width of an
RSA-2048 prime; product, square and reduction in eight-word register blocks
at the other multiples of eight; the final conditional subtraction in
assembly, by mask; and the exponentiation's table read (`select`) as an SSE2
masked scan. The older interleaved kernel remains for widths that are a
multiple of four but not of eight, which no RSA key has. Squaring, which was
not probed (above, "Not covered"), now has its own kernels and probes.

Probes: `ct_rsa_adx_mont_mul_2048` now reads the block kernels;
`ct_rsa_adx_mont_sqr_2048` is new, for the block square; and
`ct_rsa_adx_mont_mul_1024` and `ct_rsa_adx_mont_sqr_1024` are new, for the
straight-line kernels that RSA-2048 signing spends its time in. Each runs the
kernel and the final subtraction on an uninitialised scratch buffer, as the
library now does: the kernels write every word of it before reading it, so
the 66-word `memset` the old probe had is gone, and with it that ceiling.
`ct_rsa_select_2048` reads the SSE2 scan, which is a loop.

### The ceilings, read on 2026-10-13, rustc 1.99.0

| Probe | counter loop | unconditional jump | constant memset |
| --- | --- | --- | --- |
| `ct_rsa_adx_mont_mul_2048` | 10 | 10 | 0 |
| `ct_rsa_adx_mont_sqr_2048` | 11 | 11 | 0 |
| `ct_rsa_adx_mont_mul_1024` | 2 | 2 | 0 |
| `ct_rsa_adx_mont_sqr_1024` | 2 | 2 | 0 |
| `ct_rsa_select_2048` | 1 | 1 | 0 |

Each excused finding, read in `target/ct-audit/probes/x86_64-unknown-linux-gnu.s`:

- The 16-word kernels have no branch at all. Both 1024-bit probes' four
  findings are the final subtraction (`x86::finish`): two loops, each
  `jrcxz` leaving and `jmp` closing it, rcx set to `-4` (16 words, four a
  turn) before each and stepped only by `lea 1(%rcx)`, which leaves the
  borrow chain alone.
- `ct_rsa_adx_mont_mul_2048`: four product blocks and four reduction blocks,
  each a loop over its groups of eight steps -- `testq %rbp, %rbp; je` at
  the top, `decq %rbp`, `jmp` back -- with rbp loaded from rcx or rax, set
  to `$4` (product) and `$3` (reduction) before each block; and the final
  subtraction's two loops, rcx `$-8`.
- `ct_rsa_adx_mont_sqr_2048`: four blocks of cross products, the same loop
  shape with the group count `$3`, `$2`, `$1` and `0`; the diagonal's loop,
  `jrcxz`/`jmp` with rcx `$-8`; four reduction blocks, `$3` each; and the
  final subtraction.
- `ct_rsa_select_2048`: the scan's loop over pairs of words, `jrcxz`/`jmp`,
  rcx `$-16`. Inside it, sixteen `movdqu`/`pand`/`por` at fixed offsets from
  the table, one per entry; the masks are computed in Rust as before.

Every count starts at a constant derived from the width. Nothing in any of
the kernels indexes memory by a value.

### Mutations

Applied one at a time to the library, the check run, and restored:

- `test rax, 1; jz 7f; nop; 7:` in every step of the 16-word kernels: fails
  `ct_rsa_adx_mont_mul_1024 -> ...x8611mont_mul_16: je .Ltmp19`.
- The same in every step of the block kernels: fails
  `ct_rsa_adx_mont_mul_2048 -> ...x8611mont_mul_8n: je .Ltmp21`.
- A branch on the selected words in the SSE2 table read: fails
  `ct_rsa_select_2048: je .Ltmp17`.
- The final subtraction run twice in the 1024-bit square: fails
  `ct_rsa_adx_mont_sqr_1024: 4 findings excused as counter loop, more than
  the 2 reviewed`.

Restored, all pass. Probe count, after merging the IFMA exponentiation and
P-384 window probes from master: forty on x86-64 alone, three of them these.
All eighty-four pass on x86-64, and the forty-four on each 32-bit target are
unchanged: 84 + 3 x 44 = 216 gating probe/target checks. The IFMA
exponentiation probes read their own table scan, not this one, and their
counts are as master left them.

After this merged with the AES-GCM probes above: forty-nine on x86-64
alone, ninety-three there, 93 + 3 x 44 = 225 gating probe/target checks.

## RSA-4096's primes by Karatsuba, 2026-10-14

At 32 words, the primes of RSA-4096 and an RSA-2048 modulus, the
MULX/ADCX/ADOX product and square are now one level of Karatsuba over the
16-word kernels without their reduction (`kmul_32`, `ksqr_32` in
`ic-rsa/src/uint/x86.rs`), then the reduction in eight-word blocks as
before. The exponentiation reads the exponent five bits at a time from 16
words up, a table of 32 entries, and where the CPU has AVX2 reads that table
entry by entry into `ymm` accumulators (`select_avx2`). Every `asm!` block
of the backend starts on a 64-byte boundary (CHANGELOG.md has why).

The sign of Karatsuba's middle term, `(a1 - a0)(b1 - b0)`, is a secret.
Each difference is computed as its absolute value: the subtraction on one
borrow chain, `sbb rcx, rcx` for the mask, then the words XORed with the
mask and the mask's low bit carried in from the bottom. The product of the
two absolute values is added or subtracted by mask too: XORed with the
complement of the two masks' XOR and the low bit carried in, so that
subtracting is adding the two's complement, and the top word corrected by
the mask. The square always subtracts, complementing with `not`. Nothing
branches and no address depends on either.

Probes. `ct_rsa_adx_mont_mul_2048` and `ct_rsa_adx_mont_sqr_2048` now read
the Karatsuba kernels, which are what `mont_mul` and `mont_sqr` take at 32
words; the eight-word blocks they replaced there are still what RSA-3072's
primes (24 words) and the 3072- and 4096-bit moduli run, and are read at
1536 bits by two new probes, `ct_rsa_adx_mont_mul_1536` and
`ct_rsa_adx_mont_sqr_1536`. `ct_rsa_select32_2048` reads the SSE2 scan of a
32-entry table, which a build without `std` takes, and
`ct_rsa_select32_avx2_1024`, `_1536` and `_2048` the AVX2 read at each prime
width, the masks computed from the secret digit inside each probe. Six new
probes, all x86-64 only.

### The ceilings, read on 2026-10-14, rustc 1.99.0

| Probe | counter loop | unconditional jump |
| --- | --- | --- |
| `ct_rsa_adx_mont_mul_2048` | 6 (was 10) | 6 (was 10) |
| `ct_rsa_adx_mont_sqr_2048` | 6 (was 11) | 6 (was 11) |
| `ct_rsa_adx_mont_mul_1536` | 8 | 8 |
| `ct_rsa_adx_mont_sqr_1536` | 9 | 9 |
| `ct_rsa_select32_2048` | 1 | 1 |
| `ct_rsa_select32_avx2_1024` | 1 | 1 |
| `ct_rsa_select32_avx2_1536` | 1 | 1 |
| `ct_rsa_select32_avx2_2048` | 1 | 1 |

Each excused finding, read in
`target/ct-audit/probes/x86_64-unknown-linux-gnu.s`:

- The 2048-bit probes call `mont_mul_32` or `mont_sqr_32`, which call
  `mul_16` or `sqr_16` three times; those, the absolute differences and the
  recombination have no branch. Their six findings are the reduction's four
  blocks, each a loop over its groups of eight steps -- `testq %rbp, %rbp;
  je` at the top, `decq %rbp`, `jmp` back, rbp the group count, `$3` -- and
  the final subtraction's two loops, `jrcxz`/`jmp` with rcx `$-8`.
- The 1536-bit product: three product blocks and three reduction blocks,
  each the same group loop, rbp `$3` for the product's and `$2` for the
  reduction's, and the final subtraction's two loops, rcx `$-6`. The
  square: three blocks of cross products, rbp `$2`, `$1` and zero; the
  diagonal's `jrcxz` loop, rcx `$-6`; three reduction blocks, `$2`; the
  final subtraction.
- `ct_rsa_select32_2048`: the scan's loop over pairs of words, `jrcxz`/`jmp`,
  rcx `$-16`, and inside it 32 `movdqu`/`pand`/`por` at fixed offsets from
  the table and from r8, which is the table plus 8192.
- The AVX2 reads: one loop over the 32 entries, `jrcxz`/`jmp`, rcx `$-32`
  (set in the kernel) stepped by `lea`, rdi stepping 512 bytes (one entry) and rsi 8 (one
  mask); inside it, `vpbroadcastq` of the mask and four, six or eight
  `vpand`/`vpor` at fixed offsets from rdi.

Every count starts at a constant derived from the width or the table size.
The ceilings of the two 2048-bit probes went down, not up: the Karatsuba
kernels loop less than the blocks did.

### Mutations

Applied one at a time to the library, the check run, and restored:

- `test qword ptr [rsi], 1; jz 7f; nop; 7:` on a word of the middle product
  in the square's recombination: fails
  `ct_rsa_adx_mont_sqr_2048 -> ...x8611mont_sqr_32: je .Ltmp73`.
- `jrcxz 7f; nop; 7:` on the absolute difference's mask: fails both
  2048-bit probes (`mont_mul_32: jrcxz .Ltmp51`, `.Ltmp52`; `mont_sqr_32:
  jrcxz .Ltmp75`).
- `vptest ymm7, ymm7; jz 7f; nop; 7:` on the selected words in the AVX2
  read: fails `ct_rsa_select32_avx2_2048 -> ...select_avx2_32w: je
  .Ltmp87`.

Restored, all pass. Running the recombination three times instead of once
passes the gate, as it should: it adds no branch, and the tests catch it.

Valgrind (docs/CTGRIND.md) runs RSA-4096 signing on these kernels with the
backend forced (`ic-rsa-4096-sign-adx`), the AVX2 table read included.

Probe count: seventy-six on x86-64 alone, where there were seventy: 120 on
x86-64, and 120 + 3 x 44 + 51 = 303 gating probe/target checks.

## P-256 and P-384 on AVX-512 IFMA, 2026-10-13

`nist::ifma` runs P-256's and P-384's three scalar multiplications --
`Point::mul_scalar` (ECDH from key bytes), a prepared key's `Comb::mul` and
the generator table's `gentable::mul` (signing's `k * G`) -- on point
formulas that are each one block of assembly, generated by
`scripts/gen_nist_ifma.py` (`nist::ifma_kernels`). The generator emits no
branch and no address but a base register plus a constant: a selection
between results is `VPBLENDVB` under a mask the caller makes from the digit
without a comparison. Eighteen probes, all x86-64 only, read the compiled
code:

- The fourteen kernels, P-256's and P-384's `double`, `add`, `madd`,
  `madd4`, `from_fp`, `to_fp` and `to_fp4`, each called through the probe
  with buffers as large as any of them uses. Every one is straight-line: no
  finding, nothing excused.
- `ct_p256_ifma_select` and `ct_p384_ifma_select`: `nist::ifma::select`, the
  read each digit of `mul_scalar` makes -- masks from the digit's magnitude
  (`arith::masks_for`, behind its barrier), every one of the sixteen entries
  read and masked in AVX2 (`scan_avx2`), and the digit's sign and zero masks
  computed arithmetically. One finding each, excused as a counter loop
  (ceiling 1): `incq %rax; cmpq $16, %rax; jne`, the scan's loop over the
  entries, rax zeroed before it and written nowhere else in it, the masks
  read at rax and the entries through rdi, which steps one entry (160 or 256
  bytes) a pass. The digit decides only the masks. The first build of these
  probes also failed on a `memcpy` that returned the entry by value; the
  scan now writes into the caller's vector.
- `ct_p256_ifma_from_limbs` and `ct_p384_ifma_from_limbs`: a `to_fp`
  output, a secret-derived coordinate, packed into words and brought below
  p by masked subtractions -- one on P-256, four on P-384, as many as the
  generator's bounds say the value needs. Straight-line. The first version
  packed through a loop over a slice whose positions were runtime values;
  P-384's failed with 33 branches on those positions, and both now pack
  through fixed shifts.

Two mutations, each restored afterwards:

- `if magnitude == 0 { *out = V::zero() } else { scan }` in `select`:
  fails both `select` probes, `je` and `jmp` on the new branch.
- A second masked pass over the entries, with other masks: LLVM fused it
  into the scan's own loop, so there is still one counter loop and both
  probes pass, correctly. That the ceiling holds was checked by lowering
  `ct_p256_ifma_select`'s to zero instead: "1 findings excused as counter
  loop, more than the 0 reviewed", and a failure.

### Not covered

- **The multiplications as a whole.** `table_mul` needs `std`, and the
  probe build has none. `mul_scalar` and `comb_mul` compile without it, but
  besides the probed pieces they hold loops over counts fixed by the curve,
  the digit recoding shared with the `Fp` multiplications
  (`signed_digits_w`, not probed there either, whose test for a window
  straddling two words is on a public bit position, not a loop counter),
  and the complete addition at the end, which without `std` runs P-384's
  generic field, whose loops the rule cannot read as counters ("Prepared
  ECDH public keys" has the same finding). The accumulator's identity is an
  AND of the digits' zero masks, `acc_inf &= zero`; nothing tests it.
- **Valgrind.** Valgrind's CPUID reports no AVX-512, so `scripts/ctgrind.sh`
  runs P-256 ECDH and ECDSA signing on the MULX/ADX path, and this path is
  read by the compiled-code gate alone (docs/CTGRIND.md).

Probe count: fifty-five on x86-64 alone, where there were thirty-seven. All
ninety-nine pass on x86-64, and the forty-four on each 32-bit target are
unchanged: 99 + 3 x 44 = 231 gating probe/target checks.

## P-256 and P-384 without IFMA, on one buffer, 2026-10-14

On a CPU with BMI2 and ADX but without AVX-512 IFMA, P-256's and P-384's
variable-base multiplications (`p256_x86::mul_scalar`,
`p384_x86::mul_scalar`) and P-256's generator-table multiplication
(`p256_x86::table_mul`) now run on one buffer per multiplication, the
accumulator in its first three slots: five doublings in place
(`double_in_place_adx`, generated beside `double_adx`) and then one addition
per digit, whose identity cases are selected by masks as
`Point::add_unequal` and `Point::add_affine_unequal_or_keep` select them.
P-384's window is `AffineWindow`'s and its additions mixed. The field
corrections in both generators are now one carry chain and a `cmov` per
word, taking the sum where it carried out of the top word; the fused
`c*a - d*b` operations fold once and correct once, through a mask. The
divsteps of both inversions run in rounds of packed steps, in assembly on
x86-64 (`nist::safegcd_x86`), each decision a `cmov` on the flags of a
`test`. None of it branches by construction; five new probes read the
compiled code, all x86-64 only:

- `ct_p256_point_double_in_place_adx` and
  `ct_p384_point_double_in_place_adx`: the doublings in place.
  Straight-line, no finding.
- `ct_p384_ladder_add`, `ct_p256_ladder_add` and `ct_p256_table_add`: one
  digit's addition in each multiplication -- the entry's read for a secret
  digit, the formula, and the masked selections after it (`ladder_add`,
  `table_add`, the functions the multiplications call). One finding each,
  excused as a counter loop (ceiling 1), the read's loop over the window:
  P-384's `AffineWindow::select`, out of line, `incq %rax; cmpq $16, %rax;
  jne`, the entry pointer stepped by `addq $96`; P-256's Jacobian window
  the same, 96 bytes an entry; the generator table's window
  `addq $8, %rax; cmpq $256, %rax; jne`, thirty-two entries of 64 bytes,
  rax indexing the masks. rax is zeroed before each loop and written
  nowhere else in it; the digit decides only the masks. The table read is
  the SSE2 one: the probes are built without `std`, and its AVX2 form is
  chosen only by the run-time detection `std` provides.

The three inversion probes read the assembly rounds: still no finding.
The `cmov`s choose between values already in registers, never between
addresses.

| Probe | counter loop | unconditional jump | constant memset |
| --- | --- | --- | --- |
| `ct_p384_ladder_add` | 1 | 0 | 0 |
| `ct_p256_ladder_add` | 1 | 0 | 0 |
| `ct_p256_table_add` | 1 | 0 | 0 |

Mutations, each restored afterwards:

- `if digit == 0 { return; }` at the top of P-384's `ladder_add`: fails
  `ct_p384_ladder_add`, `je` on the new branch.
- A `jnz` around a `mov` in place of one `cmovz` in the assembly divstep:
  fails `ct_p384_fp_invert` 62 times, once for each of a batch's 62 steps.
- `ct_p256_table_add`'s ceiling lowered to zero: "1 findings excused as
  counter loop, more than the 0 reviewed", and a failure.

### Not covered

- **The multiplications as a whole**, as for IFMA: the loops over digits
  and doublings have counts fixed by the curve, the recoding is shared with
  the `Fp` multiplications, the window is built from a public point, and
  the last, complete addition is the `Fp` form's.
- **Valgrind.** Its CPUID reports no ADX, so `scripts/ctgrind.sh` runs these
  curves on the baseline field and the generic loop; this path is read by
  the compiled-code gate alone.

Probe count: seventy-five on x86-64 alone, where there were seventy: 119 on
x86-64, and 302 gating probe/target checks with the other four targets
unchanged.

## Registers and stack after a kernel, 2026-10-14

Hardening, not constant time: a register or a dead stack slot left holding
a round key is not a timing leak, and nothing in the library reads one. It
is cleared so that a later disclosure -- a register file saved at a context
switch and dumped, a speculative read -- finds zeros. An asm review found the
kernels below left secret-derived values in vector registers; only the
ChaCha20 AVX-512 group ended with `vzeroall`.

| Kernel | Cleared | How often |
| --- | --- | --- |
| AES-GCM 128-bit (`gcm_x86_asm::x8_*`) | `pxor` of xmm0-15 (`x8_wipe!`) | each call |
| AES-GCM 256-bit (`gcm_x86_asm::y16_*`) | `vzeroall` for `vzeroupper` | each call |
| AES-GCM 512-bit (`gcm_x86_asm::zmm_groups`, `zmm32_groups`) | `vzeroall` for `vzeroupper` | each call |
| Ed25519 signing's table read (`fe64::edwards`, `block_scan!`) | `vzeroall` for `vzeroupper` | each read, 26 a signature |
| RSA table reads (`uint::x86::select`, `select32`, `select_avx2_*`) | `pxor` of xmm0-15 (`select`, `select32`); `vzeroall` | each read |
| RSA IFMA exponentiation (`uint::ifma::pow_fixed`) | `vzeroall` | once, at its end |
| P-256/P-384 IFMA (`nist::ifma`, generated kernels) | `vzeroall` (`Cleared`) | once per multiplication |

The SSE2 scan zeroes all sixteen because the compiler builds the per-entry masks, which
encode the exponent digit, in xmm2-4 before the block; it declares them clobbered so that
nothing the compiler left in them survives, and `check-ct.py` counts the vector registers
the compiler writes before a probe's last block, so a block that names fewer fails.

Every block that now ends with `vzeroall` already declared all sixteen
vector registers clobbered; each list was read again. None uses `zmm16`-31
or a mask register. The IFMA kernels are generated
(`scripts/gen_nist_ifma.py`), so the clearing is in the hand-written
`nist::ifma`: a guard held by `mul_scalar`, `comb_mul` and `table_mul`.
After every kernel call it cost P-384 ECDH about 2.5 percent (some 450
calls, each a `vzeroall`); once per multiplication it measures at parity.

Not cleared: the vector registers of AES-GCM's intrinsic (non-asm) tail,
key-setup and H-setup paths. The compiler allocates those registers, and a
clear written in Rust cannot be guaranteed to zero the ones that held a
secret, so no such clear is claimed for them. The asm kernels in the table
above do clear theirs.

Stack buffers, wiped by volatile stores in a guard's `Drop`:

- `p256_x86::Ladder`, the buffer `p256_x86::mul_scalar`, `table_mul` and
  `p384_x86::mul_scalar` run in (accumulator, entries, intermediates),
  once per multiplication. The per-formula buffers of `point_double` and
  its siblings are not wrapped: those formulas are also verification's,
  on public points.
- `p256_x86::Secret`, the scalar's bytes, the digit array and the selected
  entry (or its coordinates) in `p256_x86::mul_scalar`, `table_mul` and
  `p384_x86::mul_scalar`: wiped on every exit path by the same volatile
  stores, once per multiplication. Its test counts the three drops per call.
- `chacha::avx2::Words`, the eight-block kernel's keystream array, now
  the caller's and wiped once per message (`chacha::xor_keystream`).
- Not wiped by a guard: `sha3::x86`'s `a` and `e`. In the compiled code they
  are not arrays; LLVM splits them into values and spills to slots of its
  own (`permute_avx512vl`: a 968-byte frame, 151 stack references). Wrapping
  them in a wiping guard was tried: it gave them a 1600-byte home, zeroed
  on entry and wiped on exit, while the rounds kept spilling to their own
  slots, so it wiped nothing that held the state. Scrubbing the dead frame
  by its depth is what was then done; see "Stack scrubbing after SHA-3's
  keyed uses", below.

Verification paths, on public data, are left alone throughout.

### Checks

- `scripts/check-ct.py`, `X86_WIPED`: for 30 x86-64 probes -- the six
  AES-GCM ones, the fourteen IFMA kernels, the two Ed25519 reads, the
  seven RSA reads and exponentiations, and the ChaCha20 group -- the last
  inline-assembly block the probe runs that names a vector register must
  leave every register any of its blocks names known zero, read forward
  (`vzeroall` or a zeroing idiom zeroes; any other write to a register
  makes it unknown; a store of a zeroed register changes nothing). The
  IFMA probes end with the same `clear_vectors` the multiplications'
  guard runs. On master at be9fd78 the check fails 29 of the 30; only the
  ChaCha20 group passes. It reads the blocks, not what the compiler does
  with vector registers after them.
- The 512-bit AES-GCM kernels are not probes; a test in `gcm.rs` reads
  the 512-bit section of `gcm_x86_asm.rs` and requires four `"vzeroall",` endings and no
  `"vzeroupper",`.
- Tests on the guards' records: `the_buffer_multiplications_wipe_their_buffers`
  (P-256), `the_buffer_multiplication_wipes_its_buffer` (P-384),
  `the_eight_block_kernel_wipes_its_keystream`, and
  `each_multiplication_clears_the_vector_registers` (IFMA, one guard
  dropped per multiplication).

Mutations, each restored:

- `y16_seal`'s `vzeroall` back to `vzeroupper`: `ct_gcm_vaes256_seal`
  fails, all sixteen registers not zeroed.
- `clear_vectors` removed after the IFMA kernels (when it was per call):
  the fourteen IFMA probes fail.
- `Ladder`'s volatile store deleted: both ladder tests fail, `(1, 1)`.
- The eight-block keystream array unguarded: its test fails, `(0, 0)`;
  `Words`'s store deleted: `(1, 1)`.
- `comb_mul`'s guard deleted: the IFMA test fails, 0 drops.

The gate's findings and excuses on x86-64 are unchanged, probe for probe:
a zeroing instruction is not a branch.

## Stack scrubbing after SHA-3's keyed uses, 2026-10-16

Hardening, best effort. `ic_core::stack_scrub::<N>()` (`crates/ic-core/src/zeroize.rs`)
is an `#[inline(never)]` function. It declares an `N`-byte buffer, zeroes it
(one `rep stosb` on x86-64 since 2026-12-03, below; volatile 16-byte stores
elsewhere), fences, and returns. Called from a
function `C` after a deeper call chain below `C` has returned, it overwrites
the `N` bytes directly below `C`'s stack pointer, where those callees' dead
frames lie. It is `sodium_stackzero` in Rust.

It guarantees that the `N` bytes it reaches are zero when it returns. It does
not reach anything deeper than `N`, the caller's own frame, registers, the
heap, or a copy the compiler or the caller made elsewhere. It is not a
constant-time property and changes no output.

### What the x4 permutation leaves

Scratch harness, outside the repository (`E:/build/scrub/harness`), release,
x86-64 with AVX-512VL. The probe writes a sentinel over 96 KiB below its own
frame, runs the operation, and reads the region back. The deepest byte that
is no longer the sentinel is the depth reached; the nonzero residue is what a
later disclosure would find.

`KeccakX4::permute` on lane 0, final state (25 words), with
`stack_scrub::<N>` called from the probe after it returns:

| `N` | words of the state found below the probe | deepest residue |
| --- | --- | --- |
| none | 16 / 25 | 1991 bytes |
| 256 | 16 / 25 | 1951 bytes |
| 1024 | 12 / 25 | 1951 bytes |
| 2048 | 0 / 25 | 2127 bytes (the scrub's own zeros) |
| 4096 | 0 / 25 | 4175 bytes |

The state is in the dead region at depths between 1 and 2 KiB, so 2 KiB
reaches it; the 968-byte `permute_avx512vl` frame sits in that region.

### What the one-shot operations leave

The same probe, no scrub, deepest byte reached and nonzero residue (bytes):

| Operation | Deepest | Nonzero residue |
| --- | --- | --- |
| ML-KEM-768 keygen | 20687 | 11095 |
| ML-KEM-768 encapsulate | 14031 | 8355 |
| ML-KEM-768 decapsulate | 14223 | 6632 |
| ML-KEM-1024 keygen | 27311 | 15842 |
| ML-KEM-1024 encapsulate and decapsulate | 29279 | 16963 |
| ML-DSA-65 keygen | 27335 | 21872 |
| ML-DSA-65 sign | 30935 | 19268 |
| ML-DSA-87 keygen | 32551 | 26663 |
| ML-DSA-87 sign | 37463 | 23260 |
| KMAC256 `mac` | 1719 | 1049 |

With the scrubs in place, the residue that remains is the caller's own
buffers in the probe's frame (the `ek` and `dk` arrays, the `sk` and `pk`
arrays), which the scrub does not reach by design. Nothing nonzero remains
below the scrub region in the encapsulate, decapsulate, ML-DSA and KMAC
cases.

### Where it is called, and with what `N`

- ML-KEM, `scheme.rs`, `std` builds only: `keygen`, `keygen_deterministic`,
  `encapsulate`, `encapsulate_deterministic` and `decapsulate`. Each scrubs
  once, from the public function, with the work in an `#[inline(never)]`
  inner function. The size is `stack_scrub_bytes(k, keygen)`, by parameter
  set and operation:

  | Operation | Sets | Scrub |
  | --- | --- | --- |
  | `keygen`, `keygen_deterministic` | 512, 768, 1024 | 32 KiB |
  | `encapsulate`, `encapsulate_deterministic`, `decapsulate` | 512, 768 | 16 KiB |
  | `encapsulate`, `encapsulate_deterministic`, `decapsulate` | 1024 | 32 KiB |

  The 16 KiB figure for 512 and 768 encapsulate and decapsulate is the hot
  path and is what the harness needs for those (see the table below). Keygen
  at 512 and 768 is sized to 32 KiB as a margin on the measured 768 residue,
  not because the harness needed the full 32 KiB at 512.

  16 KiB is also the smallest of the sizes tried that clears ML-KEM-768. A
  scratch copy of 4a23318 with the 512/768 encapsulate and decapsulate size set
  to 0, 4, 8, 12 and 16 KiB (keygen and 1024 left at 32 KiB), each run twice,
  in the default layout and with `-align-all-functions=6`, gave the deepest
  nonzero byte below the operation's frame, in bytes, with the nonzero count:

  | Scrub | 512 encaps_det | 512 decaps | 768 encaps_det | 768 decaps |
  | --- | --- | --- | --- | --- |
  | none | 8975 / 4462 | 9919 / 4083 | 12895 / 7158 | 14190 / 6551 |
  | 8 KiB | 8975 / 559 | 9919 / 816 | 12895 / 3113 | 14190 / 3406 |
  | 12 KiB | 215 / 11 | 215 / 11 | 12895 / 385 | 14190 / 818 |
  | 16 KiB | 215 / 11 | 215 / 11 | 214 / 10 | 215 / 11 |

  The 214 to 215 byte rows are code addresses at the call boundary. At 12 KiB
  ML-KEM-768 still leaves 385 to 818 high-entropy bytes, so it is not enough
  for 768. ML-KEM-512 is clean at 12 KiB, but that would save about 85 ns a
  call (a standalone 12 KiB scrub measured 262 to 306 ns against 340 to
  385 ns for 16 KiB) for a margin of about 2.4 KiB over its deepest residue,
  which a compiler change could take; it stays at 16 KiB. Sizes between 14
  and 16 KiB were not tried.
- ML-DSA, `scheme.rs` (`STACK_SCRUB = 65536`), `std` builds: `sign_framed`
  (`sign` and `sign_prehash`), `sign_mu`, and `keygen` after its consistency
  check.
  65536 is the next power of two above ML-DSA-87's sign, 37.5 KiB, and
  covers all three parameter sets. Since 2026-12-02 signing with `std` holds
  `NTT(s1)`, `NTT(s2)` and `y` across its attempts, 22 KiB more for
  ML-DSA-87; `bench/src/stack.rs` with the scrub set to 0 puts the deepest
  byte ML-DSA-87 writes below its caller at 45567 for sign and 53183 for
  keygen (22847 and 30463 before), still inside 65536. Since 2026-12-03 the
  independent SHAKE streams (`A`, ExpandS, ExpandMask) run four or eight at a
  time through `ic-mldsa/src/lanes.rs`, whose states are a `KeccakX4` or
  `KeccakX8`, wiped on drop. ExpandMask is decoded a block at a time, so no
  lane holds a buffer of `y`'s bytes; the block buffer is wiped after each
  block. The same measurement reads 51095 for sign and 58711 for keygen,
  6.8 KiB inside 65536; a release test build put keygen at 67007, outside
  it, so secrets could sit below the scrubbed region. Fixed the same day:
  with `std` everything signing holds across attempts (`A`, `NTT(s1)`,
  `NTT(s2)`, `y`/`z`, `w`) is one heap allocation (`SignHeap`) whose
  secret part is wiped on drop, and key generation's `s1` and `s2` are on
  the heap and wiped on drop too. ML-DSA-87 now reaches 19575 (sign) and
  31735 (keygen) in the benchmark build and 18239 and 40063 in a release
  test build. Without `std` nothing is held across attempts and `y` is
  drawn three times an attempt, as before 2026-12-02.
  Since 2026-12-06 the `_streamed` entry points (`sign_streamed`,
  `sign_deterministic_streamed`, `sign_prehash_streamed`,
  `sign_mu_streamed`, `keygen_streamed`, and the three `verify` forms) take
  that no-`std` path with `std` too, and allocate nothing; their signing and
  key generation go through the same `sign_framed`, `sign_mu` and `keygen`
  bodies and the same scrubs. Measured with the scrub set to 0, deepest byte
  written below the caller, default against streamed, in bytes:

  | Operation | `bench/src/stack.rs` | release test build |
  | --- | --- | --- |
  | ML-DSA-44 sign | 15783 / 20175 | 14991 / 19567 |
  | ML-DSA-44 keygen | 22631 / 24239 | 22351 / 23631 |
  | ML-DSA-65 sign | 16679 / 23183 | 15855 / 22575 |
  | ML-DSA-65 keygen | 26727 / 29359 | 26463 / 28751 |
  | ML-DSA-87 sign | 18215 / 26863 | 17487 / 26223 |
  | ML-DSA-87 keygen | 31911 / 34543 | 31663 / 33903 |
  | ML-DSA-87 verify | 19479 / 18831 | 19263 / 18879 |

  The deepest, 34543, is 30 KiB inside 65536. With the scrub at 65536 the
  release test build finds no nonzero byte below the probe's own buffers
  for either form (deepest nonzero 4735 for ML-DSA-87 signing, the
  signature buffer, and 12479 for key generation, the key buffers), the
  same figures for both. No new code reads a secret: the streamed path is
  the one a build without `std` already compiled, with its range check
  (`secrets_in_range`, branch-free until the total) and per-row decoding;
  which path a call takes is a compile-time constant. The compiled-code
  probes cover ML-DSA's leaf routines (rounding, the AVX2 kernels), which
  both paths share; there is no probe of signing as a whole for either.
- KMAC, `ic-mac/src/kmac.rs` (`STACK_SCRUB = 2048`), every build: `finalize`
  and `finalize_xof`. Its deepest dead frame measured 1.7 KiB.
- X25519, `ic-ec/src/x25519.rs` (`STACK_SCRUB = 8192`), `std` builds:
  `public_key` and `agree`, each with its work in an `#[inline(never)]`
  inner function. Since 2026-12-05; see "Stack scrubbing after X25519",
  below.
- X448, `ic-ec/src/x448.rs` (`STACK_SCRUB = 8192`), `std` builds:
  `public_key` and `agree`. ECDH on every prime curve,
  `ic-ec/src/nist/ecdh.rs` (`STACK_SCRUB_256 = 16384` for curves of at most
  256 bits, `STACK_SCRUB_WIDE = 32768` above), `std` builds: `public_key`,
  `public_key_compressed`, `agree` and `PreparedPublicKey::agree`. ECDSA on
  every prime curve, `ic-ec/src/nist/ecdsa.rs`, `std` builds: `public_key`
  and `public_key_compressed` (16 and 32 KiB, as ECDH's) and `sign` (16 KiB,
  and 32 KiB above 256 bits). Ed25519, `ic-ec/src/ed25519.rs`
  (`STACK_SCRUB = 8192`), `std` builds: `Ed25519::public_key`,
  `Ed25519::sign`, `Ed25519Key::from_seed` and `Ed25519Key::sign`. Ed448,
  `ic-ec/src/ed448.rs` (`STACK_SCRUB = 8192`), `std` builds: `Ed448::sign`,
  `Ed448::public_key`, `Ed448Key::from_seed` and
  `Ed448Key::sign_with_context` (and so `Ed448Key::sign`). Each with its
  work in an `#[inline(never)]` inner function. Since 2026-12-05; see
  "Stack scrubbing after the other elliptic-curve operations", below, and
  for Ed448's key derivation and ECDSA signing's size above 256 bits (now
  32 KiB), "ECDSA signing's stack depth and the NIST scalars without
  `std`".
- RSA, `ic-rsa/src/key.rs`, `std` builds: `RsaPrivateKey::raw_private`,
  which every signature and decryption goes through, with its work in an
  `#[inline(never)]` inner function; `STACK_SCRUB = 32768` for a modulus to
  4096 bits and `STACK_SCRUB_WIDE = 65536` above. And `ic-rsa/src/oaep.rs`
  (`STACK_SCRUB = 8192`), `std` builds: OAEP `decrypt`, after decoding.
  Since 2026-12-05; see "Stack scrubbing after the RSA private operation",
  below.
- RSA key generation, `ic-rsa/src/key.rs` (`STACK_SCRUB_KEYGEN = 65536`),
  `std` builds: `generate` and `RsaPrivateKey::from_primes`. Finite-field
  Diffie-Hellman, `ic-rsa/src/ffdh.rs` (`STACK_SCRUB = 65536`), `std`
  builds: `public_key`, `agree` and `generate_key_pair` on every group.
  Each with its work in an `#[inline(never)]` inner function. Since
  2026-12-05; see "Stack scrubbing after RSA key generation and
  finite-field Diffie-Hellman", below.
- ML-KEM's prepared keys, `scheme.rs` (`prepared_scrub_bytes`), `std`
  builds: `PreparedDecapsulationKey::decapsulate` and
  `PreparedEncapsulationKey::encapsulate` and `encapsulate_deterministic`
  (16 KiB), and `PreparedDecapsulationKey::new` (32 KiB), each with its work
  in an `#[inline(never)]` inner function. Since 2026-12-05; see "Stack
  scrubbing after the prepared ML-KEM keys", below.
- ChaCha20, `ic-cipher/src/chacha.rs`, `std` builds on x86-64: the
  stitched ChaCha20-Poly1305 path (`STITCH_SCRUB = 4096`, from `stitched`;
  see "ChaCha20-Poly1305 stitched on AVX2"), and the keystream's
  eight-block AVX2 loop (`EIGHT_SCRUB = 2048`, from `avx2_groups` wrapping
  `#[inline(never)] avx2_groups_unscrubbed`, once it is done; so
  `chacha20_xor`, the two-pass AEAD and the OpenSSH packet cipher), only
  where that kernel ran. Since 2026-12-08; see "The AVX2 ChaCha20
  keystream", below.
- Not scrubbed: `PreparedEncapsulationKey::new`, whose input and output are
  public; the public SHA-3, SHAKE and cSHAKE functions; and every
  verification path, FFDH's `validate_public_key` among them.

### Residue after the per-operation sizes, 2026-10-16

The same probe, on the ML-KEM public operations, with the scrub in place.
"Below the caller" counts only bytes deeper than the operation's own frame
(the probe's operation records its frame bottom before the call). Deepest
nonzero residue, in bytes below that frame, and the count of such bytes:

| Set | Operation | 16 KiB everywhere (before) | Now (after) |
| --- | --- | --- | --- |
| ML-KEM-512 | keygen, deterministic | 214 (10) | 214 (10) |
| ML-KEM-512 | keygen | 0 | 0 |
| ML-KEM-512 | encapsulate, deterministic | 215 (11) | 215 (11) |
| ML-KEM-512 | encapsulate | 0 | 0 |
| ML-KEM-512 | decapsulate | 215 (11) | 215 (11) |
| ML-KEM-768 | keygen, deterministic | 17087 (483) | 215 (11) |
| ML-KEM-768 | keygen | 17135 (467) | 0 |
| ML-KEM-768 | encapsulate, deterministic | 215 (11) | 215 (11) |
| ML-KEM-768 | encapsulate | 0 | 0 |
| ML-KEM-768 | decapsulate | 215 (11) | 215 (11) |
| ML-KEM-1024 | keygen, deterministic | 22559 (3275) | 214 (9) |
| ML-KEM-1024 | keygen | 22607 (2978) | 0 |
| ML-KEM-1024 | encapsulate, deterministic | 17935 (1162) | 215 (10) |
| ML-KEM-1024 | encapsulate | 17951 (1147) | 0 |
| ML-KEM-1024 | decapsulate | 19711 (1202) | 215 (10) |

The residue that remains, at 162 to 215 bytes, is the same in every row where
it appears: 9 to 11 nonzero bytes that a dump shows are code addresses
(`0x00007ff6...` values) from the call boundary, at the public function's
own frame. No scrub inside that function reaches its own frame, so it is
outside what `stack_scrub` can clear, and it holds no key material. Every
row that a scrub can reach is now clear. Measured with `E:/build/scrub2`, not
in the repository; the "before" column is the 16 KiB build of the same
harness, before this change.

### Cost

One scrub call on its own, median of five batches, this machine:

| Scrub | Time |
| --- | --- |
| 2 KiB | 37 to 44 ns |
| 16 KiB | 299 to 355 ns |
| 32 KiB | 715 to 939 ns |
| 64 KiB | 1335 to 1521 ns |

Against the operations: the 16 KiB scrub is about 5 percent of an ML-KEM-768
operation of 5 to 7 microseconds; the 2 KiB scrub about 5 percent of a
KMAC256 call on 32 bytes (about 0.8 microseconds); the 64 KiB scrub about
0.3 percent of an ML-DSA-65 signature (about 0.5 milliseconds).

The per-operation sizes, measured on 2026-10-16 with the timing mode of the
scratch harness: alternating runs of the HEAD build (16 KiB everywhere) and
this change, four rounds, in the default and `-align-all-functions=6`
layouts, each run a median of nine batches. Medians of the four rounds, in
microseconds, base against new:

| Operation | Default layout | Aligned layout | Read |
| --- | --- | --- | --- |
| ML-KEM-768 keygen (32 KiB now) | 9.2 / 9.5 | 9.7 / 9.5 | parity |
| ML-KEM-1024 keygen (32 KiB now) | 13.0 / 12.5 | 12.6 / 12.6 | parity |
| ML-KEM-1024 decapsulate (32 KiB now) | 17.3 / 18.5 | 28.0 / 17.4 | not resolved |
| ML-KEM-1024 encapsulate (32 KiB now) | 13.1 / 19.0 | 13.3 / 16.3 | not resolved |
| ML-KEM-768 encapsulate (16 KiB, unchanged code) | 10.7 / 8.3 | 10.4 / 8.5 | control |
| ML-KEM-768 decapsulate (16 KiB, unchanged code) | 11.8 / 12.2 | 12.6 / 12.2 | control |

The two ML-KEM-768 rows at 16 KiB run byte-identical code in both builds, and
their medians move by 2 microseconds or more in both directions. That is the
noise on this machine. The standalone scrub costs above predict 0.4 to 0.8
microseconds more per 32 KiB call (about 5 percent of a keygen), which these
runs do not resolve. The 1024 encapsulate rows spread from 12.5 to 29
microseconds across rounds; the new build's median is higher in both layouts,
but the spreads overlap, and it is not a figure to rely on. The keygen rows
read as parity; the two ML-KEM-1024 rows that are not resolved are not
evidence of a cost either way.

An earlier build at 32 KiB, with 8-byte volatile stores, measured ML-KEM-768
decapsulation at a median of 7.2 microseconds against 6.3 without the scrub,
over four alternating rounds with the spreads not overlapping; that is what
led to 16 KiB and 16-byte stores. The operation-level A/B runs on the final
build (master against this branch, alternating, default and
`-C llvm-args=-align-all-functions=6` layouts) did not resolve effects this
size: the same binary's SHA3-256 time over 64 bytes ranged from 224 to 402
nanoseconds across rounds, because another workload shared the machine. The
per-call timings above are the figures to use.

`rep stosb` on x86-64, 2026-12-03. The wipe is one string store in an `asm!`
block: opaque to the optimiser, which must assume it writes the range it is
given, so it is no more removable than the volatile stores, and with the
fast-string microcode it writes whole cache lines. A 16 KiB scrub took 66 ns
against 316 to 342 ns for the 16-byte volatile stores, best of nine runs of
20 000 calls each on the Zen 5 part, in the same build minutes apart. Its
timing depends on the length and the buffer's alignment, which are fixed by
the call site. The other targets keep the volatile stores.

### Checks

- `ic-core`: `raw_wipe_zeroes_exactly_its_range` (every length from 0 to 19,
  then lengths around 64, 4096, 16 KiB and 32 KiB, each at two alignments,
  inside a guarded buffer) and `stack_scrub_returns_at_several_sizes`.
  Mutation: the tail volatile store deleted fails the first test, restored.
  A plain store in its place passes in a debug build, so the test catches a
  deleted store, not a store that is not volatile. On x86-64, `rep stosb`
  given one byte fewer, or started one byte late, fails it; both restored.
- The harness above is scratch and is not in the repository; its tables are
  the evidence.

### Limits

- Best effort, and defence in depth against a later disclosure of dead stack
  memory. Only the `N` bytes below the scrubbing function's caller are reached.
- Not reached: the caller's frame and its buffers (the output keys, the
  shared secret), registers, the heap, copies elsewhere, and any frame deeper
  than `N`. The residue the harness measures below the caller's frame, after
  the per-operation sizes, is the 9 to 11 code-address bytes at the public
  function's own frame, which no scrub inside it can reach.
- The ML-KEM, ML-DSA and elliptic-curve scrubs are `std`-only, because a 8
  to 64 KiB frame does not belong on a constrained stack. KMAC's 2 KiB scrub
  runs in every build.

### Stack scrubbing after the prepared ML-KEM keys, 2026-12-05

`PreparedDecapsulationKey` and `PreparedEncapsulationKey` were left out of
the scrubs above. A prepared key is built once and used for many operations,
so the scrub that matters is the per-operation one, and its cost is paid on
every call.

What they leave. Scratch harness (not in the repository), release with the
workspace profile, x86-64 (Zen 5), on the default build (AVX2, and AVX-512
for the public matrix sampling) and with AVX2 detection forced off (`avx2()`
in `ic-mlkem/src/poly.rs` and `ic-hash/src/sha2.rs` patched to answer no for
the measurement; the repository has no switch for it). The stack below the
probe is painted, the operation is run with two inputs that differ only in
the secret, twice each, and a byte counts when it differs between the two
and repeats for the same one. The decapsulation keys share their public
half, its hash and `z` and differ only in `s` (`H(ek)` covers only the
public half, so both pass the hash check); the encapsulations use one key
and differ only in `m`. Depths are below the frame that calls the operation,
which the probe marks just before the call: that frame's own copies of a
returned key are the caller's. Secret-dependent bytes, and the deepest, in
bytes, without a scrub (AVX2 / portable):

| Operation | ML-KEM-512 | ML-KEM-768 | ML-KEM-1024 |
| --- | --- | --- | --- |
| `decapsulate` | 798 to 5671 / 1385 to 6783 | 792 to 6989 / 1304 to 8015 | 814 to 8507 / 1316 to 9311 |
| `encapsulate_deterministic` | 819 to 4815 / 1378 to 5935 | 804 to 6519 / 1326 to 6847 | 808 to 7319 / 1316 to 7631 |
| `PreparedDecapsulationKey::new` | 992 to 5391 / 996 to 5447 | 1473 to 9551 / 1475 to 8999 | 1976 to 14495 / 1978 to 13607 |

Encapsulation leaves bytes that depend on `m`, which is the shared secret's
seed, though the key is public. Construction leaves copies of `s`: the key
is assembled in a frame below the caller and moved out.

With `stack_scrub::<N>` called by the harness straight after each operation,
from the frame that called it: 8 KiB clears every encapsulation and the
ML-KEM-512 and -768 decapsulations, and leaves 133 (AVX2) and 619
(portable) bytes of ML-KEM-1024's decapsulation; 12 KiB clears all of them.
Construction is clear at 8 KiB for ML-KEM-512, 12 KiB for -768 (8 KiB leaves
6 bytes) and 16 KiB for -1024 (12 KiB leaves 8 to 10).

The sizes: 16 KiB for the operations, the one-shot hot path's size, 6.7 KiB
beyond the deepest residue; 12 KiB clears them with 2.7 KiB to spare at
ML-KEM-1024, the margin the one-shot sizing judged too small. 32 KiB for
construction, where 16 KiB would leave ML-KEM-1024 1.9 KiB; it runs once per
key. The `std` builds only, as the one-shot scrubs.

How it is called. `decapsulate`, `encapsulate` and
`encapsulate_deterministic` call an `#[inline(never)]` inner function and
scrub when it returns, on every path (`encapsulate` scrubs whether or not
the random source succeeded). `new` returns a key of up to 12 KiB by value,
so it scrubs from a guard (`ScrubOnDrop`) that drops after the inner
function has written the key into `new`'s return place. With
`let key = Self::new_inner(dk); stack_scrub(); key` instead, a debug build
keeps a copy of the key in `new`'s own frame, above anything the scrub
reaches: the harness found `s` at 4.3, 7.8 and 12.5 KiB below the caller in
an unoptimised build, and none with the guard.

After: no secret-dependent byte below the caller's frame, in every case
above, on both paths. In an unoptimised build, ML-KEM-1024's construction
still leaves 48 bytes at 48 KiB, below the 32 KiB scrub: debug frames are
larger, and the sizes are for release builds.

What the keys hold. `PreparedDecapsulationKey` holds `s` and `z` and wipes
both on drop (it did already); the rest, `t`, `A^T` and `H(ek)`, is the
encapsulation key's. `PreparedEncapsulationKey` holds nothing secret.

Cost, alternating builds in one session (base, the structure without the
scrub, 8 KiB, 12 KiB, 16 KiB), eight rounds, each a median of nine batches
of 4000 calls; medians, microseconds, base against 16 KiB:

| Set | Prepared decapsulation | Prepared encapsulation |
| --- | --- | --- |
| ML-KEM-512 | 4.53 / 4.65 (+2.7%) | 2.61 / 2.70 (+3.5%) |
| ML-KEM-768 | 5.77 / 6.15 (+6.7%) | 2.80 / 2.89 (+3.1%) |
| ML-KEM-1024 | 7.44 / 7.57 (+1.8%) | 3.70 / 3.86 (+4.5%) |

The inner-function structure without the scrub measured at parity (-1.7 to
+0.6 percent). An earlier thirteen rounds of base against 16 KiB put
ML-KEM-768 decapsulation at +1.5 percent and the others at +1.1 to
+5.7 percent, with every spread overlapping. 8 and 12 KiB measured +1.3 to
+4.7 percent, no cheaper than 16 within the noise, so a smaller size buys
nothing measurable. A 16 KiB scrub alone takes 73 to 94 ns, 1 to 3 percent
of these operations; the cost in place reads at about 3 percent.
Construction (2.0 to 4.8 microseconds) costs 0.1 to 0.4 microseconds more,
once per key.

Check: `crates/ic-mlkem/tests/stack_scrub.rs`, `std` only, not under Miri,
the same paint-and-diff over the window from 1 KiB below the calling frame
to 1 KiB short of the scrub size, for `new`, `decapsulate`, `encapsulate`
(with a fixed-output random source) and `encapsulate_deterministic` on all
three sets. Removing any one of the four scrubs fails that operation's three
rows and no other, in debug and release builds; restored. And
`a_prepared_decapsulation_key_clears_its_secrets_on_drop` in `scheme.rs`:
removing the wipe of `s`, or of `z`, from the `Drop` fails it; restored.
`api_hygiene`'s list of types that must wipe on drop now names
`PreparedDecapsulationKey`; deleting its `Drop` fails that test.

Hybrids: nothing outside `ic-mlkem` uses the prepared keys (ic-hpke's
composite KEM prepares only its elliptic-curve public key), so the hybrids
go through the one-shot functions, which were scrubbed already.

### Stack scrubbing after X25519, 2026-12-05

IronProof's `wipe_stack` check found that the AVX-512 IFMA ladder's kernels
(`f51x4`) use no stack themselves; what it saw below them was its own probe
harness. That does not make the operation clean. The policy above scrubs a
one-shot operation on secrets whose dead frames hold secret-derived bytes
that nothing else overwrites, sized by measurement, in `std` builds when
the frame is large; so the question for X25519 was what its public entry
points leave, measured.

A scratch harness, not in the repository, painting as `bench/src/stack.rs` does:
96 KiB below the probe's frame painted with `0xA5`, one call, the region
read back; then the same with a second private key. A byte that differs
between the two keys is secret-dependent. Release, LTO, x86-64 on the Zen 5
part, rustc 1.100.0, one build per field (`--cfg ic_no_avx512` for MULX/ADX,
with `--cfg ic_ec_portable` too for the portable field). Bytes below the
probe's frame: deepest secret-dependent byte, and the count of such bytes,
with no scrub:

| Operation | Default build (IFMA) | `ic_no_avx512` (MULX/ADX) | Portable |
| --- | --- | --- | --- |
| X25519 `agree` | 2727 / 1405 | 2727 / 401 | 1623 / 1098 |
| X25519 `public_key` (basepoint table) | 3295 / 1663 | 4615 / 747 | 2063 / 1290 |
| X448 `agree` | 4039 / 1995 | 4039 / 1995 | 3991 / 3014 |
| ECDH P-256 `agree` | 11439 / 1752 | 11439 / 1703 | 11439 / 1703 |
| Ed25519 `sign` | 4895 / 1133 | 6215 / 920 | 4863 / 731 |

`stack_scrub::<N>` called by the harness straight after X25519 returned,
deepest secret-dependent byte left:

| `N` | `agree`, IFMA / MULX/ADX / portable | `public_key`, the same |
| --- | --- | --- |
| 1024 | 2727 / 2727 / 1623 | 3295 / 4615 / 2063 |
| 2048 | 2727 / 2727 / none | 3295 / 4615 / 2063 |
| 4096 | none / none / none | none / 4615 / none |
| 8192 | none | none |

So 4 KiB leaves 143 secret-dependent bytes of `public_key` on the MULX/ADX
field, and 8 KiB, the next power of two, is the size: 3.5 KiB of margin
over the deepest byte measured. With the scrub in the library, the same
harness calling the public functions finds, on every field, 56
secret-dependent bytes no deeper than 135 bytes: the harness's own private
key and output arrays in its caller's frame, which a scrub inside the
operation cannot reach by design.

Cost: X25519 alone, best of nine batches of 2000, the two builds run
alternately four times. `agree` 11.59 to 11.70 microseconds before and
11.63 to 11.71 after on IFMA, 13.08 to 13.22 and 13.12 to 13.25 on
MULX/ADX, 21.20 to 21.31 and 21.29 to 21.46 portable; `public_key` 2.96 to
3.18 and 2.99 to 3.14 on IFMA. Parity: the spreads overlap. An 8 KiB
`rep stosb` is some 35 ns by the per-call figures above, 0.3 percent of an
`agree` and about 1 percent of a `public_key`.

Not done here, by the same reasoning, and measured above: X448 (a 4 KiB
scrub would just cover the 4039 bytes; 8 KiB for margin), ECDH on P-256
(11.4 KiB, so 16 KiB; P-384 and P-521 not measured) and Ed25519 signing
(6.2 KiB, so 8 KiB; Ed448 not measured). Each is the same change at its own
entry point. Without `std` none of the X25519 entry points scrubs; its
portable ladder reached 1.6 to 2.1 KiB on x86-64, which a 2 KiB scrub, as
KMAC's, would not quite cover, and the depth on a Cortex-M was not
measured. The follow-ups were done the same day; see the next section.

### Stack scrubbing after the other elliptic-curve operations, 2026-12-05

The operations the section above left: X448, ECDH and ECDSA on the prime
curves, Ed25519 and Ed448 signing. Each public entry point now checks its
arguments, does its work in an `#[inline(never)]` inner function and calls
`stack_scrub::<N>` when that returns, in `std` builds, as X25519 does. The
NIST ECDH and ECDSA code is generic, so the same entry points serve
secp256k1 and the Brainpool curves; their size is chosen per curve from
`FIELD_BYTES` (or `SCALAR_BYTES`), a constant, and the compiled code calls
`stack_scrub` with the one size for that curve and no branch (x86-64
release: `stack_scrub<0x4000>` after P-256's `agree`, `<0x8000>` after
P-384's, `<0x10000>` after P-384's `sign`, `<0x2000>` after X448, Ed25519
and Ed448).

Measured with the harness of the section above, extended to every
operation here, to two runs per key (a byte that differs between two runs
with the same key is not counted; there were 0 to 36 such bytes, at the
harness's frame), and to four builds: the default (AVX-512 IFMA where an
operation has it), `--cfg ic_no_avx512` (MULX/ADX), portable (a scratch copy
with `p256_x86::has_adx` returning false, plus `ic_no_avx512` and
`ic_ec_portable`; there is no switch for the NIST curves' MULX/ADX path),
and `--cfg ic_limb32` (the 32-bit-limb fields). secp256k1, brainpoolP512r1
and Ed448 signing measured the same in the first three builds, and P-521
differed only in `agree` on the portable one. Deepest
secret-dependent byte below the probe's frame and the count of such bytes,
with no scrub:

| Operation | Default | MULX/ADX | Portable | 32-bit limbs |
| --- | --- | --- | --- | --- |
| X448 `public_key` | 3878 / 1893 | 3878 / 1892 | 2886 / 2105 | 2886 / 2105 |
| X448 `agree` | 4087 / 1938 | 4087 / 1939 | 3095 / 2150 | 3095 / 2150 |
| ECDH P-256 `public_key` | 10511 / 2488 | 10543 / 2058 | 9599 / 1492 | 10575 / 2985 |
| ECDH P-256 `agree` | 11471 / 1922 | 11471 / 1803 | 10399 / 1047 | 11471 / 1758 |
| ECDH P-256 prepared `agree` | 8751 / 1925 | 8751 / 2366 | 6998 / 879 | 8783 / 1958 |
| ECDH P-384 `public_key` | 19951 / 4077 | 19951 / 4463 | 18879 / 2780 | 19951 / 4848 |
| ECDH P-384 `agree` | 21487 / 3220 | 21487 / 3042 | 20079 / 1909 | 21327 / 3505 |
| ECDH P-384 prepared `agree` | 17135 / 3288 | 17135 / 3732 | 15055 / 1753 | 17167 / 3450 |
| ECDH P-521 `public_key` | 5351 / 3410 | the same | the same | 6655 / 4165 |
| ECDH P-521 `agree` | 8631 / 3283 | the same | 7191 / 3093 | 9615 / 3500 |
| ECDH secp256k1 `agree` | 3855 / 1272 | the same | the same | 4207 / 1242 |
| ECDH brainpoolP512r1 `agree` | 7103 / 2705 | the same | the same | 8063 / 3073 |
| ECDSA P-256 `sign` | 13135 / 3219 | 13167 / 2810 | 12223 / 2105 | 13487 / 4242 |
| ECDSA P-384 `sign` | 41359 / 14654 | 41359 / 15510 | 40287 / 13630 | 41359 / 15487 |
| ECDSA P-521 `sign` | 26855 / 13515 | the same | the same | 27983 / 15332 |
| ECDSA secp256k1 `sign` | 5823 / 2580 | the same | the same | 6143 / 2694 |
| ECDSA brainpoolP512r1 `sign` | 26319 / 14664 | the same | the same | 27551 / 15231 |
| Ed25519 `public_key` | 3423 / 1536 | 4743 / 610 | 2151 / 1173 | 3279 / 2077 |
| Ed25519 `sign` | 4063 / 1037 | 5383 / 922 | 4119 / 1122 | 5647 / 2445 |
| `Ed25519Key::sign` | 3647 / 879 | 4967 / 761 | 3799 / 988 | 5231 / 2237 |
| Ed448 `sign` | 4183 / 1775 | the same | the same | the same |
| `Ed448Key::sign` | 3783 / 1487 | the same | the same | the same |

ECDSA `public_key` measured as ECDH's (the same multiplication);
`Ed25519Key::from_seed` as `Ed25519::public_key`, within 32 bytes.
brainpoolP256r1 and P384r1, measured in the default and 32-bit-limb builds,
reach 3863 to 5951 bytes in `agree` and 5847 to 25967 in `sign`, inside the
sizes below and clean after them. ECDSA
signing on the curves wider than 256 bits goes some 21 KiB deeper than the
public key: `sign`'s own frame, with RFC 6979's HMAC states inlined into
it, is 21720 bytes on P-384 (x86-64 release; `__chkstk` with 21720), and
the multiplication runs below it.

`stack_scrub::<N>` called by the harness straight after each operation
returned, the smallest `N` of 2, 4, 8, 16, 32 and 64 KiB that left no
secret-dependent byte in all four builds, and the size chosen:

| Operations | Clean at | Chosen |
| --- | --- | --- |
| X448 | 4 KiB (9 bytes to spare on `agree`) | 8 KiB |
| ECDH, and ECDSA public keys, 256 bits | 16 KiB (P-256; secp256k1 8 KiB) | 16 KiB |
| ECDH, and ECDSA public keys, wider | 32 KiB (P-384; P-521 16, P512r1 8) | 32 KiB |
| ECDSA `sign`, 256 bits | 16 KiB (P-256; secp256k1 8 KiB) | 16 KiB |
| ECDSA `sign`, wider | 64 KiB (P-384; P-521 and P512r1 32 KiB) | 64 KiB |
| Ed25519, every entry point | 8 KiB (4 KiB leaves 12 to 1168 bytes) | 8 KiB |
| Ed448 signing | 8 KiB (4 KiB leaves 79 bytes) | 8 KiB |

With the scrubs in the library, the same harness finds, in each of the four
builds and for every operation above, secret-dependent bytes no deeper than
271 bytes below the probe, as many as the operation's output (58 for X448's
56-byte key, 132 for P-521's 133-byte public key, 112 for Ed448's 114-byte
signature): the output buffer in the probe's own frame, which no scrub
inside the operation reaches by design. `Ed448::public_key` and
`Ed448Key::from_seed`, not changed, still leave 3591 to 3719 bytes deep.

Wiped as well, for builds without `std`, where nothing scrubs: Ed25519's
expanded-seed hash in `expand_seed` and its unreduced nonce hash in
`hash_to_scalar` (Ed448's already were), and ECDH's encoded shared secret
in `finish`. The NIST scalars (`d`, `k`, `k^-1`) are `Copy` field elements
with no `Zeroize`; without `std` they stay in dead stack, as before.

Check: `crates/ic-ec/tests/stack_scrub.rs`, `std` only, paints 40 KiB below
a probe, calls each scrubbed entry point with two keys, twice each, and
fails if any byte between 1 KiB below the probe and 1 KiB short of that
operation's `N` depends on the key. It checks that the scrub runs, not that
`N` is enough: it runs in the test profile, unoptimised by default. With
every scrub replaced by nothing, all 23 operations it covers fail, in the
debug and release test profiles; restored, it passed 13 runs of 13. A
first version that checked only 1 to 4 KiB missed six of them in release
(P-256's and P-384's key agreement and P-256's public key, whose residue
between 2 and 4 KiB is overwritten with data that does not depend on the
key), so the window is the scrub's.

Cost. The harness's timing mode, best of nine batches of about 20 ms, base
(234cd73) and this change alternately, four rounds in the default build and
three with `ic_no_avx512`, on a machine other builds were sharing: the
spreads overlap for every operation but two, P-384's `public_key` and
prepared `agree` on IFMA, 11 to 29 percent slower in each of two separate
runs. Neither is the scrub's cost: the base build with the harness calling
`stack_scrub` of 0 to 32 KiB after each call measured P-384's ECDH
`public_key` at 18.9 to 20.0 us with 32 KiB and 19.0 to 19.8 us without;
and timed with the probe's frame moved by 16 to 3600 bytes (eight
offsets), both builds spread over the same range, ECDSA `public_key` 17.4
to 19.5 us before and 16.9 to 19.3 us after, prepared `agree` 35.5 to 40.5
and 36.0 to 39.9. It is where the frames land, and both are at parity. A 64 KiB
`rep stosb` is a few hundred nanoseconds against a P-384 signature of some
40 us.

### ECDSA signing's stack depth and the NIST scalars without `std`, 2026-12-05

Three follow-ups to the section above.

**Ed448's key derivation.** `Ed448::public_key` and `Ed448Key::from_seed`
now do their work in `#[inline(never)]` inner functions and scrub 8 KiB on
return in `std` builds, as Ed448 signing does; `Ed448::sign` builds its key
through the same inner function, so it still scrubs once. Measured with the
harness above on the four builds (IFMA, MULX/ADX, portable, 32-bit limbs;
Ed448 measured the same in all four): before, 3719 / 2547 (`public_key`)
and 3591 / 2546 (`from_seed`), deepest secret-dependent byte / count; 2 KiB
leaves 1292 to 1408 bytes, 4 KiB clears them, and 8 KiB is the size Ed448
already uses. After, no key-dependent byte deeper than 247 bytes for
`public_key` (58 bytes, the 57-byte output) and 431 bytes for `from_seed`
(219 bytes: the returned key, 171 bytes, in the probe's and `from_seed`'s
own frames, which the caller holds anyway; `Ed25519Key::from_seed` shows
the same, 122 bytes for its 96-byte key). `tests/stack_scrub.rs` covers both;
with their two scrubs removed it fails on exactly those two, in the debug
and release test profiles.

**ECDSA signing's depth.** RFC 6979's nonce derivation was inlined into
`sign`'s frame, and with it an HMAC state for each MAC it computes, each
built afresh and none sharing a slot: 21672 bytes of frame on P-384
(x86-64 release, the `__chkstk` argument; 21548 on thumbv7em), held above
the scalar multiplication. `rfc6979_nonce` is now `#[inline(never)]` and
holds one keyed state; each MAC's working copy is in a small
`#[inline(never)]` helper's frame (`hmac`) and each new key's setup in
another (`rekey`), so at most one of each is live and all are popped before
the multiplication. Stack adjustments after (beside the saved registers),
P-384: `sign_unscrubbed` 728 bytes, `rfc6979_nonce` 4312, `hmac` 3488,
`rekey` 1776 on x86-64; 988, 4244, 3424 and 1720 on thumbv7em. Making the function `#[inline(never)]` alone moved the 21 KiB
into its frame without shrinking it: on thumbv7em the peak fell only from
26840 to 24096 bytes (the count below, over `ic-ec`'s own functions).

Peak stack of `sign`, before and after. x86-64: the harness's painted
high-water mark with every scrub removed (a scratch copy), default build
before, and the four builds after. Thumbv7em: the deepest call path from
the public `sign`, summed from each function's prologue (`push`, `vpush`,
`sub sp`) over direct calls, in a release build of `ic-ec` and its
dependencies without `std` (rustc 1.100, `--emit asm`); a static figure
that leaves out `core` and the compiler builtins, so a few hundred bytes
low, compared like with like.

| Curve | x86-64 before | x86-64 after (4 builds) | thumbv7em before | after |
| --- | --- | --- | --- | --- |
| P-256 | 13295 | 9999 to 11519 | 6752 | 4040 |
| P-384 | 41431 | 20479 to 21623 | 26856 | 11280 |
| P-521 | 26855 | 11823 to 12975 | 29864 | 12600 |
| secp256k1 | 5903 | 3999 to 4079 | 7072 | 4360 |
| brainpoolP256r1 | 5928 | 3983 to 4095 | 7128 | 4416 |
| brainpoolP384r1 | 25327 | 11871 to 12095 | 26960 | 11272 |
| brainpoolP512r1 | 26327 | 12463 to 12735 | 28824 | 12400 |

The deepest secret-dependent byte after signing moved with it: on P-384
20463 to 21535 bytes across the four builds (41359 before), on P-521 and
the Brainpool curves above 256 bits 11847 to 12951. A harness-side scrub of
24 KiB leaves 1825 to 2920 bytes on P-384 and 32 KiB leaves none, in every
build, so `STACK_SCRUB_SIGN_WIDE` is now 32 KiB, where it was 64. On the
256-bit curves the deepest is 9999 to 11439 (P-256; 13487 before); 8 KiB
leaves 759 to 2068 bytes, so 16 KiB stays. Signatures are unchanged: the
RFC 6979 vectors for P-256 and P-384, the P-521 cross-check, and the
transcription of section 3.2 at one to three rejections all pass. ECDH and
the public keys, which never had the nonce, changed by 32 to 48 bytes on
thumbv7em (the guard below).

**The NIST scalars without `std`.** Nothing scrubs without `std`, and the
scalar types `mont_field!` generates are `Copy` with no `Drop`, so a
private scalar stayed in its dead slot after the operation returned.
Making them non-`Copy` would ripple through every curve's arithmetic.
Instead `Field` has `wipe(&mut self)`, which runs `ic_core::Zeroize` over
the limb array (a volatile store per limb, then a compiler fence), and
`nist::arith::Wiped<F>` holds a value and calls `wipe` when it drops, so on
every way out of the function, `?` and `continue` included. The guard is
not `Copy`; the value inside still is. Held in it: in ECDH (`public_key`,
`public_key_compressed`, `agree`, `PreparedPublicKey::agree`) the private
scalar `d`, and in `finish` the shared x-coordinate; in ECDSA's public keys
`d`; in `sign`, `d`, `k`, `k^-1`, `r*d` and `e + r*d` (`s = k^-1 (e + r*d)`
was one expression, and its two intermediates are each enough, with the
signature, to recover `d`), and `rfc6979_nonce`'s own copy of the candidate,
the one returned and any skipped.

Compiled code: the wipe is a call to `<[u64] as Zeroize>::zeroize` with the
slot's address, which the optimiser cannot drop (the callee's stores are
volatile and it is out of line). x86-64 release, P-256 `agree_unscrubbed`:
`leaq 112(%rsp), %rcx; movl $4, %edx; callq ...Zeroize7zeroize` on the
block every return path reaches (that slot is the scalar the multiplication
was given), and the same with the x-coordinate's slot on the success path.
Thumbv7em release without `std`, P-384 `sign_unscrubbed`: `add r0, sp,
#off; movs r1, #6; bl ...Zeroize7zeroize` five times on the success path
(`r*d`, `e + r*d`, `k^-1`, `k`, `d`), and on each retry and refusal one
for each guard live at that point (four on the `s == 0` retry, one on the
`r == 0` retry).

What it does not do. It wipes the guarded variable's storage and nothing
else. The compiler makes copies the guard cannot see: in registers, in
spill slots, in callee frames (the multiplication's, the inversion's), and
in temporaries it moves a value through before the guard holds it. On
x86-64, for instance, `finish` receives the x-coordinate in an `Option`
in a temporary and that temporary is not wiped. The secret point inside the
multiplication and the HMAC tags (`K`, `V`) in `rfc6979_nonce`'s frame are
not guarded either; the HMAC states wipe themselves when they drop, as
before. So without `std` this removes the named scalars from dead stack and
narrows what is left; it does not make dead stack clean, which only a scrub,
in `std` builds, approaches.

Check: `signing_wipes_its_secret_scalars` (ECDSA, P-256, P-384, P-521) and
`key_agreement_wipes_its_secrets` (ECDH) count the guards' drops and check
each found its value zero after the wipe, on the successful paths and on a
refusal: six for a signature, one for a public key, two for an agreement,
one when the peer's point is refused after the scalar is loaded. With the
wipe's store removed both fail (each drop dirty); with one guard removed
(`k^-1`, or `agree`'s `d`) the counts fail.

Cost. The harness's timing mode, best of nine batches of about 20 ms,
e4c7a51 and this change alternately, four rounds in the default build and
four with `ic_no_avx512`, on a machine other agents' builds were sharing.
Signing measured at parity or faster (P-384 38.0 to 40.7 us before, 38.3
to 42.2 after, the outliers aside; P-521 81.8 to 84.1 and 80.1 to 99.3),
as did Ed448's key derivation, the public keys and agreement with
`ic_no_avx512`. Two gaps in the default build's first run, ECDH
`public_key` on P-256 (5.7 to 5.9 us against 6.4 to 7.0) and P-521 (70 to
76 against 79 to 90), did not repeat: six further rounds overlapped (P-256
5.9 to 8.4 and 6.1 to 6.7), and with the probe's frame moved by 16 to 3600
bytes both builds spread over the same range (P-256 5.4 to 7.1 and 5.9 to
7.5 us, P-521 63 to 79 and 59 to 90). A wipe is one call and four to nine
volatile stores, and the HMAC helpers one call per MAC against two
compressions; parity is what both should cost.

### Stack scrubbing after the RSA private operation, 2026-12-05

ic-rsa never scrubbed. `pow_window` and the IFMA exponentiation wipe their
named buffers (the window table, the accumulator, the selected entry, the
exponent copy), but the reductions of `c` modulo the primes, the two
half-results, `h`, the products' scratch copies and the last window's
select masks sat in plain stack arrays and spill slots that nothing
overwrote. `c mod p` alone factors `n`.

Measured as for X25519: a scratch harness, not in the repository, 192 KiB
painted with `0xA5` below its frame, one call through a closure holding
only references, the region read back with no call in between; then the
same with a second key and the same input. A byte that differs between the
two keys is key-dependent. Release, fat LTO, x86-64 on the Zen 5 part,
rustc 1.100.0; the default build (IFMA for the 16-, 24- and 32-word
primes) and `--cfg ic_no_avx512` (MULX/ADX). Keys from `ic_rsa::generate`;
the plain-exponent keys are the same keys rebuilt from `n`, `e` and `d`.
Deepest key-dependent byte below the harness's frame, and the count of such
bytes, with no scrub (this branch's barrier changes in place; before them
the figures were within 32 bytes of these):

| Operation | IFMA | MULX/ADX |
| --- | --- | --- |
| RSA-2048 `raw_private`, CRT | 16239 / 1362 | 28031 / 1985 |
| RSA-2048 `raw_private`, plain `d` | 16239 / 681 | 28095 / 383 |
| RSA-3072 `raw_private`, CRT | 16239 / 2731 | 28055 / 2839 |
| RSA-4096 `raw_private`, CRT | 16239 / 3555 | 28095 / 3761 |
| RSA-8192 `raw_private`, CRT (128-word capacity, no IFMA) | 41047 / 12352 | the same |
| RSA-8192 `raw_private`, plain `d` | 44479 / 5200 | the same |
| RSA-3072 PKCS#1 v1.5 sign | 16975 / 2744 | 28791 / 2854 |
| RSA-3072 PSS sign | 17919 / 2735 | 29735 / 2839 |
| RSA-3072 OAEP decrypt | 19439 / 3724 | 31255 / 3834 |

`stack_scrub::<N>` called by the harness straight after the operation: at
16 KiB the IFMA rows below 4096 bits are clear and MULX/ADX still leaves
198 to 366 bytes; 24 KiB leaves the same on MULX/ADX; 32 KiB clears every
row to 4096 bits on both. At 8192 bits 32 KiB leaves 551 (CRT) and 1076
(plain `d`) bytes; 48 KiB clears both. The base build, before the barrier
changes, measured the same way, reached 28279 on MULX/ADX (RSA-4096) and
44479 at 8192 bits, and the same sizes clear it. So 32 KiB, the next power
of two above 28279, for the 64-word capacity, 4.4 KiB of margin over the
deepest byte measured, and 64 KiB for the 128-word one, 20.6 KiB over
44479. `raw_private` scrubs with
the size of its key's capacity, which is public.

Decryption decodes after the private operation returns, so its residue is
not below `raw_private`. To see it, the same key decrypting two
ciphertexts of two different messages (two keys with the same message
give the same encoded message): with `raw_private`'s scrub in place,
decoding left 110 message-dependent bytes, none of them copies of the
ciphertexts, as deep as 1087 bytes at 3072 bits and 5695 at 8192, where
`decrypt_in`'s buffers are of the wider capacity. 4 KiB left 94 of them at
8192 bits, 8 KiB none, so `decrypt` scrubs 8 KiB after decoding.

With both scrubs in the library, the same harness finds: `raw_private`, two
key-dependent bytes at 79 bytes, at every size, on both backends; OAEP
decryption, six at 111 or less; PKCS#1 v1.5 and PSS signing, 16 to 22 bytes
as deep as 1807, every one of them the low bytes of a pointer (the two keys
sit at different addresses) in the signing functions' own frames, above
`raw_private`. The bytes at 79 and 111 are the harness's closure frame,
which no scrub inside the operation reaches by design.

Cost: a 32 KiB `rep stosb` is some 130 ns by the per-call figures above,
against an RSA-2048 signature of about 0.3 ms on IFMA (two 1024-bit
exponentiations of about 150 microseconds each; under 0.1 percent); RSA-3072 signing and OAEP decryption measured at parity
(below, in "Register-only barriers in RSA, ML-KEM and FrodoKEM").

Not done: no scrub without `std`, as for the others. The portable backend
on x86-64 (a CPU with neither IFMA nor MULX/ADX) was not measured; its
table is the same 5-bit one as MULX/ADX's, but its frames are its own.
AArch64 and the other targets were not measured. Key generation, whose
Miller-Rabin exponentiations run on secret candidates, and finite-field
Diffie-Hellman, are not scrubbed. (The portable backend, key generation and
FFDH were measured the same day: next section.)

### Stack scrubbing after RSA key generation and finite-field Diffie-Hellman, 2026-12-05

The open items of the section above. The harness is the same one, extended:
256 KiB painted, each operation run twice per secret (a byte that differs
between two runs with the same secret is not counted; 0 to 30 such bytes,
at the harness's frame), release, fat LTO, rustc 1.100.0, the Zen 5 part,
on three builds: the default (IFMA for the 16-, 24- and 32-word moduli),
`--cfg ic_no_avx512` (MULX/ADX), and portable (a scratch copy in which
`force_portable` returns true outside tests, with `ic_no_avx512`; the
harness prints `backend_for` to confirm it). Key generation is diffed over
two RNG seeds, `from_primes` over two keys' primes, FFDH over two private
keys with one peer key, and `generate_key_pair` over two RNG seeds.

**The private operation on the portable backend.** With `raw_private`'s
scrub disabled in the scratch copy: 28631 bytes deep at 2048 to 4096 bits
(CRT and plain `d`), 260 to 494 of the bytes beyond 16 KiB, all cleared by
32 KiB; 43127 (CRT) and 46711 (plain `d`) at 8192 bits, cleared by 48 KiB.
So the 32 and 64 KiB scrubs cover it, with 4.0 and 18.4 KiB of margin. With
the scrub in place, 4 to 6 bytes at 127 or less, the harness's closure.

**Key generation.** Nothing was scrubbed, and `random_candidate`'s buffer,
which holds every candidate drawn and so both primes, was not wiped
either. Deepest secret-dependent byte below the harness's frame and the
count of such bytes, with no scrub (`raw_private`'s in place, which the
pairwise consistency test runs):

| Operation | IFMA | MULX/ADX | Portable |
| --- | --- | --- | --- |
| `generate(2048)` | 29999 / 7283 | 34911 / 7859 | 33927 / 7794 |
| `generate(3072)` | 34911 / 11686 | 34911 / 11686 | 34215 / 11654 |
| `generate(4096)` | 34911 / 15490 | 34911 / 15490 | 34215 / 15459 |
| `generate(6144)` | 48911 / 23117 | not run | 48215 / 23109 |
| `generate(8192)` (one run per seed) | 48911 / 30853 | not run | not run |
| `from_primes`, 2048 | 37855 / 9937 | 37855 / 9937 | 37807 / 10222 |
| `from_primes`, 4096 | 37847 / 19514 | 37847 / 19514 | 37807 / 19799 |
| `from_primes`, 8192 | 38231 / 33056 | 38231 / 33056 | 38191 / 33215 |

`from_primes` at 3072 and 6144 bits on IFMA: 37807 and 38191.
`stack_scrub::<32768>` from the harness after the operation leaves 8 to 65
bytes of `generate` to 4096 bits, 6159 at 6144 and 1214 to 4376 of
`from_primes`; 64 KiB clears every row. With `raw_private`'s scrub removed
too, portable `generate` reached 56263, which 64 KiB also clears. So
`generate` and `from_primes` scrub 64 KiB at every size
(`STACK_SCRUB_KEYGEN`), 16.2 KiB over 48911, the deepest byte in a
build that ships.
`generate` calls an unscrubbed `from_primes` and scrubs once.

**FFDH.** The same, for `public_key`, `agree` and `generate_key_pair`:

| Group | IFMA | MULX/ADX | Portable |
| --- | --- | --- | --- |
| ffdhe2048 | 44319 to 44383 / 694 to 699 | 55759 to 55823 / 330 to 343 | 55759 to 55823 / 314 to 327 |
| ffdhe3072 | 54767 to 54799 / 425 to 427 | the same | 54767 to 54799 / 421 to 425 |
| ffdhe4096 | 54767 to 54799 / 550 to 553 | the same | 54767 to 54799 / 549 to 554 |
| ffdhe6144 | 33143 to 34487 / 772 to 777 | the same | 33143 to 34487 / 773 to 779 |
| ffdhe8192 | 33143 to 34487 / 1029 to 1036 | the same | 33143 to 34487 / 1030 to 1033 |

Up to 4096 bits the bulk of it lies 52 to 55 KiB down, below `Modulus::pow`
and the 1 KiB buffers of `agree_with`, `validate_public` and `pow` above
it; ffdhe6144 and ffdhe8192 run `wide_pow`. 48 KiB clears the IFMA
ffdhe2048 rows and the two wide groups and leaves 413 to 540 bytes of the
others; 64 KiB clears every row. So `public_key_of` and `agree_with`, behind
`public_key`, `agree` and `generate_key_pair`, do their work in an
`#[inline(never)]` inner function and scrub 64 KiB on return, for every
group: 9.5 KiB over 55823. The RFC 3526 MODP groups, added 2026-12-07,
run the same functions at the same widths, so the same depths apply; they
were not measured separately. `tests/stack_scrub.rs` and
`tests/no_std_residue.rs` run MODP-2048 beside ffdhe2048.

**After.** With the scrubs in the library and the harness scrubbing
nothing, on all three builds: FFDH `public_key` and `agree`, 3 or 4 bytes
at 79 or less; `generate_key_pair`, 4 to 16 at 191 or less, the harness's
RNG state in its closure. `generate`, 2874 to 6936 bytes as deep as 9903,
and `from_primes` 2866 to 9232 as deep as 9919, at every size and on every
build, and every one of them above the start of the scrub (at 2048 bits
the image shows the 64 KiB of zeros beginning at 9903): the returned key, about two copies of
it in the frames of `generate`'s caller (`generate` is generic and is
inlined into it), the output, which no scrub inside the function can reach.

**Named buffers.** Wiped now in every build, as they go out of scope:
`random_candidate`'s buffer and the candidate it returns (each rejected
candidate as well as the primes); `p - 1` and `q - 1` in the search; the
Miller-Rabin test's prepared modulus (the candidate and its `R^2`) and
each squaring; the parsed primes in `from_primes`; and in `from_primes_in`,
`p - 1`, `q - 1`, `dp`, `dq`, `qinv` and the two prepared primes, which an
error path used to drop unwiped. The key receives copies. ic-rsa does not
allocate, so nothing is on the heap. Copies the compiler makes when a value
moves are not reached by this; the stack scrub is what covers them, in
`std` builds.

Cost: some 1.4 microseconds a scrub by the per-call figures above, against
an FFDH operation of 0.75 ms (ffdhe2048 `public_key`) to 0.5 s (ffdhe8192
`agree`) and RSA key generation of milliseconds to minutes. Measured on the
default build, the harness on 6fea21f against this change, alternating,
four rounds of each, on a machine other builds were loading: best of nine
batches, ffdhe2048 `agree` 1.45 to 2.09 ms before and 1.44 to 2.05 after,
ffdhe3072 9.7 to 11.0 and 9.8 to 12.1, ffdhe8192 490 to 566 and 475 to 610;
thirty RSA-2048 keys from fixed seeds (the same candidates in both builds),
1.26 to 1.72 s and 1.28 to 1.59 s. The spreads overlap everywhere: parity.

Checks: `ic-rsa/tests/stack_scrub.rs` paints, runs each of `generate(2048)`,
`from_primes`, `raw_private`, and FFDH `public_key`, `agree` and
`generate_key_pair` on ffdhe2048 and ffdhe6144, with two secrets, and fails
on secret-dependent bytes in the scrubbed window. For key generation the
window starts at 24 KiB, below the returned key's copies (9.9 KiB deep in a
release build, 19 KiB in a debug one). With any one of the five scrubs
removed, the operations behind it fail, debug and release; restored.

Not done: no scrub without `std`, as for the others. AArch64 and the other
targets were not measured. `ffdh::generate_private_key` alone is only the
caller's RNG filling the caller's buffer and is not scrubbed; what the RNG
leaves in its own frames is the RNG's.

## Ed448 on the 64-bit targets, 2026-11-03

Ed448 signing joins the gate on x86-64 and aarch64: eleven probes, required
on both and on neither 32-bit target.

| Probe | What it is |
| --- | --- |
| `ct_ed448_fe_mul`, `ct_ed448_fe_square` | the field's product and square |
| `ct_ed448_fe_invert` | the inversion by a fixed exponent, which compresses R and the key |
| `ct_ed448_fe_to_bytes` | the encoding, with its conditional subtraction of p |
| `ct_ed448_select` | a table window's entry by the secret digit, and its negation |
| `ct_ed448_signed_digits` | the secret nonce's signed radix-16 digits |
| `ct_ed448_add_affine`, `ct_ed448_double` | the mixed addition and the doubling |
| `ct_ed448_mul_scalar` | the windowed multiplication: the basepoint's without `std` |
| `ct_ed448_reduce` | `x mod L` of the 114-byte hash: the nonce r |
| `ct_ed448_mul_add` | `(k s + r) mod L`: S |
| `ct_x448_ladder` | X448's ladder on the secret scalar, and its inversion (added 2026-12-03) |

The precomputed basepoint table's multiplication, signing's path with `std`,
is not one probe: its windows live in `OnceLock` statics, which the `no_std`
harness does not build. It is the table read, the recoding, the mixed
addition and four doublings, each probed. Verification is variable time by
design, on public inputs, and is not probed.

### What had to change

First run, with the probes on the code as it was: about 200 findings on
x86-64 and 94 on aarch64, then, once each probe was allowed its loops, 60 and
25. What remained, and what removed it:

- **`memcpy` of whole points.** A point is 192 bytes; `p = p.double()`
  builds it in a temporary and x86-64 copies that back by calling `memcpy`,
  as it did the probes' return values and the 16 copies of the identity
  filling `mul_scalar`'s table. The formulas now update a point in place, a
  coordinate (64 bytes, copied inline) at a time (`add_assign`,
  `add_affine_assign`, `double_assign`); `add` and `double` remain as
  wrappers for verification. `mul_scalar` keeps its multiples as three
  arrays of coordinates and builds each from the identity, one addition more
  than it needs, since even `*self` copied whole is a `memcpy`. The probes
  write through an output pointer.
- **Spilled counters.** `reduce`'s loops over bytes and bits, and
  `mul_scalar`'s loop over windows, kept their counters on the stack: with
  30 words or a table live, the compiler had no register left. The rule
  follows registers. `reduce` is now one loop over bits around
  `reduce_step`, and `mul_scalar` one loop around `window`, both
  `#[inline(never)]`; each loop holds a counter and pointers. (`reduce`
  has since become three folds at 2^446 and one masked subtraction of L,
  written out with no loop over bits or rows; the bit-serial form survives
  only as the tests' reference. See "The folding reduction" below.)
- **Loops around calls.** The three long squaring chains of the inversion
  (48, 96 and 223) and `mul_scalar`'s loop call `square`, `double_assign`
  and `add_assign`. The rule voided any loop with a call in it; it now
  accepts a direct call to a function in the file, the counter in a
  register the call preserves ("Loops on x86-64", "The ARMv8 backends").
- **Branches on a public index.** `reduce` copied its result out under
  `if 4 * i + j < LEN`, and `mul_add` added `c[i]` under `if i < 15`. Both
  are now loops over fixed ranges. `reduce` takes a fixed-size array, so the
  loop over its input is a count, not a slice's length.

### The ceilings, read on 2026-11-03, rustc 1.99.0

| Probe | x86-64 counter loop | x86-64 unconditional jump | aarch64 counter loop |
| --- | --- | --- | --- |
| `ct_ed448_fe_mul` | 1 | 0 | 1 |
| `ct_ed448_fe_square` | 0 | 0 | 0 |
| `ct_ed448_fe_invert` | 16 | 0 | 16 |
| `ct_ed448_fe_to_bytes` | 0 | 0 | 0 |
| `ct_ed448_select` | 1 | 0 | 1 |
| `ct_ed448_signed_digits` | 1 | 1 | 1 |
| `ct_ed448_add_affine` | 10 | 0 | 10 |
| `ct_ed448_double` | 3 | 0 | 3 |
| `ct_ed448_mul_scalar` | 14 | 0 | 14 |
| `ct_ed448_reduce` | 2 | 1 | 2 |
| `ct_ed448_mul_add` | 6 | 4 | 6 |

(`ct_ed448_reduce` and `ct_ed448_mul_add` were re-read on 2026-12-03 after
the folding reduction replaced the bit-serial one: 1, 0, 1 and 5, 3, 5. See
"The folding reduction" below.)

Every loop counts something fixed in the source. The field multiplication
keeps its eight rows as a loop (`cmpq $64` on a stepped offset), and every
probe that multiplies counts that loop once per inlined copy: the inversion's
16 are 13 multiplications and the three squaring chains, whose counters are
constants loaded before them (`movl $48, %ebx`). The others are the eight
entries of a table read, the 113 carries of the recoding, the 15 rows of
`mul_add`'s product, `reduce`'s 912 or 960 bits (now its 114 or 120 input
bytes), `mul_scalar`'s 114 windows
and 15 additions, and the sixteen entries each window reads. The jumps enter
or leave those loops.

### The folding reduction, 2026-12-03

`reduce` became three folds at 2^446 (L = 2^446 - c, c below 2^224, so the
bits from 446 up fold back in times c) and one subtraction of L kept or
dropped by a mask. First written as loops, it failed this gate on both
64-bit targets: each row of the product h * c carried to the top of the
sixteen words, a loop whose start moved with the row, and the compiler
spilled the fold count, so neither branch read as a counter loop; on
x86-64 the ten-row loop, `cmpq $10`, also matched the round-count dispatch
rule first. None of those branches reads a value, only positions, but the
rules are what the gate checks. Now each fold forms h * c into its own 14
words, a row at a time through `add_row`, called ten times with constant
offsets (row i stores its carry in word i + 4, which no earlier row has
written), then adds those words into the sixteen in one pass, and the three
folds are three calls. What is left is the loop that loads the input
bytes: `cmpq $114` in `ct_ed448_reduce`, and in `ct_ed448_mul_add` the
loads of k, s and r (`cmpq $56`, each closed by a `jmp` back) and of the
120-byte sum, with the 15 rows of its product. Ceilings: `ct_ed448_reduce`
1 counter loop on both architectures, no jump; `ct_ed448_mul_add` 5 counter
loops on both and 3 jumps on x86-64. Read with rustc 1.100.0.

`ct_p521_fp_mul_words`, added with P-521's word field, has one loop the
same gate first reported then: the nine rows of the 9 x 9 product,
`incq %rdi; cmpq $9, %rdi; jne`, rdi zeroed before it and written nowhere
else. It is named in `X86_EXCUSE_CEILINGS` with a ceiling of 1;
`ct_p521_fp_square_words` and both divsteps inversions have none.

### The Karatsuba field, 2026-12-03

The product and square became Karatsuba over the halves at `phi = 2^224`:
with `phi^2 = phi + 1` mod p, `a b = (a0 b0 + a1 b1) + ((a0 + a1)(b0 + b1)
- a0 b0) phi`, three products of four limbs (48 limb products, 30 for the
square) where the schoolbook took 64 (36), and the reduction is two carry
chains side by side instead of two passes over 128-bit limbs. Both are
straight-line: the field multiplication's row loop, and with it every
counter loop the group operations had, is gone. `ct_ed448_fe_mul`,
`ct_ed448_add_affine` and `ct_ed448_double` are no longer named in the
ceilings, so a loop in them now fails the gate; `ct_ed448_fe_invert` keeps
its three squaring chains and `ct_ed448_mul_scalar` its two loops. X448's
multiplication by `a24` became one limb product per limb (`mul_small`).

X448's ladder joins as `ct_x448_ladder`, on both 64-bit targets. Its 448
steps first compiled with the counter on the stack, which the counter rule
cannot follow; the step is now `#[inline(never)]` and the loop holds its
counter in r12 (`addq $-1, %r12; jb`) around the call, and in x22 on
aarch64 (`sub x22, x22, #1; cmn x22, #1; b.ne`).
The rest is the inversion's three chains. Ceiling 4 counter loops on both.

The ceilings above for `ct_ed448_reduce` through `ct_ed448_mul_add`, read
again with rustc 1.100.0: `fe_invert` 3, `select` 1, `signed_digits` 1
and 1 jump on x86-64, `mul_scalar` 2, `reduce` 1, `mul_add` 5 and 3 jumps
on x86-64, `ct_x448_ladder` 4; `fe_mul`, `fe_square`, `fe_to_bytes`,
`add_affine` and `double` none.

### Why not the 32-bit targets

The field is eight 56-bit limbs with 128-bit products and columns. On
Cortex-M and RISC-V each of those is several words, in loops the 32-bit
rules were written for P-256's Montgomery word loop and do not accept, and
the arithmetic clears and copies its arrays by calling `__aeabi_memclr8`,
`__aeabi_memcpy8`, `memset` and `memcpy`. With these probes added, the
32-bit targets reported 749 (thumbv6m), 566 (thumbv7em) and 1065
(riscv32imac) findings. The scalar probes alone, the smallest, still clear
and copy through those calls. Covering them needs a 32-bit field
representation or a reviewed rule per shape, not a ceiling on what is there.
Until then Ed448 on those targets is outside this gate.

### Checks

- `test-check-ct.py`: the call in a loop is accepted with the counter in
  ebx, rbp, r12 or r15d on x86-64 and x19, x24 or x28 on aarch64, and
  refused with it in r9, rcx, x8 or x18, for a call through a register, to
  `memcpy`, to a symbol not in the file, or to one in the file under a name
  written by hand, and where the flags were set before the call; the callee
  is still read. Ed448's probes are required on
  the 64-bit targets and not the others. Breaking the checker six ways --
  a call writing nothing on either architecture, any call target accepted on
  either, calls refused again on x86-64, Ed448 required on 32-bit targets,
  and a hand-named callee accepted on either architecture -- fails the tests
  each time.

## Keccak four-way on AVX-512VL, 2026-11-16

`ct_keccak_x4_permute_avx512vl` reads `sha3::x86::permute_avx512vl`, the
four-state permutation that `keccak_f1600_x4` selects where the CPU has
AVX-512VL, and which no probe reached before: `ct_keccak_x4_permute` reads
the AVX2 form. Its one branch is the back edge over eleven passes of two
rounds (`addq $2`/`cmpq $22`/`jne`, the first and last rounds peeled),
excused as a counter loop like its AVX2 sibling's. It passes on x86-64, the
only target it compiles for. The probe also gives IronProof the compiled
kernel to prove.

### Integer domain, 2026-11-17

The intrinsics form of this permutation compiled, in 428 places, to
`vmovups`, `vmovaps` and `vxorps` on state: the compiler's float-domain
spellings of a copy and an xor. Intel's Data Operand Independent Timing list
covers the integer forms and not those, so IronProof could not decide the
kernel's timing and reported `unknown`. `permute_avx512vl` is now the `ymm`
form of the eight-state assembly (`zmm::permute_x4`, generated by
`scripts/gen_keccak_x86.py` beside `permute_x8`): the twenty-five words stay in
`ymm0`..`ymm24` for all twenty-four rounds, and the only instructions that
touch state are `vmovdqu64`, `vmovdqa64`, `vpxorq`, `vpxord`, `vpternlogq` and
`vprolq`. The probe's listing holds none of the float-domain forms in the
callee (428 before, 0 after), and the AVX2 `permute` is unchanged.

The loop is now the assembly's own `addq $16`/`decq`/`jne` over twelve passes
of two rounds, still excused as one counter loop. The kernel zeroes `ymm0`..
`ymm30` before it returns, so the probe joins the ones `check-ct.py` checks for
cleared vector registers, and, unlike the intrinsics form, it spills no state
to the stack. `ymm16`..`ymm30` are declared clobbered only when the build
enables AVX-512F, as in `zmm.rs`.

Speed: the four-state permutation measured 189 ns (14 runs, 185 to 193) where
the intrinsics form measured 179 to 200 ns, and 262 once, alternating the
builds minutes apart; an ML-KEM-768 keygen, encapsulation and decapsulation
under `ic-bench stack mlkem` were within the run-to-run spread of one another.
That is parity.

## Arm's data-independent timing mode, 2026-11-24

The ARMv8 backends now run with `PSTATE.DIT` set on a core that implements
FEAT_DIT. `ic_core::dit::Guard` reads the mode, sets it if it was clear, and
clears it on drop only if it set it, so a caller's own setting, or an
enclosing guard, is left as it was. The guard is taken in the dispatchers,
around each call into a kernel: the three AES entry points in `aes.rs`, the
`PMULL` multiply and eight-block absorb in `gcm.rs`, and the four SHA-256 and
SHA-512 compression calls in `sha2.rs`; since 2026-12-05, also around the key
setup in `aes.rs`'s `expand` (see "Which calls hold the guard" below). It is
not taken inside the kernels, so the seven aarch64 probes, which call the
kernels directly, are unchanged.
Detection is `ic_core::cpu::has_dit`: at run time with `std`, from
`target_feature = "dit"` without it, and otherwise absent, in which case the
guard does nothing. On a core without FEAT_DIT any access to the register is
UNDEFINED, which is why nothing touches it before detection says yes.

The accesses are `mrs`/`msr` on the register's encoding, `S3_3_C4_C2_5`; the
disassembler, given FEAT_DIT, prints them as `DIT`. None is `nomem`, so each
is a compiler barrier for memory: the kernels' loads of secret inputs stay
after the set and their stores before the clear.

What was run: `ic-core`'s tests, and the AES, GHASH and SHA-2 backends' tests
with `aarch64-crypto`, under `qemu-aarch64` 10.0.13 with `-cpu max`, which
implements FEAT_DIT, and `ic-core`'s under `-cpu cortex-a57`, which does not.
The guard's test fails, as it should, with the set removed and with the clear
removed. None of it has run on ARM hardware.

Not established:

- **Which instructions the mode covers, and what it promises.** Read on
  2026-11-24 in a transcription of Arm's own SysReg XML (A-profile release
  2026-03, the `DIT` register page, mirrored at kib.kiev.ua/x86docs/ARM/XML/;
  the 2024-03 release at df.lth.se/~getz/ARM/SysReg/), not on
  developer.arm.com, whose pages could not be fetched. Its list of
  data-independent-time instructions names `AESE`/`AESD`/`AESMC`/`AESIMC`,
  `PMULL`/`PMULL2`, `SHA256H`/`SHA256H2`/`SHA256SU0`/`SHA256SU1`,
  `SHA512H`/`SHA512H2`/`SHA512SU0`/`SHA512SU1`, `EXT`, vector
  `RBIT`/`REV32`/`REV64`, vector `EOR`/`AND`/`ORR`, and `LD1`/`ST1`. The
  2024-03 text of the bit says that with it set "the timing of every load and
  store instruction is insensitive to the value of the data being loaded or
  stored" -- the data, not the address -- and that the listed instructions
  take "a time which is independent of" their register values and the NZCV
  flags. The 2026-03 text says it in terms of a "data-independent-time
  sequence", defined in DDI 0487's "About PSTATE.DIT", which was not read.
  Not checked: every instruction the kernels use one by one (moves, `INS`,
  `DUP`, the vector `ADD` forms), and the text against Arm's own site.
  PSTATE.DIT is saved to and restored from SPSR bit 24 on exceptions
  (`SPSR_EL1` page, same transcription). Since then IronProof's aarch64
  timing table has been rewritten from Arm's own DIT register page (DDI
  0601), read on Arm's site by IronProof's owner on 2026-12-04, in place of
  this transcription. By that page integer and vector `ADD`/`SUB`, `DUP`,
  `UMOV` and `MOVK` are listed and `MOVZ`/`MOVN`, `MOVI`, `ADRP` and the
  branches are not, and DDI 0487 is unread there too (IronProof f0817e1,
  `ontology/platforms/aarch64/timing/SOURCES.md`). That is IronProof's
  reading, not one made here.
- **That the mode makes anything constant time.** It speaks to the timing of
  the instructions it lists; branches and addresses are what the gate and
  IronProof check, and they are unchanged.
- **Speculation.** AWS-LC has proposed a speculation barrier after setting
  the mode on Apple cores. Not done here.

### Which calls hold the guard, 2026-12-05

A missing guard changes no output, so no vector or differential test sees
it, and nothing in the types makes a new call site take one.
`crates/ironcrypto/tests/dit_coverage.rs` reads the source instead, as
`api_hygiene.rs` does, so it runs on any host. It lists the kernels and
fails:

- if a listed kernel is no longer defined where the list says (a rename);
- if a call to one, in any crate's `src/` outside `#[cfg(test)]` code, has
  no `let`-bound `ic_core::dit::Guard::enter()` earlier in the same function,
  in its block or one enclosing it (`let _ =` drops the guard at once and
  does not count), unless an allowlist names the function and kernel with a
  reason; or if an allowlist entry matches no unguarded call;
- if a kernel has no guarded call at all, which means the scan has lost it;
- if a `use` brings a kernel module in under another name or imports from
  it without being listed with the call forms it creates (`gcm.rs`'s
  `pmull as ghash_hw`, the probes' `aarch64::{self as aes, Keys}`);
- if a file with aarch64 intrinsics, a NEON or SHA target feature, or `asm!`
  beside an aarch64 `cfg` is not classified, so a new kernel (a NEON ML-KEM,
  say) fails until it is listed.

The kernels: `aes::aarch64::Keys::load` (the round keys through `LD1`, the
decryption keys through `AESIMC`), `encrypt_block`, `decrypt_block` and
`encrypt_blocks` (`AESE`/`AESMC`, `AESD`/`AESIMC`); `pmull::mul` and
`pmull::absorb8` (`H`, its powers and the accumulator through
`PMULL`/`PMULL2`); and `sha2::aarch64::compress256` and `compress512` (keys
under HMAC and HKDF, through `SHA256*`/`SHA512*`). Allowed without a guard:
the eight `ct_probes` wrappers, six in `ic-cipher` and two in `sha2.rs`,
which are compiled for the gate and IronProof to read and never called by
the library; IronProof's targets take DIT as the caller's precondition. The
other aarch64 files are `ic_core::dit` itself and `value_barrier`, whose
`asm!` emits no instruction.

Writing it found one call outside the guard: `aes.rs`'s `expand` ran
`aarch64::Keys::load`, which puts every round key through `AESIMC`, without
it, on every AES key set up on the ARMv8 backend. IronProof's AES probes,
which read that load inlined, are proved only with DIT set. It now takes the
guard as the other dispatchers do. Not run on aarch64 for this change: the
edit adds the same line the other call sites have.

Mutations: the guard taken out of `Sha512`'s `compress`, together with the
`expand` guard (the state before this change), fails naming both sites,
`sha2.rs:748 in fn compress` and `aes.rs:345 in fn expand`; `compress512`
renamed, definition and calls, fails with the kernel not found and its
allowlist entry stale; `let _dit` in `mul_acc` turned into `let _` fails as
a dropped guard and an unguarded `pmull::mul`; `barrier.rs` taken out of the
file list fails both ways. A second test holds the scanner to small sources
whose answer is known (a guard in a closed block, in another function, after
the call, MCDT's guard, a call in a comment, a string or a test module).

Limits: it is a text scan. Comments and literals are blanked and braces
counted, so a call through a function pointer, a path assembled by a macro,
or a closure run after its guard has dropped would pass. When this was
written the `ic_cipher::aes::aarch64` module was public, so that the probes
could reach it, and a caller outside this repository could call the
kernels without a guard. Since 0.8.0 it is crate-private, as are
`aes::{portable, bitslice, x86}`, and the probes reach it through
`ct_probes`. Outside the crate the kernels run under `Aes128`, `Aes192`
and `Aes256`, or unguarded through the probes' `#[doc(hidden)]` wrappers,
which need the off-by-default `ct-probes` feature and are not API.
Portable code on aarch64 runs without DIT, as before.

## BLAKE3 on eight chunks, x86-64, 2026-11-28

`ct_blake3_hash8` is BLAKE3 over eight whole chunks at once
(`ic-hash/src/blake3/avx2.rs`, generated by `scripts/gen_blake3_x86.py`):
one `asm!` block holding eight states in the sixteen `ymm` registers, one
chunk per 32-bit lane. Keyed BLAKE3 and its key derivation carry the key
through it, broadcast into every lane as the first chaining value. The
instructions are `vpaddd`, `vpxor`, `vpor`, `vpshufb` (rotations by 16 and
8), `vpsrld`/`vpslld` (by 12 and 7), `vpunpck{l,h}{dq,qdq}` and `vperm2i128`
(the message and output transposes), `vpbroadcastd` and `vmovdqu`, each
classed `constant` in IronProof's x86-64 ontology, which cites Intel's
data-operand-independent timing list. It is written as assembly because the
compiler, given intrinsics, chooses float-domain forms (`vxorps`,
`vmovups`) that the list does not name, as it did for Argon2. The only
branch is the back edge over a chunk's sixteen blocks, `dec`/`jnz` on a
counter written nowhere else: "counter loop", ceiling 1.

All sixteen registers are in use, so the rotations by 12 and 7 park `ymm8`
in the working memory and restore it, four times a round. That memory and
the transposed message are the caller's stack, left uninitialised in Rust
and written before they are read; the block itself overwrites both with
zeroes after it zeroes the registers, so neither a `memset` call nor a wipe
the compiler could drop is involved. The probe is in `X86_WIPED`.

It passes. A `cmp`/`je` on the first key word, put before the key's
broadcast, fails it, and so does leaving `ymm5` out of the final zeroing;
restored, it passes.

`ct_blake3_parents8` is the same template over eight parent nodes: each is
one block, two chaining values side by side, so the lanes are 64 bytes
apart, there is no loop, the counter is zero and the flags carry `PARENT`.
Its inputs are the key and chaining values derived from the keyed input. No
branch at all; in `X86_WIPED`. The same `cmp`/`je` on a key word, in this
block, fails it as `ct_blake3_parents8: je`.

## Poly1305 on AVX-512 IFMA, 2026-12-03

`ct_poly1305_ifma` is Poly1305 over four 128-byte groups on eight lanes in
radix `2^44` (`ic-cipher/src/chacha/poly_ifma.rs`), from the accumulator,
`r` and its powers to the three lane sums carried back to radix `2^26`. It
is one `asm!` block: `r^5`..`r^8` from one vector multiplication, the
first group, a loop of multiplication by `r^8` and addition over the
others, and the last multiplication by each lane's own power with the sum
of the lanes. The instructions are `vpmadd52luq`/`vpmadd52huq`,
`vpsllq`/`vpsrlq`, `vpandq` with a broadcast mask, `vporq`, `vpaddq`,
`vpunpck{l,h}qdq`, `vpxorq`, `vpbroadcastq`, `vextracti64x4`/`vextracti128`
(the lane fold), moves and `vzeroall`; the
carries are shifts, masks and adds with no comparison. The only branch is
the back edge over the groups after the first, `dec`/`jnz` on a counter
written nowhere else: "counter loop". The loop runs `groups - 1` times
and the library hands it at least two groups, so no branch skips it; a
first form that skipped the loop with `jz` for a single group was failed by
the gate on that `je`, and was rewritten rather than excused. The
conversions into and out of radix `2^44` around it are straight-line
integer code. The table of powers is wiped on drop and the block ends with
`vzeroall`; the probe is in `X86_WIPED`.

The keystream kernel behind `ct_chacha20_zmm_group` now runs its own loop
over a message's groups, with the transposes in registers, so that probe
also has one "counter loop" back edge. The AEAD's Poly1305 key and the
last blocks of a message are computed in one group of that kernel with each
lane at its own counter; the counters are public.

Intel documents that `VPMADD52LUQ`/`VPMADD52HUQ` can take time that depends
on the MXCSR configuration (MCDT) on some processors. When this was
written, neither this kernel nor the library's other IFMA code set MXCSR
around it. Since the merge with integrate-vg2 it runs under
`ic_core::mcdt::Guard`, with a register clear, in its wrapper: see "Adding a
SIMD path: the MCDT guard and the register clear" and the tables of "Which
kernels run listed instructions on secrets" and "Vector registers after the
remaining kernels".

Probe count: one more on x86-64.

## ChaCha20's AVX-512 loop over two groups, 2026-12-03

`ct_chacha20_zmm_groups2` runs the keystream kernel over two groups, 2048
bytes, beside `ct_chacha20_zmm_group`'s one. One group never takes the
loop's back edge, so the pointer's advance by 1024, the counter's step by
16 in the scratch buffer and the second pass through the rounds are only
in the new probe. Both probes inline the kernel's `asm!` block, so the
trip count reaches it as a constant: `movl $1, %r8d` and `movl $2, %r8d`
just before `#APP`. In the library, `run` passes `data.len() / 1024`, a
run-time value. The kernel sees whole groups only: a tail that is not a
whole group is the caller's, in `xor_keystream` and in the AEAD's
scattered group, each of which runs one whole group into a scratch buffer
and XORs as much of it as the message needs. The back edge is `decq`/`jne`
on that count, written nowhere else in the loop: "counter loop", ceiling
1, and the probe is in `X86_WIPED`.

Both pass. A `cmp`/`je` on the first word of the starting state, put
between the pointer's advance and the `dec`, fails both probes on that
`je`; restored, both pass.

Probe count: one more on x86-64, 189.

## ChaCha20's AVX-512 group straight-line again, 2026-12-03

The keystream kernel is again one `asm!` block per group, with no branch:
the twenty rounds, the transposes in registers, the XOR into the data,
`vzeroall` and the wipe of its 192-byte scratch. The loop over a message's
groups is Rust's, around it, and steps the counter by 16 and the pointer
by 1024; its count is the message length, which is public. So a proof of
the one block covers every length, as the proof of the earlier block did.
Measured against the loop inside the block, under the same load, the
straight-line form is within the spread at 1 KiB and above.

`ct_chacha20_zmm_group` is that block with what it needs around it, not
the block alone: it builds the starting state from the key, nonce and
counter, and passes the static table of lane offsets `0..15`. In
`ct_chacha20_zmm_groups2` the compiler unrolls the two-group loop into two
copies of the block, the second's pointer `leaq 1024(%rcx)` and its
counter word `addl $16` on the first's, so the probe holds the step
between groups without a branch. Neither needs an excuse now; their
"counter loop" ceilings are removed. Both pass, and both are in
`X86_WIPED`.

The block takes the counter in a register, writes it to its scratch at
byte 128 (`movl %edx, 128(%rdi)`), and reads it back from there both
times: `vpbroadcastd 128(%rdi)` as it loads the state and
`vpaddd 128(%rdi){1to16}` in the feed-forward, each followed by the add of
the lane offsets. It never reads word 12 of the starting state (byte 48 of
`Start`); the state's other fifteen words are broadcast from it.

The block is re-proved at IronProof a6ddf73, for any starting state, any counter and any table of lane
offsets. "Any table" is proved at the `asm!` block: the probes pass only
the static `0..15`. Not covered by that proof: `run`'s loop over a
message's groups, the partial-group tail in Rust (`xor_keystream` runs one
whole group into a scratch buffer and XORs what the message needs), and
the AEAD's scattered call, with offsets `0, b, b + 1, ..., b + 14` and
counter 0, except through "any table" at the block. The gate reads all of
these, as it reads every probe.

## ChaCha20's starting state built in place, 2026-12-03

`zmm::Start::new` returned the state by value, and the release build
built it in a stack temporary and copied it into the `Start` that the
kernel reads and that is wiped on drop. In `chacha20_xor`'s AVX-512 path
the key went into `%xmm1` and `%xmm2`, was stored at `208(%rsp)` and
`224(%rsp)` (the temporary, with the constants at `192(%rsp)`), and the
same registers were stored again at `16(%rsp)` and `32(%rsp)`, the
`Start` passed to `run` and zeroized at the end. The temporary was
overwritten only when the message left a tail of more than 128 bytes,
whose scratch group reuses that slot; otherwise the key words stayed in
the frame. In `ChaCha20Poly1305::scattered` the compiler put the
temporary in the slot of the 1024-byte scratch group, which the `memset`
that follows clears, so no copy survived there, by layout and not by
design. The probes had the copy too, 64 bytes of their frames.

The state is now built where it lives: `Start::zeroed()`, then
`fill(key, nonce, counter)` through `&mut`, as `polyval`'s `Wide::zeroed`
then `make`. In the release build each caller stores the key once, into
the `Start` it passes to `run`, and the frame shrinks by 64 bytes in the
probes (`subq $384` to `subq $320`). The asm block in both probes is
byte-identical to the one before; only the stores around it moved. No
test detects the dead copy: it is in a stack slot of a frame that has
returned, which safe Rust cannot read, so the listing is the evidence.

## MXCSR configuration dependent timing, 2026-12-03

Intel, "MXCSR Configuration Dependent Timing",
<https://www.intel.com/content/www/us/en/developer/articles/technical/software-security-guidance/best-practices/mxcsr-configuration-dependent-timing.html>,
read 2026-12-03 (the page carries no date). What it says:

- Some vector instructions that are otherwise on Intel's data operand
  independent timing list can, depending on the MXCSR configuration, delay
  retirement by at most one cycle for specific data values. The page says
  this may be too small to observe in practice.
- The instructions: `PMADDUBSW`, `PMADDWD`, `PMULDQ`, `PMULHRSW`, `PMULHUW`,
  `PMULHW`, `PMULLD`, `PMULLW`, `PMULUDQ`, their VEX/EVEX forms (`VPMADDWD`,
  `VPMULUDQ`, ...), and `VPMULLQ`, `VPMADD52LUQ`, `VPMADD52HUQ`, `VPLZCNTD`,
  `VPLZCNTQ`. Integer multiplies and leading-zero counts; no AES, carry-less
  multiply, add, logic, shift, rotate, shuffle or blend.
- Affected processors: Table 1 lists Intel Core and Xeon parts from Skylake to
  Alder Lake and Rocket Lake, among them Ice Lake (client and server), Tiger
  Lake and Rocket Lake, which have AVX-512 IFMA. The prose says Core parts
  before Ice Lake do not exhibit it, which contradicts the table's Skylake
  rows; neither is resolved here. A limited number of unlisted future parts
  may be affected; a part that enumerates `MCDT_NO`
  (`CPUID.(EAX=7,ECX=2):EDX[5]`) is not. Sapphire Rapids and later are not
  named. Atom parts before Gracemont are not affected. Nothing is said about
  AMD.
- Mitigation: load MXCSR with `0x1FBF` before the affected code, with
  `STMXCSR save; LDMXCSR 0x1FBF; LFENCE` before and `LFENCE; LDMXCSR save`
  after. `0x1FBF` is the default `0x1F80` with the six exception status flags
  set; the page does not say why it works. It adds that an application which
  does not otherwise depend on MXCSR can set it once at start-up, and that
  some environments may judge the channel minor.

verified-garbage (read-only clone at 95c56cc, `src/mcdt.rs`,
`crates/verified-garbage-asm-x86_64/src/mcdt.rs`,
`crates/verified-garbage-cpu/src/lib.rs`, `ci/check_mcdt.py`; data only, none
of it run): on x86-64 every generated dispatcher of a function containing a
listed instruction first calls `vg_mcdt_enter`, which ORs the six status
flags into MXCSR, keeps the control bits, runs `LFENCE`, and does not restore
MXCSR afterwards; the dispatcher panics if MXCSR is then not `0x1FBF`, that
is, if the caller's control bits were not the default. Poly1305 and
ChaCha20-Poly1305 call it only on their long-input vector paths and fall back
to scalar code instead of panicking. On 32-bit x86 the generated code uses
Intel's save/restore sequence around each region. `ci/check_mcdt.py` checks,
on the generated assembly, that every listed instruction is inside such a
region or in a function reached only after `vg_mcdt_enter`.

### Which kernels run listed instructions on secrets

Method: release builds of the library crates for `x86_64-unknown-linux-gnu`
with `--emit=asm`, LTO off and one codegen unit, so that each function's
compiled body can be read; a script lists every function whose body holds a
listed mnemonic. Three builds: the default target (`x86-64`, SSE2), and
`-C target-cpu=x86-64-v3` and `x86-64-v4`, which let the compiler vectorise
portable code with AVX2 and AVX-512. A text scan of pre-LTO code, per crate:
the fat-LTO release build may inline across crates and was not re-read, and
`ic-rustls`, which only adapts these crates, was not built. 32-bit x86 was not
surveyed.

| Code | Listed instructions, default build | Secret operands | Done |
|---|---|---|---|
| X25519 and Ed25519 on AVX-512 IFMA (`f51x4_kernels`) | `vpmadd52luq`, `vpmadd52huq` (80 each in `ladder_step`), `vpmullq` | ladder state, signing's nonce multiple | guard in `f51x4::Ifma::x25519_ladder` and `ed25519::mul_basepoint` |
| Ed25519 basepoint multiplication, every field | `pmullw` (16 in `TableField::mul_base`, 8 in `mul_basepoint_compressed`): the compiler's per-byte split of the scalar into digits | the secret scalar or nonce | guard in `ed25519::mul_basepoint` |
| P-256/P-384 on IFMA (`nist::ifma_kernels`) | `vpmadd52luq`, `vpmadd52huq`, `vpmullq` | coordinates of secret multiples | guard in `mul_scalar`, `comb_mul`, `table_mul`, beside `Cleared` |
| RSA on IFMA (`uint::ifma`) | `vpmadd52luq`, `vpmadd52huq` (102 each in `Modulus::pow`) | private exponentiation; encryption's padded message | guard in `ifma::pow` and `ifma::pow_public` |
| Poly1305 on AVX2 (`poly_avx2::absorb`) | `vpmuludq` (70) | powers of `r`, the accumulator | guard around `absorb` in `Poly1305::update` |
| Poly1305 on AVX-512 IFMA (`poly_ifma::lanes`, merged 2026-12-03) | `vpmadd52luq`, `vpmadd52huq` (9 each in the text, in a loop over groups) | powers of `r`, the accumulator | guard around `poly_ifma::absorb` in `Poly1305::update` (`update_on`), beside the AVX2 one; at most one of the two runs per call |
| Argon2 on AVX2 (`argon2::avx2::compress`) | `vpmuludq` (32), BlaMka's products | password-derived blocks | guard in `fill_segment`, on each thread that fills |
| ML-KEM on AVX2 (`ic-mlkem/src/avx2_kernels.rs`, generated assembly since 2026-12-03; intrinsics in `avx2.rs` before) | `vpmulhw` (412), `vpmullw` (268), `vpmulld` (320, compression), counted in the sixteen blocks' text; no `vpmaddwd`, which this row listed for the intrinsics | `s`, `e`, `r`, `m` | guard per operation (`scheme::mcdt_and_wipe`) |
| ML-KEM portable, as compiled | `pmullw`, `pmulhuw`, `pmaddwd`, `pmuludq`, vectorised by the compiler in `pke_decrypt`, `decapsulate`, `keygen_body`, the NTT and reductions | as above | the same guard |
| ML-DSA | the AVX2 NTT, inverse NTT and pointwise products (`ic-mldsa/src/avx2_kernels.rs`, generated assembly since 2026-12-03; intrinsics before): `vpmuldq` (`vpmulld` too, in the intrinsics); signing's rounding and bound checks (`ic-mldsa/src/avx2_round.rs`, generated, 2026-12-03): `vpmulld`; at `x86-64-v4` also the compiler's in `sign_mu_core`'s helpers (`c_s1`, `c_s2`, `mul_acc`), `vpmullq` among them | `s1`, `s2`, `t0`, `y` | guard in `keygen_inner` and `sign_mu_core`, which every key generation and signature reaches |
| AES-NI, VAES, PCLMULQDQ/VPCLMULQDQ GHASH and AES-GCM, ChaCha20 (AVX2, AVX-512), ChaCha20-Poly1305 stitched on AVX2 (its Poly1305 is scalar `MUL`), SHA-NI, SHA-512 schedule on AVX2, Keccak (AVX2, AVX-512, AVX-512VL), BLAKE3, the P-256 and Ed25519 table scans, RSA's selects, the MULX/ADX field code | none, in all three builds | | nothing |
| Ed25519 point decompression (`vpmuludq`, at v3), certificate time formatting in `ic-pkix` (`pmuludq`), ML-DSA verification (at v3) | listed | public data | nothing |

Whether the "integer-domain" assembly avoids the listed instructions: it does
not, and was not meant to. That change (see "Keccak four-way on AVX-512VL",
"Integer domain") replaced the compiler's float-domain copies and XORs
(`vmovaps`, `vxorps`), which are absent from Intel's data operand independent
timing list, with their integer forms, which are on it. The MCDT list is a
subset of that integer list. The IFMA kernels are integer-domain assembly and
are made of `vpmadd52luq` and `vpmadd52huq`. The kernels that run no listed
instruction avoid them by what they compute (AES rounds, carry-less products,
additions, rotations, selects), not by the domain of their moves.

### The guard

`ic_core::mcdt::Guard`: `enter` runs Intel's prologue unless the CPU
enumerates `MCDT_NO` (cached CPUID) or MXCSR already holds `0x1FBF`; its
`Drop` runs the epilogue with the saved value, status flags included, so a
caller's control bits (flush-to-zero, say) and flags come back exactly, on
every way out of the scope. Unlike verified-garbage's, it restores MXCSR,
accepts any control bits, and never panics. It is applied on AMD too, which
never enumerates `MCDT_NO`; Intel's page does not cover AMD and the guard does
not decide on a vendor string. Every guard is in the Rust wrapper around a
kernel or around a whole operation, none inside a kernel IronProof has proved
(`f51x4_kernels`, at IronProof 39684a6;
`nist::ifma_kernels`; RSA's `mul_block`). MXCSR is per
thread, so Argon2 takes the guard in each segment, on the thread that fills
it. Elsewhere (aarch64, 32-bit x86, x86-64 without SSE) it does nothing.

Cost, on the development machine (AMD Ryzen 9 9900X, where the guard
applies because AMD does not enumerate `MCDT_NO`), 2026-12-03:

- Per call, from `ic-core`'s ignored `cost_of_a_guard_and_a_clear` (release,
  best of seven runs of two million, five runs): a guard entered and dropped
  15.6 to 16.2 ns; one inside another 4.5 to 4.7 ns; `vregs::clear` 0.9 to
  1.5 ns with `vzeroall` alone, about 5 ns since it also clears the AVX-512
  registers (see "Vector registers after the remaining kernels"). Against the cheapest guarded operation measured, ML-KEM-768
  encapsulation with the key held at about 2.8 us, that is about 0.6 per
  cent; Ed25519 signing at 4.7 us, about 0.3 per cent. ChaCha20-Poly1305
  below Poly1305's vector threshold takes only the clear.
- End to end, `bench/` (`vg-aead`, `vg-ec`, `vg-pq`, `vg-kdf`, `vg-rsa`), the
  parent commit and this change built as two binaries and run alternately,
  seven rounds, order swapped each round: every one of the 79 rows' ranges
  overlapped between the two, so parity. The machine was loaded, 85 to 100
  per cent CPU at the samples, by other work; the spread is wide (Argon2 with
  four lanes ran from 61 to 1144 ms), and an effect of the size above is far
  inside it.

None of the asm blocks is `nomem`, `readonly` or `pure`, so each is a compiler
barrier: a kernel's loads cannot move above the prologue nor its stores below
the epilogue, and the compiler cannot delete either. Compiler-generated
arithmetic is ordered by its data dependence on those loads and stores; a
value the compiler kept in a register across the epilogue and multiplied
after it would escape, and nothing checks for that.

Checks:

- `ic-core`: the guard sets `0x1FBF` where wanted, nests, and restores the
  exact prior value after a normal exit, an early return, and a panic caught
  by `catch_unwind`, including non-default control bits.
- Each guarded operation's test counts the guards it took
  (`ic_core::mcdt::taken`, compiled in debug builds with `std` only), since
  MXCSR inside an operation cannot be seen from outside: X25519 on IFMA,
  Ed25519's basepoint multiplication, the three NIST multiplications, RSA's
  two IFMA exponentiations, Poly1305 on AVX2, Argon2id, ML-KEM-768's three
  operations, ML-DSA-65's key generation and signing.
- Mutations, each restored, each failing its test: the guard removed from
  `x25519_ladder`, `mul_basepoint`, `mul_scalar`, `Poly1305::update`,
  `fill_segment`, `ifma::pow`, ML-KEM's key generation, encapsulation and
  decapsulation, ML-DSA's `keygen_inner` and `sign_mu_core`; `enter` that
  does not load MXCSR; `Drop` that does not restore it. ML-DSA's key
  generation takes two guards, its own and its consistency probe's
  signature's, and its test asserts the exact count: with `taken() > 0`,
  removing the first went unnoticed.

Not established:

- **That any of this changes a timing anywhere.** The development machine is
  an AMD Ryzen 9 9900X, which Intel's page does not cover; nothing here ran on
  an affected Intel part, and no timing difference was measured with or
  without the guard. It follows Intel's published mitigation on Intel's word.
- **Coverage beyond the survey.** No gate re-reads the compiled code for new
  listed instructions: a compiler upgrade, a target CPU flag, or new code can
  put one where no guard is. verified-garbage checks that mechanically; this
  does not.
- **32-bit x86**, where the guard is inert, and fat-LTO code, which was not
  re-read.

## Vector registers after the remaining kernels, 2026-12-03

Extends "Registers and stack after a kernel" above, which covered the AES-GCM
assembly, the IFMA and RSA kernels, the table reads, ChaCha20's AVX-512
group, the eight-state Keccak and BLAKE3. Hardening, as there.

`ic_core::vregs::clear` is always inlined. Its first asm block is `vzeroall`
where the CPU has AVX and the OS saves its state, otherwise an `xorps` of
each of `xmm0`..`xmm15`, all sixteen declared clobbered, neither `pure` nor
`nomem`. Where the CPU has AVX-512F (CPUID leaf 7 `EBX[16]`, and XCR0 saving
the masks and all 32 `zmm` registers) a second block before it zeroes
`zmm16`..`zmm31` (`vpxord`) and `k1`..`k7` (`kxorw`, which zeroes all 64
bits of a mask register, so AVX-512BW's too). `vzeroall` reaches neither;
compiled code in a build for an AVX-512 CPU, and an `asm!` operand of a
vector register class in such a build, can be given any of the 32 (see
below for what that build left there). The workspace's minimum Rust cannot
name the AVX-512 target features, so in a build without them those
registers are written undeclared, as `ic-hash`'s eight-state Keccak does,
in a function of their own that is never inlined (so that a caller compiled
with AVX-512F cannot have the block inlined into it; "AVX-512 writes the
compiler was not told about", 2026-12-06), and with AVX-512F enabled they are
declared. `k0` is not cleared: Rust does not accept it as an
operand, so it cannot be declared, and an AVX-512 build may keep a value in
it. `ic_core::vregs::Wipe` runs `clear` on drop, so it runs on every way out
of the scope it guards.

| Kernel | What it left | Cleared where | How often |
|---|---|---|---|
| X25519 on IFMA (`f51x4`, kernels ending in `vzeroupper`, proved at IronProof 39684a6) | low halves of `xmm0`..`xmm15`: radix-2^51 limbs of the ladder state | `Ifma::x25519_ladder` | once per ladder |
| Ed25519 basepoint multiplication and compression | IFMA limbs; the compression's coordinates | `mul_basepoint_compressed` | once per multiplication |
| X25519 public key through the Ed25519 basepoint table and the map to `u` | IFMA limbs; the inversion's values | `ed25519::x25519_public_key` (the MCDT guard is `mul_basepoint`'s) | once per key |
| RSA IFMA `pow_public` | product limbs | `ifma::pow_public` (`pow_fixed` already cleared) | once |
| ChaCha20 on AVX2 (eight-block kernel and tail) | keystream, key-bearing state rows | `xor_keystream` | once per message |
| ChaCha20-Poly1305's short path | keystream, the one-time Poly1305 key | `short` | once per message |
| ChaCha20-Poly1305 stitched on AVX2 (`eight_blocks_mac`, 2026-12-07) | keystream, key-bearing state rows, the one-time Poly1305 key (the residue test found key bytes in `xmm5` with the clear deleted) | `ChaCha20Poly1305::stitched` | once per message |
| Poly1305 on AVX2 | powers of `r`, accumulator limbs | around `absorb` | once per `update` that reaches it |
| Poly1305 on AVX-512 IFMA (the kernel ends in `vzeroall`; the compiled conversions around it do not) | accumulator limbs (the residue test found two 26-bit limbs in `xmm1` with the clear deleted, default build) | around `poly_ifma::absorb` | once per `update` that reaches it |
| ChaCha20-Poly1305's scattered group on AVX-512 (the group ends in `vzeroall`; the XOR of its keystream is compiled Rust) | nothing found; cleared all the same, as `xor_keystream` is | `ChaCha20Poly1305::scattered` | once per message that is not whole kilobytes |
| Poly1305 `finalize`, as an `x86-64-v4` build compiles it | accumulator limbs | `finalize` | once per message |
| AES-NI `encrypt_blocks`, `ctr32_xor` | round keys, blocks | the dispatcher in `aes.rs` | once per call |
| AES-NI mode kernels: `decrypt_blocks`, `cbc_encrypt`, `cbc_decrypt`, `cbc_mac` (CMAC, CCM, SIV), `ctr_be_xor` and `ctr_le32_xor` (`ctr_xor_with` on 32-bit x86), `xts_blocks`, `ocb_blocks` | round keys, blocks, tweaks, offsets, the checksum | each one's dispatcher in `aes.rs` | once per call |
| 512-bit VAES mode kernels (`modes_x86_asm`, merged 2026-12-03): CTR on both counters, XTS, CBC decryption | round keys, blocks, tweaks; each kernel also ends in `vzeroall` | the AES-NI dispatcher's `Wipe` in `aes.rs` (`cbc_decrypt_blocks`, `xts_blocks`), or one in the VAES arm of `ctr_be_xor` and `ctr_le32_xor`, each covering the AES-NI kernel on the rest too | once per call |
| POLYVAL on `VPCLMULQDQ`, 512-bit (`polyval_groups`) | powers of H, the accumulator; the powers and tables are first computed, lazily, inside the same scope | `polyval::Clmul::update_padded` | once per call |
| POLYVAL on `PCLMULQDQ` (AES-GCM-SIV) | powers of the secret key H, the accumulator | `polyval::Clmul::new` and `update_padded`; `Polyval::finish`, which moves the powers by value (found in the `x86-64-v4` build) | once per key, per call, per message |
| AES key setup on AES-NI (`AESENCLAST` as the S-box, merged 2026-12-03) | the schedule's words | `aes::expand`, see below | once per key |
| AES-GCM's H-power table, built as a tree with `PCLMULQDQ` | powers of the secret H | `gcm::fast_into`, around `HashKey::new_in`, for `H^1..H^8`; `HashKey::fill` for the later powers, which the first message to need them computes (2026-12-07) | once per key, and once per lazy tier |
| Argon2 on AVX2 | block words | `fill_segment` (each thread) and `run` (the final block and hash) | once per segment and per hash |
| ML-KEM, AVX2 and portable | polynomial coefficients | `scheme::mcdt_and_wipe` | once per operation |
| ML-DSA key generation and signing | polynomial coefficients | `keygen`, `keygen_inner`, `sign_mu_core` | once per operation |

`the_vaes_mode_paths_leave_no_vector_residue` (`aes.rs`) runs each of the
512-bit paths above on two groups and nine blocks, so the wide kernel, the
AES-NI kernel after it and the glue run under one clear, in the default
and `x86-64-v4` builds. Its keys and inputs are set up before each probe
and its outputs stay in place: copying a kilobyte afterwards goes through
the C runtime's `memcpy`, whose AVX path ends in `VZEROUPPER`, which would
hide anything left in the upper halves. It also runs partial last blocks
(CTR at 1168 + 5 bytes, XTS at 1168 + 17) and opening for AES-GCM-SIV,
CCM, AES-SIV and OCB3; see below. Breaks, each a test failure in both
builds: CBC decryption without its kernel's `vzeroall` and its `Wipe`;
POLYVAL without its kernel's `vzeroall`, `update_padded`'s `Wipe` and
`finish`'s. Removing either of CTR's two clears, or both, is not caught on
Windows, where nothing secret is left either way: a register dump with
both removed showed only output and a pointer in the low halves of
`xmm0`..`xmm5`, which the AES-NI kernel on the tail had overwritten, and
every upper half zero (the Windows convention reloads `xmm6`..`xmm15`;
what zeroed the upper halves of the rest was not traced). A
single clear removed from CBC or POLYVAL is not caught either; the other
covers it.

The word that test once showed with a partial last block, resolved
2026-12-03 (branch fix-tail-residue): it was not left by the library. With
a plaintext pattern that does not repeat within 256 bytes, the word was the
output's last seven bytes and the output byte 32 before the end
(confirmed by setting that byte to `0x42`, which then appeared). A bare
copy of a pattern buffer, with no cipher run at all, left the same word: it
is the Windows C runtime's `memcpy` tail, which the earlier version of the
test used to copy outputs out, rotating the end of the source into one
register. Whether it shows depends on the copy's alignment, which moves
with the stack from run to run: hence about half the runs. The test now
keeps its outputs in place and runs no copy after the operation.

Run on Linux (WSL, the System V convention, under which `xmm6`..`xmm15`
are not reloaded on return and so show what a function left), the
extended test found three real residues after the last clear, none
visible on Windows, each now cleared with a `Wipe`:

| Operation | What it left (Linux) | Cleared where |
|---|---|---|
| AES-GCM-SIV opening | release: bytes 8..16 of the POLYVAL result S, in `xmm1` (after the nonce XOR in the default build, before it in `x86-64-v4`); debug: the per-message encryption key's last round key. Nothing cleared after the tag's single-block encryption and the check | `seal_detached` and `open_detached`, whole function |
| XTS ciphertext stealing, both ways | bytes of the last two blocks' tweaks (`E(K2, i) * alpha^j`), spread over `xmm1`..`xmm4` by the byte copies after `xts_blocks` | `xts::process`, the stealing block |
| AES-SIV opening | S2V's CMAC state moved by value: 16 bytes in `xmm2` and a word in `xmm3` beside its fill count (5), not identified byte by byte; not the output or the tag | `seal_ads` and `open_ads`, whole function |

Each identified with distinct key, nonce, tweak and plaintext patterns
and a probe that recomputed the candidates. Each clear's removal makes
the test fail on Linux in the release build; in `x86-64-v4` the XTS and
AES-GCM-SIV removals fail and the AES-SIV one does not (nothing is left
there in that build).

CCM and OCB3 opening, also run with a partial last block, left nothing. In
a Linux debug build every residue test, harden-mcdt's ChaCha20 one
included, also sees the constant 8 in the top word of `ymm11` after any
`zeroize`: not data (the same for 16, 17 and 512 bytes, and absent in a
release build), and not traced to an instruction. The tests run in debug
on Windows, where it does not appear.

Public data takes neither. ML-KEM's AVX-512 rejection sampler
(`avx512::rej_uniform`, merged 2026-12-03 with perf-mlkem) reads SHAKE128
output from the public seed `rho`, and none of its instructions is on
Intel's list. It runs inside the ML-KEM operations, which clear on the way
out, and the ML-KEM residue test exercises it on a CPU that selects it, in
the default and `x86-64-v4` builds. Run alone through `residue_after`,
`sample_ntt` left words only in registers 0..4, and none in `zmm16`..`zmm31`
or `k1`..`k7`; whatever is left there was derived from `rho`. The stack scrub's
`rep stosb` writes no vector register.

What IronProof's results say about these registers (IronProof
`docs/RESULTS.md`, read 2026-12-03). Its hygiene obligation is that the
stack pointer and the callee-saved registers come back; caller-saved
registers holding secret-derived values at return are listed "as
information", not as a finding, unless a target sets `wipe_vectors`, in
which case the obligation is that `zmm0`..`zmm15` are zero (to the width
set) at return. So "hygiene proved" alone does not mean a kernel leaves
nothing behind. Kernel by kernel:

- Already shown clean at return, and not given a clear here: the ChaCha20
  AVX-512 group ("`zmm0`..`zmm15` and the 1 088-byte scratch frame hold
  nothing secret at return"), the eight-state Keccak ("`zmm0`..`zmm15` zero
  at return"), the P-256 and P-384 IFMA kernels' wrappers, RSA's
  `pow_fixed` and the AVX2 selects, the Ed25519 `fe64` scans, and the AES-GCM
  assembly kernels, each "wipe N bits checked". `xor_keystream`'s clear also
  runs after the AVX-512 group, where it removes nothing more.
- Shown to leave secrets: the AVX2 eight-block ChaCha20 and the four-way
  Keccak "end in `vzeroupper`, not a wipe ... all sixteen `ymm` registers ...
  hold secret-dependent values at return". The first is cleared here, in
  `xor_keystream`; the second inside ML-KEM and ML-DSA only.
- Hygiene proved with no wipe checked, so nothing said about the vector
  registers: the f51x4 IFMA kernels ("not in X86_WIPED"), AES-NI
  `encrypt_blocks` and `ctr32_xor`, Argon2's AVX2 `compress`, the ML-KEM
  AVX2 kernels, and Poly1305's AVX2 `step` and `finish`. These are the
  kernels whose wrappers now clear, and the tests below found residue after
  each before its clear went in.

Every clear here is in a wrapper outside the probed kernels. The ct-audit
harness was compiled before and after this change for x86-64 (187 probes)
and aarch64 (65), and again after merging the AES-NI modes, the AES key
schedule on `AESENCLAST`, the GHASH power tree and the ML-KEM AVX-512
sampler (206 `ct_` symbols on x86-64, 65 on aarch64, against the merged
branch without these clears): no probe's compiled body changed, so no
IronProof result is made stale by it.

How it is checked: `ic_core::vregs::residue_after` runs a function from one
asm block that zeroes the sixteen `ymm` registers with `vzeroall` (and with
AVX-512F `zmm16`..`zmm31` and `k1`..`k7`), calls the function under the
System V convention (every vector and mask register caller-saved, on Windows
too), and stores the registers as it finds them on return, all 512 bits of
each upper `zmm` and all 64 of each mask with AVX-512BW, with no
compiler-generated code between the return and the stores. `stray_words`
then reports every nonzero 64-bit word that is not eight bytes of the
operation's own output and not an address on the thread's stack (the
compiler moves slice pointers through vector registers too), and every
nonzero mask register except one holding `2^n - 1`: the C runtime's
`memcpy` on an AVX-512 CPU leaves byte masks of a copy's length in `k1` and
`k2`, and the tests copy outputs after the operation's clear (seen by
probing a bare `memcpy` of 16 to 1000 bytes). Tests in `ic-core` (a function
that fills every register, both halves of each `ymm`, all of each upper
`zmm`, every mask, with and without `clear`), `ic-ec` (the ladder, the
basepoint multiplication, the three P-256 and P-384 IFMA multiplications),
`ic-cipher` (keystream, Poly1305, ChaCha20-Poly1305 at 100 and 1000 bytes,
AES `encrypt_blocks` and `ctr32_xor`), `ic-kdf` (Argon2id), `ic-mlkem`
(ML-KEM-768 key generation, encapsulation, decapsulation), `ic-mldsa`
(ML-DSA-65 key generation and signing) and `ic-rsa` (both IFMA
exponentiations) assert there are none.

Mutations, each restored, each failing its test with the words it left
listed: the clear removed from `x25519_ladder` (limbs in `xmm3`..`xmm5`),
`mul_basepoint_compressed`, `xor_keystream`, around `absorb`, `short` (the
ChaCha20 constant and state rows), Poly1305's `finalize` (in the AVX-512
build below), both AES dispatchers (round-key-derived
blocks in `xmm2`..`xmm4`), Argon2's `run`, ML-KEM's key generation,
encapsulation and decapsulation, ML-DSA's signing and the clear around its
key generation's consistency probe, and `pow_public`; `clear` with `vzeroall` replaced by a `nop`;
and `clear` taking the `xorps` path on a CPU with AVX, which leaves the upper
halves. Removing the clear from Argon2's `fill_segment` fails nothing: with
one lane the segment runs on the calling thread, whose registers `run` clears
anyway. It is kept for the threaded fill's worker threads, which no test
reads.

**AVX-512 registers.** The tests above were run in two builds on the
development machine, which has AVX-512F, BW, VL and IFMA: the default
target, where the runtime dispatch selects the IFMA and AVX-512 kernels, and
`RUSTFLAGS="-C target-cpu=x86-64-v4"`, where the compiler also emits EVEX
code for intrinsics and portable code. With the AVX-512 half of `clear`
disabled:

- default build: no operation left anything in `zmm16`..`zmm31` or
  `k1`..`k7`; only `ic-core`'s own test failed, as it should. No asm kernel
  in these crates names those registers except the eight-state Keccak, which
  wipes them.
- `x86-64-v4` build: ChaCha20's keystream and the 1000-byte
  ChaCha20-Poly1305 seal left data, the key bytes among it, in
  `zmm16`..`zmm25` (the compiler gives the AVX2 intrinsics kernel EVEX
  registers), and ML-KEM-768's key generation, encapsulation and
  decapsulation left coefficients in `zmm16`..`zmm25`. Poly1305 left
  accumulator limbs in `ymm2`, `ymm3` after `update`'s clear: the compiler
  vectorised the scalar `finalize`, which now takes a `Wipe` too.

With the full `clear` and that `Wipe`, every operation listed passes in both
builds. Skipping `zmm23` or `k5` in `clear` fails `ic-core`'s test. The
AVX-512 half costs about 1 to 2 ns more per call (5.3 to 5.5 ns against 3.4
to 4.5 ns without it, alternated three times, CPU busy), a `clear` about
5 ns in all.

On Windows `xmm6`..`xmm15` are callee-saved: a function of the Windows
convention that uses them reloads its caller's values before it returns, so
there a kernel's values in those ten never outlive the enclosing Rust
function, and the test can only see `xmm0`..`xmm5` and the upper halves. On
the System V targets all sixteen are visible, and cleared.

Not cleared, and why:

- **AES one block at a time** (`encrypt_block`, `decrypt_block`: the key
  wrap, AES-GCM-SIV's key derivation, the odd blocks the modes take one at a
  time). A clear per block is paid per block; the round keys are in memory in
  the key object anyway, wiped on drop. The modes' multi-block kernels are
  cleared, above.
- **What key setup leaves by moving the key.** AES key setup now computes
  SubWord with `AESENCLAST` on an `xmm` register, and AES-GCM builds the
  powers of H with `PCLMULQDQ`; both take a clear (`aes::expand`,
  `gcm::fast_for`). But the finished key object is returned by value: the
  compiled code copies it (`memcpy`, through vector registers) out of each
  function and into the caller's binding after any clear inside setup has
  run, so round keys and powers of H are left in `xmm2`..`xmm4` at the end
  of `Aes256::new` and `Aes256Gcm::new` whatever setup clears. The residue
  test therefore allows the key object's own bytes for these two, as it
  allows every operation's output, and checks that nothing else remains.
  With that allowance, deleting either clear fails nothing, in the default
  and `x86-64-v4` builds: what setup computes besides the object is already
  overwritten by the time it returns. The two clears are kept, at about 5 ns
  per key, and are not shown by the test to remove anything. That is the
  general limit: compiled Rust copies keys and secrets through vector
  registers outside any kernel, and no clear reaches what it does after
  them.
- **GHASH's intrinsic paths, SHA-NI, the SHA-512 schedule on AVX2, Keccak and
  BLAKE2 outside ML-KEM and ML-DSA** (HMAC, HKDF, KMAC, SHAKE): per-call
  primitives inside longer operations, whose owning operations are where a
  clear would go. Not done in this change.
- **Portable code in a build for an AVX-512 CPU**, beyond the operations
  tested: at `x86-64-v4` the compiler vectorises scalar code it would not
  touch at the default target (Poly1305's `finalize` was one), so code with
  no kernel at all can leave secrets in any of the 32 registers. Only the
  operations above are read in that build.
- **Stack spills**, which `ic_core::stack_scrub` addresses for SHA-3's keyed
  uses and nothing here does.

Nothing here is proved. verified-garbage proves for each of its functions
that it leaves no secret in registers, flags or its stack; this is a set of
clears placed by reading, and tests that read the registers after each.

## Adding a SIMD path: the MCDT guard and the register clear

A new vector path for secret data, or a new kernel behind an existing
operation, takes both in its Rust wrapper, by these steps. Never inside a
kernel IronProof has proved or that a `ct_*` probe calls: a probe's
compiled body must not change for this.

1. **Does it need the MCDT guard?** Build the crate with `--emit=asm` (see
   "Which kernels run listed instructions on secrets" for the flags), at the
   default target and at `-C target-cpu=x86-64-v3` and `x86-64-v4`, and look
   for Intel's listed mnemonics in the new functions: `pmuludq`, `pmuldq`,
   `pmullw`, `pmulhw`, `pmulhuw`, `pmulhrsw`, `pmulld`, `pmaddwd`,
   `pmaddubsw` in any of their `v` forms, `vpmullq`, `vpmadd52luq`,
   `vpmadd52huq`, `vplzcntd`, `vplzcntq`. Any of them on secret operands
   means yes: an IFMA kernel always (`vpmadd52*`), a 32-by-32-bit
   vector multiply (`vpmuludq`, `vpmuldq`) usually, and the compiler's own
   vectorisation of portable code sometimes.
2. **Does it need the clear?** Yes if the kernel leaves key-derived values
   in vector registers at return, which is every kernel that does not end in
   a wipe of its own. IronProof's `docs/RESULTS.md` says, for a probed
   kernel, whether a wipe was checked ("wipe N bits checked") or the
   registers hold secrets at return; a kernel ending in `vzeroupper` keeps
   the low 128 bits of each register.
3. **Where.** In the function that dispatches to the kernel, or the one
   that runs a whole operation, so that the guard and the clear are taken
   once per call rather than once per block:

   ```rust
   // Declared first, so dropped last: the clear runs after the guard's
   // epilogue, on every way out (return, `?`, panic).
   let _wipe = ic_core::vregs::Wipe::new();
   let _mcdt = ic_core::mcdt::Guard::enter();
   // SAFETY: ...
   unsafe { kernel(...) }
   ```

   Both are no-ops where they do not apply (no SSE, no AVX, `MCDT_NO`, not
   x86-64), and cost about 16 ns and 5 ns per call (see "The guard").
   ML-KEM and ML-DSA have `scheme::mcdt_and_wipe()`, which returns the pair
   in that drop order. Both guards are per thread: work spread over threads
   takes them on each thread, as Argon2's `fill_segment` does. Inside an
   operation that already holds them, an inner kernel needs nothing more;
   a nested `Guard::enter` costs 4.5 ns and changes nothing.
4. **Test.** Add the operation to a test, run in the default build and in
   one with `RUSTFLAGS="-C target-cpu=x86-64-v4"` (on an AVX-512 machine,
   with its own `CARGO_TARGET_DIR`), which runs it through
   `ic_core::vregs::residue_after` (an `extern "sysv64"` shim that runs the
   operation on fixed inputs and copies its output to a thread-local array)
   and asserts `ic_core::vregs::stray_words(&regs, &[outputs])` is empty,
   and that `ic_core::mcdt::taken()` rose by the number of guards expected
   (exactly, not `> 0`: see ML-DSA's key generation). Then delete the clear
   and the guard in turn and confirm the test fails, as below.
5. **Record it** in the tables of "Which kernels run listed instructions on
   secrets" and "Vector registers after the remaining kernels".

Two branches in flight when this was written needed it: an eight-lane
IFMA Poly1305 (`vpmadd52*`: guard and clear, beside the AVX2 `absorb`'s in
`Poly1305::update`; done at the merge, see below), and AVX2 NTT and
pointwise products for ML-DSA (`vpmuludq`/`vpmuldq`: they run under
`keygen_inner` and `sign_mu_core`, inside `mcdt_and_wipe`'s scope; the
residue test asserts two guards for key generation and one for signing).

## P-521 on a 58-bit field, 2026-12-03

ECDH's multiplication (`Point::mul_scalar` for P-521, through
`Curve::mul_scalar_fast`) runs on a second form of the field,
`nist::p521_58`: nine limbs of 58 bits, the top one 57, unsaturated. A
product is 81 independent 128-bit limb products summed by column, the
columns past the top folded back doubled (`2^522 = 2` mod p), and one
carry pass; a difference adds `4p` limb by limb and carries once. The
conversion from and to `Fp`'s Montgomery residues is a rotation of the 521
bits by 55 (`2^576 = 2^55` mod p), a permutation of bits. Nothing here
branches on a limb.

The loop is the generic one's: the same digits (`digits5`, which a test
holds equal to `gentable::signed_digits_w` at five bits), the same sixteen
multiples by the same doublings and incomplete additions, five doublings
and one incomplete addition a digit, and the same complete addition at the
end, on `Point`. The multiples are brought to `Z = 1` with one inversion
for all sixteen (the constant-time divsteps, on a public point), so each
digit's addition is mixed, and its two identity cases -- the accumulator at
infinity, and a zero digit, which keeps the accumulator -- are selects
behind one barrier, as in `Point::add_affine_unequal_or_keep`. A base at
infinity has no affine multiples; the entries come out as `(0, 0)`, the
loop computes with them, and a select returns the identity at the end.

Five probes, on both 64-bit targets: `ct_p521_58_mul` and
`ct_p521_58_square` (the field), `ct_p521_58_double` and
`ct_p521_58_add_affine` (a doubling, and one digit's mixed addition with
its selects), and `ct_p521_58_mul_scalar` (the whole multiplication, from
the scalar's 66 bytes). The first four are straight-line.

The first build did not pass. The product and square were written as two
nested loops with an index test (`if i <= k`), which the compiler kept as
loops with branches on the indices; they are now written out column by
column. The multiplication's body copied whole points, 216 bytes each,
through `memcpy`, and its loops kept their counters on the stack (the
128-bit products need rax and rdx): now the doubling, the addition and a
digit's step are out of line and work in place, a coordinate at a time;
the window's two loops over the prefix products call out-of-line bodies;
the digits are recoded without a test for a window straddling two words;
and the loop over the digits walks the slice, since on AArch64 the indexed
loop moved its counter between two registers around the call. The scalar
ring's conversion to bytes (`Fn::to_bytes`, the generic Montgomery
reduction with its own loops) is the caller's, outside the probe.

`ct_p521_58_mul_scalar` has 7 counter loops on both architectures, named
in both ceilings: the scalar's 66 bytes into words (`cmpq $66`), the
recoding's 105 windows (`cmpq $525` on the bit offset), the digits
(`decq %rbx; jne` around the out-of-line step), the window's seven pairs
of multiples (`addq $72, %r13; cmpq $504`) and a nine-word loop in its
conversion for the inversion, the sixteen entries of the table read, and
`Fp`'s product in the complete addition, as `ct_p521_fp_mul_words`. Read
with rustc 1.100.0.

Verification's joint chain (`Curve::mul_double_vartime_fast`) runs on the
same field and is variable time by design, on public values only; it has
no probe.

## The IFMA Poly1305 under the guard and the clear, 2026-12-03

By the recipe above. Step 1: `poly_ifma::lanes` is made of `vpmadd52luq`
and `vpmadd52huq` on powers of `r` and the accumulator, so it takes the
guard. Step 2: the kernel ends in `vzeroall`, but the conversions into and
out of radix `2^44` around it are compiled Rust, so it takes the clear.
Step 3: both are taken in `Poly1305::update_on`, in the branch that calls
`poly_ifma::absorb`, `Wipe` first, so dropped last. The AVX2 branch beside
it has its own pair. At most one of the two runs per call, because what the
IFMA branch leaves is under 128 bytes, the AVX2 minimum. ChaCha20's AVX-512
group ends in `vzeroall` and runs no listed instruction. So the scattered
group's wrapper takes a clear, for the compiled XOR of its keystream, and no
guard; this does not change a guard count.

Step 4: `chacha::tests::the_vector_paths_leave_no_vector_residue` now also
runs the IFMA and AVX2 Poly1305s by name, each `update` alone read before
`finalize`'s clear could hide it, sealing at 2048 bytes and opening at 1000.
It asserts exact guard counts in debug builds:
- one per `update` that reaches a vector kernel: AVX2 at 1000 bytes, IFMA at
  1000 and 2047, and the IFMA path at 200, which the AVX2 kernel takes;
- none at 100 bytes or on the scalar path;
- two for three `update`s of which one is short;
- one per AEAD message from 1000 to 2100 bytes, none at 100.
It passes in the default build and at `-C target-cpu=x86-64-v4`, on a CPU
with IFMA. With the IFMA guard deleted, both builds fail on the count, 0 for
1. With the IFMA clear deleted, the default build fails: "poly1305 ifma,
update left in vector registers", two limbs in `xmm1`. The `x86-64-v4`
build compiles the conversions without leaving anything and still passes.
With the scattered group's clear deleted, both builds pass: the compiled XOR
left nothing the test reads.

Two things the test works around, which `finalize`'s clear covers for a
whole MAC:
- in an `x86-64-v4` build, `Poly1305::new` leaves the key's powers in
  vector registers, so the `Poly1305` is built outside the window;
- the portable code that absorbs a tail under 64 bytes, once vectorised,
  leaves limbs.

Probes: the guard and the clear change no probe's compiled body. The x86-64
harness was compared after normalising crate hashes and local labels, with
every function reachable from each probe. Against perf-chacha's 623d502,
the ChaCha20 and Poly1305 probes are identical: `ct_poly1305_ifma`, both
`ct_chacha20_zmm_*`, the AVX2 keystream and Poly1305 probes, and
`ct_poly1305_short`. Of its other probes, four differ, and each matches
24b0e93: integrate-vg2's own changes. Against 24b0e93, of its 206 probes,
only `ct_chacha20_zmm_group` differs, which is perf-chacha's straight-line
rewrite. `ct_poly1305_ifma` and `ct_chacha20_zmm_groups2` are new. 208
probes, 0 failures.

## AES-NI kernels without stack copies, 2026-12-03

IronProof re-ran `ct_aes256_aesni_ctr8` against 21645b6. It proved the
probe constant time, the registers clean and the memory accesses in
bounds, and found the compiled intrinsics keeping copies of round keys in
the stack frame and leaving them there when the frame was released:
2672274 had added a store of round key 0, `movaps %xmm9, 592(%rsp)`,
never read back, in a 616-byte frame. AES-256 has fifteen round keys, and
eight blocks in flight take eight more registers, more than the sixteen
`xmm` registers there are, so LLVM keeps copies.

### Survey

Every AES-NI kernel was read in two release builds at 03ee310: the probe
harness (`x86_64-unknown-linux-gnu`, AES-256), and the library on its own
(`cargo rustc -p ic-cipher --release -- --emit asm -C codegen-units=1`),
where the kernels are compiled once for every key size.

In the probes, frames of 600 to 856 bytes, with 90 to 120 vector stores
to the stack each. A model of the stack that tracks each eight-byte slot
from the prologue to the return, and counts a slot written with anything
but zero and not overwritten with zero, found these left behind:

| Probe | Frame | Slots left nonzero, before | After |
|---|---|---|---|
| `ct_aes256_aesni_encrypt` | 648 | 6 | 1 |
| `ct_aes256_aesni_decrypt` | 600 | 0 | 1 |
| `ct_aes256_aesni_encrypt8` | 680 | 10 | 1 |
| `ct_aes256_aesni_decrypt8` | 664 | 8 | 1 |
| `ct_aes256_aesni_ctr8` | 616 | 0 | 1 |
| `ct_aes256_aesni_ctr128_8` | 632 | 4 | 1 |
| `ct_aes256_aesni_cbc_decrypt8` | 840 | 30 | 1 |
| `ct_aes256_aesni_cbc_encrypt4` | 776 | 22 | 1 |
| `ct_aes256_aesni_cbc_mac4` | 728 | 16 | 1 |
| `ct_aes256_aesni_xts8_encrypt` | 856 | 32 | 1 |
| `ct_aes256_aesni_xts8_decrypt` | 856 | 32 | 1 |
| `ct_aes256_aesni_ocb8_encrypt` | 840 | 30 | 1 |
| `ct_aes256_aesni_ocb8_decrypt` | 728 | 16 | 1 |

`ct_aes256_aesni_ctr8`'s 0 is this toolchain's: the slot IronProof named
is overwritten by `Keys`' wipe in this build, and its copy of round key 0
was not. The one slot left after the change is the round count, 14,
written beside the keys: public.

In the library, where the round count is a run-time value:

| Function | Frame | What it left on the stack |
|---|---|---|
| `xts_blocks` | 80 and 64 | round key 0, tweaks |
| `ocb_blocks`, encrypting | 248 | round key 0, offsets, plaintext (12 vector stores) |
| `ocb_blocks`, decrypting | 136 | round key 0, offsets |
| `ctr32_xor` | 312 | `xmm12`..`xmm15`, the last round key among them, saved around the call to `zeroize` in the tail; the counters (public); the keystream buffer (zeroized) |
| `ctr_xor_with` | 264 and 200 | as `ctr32_xor` |
| `cbc_decrypt` | 72 | ciphertext only: public |
| `encrypt_blocks`, `decrypt_blocks`, `cbc_encrypt`, `cbc_mac`, the single blocks | none | the rolled round loop read each key from `Keys` |

### The kernels in assembly

`aes/x86_asm.rs` replaces every AES-NI kernel on x86-64 with inline
assembly that reads each round key from the `Keys` it is given,
`aesenc xmm0, xmmword ptr [rk + 16 * r]` or `movdqa xmm8, [rk + 16 * r]`
for a group of eight: memory the caller owns and `Keys` wipes on drop.
Nothing is copied, and no kernel touches the stack (`options(nostack)`).
Eight blocks are in `xmm0`..`xmm7`, the round key of the moment in
`xmm8`, and what the mode carries in `xmm9`..`xmm11`; each block declares
those registers clobbered and zeroes them with `pxor` before it ends.
Every instruction is legacy SSE in the integer domain, SSE2 and AES-NI
only: the kernels must run on CPUs without AVX. AES-192's and AES-256's
extra rounds are assembled in or out with `.if` on the round count, a
const parameter, and the entry points match on `Keys`' round count.

Two things had no registers left. XTS and OCB need each block's tweak or
offset before the rounds and after: each is parked in the block's own
place in the caller's buffer once the block is loaded, and read back
after the rounds, when the output overwrites it. And the counter modes'
short tail goes through a 128-byte buffer on the stack, as before, which
holds keystream and is zeroized.

Each loop is its own `asm!` block, over groups of eight blocks and then
over single blocks, a `dec`/`jnz` back edge on a count computed from the
length; a block is entered only with a count of at least one, by a Rust
`if`. Where the length is a constant, as in the probes, the `if` folds
away and the loop is a counter loop over a count set by an immediate,
which `scripts/check-ct.py` excuses, once per probe, by name. What a mode
carries from the groups to the single blocks goes through the caller's
memory, where it ends anyway. OCB's `L_i` is indexed by the trailing zeros
of the block number, public, as before; a block number that would wrap
is now refused.

32-bit x86 keeps the intrinsics: it has eight `xmm` registers, and the
kernels there are unchanged.

### Two changes the probes needed

`Keys`' drop wrote each array with one volatile store. While the keys
lived in registers that was straight-line stores; once the kernels read
them from memory, it became a zeroed copy on the stack and a call to
`memcpy`, which the audit refuses. It is now one volatile store per round
key, written out, thirty stores.

The probes dropped the `Schedule` they built the `Keys` from before
calling the kernel. Its wipe ends in a compiler fence, after which the
compiler read the round count back from `Keys` and kept all three round
counts' code and the branches between them. The probes' loader now
returns the schedule with the keys, so it is dropped after the kernel.
`ct_gcm_short_seal` and `ct_gcm_short_open` use the same loader and
change with it; their slots left nonzero went from 23 and 25 to 3 and 7,
from AES-GCM's own intrinsics, below.

### Checks

- Every AES-NI kernel in the library build after the change: no vector
  store to the stack. The counter modes keep a frame of 152 to 168 bytes,
  the zeroized tail buffer.
- `scripts/check-ct.py`: 226 x86-64 probes, 0 failures; each of the
  eleven looping AES-NI probes excuses one counter loop.
- Differential tests against the portable cipher, at every key size:
  ECB, CBC encryption, MAC and decryption, XTS and OCB both ways from 0 to
  19 blocks (OCB from block numbers 0, 5, 62 and 2^40 - 3); the counter
  modes at every length from 0 to 305 bytes and at 519 and 640, from
  counters 3, 8, 11 and 2^30 blocks before a wrap, with the counter left
  behind checked. Release builds on Windows, Linux, `x86-64-v4` and
  `ic_no_avx512 ic_no_vaes`; 32-bit x86 (`i686-pc-windows-msvc`, intrinsics).
- Under QEMU, on Westmere (AES-NI, no AVX) and Nehalem (no AES-NI): every
  `ic-cipher` test passes, so the kernels use nothing past SSE2 and AES-NI,
  and the dispatch does not reach them without AES-NI.
- The vector residue tests pass on Windows and in Linux release,
  `x86-64-v4` and `ic_no_avx512 ic_no_vaes` builds.
- Breaks, each run against the finished kernels and each a test failure
  (`aes::x86`'s two differential tests, the mode tests, the FIPS 197 and
  SP 800-38A vectors and the self-tests): AES-256's rounds 13 and 14
  assembled out of the eight-block rounds (9 tests fail); the single
  block's round 9 reading round key 8 (17); the 128-bit counter's carry
  dropped (2); the 32-bit counter not byte-swapped (1); bytes 4 to 8 of
  the little-endian counter's block dropped (3); XTS's doubling on the
  wrong dwords (2); OCB's checksum taken on the wrong side (2); CBC
  decryption's chain not carried between groups (2), or between single
  blocks (2); the single blocks started at the first group (3); XTS's
  tweak not carried from the groups to the single blocks (2); OCB's single
  blocks started from the block number the groups started at (1); CBC
  encryption's store assembled out (4); the counter tail restarting at
  the first block (6); `Keys`' wipe missing round key 14 (1,
  `dropping_the_keys_wipes_them`). A first form of the OCB break, the
  block number declared an input of the groups' block though the
  assembly writes it, passed: the compiler reused the register, which
  held the advanced count anyway. It was undefined behaviour, not a
  test, and was replaced.

### What still spills

AES-GCM's AES-NI path (`gcm_x86`) is intrinsics, not touched here, and
still stores to the stack during its rounds: `finish` (40 vector stores),
`compute_powers` (a 1048-byte frame, 81 stores) and `run_narrow` (22). So
does the key expansion, `aes::x86::expand` (44). Both run under a vector
register clear, which does not reach the stack.

### Speed

`vg-modes` and `graviola-gcm`, built with `--cfg ic_no_avx512 --cfg
ic_no_vaes` so that every mode runs on these kernels and AES-GCM on
AES-NI, 03ee310 against this change, the two binaries alternated over
five rounds. The machine was shared: other work held the 24 logical
processors at 57 to 100% throughout, and the spreads are wide (CBC
decryption at 1 MiB, before: 6803 to 14000 MiB/s). Every row's ranges
overlap but one, AES-128-XTS encryption at 1 MiB, 7241 [6659..8474]
before and 8809 [8583..9082] after. The rest is parity within the noise.
The medians lean the new way for CTR (AES-128 at 16 KiB, 9252 to 11512;
AES-256 at 1 KiB, 6467 to 7969), OCB3 (AES-128 seal at 16 KiB, 9258 to
11608), AES-256 CBC encryption and CMAC, and the old way for AES-256-XTS
encryption at 1 MiB (7500 to 5509, ranges 3178..8398 and 4191..8883) and
AES-128-CBC decryption at 1 KiB (10905 to 7682, 6088..12799 and
6239..14406); none of these clears its spread. AES-GCM on AES-NI, whose
bulk runs in `gcm_x86` and not in these kernels, measured 6761 and 6727 MiB/s at 4 MiB, 5196
and 5167 at 1 KiB, 1350 and 1314 at 64 bytes: parity.

## RSA from 4097 to 8192 bits, 2026-12-03

`ic_rsa` now takes moduli to 8192 bits. Up to 4096 bits nothing changed in
compiled code: the arithmetic is written once over a capacity of `L` words
(`FixedUint<L>`, `FixedModulus<L>` in `ic-rsa/src/uint.rs`), the 64-word
instantiation is the one every existing RSA probe reads, and those probes
compile to the same instructions as before. A modulus of 4097 to 8192 bits
is held at 128 words. Its primes, 2048 to 4096 bits, are of the 64-word
class, so an 8192-bit signature's two half exponentiations run the kernels
already read here; only the operations modulo `n` itself -- the public
operation, the check after the CRT, the private operation of a key without
its primes -- run at 128 words. There, the products go to the
width-generic MULX/ADX code (`mont_mul_8n`, `mont_sqr_8n`, `redc_8n`,
which take the width at run time and are the same compiled functions the
3072 and 4096-bit moduli use) or, without ADX, to CIOS; and the table read
has no vector form, since the SSE2 and AVX2 reads take entries 512 bytes
apart. Two probes read what is new:

- `ct_rsa_select_8192` (`ic-rsa/src/uint.rs`, `Capacity<128>::select_fast`
  through `select`, via `ic_rsa::ct_probes::select_8192`): entry `digit` of
  sixteen 128-word entries, read word by word, each output word the OR of
  that word of all sixteen entries under their masks. It is written that way
  round, rather than as the 64-word class's portable loop (clear the
  output, then OR each masked entry in), because cleared first the 1 KiB
  output becomes a `memset` to the caller's buffer, which the constant-memset
  rule does not take (its destination must be on the stack). One finding,
  excused as a counter loop: `addq $2, %rax; cmpq $128, %rax; jne`, two words
  a pass over all 128. The masks come from `select_masks`, as at 64 words,
  through `black_box`, and are `cmp`/`sete`/`neg` on the digit with no
  branch.
- `ct_rsa_cios_8192` (`cios` at 128 words, via
  `ic_rsa::ct_probes::cios_8192`): the same shape as `ct_rsa_cios_2048` with
  one loop more, since at 32 words LLVM writes the final masked select out
  and at 128 it keeps it a loop, four words a pass. Five counter loops (the
  outer loop's exit on `cmpq $128, %rbp`, the multiply pass on
  `cmpq $129, %rsi`, the reduction pass's exit on `cmpq $128, %r8`, the
  subtraction on `cmpq $128, %rcx`, the select on `cmpq $128, %rax`), two
  unconditional jumps (into the outer loop, and the reduction pass's back
  edge), and `memset` of 1040 bytes at `(%rsp)`, the 130-word accumulator.

Both are in `X86_ONLY` beside their 2048-bit counterparts, with ceilings in
`X86_EXCUSE_CEILINGS`:

| Probe | counter loop | unconditional jump | constant memset |
| --- | --- | --- | --- |
| `ct_rsa_select_8192` | 1 | 0 | 0 |
| `ct_rsa_cios_8192` | 5 | 2 | 1 |

The windowed exponentiation at 128 words uses a four-bit window: sixteen
entries of 1 KiB, the 16 KiB the 64-word class's five-bit table takes, so
the deepest stack of a private operation does not grow. The window's
sequence of squarings and multiplications depends only on the exponent's
bit length, which for a key without its primes is the modulus's, as at 64
words.

`R^2 mod n` for a 128-word modulus is found by long division
(`r2_by_division`), once per operation, since such a key keeps only `n`. It
branches on the quotient estimates, and so on `n`; `n` is public, and no
secret reaches it.

Mutation: `if masks[0] & 1 != 0 { black_box(table[0][0]) }` at the top of
`Capacity<128>::select_fast`, a branch on the secret digit's mask, fails
`ct_rsa_select_8192: je .LBB219_2`; restored.

### Probes whose code changed

None. Each existing `ct_rsa_*` probe was compared on x86-64 against the
baseline (integrate-vg2 054f2c2), with every function reachable from it by
call, after renumbering local labels and replacing callee names by visit
order: all 24 are identical. A probe that differs in one callee instruction
is reported, which was confirmed by changing one. 228 probes on x86-64, 0
failures.

## X448 and Ed448 verification on MULX/ADX, 2026-12-03

Where the CPU has BMI2 and ADX (`ic_core::cpu::has_bmi2_adx`, a property
of the CPU, never of data), two loops run on seven saturated 64-bit words
instead of the portable unsaturated field, each group operation one
straight-line `asm!` block over a workspace. `scripts/gen_adx_521_448.py`
writes the blocks (`ic-ec/src/x448/adx/kernels.rs`,
`ic-ec/src/ed448/adx/kernels.rs`) and a proof map per block
(`scripts/adx_521_448_proof_map/`). It simulates every instruction, carry
and overflow flags included, refusing a read of an undefined flag or
register and any access outside the workspace, against the formulas on
integers modulo p, on extreme and random inputs, before it writes
anything. Products are row by row on two carry chains (`adcx` for the low
halves, `adox` for the high); no block branches, indexes by data, touches
the stack or a vector register.

- **X448** (`x448::ladder`): RFC 7748's 448 steps, each one block
  (`x448_ladder_step`), the conditional swap a mask made behind a barrier
  from the scalar bit. The loop is the portable ladder's; the inversion
  and encoding after it are the portable field's. The workspace and the
  two coordinates taken from it are cleared before return.
- **Ed448 verification** (`double_mul_vartime`): the doubling and the
  complete addition as blocks. Variable time by design, on public values.

The portable paths stay, under new names (`ladder_portable`,
`double_mul_vartime_portable`), for CPUs without the instructions and for
the existing probes: `ct_x448_ladder` now calls `ladder_portable`, whose
body is unchanged.

Six new x86-64 probes: `ct_x448_adx_step`, `ct_x448_adx_ladder`,
`ct_p448_adx_mul`, `ct_p448_adx_sqr`, `ct_ed448_adx_double`,
`ct_ed448_adx_add`. All but the ladder are straight-line.
`ct_x448_adx_ladder` has 5 counter loops (the 448 steps around the
out-of-line step, the clearing of the workspace, the inversion's three
chains) and one constant memset (the workspace zeroed at a constant offset
from rsp). Read with rustc 1.100.0.

What is left on the stack: the blocks write none. The out-of-line step
saves the callee-saved registers the block clobbers, and the ladder can
hold the previous scalar bit in one of them across the call, as the
portable ladder's out-of-line step does.

### P-521, 2026-12-03

The same generator writes P-521's Jacobian doubling and mixed addition
(`ic-ec/src/nist/p521_58/adx/kernels.rs`), nine saturated words below
2^521 + 2^18 between operations, and `nist::p521_58::adx` runs ECDH's
multiplication (`mul_scalar_bytes`) and verification's joint chain
(`mul_double_vartime`, variable time by design) on them. The digits, the
window, the table read (`select`) and the identity and zero-digit selects
are `p521_58`'s, the selects done on the workspace's words behind one
barrier as `Jac::add_affine_or_keep` does; the workspace is cleared before
return. The portable multiplication is `mul_scalar_bytes_portable`, which
`ct_p521_58_mul_scalar` now calls, its body unchanged.

Five new x86-64 probes: `ct_p521_adx_double`, `ct_p521_adx_add_affine`,
`ct_p521_adx_mul`, `ct_p521_adx_sqr` (straight-line; the last two push and
pop `rbx` and `rbp`, and only tests and probes run them) and
`ct_p521_adx_mul_scalar`, with `ct_p521_58_mul_scalar`'s 7 counter loops,
the clearing of the workspace, and one constant memset. The first build
had the workspace's memset in the basic block of the call to `window`,
which the rule does not excuse; the workspace is now zeroed before the
window is built. The out-of-line step can hold the digit in a callee-saved
register across the doublings, which the doubling saves, as the portable
step does. Read with rustc 1.100.0.

## The phones, 2026-12-03

Four more targets gate: `aarch64-linux-android`, `x86_64-linux-android`,
`aarch64-apple-ios` and `aarch64-apple-ios-sim` (docs/PLATFORMS.md). Each is
compiled and read on its own. None is taken to match the linux-gnu target of
its architecture, because their code differs:

- **iOS.** Both iOS targets start from Apple cores. AES, SHA-2 and NEON are
  in the baseline, and the simulator's baseline adds LSE, RDM, FP16 and
  more. x18 is reserved. In the harness the AES and SHA-256 kernels are
  inlined into their probes, where Android tail-calls them: the iOS
  `ct_aes256_armv8_encrypt` is 221 instructions with fourteen `aese`, and
  Android's is one `b`.
- **x86-64 Android.** The baseline has SSE3, SSSE3, SSE4.1, SSE4.2 and
  POPCNT, where `x86_64-unknown-linux-gnu`'s stops at SSE2.

### Mach-O

The iOS targets emit Mach-O assembly. `macho_to_elf` in `check-ct.py`
changes only its spelling into the ELF shape the checker reads:

- symbols lose the underscore Mach-O prefixes (`_ct_reduce_q`,
  `__RNv...`);
- the labels the file defines with an `L` or `l` prefix become `.L`;
- `;` comments become `//`;
- linker-optimisation-hint labels (`Lloh0:`) are dropped;
- each function, a label followed by `.cfi_startproc`, gets the `.type` and
  `.size` Mach-O lacks.

The instructions are untouched. A probe without CFI ends up with no body
and fails. Two labels that collide once their prefix is renamed are refused.

LLVM prints Apple's NEON syntax (`add.2d v0, v1, v0`) on these targets,
which `A64_KNOWN` would not recognise. So `build_probe` passes
`-C llvm-args=-aarch64-neon-syntax=generic`, which changes the printing
only. The compiler's own text stays in `probes/<target>.s`, and what is
inspected is in `probes/<target>.elf.s`.

`scripts/test-check-ct.py` has seven tests of this, in `MachOTests`:

- a clean file passes;
- six forbidden shapes are each found in every probe;
- a `bl` into a Rust function is followed and its branch reported;
- a function without CFI is refused;
- a `;` comment is a comment;
- the SHA-256 loop is excused once, with a hint label between the compare
  and the branch, and a second copy goes over the ceiling;
- the generic-syntax flag goes to Apple builds and only those.

Three mutations of the normaliser each failed a test:

- not stripping the underscore from a call;
- not stripping the underscore from defined names;
- keeping the hint labels.

Renaming local labels is cosmetic to the control-flow graph, which takes any
`name:` as a label, and no test fails without it.

### Results, rustc 1.100.0

| Target | Probes | Failures |
| --- | --- | --- |
| `aarch64-linux-android` | 68 | 0 |
| `aarch64-apple-ios` | 68 | 0 |
| `aarch64-apple-ios-sim` | 68 | 0 |
| `x86_64-linux-android` | 247, 53 checked for cleared vector registers | 0 |

These are the counts after mobile-targets was merged into the 0.6.0
integration branch. Read on that branch alone, x86-64 Android had 226
probes, as x86-64 linux-gnu did there; the aarch64 counts were the same.

No ceiling was raised. The excused branches are identical, probe by probe
and rule by rule, to those of the linux-gnu target of the same
architecture. On the three aarch64 targets that is exactly
`AARCH64_EXCUSE_CEILINGS`, Ed448's, X448's and P-521's loops included. On
x86-64 Android it is the same set as `x86_64-unknown-linux-gnu`'s, all
within `X86_EXCUSE_CEILINGS`. All nine targets passed together in one run
of `scripts/check-ct.py`.

The three ARMv8 backend loops were read in `aarch64-apple-ios.elf.s`, since
that code is compiled differently. They have the shapes recorded for
linux-gnu under "The ARMv8 backends":

- `ct_ghash_pmull_absorb8`: `mov w11, #384`, then `subs x11, x11, #128;
  b.ne`.
- `ct_sha256_armv8_compress`: `mov x8, #0`, then `add x8, x8, #64; cmp x8,
  #256; b.ne`.
- `ct_sha512_armv8_compress`: `mov w8, #256` and `subs x8, x8, #128; b.ne`
  around the block, and inside it `mov w11, #4` and `subs x11, x11, #1;
  b.ne`.

### Not covered

- **Timing on a phone.** As everywhere, the gate reads compiled code and
  says nothing about how long an instruction takes on a given core.
  `PSTATE.DIT` is set around the ARMv8 backends where the core has
  FEAT_DIT: detected at run time on Android through `getauxval`, and on iOS
  through `sysctl hw.optional.arm.FEAT_DIT`, both by `std`'s detection. A
  `no_std` iOS build has no DIT, because the iOS baseline (apple-a7) does
  not include it.
- **The `armv7-linux-androideabi` and `i686-linux-android` ABIs.** Not
  targets here.

## Register-only value barrier, 2026-12-05

Hardening, not constant time. IronProof's `wipe_stack` check, which asks
whether a function leaves secret-derived values in dead stack, found at
054f2c2 that ML-DSA's `reduce_q`, `power2round` and `decompose` (both
`gamma2`) left four bytes in the x86-64 red zone, `[rsp-4, rsp-1]`:
`reduce_q(0)` left `ff ff ff ff`, `reduce_q(8380417)` left `00 00 00 00`.
The cause was `sign_mask` in `ic-mldsa/src/rounding.rs`,
`black_box(black_box(value) >> 31)`. LLVM lowers `core::hint::black_box` by
storing its argument to a stack slot and handing the slot's address to an
empty assembly block that may touch all memory, so every barrier was a store
of the operand or of the mask to `-4(%rsp)`, and the last one stayed there.
With `std`, signing and key generation scrub 64 KiB afterwards; without
`std`, and on any path that calls these functions outside those operations,
nothing overwrote it.

`ic_core::ct::value_barrier` (`ic-core/src/ct/barrier.rs`) is the same
barrier without the store: `asm!("/* {0} */", inout(reg) x, options(nomem,
nostack, preserves_flags))` on a pointer-sized word, for `u8`, `u16`, `u32`,
`u64`, `i32` and `i64`. The block executes nothing; the optimiser still has
to treat its output as an unknown value, so value-range and known-bits
reasoning stop there. It is not `pure`, so it is neither merged with another
barrier on the same value nor hoisted, which `black_box` is not either.
`u8` to `u32` are widened to the word and narrowed back; on the 32-bit
targets a `u64` is two words, two blocks. Register form on x86-64, x86,
AArch64, 32-bit Arm (Thumb included) and RISC-V 32 and 64; `black_box`
everywhere else (WebAssembly among them, where it is a store to the shadow
stack in linear memory) and under Miri and Kani.

What it does not do: stop the register allocator from spilling the value, or
anything derived from it, under register pressure elsewhere in the function;
hide anything computed before it; or replace `black_box(&mut buffer)`, which
forces a buffer to memory on purpose.

`sign_mask` now uses it for both barriers. Nothing else in the library was
changed here: `Choice::mask`, `Choice::unwrap_u8` and the other crates' uses of
`black_box` were inventoried, not switched. `Choice` and AES-KWP's padding
mask moved later; see "`Choice` in registers".

### Compiled code

`ct_reduce_q` on `x86_64-unknown-linux-gnu`, from `check-ct.py`'s assembly
(rustc 1.100.0), the first barrier pair. Before:

```text
movl    %ecx, -4(%rsp)
leaq    -4(%rsp), %rax
#APP
#NO_APP
movl    -4(%rsp), %eax
sarl    $31, %eax
movl    %eax, -4(%rsp)
leaq    -4(%rsp), %rax
#APP
#NO_APP
movl    $8380417, %edx
andl    -4(%rsp), %edx
```

After:

```text
movq    %rcx, %rdx
#APP
# rdx
#NO_APP
sarl    $31, %edx
#APP
# rdx
#NO_APP
andl    $8380417, %edx
```

Across the four probes, before: 12, 12, 18 and 24 `-4(%rsp)` operands
for 4, 4, 6 and 8 barriers (a store, an address and a reload each); after,
the same number of blocks and no stack operand at all. On `aarch64-unknown-linux-gnu` the
four functions had a 16-byte frame (`sub sp, sp, #16`, `str w9, [sp, #12]`
before each barrier, reloaded after); after, no frame and no `sp`
reference. The x86-64 assembly as a whole has 66 fewer `rsp`-relative
operands. On `thumbv6m-none-eabi`, `riscv32imac-unknown-none-elf` and
`thumbv7em-none-eabihf` the barriers are register comments with no stack
access.

A scratch crate calling the barrier at every width, built for
`x86_64-unknown-linux-gnu`, `x86_64-unknown-none`, `i686-unknown-linux-musl`,
`aarch64-unknown-linux-gnu`, `armv7-unknown-linux-musleabihf`,
`thumbv7em-none-eabihf`, `thumbv6m-none-eabi`, `riscv32imac-unknown-none-elf`,
`riscv64gc-unknown-linux-gnu` and `wasm32-unknown-unknown`: every register
target assembles, and none touches the stack for the barrier (the stack
references in the i686 and Thumb-1 output are the argument loads and the
frame-pointer push). On i686 and Thumb-2 a `u64` stays in its register
pair, one block per half. On `wasm32` the fallback stores to the shadow
stack, as documented.

### Checks

- `check-ct.py` on all nine targets passes, with no change to any probe,
  rule or ceiling.
- Mutation: the input barrier removed from `sign_mask`
  (`value_barrier(value >> 31)`) reproduces the Cortex-M0 branch of
  "The first regression found": `ct_decompose_32` and `ct_decompose_88`
  each gain a `ble` on `thumbv6m-none-eabi`. Restored, it passes. The
  register barrier hides the range as the memory one did.
- `ic-core`: `every_width_passes_through_unchanged` (every `u8`, edge values
  of the rest), `a_sign_mask_through_it_is_all_or_nothing`, and
  `the_other_forms_pass_through_unchanged` (the 32-bit targets' two-word
  `u64` and the `black_box` fallback, which the host would not otherwise
  run). Mutations, each restored: the block's output XORed with 1 fails all
  three; the two-word `u64` with its halves swapped fails the third; the
  narrowing through `u8` fails the first two. The first also fails ML-DSA's
  signing tests (`sign87::tests::sign_and_verify_agree` among them).
- ML-DSA's ACVP cases (`ironcrypto/tests/vectors.rs`, `ml_dsa_*`, all three
  parameter sets) and `ic-ffi`'s ML-DSA-87 vectors pass.

### Speed

`bench/` (`ic-bench stack mldsa`), two release builds of the same tree
with and without this change, run alternately four times each within a few
minutes on the Zen 5 machine; mean of a batch, best of five batches, in
microseconds, ranges over the four runs:

| Operation | Before | After | Read |
| --- | --- | --- | --- |
| ML-DSA-65 sign | 63.6 to 65.6 | 60.7 to 69.7 | parity |
| ML-DSA-65 verify | 29.3 to 29.7 | 26.4 to 27.5 | faster, outside the spread |
| ML-DSA-65 keygen | 160.8 to 179.6 | 153.2 to 180.7 | parity |

On this machine signing's rounding runs in the AVX2 blocks of
`avx2_round.rs`, so `sign_mask` is barely on its path; verification's
`UseHint` and key generation's `Power2Round` are scalar and do run it. The
verification gain, about 2.5 microseconds of 29, is the store and reload
each barrier no longer makes: `Decompose` at ML-DSA-65's `gamma2` runs six
barriers, so twelve memory operations, a coefficient, over the 1536
coefficients of `w`. Peak stack is unchanged (17 KiB verify, 67 KiB
sign, 74 KiB keygen, as measured by the same tool).

## `Choice` in registers, 2026-12-05

Hardening, not constant time, as above. `Choice::unwrap_u8` and
`Choice::mask` were the library's widest `black_box` users: every way out of
a `Choice` goes through one of them. `select_u32`, `select_u64`, `bool::from`
(so `ct::verify`, every MAC and AEAD tag check) and each crate's own
`(choice.unwrap_u8() as uN).wrapping_neg()` go through `unwrap_u8`;
`select_u8`, `cmov` and `cswap` go through `mask`. `eq`, `is_zero` and
`lt_be` have no barrier of their own and return a `Choice`. So each spill
was one secret bit, the `Choice`, and from `mask` also its `0x00`/`0xFF`
mask: Ed25519, Ed448 and X448's table selects, the P-256 field `cmov`, RSA
OAEP's padding verdict, ML-KEM's and FrodoKEM's implicit-rejection choice,
and every tag comparison. Each now uses `value_barrier`, and `mask` keeps
both of its barriers ("Core mask regression"). AES-KWP's unwrap
(`ic-cipher/src/keywrap.rs`) masks each byte of the last semiblock in or out
of the padding check with `black_box(is_pad.wrapping_neg())`, from the
decrypted, not yet authenticated length; it is `value_barrier` too, an
output barrier only, as before.

Left as they are: `codec.rs`'s `hex_decode` and `base64_decode` validity
masks. Each is one slot overwritten on every iteration, and the last value
written is the verdict the function returns, so the slot holds nothing the
caller is not told.

### Compiled code

From `check-ct.py`'s assembly, rustc 1.100.0, before and after on the same
tree. `ct_select_u8` on `x86_64-unknown-linux-gnu`, before:

```text
testb   %dil, %dil
setne   -1(%rsp)
leaq    -1(%rsp), %rcx
#APP
#NO_APP
xorl    %ecx, %ecx
subb    -1(%rsp), %cl
movb    %cl, -2(%rsp)
leaq    -2(%rsp), %rcx
#APP
#NO_APP
xorl    %edx, %esi
andb    -2(%rsp), %sil
```

After:

```text
xorl    %eax, %eax
testb   %dil, %dil
setne   %al
#APP
# rax
#NO_APP
negl    %eax
movzbl  %al, %eax
#APP
# rax
#NO_APP
xorl    %edx, %esi
andb    %sil, %al
```

On `aarch64-unknown-linux-gnu` the 16-byte frame (`strb w8, [sp, #12]` and
`[sp, #8]`, each reloaded) is gone: `cset w8, ne`, a block on `x8`, `neg`,
`and x8, x8, #0xff`, a block on `x8`. Stack operands in the core probes
(`ct_select_u8/u32/u64`, `ct_cmov_4`, `ct_cswap_4`, `ct_eq_4`,
`ct_zero_4`, `ct_lt_be_4`), before and after: 33 to 0 on both x86-64
targets, 22 to 0 on all four AArch64 targets. `ct_frodo_verify_select`
goes from 9 to 3 on x86-64 and from 6 to 2 on AArch64; what is left is
FrodoKEM's own `black_box` in `kem::verify`, not this change's. On
`thumbv6m-none-eabi` `ct_select_u8` loses its frame (`sub sp, #8` and two
`strb` through `r3`), and `ct_frodo_verify_select`'s frame drops from 52 to
36 bytes; Cortex-M0 still spills the mask once there under register
pressure, as it did before. Elsewhere the probes that reach a `Choice` lose
stack operands and gain no branch: the Ed448 table select (624 to 616 on
x86-64), the X448 ladder (82 to 75), P-521's two scalar multiplications
(9 each), the P-256 field `cmov`, `eq` and `is_odd`. No probe gained a
conditional branch on any target, and the excused-by-rule counts are the
same line for line. The x86-64 probe file as a whole has 310 fewer
`rsp`-relative operands.

`Aes256Kwp::unwrap`, from `cargo rustc --release -p ic-cipher -- --emit asm`:
on x86-64 the eight padding barriers were each `movb %rN, 72(%rsp)`, an
address and an `andb 72(%rsp)`, and the verdict's `bool::from` one more;
after, 27 references to `72(%rsp)` become 7, all of them the semiblock `A`
being staged, and each barrier is a block on a register. On AArch64 the
function has 14 stores to `sp` before and 5 after. Conditional branches
(28 on x86-64, 22 on AArch64), `cmov` and `csel` counts are unchanged.

### Checks

- `check-ct.py` on all nine targets passes, with no change to any probe,
  rule or ceiling.
- Mutation: `mask` without its input barrier
  (`value_barrier(self.0.wrapping_neg())`) reproduces "Core mask
  regression" exactly: `ct_select_u8`, `ct_cmov_4` and `ct_cswap_4` each
  gain a `beq` on `thumbv6m-none-eabi`. Restored, it passes. The register
  barrier hides the range before the negation as the memory one did.
- `choice_masks_preserve_nonzero_semantics_for_every_byte` now also checks
  `unwrap_u8`, `bool::from`, `select_u32` and `select_u64` for every input
  byte. Mutations, each restored: `unwrap_u8` returning `self.0 & 0` fails it
  and four other `ct` tests; `mask` negating `self.0 ^ 1` fails it and three
  others.
- AES-KWP: the padding mask forced to zero
  (`value_barrier(is_pad.wrapping_neg() & 0)`) fails
  `kwp_rejects_every_implausible_length_and_dirty_padding`; restored, every
  key-wrap test passes.

### Speed

A scratch binary over the public entry points (release, fat LTO), the two
builds run alternately four times on the Zen 5 machine while it was also
compiling other work; best of seven to nine batches, microseconds, ranges
over the four runs:

| Operation | Before | After |
| --- | --- | --- |
| ML-KEM-768 decapsulate | 6.44 to 6.86 | 6.55 to 6.76 |
| ML-KEM-768 decapsulate, rejected | 6.42 to 8.20 | 6.66 to 8.45 |
| X25519 agree | 12.37 to 13.10 | 12.15 to 13.81 |
| Ed25519 sign, held key | 4.46 to 5.78 | 4.44 to 4.66 |
| Ed25519 sign, from seed | 8.40 to 9.47 | 8.22 to 9.99 |
| X448 agree | 111.5 to 123.0 | 105.5 to 181.8 |
| Ed448 sign | 111.0 to 136.1 | 103.8 to 181.9 |
| AES-256-GCM open, 64 bytes | 0.046 to 0.056 | 0.045 to 0.051 |
| RSA-2048 OAEP decrypt | 328 to 440 | 334 to 601 |

Parity: every pair of ranges overlaps, and a second round, run in the
other order, overlapped as well. The machine was loaded, so these say no
large change, not that there is no small one. What changed per call is a
store and a reload per barrier, a few cycles against operations of
microseconds.

## NIST curves and Ed448: register barriers, 2026-12-05

Hardening, not constant time; the follow-on to "Register-only value
barrier" for `ic-ec`'s NIST curves and Ed448's field encoding. Every
`black_box` there on a secret-derived value stored the value to the stack
for the barrier, and `ic-ec` scrubs nothing, so the last one of each stayed
after the operation returned. The sites, from the inventory taken for this
change, and what each now uses:

| Site | What the value is | Now |
| --- | --- | --- |
| `arith::select_ct` | the carry or borrow of every Montgomery addition, subtraction, reduction | `value_barrier` |
| `mont_field!` `sub_raw` | P-256's scalar ring and P-384's rings: the borrow | `value_barrier` |
| `mont_field!` `Field::cmov`, the mask | the sign of a secret digit, a zero digit, an input at infinity | `value_barrier` |
| `mont_field!` `Field::cmov`, each word of `b` | the negated `y` of the secret-selected table entry, or the accumulator | `value_barrier`, and one on each word written (below) |
| `p256_field::sub` | the borrow | `value_barrier` |
| `p384_x86::mul_scalar` `top_zero` | whether the scalar's top digit is zero | `value_barrier` |
| `p521_58::select` `neg`, `mul_scalar_bytes*` `zero` (both fields) | the last digit's sign, whether the lowest digit is zero | `value_barrier` |
| `safegcd` `hdstep`, `divstep` (not x86-64), `normalize` (all) | the divsteps' decisions and the signs of the inverse of a secret, ECDSA's nonce among them | `value_barrier` (`i64`) |
| `ed448::Fe::to_bytes` | the final subtraction's borrow | `value_barrier` |
| `Point::add_unequal`, `Point::add_affine_unequal_or_keep`, `p256_x86::ladder_add`, `table_add`, `p384_x86::ladder_add`, `p521_58` `add_affine_or_keep` (both fields) | a pair: the accumulator at infinity, a zero digit | `arith::barrier2`, one `value_barrier` each |

`barrier2` is local to `ic-ec` (`nist/arith.rs`). Each of the pair's masks
only selects between two values with an AND; neither is an index or a count,
and nothing relates the two, so a barrier on each removes everything the
barrier on the array did, which was each mask's range.

Two changes were needed beyond the swap, both found in the compiled code:

- **`Field::cmov`** put each word of `b` behind `black_box` so the select
  stayed a word at a time: a vectorised one paired two registers' halves with
  `shufps` (79dddb7). Behind register barriers alone, LLVM paired them again,
  loading `a` in SSE2 registers and building `b`'s pairs with `punpcklqdq`.
  What had kept the words apart was the memory clobber: no store to `a` could
  be combined across it. A barrier on each word written restores that: every
  store is of a value LLVM cannot see, and the compiled select is a scalar
  `xor`/`and`/`xor` and a store per word. Out of line, `Point::cmov` then
  left P-521's complete addition copying its result through `memcpy`, which
  `check-ct.py` rejects (`ct_p521_58_mul_scalar`, `ct_p521_adx_mul_scalar`);
  it is now `#[inline(always)]`, as the optimiser had inlined it everywhere
  before.
- **P-256's identity tests in `p256_x86::ladder_add` and `table_add`**: with
  the pair stored by `black_box`, LLVM tested the coordinates for zero in
  SSE2 and stored the vector verdicts. With the pair in general registers it
  moved them out of `ct_p256_ladder_add` with `movmskps`, which Intel's
  data-operand-independent timing list does not name and which no probe had
  before. The two functions now test with a local `zero_mask` that puts the
  OR of the words behind a register barrier first: an `or` chain and
  `cmp $1` / `sbb` in general registers, and no `movmskp*` anywhere in the
  x86-64 probe assembly. (Probes added later brought it back, and nothing
  checked; `check-ct.py` now rejects it: "Vector sign-mask moves, rejected".)
  The same barrier in the generic `Field::zero_mask`
  also worked, and cost ECDSA P-384 signing about a sixth of its time (40 to
  43 microseconds against 45 to 55, alternating), so it was not put there
  then; it is now, measured at parity. The
  generic `Point::add_unequal` had `movmskps` before this change (a scratch
  probe) and no longer does: it tests with `or`, `sete`, `neg`.

### Compiled code

`check-ct.py`'s assembly for `x86_64-unknown-linux-gnu` and
`aarch64-unknown-linux-gnu` (rustc 1.100.0), before and after.
`ct_p256_fp_cmov`'s select, before (per word):

```text
movq    24(%rsp), %rax
movq    %rax, 8(%rsp)
leaq    8(%rsp), %rax
#APP
#NO_APP
movq    8(%rsp), %rdx
xorq    %rcx, %rdx
andq    16(%rsp), %rdx
xorq    %rcx, %rdx
```

After:

```text
movq    (%rsi), %r8
#APP
# r8
#NO_APP
xorq    %rcx, %r8
andq    %rax, %r8
xorq    %rcx, %r8
#APP
# r8
#NO_APP
movq    %r8, (%rdi)
```

The mask is in `%rax` throughout; the store of the `Choice` byte before it
(`movb %bpl, 7(%rsp)`) is `Choice::unwrap_u8`'s own `black_box`, in
`ic-core`, not changed here.

The pair in `Point::add_unequal` (P-256, a scratch probe; there is no
permanent one), before, x86-64:

```text
movq    %rax, 192(%rsp)
movq    %rcx, 200(%rsp)
leaq    192(%rsp), %rax
#APP
#NO_APP
movdqa  192(%rsp), %xmm9
```

(before that, `pcmpeqd`, `movmskps`, `cmpl $1`, `sbbq` for each mask).
After, each mask is `orq` of the words, `sete`, `negq`, through its own
register block and broadcast from there, with no store. AArch64, before:
`stp x8, x9, [x29, #-160]`, then `ld1r` of each; after, `csetm x9, eq`
through a `// x9` block and `dup v17.2d, x9`, and the same for the other, no
store.

Across the two targets, per function: no NIST or Ed448 function has a new
branch or a new register-indexed load, and all but three that changed have
fewer stack operands (P-521's `add_raw` 23 to 24 on x86-64, and P-256's
`ct_p256_fp_is_odd` and `ct_p256_fp_reduce` on AArch64, 4 to 6 and 5 to 6,
where `from_mont` is now inlined into them; x86-64: `ct_p256_ladder_add` 49
to 21, `ct_p256_table_add` 57 to 33, `ct_p384_ladder_add` 32 to 23, `ct_p256_fp_cmov` 39 to 24,
`ct_p521_58_mul_scalar` 419 to 326; AArch64: `ct_p521_58_mul_scalar` 902 to
327, P-521's divsteps batch 410 to 166, and P-256's and P-384's divsteps
batches, scratch probes, 367 to 116 and 479 to 159). New mnemonics are
integer ones only (`cmpq`/`sbbq` for `negq`/`sete`, `andq`, `xorq`); on
AArch64, `bsl`, `ext` and `dup` on data in `Point::add_unequal`, where the
code before used `bit`, `bif`, `ld1r` and `uzp1`. Float-domain instructions (`movaps`, `movups`, `xorps` and kin) went
down in `ct_p256_ladder_add` (6 to 0), `ct_p384_ladder_add` (24 to 20) and
`ct_p521_58_add_affine` (84 to 80), and up nowhere.

### Left as they are

- **`arith::masks_for`, the table scans' one-hot masks.** Fixed since:
  cleared after each scan ("NIST probe gaps and the scan masks"). The array
  was the
  operand of a rolled loop over the entries -- `movq -88(%rsp,%rax,8)` in
  P-384's `AffineWindow::select`, `[sp]` to `[sp, #128]` and a copy at
  `[sp, #192]` in P-521's `select` on AArch64 -- and of the AVX2 and IFMA
  scans, which take it by address. It is in memory whatever its barrier is,
  so a register barrier per element would not remove it, and a loop over a
  counter cannot index registers. Removing it means computing each entry's
  mask inside the scan from the digit and the public counter, behind a
  register barrier, or clearing the array afterwards; either changes every
  scan, the proved AVX2 kernel's caller among them, and is not done here.
  Until then 128 bytes encoding the last digit's magnitude stayed on the
  stack after each multiplication.
- **`p384_x86::mul_scalar` `base_inf`, `p521_58` `add_unequal_assign`.** The
  input point and the window's base: public.
- **`p521_58` and `p521_58::adx` canonicalisation, `p521_field::is_p`,
  `ed448::reduce`.** The mask is set only for a value equal to p or 2^521
  (P-521), or with probability about 2^-86 (Ed448's reduction modulo L): in
  practice the same every call.
- **`Choice::unwrap_u8` and `Choice::mask`**, which every `Field::cmov`
  reaches: `ic-core`'s, changed separately.

### Probe coverage

Probed, on the targets listed: `select_ct` and `p256_field::sub` (P-256
field probes, all nine), `sub_raw` (`ct_p256_fn_sub`), `Field::cmov`
(`ct_p256_fp_cmov`, `ct_p256_fn_cmov`, inside `ct_p384_comb_select`),
`ladder_add`/`table_add` (`ct_p256_ladder_add`, `ct_p256_table_add`,
`ct_p384_ladder_add`, x86-64), P-521's `select` and `add_affine_or_keep`
(`ct_p521_58_*`, `ct_p521_adx_*`, 64-bit), `normalize` and x86-64's divsteps
(`ct_p*_invert`, x86-64), P-521's portable divsteps (inside
`ct_p521_58_mul_scalar` on AArch64), `Fe::to_bytes` (`ct_ed448_fe_to_bytes`).

Not probed: `Point::add_unequal` and `Point::add_affine_unequal_or_keep`
(the generic curves' multiplication and the generator table's additions),
`p384_x86::mul_scalar` as a whole (so `top_zero`), and P-256's and P-384's
portable divsteps (`hdstep`, `divstep`), whose inversion probes are x86-64
only. Scratch probes on the first and the last were read for this change and
not kept. (All now probed: "NIST probe gaps and the scan masks".)

### Checks

- `check-ct.py` on `x86_64-unknown-linux-gnu` and
  `aarch64-unknown-linux-gnu` passes with no change to a probe, rule or
  ceiling (and on all nine in `scripts/check.sh`).
- `cargo test -p ic-ec` passes: the curves' vectors exercise every changed
  site. Mutations, each restored, each failing `ic-ec`'s library tests:
  `barrier2` returning its masks swapped (52 failures); `Field::zero_mask`'s
  OR forced odd before its test (52); `p256_x86`'s local `zero_mask` the same
  (1); the word `Field::cmov` writes flipped in its
  low bit when selected (98); `p256_field::sub`'s mask cut to its low bit
  (3); `normalize`'s negation mask forced to zero (43); `Fe::to_bytes`'s
  borrow cut to its low bit (22); P-521's digit-sign mask forced to zero
  (10).

### Speed

A scratch binary over the public entry points, built from the tree with
and without this change (release, fat LTO, the workspace's profile), run
alternately six times each within a few minutes on the Zen 5 machine while
other builds ran; best of seven batches, in microseconds, ranges over the six
runs:

| Operation | Before | After | Read |
| --- | --- | --- | --- |
| ECDSA P-256 sign | 8.11 to 8.72 | 7.90 to 8.74 | parity |
| ECDSA P-384 sign | 40.0 to 43.2 | 41.3 to 44.0 | parity |
| ECDH P-256 | 25.5 to 27.6 | 24.0 to 26.8 | parity |
| ECDH P-384 | 75.4 to 82.6 | 72.6 to 79.0 | parity |
| ECDH P-521 | 229 to 250 | 206 to 225 | faster, just outside the spread |
| X448 | 111.0 to 115.8 | 103.9 to 113.6 | parity |

P-521's gain was not isolated.

## Register-only barriers in RSA, ML-KEM and FrodoKEM, 2026-12-05

Hardening, not constant time: the same change as "Register-only value
barrier" above, at the secret-carrying `black_box` sites of ic-rsa,
ic-mlkem and ic-frodokem. Each barrier on a secret-derived value stored
that value to a stack slot, and the last one stayed in dead stack after
the call. Each still hides its value's range at the same point, so nothing
the barrier prevented (a branch, a flag-selected move, a table index) is
newly possible; `check-ct.py` passes on all nine targets with no change to
any probe, rule or ceiling.

### Sites

- `ic-rsa/src/uint.rs`, `select_masks`: the exponent window `digit`, the
  private exponent's bits verbatim (or an FFDH exponent's), through
  `value_barrier`. The sixteen or 32 one-hot masks keep an array barrier,
  `black_box`, which `value_barrier` has no form for: passing each mask
  through separately would not obviously stop the compiler seeing that
  exactly one is set and turning the scan into an indexed load. It is now
  `black_box(&mut masks)` on the caller's array rather than
  `black_box(masks)` by value. The compiler must assume the block rewrote
  every word either way; by value it did so through a copy of its own, a
  stack slot nothing wiped, and now the only copy is the caller's, which
  `select` (and FFDH's exponentiation) wipe after the scan.
- `ic-rsa/src/uint/ifma.rs`, `select`: the digit through `value_barrier`;
  the masks into a new `Work::masks` field, so that `Work::wipe` clears
  the last window's, behind `black_box(&mut masks)` as above, then read
  once into a local before the scan. Read from `Work::masks` inside the
  scan instead, the compiler reloaded and re-broadcast all sixteen masks
  for every pair of words: the scan loop of `ct_rsa_ifma_pow_1536` went
  from 51 instructions to 83. With the local it is 51 again, and the rest
  of the window loop (626 instructions at 1536 bits, 746 at 2048) is eight
  longer, the stores to `Work::masks` and the barrier's address.
- `ic-rsa/src/uint.rs`, `finish`: the final subtraction's keep bit of every
  portable Montgomery product, private exponentiation included.
- `ic-mlkem/src/encode.rs`, `compress` (both barriers) and `reduce_12` (both;
  `ByteDecode_12` of the secret vector `s`). `reduce_12` was `i16`, which
  `value_barrier` does not take and ic-core was not changed here: it now
  computes in `i32`, the difference `(x & 0xfff) - q` in `[-q, 4095 - q]`,
  its sign at bit 31 rather than 15, and the sum, in `[0, q)`, narrowed
  back. Outputs are unchanged, checked on every `u16`.
- `ic-frodokem/src/matrix.rs`, `sample`: the random word, each of the six
  CDF comparisons and the sign, all `u16`; `ic-frodokem/src/kem.rs`,
  `verify`: the folded difference between the ciphertext and its
  re-encryption.

Left: `ifma.rs`'s `black_box(&mut w.exp)`, which forces a buffer to memory
on purpose and spills only a pointer; `Uint::cmov`, `select_key` and OAEP's
`inside.mask() & good.mask()`, whose barriers are `Choice::unwrap_u8` and
`Choice::mask` in ic-core, changed separately; and ML-KEM's
`where_the_time_goes`, a test. ML-KEM and FrodoKEM have no other
`black_box`.

### Compiled code

`check-ct.py`'s harness, rustc 1.100.0. `ct_compress_10` on
`x86_64-unknown-linux-gnu`, the correction, before:

```text
movl    %edx, -4(%rsp)
leaq    -4(%rsp), %rcx
#APP
#NO_APP
movl    -4(%rsp), %ecx
shrl    $31, %ecx
movl    %ecx, -8(%rsp)
leaq    -8(%rsp), %rcx
#APP
#NO_APP
addl    -8(%rsp), %eax
```

After:

```text
#APP
# rax
#NO_APP
shrl    $31, %eax
#APP
# rax
#NO_APP
addl    %edx, %eax
```

Lines with a stack operand, before and after, x86-64 (`rsp`) and AArch64
(`sp`): `ct_reduce_12` 7 to 0 and 9 to 0; each of `ct_compress_1`, `_4`,
`_5`, `_10` and `_11` 6 to 0 and 8 to 0; `ct_frodo_sample` 19 to 0 and 21
to 0 (AArch64 had a 16-byte frame, now none); `ct_frodo_verify_select` 9
to 6 and 11 to 8, the rest being `Choice::mask`'s two barriers.
`ct_reduce_12` on `thumbv6m-none-eabi` loses its 8-byte frame and both
`strh`/`ldrh` pairs, and has no branch:

```text
ands    r1, r0
ldr     r0, .LCPI51_1
adds    r0, r1, r0
@APP
@ r0
@NO_APP
asrs    r1, r0, #31
@APP
@ r1
@NO_APP
ldr     r2, .LCPI51_2
ands    r2, r1
adds    r0, r2, r0
```

RSA. `ct_rsa_select_2048` on x86-64 before stored the digit
(`movq %rsi, -96(%rsp)`, an empty block, then a reload), built the sixteen
masks with `cmp`/`sete`/`neg`, spilled two of them, and copied all sixteen
to the barrier's slot at `160(%rsp)` to `280(%rsp)`, which nothing cleared.
After, the digit stays in `rsi` through the block, the masks are stored
once, into the array the scan reads, and sixteen `movq $0` clear it after
the scan; the only new stack store is the array's address for
`black_box(&mut masks)`. The function no longer saves six callee-saved
registers. On AArch64 (`ct_rsa_select_8192`, the portable scan) the
`str x1, [sp, #136]` of the digit is gone, the masks are built with `cmeq`
and stored to the array as before, the scan still broadcasts each mask once
(`ld1r`) and reads every entry at the same offsets, its loop is the same 51
instructions, and sixteen `str xzr` clear the array after it. Neither
target has a load whose address depends on the digit, or a branch on it.
`ct_rsa_ifma_pow_2048` before stored the digit to `(%rsp)` and the masks to
an unwiped slot; after, the digit goes from `andl $15, %eax` through the
block in `rax` to `movq %rax, %xmm0`, and the masks are stored into
`Work::masks`, inside the range of the wipe loop at the end. Three of the
sixteen broadcast masks are still spilled for the scan, as before, to
slots of the exponentiation's frame that `Work::wipe` does not reach; the
private operation's stack scrub does ("Stack scrubbing after the RSA
private operation"), and IFMA runs only with `std`. In `ct_rsa_cios_2048`
the keep bit's store and reload (`movq %rdx, 8(%rsp)` on x86-64,
`str x8, [sp, #280]` on AArch64) are gone.

### Checks

- `check-ct.py`, all nine targets: passes.
- New tests: `reduce_12_is_the_low_twelve_bits_mod_q_everywhere`
  (ic-mlkem, every `u16`), `the_select_masks_are_one_hot` and
  `select_reads_the_entry_its_digit_names` (ic-rsa, every digit, through
  the vector scans, the portable loop and the 128-word scan), and
  `the_crt_check_withholds_a_faulted_result` (a flipped bit of `dp`: the
  operation fails and writes nothing; the result it withholds is now
  wiped too).
- Mutations, each restored: `select_masks` inverted fails both select
  tests; naming the wrong entry fails `select_reads_the_entry_its_digit_names`; the
  IFMA mask pairs swapped fails the CRT/plain agreement test; `finish`'s
  keep bit taken from `top` alone fails the `uint` tests; the CRT check
  disabled fails the new fault test; `reduce_12` masking thirteen bits, or
  without its correction, fails the new test; `compress`'s correction
  off by one fails `compression_matches_the_formula`; `sample`'s shift or
  sign bit changed fails `sample_matches_the_specification_loop_everywhere`;
  `verify` testing only the top bit fails FrodoKEM's `behaviour` tests.

### Speed

Scratch timing harness, the base (234cd73) and this branch built from the
same tree minutes apart, run alternately six times; mean of a batch, best
of nine batches (best of 60 for `pow`), in microseconds, lowest and highest
over the six runs. The machine was fully loaded by other builds throughout,
so the spreads are wide:

| Operation | Before | After | Read |
| --- | --- | --- | --- |
| IFMA `Modulus::pow`, 1024-bit | 132.9 to 165.2 | 124.9 to 156.7 | parity |
| IFMA `Modulus::pow`, 1536-bit | 349.6 to 425.2 | 311.1 to 399.7 | parity |
| IFMA `Modulus::pow`, 2048-bit | 678.8 to 834.6 | 670.5 to 835.4 | parity |
| RSA-3072 PKCS#1 v1.5 sign | 753 to 1288 | 811 to 1295 | parity |
| RSA-3072 OAEP decrypt | 789 to 1062 | 740 to 962 | parity |
| ML-KEM-768 encapsulate | 5.60 to 6.34 | 4.86 to 6.12 | parity |
| ML-KEM-768 decapsulate | 7.07 to 8.86 | 5.91 to 8.03 | parity |
| ML-KEM-1024 encapsulate | 8.14 to 24.85 | 7.79 to 9.27 | parity |
| ML-KEM-1024 decapsulate | 9.08 to 18.78 | 9.23 to 11.22 | parity |
| FrodoKEM-1344-SHAKE decapsulate | 2383 to 2738 | 2291 to 3063 | parity |

ML-KEM on this machine compresses and decodes in the AVX2 blocks, so the
scalar functions changed here are off its path; those rows are a control.
An earlier build of this branch, with the IFMA scan reading the masks from
`Work` (83 instructions a pass), was not resolved from noise by timing,
which is why the instruction count above, not these figures, is the
evidence that the final form costs nothing there.

## NIST probe gaps and the scan masks, 2026-12-05

The two items "NIST curves and Ed448: register barriers" left open.

### Probes for the barriers it moved

Each function that commit put a register barrier into without a probe now
has one in `scripts/ct-audit`, read by `check-ct.py`:

| Probe | What it holds | Targets |
| --- | --- | --- |
| `ct_p256_add_unequal` | `Point::add_unequal` on P-256: the formula and the two identity masks (`barrier2`) | 64-bit (`NIST_64`) |
| `ct_p256_add_affine_or_keep` | `Point::add_affine_unequal_or_keep` on P-256: the mixed formula, the accumulator-at-infinity and keep masks | 64-bit |
| `ct_p256_fp_invert`, `ct_p256_fn_invert`, `ct_p384_fp_invert` | the divsteps inversions; on aarch64 the Rust `hdstep` (P-256) and `divstep` (P-384) | 64-bit, moved out of `X86_ONLY` |
| `ct_p384_mul_scalar_start` | `p384_x86::start`: the top digit's read of the affine window and the `top_zero` select | x86-64 |

The divsteps exist only on 64-bit targets. The generic additions are
declared 64-bit like Ed448's and P-521's 58-bit field: on the 32-bit
targets their field is the Montgomery word loop the P-256 field probes
already read there, whose rolled loops are excused by a shared ceiling.

`p384_x86::mul_scalar` as a whole is not a probe. Built as one (the check
split off, as `ct_p521_adx_mul_scalar` does), it calls `memcpy` sixteen
times to build the public point's window, branches on the bit offset inside
the recoding's loop (`cmpq $59; jbe`), and runs the complete addition's
generic field loops: none of it secret, all of it rejected by rules this
change would have had to widen. The secret part that only it held, the
start under `top_zero`, is now `p384_x86::start`, `#[inline(always)]`, which
`mul_scalar` calls and the probe reads with the same window read as
`ct_p384_ladder_add` (ceiling: that read's one counter loop). The doublings
and the additions after it were already probed. (Now a probe, in a build
with BMI2 and ADX on: "P-384's whole multiplication on MULX/ADX, probed".)

`check-ct.py` passes on all nine targets: x86-64 253 probes, aarch64 76,
no ceiling raised. Break-checks, each restored: an early return on the
identity test in `add_unequal`, on `keep` in `add_affine_unequal_or_keep`,
and on a zero digit in `start` each failed the audit (`je`/`jmp` on
x86-64, `cbz`/`b` on aarch64 for the two additions). Removing the barriers
from `hdstep` and `divstep` did not: LLVM still emitted `csel` on aarch64.
A swap written as an `if` in each did, in all three inversion probes (59 `b`
and 19 `tbz` in P-256's batch, 54 `b.hi` in P-384's), and in
`ct_p521_58_mul_scalar` too.

### The table scans' one-hot masks

`arith::masks_for` built the array by value and returned it through
`black_box`. It has to be in memory -- the rolled scans read it by a
counter and the AVX2 and IFMA scans take its address -- so the last
multiplication's digit stayed in the dead frame. It also moved: the
portable loops took it by value (`zip(masks)`), which on AArch64 copied
it (P-521's `select`: `[sp]` to `[sp, #128]`, again at `[sp, #192]` to
`[sp, #320]`).

`arith::ScanMasks<E>` replaces it. It is made zeroed, filled in place by
`set`, whose barrier is `black_box(&mut array)` (the pointer escapes into a
memory-clobbering block, so nothing about the contents is known; the only
store for it is the pointer's), read by `get`, and wiped on drop by
`ic_core::Zeroize` -- volatile stores and a fence. Every caller holds it
in a block that closes right after the scan. The scan kernels are not
touched: the P-256 AVX2 kernel and both IFMA `scan_avx2` instances compile
to the same instructions as before, and are called with the same address.

Two mistakes the compiled code caught, both worth knowing:

- `drop(masks)` moves the value into `drop`'s argument. The wipe then
  cleared the copy, at `-96(%rsp)` to `16(%rsp)` in P-384's
  `AffineWindow::select`, and the masks at `24(%rsp)` to `144(%rsp)` were
  left. The block's end drops in place.
- Dropped at the end of the function, after the result was computed and
  stored, the wipe cost ECDSA P-384 signing about a tenth on the Zen 5
  (q1 41.0 to 47.2 us, twelve alternating rounds), against 42.6 without
  any wipe; the same stores at the same addresses right after the scan
  cost nothing measurable. Not isolated further.

Compiled, x86-64 (`check-ct.py`'s assembly): P-384's
`AffineWindow::select` stores the masks at `-96(%rsp)` to `24(%rsp)`, reads
them as `movq -96(%rsp,%rax,8)` with `rax` the entry counter, then
`movq $0` to each of the sixteen words, then `#MEMBARRIER`, before the
conditional negation and the output stores. The same in
`ct_p256_ifma_select` and `ct_p384_ifma_select` (`8(%rsp)` to `128(%rsp)`,
passed to `scan_avx2` in `rsi`), `ct_p256_ladder_add` (`(%rsp)` to
`120(%rsp)`), `ct_p256_table_add` (thirty-two words) and P-521's
`select`. AArch64: P-521's `select` stores them at `[sp]` to `[sp, #120]`
and clears exactly those with `str xzr`; the copy is gone, and the frame
from 352 to 144 bytes. A scratch probe of the generic `AffineWindow<P256,
32>::select` and `Window<P256>::select` on AArch64 (not kept) showed the
same: one copy, read by `ld1r` at `sp` plus the counter, cleared word by
word; the frame of the first from 576 bytes to 272. Every changed function
has the indexed loads it had before (the counter-indexed mask read and the
entry walk) and no new branch; stack operands rose only by the wipes and,
on x86-64, the spilled pointer.

`Fp::pow` uses the same type; its exponent is public. The test
`scan_masks_are_one_hot_and_wiped_on_drop` checks each index against each
entry and the zeros left after drop; with the wipe removed it fails.

What is still left in these frames, unchanged: two of the selected
entry's words and the digit's sign that P-384's select spills (`-112(%rsp)`
to `-124(%rsp)`), and the sign byte `Choice::unwrap_u8`'s `black_box`
stores (into the wiped masks' first word, `-96(%rsp)`), which a scrub at
the operation's entry clears in `std` builds only. (Both since gone: "The
selects' entry and sign, into the caller's memory".)

### Speed

A scratch binary over the public entry points (release, fat LTO), the tree
at 2f12207 against this one, alternated twenty times on the Zen 5 while
other builds ran; best of seven batches, microseconds, lowest to third
highest:

| Operation | Before | After | Read |
| --- | --- | --- | --- |
| ECDSA P-256 sign | 7.42 to 8.81 | 7.60 to 9.07 | parity |
| ECDSA P-384 sign | 40.2 to 46.1 | 39.4 to 44.4 | parity |
| ECDH P-256 | 25.0 to 29.3 | 24.9 to 29.6 | parity |
| ECDH P-384 | 72.5 to 88.8 | 74.0 to 82.2 | parity |
| ECDH P-521 | 190 to 230 | 171 to 224 | parity |

## The selects' entry and sign, into the caller's memory, 2026-12-05

The item "NIST probe gaps and the scan masks" left open: P-384's
`AffineWindow::select` spilled two words of the selected entry and the
digit's sign below the stack pointer on x86-64, where they stayed after it
returned. Read in the compiled code of the selects of every curve on the
generic code, x86-64 (with and without `--cfg ic_no_avx512`, which selects
the same select functions) and AArch64, it was one case of three.

### What was left, and why

All three are fixed by the change below.

Read from a scratch staticlib calling the public ECDSA and ECDH entry points
(release, fat LTO, `std`), and from the probes' build:

- **Register pressure in the negation.** The select scanned the entry into
  registers, then negated `y` (`Field::neg`, `sub(0, y)`) and kept `y` for
  the conditional move after it (`Field::cmov`): the value and its negation
  live at once. On x86-64, P-384's six limbs left two of `y` (`-112(%rsp)`,
  `-120(%rsp)`) and the sign (`movl %edx, -124(%rsp)`), the sign spilled
  because it is needed after the twelve. Brainpool P-512r1's eight left the
  sign, ten words and the output pointer (`-124(%rsp)` to `-40(%rsp)`).
  `Point::conditional_negate`, out of line in P-384's Jacobian select, left
  three limbs although `y` was in memory: the compiler loads it once, before
  the first store, and spills rather than reload. Not a `black_box`: every
  barrier here was already the register-only one, and the sign's
  (`Choice::unwrap_u8`) is too.
- **P-256's `sub` takes its operands by address.** The x86-64 field
  subtraction is an `asm!` block reading `[a]` and `[b]`, so `neg` copied
  `y` to the stack for it: 32 bytes at `64(%rsp)` in the generator table's
  select, at `-128(%rsp)` in the Jacobian window's (into the masks' slots,
  after they were wiped).
- **A by-value return.** P-256's AVX2 scan writes through its out-parameter;
  `p256_x86::scan` returned the entry, so it gave the kernel a buffer in its
  own frame and copied it out. P-384's Jacobian select built the entry in its
  frame (`128(%rsp)` to `271(%rsp)`), negated it there, and copied it to the
  caller with `memcpy`.

AArch64's 31 registers hold all of it: every standalone select there stored
only the masks, which are wiped, before and after. P-521's own select
(`p521_58`) was clean on both, and is unchanged. secp256k1's and Brainpool
P-256r1's selects were clean on x86-64 too, by register count.

### The change

- `Window::select_into` and `AffineWindow::select_into` write the entry into
  the caller's `out`: the multiplications' guarded slot (`Secret`) where they
  keep one, a local otherwise. `Curve::scan_affine` and `scan_point` take the
  same `out`, and `p256_x86::scan_into` hands it to the AVX2 kernel as its
  out-parameter. The kernels are not touched: `scan_avx2` compiles to the
  same instructions and is called with `out` in `rdi` and the masks' address
  in `rdx`. The SSE2 and word scans store their lanes into `out`.
- `Field::negate_masked` replaces `neg` then `cmov`: `p - y`, which for
  `y < p` never borrows, selected limb by limb where the mask is set and `y`
  is not zero (`p - 0` is `p`; the negation of zero is zero). One subtraction
  from a constant, each limb read once; the limbs stream through. The OR for
  the zero test goes behind `value_barrier` before the test, as
  `zero_mask`'s callers have it (without it LLVM tested the OR in the vector
  unit, `pcmpeqd` and `movmskps`); the sign is widened to a mask between two
  register barriers, as `Field::cmov` builds one from a `Choice`. The same
  for P-256: the generic subtraction, not the `asm!` one, so nothing is
  copied for it. `Point::conditional_negate` is gone; `negate_y_masked`, and
  the IFMA path's last entry, use it.
- The ScanMasks wipe stays where 0264cee put it, at the end of the scan's
  block, before the negation.

### Compiled, after

x86-64, the production build: no select stores anything to the stack but the
masks, wiped, and the address `black_box` stores for them. P-384's affine
select: the scan's six lanes go to `(%rdx)` .. `32(%rdx)` for `x`, the wipe,
then `y` from the lanes into registers, its OR behind the barrier
(`# rdi`), `p - y` and the selection, and `movdqu`/`movq` to `48(%rdx)` ..
`88(%rdx)`; three pushes and an 8-byte frame where there were six and 32
bytes. One branch, the scan's loop back edge, as before. P-256's table
select: the AVX2 call with `rdi = out`; its frame from 320 bytes to 272.
P-384's Jacobian select: no frame, no call to `conditional_negate` or
`memcpy`. Brainpool P-512r1's: no spill. No secret-indexed load or new
branch in any: the indexed loads are the counter-indexed mask read and the
entry walk they had.

AArch64: unchanged in kind; the Jacobian selects store only the masks and
their address, cleared word by word, and save `d8` (P-384) or `x19`/`x20`
(Brainpool P-512r1) on entry.

### A rule for it

`check-ct.py` gains `STACK_CLEAN`: for the probes listed, every store into a
function's own frame, followed through its calls, must be covered by a later
store of zeros before it returns. A callee-saved register stored before the
function writes it (the caller's value), the address of a stack slot (what
`black_box` stores for `ScanMasks`), and an immediate are exempt; a stack
address passed to a call, a store it cannot place, or a stack pointer it
cannot follow fails. It reads x86-64 and AArch64, all six of those targets.
It is a check on the frame's own slots, in program order, not a data-flow
proof: a store on a branch not taken counts as made.

The probes it holds are four new ones in `NIST_64`, each a select into the
caller's entry: `ct_p384_comb_select` (moved from `X86_ONLY`: a prepared
P-384 key's affine window), `ct_p256_table_select` (the generator table's
thirty-two affine entries), `ct_p256_window_select` and
`ct_p384_window_select` (the Jacobian windows). Each also passes the branch
rules, its loop over the entries excused once per target. Without `std` the
P-256 table probe reads the SSE2 scan; the AVX2 path was read in the
production build above.

Break-checks, each restored. The old `neg` and `cmov` in place of
`negate_masked` in `AffineWindow::select_into` fails `STACK_CLEAN` in
`ct_p384_comb_select` (`movl %esi, -124(%rsp)`, `-120(%rsp)`, `-112(%rsp)`,
the slots reported open) and in `ct_p256_table_select` (`y` copied for
`sub`); the same in `Point::negate_y_masked` fails both Jacobian probes.
AArch64 passes either way, as before. `test-check-ct.py` has thirteen tests
of the rule, four of which fail when zero stores stop clearing. The test
`negate_masked_is_a_conditional_neg` compares it with `neg` on fields of
four, six, eight and nine limbs, zero included; it fails with the zero test
removed, which no curve vector catches (a negative digit's entry is never
zero), and inverting the mask fails 67 of `ic-ec`'s library tests.

`check-ct.py` passes on all nine targets: x86-64 256 probes, aarch64 80.

### Speed

A scratch binary over the public entry points (release, fat LTO), built
from 6fea21f and from this tree, each with and without `--cfg
ic_no_avx512`, the four alternated twelve times on the Zen 5 while other
agents' builds ran; best of seven batches, microseconds, median and lowest
to third highest:

| Operation | Before | After | Read |
| --- | --- | --- | --- |
| ECDSA P-256 sign | 8.55 (7.56 to 8.96) | 8.59 (7.71 to 8.97) | parity |
| ECDSA P-384 sign | 43.6 (40.0 to 47.3) | 42.8 (40.9 to 44.7) | parity |
| ECDSA P-521 sign | 94.8 (89.8 to 100) | 89.2 (67.5 to 94.2) | parity |
| ECDH P-256 | 27.8 (24.7 to 29.3) | 27.5 (25.2 to 28.1) | parity |
| ECDH P-384 | 85.5 (81.1 to 88.0) | 79.5 (73.8 to 82.9) | parity |
| ECDH P-521 | 247 (227 to 258) | 213 (180 to 227) | parity |
| MULX/ADX: ECDSA P-256 sign | 11.7 (9.79 to 12.1) | 9.98 (9.18 to 10.2) | parity |
| MULX/ADX: ECDSA P-384 sign | 52.5 (41.1 to 53.8) | 52.0 (47.9 to 53.5) | parity |
| MULX/ADX: ECDH P-256 | 34.2 (31.8 to 35.5) | 33.5 (30.5 to 34.0) | parity |
| MULX/ADX: ECDH P-384 | 121 (113 to 125) | 113 (108 to 117) | parity |
| MULX/ADX: ECDH P-521 | 215 (205 to 237) | 223 (175 to 241) | parity |

ECDH P-521 runs `p521_58`, which this does not change, and moved by 14
percent one way on one build and 4 the other: that is the noise these
figures carry, so every row is read as parity. No regression shows.

### What is still left

The selected entry itself is in the caller's memory, by design. Residue
checks: see the tests.

## Two probes for IronProof, 2026-12-05

IronProof was owed two targets: the vector-register clear, to prove that it
zeroes every vector register the CPU has, and the portable field's addition,
as the reference for `ct_fe64_add`.

### The vector-register clear's probe

`ct_vregs_wipe` (x86-64 only, `X86_ONLY`) constructs an
`ic_core::vregs::Wipe` and drops it, and does nothing else: the guard ML-KEM
holds across each whole key generation, encapsulation and decapsulation
(`mcdt_and_wipe`). Its path is chosen at run time from the cached CPUID
answers (`x86_state::CACHED`), and on a first call CPUID and XGETBV
themselves: with AVX-512F, `vpxord` of `zmm16`..`zmm31` and `kxorw` of
`k1`..`k7`, then `vzeroall`; with AVX alone, `vzeroall`; without AVX,
`xorps` of `xmm0`..`xmm15`. All three are in the one symbol (since
2026-12-06 the AVX-512 part is a call where the build lacks AVX-512F, which
the rules follow: "AVX-512 writes the compiler was not told about").

The clear has two compiled forms on x86-64: where AVX-512F is on for the
whole build (`cfg(target_feature = "avx512f")`) it declares the upper
registers and masks clobbered, and otherwise writes them undeclared. The
probe build compiles the second, so `check-ct.py` also builds the harness
for x86_64-unknown-linux-gnu with `-Ctarget-feature=+avx512f`
(`FEATURE_BUILDS`, in its own target directory, written to
`probes/x86_64-unknown-linux-gnu+avx512f.s`) and reads only this probe in
it. The two bodies are the same instructions; the detection orders two
moves differently.

Two rules read it:

- "cpu-feature dispatch" (X86Body): a conditional branch to a label in the
  same body is excused where the body takes no input -- no call, push or
  pop, no memory operand but the CPUID cache, and on no path a read of an
  argument register (rdi, rsi, rdx, rcx, r8, r9, xmm0 to xmm7) before it is
  written (a write of 8 or 16 bits leaves the rest unwritten). Such a branch reads a constant, CPUID, XGETBV or their cache,
  which describe the CPU, not anything a caller passed. Only for
  `ct_vregs_wipe`, up to 21 conditional branches and 4 jumps (the detection
  is inlined twice, once per question), read on 2026-12-05, rustc 1.100.0,
  the same on both builds and on x86_64-linux-android.
- `X86_WIPED_ALL`: on every path to a return, xmm0-15 must be zero, and on
  every path that names an AVX-512 register, zmm0-31 and k1-k7 too; at least
  one path must be such a path. Read path by path through the control-flow
  graph, because the clears are different blocks on different paths, which
  `X86_WIPED`'s last-block rule cannot read. A legacy `xorps` counts as
  zeroing its register: it runs only where there is no AVX, so no upper half.
  k0 is not required, since nothing can clear it (`vregs.rs`).

Break-checked against the compiled code: with `vpxord zmm31` taken out of
`clear_avx512`, both builds failed with "a path to a return leaves zmm31 not
zeroed (AVX-512 path)" (reported then as xmm31; the finding now names zmm);
with `xorps xmm7` taken out of the no-AVX clear, both failed on xmm7. The
rules' own tests are in `scripts/test-check-ct.py` (`CpuDispatchTests`,
`FullClearTests`), and fail with the input check, the argument-read check,
the AVX-512 requirement or the at-least-one-path requirement removed.

Not added: a decapsulation-shaped probe ending in the drop. ML-KEM
decapsulation compiled whole is SHAKE, the NTTs, the AVX2 dispatch and the
re-encryption, with their loops and CPU-feature branches; the branch rules
would need a ceiling per loop and a reading of each, which is a review of its
own, not a probe added beside this one.

### The portable field's addition

`ct_fe51_add` (`FE51`, required on the 64-bit targets) is `Fe::add` from
`ic-ec/src/field.rs`, the radix-2^51 field X25519 and Ed25519 run on without
MULX/ADX, limbs in and limbs out, beside `ct_fe64_add`. IronProof states the
four-limb addition against it, from this build's `.ll` and `.s`. Not
required on the 32-bit targets: 32-bit RISC-V takes the ten-limb
`field32.rs`, and the harness compiles it where pointers are 64 bits. On
x86-64 LLVM writes it as two `paddq` of two limbs each and one `addq`.

The `.ll` that `--emit=llvm-ir` writes alongside `--emit=asm` in the same
fat-LTO build is the module the `.s` was generated from: on 2026-12-05,
rustc 1.100.0, x86_64-unknown-linux-gnu, it defines the same 480 functions
the `.s` does, by name, declares nothing but LLVM intrinsics and
`rust_eh_personality` (every crate's code is in it), and its `ct_fe51_add`
is two `add <2 x i64>` and one `add i64`, which are the two `paddq` and the
`addq` of the assembly.

### P-256's portable field for IronProof

`ct_p256_field_add`, `ct_p256_field_sub`, `ct_p256_field_mul` and
`ct_p256_field_square` (`P256_FIELD`, required on the 64-bit targets) are the
module functions of `ic-ec/src/nist/p256_field.rs`, words below p in and out:
not `p256_field::active`, which on x86-64 is the assembly in `p256_x86.rs`
(read by `ct_p256_fp_add_words` and its neighbours), and without the
Montgomery conversions of the byte-level `ct_p256_fp_*` probes. They are what
P-256's field runs on aarch64, compiled on x86-64 as well so that IronProof
can read them in the x86-64 build's `.ll`, as it reads `ct_fe51_add`. Not
required on the 32-bit targets, which run the generic word loop and whose
128-bit products would be runtime-library calls; the harness compiles them
where pointers are 64 bits.

All four pass the rules unexcused on every 64-bit target: no branch, no call
on x86-64. On aarch64 LLVM keeps `p256_field::mul` out of line, since the
curve code calls it too, and `ct_p256_field_mul` is a tail call to it, which
the audit follows and reads.

Each carries one inline-assembly statement, the register barrier
(`ic_core::ct::value_barrier`) on the mask that chooses whether to subtract
p (`select_ct`, in `add` and in the reduction `mul` and `square` end with) or
add it back (`sub`). In the fat-LTO `.ll` of x86_64-unknown-linux-gnu, rustc
1.100.0, 2026-12-06, it is
`call i64 asm sideeffect inteldialect "/* ${0:q} */", "=&r,0"(i64 %mask)`,
with the attributes `nounwind memory(inaccessiblemem: readwrite)`, and an
empty `#APP` block in the `.s`. It is not `pure`, by design (`barrier.rs`), so
it stays `sideeffect`; a reader of the IR has to model it as the identity on
its operand. Nothing else is called but LLVM intrinsics.

### P-384's portable field for IronProof

`ct_p384_field_add`, `ct_p384_field_sub`, `ct_p384_field_mul` and
`ct_p384_field_square` (`P384_FIELD`, required where `P256_FIELD` is, on the
64-bit targets) are `p384::Fp`'s generic Montgomery operations, six 64-bit
words below p in and out, `R = 2^384`: `add_raw`, `sub_raw`, `mont_mul_raw`
and `mont_square_raw` from `mont_field!` (`nist/arith.rs`), reached through
`p384::portable_field` because they are private to `p384`. Not `Fp`'s own
`mul` and `square`, which on x86-64 call the MULX/ADX assembly
(`p384_x86::mul_p`, `sqr_p`) and fall back to these where the CPU lacks it;
and without the Montgomery conversions. They are what P-384's field runs on
aarch64, compiled on x86-64 as well so that IronProof can read them in the
x86-64 build's `.ll`. Square is `mont_mul_raw(a, a)`, the same code as the
product on one operand.

`add` and `sub` are straight-line on every 64-bit target. `mul` and `square`
are not one block: the generic multiplication is CIOS with a rolled loop
over the six words of b, one row (`t += a * b_i`, then the quotient digit
`t_0 * 0x1_0000_0001` and `t = (t + u p) / 2^64`) a pass, which LLVM keeps
rolled on both architectures; only the final conditional subtraction after
it is straight-line. The loop's back edge is excused by "counter loop", one
per probe, the counter public and fixed in the source:

- x86-64: `incq; cmpq $6; jne`, on rcx in the product and rdx in the square,
  zeroed before the loop and stored to and reloaded from `-8(%rsp)` inside
  it, which "spilled counters" reads. The loop also multiplies by words of
  a spilled to the stack (`mulq -24(%rsp)`), which that rule takes as a read
  (da63894). In both the six words of a, the counter and the
  addresses of b and of the output are written to the red zone and are still there when the probe returns: the
  standalone function's frame, which the curve code, where
  `mont_mul_raw` is inlined into its callers, need not share.
- aarch64 (linux-gnu, Android, iOS): `add x11, x11, #8; cmp x11, #48; b.ne`,
  x11 the byte offset into b from zero. The multiplication is inlined into
  the probe; nothing is called.

Each probe carries one inline-assembly statement, `value_barrier` on the
mask of `select_ct` (in `add`, and at the end of `mul` and `square`) or on
the add-back mask (`sub`), the same `asm sideeffect` as P-256's. A reader of
the IR has to model it as the identity on its operand.

The tests (`ct_probes::p384_field::tests`, under `--features ct-probes`) hold
each probe to `Fp`'s own operation, which on an x86-64 host with MULX and
ADX is the assembly, and to arithmetic modulo p written in the test from the
definitions (a bit-serial reduction of the double-width integer; `c` is the
product when `c * 2^384 = a * b mod p`), on sixteen edge values in every
pair (0, 1, 2, p - 1, p - 2, p - 2^32, p - 2^128, the halves of p, R mod p,
powers of two up to 2^383, 2^383 - 1) and 3000 pseudo-random pairs, a third
of them with every word 0, all ones or random. Break-checked one by one: the
carry dropped from `add_raw`'s reduction, the add-back mask skipped on the
low word in `sub_raw`, the top word dropped from `close`'s condition, and
`mont_square_raw` computing `2 a^2`; both tests failed on each.

## The scalar and the entry in the multiplications' frames, 2026-12-05

Three items for builds without `std`, where no stack scrub runs after an
operation on a NIST key: the scan masks (`ScanMasks`), the selected entry
and digit sign that P-384's affine select spilled, and the selected entry in
the callers' frames. The first two were already gone at 6af4231, by "NIST
probe gaps and the scan masks" and "The selects' entry and sign, into the
caller's memory"; this reads them again in the compiled code and puts the
vector scans under `STACK_CLEAN`. The third, measured, was the smaller part
of a larger one: the multiplications without `std` left the whole secret
scalar in their dead frames.

### What a build without `std` left

A scratch harness, not in the repository, as in "Stack scrubbing after
X25519": `ic-ec` without `std` (no scrub, no CPU detection but the IFMA
one, which asks CPUID itself), release with fat LTO, x86-64 Windows on the
Zen 5; 64 KiB below the probe painted, each operation run twice with each of
two keys, and the bytes from 1 KiB below the probe that differ between the
keys and agree between the runs counted. It also searched the image for every
8-byte run of the private key, big-endian and little-endian, and of its
signed digits at widths 4 and 5. Run on the default build (IFMA) and with
`--cfg ic_no_avx512` (the portable multiplication, `Point::mul_scalar_generic`,
since MULX/ADX is chosen at run time only with `std`).

At 6af4231, on both paths, ECDH `public_key` and `agree` on P-256 and P-384
left the private key itself, big-endian, 8.3 to 18.2 KiB below the caller,
and its width-5 signed digits beside it or 3.4 to 13.8 KiB deep: the
multiplication's `scalar.to_bytes()` and `signed_digits_w`, unguarded in
`mul_scalar_generic`, `Comb::mul_generic` and the three IFMA
multiplications (the MULX/ADX ones already held both in a `Secret`). ECDSA
signing runs the same multiplication on the nonce, so it leaves `k` the same
way (inferred, not searched for: the harness does not know `k`); one
signature's `k` gives the private key. Key-dependent bytes,
IFMA / portable: P-256 `public_key` 1036 / 1046, `agree` 1234 / 1245, sign
940 / 1512; P-384 `public_key` 2050 / 2059, `agree` 2105 / 2112, sign 3001 /
6037. Fixed by the change below; P-521's own multiplication, which this did
not read, since ("Residue follow-ups").

### The change

- `Secret<T>`, the guard the MULX/ADX multiplications used, moves from
  `p256_x86` to `nist::arith`, on every target. It was byte-wise volatile
  stores under `unsafe`, which this crate allows only in the x86-64
  assembly modules; it is now `Secret<T: Wipe>`, each type wiping itself
  without `unsafe`: a scalar's encoding (`Encoded`) and the points by
  `ic_core::Zeroize` (volatile stores and a fence), the `i8` digits by plain
  stores of zero followed by `black_box` on the array's address, whose
  memory clobber keeps them (`ic_core` has no `Zeroize` for `i8`, and
  `ic-core` is not this change's to edit).
- `Point::mul_scalar_generic`, `Comb::mul_generic`, `gentable::mul_generic`
  and the IFMA `mul_scalar`, `comb_mul` and `table_mul` hold the scalar's
  bytes and digits in `Secret`s. `mul_scalar_generic` and `Comb::mul_generic`
  hold the selected entry in one, and IFMA `mul_scalar` its last entry in the
  `Fp` form.
- `AffineWindow::add_to` reads the entry into the caller's slot rather than
  a local of its own frame: the `Secret` of the portable and MULX/ADX
  multiplications, the wiped `entry` of the IFMA ones.
- `scalar_from_slice` wipes its copy of the private key (P-256, P-384,
  P-521, and the macro for secp256k1 and the Brainpool curves). Its words
  are stored in `sign_unscrubbed`'s frame (P-256: four slots of `%rbp`);
  the harness did not find them afterwards, overwritten by later work, so
  this is a wipe of a store the compiled code makes, not of a measured
  residue.
- `from_bytes`, on every ring `mont_field!` builds, holds the plain limbs it
  decodes in a `Secret` (`Wipe` for `[u64; N]` is `ic_core::Zeroize`),
  wiped on both ways out. Without it, the byte copy's wipe above left the
  same key as limbs: in the residue build, P-384's `scalar_from_slice`, out
  of line, kept six byte-swapped words at `40(%rsp)` to `87(%rsp)` (the
  array handed to `to_mont`), and P-256's, inlined into `load_scalar`, four
  at `40(%rsp)` to `71(%rsp)`; only the first, reused as the byte wipe's
  temporary, was overwritten. After, six (P-384) and four (P-256) `movq $0`
  and a `#MEMBARRIER` clear the array where the in-range and out-of-range
  paths meet; no branch or indexed load was added. A field element's
  decoding, a public coordinate's, pays the same few stores: ECDSA verify
  measured at parity against 078a00b (P-256 23.6 / 23.6 µs, P-384 71.8 /
  73.4 µs, medians of ten alternating rounds, spreads overlapping).
  `decoding_a_scalar_wipes_its_limbs` counts one clear drop per decoding,
  in range or not, on P-256, P-384, P-521, secp256k1 and brainpoolP256r1;
  it fails with the guard removed or its wipe emptied.

After, the same harness finds no run of the key or its digits on either
path, for any of the six operations. Key-dependent bytes, IFMA / portable:
P-256 `public_key` 854 / 863, `agree` 1052 / 1062, sign 860 / 1424; P-384
`public_key` 1928 / 1785, `agree` 1982 / 1838, sign 2911 / 5727. (Each
signing image also holds two words of `d` 183 bytes below the probe, in
`sign_unscrubbed`'s save of the callee-saved `xmm6` on Windows: the
harness's own register, which held the key from searching the ECDH image.
Run first, signing shows none, before and after.)

Compiled (the portable P-384 multiplication, the harness build): the entry's
slot, `512(%rbx)` to `655(%rbx)`, cleared by eighteen `movq $0` after the
last addition; the digits, `1696(%rbx)`, by `movaps` of a zeroed register
and the address stored for `black_box`; the bytes by `Zeroize`'s eight-byte
volatile stores. No branch, no indexed load and no barrier changed; the
wipes are once per multiplication, after its last addition.

### Left

- **The accumulator** is not guarded, and no claim is made for it.
  Residue checks: see the tests.
- P-521's `p521_58` multiplication, which recodes the scalar itself
  (`digits5`), was not read here. Since read and fixed ("Residue
  follow-ups").
- The IFMA selects (`ct_p256_ifma_select`, `ct_p384_ifma_select`) pass the
  masks' address to the out-of-line kernel, which `STACK_CLEAN` refuses on
  principle; read by hand, the masks are at `8(%rsp)` to `135(%rsp)`,
  cleared by sixteen `movq $0` straight after the call and a
  `#MEMBARRIER`, the address alone at `(%rsp)`.

### The selects and the scans, read again

On 6af4231's probe build: P-384's affine select (`ct_p384_comb_select`, a
tail call to `AffineWindow::select_into`) pushes three registers, stores the
sixteen masks at `-120(%rsp)` to `(%rsp)` and their address at `-128(%rsp)`,
and clears the sixteen words with `movq $0` before `#MEMBARRIER` and the
negation; nothing at `-112..-124(%rsp)` but masks. AArch64 stores them at
`[sp]` to `[sp, #120]` and clears each with `str xzr`. The four probes
already in `STACK_CLEAN` pass on both targets.

`STACK_CLEAN` gains the vector scans the masks go to by address, x86-64
only: `ct_p256_scan_avx2` (P-256's table scan on AVX2, an existing probe,
already clean) and two new probes, `ct_p256_ifma_scan` and
`ct_p384_ifma_scan`, the IFMA multiplications' window scan alone (each
excused one counter loop, the loop over the sixteen entries, as the selects
are). `stack_failures` skips a listed probe that a target does not build.
Break-checks, restored: `black_box(m)` on each mask in the IFMA kernel
fails both new probes (`movq %r8, -8(%rsp)`), and `black_box(mask)` in the
P-256 AVX2 kernel fails `ct_p256_scan_avx2`. `check-ct.py` on x86-64: 258
probes; aarch64: 80; both pass.

### Checks

`the_portable_multiplications_wipe_their_temporaries` (P-256, P-384, P-521,
ten scalars each) counts three clear `Secret` drops for each of
`mul_scalar_generic` and `Comb::mul_generic`, and checks the two agree;
`each_multiplication_wipes_the_scalar` three for IFMA `mul_scalar` and two
for `comb_mul` and `table_mul`, skipped without IFMA. Break-checks,
restored: no wipe in `Secret`'s `Drop` fails both and the two MULX/ADX
tests; the digits' zero stores removed (the `black_box` kept) fails the
same four; the portable entry, the comb's digits or the IFMA entry
unguarded each fails its test.

### Speed

A scratch binary over the public entry points (release, fat LTO), 6af4231
in a second worktree against this tree, three builds each: default `std`
(IFMA on the Zen 5), `std` with `ic_no_avx512` (MULX/ADX), and without `std`
with `ic_no_avx512` (the portable multiplication). Twelve rounds, the order
alternating, 30 seconds apart; best of seven batches of about 20 ms,
microseconds, median (lowest to third highest):

| Build | Operation | Before | After |
| --- | --- | --- | --- |
| IFMA | ECDSA P-256 sign | 8.60 (7.99 to 9.83) | 8.60 (7.79 to 9.14) |
| IFMA | ECDSA P-384 sign | 40.7 (38.0 to 43.4) | 40.5 (37.2 to 42.6) |
| IFMA | ECDH P-256 | 26.9 (24.6 to 28.6) | 26.8 (23.2 to 31.2) |
| IFMA | ECDH P-384 | 75.4 (68.1 to 83.9) | 75.1 (70.5 to 96.2) |
| IFMA | ECDH P-384 prepared | 38.6 (33.1 to 41.4) | 40.0 (33.0 to 44.3) |
| MULX/ADX | ECDSA P-256 sign | 10.2 (9.06 to 10.7) | 10.2 (9.25 to 11.5) |
| MULX/ADX | ECDSA P-384 sign | 52.4 (48.5 to 56.6) | 51.8 (45.9 to 55.2) |
| MULX/ADX | ECDH P-256 | 32.3 (29.4 to 34.6) | 33.3 (28.2 to 34.3) |
| MULX/ADX | ECDH P-384 | 108 (102 to 117) | 106 (97.0 to 109) |
| portable, no `std` | ECDSA P-256 sign | 60.5 (56.0 to 71.7) | 61.9 (55.0 to 66.4) |
| portable, no `std` | ECDSA P-384 sign | 275 (259 to 291) | 273 (252 to 288) |
| portable, no `std` | ECDH P-256 | 52.9 (48.9 to 56.6) | 53.4 (50.1 to 57.9) |
| portable, no `std` | ECDH P-384 | 248 (228 to 262) | 255 (224 to 266) |

Every spread overlaps: parity throughout, the largest median moves (+3.6
percent on prepared P-384 ECDH, +2.9 on portable P-384 ECDH) inside them.

## Ed448, RSA and FFDH residue without `std`, 2026-12-06

What a one-shot operation leaves in dead stack once it returns, measured at
76f40ed and after. With `std`, the scrubs already in place (eaea34f for RSA
key generation and FFDH, the Ed448 and ECDSA scrubs before it) clear the
operations' own frames, and nothing here changes that. Without `std` there
is no scrub, so what a frame holds when it dies is what stays. The fixes
below are in place, and they apply to both builds.

### The measurement

A scratch binary, not in the repository: paint 256 KiB below the caller
with `0xA5`, run the operation, read it back. Each operation runs twice
with each of two secrets. A byte counts as key-dependent if it differs
between the secrets and agrees between the two runs of one secret. The
dead stack is also searched for every eight-byte run of each named secret,
big-endian and reversed (one window per match; a whole 57-byte value is 50
windows). The builds are release, fat LTO, on x86-64. "IFMA" is the
default build. "portable" is `--cfg ic_no_avx512`: without `std` it gives
the portable NIST multiplication, which is the one that matters on
embedded targets. The other secret's results agree with these.

| Operation | Build | Key-dependent bytes, before | After | Named secrets found, before | After |
| --- | --- | --- | --- | --- | --- |
| `Ed448::public_key` | no `std` | 3649 | 3539 | seed (50), scalar (97) | none |
| `Ed448Key::from_seed` | no `std` | 3923 | 3790 | seed (50), scalar (190), prefix (100) | the returned key's own scalar (68) and prefix (100), in the caller's frame |
| `Ed448::sign` | no `std` | 3100 | 2826 | scalar (51), nonce r (50) | none |
| `Ed448Key::from_seed` | `std` | 333 | 310 | scalar (93), prefix (100) | the returned key's, as above |
| ECDSA P-384 sign | no `std`, portable | 5961 | 5771 | K1, V1, K2 (41 each), V2 (123), k (12) | V2 (74), k (12) |
| ECDSA P-384 sign | no `std`, IFMA | 3183 | 3183 | none | none |
| `Ffdhe2048::agree` | no `std` | 273 | 22 | Z (249, 34 KiB down), x (9) | x (9) |
| `Ffdhe2048::public_key` | no `std` | 277 | 22 | x (9) | x (9) |
| `Ffdhe6144::agree` | no `std` | 6 | 6 | none | none |

RSA key generation and `from_primes` were measured too; residue checks:
see the tests.

Every other operation measured with `std` (`Ed448::public_key` and `sign`,
P-384 sign, FFDH on all three groups) leaves at most two key-dependent
bytes, within 71 bytes of the caller, and no named secret, before and
after.

### The changes

The one pattern behind most of it: a value moved or returned by value is
copied, and the copy left behind belongs to no one. Nothing drops a
moved-from slot, and a callee's returned local outlives its frame.

- **Ed448.** `expand_seed` built the scalar and the prefix in locals,
  returned them as a tuple, and `from_seed_unscrubbed` copied them into
  the key, which was then moved out again. The key is now derived in
  place (`Ed448Key::derive`), and `expand_seed` writes into the key's own
  fields. `from_seed` returns an `Ok` built before the derivation, so
  there is no copy for the move to the caller to leave. `mul_add`'s
  `words` returned the scalar's and the nonce's words by value. It now
  writes into arrays of `mul_add`'s, which are wiped. `finalize_xof` takes
  the SHAKE256 state by value, and a move can compile to a copy that
  leaves the state behind with no drop. `hash_to_scalar`, whose state has
  absorbed the nonce prefix when it derives r, now takes it out with
  `mem::take`, which leaves a default state that drops. Without it,
  signing leaves 107 more key-dependent bytes (2933 against 2826), though
  no eight-byte run of a named secret. The same `take` in `expand_seed`
  was tried and measured no difference, so it is not kept. The seed's 50
  windows in the "before" column went with the restructuring; which copy
  held them was not traced.
- **FFDH.** `FixedModulus::pow_mont` built its result in a local
  (`from_mont`) and returned it, and `pow` returned that again. `ffdh`
  wiped its own copy, but neither of the two below it, and the shared
  secret was left 34 KiB down. In the compiled `pow_mont` the
  2048-bit copy is a `memcpy` of 256 bytes from the frame. The result is
  now written into the caller's slot: `pow_into`, and `pow_mont` takes an
  `out`. `ffdh` calls `pow_into`. `pow` keeps its signature for its other
  callers. `FixedUint::from_be_bytes` builds its `Option` in place. The
  `memcpy` of the value into the `Some` is gone, and the frame went from
  544 bytes to 40.
- **RFC 6979.** Item 3 of the brief: `hmac` was already `#[inline(never)]`.
  HMAC's state is wiped when it drops: `Hmac` has no `Drop` of its own,
  but its hash cores wipe the chaining value, the buffer and the message
  schedule. What nothing wiped was the tag. `hmac` returned `H::Tag`, a
  `Copy` array, and `rfc6979_nonce` kept the four of key setup, K1, V1, K2
  and V2, in four slots side by side. `hmac` now writes into a caller's
  buffer (`k`, or a `tag_buf` that `rfc6979_nonce` wipes), and wipes its
  own tag. On the IFMA build the multiplication's frames happen to
  overwrite those slots, which is why it showed nothing before.

### What is left, and why

- **The FFDH key's low words** and **the last V and the twelve windows of
  k on the portable P-384 build**, left here, are fixed ("Residue
  follow-ups").
- **RSA key generation and `from_primes` without `std`** are fixed
  ("RSA keys built in place").
- **Field and exponentiation temporaries.** Residue checks: see the tests.

### Checks

Two new tests, both without `std`, both run optimised by
`scripts/check.sh`:

- `ic-ec/tests/no_std_residue.rs` paints 64 KiB and looks for any
  eight-byte run of the seed, the scalar or the prefix after
  `Ed448::public_key`, `Ed448Key::from_seed` (the seed only: the key it
  returns holds the other two) and `Ed448::sign`, with two seeds. It
  passes in debug and in release.
- `ic-rsa/tests/no_std_residue.rs` looks for any sixteen-byte run of the
  shared secret after `Ffdhe2048::agree`, in either byte order, below the
  caller. It runs in release only: an unoptimised build keeps the result
  in temporaries of its own, 40 KiB down.

Break-checks, each restored:

- `mul_add`'s wipe of the scalar's words removed fails the ic-ec test
  (`sign`: scalar), in debug and in release.
- `derive` building the scalar and prefix in locals and copying them in
  fails it in release (`public_key`: scalar and prefix).
- `pow_mont` returning `from_mont`'s value again fails the ic-rsa test
  (the secret 21.7 KiB down).
- `ffdh` calling `pow` again fails it (24.7 KiB down in debug).
- The RFC 6979 change has no test of its own. It is measured above.
- `hash_to_scalar`'s `take` is not caught by the tests, because what it
  removes is not a run of a named secret. It is measured above instead.

The RFC 6979 vectors (RFC 6979 A.2.5 and A.2.6 for P-256 and P-384) and the
FFDH and RSA tests pass. Signatures, keys and shared secrets are
unchanged. `check-ct.py` passes.

### Speed

A scratch binary over the public entry points (release, fat LTO), 76f40ed
in a second worktree against this tree, with `std`: the default build (IFMA
on the Zen 5) and `ic_no_avx512` (MULX/ADX). Two runs of ten rounds, the
order alternating each round, 20 seconds apart; best of batches,
microseconds, median of the twenty (lowest to highest):

| Build | Operation | Before | After |
| --- | --- | --- | --- |
| IFMA | `Ed448::public_key` | 51.8 (44.1 to 84.5) | 52.5 (43.7 to 62.5) |
| IFMA | `Ed448::sign` | 109 (92.1 to 135) | 108 (92.2 to 127) |
| IFMA | `Ed448Key::sign` | 53.2 (46 to 65) | 55.2 (45.5 to 87.6) |
| IFMA | ECDSA P-256 sign | 8.26 (7.21 to 9.34) | 8.34 (7.4 to 10.5) |
| IFMA | ECDSA P-384 sign | 44.8 (42.9 to 53.5) | 41 (37.2 to 63.2) |
| IFMA | `Ffdhe2048::public_key` | 795 (636 to 3484) | 809 (651 to 1007) |
| IFMA | `Ffdhe2048::agree` | 1636 (1370 to 5601) | 1625 (1269 to 2165) |
| IFMA | RSA-2048 private operation | 320 (269 to 435) | 326 (248 to 364) |
| IFMA | RSA-2048 public operation | 7 (6.3 to 10.2) | 6.94 (6.42 to 8.11) |
| MULX/ADX | `Ed448::public_key` | 51.5 (44.9 to 61) | 53.8 (46.5 to 116) |
| MULX/ADX | `Ed448::sign` | 109 (96.1 to 150) | 112 (93.9 to 143) |
| MULX/ADX | `Ed448Key::sign` | 54.1 (46.1 to 70.3) | 53.8 (46 to 69.1) |
| MULX/ADX | ECDSA P-256 sign | 9.51 (8.61 to 11.5) | 9.87 (8.87 to 13.1) |
| MULX/ADX | ECDSA P-384 sign | 52 (46.2 to 60.6) | 52 (47.1 to 67.3) |
| MULX/ADX | `Ffdhe2048::public_key` | 1929 (1454 to 2471) | 1483 (1342 to 1785) |
| MULX/ADX | `Ffdhe2048::agree` | 3790 (2968 to 7197) | 2872 (2666 to 3644) |
| MULX/ADX | RSA-2048 private operation | 432 (407 to 537) | 459 (402 to 514) |
| MULX/ADX | RSA-2048 public operation | 14.6 (12.1 to 16.4) | 11.5 (10.6 to 13.7) |

Ed448, ECDSA and the IFMA exponentiations are at parity: every spread
overlaps, and the median moves are inside them. Each of the two runs alone
had a median move of up to 20 percent that the other did not repeat
(MULX/ADX `Ed448::public_key` +19.9, then +1.1). On MULX/ADX, FFDH and the
RSA public operation were 20 to 25 percent faster in both runs. The only
changes on their path are `pow_mont`'s last product and
`from_be_bytes`, neither of them in the exponentiation's loop. The likely cause is the frames' new sizes, which move the hot
loop's stack addresses. That was not confirmed, and the gain is not
claimed: what matters here is that nothing is slower. The RSA private
operation, on the same multiplication over half-width moduli, is at
parity (+6 percent, inside its spread).

## The key `from_seed` returned, left in its own frame, 2026-12-06

`tests/stack_scrub.rs` failed on `Ed448Key::from_seed` in an unoptimised
test build without debug information (`CARGO_PROFILE_TEST_DEBUG=0`), and
passed with it: 8 key-dependent bytes 1024 to 1031 bytes below the caller,
the top of the window it reads. Searching the painted stack for eight-byte
runs of the key's own values put them at the end of a copy of the pruned
scalar, and recording the address of `from_seed`'s local put that local's
scalar at the same depth: the copy was the key `from_seed` returned, in
`from_seed`'s own frame.

`from_seed` built the key in an `Ok` and returned it. Optimised, the `Ok`
can be the return place itself. At `opt-level` 0 it is a local of 176 bytes
that is copied into the return place, and stays. The scrub runs from
`from_seed` and clears the frames below it, never its own, and nothing
drops a moved-from local. Debug information did not make the copy. At
`opt-level` 0 it changes frame sizes (`from_seed`'s is 544 bytes without it
and 576 with it, and the probe's frames change too), and with them which
parts of the copy the caller's later calls overwrite before the stack is
read, and where what survives lands against the window. With debug
information all of it was overwritten.

The same search found more than the test had. `Ed25519Key::from_seed`, which
held its key in a local and returned `Ok(key)`, left its scalar and prefix in
its frame in unoptimised builds with and without debug information, inside
the 1 KiB the window skips. And with the caller dropping the returned key
where it was returned, which wipes the caller's copy, a release build left
Ed448's whole scalar and prefix. So the window's first KiB, skipped because
the probe's frames hold the output, also holds the frame of the function
under test, which its scrub does not reach.

**The change.** Each `from_seed` now holds `crate::ScrubOnDrop` and returns
the key by a tail call to an `#[inline(never)]` inner function
(`from_seed_unscrubbed` in each). A call in
tail position writes straight into the caller's return place, at any
optimisation level, and the guard's scrub runs after it. A copy the inner
function leaves is in its own frame, below `from_seed`'s, where the scrub
reaches. ML-KEM's `PreparedDecapsulationKey::new` already worked this way
("Stack scrubbing after the prepared ML-KEM keys"). Without `std`, see
below.

**The test.** `from_seed_leaves_no_copy_of_the_key`, in the same file,
drops each returned key where it was returned and then looks for any
eight-byte run of its scalar and nonce prefix anywhere in the region read
back, with no window. The values are computed from the seed in the test, as
RFC 8032 sections 5.1.5 and 5.2.5 define them, with SHA-512 and SHAKE256.
Without the change it fails: on both keys unoptimised without debug
information, on Ed25519 with it, and on Ed448 in release. With it, it
passes unoptimised and in release, each with and without debug information,
and so does the existing test.

### Without `std`

Without `std` neither key derivation scrubbed anything, as for X25519,
where an 8 KiB scrub frame does not belong on a constrained stack. The
same search, run by `tests/no_std_residue.rs` with the caller dropping the
key where it was returned, found the scalar and the prefix after both
`from_seed`s, unoptimised and in release. `no_std_residue.rs` had looked
only for the seed after `Ed448Key::from_seed`, taking the scalar and prefix
it would find to be the caller's own copies. Three changes:

- **The copy left by the move.** `from_seed_unscrubbed` holds the key it
  returns in its own frame and the move out leaves it there. The guard in
  `from_seed` now scrubs in every build: 8 KiB with `std`, as before, and
  without it 1 KiB (`FROM_SEED_SCRUB`), enough for that frame. On x86-64 it
  is 448 bytes for Ed448 unoptimised and 208 optimised, and less for
  Ed25519. The key derivation has already used several KiB of stack below
  `from_seed` by the time the scrub runs, so the scrub adds nothing to the
  deepest stack the call reaches.
- **Ed25519's expansion in place.** `expand_seed` returned the scalar and
  the prefix as a pair, which `from_seed_unscrubbed`, `Ed25519::public_key`
  and `Ed25519::sign` copied out of. It now writes them into the key's own
  fields, as Ed448's does. `Ed25519Key::derive` fills a key in place, and
  `public_key` and `sign` build their key with it and drop it, which wipes
  it.
- **The test.** `no_std_residue.rs` now looks for every eight-byte run of
  the seed, the scalar and the prefix after `Ed448Key::from_seed`, and of
  the scalar and the prefix after `Ed25519Key::from_seed`, computed as RFC
  8032 defines them. It runs unoptimised in `scripts/check.sh`'s tests
  without `std` and optimised after them. With the 1 KiB scrub set to
  zero it fails: on Ed25519 unoptimised without debug information, and on
  both in release. With the library as it was before these changes it
  fails on both unoptimised and in release. With them, it passes
  unoptimised with and without debug information, and in release.

### SHA-512's copies of the message without `std`

With the scalar and prefix gone, a 32-byte run of the Ed25519 seed was still
left after `Ed25519Key::from_seed` in a release build without `std`: two
copies, both of SHA-512's last block (the seed, the 0x80 pad byte and the
bit length), not the test's own seed, which lies above the region read. One
had SHA-512's initial chaining value and a zero schedule beside it, the
layout of a whole state that had absorbed the message but not yet been
compressed: the hasher `Sha512::digest` built and then moved into
`finalize`, which consumes it by value and so leaves the moved-from bytes
where no drop reaches. The other was the copy of the block `Core512::update`
takes out of `buf` before compressing, because the round function borrows
the whole state. Each change below removes one of them and leaves the other;
the test fails with either alone and passes with both.

- `Core512::update` wipes its copy of the block after compressing it.
- `Core512::finish` is `finalize` in place, and SHA-384 and SHA-512's
  one-shot `digest`, where it does not take the `std` x86-64 path, finishes
  its own state with it and lets it drop, which wipes it, rather than moving
  it into `finalize`.

`tests/no_std_residue.rs` now looks for the seed after
`Ed25519Key::from_seed` too. The cost is one 128-byte wipe per final block.

## Debug builds scrub deeper, 2026-12-06

The scrub sizes after the elliptic-curve operations were measured on release
builds ("Stack scrubbing after the other elliptic-curve operations"). An
unoptimised build has larger frames, so a size that clears a release build's
dead frames need not clear a debug build's. Debug builds
(`debug_assertions`, which Cargo's `dev` and `test` profiles set and its
`release` profile does not) now scrub deeper, to match their larger frames:

| Operations | Release | Debug |
| --- | --- | --- |
| Ed25519 and Ed448: `public_key`, `sign`, `Ed25519Key`/`Ed448Key` `from_seed` and `sign` | 8 KiB | 16 KiB |
| ECDH and ECDSA `public_key`, ECDH `agree`, ECDSA `sign`, on curves of at most 256 bits | 16 KiB | 32 KiB |
| ECDSA `sign` on P-384, P-521 and the wider Brainpool curves | 32 KiB | 48 KiB |

The others are unchanged. Release builds are unchanged: the `stack_scrub`
instantiations called from `ic-ec`'s release code are the same sizes, in the
same numbers, before and after (18 of 8 KiB, 24 of 16 KiB, 42 of 32 KiB, in
its x86-64 assembly).

`tests/stack_scrub.rs` takes its sizes from the same rule, so in a debug
build its window now runs to 1 KiB short of each debug size and checks
each operation as deep as its scrub reaches. With the release sizes in a
debug build it fails on all three groups, with and without debug
information; with these, it passes, as it does in release.

## AVX-512 writes the compiler was not told about, 2026-12-06

A correctness fix, not a secrecy one. IronProof, reading the 76f40ed probe
IR, found that the vector-register clear wrote `zmm16`..`zmm31` and `k1`..`k7`
without declaring them, in a function that could be inlined into a caller
compiled with AVX-512.

The workspace's minimum Rust is 1.87. There an `asm!` block can name the
AVX-512 registers as operands (`out("xmm16")`, `out("k1")`) only where the
build enables AVX-512F, and `#[target_feature(enable = "avx512f")]` on a
function is stable only from 1.89. So in an ordinary build the blocks that
use those registers write them undeclared. The argument that this is sound
(the compiler cannot keep a value in a register its target lacks) holds for
a function compiled without AVX-512F. It does not hold for code inlined into
a caller that has the feature: LLVM inlines a callee whose target features are
a subset of its caller's. `ic_core::vregs::clear` is `#[inline(always)]` and
`Wipe::drop` `#[inline]`, both public, and so are functions in the library
that hold a `Wipe`; a downstream crate on 1.89 or later can call them from an
`avx512f` function, and under LTO any function is inlinable. There the
undeclared writes destroy registers the caller's allocator may be using:
undefined behaviour, a possible miscompile of the caller, nothing more. No
secret is exposed by it.

### The fix

Each undeclared block is now in a function that is `#[inline(never)]` and not
generic, compiled without AVX-512F (the workspace never enables it on a
function). Every caller, whatever its features, treats a call as destroying
`zmm16`..`zmm31` and `k0`..`k7`, because both x86-64 calling conventions make
them caller-saved:

- System V psABI (x86-64-ABI, `low-level-sys-info.tex`, figure "Register
  Usage"): `%xmm16`-`%xmm31` and `%k0`-`%k7`, "temporary registers", callee
  saved "No".
- Microsoft, "x64 calling convention", "Caller/callee saved registers": "On
  AVX512VL, the ZMM, YMM, and XMM registers 16-31 are also volatile." The
  page names no mask register; the list of nonvolatile registers (RBX, RBP,
  RDI, RSI, RSP, R12-R15, XMM6-XMM15) does not include them. LLVM's
  callee-saved lists (`X86CallingConv.td`), which are what the compiler acts
  on, hold none of them: `CSR_64` is RBX, R12-R15, RBP, and `CSR_Win64` is
  `CSR_Win64_NoSSE` (RBX, RBP, RDI, RSI, R12-R15) plus XMM6-15.

The one remaining assumption is that no interprocedural register allocation
runs. With it, a caller may keep values across a call in registers the
callee's compiled code does not visibly write, and it cannot see writes
hidden in an `asm!` string. LLVM's `-enable-ipra` is off by default on x86 and
rustc does not set it. Checked, rustc 1.100.0, x86_64-unknown-linux-gnu,
`-C opt-level=3`: a caller of an `#[inline(never)]` leaf, compiled with no
flag and with `-C llvm-args=-enable-ipra=false`, is the same assembly (three
callee-saved registers pushed to carry two values across the calls); with
`-enable-ipra=true` it keeps them in rax and rsi across the calls instead. Not
checked under LTO separately; IPRA is a codegen option, which LTO does not
set.

The sites, from a scan of every `asm!` in `crates/` for `xmm`/`ymm`/`zmm`
16-31 and `k0`-`k7`, and a coarser scan of every explicitly named register
against the declared ones:

| Function | Undeclared | Verdict |
| --- | --- | --- |
| `ic_core::vregs::clear_avx512` (was) | zmm16-31, k1-k7 | `#[inline(always)]`, reached from public `clear` and `Wipe::drop`: the bug. Now two functions: `clear_avx512`, declared, inlined, only where the build has AVX-512F; `clear_avx512_undeclared`, `#[inline(never)]`, otherwise. |
| `ic_core::vregs::residue_after` | zmm16-31, k1-k7 (beyond `clobber_abi("sysv64")`) | `pub`, `doc(hidden)`, std or test only, not `#[inline]` but inlinable under LTO. Now `#[inline(never)]`. |
| `vregs` tests' `dirty_avx512` | zmm16-31, k1-k7, in every build | Test code, called from `dirty` only. Now `#[inline(never)]`. |
| `ic_hash::sha3::zmm::permute_x8` | zmm16-30 | No inline attribute; reached from public `KeccakX8::permute` and the ML-KEM lane scheduler, so inlinable under LTO. Now `#[inline(never)]` (in the generator, `scripts/gen_keccak_x86.py`). |
| `ic_hash::sha3::zmm::permute_x4` | ymm16-30 | Likewise; its caller `x86::permute_avx512vl` is an `avx2` `#[target_feature]` function, a superset caller already (harmless there, since AVX2 has no register 16). Now `#[inline(never)]`. |
| `ic_mlkem::avx512::rej_uniform` | k1-k4 | Already `#[inline(never)]`, `pub(crate)`, not generic: sound as it was. |
| `cpuid` in `ic-core/src/x86_state.rs` and `ic-ec/src/avx512.rs`; the P-521 MULX kernels; RSA's `redc_8n`, `redc_block`, `mont_mul_16`, `mont_sqr_16`, `mul_16`, `sqr_16` | rbx, rbp | Saved and restored inside the block (`mov`/`xchg`, or `push`/`pop` in blocks without `nostack`): not clobbers. |

No other block names an AVX-512 register. The coarse scan does not see
register names produced by a helper macro outside the `asm!` (RSA's
`kxor8!` and the like name only general-purpose registers, which those
blocks declare), and was not applied to the AArch64 blocks, which have no
feature-gated register file.

The xmm0-15 clear (`VZEROALL`, or `XORPS` without AVX) stays inlined in
`clear`: on Windows xmm6-15 are callee-saved, so it must run in the caller's
frame. A build with AVX-512F enabled declares every register and inlines the
whole clear as before. `crates/ic-core/tests/avx512_clobbers.rs` reads every
crate's `src/` and fails if a function whose `asm!` writes an AVX-512
register without declaring it is not `#[inline(never)]`, is also marked
`#[inline]`, is generic, or is missing from its list of six (a listed one
that has gone fails too). Break-checked: without the attribute on
`clear_avx512_undeclared` or on `permute_x8`, and with `out("xmm16")` taken
out of the declared `clear_avx512`, it failed each time, naming the function.

### The probes and the rules

`ct_vregs_wipe`'s default-build body is now the dispatch, a `callq` to
`_RNvNtCskTmrf3Tiwak_7ic_core5vregs23clear_avx512_undeclared` on the AVX-512F
path, the dispatch again (the call may write memory, so the cache is read
again), then `vzeroall` or the `xorps` clear; with a `pushq %rax` on entry and
a `popq %rax` before each `retq` to align the stack for the call. The callee
is the 16 `vpxord` and 7 `kxorw` and `retq`. The symbol's hash part is the
crate's, fixed for a given build of the harness; IronProof can target it by
its demangled path, `ic_core::vregs::clear_avx512_undeclared`, from
`ct_vregs_wipe`'s call. The `+avx512f` build is unchanged in shape: no call,
the clear inline and declared.

Two rules changed, and neither was weakened:

- `X86_WIPED_ALL` refused any call. It now follows a direct call into a body
  in the same file: the callee is read path by path from the state at the
  call, and each state it returns with continues after the call. A register
  counts as zero after the call only if the callee zeroes it, or leaves it
  zero, on every path; a call to anything not in the file, an indirect call, a
  recursive call or a jump out still fails.
- "cpu-feature dispatch" refused any call, push or pop. It now accepts
  `pushq %rax` as the first instruction and a pop into a caller-saved
  register immediately before a return (the alignment pair), and a direct call
  into a body in the file that itself takes no input by the same definition,
  whose writes are taken as nothing. The ceilings did not move: 21
  conditional branches and 4 jumps, on both builds.

Tests in `scripts/test-check-ct.py`: `FullClearTests` passes the outlined
shape, and fails with any one of zmm16-31 or k1-k7 dropped from the callee,
with a callee path that names AVX-512 and skips part of the clear, with a
write to `zmm20` or `k3` after the call, and with a callee that calls itself,
calls out, jumps out or never returns. `CpuDispatchTests` excuses the framed
shape with an input-free callee, and not with a callee that reads rdi, esi or
xmm1 or calls out, not with an indirect or unknown call, and not with the
push moved, a push of rbx or rdi, a pop into rbx, or a pop not followed by the
return. Each rule change was broken in turn (no call following; a call that
assumes everything zero; any callee taken as input-free; the push allowed
anywhere or of any register; the pop allowed anywhere or into any register;
no recursion guard) and each failed tests. Against the compiled code: with
`vpxord zmm31` taken out of `clear_avx512_undeclared`, `check-ct.py` failed
the default build with "a path to a return leaves zmm31 not zeroed (AVX-512
path)", and the `+avx512f` build, whose clear is the declared one, passed;
with `vpxord zmm23` or `kxorw k5` deleted from the callee in the recorded
assembly, the rule named that register.

`check-ct.py`, rustc 1.100.0, run on this change on 2026-12-06: passes on all
nine targets and the `+avx512f` build, 0 failures (x86_64-unknown-linux-gnu
and x86_64-linux-android 264 probes each, 54 checked for cleared vector
registers; the four aarch64 targets 85 each; the three 32-bit targets 47
each). `ct_vregs_wipe` is excused 21 conditional branches and 4 jumps on
both x86-64 builds, as before.

The Keccak probes `ct_keccak_x8_permute` and `ct_keccak_x4_permute_avx512vl`
are now each one `jmp` to the kernel (`zmm::permute_x8`;
`x86::permute_avx512vl`, which jumps on to `zmm::permute_x4`), which the audit
follows; their findings, ceilings and wipe checks are unchanged. IronProof's
recordings of those probes need to follow the jump.

### Cost

A/B against 76f40ed in a second worktree, same session, alternating eight
times, fat LTO, minimum of fifteen rounds per run, on the shared Zen 5 machine
(other builds running): Keccak-f[1600] eight-way 216 ns before against 221
after (medians of the eight; runs 202 to 253 and 206 to 257), four-way on
AVX-512VL 202 against 200, ML-KEM-768 key generation 6.9 against 6.6 us, and
a `Wipe` constructed and dropped 2.5 against 2.4 ns. Parity on every one: the
spreads overlap and the differences go both ways.

## P-384's whole multiplication on MULX/ADX, probed, 2026-12-06

The follow-ups logged on 2026-12-05 named five functions without a probe:
`Point::add_unequal`, `Point::add_affine_unequal_or_keep`,
`p384_x86::mul_scalar`, and the portable divsteps of P-256 and P-384. At
76f40ed four were already read: the two additions as `ct_p256_add_unequal`
and `ct_p256_add_affine_or_keep`, and the divsteps on aarch64 as
`ct_p256_fp_invert`, `ct_p256_fn_invert` and `ct_p384_fp_invert`
(`NIST_64`, "NIST probe gaps and the scan masks"). P-384's ring inversion by
divsteps is verification's, on a public `s`. Of `p384_x86::mul_scalar`,
only its start was a probe (`ct_p384_mul_scalar_start`). This adds the
whole of it.

### The probe, and the build it is read in

`ct_p384_mul_scalar` is `p384_x86::mul_scalar_unchecked`, the multiplication
with the CPU check split off as `ct_p521_adx_mul_scalar` splits it: scalar
(Montgomery words) and point in, Jacobian point out; the recoding, the
public point's affine window and its one inversion, every digit's read,
doublings and addition, the complete addition of the last digit, the
identity for a base at infinity, and the wipes of the bytes, the digits, the
entry and the buffer. `mul_scalar` is now that check and a call.

Built as the other probes are, without `std` and without BMI2 and ADX in
the build, every `has_adx()` inside it is a constant `false`: the point
formulas run as MULX/ADX blocks, but the field's product, the window's
formulas and the final addition fall back to the generic Montgomery word
loop. No CPU runs that mixture -- with `std` an ADX CPU takes the blocks
everywhere, and without ADX `mul_scalar` is never called -- so reading it
would audit code that does not run, and its generic loops keep their
counters on the stack. The probe is therefore compiled in a second
`FEATURE_BUILDS` entry, x86_64-unknown-linux-gnu with `-Ctarget-feature=
+bmi2,+adx` for the whole build (`probes/x86_64-unknown-linux-gnu+bmi2+adx.s`),
where `has_adx()` is a constant `true` as it is at run time on such a CPU,
and read only there: the harness function is behind
`cfg(all(target_feature = "bmi2", target_feature = "adx"))`, and the new
`X86_ADX_BUILD` set is outside `SYMBOLS`, so the default builds neither
have nor require it. `FEATURE_BUILDS` now takes a tuple of features; the
AVX-512F build's flags, directory and file name are unchanged.

### What it found, and what changed in the library

Read in that build over 76f40ed's code, the probe found these, every one
on public data or a constant:

- `cmpq $59, %r10; jbe` inside `signed_digits_w`'s loop: whether the
  window at the bit offset reaches the next word. The offset is the loop's
  (`addq $5`), but a branch on a value derived from a counter is not a
  shape the rules read, and it is not obviously one from the code.
- `testb $1, %bl; je` inside `multiples`' loop: the parity of the counter,
  choosing a doubling or an addition for each multiple of the public point.
- `jne` closing the generic CIOS loop of `Fn::to_bytes` on the secret
  scalar (`from_mont`, a product with one), its counter kept in
  `144(%rsp)` and reloaded.
- `jb` closing `multiples`' loop once the parity branch was gone (below),
  its counter in rax spilled across the two calls and reloaded.
- Twenty calls to `memcpy` and `memset`, through a register loaded from the
  GOT (`movq memcpy@GOTPCREL(%rip), %rbx; ... callq *%rbx`) or the GOT
  itself, each of a constant length between stack addresses.

The three branches on public values were removed in the source rather than
excused by a new rule, since each has a branch-free form at no cost:

- `signed_digits_w` reads the next word always, shifted in two steps,
  `(limbs[word + 1] << 1) << (63 - shift)`, which leaves only bits the mask
  clears where the window does not reach it. LLVM compiles the pair of
  reads to `shrdq %cl, %rdi, %r8`; the loop has no branch but its back edge
  (`cmpq $385`).
- `multiples` runs in pairs, a doubling and the addition after it, and the
  last doubling after the loop (sixteen entries: seven pairs and one); the
  same operations in the same order.
- `mul_scalar_unchecked` takes the scalar out of Montgomery form by the
  ring's own product with one, `Fn::mul`, which is `mont_x86::mul_p384_n`
  here, one block of assembly, where `to_bytes` ran the generic loop. The
  bytes are the same: the product with one is `from_mont`, and `canonical`
  makes it below n as `mont_mul_raw` does.

The first two are `gentable`'s, shared by every NIST curve's windowed
multiplication, window and generator table, generic and assembly alike.
`ic-ec`'s tests, the published vectors and the cross-checks against the
generic multiplication among them, pass unchanged.

### Two rules, for reviewers

What is left is a loop whose counter the compiler spills, and the copies.
Each is excused by a rule added for it, taken only in probes that list it,
up to a ceiling:

- **"stack copy"** (new): a call to `memcpy` or `memset` -- by name,
  through its GOT entry, or `callq *%r` where on every path `r` holds that
  GOT entry -- whose length is a constant moved into rdx in the call's own
  basic block, whose destination rdi, and for memcpy whose source rsi, holds
  on every path the stack pointer plus an offset only constants were added
  to, and, for memset, whose value rsi is zeroed in the block. A forward
  dataflow over the control-flow graph decides "on every path"; a call to a
  Rust function in the file, or to memcpy or memset, keeps the callee-saved
  registers, and any other call keeps nothing. What it allows is a copy whose
  length and addresses are public; the bytes copied may be secret, and what
  memcpy does with them is taken, as for the existing "constant memset", not
  to depend on them. What it refuses is the copy a secret could steer: a
  source indexed or offset by a loaded value (`leaq 1584(%rsp,%rax)`,
  `addq (%rcx), %rsi`), a pointer argument, a length not constant, and a
  register that may not hold the GOT entry on every path. Such a call also
  counts, inside a loop, as writing the caller-saved registers, as a Rust
  function's call does.
- **Spilled counters** (a widening of "counter loop"): a counter written by
  something other than a constant step no longer fails outright. The
  register may be used for other values in a loop, provided a forward
  dataflow over the loop shows it holds the counter where the branch's flags
  are set and on every edge back to the header: a constant step keeps that,
  a whole-register reload from one stack slot gives it what the slot holds,
  anything else loses it; the slot holds the counter after a store of the
  whole register while the register does, and loses it at any other store
  naming those bytes by `%rsp` and an offset. The loop may not move the
  stack pointer. (Since 2026-12-07 a store by an index or through another
  register is placed by the frame dataflow, and a slot whose address
  escapes is refused: "The counter's start and bound, for reviewers".)
  A counter whose writes are all steps is read as before; on the 264
  default-build probes the excused counts are the same with and without the
  widening (277).

`scripts/test-check-ct.py` tests both ways. `AdxBuildProbeTests`: the
probe set is outside every target's required probes and inside the
BMI2+ADX build, a probe named for reading is required, and the build turns
on every feature named. `StackCopyTests`: the multiplication's own shape
passes (six copies and the counter loop around one); seventeen variants
fail on the copy itself: a source indexed or offset by a loaded value, a
pointer argument as source, a destination loaded from memory or offset from
a pointer argument, a length in a
register, set in another block or before another call, a memset of a
value, the register reloaded, another function's GOT entry or another
function called as memset is, the address in a caller-saved register
across a call, a call it cannot read between, the address loaded on one
path only (in both orders of the dataflow's visit), and a stack address on
one path only. `SpilledCounterTests`: the multiples' loop
passes; thirteen variants fail -- a reload from another slot or none, no
step, the slot overwritten whole or in part, a loaded value spilled in the
counter's place, a value moved in after the reload or after the compare
(carried round the back edge), a reload of half the register, the register
compared while it held a value and reloaded before the branch, a reload on
one path only, the stack pointer moved, a call not followed. The copy
variants also include a destination offset from a pointer argument.

The checks themselves were broken one at a time in a copy of
`check-ct.py`, 21 mutations, and these tests run against each: the joins
of both dataflows, the length's reset at a call, its immediate and its
block, each argument's stack check, the memset's zero, the GOT symbol's
name, a `leaq` from any base, what a call keeps, the counter's check at the
flags and at the back edge, the reload's slot and width, the store into
the slot, the stack pointer, the step, and the size of a store that
overlaps the slot. Each fails a test; three survived the first run (a
`leaq` from any base, the back-edge check, the step), and the three
variants that kill them were added.

### Ceilings

`ct_p384_mul_scalar`: eight counter loops and twenty copies, each read in
the assembly (rustc 1.100.0):

- the scalar's 48 bytes into words (`cmpq $48`), the recoding's 77 windows
  (`addq $5; cmpq $385`), the multiples (`addq $2; cmpq $13; jb`, rax
  spilled to `8(%rsp)`), the window's normalisation forward over the
  sixteen `Z` (`addq $48; cmpq $768`) and back (`addq $-48; cmpq $-48`), the
  digits (`decq %rbx; cmpq $2; ja`, around the scan, five doublings and the
  addition), the buffer's wipe (`addq $56; cmpq $1008`), and the window
  read's sixteen entries (`AffineWindow::select_into`, out of line);
- memcpy of the 133 digit bytes into their `Secret`; sixteen of 144 bytes,
  the identity into each Jacobian multiple; 2304 bytes, the sixteen
  multiples into the normalisation; memset of 1536 bytes twice and memcpy of
  1536, the affine window's zeros and the window.

No branch on a secret, no secret-indexed copy, no division: the audit found
no security bug in this multiplication.

### Break-checks

Each injected into `mul_scalar_unchecked`'s digit loop, built and read in
the BMI2+ADX build by `check-ct.py`'s own `build_probe` and `inspect`, then
the file restored byte for byte and the audit clean again:

- a branch on the digit, `if digits[i] != 0 { ladder_add(..) }`: fails at
  `testb %bl, %bl; je .LBB196_13`, the digit's test;
- a copy indexed by the digit, a 1 KiB row of a local `[[u64; 128]; 16]`
  through `black_box`: fails at `callq *memcpy@GOTPCREL(%rip)`, whose source
  is `andl $15, %eax; shll $10, %eax; leaq (%rsp,%rax), %rsi` ("stack copy"
  refuses it), and the copies excused rise past the ceiling;
- a copy of a length set by the digit, `dst[..len].copy_from_slice(..)`:
  fails at `callq *%r13`, the length `andl $15, %edx; shll $6, %edx`.

In the last two the digits' loop also fails (`ja .LBB196_11`): the
injected call is not one the rule follows, and the loop's counter is no
longer read as one. The three branches removed from the library were each
found by this probe at 76f40ed, as listed above.

### Speed

`EcdhP384::agree` and `EcdhP256::agree` against 76f40ed in a second
worktree, fat LTO, ten rounds alternating which ran first, each the best of
five batches, on the Zen 5 used throughout, which other builds shared:
with `--cfg ic_no_avx512` (the MULX/ADX path this probe reads), P-384
median 109.7 us before and 104.9 after, minimum 101.0 and 102.4; P-256
32.9 and 32.8. With AVX-512 IFMA (default), P-384 75.4 and 78.1, minimum
72.5 and 72.0; P-256 25.8 and 27.6, minimum 25.0 and 24.4. The spread in
each is wider than any difference: parity.

### Left

- The check of the CPU in `mul_scalar` itself: with `std`, a load of the
  cached answer and a branch on it, the same for every call; it folds away
  in the probe build.
- `STACK_CLEAN` is not applied to the whole multiplication. Residue
  checks: see the tests.
- The other whole multiplications -- P-256's on MULX/ADX
  (`p256_x86::mul_scalar`), the IFMA ones, and `gentable`'s generic
  windowed one, which P-256 and P-384 run without either -- are not
  probes yet. The two rules here are what they would need for the same
  copies and spilled counters; each would need its loops read.

## HMAC, SHA-2 and HPKE residue, 2026-12-06

"Ed448, RSA and FFDH residue without `std`" left two copies of RFC 6979's
last V inside HMAC-SHA-384's finalization: `Hmac::finalize` and SHA-2's
`finalize` took their states by value. This is that change, and the same
measurement of what `ic_hpke::pq` leaves.

### Why a by-value finalization leaves a copy

A state moved into a function is a `memcpy`. Rust passes a large value by
pointer to a copy the caller makes, and when the caller's local has had its
address taken (`update(&mut self)` does that) it cannot pass the local
itself. The function finishes and wipes its copy as it drops; the caller's
original was moved out of, so nothing drops it and nothing wipes it. For
SHA-384 that original is 860 bytes, holding the chaining value and the
message schedule of the last block compressed, which for a keyed HMAC state
is the key XOR the pad. Returning a result by value does the same in the
other direction: the callee's copy of the digest, or of a whole keyed
state from `new`, is left in its frame.

### What changed

- **SHA-2.** `Core256` and `Core512` finish through `finalize_into(&mut
  self, out)`, which pads in the block buffer, compresses in place and
  writes the big-endian words straight into the caller's output. It
  replaced a `finalize(self)` that returned the chaining value by value
  and, for SHA-512, padded through a separate array. The compressions take
  `&mut [u32; 8]` or `&mut [u64; 8]` and the block by reference, so the
  portable path no longer copies the buffer to a local first.
- **The internal traits** (`ic_core::traits::internal::{Digest, Mac}`, not
  API) gain `finalize_in_place(&mut self)`, which produces the output
  without moving the state; it is spent afterwards and wiped when it drops.
  SHA-2, SHA-3 and HMAC implement it; any other implementation finishes a
  clone, which gives the same bytes. `Mac` also gains `rekey(&mut self,
  key)`, `*self = Self::new(key)?` without the moved copy of the new keyed
  state; HMAC rebuilds its two states in place. The public `Mac` and
  `Digest` traits, and `finalize`, are unchanged: `finalize(self)` is now
  `finalize_in_place` on the moved value.
- **HMAC.** The tag, the one-shot and the SHA-NI fast path finish both
  states in place and wipe the inner digest once the outer state has it.
  The key's XOR into the pad is out of line (`xor_key`): inlined into
  HKDF, where the PRK's length is a constant, LLVM built it a byte at a
  time from a 16-byte copy of the key's first eight bytes in HKDF's frame.
- **HKDF.** Expand keys the MAC once and clones it per block, finishes
  each clone in place, and wipes each `T(i)` once copied out.
- **HPKE.** The key schedule's `LabeledExpand` finishes in place and wipes
  its tag. `Context::nonce` writes into the caller's wiped slot rather
  than returning the nonce. MLKEM1024-P384's seed expansion writes the
  expanded key into the caller's `Expanded`, and its C2PRI combiner writes
  the shared secret into the caller's buffer, finishing its SHA3-256 in
  place. `pq::setup_sender`, `setup_sender_derand`, `setup_receiver`,
  `seal_in_place` and `open_in_place` scrub the stack on return with
  `std`: `STACK_SCRUB`, 32 KiB.

### Measured

The method of "Ed448, RSA and FFDH residue without `std`": a release
harness paints 256 KiB below its frame with 0xA5, runs each operation
twice with each of two secrets, and counts the bytes that differ between
the secrets and agree between runs of one ("kd"). It then searches the
image for every eight-byte run of each named secret, as bytes, reversed,
as the 4- and 8-byte words of a SHA-2 schedule, and XOR 0x36 and 0x5c.
Counts below are windows found for one secret. x86-64 (Zen 5), with
AVX-512 IFMA unless marked; "portable" is `--cfg ic_no_avx512`.

| Operation, build | Before: kd, named | After: kd, named |
| --- | --- | --- |
| HMAC-SHA-256 `mac`, no `std` | 290: inner digest 67, message 41, tag 43 | 57: tag 18 |
| HMAC-SHA-384 `mac`, no `std` | 1579: inner digest 123, key pads 58, message 41, tag 81 | 111: tag 34 |
| HMAC-SHA-384 `new`, `update`, `finalize`, no `std` | 3111: inner digest 123, key pads 156, message 74, tag 88 | 2608: key pads 116, message 41, tag 1 |
| HKDF-SHA-256, no `std` | 402: T2 42, T3 50 | 119: none |
| HKDF-SHA-384, no `std` | 4538: ikm 25, T2 74, T3 88, PRK pads 358 | 2628: PRK pads 188, PRK 1 |
| HKDF-SHA-256, `std` | 313: T2 25, T3 43 | 155: T3 18 |
| ECDSA P-384 sign, portable, no `std` | 5771: K2 pads 188, V2 74, k 94 | 4570: K2 pads 94, V2 41, k 47 |
| ECDSA P-384 sign, IFMA, no `std` | 3181: none | 3183: none |
| `pq::setup_sender`, no `std` | 15499: key 158, base_nonce 30, exporter 326, secret pads 264 | 14280: key 158, base_nonce 30, exporter 238, secret pads 94 |
| `pq::setup_receiver`, no `std` | 16402: ML-KEM decapsulation key 1522, P-384 key 41, z 25, shared secret 17, key 58, base_nonce 15, exporter 203, secret pads 264 | 7687: key 58, base_nonce 15, exporter 115, secret pads 94 |
| `pq::seal_in_place`, no `std` | 17638: key 92, base_nonce 25, exporter 203, secret pads 264 | 16361: key 84, base_nonce 20, exporter 115, secret pads 94 |
| `pq::open_in_place`, no `std` | 15398: ML-KEM and P-384 keys 1563, z 25, shared secret 1, key 58, base_nonce 20, exporter 162, secret pads 264 | 6669: key 58, base_nonce 15, exporter 74, secret pads 94 |
| `pq::setup_sender`, `std` | 26875, to 31.9 KiB: key 342, base_nonce 30, exporter 240, secret pads 11 | 7889, to 10.6 KiB: key 68, base_nonce 15, exporter 123 |
| `pq::setup_receiver`, `std` | 19657, to 27.2 KiB: ML-KEM and P-384 keys 1563, z 25, shared secret 17, key 240, base_nonce 10, exporter 76 | 4341, to 7.0 KiB: key 68, base_nonce 10, exporter 82 |
| `pq::seal_in_place`, `std` | 24574, to 30.2 KiB: key 342, base_nonce 55, exporter 168 | 3339, to 3.5 KiB: none |
| `pq::open_in_place`, `std` | 18920, to 27.6 KiB: ML-KEM and P-384 keys 1563, z 25, shared secret 1, key 240, base_nonce 40, exporter 76 | 7: none |

`Suite::CNSA` throughout: MLKEM1024-P384, HKDF-SHA384, AES-256-GCM, a
64-byte message. The named secrets were the recipient's seed, its
expansion (ML-KEM's d and z, the P-384 key, the first 1536 bytes of the
ML-KEM decapsulation key), the encapsulation seed, both KEMs' shared
secrets and the combined one, the key schedule's `secret`, `key`,
`base_nonce` and `exporter_secret`, and the plaintext. The seeds, the
component shared secrets and the plaintext were found in neither build,
before or after. `seal` and `open`, which allocate, measure as
`seal_in_place` and `open_in_place` do.

With the RFC 6979 helper in `ic-ec/src/nist/ecdsa.rs` finishing through
`finalize_in_place` and rekeying with `rekey` -- two lines, measured in a
copy of the tree and not part of this change -- the portable P-384 row
falls to 3223 key-dependent bytes with no V or K left. The helper and
the nonce are since fixed ("Residue follow-ups").

### What is left, and why

- **The caller's moved-from state.** A caller that moves a keyed `Hmac`
  into the public `finalize` keeps the original in its own frame; that is
  the HMAC rows' message and tag windows, which are the harness's own.
  Calling `finalize_in_place` through the internal trait, or cloning the
  keyed state and finishing the clone in place, leaves none.
- **`Mac::new`'s keyed state, returned by value**, **HKDF-SHA-256's last
  block with `std`** and **the HPKE context**, left here, are fixed
  ("Keyed in place"); `new` returns by value; use `new_in`.
- **ECDSA's helper**, left here, is fixed ("Residue follow-ups").
- **Field and compression temporaries.** Residue checks: see the tests.

### Checks

`ic-kdf/tests/no_std_residue.rs` runs HKDF-SHA-256 and HKDF-SHA-384
without `std` on a painted stack and fails on any eight-byte run of the
input keying material or any output block, and for SHA-256 the PRK, as
bytes or as schedule words; `scripts/check.sh` runs it optimised as well.
Break-checks: dropping the wipe of `T(i)` leaves T3 (both hashes, debug and
release); finishing by value leaves T2 (both in release, SHA-384 in
debug); inlining the key's XOR again leaves the PRK (SHA-256, release).
`ic-mac`'s `rekey_and_finalize_in_place_agree_with_new_and_finalize`
compares `rekey` and `finalize_in_place` against `new` and `finalize` for
six digests, three keys and three messages; rekeying without resetting the
outer state fails it. The SHA-2 vectors and the backend comparison cover
`finalize_into`: leaving the buffer unzeroed after the first of two
padding blocks fails the comparison.

`ic-hpke/tests/stack_scrub.rs` checks, with `std`, that `Suite::CNSA`'s
`setup_sender`, `setup_receiver`, `seal_in_place` and `open_in_place`
leave no byte that depends on the encapsulation randomness or the
recipient's key between 1 KiB below the caller (6 KiB for the setups,
whose own frames hold the returned context in a debug build) and 1 KiB
short of the scrub. Without the scrub each operation leaves 9 to 19
thousand such bytes there, to 31 KiB down, in debug and release.

### Speed

The harness's binaries from the base (855725a) and this tree, alternating
which ran first, six rounds with `std` and two runs of six and eight without,
each figure the median of the rounds' best-of-batch times, on the Zen 5 used
throughout, which another agent's builds shared. With `std`: HKDF-SHA-256
(42 bytes) 0.494 us before and 0.416 after, HKDF-SHA-384 (112 bytes) 3.35
and 2.30, since expand now keys once per call rather than once per block;
HMAC-SHA-384 over 64 bytes 0.82 and 0.71, `new`-`update`-`finalize` 0.75
and 0.67; HMAC-SHA-256, SHA-256 and SHA-512 at parity; ECDSA P-384
signing 40.6 and 38.7 us, HPKE `seal_in_place` 108 and 105, `open_in_place`
120 and 119, which include the new 32 KiB scrub: parity. Without `std`
(the portable SHA-2), HKDF 0.84x and 0.80x, HMAC-SHA-384 0.90x; P-384
signing and HPKE at parity. SHA-256's medians over short messages landed
either side of parity in the two runs (1.08x, then 0.95x); over 8 KiB they
were 1.035x and 1.077x, inside a spread of 21 to 30 us in each: not
separable from the noise here, and worth a quieter A/B.
  copies and spilled counters; each would need its loops read. (Now
  probes: "The NIST curves' whole multiplications, probed".)

## The NIST curves' whole multiplications, probed, 2026-12-06

"P-384's whole multiplication on MULX/ADX, probed" left three whole
multiplications by a secret scalar without a probe: P-256's on MULX/ADX
(`p256_x86::mul_scalar`), the two on AVX-512 IFMA (`ifma::mul_scalar`, P-256
and P-384), and the generic windowed one (`Point::mul_scalar_generic`), which
P-256 and P-384 run wherever neither assembly path applies: on aarch64 and
every other target, and on x86-64 without BMI2 and ADX. All three are probes
now. Reading them found one leak of the scalar into dead stack, fixed below,
and nothing secret-dependent in the control flow.

### The probes, and the builds they are read in

- `ct_p256_mul_scalar` is `p256_x86::mul_scalar_unchecked`, split off from
  `mul_scalar` as P-384's was: `mul_scalar` is now its CPU check and a
  call. Read in the BMI2+ADX build (`X86_ADX_BUILD`), as `ct_p384_mul_scalar`.
- `ct_p256_ifma_mul_scalar` and `ct_p384_ifma_mul_scalar` are
  `ifma::mul_scalar_unguarded`, the multiplication inside its two guards,
  with the vector clear (`Cleared`) and without Intel's MCDT guard, whose two
  branches are on the CPU's `MCDT_NO` and on MXCSR as the caller left it.
  `mul_scalar` is now the guards and a call, inlined; the locals drop before
  the guards as they did. The probe holds no `Ifma` token and makes one, as
  the kernel probes call the kernels unchecked.
- `ct_p256_mul_scalar_generic` and `ct_p384_mul_scalar_generic` are
  `Point::mul_scalar_generic` on each curve, in the default build of every
  64-bit target (`NIST_64`).

The build the IFMA probes are read in. They choose IFMA at run time, by
CPUID, on any build (`avx512::ifma`); no `cfg` they compile under names an
AVX-512 feature. What a build's features do decide inside them is the `Fp`
arithmetic -- the conversion out of lanes, the complete addition of the last
digit -- which `has_adx` selects, and every CPU with IFMA has BMI2 and ADX.
So they are read in the BMI2+ADX build, beside the MULX/ADX ones, where that
arithmetic is the assembly such a CPU runs. As a check, not kept, all four
were also built and read once with BMI2, ADX, AVX2, AVX-512F, -DQ, -VL and
IFMA all on: no failure, the same counts of loops, and fewer copies (2, 2,
1 and 4), since LLVM then inlines the smaller ones as `zmm` moves. That
build compiles the Rust around the kernels as no released binary does, so
the audit does not read it.

### What the probes found

**The scalar in the recoding's dead frame (fixed).** `signed_digits_w`,
which every windowed NIST multiplication calls first -- the generic one,
both MULX/ADX ones, the three IFMA ones, a prepared key's comb and the
generator table -- returned the digits by value. Called from that many
places it is compiled out of line, its length a parameter, and its frame
held the secret scalar twice: as little-endian words, built in place
(`orq %r10, (%rsp,%rdi,8)`, 80 bytes from `(%rsp)`), and as its signed
digits (`movb %dil, 80(%rsp,%rdx)`, 133 bytes), which it then copied to the
caller (`leaq 80(%rsp), %rsi; movl $133, %edx; callq
*memcpy@GOTPCREL(%rip)`) and returned (`addq $216, %rsp; ...; retq`) with
neither cleared. That is the `ic-ec` library itself, release, with `std`,
at 855725a; the probe build compiled it the same way. The callers had held the digits in a
`Secret` since "The scalar and the entry in the multiplications' frames",
but that wipes the caller's copy, not this one. In a build with `std` the
stack scrub that ECDH and ECDSA run on return clears it; without `std`, and
in every other caller (the OPRF's evaluation, `Point::mul_scalar` called
directly), the private key or the signing nonce stayed in dead stack below
the caller until something overwrote it. Whether later calls at that depth
always did was not measured; the stores are in the compiled code, and
nothing cleared them.

Now `signed_digits_into` writes the digits into the caller's slot -- every
caller passes its `Secret` -- and holds the words in a `Secret` of its own,
wiped as it returns: ten `movq $0` (x86-64; `str xzr` on aarch64) after the
recoding, no copy. `signed_digits_w` remains, returning a value, for the
public scalar of `gentable::mul_vartime` and the tests.

`STACK_CLEAN` does not hold the recoding: it builds the words by an index
into its frame, `orq %r11, -88(%rsp,%r10)` on x86-64 and `str x13, [x10,
x15]` on aarch64, and the check cannot place an indexed store. A probe of
it under `STACK_CLEAN` was tried here and dropped: it passed with the
words' guard removed, because the check did not see the `orq` at all (next
section). What guards the wipe is the reading above and the multiplications'
`Secret` drop counts, which count the words' guard.

**Three branches and a loop shape on public values, gone from the library
rather than excused**, as before:

- `ifma::Pair::wipe` iterated `self.v.iter_mut().flatten()`, which compiled
  to a loop over pointers testing the inner iterator's state (`testq %rbx,
  %rbx; je`, `cmpq %rax, %rbx; jne`, `testq %rcx, %rcx; je`, `jmp` back):
  addresses in the frame, but branches the rules cannot tell from branches
  on values. It is now one loop over both sets' vectors as one slice
  (`as_flattened_mut`); the same stores. Two other forms passed the audit
  and measured slower: nested loops, P-384's signing on IFMA about 15%,
  and one loop per set, P-256's ECDH on IFMA about 40% (below).
- `Point::mul_scalar_generic`'s digit loop, `for i in (1..n - 1).rev()`,
  compiled on aarch64 to a test of `i + 1` in another register (`add x8,
  x21, #1; cmp x8, #2; b.hi`), which the aarch64 counter rule does not read.
  A `while` that decremented first compiled the same. It now steps its
  counter last and tests it against zero, `subs x21, x21, #1; b.ne`; the
  same digits in the same order.

### One rule, for reviewers

**"Spilled counters" reads a one-operand multiply as a read.** P-384's
generic field product and square, out of line in
`ct_p384_mul_scalar_generic`, and the scalar's conversion out of Montgomery
form, each keep their row counter in a stack slot (`movq %rcx, -8(%rsp)`,
the red zone; `112(%rsp)` in the probe's own body) and take multiplicands
from the frame with one-operand `mulq`, `mulq -24(%rsp)`. `_writes_slot`
took any instruction whose last operand names the stack as a store there,
as wide as a vector store, so every `mulq` from the frame cleared the slot's
claim to the counter and the loop failed. A one-operand `mul` or `imul`
reads its operand and writes rdx:rax; it is now read as storing nothing.
Any other one-operand instruction naming the slot (`inc`, `neg`, `not`,
`dec`, `shl`, `set<cc>`) still overwrites it.

`SpilledCounterTests` tests it both ways: the product's row shape passes
with `mulq` and `imulq` reading the frame, the counter's own slot among
them; the same row with each of those six instructions in the `mulq`'s
place fails; and a real store into the counter's slot -- a move of eight,
four or one byte, or a vector -- among the same multiplies still fails.
Three mutations of the change each fail a test: the exemption removed,
every one-operand instruction exempted, and the pattern matching any
mnemonic; any mnemonic with any operand count, and every instruction taken
as a read, fail the real-store test too.

**"Spilled counters" may start from the slot.** SHA-512's two-block
kernel (`ct_sha512_avx2_bmi2_compress2`, added 2026-12-07) keeps its second
loop's offset into the `W + K` area only in a stack slot: stored there
before the loop, its register reused at once, reloaded into whichever
register is free for each address (and once stored back from it), then
reloaded, stepped, stored and compared at the bottom. The dataflow assumed
the register held the counter on entry to the header, which here it does
not, and tracked only that one register, so the store back from another
lost the slot. It now also tries the other start, the slot holding the
counter and no register, and requires every back edge to hold at least what
the start assumed; and it tracks every register that holds the counter, so
a store from one keeps the slot. What may reach the branch is still only
what the slot or the register started with, stepped by constants. No other
probe's excused counts changed. `SpilledCounterTests` tests it both ways:
the kernel's shape passes; a value stored back in the counter's place, the
stored-back register changed or loaded from another slot first, the slot
overwritten before the bottom reload or after the compare, the reload
removed or halved, each fail. Three mutations of the change each fail a
test: the slot start removed, any register's store taken to keep the slot,
and the back edge's slot not required.

**The counter's start and bound, for reviewers.** The counter rule on
x86-64 now requires a constant (or argument-register) start and bound, and
refuses slots whose address escapes. Nothing in the library was found to
exploit the gaps this closes. A forward dataflow over each function body
(`X86Body._frame`) gives every general-purpose register, every eight-byte
stack slot stored whole, and the flags, an origin: constant; argument, from
a register that holds a public value on entry; or other. Register arithmetic
unions its inputs, and a `cmov`, `set<cc>` or `adc` adds the origin of the
flags it reads. On every edge into the loop from outside it, the counter --
in its register, or in its slot where the loop starts from the slot -- and
a two-register `cmp`'s bound must be constant or argument. The argument
allowance is narrow: a probe's own parameters are public only where
`X86_PUBLIC_ARGUMENTS` names them, and the entries are `exp_bits`, rcx, of
the three IFMA exponentiation probes, whose window loop runs
max(1, ceil(exp_bits / 4)) times, and the same `exp_bits` of
`ct_rsa_ifma_pow2_1024`, passed on the stack (below, "A public parameter on
the stack"); a function the probe calls gets, per
argument, the union of what every call reaching it passes, iterated
to a fixed point, so `signed_digits_into`'s length is constant where its
callers pass `movl $32` or `movl $48`. A slot's value is followed only while
nothing may have written it. The dataflow follows the stack pointer (a new
epoch at each `andq $imm, %rsp`), a lower bound on values stepped from
constants, and which registers hold an address in the frame. Each store is
placed: `off(%rsp)` exactly, an index from its lower bound up or anywhere,
through a register holding a frame address likewise, an exchange into both
its operands; a store through a pointer stepped in a counted loop -- one
edge back, a `jne` on a counter stepped once each time round from an
immediate to a bound it meets exactly -- between the pointer's start and its
value after the last iteration. A call to a Rust function in the file is
read for what it stores through each argument register, placed relative to
the address passed; `memcpy` and `memset` write their constant length. Any other address
passed to a call, stored to memory, or passed to a function that may keep
it, escapes, and a slot at or above an escaped address is neither followed
nor accepted as the counter's.

Inventory, by an independent scan of the saved probe assembly before the
change: on `x86_64-unknown-linux-gnu` and `x86_64-linux-android`, 192
excused counter loops start from a constant, 4 from an argument (the
recoding's length, a constant at every call) and 3 from `exp_bits` through
its spill and clamp; on the BMI2+ADX build 20 and 8, the 8 the same length.
No excused loop started from a value loaded from memory, and the bounds of
the two-register compares were constants or that length. Every probe's
excused counts are the same before and after, on every target. One probe
needed the rule made more precise, never an excuse: `ct_rsa_ifma_pow_2048`
spills `exp_bits` at `704(%rsp)`, above the context at `8(%rsp)`, then
converts the base into the context in a loop of 39 stores through a stepped
pointer, and passes the context's address to `rr`, `mul_raw` and `leave`.
Placed from the pointer's start up, the loop's stores reached the slot, and
taken as an escape, so did the calls; with the counted-loop bound and the
callees' stores placed (all below it), the slot is intact at its
reload.

`CounterStartTests` and `SpilledCounterTests` test it both ways. Refused: a
counter or bound loaded, loaded on one path, plus a load, from an argument
not named, never written, from a vector register, a call's result, `cmov` or
`setb` on flags from memory, `jrcxz` on a loaded rcx; a named parameter
loaded through, or its spill slot stored over or its address stored; a
callee's loop on a loaded value at any of its calls. For the slot shapes,
started from a loaded value (the review's case), an argument or a register
the caller left; and the slot reached by `xchg` either way round, by its
address passed to a call outside the file or to a function storing through
it, by a lower address stepped up to it, by its address stored to memory or
taken after the loop, by a copy of rsp, by an index from rsp unknown or
negative. Accepted: constants, arithmetic on them, a choice between
constants on public flags, the named parameter spilled and clamped, a frame
pointer, an index that only grows from above the slot, an address above it
passed out, and a function that only reads, or stores only below, through
the slot's address; a counted loop that stops short of the slot. Refused
besides: the same loop counting far enough to reach it, never meeting its
bound, from a loaded start, or with its pointer stepped twice or loaded.
Fourteen mutations, each tightening and each precision reverted in turn,
each fail a test.

**A public parameter on the stack, 2026-12-08.** `ct_rsa_ifma_pow2_1024`
(both CRT halves of RSA-2048 in one window loop, `pow2_fixed::<24>`) takes
`exp_bits` as its seventh parameter, so on x86-64 it arrives on the stack,
not in a register, and `X86_PUBLIC_ARGUMENTS` could not name it. Once the
integration branch put this probe under the tightened start-and-bound
check, its window loop failed (`jne .LBB512_5` on both x86-64 targets).
The probe is `jmp pow2_fixed`, and in `pow2_fixed`:

```
movq    10896(%rsp), %rcx     # exp_bits, 8(%rsp) on entry: 10888 of frame
cmpq    $4096, %rcx           # exp_bits.min(64 * MAX_LIMBS)
movl    $4096, %eax
cmovbq  %rcx, %rax
movq    %rax, 16(%rsp)
...                           # each half into its domain, exponents masked
movq    16(%rsp), %rcx        # max(exp_bits.div_ceil(4), 1)
movq    %rcx, %r14
shrq    $2, %r14
leaq    1(%r14), %rax
cmpq    $1, %r14
adcq    $0, %r14
testb   $3, %cl
cmovneq %rax, %r14
.LBB512_5:                    # the window loop
movq    %r14, 16(%rsp)        # spilled across the products
...
movq    16(%rsp), %r14
decq    %r14                  # i -= 1
...
testq   %r14, %r14
jne     .LBB512_5
```

The count is a function of `exp_bits` alone, as in `pow_fixed`, never of
the exponents' values, which reach only `select`. The private operation
passes `crt.half_bits + 64`, bits(p) + 64, public with the key's size
(`blinded_pow2`). Two changes make the rule see it, and nothing else:

- `X86_PUBLIC_ARGUMENTS` names a stack parameter as its eight bytes on
  entry, `8(%rsp)` the first, and `ct_rsa_ifma_pow2_1024` names
  `exp_bits` so (as, since "The dual IFMA exponentiation at 1536 and 2048
  bits", do `ct_rsa_ifma_pow2_1536` and `ct_rsa_ifma_pow2_2048`). The dataflow starts the slot as "arg"; a call or tail
  jump passes on, as the callee's stack arguments, the public slots at and
  above the stack pointer (the caller's `0(%rsp)` is a callee's `8(%rsp)`
  across a call, its own `8(%rsp)` across a tail jump), united over every
  call as register arguments are; one not passed public is "other", and so
  is one whose address, or an address below it, the call is also passed in
  a register, through which the callee could write it.
- An address that escapes is taken to reach every slot above it. One below
  the return address points into an object of the function's own frame,
  and compiled code does not derive a pointer past the end of the object
  it points into, so it no longer counts against a stack argument.
  `pow2_fixed` needs this: `black_box(&mut w[0].exp)` stores the address
  of `5528(%rsp)` to `8(%rsp)` before `exp_bits` is read. An address that
  is not placed, in another epoch, or at or below the slot itself, still
  counts.

Every other probe's excused counts are unchanged on both x86-64 targets,
read from the same assembly with the checker before and after;
`ct_rsa_ifma_pow2_1024`'s counter loops go from 10 to 11, what the
checker of the branch that added the probe excuses on that assembly, under
its ceiling of 12. `CounterStartTests`
accepts the shape through a tail jump and passed on by a call, and refuses
it with the entry removed, in a probe that does not name it, read one
slot higher or at the return address, stored over or its address
escaping before the read, after an unplaced frame address escapes or the
stack is realigned, and passed by a call from a load, one slot off, or
with its address in rdi.
Break-checks, each restored: the entry removed fails `check-ct` on the
probe again on both targets and fails the accept test; the escape
refinement removed, the call's offset ignored, or stack arguments not
passed on, each fail the accept test; the refinement widened to any frame
address fails three refusals; the call's address arguments ignored fails
the refusal with its address in rdi.

**`STACK_CLEAN` sees arithmetic into the frame.** On x86-64 it counted a
store only from a move or a `set<cc>`, so `orq %r11, -88(%rsp)` -- the
recoding's words, built a byte at a time -- was not a store to it at all;
and its memory pattern required a scale with an index, so `-88(%rsp,%r10)`
was not memory to it either. Both are stricter now: arithmetic with a
memory destination in the frame (`add`, `sub`, `and`, `or`, `xor`, `adc`,
`sbb`, the shifts and rotates; one-operand `inc`, `dec`, `neg`, `not`) is
a store and never a clear, exempt only with an immediate source, as a
move's constant is; an index with or without a scale fails as indexed.
`_writes_slot` keeps its own widths. `StackResidueTests` tests it both
ways; four mutations each fail a test: the arithmetic ignored, the scale
required, a zero register's `or` taken as a clear, the one-operand forms
ignored.

`AdxBuildProbeTests` now requires all four probes in the BMI2+ADX build,
each with ceilings, and each missing one by name.

### Ceilings

Each read in the assembly, rustc 1.100.0; the full reasons are beside each
in `check-ct.py`.

- `gentable::signed_digits_into`, out of line in every build here, is three
  loops in each probe that reaches it: the bytes into words in pairs (`addq
  $-2; jne`) with the odd one's exit (`cmpq $1; je`), and the windows,
  counted from the length (`cmpq %rcx, %rsi`). `ct_p384_mul_scalar` rises
  from eight loops to nine for that, and falls from twenty copies to
  nineteen: the 133-byte digit copy is gone, and the identity's copies into
  the multiples are fifteen.
- `ct_p256_mul_scalar`: six loops (the recoding's three, the multiples
  `addq $2; cmpq $13; jb`, the digits `decq; cmpq $2; ja`, the window read's
  sixteen entries) and one copy, the sixteen multiples into the window (1536
  bytes).
- `ct_p256_ifma_mul_scalar`, `ct_p384_ifma_mul_scalar`: six and seven loops
  (the recoding's three, the digits, the wipe of the window, the scan's
  sixteen entries; on P-384 also `Fn::from_mont`'s six words) and five
  copies each (memsets of the spill space, fifteen window entries and the
  accumulator pair; two memcpys of one lane vector).
- `ct_p256_mul_scalar_generic`: five loops on x86-64 (the recoding's three,
  the digits `decq; jne`, the window read) and four on aarch64, where the
  bytes become words in one loop. `ct_p384_mul_scalar_generic`: eight and
  six, adding the scalar's conversion and the field's product, and on
  x86-64 the square, out of line; and on x86-64 42 copies of one 144-byte
  point through memcpy's GOT entry, the accumulator through each formula.

No branch on a secret, no secret-indexed copy, no division in any of them.

### Break-checks

Each probe was broken in the library by a branch on the digit, `if
digits[i] != 0` around the doubling (MULX/ADX, IFMA) or the addition
(generic), audited, and restored: each failed at that branch, `je` and the
`jmp`s around it on x86-64, `cbz w20` on aarch64 -- `ct_p256_mul_scalar`,
`ct_p256_ifma_mul_scalar` and `ct_p384_ifma_mul_scalar` in the BMI2+ADX
build, both generic probes on x86-64 and aarch64.

### Speed

Parity. 855725a against this, fat LTO, best of five batches of 200, ten
rounds alternating, medians in microseconds, on one x86-64 CPU with BMI2,
ADX and AVX-512 IFMA. The default build runs P-256's and P-384's ECDH on
IFMA; `--cfg ic_no_avx512` on MULX/ADX. The generic multiplication and the
recoding are measured through secp256k1 and brainpoolP384r1, which run
them on every CPU; this one cannot take P-256 or P-384 to it.

| | default, before | after | `ic_no_avx512`, before | after |
|---|---|---|---|---|
| ECDH P-256 | 24.0 | 24.4 | 30.0 | 29.8 |
| ECDH P-384 | 72.3 | 76.0 | 102.5 | 104.0 |
| ECDH secp256k1 | 81.3 | 82.8 | 81.6 | 82.7 |
| ECDH brainpoolP384r1 | 293.6 | 301.4 | 290.3 | 293.3 |
| ECDSA sign P-256 | 7.7 | 8.2 | 8.9 | 9.1 |
| ECDSA sign P-384 | 42.5 | 39.8 | 47.6 | 48.2 |
| ECDSA sign secp256k1 | 32.2 | 31.7 | 32.7 | 33.0 |

Every difference is inside the spread of its own runs (P-384's ECDH on
MULX/ADX: 95.8 to 112.9 before, 98.9 to 122.7 after), and the three that
leaned slower in the default build did not repeat: a second run of it gave
ECDH P-256 23.9 and 23.8, P-384 72.4 and 72.1, signing P-256 7.9 and 7.8. The `Pair::wipe`
forms above that did not ship were not: with nested loops P-384's signing
on IFMA measured 38.1 before and 44.2 after, in three runs; with one loop
per set P-256's ECDH on IFMA measured 24.7 and 35.6, in three runs. Each
passed the audit; neither shipped.

### Left

- The CPU checks themselves: `mul_scalar`'s `has_adx()` in P-256's and
  P-384's MULX/ADX paths, and `Ifma::get` with the MCDT guard on the IFMA
  ones. With `std` each is a load of a cached answer and a branch on it, the
  same for every call; the probes start inside them.
- A prepared key's comb (`Comb::mul_generic`, `ifma::comb_mul`) and the
  generator table (`gentable::mul_generic`, `p256_x86::table_mul`,
  `ifma::table_mul`) are probed by their steps, not whole.
- `STACK_CLEAN` is not applied to the whole multiplications, nor to the
  recoding, whose indexed stores it cannot place. Residue checks: see the
  tests.

## Keyed in place, 2026-12-06

"HMAC, SHA-2 and HPKE residue" left three things, each a value returned
by value: `Mac::new`'s keyed state (for HMAC-SHA-384, the key XOR the
pads), the SHA-NI HMAC finish's `Option<[u8; 32]>` (HKDF-SHA-256's last
block, with `std`), and the HPKE context, carried out of the key schedule
with its AES-256-GCM key setup, itself returned by value from
`Aes256Gcm::new`. This change builds each of them where it is kept.

### What changed

- **New API, all provided methods; nothing existing changes.**
  `Mac::new_in(slot: &mut Option<Self>, key) -> Result<&mut Self>` keys an
  instance where `slot` lies, and `Mac::finalize_in_place(&mut self)`
  finishes it without moving it (the internal trait gains both, and
  `finalize_into(&mut self, out)`, which writes the tag into `out`).
  `Aead::new_in(slot, key)` does the same for an AEAD. The defaults store
  what `new` returns, so every implementation has them and gives the same
  instance. `ic_core::WipedSlot<T>` is an `Option<T>` whose bytes are
  overwritten when it drops, after a return value taken from it with its
  `take` has been written; `take` is `#[inline(always)]`, so that even an
  unoptimised build moves the value with one copy in the caller's frame
  rather than through `Option::take`'s chain of calls.
  `ic_hash::hmac_sha256_finish_into` writes the SHA-NI HMAC tag into the
  caller's 32 bytes.
- **HMAC** implements `new_in` by storing two fresh states in the slot and
  absorbing the pads into them there (out of line for the 1024-bit-block
  digests, as before). `finalize_into` uses the SHA-NI finish's
  `finish_into` where there is one, and otherwise copies the tag and wipes
  it. `hmac_sha256_finish` wipes its local tag before returning.
- **HKDF** keys its MAC in `expand`'s frame with `new_in` and finishes each
  block straight into its wiped `previous` buffer with `finalize_into`;
  there is no `T(i)` local any more. **PBKDF2** and **KBKDF** key with
  `new_in` too.
- **AES.** The portable schedule, the AES-NI `Keys` and the ARMv8 `Keys`
  each gain a `zeroed()` and an expansion into an existing value
  (`expand_into`, `load_into`), and `Aes*::key_in_place` expands into the
  instance where it lies; `new` is `unkeyed()` plus `key_in_place`. Round
  keys are still wiped on drop: the `Drop` impls are unchanged.
- **AES-GCM** implements `new_in`: the cipher is stored unkeyed, keyed in
  place, and on x86-64 the GHASH table (`HashKey`, 1.5 KiB of `H`'s powers)
  is computed into its slot (`HashKey::new_in`) under the vector-register
  clear. `J0` is derived into the caller's block and wiped with the counter
  block at the end of every invocation: for HPKE the first nonce is the
  base nonce. `HashKey`'s drop wipes each table in a loop of its own: the
  chained iterator it used built its state in `ymm1`, and the AES-NI
  vector-residue test passed only because the struct's padding happened to
  hold the same word (`[2, pointer]`, public: a tag and an address).
- **ChaCha20-Poly1305** implements `new_in` by copying the key into the
  slot.
- **HPKE.** The key schedule (`key_schedule_into`) stores the context
  unkeyed in a slot and writes the base nonce, the exporter secret and the
  AEAD's keyed state into it; the AEAD key goes through a wiped local. The
  DHKEM suites' `key_schedule` moves the context out of a `WipedSlot`.
  `pq::seal_in_place` and `open_in_place` build the context in their own
  frame and never move it. `pq::setup_sender`, `setup_sender_derand` and
  `setup_receiver` build it in a `WipedSlot` inside `in_slot`, move it into
  the return value, and with `std` scrub the stack from a guard
  (`ScrubOnDrop`) that drops last, after the return value is written, so
  that `in_slot`'s frame is cleared too and the setup's own frame holds no
  copy. Without `std` `in_slot` is inlined; scrubbing after the return
  rather than before it is what makes the unoptimised build pass
  `stack_scrub.rs`, whose setups' frames grew to 20 KiB of moves otherwise.
- **The first nonce in AES-GCM.** For HPKE the first message's nonce is
  the base nonce, a secret. Two loops kept part of it in a register the
  Windows x64 convention makes callee-saved (`xmm6` to `xmm15`, `rbx`,
  `rsi`, `rdi`, `rbp`, `r12` to `r15`) across a call, and each callee that
  used the register saved it in its frame, which nothing wiped. On the
  AES-NI path `J0` was loaded once and kept in `xmm6` across the calls that
  follow (three saved copies); it is now loaded with a volatile read at
  each use (`gcm_x86::load`), which LLVM cannot merge into one long-lived
  load, and `Counter`, the running counter block, is wiped on drop.
  `core::hint::black_box` there, tried first, stopped `probe_short`
  inlining into its probe, so that the probe's round count and lengths
  were no longer constants and `scripts/check-ct.py` failed it. On the portable path, without `std`, the CTR loop kept
  the counter block's first eight bytes in `rbx` across each
  `encrypt_blocks` call; it now reads the block through `black_box` each
  time. Neither changes what is computed.

### Measured

The method of "HMAC, SHA-2 and HPKE residue", the harness from 61d5e3b
extended: windows are eight-byte runs of a named secret found for one of
the two secrets, in the forms listed there. x86-64 (Zen 5), AVX-512.
"Dropped in place" means the harness lets the returned context drop where
it lies rather than moving it into `drop`, which is a copy of the
harness's own.

| Operation, build | Before (61d5e3b): kd, named | After: kd, named |
| --- | --- | --- |
| HKDF-SHA-256 (42 bytes), no `std` | 119: none | 56: none |
| HKDF-SHA-384 (112 bytes), no `std` | 2628: PRK pads 188, PRK 1 | 130: none |
| HKDF-SHA-256, `std` (SHA-NI) | 155: T3 18 | 34: none |
| HKDF-SHA-384, `std` | 2557: PRK pads 188, PRK 1 | 107: none |
| HMAC-SHA-384 `new_in`, `update`, `finalize_in_place`, no `std` | (`new`: 2552, key pads 116) | 130: none |
| HMAC-SHA-384 `new_in`, ..., `std` | (`new`: 2481, key pads 116) | 107: none |
| AES-256-GCM `new_in` and a 64-byte seal, no `std` | (`new`: 2061: H 18, key 9) | 1729: none |
| AES-256-GCM `new_in` and the seal, `std` | (`new`: 6356: H 40, key 194) | 68: none |
| `pq::setup_sender`, dropped in place, no `std` | 11738: key 83, base_nonce 15, exporter 115, secret pads 94 | 11199: none |
| `pq::setup_receiver`, dropped in place, no `std` | 7115: key 33, base_nonce 5, exporter 33, secret pads 94 | 5314: none |
| `pq::seal_in_place`, no `std` | 16366: key 84, base_nonce 20, exporter 115, secret pads 94 | 14535: none |
| `pq::open_in_place`, no `std` | 6560: key 58, base_nonce 15, exporter 74, secret pads 94 | 4471: none |
| `pq::setup_sender`, dropped in place, `std` | 5657: key 34, base_nonce 5, exporter 41, secret pads 18 | 1665: none |
| `pq::setup_receiver`, dropped in place, `std` | 15: secret pads 9 | 7: none |
| `pq::seal_in_place`, `std` | 3339: none | 3339: none |
| `pq::open_in_place`, `std` | 7: none | 5: none |

The `pq::seal_in_place` and `open_in_place` rows without `std` are after
the nonce change above; the rest were measured before it, and it does not
change them (`std` rows remeasured: unchanged).

### Usage

`Mac::new` and `Aead::new` return by value; use `new_in` to key in place.
The library's own callers have moved. The claims here are for optimised
builds; residue checks: see the tests below, which say which checks run
unoptimised.

### Checks

- `ic-kdf/tests/no_std_residue.rs` now looks for the PRK and the PRK XOR
  either pad for both hashes, and runs with `std` too (optimised only).
  Keying HKDF with `new` again leaves the PRK pads as SHA-384 schedule
  words (release, no `std`); HKDF as at 61d5e3b leaves T3 with `std`.
- `ic-hpke/tests/no_std_residue.rs` (new) computes the key schedule's
  `secret`, key, base nonce and exporter secret by hand from the hybrid
  KEM's shared secret with HMAC, checks them against the library (a seal
  under the key and base nonce, an export), and fails on any eight-byte run
  of the secret, its pads, the key, the base nonce or the exporter secret
  after
  `setup_sender_derand` (optimised only), `seal_in_place` and
  `open_in_place`. Keying HPKE's AES-256-GCM with `new` again leaves the
  key; building the context in a plain `Option` instead of a `WipedSlot`
  leaves the key and the exporter secret after the setup.
- `ic-hpke/tests/stack_scrub.rs` passes unchanged; scrubbing before the
  context is moved out, as the first version of this change did, fails it
  in a debug build (17 KiB of secret-dependent bytes below the caller).
- `ic-mac`'s `keyed_in_place_matches_new` compares `new_in` with
  `finalize_in_place`, and `finalize_into` into ten bytes, against `new`
  and `finalize` for all eight HMACs and five key lengths; truncating the
  key in the large-state path fails it. `ic-cipher`'s
  `keyed_in_place_matches_new` does the same for AES-128/192/256-GCM and
  ChaCha20-Poly1305, rekeys a slot, and checks a refused key leaves the
  slot as it was; rekeying `key_in_place` wrongly fails it. The published
  vectors pin `new`, which is now `key_in_place` too.
- The AES-NI vector-residue test passes again without relaxing it (see
  `HashKey`'s drop above).
- AES-GCM's nonce, each path on a painted stack, sealing and opening 16,
  64, 200 and 1024 bytes and failing on any eight-byte run of the nonce,
  optimised only. `ic-kdf/tests/gcm_nonce_residue.rs` runs `Aes256Gcm`
  from a crate whose tests keep `ic-cipher` without `std`, so that without
  `std` it is the portable path and with `std` the AES-NI one. `ic-cipher`'s
  `no_path_leaves_the_nonce_in_dead_stack` runs the AES-NI path without the
  fused kernel and each fused kernel the CPU has. Break-checks: reading the
  counter block without `black_box` again fails the first without `std`
  (all four lengths); `gcm_x86.rs` as at b3b0b25 fails it with `std`, fails
  the second for each fused kernel, and fails the HPKE test's base-nonce
  search for `seal_in_place` and `open_in_place`. `ic-cipher`'s own unit
  test does not catch the portable change: its build has `std` through its
  dev-dependencies and inlines the portable path differently.
  `scripts/check.sh` runs all three optimised.

### Speed

The harness's binaries from 61d5e3b and this tree, alternating which ran
first, six rounds each with and without `std`, each figure the median of
the rounds' best-of-batch times (minimum to maximum in brackets), on the
Zen 5 used throughout, with another agent's builds sharing it. With `std`:
`Aes256Gcm::new` 0.420 us (0.393-0.466) before and 0.336 (0.308-0.370)
after, no longer copying the 2 KiB instance out; `pq::seal_in_place`
under `Suite::CNSA` (64 bytes) 126 us (123-133) and 105 (97-112),
`open_in_place` 140 (133-144) and 114 (104-125); HMAC-SHA-256 and -384, HKDF-SHA-256 and -384, SHA-2,
AES-256-GCM seal and open over 64 bytes and 8 KiB, and P-384 signing at
parity (0.94x to 1.02x, each inside the other's spread). Without `std`
every row lands between 0.92x and 1.04x with overlapping spreads: parity.
AES-256-GCM `new` there is 1.92 and 1.99 us (1.80-2.01 against
1.84-2.47), and its seal and open over 64 bytes 1.03x and 1.02x, inside a
spread of 22.6 to 29.5 us; no regression is separable from the noise
here.

The nonce change, measured the same way against b3b0b25 with a second
worktree, six alternating rounds per build (medians, minimum to maximum):
without `std`, the portable AES-256-GCM seal over 1 KiB 88.4 us
(75.4-115.8) before and 95.8 (71.7-102.5) after, open 83.7 (75.0-96.5)
and 93.5 (81.8-103.3); over 16 KiB seal 1500 (1309-1573) and 1579
(1301-1781), open 1424 (1392-1660) and 1475 (1260-1701); over 8 KiB the
same run gave 0.91x and 0.94x. With `std`, the final build (the volatile
`J0` read), two runs of six: seal over 1 KiB 0.95x and 0.97x, open 0.91x
and 0.98x; over 16 KiB seal 0.96x and 1.06x, open 1.11x (0.760 us,
0.706-0.974, against 0.843, 0.695-1.145) and 0.96x. Each spread overlaps
the other's, and the change adds one reload per block on the portable
path and a few instructions per call on the AES-NI one: parity, on a
machine another agent's builds shared.

## Residue follow-ups, 2026-12-07

Items earlier sections left open for builds without `std`, where nothing
scrubs the stack after an operation, measured again and closed. The
harness is the one of "Ed448, RSA and FFDH residue without `std`" and
"HMAC, SHA-2 and HPKE residue", extended to know each value searched for:
`ic-ec` without `std`, release with fat LTO, x86-64 Windows on the Zen 5,
64 KiB below the probe painted, each operation run twice with each of two
keys; "kd" counts the bytes from 1 KiB below the probe that differ between
the keys and agree between the runs, and a named value is found when any
eight-byte run of it, in any of the forms listed there, is in the image.

### ECDSA's nonce and RFC 6979's state

What signing left, at c51d841, without `std` (IFMA is the default build;
"portable" is `--cfg ic_no_avx512`, the portable multiplication, which
brainpoolP384r1 runs on every CPU):

| Curve, build | kd | Named |
| --- | --- | --- |
| P-384, portable | 4570 | the last `V`, 41 windows; the whole of `k`, as limbs |
| brainpoolP384r1 | 4794 | the last `V`, 41 windows |
| P-521, portable | 3894 | `k`, big-endian, 59 windows |
| P-521, IFMA | 3891 | `k`, big-endian, 59 windows |
| P-384, IFMA | 3183 | none |

With `std` signing scrubs on return, and nothing named was left before or
after. Three causes:

- **The RFC 6979 helper** (`rfc6979_nonce`) keyed each HMAC with
  `Mac::new`, whose returned state is a copy ("Keyed in place"), and
  finished each by value. It now keys one HMAC in place with `Mac::new_in`,
  rekeys that instance with `rekey` for each new `K`, and finishes each
  step straight into `V` or `K` with `finalize_into`. Alone, this removes
  the `V`s, but not P-384's `k`.
- **Decoding a scalar.** `Field::from_bytes`, through which the accepted
  candidate becomes the nonce, held the limbs in a `Secret`, but the
  conversion into Montgomery form below it kept its own copy of them in its
  frame (`mulq 48(%rsp)` in P-384's `to_mont`), which nothing wiped. The
  decoding is now an out-of-line call (`from_bytes_unscrubbed`), and
  `from_bytes` scrubs 1 KiB below its frame when it returns
  (`DECODE_SCRUB`, in either build; `ic_core::stack_scrub` needs no
  `std`). It is out of line so that the scrub reaches the conversion's
  frame and the callee-saved registers the decoding used are restored
  before the scrub saves them: scrubbing in the same frame left a P-521
  limb in the scrub's own save of `rdi`, even with 4 KiB scrubbed.
- **P-521's own multiplication** (`p521_58`), which "The scalar and the
  entry in the multiplications' frames" had not read, took the scalar's
  encoding as a temporary and returned its signed digits by value from
  `digits5`. Both are now held in a `Secret`; `digits5` writes into the
  caller's and keeps the scalar's words in one of its own.

After, without `std`: P-384 portable kd 3168, brainpoolP384r1 3355, P-521
3525 on either path, P-384 IFMA 3183, and nothing named on any of them;
with `std`, at most 2 key-dependent bytes and nothing named. For anything
else, residue checks: see the tests.

Checks:

- `ic-ec/tests/ecdsa_residue.rs` (new) transcribes RFC 6979 section 3.2
  from the specification, checks the transcription against the rule
  rather than a constant (the signature's `r` is the x coordinate of `kG`,
  computed as `k`'s ECDH public key), and fails on any eight-byte run of
  the private key, each `K` and each `K` XOR either pad, each `V`, or `k`,
  as bytes, reversed, or as four- or eight-byte words, after signing on
  P-256, P-384, P-521 and brainpoolP384r1. Optimised builds, with and
  without `std`.
- `ic-ec`'s `decoding_a_scalar_leaves_no_limbs_in_dead_stack` decodes a
  scalar on each curve on a painted stack and fails on any of its limbs.
- Break-checks, each without `std`: the helper as at c51d841 fails the
  first (brainpoolP384r1's second `K`, with its pads, and second `V`);
  `from_bytes` without the scrub fails the second on every curve, with and
  without `std`, and fails the first under `--cfg ic_no_avx512` (P-256 and
  P-384, the third `V` and `k`; P-521, `k`); `p521_58` as at c51d841
  fails the first (P-521, `k`). `scripts/check.sh` runs both optimised.

Speed, the harness's binaries from c51d841 and this tree, alternating which
ran first, ten rounds per build, medians of the rounds' best-of-batch times
(minimum to maximum in brackets), on the Zen 5. Without `std`, portable:
P-256 signing 42.9 us (42.2-58.2) before and 43.0 (41.8-56.7) after, P-384
195.8 (191.2-265.5) and 195.8 (190.5-266.0), brainpoolP384r1 243.4 and
243.9, verification 1.00x and 1.01x. With `std`, portable: P-256 signing
1.00x, P-384 0.99x, brainpoolP384r1 1.01x. With `std`, default build: P-256
0.99x, brainpoolP384r1 0.99x, verification 1.00x; P-384 signing measured
38.9 us (37.9-47.5) before and 32.6 (32.0-40.9) after, which nothing in
this change accounts for and which is not claimed. Parity.

### FFDH's private exponent

"Ed448, RSA and FFDH residue without `std`" left sixteen bytes of the
2048-bit private exponent, its two low words, about 45 KiB down, after
each of FFDH's three operations, untraced. The copy came from decoding
it: `pow` took the exponent from `Uint::from_be_bytes`, whose `Option` was
moved into the variable, and on x86-64 Windows LLVM made that move through
`xmm6`. The Windows x64 convention has a callee save `xmm6`, and every
function the exponentiation called that used it (the Montgomery
multiplication and squaring among them) stored the two words in its frame,
where nothing wiped them. `pow` now decodes the exponent where it lies,
with `FixedUint::set_be_bytes`, and nothing moves it.

Measured as above, 2048-bit group, without `std`: `public_key` kd 24 to 6,
`agree` 22 to 4, key generation 22 to 4, and the private key's 9 windows
in each to none; the 6144-bit group left none before and after.
`ic-rsa/tests/no_std_residue.rs` now looks for the private key as well as
the shared secret, any sixteen-byte run in either byte order, after
`public_key` and `agree`; with `ffdh.rs` as before it fails on the private
key, little-endian, about 24 KiB below its probe. Speed, measured with the
ECDSA change above: FFDH-2048 `public_key` and `agree` at parity, 0.998x to
1.010x, with and without `std`.

### SHA-2's one-shot digest

A copy of SHA-256's block taken out of the buffer before compressing it,
as SHA-512's once was, was looked for and is not there: `compress_buffer`
passes the chaining value and the buffer as separate fields. What a test
did find was the one-shot `digest` on every path without SHA-NI (SHA-224
and SHA-256) or SHA-512's x86-64 one-shot (SHA-384 and SHA-512), so on
every target without `std`: it built a hasher, absorbed the message and
finished it with `finalize`, which takes the state by value. The state it
was moved from, with the message's last partial block in its buffer, was
left where nothing dropped it. `digest` now finishes in place
(`finalize_in_place`), and the hasher drops, wiped, where it lies.

`ic-hash/tests/no_std_residue.rs` (new) hashes a secret of three lengths
per hash, ending mid-block (short of the length field, past it, and after
a whole block), with `digest` on a painted stack, and fails on any
eight-byte run of it, as bytes, reversed, or as four-byte words. Without
`std` and before the change it fails for all four hashes (SHA-256, 17 to
41 runs of the tail; SHA-512, 49 to 105, and 16 reversed); after it, it
passes with and without `std`. `scripts/check.sh` runs it optimised, with
and without `std`.

### RSA keys built in place

"Ed448, RSA and FFDH residue without `std`" left RSA key generation and
`RsaPrivateKey::from_primes` without `std` as they were. Measured with
the harness above, extended to RSA: 2048-bit keys, each operation run
twice with each of two keys, the key held where it is returned and dropped
there, and every eight-byte run of `p`, `q`, `d`, `dP`, `dQ` and `qInv`,
in either byte order, searched for. Before is e51ff0c:

| Operation | Build | kd, before | After | Named, before | After |
| --- | --- | --- | --- | --- | --- |
| `from_primes` | no `std` | 6827 | 1828 | `p` (614 windows), `q` (909), `dP` (348), `dQ` (355), `qInv` (356) | none |
| `generate` | no `std` | 9542 | 2851 | `p`, `q`, `dP`, `dQ`, `qInv` (484 to 569 each), and the last candidates | none |
| `raw_private` | no `std` | 1528 | 1142 | `q` (23) | none |
| `generate` | `std` | 1962 | 540 | the whole key (121 windows of each) | none |
| `from_primes` | `std` | 534 | 534 | none | none |

Four causes:

- **Moves.** The key, 4.5 KiB at the 64-word capacity, was built in
  locals and moved, through four frames, into the caller's; the helpers
  that derive it returned their results by value; and `from_primes_in`
  passed five of them by value to `crt_params_if_usable`. Each move is a
  copy, and nothing wipes the slot moved from: `from_primes` left up to
  ten copies of each prime and four of each CRT value. Now the key is
  built where it is returned. `build_in_place` fills a blank key
  (`RsaPrivateKey::blank`) held in a `WipedSlot`, and takes it out once it
  is whole: returning a local instead, even as the `Ok` returned, made the
  compiler build the key in that local and copy it out, since on an unwind
  the local is the one dropped. The primes are decoded straight into the
  key's own moduli (`FixedUint::set_be_bytes`), put in order by decoding
  them again the other way round, and prepared where they lie
  (`FixedModulus::prepare`, `set_r2`); `n`, `dP`, `dQ` and `qInv` are
  written into their places (`modinv_even_modulus_into`,
  `invert_vartime_into`); `p - 1`, `q - 1`, `phi(n)` and `d` are wiped
  values of `from_primes_in` (`mul_vartime_into`); `crt_usable` reads the
  CRT parameters where they are. `generate`'s accepted primes are copied
  into the key, and the rest is derived there by the same code.
- **With `std`, the scrub ran before the last move.** `generate`
  scrubbed below itself and then returned the key, a move into the
  caller's place that left the whole key in its own frame, above the
  scrub's reach. It and `from_primes` now hold a guard (`KeygenScrub`)
  across a tail call into the function that builds the key in their
  return place, so the scrub runs once the key is there.
- **Miller-Rabin.** The candidates are drawn into two wiped values of
  `generate_in`, and the test's own values -- the prepared candidate,
  `n - 1`, `d`, the base, the power and its square -- are wiped values of
  its frame, each written where it lies (`random_base_into`, `pow_into`,
  `square_mod_into`). A pair of primes is usable when `e`, which is 65537
  and prime, divides neither `p - 1` nor `q - 1`: that is now checked
  directly, where `phi(n)` and `d` were derived for each pair; the same
  pairs are accepted, so a seeded generator gives the same key.
  `probable_prime_be` decodes its candidate into a wiped value too.
- **Spill slots.** At the constant widths `mul_into` and `sqr_into`
  dispatch to, the portable Montgomery products load every word of the
  modulus before the first row, more words than there are registers, and
  keep the rest in their frame's spill slots; the modulus is a secret prime
  in the CRT halves and in key generation. The products' frames are below
  the frame that owns their `Scratch`, and its drop now overwrites 1 KiB
  below that frame (`PRODUCT_SCRUB`, in either build), as `DECODE_SCRUB`
  does for the NIST curves' scalar decoding. Reading the modulus afresh in
  each row kept it out of the slots as well, but through `black_box` cost
  six percent of a portable RSA-2048 signature and through a register-only
  barrier about two. Miller-Rabin's squaring now runs its two products in
  a frame of their own (`square_mod_products`), below the scrub: inlined,
  they spilled into the frame that drops the scratch, above it. Three more
  spills of the same kind: `mul_vartime_into`, inlined into `generate_in`
  at a constant width, kept half of the second prime's words in that frame
  for the whole product, and now reads its second operand through
  `black_box` on each row; and trial division's `rem_u64` took a `u128`
  remainder, which is a call to `__umodti3`, whose operands on Windows x64
  are passed through memory, so the candidate's last two words stayed in
  the test's frame. For a divisor below 2^32, as all of trial division's
  are, it now divides `u64` half words, in registers, and starts at the
  value's top word rather than at the capacity's: two divisions a word
  where there was one, over a quarter of the words.

With `std`, on a CPU with AVX-512 IFMA, the exponentiation takes the IFMA
path, which returned its result in an `Option`: built in a local of its
own frame and moved through its caller's. The primality test has no
scrub, and left two copies of its last power, which for a prime is
`n - 1`. The path now writes into the caller's value (`ifma::pow_into`),
and the test leaves 778 key-dependent bytes where it left 1033.

`ic-rsa/tests/no_std_residue.rs` now generates two keys and fails on any
eight-byte run of `p`, `q`, `p - 1`, `q - 1`, `d`, `dP`, `dQ` or `qInv`,
in either byte order, after `from_primes`, `generate`, `raw_private`,
`exponent_bytes` and the primality test on each prime, each result held
where it is returned. `scripts/check.sh` runs it optimised with and
without `std`.

Break-checks, each change undone alone, the test run without `std`:

- It fails with the scrub in `Scratch`'s drop removed (`q` after
  `generate` and `raw_private`, `p` after the primality test);
  `build_in_place` returning its local (`p`, `q`, `dP`, `dQ` and `qInv`
  after `from_primes` and `generate`); `dP`, `qInv` or the prepared `p`
  built by value and copied into the key; Miller-Rabin's power or square
  built in a local and copied, or its prepared modulus not wiped;
  `rem_u64`'s `u128` remainder; the squaring's products inlined;
  `probable_prime_be`'s candidate not wiped (`p`, after the primality
  test); and `mul_vartime_into` without its barrier (`q`, after
  `generate`).
- With the IFMA exponentiation returning its `Option` again, it fails
  with `std` (`p` and `p - 1`, `q` and `q - 1`, after the primality
  tests, 21.8 KiB down).
- The scrub's order with `std` is outside what the test sees, since the
  scrub covers the key either way. Measured instead: with the scrub
  before the return again, `generate` leaves the whole key, kd 1962, as
  before.
- `set_r2`'s and `invert_vartime_into`'s wipes leave no run of a named
  value either way, since what they wipe are powers of two and the GCD's
  working values; without them `from_primes` measures kd 2096 and 1954
  rather than 1826.
- The rest -- decoding into the key, ordering the primes by decoding
  again, `d` and `phi(n)` written in place, the candidates and bases drawn
  in place, and the wiped draw buffer -- change nothing measurable in
  these builds, the test's or the harness's, with or without `std`: the
  compiler builds those values in place already, or later frames
  overwrite them. They are kept, so that the key's construction holds no
  secret in a slot of its own that nothing wipes. Miller-Rabin's `d`, the
  odd part of `p - 1`, is not a run of a named value, and its wipe is not
  measured.

Keys are unchanged: six seeded generations give the same keys, every
value of each, before and after, and the KATs and Wycheproof's RSA
vectors pass.

Speed, the harness's binaries from e51ff0c and this tree, alternating
which ran first, twenty rounds per build, medians of the rounds'
best-of-batch times, on the Zen 5, with and without `std`, on the default
build and under `--cfg ic_no_avx512`: the private operation (raw, PKCS#1
v1.5 signing, OAEP decryption) 0.995x to 1.008x, parity; `from_primes`
0.967x to 0.991x; `generate`, on four seeds, 0.955x to 0.977x without
`std` and 0.907x to 0.948x with, faster, from trial division. Measured
before trial division started at the top word, `generate` was 1.01x to
1.04x: the half-word divisions alone cost that much.

## P-384's scalar ring by divsteps, 2026-12-07

ECDSA signing on P-384 inverted its secret nonce by Fermat, `k^(n-2)` in
the generic Montgomery ring, while verification already inverted its public
`s` by divsteps (`safegcd::invert_384::<FnModulus>`, through
`EcdsaCurve::invert_public_scalar`). Split on the Zen 5 under load, a
signature was 38.8 us: the inverse 17.4, `kG` 17.1, the RFC 6979 nonce 3.7,
the rest under 0.7. The same divsteps took 2.1.

`Fn::invert` on 64-bit targets is now those divsteps, as P-256's and
P-521's scalar rings and P-384's field were already; 32-bit targets keep
Fermat. The code is the field's inversion, unchanged: eighteen fixed
batches of 62 steps, each step a conditional move on x86-64 and a mask
behind `value_barrier` elsewhere, monomorphised with the order's limbs as
constants. Since that copy now runs on a secret, it has a probe of its own,
`ct_p384_fn_invert` (`NIST_64`, every 64-bit target), beside
`ct_p384_fp_invert`. No existing probe's code changed.

Its state (`f`, `g`, `d`, `e` in signed 62-bit limbs) is not wiped, as
P-256's and P-521's nonce inversions' are not: it lives in `sign`'s frames,
which `scrub_sign_stack` clears with `std`. `ecdsa_residue` passes with and
without `std`; Fermat's window table, which held `k R` and its powers, was
not wiped either.

`check-ct.py` passes on all nine targets: x86-64 and x86_64-linux-android
271 probes each, aarch64 92. Broken on purpose -- a branch on the input's
low bit put into the probe's wrapper -- `ct_p384_fn_invert` failed on
x86-64 (`jne`) and aarch64 (`tbnz`), and was restored.

Speed, `ic-bench vg-ec` from e57bb13 and this tree, six rounds alternating
which ran first, the machine at 97-100% CPU from other builds: P-384 ECDSA
signing's median of round medians 45.9 to 28.1 us on the AVX-512 build
(1.63x; against verified-garbage, parity in all six rounds, where e57bb13
was 1.60-1.91x slower), and 53.8 to 36.2 us under `--cfg ic_no_avx512`
(1.49x; against verified-garbage 1.34-1.43x slower, parity in three rounds,
where e57bb13 was 2.03-2.15x). What remains there is `kG`: split again
without AVX-512, 26.5 of 34.3 us, the nonce 3.4 and the inverse 2.1.

## Vector sign-mask moves, rejected, 2026-12-07

"NIST curves and Ed448: register barriers" said no x86-64 probe had a
`movmskp*`. Nothing checked it, and IronProof, reading e57bb13's listing,
found two: `ct_p256_mul_scalar_generic` tested the final complete
addition's `h` and `r` for zero (`Field::is_zero`) as `por`, `pcmpeqd`,
`movmskps`, `xor $15`, `sete`. Nothing secret reached a branch or an
address; `movmskps` is simply not on Intel's list of instructions with
data-operand-independent timing, and the rule is that probes stay on it.

### The rule

`check-ct.py` rejects `movmskps`, `movmskpd`, `pmovmskb`, `vpmovmskb`,
`vmovmskps` and `vmovmskpd` in every x86-64 probe and every body it calls,
in the default build and in the feature builds (`FEATURE_BUILDS`). No loop
or shape rule excuses one. `test-check-ct.py` tests each form on both
x86-64 targets, and that the vector compare and moves around one
(`pcmpeqd`, `por`, `pshufd`, `movq`) and a comment are not it; with
`mask_move` forced false, sixteen of its subtests fail.

No probe has a legitimate one, on public data or otherwise: with the
change below, no x86-64 listing has any, so nothing is allowed.

### What it found

Against the tree before the change (b2ff1a9), on `x86_64-unknown-linux-gnu`:

- default build: `ct_p256_mul_scalar_generic`, two (`is_zero` on `h` and
  `r`);
- BMI2+ADX build: `ct_p256_mul_scalar` two, `ct_p384_mul_scalar` two, and
  P-256's complete `Point::add`, called by `ct_p256_mul_scalar` and
  `ct_p256_ifma_mul_scalar`, two. Those other than `Point::add` were
  `Field::zero_mask`, whose test LLVM vectorised the same way: in P-384's
  `ladder_add` on the accumulator's `z`, once per digit, on the base point,
  and on P-256's window as it is built.

The e57bb13 listing had no feature build, which is why only the first was
reported.

### The change

`mont_field!`'s `is_zero` and `zero_mask` put each word, and then their OR,
behind `value_barrier` before the test, as `Field::cmov` does its words. A
barrier on the OR alone was not enough: LLVM still built the OR in SSE2
(`por`, `pshufd`, `movq`) and moved it out. With both, each test is `movq`
loads, `orq` and `testq`/`sete` (or `cmp $1`/`sbb`) in general registers.
`zero_mask`'s callers still put the mask behind their own barriers.

The same pattern elsewhere, read in a fat-LTO build of `ic-cli` (every
curve): with the change, no NIST function that touches a secret has a
`movmsk*`. Before it, besides the probes, ECDSA signing and public-key
derivation on P-256, secp256k1, Brainpool P-256r1 and P-512r1, ECDH on
secp256k1 and Brainpool P-256r1, the OPRF's server key and
`hash_to_curve::map_to_curve` all had `movmskps` from `is_zero`, and
Brainpool P-512r1's `add_unequal` and generator multiplication had it from
`zero_mask`. What is left is on public data: `mul_double_vartime` and the
other `*_vartime` functions, Ed25519's `double_mul`, `from_sec1`, Ed25519's and Ed448's decompression and verification
(`ic_core::ct::eq` and `is_zero` on encoded bytes, as `pmovmskb`), and the
self-tests' comparisons with known answers. P-521's `p521_58::select` has a
`pmovmskb` feeding the overflow check that the workspace's release profile
keeps on (`overflow-checks = true`); with it off, as in the probes and in a
consumer's build, it is not there.

### Probes whose code changed

x86-64, default build: `ct_p256_add_unequal`, `ct_p256_add_affine_or_keep`,
`ct_p256_fp_eq`, `ct_p256_fn_eq`, `ct_p256_mul_scalar_generic`,
`ct_p384_mul_scalar_generic`, `ct_p384_ladder_add`, `ct_p521_58_mul_scalar`,
`ct_p521_adx_mul_scalar`. BMI2+ADX build, besides: `ct_p256_mul_scalar`,
`ct_p384_mul_scalar`, `ct_p256_ifma_mul_scalar`, `ct_p384_ifma_mul_scalar`.
AArch64 (`aarch64-unknown-linux-gnu`): `ct_p256_add_unequal`,
`ct_p256_add_affine_or_keep`, `ct_p256_fp_eq`, `ct_p256_fn_eq`,
`ct_p256_mul_scalar_generic`, `ct_p384_mul_scalar_generic`,
`ct_p521_58_mul_scalar`. Each probe compared with everything it calls,
labels aside, against b2ff1a9's listing; in each the change is the
barriers' empty `asm!` blocks and the test moved into general registers.

### Checks

- `check-ct.py` passes on all nine targets, and on x86-64's two feature
  builds: x86-64 and x86_64-linux-android 275 probes each, aarch64 92, the
  32-bit targets 47, BMI2+ADX 4, AVX-512F 1. No ceiling changed.
- Broken on purpose: with `ic-ec` back at b2ff1a9 and the rule in place,
  `check-ct.py --target x86_64-unknown-linux-gnu` failed with the ten
  findings above (two in the default build, eight in BMI2+ADX), and passed
  again restored.
- `cargo test -p ic-ec`, with and without `std`, and `-p ironcrypto` and
  `-p ic-fips` pass: the curves' vectors and Wycheproof go through every
  changed test, the complete addition's doubling and cancelling cases among
  them.
  Mutations, each restored: `is_zero`'s OR forced odd after its barrier,
  115 of `ic-ec`'s library tests fail; `zero_mask`'s the same, 55.

### Speed

A scratch binary over the public entry points, built from b2ff1a9 and from
this tree (release, fat LTO, the workspace's profile but for
overflow-checks), run alternately six times within a few minutes on the
Zen 5 machine at 100% CPU from other builds; best of seven batches, in
microseconds, ranges over the six runs:

| Operation | Before | After | Read |
| --- | --- | --- | --- |
| ECDSA P-256 sign | 7.52 to 8.22 | 7.64 to 8.24 | parity |
| ECDSA P-384 sign | 22.6 to 25.4 | 23.4 to 26.6 | parity |
| ECDH P-256 | 26.3 to 29.4 | 23.3 to 30.5 | parity |
| ECDH P-384 | 74.3 to 87.9 | 77.9 to 85.1 | parity |
| ECDH P-521 | 187 to 234 | 198 to 223 | parity |
| ECDH Brainpool P-512r1 | 721 to 1112 | 683 to 774 | parity |

The sixth of P-384 signing that a barrier in `zero_mask` cost on
2026-12-05 did not reappear; signing has since moved off the code it was
measured on.

## The dual IFMA exponentiation, 2026-12-07

RSA-2048 signing on the IFMA path was about 1.85x slower than
verified-garbage in the comparison of 2026-12-07, beyond the spread in both
runs. The working
hypothesis was the CRT: the two half-exponentiations ran one after the
other, each a serial chain of Montgomery products through the kernel's
`u`, leaving the multiply-add units idle. It was half right.

### Where the time went

Measured on the Ryzen 9 9900X (Zen 5) these numbers come from, under load
from other builds:

- One half-exponentiation at 1024 bits (blinded, 1088-bit exponent) was
  0.85 to 1.05 of half the whole private operation: the two
  exponentiations are nearly all of it.
- The 1024-bit kernel, `amm3`, timed alone: 21 to 23 cycles a row, where
  the module's docs estimate the critical path at eleven.
- A first dual kernel, the two halves' rows interleaved in one loop with
  the operands still read from memory, was 48 to 50 cycles a pair of rows:
  slower than two single products, and the private operation was at parity.
- A 512-bit `VPMADD52LUQ` with a memory operand issues at one a cycle on
  this core, and from registers at two; twelve independent ones took 12.3
  and 6.0 cycles. `VALIGNQ` on zmm takes five cycles and issues at two.
  Each row of the kernels had 12, 16 or 20 multiply-adds reading `a` and
  the modulus from memory.
- With `a` and the modulus loaded into `zmm16` and up once per product,
  the single kernels measured 20 to 21 cycles a row at 1024 bits (no
  better), 18 to 21 at 1536 (from 31 to 33) and 21 to 22 at 2048 (from 35
  to 36); and the dual 1024-bit kernel 31 to 34 cycles a pair of rows,
  where two single products are 42 to 46.

So at 1536 and 2048 bits the limit was the memory operands' issue rate;
at 1024 bits, once those are gone, the chain through `u`, which two
interleaved halves fill.

### What changed

- **`amm4` and `amm5`** (1536 and 2048 bits) load `a` and the
  modulus into `zmm16`-`zmm23` and `zmm16`-`zmm25` before the row loop, and
  their multiply-adds read registers. Same algorithm, same rows, same
  outputs. `amm3` (1024 bits) is unchanged.
- **`pow2_fixed::<24>`**, new, runs both CRT halves of an RSA-2048
  private operation in one window loop. Each product is one call of
  `amm3x2`, which runs row `i` of the first half and then row `i` of the
  second, each half with two accumulator sets and its `a` and modulus in
  `zmm16`-`zmm27`. The two halves share the loop, the window position and
  nothing else: each has its own context and work area, laid out in
  arrays so that the second half's operands are the first's at a constant
  offset. Each half computes exactly what `pow_fixed::<24>` computes for it
  alone. `Modulus::pow2_into_exp` takes it where the CPU has IFMA and both
  primes are 16 words, and otherwise runs the two halves one after the
  other; `crt_private` calls it through `blinded_pow2`.
- **Registers above `zmm15`.** This workspace's minimum Rust cannot
  declare them without AVX-512F enabled in the build, so there they are
  written undeclared, which is sound only in a function compiled without
  the feature and never inlined into one that has it (`ic_core::vregs`
  gives the argument). So `amm4`, `amm5`, `amm3x2` and the clear below,
  `clear_vregs_upper`, are each `#[inline(never)]` and not generic, and
  `crates/ic-core/tests/avx512_clobbers.rs` lists all four. A first draft
  had them `#[inline(always)]` inside `#[inline(never)]` callers, and
  built `amm4` and `amm5` from a macro whose register names arrived as
  arguments, which that test's text scan cannot see; the commit hook's run
  of the test caught the other two, and the kernels were written out so
  that it sees them too. A call a product costs a few cycles in several
  hundred. Where the build enables AVX-512F the registers are declared.
  `check-ct.py` builds that variant too, and its wipe check follows the
  call into the clear.
- **The clear.** `pow_fixed` and `pow2_fixed` end with `vzeroall` and a
  `VPXORD` of `zmm16`-`zmm27`, which held the last accumulators and the
  modulus -- at the CRT a prime. `ifma_exponentiations_leave_no_vector_residue`
  reads the upper registers after `pow` at 2048 bits and now after
  `pow2_into_exp` too; with the second half of that clear removed from
  `pow2_fixed` it failed. `pow_public` was already under
  `ic_core::vregs::Wipe`.

### Constant time

The dual exponentiation is the single one's structure twice over: the
sequence of products depends only on `exp_bits`, which is the same public
`bits(p) + 64` for both halves; both exponents are read at the same window
position; each window's value reaches only `select`. `ct_rsa_ifma_pow2_1024`
reads it whole and passes under the counter-loop rule with a ceiling of
twelve and one constant `memset`. Its `exp_bits` is a stack parameter, named
public since 2026-12-08: "A public parameter on the stack". The three existing probes' code changed
(`ct_rsa_ifma_pow_1536`, `_2048` through their kernels, `_1024` only in
that `pow_fixed` is now called rather than inlined and clears the upper
registers) and pass at their old ceilings, 11, 12 and 9; so does
`ct_rsa_ifma_amm_2048`, at 1. IronProof's results for those four are stale
until it re-records them.

### Tests and break-checks

`uint::tests::two_exponentiations_together_equal_each_alone` compares the
pair against each half alone on the portable path, and the pair on the
portable path, at 16, 24 and 32 words and with moduli of two widths, for
bases of zero, one below the modulus and random, and exponents random, all
ones and zero. `key::tests::the_crt_halves_together_equal_each_alone`
generates keys of 2048, 3072 and 4096 bits and compares the private
operation with the portable path byte for byte on blocks of zero, `p`,
`2p`, `q`, `n - 1` and random, and `blinded_pow2` against `blinded_pow`.
Broken on purpose, each failed and was restored: the second half's
multiply-add reading the first half's modulus register; the second half
windowing the first half's exponent; `amm5` reading the wrong modulus
register; and the upper clear removed (the residue test).

### Speed

The private operation, signing (PKCS#1 v1.5, SHA-256) and OAEP decryption,
against f625f35 in a second worktree, six rounds alternating which ran
first, each figure the median of nine batches of about 20 ms. Median of
the rounds' medians, with the range of those medians, for the code as
committed; the machine had 61 to 72 compiler, Python and solver processes
running throughout, so the absolute figures are high on both sides:

| | before, us | after, us | |
| --- | --- | --- | --- |
| RSA-2048 sign | 432 [366..895] | 275 [242..431] | 1.57x |
| RSA-2048 decrypt | 521 [339..730] | 276 [246..453] | 1.89x |
| RSA-3072 sign | 1056 [820..1973] | 664 [650..762] | 1.59x |
| RSA-3072 decrypt | 937 [821..1022] | 698 [647..1528] | 1.34x |
| RSA-4096 sign | 2030 [1570..2611] | 1404 [1167..1691] | 1.45x |
| RSA-4096 decrypt | 2234 [1644..2876] | 1490 [1120..1787] | 1.50x |

An earlier run the same way, with the kernels still inlined and 54 to 57
processes running, gave 305 -> 204 and 322 -> 182 us at 2048 bits (1.50x,
1.77x), 1.28x and 1.32x at 3072, 1.47x and 1.56x at 4096. The ratios
agree within the spread; the call a product costs is not visible.

Signatures were byte-identical in every run.

## The dual IFMA exponentiation at 1536 and 2048 bits, 2026-12-08

RSA-3072's and RSA-4096's CRT halves now run together too, as RSA-2048's
have since "The dual IFMA exponentiation" above, through new dual kernels,
`amm4x2` and `amm5x2`, in `pow2_fixed::<32>` and `pow2_fixed::<40>`.

### Whether it fits, and whether it pays

There the diagnosis was the opposite of 1024 bits: once `a` and the
modulus were in registers, the single kernels were no longer limited by an
issue rate, and the question was whether two halves could share the
register file at all. A dual kernel in `amm4`'s and `amm5`'s shape -- two
accumulator sets a half, both halves' `a` and modulus resident -- needs
`2 x 2 x K` accumulators and `4K` operands, 32 and 40 registers at
`K = 4` and 5, before the two broadcasts, the zero and the extraction
temporary. It does not fit.

Measured on the Ryzen 9 9900X (Zen 5), standalone copies of the kernels in
one binary, each round timing two calls of the single kernel and one of the
candidate in alternating order, 301 rounds, the median and interquartile
range of the rounds' ratios; under load (the machine at 100%, 11 to 51
compiler processes). Throughout, one cycle was 0.88 TSC ticks, and from
registers `VPMADD52LUQ` issued at two a cycle with a latency of four,
`VALIGNQ` at two a cycle with a latency of five, on ports apart from the
multiply-adds' (eight multiply-adds and four shifts in five cycles);
`VPERMT2Q` and `VPERMQ` were no shorter than `VALIGNQ`.

| candidate | 1536 bits | 2048 bits |
| --- | --- | --- |
| two sets a half, one half's `a` (1536) or both (2048) from memory | 1.07 [0.98..1.19] | 1.04 to 1.07 [0.98..1.14] |
| `a * b[i]` and `m * u` in separate sets, `a` from memory likewise | 1.05 to 1.07 [0.99..1.16] | 0.85 (fifteen rounds) |
| **one set a half, all operands in registers** | **1.15 to 1.16 [1.11..1.21]** | **1.14 to 1.15 [1.08..1.22]** |

With one accumulator set a half, both halves' operands fit: at 1536 bits
8 accumulators, 4 broadcasts, a zero and 16 operands, 29 registers; at 2048
bits 10 accumulators, 2 broadcasts and 20 operands, all 32, so the top
register's shift takes its zero lane from a mask (`k1 = 0x7f`, zeroing)
instead of a zero register. Each half's chain a row is longer -- four
multiply-adds and a shift, where two sets have two and a shift; a single
one-set kernel measured 20 to 21 TSC a row against `amm4`'s 17.5 to 18 --
but the two halves' chains run side by side: the pair's median was 29 to
31 TSC a pair of rows where two single kernels took 34 to 36. That 1.15 is
the kernel's; the exponentiation is nearly all kernel. Even so the pair is
not at either limit: 32 multiply-adds a pair of rows is 16 cycles of issue,
and one half's chain about 22 cycles.

Neither half's `a` from memory helped: a memory-operand multiply-add issues
at one a cycle, which costs what the second set saves.

### What changed

- **`amm4x2` and `amm5x2`**, new, beside the existing kernels: row `i` of
  the first half, then row `i` of the second, each half's scalar side
  exactly `amm4`'s (`amm5`'s), its vector side the same products and shift
  into one set of registers rather than two. Each half computes what the
  single kernel computes for it alone: the same columns, which the tests
  below compare.
- **`pow2_fixed`** is no longer 1024-bit only: `product2` picks the dual
  kernel by width, a constant, and `pow2_into` matches the width once, as
  `pow_into` does. `handles2` takes 16, 24 and 32 words. At 32 and 40
  words the two halves' column carries after each product are one
  out-of-line call, `take2`, where at 24 they stay inline: inlined, the
  two carries of 30 and 40 limbs took every general register, and the
  squaring loop's counter went to the stack, stored and reloaded as a
  32-bit `movl`, which the counter rule refused (`jne` after `decl %eax`,
  once in each new probe). Called, the counter keeps a callee-saved
  register, as it does at 1024 bits.
- **The clear.** `amm4x2` leaves both halves' operands in `zmm16`-`zmm31`,
  `amm5x2` in `zmm12`-`zmm31` and its mask in `k1`. `pow2_fixed` at those
  widths ends with a new never-inlined `clear_vregs_dual`: `vzeroall`,
  `VPXORD` of `zmm16`-`zmm31` and `KXORW` of `k1`. `clear_vregs_upper`,
  which the existing probes follow, is unchanged. All three new functions
  write registers above `zmm15` undeclared where the build lacks AVX-512F;
  each is `#[inline(never)]`, not generic, and listed in
  `crates/ic-core/tests/avx512_clobbers.rs`.

### Constant time

The structure is `ct_rsa_ifma_pow2_1024`'s: the sequence of products
depends only on `exp_bits`, both exponents are read at the same public
window position, and each window's value reaches only `select`. New probes,
`ct_rsa_ifma_pow2_1536` and `ct_rsa_ifma_pow2_2048`, read
`pow2_fixed::<32>` and `::<40>` whole, kernels and clear included; each
names its `exp_bits`, the seventh parameter and so `8(%rsp)` on entry, in
`X86_PUBLIC_ARGUMENTS`, as the 1024-bit probe does ("A public parameter on
the stack"). No rule changed.

`check-ct.py`, rustc 1.100.0, on 2026-12-08: passes on all nine targets and
both x86-64 feature builds (`+avx512f` and `+bmi2+adx`), 0 failures
(`x86_64-unknown-linux-gnu` and `x86_64-linux-android` 280 probes each, 60
checked for cleared vector registers; the four aarch64 targets 92 each; the
three 32-bit targets 47 each). The new probes are excused 13 and 14 counter
loops and one constant `memset` each, their ceilings exactly: nine loops in
`pow2_fixed` itself, and one each in the out-of-line product (`amm4`'s or
`amm5`'s rows), the conversion into radix 2^52, the dual kernel's rows and
the conversion out, which at 2048 bits also keeps its masked subtraction a
loop, as in `ct_rsa_ifma_pow_2048`. The existing probes' counts are
unchanged: `ct_rsa_ifma_pow2_1024` 11, `ct_rsa_ifma_pow_1024` 9, `_1536` 9,
`_2048` 10.

Compared function by function with the base's x86-64 probe assembly
(9cdc930, same compiler; crate hashes, local labels and anonymous constants'
names normalised), every function the existing probes reach is identical --
`pow2_fixed::<24>`, `amm3x2`, `amm3` (inline), `amm4`, `amm5`,
`clear_vregs_upper`, `leave`, `to_radix52`, `Ctx::rr`, `Ctx::mul_raw` --
except `pow_fixed::<32>` and `pow_fixed::<40>`. Those used to inline the
context's drop, 85 volatile zero stores, and now call it: with
`pow2_fixed::<32>` and `::<40>` calling it too, LLVM keeps the drop out of
line, one body merged for every width, which is the same stores. So the
code behind `ct_rsa_ifma_pow_1536` and `ct_rsa_ifma_pow_2048` changed, and
both pass at their old counts; IronProof's results for those two are stale
until it re-records them.

### Tests and break-checks

`two_exponentiations_together_equal_each_alone` already ran pairs at 24
and 32 words; they now take the dual kernels. So does
`the_crt_halves_together_equal_each_alone`, whose 3072- and 4096-bit keys
compare the private operation with the portable path on blocks of zero,
`p`, `2p` and `q` (zero modulo one prime), `n - 1` and random, and
`blinded_pow2` (dual) with `blinded_pow` (single kernel) on bases of zero,
`p - 1` and random. `the_blinded_exponents_reach_the_exponentiation` now
also runs on generated 3072- and 4096-bit keys, where `record_exponent` is
reached through the same branch of `pow2_into_exp`.
`ifma_exponentiations_leave_no_vector_residue` runs the pair at 24 and 32
words besides 16.

Broken on purpose, each restored:

- the first half's `u` taken with the second half's `k0` (q's Montgomery
  constant in p's lane), in `amm4x2` and separately in `amm5x2`: the pair
  test failed at 24 and at 32 limbs, the CRT test and the blinded-exponent
  test with the operation's own check;
- one window's multiplication skipped at 1536 and 2048 bits only: the same
  three failed;
- `zmm28`-`zmm31` left out of `clear_vregs_dual`: the residue test failed
  at 24 words, naming them.
- `k1` left out of the clear: the residue test passes, by its design --
  `stray_words` passes over masks of the form `2^n - 1`, which the C
  runtime's `memcpy` leaves, and `0x7f` is one -- and so does check-ct,
  whose `X86_WIPED` check reads vector registers and not masks. The value
  is a public constant; the clear is hygiene, and nothing tests it.

### Speed

Ryzen 9 9900X, the private operation through `Pkcs1Sha256::sign` and
`OaepSha256::decrypt` on one generated key a size, the base (9cdc930) and
this change linked into one binary, alternating which runs first, 201
rounds of four operations each, the median and interquartile range of the
rounds; under load (the machine at 100%, 11 to 13 compiler processes). Two
runs minutes apart:

| | base, us | new, us | per-round ratio | new faster |
| --- | --- | --- | --- | --- |
| RSA-3072 sign | 637, 650 | 560, 572 | 1.12 [1.02..1.26], 1.14 [0.98..1.27] | 151, 149 of 201 |
| RSA-3072 decrypt | 634, 659 | 561, 582 | 1.13 [1.05..1.24], 1.13 [1.05..1.22] | 164, 161 |
| RSA-4096 sign | 1249, 1210 | 1059, 1032 | 1.17 [0.94..1.49], 1.14 [1.03..1.38] | 144, 164 |
| RSA-4096 decrypt | 1177, 1135 | 1018, 1049 | 1.14 [1.04..1.25], 1.09 [0.92..1.17] | 161, 139 |

About 1.1 to 1.15, the kernel's 1.15 less what is not kernel. Signatures
were byte-identical between the two in every round (asserted). The same
comparison as two binaries, alternated per process, 36 rounds on the same
loaded machine, gave per-round medians of 1.03 to 1.16 with ranges from
0.4 to 2.8: the load moved more between processes than the change does,
so the one-binary figures are the ones to trust.

## ChaCha20-Poly1305 stitched on AVX2, 2026-12-07

Without AVX-512, the AEAD now seals and opens messages of 512 bytes and up
in one pass: `avx2::eight_blocks_mac` is the eight-block kernel with the
radix-2^64 Poly1305 (`poly64::State::block`) written between its quarter
rounds, one block every two or three of them, thirty-two per 512-byte
group. Sealing MACs the previous group's ciphertext; opening MACs the
group it decrypts, every read of it before the keystream is XORed in, and
wipes the whole buffer if the tag does not match, as the two-pass open
does. The rounds and the transpose are `eight_blocks`' own, written out
again rather than shared, so that the probed kernel's code is unchanged.

One thing is done differently. `eight_blocks` keeps its key's splats in the
integer domain with an empty assembly block that reads each starting row
just after its `vpxor`. Copied as it is, the compiler moved those blocks
past the first rounds and fed them from spill slots with `vmovups`;
passing each row through the block instead (`inout`) was worse, the splats
themselves becoming `vbroadcastss` and `vxorps`. The kernel stores each
starting row into the wiped `Words` scratch with a volatile store of the
`vpxor`'s register and reads it back the same way for the feed-forward, so
the rows are not live across the rounds; the compiled kernel has no
float-domain instruction. It still spills: see "Review", below, which
corrects a frame size given here first.

A new probe, `ct_chacha20_avx2_eight_blocks_mac` (x86-64), reads it: adds,
xors, shifts and byte shuffles on `ymm` registers, `MUL`, `IMUL`, `ADD`,
`ADC`, shifts and masks on general ones, the starting rows and the
keystream through the wiped `Words` scratch the caller passes. One counter loop is excused, over the
eight double rounds that carry three Poly1305 blocks each, counted by the
byte offset of the next three (`xorl`, then `addq $48`, `cmpl $384`,
`jne`); the two that carry four are written out before it, since
as a loop of two the compiler counted them with a flag that the rule does
not accept. Broken on purpose -- an early return when the key's first
byte is `0x12` -- the probe failed on `je`, and was restored.

The existing probes' code is unchanged: `ct_chacha20_avx2_eight_blocks`,
`ct_chacha20_avx2_pair`, `ct_chacha20_avx2_two_pairs` and
`ct_poly1305_short` compile to the same instructions as before, compared
with labels and symbol hashes normalised. (Moving the radix-2^64 block
into a free function for the kernel to call did change
`ct_poly1305_short`'s register allocation; the kernel calls the method
instead, through a `&mut State`, and `poly64.rs` changes only in
visibility.)

Not covered, as before: the dispatch (`seal_detached` and `open_detached`
choose the stitched path on the length and the backend), the loop over
groups, the associated data, the tail, the lengths and the tag comparison
(`ic_core::ct::verify`), which are compiled Rust around the kernel and
branch only on lengths.

`check-ct.py` passes on all nine targets: x86-64 and x86_64-linux-android
272 probes each, up from 271.

### Review

An independent review of the change found the AEAD logic and the failure
contract sound, and these, fixed or recorded in a second commit:

- **The one-time Poly1305 key was returned by value.**
  `Scratch::new(self.poly_key(nonce)?)` copied `r` and `s` through the
  frame (the reviewer found it stored to `1184(%rsp)` in the default,
  `x86-64-v3` and `x86-64-v4` release builds), and nothing wiped the
  copy. `stitched` now
  computes block 0 into a wiped `Scratch`, copies the key into a second
  one and builds the radix-2^64 state from it, as `short` and `scattered`
  do ("Keyed in place"). Read again in the release assembly at all three
  levels: block 0 goes to its scratch, 32 bytes of it to the key's
  scratch, both are wiped by `zeroize` right after `State::new`, and the
  state's `h`, `r` and `s` are wiped by its `Drop`; nothing else stores
  the block or the key.
- **Spills of the key, scrubbed.** The release builds also spill words
  of the key to slots of the path's frames that the state's `Drop` does
  not reach: `r1` to `72(%rsp)` of `stitched`'s frame for the Poly1305
  loop over the associated data and the tail, at every level, left after a
  seal whose tail is one block or less. With `r` and one (message, tag)
  pair, `s` follows, and a tag can be forged under that nonce. A dead-stack
  test, `the_stitched_path_leaves_no_poly1305_key_in_dead_stack` (as
  `gcm.rs`'s: paint, run, read back 32 KiB below, optimised builds only),
  looks for `r0`, `r1`, `r1 + r1/4`, `s0` and `s1` as eight-byte runs
  after stitched seals and opens of 1024, 1000 and 1040 bytes. Without a
  fix it found `r1` and `r1 + r1/4` 959 to 1551 bytes below in the
  default, `x86-64-v3` and `x86-64-v4` builds, and `s1` 175 bytes below in
  the default one. `short` has no such spill. The body is now
  `stitched_unscrubbed`, never inlined, and `stitched` calls it and then
  `ic_core::stack_scrub::<4096>()` (`STITCH_SCRUB`), as X25519 and ECDH
  do. The test passes at all three levels. With the scrub deleted, or cut
  to 1 KiB, it failed. In the release assembly at the three levels the
  wrapper is the call and a tail jump to the scrub; the deepest frame
  below it, `stitched_unscrubbed`'s (1216 bytes plus saves and alignment)
  over `xor_keystream`'s (1728) over `eight_blocks`' (552), ends about
  3.7 KiB down, so the 4 KiB reaches every frame of the path, the
  kernels' spilled round state and keystream included, and not only the
  ones that hold `r` and `s`. Only the scratch and the state's `Drop`
  wipe within the call; the scrub runs once per message, a single
  `rep stosb`.
- **The kernel's frame.** The 152 bytes given above are wrong for the
  library. In its release build, `eight_blocks_mac`
  has a 312-byte frame at the default level and at `x86-64-v3`, holding 29
  and 33 spills of round state (`vmovdqa`/`vmovdqu`, integer domain), and
  none at `x86-64-v4`, which has 32 registers. `eight_blocks` already
  leaves the same kind of residue, in a 552-byte frame at the first two
  levels and 32 bytes at `x86-64-v4`. Neither kernel wipes its frame;
  on this path the scrub above overwrites both once the message is done.
  Under `xor_keystream`, on the two-pass path, nothing does (until
  2026-12-08: see "The AVX2 ChaCha20 keystream", below).
- **Tests.** `the_stitched_path_wipes_its_scratch` counts the `Scratch`
  drops of a stitched seal and open (whole groups, a tail sealed by a
  stitched group, a one-block tail, a refused open), so that the kernel's
  `words` or the tail's keystream taken out of `Scratch` is a failure:
  both mutations, broken on purpose, failed it. The register-residue test
  runs the stitched path directly, so an AVX-512 machine checks it too;
  with `stitched`'s clear deleted it found key bytes in `xmm5`. The guard
  test, which lost its AVX2 coverage of 257 to 511 bytes when the
  stitched path took the longer lengths, seals 400 bytes and expects one
  guard on either backend.
- **The counter limit.** Above 256 GiB the stitched open refused with
  `CounterExhausted` before checking the tag, where the two-pass open
  checks the tag first; the buffer was untouched either way. The dispatch
  now sends such a message to the two-pass path, so the order is the old
  one; `stitched` keeps its own check as a backstop.
- **The MCDT list.** Neither `stitched` nor `eight_blocks_mac` has any of
  Intel's listed mnemonics at the three levels, so the path takes no
  guard, as recorded in "Which kernels run listed instructions on
  secrets".

## The AVX2 ChaCha20 keystream, 2026-12-08

The AVX2/AVX-512 ChaCha20 paths now clear the dead stack below them on
return in `std` builds. IronProof's register and stack hygiene check, run
over `ct_chacha20_avx2_eight_blocks`, found 416 bytes of key-derived data
in the kernel's dead frame at return. Read with a dead-stack harness (paint
32 KiB below the caller, run, read back, match every offset against the
key's words, the message's keystream, the constants, nonce and counter, and
the AEAD's one-time Poly1305 key), release build, x86-64:

| Kernel | What its dead frame holds |
| --- | --- |
| `avx2::eight_blocks` | the sixteen starting rows kept for the feed-forward, each word splatted to eight lanes: all eight key words, eight copies of each (256 bytes), beside the public constant, nonce and counter rows; three rows of finished keystream (96 bytes); round state |
| `avx2::pair`, `avx2::two_pairs` | nothing but zeros |
| `zmm::groups`, `zmm::scattered` (AVX-512) | nothing secret: the state stays in `zmm0` to `zmm15` |

So only the eight-block kernel needed a scrub. It runs under
`xor_keystream` on the AVX2 backend for a message of at least one group
(512 bytes), and under the stitched AEAD path, which already scrubs 4 KiB.
On the AVX-512 backend `xor_keystream` never reaches it: a remainder over
128 bytes goes to one more sixteen-block group. The public entry points
that reach it are `chacha20_xor`, the two-pass `ChaCha20Poly1305` (on the
AVX2 backend only above 256 GiB, where the stitched path declines), and
`openssh::ChaCha20Poly1305::seal` and `open`, whose payload goes through
`chacha20_xor`. `XChaCha20Poly1305` takes the ChaCha20-Poly1305 paths.

The eight-block loop of `xor_keystream` is now `avx2_groups_unscrubbed`,
out of line, wrapped by `avx2_groups`, which calls
`ic_core::stack_scrub::<2048>()` (`EIGHT_SCRUB`, tail-called in release
builds) once the loop is done, so a message under 512 bytes, the AVX-512
backend and the portable one pay nothing. The test,
`the_avx2_keystream_leaves_no_key_in_dead_stack`, runs `xor_keystream` on
the AVX2 backend by name (so an AVX-512 machine checks it), and on the
dispatched one, at 512, 1000, 1024, 1100 and 4096 bytes, and seals and
opens OpenSSH packets of 516 and 2052 bytes. It looks for each key word as
a four-byte run and each eight bytes of the message's keystream at every
offset of the 32 KiB below. It is in `scripts/check.sh` beside the
stitched test.

With a single `avx2_groups` function scrubbing `1024` bytes, the default
release build passed (and failed when the scrub was deleted, finding key
word 0 eight times over 2.5 KiB below the test's frame), but building with
`-C target-cpu=x86-64-v3` and fat LTO failed the test, leaving three
contiguous 32-byte copies of the key at 1471, 2239 and 2271 bytes below.
In that build LLVM's `ArgumentPromotion` promoted `key: &[u8; 32]` on
`avx2::eight_blocks` and then on `avx2_groups` to pass by value as a
single 32-byte `ymm` move, so `xor_keystream` copied the key into its own
frame (`160(%rbx)`) and `avx2_groups` copied it twice more into its own
frame (`64(%rsp)` and `96(%rsp)`), all above `stack_scrub`. Moving the
loop into `#[inline(never)] avx2_groups_unscrubbed` and passing `k`
through `core::hint::black_box(k)` on entry stops `ArgumentPromotion` at
`avx2_groups_unscrubbed`: `xor_keystream` and `avx2_groups` pass `k` by
pointer with no copies, and both `avx2_groups_unscrubbed`'s frame (`words`
plus saves and any promoted copy passed to `eight_blocks`, ~700 bytes on
Windows x64) and `eight_blocks`' frame (552 bytes on SysV, 840 bytes on
Windows x64 with callee-saved `xmm6`..`xmm15`) lie strictly below
`avx2_groups` (~1.1 to 1.6 KiB total), so 2 KiB covers both with margin.
Break-checked on the wrapper: cutting `EIGHT_SCRUB` to `1024` failed the
default release test (finding splatted key words 3 to 7 at 2627 to 2815
bytes below); at `2048` the test passes on the default `x86-64`,
`-C target-cpu=x86-64-v3`, `-C target-cpu=x86-64-v3 --cfg ic_no_avx512`,
and `-C target-cpu=x86-64-v4` builds.

The scrub was first put in `chacha20_xor`, the public function, as the
other entries are. From there the residue was 2 to 3 KiB down, below
`xor_keystream`'s 1.7 KiB frame: 2 KiB failed the test, 3 KiB passed, and
4 KiB was the size with margin. That cost too much on short messages, so
the scrub moved down a frame. Written into `xor_keystream` itself, the loop
and the scrub's call made the AVX-512 backend's keystream, which runs
neither, about 20 ns slower at 512 bytes and 1 KiB, reproducibly (ranges
apart, two runs); out of line, as `avx2_tail` already is, that went.

Cost (measured before the `x86-64-v3` outer/inner split widened the scrub
from 1 KiB to 2 KiB). Each build against the base commit in a second
worktree, two binaries run alternately, each run a median of 31 batches;
below, the median of the runs' medians in nanoseconds, with their range.
The machine was at 100 percent CPU with other agents' builds. Seal does
not reach the scrub (the short path to 192 bytes, the stitched one from
512 on AVX2, the AVX-512 paths), so its rows are a control.

With `--cfg ic_no_avx512` (the AVX2 backend), 4 KiB from `chacha20_xor`,
six rounds, against 1 KiB from `avx2_groups`, eight:

| Operation | Base | 4 KiB | Ratio | Base | 1 KiB | Ratio |
| --- | --- | --- | --- | --- | --- | --- |
| XOR 64 B | 108.5 [97.7..114.6] | 105.4 [99.9..109.7] | 0.97 | 104.2 [101.2..108.2] | 107.3 [100.3..142.6] | 1.03 |
| XOR 512 B | 192.3 [184.3..241.0] | 214.6 [195.7..261.4] | 1.12 | 197.9 [184.5..242.6] | 209.4 [198.0..220.7] | 1.06 |
| XOR 1 KiB | 346.9 [328.0..363.6] | 377.9 [365.5..392.5] | 1.09 | 369.4 [350.3..484.4] | 362.7 [340.5..435.5] | 0.98 |
| XOR 8 KiB | 2498 [2464..2720] | 2626 [2480..3263] | 1.05 | 2795 [2406..3479] | 2527 [2514..3134] | 0.90 |
| XOR 64 KiB | 19565 [18977..20220] | 19638 [18947..21110] | 1.00 | 20155 [18927..28103] | 20057 [19177..22333] | 1.00 |
| Seal, 64 B to 64 KiB (control) | | | 0.98 to 1.05 | | | 0.93 to 1.02 |

The default build (the AVX-512 backend, which never reaches the scrub),
1 KiB from `avx2_groups`, ten rounds: XOR 0.98 to 1.01 and seal 0.97 to
1.01 at every size, XOR 512 B 191.6 [185.9..199.2] against 190.6
[177.5..215.3].

The scrub on its own, median of 31 batches of 200 000 calls, five runs:
512 bytes 11 to 13 ns, 768 bytes 12 to 13, 1 KiB 10 to 14, 4 KiB 25 to 29.
At 1 KiB that was about 10 ns a message on the AVX2 backend (5 percent of
the 512-byte keystream, 3 percent at 1 KiB, under half a percent from 8
KiB); widening to 2 KiB sits between the 1 KiB and 4 KiB figures while
the AVX-512 backend still never enters `avx2_groups` and stays at parity.

Not addressed here: the harness also found words of the one-time Poly1305
key (`r`, its powers, `s`) in the dead stack after the AEAD paths that do
not scrub (the AVX-512 backend's two-pass and scattered paths, the AVX2
backend's two-pass path from 193 to 511 bytes, and a few bytes after the
short path). That residue is the Poly1305 code's, not the keystream
kernels', and is left for a change of its own.

No probe's code changed: `xor_keystream` and `chacha20_xor` have no
probe, and the kernels are unchanged.

## Constant-time Base64url, 2026-12-09

`ic_core::codec` now provides padded and unpadded URL-safe Base64url
(RFC 4648 §5: `base64url_encode`, `base64url_encode_nopad`,
`base64url_decode`, `base64url_decode_nopad`, plus length helpers and
`alloc`/`std` wrappers). Like the hex and standard Base64 codecs beside them,
encoding and decoding use branch-free arithmetic character mapping
(`base64url_char`, `base64url_value` via `neg_mask`) with zero lookup tables
and no secret-dependent branches.

Decoding enforces RFC 4648 §3.5 canonical trailing zero bits in constant time
without branching on the secret bits: padded decode computes padding masks
`m_eq3` and `m_eq2` and checks `bad_bits = ((v1 & 0x0F) & m_eq2) | ((v2 &
0x03) & m_pad1)` via `neg_mask`, while unpadded decode checks `(v1 & 0x0F)`
or `(v2 & 0x03)` on the public remainder length. Validity is accumulated
behind `core::hint::black_box`, output bytes are masked with `valid`, and any
error wipes the output buffer to zero.

Four probes (`ct_base64url_encode`, `ct_base64url_decode`,
`ct_base64url_encode_nopad`, `ct_base64url_decode_nopad` in
`scripts/ct-audit/src/lib.rs`, added to `SYMBOLS` in `scripts/check-ct.py`)
gate all nine targets with zero findings and zero excuses, raising the gate
total from 1,069 to 1,105 checks (284 per x86-64 target, 96 per aarch64
target, 51 per 32-bit target). Scope matches the other codec probes:
fixed-size inputs (3/4 bytes padded, 2/3 bytes unpadded); input lengths and
loop counts are public.

## AVX2+BMI2 SHA-512/384 and HMAC-SHA-512/384 residue, 2026-12-09

On x86-64 with `std`, one-shot SHA-512/384 (`Core512::one_shot` ->
`avx2_512x2::digest_bmi2`) and HMAC over the 64-bit SHA-2 digests
(`HmacSha384`, `HmacSha512`, `HmacSha512_256`, `HmacSha512_224` via
`hmac_64_one_shot` -> `hmac_one_shot_bmi2` and `hmac_64_finish_into` ->
`hmac_finish_bmi2`) now use an AVX2+BMI2 register-ring schedule with
in-register tail padding (`< 112` bytes requires no stack message-schedule
buffer) and paired-block `two_blocks_ymm!` compression.

Two residue hazards were addressed:

- **Preventing `ipad` CSE spills in release:** in `hmac_one_shot_bmi2`, the
  outer compression is split into an out-of-line `#[inline(never)]` callee,
  `hmac_outer_bmi2`, so LLVM cannot CSE the `ipad` vector loads from the inner
  phase across the inner message loop and spill byte-swapped `ipad` words to
  dead stack. `hmac_outer_bmi2` reloads `ipad`, derives `opad` in `ymm`
  registers by XORing with `0x36 ^ 0x5c`, forms `outer_block_1` directly from
  `inner_h`, and reuses the single 2,560-byte `Wk` buffer that
  `hmac_one_shot_bmi2` wipes once before returning (`ipad`, `inner`, and
  `outer` drop through `Scratch`).
- **Debug-only macro spills:** in unoptimised (`#[cfg(debug_assertions)]`)
  builds, the `#[target_feature(enable = "avx2,bmi1,bmi2")]` callees spill
  every `tail_block_ymm!` and register-ring macro local to unnamed stack
  slots. `Core512::one_shot`, `hmac_64_one_shot`, and `hmac_64_finish_into`
  therefore call `ic_core::stack_scrub::<65536>()` under
  `#[cfg(debug_assertions)]`, at zero cost in release builds where the values
  stay in `ymm` registers and `Wk` is wiped on exit.

`crates/ic-mac/tests/no_std_residue.rs` (`hmac_leaves_no_key_or_message`)
paints 16 KiB of dead stack and checks HMAC-SHA-256, -384, -512, -512/256 and
-512/224 on both one-shot `mac` and in-place `new_in` + `finalize_into` paths
across short, block-aligned and oversized keys and messages for any eight-byte
run of the key, `ipad`, `opad` or message (as bytes, reversed or 4-byte
words). `scripts/check.sh` gates it in release both without `std` (portable)
and with `std` (AVX2+BMI2). Existing `ct_sha512_avx2_bmi2_*` probe kernels
are unchanged.

## ML-DSA PreparedSigningKey hygiene and zero-move SHAKE finalization, 2026-12-09

`ic_mldsa::{sign44, sign, sign87}::PreparedSigningKey` (`new` and
`new_streamed`) caches `K`, `tr`, `NTT(s1)`, `NTT(s2)`, `NTT(t0)` and (under
`std` via `new`) the expanded public matrix `A` for repeated zero-allocation
signing (`sign`, `sign_deterministic`, `sign_prehash`, `sign_mu`). Secret
handling and residue controls:

- **In-place construction and constant-time bounds:** `build_inner` constructs
  the key inside `ic_core::WipedSlot::<Self>` and checks every decoded `s1`
  and `s2` coefficient against `[-ETA, ETA]` without secret-dependent
  branches (`over |= c + ETA`, branching once on `over < 0` after scanning
  every row). On refusal (`MalformedEncoding`), `WipedSlot` drops and wipes
  every decoded polynomial before returning.
- **Drop wipe, MCDT and register guards, and `std` stack scrub:** `Drop` wipes
  `key`, `tr`, `s1_hat`, `s2_hat` and `t0_hat` (leaving public `a` alone);
  `Debug` is redacted and neither `Clone` nor `Copy` is implemented.
  Construction and signing hold `mcdt_and_wipe()` (`ic_core::mcdt::Guard` and
  `ic_core::vregs::Wipe`). Under `std`, constructors scrub `STACK_SCRUB`
  (`65536` bytes) via `ScrubOnDrop::<65536>` after the return slot is written,
  and signing entry points call `ic_core::stack_scrub::<65536>()` on exit.
- **Zero-move SHAKE finalization:** `ic_hash::Shake{128,256}::finalize_xof_in_place(&mut self, out)`
  (`#[doc(hidden)]`) finishes and squeezes the sponge in place without moving
  the `Zeroizing<[u64; 25]>` state by value. `ic-mldsa`'s `h` and
  `expand_mask_poly` call it, eliminating by-value `Shake256` copies holding
  `K` and `rho'` from `no_std` dead stack.

`crates/ic-mldsa/tests/no_std_residue.rs` verifies all three layers across
ML-DSA-44, -65 and -87: raw-memory volatile inspection after `drop_in_place`
(`prepared_signing_key_drop_wipes_all_secrets`), 128 KiB dead-stack 8-byte
run checks across valid and malformed `new`/`new_streamed` and all four
signing methods (`prepared_signing_leaves_no_secret_runs_in_dead_stack`,
release), and a 64 KiB `std` differential stack-scrub check
(`prepared_signing_scrubs_stack_below_caller`). `scripts/check.sh` gates it
in release both without `std` and with `std`.

## NIST EC key generation, P-521 fixed-base multiplication, and Ed448/X448 divsteps, 2026-12-09

- **FIPS 186-5 EC key generation (`ic_ec::nist::{ecdh,ecdsa}::generate`):**
  `sample_private_key` (out of line, `#[inline(never)]`) holds each candidate
  in `Zeroizing<[u8; 66]>`, masks P-521's seven unused top bits, evaluates
  both range bounds unconditionally via `ic_core::ct::is_zero(cand).not().and(ic_core::ct::lt_be(cand, order))`
  so timing does not distinguish zero from `>= n`, and wipes every rejected
  candidate before the next iteration. `generate` follows `sample_private_key`
  with `ic_core::stack_scrub::<DECODE_SCRUB>()` (`1024` bytes), runs the
  curve's FIPS 140-3 §10.3.A.2 pairwise consistency test inside
  `ic_core::module::conditional_self_test`, wipes both `private_out` and
  `public_out` on any failure (RNG error, 64-attempt exhaustion or PCT
  failure), and scrubs the full curve stack frame (`scrub_stack` /
  `scrub_sign_stack`) before returning. Checked by
  `ic-ec/tests/ecdsa_residue.rs::generate_leaves_no_key_or_rejected_candidate`
  (gated in release with and without `std` by `scripts/check.sh`) and
  `ic-ec/tests/stack_scrub.rs`.
- **P-521 constant-time fixed-base multiplication (`ic-ec/src/nist/p521_58.rs`,
  `p521_58/adx.rs`):** `P521::scan_affine` scans all 32 18-word affine
  generator-table entries under secret masks via AVX2 (`scan_avx2_18`, using
  `vpand`/`vpor`/`vmovdqu`, all on Intel's DOIT list) or SSE2
  (`p256_x86::scan_into::<18>`). `digits6_p521` recodes the 521-bit scalar in
  `Secret` into 87 canonical signed 6-bit digits with straight-line
  arithmetic. `adx::table_mul` runs 86 incomplete MULX/ADX mixed additions
  (`p521_add_affine`) via `add_affine_known_inf` — passing both `acc_inf` and
  `keep` through `arith::barrier2` and updating `acc_inf &= zero` without
  branches — wipes its workspace `ws`, and completes digit 86 with the
  complete addition (falling back to the 58-bit `Fe` `table_mul_portable`
  without BMI2/ADX). Existing generated/probed P-521 kernels (`p521_add_affine`,
  `p521_double`, `ct_p521_58_*`, `ct_p521_adx_*`) are unchanged.
- **Ed448 / X448 divsteps inversion (`ic-ec/src/nist/safegcd.rs::invert_448`):**
  64-bit `GF(2^448 - 2^224 - 1)` inversion now executes 21 written-out,
  out-of-line batches of 62 Bernstein-Yang divsteps (1,302 steps, meeting
  Theorem 11.2's `floor((49 * 448 + 80) / 17) = 1296` bound), reusing the
  same branch-free `divsteps_62` / `State::apply` / `State::finish` machinery
  audited for P-384 and P-521. `ct_ed448_fe_invert` on x86-64 and aarch64
  reads this implementation and passes within its existing ceiling
  (`counter loop <= 3`, no ceiling increase).

## Wave 3 EC/IFMA kernels and compiled-code probes, 2026-12-10

Six compiled-code probes were added to `scripts/ct-audit/src/lib.rs` and
`scripts/check-ct.py` to cover the Wave 2 and Wave 3 constant-time EC/IFMA
secret paths (no existing checker rule or existing symbol ceiling was widened):

- **Curve25519 eight-lane IFMA dual basepoint kernel
  (`ic-ec/src/f51x4.rs::mul_base_dual_asm`, probed as
  `ct_f51x4_mul_base_dual`, x86-64):** runs all 32 radix-16 dual-accumulator
  steps (`odd` in lanes 0..3, `even` in lanes 4..7) in 512-bit `zmm0..zmm15`
  only, with every register declared via `out("xmm0")..out("xmm15")` and closed
  with `vzeroupper` (zero `zmm16..zmm31` writes and zero opmask registers, so
  no undeclared AVX-512 clobber). Every vector instruction is on Intel's DOIT
  list; `ed25519::mul_basepoint` holds `ic_core::mcdt::Guard` around the IFMA
  path, `ed25519::mul_basepoint_compressed` and `ed25519::x25519_public_key`
  hold `ic_core::vregs::Wipe`, and `Ifma::mul_base_dual` zeroizes its 64-byte
  aligned `acc` and `op` stack buffers before returning. `ct_f51x4_mul_base_dual`
  excuses exactly 2 `counter loop` findings (the inner 8-entry scan and outer
  32-window pass).
- **P-521 four-lane AVX-512 IFMA scalar multiplication
  (`ic-ec/src/nist/p521_58/ifma.rs`, probed as `ct_p521_ifma_mul4`,
  `ct_p521_ifma_select`, and `ct_p521_ifma_mul_scalar`, x86-64):** computes
  four `GF(2^521 - 1)` lanes in 11x52-bit Mersenne-folded limbs using only
  `ymm0..ymm15` (declared via `out("xmm0")..out("xmm15")`, zero opmask
  registers, zero spills in `mul4_asm`), three-round homogeneous projective
  doubling (`double4`), four-round full projective addition (`add4`) whose
  lane shuffles are asm `vpermq`/`vpblendd`/`vpxor` (as intrinsics, LLVM
  rewrote them into `vblendps`, `vunpcklpd`, `vunpckhpd` and `vmovlhps`, which
  are not on Intel's DOIT list; the census of both functions is now integer
  domain only) and whose limb loads and stores are asm `vmovdqa` (`ld_dq`,
  `st_dq`; next to the asm shuffles LLVM emitted the intrinsics as
  `vmovaps`, and only `double4` and `add4` use them, because an asm load
  needs its address in a register and elsewhere that pushed
  `mul_scalar_impl`'s digit counter onto the stack), with the result written
  into an out-parameter through `Point::cmov` (returned, it was copied out
  with `vmovups`), and
  constant-time 16-entry AVX2 window selection (`select_window` via `ScanMasks`
  and `vpand`/`vpaddq` + branch-free `cond_negate_y`). `mul_scalar_bytes`
  guards `vpmadd52*` with `ic_core::mcdt::Guard` and clears vector registers on
  every exit via `ic_core::vregs::Wipe` (verified at runtime by
  `ic_core::vregs::residue_after` in
  `mul_scalar_agrees_with_portable_on_edges_and_leaves_no_vector_residue`),
  while `mul_scalar_impl` wipes all stack buffers (`w`, `base`, `acc`, `q`,
  `sum`, `tmp`, `sc`) before returning. `ct_p521_ifma_mul_scalar` probes
  `mul_scalar_impl` directly (matching `ct_p521_adx_mul_scalar`,
  `ct_p256_ifma_mul_scalar` and `ct_p384_ifma_mul_scalar`, since
  `ic_core::vregs::Wipe` is audited on every path separately by `ct_vregs_wipe`
  in `X86_WIPED_ALL`). Exact x86-64 counts: `ct_p521_ifma_mul4` has 0 findings
  and 0 excuses; `ct_p521_ifma_select` excuses 1 `counter loop` (the 16-entry
  scan); `ct_p521_ifma_mul_scalar` excuses 16 `counter loop`s (scalar's 66
  bytes, 105 five-bit windows, `load_point`'s two 9-row `Fp::mul` loops, 104
  middle digits; in `double4` two 9-limb carry-fold loops and one 11-limb
  round loop, and in `add4` two of each, every one stepping 32 bytes to a
  fixed 288 or 352 (the asm shuffles stopped LLVM unrolling three of them);
  `select_window`'s
  16-entry scan, `store_point`'s two 9-row `Fp::mul` loops, and final `Fp::mul`),
  1 `constant memset` (2,112-byte `Scratch`), and 12 `stack copy` calls
  (5,280-byte `w[1..16]` memset, nine 352-byte `Lanes11` window-build copies,
  and two 352-byte `*acc = *tmp` copies in `double5`; all stack wipes unroll to
  straight-line volatile zero stores).
- **P-521 AVX2 affine generator-table scan and 87-digit recoding
  (`p521_58::adx::scan_avx2_18` and `p521_58::digits6_p521`, probed as
  `ct_p521_adx_scan_affine` on x86-64 and `ct_p521_digits6` on all 64-bit
  targets):** `ct_p521_adx_scan_affine` excuses 1 `counter loop` (32 18-word
  entries) and is registered in `STACK_CLEAN` (8 symbols total), verifying zero
  uncleared stack stores in its frame. `ct_p521_digits6` excuses 2 `counter
  loop`s on both x86-64 and aarch64 (the 66-byte load into `Secret` and the 86
  six-bit windows; the top digit and `Secret` wipe are straight-line).
- **Ed25519 half-size verification (`ed25519::half_size_scalars` and
  `quad_mul` across IFMA, ADX and portable paths):** operates exclusively on
  public verification inputs (`R`, `A`, `S`, `k`) and is variable time by
  design, like `double_mul`, so it adds no CT probe. Its Lehmer-accelerated
  half-size scalar reduction works modulo `8 * L` and requires odd `v0` so
  cofactorless RFC 8032 torsion semantics on `R` and `A` remain exact, falling
  back to 256-bit `double_mul` on the rare inputs where reduction does not
  produce an odd `v0`.

`python scripts/check-ct.py` (rustc 1.100.0) passes with 0 failures across all
9 targets and both x86-64 feature builds: 290 probes on each x86-64 target (60
checked for cleared vector registers, 8 `STACK_CLEAN`), 97 on each aarch64
target, and 51 on each 32-bit target — 1,121 gating probe/target checks plus 5
feature-build checks (`+avx512f`: 1, `+bmi2+adx`: 4). Injecting a secret-driven
branch into each of the six new probes (on x86-64, and on aarch64 for
`ct_p521_digits6`) and an uncleared stack store into `ct_p521_adx_scan_affine`
each failed the checker as expected.

## Wave 2/3 remaining kernel probes, 2026-12-10

Five more compiled-code probes were added to `scripts/ct-audit/src/lib.rs` and
`scripts/check-ct.py` to close the remaining Wave 2/3 secret-path audit gaps
(no existing checker rule or existing symbol ceiling was widened):

- **Ed448 / X448 Bernstein-Yang divsteps inversion
  (`ic-ec/src/nist/safegcd.rs::invert_448`, probed as
  `ct_safegcd_invert_448`, all six 64-bit targets in `ED448`):** directly
  probes `invert_448` modulo `2^448 - 2^224 - 1` (21 written-out 62-step
  batches, 1,302 divsteps). Passes with 0 findings and 0 excuses on both
  x86-64 targets and all four aarch64 targets.
- **P-521 fixed-base MULX/ADX generator-table multiplication
  (`ic-ec/src/nist/p521_58/adx.rs::table_mul_bytes_with`, probed as
  `ct_p521_adx_table_mul`, x86-64):** shares the exact arithmetic of
  `adx::table_mul` (recoding into 87 signed 6-bit digits, 86 incomplete
  MULX/ADX mixed additions via `add_affine_known_inf` with `arith::barrier2`
  over `acc_inf` and `keep`, `ws.zeroize()`, and digit 86's complete
  addition) over a caller-supplied fixed window table. Excuses
  `{"counter loop": 6, "constant memset": 1}` (2 loops in `digits6_p521`, the
  1,216-byte memset for `ws`, the 86-window loop, the 32-entry `select_into`
  scan, the 1,240-byte `ws.zeroize()` loop, and the 9-row `Fp::mul` loop in
  digit 86's complete addition; 0 `stack copy`).
- **AVX2+BMI2 SHA-512 one-shot and HMAC-SHA-512 kernels
  (`ic-hash/src/sha2/avx2_512x2.rs`, probed as `ct_sha512_digest_bmi2`,
  `ct_hmac_sha512_one_shot_bmi2`, and `ct_hmac_sha512_finish_bmi2` on fixed
  64-byte inputs, x86-64):** covers `digest_bmi2`, `hmac_one_shot_bmi2`, and
  `hmac_finish_bmi2` directly on secret HMAC keys and midstates. Because these
  kernels are pure Rust AVX2/BMI2 intrinsics with no inline `asm!` blocks
  (matching `ct_sha512_avx2_bmi2_compress2` and `ct_hmac_sha256_*`),
  `X86_WIPED` / `X86_WIPED_ALL` stays at 60. Ceilings in `X86_EXCUSE_CEILINGS`:
  - `ct_sha512_digest_bmi2`: `{"counter loop": 1}` (`digest_short_bmi2`'s
    `cmpq $48` round-block loop).
  - `ct_hmac_sha512_one_shot_bmi2`: `{"counter loop": 3, "renamed counter loop": 1}`
    (the two `two_blocks_ymm!` loops `cmpq $688` and `cmpq $1528`,
    `hmac_outer_bmi2`'s first loop `cmpq $688`, and `hmac_outer_bmi2`'s
    second loop `cmpq $1528`).
  - `ct_hmac_sha512_finish_bmi2`: `{"counter loop": 2}` (inner tail and outer
    block `compress_regs_body!` `cmpq $48` loops).
- **Scoped `"renamed counter loop"` rule (`scripts/check-ct.py`):** in
  `hmac_outer_bmi2`'s second loop, LLVM initializes the round-table byte
  offset (`movl $248, %r15d`), copies it across 64-bit GPRs before spilling
  and reloading it around the loop body, steps `%rcx` by `$256`, and moves
  `%rcx` back into `%r15` on the back edge. Rather than widening `"counter loop"`
  for existing probes, `X86Body._renamed_counter` adds a separate rule name
  using forward must-dataflow from a public immediate-initialized 64-bit
  register (permitting only whole 64-bit `movq` register copies, non-escaping
  stack spill/reload, and constant additions, and requiring every back edge to
  deliver a stepped copy to the header register). Only probes that explicitly
  budget `"renamed counter loop"` in `X86_EXCUSE_CEILINGS` (currently only
  `ct_hmac_sha512_one_shot_bmi2`, ceiling 1) may use it.

`python scripts/check-ct.py` (rustc 1.100.0) passes with 0 failures across all
9 targets and both x86-64 feature builds: 295 probes on each x86-64 target (60
checked for cleared vector registers, 8 `STACK_CLEAN`), 98 on each aarch64
target, and 51 on each 32-bit target — 1,135 gating probe/target checks plus 5
feature-build checks (`+avx512f`: 1, `+bmi2+adx`: 4). Break-checking confirmed
rejection on every new probe: injecting a secret-dependent branch into
`invert_448` failed `ct_safegcd_invert_448` on both x86-64 and aarch64, into
`add_affine_known_inf` failed `ct_p521_adx_table_mul`, into `digest_short_bmi2`
failed `ct_sha512_digest_bmi2`, into `hmac_outer_bmi2` failed
`ct_hmac_sha512_one_shot_bmi2`, and into `hmac_finish_bmi2` failed
`ct_hmac_sha512_finish_bmi2`.

## 0.10.0 Wave 1 secret-path kernel probes, 2026-12-10

Twenty-nine compiled-code probes (20 in `X86_ONLY` and 9 in `PQ_ENCODE_64` on
all six 64-bit targets) were added to `scripts/ct-audit/src/lib.rs` and
`scripts/check-ct.py` to cover the 0.10.0 Wave 1 secret-path assembly, SIMD,
and specialized encoding kernels (no existing checker rule or existing symbol
ceiling was widened):

- **Curve25519 fused 251-step X25519 IFMA Montgomery ladder
  (`ic-ec/src/f51x4.rs::x25519_ladder_loop_asm`, probed as
  `ct_x25519_ifma_ladder`, x86-64, `X86_WIPED`):** directly probes the fused
  251-step clamped ladder (`pos = 253..=3`) with in-loop public-index scalar
  bit extraction, branch-free conditional swap, and in-block spill zeroing,
  followed by `vzeroall` (mirroring `Ifma::x25519_ladder`'s
  `ic_core::vregs::Wipe`). Passes `X86_WIPED` (confirming only `ymm0..ymm15`
  are touched and cleared), zero `movmsk`, and excuses `{"counter loop": 1}`.
- **P-256 homogeneous projective AVX-512 IFMA kernels
  (`ic-ec/src/nist/ifma.rs::p256_proj`, probed as `ct_p256_proj_double_n`,
  `ct_p256_proj_add_ct`, and `ct_p256_proj_scan16`, x86-64):** directly probes
  the three constant-time projective kernels (`p256_proj_double_n` at fixed
  `WIDTH = 5`, `p256_proj_add_ct`, and `scan16_p256_asm`).
  `ct_p256_proj_double_n` (`X86_WIPED`) excuses `{"counter loop": 1}`;
  `ct_p256_proj_add_ct` (`X86_WIPED`) passes straight-line with 0 findings and
  0 excuses; `ct_p256_proj_scan16` (`STACK_CLEAN`, 9 symbols total) passes
  straight-line with 0 findings, 0 excuses, and zero uncleared stack residue.
- **Short-message ChaCha20 AEAD kernels
  (`ic-cipher/src/chacha/zmm.rs` and `chacha/avx2.rs`, probed as
  `ct_chacha20_short_pair_vl`, `ct_chacha20_short_pair_vl_xor`,
  `ct_chacha20_short_quad`, `ct_chacha20_avx2_short_pair`, and
  `ct_chacha20_avx2_short_pair_xor`, x86-64):** probes both `XOR_IN_PLACE = false`
  and `true` instantiations of `zmm::short_pair_vl` and `avx2::short_pair_aead`
  plus `zmm::short_quad`. All three `zmm` probes are registered in `X86_WIPED`
  (confirming `ymm0..ymm5` / `zmm0..zmm5` clearing before exit, bringing
  `X86_WIPED` + `X86_WIPED_ALL` to 66 total); all five excuse
  `{"counter loop": 1}` (the 10-double-round loop).
- **ML-KEM AVX2 subtraction, fused `ByteDecode_d + Decompress_d`, and
  multiply-free `ByteEncode_d` (`ic-mlkem/src/avx2.rs`, probed as
  `ct_mlkem_avx2_sub_assign`, `ct_mlkem_avx2_decode_decompress_{1,4,5,10,11}`,
  and `ct_mlkem_avx2_byte_encode_{4,5,10,11,12}`, x86-64):** verifies pure
  integer AVX2 with zero `pmovmskb` / sign-mask moves, zero secret branches,
  and zero division. `sub_assign`, `decode_decompress_{1,4,5,10}`, and
  `byte_encode_4` pass straight-line with 0 excuses; `decode_decompress_11`
  and `byte_encode_{5,10,11,12}` excuse `{"counter loop": 1}`.
- **64-bit portable ML-KEM and ML-DSA specialized bit-packing and unpacking
  (`PQ_ENCODE_64`, all six 64-bit targets: `ct_mlkem_byte_encode_12`,
  `ct_mldsa_bit_pack_{eta2,eta4,t0}`, and
  `ct_mldsa_bit_unpack_{eta2,eta4,t0,y18,y20}`):** probes
  `ic-mlkem/src/encode.rs::encode_twelve` (scalar `ByteEncode_12` for secret
  keys) and `ic-mldsa/src/encode.rs`'s specialized `u32`/`u64` secret-path
  packers and unpackers (`s1`/`s2` at `eta = 2` and `eta = 4`, `t0` at 13
  bits, and signing mask `y` at 18 and 20 bits). Each excuses
  `{"counter loop": 1}` on both x86-64 and aarch64. On AArch64, LLVM
  auto-vectorizes `eta2` pack/unpack with in-register NEON `tbl` using
  compile-time `.LCPI` constant shuffle indices and `eta4` unpack with
  widening `usubw`/`usubw2` (the subtraction duals of `uaddw`/`uaddw2`); those
  three vector-destination-only NEON mnemonics (which write neither GPRs nor
  NZCV flags) were added to `_A64_DEST` in `scripts/check-ct.py` with positive
  and negative coverage in `scripts/test-check-ct.py`.
- **`ic-mldsa::lanes::expand_mask` (`no_std` boundary):** `ic-mldsa/src/lanes.rs`
  is gated behind `#[cfg(any(test, feature = "std"))]` (matching
  `ic-mlkem/src/lanes.rs`) because runtime `KeccakX4`/`KeccakX8` CPU dispatch
  requires `std`, whereas `scripts/ct-audit` builds `#![no_std]` without
  `std`. Rather than forcing `std` into the `#![no_std]` audit harness, its
  batched Keccak permutations remain directly audited by `ct_keccak_x4_permute`,
  `ct_keccak_x4_permute_avx512vl`, and `ct_keccak_x8_permute`, and its 18-bit
  and 20-bit signing-mask unpacking arithmetic is directly audited across all
  six 64-bit targets by `ct_mldsa_bit_unpack_y18` and
  `ct_mldsa_bit_unpack_y20`.

`python scripts/check-ct.py` (rustc 1.100.0) passes with 0 failures across all
9 targets and both x86-64 feature builds: 324 probes on each x86-64 target (66
checked for cleared vector registers, 9 `STACK_CLEAN`), 107 on each aarch64
target, and 51 on each 32-bit target — 1,229 gating probe/target checks plus 5
feature-build checks (`+avx512f`: 1, `+bmi2+adx`: 4). Break-checking confirmed
rejection on every single new probe: injecting a secret-dependent branch into
each of the 29 kernels failed all 29 corresponding probes on x86-64 and all 9
`PQ_ENCODE_64` probes on aarch64, and injecting an uncleared stack store into
`scan16_p256_asm` additionally tripped `STACK_CLEAN` on `ct_p256_proj_scan16`.

## SHA-2's digest conversion, unoptimised, 2026-12-18

The 0.11.0 publication record (docs/export/) lists one finding as
unresolved: with debug information turned off in the dev and test profiles,
`ic-kdf`'s `no_std_residue` test found bytes of HKDF-SHA-384's third block of
output in dead stack after `derive` returned. It reproduced on 0.10.2, and
with the default debug information the test passed.

### What was left, and where

Instrumenting the test's image showed two adjacent copies of the same eight
bytes: bytes 40 to 47 of `T(3)`, the last word of the SHA-384 digest, in
big-endian order. That is a `u64::to_be_bytes` result. `Core512::finalize_into`
converted each word of the chaining value with `to_be_bytes`, and in an
unoptimised build neither it nor the functions it calls (`to_be`,
`to_ne_bytes`) is inlined, so each conversion leaves its bytes in
temporaries. The last conversion is the digest's last word, and nothing
wipes it. Whether a later frame overwrites it depends only on layout:
debug information changes how an unoptimised build lays out its frames, and
with it on, a later frame happened to land on those bytes. Adding a marker
local to a few frames moved them enough that the test passed without any
fix, so the default profile's pass was luck. SHA-256 does the same with
four-byte words, which the test's eight-byte runs do not see.

### What did not work

- **Wiping the converted array** (`let mut b = w.to_be_bytes(); ...;
  b.zeroize()`): the copies made inside the callees, and the call's own
  temporary, were still there.
- **Shifting each byte out of the word** instead of converting: the bytes
  form went, and the whole word, as the schedule-word form the test also
  looks for, was left in a spill slot instead, under both profiles.
- **`ic_core::stack_scrub` at the end of `finalize_into`**: a scrub clears
  only the stack below the frame it runs in, and the temporaries were in
  `finalize_into`'s own frame.

### What changed

The finalizers convert in `be32_into` and `be64_into`, which are
`inline(never)` when debug assertions are on and `inline(always)` otherwise,
and then call `scrub_conversion`, which in the same builds clears the 1 KiB
below the finalizer, where those functions' frames and their callees' were.
Optimised, the conversion is inlined into the finalizer exactly as before
and no scrub is compiled.

### Evidence

- The test passes with debug information off and on, without `std`.
- Removing the scrub, or inlining the conversion back into the finalizer,
  brings the residue back with debug information off: the same two copies
  of `T(3)`'s last word.
- `scripts/check.sh` runs the test with debug information off as well, so
  the layout that showed the residue is checked from now on.

