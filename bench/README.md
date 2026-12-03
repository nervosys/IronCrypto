# Benchmarks

This package is excluded from the library workspace and is not published.
Its comparison dependencies never enter the library's dependency graph.

Build before measuring, then invoke the executable directly to avoid including
compilation in the run:

```console
cargo build --manifest-path bench/Cargo.toml --release
<target-directory>/release/ic-bench ecdh
```

`cargo metadata --manifest-path bench/Cargo.toml --no-deps --format-version 1`
reports the target directory. The executable is `ic-bench.exe` on Windows.
Without `ecdh`, the executable runs the existing full throughput suite; `soft`
labels its software-AES comparison (see the module comment in `src/main.rs`
for the required build flag).

The focused P-256 ECDH diagnostic warms both implementations, then records
twenty pairs of 200 operations, alternating which implementation runs first.
Inputs and outputs pass through `black_box`. A setup assertion compares the
shared secrets with `ic_core::ct::verify`. Fixtures are deterministic; raw
shared secrets are discarded, never used as encryption keys.

The APIs do different work: IronCrypto parses and validates the SEC1 peer on
each call, while RustCrypto receives a pre-parsed public key. The CSV batch
rows and min/median/max summaries expose the observed spread. This is an
implementation comparison, not a controlled before/after measurement of a
source change and not a constant-time test. Record CPU load, compiler, source
revision and executable hash alongside results. Run on a quiet host before
drawing performance conclusions; overlapping measurements support parity.

For a source change, build both revisions first and alternate their executions
under the same conditions, minutes apart. Preserve each run's spread and treat
effects smaller than the observed noise as unresolved.

## verified-garbage

`ic-bench vg` compares IronCrypto with
[pyca/verified-garbage](https://github.com/pyca/verified-garbage), a Rust
library whose primitives are assembly generated from Lean proofs. It is a git
dependency pinned to one commit in `Cargo.toml`; the first fetch is about
half a gigabyte. Narrower runs: `vg-aead`, `vg-hash`, `vg-ec`, `vg-pq`,
`vg-rsa` (2048, 3072 and 4096 bits; `vg` runs 2048 only) and `vg-kdf`
(HKDF, PBKDF2, Argon2id; not part of `vg`).

Every row is checked before it is timed. Where the algorithm is
deterministic both libraries compute the same output from the same inputs and
the bytes are compared: digests, MACs, AEAD output under a fixed key and
nonce, public keys, X25519/X448/ECDH secrets, Ed25519/Ed448 and RFC 6979
ECDSA signatures, ML-KEM keys, ciphertexts and implicit rejections from fixed
seeds, deterministic ML-DSA signatures and RSA PKCS#1 v1.5 signatures. PSS is
checked by each library verifying the other's signatures. A failed check
skips the row, prints `MISMATCH`, and the run exits with status 1.
`VG_BENCH_FLIP=<text>` flips one byte of IronCrypto's output in each check
whose name contains the text, to confirm the checks catch a difference.

Timing alternates the two libraries batch by batch, swapping the order every
round, with one call count for both. Each figure is the median of seven
batches with the fastest and slowest beside it; where the two ranges overlap
the row says parity. The header prints both libraries' selected backends.
For the run without AVX-512, build with `--cfg ic_no_avx512` and set
`VG_CPU_FEATURES=ssse3,sha,aes,pclmulqdq,avx,avx2,bmi1,bmi2,adx`.

Rows whose two sides do different work say so in their label: ML-DSA key
generation includes IronCrypto's FIPS 140-3 pairwise test, and the
`vg key prepared` ML-DSA rows set verified-garbage's prepared keys against
IronCrypto's unprepared ones because IronCrypto has none. The module comment
in `src/vg.rs` gives the rest. Figures from a machine that is also compiling
are provisional; record the load with them.

## Stack use

`ic-bench stack [mldsa] [mlkem] [ec] [hmac]` reports each operation's peak stack use and its time.
It paints a megabyte of a 16 MiB thread's stack, runs the operation once
through a call that cannot be inlined, and finds the deepest byte that changed;
an empty operation measured the same way is subtracted. That is byte-granular
on any host, where probing for the smallest thread stack that completes is
page-granular on Linux and 64 KiB-granular on Windows. Signing and key
generation cycle through 64 inputs, so their times average over the number of
rejection attempts rather than reporting one message's. Compare two revisions
the same way as any other change: build both, then alternate their runs.
