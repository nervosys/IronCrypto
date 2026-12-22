# NERVOSYS cryptographic resilience roadmap

These work packages track experimental development in IronCrypto.
No external review. Do not use the prototypes for real messages.

## Checklist

Implemented. Packages 1 to 4 and the verification below first shipped in
0.12.0, behind `--cfg ic_experimental`: a release containing them is not a
release that enables them, and the deployment gates are still open, so
nothing here is ready for a real message. The packages are numbered, not
versioned; a later one will take the version of the release that first
contains it.

- [x] Package 1 — authentication, pad encryption, seeded extraction, entropy accounting, threshold custody and ontology
- [x] Package 2 — single-use pages, directional channels, crash recovery, rollback detection and exhaustion
- [x] Package 3 — runtime restrictions, profiles, inventory, simulation, assessment and budgets
- [x] Package 4 — IronKeys custody and IronComplianceScanner evidence integration
- [x] Verification — negative tests, mutation checks, self-tests, integrity, lint, workspace and embedded builds
- [ ] Deployment gates — independent cryptographic review, measured physical entropy, external rollback anchor and operational drill

The scenario assumes practical attacks against all computational assumptions. A proof alone gives no practical running time. This work cannot recover the confidentiality of old traffic, establish a public trust root after a break, or make an already compromised endpoint trustworthy.

## Scope and trust boundary

The dependency-free implementation lives in `ic_core::its`, re-exported as
`ironcrypto::its`. It is built only on request, with
`RUSTFLAGS="--cfg ic_experimental"`: without that flag the crates contain none
of it, nor `ironcrypto::resilience`, `ic resilience` or the restriction to it,
and the ontology reports the three constructions as excluded. A compiler flag
rather than a Cargo feature, as for `ic_approved_only`, so that no dependency
can turn it on for a build that did not ask (`scripts/experimental.sh` checks
that configuration). Build just `ic-core` without default features for a small
offline image. There is no new dependency in the published workspace. The
`ic_approved_only` configuration omits the experimental API. The new
algorithms have component self-tests, and the automatic selector never offers
them as replacements for conventional protocols.

This model covers an unbounded adversary on the link. A trusted host, an
independently assessed physical source, private delivery of matching books,
and an independent monotonic counter at each end remain prerequisites.
The implementation cannot establish those facts from bytes or from a
provider description. It cannot prevent a host copying unspent material,
cloning two endpoints, or lying about provenance. It provides neither public
signatures nor online key agreement. Traffic volume, timing, stream IDs and
loss of availability remain visible.

## Provisioning a pair

1. Assign distinct nonzero stream IDs and source batch IDs. Issue one book
   per direction. Use identical pages at the two ends of a direction, with
   opposite send and receive roles. Never reassign a batch to a new stream,
   even after a failed installation. Protect the binding and delivery against
   substitution and disclosure independently of online signatures.
2. Assess the conditional min-entropy of the physical input, including side
   information, before extraction. `Evidence` records a source, batch and
   lower bound. For `N` output bytes require at least `8N + 256` bits.
   `extract` consumes and wipes its input, requires a fresh independent uniform
   public seed of `input.len() + N` bytes and writes into `Zeroizing`. No OS
   RNG, stream cipher or deterministic generator can replace this assessment.
   Repeating a source or choosing a dependent seed invalidates the bound.
3. For threshold backup use `ironcrypto::resilience::split_book` on an isolated
   provisioning host. It consumes exactly `threshold - 1` independent,
   separately extracted coefficient bytes per book byte. Authenticate and
   protect every share independently. Before activating the emergency gate,
   recover with the existing Shamir combine operation in a trusted environment.
   A threshold of shares discloses the whole book. Shares provide no integrity.
   Never restore the counter from this backup.
4. Provision a unique `Binding` at the counter service for each endpoint.
   It includes the book identity, role, provenance, fixed payload width, and
   number of pages. Check these against authenticated provisioning records.
   Physically isolate the counter from snapshots and never allow its value to
   decrease. Mount the whole original book using `Book::mount`.
5. Stop when the book runs out. Replenish by issuing a separate, independently
   provisioned book. There is no fallback to a weaker or reused key.

## Construction and budget

For an `n`-byte fixed payload each page uses `2n + 57` independent bytes.
The first `n` bytes are a pad. A 25-byte header encodes a big-endian u64
stream ID, a direction byte (forward 0 or reverse 1), a big-endian u64
sequence starting at zero and a big-endian u64 payload length. The
authenticator covers this header followed by the ciphertext. The remaining
page bytes are `n + 41` bytes for the Toeplitz matrix and a fresh 16-byte
mask. Every page is single-use. The public `Frame` carries the routing
fields and tag separately from the payload. Its Rust memory layout is not
a serialization format.

The binary Toeplitz product numbers bits most significant first. For `b`
input bits, row `r` and column `c` use bit `b - 1 - c + r` of the seed.
One trailing seed bit is unused. For any fixed nonzero input difference the
product with a uniform random matrix is uniform. One can solve for one new
diagonal bit in each row using the first nonzero difference bit. The
independent mask hides the product on the observed message. With ideal keys
and one verification attempt per page the substitution bound is `2^-128`
per attempt. For multiple pages apply a union bound and add the statistical
distance of the key material from uniform. This is a bound under assumptions,
not a security evaluation of the code.

The seeded extractor uses the same universal family with an independent
public seed. The 256-bit entropy margin targets statistical distance at
most `2^-128` per extraction by the leftover hash lemma. Multiple batches
need separate conditional bounds and error accounting. The reference
matrix product scales quadratically for large extraction batches. Size
batches and benchmark the provisioner before planning high-volume use.
The CLI assumes one extraction per direction, without backup shares, spare
pages, extractions for coefficients, public seed storage or redundancy.

```console
ic resilience key-budget --days 365 --frames 1 --bytes 1024 --directions 2
```

This reserves 2,105 bytes per page, 768,325 bytes per direction, or
1,536,650 secret bytes at each endpoint. Counts are exact decimal strings.
Each endpoint has one transmitting and one receiving book.

## Operations and recovery drill

```console
ic resilience inventory --json
ic resilience assess --scenario p-equals-np --json
ic resilience simulate --without one-way-functions --json
ic resilience simulate --without module-lwe --profile diversified --json
ic resilience simulate --profile lockdown --json
```

These operations are read-only. The default inventory describes the registry.
Use `--scanner` or `--ironkeys` on inventory or assessment to read a single
report from stdin. Inputs are bounded to 8 MiB and 50,000 entries. Unknown
subjects are counted, and the output omits source paths, excerpts and key
handles. Coverage gaps always require review. A conditional algorithm still
requires independent checks of availability, provenance and custody.

`Profile::choose` supports standard and post-quantum selection. Diversified
selection accepts a primary hybrid only when two standing components each
have a distinct assumption missing from the other. This does not prove
independence. Information-theoretic and lockdown profiles refuse every
ordinary selection. Use the separate offline API only after provisioning.

For a live incident isolate the host, stop workers, discard live cipher
contexts and sessions, and verify recovery media and the boot policy offline.
After any conventional startup checks, call `ironcrypto::resilience::offline_only()`
before starting workers. It closes the ordinary service gate irreversibly for
this process. `lockdown()` also stops the emergency channel. The gates cannot
revoke output already copied, raw block operations on an existing cipher,
internal APIs or other copies of the library in the process. Persist policy
outside the host's rollback domain. For an offline image build just the core
with `RUSTFLAGS="--cfg ic_experimental --cfg ic_information_only"` and `cargo build -p ic-core
--no-default-features`. Verify that image independently and enforce its
selection at boot. Never rely on a running process flag surviving a reset.

The counter advances atomically before encryption or tag verification.
A bad tag burns the expected page. A replay, wrong direction or incorrect
width consumes nothing. A failed or ambiguous advance poisons the handle.
Drop it, check the external witness, and remount. The remaining buffer is
wiped on drop. If peers lose synchronization, retire the affected stream and
switch to a fresh book by an authenticated offline procedure. Do not rewind,
automatically skip, or retransmit with reused material.

## Sibling adapters and verification

The separate `integrations/resilience` workspace expects neighboring
`IronKeys` and `IronComplianceScanner` checkouts. Its `inventory` function
converts opened IronKeys `KeyReport` values to `ironkeys-resilience/1`
and conservatively reports incomplete device coverage. The CLI accepts the
scanner's canonical `ironcompliancescanner-scan/0` format. Treat scan
reports as evidence only. Other library versions linked into these tools
have independent gates.

`Journal` applies IronKeys hardware custody policy, checks the latest
public receipt against a separate `Witness` and writes a new exclusive
receipt after each durable device advance. Use operator-controlled storage.
A missing current receipt fails closed. After independently verifying the
device and binding, `reconcile` can recreate that receipt without changing
the counter. A corrupt existing receipt requires manual review. The file
journal alone cannot detect coordinated rollback. The test witness models
atomic reservations in memory. A production device implementation and
physical tests are outstanding.

```powershell
$env:RUSTFLAGS = '--cfg ic_experimental'
cargo build -p ic-cli
$env:IC_RESILIENCE_BIN = (Resolve-Path 'target/debug/ic.exe').Path
cargo test --manifest-path integrations/resilience/Cargo.toml
```

Both builds need `--cfg ic_experimental`: without it `ic_core::its` is not
in `ic-core`, so the harness does not compile, and `ic` has no
`resilience` command for its tests to call. If Cargo uses a custom target directory, set `IC_RESILIENCE_BIN` to its
newly built executable. Run the workspace tests separately. The constructed
fixtures compare the full frame tag and extractor with independent bit-level
products, simulate stale mounts and lost acknowledgements, and exercise
exhaustion, failed authentication, corrupted receipts and recovery. Removing
tag verification, skipping the durable advance, or preventing sequence
increment each broke the corresponding test in an isolated copy.

### Local verification record

Re-measured on 2026-12-22 against 0.12.0 as published, in a clean worktree;
the figures before that date were taken before FrodoKEM's ten parameter sets
were added and read low. The workspace run passed 2,426 tests with 53 ignored.
All eight channel tests passed under `--cfg ic_experimental`, as did the ninth,
the startup check gated on `ic_information_only`. All three cross-repository
tests passed with constructed inputs, with `IC_RESILIENCE_BIN` set to an
`ic_experimental` build of the CLI: without it those two bridge tests fail by
design rather than skip. The CLI reported 173 self-tests passed and a matching
integrity tag. The approved-only ontology and self-test suites passed with the
test-only startup bypass.

The `thumbv7em-none-eabihf` build without default features, formatting checks,
strict Clippy checks and workspace documentation build passed. The new
modules had zero `ic lint` findings. The OS entropy provider had the same
eleven line matches as before the change. Those four checks were not re-run on
2026-12-22 and are recorded as of the original run; the pre-push `check.sh` on
0.12.0 covered the embedded build, formatting, Clippy and the documentation
build.

Also on 2026-12-22: the inventory reported 196 registry entries, of which the
`p-equals-np` assessment classified 191 as affected and five as conditional,
and it refused all ten ordinary intents. The 191 is ten higher than this record
first said, which is exactly FrodoKEM's ten new sets; an assessment that
classified fewer entries than the registry holds would be the thing to look
into. Those counts describe the published 0.12.0 registry.

### References

- [Shannon, Communication Theory of Secrecy Systems](https://doi.org/10.1002/j.1538-7305.1949.tb00928.x)
- [Wegman and Carter, New Hash Functions and Their Use in Authentication and Set Equality](https://doi.org/10.1016/0022-0000(81)90033-7)
- [Ma et al., Postprocessing for quantum random-number generators](https://doi.org/10.1103/PhysRevA.87.062327)
- [Portmann, Key recycling in authentication](https://arxiv.org/abs/1202.1229)
