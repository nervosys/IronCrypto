# Security policy

## Reporting a vulnerability

Report privately, not as a public issue. Open a GitHub security advisory on
`nervosys/IronCrypto`, or contact the maintainers directly if you cannot.

Useful reports include the version or commit, what you observed, and the
smallest input that shows it. A failing test is the most useful form. If you
believe the finding is exploitable, say what you think an attacker gains — that
is what decides how fast it moves, and it is the part nobody else can supply.

You do not need a working exploit to report something. A convincing argument
that a bound is wrong, a comparison is not constant time, or a validation step
is missing is worth reporting on its own.

## What this project can and cannot claim

**IronCrypto is not FIPS 140-3 validated.** It has no CMVP certificate.
`ic_ontology::runtime::has("fips-validated")` returns `false`, and a test
asserts it keeps returning `false` until a certificate exists. The library
implements FIPS 140-3's *operational discipline* — an approved-mode policy,
self-tests before first use, a latching error state, service indicators — which
is a prerequisite for pursuing validation and is not validation. Do not use it
where a contract requires validated cryptography; CMMC `SC.L2-3.13.11` is
recorded as unmet for exactly this reason.

**The post-quantum schemes are vector-tested.** This section used to say that
ML-KEM-768, ML-DSA-65 and AES-GCM-SIV were experimental and checked against
nothing but themselves. That stopped being true when the vectors went in, and
the wording outlived it:

| | checked against |
|---|---|
| ML-KEM-512, -768, -1024 | for each: 25 key generation and 25 encapsulation cases, NIST ACVP FIPS 203 |
| ML-DSA-44, -65, -87 | for each: 25 key generation and 30 signature cases, NIST ACVP FIPS 204 |
| AES-GCM-SIV | 50 cases, RFC 8452 appendix C |

Every case in each parameter set, not a selection, and the ML-DSA signature
cases cover both the deterministic and the hedged path. `testvectors/` records
the provenance down to the upstream commit. All three are `available` in the
ontology and usable in the approved mode; `ic ontology show <id>` is the
current answer and this file is not.

Interoperability is a separate question: matching NIST's vectors shows the
algorithms are right, not that a handshake with some other implementation
completes. For all six parameter sets there is now evidence of that as well,
checked here against OpenSSL 3.5.7. `ironcrypto/tests/openssl_interop.rs` runs
on every build from fixtures OpenSSL produced
(`testvectors/openssl-ml-kem.json`, `testvectors/openssl-ml-dsa.json`):

- Key generation from OpenSSL's seed reproduces OpenSSL's keys, both halves,
  for every set.
- ML-DSA signatures made deterministically here are byte for byte OpenSSL's,
  with and without a context string, and OpenSSL's hedged signatures verify
  here.
- ML-KEM ciphertexts from OpenSSL decapsulate here to OpenSSL's secret.

Two directions need OpenSSL at test time and were checked once by hand
instead, on 2026-09-29: ML-KEM ciphertexts made here decapsulate in OpenSSL to
the same secret, and hedged ML-DSA signatures made here verify in OpenSSL, for
all six sets. `docs/FIPS.md` records how.

Beyond that, IronSocketLayer, a TLS 1.3 stack built on these crates, reports
against OpenSSL 3.5 (nervosys/IronSocketLayer, commit 692e800):

- ML-KEM-1024 key exchange, alone and hybridised with P-384, interoperates in
  both directions.
- ML-DSA-87 certificate chains signed here verify under OpenSSL with
  `-x509_strict`; handshakes using ML-DSA-87 signatures interoperate in both
  directions; OpenSSL-generated ML-DSA-87 keys regenerate the same public key
  here; and OpenSSL's ML-DSA-87 signatures verify here.

Those two items are reported rather than reproduced here: they involve
certificates and handshakes, which this repository does not build.

**Constant time is a property of the compiled code, and on 32-bit RISC-V it
did not hold for the curves or RSA until they moved to 32-bit words.** The
source is written without branches or table indices on secrets, but a compiler
can put them back: a CPU with no conditional-move instruction gets a branch
wherever the optimiser recognises a choice between two values, and on 32-bit
RISC-V rustc builds every 128-bit carry from 32-bit comparisons joined by
branches. The machine code was examined on 2026-09-29, built with rustc 1.98.1
as a downstream crate builds it (release, overflow checks off). Every
conditional branch in the functions below was traced to its source line:

| target | elliptic-curve and RSA arithmetic on secrets |
|---|---|
| x86-64 | no secret-dependent branches found |
| Cortex-M4 (`thumbv7em`) | none found: conditional execution covers the selects |
| Cortex-M0 (`thumbv6m`) | none found. In 0.2.1 and earlier, NIST field subtraction branched on its borrow: 8 branches per P-256 point addition, 6 per doubling |
| 32-bit RISC-V (`riscv32imac`) | none found, since the change below. Before it: 20 per Curve25519 field multiplication and 120 per Edwards doubling; 100 per P-256 point addition, 184 on P-384 and 248 on P-521; 6 in RSA's Montgomery multiplication |

The change: on `riscv32` no arithmetic on a secret uses `u128`.

- **Ed25519 and X25519** use a field of ten limbs of 26 and 25 bits
  (`crates/ic-ec/src/field32.rs`), every product `u32 * u32 -> u64` and every
  carry a shift. Field multiplication, squaring and encoding, the Edwards point
  operations, the fixed-base and windowed multiplications and the X25519
  ladder have no conditional branches at all.
- **The NIST curves** keep their `[u64; N]` Montgomery representation and run
  its additions, subtractions and multiplication on 32-bit words with `u64`
  accumulators (`narrow` in `crates/ic-ec/src/nist/arith.rs`). Point addition
  and doubling on all three curves have no conditional branches.
- **RSA** builds every loop that touches a secret from three word operations
  (`crates/ic-rsa/src/uint.rs`) whose `riscv32` form uses 32-bit halves.
  Montgomery multiplication, the exponentiation, the CRT reduction and
  recombination -- including `q * h`, which is secret -- branch only on the
  key's width, loop counters and bounds.

What branches remain were each traced to a public value: lengths of caller
buffers; decoding a public key or signature; the variable-time verification
paths over public values; the public exponents of inversion and square roots;
RFC 6979's rejection of a nonce candidate, which reveals how many were drawn
and nothing of the one kept; the zero checks ECDSA and X25519 require; loop
counters and widths. Nothing calls compiler-runtime arithmetic, and `memcmp`
is reached only on public data.

The 32-bit forms compute bit for bit what the 64-bit ones do, and are tested
that way: under ordinary test each is compared with its 64-bit counterpart
directly, and `--cfg ic_limb32` selects them on any host, where every
Curve25519, NIST and RSA vector and the rustls suite pass through them. The
64-bit targets are unchanged, and were measured at parity.

Poly1305 and POLYVAL were checked on both 32-bit targets, and their only
branches are on public lengths and loop indices.

AES, ChaCha20, the AEAD and key-wrap modes, SHA-2, SHA-3, BLAKE2, ML-KEM,
ML-DSA and `ic-core`'s codecs and comparisons were examined the same way on
2026-09-29, on 32-bit RISC-V first and then, for anything found, on all four
targets. Every forward conditional branch was traced to its source line, and
every division instruction or division-library call was listed, since
division takes time that depends on its operands on most of these CPUs. What
remained on secret data was fixed: the codecs and AES-KWP below, and three
divisions:

- **ML-DSA** divided by `2*gamma2` and reduced modulo `q` with division when
  splitting `w - c*s2` in signing and `t` in key generation -- on every
  target, x86-64 included -- and branched on the fold in `decompose`. Its
  source said these functions saw only public values; `t0` is secret key and
  `w - c*s2` depends on `s2`. Both splits now use shifts, masks and small
  multiplications, compared with FIPS 204's algorithms over every residue.
- **ML-DSA key generation** on Cortex-M0 reduced each secret-key coefficient
  with `% 5`, a library call there.
- **ML-KEM** compression divided by `q`. Most targets compile that into a
  multiplication; Cortex-M0, which has no instruction for a product's high
  half, called the division routine, in `decapsulate` -- the KyberSlash
  channel. It is now a 32-bit multiplication and one masked correction.

What remains is public: lengths and positions; rejection sampling from the
public matrix seed, and the rejections of secret-coefficient sampling and of
signing that FIPS 204 permits to be observable; verification; self-tests; the
AES key schedule's round index; and Argon2's reference-index arithmetic, in the
modes whose memory addressing depends on the password by design.

The checks described above constrain their tested compiler and build settings.
A subsequent fat-LTO probe build on Cortex-M0 found that ML-DSA's reduction
and decomposition and ML-KEM's compression masks could still compile into
secret-dependent branches. These operations now hide both the operand and
mask ranges. Nineteen narrowly scoped compiled-code probes gate four targets
in CI and the full local check; [CONSTANT_TIME.md](docs/CONSTANT_TIME.md)
records their coverage, deliberate-breakage checks and limitations. This gate
does not establish timing for entire algorithms or replace hardware tests.

The six additional core-helper probes found three more Cortex-M0 branches
under fat LTO: `Choice::mask` branched while constructing the mask used by
byte selection, conditional copy and swap. The 0.2.7 fix hides its input
range before negation as well as its output. All nineteen probes pass on the
four targets; their fixed buffer sizes do not cover every caller or length.

The [host timing reports](docs/timing/2026-09-29-host/README.md) retain three
developer-machine runs, including two with direct batched measurements of
ML-DSA rounding and ML-KEM compression. Positive controls detected leakage;
the two kernel targets stayed below the suspicious threshold. The host was
heavily loaded, so quiet reference and embedded hardware remain unmeasured.

**The hex and Base64 codecs branched on secret characters, on every target.**
A PKCS#8 private key in PEM is Base64, and the CLI and MCP server take keys as
hex, so these decode secrets. Their source was branch-free, but each
character's validity was checked at once with an early return, and x86-64,
both Cortex-M cores and 32-bit RISC-V all compiled the OR of the character
classes feeding that check into a chain of short-circuit branches -- which
branch left the chain was the class of the character. The encoders indexed a
64- or 16-entry table with secret bits. Both are the channels Sieck et al.
demonstrated against PEM key decoding ("Util::Lookup", USENIX Security 2021).
Since 2026-09-29 the encoders compute characters arithmetically and the
decoders accumulate validity behind a barrier and reject once, at the end; the
compiled code on all four targets was re-read, and branches only on lengths,
positions, and that final verdict.

**AES key wrap with padding (KWP) branched on the unauthenticated length.**
Unwrapping decrypts a length field before anything is authenticated. The
check of that length short-circuited, and the padding check then looped from
it to the end of the block, so timing revealed, for a forged ciphertext,
whether it decrypted to a plausible length and what that length was mod 8: a
partial decryption oracle, of the padding-oracle kind. Its comment said the
checks were accumulated so the failure would not say which part was wrong;
the code did not do that. Since 2026-09-29 the length is checked with 32-bit
masks and all eight bytes of the last semiblock are read and masked, and the
compiled check has no branches on any of the four targets. A first attempt
compared in `i64`, and 32-bit RISC-V compiled that into a branch on the high
words -- which is why these checks are re-read in assembly rather than
trusted from source.

The functions examined: NIST field addition, subtraction, Montgomery
multiplication and inversion; point addition and doubling on all three
curves; the windowed scalar multiplication and its table lookup; ECDSA
signing and ECDH; Ed25519's field multiplication, point addition, doubling and
windowed multiplication, signing and X25519; and RSA's Montgomery
multiplication, exponentiation and CRT private operation.
Loop counters with fixed trip counts, and overflow checks that never fire on
valid values, were set aside as not secret-dependent.

**The cryptographic crates have no third-party dependencies.** The rustls
adapter depends on rustls and six crates beneath it, as detailed below.
CI checks the compiled dependency graph with `cargo tree` and rejects additions
outside that list. Advisories against those dependencies can apply to the
adapter; the absence of dependencies in the cryptographic crates says nothing
about defects in their own code.

**No CVE has been issued against IronCrypto.** At this stage that reflects a
young, privately held project rather than any assurance, and should not be read
as evidence of anything.

## Where the evidence is

Claims in this project are meant to be checkable rather than taken on trust.

| Question | Where it is answered |
|---|---|
| What is verified, and against what oracle? | `docs/FIPS.md` |
| What does a standard require, and does this meet it? | `ic ontology requirements` |
| Which weakness classes and practices does this address? | `ic ontology controls` |
| Why is an algorithm not recommended? | `ic ontology show <id>` |
| Does it match the standard's vectors? | Yes, where vectors exist; see `testvectors/README.md` |
| Does it interoperate with another implementation? | OpenSSL fixtures cover all six ML-KEM and ML-DSA parameter sets and X.509 issuance; see `docs/FIPS.md`. Handshake results above are reported by IronSocketLayer rather than reproduced here |
| What is in the build? | `ic sbom` — CycloneDX, deterministic, regenerate and diff it |

The compliance views are coupled to the code rather than filed beside it: a
control claiming to be met names a file and a symbol, and the tests fail if
either stops existing. That is deliberate — a compliance document that can drift
away from its implementation will, and is then worse than none, because people
believe it.

## Scope

In scope: the algorithms, their encodings, the parsing surface, constant-time
construction, the ontology's accuracy about all of the above.

Also in scope, and newer: `ic-rustls`. It is a rustls `CryptoProvider`, so it
does not implement the TLS or QUIC state machines -- rustls does -- but it does
implement record and packet protection for TLS 1.2, TLS 1.3 and QUIC, and those
are protocol surfaces. Framing bugs there produce records that round-trip
against this crate and interoperate with nothing, or worse, so they are worth
reporting.

Out of scope, because they are not implemented rather than because they do not
matter: certificate path validation, the TLS and QUIC state machines, key
storage, key distribution, and audit logging. If you find that the
documentation implies any of these exist, that is itself a reportable defect.

## Dependencies, and reading a scanner's report about them

The cryptographic crates depend on nothing outside this workspace. `ic-rustls`
is the exception and depends on rustls plus six crates beneath it;
`scripts/no-third-party.sh` asserts that the list is exactly those seven, per
crate, on every build.

`scripts/advisories.sh` pins each of the seven to the version that fixed the
advisories known against it, and runs on every commit. When `cargo audit` is
installed, the script runs it too and fails on a vulnerability in a crate the
build compiles, naming the advisory, the crate, the version and the fixed
version; an advisory database that cannot be fetched is a warning. The floor
table is offline: it
network. The table carries the date it was last reviewed against RustSec,
because a floor cannot learn about a new advisory by itself.

**A scanner's crate count will not match that seven.** `cargo audit`,
Dependabot and most SCA tools read `Cargo.lock`, which lists what the resolver
considered, not what the compiler builds. A resolved lock file for this
workspace -- generated on demand, not committed, since this is a library --
names eighteen packages that are never compiled: `ring` among them, an
unactivated optional dependency of rustls, along with `cc`, `getrandom`,
`libc`, `wasi` and the `windows-*` family. `cargo tree -i ring` returns
nothing.

So a report listing 44 dependencies is not wrong about the lock file and is not
describing what ships. If one of those eighteen draws an advisory, expect a
finding that does not apply here; confirm it with `cargo tree -i <crate>`
before acting on it, and do not silence it globally, because the same name
would become real if a feature change ever activated it. At the last review
`cargo audit` reported no vulnerabilities at all, so this is a latent reporting
hazard rather than a present one.

## Government advisories (2026-11-30 and 2026-12-02)

Three federal advisories bear on this library and the wider IronSecurity stack:

1. **NSA Press Release (2026-12-02, Article 4662430):** *NSA Advises Immediate
   Transition to Post-Quantum Cryptography to Protect National Security Systems*
   (with companion guidance *Immediate Actions to Push Toward Post-Quantum*),
   <https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/>.
2. **ONCD, NSA, and CISA Joint Statement (2026-12-02, Article 4662453):** *Joint
   Statement from ONCD, NSA, and CISA on Recent Advances in Cryptographic and
   Cybersecurity Capabilities*,
   <https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662453/joint-statement-from-oncd-nsa-and-cisa-on-recent-advances-in-cryptographic-and/>.
3. **CISA Alert (2026-11-30):** *Defending Against Malicious Use of Agentic
   Offensive Frameworks*,
   <https://www.cisa.gov/news-events/alerts/2026/11/30/defending-against-malicious-use-agentic-offensive-frameworks>.

**What IronCrypto incorporates directly:**

- **CNSA 2.0 and category-5 post-quantum posture:** `ic_ontology::profile::CNSA_2_0`
  (ML-KEM-1024, ML-DSA-87, AES-256-GCM, SHA-384/SHA-512, HSS/LMS verification)
  and category-5 hybrid defaults (`MLKEM1024-P384` for key agreement,
  `ML-DSA-87 + Ed448` for signing, `SLH-DSA` as a hash-based alternative).
  Both 2026-12-02 advisories are recorded in `Assumption::findings()` on `rsa`,
  `ec-discrete-log`, `ff-discrete-log`, `module-lwe`, and `module-sis` (each
  with `reaches_implemented_parameters: false`, reflecting the joint assessment
  that recent frontier-AI disclosures do not present an immediate and widespread
  threat to currently deployed cryptography while urging rapid modernization).
- **Cryptographic inventory and runtime agility:** `ic ontology assumptions`,
  `ic sbom`, and `ic ontology controls` provide a machine-readable inventory of
  algorithms and their hardness assumptions; `ic_fips::disable_assumption` cuts
  off a weakened assumption family for guarded calls at run time, and
  `Policy::without` / `ic recommend --without` propagate that exclusion into
  algorithm selection.
- **Hybrid TLS key establishment:** `ic-rustls` offers an opt-in provider
  with SecP384r1MLKEM1024 as its only key exchange group. It requires TLS 1.3
  and refuses peers that offer only classical groups. Certificate
  authentication has its own algorithms and migration plan.
  [RFC 10024](https://www.rfc-editor.org/rfc/rfc10024.html)
- **Supply-chain and authentication hygiene (CISA AOF alert):** zero third-party
  dependencies across all cryptographic crates (`scripts/no-third-party.sh`),
  RustSec advisory floors (`scripts/advisories.sh`, reviewed 2026-12-02),
  refusal of legacy/weak primitives (`ic_fips`, `ic lint`), and modern
  authentication building blocks (OPAQUE PAKE, Argon2id, Ed25519/ECDSA/ML-DSA).

**What belongs to higher layers of the IronSecurity stack (outside this repo):**

- Service deployments choose a TLS policy, verify peer support, record the
  negotiated group and rotate certificate keys. IronSocketLayer provides
  policy selection for its native TLS and QUIC stack.
- Firmware signing in hardware roots of trust (this library verifies HSS/LMS
  and XMSS signatures and makes neither), and CA / PKI trust-anchor lifecycle
  management.
- CISA AOF operational defenses: reducing internet-facing exposure, fleet patch
  management under BOD 26-04, phishing-resistant MFA enforcement and legacy
  authentication deprecation, least-privilege IAM, network segmentation, and
  automated intrusion detection/response.

## Supported versions

Pre-1.0. Only `master` is supported, and there is no backport policy yet.
