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

**Intel's MXCSR configuration dependent timing (MCDT) is mitigated around
the operations that run the affected instructions on secrets, and the vector
registers are cleared after the SIMD kernels; neither is proved.** On some
Intel processors a few vector integer multiplies (`PMULUDQ`, `PMULLW`,
`VPMADD52LUQ` and others) can take a cycle longer for particular data values
unless MXCSR holds `0x1FBF` (Intel, "MXCSR Configuration Dependent Timing").
A survey of the compiled code found them on secrets in the AVX-512 IFMA
kernels (X25519, Ed25519, P-256, P-384, RSA), Poly1305 and Argon2 on AVX2,
ML-KEM in both its AVX2 and its compiler-vectorised portable form, the
compiler's digit split of Ed25519's secret scalar, and ML-DSA when built for
`x86-64-v3` or later; and not in AES, GHASH, ChaCha20, SHA-2, SHA-3 or
BLAKE3. Those operations run under `ic_core::mcdt::Guard`, which applies
Intel's save, load, restore sequence in the Rust wrappers, not in the kernels
IronProof has proved. It has not run on an affected Intel processor, and no
timing difference was measured. The same operations, the AVX2 ChaCha20 and
AES-NI bulk kernels clear `xmm0`..`xmm15`, and on AVX-512 CPUs
`zmm16`..`zmm31` and `k1`..`k7` too, when done (`ic_core::vregs`), and tests
read the registers after each to check, in default and `x86-64-v4` builds; compiled code still moves keys
through vector registers outside the kernels, and per-block AES, SHA-2,
HMAC and KMAC are not cleared.
[CONSTANT_TIME.md](docs/CONSTANT_TIME.md), "MXCSR configuration dependent
timing" and "Vector registers after the remaining kernels", has the survey,
the placement, the checks and the limits.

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
reporting. So is its session ticketer, `ic_rustls::ticketer::Ticketer`: a ticket
another server could open, one accepted after its key should have expired, or
a nonce repeated under one key is in scope.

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

## Government advisories (2026-11-30 to 2026-12-02)

These five documents, one of them published in two places, bear on this
library and the rest of the IronSecurity stack.
Quotations are taken from the documents' text; where a site refused automated
retrieval, the text was taken from a search engine's crawl or from a copy the
owner supplied, as noted.

1. **NSA press release, 2026-12-02:** *NSA Advises Immediate Transition to
   Post-Quantum Cryptography to Protect National Security Systems*
   ([Article 4662430](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/);
   text from a search engine's crawl).
2. **NSA Cybersecurity Advisory, 2026-12-01:** *Immediate Actions to Push Toward
   Post-Quantum* ([PDF](https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF)),
   marked "PP-26- 4956 | December 2026 Ver 1.0". The site refuses automated
   retrieval, so the owner supplied the PDF on 2026-12-03; its SHA-256 is
   `5a77407358a0a585ac3821895e3aeba12503cc3f55a0ee152f4c0d1ebbce786a`. It is
   not kept in this repository. Its actions are mapped
   [below](#the-advisorys-six-actions-and-what-this-library-provides).
3. **ONCD, NSA and CISA joint statement, 2026-12-02:** *Joint Statement from
   ONCD, NSA, and CISA on Recent Advances in Cryptographic and Cybersecurity
   Capabilities* ([Article 4662453](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662453/joint-statement-from-oncd-nsa-and-cisa-on-recent-advances-in-cryptographic-and/);
   text from a search engine's crawl, truncated). CISA published the same
   statement on 2026-12-02 as *Joint Statement on Recent Advances in
   Cryptographic and Cybersecurity Capabilities*, subtitled *Importance of
   Coordination Across Industries to Protect our Digital Infrastructure and the
   American People*, from ONCD, NSA and CISA
   ([CISA](https://www.cisa.gov/news-events/news/joint-statement-recent-advances-cryptographic-and-cybersecurity-capabilities)).
   It cites Executive Order 14412 ("Securing the Nation Against Advanced
   Cryptographic Attacks").
4. **CISA alert, 2026-11-30:** *Defending Against Malicious Use of Agentic
   Offensive Frameworks* ([alert](https://www.cisa.gov/news-events/alerts/2026/11/30/defending-against-malicious-use-agentic-offensive-frameworks)).
5. **CISA, the U.S. Army and federal partners, 2026-12-02:** *Defense Critical
   Infrastructure Community Coordination Guide*
   ([guide](https://www.cisa.gov/resources-tools/resources/defense-critical-infrastructure-community-coordination-guide)).
   Mapped [below](#the-coordination-guide).

The press release says "Frontier SI companies have engaged with the U.S.
government to responsibly disclose recent discoveries that impact the security
of some cryptographic systems currently in use". It does not name those systems,
and neither does the joint statement. The joint statement's assessment is that
"recent SI advances do not present an immediate and widespread threat to that
cryptography", and it calls on industry and government "to expeditiously upgrade
our digital infrastructure". Both are recorded, without paraphrase beyond this,
in `Assumption::findings()` on `rsa`, `ec-discrete-log`, `ff-discrete-log`,
`module-lwe` and `module-sis`. Each carries `reaches_implemented_parameters:
false`, because no published result reaches the parameters this library
implements.

### The press release's actions, and what this library provides

The press release says that "NSS owners and operators must prioritize
implementation of Commercial National Security Algorithm Suite 2.0 (CNSA 2.0),
identify quantum-vulnerable cryptographic dependencies and establish
modernization plans", and that organizations should prioritize the actions
below. Each is quoted, with this library's bearing on it.

- *"Inventory cryptographic dependencies, including public-key algorithms,
  digital signatures, and firmware validation mechanisms."* `ic sbom`, `ic
  ontology assumptions` and `ic ontology controls` give a machine-readable
  account of every algorithm this library implements, its status and the
  hardness assumptions it rests on. Inventorying a deployment's dependencies is
  the deployer's work. The library only describes itself.
- *"Prioritize quantum-resistant firmware signatures and hardware roots of
  trust, which may be difficult or impossible to update after acquisition."*
  This library verifies HSS/LMS and XMSS signatures (SP 800-208), which NSA's
  2022 CNSA 2.0 announcement names for software and firmware signing. It does
  not create stateful hash-based signatures, and it is not a root of trust.
- *"Specify CNSA 2.0 requirements in acquisitions and prioritize appropriately
  validated products."* `ic_ontology::profile::CNSA_2_0` lists the suite's
  algorithms: ML-KEM-1024, ML-DSA-87, AES-256, SHA-384 or SHA-512, LMS and XMSS.
  **This library is not CMVP validated**, so it is not an appropriately
  validated product, whatever algorithms it offers.
- *"Develop transition plans for fielded equipment, including hardware
  replacement when necessary."* Outside a library's scope.
- *"Ensure systems support cryptographic agility, including sufficient
  processing power, memory, and capacity for future algorithm updates."*
  `ic_fips::disable_assumption` cuts off a weakened assumption family at run
  time, and `Policy::without` and `ic recommend --without` carry the exclusion
  into algorithm selection. The category-5 hybrids (`MLKEM1024-P384` for key
  establishment, `id-MLDSA87-Ed448-SHAKE256` for signatures) and SLH-DSA keep a
  second assumption family in reserve.
- *"Track and report quantum-vulnerable systems in accordance with applicable
  requirements."* The ontology marks which algorithms rest on assumptions a
  quantum computer breaks. Tracking and reporting systems is the deployer's work.

For TLS, `ic-rustls` offers an opt-in provider whose only key exchange group is
SecP384r1MLKEM1024 ([RFC 10024](https://www.rfc-editor.org/rfc/rfc10024.html)).
It requires TLS 1.3 and refuses peers that offer only classical groups. This is
this project's response, not a requirement the press release states. Two more
opt-in providers add RFC 10024's category-3 hybrids, X25519MLKEM768 and
SecP256r1MLKEM768, for peers that implement nothing else: `hybrid_provider`
requires a hybrid group, and `hybrid_preferred_provider` falls back to classical
ones. Both offer SecP384r1MLKEM1024 first. A rustls server picks in the
client's order, so only the SecP384r1MLKEM1024-only provider holds a server to
category 5. No provider offers ML-KEM alone, and none signs or verifies with
ML-DSA alone (draft-ietf-tls-mldsa): both would rest authentication or key
establishment on lattices alone, against `no-lattice-alone`.

### The advisory's six actions, and what this library provides

The Cybersecurity Advisory orders six actions "to emphasize quick wins with the
broadest reach first". Each heading is quoted below, with the bullets that bear
on a library, quoted with footnote and reference markers left out. Its
appendix lists the CNSA 2.0 algorithms (AES-256, ML-KEM-1024, ML-DSA-87,
SHA-384 or SHA-512, and LMS and XMSS for signing firmware and software) and,
as an interim, the CNSA 1.0 ones.

1. *"Inventory where cryptography is currently used"*. **Operator**, with the
   library describing itself. It asks to "Record which algorithms each system
   uses for key establishment, signatures, and certificates, particularly
   checking for algorithms not approved in CNSA 2.0 or CNSA 1.0 (e.g., DSA,
   elliptic curves other than P-384 or P-521 for ECDH or ECDSA, EdDSA,
   deprecated Diffie-Hellman groups, pairing-based cryptography)."
   `ic ontology list --json` lists every algorithm this library knows, with its
   class, approval and implementation status, and `ic sbom` gives its
   components. `ic profile cnsa-2.0` (MCP `crypto_profile`) prints
   `ic_ontology::profile::CNSA_2_0`, which says what is in the suite and, in
   its exclusions, what is not. An inventory of a system using this library
   would flag what it implements outside those lists: Ed25519 and Ed448
   (EdDSA), X25519 and X448, ECDSA and ECDH on P-256, secp256k1 and the
   Brainpool curves, and ffdhe2048, below CNSA 1.0's 3072-bit minimum. DSA is
   refused, not implemented, and nothing here is pairing-based.
2. *"Move TLS services to TLS 1.3 with approved crypto profiles"*. **Both.**
   It asks to upgrade TLS servers "to use TLS 1.3", including "Enabling PQC
   settings where available; otherwise configure to the strongest approved
   classical options", "If needing a hybrid key exchange, configure according
   to IETF RFC 10024 specifications", and "Removing all weaker elliptic-curve
   and deprecated DH options (e.g., IKE groups 22-24) from cipher suite and
   key exchange preferences." `ic_rustls::post_quantum_provider` is TLS 1.3
   only, with SecP384r1MLKEM1024 (RFC 10024) as its sole key exchange group,
   so no weaker curve is offered for key exchange. It keeps the TLS 1.3 suites
   `TLS13_AES_128_GCM_SHA256` and, outside `ic_approved_only`,
   `TLS13_CHACHA20_POLY1305_SHA256` beside `TLS13_AES_256_GCM_SHA384`, and
   the default list of signature verification algorithms, which includes
   P-256, Ed25519 and RSA: narrowing those to the suite's is the operator's
   configuration (the `CryptoProvider` fields are public), not something this
   crate does for them. `provider()`, the default, is TLS 1.3 with
   SecP384r1MLKEM1024 first, X25519MLKEM768 and SecP256r1MLKEM768 as
   post-quantum fallbacks and no classical group, and
   `TLS13_AES_256_GCM_SHA384` then `TLS13_CHACHA20_POLY1305_SHA256` with no
   AES-128; it still verifies P-256, Ed25519 and RSA signatures for the web
   PKI, and `ic_rustls::diagnostics` reports when it does. `cnsa2_provider`
   offers SecP384r1MLKEM1024, `TLS13_AES_256_GCM_SHA384` and ECDSA P-384
   alone. `client_provider`, for clients only, adds P-384, X25519 and P-256
   and a TLS 1.2 ECDHE + AEAD last resort for servers that offer no hybrid,
   and reports each such connection not quantum-safe. `compat_provider`,
   which offers X25519 and P-256 on both sides, must be chosen by name. Configuring servers, validating the configuration and documenting
   the change are the operator's.
3. *"Stand up PQC Certificate Authorities and roots of trust"*. **Operator**,
   with the library supplying parts. It asks to "Verify the use of RSA 3K or
   P-384 as the base size for roots when updating infrastructure", with the
   footnote "2K may be required for legacy support in certain instances."
   `ic_pkix::cert` issues X.509 certificates signed with ECDSA P-384 and
   SHA-384 or with ML-DSA-87 (RFC 9881). **It cannot issue an RSA-signed
   certificate**: `ic_rsa::generate` makes 3072- and 4096-bit keys and
   `ic_rsa` signs with them, but `ic_pkix::cert::SignatureAlgorithm` has no RSA
   variant. Running a CA, and a root's key custody, belong to IronPKI and
   IronKeys and to the operator.
4. *"Replace or reconfigure certificates, PKI, and code signing"*. **Both.**
   It asks to "Replace or reissue certificates that rely on deprecated
   algorithms with approved algorithms and PQC algorithms as new hardware
   allows" and to "Re-sign software, firmware, and update packages using the
   new algorithms." This library signs with ML-DSA-87 (`ic_mldsa`), ECDSA
   P-384 (`ic_ec::p384`) and SLH-DSA (`ic_slhdsa`), and `ic_sig` verifies any
   of them over an X.509 public key. It verifies LMS (`ic-lms`) and XMSS
   (`ic-xmss`) signatures but **does not create them**: stateful signing
   needs state management that belongs in hardware. The ML-DSA-87 + ECDSA
   P-384 composite (`ic_sig::composite`) is the default answer of `ic
   recommend sign-data`; the ML-DSA + EdDSA composites are the post-quantum
   fallback. The composite is not an approved-mode algorithm, so under
   `--fips` `ic recommend` answers ECDSA P-384, flagged not quantum-safe, and
   says to sign with ML-DSA-87 as well and require both. Re-signing packages and tracking
   certificate owners are the operator's.
5. *"Update and upgrade software and firmware to enable PQC"*. **Both.** It
   asks: "After upgrading, configure the product to exclusively use the
   approved cryptography profile. Do not leave non-PQC defaults in place."
   This library's defaults follow CNSA 2.0 first, with a post-quantum
   fallback: `ic recommend` answers from the profile with no flags, and
   `ic_rustls::provider()` refuses a peer without a hybrid group. Clients
   built from `client_provider` reach a classical-only server as a last
   resort, reported not quantum-safe; servers stay post-quantum only. The
   classical rankings and groups remain, chosen by name (`Policy::compat`,
   `ic recommend --compat`, `ic_rustls::compat_provider`), and
   `cnsa2_provider` is the exclusive profile the action asks for. `--cfg
   ic_approved_only` builds only the FIPS-approved algorithms, a different
   set from CNSA 2.0's. Updating products is the operator's.
6. *"Triage non-upgradable systems and add live detection for residual weak
   cryptography"*. **Operator.** Mitigation plans, isolation and live traffic
   detection are deployment measures. For its interim, "update to use CNSA
   1.0 algorithms", this library implements ECDH and ECDSA on P-384, SHA-384,
   RSA at 3072 and 4096 bits, and finite-field Diffie-Hellman over ffdhe3072
   and larger (RFC 7919 groups, where CNSA 1.0 cites RFC 3526).

### Evidence about the post-quantum code

IronProof's results for this library's post-quantum code cover constant time,
register hygiene and memory, for individual routines on the tested build:
- 11 ML-KEM AVX2 targets;
- 12 scalar ML-KEM targets (compression, packing, reduction and sampling);
- 4 ML-DSA rounding targets.

Hygiene there covers registers and the stack pointer, not secrets left in memory.
No ML-KEM or ML-DSA routine has a functional proof. No result covers a whole KEM
or signature, a hybrid key exchange, or a protocol's negotiation policy. An
assessment needs other evidence for those, starting with the known-answer tests
and vectors in `docs/FIPS.md`. See IronProof's `SECURITY.md`, "Evidence for
post-quantum migration".

### The CISA alert

The alert is operational and says nothing about cryptography. It urges
organizations to:
- reduce exposure ("Limit internet-facing assets");
- "Implement effective patch management", pointing to BOD 26-04 for prioritizing;
- "Adopt phishing-resistant multifactor authentication (MFA) and eliminate
  legacy authentication methods";
- "Use principles of least privilege";
- "Segment networks";
- "Collect and offload logs" to a protected SIEM;
- improve detection of automated intrusions;
- "Examine outgoing network traffic";
- rehearse incident response, "including … exposure of secrets or credentials".

Those are deployment measures for the services built on this library, and for
the stack's operators.

This project's own practices are not CISA requirements, though they bear on the
same risks:
- no third-party dependencies (`scripts/no-third-party.sh`);
- RustSec advisory floors (`scripts/advisories.sh`, reviewed 2026-12-02);
- legacy primitives refused under policy (`ic_fips`, `ic lint`);
- authentication building blocks: OPAQUE, Argon2id, and Ed25519, ECDSA and
  ML-DSA signatures.

### The coordination guide

The guide is about steady-state coordination between military installations
and the utilities, commercial partners and local governments that supply their
infrastructure, in five steps: identify stakeholders; map mission dependencies
and single points of failure; establish relationships and information
sharing; build resilience plans with roles, escalation, fallback and recovery;
and exercise and validate them. As read on 2026-12-03 it says nothing about
cryptography, post-quantum migration, AI or agentic systems, software
suppliers or open source. It is organisational work for operators, and asks
nothing of a library.

What a library can supply is input to that work, no more: `ic sbom` gives this
library's components in CycloneDX, `ic ontology list --json` and
`ic ontology assumptions --json` the algorithms it implements and what each
rests on, and [docs/FIPS.md](docs/FIPS.md) the provenance of its test
vectors, which an exercise can cite as evidence about one dependency.

### What belongs to the rest of the stack

- Service deployments choose a TLS policy, verify peer support, record the
  negotiated group and rotate certificate keys. IronSocketLayer provides policy
  selection for its native TLS and QUIC stack.
- Making firmware signatures and holding the keys of hardware roots of trust
  (IronKeys), and certificate and trust-anchor lifecycle management (IronPKI).
- The CISA alert's operational measures, which belong to whoever runs the
  services.

## Research results and expert assessments (2026-11-30)

1. **Anthropic, *Galactic quasi-polynomial quantum algorithms for integral and
   module lattices*, November 2026**, with its Lean 4 formalization, pinned at
   anthropics/formal-math commit 487d559
   ([`lattices/`](https://github.com/anthropics/formal-math/tree/487d55985d80f85f6b749248c513ec43eae38336/lattices),
   [PDF](https://github.com/anthropics/formal-math/blob/487d55985d80f85f6b749248c513ec43eae38336/lattices/papers/01-quasi-polynomial-quantum-algorithms.pdf),
   SHA-256 `7b71950d47bea41760b3e32908c7f90f470074d2d8e289c5daec01c139559b22`).
   The proofs were checked in a manual CI run at that commit (GitHub Actions
   run 46534464019). The same folder, at the same commit, holds three more
   papers and their formalizations
   ([`lattices/README.md`](https://github.com/anthropics/formal-math/blob/487d55985d80f85f6b749248c513ec43eae38336/lattices/README.md);
   Lean entry points `PaperDefs/P01.lean` to `P04.lean`):
   - *Approximate search SVP reduces to SIS and SIVP and, quantumly, to LWE and
     GapSVP*
     ([PDF](https://github.com/anthropics/formal-math/blob/487d55985d80f85f6b749248c513ec43eae38336/lattices/papers/02-search-svp-to-sis-and-lwe.pdf));
   - *A converse of the dual attack, and a quantum equivalence of SIVP and LWE
     at small noise rates*
     ([PDF](https://github.com/anthropics/formal-math/blob/487d55985d80f85f6b749248c513ec43eae38336/lattices/papers/03-converse-of-the-dual-attack.pdf));
   - *Public-key encryption from GapSVP within Õ(n), classically: an adaptive
     reduction to decision LWE in dimension kn with exponential modulus*
     ([PDF](https://github.com/anthropics/formal-math/blob/487d55985d80f85f6b749248c513ec43eae38336/lattices/papers/04-pke-from-gapsvp-classical.pdf)).

   The folder's README says: "The results are asymptotic, and the algorithms
   are not practical for the parameter sets of ML-KEM and ML-DSA." Only the
   first paper's result is recorded in `Assumption::findings()`; the other
   three are cited so that the folder is referenced whole.
2. **Cryptography Incident Review Group, *Initial Assessment of Anthropic's
   Findings on Lattice Cryptography*, 2026-11-30**
   ([statement](https://cirg.org/statements/1/),
   [archived](https://web.archive.org/web/20261130231515/https://cirg.org/statements/1/)).

The paper's algorithm solves random search Module-LWE of polylogarithmic rank
in time quasi-polynomial in the ring degree. The formalization proves its
statements on ML-KEM- and ML-DSA-like keys from degree 2^29 or 2^30; the paper
names no threshold, and its authors state the algorithms are not practical for
ML-KEM's and ML-DSA's parameter sets, whose degree is 256. CIRG reports that
"Anthropic said it found no improvement in classical (non-quantum) attacks";
separate, recent classical attacks on structured lattices that are slightly
subexponential exist (the paper, pp. 52 and 78-79; CIRG's footnote 1). Both are
recorded, with the exact bounds and sources, in `Assumption::findings()` on
`module-lwe` and `module-sis`, with `reaches_implemented_parameters: false`.

CIRG's recommendations, quoted, with this library's bearing on each:

- *"We recommend continuing the transition to post-quantum cryptography."*
  `ic recommend`, with no flags, answers key agreement and signing with
  post-quantum hybrids, and under `--fips`, where neither hybrid is approved,
  answers the P-384 curve scheme, flagged not quantum-safe, and says to run
  the lattice scheme beside it.
- *"We recommend that those adopting the current NIST standards choose the
  highest security level each application can support."* Post-quantum answers
  are at category 5, and the lower ML-KEM and ML-DSA sets carry
  `prefer-the-highest-security-level` (serious). CIRG's footnote 3 gives the
  reason: the speed-up grows with the ring degree, and the standards add
  security by rank at degree 256.
- *"We also encourage hybrids that combine schemes based on different
  mathematical foundations"*. `MLKEM1024-P384` and X-Wing pair ML-KEM with an
  elliptic curve, and the composites pair ML-DSA with ECDSA P-384 or EdDSA;
  SLH-DSA rests on hash functions alone. No lattice-plus-lattice pairing is
  offered.
- *"and we recommend designing agile systems so that individual schemes can be
  replaced quickly if the need arises."* `ic_fips::disable_assumption` refuses
  everything resting on an assumption at run time, hybrids included, and
  `Policy::without` and `ic recommend --without` carry that into selection
  (`crates/ironcrypto/tests/assumption_agility.rs`;
  `recommend_without_excludes_an_assumption_family` in `ic-cli`;
  `exclusion_tests` in `crates/ic-ontology/src/select.rs`). With both lattice
  assumptions disabled, signing falls back to SLH-DSA, but no post-quantum key
  agreement remains: every post-quantum KEM here is ML-KEM.
- *"we strongly recommend that NIST and other bodies prioritize standardizing
  additional public-key cryptosystems based on diverse designs"*, and *"we urge
  frontier AI labs to work with the cryptographic community"*: addressed to
  standards bodies and AI labs, not to a library.

## Supported versions

Pre-1.0. Only `master` is supported, and there is no backport policy yet.
