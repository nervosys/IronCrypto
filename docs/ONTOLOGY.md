# The ontology

The ontology is the part of IronCrypto that is not a cryptography library.
It is a machine-readable description of what each algorithm is, what it is for,
what it costs, what it guarantees, and what will break if you use it wrongly —
expressed in a closed vocabulary that a program can reason over.

## Why closed terms

Free text is unusable to a caller that cannot read. Every field that an agent
might branch on is an enum with a stable identifier:

| dimension | terms |
|---|---|
| `class` | `hash`, `xof`, `mac`, `block-cipher`, `cipher-mode`, `aead`, `kdf`, `password-kdf`, `drbg`, `key-agreement`, `kem`, `signature`, `secret-sharing`, `password-encryption`, `hash-to-curve`, `oprf`, `pake`, `secure-messaging`, `signed-message` |
| `purpose` | `integrity`, `confidentiality`, `authentication`, `key-derivation`, `password-hashing`, `key-establishment`, `random-generation`, `non-repudiation`, `commitment` |
| `fipsStatus` | `approved`, `allowed-as-component`, `not-approved`, `deprecated`, `disallowed` |
| `implementationStatus` | `available`, `planned`, `excluded` |
| `performance` | `fast`, `moderate`, `slow`, `deliberately-slow` |
| `severity` | `critical`, `serious`, `advisory` |
| `relation` | `built-on`, `supersedes`, `superseded-by`, `pairs-with`, `specializes`, `combines` |

Prose still exists — `summary`, `notes`, each constraint's `requirement` and
`consequence` — but it is never load-bearing. An agent can act correctly using
only the enums.

## An entry

```console
$ ic ontology show aes-256-gcm
AES-256-GCM (aes-256-gcm)
The default authenticated encryption: CNSA 2.0's, and approved.

  class:      aead
  family:     AES-GCM
  purposes:   confidentiality, authentication, integrity
  strength:   256 bits classical, 128 bits quantum
  fips:       approved
  status:     available
  standards:  SP 800-38D
  call:       ic_cipher::Aes256Gcm

parameters:
  key            32..32 bytes (recommended 32)
      256-bit key.
  nonce          1..64 bytes (recommended 12)
      96-bit nonces are used directly as the counter block; other lengths are hashed first.
  tag            16..16 bytes (recommended 16)
      Full-length authentication tag.

constraints:
  [critical] Never reuse a (key, nonce) pair.
      Reuse leaks the authentication subkey, allowing forgery of arbitrary messages, and XORs the two plaintexts together.
  [serious] Let ic_cipher::Sealer choose the nonce: a sender tag and a strictly increasing counter, never reused within it. For an at-rest store that can be restored from a backup or cloned, use ic_cipher::Sealer::derive, which makes a new session key from a fresh salt each time the store opens; never persist and resume a counter there. Otherwise derive the nonce from a counter yourself, or draw 96 random bits and bound the number of messages per key.
      Random 96-bit nonces collide with meaningful probability past 2^32 messages.

relations:
  built-on aes-256

example:
  let mut tx = ic_cipher::Sealer::<ic_cipher::Aes256Gcm>::new(key, *b"c->s")?;
  let nonce = tx.seal(aad, &mut buf, &mut tag)?; // send the nonce with the ciphertext

notes:
  Also the choice when a single key must protect data for a long time, since the 256-bit key retains 128-bit strength against Grover.
```

## Four levels of query

### 1. Filter — "what matches these predicates?"

```rust
use ic_ontology::{Purpose, Query};

let hits: Vec<_> = Query::new()
    .purpose(Purpose::Confidentiality)
    .purpose(Purpose::Authentication)   // both: i.e. an AEAD
    .fips_approved_only()
    .available_only()
    .min_classical_bits(256)
    .run()
    .collect();
```

`Query` is a plain iterator adapter. It allocates nothing and works in `no_std`.

Setting `min_quantum_bits` above zero is the post-quantum migration filter: it
drops every discrete-log and factoring scheme, because their `quantumBits` is
modelled as `0` (Shor), while symmetric strengths are halved (Grover).

### 2. Select — "what should I use, and what will bite me?"

```rust
use ic_ontology::select::{recommend, Intent, Policy};

let r = recommend(Intent::EncryptMessage, Policy::DEFAULT).expect("an AEAD is built in");
let _ = r.primary; // the chosen entry
let _ = r.rationale; // why
let _ = r.alternative; // second choice
let _ = r.rejected(); // what was passed over, with reasons
let _ = r.must_observe; // constraints the caller has to honour
```

The default ranking follows NSA's CNSA 2.0 profile, CNSA 2.0 first with a
post-quantum fallback: `EncryptMessage` resolves to `aes-256-gcm` on any CPU,
`HashData` to `sha2-384`, `AgreeKey` to `mlkem1024-p384` and `SignData` to
the ML-DSA-87 + ECDSA P-384 composite, and no answer is a lattice scheme or a
classical key agreement alone. A test holds every no-flag answer to
`ic_ontology::profile::CNSA_2_0.choose`. Under `require_fips: true`, where
neither hybrid is approved, `AgreeKey` answers `ecdh-p384` and `SignData`
`ecdsa-p384-sha384`, with `quantum_safe()` false and a rationale that says
so and how to reach CNSA 2.0 (`select::decline_reason`'s text); nothing
weaker than P-384.

`Policy::DEFAULT.compat()` (`ic recommend --compat`) is the earlier ranking,
which is context-sensitive: without AES hardware the portable AES backend is
far slower than ChaCha20, so `EncryptMessage` resolves to
`chacha20-poly1305`; pass `aes_hardware: true` or `require_fips: true` and it
flips to `aes-256-gcm`. The rationale string changes with it, so the reasoning
stays attached to the answer.

When nothing available fits, `recommend` returns an error rather than a
degraded answer:

- `KnownButUnavailable { id }` — the registry knows the right algorithm, this
  build does not have it. Go and get it elsewhere; do not substitute. Only an
  `experimental` entry, or a `planned` one that a published FIPS approves, is
  named this way.
- `NothingSatisfiesPolicy` — no algorithm, anywhere in the registry, meets
  these constraints. An `excluded` entry never counts, and nor does a
  `planned` one with no published standard approving it: HQC, FrodoKEM and
  FN-DSA are listed so that a request for one by name is answered, not so
  that `recommend` sends a caller to find one elsewhere. FrodoKEM-1344 is
  implemented (`frodokem-1344-shake`, `frodokem-1344-aes`) but belongs only
  in a hybrid, so `recommend` drops it before ranking
  (`select::NEVER_STANDALONE`) and never answers with it.

### 3. Traverse — "what is this related to?"

```rust
// Finds hmac-sha2-256, hkdf-sha2-256, ...
let related: Vec<_> = ic_ontology::related("sha2-256").collect();
assert!(related.iter().any(|e| e.id == "hmac-sha2-256"));
```

Edges are traversed in both directions. `sha2-256` does not record that HMAC is
built on it, but an agent asking "what depends on SHA-256?" still gets the
answer.

### 4. Assumptions — "what would a break of this affect?"

```rust
use ic_ontology::{affected_by, rests_on, Assumption};
// ML-KEM and ML-DSA, and nothing hash-based
let hit: Vec<_> = affected_by(Assumption::ModuleLwe).map(|e| e.id).collect();
assert!(hit.contains(&"ml-kem-768") && !hit.contains(&"slh-dsa"));
// PBES2 inherits AES and SHA-2 from what it is built on
assert!(rests_on("pkcs8-pbes2").unwrap().contains(Assumption::Aes));
```

`Strength` says how much work the best known attack needs; this says what that
figure is a claim about. Primitives declare their assumptions in
`assumptions::DIRECT`, and everything else inherits through its `built-on` and
`specializes` edges, so a composite's list follows from what the registry
already says it is built from. The reading is conservative: an entry rests on
an assumption if a break would affect any parameter set or suite it offers.
Poly1305, Shamir's scheme, and the planned one-time pad and Wegman-Carter MAC
assume no hard problem and are listed as unconditional; `rests_on` returns `None` for a name it does not know, so an
unknown name is never read as one of them. `ic ontology assumptions [<id>]`, the `crypto_assumptions` MCP
tool, and the `restsOn` field of `ic ontology show --json` give the same answer.

#### Hybrids: affected by each part, broken only by all of them

A hybrid names its components with `combines` edges, and what every component
relies on -- its combiner's hash -- with `built-on`. X-Wing combines ML-KEM-768
and X25519 and is built on SHA3-256 and SHAKE256. Two questions get two
answers:

- **Which results touch it?** `rests_on` and `affected_by` take the union of
  every component's assumptions, as before: X-Wing is affected by a lattice
  result and by a curve result, and the lists `ic ontology assumptions` prints
  did not change.
- **Does it still hold?** `assumptions::survives(name, excluded)` takes every
  excluded assumption as broken. A component is broken if any assumption it
  rests on is; a hybrid is broken only if every component is, or if something
  all of them rely on is.
- **May it still be used?** `assumptions::stands(name, excluded)` is what
  `Query::excluding`, `select::recommend` and `ic_fips::disable_assumption`
  apply. A hybrid stands only if at least two components survive, so that it is
  still a hybrid rather than one component alone under another name, and, if it
  was quantum-safe, one of the survivors is. For a two-component hybrid that is
  exactly "rests on nothing excluded", the rule before hybrids were modelled, so
  X-Wing, MLKEM1024-P384, the composite KEMs and the composite signatures
  answer as they did: with Module-LWE excluded each is its classical half
  alone, and is neither offered nor allowed.
- **How strong is it then?** `assumptions::strength_under` gives a hybrid that
  lost a component the larger of its standing components' strengths, field by
  field (an attacker still has to break each of them), and never more than the
  entry declares. An excluded component counts for nothing rather than for a
  weakened figure, because the policy said to take it as broken. Quantum
  safety under a policy is that strength's quantum figure being above zero,
  which holds only when a standing component is quantum-safe. The figure means
  something only for an entry that stands. `select::Recommendation::strength`
  is the answer's strength under the policy (`primary.strength` stays the
  rating), `quantum_safe()` reads it, and the CLI and MCP JSON carry it as
  `classicalBits` and `quantumBits`.

The ic-ratchet suites are not modelled as hybrids: they key messages from both
a curve and ML-KEM, but authenticate with a classical signature alone, so a
curve break is a break of the suite. They rest on both, and fall to either.

With nothing excluded every answer `recommend` gives is unchanged;
`crates/ic-ontology/tests/recommend_unchanged.rs` holds every intent under a
grid of 160 policies, which contains every `Policy` constant and its compat
form, to answers recorded before these semantics existed.

The one hybrid with three components is `mlkem1024-frodokem1344-ecdh-p384`:
ML-KEM-1024 (Module-LWE), FrodoKEM-1344-SHAKE (plain LWE) and ECDH P-384,
built on SHA-512 for its combiner. It is where the rule above differs from the
union rule. With Module-LWE excluded it keeps FrodoKEM and P-384, two
components and one of them quantum-safe, so it stands at
`strength_under` 256/256, and `recommend agree-key` answers it under the CNSA
2.0 ranking and under `--compat` with a quantum floor, where the two-part
hybrids are their curve alone. With `ec-discrete-log` excluded it keeps
ML-KEM-1024 and FrodoKEM, and stands. With plain LWE or Keccak excluded as
well as Module-LWE, one component is left and it does not stand; with SHA-2
excluded its combiner is broken and nothing of it stands. It is never the
alternative and never answers when nothing is excluded, which the snapshot
test above holds; FrodoKEM itself stays out of every answer
(`select::NEVER_STANDALONE`).

#### One-way functions: what is left without any hardness assumption

Every hardness assumption in the table implies that one-way functions exist
(`Assumption::implies`): a hard factoring, discrete-log or lattice problem, a
pseudorandom permutation, or a collision-resistant hash each gives one. So
`one-way-functions` is an assumption too, and the edge is followed both ways:
every entry that rests on a hardness assumption also rests on
`one-way-functions` (`rests_on`, `affected_by`, `restsOn`), and excluding it
takes every hardness assumption as broken (`survives`, `stands`,
`strength_under`). `ic recommend --without one-way-functions` therefore asks
what is left if one-way functions do not exist, as they would not if P = NP.
The reading is conservative: such a world guarantees inverting algorithms that
run in polynomial time, not fast ones, and the exclusion takes every
computational primitive as broken. The converse does not hold, so excluding
`aes` leaves `one-way-functions` alone.

What stands is the unconditional list: Shamir's scheme, Poly1305 with a
one-time key, and the planned `one-time-pad` (Shannon 1949) and
`wegman-carter-mac` (Wegman and Carter 1981), whose papers are cited as
literature, not as standards. Every hybrid falls, since each of its components
does. Each of the four is secure against an unbounded adversary only if its
key is uniformly random, which a DRBG's output is not without a hardness
assumption of its own; each carries a constraint to draw keys from a physical
entropy source through an information-theoretic extractor (critical on the
planned entries, serious on the implemented ones, where it binds only under
that threat model). Without one-way functions there is no key agreement or
signature, so keys are distributed out of band; quantum key distribution,
whose security rests on standard quantum mechanics, is one way, and is not in
this library.

`recommend` with the exclusion answers nothing under the CNSA 2.0 ranking.
Under `--compat`, outside FIPS and with no quantum floor, it answers
`authenticate-message` with Poly1305, the only implemented entry that matches,
through the generic fallback; every other intent gets `NothingSatisfiesPolicy`.
The planned entries are never named, since `KnownButUnavailable` names only a
planned entry a published FIPS approves.

## Exports

```console
$ ic ontology export json       # for tool calls, CI, jq
$ ic ontology export jsonld     # for a knowledge graph
$ ic ontology export turtle     # for SPARQL or an OWL reasoner
$ ic ontology export schema     # JSON Schema for the json export
$ ic ontology export markdown   # for humans
```

The Turtle export is a real RDF graph: classes are `rdfs:Class` with
`rdfs:subClassOf ac:Algorithm`, purposes are instances of `ac:Purpose`, and the
relation edges become triples, so `built-on` resolves to an edge rather than a
string literal. The vocabulary IRI is
`https://nervosys.github.io/IronCrypto/ontology#`.

The writers are hand-rolled, which keeps the workspace dependency-free, and are
tested for well-formedness against every entry — including the entries whose
examples contain newlines and quotes.

## The controls export

`ic ontology controls --json`, and the MCP tool that returns the same thing,
is read by other tools to build compliance evidence, so its shape is named
and kept: `"schema": "ironcrypto-controls/1"`. Within one number, fields are
only added; a reader that ignores what it does not know keeps working.
Removing or renaming a field, or changing what one means, takes a new number.
`the_controls_export_has_the_shape_its_schema_names` in `ic-cli` fails if the
fields below change without it.

| Field | What it is |
|---|---|
| `schema` | `ironcrypto-controls/1` |
| `version` | the IronCrypto version the mappings were read from |
| `count` | how many controls are in `controls`, after any filter |
| `totals` | `met`, `partial`, `unmet`, `notApplicable`, counted before the state filter |
| `unmet` | the ids of the unmet controls, named so they are not one filter away from being missed |
| `cvePosture` | a sentence on how CVEs bear on this library |
| `fipsValidated` | `false`, until a CMVP certificate exists |
| `controls` | the list |

Each control has `id`, `framework`, `frameworkName`, `title`, `description`,
`bearing`, `algorithms`, `standards` and `compliance`. `compliance.state` is
one of four, and the other fields follow from it:

| `state` | Also present |
|---|---|
| `met` | `file`, `evidence` |
| `partial` | `file`, `evidence`, `gap` |
| `unmet` | `reason` |
| `not-applicable` | `reason` |

Three things a reader must carry over, or it will say more than this does:

- **`met` is about this library's part**, with a file and a symbol a test
  checks exist. It never says a system satisfies the control. `bearing` says
  how the control bears on a library at all, and belongs beside the state
  wherever the state is shown.
- **`partial` without its `gap` is a false statement.**
- **`file` and `evidence` are true for `version` and no other.** They are
  checked at the commit they ship in.

## Keeping it honest

An ontology that drifts from the code is worse than none: it lies with
authority. Three test suites hold them together.

**Sizes must match.** `ironcrypto` asserts that every declared parameter
equals the constant on the implementing type:

```rust
use ic_core::traits::Aead;

let entry = ic_ontology::get("aes-256-gcm").expect("registered");
let key_param = entry.params.iter().find(|p| p.name == "key").expect("a key");
assert_eq!(key_param.recommended as usize, ic_cipher::Aes256Gcm::KEY_LEN);
```

**Paths must resolve.** Every `available` entry must name a `rust_path` starting
with a real workspace crate, and carry a non-empty `example`. Every non-available
entry must have an empty path and a non-empty `notes` explaining its absence.

**Tests must exist.** `ic-fips` asserts that every `available` entry has a
known-answer test registered, and that every registered test names a real
ontology entry.

Plus structural invariants: identifiers are unique, every edge target exists,
every AEAD carries the nonce-reuse constraint, every unauthenticated mode
carries the "needs a MAC" constraint, and every broken algorithm is marked
`disallowed` with zero strength.

## Adding an entry

1. Add the `Entry` to `crates/ic-ontology/src/registry.rs`.
2. If it is implemented, implement `SelfTest` and register it in
   `crates/ic-fips/src/selftest.rs`, bumping `TEST_COUNT` and the integrity tag.
3. If it is a primitive, declare its hardness assumptions in `DIRECT` in
   `crates/ic-ontology/src/assumptions.rs`; if it is built from others, give it
   `BuiltOn` edges and it inherits theirs.
4. Run `cargo test --workspace`. The invariant tests will tell you what you
   missed.

If it is *not* implemented, set `status: Planned`, leave `rust_path` and
`example` empty, and write `notes` explaining what a caller should do instead.
That entry is doing real work: it is what stops an agent from substituting
something inappropriate.
