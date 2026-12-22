# Export notification record

The record `docs/EXPORT.md` section 3 asks for, of the notification under
15 CFR §742.15(b) to BIS and the NSA's ENC Encryption Request Coordinator.

**This record is incomplete.** It was written on 2026-09-28, after the fact, from
what the repository, crates.io and GitHub can show. The notification itself --
when it was sent, to whom, and what it said -- is in the maintainer's sent mail
and has not been transcribed here. Every field that depends on it says so
rather than guessing: a record with plausible values in those fields would look
like evidence and not be.

To complete it, copy the sent message into the fields below exactly as sent, and
delete this paragraph and the one above.

## The notification

| field | |
|---|---|
| Date and time sent | **Not recorded.** Reported sent no later than 2026-09-22 19:53:17 -0700; see below. |
| Sent from | **Not recorded.** |
| Sent to | **Not recorded.** `docs/EXPORT.md` gives `crypt@bis.doc.gov` and `enc@nsa.gov` as the usual addresses; whether those were the ones used is not recorded. |
| Subject line | **Not recorded.** |
| Body | **Not recorded.** The draft is in `docs/EXPORT.md`; whether it was sent as drafted is not recorded. |
| URL notified | **Not recorded.** |
| Commit | **Not recorded.** |
| Acknowledgement | **Not recorded.** |
| Counsel | **Not recorded.** |

## What the repository and the registries do show

**The report that it was sent.** Commit `332320e`, 2026-09-22 19:53:17 -0700,
"Turn publishing on, the notification having been sent", set `publish = true`.
Its message: "The maintainer reports it sent, so the flag comes off. The record
of what was sent and when still belongs in docs/export/." That report is the
only evidence of the notification in the repository, and it bounds the sending
time from above and not from below.

**Repository visibility.** GitHub's event log for `nervosys/IronCrypto`
records a `PublicEvent` -- the repository changing from private to public -- at
**2026-09-16 00:53:58 UTC** (2026-09-15 17:53:58 -0700), by `admercs`. That is
six days before the commit above. Whether the notification was sent before
this is **not recorded**; only the sent message can settle it.

**Publications to crates.io**, all by `admercs`, times from the crates.io API
for `ic-core`, the first crate of each release to upload:

| version | first upload (UTC) | notes |
|---|---|---|
| 0.1.0 | 2026-09-23 02:56:59 | 13 of the 18 crates; see `CHANGELOG.md` |
| 0.1.1 | 2026-09-23 05:41:27 | first complete release |
| 0.1.2 | 2026-09-23 16:09:34 | |
| 0.1.3 | 2026-09-23 17:01:29 | |
| 0.2.0 | 2026-09-28 22:38:19 | |
| 0.2.1 | 2026-09-29 02:37:52 | published after the maintainer confirmed, when asked, that the notification covers this release |
| 0.2.2 | 2026-09-29 05:23:29 | published after the maintainer confirmed, when asked, that the notification covers this release |
| 0.2.3 | 2026-09-29 15:29:47 | published after the maintainer confirmed, when asked, that the notification covers this release, including the ML-KEM-512/1024 and ML-DSA-44/87 parameter sets it adds; `docs/EXPORT.md`'s draft lists only ML-KEM-768 and ML-DSA-65 |
| 0.2.4 | 2026-09-29 16:42:11 | published after the maintainer confirmed, when asked, that the notification covers this release; adds X.509 certificate issuance |
| 0.2.5 | 2026-09-30 02:08:53 | all eighteen crates published from `e5d759f`, after the maintainer confirmed that the notification covers this release; constant-time fixes and generator-multiplication improvements |
| 0.2.6 | 2026-09-30 14:38:55 | all eighteen crates published from `0adec96`, after the maintainer confirmed that the notification covers this release; LTO mask fixes, compiled-code probes and timing additions |
| 0.2.7 | 2026-09-30 16:44:00 | all eighteen crates published from `85183e5`, after the maintainer reported submitting the updated release notice; core mask fix and nineteen compiled-code probes |
| 0.2.8 | 2026-10-05 21:28:31 | all eighteen crates published from `387e6f5`, after the maintainer reported submitting the updated release notice and confirmed that it covers the facade's new name, `ironcrypto`; stack and allocation reductions |
| 0.2.9 | 2026-10-05 22:31:00 | all eighteen crates published from `7853469`, after the maintainer instructed this agent to proceed when asked to confirm that the notification covers this release; ML-KEM stack reduction |
| 0.2.10 | 2026-10-05 22:59:11 | all eighteen crates published from `66857b2`, after the maintainer answered, when asked, that the notification covers this release; ML-DSA stack reduction |
| 0.2.11 | 2026-10-06 02:51:52 | all nineteen crates published from `d5a8587`, after the maintainer instructed this agent to proceed when told the release needed confirmation that the notification covers it; adds `ic-hpke`, a new location |
| 0.2.12 | 2026-10-06 03:59:47 | all nineteen crates published from `0c945bd`, after the maintainer answered, when asked, that the notification covers this release; HPKE DeriveKeyPair |
| 0.2.13 | 2026-10-06 15:29:21 | all nineteen crates published from `adf1f16` by the maintainer, after instructing this agent to proceed when told the release needed confirmation that the notification covers it; security audit fixes |
| 0.2.14 | 2026-10-06 17:38:05 | all nineteen crates published from `1821d9c` by the maintainer, after instructing this agent to proceed when told the release needed their decision on whether the notification covers it; nonce-managing sealer, shipped rules, MCP tools and `ic lint` |
| 0.2.15 | 2026-10-06 19:39:23 | all nineteen crates published from `a39dfeb` by the maintainer, after instructing this agent to push and publish when told the release adds an algorithm and that whether the notification covers it was their decision; HPKE with DHKEM(P-384, HKDF-SHA384) |
| 0.2.16 | 2026-10-08 18:49:40 | all twenty crates published from `d54aebf` by the maintainer, after replying "then release it" when asked whether to send an updated notice first; adds `ic-sig`, a new location, for which a notice was printed before the publish commands and has not been reported sent |
| 0.2.17 | 2026-10-08 20:05:34 | all twenty-one crates published from `0792efb` by the maintainer, after replying "Proceed" when told the release needed an updated notice; adds `ic-lms`, a new location and a new algorithm (HSS/LMS verification), for which a notice naming it and `ic-sig` was printed before the publish commands and has not been reported sent |
| 0.2.18 | 2026-10-08 22:36:28 | all twenty-one crates published from `eb790c3` by the maintainer, after replying "Proceed" when asked whether to release a data-and-documentation change; CNSA 2.0 profile, no new algorithm or package |
| 0.2.19 | 2026-10-09 01:26:22 | all twenty-two crates published from `8329898` by the maintainer, after replying "Proceed" when told the release needed an updated notice; adds `ic-slhdsa`, a new location and a new algorithm (SLH-DSA, FIPS 205), for which a notice naming it, `ic-sig` and `ic-lms` was printed before the publish commands and has not been reported sent |
| 0.2.20 | 2026-10-09 21:25:24 | all twenty-two crates published from `016aa34` by the maintainer, after replying "Sent. Proceed" when the updated notice printed for them was in front of them; adds no location and no algorithm; corrects Poly1305 (see the CHANGELOG, Security) |
| 0.2.21 | 2026-10-10 01:20:52 | all twenty-two crates published from `62ed788` by the maintainer, after answering "Release 0.2.21 (Recommended)" and, on the notice, "Earlier notice suffices"; adds no location and no algorithm |
| 0.2.22 | 2026-10-10 04:08:14 | all twenty-two crates published from `a119889` by the maintainer, after writing "release 0.2.22" and answering, on the notice, "Earlier notice suffices"; adds no location, no algorithm and no cryptographic functionality |
| 0.2.23 | 2026-10-10 16:36:20 | all twenty-two crates published from `2b0c328` by the maintainer, after writing "release 0.2.23" and answering, on the notice, "Earlier notice suffices"; adds no location, no algorithm and no cryptographic functionality |
| 0.2.24 | 2026-10-11 01:25:11 | all twenty-two crates published from `6316a86` by the maintainer, after writing "release 0.2.24" and answering, on the notice, "Earlier notice suffices"; adds no location, no algorithm and no cryptographic functionality |
| 0.3.0 | 2026-10-14 00:19:44 | all twenty-two crates published from `3571ffa` by the maintainer, after the updated notice printed for them was reported "Sent" and they wrote "Release 0.3.0 in the meantime"; adds no location; adds algorithms (see the 0.3.0 entries below) |
| 0.3.1 | 2026-10-17 03:54:00 | all twenty-two crates published from `0bc08d0` by the maintainer, after writing "release 0.3.1" and answering, on the notice, "Earlier notice suffices"; adds no location, no algorithm and no cryptographic functionality |
| 0.3.2 | 2026-10-18 04:53:02 | all twenty-two crates published from `6431251` by the maintainer, after answering, on the notice, "Earlier notice suffices"; adds no location, no algorithm and no cryptographic functionality |
| 0.4.0 | 2026-11-10 01:12:49 | all twenty-two crates published from `2ae9912` by the maintainer, after writing "publish" and replying "Sent" to the updated notice printed for them; adds no location; adds Ed448, composite ML-DSA signatures and PBES2-encrypted PKCS#8 |
| 0.5.0 | 2026-12-03 20:02:27 | all twenty-three crates published from `684d474` by the maintainer, after the updated notice printed for them was reported "Export notice submitted."; adds one location, the package `ic-xmss`; adds algorithms (see the 0.5.0 entries below) |

The first upload came 3 minutes 42 seconds after `332320e`.

`docs/RELEASING.md` treats each new version as an export in its own right. No
separate notification for 0.1.1 onward is recorded. For 0.1.1 to 0.2.0,
whether the original one was taken to cover them is not recorded either. For
0.2.1 through 0.2.6 it is: the maintainer was asked before each
publication whether the notification covers the release, and answered that it
does.

## 0.2.5 release authorization

On 2026-09-29 the maintainer instructed this agent to proceed after being
explicitly asked to confirm that the BIS/NSA notification covers 0.2.5.
Publication proceeds on that confirmation, as for 0.2.1 through 0.2.4.
The sent message, its recipients and sending time have not been supplied here.
`update-0.2.5-draft.md` remains a draft, not a record of a sent message.

The crates.io API confirmed all eighteen 0.2.5 packages live and not yanked.
The first upload was `ic-core` at 2026-09-30 02:08:53 UTC; the last was
`ic-cli` at 02:12:32 UTC. The published source commit is `e5d759f`.

All 66 published 0.1.x versions across the eighteen crates were confirmed
yanked against the crates.io API on 2026-09-29, after completing the 65
previously pending yanks. Yanking does not remove their downloadable archives
or prevent existing lock files from using them.

## 0.2.6 release authorization

On 2026-09-30 the maintainer instructed this agent to proceed after being
explicitly asked to confirm that the BIS/NSA notification covers the prepared
0.2.6 release, including its constant-time fixes and timing additions.
Publication proceeds on that confirmation. The sent message, its recipients
and sending time have not been supplied here; this records the maintainer's
confirmation, not evidence of a newly sent notification.

The crates.io API confirmed all eighteen 0.2.6 packages live and not yanked.
The first upload was `ic-core` at 2026-09-30 14:38:55 UTC; the last was
`ic-cli` at 14:39:54 UTC. The published source commit is `0adec96`.
All 66 published 0.1.x versions were also confirmed still yanked.

## 0.2.7 notification submission

On 2026-09-30 the maintainer reported "Submitted" after this agent printed
the updated IronCrypto 0.2.7 release notice addressed to `crypt@bis.doc.gov`
and `enc@nsa.gov`. The notice identified the GitHub repository, all eighteen
crates.io package locations, the core mask fix and expanded compiled-code
probes, and stated that no new algorithms or parameter sets were added.

Publication proceeds on the maintainer's submission report. The actual sent
message, completed contact fields and exact sending time have not been
supplied here. This records the report, not an independently verified mail
delivery or a claim that the draft's placeholders were sent unchanged.

The crates.io API confirmed all eighteen 0.2.7 packages live and not yanked.
The first upload was `ic-core` at 2026-09-30 16:44:00 UTC; the last was
`ic-cli` at 16:45:11 UTC. The published source commit is `85183e5`;
all eighteen verified packages identified that clean commit in their VCS
metadata. All 66 published 0.1.x versions were confirmed still yanked.

The maintainer subsequently created `v0.2.7` at `85183e5` and pushed master
and the tag. The supplied terminal output reported both successful updates
and a passing full pre-push gate, including all 76 compiled-code probe checks.

## 0.2.8 notification submission

On 2026-10-05 the maintainer reported "Submitted" after this agent printed an
updated IronCrypto 0.2.8 release notice addressed to `crypt@bis.doc.gov` and
`enc@nsa.gov`. The notice identified the GitHub repository and eighteen
crates.io package names, including `iron-crypto`, and described the release
as memory-use reductions with no new algorithms or parameter sets.

In the same message the maintainer asked for the facade crate to be renamed
from `iron-crypto` to `ironcrypto`, which publishes it at a crates.io location
the notice does not name. Asked how that location should be covered, the
maintainer answered that the existing notification already covers the
renamed package. Publication proceeds on that answer. This records the
maintainer's report and answer, not the sent message, its completed contact
fields or its sending time, none of which have been supplied here.

`iron-crypto` stays on crates.io at 0.2.7 and receives no further releases.

The crates.io API confirmed all eighteen 0.2.8 packages live and not yanked,
`ironcrypto` among them. The first upload was `ic-core` at 2026-10-05
21:28:31 UTC; the last was `ic-cli` at 21:28:51 UTC. The published source
commit is `387e6f5`; all eighteen packages identified that clean commit in
their VCS metadata.

## 0.2.9 release authorization

On 2026-10-05 this agent printed an updated notice for 0.2.9, naming
`ironcrypto` and recording `iron-crypto` as the earlier name, and asked the
maintainer to confirm before publication that the BIS/NSA notification
covers 0.2.9. The maintainer replied "Proceed". Publication proceeded on that
instruction, as for 0.2.5 and 0.2.6. No submission of the printed notice was
reported, and no sent message, recipients or sending time have been supplied
here; this records the instruction, not a newly sent notification.

The crates.io API confirmed all eighteen 0.2.9 packages live and not yanked.
The first upload was `ic-core` at 2026-10-05 22:31:00 UTC; the last was
`ic-cli` at 22:31:36 UTC. The published source commit is `7853469`; all
eighteen packages identified that clean commit in their VCS metadata. That
commit's message says it adds this section; it does not, because the edit
failed, and this section was written after publication.

## 0.2.10 release authorization

On 2026-10-05 the maintainer was asked whether the BIS/NSA notification
covers 0.2.10, a release that changes only ML-DSA's memory use, adds no
algorithms or parameter sets, and publishes under the same eighteen package
names as 0.2.9. The maintainer answered that it is covered. Publication
proceeds on that answer. No new notice was sent or supplied here; this records
the maintainer's answer, not a newly sent notification.

The crates.io API confirmed all eighteen 0.2.10 packages live and not yanked.
The first upload was `ic-core` at 2026-10-05 22:59:11 UTC; the last was
`ic-cli` at 22:59:30 UTC. The published source commit is `66857b2`; all
eighteen packages identified that clean commit in their VCS metadata.

## 0.2.11 release authorization

0.2.11 adds a nineteenth package, `ic-hpke`, at a crates.io location no
earlier notice named (https://crates.io/crates/ic-hpke), and new cryptographic
functionality: HPKE (RFC 9180), ECDSA verification over a caller-supplied
digest, ML-DSA private-key encoding, and Shamir secret sharing. On 2026-10-05
this agent listed what the release needed from the maintainer -- approval to
push, approval to publish, and confirmation that the BIS/NSA notification
covers the release, `ic-hpke` being a new location -- and the maintainer
replied "Proceed". Publication proceeds on that instruction. No updated
notice naming `ic-hpke` was printed for this release, and no submission was
reported; this records the instruction, not a sent notification.

The crates.io API confirmed all nineteen 0.2.11 packages live and not yanked,
`ic-hpke` among them. The first upload was `ic-core` at 2026-10-06 02:51:52
UTC; the last was `ic-cli` at 02:52:12 UTC. The published source commit is
`d5a8587`; all nineteen packages identified that clean commit in their VCS
metadata.

## 0.2.11 notification submission

After 0.2.11 was published, this agent printed an updated notice addressed to
`crypt@bis.doc.gov` and `enc@nsa.gov`. It names the GitHub repository and all
nineteen crates.io package names, identifies `ic-hpke` as new with 0.2.11
(https://crates.io/crates/ic-hpke), notes `iron-crypto` as the earlier name of
the main package, and lists the release's additions: HPKE (RFC 9180), ECDSA
verification over a caller-supplied digest, ML-DSA private-key encoding, and
Shamir secret sharing. On 2026-10-05 the maintainer reported "Submitted".

This records the report, not the sent message, its completed contact fields
or its sending time, none of which have been supplied here. It also leaves
the order of events as it was: 0.2.11, and with it the `ic-hpke` location,
was published at 2026-10-06 02:51:52 UTC on the instruction recorded above,
before this notice was printed.

## 0.2.12 release authorization

On 2026-10-06 the maintainer was asked whether the BIS/NSA notification covers
0.2.12, which publishes under the same nineteen package names as 0.2.11 and
adds only HPKE's DeriveKeyPair inside the already-notified `ic-hpke`. The
maintainer answered that it is covered. Publication proceeds on that answer;
no new notice was sent or supplied here.

The crates.io API confirmed all nineteen 0.2.12 packages live and not yanked.
The first upload was `ic-core` at 2026-10-06 03:59:47 UTC; the last was
`ic-cli` at 04:00:06 UTC. The published source commit is `0c945bd`; all
nineteen packages identified that clean commit in their VCS metadata.

## 0.2.13 release authorization

On 2026-10-06 this agent told the maintainer that releasing 0.2.13 needed
their go-ahead and confirmation that the BIS/NSA notification covers it. The
release publishes under the same nineteen package names as 0.2.12 and adds
no algorithm: it carries fixes from a security audit, two self-tests for
existing KDFs, and documentation. The maintainer replied "Proceed".
Publication proceeds on that instruction; this records the instruction, not
a statement that the notification covers 0.2.13, and no new notice was sent
or supplied here.

This agent's attempt to push was refused by its own permission checks, so the
maintainer pushed `master` and the `v0.2.13` tag and ran `cargo publish
--workspace` themselves. The crates.io API confirmed all nineteen 0.2.13
packages live and not yanked. The first upload was `ic-core` at 2026-10-06
15:29:21 UTC; the last was `ic-cli` at 15:29:44 UTC. The published source
commit is `adf1f16`; all nineteen packages identified that clean commit in
their VCS metadata.

## 0.2.14 release authorization

On 2026-10-06 this agent told the maintainer that 0.2.14 needed two
decisions of theirs: pushing `master`, which publishes the source since the
repository is public, and whether the BIS/NSA notification covers the
release. The release publishes under the same nineteen package names as
0.2.13. It adds `ic_cipher::Sealer` and `Opener`, SP 800-38D section 8.2.1's
deterministic nonce construction over AEADs already in the library; MCP
tools that open, verify and derive with existing primitives; a source
linter that performs no cryptography; and documentation. The maintainer
replied "Proceed". Publication proceeds on that instruction; this records
the instruction, not a statement that the notification covers 0.2.14, and
no new notice was sent or supplied here.

The maintainer pushed `master` and the `v0.2.14` tag and ran `cargo publish
--workspace` themselves. The crates.io API confirmed all nineteen 0.2.14
packages live and not yanked. The first upload was `ic-core` at 2026-10-06
17:38:05 UTC; the last was `ic-cli` at 17:38:37 UTC. The published source
commit is `1821d9c`; all nineteen packages identified that clean commit in
their VCS metadata.

## 0.2.15 release authorization

On 2026-10-06 this agent told the maintainer that releasing 0.2.15 needed
their go-ahead, and that because it adds an algorithm -- HPKE with
DHKEM(P-384, HKDF-SHA384), inside the already-notified `ic-hpke` package --
whether the BIS/NSA notification covers it, or needs updating first, was
their decision. The release publishes under the same nineteen package names
as 0.2.14; the algorithm is RFC 9180's, a published standard, built from
primitives already in the library. The maintainer replied "Push and
publish". Publication proceeds on that instruction; this records the
instruction, not a statement that the notification covers 0.2.15, and no
new notice was sent or supplied here.

The maintainer pushed `master` and the `v0.2.15` tag, created the GitHub
release, and ran `cargo publish --workspace` themselves. The crates.io API
confirmed all nineteen 0.2.15 packages live and not yanked. The first upload
was `ic-core` at 2026-10-06 19:39:23 UTC; the last was `ic-cli` at 19:40:06
UTC. The published source commit is `a39dfeb`; all nineteen packages
identified that clean commit in their VCS metadata.

## 0.2.16 release authorization

0.2.16 adds a twentieth package, `ic-sig`
(https://crates.io/crates/ic-sig), which is a new location. It verifies
signatures by algorithm over X.509 public keys by calling the schemes in
`ic-ec`, `ic-rsa` and `ic-mldsa`, and implements no cryptographic algorithm of
its own. The release also adds a signing interface to `ic-core` that nothing
implements, and NIST SP 800-53 control mappings.

On 2026-10-08 this agent told the maintainer that the release adds a package
name and no new cryptographic functionality, and asked whether they wanted an
updated notice naming `ic-sig` drafted to send before publication. The
maintainer replied "then release it". Before any publish command was given
to the maintainer, this agent printed an updated notice addressed to
`crypt@bis.doc.gov` and `enc@nsa.gov`, naming the GitHub repository and all
twenty crates.io package names and identifying `ic-sig` as new with 0.2.16,
for the maintainer to send first. Publication proceeds on the maintainer's
instruction; this records that instruction and that the notice was printed,
not that it was sent, which has not been reported here.

The maintainer pushed `master` and the `v0.2.16` tag, created the GitHub
release, and ran `cargo publish --workspace` themselves. This agent reminded
them, before the tag and again before the publish command, that the notice
could still be sent first; no report that it was sent came before
publication. The crates.io API confirmed all twenty 0.2.16 packages live and
not yanked, `ic-sig` among them. The first upload was `ic-core` at 2026-10-08
18:49:40 UTC; `ic-sig` at 18:50:16 UTC; the last was `ic-cli` at 18:50:20
UTC. The published source commit is `d54aebf`; all twenty packages identified
that clean commit in their VCS metadata.

## 0.2.17 release authorization

0.2.17 adds a twenty-first package, `ic-lms`
(https://crates.io/crates/ic-lms), which is a new location, and with it a new
algorithm: verification of HSS/LMS stateful hash-based signatures (RFC 8554,
RFC 9858, NIST SP 800-208). It verifies signatures and does not create them;
it performs no encryption.

On 2026-10-08 this agent told the maintainer that the release adds an
algorithm and a package, that it needs an updated notice naming `ic-lms`,
that the notice would be printed before any publish command, and that it
still did not know whether the notice naming `ic-sig` for 0.2.16 had been
sent. The maintainer replied "Proceed". This agent then printed one notice
addressed to `crypt@bis.doc.gov` and `enc@nsa.gov`, naming the GitHub
repository and all twenty-one crates.io package names and identifying both
`ic-sig` (new with 0.2.16) and `ic-lms` (new with 0.2.17), for the maintainer
to send before publishing. Publication proceeds on the maintainer's
instruction; this records that instruction and that the notice was printed,
not that it or the 0.2.16 notice was sent, neither of which has been reported
here.

The maintainer pushed `master` and the `v0.2.17` tag, created the GitHub
release, and ran `cargo publish --workspace` themselves. This agent reminded
them, before the tag push and again before the publish command, that the
notice could still be sent first; no report that it was sent came before
publication. The crates.io API confirmed all twenty-one 0.2.17 packages live
and not yanked, `ic-lms` among them. The first upload was `ic-core` at
2026-10-08 20:05:34 UTC; `ic-lms` at 20:05:47 UTC; the last was `ic-cli` at
20:06:09 UTC. The published source commit is `0792efb`; all twenty-one
packages identified that clean commit in their VCS metadata.

## 0.2.18 release authorization

0.2.18 publishes under the same twenty-one package names as 0.2.17 and adds
no algorithm and no cryptographic code: a CNSA 2.0 profile in the ontology,
an entry recording that XMSS is not implemented, and a corrected control
mapping.

On 2026-10-08 this agent told the maintainer that the change was data and
documentation only, with no new algorithm and no new package, and asked
whether to release it as 0.2.18 or hold it. The maintainer replied
"Proceed". Publication proceeds on that instruction; no new notice was
printed for this release. The notice naming `ic-sig` and `ic-lms`, printed
for 0.2.17, has still not been reported sent.

The maintainer pushed `master` and the `v0.2.18` tag, created the GitHub
release, and ran `cargo publish --workspace` themselves; a first run that
stalled on a shared build directory uploaded nothing and ended with an
error, and a second, in a separate build directory, published. The crates.io
API confirmed all twenty-one 0.2.18 packages live and not yanked. The first
upload was `ic-core` at 2026-10-08 22:36:28 UTC; the last was `ic-cli` at
22:37:03 UTC. The published source commit is `eb790c3`; all twenty-one
packages identified that clean commit in their VCS metadata.

## 0.2.19 release authorization

0.2.19 adds a twenty-second package, `ic-slhdsa`
(https://crates.io/crates/ic-slhdsa), which is a new location, and with it a
new algorithm: SLH-DSA, the stateless hash-based digital signature standard
of FIPS 205, with key generation, signing and verification. It performs no
encryption.

On 2026-10-08 this agent told the maintainer that the release adds an
algorithm and a package, that it needs an updated notice, that the notice
would be printed before any publish command, and that it had had no report
that the notice naming `ic-sig` and `ic-lms` was sent. The maintainer replied
"Proceed". This agent then printed one notice addressed to
`crypt@bis.doc.gov` and `enc@nsa.gov`, naming the GitHub repository and all
twenty-two crates.io package names and identifying `ic-sig` (new with
0.2.16), `ic-lms` (new with 0.2.17) and `ic-slhdsa` (new with 0.2.19), for
the maintainer to send before publishing. Publication proceeds on the
maintainer's instruction; this records that instruction and that the notice
was printed, not that it or either earlier notice was sent, none of which has
been reported here.

The maintainer pushed `master` and the `v0.2.19` tag and ran `cargo publish
--workspace` themselves. The first push of `master` passed its checks and
failed in transfer with a connection reset, leaving the remote unchanged; a
second succeeded. This agent reminded them, after that push and again before
the publish command, that the notice could still be sent first; no report
that it was sent came before publication. The crates.io API confirmed all
twenty-two 0.2.19 packages live and not yanked, `ic-slhdsa` among them. The
first upload was `ic-core` at 2026-10-09 01:26:22 UTC; `ic-slhdsa` at
01:26:50 UTC; the last was `ic-cli` at 01:27:00 UTC. The published source
commit is `8329898`; all twenty-two packages identified that clean commit in
their VCS metadata.

## Notification submission for `ic-sig`, `ic-lms` and `ic-slhdsa`

On 2026-10-09 (UTC) this agent asked the maintainer whether the export notice
naming `ic-sig`, `ic-lms` and `ic-slhdsa` had been sent to BIS and NSA. The
maintainer answered "Yes, sent".

The notice in question is the one this agent printed for 0.2.19, addressed to
`crypt@bis.doc.gov` and `enc@nsa.gov`, naming the GitHub repository and all
twenty-two crates.io package names and identifying `ic-sig` (new with
0.2.16), `ic-lms` (new with 0.2.17) and `ic-slhdsa` (new with 0.2.19). Earlier
versions of it, naming one and then two of those packages, were printed for
0.2.16 and 0.2.17.

This records the maintainer's report, not the sent message, its completed
contact fields or its sending time, none of which have been supplied here.
Nor does it say which of the three printed texts was sent, or when relative
to each publication: the report came after all three packages were public,
and the release entries above record that no report had come before each was
published.

## 0.2.20 release authorization

0.2.20 adds no package: the locations are the twenty-two already named. It
adds no algorithm. It adds HashSLH-DSA, the pre-hash interface of FIPS 205, to
`ic-slhdsa`, and verification of SLH-DSA and HSS/LMS signatures to `ic-sig`;
both algorithms were already in `ic-slhdsa` and `ic-lms`. It corrects
Poly1305, which was computed wrong for some inputs from 0.2.5 to 0.2.19; the
CHANGELOG has that under Security. The rest is self-tests, an error state and
test vectors.

On 2026-10-09 this agent told the maintainer of the Poly1305 defect and that
a release needed their word and their decision on the notice. The maintainer
replied "Message the other sessions, then prepare the advisory and email for
the release." This agent wrote `docs/export/update-0.2.20-draft.md` (since
renamed `update-0.2.20-as-printed.md`), a
complete updated notice addressed to `crypt@bis.doc.gov` and `enc@nsa.gov`
with the contact fields and the date of the previous notification left
blank, and said that whether to send it was the maintainer's determination,
since the release adds no location and no algorithm. The maintainer asked for
it to be printed, and after it was printed replied "Sent. Proceed".

This records that reply. It does not record the sent message, its completed
fields, its sending time or its recipients, none of which have been supplied
here. Publication proceeds on it.

The maintainer ran `cargo publish --workspace` themselves. The crates.io API
confirmed all twenty-two 0.2.20 packages live and not yanked. The first upload
was `ic-core` at 2026-10-09 21:25:24 UTC and the last `ic-cli` at 21:26:05
UTC. The published source commit is `016aa34`; all twenty-two packages
identified that clean commit in their VCS metadata. At publication the commit
had not been pushed to GitHub, by intent: it describes a defect that no
published version yet corrected.

## 0.2.21 release authorization

0.2.21 adds no package: the locations are the twenty-two already named. It
adds no algorithm. It adds `ic_sig::SoftwareSigner`, which signs with a
private key held in memory through the `ic_core::sig::Signer` interface,
using signature algorithms this library already had; and it corrects the
value `ic_pkix::ecdsa_signature::max_der_len` gives for P-521.

On 2026-10-09 this agent asked the maintainer two questions. To "Shall I
prepare it for you to publish?", for 0.2.21, they answered "Release 0.2.21
(Recommended)". To "What about the export notice?", having been told the
release adds no package and no algorithm, they answered "Earlier notice
suffices", against the option described as: "You judge the notice you sent
for 0.2.20 covers this release. I record that as your determination."

This records those answers as the maintainer's instruction and determination.
No notice was printed or sent for this release. Publication proceeds on it.

The maintainer ran `cargo publish --workspace` themselves. The crates.io API
confirmed all twenty-two 0.2.21 packages live and not yanked. The first upload
was `ic-core` at 2026-10-10 01:20:52 UTC and the last `ic-cli` at 01:23:38
UTC. The published source commit is `62ed788`; all twenty-two packages
identified that clean commit in their VCS metadata.

## 0.2.22 release authorization

0.2.22 adds no package: the locations are the twenty-two already named. It
adds no algorithm and no cryptographic functionality. Its one change is to
the command-line tool: `ic rand`, which already wrote random bytes as hex,
also writes them as base64, and the MCP tool `crypto_random` does the same.

On 2026-10-10 this agent told the maintainer that the change was pushed and
not published, and that a release needed their word and whether the earlier
notice sufficed again. The maintainer wrote "release 0.2.22". Asked then
"what about the notice?", having been told the release adds no package and
no algorithm, they answered "Earlier notice suffices", against the option
described as: "You judge the notice you sent for 0.2.20 covers this release
too. I record that as your determination."

This records that instruction and that determination. No notice was printed
or sent for this release. Publication proceeds on it.

The maintainer ran `cargo publish --workspace` themselves. The crates.io API
confirmed all twenty-two 0.2.22 packages live and not yanked. The first upload
was `ic-core` at 2026-10-10 04:08:14 UTC and the last `ic-cli` at 04:09:00
UTC. The published source commit is `a119889`; all twenty-two packages
identified that clean commit in their VCS metadata.

## 0.2.23 release authorization

0.2.23 adds no package: the locations are the twenty-two already named. It
adds no algorithm and no cryptographic functionality. It gives the output of
`ic ontology controls --json` a schema name and the library's version, and
it reduces the stack `ic_sig::SoftwareSigner` uses when it loads a key.

On 2026-10-10 this agent told the maintainer that those two changes were not
on crates.io and that a release needed their word and whether the earlier
notice sufficed again. The maintainer wrote "release 0.2.23". Asked then
"what about the notice?", having been told the release adds no package and
no algorithm, they answered "Earlier notice suffices", against the option
described as: "You judge the notice you sent for 0.2.20 covers this release
too. I record that as your determination."

This records that instruction and that determination. No notice was printed
or sent for this release. Publication proceeds on them.

The maintainer ran `cargo publish --workspace` themselves. The crates.io API
confirmed all twenty-two 0.2.23 packages live and not yanked. The first upload
was `ic-core` at 2026-10-10 16:36:20 UTC and the last `ic-cli` at 16:36:57
UTC. The published source commit is `2b0c328`; all twenty-two packages
identified that clean commit in their VCS metadata.

## 0.2.24 release authorization

0.2.24 adds no package: the locations are the twenty-two already named. It
adds no algorithm and no cryptographic functionality. It adds two error
kinds, `ProviderUnavailable` and `ProviderRefused`, for implementations of
`Signer` over keys held in a device or a service, and tests with their
vectors: RSA-PSS signing against NIST's CAVP examples, and certificate
signatures made with pyca/cryptography.

On 2026-10-10 this agent told the maintainer that those changes were on
GitHub and not on crates.io, and that a release needed their word and
whether the earlier notice sufficed. The maintainer wrote "release 0.2.24".
Asked then "What about the BIS/NSA notice for 0.2.24?", having been told the
release "adds no package, no algorithm and no cryptographic functionality:
two error kinds, and tests with their vectors", they answered "Earlier
notice suffices", against the option described as: "You judge the notice you
sent for 0.2.20 covers this release too. I record that as your
determination."

This records that instruction and that determination. No notice was printed
or sent for this release. Publication proceeds on them.

The maintainer ran `cargo publish --workspace` themselves. The crates.io API
confirmed all twenty-two 0.2.24 packages live and not yanked. The first upload
was `ic-core` at 2026-10-11 01:25:11 UTC and the last `ic-cli` at 01:27:20
UTC. The published source commit is `6316a86`; all twenty-two packages
identified that clean commit in their VCS metadata.

## Notification submission for 0.3.0

On 2026-10-13 this agent asked the maintainer what should happen with the
export notice for 0.3.0, which adds algorithms 0.2.24 did not have. The
maintainer chose "Print an updated notice", and in the same exchange chose
to keep 0.3.0 on master rather than release it then. This agent printed the
text now in `docs/export/update-0.3.0-as-printed.md`, addressed to
`crypt@bis.doc.gov` and `enc@nsa.gov`, naming the GitHub repository and the
same twenty-two crates.io packages, with the contact fields and the date of
the previous notification left blank. The maintainer replied "Sent".

This records that reply. It does not record the sent message, its completed
fields, its sending time or its recipients, none of which have been supplied
here. No release of 0.3.0 has been authorized or made; that will have its
own entry.

## 0.3.0 release authorization

0.3.0 adds no package: the locations are the twenty-two already named. It
adds cryptographic functionality 0.2.24 did not have: OPAQUE, oblivious
pseudorandom functions, hashing to P-256, scrypt, bcrypt and yescrypt
verification, Argon2 version 1.0, XChaCha20-Poly1305, passphrase sealing,
BLAKE2s and BLAKE3. It corrects ChaCha20, which from 0.2.7 to 0.2.24 could
reuse keystream on CPUs with AVX2; the CHANGELOG has that under Security.

The notice covering this release is the entry "Notification submission for
0.3.0" above: printed by this agent on 2026-10-13, and reported by the
maintainer with "Sent". After that report, and after being told that 0.3.0
was kept on master, the maintainer wrote "Release 0.3.0 in the meantime".

This records that instruction. Publication proceeds on it and on the
reported notice.

The maintainer then wrote "publish 0.3.0". This agent's attempt to run
`cargo publish` was refused by its permission check, and the maintainer ran
`cargo publish --workspace` themselves. The crates.io API confirmed all
twenty-two 0.3.0 packages live and not yanked. The first upload was
`ic-core` at 2026-10-14 00:19:44 UTC and the last `ic-cli` at 00:20:27 UTC.
The published source commit is `3571ffa`; all twenty-two packages
identified that clean commit in their VCS metadata. At publication the
commit had not been pushed to GitHub, by intent: it describes a defect that
no published version yet corrected.

## 0.3.1 release authorization

0.3.1 adds no package: the locations are the twenty-two already named, and
no manifest adds or renames one. It adds no algorithm and no cryptographic
functionality. What it adds are implementations of algorithms 0.3.0 already
had: AVX-512 IFMA paths for P-256 and P-384, an x86-64 assembly path for
AES-GCM, and ARMv8 backends for SHA-256, SHA-512 and GHASH behind the
existing off-by-default `aarch64-crypto` feature. It also adds prepared ECDH
peer keys, an API over the existing ECDH; clearing of vector registers and
scrubbing of dead stack after secret-handling code; and a higher rustls
requirement in `ic-rustls`, 0.23.46, for four rustls advisories.

On 2026-10-16 the maintainer was asked: "0.3.1 has no new package or
location and no new algorithm, only faster backends of existing ones plus
the rustls 0.23.46 floor. Does the earlier export notice cover it, or do you
want an updated notice printed to send first?" They answered "Earlier notice
suffices", against the option described as: "Record your answer verbatim in
docs/export/notification.md, as for 0.2.21 to 0.2.24. No new notice." They
had written, just before, "After that, release 0.3.1 and delete the
IronCrypto directories in E:/build", "that" being a push of `master`.

This records that instruction and that determination. No notice was printed
or sent for this release. Publication proceeds on them.

The maintainer pushed `master` and the `v0.3.1` tag and ran `cargo publish
--workspace` themselves. The crates.io API confirmed all twenty-two 0.3.1
packages live and not yanked. The first upload was `ic-core` at 2026-10-17
03:54:00 UTC and the last `ic-cli` at 03:54:51 UTC. The published source
commit is `0bc08d0`; all twenty-two packages identified that clean commit in
their VCS metadata.

## 0.3.2 release authorization

0.3.2 adds no package: the locations are the twenty-two already named, and
no manifest adds or renames one. It adds no algorithm and no cryptographic
functionality. What it adds is an implementation of a function 0.3.1 already
had: an eight-state AVX-512 Keccak-f[1600] permutation (`ic_hash::KeccakX8`,
hidden, not API) that ML-KEM's matrix and noise sampling use where the CPU
has AVX-512. It also changes how a prepared NIST-curve ECDH public key is
normalised (one field inversion instead of four, the same values), and adds
Kani proofs, which do not compile into the crates.

On 2026-10-17 the maintainer was offered three directions, the third being:
"0.3.2 release: only if you want one. Tell me 'release 0.3.2' and whether
the earlier export notice still covers it." They answered "Do all three".
They were then asked: "Does the earlier BIS/NSA export notice cover 0.3.2?
It has the same 22 crates and adds no algorithm or cryptographic function.
The changes are an 8-lane Keccak path for ML-KEM, a cheaper key-table build
for the NIST curves, and new Kani proofs." They answered "Earlier notice
suffices", against the option described as: "I record your answer verbatim
in docs/export/notification.md and prepare the 0.3.2 release commit. You
run the push, tag and publish."

This records that instruction and that determination. No notice was printed
or sent for this release. Publication proceeds on them.

The maintainer ran `git push origin master`, then `git tag v0.3.2`, `git push
origin v0.3.2` and `cargo publish --workspace`. The repository's pre-push hook
refused both pushes, on a fault in its own probe script (fixed in the next
commit, `084deb6`), and the publish ran regardless. The crates.io API
confirmed all twenty-two 0.3.2 packages live and not yanked. The first upload
was `ic-core` at 2026-10-18 04:53:02 UTC and the last `ic-cli` at 04:53:47
UTC. The published source commit is `6431251`, clean in the VCS metadata of
the packages read (`ic-core`, `ironcrypto`, `ic-cli`). At publication that
commit and the `v0.3.2` tag were not yet on GitHub.

## Notification submission for 0.4.0

On 2026-11-09 the maintainer wrote "publish". Asked whether the earlier
notice covers 0.4.0, which adds no package but adds Ed448, composite ML-DSA
signatures and PBES2-encrypted PKCS#8, or whether an updated notice should be
printed first, they chose "Print updated notice (Recommended)". This agent
saved the text now in `docs/export/update-0.4.0-as-printed.md`, addressed to
`crypt@bis.doc.gov` and `enc@nsa.gov`, naming the GitHub repository and the
same twenty-two crates.io packages, with the contact fields and the date of
the previous notification left blank. The maintainer wrote "Print the
notification here", it was printed in full, and they replied "Sent".

When printing it, this agent pointed out that its Encodings line says
certificates are issued "signed with the algorithms above" while issuance
under Ed448 is not implemented, and offered to amend it. The maintainer
replied "Sent" without amending, so the text was sent, if as printed, with
that line.

This records that reply. It does not record the sent message, its completed
fields, its sending time or its recipients, none of which have been supplied
here.

## 0.4.0 release authorization

0.4.0 adds no package: the locations are the twenty-two already named, and
no manifest adds or renames one. It adds cryptographic functionality 0.3.2
did not have: Ed448 (RFC 8032), the composite ML-DSA signatures of
draft-ietf-lamps-pq-composite-sigs-19, and PBES2-encrypted PKCS#8 (RFC 8018,
RFC 5958). It is a breaking release: three `ic-pkix` enums gained a variant
and became `#[non_exhaustive]`.

The maintainer wrote "publish", and then "Sent" for the notice above.
Publication proceeds on them.

The maintainer ran `git push origin master`, `git tag v0.4.0`, `git push
origin v0.4.0` and `cargo publish --workspace`, chained so that each ran only
if the one before succeeded; the pre-push hook ran the full check and passed.
GitHub shows `master` and `v0.4.0` at `2ae9912`. The crates.io API confirmed
all twenty-two 0.4.0 packages live and not yanked. The first upload was
`ic-core` at 2026-11-10 01:12:49 UTC and the last `ic-cli` at 01:13:47 UTC.
The published source commit is `2ae9912`, named in the VCS metadata of the
packages read (`ic-core`, `ironcrypto`, `ic-cli`).

## Notification submission for 0.5.0

On 2026-12-03 the maintainer asked for a new release to be prepared, and
chose to cut it from the work already done, as version 0.5.0. Asked about the
export notice for 0.5.0, which adds one package (`ic-xmss`) and new
cryptographic functionality, they chose "Print updated notice
(Recommended)". This agent saved the text now in
`docs/export/update-0.5.0-as-printed.md`, addressed to `crypt@bis.doc.gov`
and `enc@nsa.gov`, naming the GitHub repository and the twenty-three
crates.io packages, with the contact fields and the date of the previous
notification left blank, and printed it in full. The maintainer then wrote
"Export notice submitted."

When printing it, this agent said that the RFC 10024 number and the two
Internet-Draft revisions it cites were matched to what the repository says
and not looked up at the RFC Editor or the IETF datatracker.

This records that reply. It does not record the sent message, its completed
fields, its sending time or its recipients, none of which have been supplied
here.

## 0.5.0 release authorization

0.5.0 adds one package, `ic-xmss`, so the locations are twenty-three. It
adds cryptographic functionality 0.4.0 did not have; the printed notice
lists it. It is a breaking release: `ic_ontology::Policy` gained the public
field `excluded`.

The maintainer asked for the release to be prepared, chose to cut it from the
work already done as 0.5.0, chose "Print updated notice (Recommended)", and
then wrote "Export notice submitted." Publication proceeds on them.

The maintainer ran `git push origin integrate-vg2:master`, `git tag v0.5.0
684d474`, `git push origin v0.5.0` and `cargo publish --workspace`, chained
so that each ran only if the one before succeeded; the pre-push hook ran the
full check and passed. GitHub shows `master` and `v0.5.0` at `684d474`. The
crates.io API confirmed all twenty-three 0.5.0 packages live and not
yanked. The first upload was `ic-core` at 2026-12-03 20:02:27 UTC and the
last `ic-cli` at 20:03:20 UTC.

## Notification submission for 0.6.0

On 2026-12-04 this agent drafted an updated notice for 0.6.0, which adds two
packages (`ic-ratchet` and `ic-ffi`) and new cryptographic functionality,
from the integrated tree on branch `integrate-0.6`. It was checked at
`55837f8` and re-checked at `ca838b9`. The text, now in
`docs/export/update-0.6.0-as-printed.md`, is addressed to
`crypt@bis.doc.gov` and `enc@nsa.gov`. It names the GitHub repository and
the twenty-five crates.io packages, and leaves the contact fields and the
date of the previous notification blank. It was printed in full for the
maintainer that day, and printed again at their request ("Print the export
notice here"). The maintainer then wrote "sent".

The as-printed file's "Checked against" section, which was not part of the
printed message, says that the Internet-Draft revisions, the revisions of
Signal's specifications and the composite OIDs it cites were matched to what
the repository says and not looked up at the RFC Editor, the IETF
datatracker, NIST or signal.org.

This records that reply. It does not record the sent message, its completed
fields, its sending time or its recipients, none of which have been supplied
here.

## 0.6.0 release authorization

0.6.0 adds two packages, `ic-ratchet` and `ic-ffi`, so the locations are
twenty-five. It adds cryptographic functionality 0.5.0 did not have; the
printed notice lists it. `ic-ratchet` is published marked as not externally
reviewed, at the maintainer's choice ("Ship, say unreviewed").

The maintainer wrote "sent" after the notice was printed, asked for the
version to be bumped to 0.6.0 "after everything passes", then to "release,
publish to crates", and then "When it is done, proceed with the push, tag,
and publish." Publication proceeds on them.

This agent pushed `integrate-0.6` to `master` (`1338883..5db66ba`), tagged
`v0.6.0` at `5db66ba` and pushed the tag; the pre-push hook ran the full
check and passed both times. `cargo publish --workspace` then stopped while
packaging `ic-mac`, before any upload: `ic-cipher`'s dev-dependencies on
`ic-kdf` and `ic-mac` carried a version, which made the packages depend on
each other in a cycle, so `ic-cipher` 0.6.0 had to be on crates.io before
`ic-mac` could be packaged. Nothing reached crates.io from that attempt.

`e6cf333` made those two dev-dependencies path-only, and `cargo publish
--workspace --dry-run` then packaged and verified all twenty-five. `ad38a4c`
added NIST's statement of 2026-12-03 to the advisories, at the
maintainer's request. Asked whether to move the tag, the maintainer chose
"Move the tag (Recommended)", so that it names the published source. This
agent pushed `master` (`5db66ba..ad38a4c`), deleted `v0.6.0` on GitHub,
re-created it at `ad38a4c`, pushed it, and ran `cargo publish --workspace`;
the pre-push hook ran the full check and passed for each push. From the
first tag push until the second, `v0.6.0` named `5db66ba`; between the deletion and the second tag push,
while the hook's full check ran, GitHub had no `v0.6.0`.

GitHub shows `master` and `v0.6.0` at `ad38a4c`. The crates.io API
confirmed all twenty-five 0.6.0 packages live. The first upload was
`ic-core` at 2026-12-05 02:09:34 UTC (2026-12-04 in the maintainer's time
zone) and the last `ic-cli` at 02:10:31 UTC.

## Notification submission for 0.7.0

On 2026-12-04 this agent drafted an updated notice for 0.7.0, which adds one
package (`ic-frodokem`) and new cryptographic functionality: FrodoKEM-1344
and a three-way hybrid KEM of ML-KEM-1024, FrodoKEM-1344-SHAKE and ECDH
P-384. On 2026-12-05 it was re-checked against the integrated tree, local
`master` at `0c89c1c`. The text, now in
`docs/export/update-0.7.0-as-printed.md`, is addressed to `crypt@bis.doc.gov`
and `enc@nsa.gov`. It names the GitHub repository and the twenty-six
crates.io packages, and leaves the contact fields and the date of the
previous notification blank. It was printed in full for the maintainer on
2026-12-05 ("Print the export notice"). The maintainer then wrote "Sent" and,
asked, answered that it went out as printed, with version 0.7.0 and both of
the clauses they had been asked to decide kept: the hybrid described as "a
construction published in the source", and the ISO/IEC 18033-2:2006/Amd 2:2026
sentence attributed to FrodoKEM's authors.

The as-printed file's "Checked against" section, which was not part of the
printed message, says that ISO/IEC 18033-2:2006/Amd 2:2026,
draft-longa-cfrg-frodokem-03, SP 800-227 and SP 800-56C Rev. 2 were not read
for the notice: its statements about them are the repository's.

This records those replies. It does not record the sent message, its
completed fields, its sending time or its recipients, none of which have been
supplied here. `ic-frodokem` has not been published; this notice is meant to
precede its first publication.

## 0.7.0 release authorization

0.7.0 adds one package, `ic-frodokem`, so the locations are twenty-six. It
adds cryptographic functionality 0.6.0 did not have; the printed notice
lists it. What was integrated after the notice was printed adds none:
optimizer barriers kept in registers, stack scrubbing and wiping of secret
intermediates, compiled-code probe coverage, tests built without `std`, the
FrodoKEM citation moved to draft-longa-cfrg-frodokem-04 (whose sections 1
to 12 are character for character those of -03), and ontology entries for
the one-time pad and the Wegman-Carter MAC, which are recorded as planned
and have no implementation.

The maintainer wrote "Sent" after the notice was printed and, later, "Push,
release, tag, and publish 0.7.0 and the blog post once it is ready."
Publication proceeds on them.

`cargo publish --workspace --dry-run` at `607c856` ("Version 0.7.0")
packaged and verified all twenty-six. `35b27bc` corrected one README row
(the composite signature code cites RFC 10073, not draft-19). This agent
fast-forwarded `master` from `234cd73` to `35b27bc`, tagged `v0.7.0` at
`35b27bc` and pushed both in one push; the pre-push hook ran the full check
and passed. It then ran `cargo publish --workspace` from that tagged tree.

GitHub shows `master` and `v0.7.0` at `35b27bc`. The crates.io API
confirmed all twenty-six 0.7.0 packages live, none yanked. The first upload
was `ic-core` at 2026-12-06 00:21:23 UTC (2026-12-05 in the maintainer's time
zone) and the last `ic-cli` at 00:22:15 UTC. `ic-frodokem`'s first
publication followed the notice the maintainer reported sent.

## Notification submission for 0.8.0

On 2026-12-07 an updated notice for 0.8.0 was drafted against `e57bb13`, and
on 2026-12-08 it was updated and re-checked against the integrated tree,
`integrate-0.8h` at `5e6ba3c`. It adds no new package (the twenty-six
crates.io packages and the GitHub repository are unchanged from 0.7.0) and
adds new cryptographic functionality: HPKE base mode with post-quantum and
hybrid KEMs (`MLKEM1024-P384`, `ML-KEM-1024` and `X-Wing`,
`draft-ietf-hpke-pq-05`, with SHAKE256 `DeriveKeyPair` from
`draft-ietf-hpke-hpke-06`) in `ic-hpke`, and finite-field Diffie-Hellman
over the RFC 3526 2048- to 8192-bit MODP groups (groups 14 to 18) in
`ic-rsa`, alongside new interfaces and formats over existing primitives
(allocation-free ML-DSA and signature-verification entry points, in-place
keying for HMAC/AES-GCM/ChaCha20-Poly1305, an RFC 4303 / RFC 6479
anti-replay window, `COSE_Sign1` signing and verification, and RFC 3161 /
C2PA `sigTst2` time-stamp token verification). The text, now in
`docs/export/update-0.8.0-as-printed.md`, is addressed to `crypt@bis.doc.gov`
and `enc@nsa.gov`. It names the GitHub repository and the twenty-six
crates.io packages, and leaves the contact fields and the date of the
previous notification blank. It was printed in full for the maintainer on
2026-12-08 ("Print out the export notice"). The maintainer then wrote "Sent"
and, asked, answered that it went out as printed, with version 0.8.0,
keeping the FrodoKEM `draft-longa-cfrg-frodokem-03` citation and all
`CHANGES` bullets.

The as-printed file's "Checked against" section, which was not part of the
printed message, says that `draft-ietf-hpke-pq-05`, `draft-ietf-hpke-hpke-06`,
RFC 9180, the IANA HPKE registry and the rows carried over from 0.7.0 were
not re-verified against external standards documents for the notice: its
statements about them are the repository's.

This records those replies. It does not record the sent message, its
completed fields, its sending time or its recipients, none of which have been
supplied here.

## 0.8.0 release authorization

0.8.0 adds no package, so the locations stay twenty-six. It adds
cryptographic functionality 0.7.0 did not have; the printed notice lists it.
Nothing was integrated after the notice was printed except the notification
record (`4dcc53d`) and the version and documentation bump (`77eecb0`), which
add no package, algorithm or public cryptographic function.

The maintainer wrote "Sent" after the notice was printed and, asked,
confirmed it went out as printed with version 0.8.0 (keeping the FrodoKEM
`draft-longa-cfrg-frodokem-03` citation and all `CHANGES` bullets) and chose
"Record notice, verify cargo publish --workspace --dry-run, then push master,
tag v0.8.0, and cargo publish --workspace". Publication proceeds on them.

`cargo publish --workspace --dry-run` at `77eecb0` ("Version 0.8.0") packaged
and verified all twenty-six. This agent fast-forwarded `master` from
`9cdc930` (`origin/master`; local `master` had been at `e57bb13`) to
`77eecb0`, tagged `v0.8.0` at `77eecb0` and pushed both in one push; the
pre-push hook ran the full check and passed. It then ran `cargo publish
--workspace` from that tagged tree.

GitHub shows `master` and `v0.8.0` at `77eecb0`. The crates.io API confirmed
all twenty-six 0.8.0 packages live, none yanked. The first upload was
`ic-core` at 2026-12-08 20:44:07 UTC and the last `ic-cli` at 20:44:57 UTC.

## Notification submission for 0.9.0

On 2026-12-09 an updated notice for 0.9.0 was drafted and checked against
the integrated tree, `integrate-0.9d` at `3820575`. It adds no new package
(the twenty-six crates.io packages and the GitHub repository are unchanged
from 0.8.0) and adds new cryptographic functionality: the `MLKEM768-P256`
hybrid KEM (`draft-irtf-cfrg-concrete-hybrid-kems-04` and
`draft-irtf-cfrg-hybrid-kems-12`), HPKE over three additional post-quantum
and hybrid KEMs (`MLKEM768-P256`, `ML-KEM-768` and `ML-KEM-512`,
`draft-ietf-hpke-pq-05`, with SHAKE256 `DeriveKeyPair` from
`draft-ietf-hpke-hpke-06`) plus HPKE PSK mode (RFC 9180) across all six
post-quantum and hybrid suites, and HPKE PSK, Auth and AuthPSK modes
(RFC 9180) over the three DHKEM suites (`X25519`, `P-256`, `P-384`), all in
`ic-hpke`, alongside new interfaces over existing primitives (FIPS 186-5
Appendix A.2.2 rejection-sampling key generation with pairwise consistency
tests on NIST P-256, P-384 and P-521 in `ic-ec`, and prepared verifying and
signing keys for ML-DSA-44, ML-DSA-65 and ML-DSA-87 in `ic-mldsa`). The
text, now in `docs/export/update-0.9.0-as-printed.md`, is addressed to
`crypt@bis.doc.gov` and `enc@nsa.gov`. It names the GitHub repository and
the twenty-six crates.io packages, and leaves the contact fields and the
date of the previous notification blank. It was printed in full for the
maintainer on 2026-12-09. The maintainer then wrote "sent" and, asked,
confirmed it went out as printed for version 0.9.0, keeping the FrodoKEM
`draft-longa-cfrg-frodokem-03` citation and all five `CHANGES` bullets.

The as-printed file's "Checked against" section, which was not part of the
printed message, says that `draft-irtf-cfrg-concrete-hybrid-kems-04`,
`draft-irtf-cfrg-hybrid-kems-12`, `draft-ietf-hpke-pq-05`,
`draft-ietf-hpke-hpke-06`, RFC 9180, FIPS 186-5, the IANA HPKE registry and
the rows carried over from 0.8.0 were not re-verified against external
standards documents for the notice: its statements about them are the
repository's.

This records those replies. It does not record the sent message, its
completed fields, its sending time or its recipients, none of which have
been supplied here.

## 0.9.0 release authorization

0.9.0 adds no package, so the locations stay twenty-six. It adds
cryptographic functionality 0.8.0 did not have; the printed notice lists it.
Nothing was integrated after the notice was printed except the notification
record (`f845bcf`) and the version and documentation bump (`aa588fb`), which
add no package, algorithm or public cryptographic function.

The maintainer wrote "sent" after the notice was printed and, asked,
confirmed it went out as printed for version 0.9.0 (keeping the FrodoKEM
`draft-longa-cfrg-frodokem-03` citation and all five `CHANGES` bullets) and
chose "Record notice, prepare 0.9.0 version commit, verify cargo publish
--workspace --dry-run, then push master, tag v0.9.0, and cargo publish
--workspace". Publication proceeds on them.

`cargo publish --workspace --dry-run` at `aa588fb` ("Version 0.9.0") packaged
and verified all twenty-six. This agent fast-forwarded `master` from
`fd4e397` to `aa588fb`, tagged `v0.9.0` at `aa588fb` and pushed both in one
push; the pre-push hook ran the full check and passed. It then ran
`cargo publish --workspace` from that tagged tree.

GitHub shows `master` and `v0.9.0` at `aa588fb`. The crates.io API confirmed
all twenty-six 0.9.0 packages live, none yanked. The first upload was
`ic-core` at 2026-12-10 07:31:07 UTC (2026-12-09 in the maintainer's time
zone) and the last `ic-cli` at 07:32:05 UTC.

## Notification submission for 0.10.0

On 2026-12-11 an updated notice for 0.10.0 was drafted and checked against
the integrated tree, `integrate-0.10d` at `c9bd3b9`. It adds no new package
(the twenty-six crates.io packages and the GitHub repository are unchanged
from 0.9.0, and no manifest changed) and adds new cryptographic
functionality, all in `ic-hpke` and `ic-sig`: HPKE with the HKDF-SHA512 KDF
(RFC 9180) and the one-stage SHAKE128 and SHAKE256 key schedules
(`draft-ietf-hpke-hpke-06`) over the six post-quantum and hybrid KEMs, and
HPKE's export-only mode (RFC 9180) across every suite, in `ic-hpke`; ML-DSA-44,
ML-DSA-65 and ML-DSA-87 in COSE_Sign1 (RFC 9964) and in RFC 3161 time-stamp
token verification (RFC 9882), in `ic-sig`. The text, now in
`docs/export/update-0.10.0-as-printed.md`, is addressed to
`crypt@bis.doc.gov` and `enc@nsa.gov`. It names the GitHub repository and
the twenty-six crates.io packages, and leaves the contact fields and the
date of the previous notification blank. It was printed in full for the
maintainer on 2026-12-11. The maintainer then wrote "sent" and, asked,
confirmed it went out as printed for version 0.10.0, keeping all three
`CHANGES` bullets.

The as-printed file's "Checked against" section, which was not part of the
printed message, says that RFC 9180, `draft-ietf-hpke-hpke-06`, RFC 9964,
RFC 9882, FIPS 204, the IANA HPKE and COSE registries and the rows carried
over from 0.9.0 were not re-verified against external standards documents
for the notice: its statements about them are the repository's.

This records those replies. It does not record the sent message, its
completed fields, its sending time or its recipients, none of which have
been supplied here.

## 0.10.0 release authorization

0.10.0 adds no package, so the locations stay twenty-six. It adds
cryptographic functionality 0.9.0 did not have; the printed notice lists it.
Nothing was integrated after the notice was printed except the notification
record (`c4dc27e`) and the version and documentation bump (`c21a31f`), which
add no package, algorithm or public cryptographic function. The two commits
between `c9bd3b9` and the notice, `bfb9cbf` (two `ic-rustls` handshake tests
made independent of the peer's group choice) and `73e5f3f` (the notice
draft), add none either.

The maintainer wrote "Export notice then release", then "sent" after the
notice was printed, and, asked, confirmed it went out as printed for version
0.10.0. Publication proceeds on those replies.

`cargo publish --workspace --dry-run` at `c21a31f` ("Version 0.10.0")
packaged and verified all twenty-six. The maintainer ran the push, tag and
publish. The first attempt tagged `v0.10.0` at `c21a31f` locally, but the
pre-push hook refused the push: the MSVC linker stopped with `LNK1318`
(a PDB resource limit, under load from other builds) while linking two
`ic-fips` doctests in the approved-only build. That step then passed on its
own, unchanged, with fewer parallel jobs. The second attempt pushed `master`
from `c9bd3b9` to `c21a31f` and the tag `v0.10.0` at `c21a31f` in one push,
after the pre-push hook ran the full check and passed, and then ran
`cargo publish --workspace` from that tree.

GitHub shows `master` and `v0.10.0` at `c21a31f`. The crates.io API confirmed
all twenty-six 0.10.0 packages live, none yanked. The first upload was
`ic-core` at 2026-12-11 23:37:49 UTC (15:37 the same day in the maintainer's
time zone) and the last `ic-cli` at 23:38:43 UTC.

## 0.10.1 release authorization

0.10.1 adds no package: the locations are the twenty-six already named, and
no manifest adds or renames one. It adds no algorithm and no cryptographic
functionality, and changes no public API. What it changes is how existing
P-521 code compiles: the AVX2 table scan broadcasts its mask with
`vbroadcastsd` (`4fd13b5`), and the four-lane AVX-512 IFMA doubling and
addition move and shuffle their limbs with `vmovdqa`, `vpermq`, `vpblendd`
and `vpxor` in `asm!`, writing the scalar multiplication's result through a
scalar conditional move (`c898345`, `22b5594`), so that secrets pass only
through instructions on Intel's data-operand-independent timing list. It
also corrects CHANGELOG and README text (`9d8f359`, `e22594a`) and bumps the
version (`8136bc9`).

On 2026-12-14 the maintainer, asked whether to prepare a release from
master `22b5594`, chose "Prepare 0.10.1". They were then asked: "Does the
earlier BIS/NSA export notice cover 0.10.1? 0.10.1 publishes the same
twenty-six crates as 0.10.0, adds no package and no algorithm, and changes
how existing P-521 code compiles plus CHANGELOG/README text." They answered
"Earlier notice suffices", against the option described as: "I record that
answer, then give you the push, tag and publish commands for 0.10.1."

This records that instruction and that determination. No notice was printed
or sent for this release. Publication proceeds on them.

`cargo package --workspace` at `8136bc9` packaged and built all twenty-six.
The authorization record was committed as `ac89f93`. The maintainer ran the
release. The first attempt created the tag `v0.10.1` at `ac89f93` locally;
its push was stopped during the pre-push check, before anything was sent,
because the machine ran low on memory, and nothing was pushed or published.
The second attempt pushed `master` from `22b5594` to `ac89f93` and the tag
`v0.10.1` at `ac89f93` in one push, after the pre-push hook ran the full
check and passed, and then ran `cargo publish --workspace` from that tree.

GitHub shows `master` and `v0.10.1` at `ac89f93`. The crates.io API confirmed
all twenty-six 0.10.1 packages live, none yanked. The first upload was
`ic-core` at 2026-12-14 20:33:42 UTC (12:33 the same day in the maintainer's
time zone) and the last `ic-cli` at 20:34:44 UTC.

## 0.10.2 release authorization

0.10.2 adds no package: the locations are the twenty-six already named, and
no manifest adds or renames one. It adds no algorithm and no cryptographic
functionality, and changes no public API. What it changes is the structure of
the existing four-limb Curve25519 field inversion on x86-64: all ten of its
rounds now call one function, where the first and last had been inlined
copies (`f7195b0`), with the same results and the same measured speed, and a
comment on what IronProof's proof of it covers (`f782b45`). It also fixes a
test that matched its own stack frame as ML-DSA key material (`93e001d`),
leaving the library unchanged, and bumps the version (`bffdaaf`).

On 2026-12-15 the maintainer, asked whether to release master's two
unreleased changes as 0.10.2, chose "Prepare 0.10.2". They were then asked:
"Does the earlier BIS/NSA export notice cover IronCrypto 0.10.2? 0.10.2
publishes the same twenty-six crates as 0.10.1, adds no package, no
algorithm and no API. It changes how the existing Curve25519 field inversion
is structured (all ten rounds through one function, same results and speed)
and fixes a test (ML-DSA residue matching at 32 bytes)." They answered
"Earlier notice suffices", against the option described as: "I record that
answer in docs/export/notification.md on the release branch, then give you
the push, tag and publish commands for 0.10.2 once the full check passes."

This records that instruction and that determination. No notice was printed
or sent for this release. Publication proceeds on them.

`cargo package --workspace --offline` built all twenty-six packages at
`c6a2018`. The first release attempt created the tag `v0.10.2` locally.
The pre-push hook ran in the 0.4.0 worktree and stopped at Clippy, before
the push or publication. On the maintainer's instruction to proceed,
Codex retried from the clean `release-0.10.2` worktree. The full pre-push
check passed. The atomic push advanced `master` from `93e001d` to `c6a2018`
and published `v0.10.2` at that commit. Codex verified both refs on GitHub
and ran `cargo publish --workspace` from the tagged tree.

The crates.io API confirmed all twenty-six 0.10.2 packages live at
publication. Every checksum matched the corresponding local archive.
The first upload was `ic-core` at 2026-12-16 03:11:54 UTC (19:11:54 on
2026-12-15 in the maintainer's time zone) and the last was `ic-cli` at
03:12:46 UTC.

## Notification submission for 0.11.0

On 2026-12-15 the maintainer replied "Sent" after the
[0.11.0 notification](update-0.11.0-as-printed.md) was printed in full.
The draft covers SHA-1 collision detection for existing object IDs in
`ic-hash` at `63ef7f0`. It lists the same repository and twenty-six
crates.io packages as the 0.10.0 notice.

The linked copy preserves the text as printed, including the placeholders.
The completed message, actual recipients and sending time were not supplied.

## 0.11.0 release authorization and publication

After initially asking to keep 0.11.0 local, the maintainer wrote
"When it is ready, publish 0.11.0". The crate sources at `af39363`
match `63ef7f0`, the revision covered by the printed notice. The twenty-six
packages built with `cargo package --workspace --offline` at `af39363`.

The first pre-push run stopped in `ic-kdf`. To save space Codex had disabled
debug information in the unoptimized dev and test profiles. In that
configuration the stack-residue test found bytes of the third HKDF-SHA-384
output block after return for both test inputs. The same test reproduced
the finding on 0.10.2 with those settings. The finding in that configuration
remains unresolved.

With Cargo's normal debug information restored, the unchanged test passed
on 0.11.0. It also passed in optimized builds with and without `std`. The
full pre-push hook passed on the same commit. The ARM backends compiled,
but the Windows host skipped running them under QEMU.

On 2026-12-16 the atomic push advanced GitHub's `master` from `c6a2018` to
`af39363` and published `v0.11.0` at that commit. After checking both refs,
Codex ran `cargo publish --workspace`. The crates.io API showed all twenty-six
packages available and unyanked, from `ic-core` at 15:33:06 UTC through
`ic-cli` at 15:33:56 UTC. Each registry checksum matched both the offline
archive and the archive Cargo produced for publication.

## Notification submission for 0.12.0

On 2026-12-21 the maintainer replied "sent" after the
[0.12.0 notification](update-0.12.0-as-printed.md) was printed in full.
The draft covers FrodoKEM-640, FrodoKEM-976 and eFrodoKEM in
`ic-frodokem`, and the experimental information-theoretic constructions in
`ic-core` and `ironcrypto`, at `3354b93`. It lists the same repository and
twenty-six crates.io packages as the 0.11.0 notice.

The linked copy preserves the text as printed, including the placeholders.
The completed message, actual recipients and sending time were not supplied.

Before the notice, the maintainer chose "Yes, release 0.12.0" when asked
whether to prepare the release once the notice was settled.

## 0.12.0 release authorization and publication

The maintainer chose "Yes, release 0.12.0", and replied "sent" once the
notice had been printed. Between `3354b93`, the revision the notice covers,
and the released commit `2c3295f`, the only changes are in
`docs/export/`. No crate source changed.

The maintainer ran the atomic push. The full pre-push hook passed. GitHub's
`master` moved from `af39363` to `2c3295f`, and `release-0.12.0` and the
new tag `v0.12.0` point to the same commit.

After both refs were checked, the maintainer ran `cargo publish --workspace`
on 2026-12-21. The crates.io API showed all twenty-six packages at 0.12.0,
available and not yanked. The first upload was `ic-core` at
23:49:44 UTC and the last was `ic-cli` at 23:50:31 UTC. Each registry
checksum matched the SHA-256 of the archive Cargo built for publication.

## Determination

`docs/EXPORT.md` sets out why, since the 2021 amendment, §742.15(b) may not
apply to an implementation of published standards at all, and why that reading
was not relied on without counsel. Nothing here changes that analysis or
substitutes for it. This file records events; it does not assess them.
