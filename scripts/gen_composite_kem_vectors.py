"""Generate crates/ic-hpke/tests/data/composite-mlkem-draft23.json from the
text of draft-ietf-lamps-pq-composite-kem-23, Appendix G.

    curl -o draft.txt https://www.ietf.org/archive/id/draft-ietf-lamps-pq-composite-kem-23.txt
    curl -o cms.txt https://www.ietf.org/archive/id/draft-ietf-lamps-cms-composite-kem-04.txt
    python -I scripts/gen_composite_kem_vectors.py draft.txt cms.txt > crates/ic-hpke/tests/data/composite-mlkem-draft23.json
    python -I scripts/gen_composite_kem_vectors.py draft.txt --rust > crates/ic-hpke/src/composite_kem/kat.rs

The second form writes the self-tests' known answers instead: for each case
its `dk`, `c` and `k`, and the SHA-256 of `ek`, as Rust constants.

The appendix is one JSON document, word-wrapped across pages. This drops the
page headers and footers, removes the wrapping -- no value in it contains
whitespace -- parses it, and keeps the four composites whose traditional half
is ECDH on a NIST curve, the ones this library implements. Every base64 value
is converted to hex. The draft's digest is checked, so a different text is
refused rather than converted.

Each case's certificate `x5c` is read with the small DER walker below: its
SubjectPublicKeyInfo must carry `ek` under the case's algorithm, with no
parameters, and that algorithm's OID is recorded as `oid`. The certificate is
signed by the appendix's CA, which is not kept.

Given the text of draft-ietf-lamps-cms-composite-kem-04 as well, its
Appendix B example is added as `cms_example`: Bob's
id-MLKEM768-ECDH-P256-SHA3-256 key pair and the ciphertext and shared secret
made for him. Its digest is checked too.

The same four cases, byte for byte, are in the draft authors' repository
(github.com/lamps-wg/draft-composite-kem) at tag
draft-ietf-lamps-pq-composite-kem-23, commit
efdc41b2136f334b5b43f3def92e396e4e6a13af, `src/testvectors.json`.

Values from the specification's own appendix, which the authors generated
with their reference implementation. An Internet-Draft is not a standard, and
these vectors change with it.
"""

import base64
import hashlib
import json
import re
import sys

DRAFT_SHA256 = "aaaffdf5eca9cf8e2757e2fd4257a30536f2c6ead7c6eb24f542fcc8b28e26b8"
KEEP = [
    "id-MLKEM768-ECDH-P256-SHA3-256",
    "id-MLKEM768-ECDH-P384-SHA3-256",
    "id-MLKEM1024-ECDH-P384-SHA3-256",
    "id-MLKEM1024-ECDH-P521-SHA3-256",
]


def tlv(der, at):
    """The tag, and the start and end of the contents, of the DER element at
    `at`."""
    tag = der[at]
    n = der[at + 1]
    at += 2
    if n & 0x80:
        k = n & 0x7F
        n = int.from_bytes(der[at : at + k], "big")
        at += k
    return tag, at, at + n


def certificate_spki(der):
    """The DER of an X.509 certificate's SubjectPublicKeyInfo."""
    tag, start, end = tlv(der, 0)
    assert tag == 0x30 and end == len(der)
    tag, tbs_start, tbs_end = tlv(der, start)
    assert tag == 0x30
    # version [0], serialNumber, signature, issuer, validity, subject, then
    # subjectPublicKeyInfo.
    at = tbs_start
    fields = []
    while at < tbs_end:
        tag, _, after = tlv(der, at)
        fields.append((tag, at, after))
        at = after
    assert fields[0][0] == 0xA0
    _, spki_at, spki_end = fields[6]
    return der[spki_at:spki_end]


def spki_key(spki):
    """The algorithm OID's content bytes, whether parameters follow it, and
    the key."""
    _, start, end = tlv(spki, 0)
    tag, alg_start, alg_end = tlv(spki, start)
    assert tag == 0x30
    tag, oid_start, oid_end = tlv(spki, alg_start)
    assert tag == 0x06
    tag, bits_start, bits_end = tlv(spki, alg_end)
    assert tag == 0x03 and bits_end == end and spki[bits_start] == 0
    return spki[oid_start:oid_end], oid_end != alg_end, spki[bits_start + 1 : bits_end]


CMS_SHA256 = "d719cbbe400bf95936afe17fd2da5ef46b39cf75906b258e90f71c569a1b806d"


def cms_example(path):
    """draft-ietf-lamps-cms-composite-kem-04, Appendix B: Bob's
    id-MLKEM768-ECDH-P256-SHA3-256 public key (B.1) and private key (B.2),
    and the shared secret and ciphertext Alice made for him (B.1)."""
    raw = open(path, "rb").read()
    digest = hashlib.sha256(raw).hexdigest()
    if digest != CMS_SHA256:
        sys.exit(f"{path}: SHA-256 {digest}, expected {CMS_SHA256}")
    text = raw.decode("utf-8")
    text = re.sub(r"\nVan Geest, et al\.[^\n]*\n\x0c?\nInternet-Draft[^\n]*\n", "\n", text)
    text = text[text.index("\nB.1.  Originator CMS Processing\n") :]

    def pem(after, label):
        at = text.index(after)
        start = text.index(f"-----BEGIN {label}-----", at) + len(f"-----BEGIN {label}-----")
        end = text.index(f"-----END {label}-----", start)
        return base64.b64decode(re.sub(r"\s+", "", text[start:end]))

    def hex_after(label, until):
        at = text.index(label) + len(label)
        block = text[at : text.index(until, at)]
        return "".join(line.strip() for line in block.splitlines() if line.strip())

    spki = pem("Alice obtains Bob's id-MLKEM768-ECDH-P256-SHA3-256 public key:", "PUBLIC KEY")
    pkcs8 = pem("Bob's id-MLKEM768-ECDH-P256-SHA3-256 private key:", "PRIVATE KEY")
    ss = hex_after("   Shared secret:\n", "   Ciphertext:")
    ct = hex_after("   Ciphertext:\n", "   Alice encodes")
    assert re.fullmatch(r"[0-9a-f]{64}", ss) and re.fullmatch(r"[0-9a-f]+", ct)
    oid, parameters, key = spki_key(spki)
    assert oid.hex() == "2b0601050507063b" and not parameters
    # OneAsymmetricKey { version 0, { OID }, OCTET STRING (key) }, no more.
    _, start, end = tlv(pkcs8, 0)
    assert end == len(pkcs8) and pkcs8[start : start + 3] == bytes([2, 1, 0])
    tag, alg_start, alg_end = tlv(pkcs8, start + 3)
    tag, oid_start, oid_end = tlv(pkcs8, alg_start)
    assert pkcs8[oid_start:oid_end] == oid and oid_end == alg_end
    tag, dk_start, dk_end = tlv(pkcs8, alg_end)
    assert tag == 0x04 and dk_end == end
    return {
        "tcId": "id-MLKEM768-ECDH-P256-SHA3-256",
        "ek": key.hex(),
        "dk": pkcs8[dk_start:dk_end].hex(),
        "c": ct,
        "k": ss,
    }


def main():
    # LF on every platform, as the repository stores it.
    sys.stdout.reconfigure(newline="\n")
    raw = open(sys.argv[1], "rb").read()
    digest = hashlib.sha256(raw).hexdigest()
    if digest != DRAFT_SHA256:
        sys.exit(f"{sys.argv[1]}: SHA-256 {digest}, expected {DRAFT_SHA256}")
    text = raw.decode("utf-8")
    body = text[text.index("\nAppendix G.  Test Vectors\n") : text.index("\nAppendix H.  Contributors")]
    body = re.sub(r"\nOunsworth, et al\.[^\n]*\n\x0c?\nInternet-Draft[^\n]*\n", "\n", body)
    blob = body[body.index("{") : body.rindex("}") + 1]
    assert "Ounsworth" not in blob and "Internet-Draft" not in blob
    data = json.loads(re.sub(r"\s+", "", blob))

    by_id = {t["tcId"]: t for t in data["tests"]}
    cases = []
    for tc in KEEP:
        t = by_id[tc]
        case = {"tcId": tc}
        for k in ("ek", "dk", "dk_pkcs8", "c", "k"):
            case[k] = base64.b64decode(t[k]).hex()
        oid, parameters, key = spki_key(certificate_spki(base64.b64decode(t["x5c"])))
        assert not parameters and key.hex() == case["ek"], tc
        case["oid"] = oid.hex()
        cases.append(case)
    if sys.argv[2:] == ["--rust"]:
        write_rust(cases)
        return
    cms = cms_example(sys.argv[2]) if len(sys.argv) > 2 else None
    json.dump({
        "algorithm": "Composite ML-KEM: id-MLKEM768-ECDH-P256-SHA3-256, "
                     "id-MLKEM768-ECDH-P384-SHA3-256, id-MLKEM1024-ECDH-P384-SHA3-256, "
                     "id-MLKEM1024-ECDH-P521-SHA3-256",
        "source": "draft-ietf-lamps-pq-composite-kem-23, Appendix G (text SHA-256 "
                  f"{DRAFT_SHA256}), converted by scripts/gen_composite_kem_vectors.py. "
                  "`ek` is the composite public key, `dk` the composite private key, "
                  "`dk_pkcs8` the same key in a PKCS#8 OneAsymmetricKey, `c` a ciphertext "
                  "to `ek` and `k` its shared secret. `oid` is the algorithm OID's content "
                  "bytes from the SubjectPublicKeyInfo of the case's certificate `x5c`, "
                  "whose key is `ek`. The authors' reference implementation's values, from "
                  "an Internet-Draft rather than a standard.",
        "cases": cases,
        "cms_example": cms,
        "cms_source": "draft-ietf-lamps-cms-composite-kem-04, Appendix B (text SHA-256 "
                      f"{CMS_SHA256}): Bob's public key from B.1's SubjectPublicKeyInfo, his "
                      "private key from B.2's PKCS#8, and the shared secret and ciphertext "
                      "B.1 gives for him, by a different set of authors' implementation.",
    }, sys.stdout, indent=1)
    print()


CONST = {
    "id-MLKEM768-ECDH-P256-SHA3-256": "MLKEM768_P256",
    "id-MLKEM768-ECDH-P384-SHA3-256": "MLKEM768_P384",
    "id-MLKEM1024-ECDH-P384-SHA3-256": "MLKEM1024_P384",
    "id-MLKEM1024-ECDH-P521-SHA3-256": "MLKEM1024_P521",
}


HEADER = """\
//! The self-tests' known answers: draft-ietf-lamps-pq-composite-kem-23,
//! Appendix G (text SHA-256
//! `{digest}`).
//!
//! Generated by `scripts/gen_composite_kem_vectors.py draft.txt --rust`; not
//! typed. For each composite: the draft's private key `dk`, its ciphertext
//! `c` and shared secret `k`, as hex, and the SHA-256 of its public key `ek`.
//! The authors' reference implementation's values, from an Internet-Draft
//! rather than a standard.

/// One composite's known answer, each field as hex.
pub(super) struct Kat {{
    /// The composite private key.
    pub dk: &'static [u8],
    /// A ciphertext to the matching public key.
    pub c: &'static [u8],
    /// Its shared secret.
    pub k: &'static [u8; 64],
    /// SHA-256 of the composite public key.
    pub ek_sha256: &'static [u8; 64],
}}
"""

CASE = """
/// `{tc}`.
pub(super) const {name}: Kat = Kat {{
    dk: b"{dk}",
    c: b"{c}",
    k: b"{k}",
    ek_sha256: b"{ek}",
}};
"""


def write_rust(cases):
    sys.stdout.write(HEADER.format(digest=DRAFT_SHA256))
    for case in cases:
        sys.stdout.write(CASE.format(
            tc=case["tcId"],
            name=CONST[case["tcId"]],
            dk=case["dk"],
            c=case["c"],
            k=case["k"],
            ek=hashlib.sha256(bytes.fromhex(case["ek"])).hexdigest(),
        ))


if __name__ == "__main__":
    main()
